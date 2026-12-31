"""Recount one public wallet example without installing Rust or running wallet code."""

import argparse
import json
import subprocess
import tomllib
from pathlib import PurePosixPath

from replay_locks import EXAMPLES, OUT, PINS, need, run, snapshot

BASE = "9a3ffd33a8cd05be03d3fddceeeb571cb3208b61"
HEAD = "3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f"
FORK = "https://github.com/Zkignal/librustzcash"
CACHE = OUT / "zignal-fork.git"
EXPECTED = EXAMPLES / "zignal-fork.json"


def git(*args):
    return subprocess.check_output(
        ["git", "--no-replace-objects", f"--git-dir={CACHE}", *args], timeout=90
    ).decode()


def history(offline):
    if not (CACHE / "HEAD").exists():
        need(not offline, "Missing Git cache. Run once without --offline.")
        subprocess.run(["git", "init", "--bare", "-q", CACHE], check=True)
    if not offline:
        # Fixed public source only. Never use URLs taken from a report or lockfile.
        git("fetch", "--quiet", "--no-tags", "--depth=5", f"{FORK}.git", HEAD)
    need(git("merge-base", BASE, HEAD).strip() == BASE, "Base is not an ancestor")
    commits = git("rev-list", "--reverse", f"{BASE}..{HEAD}").splitlines()
    need(len(commits) == 4 and commits[-1] == HEAD, "Unexpected fork history")
    return commits


def recount(path, repo, commit):
    rows = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
    packages = {f"{p['name']} {p['version']}": p for p in rows}
    need(len(packages) == len(rows) == 644, "Unexpected or ambiguous package set")
    groups = {"registry": {}, "git": set(), "local": set()}
    for key, p in packages.items():
        source = p.get("source")
        if source == "registry+https://github.com/rust-lang/crates.io-index":
            groups["registry"][key] = p["checksum"]
        else:
            need("checksum" not in p, "Unexpected non-registry checksum")
            if source is None:
                groups["local"].add(key)
            else:
                need(
                    source == f"git+{repo}?rev={commit}#{commit}", "Unexpected Git pin"
                )
                groups["git"].add(key)
    return groups, packages


def folders():
    # This frozen example has identical manifests across the two trees.
    def manifests(ref):
        entries = git("ls-tree", "-rz", ref).rstrip("\0").split("\0")
        files = {}
        for entry in entries:
            meta, path = entry.split("\t", 1)
            if PurePosixPath(path).name == "Cargo.toml":
                files[path] = meta
        return files

    files = manifests(HEAD)
    need(files == manifests(BASE), "Manifest edit requires a new mapping")
    result = {}
    for path in files:
        manifest = tomllib.loads(git("cat-file", "blob", f"{HEAD}:{path}"))
        if path == "Cargo.toml":
            need("package" not in manifest, "Expected a virtual workspace")
            continue
        p = manifest["package"]
        result[PurePosixPath(path).parent] = f"{p['name']} {p['version']}"
    need(len(result) == len(set(result.values())), "Ambiguous package directory")
    return result


def classify(moved, packages, directories, paths):
    need(moved <= set(directories.values()), "A moved package has no matching manifest")
    touched, outside = {}, []
    for path in sorted(paths):
        parents = PurePosixPath(path).parents
        owner = next((directories[d] for d in parents if d in directories), None)
        if owner in moved:
            touched.setdefault(owner, []).append(path)
        else:
            outside.append({"file": path, "package": owner})
    by_name = {}
    for key, record in packages.items():
        by_name.setdefault(record["name"], []).append(key)
    direct_edges = {}
    rest = []
    for key in sorted(moved - touched.keys()):
        deps = set()
        for dep in packages[key].get("dependencies", []):
            if dep in packages:
                deps.add(dep)
            else:
                need(len(by_name.get(dep, [])) == 1, "Unresolved direct dependency")
                deps.add(by_name[dep][0])
        matches = sorted(deps & touched.keys())
        if matches:
            direct_edges[key] = matches
        else:
            rest.append(key)
    return {
        "files_under_moved_packages": touched,
        "no_file_edit_with_direct_edge_to_edited_package": direct_edges,
        "no_file_edit_or_direct_edge_to_edited_package": rest,
        "files_outside_moved_packages": outside,
    }


def review(offline, check_cli):
    OUT.mkdir(parents=True, exist_ok=True)
    pair = json.loads(PINS.read_bytes())[0]
    need(pair["repository"] == "Zkignal/zignal", "Unexpected wallet example")
    a, b = (snapshot(pair, side, offline) for side in ("before", "after"))
    old, left = recount(a, "https://github.com/zcash/librustzcash", BASE)
    new, right = recount(b, FORK, HEAD)
    need(
        old == new
        and len(new["registry"]) == 629
        and len(new["git"]) == 14
        and new["local"] == {"libzcashlc 3.0.0-zignal.1"},
        "Wallet counts differ",
    )
    need(
        all(left[k].get("dependencies") == right[k].get("dependencies") for k in left),
        "The wallet dependency lists differ",
    )
    url = f"{FORK}/compare/{BASE}...{HEAD}"
    if check_cli:
        _, report = run(a, b)
        [group] = report["same_version_origin_changes"]
        need(
            group["compare_url"] == url
            and group["packages"] == sorted(new["git"])
            and report["checksum_counts"]
            == {
                "unchanged": len(new["registry"]),
                "changed": 0,
                "git_pinned": len(new["git"]),
                "local": len(new["local"]),
                "source_kind_changed": 0,
            },
            "CLI and Git comparison disagree",
        )
    commits = history(offline)
    paths = (
        git(
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--name-only",
            "-z",
            BASE,
            HEAD,
        )
        .rstrip("\0")
        .split("\0")
    )
    result = classify(new["git"], right, folders(), paths)
    return {
        "compare": url,
        "commits_after_base": commits,
        "wallet_lock_sha256": [pair[k]["sha256"] for k in ("before", "after")],
        "matching_registry_checksums": len(new["registry"]),
        "moved_git_packages": len(new["git"]),
        "local_packages": sorted(new["local"]),
        "changed_paths": len(paths),
        **result,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", help="require cached inputs")
    parser.add_argument(
        "--check-cli", action="store_true", help="also compare with the built Rust tool"
    )
    args = parser.parse_args()
    result = review(args.offline, args.check_cli)
    data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    (OUT / EXPECTED.name).write_bytes(data)
    need(
        data == EXPECTED.read_bytes(),
        "Fork evidence changed. Inspect target/lock-review/zignal-fork.json",
    )
    registry = result["matching_registry_checksums"]
    moved = result["moved_git_packages"]
    local = len(result["local_packages"])
    edited = len(result["files_under_moved_packages"])
    direct = len(result["no_file_edit_with_direct_edge_to_edited_package"])
    other = len(result["no_file_edit_or_direct_edge_to_edited_package"])
    outside = len(result["files_outside_moved_packages"])
    print("### Zignal wallet dependency review\n")
    print(
        f"{registry + moved + local} packages. {registry} registry checksums match, "
        f"{moved} Git pins move, {local} package is local.\n"
    )
    print(
        f"{len(result['commits_after_base'])} commits change {result['changed_paths']} files. "
        f"Of {moved} moved packages, {edited} have file edits, {direct} more depend "
        f"directly on one of those {edited}, and {other} meet neither condition. "
        f"{outside} files sit outside the {moved} directories.\n"
    )
    print(
        "File paths and lockfile edges do not establish shipped code or upgrade support."
    )


if __name__ == "__main__":
    main()
