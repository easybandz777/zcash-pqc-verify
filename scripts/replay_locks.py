"""Check the integrated CLI against public Cargo metadata without building those projects."""

import argparse
import hashlib
import itertools
import json
import subprocess
import tempfile
import tomllib
from collections import defaultdict
from functools import cache
from pathlib import Path

BASE = Path(__file__).resolve().parents[1]
PINS = BASE / "examples/lock-review/pins.json"
OUT = BASE / "target/lock-review"
CLI = BASE / "target/debug/zcash-cbom"


def need(condition, message):
    if not condition:
        raise SystemExit(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(pair, side, offline):
    pin = pair[side]
    repo, commit = pair["repository"], pin["commit"]
    path = OUT / f"{commit}-Cargo.lock"
    if not path.exists():
        need(not offline, f"{path.name} is not cached. Run without --offline first.")
        raw = subprocess.check_output(
            [
                "curl",
                "-q",
                "-fsS",
                "--retry",
                "3",
                "--max-time",
                "40",
                "--max-filesize",
                "8388608",
                f"https://raw.githubusercontent.com/{repo}/{commit}/{pair['path']}",
            ]
        )
        need(
            digest(raw) == pin["sha256"], f"Downloaded bytes changed at {repo}@{commit}"
        )
        path.write_bytes(raw)
    need(digest(path.read_bytes()) == pin["sha256"], f"Cached bytes changed in {path}")
    return path


@cache
def records(path):
    """Read the fixed sample independently. All package name/version pairs are unique."""
    rows = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
    origins, links = {}, {}
    by_name = defaultdict(list)
    for row in rows:
        name = f"{row['name']} {row['version']}"
        need(name not in origins, f"Ambiguous package in {path}")
        by_name[row["name"]].append(name)
        src = row.get("source")
        if src is None:
            origin = "local-unpinned"
        elif src.startswith("git+https://github.com/"):
            repo, rev = src.removeprefix("git+https://").rsplit("#", 1)
            origin = f"{repo.split('?')[0]}@{rev}"
        else:
            need(
                src == "registry+https://github.com/rust-lang/crates.io-index",
                "Unknown source",
            )
            origin = "crates.io@" + row["checksum"]
        origins[name] = origin
    for row in rows:
        deps = set()
        for target in row.get("dependencies", []):
            if target not in origins:
                [target] = by_name[target]
            deps.add(target)
        links[f"{row['name']} {row['version']}"] = deps
    return origins, links


def check_changes(a, b, report):
    old, left = records(a)
    new, right = records(b)
    changes, groups = [], defaultdict(list)
    for name in sorted(old.keys() & new.keys()):
        if old[name] != new[name]:
            groups[old[name], new[name]].append(name)
        if left[name] != right[name]:
            changes.append(
                {
                    "parent": name,
                    "removed": sorted(left[name] - right[name]),
                    "added": sorted(right[name] - left[name]),
                }
            )
    expected_groups = [
        {"before": x, "after": y, "packages": groups[x, y]} for x, y in sorted(groups)
    ]
    need(report["same_version_origin_changes"] == expected_groups, "Origin mismatch")
    need(report["dependency_changes"] == changes, "Link mismatch")
    need(
        report["removed"] == sorted(old.keys() - new.keys()), "Removed package mismatch"
    )
    need(report["added"] == sorted(new.keys() - old.keys()), "Added package mismatch")
    for file, side, entries in [(a, "before", old), (b, "after", new)]:
        need(
            report[side + "_sha256"] == digest(file.read_bytes()), "Input hash mismatch"
        )
        need(report[side + "_count"] == len(entries), "Package count mismatch")


def check_paths(key, root, change, field, result):
    # Derive shortest distances independently using layers of reachable nodes.
    _, edges = records(key)
    [start] = [x for x in edges if x.split()[0] == root]
    distance = {start: 0}
    level = {start}
    while level:
        following = set()
        for p in level:
            for x in edges[p]:
                if x not in distance:
                    distance[x] = distance[p] + 1
                    following.add(x)
        level = following
    origins = {
        x for group in change["same_version_origin_changes"] for x in group["packages"]
    }
    parents = {x["parent"] for x in change["dependency_changes"]}
    targets = sorted(origins) + sorted(parents - origins) + change[field]
    reached = [x for x in targets if x in distance]
    need(result["root"] == start, "Wrong root")
    need(
        result["reachable_origin_changes"] == len(origins & distance.keys()),
        "Incorrect origin count",
    )
    need(
        result["changed"] == len(targets) and result["reachable"] == len(reached),
        "Incorrect reached count",
    )
    paths = result["paths"]
    need([p[-1] for p in paths] == reached[:16], "Wrong path targets")
    for p in paths:
        need(p[0] == start and len(p) - 1 == distance[p[-1]], "Nonminimal path")
        need(
            all(y in edges[x] for x, y in itertools.pairwise(p)),
            "Unresolved path edge",
        )
    return f"{len(reached)}/{len(targets)}", len(paths)


def run(a, b, *flags):
    raw = subprocess.check_output([CLI, "compare-locks", a, b, *flags])
    result = json.loads(raw)
    need(
        result["upgrade_support"] == result["binary_provenance"] == "unverified",
        "Unjustified assurance",
    )
    return raw, result


def controls(files):
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        annotated = Path(tmp) / "Cargo.lock"
        for file in files:
            annotated.write_bytes(b"# Replay control\n" + file.read_bytes())
            for second, label in [
                (file, "identical_lockfiles"),
                (annotated, "review_unmodeled_bytes"),
            ]:
                _, report = run(file, second)
                need(report["review"] == label, "Wrong file control label")
                need(
                    not any(
                        report[key]
                        for key in (
                            "added",
                            "removed",
                            "dependency_changes",
                            "same_version_origin_changes",
                        )
                    ),
                    "Invented change",
                )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--offline", action="store_true", help="require previously cached inputs"
    )
    offline = parser.parse_args().offline
    need(CLI.is_file(), "Run cargo build --locked -p zcash-cbom first")
    OUT.mkdir(parents=True, exist_ok=True)
    pairs = json.loads(PINS.read_bytes())
    files = {}
    lines = []
    count = 0
    for i, pair in enumerate(pairs, 1):
        root = pair["root"]
        a, b = (snapshot(pair, side, offline) for side in ("before", "after"))
        files.update({pair["before"]["sha256"]: a, pair["after"]["sha256"]: b})
        raw, report = run(a, b)
        need(digest(raw) == pair["report_sha256"], f"Unexpected JSON for case {i}")
        need(raw == run(a, b)[0], f"Unstable output for case {i}")
        check_changes(a, b, report)
        check_changes(b, a, run(b, a)[1])
        data, view = run(a, b, "--from", root)
        need(
            digest(data) == pair["rooted_json_sha256"],
            f"Unexpected rooted JSON for case {i}",
        )
        reach = view.pop("reachability")
        need(view == report, "Selecting a root changed the comparison")
        left, n = check_paths(a, root, report, "removed", reach["before"])
        right, m = check_paths(b, root, report, "added", reach["after"])
        count += n + m
        (OUT / f"pair-{i:02}.json").write_bytes(data)
        md = subprocess.check_output(
            [CLI, "compare-locks", a, b, "--from", root, "--format", "markdown"]
        )
        need(
            all(pair[k]["sha256"].encode() in md for k in ("before", "after"))
            and b"unverified" in md,
            "Incomplete Markdown",
        )
        need(
            digest(md) == pair["rooted_md_sha256"], f"Unexpected Markdown for case {i}"
        )
        (OUT / f"pair-{i:02}.md").write_bytes(md)
        lines.append(
            f"| {i:02} | {pair['repository']} | `{root}` | {left} | {right} | {n + m} |"
        )
    need((len(pairs), len(files), count) == (12, 19, 242), "Study totals changed")
    controls(files.values())
    print("## Cargo lockfile replay\n")
    print(
        f"Both directions matched for {len(pairs)} pairs. Checked {count} shortest paths and {2 * len(files)} file controls.\n"
    )
    print(
        "| Pair | Repository | Selected package | Before | After | Paths checked |\n|---|---|---|---:|---:|---:|"
    )
    print("\n".join(lines))
    print(
        "\nCounts show reachable changes divided by changed records on each side. Paths describe lockfiles only. Shipped code and upgrade support remain unverified."
    )


if __name__ == "__main__":
    main()
