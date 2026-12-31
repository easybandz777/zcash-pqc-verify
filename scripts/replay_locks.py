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
from urllib.parse import parse_qsl, urlsplit

BASE = Path(__file__).resolve().parents[1]
EXAMPLES = BASE / "examples/lock-review"
PINS = EXAMPLES / "pins.json"
OUT = BASE / "target/lock-review"
CLI = BASE / "target/debug/zcash-cbom"
CHECKSUM_STATES = (
    "changed",
    "unchanged",
    "git_pinned",
    "local",
    "source_kind_changed",
)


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


def source(row):
    """Project only the public fields. Compare private query text separately."""
    src = row.get("source")
    if src is None:
        return {"kind": "local"}
    if src == "registry+https://github.com/rust-lang/crates.io-index":
        return {
            "kind": "registry",
            "registry": "crates.io",
            "checksum": row["checksum"].lower(),
        }
    need(src.startswith("git+https://github.com/"), "Unknown source")
    git = urlsplit(src.removeprefix("git+"))
    commit = git.fragment.lower()
    selector = "default_branch"
    if git.query:
        [(selector, value)] = parse_qsl(git.query, strict_parsing=True)
        if selector == "rev" and value.lower() == commit:
            selector = "commit"
        elif selector == "ref" or (
            selector == "rev"
            and value.startswith("refs/heads/")
            and len(value) > len("refs/heads/")
        ):
            selector = "branch"
    return {
        "kind": "git",
        "url": git._replace(fragment="", query="").geturl(),
        "commit": commit,
        "selector": selector,
    }


def checksum_status(before, after):
    if before["kind"] != after["kind"]:
        return "source_kind_changed"
    if before["kind"] == "registry":
        return "unchanged" if before["checksum"] == after["checksum"] else "changed"
    return "git_pinned" if before["kind"] == "git" else "local"


@cache
def records(path):
    """Read the fixed sample independently. All package name/version pairs are unique."""
    rows = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
    origins, links, queries = {}, {}, {}
    by_name = defaultdict(list)
    for row in rows:
        name = f"{row['name']} {row['version']}"
        need(name not in origins, f"Ambiguous package in {path}")
        by_name[row["name"]].append(name)
        origins[name] = source(row)
        if origins[name]["kind"] == "git":
            queries[name] = urlsplit(row["source"]).query
    for row in rows:
        deps = set()
        for target in row.get("dependencies", []):
            if target not in origins:
                [target] = by_name[target]
            deps.add(target)
        links[f"{row['name']} {row['version']}"] = deps
    return origins, links, queries


def check_changes(a, b, report):
    old, left, before_queries = records(a)
    new, right, after_queries = records(b)
    changes = []
    counts = dict.fromkeys(CHECKSUM_STATES, 0)
    groups = {"same_version_origin_changes": {}, "git_selector_changes": {}}
    for name in sorted(old.keys() & new.keys()):
        x, y = old[name], new[name]
        status = checksum_status(x, y)
        counts[status] += 1
        if x != y or before_queries.get(name) != after_queries.get(name):
            same_commit = (
                x["kind"] == y["kind"] == "git"
                and x["url"] == y["url"]
                and x["commit"] == y["commit"]
            )
            field = (
                "git_selector_changes" if same_commit else "same_version_origin_changes"
            )
            key = (tuple(x.items()), tuple(y.items()))
            group = groups[field].setdefault(
                key,
                {"before": x, "after": y, "packages": [], "checksum_status": status},
            )
            group["packages"].append(name)
            if status == "git_pinned" and x["commit"] != y["commit"]:
                repo = y["url"].removesuffix(".git")
                group["compare_url"] = f"{repo}/compare/{x['commit']}...{y['commit']}"
        if left[name] != right[name]:
            changes.append(
                {
                    "parent": name,
                    "removed": sorted(left[name] - right[name]),
                    "added": sorted(right[name] - left[name]),
                }
            )
    for field, expected in groups.items():
        ordered = sorted(report[field], key=lambda group: group["packages"])
        need(ordered == list(expected.values()), f"Incorrect {field}")
    need(report["checksum_counts"] == counts, "Incorrect checksum counts")
    need(report["dependency_changes"] == changes, "Link mismatch")
    for field, entries, other in [("removed", old, new), ("added", new, old)]:
        names = sorted(entries.keys() - other.keys())
        need(report[field] == names, f"Incorrect {field} packages")
        need(
            report[field + "_sources"] == {k: entries[k] for k in names},
            f"Incorrect {field} sources",
        )
    warnings = {}
    for file, side, entries in [(a, "before", old), (b, "after", new)]:
        warnings[side] = {
            k: v
            for k, v in entries.items()
            if v.get("selector") in ("branch", "default_branch")
        }
        need(
            report[side + "_sha256"] == digest(file.read_bytes()), "Input hash mismatch"
        )
        need(report[side + "_count"] == len(entries), "Package count mismatch")
    need(report["branch_warnings"] == warnings, "Incorrect branch warnings")


def check_paths(key, root, change, field, result):
    # Derive shortest distances independently using layers of reachable nodes.
    _, edges, _ = records(key)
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
    selectors = {
        x for group in change["git_selector_changes"] for x in group["packages"]
    }
    parents = {x["parent"] for x in change["dependency_changes"]}
    targets = (
        sorted(origins)
        + sorted(selectors)
        + sorted(parents - origins - selectors)
        + change[field]
    )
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


def check_redaction(raw):
    # The last two are the public synthetic branch sentinel in both encodings.
    markers = (
        b"?branch=",
        b"?ref=",
        b"?rev=",
        b"?tag=",
        b"release%2Fnext",
        b"release/next",
    )
    need(
        not any(query in raw for query in markers),
        "Git query leaked into the report",
    )


def run(a, b, *flags):
    raw = subprocess.check_output([CLI, "compare-locks", a, b, *flags])
    check_redaction(raw)
    result = json.loads(raw)
    need(result["schema"] == "zcg690.lock-review/0.3", "Unexpected report schema")
    need(
        result["upgrade_support"] == result["binary_provenance"] == "unverified",
        "Unjustified assurance",
    )
    return raw, result


def markdown(a, b, root, report):
    md = subprocess.check_output(
        [CLI, "compare-locks", a, b, "--from", root, "--format", "markdown"]
    )
    check_redaction(md)
    need(
        all(report[side + "_sha256"].encode() in md for side in ("before", "after"))
        and b"unverified" in md,
        "Incomplete Markdown",
    )
    counts = " | ".join(str(report["checksum_counts"][k]) for k in CHECKSUM_STATES)
    need(f"| {counts} |".encode() in md.splitlines(), "Incorrect Markdown checksums")
    need(
        (b"## Git branch warnings" in md) == any(report["branch_warnings"].values()),
        "Incorrect Markdown warning section",
    )
    sources = list(report["added_sources"].values()) + list(
        report["removed_sources"].values()
    )
    for entries in report["branch_warnings"].values():
        sources.extend(entries.values())
    links = []
    for group in report["same_version_origin_changes"] + report["git_selector_changes"]:
        sources.extend([group["before"], group["after"]])
        if "compare_url" in group:
            links.append(group["compare_url"])
    rendered = [
        line.split("](", 1)[1].split(")", 1)[0]
        for line in md.decode().splitlines()
        if line.startswith("- [Inspect changes on GitHub](")
    ]
    need(rendered == links, "Incorrect Markdown comparison links")
    for entry in sources:
        for key in ("url", "commit", "registry", "checksum"):
            if key in entry:
                need(entry[key].encode() in md, f"Missing {key} in Markdown")
    return md


def check_zignal(report, reach, md):
    [move] = report["same_version_origin_changes"]
    need(
        report["before_count"] == report["after_count"] == 644
        and not (report["added"] or report["removed"] or report["dependency_changes"])
        and len(move["packages"]) == 14
        and move["checksum_status"] == "git_pinned"
        and report["checksum_counts"]["unchanged"] == 629
        and report["checksum_counts"]["git_pinned"] == 14
        and report["checksum_counts"]["local"] == 1
        and move["compare_url"]
        == (
            "https://github.com/Zkignal/librustzcash/compare/"
            "9a3ffd33a8cd05be03d3fddceeeb571cb3208b61..."
            "3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f"
        )
        and b"unavailable" not in md
        and not any(report["branch_warnings"].values())
        and all(x["reachable_origin_changes"] == 14 for x in reach.values()),
        "Zignal case 01 no longer matches the documented observations",
    )
    need(md == (EXAMPLES / "zignal.md").read_bytes(), "Stale Zignal example")


def check_reviewer_example():
    a, b = (EXAMPLES / f"reviewer-{side}.lock" for side in ("before", "after"))
    root = "wallet-demo"
    for left, right in [(a, b), (b, a)]:
        _, report = run(left, right, "--from", root)
        check_changes(left, right, report)
        need(
            report["checksum_counts"]["changed"] == 1
            and report["checksum_counts"]["source_kind_changed"] == 1
            and len(report["git_selector_changes"]) == 1
            and len(report["branch_warnings"]["after" if left == a else "before"]) == 1,
            "Synthetic example lost its changed checksum or branch control",
        )
        reach = report["reachability"]
        check_paths(left, root, report, "removed", reach["before"])
        check_paths(right, root, report, "added", reach["after"])
        md = markdown(left, right, root, report)
        if left == a:
            need(
                md == (EXAMPLES / "reviewer.md").read_bytes(), "Stale reviewer example"
            )


def controls(files):
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        for file in files:
            # records() caches by path, so each control needs a distinct name.
            annotated = Path(tmp) / file.name
            annotated.write_bytes(b"# Replay control\n" + file.read_bytes())
            for second, label in [
                (file, "identical_lockfiles"),
                (annotated, "review_unmodeled_bytes"),
            ]:
                _, report = run(file, second)
                need(report["review"] == label, "Wrong file control label")
                check_changes(file, second, report)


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
        md = markdown(a, b, root, report)
        if i == 1:
            check_zignal(report, reach, md)
        need(
            digest(md) == pair["rooted_md_sha256"], f"Unexpected Markdown for case {i}"
        )
        (OUT / f"pair-{i:02}.md").write_bytes(md)
        lines.append(
            f"| {i:02} | {pair['repository']} | `{root}` | {left} | {right} | {n + m} |"
        )
    need((len(pairs), len(files), count) == (12, 19, 242), "Study totals changed")
    controls(files.values())
    check_reviewer_example()
    print("## Cargo lockfile replay\n")
    print(
        f"Both directions matched for {len(pairs)} pairs. Checked {count} shortest paths and {2 * len(files)} file controls.\n"
    )
    print(
        "The separate synthetic reviewer example passed in both directions. Both published Markdown examples matched byte for byte.\n"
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
