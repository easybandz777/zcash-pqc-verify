"""Generate, validate and compare the release artifacts from the repository root."""

import argparse
import hashlib
import json
import os
import subprocess
import tomllib
import uuid
from pathlib import Path

from brief import render_brief
from jsonschema import Draft7Validator, FormatChecker
from review import render_review

PIN = "8b64dad157d4119c081f944128f9b2882e03abbf"
ZEBRA_PIN = "42a0218c6989c665aa28cce9c634e9777cbb8bc8"
UPSTREAM = Path("target/librustzcash")
OUT = Path("target/reports")
SCHEMA = OUT / "bom-1.6.schema.json"
SCHEMA_SHA256 = "1ebcb88a2c845ecb6ff7bee7aeabdff9422cb0347f3d6875b241bd444b7e098f"
MANIFEST = Path("corpus/negative/manifest.json")
MODEL_MANIFEST = Path("corpus/model/manifest.json")
CRATES = ["zcash_keys", "zcash_transparent", "pczt"]
SNAPSHOTS = [("zcash/librustzcash", PIN), ("ZcashFoundation/zebra", ZEBRA_PIN)]


def run(*args):
    subprocess.run(args, check=True)


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pinned_sources():
    if not UPSTREAM.exists():
        run("git", "init", "-q", UPSTREAM)
        run("git", "-C", UPSTREAM, "fetch", "--depth=1", "https://github.com/zcash/librustzcash", PIN)
        run("git", "-C", UPSTREAM, "checkout", "-q", "--detach", "FETCH_HEAD")
    require(output("git", "-C", UPSTREAM, "rev-parse", "HEAD") == PIN, f"Expected {PIN} in {UPSTREAM}")
    require(
        not output(
            "git",
            "-C",
            UPSTREAM,
            "status",
            "--porcelain",
            "--ignored",
            "--",
            *[f"{c}/src" for c in CRATES],
            "Cargo.lock",
        ),
        "Pinned source tree has local changes",
    )
    run("cmp", UPSTREAM / "Cargo.lock", lock_path(*SNAPSHOTS[0]))


def lock_path(repo, rev):
    return Path("examples/upstream_snapshots") / f"{repo.split('/')[1]}_{rev[:10]}_Cargo.lock"


def validator():
    if not SCHEMA.exists():
        run(
            "curl",
            "-fsSL",
            "--retry",
            "3",
            "https://cyclonedx.org/schema/bom-1.6.schema.json",
            "-o",
            SCHEMA,
        )
    require(digest(SCHEMA) == SCHEMA_SHA256, "CycloneDX schema changed. Review before repinning.")
    return Draft7Validator(json.loads(SCHEMA.read_bytes()), format_checker=FormatChecker())


def validate(path, lock, repo, rev, schema):
    bom = json.loads(path.read_bytes())
    schema.validate(bom)
    require(
        bom["$schema"] == "http://cyclonedx.org/schema/bom-1.6.schema.json"
        and bom["specVersion"] == "1.6",
        "Expected CycloneDX 1.6",
    )
    identity = f"{repo}@{rev}:{digest(lock)}"
    require(
        bom["serialNumber"] == uuid.uuid5(uuid.NAMESPACE_URL, identity).urn,
        "Serial does not bind the target revision and lockfile",
    )
    metadata = bom["metadata"]
    props = {p["name"]: p["value"] for p in metadata["properties"]}
    require(
        props["zcash:corpus_manifest_sha256"] == digest(OUT / MANIFEST.name)
        and props["zcash:source_sha256"] == digest(lock),
        "Provenance mismatch",
    )
    require("timestamp" not in metadata, "Unexpected time-dependent metadata")
    components = bom["components"]
    root = metadata["component"]["bom-ref"]
    refs = {c["bom-ref"] for c in components} | {root}
    graph = {d["ref"]: set(d["dependsOn"]) for d in bom["dependencies"]}
    require(
        len(refs) == len(components) + 1 == len(bom["dependencies"]) and refs == graph.keys(),
        "Duplicate or missing component references",
    )
    for c in components:
        if c["type"] == "cryptographic-asset":
            crypto = c["cryptoProperties"]
            require(
                crypto["assetType"] == "algorithm" and crypto["algorithmProperties"]["primitive"],
                "Missing algorithm description",
            )
    # The two snapshots have no same-version source collisions. Independently
    # check every edge using the name/version syntax of these lockfiles.
    packages = tomllib.loads(lock.read_text())["package"]
    names = {}
    local = set()
    for pkg in packages:
        name, version = pkg["name"], pkg["version"]
        ref = f"pkg:cargo/{name}@{version}"
        names.setdefault(name, set()).add(ref)
        names.setdefault(f"{name} {version}", set()).add(ref)
        if "source" not in pkg:
            local.add(ref)
    require(len(components) == len(packages) and graph[root] == local, "Local roots differ")
    for pkg in packages:
        ref = f"pkg:cargo/{pkg['name']}@{pkg['version']}"
        deps = pkg.get("dependencies", [])
        require(all(len(names[d]) == 1 for d in deps), f"Ambiguous snapshot edge under {ref}")
        require(graph[ref] == set().union(*(names[d] for d in deps)), f"Edges differ for {ref}")
    edges = sum(len(graph[r]) for r in graph if r != root)
    print(f"{repo} verified {len(components)} packages and {edges} lockfile edges")
    return {
        "name": repo.split("/")[1],
        "commit": rev,
        "packages": len(components),
        "edges": edges,
        "serial": bom["serialNumber"],
    }


def cargo(package, *args):
    run("cargo", "run", "--quiet", "--locked", "-p", package, "--", *args)


def inventory():
    lines = [
        "# Rust source hygiene inventory",
        "",
        f"[librustzcash at `{PIN[:10]}`](https://github.com/zcash/librustzcash/tree/{PIN})",
        "",
        (
            "This informational inventory selects structs and enums by name or documentation. "
            "A mention of a seed or key can select public metadata, tests and error types. "
            "A reviewer must establish which values actually contain sensitive data."
        ),
        "",
        "| Crate | Rust files | Name matches | Doc-only matches | Explicit unsafe blocks |",
        "|---|---:|---:|---:|---:|",
    ]
    rows = []
    blocks = []
    for crate in CRATES:
        report = OUT / f"{crate}.json"
        cargo("zcash-cbom", "audit-source", UPSTREAM / crate / "src", "--out", report)
        data = json.loads(report.read_bytes())
        matches = data["candidates"]
        docs = sum(c["matched_by"] == "documentation" for c in matches)
        lines.append(
            f"| `{crate}` | {data['rust_files']} | {len(matches) - docs} | {docs} | "
            f"{data['unsafe_block_count']} |"
        )
        blocks.extend(f"- `{crate}/src/{s['file']}:{s['line']}`" for s in data["unsafe_blocks"])
        rows.extend((crate, c) for c in matches)

    lines.extend(
        [
            "",
            "## Direct syntax evidence",
            "",
            (
                "The table lists candidates with a drop marker, an explicit drop-time "
                "zeroize call, a direct `Zeroizing` field or a formatter that emits only "
                "string literals. A marker does not demonstrate coverage of every field. "
                "A wrapper can erase data even when the outer type has no marker."
            ),
            "",
            "| Declaration | Observed syntax |",
            "|---|---|",
        ]
    )
    for crate, candidate in rows:
        ev = candidate["evidence"]
        facts = [
            label
            for key, label in [
                ("zeroize_on_drop", "`ZeroizeOnDrop`"),
                ("drop_calls_zeroize", "`Drop` calls `zeroize` on self or a field"),
                ("zeroizing_field", "`Zeroizing` field"),
                ("literal_only_debug", "literal-only `Debug`"),
            ]
            if ev[key]
        ]
        if facts:
            loc = candidate["location"]
            link = f"https://github.com/zcash/librustzcash/blob/{PIN}/{crate}/src/{loc['file']}#L{loc['line']}"
            lines.append(f"| [`{crate}::{candidate['name']}`]({link}) | {', '.join(facts)} |")
    lines.extend(
        [
            "",
            "## Manual review",
            "",
            (
                "Counts overlap. First confirm the type's role. For sensitive fields, check "
                "ownership and erasure in wrappers, comparison behavior and formatter output."
            ),
            "",
            "| Review question | Candidates |",
            "|---|---:|",
        ]
    )
    for label, key in [
        ("Does a wrapper or another implementation handle erasure?", "check_erasure"),
        ("Does explicit `Zeroize` run on drop?", "confirm_drop"),
        ("Is derived equality appropriate where no `ConstantTimeEq` was seen?", "derived_equality"),
        ("Is derived `Debug` appropriate for the fields?", "derived_debug"),
        ("What does the custom formatter include?", "inspect_formatter"),
    ]:
        count = sum(key in c["review"] for _, c in rows)
        lines.append(f"| {label} | {count} |")
    lines.extend(
        [
            "",
            "## Scope",
            "",
            (
                "The scanner parses source with `syn`, including test code and conditional branches. "
                "It matches trait names and ordinary module paths without expanding macros, resolving "
                "aliases, selecting features or tracing data flow. A custom formatter that reads a "
                "field requires review even when that field is public or redacted. The counts do "
                "not establish leakage, timing behavior or exploitability."
            ),
            "",
            (
                "Run `python3 scripts/reports.py` to reproduce this report and inspect per-type "
                "locations, derives and review tags in `target/reports/<crate>.json`."
            ),
        ]
    )
    if blocks:
        lines.extend(["", "## Explicit unsafe blocks", "", *blocks])
    (OUT / "librustzcash_hygiene_audit.md").write_text("\n".join(lines) + "\n")


def build_review(manifest, graphs, boms):
    catalog = json.loads(manifest.read_bytes())
    replay = json.loads((OUT / "replay.json").read_bytes())
    diff = json.loads(
        output("cargo", "run", "--quiet", "--locked", "-p", "zcash-cbom", "--", "diff", *boms)
    )
    audits = {c: json.loads((OUT / f"{c}.json").read_bytes()) for c in CRATES}
    cases = {v["vector_id"]: v for v in catalog["vectors"]}
    wire = replay["wire_observations"]
    require(
        replay["manifest_sha256"] == digest(manifest)
        and replay["upstream_commit"] == PIN
        and len(cases) == len(wire)
        and len({w["vector_id"] for w in wire}) == len(wire),
        "Incomplete replay evidence",
    )
    for record in wire:
        case = cases[record["vector_id"]]
        require(
            record["observed_class"] == case["expected_rejection_class"]
            and record["upstream_result"] == case["upstream_result"]
            and record["local_policy_result"] == case["local_policy_result"]
            and record["input_sha256"] == case["sha256"],
            "Wire observation mismatch",
        )
    model_catalog = json.loads((OUT / "model_manifest.json").read_bytes())
    counts = {
        "wire": len(wire),
        "offline": len(model_catalog["vectors"]),
        "parse": sum(r["observed_class"] == "container_decode_error" for r in wire),
        "policy": sum(r["observed_class"] == "local_policy_error" for r in wire),
        "threshold": sum(r["observed_class"] == "body_parse_error" for r in wire),
    }
    require(
        (counts["parse"], counts["policy"], counts["threshold"]) == (10, 2, 2),
        "Review the brief before changing the reported case breakdown",
    )
    totals = {
        "files": sum(a["rust_files"] for a in audits.values()),
        "candidates": sum(len(a["candidates"]) for a in audits.values()),
        "unsafe_blocks": sum(a["unsafe_block_count"] for a in audits.values()),
    }
    example = next(c for c in audits["pczt"]["candidates"] if c["name"] == "common::SecretKeyBytes")
    require(
        all(
            example["evidence"][k]
            for k in ("zeroize_on_drop", "drop_calls_zeroize", "literal_only_debug")
        ),
        "Source example changed",
    )
    for graph, side in zip(graphs, ["left", "right"], strict=True):
        graph["duplicates"] = [d["name"] for d in diff[side + "_duplicates"]]
    paths = sorted(p for p in diff["left_paths"] if " → sha3@" in p)
    require(len(paths) == 2, "Review SHA-3 example")
    inputs = [
        manifest,
        SCHEMA,
        *boms,
        *(OUT / f"{c}.json" for c in CRATES),
        *(lock_path(*s) for s in SNAPSHOTS),
        Path("Cargo.lock"),
    ]
    evidence = {
        "schema": "zcash.pqc.evidence/1",
        "version": catalog["corpus_version"],
        "librustzcash": PIN,
        "codec": counts,
        "wire_observations": wire,
        "graphs": graphs,
        "same": diff["shared_exact_match"],
        "drift": len(diff["version_drifts"]),
        "sha3_paths": paths,
        "inventory": totals,
        "sha256": {p.name: digest(p) for p in inputs},
    }
    (OUT / "evidence.json").write_text(json.dumps(evidence, ensure_ascii=False, indent=2) + "\n")
    # The upstream commit timestamp fixes the PDF metadata across reruns.
    os.environ["SOURCE_DATE_EPOCH"] = output("git", "-C", UPSTREAM, "show", "-s", "--format=%ct", "HEAD")
    render_brief(OUT / "zcg-690-review.pdf", evidence)
    render_review(OUT / "review.html", evidence, cases, diff, audits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="update tracked outputs after validation")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True, parents=True)
    pinned_sources()
    schema = validator()
    manifest = OUT / MANIFEST.name
    model_manifest = OUT / "model_manifest.json"
    cargo("zcash-pqc-kat-upstream", "generate", manifest)
    cargo("zcash-pqc-kat-upstream", "replay", manifest, "--out", OUT / "replay.json")
    cargo("zcash-pqc-kat", "generate-reference", model_manifest)
    cargo("zcash-pqc-kat", "replay", model_manifest)
    blob = output("git", "hash-object", manifest)
    boms, graphs = [], []
    for repo, rev in SNAPSHOTS:
        path = OUT / f"cbom_{repo.split('/')[1]}.json"
        lock = lock_path(repo, rev)
        command = (
            "zcash-cbom",
            "scan-lock",
            lock,
            "--target-repo",
            repo,
            "--target-commit",
            rev,
            "--corpus-manifest",
            manifest,
            "--corpus-git-sha",
            blob,
        )
        cargo(*command, "--out", path)
        graphs.append(validate(path, lock, repo, rev, schema))
        cargo(*command, "--out", OUT / "repeat.json")
        run("cmp", path, OUT / "repeat.json")
        boms.append(path)
    drift = "librustzcash_vs_zebra_cbom_diff.md"
    cargo("zcash-cbom", "diff", *boms, "--markdown-out", OUT / drift)
    inventory()
    build_review(manifest, graphs, boms)
    for dest, generated in [
        (MANIFEST, OUT / MANIFEST.name),
        (MODEL_MANIFEST, model_manifest),
        (Path("reports") / drift, OUT / drift),
        (Path("reports/librustzcash_hygiene_audit.md"), OUT / "librustzcash_hygiene_audit.md"),
        (Path("reports/evidence.json"), OUT / "evidence.json"),
        (Path("reports/review.html"), OUT / "review.html"),
        (Path("output/pdf/zcg-690-review.pdf"), OUT / "zcg-690-review.pdf"),
    ]:
        if args.write:
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(generated.read_bytes())
        if dest.suffix == ".pdf":
            run("cmp", dest, generated)
        else:
            run("diff", "-u", dest, generated)


if __name__ == "__main__":
    main()
