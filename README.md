# zcash-pqc-verify

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/easybandz777/zcash-pqc-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/easybandz777/zcash-pqc-verify/actions/workflows/ci.yml)

**v0.3.0-proto** checks Zcash codec behavior, inventories Rust source and compares cryptographic dependencies in two pinned Cargo lockfiles. QUANT LAB USA INC maintains this standalone MIT project in support of Zcash Community Grants #690 ([forum topic 60401](https://forum.zcashcommunity.com/t/zcash-pqc-conformance-cbom-fuzzing-suite-librustzcash-zebra-48-500/60401)).

**Committee review** · [One-page brief](output/pdf/zcg-690-review.pdf) · [Offline evidence viewer](reports/review.html) · [Machine-readable observations and hashes](reports/evidence.json)

**Draft wallet review** · [Which files changed when 14 packages moved to a fork?](examples/lock-review/FORK.md) Follow a real dependency change from a public wallet lockfile to the files behind it. Open [Review.html](Review.html) locally for the offline walkthrough, or reproduce the case with Python, Git and curl. This work is separate from the tagged release.

Four negative cases decode successfully. Two then fail the ZIP 48 threshold check. The other two carry unknown scheme bytes preserved by design and fail a local payment rule. A test that required universal parser rejection would report all four incorrectly. The wire suite checks where each decision happens.

Open the PDF directly on GitHub or save the HTML file and open it locally. The viewer uses native disclosure controls, has no scripts or external assets, and includes per-case commands and direct links to the pinned source.

- [Dependency paths and version drift](reports/librustzcash_vs_zebra_cbom_diff.md) shows **20 matching version sets and 17 differing sets** among shared classified crates.
- [Source hygiene inventory](reports/librustzcash_hygiene_audit.md) covers **77 Rust files** in `zcash_keys`, `zcash_transparent` and `pczt`. It lists direct evidence and review questions.
- [Versioned corpus](corpus/negative/manifest.json) contains **14 wire cases and 15 offline model cases**. Each entry has a SHA-256 digest, upstream reference, expected outcome and single-case command.

## Reproduce the checks

Use stable Rust with rustfmt and Clippy. The workspace declares Rust 1.92 to match [the pinned upstream workspace](https://github.com/zcash/librustzcash/tree/8b64dad157d4119c081f944128f9b2882e03abbf). The first build needs Git and network access. Run these commands from the repository root.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --locked -p zcash-pqc-kat-upstream -- replay corpus/negative/manifest.json
cargo run --offline --locked -p zcash-pqc-kat -- replay corpus/negative/manifest.json
```

To validate the CBOMs and compare the six tracked outputs, use Python 3.11 or later, Git, curl, cmp and diff.

```sh
python3 -m venv target/reports-venv
target/reports-venv/bin/python -m pip install -r scripts/requirements.txt
target/reports-venv/bin/python scripts/reports.py
```

[The script](scripts/reports.py) fetches a shallow detached checkout into `target/librustzcash`, verifies its full commit and compares its lockfile with the snapshot. It caches the digest-pinned [official CycloneDX 1.6 schema](https://cyclonedx.org/schema/bom-1.6.schema.json) in `target/reports/`. It validates both JSON documents, independently checks every dependency edge, compares repeated CBOMs byte for byte, and compares the manifest, Markdown reports, recorded evidence, offline viewer and PDF with the tracked files. PDF metadata uses the pinned upstream commit time for reproducibility. Pass `--write` to regenerate tracked outputs after an intentional change.

## What the codec checks establish

The upstream package uses Git revision `8b64dad157` for `zcash_address`, `f4jumble`, `pczt` and `zcash_transparent`. The separate `zcash_note_encryption` package uses the upstream lockfile's registry version `0.5.1` for a ciphertext size check.

| Wire cases | Expected result at the pin |
|---|---|
| 32- and 34-byte receivers, short F4Jumble input, incorrect inner HRP padding | Both address APIs reject. The detailed decoder reports `InvalidEncoding` with the expected reason. |
| Two PqP2sh receivers | `DuplicateTypecode(PQ_P2SH)` |
| Scheme bytes 0 and 2 | Both APIs preserve the byte. A local NU8 payment rule classifies these after decoding. The Bonsai byte 1 round-trips as a positive control. |
| Extra byte after a v3 PCZT | `Pczt::parse` returns `TrailingData`. |
| Overlong varint, repeated or unsorted proprietary keys, present empty transparent bundle | `Pczt::parse` returns `NonCanonical`. The [v3 encoding](https://github.com/zcash/librustzcash/blob/8b64dad157/pczt/src/v3.rs) uses Postcard varints. CompactSize belongs to the address TLV and the local model. |
| One or 21 threshold keys | The canonical PCZT parses. The [ZIP 48 body parser](https://github.com/zcash/librustzcash/blob/8b64dad157/zcash_transparent/src/bundle/pq/threshold.rs) returns `KeyCount(1)` or `KeyCount(21)`. |

The complete replay checks the manifest against the fixed catalog and fails on unexpected acceptance, stage, class or error variant. The broader class `verification_or_consensus_error` includes the two post-decode checks above. The suite does not execute consensus, validate signatures or run a spend finalizer.

The lightweight `zcash-pqc-kat` command checks the 15 original model cases and reports deferred wire cases separately. Those models use raw TLVs and a simplified map with a synthetic integrity tag. Their upstream error pattern is explicitly marked `not_applicable:offline_model`. Use `generate-reference` for a model-only file and the upstream command for the complete manifest.

```sh
cargo run --locked -p zcash-pqc-kat-upstream -- generate target/manifest.json
cargo run --locked -p zcash-pqc-kat-upstream -- replay target/manifest.json --only wire-pczt-trailing
cargo run --locked -p zcash-pqc-kat-upstream -- replay target/manifest.json --out target/replay.json
```

## Review changes between two Cargo.lock files

**Draft feature on this branch.** [Open the Zignal comparison](examples/lock-review/zignal.md) to see 14 packages that changed repositories without changing version. [Open a synthetic review](examples/lock-review/reviewer.md) to see a changed package checksum, a move from crates.io to Git and a branch warning at an unchanged commit.

[Check the source records](examples/lock-review/REVIEW.md) or reproduce [12 pinned comparisons](examples/lock-review/pins.json) across six projects. The replay checks 38 file controls, 242 shortest paths and the exact bytes of the JSON and Markdown reports.

Run the [synthetic wallet example](examples/lock-review/README.md) from this checkout. The command reads local files without invoking Cargo or building their projects.

```sh
cargo run --locked -p zcash-cbom -- compare-locks \
  examples/lock-review/before.lock examples/lock-review/after.lock \
  --from wallet-demo --format markdown
```

Omit `--format` for deterministic JSON. [Report format 0.3](examples/lock-review/README.md#reading-the-json) separates Git selectors from resolved commits and distinguishes registry checksums, Git pins, local records and changes in source type. A link opens the GitHub comparison when two Git commits differ. The report groups resolved source changes at the same name and version, lists packages entering and leaving, and compares direct dependencies of retained packages. The review label highlights the first applicable category. All arrays remain available. When only unmodeled bytes differ, inspect the raw Git diff.

- Optional `--from` accepts a unique package name or quoted `'name version'` in both files. It adds whole-graph reachability counts for the changed packages present on each side and up to 16 example shortest paths per side, prioritizing changed origins. A parent with multiple changes counts once. This does not filter the report or resolve active features.
- Supported inputs are a subset of Cargo lockfiles v3 and v4 up to 8 MiB each. Name and version pairs must be unique. Supported sources are crates.io with a checksum, pinned HTTPS GitHub repositories and records with no explicit source. Named and default branches get separate warnings even in identical files. Reports omit raw Git queries. Local file contents are unknown.
- Exit 0 means the comparison was written. Invalid arguments or unsupported input return 2. A write error returns 1. No result certifies compatibility or binary contents. Output includes dependency names, repository identifiers and revisions. Review before sharing.

## Inspect the CBOMs

| Snapshot | Packages | Lockfile edges | Classified names | Classified entries | Duplicate names |
|---|---:|---:|---:|---:|---:|
| `zcash/librustzcash@8b64dad157` | 734 | 2,787 | 41 | 44 | 3 |
| `ZcashFoundation/zebra@42a0218c69` | 723 | 2,538 | 38 | 40 | 2 |

The full graphs include intermediate libraries and link the metadata root to packages without a source. The table excludes these synthetic root edges. Lockfiles can include development and optional dependencies. To inspect a single snapshot, run the following command.

```sh
cargo run --locked -p zcash-cbom -- scan-lock \
  examples/upstream_snapshots/librustzcash_8b64dad157_Cargo.lock \
  --target-repo zcash/librustzcash --target-commit 8b64dad157 \
  --corpus-manifest corpus/negative/manifest.json \
  --corpus-git-sha "$(git hash-object corpus/negative/manifest.json)" \
  --out target/reports/cbom_librustzcash.json
```

The report script emits both CBOMs. To compare them again, run the following command.

```sh
cargo run --locked -p zcash-cbom -- diff \
  target/reports/cbom_librustzcash.json target/reports/cbom_zebra.json \
  --markdown-out target/reports/drift.md
```

Serial numbers use UUIDv5 over repository, revision and input SHA-256. The corpus Git ID is the manifest's blob ID. Supplying `--timestamp <RFC3339>` records an explicit instant. The default omits time. Use `scan` for direct Cargo.toml declarations without resolved edges.

Numeric levels describe named example profiles, including the [NIST reference categories](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/evaluation-criteria/security-%28evaluation-criteria%29) for AES-128 and SHA-256/SHA3-256. Category zero marks the inventory's Shor-affected profiles. Unspecified levels are omitted. Cargo metadata cannot establish which parameter set runs, certify a crate or inventory actual key material. Protocol and hygiene libraries retain their role properties.

## Review Rust source

```sh
cargo run --locked -p zcash-cbom -- audit-source target/librustzcash/pczt/src \
  --out target/reports/pczt.json
```

The `syn` visitor selected 15 declarations by name and another 36 by documentation, including error types and public metadata. It saw no explicit unsafe blocks in the three source trees. The report covers syntax before macro expansion or feature selection. Trait aliases, wrapper behavior, control flow and timing require manual review.

## Scope and disclosure

[Four external round-trip templates](fuzz-templates/README.md) await maintainer confirmation on [librustzcash#3339](https://github.com/zcash/librustzcash/issues/3339). CI type-checks them without running fuzz campaigns. Zebra OSS-Fuzz integration and the Zebra NU8 PQ targets in #12862, #12890 and #12954 remain outside this project.

Keep work in this repository. Do not open unsolicited upstream contributions. Stop on any real security finding, keep details only in the ignored `local_security_triage.md`, and follow [SECURITY.md](SECURITY.md) for private disclosure. See [CONTRIBUTING.md](CONTRIBUTING.md) for AI disclosure and human review requirements.

[MIT License](LICENSE) · Copyright © 2026 QUANT LAB USA INC.
