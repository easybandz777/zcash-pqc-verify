# zcash-pqc-verify

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/easybandz777/zcash-pqc-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/easybandz777/zcash-pqc-verify/actions/workflows/ci.yml)

**Standalone MIT-licensed Rust Cryptographic Bill of Materials (`zcash-cbom`), cross-implementation lockfile drift analyzer, and upstream-aligned versioned negative-corpus verifier (`zcash-pqc-kat`) for Zcash post-NU8 (`ZIP 273/274`, `ZIP 2005`, `ZIP 2006`, `ZIP 374`) and NU9 post-quantum hardening across `librustzcash` and `Zebra`.**

Built by **QUANT LAB USA INC** in support of **Zcash Community Grants `#690`** (companion forum thread: [Topic #60401](https://forum.zcashcommunity.com/t/zcash-pqc-conformance-cbom-fuzzing-suite-librustzcash-zebra-48-500/60401)).

> **Live Verified Report (No Build Required):** See **[reports/librustzcash_vs_zebra_cbom_diff.md](reports/librustzcash_vs_zebra_cbom_diff.md)** for the real transitive `Cargo.lock` cryptographic inventory, duplicate-version findings (`sha2`, `sha3`, `ripemd`), and exact `librustzcash@8b64dad157` ↔ `Zebra@42a0218c69` version drift report verified in CI.

> **Zero upstream maintenance burden & explicit scope hygiene:**
> - Runs **externally** against pinned `librustzcash` and `Zebra` `Cargo.lock` / `Cargo.toml` snapshots without requiring upstream PRs or adding CI maintenance burden to core teams.
> - Explicitly **excludes** Zebra OSS-Fuzz integration and existing NU8 PQ fuzz targets already landed in `ZcashFoundation/zebra` (`#12862`, `#12890`, `#12954`).
> - Directly implements `@anggadzatma`’s requested **versioned negative corpus** and **joint CBOM ↔ corpus provenance pinning** (`corpus_version`, `corpus_git_sha`, `corpus_manifest_sha256`, `upstream_target_commit`).

---

## Workspace Crates

| Crate | Binary | What It Does |
|---|---|---|
| `crates/zcash-cbom` | `zcash-cbom` | Scans full transitive **`Cargo.lock`** (and `Cargo.toml`) graphs across **`zcash/librustzcash@8b64dad157`** (post-`#3792 pq-transparent-pool`) and **`ZcashFoundation/zebra@42a0218c69`** (post-`#12954`). Emits **CycloneDX 1.6 CBOM JSON** with Shor/Grover/PQ-transition classification, detects **duplicate crypto crate versions inside a lockfile**, checks `zeroize`/`subtle` transitive coverage, and computes **cross-implementation drift diffs** (`zcash-cbom diff`) pinned to the negative-corpus manifest SHA-256. |
| `crates/zcash-pqc-kat` | `zcash-pqc-kat` | Replays **15 deterministic single-byte & boundary negative vectors** (`corpus/negative/manifest.json`) aligned directly with upstream `librustzcash@8b64dad157`:<br>• **`DataTypecode::PqP2sh` (`0x04`) / `PqP2shReceiver` (`33` bytes) / `PqScheme::BONSAI` (`0x01`)** (`components/zcash_address/src/kind/unified/pq.rs`)<br>• **PCZT v3 canonicality & ZIP 48 Rev 1 `2..=20` PQ threshold rules** (`pczt/src/v3.rs`: trailing data, non-canonical CompactSize varints, duplicate/unsorted map keys, present empty bundle, threshold `<2`/`>20`, and all-or-nothing PQ signature verification).<br>**Fail-closed:** CI fails if a malformed vector is accepted, if its rejection class drifts (`parse_error` ↔ `verification_or_consensus_error`), or if its SHA-256 mismatches. |

---

## Quick Start

```bash
# Run full workspace unit & integration tests
cargo test --workspace

# Replay the 15 upstream-aligned negative vectors (fail-closed)
cargo run --bin zcash-pqc-kat -- replay corpus/negative/manifest.json

# Scan full transitive Cargo.lock graphs for librustzcash & Zebra
cargo run --bin zcash-cbom -- scan-lock \
  examples/upstream_snapshots/librustzcash_8b64dad157_Cargo.lock \
  --target-repo zcash/librustzcash \
  --target-commit 8b64dad157 \
  --corpus-manifest corpus/negative/manifest.json \
  --out ./cbom_librustzcash.json

cargo run --bin zcash-cbom -- scan-lock \
  examples/upstream_snapshots/zebra_42a0218c69_Cargo.lock \
  --target-repo ZcashFoundation/zebra \
  --target-commit 42a0218c69 \
  --corpus-manifest corpus/negative/manifest.json \
  --out ./cbom_zebra.json

# Diff both CycloneDX 1.6 CBOMs into Markdown
cargo run --bin zcash-cbom -- diff \
  ./cbom_librustzcash.json \
  ./cbom_zebra.json \
  --markdown-out reports/librustzcash_vs_zebra_cbom_diff.md
```

---

## License

MIT License — see [LICENSE](LICENSE). Copyright © 2026 QUANT LAB USA INC.
