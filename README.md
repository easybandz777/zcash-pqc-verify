# zcash-pqc-verify

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/easybandz777/zcash-pqc-verify/actions/workflows/ci.yml/badge.svg)](https://github.com/easybandz777/zcash-pqc-verify/actions/workflows/ci.yml)

**Standalone MIT-licensed Rust Cryptographic Bill of Materials (`zcash-cbom`) and versioned negative-corpus conformance prototype (`zcash-pqc-kat`) for Zcash post-NU8 (`ZIP 273/274`, `ZIP 2005`, `ZIP 2006`) and NU9 post-quantum hardening across `librustzcash` and `Zebra`.**

Built by **QUANT LAB USA INC** as an early working prototype supporting **Zcash Community Grants `#690`** (companion forum thread: [Topic #60401](https://forum.zcashcommunity.com/t/zcash-pqc-conformance-cbom-fuzzing-suite-librustzcash-zebra-48-500/60401)).

> **Zero upstream maintenance burden & explicit scope hygiene:**
> - This repository runs **externally** against pinned `librustzcash` and `Zebra` snapshots without requiring upstream PRs or adding CI maintenance burden to core teams.
> - Explicitly **excludes** Zebra OSS-Fuzz integration and existing NU8 PQ fuzz targets already landed in `ZcashFoundation/zebra` (`#12862`, `#12890`, `#12954`).
> - Directly implements the community-requested **versioned negative corpus** and **joint CBOM ↔ corpus provenance pinning** (`corpus_version`, `corpus_git_sha`, `corpus_manifest_sha256`, `upstream_target_commit`).

---

## Workspace Crates

| Crate | Binary | Purpose |
|---|---|---|
| `crates/zcash-cbom` | `zcash-cbom` | Scans `Cargo.toml` workspace/crate manifests (tested on pinned `zcash/librustzcash@8b64dad157` post-`#3792 pq-transparent-pool` and `ZcashFoundation/zebra@42a0218c69`), emits **CycloneDX 1.6 CBOM JSON** with Shor/Grover/PQ-readiness classification, checks `zeroize`/`subtle` dependency hygiene, and pins the negative-corpus manifest SHA-256 in top-level provenance metadata. |
| `crates/zcash-pqc-kat` | `zcash-pqc-kat` | Replays a first-class **versioned negative corpus** (`corpus/negative/manifest.json`) targeting length prefixes, tag bytes, domain separators, truncation, trailing bytes, and version framing. **Fail-closed:** CI fails if any malformed vector is accepted, if its rejection class silently drifts (`parse_error` ↔ `verification_or_consensus_error`), or if any fixture's SHA-256 digest mismatches. |

---

## Quick Start

```bash
# Run full workspace unit & integration tests
cargo test --workspace

# Replay the versioned negative corpus (exits 0 only if every vector rejects with its exact expected class)
cargo run --bin zcash-pqc-kat -- replay corpus/negative/manifest.json

# Generate a CycloneDX 1.6 CBOM pinned to librustzcash@8b64dad157 + the negative corpus manifest SHA-256
cargo run --bin zcash-cbom -- scan \
  examples/upstream_snapshots/librustzcash_8b64dad157_Cargo.toml \
  --target-repo zcash/librustzcash \
  --target-commit 8b64dad157 \
  --corpus-manifest corpus/negative/manifest.json \
  --out ./cbom_librustzcash.json

# Generate a CycloneDX 1.6 CBOM pinned to zebra@42a0218c69
cargo run --bin zcash-cbom -- scan \
  examples/upstream_snapshots/zebra_42a0218c69_Cargo.toml \
  --target-repo ZcashFoundation/zebra \
  --target-commit 42a0218c69 \
  --corpus-manifest corpus/negative/manifest.json \
  --out ./cbom_zebra.json
```

---

## Joint CBOM ↔ Corpus Provenance Metadata

Every CycloneDX 1.6 CBOM emitted by `zcash-cbom` binds its cryptographic inventory snapshot to the exact negative-corpus revision that validated it:

- `zcash:upstream_target_repo` (e.g., `zcash/librustzcash`)
- `zcash:upstream_target_commit` (e.g., `8b64dad157`)
- `zcash:corpus_version` (e.g., `0.1.0-proto`)
- `zcash:corpus_git_sha`
- `zcash:corpus_manifest_sha256` (exact FIPS 180-4 SHA-256 of `corpus/negative/manifest.json`)

---

## License

MIT License — see [LICENSE](LICENSE). Copyright © 2026 QUANT LAB USA INC.
