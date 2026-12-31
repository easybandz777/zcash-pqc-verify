# Cargo dependency review

**644 → 644 packages** · 0 added · 0 removed

| Same version, new origin | Same commit, new selector | Changed direct dependencies |
|---:|---:|---:|
| 14 | 0 | 0 |

Confirm the new source or checksum with the release owner. Check the build record.

**Upgrade support and shipped binary contents remain unverified.** Lockfiles can include optional, platform-specific and test dependencies.

No named or default Git branch selectors detected in either lockfile.

## Package checksums

Each matching name and version counts once. Only registry pairs have comparable checksums. Git records carry resolved commits. Local records have no source pin. No package contents were downloaded or verified.

| Registry changed | Registry unchanged | Git pinned by commit | Local | Source type changed |
|---:|---:|---:|---:|---:|
| 0 | 629 | 14 | 1 | 0 |

## Same version, changed origin

- Packages (14)  `equihash 0.3.0`, `f4jumble 0.1.2`, `pczt 0.10.0`, `zcash_address 0.14.0`, `zcash_client_backend 0.25.0`, `zcash_client_sqlite 0.23.0`, `zcash_encoding 0.5.0`, `zcash_keys 0.17.0`, `zcash_pool_migration 0.2.0`, `zcash_primitives 0.31.0`, `zcash_proofs 0.31.0`, `zcash_protocol 0.11.0`, `zcash_transparent 0.11.0`, `zip321 0.10.0`
- Before · `https://github.com/zcash/librustzcash` · exact commit · resolved `9a3ffd33a8cd05be03d3fddceeeb571cb3208b61`
- After · `https://github.com/Zkignal/librustzcash` · exact commit · resolved `3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f`
- Package checksum · **not applicable · Git pinned by commit**
- [Inspect changes on GitHub](https://github.com/Zkignal/librustzcash/compare/9a3ffd33a8cd05be03d3fddceeeb571cb3208b61...3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f) · from the merge base to the new commit. Shared history is unverified.

## Paths from the selected package

### Before · `libzcashlc 3.0.0-zignal.1`

14 of 14 changed packages reachable in this lockfile, including 14 with changed origins. Showing 14 shortest paths.

- `libzcashlc 3.0.0-zignal.1` → `zcash_primitives 0.31.0` → `equihash 0.3.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_address 0.14.0` → `f4jumble 0.1.2`
- `libzcashlc 3.0.0-zignal.1` → `pczt 0.10.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_address 0.14.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_backend 0.25.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_sqlite 0.23.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_address 0.14.0` → `zcash_encoding 0.5.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_keys 0.17.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_sqlite 0.23.0` → `zcash_pool_migration 0.2.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_primitives 0.31.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_proofs 0.31.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_protocol 0.11.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_transparent 0.11.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_backend 0.25.0` → `zip321 0.10.0`

### After · `libzcashlc 3.0.0-zignal.1`

14 of 14 changed packages reachable in this lockfile, including 14 with changed origins. Showing 14 shortest paths.

- `libzcashlc 3.0.0-zignal.1` → `zcash_primitives 0.31.0` → `equihash 0.3.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_address 0.14.0` → `f4jumble 0.1.2`
- `libzcashlc 3.0.0-zignal.1` → `pczt 0.10.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_address 0.14.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_backend 0.25.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_sqlite 0.23.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_address 0.14.0` → `zcash_encoding 0.5.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_keys 0.17.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_sqlite 0.23.0` → `zcash_pool_migration 0.2.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_primitives 0.31.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_proofs 0.31.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_protocol 0.11.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_transparent 0.11.0`
- `libzcashlc 3.0.0-zignal.1` → `zcash_client_backend 0.25.0` → `zip321 0.10.0`

## Input record

- Before SHA-256  `6935ec3dbad5720de5a5b5e1ca37111149e28ef5a23da59f69a84a8dd92705d1`
- After SHA-256  `ef41ceeca1913f8cbaf06c0da564b633ef5c7f9cb2be63dd6e16a5343bfc6f75`
- Local records without a source pin  1 → 1
