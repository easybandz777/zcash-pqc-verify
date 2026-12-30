# Rust source hygiene inventory

[librustzcash at `8b64dad157`](https://github.com/zcash/librustzcash/tree/8b64dad157d4119c081f944128f9b2882e03abbf)

This informational inventory selects structs and enums by name or documentation. A mention of a seed or key can select public metadata, tests and error types. A reviewer must establish which values actually contain sensitive data.

| Crate | Rust files | Name matches | Doc-only matches | Explicit unsafe blocks |
|---|---:|---:|---:|---:|
| `zcash_keys` | 17 | 12 | 25 | 0 |
| `zcash_transparent` | 20 | 2 | 7 | 0 |
| `pczt` | 40 | 1 | 4 | 0 |

## Direct syntax evidence

The table lists candidates with a drop marker, an explicit drop-time zeroize call, a direct `Zeroizing` field or a formatter that emits only string literals. A marker does not demonstrate coverage of every field. A wrapper can erase data even when the outer type has no marker.

| Declaration | Observed syntax |
|---|---|
| [`zcash_keys::keys::transparent::Key`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L104) | `ZeroizeOnDrop` |
| [`zcash_keys::keys::transparent::AccountPrivKey`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L685) | literal-only `Debug` |
| [`zcash_keys::keys::transparent::AccountPubKey`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L793) | literal-only `Debug` |
| [`zcash_keys::keys::transparent::ExternalIvk`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L1046) | literal-only `Debug` |
| [`zcash_keys::keys::transparent::InternalIvk`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L1080) | literal-only `Debug` |
| [`zcash_keys::keys::transparent::EphemeralIvk`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L1111) | literal-only `Debug` |
| [`zcash_keys::keys::transparent::InternalOvk`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L1134) | literal-only `Debug` |
| [`zcash_keys::keys::transparent::ExternalOvk`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys/transparent.rs#L1150) | literal-only `Debug` |
| [`zcash_keys::keys::OutgoingViewingKey`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_keys/src/keys.rs#L1117) | literal-only `Debug` |
| [`zcash_transparent::bundle::pq::bonsai::SigningSecret`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/zcash_transparent/src/bundle/pq/bonsai.rs#L285) | `Zeroizing` field |
| [`pczt::common::SecretKeyBytes`](https://github.com/zcash/librustzcash/blob/8b64dad157d4119c081f944128f9b2882e03abbf/pczt/src/common.rs#L584) | `ZeroizeOnDrop`, `Drop` calls `zeroize` on self or a field, literal-only `Debug` |

## Manual review

Counts overlap. First confirm the type's role. For sensitive fields, check ownership and erasure in wrappers, comparison behavior and formatter output.

| Review question | Candidates |
|---|---:|
| Does a wrapper or another implementation handle erasure? | 49 |
| Does explicit `Zeroize` run on drop? | 0 |
| Is derived equality appropriate where no `ConstantTimeEq` was seen? | 23 |
| Is derived `Debug` appropriate for the fields? | 28 |
| What does the custom formatter include? | 8 |

## Scope

The scanner parses source with `syn`, including test code and conditional branches. It matches trait names and ordinary module paths without expanding macros, resolving aliases, selecting features or tracing data flow. A custom formatter that reads a field requires review even when that field is public or redacted. The counts do not establish leakage, timing behavior or exploitability.

Run `python3 scripts/reports.py` to reproduce this report and inspect per-type locations, derives and review tags in `target/reports/<crate>.json`.
