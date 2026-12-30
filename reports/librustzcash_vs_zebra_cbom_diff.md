# Zcash Cross-Implementation Cryptographic Drift Report (CycloneDX 1.6 CBOM)

- **Left Snapshot:** `zcash/librustzcash@8b64dad157`
- **Right Snapshot:** `ZcashFoundation/zebra@42a0218c69`
- **Pinned Negative Corpus Manifest SHA-256:** `ccf57c59e64c7d61e69496de6d2c74cee8932f8d16858c212eb576c3a15b61db`
- **Shared Exact Matches:** `20` crates · **Version Drifts:** `17` crates

## 1. Cross-Implementation Cryptographic Version Drift

| Crate | `zcash/librustzcash@8b64dad157` | `ZcashFoundation/zebra@42a0218c69` |
|---|---|---|
| `blake2b_simd` | `1.0.2` | `1.0.4` |
| `blake2s_simd` | `1.0.2` | `1.0.4` |
| `bls12_381` | `0.9.0` | `0.9.2` |
| `groth16` | `0.2.0` | `0.2.2` |
| `halo2_poseidon` | `0.2.0` | `0.2.1` |
| `halo2_proofs` | `0.4.0` | `0.4.2` |
| `pasta_curves` | `0.6.0` | `0.6.4` |
| `sapling-crypto` | `0.10.1` | `0.10.0` |
| `sha2` | `0.10.8, 0.11.3` | `0.10.9, 0.11.0` |
| `zcash_address` | `0.15.1` | `0.15.0` |
| `zcash_keys` | `0.18.1` | `0.18.0` |
| `zcash_primitives` | `0.32.1` | `0.32.0` |
| `zcash_protocol` | `0.12.1` | `0.12.0` |
| `zcash_script` | `0.7.1` | `0.7.0` |
| `zcash_transparent` | `0.13.1` | `0.13.0` |
| `zeroize` | `1.9.1` | `1.8.2` |
| `zeroize_derive` | `1.5.0` | `1.4.3` |

## 2. Duplicate Cryptographic Crate Versions Within Each `Cargo.lock`

### `zcash/librustzcash@8b64dad157`
- **`ripemd`**: `0.1.3`, `0.2.0`
- **`sha2`**: `0.10.8`, `0.11.3`
- **`sha3`**: `0.10.8`, `0.12.0`

### `ZcashFoundation/zebra@42a0218c69`
- **`ripemd`**: `0.1.3`, `0.2.0`
- **`sha2`**: `0.10.9`, `0.11.0`

## 3. Repository-Specific Cryptographic Crates

- **Only in `zcash/librustzcash` (4):** `ed25519-dalek` (3.0.0), `pczt` (0.11.0), `sha3` (0.10.8,0.12.0), `zcash_pool_migration` (0.3.0)
- **Only in `ZcashFoundation/zebra` (1):** `ed25519-zebra` (5.0.1)
