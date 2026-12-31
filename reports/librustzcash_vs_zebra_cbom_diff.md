# Lockfile version differences for selected crates (CycloneDX 1.6 CBOM)

Compared `zcash/librustzcash@8b64dad157d4119c081f944128f9b2882e03abbf` with `ZcashFoundation/zebra@42a0218c6989c665aa28cce9c634e9777cbb8bc8`. Among shared classified crates, **20** have identical version sets and **17** differ.

The pinned corpus has SHA-256 `c8a0864dcf1730349b935333ecbf504fc7bdf0aaf30c47c423b4f0818b36aedc`.

## 1. Lockfile version differences for selected crates

| Crate | `zcash/librustzcash@8b64dad157d4119c081f944128f9b2882e03abbf` | `ZcashFoundation/zebra@42a0218c6989c665aa28cce9c634e9777cbb8bc8` |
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

## 2. Duplicate versions and dependency paths

Each line shows a shortest Cargo.lock path from a local package to one duplicate version. Paths stop at other local packages, which have their own entries. Lockfiles include optional and development dependencies. Runtime use requires separate confirmation.

### `zcash/librustzcash@8b64dad157d4119c081f944128f9b2882e03abbf`

#### `ripemd@0.1.3`

- `pczt@0.11.0 → ripemd@0.1.3`
- `zcash_client_backend@0.26.0 → zcash_script@0.7.1 → ripemd@0.1.3`
- `zcash_client_sqlite@0.24.0 → zcash_script@0.7.1 → ripemd@0.1.3`
- `zcash_keys@0.18.1 → zcash_script@0.7.1 → ripemd@0.1.3`
- `zcash_primitives@0.32.1 → zcash_script@0.7.1 → ripemd@0.1.3`
- `zcash_transparent@0.13.1 → ripemd@0.1.3`

#### `ripemd@0.2.0`

- `pczt@0.11.0 → zcash_script@0.7.1 → bip32@0.6.0 → ripemd@0.2.0`
- `zcash_client_backend@0.26.0 → bip32@0.6.0 → ripemd@0.2.0`
- `zcash_client_sqlite@0.24.0 → bip32@0.6.0 → ripemd@0.2.0`
- `zcash_keys@0.18.1 → bip32@0.6.0 → ripemd@0.2.0`
- `zcash_primitives@0.32.1 → zcash_script@0.7.1 → bip32@0.6.0 → ripemd@0.2.0`
- `zcash_transparent@0.13.1 → bip32@0.6.0 → ripemd@0.2.0`

#### `sha2@0.10.8`

- `eip681@0.1.0 → ens-normalize-rs@0.1.1 → serde_with@3.25.0 → bs58@0.5.1 → sha2@0.10.8`
- `payment_uri@0.1.0 → bs58@0.5.1 → sha2@0.10.8`
- `pczt@0.11.0 → sha2@0.10.8`
- `zcash_address@0.15.1 → bs58@0.5.1 → sha2@0.10.8`
- `zcash_client_backend@0.26.0 → bs58@0.5.1 → sha2@0.10.8`
- `zcash_client_sqlite@0.24.0 → bs58@0.5.1 → sha2@0.10.8`
- `zcash_keys@0.18.1 → bs58@0.5.1 → sha2@0.10.8`
- `zcash_primitives@0.32.1 → sha2@0.10.8`
- `zcash_transparent@0.13.1 → sha2@0.10.8`

#### `sha2@0.11.3`

- `pczt@0.11.0 → zcash_script@0.7.1 → bip32@0.6.0 → sha2@0.11.3`
- `zcash_client_backend@0.26.0 → bip32@0.6.0 → sha2@0.11.3`
- `zcash_client_sqlite@0.24.0 → bip0039@0.14.2 → sha2@0.11.3`
- `zcash_keys@0.18.1 → bip0039@0.14.2 → sha2@0.11.3`
- `zcash_primitives@0.32.1 → zcash_script@0.7.1 → bip32@0.6.0 → sha2@0.11.3`
- `zcash_transparent@0.13.1 → bip32@0.6.0 → sha2@0.11.3`

#### `sha3@0.10.8`

- `eip681@0.1.0 → sha3@0.10.8`

#### `sha3@0.12.0`

- `zcash_client_backend@0.26.0 → arti-client@0.49.0 → tor-llcrypto@0.49.0 → sha3@0.12.0`

### `ZcashFoundation/zebra@42a0218c6989c665aa28cce9c634e9777cbb8bc8`

#### `ripemd@0.1.3`

- `zebra-chain@20.0.0 → ripemd@0.1.3`
- `zebra-consensus@24.0.0 → zcash_script@0.7.0 → ripemd@0.1.3`
- `zebra-fuzz-targets@0.0.0 → zcash_transparent@0.13.0 → ripemd@0.1.3`
- `zebra-rpc@25.0.0 → zcash_script@0.7.0 → ripemd@0.1.3`
- `zebra-script@20.0.0 → ripemd@0.1.3`
- `zebrad@8.0.1 → zcash_script@0.7.0 → ripemd@0.1.3`

#### `ripemd@0.2.0`

- `zebra-chain@20.0.0 → zcash_script@0.7.0 → bip32@0.6.0 → ripemd@0.2.0`
- `zebra-consensus@24.0.0 → zcash_script@0.7.0 → bip32@0.6.0 → ripemd@0.2.0`
- `zebra-fuzz-targets@0.0.0 → zcash_transparent@0.13.0 → bip32@0.6.0 → ripemd@0.2.0`
- `zebra-rpc@25.0.0 → zcash_keys@0.18.0 → bip32@0.6.0 → ripemd@0.2.0`
- `zebra-script@20.0.0 → zcash_script@0.7.0 → bip32@0.6.0 → ripemd@0.2.0`
- `zebrad@8.0.1 → zcash_script@0.7.0 → bip32@0.6.0 → ripemd@0.2.0`

#### `sha2@0.10.9`

- `zebra-chain@20.0.0 → sha2@0.10.9`
- `zebra-consensus@24.0.0 → sha2@0.10.9`
- `zebra-fuzz-targets@0.0.0 → zcash_primitives@0.32.0 → sha2@0.10.9`
- `zebra-network@21.0.1 → sha2@0.10.9`
- `zebra-rpc@25.0.0 → sha2@0.10.9`
- `zebra-script@20.0.0 → sha2@0.10.9`
- `zebra-state@22.0.0 → insta@1.47.2 → pest_derive@2.8.6 → pest_generator@2.8.6 → pest_meta@2.8.6 → sha2@0.10.9`
- `zebra-test@6.2.0 → insta@1.47.2 → pest_derive@2.8.6 → pest_generator@2.8.6 → pest_meta@2.8.6 → sha2@0.10.9`
- `zebrad@8.0.1 → sha2@0.10.9`

#### `sha2@0.11.0`

- `tower-batch-control@2.1.0 → ed25519-zebra@5.0.1 → sha2@0.11.0`
- `zebra-chain@20.0.0 → ed25519-zebra@5.0.1 → sha2@0.11.0`
- `zebra-consensus@24.0.0 → zcash_script@0.7.0 → bip32@0.6.0 → sha2@0.11.0`
- `zebra-fuzz-targets@0.0.0 → zcash_transparent@0.13.0 → bip32@0.6.0 → sha2@0.11.0`
- `zebra-rpc@25.0.0 → zcash_keys@0.18.0 → bip32@0.6.0 → sha2@0.11.0`
- `zebra-script@20.0.0 → zcash_script@0.7.0 → bip32@0.6.0 → sha2@0.11.0`
- `zebrad@8.0.1 → zcash_script@0.7.0 → bip32@0.6.0 → sha2@0.11.0`

## 3. Repository-Specific Cryptographic Crates

- **Only in `zcash/librustzcash` (4)** — `ed25519-dalek` (3.0.0), `pczt` (0.11.0), `sha3` (0.10.8,0.12.0), `zcash_pool_migration` (0.3.0)
- **Only in `ZcashFoundation/zebra` (1)** — `ed25519-zebra` (5.0.1)
