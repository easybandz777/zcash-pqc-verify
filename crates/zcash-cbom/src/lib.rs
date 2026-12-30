//! CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) generator & cross-repo diff engine
//! for Zcash Rust workspaces (`librustzcash` and `Zebra`).
//!
//! Supports both root `Cargo.toml` scanning and full transitive `Cargo.lock` scanning,
//! detecting duplicate cryptographic crate versions in a lockfile and version drift across
//! Zcash implementations, while pinning top-level provenance metadata to the versioned
//! negative-corpus manifest SHA-256.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Quantum risk and security hygiene classification for a Zcash cryptographic dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumRisk {
    ShorBroken,
    HybridOrPqTransition,
    GroverHalved,
    HygienePrimitive,
}

#[derive(Debug, Clone, Copy)]
struct CrateRule {
    crate_name: &'static str,
    primitive_family: &'static str,
    quantum_risk: QuantumRisk,
    zcash_role: &'static str,
    migration_note: &'static str,
}

const ZCASH_CRYPTO_RULES: &[CrateRule] = &[
    CrateRule {
        crate_name: "secp256k1",
        primitive_family: "ECDSA / secp256k1",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Legacy transparent signatures",
        migration_note: "Migrate transparent authorization paths to ZIP 273/274 Bonsai hash-based signatures.",
    },
    CrateRule {
        crate_name: "secp256k1-sys",
        primitive_family: "libsecp256k1 C FFI bindings",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Underlying C backend for legacy transparent ECDSA",
        migration_note: "Audit FFI boundary and isolate from NU8 PQ transparent pool (`PoolType::ZIP273_TRANSPARENT`).",
    },
    CrateRule {
        crate_name: "bip32",
        primitive_family: "secp256k1 HD key derivation",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Transparent hierarchical key derivation",
        migration_note: "Isolate classical transparent derivation from NU8/NU9 post-quantum key trees.",
    },
    CrateRule {
        crate_name: "ed25519",
        primitive_family: "Ed25519 signature traits",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Classical Ed25519 interface layer",
        migration_note: "Track classical signature usage alongside post-quantum transitions.",
    },
    CrateRule {
        crate_name: "ed25519-dalek",
        primitive_family: "Ed25519 (Curve25519)",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Classical Ed25519 signing/verification (Tor / transport / auxiliary)",
        migration_note: "Audit non-consensus transport and auxiliary key usage for harvest-now-decrypt-later exposure.",
    },
    CrateRule {
        crate_name: "ed25519-zebra",
        primitive_family: "Ed25519 (Zcash consensus variant)",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Zebra consensus signature verification (JoinSplit / network)",
        migration_note: "Track legacy pool freeze boundaries (ZIP 2006) and post-quantum transition gates.",
    },
    CrateRule {
        crate_name: "bls12_381",
        primitive_family: "Pairing-friendly elliptic curve (BLS12-381)",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Sapling Groth16 proving/verification curve",
        migration_note: "Subject to quantum recoverability controls (ZIP 2005 Ironwood) and shielded pool migration.",
    },
    CrateRule {
        crate_name: "jubjub",
        primitive_family: "Twisted Edwards curve over BLS12-381 scalar field",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Sapling spend/output keys and note key agreement",
        migration_note: "Target for NU9 post-quantum shielded note encryption and pool migration.",
    },
    CrateRule {
        crate_name: "redjubjub",
        primitive_family: "Randomized Schnorr over Jubjub",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Sapling spend authorization and binding signatures",
        migration_note: "Track alongside Sapling legacy deprecation and ZIP 2005/2006 guardrails.",
    },
    CrateRule {
        crate_name: "reddsa",
        primitive_family: "Randomized Schnorr over Jubjub / Pallas",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Sapling and Orchard spend authorization signatures",
        migration_note: "Requires PQ authorization roadmap beyond classical discrete-log signatures.",
    },
    CrateRule {
        crate_name: "pasta_curves",
        primitive_family: "Pallas / Vesta cycle of curves",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Orchard Halo 2 arithmetic and RedPallas signatures",
        migration_note: "Coordinate with ZIP 2005 Ironwood recoverability and future PQ proof systems.",
    },
    CrateRule {
        crate_name: "bellman",
        primitive_family: "Groth16 zk-SNARK over BLS12-381",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Sapling proof generation and verification",
        migration_note: "Maintain strict regression testing while transitioning away from Sapling.",
    },
    CrateRule {
        crate_name: "groth16",
        primitive_family: "Groth16 zk-SNARK verifier",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Sapling consensus proof verification",
        migration_note: "Track under quantum recoverability and pool freeze policies.",
    },
    CrateRule {
        crate_name: "halo2_proofs",
        primitive_family: "Halo 2 IPA zk-SNARK over Pasta curves",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Orchard / Ironwood zero-knowledge circuit proofs",
        migration_note: "Discrete-log IPA soundness relies on Pasta; track alongside ZIP 2005 Ironwood.",
    },
    CrateRule {
        crate_name: "halo2_gadgets",
        primitive_family: "Halo 2 circuit gadgets (Sinsemilla / Poseidon / ECC)",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Orchard circuit arithmetic primitives",
        migration_note: "Pin circuit gadget versions tightly across librustzcash and Zebra.",
    },
    CrateRule {
        crate_name: "halo2_poseidon",
        primitive_family: "Poseidon algebraic hash over Pasta",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Orchard note commitment & Merkle hash inside Halo 2",
        migration_note: "Hash-based algebraic primitive; verify parameter alignment across implementations.",
    },
    CrateRule {
        crate_name: "orchard",
        primitive_family: "Orchard shielded protocol (Halo 2 + Sinsemilla + Ironwood)",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Orchard shielded pool & ZIP 2005/2006 Ironwood hooks",
        migration_note: "Verify Ironwood quantum recoverability & Orchard transfer restriction invariants.",
    },
    CrateRule {
        crate_name: "sapling-crypto",
        primitive_family: "Sapling shielded protocol",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Sapling note commitments, encryption & spending",
        migration_note: "Audit pool migration boundaries and negative ciphertext framing tests.",
    },
    CrateRule {
        crate_name: "zcash_transparent",
        primitive_family: "Transparent + NU8 ZIP 273/274 PQ transparent pool",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Legacy transparent & Bonsai post-quantum transparent inputs/outputs",
        migration_note: "High-priority target for ZIP 273/274 Bonsai negative-corpus and zeroize checks.",
    },
    CrateRule {
        crate_name: "zcash_address",
        primitive_family: "Unified Address (ZIP 316) + DataTypecode::PqP2sh (0x04)",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Address encoding/decoding including 33-byte ZIP 273 PqP2shReceiver",
        migration_note: "Test exact 33-byte PqP2sh framing, PqScheme::BONSAI (0x01), and canonical varints.",
    },
    CrateRule {
        crate_name: "zcash_primitives",
        primitive_family: "Zcash transaction parsing, sighash & consensus framing",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Core transaction encoding/decoding across NU8/NU9",
        migration_note: "Audit round-trip parsing and malformed length/domain-tag rejection classes.",
    },
    CrateRule {
        crate_name: "zcash_note_encryption",
        primitive_family: "Shielded note key agreement & AEAD framing",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Trial decryption and note ciphertext framing (NU9 hybrid KEM target)",
        migration_note: "Verify domain separation and negative boundary mutations before NU9 KEM rollout.",
    },
    CrateRule {
        crate_name: "zcash_keys",
        primitive_family: "Unified spending/viewing & Bonsai key management",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Key derivation, encoding, and sensitive key material lifecycle",
        migration_note: "Verify ZeroizeOnDrop and constant-time comparison across all secret key structs.",
    },
    CrateRule {
        crate_name: "zcash_proofs",
        primitive_family: "Zcash proving/verifying parameter wrapper",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Sapling/Orchard proving interface",
        migration_note: "Keep versions aligned between wallet SDKs and consensus nodes.",
    },
    CrateRule {
        crate_name: "zcash_protocol",
        primitive_family: "Protocol constants, PoolType::ZIP273_TRANSPARENT & consensus params",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Shared consensus branch IDs, V7 versions, and pool type boundaries",
        migration_note: "Critical consensus-alignment crate between librustzcash and Zebra.",
    },
    CrateRule {
        crate_name: "zcash_script",
        primitive_family: "Transparent script & PQ script body interpreter",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Transparent / ZIP 273 script verification",
        migration_note: "Coordinate with existing zcash_script fuzzers; track PQ script opcodes.",
    },
    CrateRule {
        crate_name: "zcash_pool_migration",
        primitive_family: "Cross-pool shielded/PQ migration orchestration",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Pool migration signature checks and state transitions",
        migration_note: "Validate signature-only trust boundaries during migration flows.",
    },
    CrateRule {
        crate_name: "pczt",
        primitive_family: "Partially Constructed Zcash Transactions v3 (ZIP 374 / ZIP 48)",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Hardware-wallet / multi-party V7 PQ transparent & shielded signing",
        migration_note: "High-value untrusted parser boundary: non-canonical varints, map ordering, 2..=20 PQ threshold.",
    },
    CrateRule {
        crate_name: "blake2",
        primitive_family: "BLAKE2 hash family (RustCrypto)",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "General cryptographic hashing",
        migration_note: "Retains >=128-bit PQ margin at >=256-bit digest widths.",
    },
    CrateRule {
        crate_name: "blake2b_simd",
        primitive_family: "BLAKE2b-512 / 256 SIMD hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Sighash, key derivation, and Bonsai hash-based foundations",
        migration_note: "Retains >=128-bit post-quantum collision/preimage margin at >=256-bit output sizes.",
    },
    CrateRule {
        crate_name: "blake2s_simd",
        primitive_family: "BLAKE2s-256 SIMD hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Sapling/Orchard PRF, CRH, and commitment hashing",
        migration_note: "Retains 128-bit post-quantum preimage margin under Grover's algorithm.",
    },
    CrateRule {
        crate_name: "blake3",
        primitive_family: "BLAKE3-256 hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Fast cryptographic hashing / tree commitments",
        migration_note: "128-bit PQ preimage margin under Grover.",
    },
    CrateRule {
        crate_name: "sha2",
        primitive_family: "SHA-256 / SHA-512 (FIPS 180-4)",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Block/tx hashing, BIP32, and ZIP 273/274 commitments",
        migration_note: "Monitor lockfile for duplicate major versions (`0.10.x` vs `0.11.x`).",
    },
    CrateRule {
        crate_name: "sha3",
        primitive_family: "SHA-3 / Keccak (FIPS 202)",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Auxiliary / EIP-681 / hash-based cryptography",
        migration_note: "Monitor lockfile for duplicate major versions (`0.10.x` vs `0.12.x`).",
    },
    CrateRule {
        crate_name: "ripemd",
        primitive_family: "RIPEMD-160 legacy hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Legacy transparent P2PKH address hashing",
        migration_note: "80-bit PQ preimage margin; monitor duplicate `0.1.x` vs `0.2.x` in lockfiles.",
    },
    CrateRule {
        crate_name: "aes",
        primitive_family: "AES block cipher",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Symmetric encryption / transport / FPE",
        migration_note: "Ensure 256-bit keys where post-quantum confidentiality is required.",
    },
    CrateRule {
        crate_name: "chacha20",
        primitive_family: "ChaCha20 stream cipher",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Stream cipher / RNG / AEAD base",
        migration_note: "256-bit key retains 128-bit PQ margin under Grover.",
    },
    CrateRule {
        crate_name: "chacha20poly1305",
        primitive_family: "ChaCha20-Poly1305 AEAD",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Shielded note symmetric encryption",
        migration_note: "256-bit symmetric key retains 128-bit post-quantum confidentiality under Grover.",
    },
    CrateRule {
        crate_name: "equihash",
        primitive_family: "Equihash Proof-of-Work verifier",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Block header PoW verification",
        migration_note: "Verify parser bounds on untrusted Equihash solution byte lengths.",
    },
    CrateRule {
        crate_name: "f4jumble",
        primitive_family: "4-round Feistel unkeyed permutation (ZIP 316)",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Unified address encoding",
        migration_note: "Verify minimum/maximum length rejection boundaries.",
    },
    CrateRule {
        crate_name: "zeroize",
        primitive_family: "Memory zeroization hygiene",
        quantum_risk: QuantumRisk::HygienePrimitive,
        zcash_role: "Clearing secret key material from memory on drop",
        migration_note: "Confirm uniform version & ZeroizeOnDrop coverage across PQ/shielded key structs.",
    },
    CrateRule {
        crate_name: "zeroize_derive",
        primitive_family: "Zeroize / ZeroizeOnDrop proc-macro",
        quantum_risk: QuantumRisk::HygienePrimitive,
        zcash_role: "Derive macro enforcing drop-time secret zeroization",
        migration_note: "Audit Bonsai/PQ key types for `#[derive(ZeroizeOnDrop)]`.",
    },
    CrateRule {
        crate_name: "subtle",
        primitive_family: "Constant-time comparison and conditional selection",
        quantum_risk: QuantumRisk::HygienePrimitive,
        zcash_role: "Timing side-channel mitigation",
        migration_note: "Audit secret-dependent equality checks in verification and decryption paths.",
    },
];

/// Provenance binding a CycloneDX 1.6 CBOM snapshot to an exact upstream commit and negative corpus.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceConfig {
    pub target_repo: String,
    pub target_commit: String,
    pub source_kind: String,
    pub corpus_version: String,
    pub corpus_git_sha: String,
    pub corpus_manifest_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdxProperty {
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxMetadata {
    pub component: CdxRootComponent,
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxRootComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
}

/// Duplicate cryptographic crate versions detected within a single Cargo.lock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateCryptoCrate {
    pub name: String,
    pub versions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneSummary {
    pub total_crypto_components: usize,
    pub unique_crypto_crates: usize,
    pub duplicate_crypto_crates: Vec<DuplicateCryptoCrate>,
    pub shor_broken_count: usize,
    pub hybrid_or_pq_transition_count: usize,
    pub grover_halved_count: usize,
    pub hygiene_primitive_count: usize,
    pub has_zeroize: bool,
    pub has_subtle: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CycloneDxCbom {
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    pub version: u32,
    pub metadata: CdxMetadata,
    pub components: Vec<CdxComponent>,
    pub hygiene_summary: HygieneSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrateDriftEntry {
    pub crate_name: String,
    pub left_versions: Vec<String>,
    pub right_versions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CbomDiffReport {
    pub left_repo: String,
    pub left_commit: String,
    pub right_repo: String,
    pub right_commit: String,
    pub shared_exact_match: usize,
    pub version_drifts: Vec<CrateDriftEntry>,
    pub only_in_left: Vec<CrateDriftEntry>,
    pub only_in_right: Vec<CrateDriftEntry>,
    pub left_duplicates: Vec<DuplicateCryptoCrate>,
    pub right_duplicates: Vec<DuplicateCryptoCrate>,
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn extract_dep_entries(
    table: &toml::map::Map<String, toml::Value>,
    out: &mut BTreeMap<String, BTreeSet<String>>,
) {
    for (alias, val) in table {
        match val {
            toml::Value::String(ver) => {
                out.entry(alias.clone()).or_default().insert(ver.clone());
            }
            toml::Value::Table(inner) => {
                let real_name = inner
                    .get("package")
                    .and_then(|v| v.as_str())
                    .unwrap_or(alias.as_str())
                    .to_string();
                let ver = inner
                    .get("version")
                    .and_then(|v| v.as_str())
                    .unwrap_or("workspace-path")
                    .to_string();
                out.entry(real_name).or_default().insert(ver);
            }
            _ => {}
        }
    }
}

/// Parse `[workspace.dependencies]` and `[dependencies]` from a `Cargo.toml` string.
pub fn parse_cargo_dependencies(
    toml_src: &str,
) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let parsed: toml::Value =
        toml::from_str(toml_src).map_err(|e| format!("Invalid Cargo.toml syntax: {e}"))?;
    let mut deps = BTreeMap::new();
    if let Some(ws_deps) = parsed
        .get("workspace")
        .and_then(|w| w.get("dependencies"))
        .and_then(|d| d.as_table())
    {
        extract_dep_entries(ws_deps, &mut deps);
    }
    if let Some(pkg_deps) = parsed.get("dependencies").and_then(|d| d.as_table()) {
        extract_dep_entries(pkg_deps, &mut deps);
    }
    Ok(deps)
}

/// Parse all resolved `[[package]]` entries from a `Cargo.lock` (v3/v4) string.
pub fn parse_cargo_lock(lock_src: &str) -> Result<BTreeMap<String, BTreeSet<String>>, String> {
    let parsed: toml::Value =
        toml::from_str(lock_src).map_err(|e| format!("Invalid Cargo.lock syntax: {e}"))?;
    let mut deps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let pkgs = parsed
        .get("package")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Cargo.lock missing [[package]] array".to_string())?;
    for pkg in pkgs {
        if let (Some(name), Some(ver)) = (
            pkg.get("name").and_then(|v| v.as_str()),
            pkg.get("version").and_then(|v| v.as_str()),
        ) {
            deps.entry(name.to_string())
                .or_default()
                .insert(ver.to_string());
        }
    }
    Ok(deps)
}

/// Build a deterministic CycloneDX 1.6 CBOM from parsed dependency versions and provenance metadata.
pub fn build_cbom(
    deps: &BTreeMap<String, BTreeSet<String>>,
    prov: &ProvenanceConfig,
) -> CycloneDxCbom {
    let mut components = Vec::new();
    let mut duplicate_crypto_crates = Vec::new();
    let mut unique_crypto_crates = 0usize;
    let mut shor_broken_count = 0usize;
    let mut hybrid_or_pq_transition_count = 0usize;
    let mut grover_halved_count = 0usize;
    let mut hygiene_primitive_count = 0usize;
    let mut has_zeroize = false;
    let mut has_subtle = false;

    for (crate_name, versions) in deps {
        let Some(rule) = ZCASH_CRYPTO_RULES
            .iter()
            .find(|r| r.crate_name == crate_name.as_str())
        else {
            continue;
        };

        unique_crypto_crates += 1;
        if versions.len() > 1 {
            duplicate_crypto_crates.push(DuplicateCryptoCrate {
                name: crate_name.clone(),
                versions: versions.iter().cloned().collect(),
            });
        }
        if crate_name == "zeroize" {
            has_zeroize = true;
        }
        if crate_name == "subtle" {
            has_subtle = true;
        }

        let risk_str = match rule.quantum_risk {
            QuantumRisk::ShorBroken => "shor_broken",
            QuantumRisk::HybridOrPqTransition => "hybrid_or_pq_transition",
            QuantumRisk::GroverHalved => "grover_halved",
            QuantumRisk::HygienePrimitive => "hygiene_primitive",
        };

        for version in versions {
            match rule.quantum_risk {
                QuantumRisk::ShorBroken => shor_broken_count += 1,
                QuantumRisk::HybridOrPqTransition => hybrid_or_pq_transition_count += 1,
                QuantumRisk::GroverHalved => grover_halved_count += 1,
                QuantumRisk::HygienePrimitive => hygiene_primitive_count += 1,
            }
            components.push(CdxComponent {
                component_type: "cryptographic-asset".to_string(),
                name: crate_name.clone(),
                version: version.clone(),
                purl: format!("pkg:cargo/{crate_name}@{version}"),
                properties: vec![
                    CdxProperty {
                        name: "zcash:primitive_family".to_string(),
                        value: rule.primitive_family.to_string(),
                    },
                    CdxProperty {
                        name: "zcash:quantum_risk".to_string(),
                        value: risk_str.to_string(),
                    },
                    CdxProperty {
                        name: "zcash:role".to_string(),
                        value: rule.zcash_role.to_string(),
                    },
                    CdxProperty {
                        name: "zcash:migration_note".to_string(),
                        value: rule.migration_note.to_string(),
                    },
                ],
            });
        }
    }

    let summary = HygieneSummary {
        total_crypto_components: components.len(),
        unique_crypto_crates,
        duplicate_crypto_crates,
        shor_broken_count,
        hybrid_or_pq_transition_count,
        grover_halved_count,
        hygiene_primitive_count,
        has_zeroize,
        has_subtle,
    };

    CycloneDxCbom {
        bom_format: "CycloneDX".to_string(),
        spec_version: "1.6".to_string(),
        version: 1,
        metadata: CdxMetadata {
            component: CdxRootComponent {
                component_type: "application".to_string(),
                name: prov.target_repo.clone(),
                version: prov.target_commit.clone(),
            },
            properties: vec![
                CdxProperty {
                    name: "zcash:upstream_target_repo".to_string(),
                    value: prov.target_repo.clone(),
                },
                CdxProperty {
                    name: "zcash:upstream_target_commit".to_string(),
                    value: prov.target_commit.clone(),
                },
                CdxProperty {
                    name: "zcash:scan_source".to_string(),
                    value: prov.source_kind.clone(),
                },
                CdxProperty {
                    name: "zcash:corpus_version".to_string(),
                    value: prov.corpus_version.clone(),
                },
                CdxProperty {
                    name: "zcash:corpus_git_sha".to_string(),
                    value: prov.corpus_git_sha.clone(),
                },
                CdxProperty {
                    name: "zcash:corpus_manifest_sha256".to_string(),
                    value: prov.corpus_manifest_sha256.clone(),
                },
            ],
        },
        components,
        hygiene_summary: summary,
    }
}

pub fn scan_cargo_manifest(
    cargo_toml_path: &Path,
    prov: &ProvenanceConfig,
) -> Result<CycloneDxCbom, String> {
    let src = fs::read_to_string(cargo_toml_path)
        .map_err(|e| format!("Failed reading {}: {e}", cargo_toml_path.display()))?;
    let deps = parse_cargo_dependencies(&src)?;
    Ok(build_cbom(&deps, prov))
}

pub fn scan_cargo_lock_file(
    cargo_lock_path: &Path,
    prov: &ProvenanceConfig,
) -> Result<CycloneDxCbom, String> {
    let src = fs::read_to_string(cargo_lock_path)
        .map_err(|e| format!("Failed reading {}: {e}", cargo_lock_path.display()))?;
    let deps = parse_cargo_lock(&src)?;
    Ok(build_cbom(&deps, prov))
}

/// Compare two CycloneDX 1.6 CBOMs (e.g., `librustzcash` vs `Zebra`) for cross-implementation drift.
pub fn diff_cboms(left: &CycloneDxCbom, right: &CycloneDxCbom) -> CbomDiffReport {
    let mut lmap: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rmap: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for c in &left.components {
        lmap.entry(c.name.clone())
            .or_default()
            .insert(c.version.clone());
    }
    for c in &right.components {
        rmap.entry(c.name.clone())
            .or_default()
            .insert(c.version.clone());
    }

    let all_names: BTreeSet<String> = lmap.keys().chain(rmap.keys()).cloned().collect();
    let mut shared_exact_match = 0usize;
    let mut version_drifts = Vec::new();
    let mut only_in_left = Vec::new();
    let mut only_in_right = Vec::new();

    for name in all_names {
        match (lmap.get(&name), rmap.get(&name)) {
            (Some(lv), Some(rv)) => {
                if lv == rv {
                    shared_exact_match += 1;
                } else {
                    version_drifts.push(CrateDriftEntry {
                        crate_name: name,
                        left_versions: lv.iter().cloned().collect(),
                        right_versions: rv.iter().cloned().collect(),
                    });
                }
            }
            (Some(lv), None) => only_in_left.push(CrateDriftEntry {
                crate_name: name,
                left_versions: lv.iter().cloned().collect(),
                right_versions: Vec::new(),
            }),
            (None, Some(rv)) => only_in_right.push(CrateDriftEntry {
                crate_name: name,
                left_versions: Vec::new(),
                right_versions: rv.iter().cloned().collect(),
            }),
            (None, None) => {}
        }
    }

    CbomDiffReport {
        left_repo: left.metadata.component.name.clone(),
        left_commit: left.metadata.component.version.clone(),
        right_repo: right.metadata.component.name.clone(),
        right_commit: right.metadata.component.version.clone(),
        shared_exact_match,
        version_drifts,
        only_in_left,
        only_in_right,
        left_duplicates: left.hygiene_summary.duplicate_crypto_crates.clone(),
        right_duplicates: right.hygiene_summary.duplicate_crypto_crates.clone(),
    }
}

/// Render a reviewer-ready Markdown cross-implementation CBOM drift report.
pub fn render_diff_markdown(diff: &CbomDiffReport, corpus_sha: &str) -> String {
    let mut md = String::new();
    md.push_str("# Zcash Cross-Implementation Cryptographic Drift Report (CycloneDX 1.6 CBOM)\n\n");
    md.push_str(&format!(
        "- **Left Snapshot:** `{}@{}`\n- **Right Snapshot:** `{}@{}`\n- **Pinned Negative Corpus Manifest SHA-256:** `{}`\n- **Shared Exact Matches:** `{}` crates · **Version Drifts:** `{}` crates\n\n",
        diff.left_repo,
        diff.left_commit,
        diff.right_repo,
        diff.right_commit,
        corpus_sha,
        diff.shared_exact_match,
        diff.version_drifts.len(),
    ));

    md.push_str("## 1. Cross-Implementation Cryptographic Version Drift\n\n");
    md.push_str(&format!(
        "| Crate | `{}@{}` | `{}@{}` |\n|---|---|---|\n",
        diff.left_repo, diff.left_commit, diff.right_repo, diff.right_commit
    ));
    for d in &diff.version_drifts {
        md.push_str(&format!(
            "| `{}` | `{}` | `{}` |\n",
            d.crate_name,
            d.left_versions.join(", "),
            d.right_versions.join(", ")
        ));
    }

    md.push_str("\n## 2. Duplicate Cryptographic Crate Versions Within Each `Cargo.lock`\n\n");
    md.push_str(&format!("### `{}@{}`\n", diff.left_repo, diff.left_commit));
    if diff.left_duplicates.is_empty() {
        md.push_str("- None detected.\n");
    } else {
        for dup in &diff.left_duplicates {
            md.push_str(&format!(
                "- **`{}`**: `{}`\n",
                dup.name,
                dup.versions.join("`, `")
            ));
        }
    }
    md.push_str(&format!(
        "\n### `{}@{}`\n",
        diff.right_repo, diff.right_commit
    ));
    if diff.right_duplicates.is_empty() {
        md.push_str("- None detected.\n");
    } else {
        for dup in &diff.right_duplicates {
            md.push_str(&format!(
                "- **`{}`**: `{}`\n",
                dup.name,
                dup.versions.join("`, `")
            ));
        }
    }

    md.push_str("\n## 3. Repository-Specific Cryptographic Crates\n\n");
    md.push_str(&format!(
        "- **Only in `{}` ({}):** {}\n",
        diff.left_repo,
        diff.only_in_left.len(),
        diff.only_in_left
            .iter()
            .map(|e| format!("`{}` ({})", e.crate_name, e.left_versions.join(",")))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    md.push_str(&format!(
        "- **Only in `{}` ({}):** {}\n",
        diff.right_repo,
        diff.only_in_right.len(),
        diff.only_in_right
            .iter()
            .map(|e| format!("`{}` ({})", e.crate_name, e.right_versions.join(",")))
            .collect::<Vec<_>>()
            .join(", ")
    ));

    md
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_real_lockfiles_detects_duplicates_and_computes_drift() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lrz_lock = root.join("examples/upstream_snapshots/librustzcash_8b64dad157_Cargo.lock");
        let zeb_lock = root.join("examples/upstream_snapshots/zebra_42a0218c69_Cargo.lock");
        if lrz_lock.is_file() && zeb_lock.is_file() {
            let p_lrz = ProvenanceConfig {
                target_repo: "zcash/librustzcash".to_string(),
                target_commit: "8b64dad157".to_string(),
                source_kind: "Cargo.lock".to_string(),
                corpus_version: "0.2.0-proto".to_string(),
                corpus_git_sha: "ci".to_string(),
                corpus_manifest_sha256: "sha".to_string(),
            };
            let p_zeb = ProvenanceConfig {
                target_repo: "ZcashFoundation/zebra".to_string(),
                target_commit: "42a0218c69".to_string(),
                source_kind: "Cargo.lock".to_string(),
                corpus_version: "0.2.0-proto".to_string(),
                corpus_git_sha: "ci".to_string(),
                corpus_manifest_sha256: "sha".to_string(),
            };
            let cbom_l = scan_cargo_lock_file(&lrz_lock, &p_lrz).expect("scan lrz lock");
            let cbom_z = scan_cargo_lock_file(&zeb_lock, &p_zeb).expect("scan zebra lock");

            assert!(cbom_l.hygiene_summary.unique_crypto_crates >= 35);
            assert!(cbom_z.hygiene_summary.unique_crypto_crates >= 35);
            assert!(cbom_l.hygiene_summary.has_zeroize && cbom_l.hygiene_summary.has_subtle);
            assert!(cbom_z.hygiene_summary.has_zeroize && cbom_z.hygiene_summary.has_subtle);
            assert!(!cbom_l.hygiene_summary.duplicate_crypto_crates.is_empty());

            let diff = diff_cboms(&cbom_l, &cbom_z);
            assert!(diff
                .version_drifts
                .iter()
                .any(|d| d.crate_name == "zeroize"));
            assert!(diff
                .version_drifts
                .iter()
                .any(|d| d.crate_name == "zcash_transparent"));
        }
    }
}
