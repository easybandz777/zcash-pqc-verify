//! CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) generator & cross-repo diff engine
//! for Zcash Rust workspaces (`librustzcash` and `Zebra`).
//!
//! # Scope
//! Supports both root `Cargo.toml` scanning and full transitive `Cargo.lock` scanning,
//! detecting duplicate cryptographic crate versions in a lockfile and version drift across
//! Zcash implementations, while pinning top-level provenance metadata to the versioned
//! negative-corpus manifest SHA-256.

#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};
use uuid::Uuid;

mod graph;
pub mod hygiene;
pub mod lock_review;

const ROOT: &str = "workspace";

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
        migration_note: "Track Postcard canonicality separately from ZIP 48 threshold checks.",
    },
    CrateRule {
        crate_name: "blake2",
        primitive_family: "BLAKE2 hash family (RustCrypto)",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "General cryptographic hashing",
        migration_note: "Check digest width and intended use at each call site.",
    },
    CrateRule {
        crate_name: "blake2b_simd",
        primitive_family: "BLAKE2b-512 / 256 SIMD hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Sighash, key derivation, and Bonsai hash-based foundations",
        migration_note: "Confirm which digest size each caller uses and distinguish collision from preimage requirements.",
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

/// A package in the dependency graph, annotated when its role is known.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxComponent {
    #[serde(rename = "bom-ref")]
    bom_ref: String,
    #[serde(rename = "type")]
    component_type: String,
    name: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    purl: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    properties: Vec<CdxProperty>,
    #[serde(rename = "cryptoProperties", skip_serializing_if = "Option::is_none")]
    crypto_properties: Option<CryptoProperties>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CryptoProperties {
    asset_type: String,
    algorithm_properties: Algorithm,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Algorithm {
    primitive: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameter_set_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    classical_security_level: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    nist_quantum_security_level: Option<u8>,
}

impl CrateRule {
    // Profiles describe a named representative parameter set, never a claim
    // that the workspace selected it or that NIST evaluated this package.
    fn profile(&self) -> Option<CryptoProperties> {
        let (primitive, parameter, classical, category) = match self.crate_name {
            "sha2" => ("hash", Some("SHA-256"), Some(128), Some(2)),
            "sha3" => ("hash", Some("SHA3-256"), Some(128), Some(2)),
            "aes" => ("block-cipher", Some("AES-128"), Some(128), Some(1)),
            "blake2" | "blake2b_simd" | "blake2s_simd" | "blake3" | "ripemd" | "halo2_poseidon" => {
                ("hash", None, None, None)
            }
            "chacha20" => ("stream-cipher", None, None, None),
            "chacha20poly1305" => ("ae", None, None, None),
            "secp256k1" | "secp256k1-sys" => {
                ("signature", Some("ECDSA-secp256k1"), Some(128), Some(0))
            }
            "ed25519" | "ed25519-dalek" | "ed25519-zebra" => {
                ("signature", Some("Ed25519"), Some(128), Some(0))
            }
            "redjubjub" | "reddsa" => ("signature", None, None, Some(0)),
            "bip32" => ("kdf", None, None, Some(0)),
            _ if self.quantum_risk == QuantumRisk::ShorBroken => ("other", None, None, Some(0)),
            "equihash" | "f4jumble" => ("other", None, None, None),
            _ => return None,
        };
        Some(CryptoProperties {
            asset_type: "algorithm".into(),
            algorithm_properties: Algorithm {
                primitive: primitive.into(),
                parameter_set_identifier: parameter.map(String::from),
                classical_security_level: classical,
                nist_quantum_security_level: category,
            },
        })
    }
}

impl CdxProperty {
    fn new(name: &str, value: &str) -> Self {
        Self {
            name: format!("zcash:{name}"),
            value: value.into(),
        }
    }
}

impl CdxComponent {
    fn new(name: &str, version: &str) -> Self {
        let purl = format!("pkg:cargo/{name}@{version}");
        let rule = ZCASH_CRYPTO_RULES.iter().find(|r| r.crate_name == name);
        let crypto_properties = rule.and_then(CrateRule::profile);
        let kind = if crypto_properties.is_some() {
            "cryptographic-asset"
        } else {
            "library"
        };
        let mut properties = Vec::new();
        if let Some(r) = rule {
            let risk = match r.quantum_risk {
                QuantumRisk::ShorBroken => "shor_broken",
                QuantumRisk::HybridOrPqTransition => "hybrid_or_pq_transition",
                QuantumRisk::GroverHalved => "grover_halved",
                QuantumRisk::HygienePrimitive => "hygiene_primitive",
            };
            properties = vec![
                CdxProperty::new("primitive_family", r.primitive_family),
                CdxProperty::new("quantum_risk", risk),
                CdxProperty::new("role", r.zcash_role),
                CdxProperty::new("migration_note", r.migration_note),
            ];
        }
        Self {
            bom_ref: purl.clone(),
            component_type: kind.into(),
            name: name.into(),
            version: version.into(),
            purl: Some(purl),
            properties,
            crypto_properties,
        }
    }

    fn classified(&self) -> bool {
        self.properties
            .iter()
            .any(|p| p.name == "zcash:quantum_risk")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Dependency {
    #[serde(rename = "ref")]
    reference: String,
    #[serde(rename = "dependsOn")]
    depends_on: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    timestamp: Option<String>,
    pub component: CdxRootComponent,
    pub properties: Vec<CdxProperty>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxRootComponent {
    #[serde(rename = "bom-ref")]
    bom_ref: String,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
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
    #[serde(rename = "$schema")]
    schema: String,
    #[serde(rename = "serialNumber")]
    serial_number: String,
    #[serde(rename = "bomFormat")]
    pub bom_format: String,
    #[serde(rename = "specVersion")]
    pub spec_version: String,
    pub version: u32,
    pub metadata: CdxMetadata,
    pub components: Vec<CdxComponent>,
    dependencies: Vec<Dependency>,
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
    left_paths: Vec<String>,
    right_paths: Vec<String>,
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

impl CycloneDxCbom {
    /// Recompute inventory statistics after deserializing a standard BOM.
    pub fn hygiene_summary(&self) -> HygieneSummary {
        let mut versions: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        let mut summary = HygieneSummary::default();
        for c in &self.components {
            let Some(rule) = ZCASH_CRYPTO_RULES.iter().find(|r| r.crate_name == c.name) else {
                continue;
            };
            versions
                .entry(&c.name)
                .or_default()
                .insert(c.version.clone());
            summary.total_crypto_components += 1;
            match rule.quantum_risk {
                QuantumRisk::ShorBroken => summary.shor_broken_count += 1,
                QuantumRisk::HybridOrPqTransition => summary.hybrid_or_pq_transition_count += 1,
                QuantumRisk::GroverHalved => summary.grover_halved_count += 1,
                QuantumRisk::HygienePrimitive => summary.hygiene_primitive_count += 1,
            }
        }
        summary.has_zeroize = versions.contains_key("zeroize");
        summary.has_subtle = versions.contains_key("subtle");
        summary.unique_crypto_crates = versions.len();
        for (name, set) in versions {
            if set.len() > 1 {
                summary.duplicate_crypto_crates.push(DuplicateCryptoCrate {
                    name: name.into(),
                    versions: set.into_iter().collect(),
                });
            }
        }
        summary
    }

    /// Include an explicitly supplied RFC 3339 instant, rejecting invalid timestamps.
    pub fn set_timestamp(&mut self, timestamp: &str) -> Result<(), String> {
        let value = OffsetDateTime::parse(timestamp, &Rfc3339).map_err(|e| e.to_string())?;
        self.metadata.timestamp = Some(value.format(&Rfc3339).map_err(|e| e.to_string())?);
        Ok(())
    }
}

fn build_cbom(
    components: Vec<CdxComponent>,
    dependencies: Vec<Dependency>,
    src: &str,
    prov: &ProvenanceConfig,
) -> CycloneDxCbom {
    let hash = hex::encode(Sha256::digest(src.as_bytes()));
    let identity = format!("{}@{}:{hash}", prov.target_repo, prov.target_commit);
    let serial = Uuid::new_v5(&Uuid::NAMESPACE_URL, identity.as_bytes());
    CycloneDxCbom {
        schema: "http://cyclonedx.org/schema/bom-1.6.schema.json".into(),
        serial_number: serial.urn().to_string(),
        bom_format: "CycloneDX".into(),
        spec_version: "1.6".into(),
        version: 1,
        metadata: CdxMetadata {
            timestamp: None,
            component: CdxRootComponent {
                bom_ref: ROOT.into(),
                component_type: "application".into(),
                name: prov.target_repo.clone(),
                version: prov.target_commit.clone(),
            },
            properties: vec![
                CdxProperty::new("upstream_target_repo", &prov.target_repo),
                CdxProperty::new("upstream_target_commit", &prov.target_commit),
                CdxProperty::new("scan_source", &prov.source_kind),
                CdxProperty::new("source_sha256", &hash),
                CdxProperty::new("corpus_version", &prov.corpus_version),
                CdxProperty::new("corpus_git_sha", &prov.corpus_git_sha),
                CdxProperty::new("corpus_manifest_sha256", &prov.corpus_manifest_sha256),
                CdxProperty::new("profile_scope", "Representative algorithm parameters only. Versions and edges describe Cargo resolution, not enabled features or runtime use."),
            ],
        },
        components,
        dependencies,
    }
}

/// Scan the direct declarations of a manifest. Version requirements are not resolved PURLs.
pub fn scan_cargo_manifest(path: &Path, prov: &ProvenanceConfig) -> Result<CycloneDxCbom, String> {
    let src = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut components = Vec::new();
    for (name, versions) in parse_cargo_dependencies(&src)? {
        for version in versions {
            let mut c = CdxComponent::new(&name, &version);
            c.purl = None;
            c.bom_ref = format!("declaration:{name}@{version}");
            components.push(c);
        }
    }
    Ok(build_cbom(components, Vec::new(), &src, prov))
}

/// Resolve the entire lockfile, rejecting missing or ambiguous dependency edges.
pub fn scan_cargo_lock_file(path: &Path, prov: &ProvenanceConfig) -> Result<CycloneDxCbom, String> {
    let src = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (components, dependencies) = graph::resolve(&src)?;
    Ok(build_cbom(components, dependencies, &src, prov))
}

/// Compare two CycloneDX 1.6 CBOMs (e.g., `librustzcash` vs `Zebra`) for cross-implementation drift.
pub fn diff_cboms(left: &CycloneDxCbom, right: &CycloneDxCbom) -> CbomDiffReport {
    let mut lmap: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut rmap: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for c in left.components.iter().filter(|c| c.classified()) {
        lmap.entry(c.name.clone())
            .or_default()
            .insert(c.version.clone());
    }
    for c in right.components.iter().filter(|c| c.classified()) {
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
        left_paths: graph::paths(left),
        right_paths: graph::paths(right),
        left_duplicates: left.hygiene_summary().duplicate_crypto_crates,
        right_duplicates: right.hygiene_summary().duplicate_crypto_crates,
    }
}

/// Render a reviewer-ready Markdown cross-implementation CBOM drift report.
pub fn render_diff_markdown(diff: &CbomDiffReport, corpus_sha: &str) -> String {
    let mut md = String::new();
    md.push_str("# Zcash Cross-Implementation Cryptographic Drift Report (CycloneDX 1.6 CBOM)\n\n");
    md.push_str(&format!(
        "Compared `{}@{}` with `{}@{}`. Among shared classified crates, **{}** have identical version sets and **{}** differ.\n\nThe pinned corpus has SHA-256 `{}`.\n\n",
        diff.left_repo,
        diff.left_commit,
        diff.right_repo,
        diff.right_commit,
        diff.shared_exact_match,
        diff.version_drifts.len(),
        corpus_sha,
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

    md.push_str("\n## 2. Duplicate versions and dependency paths\n\n");
    md.push_str("Each line shows a shortest Cargo.lock path from a local package to one duplicate version. Paths stop at other local packages, which have their own entries. Lockfiles include optional and development dependencies. Runtime use requires separate confirmation.\n");
    for (repo, commit, duplicates, paths) in [
        (
            &diff.left_repo,
            &diff.left_commit,
            &diff.left_duplicates,
            &diff.left_paths,
        ),
        (
            &diff.right_repo,
            &diff.right_commit,
            &diff.right_duplicates,
            &diff.right_paths,
        ),
    ] {
        md.push_str(&format!("\n### `{repo}@{commit}`\n"));
        if duplicates.is_empty() {
            md.push_str("\nNo duplicate versions found.\n");
        }
        for dup in duplicates {
            for version in &dup.versions {
                let label = format!("{}@{version}", dup.name);
                md.push_str(&format!("\n#### `{label}`\n\n"));
                let mut found = false;
                for path in paths.iter().filter(|p| {
                    p.rsplit(" → ")
                        .next()
                        .is_some_and(|s| s.split('#').next() == Some(label.as_str()))
                }) {
                    md.push_str(&format!("- `{path}`\n"));
                    found = true;
                }
                if !found {
                    md.push_str("No path from a local package in this input.\n");
                }
            }
        }
    }
    md.push_str("\n## 3. Repository-Specific Cryptographic Crates\n\n");
    md.push_str(&format!(
        "- **Only in `{}` ({})** — {}\n",
        diff.left_repo,
        diff.only_in_left.len(),
        diff.only_in_left
            .iter()
            .map(|e| format!("`{}` ({})", e.crate_name, e.left_versions.join(",")))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    md.push_str(&format!(
        "- **Only in `{}` ({})** — {}\n",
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
        let p_lrz = provenance("zcash/librustzcash", "8b64dad157");
        let p_zeb = provenance("ZcashFoundation/zebra", "42a0218c69");
        let cbom_l = scan_cargo_lock_file(&lrz_lock, &p_lrz).expect("scan lrz lock");
        let cbom_z = scan_cargo_lock_file(&zeb_lock, &p_zeb).expect("scan zebra lock");

        assert!(cbom_l.hygiene_summary().unique_crypto_crates >= 35);
        assert!(cbom_z.hygiene_summary().unique_crypto_crates >= 35);
        assert!(cbom_l.hygiene_summary().has_zeroize && cbom_l.hygiene_summary().has_subtle);
        assert!(cbom_z.hygiene_summary().has_zeroize && cbom_z.hygiene_summary().has_subtle);
        assert!(!cbom_l.hygiene_summary().duplicate_crypto_crates.is_empty());

        let encoded = serde_json::to_vec(&cbom_l).expect("serialize");
        let restored: CycloneDxCbom = serde_json::from_slice(&encoded).expect("load standard BOM");
        let diff = diff_cboms(&restored, &cbom_z);
        assert_eq!(diff.shared_exact_match, 20);
        assert_eq!(diff.version_drifts.len(), 17);
        assert_eq!(cbom_l.components.len(), 734);
        assert_eq!(cbom_z.components.len(), 723);
        assert!(diff.left_paths.iter().any(|p| p.ends_with("sha2@0.10.8")));
        assert!(diff.left_paths.iter().any(|p| p.ends_with("sha2@0.11.3")));
        assert!(diff
            .version_drifts
            .iter()
            .any(|d| d.crate_name == "zeroize"));
        assert!(diff
            .version_drifts
            .iter()
            .any(|d| d.crate_name == "zcash_transparent"));
    }

    fn provenance(repo: &str, commit: &str) -> ProvenanceConfig {
        ProvenanceConfig {
            target_repo: repo.into(),
            target_commit: commit.into(),
            source_kind: "Cargo.lock".into(),
            corpus_version: env!("CARGO_PKG_VERSION").into(),
            corpus_git_sha: "ci".into(),
            corpus_manifest_sha256: "sha".into(),
        }
    }

    #[test]
    fn serial_binds_target_and_contents_and_timestamp_is_opt_in() {
        let prov = provenance("example/repo", "first");
        let make = |src, p| build_cbom(Vec::new(), Vec::new(), src, p);
        let mut bom = make("one", &prov);
        assert_eq!(bom.serial_number, make("one", &prov).serial_number);
        assert_ne!(bom.serial_number, make("two", &prov).serial_number);
        let prov = provenance("example/repo", "second");
        assert_ne!(bom.serial_number, make("one", &prov).serial_number);
        let json = serde_json::to_value(&bom).expect("JSON");
        assert!(json["metadata"].get("timestamp").is_none());
        assert!(json.get("hygiene_summary").is_none());
        assert!(bom.set_timestamp("invalid").is_err());
        let stamp = "2026-01-01T12:00:00Z";
        bom.set_timestamp(stamp).expect("valid timestamp");
        assert_eq!(bom.metadata.timestamp.as_deref(), Some(stamp));
    }

    #[test]
    fn algorithm_profiles_do_not_assign_levels_to_wrappers() {
        let sha = CdxComponent::new("sha2", "0.10.8");
        let profile = sha
            .crypto_properties
            .expect("SHA profile")
            .algorithm_properties;
        assert_eq!(profile.primitive, "hash");
        assert_eq!(profile.nist_quantum_security_level, Some(2));
        let wrapper = CdxComponent::new("pczt", "0.11.0");
        assert!(wrapper.classified() && wrapper.crypto_properties.is_none());
    }
}
