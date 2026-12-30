//! CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) generator for Zcash Rust workspaces.
//!
//! Scans `Cargo.toml` dependency graphs (`[workspace.dependencies]` and `[dependencies]`),
//! classifies cryptographic crates by Shor/Grover quantum risk and constant-time/zeroize
//! hygiene, and binds every emitted CBOM to the exact upstream target commit and versioned
//! negative-corpus manifest SHA-256.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Quantum risk and security hygiene classification for a Zcash cryptographic dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuantumRisk {
    /// Public-key or curve primitive vulnerable to Shor's algorithm (requires PQ migration).
    ShorBroken,
    /// Protocol/wallet crate actively transitioning toward NU8/NU9 post-quantum mechanisms.
    HybridOrPqTransition,
    /// Symmetric cipher, hash, or KDF whose security margin is halved by Grover's algorithm.
    GroverHalved,
    /// Memory-clearing or constant-time side-channel hygiene primitive (`zeroize`, `subtle`).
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
        crate_name: "bip32",
        primitive_family: "secp256k1 HD key derivation",
        quantum_risk: QuantumRisk::ShorBroken,
        zcash_role: "Transparent hierarchical key derivation",
        migration_note: "Isolate classical transparent derivation from NU8/NU9 post-quantum key trees.",
    },
    CrateRule {
        crate_name: "ed25519-zebra",
        primitive_family: "Ed25519 (Curve25519)",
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
        zcash_role: "Transparent & Bonsai post-quantum transparent inputs/outputs",
        migration_note: "High-priority target for ZIP 273/274 Bonsai negative-corpus and zeroize checks.",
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
        crate_name: "zcash_pool_migration",
        primitive_family: "Cross-pool shielded/PQ migration orchestration",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Pool migration signature checks and state transitions",
        migration_note: "Validate signature-only trust boundaries during migration flows.",
    },
    CrateRule {
        crate_name: "pczt",
        primitive_family: "Partially Constructed Zcash Transactions (ZIP 374)",
        quantum_risk: QuantumRisk::HybridOrPqTransition,
        zcash_role: "Hardware-wallet / multi-party PQ transparent & shielded signing",
        migration_note: "High-value untrusted parser boundary for negative corpus and round-trip checks.",
    },
    CrateRule {
        crate_name: "blake2b_simd",
        primitive_family: "BLAKE2b-512 / 256 cryptographic hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Sighash, key derivation, and Bonsai hash-based foundations",
        migration_note: "Retains >=128-bit post-quantum collision/preimage margin at >=256-bit output sizes.",
    },
    CrateRule {
        crate_name: "blake2s_simd",
        primitive_family: "BLAKE2s-256 cryptographic hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Sapling/Orchard PRF, CRH, and commitment hashing",
        migration_note: "Retains 128-bit post-quantum preimage margin under Grover's algorithm.",
    },
    CrateRule {
        crate_name: "ripemd",
        primitive_family: "RIPEMD-160 legacy hash",
        quantum_risk: QuantumRisk::GroverHalved,
        zcash_role: "Legacy transparent P2PKH address hashing",
        migration_note: "80-bit post-quantum preimage margin; superseded by NU8 PQ transparent addresses.",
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
        migration_note: "Confirm presence in every crate handling Bonsai/PQ or shielded secret keys.",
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
    pub corpus_version: String,
    pub corpus_git_sha: String,
    pub corpus_manifest_sha256: String,
}

/// Key-value property item inside CycloneDX 1.6 JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CdxProperty {
    pub name: String,
    pub value: String,
}

/// CycloneDX 1.6 cryptographic component entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdxComponent {
    #[serde(rename = "type")]
    pub component_type: String,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub properties: Vec<CdxProperty>,
}

/// Top-level CycloneDX metadata section.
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

/// Aggregate risk & hygiene counters for quick CI and reviewer inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HygieneSummary {
    pub total_crypto_components: usize,
    pub shor_broken_count: usize,
    pub hybrid_or_pq_transition_count: usize,
    pub grover_halved_count: usize,
    pub hygiene_primitive_count: usize,
    pub has_zeroize: bool,
    pub has_subtle: bool,
}

/// CycloneDX 1.6 CBOM document with joint corpus provenance metadata.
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

/// Compute lowercase hex SHA-256 of any file on disk.
pub fn sha256_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

fn extract_dep_entries(
    table: &toml::map::Map<String, toml::Value>,
    out: &mut BTreeMap<String, String>,
) {
    for (alias, val) in table {
        match val {
            toml::Value::String(ver) => {
                out.entry(alias.clone()).or_insert_with(|| ver.clone());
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
                out.entry(real_name).or_insert(ver);
            }
            _ => {}
        }
    }
}

/// Parse `[workspace.dependencies]` and `[dependencies]` from a `Cargo.toml` string.
pub fn parse_cargo_dependencies(toml_src: &str) -> Result<BTreeMap<String, String>, String> {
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

/// Build a deterministic CycloneDX 1.6 CBOM from parsed Cargo dependencies and provenance metadata.
pub fn build_cbom(deps: &BTreeMap<String, String>, prov: &ProvenanceConfig) -> CycloneDxCbom {
    let mut components = Vec::new();
    let mut shor_broken_count = 0usize;
    let mut hybrid_or_pq_transition_count = 0usize;
    let mut grover_halved_count = 0usize;
    let mut hygiene_primitive_count = 0usize;
    let mut has_zeroize = false;
    let mut has_subtle = false;

    for (crate_name, version) in deps {
        let Some(rule) = ZCASH_CRYPTO_RULES
            .iter()
            .find(|r| r.crate_name == crate_name.as_str())
        else {
            continue;
        };

        match rule.quantum_risk {
            QuantumRisk::ShorBroken => shor_broken_count += 1,
            QuantumRisk::HybridOrPqTransition => hybrid_or_pq_transition_count += 1,
            QuantumRisk::GroverHalved => grover_halved_count += 1,
            QuantumRisk::HygienePrimitive => hygiene_primitive_count += 1,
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

    let summary = HygieneSummary {
        total_crypto_components: components.len(),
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

/// Scan a `Cargo.toml` file on disk and return a CycloneDX 1.6 CBOM.
pub fn scan_cargo_manifest(
    cargo_toml_path: &Path,
    prov: &ProvenanceConfig,
) -> Result<CycloneDxCbom, String> {
    let src = fs::read_to_string(cargo_toml_path)
        .map_err(|e| format!("Failed reading {}: {e}", cargo_toml_path.display()))?;
    let deps = parse_cargo_dependencies(&src)?;
    Ok(build_cbom(&deps, prov))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_aliased_workspace_crates_and_classifies_risks() {
        let sample = r#"
[workspace.dependencies]
secp256k1 = { version = "0.33", default-features = false }
sapling = { package = "sapling-crypto", version = "0.10.1" }
transparent = { package = "zcash_transparent", version = "0.13.1" }
orchard = "0.17"
blake2s_simd = "1"
zeroize = "1.7"
serde = "1.0"
"#;
        let deps = parse_cargo_dependencies(sample).expect("parse sample");
        assert_eq!(
            deps.get("sapling-crypto").map(String::as_str),
            Some("0.10.1")
        );
        assert_eq!(
            deps.get("zcash_transparent").map(String::as_str),
            Some("0.13.1")
        );

        let prov = ProvenanceConfig {
            target_repo: "zcash/librustzcash".to_string(),
            target_commit: "8b64dad157".to_string(),
            corpus_version: "0.1.0-proto".to_string(),
            corpus_git_sha: "local-test".to_string(),
            corpus_manifest_sha256: "deadbeef".to_string(),
        };
        let cbom = build_cbom(&deps, &prov);
        assert_eq!(cbom.bom_format, "CycloneDX");
        assert_eq!(cbom.spec_version, "1.6");
        assert_eq!(cbom.hygiene_summary.total_crypto_components, 6);
        assert_eq!(cbom.hygiene_summary.shor_broken_count, 1);
        assert_eq!(cbom.hygiene_summary.hybrid_or_pq_transition_count, 3);
        assert_eq!(cbom.hygiene_summary.grover_halved_count, 1);
        assert_eq!(cbom.hygiene_summary.hygiene_primitive_count, 1);
        assert!(cbom.hygiene_summary.has_zeroize);
        assert!(!cbom.hygiene_summary.has_subtle);
        assert!(cbom
            .metadata
            .properties
            .iter()
            .any(|p| p.name == "zcash:corpus_manifest_sha256" && p.value == "deadbeef"));
    }

    #[test]
    fn scans_pinned_librustzcash_and_zebra_snapshots_when_present() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let lrz = root.join("examples/upstream_snapshots/librustzcash_8b64dad157_Cargo.toml");
        let zeb = root.join("examples/upstream_snapshots/zebra_42a0218c69_Cargo.toml");
        if lrz.is_file() {
            let prov = ProvenanceConfig {
                target_repo: "zcash/librustzcash".to_string(),
                target_commit: "8b64dad157".to_string(),
                corpus_version: "0.1.0-proto".to_string(),
                corpus_git_sha: "ci".to_string(),
                corpus_manifest_sha256: "test".to_string(),
            };
            let cbom = scan_cargo_manifest(&lrz, &prov).expect("scan librustzcash snapshot");
            assert!(cbom.hygiene_summary.total_crypto_components >= 12);
            assert!(cbom.hygiene_summary.has_zeroize);
        }
        if zeb.is_file() {
            let prov = ProvenanceConfig {
                target_repo: "ZcashFoundation/zebra".to_string(),
                target_commit: "42a0218c69".to_string(),
                corpus_version: "0.1.0-proto".to_string(),
                corpus_git_sha: "ci".to_string(),
                corpus_manifest_sha256: "test".to_string(),
            };
            let cbom = scan_cargo_manifest(&zeb, &prov).expect("scan zebra snapshot");
            assert!(cbom.hygiene_summary.total_crypto_components >= 10);
        }
    }
}
