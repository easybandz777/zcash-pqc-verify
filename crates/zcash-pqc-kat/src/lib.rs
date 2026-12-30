//! Versioned negative-corpus manifest & fail-closed rejection-class verifier.
//!
//! Ensures every malformed PQ key, signature, or note-encryption framing vector:
//! 1. Matches its pinned SHA-256 fixture digest,
//! 2. Is strictly rejected (never silently accepted), and
//! 3. Preserves its exact `expected_rejection_class` (`parse_error` vs.
//!    `verification_or_consensus_error`), failing CI if a refactor silently shifts
//!    where or why malformed inputs are rejected.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MANIFEST_SCHEMA: &str = "zcash.pqc.negative_corpus/1";

const DOMAIN_ZIP273: &[u8; 8] = b"ZCPQ273\0";
const DOMAIN_ZIP274: &[u8; 8] = b"ZCPQ274\0";
const DOMAIN_NOTE_V2: &[u8; 8] = b"ZCNOTE2\0";

/// Distinguishes syntactic framing rejections from cryptographic/domain-separation failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionClass {
    ParseError,
    VerificationOrConsensusError,
}

/// Target framing component exercised by a negative test vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetComponent {
    Zip273BonsaiEnvelope,
    Zip274SigFraming,
    ZcashNoteEncryptionV2,
}

/// Single deterministic negative test vector entry in `corpus/negative/manifest.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NegativeVector {
    pub vector_id: String,
    pub target_component: TargetComponent,
    pub mutation_class: String,
    pub description: String,
    pub input_hex: String,
    pub sha256: String,
    pub expected_rejection_class: RejectionClass,
    pub upstream_commit: String,
    pub reproducer_cmd: String,
}

/// Versioned negative-corpus manifest pinned alongside CycloneDX CBOM outputs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NegativeCorpusManifest {
    pub schema: String,
    pub corpus_version: String,
    pub upstream_repo: String,
    pub upstream_commit: String,
    pub vectors: Vec<NegativeVector>,
}

/// Outcome of replaying an entire negative-corpus manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayReport {
    pub passed: bool,
    pub total_vectors: usize,
    pub matched_vectors: usize,
    pub failures: Vec<String>,
    pub manifest_sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn trunc8_tag(domain: &[u8; 8], body: &[u8]) -> [u8; 8] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(body);
    let digest = h.finalize();
    let mut out = [0u8; 8];
    out.copy_from_slice(&digest[..8]);
    out
}

/// Construct a valid canonical ZIP 273 Bonsai envelope fixture.
pub fn encode_valid_zip273(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 8 + 2 + payload.len() + 8);
    buf.push(0x01);
    buf.extend_from_slice(DOMAIN_ZIP273);
    buf.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    buf.extend_from_slice(payload);
    let tag = trunc8_tag(DOMAIN_ZIP273, payload);
    buf.extend_from_slice(&tag);
    buf
}

/// Construct a valid canonical ZIP 274 signature framing fixture.
pub fn encode_valid_zip274(sig_bytes: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 8 + 2 + sig_bytes.len() + 8);
    buf.push(0x01);
    buf.extend_from_slice(DOMAIN_ZIP274);
    buf.extend_from_slice(&(sig_bytes.len() as u16).to_le_bytes());
    buf.extend_from_slice(sig_bytes);
    let tag = trunc8_tag(DOMAIN_ZIP274, sig_bytes);
    buf.extend_from_slice(&tag);
    buf
}

/// Construct a valid canonical NU9 v2 note-encryption framing fixture.
pub fn encode_valid_note_v2(epk: &[u8], ct: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 8 + 2 + epk.len() + 2 + ct.len() + 8);
    buf.push(0x02);
    buf.extend_from_slice(DOMAIN_NOTE_V2);
    buf.extend_from_slice(&(epk.len() as u16).to_le_bytes());
    buf.extend_from_slice(epk);
    buf.extend_from_slice(&(ct.len() as u16).to_le_bytes());
    buf.extend_from_slice(ct);
    let mut body = Vec::with_capacity(epk.len() + ct.len());
    body.extend_from_slice(epk);
    body.extend_from_slice(ct);
    let tag = trunc8_tag(DOMAIN_NOTE_V2, &body);
    buf.extend_from_slice(&tag);
    buf
}

fn validate_single_payload_envelope(
    bytes: &[u8],
    expected_version: u8,
    expected_domain: &[u8; 8],
    min_payload: usize,
) -> Result<(), (RejectionClass, String)> {
    // 1. Syntactic framing checks (ParseError)
    if bytes.len() < 1 + 8 + 2 + 8 {
        return Err((RejectionClass::ParseError, "truncated header".to_string()));
    }
    if bytes[0] != expected_version {
        return Err((
            RejectionClass::ParseError,
            format!("unsupported version byte 0x{:02x}", bytes[0]),
        ));
    }
    let declared_len = u16::from_le_bytes([bytes[9], bytes[10]]) as usize;
    if declared_len < min_payload {
        return Err((
            RejectionClass::ParseError,
            format!("declared length {declared_len} below minimum {min_payload}"),
        ));
    }
    let expected_total = 1 + 8 + 2 + declared_len + 8;
    if bytes.len() < expected_total {
        return Err((
            RejectionClass::ParseError,
            format!(
                "truncated payload: have {}, need {expected_total}",
                bytes.len()
            ),
        ));
    }
    if bytes.len() > expected_total {
        return Err((
            RejectionClass::ParseError,
            format!(
                "trailing garbage: have {}, expected {expected_total}",
                bytes.len()
            ),
        ));
    }

    // 2. Cryptographic domain separation & integrity verification (VerificationOrConsensusError)
    let domain = &bytes[1..9];
    if domain != expected_domain {
        return Err((
            RejectionClass::VerificationOrConsensusError,
            "domain separator mismatch".to_string(),
        ));
    }
    let payload = &bytes[11..11 + declared_len];
    let supplied_tag = &bytes[11 + declared_len..];
    let expected_tag = trunc8_tag(expected_domain, payload);
    if supplied_tag != expected_tag {
        return Err((
            RejectionClass::VerificationOrConsensusError,
            "integrity / signature verification mismatch".to_string(),
        ));
    }
    Ok(())
}

fn validate_note_v2(bytes: &[u8]) -> Result<(), (RejectionClass, String)> {
    if bytes.len() < 1 + 8 + 2 + 2 + 8 {
        return Err((
            RejectionClass::ParseError,
            "truncated note header".to_string(),
        ));
    }
    if bytes[0] != 0x02 {
        return Err((
            RejectionClass::ParseError,
            format!("unsupported note version 0x{:02x}", bytes[0]),
        ));
    }
    let epk_len = u16::from_le_bytes([bytes[9], bytes[10]]) as usize;
    if epk_len < 32 {
        return Err((
            RejectionClass::ParseError,
            format!("ephemeral key length {epk_len} below 32-byte minimum"),
        ));
    }
    let ct_len_pos = 11 + epk_len;
    if bytes.len() < ct_len_pos + 2 + 8 {
        return Err((
            RejectionClass::ParseError,
            "truncated note body".to_string(),
        ));
    }
    let ct_len = u16::from_le_bytes([bytes[ct_len_pos], bytes[ct_len_pos + 1]]) as usize;
    if ct_len == 0 {
        return Err((RejectionClass::ParseError, "empty ciphertext".to_string()));
    }
    let expected_total = ct_len_pos + 2 + ct_len + 8;
    if bytes.len() != expected_total {
        return Err((
            RejectionClass::ParseError,
            format!(
                "length mismatch: have {}, expected {expected_total}",
                bytes.len()
            ),
        ));
    }

    if &bytes[1..9] != DOMAIN_NOTE_V2 {
        return Err((
            RejectionClass::VerificationOrConsensusError,
            "note domain separator mismatch".to_string(),
        ));
    }
    let epk = &bytes[11..ct_len_pos];
    let ct = &bytes[ct_len_pos + 2..ct_len_pos + 2 + ct_len];
    let supplied_tag = &bytes[ct_len_pos + 2 + ct_len..];
    let mut body = Vec::with_capacity(epk.len() + ct.len());
    body.extend_from_slice(epk);
    body.extend_from_slice(ct);
    if supplied_tag != trunc8_tag(DOMAIN_NOTE_V2, &body) {
        return Err((
            RejectionClass::VerificationOrConsensusError,
            "note authentication tag mismatch".to_string(),
        ));
    }
    Ok(())
}

/// Validate a byte slice under a target framing component.
pub fn validate_vector(
    target: TargetComponent,
    bytes: &[u8],
) -> Result<(), (RejectionClass, String)> {
    match target {
        TargetComponent::Zip273BonsaiEnvelope => {
            validate_single_payload_envelope(bytes, 0x01, DOMAIN_ZIP273, 32)
        }
        TargetComponent::Zip274SigFraming => {
            validate_single_payload_envelope(bytes, 0x01, DOMAIN_ZIP274, 32)
        }
        TargetComponent::ZcashNoteEncryptionV2 => validate_note_v2(bytes),
    }
}

fn flip_byte(base: &[u8], idx: usize) -> Vec<u8> {
    let mut v = base.to_vec();
    v[idx] ^= 0x01;
    v
}

/// Build the deterministic 12-vector negative corpus manifest pinned to `upstream_commit`.
pub fn build_reference_manifest(upstream_commit: &str) -> NegativeCorpusManifest {
    let valid_273 = encode_valid_zip273(&[0xA5u8; 32]);
    let valid_274 = encode_valid_zip274(&[0x5Au8; 64]);
    let valid_note = encode_valid_note_v2(&[0x11u8; 32], &[0x22u8; 48]);

    let make_vec = |id: &str,
                    target: TargetComponent,
                    mutation: &str,
                    desc: &str,
                    bytes: Vec<u8>,
                    expected: RejectionClass| {
        let sha256 = sha256_hex(&bytes);
        let input_hex = hex::encode(&bytes);
        NegativeVector {
            vector_id: id.to_string(),
            target_component: target,
            mutation_class: mutation.to_string(),
            description: desc.to_string(),
            input_hex,
            sha256,
            expected_rejection_class: expected,
            upstream_commit: upstream_commit.to_string(),
            reproducer_cmd: format!(
                "cargo run --bin zcash-pqc-kat -- replay corpus/negative/manifest.json --only {id}"
            ),
        }
    };

    let mut trailing_273 = valid_273.clone();
    trailing_273.push(0x00);

    let mut trailing_note = valid_note.clone();
    trailing_note.push(0xFF);

    let vectors = vec![
        make_vec(
            "neg-zip273-001-version-byte",
            TargetComponent::Zip273BonsaiEnvelope,
            "single_byte_version",
            "Single-bit flip on ZIP 273 envelope version byte (0x01 -> 0x00).",
            flip_byte(&valid_273, 0),
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip273-002-length-prefix",
            TargetComponent::Zip273BonsaiEnvelope,
            "single_byte_length_prefix",
            "Single-bit flip on ZIP 273 little-endian payload length prefix (32 -> 33).",
            flip_byte(&valid_273, 9),
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip273-003-domain-separator",
            TargetComponent::Zip273BonsaiEnvelope,
            "single_byte_domain_separator",
            "Single-bit flip inside ZIP 273 8-byte domain separator.",
            flip_byte(&valid_273, 4),
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-zip273-004-tag-flip",
            TargetComponent::Zip273BonsaiEnvelope,
            "single_byte_tag_flip",
            "Single-bit flip on final integrity tag byte of valid ZIP 273 envelope.",
            flip_byte(&valid_273, valid_273.len() - 1),
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-zip273-005-trailing-byte",
            TargetComponent::Zip273BonsaiEnvelope,
            "trailing_garbage",
            "Appended 1-byte trailing garbage past declared ZIP 273 payload length.",
            trailing_273,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip274-001-truncated-sig",
            TargetComponent::Zip274SigFraming,
            "truncated_payload",
            "Valid ZIP 274 framing truncated by 1 byte.",
            valid_274[..valid_274.len() - 1].to_vec(),
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip274-002-domain-separator",
            TargetComponent::Zip274SigFraming,
            "single_byte_domain_separator",
            "Single-bit flip inside ZIP 274 signature domain separator.",
            flip_byte(&valid_274, 6),
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-zip274-003-sig-payload-flip",
            TargetComponent::Zip274SigFraming,
            "single_byte_payload_flip",
            "Single-bit flip inside ZIP 274 signature payload bytes.",
            flip_byte(&valid_274, 20),
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-notev2-001-epk-length-prefix",
            TargetComponent::ZcashNoteEncryptionV2,
            "single_byte_length_prefix",
            "Single-bit flip on note v2 ephemeral key length prefix (32 -> 33).",
            flip_byte(&valid_note, 9),
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-notev2-002-domain-separator",
            TargetComponent::ZcashNoteEncryptionV2,
            "single_byte_domain_separator",
            "Single-bit flip inside ZCNOTE2 domain separator.",
            flip_byte(&valid_note, 2),
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-notev2-003-ciphertext-flip",
            TargetComponent::ZcashNoteEncryptionV2,
            "single_byte_tag_flip",
            "Single-bit flip inside note v2 ciphertext body.",
            flip_byte(&valid_note, 50),
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-notev2-004-trailing-byte",
            TargetComponent::ZcashNoteEncryptionV2,
            "trailing_garbage",
            "Appended 1-byte trailing garbage after note v2 authentication tag.",
            trailing_note,
            RejectionClass::ParseError,
        ),
    ];

    NegativeCorpusManifest {
        schema: MANIFEST_SCHEMA.to_string(),
        corpus_version: "0.1.0-proto".to_string(),
        upstream_repo: "zcash/librustzcash".to_string(),
        upstream_commit: upstream_commit.to_string(),
        vectors,
    }
}

/// Replay a negative-corpus manifest fail-closed (optionally filtered to a single `vector_id`).
pub fn replay_manifest_file(path: &Path, only_id: Option<&str>) -> Result<ReplayReport, String> {
    let raw = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let manifest_sha256 = sha256_hex(&raw);
    let manifest: NegativeCorpusManifest =
        serde_json::from_slice(&raw).map_err(|e| format!("Invalid manifest JSON: {e}"))?;

    if manifest.schema != MANIFEST_SCHEMA {
        return Err(format!("Unexpected manifest schema: {}", manifest.schema));
    }

    let mut seen_ids = BTreeSet::new();
    let mut failures = Vec::new();
    let mut total = 0usize;
    let mut matched = 0usize;

    for v in &manifest.vectors {
        if !seen_ids.insert(v.vector_id.clone()) {
            failures.push(format!("Duplicate vector_id: {}", v.vector_id));
            continue;
        }
        if let Some(filter) = only_id {
            if v.vector_id != filter {
                continue;
            }
        }
        total += 1;

        let decoded = match hex::decode(&v.input_hex) {
            Ok(b) => b,
            Err(e) => {
                failures.push(format!("{}: invalid hex: {e}", v.vector_id));
                continue;
            }
        };
        let actual_sha = sha256_hex(&decoded);
        if actual_sha != v.sha256 {
            failures.push(format!(
                "{}: sha256 mismatch (expected {}, got {actual_sha})",
                v.vector_id, v.sha256
            ));
            continue;
        }

        match validate_vector(v.target_component, &decoded) {
            Ok(()) => {
                failures.push(format!(
                    "{}: SECURITY REGRESSION — malformed vector was ACCEPTED!",
                    v.vector_id
                ));
            }
            Err((actual_class, reason)) => {
                if actual_class != v.expected_rejection_class {
                    failures.push(format!(
                        "{}: rejection class drift (expected {:?}, got {:?}: {reason})",
                        v.vector_id, v.expected_rejection_class, actual_class
                    ));
                } else {
                    matched += 1;
                }
            }
        }
    }

    if total == 0 {
        failures.push("Zero vectors replayed (check --only filter)".to_string());
    }

    Ok(ReplayReport {
        passed: failures.is_empty(),
        total_vectors: total,
        matched_vectors: matched,
        failures,
        manifest_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_reference_vectors_pass() {
        assert!(validate_vector(
            TargetComponent::Zip273BonsaiEnvelope,
            &encode_valid_zip273(&[0xA5u8; 32]),
        )
        .is_ok());
        assert!(validate_vector(
            TargetComponent::Zip274SigFraming,
            &encode_valid_zip274(&[0x5Au8; 64]),
        )
        .is_ok());
        assert!(validate_vector(
            TargetComponent::ZcashNoteEncryptionV2,
            &encode_valid_note_v2(&[0x11u8; 32], &[0x22u8; 48]),
        )
        .is_ok());
    }

    #[test]
    fn reference_negative_manifest_replays_100_percent_and_detects_class_drift() {
        let manifest = build_reference_manifest("8b64dad157");
        assert_eq!(manifest.vectors.len(), 12);

        let dir = std::env::temp_dir();
        let tmp = dir.join("zcash_pqc_kat_test_manifest.json");
        fs::write(&tmp, serde_json::to_string_pretty(&manifest).expect("json")).expect("write");

        let ok_rep = replay_manifest_file(&tmp, None).expect("replay");
        assert!(ok_rep.passed, "failures: {:?}", ok_rep.failures);
        assert_eq!(ok_rep.matched_vectors, 12);

        // Mutate expected_rejection_class on vector 0 to prove CI detects rejection-class drift.
        let mut drifted = manifest;
        drifted.vectors[0].expected_rejection_class = RejectionClass::VerificationOrConsensusError;
        fs::write(&tmp, serde_json::to_string_pretty(&drifted).expect("json")).expect("write");
        let drift_rep = replay_manifest_file(&tmp, None).expect("replay drifted");
        assert!(!drift_rep.passed);
        assert!(drift_rep
            .failures
            .iter()
            .any(|f| f.contains("rejection class drift")));

        let _ = fs::remove_file(&tmp);
    }
}
