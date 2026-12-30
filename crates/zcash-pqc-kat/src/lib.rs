//! # Scope
//! Offline model checks and shared manifest format for the pinned codec suite.
//! The TLV and the small threshold map are local fixtures. Their synthetic tag
//! exercises the model only. Full address and PCZT encodings have separate targets.

#![deny(rustdoc::broken_intra_doc_links)]

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MANIFEST_SCHEMA: &str = "zcash.pqc.negative_corpus/2";
/// The only revision supported by this corpus.
pub const PIN: &str = "8b64dad157";

/// Exact Unified Address data typecode for `DataTypecode::PqP2sh` (`unified.rs:157`).
pub const TYPECODE_PQ_P2SH: u8 = 0x04;
/// Exact encoded length of `PqP2shReceiver` (`pq.rs:19`: 1 scheme byte + 32-byte commitment).
pub const PQ_P2SH_RECEIVER_LEN: usize = 33;
/// Exact scheme identifier for `PqScheme::BONSAI` (`pq.rs:34`, ZIP 274).
pub const PQ_SCHEME_BONSAI: u8 = 0x01;

/// Distinguishes syntactic framing rejections from consensus/cryptographic verification failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionClass {
    ParseError,
    VerificationOrConsensusError,
}

/// Upstream `librustzcash` component & specification exercised by a negative vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetComponent {
    Zip273UaPqP2shTlv,
    PcztV3PqThresholdMap,
    /// ZIP 316 encoded text, stored as hex of UTF-8 bytes.
    UnifiedAddress,
    /// Full Postcard-encoded version 3 transaction container.
    PcztV3,
    /// Version 3 container followed by the ZIP 48 threshold body check.
    PcztV3Threshold,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeVector {
    pub vector_id: String,
    pub target_component: TargetComponent,
    pub upstream_reference: String,
    pub mutation_class: String,
    pub description: String,
    pub input_hex: String,
    pub sha256: String,
    pub expected_rejection_class: RejectionClass,
    pub expected_upstream_error_pattern: String,
    pub upstream_commit: String,
    pub reproducer_cmd: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NegativeCorpusManifest {
    pub schema: String,
    pub corpus_version: String,
    pub upstream_repo: String,
    pub upstream_commit: String,
    pub vectors: Vec<NegativeVector>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayReport {
    pub passed: bool,
    pub total_vectors: usize,
    pub matched_vectors: usize,
    pub upstream_vectors_deferred: usize,
    pub failures: Vec<String>,
    pub manifest_sha256: String,
}

/// Lowercase SHA-256 digest of a corpus input.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

fn read_canonical_compact_size(input: &[u8], pos: &mut usize) -> Result<usize, String> {
    if *pos >= input.len() {
        return Err("truncated CompactSize varint".to_string());
    }
    let first = input[*pos];
    *pos += 1;
    match first {
        0x00..=0xFC => Ok(first as usize),
        0xFD => {
            if *pos + 2 > input.len() {
                return Err("truncated 0xFD CompactSize".to_string());
            }
            let val = u16::from_le_bytes([input[*pos], input[*pos + 1]]) as usize;
            *pos += 2;
            if val < 0xFD {
                return Err(format!("non-canonical CompactSize 0xFD encoding for {val}"));
            }
            Ok(val)
        }
        0xFE => {
            if *pos + 4 > input.len() {
                return Err("truncated 0xFE CompactSize".to_string());
            }
            let val = u32::from_le_bytes([
                input[*pos],
                input[*pos + 1],
                input[*pos + 2],
                input[*pos + 3],
            ]) as usize;
            *pos += 4;
            if val <= 0xFFFF {
                return Err(format!("non-canonical CompactSize 0xFE encoding for {val}"));
            }
            Ok(val)
        }
        0xFF => Err("oversized 0xFF CompactSize rejected".to_string()),
    }
}

/// Encode a valid canonical ZIP 273 Unified Address `DataTypecode::PqP2sh` (`0x04`) TLV item.
pub fn encode_valid_ua_pq_p2sh_tlv(scheme: u8, commitment: [u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + PQ_P2SH_RECEIVER_LEN);
    out.push(TYPECODE_PQ_P2SH);
    out.push(PQ_P2SH_RECEIVER_LEN as u8); // 0x21 = 33
    out.push(scheme);
    out.extend_from_slice(&commitment);
    out
}

/// Validate a ZIP 273 `PqP2sh` TLV item under NU8 height rules (`unified.rs` + `pq.rs`).
pub fn validate_ua_pq_p2sh_tlv(bytes: &[u8]) -> Result<(), (RejectionClass, String)> {
    let mut pos = 0usize;
    let typecode = read_canonical_compact_size(bytes, &mut pos)
        .map_err(|e| (RejectionClass::ParseError, e))?;
    if typecode != TYPECODE_PQ_P2SH as usize {
        return Err((
            RejectionClass::ParseError,
            format!("unexpected DataTypecode 0x{typecode:02x} (expected PqP2sh 0x04)"),
        ));
    }
    let item_len = read_canonical_compact_size(bytes, &mut pos)
        .map_err(|e| (RejectionClass::ParseError, e))?;
    if item_len != PQ_P2SH_RECEIVER_LEN {
        return Err((
            RejectionClass::ParseError,
            format!("invalid PqP2shReceiver length {item_len} (expected {PQ_P2SH_RECEIVER_LEN})"),
        ));
    }
    if bytes.len() < pos + item_len {
        return Err((
            RejectionClass::ParseError,
            format!(
                "truncated PqP2shReceiver payload: have {}, need {}",
                bytes.len().saturating_sub(pos),
                item_len
            ),
        ));
    }
    if bytes.len() > pos + item_len {
        return Err((
            RejectionClass::ParseError,
            format!(
                "trailing bytes after PqP2shReceiver TLV ({} extra)",
                bytes.len() - (pos + item_len)
            ),
        ));
    }

    // Per `pq.rs`, any scheme byte parses syntactically, while undefined schemes at NU8 height
    // make the paying transaction invalid (consensus/verification rejection, not parse error).
    let scheme = bytes[pos];
    if scheme != PQ_SCHEME_BONSAI {
        return Err((
            RejectionClass::VerificationOrConsensusError,
            format!("undefined PqScheme 0x{scheme:02x} at NU8 height (only PqScheme::BONSAI = 0x01 defined)"),
        ));
    }
    Ok(())
}

/// Local model of canonicality rules. This map is not a PCZT wire encoding.
/// `[magic: "PCZT"][version: u32 LE = 3][entry_count: CompactSize]` followed by strictly sorted,
/// unique key-value entries:
/// - Key `0x01` (value 2B): `[threshold_m: u8][total_keys_n: u8]` (ZIP 48 Rev 1 requires `2 <= n <= 20` and `1 <= m <= n`)
/// - Key `0x02` (value 1B): optional bundle presence flag (`0x01` non-empty; `0x00` empty bundle MUST be omitted -> ParseError)
/// - Key `0x03` (value 8B): stored PQ signature verification digest (`sha256(b"PCZT-V3-PQ" || [m, n])[..8]`)
pub fn encode_valid_pczt_v3_pq_map(threshold_m: u8, total_keys_n: u8) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PCZT");
    out.extend_from_slice(&3u32.to_le_bytes());
    out.push(3u8); // 3 map entries: keys 0x01, 0x02, 0x03 in strict ascending order

    // Key 0x01: threshold (m, n)
    out.push(0x01);
    out.push(2);
    out.push(threshold_m);
    out.push(total_keys_n);

    // Key 0x02: non-empty PQ bundle marker
    out.push(0x02);
    out.push(1);
    out.push(0x01);

    // Key 0x03: 8-byte signature tag bound to (m, n)
    let mut h = Sha256::new();
    h.update(b"PCZT-V3-PQ");
    h.update([threshold_m, total_keys_n]);
    let digest = h.finalize();
    out.push(0x03);
    out.push(8);
    out.extend_from_slice(&digest[..8]);
    out
}

pub fn validate_pczt_v3_pq_map(bytes: &[u8]) -> Result<(), (RejectionClass, String)> {
    if bytes.len() < 9 || &bytes[0..4] != b"PCZT" {
        return Err((
            RejectionClass::ParseError,
            "missing PCZT magic header".to_string(),
        ));
    }
    let ver = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if ver != 3 {
        return Err((
            RejectionClass::ParseError,
            format!("unexpected PCZT version {ver} (expected v3)"),
        ));
    }
    let mut pos = 8usize;
    let count = read_canonical_compact_size(bytes, &mut pos)
        .map_err(|e| (RejectionClass::ParseError, e))?;

    let mut prev_key: Option<u8> = None;
    let mut threshold: Option<(u8, u8)> = None;
    let mut sig_tag: Option<[u8; 8]> = None;

    for _ in 0..count {
        if pos >= bytes.len() {
            return Err((
                RejectionClass::ParseError,
                "truncated PCZT map key".to_string(),
            ));
        }
        let key = bytes[pos];
        pos += 1;
        if let Some(pk) = prev_key {
            if key == pk {
                return Err((
                    RejectionClass::ParseError,
                    format!("duplicate map key 0x{key:02x} (rejected per pczt/src/v3.rs)"),
                ));
            }
            if key < pk {
                return Err((
                    RejectionClass::ParseError,
                    format!("out-of-order map key 0x{key:02x} after 0x{pk:02x} (rejected per pczt/src/v3.rs)"),
                ));
            }
        }
        prev_key = Some(key);

        let vlen = read_canonical_compact_size(bytes, &mut pos)
            .map_err(|e| (RejectionClass::ParseError, e))?;
        if pos + vlen > bytes.len() {
            return Err((
                RejectionClass::ParseError,
                "truncated PCZT map value".to_string(),
            ));
        }
        let val = &bytes[pos..pos + vlen];
        pos += vlen;

        match key {
            0x01 => {
                if val.len() != 2 {
                    return Err((
                        RejectionClass::ParseError,
                        "threshold entry must be 2 bytes".to_string(),
                    ));
                }
                threshold = Some((val[0], val[1]));
            }
            0x02 => {
                if val == [0x00] {
                    return Err((
                        RejectionClass::ParseError,
                        "empty optional bundle present instead of absent (rejected per pczt/src/v3.rs)".to_string(),
                    ));
                }
            }
            0x03 => {
                if val.len() != 8 {
                    return Err((
                        RejectionClass::ParseError,
                        "signature tag must be 8 bytes".to_string(),
                    ));
                }
                let mut arr = [0u8; 8];
                arr.copy_from_slice(val);
                sig_tag = Some(arr);
            }
            _ => {}
        }
    }

    if pos != bytes.len() {
        return Err((
            RejectionClass::ParseError,
            format!(
                "trailing data after PCZT v3 end ({} extra bytes)",
                bytes.len() - pos
            ),
        ));
    }

    let (m, n) = threshold.ok_or_else(|| {
        (
            RejectionClass::ParseError,
            "missing PQ threshold entry".to_string(),
        )
    })?;
    // Per pczt/src/v3.rs: Spend Finalizer recognizes a ZIP 48 Rev 1 threshold body ONLY with 2..=20 keys.
    if !(2..=20).contains(&n) || m == 0 || m > n {
        return Err((
            RejectionClass::VerificationOrConsensusError,
            format!("PQ threshold ({m}-of-{n}) outside ZIP 48 Rev 1 range 2..=20 keys"),
        ));
    }
    let tag = sig_tag.ok_or_else(|| {
        (
            RejectionClass::VerificationOrConsensusError,
            "missing model tag".to_string(),
        )
    })?;
    let mut h = Sha256::new();
    h.update(b"PCZT-V3-PQ");
    h.update([m, n]);
    let expected = h.finalize();
    if tag != expected[..8] {
        return Err((
            RejectionClass::VerificationOrConsensusError,
            "local model tag mismatch".to_string(),
        ));
    }
    Ok(())
}

/// Validate a model input. Wire cases require the separate upstream crate.
pub fn validate_vector(
    target: TargetComponent,
    bytes: &[u8],
) -> Option<Result<(), (RejectionClass, String)>> {
    match target {
        TargetComponent::Zip273UaPqP2shTlv => Some(validate_ua_pq_p2sh_tlv(bytes)),
        TargetComponent::PcztV3PqThresholdMap => Some(validate_pczt_v3_pq_map(bytes)),
        TargetComponent::UnifiedAddress
        | TargetComponent::PcztV3
        | TargetComponent::PcztV3Threshold => None,
    }
}

/// Build the fifteen offline reference cases for the manifest.
pub fn build_reference_manifest() -> NegativeCorpusManifest {
    let valid_ua = encode_valid_ua_pq_p2sh_tlv(PQ_SCHEME_BONSAI, [0xA5u8; 32]);
    let valid_pczt = encode_valid_pczt_v3_pq_map(2, 3);

    let make_vec = |id: &str,
                    target: TargetComponent,
                    upstream_ref: &str,
                    mutation: &str,
                    desc: &str,
                    bytes: Vec<u8>,
                    expected: RejectionClass| {
        let sha256 = sha256_hex(&bytes);
        let input_hex = hex::encode(&bytes);
        NegativeVector {
            vector_id: id.to_string(),
            target_component: target,
            upstream_reference: upstream_ref.to_string(),
            mutation_class: mutation.to_string(),
            description: desc.to_string(),
            input_hex,
            sha256,
            expected_rejection_class: expected,
            expected_upstream_error_pattern: "not_applicable:offline_model".into(),
            upstream_commit: PIN.to_string(),
            reproducer_cmd: format!(
                "cargo run --bin zcash-pqc-kat -- replay corpus/negative/manifest.json --only {id}"
            ),
        }
    };

    // UA PqP2sh mutations
    let mut ua_bad_len = valid_ua.clone();
    ua_bad_len[1] = 32; // declared 32 instead of 33

    let mut ua_noncanon_len = vec![TYPECODE_PQ_P2SH, 0xFD, 0x21, 0x00, PQ_SCHEME_BONSAI];
    ua_noncanon_len.extend_from_slice(&[0xA5u8; 32]);

    let mut ua_trailing = valid_ua.clone();
    ua_trailing.push(0x00);

    let mut ua_bad_typecode = valid_ua.clone();
    ua_bad_typecode[0] = 0x05;

    let mut ua_scheme_zero = valid_ua.clone();
    ua_scheme_zero[2] = 0x00; // undefined scheme 0x00

    let mut ua_scheme_future = valid_ua.clone();
    ua_scheme_future[2] = 0x02; // undefined scheme 0x02 at NU8 height

    // PCZT v3 mutations (exact pczt/src/v3.rs rules)
    let mut pczt_trailing = valid_pczt.clone();
    pczt_trailing.push(0x99);

    // Non-canonical CompactSize for entry_count=3 (0xFD 0x03 0x00 instead of 0x03)
    let mut pczt_noncanon_varint = Vec::new();
    pczt_noncanon_varint.extend_from_slice(&valid_pczt[..8]);
    pczt_noncanon_varint.extend_from_slice(&[0xFD, 0x03, 0x00]);
    pczt_noncanon_varint.extend_from_slice(&valid_pczt[9..]);

    // Duplicate map key (0x01 repeated twice)
    let mut pczt_dup_key = Vec::new();
    pczt_dup_key.extend_from_slice(b"PCZT");
    pczt_dup_key.extend_from_slice(&3u32.to_le_bytes());
    pczt_dup_key.push(2);
    pczt_dup_key.extend_from_slice(&[0x01, 2, 2, 3, 0x01, 2, 2, 3]);

    // Out-of-order map keys (0x02 before 0x01)
    let mut pczt_unsorted = Vec::new();
    pczt_unsorted.extend_from_slice(b"PCZT");
    pczt_unsorted.extend_from_slice(&3u32.to_le_bytes());
    pczt_unsorted.push(2);
    pczt_unsorted.extend_from_slice(&[0x02, 1, 0x01, 0x01, 2, 2, 3]);

    // Empty bundle present (key 0x02 = 0x00 instead of absent)
    let mut pczt_empty_bundle = valid_pczt.clone();
    pczt_empty_bundle[15] = 0x00;

    // ZIP 48 Rev 1 threshold out of range: 1-of-1 (min is 2 keys) and 2-of-21 (max is 20 keys)
    let pczt_thresh_1 = encode_valid_pczt_v3_pq_map(1, 1);
    let pczt_thresh_21 = encode_valid_pczt_v3_pq_map(2, 21);

    // Valid framing + valid 2-of-3 threshold, but 1-bit flip in stored PQ signature
    let mut pczt_bad_sig = valid_pczt.clone();
    let last = pczt_bad_sig.len() - 1;
    pczt_bad_sig[last] ^= 0x01;

    let vectors = vec![
        make_vec(
            "neg-zip273-ua-001-truncated-receiver",
            TargetComponent::Zip273UaPqP2shTlv,
            "components/zcash_address/src/kind/unified/pq.rs:PQ_P2SH_RECEIVER_LEN",
            "truncated_payload",
            "Valid 33-byte PqP2shReceiver truncated by 1 byte (32 bytes remaining).",
            valid_ua[..valid_ua.len() - 1].to_vec(),
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip273-ua-002-length-prefix-32",
            TargetComponent::Zip273UaPqP2shTlv,
            "components/zcash_address/src/kind/unified/pq.rs:PQ_P2SH_RECEIVER_LEN",
            "single_byte_length_prefix",
            "Declared CompactSize item length mutated from 33 (0x21) to 32 (0x20).",
            ua_bad_len,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip273-ua-003-noncanonical-varint",
            TargetComponent::Zip273UaPqP2shTlv,
            "components/zcash_address/src/kind/unified.rs:DataTypecode::PqP2sh",
            "non_canonical_varint",
            "Non-canonical 3-byte CompactSize (0xFD 0x21 0x00) used to encode length 33.",
            ua_noncanon_len,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip273-ua-004-trailing-byte",
            TargetComponent::Zip273UaPqP2shTlv,
            "components/zcash_address/src/kind/unified/pq.rs:PqP2shReceiver",
            "trailing_garbage",
            "1-byte trailing garbage appended after valid 33-byte PqP2shReceiver TLV.",
            ua_trailing,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip273-ua-005-unknown-typecode",
            TargetComponent::Zip273UaPqP2shTlv,
            "components/zcash_address/src/kind/unified.rs:DataTypecode",
            "single_byte_typecode_flip",
            "Single-bit flip mutating DataTypecode::PqP2sh (0x04) to Unknown(0x05).",
            ua_bad_typecode,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-zip273-ua-006-undefined-scheme-00",
            TargetComponent::Zip273UaPqP2shTlv,
            "components/zcash_address/src/kind/unified/pq.rs:PqScheme::BONSAI",
            "single_byte_scheme_flip",
            "Syntactically valid 33-byte PqP2shReceiver with undefined PqScheme(0x00) at NU8 height.",
            ua_scheme_zero,
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-zip273-ua-007-undefined-scheme-02",
            TargetComponent::Zip273UaPqP2shTlv,
            "components/zcash_address/src/kind/unified/pq.rs:PqScheme::BONSAI",
            "single_byte_scheme_flip",
            "Syntactically valid 33-byte PqP2shReceiver with undefined PqScheme(0x02) at NU8 height.",
            ua_scheme_future,
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-pczt-v3-001-trailing-data",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:trailing-data-rejection",
            "trailing_garbage",
            "Trailing byte after end of PCZT v3 encoding (must reject per pczt/src/v3.rs).",
            pczt_trailing,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-pczt-v3-002-noncanonical-varint",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:canonical-varint",
            "non_canonical_varint",
            "Non-canonical CompactSize varint (0xFD 0x03 0x00) for PCZT v3 map entry count.",
            pczt_noncanon_varint,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-pczt-v3-003-duplicate-map-key",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:unique-map-keys",
            "duplicate_map_key",
            "PCZT v3 map repeating key 0x01 twice (must reject per pczt/src/v3.rs).",
            pczt_dup_key,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-pczt-v3-004-unsorted-map-keys",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:sorted-map-keys",
            "unsorted_map_keys",
            "PCZT v3 map presenting key 0x02 before key 0x01 (must reject per pczt/src/v3.rs).",
            pczt_unsorted,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-pczt-v3-005-empty-bundle-present",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:absent-empty-bundle",
            "empty_bundle_present",
            "Empty optional bundle encoded as present instead of omitted (must reject per pczt/src/v3.rs).",
            pczt_empty_bundle,
            RejectionClass::ParseError,
        ),
        make_vec(
            "neg-pczt-v3-006-zip48-threshold-1-key",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:zip48-threshold-2-to-20",
            "threshold_below_min",
            "PQ threshold body with 1 key (ZIP 48 Rev 1 requires 2..=20 keys).",
            pczt_thresh_1,
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-pczt-v3-007-zip48-threshold-21-keys",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:zip48-threshold-2-to-20",
            "threshold_above_max",
            "PQ threshold body with 21 keys (ZIP 48 Rev 1 caps threshold at 20 keys).",
            pczt_thresh_21,
            RejectionClass::VerificationOrConsensusError,
        ),
        make_vec(
            "neg-pczt-v3-008-invalid-stored-pq-sig",
            TargetComponent::PcztV3PqThresholdMap,
            "pczt/src/v3.rs:all-or-nothing-pq-sig",
            "single_byte_sig_flip",
            "Single-bit flip in the local 2-of-3 model tag. No signature is verified.",
            pczt_bad_sig,
            RejectionClass::VerificationOrConsensusError,
        ),
    ];

    NegativeCorpusManifest {
        schema: MANIFEST_SCHEMA.to_string(),
        corpus_version: env!("CARGO_PKG_VERSION").to_string(),
        upstream_repo: "zcash/librustzcash".to_string(),
        upstream_commit: PIN.to_string(),
        vectors,
    }
}

pub fn replay_manifest_file(path: &Path, only_id: Option<&str>) -> Result<ReplayReport, String> {
    let raw = fs::read(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let manifest_sha256 = sha256_hex(&raw);
    let manifest: NegativeCorpusManifest =
        serde_json::from_slice(&raw).map_err(|e| format!("Invalid manifest JSON: {e}"))?;

    if manifest.schema != MANIFEST_SCHEMA {
        return Err(format!("Unexpected manifest schema: {}", manifest.schema));
    }

    if manifest.upstream_repo != "zcash/librustzcash"
        || manifest.upstream_commit != PIN
        || manifest.corpus_version != env!("CARGO_PKG_VERSION")
    {
        return Err("Unexpected corpus version or upstream pin".into());
    }
    let expected = build_reference_manifest();
    let mut deferred = 0;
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
        if v.upstream_commit != PIN {
            failures.push(format!("{}: incorrect upstream revision", v.vector_id));
            continue;
        }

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

        let Some(outcome) = validate_vector(v.target_component, &decoded) else {
            deferred += 1;
            continue;
        };
        if v.expected_upstream_error_pattern != "not_applicable:offline_model" {
            failures.push(format!("{}: incorrect model provenance", v.vector_id));
            continue;
        }
        total += 1;
        match outcome {
            Ok(()) => failures.push(format!("{}: model accepted a negative case", v.vector_id)),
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

    for model in &expected.vectors {
        if !seen_ids.contains(&model.vector_id) {
            failures.push(format!("missing reference case {}", model.vector_id));
        }
    }
    if total == 0 {
        failures.push(
            "No model cases selected. Use zcash-pqc-kat-upstream for wire cases.".to_string(),
        );
    }

    Ok(ReplayReport {
        passed: failures.is_empty(),
        total_vectors: total,
        matched_vectors: matched,
        upstream_vectors_deferred: deferred,
        failures,
        manifest_sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_upstream_aligned_vectors_pass() {
        let ua = encode_valid_ua_pq_p2sh_tlv(PQ_SCHEME_BONSAI, [0xA5u8; 32]);
        assert_eq!(ua.len(), 35); // 1 typecode + 1 len + 33 receiver
        assert!(validate_vector(TargetComponent::Zip273UaPqP2shTlv, &ua) == Some(Ok(())));

        let pczt = encode_valid_pczt_v3_pq_map(2, 3);
        assert!(validate_vector(TargetComponent::PcztV3PqThresholdMap, &pczt) == Some(Ok(())));
    }

    #[test]
    fn reference_15_vector_manifest_replays_100_percent_and_catches_drift() {
        let manifest = build_reference_manifest();
        assert_eq!(manifest.vectors.len(), 15);

        let tmp = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target")
            .join(format!("kat-manifest-{}.json", std::process::id()));
        fs::create_dir_all(tmp.parent().expect("target directory")).expect("create target");
        fs::write(&tmp, serde_json::to_string_pretty(&manifest).expect("json")).expect("write");

        let rep = replay_manifest_file(&tmp, None).expect("replay");
        assert!(rep.passed, "failures: {:?}", rep.failures);
        assert_eq!(rep.matched_vectors, 15);

        let mut drifted = manifest;
        drifted.vectors[5].expected_rejection_class = RejectionClass::ParseError;
        fs::write(&tmp, serde_json::to_string_pretty(&drifted).expect("json")).expect("write");
        let drift_rep = replay_manifest_file(&tmp, None).expect("replay drifted");
        assert!(!drift_rep.passed);
        assert!(drift_rep
            .failures
            .iter()
            .any(|f| f.contains("rejection class drift")));

        drifted.vectors.remove(0);
        fs::write(&tmp, serde_json::to_vec(&drifted).expect("json")).expect("write");
        let missing = replay_manifest_file(&tmp, None).expect("replay incomplete");
        assert!(missing
            .failures
            .iter()
            .any(|s| s.contains("missing reference")));
        let _ = fs::remove_file(&tmp);
    }
}
