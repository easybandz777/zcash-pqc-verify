//! Deterministic wire encodings for the pinned, documented codec cases.
//! Expected outcomes are fixed independently of the decoders under test.

use bech32::Hrp;
use zcash_address::unified::Bech32mZip316;
use zcash_pqc_kat::{
    encode_valid_ua_pq_p2sh_tlv, sha256_hex, NegativeCorpusManifest, NegativeVector,
    RejectionClass, TargetComponent, MANIFEST_SCHEMA, PIN, PQ_SCHEME_BONSAI,
};
use zcash_transparent::bundle::pq::{bonsai::PUBLIC_KEY_BYTES, Commitment};

/// Mainnet, transparent-including Unified Address (revision 2).
const HRP: &str = "tu";
const PADDING_LEN: usize = 16;
pub(super) const COMMITMENT: [u8; 32] = [0xa5; 32];
/// Empty V7 PCZT from pczt/src/v3.rs, V3_VECTOR (MIT OR Apache-2.0).
pub(super) const EMPTY_PCZT: &str =
    "50435a540300000007a0c69ebc0892e18497040000070b8501830000000000";
const BUNDLE_COUNT: usize = 4;
const HEADER_LEN: usize = 8;

fn bech32m(data: &[u8]) -> Result<Vec<u8>, String> {
    let hrp = Hrp::parse(HRP).map_err(|e| e.to_string())?;
    bech32::encode::<Bech32mZip316>(hrp, data)
        .map(String::into_bytes)
        .map_err(|e| e.to_string())
}

fn address(mut items: Vec<u8>, invalid_padding: bool) -> Result<Vec<u8>, String> {
    let mut padding = [0; PADDING_LEN];
    padding[..HRP.len()].copy_from_slice(HRP.as_bytes());
    padding[PADDING_LEN - 1] = u8::from(invalid_padding);
    items.extend(padding);
    f4jumble::f4jumble_mut(&mut items).map_err(|e| e.to_string())?;
    bech32m(&items)
}

pub(super) fn receiver(scheme: u8) -> Result<Vec<u8>, String> {
    let item = encode_valid_ua_pq_p2sh_tlv(scheme, COMMITMENT);
    address(item, false)
}

fn case(
    target: TargetComponent,
    mutation: &str,
    description: &str,
    input: Vec<u8>,
    class: RejectionClass,
    upstream_result: &str,
    local_policy_result: Option<&str>,
) -> NegativeVector {
    let (prefix, reference) = match target {
        TargetComponent::UnifiedAddress => ("ua", "components/zcash_address/src/kind/unified.rs"),
        TargetComponent::PcztV3 => ("pczt", "pczt/src/v3.rs"),
        TargetComponent::PcztV3Threshold => {
            ("pczt", "zcash_transparent/src/bundle/pq/threshold.rs")
        }
        _ => unreachable!("only wire cases are constructed here"),
    };
    let id = format!("wire-{prefix}-{mutation}");
    NegativeVector {
        reproducer_cmd: format!("cargo run --locked -p zcash-pqc-kat-upstream -- replay corpus/negative/manifest.json --only {id}"),
        vector_id: id,
        target_component: target,
        upstream_reference: Some(reference.into()),
        upstream_commit: PIN.into(),
        mutation_class: mutation.into(),
        description: description.into(),
        input_hex: hex::encode(&input),
        sha256: sha256_hex(&input),
        expected_rejection_class: class,
        upstream_result: Some(upstream_result.into()),
        local_policy_result: local_policy_result.map(String::from),
    }
}

fn addresses() -> Result<Vec<NegativeVector>, String> {
    let valid = encode_valid_ua_pq_p2sh_tlv(PQ_SCHEME_BONSAI, COMMITMENT);
    let mut short = valid.clone();
    short.pop();
    short[1] -= 1;
    let mut long = valid.clone();
    long.push(0);
    long[1] += 1;
    let doubled = valid.repeat(2);
    // This case has a valid checksum but too few bytes to apply F4Jumble.
    let too_short = vec![0; *f4jumble::VALID_LENGTH.start() - 1];
    let invalid = "unified::ParseError::InvalidEncoding(Invalid address for typecode 4)";
    let parse = |id, desc, input, pattern| {
        case(
            TargetComponent::UnifiedAddress,
            id,
            desc,
            input,
            RejectionClass::ContainerDecodeError,
            pattern,
            None,
        )
    };
    let policy = |id, input| {
        case(
            TargetComponent::UnifiedAddress,
            id,
            "Both entry points in zcash_address preserve the scheme. The local NU8 payment policy requires Bonsai.",
            input,
            RejectionClass::LocalPolicyError,
            "Ok(PqP2sh)",
            Some("local::UndefinedScheme"),
        )
    };
    Ok(vec![
        parse(
            "receiver-32",
            "32-byte PqP2sh receiver.",
            address(short, false)?,
            invalid,
        ),
        parse(
            "receiver-34",
            "34-byte PqP2sh receiver.",
            address(long, false)?,
            invalid,
        ),
        parse(
            "jumble-length",
            "Payload one byte below the F4Jumble minimum.",
            bech32m(&too_short)?,
            "unified::ParseError::InvalidEncoding(F4Jumble decoding failed)",
        ),
        parse(
            "duplicate",
            "Two PqP2sh receivers.",
            address(doubled, false)?,
            "unified::ParseError::DuplicateTypecode(PQ_P2SH)",
        ),
        parse(
            "padding",
            "Nonzero final byte in the inner HRP padding.",
            address(valid, true)?,
            "unified::ParseError::InvalidEncoding(Invalid padding bytes)",
        ),
        policy("scheme-00", receiver(0)?),
        policy("scheme-02", receiver(2)?),
    ])
}

/// Embed the ZIP 48 count-boundary examples in a v3 transparent bundle.
/// The envelope carries one PQ input and no signatures, origins or outputs.
fn threshold_pczt(canonical: &[u8], keys: u8) -> Result<Vec<u8>, String> {
    const CHECK_PQ_SIG: u8 = 0xba;
    const CHECK_PQ_SIG_ADD: u8 = 0xbc;
    const ONE_EQUAL: [u8; 2] = [0x51, 0x9c]; // OP_1 OP_NUMEQUAL
    let mut body = Vec::new();
    for i in 1..=keys {
        body.push(PUBLIC_KEY_BYTES as u8);
        body.extend([i; PUBLIC_KEY_BYTES]);
        body.push(if i == 1 {
            CHECK_PQ_SIG
        } else {
            CHECK_PQ_SIG_ADD
        });
    }
    body.extend(ONE_EQUAL);
    let mut bytes = canonical[..canonical.len() - BUNDLE_COUNT].to_vec();
    bytes.extend([1, 0, 0, 1]); // Present, no legacy entries, one PQ input.
    bytes.extend([0x11; 32]); // Fixture transaction ID.
    bytes.extend([0; 5]); // Index zero, no sequence, lock times or input script.
    bytes.extend([18, 0, PQ_SCHEME_BONSAI]); // Fee 7 + ZIP 233 amount 11, format 0.
    bytes.extend(Commitment::from_body(&body).as_bytes());
    let encoded = postcard::to_allocvec(&Some(body)).map_err(|e| e.to_string())?;
    bytes.extend(encoded);
    bytes.extend([0; 7]); // Three maps, PQ output list, three absent bundles.
    Ok(bytes)
}

fn transactions() -> Result<Vec<NegativeVector>, String> {
    let canonical = hex::decode(EMPTY_PCZT).map_err(|e| e.to_string())?;
    let bundles = canonical.len() - BUNDLE_COUNT;
    let replace = |offset, replacement: &[u8]| {
        let mut bytes = canonical.clone();
        bytes.splice(offset..=offset, replacement.iter().copied());
        bytes
    };
    let mut trailing = canonical.clone();
    trailing.push(0);
    let parse = |id, desc, input| {
        case(
            TargetComponent::PcztV3,
            id,
            desc,
            input,
            RejectionClass::ContainerDecodeError,
            "pczt::ParseError::NonCanonical",
            None,
        )
    };
    let key_count = |id, desc, input, pattern| {
        case(
            TargetComponent::PcztV3Threshold,
            id,
            desc,
            input,
            RejectionClass::BodyParseError,
            pattern,
            None,
        )
    };
    Ok(vec![
        case(
            TargetComponent::PcztV3,
            "trailing",
            "Extra byte after the last bundle.",
            trailing,
            RejectionClass::ContainerDecodeError,
            "pczt::ParseError::TrailingData",
            None,
        ),
        parse(
            "varint",
            "Overlong Postcard varint for transaction version 7.",
            replace(HEADER_LEN, &[0x87, 0]),
        ),
        parse(
            "duplicate",
            "Repeated Global.proprietary key.",
            replace(bundles - 1, &[2, 1, b'k', 1, 1, 1, b'k', 1, 2]),
        ),
        parse(
            "unsorted",
            "Out-of-order Global.proprietary keys.",
            replace(bundles - 1, &[2, 1, b'z', 0, 1, b'a', 0]),
        ),
        parse(
            "empty",
            "Present transparent bundle with four empty lists.",
            replace(bundles, &[1, 0, 0, 0, 0]),
        ),
        key_count(
            "threshold-1",
            "Canonical PCZT. The ZIP 48 key-count check rejects n=1 (below 2).",
            threshold_pczt(&canonical, 1)?,
            "Ok(Pczt) -> ThresholdBodyError::KeyCount(1)",
        ),
        key_count(
            "threshold-21",
            "Canonical PCZT. The ZIP 48 key-count check rejects n=21 (exceeds 20).",
            threshold_pczt(&canonical, 21)?,
            "Ok(Pczt) -> ThresholdBodyError::KeyCount(21)",
        ),
    ])
}

pub(super) fn manifest() -> Result<NegativeCorpusManifest, String> {
    let mut vectors = addresses()?;
    vectors.extend(transactions()?);
    Ok(NegativeCorpusManifest {
        schema: MANIFEST_SCHEMA.into(),
        corpus_version: env!("CARGO_PKG_VERSION").into(),
        upstream_repo: "zcash/librustzcash".into(),
        upstream_commit: PIN.into(),
        vectors,
    })
}
