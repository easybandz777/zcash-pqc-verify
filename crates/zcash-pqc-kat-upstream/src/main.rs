//! # Scope
//! Replay the versioned, fixed interoperability cases from the pinned workspace.
//! Decoder outcomes and checks made after successful decoding are distinct.

#![deny(rustdoc::broken_intra_doc_links)]

use std::{env, fs, path::Path};

use pczt::{ParseError as PcztError, Pczt};
use serde_json::json;
use zcash_address::{
    unified::{
        Address, Container, Encoding, ParseError as UaError, PqScheme, Receiver, Revision, Typecode,
    },
    ParseError as AddressError, ZcashAddress,
};
use zcash_pqc_kat::{
    encode_valid_ua_pq_p2sh_tlv, replay_manifest_file, sha256_hex, validate_ua_pq_p2sh_tlv,
    NegativeCorpusManifest, NegativeVector, RejectionClass, TargetComponent,
};
use zcash_script::script::Code;
use zcash_transparent::bundle::pq::threshold::{ThresholdBody, ThresholdBodyError};

mod fixtures;

type Outcome = (RejectionClass, String);

fn decode_address(bytes: &[u8]) -> Result<Result<PqScheme, UaError>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| e.to_string())?;
    let top = ZcashAddress::try_from_encoded(text);
    match Address::decode(text) {
        Err(e) => {
            let agrees = match top {
                Err(AddressError::InvalidEncoding) => matches!(e, UaError::InvalidEncoding(_)),
                Err(AddressError::Unified(inner)) => inner == e,
                _ => false,
            };
            if !agrees {
                return Err("address decoders disagree".into());
            }
            Ok(Err(e))
        }
        Ok((network, rev, addr)) => {
            let general = top.map_err(|e| e.to_string())?;
            if rev != Revision::R2 || addr.encode(&network) != text || general.to_string() != text {
                return Err("revision or address round trip changed".into());
            }
            match addr.items().as_slice() {
                [Receiver::PqP2sh(r)] if r.commitment() == &fixtures::COMMITMENT => {
                    Ok(Ok(r.scheme()))
                }
                _ => Err("unexpected receiver contents".into()),
            }
        }
    }
}

fn address_outcome(bytes: &[u8]) -> Result<Outcome, String> {
    let pattern = match decode_address(bytes)? {
        Err(UaError::InvalidEncoding(msg))
            if msg.starts_with("Invalid address for typecode 4: ") =>
        {
            "unified::ParseError::InvalidEncoding(Invalid address for typecode 4)"
        }
        Err(UaError::InvalidEncoding(msg)) if msg.starts_with("F4Jumble decoding failed: ") => {
            "unified::ParseError::InvalidEncoding(F4Jumble decoding failed)"
        }
        Err(UaError::InvalidEncoding(msg)) if msg == "Invalid padding bytes" => {
            "unified::ParseError::InvalidEncoding(Invalid padding bytes)"
        }
        Err(UaError::DuplicateTypecode(Typecode::PQ_P2SH)) => {
            "unified::ParseError::DuplicateTypecode(PQ_P2SH)"
        }
        Err(other) => return Err(format!("unexpected address error {other:?}")),
        Ok(scheme) => {
            let id = scheme.to_u8();
            if bytes != fixtures::receiver(id)? {
                return Err("decoded scheme does not match the address".into());
            }
            let item = encode_valid_ua_pq_p2sh_tlv(id, fixtures::COMMITMENT);
            let (class, _) = validate_ua_pq_p2sh_tlv(&item)
                .err()
                .ok_or("address also passed the local payment policy")?;
            return Ok((class, "Ok(PqP2sh) -> local::UndefinedScheme".into()));
        }
    };
    Ok((RejectionClass::ParseError, pattern.into()))
}

fn pczt_outcome(bytes: &[u8], check_body: bool) -> Result<Outcome, String> {
    let parsed = Pczt::parse(bytes);
    if check_body {
        let pczt = parsed.map_err(|e| format!("expected a canonical PCZT, got {e:?}"))?;
        let [input] = pczt.transparent().pq_inputs().as_slice() else {
            return Err("expected one PQ input".into());
        };
        let body = input.body().as_ref().ok_or("missing threshold body")?;
        let code = Code(body.clone());
        return match ThresholdBody::parse(&code) {
            Err(ThresholdBodyError::KeyCount(n)) => Ok((
                RejectionClass::VerificationOrConsensusError,
                format!("Ok(Pczt) -> ThresholdBodyError::KeyCount({n})"),
            )),
            _ => Err("expected threshold key count rejection".into()),
        };
    }
    let pattern = match parsed {
        Err(PcztError::NonCanonical) => "pczt::ParseError::NonCanonical",
        Err(PcztError::TrailingData) => "pczt::ParseError::TrailingData",
        Err(other) => return Err(format!("unexpected PCZT error {other:?}")),
        Ok(_) => return Err("unexpected PCZT acceptance".into()),
    };
    Ok((RejectionClass::ParseError, pattern.into()))
}

fn check(v: &NegativeVector) -> Result<Outcome, String> {
    let bytes = hex::decode(&v.input_hex).map_err(|e| e.to_string())?;
    let (class, pattern) = match v.target_component {
        TargetComponent::UnifiedAddress => address_outcome(&bytes),
        TargetComponent::PcztV3 => pczt_outcome(&bytes, false),
        TargetComponent::PcztV3Threshold => pczt_outcome(&bytes, true),
        _ => return Err("expected a wire case".into()),
    }?;
    if class != v.expected_rejection_class || pattern != v.expected_upstream_error_pattern {
        return Err(format!("rejection drift, got {class:?} {pattern}"));
    }
    Ok((class, pattern))
}

fn replay(path: &Path, only: Option<&str>, out: Option<&Path>) -> Result<(), String> {
    let raw = fs::read(path).map_err(|e| e.to_string())?;
    let data: NegativeCorpusManifest = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    if data != fixtures::manifest()? {
        return Err("manifest differs from pinned fixtures, digests or expectations".into());
    }
    let mut observations = Vec::new();
    let mut models = 0;
    for v in &data.vectors {
        if only.is_some_and(|id| id != v.vector_id) {
            continue;
        }
        match v.target_component {
            TargetComponent::Zip273UaPqP2shTlv | TargetComponent::PcztV3PqThresholdMap => {
                models += 1
            }
            _ => {
                let (class, pattern) = check(v).map_err(|e| format!("{}: {e}", v.vector_id))?;
                observations.push(json!({
                    "vector_id": v.vector_id,
                    "input_sha256": v.sha256,
                    "observed_class": class,
                    "observed_pattern": pattern,
                }));
            }
        }
    }
    let wire = observations.len();
    if models + wire == 0 {
        return Err("no matching vector".into());
    }
    if models != 0 {
        let report = replay_manifest_file(path, only)?;
        if !report.passed || report.matched_vectors != models {
            return Err(format!("model mismatches: {:?}", report.failures));
        }
    }
    if let Some(dest) = out {
        let evidence = json!({
            "schema": "zcash.pqc.replay/1",
            "manifest_sha256": sha256_hex(&raw),
            "upstream_commit": data.upstream_commit,
            "offline_matched": models,
            "wire_observations": observations,
        });
        let json = serde_json::to_string_pretty(&evidence).map_err(|e| e.to_string())?;
        fs::write(dest, format!("{json}\n")).map_err(|e| e.to_string())?;
    }
    println!("Matched {wire} wire cases and {models} offline cases.");
    Ok(())
}

fn main() -> Result<(), String> {
    let args: Vec<_> = env::args().skip(1).collect();
    match args.as_slice() {
        [cmd, path] if cmd == "generate" => {
            let data = fixtures::manifest()?;
            let json = serde_json::to_string_pretty(&data).map_err(|e| e.to_string())?;
            fs::write(path, format!("{json}\n")).map_err(|e| e.to_string())
        }
        [cmd, path] if cmd == "replay" => replay(Path::new(path), None, None),
        [cmd, path, flag, out] if cmd == "replay" && flag == "--out" => {
            replay(Path::new(path), None, Some(Path::new(out)))
        }
        [cmd, path, flag, id] if cmd == "replay" && flag == "--only" => {
            replay(Path::new(path), Some(id), None)
        }
        _ => Err(
            "usage: zcash-pqc-kat-upstream generate <file> | replay <file> [--only <id> | --out <report>]".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use zcash_note_encryption::{AEAD_TAG_SIZE, OUT_CIPHERTEXT_SIZE, OUT_PLAINTEXT_SIZE};

    use super::*;

    #[test]
    fn pinned_manifest() -> Result<(), String> {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/negative/manifest.json");
        replay(&path, None, None)
    }

    #[test]
    fn positive_controls() -> Result<(), String> {
        let valid = fixtures::receiver(PqScheme::BONSAI.to_u8())?;
        assert_eq!(PqScheme::BONSAI.to_u8(), zcash_pqc_kat::PQ_SCHEME_BONSAI);
        assert_eq!(decode_address(&valid)?, Ok(PqScheme::BONSAI));
        assert!(address_outcome(&valid).is_err());
        let canonical = hex::decode(fixtures::EMPTY_PCZT).expect("v3 fixture");
        let pczt = Pczt::parse(&canonical).expect("valid PCZT");
        assert_eq!(pczt.serialize().expect("encode v3"), canonical);
        assert!(pczt_outcome(&canonical, false).is_err());
        Ok(())
    }

    #[test]
    fn class_and_variant_are_independent_gates() -> Result<(), String> {
        let mut data = fixtures::manifest()?;
        let case = data
            .vectors
            .iter_mut()
            .find(|v| v.mutation_class == "trailing")
            .expect("trailing data");
        check(case)?;
        case.expected_rejection_class = RejectionClass::VerificationOrConsensusError;
        assert!(check(case).is_err());
        case.expected_rejection_class = RejectionClass::ParseError;
        case.expected_upstream_error_pattern = "pczt::ParseError::NonCanonical".into();
        assert!(check(case).is_err());
        Ok(())
    }

    #[test]
    fn outgoing_note_ciphertext_layout() {
        // Two 32-byte outgoing fields and a 16-byte authentication tag.
        assert_eq!(
            (OUT_PLAINTEXT_SIZE, AEAD_TAG_SIZE, OUT_CIPHERTEXT_SIZE),
            (64, 16, 80)
        );
    }
}
