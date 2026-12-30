//! Verify the installed CLI contract without trusting commands read from a manifest.

use std::{fs, path::Path, process::Command};

use zcash_pqc_kat::NegativeCorpusManifest;

const BIN: &str = env!("CARGO_BIN_EXE_zcash-pqc-kat-upstream");

#[test]
fn generation_and_replay_are_bound_to_the_catalog() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let committed = root.join("corpus/negative/manifest.json");
    let target = root.join("target");
    fs::create_dir_all(&target).expect("test output directory");
    let copy = target.join(format!("replay-{}.json", std::process::id()));
    let generated = Command::new(BIN)
        .arg("generate")
        .arg(&copy)
        .output()
        .expect("generate");
    assert!(generated.status.success());
    let raw = fs::read(&copy).expect("generated manifest");
    assert_eq!(raw, fs::read(committed).expect("committed manifest"));
    let data: NegativeCorpusManifest = serde_json::from_slice(&raw).expect("manifest");
    let replay = |id: &str| {
        Command::new(BIN)
            .arg("replay")
            .arg(&copy)
            .args(["--only", id])
            .output()
            .expect("replay")
            .status
            .success()
    };
    assert_eq!(data.vectors.len(), 29);
    assert!(replay("wire-pczt-trailing"));
    assert!(replay("neg-zip273-ua-001-truncated-receiver"));
    assert!(!replay("unknown"));
    for field in [
        "sha256",
        "upstream_commit",
        "expected_upstream_error_pattern",
        "reproducer_cmd",
    ] {
        let mut value = serde_json::to_value(&data).expect("serialize");
        value["vectors"][0][field] = "changed".into();
        fs::write(&copy, serde_json::to_vec(&value).expect("serialize")).expect("write");
        assert!(
            !replay("wire-pczt-trailing"),
            "failed to detect change to {field}"
        );
    }
    fs::remove_file(copy).expect("remove test copy");
}
