//! Exercise the public CLI with synthetic lockfiles only.
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{json, Value};

const OLD: &str = "before release.lock";
const NEW: &str = "after release.lock";
const BEFORE: &str = r#"version = 3
[[package]]
name = "wallet"
version = "0.1.0"
dependencies = ["note 1.0.0", "engine"]

[[package]]
name = "note"
version = "2.0.0"
source = "git+https://github.com/example/lib?branch=private-label#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "note"
version = "1.0.0"
source = "git+https://github.com/example/lib?branch=private-label#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "engine"
version = "0.5.0"
"#;

fn after() -> String {
    BEFORE
        .replace("version = 3", "version = 4")
        .replace("example/lib", "fork/lib")
        .replace("note 1.0.0", "note 2.0.0")
        .replace("0.5.0", "0.6.0")
}

// Digests of the exact bytes above, including the final newlines.
const OLD_SHA: &str = "ce1b3edc606aebf40153ea79c4a3b5bfd3c195e09659f435fbf18de70c4b1d2a";
const NEW_SHA: &str = "ccf2adabfef558d7613c12f4b00694da93304724fc1a5a1712367613aad50446";

struct Trial(PathBuf);

impl Trial {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zcash-cbom-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let trial = Self(dir);
        fs::write(trial.0.join(OLD), BEFORE).unwrap();
        fs::write(trial.0.join(NEW), after()).unwrap();
        trial
    }

    fn run(&self, args: &[&str], expected: i32) -> String {
        let result = Command::new(env!("CARGO_BIN_EXE_zcash-cbom"))
            .current_dir(&self.0)
            .arg("compare-locks")
            .args(args)
            .output()
            .unwrap();
        let out = String::from_utf8(result.stdout).unwrap();
        let err = String::from_utf8(result.stderr).unwrap();
        for marker in ["?branch=", "?rev=", "private-label", "private.invalid"] {
            assert!(
                !out.contains(marker) && !err.contains(marker),
                "leaked {marker}"
            );
        }
        assert_eq!(result.status.code(), Some(expected), "{args:?} {err}");
        if expected == 0 {
            assert!(err.is_empty(), "{err}");
        } else {
            assert!(out.is_empty() && !err.is_empty(), "{args:?}");
        }
        out
    }
}

impl Drop for Trial {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn json_preserves_all_changes_even_when_origin_takes_priority() {
    let trial = Trial::new();
    let out = trial.run(&[OLD, NEW], 0);
    assert_eq!(out, trial.run(&[OLD, NEW, "--format", "json"], 0));
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        report,
        json!({
            "schema": "zcg690.lock-review/0.1",
            "review": "review_origin",
            "before_sha256": OLD_SHA, "after_sha256": NEW_SHA,
            "before_count": 4, "after_count": 4,
            "unpinned_local_records": [2, 2],
            "upgrade_support": "unverified", "binary_provenance": "unverified",
            "removed": ["engine 0.5.0"], "added": ["engine 0.6.0"],
            "same_version_origin_changes": [{
                "before": "github.com/example/lib@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "after": "github.com/fork/lib@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "packages": ["note 1.0.0", "note 2.0.0"]
            }],
            "dependency_changes": [{
                "parent": "wallet 0.1.0",
                "removed": ["engine 0.5.0", "note 1.0.0"],
                "added": ["engine 0.6.0", "note 2.0.0"]
            }]
        })
    );
}

#[test]
fn markdown_identifies_inputs_changes_and_limits_without_writing_files() {
    let trial = Trial::new();
    let md = trial.run(&[OLD, NEW, "--format", "markdown"], 0);
    assert!(md.starts_with('#'));
    for text in [
        OLD_SHA,
        NEW_SHA,
        "example/lib",
        "fork/lib",
        "note 1.0.0",
        "note 2.0.0",
    ] {
        assert!(md.contains(text), "missing {text}");
    }
    let lower = md.to_ascii_lowercase();
    for label in ["upgrade", "binary", "unverified"] {
        assert!(lower.contains(label), "missing {label}");
    }
    assert_eq!(fs::read_dir(&trial.0).unwrap().count(), 2);
    assert_eq!(fs::read_to_string(trial.0.join(OLD)).unwrap(), BEFORE);
    assert_eq!(fs::read_to_string(trial.0.join(NEW)).unwrap(), after());
}

#[test]
fn wallet_demo_shortens_protocol_path_from_three_hops_to_one() {
    let trial = Trial::new();
    let before = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/lock-review/before.lock"
    );
    let after = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/lock-review/after.lock"
    );
    let out = trial.run(&[before, after, "--from", "wallet-demo"], 0);
    assert_eq!(
        out,
        trial.run(
            &[
                before,
                after,
                "--format",
                "json",
                "--from",
                "wallet-demo 0.1.0"
            ],
            0
        )
    );
    let report: Value = serde_json::from_str(&out).unwrap();
    let context = &report["reachability"];
    let wallet = "wallet-demo 0.1.0";
    let protocol = "zcash_protocol 0.9.0";
    for (side, expected) in [
        (
            "before",
            json!([
                wallet,
                "wallet-sync 0.1.0",
                "zcash_client_backend 0.25.0",
                protocol
            ]),
        ),
        ("after", json!([wallet, protocol])),
    ] {
        assert_eq!(context[side]["reachable_origin_changes"], 2);
        assert!(context[side]["paths"]
            .as_array()
            .unwrap()
            .contains(&expected));
    }
}

#[test]
fn bad_invocations_do_not_emit_reports_or_accept_output_paths() {
    let trial = Trial::new();
    for args in [
        &[OLD][..],
        &[OLD, "absent.lock"],
        &[OLD, NEW, "--from", "note"],         // ambiguous
        &[OLD, NEW, "--from", "engine 0.5.0"], // absent after
        &[OLD, NEW, "--from", "wallet", "--from", "wallet"],
        &[OLD, NEW, "--format"],
        &[OLD, NEW, "--format", "text"],
        &[OLD, NEW, "--out", "report.json"],
        &[OLD, NEW, "--format", "json", "--format", "markdown"],
    ] {
        trial.run(args, 2);
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let invalid = std::ffi::OsStr::from_bytes(&[0xff]);
        let result = Command::new(env!("CARGO_BIN_EXE_zcash-cbom"))
            .current_dir(&trial.0)
            .args(["compare-locks", OLD, NEW, "--from"])
            .arg(invalid)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
        assert!(result.stderr.starts_with(b"Usage:"));
    }
    assert!(!trial.0.join("report.json").exists());
}

#[test]
fn rejected_inputs_on_either_side_never_print_source_text_or_partial_results() {
    let trial = Trial::new();
    for bad in [
        BEFORE.replace("github.com", "private.invalid"),
        BEFORE.replace("note 1.0.0", "note"),
        BEFORE.replace("source = ", "source = ["),
    ] {
        fs::write(trial.0.join(NEW), bad).unwrap();
        trial.run(&[OLD, NEW, "--format", "markdown"], 2);
        trial.run(&[NEW, OLD], 2);
    }
}
