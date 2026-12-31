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
const COMMIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

struct Trial(PathBuf);

impl Trial {
    fn new() -> Self {
        Self::with_pair(BEFORE, &after())
    }

    fn with_pair(before: &str, after: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "zcash-cbom-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let trial = Self(dir);
        fs::write(trial.0.join(OLD), before).unwrap();
        fs::write(trial.0.join(NEW), after).unwrap();
        trial
    }

    fn json(&self, before: &str, after: &str) -> Value {
        serde_json::from_str(&self.run(&[before, after], 0)).unwrap()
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
        for marker in [
            "?branch=",
            "?ref=",
            "?rev=",
            "?tag=",
            "private-label",
            "private.invalid",
        ] {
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
    let before = json!({
        "kind": "git", "url": "https://github.com/example/lib",
        "commit": COMMIT, "selector": "branch"
    });
    let after = json!({
        "kind": "git", "url": "https://github.com/fork/lib",
        "commit": COMMIT, "selector": "branch"
    });
    assert_eq!(
        report,
        json!({
            "schema": "zcg690.lock-review/0.3",
            "review": "review_origin",
            "before_sha256": OLD_SHA, "after_sha256": NEW_SHA,
            "before_count": 4, "after_count": 4,
            "unpinned_local_records": [2, 2],
            "upgrade_support": "unverified", "binary_provenance": "unverified",
            "removed": ["engine 0.5.0"], "added": ["engine 0.6.0"],
            "removed_sources": {"engine 0.5.0": {"kind": "local"}},
            "added_sources": {"engine 0.6.0": {"kind": "local"}},
            "checksum_counts": {
                "changed": 0, "unchanged": 0, "git_pinned": 2,
                "local": 1, "source_kind_changed": 0
            },
            "same_version_origin_changes": [{
                "before": before,
                "after": after,
                "checksum_status": "git_pinned",
                "packages": ["note 1.0.0", "note 2.0.0"]
            }],
            "git_selector_changes": [],
            "branch_warnings": {
                "before": {"note 1.0.0": before, "note 2.0.0": before},
                "after": {"note 1.0.0": after, "note 2.0.0": after}
            },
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
        "https://github.com/example/lib",
        "https://github.com/fork/lib",
        COMMIT,
        "Git branch warnings",
        "Package checksum",
        "note 1.0.0",
        "note 2.0.0",
    ] {
        assert!(md.contains(text), "missing {text}");
    }
    let lower = md.to_ascii_lowercase();
    assert!(!md.contains("/compare/"));
    for label in [
        "upgrade",
        "binary",
        "unverified",
        "not applicable · git pinned by commit",
    ] {
        assert!(lower.contains(label), "missing {label}");
    }
    assert_eq!(fs::read_dir(&trial.0).unwrap().count(), 2);
    assert_eq!(fs::read_to_string(trial.0.join(OLD)).unwrap(), BEFORE);
    assert_eq!(fs::read_to_string(trial.0.join(NEW)).unwrap(), after());
}

#[test]
fn switching_to_a_branch_warns_even_when_the_resolved_commit_stays_the_same() {
    let pinned = BEFORE.replace("?branch=private-label", &format!("?rev={COMMIT}"));
    let trial = Trial::with_pair(&pinned, BEFORE);
    let report = trial.json(OLD, NEW);
    assert_eq!(report["review"], "review_git_selector");
    assert_eq!(report["same_version_origin_changes"], json!([]));
    assert_eq!(report["git_selector_changes"].as_array().unwrap().len(), 1);
    let change = &report["git_selector_changes"][0];
    assert_eq!(change["packages"], json!(["note 1.0.0", "note 2.0.0"]));
    assert_eq!(change["before"]["selector"], "commit");
    assert_eq!(change["after"]["selector"], "branch");
    assert_eq!(change["before"]["commit"], COMMIT);
    assert_eq!(change["after"]["commit"], COMMIT);
    assert_eq!(change["checksum_status"], "git_pinned");
    assert!(change.get("compare_url").is_none());

    let warnings = &report["branch_warnings"];
    assert_eq!(warnings["before"], json!({}));
    assert_eq!(warnings["after"]["note 1.0.0"], change["after"]);
    assert_eq!(warnings["after"]["note 2.0.0"], change["after"]);
    let unchanged = trial.json(NEW, NEW);
    assert_eq!(unchanged["review"], "identical_lockfiles");
    assert_eq!(unchanged["git_selector_changes"], json!([]));
    for side in ["before", "after"] {
        assert_eq!(unchanged["branch_warnings"][side], warnings["after"]);
    }
    let markdown = |file| trial.run(&[file, file, "--format", "markdown"], 0);
    assert!(markdown(NEW).contains("Git branch warnings"));
    assert!(!markdown(OLD).contains("Git branch warnings"));
}

#[test]
fn branch_warnings_follow_added_and_removed_versions_without_pairing_them() {
    let record = |version: &str, query: &str| {
        format!(
            "version = 4\n[[package]]\nname = 'sdk'\nversion = '{version}'\n\
             source = 'git+https://github.com/example/sdk{query}#{COMMIT}'\n"
        )
    };
    let trial = Trial::with_pair(&record("1.0.0", "?ref=private-label"), &record("2.0.0", ""));
    let report = trial.json(OLD, NEW);
    assert_eq!(report["review"], "review_packages");
    assert_eq!(report["same_version_origin_changes"], json!([]));
    assert_eq!(report["git_selector_changes"], json!([]));
    for (side, field, package, selector) in [
        ("before", "removed_sources", "sdk 1.0.0", "branch"),
        ("after", "added_sources", "sdk 2.0.0", "default_branch"),
    ] {
        let source = &report[field][package];
        assert_eq!(source["selector"], selector);
        assert_eq!(source["commit"], COMMIT);
        assert_eq!(report["branch_warnings"][side], report[field]);
    }
}

#[test]
fn changing_a_checksum_and_changing_the_source_kind_are_distinct_in_both_directions() {
    let registry = |name: &str, sum: &str| {
        format!(
            "[[package]]\nname = '{name}'\nversion = '1.0.0'\n\
             source = 'registry+https://github.com/rust-lang/crates.io-index'\nchecksum = '{sum}'\n"
        )
    };
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let common = format!("version = 4\n{}", registry("stable", &a));
    let before = common.clone() + &registry("codec", &a) + &registry("wallet", &b);
    let after = common
        + &registry("codec", &b)
        + &format!(
            "[[package]]\nname = 'wallet'\nversion = '1.0.0'\n\
             source = 'git+https://github.com/fork/wallet?tag=private-label#{COMMIT}'\n"
        );
    let trial = Trial::with_pair(&before, &after);
    for (old, new, missing, present) in
        [(OLD, NEW, "after", "before"), (NEW, OLD, "before", "after")]
    {
        let report = trial.json(old, new);
        assert_eq!(
            report["branch_warnings"],
            json!({"before": {}, "after": {}})
        );
        let counts = &report["checksum_counts"];
        assert_eq!(counts["changed"], 1);
        assert_eq!(counts["unchanged"], 1);
        assert_eq!(counts["source_kind_changed"], 1);
        assert_eq!(counts["git_pinned"], 0);
        let changes = report["same_version_origin_changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2);
        let find = |name: &str| {
            changes
                .iter()
                .find(|c| c["packages"] == json!([name]))
                .unwrap()
        };
        let codec = find("codec 1.0.0");
        assert_eq!(codec["checksum_status"], "changed");
        assert_eq!(codec[present]["checksum"], a);
        assert_eq!(codec[missing]["checksum"], b);
        let wallet = find("wallet 1.0.0");
        assert_eq!(wallet["checksum_status"], "source_kind_changed");
        assert!(wallet.get("compare_url").is_none());
        assert_eq!(
            wallet[present],
            json!({"kind": "registry", "registry": "crates.io", "checksum": b})
        );
        assert_eq!(
            wallet[missing],
            json!({
                "kind": "git", "url": "https://github.com/fork/wallet",
                "commit": COMMIT, "selector": "tag"
            })
        );
        let md = trial.run(&[old, new, "--format", "markdown"], 0);
        assert!(md.contains("not comparable · source type changed"));
        assert!(!md.contains("/compare/"));
        for field in [
            "crates.io",
            &a,
            &b,
            "https://github.com/fork/wallet",
            COMMIT,
        ] {
            assert!(md.contains(field), "missing {field}");
        }
        assert!(!md.contains("Git branch warnings"));
    }
}

#[test]
fn one_link_per_git_move_uses_destination_and_full_resolved_commits() {
    let next = "b".repeat(40);
    let fork = BEFORE
        .replace("example/lib", "fork/lib.git")
        .replace(COMMIT, &next);
    let trial = Trial::with_pair(BEFORE, &fork);
    for (old, new, repo, base, head) in [
        (OLD, NEW, "fork/lib", COMMIT, next.as_str()),
        (NEW, OLD, "example/lib", next.as_str(), COMMIT),
    ] {
        let expected = format!("https://github.com/{repo}/compare/{base}...{head}");
        let report = trial.json(old, new);
        assert_eq!(report["checksum_counts"]["git_pinned"], 2);
        assert_eq!(report["checksum_counts"]["local"], 2);
        let group = &report["same_version_origin_changes"][0];
        assert_eq!(group["compare_url"], expected);
        assert_eq!(group["packages"], json!(["note 1.0.0", "note 2.0.0"]));
        let md = trial.run(&[old, new, "--format", "markdown"], 0);
        assert_eq!(md.matches(&format!("]({expected})")).count(), 1);
        assert!(md.contains("merge base"));
        assert!(!md.contains("unavailable"));
    }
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
