use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::Value;
use zcash_cbom::{
    diff_cboms, hygiene::audit_source, render_diff_markdown, scan_cargo_lock_file,
    scan_cargo_manifest, sha256_file, CycloneDxCbom, ProvenanceConfig,
};

fn usage() -> ! {
    eprintln!(
        "Usage:\n  \
         zcash-cbom scan <Cargo.toml> --target-repo <repo> --target-commit <sha> [--corpus-manifest <manifest.json>] [--corpus-git-sha <sha>] [--timestamp <RFC3339>] [--out <cbom.json>]\n  \
         zcash-cbom scan-lock <Cargo.lock> --target-repo <repo> --target-commit <sha> [--corpus-manifest <manifest.json>] [--corpus-git-sha <sha>] [--timestamp <RFC3339>] [--out <cbom.json>]\n  \
         zcash-cbom compare-locks <before.lock> <after.lock> [--format json|markdown] [--from <name or 'name version'>]\n  \
         zcash-cbom audit-source <src> --out <report.json>\n  \
         zcash-cbom diff <left_cbom.json> <right_cbom.json> [--markdown-out <report.md>]"
    );
    std::process::exit(2);
}

fn run_scan(is_lock: bool, args: &[String]) -> ExitCode {
    if args.len() < 3 {
        usage();
    }
    let input_path = PathBuf::from(&args[2]);
    let mut target_repo = String::from("zcash/librustzcash");
    let mut target_commit = String::from("unknown");
    let mut corpus_manifest: Option<PathBuf> = None;
    let mut corpus_git_sha = String::from("unpinned");
    let mut timestamp = None;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 3;
    while i < args.len() {
        match args[i].as_str() {
            "--target-repo" if i + 1 < args.len() => {
                target_repo = args[i + 1].clone();
                i += 2;
            }
            "--target-commit" if i + 1 < args.len() => {
                target_commit = args[i + 1].clone();
                i += 2;
            }
            "--corpus-manifest" if i + 1 < args.len() => {
                corpus_manifest = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--corpus-git-sha" if i + 1 < args.len() => {
                corpus_git_sha = args[i + 1].clone();
                i += 2;
            }
            "--timestamp" if i + 1 < args.len() => {
                timestamp = Some(args[i + 1].as_str());
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                usage();
            }
        }
    }

    let (corpus_version, corpus_manifest_sha256) = if let Some(ref cm) = corpus_manifest {
        let sha = match sha256_file(cm) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error: {e}");
                return ExitCode::FAILURE;
            }
        };
        let raw = match fs::read_to_string(cm) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error reading corpus manifest: {e}");
                return ExitCode::FAILURE;
            }
        };
        let Some(ver) = serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| {
                v.get("corpus_version")
                    .and_then(|c| c.as_str())
                    .map(String::from)
            })
            .filter(|v| !v.is_empty())
        else {
            eprintln!("Invalid corpus manifest or missing corpus_version");
            return ExitCode::FAILURE;
        };
        (ver, sha)
    } else {
        ("none".to_string(), "none".to_string())
    };

    let prov = ProvenanceConfig {
        target_repo,
        target_commit,
        source_kind: if is_lock { "Cargo.lock" } else { "Cargo.toml" }.to_string(),
        corpus_version,
        corpus_git_sha,
        corpus_manifest_sha256,
    };

    let mut cbom = match if is_lock {
        scan_cargo_lock_file(&input_path, &prov)
    } else {
        scan_cargo_manifest(&input_path, &prov)
    } {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Scan failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(value) = timestamp {
        if let Err(e) = cbom.set_timestamp(value) {
            eprintln!("Invalid RFC3339 timestamp: {e}");
            return ExitCode::FAILURE;
        }
    }
    let rendered = match serde_json::to_string_pretty(&cbom) {
        Ok(s) => format!("{s}\n"),
        Err(e) => {
            eprintln!("Serialization failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(out) = out_path {
        if let Some(parent) = out.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Err(e) = fs::write(&out, &rendered) {
            eprintln!("Failed writing {}: {e}", out.display());
            return ExitCode::FAILURE;
        }
        let summary = cbom.hygiene_summary();
        println!(
            "Wrote CycloneDX 1.6 CBOM ({} unique crypto crates, {} classified entries, {} duplicate crates, zeroize={}, subtle={}) -> {}",
            summary.unique_crypto_crates,
            summary.total_crypto_components,
            summary.duplicate_crypto_crates.len(),
            summary.has_zeroize,
            summary.has_subtle,
            out.display()
        );
    } else {
        print!("{rendered}");
    }
    ExitCode::SUCCESS
}

fn corpus_digest(bom: &CycloneDxCbom) -> Option<&str> {
    bom.metadata
        .properties
        .iter()
        .find(|p| p.name == "zcash:corpus_manifest_sha256")
        .map(|p| p.value.as_str())
}

fn run_diff(args: &[String]) -> ExitCode {
    if args.len() < 4 {
        usage();
    }
    let left_p = PathBuf::from(&args[2]);
    let right_p = PathBuf::from(&args[3]);
    let mut md_out: Option<PathBuf> = None;
    if args.len() == 6 && args[4] == "--markdown-out" {
        md_out = Some(PathBuf::from(&args[5]));
    } else if args.len() != 4 {
        usage();
    }

    let left_raw = match fs::read_to_string(&left_p) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed reading {}: {e}", left_p.display());
            return ExitCode::FAILURE;
        }
    };
    let right_raw = match fs::read_to_string(&right_p) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed reading {}: {e}", right_p.display());
            return ExitCode::FAILURE;
        }
    };
    let left: CycloneDxCbom = match serde_json::from_str(&left_raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Invalid left CBOM JSON: {e}");
            return ExitCode::FAILURE;
        }
    };
    let right: CycloneDxCbom = match serde_json::from_str(&right_raw) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Invalid right CBOM JSON: {e}");
            return ExitCode::FAILURE;
        }
    };

    let Some(corpus_sha) = corpus_digest(&left) else {
        eprintln!("Missing corpus provenance");
        return ExitCode::FAILURE;
    };
    if corpus_digest(&right) != Some(corpus_sha) {
        eprintln!("CBOMs refer to different corpus manifests");
        return ExitCode::FAILURE;
    }
    let diff = diff_cboms(&left, &right);

    if let Some(out) = md_out {
        if let Some(parent) = out.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let md = render_diff_markdown(&diff, corpus_sha);
        if let Err(e) = fs::write(&out, md) {
            eprintln!("Failed writing {}: {e}", out.display());
            return ExitCode::FAILURE;
        }
        println!(
            "Wrote CBOM diff report ({} exact matches, {} version drifts) -> {}",
            diff.shared_exact_match,
            diff.version_drifts.len(),
            out.display()
        );
    } else {
        println!(
            "{}",
            serde_json::to_string_pretty(&diff).unwrap_or_default()
        );
    }
    ExitCode::SUCCESS
}

fn run_compare(args: &[String]) -> ExitCode {
    use std::io::{self, Write};

    let [before, after, flags @ ..] = args else {
        usage()
    };
    let (mut format, mut from) = (None, None);
    for pair in flags.chunks(2) {
        let [flag, value] = pair else { usage() };
        match flag.as_str() {
            "--format" if format.is_none() && matches!(value.as_str(), "json" | "markdown") => {
                format = Some(value.as_str());
            }
            "--from" if from.is_none() => from = Some(value.as_str()),
            _ => usage(),
        }
    }
    let report =
        match zcash_cbom::lock_review::compare_files(Path::new(before), Path::new(after), from) {
            Ok(report) => report,
            Err(message) => {
                eprintln!("No comparison produced. {message}.");
                return ExitCode::from(2);
            }
        };
    let mut out = io::stdout().lock();
    let result = if format == Some("markdown") {
        write!(out, "{report}")
    } else {
        serde_json::to_writer_pretty(&mut out, &report)
            .map_err(io::Error::other)
            .and_then(|_| writeln!(out))
    };
    if result.and_then(|_| out.flush()).is_err() {
        eprintln!("Failed to write comparison");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args_os()
        .map(|arg| arg.into_string().unwrap_or_else(|_| usage()))
        .collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "audit-source" if args.len() == 5 && args[3] == "--out" => {
            let result = audit_source(Path::new(&args[2]))
                .and_then(|report| serde_json::to_string_pretty(&report).map_err(|e| e.to_string()))
                .and_then(|s| fs::write(&args[4], format!("{s}\n")).map_err(|e| e.to_string()));
            match result {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("Source inventory failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "scan" => run_scan(false, &args),
        "scan-lock" => run_scan(true, &args),
        "compare-locks" => run_compare(&args[2..]),
        "diff" => run_diff(&args),
        _ => usage(),
    }
}
