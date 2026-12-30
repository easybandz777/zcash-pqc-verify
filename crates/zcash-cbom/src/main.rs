use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::Value;
use zcash_cbom::{
    diff_cboms, render_diff_markdown, scan_cargo_lock_file, scan_cargo_manifest, sha256_file,
    CycloneDxCbom, ProvenanceConfig,
};

fn usage() -> ! {
    eprintln!(
        "Usage:\n  \
         zcash-cbom scan <Cargo.toml> --target-repo <repo> --target-commit <sha> [--corpus-manifest <manifest.json>] [--corpus-git-sha <sha>] [--out <cbom.json>]\n  \
         zcash-cbom scan-lock <Cargo.lock> --target-repo <repo> --target-commit <sha> [--corpus-manifest <manifest.json>] [--corpus-git-sha <sha>] [--out <cbom.json>]\n  \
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
        let ver = serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| {
                v.get("corpus_version")
                    .and_then(|c| c.as_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| "unknown".to_string());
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

    let cbom = match if is_lock {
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
        println!(
            "Wrote CycloneDX 1.6 CBOM ({} unique crypto crates, {} total entries, {} duplicate crates, zeroize={}, subtle={}) -> {}",
            cbom.hygiene_summary.unique_crypto_crates,
            cbom.hygiene_summary.total_crypto_components,
            cbom.hygiene_summary.duplicate_crypto_crates.len(),
            cbom.hygiene_summary.has_zeroize,
            cbom.hygiene_summary.has_subtle,
            out.display()
        );
    } else {
        print!("{rendered}");
    }
    ExitCode::SUCCESS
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

    let diff = diff_cboms(&left, &right);
    let corpus_sha = left
        .metadata
        .properties
        .iter()
        .find(|p| p.name == "zcash:corpus_manifest_sha256")
        .map(|p| p.value.as_str())
        .unwrap_or("none");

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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "scan" => run_scan(false, &args),
        "scan-lock" => run_scan(true, &args),
        "diff" => run_diff(&args),
        _ => usage(),
    }
}
