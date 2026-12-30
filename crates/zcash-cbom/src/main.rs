use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use serde_json::Value;
use zcash_cbom::{scan_cargo_manifest, sha256_file, ProvenanceConfig};

fn usage() -> ! {
    eprintln!(
        "Usage:\n  zcash-cbom scan <Cargo.toml> --target-repo <repo> --target-commit <sha> \
         [--corpus-manifest <manifest.json>] [--corpus-git-sha <sha>] [--out <cbom.json>]"
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 || args[1] != "scan" {
        usage();
    }

    let manifest_path = PathBuf::from(&args[2]);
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
        corpus_version,
        corpus_git_sha,
        corpus_manifest_sha256,
    };

    let cbom = match scan_cargo_manifest(&manifest_path, &prov) {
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
        if let Err(e) = fs::write(&out, &rendered) {
            eprintln!("Failed writing {}: {e}", out.display());
            return ExitCode::FAILURE;
        }
        println!(
            "Wrote CycloneDX 1.6 CBOM ({} crypto components: {} shor_broken, {} hybrid_or_pq_transition, {} grover_halved, zeroize={}) -> {}",
            cbom.hygiene_summary.total_crypto_components,
            cbom.hygiene_summary.shor_broken_count,
            cbom.hygiene_summary.hybrid_or_pq_transition_count,
            cbom.hygiene_summary.grover_halved_count,
            cbom.hygiene_summary.has_zeroize,
            out.display()
        );
    } else {
        print!("{rendered}");
    }

    ExitCode::SUCCESS
}
