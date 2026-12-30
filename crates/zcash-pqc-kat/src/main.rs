use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use zcash_pqc_kat::{build_reference_manifest, replay_manifest_file};

fn usage() -> ! {
    eprintln!(
        "Usage:\n  zcash-pqc-kat replay <manifest.json> [--only <vector_id>]\n  \
         zcash-pqc-kat generate <out_manifest.json> [--upstream-commit <sha>]"
    );
    std::process::exit(2);
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 {
        usage();
    }

    match args[1].as_str() {
        "replay" => {
            let path = PathBuf::from(&args[2]);
            let mut only: Option<String> = None;
            if args.len() == 5 && args[3] == "--only" {
                only = Some(args[4].clone());
            } else if args.len() != 3 {
                usage();
            }
            match replay_manifest_file(&path, only.as_deref()) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    if report.passed {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => {
                    eprintln!("Replay error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "generate" => {
            let out = PathBuf::from(&args[2]);
            let mut commit = String::from("8b64dad157");
            if args.len() == 5 && args[3] == "--upstream-commit" {
                commit = args[4].clone();
            } else if args.len() != 3 {
                usage();
            }
            let manifest = build_reference_manifest(&commit);
            let json = match serde_json::to_string_pretty(&manifest) {
                Ok(s) => format!("{s}\n"),
                Err(e) => {
                    eprintln!("Serialization failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Some(parent) = out.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(e) = fs::write(&out, json) {
                eprintln!("Failed writing {}: {e}", out.display());
                return ExitCode::FAILURE;
            }
            println!(
                "Generated {} deterministic negative vectors -> {}",
                manifest.vectors.len(),
                out.display()
            );
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}
