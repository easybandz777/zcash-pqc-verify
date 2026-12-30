//! Compare the resolved Cargo records in two local files without invoking Cargo.
//! This restricted reader accepts v3/v4 lockfiles with unique name and version pairs.
//! Only resolved GitHub commits and crates.io checksums identify external sources.
//! A resolved path may be optional, platform-specific, or test-only.
#![forbid(unsafe_code)]

use crate::graph::{package_index, Package as Entry};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap as Map, BTreeSet as Set},
    fs,
    io::Read,
    path::Path,
};

type Result<T> = std::result::Result<T, &'static str>;
const MAX: u64 = 8 * 1024 * 1024;
const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Deserialize)]
struct Lock {
    version: u8,
    package: Vec<Entry>,
}

struct Item {
    origin: String,
    deps: Set<String>,
}

struct Snapshot {
    digest: String,
    packages: Map<String, Item>,
}

#[derive(Serialize)]
struct Change {
    before: String,
    after: String,
    packages: Vec<String>,
}

#[derive(Serialize)]
struct Links {
    parent: String,
    removed: Vec<String>,
    added: Vec<String>,
}

#[derive(Serialize)]
/// A deterministic, serializable comparison. Display as Markdown with `to_string()`.
pub struct Report {
    schema: &'static str,
    upgrade_support: &'static str,
    binary_provenance: &'static str,
    before_sha256: String,
    after_sha256: String,
    before_count: usize,
    after_count: usize,
    removed: Vec<String>,
    added: Vec<String>,
    same_version_origin_changes: Vec<Change>,
    dependency_changes: Vec<Links>,
    unpinned_local_records: [usize; 2],
    review: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reachability: Option<Reachability>,
}

fn hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 160
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn origin(e: &Entry) -> Result<String> {
    match (e.source.as_deref(), e.checksum.as_deref()) {
        (None, None) => Ok("local-unpinned".into()),
        (Some(REGISTRY), Some(sum)) if hex(sum, 64) => {
            Ok(format!("crates.io@{}", sum.to_ascii_lowercase()))
        }
        (Some(raw), None) if raw.starts_with("git+https://github.com/") => {
            let (loc, oid) = raw
                .strip_prefix("git+https://github.com/")
                .ok_or("unsupported Git source")?
                .split_once('#')
                .ok_or("missing Git revision")?;
            let repo = loc.split('?').next().ok_or("missing Git source")?;
            let (owner, name) = repo.split_once('/').ok_or("unsupported Git source")?;
            if !label(owner) || !label(name) || !hex(oid, 40) {
                return Err("unsupported Git identity");
            }
            // Do not emit query parameters. Only the resolved commit is compared.
            Ok(format!("github.com/{repo}@{}", oid.to_ascii_lowercase()))
        }
        _ => Err("unsupported source or missing checksum"),
    }
}

fn parse(bytes: &[u8]) -> Result<Snapshot> {
    if bytes.len() as u64 > MAX {
        return Err("file exceeds 8 MiB");
    }
    let lock: Lock = toml::from_str(std::str::from_utf8(bytes).map_err(|_| "invalid UTF-8")?)
        .map_err(|_| "invalid lockfile")?;
    if !matches!(lock.version, 3 | 4) || lock.package.is_empty() {
        return Err("expected a populated Cargo v3/v4 lockfile");
    }
    let lookup = package_index(&lock.package);
    for e in &lock.package {
        if !label(&e.name) || !label(&e.version.replace('+', "-")) {
            return Err("unsupported package label");
        }
        if lookup[&e.key()].len() != 1 {
            return Err("ambiguous name and version");
        }
    }
    let mut packages = Map::new();
    for e in &lock.package {
        let mut deps = Set::new();
        for key in &e.dependencies {
            let ids = lookup
                .get(key)
                .ok_or("unresolved or unsupported dependency")?;
            if ids.len() != 1 {
                return Err("ambiguous dependency");
            }
            let i = *ids.first().ok_or("missing dependency")?;
            if !deps.insert(lock.package[i].key()) {
                return Err("duplicate dependency");
            }
        }
        packages.insert(
            e.key(),
            Item {
                origin: origin(e)?,
                deps,
            },
        );
    }
    Ok(Snapshot {
        digest: format!("{:x}", Sha256::digest(bytes)),
        packages,
    })
}

fn compare(a: &Snapshot, b: &Snapshot) -> Report {
    let mut changes: Map<(String, String), Vec<String>> = Map::new();
    let mut links = vec![];
    let old = &a.packages;
    let new = &b.packages;
    let added: Vec<_> = new
        .keys()
        .filter(|k| !old.contains_key(*k))
        .cloned()
        .collect();
    let removed: Vec<_> = old
        .keys()
        .filter(|k| !new.contains_key(*k))
        .cloned()
        .collect();
    for (name, x) in old {
        if let Some(y) = new.get(name) {
            if x.origin != y.origin {
                changes
                    .entry((x.origin.clone(), y.origin.clone()))
                    .or_default()
                    .push(name.clone())
            }
            if x.deps != y.deps {
                links.push(Links {
                    parent: name.clone(),
                    removed: x.deps.difference(&y.deps).cloned().collect(),
                    added: y.deps.difference(&x.deps).cloned().collect(),
                })
            }
        }
    }
    let review = if !changes.is_empty() {
        "review_origin"
    } else if !(added.is_empty() && removed.is_empty()) {
        "review_packages"
    } else if !links.is_empty() {
        "review_links"
    } else if a.digest != b.digest {
        "review_unmodeled_bytes"
    } else {
        "identical_lockfiles"
    };
    Report {
        schema: "zcg690.lock-review/0.1",
        upgrade_support: "unverified",
        binary_provenance: "unverified",
        before_sha256: a.digest.clone(),
        after_sha256: b.digest.clone(),
        before_count: old.len(),
        after_count: new.len(),
        added,
        removed,
        review,
        reachability: None,
        same_version_origin_changes: changes
            .into_iter()
            .map(|((before, after), packages)| Change {
                before,
                after,
                packages,
            })
            .collect(),
        dependency_changes: links,
        unpinned_local_records: [old, new]
            .map(|p| p.values().filter(|v| v.origin == "local-unpinned").count()),
    }
}

fn read(path: &Path) -> Result<Snapshot> {
    if !path.is_file() {
        return Err("expected regular input file");
    }
    let mut bytes = Vec::new();
    fs::File::open(path)
        .map_err(|_| "input unavailable")?
        .take(MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read failed")?;
    parse(&bytes)
}

/// Compare two restricted Cargo resolutions. An optional root must be unambiguous
/// in both snapshots. All output still covers the full pair.
pub fn compare_files(before: &Path, after: &Path, from: Option<&str>) -> Result<Report> {
    let a = read(before)?;
    let b = read(after)?;
    let mut report = compare(&a, &b);
    if let Some(root) = from {
        report.reachability = Some(Reachability::new(&a, &b, &report, root)?);
    }
    Ok(report)
}

mod markdown;
mod paths;
use paths::Reachability;

#[cfg(test)]
mod tests;
