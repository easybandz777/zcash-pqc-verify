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

mod source;
use source::{Checksum, Source};

type Result<T> = std::result::Result<T, &'static str>;
const MAX: u64 = 8 * 1024 * 1024;
const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";

#[derive(Deserialize)]
struct Lock {
    version: u8,
    package: Vec<Entry>,
}

struct Item {
    origin: Source,
    // Only for detecting edits at the same resolved commit. Never report the text.
    query: Option<String>,
    deps: Set<String>,
}

struct Snapshot {
    digest: String,
    packages: Map<String, Item>,
}

#[derive(Serialize)]
struct Change {
    before: Source,
    after: Source,
    checksum_status: Checksum,
    #[serde(skip_serializing_if = "Option::is_none")]
    compare_url: Option<String>,
    packages: Vec<String>,
}

type Groups = Map<(Source, Source), Vec<String>>;

fn grouped(changes: Groups) -> Vec<Change> {
    changes
        .into_iter()
        .map(|((before, after), packages)| Change {
            checksum_status: Checksum::compare(&before, &after),
            compare_url: before.compare_url(&after),
            before,
            after,
            packages,
        })
        .collect()
}

#[derive(Serialize)]
struct BranchWarnings {
    before: Map<String, Source>,
    after: Map<String, Source>,
}

impl Snapshot {
    fn branches(&self) -> Map<String, Source> {
        self.packages
            .iter()
            .filter(|(_, item)| item.origin.uses_branch())
            .map(|(name, item)| (name.clone(), item.origin.clone()))
            .collect()
    }

    fn sources(&self, keys: &[String]) -> Map<String, Source> {
        keys.iter()
            .map(|k| (k.clone(), self.packages[k].origin.clone()))
            .collect()
    }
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
    removed_sources: Map<String, Source>,
    added_sources: Map<String, Source>,
    checksum_counts: Map<Checksum, usize>,
    branch_warnings: BranchWarnings,
    same_version_origin_changes: Vec<Change>,
    git_selector_changes: Vec<Change>,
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
        let (origin, query) = Source::read(e)?;
        packages.insert(
            e.key(),
            Item {
                origin,
                query,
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
    let mut changes = Groups::new();
    let mut selectors = Groups::new();
    let mut checksum_counts = Checksum::counts();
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
            *checksum_counts
                .entry(Checksum::compare(&x.origin, &y.origin))
                .or_default() += 1;
            if !x.origin.same_resolution(&y.origin) {
                changes
                    .entry((x.origin.clone(), y.origin.clone()))
                    .or_default()
                    .push(name.clone());
            } else if x.query != y.query {
                selectors
                    .entry((x.origin.clone(), y.origin.clone()))
                    .or_default()
                    .push(name.clone());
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
    } else if !selectors.is_empty() {
        "review_git_selector"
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
        schema: "zcg690.lock-review/0.3",
        upgrade_support: "unverified",
        binary_provenance: "unverified",
        before_sha256: a.digest.clone(),
        after_sha256: b.digest.clone(),
        before_count: old.len(),
        after_count: new.len(),
        added_sources: b.sources(&added),
        removed_sources: a.sources(&removed),
        added,
        removed,
        branch_warnings: BranchWarnings {
            before: a.branches(),
            after: b.branches(),
        },
        checksum_counts,
        review,
        reachability: None,
        same_version_origin_changes: grouped(changes),
        git_selector_changes: grouped(selectors),
        dependency_changes: links,
        unpinned_local_records: [old, new]
            .map(|p| p.values().filter(|v| v.origin == Source::Local).count()),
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
