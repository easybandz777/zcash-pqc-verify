//! One shortest path per changed package, prioritizing retained origin changes.
use super::{Map, Report, Result, Set, Snapshot};
use serde::Serialize;
use std::collections::{btree_map::Entry, VecDeque};

const PATH_LIMIT: usize = 16;

#[derive(Serialize)]
pub(super) struct Reachability {
    pub(super) before: Paths,
    pub(super) after: Paths,
}

#[derive(Serialize)]
pub(super) struct Paths {
    pub(super) root: String,
    pub(super) changed: usize,
    pub(super) reachable: usize,
    pub(super) reachable_origin_changes: usize,
    pub(super) paths: Vec<Vec<String>>,
}

impl Reachability {
    pub(super) fn new(a: &Snapshot, b: &Snapshot, report: &Report, root: &str) -> Result<Self> {
        let origins = report
            .same_version_origin_changes
            .iter()
            .flat_map(|g| g.packages.iter())
            .collect::<Set<_>>();
        let selectors = report
            .git_selector_changes
            .iter()
            .flat_map(|g| g.packages.iter())
            .collect::<Set<_>>();
        let parents = report
            .dependency_changes
            .iter()
            .map(|p| &p.parent)
            .filter(|p| !selectors.contains(p))
            .collect::<Set<_>>();
        Ok(Self {
            before: paths(a, root, &origins, &selectors, &parents, &report.removed)?,
            after: paths(b, root, &origins, &selectors, &parents, &report.added)?,
        })
    }
}

fn paths(
    snapshot: &Snapshot,
    from: &str,
    origins: &Set<&String>,
    selectors: &Set<&String>,
    parents: &Set<&String>,
    packages: &[String],
) -> Result<Paths> {
    let mut matches = snapshot
        .packages
        .keys()
        .filter(|k| *k == from || k.split_once(' ').is_some_and(|(name, _)| name == from));
    let root = matches.next().ok_or("root must exist in both lockfiles")?;
    if matches.next().is_some() {
        return Err("ambiguous root, use 'name version'");
    }

    // Visit each node once. Ordered adjacency breaks ties deterministically.
    let mut queue = VecDeque::from([root]);
    let mut previous = Map::from([(root, None)]);
    while let Some(key) = queue.pop_front() {
        for dep in &snapshot.packages[key].deps {
            if let Entry::Vacant(entry) = previous.entry(dep) {
                entry.insert(Some(key));
                queue.push_back(dep);
            }
        }
    }

    let mut output = Paths {
        root: root.clone(),
        changed: 0,
        reachable: 0,
        reachable_origin_changes: 0,
        paths: vec![],
    };
    // Added/removed nodes cannot also be retained parents or origin changes.
    let targets = origins
        .iter()
        .copied()
        .chain(selectors.iter().copied())
        .chain(parents.difference(origins).copied())
        .chain(packages);
    for target in targets {
        output.changed += 1;
        if !previous.contains_key(target) {
            continue;
        }
        output.reachable += 1;
        output.reachable_origin_changes += usize::from(origins.contains(target));
        if output.paths.len() < PATH_LIMIT {
            let mut path = vec![target.clone()];
            let mut current = target;
            while let Some(parent) = previous[current] {
                path.push(parent.clone());
                current = parent;
            }
            path.reverse();
            output.paths.push(path);
        }
    }
    Ok(output)
}
