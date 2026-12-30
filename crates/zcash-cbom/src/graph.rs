//! Resolve Cargo v3/v4 package identifiers and trace duplicate versions to local packages.
//! Every resolved package participates, including intermediate non-crypto dependencies.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::{CdxComponent, CycloneDxCbom, Dependency, ROOT};

#[derive(Deserialize)]
struct Lock {
    package: Vec<Package>,
}

#[derive(Deserialize)]
pub(super) struct Package {
    pub(super) name: String,
    pub(super) version: String,
    pub(super) source: Option<String>,
    pub(super) checksum: Option<String>,
    #[serde(default)]
    pub(super) dependencies: Vec<String>,
}

impl Package {
    pub(super) fn key(&self) -> String {
        format!("{} {}", self.name, self.version)
    }

    fn id(&self) -> String {
        let base = self.key();
        match &self.source {
            Some(source) => format!("{base} ({source})"),
            None => base,
        }
    }
}

pub(super) fn package_index(package: &[Package]) -> BTreeMap<String, BTreeSet<usize>> {
    // Cargo omits the version or source only when the shorter ID is unambiguous.
    let mut index: BTreeMap<String, BTreeSet<usize>> = BTreeMap::new();
    for (i, p) in package.iter().enumerate() {
        let versioned = p.key();
        for key in [p.name.clone(), versioned, p.id()] {
            index.entry(key).or_default().insert(i);
        }
    }
    index
}

pub(super) fn resolve(src: &str) -> Result<(Vec<CdxComponent>, Vec<Dependency>), String> {
    let Lock { mut package } =
        toml::from_str(src).map_err(|e| format!("Invalid Cargo.lock: {e}"))?;
    if package.is_empty() {
        return Err("empty Cargo.lock".into());
    }
    package.sort_by_cached_key(Package::id);
    let index = package_index(&package);
    let mut components = Vec::new();
    let mut locals = BTreeSet::new();
    let mut seen = BTreeSet::new();
    for p in &package {
        let mut component = CdxComponent::new(&p.name, &p.version);
        if let Some(source) = &p.source {
            if index[&p.key()].len() > 1 {
                let digest = hex::encode(Sha256::digest(source.as_bytes()));
                component.bom_ref.push_str(&format!("#{digest}"));
            }
        } else {
            locals.insert(component.bom_ref.clone());
        }
        if !seen.insert(component.bom_ref.clone()) {
            return Err(format!("duplicate package {}", p.id()));
        }
        components.push(component);
    }
    let mut graph = vec![Dependency {
        reference: ROOT.into(),
        depends_on: locals,
    }];
    for (p, component) in package.iter().zip(&components) {
        let mut edges = BTreeSet::new();
        for dep in &p.dependencies {
            let ids = index
                .get(dep)
                .ok_or_else(|| format!("{}: unresolved {dep}", p.id()))?;
            if ids.len() != 1 {
                return Err(format!("{}: ambiguous {dep}", p.id()));
            }
            let i = ids.first().ok_or("empty dependency index")?;
            edges.insert(components[*i].bom_ref.clone());
        }
        graph.push(Dependency {
            reference: component.bom_ref.clone(),
            depends_on: edges,
        });
    }
    Ok((components, graph))
}

/// One shortest path to each duplicate version from each local package that
/// introduces it, stopping at the next local package to avoid repeating chains.
pub(super) fn paths(bom: &CycloneDxCbom) -> Vec<String> {
    let graph: BTreeMap<_, _> = bom
        .dependencies
        .iter()
        .map(|d| (d.reference.as_str(), &d.depends_on))
        .collect();
    let Some(&roots) = graph.get(ROOT) else {
        return Vec::new();
    };
    let duplicates = bom.hygiene_summary().duplicate_crypto_crates;
    let targets: BTreeSet<_> = bom
        .components
        .iter()
        .filter(|c| duplicates.iter().any(|d| d.name == c.name))
        .map(|c| c.bom_ref.as_str())
        .collect();
    let mut paths = Vec::new();
    for root in roots {
        let mut queue = VecDeque::from([root.as_str()]);
        let mut parent = BTreeMap::new();
        while let Some(current) = queue.pop_front() {
            if targets.contains(current) {
                let mut path = vec![current];
                let mut item = current;
                while let Some(&previous) = parent.get(item) {
                    path.push(previous);
                    item = previous;
                }
                path.reverse();
                let labels: Vec<_> = path
                    .iter()
                    .map(|s| s.trim_start_matches("pkg:cargo/"))
                    .collect();
                paths.push(labels.join(" → "));
            }
            if let Some(&edges) = graph.get(current) {
                for next in edges {
                    if !roots.contains(next) && !parent.contains_key(next.as_str()) {
                        parent.insert(next.as_str(), current);
                        queue.push_back(next.as_str());
                    }
                }
            }
        }
    }
    paths
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_sources_and_rejects_ambiguous_or_missing_edges() {
        let src = r#"
            [[package]]
            name = "root"
            version = "1.0.0"
            dependencies = ["sha2 1.0.0 (registry+one)"]
            [[package]]
            name = "sha2"
            version = "1.0.0"
            source = "registry+one"
            [[package]]
            name = "sha2"
            version = "1.0.0"
            source = "registry+two"
        "#;
        let (components, graph) = resolve(src).expect("qualified edge");
        assert_ne!(components[1].bom_ref, components[2].bom_ref);
        assert_eq!(
            graph[1].depends_on,
            BTreeSet::from([components[1].bom_ref.clone()])
        );
        for unresolved in ["sha2", "sha2 1.0.0", "missing"] {
            let ambiguous = src.replace("sha2 1.0.0 (registry+one)", unresolved);
            assert!(resolve(&ambiguous).is_err());
        }
    }
}
