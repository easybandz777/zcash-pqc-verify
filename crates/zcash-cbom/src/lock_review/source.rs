//! Keep the lockfile's resolved identity separate from the Git selector.
//! Only the sanitized source leaves the reader. A query may contain private labels.
use super::{hex, label, Entry, Map, Result, REGISTRY};
use serde::Serialize;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Selector {
    DefaultBranch,
    Branch,
    Tag,
    Rev,
    Commit,
}

impl Selector {
    fn read(query: Option<&str>, oid: &str) -> Result<Self> {
        let Some(query) = query else {
            return Ok(Self::DefaultBranch);
        };
        let (key, value) = query.split_once('=').ok_or("invalid Git selector")?;
        if value.is_empty()
            || value.contains(['&', '?'])
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("invalid or multiple Git selectors");
        }
        match key {
            "branch" | "ref" => Ok(Self::Branch),
            "tag" => Ok(Self::Tag),
            "rev" if value.eq_ignore_ascii_case(oid) => Ok(Self::Commit),
            "rev" => {
                // Cargo may percent-encode the separators in a fully qualified ref.
                // A bare revision could also be a tag or short hash. Do not guess.
                let reference = value.replace("%2F", "/").replace("%2f", "/");
                match reference.strip_prefix("refs/heads/") {
                    Some("") => Err("missing Git branch"),
                    Some(_) => Ok(Self::Branch),
                    None => Ok(Self::Rev),
                }
            }
            _ => Err("unsupported Git selector"),
        }
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub(super) enum Source {
    Local,
    Registry {
        registry: &'static str,
        checksum: String,
    },
    Git {
        url: String,
        commit: String,
        selector: Selector,
    },
}

impl Source {
    pub(super) fn read(entry: &Entry) -> Result<(Self, Option<String>)> {
        match (entry.source.as_deref(), entry.checksum.as_deref()) {
            (None, None) => Ok((Self::Local, None)),
            (Some(REGISTRY), Some(sum)) if hex(sum, 64) => Ok((
                Self::Registry {
                    registry: "crates.io",
                    checksum: sum.to_ascii_lowercase(),
                },
                None,
            )),
            (Some(raw), None) => {
                let (loc, oid) = raw
                    .strip_prefix("git+https://github.com/")
                    .ok_or("unsupported source or missing checksum")?
                    .split_once('#')
                    .ok_or("missing Git revision")?;
                let (repo, query) = match loc.split_once('?') {
                    Some((repo, query)) => (repo, Some(query)),
                    None => (loc, None),
                };
                let (owner, name) = repo.split_once('/').ok_or("unsupported Git source")?;
                if !label(owner) || !label(name) || !hex(oid, 40) {
                    return Err("unsupported Git identity");
                }
                let selector = Selector::read(query, oid)?;
                Ok((
                    Self::Git {
                        url: format!("https://github.com/{repo}"),
                        commit: oid.to_ascii_lowercase(),
                        selector,
                    },
                    query.map(str::to_owned),
                ))
            }
            _ => Err("unsupported source or missing checksum"),
        }
    }

    pub(super) fn uses_branch(&self) -> bool {
        matches!(
            self,
            Self::Git {
                selector: Selector::DefaultBranch | Selector::Branch,
                ..
            }
        )
    }

    pub(super) fn same_resolution(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::Git { url, commit, .. },
                Self::Git {
                    url: next,
                    commit: revision,
                    ..
                },
            ) => url == next && commit == revision,
            _ => self == other,
        }
    }

    /// A navigation hint only. The lockfiles cannot establish shared history.
    pub(super) fn compare_url(&self, after: &Self) -> Option<String> {
        let (
            Self::Git { commit: base, .. },
            Self::Git {
                url, commit: head, ..
            },
        ) = (self, after)
        else {
            return None;
        };
        if base == head {
            return None;
        }
        let repo = url.strip_suffix(".git").unwrap_or(url);
        // Stripping the Git transport suffix must not create a path traversal.
        if !label(repo.rsplit_once('/')?.1) {
            return None;
        }
        Some(format!("{repo}/compare/{base}...{head}"))
    }
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Checksum {
    Changed,
    Unchanged,
    GitPinned,
    Local,
    SourceKindChanged,
}

impl Checksum {
    pub(super) fn compare(before: &Source, after: &Source) -> Self {
        match (before, after) {
            (Source::Registry { checksum: a, .. }, Source::Registry { checksum: b, .. }) => {
                if a == b {
                    Self::Unchanged
                } else {
                    Self::Changed
                }
            }
            (Source::Git { .. }, Source::Git { .. }) => Self::GitPinned,
            (Source::Local, Source::Local) => Self::Local,
            _ => Self::SourceKindChanged,
        }
    }

    pub(super) fn counts() -> Map<Self, usize> {
        Map::from([
            (Self::Changed, 0),
            (Self::Unchanged, 0),
            (Self::GitPinned, 0),
            (Self::Local, 0),
            (Self::SourceKindChanged, 0),
        ])
    }
}
