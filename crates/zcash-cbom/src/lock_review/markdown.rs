use super::{source::Selector, Change, Checksum, Map, Report, Source};
use std::fmt::{self, Display, Formatter};

impl Display for Source {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local => write!(f, "Local record · no source pin or package checksum"),
            Self::Registry { registry, checksum } => {
                write!(f, "`{registry}` · SHA-256 `{checksum}`")
            }
            Self::Git {
                url,
                commit,
                selector,
            } => {
                let kind = match selector {
                    Selector::Branch => "named branch",
                    Selector::DefaultBranch => "default branch",
                    Selector::Tag => "tag",
                    Selector::Rev => "other revision",
                    Selector::Commit => "exact commit",
                };
                write!(f, "`{url}` · {kind} · resolved `{commit}`")
            }
        }
    }
}

impl Display for Checksum {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Changed => "changed",
            Self::Unchanged => "unchanged",
            Self::GitPinned => "not applicable · Git pinned by commit",
            Self::Local => "not applicable · local package",
            Self::SourceKindChanged => "not comparable · source type changed",
        })
    }
}

fn packages(f: &mut Formatter<'_>, label: &str, items: &[String]) -> fmt::Result {
    if items.is_empty() {
        return Ok(());
    }
    writeln!(f, "- {label} ({})  `{}`", items.len(), items.join("`, `"))
}

fn sources(f: &mut Formatter<'_>, label: &str, items: &Map<String, Source>) -> fmt::Result {
    for (package, source) in items {
        writeln!(f, "- **{label}** · `{package}` · {source}")?;
    }
    Ok(())
}

fn changes(f: &mut Formatter<'_>, groups: &[Change]) -> fmt::Result {
    for group in groups {
        if let [package] = group.packages.as_slice() {
            writeln!(f, "### `{package}`\n")?;
        } else {
            packages(f, "Packages", &group.packages)?;
        }
        writeln!(f, "- Before · {}", group.before)?;
        writeln!(f, "- After · {}", group.after)?;
        writeln!(f, "- Package checksum · **{}**", group.checksum_status)?;
        if let Some(url) = &group.compare_url {
            writeln!(f, "- [Inspect changes on GitHub]({url}) · from the merge base to the new commit. Shared history is unverified.")?;
        }
        writeln!(f)?;
    }
    Ok(())
}

impl Display for Report {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let count = |items: &[Change]| items.iter().map(|g| g.packages.len()).sum::<usize>();
        writeln!(f, "# Cargo dependency review\n")?;
        writeln!(
            f,
            "**{} → {} packages** · {} added · {} removed\n",
            self.before_count,
            self.after_count,
            self.added.len(),
            self.removed.len()
        )?;
        writeln!(f, "| Same version, new origin | Same commit, new selector | Changed direct dependencies |")?;
        writeln!(f, "|---:|---:|---:|")?;
        writeln!(
            f,
            "| {} | {} | {} |\n",
            count(&self.same_version_origin_changes),
            count(&self.git_selector_changes),
            self.dependency_changes.len()
        )?;
        let prompt = match self.review {
            "review_origin" => {
                "Confirm the new source or checksum with the release owner. Check the build record."
            }
            "review_git_selector" => {
                "Check how a future Cargo update will select the Git revision."
            }
            "review_packages" => "Review the packages entering and leaving the resolution.",
            "review_links" => "Check which target or feature uses the changed direct dependencies.",
            "review_unmodeled_bytes" => {
                "The file bytes changed outside the compared fields. Inspect the raw diff."
            }
            _ => "The two lockfiles are byte-identical. Local source contents can still differ.",
        };
        writeln!(f, "{prompt}\n")?;
        writeln!(f, "**Upgrade support and shipped binary contents remain unverified.** Lockfiles can include optional, platform-specific and test dependencies.\n")?;
        let warnings = &self.branch_warnings;
        if !warnings.before.is_empty() || !warnings.after.is_empty() {
            writeln!(f, "## Git branch warnings\n")?;
            writeln!(f, "Each entry below tracks a branch. Its lockfile records the exact commit, which may change on a future update. Branch names are omitted.\n")?;
            sources(f, "Before", &warnings.before)?;
            sources(f, "After", &warnings.after)?;
            writeln!(f)?;
        } else {
            writeln!(
                f,
                "No named or default Git branch selectors detected in either lockfile.\n"
            )?;
        }
        writeln!(f, "## Package checksums\n")?;
        writeln!(f, "Each matching name and version counts once. Only registry pairs have comparable checksums. Git records carry resolved commits. Local records have no source pin. No package contents were downloaded or verified.\n")?;
        writeln!(f, "| Registry changed | Registry unchanged | Git pinned by commit | Local | Source type changed |")?;
        writeln!(f, "|---:|---:|---:|---:|---:|")?;
        let totals = &self.checksum_counts;
        writeln!(
            f,
            "| {} | {} | {} | {} | {} |\n",
            totals[&Checksum::Changed],
            totals[&Checksum::Unchanged],
            totals[&Checksum::GitPinned],
            totals[&Checksum::Local],
            totals[&Checksum::SourceKindChanged]
        )?;

        if !self.same_version_origin_changes.is_empty() {
            writeln!(f, "## Same version, changed origin\n")?;
            changes(f, &self.same_version_origin_changes)?;
        }
        if !self.git_selector_changes.is_empty() {
            writeln!(f, "## Same commit, changed Git selector\n")?;
            writeln!(f, "The selector text changed. Private values are omitted, so the displayed types may match.\n")?;
            changes(f, &self.git_selector_changes)?;
        }
        if let Some(reach) = &self.reachability {
            writeln!(f, "## Paths from the selected package\n")?;
            for (label, side) in [("Before", &reach.before), ("After", &reach.after)] {
                writeln!(f, "### {label} · `{}`\n", side.root)?;
                writeln!(f, "{} of {} changed packages reachable in this lockfile, including {} with changed origins. Showing {} shortest paths.\n",
                    side.reachable, side.changed, side.reachable_origin_changes, side.paths.len())?;
                for path in &side.paths {
                    writeln!(f, "- `{}`", path.join("` → `"))?;
                }
                writeln!(f)?;
            }
        }
        if !self.removed.is_empty() || !self.added.is_empty() {
            writeln!(f, "## Package names and versions\n")?;
            sources(f, "Removed", &self.removed_sources)?;
            sources(f, "Added", &self.added_sources)?;
            writeln!(f)?;
        }
        if !self.dependency_changes.is_empty() {
            writeln!(f, "## Direct dependency changes\n")?;
            for change in &self.dependency_changes {
                writeln!(f, "### `{}`\n", change.parent)?;
                packages(f, "Removed", &change.removed)?;
                packages(f, "Added", &change.added)?;
                writeln!(f)?;
            }
        }
        writeln!(f, "## Input record\n")?;
        writeln!(f, "- Before SHA-256  `{}`", self.before_sha256)?;
        writeln!(f, "- After SHA-256  `{}`", self.after_sha256)?;
        writeln!(
            f,
            "- Local records without a source pin  {} → {}",
            self.unpinned_local_records[0], self.unpinned_local_records[1]
        )
    }
}
