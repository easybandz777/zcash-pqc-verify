use super::Report;
use std::fmt::{self, Display, Formatter};

fn packages(f: &mut Formatter<'_>, label: &str, items: &[String]) -> fmt::Result {
    if items.is_empty() {
        return Ok(());
    }
    writeln!(f, "- {label} ({})  `{}`", items.len(), items.join("`, `"))
}

impl Display for Report {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let origins: usize = self
            .same_version_origin_changes
            .iter()
            .map(|g| g.packages.len())
            .sum();
        writeln!(f, "# Cargo dependency review\n")?;
        writeln!(f, "{} → {} packages. {} added, {} removed, {} retained with a changed origin, {} retained with changed links.\n",
            self.before_count, self.after_count, self.added.len(), self.removed.len(),
            origins, self.dependency_changes.len())?;
        let prompt = match self.review {
            "review_origin" => {
                "Confirm the new source or checksum with the release owner. Check the build record."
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
        if !self.same_version_origin_changes.is_empty() {
            writeln!(f, "## Same version, changed origin\n")?;
            for group in &self.same_version_origin_changes {
                writeln!(
                    f,
                    "- Before  `{}`\n- After  `{}`",
                    group.before, group.after
                )?;
                packages(f, "Packages", &group.packages)?;
                writeln!(f)?;
            }
        }
        if !self.removed.is_empty() || !self.added.is_empty() {
            writeln!(f, "## Package names and versions\n")?;
            packages(f, "Removed", &self.removed)?;
            packages(f, "Added", &self.added)?;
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
