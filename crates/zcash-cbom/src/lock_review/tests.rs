use super::*;
fn pack(name: &str, version: &str, extra: &str) -> String {
    format!("[[package]]\nname='{name}'\nversion='{version}'\n{extra}\n")
}

fn git(name: &str, repo: &str, rev: char) -> String {
    pack(
        name,
        "1.0.0",
        &format!(
            "source='git+https://github.com/{repo}?branch=stable#{}'",
            rev.to_string().repeat(40)
        ),
    )
}

fn load(parts: &str) -> Result<Snapshot> {
    parse(format!("version=4\n{parts}").as_bytes())
}

fn check(a: &str, b: &str) -> Report {
    compare(&load(a).unwrap(), &load(b).unwrap())
}

#[test]
fn grouped_fork() {
    let input = |repo: &str, c| git("a", repo, c) + &git("b", repo, c);
    let r = check(&input("Org/lib", 'a'), &input("Fork/lib", 'b'));
    assert_eq!(r.review, "review_origin");
    assert_eq!(r.same_version_origin_changes.len(), 1);
    assert_eq!(r.same_version_origin_changes[0].packages.len(), 2);
    assert!(r.added.is_empty() && r.removed.is_empty());
    assert_eq!(r.upgrade_support, "unverified");
}

#[test]
fn same_repo_new_commit() {
    assert_eq!(
        check(&git("a", "Org/lib", 'a'), &git("a", "Org/lib", 'b')).review,
        "review_origin"
    )
}

#[test]
fn same_revision_new_repo() {
    assert_eq!(
        check(&git("a", "Org/lib", 'a'), &git("a", "Other/lib", 'a')).review,
        "review_origin"
    )
}

#[test]
fn registry_checksum_change() {
    let reg = |c: &str| {
        pack(
            "a",
            "1.0.0",
            &format!("source='{REGISTRY}'\nchecksum='{}'", c.repeat(64)),
        )
    };
    assert_eq!(check(&reg("a"), &reg("b")).review, "review_origin")
}

#[test]
fn identity_and_reorder() {
    let a = pack("a", "1.0.0", "");
    let b = git("b", "x/y", 'a');
    let r = check(&a, &a);
    assert_eq!(r.review, "identical_lockfiles");
    assert_eq!(r.unpinned_local_records, [1, 1]);
    assert_eq!(r.binary_provenance, "unverified");
    assert_eq!(
        check(&(a.clone() + &b), &(b + &a)).review,
        "review_unmodeled_bytes"
    );
}

#[test]
fn version_not_paired_as_origin() {
    let a = pack("a", "1.0.0", "");
    let b = pack("a", "2.0.0", "");
    let r = check(&a, &b);
    assert_eq!(r.removed, vec!["a 1.0.0"]);
    assert_eq!(r.added, vec!["a 2.0.0"]);
    assert!(r.same_version_origin_changes.is_empty())
}

#[test]
fn edge_only() {
    let b = pack("b", "1.0.0", "");
    let r = check(
        &(pack("a", "1.0.0", "") + &b),
        &(pack("a", "1.0.0", "dependencies=['b']") + &b),
    );
    assert_eq!(r.review, "review_links");
    assert_eq!(r.dependency_changes[0].added, vec!["b 1.0.0"])
}

#[test]
fn multiple_versions() {
    let both = pack("b", "1.0.0", "") + &pack("b", "2.0.0", "");
    assert!(load(&(both.clone() + &pack("a", "1.0.0", "dependencies=['b']"))).is_err());
    assert!(load(&(both + &pack("a", "1.0.0", "dependencies=['b 2.0.0']"))).is_ok())
}

#[test]
fn duplicate_identity() {
    assert!(load(&(git("a", "x/a", '1') + &git("a", "x/b", '2'))).is_err())
}

#[test]
fn missing_target() {
    assert!(load(&pack("a", "1.0.0", "dependencies=['missing']")).is_err())
}

#[test]
fn reject_incomplete_metadata() {
    for x in [
        "source='git+https://github.com/a/b#abc'",
        "source='registry+https://github.com/rust-lang/crates.io-index'",
        "checksum='000'",
    ] {
        assert!(load(&pack("a", "1.0.0", x)).is_err())
    }
}

#[test]
fn compare_links_handle_same_repo_and_omit_empty_or_dot_paths() {
    let a = git("test", "org/sdk", 'a');
    let r = check(&a, &git("test", "org/sdk", 'b'));
    let url = format!(
        "https://github.com/org/sdk/compare/{}...{}",
        "a".repeat(40),
        "b".repeat(40)
    );
    assert_eq!(
        r.same_version_origin_changes[0].compare_url.as_ref(),
        Some(&url)
    );
    for repo in ["org/.git", "org/..git", "org/...git"] {
        let r = check(&a, &git("test", repo, 'b'));
        assert!(r.same_version_origin_changes[0].compare_url.is_none());
    }
}

#[test]
fn account_for_all_nine_source_kind_pairs_and_missing_registry_digests() {
    let local = pack("a", "1.0.0", "");
    let git = git("a", "org/a", '1');
    let registry = pack(
        "a",
        "1.0.0",
        &format!("source='{REGISTRY}'\nchecksum='{}'", "a".repeat(64)),
    );
    let inputs = [&local, &git, &registry];
    for (i, old) in inputs.iter().enumerate() {
        for (j, new) in inputs.iter().enumerate() {
            let report = check(old, new);
            let expected = if i == j {
                [Checksum::Local, Checksum::GitPinned, Checksum::Unchanged][i]
            } else {
                Checksum::SourceKindChanged
            };
            assert_eq!(report.checksum_counts[&expected], 1);
            assert_eq!(report.checksum_counts.values().sum::<usize>(), 1);
        }
    }
    assert!(load(&pack("a", "1.0.0", &format!("source='{REGISTRY}'"))).is_err());
}

#[test]
fn malformed_and_unsupported() {
    for data in [
        "",
        "version=4\npackage=[]",
        "version=2\n[[package]]\nname='a'\nversion='1.0.0'",
        "bad toml",
    ] {
        assert!(parse(data.as_bytes()).is_err())
    }
}

#[test]
fn detect_private_branch_edits_without_printing_the_query() {
    let record = git("a", "owner/lib", 'a');
    let r = check(&record, &record.replace("stable", "local-private-label"));
    assert_eq!(r.review, "review_git_selector");
    assert!(r.same_version_origin_changes.is_empty());
    assert_eq!(r.git_selector_changes[0].packages, ["a 1.0.0"]);
    assert!(!r.to_string().contains("local-private-label"));
    assert!(!serde_json::to_string(&r)
        .unwrap()
        .contains("local-private-label"))
}

#[test]
fn stable_output() {
    let a = pack("local", "1.0.0", "");
    let b = git("local", "owner/repo", 'a');
    assert_eq!(
        serde_json::to_vec(&check(&a, &b)).unwrap(),
        serde_json::to_vec(&check(&a, &b)).unwrap()
    )
}

#[test]
fn paths_are_stable_across_cycles_and_skip_disconnected_changes() {
    let graph = |hash| {
        pack("root", "1", "dependencies=['b', 'a']")
            + &pack("a", "1", "dependencies=['root', 'leaf']")
            + &pack("b", "1", "dependencies=['leaf']")
            + &git("leaf", "org/pkg", hash)
            + &git("isolated", "org/pkg", hash)
    };
    let (a, b) = (load(&graph('a')).unwrap(), load(&graph('b')).unwrap());
    let reach = Reachability::new(&a, &b, &compare(&a, &b), "root").unwrap();
    for side in [reach.before, reach.after] {
        assert_eq!(
            (side.changed, side.reachable, side.reachable_origin_changes),
            (2, 1, 1)
        );
        assert_eq!(side.paths, vec![vec!["root 1", "a 1", "leaf 1.0.0"]]);
    }
}

#[test]
fn path_limit_preserves_counts_and_prefers_origin_over_version_changes() {
    let graph = |v: &str, rev| {
        let mut body = git("z", "org/pkg", rev);
        let mut deps = vec!["'z'".to_string()];
        for i in 0..20 {
            let id = format!("a{i}");
            body += &pack(&id, v, "");
            deps.push(format!("'{id}'"));
        }
        body + &pack("root", "1", &format!("dependencies=[{}]", deps.join(",")))
    };
    let a = load(&graph("1", 'a')).unwrap();
    let b = load(&graph("2", 'b')).unwrap();
    let reach = Reachability::new(&a, &b, &compare(&a, &b), "root 1").unwrap();
    for side in [reach.before, reach.after] {
        assert_eq!(
            (side.changed, side.reachable, side.paths.len()),
            (22, 22, 16)
        );
        assert_eq!(side.paths[0], vec!["root 1", "z 1.0.0"]);
    }
}

#[test]
fn reject_repeated_prefix_and_accept_exact_qualified_ids() {
    let entry = git("lib", "org/project", 'b');
    let header = "git+https://github.com/";
    assert!(load(&entry.replace(header, &header.repeat(2))).is_err());
    let id = format!(
        "lib 1.0.0 ({header}org/project?branch=stable#{})",
        "b".repeat(40)
    );
    let snapshot = load(&(entry + &pack("app", "1", &format!("dependencies=['{id}']")))).unwrap();
    assert!(snapshot.packages["app 1"].deps.contains("lib 1.0.0"));
}

#[test]
fn git_selector_and_resolved_revision_are_independent() {
    use super::source::Selector;
    let commit = "a".repeat(40);
    for (query, kind, warning) in [
        ("", Selector::DefaultBranch, true),
        ("?branch=release%2Fnext", Selector::Branch, true),
        ("?ref=stable", Selector::Branch, true),
        ("?rev=refs/heads/live", Selector::Branch, true),
        ("?rev=refs%2fheads%2Fnext", Selector::Branch, true),
        ("?tag=release", Selector::Tag, false),
        ("?rev=refs%2Fpull%2F493%2Fhead", Selector::Rev, false),
        ("?rev=refs/tags/release", Selector::Rev, false),
        ("?rev=aaaaaaa", Selector::Rev, false),
        ("?rev=release", Selector::Rev, false),
        (&format!("?rev={commit}"), Selector::Commit, false),
    ] {
        let data = git("engine", "org/code", 'a').replace("?branch=stable", query);
        let snapshot = load(&data).unwrap();
        let origin = &snapshot.packages["engine 1.0.0"].origin;
        assert!(
            matches!(
                origin, Source::Git { selector, commit: resolved, .. }
                    if *selector == kind && *resolved == commit
            ),
            "{query}"
        );
        assert_eq!(origin.uses_branch(), warning, "{query}");
    }
}

#[test]
fn refuse_ambiguous_or_incomplete_git_selectors() {
    let base = git("engine", "org/code", 'a');
    for query in [
        "?branch=",
        "?branch",
        "?branch=first&tag=second",
        "?rev=refs%2Fheads%2F",
        "?branch=first&branch=second",
        "?tag=a?rev=b",
        "?token=private",
        "?",
    ] {
        assert!(
            load(&base.replace("?branch=stable", query)).is_err(),
            "{query}"
        );
    }
}

#[test]
fn selector_and_edge_change_count_as_one_reachable_package() {
    let root = pack("app", "1", "dependencies=['engine']");
    let a = root + &pack("peer", "1", "") + &git("engine", "org/code", 'a');
    let b = a.replace("?branch=stable", "?tag=stable") + "dependencies=['peer']\n";
    let (a, b) = (load(&a).unwrap(), load(&b).unwrap());
    let report = compare(&a, &b);
    assert_eq!(report.git_selector_changes.len(), 1);
    assert_eq!(report.dependency_changes.len(), 1);
    let reach = Reachability::new(&a, &b, &report, "app").unwrap();
    for side in [reach.before, reach.after] {
        assert_eq!(
            (side.changed, side.reachable, side.reachable_origin_changes),
            (1, 1, 0)
        );
        assert_eq!(side.paths, vec![vec!["app 1", "engine 1.0.0"]]);
    }
}

#[test]
fn checksum_case_and_missing_values_do_not_invent_changes() {
    let entry = pack(
        "a",
        "1",
        &format!("source='{REGISTRY}'\nchecksum='{}'", "a".repeat(64)),
    );
    let after = entry.replace(&"a".repeat(64), &"A".repeat(64));
    let report = check(&entry, &after);
    assert_eq!(report.checksum_counts[&Checksum::Unchanged], 1);
    assert_eq!(report.checksum_counts[&Checksum::Changed], 0);
    assert!(report.same_version_origin_changes.is_empty());
    for bad in ["x".repeat(64), "a".repeat(63), "a".repeat(65)] {
        assert!(load(&entry.replace(&"a".repeat(64), &bad)).is_err());
    }
    let extra = format!("checksum='{}'\n", "a".repeat(64));
    assert!(load(&(git("engine", "org/code", 'a') + &extra)).is_err());
}
