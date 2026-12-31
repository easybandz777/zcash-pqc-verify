# Review two Cargo lockfiles

[Wallet fork walkthrough](FORK.md) · [Zignal report](zignal.md) · [Synthetic report](reviewer.md) · [Check the real sources](REVIEW.md)

## Try the branch and checksum example

The [before](reviewer-before.lock) and [after](reviewer-after.lock) files are fictional. Their package names, versions and dependency edges match. The five records let you check five different outcomes with one command from the repository root.

```sh
cargo run --locked -p zcash-cbom -- compare-locks \
  examples/lock-review/reviewer-before.lock examples/lock-review/reviewer-after.lock \
  --from wallet-demo --format markdown
```

| Package | What to look for in the [generated report](reviewer.md) |
| --- | --- |
| `wallet-core 1.0.0` | An exact revision becomes a named branch. Both resolve to the same commit. Only the after side gets a branch warning. |
| `codec 1.0.0` | Both records come from crates.io and their checksums differ. Check the change with the publisher. |
| `network 1.0.0` | The source moves from crates.io to Git. A package checksum exists only before the move. |
| `transport 1.0.0` | Its registry checksum matches. It contributes to the unchanged count. |
| `wallet-demo 1.0.0` | This local package and the Git-only `wallet-core` account for the two records without a checksum on either side. |

Reverse the file arguments. The warning moves to the before side and the source type for `network` changes from Git to crates.io. Compare the after file with itself. The warning stays visible on both sides even though the files match.

## A wallet moves to a fork

A wallet maintainer sees four unchanged package versions in a release proposal. Did the SDK source change? Does the app now depend directly on a crate it used to reach through its sync layer?

These **synthetic lockfiles** model that review. The repositories, revisions and dependency graph are fictional. The comparison reads both files as data. It never needs to fetch or build the example SDK.

### Try it

Run from the repository root. The first build of the tool may need network access.

```sh
before=examples/lock-review/before.lock
after=examples/lock-review/after.lock

git diff --no-index -- "$before" "$after"
```

Git shows two replaced `source` lines and one added dependency. Exit code 1 means the files differ. In the same shell, group those edits for review and then inspect the paths from the wallet.

```sh
cargo run --locked -p zcash-cbom -- compare-locks "$before" "$after" --format markdown
cargo run --locked -p zcash-cbom -- compare-locks "$before" "$after" --from 'wallet-demo 0.1.0' --format json
```

### Check the comparison

| Question | Expected finding |
| --- | --- |
| Did any package enter or leave? | None. All four names and versions remain. |
| How many source changes need review? | One shared move from `example/sdk` to `example/sdk-fork` affects `zcash_client_backend 0.25.0` and `zcash_protocol 0.9.0`. |
| What changed in the graph? | Only `wallet-demo 0.1.0` gains a direct dependency on `zcash_protocol 0.9.0`. |
| Why does the path matter? | The original three hops through `wallet-sync` and `zcash_client_backend` remain. The new shortest path reaches `zcash_protocol` in one hop. |

A reviewer can now ask why the fork and direct dependency were introduced. These records alone cannot establish network upgrade support or which code shipped.

## Reading the JSON

Omit `--format markdown` to get `zcg690.lock-review/0.3`. Draft 0.3 replaces the three `unavailable_*` states from 0.2. Consumers should check the schema before interpreting counts. The schema version applies only to this comparison command.

- **Sources.** Each `git` record includes the repository URL, the full resolved commit and the selector type. Each `registry` record includes the registry and its recorded SHA-256 package checksum. A `local` record has no explicit source. File SHA-256 values identify the two inputs separately.
- **Changes.** `same_version_origin_changes` groups retained package names and versions by before and after sources, including registry checksum changes. `git_selector_changes` records changes in selector text at the same Git URL and commit. Different spellings or encoding can produce the same displayed selector type. A version change appears as a removal and an addition with separate `removed_sources` and `added_sources` entries.
- **Package checksums.** `checksum_counts` covers every retained name and version once. `checksum_status` gives the result for a change group. Registry pairs are `changed` or `unchanged`. Git pairs are `git_pinned` even when their commits differ. Local pairs are `local`. Other pairs are `source_kind_changed`, with the direction in `before` and `after`. A missing crates.io checksum still rejects the input.
- **Commit comparisons.** When Git commits differ, `compare_url` links to the destination repository with both full hashes. The CLI does no network lookup. A [three-dot comparison](https://docs.github.com/en/pull-requests/how-tos/commit-changes/comparing-commits) starts at the merge base, which can differ from the old commit. The repository may lack shared history or access. The [separate case study](FORK.md) checks ancestry for one specific pair. Review repository names and commit IDs before opening or sharing a link.
- **Branch warnings.** `branch_warnings.before` and `.after` cover each entire file, including unchanged packages. The reader recognizes `branch`, legacy `ref`, a qualified `rev=refs/heads/…` with literal or percent-encoded slashes, and the default branch when the query is absent. A full `rev` matching the resolved hash is classified as `commit`. Tags and other revisions are separate. A bare `rev` value can be ambiguous. Consult the manifest if the choice matters. See [Cargo's choice of commit](https://doc.rust-lang.org/cargo/reference/specifying-dependencies.html#choice-of-commit).
- **Limits.** Queries are compared locally and their values are omitted from output. The reader rejects unknown or multiple selectors, unsupported source types, ambiguous packages and incomplete resolutions. Names, repository URLs and commits remain visible. The tool reads lockfiles only. It cannot establish which features shipped, verify package bytes or decide network upgrade compatibility.

Implementation and documentation used OpenAI Codex assistance. Independent human verification is pending.
