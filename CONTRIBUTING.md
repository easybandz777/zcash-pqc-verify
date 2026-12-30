# Contributing to `zcash-pqc-verify`

This repository follows the Zcash Rust engineering standards and style guidelines,
using the [`librustzcash` style guides](https://github.com/zcash/librustzcash/blob/main/CONTRIBUTING.md#styleguides)
as the primary reference.

## Standards & Quality Gates

1. **Formatting & Linting:** Every PR must pass:
   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```
2. **Fail-Closed Verification:** Any change to `zcash-pqc-kat` or `zcash-cbom` must
   preserve fail-closed behavior. Negative test vectors must assert both rejection
   and the exact `expected_rejection_class` (`parse_error` vs.
   `verification_or_consensus_error`).
3. **Commit & Branch Hygiene:** Use small, focused, reviewable commits with clear
   imperative messages following the `librustzcash` commit and PR review workflow.
4. **AI-Assistance Disclosure:** Contributions prepared with AI assistance must be
   explicitly disclosed and human-verified on a clean toolchain checkout.
5. **Upstream Contribution Discipline:** Never open unsolicited PRs against
   `zcash/librustzcash` or `ZcashFoundation/zebra`; coordinate with core maintainers
   on upstream issues/discussions first (per `librustzcash/AGENTS.md`).
6. **License:** All contributions are licensed under the **MIT License** (`LICENSE`).
