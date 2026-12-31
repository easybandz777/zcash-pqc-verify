# Which files changed when 14 wallet packages moved to a fork?

Per [Zkignal's description on the forum](https://forum.zcashcommunity.com/t/60401/11), three of the four fork commits add NU8 and its two activation heights, and one adds a fork notice.

**Start with `zcash_proofs 0.31.0`.** Its package directory has no edits in the [four-commit comparison](https://github.com/Zkignal/librustzcash/compare/9a3ffd33a8cd05be03d3fddceeeb571cb3208b61...3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f). Its [wallet lockfile entry](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L7121-L7141) lists `zcash_primitives` as a direct dependency. That package has edits in [the transaction builder](https://github.com/Zkignal/librustzcash/blob/3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f/zcash_primitives/src/transaction/builder.rs#L90) and [the transaction module](https://github.com/Zkignal/librustzcash/blob/3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f/zcash_primitives/src/transaction/mod.rs#L228). A reviewer deciding whether to repeat a transaction check can start there.

The [two wallet lockfiles](REVIEW.md#four-checks-against-the-source) have the same 644 names and versions. The [CLI report](zignal.md) separates **629 matching registry checksums**, **14 Git packages with new resolved commits** and **one local package**, `libzcashlc`. All 14 Git packages are reachable from that root. They share one repository change.

## Follow the files

| Of the 14 packages | What the evidence shows | Where to look |
| ---: | --- | --- |
| **6** | Files changed under their own package directories | `zcash_protocol` (4), `pczt` (3), `zcash_client_sqlite` (3), `zcash_primitives` (2), `zcash_client_backend` (1), `zcash_pool_migration` (1) |
| **5** | No files changed there. A direct dependency has edits | `zcash_proofs` lists `zcash_primitives`. Four others list `zcash_protocol` — `zcash_address`, `zcash_keys`, `zcash_transparent` and `zip321`. |
| **3** | Neither condition holds | `equihash`, `f4jumble`, `zcash_encoding`. This check stops at one dependency hop. |

**All 16 changed files are accounted for.** Fourteen are under the six directories above, including tests and a changelog. Two sit outside the 14 packages — the [fork notice](https://github.com/Zkignal/librustzcash/blob/3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f/ZIGNAL-NOTICE.md) and [a separate workspace package](https://github.com/Zkignal/librustzcash/blob/3ac18fdb130cc86ee57b670d55ee57d7dcb0f46f/zcash_pool_migration_memory/src/lib.rs). Inspect [the changed paths, commit IDs and five direct dependencies in JSON](zignal-fork.json).

## Check it without installing Rust

For a visual walkthrough, open [Review.html](../../Review.html) from the extracted ZIP in your browser. Expand the file lists and dependency paths offline. Links to the original records open online.

From this checkout, use Python 3.11+, Git and curl. The first run downloads two public lockfiles and a shallow Git history. It never checks out, builds or executes wallet or fork code.

```sh
python3 scripts/review_zignal.py
```

Rerun with `--offline` to require cached inputs. To compare against the Rust CLI as well, run `cargo build --locked -p zcash-cbom` and then `python3 scripts/review_zignal.py --offline --check-cli`.

The CLI never fetches Git. This script (`scripts/review_zignal.py`) verifies ancestry for this pinned pair. It also verifies the [lockfile hashes](pins.json), recounts the packages, and requires identical Cargo manifests across both trees. It assigns each changed path to its closest enclosing package manifest by name and version. It checks the resulting JSON byte for byte. This is a reproducible case study for **one pinned pair**. The general CLI reads local lockfiles and generates comparison links without fetching Git history.

**Limits.** A lockfile edge can belong to a test, feature or platform. A file edit alone cannot tell us which code ran. Check the release configuration and build record before drawing conclusions about a shipped wallet or network upgrade.

[Zkignal independently recounted the wallet figures](https://forum.zcashcommunity.com/t/60401/11) and suggested distinguishing source types and linking the comparison. They said they do not use the tool in releases. The file mapping above is our own automated analysis. It awaits independent human review. Prepared with OpenAI Codex assistance.
