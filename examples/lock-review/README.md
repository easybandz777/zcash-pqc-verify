# A wallet moves to a fork

A wallet maintainer sees four unchanged package versions in a release proposal. Did the SDK source change? Does the app now depend directly on a crate it used to reach through its sync layer?

These **synthetic lockfiles** model that review. The repositories, revisions and dependency graph are fictional. The comparison reads both files as data. It never needs to fetch or build the example SDK.

## Try it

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

## Check the comparison

| Question | Expected finding |
| --- | --- |
| Did any package enter or leave? | None. All four names and versions remain. |
| How many source changes need review? | One shared move from `example/sdk` to `example/sdk-fork` affects `zcash_client_backend 0.25.0` and `zcash_protocol 0.9.0`. |
| What changed in the graph? | Only `wallet-demo 0.1.0` gains a direct dependency on `zcash_protocol 0.9.0`. |
| Why does the path matter? | The original three hops through `wallet-sync` and `zcash_client_backend` remain. The new shortest path reaches `zcash_protocol` in one hop. |

A reviewer can now ask why the fork and direct dependency were introduced. These records alone cannot establish network upgrade support or which code shipped.
