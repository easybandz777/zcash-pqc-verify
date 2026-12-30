# Reviewing a lockfile change from a wallet or node

**Which changed packages can the selected crate reach?** Ordinary Git diffs expose edits in all 12 pairs. `zcash-cbom compare-locks` groups repeated source changes and traces paths from a package you choose with `--from`. Start with [the four-package example](README.md) or check these public lockfiles.

## Three checks against the source

### 01 · Zignal moves 14 packages to a fork

Compare the `f4jumble` entry [before](https://github.com/Zkignal/zignal/blob/81f76549c4bb7dc8fcd779d812798e411e0723c6/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1557-L1559) and [after](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1557-L1559). Its version stays at `0.1.2` while its Git source moves from `zcash/librustzcash` to `Zkignal/librustzcash`.

All 644 names and versions stay the same. Git shows 14 source replacements. The comparison groups them into one repository and revision change. With `--from libzcashlc`, all 14 affected packages are reachable in both lockfiles.

### 02 · Follow the next Zignal revision

Among 849 added and 555 removed lines, `f4jumble 0.1.2` changes Git revision again. Trace the two-hop path and check the middle package.

| Snapshot | Root | Direct dependency | Destination |
| --- | --- | --- | --- |
| Before | [libzcashlc](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L2655-L2709) | [zcash_address 0.14.0](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L6892-L6902) | [f4jumble 0.1.2](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1557-L1559) |
| After | [libzcashlc](https://github.com/Zkignal/zignal/blob/9d23ee7da2504d1bc739be7d6b8b181ff541d2d2/vendor/zcash-swift-wallet-sdk/Cargo.lock#L2866-L2920) | [zcash_address 0.15.1](https://github.com/Zkignal/zignal/blob/9d23ee7da2504d1bc739be7d6b8b181ff541d2d2/vendor/zcash-swift-wallet-sdk/Cargo.lock#L7179-L7189) | [f4jumble 0.1.2](https://github.com/Zkignal/zignal/blob/9d23ee7da2504d1bc739be7d6b8b181ff541d2d2/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1600-L1602) |

### 06 · Check the Zebra counterexample

Compare `zebra-fuzz-targets` [before](https://github.com/ZcashFoundation/zebra/blob/bda9d81154fa57ed0cdd09eb3a8a21098d6f7188/Cargo.lock#L7446-L7475) and [after](https://github.com/ZcashFoundation/zebra/blob/8f45d839ad03092c9f888d42d70fae8be2dd42e9/Cargo.lock#L7446-L7477). The test package adds direct links to `bech32` and `f4jumble`. With `--from zebrad`, neither lockfile contains a path to that parent. This finding concerns the parent alone. Either dependency may be reachable elsewhere.

## Reproduce the comparison

From the repository root, use Python 3.11+ and `curl`. The first replay downloads pinned raw lockfiles from GitHub and verifies their SHA-256 digests.

```sh
cargo build --locked -p zcash-cbom
python3 scripts/replay_locks.py
```

Once cached, rerun with `python3 scripts/replay_locks.py --offline`. Find per-case Markdown and JSON in `target/lock-review/`. Start with `pair-01.md`. The [manifest](pins.json) pins each input, the plain comparison and the rooted JSON and Markdown with SHA-256. Both Linux runner architectures check the same expected bytes.

The initial six comparisons are illustrative. The last six cover the latest six Zingolib `dev` lockfile changes through 29 December 2026 UTC, each compared with its first parent. This sample cannot estimate prevalence across the ecosystem.

## What the checks establish

The automated replay covered **12 selected pairs across six projects**. The 24 inputs include repeated files, with 19 distinct SHA-256 digests. All 38 controls passed. A Python reference matched the comparisons in both directions and checked the start, endpoint, edges and minimum length of **242 returned paths**, including repeats. Each graph view reports up to 16 paths.

Lockfile reachability cannot establish enabled features, shipped code or network upgrade support. The sample establishes neither review time savings nor downstream adoption. Development and documentation used AI assistance. These results come from automated checks. Independent human review remains open.
