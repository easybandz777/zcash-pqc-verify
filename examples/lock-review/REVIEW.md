# Reviewing a lockfile change from a wallet or node

**Which changed packages can the selected crate reach?** Ordinary Git diffs expose edits in all 12 pairs. `zcash-cbom compare-locks` groups repeated source changes and traces paths from a package you choose with `--from`. Start with [the four-package example](README.md#a-wallet-moves-to-a-fork) or check these public lockfiles.

## What an outside reviewer can check

[Zkignal described the review problem](https://forum.zcashcommunity.com/t/60581/15) after seeing the initial example. The team already knew why it had forked the wallet crates. An outside reviewer needs to see the exact change. [Zkignal confirmed the three counts](https://forum.zcashcommunity.com/t/60401/11) from their side and suggested a comparison link and clearer checksum labels. They explicitly said they do not use the tool in releases. [Follow the 14 package moves into the fork](FORK.md).

| Review question | Evidence |
| --- | --- |
| Which packages changed source at the same version? | The [Zignal report](zignal.md#same-version-changed-origin) names all 14 packages that changed source. |
| Where did the code come from? | Compare the full Git URLs and resolved commits against the wallet's [older](https://github.com/Zkignal/zignal/blob/81f76549c4bb7dc8fcd779d812798e411e0723c6/vendor/zcash-swift-wallet-sdk/Cargo.lock#L6905-L6908) and [newer](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L6905-L6908) records for `zcash_client_backend 0.25.0`. |
| Did the package checksum change? | [629 match](zignal.md#package-checksums). The 14 Git records carry commit pins. One local record has no source pin. Registry checksums do not apply to either type. The [synthetic comparison](reviewer.md#same-version-changed-origin) includes a changed digest and a transition where only the old digest exists. |
| Does a dependency track a branch? | Neither Zignal input in case 01 uses a branch selector. [The synthetic example](reviewer.md#git-branch-warnings) switches to a named branch at the same commit. The Android example below uses a default branch. |

## Four checks against the source

Numbers match case IDs in [pins.json](pins.json).

### 01 · Zignal moves 14 packages to a fork

Compare the `f4jumble` entry [before](https://github.com/Zkignal/zignal/blob/81f76549c4bb7dc8fcd779d812798e411e0723c6/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1557-L1559) and [after](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1557-L1559). Its version stays at `0.1.2` while its Git source moves from `zcash/librustzcash` to `Zkignal/librustzcash`.

All 644 names and versions stay the same. Git shows 14 source replacements. The comparison groups them into one repository and revision change. With `--from libzcashlc`, all 14 affected packages are reachable in both lockfiles.

### 02 · Follow the next Zignal revision

Among 849 added and 555 removed lines, `f4jumble 0.1.2` changes Git revision again. Trace the two-hop path and check the middle package.

| Snapshot | Root | Direct dependency | Destination |
| --- | --- | --- | --- |
| Before | [libzcashlc](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L2655-L2709) | [zcash_address 0.14.0](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L6892-L6902) | [f4jumble 0.1.2](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1557-L1559) |
| After | [libzcashlc](https://github.com/Zkignal/zignal/blob/9d23ee7da2504d1bc739be7d6b8b181ff541d2d2/vendor/zcash-swift-wallet-sdk/Cargo.lock#L2866-L2920) | [zcash_address 0.15.1](https://github.com/Zkignal/zignal/blob/9d23ee7da2504d1bc739be7d6b8b181ff541d2d2/vendor/zcash-swift-wallet-sdk/Cargo.lock#L7179-L7189) | [f4jumble 0.1.2](https://github.com/Zkignal/zignal/blob/9d23ee7da2504d1bc739be7d6b8b181ff541d2d2/vendor/zcash-swift-wallet-sdk/Cargo.lock#L1600-L1602) |

### 03 · A branch warning can persist without a source change

In the Android wallet SDK, compare the [older](https://github.com/zcash/zcash-android-wallet-sdk/blob/3a13980b2fc4c4d35a41ee4f6557438861204d87/backend-lib/Cargo.lock#L6522-L6536) and [newer](https://github.com/zcash/zcash-android-wallet-sdk/blob/f3ac748cf7a8874afde803975acc107a2542551f/backend-lib/Cargo.lock#L6522-L6536) records for `ur-registry 1.0.8`. Both record the same resolved commit and omit a Git selector. The report flags default-branch tracking on each side. The nearby `ur 0.3.0` uses a tag and gets no branch warning. See `target/lock-review/pair-03.md` after replay.

### 06 · Check the Zebra counterexample

Compare `zebra-fuzz-targets` [before](https://github.com/ZcashFoundation/zebra/blob/bda9d81154fa57ed0cdd09eb3a8a21098d6f7188/Cargo.lock#L7446-L7475) and [after](https://github.com/ZcashFoundation/zebra/blob/8f45d839ad03092c9f888d42d70fae8be2dd42e9/Cargo.lock#L7446-L7477). The test package adds direct links to `bech32` and `f4jumble`. With `--from zebrad`, neither lockfile contains a path to that parent. This finding concerns the parent alone. Either dependency may be reachable elsewhere.

## Reproduce the comparison

From the repository root, use Python 3.11+ and `curl`. The first replay downloads pinned raw lockfiles from GitHub and verifies their SHA-256 digests.

```sh
cargo build --locked -p zcash-cbom
python3 scripts/replay_locks.py
```

Once cached, rerun with `python3 scripts/replay_locks.py --offline`. Find per-case Markdown and JSON in `target/lock-review/`. Start with `pair-01.md`. The [manifest](pins.json) pins each input, the plain comparison and the rooted JSON and Markdown with SHA-256. Both Linux runner architectures check the same expected bytes. The script also compares the checked-in [Zignal](zignal.md) and [synthetic](reviewer.md) examples byte for byte with fresh CLI output.

The initial six comparisons are illustrative. The last six cover the latest six Zingolib `dev` lockfile changes through 29 December 2026 UTC, each compared with its first parent. This sample cannot estimate prevalence across the ecosystem.

## What the checks establish

The automated replay covered **12 selected pairs across six projects**. The 24 inputs include repeated files, with 19 distinct SHA-256 digests. All 38 controls passed. A Python reference matched the comparisons in both directions and checked the start, endpoint, edges and minimum length of **242 returned paths**, including repeats. Each graph view reports up to 16 paths.

Lockfile reachability cannot establish enabled features, shipped code or network upgrade support. The sample establishes neither review time savings nor downstream adoption. Development and documentation used AI assistance. These results come from automated checks. Independent human review remains open.
