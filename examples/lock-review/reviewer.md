# Cargo dependency review

**5 → 5 packages** · 0 added · 0 removed

| Same version, new origin | Same commit, new selector | Changed direct dependencies |
|---:|---:|---:|
| 2 | 1 | 0 |

Confirm the new source or checksum with the release owner. Check the build record.

**Upgrade support and shipped binary contents remain unverified.** Lockfiles can include optional, platform-specific and test dependencies.

## Git branch warnings

Each entry below tracks a branch. Its lockfile records the exact commit, which may change on a future update. Branch names are omitted.

- **After** · `wallet-core 1.0.0` · `https://github.com/example/wallet` · named branch · resolved `cccccccccccccccccccccccccccccccccccccccc`

## Package checksums

Each matching name and version counts once. Only registry pairs have comparable checksums. Git records carry resolved commits. Local records have no source pin. No package contents were downloaded or verified.

| Registry changed | Registry unchanged | Git pinned by commit | Local | Source type changed |
|---:|---:|---:|---:|---:|
| 1 | 1 | 1 | 1 | 1 |

## Same version, changed origin

### `codec 1.0.0`

- Before · `crates.io` · SHA-256 `aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`
- After · `crates.io` · SHA-256 `bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb`
- Package checksum · **changed**

### `network 1.0.0`

- Before · `crates.io` · SHA-256 `eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee`
- After · `https://github.com/example/network-fork` · exact commit · resolved `dddddddddddddddddddddddddddddddddddddddd`
- Package checksum · **not comparable · source type changed**

## Same commit, changed Git selector

The selector text changed. Private values are omitted, so the displayed types may match.

### `wallet-core 1.0.0`

- Before · `https://github.com/example/wallet` · exact commit · resolved `cccccccccccccccccccccccccccccccccccccccc`
- After · `https://github.com/example/wallet` · named branch · resolved `cccccccccccccccccccccccccccccccccccccccc`
- Package checksum · **not applicable · Git pinned by commit**

## Paths from the selected package

### Before · `wallet-demo 1.0.0`

3 of 3 changed packages reachable in this lockfile, including 2 with changed origins. Showing 3 shortest paths.

- `wallet-demo 1.0.0` → `codec 1.0.0`
- `wallet-demo 1.0.0` → `network 1.0.0`
- `wallet-demo 1.0.0` → `wallet-core 1.0.0`

### After · `wallet-demo 1.0.0`

3 of 3 changed packages reachable in this lockfile, including 2 with changed origins. Showing 3 shortest paths.

- `wallet-demo 1.0.0` → `codec 1.0.0`
- `wallet-demo 1.0.0` → `network 1.0.0`
- `wallet-demo 1.0.0` → `wallet-core 1.0.0`

## Input record

- Before SHA-256  `e3ce032f7d803b11c2a4a4fd5ceaafca5191398df6a60fbeca1f116cb68b9ff6`
- After SHA-256  `cf07087d8972c69a3167194df00f593c3b6998eed8d91b352c634bdf278f9835`
- Local records without a source pin  1 → 1
