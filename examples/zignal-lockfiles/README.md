# A wallet update that kept the same version number

**Offline example for discussion · 30 December 2026**

Prepared by QUANT LAB USA INC from public Zignal files. Proposed collaboration. No adoption, funding support or independent review is claimed.

## One question for release engineers

Would a record showing the repository and exact revision behind a wallet library help you review a network upgrade when the package version stays the same?

The Zignal app's Swift `Package.resolved` is byte-for-byte identical across all three checkouts. Its vendored wallet SDK uses a separate Rust `Cargo.lock`. The Rust package below is `zcash_client_backend`. Follow each app revision to the original lockfile entry.

| Zignal revision | Package version | Source repository | Source revision |
|---|---|---|---|
| [81f7654](https://github.com/Zkignal/zignal/blob/81f76549c4bb7dc8fcd779d812798e411e0723c6/vendor/zcash-swift-wallet-sdk/Cargo.lock#L6905-L6907) | 0.25.0 | zcash/librustzcash | `9a3ffd33a8cd` |
| [cb38171](https://github.com/Zkignal/zignal/blob/cb38171a39a5c3e93f1170591e8eecdf390e0da7/vendor/zcash-swift-wallet-sdk/Cargo.lock#L6905-L6907) | 0.25.0 | Zkignal/librustzcash | `3ac18fdb130c` |
| [9d23ee7](https://github.com/Zkignal/zignal/blob/9d23ee7da2504d1bc739be7d6b8b181ff541d2d2/vendor/zcash-swift-wallet-sdk/Cargo.lock#L7192-L7194) | 0.26.0 | Zkignal/librustzcash | `43fdac0a65a3` |

**What changed.** The middle checkout switched to a fork at a different revision while retaining version 0.25.0. Zignal's [upgrade notes](https://github.com/Zkignal/zignal/blob/a05cb60ef0b1525541992453671242aae102278a/docs/NOTES-FOR-ZCASH-DEVELOPERS.md#L269-L295) explain that the fork carried an NU8 backport. The [release history](https://github.com/Zkignal/zignal/blob/a05cb60ef0b1525541992453671242aae102278a/README.md#L963-L974) identifies the subsequent upgrade to 0.26.0.

**What the files establish.** The comparison records dependency identity and changes. It leaves upgrade support unverified. A project owner can separately document what they tested on an exact revision. The notes distinguish syncing after activation from supporting every transaction format. Neither an unchanged Swift file nor a crate version settles that question.

## Proposed trial

- **QUANT LAB USA** supplies the three pinned observations in `observations.json`. The version, source repository and source commit are separate fields. A missing or ambiguous record must not stand in for a successful check.
- **Jeremiah / zcash-linkcheck** can decide whether those fields would be useful to its existing offline workflow and what, if anything, a user should see. No installation or integration is assumed.
- **Zignal** can correct the interpretation and identify one release decision the information would have helped with. No private data or new build is needed.

A useful first result would be agreement on whether the middle revision deserves a source-change notice, a link to a project note, or no additional output. The comparison itself makes no pass or fail decision about the wallet.

## Feedback for the two applicants

Please use the [existing forum discussion](https://forum.zcashcommunity.com/t/grant-application-zcash-linkcheck-finds-payment-details-and-code-broken-by-network-upgrades-7-200/60581/8). Which fields would you want to see, and which would you drop? We propose keeping the dependency evidence with [#690](https://github.com/ZcashCommunityGrants/zcashcommunitygrants/issues/690) and any user-facing rule with [#707](https://github.com/ZcashCommunityGrants/zcashcommunitygrants/issues/707). Each applicant decides its own scope. This sample is already public and carries no funding request.

## Reproduce offline

Python 3.11 or later, standard library only. The example reads files, makes no network calls and does not run any wallet code. This is a standalone illustration. It is separate from the released #690 CLI.

1. Run `python3 compare.py` to display the saved observations. This mode uses the bundled JSON only.
2. To verify against original files, supply three local Zignal checkout roots in table order. Each directory needs just the two files at the relative paths named in `observations.json`. The full app revisions, file SHA-256 digests and exact source commits are recorded there.

```sh
python3 compare.py /path/to/81f7654 /path/to/cb38171 /path/to/9d23ee7
```

The second command checks six file contents against the recorded sample. It does not authenticate the checkout, compile an app, or verify network behavior.

[Zignal’s request](https://forum.zcashcommunity.com/t/grant-application-zcash-linkcheck-finds-payment-details-and-code-broken-by-network-upgrades-7-200/60581/8) · [Jeremiah’s response](https://forum.zcashcommunity.com/t/grant-application-zcash-linkcheck-finds-payment-details-and-code-broken-by-network-upgrades-7-200/60581/9)

This standalone example was prepared with OpenAI Codex assistance. Run `python3 -B -m unittest -v` from this directory for local tests.
