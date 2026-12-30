# External codec round trips

All four templates are **staged externally awaiting maintainer confirmation on [zcash/librustzcash#3339](https://github.com/zcash/librustzcash/issues/3339)**.

| Template | Generated field | Assertion |
|---|---|---|
| [transaction](fuzz_targets/transaction.rs) | V5 lock time | Read and write preserve the bytes of a serialization fixture. |
| [pczt](fuzz_targets/pczt.rs) | V7 expiry height | The generated v3 PCZT round-trips byte for byte. |
| [zip321](fuzz_targets/zip321.rs) | Positive payment amount | The serialized URI reconstructs the same request. |
| [unified_address](fuzz_targets/unified_address.rs) | Bonsai commitment | Decoding preserves network, revision and receiver. |

Only output from typed constructors and serializers reaches the decoders. These are codec properties. They do not establish transaction validity. No fuzz jobs, upstream changes, Zebra targets or OSS-Fuzz integration are included.

Check the separate package on stable Rust from the repository root.

```sh
cargo fmt --manifest-path fuzz-templates/Cargo.toml -- --check
cargo check --locked --manifest-path fuzz-templates/Cargo.toml --bins
```
