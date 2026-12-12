# matrix-sdk-crypto — differential oracle for `matrix-backup`

A Rust program around [matrix-sdk-crypto](https://github.com/matrix-org/matrix-rust-sdk)
**=0.20.0** (and the vodozemac 0.11.2 it depends on):

- without an argument it encrypts, derives and refuses for each case of
  `gen_cases.py`; `src/sdk_test.zig` replays the answers frozen in
  `src/testdata/sdk.jsonl`;
- with `check` it opens everything this module's example made.

## Reproduce

`Cargo.lock` is committed; the build uses only `vendor/` (`.cargo/config.toml`:
source replacement, offline). `vendor/` and `target/` are git-ignored.

```
cd modules/matrix-backup/tools/sdk
mv .cargo/config.toml /tmp/ && cargo vendor --locked --versioned-dirs vendor && mv /tmp/config.toml .cargo/
hw run --slots 1 -- cargo build --release --offline --locked --ignore-rust-version
python3 gen_cases.py | ./target/release/backup-oracle > ../../src/testdata/sdk.jsonl
(cd ../../../.. && zig build run-example-matrix-backup) | ./target/release/backup-oracle check
```

The keys, salts and IVs are the SDK's own random ones, so a regeneration
changes every line; the file is self-consistent. Built with rustc 1.93.1
through `rustc-wrapper.sh`, which opens a feature gate that newer compilers do
not have. The crates' build scripts were searched before the first build
(2026-12-12) for commands and downloads: only `rustc`/`git` version probes.
