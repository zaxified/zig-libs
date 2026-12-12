# vodozemac — differential oracle for `matrix-sas`

A Rust program in which [vodozemac](https://github.com/matrix-org/vodozemac)
**=0.12.0** plays the other device of each SAS verification `gen_cases.py`
prints (short string, MACs of both directions, commitment), and
`matrix-sdk-qrcode` **=0.20.0** reads each QR payload. `src/vodozemac_test.zig`
replays the answers frozen in `src/testdata/vodozemac.jsonl`.

The info strings are built in `src/main.rs` after matrix-sdk-crypto's
`verification/sas/helpers.rs`, which does not export them.

## Reproduce

`Cargo.lock` is committed; the build uses only `vendor/` (`.cargo/config.toml`:
source replacement, offline). `vendor/` and `target/` are git-ignored.

```
cd modules/matrix-sas/tools/vodozemac
mv .cargo/config.toml /tmp/ && cargo vendor --locked vendor && mv /tmp/config.toml .cargo/
hw run --slots 1 -- cargo build --release --offline --locked --ignore-rust-version
python3 gen_cases.py | ./target/release/sas-oracle > ../../src/testdata/vodozemac.jsonl
```

vodozemac draws its ephemeral keys itself, so a regeneration changes every SAS
line; the file is self-consistent. Built with rustc 1.93.1. The crates' build
scripts were looked through before the first build (2026-12-12): `rustc`
probes, cfg selection and files in `OUT_DIR`; no network.
