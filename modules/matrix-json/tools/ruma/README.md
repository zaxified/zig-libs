# ruma — differential oracle for `matrix-json`

A Rust program around [ruma](https://github.com/ruma/ruma) (`ruma-common`
**=0.21.0**, `ruma-signatures` **=0.23.0**, MIT) that says what ruma makes of
each case `gen_cases.py` prints: canonical JSON, the bytes to sign, the signed
object (Ed25519 is deterministic, so equal output is equal signatures), and the
parts of an identifier. `src/ruma_test.zig` replays the frozen verdicts in
`src/testdata/ruma.jsonl`; kinds starting with `x-` are the documented
departures (SPEC, "Departures from ruma").

`gen_uri_cases.py` does the same for `matrix:` URIs and `matrix.to` links (kinds `muri`, `mto`; the oracle answers `[shape, id, event id, via, action, written]`, a ruma panic counts as a refusal): `python3 gen_uri_cases.py | ./target/release/ruma-oracle > ../../src/testdata/matrix_uri.jsonl`, replayed by `src/uri_test.zig`.

## Reproduce

`Cargo.lock` is committed; the build uses only `vendor/` (`.cargo/config.toml`:
source replacement, offline). `vendor/` and `target/` are git-ignored.

```
cd modules/matrix-json/tools/ruma
mv .cargo/config.toml /tmp/ && cargo vendor --locked vendor && mv /tmp/config.toml .cargo/
hw run --slots 1 -- cargo build --release --offline --locked
python3 gen_cases.py | ./target/release/ruma-oracle > ../../src/testdata/ruma.jsonl
```

The generator is seeded, so the file changes only with the cases or ruma's
behaviour. Built with rustc 1.93.1. The crates' build scripts were read before
the first build (2026-12-12): `rustc --version` probes, cfg selection and files
in `OUT_DIR`; no network.
