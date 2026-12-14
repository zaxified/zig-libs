# matrix-sdk-crypto — differential oracle for `matrix-crypto`

A Rust program around
[matrix-sdk-crypto](https://github.com/matrix-org/matrix-rust-sdk) **=0.20.0**:
its `OlmMachine`s as the other clients, driven by JSON lines (`src/main.rs`).
The tests play the homeserver between it and our machine.

`src/harness.zig` records the conversation into `src/testdata/*.jsonl` and
replays it in every other run, so the test suite needs no Rust.

## Reproduce

`Cargo.lock` is committed; the build uses only `vendor/` (`.cargo/config.toml`:
source replacement, offline). `vendor/` and `target/` are git-ignored; the
crates are a subset of those of `modules/matrix-backup/tools/sdk`, whose
`vendor/` can be linked here.

```
cd modules/matrix-crypto/tools/sdk
mv .cargo/config.toml /tmp/ && cargo vendor --locked --versioned-dirs vendor && mv /tmp/config.toml .cargo/
hw run --slots 1 -- cargo build --release --offline --locked --ignore-rust-version
cd ../../../..
MATRIX_CRYPTO_ORACLE=$PWD/modules/matrix-crypto/tools/sdk/target/release/crypto-oracle \
MATRIX_CRYPTO_RECORD=$PWD/modules/matrix-crypto/src/testdata \
    hw run --slots 1 -- scripts/modtest matrix-crypto --fresh
```

Record again after a change of what our machine sends or of the order in which
it draws random bytes. The other client's keys are its own random ones: every
recording is new, and consistent only as a whole. The test binary embeds the
recordings, so the replay needs a second run. `rustc-wrapper.sh` opens a feature
gate for compilers before 1.95.

## Against a homeserver

`tools/live.sh <tuwunel binary>` starts a homeserver on 127.0.0.1 and runs `tools/interop.zig`:
our machine under `matrix-client` talks to this program as another user and as a second device,
and each side gives the other the keys of a room before it invites them.
`tools/peers.sh` fetches the server and builds this program into `.interop-peers/matrix/bin/`, as the
CI interop lane does.
