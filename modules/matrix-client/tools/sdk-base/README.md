# matrix-sdk-base — differential oracle for `matrix-client`

A Rust program around [matrix-sdk-base](https://github.com/matrix-org/matrix-rust-sdk)
**=0.20.0** (`default-features = false`, no encryption, in-memory store):

- `gen_cases.py` writes the cases: lines of `{"id", "own", "syncs": [/sync responses]}`;
- `src/main.rs` reads them on stdin, feeds every response to `BaseClient::receive_sync_response`
  and prints, per case and room, the state, name, alias, encryption flag, counts, members
  (membership, display name, ambiguity) and `Room::display_name()`;
- `src/sdk_base_test.zig` replays `src/testdata/sdk_base.jsonl` (case and answer per line)
  through `Rooms` and compares room by room. Every difference is listed with its reason.

## Reproduce

`Cargo.lock` is the SDK's own lock; the build uses only `vendor/` (`.cargo/config.toml`:
source replacement, offline). `vendor/` and `target/` are git-ignored. The lock is taken
from the SDK's repository; `const_panic` is the registry 0.2.17 where the SDK uses a git
fork. The build scripts of the vendored crates were read on 2026-12-12: only `rustc`/`git`
version probes, generated files go to `OUT_DIR`.

```
cd modules/matrix-client/tools/sdk-base
hw run --slots 1 -- cargo build --release --offline --locked --ignore-rust-version
python3 gen_cases.py > cases.jsonl
./target/release/client-oracle < cases.jsonl > answers.jsonl
# the frozen file is each case with its answer: {"case": ..., "sdk": ...} per line
```

Every response of a case gets its own `next_batch`: the SDK ignores a response whose
token it has seen. Built with rustc 1.93.1 through `rustc-wrapper.sh`, which opens a
feature gate that newer compilers do not have.
