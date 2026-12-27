#!/usr/bin/env bash
# Builds the reference side of `zig build bench-quic`: quinn-proto, pinned by
# rust_bench/Cargo.lock, into .interop-peers/quic/ (gitignored). Needs cargo, a
# C compiler (aws-lc-sys) and, the first time, the network.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR="$root/.interop-peers/quic/target" \
    cargo build --release --locked -j2 --manifest-path "$root/modules/quic/tools/rust_bench/Cargo.toml"
