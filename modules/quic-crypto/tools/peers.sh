#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Fetches the crates of `tools/rust_bench` (the rustls side of
# `zig build bench-quic-crypto`), at the versions its Cargo.lock pins, and builds
# it into .interop-peers/quic-crypto/target (gitignored). Run from the repository
# root; after it, the bench builds offline. Needs cargo, a C compiler and cmake
# (aws-lc-sys).
set -euo pipefail

[ -d modules/quic-crypto/tools ] || { echo "run from the repository root" >&2; exit 2; }
manifest=modules/quic-crypto/tools/rust_bench/Cargo.toml
cargo fetch --locked --manifest-path "$manifest"
CARGO_TARGET_DIR=.interop-peers/quic-crypto/target cargo build --release --locked -j2 --manifest-path "$manifest"
