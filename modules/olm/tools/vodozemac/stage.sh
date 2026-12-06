#!/bin/bash
# Run one vodozemac stage for a scenario: stage.sh <stage> <scenario> [otk|fallback]
# Scenarios: a_otk a_fb b_otk b_fb (fixtures in ../../src/testdata/vodozemac/<scenario>).
# Build first (offline, from vendor/):  cargo build --release --offline --locked --ignore-rust-version
# (vodozemac 0.12.0 declares rust-version 1.96; the pinned toolchain here is older.)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
exec "$here/target/release/vodozemac-oracle" "$1" "$here/../../src/testdata/vodozemac/$2" ${3:+"$3"}
