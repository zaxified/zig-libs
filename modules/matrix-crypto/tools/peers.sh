#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Fetches and builds the two peers of `tools/interop.zig`:
#
#   tuwunel        the homeserver, a release binary of
#                  https://github.com/matrix-construct/tuwunel (Apache-2.0),
#                  checked against the sha256 below
#   crypto-oracle  the program of tools/sdk around matrix-sdk-crypto, built from
#                  crates.io with the committed Cargo.lock (its checksums)
#
# Both are black-box peers; nothing of them is linked into this module. They land
# in .interop-peers/matrix/bin/ at the repository root (gitignored, outside
# modules/); the crates' build tree stays beside it. Run from the repository root:
#
#     hw run --slots 1 --name matrix-peers -- modules/matrix-crypto/tools/peers.sh
#     MATRIX_CRYPTO_ORACLE=.interop-peers/matrix/bin/crypto-oracle \
#         modules/matrix-crypto/tools/live.sh .interop-peers/matrix/bin/tuwunel
#
# A second run with both programs present and nothing changed does nothing.
# cargo runs from the root on purpose: tools/sdk/.cargo/config.toml, which
# demands a vendor/ directory, is read only for a build started in tools/sdk.
set -euo pipefail

version=v2.1.0
asset=$version-release-default-x86_64-v1-linux-gnu-tuwunel.zst
sha256=05c686aeae2c8ef01d288de844347c0630cd982862b5f9cbb8972cd20dc424a4
url=https://github.com/matrix-construct/tuwunel/releases/download/$version/$asset

sdk=modules/matrix-crypto/tools/sdk
top=.interop-peers/matrix
[ -d "$sdk" ] || { echo "run from the repository root" >&2; exit 2; }
mkdir -p "$top/dl" "$top/bin"

# What bin/ was made from; CI keeps bin/ between runs and compares this line.
made_from="tuwunel $sha256 sdk $(cat "$sdk/Cargo.lock" "$sdk/Cargo.toml" "$sdk/src/main.rs" | sha256sum | cut -c1-64)"
marker=$top/bin/.zig-libs-built
if [ -x "$top/bin/tuwunel" ] && [ -x "$top/bin/crypto-oracle" ] && [ "$(cat "$marker" 2>/dev/null)" = "$made_from" ]; then
    echo "matrix peers: up to date"
    exit 0
fi

[ -f "$top/dl/$asset" ] || curl -sSfL -o "$top/dl/$asset" "$url"
echo "$sha256  $top/dl/$asset" | sha256sum -c -
zstd -q -d -f -o "$top/bin/tuwunel" "$top/dl/$asset"
chmod +x "$top/bin/tuwunel"

RUSTC_WRAPPER=$PWD/$sdk/rustc-wrapper.sh cargo build --release --locked --ignore-rust-version \
    --manifest-path "$sdk/Cargo.toml" --target-dir "$top/target"
cp "$top/target/release/crypto-oracle" "$top/bin/crypto-oracle"

printf '%s\n' "$made_from" >"$marker"
ls -l "$top/bin"
