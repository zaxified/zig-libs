#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Fetches the reference of `zig build bench-http3` at a fixed commit into
# .interop-peers/http3/ at the repository root (gitignored):
#
#   nghttp3  https://github.com/ngtcp2/nghttp3 (MIT), v1.20.0, with its
#            sfparse submodule
#
# Black-box peer: the bench compiles its sources into the foreign program
# (tools/c_bench), nothing of it is linked into this module. Run from the
# repository root; a second run with everything present does nothing.
#
#     modules/http3/tools/peers.sh
#     NGHTTP3_DIR=.interop-peers/http3/nghttp3 zig build bench-http3
set -euo pipefail

nghttp3=e06a4e9d4e40880e396484c29db30413ac0ffaba # v1.20.0

[ -d modules/http3/tools ] || { echo "run from the repository root" >&2; exit 2; }
top=.interop-peers/http3
dir=$top/nghttp3
version=$dir/lib/includes/nghttp3/version.h
if [ -f "$version" ] && [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" = "$nghttp3" ]; then
    echo "http3 peers: up to date"
    exit 0
fi
mkdir -p "$dir"
[ -d "$dir/.git" ] || git -C "$dir" init -q
git -C "$dir" fetch -q --depth 1 https://github.com/ngtcp2/nghttp3 "$nghttp3"
git -C "$dir" checkout -q --detach FETCH_HEAD
git -C "$dir" submodule -q update --init --depth 1 lib/sfparse
# The one header the build system of nghttp3 generates.
sed -e 's/@PACKAGE_VERSION@/1.20.0/' -e 's/@PACKAGE_VERSION_NUM@/0x011400/' "$version.in" >"$version"
echo "http3 peers: nghttp3 $nghttp3"
