#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Fetches the corpus and builds the foreign decoder of `tools/interop.zig`, both
# at a fixed commit, into .interop-peers/qpack/ at the repository root (gitignored):
#
#   qifs       https://github.com/qpackers/qifs (MIT)
#   ls-qpack   https://github.com/litespeedtech/ls-qpack (MIT), its bin/interop-decode
#
# Black-box peers; nothing of them is linked into this module. Run from the
# repository root; a second run with everything present does nothing.
#
#     modules/qpack/tools/peers.sh
#     zig build interop-qpack -- --qifs .interop-peers/qpack/qifs \
#         --decoder .interop-peers/qpack/build/bin/interop-decode
set -euo pipefail

qifs=da52cd936b3e34dac7ac12aa8066fc57676af106
lsqpack=a80aaa1a0292c1bc6c47259b29828a3cf1e67120

[ -d modules/qpack/tools ] || { echo "run from the repository root" >&2; exit 2; }
top=.interop-peers/qpack
made_from="qifs $qifs ls-qpack $lsqpack"
if [ -x "$top/build/bin/interop-decode" ] && [ "$(cat "$top/.zig-libs-built" 2>/dev/null)" = "$made_from" ]; then
    echo "qpack peers: up to date"
    exit 0
fi

# One commit of a repository, without its history.
checkout() {
    mkdir -p "$1"
    [ -d "$1/.git" ] || git -C "$1" init -q
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" checkout -q --detach FETCH_HEAD
    git -C "$1" submodule -q update --init --recursive --depth 1
}
checkout "$top/qifs" https://github.com/qpackers/qifs "$qifs"
checkout "$top/ls-qpack" https://github.com/litespeedtech/ls-qpack "$lsqpack"

cmake -S "$top/ls-qpack" -B "$top/build" -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 >/dev/null
cmake --build "$top/build" -j "$(nproc)" >/dev/null
[ -x "$top/build/bin/interop-decode" ] || { echo "ls-qpack built no bin/interop-decode" >&2; exit 1; }
printf '%s\n' "$made_from" >"$top/.zig-libs-built"
echo "qpack peers: $made_from"
