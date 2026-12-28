#!/usr/bin/env bash
# Builds the foreign sides of `zig build bench-quic` into .interop-peers/quic/
# (gitignored): quinn-proto, pinned by rust_bench/Cargo.lock, and ngtcp2 over
# AWS-LC, both at fixed commits (c_bench/foreign_bench.c). Needs cargo, a C
# compiler, cmake and, the first time, the network. `peers.sh quinn` or
# `peers.sh ngtcp2` builds one of them; JOBS (2) is the parallelism. A second
# run goes on where the first stopped.
set -euo pipefail
root=$(cd "$(dirname "$0")/../../.." && pwd)
what=${1:-all}
jobs=${JOBS:-2}

if [ "$what" != ngtcp2 ]; then
    RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR="$root/.interop-peers/quic/target" \
        cargo build --release --locked -j"$jobs" --manifest-path "$root/modules/quic/tools/rust_bench/Cargo.toml"
fi
[ "$what" != quinn ] || exit 0

ngtcp2=5fcdec946ee8d1dcf1ebb55cb71ae6d228e28d5e # v1.27.1
awslc=aadfbaa4c5d9ca44715cba9848157354c56c21bb # v5.16.0, what aws-lc-sys 0.48.0 bundles
# The path without links: cmake keeps it, and a link to this directory from
# another tree may go away.
mkdir -p "$root/.interop-peers/quic"
top=$(cd -P "$root/.interop-peers/quic" && pwd)

fetch() { # <directory> <url> <commit>
    [ "$(git -C "$1" rev-parse HEAD 2>/dev/null)" = "$3" ] && [ -f "$1/README.md" -o -f "$1/README.rst" ] && return
    mkdir -p "$1"
    [ -d "$1/.git" ] || git -C "$1" init -q
    git -C "$1" fetch -q --depth 1 "$2" "$3"
    git -C "$1" checkout -q --detach FETCH_HEAD
}
fetch "$top/ngtcp2" https://github.com/ngtcp2/ngtcp2 "$ngtcp2"
fetch "$top/aws-lc" https://github.com/aws/aws-lc "$awslc"

[ -f "$top/aws-lc-build/CMakeCache.txt" ] ||
    cmake -S "$top/aws-lc" -B "$top/aws-lc-build" -DCMAKE_BUILD_TYPE=Release \
        -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF -DDISABLE_GO=ON -DBUILD_SHARED_LIBS=OFF >/dev/null
cmake --build "$top/aws-lc-build" -j "$jobs" --target ssl crypto >/dev/null

# The one header the build system of ngtcp2 generates.
inc=$top/ngtcp2-inc
mkdir -p "$inc/ngtcp2"
sed -e 's/@PACKAGE_VERSION@/1.27.1/' -e 's/@PACKAGE_VERSION_NUM@/0x011b01/' \
    "$top/ngtcp2/lib/includes/ngtcp2/version.h.in" >"$inc/ngtcp2/version.h"
n=$top/ngtcp2
${CC:-cc} -std=c11 -O3 -march=native -flto=auto -DNDEBUG -D_GNU_SOURCE \
    -DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -DHAVE_UNISTD_H -DHAVE_ENDIAN_H \
    -DHAVE_DECL_BE64TOH=1 -DHAVE_DECL_BSWAP_64=1 -DHAVE_BYTESWAP_H \
    -Wall -Wno-unused-parameter \
    -I"$n/lib" -I"$n/lib/includes" -I"$n/crypto" -I"$n/crypto/includes" -I"$inc" \
    -I"$top/aws-lc/include" \
    -o "$top/ngtcp2_bench" "$root/modules/quic/tools/c_bench/foreign_bench.c" \
    "$n"/lib/*.c "$n/crypto/shared.c" "$n/crypto/boringssl/boringssl.c" \
    "$top/aws-lc-build/ssl/libssl.a" "$top/aws-lc-build/crypto/libcrypto.a" -lpthread -lm
echo "quic peers: ngtcp2 $ngtcp2, AWS-LC $awslc"
