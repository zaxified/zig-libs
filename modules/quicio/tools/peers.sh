#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds the foreign side of `zig build bench-quicio`: a small server on
# quic-go v0.60.0 (go_bench/go.mod, the version tools/hqgo pins too). quic-go is
# MIT; it is only run as a black-box peer over loopback UDP.
#
# Everything lands in .interop-peers/quicio/ at the repository root
# (gitignored). Modules come from the machine's module cache if it has them,
# else from the Go module proxy; go.sum checks them either way.
#
# Run from the repository root, through the job budget where one exists:
#     hw run --slots 1 --name quicgo -- modules/quicio/tools/peers.sh
set -euo pipefail

src="$(cd "$(dirname "$0")/go_bench" && pwd)"
out="$(cd "$(dirname "$0")/../../.." && pwd)/.interop-peers/quicio"
mkdir -p "$out"

machine_cache="$(go env GOMODCACHE)"
export GOPROXY="file://$machine_cache/cache/download,https://proxy.golang.org"
export GOMODCACHE="$out/mod" GOCACHE="$out/gocache" GOFLAGS="-modcacherw -mod=readonly" GOTOOLCHAIN=local

cd "$src"
go build -o "$out/quicgo-server" .
"$out/quicgo-server" -h 2>/dev/null || true
echo "built $out/quicgo-server"
