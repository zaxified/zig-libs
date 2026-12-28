#!/usr/bin/env bash
# binsec.sh — BINSEC's constant-time check (`binsec -sse -checkct`) over the
# optimized machine code of small secret-handling functions.
#
# Usage:
#     scripts/checks/binsec.sh                 # every target, ReleaseFast and ReleaseSmall
#     scripts/checks/binsec.sh gf256_mul ...   # just these
#
# What it adds to ctgrind.sh: it reports a DIVISION whose operand is secret (the
# KyberSlash class), which memcheck cannot see, and its verdict holds for every
# value of the secret at the harness's fixed lengths, not for the one input run.
# What it cannot do: a whole scalar multiplication (X25519 ran out of 3 GB).
# Baseline x86-64 only; code behind AES-NI, AVX2 and the like is not covered.
#
# Needs podman and pulls the pinned image once (220 MB). In no CI lane; `zig
# build check-binsec` compiles the harness. Targets named `neg_` leak on
# purpose and must be found insecure, or the run fails.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

IMAGE=docker.io/binsec/binsec:0.11.2
HARNESS=scripts/checks/binsec_harness.zig
WORK="$PWD/.zig-cache/binsec-check"
LIMIT=60 # seconds per target

command -v podman >/dev/null || { echo "binsec: podman is not on PATH" >&2; exit 2; }

if (( $# )); then targets=("$@"); else mapfile -t targets < <(grep -oP '^export fn \K\w+' "$HARNESS"); fi
mkdir -p "$WORK"

one() { # mode target
    local mode=$1 t=$2 dir="$WORK/$1" want=secure got start=$SECONDS
    [[ $t == neg_* ]] && want=insecure
    # The secrets are marked AFTER .data is loaded: the other way round the
    # load puts concrete bytes over them and everything is "secure".
    # hqc's cached CPUID answer is preset to "no PCLMULQDQ": BINSEC models
    # neither instruction, so the portable multiply is what gets analysed.
    cat >"$dir/$t.ini" <<EOF
starting from <$t>
with concrete stack pointer
@[rsp, 8] := 0xdead0000
load sections .text, .rodata, .data from file
@[<gf2x.clmul_detected.0>, 1] := 1<8>
secret global secret
public global public
halt at 0xdead0000
explore all
EOF
    timeout "$LIMIT" podman run --rm --network none --memory 2g -v "$dir:/w:Z" "$IMAGE" \
        binsec -sse -checkct -checkct-leak-info instr \
        -checkct-features control-flow,memory-access,divisor,dividend \
        -sse-timeout $((LIMIT - 5)) -sse-depth 100000000 \
        -sse-script "/w/$t.ini" /w/binsec-harness >"$dir/$t.log" 2>&1 || true
    got=$(grep -oP 'Program status is : \K\w+' "$dir/$t.log" || echo "no verdict")
    printf '%-4s %-12s %-24s %-10s %3ds\n' "$([[ $got == "$want" ]] && echo ok || echo FAIL)" "$mode" "$t" "$got" $((SECONDS - start))
    [[ $got == "$want" ]] && return
    grep -E ' leak |fatal|error' "$dir/$t.log" | head -5 | sed 's/^/       /'
    return 1
}
export -f one
export WORK IMAGE LIMIT

for mode in ReleaseFast ReleaseSmall; do
    mkdir -p "$WORK/$mode"
    scripts/lib/capped zig build binsec -Doptimize=$mode -Dcpu=baseline --prefix "$WORK/$mode/out"
    cp "$WORK/$mode/out/binsec/binsec-harness" "$WORK/$mode/"
done
podman image exists "$IMAGE" || podman pull -q "$IMAGE" >/dev/null

if printf "%s\n" "${targets[@]}" | sed 's/.*/ReleaseFast &\nReleaseSmall &/' | xargs -P 4 -L 1 bash -c 'one "$1" "$2"' _; then
    echo "binsec: ${#targets[@]} target(s) in two modes as expected"
else
    echo "binsec: FAILED; logs in $WORK/<mode>/<target>.log" >&2
    exit 1
fi
