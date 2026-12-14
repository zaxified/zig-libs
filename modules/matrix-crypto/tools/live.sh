#!/usr/bin/env bash
# Runs tools/interop.zig, our machine and the SDK's, against a fresh tuwunel on
# this machine.
#
#   modules/matrix-crypto/tools/live.sh <tuwunel binary> [zig build options]
#
# Needs the program of tools/sdk (its README), or another build of it named by
# MATRIX_CRYPTO_ORACLE. tools/peers.sh makes both peers. Run it through `hw run`.
# With MATRIX_LIVE set, that command gets the server and the SDK's program as its
# last arguments instead (sdk_chat.py).
#
# The binary: a release of https://github.com/matrix-construct/tuwunel
# (Apache-2.0), `*-x86_64-v1-linux-gnu-tuwunel.zst`, unpacked; run with v2.1.0.
# The server listens on 127.0.0.1 only, does not federate, and its database is
# deleted afterwards.
set -euo pipefail
binary=$(realpath "$1")
shift
cd "$(dirname "$0")/../../.."
oracle=$(realpath -m "${MATRIX_CRYPTO_ORACLE:-modules/matrix-crypto/tools/sdk/target/release/crypto-oracle}")
[ -x "$oracle" ] || { echo "no $oracle: see modules/matrix-crypto/tools/peers.sh" >&2; exit 2; }
port=${MATRIX_CRYPTO_PORT:-18009}
dir=$(mktemp -d .zig-cache/tuwunel.XXXXXX)
url=http://127.0.0.1:$port
server=

cleanup() {
    if [ -n "$server" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    find "$dir" -type f -delete
    find "$dir" -depth -type d -empty -delete
}
trap cleanup EXIT

cat >"$dir/config.toml" <<EOF
[global]
server_name = "localhost"
database_path = "$PWD/$dir/db"
address = ["127.0.0.1"]
port = $port
allow_registration = true
registration_token = "local-test"
allow_federation = false
trusted_servers = []
log = "warn"
EOF
"$binary" -c "$dir/config.toml" >"$dir/log" 2>&1 &
server=$!

for _ in $(seq 100); do
    curl -fsS -o /dev/null "$url/_matrix/client/versions" 2>/dev/null && break
    kill -0 "$server" || { cat "$dir/log"; exit 1; }
    sleep 0.1
done

for user in alice bob; do
    account="\"username\":\"$user\",\"password\":\"pw-$user-long\",\"inhibit_login\":true"
    session=$(curl -sS -X POST "$url/_matrix/client/v3/register" -H 'Content-Type: application/json' \
        -d "{$account}" | sed -n 's/.*"session":"\([^"]*\)".*/\1/p')
    curl -fsS -o /dev/null -X POST "$url/_matrix/client/v3/register" -H 'Content-Type: application/json' \
        -d "{$account,\"auth\":{\"type\":\"m.login.registration_token\",\"token\":\"local-test\",\"session\":\"$session\"}}"
done

if [ -n "${MATRIX_LIVE:-}" ]; then
    $MATRIX_LIVE "$url" "$oracle"
else
    zig build interop-matrix-crypto "$@" -- "$url" "$oracle"
fi
