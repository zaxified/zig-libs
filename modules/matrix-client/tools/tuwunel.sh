#!/usr/bin/env bash
# Runs src/homeserver_interop.zig and src/oauth_interop.zig against a fresh tuwunel on this machine.
#
#   modules/matrix-client/tools/tuwunel.sh <tuwunel binary> [zig build options]
#
# The binary: a release of https://github.com/matrix-construct/tuwunel
# (Apache-2.0), `*-x86_64-v1-linux-gnu-tuwunel.zst`, unpacked; run with v2.1.0.
# Needs python3 (the browser of the OAuth 2.0 logins).
# The server listens on 127.0.0.1 only, does not federate, and its database is
# deleted afterwards.
set -euo pipefail
binary=$(realpath "$1")
shift
cd "$(dirname "$0")/../../.."
port=${MATRIX_CLIENT_PORT:-18008}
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

[global.well_known]
client = "$url"

# The server's own OAuth 2.0 pages, and tokens that run out while we watch.
[global.authentication]
access_token_ttl = 15

[global.authentication.oidc]
native_auth = true

# More logins of one account than a person makes.
[global.rate_limiting.login.account]
burst_count = 0

[global.rate_limiting.login.address]
burst_count = 0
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

# A cache of its own: the build system does not know that the result depends on
# the server, and would give a passed run of the suite instead of running it.
MATRIX_CLIENT_HOMESERVER=$url MATRIX_CLIENT_OAUTH=$url MATRIX_CLIENT_OAUTH_TTL=15 MATRIX_CLIENT_BROWSER=$PWD/modules/matrix-client/tools/browser.py \
    zig build test-matrix-client --cache-dir "$PWD/$dir/cache" --summary all "$@" 2>&1 | tee "$dir/out"
grep -q 'tests passed' "$dir/out"
