#!/usr/bin/env bash
# Fetch what this app needs and build it. One command, from a fresh copy.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

NEED_ZIG=0.17.1

have() { command -v "$1" >/dev/null 2>&1; }

if ! have zig; then
    cat >&2 <<MSG
init.sh: zig is not on PATH.

This app needs Zig $NEED_ZIG. Install it from https://ziglang.org/download/
(or via your version manager) and run this script again. Nothing is installed
for you: picking where a toolchain lives is your decision, not this script's.
MSG
    exit 1
fi

got="$(zig version)"
if [ "$got" != "$NEED_ZIG" ]; then
    echo "init.sh: found zig $got, this app is written against $NEED_ZIG." >&2
    echo "         A different minor version will most likely fail to build." >&2
    echo "         Continuing anyway — pass --strict to make this an error." >&2
    [ "${1:-}" = "--strict" ] && exit 1
fi

# The zig-libs dependency is pinned in build.zig.zon by URL and hash; this
# fetches it into the local cache and verifies the hash before anything builds.
echo "init.sh: fetching dependencies…"
zig build --fetch

echo "init.sh: building (ReleaseSafe)…"
zig build

cat <<MSG

Built: zig-out/bin/pg-service

  DATABASE_URL='host=127.0.0.1 user=app password=… dbname=app' ./zig-out/bin/pg-service --port 8083
  ./smoke.sh        # the whole API against a PostgreSQL server in a container (needs podman)

See README.md for the requests it answers.
MSG
