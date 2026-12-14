#!/usr/bin/env bash
# Run the app and check that it did what it claims. Not a unit test: a small
# homeserver (smoke_server.py) and several real processes of the app on
# loopback, driven through pipes by smoke_test.py: two people talk, verify each
# other, one is killed and started again, gets a second device with the recovery
# key and a third with a verification, somebody invited later reads what was
# written before, a third person logs in with a browser, and the server has not
# seen one word.
#
#   ./smoke.sh            # after ./init.sh, or after `zig build`
#
# Exit 0 = all of that happened. Everything the programs print is shown.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

BIN=./zig-out/bin/matrix-chat
[ -x "$BIN" ] || { echo "smoke: $BIN is not built — run ./init.sh first" >&2; exit 2; }
command -v python3 >/dev/null || { echo "smoke: needs python3" >&2; exit 2; }

WORK="$(mktemp -d)"
SERVER=
cleanup() {
    if [ -n "$SERVER" ]; then kill "$SERVER" 2>/dev/null || true; fi
    find "$WORK" -type f -delete 2>/dev/null || true
    find "$WORK" -depth -type d -empty -delete 2>/dev/null || true
}
trap cleanup EXIT

python3 -I smoke_server.py "$WORK/port" &
SERVER=$!
for _ in $(seq 100); do
    [ -s "$WORK/port" ] && break
    sleep 0.05
done
[ -s "$WORK/port" ] || { echo "smoke: FAILED — the server did not start" >&2; exit 1; }
URL="http://127.0.0.1:$(cat "$WORK/port")"

# Every step has its own limit; this one is against a hang in the driver. The
# programs end by themselves when the driver is gone, their input is a pipe.
if ! SMOKE_SERVER=ours timeout -k 5 240 python3 -I smoke_test.py "$BIN" "$URL" "$WORK"; then
    echo "smoke: FAILED (above)" >&2
    exit 1
fi

leaks="$(python3 -I -c 'import sys, urllib.request; print(urllib.request.urlopen(sys.argv[1]).read().decode())' "$URL/smoke/leaks")"
[ "$leaks" = "[]" ] || { echo "smoke: FAILED — the server could read messages: $leaks" >&2; exit 1; }
# The keys are in there as they are, so it must be for its owner only.
modes="$(stat -c '%a' "$WORK/alice" "$WORK"/alice/*.kv | tr '\n' ' ')"
[ "$modes" = "700 600 " ] || { echo "smoke: FAILED — the directory and the file with the keys have the modes $modes" >&2; exit 1; }
echo "smoke: ok"
