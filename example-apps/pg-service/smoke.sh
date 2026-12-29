#!/usr/bin/env bash
# Run the app and check that it did what it claims: start a PostgreSQL server,
# start the service against it, and drive the API over real HTTP.
#
#   ./smoke.sh            # after ./init.sh, or after `zig build`
#
# The server is a container started here and removed at the end (podman, or
# docker with PG_SERVICE_PODMAN=docker). To use a server you already have,
# name a THROWAWAY database, since this creates the `notes` table in it:
#
#   SMOKE_DATABASE_URL='host=127.0.0.1 user=… password=… dbname=scratch' ./smoke.sh
#
# What the modules' own tests cannot show is this composition: that the
# migration runs once and only once, that a restart finds the rows, and that
# what a client sends ends up in a parameter and never in the SQL text.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

BIN=./zig-out/bin/pg-service
[ -x "$BIN" ] || { echo "smoke: $BIN is not built — run ./init.sh first" >&2; exit 2; }
command -v curl >/dev/null || { echo "smoke: curl is not on PATH" >&2; exit 2; }

PODMAN="${PG_SERVICE_PODMAN:-podman}"
# Inside a zig-libs checkout: the image the `pg` module is tested against
# (one digest to move, in modules/pg/tools/). In a downloaded copy: the tag.
IMAGE="${PG_SERVICE_IMAGE:-}"
if [ -z "$IMAGE" ] && [ -f ../../modules/pg/tools/interop.zig ]; then
    IMAGE="$(sed -n 's/^const image = "\(.*\)";$/\1/p' ../../modules/pg/tools/interop.zig | head -1)"
fi
[ -n "$IMAGE" ] || IMAGE=docker.io/library/postgres:19

WORK="$(mktemp -d)"
PIDS=()
CID=""
cleanup() {
    for pid in ${PIDS+"${PIDS[@]}"}; do kill "$pid" 2>/dev/null || true; done
    [ -z "$CID" ] || "$PODMAN" rm -f "$CID" >/dev/null 2>&1 || true
    rm -f "$WORK"/* 2>/dev/null || true
    rmdir "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

fail() {
    echo "smoke: FAILED — $1" >&2
    echo "───── service.log ─────" >&2
    cat "$WORK/service.log" >&2 2>/dev/null || true
    if [ -n "$CID" ]; then
        echo "───── postgres (last lines) ─────" >&2
        "$PODMAN" logs --tail 20 "$CID" >&2 2>&1 || true
    fi
    exit 1
}

if [ -n "${SMOKE_DATABASE_URL:-}" ]; then
    DATABASE_URL="$SMOKE_DATABASE_URL"
else
    # No server and no way to start one is a refusal to run, not a pass: a
    # database service that was never connected to a database proved nothing.
    command -v "$PODMAN" >/dev/null || {
        echo "smoke: $PODMAN is not on PATH, and SMOKE_DATABASE_URL names no server to use instead" >&2
        exit 2
    }
    # Before the watchdog: a first pull is the one slow step, and it is not
    # the app's.
    "$PODMAN" image exists "$IMAGE" 2>/dev/null || timeout 300 "$PODMAN" pull -q "$IMAGE" >/dev/null || {
        echo "smoke: could not pull $IMAGE" >&2
        exit 2
    }
fi

( sleep 90
  echo "smoke: TIMED OUT" >&2
  # A SIGTERM trap is deferred until the foreground command returns, which in
  # a hang is never; so the watchdog cleans up itself and SIGKILLs the script
  # last. (Not `kill -9 -$$`: the smoke test shares check-apps.sh's group.)
  for p in $(pgrep -P $$ 2>/dev/null); do [ "$p" = "$BASHPID" ] || kill -9 "$p" 2>/dev/null; done
  cleanup
  kill -9 $$ 2>/dev/null ) &
PIDS+=($!)

if [ -z "${SMOKE_DATABASE_URL:-}" ]; then
    PGPORT=$(( 20000 + RANDOM % 20000 ))
    # Host networking and the server's own `port` setting: the same way the
    # `pg` module's oracle runs this image, with no port forwarder in between.
    CID="$("$PODMAN" run -d --rm --network host --security-opt label=disable \
        -e POSTGRES_PASSWORD=smoke "$IMAGE" \
        -c "port=$PGPORT" -c listen_addresses=127.0.0.1)" \
        || { echo "smoke: could not start the PostgreSQL container" >&2; exit 2; }
    # The image runs a first, socket-only server to initialise the cluster and
    # then the real one; only the real one answers on TCP.
    ready=0
    for _ in $(seq 1 300); do
        if "$PODMAN" exec "$CID" pg_isready -q -h 127.0.0.1 -p "$PGPORT" 2>/dev/null; then ready=1; break; fi
        sleep 0.2
    done
    [ $ready = 1 ] || fail "PostgreSQL never became ready on port $PGPORT"
    # Password authentication over TCP is SCRAM-SHA-256 in this image.
    DATABASE_URL="host=127.0.0.1 port=$PGPORT user=postgres password=smoke dbname=postgres sslmode=disable"
fi
export DATABASE_URL

PORT=$(( 20000 + RANDOM % 20000 ))
BASE="http://127.0.0.1:$PORT"
SERVICE_PID=""

start_service() {
    "$BIN" --port "$PORT" > "$WORK/service.log" 2>&1 &
    SERVICE_PID=$!
    PIDS+=("$SERVICE_PID")
    # The banner comes after the migration, so it also says the schema is there.
    for _ in $(seq 1 300); do
        grep -q "listening on $BASE" "$WORK/service.log" 2>/dev/null && return 0
        kill -0 "$SERVICE_PID" 2>/dev/null || fail "the service exited before listening"
        sleep 0.05
    done
    fail "the service never reported listening on port $PORT"
}

# status METHOD PATH [BODY] -> the HTTP status; the body goes to $WORK/body
status() {
    local method="$1" path="$2"
    if [ $# -ge 3 ]; then
        curl -s --max-time 15 -o "$WORK/body" -w '%{http_code}' -X "$method" --data-binary "$3" "$BASE$path"
    else
        curl -s --max-time 15 -o "$WORK/body" -w '%{http_code}' -X "$method" "$BASE$path"
    fi
}
body() { cat "$WORK/body"; }

start_service

# The list comes first when the database is this script's own, so "empty" is
# a fact; in a database handed in from outside it may already hold rows.
code="$(status GET /notes)"
[ "$code" = 200 ] || fail "GET /notes answered $code"
if [ -n "$CID" ]; then
    [ "$(body)" = "[]" ] || fail "a fresh database lists notes: $(body)"
fi

# 1. Create, and read back by the id the database assigned.
code="$(status POST /notes '{"body":"milk"}')"
[ "$code" = 201 ] || fail "POST /notes answered $code: $(body)"
id="$(sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p' "$WORK/body")"
[ -n "$id" ] || fail "POST /notes returned no id: $(body)"
code="$(status GET "/notes/$id")"
[ "$code" = 200 ] && grep -q '"body":"milk"' "$WORK/body" || fail "GET /notes/$id answered $code: $(body)"

# 2. What the service refuses, and with which status.
[ "$(status POST /notes '{"body":')" = 400 ] || fail "malformed JSON was not answered 400"
[ "$(status POST /notes '{"text":"x"}')" = 400 ] || fail "JSON without \"body\" was not answered 400"
head -c 70000 /dev/zero | tr '\0' 'x' > "$WORK/big"
code="$(curl -s --max-time 15 -o /dev/null -w '%{http_code}' --data-binary "@$WORK/big" "$BASE/notes")"
[ "$code" = 413 ] || fail "a 70 kB body answered $code, not 413"
[ "$(status GET /notes/abc)" = 404 ] || fail "GET /notes/abc was not answered 404"
[ "$(status GET /notes/+1)" = 404 ] || fail "GET /notes/+1 was not answered 404"
[ "$(status GET /notes/999999)" = 404 ] || fail "a note that does not exist was not answered 404"

# 3. Update.
code="$(status PUT "/notes/$id" '{"body":"oat milk"}')"
[ "$code" = 200 ] && grep -q '"body":"oat milk"' "$WORK/body" || fail "PUT /notes/$id answered $code: $(body)"

# 4. Text that would be SQL if it were pasted into the statement. It must come
#    back as the note's text, and the table must still be there afterwards.
evil="x'); DROP TABLE notes; --"
code="$(status POST /notes "{\"body\":\"$evil\"}")"
[ "$code" = 201 ] || fail "a body with a quote in it answered $code: $(body)"
evil_id="$(sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p' "$WORK/body")"
code="$(status GET "/notes/$evil_id")"
[ "$code" = 200 ] && grep -qF "$evil" "$WORK/body" || fail "the quoted text did not come back unchanged: $(body)"

# 5. Restart. The second start finds migration 1 recorded and must not run it
#    again (a second CREATE TABLE fails), and the rows are the database's, not
#    the process's.
kill "$SERVICE_PID" 2>/dev/null || true
wait "$SERVICE_PID" 2>/dev/null || true
start_service
code="$(status GET /notes)"
[ "$code" = 200 ] || fail "GET /notes after a restart answered $code"
grep -q '"body":"oat milk"' "$WORK/body" && grep -qF "$evil" "$WORK/body" \
    || fail "the notes did not survive a restart: $(body)"

# 6. Delete, and the note is gone.
[ "$(status DELETE "/notes/$id")" = 204 ] || fail "DELETE /notes/$id was not answered 204"
[ "$(status GET "/notes/$id")" = 404 ] || fail "a deleted note is still readable"
[ "$(status DELETE "/notes/$id")" = 404 ] || fail "deleting a deleted note was not answered 404"
[ "$(status DELETE "/notes/$evil_id")" = 204 ] || fail "DELETE /notes/$evil_id was not answered 204"

echo "smoke: OK — migration, create, read, update, delete, restart, refused input"
