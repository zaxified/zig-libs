#!/usr/bin/env bash
# Run the app and check that it did what it claims: a broker, the collector
# and a publisher (three processes of this one binary), then the HTTP query.
#
#   ./smoke.sh            # after ./init.sh, or after `zig build`
#
# The mqtt module's tests cover the protocol and tsdb's the storage. What
# neither can show is the program around them: that a reading published to the
# broker is on disk and in the HTTP answer, that the collector finds the broker
# again after it was gone, and that a restart of the collector loses nothing.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

BIN=./zig-out/bin/mqtt-collector
[ -x "$BIN" ] || { echo "smoke: $BIN is not built — run ./init.sh first" >&2; exit 2; }
command -v curl >/dev/null || { echo "smoke: curl is not on PATH" >&2; exit 2; }

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
    for pid in ${PIDS+"${PIDS[@]}"}; do kill "$pid" 2>/dev/null || true; done
    rm -f "$WORK"/data/* "$WORK"/* 2>/dev/null || true
    rmdir "$WORK/data" "$WORK" 2>/dev/null || true
}
trap cleanup EXIT

( sleep 60
  echo "smoke: TIMED OUT" >&2
  # A SIGTERM trap is deferred until the foreground command returns, which in
  # a hang is never; so the watchdog cleans up itself and SIGKILLs the script
  # last. (Not `kill -9 -$$`: the smoke test shares check-apps.sh's group.)
  for p in $(pgrep -P $$ 2>/dev/null); do [ "$p" = "$BASHPID" ] || kill -9 "$p" 2>/dev/null; done
  cleanup
  kill -9 $$ 2>/dev/null ) &
PIDS+=($!)

fail() {
    echo "smoke: FAILED — $1" >&2
    for log in broker collector publish; do
        echo "───── $log.log ─────" >&2
        cat "$WORK/$log.log" >&2 2>/dev/null || true
    done
    exit 1
}

# wait_for FILE TEXT COUNT WHAT: until FILE holds COUNT lines with TEXT
wait_for() {
    for _ in $(seq 1 300); do
        [ "$(grep -c -- "$2" "$1" 2>/dev/null || true)" -ge "$3" ] && return 0
        sleep 0.05
    done
    fail "$4"
}

MQTT_PORT=$(( 20000 + RANDOM % 10000 ))
HTTP_PORT=$(( 30000 + RANDOM % 10000 ))
BASE="http://127.0.0.1:$HTTP_PORT"
BROKER_PID=""
COLLECTOR_PID=""

start_broker() {
    : > "$WORK/broker.log"
    "$BIN" broker --port "$MQTT_PORT" > "$WORK/broker.log" 2>&1 &
    BROKER_PID=$!
    PIDS+=("$BROKER_PID")
    wait_for "$WORK/broker.log" "broker listening on 127.0.0.1:$MQTT_PORT" 1 "the broker never reported listening on port $MQTT_PORT"
}

start_collector() {
    : > "$WORK/collector.log"
    "$BIN" collect 127.0.0.1 --port "$MQTT_PORT" --http-port "$HTTP_PORT" --data "$WORK/data" \
        > "$WORK/collector.log" 2>&1 &
    COLLECTOR_PID=$!
    PIDS+=("$COLLECTOR_PID")
    wait_for "$WORK/collector.log" "listening on $BASE" 1 "the collector never reported listening on port $HTTP_PORT"
    wait_for "$WORK/collector.log" "subscribed to sensors/#" 1 "the collector never subscribed"
}

publish() {
    "$BIN" publish 127.0.0.1 "$@" --port "$MQTT_PORT" >> "$WORK/publish.log" 2>&1 \
        || fail "publishing '$*' failed"
}

# query SERIES -> the HTTP status; the body goes to $WORK/body
query() {
    curl -s --max-time 10 -o "$WORK/body" -w '%{http_code}' "$BASE/last-hour?series=$1"
}

# Delivery to the collector comes after the publisher's acknowledgement, so
# the count is waited for, not read once.
expect_points() {
    local n=0
    for _ in $(seq 1 100); do
        if [ "$(query "$1")" = 200 ]; then
            n="$(grep -o '"ts":' "$WORK/body" | wc -l)"
            [ "$n" = "$2" ] && return 0
        fi
        sleep 0.05
    done
    fail "$1 has $n point(s), expected $2: $(cat "$WORK/body" 2>/dev/null)"
}

start_broker

# A retained message from before the collector existed: the broker will hand
# it over at subscribe, and it must not be taken for a reading of now.
publish sensors/old 1.0 --retain

start_collector

# 1. Readings arrive, are stored, and come back in order. The two go out back
#    to back on one connection, so they reach the collector in one read, in
#    the same millisecond, and must still be two points. (Stamped with the
#    plain clock they were one: the first version of this app lost readings
#    that way, and this test is how it was found.)
publish sensors/kitchen/temp 21.5 22.25
expect_points sensors/kitchen/temp 2
grep -q '"series":"sensors/kitchen/temp"' "$WORK/body" || fail "the answer does not name the series: $(cat "$WORK/body")"
grep -q '"value":21.5}.*"value":22.25}' "$WORK/body" || fail "the two readings are not there in order: $(cat "$WORK/body")"

# 2. What is not a reading is not a series: a payload that is not a plain
#    number, a topic outside the subscription, the retained message.
publish sensors/odd 0x10
publish sensors/words "warm"
publish other/kitchen/temp 5
publish sensors/hall/temp 19    # a marker: once this is in, the three above were handled
expect_points sensors/hall/temp 1
for series in sensors/odd sensors/words other/kitchen/temp sensors/old; do
    [ "$(query "$series")" = 404 ] || fail "$series became a series: $(cat "$WORK/body")"
done
[ "$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' "$BASE/last-hour")" = 400 ] \
    || fail "a query without ?series= was not answered 400"

# 3. The broker goes away and comes back: the collector reconnects by itself
#    and subscribes again, and HTTP answers in between.
kill "$BROKER_PID" 2>/dev/null || true
wait "$BROKER_PID" 2>/dev/null || true
wait_for "$WORK/collector.log" "broker session:" 1 "the collector did not notice that the broker was gone"
[ "$(query sensors/kitchen/temp)" = 200 ] || fail "HTTP stopped answering while the broker was away"
start_broker
wait_for "$WORK/collector.log" "subscribed to sensors/#" 2 "the collector did not subscribe again after the broker came back"
publish sensors/kitchen/temp 23 23.5 24
expect_points sensors/kitchen/temp 5

# 4. A restart of the collector: the readings are on disk.
kill "$COLLECTOR_PID" 2>/dev/null || true
wait "$COLLECTOR_PID" 2>/dev/null || true
start_collector
expect_points sensors/kitchen/temp 5
publish sensors/kitchen/temp 24.5
expect_points sensors/kitchen/temp 6
grep -q '"value":21.5}.*"value":22.25}.*"value":23}.*"value":23.5}.*"value":24}.*"value":24.5}' "$WORK/body" \
    || fail "the six readings are not there in order: $(cat "$WORK/body")"

echo "smoke: OK — publish, store, query, reconnect after a lost broker, restart"
