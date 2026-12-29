#!/usr/bin/env bash
# Run the app and check that it did what it claims: make a throwaway
# certificate, start the server, and ask with curl the way a browser would.
#
#   ./smoke.sh            # after ./init.sh, or after `zig build`
#
# Each module has its own tests. What they cannot show is the composition: a
# real TLS client negotiating HTTP/2 with this binary, the headers of the
# middleware on a file response, gzip over the TLS stream, and the file
# handler's refusals reached through the router.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

BIN=./zig-out/bin/tls-static-site
[ -x "$BIN" ] || { echo "smoke: $BIN is not built — run ./init.sh first" >&2; exit 2; }
command -v curl >/dev/null || { echo "smoke: curl is not on PATH" >&2; exit 2; }
command -v openssl >/dev/null || { echo "smoke: openssl is not on PATH (it makes the test certificate)" >&2; exit 2; }
curl --version | grep -qw HTTP2 || { echo "smoke: this curl has no HTTP/2 support" >&2; exit 2; }

WORK="$(mktemp -d)"
PIDS=()
cleanup() {
    for pid in ${PIDS+"${PIDS[@]}"}; do kill "$pid" 2>/dev/null || true; done
    rm -f "$WORK"/site/.secret "$WORK"/site/* "$WORK"/* 2>/dev/null || true
    rmdir "$WORK/site" "$WORK" 2>/dev/null || true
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
    echo "───── server.log ─────" >&2
    cat "$WORK/server.log" >&2 2>/dev/null || true
    exit 1
}

# A self-signed P-256 certificate for the loopback address, valid for a day.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout "$WORK/key.pem" -out "$WORK/cert.pem" -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null \
    || { echo "smoke: openssl could not make the test certificate" >&2; exit 2; }

# The site: the app's own public/, plus what the checks below need.
mkdir "$WORK/site"
cp public/index.html public/style.css "$WORK/site/"
for _ in $(seq 1 1000); do echo "a line of text that repeats and so compresses well"; done > "$WORK/site/big.txt"
echo "not for the web" > "$WORK/site/.secret"
ln -s "$WORK/key.pem" "$WORK/site/link.pem"

PORT=$(( 20000 + RANDOM % 20000 ))
BASE="https://127.0.0.1:$PORT"

"$BIN" --cert "$WORK/cert.pem" --key "$WORK/key.pem" --root "$WORK/site" --port "$PORT" \
    > "$WORK/server.log" 2>&1 &
SERVER_PID=$!
PIDS+=("$SERVER_PID")
for _ in $(seq 1 200); do
    grep -q "listening on $BASE" "$WORK/server.log" 2>/dev/null && break
    kill -0 "$SERVER_PID" 2>/dev/null || fail "the server exited before listening"
    sleep 0.05
done
grep -q "listening on $BASE" "$WORK/server.log" || fail "the server never reported listening on port $PORT"

# get [curl options…] PATH -> "status http-version"; body in $WORK/body,
# response headers (lower-cased, no CR) in $WORK/headers
get() {
    local out
    out="$(curl -s --max-time 10 --cacert "$WORK/cert.pem" -o "$WORK/body" -D "$WORK/headers.raw" \
        -w '%{http_code} %{http_version}' "${@:1:$#-1}" "$BASE${*: -1}")" || true
    tr -d '\r' < "$WORK/headers.raw" | tr 'A-Z' 'a-z' > "$WORK/headers" 2>/dev/null || true
    printf '%s' "$out"
}
header() { sed -n "s/^$1: *//p" "$WORK/headers" | head -1; }

# 1. The page, over HTTP/2 (chosen by ALPN), byte for byte.
got="$(get /)"
[ "$got" = "200 2" ] || fail "GET / answered '$got', not '200 2'"
cmp -s "$WORK/body" public/index.html || fail "GET / did not return public/index.html"
case "$(header content-type)" in text/html*) ;; *) fail "index.html came as '$(header content-type)'" ;; esac
[ "$(header cache-control)" = "public, max-age=300" ] || fail "no Cache-Control on a file: '$(header cache-control)'"

# 2. The middleware's headers are on a file response.
[ -n "$(header strict-transport-security)" ] || fail "no Strict-Transport-Security header"
[ "$(header x-content-type-options)" = nosniff ] || fail "no X-Content-Type-Options: nosniff"
case "$(header content-security-policy)" in *"default-src 'self'"*) ;; *) fail "the Content-Security-Policy is not the configured one: '$(header content-security-policy)'" ;; esac

# 3. HTTP/1.1 for a client that does not offer h2, and HEAD.
got="$(get --http1.1 /style.css)"
[ "$got" = "200 1.1" ] || fail "GET /style.css over HTTP/1.1 answered '$got'"
case "$(header content-type)" in text/css*) ;; *) fail "style.css came as '$(header content-type)'" ;; esac
got="$(get -I /)"
[ "$got" = "200 2" ] || fail "HEAD / answered '$got'"

# 4. gzip when the client accepts it, and the same bytes after decompression.
got="$(get -H 'Accept-Encoding: gzip' /big.txt)"
[ "$got" = "200 2" ] || fail "GET /big.txt answered '$got'"
[ "$(header content-encoding)" = gzip ] || fail "big.txt was not compressed: Content-Encoding '$(header content-encoding)'"
[ "$(wc -c < "$WORK/body")" -lt 5000 ] || fail "the gzip body of a 51 kB repetitive file is $(wc -c < "$WORK/body") bytes"
got="$(get --compressed /big.txt)"
cmp -s "$WORK/body" "$WORK/site/big.txt" || fail "big.txt did not survive compression"
got="$(get /big.txt)"
[ -z "$(header content-encoding)" ] || fail "a client that did not ask got Content-Encoding '$(header content-encoding)'"

# 5. What must not be served.
got="$(get /nope.html)"
[ "${got%% *}" = 404 ] || fail "a missing file answered '$got'"
for path in /.secret /link.pem; do
    got="$(get "$path")"
    case "${got%% *}" in 403|404) ;; *) fail "$path answered '$got'" ;; esac
    ! grep -q -e "not for the web" -e "PRIVATE KEY" "$WORK/body" || fail "$path leaked its content"
done
got="$(get --path-as-is /../key.pem)"
case "${got%% *}" in 400|403|404) ;; *) fail "/../key.pem answered '$got'" ;; esac
! grep -q "PRIVATE KEY" "$WORK/body" || fail "a path with .. reached the private key"

# 6. The certificate is really checked, and TLS 1.2 is not spoken.
if curl -s --max-time 10 -o /dev/null "$BASE/" 2>/dev/null; then
    fail "curl accepted the self-signed certificate without being given it"
fi
if curl -s --max-time 10 --cacert "$WORK/cert.pem" --tls-max 1.2 -o /dev/null "$BASE/" 2>/dev/null; then
    fail "the server completed a TLS 1.2 handshake"
fi
kill -0 "$SERVER_PID" 2>/dev/null || fail "the server did not survive the refused handshakes"
got="$(get /)"
[ "$got" = "200 2" ] || fail "GET / after the refused handshakes answered '$got'"

echo "smoke: OK — HTTP/2 and HTTP/1.1 over TLS 1.3, security headers, gzip, refusals"
