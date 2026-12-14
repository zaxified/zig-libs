#!/usr/bin/env bash
# Runs src/oauth_interop.zig against Synapse with the Matrix Authentication
# Service (MAS), the OAuth 2.0 server of matrix.org, on this machine.
#
#   modules/matrix-client/tools/mas.sh <unpacked MAS release> [zig build options]
#
# The release: `mas-cli-x86_64-linux.tar.gz` of
# https://github.com/element-hq/matrix-authentication-service; run with v1.31.0.
# Synapse and PostgreSQL come as images (podman); run with Synapse 1.167.0 and
# PostgreSQL 19.0. MAS and Synapse are AGPL-3.0: they are run, their source is
# not read. Needs python3 (the browser). Everything listens on 127.0.0.1 only,
# nothing federates, and the databases are deleted afterwards.
# With MATRIX_CLIENT_STEPS=<script> that script is sourced instead of the tests.
set -euo pipefail
release=$(realpath "$1")
shift
cd "$(dirname "$0")/../../.."
synapse_image=${MATRIX_CLIENT_SYNAPSE:-docker.io/matrixdotorg/synapse:v1.167.0}
postgres_image=${MATRIX_CLIENT_POSTGRES:-docker.io/library/postgres:19.0}
port=${MATRIX_CLIENT_PORT:-18008}
mas_port=$((port + 1))
db_port=$((port + 2))
health_port=$((port + 3))
dir=$PWD/$(mktemp -d .zig-cache/mas.XXXXXX)
name=$(basename "$dir" | tr . -)
url=http://127.0.0.1:$port
mas=

cleanup() {
    if [ -n "$mas" ]; then
        kill "$mas" 2>/dev/null || true
        wait "$mas" 2>/dev/null || true
    fi
    podman rm -f -t 1 "$name-hs" "$name-db" >/dev/null 2>&1 || true
    podman unshare find "$dir" -mindepth 1 -type f -delete || true
    podman unshare find "$dir" -mindepth 1 -depth -type d -empty -delete || true
    rmdir "$dir"
}
trap cleanup EXIT

await() { # <url> <what to show when it does not come>
    for _ in $(seq 300); do
        curl -fsS -o /dev/null "$1" 2>/dev/null && return
        sleep 0.2
    done
    "${@:2}"
    exit 1
}

podman run -d --rm --pull=missing --name "$name-db" --network host --tmpfs /var/lib/postgresql \
    -e POSTGRES_PASSWORD=local "$postgres_image" -c listen_addresses=127.0.0.1 -c "port=$db_port" >/dev/null

# Keys from the tool itself, everything else from here.
(cd "$release" && ./mas-cli config generate) 2>/dev/null | sed -n '/^secrets:/,/^passwords:/p' | sed '$d' >"$dir/mas.yaml"
cat >>"$dir/mas.yaml" <<EOF
http:
  public_base: http://127.0.0.1:$mas_port/
  issuer: http://127.0.0.1:$mas_port/
  listeners:
    - name: web
      resources: [{name: discovery}, {name: human}, {name: oauth}, {name: compat}, {name: graphql}, {name: assets}]
      binds: [{address: "127.0.0.1:$mas_port"}]
    - name: internal
      resources: [{name: health}]
      binds: [{address: "127.0.0.1:$health_port"}]
database:
  uri: postgresql://postgres:local@127.0.0.1:$db_port/postgres
email:
  transport: blackhole
passwords:
  enabled: true
  schemes: [{version: 1, algorithm: argon2id}]
matrix:
  kind: synapse
  homeserver: localhost
  secret: local-secret
  endpoint: $url/
# More logins of one account than a person makes.
rate_limiting:
  login:
    per_ip: {burst: 1000, per_second: 100}
    per_account: {burst: 1000, per_second: 100}
experimental:
  # The shortest it takes.
  access_token_ttl: 60
EOF
cat >"$dir/homeserver.yaml" <<EOF
server_name: localhost
report_stats: false
pid_file: /data/pid
signing_key_path: /data/signing.key
macaroon_secret_key: local
form_secret: local
trusted_key_servers: []
federation_domain_whitelist: []
listeners:
  - port: $port
    bind_addresses: ["127.0.0.1"]
    type: http
    resources: [{names: [client], compress: false}]
database:
  name: sqlite3
  args: {database: /data/homeserver.db}
media_store_path: /data/media
matrix_authentication_service:
  enabled: true
  endpoint: http://127.0.0.1:$mas_port/
  secret: local-secret
EOF

for _ in $(seq 150); do
    podman exec "$name-db" pg_isready -q -h 127.0.0.1 -p "$db_port" 2>/dev/null && break
    sleep 0.2
done
(cd "$release" && exec ./mas-cli -c "$dir/mas.yaml" server) >"$dir/mas.log" 2>&1 &
mas=$!
await "http://127.0.0.1:$health_port/health" cat "$dir/mas.log"

mkdir "$dir/data"
podman run -d --name "$name-hs" --network host -v "$dir/data:/data" -v "$dir/homeserver.yaml:/homeserver.yaml:ro" \
    --user 0:0 --entrypoint python "$synapse_image" -m synapse.app.homeserver -c /homeserver.yaml --generate-keys >/dev/null
podman wait "$name-hs" >/dev/null
podman rm "$name-hs" >/dev/null
podman run -d --name "$name-hs" --network host -v "$dir/data:/data" -v "$dir/homeserver.yaml:/homeserver.yaml:ro" \
    --user 0:0 --entrypoint python "$synapse_image" -m synapse.app.homeserver -c /homeserver.yaml >/dev/null
await "$url/_matrix/client/versions" podman logs --tail 30 "$name-hs"

(cd "$release" && ./mas-cli -c "$dir/mas.yaml" manage register-user --yes --password pw-alice-long --ignore-password-complexity alice) \
    >"$dir/user.log" 2>&1 || { cat "$dir/user.log"; exit 1; }
for _ in $(seq 100); do # provisioned by a job of MAS
    curl -fsS -o /dev/null "$url/_matrix/client/v3/profile/@alice:localhost" 2>/dev/null && break
    sleep 0.2
done

if [ -n "${MATRIX_CLIENT_STEPS:-}" ]; then
    # shellcheck source=/dev/null
    . "$MATRIX_CLIENT_STEPS"
    exit
fi
# A cache of its own: see tuwunel.sh.
MATRIX_CLIENT_OAUTH=$url MATRIX_CLIENT_OAUTH_TTL=60 MATRIX_CLIENT_BROWSER=$PWD/modules/matrix-client/tools/browser.py \
    zig build test-matrix-client --cache-dir "$dir/cache" --summary all "$@" 2>&1 | tee "$dir/out"
grep -q 'tests passed' "$dir/out"
