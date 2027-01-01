# mqtt-collector

An MQTT subscriber that keeps sensor readings as time series on disk and
answers "the last hour of this series" over HTTP, on zig-libs'
[`mqtt`](../../modules/mqtt/), [`tsdb`](../../modules/tsdb/),
[`kvtree`](../../modules/kvtree/), [`http`](../../modules/http/),
[`router`](../../modules/router/) and [`jsontext`](../../modules/jsontext/).
The same binary is also a small broker and a one-shot publisher, so it can be
tried, and is tested, with nothing else installed.

Start here when the task is "take messages from a broker and keep them", or
for any program that holds a long-lived client connection beside an HTTP
server.

## Get it

Take this directory and nothing else — it is a self-contained project, and the
rest of the collection arrives as a pinned dependency, not as a checkout:

```sh
curl -L https://github.com/zaxified/zig-libs/archive/refs/tags/2027-01-01.tar.gz \
  | tar -xz --strip-components=2 'zig-libs-2027-01-01/example-apps/mqtt-collector'
cd mqtt-collector
```

## Build and run

```sh
./init.sh                      # fetch the pinned zig-libs, build zig-out/bin/mqtt-collector (ReleaseSafe)

./zig-out/bin/mqtt-collector broker                      # terminal 1: a broker on 127.0.0.1:1883
./zig-out/bin/mqtt-collector collect 127.0.0.1           # terminal 2: the collector, HTTP on 8084
./zig-out/bin/mqtt-collector publish 127.0.0.1 sensors/kitchen/temp 21.5
curl 'http://127.0.0.1:8084/last-hour?series=sensors/kitchen/temp'
# {"series":"sensors/kitchen/temp","points":[{"ts":1798545600000,"value":21.5}]}

./smoke.sh                     # the same, plus a broker that goes away and a restart
```

Against a broker you already run (mosquitto 1.6 or newer), skip terminal 1
and publish with `mosquitto_pub -t sensors/kitchen/temp -m 21.5`.

Each topic under `sensors/` whose payload is a plain number is one series;
the time of a reading is the time it arrived, in milliseconds. A series holds
one value per timestamp, so two readings that arrive in the same millisecond
get consecutive ones (`State.stamp`). Options: `--port` (the broker's),
`--http-port`, `--data <dir>` (default `./series-data`). `publish` takes
several payloads and sends them back to back on one connection.

## What to read in `src/main.zig`

| Part | Where | Module |
|---|---|---|
| A client that is a state machine fed with bytes: the blocking read raced against a timer, so the keep-alive works on an idle link | `session` | `mqtt` (`Client`, `TcpTransport`) |
| Subscribing only after CONNACK, a refused subscription seen in SUBACK | `session` | `mqtt` |
| Back-off with jitter after a lost broker, reset once connected | `collect`, `session` | `mqtt` (`Reconnect`) |
| A publisher that waits for the broker's acknowledgement (QoS 1) | `publish` | `mqtt` |
| The server side: a broker on a TCP listener | `runBroker` | `mqtt` (`Broker`, `TcpServer`) |
| Series created on first use, a durable append per reading, a range read | `record`, `lastHour` | `tsdb` on `kvtree` |
| A timestamp that never repeats, because the timestamp is the key | `State.stamp` | `tsdb` |
| A query parameter decoded into a buffer, a JSON string written safely | `lastHour` | `http` (`url.param`), `jsontext` |
| An HTTP server running beside the subscriber in one process | `collect` | `http`, `router` |

## What `smoke.sh` checks

Three processes of this binary and curl: two readings published back to back
(one read at the collector, one millisecond) come back from the HTTP query as
two points, in order; a payload that is not a plain
number, a topic outside `sensors/` and a retained message from before the
collector started do not become series; when the broker is killed, HTTP goes
on answering, and when it is started again the collector reconnects,
subscribes again and stores the next reading; after a restart of the
collector the earlier readings are still there.

## Limits

- The broker must speak MQTT 5.0. A packet over 16 KiB is one the broker is
  told not to send, so such a message is skipped.
- No TLS and no user or password (`mqtt.ConnectOptions` has both fields; the
  module's README has the TLS recipe for the client and for the broker).
- QoS 0 subscription and a clean session: what is published while the
  collector is disconnected is lost.
- One fixed client id: a second collector takes the session over from the
  first.
- Connecting to a host that does not answer waits for the system's timeout.
- Nothing is ever deleted (`tsdb.Db.sweep` does retention), and anyone who may
  publish can create series.
- Each reading is its own durable transaction, so the disk bounds the rate;
  `tsdb.Db.appendBatch` is the way to more.
- The `broker` command is for trying things out: it accepts every client of
  the loopback address and keeps nothing across a restart.
  `mqtt.BrokerConfig` has the authentication and ACL hooks.
