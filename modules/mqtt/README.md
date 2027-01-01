# mqtt

Pure-Zig **MQTT 3.1.1 and 5.0 client + broker**: control-packet codec, a client
state machine and a server (broker) — one broker serves both versions at once,
each connection in the version of its CONNECT. Pairs with `modbus` for the IoT / industrial
(SCADA-sim) work: a typed, allocation-free wire codec plus a
transport-agnostic client and a broker, all fully offline-testable.

- No mature pure-Zig MQTT library exists.
- **Platform:** any (codec + client are pure computation; only the optional
  `TcpTransport` adapter touches `std.Io.net`).
- **Deps:** `b64ct` (constant-time base64 for the `$7$` password verifier) + std.
- **Model after:** MQTT 3.1.1 and 5.0 (OASIS) / mosquitto+paho behavior.
- **Scope:**
  - **Codec** (`packet`): encode + decode for all 14 control-packet types —
    CONNECT (clean session, keep-alive, will topic/message/QoS/retain,
    username/password), CONNACK (typed return codes 0 accepted / 1–5
    refused), PUBLISH (QoS 0/1/2, DUP, RETAIN, packet id for QoS > 0),
    PUBACK, PUBREC, PUBREL, PUBCOMP, SUBSCRIBE (per-filter requested QoS),
    SUBACK (granted QoS incl. 0x80 failure), UNSUBSCRIBE, UNSUBACK,
    PINGREQ, PINGRESP, DISCONNECT. Remaining-length varint (1–4 bytes,
    max 268 435 455) with malformed/overlong guards; 2-byte-length-prefixed
    UTF-8 strings validated (U+0000 and bad UTF-8 rejected). Decode is
    zero-copy and stream-friendly: `null` means "need more bytes";
    malformed/hostile bytes return typed errors, never a panic.
    **5.0:** the version is a parameter — `decodePacket(bytes, version)`,
    `encodePacket(buf, version, packet)`, `packetWireLen` — and one `Packet`
    type serves both; the 5.0 parts default to what 3.1.1 means, and a 3.1.1
    packet that sets one is `error.UnsupportedInVersion`. AUTH; all 27
    properties, validated per packet type (a misplaced identifier is
    `MalformedPacket`, a repeat or forbidden value `ProtocolViolation`;
    `reasonForDecodeError` gives the 0x81/0x82 to answer with); reason codes
    checked per packet both ways; the short forms of acks, DISCONNECT and AUTH.
    User Properties and Subscription Identifiers decode in place and re-encode
    verbatim, in order — how a server forwards them. `decode` and the
    `encode<Type>` functions are the 3.1.1 forms.
  - **Topics** (`topic`): `matches(filter, topic)` with the `+`
    single-level and trailing-`#` multi-level wildcard rules and the
    `$`-topic exclusion for leading wildcards; `validateName` /
    `validateFilter` per spec 4.7.
  - **Client** (`Client`): behind a caller-provided `Transport` write seam;
    incoming bytes via `feed`, `poll(now)` decodes server packets, advances
    the QoS state machines on both sides — QoS 1 PUBLISH→PUBACK, QoS 2
    PUBLISH→PUBREC→PUBREL→PUBCOMP with automatic acks and exactly-once
    dedup on receive — and surfaces typed events (connack, message, puback,
    pubcomp, suback, unsuback, pingresp). Bounded packet-id pool (wrap
    65535→1, in-use guard). Caller drives the clock (`now` in ms, no hidden
    time calls); `tick` sends keep-alive PINGREQ and reports ping timeouts.
    `publishDup` retransmits an unacked QoS > 0 publish with the DUP flag.
    Replaying unacknowledged QoS 1/2 publishes across a reconnect is the
    opt-in outbox (`Buffers.outbox`); buffering received payloads is the
    caller's job.
    **5.0** (`Connect.version = .v5`): `connect` announces what the client can
    hold (Receive Maximum = `max_in_flight`, Maximum Packet Size = the receive
    buffer, Topic Alias Maximum = the alias slots) unless told; every publish
    is held to the server's CONNACK (`serverLimits()`: Maximum QoS, Retain
    Available, Receive Maximum as the send quota, Maximum Packet Size, Topic
    Alias Maximum; Server Keep Alive replaces the keep-alive); inbound Topic
    Aliases resolve through caller slots (`Buffers.topic_aliases`); messages
    carry their `properties`; `PublishOptions.properties`, `subscribeWith`,
    `unsubscribeWith`, `disconnectWith`; events carry reason codes (`puback` /
    `pubcomp` are `packet.Ack`), a server's DISCONNECT is `.disconnect`, and
    extended authentication is caller-driven (`.auth` events, `auth`).
  - **Broker** (`Broker`): the server side, and the mirror image of `Client`
    — the broker owns the shared state (the connection set, the subscription
    registry and the retained store) and each `Connection` is a reversed
    per-connection state machine. Same caller-driven, socket-free seam,
    reversed: outgoing bytes to a client go through that connection's
    `Transport`; incoming bytes go to `Broker.feed`; `Broker.process(conn,
    now)` decodes buffered packets, drives the connection's state machine and
    fans PUBLISHes out to every matching subscription. `now` (ms) is passed in
    — no hidden clock — so the whole broker is drivable from in-memory buffers
    in tests. `broker.TcpServer` is an optional `std.Io.net` accept loop
    (thread-per-connection); tests never listen or dial.

    Clients choose topic filters and names, so the broker's tables are hashed
    with `keyedhash`: `Broker.init` takes `Key.local()`, and `TcpServer.init`
    replaces it with a random key from its `Io` while the broker holds no
    subscription. An own accept loop gets no `.random(io)` key and stays on
    `Key.local()`.

    `Connection.clientId()` / `usernameOpt()` / `keepAlive()` / `willOpt()` are
    what a bridge reads off a session it is mirroring; the password is not among
    them on purpose — a consumer that needs it already receives it in
    `AuthRequest`, and keeping every client's secret alive for the whole session
    to save that lookup is a poor trade.

    `Broker.publish(topic, payload, qos, retain)` is the server's own voice:
    a message with no client behind it, taking the same retained-store and
    fan-out path a client's PUBLISH takes. It is what a bridge, a `$SYS` topic
    or a gateway answering a device's configuration request needs; everything
    else in this module can only relay. It makes **no ACL call** and does
    **not** fire `onPublishFn` — neither has a connection to be about, and a
    tap that saw the server's own messages would make a bridge echo itself.

    **Broker scope (3.1.1, production-hardened):** CONNECT/CONNACK (protocol
    name+level validated, client-id assigned — empty → server-generated — or
    rejected, session take-over on a duplicate client-id which also shuts the
    superseded socket down, clean and persistent sessions — see below,
    keep-alive deadline = 1.5 × the client's keep-alive checked against a
    caller-supplied last-packet timestamp); optional authentication + per-topic
    ACL hooks (function-pointer + opaque-ctx seam on `BrokerConfig`, default
    allow-all — a denied CONNECT gets the proper CONNACK code, a denied
    SUBSCRIBE gets per-filter `0x80`, a denied PUBLISH is dropped); SUBSCRIBE/
    SUBACK and UNSUBSCRIBE/UNSUBACK over a **topic-filter trie index** (matching
    only along a published topic's path, not an O(total-subscriptions) scan;
    exact-string UNSUBSCRIBE); PUBLISH fan-out at min(publisher QoS, granted
    QoS), one copy per connection at the highest granted QoS among overlapping
    filters; QoS 0 fire-and-forget, QoS 1 (inbound → immediate PUBACK;
    outbound → an id allocated in the *subscriber's* id space, tracked pending
    until its PUBACK) and QoS 2 both ways (inbound PUBRECed and routed once, the
    id kept until its PUBREL — in the session for a persistent client, so a
    resend after a reconnect is not routed twice; outbound PUBREC → PUBREL →
    PUBCOMP, a resumed session resending a PUBRECed message as PUBREL);
    `Config.maximum_qos` caps all of it; a retained store (empty payload clears; matching retained
    delivered right after a new SUBACK). Concurrency: the shared registry's
    spinlock is never held across a socket write — a PUBLISH snapshots its
    matching subscribers under the lock, then delivers off it under each
    connection's own `tx_lock`, reference-counting targets so a mid-fan-out
    disconnect never writes to freed memory, and containing any per-subscriber
    delivery failure to that subscriber (never the publisher).

    **MQTT 5.0** in the broker, per connection: CONNACK announces Receive
    Maximum, Maximum Packet Size, Topic Alias Maximum (`Config.topic_alias_maximum`),
    Maximum QoS, an assigned client id, a lowered Session Expiry; refusals and acks
    carry 5.0 reason codes (PUBACK 0x10 without subscribers, 0x87 when the ACL
    denies; SUBACK 0x8F/0x87/0x97; UNSUBACK 0x11; 0x92 for unknown ids); a failing
    5.0 connection is told why with a DISCONNECT (0x81, 0x82, 0x93, 0x94, 0x9B;
    0x8E on take-over). Session Expiry with Clean Start; Message Expiry counted
    down through the retained store and session queues (`messagesExpired()`); the
    forwardable properties carried unaltered; inbound Topic Aliases, and outbound ones toward a subscriber that announces a maximum (`Config.outbound_topic_aliases`, as Mosquitto); the client's
    Receive Maximum and Maximum Packet Size honoured (`oversizeDrops()`); No Local,
    Retain As Published, Retain Handling; Subscription Identifiers; **Shared
    Subscriptions** `$share/{group}/{filter}` (round-robin, connected members first
    — for 3.1.1 clients too); Will properties and Will Delay (`publishDueWills(now)`,
    run once a second by `TcpServer` with `expireSessions`). `Broker.publishWith`
    takes properties and a Message Expiry. Extended authentication needs
    `Config.extendedAuthFn` (see S2 parity below): without it a CONNECT naming a
    method gets 0x8C.

    **Will / LWT** (3.1.2.5, 3.14.4): the will registered at CONNECT is kept
    (owned copies — the decoded slices point into the receive buffer), published
    on *any* ungraceful end — dead socket, protocol violation, keep-alive
    expiry, session take-over — and discarded on a clean DISCONNECT. A will
    topic carrying a wildcard is refused as a protocol violation rather than a
    CONNACK code, since none of 3.2.2.3's codes describes it. Undeliverable
    wills are counted by `willFailures()` rather than lost silently.

    **Persistent sessions** (3.1.2.4, 4.4): a CONNECT with clean session 0
    keeps a session under its client id — its subscriptions, the QoS 1
    messages that matched them while the client was away, and those sent but
    not acknowledged. Resuming it answers CONNACK `session_present = 1`,
    resends the unacknowledged ones with DUP and their original ids, then the
    queue in order. A clean-session-1 CONNECT discards whatever the client left
    (3.1.2-6). QoS 0 is not queued. Every QoS 1 delivery to a session goes
    through its queue even while online, so a subscriber slower than its
    64-message window waits instead of losing messages (a clean-session
    subscriber gets the same bounded queue per connection). Bounds: `Config.max_sessions` (a new session past it
    gets `server_unavailable`, a resume never does), `max_queued_messages` /
    `max_queued_bytes` per session (overflow drops the newest, counted by
    `queueDrops()`), and `session_expiry_ms`, applied when the caller runs
    `expireSessions(now)` — MQTT 3.1.1 itself keeps sessions for ever.
    ⚠ Sessions live in memory: they survive a client's reconnect, not a
    restart of the process holding the broker — unless that process keeps
    them: `sessionStates(arena)` copies out every session (subscriptions with
    granted QoS, queued, in flight, `drops`), and `restoreSession(id, username,
    subs, offline_since_ms)` recreates one offline before clients connect; refilling its queue
    is the server's own replay. `queued + inflight == 0` at an instant means
    everything published to the session before it was acknowledged.

    **Tapping traffic:** `Config.onPublishFn` is called for every PUBLISH the
    ACL allowed, before the retained store, fan-out and PUBACK, with the topic
    and payload. It exists because `authorizeFn` cannot serve — `AclRequest`
    carries the topic and the RETAIN flag (so the ACL can deny a retained
    publish on its own), but no payload — and because the alternative is
    registering a loopback subscriber and re-decoding the broker's own output,
    after the publisher was already acknowledged. It returns a `PublishVerdict`:
    `.accept` changes nothing; `.consume` acknowledges the message but neither
    stores nor routes it — for a PUBLISH meant for the host itself (a request it
    answers on another topic, a control command); `.refuse` means the broker
    does not take the message — no fan-out, no retained update, no PUBACK, the
    connection is closed and `tapRefusals()` counts it — so a QoS 1 publisher
    keeps its copy and sends it again. That is how a store that failed to write
    keeps the message alive instead of acknowledging one it lost. Null by
    default = accept everything.

    **S2 parity features (see SPEC.md "S2 parity"):** extended
    authentication, `$SYS`, a persistence seam for retained messages and session
    bodies, operator limits, Payload Format checks and Reason Strings, a
    per-connection queue for clean-session subscribers, `acl` (Mosquitto
    acl/password files), `bridge`, and in the client `reconnect` + an outbox
    that resumes in-flight QoS 1/2 messages. TLS is a seam, not a dependency: a
    tested recipe over `tlsclient` (client), `TcpServer.secure` with a
    `tlsserver` recipe (listener) and the `websocket` module (WebSocket).

The client keeps no time and starts no task: `now` is milliseconds from any monotonic clock, and the
keep-alive is driven only by your calls to `tick`. `TcpTransport.readSome` blocks until bytes arrive and
takes no timeout, so a loop that calls `tick` after each read sends no PINGREQ on an idle link. Run the
read as a task and wake on a timer too; canceling a parked `readSome` returns `error.Canceled`.
Two more things are the loop's job: `tick` does nothing before CONNACK, so the loop needs its own
deadline for one that never comes, and a `rxRoom()` of 0 after `poll` is a packet larger than `rx`,
so drop the connection and never read into an empty slice (5.0 tells the server `rx.len` as the
maximum packet size).

```zig
const mqtt = @import("mqtt");

fn nowMs(io: std.Io) u64 {
    return @intCast(std.Io.Clock.awake.now(io).toMilliseconds());
}

// ... in a function that has `io`, `address`, `net_buf` and `handle(topic, payload)`:
var tt = try mqtt.TcpTransport.connect(io, address); // or any Transport impl
defer tt.close();
var rx: [4096]u8 = undefined;
var tx: [4096]u8 = undefined;
var client = mqtt.Client.init(tt.transport(), .{ .rx = &rx, .tx = &tx });

try client.connect(nowMs(io), .{ .client_id = "sensor-1", .keep_alive_s = 30 });
const connack_deadline = nowMs(io) + 10 * std.time.ms_per_s;
var connected = false;

// 5.0: the same client, `.version = .v5` in `connect`, and properties where
// they are wanted:
//   try client.connect(nowMs(io), .{ .client_id = "sensor-1", .version = .v5,
//       .properties = .{ .session_expiry_interval = 3600 } });
//   _ = try client.publish(nowMs(io), "plant/1/cmd", "on", .{ .qos = .exactly_once,
//       .properties = .{ .response_topic = "plant/1/ack", .message_expiry_interval = 60 } });

// pump loop: one task reads, one sleeps; only this function touches `client`
const Wake = union(enum) {
    read: mqtt.TransportError!usize,
    timer: std.Io.Cancelable!void,
};
var wake_buf: [2]Wake = undefined;
var select = std.Io.Select(Wake).init(io, &wake_buf);
defer select.cancelDiscard();
try select.concurrent(.read, mqtt.TcpTransport.readSome, .{ &tt, net_buf[0..@min(net_buf.len, client.rxRoom())] });
try select.concurrent(.timer, std.Io.sleep, .{ io, .fromSeconds(1), .awake });

while (true) {
    switch (try select.await()) {
        .read => |result| {
            const n = try result;
            if (n == 0) break; // the broker closed the connection
            try client.feed(net_buf[0..n]);
            while (try client.poll(nowMs(io))) |event| switch (event) {
                // subscribe and publish need CONNACK first (before it: error.NotConnected)
                .connack => |ca| {
                    if (ca.return_code != .accepted) return error.ConnectRefused; // 5.0: ca.reason_code
                    connected = true;
                    _ = try client.subscribe(nowMs(io), &.{.{ .filter = "plant/+/state" }});
                    _ = try client.publish(nowMs(io), "plant/1/cmd", "on", .{ .qos = .at_least_once });
                },
                // 0x80 and above: the server refused that filter.
                .suback => |sub| for (sub.codes) |code| {
                    if (code >= 0x80) return error.SubscriptionRefused;
                },
                .message => |m| handle(m.topic, m.payload),
                else => {},
            };
            const room = @min(net_buf.len, client.rxRoom());
            if (room == 0) return error.PacketTooLarge;
            try select.concurrent(.read, mqtt.TcpTransport.readSome, .{ &tt, net_buf[0..room] });
        },
        .timer => |result| {
            try result;
            if (!connected and nowMs(io) >= connack_deadline) return error.NoConnack;
            try select.concurrent(.timer, std.Io.sleep, .{ io, .fromSeconds(1), .awake });
        },
    }
    try client.tick(nowMs(io)); // PINGREQ when due; error.KeepAliveTimeout when unanswered
}
```

**Who `TcpServer` lets in.** A socket is counted when it is accepted, before a task or a TLS handshake is
started for it. A listener has no more sockets than `Config.max_connections` (1024), and one client address (an
IPv4 address or an IPv6 /64, at any port) no more than `max_connections_per_address`: by default a quarter of
`Config.max_connections`, so 256; 0 is no bound. A socket past either is closed with nothing sent, and
`TcpServer.refused()` says how many were, and why. Behind a TCP proxy or a NAT all clients are one address: set
the bound to what that address is to have. `TcpServer.admission` is the caller's own word at the same point, with
the client's address: a ban list, or a count kept elsewhere (`abuseguard`'s `Guard.admit`, with `connClosed` in
`gone`; the token says which of its two kinds of admission to give back).

Tests are fully offline: golden-byte known-answer tests against the spec's
wire layout (CONNECT with will + credentials, CONNACK, QoS 1 PUBLISH
round-trip, SUBSCRIBE/SUBACK with mixed granted QoS incl. 0x80, all
remaining-length varint boundary values with overlong/5-byte rejection), a
scripted fake broker drives the full QoS 1 and QoS 2 handshakes, DUP
retransmission and dedup, keep-alive/ping timeout, packet-id wrap and pool
exhaustion, plus a topic-match truth table and 2×1000-iteration
garbage-byte no-panic sweeps (codec and client). The broker tests mirror the
same seam reversed — a scripted fake *client* hand-encodes raw
CONNECT/SUBSCRIBE/PUBLISH bytes against broker-side connection objects (no
socket): connect fan-in, subscribe→SUBACK→delivery, overlapping-filter
single-copy fan-out, retain-before-subscribe, QoS 1 PUBACK + broker-assigned
delivery id, exact-string unsubscribe, PINGRESP, DISCONNECT, keep-alive
teardown, session take-over, and a 1000-iteration hostile-byte no-panic sweep —
plus, for the production-hardening fixes: trie fan-out routing across `+`/`#`/
exact/`$SYS` subscribers, a lock-probe proving the fan-out releases the global
lock before writing, a failing subscriber contained without touching the
publisher, a max-size QoS 1 re-encode that does not overflow, take-over shutting
the superseded socket down, and auth-deny + ACL-deny (PUBLISH and per-filter
SUBSCRIBE) paths. The `TcpServer` accept loop is compile-checked but never bound
in the offline tests.

The concurrency hardening additionally has a real **multi-threaded stress / race
pass**: a `TcpServer` on a loopback ephemeral port driven by 16 concurrent
OS-thread clients (real sockets) that race publish fan-out, session take-over
(many CONNECTs on the same client-id at once), abrupt mid-fan-out subscriber
closes, and subscribe/unsubscribe churn — asserting no crash/UAF/leak
(thread-safe DebugAllocator), no deadlock (a watchdog bounds it), an accept loop
that never stalls behind a fan-out (a liveness probe reconnects throughout),
correct post-storm delivery, no torn packets, and a connection/subscription
count that drains cleanly to zero (no take-over zombie). It is socket-gated
(`error.SkipZigTest` where loopback/threads are unavailable). Zig 0.16.0's
`-fsanitize-thread` is a no-op on the self-hosted backend (TSan works only with `-fllvm`; measured on 0.16, not re-checked on 0.17) (no `__tsan_*` instrumentation is linked), so the
race detection is the real-thread run under Debug and `-Doptimize=ReleaseFast`,
repeated many times, cross-checked with a valgrind `memcheck` pass (no errors).
Half its workers speak 5.0 — QoS 2, Subscription Identifiers, a
Shared Subscription, Session Expiry, delayed Wills, take-overs telling 0x8E.

**External anchor for 5.0** (`tools/interop.zig`, `zig build interop-mqtt`): our
`Client` against a real Eclipse Mosquitto 2.1.2 and real paho-mqtt 2.1.0 clients
against our `Broker`, every step checked against what the peer did or reported;
the bytes are frozen in `src/testdata/v5_transcript.txt` and replayed by
`src/v5_replay.zig` with no peer — our packets re-encode to what mosquitto
accepted, and paho's recorded chunks reproduce everything paho received.

**External anchor for broker sessions** (`tools/session_oracle.py`): 23 scripted
scenarios over raw MQTT 3.1.1 (and three 5.0) sockets against Mosquitto 2.1.2 --
offline queues, redelivery, QoS 2 dedup, retained, Wills, take-over, keep-alive,
CONNECT refusals, violations, Session Expiry and Will Delay. Frozen in
`src/testdata/session_transcript.txt`; `src/session_replay.zig` feeds the same
client bytes to a `Broker` and requires the bytes Mosquitto sent, with one listed,
spec-permitted divergence (overlapping subscriptions get one copy here).

## Not provided

No TLS engine in the module (`TcpServer.secure` is the seam, the `tlsserver` glue a tested recipe; WebSocket is a recipe too), no store written by the broker (a persistence seam instead), no configuration-file daemon, dynamic-security
plugin, clustering or rule engine. See SPEC.md *What is deliberately not done* and *Backlog / deferred*.

Provenance: clean-room from the OASIS MQTT Version 3.1.1 and Version 5.0
specifications (open, royalty-free standards); mosquitto (EPL-2.0 or EDL-1.0) and Eclipse
Paho (EPL-2.0 or EDL-1.0) are cited as behavior design references only, no
source was consulted or copied. DATA: `src/external_goldens.zig` holds MQTT 3.1.1 wire bytes captured once from real, independent implementations acting as our peers, frozen offline. Observed behaviour, exempt per root `NOTICE` §0; no mosquitto or Paho test corpus is reproduced. DATA: `src/testdata/v5_transcript.txt` holds MQTT 5.0 wire bytes exchanged live with Eclipse Mosquitto 2.1.2 and paho-mqtt 2.1.0 acting as our peers (black boxes, `tools/interop.zig`), frozen offline — observed behaviour, exempt per root `NOTICE` §0. DATA: `src/testdata/session_transcript.txt` holds MQTT wire bytes exchanged live with Eclipse Mosquitto 2.1.2 by our own scripted clients (`tools/session_oracle.py`), frozen offline — observed behaviour, exempt per root `NOTICE` §0.