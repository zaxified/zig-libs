# mqtt — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **Fix:** the module compiles for 32-bit targets again. The three refusal counters that `TcpServer` got earlier this day were `std.atomic.Value(u64)`, which a 32-bit target cannot add to; they are `usize` now and wrap at 2^32 there. `TcpServer.Refused` is unchanged. No release had the fault.
- **2027-01-01** — **BEHAVIOURAL (security) + ADDITIVE (`TcpServer`):** an accepted socket is counted before anything is started for it. (1) One client address (an IPv4 address or an IPv6 /64) has at most `max_connections_per_address` connections at a listener: null, the default, is a quarter of `Config.max_connections` (256), 0 is no bound; before, one host could hold every place of the broker. **A broker behind a TCP proxy or a NAT, where all clients are one address, must set it.** (2) A listener has no more sockets than `Config.max_connections`: before, the bound was met after the TLS handshake (`secure`), so any number of handshakes ran at once and each was paid for before its refusal. (3) `TcpServer.admission` (`Admission`: `admit` with the client's address on the accept thread, `gone` with the token of each accept) is the caller's own word at the same point. A socket refused by any of the three is closed with nothing sent; `TcpServer.refused()` counts them by reason, `perAddress()` says what the bound comes to. `TcpServer.deinit` now frees the address table, so a server that was served must be deinitialized.
- **2026-12-31** — **BEHAVIOURAL (security) + ADDITIVE (broker):** `Config.max_retained_in_flight_bytes` (64 MiB; 0 = no bound) bounds the retained octets that all SUBSCRIBEs together hold copied at one time, and `Broker.retainedInFlightBytes()` reads the amount. A SUBSCRIBE copies the retained messages it will send (up to `max_retained_bytes`, 16 MiB) and keeps the copy until the last of them is written; a client that reads slowly keeps it for as long as each write ends inside the write timeout. Nothing bounded the copies of all connections: `max_connections` (1024) slow subscribers of `#` held about 16 GiB, with default options and no authentication. A retained walk that would pass the bound is cut as one that passes its own envelope is (`retainedTruncations()` counts it); the client gets the rest by subscribing again. A broker whose subscribers together stay under 64 MiB of retained deliveries in flight sees no difference.
- **2026-12-28** — **NO CONSUMER-VISIBLE CHANGE:** tests only, added by a mutation run over the code changed since the last one.
- **2026-12-26** — **SECURITY, fix:** the subscription tries and the Shared Subscription table grew slower without limit under churn: `std.HashMap` leaves a tombstone for every removed key and never rehashes, so in time each lookup that found nothing walked the whole table under the broker's lock, and a stranger can cause it by subscribing and unsubscribing. It is an array hash map with `swapRemove` now, which leaves nothing behind. No API or behaviour change.
- **2026-12-25** — **Fix:** a cancel of `TcpServer.serve` while it waited for the connections after `shutdown` was swallowed: `serve` returned success, and a connection whose cancel request a write had used up read again, so the wait might not end. Both waits now end the connections in one place and return `error.Canceled`.
- **2026-12-25** — **Fix, BREAKING (error set):** a cancel of the task in `TcpServer.serve` now ends it: the connections are ended and `error.Canceled` returned, so an exhaustive `switch` over `serve`'s errors needs that arm. Before, the accept's `Canceled` was taken for a transient accept failure: the server backed off and went on accepting, and the cancel never finished. `shutdown` is unchanged. Since release `2026-08-14`.
- **2026-12-25** — **Fix:** the client now answers a SUBACK, or a 5.0 UNSUBACK, whose code count differs from the number of filters sent with `error.ProtocolViolation`; it used to hand it to the caller.
- **2026-12-25** — **BEHAVIOURAL:** `acl.default_iterations` is 20000 (was 1000), as current Mosquitto. Stored hashes carry their own count and verify unchanged; an unknown user against an empty table is charged the new count.
- **2026-12-23** — **SECURITY, fix:** topic levels, Shared Subscription group names or Subscription Identifiers chosen to collide in `std`'s fixed hash made SUBSCRIBE and PUBLISH cost the square of their number under the broker lock (anonymous clients too when no `authenticateFn` is set). These tables now use keyed SipHash (`keyedhash`, new dependency); `TcpServer.init` gives a broker without subscriptions a random key, under the broker lock. No API change.
- **2026-12-14** — **Fix, SECURITY (broker): a take-over closed the old connection's transport under the registry spinlock.** On an `Io` that runs several tasks on one thread the close could suspend its task with the lock held, and the next task to want it spun on the thread the holder needed: the broker stopped. The transport is now closed after the lock is released, for 3.1.1 as for 5.0 (which is told DISCONNECT 0x8E first). NO API CHANGE.
  A client taking over a session could stop the broker on an `Io` that runs several tasks on one thread.
  Affected: tags v0.1.0 to 2026-12-11.
- **2026-11-21** — Opt-in global caps and a bounded outbox, all default off (behaviour unchanged): `Config.max_queued_bytes_total`, `Config.max_subscription_bytes_total`, `Config.max_retained_examined`, `TcpServer.max_outbox_bytes` (a delivery appends to the connection's outbox, a task of its own writes it; a subscriber past the cap is disconnected, a publisher never waits on a slow one). With the outbox, a write returning no longer means the bytes reached the socket.
- **2026-11-21** — TLS listener seam: `TcpServer.secure` (`Secure`, `SecureStream`, re-exported as `mqtt.Secure`, `mqtt.SecureStream`) puts a caller-supplied TLS layer between the accepted socket and the broker (handshake under the `connect_timeout_ms` watchdog, `readFn`/`writeFn`/`closeFn` per connection); the `tlsserver` glue is the tested recipe `src/tls_recipe_test.zig`. `TcpServer`'s connection watchdog now starts before the broker accepts the connection (same deadlines). No change with `secure` null.
- **2026-11-21** — MQTT 3.1 (`MQIsdp`, level 3): `packet.Connect.legacy_3_1`, `protocol_name_3_1`, `protocol_level_3_1`; the codec decodes and encodes a 3.1 CONNECT, the broker accepts it as the 3.1.1 wire with 3.1's client-id rules (`broker.max_client_id_3_1` = 23, never empty: CONNACK 0x02) and no Session Present flag. **Behaviour change:** a 3.1 CONNECT used to be refused with CONNACK 0x01; `MQIsdp` with another level, and `MQTT` with level 3, still are.
- **2026-11-21** — `$SYS`: `publishSys` also publishes 27 `load/<metric>/<1min|5min|15min>` moving averages and `heap/current`, `heap/maximum` (now 45 topics, was 16). **Behaviour change:** subscribers to `$SYS/broker/#` and callers counting `publishSys`'s result see more topics. New `Stats.sockets_opened`/`connects_received` counters (internal).
- **2026-11-21** — New `InlineSubscriber` (`mqtt.InlineSubscriber`): a subscriber inside the process, a callback instead of a socket.
- **2026-11-21** — Shared Subscription groups are matched through a trie (`GroupIndex`) and found by name in a hash map instead of a linear scan per PUBLISH and SUBSCRIBE (review R-MQ-7); delivery order between *different* matching groups follows the trie walk (exact levels before `+`) instead of registration order. A CONNECT refused for a client id owned by another account or for the session limit is written after the registry lock is released (R-MQ-9).

- **2026-11-17** — **Added:** client automatic outbound Topic Aliases, opt-in via `Client.Buffers.out_aliases` (first use of a topic takes the next free alias up to the server's Topic Alias Maximum and sends the topic, repeats send an empty topic and the alias, no eviction, reset on `connect`; as paho.golang's `topicaliases` extension). Off unless slots are given; a publish with its own `topic_alias` is untouched.
- **2026-11-17** — **Added (Behaviour change: a 5.0 subscriber that announces a Topic Alias Maximum now receives aliased PUBLISHes):** broker outbound Topic Aliases as Mosquitto does them (first use of a topic assigns the next free alias and sends the topic, repeats send an empty topic and the alias, no eviction, per connection), on every delivery path. `Config.outbound_topic_aliases` (default 16, 0 = off) caps the slots per connection; an aliased form over the client's Maximum Packet Size goes out plain.
- **2026-11-17** — **API addition:** `Config.response_information` (default null) — the 5.0 CONNACK Response Information, sent only to a client that asked with Request Response Information = 1; not sent when unset (as Mosquitto, which does not return it, and HiveMQ, which has no setting), invalid, longer than `max_response_information` (256) or over the client's Maximum Packet Size. New export `max_response_information`. Default behaviour unchanged. SPEC: the Reason Strings half of the backlog line was already done (2026-10-17).
- **2026-10-29** — **CONSUMER-VISIBLE (new defaults, safe by default):** `TcpServer.write_timeout_ms` (default 10 000; 0 = off): a subscriber that stops reading is disconnected once one write has been pending that long — before, it blocked every publisher whose messages matched it, indefinitely with keep-alive 0. `Config.max_subscription_nodes` (default 1 << 20): a SUBSCRIBE whose filter would exceed the topic-trie node budget gets SUBACK 0x97 (5.0) / 0x80 (3.1.1); existing subscriptions keep working (a 128-level filter costs ~128 nodes, the old memory doc missed this). The per-connection watchdog (connect timeout, keep-alive, write deadline) runs on the monotonic clock. **Behaviour change:** a Subscription Identifier of a subscription skipped for No Local is no longer carried on the client's copy (MQTT 5 §3.3.4). **Fixes (no-panic sweep + blind review, § GM):** `fanout` owner collapse and Subscription Identifier gather were O(owners × matches) under the broker lock — now one pass; `process` / `Client.poll` compacted the receive buffer after every packet (quadratic); `TcpServer` dropped a pipelining client whose partial packet plus one read exceeded the receive buffer; the bridge wedged on a remote burst larger than the local receive buffer; bridge empty Response Topic, bridge and client clock overflows, broker i64 clock arithmetic saturates; accept loop backs off on persistent errors (EMFILE); expired retained messages swept in one pass. Aggregate memory bounds documented as formulas on `Config`.


- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.


- **2026-10-18** — Ported to Zig 0.17.0. Non-mechanical: `Properties.isEmpty`, a packet test and `tools/bench.zig` reflect with `field_names`/`field_types`/`field_values`; the session fuzz `reach` loop gives every seed its own `SafeAllocator` (0.17 `testing.allocator` never reuses memory; same as testkit's driver).
- **2026-10-18** — Constant time: the `$7$` verifier decode (`acl.parseHash`) and `formatHash` use `b64ct` instead of `std.base64` (new dep `b64ct`; same accepted/rejected inputs, new malformed salt/hash test).
- **2026-10-18** — Backlog: the ACL verifier decode is std base64 (low; pre-tag constant-time sweep).
- **2026-10-17** — **BREAKING:** `Broker.qos1Drops()` removed — it has counted nothing since the clean-session window queue (same day); use `queueDrops()`, which counts every QoS 1/2 delivery dropped for want of queue room, persistent or clean session. **Fix:** a clean-session delivery lost because its queue could not be allocated now counts in `$SYS/broker/publish/messages/dropped` too (it bumped `queueDrops` only); both counters move through one function. Docs of `queueDrops`, `Stats.publish_dropped`, `publishSys` corrected. Found verifying the energy-monitoring consumer's repin note.
- **2026-10-17** — Review fixes, client side (independent review): the bridge queues QoS 1/2 when the remote window is full instead of dropping; a quota error during the CONNACK-time resubscribe / notification no longer tears the link down (`SubscriptionSet.resubscribeFrom` with a cursor); QoS 2 receive ids cleared on Session Present = 0; `bridge.Config.connack_timeout_ms` and `session_expiry_s`; the Response Topic gets the prefix rewrite (dropped outside the rules); outbox entries that break the new connection's limits (RETAIN without Retain Available, a Topic Alias above the new maximum, a protocol version change) are dropped and counted; `acl` deny patterns fail closed on an unusable `%u`/`%c`, an unknown user costs the table's highest PBKDF2 iteration count (a table mixing counts still leaks which count a user has — `mosquitto_passwd` writes 1000 for all).
- **2026-10-17** — Review fixes (independent review of the S2 broker work): **FIX** a double free of the saved CONNECT when the transport failed mid extended-auth or the second CONNECT pass failed (found by review, reproduced by the `mqtt-broker-session` fuzz harness with a failing transport); `ExtAuthResult.success_as { principal, data }` — the identity used for session ownership and ACL (a token hook must return one); a retained Will with `retain_available = false` refused 0x9A; client PUBLISH and Wills under `$SYS/` refused (0x87 / dropped); restored queued messages sanitised; the saved CONNECT wiped before it is freed; AUTH without a method is a protocol error; the delivery ACL re-checked when a resumed session's queue is pumped. SPEC "S2 parity" section.
- **2026-10-17** — Bridge: a bounded FIFO queue while the remote link is down (`Buffers.queue`/`queue_entries`, oldest dropped and counted, QoS 0 only with `queue_qos0`), 5.0 properties forwarded both ways over a 5.0 remote, `error.LoopProneRule` for a `both` rule over 3.1.1 with equal prefixes. Broker: a shared-subscription member the delivery ACL denies is skipped for the next one (PUBACK 0x10 counts only real deliveries); an empty client id is assigned once across the extended-auth passes. Tests: fuzz harnesses `mqtt-acl-parse` and `mqtt-broker-session` (random 5.0 packet streams with extended auth, ACL, limits and a slow subscriber); ctgrind target `pwverify` (`acl.Passwords.verify`, 0 in-file contexts).
- **2026-10-17** — Broker: MQTT 5.0 extended authentication (`Config.extendedAuthFn`: multi-step AUTH exchange at CONNECT, re-authentication with AUTH 0x19, a 64-byte per-connection state slot; the plain `authenticateFn` runs after it; without the hook a method is still refused 0x8C) and an opt-in read ACL per delivered message (`Config.acl_check_delivery`, `aclDeliveryDenials()`; live fan-out, session queues and retained-at-SUBSCRIBE). New `bridge`: a Mosquitto-style bridge between the local `Broker` and a remote one (rules `in`/`out`/`both` with QoS and local/remote prefixes, loop prevention via No Local or a recent-message ring for 3.1.1, notification topic + remote Will, reconnect with backoff, re-subscribe, QoS 1/2 kept across a lost link via the client outbox).
- **2026-10-17** — Tested transport recipes (the module stays transport-agnostic): MQTT over WebSocket with the `websocket` module (`src/ws_recipe_test.zig`: subprotocol `mqtt` handshake, binary frames, masked from the client, Client ↔ Broker round trip; `websocket`/`http` are test-only deps) and MQTT over TLS with `tlsclient` against Mosquitto's TLS listener (`zig build interop-mqtt -- --tls`: QoS 1 round trip, a wrong host name refused at the handshake).
- **2026-10-17** — Broker FIX: a clean-session subscriber whose QoS 1/2 window is full no longer loses messages — they wait in a per-connection queue (same `max_queued_messages`/`max_queued_bytes` caps, `queueDrops`) and go out as acks free the window (found by `bench-mqtt`: 100k QoS 1 messages never all arrived; Mosquitto queues them). `qos1Drops()` stays but no longer counts. Persistence seam: `retainedMessages`/`restoreRetained`, `sessionStatesWith(.{ .messages = true })` exports queued and in-flight message bodies, restored by `restoreSessionWith` (new `RestoreError.InvalidMessage`). `TcpServer.tcp_nodelay` (default false, as Mosquitto) and its upkeep calls `publishSys`. New `acl` helper: Mosquitto `acl_file` rules (`topic`/`user`/`pattern` with `%u`/`%c`, wildcard names refused, a SUBSCRIBE denied when a deny rule overlaps it) and `password_file` `$7$` PBKDF2-SHA512 hashes (verified against real `mosquitto_passwd` 2.1.2 lines), plugging into `Config.authorizeFn`/`authenticateFn`. Bench `zig build bench-mqtt` against Mosquitto 2.1.2.
- **2026-10-17** — Client: `reconnect.Reconnect` (sans-I/O backoff schedule with full jitter) and `SubscriptionSet` (re-subscribe after a reconnect, chunked); an optional outbox (`Buffers.outbox`) keeps the encoded unacknowledged QoS 1/2 PUBLISHes across `connectionLost` + `connect(clean_session = false)` and resends them after the CONNACK (DUP=1 + PUBREL on Session Present, DUP=0 without; 5.0 Receive Maximum honoured), `error.OutboxFull`, `outboxLen`/`outboxBytes`/`outboxDropped`. Broker: `max_keepalive_s` (5.0 Server Keep Alive), `retain_available`, `retain_expiry_interval_ms`, `queue_qos0_messages`, `validate_payload_format` (0x99), Reason Strings on 5.0 refusals / DISCONNECTs / failure acks, `$SYS/broker/...` statistics via `publishSys(now)` (`sys_interval_ms`, off by default). All additive; defaults keep today's behaviour.
- **2026-10-09** — Constant time: new `src/ctgrind_harness.zig` (`scripts/checks/ctgrind.sh mqtt`, targets `encode`, `decode`). The CONNECT password and the 5.0 authentication data go through `encodePacket` (CONNECT 3.1.1/5.0, AUTH) and, as tainted wire bytes, through `decodePacket` with 0 secret-dependent contexts in ReleaseFast. The codec only copies and slices them. Pinned in `ctgrind-expected.tsv`. No code change.

- **2026-10-09** — tests: deterministic fuzz driver `MQTT_FUZZ` over the existing harnesses (v3.1.1 and v5 stream decoders, each also over damaged corpus streams).

- **2026-10-09** — Dead-stack burn: `packet.encodePacket` (and so `encodeConnect`) runs its body under `burn.run` (12 KiB) when the packet is CONNECT (password) or AUTH (authentication data); PUBLISH and the rest are unchanged, no cost on the data path. New `stackprobe_test.zig` on `testkit.stackprobe`. No signature change.

- **2026-10-06** — **Broker answers a refused CONNECT before closing (fix).** An MQTT 3.1.1 CONNECT
  with an empty client identifier and CleanSession 0 now gets CONNACK 0x02 (3.1.3-8), and a CONNECT
  at a protocol level this broker does not speak gets CONNACK "unacceptable protocol version" (3.1.2-2:
  3.1.1-format 0x01 below level 4 and for MQTT 3.1's `MQIsdp`, 5.0-format 0x84 above level 5);
  both used to be closed without a word. The codec now DECODES the empty-id, no-clean-session
  CONNECT (it is well-formed; refusing it is the server's job) — `decode` no longer returns
  `MalformedPacket` for it; `encodeConnect` still refuses to write one. Found by the new session
  oracle: **Tests:** broker session state anchored to Eclipse Mosquitto 2.1.2
  (`tools/session_oracle.py`, 23 scenarios, replayed by `src/session_replay.zig`); NanoMQ and amqtt
  settle divergences (`--peer`). One listed divergence (overlapping subscriptions, 3.3.5).

- **2026-10-05** — **Tests:** `topic.zig` anchored to a real Eclipse Mosquitto 2.1.2 broker
  (`tools/topic_oracle.py`, raw MQTT 5.0 packets; replayed by `src/topic_oracle_test.zig` with no
  broker): which filters it grants, which names it accepts, and for every valid filter × name pair
  whether the subscription received the publish. No defect; one listed divergence (`$share` alone is an
  ordinary filter by MQTT 5.0 §4.7–4.8; Mosquitto refuses it). No code change.

- **2026-10-02** — 5.0 sessions survive a server restart whole.
  `Broker.SessionSub` gains `no_local`, `retain_as_published` and `sub_id`
  (defaulted, so hand-built values keep compiling); `sessionStates` reports
  them and `restoreSession` restores them. New `restoreSessionWith(…, opts)`
  takes `RestoreOptions.expiry_interval_s` (from `SessionState`) back, capped
  by `Config.session_expiry_ms`; before, a restored 5.0 session fell back to
  the config's expiry and default options. Restore now also refuses No Local
  on a `$share` filter and a Subscription Identifier above 268 435 455.
  `restoreSession`'s signature is unchanged.

- **2026-10-01** — **Independent review of the QoS 2 + 5.0 broker**, fixes with tests: two
  same-id 5.0 CONNECTs could deadlock (a take-over superseded a connection still inside its
  CONNECT; its DISCONNECT 0x8E blocked on the other `tx_lock`) — only connected ones are
  superseded, the 0x8E goes via `tryLock` before the close; **an offline session's expiry now
  counts from the close, not the last packet** (also 3.1.1 + `session_expiry_ms`: an idle
  keep-alive-0 client lost its session at the next sweep — ⚠ behaviour change, sessions live
  longer); only DISCONNECT 0x00 discards the Will; a resume paces its resends within the new
  connection's Receive Maximum / Maximum Packet Size; `deinit` no longer leaks a discarded session
  a connection still holds; expired retained and queued messages are swept by `expireSessions`;
  a PUBREC for a QoS 1 id gets 0x92. See SPEC "Review 2026-10-01".
- **2026-10-01** — Docs: SPEC/README describe QoS 2 in the broker and MQTT 5.0 in all three
  layers; scope raised mvp → core (grade 3 → 2). Tests: the `TcpServer` loopback test and the
  stress pass skip cleanly where 127.0.0.1 binds but does not connect (`unshare -n`); the
  first used to return with `serve` still running and crash in `srv.deinit`.
- **2026-10-01** — Tests: the stress pass now races 5.0 connections beside 3.1.1 ones —
  QoS 2 both ways, Subscription Identifiers, a Shared Subscription, Session Expiry, Wills
  with a one-second delay, take-overs telling 0x8E — and checks every Shared Subscription
  member left is a session's (1× Debug, 10× ReleaseSafe, 40× ReleaseFast, clean).
  Mutation pass over the new 3.1.1 QoS 2 and 5.0 guards (48 mutants, one schemata build):
  three survivors became tests — a Topic Alias of 0 on decode, an inbound alias above the
  maximum the client announced (with more slots than announced), a PUBCOMP that must not
  free a QoS 1 or unreleased QoS 2 message of a session. And the `TcpServer` loopback test
  no longer waits 45 s for its own client's keep-alive to lapse (it closed the client
  after awaiting the server) — the module's tests take 4 s, not 49.
- **2026-10-01** — **External anchor for MQTT 5.0** (`tools/interop.zig`, `zig build
  interop-mqtt [-- --capture]`): this module's `Client` against a real Eclipse Mosquitto
  2.1.2 (rootless podman) and real paho-mqtt 2.1.0 clients (`tools/paho_v5.py`) against
  this module's `Broker`, every step checked against what the peer did or reported —
  properties forwarded unaltered both ways, reason codes, Subscription Identifiers,
  topic aliases (mosquitto aliases its deliveries to us; resolved), shared
  subscriptions, No Local, Retain As Published / Handling, Wills with properties,
  session resume, take-over 0x8E, UNSUBACK codes. The bytes are frozen in
  `src/testdata/v5_transcript.txt` and replayed by `src/v5_replay.zig` with no peer:
  our packets must re-encode to what mosquitto accepted, and paho's recorded chunks
  must reproduce, byte for byte, everything paho received. Found by it: a decoded
  SUBSCRIBE/UNSUBSCRIBE could not be re-encoded (the encoder read only `filters`) —
  fixed, the encoder walks `iterator()`.
- **2026-10-01** — **Broker: MQTT 5.0**, per connection, beside 3.1.1 clients (each gets
  every message in its own version). CONNACK announces Receive Maximum, Maximum Packet
  Size, Topic Alias Maximum, Maximum QoS, an assigned client id and a lowered Session
  Expiry; refusals and acks carry 5.0 reason codes (PUBACK/PUBREC 0x10 without
  subscribers and 0x87 when the ACL denies, SUBACK 0x8F/0x87/0x97, UNSUBACK 0x11,
  0x92 for unknown ids); a failing 5.0 connection gets a DISCONNECT naming why (0x81,
  0x82, 0x93, 0x94, 0x9B, 0x8E on take-over). Session Expiry with Clean Start
  (`Config.session_expiry_ms` caps it; a DISCONNECT may shorten it, never revive it);
  Message Expiry counted down through the retained store and session queues
  (`messagesExpired`); forwardable properties carried unaltered, user properties in
  order; inbound Topic Aliases (`Config.topic_alias_maximum`, default 16); the client's
  Receive Maximum and Maximum Packet Size honoured (`oversizeDrops`); No Local, Retain As
  Published, Retain Handling; Subscription Identifiers (one copy carries all); Shared
  Subscriptions `$share/{group}/{filter}` round-robin, connected members first, for
  3.1.1 clients too; Will properties and Will Delay (`publishDueWills(now)`; `TcpServer`
  now runs `expireSessions` and `publishDueWills` once a second); DISCONNECT 0x04 keeps
  the Will. New `Broker.publishWith` (properties, Message Expiry). Extended
  authentication is not implemented (a CONNECT naming a method gets 0x8C).
  ⚠ `tx_headroom` 16 → 64; `AuthRequest` gained `version` and `properties`;
  `SessionState.expiry_interval_s` is reported but `restoreSession` does not take it
  back yet.
- **2026-10-01** — **Client: MQTT 5.0** (`Connect.version = .v5`). `connect` announces what
  the client can hold when the caller does not (Receive Maximum = `max_in_flight`, Maximum
  Packet Size = the receive buffer, Topic Alias Maximum = the alias slots) and refuses
  to promise more. The CONNACK's limits are kept (`serverLimits`): Maximum QoS, Retain
  Available, Receive Maximum as the 4.9 send quota (`error.ReceiveMaximumReached`),
  Maximum Packet Size, Topic Alias Maximum, Server Keep Alive. Inbound Topic Aliases
  resolve through caller slots (`Buffers.topic_aliases`, `AliasSlot`); messages carry
  their `properties`; `PublishOptions.properties`, `subscribeWith`, `unsubscribeWith`,
  `disconnectWith`, `auth`; new events `disconnect` (server's DISCONNECT) and `auth`
  (extended authentication). A refusing PUBREC ends the QoS 2 handshake as `pubcomp`.
  ⚠ **Breaking:** `Event.puback`/`pubcomp` are `packet.Ack` and `Event.unsuback` is
  `packet.Unsuback` (were `u16`): `.puback => |id|` becomes `|a| a.packet_id`; `Event`
  has two new arms.
- **2026-10-01** — **Broker: QoS 2, both ways.** An inbound QoS 2 PUBLISH is PUBRECed and
  routed once; its id is remembered until the PUBREL, so a resend (DUP, or after a
  reconnect — persistent sessions keep the ids) is answered and not routed twice, and
  PUBREL always gets its PUBCOMP. Outbound QoS 2 waits for PUBREC, sends PUBREL, frees
  the id on PUBCOMP; a resumed session resends a PUBRECed message as PUBREL, never the
  PUBLISH (4.3.3-6), and queues QoS 2 while away. More than `max_in_flight` unreleased
  inbound ids is a violation. New `Config.maximum_qos` (default `.exactly_once`) caps
  grants, inbound QoS, `Broker.publish` and `restoreSession`; `.at_least_once` restores
  the old behaviour. ⚠ A SUBSCRIBE asking for QoS 2 is now granted QoS 2 (was 1), and
  an inbound QoS 2 PUBLISH no longer closes the connection.
- **2026-10-01** — **Codec: MQTT 5.0.** `packet` encodes and decodes every 5.0 packet,
  AUTH included, with properties (all 27 of Table 2-4, validated per packet type:
  a misplaced identifier is `MalformedPacket`, a repeat or forbidden value
  `ProtocolViolation`, so a peer can answer 0x81/0x82 via `reasonForDecodeError`) and
  reason codes (checked per packet both ways, Table 2-6). The version is a parameter:
  `decodePacket(bytes, version)`, `encodePacket(buf, version, packet)`,
  `packetWireLen`; under `.v5` a CONNECT of either level decodes and reports
  `Connect.version`. User Properties and Subscription Identifiers decode in place and
  re-encode verbatim, in order (a server forwards them without copying). 5.0 short
  forms of acks, DISCONNECT and AUTH both ways. `decode` and the `encode<Type>`
  functions stay the 3.1.1 forms; a 3.1.1 packet that sets a 5.0-only field is
  `error.UnsupportedInVersion`. The CONNECT KAT is the spec's own Figure 3-6.
  ⚠ **Breaking:** in a decoded `Packet`, `puback`/`pubrec`/`pubrel`/`pubcomp` are now
  `Ack` (`.packet_id`, `.reason_code`, `.properties`), `unsuback` is `Unsuback`,
  `disconnect` is `Disconnect`, and the union has a new `auth` arm (exhaustive switches
  need it); `PacketType.auth = 15`. Migrate `.puback => |id|` to `|a| a.packet_id`.
  `encodePublish` now refuses an empty topic (`error.InvalidTopic`) instead of
  producing a packet every decoder rejects. `Client` events are unchanged so far.
- **2026-10-01** — **Fix: the broker builds for 32-bit targets again.** The `TcpServer`
  watchdog (entry below) shared the last packet's time as a `std.atomic.Value(i64)`, which
  does not compile where there is no 64-bit atomic (`.linux32`, mips32); it now shares its
  state under an `std.Io.Mutex`. Same timeouts. Caught by CI's `check-portable`.
- **2026-10-01** — **Fix: the broker no longer spins on a connection's `tx_lock` under a
  fiber/evented `Io`.** `tx_lock` is held across transport writes; with several tasks on one
  thread a spinning waiter starved a writer suspended in its socket forever, and `remove`
  spun the same way waiting for fan-out references. `Transport` gained `io: ?std.Io = null`
  (set by `TcpServer`'s socket transport); with it, `tx_lock` is an `std.Io.Mutex` and `remove`
  waits through the `Io`. Transports without an `Io` (the ingest daemon's, the offline tests) behave as
  before. Found by the spinlock audit that followed the simio kv pilot.
- **2026-10-01** — `TcpServer` runs on `std.Io` alone: the per-connection
  read loop no longer polls the raw socket (`std.posix.poll`) or reads the
  wall clock with `clock_gettime`. Connection timeouts (CONNECT, 1.5 ×
  keep-alive) are enforced by a watchdog task per connection that shuts the
  stream down; the read is a plain `Io` read; `now` comes from
  `Io.Timestamp.now(io, .real)`. Same timeouts, one extra task per
  connection, and the server now works under a simulated `Io` (simio's mqtt
  pilot). `waitReadable`, `connTimeoutMs` and their tests are gone with the
  poll (re-audit F3's overflow cannot occur: the timeout is added to an
  `i64`, tested on the watchdog). `TcpServer` gets its first real test, over
  loopback.
- **2026-09-29** — Broker: `Config.tap_wills` (off by default) hands a Will to the publish tap
  (`onPublishFn`) when an ungraceful end publishes it, so a recorder or bridge built on the tap
  no longer loses Wills; the verdict is honoured (`.consume`/`.refuse` keep it from subscribers
  and the retained store). Requested by the MQTT-proxy consumer.

- **2026-09-29** — `Broker.rxRoom(conn)` and `Client.rxRoom()`: how many bytes `feed` takes now
  (the receive buffer's room after compaction), so a reader in fixed chunks feeds what fits,
  processes, and feeds the rest instead of hitting `RxBufferFull` (requested by the ingest daemon).

- **2026-09-28** — Broker, ingest-consumer audit S1 fixes. **The Will is ACL-checked**: `authorizeFn` sees
  the Will topic as a publish at CONNECT, and a denial refuses the CONNECT (`not_authorized`);
  `AuthRequest.will` (new `WillInfo`) carries it to authentication. **Retained store bounded in
  bytes**: `Config.max_retained_store_bytes` (64 MiB default), `retainedRefusals()`,
  `retainedBytes()`. **Sessions belong to their username**: a CONNECT under another account's
  client id is refused (`not_authorized`) instead of resuming, taking over or discarding the
  session. ⚠ `restoreSession` takes the owner as a new second argument
  (`client_id, username, subs, offline_since_ms`) and returns `error.InvalidUsername` for one
  longer than `max_username`; `SessionState.username` reports it. ⚠ A deployment whose ACL denies
  a client's Will topic now sees that client's CONNECT refused.

- **2026-09-28** — Broker: `SessionState.offline_since_ms` — since when a session has been
  offline (null while online), on the caller's clock, i.e. what `expireSessions` measures from.
  Handed back as `restoreSession`'s last argument (renamed from `now`, same meaning) it carries
  the expiry clock over a server restart instead of restarting it. Defaults to null, so a
  `SessionState` built by hand still compiles. Wanted by the ingest daemon audit (R5).

- **2026-09-22** — Broker hooks: `AclRequest.retain` carries the PUBLISH's RETAIN flag (false for
  SUBSCRIBE), so an ACL can deny a retained publish — e.g. to a command topic, where a stored
  command would reach every future subscriber — while allowing the plain one; mosquitto's ACL sees
  the same flag. New `PublishVerdict.consume`: PUBACK, but no retained store and no fan-out, for a
  PUBLISH addressed to the broker's host (a request it answers on another topic). ⚠ An exhaustive
  `switch` over `PublishVerdict` needs the new arm. `AclRequest.retain` defaults to false, so a
  struct literal built by hand still compiles. Wanted by the ingest daemon audit.

- **2026-09-21** — Broker: sessions can be **kept across a server restart** by the server that
  holds the broker. New `Broker.sessionStates(arena)` (every session: client id, subscriptions
  with granted QoS, queued, in flight, and a new per-session `drops` count) and
  `Broker.restoreSession(client_id, subs, now)` (recreate one offline, all or nothing, no ACL;
  refuses an invalid filter, QoS 2, a duplicate id, `max_sessions`, the subscription caps). The
  broker still persists nothing itself; the replay into a restored queue is the caller's. Wanted
  by a hub whose readers must not lose what was queued for them when the hub restarts.

- **2026-09-21** — Broker: **persistent sessions** (MQTT 3.1.1 §3.1.2.4, §4.4). A CONNECT with
  clean session 0 now gets a session that outlives the connection: its subscriptions stay
  routable, QoS 1 messages that match them while the client is away are queued, and on resume the
  CONNACK says `session_present = 1`, unacknowledged messages go again with DUP and their original
  ids, then the queue in order. Clean session 1 discards a session left behind (3.1.2-6). Every QoS 1
  delivery to a session goes through its queue, so a subscriber slower than its 64-message window
  waits rather than losing messages. New `Config.max_sessions`, `max_queued_messages`,
  `max_queued_bytes`, `session_expiry_ms`; new `Broker.expireSessions`, `sessionCount`,
  `sessionQueued`, `queueDrops`. ⚠ Behaviour change for any client that already sent clean
  session 0: it used to be served as clean, and now keeps a session. Sessions are in memory — they
  do not survive a broker restart. Wanted by a hub that serves several consumers, each of which
  must catch up after a disconnect. The stress pass found one real race on the way (a superseded
  connection registering a filter on a discarded session); see SPEC § Persistent sessions.

- **2026-09-19** — **BREAKING:** `Config.onPublishFn` returns the new `PublishVerdict`
  (`.accept` / `.refuse`) instead of `void`; an existing tap migrates by returning `.accept`, which
  changes nothing. Before this the tap could observe a publish but not stop it, and it runs before
  the PUBACK — so a consumer that *stores* what it taps (its first one: a store-and-forward hub
  behind a proxy) had no way to say "I could not write this" except to let the broker acknowledge
  a message it had just lost. An ACL denial cannot say it either: it PUBACKs by design. On
  `.refuse` the broker does not take the message — no retained update, no fan-out, **no PUBACK** —
  and returns `Disposition.close`, counted by the new `Broker.tapRefusals()`. That is the only
  "no" MQTT 3.1.1 has for a server: a QoS 1 publisher still holds the message unacknowledged and
  sends it again after reconnecting; a QoS 0 one is gone, which is what QoS 0 promised. Packets
  pipelined behind the refused one are not processed, and the close is not a DISCONNECT, so the
  publisher's Will is published (3.1.2.5). `PublishVerdict` is also re-exported from the root.
  Four regressions (refused: no PUBACK byte, subscriber hears nothing, retained value from before
  survives, `.close`, counter 1 · accepted: PUBACK, delivery and retained update as before, the
  negative control · a second publish pipelined behind a refused one is neither tapped nor
  acknowledged · the Will fires). Mutants, each RED: PUBACK sent on refuse (2 fail), fan-out before
  the verdict (1), retained store updated on refuse (1), `.keep` instead of `.close` (3).
  `scripts/modtest mqtt` **99/100** (1 skip).

- **2026-09-16** — **BEHAVIOURAL (refuses one input it used to accept) + bug fix:** the A1 drift
  audit of everything that landed after `7888f3f5`, findings M1 and M2. Both were demonstrated
  with a probe before anything was changed.
  **M1 (MED): `Broker.publish` had no outbound size bound.** Every subscriber's `tx_buf` is sized
  from `max_packet_size`, and an inbound PUBLISH can never exceed it because `rx_buf` is exactly
  that size — so the client path could not overflow a delivery, and nothing bounded a
  server-originated one. Measured at `max_packet_size = 64`: a 200-byte `publish` **returned
  success to the caller** while every matching subscriber was disconnected with its socket closed,
  because `deliverLocked` fails with `BufferTooSmall` and `fanout` contains that as a
  per-subscriber failure. ⛔ With `retain` it outlived the call — the message sat in the retained
  store as a permanent trap and killed each *later* subscriber at SUBSCRIBE, where retained
  delivery is a `try`, not containment. `publish` now measures the packet with the new
  `packet.publishWireLen` and refuses `error.PayloadTooLarge` past `max_packet_size`, which is the
  same limit the receiving side is held to — and what this function's own doc comment already
  claimed about topics: a server cannot put on the wire what it would reject off it. The
  remaining-length arithmetic was factored into one `publishRemaining`, so the check cannot drift
  away from the encoder it predicts.
  **M2 (LOW): the dying client was written its own Will.** `remove()` published the Will *before*
  the lock that drops the connection's subscriptions and marks it `.disconnected`, so `fanout`
  still counted it as a live subscriber. Measured: a client subscribed to its own will topic
  received it, on a socket about to be freed. The Will is now published after that block. It still
  cannot go *inside* it — `fanout` takes the same non-reentrant spinlock — which is why the
  ordering existed at all.
  Four regressions added (oversize refused and subscriber untouched · the `retain` arm leaves no
  trap · a publish that exactly fills `max_packet_size` is still delivered, one byte more is not ·
  the bound follows QoS, since QoS 1 carries a packet id and is two bytes tighter · the dying
  client hears nothing while a bystander still hears the Will). Mutants, each RED: the bound
  disabled (3 fail), off by one `>=` (2 fail — both exact-fit tests), the QoS term dropped from
  `publishRemaining` (16 fail, blunt because the helper is shared with the encoder — which is the
  point of sharing it), and the Will moved back before the lock (1 fail). `scripts/modtest mqtt`
  **95/96** (1 skip) in Debug and ReleaseFast, `zig build portable-mqtt-linux32` OK.
  **Also corrected, from the same audit:** `Config.onPublishFn`'s doc comment said the tap "must not
  call back into the broker". Nothing enforces that, and it ruled out the one call a bridge wants.
  Measured: `Broker.publish` from inside the tap works — the tap holds no lock, and it cannot recurse
  because `Broker.publish` deliberately does not fire the tap. The comment now says what was measured
  and keeps the one prohibition that is real: re-entering the same connection's `feed`/`process`,
  which is single-owner and is the thread the tap is already on.

- **2026-09-11** — `Connection.keepAlive()` and `Connection.willOpt()`. Both are things a *bridging*
  consumer needs and could previously only get by reaching into fields: the keep-alive so the two
  halves of one logical connection do not time out on different schedules, and the Will because a
  mirror that omits it leaves the far side believing the client is online for ever. `willOpt`
  returning null is also the gracefulness test the Will machinery already relies on internally — it
  is null after a clean DISCONNECT (3.14.4) — so exposing it hands consumers the same signal rather
  than a second, weaker one. ⚠ The slices are the broker's owned copies and die with the connection;
  a consumer that replays them must copy. ⭐ The password is deliberately NOT added to `Connection`:
  a consumer that must authenticate onward as the client already receives it in `AuthRequest`, and
  holding every client's secret for the lifetime of its session to save that is a poor trade.
  Measured RED → GREEN with three mutations.

- **2026-09-11** — ⛔ **The broker did not compile for a 32-bit target at all**, and nothing here
  could see it. Four counters (`fanout_truncations`, `retained_truncations`, `qos1_drops`,
  `will_failures`) were `std.atomic.Value(u64)`, and a 32-bit target has no 64-bit atomic
  read-modify-write without libatomic — so `@atomicRmw` on one is a *compile* error,
  `expected 32-bit integer type or smaller`. They are `usize` now: exactly "the widest this
  platform can increment atomically", and wrapping is not a concern for counters of failures and
  truncations. The stress harness's `probe_max_ms` went the same way, to `u32`. Found by the first
  consumer to cross-compile this module (a store-and-forward proxy, ARMv7 in a router container),
  not by any gate: every lane in this repo builds native x86-64, where the whole file looks fine.
  ⭐ So the module now **declares `.linux32`** (mips32 soft-float, big-endian) in `meta.targets`,
  which puts `portable-mqtt-linux32` — the test binary *and* the forcing root that references every
  non-generic public declaration — between that class of defect and the next consumer. Measured:
  restoring any one of the four counters to `u64` turns that gate red, each on its own.
  ⚠ A first attempt at a guard was a `zig build-obj` of the module root for ARM; it passed with the
  defect restored, because an object build of a root nothing references analyses no bodies — the
  blind spot `check-portable`'s own design comment already names. The repo's instrument was right
  and a second one was not needed.

- **2026-09-11** — **`Broker.publish`: the server can originate a message.** Until now the broker
  could only relay — every byte it put on a wire came from some other client's PUBLISH — and
  `Connection.lockedWrite` is private, so a consumer had no way to say anything of its own at all.
  That leaves out every server that *has* something to say: a bridge injecting the other side's
  traffic, a gateway answering a device's configuration request, a `$SYS` topic, a fixture seeding
  a retained value. The spec describes the Server as a sender of Application Messages (3.3) and
  nowhere requires that one arrived from a Client first. The message takes the client path exactly:
  retained store (3.3.1.3, empty payload clears), then fan-out at `min(qos, granted)`, one copy per
  connection, a failed subscriber contained to itself. Two deliberate differences, both because
  there is no client here to be one: **no ACL call** (`aclAllows` answers "may *this connection*
  publish here"), and **the tap does not fire** — `onPublishFn` observes what the broker accepted
  *from its clients*, and feeding a server's own message back would make a bridge echo itself.
  Held to the same topic rules as an inbound PUBLISH (4.7.1: no wildcards, no U+0000, non-empty),
  and QoS 2 is refused rather than silently downgraded. `fanout` lost its publisher parameter,
  which it had never read. Driven by the first outside consumer (a store-and-forward proxy): the
  device behind it subscribes to its clock configuration topic and then waits, and without a clock
  it publishes no measurements at all. Measured RED → GREEN: five mutations — tap fired, topic unvalidated, QoS 2
  admitted, retain dropped, granted QoS ignored — each kill exactly the test that names them.

- **2026-09-11** — **Will / LWT is implemented in the broker**, closing what SPEC.md carried as
  deliberately deferred first-cut scope (3.1.2.5, 3.1.3.3, 3.14.4). The will registered at CONNECT
  is kept as owned copies — the decoded slices point into the receive buffer and the next packet
  overwrites them — published on *any* ungraceful end (dead socket, protocol violation, keep-alive
  expiry, session take-over) and discarded on a clean DISCONNECT, which is what makes "a will is
  still set" the test for an unannounced end. A will topic carrying a wildcard is refused as a
  protocol violation rather than a CONNACK code: none of 3.2.2.3's codes describes it, and the
  nearest one would send a client hunting through its client id for a fault in its will topic.
  An undeliverable will is counted by the new `willFailures()` rather than lost silently — the
  teardown path has no caller to return an error to. Driven by the first outside consumer
  (a store-and-forward proxy), whose device sets a will and whose proxy must replay it upstream.
  Measured RED → GREEN: four separate mutations (no publish on loss, no discard on DISCONNECT,
  no topic validation) each kill exactly the test that names them.

- **2026-09-11** — `Config.onPublishFn`: an optional observer of every PUBLISH the broker accepts,
  called after the ACL verdict and before fan-out. Null by default; it cannot affect routing.
  `authorizeFn` could not serve — `AclRequest` carries the topic but not the payload, and returns a
  verdict rather than observing — so the only way to obtain a message was to register a loopback
  subscriber and re-decode the broker's own output, which costs a connection's buffers and reads
  as a puzzle. The topic and payload slices are valid only for the duration of the call.
  Measured RED → GREEN, and the refused-publish direction is asserted too: a publish the ACL
  denied is not observed, while the publisher is still PUBACKed as before.

- **2026-09-10** — The over-long-username gap recorded below (2026-09-03) is fixed: `handleConnect`
  now refuses a CONNECT whose username exceeds `max_username` (256 B) with CONNACK
  `bad_username_or_password` and closes, instead of silently leaving `has_username` false. P1
  (no consumers in this repo): input hardening needed no sign-off. Measured RED → GREEN by
  reverting the guard to the old "store if it fits, else do nothing" shape and rerunning
  `test-mqtt`: 76 pass / 1 skip / **1 fail** (the new refusal test — `expected .close, found
  .keep`), vs. 77 pass / 1 skip / 0 fail with the fix restored.
- **2026-09-07** — Fuzz reach: `packet.fuzzDecode` never called `decode`. It opened with
  `smith.bytes(&buf)` and then `smith.valueRangeAtMost(u16, 0, buf.len)`; a ranged draw reads
  eight octets as a little-endian u64 and returns the range MINIMUM when fewer than eight
  remain, and `bytes` had already consumed the seed — so `len` was **0 on every input**, and
  `len` here is the bound of `while (off < len)`, the reader loop. The body never executed. The
  harness's own comment claims it "advances over a stream the way a real reader loop would";
  the aim canary beside it (`fuzzDecode's stream walk is reachable and correct`) was the only
  thing keeping that claim honest, and it walks its own bytes rather than the harness's. The
  draw is now one `smith.slice(&buf)`, and the corpus is built by this module's own encoders:
  eight real streams (including the four-packet canary stream and its one-octet-short form,
  CONNECT with will/username/password, a QoS-2 PUBLISH) plus ten named refusals. Measured
  2026-09-07: **0 of 18 seeds reached `decode` and 0 packets were walked before, 18 of 18 and
  18 packets after.** A corpus guard pins both numbers.

- **2026-09-03** — Drift re-audit (window `e5594e8..HEAD`, +1174/-36 over 9 files). Six findings.

  - **CRITICAL, one 261-byte packet.** `handleSubscribe` re-ran the whole retained-store walk once
    per filter entry, and `registerSubscription` correctly returns true for a repeated filter
    (§3.8.4-3 makes it a QoS update). Every match was `dupe`d into one list held simultaneously,
    and the whole thing ran inside the global lock. So one SUBSCRIBE carrying `#` sixty-four times
    — 261 bytes, well under `max_packet_size` — made the broker snapshot the store 64 times over.
    Measured on a **quarter**-full default store: **67 MB and 131 074 PUBLISH packets out, 3 s of
    one core**, lock held throughout. `Broker.mutex` is a pure spinlock with no yield, so every
    other handler thread burns a core for the duration; and §3.8.4 requires re-sending retained
    messages on every subscribe, so it is repeatable at will by any client that may publish and
    subscribe — which, with the default `Config`, is every client. Fixed by de-duplicating the walk
    per packet and bounding it: `max_retained_deliveries` (8192 — one full pass over a `max_retained`
    store, so ordinary use is never truncated) and `max_retained_bytes` (16 MiB), with
    `Broker.retainedTruncations()` as the observable signal. Same probe after the fix: 1.05 MB and
    2050 packets in 61 ms — exactly one legitimate pass.

  - **HIGH (doc/anchor), the external captures cannot anchor the QoS downgrade they are credited
    with.** `external_goldens.zig`'s doc comment said the `paho_vs_zig_broker` capture "shows
    byte-exact correct downgrade behavior against a real client". Every publish in it has publisher
    QoS equal to granted QoS — `min(0,0)` and `min(1,1)` — so §3.3.5 is never exercised: mutating
    `minQos(pub_pkt.qos, t.qos)` to `t.qos` leaves **all eight golden tests green**, and only the
    in-tree test goes red. The captures are genuine, and their RETAIN-clearing teeth are the only
    thing in the module that catches that bit. Genuineness and discrimination are separate
    properties; the doc claimed the second from the first.

  - **LOW, `connTimeoutMs` could wrap negative.** `connect_timeout_ms` is a `u32`; above
    `maxInt(i32)` (~24.8 days, a legal value) the `@intCast` panicked in Debug and wrapped negative
    in ReleaseFast, which `poll(2)` reads as "block indefinitely" — pinning the handler thread and
    the `max_connections` slot of a connection that never sends CONNECT, i.e. exactly the wedge the
    timeout exists to prevent. Now clamped.

  - **LOW, a silent QoS 1 drop with no signal.** A subscriber whose in-flight pool is full silently
    lost every further message. Counted now (`Broker.qos1Drops()`); non-zero means a subscriber has
    stopped answering PUBACKs.

  - **LOW, `max_fanout_matches` is inert at its default.** It equals `max_subscriptions_total`, and
    `Index.collect` can never gather more refs than there are subscriptions, so the envelope cannot
    bind until an operator lowers it. The doc framed that as a benefit; it now also says it provides
    no protection as shipped, and that the truncation's first-match-wins trie order deterministically
    starves whoever sorts late.

  - **LOW, the fuzz harness barely reached the stream behaviour it advertises.** 256 uniform random
    bytes are malformed at packet one, so the multi-packet walk was essentially never exercised.
    Added an aim canary that drives the same loop over real back-to-back packets and asserts it
    walked all of them.

  Also recorded, not fixed: an over-long username is silently **not retained**, so `authenticateFn`
  and `authorizeFn` see `username == null` for that connection rather than the credential the client
  sent — an ACL treating `null` as anonymous is reachable by sending an over-long username.


- **2026-08-22** — Both `client.TransportError` and `broker.TransportError` gained a
  `Canceled` variant so a `std.Io` cancellation (`Future.cancel`) surfaces distinctly
  from `TransportFailed`; `broker.Error` gained the matching variant.
  `client.TcpTransport.readSome` used to read via a raw `std.posix.read` — not a
  registered `std.Io` operation, so a cancel could never reach a thread parked in it
  at all — and now routes through `std.Io.net.Stream.Reader` instead, recovering
  `Canceled` from the concrete reader's `err` field like the write side already did.
  `broker.TcpServer`'s per-connection `waitReadable` had the same class of gap in its
  `std.posix.poll`-based read timeout (EINTR-restarting, uninterruptible by a cancel
  signal that is never even sent) and its own read loop; both now check
  `io.checkCancel()` / route through `std.Io.net.Stream.Reader`. The PUBLISH fan-out
  no longer treats its own thread being canceled as a per-subscriber delivery failure
  (a canceled broker is not a misbehaving subscriber) — see `SPEC.md`. Added
  `root.BrokerTransportError` alongside the existing `root.BrokerTransport` for
  symmetry with the client-side aliases.
- **2026-08-14** — Provenance record completed: Eclipse Paho was named as a design
  reference without its licence, and mosquitto's was given as the informal
  "EPL/EDL"; both are EPL-2.0 or EDL-1.0 and now say so, as `/NOTICE` §0
  requires. Nothing is owed either way — a design reference imposes no
  condition. Documentation only.

- **2026-07-19** — Security audit: two findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Verified: Per-type mandatory
  fixed-header flag bits (PUBREL/SUBSCRIBE/UNSUBSCRIBE = 0b0010, all others = 0)
  enforced (`packet.zig:592-596`).
- **2026-07-07** — New module: MQTT 3.1.1 client — all 14 control packets, QoS 0/1/2
  state machine, topic-filter wildcards, transport-agnostic seam.
