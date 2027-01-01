# quic

QUIC ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000), 9001, 9002), client and server, without I/O: an endpoint
with many connections behind one UDP socket. Datagrams and time go in, datagrams, one deadline and events come out. Version 1
and version 2 ([RFC 9369](https://www.rfc-editor.org/rfc/rfc9369)). Its parts, one connection and down to the wire codecs, can be used alone.

**Status:** a server follows a client whose address changes, and proves the new one (RFC 9000 §8.2, §9). A client moves by its
own will with `Connection.migrate` ("Migration" below). A client behind a NAT that forgets it early needs `Config.keep_alive_ms`: until it speaks, a server
cannot reach it at its new address. A connection finds out how large datagrams may be, from 1200 octets up to `Config.max_datagram`
(1452): **the socket must not fragment** (`IP_MTU_DISCOVER`; `udpio` does it by default), or set that to 1200. The socket itself is
the caller's, or that of a driver.

| Part | What it gives |
|---|---|
| `quic.Endpoint` | what one socket needs around its connections: which one a datagram is for, new clients, Retry and tokens, Version Negotiation, stateless resets, connection IDs, turns, one deadline, limits for handshakes |
| `quic.Connection` | one connection: TLS 1.3 handshake, keys and key update, 0-RTT, streams, recovery, closing |
| `quic.handshake`, `quic.keys` | its TLS behind a sink that knows no packets; its packet protection keys |
| `quic.packet` | long, short, Retry and Version Negotiation headers, the walk over a coalesced datagram, unknown versions by the invariants of RFC 8999; writers for a packet built in place |
| `quic.frame` | every frame of RFC 9000 §19: `parse`, `Frame.write`, `Frame.encodedLen`, ACK ranges without a list, header-only writers for STREAM and CRYPTO, `maxStreamData` / `maxCryptoData` |
| `quic.rules` | which frame may stand in which packet type and from which side; ack-eliciting, probing, in flight |
| `quic.transport_params` | the TLS extension of §18, with `version_information` and `grease_quic_bit` |
| `quic.varint`, `quic.packet_number` | §16, §17.1 and appendix A |
| `quic.streams` | the streams of one connection: states, reassembly, send buffer, flow control, limits, priorities (RFC 9218), events |
| `quic.Connection.sendDatagram`, `peekDatagram` | unreliable datagrams (RFC 9221), off by default |
| `quic.qlog` | what a connection does, as events for a sink or a qlog file |
| `quic.recv_buffer`, `quic.send_buffer`, `quic.flow`, `quic.pool` | the parts of the stream layer; `recv_buffer` also serves CRYPTO data |
| `quic.recovery` | loss detection, probe timeouts, congestion control, pacing and ECN validation of a connection (RFC 9002), without I/O or a clock |
| `quic.congestion` | the controllers it uses: NewReno, CUBIC with HyStart++, BBR version 3 |
| `quic.ack_tracker` | duplicates, and the ACK frame for what was received |
| `StreamId`, `Side`, `Dir`, `Ecn`, `Cid`, `TransportError`, `Instant`, `Address` | the shared types |

The codecs allocate nothing; the streams allocate through the pool, `recovery` for its table of packets in flight,
and both return `OutOfMemory`; a connection closes when it has no memory for what the peer sends. Nothing panics on input: any octets give a value or an error. Parsed values
borrow from the input.

## Endpoint

```zig
const config: quic.endpoint.Config = .{
    .connection = &connection_config, // of each connection: windows, timeouts, ...
    .server = true,                   // false: only `connect`
    .unix_at_zero = unix_seconds_at_instant_0,
};
var e: quic.Endpoint = undefined; // stays where it is
try e.init(gpa, &config, &secure_random_32);
defer e.deinit();

// 1. What came. A batch is what one receive gave: datagrams of one size, the last shorter (GRO).
var batch: quic.endpoint.Batch = .{ .local = local_address, .remote = from, .ecn = ecn, .bytes = bytes, .segment_size = size };
while (e.receive(now, &batch, &reply)) |outcome| switch (outcome) {
    .incoming => |id| _ = e.accept(now, id, .{ .tls = &tls_config }) catch |err| switch (err) { // or `refuse`, `retry`, `ignore`; now or later
        error.Junk, error.Gone => {},     // ordinary: one forged datagram is enough
        error.TooMany => e.ignore(id),    // or try again later
        error.OutOfMemory, error.InvalidConfig => return err,
    },
    .reply => |t| send(reply[0..t.len], t.remote),
    .other_worker => |x| ..., // several workers on one port: `x.batch` to `receive` of that one
};
// 2. Everybody whose turn it is.
while (e.next(now)) |h| {
    const c = e.get(h).?; // the `quic.Connection`, for this turn
    // `c.notice()` and `c.event()` until null, streams. While the socket is full, `e.blocked`, nothing is sent:
    if (e.blocked) { e.hold(h); continue; }
    // Then one batch:
    if (c.transmit(now, &buf, 16)) |t| {
        if (send(buf[0..t.len], t)) e.wake(h) else e.hold(h); // full: keep the batch, send it before `e.writable()`
    }
    e.rearm(h, null);
    if (c.finished()) e.release(h);
}
// 3. Wait for the socket, at most until `e.nextTimeout()`. When it was full and takes datagrams again: `e.writable()`.
```

- **Many clients at once.** Up to 1,000 handshakes come in at once, or half of the places in `max_connections` that finished ones leave; then a
  client proves its address with a Retry first; from 4,000 on nobody new is answered. The same holds for the memory of handshakes, 32 and 128 MiB, which is measured. All in `Config`.
- **Forged addresses.** Before a client has shown that it receives at its address, at most three times what came from there goes there (RFC 9000). For less set
  `unproved_factor` to 2 or 1, and `retry_from.handshakes` to 0 to have every new client prove its address first, for a round trip. Both can be changed while endpoints run, and with them
  `retries_per_second`, how many Retry packets an endpoint sends (100,000; lower it where a flood of forged first packets should not have the endpoint's time):

  ```zig
  var check: quic.endpoint.AddressCheck.Shared = .init(.{}); // Config: .address_check = &check
  check.store(.{ .retry_from = 0, .unproved_factor = 1 }, .monotonic); // any thread; for clients that come from now on
  ```
  With `address_check` the three are those of the value, not of `Config`: a member left out of a `store` is its default.
- **Answers without a connection** (Version Negotiation, stateless resets, refusals) have a rate, `Config.answers_per_second` (100 of each kind), and of it one
  host has a share, `Config.answers_per_address`: a quarter by default, so one sender of junk does not use up what the others need to hear. A host is an IPv4 address or an
  IPv6 /64, at any port. `Stats.unsaid` counts what the rate left unsaid, `unsaid_address` what of it was one host's share. Retries have their own rate and no share.
- **Handshakes under way** have two bounds for all clients together, `Config.retry_from` (from there on a Retry is asked) and `drop_from` (from there on new clients are
  not answered), and of the second one host has a share, `Config.handshakes_per_address`: a quarter by default, of the handshakes and of the octets they hold. So a host that
  answers every Retry and then says nothing does not keep the others out; what it asks for above its share is not answered (`Stats.dropped_address`). Clients behind one
  address share it: give more where many come through one gateway, or `.{ .handshakes = 0, .octets = 0 }` for no share. Not counted are addresses that proved nothing,
  which can be forged (their bound is `retry_from`), and somebody with several hosts has a share for each: four at the default fill `drop_from` as one did.
- **Memory of all connections.** Each is bounded, by some megabytes; for all together set `Config.ceiling = .{ .octets = … }`. A connection may then hold an eighth of what is free, and
  from half of the ceiling on no more octets to send than can go soon; with next to nothing free new clients are refused. Closed is only who sent octets that nobody reads. `Stats.memory_held` says where it stands. An idle connection needs its state
  and 16 KiB laid aside: see SPEC, "The ceiling", for how many have a place, what is not counted and what is not promised.
- **Clients that move** to another IP address are followed; `connection.Config.migration = false` tells them not to, and does not hear them there.
- **Keys.** `Config.keys` has one for tokens and one for stateless resets. Give them if clients shall come back to another
  host or after a restart; without them the endpoint draws its own. Hosts share `reset` only if each datagram of a
  connection reaches its own host.
- **A first flight of more than three datagrams** (a long certificate chain, post-quantum keys) costs a client that
  comes back a round trip, because a token of an earlier visit does not prove its address: whoever saw it can show it
  again. Give `Config.used_tokens` a memory of the tokens that were shown, one for all workers of the process, and the
  first use of each does prove where its client is (the IPv4 address or the IPv6 /64, at any port):

  ```zig
  const buckets = try gpa.alloc(quic.endpoint.UsedTokens.Bucket, quic.endpoint.UsedTokens.bucketsFor(100_000));
  var used: quic.endpoint.UsedTokens = .init(buckets, random_u32); // 2 MiB: 16 to 32 octets a client that comes back within a day
  config.used_tokens = &used;
  ```
- **Several workers** on one port: each has its own endpoint, with `worker`, `workers` and the same `cid_mask`. The first
  octet of every connection ID names its worker, for a socket filter to steer by; what comes to the wrong one all
  the same is handed over once, also in the middle of a handshake, so workers may come and go.
- **Behind a balancer** that routes by connection ID (QUIC-LB, draft-ietf-quic-load-balancers), make the IDs yourself. The
  first octet has the configuration in its top three bits (`0b111`: not routable) and here the length below; then the server,
  which the draft has you encrypt (not shown: in the clear, IDs of one connection can be linked):

  ```zig
  const config_id = 1; // 0 to 6
  fn make(_: ?*anyopaque, out: []u8, r: quic.endpoint.CidGenerator.Request) void {
      @memcpy(out, r.random); // never the same ID twice
      out[0] = config_id << 5 | @as(u8, @intCast(out.len - 1));
      out[1] = my_server_id;
      out[2] = r.worker;
  }
  fn workerOf(_: ?*anyopaque, cid: []const u8) ?u8 { // any octets may come here
      return if (cid.len < 3 or cid[0] >> 5 != config_id) null else cid[2];
  }
  // .cid_generator = .{ .make = make, .workerOf = workerOf },
  ```
- **Several connections of one client** in a day: keep the token of `Notice.new_token` and give it to the next `connect`.
- Bounds, the order of calls with reasons, and what one connection costs: [`SPEC.md`](SPEC.md) § Endpoint. The last part of
  `example/main.zig` is a server and its clients.

## Connection

```zig
var pool: quic.pool.Pool = .init(gpa, .{}); // one for all connections of a thread
const config: quic.connection.Config = .{};
var c: quic.Connection = undefined; // stays where it is: it holds keys
try c.init(.{
    .now = now,
    .config = &config,
    .tls = .{ .client = &tls_options }, // `tlsclient.quic.Options`; a server: `tlsserver.Config`
    .pool = &pool,
    .seed = &secure_random_32,
    .local = local_address,
    .remote = server_address,
    .local_cid = my_cid,           // random, 8 octets for example
    .original_dcid = first_dcid,   // random, 8 octets at least
});
defer c.deinit();

// A datagram arrived, or the timer went off, or the application did something:
c.receive(now, .{ .local = local_address, .remote = from, .ecn = ecn, .bytes = datagram }); // decrypted in place
// then always the same four:
while (c.transmit(now, &buf, 16)) |t| send(t.remote, buf[0..t.len], t.segment_size, t.ecn); // GSO: one size, last shorter
const deadline = c.nextTimeout(); // call `handleTimeout` then
while (c.notice()) |n| ...        // connected, handshake_confirmed, signature_needed, chain_needed, new_token, path_changed, migrated, probed
while (c.event()) |e| ...         // streams, then `closed`, the last one
```

- Nothing a peer does is an error of a call. It closes the connection, and `event` says why.
- `openStream`, `write`, `writeBorrowed` (not copied), `finish`, `peek` and `consume` (not copied), `reset`,
  `stopSending`, `setPriority`, `close`. `sendProgress` says how much the peer has of what was written, and whether
  the rest waits for its turn or for the peer. Take every stream of a `stream_opened` with `acceptStream` until null.
- `expectAnswer(now, within)` when there is reason to doubt that the peer is still reached (the machine changed
  network under a connection that may not move): a PING goes out, and without an acknowledgement of it (or of anything sent
  after it) within `within` nanoseconds, three probe timeouts at the least, the connection is over as `idle_timeout`.
- **0-RTT is off** unless the TLS configuration of both sides asks for it. A server sets
  `Quic.accept_early = config.acceptEarly()`. What `earlyData()` says to be early may be a replay; after
  `early_data_rejected` every stream is gone and the request has to be sent again.
- Bounds on what a peer can cost, the closing rules and the memory of a connection: [`SPEC.md`](SPEC.md)
  § Connection. The third part of `example/main.zig` is a whole program with both sides.

## Migration

A client whose network changed says so; the server follows, and if nobody answers there the client goes back:

```zig
c.migrate(now, new_local_address) catch |err| switch (err) {
    error.HandshakeNotConfirmed, error.NoConnectionId => {}, // later
    error.NotClient, error.Closed, error.Disabled, error.OutOfMemory => return err,
};
// `transmit` as always, from the new address. `Notice.migrated`: `proved`, or back at the one before (or over).
// Keep the old socket until then, and give what comes to it to `receive` with its own local address.
```

With an `Endpoint`: `e.get(h).?.migrate(now, address)`, then `e.wake(h)`. → [`SPEC.md`](SPEC.md) § Moving by our own will.

A client with two ways at once (a second interface) can ask at the other one first, while everything goes on where it is:

```zig
try c.probe(now, other_local_address);   // `error.SamePath`: one socket for both, nothing to look at
// `transmit` gives a datagram with `Transmit.local == other_local_address`: send it from that socket, and give
// what comes to that socket to `receive` with that local address.
// `Notice.probed`: `proved`, or nobody answered in three probe timeouts.
try c.migrate(now, other_local_address); // after `proved`: done in this call, `Notice.migrated` says `proved`
```

The proof is as old as the answer: before a move long after it, call `probe` again.

## Datagrams

```zig
var config: quic.connection.Config = .{};
config.datagrams.max_frame_size = 65535; // we take them; 0, the default: none

// After `Notice.connected`:
if (c.maxDatagramPayload()) |max| { // null: the peer takes none
    c.sendDatagram(payload[0..@min(payload.len, max)]) catch |err| switch (err) {
        error.QueueFull => {}, // drop it, or wait for `Notice.datagram_room`
        error.Closed, error.Unsupported, error.TooLarge, error.OutOfMemory => return err,
    };
}
// After `receive`:
while (c.peekDatagram()) |d| : (c.consumeDatagram()) handle(d.bytes, d.early); // early: may be a replay
```

A datagram is sent once: not repeated when it is lost, delivered in any order or not at all, and held back like stream
data by the congestion window, the pacer and the amplification limit. Both queues hold 64 KiB and 64 datagrams
(`Config.datagrams`); a full send queue refuses, a full receive queue drops its oldest. During 0-RTT what was sent may be
replayed. Behind an `Endpoint`, `wake` the connection after sending, as after a write.

## Fewer acknowledgements

```zig
var config: quic.connection.Config = .{};
config.ack_frequency.ask_packets = 10; // 0, the default: the peer acknowledges every second packet
```

An end that sends much pays for every acknowledgement it reads, and its peer for every one it writes. With a number
here, a peer that knows the extension (draft-ietf-quic-ack-frequency-14: its codepoints are provisional) is asked to
let up to so many packets go without one, fewer while the congestion window is small and none under 32 packets of
window, and to hurry for a missing packet only when loss detection here would give it up. The last packet of what
there is to send asks for its acknowledgement at once, so a short answer does not wait for the peer's delay. A peer
that does not know the extension acknowledges as before. Two connections over a simulated link of 10 Mbit/s, 8 MiB:
the receiver sent 42 % of the datagrams in the same time where the queue of the link held a window, and 64 % in
3.7 % more time where it held a quarter of one (one run each; SPEC, *How often packets are acknowledged*). The other
half is on by default: what a peer asks of us is done, within `config.ack_frequency.min_ack_delay_us` (`null`: we do
not say that we know the extension).

```zig
config.ack_frequency.ask_delay = true; // false, the default: the peer waits as long as it said at the handshake
```

A peer lets the acknowledgement of a packet that nothing follows wait up to its `max_ack_delay`, 25 ms as a rule,
and the timer that sends a lost end of an answer again counts with that. On a path of a few milliseconds that is
many round trips. With `ask_delay` the peer is asked to wait a quarter of the smoothed round trip instead, within
what it said it can do; the timer follows once the peer has the frame. On the test bench the lost last packet of an
answer came again after 22 ms instead of 50 (SPEC, *How often packets are acknowledged*). It costs the peer an
acknowledgement of its own for packets that come a few milliseconds apart; no real network was measured.

## qlog

```zig
var writer: quic.qlog.Writer = .init(&file_writer.interface); // one per connection; flush it yourself
var config: quic.connection.Config = .{ .qlog = writer.sink() };
```

The file is `qlog_version` 0.3 as JSON text sequences, which [qvis](https://qvis.quictools.info) reads. A sink of your own gets
`quic.qlog.Event`s with `Origin.odcid`, which tells the connections of a shared configuration apart (an `Endpoint` has one for all).
No event holds a key, a token, a reset token or an octet of a stream, CRYPTO or datagram. Frames are told up to 32 a packet.
The sink is called from inside the connection and must not call it back. Off (null) costs a branch.

## The congestion controller

```zig
var config: quic.connection.Config = .{ .algorithm = .bbr }; // .cubic is the default; .new_reno
```

CUBIC fills the queue of the bottleneck until a packet is dropped. BBR (version 3, draft-ietf-ccwg-bbr) measures how
fast the path delivers and paces at that rate, so the queue stays short and a loss that is not congestion costs
little. On a simulated link of 10 Mbit/s and 40 ms, 30 s each:

| Link | BBR | CUBIC |
|---|---|---|
| queue of ten round trips | 98 % of the link, 5 packets queued on average | 100 %, 350 queued |
| queue of one round trip | 98 %, 5 queued | 100 %, 31 queued |
| queue of a quarter round trip | 98 %, 219 packets dropped | 95 %, 41 dropped |
| 1 % of packets lost at random | 82 % | 27 % |

Choose it for a path that loses without being full (radio, a tunnel over one) or one with a deep queue where delay
matters. It is not the default: beside a CUBIC flow at a queue of one round trip it takes about two thirds of the
link, its first second overflows a short queue, and it was measured on simulated links only. It costs 536 octets a
path from the first packet sent and 72 octets instead of 32 for a packet in flight. `Info.delivery_rate` is the rate
it measured.

```zig
var config: quic.connection.Config = .{ .algorithm = .bbr, .marks = .l4s }; // .classic is the default
```

For a network whose queues mark the L4S way (RFC 9332: a CE mark from about a millisecond of waiting, not a drop
when the queue is full). Packets then leave as ECT(1), the reduction follows the share of packets that came marked,
and no more than a millisecond of the rate leaves at once. On the simulated link with a queue that marks whatever
waits, one flow keeps 95 % of the link with a packet queued on average, where the default's answer to a mark keeps
16 %. Only with BBR. A queue that marks the classic way is noticed within about ten round trips of waiting in it, and
its marks are then answered as the default answers them, so that the flows beside this one keep their share (RFC 9331
§4.3 requires that on the open Internet). Where the fair share of a flow is below half a megabit or so it is not
noticed, and this sender takes up to twice its share there. A path whose delay jumps by 10 ms by itself is taken for
such a queue as well.
All of it was measured on simulated links, none of it on a real queue (SPEC, *Marks the L4S way*).

## Statistics of a connection

```zig
const i = connection.info(); // a copy; call it where you drive the connection
if (i.rtt) |rtt| log.info("srtt {d} us, cwnd {d}, lost {d}", .{ rtt.smoothed / 1000, i.congestion_window, i.stats.packets_lost });
```

Times are nanoseconds, sizes octets, all of the path in use.

## Key log

To decrypt a capture, a client sets `Config.client_key_log`, a server `tlsserver.Config.key_log`; both are a
`tlsserver.KeyLog` whose `formatLine` makes the line of an `SSLKEYLOGFILE`. **It hands out the keys of the
connections**: nothing turns it on but the caller.

## Errors, and what closes a connection

- **Headers are not authenticated.** A `packet.Error` means "drop the packet". `packet.Walker`
  therefore returns no error: it ends and records `damaged`.
- **Frames and transport parameters are.** `frame.code(err)` and `transport_params.code(err)` give
  the transport error to close with.
- Reserved bits close the connection only once the packet was authenticated:
  `rules.checkReservedBits`.

## Reading a datagram

```zig
var walker = quic.packet.Walker.init(datagram, .{ .short_dcid_len = 8 });
while (walker.next()) |packet| switch (packet) {
    .initial => |p| {
        // Remove header protection at p.pn_offset and open the payload (quic-crypto), then:
        var frames = quic.frame.Iterator.init(payload);
        while (try frames.next()) |frame| {
            if (!quic.rules.allowed(frame, .initial, .client)) return error.ProtocolViolation;
            switch (frame) {
                .crypto => |c| try tls(c.offset, c.data),
                else => {},
            }
        }
    },
    else => {},
};
```

A complete program that also builds the packet: [`example/main.zig`](example/main.zig)
(`zig build run-example-quic`).

## Writing a packet in place

`Walker` and `parse` take the receive buffer itself, mutable: header protection and the payload come
off in place. `packet.writeLong` leaves the Length field two octets wide and `packet.setLength` patches it, so the
header's size does not depend on the payload's. `frame.writeStreamHeader` writes everything before
the data; `frame.maxStreamData(space, id, offset, explicit)` says how much data fits.

## Streams

A connection drives these itself; this is their use without one.

From [`example/main.zig`](example/main.zig), which builds and runs it:

```zig
var pool: quic.pool.Pool = .init(std.heap.page_allocator, .{});
defer pool.deinit();
var client: quic.streams.Streams = .init(&pool, .client, .{});
defer client.deinit();
var server: quic.streams.Streams = .init(&pool, .server, .{});
defer server.deinit();
// What each end's transport parameters say.
var from_client: quic.transport_params.Parameters = .{};
var from_server: quic.transport_params.Parameters = .{};
client.transportParameters(&from_client);
server.transportParameters(&from_server);
client.setPeerLimits(&from_server);
server.setPeerLimits(&from_client);

const id = try client.openStream(.bidi);
_ = try client.write(id, "GET /"); // copied; `writeBorrowed` does not copy
try client.finish(id);

// Times are nanoseconds on the connection's clock, `rtt` 0 while not measured.
const now: quic.Instant = 0;
const rtt: u64 = 0;
var payload: [1200]u8 = undefined;
const w = try client.writeFrames(&payload, now, rtt);
// The connection keeps `w.record` with the packet.

var frames = quic.frame.Iterator.init(payload[0..w.len]);
while (try frames.next()) |frame| {
    // A fault closes the connection.
    if (try server.onFrame(frame, frames.frameType())) |_| return error.Fault;
}
// Events have to be drained: a stream is freed, and the peer gets new ones, only then.
while (server.event()) |event| switch (event) {
    .stream_opened => |dir| while (try server.acceptStream(dir)) |_| {},
    .readable => |s| while (true) {
        const r = try server.peek(s); // no copy
        if (r.bytes.len == 0 and !r.fin) break;
        std.debug.print("stream {d}: {s}\n", .{ @backingInt(s), r.bytes });
        server.consume(s, r.bytes.len); // gives flow control back
        if (r.fin) break;
    },
    else => {},
};

// Once per record, when the packet is acknowledged; `onLost` when it is declared lost.
try client.onAcked(w.record);
while (client.event()) |_| {}
```

States, rules, faults and memory bounds: [`SPEC.md`](SPEC.md) § Streams.

## Loss recovery

```zig
var r: quic.recovery.Recovery(u64) = .init(.{ .side = .client, .seed = secret_random });
defer r.deinit(gpa);

// Something to send:
switch (r.mayTransmit(now)) {
    .octets => |n| {
        try r.reserve(gpa, .application, 1);
        const pn = try r.nextPacketNumber(.application);
        const ecn = r.ecnToSend();
        // ... build and seal at most n octets with number pn ...
        try r.packetSent(gpa, now, .application, .{ .number = pn, .size = size, .ack_eliciting = true, .ecn = ecn, .record = id });
        // ... only now hand it to the socket.
    },
    // What waits in a space with nothing in flight has a probe timer from now on.
    .congested, .paced => r.heldBack(now, .application),
}
// An ACK frame arrived. `handler` has onAcked, onLost and onDropped(space, packet, record).
_ = try r.ackReceived(gpa, now, .application, &ack, &handler);
// The one timer:
if (r.nextTimeout()) |t| if (t <= now) {
    const due = try r.handleTimeout(now, &handler);
    _ = due.probes; // so many ack-eliciting datagrams per space, whatever the window says
};
```

Report every packet, also one with nothing but an ACK, and in this order: reserve, number, seal, `packetSent`,
send. A number used for two packets is a nonce used twice with one key. `reserve` takes a count (a GSO batch), and
`packetSent` refuses any number but the next one (`WrongPacketNumber`). Ask `mayTransmit` only with something to send: a
refusal is how the controller learns that the window is in full use. `ProtocolViolation` from `ackReceived` closes
the connection. `seed` is 16 octets from a CSPRNG (`io.randomSecure`), fresh for every
connection, never derived from anything on the wire and not reused for tokens or reset keys; a peer that knows it can
acknowledge packets it has not seen. `r.probeTimeout()` is the PTO with `max_ack_delay`, for close, idle timeout and
key update.

A packet reported lost that is acknowledged after all is counted in what `ackReceived` returns (`spurious`), and
the handler hears nothing more of it. By default the window reduction such packets caused is taken back when all
of them arrived (`undone`), persistent congestion included, and the path's two thresholds rise so that the next one
that late is waited for: the packet threshold up to 128, the time threshold up to two round trips
(`Options.undo_spurious`, `Options.adapt_reordering`); a connection counts both in `Stats.packets_lost_spurious`
and `Stats.reductions_undone`. A packet that is truly lost with fewer sent after it than the packet threshold is then found
up to 7/8 of a round trip later than the RFC's constants would find it.

## Tests and tools

`scripts/modtest quic`; `QUIC_FUZZ=<runs>` for the fuzz driver; `QUIC_CONN_SEEDS=<n>` for more seeds of two
connections over the simulated networks. `zig build interop-quic` runs both sides against quic-go over UDP
(`tools/quicgo-peer`, needs Go and quic-go in the module cache). `tools/quicgo-vectors` rewrites
`src/quicgo_vectors.zig` (needs Go and quic-go in the module cache); `tools/ngtcp2-cubic` prints the
window curves of `src/cubic_vectors.zig` and `tools/ngtcp2-bbr` the states, windows and rates of
`src/bbr_vectors.zig` (both need a C compiler and an ngtcp2 checkout); `tools/bench.zig` is
`zig build bench-quic`.

Provenance: written from RFC 8999, 9000, 9001, 9002, 9221, 9368, 9369, 9406 and 9438, except the BBR controller:
`src/congestion_bbr.zig` and `src/delivery_rate.zig` are source ported from ngtcp2 (MIT; its generator is PCG, MIT),
whose notices [`NOTICE`](NOTICE) reproduces and which must stay with the module. quic-go and ngtcp2 wrote the test
vectors, and ngtcp2 and quinn-proto are the named references.
