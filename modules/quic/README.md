# quic

QUIC ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)) on the wire: everything that turns octets
into values and back. Version 1 and version 2 ([RFC 9369](https://www.rfc-editor.org/rfc/rfc9369)).

**Status: codecs and streams.** No connection and no I/O. Loss recovery, the connection and an
endpoint are to be built on top; packet protection is the sibling `quic-crypto`.

| Part | What it gives |
|---|---|
| `quic.packet` | long, short, Retry and Version Negotiation headers, the walk over a coalesced datagram, unknown versions by the invariants of RFC 8999; writers for a packet built in place |
| `quic.frame` | every frame of RFC 9000 §19: `parse`, `Frame.write`, `Frame.encodedLen`, ACK ranges without a list, header-only writers for STREAM and CRYPTO, `maxStreamData` / `maxCryptoData` |
| `quic.rules` | which frame may stand in which packet type and from which side; ack-eliciting, probing, in flight |
| `quic.transport_params` | the TLS extension of §18, with `version_information` and `grease_quic_bit` |
| `quic.varint`, `quic.packet_number` | §16, §17.1 and appendix A |
| `quic.streams` | the streams of one connection: states, reassembly, send buffer, flow control, limits, priorities (RFC 9218), events |
| `quic.recv_buffer`, `quic.send_buffer`, `quic.flow`, `quic.pool` | the parts of the stream layer; `recv_buffer` also serves CRYPTO data |
| `StreamId`, `Side`, `Dir`, `Ecn`, `Cid`, `TransportError`, `Instant`, `Address` | the shared types |

The codecs allocate nothing; the streams allocate through the pool and return `OutOfMemory`. Nothing panics on input: any octets give a value or an error. Parsed values
borrow from the input.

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

## Tests and tools

`scripts/modtest quic`; `QUIC_FUZZ=<runs>` for the fuzz driver. `tools/quicgo-vectors` rewrites
`src/quicgo_vectors.zig` (needs Go and quic-go in the module cache); `tools/bench.zig` is
`zig build bench-quic`.

Provenance: written from RFC 8999, 9000, 9001, 9221, 9368 and 9369; no third-party source ported.
quic-go wrote the test vectors and ngtcp2 and quinn-proto are the named references, see
[`NOTICE`](NOTICE).
