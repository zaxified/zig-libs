# http3

**HTTP/3** (RFC 9114) for a server or a client, over any QUIC transport that meets a compile-time
contract, so that the transport can be replaced (our own `quic`, or one in the kernel) without the HTTP
part noticing. No I/O and no clock of its own.

- `Session(T)`: control and QPACK streams, frames, field sections, SETTINGS, GOAWAY, priorities
  (RFC 9218), and bounds on what a peer can cost (`Limits`).
- `transport.assertTransport(T)`: a compile error that names what `T` lacks or has wrong.
  `transport.contractError(T)` gives the same message as a value.
- `transport.Caps`, `Event`, `Closed`, `Readable`, `Priority`, the error sets; `transport.fitCode` for
  error codes of 32 bits.
- **Platform:** any. **Concurrency:** one owner per connection.

## Use

```zig
var session: http3.Session(Transport) = .init(gpa, .server, .{});
defer session.deinit();

// One turn; repeat until neither loop has anything, then wait until `session.nextDeadline(now)`.
while (conn.event()) |e| session.handle(&conn, e, now);
while (session.next(&conn, now)) |event| switch (event) {
    .head => |request| {
        var fields = request.fields;
        defer fields.deinit(gpa);
        try session.sendHead(&conn, request.id, &.{.{ .name = ":status", .value = "200" }}, false, now);
        _ = try session.sendData(&conn, request.id, "hello\n", true, now);
    },
    else => {},
};
```

The head of [`src/session.zig`](src/session.zig) says what each event means. A complete program with a
transport of its own: [`example/main.zig`](example/main.zig) (`zig build run-example-http3`). The rules
a transport follows are at the head of [`src/transport.zig`](src/transport.zig).

## Not provided

A server or client that calls handlers, an adapter for a connection of `quic`, server push, extended
CONNECT, HTTP datagrams: see the backlog in [`SPEC.md`](SPEC.md).

## Verification

`scripts/modtest http3`; `HTTP3_FUZZ=10000 scripts/modtest http3 -Doptimize=ReleaseSafe` for the fuzz
driver (harnesses `http3-toy`, `http3-session`).

Provenance: original work, written from RFC 9114 and RFC 9000, and for the kernel's manners from the public
description of its socket interface; no source of it was read. The test vectors in
`src/testdata/` are octets written by quic-go (MIT).
