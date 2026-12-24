# http3

**HTTP/3** (RFC 9114) for a server or a client, over any QUIC transport that meets a compile-time
contract, so that the transport can be replaced (our own `quic`, or one in the kernel) without the HTTP
part noticing. No I/O and no clock of its own.

- `Session(T)`: control and QPACK streams, frames, field sections, SETTINGS, GOAWAY, priorities
  (RFC 9218), and bounds on what a peer can cost (`Limits`).
- `ServerConnection(T)`: the server side of a connection for the handlers of `http`
  (`fn (*Request, *ResponseWriter) anyerror!void`), the same ones that serve HTTP/1.1 and HTTP/2:
  streamed bodies both ways, trailers, responses that stay open for pushes, back pressure, clocks,
  draining. No sockets: whoever owns the connection calls `drive`.
- `transport.assertTransport(T)`: a compile error that names what `T` lacks or has wrong.
  `transport.contractError(T)` gives the same message as a value.
- `transport.Caps`, `Event`, `Closed`, `Readable`, `Priority`, the error sets; `transport.fitCode` for
  error codes of 32 bits.
- **Platform:** any. **Concurrency:** one owner per connection; handlers on tasks of their own.

## A server

```zig
var server: http3.ServerConnection(Transport) = undefined;
try server.init(gpa, .{
    .handler = hello, // as for http.Server
    .dispatcher = pool, // http.mux.Dispatcher: runs handlers on other tasks
    .wake = wake, // a handler left something while the owner slept
    .wake_ctx = &event_descriptor,
});
defer server.deinit();

while (true) switch (server.drive(&conn, now())) {
    .again => {}, // more to do: others first
    .wait => if (!server.wanted()) sleepUntil(server.nextDeadline()), // or input, or a wake
    .done => break,
};
```

What a driver has to do is a list in [`SPEC.md`](SPEC.md) ("The server"); every bound and clock is a field
of `server.Options`. A complete program with a transport of its own:
[`example/main.zig`](example/main.zig) (`zig build run-example-http3`).

## A session

```zig
var session: http3.Session(Transport) = .init(gpa, .server, .{});
defer session.deinit();

// One turn; repeat until `event` gives null right after `next` did, then wait until
// `session.nextDeadline(now)`.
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

The head of [`src/session.zig`](src/session.zig) says what each event means; the client of the example is
a session. The rules a transport follows are at the head of [`src/transport.zig`](src/transport.zig).

## Not provided

A listener or a client on top of a session, an adapter for a connection of `quic`, server push, extended
CONNECT, HTTP datagrams: see the backlog in [`SPEC.md`](SPEC.md).

## Verification

`scripts/modtest http3`; `HTTP3_FUZZ=10000 scripts/modtest http3 -Doptimize=ReleaseSafe` for the fuzz
driver (harnesses `http3-toy`, `http3-session`, `http3-server`).

Provenance: original work, written from RFC 9114 and RFC 9000, and for the kernel's manners from the public
description of its socket interface; no source of it was read. The test vectors in
`src/testdata/` are octets written by quic-go (MIT).
