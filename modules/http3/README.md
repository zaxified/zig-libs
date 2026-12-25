# http3

**HTTP/3** (RFC 9114): a server whose handlers are those of `http`, so that one program answers HTTP/1.1, HTTP/2
and HTTP/3; and below it the protocol itself, for a server or a client, over any QUIC transport that meets a
compile-time contract, so that the transport can be replaced (our own `quic`, or one in the kernel) without the
HTTP part noticing.

- `Server`: a UDP port, the threads of the connections, a pool of threads for the handlers, 0-RTT, a graceful stop.
  `altSvc` tells clients of the other two protocols where it is.
- `ServerConnection(T)`: the server side of one connection for the handlers of `http`
  (`fn (*Request, *ResponseWriter) anyerror!void`): streamed bodies both ways, trailers, interim answers, responses
  that stay open for pushes, back pressure, clocks, draining. No sockets: whoever owns the connection calls `drive`.
- `Session(T)`: control and QPACK streams, frames, field sections, SETTINGS, GOAWAY, priorities (RFC 9218), and bounds
  on what a peer can cost (`Limits`). No I/O and no clock of its own.
- `transport.assertTransport(T)`: a compile error that names what `T` lacks or has wrong.
- **Platform:** any; `Server` is Linux only. **Concurrency:** `Server.stop`, `stats` and `address` from any thread;
  below it one owner per connection, and handlers on tasks of their own.

## A server

One handler over all three protocols, at one port number:

```zig
const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const tlsserver = @import("tlsserver");

fn hello(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    try rw.setHeader("content-type", "text/plain");
    try rw.writer().print("{s} {s} over {t}\n", .{ req.method_token, req.path, req.protocol });
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 4) return error.Usage; // port chain.pem key.pem
    const port = try std.fmt.parseInt(u16, args[1], 10);
    const chain = try std.Io.Dir.cwd().readFileAlloc(io, args[2], init.arena.allocator(), .limited(1 << 20));
    const key = try std.Io.Dir.cwd().readFileAlloc(io, args[3], init.arena.allocator(), .limited(1 << 20));
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(gpa, chain, key);
    defer pair.deinit(gpa);
    const certificate = pair.certifiedKey();
    // One configuration for both; each server brings its own random numbers and, for HTTP/3, its ALPN name.
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined,
    };

    // UDP: HTTP/3, on threads of its own.
    var quick: http3.Server = undefined;
    try quick.init(gpa, io, .{
        .http = .{ .handler = hello },
        .tls = &tls,
        .address = try .parse("0.0.0.0", port),
    });
    defer quick.deinit();
    try quick.start();

    // TCP: HTTP/1.1 and HTTP/2, which tell their clients about the other one.
    var buf: [http3.alt_svc_len]u8 = undefined;
    var classic: http.Server = .init(io, gpa, .{
        .handler = hello,
        .addr = "0.0.0.0",
        .port = port,
        .tls = .{ .config = &tls },
        .alt_svc = http3.altSvc(&buf, port, 86400),
    });
    defer classic.deinit();
    try classic.bind();
    try classic.serve();
}
```

`zig build run-example-http3 -- 4433 chain.pem key.pem` runs it, and a client with HTTP/3 finds it by itself after
its first request over TCP. `Server.stop` (any thread, a signal handler) ends it gracefully and `wait` waits for that.

**What a handler costs.** Handlers run on a pool of 32 threads (`handlers`), at most 8 for one connection; 1024 more
requests wait for a thread, and what comes then is rejected in a way that lets the client send it again. A handler has its
thread until it returns, also while it waits for a slow client. **An event stream that a handler writes itself
therefore holds one of the 32 for as long as its client stays:** with many of them, either leave the answer open
(below), or bring your own scheduler (`http.dispatcher`, an `http.mux.Dispatcher`: a larger pool, or fibers).

**An answer without a thread.** The handler begins it and calls `rw.detach()`; `http.on_detached` then hands out a
`Detached`, through which anybody pushes:

```zig
fn events(req: *Request, rw: *ResponseWriter) !void {
    var stream: http.sse.EventStream = try .start(rw);
    try stream.send(.{ .retry = 3000, .data = null }); // only an answer that has begun stays open
    try app.expect(http3.connectionOf(req).?, req.stream_id.?, topicOf(req)); // whose it is
    rw.detach();
}

fn onDetached(ctx: ?*anyopaque, d: http.mux.Detached, event: http3.server.DetachedEvent) void {
    // `d.ptr` is what `connectionOf` gave. Take the lock under which you push: after `.gone` nothing may
    // be pushed any more, for the connection may be freed as soon as this returns.
}
```

**0-RTT** is off. With `.early_data = .{}` (and `tls.tickets`) a client that comes back may send requests in its first
flight, which anybody who recorded them can send again: GET, HEAD, OPTIONS, TRACE and QUERY are served and marked
(`Request.early_data`), others get 425 and come again after the handshake. The server itself remembers used
tickets for this process; servers that share ticket keys need a common `early_data.replay`.

Every bound and clock is a field of `serve.Options` or `server.Options`; [`SPEC.md`](SPEC.md) ("The whole server") has the
threads, who frees what, and what one client can take from the others.

## A server over your own transport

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

What a driver has to do is a list in [`SPEC.md`](SPEC.md) ("The server"). A complete program:
[`example/own_transport.zig`](example/own_transport.zig).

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

A client on top of a session, server push, extended CONNECT, HTTP datagrams, several addresses for one `Server` (use
several, which may share a dispatcher): see the backlog in [`SPEC.md`](SPEC.md).

## Verification

`scripts/modtest http3`; `HTTP3_FUZZ=10000 scripts/modtest http3 -Doptimize=ReleaseSafe` for the fuzz
driver (harnesses `http3-toy`, `http3-session`, `http3-server`); `zig build interop-http3` for clients of others
(quic-go, ngtcp2 with nghttp3; [`tools/interop.zig`](tools/interop.zig) says what it needs).

Provenance: original work, written from RFC 9114 and RFC 9000, and for the kernel's manners from the public
description of its socket interface; no source of it was read. The test vectors in
`src/testdata/` are octets written by quic-go (MIT).
