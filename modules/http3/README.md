# http3

**HTTP/3** (RFC 9114): a client behind `http.Client`, which finds out by itself who has HTTP/3 and falls back to
TCP; a server whose handlers are those of `http`, so that one program answers HTTP/1.1, HTTP/2 and HTTP/3; and below
both the protocol itself, for a server or a client, over any QUIC transport that meets a
compile-time contract, so that the transport can be replaced (our own `quic`, or one in the kernel) without the
HTTP part noticing.

- `Client`: a round tripper for `http.Client`. One connection for each origin, bodies streamed both ways, session
  tickets, 0-RTT when asked for, discovery by `Alt-Svc` and, when given a resolver, by DNS, TCP as the way back.
- `Server`: a UDP port, the threads of the connections, a pool of threads for the handlers, 0-RTT, a graceful stop.
  `altSvc` tells clients of the other two protocols where it is.
- `ServerConnection(T)`: the server side of one connection for the handlers of `http`
  (`fn (*Request, *ResponseWriter) anyerror!void`): streamed bodies both ways, trailers, interim answers, responses
  that stay open for pushes, back pressure, clocks, draining. No sockets: whoever owns the connection calls `drive`.
- `Session(T)`: control and QPACK streams, frames, field sections, SETTINGS, GOAWAY, priorities (RFC 9218), and bounds
  on what a peer can cost (`Limits`). No I/O and no clock of its own.
- `transport.assertTransport(T)`: a compile error that names what `T` lacks or has wrong.
- **Platform:** any; `Client` and `Server` are Linux only. **Concurrency:** a `Client` is for any number of threads;
  `Server.stop`, `stats` and `address` from any thread;
  below it one owner per connection, and handlers on tasks of their own.

## A client

```zig
const std = @import("std");
const http = @import("http");
const http3 = @import("http3");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.Usage;

    // TCP: the first request to a server, and whatever does not come about over HTTP/3.
    var tcp: http.Client = .init(init.io, init.gpa, .{ .http2 = .alpn() });
    defer tcp.deinit();
    // UDP: to servers that have said that they have HTTP/3.
    var h3: http3.Client = undefined;
    try h3.init(init.gpa, init.io, .{ .mode = .{ .discover = &tcp } });
    defer h3.deinit();
    // The one to ask: redirects, cookies, retries and time limits are its own, whatever is below.
    var client: http.Client = .init(init.io, init.gpa, .{ .round_tripper = h3.roundTripper() });
    defer client.deinit();

    for (0..2) |_| {
        var res = try client.request(.get, args[1], .{});
        defer res.deinit();
        const body = try res.readAllAlloc(init.gpa, 16 << 20);
        defer init.gpa.free(body);
        std.debug.print("{d} over {t}, {d} octets\n", .{ res.status, res.proto(), body.len });
    }
}
```

`zig build run-example-http3 -- https://…` runs it. The first line says `http2`, the second `http3` if the server has
offered it. (In a Debug build the check of a certificate chain can take 400 ms, more than the request waits for
HTTP/3: then it is a later one.) There is nothing else to call: `client` is an ordinary `http.Client`, for any number of threads.

- **Which options are whose.** Redirects, cookies, interceptors, retries, `decompress`, `redirect_filter`,
  `connect_timeout_ms` and `total_timeout_ms` are set at the outer client (`client`); trust and client certificates over
  UDP at `http3.Client` (`tls`); what goes over TCP follows the options of `tcp`, its time limits, trust and proxy included.
  `tcp` may have neither a round tripper nor a cookie jar. The `User-Agent` is the outer client's over HTTP/3 and that of
  `tcp` over TCP: set both.
- **HTTP/3 or nothing:** `.mode = .http3_only`, without a `tcp`. `http://` is then `error.UnsupportedScheme`, and a URL that
  a proxy applies to is `error.BadProxy`: it is never fetched past the proxy.
- **Falling back.** A connection that is not there after `discovery.fallback_ms` (300) sends its request over TCP, and the
  origin is asked over TCP for 5 minutes, or until the late connection comes after all. A request that was sent is not sent
  again over TCP, unless the server says 421 (below). One that went early (0-RTT) counts as sent when the handshake is
  done: until then it falls back like any other, and may then arrive twice. While `connections` allows no new one, a
  request falls back in the same time, and the origin keeps its HTTP/3.
- **TCP beside HTTP/3.** A new connection of HTTP/3 is alone for `discovery.race_ms` (100). Then a connection over TCP is
  made ready beside it (`http.Client.warm` of `tcp`, on a task), and the request goes over whichever stands first: where UDP
  is blocked that is TCP, about 200 ms sooner than `fallback_ms` alone would have it there, and from then on as after a
  fallback. When HTTP/3 stands first, what TCP had begun is given up; a connection over TCP that was ready by then stays in
  the pool of `tcp`. So a server whose HTTP/3 handshake takes longer than 100 ms sees the start of a TCP connection that
  is not used. That is the time for a server the client has not had a connection to. For one it has (in this process,
  from the same network), the time is one and a half of the round trip that connection measured and 10 ms: on a fast
  path TCP begins sooner when a packet is lost, and a slow one is spared the TCP connection that is thrown away.
  `race_ms = 0` (or a time no less than `fallback_ms`) turns it off; it is off for a request with
  `RequestOptions.addresses`, with `inline_blocking` in either `http.Client`, and when `tcp` has no pool.
- **A connection with no stream left.** When requests have waited 100 ms (`connections.more_after_ms`) behind a
  connection whose streams are all in use (long answers, tunnels: the server's limit of requests at once), the client
  makes a second connection to the same server, and both take requests (`Stats.connections_beside` counts them).
  `connections.per_server` (2) is how many may do so; RFC 9114 section 3.3 would rather have one (a SHOULD NOT), and
  `per_server = 1` keeps to that. A request that still has no stream after `discovery.full_ms` (1 s) goes over TCP;
  the origin keeps its HTTP/3, and the next request tries the connections again. `full_ms = 0`: it waits as long as
  the request may take, and so it does with `http3_only`.
- **The addresses are looked up once.** What HTTP/3 looked up for the origin's own name, or the question to the DNS beside
  its HTTPS record, is handed to `tcp` when a request goes there (`RequestOptions.address_hint`: no pin, only a lookup
  saved). Not those of an alternative under another name.
- **What is repeated.** Only a request of which the server says that it did not begin with it (once, if the body is in
  memory), an early one that it wants after the handshake (425), and one that an alternative refuses to answer for (421).
  When the server does not begin with it a second time either, it goes over TCP, and the origin is asked there for a while
  as above; so too the next requests when a body that is streamed was not begun with, which itself fails.
  When a connection breaks, a request on it whose answer had not begun is made again, once, if it may be made twice:
  GET, HEAD, PUT, DELETE and the other idempotent methods, or any method with an `Idempotency-Key` header
  (`http.Method.isRepeatable`, the rule `http.Client` has over TCP), with a body that is in memory. The others fail
  (`error.ConnectionClosed`): the server may have done what they ask, and whether to ask again is the caller's to
  say. If the connection had not answered any request, the repeat and the next requests go over TCP for a while. So
  they do after a 421.
- **A change of network** (from Wi-Fi to a cable): `Client.move(null)` takes the HTTP/3 connections, and the requests under way on
  them, to another socket. With `connections.watch_network = true` the client hears of the change from the system and does it by
  itself (Linux, no privilege needed); without it, word has to come from the application, which calls `move`, or
  `moveIfChanged` when it knows only that something may have changed. A connection that cannot move (its server forbids it) ends
  what it has and takes no more requests: the next one has a new connection. If the network it was on is gone, what it had
  fails after `connections.left_behind_ms` (3 s) and not after `silence_ms`. If its server still answers, it goes on
  through the moves after that one too (up to four such sockets are kept for each worker thread; at a fifth, who is on
  it is closed). After `move(address)` the client stays on that address until `move(null)`.
- **A response must be closed** (`res.deinit()`), or it holds up to 6 MiB of a window that its connection's others share.
  One that is closed before its end stops the server, and the connection goes on.
- **0-RTT** (`tls.early_data`) is off, because whoever records such a request can send it again. When on, only safe
  methods without a body go early, to servers visited before; `RequestOptions.no_early_data` of `http` takes one request
  out (`http.ProxyHandler` sets it on all of its own).
- **Trust for tests:** `.tls = .{ .trust = .self_signed }`.
- **Many new connections to many servers** (a crawler, a proxy): `tls.chain_threads` names threads that check each
  server's certificate chain in place of the workers, which go on with their other connections meanwhile. 0, the
  default: the worker checks. What is trusted is the same either way.
- The addresses of a name are tried 250 ms apart, IPv6 and IPv4 in turn. The one that answered last goes first at the next connections, for ten
  minutes, unless it fails, turns out to be of no use, or the machine sends from another address (it is in another network). So a server whose
  IPv6 address is dead costs those 250 ms once in ten minutes, and 0-RTT works there, too. An address where the network says that
  nobody is there (ICMP "unreachable": a closed port of a live host, no route) costs a round trip: the next one is tried when the
  report comes, and with no other the request fails with `ConnectFailed` then. A firewall that drops says nothing, and a host that is
  down on your own network is reported after seconds. `connections.attempt_delay_ms` changes the 250 ms.
- `RequestOptions.addresses` holds over HTTP/3 and over TCP, and an offer of the server that leads elsewhere is not followed. Requests with the same
  list share a connection; give the same one again rather than a new one each time. Whether HTTP/3 works is remembered for each list
  apart: one where nobody answers over UDP costs its first request `fallback_ms`, goes over TCP for `broken_ms`, and takes HTTP/3
  from nobody else. A new such list each time costs `fallback_ms` each time.
- `RequestOptions.interim` is told of 103 (Early Hints) and the like while the request waits, as over TCP.
- `move(null)` after the machine's network has changed (it returns how many moved and stayed): HTTP/3 connections go on from a new socket, requests under way
  with them. `moveIfChanged()` does the same only if the machine would now send to one of its servers from another address, or
  through another interface or router, or had no way there at the call before; so it may be called at every hint, and
  `connections.watch_network` calls it when the system's addresses or routes change.
- `learn` takes an `Alt-Svc` value that was kept from the last run; `stats` counts connections, fallbacks and repeats.

### Asking the DNS

By default the first request to an origin goes over TCP, and its answer says whether there is HTTP/3. The DNS may know it before
(HTTPS records, RFC 9460). The client asks when it is given a function for it; with the module `dns`:

```zig
const Records = struct {
    gpa: std.mem.Allocator,
    options: dns.Resolver.Options = .{},

    fn ask(ctx: ?*anyopaque, io: std.Io, name: []const u8, answer: *http3.client.HttpsAnswer) error{ Canceled, Failed }!void {
        const r: *Records = @ptrCast(@alignCast(ctx.?));
        var resolver: dns.Resolver = .init(io, r.gpa, r.options);
        defer resolver.deinit();
        var reply = resolver.query(name, .https) catch |err| return if (err == error.Canceled) error.Canceled else error.Failed;
        defer reply.deinit();
        if (dns.Resolver.serverFailed(reply.rcode())) return error.Failed;
        for (reply.answers) |x| if (x.class == .in and x.ty == .https) answer.add(x.name, x.ttl, x.data.unknown);
    }
};

var records: Records = .{ .gpa = gpa };
try h3.init(gpa, io, .{
    .mode = .{ .discover = &tcp },
    .discovery = .{ .https_records = .{ .ctx = &records, .ask = Records.ask } },
});
```

- **What it costs.** The first request to an origin waits for the record while its addresses are looked up, and then for a
  fifth of that time more, at least 5 ms and at most 50 (`wait_ms`). So an answer that never comes, or says that there is no HTTP/3, costs that request at most 50 ms,
  and never more than `fallback_ms` in all. The addresses that were looked up beside the record are where TCP goes, without a second lookup; when the record is there
  first, the request waits for them as it would have waited for the record (at most `wait_ms`), and after that TCP looks them up for itself. With `wait_ms = 0` it waits for the addresses
  alone. Later requests do not wait: what the DNS said is remembered, "nothing" too, and asked for anew on the side.
- **An answer is not trusted.** The server it names has to show the certificate of the origin, and `redirect_filter` of the
  request is asked about it. What a forged one can do: SPEC.md, "Discovery by DNS".
- The function runs on a task of its own, for several origins at once, and **has to end when it is canceled**: `deinit` waits
  for it.
- For a client in front with `inline_blocking`, which starts no tasks, the DNS is not asked.

Every bound and clock is a field of `client.Options`; [`SPEC.md`](SPEC.md) ("The client") has the threads and what one
server can cost.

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

**One client address** (an IPv4 address or an IPv6 /64, at any port) has a share of both, so that a host alone does not
take the server from the others: `handlers.per_address`, 24 of the 32 threads, counted over all its connections, and
`connections.per_address`, a quarter of `connections.max` at each worker. A request above the first is rejected like
one the pool has no room for (`stats().rejected_address`); a client above the second is refused, or closed with
H3_EXCESSIVE_LOAD at the end of its handshake (`stats().refused_address`). **Behind a proxy of your own, and in a load
test from one machine, every client is that one address: set both to 0 there**, or to what the proxy needs. The shares
stop one host, not many: an attacker with a few addresses is met by `admission`, the rates below and `max_memory`.

**An answer without a thread.** The handler begins it and calls `rw.detach()`; `http.on_detached` then hands out a
`Detached`, through which anybody pushes:

```zig
fn events(req: *Request, rw: *ResponseWriter) !void {
    var stream: http.sse.EventStream = try .start(rw);
    try stream.send(.{ .retry = 3000, .data = null }); // only an answer that has begun stays open
    try app.expect(http3.connectionOf(req).?, req.stream_id.?, topicOf(req)); // whose it is
    rw.detach();
}

fn onDetached(ctx: ?*anyopaque, d: http.mux.Detached, event: http.mux.DetachedEvent) void {
    // `d.ptr` is what `connectionOf` gave. Take the lock under which you push: after `.gone` nothing may
    // be pushed any more, for the connection may be freed as soon as this returns.
}
```

A push that said `error.WouldBlock` is answered by `.room` once there is room for as much again, so nothing has to be
tried blindly. `flush` what was pushed before it: a refusal wakes nobody. A push that can never fit says `Overloaded`.

**WebSockets** (RFC 9220) are off. With `.http = .{ .websocket = true, … }` the handler of HTTP/1.1 takes them here too
(`websocket.accept` of the module `websocket`, whose README has one program for all three protocols), and
`websocket.connect` opens one through an `http.Client` with this module's client in it. Each holds one of the threads
above, of which a connection may have 8.

**Other protocols of extended CONNECT** (RFC 9220) are named: `.http = .{ .connect_protocols = &.{"chat"}, … }`. The
handler finds the name in `req.connect_protocol`, accepts with `try rw.upgrade("chat")` and has both directions of the
stream from `req.upgraded(rw).?`; a protocol that is not named gets 501. A client asks by
`.upgrade = .{ .protocol = "chat" }` of `http.Client`. Over HTTP/2 the server
takes `websocket` only, so a client that falls back to TCP gets 501 for another name.

**HTTP datagrams** (RFC 9297) of such a request are asked for on each side: `.http = .{ .datagrams = .{}, … }` in the
server's options, `.datagrams = .{}` in the client's. A handler takes them with `server.datagrams(req)`, the caller of the
client with `client.datagrams(&response)`; both give null when this side did not ask or the request has none:

```zig
const d = server.datagrams(req) orelse return; // after `rw.upgrade`
var buf: [1500]u8 = undefined;
while (true) {
    const payload = (d.receive(&buf) catch |err| switch (err) {
        error.BufferTooSmall => continue, // that one is gone, the next may fit
        else => return err,
    }) orelse break;
    d.send(payload) catch |err| switch (err) {
        error.QueueFull, error.TooLarge => {}, // lost, as a datagram may be
        else => return err,
    };
}
```

A datagram is in one packet or not sent (`maxSize`), may be lost, and is dropped, oldest first, when the reader is slow;
`send` says `Unsupported` when the peer takes none. Where there are none, the same payloads go over the request's stream
in capsules (`http3.capsule.writeDatagram`, `nextDatagram`), which both ends have to agree on; `capsule-protocol: ?1`
is the header that says so. WebSockets have no datagrams.

What was sent before a side ended its part of the request arrives before the end, as far as the path keeps the order:
UDP may not, and a datagram behind the end of its stream is dropped. One that is at the server *ahead* of its request
(another packet carried it) waits for the head, half a second at the most, 4 of a connection at once
(`datagrams.ahead`, `ahead_wait_ms`; 0 drops them). After a reset what waits may be dropped. `receive` ends with the
peer's end, the connection, or a cancel of the task; the peer's end is seen only when the stream's octets have been
read or fit the window. `send` saying `Unsupported` at a server may also mean that the client's SETTINGS are not there
yet.

With a time, and without a thread in between:

```zig
// A tunnel with something to do when its peer is silent.
const payload = d.receiveBy(&buf, 15_000) catch |err| switch (err) {
    error.Timeout => return keepAlive(),
    else => return err,
};
// A sender that would rather be slowed down than lose: waits for room where `send` says `QueueFull`.
try d.sendBy(bytes, 200);

// Each datagram straight to where it goes, on the task that drives the connection.
fn toSocket(ctx: ?*anyopaque, payload: []const u8) void {
    const socket: *Socket = @ptrCast(@alignCast(ctx.?));
    socket.sendNoWait(payload); // quick, and nothing of `d`, the request or the connection: its lock is held
}
d.listen(.{ .ctx = &socket, .call = toSocket });
defer d.listen(null); // before `socket` goes, and before the handler returns
```

A tunnel lasts as long as its handler: a handler that listens still stays until the tunnel is over (it reads the other
direction, or waits for the stream's end).

**0-RTT** is off. With `.early_data = .{}` (and `tls.tickets`) a client that comes back may send requests in its first
flight, which anybody who recorded them can send again: GET, HEAD, OPTIONS, TRACE and QUERY are served and marked
(`Request.early_data`), others get 425 and come again after the handshake. The server itself remembers used
tickets for this process; servers that share ticket keys need a common `early_data.replay`.

**With datagrams** one client can make the server hold, besides what follows, 1 MiB of datagrams nobody has read for
each connection (`datagrams.connection_octets`; the oldest go), 4 of a request that waits for a handler, and 4 (16 KiB
at the most) that came ahead of their requests, for half a second. A client holds
up to `datagrams.octets` (64 KiB) for each such request it has open.

**What one client can make the server hold** of request bodies nobody has read: `connections.max_connection_window`
(16 MiB) in the transport, plus `http.max_unread` (1 MiB), at once and for all its requests together. Each request
begins with an equal share of seven eighths of the first, divided by `http.limits.max_streams_bidi` (143 KiB, at most
256 KiB), so uploads that wait for a handler never keep out those that have one. For less memory for each connection
lower `max_connection_window` or the number of streams; small shares cost large uploads round trips at their beginning.

**What all of them together can** is `connections.max_memory`, octets for each worker: by default 1 GiB divided by the workers, and 64 MiB at least
(0: no bound, and then it is 5 MiB of answers and 16 MiB of requests for each of `max` connections, which no machine has). With four workers or more the default has
room for fewer idle connections than `max`, some 2,300 for each 64 MiB: say more if you want them all. Under it large answers
get slower first, then new clients are refused, and a client that has many requests wait gets the newest of them rejected with H3_REQUEST_REJECTED,
which it may send again. Only when it is passed all the same are connections closed: those with most request octets that no handler has read.
Give it tens of MiB: with 1 to 4 MiB also one honest client gets requests rejected. Many clients that send at once can pass it for a moment (SPEC, "What is not promised").

A client may have eight unidirectional streams open at once (`connections.max_streams_uni`, at least 3): HTTP/3
needs three, and RFC 9114 section 6.2 asks for room beside them for streams of types a server does not know.

Every bound and clock is a field of `serve.Options` or `server.Options`; [`SPEC.md`](SPEC.md) ("The whole server") has the
threads, who frees what, and what one client can take from the others.

`stats` may be asked from any thread. Beside connections and requests (`rejected`, and among them `rejected_address`; `refused_address`) it has the figures of the transport (`stats().transport`), summed over the
workers and growing for as long as the server lives: packets and octets both ways, `lost`, `handshakes`,
`handshakes_done`, `handshakes_refused`, `retries`, `resets`, `unsaid` and `unsaid_address` (stateless resets, refusals and Version Negotiations left out by their rate, and those among them that one client address asked for above its quarter of it), `no_room` (arrivals left unanswered because `connections.max` or another bound was full), `kernel_drops`
(lost to a socket buffer that was too small), and with `max_memory` `memory_held` (now, as each worker saw it in its last turn: a quiet one shows what a handler allocated since only when something wakes it), `memory_refused`, `memory_closed`. `http3.Client.stats().transport` has the client's side: packets and octets both ways, `lost` and `kernel_drops`.

**Addresses that are forged.** UDP lets anybody write somebody else's address on a datagram. `address_check` says how the server meets that:

| `address_check` | A new client | An address that is not proved gets |
|---|---|---|
| `.{}` | is asked for a proof (Retry) from 1000 handshakes under way at its worker on | at most 3 times what came from it (RFC 9000) |
| `.{ .retry_from = 0, .unproved_factor = 1 }` | is always asked: one round trip more | never more than came from it, also after a change of address |

`server.setAddressCheck(…)` changes it while the server runs, from any thread. A high `retry_from` does not turn the question off: from 2000 on everybody is asked,
and from 4000 on nobody new is answered. `stats().transport` shows `unproved_octets_received` and `unproved_octets_sent`, counted as the limit counts (with a factor below 3
headers too), so the second is never more than the factor times the first, `retries` (asked) and `retry_handshakes` (came back).
`address_check.retries_per_second` (100,000 for each worker, more than it gets done) is how many Retry packets go out: lower it where a flood of forged first packets
should not have a worker's time or that many answers; a client that finds none left sends its first packet again. `setAddressCheck` takes all three members: one left out is its default.

**A client that comes back** brings the token of its last visit and is not asked again, but the token proves nothing: whoever saw it can show it for a day. So a first
flight of more than three datagrams (a long certificate chain, post-quantum keys) costs it a round trip. With `remembered_tokens = 100_000` (2 MiB, one table for all workers;
0 by default) the server remembers which tokens were shown, and the first use of each proves where its client is: nothing waits, and `Admission.Client.proved` is true for it.
It proves the host (the IPv4 address or the IPv6 /64, at any port), in this process, until a restart; `stats().transport.fresh_tokens` counts them beside `token_handshakes`.
What it proves is a day old: a client that was at an address, kept a token unused and has left can have the server send there without the limit, once for each token. So the
"never more than came from it" of the table above holds with `remembered_tokens = 0` only.
With `remembered_tokens_file = .{ .name = "tokens" }` (and `.dir`, a directory of the server's own; needs `host_key`) the table is a file instead: a token of before a
restart proves its client's address after it, once, and the server processes of one host that name the same file and key have one table. It holds until the machine reboots.

**Other switches of the transport:** `connections.migration = false` where something in front spreads datagrams by address (a client that goes to another network connects anew),
`engine.user.gso = false` for a network driver that is bad at batches.

**A connection without a request.** `connections.idle_timeout_ms` is silence of the transport, and a client that sends PINGs is not silent. `http.request_idle_timeout`
(nanoseconds, 0: off) ends a connection that has had no request for so long whatever else comes, with the two GOAWAYs of a stop. An open event stream or WebSocket is a request.

**A client that is slow on purpose.** By default one octet a minute keeps a body or an answer going. `http.limits.body_rate` and `http.write_rate` (octets a second, 0: off) make a
window out of `http.limits.body_timeout` and `http.write_timeout`: a body that brought less than that while somebody waited for it, or an answer of which the client acknowledged less than that and not
even what there was at first, loses its stream; the connection goes on. A client that takes all it is sent is never late. One that gives no credit for an answer is after two windows. One that
acknowledges nothing of any answer while octets are out, also only a few, has its connection closed after one `http.write_timeout`, with a rate or without. An answer that only waits for its turn behind others of the same client is not late while the client takes the rate on all of them together; one the client gives no credit for is, whatever
else it reads. Two things a client has to know: credit in pieces larger than the rate brings in a window comes too late, and bodies it sends one behind the other are each judged by themselves. A route with exchanges in both
directions whose client may be quiet (gRPC streams) answers `.{ .timeout = 0 }` from `http.body_limits`, which is asked for each request with its fields and may also give a route its own rate or its own
`max_body_bytes`; the rest of the server keeps its clock. Tunnels have no such limit.

**A key that is slow to sign.** Each handshake signs once with the certificate's key, on the worker, and the worker's other connections wait: 0.7 ms with RSA-2048 here, 0.02 ms
with ECDSA P-256 or Ed25519 (SPEC, "Signatures on other threads", with the run). `signers = .{ .threads = 2 }` has two more threads sign for all workers. By default they take RSA keys
only (`signers.keys`); the others stay on the worker, where they cost little. At most `signers.waiting` signatures of a worker (1024) are out at a time, and the handshake beyond that is
refused, so a wave of handshakes fills the line and is turned away while open connections are served. `stats().transport` shows `signatures`, `signatures_out` (now),
`signatures_refused`, `signatures_late` (the connection had gone meanwhile) and `signatures_failed`. The key is not copied and has to hold until `deinit` returns, which ends and joins
the threads. A connection whose configuration came from `admission` signs on the worker.

`host_key` is one secret from which the keys of stateless resets and address tokens are derived. With the same one after a
restart, an old client learns at its next request that its connection is gone (a PING alone is too small to be answered), and its token is taken; without it both keys are drawn at
the start. Whoever has it can end every connection. Give each address and port a secret of its own: with one for two servers, whoever sees a connection ID can end that connection by
way of the other server.

## In a loop of your own

A framework with an event loop on each core (a ring, epoll, fibers) drives the workers itself. With `.driver = .loops` the server
makes no thread, neither for connections nor for handlers:

```zig
try quick.init(gpa, io, .{
    .http = .{ .handler = hello },
    .tls = &tls,
    .address = try .parse("0.0.0.0", 443),
    .driver = .loops,
    .workers = cores, // one for each loop; every one needs its loop
});

// On the thread of loop `i`, for as long as the server runs:
try quick.attach(i, .{ .dispatcher = my_fibers.dispatcher() }); // an `http.mux.Dispatcher`, with `io` for fibers
while (true) switch (quick.turn(i)) {
    .again => my_loop.yield(), // more to do: others first, then again
    .wait => |w| my_loop.waitFor(&w.fds, quick.timeLeft(&w)), // readiness by level, or so many nanoseconds (null: no end)
    .left => break, // stopped: no connection and no handler of this worker is left
};
```

`turn` never blocks and does a few milliseconds of work at the most, or less with `engine.user.share_ns`. It need not be told what ended the wait, and calling it too
early does no harm. `w.until` is the same as a point in time, on the clock of `quick.now()`, which begins at `init`: a ring that is given it as
CLOCK_MONOTONIC would never rest. A descriptor of -1 is nothing to wait for. One thread may drive several workers. From `attach` on call it until
`.left`, also after `stop`: the workers leave together. `wait`, on another thread, returns when the server has stopped and every
attached worker has left, and has the error, if one ended the server. Then, with the loops' threads joined, `deinit`.

**Who gets a connection** is asked before there is anything of it, for threads and loops alike:

```zig
fn admit(ctx: ?*anyopaque, worker: usize, client: *const http3.Admission.Client) http3.Admission.Verdict {
    const gate: *Gate = @ptrCast(@alignCast(ctx.?));
    // Anybody can write any address on a packet: count only those that have shown they receive there.
    if (!client.proved) return .prove;
    if (!gate.enter(client.address)) return .refuse;
    const visit = gate.newVisit(client.address) catch { // holds the certificate of today
        gate.leave(client.address); // `gone` is for accepted ones only
        return .refuse;
    };
    return .{ .accept = .{ .tls = &visit.tls, .token = visit } };
}
fn gone(ctx: ?*anyopaque, worker: usize, token: ?*anyopaque) void { … } // once for each accepted one, after its last handler
// Options: .admission = .{ .ctx = &gate, .admit = admit, .gone = gone }
```

That costs every client a round trip. Without it, accept everybody and count when the address is proved: at the end of the handshake (`proved`), or in `admit`
when the client has come back from a Retry. **Count in both**: the server sends a Retry without being told to when many handshakes are under way, or to everybody
(`address_check`), and `proved` is not called for who has been through one.

```zig
fn admit(ctx: ?*anyopaque, worker: usize, client: *const http3.Admission.Client) http3.Admission.Verdict {
    const gate: *Gate = @ptrCast(@alignCast(ctx.?));
    if (gate.banned(client.address)) return .ignore; // proved or not: no answer goes there
    if (!client.proved) return .{ .accept = .{} }; // counted in `proved`
    const ticket = gate.enter(client.address) orelse return .refuse;
    return .{ .accept = .{ .token = ticket } };
}
// Once for each client that `admit` saw unproved. False: H3_EXCESSIVE_LOAD, and `gone` comes.
fn proved(ctx: ?*anyopaque, worker: usize, client: *const http3.Admission.Client, token: *?*anyopaque) bool {
    const gate: *Gate = @ptrCast(@alignCast(ctx.?));
    token.* = gate.enter(client.address) orelse return false; // `gone` has null for who was never counted
    return true;
}
```

`proved` comes before a request is taken, but for early data, and but for a client whose address changed during its handshake: that one may ask
until it has proved an address, which it has to within another `connections.handshake_timeout_ms`.

The server's own `connections.per_address` comes first. A client with a proved address whose host is at that bound is refused and `admit` is not asked;
one that `admit` let in unproved and whose host is at the bound at the end of its handshake is closed, `proved` is not called for it, and `gone` is.

A client that is not accepted is forgotten, so its next datagram is asked about anew: count in `.accept` and in `gone`. On `[::]` a
client of IPv4 has the address `::ffff:a.b.c.d`; ask a list of addresses for `std.Io.net.Ip4Address.fromAny(client.address)` too.

To ban who misbehaves, two more hooks have the token. `on_error_of` is `http.on_error` with it: a refused request has a name of
`http.Server.RefusedError` (`error.MalformedHead`, `error.BodyTooLarge` …). `Admission.gone_why` comes right before `gone` and says how the
connection ended: by whom, with which code, and whether TLS refused it. Not every end or refusal is the client's fault: this side also
closes for limits and failures of its own (H3_EXCESSIVE_LOAD, INTERNAL_ERROR, CONNECTION_REFUSED), and a request in early data that is to be
sent again is refused with `error.UnsafeEarlyData`. So name what you count.

```zig
fn refused(ctx: ?*anyopaque, token: ?*anyopaque, kind: http.Server.ErrorKind, err: ?anyerror, status: u16, peer: ?std.Io.net.IpAddress) void {
    if (kind == .request_refused and err.? != error.UnsafeEarlyData) visitOf(token).strikes(err.?); // on any thread
}
fn goneWhy(ctx: ?*anyopaque, worker: usize, token: ?*anyopaque, end: *const http3.Admission.End) void {
    if (end.by != .us or end.layer != .application) return;
    switch (end.code orelse return) {
        http3.error_code.frame_unexpected, http3.error_code.frame_error, http3.error_code.settings_error => visitOf(token).strikes(error.Protocol),
        else => {},
    }
}
// Options: .on_error_of = refused, .admission = .{ …, .gone_why = goneWhy }
```

In a handler `server.peerOf(req)` has that token, the name the client asked for (SNI), its certificate and the cipher suite.

And `server.connectionInfo(req)` has the figures of the request's connection, read by its worker during the call:

```zig
// In a handler, `server` from its context. Null: another protocol, or the connection is gone.
if (try server.connectionInfo(req)) |info| if (info.rtt) |rtt| {
    // Nanoseconds. A slow path gets the small picture.
    if (rtt.smoothed > 200 * std.time.ns_per_ms) return sendSmall(rw);
};
```

The handler waits one turn of the worker for it, and a handler that does not ask pays nothing. They are figures of
the whole connection (the other requests on it count too) and hold numbers only.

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

Server push and WebTransport (the datagrams and capsules the second is built on are there), several addresses for one `Server` (use
several, which may share a dispatcher): see the backlog in [`SPEC.md`](SPEC.md). CONNECT-UDP (RFC 9298) is the module
[`connectudp`](../connectudp/README.md), on this module's datagrams and capsules.

## Verification

`scripts/modtest http3`; `HTTP3_FUZZ=10000 scripts/modtest http3 -Doptimize=ReleaseSafe` for the fuzz
driver (harnesses `http3-toy`, `http3-session`, `http3-server`); `zig build interop-http3` for clients of others
(quic-go, ngtcp2 with nghttp3, curl with quiche; [`tools/interop.zig`](tools/interop.zig) says what it needs),
`zig build interop-http3-client` for their servers (quic-go, ngtcp2, nginx, Caddy;
[`tools/interop_client.zig`](tools/interop_client.zig)), and `zig build interop-h3spec` for the conformance cases of
h3spec ([`tools/h3spec.zig`](tools/h3spec.zig)).

Provenance: original work, written from RFC 9114 and RFC 9000, and for the kernel's manners from the public
description of its socket interface; no source of it was read. The test vectors in
`src/testdata/` are octets written by quic-go (MIT).
