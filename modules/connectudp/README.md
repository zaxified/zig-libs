# connectudp

CONNECT-UDP (RFC 9298, "Proxying UDP in HTTP"): a UDP tunnel through an HTTP server. A client asks a proxy, with an
ordinary HTTP request, for a UDP socket to a host and a port; from then on UDP payloads travel both ways inside the
request. From outside it is HTTPS traffic to an HTTPS server. Both sides are here:

- **`Proxy`**: one call from a handler of `http.Server` or `http3.Server`. It reads the target out of the request,
  judges it, opens the socket, answers, and carries payloads until the tunnel ends.
- **`connect`**: one call through an `http.Client`, and the `Tunnel` it opens (`send`, `receive`, `finish`).

Over HTTP/3 with datagrams on both sides a payload is one QUIC datagram (RFC 9297): unreliable and unordered, as UDP
is. Otherwise (HTTP/2, HTTP/1.1, or a side without datagrams) it is a DATAGRAM capsule on the request's stream, which
arrives in order. The module chooses by what the connection has; the caller's code is the same. HTTP/2 is the way
where UDP does not pass, and many tunnels then share one connection and one thread.

**Status:** new (2026-12-31). **Model-after:** quic-go/masque-go (Go), which is also the peer of the interop program.
Linux only: the proxy's socket is made with system calls. Templates, targets, the policy and the frames are pure.

## The proxy

```zig
const connectudp = @import("connectudp");

var proxy: connectudp.Proxy = try .init(gpa, io, .{}); // serves `connectudp.default_path`

fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    // Who may use the proxy at all is yours to decide, here: an open proxy lends its address to anybody.
    if (!allowed(req.header("proxy-authorization"))) return rw.writeError(407, "who are you");
    return proxy.serve(req, rw, .{ .datagrams = server.datagrams(req) });
}
```

Behind an `http3.Server` the server's options need `.connect_protocols = &.{connectudp.token}` and `.datagrams = .{}`;
`server.datagrams(req)` is then the request's datagrams. Behind an `http.Server`, `Serve.datagrams` stays null: over
HTTP/1.1 there is nothing to set, and for HTTP/2 the server's options need
`.h2_connect_protocols = &.{connectudp.token}` and a dispatcher (`.h2_dispatcher`), as every tunnel over HTTP/2 does.

**Many tunnels on few threads.** Over HTTP/1.1 and HTTP/3 `serve` stays for as long as an accepted tunnel lasts. Over
HTTP/2 it does so too, until the proxy is started:

```zig
try proxy.start();   // one thread for the sockets of all tunnels over HTTP/2
defer proxy.stop();  // ends those tunnels; not from a handler
```

`serve` then returns as soon as the tunnel is open, and the tunnel lives on without a handler and without a thread of
its own. Over HTTP/2, with `start` or without, the dispatcher's tasks have to be threads (`http.Server`'s
`Dispatcher.io` left null, or `std.Io.Threaded`), not fibers of an event loop: a thread of the proxy's calls into the
connection.

`serve` answers every request it is given:

| Answer | When | `Proxy-Status` (RFC 9209) |
|---|---|---|
| 2xx, or 101 over HTTP/1.1, with `Capsule-Protocol: ?1` | the tunnel is open | |
| 400 | not a request for a UDP tunnel (`isRequest`), one that says it has content, or a host or port that cannot be one | |
| 404 | another path than the template's | |
| 403 | the policy allows none of the target's addresses, or the one it allows is this host's own | `destination_ip_prohibited` |
| 502 | the name has no address; the system has no route | `dns_error`; `destination_ip_unroutable` |
| 503 | `max_tunnels` are open; no memory or no sockets | `connection_limit_reached`; `proxy_internal_error` |

**Which targets** (`Options.policy`, `Serve.policy` for one request). The default, `Policy.public`, lets a tunnel go
to addresses of the public Internet only (`isPublic`): not to the loopback, not to private, link-local, shared,
multicast or reserved ranges, not to an IPv4 address hidden in an IPv4-mapped or NAT64 one. Without that a client
reaches whatever the proxy's host can reach: its own services, the network around it, a cloud's metadata address. A
name is resolved first, and the policy is asked about each address it has; the socket goes to the address that was
allowed, never to the name a second time. A policy of your own gets what the client asked for and the address:

```zig
fn allow(_: ?*anyopaque, asked: connectudp.Target, ip: netaddr.Ip) bool {
    return asked.port == 443 and connectudp.isPublic(ip);
}
var proxy: connectudp.Proxy = try .init(gpa, io, .{ .policy = .{ .allow = allow } });
```

**Not this host.** Whatever `allow` says, an address the host has itself is refused, its public one included
(the system is asked whether the address is its own). A proxy that is meant to reach its own host, as every test on
the loopback is, says so: `.policy = .{ .allow = allow, .own_host = true }`. The check does not see a public
address that a NAT in front of the host holds, and on a host with `ip_nonlocal_bind` it refuses every target
(`SPEC.md`, *Who may be reached*). The hosts beside the proxy on its network are other hosts: a public address of a
neighbour is public, and keeping it out is your `allow`.

**What a tunnel costs and when it ends.** A socket connected to the target, the handler's thread and one more, and
two buffers of `max_payload` (1500 by default; a longer payload is dropped, either way). Over HTTP/2 after `start`: the
socket and one such buffer. `max_tunnels` (64) bounds how many there are. A tunnel ends when the client ends the
request or goes, when the socket reports that the target is not there (an ICMP error), when nothing passed either way
for `idle_ms` (two minutes, which RFC 9298 asks for as the least; it may take up to twice as long, and what was
dropped did not pass), and when the client takes nothing of what the target sends: over HTTP/1.1 after `stall_ms`
(10 s), over HTTP/3 in capsules after the server's own `write_timeout`, over HTTP/2 after the dispatcher's
`stall_timeout_ms`. A tunnel over HTTP/2 after `start` never waits for its client: a payload the client's stream window
has no room for is dropped, so that window has to hold at least one payload. `stats()` counts what was opened,
refused, carried and dropped, and why tunnels were ended.

Names are resolved by the system's resolver through the `Io` the proxy was given, which has to be able to run two
things at once (`std.Io.Threaded` can), or by `Options.resolver`.

## The client

```zig
var client3: http3.Client = undefined;
try client3.init(gpa, io, .{ .mode = .http3_only, .datagrams = .{} });
var client = http.Client.init(io, gpa, .{ .round_tripper = client3.roundTripper() });

const template: connectudp.Template = try .parse("https://proxy.example/masque?h={target_host}&p={target_port}");
var tunnel = try connectudp.connect(&client, template, try .parse("192.0.2.6", "443"), .{
    .http3 = &client3, // QUIC datagrams when the proxy takes them
    .headers = &.{.{ .name = "Proxy-Authorization", .value = credentials }},
});
defer tunnel.deinit();

try tunnel.send("a UDP payload");
var buf: [1500 + connectudp.frame.max_prefix_len]u8 = undefined;
while (try tunnel.receive(&buf)) |payload| use(payload); // null: the proxy ended the tunnel
```

A plain `http.Client` (no `.http3`) gives a tunnel of capsules over whatever version the proxy speaks; over HTTP/1.1
that is the upgrade of RFC 9298 section 3.2. A refusal is `error.UnexpectedStatus`, with the status in
`ConnectOptions.status`; a redirect is not followed. An answer with the status of a tunnel that is none by the rules
(a 101 that does not switch to `connect-udp`, an answer that says it has content) is `error.MalformedResponse`.
`receive` waits without a time: with QUIC datagrams
`tunnel.datagrams.?.receiveBy` and `frame.unwrap` give a wait with one. `tunnel.maxPayload()` says how long a payload
may be now (with QUIC datagrams it follows the path's MTU; a longer one is `error.TooLarge`, never a capsule).

## Templates

A proxy is named by a URI Template (RFC 6570, level 3 at the most) with the variables `target_host` and
`target_port`, in its path or its query: `https://proxy.example/.well-known/masque/udp/{target_host}/{target_port}/`,
`https://proxy.example/masque{?target_host,target_port}`. `Template.parse` takes one with an origin (a client's),
`Template.parsePath` the path and query alone (a proxy's `Options.template`); `expand` writes the request's URL and
`match` reads a target back. Each variable appears exactly once, and a request has to be the template's expansion to
the octet: with `{?target_host,target_port}` the two parameters come in that order and no third beside them.

A target's host is an IPv4 address, an IPv6 address without a zone, or a name the DNS can be asked for. A name whose
last label is a number or `0x…` is refused: a resolver may read `127.1` or `0x7f.1` as an address.

## What is not here

- Tunnels without a handler over HTTP/3 and HTTP/1.1: those still hold one each (`SPEC.md`, *Backlog*).
- CONNECT-IP (RFC 9484; that is [`connectip`](../connectip/README.md)), listening for UDP from any peer
  (`connect-udp-listen`), and the extensions that register
  Context IDs: payloads of a Context ID other than 0 are dropped, as RFC 9298 section 5 says.
- A choice of the source address or interface of the proxy's socket, and a proxy that chains to another.

More, with the reasons, in [`SPEC.md`](SPEC.md). [`example/main.zig`](example/main.zig) is a whole tunnel on the
loopback over HTTP/1.1; `zig build interop-connectudp` runs both sides against masque-go, and the proxy
over HTTP/2 against a client made of Go's own HTTP/2 ([`tools/`](tools/README.md)).

Provenance: clean-room from RFC 9298, RFC 9297, RFC 6570 and RFC 9209; no third-party source ported or studied, so no
`NOTICE` entry is required (root [`NOTICE`](../../NOTICE) §0). masque-go is run as a peer by the interop program; of
it only the public API was read, to write the driver in `tools/masquego/`. The data in `tools/masquego/` (`go.mod`,
`go.sum`) is generated by our own tooling: `go mod tidy` wrote the versions and hashes of the modules the driver
names. No test data of a third party is reproduced.
