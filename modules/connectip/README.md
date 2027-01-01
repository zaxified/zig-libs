# connectip

CONNECT-IP (RFC 9484, "Proxying IP in HTTP"): an IP tunnel through an HTTP server, which is a VPN whose outside is
HTTPS. A client asks a proxy for a tunnel with an ordinary HTTP request; the proxy gives it an address and says where
it routes to; from then on whole IP packets travel both ways inside the request. Both sides are here:

- **`Proxy`**: one call from a handler of `http.Server` or `http3.Server` for each request, and one device (a TUN
  interface, most often) for the packets of every tunnel. It assigns addresses, advertises routes, and forwards only
  what a tunnel is for.
- **`connect`**: one call through an `http.Client`, and the `Tunnel` it opens (`send`, `receive`, `next`, `finish`).
- **`Link`**: a `Tunnel` on a device, both ways, until it ends.
- **`Tun`**, **`Routing`**: a TUN interface of Linux as the device, and a tunnel's addresses and routes on it
  through `netlink`.

Over HTTP/3 with datagrams on both sides a packet is one QUIC datagram (RFC 9297): no packet waits for another, as on
any link. Otherwise (HTTP/1.1, or a side without datagrams) it is a DATAGRAM capsule on the request's stream, which
arrives and in order. The module chooses by what the connection has; the caller's code is the same.

**Status:** new (2027-01-01). **Model-after:** quic-go/connect-ip-go (Go), which is also the peer of the interop
program. Linux only: the device is a descriptor, the interface is TUN and netlink. Capsules, templates, scopes and the
reading of IP headers are pure.

## The proxy

```zig
const connectip = @import("connectip");

var tun: connectip.Tun = try .open("vpn%d");            // needs CAP_NET_ADMIN
try tun.up(&netlink_socket, 1500);
// The interface's own address (10.9.0.1/24), forwarding and NAT are the host's, set up as for any router.

var proxy: connectip.Proxy = try .init(gpa, io, .{
    .pool4 = netaddr.parsePrefix("10.9.0.0/24").?,       // each tunnel gets one address of it
    .routes = &.{connectip.Route.all4},                   // where clients may send to
});
try proxy.start(tun.device());

fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    // Who may use the proxy at all is yours to decide, here: a tunnel sends packets with your network behind them.
    if (!allowed(req.header("authorization"))) return rw.writeError(401, "who are you");
    return proxy.serve(req, rw, .{ .datagrams = server.datagrams(req) });
}
```

Behind an `http3.Server` the server's options need `.connect_protocols = &.{connectip.token}` and `.datagrams = .{}`;
`server.datagrams(req)` is then the request's datagrams. Behind an `http.Server` over HTTP/1.1 there is nothing to set,
and `Serve.datagrams` stays null. `serve` answers every request it is given, and stays for as long as an accepted
tunnel lasts:

| Answer | When | `Proxy-Status` (RFC 9209) |
|---|---|---|
| 2xx, or 101 over HTTP/1.1, with `Capsule-Protocol: ?1`, then ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT | the tunnel is open | |
| 400 | not a request for an IP tunnel (`isRequest`), one that says it has content, or a target or protocol that cannot be one | |
| 404 | another path than the template's | |
| 501 | a target that is a name | |
| 500 | addresses or routes of the handler's (`Serve`) that break a rule | `proxy_internal_error` |
| 503 | `max_tunnels` are open; no device, or one that failed; no memory, descriptors or address; an address of the handler's that another tunnel has | `connection_limit_reached`; `proxy_internal_error` |

**Addresses.** Each tunnel gets one address of each pool (`pool4`, `pool6`), by its place among the tunnels: the
first address of a pool is the network's, the second is left for the proxy's own interface, clients get the ones
behind. A handler that knows who asks gives its own in `Serve.addresses` (addresses and whole prefixes, eight at the
most), and its own routes in `Serve.routes`. An address has one tunnel at a time. A client's ADDRESS_REQUEST is
answered entry by entry: granted when it asks for what the tunnel has, or for any address of that family and length,
refused otherwise.

**What is forwarded** (RFC 9484 section 11 asks for all of it). From a client: a packet whose source is an address
the client was given, whose destination lies in a route it was told, in what its request asked for (`target`,
`ipproto`), and is not link-local, multicast or the IPv4 broadcast address. From the device: a packet to an address
some tunnel has, from inside what that tunnel's request asked for; ICMP passes a limit on protocols, because a
router's errors are part of any flow. Everything else is dropped and counted by its reason (`stats()`). What the
host does with a packet that passed is its own routing and firewall: **a route for everything lets a client reach
the proxy's host and its network as far as those let it**.

**Hops.** With a TUN interface the system takes the hop and answers a packet that has none left (`Hops.keep`, the
default). For a device behind which nothing counts hops, `Hops.take` takes one each way and drops a packet without.

**What a tunnel costs and when it ends.** The handler's thread and one more, three descriptors, and buffers of
`max_packet` (1500; a longer packet is dropped, either way: give the interface the same MTU). `max_tunnels` (64)
bounds how many there are. A tunnel ends when the client ends the request or goes; when nothing passed for `idle_ms`
(0 by default: never, which is what a VPN wants); and when the client takes nothing of its stream, over HTTP/1.1
after `stall_ms` (10 s), over HTTP/3 after the server's own `write_timeout`. A device that fails is reported in
`stats().device_gone`, and new requests are refused from then on.

## The client

```zig
var client3: http3.Client = undefined;
try client3.init(gpa, io, .{ .mode = .http3_only, .datagrams = .{} });
var client = http.Client.init(io, gpa, .{ .round_tripper = client3.roundTripper() });

const template: connectip.Template = try .parse("https://proxy.example/.well-known/masque/ip/{target}/{ipproto}/");
var tunnel = try connectip.connect(&client, template, .{}, .{   // `.{}`: limited to nothing
    .http3 = &client3,                                           // QUIC datagrams when the proxy takes them
    .headers = &.{.{ .name = "Authorization", .value = credentials }},
});
defer tunnel.deinit();

var tun: connectip.Tun = try .open("vpn%d");
try tun.up(&netlink_socket, 1280);
var routing: connectip.Routing = .{ .index = tun.index };
try routing.pin(&netlink_socket, proxy_address);                 // the way to the proxy stays outside the tunnel

var link: connectip.Link = try .init(io, &tunnel, tun.device(), .{ .max_packet = 1280, .on_change = .{ .call = changed } });
defer link.deinit();
try link.run();                                                  // until the proxy ends the tunnel, or `link.stop()`

fn changed(_: ?*anyopaque, l: *connectip.Link, what: connectip.link.Change) void {
    // The proxy said which addresses this end has, or where it routes to: put them on the interface.
    if (what != .requested) routing.apply(&netlink_socket, gpa, l.tunnel.assigned(), l.routes()) catch {};
}
```

`Routing.apply` makes the interface's addresses and routes those of the tunnel and remembers what it put there, so
the next list takes away what is gone and nothing else; a route for a whole family goes in as its two halves, which
win over the host's default route without replacing it. `Link` drops what the proxy would drop anyway (a source
that was not assigned, a destination that is not routed) and what is not for this end.

Without a device a `Tunnel` is used by hand: `send` takes a whole IP packet, `next` gives what the proxy's side of
the stream holds (`.assigned`, `.routes`, `.requested`, and in a tunnel of capsules `.packet`), `receive` gives the
next packet, `request` asks the proxy for addresses and `assign` answers a request of the proxy's. A plain
`http.Client` (no `.http3`) gives a tunnel of capsules over whatever version the proxy speaks; over HTTP/1.1 that is
the upgrade of RFC 9484 section 4.2. A refusal is `error.UnexpectedStatus`, with the status in
`ConnectOptions.status`; a redirect is not followed. `tunnel.maxPacket()` says how long a packet may be now: with
QUIC datagrams it follows the path's MTU, and a longer one is `error.TooLarge`, never a capsule (section 10.1).

## Templates and scopes

A proxy is named by a URI Template (RFC 6570, level 3 at the most) that may have the variables `target` and
`ipproto`, in its path or its query: `https://proxy.example/.well-known/masque/ip/{target}/{ipproto}/`,
`https://proxy.example/vpn{?target,ipproto}`, or none of them (`https://proxy.example/vpn`). `Template.parse` takes
one with an origin (a client's), `Template.parsePath` the path and query alone (a proxy's `Options.template`);
`expand` writes the request's URL and `match` reads a `Scope` back. A request has to be the template's expansion to
the octet.

A `Scope` is what a request limits its tunnel to: a target (`*`, an address, a prefix as `192.0.2.0%2F24`) and a
protocol (`*`, or a number up to 255). The proxy holds every packet of the tunnel against it, both ways. A target that
is a name is read and refused with 501: nothing here resolves it.

## What is not here

- HTTP/2 at the proxy: `http`'s HTTP/2 server accepts an extended CONNECT for WebSockets only.
- A network behind the client (RFC 9484 section 8.2, site to site): a client's ADDRESS_ASSIGN and
  ROUTE_ADVERTISEMENT are read for their form and have no effect; the proxy asks for no addresses itself.
- ICMP errors of the proxy's own (section 8): a packet that is not forwarded is dropped and counted. With a TUN
  interface the system sends what a router sends (no route, no hop left, too long).
- A target by name, the extensions that register Context IDs (datagrams of another Context ID are dropped, section
  6), and a proxy that chains to another.
- Windows and the BSDs.

More, with the reasons, in [`SPEC.md`](SPEC.md). [`example/main.zig`](example/main.zig) is a ping through a tunnel
on the loopback over HTTP/1.1, with a piece of program as the network; `zig build interop-connectip` runs both sides
against connect-ip-go ([`tools/`](tools/README.md)).

Provenance: clean-room from RFC 9484, RFC 9297, RFC 6570, RFC 9209, RFC 8200 and RFC 791; no third-party source is
ported and none was a design reference, so no `NOTICE` entry is required (root [`NOTICE`](../../NOTICE) §0).
connect-ip-go (MIT) is run as a peer by the interop program: once the module was written, its public API and the
checks it makes on a packet were read, to write the driver in `tools/connectipgo/` and to know what that peer
drops. The data in `tools/connectipgo/` (`go.mod`, `go.sum`) is generated by our own tooling: `go mod tidy` wrote
the versions and hashes of the modules the driver names. No test data of a third party is reproduced.
