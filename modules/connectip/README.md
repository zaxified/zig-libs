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
any link. Otherwise (HTTP/2, HTTP/1.1, or a side without datagrams) it is a DATAGRAM capsule on the request's stream,
which arrives in order. The module chooses by what the connection has; the caller's code is the same. HTTP/2 is the
way where UDP does not pass, and there a tunnel holds no handler and no thread at the proxy.

**Status:** new (2027-01-01). **Model-after:** quic-go/connect-ip-go (Go), which is also the peer of the interop
program. Linux only: the device is a descriptor, the interface is TUN and netlink. Capsules, templates, scopes and the
reading of IP headers are pure.

The two pieces of code below are fragments: they leave out what every program has (an allocator, an `Io`, a
`netlink.Socket`, what to do with an error). [`example/main.zig`](example/main.zig) is a whole program.

## The proxy

```zig
const connectip = @import("connectip");

var tun: connectip.Tun = try .open("vpn%d");            // needs CAP_NET_ADMIN; always a new interface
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
`server.datagrams(req)` is then the request's datagrams. Behind an `http.Server`, `Serve.datagrams` stays null: over
HTTP/1.1 there is nothing to set, and for HTTP/2 the server's options need
`.h2_connect_protocols = &.{connectip.token}` and a dispatcher (`.h2_dispatcher`) whose tasks are threads (its `io`
left null, or `std.Io.Threaded`), not fibers of an event loop: the thread that reads the device calls into the
connection. **The server has to be one of TLS or QUIC** (RFC 9484 section 4 allows no tunnel in
the clear): a request does not say how it came, so `serve` cannot check that, and the handler's server is where it is
decided. `Options.template`, `Options.routes` and `Options.name` are not copied and have to outlive the proxy.
`serve` answers every request it is given. It stays for as long as an accepted tunnel lasts, except over HTTP/2: there
it returns as soon as the tunnel is open, and the tunnel lives on without it. Stop the server before the proxy.

| Answer | When | `Proxy-Status` (RFC 9209) |
|---|---|---|
| 2xx, or 101 over HTTP/1.1, with `Capsule-Protocol: ?1`, then ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT | the tunnel is open | |
| 400 | not a request for an IP tunnel (`isRequest`), one that says it has content, or a target or protocol that cannot be one | |
| 404 | another path than the template's | |
| 501 | a target that is a name | |
| 500 | addresses or routes of the handler's (`Serve`) that break a rule | `proxy_internal_error` |
| 503 | `max_tunnels` are open | `connection_limit_reached` |
| 503 | no device, or one that failed; no memory, descriptors or address | `proxy_internal_error` |
| 503 | an address of the handler's that another tunnel has | |

**Addresses.** Each tunnel gets one address of each pool (`pool4`, `pool6`), by its place among the tunnels: the
first address of a pool is the network's, the second is left for the proxy's own interface, clients get the ones
behind. A handler that knows who asks gives its own in `Serve.addresses` (addresses and whole prefixes, eight at the
most), and its own routes in `Serve.routes`. An address has one tunnel at a time: a handler may give an address of
a pool, and the pool then passes it over. A client's ADDRESS_REQUEST is answered entry by entry: granted when it
asks for what the tunnel has, or for any address of that family and length, refused otherwise.

**What is forwarded** (RFC 9484 sections 7.2 and 11 ask for all of it). From a client: a packet whose source is an
address the client was given, whose destination lies in a route it was told and in what its request asked for
(`target`, `ipproto`). From the device: a packet to an address some tunnel has, from inside what that tunnel's
request asked for. ICMP passes every limit on protocols, and from the device it passes from any source, whatever
the request asked for: a router on the way answers from its own address. Nothing that is of one link goes either
way (a link-local, multicast, loopback or unspecified address, or the IPv4 broadcast address, as source or as
destination). Everything else is dropped and counted by its reason (`stats()`). What the host does with a packet
that passed is its own routing and firewall: **a route for everything lets a client reach the proxy's host and its
network as far as those let it**.

**Hops.** With a TUN interface the system takes the hop and answers a packet that has none left (`Hops.keep`, the
default). For a device behind which nothing counts hops, `Hops.take` takes one from a packet of the device before
it goes into a tunnel, and drops one that has none to give; what comes out of a tunnel goes to the device as it
came (section 7.2: on encapsulation, not on decapsulation).

**What a tunnel costs and when it ends.** The handler's thread and one more, three descriptors, and buffers of
`max_packet` (1500; a longer packet is dropped, either way: give the interface the same MTU). Over HTTP/2: a buffer,
and neither thread nor descriptor. `max_tunnels` (64) bounds how many there are. A tunnel ends when the client ends
the request or goes; when nothing passed for `idle_ms` (0 by default: never, which is what a VPN wants); and when the
client takes nothing of its stream: over HTTP/1.1 after `stall_ms` (10 s; the server's options have to name a timeout
of some kind), over HTTP/3 after the server's own `write_timeout`, and with neither only when the client goes. Over
HTTP/2 an open tunnel never waits for its client: a packet the client's stream window has no room for is dropped (so
that window has to hold at least one packet), and the tunnel stays. Only the two capsules that open it wait, for the
dispatcher's `stall_timeout_ms` at the most. A device that fails, at a read or at a write, is read no more: it is
reported in `stats().device_gone`, and new requests are refused from then on.

## The client

```zig
var client3: http3.Client = undefined;
try client3.init(gpa, io, .{ .mode = .http3_only, .datagrams = .{} });
var client = http.Client.init(io, gpa, .{ .round_tripper = client3.roundTripper() });

const template: connectip.Template = try .parse("https://proxy.example/.well-known/masque/ip/{target}/{ipproto}/");
var tunnel = try connectip.connect(&client, template, .{}, .{   // `.{}`: limited to nothing
    .http3 = &client3,                                           // the client the answer comes through
    .headers = &.{.{ .name = "Authorization", .value = credentials }},
});
defer tunnel.deinit();

var tun: connectip.Tun = try .open("vpn%d");
try tun.up(&netlink_socket, 1280);
var routing: connectip.Routing = .{ .index = tun.index };
defer routing.clear(&netlink_socket);                            // the pinned way to the proxy is a route of the host's
try routing.pin(&netlink_socket, proxy_address);                 // before `apply`: the way to the proxy stays outside

var link: connectip.Link = try .init(io, &tunnel, tun.device(), .{ .max_packet = 1280, .on_change = .{ .call = changed } });
defer link.deinit();
try link.run();                                                  // until the proxy ends the tunnel, or `link.stop()`

fn changed(_: ?*anyopaque, l: *connectip.Link, what: connectip.link.Change) void {
    // The proxy said which addresses this end has, or where it routes to: put them on the interface. A tunnel
    // whose interface does not say what the proxy said is worse than none: end it.
    if (what != .requested) routing.apply(&netlink_socket, gpa, l.tunnel.assigned(), l.routes()) catch l.stop();
}
```

`connect` asks only a template of `https`: a tunnel in the clear is `error.NotEncrypted` unless
`ConnectOptions.cleartext` says it is meant (a test on the loopback). When the answer comes over HTTP/3,
`ConnectOptions.http3` has to name the `http3.Client` it came through (`error.Http3ClientNeeded` otherwise): that
is where the tunnel's QUIC datagrams are, and whether the tunnel has them is then what both sides' settings say.
`Link.run` needs 80 KiB of stack on the task that calls it.

`Routing.apply` makes the interface's addresses and routes those of the tunnel and remembers what it put there, so
the next list takes away what is gone and nothing else; a route for a whole family goes in as its two halves, which
win over the host's default route without replacing it. `Routing.pin` keeps the way to the proxy as the host has it
now, with a route of its own, and so has to come before the routes of the tunnel (`error.ThroughTheTunnel` after);
with `Routing.table` set, the tunnel's routes and the pin go into that table and the host's main table is left
alone. `clear` takes away what `Routing` put there, and keeps in its list what it could not remove, for another
try. A program that dies between `pin` and `clear` leaves the pinned route behind: it is a route to the proxy's
one address, and `pin` of the next run reports it as `error.Exists`. `Link` drops what the proxy would drop
anyway (a source that was not assigned, a destination that is not routed or is of one link) and what is not for
this end.

Without a device a `Tunnel` is used by hand: `send` takes a whole IP packet, `next` gives what the proxy's side of
the stream holds (`.assigned`, `.routes`, `.requested`, and in a tunnel of capsules `.packet`), `receive` gives the
next packet, `request` asks the proxy for addresses and `assign` answers a request of the proxy's. Writes to the
stream are one at a time: `request`, `assign`, and in a tunnel of capsules `send`, are not for two tasks at once. A
plain `http.Client` (no `.http3`) gives a tunnel of capsules over HTTP/1.1 (the upgrade of RFC 9484 section 4.2) or
HTTP/2. A refusal is `error.UnexpectedStatus`, with the status in `ConnectOptions.status`; a redirect is not
followed. `tunnel.maxPacket()` says how long a packet may be now: with QUIC datagrams it follows the path's MTU,
and a longer one is `error.TooLarge`, never a capsule (section 10.1). A refused entry of an ADDRESS_ASSIGN is
`Address.isRefusal()`.

## Templates and scopes

A proxy is named by a URI Template (RFC 6570, level 3 at the most) that may have the variables `target` and
`ipproto`, in its path or its query: `https://proxy.example/.well-known/masque/ip/{target}/{ipproto}/`,
`https://proxy.example/vpn{?target,ipproto}`, or none of them (`https://proxy.example/vpn`). `Template.parse` takes
one with an origin (a client's), `Template.parsePath` the path and query alone (a proxy's `Options.template`);
`expand` writes the request's URL and `match` reads a `Scope` back. A request has to be the template's expansion:
what the template has outside its variables octet for octet and in its order, and a value in whichever
percent-encoding. A template's own text is of the characters RFC 6570 lets stand for themselves, and a `%` in it
begins a percent-encoded octet.

A `Scope` is what a request limits its tunnel to: a target (`*`, an address, a prefix as `192.0.2.0%2F24`) and a
protocol (`*`, or a number up to 255). The proxy holds every packet of the tunnel against it, both ways. A target that
is a name is read and refused with 501: nothing here resolves it.

## What is not here

- Tunnels without a handler over HTTP/3 and HTTP/1.1: those still hold one each (`SPEC.md`, *Backlog*).
- A network behind the client (RFC 9484 section 8.2, site to site): a client's ADDRESS_ASSIGN and
  ROUTE_ADVERTISEMENT are read for their form and have no effect; the proxy asks for no addresses itself.
- ICMP errors of the proxy's own (section 7.2.1): a packet that is not forwarded is dropped and counted. With a
  TUN interface the system sends what a router sends (no route, no hop left, too long).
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
