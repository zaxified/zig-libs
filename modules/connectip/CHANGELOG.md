# `connectip` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **NO CONSUMER-VISIBLE CHANGE:** two tests of tunnels over HTTP/2 that share a connection: one client
  leaves with a thousand packets on their way to it, and 150 tunnels are closed while one stays. Both ended the
  connection until `http` was fixed the same day.
- **2027-01-01** — Over HTTP/2 up to four answers to requests for addresses wait for room in the client's window, in
  their order; a request beyond that ends the tunnel (`Stats.ended_stalled`).
- **2027-01-01** — The proxy serves tunnels over HTTP/2 (an extended CONNECT to an `http.Server` with
  `h2_connect_protocols = &.{connectip.token}` and an `h2_dispatcher`), in capsules on the stream. Such a tunnel holds
  no handler, no thread and no descriptor: `serve` returns as soon as it is open, and the thread that reads the
  device serves them all. A packet a client has no room for is dropped (`no_room`). The dispatcher's tasks have to
  be threads, not fibers. The thread of the device goes on after the device failed, for the idle time of these
  tunnels. Over HTTP/1.1 and HTTP/3 nothing changes.
- **2027-01-01** — Mutation audit of the whole module (489 mutants: 457 killed, 32 equivalent or not observable
  from a test, none open). What it changed beside the tests:
  - **`Proxy.serve` could return `error.Truncated` for a tunnel the proxy had ended itself**: when a write to a
    client that took nothing was given up, the bound cut the stream, and a handler whose read ended inside a capsule
    looked at the reason before the tunnel's other thread had recorded it. `serve` now decides after that thread
    is gone, and a write that failed stands over what the read found.
  - A target whose last label is `0x` and nothing is refused like every other label that an old reader of
    addresses takes for a number (`host.0x`).
  - The stream's thread had a branch for a wake that nothing sends any more; it is gone.
  - Tests that the audit asked for, by what they hold: a proxy of longer packets to the octet of its limit; a read
    beside a write that stands, under TLS; a place in the table that is held; packets of one side alone against
    the idle limit; `no_room` at the proxy and at a link, and `error.QueueFull`; descriptors counted before and
    after a tunnel's whole life; the errors a `Link` ends with (`Closed`, `Malformed`, `TooMany`, `DeviceGone` at
    a read); the client's filter, its longest capsule, a datagram of another Context ID; on a TUN interface the
    bound of sixteen addresses, the metric and the scope of a route, a `clear` that could take nothing away.

- **2027-01-01** — Review before the first merge (two independent read-only reviews; the three HIGH findings were
  each reproduced by a failing test first, then fixed):
  - **`Routing.apply` lost the tunnel's routes when the proxy replaced the interface's only IPv4 address**: the
    system drops an interface's IPv4 routes with its last address, silently. New addresses now go on before old
    ones come off, and after an address was taken away every remembered route is put there again.
  - **`Link.run` never returned when the proxy ended a tunnel of capsules while the link's thread stood in a write
    to the stream**: the stream is now cut before the thread is waited for. The same at the proxy: `serve` cuts
    the stream before it joins the tunnel's thread.
  - **A pool gave an address a handler had given to another tunnel**, and the second client was refused 503:
    `serve` now passes such a place over.
  - `Hops.take` takes one hop, from a packet of the device as it goes into a tunnel, and none from what comes out
    of one (RFC 9484 section 7.2; it took one each way).
  - Nothing that is of one link is forwarded either way: `packet.staysOnLink` (link-local, multicast, loopback,
    unspecified, IPv4 broadcast) is held against the source of what the device gives, too, and `Link` holds it
    against the destination of what its host sends.
  - `connect` asks a template of `https` only: `error.NotEncrypted`, unless `ConnectOptions.cleartext`. An answer
    over HTTP/3 without `ConnectOptions.http3` is `error.Http3ClientNeeded`; it used to be a tunnel that heard no
    QUIC datagram.
  - Capsules: a Request ID twice in one ADDRESS_REQUEST is malformed; a capsule with more entries than are kept is
    checked to its end, so one that is too long and malformed is malformed; `Address.isRefusal` (the unspecified
    address in its full length) replaces `isUnspecified` where a refusal is meant.
  - Templates: what stands outside the variables has to be of RFC 6570's literals, a `%` there begins a
    percent-encoded octet; `Template.encrypted`.
  - `Tun.open` always makes a new interface (`error.NameInUse` for a name that exists). `Routing.pin` refuses a
    way that is the tunnel's interface already (`error.ThroughTheTunnel`) and puts its route into
    `Routing.table`; `clear` keeps what the system would not take away.
  - The proxy: a write that stood for `stall_ms` counts in `ended_stalled` when it was the handler's own answer to
    a request for addresses, too; a device that fails at a write wakes the thread that reads it, which ends.
  - The fuzz harness reads any octets as each capsule against a walk by hand, with fewer entries kept than read.

- **2027-01-01** — New module: CONNECT-IP (RFC 9484), an IP tunnel through an HTTP server. `Proxy.serve` is one call
  from a handler of `http.Server` (HTTP/1.1) or `http3.Server`: it reads the scope out of the request by a URI
  Template, gives the client one address of each pool (or the handler's), says where it routes to, and forwards
  packets between the client and one device for all tunnels; a packet passes only from an assigned source to a
  routed destination inside the request's scope, and refusals carry `Proxy-Status`. `connect` is the client through
  `http.Client`, with `Tunnel.send`, `receive` and `next` (ADDRESS_ASSIGN, ROUTE_ADVERTISEMENT, ADDRESS_REQUEST);
  `Link` runs a tunnel on a device; `Tun` is a TUN interface of Linux and `Routing` puts a tunnel's addresses and
  routes on it through `netlink`. Packets are QUIC datagrams when both sides of an HTTP/3 connection have them,
  DATAGRAM capsules on the stream otherwise. Verified against connect-ip-go v0.9.0 in both directions
  (`zig build interop-connectip`). The fuzz driver found one defect before the first merge: an IPv6 packet whose
  ninth extension header was a later fragment passed the limit of eight.
