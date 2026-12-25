# traceroute

ICMP-echo path discovery: TTL-stepped probes → per-hop addresses + RTTs.
The classic method — ICMP Echo Requests with increasing IP TTL; each router
that expires the TTL answers Time Exceeded (its source address = that hop),
the destination answers Echo Reply (path complete), a Destination
Unreachable terminates the trace with its code recorded. Responses are
correlated to their probe via the echo ident + sequence quoted inside the
ICMP error, so late answers still land in the right hop slot.

**Responses are not authenticated.** ICMP has no such mechanism, so any host
that can reach this process's socket and guess (or read off the wire) the
probe's ident+sequence can attribute itself to a hop — this is path
*measurement*, the same caveat every traceroute-family tool carries, not
proof that a given router or the destination actually sits on the path. See
SPEC.md "Threat model" for exactly what is and is not checked.

- No pure-Zig traceroute engine exists.
- **Platform:** linux — the live path is a raw ICMP socket (`icmp.Socket`,
  CAP_NET_RAW) or, without that capability, an unprivileged ping socket (ICMP
  method) or a UDP socket's error queue (UDP method; `Options.socket`); the TCP
  method needs no privilege at all. Per-probe `IP_TTL` /
  `IPV6_UNICAST_HOPS`; the hop state machine itself is pure and runs behind
  an injectable `Transport` seam.
- **Model after:** traceroute(8) / mtr (ICMP, UDP and TCP methods; parallel,
  flow-stable (Paris), RFC 4950 and RFC 5837; see SPEC.md for what is left out).
- **Deps:** `icmp` (echo codec + error parsing + raw socket), `netaddr`
  (address type/parse/format), `latency-stats` (per-hop min/avg/max/loss).

Not provided: ASN/reverse-DNS annotation, MTU discovery, a non-Linux live path, half-open raw SYN probes, adaptive waits and Dublin-style branch enumeration; the reasons are in SPEC *What is deliberately not done*, the one open item in *Backlog / deferred*.

Continuous mode (mtr): `Mtr` / `LiveMtr` — `round()` probes every TTL once,
paced, and keeps per-hop running statistics (`MtrHop`: sent/received/loss,
last/avg/best/worst, jitter, responders); rounds are at least `interval_ms`
apart (enforced, floor 100 ms). `Mtr.on_answer` reports each answer as it
arrives, for a display that should not wait for the round's end;
[`example-apps/tiny-mtr`](../../example-apps/tiny-mtr/) is a whole program on it.

Many destinations at once: `MtrSet` / `LiveMtrSet` — one socket per address
family, members added and removed between rounds, each an `Mtr`. Hops where
the members' paths run through the same routers get one probe per round,
not one per member, and every member records that answer
(`Member.sharedLastRound()`), so routers that limit their ICMP answers per
source do not show false loss when several traces cross them; each member
re-probes its whole path itself every `verify_every` rounds to notice a path
that left the shared routers.

Result model: `Trace { hops, reached, unreachable_code, transport_err, dest }`;
`Hop { ttl, probes }` with `stats()` (via latency-stats) and
`distinctAddresses()` (load-balanced hops answer from more than one
address); `Probe { kind: reply|time_exceeded|dest_unreachable|timeout,
address, rtt_ns, code }` — a `timeout` probe is traceroute's `*`.

A transport failure (the socket itself breaking, not a missing reply) does not discard
the trace: `traceWith`/`trace` still return a `Trace`, with `transport_err` set and
`hops`/`probes` holding whatever was collected before the failure — eight good hops
then a broken socket is a useful partial path, the same way `reached`/`unreachable_code`
already tell you the other two ways a trace can stop early. Only `error.InvalidOptions`
and `error.OutOfMemory` are real Zig errors, because neither has a partial trace to
show for it — they happen before any probe is sent.

Three probe methods (`Options.method`): `.icmp` (the default; `traceroute -I`,
mtr), `.udp` (traceroute(8)'s default: UDP to port 33434 upwards, the
destination answers Port Unreachable — the method that still works where ICMP
echo is filtered) and `.tcp` (a non-blocking connect per probe to `Options.dst_port`,
default 80, no privilege needed; the destination answers SYN-ACK or RST). Further options:
`parallel` / `send_gap_ms` (probes in flight, traceroute(8)'s `-N` / `-z`),
`flow_stable` (Paris probes: the 5-tuple stays constant), `max_silent_hops` (mtr's `-U`). Routers that quote an RFC 4950 MPLS label stack in an RFC
4884 extension get it on the hop (`Probe.mpls`, what `traceroute -e` shows).
On a multi-homed host, `Options.iface` / `.source` / `.tos` / `.fwmark` pick
the egress for the live `trace`; `.source_port` fixes the UDP method's source
port (traceroute(8)'s `--sport`).

An IPv6 link-local destination or source needs `Options.scope_id`, the
interface index (the zone of `fe80::1%eth0`).

```zig
const traceroute = @import("traceroute");
const netaddr = @import("netaddr");

const dest = netaddr.parseIp("192.0.2.1").?;
var tr = try traceroute.trace(gpa, dest, .{
    .max_hops = 30,
    .probes_per_hop = 3,
    .timeout_ms = 1000,
});
defer tr.deinit(gpa);
for (tr.hops) |hop| {
    const st = hop.stats(); // min/avg/max RTT, loss %
    _ = st;
    for (hop.probes[0].mpls.slice()) |l| _ = .{ l.label, l.tc, l.ttl };
}

// UDP probes out of a chosen interface:
var tr2 = try traceroute.trace(gpa, dest, .{ .method = .udp, .iface = "wan2" });
defer tr2.deinit(gpa);
```

Tests are offline-first: the hop state machine runs against a fake
transport feeding canned ICMP response bytes (Time Exceeded, Echo Reply,
Destination Unreachable, drops, late replies, load-balanced hops, malformed
input) through the real `icmp.echo` parsers on a deterministic virtual
clock. Live tests trace 127.0.0.1 over a raw socket (only with
CAP_NET_RAW) and over a ping socket (only where `ping_group_range` allows
it); both skip otherwise.

Provenance: original work of the zig-libs authors (MIT); clean-room from the
classic traceroute(8)/mtr ICMP method (Van Jacobson's TTL-stepping, a public
technique) and RFC 792 ICMP message formats via the sibling `icmp` codec. No
traceroute, mtr or other third-party source consulted or copied — behavior
only. DATA: `src/kernel_oracle_vectors.zig` holds what real Linux routers
(namespace chains built by our tooling, `tools/kernel_oracle.py`) sent back to
this module's own probes; traceroute(8) was run on the same paths as a black
box — observed behaviour, exempt per root `NOTICE` §0.