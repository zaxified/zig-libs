// SPDX-License-Identifier: MIT

//! traceroute — ICMP-echo path discovery (TTL-stepped probes → per-hop
//! addresses + RTTs), built on the sibling `icmp` module's wire codec.
//!
//! The classic method: send ICMP Echo Requests with increasing IP TTL
//! (1, 2, 3, …). Each intermediate router that decrements the TTL to zero
//! answers with ICMP Time Exceeded — its source address is that hop. The
//! destination answers with an Echo Reply (path complete); an ICMP
//! Destination Unreachable also terminates the trace (the code is
//! recorded). Responses are correlated to the probe that triggered them via
//! the echo ident + sequence quoted inside the ICMP error (parsed by
//! `icmp.echo.parseV4`/`parseV6`), so even a response that arrives after
//! its probe already timed out is attributed to the right hop slot.
//!
//! Layers:
//!
//!  * `traceWith` — the hop state machine behind an injectable `Transport`
//!    seam (send probe with TTL / receive bytes + source / clock), fully
//!    offline-testable from canned packet bytes.
//!  * `LinuxTransport` + `trace` — the live path: a raw ICMP socket via
//!    `icmp.Socket` (CAP_NET_RAW) or, for the ICMP method, an unprivileged
//!    ping socket whose error queue carries the routers' answers
//!    (`SocketKind`), per-probe TTL via setsockopt IP_TTL /
//!    IPV6_UNICAST_HOPS, ppoll for the probe timeout.
//!
//!  * `Mtr` / `LiveMtr` — continuous mode (mtr): rounds of one probe per
//!    TTL, paced, with per-hop running statistics.
//!
//! By default one probe is in flight, so every RTT is unambiguous and no
//! router sees a burst; `Options.parallel` opens a window, traceroute(8)'s
//! `-N`, with the end of the trace still the lowest terminal TTL. Malformed
//! or hostile ICMP bytes never panic: `icmp.echo` parsing is bounds-checked
//! and anything unrecognized is ignored while the probe's timeout keeps
//! counting; a probe that never gets an answer becomes a `.timeout` entry
//! (traceroute's `*`). Hop count and probes per hop are bounded
//! (`Options.validate`).
//!
//! **Real-capture anchor.** The canned-bytes tests below are hand-built RFC
//! 792 shapes, never checked against a real kernel. A separate "real-capture
//! goldens" section near the end of this file freezes bytes captured from an
//! ACTUAL Linux network stack: a genuine Time Exceeded from a real forwarding
//! router, a genuine Destination Host Unreachable from a real routing-table
//! miss, and a genuine Echo Reply — all captured inside a throwaway,
//! unprivileged `unshare --user --net` sandbox (two nested `unshare --net`
//! namespaces joined by a veth pair, one of them doing real IPv4 forwarding
//! with `net.ipv4.ip_forward=1`, entirely inside the sandbox's own user
//! namespace). No sudo, no setcap, nothing on the host changed — every
//! namespace and interface vanished when the capturing shell exited. This is
//! the traceroute equivalent of the sibling `icmp` module's own real-capture
//! section (see `../../icmp/src/echo.zig`), but goes one step further: that
//! module's notes say time_exceeded needs "CAP_NET_RAW on the host itself"
//! and calls it out of scope — a plain loopback send genuinely cannot
//! produce it (loopback delivery never enters the kernel's *forwarding*
//! path, so no TTL is ever decremented against a router). A second veth-
//! connected namespace acting as a real one-hop router sidesteps that
//! entirely: it is a real Linux router, forwarding real packets, decrementing
//! a real TTL to zero — no elevated host privilege needed, only two more
//! disposable namespaces. What is still NOT captured this way, and why: a
//! load-balanced hop (would need >= 2 real parallel routers on the same TTL,
//! not attempted), IPv6 (the topology above was only built for v4), and a
//! path longer than one real hop (this module's per-hop classification logic
//! is exercised identically regardless of hop count once one real hop is
//! proven, so a longer chain would add sandbox complexity without covering
//! any new code path). The existing loopback-gated live test below (`trace
//! to 127.0.0.1`) remains a real-CAP_NET_RAW reachability smoke test on
//! whatever host runs it, but by itself could only ever prove Echo Reply —
//! never Time Exceeded or Destination Unreachable, which is exactly the gap
//! the real-capture section closes offline.
//!
//! Basic usage (live; CAP_NET_RAW, or a ping socket for the ICMP method):
//!
//! ```zig
//! const traceroute = @import("traceroute");
//! const netaddr = @import("netaddr");
//!
//! const dest = netaddr.parseIp("192.0.2.1").?;
//! var tr = try traceroute.trace(gpa, dest, .{});
//! defer tr.deinit(gpa);
//! for (tr.hops) |hop| {
//!     const st = hop.stats(); // per-hop min/avg/max via latency-stats
//!     _ = st;
//! }
//! ```
//!
//! Provenance: clean-room — models the classic traceroute(8) / mtr ICMP
//! method (a public technique: Van Jacobson's TTL-stepping applied to ICMP
//! Echo) and RFC 792 (ICMP message formats, via the sibling `icmp` codec).
//! No traceroute, mtr or other third-party source consulted or copied —
//! behavior only. See ../../../NOTICE.

const std = @import("std");
const builtin = @import("builtin");
const icmp = @import("icmp");
const echo = icmp.echo;
const netaddr = @import("netaddr");
const latency = @import("latency-stats");

const linux = std.os.linux;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "ICMP-echo path discovery — TTL-stepped probes, per-hop address + RTT stats, ICMP, UDP and TCP, flow-stable (Paris) probes, continuous (mtr) mode, unprivileged via ping sockets",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "**linux**",
    .targets = .{ .linux64, .linux32 },
    .platform = .linux, // live path = raw or ping ICMP socket (icmp.Socket); engine is pure
    .role = .client,
    .concurrency = .single_owner, // one trace run owns its transport + buffers
    .model_after = "traceroute(8) / mtr (ICMP and UDP methods)",
    .deps = .{ "icmp", "netaddr", "latency-stats" },
};

// ── result model ────────────────────────────────────────────────────────────

/// One probe's outcome at a hop.
pub const Probe = struct {
    kind: Kind = .timeout,
    /// Source address of the response (the router / destination); null for
    /// `.timeout` (and for responses whose transport gave no source).
    address: ?netaddr.Ip = null,
    /// Round-trip time, send → matching response. Null for `.timeout`.
    rtt_ns: ?u64 = null,
    /// ICMP code for `.dest_unreachable` (RFC 792: 0 net, 1 host, 3 port,
    /// 13 administratively prohibited, …), and for a UDP-method `.reply`
    /// (the destination's own Port Unreachable: 3 on IPv4, 4 on IPv6).
    code: ?u8 = null,
    /// MPLS label stack the router quoted in an RFC 4950 extension of its
    /// ICMP error (RFC 4884 multi-part message) — what `traceroute -e`
    /// prints as `<MPLS:L=…>`. Empty when there was none.
    mpls: MplsStack = .{},
    /// RFC 5837 Interface Information objects the router quoted in the same
    /// extension structure (what `traceroute -e` prints as `{INC|...}`).
    /// Empty when there were none.
    if_info: IfInfoSet = .{},

    /// `reply` = the destination answered (Echo Reply for the ICMP method,
    /// its own Port Unreachable for the UDP method); `time_exceeded` = an
    /// intermediate router; `dest_unreachable` = terminal ICMP error;
    /// `timeout` = no answer (traceroute's `*`).
    pub const Kind = enum { reply, time_exceeded, dest_unreachable, timeout };
};

/// One MPLS label stack entry (RFC 3032 §2.1), as quoted by RFC 4950.
pub const MplsEntry = struct {
    label: u20,
    /// Traffic class (the former EXP bits, RFC 5462).
    tc: u3,
    /// S: bottom of the stack.
    bottom: bool,
    ttl: u8,
};

/// A bounded MPLS label stack (plain data, so `Probe` stays copyable).
pub const MplsStack = struct {
    entries: [max_mpls_labels]MplsEntry = undefined,
    len: u8 = 0,

    pub fn slice(m: *const MplsStack) []const MplsEntry {
        return m.entries[0..m.len];
    }
};

/// Labels kept per probe; deeper stacks are truncated (real ones are 1-3).
pub const max_mpls_labels = 8;

/// The part an RFC 5837 interface plays in the exchange (the two high bits of
/// the object's C-Type).
pub const IfRole = enum(u2) {
    /// The IP interface the datagram arrived on.
    incoming,
    /// A sub-IP component of that interface (a member of a bundle, a VLAN).
    sub_ip,
    /// The IP interface the datagram would have left by.
    outgoing,
    /// The next hop's interface (its address says which).
    next_hop,
};

/// Longest interface name RFC 5837 §4.3 carries (the 64-octet sub-object less
/// its length octet).
pub const max_if_name = 63;

/// One RFC 5837 Interface Information object. Each of the four fields is
/// optional on the wire; a name of length 0 means none was sent.
pub const IfInfo = struct {
    role: IfRole,
    ifindex: ?u32 = null,
    addr: ?netaddr.Ip = null,
    name: [max_if_name]u8 = undefined,
    name_len: u8 = 0,
    mtu: ?u32 = null,

    pub fn nameSlice(i: *const IfInfo) []const u8 {
        return i.name[0..i.name_len];
    }
};

/// RFC 5837 §4.5 allows one object per role, so four at most.
pub const max_if_infos = 4;

/// A bounded set of Interface Information objects (plain data, so `Probe`
/// stays copyable), in wire order.
pub const IfInfoSet = struct {
    items: [max_if_infos]IfInfo = undefined,
    len: u8 = 0,

    pub fn slice(s: *const IfInfoSet) []const IfInfo {
        return s.items[0..s.len];
    }
};

/// One TTL step: `probes.len == Options.probes_per_hop`.
pub const Hop = struct {
    ttl: u8,
    /// Slice into `Trace.probes`; owned by the `Trace`.
    probes: []const Probe,

    /// Per-hop RTT statistics (min/avg/max/stddev/loss) over the hop's
    /// probes, via `latency-stats` — timeouts count as losses.
    pub fn stats(hop: Hop) latency.Stats {
        // Streamed through an Accumulator (no fixed scratch array), so a
        // hand-built `Hop` with more than `max_probes_per_hop` probes is fine.
        var acc = latency.Accumulator.init();
        for (hop.probes) |p| {
            if (p.rtt_ns) |ns| acc.addSample(ns) else acc.addLoss();
        }
        return acc.snapshot();
    }

    /// The distinct responder addresses seen at this hop, in order of first
    /// appearance — more than one means a load-balanced path. A `buf` shorter
    /// than `probes.len` is allowed: the result is then truncated to
    /// `buf.len` addresses, so `result.len == buf.len` means "at least that
    /// many" (`buf.len >= probes.len` always suffices).
    pub fn distinctAddresses(hop: Hop, buf: []netaddr.Ip) []const netaddr.Ip {
        var n: usize = 0;
        for (hop.probes) |p| {
            const a = p.address orelse continue;
            const seen = for (buf[0..n]) |b| {
                if (b.eql(a)) break true;
            } else false;
            if (!seen) {
                if (n == buf.len) break;
                buf[n] = a;
                n += 1;
            }
        }
        return buf[0..n];
    }

    /// First responder address at this hop, if any probe was answered.
    pub fn address(hop: Hop) ?netaddr.Ip {
        for (hop.probes) |p| {
            if (p.address) |a| return a;
        }
        return null;
    }
};

/// A completed (or partial) trace. Free with `deinit`.
pub const Trace = struct {
    dest: netaddr.Ip,
    /// True when the destination sent an Echo Reply.
    reached: bool,
    /// Set when the trace terminated on ICMP Destination Unreachable.
    unreachable_code: ?u8,
    /// Set when the trace stopped early because the transport itself failed
    /// — `sendFn`/`recvFn` returning an error, not a per-probe timeout (a
    /// normal outcome, recorded on the `Probe` instead). `hops`/`probes`
    /// still hold whatever was collected before the failure: eight good hops
    /// then a send failure is a useful partial path, not nothing, and this
    /// is how a caller tells "stopped early, here is what I have" apart from
    /// "reached the destination" or "hit Destination Unreachable" — the
    /// same way those two are already told apart from each other.
    transport_err: ?TransportError = null,
    /// The probed hops, first_ttl first. Ends at the hop that reached the
    /// destination, terminated the trace (`unreachable_code`,
    /// `transport_err`), or at max_hops.
    hops: []Hop,
    /// Backing storage for every hop's probes.
    probes: []Probe,

    pub fn deinit(tr: *Trace, gpa: std.mem.Allocator) void {
        gpa.free(tr.hops);
        gpa.free(tr.probes);
        tr.* = undefined;
    }
};

// ── options ─────────────────────────────────────────────────────────────────

/// Upper bound on `Options.probes_per_hop` (keeps per-hop scratch fixed).
pub const max_probes_per_hop = 16;

/// Upper bound on `Options.parallel`.
pub const max_parallel = 16;

/// `Options.flow_stable`, UDP: the payload word that sets the checksum, then
/// the id again, for answers that quote that far and for the path that never
/// sees the UDP header (`errQueuePacket`).
const min_flow_payload = 4;

/// Upper bound on `Options.payload_size` (bytes after the 8-byte header).
pub const max_payload = 1024;

/// Upper bound on an `Options`'s worst-case wall-clock run time (probe count
/// times `timeout_ms`; every probe timing out is the worst case). A1 F6/F8:
/// `max_hops`, `probes_per_hop` and `timeout_ms` are each bounded on their
/// own, but nothing bounded their PRODUCT — the worst individually-legal
/// combination (255 hops x 16 probes x a u32-max timeout) is 4080 probes
/// worth ~202,817 days, and those same 4080 probes at `max_payload` also put
/// ~4.2 MB on the wire toward one address with no rate limit. 30 minutes is
/// far past any legitimate interactive or scripted use of this module and
/// comfortably clears realistic large scans (e.g. 64 hops x 5 probes x 3 s
/// = 16 min); `Options.validate` rejects anything past it.
pub const max_run_ms: u64 = 30 * 60 * 1000;

/// How probes are sent. traceroute(8) defaults to `.udp`; mtr and
/// `traceroute -I` use `.icmp`. A network that drops ICMP echo shows a wall
/// of `*` with `.icmp` and usually not with `.udp`, and vice versa.
pub const Method = enum {
    /// ICMP Echo Request; the destination answers Echo Reply.
    icmp,
    /// UDP datagrams to `udp_port_base + k`; the destination answers ICMP
    /// Port Unreachable (nothing should listen on those ports).
    udp,
    /// A TCP connection attempt to `dst_port`, one socket per probe; needs no
    /// privilege. The destination answers with a SYN-ACK or an RST
    /// (`Probe.code`: `tcp_syn_ack`, `tcp_rst`); routers' ICMP errors reach the
    /// socket's error queue, and the kernel has checked the quoted sequence
    /// number by then. Gets through where ICMP and UDP are filtered. Where the
    /// port is open the handshake completes: the application behind it sees a
    /// connection, which is reset at once.
    tcp,
};

/// `Probe.code` of a `.reply` to `Method.tcp`.
pub const tcp_syn_ack: u8 = 0;
pub const tcp_rst: u8 = 1;

/// The live path's ICMP socket.
pub const SocketKind = enum {
    /// Raw when the process may open one (CAP_NET_RAW), else the unprivileged
    /// path of `dgram`. Raw first: it also delivers the RFC 4884/4950
    /// extensions (MPLS labels).
    auto,
    /// A raw ICMP socket (CAP_NET_RAW).
    raw,
    /// No privilege. ICMP method: a ping socket (SOCK_DGRAM,
    /// IPPROTO_ICMP/ICMPV6; needs `net.ipv4.ping_group_range` to cover the
    /// process's group). UDP method: the UDP socket itself. The kernel
    /// delivers Time Exceeded / Destination Unreachable on the socket error
    /// queue (IP_RECVERR) as a type, code, the reporting router
    /// (SO_EE_OFFENDER) and what the probe carried; the transport rebuilds
    /// the RFC 792 message from them (`errQueuePacket`). The ICMP extension
    /// objects are not delivered, so `Probe.mpls` stays empty. A ping socket's
    /// echo identifier is the kernel's, so `trace` uses it as `Options.ident`.
    dgram,
};

pub const Options = struct {
    /// Highest TTL probed (inclusive). Bounded by the u8 TTL itself.
    max_hops: u8 = 30,
    /// Probes sent at each TTL (traceroute's default 3).
    probes_per_hop: u8 = 3,
    /// Per-probe reply timeout.
    timeout_ms: u32 = 1000,
    first_ttl: u8 = 1,
    /// ICMP echo payload bytes (zero-filled) after the 8-byte header.
    payload_size: u16 = 24,
    /// Echo identifier stamped on every probe. The live `trace` fills it
    /// from the socket; only responses quoting it are considered.
    ident: u16 = 0x7472, // "tr"
    /// First sequence number; probe #k is sent as `seq_base +% k`.
    seq_base: u16 = 1,
    method: Method = .icmp,
    /// UDP method: probe #k goes to destination port `udp_port_base + k`
    /// (traceroute(8)'s classic 33434 upwards); a reply is matched by the
    /// quoted destination port. The source port is the correlation token
    /// (`ident`): the live `trace` uses the socket's bound port.
    udp_port_base: u16 = 33434,
    /// TCP method: the destination port (traceroute's `-p`, 80 there too).
    dst_port: u16 = 80,
    /// Probes in flight at once (traceroute's `-N`, default 16 there). 1 sends
    /// the next probe only when the last one is answered or timed out. More
    /// bursts toward routers that rate-limit their Time Exceeded (RFC 1812
    /// 4.3.2.8, RFC 4443 2.4(f)): give it `send_gap_ms`, or stay around 4-8.
    parallel: u8 = 1,
    /// Least time between two sends (traceroute's `-z`).
    send_gap_ms: u32 = 0,
    /// Stop after this many hops in a row without any answer, once some hop
    /// has answered (mtr's `-U`); they stay in the result. Null: go on to
    /// `max_hops`.
    max_silent_hops: ?u8 = null,
    /// Keep what per-flow load balancers hash constant for the whole trace, so
    /// it follows one path (Paris traceroute). UDP: every probe goes to
    /// `udp_port_base` and the probe id travels in the payload and, through the
    /// first payload word, as the UDP checksum (`payload_size` >= 4): the payload
    /// copy where a router quotes that much, else the checksum, which a NAT or
    /// a checksum not yet computed by offload can spoil, leaving that hop a `*`.
    /// ICMP: the ICMP checksum stays constant, the id is the sequence number and
    /// the identifier compensates; not on a ping socket, which rewrites the
    /// identifier.
    flow_stable: bool = false,
    /// Value of the payload bytes (mtr's `-B`).
    payload_fill: u8 = 0,

    // Live path only (`trace`); `traceWith` ignores them — the injected
    // transport decides where packets go.
    /// Bind to this interface (SO_BINDTODEVICE) — pick the egress on a
    /// multi-homed host.
    iface: ?[]const u8 = null,
    /// Source address to send from.
    source: ?netaddr.Ip = null,
    /// Interface index that scopes an IPv6 link-local destination or `source`
    /// (the zone of `fe80::1%eth0`); the kernel cannot send to one without it,
    /// and `iface` does not supply it. Ignored for every other address.
    scope_id: u32 = 0,
    /// UDP method: send from this source port (traceroute(8)'s `--sport`,
    /// e.g. for a firewall pinhole) instead of a kernel-chosen ephemeral
    /// one. It is still the correlation token (`LinuxTransport.ident`).
    source_port: ?u16 = null,
    /// IP TOS / IPv6 traffic class of the probes.
    tos: ?u8 = null,
    /// Routing mark (SO_MARK, policy routing); needs CAP_NET_ADMIN.
    fwmark: ?u32 = null,
    /// Which ICMP socket receives the answers (live path). See `SocketKind`.
    socket: SocketKind = .auto,

    pub fn validate(o: Options) error{InvalidOptions}!void {
        if (o.first_ttl == 0 or o.max_hops < o.first_ttl) return error.InvalidOptions;
        if (o.probes_per_hop == 0 or o.probes_per_hop > max_probes_per_hop) return error.InvalidOptions;
        if (o.timeout_ms == 0) return error.InvalidOptions;
        if (o.payload_size > max_payload) return error.InvalidOptions;
        if (o.parallel == 0 or o.parallel > max_parallel) return error.InvalidOptions;
        if (o.send_gap_ms > 1000) return error.InvalidOptions;
        if (o.max_silent_hops == 0) return error.InvalidOptions;
        if (o.flow_stable) switch (o.method) {
            .icmp => if (o.socket == .dgram) return error.InvalidOptions,
            .udp => if (o.payload_size < min_flow_payload) return error.InvalidOptions,
            // One 4-tuple: a fixed source port, and one attempt at a time.
            .tcp => if (o.source_port == null) return error.InvalidOptions,
        };
        if (o.method == .tcp) {
            if (o.dst_port == 0) return error.InvalidOptions;
            if (o.source_port != null and o.parallel > 1) return error.InvalidOptions;
        }
        if (o.method == .udp and o.flow_stable) {
            if (o.udp_port_base == 0) return error.InvalidOptions;
        } else if (o.method == .udp) {
            // Every probe needs its own, non-zero destination port.
            const probes_total: u32 = (@as(u32, o.max_hops) - o.first_ttl + 1) * o.probes_per_hop;
            if (o.udp_port_base == 0 or @as(u32, o.udp_port_base) + probes_total - 1 > std.math.maxInt(u16))
                return error.InvalidOptions;
        }
        // A1 F6/F8: bound the PRODUCT, not just each field — see max_run_ms.
        const hop_count: u64 = @as(u64, o.max_hops - o.first_ttl) + 1;
        const total_probes: u64 = hop_count * @as(u64, o.probes_per_hop);
        const worst_case_ms: u64 = total_probes * @as(u64, o.timeout_ms);
        if (worst_case_ms > max_run_ms) return error.InvalidOptions;
    }
};

// ── transport seam ──────────────────────────────────────────────────────────

pub const TransportError = error{ SendFailed, RecvFailed };

/// One received packet, as the engine sees it.
pub const Packet = struct {
    /// Bytes written into the buffer passed to `recvFn`.
    len: usize,
    /// Source address of the packet, when the transport knows it.
    from: ?netaddr.Ip = null,
};

/// The socket seam: everything the hop state machine needs from the outside
/// world, injectable so the engine is offline-testable from canned bytes.
pub const Transport = struct {
    ctx: *anyopaque,
    /// True when received IPv4 packets start with the IP header (raw
    /// sockets do that; ICMPv6 sockets never deliver the IPv6 header).
    strip_ip_header: bool = false,
    /// Send one echo-request probe with the given IP TTL / hop limit.
    sendFn: *const fn (ctx: *anyopaque, ttl: u8, packet: []const u8) TransportError!void,
    /// UDP method: send `payload` to the destination's `dst_port` with this
    /// TTL. Null for a transport that cannot (`traceWith` then refuses
    /// `Method.udp` with `error.InvalidOptions`).
    sendUdpFn: ?*const fn (ctx: *anyopaque, ttl: u8, dst_port: u16, payload: []const u8) TransportError!void = null,
    /// `MtrSet`: send one echo-request probe to `dest` (not the transport's
    /// own destination) with the given TTL. Null for a transport that
    /// cannot (`MtrSet.round` then fails with `error.SendFailed`).
    sendToFn: ?*const fn (ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, packet: []const u8) TransportError!void = null,
    /// Receive one packet into `buf` within `timeout_ns`; null on timeout.
    recvFn: *const fn (ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet,
    /// Monotonic clock, nanoseconds.
    nowFn: *const fn (ctx: *anyopaque) u64,
    /// The source address probes leave with, for `Options.flow_stable` over
    /// UDP: the checksum covers it. Null: `traceWith` refuses that combination.
    flow_source: ?netaddr.Ip = null,
    /// TCP method: start a connection attempt with this TTL under the id
    /// `wire`. Null for a transport that cannot (`traceWith` then refuses
    /// `Method.tcp` with `error.InvalidOptions`).
    sendTcpFn: ?*const fn (ctx: *anyopaque, ttl: u8, dst_port: u16, wire: u16) TransportError!void = null,
    /// TCP method: the next attempt that finished, within `timeout_ns`; null
    /// on timeout. Its packets never reach `recvFn`.
    recvTcpFn: ?*const fn (ctx: *anyopaque, timeout_ns: u64) TransportError!?TcpEvent = null,
    /// `MtrSet`, UDP and TCP methods: as `sendUdpFn` and `sendTcpFn`, to `dest`
    /// rather than the transport's own destination.
    sendUdpToFn: ?*const fn (ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, dst_port: u16, payload: []const u8) TransportError!void = null,
    sendTcpToFn: ?*const fn (ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, dst_port: u16, wire: u16) TransportError!void = null,
    /// `MtrSet`, `flow_stable` over UDP: `flow_source` for one destination.
    flowSourceFn: ?*const fn (ctx: *anyopaque, dest: netaddr.Ip) ?netaddr.Ip = null,
};

/// How one TCP attempt ended. The socket identifies the probe, so there is no
/// packet to parse; the kernel has matched any ICMP error to the connection.
pub const TcpEvent = struct {
    wire: u16,
    kind: enum { time_exceeded, unreachable_, syn_ack, rst },
    /// The router that reported it (`time_exceeded`, `unreachable_`).
    from: ?netaddr.Ip = null,
    /// `unreachable_`: the ICMP code.
    code: u8 = 0,
};

// ── the hop state machine ───────────────────────────────────────────────────

/// What has no partial `Trace` to show for it: neither happens after any
/// probe has been sent, so there is nothing yet to return alongside the
/// error. A transport failure mid-trace is different — see `Trace.transport_err`.
pub const TraceError = error{ InvalidOptions, OutOfMemory };

/// Trace the path to `dest` through an injected transport. The receive loop
/// is bounded by `Transport.nowFn`, which must be a monotonic clock that
/// advances (a frozen clock with a transport that keeps returning packets
/// never reaches the probe deadline). Up to `Options.parallel` probes are in
/// flight (one by default); each TTL gets `probes_per_hop` probes; the trace
/// stops after the hop where the destination replied (`reached`), a
/// Destination Unreachable arrived (`unreachable_code`), the transport
/// itself failed (`transport_err` — the returned `Trace` still holds
/// whatever hops were collected before that), `Options.max_silent_hops` ran
/// out, or at `max_hops`.
pub fn traceWith(
    gpa: std.mem.Allocator,
    t: Transport,
    dest: netaddr.Ip,
    opts: Options,
) TraceError!Trace {
    try opts.validate();
    if (opts.method == .udp and t.sendUdpFn == null) return error.InvalidOptions;
    if (opts.method == .tcp and (t.sendTcpFn == null or t.recvTcpFn == null)) return error.InvalidOptions;
    if (opts.method == .udp and opts.flow_stable and !sameFamily(t.flow_source, dest)) return error.InvalidOptions;

    const family: echo.Family = switch (dest) {
        .v4 => .v4,
        .v6 => .v6,
    };
    const ppn: usize = opts.probes_per_hop;
    const hop_capacity: usize = @as(usize, opts.max_hops - opts.first_ttl) + 1;
    const total = hop_capacity * ppn; // <= 255 * 16, always fits the u16 seq space

    // Flat probe slots: slot k = hop (k / ppn), probe (k % ppn). The wire
    // id is `base +% k`, so any response — even a late one — maps back to its
    // slot via the quoted ident/seq or port.
    const probes = try gpa.alloc(Probe, total);
    defer gpa.free(probes);
    @memset(probes, .{});
    const send_times = try gpa.alloc(?u64, total);
    defer gpa.free(send_times);
    @memset(send_times, null);

    var prober: Prober = .{
        .t = t,
        .dest = dest,
        .family = family,
        .method = opts.method,
        .ident = opts.ident,
        .payload_size = opts.payload_size,
        .payload_fill = opts.payload_fill,
        .flow_stable = opts.flow_stable,
        .udp_port = opts.udp_port_base,
        .tcp_port = opts.dst_port,
        .flow_source = t.flow_source,
    };
    const base: u16 = switch (opts.method) {
        .icmp, .tcp => opts.seq_base,
        // The id is a checksum: never 0 ("none") or 0xffff (its other zero).
        .udp => if (opts.flow_stable)
            1 + opts.seq_base % (0xfffe - @as(u16, @intCast(total)))
        else
            // validate() proved base + slot never passes 65535.
            opts.udp_port_base,
    };
    const timeout_ns = @as(u64, opts.timeout_ms) * std.time.ns_per_ms;
    const gap_ns = @as(u64, opts.send_gap_ms) * std.time.ns_per_ms;
    const parallel: usize = opts.parallel;

    var reached = false;
    var unreachable_code: ?u8 = null;
    var transport_err: ?TransportError = null;
    var w: ProbeWindow = .{ .limit = total, .ppn = ppn, .max_silent_hops = opts.max_silent_hops };
    // When the next send may go, once `send_gap_ms` holds it back; 0 = now.
    var next_send: u64 = 0;

    // A transport failure stops the trace, but — unlike InvalidOptions and
    // OutOfMemory above, which happen before any probe is sent — hops already
    // collected are real data: no `try`/`return`, so the packing below still
    // hands back a partial `Trace` with `transport_err` set.
    run: while (true) {
        while (w.head < w.next and w.head < w.limit and probes[w.head].kind != .timeout) w.settle(probes);
        if (w.next >= w.limit and w.head >= w.limit) break;

        if (w.next < w.limit and w.in_flight < parallel and next_send == 0) {
            const slot = w.next;
            const ttl: u8 = opts.first_ttl + @as(u8, @intCast(slot / ppn));
            // What is still in flight may yet answer: wait for it, send no more.
            prober.send(ttl, base +% @as(u16, @intCast(slot))) catch |err| {
                transport_err = err;
                w.limit = w.next;
                continue;
            };
            const sent_at = t.nowFn(t.ctx);
            send_times[slot] = sent_at;
            w.next += 1;
            w.in_flight += 1;
            if (gap_ns != 0) next_send = sent_at +| gap_ns;
            continue;
        }

        const now = t.nowFn(t.ctx);
        // Saturating: the clock is the injected transport's, and a value near
        // maxInt(u64) must not overflow a deadline.
        if (w.head < w.next and w.head < w.limit and now >= send_times[w.head].? +| timeout_ns) {
            w.settle(probes); // timeout → the slot stays `*`
            continue;
        }
        if (next_send != 0 and now >= next_send) {
            next_send = 0;
            continue;
        }
        var until: u64 = std.math.maxInt(u64);
        if (w.head < w.next and w.head < w.limit) until = send_times[w.head].? +| timeout_ns;
        const for_gap = next_send != 0 and next_send < until and w.next < w.limit and w.in_flight < parallel;
        if (for_gap) until = next_send;

        const got = (prober.recv(until - now) catch |err| {
            transport_err = err;
            break :run;
        }) orelse {
            if (for_gap) next_send = 0 else w.settle(probes);
            continue;
        };
        const a = got.answer orelse continue;
        const j = slotOf(a.wire, base, total) orelse continue;
        const st = send_times[j] orelse continue; // not sent yet: spoof
        // A1 F12: a slot that already has a real answer keeps it — the first
        // non-timeout write wins, not the last. Otherwise a duplicate or
        // spoofed packet for an already-resolved slot silently overwrites its
        // address/RTT (and could re-trigger `unreachable_code`/terminate the
        // trace) with no test able to see it happen.
        if (probes[j].kind != .timeout) continue;
        var answered = a.probe;
        answered.rtt_ns = got.at -| st;
        probes[j] = answered;
        if (j >= w.head) w.in_flight -= 1;
        switch (answered.kind) {
            .reply => reached = true,
            .dest_unreachable => unreachable_code = answered.code,
            .time_exceeded, .timeout => continue,
        }
        // A terminal hop gets its full probe count, like the destination's:
        // traceroute(8) prints `!X` for each probe. It used to stop after the
        // first error and leave the rest of the hop `.timeout` -- a `*`, i.e. a
        // loss in `Hop.stats`, for probes that were never sent (kernel oracle
        // 2026-10-05). With a window the end is the LOWEST terminal TTL, not
        // the first to arrive: probes above it were beyond the destination.
        // One at a time, the hop being sent is the end, whichever probe a late
        // answer belongs to.
        const end_hop = if (parallel == 1) (w.next - 1) / ppn else j / ppn;
        w.limit = @min(w.limit, (end_hop + 1) * ppn);
    }

    // Hops with at least one attempted probe, and none past the end.
    const hops_used = (@min(w.next, w.limit) + ppn - 1) / ppn;

    // Answers above the lowest terminal TTL are not in the result, so what
    // they said must not be either.
    if (parallel > 1) {
        reached = false;
        unreachable_code = null;
        for (probes[0 .. hops_used * ppn]) |p| switch (p.kind) {
            .reply => reached = true,
            .dest_unreachable => unreachable_code = p.code,
            .time_exceeded, .timeout => {},
        };
    }

    // Exact-size result: copy the used prefix so Trace frees whole slices.
    const out_probes = try gpa.dupe(Probe, probes[0 .. hops_used * ppn]);
    errdefer gpa.free(out_probes);
    const out_hops = try gpa.alloc(Hop, hops_used);
    for (out_hops, 0..) |*h, i| {
        h.* = .{
            .ttl = opts.first_ttl + @as(u8, @intCast(i)),
            .probes = out_probes[i * ppn ..][0..ppn],
        };
    }
    return .{
        .dest = dest,
        .reached = reached,
        .unreachable_code = unreachable_code,
        .transport_err = transport_err,
        .hops = out_hops,
        .probes = out_probes,
    };
}

/// The slots `traceWith` works through: [0, next) were sent, [0, head) are
/// settled (answered, or past their deadline), and no slot at or above `limit`
/// is sent or reported.
const ProbeWindow = struct {
    next: usize = 0,
    head: usize = 0,
    limit: usize,
    /// Sent, unanswered, not past the deadline.
    in_flight: usize = 0,
    ppn: usize,
    max_silent_hops: ?u8,
    silent_hops: usize = 0,
    seen_hop: bool = false,

    fn settle(w: *ProbeWindow, probes: []const Probe) void {
        if (probes[w.head].kind == .timeout) w.in_flight -= 1;
        w.head += 1;
        if (w.head % w.ppn != 0) return;
        for (probes[w.head - w.ppn .. w.head]) |p| {
            if (p.kind != .timeout) {
                w.seen_hop = true;
                w.silent_hops = 0;
                return;
            }
        }
        w.silent_hops += 1;
        const most = w.max_silent_hops orelse return;
        if (w.seen_hop and w.silent_hops >= most) w.limit = @min(w.limit, w.head);
    }
};

/// One probing method: how a probe goes on the wire under its wire id (ICMP:
/// the echo sequence number, UDP: the destination port), and which id and
/// outcome a received packet reports. Everything that differs by method lives
/// here; slots, clocks and first-answer-wins are the engine's.
const Prober = struct {
    t: Transport,
    dest: netaddr.Ip,
    family: echo.Family,
    method: Method,
    ident: u16,
    payload_size: u16,
    payload_fill: u8,
    flow_stable: bool,
    /// `flow_stable` over UDP: the one destination port.
    udp_port: u16,
    tcp_port: u16,
    flow_source: ?netaddr.Ip = null,
    /// `MtrSet`: `dest` changes from probe to probe, through the `*ToFn`s.
    per_probe_dest: bool = false,
    pkt_buf: [echo.echo_header_len + max_payload]u8 = undefined,
    rbuf: [2048]u8 = undefined,

    /// `probe.rtt_ns` is left for the caller, which knows the send time.
    const Answer = struct { wire: u16, probe: Probe };
    /// `answer` is null for a packet that is not about one of our probes.
    const Received = struct { answer: ?Answer, at: u64 };
    /// A packet (in `rbuf`), or how a TCP attempt ended.
    const Incoming = struct { packet: []const u8 = &.{}, from: ?netaddr.Ip = null, event: ?TcpEvent = null, at: u64 };

    fn send(p: *Prober, ttl: u8, wire: u16) TransportError!void {
        switch (p.method) {
            .icmp => {
                const packet = p.pkt_buf[0 .. echo.echo_header_len + p.payload_size];
                @memset(packet, p.payload_fill);
                // `packet` is sliced to `echo_header_len + payload_size` just
                // above, so it cannot be short. A panic rather than
                // `unreachable`: `unreachable` is undefined behaviour in the
                // release modes, which is the fail-open shape this writer's
                // new signature exists to remove.
                const id = if (p.flow_stable) flowIdent(p.ident, wire) else p.ident;
                echo.writeEchoRequest(p.family, packet, id, wire) catch
                    @panic("traceroute: probe buffer smaller than the ICMP header");
                if (p.per_probe_dest) return p.t.sendToFn.?(p.t.ctx, p.dest, ttl, packet);
                return p.t.sendFn(p.t.ctx, ttl, packet);
            },
            .udp => {
                const payload = p.pkt_buf[0..p.payload_size];
                @memset(payload, p.payload_fill);
                var port = wire;
                if (p.flow_stable) {
                    // validate() proved the payload holds both words, the callers
                    // that `flow_source` is there and of the destination's family.
                    port = p.udp_port;
                    std.mem.writeInt(u16, payload[2..4], wire, .big);
                    std.mem.writeInt(u16, payload[0..2], flowWord(p.flow_source.?, p.dest, p.ident, port, payload, wire), .big);
                }
                if (p.per_probe_dest) return p.t.sendUdpToFn.?(p.t.ctx, p.dest, ttl, port, payload);
                return p.t.sendUdpFn.?(p.t.ctx, ttl, port, payload);
            },
            .tcp => {
                if (p.per_probe_dest) return p.t.sendTcpToFn.?(p.t.ctx, p.dest, ttl, p.tcp_port, wire);
                return p.t.sendTcpFn.?(p.t.ctx, ttl, p.tcp_port, wire);
            },
        }
    }

    /// The next received packet within `timeout_ns`; null on timeout.
    fn recv(p: *Prober, timeout_ns: u64) TransportError!?Received {
        const in = (try p.next(timeout_ns)) orelse return null;
        return .{ .answer = p.answerOf(in), .at = in.at };
    }

    /// What arrived within `timeout_ns`, not yet judged; null on timeout.
    fn next(p: *Prober, timeout_ns: u64) TransportError!?Incoming {
        if (p.method == .tcp) {
            const e = (try p.t.recvTcpFn.?(p.t.ctx, timeout_ns)) orelse return null;
            return .{ .event = e, .at = p.t.nowFn(p.t.ctx) };
        }
        const resp = (try p.t.recvFn(p.t.ctx, &p.rbuf, timeout_ns)) orelse return null;
        if (resp.len > p.rbuf.len) return error.RecvFailed;
        return .{ .packet = p.rbuf[0..resp.len], .from = resp.from, .at = p.t.nowFn(p.t.ctx) };
    }

    fn answerOf(p: *const Prober, in: Incoming) ?Answer {
        if (in.event) |e| return p.tcpAnswer(e);
        return p.classify(in.packet, in.from);
    }

    /// The wire id something claims, before knowing whose probe that is
    /// (`MtrSet` needs it to find the destination `answerOf` must check against).
    fn wireOf(p: *const Prober, in: Incoming) ?u16 {
        if (in.event) |e| return e.wire;
        switch (p.method) {
            .icmp => return answerSeq(p.family, in.packet, p.t.strip_ip_header),
            .udp => {
                const msg = icmpMessage(p.family, in.packet, p.t.strip_ip_header) orelse return null;
                const ue = parseUdpError(p.family, msg) orelse return null;
                return if (p.flow_stable) ue.payload_id orelse ue.checksum else ue.dport;
            },
            .tcp => return null,
        }
    }

    fn tcpAnswer(p: *const Prober, e: TcpEvent) Answer {
        return .{ .wire = e.wire, .probe = switch (e.kind) {
            .time_exceeded => .{ .kind = .time_exceeded, .address = e.from },
            .unreachable_ => .{ .kind = .dest_unreachable, .address = e.from, .code = e.code },
            .syn_ack => .{ .kind = .reply, .address = p.dest, .code = tcp_syn_ack },
            .rst => .{ .kind = .reply, .address = p.dest, .code = tcp_rst },
        } };
    }

    fn classify(p: *const Prober, pkt: []const u8, from: ?netaddr.Ip) ?Answer {
        const msg = icmpMessage(p.family, pkt, p.t.strip_ip_header) orelse return null;
        switch (p.method) {
            .icmp => {
                const a = classifyIcmp(p.family, pkt, p.t.strip_ip_header, msg, p.ident, p.flow_stable, p.dest, from) orelse return null;
                return .{ .wire = a.seq, .probe = a.probe };
            },
            .udp => {
                const ue = parseUdpError(p.family, msg) orelse return null;
                if (ue.sport != p.ident) return null;
                if (!quotedDestIs(p.dest, ue.quoted_dst)) return null; // A1 F3, see classifyIcmp
                if (p.flow_stable and ue.dport != p.udp_port) return null;
                const wire = if (p.flow_stable) ue.payload_id orelse ue.checksum else ue.dport;
                switch (ue.kind) {
                    .time_exceeded => return .{ .wire = wire, .probe = .{
                        .kind = .time_exceeded,
                        .address = from,
                        .mpls = mplsOf(p.family, msg),
                        .if_info = ifInfoOf(p.family, msg),
                    } },
                    .dest_unreachable => {
                        // The destination's own Port Unreachable is the UDP
                        // method's "reply" — the counterpart of the ICMP
                        // method's Echo Reply, held to the same source check
                        // (A1 F1). Anything else, or from anyone else, is a
                        // terminal error.
                        const port_unreach: u8 = if (p.family == .v4) 3 else 4;
                        const from_dest = if (from) |f| f.eql(p.dest) else true;
                        if (ue.code == port_unreach and from_dest)
                            return .{ .wire = wire, .probe = .{ .kind = .reply, .address = from orelse p.dest, .code = ue.code } };
                        return .{ .wire = wire, .probe = .{
                            .kind = .dest_unreachable,
                            .address = from,
                            .code = ue.code,
                            .mpls = mplsOf(p.family, msg),
                            .if_info = ifInfoOf(p.family, msg),
                        } };
                    },
                }
            },
            .tcp => return null, // `recv` never gets here
        }
    }
};

fn sameFamily(a: ?netaddr.Ip, b: netaddr.Ip) bool {
    return if (a) |x| std.meta.activeTag(x) == std.meta.activeTag(b) else false;
}

/// RFC 1071 ones'-complement sum of `bytes` (a word at a time, big-endian, odd
/// tail padded) on top of `sum`, folded to 16 bits.
fn onesSum(sum: u32, bytes: []const u8) u16 {
    return @intCast(icmp.checksum.sum(bytes, sum));
}

/// The identifier that keeps an Echo Request's checksum constant over `seq`:
/// identifier + sequence, in ones' complement, is always `ident`.
fn flowIdent(ident: u16, seq: u16) u16 {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u16, buf[0..2], ident, .big);
    std.mem.writeInt(u16, buf[2..4], ~seq, .big);
    return onesSum(0, &buf);
}

/// The first payload word that makes this datagram's UDP checksum `id` (RFC
/// 768 pseudo-header, RFC 8200 8.1 for IPv6). `payload[0..2]` does not count.
fn flowWord(src: netaddr.Ip, dst: netaddr.Ip, sport: u16, dport: u16, payload: []const u8, id: u16) u16 {
    const udp_len: u32 = 8 + @as(u32, @intCast(payload.len));
    var head: [12]u8 = undefined;
    std.mem.writeInt(u16, head[0..2], sport, .big);
    std.mem.writeInt(u16, head[2..4], dport, .big);
    std.mem.writeInt(u16, head[4..6], @intCast(udp_len), .big);
    std.mem.writeInt(u16, head[6..8], 17, .big); // the pseudo-header's protocol; the checksum field counts as 0
    std.mem.writeInt(u32, head[8..12], udp_len, .big); // the pseudo-header's length
    var s: u32 = onesSum(0, &head);
    switch (src) {
        inline else => |a| s = onesSum(s, &a),
    }
    switch (dst) {
        inline else => |a| s = onesSum(s, &a),
    }
    s = onesSum(s, payload[2..]);
    // checksum = ~(s + word), so word = ~id - s.
    var d: [4]u8 = undefined;
    std.mem.writeInt(u16, d[0..2], ~id, .big);
    std.mem.writeInt(u16, d[2..4], ~@as(u16, @intCast(s)), .big);
    return onesSum(0, &d);
}

/// An ICMP-method answer: the probe's wire sequence number and what it says
/// (`rtt_ns` left for the caller, which knows the send time).
const IcmpAnswer = struct { seq: u16, probe: Probe };

/// Classify one received packet for the ICMP method: an Echo Reply from the
/// destination, or a Time Exceeded / Destination Unreachable quoting one of
/// our probes to `dest`. Null for anything else (not ours, malformed,
/// spoofed by the rules below); the caller then keeps waiting.
fn classifyIcmp(
    family: echo.Family,
    pkt: []const u8,
    strip_ip_header: bool,
    icmp_msg: []const u8,
    ident: u16,
    flow_stable: bool,
    dest: netaddr.Ip,
    from: ?netaddr.Ip,
) ?IcmpAnswer {
    // Reuse the icmp codec: bounds-checked, never panics; anything
    // malformed / not ours comes back `.ignored`.
    const reply = switch (family) {
        .v4 => echo.parseV4(pkt, strip_ip_header),
        .v6 => echo.parseV6(pkt),
    };
    switch (reply) {
        .ignored => return null,
        .echo_reply => |er| {
            if (er.ident != if (flow_stable) flowIdent(ident, er.seq) else ident) return null;
            // A1 F1: `reached` (and the address it records) is documented as
            // "the destination sent an Echo Reply" — the only signal for that
            // claim is the reply's own source address, so require it to match
            // `dest` when the transport reports one. Without this, a single
            // Echo Reply from ANY address carrying the right ident/seq set
            // `reached = true` and truncated the whole trace to one hop
            // attributed to the spoofer. Routers answering Time Exceeded /
            // Destination Unreachable from their own address (below) are
            // unaffected — that is the whole point of path measurement.
            if (from) |f| {
                if (!f.eql(dest)) return null;
            }
            return .{ .seq = er.seq, .probe = .{ .kind = .reply, .address = from orelse dest } };
        },
        .icmp_error => |ie| {
            if (ie.orig_ident != if (flow_stable) flowIdent(ident, ie.orig_seq) else ident) return null;
            // A1 F3 (closed at its source, `icmp` module F2): every probe
            // targets `dest` (TTL is the only thing that changes hop to hop),
            // so a genuine router's Time Exceeded / Destination Unreachable
            // always quotes `dest` back. Before `icmp.echo.Reply.icmp_error`
            // carried the quoted header at all, this correlated on ident+seq
            // alone — the audit's own passing test proved it: a fixture
            // quoting dst = 10.0.2.5 (not the actual `real_server_addr`
            // probed) still resolved a hop.
            if (!quotedDestIs(dest, ie.quoted_dst)) return null;
            const kind: Probe.Kind = switch (ie.kind) {
                .time_exceeded => .time_exceeded,
                .dest_unreachable => .dest_unreachable,
                // Redirect / param problem / packet too big: not a hop
                // answer, keep waiting.
                else => return null,
            };
            return .{ .seq = ie.orig_seq, .probe = .{
                .kind = kind,
                .address = from,
                .code = if (kind == .dest_unreachable) ie.code else null,
                .mpls = mplsOf(family, icmp_msg),
                .if_info = ifInfoOf(family, icmp_msg),
            } };
        },
    }
}

fn quotedDestIs(dest: netaddr.Ip, quoted: [16]u8) bool {
    return switch (dest) {
        .v4 => |q| std.mem.eql(u8, quoted[0..4], &q),
        .v6 => |b| std.mem.eql(u8, &quoted, &b),
    };
}

/// The ICMP message inside a received packet: past the IPv4 header when the
/// transport delivers it (raw IPv4 sockets do), and with a valid ICMPv4
/// checksum (RFC 792) — the same gate `icmp.echo.parseV4` applies. ICMPv6's
/// checksum needs the pseudo-header, which only the kernel has; it verifies
/// it before delivery to an ICMPv6 socket.
fn icmpMessage(family: echo.Family, buf: []const u8, strip_ip_header: bool) ?[]const u8 {
    var b = buf;
    if (family == .v4 and strip_ip_header) {
        if (b.len < 20) return null;
        const ihl: usize = @as(usize, b[0] & 0x0f) * 4;
        if (ihl < 20 or b.len < ihl) return null;
        b = b[ihl..];
    }
    if (b.len < echo.echo_header_len) return null;
    if (family == .v4 and echo.checksum(b) != 0) return null;
    return b;
}

/// An ICMP Time Exceeded / Destination Unreachable that quotes a UDP probe.
const UdpError = struct {
    kind: enum { time_exceeded, dest_unreachable },
    code: u8,
    quoted_dst: [16]u8,
    sport: u16,
    dport: u16,
    /// `Options.flow_stable`'s probe id: the quoted UDP checksum, and the
    /// payload's copy when the quote reaches it.
    checksum: u16,
    payload_id: ?u16,
};

/// Parse an ICMP error quoting an IPv4/IPv6 header + the first 8 bytes of a
/// UDP datagram (RFC 792 / RFC 4443 §3.1 guarantee at least those). Null for
/// anything else — other ICMP types, a quoted protocol other than UDP, a
/// quote too short to hold the ports.
fn parseUdpError(family: echo.Family, msg: []const u8) ?UdpError {
    const kind: @FieldType(UdpError, "kind") = switch (family) {
        .v4 => switch (msg[0]) {
            echo.v4.time_exceeded => .time_exceeded,
            echo.v4.dest_unreachable => .dest_unreachable,
            else => return null,
        },
        .v6 => switch (msg[0]) {
            echo.v6.time_exceeded => .time_exceeded,
            echo.v6.dest_unreachable => .dest_unreachable,
            else => return null,
        },
    };
    const quoted = msg[echo.echo_header_len..];
    var out: UdpError = .{ .kind = kind, .code = msg[1], .quoted_dst = @splat(0), .sport = 0, .dport = 0, .checksum = 0, .payload_id = null };
    const udp: []const u8 = switch (family) {
        .v4 => blk: {
            if (quoted.len < 20) return null;
            const qihl: usize = @as(usize, quoted[0] & 0x0f) * 4;
            if (qihl < 20 or quoted.len < qihl + 8) return null;
            if (quoted[9] != 17) return null; // quoted protocol must be UDP
            @memcpy(out.quoted_dst[0..4], quoted[16..20]);
            break :blk quoted[qihl..];
        },
        .v6 => blk: {
            if (quoted.len < 40 + 8) return null;
            if (quoted[6] != 17) return null; // next header must be UDP
            @memcpy(&out.quoted_dst, quoted[24..40]);
            break :blk quoted[40..];
        },
    };
    out.sport = std.mem.readInt(u16, udp[0..2], .big);
    out.dport = std.mem.readInt(u16, udp[2..4], .big);
    out.checksum = std.mem.readInt(u16, udp[6..8], .big);
    if (udp.len >= 8 + min_flow_payload) out.payload_id = std.mem.readInt(u16, udp[10..12], .big);
    return out;
}

/// The RFC 4884 extension structure's objects of an ICMP Time Exceeded /
/// Destination Unreachable, or null when it carries none (or a damaged one).
///
/// RFC 4884 §4/§5: the ICMP header's length field (IPv4: byte 5, 32-bit
/// words; IPv6: byte 4, 64-bit words) gives the size of the quoted original
/// datagram, which is then at least 128 bytes, and the extension structure
/// follows it. Routers that predate RFC 4884 append it at a fixed 128 bytes
/// with the length field left 0 ("compatibility", §5): that case is accepted
/// only when a version-2 header with a verified checksum sits right there.
pub fn extensionObjects(family: echo.Family, msg: []const u8) ?[]const u8 {
    if (msg.len < echo.echo_header_len) return null;
    const is_error = switch (family) {
        .v4 => msg[0] == echo.v4.time_exceeded or msg[0] == echo.v4.dest_unreachable,
        .v6 => msg[0] == echo.v6.time_exceeded or msg[0] == echo.v6.dest_unreachable,
    };
    if (!is_error) return null;
    const words: usize = if (family == .v4) msg[5] else msg[4];
    const unit: usize = if (family == .v4) 4 else 8;
    const compat = words == 0;
    const orig_len: usize = if (compat) 128 else words * unit;
    if (orig_len < 128) return null;
    const off = echo.echo_header_len + orig_len;
    if (msg.len < off + 4) return null;
    const ext = msg[off..];
    if (ext[0] >> 4 != 2) return null; // extension structure version 2
    const cks = std.mem.readInt(u16, ext[2..4], .big);
    // The checksum is mandatory for a compatibility-mode guess (it is the
    // only evidence the bytes are an extension at all); otherwise a zero
    // field means "not computed".
    if (cks != 0 or compat) {
        if (cks == 0 or echo.checksum(ext) != 0) return null;
    }
    return ext[4..];
}

/// The MPLS label stack (RFC 4950: class 1, c-type 1) among an ICMP error's
/// extension objects; empty when there is none.
pub fn mplsOf(family: echo.Family, msg: []const u8) MplsStack {
    var out: MplsStack = .{};
    var objs = extensionObjects(family, msg) orelse return out;
    while (objs.len >= 4) {
        const len = std.mem.readInt(u16, objs[0..2], .big);
        if (len < 4 or len > objs.len) break;
        if (objs[2] == 1 and objs[3] == 1) {
            var e = objs[4..len];
            while (e.len >= 4 and out.len < max_mpls_labels) : (e = e[4..]) {
                const v = std.mem.readInt(u32, e[0..4], .big);
                out.entries[out.len] = .{
                    .label = @intCast(v >> 12),
                    .tc = @intCast((v >> 9) & 0x7),
                    .bottom = v & 0x100 != 0,
                    .ttl = @intCast(v & 0xff),
                };
                out.len += 1;
            }
            return out;
        }
        objs = objs[len..];
    }
    return out;
}

/// The RFC 5837 Interface Information objects (class 2) among an ICMP error's
/// extension objects, in wire order; empty when there are none.
///
/// RFC 5837 §4.1: the C-Type is one octet read most significant bit first,
/// bits 0-1 the role, bits 2-3 reserved (ignored), bit 4 ifIndex, bit 5 IP
/// address, bit 6 name, bit 7 MTU, i.e. 0x08, 0x04, 0x02, 0x01. The chosen
/// fields follow in the order ifIndex, address sub-object (AFI, reserved,
/// address), name sub-object (length octet counting itself, a multiple of
/// four up to 64, NUL padded), MTU.
///
/// An object that is damaged (a field running past its length, an unknown
/// AFI or one of the other family, a bad name length, bytes left over) ends
/// the walk and keeps the objects before it. Two objects with one role are
/// illegal (§4.5): the whole set is dropped.
pub fn ifInfoOf(family: echo.Family, msg: []const u8) IfInfoSet {
    var out: IfInfoSet = .{};
    var objs = extensionObjects(family, msg) orelse return out;
    var seen: u4 = 0;
    while (objs.len >= 4) {
        const len = std.mem.readInt(u16, objs[0..2], .big);
        if (len < 4 or len > objs.len or len % 4 != 0) break;
        if (objs[2] == 2) {
            const info = parseIfInfo(family, objs[3], objs[4..len]) orelse break;
            const bit = @as(u4, 1) << @backingInt(info.role);
            if (seen & bit != 0) return .{};
            seen |= bit;
            out.items[out.len] = info;
            out.len += 1;
        }
        objs = objs[len..];
    }
    return out;
}

fn parseIfInfo(family: echo.Family, ctype: u8, body: []const u8) ?IfInfo {
    var b = body;
    var info: IfInfo = .{ .role = @fromBackingInt(@intCast(ctype >> 6)) };
    if (ctype & 0x08 != 0) {
        if (b.len < 4) return null;
        info.ifindex = std.mem.readInt(u32, b[0..4], .big);
        b = b[4..];
    }
    if (ctype & 0x04 != 0) {
        if (b.len < 4) return null;
        const afi = std.mem.readInt(u16, b[0..2], .big);
        b = b[4..];
        switch (family) {
            .v4 => {
                if (afi != 1 or b.len < 4) return null;
                info.addr = .{ .v4 = b[0..4].* };
                b = b[4..];
            },
            .v6 => {
                if (afi != 2 or b.len < 16) return null;
                info.addr = .{ .v6 = b[0..16].* };
                b = b[16..];
            },
        }
    }
    if (ctype & 0x02 != 0) {
        if (b.len < 4) return null;
        const l: usize = b[0];
        if (l % 4 != 0 or l < 4 or l > 64 or l > b.len) return null;
        var end = l;
        while (end > 1 and b[end - 1] == 0) end -= 1;
        info.name_len = @intCast(end - 1);
        @memcpy(info.name[0 .. end - 1], b[1..end]);
        b = b[l..];
    }
    if (ctype & 0x01 != 0) {
        if (b.len < 4) return null;
        info.mtu = std.mem.readInt(u32, b[0..4], .big);
        b = b[4..];
    }
    if (b.len != 0) return null;
    return info;
}

/// Map a wire sequence number back to its flat probe slot (bounded scheme:
/// wraparound-safe subtraction, then a range check).
fn slotOf(seq: u16, base: u16, total: usize) ?usize {
    const idx: usize = seq -% base;
    return if (idx < total) idx else null;
}

// ── continuous mode (mtr) ───────────────────────────────────────────────────

/// Floor of `MtrOptions.interval_ms`: no option makes `Mtr` probe the path
/// more than ten rounds a second.
pub const min_mtr_interval_ms: u32 = 100;
/// Ceiling of `MtrOptions.timeout_ms`.
pub const max_mtr_timeout_ms: u32 = 10_000;
/// Distinct responders remembered per hop (`MtrHop.addresses`).
pub const max_mtr_addresses = 4;

pub const MtrOptions = struct {
    /// Highest TTL probed (inclusive) while the destination has not answered.
    max_hops: u8 = 30,
    first_ttl: u8 = 1,
    /// Least time between the starts of two rounds. `Mtr.round` waits out
    /// the rest itself, so a caller looping on it cannot probe faster.
    interval_ms: u32 = 1000,
    /// How long after a round's last probe its answers are awaited; an
    /// answer later than that counts as lost.
    timeout_ms: u32 = 1000,
    /// Gap between two probes of a round: a round is paced, never a burst.
    gap_ms: u32 = 20,
    /// ICMP echo payload bytes after the 8-byte header.
    payload_size: u16 = 24,
    /// Echo identifier (`LiveMtr.open` fills it, like `trace`).
    ident: u16 = 0x7472,
    /// First sequence number; round r's probe at TTL index i is
    /// `seq_base +% r * hop_count + i`.
    seq_base: u16 = 1,
    /// As in `Options`. Over UDP, set `flow_stable` as well: without it each
    /// round's ports differ, and a per-flow balancer draws a path that flaps.
    /// A TCP probe's source port is the kernel's, so TCP has no flow-stable
    /// form here (no `source_port` either: a round has several attempts open).
    method: Method = .icmp,
    udp_port_base: u16 = 33434,
    dst_port: u16 = 80,
    flow_stable: bool = false,
    payload_fill: u8 = 0,
    /// A round stops this many TTLs past the highest one that ever answered
    /// (mtr's `-U`). Null: `max_hops` until the path's end is known.
    max_unknown: ?u8 = null,

    // Live path only (`LiveMtr`), as in `Options`.
    iface: ?[]const u8 = null,
    source: ?netaddr.Ip = null,
    /// See `Options.scope_id`.
    scope_id: u32 = 0,
    source_port: ?u16 = null,
    tos: ?u8 = null,
    fwmark: ?u32 = null,
    socket: SocketKind = .auto,

    pub fn validate(o: MtrOptions) error{InvalidOptions}!void {
        if (o.first_ttl == 0 or o.max_hops < o.first_ttl) return error.InvalidOptions;
        if (o.interval_ms < min_mtr_interval_ms) return error.InvalidOptions;
        if (o.timeout_ms == 0 or o.timeout_ms > max_mtr_timeout_ms) return error.InvalidOptions;
        if (o.gap_ms > 1000) return error.InvalidOptions;
        if (o.max_unknown == 0) return error.InvalidOptions;
        try o.traceOptions().validate();
        if (o.method == .tcp and (o.source_port != null or o.flow_stable)) return error.InvalidOptions;
        // Classic UDP spends a window of ports per round: at least two must fit.
        if (o.method == .udp and !o.flow_stable) {
            const cap: u32 = @as(u32, o.max_hops - o.first_ttl) + 1;
            if (65536 - @as(u32, o.udp_port_base) < 2 * max_set_members * cap) return error.InvalidOptions;
        }
    }

    /// The first wire id of round number `windows`, `window` ids wide.
    fn wireBase(o: MtrOptions, windows: u64, window: usize) u16 {
        const offset = windows *% window;
        const w: u16 = @truncate(offset);
        return switch (o.method) {
            .icmp, .tcp => o.seq_base +% w,
            .udp => if (o.flow_stable)
                // A checksum: never 0 or 0xffff, as in `traceWith`.
                1 + (o.seq_base +% w) % (0xfffe - @as(u16, @intCast(window)))
            else
                // validate() proved two windows fit above the base.
                o.udp_port_base + @as(u16, @intCast(offset % (65536 - @as(u32, o.udp_port_base) - window + 1))),
        };
    }

    fn prober(o: MtrOptions, t: Transport, dest: netaddr.Ip, family: echo.Family) Prober {
        return .{
            .t = t,
            .dest = dest,
            .family = family,
            .method = o.method,
            .ident = o.ident,
            .payload_size = o.payload_size,
            .payload_fill = o.payload_fill,
            .flow_stable = o.flow_stable,
            .udp_port = o.udp_port_base,
            .tcp_port = o.dst_port,
            .flow_source = t.flow_source,
        };
    }

    /// The single-trace `Options` with the same live settings.
    fn traceOptions(o: MtrOptions) Options {
        return .{
            .max_hops = o.max_hops,
            .first_ttl = o.first_ttl,
            .probes_per_hop = 1,
            .payload_size = o.payload_size,
            .ident = o.ident,
            .seq_base = o.seq_base,
            .method = o.method,
            .udp_port_base = o.udp_port_base,
            .dst_port = o.dst_port,
            .flow_stable = o.flow_stable,
            .payload_fill = o.payload_fill,
            .iface = o.iface,
            .source = o.source,
            .scope_id = o.scope_id,
            .source_port = o.source_port,
            .tos = o.tos,
            .fwmark = o.fwmark,
            .socket = o.socket,
        };
    }
};

/// Running statistics of one TTL across rounds (mtr's columns).
pub const MtrHop = struct {
    ttl: u8,
    /// Probes sent at this TTL, and answers (Time Exceeded, Echo Reply or
    /// Destination Unreachable) received within their round.
    sent: u32 = 0,
    received: u32 = 0,
    last_ns: ?u64 = null,
    best_ns: ?u64 = null,
    worst_ns: ?u64 = null,
    /// Sum of the answered RTTs (saturating), for `avgNs`.
    sum_ns: u64 = 0,
    /// Sum of |RTT − previous RTT| over consecutive answers, for `jitterNs`.
    jitter_sum_ns: u64 = 0,
    jitter_count: u32 = 0,
    /// Largest |RTT − previous RTT| over consecutive answers (mtr's "worst jitter").
    worst_jitter_ns: u64 = 0,
    /// RFC 3550 A.8 interarrival jitter estimator over consecutive answers,
    /// J += (|D| − J) / 16 in integer ns (the division truncates, a bias of
    /// under 16 ns).
    interarrival_jitter_ns: u64 = 0,
    /// Sum of the squared answered RTTs in ns² (saturating), for `stddevNs`.
    /// An RTT is at most `max_mtr_timeout_ms` (10 s = 2^34 ns), so a square
    /// is under 2^68 and a u32 count of them cannot reach 2^128.
    sumsq_ns2: u128 = 0,
    /// Sum of ln(RTT in ns) over the answered RTTs (an RTT of 0 counts as 1
    /// ns), for `geomeanNs`.
    sum_ln_ns: f64 = 0,
    /// The most recent responder.
    address: ?netaddr.Ip = null,
    /// Distinct responders in order of first appearance; more than one is a
    /// load-balanced hop. At most `max_mtr_addresses`.
    addresses: [max_mtr_addresses]netaddr.Ip = undefined,
    address_count: u8 = 0,
    /// The code of the last Destination Unreachable answered at this TTL.
    unreachable_code: ?u8 = null,

    pub fn avgNs(h: MtrHop) ?u64 {
        return if (h.received == 0) null else h.sum_ns / h.received;
    }

    /// Mean variation between consecutive RTTs at this hop; null with fewer
    /// than two answers.
    pub fn jitterNs(h: MtrHop) ?u64 {
        return if (h.jitter_count == 0) null else h.jitter_sum_ns / h.jitter_count;
    }

    /// Sample standard deviation (n − 1) of the answered RTTs, floored to a
    /// whole ns; null with fewer than two answers. Exact integer arithmetic
    /// (n·Σx² − (Σx)² in 256 bits), so a small spread on a large mean does not
    /// cancel away; if `sum_ns` saturated the figure is meaningless.
    pub fn stddevNs(h: MtrHop) ?u64 {
        if (h.received < 2) return null;
        const n: u256 = h.received;
        const s: u256 = h.sum_ns;
        const nsq = n * h.sumsq_ns2;
        const num: u256 = if (nsq > s * s) nsq - s * s else 0;
        const variance: u256 = num / (n * (n - 1));
        return std.math.cast(u64, std.math.sqrt(variance)) orelse std.math.maxInt(u64);
    }

    /// Geometric mean of the answered RTTs (an RTT of 0 counts as 1 ns), to
    /// the nearest whole ns below; null with no answer.
    pub fn geomeanNs(h: MtrHop) ?u64 {
        if (h.received == 0) return null;
        const g = @exp(h.sum_ln_ns / @as(f64, @floatFromInt(h.received)));
        if (!(g < 18446744073709551615.0)) return std.math.maxInt(u64);
        return @intFromFloat(g);
    }

    /// Lost probes in permille of the sent ones; 0 before the first probe.
    pub fn lossPermille(h: MtrHop) u32 {
        if (h.sent == 0) return 0;
        const lost: u64 = h.sent -| h.received;
        return @intCast(lost * 1000 / h.sent);
    }

    pub fn addressList(h: *const MtrHop) []const netaddr.Ip {
        return h.addresses[0..h.address_count];
    }

    fn record(h: *MtrHop, p: Probe) void {
        h.sent +|= 1;
        const rtt = p.rtt_ns orelse return;
        h.received +|= 1;
        if (h.last_ns) |prev| {
            const d = if (rtt > prev) rtt - prev else prev - rtt;
            h.jitter_sum_ns +|= d;
            h.jitter_count +|= 1;
            h.worst_jitter_ns = @max(h.worst_jitter_ns, d);
            const j = h.interarrival_jitter_ns;
            h.interarrival_jitter_ns = if (d >= j) j + (d - j) / 16 else j - (j - d) / 16;
        }
        h.sumsq_ns2 +|= @as(u128, rtt) * rtt;
        h.sum_ln_ns += @log(@as(f64, @floatFromInt(@max(rtt, 1))));
        h.last_ns = rtt;
        h.best_ns = if (h.best_ns) |b| @min(b, rtt) else rtt;
        h.worst_ns = if (h.worst_ns) |w| @max(w, rtt) else rtt;
        h.sum_ns +|= rtt;
        if (p.kind == .dest_unreachable) h.unreachable_code = p.code;
        const a = p.address orelse return;
        h.address = a;
        for (h.addressList()) |seen| {
            if (seen.eql(a)) return;
        }
        if (h.address_count < max_mtr_addresses) {
            h.addresses[h.address_count] = a;
            h.address_count += 1;
        }
    }
};

/// A continuous trace, mtr style: every `round` sends one probe to each TTL
/// (paced `gap_ms` apart), waits `timeout_ms` after the last one, and folds
/// the answers into per-hop running statistics. Once the destination answers
/// (or a Destination Unreachable ends the path) later rounds stop at that
/// TTL; if a router answers there instead (the path grew), probing goes back
/// to `max_hops`. Answers are only taken within their own round: a late one
/// quotes a sequence number of a finished round and is dropped, so every RTT
/// belongs to exactly one probe. The answer rules are `traceWith`'s
/// (`classifyIcmp`: ident, quoted destination, Echo Reply from `dest`, first
/// answer wins). Single owner.
pub const Mtr = struct {
    gpa: std.mem.Allocator,
    dest: netaddr.Ip,
    family: echo.Family,
    opts: MtrOptions,
    /// One per TTL from `first_ttl` to `max_hops`.
    hop_buf: []MtrHop,
    /// The last round's outcome per TTL (`.timeout` for TTLs it did not probe).
    last_buf: []Probe,
    send_times: []?u64,
    /// The round in progress (scratch, so a failed round leaves `last_buf`).
    got_buf: []Probe,
    /// Index of the TTL where the path ends (the destination's Echo Reply, or
    /// a Destination Unreachable), once known.
    end: ?usize = null,
    /// Whether that end is the destination's Echo Reply.
    end_reply: bool = false,
    /// Rounds completed (counted in the statistics).
    rounds: u64 = 0,
    /// Rounds begun, failed ones too: the sequence window of the next one,
    /// so a retry after a failure never shares a window with the probes the
    /// failed round already sent.
    windows: u64 = 0,
    last_start: ?u64 = null,
    /// Told of each answer as `round` accepts it, while the statistics wait
    /// for the round's end: what a live display draws from. `MtrSet` does not
    /// call it.
    on_answer: ?AnswerHook = null,

    pub const InitError = error{ InvalidOptions, OutOfMemory };

    /// Runs on the thread inside `round`, so it must return quickly and must
    /// not call back into this `Mtr`. `probe.rtt_ns` is set. A TTL past the
    /// destination's answers too, until the round's end moves the path's end.
    pub const AnswerHook = struct {
        ctx: *anyopaque,
        func: *const fn (ctx: *anyopaque, ttl: u8, probe: Probe) void,
    };

    pub fn init(gpa: std.mem.Allocator, dest: netaddr.Ip, opts: MtrOptions) InitError!Mtr {
        try opts.validate();
        const n: usize = @as(usize, opts.max_hops - opts.first_ttl) + 1;
        const hop_buf = try gpa.alloc(MtrHop, n);
        errdefer gpa.free(hop_buf);
        const last_buf = try gpa.alloc(Probe, n);
        errdefer gpa.free(last_buf);
        const send_times = try gpa.alloc(?u64, n);
        errdefer gpa.free(send_times);
        const got_buf = try gpa.alloc(Probe, n);
        for (hop_buf, 0..) |*h, i| h.* = .{ .ttl = opts.first_ttl + @as(u8, @intCast(i)) };
        @memset(last_buf, .{});
        return .{
            .gpa = gpa,
            .dest = dest,
            .family = switch (dest) {
                .v4 => .v4,
                .v6 => .v6,
            },
            .opts = opts,
            .hop_buf = hop_buf,
            .last_buf = last_buf,
            .send_times = send_times,
            .got_buf = got_buf,
        };
    }

    pub fn deinit(m: *Mtr) void {
        m.gpa.free(m.hop_buf);
        m.gpa.free(m.last_buf);
        m.gpa.free(m.send_times);
        m.gpa.free(m.got_buf);
        m.* = undefined;
    }

    /// True once the destination answered in some round (and the path has
    /// not grown past it since).
    pub fn reached(m: *const Mtr) bool {
        return m.end != null and m.end_reply;
    }

    /// The hops worth showing: up to the end of the path when known, else up
    /// to the last TTL that ever answered and, as mtr shows it (its `???`
    /// row), the probed TTL after it: a destination that does not answer
    /// shows where the path goes quiet instead of ending at the last router.
    /// Before any answer that is TTL 1 alone, once probed; none before.
    pub fn hops(m: *const Mtr) []const MtrHop {
        return m.hop_buf[0..m.shown()];
    }

    /// The last round's outcome for each of `hops()`.
    pub fn lastRound(m: *const Mtr) []const Probe {
        return m.last_buf[0..m.shown()];
    }

    fn shown(m: *const Mtr) usize {
        if (m.end) |e| return e + 1;
        var n: usize = 0;
        for (m.hop_buf, 0..) |h, i| {
            if (h.received > 0) n = i + 1;
        }
        if (n < m.hop_buf.len and m.hop_buf[n].sent > 0) n += 1; // the silent TTL
        return n;
    }

    /// Forget every statistic (the path, the rounds), keep the options.
    pub fn reset(m: *Mtr) void {
        for (m.hop_buf, 0..) |*h, i| h.* = .{ .ttl = m.opts.first_ttl + @as(u8, @intCast(i)) };
        @memset(m.last_buf, .{});
        m.end = null;
        m.end_reply = false;
        m.rounds = 0;
    }

    /// One round over `t`. Waits out the rest of `interval_ms` since the
    /// previous round began (packets arriving meanwhile are stale and
    /// dropped), then probes TTL `first_ttl` up to the path's end (or
    /// `max_hops`), collecting answers until `timeout_ms` after the last
    /// probe or until every probe is answered. A transport failure aborts
    /// the round without counting it.
    pub fn round(m: *Mtr, t: Transport) TransportError!void {
        // `opts` is a public field: a caller that changed it after `init`
        // must not reach an out-of-range slice or TTL below.
        m.opts.validate() catch return error.SendFailed;
        if (m.hop_buf.len != @as(usize, m.opts.max_hops - m.opts.first_ttl) + 1) return error.SendFailed;
        switch (m.opts.method) {
            .icmp => {},
            .udp => if (t.sendUdpFn == null or (m.opts.flow_stable and !sameFamily(t.flow_source, m.dest))) return error.SendFailed,
            .tcp => if (t.sendTcpFn == null or t.recvTcpFn == null) return error.SendFailed,
        }
        var prober = m.opts.prober(t, m.dest, m.family);
        if (m.last_start) |start| {
            const next = start +| @as(u64, m.opts.interval_ms) * std.time.ns_per_ms;
            while (true) {
                const now = t.nowFn(t.ctx);
                if (now >= next) break;
                _ = try prober.next(next - now);
            }
        }
        m.last_start = t.nowFn(t.ctx);

        const cap = m.hop_buf.len;
        const n = m.roundLen();
        // The window of this round's wire ids; `cap` <= 255, so the previous
        // round's window never overlaps it.
        const round_base = m.opts.wireBase(m.windows, cap);
        m.windows +%= 1;
        const got = m.got_buf[0..n];
        @memset(got, .{});
        @memset(m.send_times[0..n], null);
        var answered: usize = 0;

        const gap_ns = @as(u64, m.opts.gap_ms) * std.time.ns_per_ms;
        const timeout_ns = @as(u64, m.opts.timeout_ms) * std.time.ns_per_ms;

        var i: usize = 0;
        var wait_until: u64 = 0;
        while (true) {
            if (i < n) {
                try prober.send(m.opts.first_ttl + @as(u8, @intCast(i)), round_base +% @as(u16, @intCast(i)));
                const at = t.nowFn(t.ctx);
                m.send_times[i] = at;
                i += 1;
                wait_until = if (i < n) at +| gap_ns else at +| timeout_ns;
            }
            // Collect until the next send (or the round's end).
            while (true) {
                if (i == n and answered == n) break;
                const now = t.nowFn(t.ctx);
                if (now >= wait_until) break;
                const in = (try prober.next(wait_until - now)) orelse break;
                const a = prober.answerOf(in) orelse continue;
                const j = slotOf(a.wire, round_base, n) orelse continue; // another round's
                const st = m.send_times[j] orelse continue; // not sent yet: spoof
                if (got[j].kind != .timeout) continue; // first answer wins
                got[j] = a.probe;
                got[j].rtt_ns = in.at -| st;
                answered += 1;
                if (m.on_answer) |h| h.func(h.ctx, m.opts.first_ttl + @as(u8, @intCast(j)), got[j]);
            }
            if (i == n) break;
        }

        m.finishRound(got);
    }

    /// The TTLs the next round probes: up to the path's end once known,
    /// and no further than `max_unknown` past what ever answered.
    fn roundLen(m: *const Mtr) usize {
        var n: usize = if (m.end) |e| e + 1 else m.hop_buf.len;
        const most = m.opts.max_unknown orelse return n;
        var k = m.hop_buf.len;
        while (k > 0) {
            k -= 1;
            if (m.hop_buf[k].received != 0) {
                n = @min(n, k + 1 + @as(usize, most));
                break;
            }
        }
        return n;
    }

    /// Folds one round's answers (`got[k]` for TTL index k, `got.len` =
    /// the TTLs probed) into the statistics and moves the path's end.
    fn finishRound(m: *Mtr, got: []const Probe) void {
        const n = got.len;
        m.rounds +%= 1;
        for (got, 0..) |p, k| m.hop_buf[k].record(p);
        @memcpy(m.last_buf[0..n], got);
        @memset(m.last_buf[n..], .{});

        // Where does the path end now?
        var end: ?usize = null;
        for (got, 0..) |p, k| {
            if (p.kind == .reply or p.kind == .dest_unreachable) {
                end = k;
                break;
            }
        }
        if (end) |e| {
            // A shorter path: what lay beyond it is gone.
            if (m.end == null or e < m.end.?) {
                for (m.hop_buf[e + 1 ..], e + 1..) |*h, k| h.* = .{ .ttl = m.opts.first_ttl + @as(u8, @intCast(k)) };
                @memset(m.last_buf[e + 1 ..], .{});
            }
            m.end = e;
            m.end_reply = got[e].kind == .reply;
        } else if (m.end) |e| {
            // A router answers where the destination was: the path grew.
            if (got[e].kind == .time_exceeded) m.end = null;
        }
    }
};

// ── live path: raw or ping ICMP socket (Linux) ─────────────────────────────

/// Live transport over `icmp.Socket`: raw (CAP_NET_RAW), or an unprivileged
/// ping socket whose error queue it reads (`SocketKind`). Per-probe TTL via
/// setsockopt IP_TTL (v4) / IPV6_UNICAST_HOPS (v6).
pub const LinuxTransport = struct {
    sock: icmp.Socket,
    dest: DestAddr,
    /// UDP method: the send socket, and its bound source port (the probes'
    /// correlation token, `Options.ident`).
    udp_fd: ?i32 = null,
    udp_port: u16 = 0,
    /// `sock` is `udp_fd`: answers come from its error queue alone.
    udp_errq: bool = false,
    /// The source address the kernel routes `dest` from (`Options.flow_stable`).
    flow_source: ?netaddr.Ip = null,
    /// `Options.flow_stable`: `udp_errq` probes carry their id in the payload.
    flow_stable: bool = false,
    flow_source_given: ?netaddr.Ip = null,
    /// What `routedSource` opens its throwaway socket with.
    route_opts: Options = .{},
    /// TCP method: `sock` is a placeholder (no ICMP socket), the attempts in
    /// flight are here, and `tcp_opts` is what each new socket is set up with.
    tcp: bool = false,
    tcp_opts: Options = .{},
    /// `Options.iface`, kept: every TCP attempt and `routedSource` need it again
    /// after `openWith` returned, when the caller's slice may be gone.
    iface_buf: [16]u8 = undefined,
    iface_len: u8 = 0,
    /// `Options.scope_id`, for destinations given per probe.
    scope_id: u32 = 0,
    tcp_attempts: [max_tcp_attempts]TcpAttempt = @splat(.{}),
    tcp_oldest: usize = 0,

    /// One round of `Mtr` fits whatever its gap (<= 255 TTLs), so no attempt is
    /// closed before its round read it; `MtrSetOptions.validate` keeps a larger
    /// set's attempts apart in time. An attempt past its deadline may still
    /// answer, until the place is needed.
    const max_tcp_attempts = 256;

    const TcpAttempt = struct {
        fd: i32 = -1,
        wire: u16 = 0,
        /// What `connect` already said (a local peer answers before it returns).
        done: ?@FieldType(TcpEvent, "kind") = null,

        fn end(a: *TcpAttempt) void {
            if (a.fd >= 0) _ = linux.close(a.fd);
            a.* = .{};
        }
    };

    const DestAddr = union(enum) {
        v4: linux.sockaddr.in,
        v6: linux.sockaddr.in6,
    };

    pub const OpenError = icmp.Socket.OpenError || error{UdpSocketFailed};

    pub fn open(dest_ip: netaddr.Ip) OpenError!LinuxTransport {
        return openWith(dest_ip, .{});
    }

    /// `open` honouring `opts.method`, `.iface`, `.source`, `.tos` and
    /// `.fwmark`. The raw ICMP socket receives every reply (for both
    /// methods: Time Exceeded / Port Unreachable for a UDP probe arrive as
    /// ICMP); the UDP method adds a datagram socket to send from. Without
    /// the privilege for a raw socket, see `SocketKind.dgram`.
    pub fn openWith(dest_ip: netaddr.Ip, opts: Options) OpenError!LinuxTransport {
        if (comptime builtin.os.tag != .linux)
            @compileError("traceroute.LinuxTransport is Linux-only (raw ICMP sockets)");
        const family: icmp.Socket.Family = switch (dest_ip) {
            .v4 => .v4,
            .v6 => .v6,
        };
        const src_sa: ?SockAddr = if (opts.source) |src| sockAddr(src, 0, opts.scope_id) else null;
        const sock_opts: icmp.Socket.Options = .{
            .iface = opts.iface,
            .tos = if (opts.method == .icmp) opts.tos else null,
            .fwmark = opts.fwmark,
            .source = if (src_sa) |sa| switch (sa) {
                .v4 => |v| .{ .v4 = v },
                .v6 => |v| .{ .v6 = v },
            } else null,
        };
        const dest_addr: DestAddr = switch (dest_ip) {
            .v4 => |q| .{ .v4 = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &q) } },
            .v6 => |b| .{ .v6 = .{ .port = 0, .flowinfo = 0, .addr = b, .scope_id = scopeOf(dest_ip, opts.scope_id) } },
        };
        if (opts.iface) |name| if (name.len > 16) return error.InterfaceBind;
        if (opts.method == .tcp) {
            var lt: LinuxTransport = .{
                .sock = .{ .fd = -1, .kind = .dgram, .family = family, .ident = 0 },
                .dest = dest_addr,
                .scope_id = opts.scope_id,
                .tcp = true,
                .tcp_opts = opts,
            };
            lt.keepIface(opts);
            return lt;
        }
        if (opts.method == .udp and opts.socket == .dgram) return openUdpErrQueue(family, dest_ip, dest_addr, opts, src_sa);
        var sock = switch (opts.socket) {
            .raw => try icmp.Socket.open(family, .raw, sock_opts),
            .dgram => try icmp.Socket.open(family, .dgram, sock_opts),
            .auto => icmp.Socket.open(family, .raw, sock_opts) catch |err| switch (err) {
                error.PermissionDenied => if (opts.method == .icmp and opts.flow_stable)
                    return err
                else if (opts.method == .icmp)
                    try icmp.Socket.open(family, .dgram, sock_opts)
                else
                    return openUdpErrQueue(family, dest_ip, dest_addr, opts, src_sa),
                else => return err,
            },
        };
        errdefer sock.close();
        var lt: LinuxTransport = .{ .sock = sock, .dest = dest_addr, .scope_id = opts.scope_id };
        if (opts.method == .udp) {
            const fd = try openUdp(family, opts, src_sa);
            lt.udp_fd = fd;
            lt.udp_port = boundPort(fd) catch {
                _ = linux.close(fd);
                return error.UdpSocketFailed;
            };
            lt.flow_stable = opts.flow_stable;
            lt.flow_source_given = opts.source;
            if (opts.flow_stable) lt.flow_source = opts.source orelse routedSource(dest_ip, opts) catch {
                _ = linux.close(fd);
                return error.UdpSocketFailed;
            };
            lt.route_opts = opts;
            lt.keepIface(opts);
        }
        return lt;
    }

    /// The UDP method with no ICMP socket: `sock` is the UDP socket itself,
    /// and only its error queue is ever read.
    fn openUdpErrQueue(family: icmp.Socket.Family, dest_ip: netaddr.Ip, dest: DestAddr, opts: Options, src: ?SockAddr) OpenError!LinuxTransport {
        const fd = try openUdp(family, opts, src);
        errdefer _ = linux.close(fd);
        const on: u32 = 1;
        const rc = switch (family) {
            .v4 => linux.setsockopt(fd, linux.SOL.IP, linux.IP.RECVERR, @ptrCast(&on), @sizeOf(u32)),
            .v6 => linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.RECVERR, @ptrCast(&on), @sizeOf(u32)),
        };
        if (linux.errno(rc) != .SUCCESS) return error.UdpSocketFailed;
        const port = boundPort(fd) catch return error.UdpSocketFailed;
        return .{
            .sock = .{ .fd = fd, .kind = .dgram, .family = family, .ident = port },
            .dest = dest,
            .scope_id = opts.scope_id,
            .udp_fd = fd,
            .udp_port = port,
            .udp_errq = true,
            .flow_stable = opts.flow_stable,
            .flow_source = if (opts.flow_stable) opts.source orelse try routedSource(dest_ip, opts) else null,
            .flow_source_given = opts.source,
            .route_opts = opts,
            .iface_len = if (opts.iface) |n| @intCast(n.len) else 0,
            .iface_buf = blk: {
                var b: [16]u8 = undefined;
                if (opts.iface) |n| @memcpy(b[0..n.len], n);
                break :blk b;
            },
        };
    }

    /// The address the kernel sends to `dest` from: what a throwaway UDP socket
    /// (same device and mark) gets when it connects. No packet leaves.
    fn routedSource(dest: netaddr.Ip, opts: Options) error{UdpSocketFailed}!netaddr.Ip {
        const family: icmp.Socket.Family = switch (dest) {
            .v4 => .v4,
            .v6 => .v6,
        };
        var o = opts;
        o.source_port = null;
        const fd = openUdp(family, o, null) catch return error.UdpSocketFailed;
        defer _ = linux.close(fd);
        const sa = sockAddr(dest, opts.udp_port_base, opts.scope_id);
        const rc = switch (sa) {
            .v4 => |*v| linux.connect(fd, @ptrCast(v), @sizeOf(linux.sockaddr.in)),
            .v6 => |*v| linux.connect(fd, @ptrCast(v), @sizeOf(linux.sockaddr.in6)),
        };
        if (linux.errno(rc) != .SUCCESS) return error.UdpSocketFailed;
        var ss: linux.sockaddr.in6 align(8) = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in6);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&ss), &len)) != .SUCCESS) return error.UdpSocketFailed;
        return switch (dest) {
            .v4 => .{ .v4 = std.mem.toBytes(@as(*const linux.sockaddr.in, @ptrCast(&ss)).addr) },
            .v6 => .{ .v6 = ss.addr },
        };
    }

    const SockAddr = union(enum) { v4: linux.sockaddr.in, v6: linux.sockaddr.in6 };

    fn sockAddr(ip: netaddr.Ip, port: u16, scope_id: u32) SockAddr {
        return switch (ip) {
            .v4 => |q| .{ .v4 = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.bytesToValue(u32, &q) } },
            .v6 => |b| .{ .v6 = .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = b, .scope_id = scopeOf(ip, scope_id) } },
        };
    }

    fn openUdp(family: icmp.Socket.Family, opts: Options, src: ?SockAddr) OpenError!i32 {
        const af: u32 = if (family == .v4) linux.AF.INET else linux.AF.INET6;
        const rc = linux.socket(af, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.UdpSocketFailed;
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);
        try applyLiveOptions(fd, family, opts);
        // Bind (to the source address, or any) with `source_port`, or port 0:
        // the kernel picks an ephemeral one. Either way the bound port is the
        // correlation token.
        try bindSource(fd, family, opts, src);
        return fd;
    }

    fn applyLiveOptions(fd: i32, family: icmp.Socket.Family, opts: Options) error{UdpSocketFailed}!void {
        if (opts.iface) |name| {
            if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.BINDTODEVICE, name.ptr, @intCast(name.len))) != .SUCCESS)
                return error.UdpSocketFailed;
        }
        if (opts.tos) |tos| {
            const v: u32 = tos;
            const r = switch (family) {
                .v4 => linux.setsockopt(fd, linux.SOL.IP, linux.IP.TOS, @ptrCast(&v), @sizeOf(u32)),
                .v6 => linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.TCLASS, @ptrCast(&v), @sizeOf(u32)),
            };
            if (linux.errno(r) != .SUCCESS) return error.UdpSocketFailed;
        }
        if (opts.fwmark) |mark| {
            if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.MARK, @ptrCast(&mark), @sizeOf(u32))) != .SUCCESS)
                return error.UdpSocketFailed;
        }
    }

    fn bindSource(fd: i32, family: icmp.Socket.Family, opts: Options, src: ?SockAddr) error{UdpSocketFailed}!void {
        const any: SockAddr = if (family == .v4)
            .{ .v4 = .{ .port = 0, .addr = 0 } }
        else
            .{ .v6 = .{ .port = 0, .flowinfo = 0, .addr = @splat(0), .scope_id = 0 } };
        var sa = src orelse any;
        if (opts.source_port) |port| switch (sa) {
            inline else => |*v| v.port = std.mem.nativeToBig(u16, port),
        };
        const brc = switch (sa) {
            .v4 => |*v| linux.bind(fd, @ptrCast(v), @sizeOf(linux.sockaddr.in)),
            .v6 => |*v| linux.bind(fd, @ptrCast(v), @sizeOf(linux.sockaddr.in6)),
        };
        if (linux.errno(brc) != .SUCCESS) return error.UdpSocketFailed;
    }

    fn boundPort(fd: i32) error{UdpSocketFailed}!u16 {
        var ss: linux.sockaddr.in6 = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in6);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&ss), &len)) != .SUCCESS) return error.UdpSocketFailed;
        // sin_port and sin6_port sit at the same offset.
        return std.mem.bigToNative(u16, ss.port);
    }

    pub fn close(lt: *LinuxTransport) void {
        for (&lt.tcp_attempts) |*a| a.end();
        if (lt.udp_fd) |fd| if (!lt.udp_errq) {
            _ = linux.close(fd);
        };
        if (lt.tcp) {
            lt.* = undefined;
            return;
        }
        lt.sock.close();
        lt.* = undefined;
    }

    /// The probes' correlation token — pass it as `Options.ident`: the UDP
    /// socket's source port for the UDP method, else the ICMP socket's echo
    /// identifier (on a ping socket the kernel's, the only one it accepts).
    pub fn ident(lt: *const LinuxTransport) u16 {
        return if (lt.udp_fd != null) lt.udp_port else lt.sock.ident;
    }

    pub fn transport(lt: *LinuxTransport) Transport {
        return .{
            .ctx = lt,
            // Raw v4 sockets deliver the IP header; ICMPv6 and ping
            // sockets never do.
            .strip_ip_header = lt.sock.family == .v4 and lt.sock.kind == .raw,
            .sendFn = sendImpl,
            .sendUdpFn = if (lt.udp_fd != null) sendUdpImpl else null,
            .sendToFn = if (lt.udp_fd == null) sendToImpl else null,
            .recvFn = recvImpl,
            .nowFn = nowImpl,
            .flow_source = lt.flow_source,
            .sendTcpFn = if (lt.tcp) sendTcpImpl else null,
            .recvTcpFn = if (lt.tcp) recvTcpImpl else null,
            .sendUdpToFn = if (lt.udp_fd != null) sendUdpToImpl else null,
            .sendTcpToFn = if (lt.tcp) sendTcpToImpl else null,
            .flowSourceFn = if (lt.flow_stable) flowSourceImpl else null,
        };
    }

    fn keepIface(lt: *LinuxTransport, opts: Options) void {
        const name = opts.iface orelse return;
        @memcpy(lt.iface_buf[0..name.len], name);
        lt.iface_len = @intCast(name.len);
    }

    /// `o` with its interface name read from the copy this transport keeps.
    fn withKeptIface(lt: *const LinuxTransport, o: Options) Options {
        var out = o;
        out.iface = if (lt.iface_len != 0) lt.iface_buf[0..lt.iface_len] else null;
        return out;
    }

    fn flowSourceImpl(ctx: *anyopaque, dest: netaddr.Ip) ?netaddr.Ip {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        return lt.flow_source_given orelse routedSource(dest, lt.withKeptIface(lt.route_opts)) catch null;
    }

    fn destOf(lt: *const LinuxTransport, dest: netaddr.Ip) TransportError!DestAddr {
        return switch (dest) {
            .v4 => |q| if (lt.sock.family == .v4) .{ .v4 = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &q) } } else error.SendFailed,
            .v6 => |b| if (lt.sock.family == .v6) .{ .v6 = .{ .port = 0, .flowinfo = 0, .addr = b, .scope_id = scopeOf(dest, lt.scope_id) } } else error.SendFailed,
        };
    }

    fn sendTcpToImpl(ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, dst_port: u16, wire: u16) TransportError!void {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        return lt.tcpAttempt(try lt.destOf(dest), ttl, dst_port, wire);
    }

    fn sendUdpToImpl(ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, dst_port: u16, payload: []const u8) TransportError!void {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        return lt.udpProbe(try lt.destOf(dest), ttl, dst_port, payload);
    }

    fn sendTcpImpl(ctx: *anyopaque, ttl: u8, dst_port: u16, wire: u16) TransportError!void {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        return lt.tcpAttempt(lt.dest, ttl, dst_port, wire);
    }

    fn tcpAttempt(lt: *LinuxTransport, dest: DestAddr, ttl: u8, dst_port: u16, wire: u16) TransportError!void {
        const kept = lt.withKeptIface(lt.tcp_opts);
        const opts = &kept;
        // A fixed source port means one 4-tuple: the last attempt must be gone.
        if (opts.source_port != null) for (&lt.tcp_attempts) |*a| a.end();
        const place = &lt.tcp_attempts[lt.tcp_oldest];
        lt.tcp_oldest = (lt.tcp_oldest + 1) % lt.tcp_attempts.len;
        place.end(); // the oldest: past its deadline, see `max_tcp_attempts`

        const family = lt.sock.family;
        const af: u32 = if (family == .v4) linux.AF.INET else linux.AF.INET6;
        const rc = linux.socket(af, linux.SOCK.STREAM | linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SendFailed;
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);

        const on: u32 = 1;
        const ttl_v: u32 = ttl;
        // Reset, not FIN: an open port's application is left no half-closed
        // connection and we no TIME_WAIT.
        const linger: extern struct { on: i32, seconds: i32 } = .{ .on = 1, .seconds = 0 };
        // One retransmission at most: a silent hop stays a probe, not seven.
        const syn_retries: u32 = 1;
        const set = switch (family) {
            .v4 => [_]usize{
                linux.setsockopt(fd, linux.SOL.IP, linux.IP.TTL, @ptrCast(&ttl_v), @sizeOf(u32)),
                linux.setsockopt(fd, linux.SOL.IP, linux.IP.RECVERR, @ptrCast(&on), @sizeOf(u32)),
            },
            .v6 => [_]usize{
                linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.UNICAST_HOPS, @ptrCast(&ttl_v), @sizeOf(u32)),
                linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.RECVERR, @ptrCast(&on), @sizeOf(u32)),
            },
        };
        for (set) |r| if (linux.errno(r) != .SUCCESS) return error.SendFailed;
        if (linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.LINGER, @ptrCast(&linger), @sizeOf(@TypeOf(linger)))) != .SUCCESS)
            return error.SendFailed;
        if (linux.errno(linux.setsockopt(fd, linux.IPPROTO.TCP, linux.TCP.SYNCNT, @ptrCast(&syn_retries), @sizeOf(u32))) != .SUCCESS)
            return error.SendFailed;
        applyLiveOptions(fd, family, opts.*) catch return error.SendFailed;
        if (opts.source != null or opts.source_port != null) {
            if (opts.source_port != null and linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEADDR, @ptrCast(&on), @sizeOf(u32))) != .SUCCESS)
                return error.SendFailed;
            bindSource(fd, family, opts.*, if (opts.source) |src| sockAddr(src, 0, opts.scope_id) else null) catch return error.SendFailed;
        }

        const port = std.mem.nativeToBig(u16, dst_port);
        const crc = switch (dest) {
            .v4 => |sa| blk: {
                var d = sa;
                d.port = port;
                break :blk linux.connect(fd, @ptrCast(&d), @sizeOf(linux.sockaddr.in));
            },
            .v6 => |sa| blk: {
                var d = sa;
                d.port = port;
                break :blk linux.connect(fd, @ptrCast(&d), @sizeOf(linux.sockaddr.in6));
            },
        };
        place.* = .{ .fd = fd, .wire = wire };
        switch (linux.errno(crc)) {
            .INPROGRESS => {},
            .SUCCESS => place.done = .syn_ack,
            .CONNREFUSED => place.done = .rst,
            else => {
                place.* = .{};
                return error.SendFailed;
            },
        }
    }

    fn recvTcpImpl(ctx: *anyopaque, timeout_ns: u64) TransportError!?TcpEvent {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        const deadline = monoNow() +| timeout_ns;
        while (true) {
            var fds: [max_tcp_attempts]linux.pollfd = undefined;
            var from: [max_tcp_attempts]*TcpAttempt = undefined;
            var n: usize = 0;
            for (&lt.tcp_attempts) |*a| {
                if (a.fd < 0) continue;
                if (a.done) |kind| {
                    const e: TcpEvent = .{ .wire = a.wire, .kind = kind };
                    a.end();
                    return e;
                }
                fds[n] = .{ .fd = a.fd, .events = linux.POLL.OUT, .revents = 0 };
                from[n] = a;
                n += 1;
            }
            const now = monoNow();
            if (now >= deadline) return null;
            const wait = deadline - now;
            var ts: linux.timespec = .{
                .sec = @intCast(wait / std.time.ns_per_s),
                .nsec = @intCast(wait % std.time.ns_per_s),
            };
            _ = linux.ppoll(&fds, n, &ts, null);
            for (fds[0..n], from[0..n]) |pfd, a| {
                if (pfd.revents == 0) continue;
                const out = lt.tcpOutcome(a, pfd.revents);
                // `.keep`: an ICMP error that says nothing about the handshake
                // (Packet Too Big, redirect, parameter problem): the connect goes on.
                if (out == .keep) continue;
                a.end();
                if (out == .event) return out.event;
            }
        }
    }

    const TcpOutcome = union(enum) {
        event: TcpEvent,
        /// The attempt ended for a reason that says nothing about the path.
        none,
        /// An ICMP error that is not an answer: the attempt stays open.
        keep,
    };

    /// What a socket `ppoll` woke for has to say.
    fn tcpOutcome(lt: *const LinuxTransport, a: *const TcpAttempt, revents: i16) TcpOutcome {
        const sock: icmp.Socket = .{ .fd = a.fd, .kind = .dgram, .family = lt.sock.family, .ident = 0 };
        var quote: [64]u8 = undefined;
        if (sock.recvErr(&quote)) |info| {
            const family: echo.Family = switch (lt.sock.family) {
                .v4 => .v4,
                .v6 => .v6,
            };
            const want_origin = if (family == .v4) icmp.Socket.origin_icmp else icmp.Socket.origin_icmp6;
            if (info.origin != want_origin) return .none;
            return switch (tcpIcmpVerdict(family, info.err_type)) {
                .time_exceeded => .{ .event = .{ .wire = a.wire, .kind = .time_exceeded, .from = ipOf(info.offender) } },
                .unreachable_ => .{ .event = .{ .wire = a.wire, .kind = .unreachable_, .from = ipOf(info.offender), .code = info.err_code } },
                .keep => .keep,
            };
        }
        var err: u32 = 0;
        var len: linux.socklen_t = @sizeOf(u32);
        if (linux.errno(linux.getsockopt(a.fd, linux.SOL.SOCKET, linux.SO.ERROR, @ptrCast(&err), &len)) != .SUCCESS) return .none;
        // Connected is writable and nothing else: a socket that signalled an
        // error which then could not be read has not reached anyone.
        if (err == 0) return if (revents & (linux.POLL.ERR | linux.POLL.HUP) == 0) .{ .event = .{ .wire = a.wire, .kind = .syn_ack } } else .none;
        if (err == @backingInt(linux.E.CONNREFUSED)) return .{ .event = .{ .wire = a.wire, .kind = .rst } };
        return .none;
    }

    const TcpVerdict = enum { time_exceeded, unreachable_, keep };

    /// What an ICMP error queued on a TCP probe's socket means for the attempt:
    /// Time Exceeded and Destination Unreachable are a hop's answer; anything
    /// else (ICMPv6 Packet Too Big, a redirect, a parameter problem) does not
    /// end the handshake (the kernel lowers its path MTU and retransmits the
    /// SYN), so the attempt stays open and can still be answered.
    fn tcpIcmpVerdict(family: echo.Family, err_type: u8) TcpVerdict {
        const exceeded = if (family == .v4) echo.v4.time_exceeded else echo.v6.time_exceeded;
        const unreachable_type = if (family == .v4) echo.v4.dest_unreachable else echo.v6.dest_unreachable;
        if (err_type == exceeded) return .time_exceeded;
        if (err_type == unreachable_type) return .unreachable_;
        return .keep;
    }

    fn sendUdpImpl(ctx: *anyopaque, ttl: u8, dst_port: u16, payload: []const u8) TransportError!void {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        return lt.udpProbe(lt.dest, ttl, dst_port, payload);
    }

    fn udpProbe(lt: *LinuxTransport, dest: DestAddr, ttl: u8, dst_port: u16, payload: []const u8) TransportError!void {
        const fd = lt.udp_fd orelse return error.SendFailed;
        const v: u32 = ttl;
        const rc = switch (lt.sock.family) {
            .v4 => linux.setsockopt(fd, linux.SOL.IP, linux.IP.TTL, @ptrCast(&v), @sizeOf(u32)),
            .v6 => linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.UNICAST_HOPS, @ptrCast(&v), @sizeOf(u32)),
        };
        if (linux.errno(rc) != .SUCCESS) return error.SendFailed;
        var attempt: u8 = 0;
        while (true) : (attempt += 1) {
            const port = std.mem.nativeToBig(u16, dst_port);
            const sent = switch (dest) {
                .v4 => |sa| blk: {
                    var d = sa;
                    d.port = port;
                    break :blk linux.sendto(fd, payload.ptr, payload.len, 0, @ptrCast(&d), @sizeOf(linux.sockaddr.in));
                },
                .v6 => |sa| blk: {
                    var d = sa;
                    d.port = port;
                    break :blk linux.sendto(fd, payload.ptr, payload.len, 0, @ptrCast(&d), @sizeOf(linux.sockaddr.in6));
                },
            };
            switch (linux.errno(sent)) {
                .SUCCESS => return,
                // A previous probe's ICMP error can surface as a pending
                // socket error on this send (ECONNREFUSED for a Port
                // Unreachable, EHOSTUNREACH, EACCES for a filter, …), and with
                // a window or a late answer one is often pending. The ICMP
                // message itself comes by the raw socket or the error queue;
                // the error is not this send's — clear it by retrying once.
                // The list is `icmp.Socket.sendTo`'s.
                .CONNREFUSED, .HOSTUNREACH, .NETUNREACH, .HOSTDOWN, .ACCES, .MSGSIZE, .NOPROTOOPT, .OPNOTSUPP, .NONET, .PROTO => if (attempt > 0) return error.SendFailed,
                else => return error.SendFailed,
            }
        }
    }

    fn sendImpl(ctx: *anyopaque, ttl: u8, packet: []const u8) TransportError!void {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        return lt.sendProbe(lt.dest, ttl, packet);
    }

    fn sendToImpl(ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, packet: []const u8) TransportError!void {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        const to: DestAddr = switch (dest) {
            .v4 => |q| if (lt.sock.family == .v4) .{ .v4 = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &q) } } else return error.SendFailed,
            .v6 => |b| if (lt.sock.family == .v6) .{ .v6 = .{ .port = 0, .flowinfo = 0, .addr = b, .scope_id = scopeOf(dest, lt.scope_id) } } else return error.SendFailed,
        };
        return lt.sendProbe(to, ttl, packet);
    }

    fn sendProbe(lt: *LinuxTransport, dest: DestAddr, ttl: u8, packet: []const u8) TransportError!void {
        const v: u32 = ttl;
        const rc = switch (lt.sock.family) {
            .v4 => linux.setsockopt(lt.sock.fd, linux.SOL.IP, linux.IP.TTL, @ptrCast(&v), @sizeOf(u32)),
            .v6 => linux.setsockopt(lt.sock.fd, linux.SOL.IPV6, linux.IPV6.UNICAST_HOPS, @ptrCast(&v), @sizeOf(u32)),
        };
        if (linux.errno(rc) != .SUCCESS) return error.SendFailed;

        var attempts: u8 = 0;
        while (true) {
            const res = switch (dest) {
                .v4 => |*sa| lt.sock.sendTo(@ptrCast(sa), @sizeOf(linux.sockaddr.in), packet),
                .v6 => |*sa| lt.sock.sendTo(@ptrCast(sa), @sizeOf(linux.sockaddr.in6), packet),
            };
            res catch |err| switch (err) {
                error.WouldBlock => {
                    // Rare for one in-flight probe; wait for writability once.
                    attempts += 1;
                    if (attempts > 1) return error.SendFailed;
                    pollOnce(lt.sock.fd, linux.POLL.OUT, std.time.ns_per_ms * 100);
                    continue;
                },
                else => return error.SendFailed,
            };
            return;
        }
    }

    fn recvImpl(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
        const lt: *LinuxTransport = @ptrCast(@alignCast(ctx));
        if (lt.tcp) {
            // No packets on this path; a caller just waiting gets its wait.
            pollOnce(-1, 0, timeout_ns);
            return null;
        }
        const deadline = monoNow() +| timeout_ns;
        const family: echo.Family = switch (lt.sock.family) {
            .v4 => .v4,
            .v6 => .v6,
        };
        if (lt.udp_errq) {
            while (true) {
                var n: usize = 0;
                while (n < max_errq_drain) : (n += 1) {
                    var quote: [512]u8 = undefined;
                    const e = lt.sock.recvErr(&quote) orelse break;
                    if (errQueuePacket(family, e, buf, .{ .sport = lt.udp_port, .flow_stable = lt.flow_stable })) |pkt| return pkt;
                }
                // Anyone can send this socket a datagram. It is no answer, and
                // left unread it would keep the poll below from sleeping.
                n = 0;
                while (n < max_errq_drain) : (n += 1) {
                    var discard: [1]u8 = undefined;
                    const rc = linux.recvfrom(lt.sock.fd, &discard, discard.len, linux.MSG.DONTWAIT, null, null);
                    if (linux.errno(rc) != .SUCCESS) break;
                }
                const now = monoNow();
                if (now >= deadline) return null;
                pollOnce(lt.sock.fd, linux.POLL.IN, deadline - now);
            }
        }
        while (true) {
            if (lt.sock.recvMsg(buf)) |info| {
                return .{ .len = info.packet.len, .from = ipOf(info.src) };
            }
            const dgram = lt.sock.kind == .dgram;
            if (dgram) {
                // A ping socket's ICMP errors exist only on the error queue.
                var n: usize = 0;
                while (n < max_errq_drain) : (n += 1) {
                    var quote: [512]u8 = undefined;
                    const e = lt.sock.recvErr(&quote) orelse break;
                    if (errQueuePacket(family, e, buf, null)) |pkt| return pkt;
                }
            }
            const now = monoNow();
            if (now >= deadline) return null;
            if (dgram) {
                // The queue was drained above (or holds more, and the poll
                // returns at once to drain it): POLLERR cannot spin here.
                pollOnce(lt.sock.fd, linux.POLL.IN, deadline - now);
            } else {
                var wakeups: usize = 0;
                waitForData(&lt.sock, deadline - now, &wakeups);
            }
        }
    }

    fn nowImpl(_: *anyopaque) u64 {
        return monoNow();
    }

    fn pollOnce(fd: i32, events: i16, wait_ns: u64) void {
        var pfd = [1]linux.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        var ts: linux.timespec = .{
            .sec = @intCast(wait_ns / std.time.ns_per_s),
            .nsec = @intCast(wait_ns % std.time.ns_per_s),
        };
        _ = linux.ppoll(&pfd, pfd.len, &ts, null);
    }

    fn monoNow() u64 {
        // Same clock the sibling icmp engine uses (icmp.monoNow), as u64.
        return @intCast(icmp.monoNow());
    }
};

/// The `sin6_scope_id` of `ip`: `scope_id` for a link-local unicast or
/// multicast address, which the kernel cannot route without one, else 0.
fn scopeOf(ip: netaddr.Ip, scope_id: u32) u32 {
    return if (ip.isLinkLocalUnicast() or ip.isLinkLocalMulticast()) scope_id else 0;
}

fn ipOf(src: icmp.Socket.RecvInfo.SrcAddr) ?netaddr.Ip {
    return switch (src) {
        .none => null,
        .v4 => |sa| .{ .v4 = std.mem.toBytes(sa.addr) },
        .v6 => |sa| .{ .v6 = sa.addr },
    };
}

const ErrQueueUdp = struct { sport: u16, flow_stable: bool = false };

/// Rebuild, from an error-queue entry, the ICMP error a raw socket would have
/// delivered (RFC 792 / RFC 4443 shape, without the outer IP header): type and
/// code from `sock_extended_err`, a quoted IPv4/IPv6 header whose destination
/// is the probe's (the kernel's `msg_name`) and what the kernel returns as
/// payload: on a ping socket the quoted echo header; on a UDP socket
/// (`udp`) the datagram's own payload, so the UDP header is rebuilt in front of
/// it from the socket's port and `msg_name`'s, and with `Options.flow_stable`
/// the checksum from the payload's copy of the id (a router that quoted too
/// little for that leaves the probe a `*`). IPv4 gets a valid
/// checksum. `from` is the reporting router (SO_EE_OFFENDER). The engine
/// then applies the same rules as to a raw socket's packet (ident, quoted
/// destination, slot). Null for a local error (no ICMP message), a quote
/// shorter than the echo header, or a family mismatch.
fn errQueuePacket(family: echo.Family, e: icmp.Socket.ErrInfo, out: []u8, udp: ?ErrQueueUdp) ?Packet {
    const want_origin = switch (family) {
        .v4 => icmp.Socket.origin_icmp,
        .v6 => icmp.Socket.origin_icmp6,
    };
    if (e.origin != want_origin) return null;
    const dst = ipOf(e.src) orelse return null;
    if (udp == null and e.packet.len < echo.echo_header_len) return null;
    if (udp != null and udp.?.flow_stable and e.packet.len < min_flow_payload) return null;
    const ip_len: usize = switch (family) {
        .v4 => 20,
        .v6 => 40,
    };
    const udp_len: usize = if (udp != null) 8 else 0;
    const head = echo.echo_header_len + ip_len + udp_len;
    if (out.len < head + echo.echo_header_len) return null;
    const quote = e.packet[0..@min(e.packet.len, out.len - head, 1024)];
    const total = head + quote.len;
    @memset(out[0..head], 0);
    out[0] = e.err_type;
    out[1] = e.err_code;
    const ip = out[echo.echo_header_len..][0..ip_len];
    const quoted_len = udp_len + quote.len;
    const proto: u8 = if (udp != null) 17 else if (family == .v4) 1 else 58;
    switch (family) {
        .v4 => {
            const q = switch (dst) {
                .v4 => |q| q,
                .v6 => return null,
            };
            ip[0] = 0x45;
            std.mem.writeInt(u16, ip[2..4], @intCast(ip_len + quoted_len), .big);
            ip[8] = 1; // the TTL that expired
            ip[9] = proto;
            @memcpy(ip[16..20], &q);
        },
        .v6 => {
            const b = switch (dst) {
                .v6 => |b| b,
                .v4 => return null,
            };
            ip[0] = 0x60;
            std.mem.writeInt(u16, ip[4..6], @intCast(quoted_len), .big);
            ip[6] = proto;
            ip[7] = 1;
            @memcpy(ip[24..40], &b);
        },
    }
    if (udp) |u| {
        const hdr = out[echo.echo_header_len + ip_len .. head];
        const dport: u16 = switch (e.src) {
            .v4 => |sa| sa.port,
            .v6 => |sa| sa.port,
            .none => return null,
        };
        std.mem.writeInt(u16, hdr[0..2], u.sport, .big);
        std.mem.writeInt(u16, hdr[2..4], std.mem.bigToNative(u16, dport), .big);
        std.mem.writeInt(u16, hdr[4..6], @intCast(quoted_len), .big);
        if (u.flow_stable) @memcpy(hdr[6..8], quote[2..4]);
    }
    @memcpy(out[head..total], quote);
    if (family == .v4) std.mem.writeInt(u16, out[2..4], echo.checksum(out[0..total]), .big);
    return .{ .len = total, .from = ipOf(e.offender) };
}

/// Error-queue entries drained per wakeup (bound; the next wakeup continues).
const max_errq_drain = 64;

/// Block until `sock` has something to read or `wait_ns` passes, then drain
/// the socket error queue. `icmp.Socket.open` always sets IP_RECVERR, and a
/// queued error keeps POLLERR set: without the drain `ppoll` returns at once
/// forever and the caller busy-spins until its deadline (sweep REV-1; measured
/// 520k wakeups in 2 s). The drained entries are DISCARDED: on a raw socket
/// the same ICMP message also arrives as a normal datagram. `wakeups` counts
/// returns from the poll (used by the killing test below).
fn waitForData(sock: *const icmp.Socket, wait_ns: u64, wakeups: *usize) void {
    var pfd = [1]linux.pollfd{.{ .fd = sock.fd, .events = linux.POLL.IN, .revents = 0 }};
    var ts: linux.timespec = .{
        .sec = @intCast(wait_ns / std.time.ns_per_s),
        .nsec = @intCast(wait_ns % std.time.ns_per_s),
    };
    _ = linux.ppoll(&pfd, pfd.len, &ts, null);
    wakeups.* += 1;
    var scratch: [512]u8 = undefined;
    var n: usize = 0;
    while (n < max_errq_drain and sock.recvErr(&scratch) != null) n += 1;
}

pub const LiveTraceError = TraceError || LinuxTransport.OpenError;

/// A1 F2: best-effort per-trace ident and starting sequence, drawn from
/// `getrandom(2)` rather than the raw ICMP socket's PID-derived identifier
/// (`icmp.Socket` stamps `.raw` sockets with `getpid() & 0xffff` — that
/// value is never used by the kernel to demux a raw socket's traffic, it is
/// purely this module's own correlation token, so this module is free to
/// pick a better one) and the fixed `Options{}.seq_base = 1` default.
/// Measured on this host: PID-derived idents differ from a neighboring
/// process's by exactly 1 in ~99.8% of cases, and `seq` was always exactly
/// 1, 2, 3, … — together a ~2-guess off-path correlation window. Raises the
/// bar against a *blind* off-path spoofer to a full unknown 16+16 bits;
/// does nothing against an on-path attacker who reads the real values off
/// the wire (see SPEC.md "Threat model"). Same posture as the sibling
/// `pathmtu.randomStartSeq` (CONVENTIONS.md §2.2): not a secret, so a
/// syscall failure falls back to the old fixed values rather than aborting.
fn randomIdentAndSeq() struct { ident: u16, seq_base: u16 } {
    var buf: [4]u8 = undefined;
    while (true) {
        const rc = linux.getrandom(&buf, buf.len, 0);
        const signed: isize = @bitCast(rc);
        if (signed == buf.len) return .{
            .ident = std.mem.readInt(u16, buf[0..2], .little),
            .seq_base = std.mem.readInt(u16, buf[2..4], .little),
        };
        if (signed == -@as(isize, @backingInt(linux.E.INTR))) continue;
        return .{ .ident = 0x7472, .seq_base = 1 }; // getrandom unavailable: old fixed values
    }
}

/// Trace the path to `dest` over a fresh ICMP socket (`opts.socket`: raw
/// with CAP_NET_RAW, else a ping socket for the ICMP method).
/// `opts.ident` and `opts.seq_base` are overwritten with fresh random
/// values for this trace (A1 F2) — except on a ping socket, whose ident the
/// kernel assigns and enforces; there only `seq_base` is random.
pub fn trace(gpa: std.mem.Allocator, dest: netaddr.Ip, opts: Options) LiveTraceError!Trace {
    try opts.validate();
    var lt = try LinuxTransport.openWith(dest, opts);
    defer lt.close();
    var o = opts;
    const r = randomIdentAndSeq();
    // UDP: the kernel-chosen ephemeral source port is the token — it is what
    // the replies quote back. A ping socket: the kernel's echo identifier,
    // the only one it sends with and delivers answers for.
    o.ident = if (opts.method == .udp or lt.sock.kind == .dgram) lt.ident() else r.ident;
    o.seq_base = r.seq_base;
    return traceWith(gpa, lt.transport(), dest, o);
}

/// `Mtr` over its own live socket (raw, or a ping socket without CAP_NET_RAW;
/// `MtrOptions.socket`). Do not move it while a round runs.
pub const LiveMtr = struct {
    lt: LinuxTransport,
    mtr: Mtr,

    pub const OpenError = Mtr.InitError || LinuxTransport.OpenError;

    /// Opens the socket and draws a random ident and starting sequence (the
    /// kernel's ident on a ping socket), like `trace`.
    pub fn open(gpa: std.mem.Allocator, dest: netaddr.Ip, opts: MtrOptions) OpenError!LiveMtr {
        try opts.validate();
        var lt = try LinuxTransport.openWith(dest, opts.traceOptions());
        errdefer lt.close();
        var o = opts;
        const r = randomIdentAndSeq();
        o.ident = if (opts.method == .udp or lt.sock.kind == .dgram) lt.ident() else r.ident;
        o.seq_base = r.seq_base;
        return .{ .lt = lt, .mtr = try Mtr.init(gpa, dest, o) };
    }

    pub fn close(l: *LiveMtr) void {
        l.mtr.deinit();
        l.lt.close();
        l.* = undefined;
    }

    pub fn round(l: *LiveMtr) TransportError!void {
        return l.mtr.round(l.lt.transport());
    }
};

// ── continuous mode over many destinations (MtrSet) ─────────────────────────

/// Destinations one `MtrSet` traces at once.
pub const max_set_members = 16;

pub const MtrSetOptions = struct {
    /// Every member's hop range, timing, payload and live socket settings
    /// (`MtrOptions.validate` applies). `gap_ms` paces the whole round:
    /// each probe of any member goes `gap_ms` after the previous one.
    mtr: MtrOptions = .{},
    /// A hop is settled after this many answers in a row from one router
    /// (Time Exceeded; a lost probe neither counts nor breaks the run), and
    /// no hop is shared before each side probed it this many times.
    settle_rounds: u8 = 3,
    /// Every member probes its whole path itself once in this many rounds
    /// (staggered between members), so a path that left a shared prefix is
    /// noticed. 0: never (tests).
    verify_every: u16 = 30,

    pub fn validate(o: MtrSetOptions) error{InvalidOptions}!void {
        try o.mtr.validate();
        if (o.settle_rounds == 0) return error.InvalidOptions;
        // A round can have more TCP attempts than a transport keeps open: the
        // oldest must be past its deadline when its place is taken, or a
        // live probe reads as lost.
        if (o.mtr.method == .tcp and @as(u64, o.mtr.gap_ms) * LinuxTransport.max_tcp_attempts < o.mtr.timeout_ms)
            return error.InvalidOptions;
    }
};

/// `Mtr` for several destinations of one address family over one transport,
/// with **shared path prefixes**: when two members' paths run through the
/// same routers at TTL 1..k, a round sends one probe to each of those hops,
/// not one per member, and every member records that answer. Routers limit
/// the ICMP errors they send per source (Linux: about one Time Exceeded a
/// second); probing a shared router once per round, whatever the number of
/// traces, keeps those limits from showing up as false loss, and halves the
/// traffic of two traces that share most of their path.
///
/// Two members share the leading TTLs where they do not contradict each
/// other (each probed there `settle_rounds` times, and never two different
/// routers answering them at the same TTL), up to the last TTL where both
/// *settled* on the same router (`settle_rounds` answers in a row from it; a
/// lost probe neither counts nor breaks the run). So a silent hop between
/// agreeing routers is shared, a trailing one is not, and a router that
/// answers one member and never the other (it limits its answers per
/// source, exactly the case that shows up as false loss) is shared too. The probe goes
/// from the member with the lowest index among those sharing the hop. Each
/// member regularly probes its whole path itself (`verify_every`), so one
/// whose path leaves the shared routers (a route change, a load balancer
/// hashing on the destination) stops sharing within that many rounds.
/// Answers are matched to their probe by sequence number, then checked by
/// the same rules as `Mtr` against that probe's destination. Members are
/// `Mtr`s: their statistics, path end and `lastRound` read as usual.
/// Single owner.
pub const MtrSet = struct {
    gpa: std.mem.Allocator,
    family: echo.Family,
    opts: MtrSetOptions,
    members: [max_set_members]?*Member = @splat(null),
    /// TTLs per member (`max_hops - first_ttl + 1`).
    cap: usize,
    /// The round's probes in sending order; slot i carries sequence
    /// `round_base + i`.
    plan: []Planned,
    /// Who probes TTL index k for member i this round: `owner[i * cap + k]`.
    owner: []u8,
    windows: u64 = 0,
    last_start: ?u64 = null,
    rounds: u64 = 0,

    pub const Member = struct {
        mtr: Mtr,
        /// Per TTL: the router the hop has settled on (`sig`), and whether
        /// the last round's answer came from another member's probe.
        sig: []Sig,
        shared: []bool,
        /// `flow_stable` over UDP: the source address this member's probes
        /// leave with, asked for once.
        flow_source: ?netaddr.Ip = null,

        /// Per TTL of `mtr.hops()`: the last round's answer was another
        /// member's probe (the hop is shared).
        pub fn sharedLastRound(mb: *const Member) []const bool {
            return mb.shared[0..mb.mtr.hops().len];
        }
    };

    const Sig = struct { addr: ?netaddr.Ip = null, n: u8 = 0 };
    const Planned = struct { member: u8, k: u8, sent_at: ?u64 = null };

    pub const InitError = error{ InvalidOptions, OutOfMemory };

    pub fn init(gpa: std.mem.Allocator, family: echo.Family, opts: MtrSetOptions) InitError!MtrSet {
        try opts.validate();
        const cap: usize = @as(usize, opts.mtr.max_hops - opts.mtr.first_ttl) + 1;
        const plan = try gpa.alloc(Planned, max_set_members * cap);
        errdefer gpa.free(plan);
        const owner = try gpa.alloc(u8, max_set_members * cap);
        return .{ .gpa = gpa, .family = family, .opts = opts, .cap = cap, .plan = plan, .owner = owner };
    }

    pub fn deinit(s: *MtrSet) void {
        for (&s.members) |*slot| if (slot.*) |mb| {
            s.freeMember(mb);
            slot.* = null;
        };
        s.gpa.free(s.plan);
        s.gpa.free(s.owner);
        s.* = undefined;
    }

    pub const AddError = error{ WrongFamily, TooManyMembers, InvalidOptions, OutOfMemory };

    /// Adds a destination; returns its member index (stable until `remove`).
    /// It probes its whole path itself until its hops settle.
    pub fn add(s: *MtrSet, dest: netaddr.Ip) AddError!u8 {
        if (@as(echo.Family, switch (dest) {
            .v4 => .v4,
            .v6 => .v6,
        }) != s.family) return error.WrongFamily;
        const i = for (s.members, 0..) |slot, i| {
            if (slot == null) break i;
        } else return error.TooManyMembers;
        const mb = try s.gpa.create(Member);
        errdefer s.gpa.destroy(mb);
        mb.mtr = try Mtr.init(s.gpa, dest, s.opts.mtr);
        errdefer mb.mtr.deinit();
        mb.sig = try s.gpa.alloc(Sig, s.cap);
        errdefer s.gpa.free(mb.sig);
        @memset(mb.sig, .{});
        mb.shared = try s.gpa.alloc(bool, s.cap);
        @memset(mb.shared, false);
        mb.flow_source = null;
        s.members[i] = mb;
        return @intCast(i);
    }

    /// Removes member `id`; an index that holds none is ignored.
    pub fn remove(s: *MtrSet, id: u8) void {
        if (id >= max_set_members) return;
        const mb = s.members[id] orelse return;
        s.freeMember(mb);
        s.members[id] = null;
    }

    /// Member `id`, or null.
    pub fn member(s: *const MtrSet, id: u8) ?*const Member {
        if (id >= max_set_members) return null;
        return s.members[id];
    }

    fn freeMember(s: *MtrSet, mb: *Member) void {
        mb.mtr.deinit();
        s.gpa.free(mb.sig);
        s.gpa.free(mb.shared);
        s.gpa.destroy(mb);
    }

    /// TTL indices probed for `mb` this round.
    fn probed(mb: *const Member, cap: usize) usize {
        _ = cap;
        return mb.mtr.roundLen();
    }

    fn settledAt(s: *const MtrSet, mb: *const Member, k: usize) ?netaddr.Ip {
        const a = mb.sig[k].addr orelse return null;
        return if (mb.sig[k].n >= s.opts.settle_rounds) a else null;
    }

    /// TTL indices `a` and `b` share this round: the leading run of hops
    /// where neither contradicts the other (both probed `settle_rounds`
    /// times, and no two different routers answered them there; one side may
    /// never have been answered, typically a router limiting its answers per
    /// source), cut back to the last hop both settled on the same router: a
    /// silent hop is shared only when the paths agree after it.
    fn sharedPrefix(s: *const MtrSet, a: *const Member, b: *const Member) usize {
        const n = @min(probed(a, s.cap), probed(b, s.cap));
        var shared: usize = 0;
        for (0..n) |k| {
            if (a.mtr.hop_buf[k].sent < s.opts.settle_rounds or b.mtr.hop_buf[k].sent < s.opts.settle_rounds) break;
            if (a.sig[k].addr) |ra| if (b.sig[k].addr) |rb| if (!ra.eql(rb)) break;
            if (s.settledAt(a, k) != null and s.settledAt(b, k) != null) shared = k + 1;
        }
        return shared;
    }

    fn verifying(s: *const MtrSet, i: usize) bool {
        if (s.opts.verify_every == 0) return false;
        return (s.rounds +% i *% 7) % s.opts.verify_every == 0;
    }

    /// One round for every member over `t` (which must have `sendToFn`).
    /// Waits out the rest of `interval_ms` since the previous round began,
    /// sends each planned probe `gap_ms` apart (TTL by TTL across members),
    /// collects answers until `timeout_ms` after the last, then gives every
    /// member its answers, the shared ones included. A transport failure
    /// aborts the round without counting it.
    pub fn round(s: *MtrSet, t: Transport) TransportError!void {
        switch (s.opts.mtr.method) {
            .icmp => if (t.sendToFn == null) return error.SendFailed,
            .udp => if (t.sendUdpToFn == null) return error.SendFailed,
            .tcp => if (t.sendTcpToFn == null or t.recvTcpFn == null) return error.SendFailed,
        }
        s.opts.validate() catch return error.SendFailed;
        if (s.cap != @as(usize, s.opts.mtr.max_hops - s.opts.mtr.first_ttl) + 1) return error.SendFailed;
        const placeholder: netaddr.Ip = switch (s.family) {
            .v4 => .{ .v4 = @splat(0) },
            .v6 => .{ .v6 = @splat(0) },
        };
        var prober = s.opts.mtr.prober(t, placeholder, s.family);
        prober.per_probe_dest = true;
        if (s.last_start) |start| {
            const next = start +| @as(u64, s.opts.mtr.interval_ms) * std.time.ns_per_ms;
            while (true) {
                const now = t.nowFn(t.ctx);
                if (now >= next) break;
                _ = try prober.next(next - now);
            }
        }
        s.last_start = t.nowFn(t.ctx);

        // Plan: who probes which TTL. Member i takes TTL k from the lowest
        // member j < i that shares it and probes it itself (sharing is not
        // transitive across a silent hop), unless i is verifying.
        const cap = s.cap;
        var plan_n: usize = 0;
        for (s.members, 0..) |slot_i, i| {
            const mi = slot_i orelse continue;
            const n = probed(mi, cap);
            for (0..n) |k| s.owner[i * cap + k] = @intCast(i);
            if (s.verifying(i)) continue;
            for (s.members[0..i], 0..) |slot_j, j| {
                const mj = slot_j orelse continue;
                const shared = s.sharedPrefix(mi, mj);
                for (0..shared) |k| {
                    if (s.owner[i * cap + k] == i and s.owner[j * cap + k] == j) s.owner[i * cap + k] = @intCast(j);
                }
            }
        }
        for (0..cap) |k| {
            for (s.members, 0..) |slot, i| {
                const mb = slot orelse continue;
                if (k >= probed(mb, cap) or s.owner[i * cap + k] != i) continue;
                s.plan[plan_n] = .{ .member = @intCast(i), .k = @intCast(k) };
                plan_n += 1;
            }
        }
        for (s.members) |slot| if (slot) |mb| @memset(mb.mtr.got_buf, .{});

        const window = max_set_members * cap; // <= 4080: windows never overlap
        const round_base = s.opts.mtr.wireBase(s.windows, window);
        s.windows +%= 1;
        const gap_ns = @as(u64, s.opts.mtr.gap_ms) * std.time.ns_per_ms;
        const timeout_ns = @as(u64, s.opts.mtr.timeout_ms) * std.time.ns_per_ms;
        const plan = s.plan[0..plan_n];
        var answered: usize = 0;
        var i: usize = 0;
        var wait_until: u64 = 0;
        while (true) {
            if (i < plan.len) {
                const p = &plan[i];
                const mb = s.members[p.member].?;
                prober.dest = mb.mtr.dest;
                if (s.opts.mtr.method == .udp and s.opts.mtr.flow_stable) {
                    if (mb.flow_source == null) {
                        mb.flow_source = if (t.flowSourceFn) |f| f(t.ctx, mb.mtr.dest) else t.flow_source;
                    }
                    if (!sameFamily(mb.flow_source, mb.mtr.dest)) return error.SendFailed;
                    prober.flow_source = mb.flow_source;
                }
                try prober.send(s.opts.mtr.first_ttl + p.k, round_base +% @as(u16, @intCast(i)));
                const at = t.nowFn(t.ctx);
                p.sent_at = at;
                i += 1;
                wait_until = if (i < plan.len) at +| gap_ns else at +| timeout_ns;
            }
            while (true) {
                if (i == plan.len and answered == plan.len) break;
                const now = t.nowFn(t.ctx);
                if (now >= wait_until) break;
                const in = (try prober.next(wait_until - now)) orelse break;
                const wire = prober.wireOf(in) orelse continue;
                const j = slotOf(wire, round_base, plan.len) orelse continue; // another round's
                const p = plan[j];
                const st = p.sent_at orelse continue; // not sent yet: spoof
                const mb = s.members[p.member].?;
                prober.dest = mb.mtr.dest;
                const a = prober.answerOf(in) orelse continue;
                if (a.wire != wire) continue;
                const got = &mb.mtr.got_buf[p.k];
                if (got.kind != .timeout) continue; // first answer wins
                got.* = a.probe;
                got.rtt_ns = in.at -| st;
                answered += 1;
            }
            if (i == plan.len) break;
        }

        // Everyone's answers: shared TTLs copied from their owner first,
        // before any member's statistics move its path end.
        for (s.members, 0..) |slot, mi| {
            const mb = slot orelse continue;
            const n = probed(mb, cap);
            for (0..n) |k| {
                const o = s.owner[mi * cap + k];
                mb.shared[k] = o != mi;
                if (o != mi) {
                    // A router's Time Exceeded is the path's; a reply or a refusal
                    // is about the owner's own destination, and must not end
                    // this member's path. The owner stops sharing that TTL.
                    const answer = s.members[o].?.mtr.got_buf[k];
                    mb.mtr.got_buf[k] = if (answer.kind == .time_exceeded) answer else .{};
                }
            }
            @memset(mb.shared[n..], false);
        }
        for (s.members) |slot| {
            const mb = slot orelse continue;
            const got = mb.mtr.got_buf[0..probed(mb, cap)];
            for (got, 0..) |p, k| {
                const sig = &mb.sig[k];
                switch (p.kind) {
                    .time_exceeded => {
                        const a = p.address orelse continue;
                        if (sig.addr != null and sig.addr.?.eql(a)) {
                            sig.n +|= 1;
                        } else sig.* = .{ .addr = a, .n = 1 };
                    },
                    .reply, .dest_unreachable => sig.* = .{},
                    .timeout => {},
                }
            }
            mb.mtr.finishRound(got);
        }
        s.rounds +%= 1;
    }
};

/// The sequence number an answer quotes (its own for an Echo Reply), or
/// null for anything else; who it belongs to is checked afterwards.
fn answerSeq(family: echo.Family, pkt: []const u8, strip_ip_header: bool) ?u16 {
    return switch (switch (family) {
        .v4 => echo.parseV4(pkt, strip_ip_header),
        .v6 => echo.parseV6(pkt),
    }) {
        .ignored => null,
        .echo_reply => |er| er.seq,
        .icmp_error => |ie| ie.orig_seq,
    };
}

/// `MtrSet` over its own live socket of one family (raw, or a ping socket
/// without CAP_NET_RAW; `MtrSetOptions.mtr.socket`). Do not move it while a
/// round runs.
pub const LiveMtrSet = struct {
    lt: LinuxTransport,
    set: MtrSet,

    pub const OpenError = MtrSet.InitError || LinuxTransport.OpenError;

    pub fn open(gpa: std.mem.Allocator, family: echo.Family, opts: MtrSetOptions) OpenError!LiveMtrSet {
        try opts.validate();
        var o = opts;
        // The transport's own destination is never used: every probe goes
        // through `sendToFn` to its member's.
        const any: netaddr.Ip = switch (family) {
            .v4 => .{ .v4 = @splat(0) },
            .v6 => .{ .v6 = @splat(0) },
        };
        var lt = try LinuxTransport.openWith(any, opts.mtr.traceOptions());
        errdefer lt.close();
        const r = randomIdentAndSeq();
        o.mtr.ident = if (opts.mtr.method == .udp or lt.sock.kind == .dgram) lt.ident() else r.ident;
        o.mtr.seq_base = r.seq_base;
        return .{ .lt = lt, .set = try MtrSet.init(gpa, family, o) };
    }

    pub fn close(l: *LiveMtrSet) void {
        l.set.deinit();
        l.lt.close();
        l.* = undefined;
    }

    pub fn round(l: *LiveMtrSet) TransportError!void {
        return l.set.round(l.lt.transport());
    }
};

// ── tests: canned-bytes fake transport ──────────────────────────────────────

const testing = std.testing;

test {
    _ = @import("sweep_test.zig");
}

const testkit = @import("testkit");

fn ip4(a: u8, b: u8, c: u8, d: u8) netaddr.Ip {
    return .{ .v4 = .{ a, b, c, d } };
}

const test_dest = ip4(192, 0, 2, 99);
const router_a = ip4(10, 0, 0, 1);
const router_b = ip4(10, 0, 1, 1);
const router_c = ip4(10, 0, 2, 1);

/// What the fake network does with a probe at a given TTL.
const Behavior = union(enum) {
    /// Router replies ICMP Time Exceeded.
    time_exceeded: netaddr.Ip,
    /// Alternating routers per probe (a load-balanced hop).
    time_exceeded_multi: []const netaddr.Ip,
    /// Like `time_exceeded`, but the answer arrives only after the probe's
    /// own window expired (a late reply, delivered during the next window).
    time_exceeded_late: netaddr.Ip,
    /// The destination replies ICMP Echo Reply.
    reply,
    /// Like `reply`, arriving as late as `time_exceeded_late`.
    reply_late,
    /// The destination (or a filter) replies Destination Unreachable.
    unreach: struct { from: netaddr.Ip, code: u8 },
    /// Probe vanishes.
    drop,
    /// Raw bytes come back verbatim (malformed / hostile input).
    garbage: []const u8,
};

/// Offline transport: builds canned ICMP response bytes for every probe
/// sent, with a deterministic virtual clock (RTT = (n+1) ms for the n-th
/// send; a recv timeout advances the clock by the full timeout).
const FakeTransport = struct {
    /// behaviors[ttl - 1]; TTLs beyond the list drop.
    behaviors: []const Behavior,
    dest: netaddr.Ip = test_dest,
    family: echo.Family = .v4,
    /// Prepend a 20-byte IPv4 header to responses (raw-socket shape).
    with_ip_header: bool = false,

    clock: u64 = 1_000_000, // arbitrary epoch
    sends: u64 = 0,
    last_send: u64 = 0,
    sent: std.ArrayList(Sent) = .empty,
    queue: std.ArrayList(Canned) = .empty,
    gpa: std.mem.Allocator = testing.allocator,
    /// If set, `sendFn` fails with `error.SendFailed` the first time a probe
    /// at this TTL is sent — never recorded into `sent`. Models the
    /// transport itself breaking mid-trace (a socket error, not a missing
    /// reply), which is otherwise unreachable from the canned-bytes fixtures
    /// below: every `Behavior` controls how the fake network answers, none
    /// of them controls whether the send call itself succeeds.
    fail_send_at_ttl: ?u8 = null,

    const Sent = struct { ttl: u8, ident: u16, seq: u16, len: usize };
    const Canned = struct { arrival: u64, from: ?netaddr.Ip, bytes: []u8 };

    fn deinit(f: *FakeTransport) void {
        f.sent.deinit(f.gpa);
        for (f.queue.items) |c| f.gpa.free(c.bytes);
        f.queue.deinit(f.gpa);
    }

    fn transport(f: *FakeTransport) Transport {
        return .{
            .ctx = f,
            .strip_ip_header = f.with_ip_header,
            .sendFn = sendImpl,
            .recvFn = recvImpl,
            .nowFn = nowImpl,
        };
    }

    fn nowImpl(ctx: *anyopaque) u64 {
        const f: *FakeTransport = @ptrCast(@alignCast(ctx));
        return f.clock;
    }

    fn sendImpl(ctx: *anyopaque, ttl: u8, packet: []const u8) TransportError!void {
        const f: *FakeTransport = @ptrCast(@alignCast(ctx));
        if (f.fail_send_at_ttl) |bad_ttl| if (ttl == bad_ttl) return error.SendFailed;
        const ident = std.mem.readInt(u16, packet[4..6][0..2], .big);
        const seq = std.mem.readInt(u16, packet[6..8][0..2], .big);
        f.sent.append(f.gpa, .{ .ttl = ttl, .ident = ident, .seq = seq, .len = packet.len }) catch return error.SendFailed;

        const rtt = (f.sends + 1) * std.time.ns_per_ms;
        f.sends += 1;
        f.last_send = f.clock;

        const behavior: Behavior = if (ttl == 0 or ttl > f.behaviors.len)
            .drop
        else
            f.behaviors[ttl - 1];

        // Bounded to [0, 16) by construction (`% 16`), so the narrowing to
        // `usize` below is provably in range on every host width this
        // collection targets, not a truncation of `f.sends` (which is not
        // itself bounded -- a trace can run arbitrarily many probes).
        const probe_index: usize = @intCast((f.sends - 1) % 16); // varies within a hop

        var bytes: []u8 = undefined;
        var from: ?netaddr.Ip = null;
        var arrival = f.clock + rtt;
        switch (behavior) {
            .drop => return,
            .reply => {
                bytes = f.buildEchoReply(packet) catch return error.SendFailed;
                from = f.dest;
            },
            .reply_late => {
                bytes = f.buildEchoReply(packet) catch return error.SendFailed;
                from = f.dest;
                arrival = f.clock + 1_500 * std.time.ns_per_ms;
            },
            .time_exceeded => |r| {
                bytes = f.buildError(echoErrType(f.family, .time_exceeded), 0, packet) catch return error.SendFailed;
                from = r;
            },
            .time_exceeded_multi => |routers| {
                bytes = f.buildError(echoErrType(f.family, .time_exceeded), 0, packet) catch return error.SendFailed;
                from = routers[probe_index % routers.len];
            },
            .time_exceeded_late => |r| {
                bytes = f.buildError(echoErrType(f.family, .time_exceeded), 0, packet) catch return error.SendFailed;
                from = r;
                arrival = f.clock + 1_500 * std.time.ns_per_ms; // > the probe's window
            },
            .unreach => |u| {
                bytes = f.buildError(echoErrType(f.family, .dest_unreachable), u.code, packet) catch return error.SendFailed;
                from = u.from;
            },
            .garbage => |g| {
                bytes = f.gpa.dupe(u8, g) catch return error.SendFailed;
                from = router_a;
            },
        }
        f.queue.append(f.gpa, .{ .arrival = arrival, .from = from, .bytes = bytes }) catch {
            f.gpa.free(bytes);
            return error.SendFailed;
        };
    }

    fn recvImpl(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
        const f: *FakeTransport = @ptrCast(@alignCast(ctx));
        // Deliver the earliest queued response that arrives in the window.
        var best: ?usize = null;
        for (f.queue.items, 0..) |c, i| {
            if (c.arrival > f.clock + timeout_ns) continue;
            if (best == null or c.arrival < f.queue.items[best.?].arrival) best = i;
        }
        const i = best orelse {
            f.clock += timeout_ns; // window expires
            return null;
        };
        const c = f.queue.orderedRemove(i);
        defer f.gpa.free(c.bytes);
        if (c.bytes.len > buf.len) return error.RecvFailed;
        @memcpy(buf[0..c.bytes.len], c.bytes);
        f.clock = @max(f.clock, c.arrival);
        return .{ .len = c.bytes.len, .from = c.from };
    }

    // ── canned wire bytes (RFC 792 shapes, built by hand) ──

    fn prefixLen(f: *const FakeTransport) usize {
        return if (f.with_ip_header) 20 else 0;
    }

    /// Echo Reply: the request with the type flipped (checksum refreshed).
    fn buildEchoReply(f: *FakeTransport, request: []const u8) ![]u8 {
        const p = f.prefixLen();
        const out = try f.gpa.alloc(u8, p + request.len);
        f.writeIpHeader(out);
        const body = out[p..];
        @memcpy(body, request);
        body[0] = switch (f.family) {
            .v4 => echo.v4.echo_reply,
            .v6 => echo.v6.echo_reply,
        };
        writeChecksum(body);
        return out;
    }

    /// ICMP error quoting the original request: type/code + 4 unused bytes,
    /// then the quoted IP header (20B v4 / 40B v6) + the original echo
    /// header (8 bytes) — exactly what parseV4/parseV6 expect.
    fn buildError(f: *FakeTransport, err_type: u8, code: u8, orig: []const u8) ![]u8 {
        const p = f.prefixLen();
        const quoted_hdr: usize = switch (f.family) {
            .v4 => 20,
            .v6 => 40,
        };
        const out = try f.gpa.alloc(u8, p + echo.echo_header_len + quoted_hdr + echo.echo_header_len);
        @memset(out, 0);
        f.writeIpHeader(out);
        const body = out[p..];
        body[0] = err_type;
        body[1] = code;
        // A1 F3 (closed at its source, `icmp` module F2): the quoted IP
        // header's destination must be `f.dest` -- every probe this fake
        // network answers was addressed there, so a genuine router's error
        // always quotes it back. Before `icmp.echo.Reply.icmp_error` carried
        // the quoted destination at all, this canned-bytes builder never
        // needed to fill it in either.
        switch (f.family) {
            .v4 => {
                body[echo.echo_header_len] = 0x45; // quoted IPv4 header, ihl=5
                const dst4 = switch (f.dest) {
                    .v4 => |q| q,
                    .v6 => unreachable,
                };
                @memcpy(body[echo.echo_header_len + 16 ..][0..4], &dst4);
            },
            .v6 => {
                body[echo.echo_header_len + 6] = 58; // quoted next header = ICMPv6
                const dst6 = switch (f.dest) {
                    .v6 => |b| b,
                    .v4 => unreachable,
                };
                @memcpy(body[echo.echo_header_len + 24 ..][0..16], &dst6);
            },
        }
        @memcpy(
            body[echo.echo_header_len + quoted_hdr ..],
            orig[0..echo.echo_header_len],
        );
        writeChecksum(body);
        return out;
    }

    fn writeIpHeader(f: *const FakeTransport, out: []u8) void {
        if (!f.with_ip_header) return;
        @memset(out[0..20], 0);
        out[0] = 0x45; // IPv4, ihl = 5
    }

    fn writeChecksum(body: []u8) void {
        body[2] = 0;
        body[3] = 0;
        std.mem.writeInt(u16, body[2..4][0..2], echo.checksum(body), .big);
    }

    fn echoErrType(family: echo.Family, kind: enum { time_exceeded, dest_unreachable }) u8 {
        return switch (family) {
            .v4 => switch (kind) {
                .time_exceeded => echo.v4.time_exceeded,
                .dest_unreachable => echo.v4.dest_unreachable,
            },
            .v6 => switch (kind) {
                .time_exceeded => echo.v6.time_exceeded,
                .dest_unreachable => echo.v6.dest_unreachable,
            },
        };
    }
};

fn runFake(f: *FakeTransport, opts: Options) TraceError!Trace {
    return traceWith(testing.allocator, f.transport(), f.dest, opts);
}

/// TCP attempts by TTL: `ends[ttl - 1]` answers the attempt after 1 ms; past
/// the list, nothing does.
const TcpFake = struct {
    ends: []const TcpEvent = &.{},
    clock: u64 = 1_000_000,
    ports: [16]u16 = undefined,
    n: usize = 0,
    queue: [16]TcpEvent = undefined,
    queued: usize = 0,

    fn transport(f: *TcpFake) Transport {
        return .{ .ctx = f, .sendFn = noIcmp, .recvFn = noPacket, .nowFn = now, .sendTcpFn = send, .recvTcpFn = recv };
    }
    fn noIcmp(_: *anyopaque, _: u8, _: []const u8) TransportError!void {
        return error.SendFailed;
    }
    fn noPacket(_: *anyopaque, _: []u8, _: u64) TransportError!?Packet {
        return error.RecvFailed;
    }
    fn now(ctx: *anyopaque) u64 {
        const f: *TcpFake = @ptrCast(@alignCast(ctx));
        return f.clock;
    }
    fn send(ctx: *anyopaque, ttl: u8, port: u16, wire: u16) TransportError!void {
        const f: *TcpFake = @ptrCast(@alignCast(ctx));
        f.ports[f.n % f.ports.len] = port;
        f.n += 1;
        if (ttl > f.ends.len) return;
        var e = f.ends[ttl - 1];
        e.wire = wire;
        f.queue[f.queued] = e;
        f.queued += 1;
    }
    fn sendTo(ctx: *anyopaque, _: netaddr.Ip, ttl: u8, port: u16, wire: u16) TransportError!void {
        return send(ctx, ttl, port, wire);
    }
    fn recv(ctx: *anyopaque, timeout_ns: u64) TransportError!?TcpEvent {
        const f: *TcpFake = @ptrCast(@alignCast(ctx));
        if (f.queued == 0) {
            f.clock += timeout_ns;
            return null;
        }
        f.clock += std.time.ns_per_ms;
        const e = f.queue[0];
        std.mem.copyForwards(TcpEvent, f.queue[0 .. f.queued - 1], f.queue[1..f.queued]);
        f.queued -= 1;
        return e;
    }
};

test "TCP method: an ICMP error that is not an answer keeps the attempt open" {
    const V = LinuxTransport.TcpVerdict;
    try testing.expectEqual(V.time_exceeded, LinuxTransport.tcpIcmpVerdict(.v4, echo.v4.time_exceeded));
    try testing.expectEqual(V.time_exceeded, LinuxTransport.tcpIcmpVerdict(.v6, echo.v6.time_exceeded));
    try testing.expectEqual(V.unreachable_, LinuxTransport.tcpIcmpVerdict(.v4, echo.v4.dest_unreachable));
    try testing.expectEqual(V.unreachable_, LinuxTransport.tcpIcmpVerdict(.v6, echo.v6.dest_unreachable));
    // Packet Too Big (ICMPv6 type 2), parameter problem (4), v4 redirect (5): not a hop's answer.
    try testing.expectEqual(V.keep, LinuxTransport.tcpIcmpVerdict(.v6, echo.v6.packet_too_big));
    try testing.expectEqual(V.keep, LinuxTransport.tcpIcmpVerdict(.v6, echo.v6.param_problem));
    try testing.expectEqual(V.keep, LinuxTransport.tcpIcmpVerdict(.v4, 5));
    // the v6 type numbers are not the v4 ones: v6 type 3 is Time Exceeded, v4 type 3 Unreachable
    try testing.expectEqual(V.unreachable_, LinuxTransport.tcpIcmpVerdict(.v4, 3));
}

test "TCP method: routers' errors, then the destination's answer, each in its slot" {
    for ([_]@FieldType(TcpEvent, "kind"){ .syn_ack, .rst }) |last| {
        var f: TcpFake = .{ .ends = &.{
            .{ .wire = 0, .kind = .time_exceeded, .from = router_a },
            .{ .wire = 0, .kind = .time_exceeded, .from = router_b },
            .{ .wire = 0, .kind = last },
        } };
        var tr = try traceWith(testing.allocator, f.transport(), test_dest, .{ .method = .tcp, .dst_port = 443, .probes_per_hop = 2, .seq_base = 0xfffe });
        defer tr.deinit(testing.allocator);
        try testing.expect(tr.reached);
        try testing.expectEqual(@as(usize, 3), tr.hops.len);
        try testing.expect(tr.hops[1].probes[1].address.?.eql(router_b));
        const end = tr.hops[2].probes[0];
        try testing.expectEqual(Probe.Kind.reply, end.kind);
        try testing.expect(end.address.?.eql(test_dest));
        try testing.expectEqual(@as(?u8, if (last == .syn_ack) tcp_syn_ack else tcp_rst), end.code);
        for (f.ports[0..f.n]) |port| try testing.expectEqual(@as(u16, 443), port);
    }
}

test "TCP method: a router's refusal ends the trace with its code; an event for no slot is dropped" {
    var f: TcpFake = .{ .ends = &.{.{ .wire = 0, .kind = .unreachable_, .from = router_a, .code = 13 }} };
    var tr = try traceWith(testing.allocator, f.transport(), test_dest, .{ .method = .tcp, .probes_per_hop = 1, .parallel = 4 });
    defer tr.deinit(testing.allocator);
    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(?u8, 13), tr.unreachable_code);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);

    var late: TcpFake = .{};
    late.queue[0] = .{ .wire = 999, .kind = .rst };
    late.queued = 1;
    var t2 = try traceWith(testing.allocator, late.transport(), test_dest, .{ .method = .tcp, .max_hops = 1, .probes_per_hop = 1, .seq_base = 1 });
    defer t2.deinit(testing.allocator);
    try testing.expect(!t2.reached);
    try testing.expectEqual(Probe.Kind.timeout, t2.probes[0].kind);
}

test "TCP method: what validate and traceWith refuse" {
    try testing.expectError(error.InvalidOptions, (Options{ .method = .tcp, .dst_port = 0 }).validate());
    try testing.expectError(error.InvalidOptions, (Options{ .method = .tcp, .source_port = 1000, .parallel = 2 }).validate());
    try testing.expectError(error.InvalidOptions, (Options{ .method = .tcp, .flow_stable = true }).validate());
    try (Options{ .method = .tcp, .flow_stable = true, .source_port = 1000 }).validate();
    var f: FakeTransport = .{ .behaviors = &.{} };
    defer f.deinit();
    try testing.expectError(error.InvalidOptions, traceWith(testing.allocator, f.transport(), test_dest, .{ .method = .tcp }));
}

test "live TCP: a closed and an open loopback port, both the destination's answer, no privilege" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const lo = netaddr.parseIp("127.0.0.1").?;
    const lfd: i32 = blk: {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
        break :blk @intCast(rc);
    };
    defer _ = linux.close(lfd);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &lo.v4) };
    if (linux.errno(linux.bind(lfd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
    if (linux.errno(linux.listen(lfd, 8)) != .SUCCESS) return error.SkipZigTest;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (linux.errno(linux.getsockname(lfd, @ptrCast(&sa), &len)) != .SUCCESS) return error.SkipZigTest;
    const open_port = std.mem.bigToNative(u16, sa.port);

    var tr = trace(testing.allocator, lo, .{ .method = .tcp, .dst_port = open_port, .max_hops = 3, .probes_per_hop = 2, .timeout_ms = 500 }) catch return error.SkipZigTest;
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    for (tr.hops[0].probes) |p| try testing.expectEqual(@as(?u8, tcp_syn_ack), p.code);

    // Port 1 on loopback: nothing listens there in a test environment.
    var closed = trace(testing.allocator, lo, .{ .method = .tcp, .dst_port = 1, .max_hops = 3, .probes_per_hop = 1, .timeout_ms = 500 }) catch return error.SkipZigTest;
    defer closed.deinit(testing.allocator);
    try testing.expect(closed.reached);
    try testing.expectEqual(@as(?u8, tcp_rst), closed.hops[0].probes[0].code);
}

test "flowWord: the checksum comes out as the id, independently computed, v4 and v6" {
    const src4: netaddr.Ip = .{ .v4 = .{ 198, 51, 100, 7 } };
    const dst6: netaddr.Ip = .{ .v6 = @splat(0x2a) };
    const src6: netaddr.Ip = .{ .v6 = @splat(0x13) };
    for ([_][2]netaddr.Ip{ .{ src4, test_dest }, .{ src6, dst6 } }) |pair| {
        for ([_]u16{ 1, 2, 0x00ff, 0x8000, 0xfffe }) |id| {
            for ([_]usize{ 4, 5, 24, 1024 }) |n| {
                var payload: [1024]u8 = @splat(0x5a);
                std.mem.writeInt(u16, payload[2..4], id, .big);
                const w = flowWord(pair[0], pair[1], 4321, 33434, payload[0..n], id);
                std.mem.writeInt(u16, payload[0..2], w, .big);
                // The whole datagram, RFC 768 style, by a plain 32-bit sum.
                var sum: u32 = 0;
                switch (pair[0]) {
                    inline else => |a| for (0..a.len / 2) |k| {
                        sum += std.mem.readInt(u16, a[2 * k ..][0..2], .big);
                    },
                }
                switch (pair[1]) {
                    inline else => |a| for (0..a.len / 2) |k| {
                        sum += std.mem.readInt(u16, a[2 * k ..][0..2], .big);
                    },
                }
                sum += 17 + 2 * (8 + @as(u32, @intCast(n))) + 4321 + 33434;
                for (0..n / 2) |k| sum += std.mem.readInt(u16, payload[2 * k ..][0..2], .big);
                if (n % 2 == 1) sum += @as(u32, payload[n - 1]) << 8;
                while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
                try testing.expectEqual(id, ~@as(u16, @intCast(sum)));
            }
        }
    }
}

test "flowIdent: an Echo Request's checksum stays constant over the sequence" {
    var pkt: [32]u8 = @splat(0);
    var want: ?u16 = null;
    for (0..4096) |k| {
        const seq: u16 = 0xfff0 +% @as(u16, @intCast(k));
        try echo.writeEchoRequest(.v4, &pkt, flowIdent(0x7472, seq), seq);
        const c = std.mem.readInt(u16, pkt[2..4], .big);
        // 0x0000 and 0xffff are one value in ones' complement.
        const norm = if (c == 0xffff) 0 else c;
        if (want) |x| try testing.expectEqual(x, norm) else want = norm;
    }
}

/// Answers each probe as the wire would, quoting the UDP header with the
/// checksum a kernel computes for the datagram.
const FlowFake = struct {
    clock: u64 = 1_000_000,
    src: netaddr.Ip = .{ .v4 = .{ 198, 51, 100, 7 } },
    dest: netaddr.Ip = test_dest,
    ports: [8]u16 = undefined,
    n: usize = 0,
    pending: ?[]const u8 = null,
    from: ?netaddr.Ip = null,
    buf: [128]u8 = undefined,
    sport: u16 = 4321,

    fn transport(f: *FlowFake) Transport {
        return .{ .ctx = f, .sendFn = noIcmp, .sendUdpFn = sendUdp, .recvFn = recv, .nowFn = now, .flow_source = f.src };
    }
    fn noIcmp(_: *anyopaque, _: u8, _: []const u8) TransportError!void {
        return error.SendFailed;
    }
    fn now(ctx: *anyopaque) u64 {
        const f: *FlowFake = @ptrCast(@alignCast(ctx));
        return f.clock;
    }
    fn sendUdpTo(ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, port: u16, payload: []const u8) TransportError!void {
        const f: *FlowFake = @ptrCast(@alignCast(ctx));
        f.dest = dest;
        return sendUdp(ctx, ttl, port, payload);
    }
    fn source(ctx: *anyopaque, _: netaddr.Ip) ?netaddr.Ip {
        const f: *FlowFake = @ptrCast(@alignCast(ctx));
        return f.src;
    }
    fn sendUdp(ctx: *anyopaque, ttl: u8, port: u16, payload: []const u8) TransportError!void {
        const f: *FlowFake = @ptrCast(@alignCast(ctx));
        if (f.n < f.ports.len) f.ports[f.n] = port;
        f.n += 1;
        var sum: u32 = 17 + 2 * (8 + @as(u32, @intCast(payload.len))) + @as(u32, f.sport) + port;
        for (0..2) |k| sum += std.mem.readInt(u16, f.src.v4[2 * k ..][0..2], .big);
        for (0..2) |k| sum += std.mem.readInt(u16, f.dest.v4[2 * k ..][0..2], .big);
        for (0..payload.len / 2) |k| sum += std.mem.readInt(u16, payload[2 * k ..][0..2], .big);
        while (sum >> 16 != 0) sum = (sum & 0xffff) + (sum >> 16);
        const cks = ~@as(u16, @intCast(sum));

        const m = f.buf[0..36];
        @memset(m, 0);
        m[0] = if (ttl < 3) echo.v4.time_exceeded else echo.v4.dest_unreachable;
        m[1] = if (ttl < 3) 0 else 3;
        m[8] = 0x45;
        m[17] = 17;
        @memcpy(m[24..28], &f.dest.v4);
        std.mem.writeInt(u16, m[28..30], f.sport, .big);
        std.mem.writeInt(u16, m[30..32], port, .big);
        std.mem.writeInt(u16, m[34..36], cks, .big);
        std.mem.writeInt(u16, m[2..4], echo.checksum(m), .big);
        f.pending = m;
        f.from = if (ttl < 3) router_a else f.dest;
    }
    fn recv(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
        const f: *FlowFake = @ptrCast(@alignCast(ctx));
        const m = f.pending orelse {
            f.clock += timeout_ns;
            return null;
        };
        f.pending = null;
        f.clock += std.time.ns_per_ms;
        @memcpy(buf[0..m.len], m);
        return .{ .len = m.len, .from = f.from };
    }
};

test "flow_stable UDP: one destination port, each answer in its slot by the quoted checksum" {
    var f: FlowFake = .{};
    var tr = try traceWith(testing.allocator, f.transport(), test_dest, .{
        .method = .udp,
        .flow_stable = true,
        .probes_per_hop = 2,
        .ident = f.sport,
        .seq_base = 0xffff,
    });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 3), tr.hops.len);
    for (f.ports[0..f.n]) |port| try testing.expectEqual(@as(u16, 33434), port);
    for (tr.probes) |p| try testing.expect(p.kind != .timeout);
}

test "flow_stable UDP: the payload's id wins over a checksum spoiled on the way" {
    var payload_quote: [48]u8 = @splat(0);
    const m = payload_quote[0..40];
    m[0] = echo.v4.time_exceeded;
    m[8] = 0x45;
    m[17] = 17;
    @memcpy(m[24..28], &test_dest.v4);
    std.mem.writeInt(u16, m[28..30], 4321, .big);
    std.mem.writeInt(u16, m[30..32], 33434, .big);
    std.mem.writeInt(u16, m[34..36], 0xdead, .big); // offload or a NAT
    std.mem.writeInt(u16, m[38..40], 0x0042, .big);
    std.mem.writeInt(u16, m[2..4], echo.checksum(m), .big);
    var f: FlowFake = .{};
    var p: Prober = .{
        .t = f.transport(),
        .dest = test_dest,
        .family = .v4,
        .method = .udp,
        .ident = 4321,
        .payload_size = 24,
        .payload_fill = 0,
        .flow_stable = true,
        .udp_port = 33434,
        .tcp_port = 0,
    };
    try testing.expectEqual(@as(u16, 0x0042), p.classify(m, router_a).?.wire);
    // Another port in the quote is another flow, whatever it carries.
    p.udp_port = 33435;
    try testing.expect(p.classify(m, router_a) == null);
}

test "Mtr over UDP: flow-stable keeps one port over rounds, classic moves on; both find the path" {
    var f: FlowFake = .{};
    var m = try Mtr.init(testing.allocator, test_dest, .{ .method = .udp, .flow_stable = true, .max_hops = 5, .ident = f.sport, .gap_ms = 1 });
    defer m.deinit();
    try m.round(f.transport());
    try m.round(f.transport());
    try testing.expect(m.reached());
    try testing.expectEqual(@as(usize, 3), m.hops().len);
    for (m.hops()) |h| try testing.expectEqual(@as(u64, 2), h.received);
    for (f.ports[0..@min(f.n, f.ports.len)]) |port| try testing.expectEqual(@as(u16, 33434), port);

    var c: FlowFake = .{};
    var k = try Mtr.init(testing.allocator, test_dest, .{ .method = .udp, .max_hops = 5, .ident = c.sport, .gap_ms = 1 });
    defer k.deinit();
    try k.round(c.transport());
    const first = c.ports[0];
    try testing.expectEqual(@as(usize, 5), c.n);
    try k.round(c.transport());
    try testing.expect(k.reached());
    try testing.expectEqual(@as(u64, 2), k.hops()[2].received);
    try testing.expect(c.ports[5] != first); // the second round's window
}

test "Mtr over TCP: a router, then the destination's RST" {
    var f: TcpFake = .{ .ends = &.{ .{ .wire = 0, .kind = .time_exceeded, .from = router_a }, .{ .wire = 0, .kind = .rst } } };
    var m = try Mtr.init(testing.allocator, test_dest, .{ .method = .tcp, .dst_port = 443, .max_hops = 4, .gap_ms = 0 });
    defer m.deinit();
    try m.round(f.transport());
    try m.round(f.transport());
    try testing.expect(m.reached());
    try testing.expectEqual(@as(usize, 2), m.hops().len);
    try testing.expectEqual(@as(?u8, tcp_rst), m.lastRound()[1].code);
    try testing.expectEqual(@as(u16, 443), f.ports[0]);
}

test "Mtr: a transport without the method is a failed round, and MtrOptions refuses what cannot work" {
    var f: FakeTransport = .{ .behaviors = &.{} };
    defer f.deinit();
    for ([_]Method{ .udp, .tcp }) |method| {
        var m = try Mtr.init(testing.allocator, test_dest, .{ .method = method, .flow_stable = false, .max_hops = 2 });
        defer m.deinit();
        try testing.expectError(error.SendFailed, m.round(f.transport()));
    }
    try testing.expectError(error.InvalidOptions, (MtrOptions{ .method = .tcp, .source_port = 1 }).validate());
    try testing.expectError(error.InvalidOptions, (MtrOptions{ .max_unknown = 0 }).validate());
    try testing.expectError(error.InvalidOptions, (MtrOptions{ .method = .udp, .udp_port_base = 65000 }).validate());
    try (MtrOptions{ .method = .udp, .udp_port_base = 65000, .flow_stable = true }).validate();
    try testing.expectError(error.InvalidOptions, (MtrOptions{ .method = .udp, .flow_stable = true, .payload_size = 2 }).validate());
}

test "wireBase: windows never overlap, classic UDP stays a valid port, flow-stable a valid checksum" {
    const cap = 30;
    const window = max_set_members * cap;
    for ([_]MtrOptions{
        .{ .method = .udp, .udp_port_base = 33434 },
        .{ .method = .udp, .flow_stable = true, .seq_base = 0xfff0 },
    }) |o| {
        var last: u16 = o.wireBase(0, window);
        for (1..20_000) |r| {
            const b = o.wireBase(r, window);
            try testing.expect(b != 0);
            try testing.expect(@as(u32, b) + window - 1 < 0xffff or o.method == .udp and !o.flow_stable and @as(u32, b) + window - 1 <= 0xffff);
            const d = b -% last;
            try testing.expect(d >= window or (0 -% d) >= window);
            last = b;
        }
    }
}

test "max_unknown: a round stops that far past what ever answered" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b } } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 20, .gap_ms = 0, .timeout_ms = 10, .max_unknown = 3 });
    defer m.deinit();
    try m.round(f.transport()); // nothing is known yet: all 20 TTLs
    try testing.expectEqual(@as(usize, 20), f.sent.items.len);
    try m.round(f.transport()); // answers at TTLs 1 and 2, plus 3 more
    try testing.expectEqual(@as(usize, 25), f.sent.items.len);
}

test "MtrSet over UDP and TCP: each member's own destination, routers shared as with ICMP" {
    const d1 = ip4(192, 0, 2, 1);
    const d2 = ip4(192, 0, 2, 2);
    {
        var f: FlowFake = .{};
        var s = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .method = .udp, .flow_stable = true, .max_hops = 4, .ident = f.sport, .gap_ms = 1, .interval_ms = 100 }, .verify_every = 0 });
        defer s.deinit();
        const a = try s.add(d1);
        const b = try s.add(d2);
        var t = f.transport();
        t.sendUdpToFn = FlowFake.sendUdpTo;
        t.flowSourceFn = FlowFake.source;
        for (0..2) |_| try s.round(t);
        for ([_]u8{ a, b }) |id| {
            const mb = s.member(id).?;
            try testing.expect(mb.mtr.reached());
            try testing.expectEqual(@as(usize, 3), mb.mtr.hops().len);
        }
        try testing.expect(s.member(b).?.mtr.lastRound()[2].address.?.eql(d2));
    }
    {
        var f: TcpFake = .{ .ends = &.{ .{ .wire = 0, .kind = .time_exceeded, .from = router_a }, .{ .wire = 0, .kind = .rst } } };
        var s = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .method = .tcp, .max_hops = 4, .gap_ms = 4, .interval_ms = 100 }, .verify_every = 0 });
        defer s.deinit();
        const a = try s.add(d1);
        const b = try s.add(d2);
        var t = f.transport();
        t.sendTcpToFn = TcpFake.sendTo;
        for (0..2) |_| try s.round(t);
        try testing.expect(s.member(a).?.mtr.lastRound()[1].address.?.eql(d1));
        try testing.expect(s.member(b).?.mtr.lastRound()[1].address.?.eql(d2));
        try testing.expect(s.member(b).?.mtr.reached());
    }
    // Without the send function of its method a set cannot run.
    var g: TcpFake = .{};
    var s = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .method = .tcp, .max_hops = 2 } });
    defer s.deinit();
    try testing.expectError(error.SendFailed, s.round(g.transport()));
}

test "flow_stable: what validate and traceWith refuse" {
    try testing.expectError(error.InvalidOptions, (Options{ .method = .udp, .flow_stable = true, .payload_size = 3 }).validate());
    try testing.expectError(error.InvalidOptions, (Options{ .method = .udp, .flow_stable = true, .udp_port_base = 0 }).validate());
    try testing.expectError(error.InvalidOptions, (Options{ .flow_stable = true, .socket = .dgram }).validate());
    try (Options{ .method = .udp, .flow_stable = true, .udp_port_base = 65535, .socket = .dgram }).validate();
    var f: FlowFake = .{};
    var t = f.transport();
    t.flow_source = null;
    try testing.expectError(error.InvalidOptions, traceWith(testing.allocator, t, test_dest, .{ .method = .udp, .flow_stable = true }));
    t.flow_source = .{ .v6 = @splat(1) };
    try testing.expectError(error.InvalidOptions, traceWith(testing.allocator, t, test_dest, .{ .method = .udp, .flow_stable = true }));
}

test "flow_stable ICMP: the identifier follows the sequence, and only such answers are ours" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .reply } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .flow_stable = true, .probes_per_hop = 2, .ident = 0x1234, .seq_base = 7 });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(flowIdent(0x1234, 7), f.sent.items[0].ident);
    try testing.expectEqual(flowIdent(0x1234, 8), f.sent.items[1].ident);
    try testing.expect(f.sent.items[0].ident != f.sent.items[1].ident);

    // Answers to the same probes, read by a trace that expects a fixed identifier.
    var plain: FakeTransport = .{ .behaviors = &.{.reply} };
    defer plain.deinit();
    var req: [32]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &req, flowIdent(0x1234, 7), 7);
    const reply = try plain.buildEchoReply(&req);
    defer plain.gpa.free(reply);
    const msg = icmpMessage(.v4, reply, false).?;
    try testing.expect(classifyIcmp(.v4, reply, false, msg, 0x1234, true, test_dest, test_dest) != null);
    try testing.expect(classifyIcmp(.v4, reply, false, msg, 0x1234, false, test_dest, test_dest) == null);
    try testing.expect(classifyIcmp(.v4, reply, false, msg, 0x1235, true, test_dest, test_dest) == null);
}

test "errQueuePacket: flow_stable takes the id from the payload, and a short quote is no answer" {
    var payload: [8]u8 = .{ 0xaa, 0xbb, 0x12, 0x34, 0, 0, 0, 0 };
    var out: [256]u8 = undefined;
    var info = testErrInfo(&payload, .v4, echo.v4.time_exceeded, 0, test_dest, router_a);
    info.src.v4.port = std.mem.nativeToBig(u16, 33434);
    const pkt = errQueuePacket(.v4, info, &out, .{ .sport = 4321, .flow_stable = true }).?;
    const ue = parseUdpError(.v4, icmpMessage(.v4, out[0..pkt.len], false).?).?;
    try testing.expectEqual(@as(u16, 0x1234), ue.checksum);
    try testing.expectEqual(@as(?u16, 0x1234), ue.payload_id);

    info.packet = payload[0..3];
    try testing.expect(errQueuePacket(.v4, info, &out, .{ .sport = 4321, .flow_stable = true }) == null);
}

test "scopeOf: only a link-local address carries the interface index" {
    for ([_][]const u8{ "fe80::1", "febf::ffff", "ff02::1", "ff12::1:2" }) |text|
        try testing.expectEqual(@as(u32, 7), scopeOf(netaddr.parseIp(text).?, 7));
    for ([_][]const u8{ "::1", "fec0::1", "2001:db8::1", "fd00::1", "ff05::1", "192.0.2.1" }) |text|
        try testing.expectEqual(@as(u32, 0), scopeOf(netaddr.parseIp(text).?, 7));
    const sa = LinuxTransport.sockAddr(netaddr.parseIp("fe80::2").?, 33434, 9);
    try testing.expectEqual(@as(u32, 9), sa.v6.scope_id);
}

// Live, `unshare -rn`: a link-local address on `lo`, traced by each method.
// Without the scope id the kernel refuses every send (EINVAL).
test "live: an IPv6 link-local destination is reached with scope_id" {
    if (builtin.os.tag != .linux) return testkit.skip("live link-local trace: needs Linux", .{});
    const io = testing.io;
    const r = std.process.run(testing.allocator, io, .{ .argv = &.{
        "/bin/sh", "-c",
        \\[ -z "$(ip -o link show up | grep -v ': lo:')" ] || exit 3
        \\ip link set lo up && ip -6 addr add fe80::1/64 dev lo nodad && cat /sys/class/net/lo/ifindex
        ,
    } }) catch |err| return testkit.skip("live link-local trace: no shell ({s})", .{@errorName(err)});
    defer testing.allocator.free(r.stdout);
    defer testing.allocator.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0)
        return testkit.skip("live link-local trace: run as `unshare -rn` (needs `ip` and a netns with nothing up but lo)", .{});
    const index = try std.fmt.parseInt(u32, std.mem.trim(u8, r.stdout, " \n"), 10);
    const dest = netaddr.parseIp("fe80::1").?;
    for ([_]Method{ .icmp, .udp, .tcp }) |method| {
        var tr = try trace(testing.allocator, dest, .{ .method = method, .scope_id = index, .max_hops = 2, .probes_per_hop = 1 });
        defer tr.deinit(testing.allocator);
        try testing.expect(tr.reached);
        try testing.expectEqual(@as(usize, 1), tr.hops.len);
    }
}

test "payload_fill fills the payload of both methods" {
    var seen: [8]u8 = undefined;
    const Cap = struct {
        var out: *[8]u8 = undefined;
        fn icmpSend(_: *anyopaque, _: u8, packet: []const u8) TransportError!void {
            @memcpy(out, packet[8..16]);
        }
        fn udpSend(_: *anyopaque, _: u8, _: u16, payload: []const u8) TransportError!void {
            @memcpy(out, payload[0..8]);
        }
        fn recv(_: *anyopaque, _: []u8, _: u64) TransportError!?Packet {
            return null;
        }
        fn now(_: *anyopaque) u64 {
            return 0;
        }
    };
    Cap.out = &seen;
    var dummy: u8 = 0;
    const t: Transport = .{ .ctx = &dummy, .sendFn = Cap.icmpSend, .sendUdpFn = Cap.udpSend, .recvFn = Cap.recv, .nowFn = Cap.now };
    for ([_]Method{ .icmp, .udp }) |m| {
        seen = @splat(0);
        var tr = try traceWith(testing.allocator, t, test_dest, .{ .method = m, .max_hops = 1, .probes_per_hop = 1, .payload_fill = 0xab });
        defer tr.deinit(testing.allocator);
        try testing.expectEqualSlices(u8, &@as([8]u8, @splat(0xab)), &seen);
    }
}

test "errQueuePacket: a UDP socket's entry becomes the ICMP error a raw socket gets, and the engine's parser reads it" {
    var payload: [24]u8 = @splat(0);
    var out: [256]u8 = undefined;
    var info = testErrInfo(&payload, .v4, echo.v4.time_exceeded, 0, test_dest, router_a);
    info.src.v4.port = std.mem.nativeToBig(u16, 33436);
    const pkt = errQueuePacket(.v4, info, &out, .{ .sport = 43210 }).?;
    try testing.expect(pkt.from.?.eql(router_a));
    const msg = icmpMessage(.v4, out[0..pkt.len], false).?;
    const ue = parseUdpError(.v4, msg).?;
    try testing.expectEqual(@as(u16, 43210), ue.sport);
    try testing.expectEqual(@as(u16, 33436), ue.dport);
    try testing.expect(ue.kind == .time_exceeded);
    try testing.expect(quotedDestIs(test_dest, ue.quoted_dst));

    // An empty payload is a valid probe (`payload_size = 0`).
    var empty: [0]u8 = .{};
    var none = testErrInfo(&empty, .v4, echo.v4.dest_unreachable, 3, test_dest, test_dest);
    none.src.v4.port = std.mem.nativeToBig(u16, 33436);
    const p2 = errQueuePacket(.v4, none, &out, .{ .sport = 43210 }).?;
    try testing.expect(parseUdpError(.v4, icmpMessage(.v4, out[0..p2.len], false).?) != null);

    const dst6: netaddr.Ip = .{ .v6 = @splat(0x20) };
    var info6 = testErrInfo(&payload, .v6, echo.v6.time_exceeded, 0, dst6, router_a);
    info6.src.v6.port = std.mem.nativeToBig(u16, 33500);
    const p6 = errQueuePacket(.v6, info6, &out, .{ .sport = 1234 }).?;
    const ue6 = parseUdpError(.v6, out[0..p6.len]).?;
    try testing.expectEqual(@as(u16, 33500), ue6.dport);
    try testing.expect(quotedDestIs(dst6, ue6.quoted_dst));
}

test "window: finds what one at a time finds, in one timeout instead of one per dark hop" {
    const path = [_]Behavior{ .{ .time_exceeded = router_a }, .drop, .drop, .drop, .{ .time_exceeded = router_c }, .reply };
    var seq_f: FakeTransport = .{ .behaviors = &path };
    defer seq_f.deinit();
    const seq_start = seq_f.clock;
    var seq = try runFake(&seq_f, .{ .probes_per_hop = 1 });
    defer seq.deinit(testing.allocator);
    var win_f: FakeTransport = .{ .behaviors = &path };
    defer win_f.deinit();
    const win_start = win_f.clock;
    var win = try runFake(&win_f, .{ .probes_per_hop = 1, .parallel = 8 });
    defer win.deinit(testing.allocator);

    try testing.expect(win.reached);
    try testing.expectEqual(@as(usize, 6), win.hops.len);
    for (seq.probes, win.probes) |a, b| try testing.expectEqual(a.kind, b.kind);
    try testing.expect(seq_f.clock - seq_start >= 3000 * std.time.ns_per_ms);
    try testing.expect(win_f.clock - win_start < 1100 * std.time.ns_per_ms);
    // The window stayed within its size: 8 sent before the first timeout freed a place.
    try testing.expect(win_f.sent.items.len <= 8 + 3);
}

test "window: the lowest terminal TTL ends the trace, whichever answer came first" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .reply_late, .reply } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .timeout_ms = 2000, .parallel = 3 });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    try testing.expectEqual(Probe.Kind.reply, tr.hops[1].probes[0].kind);
}

test "window: a terminal answer above the end says nothing about the trace" {
    const prohibited: Behavior = .{ .unreach = .{ .from = router_b, .code = 13 } };
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .reply_late, prohibited } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .timeout_ms = 2000, .parallel = 3 });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(?u8, null), tr.unreachable_code);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
}

test "window: an answer later than its deadline frees no second place" {
    const late: Behavior = .{ .time_exceeded_late = router_a };
    var f: FakeTransport = .{ .behaviors = &.{ late, late, late, late, .reply } };
    defer f.deinit();
    const start = f.clock;
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .timeout_ms = 1000, .parallel = 2 });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 5), tr.hops.len);
    // TTLs 1-2 answer at 1.5 s, after their places went to TTLs 3-4 at 1 s:
    // TTL 5 still waits for those to expire at 2 s.
    for (tr.hops[0..2]) |h| try testing.expectEqual(Probe.Kind.time_exceeded, h.probes[0].kind);
    try testing.expect(f.last_send - start >= 2000 * std.time.ns_per_ms);
}

test "window: a failed send stops sending, what was in flight still answers" {
    var f: FakeTransport = .{
        .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply },
        .fail_send_at_ttl = 3,
    };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .parallel = 4 });
    defer tr.deinit(testing.allocator);
    try testing.expectEqual(@as(?TransportError, error.SendFailed), tr.transport_err);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.hops[0].probes[0].kind);
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.hops[1].probes[0].kind);
}

test "send_gap_ms spaces the sends, one at a time and in a window" {
    const path = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c }, .reply };
    for ([_]u8{ 1, 4 }) |parallel| {
        var f: FakeTransport = .{ .behaviors = &path };
        defer f.deinit();
        const start = f.clock;
        var tr = try runFake(&f, .{ .probes_per_hop = 1, .parallel = parallel, .send_gap_ms = 100 });
        defer tr.deinit(testing.allocator);
        try testing.expect(tr.reached);
        try testing.expect(f.clock - start >= 300 * std.time.ns_per_ms);
    }
    var f: FakeTransport = .{ .behaviors = &path };
    defer f.deinit();
    const start = f.clock;
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .parallel = 4 });
    defer tr.deinit(testing.allocator);
    try testing.expect(f.clock - start < 100 * std.time.ns_per_ms);
}

test "max_silent_hops stops after a dark stretch, not before the first answer" {
    for ([_]u8{ 1, 4 }) |parallel| {
        var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .drop, .drop, .drop, .reply } };
        defer f.deinit();
        var tr = try runFake(&f, .{ .probes_per_hop = 2, .parallel = parallel, .max_silent_hops = 2 });
        defer tr.deinit(testing.allocator);
        try testing.expect(!tr.reached);
        try testing.expectEqual(@as(usize, 3), tr.hops.len);

        var dark: FakeTransport = .{ .behaviors = &.{} };
        defer dark.deinit();
        var all = try runFake(&dark, .{ .max_hops = 5, .probes_per_hop = 1, .parallel = parallel, .max_silent_hops = 2 });
        defer all.deinit(testing.allocator);
        try testing.expectEqual(@as(usize, 5), all.hops.len);
    }
}

test "validate: window options" {
    try testing.expectError(error.InvalidOptions, (Options{ .parallel = 0 }).validate());
    try testing.expectError(error.InvalidOptions, (Options{ .parallel = max_parallel + 1 }).validate());
    try testing.expectError(error.InvalidOptions, (Options{ .send_gap_ms = 1001 }).validate());
    try testing.expectError(error.InvalidOptions, (Options{ .max_silent_hops = 0 }).validate());
    try (Options{ .parallel = max_parallel, .send_gap_ms = 1000, .max_silent_hops = 1 }).validate();
}

test "probes carry the right TTL, ident and seq" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 3, .ident = 0xabcd, .seq_base = 100, .payload_size = 16 });
    defer tr.deinit(testing.allocator);

    // 3 hops * 3 probes: TTL steps 1,1,1,2,2,2,3,3,3; seq increments from 100.
    try testing.expectEqual(@as(usize, 9), f.sent.items.len);
    for (f.sent.items, 0..) |s, k| {
        try testing.expectEqual(@as(u8, @intCast(k / 3 + 1)), s.ttl);
        try testing.expectEqual(@as(u16, 0xabcd), s.ident);
        try testing.expectEqual(@as(u16, 100 + @as(u16, @intCast(k))), s.seq);
        try testing.expectEqual(@as(usize, echo.echo_header_len + 16), s.len);
    }
}

test "time exceeded maps routers to hops; echo reply reaches and stops" {
    var f: FakeTransport = .{ .behaviors = &.{
        .{ .time_exceeded = router_a },
        .{ .time_exceeded = router_b },
        .reply,
    } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .max_hops = 30 });
    defer tr.deinit(testing.allocator);

    try testing.expect(tr.reached);
    try testing.expectEqual(@as(?u8, null), tr.unreachable_code);
    try testing.expectEqual(@as(usize, 3), tr.hops.len); // stopped, not 30

    try testing.expectEqual(@as(u8, 1), tr.hops[0].ttl);
    for (tr.hops[0].probes) |p| {
        try testing.expectEqual(Probe.Kind.time_exceeded, p.kind);
        try testing.expect(p.address.?.eql(router_a));
        try testing.expect(p.rtt_ns.? > 0);
    }
    try testing.expect(tr.hops[1].address().?.eql(router_b));

    // The destination hop: full probe count, all echo replies from dest.
    for (tr.hops[2].probes) |p| {
        try testing.expectEqual(Probe.Kind.reply, p.kind);
        try testing.expect(p.address.?.eql(test_dest));
    }
}

test "destination unreachable terminates and records the code" {
    var f: FakeTransport = .{
        .behaviors = &.{
            .{ .time_exceeded = router_a },
            .{ .unreach = .{ .from = router_b, .code = 13 } }, // admin prohibited
            .reply, // never reached
        },
    };
    defer f.deinit();
    var tr = try runFake(&f, .{});
    defer tr.deinit(testing.allocator);

    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(?u8, 13), tr.unreachable_code);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    // Every probe of the terminal hop is sent and answered, as traceroute(8)
    // prints `!X !X !X`; none is a `*` that was never asked.
    try testing.expectEqual(@as(usize, 6), f.sent.items.len);
    for (tr.hops[1].probes) |p| {
        try testing.expectEqual(Probe.Kind.dest_unreachable, p.kind);
        try testing.expectEqual(@as(?u8, 13), p.code);
        try testing.expect(p.address.?.eql(router_b));
    }
    const st = tr.hops[1].stats();
    try testing.expectEqual(st.sent, st.received);
}

test "a silent hop times out as * and the trace continues" {
    var f: FakeTransport = .{ .behaviors = &.{
        .{ .time_exceeded = router_a },
        .drop,
        .reply,
    } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .timeout_ms = 500 });
    defer tr.deinit(testing.allocator);

    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 3), tr.hops.len);
    for (tr.hops[1].probes) |p| {
        try testing.expectEqual(Probe.Kind.timeout, p.kind);
        try testing.expectEqual(@as(?netaddr.Ip, null), p.address);
        try testing.expectEqual(@as(?u64, null), p.rtt_ns);
    }
    const st = tr.hops[1].stats();
    try testing.expectEqual(@as(u64, 3), st.sent);
    try testing.expectEqual(@as(u64, 0), st.received);
    try testing.expectApproxEqAbs(@as(f64, 100), st.lossPct(), 1e-9);
}

test "load-balanced hop: two distinct router addresses across 3 probes" {
    var f: FakeTransport = .{ .behaviors = &.{
        .{ .time_exceeded_multi = &.{ router_a, router_b } },
        .reply,
    } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 3 });
    defer tr.deinit(testing.allocator);

    var buf: [max_probes_per_hop]netaddr.Ip = undefined;
    const distinct = tr.hops[0].distinctAddresses(&buf);
    try testing.expectEqual(@as(usize, 2), distinct.len);
    try testing.expect(distinct[0].eql(router_a));
    try testing.expect(distinct[1].eql(router_b));
    // Single-address hop for contrast.
    const d2 = tr.hops[1].distinctAddresses(&buf);
    try testing.expectEqual(@as(usize, 1), d2.len);
}

test "late reply is attributed to the probe that triggered it" {
    var f: FakeTransport = .{
        .behaviors = &.{
            .{ .time_exceeded_late = router_c }, // arrives during hop 2's window
            .drop,
            .reply,
        },
    };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .timeout_ms = 1000 });
    defer tr.deinit(testing.allocator);

    // Hop 1's probe timed out first; its Time Exceeded arrived while hop 2
    // was waiting — the quoted ident/seq routes it back to hop 1 and the
    // RTT is measured against hop 1's own send time.
    const p1 = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.time_exceeded, p1.kind);
    try testing.expect(p1.address.?.eql(router_c));
    try testing.expectEqual(@as(u64, 1_500 * std.time.ns_per_ms), p1.rtt_ns.?);
    // Hop 2 itself stayed silent, hop 3 reached the destination.
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[1].probes[0].kind);
    try testing.expectEqual(Probe.Kind.reply, tr.hops[2].probes[0].kind);
    try testing.expect(tr.reached);
}

test "per-hop RTT stats via latency-stats" {
    var f: FakeTransport = .{ .behaviors = &.{.reply} };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 3 });
    defer tr.deinit(testing.allocator);

    // Fake RTTs are 1, 2, 3 ms for the three probes.
    const st = tr.hops[0].stats();
    try testing.expectEqual(@as(u64, 3), st.received);
    try testing.expectEqual(@as(u64, 1 * std.time.ns_per_ms), st.min_ns);
    try testing.expectEqual(@as(u64, 3 * std.time.ns_per_ms), st.max_ns);
    try testing.expectApproxEqAbs(@as(f64, 2 * std.time.ns_per_ms), st.mean_ns, 1e-6);
}

test "raw-socket shape: v4 responses with a leading IP header" {
    var f: FakeTransport = .{
        .behaviors = &.{ .{ .time_exceeded = router_a }, .reply },
        .with_ip_header = true,
    };
    defer f.deinit();
    var tr = try runFake(&f, .{});
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expect(tr.hops[0].address().?.eql(router_a));
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
}

test "IPv6: time exceeded + echo reply" {
    var f: FakeTransport = .{
        .behaviors = &.{ .{ .time_exceeded = netaddr.parseIp("2001:db8::1").? }, .reply },
        .dest = netaddr.parseIp("2001:db8::99").?,
        .family = .v6,
    };
    defer f.deinit();
    var tr = try runFake(&f, .{});
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.hops[0].probes[0].kind);
    try testing.expectEqual(Probe.Kind.reply, tr.hops[1].probes[0].kind);
    try testing.expect(tr.dest.eql(tr.hops[1].probes[0].address.?));
}

test "malformed and hostile bytes are ignored, never panic" {
    // Truncated time-exceeded (quote too short for parseV4), a short blob,
    // and an empty packet: all must parse to .ignored and the probe must
    // fall through to a clean timeout.
    const truncated_te = [_]u8{ echo.v4.time_exceeded, 0, 0, 0, 0, 0, 0, 0, 0x45, 1, 2 };
    for ([_][]const u8{ &truncated_te, &.{ 0xff, 0x00, 0x01 }, &.{} }) |g| {
        var f: FakeTransport = .{ .behaviors = &.{ .{ .garbage = g }, .reply } };
        defer f.deinit();
        var tr = try runFake(&f, .{ .probes_per_hop = 1 });
        defer tr.deinit(testing.allocator);
        try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
        try testing.expect(tr.reached);
    }
}

test "responses with a foreign ident are ignored" {
    // A garbage packet that IS a well-formed echo reply, but for someone
    // else's ident — must not resolve any probe.
    var alien: [echo.echo_header_len]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &alien, 0x1111, 7);
    alien[0] = echo.v4.echo_reply;
    var f: FakeTransport = .{ .behaviors = &.{ .{ .garbage = &alien }, .reply } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .ident = 0x2222 });
    defer tr.deinit(testing.allocator);
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
}

test "responses with an out-of-range seq (matching ident) are ignored" {
    // `slotOf` maps seq -> flat slot via wraparound subtraction then a
    // range check against `total`; a reply whose seq lands exactly one
    // past the last valid slot (idx == total) must be rejected just like
    // a wildly out-of-range one — pin both, not just the "foreign ident"
    // case above.
    const ident: u16 = 0x2222;
    const seq_base: u16 = 5;
    // probes_per_hop=1, max_hops=1 -> total = 1; only seq 5 (idx 0) is valid.
    const bad_seqs = [_]u16{ 6, 9999 };
    for (bad_seqs) |bad_seq| {
        var alien: [echo.echo_header_len]u8 = @splat(0);
        try echo.writeEchoRequest(.v4, &alien, ident, bad_seq);
        alien[0] = echo.v4.echo_reply;
        var f: FakeTransport = .{ .behaviors = &.{.{ .garbage = &alien }} };
        defer f.deinit();
        var tr = try runFake(&f, .{
            .probes_per_hop = 1,
            .max_hops = 1,
            .ident = ident,
            .seq_base = seq_base,
        });
        defer tr.deinit(testing.allocator);
        try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
    }
}

test "ICMP redirect is not treated as a hop answer (keeps waiting, then times out)" {
    // Every canned Behavior in this file is either time_exceeded or
    // dest_unreachable — the `else => continue :recv` arm for redirect /
    // param-problem / packet-too-big has no coverage at all. Hand-build a
    // well-formed ICMP Redirect quoting probe #0 (default ident 0x7472,
    // seq_base 1) and confirm it is swallowed rather than resolving the
    // probe as a hop answer.
    var redirect_pkt: [8 + 20 + echo.echo_header_len]u8 = @splat(0);
    redirect_pkt[0] = echo.v4.redirect;
    redirect_pkt[8] = 0x45; // quoted IPv4 header, ihl=5
    const orig = redirect_pkt[8 + 20 ..];
    orig[0] = echo.v4.echo_request;
    std.mem.writeInt(u16, orig[4..6], 0x7472, .big); // default Options.ident
    std.mem.writeInt(u16, orig[6..8], 1, .big); // seq_base=1 -> probe #0

    var f: FakeTransport = .{ .behaviors = &.{ .{ .garbage = &redirect_pkt }, .reply } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .timeout_ms = 50 });
    defer tr.deinit(testing.allocator);

    // The redirect must not resolve hop 1's probe as any kind of answer —
    // it keeps waiting and eventually times out; hop 2 still reaches dest.
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
    try testing.expect(tr.reached);
    try testing.expectEqual(Probe.Kind.reply, tr.hops[1].probes[0].kind);
}

test "options are validated" {
    var f: FakeTransport = .{ .behaviors = &.{.reply} };
    defer f.deinit();
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidOptions, traceWith(gpa, f.transport(), test_dest, .{ .probes_per_hop = 0 }));
    try testing.expectError(error.InvalidOptions, traceWith(gpa, f.transport(), test_dest, .{ .probes_per_hop = max_probes_per_hop + 1 }));
    try testing.expectError(error.InvalidOptions, traceWith(gpa, f.transport(), test_dest, .{ .first_ttl = 0 }));
    try testing.expectError(error.InvalidOptions, traceWith(gpa, f.transport(), test_dest, .{ .first_ttl = 5, .max_hops = 4 }));
    try testing.expectError(error.InvalidOptions, traceWith(gpa, f.transport(), test_dest, .{ .timeout_ms = 0 }));
    try testing.expectError(error.InvalidOptions, traceWith(gpa, f.transport(), test_dest, .{ .payload_size = max_payload + 1 }));
}

test "unanswered trace runs to max_hops" {
    var f: FakeTransport = .{ .behaviors = &.{.drop} };
    defer f.deinit();
    var tr = try runFake(&f, .{ .max_hops = 5, .probes_per_hop = 1, .timeout_ms = 100 });
    defer tr.deinit(testing.allocator);
    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(usize, 5), tr.hops.len);
    try testing.expectEqual(@as(u8, 5), tr.hops[4].ttl);
    for (tr.hops) |h| try testing.expectEqual(@as(?netaddr.Ip, null), h.address());
}

test "first_ttl offsets the hop window" {
    var f: FakeTransport = .{ .behaviors = &.{
        .{ .time_exceeded = router_a },
        .{ .time_exceeded = router_b },
        .reply,
    } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .first_ttl = 2, .probes_per_hop = 1 });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    try testing.expectEqual(@as(u8, 2), tr.hops[0].ttl);
    try testing.expect(tr.hops[0].address().?.eql(router_b));
    try testing.expectEqual(@as(u8, 2), f.sent.items[0].ttl);
}

// ── A1 fix-campaign regression tests ────────────────────────────────────────

test "F1: an echo reply spoofed from a foreign source address does not resolve the trace" {
    // Before this fix, `traceWith` accepted an Echo Reply carrying the
    // right ident+seq from ANY source address, not just `dest` -- a single
    // off-path spoofed packet set `reached = true` and truncated the whole
    // trace to one hop, attributed to the spoofer's own address.
    var alien: [echo.echo_header_len]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &alien, 0x7472, 1); // default ident, seq_base 1 -> slot 0
    alien[0] = echo.v4.echo_reply;
    // `.garbage` behavior stamps `from = router_a` (NOT `test_dest`).
    var f: FakeTransport = .{ .behaviors = &.{.{ .garbage = &alien }} };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .max_hops = 1, .timeout_ms = 50 });
    defer tr.deinit(testing.allocator);
    try testing.expect(!tr.reached);
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
}

test "F1: a genuine echo reply from the destination itself still resolves the trace" {
    // Positive control for the check above: nothing about the fix should
    // reject the ordinary case.
    var f: FakeTransport = .{ .behaviors = &.{.reply} };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .max_hops = 1 });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(Probe.Kind.reply, tr.hops[0].probes[0].kind);
    try testing.expect(tr.hops[0].probes[0].address.?.eql(test_dest));
}

test "F5: a reply with the right ident but a not-yet-sent slot is rejected" {
    // Isolates the `send_times[j] orelse continue` guard from the ident
    // check next to it. The audit's original "foreign ident" test used a
    // WRONG ident whose seq also happened to land on an unsent slot, so a
    // mutation deleting the ident check alone still passed (caught by this
    // other guard instead) -- it never actually exercised the ident branch
    // in isolation. Here the ident is correct (default 0x7472) and only the
    // slot is wrong: seq_base 1, probe_per_hop 1 means seq 2 is hop 2's
    // slot, which has not been sent while hop 1 is still waiting.
    // `.garbage` always stamps `from = router_a`, and the A1 F1 fix now
    // requires an echo reply's source to match `dest` -- so `dest` is set
    // to `router_a` here too, or F1's check would reject this packet on
    // its own and this test would stop isolating anything.
    var alien: [echo.echo_header_len]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &alien, 0x7472, 2); // right ident, hop 2's (unsent) slot
    alien[0] = echo.v4.echo_reply;
    var f: FakeTransport = .{ .behaviors = &.{ .{ .garbage = &alien }, .drop }, .dest = router_a };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .max_hops = 2, .timeout_ms = 50 });
    defer tr.deinit(testing.allocator);
    try testing.expect(!tr.reached);
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[1].probes[0].kind);
}

test "F5: a reply with a wrong ident for an already-sent slot is rejected" {
    // Isolates the ident check from the "not sent yet" guard, the other
    // direction: the slot IS already sent (so the unsent-slot guard would
    // NOT reject it on its own), and only the ident is wrong.
    // Same reason as the test above: `dest = router_a` so the A1 F1 source
    // check does not independently reject this packet and mask what this
    // test is actually meant to isolate.
    var alien: [echo.echo_header_len]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &alien, 0x1111, 1); // wrong ident, hop 1's already-sent slot
    alien[0] = echo.v4.echo_reply;
    var f: FakeTransport = .{ .behaviors = &.{.{ .garbage = &alien }}, .dest = router_a };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .max_hops = 1, .ident = 0x7472, .timeout_ms = 50 });
    defer tr.deinit(testing.allocator);
    try testing.expect(!tr.reached);
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
}

test "F12: a slot that already has a real answer keeps it; a duplicate for it is ignored" {
    // "Eviction": hop 1 is genuinely answered by router_a inside its own
    // window. A duplicate/spoofed Time Exceeded for the SAME slot (hop 1's
    // seq) then arrives during hop 2's window -- exactly how a legitimate
    // LATE reply is meant to land (see "late reply is attributed to the
    // probe that triggered it" above), except this one targets a slot that
    // is already resolved. Before this fix the duplicate silently
    // overwrote hop 1's address/RTT with no test able to see it happen.
    // A well-formed ICMP Time Exceeded, quoting hop 1's probe (seq 1, NOT
    // hop 2's seq 2) -- same wire shape as the "ICMP redirect" test above.
    var dup: [8 + 20 + echo.echo_header_len]u8 = @splat(0);
    dup[0] = echo.v4.time_exceeded;
    dup[8] = 0x45; // quoted IPv4 header, ihl=5
    const dup_orig = dup[8 + 20 ..];
    dup_orig[0] = echo.v4.echo_request;
    std.mem.writeInt(u16, dup_orig[4..6], 0x7472, .big); // default Options.ident
    std.mem.writeInt(u16, dup_orig[6..8], 1, .big); // hop 1's slot
    var f: FakeTransport = .{
        .behaviors = &.{
            .{ .time_exceeded = router_a }, // hop 1: genuine answer, resolved on time
            .{ .garbage = &dup }, // hop 2: a duplicate answer for hop 1's slot arrives instead
            .reply, // hop 3: destination, still reachable
        },
    };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .max_hops = 3, .timeout_ms = 500 });
    defer tr.deinit(testing.allocator);

    const hop1 = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.time_exceeded, hop1.kind);
    try testing.expect(hop1.address.?.eql(router_a));
    // The RTT recorded is hop 1's OWN round trip (1st send -> 1ms in
    // FakeTransport's deterministic clock), not hop 2's (2nd send -> 2ms) --
    // if the guard were missing, the duplicate delivered in hop 2's window
    // would have overwritten it.
    try testing.expectEqual(@as(u64, 1 * std.time.ns_per_ms), hop1.rtt_ns.?);
    // Hop 2 itself never got a real answer for ITS OWN slot: the duplicate
    // consumed its window without resolving it.
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[1].probes[0].kind);
    try testing.expect(tr.reached);
}

test "F2: randomIdentAndSeq draws fresh values, not the old fixed ident/seq_base=1" {
    var idents = std.AutoHashMap(u16, void).init(testing.allocator);
    defer idents.deinit();
    var seqs = std.AutoHashMap(u16, void).init(testing.allocator);
    defer seqs.deinit();
    for (0..64) |_| {
        const r = randomIdentAndSeq();
        try idents.put(r.ident, {});
        try seqs.put(r.seq_base, {});
    }
    // 64 draws from a 65536-value space landing on < 32 distinct values in
    // either column would be an astronomically unlikely coincidence if the
    // draws were actually random; the old code returned exactly ONE value
    // (the fixed 0x7472 ident / seq_base 1) every single time.
    try testing.expect(idents.count() > 32);
    try testing.expect(seqs.count() > 32);
}

test "F6/F8: a run whose worst-case wall time is absurd is rejected up front" {
    // The audit's worst individually-legal case: 255 hops x 16 probes x a
    // u32-max timeout ~ 202,817 days, and the same 4080 probes at
    // max_payload also amplify ~4.2 MB onto one address with no rate limit.
    try testing.expectError(error.InvalidOptions, (Options{
        .max_hops = 255,
        .first_ttl = 1,
        .probes_per_hop = max_probes_per_hop,
        .timeout_ms = std.math.maxInt(u32),
    }).validate());
    // A legitimately large but sane scan (64 hops x 5 probes x 3s = 16 min)
    // is nowhere near the ceiling and still validates.
    try (Options{
        .max_hops = 64,
        .probes_per_hop = 5,
        .timeout_ms = 3000,
    }).validate();
    // The default Options{} (90s worst case) is nowhere near it either.
    try (Options{}).validate();
}

// ── SendFailed/RecvFailed: the partial Trace survives a transport error ────

test "a send failure after two good hops returns the partial Trace, not nothing" {
    // Before this, traceWith propagated a transport error with `try`/`return`,
    // discarding hops[0]/hops[1] entirely — an eight-good-hops-then-a-failure
    // trace is most of a traceroute's value, not a failure to report as
    // opaquely as InvalidOptions/OutOfMemory (which really do have nothing to
    // show, because they happen before any probe is sent).
    var f: FakeTransport = .{
        .behaviors = &.{
            .{ .time_exceeded = router_a },
            .{ .time_exceeded = router_b },
            .reply, // never reached: TTL 3 never gets to send
        },
        .fail_send_at_ttl = 3,
    };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1 });
    defer tr.deinit(testing.allocator);

    // The failure is reported, distinctly from "reached"/"unreachable"...
    try testing.expectEqual(@as(?TransportError, error.SendFailed), tr.transport_err);
    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(?u8, null), tr.unreachable_code);
    // ...and the two good hops collected before it are still there, correct.
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.hops[0].probes[0].kind);
    try testing.expect(tr.hops[0].probes[0].address.?.eql(router_a));
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.hops[1].probes[0].kind);
    try testing.expect(tr.hops[1].probes[0].address.?.eql(router_b));
    // The failed TTL's probe was never recorded as sent.
    try testing.expectEqual(@as(usize, 2), f.sent.items.len);
}

test "a recv-layer failure also returns the partial Trace, not nothing" {
    // Symmetric with the send-failure case above: `recvFn` returning an
    // error mid-trace must not discard what came before it either. A reply
    // larger than traceWith's internal receive buffer (2048 B) makes
    // FakeTransport's own `recvImpl` report `error.RecvFailed`, exercising
    // the same `catch` path a real socket's read error would.
    var big: [3000]u8 = undefined;
    var f: FakeTransport = .{
        .behaviors = &.{
            .{ .time_exceeded = router_a },
            .{ .garbage = &big },
            .reply, // never reached
        },
    };
    defer f.deinit();
    var tr = try runFake(&f, .{ .probes_per_hop = 1, .timeout_ms = 500 });
    defer tr.deinit(testing.allocator);

    try testing.expectEqual(@as(?TransportError, error.RecvFailed), tr.transport_err);
    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.hops[0].probes[0].kind);
    try testing.expect(tr.hops[0].probes[0].address.?.eql(router_a));
    // Hop 2's probe: the send succeeded (it is what triggered the failing
    // recv), so it still counts as a "used" hop, same as an unreachable_code
    // stop mid-hop does — but with no answer, its slot stays the default `*`.
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[1].probes[0].kind);
}

// ── real-capture goldens (veth 2-hop router sandbox, 2026-08-02) ───────────
//
// See this file's module doc comment ("Real-capture anchor") for the full
// methodology and honest limitations. Summary: inside a throwaway, fully
// unprivileged `unshare --user --net` sandbox, two more `unshare --net`
// namespaces were joined by veth pairs into client -> router -> server, with
// `net.ipv4.ip_forward=1` set in the router namespace (a real Linux router,
// just confined to disposable interfaces). A raw ICMP socket in the client
// namespace sent real echo-request probes (ident 0x7472 — this module's
// `Options` default) and the bytes below are the UNMODIFIED replies a real
// kernel sent back, IP header included (raw ICMP sockets deliver it, hence
// `strip_ip_header = true` below, matching `LinuxTransport`'s own v4 setting).
// No sudo, no setcap, no host-visible state: every interface and namespace
// existed only for the life of the capturing shell.
//
//   - `real_time_exceeded_icmp`: probe sent with TTL=1 (seq=1) toward the
//     server — the ROUTER's real forwarding code decremented TTL to zero and
//     replied Time Exceeded from its own address (10.0.0.2). This is the
//     genuine kernel forwarding path; a loopback send can never produce it
//     (see the module doc comment).
//   - `real_dest_unreachable_icmp`: probe sent (seq=2) to an address the
//     router has an explicit `ip route add unreachable 10.0.2.0/24` for — a
//     real routing-table miss, synthesized by the real Linux IP stack as
//     Destination Host Unreachable (code 1), not by iptables/nftables.
//   - `real_echo_reply_icmp`: probe sent (seq=3) straight to the server
//     (10.0.1.2), which really answered with Echo Reply.
//
// All three verify byte-for-byte under this module's own `echo.checksum`
// (see the count-canary test below) — the checksum is the KERNEL's, this
// only confirms `checksum()` agrees it's zero, same cross-check style as the
// sibling `icmp` module's real-capture section.

const real_time_exceeded_icmp = [_]u8{
    0x45, 0xc0, 0x00, 0x50, 0x0c, 0x10, 0x00, 0x00, 0x40, 0x01, 0x59, 0xdb, 0x0a, 0x00, 0x00, 0x02,
    0x0a, 0x00, 0x00, 0x01, 0x0b, 0x00, 0xf4, 0xff, 0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x34,
    0x4a, 0x59, 0x40, 0x00, 0x01, 0x01, 0x1a, 0x6e, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x01, 0x02,
    0x08, 0x00, 0x83, 0x8c, 0x74, 0x72, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
const real_dest_unreachable_icmp = [_]u8{
    0x45, 0xc0, 0x00, 0x50, 0x0c, 0xaa, 0x00, 0x00, 0x40, 0x01, 0x59, 0x41, 0x0a, 0x00, 0x00, 0x02,
    0x0a, 0x00, 0x00, 0x01, 0x03, 0x01, 0xfc, 0xfe, 0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x34,
    0x27, 0x9d, 0x40, 0x00, 0x40, 0x01, 0xfd, 0x26, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x02, 0x05,
    0x08, 0x00, 0x83, 0x8b, 0x74, 0x72, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};
const real_echo_reply_icmp = [_]u8{
    0x45, 0x00, 0x00, 0x34, 0x6d, 0x9e, 0x00, 0x00, 0x3f, 0x01, 0xf9, 0x28, 0x0a, 0x00, 0x01, 0x02,
    0x0a, 0x00, 0x00, 0x01, 0x00, 0x00, 0x8b, 0x8a, 0x74, 0x72, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
};

const real_router_addr = ip4(10, 0, 0, 2);
const real_server_addr = ip4(10, 0, 1, 2);
// A1 F3 (closed at its source, `icmp` module F2): `real_dest_unreachable_icmp`
// quotes 10.0.2.5, the routed-unreachable prefix it was actually captured
// against -- a DIFFERENT trace session than the one toward `real_server_addr`
// that produced `real_time_exceeded_icmp`. Decoded from the fixture bytes,
// quoted IP header at offset 28: `0a 00 02 05`. Before `icmp.echo.Reply`
// carried the quoted destination, splicing both genuine captures into one
// `traceWith` call toward `real_server_addr` and asserting both hops
// resolved was the audit's own proof of F3: it passed *only* because the
// quoted destination went unchecked. Named here instead of repeating the
// literal.
const real_unreachable_dest = ip4(10, 0, 2, 5);

/// Minimal transport for the real-capture goldens: on each recv, hands back
/// the NEXT captured packet verbatim — no synthesis, no recomputed checksum,
/// nothing derived from this module's own encoder. `sendFn` is a no-op: the
/// golden's whole value is the kernel's real reply, and the canned-bytes
/// tests above already anchor this module's own request encoding.
const ReplayTransport = struct {
    packets: []const struct { bytes: []const u8, from: netaddr.Ip },
    i: usize = 0,
    clock: u64 = 0,

    fn transport(r: *ReplayTransport) Transport {
        return .{
            .ctx = r,
            .strip_ip_header = true, // real raw-socket capture includes the IP header
            .sendFn = sendImpl,
            .sendUdpFn = sendUdpImpl,
            .recvFn = recvImpl,
            .nowFn = nowImpl,
        };
    }

    fn sendImpl(_: *anyopaque, _: u8, _: []const u8) TransportError!void {}

    fn sendUdpImpl(_: *anyopaque, _: u8, _: u16, _: []const u8) TransportError!void {}

    fn nowImpl(ctx: *anyopaque) u64 {
        const r: *ReplayTransport = @ptrCast(@alignCast(ctx));
        r.clock += std.time.ns_per_ms;
        return r.clock;
    }

    fn recvImpl(ctx: *anyopaque, buf: []u8, _: u64) TransportError!?Packet {
        const r: *ReplayTransport = @ptrCast(@alignCast(ctx));
        if (r.i >= r.packets.len) return null; // exhausted -> the caller times out
        const p = r.packets[r.i];
        r.i += 1;
        if (p.bytes.len > buf.len) return error.RecvFailed;
        @memcpy(buf[0..p.bytes.len], p.bytes);
        return .{ .len = p.bytes.len, .from = p.from };
    }
};

test "REAL CAPTURE: genuine kernel Time Exceeded from a live router" {
    try testing.expectEqual(@as(u16, 0), echo.checksum(real_time_exceeded_icmp[20..]));

    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &real_time_exceeded_icmp, .from = real_router_addr },
    } };
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, .{
        .max_hops = 1,
        .probes_per_hop = 1,
        .ident = 0x7472,
        .seq_base = 1,
        .timeout_ms = 500,
    });
    defer tr.deinit(testing.allocator);

    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    const hop1 = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.time_exceeded, hop1.kind);
    try testing.expect(hop1.address.?.eql(real_router_addr));
}

test "REAL CAPTURE: genuine kernel Destination Host Unreachable for a routed-unreachable target" {
    try testing.expectEqual(@as(u16, 0), echo.checksum(real_dest_unreachable_icmp[20..]));

    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &real_dest_unreachable_icmp, .from = real_router_addr },
    } };
    var tr = try traceWith(testing.allocator, r.transport(), real_unreachable_dest, .{
        .max_hops = 1,
        .probes_per_hop = 1,
        .ident = 0x7472,
        .seq_base = 2,
        .timeout_ms = 500,
    });
    defer tr.deinit(testing.allocator);

    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    try testing.expectEqual(@as(?u8, 1), tr.unreachable_code); // real Host Unreachable

    const hop1 = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.dest_unreachable, hop1.kind);
    try testing.expectEqual(@as(?u8, 1), hop1.code);
    try testing.expect(hop1.address.?.eql(real_router_addr));
}

test "A1 F3: an ICMP error quoting a DIFFERENT destination than the one being traced is ignored, not attributed" {
    // Same real `real_dest_unreachable_icmp` capture as above, replayed
    // against `real_server_addr` instead of the destination it actually
    // quotes (`real_unreachable_dest`) -- this is exactly the audit's own
    // proof of F3: before the quoted destination was checked, this passed
    // and resolved the hop anyway.
    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &real_dest_unreachable_icmp, .from = real_router_addr },
    } };
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, .{
        .max_hops = 1,
        .probes_per_hop = 1,
        .ident = 0x7472,
        .seq_base = 2,
        .timeout_ms = 5,
    });
    defer tr.deinit(testing.allocator);
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
    try testing.expectEqual(@as(?u8, null), tr.unreachable_code);
}

test "REAL CAPTURE: genuine kernel Echo Reply reaches the destination" {
    try testing.expectEqual(@as(u16, 0), echo.checksum(real_echo_reply_icmp[20..]));

    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &real_echo_reply_icmp, .from = real_server_addr },
    } };
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, .{
        .max_hops = 1,
        .probes_per_hop = 1,
        .ident = 0x7472,
        .seq_base = 3,
        .timeout_ms = 500,
    });
    defer tr.deinit(testing.allocator);

    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    const hop1 = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.reply, hop1.kind);
    try testing.expect(hop1.address.?.eql(real_server_addr));
}

test "REAL CAPTURE: fixture count + size canary — 3 real veth-router captures" {
    // Pins fixture shapes so a future re-capture silently changing sizes
    // (e.g. a kernel quoting more/less of the original datagram) doesn't
    // slip by unnoticed.
    try testing.expectEqual(@as(usize, 80), real_time_exceeded_icmp.len);
    try testing.expectEqual(@as(usize, 80), real_dest_unreachable_icmp.len);
    try testing.expectEqual(@as(usize, 52), real_echo_reply_icmp.len);
}

test "live: trace to 127.0.0.1 (skipped without CAP_NET_RAW)" {
    // A fresh `unshare -rn` namespace starts with `lo` down; this test used
    // to fail there (not skip) whenever it ran before anything brought it up.
    bringLoopbackUp();
    const dest = netaddr.parseIp("127.0.0.1").?;
    var lt = LinuxTransport.open(dest) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer lt.close();
    var opts: Options = .{ .max_hops = 3, .timeout_ms = 2000 };
    opts.ident = lt.ident();
    var tr = try traceWith(testing.allocator, lt.transport(), dest, opts);
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    const p = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.reply, p.kind);
    try testing.expect(p.address.?.eql(dest));
}

test "live: ping-socket trace to 127.0.0.1 (skipped without ping_group_range)" {
    bringLoopbackUp();
    const dest = netaddr.parseIp("127.0.0.1").?;
    var lt = LinuxTransport.openWith(dest, .{ .socket = .dgram }) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer lt.close();
    try testing.expectEqual(icmp.Socket.Kind.dgram, lt.sock.kind);
    try testing.expect(!lt.transport().strip_ip_header);
    var tr = try trace(testing.allocator, dest, .{ .max_hops = 3, .timeout_ms = 2000, .socket = .dgram });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    try testing.expectEqual(Probe.Kind.reply, tr.hops[0].probes[0].kind);
    try testing.expect(tr.hops[0].probes[0].address.?.eql(dest));
}

fn testErrInfo(packet: []u8, family: echo.Family, typ: u8, code: u8, dst: netaddr.Ip, router: netaddr.Ip) icmp.Socket.ErrInfo {
    return .{
        .packet = packet,
        .err_type = typ,
        .err_code = code,
        .origin = if (family == .v4) icmp.Socket.origin_icmp else icmp.Socket.origin_icmp6,
        .src = sockSrc(dst),
        .offender = sockSrc(router),
    };
}

fn sockSrc(ip: netaddr.Ip) icmp.Socket.RecvInfo.SrcAddr {
    return switch (ip) {
        .v4 => |q| .{ .v4 = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &q) } },
        .v6 => |b| .{ .v6 = .{ .port = 0, .flowinfo = 0, .addr = b, .scope_id = 0 } },
    };
}

test "errQueuePacket: a ping socket's Time Exceeded becomes the RFC 792 message the engine parses" {
    var probe: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &probe, 0x4242, 77);
    var out: [256]u8 = undefined;
    const pkt = errQueuePacket(.v4, testErrInfo(&probe, .v4, echo.v4.time_exceeded, 0, test_dest, router_a), &out, null).?;
    try testing.expect(pkt.from.?.eql(router_a));
    // Valid ICMPv4 checksum, quoted destination and ident/seq intact.
    const msg = icmpMessage(.v4, out[0..pkt.len], false).?;
    const a = classifyIcmp(.v4, out[0..pkt.len], false, msg, 0x4242, false, test_dest, pkt.from).?;
    try testing.expectEqual(@as(u16, 77), a.seq);
    try testing.expectEqual(Probe.Kind.time_exceeded, a.probe.kind);
    try testing.expect(a.probe.address.?.eql(router_a));
    // Another trace's ident, or another destination: not ours.
    try testing.expect(classifyIcmp(.v4, out[0..pkt.len], false, msg, 0x4243, false, test_dest, pkt.from) == null);
    try testing.expect(classifyIcmp(.v4, out[0..pkt.len], false, msg, 0x4242, false, router_b, pkt.from) == null);

    // Destination Unreachable keeps its code; IPv6 the same way.
    const unr = errQueuePacket(.v4, testErrInfo(&probe, .v4, echo.v4.dest_unreachable, 13, test_dest, router_b), &out, null).?;
    const unr_msg = icmpMessage(.v4, out[0..unr.len], false).?;
    const u = classifyIcmp(.v4, out[0..unr.len], false, unr_msg, 0x4242, false, test_dest, unr.from).?;
    try testing.expectEqual(@as(?u8, 13), u.probe.code);

    var probe6: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v6, &probe6, 0x4242, 9);
    var d6: [16]u8 = @splat(0);
    d6[0..2].* = .{ 0x20, 0x01 };
    d6[15] = 0x99;
    var r6 = d6;
    r6[15] = 1;
    const dst6: netaddr.Ip = .{ .v6 = d6 };
    const rtr6: netaddr.Ip = .{ .v6 = r6 };
    const p6 = errQueuePacket(.v6, testErrInfo(&probe6, .v6, echo.v6.time_exceeded, 0, dst6, rtr6), &out, null).?;
    const m6 = icmpMessage(.v6, out[0..p6.len], false).?;
    const a6 = classifyIcmp(.v6, out[0..p6.len], false, m6, 0x4242, false, dst6, p6.from).?;
    try testing.expectEqual(@as(u16, 9), a6.seq);
    try testing.expect(a6.probe.address.?.eql(rtr6));
}

test "errQueuePacket: local errors, short quotes, family mismatches and small buffers are dropped" {
    var probe: [echo.echo_header_len]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &probe, 1, 1);
    var out: [256]u8 = undefined;
    var e = testErrInfo(&probe, .v4, echo.v4.time_exceeded, 0, test_dest, router_a);
    e.origin = 1; // SO_EE_ORIGIN_LOCAL: no ICMP message
    try testing.expect(errQueuePacket(.v4, e, &out, null) == null);
    e = testErrInfo(probe[0..7], .v4, echo.v4.time_exceeded, 0, test_dest, router_a);
    try testing.expect(errQueuePacket(.v4, e, &out, null) == null);
    e = testErrInfo(&probe, .v4, echo.v4.time_exceeded, 0, test_dest, router_a);
    e.src = .none; // no destination to quote
    try testing.expect(errQueuePacket(.v4, e, &out, null) == null);
    try testing.expect(errQueuePacket(.v6, e, &out, null) == null); // v4 origin on a v6 socket
    try testing.expect(errQueuePacket(.v4, testErrInfo(&probe, .v4, 11, 0, test_dest, router_a), out[0..35], null) == null);
    // The quote is cut to the buffer, never past it.
    var big: [600]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, big[0..echo.echo_header_len], 1, 1);
    const p = errQueuePacket(.v4, testErrInfo(&big, .v4, 11, 0, test_dest, router_a), out[0..64], null).?;
    try testing.expectEqual(@as(usize, 64), p.len);
    try testing.expect(icmpMessage(.v4, out[0..p.len], false) != null);
}

// ── continuous mode (Mtr) ──

test "Mtr: finds the path, then probes only up to the destination, round after round" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 6 });
    defer m.deinit();
    try testing.expectEqual(@as(usize, 0), m.hops().len);
    try m.round(f.transport());
    try testing.expectEqual(@as(usize, 6), f.sent.items.len); // the first round goes to max_hops
    try testing.expect(m.reached());
    try m.round(f.transport());
    try m.round(f.transport());
    try testing.expectEqual(@as(usize, 6 + 3 + 3), f.sent.items.len);

    const hs = m.hops();
    try testing.expectEqual(@as(usize, 3), hs.len);
    for (hs, 1..) |h, ttl| {
        try testing.expectEqual(@as(u8, @intCast(ttl)), h.ttl);
        try testing.expectEqual(@as(u32, 3), h.sent);
        try testing.expectEqual(@as(u32, 3), h.received);
        try testing.expectEqual(@as(u32, 0), h.lossPermille());
        try testing.expect(h.best_ns.? <= h.avgNs().? and h.avgNs().? <= h.worst_ns.?);
        try testing.expect(h.jitterNs() != null);
    }
    try testing.expect(hs[0].address.?.eql(router_a));
    try testing.expect(hs[1].address.?.eql(router_b));
    try testing.expect(hs[2].address.?.eql(test_dest));
    const last = m.lastRound();
    try testing.expectEqual(Probe.Kind.time_exceeded, last[0].kind);
    try testing.expectEqual(Probe.Kind.reply, last[2].kind);
    // TTLs past the destination were reset when the end was found.
    try testing.expectEqual(@as(u32, 0), m.hop_buf[3].sent);
}

test "Mtr: rounds start at least interval_ms apart, the caller cannot go faster" {
    var f: FakeTransport = .{ .behaviors = &.{.reply} };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 2, .interval_ms = 1000 });
    defer m.deinit();
    var starts: [4]u64 = undefined;
    for (&starts) |*st| {
        try m.round(f.transport());
        st.* = m.last_start.?;
    }
    for (starts[1..], starts[0..3]) |b, a| try testing.expect(b - a >= 1000 * std.time.ns_per_ms);
    try testing.expectError(error.InvalidOptions, Mtr.init(testing.allocator, test_dest, .{ .interval_ms = min_mtr_interval_ms - 1 }));
    try testing.expectError(error.InvalidOptions, Mtr.init(testing.allocator, test_dest, .{ .timeout_ms = 0 }));
    try testing.expectError(error.InvalidOptions, Mtr.init(testing.allocator, test_dest, .{ .timeout_ms = max_mtr_timeout_ms + 1 }));
    try testing.expectError(error.InvalidOptions, Mtr.init(testing.allocator, test_dest, .{ .first_ttl = 0 }));
    try testing.expectError(error.InvalidOptions, Mtr.init(testing.allocator, test_dest, .{ .first_ttl = 5, .max_hops = 4 }));
    try testing.expectError(error.InvalidOptions, Mtr.init(testing.allocator, test_dest, .{ .gap_ms = 1001 }));
    try testing.expectError(error.InvalidOptions, Mtr.init(testing.allocator, test_dest, .{ .payload_size = max_payload + 1 }));
}

test "Mtr: a silent hop is all loss; a late answer belongs to no round" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded_late = router_a }, .drop, .reply } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 3 });
    defer m.deinit();
    for (0..4) |_| try m.round(f.transport());
    const hs = m.hops();
    try testing.expectEqual(@as(usize, 3), hs.len);
    // TTL 1 answers 1.5 s after each probe: past its round (timeout 1 s).
    try testing.expectEqual(@as(u32, 4), hs[0].sent);
    try testing.expectEqual(@as(u32, 0), hs[0].received);
    try testing.expectEqual(@as(u32, 1000), hs[0].lossPermille());
    try testing.expectEqual(@as(u32, 0), hs[1].received);
    try testing.expectEqual(@as(u32, 4), hs[2].received);
    try testing.expectEqual(@as(?u64, null), hs[1].avgNs());
    try testing.expectEqual(@as(?u64, null), hs[1].jitterNs());
}

test "Mtr: a destination that never answers shows one silent TTL after the last router, like mtr" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .drop, .drop, .drop } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 6 });
    defer m.deinit();
    for (0..2) |_| try m.round(f.transport());
    try testing.expect(!m.reached());
    const hs = m.hops();
    try testing.expectEqual(@as(usize, 3), hs.len);
    try testing.expectEqual(@as(u8, 3), hs[2].ttl);
    try testing.expectEqual(@as(u32, 2), hs[2].sent);
    try testing.expectEqual(@as(u32, 0), hs[2].received);
    try testing.expectEqual(@as(?netaddr.Ip, null), hs[2].address);
    try testing.expectEqual(@as(usize, 3), m.lastRound().len);

    // Nothing answers at all: TTL 1 alone, once probed.
    var g: FakeTransport = .{ .behaviors = &.{.drop} };
    defer g.deinit();
    var q = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 4 });
    defer q.deinit();
    try testing.expectEqual(@as(usize, 0), q.hops().len);
    try q.round(g.transport());
    try testing.expectEqual(@as(usize, 1), q.hops().len);
    try testing.expectEqual(@as(u32, 0), q.hops()[0].received);

    // Every TTL up to max_hops answered by routers: nothing past it to show.
    var r: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b } } };
    defer r.deinit();
    var full = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 2 });
    defer full.deinit();
    try full.round(r.transport());
    try testing.expectEqual(@as(usize, 2), full.hops().len);
}

test "Mtr: the path grows and shrinks; Destination Unreachable ends it" {
    const short = [_]Behavior{ .{ .time_exceeded = router_a }, .reply };
    const long = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c }, .reply };
    var f: FakeTransport = .{ .behaviors = &short };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 8 });
    defer m.deinit();
    try m.round(f.transport());
    try testing.expectEqual(@as(usize, 2), m.hops().len);
    f.behaviors = &long;
    try m.round(f.transport()); // TTL 2 is a router now: the end is lost
    try testing.expect(!m.reached());
    try m.round(f.transport()); // probes to max_hops again, finds TTL 4
    try testing.expect(m.reached());
    try testing.expectEqual(@as(usize, 4), m.hops().len);
    f.behaviors = &short;
    try m.round(f.transport()); // shorter again: TTL 3 and 4 are forgotten
    try testing.expectEqual(@as(usize, 2), m.hops().len);
    try testing.expectEqual(@as(u32, 0), m.hop_buf[2].sent);

    var g: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .unreach = .{ .from = router_b, .code = 13 } } } };
    defer g.deinit();
    m.reset();
    try m.round(g.transport());
    try testing.expect(!m.reached());
    try testing.expectEqual(@as(usize, 2), m.hops().len);
    try testing.expectEqual(@as(?u8, 13), m.hops()[1].unreachable_code);
}

test "Mtr: a load-balanced hop lists its responders; garbage never counts or panics" {
    const routers = [_]netaddr.Ip{ router_a, router_b };
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded_multi = &routers }, .reply } };
    defer f.deinit();
    // max_hops 3: the fake alternates responders by send count, so TTL 1
    // lands on both (round 1 sends 3 probes, later rounds 2).
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 3, .gap_ms = 0 });
    defer m.deinit();
    for (0..4) |_| try m.round(f.transport());
    try testing.expectEqual(@as(usize, 2), m.hops()[0].addressList().len);

    var g: FakeTransport = .{ .behaviors = &.{ .{ .garbage = "\x0b\x00\x00\x00" }, .{ .garbage = &@as([64]u8, @splat(0xff)) }, .reply } };
    defer g.deinit();
    m.reset();
    for (0..3) |_| try m.round(g.transport());
    try testing.expectEqual(@as(u32, 0), m.hops()[0].received);
    try testing.expectEqual(@as(u32, 0), m.hops()[1].received);
    try testing.expectEqual(@as(u32, 3), m.hops()[2].received);
}

test "Mtr: a transport failure aborts the round without counting it" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .reply } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 3 });
    defer m.deinit();
    try m.round(f.transport());
    f.fail_send_at_ttl = 2;
    try testing.expectError(error.SendFailed, m.round(f.transport()));
    try testing.expectEqual(@as(u32, 1), m.hops()[0].sent);
    try testing.expectEqual(Probe.Kind.reply, m.lastRound()[1].kind);
}

test "Mtr: a round retried after a failure gets a fresh sequence window; changed opts fail cleanly" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 3 });
    defer m.deinit();
    f.fail_send_at_ttl = 2;
    try testing.expectError(error.SendFailed, m.round(f.transport()));
    f.fail_send_at_ttl = null;
    try m.round(f.transport());
    // TTL 1 was sent twice, in two different windows.
    try testing.expectEqual(@as(usize, 1 + 3), f.sent.items.len);
    try testing.expect(f.sent.items[0].seq != f.sent.items[1].seq);
    try testing.expectEqual(@as(u64, 1), m.rounds);
    try testing.expectEqual(@as(u32, 1), m.hops()[0].sent);

    m.opts.payload_size = max_payload + 1;
    try testing.expectError(error.SendFailed, m.round(f.transport()));
    m.opts.payload_size = 24;
    m.opts.max_hops = 9; // no longer matches the buffers
    try testing.expectError(error.SendFailed, m.round(f.transport()));
}

test "Mtr.on_answer: each accepted answer once, before the round's statistics; reset forgets the rounds" {
    const Seen = struct {
        ttls: [8]u8 = undefined,
        n: usize = 0,
        sent_during: u32 = 0,
        m: *const Mtr = undefined,

        fn hook(ctx: *anyopaque, ttl: u8, p: Probe) void {
            const s: *@This() = @ptrCast(@alignCast(ctx));
            std.debug.assert(p.rtt_ns != null);
            s.ttls[s.n] = ttl;
            s.n += 1;
            s.sent_during += s.m.hop_buf[ttl - 1].sent;
        }
    };
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .drop, .reply } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 3 });
    defer m.deinit();
    var seen: Seen = .{ .m = &m };
    m.on_answer = .{ .ctx = &seen, .func = Seen.hook };
    try m.round(f.transport());
    // TTL 2 is silent, and the statistics had not moved yet at either answer.
    try testing.expectEqualSlices(u8, &.{ 1, 3 }, seen.ttls[0..seen.n]);
    try testing.expectEqual(@as(u32, 0), seen.sent_during);
    try testing.expectEqual(@as(u32, 1), m.hops()[0].sent);

    try testing.expectEqual(@as(u64, 1), m.rounds);
    m.reset();
    try testing.expectEqual(@as(u64, 0), m.rounds);
    try testing.expectEqual(@as(usize, 0), m.hops().len);
}

test "live: LiveMtr over a ping socket to 127.0.0.1 (skipped without ping_group_range)" {
    bringLoopbackUp();
    var l = LiveMtr.open(testing.allocator, netaddr.parseIp("127.0.0.1").?, .{ .max_hops = 3, .interval_ms = 100, .socket = .dgram }) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer l.close();
    try l.round();
    try l.round();
    try testing.expect(l.mtr.reached());
    try testing.expectEqual(@as(usize, 1), l.mtr.hops().len);
    try testing.expectEqual(@as(u32, 2), l.mtr.hops()[0].received);
}

// ── continuous mode, many destinations (MtrSet) ──

const set_dest_1 = ip4(192, 0, 2, 1);
const set_dest_2 = ip4(192, 0, 2, 2);
const set_dest_3 = ip4(192, 0, 2, 3);
const router_x = ip4(10, 0, 9, 1);
const router_y = ip4(10, 0, 8, 1);

/// The fake network for `MtrSet`: one behavior list per destination, every
/// probe logged with its destination; optionally one router that answers at
/// most once a second (as Linux limits Time Exceeded per source).
const SetFake = struct {
    inner: FakeTransport = .{ .behaviors = &.{} },
    routes: []const Route,
    log: std.ArrayList(Sent) = .empty,
    limited: ?netaddr.Ip = null,
    limited_last: ?u64 = null,

    const Route = struct { dest: netaddr.Ip, behaviors: []const Behavior };
    const Sent = struct { dest: netaddr.Ip, ttl: u8 };

    fn deinit(f: *SetFake) void {
        f.log.deinit(testing.allocator);
        f.inner.deinit();
    }

    fn transport(f: *SetFake) Transport {
        return .{ .ctx = f, .sendFn = sendNone, .sendToFn = sendTo, .recvFn = recv, .nowFn = now };
    }

    fn sendNone(_: *anyopaque, _: u8, _: []const u8) TransportError!void {
        return error.SendFailed;
    }

    fn sendTo(ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, packet: []const u8) TransportError!void {
        const f: *SetFake = @ptrCast(@alignCast(ctx));
        f.log.append(testing.allocator, .{ .dest = dest, .ttl = ttl }) catch return error.SendFailed;
        const route = for (f.routes) |r| {
            if (r.dest.eql(dest)) break r;
        } else return; // unknown destination: dropped
        f.inner.dest = dest;
        f.inner.behaviors = route.behaviors;
        const queued = f.inner.queue.items.len;
        try FakeTransport.sendImpl(&f.inner, ttl, packet);
        const lim = f.limited orelse return;
        if (f.inner.queue.items.len == queued) return;
        const c = f.inner.queue.items[queued];
        if (c.from == null or !c.from.?.eql(lim)) return;
        if (f.limited_last) |last| if (f.inner.clock -| last < std.time.ns_per_s) {
            f.gpa().free(f.inner.queue.pop().?.bytes); // over the limit: no answer
            return;
        };
        f.limited_last = f.inner.clock;
    }

    fn gpa(f: *SetFake) std.mem.Allocator {
        return f.inner.gpa;
    }

    fn recv(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
        const f: *SetFake = @ptrCast(@alignCast(ctx));
        return FakeTransport.recvImpl(&f.inner, buf, timeout_ns);
    }

    fn now(ctx: *anyopaque) u64 {
        const f: *SetFake = @ptrCast(@alignCast(ctx));
        return f.inner.clock;
    }

    /// Probes sent to `dest` at `ttl` since log entry `from`.
    fn count(f: *const SetFake, from: usize, dest: netaddr.Ip, ttl: u8) usize {
        var n: usize = 0;
        for (f.log.items[from..]) |e| {
            if (e.dest.eql(dest) and e.ttl == ttl) n += 1;
        }
        return n;
    }
};

test "MtrSet: two destinations share their common routers, one probe per shared hop a round" {
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_x }, .reply } },
    } };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 6, .gap_ms = 1 }, .verify_every = 0 });
    defer set.deinit();
    const one = try set.add(set_dest_1);
    const two = try set.add(set_dest_2);
    // Until the hops settle (3 answers in a row), both probe everything.
    for (0..3) |_| try set.round(f.transport());
    try testing.expectEqual(@as(usize, 3), f.count(0, set_dest_2, 1));
    const mark = f.log.items.len;
    try set.round(f.transport());
    try set.round(f.transport());
    // Settled: TTL 1-2 (routers a, b) go only towards the first member.
    for ([_]u8{ 1, 2, 3, 4 }) |ttl| try testing.expectEqual(@as(usize, 2), f.count(mark, set_dest_1, ttl));
    try testing.expectEqual(@as(usize, 0), f.count(mark, set_dest_2, 1));
    try testing.expectEqual(@as(usize, 0), f.count(mark, set_dest_2, 2));
    try testing.expectEqual(@as(usize, 2), f.count(mark, set_dest_2, 3)); // c ≠ x: its own
    try testing.expectEqual(@as(usize, 2), f.count(mark, set_dest_2, 4));

    const m2 = set.member(two).?;
    try testing.expect(m2.mtr.reached());
    try testing.expectEqualSlices(bool, &.{ true, true, false, false }, m2.sharedLastRound());
    try testing.expectEqualSlices(bool, &.{ false, false, false, false }, set.member(one).?.sharedLastRound());
    // The shared answers count as the member's own: every round, no loss.
    const h = m2.mtr.hops();
    try testing.expectEqual(@as(u32, 5), h[0].sent);
    try testing.expectEqual(@as(u32, 5), h[0].received);
    try testing.expect(h[1].address.?.eql(router_b));
    try testing.expect(h[2].address.?.eql(router_x));
    try testing.expect(h[3].address.?.eql(set_dest_2));
    try testing.expect(set.member(one).?.mtr.hops()[2].address.?.eql(router_c));
}

test "MtrSet: a router answering once a second shows loss only while it is probed twice a round" {
    var f: SetFake = .{ .limited = router_a, .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } },
    } };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 4, .gap_ms = 1 }, .verify_every = 0 });
    defer set.deinit();
    const one = try set.add(set_dest_1);
    const two = try set.add(set_dest_2);
    // Both probe router a until the hops settle: the second probe of each
    // round is refused, so router a looks silent to dest 2, and router b
    // after it shows the paths agree.
    var settled_at: ?usize = null;
    for (0..12) |r| {
        try set.round(f.transport());
        if (settled_at == null and set.member(two).?.sharedLastRound()[0]) settled_at = r;
    }
    try testing.expect(settled_at != null);
    const lost_1 = set.member(one).?.mtr.hops()[0];
    const lost_2 = set.member(two).?.mtr.hops()[0];
    // Every refusal happened before sharing began; none after.
    try testing.expect(lost_1.sent - lost_1.received + lost_2.sent - lost_2.received <= settled_at.? + 1);
    const last_1 = set.member(one).?.mtr.lastRound()[0];
    const last_2 = set.member(two).?.mtr.lastRound()[0];
    try testing.expectEqual(Probe.Kind.time_exceeded, last_1.kind);
    try testing.expectEqual(Probe.Kind.time_exceeded, last_2.kind);
}

test "MtrSet: a path that leaves the shared routers stops sharing at its next verification" {
    const via_b = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_x }, .reply };
    const via_y = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_y }, .{ .time_exceeded = router_x }, .reply };
    var routes = [_]SetFake.Route{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &via_b },
    };
    var f: SetFake = .{ .routes = &routes };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 6, .gap_ms = 1 }, .verify_every = 5 });
    defer set.deinit();
    _ = try set.add(set_dest_1);
    const two = try set.add(set_dest_2);
    for (0..6) |_| try set.round(f.transport());
    try testing.expect(set.member(two).?.sharedLastRound()[1]);
    routes[1].behaviors = &via_y; // the route to dest 2 moves off router b
    var rounds: usize = 0;
    while (set.member(two).?.sharedLastRound()[1]) : (rounds += 1) {
        try testing.expect(rounds <= 5); // found within verify_every rounds
        try set.round(f.transport());
    }
    try set.round(f.transport());
    const m2 = set.member(two).?;
    try testing.expect(m2.sharedLastRound()[0]); // router a is still common
    try testing.expect(!m2.sharedLastRound()[1]);
    try testing.expect(m2.mtr.hops()[1].address.?.eql(router_y));
}

test "MtrSet: the owner's reply at a shared TTL does not end the other member's path" {
    const shared_a: Behavior = .{ .time_exceeded = router_a };
    const shared_b: Behavior = .{ .time_exceeded = router_b };
    var r1 = [_]Behavior{ shared_a, shared_b, .{ .time_exceeded = router_c }, .reply };
    const r2 = [_]Behavior{ shared_a, shared_b, .{ .time_exceeded = router_x }, .reply };
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &r1 },
        .{ .dest = set_dest_2, .behaviors = &r2 },
    } };
    defer f.deinit();
    var s = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 6, .gap_ms = 0, .interval_ms = 100, .timeout_ms = 100 }, .settle_rounds = 2, .verify_every = 0 });
    defer s.deinit();
    const a = try s.add(set_dest_1);
    const b = try s.add(set_dest_2);
    for (0..4) |_| try s.round(f.transport());
    try testing.expect(s.member(b).?.sharedLastRound()[1]);

    // The first member's destination moved up to TTL 2, which the second takes from it.
    r1[1] = .reply;
    try s.round(f.transport());
    try testing.expectEqual(@as(usize, 2), s.member(a).?.mtr.hops().len);
    try testing.expect(s.member(b).?.mtr.end.? == 3);
    try testing.expectEqual(@as(usize, 4), s.member(b).?.mtr.hops().len);

    // It stopped sharing that TTL: the second member probes it itself again.
    try s.round(f.transport());
    try testing.expect(s.member(b).?.mtr.lastRound()[1].address.?.eql(router_b));
    try testing.expect(!s.member(b).?.sharedLastRound()[1]);
}

test "MtrSetOptions: TCP attempts must stay apart when a round can outgrow the transport" {
    try testing.expectError(error.InvalidOptions, (MtrSetOptions{ .mtr = .{ .method = .tcp, .gap_ms = 0 } }).validate());
    try testing.expectError(error.InvalidOptions, (MtrSetOptions{ .mtr = .{ .method = .tcp, .gap_ms = 1, .timeout_ms = 300 } }).validate());
    try (MtrSetOptions{ .mtr = .{ .method = .tcp, .gap_ms = 4, .timeout_ms = 1000 } }).validate();
    try (MtrSetOptions{ .mtr = .{ .gap_ms = 0 } }).validate(); // ICMP: nothing to hold open
}

test "live TCP: 255 attempts with nothing read in between all still answer, in one go, as one Mtr round can" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const lo = netaddr.parseIp("127.0.0.1").?;
    var lt = LinuxTransport.openWith(lo, .{ .method = .tcp, .iface = null }) catch return error.SkipZigTest;
    defer lt.close();
    const t = lt.transport();
    var seen: [255]bool = @splat(false);
    for (0..seen.len) |i| {
        // Port 1 on loopback: nothing listens there in a test environment.
        t.sendTcpFn.?(t.ctx, 64, 1, @intCast(i)) catch return error.SkipZigTest; // out of fds, say
    }
    var n: usize = 0;
    while (n < seen.len) : (n += 1) {
        const e = (try t.recvTcpFn.?(t.ctx, std.time.ns_per_s)) orelse break;
        try testing.expectEqual(@FieldType(TcpEvent, "kind").rst, e.kind);
        try testing.expect(!seen[e.wire]);
        seen[e.wire] = true;
    }
    try testing.expectEqual(seen.len, n);
}

test "openWith keeps the interface name: longer than an interface name can be is refused" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try testing.expectError(error.InterfaceBind, LinuxTransport.openWith(netaddr.parseIp("127.0.0.1").?, .{ .method = .tcp, .iface = "seventeen-chars-x" }));
    var name = "lo".*;
    var lt = try LinuxTransport.openWith(netaddr.parseIp("127.0.0.1").?, .{ .method = .tcp, .iface = &name });
    defer lt.close();
    name = "xx".*;
    try testing.expectEqualStrings("lo", lt.withKeptIface(lt.tcp_opts).iface.?);
}

test "MtrSet: a silent hop between agreeing routers is shared, a trailing one is not" {
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .drop, .{ .time_exceeded = router_c }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &.{ .{ .time_exceeded = router_a }, .drop, .{ .time_exceeded = router_c }, .{ .time_exceeded = router_x }, .reply } },
        .{ .dest = set_dest_3, .behaviors = &.{ .{ .time_exceeded = router_a }, .drop, .{ .time_exceeded = router_y }, .reply } },
    } };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 6, .gap_ms = 1 }, .verify_every = 0 });
    defer set.deinit();
    _ = try set.add(set_dest_1);
    const two = try set.add(set_dest_2);
    const three = try set.add(set_dest_3);
    for (0..4) |_| try set.round(f.transport());
    const mark = f.log.items.len;
    try set.round(f.transport());
    try testing.expectEqualSlices(bool, &.{ true, true, true, false, false }, set.member(two).?.sharedLastRound());
    // Dest 3 agrees on a and the silent hop, then parts: the silent hop is
    // not shared (nothing after it shows the paths still agree there).
    try testing.expectEqualSlices(bool, &.{ true, false, false, false }, set.member(three).?.sharedLastRound());
    try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_3, 2));
    try testing.expectEqual(@as(usize, 0), f.count(mark, set_dest_2, 2));
}

test "MtrSet: removing the probing member hands its hops back; family, capacity, ids" {
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &.{ .{ .time_exceeded = router_a }, .reply } },
    } };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 3, .gap_ms = 1 }, .verify_every = 0 });
    defer set.deinit();
    const one = try set.add(set_dest_1);
    const two = try set.add(set_dest_2);
    for (0..4) |_| try set.round(f.transport());
    try testing.expect(set.member(two).?.sharedLastRound()[0]);
    set.remove(one);
    try testing.expectEqual(@as(?*const MtrSet.Member, null), set.member(one));
    const mark = f.log.items.len;
    try set.round(f.transport());
    try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_2, 1));
    try testing.expect(!set.member(two).?.sharedLastRound()[0]);
    try testing.expectEqual(@as(u32, 5), set.member(two).?.mtr.hops()[0].received);

    try testing.expectError(error.WrongFamily, set.add(netaddr.parseIp("2001:db8::1").?));
    set.remove(200); // no such member: ignored
    set.remove(one);
    try testing.expectEqual(@as(?*const MtrSet.Member, null), set.member(200));
    var added: usize = 1;
    while (added < max_set_members) : (added += 1) _ = try set.add(set_dest_3);
    try testing.expectError(error.TooManyMembers, set.add(set_dest_3));
    try testing.expectError(error.InvalidOptions, MtrSet.init(testing.allocator, .v4, .{ .settle_rounds = 0 }));
    try testing.expectError(error.InvalidOptions, MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .interval_ms = 1 } }));
}

test "MtrSet: needs sendToFn; garbage and answers for another round never count" {
    var plain: FakeTransport = .{ .behaviors = &.{.reply} };
    defer plain.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 3, .gap_ms = 1 }, .verify_every = 0 });
    defer set.deinit();
    _ = try set.add(set_dest_1);
    try testing.expectError(error.SendFailed, set.round(plain.transport()));

    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .garbage = &@as([64]u8, @splat(0xff)) }, .{ .time_exceeded_late = router_b }, .reply } },
    } };
    defer f.deinit();
    for (0..3) |_| try set.round(f.transport());
    const h = set.member(0).?.mtr.hops();
    try testing.expectEqual(@as(u32, 0), h[0].received);
    try testing.expectEqual(@as(u32, 0), h[1].received); // 1.5 s late: lost
    try testing.expectEqual(@as(u32, 3), h[2].received);
    // An empty set waits out its interval and sends nothing.
    var empty = try MtrSet.init(testing.allocator, .v4, .{});
    defer empty.deinit();
    const before = f.log.items.len;
    try empty.round(f.transport());
    try testing.expectEqual(before, f.log.items.len);
}

test "live: LiveMtrSet over a ping socket to two loopback addresses (skipped without ping_group_range)" {
    bringLoopbackUp();
    var l = LiveMtrSet.open(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 3, .interval_ms = 100, .socket = .dgram } }) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer l.close();
    const a = try l.set.add(netaddr.parseIp("127.0.0.1").?);
    const b = try l.set.add(netaddr.parseIp("127.0.0.2").?);
    try l.round();
    try l.round();
    for ([_]u8{ a, b }) |id| {
        const m = l.set.member(id).?;
        try testing.expect(m.mtr.reached());
        try testing.expectEqual(@as(u32, 2), m.mtr.hops()[0].received);
    }
}

// ── 2026-10-04: UDP method, MPLS extensions, live options ───────────────────

// Real kernel replies to UDP probes, captured with tcpdump in the same kind of
// throwaway veth sandbox as the captures above (client 10.0.0.1 → router
// 10.0.0.2/10.0.1.1 → server 10.0.1.2, `ip_forward=1` in the router netns,
// all inside `unshare -rnm`, 2026-10-04). The client sent UDP from port 40000
// to 10.0.1.2: TTL 1 to port 33434 (the router's Time Exceeded) and TTL 2 to
// port 33435 (the server's Port Unreachable — nothing listens there).
// `tcpdump -vv` decoded them as "ICMP time exceeded in-transit … 10.0.0.1.40000
// > 10.0.1.2.33434" and "ICMP 10.0.1.2 udp port 33435 unreachable".
const real_udp_time_exceeded = [_]u8{
    0x45, 0xc0, 0x00, 0x44, 0x0b, 0xb0, 0x00, 0x00, 0x40, 0x01, 0x5a, 0x47, 0x0a, 0x00, 0x00, 0x02,
    0x0a, 0x00, 0x00, 0x01, 0x0b, 0x00, 0xc0, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x28,
    0x76, 0xa9, 0x40, 0x00, 0x01, 0x11, 0xee, 0x19, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x01, 0x02,
    0x9c, 0x40, 0x82, 0x9a, 0x00, 0x14, 0x15, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
};
const real_udp_port_unreachable = [_]u8{
    0x45, 0xc0, 0x00, 0x44, 0xad, 0xe8, 0x00, 0x00, 0x3f, 0x01, 0xb8, 0x0e, 0x0a, 0x00, 0x01, 0x02,
    0x0a, 0x00, 0x00, 0x01, 0x03, 0x03, 0xc8, 0xe4, 0x00, 0x00, 0x00, 0x00, 0x45, 0x00, 0x00, 0x28,
    0x76, 0xaa, 0x40, 0x00, 0x01, 0x11, 0xee, 0x18, 0x0a, 0x00, 0x00, 0x01, 0x0a, 0x00, 0x01, 0x02,
    0x9c, 0x40, 0x82, 0x9b, 0x00, 0x14, 0x15, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
};

const udp_trace_opts: Options = .{
    .method = .udp,
    .max_hops = 2,
    .probes_per_hop = 1,
    .ident = 40000, // the captured probes' source port
    .udp_port_base = 33434,
    .timeout_ms = 500,
};

test "REAL CAPTURE: a UDP trace — router Time Exceeded, then the server's Port Unreachable" {
    try testing.expectEqual(@as(u16, 0), echo.checksum(real_udp_time_exceeded[20..]));
    try testing.expectEqual(@as(u16, 0), echo.checksum(real_udp_port_unreachable[20..]));
    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &real_udp_time_exceeded, .from = real_router_addr },
        .{ .bytes = &real_udp_port_unreachable, .from = real_server_addr },
    } };
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, udp_trace_opts);
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(?u8, null), tr.unreachable_code);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.hops[0].probes[0].kind);
    try testing.expect(tr.hops[0].probes[0].address.?.eql(real_router_addr));
    const last = tr.hops[1].probes[0];
    try testing.expectEqual(Probe.Kind.reply, last.kind);
    try testing.expectEqual(@as(?u8, 3), last.code); // RFC 792: port unreachable
    try testing.expect(last.address.?.eql(real_server_addr));
    // No RFC 4884 extension in a plain kernel reply.
    try testing.expectEqual(@as(usize, 0), tr.hops[0].probes[0].mpls.slice().len);
}

test "UDP replies are matched on the quoted source AND destination port and the quoted destination" {
    // Same real bytes, three ways to not match: another source port (another
    // traceroute's probes), a port base that puts 33434 outside this trace's
    // window, and a destination the probes did not go to.
    for ([_]struct { Options, netaddr.Ip }{
        .{ blk: {
            var o = udp_trace_opts;
            o.ident = 40001;
            break :blk o;
        }, real_server_addr },
        .{ blk: {
            var o = udp_trace_opts;
            o.udp_port_base = 33500;
            break :blk o;
        }, real_server_addr },
        .{ udp_trace_opts, real_unreachable_dest },
    }) |c| {
        var r: ReplayTransport = .{ .packets = &.{
            .{ .bytes = &real_udp_time_exceeded, .from = real_router_addr },
        } };
        var tr = try traceWith(testing.allocator, r.transport(), c[1], c[0]);
        defer tr.deinit(testing.allocator);
        try testing.expect(!tr.reached);
        for (tr.hops) |h| try testing.expectEqual(Probe.Kind.timeout, h.probes[0].kind);
    }
}

test "UDP: a Port Unreachable from someone other than the destination is terminal, not 'reached'" {
    // The server's real Port Unreachable, delivered as if it came from the
    // router: A1 F1's rule (the destination's answer must come from the
    // destination) applies to the UDP method's "reply" too.
    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &real_udp_time_exceeded, .from = real_router_addr },
        .{ .bytes = &real_udp_port_unreachable, .from = real_router_addr },
    } };
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, udp_trace_opts);
    defer tr.deinit(testing.allocator);
    try testing.expect(!tr.reached);
    try testing.expectEqual(@as(?u8, 3), tr.unreachable_code);
    try testing.expectEqual(Probe.Kind.dest_unreachable, tr.hops[1].probes[0].kind);
}

test "UDP: an ICMP-method trace ignores UDP errors and vice versa" {
    // An echo-method trace (ident 40000 as the echo id) must not take a
    // quoted UDP header for its own probe…
    var r: ReplayTransport = .{ .packets = &.{.{ .bytes = &real_udp_time_exceeded, .from = real_router_addr }} };
    var o = udp_trace_opts;
    o.method = .icmp;
    o.max_hops = 1;
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, o);
    defer tr.deinit(testing.allocator);
    try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
    // …and a UDP trace must not take a quoted echo request (the ICMP-method
    // real capture, ident 0x7472 seq 1) for one of its probes.
    var r2: ReplayTransport = .{ .packets = &.{.{ .bytes = &real_time_exceeded_icmp, .from = real_router_addr }} };
    var o2 = udp_trace_opts;
    o2.ident = 0x7472;
    o2.max_hops = 1;
    var tr2 = try traceWith(testing.allocator, r2.transport(), real_server_addr, o2);
    defer tr2.deinit(testing.allocator);
    try testing.expectEqual(Probe.Kind.timeout, tr2.hops[0].probes[0].kind);
}

test "UDP options: port window must fit, and the transport must be able to send UDP" {
    var o = udp_trace_opts;
    o.udp_port_base = 0;
    try testing.expectError(error.InvalidOptions, o.validate());
    // 2 probes from 65535 would need port 65536.
    o.udp_port_base = 65535;
    try testing.expectError(error.InvalidOptions, o.validate());
    o.udp_port_base = 65534;
    try o.validate();
    // A transport without `sendUdpFn` (the ICMP-only fake) refuses the method.
    var f: FakeTransport = .{ .behaviors = &.{.reply} };
    defer f.deinit();
    try testing.expectError(error.InvalidOptions, runFake(&f, udp_trace_opts));
}

// An ICMP Time Exceeded quoting a UDP probe (10.0.0.1.40000 → 10.0.1.2.33434)
// padded to 128 bytes, with an RFC 4884 length field (32 words) and an RFC 4950
// MPLS object of two entries — built for this test and decoded by tcpdump
// 4.99.6: "ICMP Multi-Part extension v2, checksum 0xc2f0 (correct), length 16",
// "MPLS Stack Entry Object (1), Class-Type: 1, length 12", "label 16, tc 0,
// ttl 1". (tcpdump prints only the first entry; the second — label 17, TC 5,
// bottom of stack, TTL 255 — is read off RFC 3032 §2.1's layout.)
const mpls_time_exceeded = blk: {
    const h =
        "450000ac00070000400166480a0000020a0000010b00d5f0002000004500002800074000011164bc0a0000010a000102" ++
        "9c40829a0014000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000" ++
        "0000000000000000000000002000c2f0000c01010001000100011bff";
    @setEvalBranchQuota(10000);
    var out: [h.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, h) catch unreachable;
    break :blk out;
};

test "MPLS label stack (RFC 4950) is read from an RFC 4884 extension and attached to the hop" {
    var r: ReplayTransport = .{ .packets = &.{.{ .bytes = &mpls_time_exceeded, .from = real_router_addr }} };
    var o = udp_trace_opts;
    o.max_hops = 1;
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, o);
    defer tr.deinit(testing.allocator);
    const p = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.time_exceeded, p.kind);
    const labels = p.mpls.slice();
    try testing.expectEqual(@as(usize, 2), labels.len);
    try testing.expectEqualDeep(MplsEntry{ .label = 16, .tc = 0, .bottom = false, .ttl = 1 }, labels[0]);
    try testing.expectEqualDeep(MplsEntry{ .label = 17, .tc = 5, .bottom = true, .ttl = 255 }, labels[1]);
}

test "extensionObjects: length field, compatibility mode, version and checksum gates" {
    const msg = mpls_time_exceeded[20..]; // past the outer IPv4 header
    try testing.expect(extensionObjects(.v4, msg) != null);
    // RFC 4884 §5 compatibility: length field 0, extension at 128 bytes —
    // accepted because a version-2 header with a valid checksum sits there.
    var compat = mpls_time_exceeded;
    compat[20 + 5] = 0;
    try testing.expectEqual(@as(usize, 2), mplsOf(.v4, compat[20..]).len);
    // …but not when the checksum is zero (nothing proves it is an extension).
    var compat0 = compat;
    compat0[20 + 8 + 128 + 2] = 0;
    compat0[20 + 8 + 128 + 3] = 0;
    try testing.expect(extensionObjects(.v4, compat0[20..]) == null);
    // A length field below 128 bytes (31 words) is not RFC 4884.
    var short = mpls_time_exceeded;
    short[20 + 5] = 31;
    try testing.expect(extensionObjects(.v4, short[20..]) == null);
    // Version 1, or a damaged checksum, is not an extension.
    var v1 = mpls_time_exceeded;
    v1[20 + 8 + 128] = 0x10;
    try testing.expect(extensionObjects(.v4, v1[20..]) == null);
    var bad = mpls_time_exceeded;
    bad[bad.len - 1] ^= 1;
    try testing.expect(extensionObjects(.v4, bad[20..]) == null);
    // A zero checksum with an explicit length field means "not computed".
    var nock = mpls_time_exceeded;
    nock[20 + 8 + 128 + 2] = 0;
    nock[20 + 8 + 128 + 3] = 0;
    try testing.expect(extensionObjects(.v4, nock[20..]) != null);
    // Not an error message at all.
    try testing.expect(extensionObjects(.v4, real_echo_reply_icmp[20..]) == null);
    // An object whose length runs past the data stops the walk, empty-handed.
    var long_obj = mpls_time_exceeded;
    long_obj[20 + 8 + 128 + 4 + 1] = 0x40; // object length 64 > remaining
    long_obj[20 + 8 + 128 + 2] = 0;
    long_obj[20 + 8 + 128 + 3] = 0;
    try testing.expectEqual(@as(usize, 0), mplsOf(.v4, long_obj[20..]).len);
}

test "MPLS: a stack deeper than max_mpls_labels is truncated, never overflows" {
    var buf: [8 + 128 + 4 + 4 + 4 * 12]u8 = @splat(0);
    buf[0] = echo.v4.time_exceeded;
    buf[5] = 32; // 128 bytes of original datagram
    const ext = buf[8 + 128 ..];
    ext[0] = 0x20;
    std.mem.writeInt(u16, ext[4..6], 4 + 4 * 12, .big);
    ext[6] = 1;
    ext[7] = 1;
    for (0..12) |i| std.mem.writeInt(u32, ext[8 + 4 * i ..][0..4], @as(u32, @intCast(100 + i)) << 12, .big);
    const st = mplsOf(.v4, &buf);
    try testing.expectEqual(@as(usize, max_mpls_labels), st.slice().len);
    try testing.expectEqual(@as(u20, 100 + max_mpls_labels - 1), st.slice()[max_mpls_labels - 1].label);
}

test "IPv6 UDP: Port Unreachable is code 4 and quotes a 40-byte header" {
    const dest6 = netaddr.parseIp("2001:db8::2").?;
    const router6 = netaddr.parseIp("2001:db8::1").?;
    // RFC 4443 §3.3 / §3.1: type 3 (Time Exceeded) / type 1 code 4 (port
    // unreachable), 4 unused bytes, then the invoking packet: a 40-byte IPv6
    // header (next header 17 at offset 6, destination at 24) + the UDP header.
    var te: [8 + 40 + 8]u8 = @splat(0);
    te[0] = echo.v6.time_exceeded;
    te[8 + 6] = 17;
    @memcpy(te[8 + 24 ..][0..16], &dest6.v6);
    std.mem.writeInt(u16, te[48..50], 40000, .big);
    std.mem.writeInt(u16, te[50..52], 33434, .big);
    var pu = te;
    pu[0] = echo.v6.dest_unreachable;
    pu[1] = 4;
    std.mem.writeInt(u16, pu[50..52], 33435, .big);
    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &te, .from = router6 },
        .{ .bytes = &pu, .from = dest6 },
    } };
    var t = r.transport();
    t.strip_ip_header = false; // ICMPv6 sockets never deliver the IPv6 header
    var tr = try traceWith(testing.allocator, t, dest6, udp_trace_opts);
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(?u8, 4), tr.hops[1].probes[0].code);
    // IPv4's port-unreachable code (3) from the destination is NOT the IPv6
    // "reached" signal (that is 3 = address unreachable there).
    var pu3 = pu;
    pu3[1] = 3;
    var r3: ReplayTransport = .{ .packets = &.{ .{ .bytes = &te, .from = router6 }, .{ .bytes = &pu3, .from = dest6 } } };
    var t3 = r3.transport();
    t3.strip_ip_header = false;
    var tr3 = try traceWith(testing.allocator, t3, dest6, udp_trace_opts);
    defer tr3.deinit(testing.allocator);
    try testing.expect(!tr3.reached);
    try testing.expectEqual(@as(?u8, 3), tr3.unreachable_code);
}

/// An ICMPv4 Time Exceeded with `orig_len` bytes of quoted datagram (a UDP
/// probe 10.0.0.1.40000 → 10.0.1.2.33434 at its start), the RFC 4884 length
/// field set to `words`, and `ext` appended — every checksum computed, so a
/// test can switch exactly one rule off.
fn buildExtTe(buf: []u8, words: u8, orig_len: usize, ext: []const u8) []u8 {
    const msg = buf[0 .. 8 + orig_len + ext.len];
    @memset(msg, 0);
    msg[0] = echo.v4.time_exceeded;
    msg[5] = words;
    const q = msg[8..];
    q[0] = 0x45;
    q[9] = 17;
    @memcpy(q[16..20], &[_]u8{ 10, 0, 1, 2 });
    std.mem.writeInt(u16, q[20..22], 40000, .big);
    std.mem.writeInt(u16, q[22..24], 33434, .big);
    @memcpy(msg[8 + orig_len ..], ext);
    std.mem.writeInt(u16, msg[2..4], echo.checksum(msg), .big);
    return msg;
}

/// An extension structure (version `ver`) holding one object of `class`/
/// `ctype` with `entries`, its checksum computed.
fn buildExt(buf: []u8, ver: u4, class: u8, ctype: u8, entries: []const u32) []u8 {
    const len = 4 + 4 + 4 * entries.len;
    const e = buf[0..len];
    @memset(e, 0);
    e[0] = @as(u8, ver) << 4;
    std.mem.writeInt(u16, e[4..6], @intCast(4 + 4 * entries.len), .big);
    e[6] = class;
    e[7] = ctype;
    for (entries, 0..) |v, i| std.mem.writeInt(u32, e[8 + 4 * i ..][0..4], v, .big);
    std.mem.writeInt(u16, e[2..4], echo.checksum(e), .big);
    return e;
}

test "extensions: each RFC 4884/4950 rule rejects on its own (every checksum valid)" {
    var eb: [64]u8 = undefined;
    var mb: [300]u8 = undefined;
    const lse = (@as(u32, 300) << 12) | (1 << 9) | 64; // label 300, TC 1, S = 0, TTL 64
    // Baseline: a well-formed one decodes — TC 1 sets bit 9 and S (bit 8)
    // stays clear, so the two fields cannot be confused.
    const good = buildExtTe(&mb, 32, 128, buildExt(&eb, 2, 1, 1, &.{lse}));
    const st = mplsOf(.v4, good);
    try testing.expectEqual(@as(usize, 1), st.slice().len);
    try testing.expectEqualDeep(MplsEntry{ .label = 300, .tc = 1, .bottom = false, .ttl = 64 }, st.slice()[0]);
    // A length field of 31 words (124 bytes) with a valid extension right
    // after: RFC 4884 §4.1 requires the original datagram field to be at
    // least 128 bytes when an extension follows — not an extension.
    try testing.expect(extensionObjects(.v4, buildExtTe(&mb, 31, 124, buildExt(&eb, 2, 1, 1, &.{lse}))) == null);
    // Version 1 with a correct checksum: only version 2 is defined.
    try testing.expect(extensionObjects(.v4, buildExtTe(&mb, 32, 128, buildExt(&eb, 1, 1, 1, &.{lse}))) == null);
    // Class 1 but C-Type 2: not the MPLS label stack object.
    try testing.expectEqual(@as(usize, 0), mplsOf(.v4, buildExtTe(&mb, 32, 128, buildExt(&eb, 2, 1, 2, &.{lse}))).slice().len);
    // Compatibility mode (length 0) whose extension checksums to exactly
    // 0x0000 — a real one's-complement sum can, so pick the TTL that makes
    // it so: still refused, since a zero field means "not computed" and a
    // guessed extension needs a checksum to be believed.
    // Words: 0x2000 (version) + 0x0008 + 0x0101 (object header) + 0x0012 +
    // 0xdee4 (the entry) = 0xffff, so the computed checksum is 0x0000.
    const zero_ck = buildExt(&eb, 2, 1, 1, &.{0x0012dee4});
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, zero_ck[2..4], .big));
    try testing.expectEqual(@as(u16, 0), echo.checksum(zero_ck));
    try testing.expect(extensionObjects(.v4, buildExtTe(&mb, 0, 128, zero_ck)) == null);
    // The same bytes with an explicit length field are accepted ("not
    // computed" is allowed there).
    try testing.expect(extensionObjects(.v4, buildExtTe(&mb, 32, 128, zero_ck)) != null);
}

// ── MtrHop statistics: standard deviation, geometric mean, jitter ───────────

fn recordRtts(h: *MtrHop, rtts: []const u64) void {
    for (rtts) |r| h.record(.{ .kind = .time_exceeded, .rtt_ns = r });
}

const ms = std.time.ns_per_ms;

test "MtrHop stats: closed-form values" {
    var h: MtrHop = .{ .ttl = 1 };
    try testing.expectEqual(@as(?u64, null), h.stddevNs());
    try testing.expectEqual(@as(?u64, null), h.geomeanNs());
    // One answer: a geometric mean, no deviation.
    recordRtts(&h, &.{4 * ms});
    try testing.expectEqual(@as(?u64, null), h.stddevNs());
    try testing.expectApproxEqAbs(@as(f64, 4 * ms), @as(f64, @floatFromInt(h.geomeanNs().?)), 2);
    try testing.expectEqual(@as(u64, 0), h.worst_jitter_ns);
    // 13, 19, 20, 21, 27 ms: mean 20, Σ(x−mean)² = 100 ms², sample variance 25,
    // standard deviation exactly 5 ms.
    var s: MtrHop = .{ .ttl = 1 };
    recordRtts(&s, &.{ 13 * ms, 19 * ms, 20 * ms, 21 * ms, 27 * ms });
    try testing.expectEqual(@as(?u64, 5 * ms), s.stddevNs());
    // Two answers, 2 ms and 4 ms: variance 2 ms², deviation √2 ms = 1414213.56 ns.
    var two: MtrHop = .{ .ttl = 1 };
    recordRtts(&two, &.{ 2 * ms, 4 * ms });
    try testing.expectEqual(@as(?u64, 1_414_213), two.stddevNs());
    // 2,4,4,4,5,5,7,9 ms: Σ(x−5)² = 32, variance 32/7, deviation 2.13809 ms.
    var e: MtrHop = .{ .ttl = 1 };
    recordRtts(&e, &.{ 2 * ms, 4 * ms, 4 * ms, 4 * ms, 5 * ms, 5 * ms, 7 * ms, 9 * ms });
    try testing.expectApproxEqAbs(@as(f64, 2_138_090), @as(f64, @floatFromInt(e.stddevNs().?)), 2);
    // Equal answers: no deviation.
    var eq: MtrHop = .{ .ttl = 1 };
    recordRtts(&eq, &.{ 7 * ms, 7 * ms, 7 * ms });
    try testing.expectEqual(@as(?u64, 0), eq.stddevNs());
    // Geometric mean: of 2 and 8 ms is 4 ms; of 1, 10, 100 ms is 10 ms.
    var g: MtrHop = .{ .ttl = 1 };
    recordRtts(&g, &.{ 2 * ms, 8 * ms });
    try testing.expectApproxEqAbs(@as(f64, 4 * ms), @as(f64, @floatFromInt(g.geomeanNs().?)), 2);
    var g3: MtrHop = .{ .ttl = 1 };
    recordRtts(&g3, &.{ 1 * ms, 10 * ms, 100 * ms });
    try testing.expectApproxEqAbs(@as(f64, 10 * ms), @as(f64, @floatFromInt(g3.geomeanNs().?)), 2);
    // A 0 ns RTT counts as 1 ns: no -inf, no panic.
    var z: MtrHop = .{ .ttl = 1 };
    recordRtts(&z, &.{ 0, 0 });
    try testing.expectEqual(@as(?u64, 1), z.geomeanNs());
    try testing.expectEqual(@as(?u64, 0), z.stddevNs());
}

test "MtrHop stats: worst and interarrival jitter (RFC 3550 A.8 filter)" {
    var h: MtrHop = .{ .ttl = 1 };
    // |D| = 160 each time. J: 0 → 0 + 160/16 = 10 → 10 + 150/16 = 19 → 19 + 141/16 = 27.
    recordRtts(&h, &.{ 1000, 1160, 1000, 1160 });
    try testing.expectEqual(@as(u64, 160), h.worst_jitter_ns);
    try testing.expectEqual(@as(u64, 27), h.interarrival_jitter_ns);
    // A repeat (|D| = 0) pulls J down by J/16: 27 − 27/16 = 26; the worst stays.
    recordRtts(&h, &.{1160});
    try testing.expectEqual(@as(u64, 160), h.worst_jitter_ns);
    try testing.expectEqual(@as(u64, 26), h.interarrival_jitter_ns);
    // A lost probe changes neither.
    h.record(.{});
    try testing.expectEqual(@as(u64, 26), h.interarrival_jitter_ns);
    try testing.expectEqual(@as(u32, 6), h.sent);
    // The first answer has no predecessor.
    var f: MtrHop = .{ .ttl = 1 };
    recordRtts(&f, &.{5 * ms});
    try testing.expectEqual(@as(u64, 0), f.worst_jitter_ns);
    try testing.expectEqual(@as(u64, 0), f.interarrival_jitter_ns);
}

test "MtrHop stats: saturate, never overflow" {
    var h: MtrHop = .{ .ttl = 1 };
    recordRtts(&h, &.{ std.math.maxInt(u64), std.math.maxInt(u64), 0 });
    try testing.expect(h.stddevNs() != null);
    try testing.expect(h.geomeanNs() != null);
    try testing.expectEqual(@as(u128, std.math.maxInt(u128)), h.sumsq_ns2);
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), h.worst_jitter_ns);
}

test "MtrHop stats: model — random RTT sequences against a naive float computation" {
    var prng = std.Random.DefaultPrng.init(0x5d3a);
    const rnd = prng.random();
    for (0..300) |round| {
        var h: MtrHop = .{ .ttl = 1 };
        var xs: [200]u64 = undefined;
        const n = rnd.intRangeAtMost(usize, 1, xs.len);
        // Round-dependent scale, so both tiny and 10 s RTTs are drawn.
        const hi: u64 = switch (round % 3) {
            0 => 1000,
            1 => 100 * ms,
            else => 10_000 * ms,
        };
        for (xs[0..n]) |*x| x.* = rnd.intRangeAtMost(u64, 1, hi);
        for (xs[0..n]) |x| {
            h.record(.{ .kind = .time_exceeded, .rtt_ns = x });
            if (rnd.boolean()) h.record(.{}); // lost probes change nothing
        }
        var mean: f64 = 0;
        var ln_sum: f64 = 0;
        var worst: u64 = 0;
        var j: f64 = 0;
        for (xs[0..n], 0..) |x, i| {
            mean += @as(f64, @floatFromInt(x));
            ln_sum += @log(@as(f64, @floatFromInt(x)));
            if (i > 0) {
                const d = if (x > xs[i - 1]) x - xs[i - 1] else xs[i - 1] - x;
                worst = @max(worst, d);
                j += (@as(f64, @floatFromInt(d)) - j) / 16;
            }
        }
        mean /= @floatFromInt(n);
        try testing.expectEqual(@as(u32, @intCast(n)), h.received);
        try testing.expectEqual(worst, h.worst_jitter_ns);
        // The integer filter truncates each step by under 1 ns and the error
        // decays by 15/16 per step, so it stays within 16 ns of the float one.
        try testing.expectApproxEqAbs(j, @as(f64, @floatFromInt(h.interarrival_jitter_ns)), 16);
        const geo = @exp(ln_sum / @as(f64, @floatFromInt(n)));
        try testing.expectApproxEqAbs(geo, @as(f64, @floatFromInt(h.geomeanNs().?)), 1 + geo * 1e-9);
        if (n < 2) {
            try testing.expectEqual(@as(?u64, null), h.stddevNs());
            continue;
        }
        var ss: f64 = 0;
        for (xs[0..n]) |x| ss += (@as(f64, @floatFromInt(x)) - mean) * (@as(f64, @floatFromInt(x)) - mean);
        const sd = @sqrt(ss / @as(f64, @floatFromInt(n - 1)));
        // Floor to a whole ns (under 1) plus the float two-pass error.
        try testing.expectApproxEqAbs(sd, @as(f64, @floatFromInt(h.stddevNs().?)), 1.5 + sd * 1e-9);
    }
}

// ── RFC 5837 Interface Information ──────────────────────────────────────────

const if_vectors = @import("if_info_vectors.zig");

fn checkIfVector(c: anytype, covered: *[2][4][4]bool) !void {
    var buf: [512]u8 = undefined;
    const msg = try std.fmt.hexToBytes(&buf, c.hex);
    const fam: echo.Family = if (c.v6) .v6 else .v4;
    const got = ifInfoOf(fam, msg);
    try testing.expectEqual(c.infos.len, got.slice().len);
    for (c.infos, got.slice()) |want, g| {
        try testing.expectEqual(@as(IfRole, @fromBackingInt(@intCast(want.role))), g.role);
        try testing.expectEqual(want.ifindex, g.ifindex);
        try testing.expectEqual(want.mtu, g.mtu);
        try testing.expectEqualStrings(want.name, g.nameSlice());
        if (want.addr) |a| {
            const ga = g.addr orelse return error.TestExpectedEqual;
            switch (ga) {
                .v4 => |x| {
                    try testing.expect(!c.v6);
                    try testing.expectEqualSlices(u8, a, &x);
                },
                .v6 => |x| {
                    try testing.expect(c.v6);
                    try testing.expectEqualSlices(u8, a, &x);
                },
            }
        } else try testing.expect(g.addr == null);
        const r = @backingInt(g.role);
        const f: usize = @intFromBool(c.v6);
        if (want.ifindex != null) covered[f][r][0] = true;
        if (want.addr != null) covered[f][r][1] = true;
        if (want.name.len != 0) covered[f][r][2] = true;
        if (want.mtu != null) covered[f][r][3] = true;
    }
}

test "RFC 5837: golang.org/x/net/icmp vectors decode field by field (every role, every field, both families)" {
    var covered: [2][4][4]bool = @splat(@splat(@splat(false)));
    for (if_vectors.cases) |c| {
        checkIfVector(c, &covered) catch |e| {
            std.debug.print("if_info vector '{s}'\n", .{c.id});
            return e;
        };
    }
    for (covered) |per_family| for (per_family) |per_role| for (per_role) |seen| try testing.expect(seen);
}

/// An ICMP error of `family` carrying a 128-byte original datagram field and
/// an RFC 4884 extension structure made of `objs`, checksum computed.
fn ifMsg(buf: []u8, family: echo.Family, objs: []const u8) []u8 {
    const msg = buf[0 .. 8 + 128 + 4 + objs.len];
    @memset(msg, 0);
    switch (family) {
        .v4 => {
            msg[0] = echo.v4.time_exceeded;
            msg[5] = 32;
        },
        .v6 => {
            msg[0] = echo.v6.time_exceeded;
            msg[4] = 16;
        },
    }
    const ext = msg[8 + 128 ..];
    ext[0] = 0x20;
    @memcpy(ext[4..], objs);
    std.mem.writeInt(u16, ext[2..4], echo.checksum(ext), .big);
    return msg;
}

fn ifCount(family: echo.Family, objs: []const u8) usize {
    var buf: [600]u8 = undefined;
    return ifInfoOf(family, ifMsg(&buf, family, objs)).len;
}

test "RFC 5837: hostile objects give an empty or partial set, never a panic" {
    // Valid shapes first: role only, reserved bits set, a full-length name, a
    // name that is only padding.
    try testing.expectEqual(@as(usize, 1), ifCount(.v4, &.{ 0, 4, 2, 0x40 }));
    try testing.expectEqual(@as(usize, 1), ifCount(.v4, &.{ 0, 4, 2, 0x30 }));
    try testing.expectEqual(@as(usize, 1), ifCount(.v4, &.{ 0, 8, 2, 0x02, 4, 0, 0, 0 }));
    try testing.expectEqual(@as(usize, 1), ifCount(.v4, &([_]u8{ 0, 68, 2, 0x02, 64 } ++ @as([63]u8, @splat('n')))));
    // A flag without its field, a field cut short, bytes left over.
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 4, 2, 0x08 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 4, 2, 0x01 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 8, 2, 0x09, 0, 0, 0, 1 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 8, 2, 0x00, 0, 0, 0, 0 }));
    // The name's own length octet: 0, 1, 2, 3, not a multiple of 4, more than
    // the object holds, 68 (more than 64).
    for ([_]u8{ 0, 1, 2, 3, 5, 8, 255 }) |l| {
        try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 8, 2, 0x02, l, 'a', 'b', 'c' }));
    }
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &([_]u8{ 0, 72, 2, 0x02, 68 } ++ @as([67]u8, @splat('n')))));
    // Address sub-object: AFI 0, 3, the other family's, a cut-short address.
    try testing.expectEqual(@as(usize, 1), ifCount(.v4, &.{ 0, 12, 2, 0x04, 0, 1, 0, 0, 192, 0, 2, 1 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 12, 2, 0x04, 0, 0, 0, 0, 192, 0, 2, 1 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 12, 2, 0x04, 0, 3, 0, 0, 192, 0, 2, 1 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 12, 2, 0x04, 0, 2, 0, 0, 192, 0, 2, 1 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v6, &.{ 0, 12, 2, 0x04, 0, 1, 0, 0, 192, 0, 2, 1 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v6, &.{ 0, 12, 2, 0x04, 0, 2, 0, 0, 192, 0, 2, 1 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 8, 2, 0x04, 0, 1, 0, 0 }));
    // The object's own length field: too small, 0, not a multiple of 4, past
    // the end.
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 3, 2, 0x40 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 0, 2, 0x40 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 6, 2, 0x40, 0, 0 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 255, 2, 0x40 }));
    // Two objects with one role: illegal, the whole set goes.
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 4, 2, 0x00, 0, 4, 2, 0x00 }));
    // Damaged second object: the first stays. Damaged first: nothing.
    try testing.expectEqual(@as(usize, 1), ifCount(.v4, &.{ 0, 4, 2, 0x00, 0, 4, 2, 0x88 }));
    try testing.expectEqual(@as(usize, 0), ifCount(.v4, &.{ 0, 4, 2, 0x88, 0, 4, 2, 0x40 }));
    // An object of another class ahead is skipped.
    try testing.expectEqual(@as(usize, 1), ifCount(.v4, &.{ 0, 8, 1, 1, 0, 0, 0, 0, 0, 4, 2, 0xc0 }));
    // All four roles; a fifth object has to repeat one.
    const four = [_]u8{ 0, 4, 2, 0x00, 0, 4, 2, 0x40, 0, 4, 2, 0x80, 0, 4, 2, 0xc0 };
    try testing.expectEqual(@as(usize, 4), ifCount(.v6, &four));
    try testing.expectEqual(@as(usize, 0), ifCount(.v6, &(four ++ [_]u8{ 0, 4, 2, 0x40 })));
    // No extension at all, or a truncated message.
    try testing.expectEqual(@as(usize, 0), ifInfoOf(.v4, "").len);
    var buf: [600]u8 = undefined;
    const m = ifMsg(&buf, .v4, &.{ 0, 4, 2, 0x40 });
    for (0..m.len) |n| _ = ifInfoOf(.v4, m[0..n]);
    // The name: padding is stripped, an inner NUL stays.
    const nm = ifInfoOf(.v4, ifMsg(&buf, .v4, &.{ 0, 12, 2, 0x02, 8, 'a', 0, 'b', 0, 0, 0, 0 }));
    try testing.expectEqualStrings("a\x00b", nm.slice()[0].nameSlice());
}

test "RFC 5837: each Interface Information byte flipped never panics, and the checksum catches the flip" {
    var buf: [600]u8 = undefined;
    const objs = [_]u8{ 0, 24, 2, 0x8f, 0, 0, 0, 7, 0, 1, 0, 0, 192, 0, 2, 1, 4, 'g', 'e', 0, 0, 0, 5, 220 };
    const m = ifMsg(&buf, .v4, &objs);
    try testing.expectEqual(@as(usize, 1), ifInfoOf(.v4, m).len);
    for (8 + 128 + 4..m.len) |i| {
        for (0..8) |bit| {
            m[i] ^= @as(u8, 1) << @intCast(bit);
            // Not recomputed: the extension checksum rejects it (RFC 4884).
            try testing.expectEqual(@as(usize, 0), ifInfoOf(.v4, m).len);
            // Recomputed: whatever the flip makes of the object, no panic.
            const ext = m[8 + 128 ..];
            std.mem.writeInt(u16, ext[2..4], 0, .big);
            std.mem.writeInt(u16, ext[2..4], echo.checksum(ext), .big);
            std.mem.doNotOptimizeAway(ifInfoOf(.v4, m).len);
            m[i] ^= @as(u8, 1) << @intCast(bit);
            std.mem.writeInt(u16, ext[2..4], 0, .big);
            std.mem.writeInt(u16, ext[2..4], echo.checksum(ext), .big);
        }
    }
}

/// An ICMP Time Exceeded from a router for the first probe of a default trace
/// to `test_dest`, behind an IPv4 header, with one RFC 5837 object (incoming
/// interface 7 "ge0") in an RFC 4884 extension; every checksum computed.
fn ifInfoSeedPacket() [172]u8 {
    @setEvalBranchQuota(20000);
    var b: [172]u8 = @splat(0);
    b[0] = 0x45;
    b[20] = echo.v4.time_exceeded;
    b[25] = 32; // RFC 4884: 128 bytes of original datagram
    b[28] = 0x45; // the quoted IPv4 header
    @memcpy(b[44..48], &test_dest.v4);
    b[48] = 8; // quoted echo request, ident 0x7472, seq 1
    b[52] = 0x74;
    b[53] = 0x72;
    b[55] = 1;
    const ext = b[156..];
    ext[0] = 0x20;
    @memcpy(ext[4..], &[_]u8{ 0, 12, 2, 0x0a, 0, 0, 0, 7, 4, 'g', 'e', '0' });
    std.mem.writeInt(u16, ext[2..4], echo.checksum(ext), .big);
    std.mem.writeInt(u16, b[22..24], echo.checksum(b[20..]), .big);
    return b;
}
const if_info_seed = ifInfoSeedPacket();

test "RFC 5837: a hop answer carries the interface the router named" {
    var r: ReplayTransport = .{ .packets = &.{.{ .bytes = &if_info_seed, .from = ip4(198, 51, 100, 66) }} };
    var tr = try traceWith(testing.allocator, r.transport(), test_dest, .{ .max_hops = 1, .probes_per_hop = 1 });
    defer tr.deinit(testing.allocator);
    const p = tr.hops[0].probes[0];
    try testing.expectEqual(Probe.Kind.time_exceeded, p.kind);
    try testing.expectEqual(@as(usize, 1), p.if_info.slice().len);
    const i = p.if_info.slice()[0];
    try testing.expectEqual(IfRole.incoming, i.role);
    try testing.expectEqual(@as(?u32, 7), i.ifindex);
    try testing.expectEqualStrings("ge0", i.nameSlice());
    try testing.expect(i.addr == null and i.mtu == null);
    try testing.expectEqual(@as(usize, 0), p.mpls.slice().len);
}

test "UDP: a quoted datagram that is not UDP, or a damaged ICMPv4 checksum, is ignored" {
    // The real Time Exceeded, re-labelled as quoting TCP (protocol 6) with the
    // same ports in place — then its ICMP checksum fixed up so only the
    // protocol rule can reject it.
    var tcp = real_udp_time_exceeded;
    tcp[20 + 8 + 9] = 6;
    tcp[22] = 0;
    tcp[23] = 0;
    std.mem.writeInt(u16, tcp[22..24], echo.checksum(tcp[20..]), .big);
    var broken = real_udp_time_exceeded;
    broken[broken.len - 1] ^= 0x01; // payload bit flip, checksum now wrong
    for ([_][]const u8{ &tcp, &broken }) |bytes| {
        var r: ReplayTransport = .{ .packets = &.{.{ .bytes = bytes, .from = real_router_addr }} };
        var o = udp_trace_opts;
        o.max_hops = 1;
        var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, o);
        defer tr.deinit(testing.allocator);
        try testing.expectEqual(Probe.Kind.timeout, tr.hops[0].probes[0].kind);
    }
    // IPv6: a quoted next header of 6 (TCP) is not a UDP probe either.
    const dest6 = netaddr.parseIp("2001:db8::2").?;
    var te: [8 + 40 + 8]u8 = @splat(0);
    te[0] = echo.v6.time_exceeded;
    te[8 + 6] = 6;
    @memcpy(te[8 + 24 ..][0..16], &dest6.v6);
    std.mem.writeInt(u16, te[48..50], 40000, .big);
    std.mem.writeInt(u16, te[50..52], 33434, .big);
    var r6: ReplayTransport = .{ .packets = &.{.{ .bytes = &te, .from = netaddr.parseIp("2001:db8::1").? }} };
    var t6 = r6.transport();
    t6.strip_ip_header = false;
    var o6 = udp_trace_opts;
    o6.max_hops = 1;
    var tr6 = try traceWith(testing.allocator, t6, dest6, o6);
    defer tr6.deinit(testing.allocator);
    try testing.expectEqual(Probe.Kind.timeout, tr6.hops[0].probes[0].kind);
}

test "UDP: a late duplicate for an answered probe does not overwrite it (A1 F12)" {
    // Probe 1 answered by the router; while probe 2 waits, a second Time
    // Exceeded for probe 1 arrives from somewhere else; then probe 2's own
    // Port Unreachable. The first answer for a slot wins.
    var dup = real_udp_time_exceeded;
    _ = &dup;
    var r: ReplayTransport = .{ .packets = &.{
        .{ .bytes = &real_udp_time_exceeded, .from = real_router_addr },
        .{ .bytes = &dup, .from = test_dest },
        .{ .bytes = &real_udp_port_unreachable, .from = real_server_addr },
    } };
    var tr = try traceWith(testing.allocator, r.transport(), real_server_addr, udp_trace_opts);
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.hops[0].probes[0].address.?.eql(real_router_addr));
    try testing.expect(tr.reached);
}

test "live: iface/source/tos land on the sockets themselves (skipped without CAP_NET_RAW)" {
    bringLoopbackUp();
    const dest = netaddr.parseIp("127.0.0.1").?;
    for ([_]Method{ .icmp, .udp }) |method| {
        var lt = LinuxTransport.openWith(dest, .{ .method = method, .iface = "lo", .source = dest, .tos = 0x10 }) catch |err| switch (err) {
            error.PermissionDenied => return error.SkipZigTest,
            else => return err,
        };
        defer lt.close();
        // The socket that SENDS carries TOS and the interface binding.
        const send_fd = lt.udp_fd orelse lt.sock.fd;
        var tos: u32 = 0;
        var tl: linux.socklen_t = @sizeOf(u32);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(send_fd, linux.SOL.IP, linux.IP.TOS, @ptrCast(&tos), &tl)));
        try testing.expectEqual(@as(u32, 0x10), tos);
        var dev: [16]u8 = @splat(0);
        var dl: linux.socklen_t = dev.len;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(send_fd, linux.SOL.SOCKET, linux.SO.BINDTODEVICE, &dev, &dl)));
        try testing.expectEqualStrings("lo", std.mem.sliceTo(&dev, 0));
        // The receiving raw socket is bound to the interface as well.
        dl = dev.len;
        @memset(&dev, 0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.getsockopt(lt.sock.fd, linux.SOL.SOCKET, linux.SO.BINDTODEVICE, &dev, &dl)));
        try testing.expectEqualStrings("lo", std.mem.sliceTo(&dev, 0));
        // UDP: the token is the bound source port, not the ICMP ident.
        if (method == .udp) try testing.expectEqual(lt.udp_port, lt.ident());
    }
    // `source_port` binds the UDP socket to it, and it is the token.
    var lt = LinuxTransport.openWith(dest, .{ .method = .udp, .source_port = 43211 }) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer lt.close();
    try testing.expectEqual(@as(u16, 43211), lt.ident());
}

fn bringLoopbackUp() void {
    const fd_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var ifr: extern struct { name: [16]u8, flags: i16, pad: [22]u8 } = .{ .name = @splat(0), .flags = 0, .pad = @splat(0) };
    @memcpy(ifr.name[0..2], "lo");
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFFLAGS, @intFromPtr(&ifr))) != .SUCCESS) return;
    ifr.flags |= 1; // IFF_UP
    _ = linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&ifr));
}

test "live: UDP trace to 127.0.0.1 ends on the loopback's own Port Unreachable (skipped without CAP_NET_RAW)" {
    bringLoopbackUp();
    const dest = netaddr.parseIp("127.0.0.1").?;
    var tr = trace(testing.allocator, dest, .{ .method = .udp, .max_hops = 3, .probes_per_hop = 2, .timeout_ms = 2000 }) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer tr.deinit(testing.allocator);
    if (tr.transport_err != null and tr.hops.len == 0) return error.SkipZigTest; // no usable loopback
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    for (tr.hops[0].probes) |p| {
        try testing.expectEqual(Probe.Kind.reply, p.kind);
        try testing.expectEqual(@as(?u8, 3), p.code);
        try testing.expect(p.address.?.eql(dest));
    }
}

test "live: source/interface/tos options reach the sockets (skipped without CAP_NET_RAW)" {
    bringLoopbackUp();
    const dest = netaddr.parseIp("127.0.0.1").?;
    // Bound to `lo`, from 127.0.0.1, TOS 0x10: still reaches the destination.
    var tr = trace(testing.allocator, dest, .{
        .max_hops = 2,
        .probes_per_hop = 1,
        .timeout_ms = 2000,
        .iface = "lo",
        .source = dest,
        .tos = 0x10,
    }) catch |err| switch (err) {
        error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    defer tr.deinit(testing.allocator);
    if (tr.transport_err != null and tr.hops.len == 0) return error.SkipZigTest;
    try testing.expect(tr.reached);
    // A source address this host does not own cannot be bound: the open fails.
    try testing.expectError(error.SourceAddressBind, trace(testing.allocator, dest, .{ .source = netaddr.parseIp("192.0.2.77").? }));
    // An interface that does not exist cannot be bound either.
    if (trace(testing.allocator, dest, .{ .method = .udp, .iface = "nonexistent0" })) |t_ok| {
        var t2 = t_ok;
        t2.deinit(testing.allocator);
        return error.TestUnexpectedSuccess;
    } else |_| {}
}

// ── A1 F9: fuzz — arbitrary ICMP bytes through the full hop state machine ──
//
// The audit found zero fuzz harnesses (`grep -c testing.fuzz` -> 0) and
// wrote one externally (CONVENTIONS.md §9: an instrument parked outside its
// module's gates is never built again by anything). Ported in here instead
// of rebuilt: same `FuzzTransport` (hands the fuzzer's bytes back as if a
// router had sent them, then goes silent; a length-prefix byte carves the
// input into several packets so a run can model a flood, not just one
// packet), same corpus, same anti-vacuity check.

const FuzzTransport = struct {
    input: []const u8,
    off: usize = 0,
    clock: u64 = 1_000_000,
    strip: bool,

    fn transport(s: *FuzzTransport) Transport {
        return .{ .ctx = s, .strip_ip_header = s.strip, .sendFn = fuzzSend, .recvFn = fuzzRecv, .nowFn = fuzzNow };
    }
    fn fuzzNow(ctx: *anyopaque) u64 {
        return @as(*FuzzTransport, @ptrCast(@alignCast(ctx))).clock;
    }
    fn fuzzSend(_: *anyopaque, _: u8, _: []const u8) TransportError!void {}
    fn fuzzRecv(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
        const s: *FuzzTransport = @ptrCast(@alignCast(ctx));
        if (s.off >= s.input.len) {
            s.clock += timeout_ns;
            return null;
        }
        const want: usize = s.input[s.off];
        s.off += 1;
        const n = @min(@min(want, s.input.len -| s.off), buf.len);
        @memcpy(buf[0..n], s.input[s.off..][0..n]);
        s.off += n;
        s.clock += std.time.ns_per_ms;
        return .{ .len = n, .from = ip4(198, 51, 100, 66) };
    }
};

fn fuzzOneRun(input: []const u8) anyerror!void {
    const gpa = testing.allocator;
    for ([_]bool{ true, false }) |strip| {
        for ([_]netaddr.Ip{ test_dest, netaddr.parseIp("2001:db8::99").? }) |d| {
            var f: FuzzTransport = .{ .input = input, .strip = strip };
            var tr = traceWith(gpa, f.transport(), d, .{
                .max_hops = 6,
                .probes_per_hop = 2,
                .timeout_ms = 5,
            }) catch |e| switch (e) {
                error.OutOfMemory => return,
                error.InvalidOptions => unreachable,
            };
            defer tr.deinit(gpa);
            var any_reply = false;
            for (tr.hops) |h| for (h.probes) |pr| {
                if (pr.kind != .timeout) any_reply = true;
            };
            if (any_reply) fuzz_mark(.resolved) else fuzz_mark(.silent);
            for (tr.hops) |h| for (h.probes) |pr| {
                if (pr.if_info.len > 0) fuzz_mark(.decoded_if_info);
            };
            // Touch every derived value: stats() and distinctAddresses() both
            // index fixed stack scratch off attacker-influenced probe counts.
            var buf: [max_probes_per_hop]netaddr.Ip = undefined;
            for (tr.hops) |h| {
                const st = h.stats();
                std.mem.doNotOptimizeAway(st.mean_ns);
                std.mem.doNotOptimizeAway(st.jitter_ns);
                std.mem.doNotOptimizeAway(h.distinctAddresses(&buf).len);
                std.mem.doNotOptimizeAway(h.address());
            }
        }
    }
}

/// Corpus encoding: `[len:1][len bytes of packet] ...` repeated. Smith.bytes
/// only -- the one primitive that copies its input through verbatim both
/// under `zig build fuzz` and off it; a weighted/range draw collapses to its
/// lower bound outside `--fuzz` (the repository-wide `Smith` trap recorded
/// in `feedback_my_own_lint_measured_a_smaller_world` / accesslog's notes),
/// which would leave this harness half-dead.
fn fuzzTraceroute(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var pool: [1024]u8 = undefined;
    var n: usize = 0;
    inline for (0..4) |_| {
        var lb: [1]u8 = undefined;
        src.bytes(&lb);
        const want = @min(@as(usize, lb[0]), pool.len - n - 1);
        pool[n] = @intCast(want);
        n += 1;
        src.bytes(pool[n..][0..want]);
        n += want;
    }
    try fuzzOneRun(pool[0..n]);
}

fn fuzzSeedTimeExceeded() [1 + 56]u8 {
    var b: [1 + 56]u8 = @splat(0);
    b[0] = 56; // length prefix
    const p = b[1..];
    p[0] = 0x45; // outer IPv4, ihl 5
    p[20] = 11; // ICMP time exceeded
    p[28] = 0x45; // quoted IPv4 header, ihl 5
    // A1 F3 (closed at its source, `icmp` module F2): the quoted
    // destination must be `test_dest` (192.0.2.99, the only v4 dest
    // `fuzzOneRun` traces to) -- every probe traced here was addressed
    // there, so a genuine router's error always quotes it back.
    p[44] = 192;
    p[45] = 0;
    p[46] = 2;
    p[47] = 99;
    p[48] = 8; // quoted echo request
    p[52] = 0x74;
    p[53] = 0x72; // ident 0x7472
    p[55] = 1; // seq 1
    // A1 (icmp F7): icmp.echo.parseV4 now verifies the receive-side ICMP
    // checksum, so this seed needs a real one -- an all-zero checksum field
    // made it `.ignored` before it ever reached the quoted-header logic
    // this seed exists to exercise.
    std.mem.writeInt(u16, p[22..24], echo.checksum(p[20..56]), .big);
    return b;
}
fn fuzzSeedEchoReply() [1 + 28]u8 {
    var b: [1 + 28]u8 = @splat(0);
    b[0] = 28;
    const p = b[1..];
    p[0] = 0x45;
    p[20] = 0; // echo reply
    p[24] = 0x74;
    p[25] = 0x72;
    p[27] = 1;
    std.mem.writeInt(u16, p[22..24], echo.checksum(p[20..28]), .big); // A1 (icmp F7)
    return b;
}
const fuzz_seed_te = fuzzSeedTimeExceeded();
const fuzz_seed_er = fuzzSeedEchoReply();
const fuzz_seed_if = [1]u8{if_info_seed.len} ++ if_info_seed;

const fuzz_corpus = [_][]const u8{
    "",
    &.{0},
    &.{ 3, 0xff, 0x00, 0x01 },
    &fuzz_seed_te,
    &fuzz_seed_er,
    &fuzz_seed_if, // RFC 5837 object behind an RFC 4884 extension
    // an IHL that lies (0x4f = 60 bytes claimed) plus filler
    &([_]u8{ 200, 0x4f } ++ @as([199]u8, @splat(0xaa))),
};

/// `fuzz_corpus` as `Smith.slice` frames: `FuzzScript` reads its bytes from
/// the first `slice` draw, so each entry is the packet stream `fuzzTraceroute`
/// then reads verbatim.
const fuzz_corpus_framed = blk: {
    var a: [fuzz_corpus.len][]const u8 = undefined;
    for (fuzz_corpus, 0..) |c, i| a[i] = testkit.fuzz.seed(c);
    break :blk a;
};

test "fuzz: arbitrary ICMP bytes through the full hop state machine never panic" {
    try testing.fuzz({}, fuzzScript(fuzzTraceroute), .{ .corpus = &fuzz_corpus_framed });
}

test "fuzz corpus really reaches the classifier (a green fuzz run is not vacuous)" {
    // Drive the same seeds directly, bypassing Smith, and prove at least one
    // of them resolves a hop -- otherwise the fuzz test above would be
    // exercising nothing but the timeout path.
    const gpa = testing.allocator;
    var resolved: usize = 0;
    for (fuzz_corpus) |c| {
        var f: FuzzTransport = .{ .input = c, .strip = true };
        var tr = try traceWith(gpa, f.transport(), test_dest, .{
            .max_hops = 6,
            .probes_per_hop = 2,
            .timeout_ms = 5,
        });
        defer tr.deinit(gpa);
        for (tr.hops) |h| for (h.probes) |p| {
            if (p.kind != .timeout) resolved += 1;
        };
    }
    try testing.expect(resolved > 0);
}

// ── deterministic fuzz driver (2026-10-09) ───────────────────────────────────
//
// `fuzzTraceroute` is generic over its source of choices
// (`fn(comptime S, *S, gpa)`); `testing.fuzz` feeds it through `FuzzScript`,
// `TRACEROUTE_FUZZ=<runs>[,<first seed>]` through testkit's driver (`_MS`,
// `_SEEDFILE`, `_INPUT`, `_ONLY` as documented there). It stays in this file
// because `FuzzTransport` and the corpus are private. Random bytes never form
// an ICMP error with a valid checksum and the probe's ident, so
// `fuzzTracerouteMutated` damages the corpus' packet streams instead (a
// quarter of its draws damage nothing).

const fuzz_driver = testkit.fuzz.driver;

const FuzzLabel = enum { silent, resolved, decoded_if_info, set_resolved, set_shared, set_member_changed, window_cut, udp_answer, udp_errq };
var fuzz_reach: [@typeInfo(FuzzLabel).@"enum".field_names.len]usize = @splat(0);

fn fuzz_mark(comptime l: FuzzLabel) void {
    fuzz_reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const FuzzScript = struct {
    cur: testkit.fuzz.Cursor,

    pub fn valueRangeAtMost(self: *FuzzScript, comptime T: type, at_least: T, at_most: T) T {
        return @intCast(self.cur.ranged(at_least, at_most));
    }
    pub fn value(self: *FuzzScript, comptime T: type) T {
        return switch (T) {
            bool => self.cur.byte() & 1 == 1,
            u8 => self.cur.byte(),
            u16 => self.cur.word(),
            else => @compileError("FuzzScript.value: unsupported type"),
        };
    }
    pub fn bytes(self: *FuzzScript, buf: []u8) void {
        for (buf) |*b| b.* = self.cur.byte();
    }
    pub fn index(self: *FuzzScript, len: usize) usize {
        return self.cur.ranged(0, @intCast(len - 1));
    }
    pub fn slice(self: *FuzzScript, buf: []u8) u32 {
        const left = self.cur.bytes.len -| self.cur.at;
        const n = @min(buf.len, left);
        @memcpy(buf[0..n], self.cur.bytes[self.cur.at..][0..n]);
        self.cur.at += n;
        return @intCast(n);
    }
};

fn fuzzScript(comptime harness: anytype) fn (void, *testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, smith: *testing.Smith) anyerror!void {
            var script: [1024]u8 = undefined;
            const n = smith.slice(&script);
            var src: FuzzScript = .{ .cur = .{ .bytes = script[0..n] } };
            return harness(FuzzScript, &src, testing.allocator);
        }
    }.f;
}

fn fuzzTracerouteMutated(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var pool: [256]u8 = undefined;
    const c = fuzz_corpus[src.index(fuzz_corpus.len)];
    @memcpy(pool[0..c.len], c);
    var len: usize = c.len;
    if (len != 0) {
        for (0..src.valueRangeAtMost(u8, 0, 3)) |_| pool[src.index(len)] = src.value(u8);
        if (src.valueRangeAtMost(u8, 0, 3) == 0) len = src.index(len) + 1;
    }
    try fuzzOneRun(pool[0..len]);
}

/// `traceWith` with a window over a drawn path. What it holds: the trace says
/// `reached` and `unreachable_code` exactly when a hop in it shows them, no hop
/// but the last holds a terminal answer, and on a path with no late answer the
/// window changes when things happen, not what is found (`parallel = 1`).
fn fuzzTraceWindow(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const n_hops = 8;
    var beh: [n_hops]Behavior = undefined;
    var any_late = false;
    for (&beh, 0..) |*b, i| {
        const router = ip4(10, 3, @intCast(i), 1);
        b.* = switch (src.valueRangeAtMost(u8, 0, 9)) {
            0...3 => .{ .time_exceeded = router },
            4 => .drop,
            5, 6 => .reply,
            7 => .{ .unreach = .{ .from = router, .code = 13 } },
            8 => blk: {
                any_late = true;
                break :blk .{ .time_exceeded_late = router };
            },
            else => blk: {
                any_late = true;
                break :blk .reply_late;
            },
        };
    }
    const opts: Options = .{
        .max_hops = n_hops,
        .probes_per_hop = src.valueRangeAtMost(u8, 1, 3),
        .timeout_ms = 2000,
        .parallel = src.valueRangeAtMost(u8, 2, max_parallel),
        .send_gap_ms = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => 100,
            1 => 1,
            else => 0,
        },
        .max_silent_hops = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => 1,
            1 => 2,
            else => null,
        },
    };
    var f: FakeTransport = .{ .behaviors = &beh, .gpa = gpa };
    defer f.deinit();
    var tr = try traceWith(gpa, f.transport(), f.dest, opts);
    defer tr.deinit(gpa);

    var reached = false;
    var unreach = false;
    for (tr.hops, 0..) |hop, h| {
        for (hop.probes) |p| {
            reached = reached or p.kind == .reply;
            unreach = unreach or p.kind == .dest_unreachable;
            if (h + 1 < tr.hops.len and (p.kind == .reply or p.kind == .dest_unreachable)) return error.TerminalBeforeTheEnd;
        }
    }
    if (reached != tr.reached or unreach != (tr.unreachable_code != null)) return error.SummaryDisagrees;
    for (beh[tr.hops.len..]) |b| switch (b) {
        .reply, .reply_late, .unreach => {
            fuzz_mark(.window_cut);
            break;
        },
        else => {},
    };

    if (any_late) return;
    var one = opts;
    one.parallel = 1;
    var fs: FakeTransport = .{ .behaviors = &beh, .gpa = gpa };
    defer fs.deinit();
    var seq = try traceWith(gpa, fs.transport(), fs.dest, one);
    defer seq.deinit(gpa);
    if (seq.hops.len != tr.hops.len) return error.WindowChangedTheHops;
    for (seq.probes, tr.probes) |a, b| {
        if (a.kind != b.kind) return error.WindowChangedTheAnswers;
        const same = if (a.address) |x| (if (b.address) |y| x.eql(y) else false) else b.address == null;
        if (!same or a.code != b.code) return error.WindowChangedTheAnswers;
    }
}

/// Hostile answers to UDP probes: an ICMP error with a valid checksum, quoting
/// something close to our probe with every field and length drawn, read by the
/// classic and the flow-stable rules; and error-queue entries the same way. An
/// answer must name our source port, and flow-stable our one destination port.
fn fuzzUdpAnswers(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const v6 = src.value(bool);
    const family: echo.Family = if (v6) .v6 else .v4;
    const dest: netaddr.Ip = if (v6) .{ .v6 = @splat(0x20) } else test_dest;
    var buf: [128]u8 = undefined;
    src.bytes(&buf);
    const ip_len: usize = if (v6) 40 else 20;
    const udp = echo.echo_header_len + ip_len;
    buf[0] = if (src.value(bool)) (if (v6) echo.v6.time_exceeded else echo.v4.time_exceeded) else (if (v6) echo.v6.dest_unreachable else echo.v4.dest_unreachable);
    if (v6) {
        buf[8] = 0x60;
        buf[14] = 17;
        @memcpy(buf[32..48], &dest.v6);
    } else {
        buf[8] = 0x45;
        buf[17] = 17;
        @memcpy(buf[24..28], &dest.v4);
    }
    const ident: u16 = 4321;
    if (src.valueRangeAtMost(u8, 0, 7) != 0) std.mem.writeInt(u16, buf[udp..][0..2], ident, .big);
    if (src.valueRangeAtMost(u8, 0, 7) != 0) std.mem.writeInt(u16, buf[udp + 2 ..][0..2], 33434, .big);
    const len = src.valueRangeAtMost(u8, 0, buf.len);
    if (!v6 and len >= 4) {
        std.mem.writeInt(u16, buf[2..4], 0, .big);
        std.mem.writeInt(u16, buf[2..4], echo.checksum(buf[0..len]), .big);
    }
    const from: ?netaddr.Ip = if (src.value(bool)) dest else if (src.value(bool)) router_a else null;
    var t = FlowFake{};
    for ([_]bool{ false, true }) |flow| {
        const p: Prober = .{
            .t = t.transport(),
            .dest = dest,
            .family = family,
            .method = .udp,
            .ident = ident,
            .payload_size = 24,
            .payload_fill = 0,
            .flow_stable = flow,
            .udp_port = 33434,
            .tcp_port = 0,
        };
        if (p.classify(buf[0..len], from)) |a| {
            fuzz_mark(.udp_answer);
            if (std.mem.readInt(u16, buf[udp..][0..2], .big) != ident) return error.NotOurSourcePort;
            if (flow and std.mem.readInt(u16, buf[udp + 2 ..][0..2], .big) != 33434) return error.NotOurFlow;
            if (a.probe.kind == .timeout) return error.AnswerWithoutAKind;
        }
    }

    var quote: [64]u8 = undefined;
    src.bytes(&quote);
    var out: [256]u8 = undefined;
    var info = testErrInfo(quote[0..src.index(quote.len + 1)], family, buf[0], buf[1], dest, router_a);
    switch (info.src) {
        .v4 => |*sa| sa.port = src.value(u16),
        .v6 => |*sa| sa.port = src.value(u16),
        .none => {},
    }
    const room = src.valueRangeAtMost(u16, 0, out.len);
    if (errQueuePacket(family, info, out[0..room], .{ .sport = ident, .flow_stable = src.value(bool) })) |pkt| {
        fuzz_mark(.udp_errq);
        if (pkt.len > room) return error.PastTheBuffer;
        if (icmpMessage(family, out[0..pkt.len], false)) |msg| _ = parseUdpError(family, msg);
    }
}

/// `MtrSet` on a network the fuzzer draws probe by probe: each answer is the
/// path's usual router for that TTL (shared by every destination), another
/// one, the destination, a late or lost answer, or damaged bytes; members
/// come and go between rounds. Checked after every round: no member ever
/// has more answers than probes at a hop, a shared hop always has a lower
/// member to come from, and a round sends at most one probe per member and
/// TTL.
fn fuzzMtrSet(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const Net = struct {
        src: *S,
        inner: FakeTransport = .{ .behaviors = &.{} },
        beh: [8]Behavior = @splat(.drop),
        sent: usize = 0,
        sent_to: [max_set_members * 8]struct { dest: netaddr.Ip, ttl: u8 } = undefined,
        garbage: [48]u8 = undefined,

        const Self = @This();
        const dests = [_]netaddr.Ip{ ip4(192, 0, 2, 11), ip4(192, 0, 2, 12), ip4(192, 0, 2, 13), ip4(192, 0, 2, 14) };
        const usual = [_]netaddr.Ip{ ip4(10, 1, 0, 1), ip4(10, 1, 1, 1), ip4(10, 1, 2, 1), ip4(10, 1, 3, 1), ip4(10, 1, 4, 1), ip4(10, 1, 5, 1) };

        fn transport(n: *Self) Transport {
            return .{ .ctx = n, .sendFn = SetFake.sendNone, .sendToFn = sendTo, .recvFn = recv, .nowFn = now };
        }
        fn sendTo(ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, packet: []const u8) TransportError!void {
            const n: *Self = @ptrCast(@alignCast(ctx));
            if (n.sent < n.sent_to.len) n.sent_to[n.sent] = .{ .dest = dest, .ttl = ttl };
            n.sent += 1;
            if (ttl == 0 or ttl > n.beh.len) return;
            const pick = n.src.value(u8);
            n.beh[ttl - 1] = switch (pick % 8) {
                0, 1, 2 => .{ .time_exceeded = usual[(ttl - 1) % usual.len] },
                3 => .{ .time_exceeded = ip4(10, 2, ttl, pick) },
                4 => .reply,
                5 => .{ .time_exceeded_late = usual[(ttl - 1) % usual.len] },
                6 => .drop,
                else => blk: {
                    n.src.bytes(&n.garbage);
                    break :blk .{ .garbage = &n.garbage };
                },
            };
            n.inner.dest = dest;
            n.inner.behaviors = &n.beh;
            try FakeTransport.sendImpl(&n.inner, ttl, packet);
        }
        fn recv(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
            const n: *Self = @ptrCast(@alignCast(ctx));
            return FakeTransport.recvImpl(&n.inner, buf, timeout_ns);
        }
        fn now(ctx: *anyopaque) u64 {
            const n: *Self = @ptrCast(@alignCast(ctx));
            return n.inner.clock;
        }
    };
    var net: Net = .{ .src = src };
    defer net.inner.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{
        .mtr = .{ .max_hops = 6, .interval_ms = 100, .timeout_ms = 200, .gap_ms = 0 },
        .settle_rounds = 1 + src.valueRangeAtMost(u8, 0, 2),
        .verify_every = src.valueRangeAtMost(u16, 0, 4),
    });
    defer set.deinit();
    var ids: [Net.dests.len]?u8 = @splat(null);
    for (0..1 + src.valueRangeAtMost(u8, 0, 7)) |_| {
        // Members come and go.
        const d = src.index(Net.dests.len);
        if (ids[d]) |id| {
            if (src.value(u8) < 40) {
                set.remove(id);
                ids[d] = null;
                fuzz_mark(.set_member_changed);
            }
        } else if (src.value(u8) < 200) {
            ids[d] = try set.add(Net.dests[d]);
        }
        const before = net.sent;
        try set.round(net.transport());
        // At most one probe per member and TTL this round.
        const round_sent = net.sent_to[@min(before, net.sent_to.len)..@min(net.sent, net.sent_to.len)];
        for (round_sent, 0..) |a, x| for (round_sent[x + 1 ..]) |b| {
            if (a.dest.eql(b.dest) and a.ttl == b.ttl) return error.TwoProbesOneHop;
        };
        net.sent = 0;
        for (set.members, 0..) |slot, i| {
            const mb = slot orelse continue;
            const shared = mb.sharedLastRound();
            for (mb.mtr.hops(), 0..) |h, k| {
                if (h.received > h.sent) return error.MoreAnswersThanProbes;
                if (shared[k]) {
                    const lower = for (set.members[0..i]) |o| {
                        if (o != null) break true;
                    } else false;
                    if (!lower) return error.SharedFromNobody;
                    fuzz_mark(.set_shared);
                }
                if (h.received > 0) fuzz_mark(.set_resolved);
            }
        }
    }
}

test "fuzz: MtrSet on a fuzzer-drawn network" {
    try testing.fuzz({}, fuzzScript(fuzzMtrSet), .{});
}

test "fuzz: hostile answers to UDP probes" {
    try testing.fuzz({}, fuzzScript(fuzzUdpAnswers), .{});
}

test "fuzz: probe window over a drawn path" {
    try testing.fuzz({}, fuzzScript(fuzzTraceWindow), .{});
}

test "fuzz: hop state machine, damaged corpus packet streams" {
    try testing.fuzz({}, fuzzScript(fuzzTracerouteMutated), .{});
}

test "fuzz driver: TRACEROUTE_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ fuzzTraceroute, .{ .prefix = "TRACEROUTE_FUZZ", .name = "traceroute", .scale = 4 } },
        .{ fuzzTracerouteMutated, .{ .prefix = "TRACEROUTE_FUZZ", .name = "traceroute-mutated", .scale = 4 } },
        .{ fuzzMtrSet, .{ .prefix = "TRACEROUTE_FUZZ", .name = "traceroute-mtrset", .scale = 4 } },
        .{ fuzzTraceWindow, .{ .prefix = "TRACEROUTE_FUZZ", .name = "traceroute-window", .scale = 4 } },
        .{ fuzzUdpAnswers, .{ .prefix = "TRACEROUTE_FUZZ", .name = "traceroute-udp-answers", .scale = 4 } },
    });
}

test "fuzz harness: 400 seeds in every test run, and they get everywhere" {
    fuzz_reach = @splat(0);
    inline for (.{ fuzzTraceroute, fuzzTracerouteMutated, fuzzMtrSet, fuzzTraceWindow, fuzzUdpAnswers }, 0..) |h, which| {
        for (0..400) |sd| {
            var prng = std.Random.DefaultPrng.init(sd);
            var rng: fuzz_driver.Rng = .{ .r = prng.random() };
            h(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                std.debug.print("traceroute harness {d} seed {d}: {t}\n", .{ which, sd, err });
                return err;
            };
        }
    }
    for (fuzz_reach, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 400 seeds\n", .{@as(FuzzLabel, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

// See kernel_oracle_test.zig / tools/interop.zig / tools/kernel_oracle.py.
test {
    _ = @import("kernel_oracle_test.zig");
}

// ── REV-1: error-queue POLLERR busy-spin ────────────────────────────────────

/// A UDP socket with IP_RECVERR, connected to a closed loopback port and
/// holding one queued ICMP port-unreachable error (POLLERR stays set until
/// the error queue is drained). No privileges needed.
fn testSocketWithQueuedError() !i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    const one: u32 = 1;
    if (linux.errno(linux.setsockopt(fd, linux.SOL.IP, linux.IP.RECVERR, @ptrCast(&one), @sizeOf(u32))) != .SUCCESS)
        return error.SkipZigTest;
    // A closed port: bind a second socket to port 0, read the port, close it.
    const probe_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(probe_rc) != .SUCCESS) return error.SkipZigTest;
    const pfd: i32 = @intCast(probe_rc);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(pfd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) {
        _ = linux.close(pfd);
        return error.SkipZigTest;
    }
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(pfd, @ptrCast(&sa), &len);
    _ = linux.close(pfd);
    if (linux.errno(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
    if (linux.errno(linux.sendto(fd, "x", 1, 0, null, 0)) != .SUCCESS) return error.SkipZigTest;
    return fd;
}

test "waiting with a queued socket error does not busy-spin (sweep REV-1)" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const fd = try testSocketWithQueuedError();
    defer _ = linux.close(fd);
    const sock: icmp.Socket = .{ .fd = fd, .family = .v4, .kind = .dgram, .ident = 0 };
    var wakeups: usize = 0;
    var buf: [2048]u8 = undefined;
    const t0: u64 = @intCast(icmp.monoNow());
    const deadline = t0 + 200 * std.time.ns_per_ms;
    while (true) {
        const now: u64 = @intCast(icmp.monoNow());
        if (now >= deadline) break;
        if (sock.recvMsg(&buf) != null) continue;
        waitForData(&sock, deadline - now, &wakeups);
    }
    // Counted, not timed: without the drain this is in the hundreds of
    // thousands; with it the queued entry is consumed on the first wakeup.
    try testing.expect(wakeups < 20);
}

// ── sweep audit GX (gxa-b): waitForData bound, wake-up and wiring ───────────

/// Unconnected non-blocking UDP socket with IP_RECVERR.
fn gxUdpSocket() !i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(rc);
    errdefer _ = linux.close(fd);
    const one: u32 = 1;
    if (linux.errno(linux.setsockopt(fd, linux.SOL.IP, linux.IP.RECVERR, @ptrCast(&one), @sizeOf(u32))) != .SUCCESS)
        return error.SkipZigTest;
    return fd;
}

/// Loopback address of a port nobody listens on (bind, read, close).
fn gxClosedPort() !linux.sockaddr.in {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const pfd: i32 = @intCast(rc);
    defer _ = linux.close(pfd);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(pfd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(pfd, @ptrCast(&sa), &len);
    return sa;
}

fn gxThreadCpuNs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.THREAD_CPUTIME_ID, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

test "waitForData drains exactly max_errq_drain error-queue entries per wakeup (sweep audit GX-A)" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const extra = 36;
    const fd = try gxUdpSocket();
    defer _ = linux.close(fd);
    var sa = try gxClosedPort();
    // Each datagram that goes out to the closed port queues one ICMP error
    // (loopback is exempt from ICMP rate limits). A send that finds the
    // socket's pending error (ECONNREFUSED) reports it instead of sending, so
    // count only the sends that succeeded.
    var sent: usize = 0;
    var tries: usize = 0;
    while (sent < max_errq_drain + extra) : (tries += 1) {
        if (tries > 10 * (max_errq_drain + extra)) return error.SkipZigTest;
        if (linux.errno(linux.sendto(fd, "x", 1, 0, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) == .SUCCESS) sent += 1;
    }
    const sock: icmp.Socket = .{ .fd = fd, .family = .v4, .kind = .dgram, .ident = 0 };
    var wakeups: usize = 0;
    waitForData(&sock, std.time.ns_per_s, &wakeups);
    try testing.expectEqual(@as(usize, 1), wakeups);
    var scratch: [512]u8 = undefined;
    var left: usize = 0;
    while (sock.recvErr(&scratch) != null) left += 1;
    try testing.expectEqual(@as(usize, extra), left);
}

test "waitForData returns at once when a datagram is readable (sweep audit GX-B)" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const fd = try gxUdpSocket();
    defer _ = linux.close(fd);
    var sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(fd, @ptrCast(&sa), &len);
    if (linux.errno(linux.sendto(fd, "x", 1, 0, @ptrCast(&sa), @sizeOf(linux.sockaddr.in))) != .SUCCESS)
        return error.SkipZigTest;
    const sock: icmp.Socket = .{ .fd = fd, .family = .v4, .kind = .dgram, .ident = 0 };
    var wakeups: usize = 0;
    const wait_ns: u64 = 2 * std.time.ns_per_s;
    const t0: u64 = @intCast(icmp.monoNow());
    waitForData(&sock, wait_ns, &wakeups);
    const elapsed = @as(u64, @intCast(icmp.monoNow())) - t0;
    // Relative to the wait asked for: a poll that ignores POLLIN sleeps all of it.
    try testing.expect(elapsed < wait_ns / 2);
    try testing.expectEqual(@as(usize, 1), wakeups);
}

test "waiting 1.2 s with a queued socket error wakes a handful of times (sweep audit GX-C)" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const fd = try testSocketWithQueuedError();
    defer _ = linux.close(fd);
    const sock: icmp.Socket = .{ .fd = fd, .family = .v4, .kind = .dgram, .ident = 0 };
    var wakeups: usize = 0;
    var buf: [2048]u8 = undefined;
    const deadline: u64 = @as(u64, @intCast(icmp.monoNow())) + 1200 * std.time.ns_per_ms;
    while (true) {
        const now: u64 = @intCast(icmp.monoNow());
        if (now >= deadline) break;
        if (sock.recvMsg(&buf) != null) continue;
        waitForData(&sock, deadline - now, &wakeups);
    }
    // A wait longer than one second must reach ppoll as sec + nsec (an
    // invalid timespec returns at once and spins); counted, not timed.
    try testing.expect(wakeups < 20);
}

test "LinuxTransport.recvImpl with a queued socket error waits instead of spinning (sweep audit GX-D)" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const fd = try testSocketWithQueuedError();
    var lt: LinuxTransport = .{
        .sock = .{ .fd = fd, .family = .v4, .kind = .dgram, .ident = 0 },
        .dest = .{ .v4 = std.mem.zeroes(linux.sockaddr.in) },
    };
    defer _ = linux.close(fd);
    var buf: [2048]u8 = undefined;
    const cpu0 = gxThreadCpuNs();
    const wall0: u64 = @intCast(icmp.monoNow());
    const got = try LinuxTransport.recvImpl(&lt, &buf, 300 * std.time.ns_per_ms);
    const wall = @as(u64, @intCast(icmp.monoNow())) - wall0;
    const cpu = gxThreadCpuNs() - cpu0;
    try testing.expect(got == null);
    // A spinning wait burns the whole wall time on the CPU; a blocked one almost none.
    try testing.expect(cpu < wall / 2);
}

// ── mutation audit 2026-11-27: killing tests (expected values from RFC 792 / 4443 / 4884 / 4950 / 5837, the doc comments and SPEC) ──

fn mtNullSend(_: *anyopaque, _: u8, _: []const u8) TransportError!void {}
fn mtNullSendUdp(_: *anyopaque, _: u8, _: u16, _: []const u8) TransportError!void {}
fn mtNullSendTcp(_: *anyopaque, _: u8, _: u16, _: u16) TransportError!void {}
fn mtNullSendTo(_: *anyopaque, _: netaddr.Ip, _: u8, _: []const u8) TransportError!void {}
fn mtNullSendUdpTo(_: *anyopaque, _: netaddr.Ip, _: u8, _: u16, _: []const u8) TransportError!void {}
fn mtNullSendTcpTo(_: *anyopaque, _: netaddr.Ip, _: u8, _: u16, _: u16) TransportError!void {}
fn mtNullRecv(_: *anyopaque, _: []u8, _: u64) TransportError!?Packet {
    return null;
}
fn mtNullRecvTcp(_: *anyopaque, _: u64) TransportError!?TcpEvent {
    return null;
}
fn mtNow(_: *anyopaque) u64 {
    return 1_000_000;
}
var mt_dummy: u8 = 0;

fn mtBase() Transport {
    return .{ .ctx = &mt_dummy, .sendFn = mtNullSend, .recvFn = mtNullRecv, .nowFn = mtNow };
}

/// ICMP error message with an RFC 4884 extension structure.
fn mtExtMsg(family: echo.Family, out: []u8, words: u8, orig_len: usize, objs: []const u8, cks_zero: bool, rsvd: u8) []u8 {
    @memset(out, 0);
    out[0] = if (family == .v4) echo.v4.time_exceeded else echo.v6.time_exceeded;
    if (family == .v4) out[5] = words else out[4] = words;
    const off = echo.echo_header_len + orig_len;
    out[off] = 0x20;
    out[off + 1] = rsvd;
    @memcpy(out[off + 4 ..][0..objs.len], objs);
    const ext = out[off .. off + 4 + objs.len];
    if (!cks_zero) std.mem.writeInt(u16, ext[2..4], echo.checksum(ext), .big);
    return out[0 .. off + 4 + objs.len];
}

fn mtObj(out: []u8, class: u8, ctype: u8, body: []const u8) usize {
    std.mem.writeInt(u16, out[0..2], @intCast(4 + body.len), .big);
    out[2] = class;
    out[3] = ctype;
    @memcpy(out[4..][0..body.len], body);
    return 4 + body.len;
}

fn mtMpls(label: u32, tc: u32, bottom: bool, ttl: u32) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, (label << 12) | (tc << 9) | (@as(u32, @intFromBool(bottom)) << 8) | ttl, .big);
    return b;
}

test "mutation 2026-11-27: Options.validate: every limit is inclusive and the run-time product is bounded exactly" {
    const bad = error.InvalidOptions;
    try (Options{ .probes_per_hop = max_probes_per_hop }).validate();
    try testing.expectError(bad, (Options{ .probes_per_hop = max_probes_per_hop + 1 }).validate());
    try (Options{ .payload_size = max_payload }).validate();
    try testing.expectError(bad, (Options{ .payload_size = max_payload + 1 }).validate());
    // flow-stable UDP carries two 16-bit words in the payload: 4 bytes are enough, 3 are not
    try (Options{ .method = .udp, .flow_stable = true, .payload_size = min_flow_payload }).validate();
    try testing.expectError(bad, (Options{ .method = .udp, .flow_stable = true, .payload_size = min_flow_payload - 1 }).validate());
    // the UDP port base means nothing to an ICMP trace, flow-stable or not
    try (Options{ .udp_port_base = 0 }).validate();
    try (Options{ .udp_port_base = 65535 }).validate();
    try (Options{ .flow_stable = true, .udp_port_base = 0 }).validate();
    // 30 hops x 3 probes x 20 s = max_run_ms exactly
    try (Options{ .timeout_ms = 20_000 }).validate();
    try testing.expectError(bad, (Options{ .timeout_ms = 20_001 }).validate());
    try (Options{ .max_hops = 1, .probes_per_hop = 1, .timeout_ms = max_run_ms }).validate();
    try testing.expectError(bad, (Options{ .max_hops = 1, .probes_per_hop = 1, .timeout_ms = max_run_ms + 1 }).validate());
}

test "mutation 2026-11-27: MtrOptions / MtrSetOptions validate: inclusive limits, the UDP port window, the TCP attempt bound" {
    const bad = error.InvalidOptions;
    try (MtrOptions{ .first_ttl = 1, .max_hops = 1 }).validate();
    try (MtrOptions{ .timeout_ms = max_mtr_timeout_ms }).validate();
    try (MtrOptions{ .gap_ms = 1000 }).validate();
    try testing.expectError(bad, (MtrOptions{ .gap_ms = 1001 }).validate());
    try testing.expectError(bad, (MtrOptions{ .timeout_ms = max_mtr_timeout_ms + 1 }).validate());
    // two rounds' windows of every member must fit above the UDP port base; ICMP ignores the base
    try (MtrOptions{ .udp_port_base = 65535 }).validate();
    const cap: u32 = 30;
    const edge: u16 = @intCast(65536 - 2 * max_set_members * cap);
    try (MtrOptions{ .method = .udp, .udp_port_base = edge }).validate();
    try testing.expectError(bad, (MtrOptions{ .method = .udp, .udp_port_base = edge + 1 }).validate());
    // the TCP attempts a transport keeps open must outlast the timeout: gap * attempts >= timeout
    const attempts: u32 = LinuxTransport.max_tcp_attempts;
    try (MtrSetOptions{ .mtr = .{ .method = .tcp, .gap_ms = 4, .timeout_ms = 4 * attempts } }).validate();
    try testing.expectError(bad, (MtrSetOptions{ .mtr = .{ .method = .tcp, .gap_ms = 4, .timeout_ms = 4 * attempts + 1 } }).validate());
}

test "mutation 2026-11-27: MtrOptions.wireBase: ICMP windows follow the sequence base, classic UDP stays above its port base" {
    const o: MtrOptions = .{ .seq_base = 100 };
    try testing.expectEqual(@as(u16, 100), o.wireBase(0, 30));
    try testing.expectEqual(@as(u16, 160), o.wireBase(2, 30));
    const w: MtrOptions = .{ .seq_base = 0xfff0 };
    try testing.expectEqual(@as(u16, 0xfff0) +% 60, w.wireBase(2, 30)); // wraps
    // classic UDP: base + (windows * window) modulo the room above the base
    const u: MtrOptions = .{ .method = .udp, .udp_port_base = 65000 };
    try testing.expectEqual(@as(u16, 65000), u.wireBase(0, 1));
    try testing.expectEqual(@as(u16, 65001), u.wireBase(1, 1));
    try testing.expectEqual(@as(u16, 65000), u.wireBase(536, 1)); // 65536 - 65000 = 536 ports: the window wraps to the base
    try testing.expectEqual(@as(u16, 65001), u.wireBase(537, 1));
    // flow-stable UDP: the id is a checksum, never 0 or 0xffff, and it moves with the sequence base
    const fs: MtrOptions = .{ .method = .udp, .flow_stable = true, .seq_base = 0 };
    try testing.expectEqual(@as(u16, 1), fs.wireBase(0, 30));
    try testing.expectEqual(@as(u16, 61), fs.wireBase(2, 30));
    const fs2: MtrOptions = .{ .method = .udp, .flow_stable = true, .seq_base = 5 };
    try testing.expectEqual(@as(u16, 66), fs2.wireBase(2, 30));
    var seq: u32 = 0;
    while (seq < 0x10000) : (seq += 997) {
        const o2: MtrOptions = .{ .method = .udp, .flow_stable = true, .seq_base = @intCast(seq) };
        const b = o2.wireBase(3, 30);
        try testing.expect(b >= 1 and @as(u32, b) + 29 <= 0xfffe);
    }
}

test "mutation 2026-11-27: slotOf: only the sent window maps to a slot" {
    try testing.expectEqual(@as(?usize, 2), slotOf(3, 1, 3));
    try testing.expectEqual(@as(?usize, null), slotOf(4, 1, 3));
    try testing.expectEqual(@as(?usize, 1), slotOf(0, 0xffff, 3));
    try testing.expectEqual(@as(?usize, null), slotOf(0, 1, 3)); // below the base wraps far past the window
}

test "mutation 2026-11-27: extensionObjects: a bare header is a structure, a zero checksum means not computed, v6 counts in 8 bytes" {
    var buf: [512]u8 = undefined;
    const m0 = mtExtMsg(.v4, &buf, 32, 128, "", false, 0);
    try testing.expectEqual(@as(usize, 0), extensionObjects(.v4, m0).?.len);
    try testing.expect(extensionObjects(.v4, m0[0 .. m0.len - 1]) == null);
    const m1 = mtExtMsg(.v4, &buf, 32, 128, "", true, 0xff);
    try testing.expect(extensionObjects(.v4, m1) != null);
    const m2 = mtExtMsg(.v6, &buf, 17, 136, "", false, 0);
    try testing.expect(extensionObjects(.v6, m2) != null);
    // a length of 31 words is 124 bytes: below the 128 of RFC 4884 §4.5
    const m3 = mtExtMsg(.v4, &buf, 31, 124, "", false, 0);
    try testing.expect(extensionObjects(.v4, m3) == null);
}

test "mutation 2026-11-27: mplsOf: objects are skipped by their length, entries read 4 bytes at a time, S is bit 8" {
    var buf: [512]u8 = undefined;
    var objs: [128]u8 = undefined;
    var n: usize = 0;
    n += mtObj(objs[n..], 9, 9, &.{ 1, 2, 3, 4 }); // 8 bytes, not ours
    n += mtObj(objs[n..], 9, 9, &.{}); // 4 bytes, empty
    n += mtObj(objs[n..], 2, 1, &mtMpls(5, 1, true, 3)); // class 2 is not MPLS
    const e1 = mtMpls(0x12345, 5, false, 0xff); // S = 0, TTL has bit 7 set
    const e2 = mtMpls(0x00abc, 0, true, 1);
    var body: [11]u8 = undefined;
    @memcpy(body[0..4], &e1);
    @memcpy(body[4..8], &e2);
    @memcpy(body[8..11], "\xaa\xbb\xcc"); // 3 trailing bytes are no entry
    n += mtObj(objs[n..], 1, 1, &body);
    const s = mplsOf(.v4, mtExtMsg(.v4, &buf, 32, 128, objs[0..n], false, 0));
    try testing.expectEqual(@as(u8, 2), s.len);
    try testing.expectEqual(@as(u20, 0x12345), s.entries[0].label);
    try testing.expectEqual(@as(u3, 5), s.entries[0].tc);
    try testing.expect(!s.entries[0].bottom);
    try testing.expectEqual(@as(u8, 0xff), s.entries[0].ttl);
    try testing.expectEqual(@as(u20, 0xabc), s.entries[1].label);
    try testing.expect(s.entries[1].bottom);
    try testing.expectEqual(@as(u8, 1), s.entries[1].ttl);
    // an object shorter than its own header ends the walk (len 3 and len 0, each "class 1 type 1")
    const short3 = [_]u8{ 0, 3, 1, 1, 0, 0, 0, 1 };
    try testing.expectEqual(@as(u8, 0), mplsOf(.v4, mtExtMsg(.v4, &buf, 32, 128, &short3, false, 0)).len);
    const short0 = [_]u8{ 0, 0, 1, 1, 0, 0, 0, 1 };
    try testing.expectEqual(@as(u8, 0), mplsOf(.v4, mtExtMsg(.v4, &buf, 32, 128, &short0, false, 0)).len);
}

test "mutation 2026-11-27: ifInfoOf: one object per role, names trimmed of padding, AFI of the family, lengths in 4s" {
    var buf: [512]u8 = undefined;
    var objs: [128]u8 = undefined;
    var n: usize = 0;
    // two next-hop objects (role 3): the set is illegal (RFC 5837 §4.5) and dropped
    n += mtObj(objs[n..], 2, 0xC8, &.{ 0, 0, 0, 1 });
    n += mtObj(objs[n..], 2, 0xC8, &.{ 0, 0, 0, 2 });
    try testing.expectEqual(@as(u8, 0), ifInfoOf(.v4, mtExtMsg(.v4, &buf, 32, 128, objs[0..n], false, 0)).len);
    // a name that is all padding is empty; one with text keeps exactly the text
    n = mtObj(&objs, 2, 0x02, &.{ 4, 0, 0, 0 });
    var s = ifInfoOf(.v4, mtExtMsg(.v4, &buf, 32, 128, objs[0..n], false, 0));
    try testing.expectEqual(@as(u8, 1), s.len);
    try testing.expectEqual(@as(u8, 0), s.items[0].name_len);
    n = mtObj(&objs, 2, 0x02, &.{ 4, 'a', 'b', 0 });
    s = ifInfoOf(.v4, mtExtMsg(.v4, &buf, 32, 128, objs[0..n], false, 0));
    try testing.expectEqualStrings("ab", s.items[0].nameSlice());
    // a name sub-object whose length is not a multiple of 4 ends the walk
    n = mtObj(&objs, 2, 0x02, &.{ 6, 'a', 'b', 'c', 'd', 0, 0, 0 });
    try testing.expectEqual(@as(u8, 0), ifInfoOf(.v4, mtExtMsg(.v4, &buf, 32, 128, objs[0..n], false, 0)).len);
    // IPv6 carries AFI 2: an address object with AFI 1 is damaged
    var body6: [20]u8 = @splat(0);
    body6[1] = 1;
    n = mtObj(&objs, 2, 0x04, &body6);
    try testing.expectEqual(@as(u8, 0), ifInfoOf(.v6, mtExtMsg(.v6, &buf, 16, 128, objs[0..n], false, 0)).len);
    body6[1] = 2;
    n = mtObj(&objs, 2, 0x04, &body6);
    try testing.expectEqual(@as(u8, 1), ifInfoOf(.v6, mtExtMsg(.v6, &buf, 16, 128, objs[0..n], false, 0)).len);
}

fn mtUdpErr(out: []u8, ihl_words: u8, sport: u16, dport: u16, dst: [4]u8) []u8 {
    @memset(out, 0);
    out[0] = echo.v4.time_exceeded;
    const q = out[8..];
    q[0] = 0x40 | ihl_words;
    q[9] = 17;
    @memcpy(q[16..20], &dst);
    const u = q[@as(usize, ihl_words) * 4 ..];
    std.mem.writeInt(u16, u[0..2], sport, .big);
    std.mem.writeInt(u16, u[2..4], dport, .big);
    return out[0 .. 8 + @as(usize, ihl_words) * 4 + 8];
}

test "mutation 2026-11-27: parseUdpError honours the quoted header's own length (IHL) and refuses an impossible one" {
    var buf: [128]u8 = undefined;
    const e5 = parseUdpError(.v4, mtUdpErr(&buf, 5, 0x1111, 33440, .{ 192, 0, 2, 99 })).?;
    try testing.expectEqual(@as(u16, 0x1111), e5.sport);
    try testing.expectEqual(@as(u16, 33440), e5.dport);
    // a quoted header with options (IHL 6): the UDP header starts at byte 24
    const e6 = parseUdpError(.v4, mtUdpErr(&buf, 6, 0x2222, 33441, .{ 192, 0, 2, 99 })).?;
    try testing.expectEqual(@as(u16, 0x2222), e6.sport);
    try testing.expectEqual(@as(u16, 33441), e6.dport);
    // IHL 4 is no IPv4 header
    try testing.expect(parseUdpError(.v4, mtUdpErr(&buf, 4, 1, 2, .{ 192, 0, 2, 99 })) == null);
}

test "mutation 2026-11-27: icmpMessage: IPv4 header length is read from the packet, an 8-byte ICMP message is whole, IPv6 is never stripped" {
    var pkt: [32]u8 = @splat(0);
    pkt[0] = 0x46; // IHL 6
    try echo.writeEchoRequest(.v4, pkt[24..32], 1, 2);
    try testing.expectEqual(@as(usize, 8), icmpMessage(.v4, &pkt, true).?.len);
    var p4: [24]u8 = @splat(0);
    p4[0] = 0x44; // IHL 4: no valid header, although a valid ICMP message sits 16 bytes in
    try echo.writeEchoRequest(.v4, p4[16..24], 1, 2);
    try testing.expect(icmpMessage(.v4, &p4, true) == null);
    // IPv6 sockets never deliver the IP header: the flag changes nothing
    var m6: [8]u8 = @splat(0);
    try echo.writeEchoRequest(.v6, &m6, 1, 2);
    try testing.expectEqual(@as(usize, 8), icmpMessage(.v6, &m6, true).?.len);
}

test "mutation 2026-11-27: classifyIcmp: an Echo Reply counts from the destination only, MPLS and quoted v6 destination are kept" {
    var f: FakeTransport = .{ .behaviors = &.{} };
    defer f.deinit();
    var req: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &req, 0x7472, 5);
    const reply = try f.buildEchoReply(&req);
    defer f.gpa.free(reply);
    const msg = icmpMessage(.v4, reply, false).?;
    // from someone else: ignored
    try testing.expect(classifyIcmp(.v4, reply, false, msg, 0x7472, false, test_dest, router_a) == null);
    // from the destination: a reply; with no source known the address is the destination's
    const a = classifyIcmp(.v4, reply, false, msg, 0x7472, false, test_dest, test_dest).?;
    try testing.expect(a.probe.address.?.eql(test_dest));
    const b = classifyIcmp(.v4, reply, false, msg, 0x7472, false, test_dest, null).?;
    try testing.expect(b.probe.address.?.eql(test_dest));
    // a router's Time Exceeded quoting a datagram with an MPLS extension (RFC 4950) keeps its stack
    var objs: [32]u8 = undefined;
    const n = mtObj(&objs, 1, 1, &mtMpls(777, 0, true, 9));
    var big: [256]u8 = undefined;
    const em = mtExtMsg(.v4, &big, 32, 128, objs[0..n], false, 0);
    em[8] = 0x45;
    @memcpy(em[8 + 16 ..][0..4], &[4]u8{ 192, 0, 2, 99 });
    @memcpy(em[8 + 20 ..][0..8], req[0..8]);
    std.mem.writeInt(u16, em[2..4], 0, .big);
    std.mem.writeInt(u16, em[2..4], echo.checksum(em), .big);
    const m2 = icmpMessage(.v4, em, false).?;
    const t = classifyIcmp(.v4, em, false, m2, 0x7472, false, test_dest, router_a).?;
    try testing.expectEqual(@as(u8, 1), t.probe.mpls.len);
    try testing.expectEqual(@as(u20, 777), t.probe.mpls.entries[0].label);
    // IPv6: an error quoting another destination is not ours
    var f6: FakeTransport = .{ .behaviors = &.{}, .family = .v6, .dest = .{ .v6 = @as([16]u8, @splat(0)) } };
    defer f6.deinit();
    var req6: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v6, &req6, 0x7472, 5);
    const err6 = try f6.buildError(echo.v6.time_exceeded, 0, &req6);
    defer f6.gpa.free(err6);
    var other: [16]u8 = @splat(0);
    other[15] = 7;
    const m6 = icmpMessage(.v6, err6, false).?;
    try testing.expect(classifyIcmp(.v6, err6, false, m6, 0x7472, false, .{ .v6 = other }, router_a) == null);
}

test "mutation 2026-11-27: MtrHop statistics from recorded probes" {
    var h: MtrHop = .{ .ttl = 1 };
    h.record(.{}); // a lost probe
    try testing.expectEqual(@as(u32, 1000), h.lossPermille());
    h.record(.{ .kind = .time_exceeded, .rtt_ns = 5_000, .address = router_a });
    h.record(.{ .kind = .time_exceeded, .rtt_ns = 3_000, .address = router_b });
    h.record(.{ .kind = .time_exceeded, .rtt_ns = 3_000, .address = router_c });
    try testing.expectEqual(@as(u32, 4), h.sent);
    try testing.expectEqual(@as(u32, 3), h.received);
    try testing.expectEqual(@as(u32, 250), h.lossPermille());
    try testing.expectEqual(@as(?u64, 3_666), h.avgNs());
    try testing.expectEqual(@as(?u64, 3_000), h.best_ns);
    try testing.expectEqual(@as(?u64, 5_000), h.worst_ns);
    try testing.expectEqual(@as(?u64, 3_000), h.last_ns);
    // consecutive differences: |3000 - 5000| = 2000, |3000 - 3000| = 0
    try testing.expectEqual(@as(?u64, 1_000), h.jitterNs());
    try testing.expectEqual(@as(u64, 2_000), h.worst_jitter_ns);
    // RFC 3550 A.8: J = 0 + (2000 - 0) / 16 = 125, then 125 - (125 - 0) / 16 = 118
    try testing.expectEqual(@as(u64, 118), h.interarrival_jitter_ns);
    try testing.expectEqual(@as(?u8, null), h.unreachable_code);
    try testing.expectEqual(@as(u8, 3), h.address_count);
    h.record(.{ .kind = .dest_unreachable, .code = 13, .rtt_ns = 4_000, .address = ip4(1, 1, 1, 1) });
    h.record(.{ .kind = .time_exceeded, .rtt_ns = 4_000, .address = ip4(2, 2, 2, 2) });
    try testing.expectEqual(@as(?u8, 13), h.unreachable_code);
    try testing.expectEqual(@as(u8, max_mtr_addresses), h.address_count); // a fifth responder is not kept
    try testing.expect(h.address.?.eql(ip4(2, 2, 2, 2)));
    // sums that saturated: no variance, never an underflow; an enormous one clamps
    const sat: MtrHop = .{ .ttl = 1, .received = 2, .sum_ns = std.math.maxInt(u64), .sumsq_ns2 = 1 };
    try testing.expectEqual(@as(?u64, 0), sat.stddevNs());
    const huge: MtrHop = .{ .ttl = 1, .received = 2, .sum_ns = 0, .sumsq_ns2 = std.math.maxInt(u128) };
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), huge.stddevNs());
    const inf: MtrHop = .{ .ttl = 1, .received = 1, .sum_ln_ns = 1000 };
    try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), inf.geomeanNs());
    const one: MtrHop = .{ .ttl = 1, .sent = 1 };
    try testing.expectEqual(@as(u32, 1000), one.lossPermille());
    try testing.expectEqual(@as(?u64, null), (MtrHop{ .ttl = 1 }).avgNs());
}

fn mtQueueTE(f: *FakeTransport, seq: u16, from: netaddr.Ip, arrival: u64) !void {
    var req: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &req, 0x7472, seq);
    const bytes = try f.buildError(echo.v4.time_exceeded, 0, &req);
    try f.queue.append(f.gpa, .{ .arrival = arrival, .from = from, .bytes = bytes });
}

test "mutation 2026-11-27: Mtr: a round is paced by gap_ms and ends at the timeout when dark" {
    var f: FakeTransport = .{ .behaviors = &.{} };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 3, .gap_ms = 50, .timeout_ms = 400 });
    defer m.deinit();
    const t0 = f.clock;
    try m.round(f.transport());
    try testing.expectEqual((2 * 50 + 400) * std.time.ns_per_ms, f.clock - t0);
}

test "mutation 2026-11-27: Mtr: RTTs are send to answer, a complete round ends early, the first answer to a slot wins" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 3 });
    defer m.deinit();
    // a competing answer for slot 0 that arrives before the router's own
    try mtQueueTE(&f, m.opts.seq_base, router_c, f.clock + 500_000);
    const t0 = f.clock;
    try m.round(f.transport());
    try testing.expect(f.clock - t0 < 100 * std.time.ns_per_ms); // everything answered: no wait for timeout_ms
    try testing.expect(m.hop_buf[0].address.?.eql(router_c));
    try testing.expectEqual(@as(?u64, 500_000), m.hop_buf[0].last_ns);
    try testing.expectEqual(@as(?u64, 2 * std.time.ns_per_ms), m.hop_buf[1].last_ns);
    try testing.expectEqual(@as(?u64, 3 * std.time.ns_per_ms), m.hop_buf[2].last_ns);
}

test "mutation 2026-11-27: Mtr: each round has its own window of cap ids, a path end is kept through a lost probe" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply, .{ .time_exceeded = router_c }, .{ .time_exceeded = router_c } } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 5, .interval_ms = 100, .max_unknown = 5 });
    defer m.deinit();
    try m.round(f.transport());
    try testing.expectEqual(@as(usize, 5), f.sent.items.len);
    // the answers beyond the path's end are not part of the last round either
    try testing.expectEqual(Probe.Kind.timeout, m.last_buf[3].kind);
    try testing.expectEqual(Probe.Kind.timeout, m.last_buf[4].kind);
    try testing.expectEqual(@as(?usize, 2), m.end);
    // round 2: spoofs whose ids lie in the window past this round's three probes are not answers
    const win2 = m.opts.seq_base +% 5;
    const at = m.last_start.? + 100 * std.time.ns_per_ms + 5 * std.time.ns_per_ms;
    try mtQueueTE(&f, win2 +% 3, router_c, at);
    try mtQueueTE(&f, win2 +% 4, router_c, at);
    try m.round(f.transport());
    try testing.expectEqual(@as(usize, 8), f.sent.items.len); // 3 probes (to the path's end), not 5, and not more
    try testing.expectEqual(win2, f.sent.items[5].seq);
    try testing.expectEqual(@as(u64, 2), m.rounds);
    // round 3: the destination's reply is lost: the end stays; a router answers there: the path grew
    var lost = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .drop };
    f.behaviors = &lost;
    try m.round(f.transport());
    try testing.expectEqual(@as(?usize, 2), m.end);
    lost[2] = .{ .time_exceeded = router_c };
    try m.round(f.transport());
    try testing.expectEqual(@as(?usize, null), m.end);
    // reset forgets everything, including the last round's probes and the destination's reply
    try testing.expect(!m.reached());
    m.reset();
    try testing.expectEqual(Probe.Kind.timeout, m.last_buf[0].kind);
    try testing.expect(!m.end_reply);
}

test "mutation 2026-11-27: Mtr: the destination's reply sets the end flag and reset clears it" {
    var f: FakeTransport = .{ .behaviors = &.{ .{ .time_exceeded = router_a }, .reply } };
    defer f.deinit();
    var m = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 4 });
    defer m.deinit();
    try m.round(f.transport());
    try testing.expect(m.end_reply);
    try testing.expect(m.reached());
    m.reset();
    try testing.expect(!m.end_reply);
    try testing.expect(m.last_buf[0].kind == .timeout and m.last_buf[1].kind == .timeout);
    try testing.expectEqual(@as(u64, 0), m.rounds);
}

test "mutation 2026-11-27: Mtr.round and MtrSet.round refuse a transport that lacks what the method needs" {
    const bad = error.SendFailed;
    var udp = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 2, .method = .udp });
    defer udp.deinit();
    var t = mtBase();
    try testing.expectError(bad, udp.round(t)); // no sendUdpFn
    t.sendUdpFn = mtNullSendUdp;
    try udp.round(t); // classic UDP needs no flow source
    var fs = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 2, .method = .udp, .flow_stable = true });
    defer fs.deinit();
    try testing.expectError(bad, fs.round(t)); // flow-stable UDP needs the flow source of the destination's family
    t.flow_source = ip4(192, 0, 2, 1);
    try fs.round(t);
    var tcp = try Mtr.init(testing.allocator, test_dest, .{ .max_hops = 2, .method = .tcp });
    defer tcp.deinit();
    var tt = mtBase();
    tt.sendTcpFn = mtNullSendTcp;
    try testing.expectError(bad, tcp.round(tt));
    tt.sendTcpFn = null;
    tt.recvTcpFn = mtNullRecvTcp;
    try testing.expectError(bad, tcp.round(tt));
    tt.sendTcpFn = mtNullSendTcp;
    try tcp.round(tt);

    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .method = .udp, .max_hops = 3 } });
    defer set.deinit();
    try testing.expectError(bad, set.round(mtBase()));
    var ts = mtBase();
    ts.sendUdpToFn = mtNullSendUdpTo;
    try set.round(ts);
    set.opts.mtr.max_hops = 10; // the options of a round must match the member buffers
    try testing.expectError(bad, set.round(ts));
    var tset = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .method = .tcp, .max_hops = 3, .gap_ms = 20, .timeout_ms = 1000 } });
    defer tset.deinit();
    var tc = mtBase();
    tc.sendTcpToFn = mtNullSendTcpTo;
    try testing.expectError(bad, tset.round(tc)); // no recvTcpFn
    tc.recvTcpFn = mtNullRecvTcp;
    try tset.round(tc);
    // ids past the member table are no members
    set.remove(max_set_members);
    try testing.expect(set.member(max_set_members) == null);
}

const Lossy = struct {
    f: *FakeTransport,
    mask: u64,
    n: u6 = 0,
    fail_at: ?u6 = null,

    fn transport(l: *Lossy) Transport {
        var t = l.f.transport();
        t.ctx = l;
        t.sendFn = send;
        t.recvFn = recv;
        t.nowFn = now;
        return t;
    }
    fn send(ctx: *anyopaque, ttl: u8, packet: []const u8) TransportError!void {
        const l: *Lossy = @ptrCast(@alignCast(ctx));
        const lost = (l.mask >> l.n) & 1 == 1;
        const fail = l.fail_at != null and l.fail_at.? == l.n;
        l.n += 1;
        if (fail) return error.SendFailed;
        if (lost) return;
        return FakeTransport.sendImpl(l.f, ttl, packet);
    }
    fn recv(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
        const l: *Lossy = @ptrCast(@alignCast(ctx));
        return FakeTransport.recvImpl(l.f, buf, timeout_ns);
    }
    fn now(ctx: *anyopaque) u64 {
        const l: *Lossy = @ptrCast(@alignCast(ctx));
        return l.f.clock;
    }
};

test "mutation 2026-11-27: max_silent_hops: a hop answered by either of its probes is not silent, an answer resets the count" {
    const bh = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c } };
    // 2 probes a hop; hop 2 answers by its second probe only (the first send, #2, is lost)
    var f1: FakeTransport = .{ .behaviors = &bh };
    defer f1.deinit();
    var l1: Lossy = .{ .f = &f1, .mask = 1 << 2 };
    var t1 = try traceWith(testing.allocator, l1.transport(), test_dest, .{ .max_hops = 3, .probes_per_hop = 2, .timeout_ms = 10, .max_silent_hops = 1 });
    defer t1.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), t1.hops.len);
    // ... and by its first probe only (send #3 lost)
    var f2: FakeTransport = .{ .behaviors = &bh };
    defer f2.deinit();
    var l2: Lossy = .{ .f = &f2, .mask = 1 << 3 };
    var t2 = try traceWith(testing.allocator, l2.transport(), test_dest, .{ .max_hops = 3, .probes_per_hop = 2, .timeout_ms = 10, .max_silent_hops = 1 });
    defer t2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), t2.hops.len);
    // dark, answered, dark, answered with max_silent_hops = 2: the answer in between resets the run
    const bh4 = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c }, .{ .time_exceeded = router_a } };
    var f3: FakeTransport = .{ .behaviors = &bh4 };
    defer f3.deinit();
    var l3: Lossy = .{ .f = &f3, .mask = 0b00110011 }; // sends 0,1 (TTL 1) and 4,5 (TTL 3) lost
    var t3 = try traceWith(testing.allocator, l3.transport(), test_dest, .{ .max_hops = 4, .probes_per_hop = 2, .timeout_ms = 10, .max_silent_hops = 2 });
    defer t3.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 4), t3.hops.len);
}

test "mutation 2026-11-27: one at a time, a late terminal answer ends the trace at the hop being sent" {
    var f: FakeTransport = .{ .behaviors = &.{ .reply_late, .drop } };
    defer f.deinit();
    var tr = try runFake(&f, .{ .max_hops = 3, .probes_per_hop = 1 });
    defer tr.deinit(testing.allocator);
    try testing.expect(tr.reached);
    try testing.expectEqual(@as(usize, 2), tr.hops.len);
}

const MtCap = struct {
    clock: u64 = 1_000_000,
    first_timeout: ?u64 = null,
    give_len: ?usize = null,

    fn transport(c: *MtCap) Transport {
        return .{ .ctx = c, .sendFn = send, .recvFn = recv, .nowFn = now };
    }
    fn send(_: *anyopaque, _: u8, _: []const u8) TransportError!void {}
    fn recv(ctx: *anyopaque, _: []u8, timeout_ns: u64) TransportError!?Packet {
        const c: *MtCap = @ptrCast(@alignCast(ctx));
        if (c.first_timeout == null) c.first_timeout = timeout_ns;
        if (c.give_len) |n| {
            c.give_len = null;
            return .{ .len = n };
        }
        c.clock += timeout_ns;
        return null;
    }
    fn now(ctx: *anyopaque) u64 {
        const c: *MtCap = @ptrCast(@alignCast(ctx));
        return c.clock;
    }
};

test "mutation 2026-11-27: traceWith waits for the probe's deadline minus now, and a transport reporting an over-long packet fails" {
    var c: MtCap = .{};
    var tr = try traceWith(testing.allocator, c.transport(), test_dest, .{ .max_hops = 1, .probes_per_hop = 1, .timeout_ms = 1000 });
    tr.deinit(testing.allocator);
    try testing.expectEqual(@as(?u64, 1000 * std.time.ns_per_ms), c.first_timeout);
    var c2: MtCap = .{ .give_len = 5000 };
    var t2 = try traceWith(testing.allocator, c2.transport(), test_dest, .{ .max_hops = 1, .probes_per_hop = 1 });
    defer t2.deinit(testing.allocator);
    try testing.expectEqual(@as(?TransportError, error.RecvFailed), t2.transport_err);
}

test "mutation 2026-11-27: traceWith: an answer whose id lies just past the sent window is no answer" {
    var f: FakeTransport = .{ .behaviors = &.{} };
    defer f.deinit();
    var req: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &req, 0x7472, 3); // seq_base 1, 2 probes: ids 1 and 2; 3 is outside
    const bytes = try f.buildEchoReply(&req);
    try f.queue.append(f.gpa, .{ .arrival = f.clock + 100_000, .from = f.dest, .bytes = bytes });
    var tr = try runFake(&f, .{ .max_hops = 2, .probes_per_hop = 1, .timeout_ms = 10 });
    defer tr.deinit(testing.allocator);
    try testing.expect(!tr.reached);
}

test "mutation 2026-11-27: traceWith refuses TCP unless the transport can both send and receive attempts" {
    var t = mtBase();
    t.sendTcpFn = mtNullSendTcp;
    try testing.expectError(error.InvalidOptions, traceWith(testing.allocator, t, test_dest, .{ .method = .tcp, .max_hops = 1 }));
    t.sendTcpFn = null;
    t.recvTcpFn = mtNullRecvTcp;
    try testing.expectError(error.InvalidOptions, traceWith(testing.allocator, t, test_dest, .{ .method = .tcp, .max_hops = 1 }));
}

test "mutation 2026-11-27: errQueuePacket rebuilds the RFC 792 / RFC 4443 shape byte for byte" {
    var out: [2048]u8 = undefined;
    var probe: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &probe, 0x4242, 77);
    probe[probe.len - 1] = 0x5a; // a last byte the ICMP checksum must cover
    // v4, ping socket: type, code, the quoted header (ihl 5, total length, TTL 1, ICMP), the probe
    const p4 = errQueuePacket(.v4, testErrInfo(&probe, .v4, echo.v4.time_exceeded, 0, test_dest, router_a), &out, null).?;
    try testing.expectEqual(@as(usize, 8 + 20 + probe.len), p4.len);
    try testing.expectEqual(echo.v4.time_exceeded, out[0]);
    try testing.expectEqual(@as(u8, 0), out[1]);
    try testing.expectEqual(@as(u8, 0x45), out[8]);
    try testing.expectEqual(@as(u16, 20 + probe.len), std.mem.readInt(u16, out[10..12], .big));
    try testing.expectEqual(@as(u8, 1), out[16]); // the TTL that expired
    try testing.expectEqual(@as(u8, 1), out[17]); // ICMP
    try testing.expectEqualSlices(u8, &[4]u8{ 192, 0, 2, 99 }, out[24..28]);
    try testing.expectEqualSlices(u8, &probe, out[28..p4.len]);
    try testing.expectEqual(@as(u16, 0), echo.checksum(out[0..p4.len]));
    // type and code are not swapped
    const p4b = errQueuePacket(.v4, testErrInfo(&probe, .v4, echo.v4.dest_unreachable, 13, test_dest, router_a), &out, null).?;
    try testing.expectEqual(echo.v4.dest_unreachable, out[0]);
    try testing.expectEqual(@as(u8, 13), out[1]);
    _ = p4b;
    // exact room: head + one echo header fits, one byte less does not
    var small: [36]u8 = undefined;
    try testing.expectEqual(@as(usize, 36), errQueuePacket(.v4, testErrInfo(&probe, .v4, 11, 0, test_dest, router_a), &small, null).?.len);
    try testing.expect(errQueuePacket(.v4, testErrInfo(&probe, .v4, 11, 0, test_dest, router_a), small[0..35], null) == null);
    // a quote of exactly 8 bytes (an echo header) is enough for ping, 4 payload bytes for flow-stable UDP
    try testing.expect(errQueuePacket(.v4, testErrInfo(probe[0..8], .v4, 11, 0, test_dest, router_a), &out, null) != null);
    try testing.expect(errQueuePacket(.v4, testErrInfo(probe[0..4], .v4, 11, 0, test_dest, router_a), &out, .{ .sport = 1, .flow_stable = true }) != null);
    try testing.expect(errQueuePacket(.v4, testErrInfo(probe[0..3], .v4, 11, 0, test_dest, router_a), &out, .{ .sport = 1, .flow_stable = true }) == null);
    // the quote is cut at 1024 bytes
    var long: [2000]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, long[0..8], 1, 1);
    const pl = errQueuePacket(.v4, testErrInfo(&long, .v4, 11, 0, test_dest, router_a), &out, null).?;
    try testing.expectEqual(@as(usize, 28 + 1024), pl.len);
    // v4, UDP socket with a flow-stable id: UDP header rebuilt in front of the payload
    var payload: [8]u8 = .{ 0xAA, 0xBB, 0x12, 0x34, 1, 2, 3, 4 };
    var ei = testErrInfo(&payload, .v4, echo.v4.time_exceeded, 0, test_dest, router_a);
    ei.src = .{ .v4 = .{ .port = std.mem.nativeToBig(u16, 33434), .addr = std.mem.bytesToValue(u32, &[4]u8{ 192, 0, 2, 99 }) } };
    const pu = errQueuePacket(.v4, ei, &out, .{ .sport = 0x7777, .flow_stable = true }).?;
    try testing.expectEqual(@as(usize, 8 + 20 + 8 + payload.len), pu.len);
    try testing.expectEqual(@as(u8, 17), out[17]); // UDP
    try testing.expectEqual(@as(u16, 20 + 8 + payload.len), std.mem.readInt(u16, out[10..12], .big));
    try testing.expectEqual(@as(u16, 0x7777), std.mem.readInt(u16, out[28..30], .big)); // source port
    try testing.expectEqual(@as(u16, 33434), std.mem.readInt(u16, out[30..32], .big)); // destination port
    try testing.expectEqual(@as(u16, 8 + payload.len), std.mem.readInt(u16, out[32..34], .big)); // UDP length
    try testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, out[34..36], .big)); // the id as checksum
    try testing.expectEqualSlices(u8, &payload, out[36..pu.len]);
    // v6, ping socket: 0x60, payload length, ICMPv6 next header, hop limit 1; no checksum computed here
    var probe6: [echo.echo_header_len + 24]u8 = @splat(0);
    try echo.writeEchoRequest(.v6, &probe6, 0x4242, 9);
    var d6: [16]u8 = @splat(0);
    d6[15] = 0x99;
    var r6 = d6;
    r6[15] = 1;
    const p6 = errQueuePacket(.v6, testErrInfo(&probe6, .v6, echo.v6.time_exceeded, 0, .{ .v6 = d6 }, .{ .v6 = r6 }), &out, null).?;
    try testing.expectEqual(@as(usize, 8 + 40 + probe6.len), p6.len);
    try testing.expectEqual(@as(u8, 0x60), out[8]);
    try testing.expectEqual(@as(u16, probe6.len), std.mem.readInt(u16, out[12..14], .big));
    try testing.expectEqual(@as(u8, 58), out[14]);
    try testing.expectEqual(@as(u8, 1), out[15]);
    try testing.expectEqualSlices(u8, &d6, out[32..48]);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, out[2..4], .big));
}

test "mutation 2026-11-27: LinuxTransport.sockAddr uses network byte order; destOf refuses another family" {
    const s4 = LinuxTransport.sockAddr(ip4(1, 2, 3, 4), 33434, 0);
    try testing.expectEqual(std.mem.nativeToBig(u16, 33434), s4.v4.port);
    var a6: [16]u8 = @splat(0);
    a6[15] = 1;
    const s6 = LinuxTransport.sockAddr(.{ .v6 = a6 }, 33434, 0);
    try testing.expectEqual(std.mem.nativeToBig(u16, 33434), s6.v6.port);
    var lt4: LinuxTransport = .{ .sock = .{ .fd = -1, .kind = .dgram, .family = .v4, .ident = 0 }, .dest = .{ .v4 = .{ .port = 0, .addr = 0 } } };
    _ = try lt4.destOf(ip4(1, 2, 3, 4));
    try testing.expectError(error.SendFailed, lt4.destOf(.{ .v6 = a6 }));
    var lt6: LinuxTransport = .{ .sock = .{ .fd = -1, .kind = .dgram, .family = .v6, .ident = 0 }, .dest = .{ .v6 = .{ .port = 0, .flowinfo = 0, .addr = a6, .scope_id = 0 } } };
    _ = try lt6.destOf(.{ .v6 = a6 });
    try testing.expectError(error.SendFailed, lt6.destOf(ip4(1, 2, 3, 4)));
}

const LossySet = struct {
    f: *SetFake,
    mask: u64,
    n: u8 = 0,

    fn transport(l: *LossySet) Transport {
        var t = l.f.transport();
        t.ctx = l;
        t.sendToFn = sendTo;
        t.recvFn = recv;
        t.nowFn = now;
        return t;
    }
    fn sendTo(ctx: *anyopaque, dest: netaddr.Ip, ttl: u8, packet: []const u8) TransportError!void {
        const l: *LossySet = @ptrCast(@alignCast(ctx));
        const lost = l.n < 64 and (l.mask >> @as(u6, @intCast(l.n))) & 1 == 1;
        l.n +|= 1;
        if (lost) {
            l.f.log.append(testing.allocator, .{ .dest = dest, .ttl = ttl }) catch return error.SendFailed;
            return;
        }
        return SetFake.sendTo(l.f, dest, ttl, packet);
    }
    fn recv(ctx: *anyopaque, buf: []u8, timeout_ns: u64) TransportError!?Packet {
        const l: *LossySet = @ptrCast(@alignCast(ctx));
        return SetFake.recv(l.f, buf, timeout_ns);
    }
    fn now(ctx: *anyopaque) u64 {
        const l: *LossySet = @ptrCast(@alignCast(ctx));
        return SetFake.now(l.f);
    }
};

test "mutation 2026-11-27: MtrSet: a hop is settled by settle_rounds answers, not by probes sent; both members must have settled" {
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } },
    } };
    defer f.deinit();
    // round 1 sends #0..#7 (TTL by TTL, member by member): #0 is member 1's TTL 1, #3 member 2's TTL 2: both lost
    var l: LossySet = .{ .f = &f, .mask = (1 << 0) | (1 << 3) };
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 4, .gap_ms = 1 }, .verify_every = 0 });
    defer set.deinit();
    _ = try set.add(set_dest_1);
    _ = try set.add(set_dest_2);
    for (0..3) |_| try set.round(l.transport());
    const mark = f.log.items.len;
    try set.round(l.transport());
    // member 1's TTL 1 and member 2's TTL 2 have 2 answers in 3 probes: not settled, so nothing is shared yet
    try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_2, 1));
    try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_2, 2));
    for (0..2) |_| try set.round(l.transport());
    const mark2 = f.log.items.len;
    try set.round(l.transport());
    try testing.expectEqual(@as(usize, 0), f.count(mark2, set_dest_2, 1));
    try testing.expectEqual(@as(usize, 0), f.count(mark2, set_dest_2, 2));
    try testing.expectEqual(@as(usize, 1), f.count(mark2, set_dest_1, 1));
    // the path ends at TTL 3 (the destination's reply): no TTL past it is probed, for either member
    for ([_]netaddr.Ip{ set_dest_1, set_dest_2 }) |d| try testing.expectEqual(@as(usize, 0), f.count(mark, d, 4));
    for ([_]netaddr.Ip{ set_dest_1, set_dest_2 }) |d| try testing.expectEqual(@as(usize, 0), f.count(mark2, d, 4));
}

test "mutation 2026-11-27: MtrSet: first answer wins, RTT is send to answer, a complete round ends early, TCP goes through the per-destination send" {
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b }, .reply } },
    } };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 3, .gap_ms = 1 }, .verify_every = 0 });
    defer set.deinit();
    const one = try set.add(set_dest_1);
    f.inner.dest = set_dest_1;
    try mtQueueTE(&f.inner, set.opts.mtr.wireBase(0, max_set_members * set.cap), router_c, f.inner.clock + 500_000);
    const t0 = f.inner.clock;
    try set.round(f.transport());
    try testing.expect(f.inner.clock - t0 < 100 * std.time.ns_per_ms); // every probe answered: no wait for timeout_ms
    const h = set.member(one).?.mtr.hops();
    try testing.expect(h[0].address.?.eql(router_c)); // the earlier of two answers to one probe
    try testing.expectEqual(@as(?u64, 500_000), h[0].last_ns);
    try testing.expectEqual(@as(?u64, 2 * std.time.ns_per_ms), h[1].last_ns);

    var tset = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .method = .tcp, .max_hops = 2, .gap_ms = 20, .timeout_ms = 1000 } });
    defer tset.deinit();
    _ = try tset.add(test_dest);
    var tc = mtBase();
    tc.sendTcpToFn = mtNullSendTcpTo;
    tc.recvTcpFn = mtNullRecvTcp;
    try tset.round(tc); // only sendTcpToFn is set: a probe through sendTcpFn would be a null call
}

test "mutation 2026-11-27: MtrSet: verification rounds are staggered over members, flow-stable UDP needs a flow source of the family" {
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{}, .verify_every = 7 });
    defer set.deinit();
    try testing.expect(set.verifying(0));
    try testing.expect(set.verifying(1)); // member i is shifted by 7 * i rounds
    try testing.expect(set.verifying(2));
    set.rounds = 1;
    try testing.expect(!set.verifying(0));
    set.opts.verify_every = 0;
    try testing.expect(!set.verifying(0));

    var fs = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .method = .udp, .flow_stable = true, .max_hops = 2 } });
    defer fs.deinit();
    _ = try fs.add(test_dest);
    var t = mtBase();
    t.sendUdpToFn = mtNullSendUdpTo;
    t.flow_source = .{ .v6 = @as([16]u8, @splat(1)) };
    try testing.expectError(error.SendFailed, fs.round(t));
}

test "mutation 2026-11-27: Prober.classify (UDP): a Port Unreachable with no known source is the destination's reply, from anyone else a refusal" {
    var p: Prober = .{ .t = mtBase(), .dest = test_dest, .family = .v4, .method = .udp, .ident = 0x7474, .payload_size = 24, .payload_fill = 0, .flow_stable = false, .udp_port = 33434, .tcp_port = 80 };
    var buf: [128]u8 = undefined;
    const msg = mtUdpErr(&buf, 5, 0x7474, 33434, .{ 192, 0, 2, 99 });
    buf[0] = echo.v4.dest_unreachable;
    buf[1] = 3; // port unreachable
    std.mem.writeInt(u16, buf[2..4], echo.checksum(msg), .big);
    const none = p.classify(msg, null).?;
    try testing.expectEqual(Probe.Kind.reply, none.probe.kind);
    try testing.expect(none.probe.address.?.eql(test_dest));
    try testing.expectEqual(@as(u16, 33434), none.wire);
    try testing.expectEqual(Probe.Kind.reply, p.classify(msg, test_dest).?.probe.kind);
    try testing.expectEqual(Probe.Kind.dest_unreachable, p.classify(msg, router_a).?.probe.kind);
}

test "mutation 2026-11-27: MtrHop: no probes sent is no loss; geomean clamps at 2^64" {
    try testing.expectEqual(@as(u32, 0), (MtrHop{ .ttl = 1 }).lossPermille());
    // find the f64 whose exp is exactly 2^64 (the literal 18446744073709551615.0 is 2^64 as an f64)
    var x = @log(@as(f64, 18446744073709551616.0));
    var k: usize = 0;
    while (k < 200 and @exp(x) != 18446744073709551616.0) : (k += 1) x = std.math.nextAfter(f64, x, 100);
    if (@exp(x) == 18446744073709551616.0) {
        const h: MtrHop = .{ .ttl = 1, .received = 1, .sum_ln_ns = x };
        try testing.expectEqual(@as(?u64, std.math.maxInt(u64)), h.geomeanNs());
    }
}

test "mutation 2026-11-27: traceWith: a send that fails inside a hop keeps that hop" {
    const bh = [_]Behavior{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_b } };
    var f: FakeTransport = .{ .behaviors = &bh };
    defer f.deinit();
    var l: Lossy = .{ .f = &f, .mask = 0, .fail_at = 1 }; // the second probe of the first hop
    var tr = try traceWith(testing.allocator, l.transport(), test_dest, .{ .max_hops = 2, .probes_per_hop = 2, .timeout_ms = 10 });
    defer tr.deinit(testing.allocator);
    try testing.expectEqual(@as(?TransportError, error.SendFailed), tr.transport_err);
    try testing.expectEqual(@as(usize, 1), tr.hops.len);
    try testing.expectEqual(@as(usize, 2), tr.probes.len);
    try testing.expectEqual(Probe.Kind.time_exceeded, tr.probes[0].kind);
}

test "mutation 2026-11-27: LinuxTransport.ident, transport() and withKeptIface" {
    var lt: LinuxTransport = .{ .sock = .{ .fd = -1, .kind = .raw, .family = .v4, .ident = 0x1234 }, .dest = .{ .v4 = .{ .port = 0, .addr = 0 } } };
    try testing.expectEqual(@as(u16, 0x1234), lt.ident());
    try testing.expect(lt.transport().strip_ip_header); // raw IPv4 sockets deliver the IP header
    lt.udp_fd = 5;
    lt.udp_port = 777;
    try testing.expectEqual(@as(u16, 777), lt.ident()); // the UDP method's token is the source port
    lt.sock.kind = .dgram;
    try testing.expect(!lt.transport().strip_ip_header);
    lt.sock.kind = .raw;
    lt.sock.family = .v6;
    try testing.expect(!lt.transport().strip_ip_header);
    try testing.expect(lt.withKeptIface(.{}).iface == null);
    lt.iface_buf[0..3].* = "eth".*;
    lt.iface_len = 3;
    try testing.expectEqualStrings("eth", lt.withKeptIface(.{}).iface.?);
}

test "mutation 2026-11-27: MtrSet.round: a member does not take a TTL from a member that borrows it itself" {
    // x and i part at TTL 1 (a vs b); j is silent there, so it agrees with
    // both, and x, j, i all agree on router c at TTL 2. x-j and j-i share
    // TTL 1-2, x-i do not: sharing is not transitive. j borrows both from x,
    // so i cannot take them from j and probes them itself.
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_c }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &.{ .drop, .{ .time_exceeded = router_c }, .reply } },
        .{ .dest = set_dest_3, .behaviors = &.{ .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c }, .reply } },
    } };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 5, .gap_ms = 1 }, .settle_rounds = 3, .verify_every = 0 });
    defer set.deinit();
    _ = try set.add(set_dest_1);
    _ = try set.add(set_dest_2);
    const three = try set.add(set_dest_3);
    for (0..3) |_| try set.round(f.transport());
    const mark = f.log.items.len;
    try set.round(f.transport());
    for ([_]u8{ 1, 2 }) |ttl| {
        try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_1, ttl));
        try testing.expectEqual(@as(usize, 0), f.count(mark, set_dest_2, ttl)); // borrowed from x
        try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_3, ttl)); // not j's to give
    }
    const m3 = set.member(three).?;
    try testing.expectEqualSlices(bool, &.{ false, false, false }, m3.sharedLastRound());
    try testing.expect(m3.mtr.lastRound()[0].address.?.eql(router_b));
}

test "mutation 2026-11-27: MtrSet.round: a member takes a shared TTL from the lowest member that probes it" {
    // x and y part at TTL 1 (a vs b); i is silent there and agrees with both
    // on router c at TTL 2: i shares with x and with y, which do not share
    // with each other. i takes the lowest, x, so TTL 1 shows router a.
    var f: SetFake = .{ .routes = &.{
        .{ .dest = set_dest_1, .behaviors = &.{ .{ .time_exceeded = router_a }, .{ .time_exceeded = router_c }, .reply } },
        .{ .dest = set_dest_2, .behaviors = &.{ .{ .time_exceeded = router_b }, .{ .time_exceeded = router_c }, .reply } },
        .{ .dest = set_dest_3, .behaviors = &.{ .drop, .{ .time_exceeded = router_c }, .reply } },
    } };
    defer f.deinit();
    var set = try MtrSet.init(testing.allocator, .v4, .{ .mtr = .{ .max_hops = 5, .gap_ms = 1 }, .settle_rounds = 3, .verify_every = 0 });
    defer set.deinit();
    _ = try set.add(set_dest_1);
    _ = try set.add(set_dest_2);
    const three = try set.add(set_dest_3);
    for (0..3) |_| try set.round(f.transport());
    const mark = f.log.items.len;
    try set.round(f.transport());
    for ([_]u8{ 1, 2 }) |ttl| {
        try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_1, ttl));
        try testing.expectEqual(@as(usize, 0), f.count(mark, set_dest_3, ttl));
    }
    try testing.expectEqual(@as(usize, 1), f.count(mark, set_dest_2, 1)); // y keeps its own TTL 1
    const m3 = set.member(three).?;
    try testing.expectEqualSlices(bool, &.{ true, true, false }, m3.sharedLastRound());
    try testing.expect(m3.mtr.lastRound()[0].address.?.eql(router_a)); // x's, not y's
}
