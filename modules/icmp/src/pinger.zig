// SPDX-License-Identifier: MIT

//! The ping engine: schedules probes across many targets with global and
//! per-subnet pacing, tracks timeouts and statistics.
//!
//! The scheduling design references fping's main loop (two time-ordered event
//! queues plus a global minimum send interval) — behavior only, no source
//! consulted at the statement level; see this module's own NOTICE. The
//! expression here is independent, with additions aimed at large monitoring
//! deployments (10k+
//! targets per cycle):
//!
//!  * binary heaps instead of linked lists for O(log n) scheduling,
//!  * a hard cap on in-flight probes,
//!  * optional per-subnet send spacing (/24 for IPv4, /64 for IPv6) so a
//!    cycle does not burst into one branch of the network,
//!  * optional random jitter on each target's first probe to decorrelate
//!    consecutive monitoring cycles.
//!
//! Concurrency lives in the 16-bit ICMP sequence space (single socket per
//! address family), not in file descriptors — so the loop waits with ppoll
//! on at most two sockets.
//!
//! Sequence slots are released when the probe resolves (reply or timeout);
//! fping instead keeps seqmap entries for --seqmap-timeout but discards
//! late replies anyway (fping issue #32), so observable behaviour matches.
//! Duplicate replies are counted while the answered slot is still queued
//! (i.e. until its timeout event is lazily purged).
//! If the id counter laps onto an answered slot before that, the slot is
//! recycled (its duplicate window ends early) and a slot of a probe still in
//! flight is skipped; a stale timeout event is recognised by (target, probe,
//! send time) and dropped.

const std = @import("std");
const clock_lib = @import("clock");
const linux = std.os.linux;
const netaddr = @import("netaddr");
const seqmap = @import("seqmap");
const echo = @import("echo.zig");
const SeqMap = seqmap.SeqMap;
const Socket = @import("Socket.zig");
const IoSocket = @import("IoSocket.zig");

pub const TargetId = u32;

pub const Mode = enum {
    /// Stop probing a target after its first reply; retry on timeout up to
    /// `retries` times with timeout backoff (fping default mode).
    alive,
    /// Send exactly `count` probes per target for full RTT/loss statistics
    /// (fping -c/-C).
    count,
    /// Send probes forever until `stop()` is called (fping -l).
    loop,
};

pub const Config = struct {
    mode: Mode = .alive,
    /// Probes per target in .count mode.
    count: u16 = 1,
    /// Extra attempts after a timeout in .alive mode (fping -r, default 3).
    ///
    /// A1 F10: this is per-*retry*, not per-target-total. Against a silent
    /// target, `.alive` mode's worst case is `timeout_ns * (backoff_factor
    /// ^ (retries + 1) - 1) / (backoff_factor - 1)` (a geometric series --
    /// each retry's own timeout is the previous one times `backoff_factor`).
    /// Measured 2026-09-05: the *default* `Config{}` (`retries=3,
    /// timeout_ns=500ms, backoff_factor=1.5`) already blocks 4067ms, 8.1x
    /// `timeout_ns` alone; `retries=10` at the same timeout reaches 85579ms.
    /// This is deliberate backoff, entirely determined by values the caller
    /// chose (unlike A1 F3, nothing external can make it worse), so it is
    /// documented here rather than capped: capping it would silently
    /// override a `retries`/`backoff_factor` combination the caller set on
    /// purpose. `run()` still has no deadline/cancel of its own beyond
    /// `stop()` — budget for the worst case above, or call `stop()` from
    /// another thread/signal handler.
    retries: u16 = 3,
    /// Minimum gap between any two transmitted packets (fping -i, global
    /// pacing — the primary anti-netstorm control).
    interval_ns: u64 = 10 * std.time.ns_per_ms,
    /// Minimum gap between two probes to the same target (fping -p).
    perhost_interval_ns: u64 = 1000 * std.time.ns_per_ms,
    /// Reply timeout for a single probe (fping -t). See `retries`' doc
    /// comment (A1 F10) for the worst-case total across retries.
    timeout_ns: u64 = 500 * std.time.ns_per_ms,
    /// Timeout multiplier applied on each retry in .alive mode (fping -B).
    /// See `retries`' doc comment (A1 F10).
    backoff_factor: f32 = 1.5,
    /// Random extra delay in [0, jitter_ns) added to each target's first
    /// probe, spreading load across the cycle. 0 = off.
    jitter_ns: u64 = 0,
    /// Hard cap on outstanding probes. Must be < 65536 (sequence space).
    /// 0 is treated as 1 (sweep IC-1: it used to leave `run` spinning).
    max_inflight: u32 = 4096,
    /// Minimum gap between sends into the same subnet (/24 IPv4, /64 IPv6).
    /// 0 = off.
    subnet_gap_ns: u64 = 0,
    /// ICMP payload bytes (fping -b). On-wire size adds 8B ICMP + IP header.
    payload_size: u16 = 56,
    /// Randomize payload on every send to defeat link compression (fping -R).
    random_payload: bool = false,
    /// Send ICMP Timestamp requests instead of Echo (fping --icmp-timestamp).
    /// IPv4 only; run() fails with IcmpTimestampRequiresIpv4 on v6 targets.
    icmp_timestamp: bool = false,
    /// Discard replies whose source address differs from the target
    /// (fping --check-source). Also discards an ICMP error whose quoted
    /// destination differs from the target (A1 F2) -- ident+seq alone name
    /// a *slot*, not which target the error is actually about.
    ///
    /// A1 F8: default changed from `false` to `true`. `ident`+`seq` are the
    /// only correlation key otherwise, and neither is a secret an attacker
    /// needs to guess right: `seq` is a plain per-target counter by design
    /// (`seqmap`'s own doc comment), and even a *random* `ident` (A1 F6) is
    /// just 16 bits with no rate limit on wrong guesses. Measured live
    /// 2026-09-05 with the guard off: a single reply forged with a
    /// neighboring target's ident/seq marked that OTHER target alive
    /// (`te_wrongdst_raw`-style cross-target confusion) -- exactly the
    /// failure mode a monitoring tool watching many targets can least
    /// afford, since one compromised/spoofable host then vouches for every
    /// other host in the same run. Set `false` explicitly to restore the
    /// old fping-compatible default.
    check_source: bool = true,
    socket_mode: Socket.Mode = .auto,
    /// SO_RCVBUF for the ICMP sockets.
    recv_buf_size: u32 = 1 << 20,
    /// IP TTL / IPv6 unicast hops (fping -H).
    ttl: ?u8 = null,
    /// IP TOS / IPv6 traffic class (fping -O).
    tos: ?u8 = null,
    /// Set the Don't Fragment flag (fping -M).
    dont_fragment: bool = false,
    /// Turn path MTU discovery off so routers may fragment large probes
    /// (fping --frag). Excludes `dont_fragment` (`error.ConflictingOptions`).
    allow_fragmentation: bool = false,
    /// Routing mark (fping -k/--fwmark); requires CAP_NET_ADMIN.
    fwmark: ?u32 = null,
    /// Bind sockets to an interface (fping -I); requires CAP_NET_RAW.
    iface: ?[]const u8 = null,
    /// Send probes via a specific outgoing interface, receive from any
    /// (fping --oiface). No capability required.
    oiface: ?[]const u8 = null,
    /// Source address for IPv4 probes (fping -S).
    source4: ?Addr = null,
    /// Source address for IPv6 probes (fping -S).
    source6: ?Addr = null,
    /// Run over `std.Io` instead of raw syscalls: ping sockets from
    /// `std.Io.net` (`IoSocket`), clocks and waits from the `Io`. What a
    /// deterministic `Io` (a simulator) or an evented one needs. That path
    /// has no RAW sockets, kernel receive timestamps, TTL/TOS, error queue
    /// or interface binding: `ttl`, `tos`, `dont_fragment`,
    /// `allow_fragmentation`, `fwmark`, `iface`, `oiface` and
    /// `socket_mode = .raw` are refused with
    /// `error.NeedsRawSockets`; `recv_buf_size` is ignored.
    io: ?std.Io = null,
};

/// Reply details delivered with a successful probe.
pub const ReplyInfo = struct {
    rtt_ns: u64,
    /// Length of the received ICMP message (fping prints it as "N bytes").
    size: u16 = 0,
    /// Received TTL (v4) / hop limit (v6), when the kernel provided it.
    ttl: ?u8 = null,
    /// Received TOS (v4) / traffic class (v6).
    tos: ?u8 = null,
    /// The address the reply was sent to (`Socket.RecvInfo.dst`). Null on the
    /// `std.Io` transport, which delivers no control messages.
    dst: ?netaddr.Ip = null,
    /// ICMP Timestamp payload (icmp_timestamp mode only).
    ts: ?echo.TsData = null,
};

pub const Outcome = union(enum) {
    reply: ReplyInfo,
    /// A further reply for an already-answered probe.
    duplicate: ReplyInfo,
    timeout,
    send_error: Socket.SendError,
};

/// Per-probe callback. `probe` is the 0-based probe index within the target
/// (wraps at 65536 in loop mode).
pub const ResultFn = *const fn (ctx: ?*anyopaque, id: TargetId, probe: u16, outcome: Outcome) void;

pub const Stats = struct {
    sent: u32 = 0,
    recv: u32 = 0,
    send_errors: u32 = 0,
    /// Extra replies for probes that were already answered.
    duplicates: u32 = 0,
    /// Replies discarded because the source address did not match
    /// (check_source mode).
    source_mismatches: u32 = 0,
    /// ICMP errors (unreachable etc.) received for our probes. The probe
    /// itself still resolves via timeout, mirroring fping.
    icmp_errors: u32 = 0,
    min_ns: u64 = 0,
    max_ns: u64 = 0,
    total_ns: u64 = 0,
    last_ns: u64 = 0,
    /// Welford running mean of the received RTTs (ns). Internal state of
    /// `stddevNs`; read the accessor instead. No samples are stored.
    rtt_mean: f64 = 0,
    /// Welford running sum of squared deviations from `rtt_mean`.
    rtt_m2: f64 = 0,
    /// Sum of |rtt - previous rtt| over consecutive received probes (ns,
    /// saturating); the numerator of `jitterNs`.
    jitter_sum_ns: u64 = 0,

    pub fn alive(s: Stats) bool {
        return s.recv > 0;
    }

    pub fn lost(s: Stats) u32 {
        // sweep IC-6: saturating; `Stats` is a public plain struct, a caller
        // may hold one with recv > sent.
        return s.sent -| s.recv;
    }

    pub fn lossPermille(s: Stats) u32 {
        if (s.sent == 0) return 0;
        return @intCast((@as(u64, s.lost()) * 1000) / s.sent);
    }

    pub fn avgNs(s: Stats) ?u64 {
        if (s.recv == 0) return null;
        return s.total_ns / s.recv;
    }

    /// Population standard deviation of the received RTTs in ns, the same
    /// definition as pro-bing's `StdDevRtt` (sqrt(E[x^2] - E[x]^2), divisor
    /// n), computed online with Welford's method (no stored samples).
    /// `null` before the first reply; 0 after exactly one.
    pub fn stddevNs(s: Stats) ?u64 {
        if (s.recv == 0) return null;
        const v = s.rtt_m2 / @as(f64, @floatFromInt(s.recv));
        if (!(v > 0)) return 0;
        const r = @sqrt(v);
        if (r >= 18446744073709551615.0) return std.math.maxInt(u64);
        return @intFromFloat(r);
    }

    /// Jitter in ns: the mean absolute difference of consecutive received
    /// RTTs (arrival order), i.e. sum |rtt_i - rtt_(i-1)| / (recv - 1). This
    /// is the plain mean, not the RFC 3550 exponentially smoothed estimator.
    /// `null` until two replies have arrived.
    pub fn jitterNs(s: Stats) ?u64 {
        if (s.recv < 2) return null;
        return s.jitter_sum_ns / (s.recv - 1);
    }

    /// One reply's RTT into `recv`, `last_ns` and the stddev / jitter
    /// state (the reply path's update; `total_ns`, `min_ns`, `max_ns` stay
    /// with the caller).
    fn noteReply(s: *Stats, rtt: u64) void {
        const had_prev = s.recv > 0;
        s.recv +|= 1;
        if (had_prev) {
            const d = if (rtt > s.last_ns) rtt - s.last_ns else s.last_ns - rtt;
            s.jitter_sum_ns +|= d;
        }
        const x: f64 = @floatFromInt(rtt);
        const delta = x - s.rtt_mean;
        s.rtt_mean += delta / @as(f64, @floatFromInt(s.recv));
        s.rtt_m2 += delta * (x - s.rtt_mean);
        s.last_ns = rtt;
    }
};

/// A probe destination: family-tagged sockaddr, built from a `netaddr.Ip`
/// or parsed from a numeric literal.
pub const Addr = union(echo.Family) {
    v4: linux.sockaddr.in,
    v6: linux.sockaddr.in6,

    pub const ParseError = error{InvalidAddress};

    /// Parse a numeric IPv4/IPv6 address (no DNS; `netaddr.parseIp`). IPv6
    /// addresses may carry a scope id suffix — numeric ("%2") or an
    /// interface name ("%eth0"), resolved via ioctl(SIOCGIFINDEX) like
    /// getaddrinfo does.
    pub fn parse(text: []const u8) ParseError!Addr {
        if (std.mem.findScalar(u8, text, '%')) |percent| {
            const scope_text = text[percent + 1 ..];
            const scope = std.fmt.parseInt(u32, scope_text, 10) catch
                ifNameToIndex(scope_text) orelse return error.InvalidAddress;
            const ip = netaddr.parseIp(text[0..percent]) orelse return error.InvalidAddress;
            var addr = fromIp(ip);
            switch (addr) {
                .v6 => |*sa| sa.scope_id = scope,
                .v4 => return error.InvalidAddress, // scopes are IPv6-only
            }
            return addr;
        }
        const ip = netaddr.parseIp(text) orelse return error.InvalidAddress;
        return fromIp(ip);
    }

    pub fn fromIp(ip: netaddr.Ip) Addr {
        return switch (ip) {
            .v4 => |q| .{ .v4 = .{
                .port = 0,
                .addr = std.mem.bytesToValue(u32, &q),
            } },
            .v6 => |b| .{ .v6 = .{
                .port = 0,
                .flowinfo = 0,
                .addr = b,
                .scope_id = 0,
            } },
        };
    }

    /// The address bytes as a `netaddr.Ip` (scope id is not representable
    /// there and is dropped).
    pub fn toIp(self: Addr) netaddr.Ip {
        return switch (self) {
            .v4 => |sa| .{ .v4 = std.mem.toBytes(sa.addr) },
            .v6 => |sa| .{ .v6 = sa.addr },
        };
    }

    pub fn family(self: Addr) echo.Family {
        return @as(echo.Family, self);
    }

    fn ioAddress(self: *const Addr) std.Io.net.IpAddress {
        return switch (self.*) {
            .v4 => |sa| IoSocket.ipOf(sa),
            .v6 => |sa| IoSocket.ipOf(sa),
        };
    }

    fn sockaddrPtr(self: *const Addr) *const linux.sockaddr {
        return switch (self.*) {
            .v4 => |*sa| @ptrCast(sa),
            .v6 => |*sa| @ptrCast(sa),
        };
    }

    fn sockaddrLen(self: *const Addr) linux.socklen_t {
        return switch (self.*) {
            .v4 => @sizeOf(linux.sockaddr.in),
            .v6 => @sizeOf(linux.sockaddr.in6),
        };
    }

    /// Address bytes equal (ports/scope ignored).
    pub fn sameHost(self: Addr, other: Addr) bool {
        return switch (self) {
            .v4 => |a| switch (other) {
                .v4 => |b| a.addr == b.addr,
                .v6 => false,
            },
            .v6 => |a| switch (other) {
                .v6 => |b| std.mem.eql(u8, &a.addr, &b.addr),
                .v4 => false,
            },
        };
    }

    /// Bucket key for subnet pacing: /24 for IPv4, /64 for IPv6.
    fn subnetKey(self: Addr) u64 {
        switch (self) {
            .v4 => |sa| {
                const bytes: [4]u8 = std.mem.toBytes(sa.addr);
                const prefix = std.mem.readInt(u32, &bytes, .big) >> 8;
                return (1 << 32) | @as(u64, prefix);
            },
            .v6 => |sa| {
                return std.mem.readInt(u64, sa.addr[0..8], .big);
            },
        }
    }

    pub fn format(self: Addr, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var buf: [netaddr.max_ip_text_len]u8 = undefined;
        try w.writeAll(netaddr.formatIp(self.toIp(), &buf));
    }
};

const Target = struct {
    addr: Addr,
    stats: Stats = .{},
    /// Probes handed to sendto (including failed sends). sweep D6: u32, a u16
    /// wrapped after the 65536th send and `retries = 65535` never ended.
    attempts: u32 = 0,
    /// Probes currently awaiting reply or timeout.
    pending: u16 = 0,
    /// Current probe timeout (grows with backoff in .alive mode).
    timeout_ns: u64,
    done: bool = false,
};

const Event = struct {
    time: i64,
    target: TargetId,
    probe: u16,
    /// Sequence number, used by timeout events to validate against seqmap.
    seq: u16 = 0,
    /// sweep IC-3: a ping event deferred by subnet pacing already owns a
    /// slot in its bucket's schedule (`Pinger.subnet_tail`).
    reserved: bool = false,
    /// sweep REV-seqmap-1: transmit time of the probe this timeout event
    /// belongs to (the `sent_ns` its seqmap entry was created with). With
    /// (target, probe) it identifies the probe even after its slot was
    /// recycled by a later lap of the id counter. `no_sent` = not recorded.
    sent_ns: i64 = no_sent,
};

/// `Event.sent_ns` of an event that does not carry a send time.
const no_sent = std.math.minInt(i64);

/// Does the live entry in an event's slot belong to that event's probe?
fn eventOwns(ev: Event, entry: seqmap.Entry) bool {
    return entry.target == ev.target and entry.probe == ev.probe and
        (ev.sent_ns == no_sent or ev.sent_ns == entry.sent_ns);
}

fn eventBefore(_: void, a: Event, b: Event) std.math.Order {
    return std.math.order(a.time, b.time);
}

const Waiters = struct {
    items: std.ArrayList(Event) = .empty,
    head: usize = 0,
};

const EventQueue = std.PriorityQueue(Event, void, eventBefore);

pub const RunError = error{
    OutOfMemory,
    /// More probes outstanding than the sequence space allows.
    SequenceSpaceExhausted,
    /// icmp_timestamp is set but a target is IPv6 (RFC 792 is IPv4 only).
    IcmpTimestampRequiresIpv4,
    /// Config.oiface does not name an existing interface.
    UnknownInterface,
    /// A send slot is shorter than the ICMP header. `init` sizes the slab so
    /// this cannot happen; it is reported rather than asserted because an
    /// assert here compiles out of exactly the modes that would suffer from
    /// being wrong.
    SendBufferTooSmall,
    /// A receive slot is shorter than the batch slab it indexes. `init` sizes
    /// the slab so this cannot happen; reported for the same reason as
    /// `SendBufferTooSmall` — an assert compiles out of the release modes.
    RecvSlabTooSmall,
    /// A1 F1/m30: `sendMany` was handed more packets than `Socket.batch_max`
    /// (or a mismatched addrs/packets length). `dispatchDue`'s own collect
    /// loop never builds a batch bigger than `Socket.batch_max`, so this
    /// cannot actually happen through the public `Pinger` API today — it is
    /// propagated rather than asserted for the same reason every other
    /// caller-controlled-length guard in this module is: an assert is the
    /// one guard that disappears in the build mode that ships.
    TooManyPackets,
    /// `Config.io` is set together with an option only raw-syscall sockets
    /// implement (see `Config.io`).
    NeedsRawSockets,
    /// `run` with `Config.io` was canceled.
    Canceled,
} || Socket.OpenError;

/// One family's socket: raw syscalls (`Socket`), or `std.Io.net`
/// (`IoSocket`, with `Config.io`).
const Sock = union(enum) {
    os: Socket,
    io: IoSocket,

    fn kind(s: *const Sock) Socket.Kind {
        return switch (s.*) {
            .os => |*o| o.kind,
            .io => .dgram,
        };
    }

    fn ident(s: *const Sock) u16 {
        return switch (s.*) {
            .os => |*o| o.ident,
            .io => |*o| o.ident,
        };
    }

    fn close(s: *Sock) void {
        switch (s.*) {
            .os => |*o| o.close(),
            .io => |*o| o.close(),
        }
    }

    fn sendTo(s: *const Sock, addr: *const Addr, packet: []const u8) Socket.SendError!void {
        return switch (s.*) {
            .os => |*o| o.sendTo(addr.sockaddrPtr(), addr.sockaddrLen(), packet),
            .io => |*o| o.sendTo(addr.ioAddress(), packet),
        };
    }

    /// How many of `packets` went out in one batch; the caller sends the
    /// rest one by one. The `Io` path has no batch send: 0.
    fn sendMany(s: *const Sock, addrs: []const *const Addr, packets: []const []const u8) error{TooManyPackets}!usize {
        switch (s.*) {
            .os => |*o| {
                if (addrs.len > Socket.batch_max) return error.TooManyPackets;
                var sa: [Socket.batch_max]*const linux.sockaddr = undefined;
                for (addrs, 0..) |a, i| sa[i] = a.sockaddrPtr();
                return o.sendMany(sa[0..addrs.len], addrs[0].sockaddrLen(), packets);
            },
            .io => return 0,
        }
    }

    fn recvBatch(s: *const Sock, b: *Socket.RecvBatch) error{SlabTooSmall}![]const Socket.RecvInfo {
        return switch (s.*) {
            .os => |*o| o.recvBatch(b),
            .io => |*o| o.recvBatch(b),
        };
    }
};

pub const Pinger = struct {
    gpa: std.mem.Allocator,
    cfg: Config,
    targets: std.ArrayList(Target) = .empty,
    ping_q: EventQueue = .{ .items = &.{}, .cap = 0, .context = {} },
    timeout_q: EventQueue = .{ .items = &.{}, .cap = 0, .context = {} },
    seqmap: SeqMap,
    sock4: ?Sock = null,
    sock6: ?Sock = null,
    /// Monotonic time of the last transmitted packet; 0 = nothing sent yet
    /// (CLOCK_MONOTONIC is always far past any pacing interval at startup).
    last_send_ns: i64 = 0,
    inflight: u32 = 0,
    subnet_last: std.AutoHashMapUnmanaged(u64, i64) = .empty,
    /// sweep IC-3: per busy bucket, the events waiting behind its head. A
    /// bucket has an entry exactly while one `reserved` head event of it sits
    /// in `ping_q`; the rest wait here instead of being re-deferred (and
    /// re-heapified) at every send, which was O(N^2) for N targets in a bucket.
    subnet_wait: std.AutoHashMapUnmanaged(u64, Waiters) = .empty,
    prng: std.Random.DefaultPrng,
    /// Socket.batch_max packet slots for batched sends (slot 0 doubles as
    /// the single-send buffer).
    send_slab: []u8,
    /// Bytes per send_slab slot (= wire size of one probe).
    pkt_len: usize,
    recv_batch: Socket.RecvBatch,
    result_fn: ?ResultFn = null,
    result_ctx: ?*anyopaque = null,
    /// Set asynchronously (e.g. from a signal handler) to end run().
    stop_requested: std.atomic.Value(bool) = .init(false),

    pub fn init(gpa: std.mem.Allocator, cfg: Config) !Pinger {
        // A1 F4: this was `std.debug.assert`, which compiles out of
        // ReleaseFast/ReleaseSmall -- the modes an integrator ships. A
        // caller-configured `max_inflight` at or past `seqmap.capacity`
        // then reached `seqmap.add` at runtime with no guard at all.
        if (cfg.max_inflight >= seqmap.capacity) return error.MaxInflightTooLarge;
        const pkt_len = if (cfg.icmp_timestamp)
            echo.timestamp_msg_len
        else
            echo.echo_header_len + @as(usize, cfg.payload_size);
        const send_slab = try gpa.alloc(u8, Socket.batch_max * pkt_len);
        errdefer gpa.free(send_slab);
        @memset(send_slab, 0);
        const recv_slot = @max(4096, pkt_len + 128);
        const recv_slab = try gpa.alloc(u8, Socket.batch_max * recv_slot);
        errdefer gpa.free(recv_slab);

        // Jitter only needs decorrelation, not cryptographic randomness.
        const seed: u64 = if (cfg.io) |io| s: {
            var b: [8]u8 = undefined;
            io.random(&b);
            break :s std.mem.readInt(u64, &b, .little);
        } else @bitCast(monoNow() ^ (@as(i64, linux.getpid()) << 32));

        return .{
            .gpa = gpa,
            .cfg = cfg,
            .seqmap = try SeqMap.init(gpa),
            .prng = .init(seed),
            .send_slab = send_slab,
            .pkt_len = pkt_len,
            .recv_batch = .{ .slab = recv_slab, .slot_size = recv_slot },
        };
    }

    /// Monotonic now, ns: the `Io`'s `.awake` clock with `Config.io`.
    fn nowMono(self: *const Pinger) i64 {
        if (self.cfg.io) |io| return @intCast(std.Io.Timestamp.now(io, .awake).nanoseconds);
        return monoNow();
    }

    fn nowReal(self: *const Pinger) i64 {
        if (self.cfg.io) |io| return @intCast(std.Io.Timestamp.now(io, .real).nanoseconds);
        return realNow();
    }

    fn nowOriginateMs(self: *const Pinger) u32 {
        return originateMsAt(self.nowReal());
    }

    pub fn deinit(self: *Pinger) void {
        if (self.sock4) |*s| s.close();
        if (self.sock6) |*s| s.close();
        self.targets.deinit(self.gpa);
        self.ping_q.deinit(self.gpa);
        self.timeout_q.deinit(self.gpa);
        self.seqmap.deinit(self.gpa);
        self.subnet_last.deinit(self.gpa);
        self.clearSubnetWait();
        self.subnet_wait.deinit(self.gpa);
        self.gpa.free(self.send_slab);
        self.gpa.free(self.recv_batch.slab);
        self.* = undefined;
    }

    pub fn setResultCallback(self: *Pinger, ctx: ?*anyopaque, f: ResultFn) void {
        self.result_fn = f;
        self.result_ctx = ctx;
    }

    /// Request run() to return as soon as possible. Async-signal-safe.
    pub fn stop(self: *Pinger) void {
        self.stop_requested.store(true, .monotonic);
    }

    /// Add a target by numeric address string.
    pub fn addTarget(self: *Pinger, text: []const u8) (Addr.ParseError || error{OutOfMemory})!TargetId {
        return self.addTargetAddr(try Addr.parse(text));
    }

    pub fn addTargetAddr(self: *Pinger, addr: Addr) error{OutOfMemory}!TargetId {
        const id: TargetId = @intCast(self.targets.items.len);
        try self.targets.append(self.gpa, .{ .addr = addr, .timeout_ns = self.cfg.timeout_ns });
        return id;
    }

    /// Add a target from a `netaddr.Ip` (e.g. straight out of `dns`).
    pub fn addTargetIp(self: *Pinger, ip: netaddr.Ip) error{OutOfMemory}!TargetId {
        return self.addTargetAddr(Addr.fromIp(ip));
    }

    pub fn targetCount(self: *const Pinger) usize {
        return self.targets.items.len;
    }

    /// Panics (`icmp: target id out of range`) for an id `addTarget*` never
    /// returned.
    pub fn stats(self: *const Pinger, id: TargetId) Stats {
        if (id >= self.targets.items.len) @panic("icmp: target id out of range");
        return self.targets.items[id].stats;
    }

    /// Panics (`icmp: target id out of range`) for an id `addTarget*` never
    /// returned.
    pub fn targetAddr(self: *const Pinger, id: TargetId) Addr {
        if (id >= self.targets.items.len) @panic("icmp: target id out of range");
        return self.targets.items[id].addr;
    }

    fn ensureSockets(self: *Pinger) RunError!void {
        if (self.cfg.io) |io| return self.ensureIoSockets(io);
        var need4 = false;
        var need6 = false;
        for (self.targets.items) |*t| switch (t.addr) {
            .v4 => need4 = true,
            .v6 => need6 = true,
        };
        const oiface_index: ?u32 = if (self.cfg.oiface) |name|
            ifNameToIndex(name) orelse return error.UnknownInterface
        else
            null;
        const base: Socket.Options = .{
            .recv_buf_size = self.cfg.recv_buf_size,
            .ttl = self.cfg.ttl,
            .tos = self.cfg.tos,
            .dont_fragment = self.cfg.dont_fragment,
            .allow_fragmentation = self.cfg.allow_fragmentation,
            .fwmark = self.cfg.fwmark,
            .iface = self.cfg.iface,
            .oiface_index = oiface_index,
        };
        if (need4 and self.sock4 == null) {
            var opts = base;
            if (self.cfg.source4) |src| opts.source = .{ .v4 = src.v4 };
            // Opened into a local first: `self.sock4 = .{ .os = try … }`
            // writes the tag through the result location before `try` can
            // fail, leaving a "socket" whose fd `deinit` then closes.
            const sock = try Socket.open(.v4, self.cfg.socket_mode, opts);
            self.sock4 = .{ .os = sock };
        }
        if (need6 and self.sock6 == null) {
            var opts = base;
            if (self.cfg.source6) |src| opts.source = .{ .v6 = src.v6 };
            const sock = try Socket.open(.v6, self.cfg.socket_mode, opts);
            self.sock6 = .{ .os = sock };
        }
    }

    fn ensureIoSockets(self: *Pinger, io: std.Io) RunError!void {
        const c = &self.cfg;
        if (c.ttl != null or c.tos != null or c.dont_fragment or c.allow_fragmentation or c.fwmark != null or
            c.iface != null or c.oiface != null or c.socket_mode == .raw) return error.NeedsRawSockets;
        for (self.targets.items) |*t| switch (t.addr) {
            .v4 => if (self.sock4 == null) {
                const sock = try IoSocket.open(io, .v4, if (c.source4) |a| a.ioAddress() else null);
                self.sock4 = .{ .io = sock };
            },
            .v6 => if (self.sock6 == null) {
                const sock = try IoSocket.open(io, .v6, if (c.source6) |a| a.ioAddress() else null);
                self.sock6 = .{ .io = sock };
            },
        };
    }

    /// Push a scheduling event. Cannot fail: `prepare` reserved room for one
    /// event per target and there is at most one per target (see there).
    fn pushPing(self: *Pinger, ev: Event) void {
        self.ping_q.push(self.gpa, ev) catch unreachable; // invariant of `prepare`
    }

    fn socketFor(self: *Pinger, fam: echo.Family) *Sock {
        return switch (fam) {
            .v4 => &self.sock4.?,
            .v6 => &self.sock6.?,
        };
    }

    fn emit(self: *Pinger, id: TargetId, probe: u16, outcome: Outcome) void {
        if (self.result_fn) |f| f(self.result_ctx, id, probe, outcome);
    }

    /// Prepare a probing round: open sockets, reset statistics from any
    /// previous round and schedule every target's first probe. Called by
    /// run(); use it directly together with step()/pollFds() when embedding
    /// the engine into an external event loop.
    pub fn prepare(self: *Pinger) RunError!void {
        // sweep D5: every later `ping_q` push is infallible (`pushPing`). Each
        // target has at most one scheduling event in `ping_q` or `subnet_wait`
        // at any time: this loop seeds one, and an event is only replaced by
        // its target's next one (`prepareProbe`, or `handleTimeout` for a retry,
        // after the previous one was popped) or moved between the two
        // containers. So the heap never holds more than `targets.len` events;
        // reserve that here, where an error is still harmless (nothing changed).
        try self.ping_q.ensureTotalCapacity(self.gpa, self.targets.items.len);
        if (self.cfg.icmp_timestamp) {
            for (self.targets.items) |*t| {
                if (t.addr.family() == .v6) return error.IcmpTimestampRequiresIpv4;
            }
        }
        try self.ensureSockets();

        self.ping_q.items.len = 0;
        self.timeout_q.items.len = 0;
        self.inflight = 0;
        // Slots may still be occupied when the previous round ended early
        // (stop(), or answered slots whose events were never purged).
        self.seqmap.clear();
        self.subnet_last.clearRetainingCapacity();
        self.clearSubnetWait();
        self.stop_requested.store(false, .monotonic);
        for (self.targets.items) |*t| {
            t.stats = .{};
            t.attempts = 0;
            t.pending = 0;
            t.timeout_ns = self.cfg.timeout_ns;
            t.done = false;
        }

        const start = self.nowMono();
        const rng = self.prng.random();
        for (self.targets.items, 0..) |_, idx| {
            // sweep IC-2: bound by what still fits after `start`.
            const jitter_room: u64 = @intCast(@max(std.math.maxInt(i64) - start, 0));
            const jitter: i64 = if (self.cfg.jitter_ns > 0)
                @intCast(rng.uintLessThan(u64, @min(self.cfg.jitter_ns, jitter_room +| 1)))
            else
                0;
            self.pushPing(.{
                .time = start +| jitter,
                .target = @intCast(idx),
                .probe = 0,
            });
        }
    }

    /// Advance the engine without blocking: fire due timeouts, transmit
    /// whatever pacing allows right now and drain already-received replies.
    ///
    /// Returns the absolute CLOCK_MONOTONIC deadline (ns) of the next
    /// scheduled event — wait until the sockets from pollFds() become
    /// readable or the deadline passes, then call step() again. Returns
    /// null when the round is complete (or stop() was called).
    pub fn step(self: *Pinger) RunError!?i64 {
        if (self.stop_requested.load(.monotonic)) return null;
        var now = self.nowMono();

        // Timeout events never need to wait on pacing; drain due ones first.
        // Events whose probe was already answered are purged lazily
        // regardless of their time, so they neither extend the next wait
        // nor keep the round alive (fping removes them eagerly on reply,
        // which a binary heap cannot do cheaply). Duplicate replies are
        // therefore only counted while the answered slot is still queued.
        while (self.timeout_q.peek()) |ev| {
            if (self.seqmap.fetch(ev.seq)) |entry| {
                if (eventOwns(ev, entry)) {
                    if (!entry.answered) {
                        if (ev.time > now) break;
                        _ = self.timeout_q.pop();
                        try self.handleTimeout(ev, now);
                        continue;
                    }
                    // Answered: this event owns the slot — release it.
                    self.seqmap.release(ev.seq);
                }
            }
            // Released, reused or just-released slot: drop the stale event.
            _ = self.timeout_q.pop();
        }

        // Transmit while the global gap, the in-flight cap and the subnet
        // buckets allow it; consecutive due sends (only possible with a
        // zero interval) go out as one sendmmsg batch.
        try self.dispatchDue();
        now = self.nowMono();

        try self.drainReplies();

        // All probes resolved and nothing left to send: the remaining
        // timeout events only guarded duplicate detection — like fping,
        // do not wait them out.
        if (self.ping_q.items.len == 0 and self.inflight == 0) return null;

        const wait = self.nextWaitNs(now) orelse return null;
        return now + wait;
    }

    /// Fill `buf` with the sockets to poll for readability between step()
    /// calls (POLLIN; at most one per address family).
    pub fn pollFds(self: *const Pinger, buf: *[2]linux.pollfd) []linux.pollfd {
        var n: usize = 0;
        // `Config.io` sockets have no descriptor to poll: drive those with
        // `run`, which waits through the `Io`.
        if (self.sock4) |s| if (s == .os) {
            buf[n] = .{ .fd = s.os.fd, .events = linux.POLL.IN, .revents = 0 };
            n += 1;
        };
        if (self.sock6) |s| if (s == .os) {
            buf[n] = .{ .fd = s.os.fd, .events = linux.POLL.IN, .revents = 0 };
            n += 1;
        };
        return buf[0..n];
    }

    /// Run all probes to completion (or until stop() in loop mode).
    /// Repeated runs reset statistics.
    pub fn run(self: *Pinger) RunError!void {
        try self.prepare();
        while (try self.step()) |deadline| {
            if (self.cfg.io) |io| try self.waitIo(io, deadline) else self.waitReadable(deadline - self.nowMono());
        }
    }

    /// `run`'s wait with `Config.io`: until a reply arrives on either socket
    /// or `deadline` (the `Io`'s `.awake` clock) passes. A reply that arrives
    /// is handled at once; `step` drains whatever followed it.
    fn waitIo(self: *Pinger, io: std.Io, deadline: i64) RunError!void {
        var storage: [2]std.Io.Operation.Storage = undefined;
        var batch: std.Io.Batch = .init(&storage);
        var msgs: [2]std.Io.net.IncomingMessage = .{ .init, .init };
        const fams = [2]echo.Family{ .v4, .v6 };
        var any = false;
        for (fams, 0..) |fam, i| {
            const sock = (switch (fam) {
                .v4 => self.sock4,
                .v6 => self.sock6,
            }) orelse continue;
            const slot = self.recv_batch.slab[i * self.recv_batch.slot_size ..][0..self.recv_batch.slot_size];
            batch.addAt(@intCast(i), .{ .net_receive = .{
                .socket_handle = sock.io.socket.handle,
                .message_buffer = msgs[i..][0..1],
                .data_buffer = slot,
                .flags = .{},
            } });
            any = true;
        }
        const until: std.Io.Clock.Timestamp = .{ .raw = .{ .nanoseconds = deadline }, .clock = .awake };
        if (!any) return until.wait(io) catch error.Canceled;
        batch.awaitConcurrent(io, .{ .deadline = until }) catch |err| switch (err) {
            error.Timeout => {},
            error.Canceled => {
                batch.cancel(io);
                return error.Canceled;
            },
            // No concurrency to wait on both: sleep out the deadline; the
            // replies wait in the sockets for the next `step`.
            error.ConcurrencyUnavailable => {
                batch.cancel(io);
                return until.wait(io) catch error.Canceled;
            },
        };
        batch.cancel(io); // the socket that did not answer
        const now = self.nowMono();
        while (batch.next()) |c| {
            const err, const count = c.result.net_receive;
            if (err != null or count == 0) continue;
            self.handleReply(fams[c.index], IoSocket.infoOf(msgs[c.index]), now);
        }
    }

    /// Transmit every probe the pacing gates allow right now. With a
    /// non-zero global interval at most one packet may leave per gap, so
    /// batches only form when interval_ns == 0 — then consecutive due
    /// sends to the same address family share one sendmmsg syscall.
    fn dispatchDue(self: *Pinger) RunError!void {
        var now = self.nowMono();
        // sweep IC-1: 0 meant "never send" and left run() spinning.
        const max_inflight = @max(self.cfg.max_inflight, 1);
        // sweep D3: sends whose kernel call failed never raise `inflight`, so
        // with all intervals 0 the next probe is due at once, forever. Bound
        // the sends one call attempts; `step` returns and is called again
        // (the next due event makes `nextWaitNs` answer 0), so timeouts,
        // replies and `stop()` get their turn in between.
        var attempted: usize = 0;
        while (attempted < max_inflight) {
            // Collect a same-family batch of events allowed to send now.
            var events: [Socket.batch_max]Event = undefined;
            var seqs: [Socket.batch_max]u16 = undefined;
            var family: echo.Family = undefined;
            var n: usize = 0;
            // sweep D4: a `prepareProbe` error mid-batch must not leave the
            // earlier events' seqmap entries behind (never committed, never
            // timed out; a reply for one would unbalance the counters).
            // sweep REV-seqmap-2: the same holds for every later error of the
            // batch (timeout queue OOM, `sendMany` failure): `settled` counts
            // the probes already committed or failed, the rest are released.
            var settled: usize = 0;
            errdefer for (seqs[settled..n]) |s| self.seqmap.release(s);
            {
                collect: while (n < Socket.batch_max) {
                    const ev = self.ping_q.peek() orelse break :collect;
                    if (ev.time > now) break :collect;
                    if (self.inflight + n >= max_inflight) break :collect;
                    if (n == 0) {
                        if (now - self.last_send_ns < nsI64(self.cfg.interval_ns))
                            break :collect;
                    } else if (self.cfg.interval_ns != 0) break :collect;
                    const fam = self.targets.items[ev.target].addr.family();
                    if (n == 0) family = fam else if (fam != family) break :collect;
                    if (self.subnetReadyAt(ev, now)) |ready_at| {
                        // Subnet busy: push the event back to when its bucket
                        // frees up, then keep collecting other targets.
                        const deferred = self.ping_q.pop().?;
                        try self.deferToSubnet(deferred, ready_at);
                        continue :collect;
                    }
                    _ = self.ping_q.pop();
                    if (ev.reserved) self.promoteSubnetWaiter(ev, now);
                    seqs[n] = try self.prepareProbe(ev, now, self.sendSlot(n));
                    events[n] = ev;
                    n += 1;
                }
            }
            if (n == 0) return;
            // sweep REV-seqmap-2: reserve the timeout events now, before any
            // packet leaves, so `commitProbe` cannot fail half way through a
            // batch and strand the remaining probes' slots.
            try self.timeout_q.ensureUnusedCapacity(self.gpa, n);

            const sock = self.socketFor(family);
            var accepted: usize = 0;
            if (n > 1) {
                var addrs: [Socket.batch_max]*const Addr = undefined;
                var packets: [Socket.batch_max][]const u8 = undefined;
                for (events[0..n], 0..) |ev, i| {
                    addrs[i] = &self.targets.items[ev.target].addr;
                    packets[i] = self.sendSlot(i);
                }
                accepted = try sock.sendMany(addrs[0..n], packets[0..n]);
            }
            for (events[0..n], seqs[0..n], 0..) |ev, seq, i| {
                if (i < accepted) {
                    try self.commitProbe(ev, seq, now);
                    settled = i + 1;
                    continue;
                }
                // Single send, or the remainder of a short sendmmsg batch
                // (retried individually for an accurate per-packet errno).
                const t = &self.targets.items[ev.target];
                if (sock.sendTo(&t.addr, self.sendSlot(i))) {
                    try self.commitProbe(ev, seq, now);
                } else |err| {
                    self.failProbe(ev, seq, err);
                }
                settled = i + 1;
            }
            attempted += n;
            now = self.nowMono();
        }
    }

    fn sendSlot(self: *Pinger, i: usize) []u8 {
        return self.send_slab[i * self.pkt_len ..][0..self.pkt_len];
    }

    /// Returns when the subnet bucket of `ev`'s target allows sending, or
    /// null if it may send now.
    fn subnetReadyAt(self: *Pinger, ev: Event, now: i64) ?i64 {
        if (self.cfg.subnet_gap_ns == 0) return null;
        const key = self.targets.items[ev.target].addr.subnetKey();
        const last = self.subnet_last.get(key) orelse return null;
        var ready = last +| nsI64(self.cfg.subnet_gap_ns);
        // Events already waiting in the bucket go first.
        if (!ev.reserved and self.subnet_wait.contains(key)) ready = @max(ready, now +| 1);
        return if (ready > now) ready else null;
    }

    fn clearSubnetWait(self: *Pinger) void {
        var it = self.subnet_wait.valueIterator();
        while (it.next()) |w| w.items.deinit(self.gpa);
        self.subnet_wait.clearRetainingCapacity();
    }

    /// `ev` may not send before `ready_at`: it becomes its bucket's head (back
    /// into `ping_q`) if the bucket has none, an early head waits for its
    /// time again, anything else queues behind the head.
    fn deferToSubnet(self: *Pinger, ev: Event, ready_at: i64) !void {
        const key = self.targets.items[ev.target].addr.subnetKey();
        var e = ev;
        e.time = ready_at;
        // sweep D5: `pushPing` cannot fail. The only allocations are the waiter list and the bucket table; if one fails
        // the event goes back as it was (the next step retries) instead of
        // being lost with its target, and the table is only changed after
        // every step that can fail.
        if (ev.reserved) {
            self.pushPing(e);
            return;
        }
        if (self.subnet_wait.getPtr(key)) |w| {
            w.items.append(self.gpa, ev) catch |err| {
                self.pushPing(ev);
                return err;
            };
            return;
        }
        self.subnet_wait.ensureUnusedCapacity(self.gpa, 1) catch |err| {
            self.pushPing(ev);
            return err;
        };
        e.reserved = true;
        self.pushPing(e);
        self.subnet_wait.putAssumeCapacity(key, .{});
    }

    /// The head `ev` of its bucket is about to send at `now`: hand the head
    /// role to the next waiter, one gap later, or close the bucket.
    fn promoteSubnetWaiter(self: *Pinger, ev: Event, now: i64) void {
        const key = self.targets.items[ev.target].addr.subnetKey();
        const w = self.subnet_wait.getPtr(key) orelse return;
        if (w.head < w.items.items.len) {
            var next = w.items.items[w.head];
            next.reserved = true;
            next.time = now +| nsI64(self.cfg.subnet_gap_ns);
            self.pushPing(next);
            w.head += 1;
            // sweep D1: drop the consumed prefix, or a saturated bucket (it
            // never drains) keeps one dead event per send forever. Compacting
            // when the dead part is at least half costs amortised O(1).
            if (w.head >= 64 and w.head * 2 >= w.items.items.len) {
                const live = w.items.items.len - w.head;
                @memmove(w.items.items[0..live], w.items.items[w.head..]);
                w.items.shrinkRetainingCapacity(live);
                w.head = 0;
            }
        } else {
            w.items.deinit(self.gpa);
            _ = self.subnet_wait.remove(key);
        }
    }

    fn nextWaitNs(self: *Pinger, now: i64) ?i64 {
        var wait: ?i64 = null;
        // sweep D2: at the in-flight cap `dispatchDue` cannot send, so a due
        // head must not make the caller spin; only a reply or a timeout
        // (which frees a slot) can change that.
        const capped = self.inflight >= @max(self.cfg.max_inflight, 1);
        if (self.ping_q.peek()) |ev| if (!capped) {
            var t = ev.time;
            const pace = self.last_send_ns +| nsI64(self.cfg.interval_ns);
            if (pace > t) t = pace;
            wait = t - now;
        };
        if (self.timeout_q.peek()) |ev| {
            const t = ev.time - now;
            if (wait == null or t < wait.?) wait = t;
        }
        const w = wait orelse return null;
        return @max(w, 0);
    }

    /// Write the wire packet for `ev` into `buf` and do all pre-send
    /// bookkeeping: seqmap slot, pacing stamps, statistics and the next
    /// probe of this target (fping cadence: scheduled relative to this
    /// event's nominal time, not the actual send time).
    fn prepareProbe(self: *Pinger, ev: Event, now: i64, buf: []u8) RunError!u16 {
        const t = &self.targets.items[ev.target];
        const sock = self.socketFor(t.addr.family());

        const seq = try self.takeSlot(ev.target, ev.probe, now);
        // sweep D4: an error below must not leave the entry occupied.
        errdefer self.seqmap.release(seq);

        if (self.cfg.icmp_timestamp) {
            // `init` sizes `pkt_len` to exactly `timestamp_msg_len` on this
            // branch, so the slice is the whole buffer; the reslice is what
            // hands the writer the fixed-size type it now asks for.
            echo.writeTimestampRequest(buf[0..echo.timestamp_msg_len], sock.ident(), seq, self.nowOriginateMs());
        } else {
            if (self.cfg.random_payload)
                self.prng.random().bytes(buf[echo.echo_header_len..]);
            // `init` sizes every send slot to `echo_header_len` plus the
            // configured payload, so this cannot be short. Propagated rather
            // than swallowed anyway: the point of the writer returning an
            // error instead of asserting is that no caller decides the check
            // is unnecessary and puts the fail-open guard back.
            echo.writeEchoRequest(t.addr.family(), buf, sock.ident(), seq) catch
                return error.SendBufferTooSmall;
        }

        t.attempts +|= 1;
        self.last_send_ns = now;
        if (self.cfg.subnet_gap_ns > 0)
            try self.subnet_last.put(self.gpa, t.addr.subnetKey(), now);
        t.stats.sent +|= 1; // sweep IC-5: saturate (loop mode runs forever)

        const more = switch (self.cfg.mode) {
            .count => ev.probe + 1 < self.cfg.count,
            .loop => true,
            .alive => false,
        };
        if (more) {
            self.pushPing(.{
                .time = ev.time +| nsI64(self.cfg.perhost_interval_ns),
                .target = ev.target,
                .probe = ev.probe +% 1,
            });
        }
        return seq;
    }

    /// sweep REV-seqmap-1: reserve an id for a new probe. `SeqMap.add` parks
    /// on an occupied slot and never searches, but here a slot can stay
    /// occupied for a whole timeout window after its probe was answered
    /// (kept for duplicate detection), so a fast run or a long timeout
    /// reached the parked cursor with most ids free and aborted the run.
    /// An answered slot is recycled (its duplicate-detection window ends
    /// early; its queued event no longer matches, see `eventOwns`); an
    /// unanswered one belongs to a probe still in flight and is skipped
    /// over. Fails only if every id is held by a probe in flight, which
    /// `max_inflight < capacity` rules out.
    fn takeSlot(self: *Pinger, target: TargetId, probe: u16, now: i64) error{SequenceSpaceExhausted}!u16 {
        var tries: usize = 0;
        while (tries < seqmap.capacity) : (tries += 1) {
            if (self.seqmap.add(target, probe, now)) |seq| return seq else |_| {}
            const cur = self.seqmap.cursor;
            if (self.seqmap.fetch(cur)) |e| {
                if (e.answered) {
                    self.seqmap.release(cur);
                    continue;
                }
            }
            self.seqmap.cursor +%= 1;
        }
        return error.SequenceSpaceExhausted;
    }

    /// Post-send bookkeeping for a probe the kernel accepted.
    fn commitProbe(self: *Pinger, ev: Event, seq: u16, now: i64) RunError!void {
        const t = &self.targets.items[ev.target];
        t.pending += 1;
        self.inflight += 1;
        try self.timeout_q.push(self.gpa, .{
            .time = now +| nsI64(t.timeout_ns),
            .target = ev.target,
            .probe = ev.probe,
            .seq = seq,
            .sent_ns = now, // what `prepareProbe` stored in the seqmap entry
        });
    }

    /// Bookkeeping for a probe the kernel rejected.
    fn failProbe(self: *Pinger, ev: Event, seq: u16, err: Socket.SendError) void {
        self.seqmap.release(seq);
        self.targets.items[ev.target].stats.send_errors +|= 1;
        self.emit(ev.target, ev.probe, .{ .send_error = err });
        // sweep IC-4: a callback may `addTarget` (reallocating `targets`).
        self.checkDone(&self.targets.items[ev.target]);
    }

    fn handleTimeout(self: *Pinger, ev: Event, now: i64) RunError!void {
        // The slot may have been reused; only a live entry that still
        // matches this event belongs to it.
        const entry = self.seqmap.fetch(ev.seq) orelse return;
        if (!eventOwns(ev, entry)) return;
        self.seqmap.release(ev.seq);

        // Probe already resolved by a reply; the slot was only kept for
        // duplicate detection.
        if (entry.answered) return;

        const tp = &self.targets.items[ev.target];
        tp.pending -|= 1; // sweep D4: never below 0
        self.inflight -|= 1;
        self.emit(ev.target, ev.probe, .timeout);
        // sweep IC-4: re-fetch, the callback may have grown `targets`.
        const t = &self.targets.items[ev.target];

        // A1 F4: was `t.attempts < 1 + self.cfg.retries`. `1 + retries` is
        // u16 arithmetic that overflows when `retries == 65535`: a panic in
        // Debug/ReleaseSafe, and in ReleaseFast the optimizer may assume
        // the overflow it is UB not to happen and fold the comparison away
        // (measured 2026-09-05: the run never returned). `attempts <=
        // retries` is arithmetically identical for every retries value
        // that does not overflow, and adds no operation that can.
        if (self.cfg.mode == .alive and !t.done and t.attempts <= self.cfg.retries) {
            t.timeout_ns = backoff(t.timeout_ns, self.cfg.backoff_factor);
            self.pushPing(.{
                .time = now,
                .target = ev.target,
                .probe = ev.probe +% 1, // sweep IC-7: retries == 65535 reaches probe 65535
            });
        } else {
            self.checkDone(t);
        }
    }

    fn handleReply(self: *Pinger, fam: echo.Family, info: Socket.RecvInfo, recv_mono_ns: i64) void {
        const sock = self.socketFor(fam);
        const parsed = switch (fam) {
            .v4 => echo.parseV4(info.packet, sock.kind() == .raw),
            .v6 => echo.parseV6(info.packet),
        };
        switch (parsed) {
            .echo_reply => |r| {
                // RAW sockets see every echo reply on the host; DGRAM sockets
                // are already filtered by the kernel.
                if (sock.kind() == .raw and r.ident != sock.ident()) return;
                const entry = self.seqmap.fetchPtr(r.seq) orelse return;
                const t = &self.targets.items[entry.target];
                if (t.addr.family() != fam) return;

                if (self.cfg.check_source and !sourceMatches(info.src, t.addr)) {
                    t.stats.source_mismatches +|= 1;
                    return;
                }

                const rtt: u64 = @intCast(@max(recv_mono_ns - entry.sent_ns, 0));
                // Report the ICMP message length; RAW v4 sockets deliver the
                // IP header too, so strip its length.
                var icmp_len = info.packet.len;
                if (fam == .v4 and sock.kind() == .raw and info.packet.len >= 20)
                    icmp_len -= @as(usize, info.packet[0] & 0x0f) * 4;
                const reply_info: ReplyInfo = .{
                    .rtt_ns = rtt,
                    .size = @intCast(@min(icmp_len, std.math.maxInt(u16))),
                    .ttl = info.ttl,
                    .tos = info.tos,
                    .dst = info.dst,
                    .ts = r.ts,
                };

                if (entry.answered) {
                    t.stats.duplicates +|= 1;
                    self.emit(entry.target, entry.probe, .{ .duplicate = reply_info });
                    return;
                }
                // sweep D4: an entry with nothing in flight was never
                // committed (or belongs to a probe already resolved): not a
                // reply to anything the counters know of.
                if (t.pending == 0 or self.inflight == 0) return;
                entry.answered = true;

                t.pending -= 1;
                self.inflight -= 1;

                const s = &t.stats;
                s.noteReply(rtt);
                s.total_ns += rtt;
                if (s.min_ns == 0 or rtt < s.min_ns) s.min_ns = rtt;
                if (rtt > s.max_ns) s.max_ns = rtt;

                const tid = entry.target;
                self.emit(tid, entry.probe, .{ .reply = reply_info });

                // sweep IC-4: `t` and `entry` may dangle after the callback.
                const t2 = &self.targets.items[tid];
                if (self.cfg.mode == .alive) t2.done = true else self.checkDone(t2);
            },
            .icmp_error => |e| {
                if (e.orig_ident != sock.ident()) return;
                const entry = self.seqmap.fetch(e.orig_seq) orelse return;
                const t = &self.targets.items[entry.target];
                // A1 F2: `check_source` used to sit only in the `.echo_reply`
                // branch above -- an ICMP error correlated by (guessable)
                // ident+seq alone counted toward `icmp_errors` even when its
                // quoted destination named a DIFFERENT target than the one
                // it resolved to (measured live 2026-09-05: a Time Exceeded
                // quoting 8.8.8.8, forged with the right ident/seq for a
                // 10.9.9.77 probe, still incremented that probe's
                // icmp_errors with check_source = true). The quoted
                // destination is the only part of the error that actually
                // names which probe it is about; ident/seq only says which
                // *slot*.
                if (self.cfg.check_source) {
                    const dest_matches = switch (t.addr) {
                        .v4 => |ta| std.mem.eql(u8, e.quoted_dst[0..4], std.mem.asBytes(&ta.addr)),
                        .v6 => |ta| std.mem.eql(u8, &e.quoted_dst, &ta.addr),
                    };
                    if (!dest_matches) return;
                }
                // Informational only; the probe is resolved by its timeout
                // (fping semantics).
                t.stats.icmp_errors +|= 1;
            },
            .ignored => {},
        }
    }

    fn checkDone(self: *Pinger, t: *Target) void {
        if (self.cfg.mode == .loop) return;
        if (t.pending > 0) return;
        t.done = true;
    }

    /// Block until a socket is readable or `wait_ns` elapses. EINTR (e.g.
    /// SIGINT setting stop_requested) ends the wait early so the run loop
    /// can observe it.
    fn waitReadable(self: *Pinger, wait_ns: i64) void {
        var buf: [2]linux.pollfd = undefined;
        const fds = self.pollFds(&buf);
        var ts = nsToTimespec(linux.timespec, wait_ns);
        _ = linux.ppoll(fds.ptr, fds.len, &ts, null);
    }

    /// A1 F3/F10: upper bound on `recvBatch` calls per family, per
    /// `drainReplies` call (i.e. per `step()`). Without this, a socket kept
    /// full by a sustained inbound flood makes `recvBatch` keep returning
    /// full batches forever, and the `while (true)` loop below never
    /// reaches its "short batch => drained" exit -- so `step()` never
    /// returns, and every OTHER thing it is responsible for (sending due
    /// probes, firing timeouts, letting `run()`'s caller observe `stop()`)
    /// stops happening too. Measured 2026-09-05 (`perf flood2`, six
    /// concurrent flooders on the loopback RAW socket): `run()` budgeted at
    /// 200ms took 1500.9-9046.5ms across six runs (7.5x-45x), while a quiet
    /// run and a post-flood recovery run both held at 200.7-200.9ms.
    /// `batch_max` (16) * this is the worst case packets handled inline per
    /// family per `step()`; nothing is dropped by hitting the cap, only
    /// deferred to the very next `drainReplies` call -- the kernel socket
    /// buffer (`Options.recv_buf_size`, 1 MiB default) holds the rest, and
    /// `pollFds`/`waitReadable` will report the socket readable again
    /// immediately since it is still full.
    const max_batches_per_drain = 64;

    /// Read and process every already-received reply (non-blocking), up to
    /// the per-family budget above.
    fn drainReplies(self: *Pinger) RunError!void {
        // One realtime/monotonic pair converts kernel receive timestamps
        // (CLOCK_REALTIME) to the engine's monotonic clock.
        const mono_now = self.nowMono();
        const real_now = self.nowReal();

        inline for (.{ .v4, .v6 }) |fam| {
            const maybe_sock = switch (@as(echo.Family, fam)) {
                .v4 => self.sock4,
                .v6 => self.sock6,
            };
            if (maybe_sock != null) {
                const sock = self.socketFor(fam);
                var batches: usize = 0;
                while (true) {
                    const infos = sock.recvBatch(&self.recv_batch) catch
                        return error.RecvSlabTooSmall;
                    if (infos.len == 0) break;
                    for (infos) |info| {
                        const recv_mono = if (info.timestamp_real_ns) |ts_real|
                            mono_now - @max(real_now - ts_real, 0)
                        else
                            mono_now;
                        self.handleReply(fam, info, recv_mono);
                    }
                    batches += 1;
                    // A short batch means the socket is drained; hitting the
                    // budget means it probably is not, but step() must
                    // return control anyway (see doc comment above).
                    if (infos.len < Socket.batch_max or batches >= max_batches_per_drain) break;
                }
                if (sock.* == .os) self.drainErrQueue(fam, &sock.os);
            }
        }
    }

    /// A1 F5: read the socket error queue (`IP_RECVERR`/`IPV6_RECVERR`,
    /// which `Socket.open` now always sets) for ICMP errors about our own
    /// probes -- on the DGRAM path this is the ONLY way they are ever
    /// delivered (verified live: `errq2.py` under `unshare`, a forged Time
    /// Exceeded produced nothing on a normal `recvmsg` but appeared on
    /// `MSG_ERRQUEUE` immediately, with the quoted echo header as payload
    /// and the quoted destination as the reported address). Correlates the
    /// same way the RAW path's `.icmp_error` branch in `handleReply` does:
    /// by the quoted ident against this socket's own, then by `seq` against
    /// `seqmap`, then (if `check_source`) by the reported address against
    /// the resolved target. Bounded by the same per-`step()` budget as
    /// `drainReplies`, for the same reason.
    fn drainErrQueue(self: *Pinger, fam: echo.Family, sock: *const Socket) void {
        var n: usize = 0;
        while (n < Socket.batch_max * max_batches_per_drain) : (n += 1) {
            var one: [512]u8 = undefined;
            const info = sock.recvErr(&one) orelse break;
            if (info.packet.len < echo.echo_header_len) continue;
            const ident = std.mem.readInt(u16, info.packet[4..6], .big);
            const seq = std.mem.readInt(u16, info.packet[6..8], .big);
            if (ident != sock.ident) continue;
            const entry = self.seqmap.fetch(seq) orelse continue;
            const t = &self.targets.items[entry.target];
            if (t.addr.family() != fam) continue;
            if (self.cfg.check_source and !sourceMatches(info.src, t.addr)) continue;
            t.stats.icmp_errors +|= 1;
        }
    }
};

/// A non-negative nanosecond wait as a timespec-shaped `Ts` (`sec`, `nsec`).
/// A negative wait is zero; seconds beyond the `sec` type (an i32 on 32-bit
/// targets) saturate to its maximum instead of tripping a checked cast.
fn nsToTimespec(comptime Ts: type, ns: i64) Ts {
    const clamped = @max(ns, 0);
    const secs = @divTrunc(clamped, std.time.ns_per_s);
    const Sec = @TypeOf(@as(Ts, undefined).sec);
    return .{
        .sec = std.math.cast(Sec, secs) orelse std.math.maxInt(Sec),
        .nsec = @intCast(@mod(clamped, std.time.ns_per_s)),
    };
}

test "nsToTimespec saturates the seconds of a narrow sec type and clamps negatives" {
    const Narrow = struct { sec: i32, nsec: i64 };
    const big: i64 = (@as(i64, std.math.maxInt(i32)) + 1) * std.time.ns_per_s + 5;
    const sat = nsToTimespec(Narrow, big);
    try std.testing.expectEqual(@as(i32, std.math.maxInt(i32)), sat.sec);
    try std.testing.expectEqual(@as(i64, 5), sat.nsec);
    // The largest representable second count is passed through exactly.
    const edge = nsToTimespec(Narrow, @as(i64, std.math.maxInt(i32)) * std.time.ns_per_s + 7);
    try std.testing.expectEqual(@as(i32, std.math.maxInt(i32)), edge.sec);
    try std.testing.expectEqual(@as(i64, 7), edge.nsec);
    // i64::MAX on the real timespec: 292 years, no saturation needed.
    const real = nsToTimespec(linux.timespec, std.math.maxInt(i64));
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64) / std.time.ns_per_s), @as(i64, real.sec));
    // Negative waits are zero.
    const neg = nsToTimespec(Narrow, -5);
    try std.testing.expectEqual(@as(i32, 0), neg.sec);
    try std.testing.expectEqual(@as(i64, 0), neg.nsec);
    try std.testing.expectEqual(@as(i32, 1), nsToTimespec(Narrow, std.time.ns_per_s).sec);
}

fn sourceMatches(src: Socket.RecvInfo.SrcAddr, target: Addr) bool {
    return switch (src) {
        // A1 F13: "cannot verify" is not "verified" -- this returned `true`,
        // turning `check_source`, a fail-closed guard everywhere else, into
        // fail-open for the one case it could not judge. Not reachable on
        // Linux today: `recvmsg`/`recvmmsg` fill `msg_name` for both socket
        // kinds and both families, so `parseSrc` never actually returns
        // `.none` (see A1 audit record `icmp.md` F13). Fail closed anyway,
        // defensively, since nothing guarantees that stays true.
        .none => false,
        .v4 => |sa| switch (target) {
            .v4 => |ta| sa.addr == ta.addr,
            .v6 => false,
        },
        .v6 => |sa| switch (target) {
            .v6 => |ta| std.mem.eql(u8, &sa.addr, &ta.addr),
            .v4 => false,
        },
    };
}

/// sweep IC-2: a `Config` duration (u64 ns) as a signed timestamp delta.
/// `@intCast` of a value above maxInt(i64) is UB; saturate instead (292
/// years -- "never").
fn nsI64(ns: u64) i64 {
    return std.math.cast(i64, ns) orelse std.math.maxInt(i64);
}

fn backoff(timeout_ns: u64, factor: f32) u64 {
    const scaled = @as(f64, @floatFromInt(timeout_ns)) * @as(f64, factor);
    // A1 F4: `@intFromFloat` of a value that does not fit `u64` (NaN,
    // infinity, negative, or simply too large) is UB -- a panic in
    // Debug/ReleaseSafe, and in ReleaseFast (measured 2026-09-05: factors
    // 1e30 / -1.0 / NaN each ran unbounded, never returning). None of these
    // is a valid timeout multiplier's result, so none of them changes the
    // timeout: NaN/±infinity/negative keep the previous timeout, and an
    // overflowing product clamps to `cap`, a power of two (so it round-trips
    // through f64 exactly) far past any real-world timeout.
    if (!std.math.isFinite(scaled) or scaled < 0) return timeout_ns;
    const cap: f64 = @as(f64, 1 << 62); // ~146 years
    if (scaled > cap) return @intFromFloat(cap);
    return @intFromFloat(scaled);
}

/// Resolve an interface name to its index via ioctl(SIOCGIFINDEX), like
/// if_nametoindex(3). Returns null for unknown names.
fn ifNameToIndex(name: []const u8) ?u32 {
    if (name.len == 0 or name.len >= linux.IFNAMESIZE) return null;
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);

    var req: linux.ifreq = std.mem.zeroes(linux.ifreq);
    @memcpy(req.ifrn.name[0..name.len], name);
    if (linux.errno(linux.ioctl(fd, linux.SIOCGIFINDEX, @intFromPtr(&req))) != .SUCCESS)
        return null;
    return @intCast(req.ifru.ivalue);
}

pub fn monoNow() i64 {
    return std.math.cast(i64, clock_lib.monotonicNs()) orelse std.math.maxInt(i64);
}

fn realNow() i64 {
    return clock_lib.realtimeNs();
}

/// Milliseconds since midnight UT, as required by RFC 792 timestamps, at
/// `real_ns` (CLOCK_REALTIME).
fn originateMsAt(real_ns: i64) u32 {
    const ms = @divFloor(real_ns, std.time.ns_per_ms);
    return @intCast(@mod(ms, std.time.s_per_day * std.time.ms_per_s));
}

// ── tests: offline ──────────────────────────────────────────────────────────

test "addr parse and subnet keys" {
    const a = try Addr.parse("192.168.1.17");
    const b = try Addr.parse("192.168.1.200");
    const c = try Addr.parse("192.168.2.1");
    try std.testing.expectEqual(a.subnetKey(), b.subnetKey());
    try std.testing.expect(a.subnetKey() != c.subnetKey());

    const x = try Addr.parse("2001:db8::1");
    const y = try Addr.parse("2001:db8::ffff");
    const z = try Addr.parse("2001:db8:1::1");
    try std.testing.expectEqual(x.subnetKey(), y.subnetKey());
    try std.testing.expect(x.subnetKey() != z.subnetKey());

    try std.testing.expectError(error.InvalidAddress, Addr.parse("not-an-ip"));
    try std.testing.expectError(error.InvalidAddress, Addr.parse("10.0.0.1%1")); // scopes are v6-only
}

test "addr format and sameHost" {
    const a = try Addr.parse("10.0.0.1");
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try a.format(&w);
    try std.testing.expectEqualStrings("10.0.0.1", w.buffered());

    const b = try Addr.parse("2001:db8::1");
    var w6: std.Io.Writer = .fixed(&buf);
    try b.format(&w6);
    try std.testing.expectEqualStrings("2001:db8::1", w6.buffered());

    try std.testing.expect(a.sameHost(try Addr.parse("10.0.0.1")));
    try std.testing.expect(!a.sameHost(try Addr.parse("10.0.0.2")));
    try std.testing.expect(!a.sameHost(try Addr.parse("::1")));
}

test "addr round-trips through netaddr.Ip" {
    const ip = netaddr.parseIp("192.0.2.7").?;
    const addr = Addr.fromIp(ip);
    try std.testing.expect(addr.toIp().eql(ip));
    const ip6 = netaddr.parseIp("2001:db8::42").?;
    try std.testing.expect(Addr.fromIp(ip6).toIp().eql(ip6));
}

test "stats helpers" {
    var s: Stats = .{ .sent = 4, .recv = 3, .total_ns = 3_000_000 };
    try std.testing.expect(s.alive());
    try std.testing.expectEqual(@as(u32, 1), s.lost());
    try std.testing.expectEqual(@as(u32, 250), s.lossPermille());
    try std.testing.expectEqual(@as(u64, 1_000_000), s.avgNs().?);
}

test "stats stddev and jitter: online accumulation" {
    // The reply path's own update (`noteReply`).
    var s: Stats = .{};
    try std.testing.expectEqual(@as(?u64, null), s.stddevNs());
    try std.testing.expectEqual(@as(?u64, null), s.jitterNs());
    const rtts = [_]u64{ 10_000, 20_000, 40_000, 20_000 };
    for (rtts, 0..) |rtt, i| {
        s.noteReply(rtt);
        if (i == 0) {
            try std.testing.expectEqual(@as(?u64, 0), s.stddevNs());
            try std.testing.expectEqual(@as(?u64, null), s.jitterNs());
        }
    }
    // mean 22500; population variance = ((12.5)^2 + (2.5)^2 + (17.5)^2 + (2.5)^2) e6 / 4 = 118.75e6
    const sd = s.stddevNs().?;
    try std.testing.expect(sd >= 10_897 and sd <= 10_898);
    // |10->20| + |20->40| + |40->20| = 10+20+20 = 50 us over 3 gaps.
    try std.testing.expectEqual(@as(u64, 16_666), s.jitterNs().?);
}

test "stats stddev: identical RTTs give 0 and saturated sums stay finite" {
    var s: Stats = .{ .recv = 3, .rtt_m2 = 0, .jitter_sum_ns = std.math.maxInt(u64) };
    try std.testing.expectEqual(@as(?u64, 0), s.stddevNs());
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64) / 2), s.jitterNs().?);
    s.rtt_m2 = 1e300;
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), s.stddevNs());
}

test "stats helpers: no probes sent yet" {
    // Zero-sent must not be treated as 100% loss (or any other non-zero
    // permille) just because `lost() == 0 - 0 == 0` happens to also be 0;
    // this pins the early-return guard, not the arithmetic.
    const s: Stats = .{};
    try std.testing.expect(!s.alive());
    try std.testing.expectEqual(@as(u32, 0), s.lost());
    try std.testing.expectEqual(@as(u32, 0), s.lossPermille());
    try std.testing.expectEqual(@as(?u64, null), s.avgNs());
}

test "pinger init/deinit and target bookkeeping" {
    var p = try Pinger.init(std.testing.allocator, .{});
    defer p.deinit();
    const id = try p.addTarget("127.0.0.1");
    try std.testing.expectEqual(@as(TargetId, 0), id);
    try std.testing.expectEqual(@as(usize, 1), p.targetCount());
    try std.testing.expectEqual(@as(u32, 0), p.stats(id).sent);
}

test "icmp_timestamp rejects ipv6 targets" {
    var p = try Pinger.init(std.testing.allocator, .{ .icmp_timestamp = true });
    defer p.deinit();
    _ = try p.addTarget("::1");
    try std.testing.expectError(error.IcmpTimestampRequiresIpv4, p.run());
}

test "scheduling: global pacing shapes the next deadline" {
    // The scheduler is unit-testable without touching the network — the
    // C original's main_loop can only be exercised end-to-end.
    var p = try Pinger.init(std.testing.allocator, .{
        .interval_ns = 10 * std.time.ns_per_ms,
    });
    defer p.deinit();
    _ = try p.addTarget("192.0.2.1");

    const now = monoNow();
    try p.ping_q.push(p.gpa, .{ .time = now, .target = 0, .probe = 0 });

    // Nothing sent yet: the event is due immediately.
    try std.testing.expectEqual(@as(?i64, 0), p.nextWaitNs(now));

    // A packet just left: the same event must wait out the global gap.
    p.last_send_ns = now;
    try std.testing.expectEqual(@as(?i64, 10 * std.time.ns_per_ms), p.nextWaitNs(now));

    // A timeout due sooner takes precedence.
    try p.timeout_q.push(p.gpa, .{ .time = now + 3 * std.time.ns_per_ms, .target = 0, .probe = 0 });
    try std.testing.expectEqual(@as(?i64, 3 * std.time.ns_per_ms), p.nextWaitNs(now));
}

test "scheduling: subnet gap defers same-/24 sends" {
    var p = try Pinger.init(std.testing.allocator, .{
        .subnet_gap_ns = 5 * std.time.ns_per_ms,
    });
    defer p.deinit();
    const a = try p.addTarget("192.0.2.10");
    const b = try p.addTarget("192.0.2.20"); // same /24
    const c = try p.addTarget("192.0.3.10"); // different /24

    const now = monoNow();
    try p.subnet_last.put(p.gpa, p.targets.items[a].addr.subnetKey(), now);

    const ev_same: Event = .{ .time = now, .target = b, .probe = 0 };
    const ev_other: Event = .{ .time = now, .target = c, .probe = 0 };
    try std.testing.expectEqual(@as(?i64, now + 5 * std.time.ns_per_ms), p.subnetReadyAt(ev_same, now));
    try std.testing.expectEqual(@as(?i64, null), p.subnetReadyAt(ev_other, now));
}

test "seqmap correlation: a parsed reply resolves to its probe" {
    var sm = try SeqMap.init(std.testing.allocator);
    defer sm.deinit(std.testing.allocator);

    const seq = try sm.add(42, 3, 123_456);
    var pkt: [echo.echo_header_len]u8 = @splat(0);
    try echo.writeEchoRequest(.v4, &pkt, 0xcafe, seq);
    pkt[0] = echo.v4.echo_reply; // kernel echoes the id/seq back
    // A1 F7: the checksum covers the type byte -- a real reply carries its
    // own valid checksum, not the request's.
    std.mem.writeInt(u16, pkt[2..4], 0, .big);
    std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big);
    const parsed = echo.parseV4(&pkt, false);
    const entry = sm.fetch(parsed.echo_reply.seq).?;
    try std.testing.expectEqual(@as(u32, 42), entry.target);
    try std.testing.expectEqual(@as(u16, 3), entry.probe);
    try std.testing.expectEqual(@as(i64, 123_456), entry.sent_ns);
    sm.release(seq);
    try std.testing.expectEqual(@as(?seqmap.Entry, null), sm.fetch(seq));
}

test "A1 F4: retries = 65535 does not overflow the retry-count comparison" {
    // Before the fix, `t.attempts < 1 + self.cfg.retries` computed
    // `1 + 65535` in u16 arithmetic: Debug/ReleaseSafe panicked with
    // "integer overflow" (measured @ pinger.zig:766), ReleaseFast never
    // returned. `retries = 65535` is an extreme but legitimate
    // configuration choice, not a caller bug -- there was nothing to
    // reject, only arithmetic to fix. `attempts` starts at 0 (no
    // `prepareProbe` call happened here), so a retry must be scheduled.
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .alive, .retries = 65535 });
    defer p.deinit();
    _ = try p.addTarget("192.0.2.1");
    const seq = try p.seqmap.add(0, 0, monoNow());
    p.targets.items[0].pending = 1;
    p.inflight = 1;
    const ev: Event = .{ .time = monoNow(), .target = 0, .probe = 0, .seq = seq };
    try p.handleTimeout(ev, monoNow());
    try std.testing.expectEqual(@as(usize, 1), p.ping_q.items.len);
    try std.testing.expect(!p.targets.items[0].done);
}

test "retries = 65535 ends after the 65536th attempt (sweep D6)" {
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .alive, .retries = 65535, .interval_ns = 0 });
    defer p.deinit();
    _ = try p.addTarget("192.0.2.1");
    p.sock4 = .{ .os = .{ .fd = -1, .family = .v4, .kind = .dgram, .ident = 0x1234 } };
    const t = &p.targets.items[0];
    t.attempts = 65535;
    const now = monoNow();
    const seq = try p.prepareProbe(.{ .time = now, .target = 0, .probe = 65535 }, now, p.sendSlot(0));
    t.pending = 1;
    p.inflight = 1;
    try p.handleTimeout(.{ .time = now, .target = 0, .probe = 65535, .seq = seq }, now);
    // Unfixed: `attempts` wrapped to 0 and another retry was scheduled.
    try std.testing.expectEqual(@as(usize, 0), p.ping_q.items.len);
    try std.testing.expect(p.targets.items[0].done);
}

test "A1 F4: backoff() never produces UB for non-finite, negative, or overflowing factors" {
    // Measured 2026-09-05: backoff_factor = 1e30 / -1.0 / NaN each panicked
    // in Debug/ReleaseSafe (`@intFromFloat` of a value that does not fit
    // u64) and ran unbounded in ReleaseFast.
    try std.testing.expectEqual(@as(u64, 1) << 62, backoff(500_000_000, 1e30));
    try std.testing.expectEqual(@as(u64, 500_000_000), backoff(500_000_000, -1.0));
    try std.testing.expectEqual(@as(u64, 500_000_000), backoff(500_000_000, std.math.nan(f32)));
    // The ordinary case is unaffected.
    try std.testing.expectEqual(@as(u64, 750_000_000), backoff(500_000_000, 1.5));
}

test "A1 F4: max_inflight >= seqmap.capacity is reported, not asserted" {
    // Was `std.debug.assert(cfg.max_inflight < seqmap.capacity)`, compiled
    // out of ReleaseFast/ReleaseSmall.
    try std.testing.expectError(
        error.MaxInflightTooLarge,
        Pinger.init(std.testing.allocator, .{ .max_inflight = seqmap.capacity }),
    );
    // Positive control: a legal value still initializes.
    var p = try Pinger.init(std.testing.allocator, .{ .max_inflight = seqmap.capacity - 1 });
    p.deinit();
}

test "A1 F13: no source information never counts as a source match" {
    // `.none` used to return true ("cannot verify" read as "verified"), a
    // fail-open reading of a guard that is fail-closed everywhere else.
    const target = try Addr.parse("192.0.2.1");
    try std.testing.expect(!sourceMatches(.none, target));
    const target6 = try Addr.parse("2001:db8::1");
    try std.testing.expect(!sourceMatches(.none, target6));
}

test "A1 F8: sourceMatches compares every octet, not just the first" {
    // No test previously distinguished a comparison that only checked a
    // subset of the address (A1 F12 mutation table, m7: "source compared by
    // only its first octet") from the real one -- both left the suite
    // green.
    const target = try Addr.parse("192.0.2.1");
    const wrong = [_][]const u8{ "10.0.2.1", "192.10.2.1", "192.0.10.1", "192.0.2.10" };
    for (wrong) |w| {
        const addr = try Addr.parse(w);
        const sa: linux.sockaddr.in = switch (addr) {
            .v4 => |a| a,
            .v6 => unreachable,
        };
        try std.testing.expect(!sourceMatches(.{ .v4 = sa }, target));
    }
    const good: linux.sockaddr.in = switch (target) {
        .v4 => |a| a,
        .v6 => unreachable,
    };
    try std.testing.expect(sourceMatches(.{ .v4 = good }, target));

    const target6 = try Addr.parse("2001:db8::1");
    const wrong6 = [_][]const u8{ "2001:db9::1", "2001:db8::2" };
    for (wrong6) |w| {
        const addr = try Addr.parse(w);
        const sa: linux.sockaddr.in6 = switch (addr) {
            .v6 => |a| a,
            .v4 => unreachable,
        };
        try std.testing.expect(!sourceMatches(.{ .v6 = sa }, target6));
    }
}

test "A1 F2: check_source now validates the quoted destination inside an ICMP error too" {
    // Before this fix, `check_source` sat only in the `.echo_reply` branch
    // of handleReply. Measured live 2026-09-05 (`te_wrongdst_cs_raw`): a
    // Time Exceeded quoting the WRONG destination but carrying the right
    // (guessable) ident/seq still incremented that target's icmp_errors
    // even with check_source = true.
    var p = try Pinger.init(std.testing.allocator, .{ .check_source = true });
    defer p.deinit();
    const id = try p.addTarget("10.9.9.77");
    // .dgram: no raw IP header to strip, so `pkt` below is the ICMP message
    // as-is (recvmsg on a DGRAM ping socket never sees the IP header).
    p.sock4 = .{ .os = .{ .fd = -1, .family = .v4, .kind = .dgram, .ident = 0x1234 } };

    const seq = try p.seqmap.add(id, 0, monoNow());

    var pkt: [echo.echo_header_len + 20 + echo.echo_header_len]u8 = @splat(0);
    pkt[0] = echo.v4.time_exceeded;
    pkt[8] = 0x45; // quoted IHL = 5
    const orig = pkt[8 + 20 ..];
    orig[0] = echo.v4.echo_request;
    std.mem.writeInt(u16, orig[4..6], 0x1234, .big);
    std.mem.writeInt(u16, orig[6..8], seq, .big);
    // Quoted destination = 8.8.8.8, NOT the real target 10.9.9.77.
    pkt[8 + 16] = 8;
    pkt[8 + 17] = 8;
    pkt[8 + 18] = 8;
    pkt[8 + 19] = 8;
    std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big); // A1 F7

    p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
    try std.testing.expectEqual(@as(u32, 0), p.stats(id).icmp_errors);

    // Positive control: same packet, quoted destination corrected to the
    // real target -- must be counted.
    const target_bytes: [4]u8 = switch (p.targetAddr(id)) {
        .v4 => |a| std.mem.toBytes(a.addr),
        .v6 => unreachable,
    };
    @memcpy(pkt[8 + 16 ..][0..4], &target_bytes);
    pkt[2] = 0;
    pkt[3] = 0;
    std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big);
    p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).icmp_errors);
}

// ── A1 F12: mutation-table gaps in the correlation/scheduling layer ─────────
//
// icmp.md audit F12: 22 mutations across the correlation and scheduling
// layer left the whole suite green. Unlike the boundary-check gaps in
// echo.zig/Socket.zig above, these are not "unreachable without a specific
// input shape" -- they are simply guards nothing ever exercised through
// `handleReply`/`dispatchDue`/`handleTimeout`/`step` with a case built to
// depend on them.

test "A1 F12 m2/m3/m31: a RAW socket's ident check compares the WHOLE 16 bits, not part of it" {
    // `if (sock.kind() == .raw and r.ident != sock.ident()) return;` -- m2
    // deletes it outright, m3 weakens it to the high byte only, m31 to a
    // single bit. A single test that flips every bit position one at a time
    // (all other bits matching) catches all three: whichever subset of bits
    // a weakened comparison actually checks, at least one of the 16 flips
    // touches a bit outside that subset and would wrongly be accepted.
    // check_source: false -- this test isolates the ident check; the
    // crafted RecvInfo below carries no source address (A1 F8 changed the
    // default to true, which would otherwise reject every reply here on
    // the unrelated source-address guard before the ident check is even
    // reached).
    var p = try Pinger.init(std.testing.allocator, .{ .check_source = false });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    p.sock4 = .{ .os = .{ .fd = -1, .family = .v4, .kind = .raw, .ident = 0x1234 } };
    p.targets.items[id].pending = 1;
    p.inflight = 1;
    const seq = try p.seqmap.add(id, 0, monoNow());

    var pkt: [20 + echo.echo_header_len]u8 = @splat(0);
    pkt[0] = 0x45; // IP header, IHL = 5 -> 20 bytes, stripped by the .raw path
    const icmp = pkt[20..];
    icmp[0] = echo.v4.echo_reply;
    std.mem.writeInt(u16, icmp[6..8], seq, .big);

    var bit: u4 = 0;
    while (true) : (bit += 1) {
        const wrong_ident = p.sock4.?.os.ident ^ (@as(u16, 1) << bit);
        std.mem.writeInt(u16, icmp[4..6], wrong_ident, .big);
        icmp[2] = 0;
        icmp[3] = 0;
        std.mem.writeInt(u16, icmp[2..4], echo.checksum(icmp), .big);
        p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
        if (bit == 15) break;
    }
    try std.testing.expectEqual(@as(u32, 0), p.stats(id).recv);

    // Positive control: the correct ident resolves the probe.
    std.mem.writeInt(u16, icmp[4..6], p.sock4.?.os.ident, .big);
    icmp[2] = 0;
    icmp[3] = 0;
    std.mem.writeInt(u16, icmp[2..4], echo.checksum(icmp), .big);
    p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).recv);
}

test "A1 F12 m4/m32: an ICMP error's orig_ident check compares the WHOLE 16 bits, not part of it" {
    // `if (e.orig_ident != sock.ident()) return;` -- same bit-flip technique
    // as m2/m3/m31 above, applied to the ICMP-error correlation path.
    var p = try Pinger.init(std.testing.allocator, .{});
    defer p.deinit();
    const id = try p.addTarget("10.9.9.77");
    p.sock4 = .{ .os = .{ .fd = -1, .family = .v4, .kind = .dgram, .ident = 0x1234 } };
    const seq = try p.seqmap.add(id, 0, monoNow());

    var pkt: [echo.echo_header_len + 20 + echo.echo_header_len]u8 = @splat(0);
    pkt[0] = echo.v4.time_exceeded;
    pkt[8] = 0x45; // quoted IHL = 5
    const orig = pkt[8 + 20 ..];
    orig[0] = echo.v4.echo_request;
    std.mem.writeInt(u16, orig[6..8], seq, .big);
    const target_bytes: [4]u8 = switch (p.targetAddr(id)) {
        .v4 => |a| std.mem.toBytes(a.addr),
        .v6 => unreachable,
    };
    @memcpy(pkt[8 + 16 ..][0..4], &target_bytes); // correct quoted dest -- isolate the ident check

    var bit: u4 = 0;
    while (true) : (bit += 1) {
        const wrong_ident = p.sock4.?.os.ident ^ (@as(u16, 1) << bit);
        std.mem.writeInt(u16, orig[4..6], wrong_ident, .big);
        pkt[2] = 0;
        pkt[3] = 0;
        std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big); // A1 F7
        p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
        if (bit == 15) break;
    }
    try std.testing.expectEqual(@as(u32, 0), p.stats(id).icmp_errors);

    // Positive control: the correct ident counts the error.
    std.mem.writeInt(u16, orig[4..6], p.sock4.?.os.ident, .big);
    pkt[2] = 0;
    pkt[3] = 0;
    std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big);
    p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).icmp_errors);
}

test "A1 F12 m5: a reply arriving on the wrong address family's socket does not resolve a probe" {
    // `if (t.addr.family() != fam) return;` -- a seq number is a 16-bit
    // space SHARED across both sockets (comment above `SeqMap`), so nothing
    // else stops an event on the wrong family's socket from matching a
    // live entry by seq number alone.
    // check_source: false -- isolates the family check (A1 F8 changed the
    // default; see the m2/m3/m31 test above for why).
    var p = try Pinger.init(std.testing.allocator, .{ .check_source = false });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1"); // a v4 target
    p.sock6 = .{ .os = .{ .fd = -1, .family = .v6, .kind = .dgram, .ident = 0x1234 } };
    p.targets.items[id].pending = 1;
    p.inflight = 1;
    const seq = try p.seqmap.add(id, 0, monoNow());

    var pkt6: [echo.echo_header_len]u8 = @splat(0);
    pkt6[0] = echo.v6.echo_reply;
    std.mem.writeInt(u16, pkt6[4..6], 0x1234, .big);
    std.mem.writeInt(u16, pkt6[6..8], seq, .big);
    p.handleReply(.v6, .{ .packet = &pkt6 }, monoNow());
    try std.testing.expectEqual(@as(u32, 0), p.stats(id).recv);

    // Positive control: the SAME seq, delivered on the matching (v4) family.
    p.sock4 = .{ .os = .{ .fd = -1, .family = .v4, .kind = .dgram, .ident = 0x1234 } };
    var pkt4: [echo.echo_header_len]u8 = @splat(0);
    pkt4[0] = echo.v4.echo_reply;
    std.mem.writeInt(u16, pkt4[4..6], 0x1234, .big);
    std.mem.writeInt(u16, pkt4[6..8], seq, .big);
    std.mem.writeInt(u16, pkt4[2..4], echo.checksum(&pkt4), .big);
    p.handleReply(.v4, .{ .packet = &pkt4 }, monoNow());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).recv);
}

test "A1 F12 m6: check_source, when enabled, is actually enforced on echo replies (not just ICMP errors)" {
    // `if (self.cfg.check_source and !sourceMatches(info.src, t.addr)) {`
    // in the `.echo_reply` arm -- the F2 fix added the equivalent gate to
    // the `.icmp_error` arm (see the F2 test above) but nothing exercised
    // THIS one with an actual mismatched source.
    var p = try Pinger.init(std.testing.allocator, .{ .check_source = true });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    p.sock4 = .{ .os = .{ .fd = -1, .family = .v4, .kind = .dgram, .ident = 0x1234 } };
    p.targets.items[id].pending = 1;
    p.inflight = 1;
    const seq = try p.seqmap.add(id, 0, monoNow());

    var pkt: [echo.echo_header_len]u8 = @splat(0);
    pkt[0] = echo.v4.echo_reply;
    std.mem.writeInt(u16, pkt[4..6], 0x1234, .big);
    std.mem.writeInt(u16, pkt[6..8], seq, .big);
    std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big);

    const wrong = try Addr.parse("10.0.0.9");
    const wrong_sa: linux.sockaddr.in = switch (wrong) {
        .v4 => |a| a,
        .v6 => unreachable,
    };
    p.handleReply(.v4, .{ .packet = &pkt, .src = .{ .v4 = wrong_sa } }, monoNow());
    try std.testing.expectEqual(@as(u32, 0), p.stats(id).recv);
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).source_mismatches);

    // Positive control: the correct source resolves the (still-live) probe.
    const good = try Addr.parse("192.0.2.1");
    const good_sa: linux.sockaddr.in = switch (good) {
        .v4 => |a| a,
        .v6 => unreachable,
    };
    p.handleReply(.v4, .{ .packet = &pkt, .src = .{ .v4 = good_sa } }, monoNow());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).recv);
}

test "A1 F12 m17: a second reply to an already-answered probe counts as a duplicate, not a second reply" {
    // `if (entry.answered) { t.stats.duplicates += 1; ...; return; }` --
    // without it a replayed/duplicated reply on the wire would resolve the
    // probe (and decrement pending/inflight) a second time.
    // check_source: false -- isolates duplicate detection (A1 F8 changed
    // the default; see the m2/m3/m31 test above for why).
    var p = try Pinger.init(std.testing.allocator, .{ .check_source = false });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    p.sock4 = .{ .os = .{ .fd = -1, .family = .v4, .kind = .dgram, .ident = 0x1234 } };
    p.targets.items[id].pending = 1;
    p.inflight = 1;
    const seq = try p.seqmap.add(id, 0, monoNow());

    var pkt: [echo.echo_header_len]u8 = @splat(0);
    pkt[0] = echo.v4.echo_reply;
    std.mem.writeInt(u16, pkt[4..6], 0x1234, .big);
    std.mem.writeInt(u16, pkt[6..8], seq, .big);
    std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big);

    p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).recv);
    try std.testing.expectEqual(@as(u32, 0), p.stats(id).duplicates);

    p.handleReply(.v4, .{ .packet = &pkt }, monoNow());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).recv); // unchanged
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).duplicates);
}

test "A1 F12 m19: dispatchDue never sends past max_inflight" {
    // `if (self.inflight + n >= self.cfg.max_inflight) break :collect;`
    var p = try Pinger.init(std.testing.allocator, .{ .max_inflight = 4 });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    p.inflight = 4; // already at the cap
    const now = monoNow();
    try p.ping_q.push(p.gpa, .{ .time = now, .target = id, .probe = 0 });
    try p.dispatchDue();
    try std.testing.expectEqual(@as(usize, 1), p.ping_q.items.len); // still queued, not sent
    try std.testing.expectEqual(@as(u32, 4), p.inflight); // unchanged
}

test "A1 F12 m20: dispatchDue waits out the global pacing gap before sending" {
    // `if (now - self.last_send_ns < interval_ns) break :collect;` (the
    // n == 0 branch of the collect loop's pacing gate).
    var p = try Pinger.init(std.testing.allocator, .{ .interval_ns = 10 * std.time.ns_per_ms });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    const now = monoNow();
    p.last_send_ns = now; // a packet just left
    try p.ping_q.push(p.gpa, .{ .time = now, .target = id, .probe = 0 });
    try p.dispatchDue();
    try std.testing.expectEqual(@as(usize, 1), p.ping_q.items.len); // still queued, gap not elapsed
    try std.testing.expectEqual(@as(u32, 0), p.inflight);
}

test "A1 F12 m23: a stale timeout event for a reused slot is dropped, not misattributed" {
    // `if (entry.target != ev.target or entry.probe != ev.probe) return;`
    // inside `handleTimeout` -- a second line of defense past `step`'s own
    // owner check, for a slot that was released and reused between when a
    // timeout event was scheduled and when it fires.
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .alive, .retries = 3 });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    const seq = try p.seqmap.add(id, 5, monoNow()); // the slot now belongs to probe 5
    p.targets.items[id].pending = 1;
    p.inflight = 1;

    // A stale event for the SAME seq but a DIFFERENT probe, as if the slot
    // had been released and reused since the event was scheduled.
    const stale: Event = .{ .time = monoNow(), .target = id, .probe = 999, .seq = seq };
    try p.handleTimeout(stale, monoNow());

    try std.testing.expectEqual(@as(u32, 1), p.inflight); // untouched
    try std.testing.expectEqual(@as(u32, 1), p.targets.items[id].pending); // untouched
    try std.testing.expectEqual(@as(usize, 0), p.ping_q.items.len); // no bogus retry scheduled
}

test "A1 F12 m24: a timeout scheduled in the future does not fire early" {
    // `if (ev.time > now) break;` in `step`'s timeout-draining loop.
    var p = try Pinger.init(std.testing.allocator, .{});
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    const seq = try p.seqmap.add(id, 0, monoNow());
    p.targets.items[id].pending = 1;
    p.inflight = 1;
    const now = monoNow();
    try p.timeout_q.push(p.gpa, .{
        .time = now + 60 * std.time.ns_per_s, // far in the future
        .target = id,
        .probe = 0,
        .seq = seq,
    });
    _ = try p.step();
    try std.testing.expectEqual(@as(u32, 1), p.inflight);
    try std.testing.expectEqual(@as(u32, 1), p.targets.items[id].pending);
    try std.testing.expect(p.seqmap.fetch(seq) != null);
}

/// `std.Thread.sleep` does not exist in 0.16; a direct `nanosleep(2)` is the
/// dependency-free replacement, matching this file's existing raw-syscall
/// style (`monoNow`/`realNow` above).
fn sleepMs(ms: u64) void {
    var ts: linux.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * std.time.ns_per_ms),
    };
    _ = linux.nanosleep(&ts, null);
}

// ── tests: A1 F3/F5 (need a real ICMP socket; skip without access) ──────────

test "A1 F3: step() returns promptly even while its socket is being flooded" {
    // `drainReplies`'s per-family loop used to have no cap on how many
    // `recvBatch` calls it would make -- under a sustained flood it never
    // reached the "short batch => drained" exit, so `step()` (and therefore
    // `run()`'s own timing loop) never got control back. Measured live
    // 2026-09-05 (`perf flood2`, six concurrent flooders on the loopback RAW
    // socket): a 200ms-budget `run()` took 1500.9-9046.5ms (7.5x-45x) across
    // six runs, while a quiet run and a post-flood recovery run both held
    // 200.7-200.9ms.
    var p = try Pinger.init(std.testing.allocator, .{ .socket_mode = .raw });
    defer p.deinit();
    _ = try p.addTarget("127.0.0.1");
    p.prepare() catch |err| switch (err) {
        error.PermissionDenied, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };

    // Several RAW sockets flood loopback as fast as the kernel accepts
    // sends, each batching Socket.batch_max packets per sendmmsg call
    // (single-packet sendto() per iteration turned out far too slow to
    // outrun recvmmsg's own drain rate and never reproduced the bug this
    // guards). RAW sockets see every ICMP packet on the host (Socket.zig's
    // own doc comment on the .raw branch of handleReply), so this reaches
    // `p.sock4` without needing an actual round trip through anything.
    const flood_threads = 4;
    var flood_socks: [flood_threads]Socket = undefined;
    var opened: usize = 0;
    defer for (flood_socks[0..opened]) |*s| s.close();
    for (0..flood_threads) |i| {
        flood_socks[i] = Socket.open(.v4, .raw, .{}) catch |err| switch (err) {
            error.PermissionDenied, error.AddressFamilyUnsupported => return error.SkipZigTest,
            else => return err,
        };
        opened += 1;
    }

    var stop = std.atomic.Value(bool).init(false);
    const Flooder = struct {
        fn run(s: *const Socket, halt: *std.atomic.Value(bool)) void {
            var dst: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, 1 }) };
            const dst_ptr: *const linux.sockaddr = @ptrCast(&dst);
            var pkt: [echo.echo_header_len]u8 = @splat(0);
            pkt[0] = echo.v4.echo_request;
            var addrs: [Socket.batch_max]*const linux.sockaddr = undefined;
            var pkts: [Socket.batch_max][]const u8 = undefined;
            for (0..Socket.batch_max) |i| {
                addrs[i] = dst_ptr;
                pkts[i] = &pkt;
            }
            while (!halt.load(.monotonic)) {
                _ = s.sendMany(&addrs, @sizeOf(linux.sockaddr.in), &pkts) catch 0;
            }
        }
    };
    var threads: [flood_threads]std.Thread = undefined;
    for (0..flood_threads) |i|
        threads[i] = try std.Thread.spawn(.{}, Flooder.run, .{ &flood_socks[i], &stop });
    defer {
        stop.store(true, .monotonic);
        for (threads) |t| t.join();
    }
    // Let the flood actually build up a backlog in the socket buffer before
    // measuring -- otherwise step() might race ahead of it.
    sleepMs(100);

    const t0 = monoNow();
    _ = try p.step();
    const elapsed_ms = @divTrunc(monoNow() - t0, std.time.ns_per_ms);

    // Budget: max_batches_per_drain (64) * Socket.batch_max (16) packets
    // handled inline per family, plus the error-queue drain -- thousands of
    // packets of local CPU work, comfortably under a second, and nowhere
    // near the flood's measured RED range (1500-9046ms).
    try std.testing.expect(elapsed_ms < 1000);
}

/// Forge a Time Exceeded about one probe on a DGRAM pinger (starting from
/// `preset` already-counted errors) and return `icmp_errors` after the drain.
fn errQueueRoundTrip(preset: u32) !u32 {
    // On the (default, preferred) DGRAM path the kernel never puts an ICMP
    // error about our own probe on the normal receive queue -- it can only
    // be read back via IP_RECVERR + MSG_ERRQUEUE. Verified live under
    // `unshare` (`errq2.py`): a forged Time Exceeded quoting a DGRAM
    // socket's own ident/seq produced NOTHING on a normal recvmsg, but
    // appeared on the error queue immediately once IP_RECVERR was set --
    // with the quoted echo header as payload and the quoted destination as
    // the reported address.
    var p = try Pinger.init(std.testing.allocator, .{});
    defer p.deinit();
    const id = try p.addTarget("10.9.9.77");
    p.prepare() catch |err| switch (err) {
        error.PermissionDenied, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    p.targets.items[id].stats.icmp_errors = preset;
    const sock4 = &(p.sock4.?);
    // This test is specifically about the DGRAM path (A1 F5's "always 0"
    // claim does not apply to RAW, which already saw ICMP errors before
    // this fix). Environments where .auto fell back to RAW skip it.
    if (sock4.kind() != .dgram) return error.SkipZigTest;

    var injector = Socket.open(.v4, .raw, .{}) catch |err| switch (err) {
        error.PermissionDenied, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return err,
    };
    defer injector.close();

    const seq = try p.seqmap.add(id, 0, monoNow());

    // A forged ICMP Time Exceeded, quoting our own DGRAM socket's ident and
    // this probe's seq, with the quoted destination set to the real target
    // -- exactly what a real router's reply to this probe would carry.
    var pkt: [echo.echo_header_len + 20 + echo.echo_header_len]u8 = @splat(0);
    pkt[0] = echo.v4.time_exceeded;
    pkt[8] = 0x45; // quoted IHL = 5
    pkt[8 + 8] = 64; // quoted TTL
    pkt[8 + 9] = 1; // quoted protocol = IPPROTO_ICMP -- required for the
    // kernel to match this quoted packet back to an ICMP (ping) socket at
    // all; without it the error queue never sees it, regardless of ident.
    pkt[8 + 12] = 127; // quoted source = 127.0.0.1 (our own local address)
    pkt[8 + 13] = 0;
    pkt[8 + 14] = 0;
    pkt[8 + 15] = 1;
    const target_bytes: [4]u8 = switch (p.targetAddr(id)) {
        .v4 => |a| std.mem.toBytes(a.addr),
        .v6 => unreachable,
    };
    @memcpy(pkt[8 + 16 ..][0..4], &target_bytes); // quoted destination
    const orig = pkt[8 + 20 ..];
    orig[0] = echo.v4.echo_request;
    std.mem.writeInt(u16, orig[4..6], sock4.ident(), .big);
    std.mem.writeInt(u16, orig[6..8], seq, .big);
    std.mem.writeInt(u16, pkt[2..4], echo.checksum(&pkt), .big);

    var dst_sa: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &[4]u8{ 127, 0, 0, 1 }) };
    try injector.sendTo(@ptrCast(&dst_sa), @sizeOf(linux.sockaddr.in), &pkt);

    // Give the kernel a moment to route the injected packet and queue the
    // error before draining.
    sleepMs(50);

    try p.drainReplies(); // exercises drainErrQueue (A1 F5) internally
    return p.stats(id).icmp_errors;
}

test "A1 F5: the socket error queue delivers ICMP errors for a DGRAM ping socket's own probes" {
    try std.testing.expectEqual(@as(u32, 1), try errQueueRoundTrip(0));
}

test "drainErrQueue: icmp_errors saturates at maxInt(u32) on a real error-queue entry" {
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), try errQueueRoundTrip(std.math.maxInt(u32)));
    try std.testing.expectEqual(@as(u32, std.math.maxInt(u32)), try errQueueRoundTrip(std.math.maxInt(u32) - 1));
}

// ── tests: integration (loopback; skipped without ICMP socket access) ───────

/// Captures per-probe outcomes for the loopback integration tests.
const Capture = struct {
    replies: u32 = 0,
    others: u32 = 0,
    last_id: TargetId = 0,
    last_probe: u16 = 0,
    last_rtt_ns: u64 = 0,
    last_dst: ?netaddr.Ip = null,

    fn cb(ctx: ?*anyopaque, id: TargetId, probe: u16, outcome: Outcome) void {
        const self: *Capture = @ptrCast(@alignCast(ctx.?));
        switch (outcome) {
            .reply => |r| {
                self.replies += 1;
                self.last_id = id;
                self.last_probe = probe;
                self.last_rtt_ns = r.rtt_ns;
                self.last_dst = r.dst;
            },
            else => self.others += 1,
        }
    }
};

fn pingLoopback(target: []const u8) !void {
    return pingLoopbackVia(target, null);
}

fn pingLoopbackVia(target: []const u8, io: ?std.Io) !void {
    var p = try Pinger.init(std.testing.allocator, .{
        .retries = 0,
        .timeout_ns = 2 * std.time.ns_per_s,
        .interval_ns = 0,
        .io = io,
    });
    defer p.deinit();
    const id = try p.addTarget(target);
    var cap: Capture = .{};
    p.setResultCallback(&cap, Capture.cb);

    p.run() catch |e| switch (e) {
        // No ICMP socket in this environment: no CAP_NET_RAW and a
        // restrictive net.ipv4.ping_group_range (or the address family is
        // unavailable, e.g. IPv6 disabled).
        error.PermissionDenied, error.AddressFamilyUnsupported => return error.SkipZigTest,
        else => return e,
    };

    // Exactly one probe, answered by a correlated echo reply.
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).sent);
    try std.testing.expect(p.stats(id).alive());
    try std.testing.expectEqual(@as(u32, 1), cap.replies);
    try std.testing.expectEqual(@as(u32, 0), cap.others);
    try std.testing.expectEqual(id, cap.last_id);
    try std.testing.expectEqual(@as(u16, 0), cap.last_probe);
    // Plausible loopback RTT: below a second (and equal to the recorded stat).
    try std.testing.expect(cap.last_rtt_ns < std.time.ns_per_s);
    try std.testing.expectEqual(cap.last_rtt_ns, p.stats(id).last_ns);
    // The reply came back to the address the probe went out from, which on
    // loopback without a source bind is the target itself; `std.Io` sockets
    // deliver no control messages.
    if (io == null) {
        try std.testing.expect(cap.last_dst.?.eql(netaddr.parseIp(target).?));
    } else try std.testing.expectEqual(@as(?netaddr.Ip, null), cap.last_dst);
}

test "integration: the reply's destination is the bound source, not the target" {
    var p = try Pinger.init(std.testing.allocator, .{
        .retries = 0,
        .timeout_ns = 2 * std.time.ns_per_s,
        .interval_ns = 0,
        .source4 = try Addr.parse("127.0.0.2"),
    });
    defer p.deinit();
    const id = try p.addTarget("127.0.0.1");
    var cap: Capture = .{};
    p.setResultCallback(&cap, Capture.cb);
    p.run() catch |e| switch (e) {
        error.PermissionDenied, error.AddressFamilyUnsupported, error.SourceAddressBind => return error.SkipZigTest,
        else => return e,
    };
    try std.testing.expect(p.stats(id).alive());
    try std.testing.expect(cap.last_dst.?.eql(netaddr.parseIp("127.0.0.2").?));
}

test "integration: ping 127.0.0.1 replies with a plausible RTT" {
    try pingLoopback("127.0.0.1");
}

test "integration: ping ::1 replies with a plausible RTT" {
    try pingLoopback("::1");
}

test "integration: over std.Io (Config.io), ping 127.0.0.1 and ::1" {
    // The path a simulator or an evented `Io` takes: ping sockets from
    // `std.Io.net`, clocks and waits from the `Io` (simio pilot).
    try pingLoopbackVia("127.0.0.1", std.testing.io);
    pingLoopbackVia("::1", std.testing.io) catch |e| switch (e) {
        error.SkipZigTest => {}, // IPv6 unavailable here; v4 above ran
        else => return e,
    };
}

test "Config.io refuses options only raw-syscall sockets implement" {
    var p = try Pinger.init(std.testing.allocator, .{ .io = std.testing.io, .ttl = 5 });
    defer p.deinit();
    _ = try p.addTarget("127.0.0.1");
    try std.testing.expectError(error.NeedsRawSockets, p.prepare());
}

test "integration: embed API prepare/step/pollFds round against loopback" {
    var p = try Pinger.init(std.testing.allocator, .{
        .retries = 0,
        .timeout_ns = 300 * std.time.ns_per_ms,
        .interval_ns = 0,
    });
    defer p.deinit();
    const id = try p.addTarget("127.0.0.1");

    p.prepare() catch |e| switch (e) {
        // No ICMP socket privileges in this environment (CI sandbox).
        error.PermissionDenied => return error.SkipZigTest,
        else => return e,
    };

    var iterations: u32 = 0;
    while (try p.step()) |deadline| : (iterations += 1) {
        try std.testing.expect(iterations < 1000);
        var buf: [2]linux.pollfd = undefined;
        const fds = p.pollFds(&buf);
        try std.testing.expect(fds.len == 1);
        const wait = @max(deadline - monoNow(), 0);
        var ts: linux.timespec = .{
            .sec = @intCast(@divTrunc(wait, std.time.ns_per_s)),
            .nsec = @intCast(@mod(wait, std.time.ns_per_s)),
        };
        _ = linux.ppoll(fds.ptr, fds.len, &ts, null);
    }

    try std.testing.expect(p.stats(id).alive());
    try std.testing.expectEqual(@as(u32, 1), p.stats(id).sent);
}

test "step drops a stale event without releasing the answered slot of a newer probe (sweep audit GZ-B2)" {
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .count, .count = 1 });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    p.ping_q.items.len = 0; // only the hand-placed events matter
    const sent = monoNow();
    const seq = try p.seqmap.add(id, 0, sent);
    p.seqmap.fetchPtr(seq).?.answered = true; // the live probe was answered, its slot is kept for duplicates
    const due = monoNow() - 1;
    // Same target, probe number and slot, but the send time of an earlier lap.
    try p.timeout_q.push(p.gpa, .{ .time = due, .target = id, .probe = 0, .seq = seq, .sent_ns = sent - 7 });
    _ = try p.step();
    try std.testing.expect(p.seqmap.fetch(seq) != null);
    // Positive control: the event that belongs to the probe releases the slot.
    try p.timeout_q.push(p.gpa, .{ .time = due, .target = id, .probe = 0, .seq = seq, .sent_ns = sent });
    _ = try p.step();
    try std.testing.expect(p.seqmap.fetch(seq) == null);
}

test "handleTimeout ignores an event whose send time is not the live entry's (sweep audit GZ-B3)" {
    // The second line of defense past `step`'s owner check, now keyed on the
    // send time as well (same target, probe and slot, different lap).
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .count, .count = 1 });
    defer p.deinit();
    const id = try p.addTarget("192.0.2.1");
    const sent = monoNow();
    const seq = try p.seqmap.add(id, 0, sent);
    p.targets.items[id].pending = 1;
    p.inflight = 1;
    try p.handleTimeout(.{ .time = sent, .target = id, .probe = 0, .seq = seq, .sent_ns = sent - 7 }, sent);
    try std.testing.expectEqual(@as(u32, 1), p.inflight);
    try std.testing.expectEqual(@as(u16, 1), p.targets.items[id].pending);
    try std.testing.expect(p.seqmap.fetch(seq) != null);
    try p.handleTimeout(.{ .time = sent, .target = id, .probe = 0, .seq = seq, .sent_ns = sent }, sent);
    try std.testing.expectEqual(@as(u32, 0), p.inflight);
    try std.testing.expect(p.seqmap.fetch(seq) == null);
}

test "takeSlot finds the one free id however far the cursor has to walk, and fails only when none is free (sweep audit GZ-B4)" {
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .count, .count = 1 });
    defer p.deinit();
    const now = monoNow();
    var i: usize = 0;
    while (i < seqmap.capacity) : (i += 1) _ = try p.seqmap.add(0, 0, now); // every id held by a probe in flight
    // Every id held and unanswered: nothing to recycle, nothing to skip to.
    try std.testing.expectError(error.SequenceSpaceExhausted, p.takeSlot(0, 1, now));
    // One id free, the cursor just past it: the walk takes all 65536 tries.
    const free: u16 = 1234;
    p.seqmap.release(free);
    p.seqmap.cursor = free +% 1;
    try std.testing.expectEqual(free, try p.takeSlot(0, 1, now));
}

// ── whole-module mutation audit (2026-11-17): private-function tests ─────────

test "audit: Stats accessors at their edges" {
    const one: Stats = .{ .sent = 3, .recv = 1, .total_ns = 5 };
    try std.testing.expectEqual(@as(?u64, 5), one.avgNs()); // a single reply has an average
    try std.testing.expectEqual(@as(?u64, 0), one.stddevNs()); // and a deviation of 0
    try std.testing.expectEqual(@as(?u64, null), one.jitterNs()); // but no jitter
    const two: Stats = .{ .sent = 3, .recv = 2, .jitter_sum_ns = 10 };
    try std.testing.expectEqual(@as(?u64, 10), two.jitterNs()); // two replies: one difference
    // NaN variance is "no deviation", not an `@intFromFloat` of NaN.
    const nan: Stats = .{ .recv = 1, .rtt_m2 = std.math.nan(f64) };
    try std.testing.expectEqual(@as(?u64, 0), nan.stddevNs());
    // sqrt(2^128) = 2^64 exactly: out of u64 range, so it saturates.
    const big: Stats = .{ .recv = 1, .rtt_m2 = 0x1p128 };
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), big.stddevNs());
    // Population deviation (divisor n): m2 = 8 over 2 samples is 2, not sqrt(8).
    const pop: Stats = .{ .recv = 2, .rtt_m2 = 8 };
    try std.testing.expectEqual(@as(?u64, 2), pop.stddevNs());
    try std.testing.expect(!(Stats{}).alive());
    try std.testing.expect((Stats{ .recv = 1 }).alive());
    try std.testing.expectEqual(@as(u32, 250), (Stats{ .sent = 4, .recv = 3 }).lossPermille());
    try std.testing.expectEqual(@as(u32, 0), (Stats{ .sent = 4, .recv = 4 }).lossPermille());
    try std.testing.expectEqual(@as(u32, 1000), (Stats{ .sent = 7, .recv = 0 }).lossPermille());
}

test "audit: Stats.noteReply keeps the mean, the squared deviations and the last RTT" {
    var s: Stats = .{};
    s.noteReply(10);
    s.noteReply(30);
    try std.testing.expectEqual(@as(u32, 2), s.recv);
    try std.testing.expectEqual(@as(u64, 20), s.jitter_sum_ns);
    try std.testing.expectEqual(@as(u64, 30), s.last_ns);
    try std.testing.expectApproxEqAbs(@as(f64, 20), s.rtt_mean, 1e-9);
    try std.testing.expectApproxEqAbs(@as(f64, 200), s.rtt_m2, 1e-9);
    s.noteReply(5); // a falling RTT adds the absolute difference
    try std.testing.expectEqual(@as(u64, 45), s.jitter_sum_ns);
    try std.testing.expectApproxEqAbs(@as(f64, 15), s.rtt_mean, 1e-9);
}

test "audit: Addr scope ids, host equality, subnet keys and sockaddr lengths" {
    const a = try Addr.parse("fe80::1%7");
    try std.testing.expectEqual(@as(u32, 7), a.v6.scope_id);
    try std.testing.expectError(error.InvalidAddress, Addr.parse("192.0.2.1%1"));
    try std.testing.expectError(error.InvalidAddress, Addr.parse("fe80::1%nonexist0"));
    if (Addr.parse("fe80::1%lo")) |named| {
        try std.testing.expect(named.v6.scope_id != 0);
    } else |_| {}

    const v6a = try Addr.parse("2001:db8::1");
    var v6b = v6a;
    try std.testing.expect(v6a.sameHost(v6b));
    v6b.v6.scope_id = 9; // the scope is not part of the host
    try std.testing.expect(v6a.sameHost(v6b));
    v6b.v6.addr[15] ^= 1;
    try std.testing.expect(!v6a.sameHost(v6b));
    v6b = v6a;
    v6b.v6.addr[12] ^= 1; // past the first 8 bytes
    try std.testing.expect(!v6a.sameHost(v6b));
    const v4a = try Addr.parse("192.0.2.1");
    try std.testing.expect(!v6a.sameHost(v4a));
    try std.testing.expect(!v4a.sameHost(v6a));
    try std.testing.expect(v4a.sameHost(try Addr.parse("192.0.2.1")));
    try std.testing.expect(!v4a.sameHost(try Addr.parse("192.0.2.2")));

    // v4 keys are the /24 of the address (the tag bit that keeps them out of
    // the v6 key space matters only inside the reserved 0000::/8).
    try std.testing.expectEqual(v4a.subnetKey(), (try Addr.parse("192.0.2.200")).subnetKey());
    try std.testing.expect(v4a.subnetKey() != (try Addr.parse("192.0.3.1")).subnetKey());
    try std.testing.expect(v4a.subnetKey() != (try Addr.parse("193.0.2.1")).subnetKey());
    try std.testing.expectEqual(@as(u64, (1 << 32) | 0xc00002), v4a.subnetKey());
    // v6: the /64 (first eight bytes), not the interface id.
    try std.testing.expectEqual(v6a.subnetKey(), (try Addr.parse("2001:db8::ffff")).subnetKey());
    try std.testing.expect(v6a.subnetKey() != (try Addr.parse("2001:db8:0:1::1")).subnetKey());
    try std.testing.expectEqual(@as(linux.socklen_t, @sizeOf(linux.sockaddr.in)), v4a.sockaddrLen());
    try std.testing.expectEqual(@as(linux.socklen_t, @sizeOf(linux.sockaddr.in6)), v6a.sockaddrLen());
}

test "audit: eventOwns needs the same target, probe and (when recorded) send time" {
    const e: seqmap.Entry = .{ .target = 1, .probe = 2, .sent_ns = 100, .answered = false };
    try std.testing.expect(eventOwns(.{ .time = 0, .target = 1, .probe = 2, .sent_ns = 100 }, e));
    try std.testing.expect(eventOwns(.{ .time = 0, .target = 1, .probe = 2 }, e)); // no_sent: unrecorded
    try std.testing.expect(!eventOwns(.{ .time = 0, .target = 0, .probe = 2, .sent_ns = 100 }, e));
    try std.testing.expect(!eventOwns(.{ .time = 0, .target = 1, .probe = 3, .sent_ns = 100 }, e));
    try std.testing.expect(!eventOwns(.{ .time = 0, .target = 1, .probe = 2, .sent_ns = 101 }, e));
}

test "audit: init sizes the send slot and the receive slot from the configuration" {
    {
        var p = try Pinger.init(std.testing.allocator, .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(usize, 64), p.pkt_len);
        try std.testing.expectEqual(@as(usize, 4096), p.recv_batch.slot_size);
    }
    {
        var p = try Pinger.init(std.testing.allocator, .{ .payload_size = 8000 });
        defer p.deinit();
        try std.testing.expectEqual(@as(usize, 8008), p.pkt_len);
        try std.testing.expectEqual(@as(usize, 8136), p.recv_batch.slot_size); // pkt_len + 128 headroom
        try std.testing.expectEqual(Socket.batch_max * 8008, p.send_slab.len);
    }
    {
        var p = try Pinger.init(std.testing.allocator, .{ .icmp_timestamp = true, .payload_size = 500 });
        defer p.deinit();
        try std.testing.expectEqual(echo.timestamp_msg_len, p.pkt_len);
    }
}

test "audit: stop records the request; a new target starts with the configured timeout" {
    var p = try Pinger.init(std.testing.allocator, .{ .timeout_ns = 123_456 });
    defer p.deinit();
    try std.testing.expect(!p.stop_requested.load(.monotonic));
    p.stop();
    try std.testing.expect(p.stop_requested.load(.monotonic));
    const id = try p.addTarget("192.0.2.1");
    try std.testing.expectEqual(@as(TargetId, 0), id);
    try std.testing.expectEqual(@as(u64, 123_456), p.targets.items[0].timeout_ns);
    try std.testing.expectEqual(@as(TargetId, 1), try p.addTarget("192.0.2.2"));
}

const Tally = struct {
    timeouts: usize = 0,
    errors: usize = 0,
    last_probe: u16 = 0,
    fn cb(ctx: ?*anyopaque, id: TargetId, probe: u16, outcome: Outcome) void {
        _ = id;
        const self: *Tally = @ptrCast(@alignCast(ctx.?));
        self.last_probe = probe;
        switch (outcome) {
            .timeout => self.timeouts += 1,
            .send_error => self.errors += 1,
            else => {},
        }
    }
};

test "audit: handleTimeout skips an answered entry and does not retry a done target" {
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .alive, .retries = 3 });
    defer p.deinit();
    var tally: Tally = .{};
    p.setResultCallback(&tally, Tally.cb);
    _ = try p.addTarget("192.0.2.1");
    try p.ping_q.ensureTotalCapacity(p.gpa, 4);
    const now = monoNow();

    // An answered probe: the slot is released but nothing is counted or told.
    var seq = try p.seqmap.add(0, 0, now);
    p.seqmap.fetchPtr(seq).?.answered = true;
    p.targets.items[0].pending = 1;
    p.inflight = 1;
    try p.handleTimeout(.{ .time = now, .target = 0, .probe = 0, .seq = seq, .sent_ns = now }, now);
    try std.testing.expectEqual(@as(?seqmap.Entry, null), p.seqmap.fetch(seq));
    try std.testing.expectEqual(@as(u16, 1), p.targets.items[0].pending);
    try std.testing.expectEqual(@as(u32, 1), p.inflight);
    try std.testing.expectEqual(@as(usize, 0), tally.timeouts);
    try std.testing.expectEqual(@as(usize, 0), p.ping_q.items.len);

    // A done target whose probe times out: counted and told, but not retried.
    seq = try p.seqmap.add(0, 1, now);
    p.targets.items[0].done = true;
    try p.handleTimeout(.{ .time = now, .target = 0, .probe = 1, .seq = seq, .sent_ns = now }, now);
    try std.testing.expectEqual(@as(u16, 0), p.targets.items[0].pending);
    try std.testing.expectEqual(@as(u32, 0), p.inflight);
    try std.testing.expectEqual(@as(usize, 1), tally.timeouts);
    try std.testing.expectEqual(@as(u16, 1), tally.last_probe);
    try std.testing.expectEqual(@as(usize, 0), p.ping_q.items.len);

    // A live target is retried one probe later, with a longer timeout.
    p.targets.items[0].done = false;
    p.targets.items[0].attempts = 1;
    p.targets.items[0].timeout_ns = 1000;
    seq = try p.seqmap.add(0, 1, now);
    p.targets.items[0].pending = 1;
    p.inflight = 1;
    try p.handleTimeout(.{ .time = now, .target = 0, .probe = 1, .seq = seq, .sent_ns = now }, now);
    try std.testing.expectEqual(@as(usize, 1), p.ping_q.items.len);
    try std.testing.expectEqual(@as(u16, 2), p.ping_q.peek().?.probe);
    try std.testing.expectEqual(@as(u64, 1500), p.targets.items[0].timeout_ns);
    // At the retry limit: not retried, the target is finished.
    p.targets.items[0].attempts = 3;
    p.ping_q.items.len = 0;
    seq = try p.seqmap.add(0, 2, now);
    p.targets.items[0].pending = 1;
    p.inflight = 1;
    try p.handleTimeout(.{ .time = now, .target = 0, .probe = 2, .seq = seq, .sent_ns = now }, now);
    try std.testing.expectEqual(@as(usize, 1), p.ping_q.items.len); // attempts == retries still allows the last retry
    p.targets.items[0].attempts = 4;
    p.ping_q.items.len = 0;
    seq = try p.seqmap.add(0, 3, now);
    p.targets.items[0].pending = 1;
    p.inflight = 1;
    try p.handleTimeout(.{ .time = now, .target = 0, .probe = 3, .seq = seq, .sent_ns = now }, now);
    try std.testing.expectEqual(@as(usize, 0), p.ping_q.items.len);
    try std.testing.expect(p.targets.items[0].done);
}

test "audit: checkDone finishes a target only when nothing is pending and it is not looping" {
    var p = try Pinger.init(std.testing.allocator, .{ .mode = .count, .count = 2 });
    defer p.deinit();
    _ = try p.addTarget("192.0.2.1");
    const t = &p.targets.items[0];
    t.pending = 1;
    p.checkDone(t);
    try std.testing.expect(!t.done);
    t.pending = 0;
    p.checkDone(t);
    try std.testing.expect(t.done);
    t.done = false;
    p.cfg.mode = .loop;
    p.checkDone(t);
    try std.testing.expect(!t.done);
}

test "audit: sourceMatches never matches across families" {
    const v4a = try Addr.parse("192.0.2.1");
    const v6a = try Addr.parse("2001:db8::1");
    const s4: Socket.RecvInfo.SrcAddr = .{ .v4 = v4a.v4 };
    const s6: Socket.RecvInfo.SrcAddr = .{ .v6 = v6a.v6 };
    try std.testing.expect(sourceMatches(s4, v4a));
    try std.testing.expect(sourceMatches(s6, v6a));
    try std.testing.expect(!sourceMatches(s4, v6a));
    try std.testing.expect(!sourceMatches(s6, v4a));
    try std.testing.expect(!sourceMatches(s4, try Addr.parse("192.0.2.9")));
}

test "audit: backoff with a zero factor, originateMsAt and ifNameToIndex" {
    try std.testing.expectEqual(@as(u64, 0), backoff(1000, 0.0)); // a zero product is a valid product
    try std.testing.expectEqual(@as(u64, 2000), backoff(1000, 2.0));
    try std.testing.expectEqual(@as(u64, 1000), backoff(1000, -1.0));
    // Milliseconds since midnight: 1 day + 123 ms + 999999 ns is 123.
    const day_ns: i64 = 86_400 * std.time.ns_per_s;
    try std.testing.expectEqual(@as(u32, 123), originateMsAt(day_ns + 123 * std.time.ns_per_ms + 999_999));
    try std.testing.expectEqual(@as(u32, 86_399_999), originateMsAt(2 * day_ns - 1));
    try std.testing.expectEqual(@as(u32, 5000), originateMsAt(5 * std.time.ns_per_s));
    try std.testing.expectEqual(@as(?u32, null), ifNameToIndex("nonexist0"));
    try std.testing.expectEqual(@as(?u32, null), ifNameToIndex(""));
    try std.testing.expectEqual(@as(?u32, null), ifNameToIndex("a-name-of-twenty-chars"));
    if (ifNameToIndex("lo")) |idx| try std.testing.expect(idx != 0);
}
