// SPDX-License-Identifier: MIT

//! One run: two subjects, the network of `net.zig` between them, an application on top that writes
//! and checks every octet, and the invariants, looked at after every event.
//!
//! `run` gives a `Result`; a violation is a value in it, not an error. `expectClean` is what a test
//! calls: it prints the seed, the violated invariant, a shrunken list of impairments and the last
//! events of the shrunken run.

const std = @import("std");
const netsim = @import("netsim");
const api = @import("api.zig");
const netmod = @import("net.zig");
const trace = @import("trace.zig");

const Allocator = std.mem.Allocator;
const StreamId = api.StreamId;
const Side = api.Side;
const client_node = netmod.client_node;
const server_node = netmod.server_node;

/// What the applications on the two ends do.
pub const Workload = struct {
    /// Bidirectional streams the client opens: `up` octets to the server, `down` back.
    client_bidi: u8 = 1,
    /// Bidirectional streams the server opens: `down` octets to the client, `up` back.
    server_bidi: u8 = 0,
    up: u32 = 4096,
    down: u32 = 16384,
    client_uni: u8 = 0,
    server_uni: u8 = 0,
    uni_len: u32 = 4096,
    /// Write with `writeBorrowed`; the rig overwrites the buffer with junk as soon as the subject
    /// says it is done with it, so that a later read shows up as wrong octets.
    borrowed: bool = false,
    /// The client resets its first stream once it has written this much.
    reset_after: ?u32 = null,
    /// The client tells the server to stop sending on its first stream once it has read this much.
    stop_after: ?u32 = null,
    /// One end stops reading for a while.
    pause: ?struct { side: Side, after: u32, for_us: u64 } = null,
    /// Who closes: when its work is done, or in the middle of it after reading `close_after` octets.
    closer: Side = .client,
    close_after: ?u32 = null,

    pub fn needs(w: Workload) api.Caps {
        return .{
            .uni_streams = w.client_uni > 0 or w.server_uni > 0,
            .server_streams = w.server_uni > 0 or w.server_bidi > 0,
            .borrowed_write = w.borrowed,
            .reset = w.reset_after != null or w.stop_after != null,
            .stop_sending = w.stop_after != null,
        };
    }
};

pub const Options = struct {
    seed: u64 = 1,
    profile: *const netmod.Profile,
    workload: Workload = .{},
    /// Which ends get an application. An adversary has none.
    client_app: bool = true,
    server_app: bool = true,
    /// Octets each end may have allocated at any moment.
    alloc_bound: usize = 4 << 20,
    /// The client's own bound; null takes `alloc_bound`.
    client_alloc_bound: ?usize = null,
    /// Calls of `transmit` or `event` after one input before the run counts as not ending.
    calls_max: u32 = 2000,
    /// Virtual time without an octet read or written before the run counts as deadlocked.
    stall_us: u64 = 20_000_000,
    until_us: u64 = 120_000_000,
    /// Events of the simulation before the run counts as a livelock.
    events_max: u64 = 2_000_000,
    /// After one end called `close`, both must have said `closed` within this.
    close_within_us: u64 = 35_000_000,
    /// Demand that all data arrived. Off for a workload that closes in the middle.
    expect_complete: bool = true,
    /// The longest output `transmit` is given.
    out_len: usize = 65536,
    /// The client's address has proved itself before the run, with a token.
    proved: bool = false,
    client_ctx: ?*const anyopaque = null,
    server_ctx: ?*const anyopaque = null,
    /// Replay with only these impairments (sorted keys of `net.Item`).
    allow: ?[]const u64 = null,
    ring: ?*trace.Ring = null,
};

pub const Result = struct {
    violation: ?anyerror = null,
    /// Virtual time of the violation, or of the end.
    time_us: u64 = 0,
    /// Over every datagram: when, from whom, the octets, where to. Equal for equal runs.
    fingerprint: u64 = 0,
    /// Did all the data the other end had for this one arrive?
    complete: [2]bool = .{ false, false },
    /// The tag of each end's `closed` event, its code, and when.
    closed: [2]?[]const u8 = .{ null, null },
    close_code: [2]u62 = .{ 0, 0 },
    closed_at: [2]u64 = .{ 0, 0 },
    /// When the closer's application called `close`; 0 if it did not.
    close_called_at: u64 = 0,
    /// Application octets each end has read and verified.
    read: [2]u64 = .{ 0, 0 },
    alloc_peak: [2]usize = .{ 0, 0 },
    events: u64 = 0,
    net: netmod.Stats = .{},
    /// Every impairment that happened. Owned.
    applied: []netmod.Item = &.{},

    pub fn deinit(r: *Result, gpa: Allocator) void {
        gpa.free(r.applied);
        r.* = undefined;
    }
};

/// Counts what a subject holds, and keeps the list so that a leak can be both reported and freed.
pub const Counting = struct {
    child: Allocator,
    live: usize = 0,
    peak: usize = 0,
    blocks: std.AutoArrayHashMapUnmanaged(usize, struct { len: usize, alignment: std.mem.Alignment }) = .empty,

    pub fn allocator(c: *Counting) Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.blocks.ensureUnusedCapacity(c.child, 1) catch return null;
        const p = c.child.rawAlloc(len, alignment, ra) orelse return null;
        c.blocks.putAssumeCapacity(@intFromPtr(p), .{ .len = len, .alignment = alignment });
        c.grow(len);
        return p;
    }

    fn grow(c: *Counting, by: usize) void {
        c.live += by;
        c.peak = @max(c.peak, c.live);
    }

    fn resize(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!c.child.rawResize(mem, alignment, new_len, ra)) return false;
        c.live -= mem.len;
        c.grow(new_len);
        c.blocks.getPtr(@intFromPtr(mem.ptr)).?.len = new_len;
        return true;
    }

    fn remap(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.blocks.ensureUnusedCapacity(c.child, 1) catch return null;
        const p = c.child.rawRemap(mem, alignment, new_len, ra) orelse return null;
        _ = c.blocks.swapRemove(@intFromPtr(mem.ptr));
        c.blocks.putAssumeCapacity(@intFromPtr(p), .{ .len = new_len, .alignment = alignment });
        c.live -= mem.len;
        c.grow(new_len);
        return p;
    }

    fn free(ctx: *anyopaque, mem: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.live -= mem.len;
        _ = c.blocks.swapRemove(@intFromPtr(mem.ptr));
        c.child.rawFree(mem, alignment, ra);
    }

    /// Frees what was left behind, and the list.
    pub fn deinit(c: *Counting) void {
        var it = c.blocks.iterator();
        while (it.next()) |e| {
            const p: [*]u8 = @ptrFromInt(e.key_ptr.*);
            c.child.rawFree(p[0..e.value_ptr.len], e.value_ptr.alignment, @returnAddress());
        }
        c.blocks.deinit(c.child);
    }
};

/// The octet at `offset` of what `sender` puts on stream `id`.
pub fn octet(seed: u64, id: StreamId, sender: Side, offset: u64) u8 {
    const key = seed *% 0x9e3779b97f4a7c15 +% (@as(u64, @backingInt(id)) << 1 | @backingInt(sender)) *% 0xbf58476d1ce4e5b9;
    var x = (offset +% key) *% 0x94d049bb133111eb;
    x ^= x >> 29;
    x *%= 0xbf58476d1ce4e5b9;
    return @truncate(x >> 56);
}

const junk = 0xaa;

/// One stream as one end sees it.
const Stream = struct {
    id: StreamId,
    send_len: u32,
    recv_len: u32,
    written: u32 = 0,
    read: u32 = 0,
    finished: bool = false,
    done: bool = false,
    reset_sent: bool = false,
    fin_read: bool = false,
    reset_seen: bool = false,
    stopped: bool = false,
    /// The buffer behind `writeBorrowed`.
    borrowed: []u8 = &.{},

    /// Everything the peer had to say on it is here, or was given up.
    fn arrived(s: *const Stream) bool {
        return s.recv_len == 0 or s.fin_read or s.reset_seen or s.stopped;
    }

    /// `arrived`, and what this end sent was acknowledged.
    fn finishedBothWays(s: *const Stream) bool {
        return s.arrived() and (s.send_len == 0 or s.reset_sent or s.done);
    }
};

const App = struct {
    on: bool,
    connected: bool = false,
    closed_called: bool = false,
    closed_called_at: u64 = 0,
    streams: std.ArrayList(Stream) = .empty,
    opened: [2]u8 = .{ 0, 0 },
    total_read: u64 = 0,
    total_written: u64 = 0,
    paused_until: u64 = 0,
    paused_once: bool = false,
};

const Armed = struct { at: ?u64 = null, gen: u32 = 0 };

const timer_deadline: u64 = 3 << 56;
const timer_wake: u64 = 4 << 56;
/// Instants start here, so that 0 is always in the past.
const epoch_us: u64 = 1_000_000;

pub fn Rig(comptime C: type, comptime S: type) type {
    return struct {
        const Self = @This();

        gpa: Allocator,
        opts: Options,
        net: netmod.Net,
        count: [2]Counting,
        client: C = undefined,
        server: S = undefined,
        apps: [2]App,
        armed: [2]Armed = .{ .{}, .{} },
        result: Result = .{},
        keys: ?api.TraceKeys = null,
        /// Octets the server got from, and sent to, each client address it has seen.
        paths: std.ArrayList(Path) = .empty,
        progress: u64 = 0,
        progress_at: u64 = 0,
        closer_woken: bool = false,
        /// What `transmit` writes into; here and not on the stack, where every safe build fills it anew.
        out: [65536]u8 = undefined,

        const Path = struct {
            addr: api.Address,
            received: u64 = 0,
            sent: u64 = 0,
            validated: bool = false,
            /// A datagram from this host, at any port, came after it had received one.
            host_proved: bool = false,
        };

        /// What this rig can ask of both ends.
        pub const caps: api.Caps = blk: {
            var out: api.Caps = .{};
            for (@typeInfo(api.Caps).@"struct".field_names) |n| @field(out, n) = @field(C.caps, n) and @field(S.caps, n);
            break :blk out;
        };

        pub fn supports(w: Workload) bool {
            return caps.has(w.needs());
        }

        fn End(comptime node: netsim.NodeId) type {
            return if (node == client_node) C else S;
        }

        fn end(r: *Self, comptime node: netsim.NodeId) *End(node) {
            return if (node == client_node) &r.client else &r.server;
        }

        fn setup(r: *Self, comptime node: netsim.NodeId) api.Setup {
            return .{
                .side = if (node == client_node) .client else .server,
                .local = if (node == client_node) netmod.client_local[0] else netmod.server_addr,
                .remote = if (node == client_node) netmod.server_addr else r.net.public[0],
                .seed = r.opts.seed,
                .now = epoch_us * 1000,
                .ctx = if (node == client_node) r.opts.client_ctx else r.opts.server_ctx,
            };
        }

        pub fn run(gpa: Allocator, opts: Options) !Result {
            std.debug.assert(!(opts.client_app or opts.server_app) or supports(opts.workload));
            const r = try gpa.create(Self);
            defer gpa.destroy(r);
            r.* = .{
                .gpa = gpa,
                .opts = opts,
                .net = .init(gpa, opts.profile, opts.seed, opts.allow),
                .count = .{ .{ .child = gpa }, .{ .child = gpa } },
                .apps = .{ .{ .on = opts.client_app }, .{ .on = opts.server_app } },
            };
            defer {
                for (&r.apps) |*a| {
                    for (a.streams.items) |s| gpa.free(s.borrowed);
                    a.streams.deinit(gpa);
                }
                r.paths.deinit(gpa);
                r.net.deinit();
                for (&r.count) |*c| c.deinit();
            }
            if (@hasDecl(C, "traceKeys") and opts.ring != null) {
                r.keys = @as(api.TraceKeys, undefined);
                C.traceKeys(r.setup(client_node), &r.keys.?);
            }

            {
                r.client = try C.init(r.count[0].allocator(), r.setup(client_node));
                errdefer r.client.deinit();
                r.server = try S.init(r.count[1].allocator(), r.setup(server_node));
            }
            var live = true;
            defer if (live) {
                r.client.deinit();
                r.server.deinit();
            };

            const case: netsim.Case = .{
                .seed = opts.seed,
                .scenario = netmod.Net.scenario,
                .protocol = .{
                    .ctx = r,
                    .onStartFn = onStart,
                    .onMessageFn = onMessage,
                    .onTimerFn = onTimer,
                    .checkFn = check,
                    .resetFn = reset,
                },
                .until = opts.until_us,
                .max_events_cap = opts.events_max,
            };
            const ran = try netsim.replay(gpa, case, &.{}, null);
            r.result.events = ran.events_processed;
            if (ran.violation) |v| {
                r.result.violation = v.err;
                r.result.time_us = v.time;
            } else if (ran.outcome == .cap_exceeded) {
                r.result.violation = error.Livelock;
            } else {
                r.atEnd() catch |e| {
                    r.result.violation = e;
                };
            }
            for (&r.apps, 0..) |*a, i| {
                r.result.read[i] = a.total_read;
                r.result.complete[i] = r.sideHas(i, .arrived);
                r.result.close_called_at = @max(r.result.close_called_at, a.closed_called_at);
            }

            live = false;
            r.client.deinit();
            r.server.deinit();
            if (r.result.violation == null and (r.count[0].live != 0 or r.count[1].live != 0))
                r.result.violation = error.Leak;
            r.result.alloc_peak = .{ r.count[0].peak, r.count[1].peak };
            r.result.net = r.net.stats;
            r.result.applied = try gpa.dupe(netmod.Item, r.net.applied.items);
            return r.result;
        }

        /// Every run has a rig of its own, so there is nothing to clear.
        fn reset(_: *anyopaque) void {}

        fn self(ctx: *anyopaque) *Self {
            return @ptrCast(@alignCast(ctx));
        }

        fn instant(t_us: u64) api.Instant {
            return (epoch_us + t_us) * 1000;
        }

        fn onStart(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId) anyerror!void {
            const r = self(ctx);
            if (node == client_node) {
                try r.net.start(sim);
                try r.settle(client_node, sim);
            } else try r.settle(server_node, sim);
        }

        fn onTimer(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId, id: u64) anyerror!void {
            const r = self(ctx);
            const value = id & 0x00ff_ffff_ffff_ffff;
            switch (id & 0xff00_0000_0000_0000) {
                netmod.timer_flight => try netmod.Net.land(sim, node, value),
                netmod.timer_rebind => try r.net.rebind(value),
                timer_deadline => switch (node) {
                    inline client_node, server_node => |n| {
                        if (value != r.armed[n].gen) return;
                        r.armed[n].at = null;
                        r.end(n).handleTimeout(instant(sim.timeNow()));
                        try r.settle(n, sim);
                    },
                    else => unreachable, // unreachable: two nodes
                },
                timer_wake => switch (node) {
                    inline client_node, server_node => |n| try r.settle(n, sim),
                    else => unreachable, // unreachable: two nodes
                },
                else => unreachable, // unreachable: no other kind is set
            }
        }

        fn onMessage(ctx: *anyopaque, sim: *netsim.Sim, node: netsim.NodeId, _: netsim.NodeId, payload: []const u8) anyerror!void {
            const r = self(ctx);
            const got = r.net.arrive(node, payload) orelse return;
            var h = std.hash.Wyhash.init(r.result.fingerprint);
            h.update(std.mem.asBytes(&std.mem.nativeToLittle(u64, sim.timeNow())));
            h.update(&.{@intCast(node)});
            r.result.fingerprint = h.final();
            if (node == server_node) {
                const p = try r.pathOf(got.remote);
                p.received += got.bytes.len;
                if (got.after_rx) p.validated = true;
                if (got.host_rx) r.proveHost(got.remote);
            }
            // The subject may decrypt in place; a duplicate has its own copy.
            const dgram = .{ .local = got.local, .remote = got.remote, .ecn = got.ecn, .bytes = got.bytes };
            switch (node) {
                inline client_node, server_node => |n| {
                    r.end(n).receive(instant(sim.timeNow()), dgram);
                    try r.settle(n, sim);
                },
                else => unreachable, // unreachable: two nodes
            }
        }

        fn proveHost(r: *Self, addr: api.Address) void {
            for (r.paths.items) |*p| {
                var a = p.addr;
                a.setPort(addr.getPort());
                if (api.sameAddress(a, addr)) p.host_proved = true;
            }
        }

        fn pathOf(r: *Self, addr: api.Address) !*Path {
            for (r.paths.items) |*p| if (api.sameAddress(p.addr, addr)) return p;
            try r.paths.append(r.gpa, .{ .addr = addr, .validated = r.opts.proved and r.paths.items.len == 0 });
            return &r.paths.items[r.paths.items.len - 1];
        }

        /// After any input: events, the application and `transmit` until none of them does
        /// anything, then the deadline.
        fn settle(r: *Self, comptime node: netsim.NodeId, sim: *netsim.Sim) !void {
            const s = r.end(node);
            try r.pump(node, sim);
            var now = instant(sim.timeNow());
            var next = s.nextTimeout();
            if (next != null and next.? <= now) {
                // "In the future, or handled at once."
                s.handleTimeout(now);
                try r.pump(node, sim);
                now = instant(sim.timeNow());
                next = s.nextTimeout();
                if (next != null and next.? <= now) return error.TimerNotInFuture;
            }
            // The closer waits for the other end to have everything; wake it when that happens,
            // as nothing on the wire may.
            const closer: netsim.NodeId = @backingInt(r.opts.workload.closer);
            if (node != closer and !r.closer_woken and r.apps[node].on and r.sideHas(node, .arrived)) {
                r.closer_woken = true;
                try sim.setTimer(closer, 0, timer_wake);
            }
            const a = &r.armed[node];
            if (next) |t| {
                if (a.at != null and a.at.? == t) return;
                a.gen +%= 1;
                a.at = t;
                try sim.setTimer(node, std.math.divCeil(u64, t - now, 1000) catch unreachable, timer_deadline | a.gen);
            } else {
                a.gen +%= 1;
                a.at = null;
            }
        }

        fn pump(r: *Self, comptime node: netsim.NodeId, sim: *netsim.Sim) !void {
            const s = r.end(node);
            var rounds: u32 = 0;
            while (true) {
                var events: u32 = 0;
                while (s.event()) |ev| {
                    events += 1;
                    if (events > r.opts.calls_max) return error.EventsDoNotEnd;
                    try r.onEvent(node, sim, ev);
                }
                const moved = try r.application(node, sim);
                var sends: u32 = 0;
                while (s.transmit(instant(sim.timeNow()), r.out[0..r.opts.out_len], 64)) |t| {
                    sends += 1;
                    if (sends > r.opts.calls_max) return error.TransmitDoesNotEnd;
                    if (t.len == 0 or t.len > r.opts.out_len or t.segment_size == 0) return error.BadTransmit;
                    var at: usize = 0;
                    while (at < t.len) {
                        const n = @min(t.segment_size, t.len - at);
                        try r.put(node, sim, t.local, t.remote, t.ecn, r.out[at..][0..n]);
                        at += n;
                    }
                }
                if (events == 0 and !moved and sends == 0) return;
                rounds += 1;
                if (rounds > r.opts.calls_max) return error.TransmitDoesNotEnd;
            }
        }

        /// One datagram on its way out.
        fn put(r: *Self, comptime node: netsim.NodeId, sim: *netsim.Sim, local: api.Address, remote: api.Address, ecn: api.Ecn, bytes: []const u8) !void {
            var h = std.hash.Wyhash.init(r.result.fingerprint);
            h.update(std.mem.asBytes(&std.mem.nativeToLittle(u64, sim.timeNow())));
            h.update(&.{ @intCast(node), @backingInt(ecn), remote.ip4.bytes[3], @truncate(remote.ip4.port) });
            h.update(bytes);
            r.result.fingerprint = h.final();

            const flights = r.net.flights.items.len;
            try r.net.send(sim, node, local, remote, ecn, bytes);
            if (r.opts.ring) |ring| {
                const note = if (r.net.flights.items.len == flights) " (lost)" else "";
                ring.datagram(sim.timeNow(), @intCast(node), if (r.keys) |*k| k else null, bytes, note);
            }
            if (node == server_node) {
                // RFC 9000 §8.1, judged from the wire: at most three times what came from there.
                const p = try r.pathOf(remote);
                // During the handshake the limit is one of hosts, not of ports.
                if (!p.host_proved or r.apps[server_node].connected) p.sent += bytes.len;
                if (!p.validated and p.sent > 3 * p.received) return error.Amplification;
            }
        }

        fn logLine(r: *Self, sim: *netsim.Sim, node: netsim.NodeId, comptime fmt: []const u8, args: anytype) void {
            const ring = r.opts.ring orelse return;
            ring.add("{d:>9.3}ms {s} " ++ fmt, .{ @as(f64, @floatFromInt(sim.timeNow())) / 1000.0, if (node == 0) "C" else "S" } ++ args);
        }

        fn onEvent(r: *Self, comptime node: netsim.NodeId, sim: *netsim.Sim, ev: anytype) !void {
            const app = &r.apps[node];
            r.logLine(sim, node, "event {s}", .{@tagName(ev)});
            switch (ev) {
                .connected => app.connected = true,
                .stream_done => |id| if (find(app, id)) |st| {
                    st.done = true;
                    @memset(st.borrowed, junk);
                },
                // The subject may forget the stream once it has told: `peek` need not say it again.
                .stream_reset => |x| if (find(app, x.id)) |st| {
                    st.reset_seen = true;
                },
                .stop_sending => |x| if (find(app, x.id)) |st| {
                    if (End(node).caps.reset and !st.reset_sent) {
                        r.end(node).reset(x.id, x.code);
                        st.reset_sent = true;
                        @memset(st.borrowed, junk);
                    }
                },
                // Every stream so far is gone: the application begins again.
                .early_data_rejected => {
                    for (app.streams.items) |st| r.gpa.free(st.borrowed);
                    app.streams.clearRetainingCapacity();
                    app.opened = .{ 0, 0 };
                },
                .closed => |c| {
                    r.result.closed[node] = @tagName(c);
                    r.result.closed_at[node] = sim.timeNow();
                    r.result.close_code[node] = switch (c) {
                        .local, .peer => |x| x.code,
                        else => 0,
                    };
                    r.logLine(sim, node, "closed {s} code={d}", .{ @tagName(c), r.result.close_code[node] });
                },
                else => {},
            }
        }

        fn find(app: *App, id: StreamId) ?*Stream {
            for (app.streams.items) |*s| if (s.id == id) return s;
            return null;
        }

        fn add(r: *Self, app: *App, side: Side, id: StreamId) !void {
            const w = &r.opts.workload;
            const mine = id.initiator() == side;
            var send: u32 = 0;
            var recv: u32 = 0;
            if (id.dir() == .uni) {
                if (mine) send = w.uni_len else recv = w.uni_len;
            } else {
                // `up` is towards the server.
                send = if (side == .client) w.up else w.down;
                recv = if (side == .client) w.down else w.up;
            }
            var st: Stream = .{ .id = id, .send_len = send, .recv_len = recv };
            if (w.borrowed and send > 0) {
                st.borrowed = try r.gpa.alloc(u8, send);
                for (st.borrowed, 0..) |*b, i| b.* = octet(r.opts.seed, id, side, i);
            }
            errdefer r.gpa.free(st.borrowed);
            try app.streams.append(r.gpa, st);
        }

        /// Returns whether anything was done that may have given the subject something to send.
        fn application(r: *Self, comptime node: netsim.NodeId, sim: *netsim.Sim) !bool {
            // A peer with no streams to call (an adversary) has no application.
            if (!@hasDecl(End(node), "openStream")) return false;
            const app = &r.apps[node];
            if (!app.on or !app.connected or app.closed_called or r.result.closed[node] != null) return false;
            const side: Side = if (node == client_node) .client else .server;
            const w = &r.opts.workload;
            const s = r.end(node);
            var moved = false;

            const want = if (side == .client) [2]u8{ w.client_bidi, w.client_uni } else [2]u8{ w.server_bidi, w.server_uni };
            for ([2]api.Dir{ .bidi, .uni }) |dir| {
                const d: usize = @backingInt(dir);
                while (app.opened[d] < want[d]) {
                    const id = s.openStream(dir) catch break;
                    try r.add(app, side, id);
                    app.opened[d] += 1;
                    moved = true;
                }
                while (try s.acceptStream(dir)) |id| {
                    if (find(app, id) != null) return error.StreamAcceptedTwice;
                    try r.add(app, side, id);
                    moved = true;
                }
            }

            const now = sim.timeNow();
            for (app.streams.items, 0..) |*st, index| {
                // Sending.
                if (st.send_len > 0 and !st.reset_sent) {
                    if (End(node).caps.reset and side == .client and index == 0) {
                        if (w.reset_after) |at| if (st.written >= at) {
                            s.reset(st.id, 7);
                            st.reset_sent = true;
                            @memset(st.borrowed, junk);
                            moved = true;
                            continue;
                        };
                    }
                    // A reset asked for at an offset stops the writing there.
                    const stop: u32 = if (side == .client and index == 0) @min(st.send_len, w.reset_after orelse st.send_len) else st.send_len;
                    while (st.written < stop) {
                        const n = if (End(node).caps.borrowed_write and w.borrowed)
                            s.writeBorrowed(st.id, st.borrowed[st.written..stop]) catch break
                        else blk: {
                            var chunk: [1024]u8 = undefined;
                            const len: usize = @min(chunk.len, stop - st.written);
                            for (chunk[0..len], 0..) |*b, i| b.* = octet(r.opts.seed, st.id, side, st.written + i);
                            break :blk s.write(st.id, chunk[0..len]) catch break;
                        };
                        if (n == 0) break;
                        st.written += @intCast(n);
                        app.total_written += n;
                        moved = true;
                    }
                    if (st.written == st.send_len and !st.finished) {
                        if (s.finish(st.id)) |_| {
                            st.finished = true;
                            moved = true;
                        } else |_| {}
                    }
                }
                // Reading.
                if (st.recv_len == 0 or st.fin_read or st.reset_seen or st.stopped) continue;
                while (true) {
                    // Looked at before every read: one stream can bring everything in one go.
                    if (w.pause) |p| if (p.side == side) {
                        if (!app.paused_once and app.total_read >= p.after) {
                            app.paused_once = true;
                            app.paused_until = now + p.for_us;
                            try sim.setTimer(node, p.for_us, timer_wake);
                        }
                        if (now < app.paused_until) break;
                    };
                    const got = s.peek(st.id) catch |e| {
                        if (e == error.Reset) {
                            st.reset_seen = true;
                            moved = true;
                        }
                        break;
                    };
                    if (got.bytes.len == 0 and !got.fin) break;
                    if (got.bytes.len > st.recv_len - st.read) return error.DataBeyondEnd;
                    var bytes = got.bytes;
                    var fin = got.fin;
                    // Stop exactly where the reader is to pause.
                    if (w.pause) |p| if (p.side == side and !app.paused_once and bytes.len > p.after - app.total_read) {
                        bytes = bytes[0..@intCast(p.after - app.total_read)];
                        fin = false;
                    };
                    const sender = side.peer();
                    for (bytes, 0..) |b, i| {
                        if (b != octet(r.opts.seed, st.id, sender, st.read + i)) return error.DataCorrupt;
                    }
                    st.read += @intCast(bytes.len);
                    app.total_read += bytes.len;
                    s.consume(st.id, bytes.len);
                    moved = true;
                    if (fin) {
                        if (st.read != st.recv_len) return error.DataTruncated;
                        st.fin_read = true;
                        break;
                    }
                    if (End(node).caps.stop_sending and side == .client and index == 0) {
                        if (w.stop_after) |at| if (st.read >= at) {
                            s.stopSending(st.id, 9);
                            st.stopped = true;
                            break;
                        };
                    }
                    if (bytes.len == 0) break;
                }
            }

            if (side == w.closer) {
                // The rig knows both ends: data that was only acknowledged may not have been read yet,
                // and a close would take it away.
                const peer = node ^ 1;
                const now_close = if (w.close_after) |at|
                    app.total_read >= at
                else
                    r.sideHas(node, .finished) and (!r.apps[peer].on or r.sideHas(peer, .arrived));
                if (now_close) {
                    s.close(instant(now), 0, "done");
                    app.closed_called = true;
                    app.closed_called_at = now;
                    r.logLine(sim, node, "close called", .{});
                    moved = true;
                }
            }
            return moved;
        }

        /// Every stream of the workload exists and has arrived, or also was acknowledged.
        fn sideHas(r: *const Self, node: usize, what: enum { arrived, finished }) bool {
            const app = &r.apps[node];
            const w = &r.opts.workload;
            const want = @as(usize, w.client_bidi) + w.server_bidi +
                @as(usize, w.client_uni) + w.server_uni;
            if (app.streams.items.len != want) return false;
            for (app.streams.items) |*s| {
                if (!(if (what == .arrived) s.arrived() else s.finishedBothWays())) return false;
            }
            return true;
        }

        fn check(ctx: *anyopaque, sim: *const netsim.Sim) anyerror!void {
            const r = self(ctx);
            inline for (.{ client_node, server_node }) |n| {
                if (@hasDecl(End(n), "inspect")) {
                    const v = r.end(n).inspect();
                    if (v.bytes_in_flight != v.sent_sum) return error.InFlightWrong;
                }
                const bound = if (n == client_node) r.opts.client_alloc_bound orelse r.opts.alloc_bound else r.opts.alloc_bound;
                // The peak, not what is held now: what was taken and given back within one call counts.
                if (r.count[n].peak > bound) return error.MemoryBound;
            }
            // Progress: octets through the application, streams, ends closed.
            var p: u64 = 0;
            for (&r.apps, 0..) |*a, i| {
                p += a.total_read + a.total_written + a.streams.items.len + @intFromBool(r.result.closed[i] != null);
            }
            if (p != r.progress) {
                r.progress = p;
                r.progress_at = sim.timeNow();
            } else if (r.stillExpectingData() and sim.timeNow() - r.progress_at > r.opts.stall_us) {
                return error.Stalled;
            }
        }

        fn stillExpectingData(r: *const Self) bool {
            if (!r.apps[0].on or !r.apps[1].on or !r.opts.expect_complete) return false;
            for (r.result.closed) |c| if (c) |tag| {
                // A close somebody asked for ends the expectation; a timeout does not.
                if (std.mem.eql(u8, tag, "local") or std.mem.eql(u8, tag, "peer")) return false;
            };
            // Done: the data is there both ways and the one that closes has seen its own acknowledged.
            return !(r.sideHas(0, .arrived) and r.sideHas(1, .arrived) and r.apps[@backingInt(r.opts.workload.closer)].closed_called);
        }

        fn atEnd(r: *Self) !void {
            r.result.time_us = 0;
            for (r.result.closed_at) |t| r.result.time_us = @max(r.result.time_us, t);
            const apps = r.apps[0].on and r.apps[1].on;
            if (!apps) return;
            const closer: usize = @backingInt(r.opts.workload.closer);
            const all = r.sideHas(0, .arrived) and r.sideHas(1, .arrived) and r.apps[closer].closed_called;
            if (!all) {
                if (r.opts.expect_complete) return error.Incomplete;
                if (r.result.closed[0] == null and r.result.closed[1] == null) return error.NeitherDataNorClose;
            }
            if (!r.apps[closer].closed_called) return;
            const by = r.apps[closer].closed_called_at + r.opts.close_within_us;
            for (0..2) |i| {
                if (r.result.closed[i] == null) return error.CloseNotReported;
                if (r.result.closed_at[i] > by) return error.CloseTooLate;
            }
            if (r.client.nextTimeout() != null or r.server.nextTimeout() != null) return error.TimerLeftAfterClose;
        }

        // ── failure output ───────────────────────────────────────────────────

        /// The smallest set of impairments that still gives the same violation: `netsim`'s ddmin
        /// over the list of those that happened. Caller frees.
        pub fn shrink(gpa: Allocator, opts: Options, failed: *const Result) ![]u64 {
            const keys = try gpa.alloc(u64, failed.applied.len);
            defer gpa.free(keys);
            for (failed.applied, keys) |item, *k| k.* = item.key();
            std.mem.sort(u64, keys, {}, std.sort.asc(u64));

            var ctx: Oracle = .{ .gpa = gpa, .opts = opts, .want = failed.violation.?, .keys = keys };
            const kept = try netsim.ddmin(gpa, keys.len, &ctx);
            defer gpa.free(kept);
            const out = try gpa.alloc(u64, kept.len);
            for (kept, out) |i, *k| k.* = keys[i];
            return out;
        }

        const Oracle = struct {
            gpa: Allocator,
            opts: Options,
            want: anyerror,
            keys: []const u64,

            pub fn keeps(o: *Oracle, subset: []const usize) Allocator.Error!bool {
                const allow = try o.gpa.alloc(u64, subset.len);
                defer o.gpa.free(allow);
                for (subset, allow) |i, *k| k.* = o.keys[i];
                var opts = o.opts;
                opts.allow = allow;
                opts.ring = null;
                var res = Self.run(o.gpa, opts) catch return false;
                defer res.deinit(o.gpa);
                return res.violation != null and res.violation.? == o.want;
            }
        };

        /// Everything a reader needs about a failed run, into `w`.
        pub fn report(gpa: Allocator, w: *std.Io.Writer, opts: Options, failed: *const Result) !void {
            try w.print("quic sim: {s} at {d:.3}ms, seed {d}, profile {s} (replay: QUIC_SIM_SEED={d} QUIC_SIM_PROFILE={s})\n", .{
                @errorName(failed.violation.?), @as(f64, @floatFromInt(failed.time_us)) / 1000.0,
                opts.seed,                      opts.profile.name,
                opts.seed,                      opts.profile.name,
            });
            const kept = try shrink(gpa, opts, failed);
            defer gpa.free(kept);
            try w.print("impairments: {d}, shrunk to {d}:", .{ failed.applied.len, kept.len });
            for (kept, 0..) |k, i| {
                if (i == 20) {
                    try w.writeAll(" ...");
                    break;
                }
                const kind: netmod.Kind = @fromBackingInt(@as(u4, @truncate(k)));
                try w.print(" {s}:{s}#{d}", .{ if (k >> 63 == 0) "up" else "down", @tagName(kind), (k >> 8) & 0xffff_ffff });
            }
            const ring = try gpa.create(trace.Ring);
            defer gpa.destroy(ring);
            ring.* = .{};
            var again = opts;
            again.allow = kept;
            again.ring = ring;
            var res = try Self.run(gpa, again);
            defer res.deinit(gpa);
            try w.writeAll("\nlast events of the shrunken run:\n");
            var i: usize = 0;
            while (ring.line(i)) |line| : (i += 1) try w.print("  {s}\n", .{line});
        }

        /// Runs, and on a violation prints the report and fails the test.
        pub fn expectClean(gpa: Allocator, opts: Options) !Result {
            var res = try run(gpa, opts);
            if (res.violation == null) return res;
            defer res.deinit(gpa);
            var out: std.Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            try report(gpa, &out.writer, opts, &res);
            std.debug.print("{s}", .{out.written()});
            return error.SimViolation;
        }
    };
}
