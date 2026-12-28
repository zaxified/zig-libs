// SPDX-License-Identifier: MIT

//! Benchmark of a group over the loopback address: one server and its clients in this process, and
//! what the server's threads used of the CPU, from their own clocks. AES-128-GCM, certificate Ed25519.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-quicio` runs it (always ReleaseFast); `zig build
//! check-interop` compiles it. Arguments filter workloads by substring; `BENCH_ROUNDS` (3) sets the
//! rounds, of which the best is printed; `BENCH_OCTETS` (1e9) the octets of a transfer.
//!
//!     down / up              one worker, one connection, one stream, to the client and from it
//!     down_plain / up_plain  the same without GSO and GRO: a system call for each datagram
//!     up_two / up_handed     two workers, one connection: every packet at its own worker, and every
//!                            packet at the other one, which hands it over
//!     handshakes             whole connections, 64 at a time, each asks for one octet; X25519
//!     memory                 octets of a worker with nothing to do, and of a connection with nothing to do
//!     slow                   round trips of a connection whose worker also has an App call of 50 ms, ten times a second
//!
//! The rows `vs_*` run our server and a quic-go server as processes of their own and compare their
//! CPU time: `bench_vs.zig` says how. `BENCH_ROUNDS` is 5 there unless set.

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const vs = @import("bench_vs.zig");
const Connection = quic.Connection;
const Count = std.atomic.Value(u64);

const Group = quicio.Group(App);
const zeros: [65536]u8 = @splat(0);

/// A client says in eight octets how many it wants back, and may send more before its FIN.
const Job = struct {
    task: Group.Task = .{ .func = begin },
    remote: quic.Address,
    tls: *const tlsclient.quic.Options,
    up: u64 = 0,
    down: u64 = 0,
    /// Stay after the answer, and at each wake send an octet and wait for it.
    pings: bool = false,
    asked: Count = .init(0),
    link: quicio.Link = undefined,
    came: Count = .init(0),
    answered: std.atomic.Value(bool) = .init(false),
    over: std.atomic.Value(bool) = .init(false),
    leave: std.atomic.Value(bool) = .init(false),

    fn begin(t: *Group.Task, w: *Group.Worker) void {
        const j: *Job = @fieldParentPtr("task", t);
        w.connect(.{ .remote = j.remote, .tls = j.tls }, j) catch |e| std.debug.panic("connect: {t}", .{e});
    }
};

const App = struct {
    io: Io,
    csprng: std.Random.DefaultCsprng = undefined,
    tls: tlsserver.Config = undefined,
    /// The connection that is woken blocks its worker for so long.
    block: std.atomic.Value(u32) = .init(0),
    links: ?*quicio.Link = null,

    pub const Conn = struct {
        job: ?*Job,
        id: ?quic.StreamId = null,
        head: [8]u8 = undefined,
        read: u64 = 0,
        owes: u64 = 0,
        sent: u64 = 0,
        answers: bool = false,
        finished: bool = false,
        pinged: u64 = 0,
    };

    fn init(a: *App, io: Io) !void {
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        try io.randomSecure(&seed);
        a.* = .{ .io = io, .csprng = .init(seed) };
        a.tls = .{ .certificate = .{ .fixed = &certificate }, .alpn_protocols = &.{"bench"}, .random = a.csprng.random(), .quic = &.{ .transport_parameters = "" } };
    }

    pub fn incoming(a: *App, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .{ .accept = .{ .tls = &a.tls } };
    }

    pub fn open(a: *App, s: *Conn, _: *Connection, l: *quicio.Link, arg: ?*anyopaque) void {
        s.* = .{ .job = @ptrCast(@alignCast(arg)) };
        if (s.job) |j| j.link = l.* else if (a.links == null) a.links = l;
    }

    pub fn drive(a: *App, s: *Conn, c: *Connection, _: quic.Instant) quicio.Turn {
        const ms = a.block.swap(0, .acq_rel);
        if (ms != 0) a.io.sleep(.fromMilliseconds(ms), .awake) catch {};
        while (c.event()) |e| switch (e) {
            .stream_opened => |dir| while (c.acceptStream(dir) catch null) |id| {
                s.id = id;
            },
            .closed => |why| {
                if (s.job) |j| if (why != .local) std.debug.print("closed: {any}\n", .{why}) else if (!j.answered.load(.monotonic)) std.debug.print("closed before the answer\n", .{});
                return .done;
            },
            else => {},
        };
        if (s.job) |j| ask(s, j, c) else answer(s, c);
        return .{ .wait = null };
    }

    pub fn gone(_: *App, s: *Conn) void {
        if (s.job) |j| j.over.store(true, .release);
    }

    fn answer(s: *Conn, c: *Connection) void {
        const id = s.id orelse return;
        while (!s.answers or s.owes == 0) {
            const r = c.peek(id) catch break;
            for (r.bytes[0..@min(r.bytes.len, 8 -| s.read)], 0..) |b, i| s.head[@intCast(s.read + i)] = b;
            const before = s.read;
            s.read += r.bytes.len;
            c.consume(id, r.bytes.len);
            if (before < 8 and s.read >= 8) s.owes = std.mem.readInt(u64, &s.head, .little);
            if (r.fin) s.answers = true;
            // Pings: the octets after the head come back while the stream is open.
            if (s.owes == 0 and before >= 8 and r.bytes.len != 0) _ = c.write(id, r.bytes[0..1]) catch {};
            if (r.fin or r.bytes.len == 0) break;
        }
        if (!s.answers or s.finished) return;
        while (s.sent < s.owes) {
            const n = c.write(id, zeros[0..@min(zeros.len, s.owes - s.sent)]) catch return;
            if (n == 0) return;
            s.sent += n;
        }
        s.finished = true;
        c.finish(id) catch {};
    }

    fn ask(s: *Conn, j: *Job, c: *Connection) void {
        if (c.state == .handshaking or c.isOver()) return;
        const id = s.id orelse blk: {
            s.id = c.openStream(.bidi) catch return;
            std.mem.writeInt(u64, &s.head, j.down, .little);
            _ = c.write(s.id.?, &s.head) catch return;
            if (j.pings) j.answered.store(true, .release);
            break :blk s.id.?;
        };
        while (s.sent < j.up) {
            const n = c.write(id, zeros[0..@min(zeros.len, j.up - s.sent)]) catch return;
            if (n == 0) break;
            s.sent += n;
        }
        if (s.sent == j.up and !s.finished and !j.pings) {
            s.finished = true;
            c.finish(id) catch return;
        }
        while (s.pinged < j.asked.load(.acquire)) : (s.pinged += 1) _ = c.write(id, "x") catch break;
        while (c.peek(id)) |r| {
            c.consume(id, r.bytes.len);
            _ = j.came.fetchAdd(r.bytes.len, .release);
            if (r.fin) {
                j.answered.store(true, .release);
                break;
            }
            if (r.bytes.len == 0) break;
        } else |_| {}
        if (j.answered.load(.monotonic) and (!j.pings or j.leave.load(.acquire))) c.close(0, "");
    }
};

const chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
const key: std.crypto.sign.Ed25519.SecretKey = std.crypto.sign.Ed25519.SecretKey.fromBytes(tlsserver.test_fixtures.ed25519_secret) catch unreachable;
const certificate: tlsserver.CertifiedKey = .{ .chain = &chain, .key = .{ .ed25519 = &key } };
const client_tls: tlsclient.quic.Options = .{
    .host = .{ .explicit = "localhost" },
    .ca = .no_verification,
    .alpn_protocols = &.{"bench"},
    .transport_parameters = "",
    .groups = &.{.x25519},
    .key_share_groups = &.{.x25519},
    .realtime_now = undefined,
    .entropy = undefined,
};
const config: quic.connection.Config = .{};

/// The CPU time of each worker's thread so far, asked of the threads.
const Clocks = struct {
    const Ask = struct { task: Group.Task = .{ .func = read }, ns: u64 = 0, done: std.atomic.Value(bool) = .init(false) };

    fn read(t: *Group.Task, _: *Group.Worker) void {
        const a: *Ask = @fieldParentPtr("task", t);
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.THREAD_CPUTIME_ID, &ts);
        a.ns = @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
        a.done.store(true, .release);
    }

    fn sum(io: Io, g: *Group) !u64 {
        var n: u64 = 0;
        for (0..g.workers.len) |i| {
            var a: Ask = .{};
            if (!g.post(i, &a.task)) return error.Stopped;
            while (!a.done.load(.acquire)) try io.sleep(.fromMicroseconds(100), .awake);
            n += a.ns;
        }
        return n;
    }
};

const Shape = struct { servers: usize = 1, clients: usize = 1, batches: bool = true, handed: bool = false, connections: u32 = 1024 };

const Pair = struct {
    apps: [8]App = undefined,
    server: Group = undefined,
    client: Group = undefined,

    fn init(p: *Pair, gpa: std.mem.Allocator, io: Io, s: Shape) !void {
        for (&p.apps) |*a| try a.init(io);
        var o: quicio.Options = .{
            .address = .{ .ip4 = .loopback(0) },
            .endpoint = .{ .connection = &config, .server = true, .max_connections = s.connections, .unix_at_zero = 0 },
            .gso = s.batches,
            .gro = s.batches,
        };
        try p.server.init(gpa, io, p.apps[0..s.servers], o);
        errdefer p.server.deinit();
        // The kernel's filter names the neighbour of the worker a packet is for.
        if (s.handed) try p.server.workers[0].socket.attachCidSteering(.{ .xor = p.server.workers[0].cfg.cid_mask ^ 1 });
        o.shared_port = false;
        o.endpoint.server = false;
        o.gso = true;
        o.gro = true;
        try p.client.init(gpa, io, p.apps[4..][0..s.clients], o);
        errdefer p.client.deinit();
        try p.server.start();
        try p.client.start();
    }

    fn deinit(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
    }

    fn total(p: *const Pair, comptime name: []const u8) u64 {
        var n: u64 = 0;
        for (0..p.server.workers.len) |i| n += @field(p.server.stats(i), name);
        return n;
    }
};

fn since(io: Io, t: Io.Timestamp) u64 {
    return @intCast(t.durationTo(Io.Clock.awake.now(io)).nanoseconds);
}

fn until(io: Io, flag: *const std.atomic.Value(bool)) !void {
    const began = Io.Clock.awake.now(io);
    while (!flag.load(.acquire)) {
        if (since(io, began) > 60 * std.time.ns_per_s) std.debug.panic("a minute, and it has not come", .{});
        try io.sleep(.fromMicroseconds(50), .awake);
    }
}

const Bench = struct {
    io: Io,
    gpa: std.mem.Allocator,
    rounds: u32,
    octets: u64,
    filter: []const [:0]const u8,

    fn wants(b: *const Bench, name: []const u8) bool {
        if (b.filter.len == 0) return true;
        for (b.filter) |f| if (std.mem.find(u8, name, f) != null) return true;
        return false;
    }

    fn transfer(b: *const Bench, name: []const u8, s: Shape, up: bool) !void {
        if (!b.wants(name)) return;
        var best_ns: u64 = std.math.maxInt(u64);
        var best_cpu: u64 = std.math.maxInt(u64);
        var packets: u64 = 0;
        var handed: u64 = 0;
        var drops: u64 = 0;
        for (0..b.rounds) |_| {
            var p: Pair = .{};
            try p.init(b.gpa, b.io, s);
            defer p.deinit();
            const before = try Clocks.sum(b.io, &p.server);
            const began = Io.Clock.awake.now(b.io);
            var j: Job = .{ .remote = p.server.address(), .tls = &client_tls, .up = if (up) b.octets else 0, .down = if (up) 1 else b.octets };
            if (!p.client.post(0, &j.task)) return error.Stopped;
            try until(b.io, &j.over);
            const ns = since(b.io, began);
            const cpu = try Clocks.sum(b.io, &p.server) - before;
            if (j.came.load(.acquire) != j.down) return error.Incomplete;
            if (ns < best_ns) best_ns = ns;
            if (cpu < best_cpu) {
                best_cpu = cpu;
                handed = p.total("handed_out");
                drops = p.total("kernel_drops") + p.total("handed_lost");
                // What a connection carries in a datagram, about.
                packets = b.octets / (config.max_datagram - 30);
            }
        }
        const f: f64 = @floatFromInt(b.octets);
        std.debug.print("{s:<12} {d:>7.2} Gbit/s {d:>9.0} datagrams/s  server CPU {d:>6.3} ns/octet {d:>6.0} ns/datagram  handed {d}  dropped {d}\n", .{
            name,
            f * 8 / @as(f64, @floatFromInt(best_ns)),
            @as(f64, @floatFromInt(packets)) * 1e9 / @as(f64, @floatFromInt(best_ns)),
            @as(f64, @floatFromInt(best_cpu)) / f,
            @as(f64, @floatFromInt(best_cpu)) / @as(f64, @floatFromInt(packets)),
            handed,
            drops,
        });
    }

    fn handshakes(b: *const Bench) !void {
        if (!b.wants("handshakes")) return;
        const n = 4000;
        const at_once = 64;
        var best: u64 = std.math.maxInt(u64);
        var best_cpu: u64 = std.math.maxInt(u64);
        for (0..b.rounds) |_| {
            var p: Pair = .{};
            try p.init(b.gpa, b.io, .{ .clients = 3 });
            defer p.deinit();
            const jobs = try b.gpa.alloc(Job, n);
            defer b.gpa.free(jobs);
            for (jobs) |*j| j.* = .{ .remote = p.server.address(), .tls = &client_tls, .down = 1 };
            const before = try Clocks.sum(b.io, &p.server);
            const began = Io.Clock.awake.now(b.io);
            for (jobs, 0..) |*j, i| {
                if (i >= at_once) try until(b.io, &jobs[i - at_once].answered);
                if (!p.client.post(i % 3, &j.task)) return error.Stopped;
            }
            for (jobs) |*j| try until(b.io, &j.answered);
            best = @min(best, since(b.io, began));
            best_cpu = @min(best_cpu, try Clocks.sum(b.io, &p.server) - before);
            for (jobs) |*j| try until(b.io, &j.over);
        }
        std.debug.print("{s:<12} {d:>7.0} /s  server CPU {d:.1} us each\n", .{ "handshakes", n * 1e9 / @as(f64, @floatFromInt(best)), @as(f64, @floatFromInt(best_cpu)) / n / 1000 });
    }

    fn memory(b: *const Bench) !void {
        if (!b.wants("memory")) return;
        var counting: Counting = .{ .child = b.gpa };
        var apps: [1]App = undefined;
        try apps[0].init(b.io);
        var g: Group = undefined;
        try g.init(counting.allocator(), b.io, &apps, .{
            .address = .{ .ip4 = .loopback(0) },
            .endpoint = .{ .connection = &config, .server = true, .max_connections = 1024, .unix_at_zero = 0 },
        });
        defer g.deinit();
        const worker = counting.live.load(.monotonic);
        try g.start();
        var c: App = undefined;
        try c.init(b.io);
        var clients: Group = undefined;
        try clients.init(b.gpa, b.io, (&c)[0..1], .{
            .address = .{ .ip4 = .loopback(0) },
            .endpoint = .{ .connection = &config, .server = false, .max_connections = 1024, .unix_at_zero = 0 },
        });
        defer clients.deinit();
        try clients.start();
        const n = 1000;
        const jobs = try b.gpa.alloc(Job, n);
        defer b.gpa.free(jobs);
        for (jobs) |*j| j.* = .{ .remote = g.address(), .tls = &client_tls, .pings = true };
        // All at once overflow the server's receive buffer again and again, and time out.
        for (jobs, 0..) |*j, i| {
            if (i >= 32) try until(b.io, &jobs[i - 32].answered);
            if (!clients.post(0, &j.task)) return error.Stopped;
        }
        for (jobs) |*j| try until(b.io, &j.answered);
        try b.io.sleep(.fromMilliseconds(1500), .awake);
        const live = counting.live.load(.monotonic);
        std.debug.print("{s:<12} {d} octets for a worker of 1024 places ({d} of them receive slots, {d} the send buffer); {d} for each idle connection, {d} of them `Conn`\n", .{
            "memory", worker, 8 * 65536, 65536, (live - worker) / n, @sizeOf(App.Conn),
        });
        clients.stop(.{});
        try clients.wait();
    }

    fn slow(b: *const Bench) !void {
        if (!b.wants("slow")) return;
        for ([_]u32{ 0, 50 }) |ms| {
            var p: Pair = .{};
            try p.init(b.gpa, b.io, .{});
            defer p.deinit();
            var jobs: [2]Job = @splat(.{ .remote = p.server.address(), .tls = &client_tls, .pings = true });
            for (&jobs) |*j| {
                if (!p.client.post(0, &j.task)) return error.Stopped;
                try until(b.io, &j.answered);
            }
            var rtts: [2000]u64 = undefined;
            const began = Io.Clock.awake.now(b.io);
            var next: u64 = 0;
            for (&rtts, 1..) |*r, i| {
                if (ms != 0 and since(b.io, began) >= next) {
                    next += 100 * std.time.ns_per_ms;
                    p.apps[0].block.store(ms, .release);
                    p.apps[0].links.?.wake();
                }
                const t = Io.Clock.awake.now(b.io);
                _ = jobs[1].asked.fetchAdd(1, .release);
                jobs[1].link.wake();
                while (jobs[1].came.load(.acquire) < i) std.atomic.spinLoopHint();
                r.* = since(b.io, t);
            }
            std.mem.sort(u64, &rtts, {}, std.sort.asc(u64));
            std.debug.print("{s:<12} App call of {d:>2} ms: round trip p50 {d} us, p99 {d} us, longest {d} us\n", .{ "slow", ms, rtts[1000] / 1000, rtts[1980] / 1000, rtts[1999] / 1000 });
        }
    }
};

/// Counts what is allocated and not freed.
const Counting = struct {
    child: std.mem.Allocator,
    live: std.atomic.Value(usize) = .init(0),

    fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawAlloc(len, a, ra) orelse return null;
        _ = c.live.fetchAdd(len, .monotonic);
        return p;
    }

    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        _ = c.live.fetchSub(m.len, .monotonic);
        c.child.rawFree(m, a, ra);
    }
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const env = init.environ_map;
    if (args.len > 1 and std.mem.eql(u8, args[1], "serve-ours"))
        return vs.serveOurs(init.io, std.heap.smp_allocator, args.len > 2);
    const b: Bench = .{
        .io = init.io,
        .gpa = std.heap.smp_allocator,
        .rounds = try std.fmt.parseInt(u32, env.get("BENCH_ROUNDS") orelse "3", 10),
        .octets = try std.fmt.parseInt(u64, env.get("BENCH_OCTETS") orelse "1000000000", 10),
        .filter = args[1..],
    };
    try b.transfer("down", .{}, false);
    try b.transfer("up", .{}, true);
    try b.transfer("down_plain", .{ .batches = false }, false);
    try b.transfer("up_plain", .{ .batches = false }, true);
    try b.transfer("up_two", .{ .servers = 2 }, true);
    try b.transfer("up_handed", .{ .servers = 2, .handed = true }, true);
    try b.handshakes();
    try b.memory();
    try b.slow();
    var v: vs.Vs = .{
        .io = init.io,
        .gpa = std.heap.smp_allocator,
        .arena = init.arena.allocator(),
        .rounds = try std.fmt.parseInt(u32, env.get("BENCH_ROUNDS") orelse "5", 10),
        .server_cpu = env.get("BENCH_SERVER_CPU") orelse "0",
        .client_cpus = env.get("BENCH_CLIENT_CPUS") orelse "1,3,5,7",
        .perf = env.get("BENCH_PERF"),
        .environ = env,
        .only = if (env.get("BENCH_SIDE")) |s| std.meta.stringToEnum(vs.Side, s) else null,
    };
    try v.all(args[1..]);
}
