// SPDX-License-Identifier: MIT

//! `quicio.Group` as a server against a server on quic-go v0.60.0 (`go_bench/`, built by
//! `peers.sh`), part of `zig build bench-quicio`: the rows that begin with `vs_`.
//!
//! What is compared is the CPU time (user and system, all threads, the process CPU clock) of the
//! SERVER PROCESS, one server pinned to one CPU. Ours is this program run again with `serve-ours`.
//! The client is ours for both (a `quicio.Group` on other CPUs), so only the server differs. Not
//! through `benchkit`: it times a foreign program's own loop in user-mode cycles, and here the
//! foreign side is a server and the kernel's part belongs to it. The sides alternate for each
//! workload, the order turning each round; the best of five rounds is printed.
//!
//!     vs_down        1 GiB to the client in one stream
//!     vs_down_plain  the same with GSO off in the server (quic-go: QUIC_GO_DISABLE_GSO)
//!     vs_up          512 MiB from the client in one stream
//!     vs_requests    20,000 requests with answers of 1 KiB over 8 connections
//!     vs_handshakes  2,000 connections one after another, one request of one octet each
//!
//! Equal on both sides: TLS_AES_128_GCM_SHA256, X25519 (the client offers nothing else), one
//! ECDSA P-256 certificate, no resumption and no tickets, quic-go's default windows (stream 512 KiB
//! growing to 6 MiB, connection 768 KiB growing to 15 MiB, 100 streams), path MTU discovery from each
//! server's own start (quic-go 1280, ours 1200) up to 1452, ack delay 25 ms, idle timeout 30 s,
//! 4 MiB socket buffers (the machine's limit; quic-go asks for 7).
//! Not equal, each server's own default: congestion control (ours CUBIC, quic-go Reno: its cubic
//! sender with Reno set), when ACKs and credit are sent, key updates (quic-go begins one after 100
//! packets and every 100,000; ours after 2^20), NEW_TOKEN (quic-go sends one), GRO (ours on; quic-go
//! reads with recvmmsg), and ours copies what it is given to send into a buffer of at most 256 KiB
//! a stream, quic-go blocks the writer. quic-go runs its goroutines on the one CPU (GOMAXPROCS 1).

const std = @import("std");
const linux = std.os.linux;
const Io = std.Io;
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const Connection = quic.Connection;

const go_server = ".interop-peers/quicio/quicgo-server";
const alpn = "hq-interop";
const zeros: [65536]u8 = @splat(0);

const config: quic.connection.Config = .{ .streams = .{
    .max_data = 768 << 10,
    .max_data_window = 15 << 20,
    .stream_data_bidi_local = 512 << 10,
    .stream_data_bidi_remote = 512 << 10,
    .stream_data_uni = 512 << 10,
    .max_stream_window = 6 << 20,
    .max_streams_bidi = 100,
} };

// ---- the server of ours ----------------------------------------------------------------------

const Server = struct {
    gpa: std.mem.Allocator,
    csprng: std.Random.DefaultCsprng,
    tls: tlsserver.Config,

    const Exchange = struct {
        line: [32]u8 = undefined,
        len: u8 = 0,
        up: bool = false,
        known: bool = false,
        owes: u64 = 0,
        finished: bool = false,
    };

    pub const Conn = struct {
        exchanges: std.AutoHashMapUnmanaged(quic.StreamId, Exchange) = .empty,
    };

    pub fn incoming(a: *Server, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .{ .accept = .{ .tls = &a.tls } };
    }

    pub fn open(_: *Server, s: *Conn, _: *Connection, _: *quicio.Link, _: ?*anyopaque) void {
        s.* = .{};
    }

    pub fn drive(a: *Server, s: *Conn, c: *Connection, _: quic.Instant) quicio.Turn {
        while (c.event()) |e| switch (e) {
            .stream_opened => |dir| while (c.acceptStream(dir) catch null) |id| {
                s.exchanges.put(a.gpa, id, .{}) catch @panic("out of memory");
                serve(s, c, id);
            },
            .readable, .writable => |id| serve(s, c, id),
            .stream_done => |id| _ = s.exchanges.remove(id),
            .closed => return .done,
            else => {},
        };
        return .{ .wait = null };
    }

    pub fn gone(a: *Server, s: *Conn) void {
        s.exchanges.deinit(a.gpa);
    }

    fn serve(s: *Conn, c: *Connection, id: quic.StreamId) void {
        const x = s.exchanges.getPtr(id) orelse return;
        while (true) {
            const r = c.peek(id) catch break;
            var rest = r.bytes;
            if (!x.known) {
                while (rest.len != 0 and x.len < x.line.len) {
                    const b = rest[0];
                    rest = rest[1..];
                    if (b == '\n') {
                        x.known = true;
                        x.up = x.line[0] == 'P';
                        x.owes = if (x.up) 1 else std.fmt.parseInt(u64, x.line[2..x.len], 10) catch 0;
                        break;
                    }
                    x.line[x.len] = b;
                    x.len += 1;
                }
            }
            const got = r.bytes.len;
            const fin = r.fin;
            c.consume(id, got);
            if (fin) x.up = false;
            if (fin or got == 0) break;
        }
        // An upload is answered at its end.
        if (!x.known or x.up or x.finished) return;
        while (x.owes != 0) {
            const n = c.write(id, zeros[0..@min(zeros.len, x.owes)]) catch return;
            if (n == 0) return;
            x.owes -= n;
        }
        x.finished = true;
        c.finish(id) catch {};
    }
};

var p256_secret: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey = undefined;
const chain = [_][]const u8{&tlsserver.test_fixtures.p256_cert};

/// `serve-ours [plain]`: one worker until the input ends.
pub fn serveOurs(io: Io, gpa: std.mem.Allocator, plain: bool) !void {
    p256_secret = try .fromBytes(tlsserver.test_fixtures.p256_scalar);
    const certificate: tlsserver.CertifiedKey = .{ .chain = &chain, .key = .{ .ecdsa_p256 = &p256_secret } };
    var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
    try io.randomSecure(&seed);
    var apps: [1]Server = .{.{ .gpa = gpa, .csprng = .init(seed), .tls = undefined }};
    apps[0].tls = .{ .certificate = .{ .fixed = &certificate }, .alpn_protocols = &.{alpn}, .random = apps[0].csprng.random(), .quic = &.{ .transport_parameters = "" } };
    var g: quicio.Group(Server) = undefined;
    try g.init(gpa, io, &apps, .{
        .address = .{ .ip4 = .loopback(0) },
        .endpoint = .{ .connection = &config, .server = true, .max_connections = 4096, .unix_at_zero = 0 },
        .gso = !plain,
    });
    defer g.deinit();
    try g.start();
    var buf: [64]u8 = undefined;
    var out = Io.File.stdout().writer(io, &buf);
    try out.interface.print("port {d} {d}\n", .{ g.address().getPort(), linux.getpid() });
    try out.interface.flush();
    var in_buf: [64]u8 = undefined;
    var in = Io.File.stdin().reader(io, &in_buf);
    _ = in.interface.discardRemaining() catch 0;
}

// ---- the client, the same for both -----------------------------------------------------------

const Group = quicio.Group(Client);

const Job = struct {
    task: Group.Task = .{ .func = begin },
    remote: quic.Address,
    tls: *const tlsclient.quic.Options = &client_tls,
    /// Streams to open, what each asks for or sends.
    streams: u32 = 1,
    down: u64 = 0,
    up: u64 = 0,
    received: u64 = 0,
    stats: quic.connection.Stats = .{},
    done: std.atomic.Value(bool) = .init(false),
    over: std.atomic.Value(bool) = .init(false),

    fn begin(t: *Group.Task, w: *Group.Worker) void {
        const j: *Job = @fieldParentPtr("task", t);
        w.connect(.{ .remote = j.remote, .tls = j.tls, .config = &config }, j) catch |e| std.debug.panic("connect: {t}", .{e});
    }
};

const client_tls: tlsclient.quic.Options = .{
    .host = .{ .explicit = "localhost" },
    .ca = .no_verification,
    .alpn_protocols = &.{alpn},
    .transport_parameters = "",
    .groups = &.{.x25519},
    .key_share_groups = &.{.x25519},
    .realtime_now = undefined,
    .entropy = undefined,
};

const Client = struct {
    pub const Conn = struct {
        job: *Job,
        opened: u32 = 0,
        ended: u32 = 0,
        /// The stream of an upload, and what of it is written.
        upload: ?quic.StreamId = null,
        sent: u64 = 0,
    };

    pub fn incoming(_: *Client, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .ignore;
    }

    pub fn open(_: *Client, s: *Conn, _: *Connection, _: *quicio.Link, arg: ?*anyopaque) void {
        s.* = .{ .job = @ptrCast(@alignCast(arg.?)) };
    }

    pub fn drive(_: *Client, s: *Conn, c: *Connection, _: quic.Instant) quicio.Turn {
        const j = s.job;
        while (c.event()) |e| switch (e) {
            .readable => |id| while (c.peek(id)) |r| {
                const n = r.bytes.len;
                const fin = r.fin;
                j.received += n;
                c.consume(id, n);
                if (fin) s.ended += 1;
                if (fin or n == 0) break;
            } else |_| {},
            .closed => |why| {
                if (why != .local) std.debug.print("closed: {any}\n", .{why});
                return .done;
            },
            else => {},
        };
        if (c.state == .handshaking or c.isOver()) return .{ .wait = null };
        while (s.opened < j.streams) {
            const id = c.openStream(.bidi) catch break;
            s.opened += 1;
            var buf: [32]u8 = undefined;
            const line = std.mem.print(&buf, "{c} {d}\n", .{ @as(u8, if (j.up != 0) 'P' else 'G'), if (j.up != 0) j.up else j.down }) catch unreachable;
            _ = c.write(id, line) catch break;
            if (j.up != 0) s.upload = id else c.finish(id) catch {};
        }
        if (s.upload) |id| {
            while (s.sent < j.up) {
                const n = c.write(id, zeros[0..@min(zeros.len, j.up - s.sent)]) catch break;
                if (n == 0) break;
                s.sent += n;
            }
            if (s.sent == j.up) {
                c.finish(id) catch {};
                s.upload = null;
            }
        }
        if (s.ended == j.streams) {
            j.done.store(true, .release);
            if (c.state == .confirmed) {
                j.stats = c.stats;
                c.close(0, "");
            }
        }
        return .{ .wait = null };
    }

    pub fn gone(_: *Client, s: *Conn) void {
        s.job.over.store(true, .release);
    }
};

// ---- the measurement -------------------------------------------------------------------------

pub const Side = enum { ours, quicgo };

const Workload = struct {
    name: []const u8,
    connections: u32,
    /// All at once, or each after the one before has its answer.
    in_turn: bool = false,
    streams: u32 = 1,
    down: u64 = 0,
    up: u64 = 0,
    plain: bool = false,
    client_workers: u32 = 1,
};

const workloads = [_]Workload{
    .{ .name = "vs_down", .connections = 1, .down = 1 << 30 },
    .{ .name = "vs_down_plain", .connections = 1, .down = 1 << 30, .plain = true },
    .{ .name = "vs_up", .connections = 1, .up = 512 << 20 },
    .{ .name = "vs_requests", .connections = 8, .streams = 2500, .down = 1024, .client_workers = 3 },
    .{ .name = "vs_handshakes", .connections = 2000, .down = 1, .in_turn = true },
};

const Result = struct { cpu_ns: u64, wall_ns: u64, datagram: u64, lost: u64 };

/// The CPU time of another process, all its threads: the clock `clock_getcpuclockid` names.
fn processCpu(pid: linux.pid_t) !u64 {
    const id: i32 = (~@as(i32, pid) << 3) | 2;
    var ts: linux.timespec = undefined;
    const rc = linux.syscall2(.clock_gettime, @bitCast(@as(isize, id)), @intFromPtr(&ts));
    if (linux.errno(rc) != .SUCCESS) return error.NoCpuClock;
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn pin(cpus: []const u8) void {
    var set: linux.cpu_set_t = @splat(0);
    var it = std.mem.tokenizeScalar(u8, cpus, ',');
    while (it.next()) |t| {
        const n = std.fmt.parseInt(usize, t, 10) catch continue;
        set[n / @bitSizeOf(usize)] |= @as(usize, 1) << @intCast(n % @bitSizeOf(usize));
    }
    linux.sched_setaffinity(0, &set) catch std.debug.print("could not pin to CPUs {s}\n", .{cpus});
}

pub const Vs = struct {
    io: Io,
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    rounds: u32,
    server_cpu: []const u8,
    client_cpus: []const u8,
    /// `BENCH_PERF`: a directory; our server runs under `perf record` and leaves a file per workload.
    perf: ?[]const u8,
    environ: *const std.process.Environ.Map,
    only: ?Side,
    agreed: [2]bool = @splat(false),

    fn until(v: *Vs, flag: *const std.atomic.Value(bool)) !void {
        const began = Io.Clock.awake.now(v.io);
        while (!flag.load(.acquire)) {
            if (began.durationTo(Io.Clock.awake.now(v.io)).toSeconds() >= 60) return error.TooLate;
            try v.io.sleep(.fromMicroseconds(50), .awake);
        }
    }

    fn round(v: *Vs, w: Workload, side: Side) !Result {
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(v.arena, &.{ "taskset", "-c", v.server_cpu });
        var env = try v.environ.clone(v.arena);
        switch (side) {
            .ours => {
                if (v.perf) |dir| try argv.appendSlice(v.arena, &.{ "perf", "record", "-q", "-g", "-F", "9999", "-o", try v.arena.print("{s}/{s}.data", .{ dir, w.name }), "--" });
                try argv.appendSlice(v.arena, &.{ try std.process.executablePathAlloc(v.io, v.arena), "serve-ours" });
                if (w.plain) try argv.append(v.arena, "plain");
            },
            .quicgo => {
                try argv.appendSlice(v.arena, &.{ go_server, "-cert", try v.arena.print("{x}", .{tlsserver.test_fixtures.p256_cert[0..]}), "-scalar", try v.arena.print("{x}", .{tlsserver.test_fixtures.p256_scalar[0..]}) });
                if (w.plain) try env.put("QUIC_GO_DISABLE_GSO", "true");
                // Its complaint about the buffer it cannot have.
                try env.put("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true");
            },
        }
        var child = try std.process.spawn(v.io, .{ .argv = argv.items, .environ_map = &env, .stdin = .pipe, .stdout = .pipe });
        var ended = false;
        defer if (!ended) child.kill(v.io);
        var buf: [64]u8 = undefined;
        var from = child.stdout.?.reader(v.io, &buf);
        const line = try from.interface.takeDelimiterExclusive('\n');
        var words = std.mem.tokenizeScalar(u8, line, ' ');
        if (!std.mem.eql(u8, words.next() orelse "", "port")) return error.ServerSaidNoPort;
        const port = try std.fmt.parseInt(u16, words.next() orelse "", 10);
        // The server says its pid itself: under perf it is a child of the recorder.
        const pid = try std.fmt.parseInt(linux.pid_t, words.next() orelse "", 10);

        var apps: [4]Client = @splat(.{});
        var g: Group = undefined;
        try g.init(v.gpa, v.io, apps[0..w.client_workers], .{
            .address = .{ .ip4 = .loopback(0) },
            .shared_port = false,
            .endpoint = .{ .connection = &config, .server = false, .max_connections = 4096, .unix_at_zero = 0 },
        });
        defer g.deinit();
        try g.start();
        const jobs = try v.gpa.alloc(Job, w.connections);
        defer v.gpa.free(jobs);
        for (jobs) |*j| j.* = .{ .remote = .{ .ip4 = .loopback(port) }, .streams = w.streams, .down = w.down, .up = w.up };

        // What was agreed, asked of the first connection and said once for each side.
        var storage: [16 * 1024]u8 = undefined;
        var info: tlsclient.Client.ConnectionInfo = .init(&storage);
        var tls = client_tls;
        if (!v.agreed[@backingInt(side)]) {
            tls.connection_info = &info;
            jobs[0].tls = &tls;
        }

        const before = try processCpu(pid);
        const began = Io.Clock.awake.now(v.io);
        for (jobs, 0..) |*j, i| {
            if (w.in_turn and i != 0) try v.until(&jobs[i - 1].done);
            if (!g.post(i % w.client_workers, &j.task)) return error.Stopped;
        }
        for (jobs) |*j| try v.until(&j.done);
        const wall: u64 = @intCast(began.durationTo(Io.Clock.awake.now(v.io)).nanoseconds);
        for (jobs) |*j| try v.until(&j.over);
        // The last closes are on their way to the server.
        try v.io.sleep(.fromMilliseconds(20), .awake);
        const cpu = try processCpu(pid) - before;

        var r: Result = .{ .cpu_ns = cpu, .wall_ns = wall, .datagram = 0, .lost = 0 };
        var octets: u64 = 0;
        var datagrams: u64 = 0;
        for (jobs) |*j| {
            const want = w.streams * if (w.up != 0) 1 else w.down;
            if (j.received != want) return error.Incomplete;
            octets += j.stats.octets_received;
            datagrams += j.stats.datagrams_received;
            r.lost += j.stats.packets_lost;
        }
        if (!v.agreed[@backingInt(side)]) {
            v.agreed[@backingInt(side)] = true;
            std.debug.print("agreed with {t}: {t}, {?t}, resumed {}\n", .{ side, info.cipher_suite, info.negotiated_group, info.did_resume });
        }
        r.datagram = if (datagrams == 0) 0 else octets / datagrams;

        child.stdin.?.close(v.io);
        child.stdin = null;
        _ = try child.wait(v.io);
        ended = true;
        return r;
    }

    fn run(v: *Vs, w: Workload) !void {
        var best: [2]Result = undefined;
        var worst: [2]u64 = @splat(0);
        var have: [2]bool = @splat(false);
        for (0..v.rounds) |n| for (0..2) |k| {
            const side: Side = @fromBackingInt(@intCast((n + k) % 2));
            if (v.only) |o| if (o != side) continue;
            const r = try v.round(w, side);
            const i = @backingInt(side);
            if (!have[i] or r.cpu_ns < best[i].cpu_ns) best[i] = r;
            have[i] = true;
            worst[i] = @max(worst[i], r.cpu_ns);
        };
        for ([_]Side{ .ours, .quicgo }) |side| {
            const i = @backingInt(side);
            if (!have[i]) continue;
            const r = best[i];
            const cpu: f64 = @floatFromInt(r.cpu_ns);
            const wall: f64 = @floatFromInt(r.wall_ns);
            const units = w.connections * @as(u64, w.streams);
            std.debug.print("{s:<14} {t:<6} server CPU {d:>8.1} ms (worst {d:>8.1})  ", .{ w.name, side, cpu / 1e6, @as(f64, @floatFromInt(worst[i])) / 1e6 });
            if (units > 1) {
                std.debug.print("{d:>7.2} us each  {d:>7.0} /s", .{ cpu / 1e3 / @as(f64, @floatFromInt(units)), @as(f64, @floatFromInt(units)) * 1e9 / wall });
            } else {
                const octets: f64 = @floatFromInt(w.down + w.up);
                std.debug.print("{d:>7.3} ns/octet {d:>6.2} Gbit/s", .{ cpu / octets, octets * 8 / wall });
            }
            std.debug.print("  datagrams to the client {d} octets, client lost {d}\n", .{ r.datagram, r.lost });
        }
        if (have[0] and have[1]) std.debug.print("{s:<14} ratio  {d:.2} (ours / quic-go, server CPU)\n", .{ w.name, @as(f64, @floatFromInt(best[0].cpu_ns)) / @as(f64, @floatFromInt(best[1].cpu_ns)) });
    }

    fn named(f: []const u8) bool {
        for (workloads) |w| if (std.mem.eql(u8, w.name, f)) return true;
        return false;
    }

    pub fn all(v: *Vs, filter: []const [:0]const u8) !void {
        var pinned = false;
        for (workloads) |w| {
            if (filter.len != 0) {
                for (filter) |f| {
                    // A whole name takes that row alone (`vs_down` is not `vs_down_plain`).
                    if (if (named(f)) std.mem.eql(u8, w.name, f) else std.mem.find(u8, w.name, f) != null) break;
                } else continue;
            }
            if (!pinned) {
                Io.Dir.cwd().access(v.io, go_server, .{}) catch {
                    std.debug.print("vs_*: {s} is not built (modules/quicio/tools/peers.sh); skipped\n", .{go_server});
                    return;
                };
                pin(v.client_cpus);
                pinned = true;
            }
            try v.run(w);
        }
    }
};
