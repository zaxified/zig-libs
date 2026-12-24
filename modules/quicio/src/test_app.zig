// SPDX-License-Identifier: MIT

//! What the tests run on groups: an App that echoes one stream of each connection, and at the other
//! end sends a pattern and compares what comes back.

const std = @import("std");
const Io = std.Io;
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const testkit = @import("testkit");
const root = @import("root.zig");
const testing = std.testing;
const Connection = quic.Connection;

pub const io = std.testing.io;
pub const Group = root.Group(Peer);

/// Its length has no factor in common with sizes of packets and buffers: octets out of place show.
const pattern: [65521]u8 = blk: {
    @setEvalBranchQuota(1_000_000);
    var p: [65521]u8 = undefined;
    var x: u32 = 1;
    for (&p) |*b| {
        x = x *% 1103515245 +% 12345;
        b.* = x >> 16 & 0xff;
    }
    break :blk p;
};

/// One connection a test begins, and what became of it. Written by the worker until `state` says so.
pub const Job = struct {
    task: Group.Task = .{ .func = begin },
    remote: quic.Address,
    octets: u64,
    /// Stay open when all is back, until `leave` and a wake.
    stay: bool = false,
    leave: std.atomic.Value(bool) = .init(false),
    tls: *const tlsclient.quic.Options = &client_tls,
    config: ?*const quic.connection.Config = null,

    state: std.atomic.Value(State) = .init(.waiting),
    /// Good from `.settled` on, until `.over`.
    link: root.Link = undefined,
    back: u64 = 0,
    closed: ?std.meta.Tag(quic.connection.Closed) = null,
    code: u62 = 0,

    pub const State = enum(u8) { waiting, open, settled, over, wrong, refused };

    fn begin(t: *Group.Task, w: *Group.Worker) void {
        const j: *Job = @fieldParentPtr("task", t);
        w.connect(.{ .remote = j.remote, .tls = j.tls, .config = j.config }, j) catch return j.state.store(.refused, .release);
    }
};

pub const Peer = struct {
    csprng: std.Random.DefaultCsprng = undefined,
    tls: tlsserver.Config = undefined,
    decision: enum { accept, refuse, retry, ignore } = .accept,
    fail_open: bool = false,
    /// Each turn takes so long.
    slow_ns: u64 = 0,
    /// Every connection opened, and every `gone`.
    opened: std.atomic.Value(u32) = .init(0),
    gone_count: std.atomic.Value(u32) = .init(0),

    pub const Conn = struct {
        job: ?*Job,
        link: root.Link,
        id: ?quic.StreamId = null,
        sent: u64 = 0,
        finished: bool = false,
    };

    /// `p` stays where it is from here on.
    pub fn init(p: *Peer) !void {
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        try io.randomSecure(&seed);
        p.* = .{ .csprng = .init(seed) };
        p.tls = .{ .certificate = .{ .fixed = &certificate }, .alpn_protocols = &.{"echo"}, .random = p.csprng.random(), .quic = &.{ .transport_parameters = "" } };
    }

    pub fn incoming(p: *Peer, _: *const quic.endpoint.Incoming) root.Decision {
        return switch (p.decision) {
            .accept => .{ .accept = .{ .tls = &p.tls } },
            .refuse => .refuse,
            .retry => .retry,
            .ignore => .ignore,
        };
    }

    pub fn open(p: *Peer, s: *Conn, _: *Connection, l: *root.Link, arg: ?*anyopaque) error{NoRoom}!void {
        if (p.fail_open) return error.NoRoom;
        s.* = .{ .job = @ptrCast(@alignCast(arg)), .link = l.* };
        if (s.job) |j| j.link = l.*;
        _ = p.opened.fetchAdd(1, .monotonic);
    }

    pub fn drive(p: *Peer, s: *Conn, c: *Connection, _: quic.Instant) root.Turn {
        if (p.slow_ns != 0) io.sleep(.fromNanoseconds(@intCast(p.slow_ns)), .awake) catch {};
        while (c.event()) |x| switch (x) {
            .stream_opened => |dir| while (c.acceptStream(dir) catch null) |id| {
                s.id = id;
            },
            .closed => |why| {
                if (s.job) |j| {
                    j.closed = why;
                    j.code = switch (why) {
                        .local, .peer => |x2| x2.code,
                        else => 0,
                    };
                }
                return .done;
            },
            else => {},
        };
        if (s.job) |j| ask(s, j, c) else echo(s, c);
        return .wait;
    }

    pub fn gone(p: *Peer, s: *Conn) void {
        _ = p.gone_count.fetchAdd(1, .monotonic);
        if (s.job) |j| if (j.state.load(.monotonic) != .wrong) j.state.store(.over, .release);
    }

    fn echo(s: *Conn, c: *Connection) void {
        const id = s.id orelse return;
        while (!s.finished) {
            const r = c.peek(id) catch return;
            const n = if (r.bytes.len == 0) 0 else c.write(id, r.bytes) catch return;
            c.consume(id, n);
            if (r.fin and n == r.bytes.len) {
                c.finish(id) catch return;
                s.finished = true;
            } else if (n == 0) return;
        }
    }

    fn ask(s: *Conn, j: *Job, c: *Connection) void {
        if (c.state == .handshaking or c.isOver()) return;
        const id = s.id orelse blk: {
            s.id = c.openStream(.bidi) catch return;
            j.state.store(.open, .release);
            break :blk s.id.?;
        };
        while (s.sent < j.octets) {
            const at: usize = @intCast(s.sent % pattern.len);
            const n = c.write(id, pattern[at..][0..@min(pattern.len - at, j.octets - s.sent)]) catch return;
            if (n == 0) break;
            s.sent += n;
        }
        if (s.sent == j.octets and !s.finished) {
            c.finish(id) catch return;
            s.finished = true;
        }
        while (j.back <= j.octets) {
            const r = c.peek(id) catch break;
            const at: usize = @intCast(j.back % pattern.len);
            const n = @min(r.bytes.len, pattern.len - at);
            if (!std.mem.eql(u8, r.bytes[0..n], pattern[at..][0..n]) or j.back + n > j.octets) {
                j.state.store(.wrong, .release);
                return c.close(1, "wrong");
            }
            j.back += n;
            c.consume(id, n);
            if (r.fin and n == r.bytes.len) {
                j.state.store(if (j.back == j.octets) .settled else .wrong, .release);
                break;
            }
            if (n == 0) break;
        }
        if (j.state.load(.monotonic) == .settled and (!j.stay or j.leave.load(.acquire))) c.close(0, "done");
    }
};

const chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
const key: std.crypto.sign.Ed25519.SecretKey = std.crypto.sign.Ed25519.SecretKey.fromBytes(tlsserver.test_fixtures.ed25519_secret) catch unreachable;
const certificate: tlsserver.CertifiedKey = .{ .chain = &chain, .key = .{ .ed25519 = &key } };

pub const client_tls: tlsclient.quic.Options = .{
    .host = .{ .explicit = "localhost" },
    .ca = .self_signed,
    .alpn_protocols = &.{"echo"},
    .transport_parameters = "",
    // The driver fills them in.
    .realtime_now = undefined,
    .entropy = undefined,
};

pub const any4: quic.Address = .{ .ip4 = .loopback(0) };
pub const any6: quic.Address = .{ .ip6 = .loopback(0) };
pub const config: quic.connection.Config = .{};

pub fn endpoint(server: bool) quic.endpoint.Config {
    return .{ .connection = &config, .server = server, .max_connections = 64, .unix_at_zero = 0 };
}

/// `g.init`, or a skip where there is no such loopback.
pub fn make(g: *Group, gpa: std.mem.Allocator, apps: []Peer, o: root.Options) !void {
    g.init(gpa, io, apps, o) catch |err| return switch (err) {
        error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.loopbackSkip("no such loopback here: {t}", .{err}),
        else => err,
    };
}

/// Until `done(ctx)`; after 20 seconds the state of the groups is printed, and it is an error.
pub fn until(groups: []const *Group, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !void {
    const began = Io.Clock.awake.now(io);
    while (!done(ctx)) {
        if (began.durationTo(Io.Clock.awake.now(io)).toSeconds() >= 20) {
            for (groups, 0..) |g, i| for (g.workers) |*w| std.debug.print(
                "group {d} worker {d}: {t}, word {d}, ready {d}, held {d}, blocked {}, live {d}, stop_at {d}, now {d}\n{any}\n",
                .{ i, w.index, w.phase, w.signal.word.load(.monotonic), w.e.ready.first, w.e.held.first, w.e.blocked, w.live, g.shared.stop_at.load(.monotonic), g.now(), w.stats() },
            );
            return error.Stuck;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
    }
}

pub fn allOver(jobs: []Job) bool {
    for (jobs) |*j| switch (j.state.load(.acquire)) {
        .over, .wrong, .refused => {},
        else => return false,
    };
    return true;
}

/// A server and a client with a worker each.
pub const Pair = struct {
    server_app: [1]Peer = undefined,
    client_app: [1]Peer = undefined,
    server: Group = undefined,
    client: Group = undefined,

    /// In place. `deinit` after it.
    pub fn init(p: *Pair, address: quic.Address, o: struct { client: ?quic.Address = null, send_buffer: ?u31 = null, gso: bool = true, gro: bool = true }) !void {
        try p.server_app[0].init();
        try p.client_app[0].init();
        try make(&p.server, testing.allocator, &p.server_app, .{ .address = address, .endpoint = endpoint(true), .send_buffer = o.send_buffer, .gso = o.gso, .gro = o.gro });
        errdefer p.server.deinit();
        try make(&p.client, testing.allocator, &p.client_app, .{ .address = o.client orelse address, .endpoint = endpoint(false), .send_buffer = o.send_buffer, .gso = o.gso, .gro = o.gro });
    }

    pub fn deinit(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
    }

    pub fn start(p: *Pair) !void {
        try p.server.start();
        try p.client.start();
    }

    pub fn run(p: *Pair, jobs: []Job) !void {
        for (jobs) |*j| {
            // A job may wait for its turn: there it would be in the list twice.
            try testing.expect(p.client.post(0, &j.task));
        }
        try until(&.{ &p.server, &p.client }, jobs, allOver);
        for (jobs) |*j| {
            try testing.expectEqual(Job.State.over, j.state.load(.acquire));
            try testing.expectEqual(j.octets, j.back);
        }
    }
};
