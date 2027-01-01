// SPDX-License-Identifier: MIT

//! What the tests run on groups: an App that echoes one stream of each connection, and at the other
//! end sends a pattern and compares what comes back.

const std = @import("std");
const Io = std.Io;
const linux = std.os.linux;
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const tlsresume = @import("tlsresume");
const testkit = @import("testkit");
const root = @import("root.zig");
const testing = std.testing;
const Connection = quic.Connection;

pub const io = std.testing.io;
pub const Group = root.Group(Peer);

/// Its length has no factor in common with sizes of packets and buffers: octets out of place show.
pub const pattern: [65521]u8 = blk: {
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
    version: quic.Version = .v1,
    given_up: ?quic.Version = null,
    /// Stay open until the session has come, for the next one.
    session: ?*const tlsclient.Client.ClientSession = null,
    /// How old the worker's turn is when it connects.
    late_ms: u32 = 0,
    retried: bool = false,
    resumed: bool = false,
    /// The server took 0-RTT; it refused it.
    early: bool = false,
    early_refused: bool = false,

    state: std.atomic.Value(State) = .init(.waiting),
    /// Good from `.settled` on, until `.over`.
    link: root.Link = undefined,
    /// `drive` copies the one to the other while the connection stays.
    want: std.atomic.Value(u32) = .init(0),
    seen: std.atomic.Value(u32) = .init(0),
    /// Nanoseconds between turns it asks for; 0: none. `rang` counts them, `due` is the next.
    alarm: std.atomic.Value(u64) = .init(0),
    alarm_seen: u64 = 0,
    due: quic.Instant = 0,
    rang: std.atomic.Value(u32) = .init(0),
    back: u64 = 0,
    closed: ?std.meta.Tag(quic.connection.Closed) = null,
    code: u62 = 0,
    /// `.refused`: why.
    err: ?Group.Worker.ConnectError = null,
    /// The peer's address as the App sees it.
    shown: ?quic.Address = null,
    config_seen: ?struct { quic.Version, ?quic.Version } = null,
    /// What `Notice.migrated` last said, how often one came with each outcome, and why a move left it.
    migrated: ?quic.Address = null,
    proofs: std.atomic.Value(u32) = .init(0),
    failures: std.atomic.Value(u32) = .init(0),
    stayed: ?root.StayError = null,

    pub const State = enum(u8) { waiting, open, settled, over, wrong, refused };

    fn begin(t: *Group.Task, w: *Group.Worker) void {
        const j: *Job = @fieldParentPtr("task", t);
        if (j.late_ms != 0) testing.io.sleep(.fromMilliseconds(j.late_ms), .awake) catch {};
        w.connect(.{ .remote = j.remote, .tls = j.tls, .config = j.config, .version = j.version, .given_up = j.given_up }, j) catch |err| {
            j.err = err;
            j.state.store(.refused, .release);
        };
    }
};

pub const Peer = struct {
    csprng: std.Random.DefaultCsprng = undefined,
    tls: tlsserver.Config = undefined,
    decision: enum { accept, refuse, retry, ignore, accept_broken } = .accept,
    /// Called before the decision, and in each turn.
    trap: ?*const fn (*Peer) void = null,
    drive_trap: ?*const fn (*Peer) void = null,
    /// At the end of `open`; in `gone`.
    open_trap: ?*const fn (*Peer) void = null,
    gone_trap: ?*const fn (*Peer) void = null,
    stayed_trap: ?*const fn (*Peer) void = null,
    /// Has finished with each connection as soon as the handshake is done.
    quits: bool = false,
    fail_open: bool = false,
    /// False: `drive` does not return, as an App must not do.
    gate: std.atomic.Value(bool) = .init(true),
    /// Has something to do for ever; or names a time that is always over.
    greedy: bool = false,
    late: bool = false,
    tickets: ?tlsserver.Tickets = null,
    early: tlsserver.server.EarlyData = undefined,
    /// Does not say that it has finished with a connection.
    clings: bool = false,
    /// Why a connection without a job did not move.
    stayed_here: ?root.StayError = null,
    /// Every connection opened, and every `gone`.
    opened: std.atomic.Value(u32) = .init(0),
    /// The address of the last one that was opened.
    shown: ?quic.Address = null,
    shown_local: ?quic.Address = null,
    /// Wakes itself in each turn.
    restless: bool = false,
    turns: std.atomic.Value(u32) = .init(0),
    gone_count: std.atomic.Value(u32) = .init(0),
    /// Accepted clients that got no connection.
    unopened_count: std.atomic.Value(u32) = .init(0),
    /// It still waits for something, and its worker must not leave.
    busy: std.atomic.Value(bool) = .init(false),
    asked: std.atomic.Value(u32) = .init(0),
    /// Of the connections that are over: packets that came twice, and paths on which ECN works.
    duplicates: std.atomic.Value(u64) = .init(0),
    ecn_capable: std.atomic.Value(u32) = .init(0),
    /// `Notice.signature_needed` that came here, each answered at once on the worker.
    sign_asked: std.atomic.Value(u32) = .init(0),
    /// With `Options.endpoint.ceiling`: what the worker counts here beside its endpoint.
    held: quic.endpoint.Ceiling.Shared = .{},

    pub fn ceiling(p: *Peer) *quic.endpoint.Ceiling.Shared {
        return &p.held;
    }

    pub const Conn = struct {
        job: ?*Job,
        link: root.Link,
        id: ?quic.StreamId = null,
        sent: u64 = 0,
        finished: bool = false,
    };

    /// `p` stays where it is from here on.
    pub fn init(p: *Peer) !void {
        // A crash of a test with sockets and threads names its place in every build mode.
        testkit.crashTraces();
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        try io.randomSecure(&seed);
        p.* = .{ .csprng = .init(seed) };
        p.tls = .{ .certificate = .{ .fixed = &certificate }, .alpn_protocols = &.{"echo"}, .random = p.csprng.random(), .quic = &.{ .transport_parameters = "" } };
    }

    /// Sessions, and 0-RTT, over what all workers share. Before the group starts.
    pub fn takeSessions(p: *Peer, s: *Sessions) void {
        p.tickets = .{ .ticketer = s.stek.ticketer(), .clock = .{ .ctx = s, .now_ms = Sessions.milliseconds } };
        p.early = .{ .max_size = 0xffffffff, .replay = .{ .ctx = s, .admit = Sessions.admit } };
        p.tls.tickets = &p.tickets.?;
        p.tls.early_data = &p.early;
        p.tls.quic = &early_mode;
    }

    pub fn notice(p: *Peer, s: *Conn, c: *Connection, n: quic.connection.Notice) void {
        if (n == .signature_needed) {
            _ = p.sign_asked.fetchAdd(1, .release);
            const req = c.signatureRequest().?;
            var buf: [tlsserver.certverify.max_signature_len]u8 = undefined;
            // A key that the configuration does not hold is the App's own.
            const with = req.key orelse tlsserver.certverify.SecretKey{ .ed25519 = &key };
            const made = tlsserver.certverify.signContent(@fromBackingInt(req.scheme), with, req.message, null, &buf) catch return c.signatureFailed();
            c.provideSignature(made);
        }
        if (n == .connected) if (s.job) |j| {
            j.retried = c.retry_scid != null;
            j.resumed = n.connected.resumed;
            j.early = n.connected.early;
        };
        if (n == .migrated) if (s.job) |j| {
            j.migrated = n.migrated.local;
            _ = (if (n.migrated.proved) &j.proofs else &j.failures).fetchAdd(1, .release);
        };
    }

    pub fn stayed(p: *Peer, s: *Conn, _: *Connection, why: root.StayError) void {
        if (s.job) |j| j.stayed = why else p.stayed_here = why;
        if (p.stayed_trap) |f| f(p);
    }

    pub fn incoming(p: *Peer, in: *const quic.endpoint.Incoming) root.Decision {
        if (p.trap) |f| f(p);
        return switch (p.decision) {
            .accept => .{ .accept = .{ .tls = &p.tls } },
            .refuse => .refuse,
            .retry => if (in.validated == .no) .retry else .{ .accept = .{ .tls = &p.tls } },
            .accept_broken => blk: {
                p.tls.quic = null;
                break :blk .{ .accept = .{ .tls = &p.tls, .arg = p } };
            },
            .ignore => .ignore,
        };
    }

    pub fn open(p: *Peer, s: *Conn, c: *Connection, l: *root.Link, arg: ?*anyopaque) error{NoRoom}!void {
        if (p.fail_open) return error.NoRoom;
        s.* = .{ .job = @ptrCast(@alignCast(arg)), .link = l.* };
        if (s.job) |j| {
            j.link = l.*;
            j.shown = c.path.remote;
            j.config_seen = .{ c.version, c.given_up };
        }
        p.shown = c.path.remote;
        p.shown_local = c.path.local;
        _ = p.opened.fetchAdd(1, .release);
        if (p.open_trap) |f| f(p);
    }

    pub fn drive(p: *Peer, s: *Conn, c: *Connection, now: quic.Instant) root.Turn {
        while (!p.gate.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
        _ = p.turns.fetchAdd(1, .release);
        if (p.drive_trap) |f| f(p);
        if (p.quits and c.state != .handshaking) return .done;
        if (p.restless) s.link.wake();
        while (c.event()) |x| switch (x) {
            .stream_opened => |dir| while (c.acceptStream(dir) catch null) |id| {
                s.id = id;
            },
            .early_data_rejected => if (s.job) |j| {
                j.early_refused = true;
                j.back = 0;
                s.* = .{ .job = j, .link = s.link };
            },
            .closed => |why| {
                if (s.job) |j| j.retried = c.retry_scid != null;
                _ = p.duplicates.fetchAdd(c.stats.dropped_duplicate, .release);
                _ = p.ecn_capable.fetchAdd(@intFromBool(c.recovery.path().ecn.state == .capable), .release);
                if (s.job) |j| {
                    j.closed = why;
                    j.code = switch (why) {
                        .local, .peer => |x2| x2.code,
                        else => 0,
                    };
                }
                if (!p.clings) return .done;
            },
            else => {},
        };
        if (s.job) |j| ask(s, j, c) else echo(s, c);
        if (s.job) |j| if (j.alarm.load(.acquire) != 0) return .{ .wait = tick(j, now) };
        return if (p.greedy) .again else .{ .wait = if (p.late) now -| 1 else null };
    }

    pub fn gone(p: *Peer, s: *Conn) void {
        _ = p.gone_count.fetchAdd(1, .monotonic);
        if (p.gone_trap) |f| f(p);
        if (s.job) |j| if (j.state.load(.monotonic) != .wrong) j.state.store(.over, .release);
    }

    pub fn unopened(p: *Peer, arg: ?*anyopaque) void {
        std.debug.assert(arg == null or arg.? == @as(*anyopaque, p));
        _ = p.unopened_count.fetchAdd(1, .release);
    }

    pub fn idle(p: *Peer) bool {
        _ = p.asked.fetchAdd(1, .release);
        return !p.busy.load(.acquire);
    }

    /// When it wants its next turn.
    fn tick(j: *Job, now: quic.Instant) quic.Instant {
        const alarm = j.alarm.load(.acquire);
        if (alarm != j.alarm_seen) {
            j.alarm_seen = alarm;
            j.due = now + alarm;
        } else if (now >= j.due) {
            _ = j.rang.fetchAdd(1, .release);
            j.due = now + alarm;
        }
        return j.due;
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
        if (c.state == .handshaking and !c.earlyData() or c.isOver()) return;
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
        j.seen.store(j.want.load(.acquire), .release);
        if (j.session) |x| if (x.ticket_len == 0) return;
        if (j.state.load(.monotonic) == .settled and (!j.stay or j.leave.load(.acquire))) c.close(0, "done");
    }
};

/// What the workers of a server share so that a client may come back to any of them.
pub const Sessions = struct {
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    strikes: tlsresume.replay.StrikeRegister,
    lock: Io.Mutex = .init,

    /// In place.
    pub fn init(s: *Sessions) !void {
        var secret: [32]u8 = undefined;
        try io.randomSecure(&secret);
        s.* = .{ .ring = .init(), .stek = .{ .ring = &s.ring }, .strikes = .init(testing.allocator, 1024, 3600 * 1000) };
        s.ring.rotate(1, &secret, Io.Clock.real.now(io).toSeconds());
    }

    pub fn deinit(s: *Sessions) void {
        s.strikes.deinit();
    }

    fn milliseconds(_: ?*anyopaque) i64 {
        return Io.Clock.real.now(io).toMilliseconds();
    }

    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const s: *Sessions = @ptrCast(@alignCast(ctx.?));
        s.lock.lockUncancelable(io);
        defer s.lock.unlock(io);
        return s.strikes.checkAndMark(ticket, now_ms) catch false;
    }
};

const early_mode: tlsserver.server.Quic = .{ .transport_parameters = "", .accept_early = config.acceptEarly() };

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

/// The same, and the path of the server's chain is judged where the worker has it judged.
pub const client_tls_elsewhere: tlsclient.quic.Options = .{
    .host = .{ .explicit = "localhost" },
    .ca = .self_signed,
    .alpn_protocols = &.{"echo"},
    .transport_parameters = "",
    .realtime_now = undefined,
    .entropy = undefined,
    .chain_elsewhere = true,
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

/// Until `done(ctx)`; after 20 seconds (`QUICIO_PATIENCE`) the state of the groups is printed, and it is an error.
pub fn until(groups: []const *Group, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !void {
    const began = Io.Clock.awake.now(io);
    const patience = try size("QUICIO_PATIENCE", 20);
    while (!done(ctx)) {
        if (began.durationTo(Io.Clock.awake.now(io)).toSeconds() >= patience) {
            for (groups, 0..) |g, i| for (g.workers) |*w| std.debug.print(
                "group {d} worker {d}: {t}, word {d}, ready {d}, held {d}, blocked {}, live {d}, stop_at {d}, now {d}\n{any}\n",
                .{ i, w.index, w.phase, w.signal.word.load(.monotonic), w.e.ready.first, w.e.held.first, w.e.blocked, w.live, g.shared.stop_at.load(.monotonic), g.now(), w.stats() },
            );
            return error.Stuck;
        }
        try io.sleep(.fromMilliseconds(1), .awake);
    }
}

/// Until no worker has had a turn for a tenth of a second.
pub fn quiet(g: *Group) !void {
    var before: u64 = 0;
    while (true) {
        var turns: u64 = 0;
        for (0..g.workers.len) |i| turns += g.stats(i).turns;
        if (turns == before) return;
        before = turns;
        try io.sleep(.fromMilliseconds(100), .awake);
    }
}

pub fn allOver(jobs: []Job) bool {
    for (jobs) |*j| switch (j.state.load(.acquire)) {
        .over, .wrong, .refused => {},
        else => return false,
    };
    return true;
}

/// A group of servers and a group of clients, a worker each if nothing else is said. Clients have ports
/// of their own, so that their connections come to different workers.
pub const Pair = struct {
    apps: [most * 2]Peer = undefined,
    server: Group = undefined,
    client: Group = undefined,
    clients: usize = 1,

    pub const most = 16;

    pub const Shape = struct {
        address: quic.Address = any4,
        client_address: ?quic.Address = null,
        servers: usize = 1,
        clients: usize = 1,
        connections: u32 = 64,
        send_buffer: ?u31 = null,
        batches: bool = true,
        steering: @FieldType(root.Options, "steering") = .auto,
        handed: u16 = 256,
        close_ns: u64 = std.time.ns_per_s,
        /// `Options.icmp` of the clients.
        icmp: bool = false,
        /// `Options.kept_sockets` of the clients.
        kept_sockets: u8 = 0,
        /// `Options.signers` of the servers, what their connections are made with, and a ceiling of this many octets.
        signers: root.Signers = .{},
        server_config: *const quic.connection.Config = &config,
        ceiling: u64 = 0,
        /// The same of the clients.
        client_signers: root.Signers = .{},
        client_ceiling: u64 = 0,
    };

    /// In place. `deinit` after it.
    pub fn init(p: *Pair, o: Shape) !void {
        for (&p.apps) |*a| try a.init();
        p.clients = o.clients;
        var options: root.Options = .{
            .address = o.address,
            .endpoint = endpoint(true),
            .send_buffer = o.send_buffer,
            .gso = o.batches,
            .gro = o.batches,
            .steering = o.steering,
            .handed = o.handed,
            .receive_slots = 4,
            .close_ns = o.close_ns,
            .close_code = 7,
        };
        options.endpoint.max_connections = o.connections;
        options.endpoint.connection = o.server_config;
        if (o.ceiling != 0) options.endpoint.ceiling = .{ .octets = o.ceiling };
        options.signers = o.signers;
        try make(&p.server, testing.allocator, p.apps[0..o.servers], options);
        errdefer p.server.deinit();
        options.signers = o.client_signers;
        options.address = o.client_address orelse o.address;
        options.endpoint = endpoint(false);
        options.endpoint.ceiling = if (o.client_ceiling != 0) .{ .octets = o.client_ceiling } else null;
        // One that is over keeps its place here for a while, and the next must not be refused for it.
        options.endpoint.max_connections = @max(64, o.connections);
        options.shared_port = o.clients == 1;
        options.receive_slots = 1;
        options.close_code = 8;
        options.icmp = o.icmp;
        options.kept_sockets = o.kept_sockets;
        try make(&p.client, testing.allocator, p.apps[most..][0..o.clients], options);
    }

    pub fn deinit(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
    }

    pub fn start(p: *Pair) !void {
        try p.server.start();
        try p.client.start();
    }

    /// The jobs go to the clients in turn.
    pub fn begin(p: *Pair, jobs: []Job) !void {
        for (jobs, 0..) |*j, i| try testing.expect(p.client.post(i % p.clients, &j.task));
    }

    pub fn wait(p: *Pair, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !void {
        return until(&.{ &p.server, &p.client }, ctx, done);
    }

    /// To the end, and all that was sent came back.
    pub fn run(p: *Pair, jobs: []Job) !void {
        try p.begin(jobs);
        try p.wait(jobs, allOver);
        for (jobs) |*j| {
            try testing.expectEqual(Job.State.over, j.state.load(.acquire));
            try testing.expectEqual(j.octets, j.back);
        }
    }

    /// Of all workers of the servers.
    pub fn sum(p: *const Pair, comptime name: []const u8) u64 {
        var n: u64 = 0;
        for (0..p.server.workers.len) |i| n += @field(p.server.stats(i), name);
        return n;
    }

    pub fn opened(p: *const Pair, worker: usize) u32 {
        return p.apps[worker].opened.load(.acquire);
    }

    pub fn goneAt(p: *const Pair, worker: usize) u32 {
        return p.apps[worker].gone_count.load(.acquire);
    }
};

/// A thread with one loop that drives all workers of a group in turn, as somebody would who has other things to
/// do as well. Its waits have no other end than those the workers name.
pub const Loop = struct {
    group: *Group,
    how: How,
    /// It gives up its workers after so many rounds.
    rounds: usize = std.math.maxInt(usize),
    waits: std.atomic.Value(u32) = .init(0),
    ended: std.atomic.Value(bool) = .init(false),
    err: ?root.RunError = null,

    pub const How = enum {
        poll,
        /// Its descriptors stay in one epoll instance, by level.
        epoll,
        /// It never waits.
        busy,
    };
    const most = 4;

    pub fn main(l: *Loop) void {
        defer l.ended.store(true, .release);
        l.drive() catch |err| {
            l.err = err;
        };
    }

    pub fn over(l: *Loop) bool {
        return l.ended.load(.acquire);
    }

    fn drive(l: *Loop) root.RunError!void {
        const n = l.group.workers.len;
        const ep: linux.fd_t = @intCast(linux.epoll_create1(linux.EPOLL.CLOEXEC));
        defer _ = linux.close(ep);
        var watched: [most * 2]linux.pollfd = @splat(.{ .fd = -1, .events = 0, .revents = 0 });
        var left: [most]bool = @splat(false);
        for (0..l.rounds) |_| {
            var fds: [most * 2]linux.pollfd = @splat(.{ .fd = -1, .events = 0, .revents = 0 });
            var before: ?quic.Instant = null;
            var again = false;
            var some = false;
            for (0..n) |i| if (!left[i]) switch (try l.group.turn(i)) {
                .again => {
                    again = true;
                    some = true;
                },
                .wait => |w| {
                    some = true;
                    fds[i * 2 ..][0..2].* = w.fds;
                    if (w.until) |t| before = @min(before orelse t, t);
                },
                .left => left[i] = true,
            };
            if (!some) return;
            if (again or l.how == .busy) continue;
            _ = l.waits.fetchAdd(1, .release);
            const ms: i32 = if (before) |t| @intCast(@min(std.math.maxInt(i32), (t -| l.group.now() + std.time.ns_per_ms - 1) / std.time.ns_per_ms)) else -1;
            if (l.how == .poll) {
                _ = linux.poll(&fds, fds.len, ms);
                continue;
            }
            for (&watched, &fds) |*old, new| {
                if (old.fd == new.fd and old.events == new.events) continue;
                var e: linux.epoll_event = .{ .events = @intCast(new.events), .data = .{ .u64 = 0 } };
                if (old.fd != -1) _ = linux.epoll_ctl(ep, linux.EPOLL.CTL_DEL, old.fd, null);
                if (new.fd != -1) std.debug.assert(linux.errno(linux.epoll_ctl(ep, linux.EPOLL.CTL_ADD, new.fd, &e)) == .SUCCESS);
                old.* = new;
            }
            var events: [1]linux.epoll_event = undefined;
            _ = linux.epoll_wait(ep, &events, 1, ms);
        }
    }
};

/// How many descriptors of this process are open.
pub fn descriptors() usize {
    var n: usize = 0;
    for (0..1024) |fd| n += @intFromBool(linux.errno(linux.fcntl(@intCast(fd), linux.F.GETFD, 0)) == .SUCCESS);
    return n;
}

/// Skips where a user-mode emulator stands before the kernel: it has no filter for a group of sockets.
/// Known by another option it lacks and every kernel has, so that a defect here is no skip.
pub fn needSteering() error{SkipZigTest}!void {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const on: u32 = 1;
    const set = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RXQ_OVFL, std.mem.asBytes(&on), 4);
    if (linux.errno(set) == .NOPROTOOPT) return testkit.skip("a user-mode emulator lacks reuseport BPF", .{});
}

/// A size from the environment, for runs longer than a test's.
pub fn size(comptime name: []const u8, default: u64) !u64 {
    return std.fmt.parseInt(u64, testkit.getEnv(name) orelse return default, 10);
}
