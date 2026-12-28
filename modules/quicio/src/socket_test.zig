// SPDX-License-Identifier: MIT

//! Sockets of the caller's, datagrams that are not QUIC, and calls that must not end the program.

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;
const quic = @import("quic");
const udpio = @import("udpio");
const testkit = @import("testkit");
const root = @import("root.zig");
const app = @import("test_app.zig");
const Group = app.Group;
const Peer = app.Peer;
const Job = app.Job;
const io = app.io;

/// A UDP socket on 127.0.0.1 as a caller of `initSockets` might have made it; `port` 0: any.
fn socket(port: u16, reuse: bool) !linux.fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return testkit.loopbackSkip("no socket here", .{});
    const fd: linux.fd_t = @intCast(rc);
    errdefer close(fd);
    const on: u32 = 1;
    if (reuse) _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.REUSEPORT, std.mem.asBytes(&on), 4);
    var name: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(fd, @ptrCast(&name), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return testkit.loopbackSkip("no such loopback here", .{});
    return fd;
}

/// Two on one address by `SO_REUSEADDR`.
fn reused(port: u16) ![2]linux.fd_t {
    var fds: [2]linux.fd_t = undefined;
    var name: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    for (&fds, 0..) |*fd, i| {
        fd.* = @intCast(linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0));
        const on: u32 = 1;
        _ = linux.setsockopt(fd.*, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&on), 4);
        if (linux.errno(linux.bind(fd.*, @ptrCast(&name), @sizeOf(linux.sockaddr.in))) != .SUCCESS) {
            for (fds[0 .. i + 1]) |x| close(x);
            return testkit.loopbackSkip("no such loopback here", .{});
        }
        name.port = std.mem.nativeToBig(u16, portOf(fd.*));
    }
    return fds;
}

fn close(fd: linux.fd_t) void {
    _ = linux.close(fd);
}

fn isOpen(fd: linux.fd_t) bool {
    return linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .SUCCESS;
}

fn portOf(fd: linux.fd_t) u16 {
    var name: linux.sockaddr.in = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    _ = linux.getsockname(fd, @ptrCast(&name), &len);
    return std.mem.bigToNative(u16, name.port);
}

fn serverOptions() root.Options {
    return .{ .endpoint = app.endpoint(true), .close_ns = 0 };
}

fn clientOf(g: *Group, peer: *Peer) !void {
    try app.make(g, testing.allocator, peer[0..1], .{ .address = app.any4, .endpoint = app.endpoint(false), .close_ns = 0 });
}

/// Each job's octets go to the server and come back.
fn transfer(server: *Group, client: *Group, jobs: []Job) !void {
    for (jobs) |*j| try testing.expect(client.post(0, &j.task));
    try app.until(&.{ server, client }, jobs, app.allOver);
    for (jobs) |*j| {
        try testing.expectEqual(Job.State.over, j.state.load(.acquire));
        try testing.expectEqual(j.octets, j.back);
    }
}

test "a socket of the caller's: served on, and left open for the caller" {
    const fd = try socket(0, false);
    defer close(fd);
    var peers: [2]Peer = undefined;
    for (&peers) |*p| try p.init();
    var server: Group = undefined;
    try server.initSockets(testing.allocator, io, peers[0..1], &.{fd}, serverOptions());
    var client: Group = undefined;
    {
        errdefer server.deinit();
        try testing.expectEqual(portOf(fd), server.address().getPort());
        try clientOf(&client, &peers[1]);
    }
    {
        defer server.deinit();
        defer client.deinit();
        try server.start();
        try client.start();
        var jobs = [_]Job{.{ .remote = server.address(), .octets = 100_000 }};
        try transfer(&server, &client, &jobs);
    }
    try testing.expect(isOpen(fd));
}

test "sockets of the caller's, one for each worker of a port" {
    try app.needSteering();
    const first = try socket(0, true);
    defer close(first);
    const second = try socket(portOf(first), true);
    defer close(second);
    var peers: [3]Peer = undefined;
    for (&peers) |*p| try p.init();
    var server: Group = undefined;
    try server.initSockets(testing.allocator, io, peers[0..2], &.{ first, second }, serverOptions());
    defer server.deinit();
    var client: Group = undefined;
    try clientOf(&client, &peers[2]);
    defer client.deinit();
    try server.start();
    try client.start();
    var jobs: [16]Job = undefined;
    for (&jobs) |*j| j.* = .{ .remote = server.address(), .octets = 4000 };
    try transfer(&server, &client, &jobs);
    try testing.expectEqual(@as(u64, 16), server.stats(0).accepted + server.stats(1).accepted);
}

test "sockets that cannot be served on are refused, and left open" {
    var peers: [2]Peer = undefined;
    for (&peers) |*p| try p.init();
    var g: Group = undefined;
    const one = try socket(0, false);
    defer close(one);
    const other = try socket(0, false);
    defer close(other);
    const shared = try socket(0, true);
    defer close(shared);
    // Without `SO_REUSEPORT` two cannot have one address, so one of them is bound again here.
    const again = linux.dup(shared);
    const twin: linux.fd_t = @intCast(again);
    defer close(twin);
    const tcp: linux.fd_t = @intCast(linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0));
    defer close(tcp);

    const gpa = testing.allocator;
    const o = serverOptions();
    try testing.expectError(error.NotUdpSocket, g.initSockets(gpa, io, peers[0..1], &.{tcp}, o));
    try testing.expectError(error.NotUdpSocket, g.initSockets(gpa, io, peers[0..2], &.{ one, -1 }, o));
    // As many sockets as Apps.
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..2], &.{one}, o));
    // The same socket twice, under two descriptors.
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..2], &.{ shared, twin }, o));
    // Two ports for a group that shares one, also if either could be shared.
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..2], &.{ one, other }, o));
    const elsewhere = try socket(0, true);
    defer close(elsewhere);
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..2], &.{ shared, elsewhere }, o));
    // One port for a group in which each has its own.
    const same = try socket(portOf(shared), true);
    defer close(same);
    var apart = o;
    apart.shared_port = false;
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..2], &.{ shared, same }, apart));
    // One port by an option that does not share it among them: the last one bound gets everything.
    const last = try reused(0);
    defer close(last[0]);
    defer close(last[1]);
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..2], &last, o));
    var bad = o;
    bad.address = app.any4;
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..1], &.{one}, bad));
    bad = o;
    bad.ip6_only = true;
    try testing.expectError(error.InvalidConfig, g.initSockets(gpa, io, peers[0..1], &.{one}, bad));
    // And `init` wants an address.
    try testing.expectError(error.InvalidConfig, g.init(gpa, io, peers[0..1], o));
    for ([_]linux.fd_t{ one, other, shared, twin, tcp }) |fd| try testing.expect(isOpen(fd));

    // Ports of their own are right for a group that does not share one.
    bad = o;
    bad.shared_port = false;
    bad.endpoint = app.endpoint(false);
    try g.initSockets(gpa, io, peers[0..2], &.{ one, other }, bad);
    g.deinit();
    try testing.expect(isOpen(one) and isOpen(other));
}

/// `Peer` with a hook for what is not QUIC: it answers each datagram with "re:" and the datagram.
const Other = struct {
    peer: Peer,
    seen: std.atomic.Value(u32) = .init(0),
    octets: std.atomic.Value(u64) = .init(0),
    /// What `sendNonQuic` said last.
    failed: ?root.SendError = null,
    greasing_accept: bool = false,
    /// Moves its worker before it answers, once.
    moves: ?root.Move = null,
    /// What it holds for its connections.
    held: quic.endpoint.Ceiling.Shared = .{},

    pub const Conn = Peer.Conn;
    const Server = root.Group(Other);
    const plain: quic.connection.Config = .{ .grease = false };

    fn options() root.Options {
        var o = serverOptions();
        o.address = app.any4;
        o.endpoint.connection = &plain;
        return o;
    }

    pub fn incoming(a: *Other, in: *const quic.endpoint.Incoming) root.Decision {
        var d = a.peer.incoming(in);
        if (a.greasing_accept and d == .accept) d.accept.config = &app.config;
        return d;
    }

    pub fn open(a: *Other, s: *Conn, c: *quic.Connection, l: *root.Link, arg: ?*anyopaque) error{NoRoom}!void {
        return a.peer.open(s, c, l, arg);
    }

    pub fn drive(a: *Other, s: *Conn, c: *quic.Connection, now: quic.Instant) root.Turn {
        return a.peer.drive(s, c, now);
    }

    pub fn gone(a: *Other, s: *Conn) void {
        a.peer.gone(s);
    }

    pub fn unopened(a: *Other, _: ?*anyopaque) void {
        _ = a.peer.unopened_count.fetchAdd(1, .release);
    }

    pub fn ceiling(a: *Other) *quic.endpoint.Ceiling.Shared {
        return &a.held;
    }

    pub fn nonQuic(a: *Other, w: *Server.Worker, d: *const root.NonQuic) void {
        if (a.moves) |to| {
            a.moves = null;
            _ = w.move(to) catch unreachable;
        }
        _ = a.octets.fetchAdd(d.data.len, .monotonic);
        var buf: [256]u8 = undefined;
        const answer = std.mem.print(&buf, "re:{s}", .{d.data[0..@min(d.data.len, 200)]}) catch unreachable;
        w.sendNonQuic(d.remote, d.local, answer) catch |err| {
            a.failed = err;
        };
        _ = a.seen.fetchAdd(1, .release);
    }
};

fn udp() !udpio.Socket {
    return udpio.Socket.bind(io, app.any4, .{}) catch testkit.loopbackSkip("no loopback here", .{});
}

/// The next datagram, within five seconds.
fn next(s: *udpio.Socket, buffer: []u8) ![]u8 {
    var datagrams: [1]udpio.Datagram = undefined;
    var controls: [1]udpio.Batch.Control = undefined;
    const got = try s.receive(io, .init(&datagrams, &controls, buffer), .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    return got[0].data;
}

const Reached = struct { a: *std.atomic.Value(u32), n: u32 };

fn reached(ctx: Reached) bool {
    return ctx.a.load(.acquire) >= ctx.n;
}

test "what is not QUIC goes to the App, which answers from the port, and QUIC goes on" {
    var other: Other = .{ .peer = undefined };
    try other.peer.init();
    var server: Other.Server = undefined;
    server.init(testing.allocator, io, (&other)[0..1], Other.options()) catch |err| return switch (err) {
        error.AddressUnavailable, error.AddressFamilyUnsupported => testkit.loopbackSkip("no loopback here", .{}),
        else => err,
    };
    defer server.deinit();
    var peer: Peer = undefined;
    try peer.init();
    var client: Group = undefined;
    try clientOf(&client, &peer);
    defer client.deinit();
    var sock = try udp();
    defer sock.close(io);
    try server.start();
    try client.start();
    const to = server.address();
    var buffer: [2048]u8 = undefined;

    // STUN, DTLS and RTP by their first octet; what is QUIC's, or looks like its Version Negotiation, is not
    // handed over, nor is an empty datagram.
    const not_ours = [_][]const u8{ "\x40quic", "\xc0\x00\x00\x00\x01quic", "\x80\x00\x00\x00\x00vn", "" };
    for (not_ours) |x| try sock.send(io, .{ .to = &to, .data = x });
    const theirs = [_][]const u8{ "\x00\x01stun", "\x17dtls", "\x80\x60rtp!", "\x3f" };
    for (theirs) |x| {
        try sock.send(io, .{ .to = &to, .data = x });
        const back = try next(&sock, &buffer);
        try testing.expectEqualStrings("re:", back[0..3]);
        try testing.expectEqualStrings(x, back[3..]);
    }
    // The answer is here before the App has counted.
    try app.until(&.{}, Reached{ .a = &other.seen, .n = theirs.len }, reached);
    try testing.expectEqual(@as(u32, theirs.len), other.seen.load(.acquire));
    try testing.expectEqual(@as(u64, theirs.len), server.stats(0).non_quic);

    // A run of datagrams from one flow, which the kernel coalesces on loopback: each is judged by itself.
    const before = other.octets.load(.monotonic);
    var run: [500]u8 = @splat(0x40);
    for ([_]usize{ 0, 200 }) |at| run[at] = 0x01;
    run[400] = 0x02;
    try sock.send(io, .{ .to = &to, .data = &run, .segment_size = 100 });
    try app.until(&.{}, Reached{ .a = &other.seen, .n = theirs.len + 3 }, reached);
    for (0..3) |_| _ = try next(&sock, &buffer);
    try testing.expectEqual(before + 300, other.octets.load(.monotonic));
    try testing.expectEqual(@as(?root.SendError, null), other.failed);

    var jobs = [_]Job{.{ .remote = server.address(), .octets = 50_000 }};
    for (&jobs) |*j| try testing.expect(client.post(0, &j.task));
    try app.until(&.{&client}, @as([]Job, &jobs), app.allOver);
    try testing.expectEqual(jobs[0].octets, jobs[0].back);
    try testing.expectEqual(@as(u32, theirs.len + 3), other.seen.load(.acquire));
}

const Sends = struct {
    task: Other.Server.Task = .{ .func = run },
    to: quic.Address,
    got: [4]?root.SendError = @splat(null),
    done: std.atomic.Value(u32) = .init(0),

    fn run(t: *Other.Server.Task, w: *Other.Server.Worker) void {
        const s: *Sends = @fieldParentPtr("task", t);
        const six: quic.Address = .{ .ip6 = .loopback(9) };
        var zero = s.to;
        zero.setPort(0);
        var big: [70_000]u8 = @splat(0);
        const calls = [_]root.SendError!void{
            w.sendNonQuic(six, null, "x"),
            w.sendNonQuic(zero, null, "x"),
            w.sendNonQuic(s.to, null, &big),
            w.sendNonQuic(s.to, null, "unasked"),
        };
        for (calls, &s.got) |r, *got| r catch |err| {
            got.* = err;
        };
        s.done.store(1, .release);
    }
};

test "sendNonQuic from a task: what cannot be sent is an error" {
    var other: Other = .{ .peer = undefined };
    try other.peer.init();
    var server: Other.Server = undefined;
    server.init(testing.allocator, io, (&other)[0..1], Other.options()) catch |err| return switch (err) {
        error.AddressUnavailable, error.AddressFamilyUnsupported => testkit.loopbackSkip("no loopback here", .{}),
        else => err,
    };
    defer server.deinit();
    var sock = try udp();
    defer sock.close(io);
    try server.start();
    var sends: Sends = .{ .to = sock.address() };
    try testing.expect(server.post(0, &sends.task));
    try app.until(&.{}, Reached{ .a = &sends.done, .n = 1 }, reached);
    try testing.expectEqual(@as(?root.SendError, error.AddressFamilyUnsupported), sends.got[0]);
    try testing.expectEqual(@as(?root.SendError, error.Rejected), sends.got[1]);
    try testing.expectEqual(@as(?root.SendError, error.MessageOversize), sends.got[2]);
    try testing.expectEqual(@as(?root.SendError, null), sends.got[3]);
    var buffer: [2048]u8 = undefined;
    try testing.expectEqualStrings("unasked", try next(&sock, &buffer));
}

test "with nonQuic nobody may clear the fixed bit: a configuration that says so is refused" {
    var other: Other = .{ .peer = undefined, .greasing_accept = true };
    try other.peer.init();
    var server: Other.Server = undefined;
    var o = Other.options();
    o.endpoint.connection = &app.config;
    try testing.expectError(error.InvalidConfig, server.init(testing.allocator, io, (&other)[0..1], o));

    server.init(testing.allocator, io, (&other)[0..1], Other.options()) catch |err| return switch (err) {
        error.AddressUnavailable, error.AddressFamilyUnsupported => testkit.loopbackSkip("no loopback here", .{}),
        else => err,
    };
    defer server.deinit();
    var peer: Peer = undefined;
    try peer.init();
    var client: Group = undefined;
    try clientOf(&client, &peer);
    defer client.deinit();
    try server.start();
    try client.start();
    // What `Accept.config` names.
    var job: Job = .{ .remote = server.address(), .octets = 10 };
    try testing.expect(client.post(0, &job.task));
    try app.until(&.{&client}, Reached{ .a = &other.peer.unopened_count, .n = 1 }, reached);
    // Each datagram of the first flight asks anew, and each is refused.
    try testing.expect(server.stats(0).invalid_config >= 1);
    try testing.expectEqual(@as(u64, 0), server.stats(0).accepted);

    // What `Connect.config` names, at a group of our own App.
    var caller: Other = .{ .peer = undefined };
    try caller.peer.init();
    var out: Other.Server = undefined;
    o = Other.options();
    o.endpoint = app.endpoint(false);
    o.endpoint.connection = &Other.plain;
    try out.init(testing.allocator, io, (&caller)[0..1], o);
    defer out.deinit();
    try testing.expectError(error.InvalidConfig, out.workers[0].connect(.{ .remote = server.address(), .tls = &app.client_tls, .config = &app.config }, null));
}

test "a loop that has begun cannot be joined by threads" {
    var peer: Peer = undefined;
    try peer.init();
    var g: Group = undefined;
    try app.make(&g, testing.allocator, (&peer)[0..1], serverOptions2());
    defer g.deinit();
    _ = try g.turn(0);
    try testing.expectError(error.AlreadyStarted, g.start());
}

fn serverOptions2() root.Options {
    var o = serverOptions();
    o.address = app.any4;
    return o;
}

/// A server and a client that have carried one transfer and stopped.
const Spent = struct {
    peers: [2]Peer = undefined,
    server: Group = undefined,
    client: Group = undefined,

    fn init(x: *Spent) !void {
        for (&x.peers) |*p| try p.init();
        try app.make(&x.server, testing.allocator, x.peers[0..1], serverOptions2());
        errdefer x.server.deinit();
        try clientOf(&x.client, &x.peers[1]);
        errdefer x.client.deinit();
        try x.server.start();
        try x.client.start();
        var jobs = [_]Job{.{ .remote = x.server.address(), .octets = 100 }};
        try transfer(&x.server, &x.client, &jobs);
        x.client.stop(.{});
        try x.client.wait();
        x.server.stop(.{});
        try x.server.wait();
    }

    fn deinit(x: *Spent) void {
        x.client.deinit();
        x.server.deinit();
    }
};

test "after a worker has left, its endpoint's counts are those of the end" {
    var x: Spent = .{};
    try x.init();
    defer x.deinit();
    try testing.expectEqual(@as(u64, 1), x.server.workers[0].endpointStats().accepted);
}

test "after a worker has left, connect and move say Closing, also if nobody had said stop" {
    var x: Spent = .{};
    try x.init();
    defer x.deinit();
    // As after `end` of a worker alone: nothing but the phase speaks.
    x.client.shared.stop_at.store(std.math.maxInt(u64), .release);
    try testing.expectError(error.Closing, x.client.workers[0].connect(.{ .remote = x.server.address(), .tls = &app.client_tls }, null));
    try testing.expectError(error.Closing, x.client.workers[0].move(.{ .address = app.any4 }));
}

test "waking through no Link does nothing" {
    root.Link.wakeOpaque(null);
}

test "a configuration too large to be is refused before anything is allocated for it" {
    var peer: Peer = undefined;
    try peer.init();
    var memory: [1 << 16]u8 = undefined;
    var arena: std.heap.BufferFirstAllocator = .init(&memory, testing.failing_allocator);
    var o = serverOptions2();
    o.endpoint.max_connections = std.math.maxInt(u32);
    var g: Group = undefined;
    try testing.expectError(error.InvalidConfig, g.init(arena.allocator(), io, (&peer)[0..1], o));
}

/// RFC 9443 section 2, by the first octet, and Version Negotiation (RFC 8999) apart. It is the one place where
/// this module reads a datagram.
fn nonQuicHarness(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var bytes: [32]u8 = undefined;
    const d = bytes[0..src.slice(&bytes)];
    const want = d.len != 0 and switch (d[0]) {
        0x00...0x3f => true,
        0x40...0x7f, 0xc0...0xff => false,
        0x80...0xbf => d.len < 5 or std.mem.readInt(u32, d[1..5], .big) != 0,
    };
    try testing.expectEqual(want, @import("worker.zig").isNonQuic(d));
    if (want) testkit.fuzz.driver.hit("other") else testkit.fuzz.driver.hit("quic");
}

fn fuzzNonQuic(_: void, smith: *testing.Smith) !void {
    try nonQuicHarness(testing.Smith, smith, testing.allocator);
}

test "fuzz: what is not QUIC, for any octets" {
    try testing.fuzz({}, fuzzNonQuic, .{});
}

test "fuzz driver: QUICIO_FUZZ" {
    try testkit.fuzz.driver.run(nonQuicHarness, .{ .prefix = "QUICIO_FUZZ", .name = "quicio-nonquic" });
}

// Groups of one worker each on one port, as processes that share it by SO_REUSEPORT: none of them owns the
// group, so none may attach its filter. With the filter, about 7 in 256 connections would lose their packets.
test "a single worker on an adopted socket leaves the port's filter alone" {
    try app.needSteering();
    const k = 8;
    var fds: [k]linux.fd_t = undefined;
    var bound: usize = 0;
    defer for (fds[0..bound]) |fd| close(fd);
    for (&fds, 0..) |*fd, i| {
        fd.* = try socket(if (i == 0) 0 else portOf(fds[0]), true);
        bound += 1;
    }
    var servers: [k]Peer = undefined;
    for (&servers) |*p| try p.init();
    var clients: [4]Peer = undefined;
    for (&clients) |*p| try p.init();
    var o = serverOptions();
    o.endpoint.max_connections = 64;
    var groups: [k]Group = undefined;
    var made: usize = 0;
    defer for (groups[0..made]) |*g| g.deinit();
    for (&groups, 0..) |*g, i| {
        try g.initSockets(testing.allocator, io, servers[i..][0..1], fds[i..][0..1], o);
        made += 1;
        try testing.expect(!g.steered());
    }
    var client: Group = undefined;
    try app.make(&client, testing.allocator, &clients, .{ .address = app.any4, .endpoint = app.endpoint(false), .shared_port = false, .receive_slots = 1, .close_ns = 0 });
    defer client.deinit();
    for (&groups) |*g| try g.start();
    try client.start();
    var jobs: [32]Job = undefined;
    for (&jobs, 0..) |*j, i| {
        // More than one batch of the handshake carries.
        j.* = .{ .remote = groups[0].address(), .octets = 40_000 };
        try testing.expect(client.post(i % clients.len, &j.task));
    }
    var all: [k + 1]*Group = undefined;
    for (&groups, all[0..k]) |*g, *p| p.* = g;
    all[k] = &client;
    try app.until(&all, @as([]Job, &jobs), app.allOver);
    for (&jobs) |*j| try testing.expectEqual(j.octets, j.back);
}

test "what arrives in a worker's last turn is in its figures" {
    var peers: [2]Peer = undefined;
    for (&peers) |*p| try p.init();
    var server: Group = undefined;
    try app.make(&server, testing.allocator, peers[0..1], serverOptions2());
    defer server.deinit();
    var job: Job = .{ .remote = server.address(), .octets = 4000 };
    var client: Group = undefined;
    try clientOf(&client, &peers[1]);
    defer client.deinit();
    try client.start();
    try testing.expect(client.post(0, &job.task));
    while (server.stats(0).packets_sent == 0) {
        _ = try server.turn(0);
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    // The client's answer to the handshake comes, and nobody looks.
    try io.sleep(.fromMilliseconds(200), .awake);
    const before = server.stats(0);
    server.stop(.{});
    while (try server.turn(0) != .left) {}
    const after = server.stats(0);
    try testing.expect(after.messages > before.messages);
    try testing.expect(after.packets_received > before.packets_received);
}

// ── answers of a worker that has moved ──────────────────────────────────────

test "a mixed worker that has moved to a wildcard answers from the port it was asked at" {
    var other: Other = .{ .peer = undefined };
    try other.peer.init();
    var g: Other.Server = undefined;
    g.init(testing.allocator, io, (&other)[0..1], Other.options()) catch |err| return switch (err) {
        error.AddressUnavailable, error.AddressFamilyUnsupported => testkit.loopbackSkip("no loopback here", .{}),
        else => err,
    };
    defer g.deinit();
    _ = try g.workers[0].move(.{ .address = null });
    const new = g.workers[0].socket.address().getPort();
    var sock = try udp();
    defer sock.close(io);
    try sock.send(io, .{ .to = &.{ .ip4 = .loopback(new) }, .data = "\x00\x01stun" });
    for (0..2000) |_| {
        _ = try g.turn(0);
        if (other.seen.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    var datagrams: [1]udpio.Datagram = undefined;
    var controls: [1]udpio.Batch.Control = undefined;
    var buffer: [2048]u8 = undefined;
    const got = try sock.receive(io, .init(&datagrams, &controls, &buffer), .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    try testing.expectEqual(new, got[0].from.getPort());

    // And an answer of the endpoint's own: Version Negotiation.
    var unknown: [1200]u8 = @splat(0);
    unknown[0..15].* = .{ 0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0 };
    try sock.send(io, .{ .to = &.{ .ip4 = .loopback(new) }, .data = &unknown });
    for (0..2000) |_| {
        _ = try g.turn(0);
        if (g.stats(0).sends != 0) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    for (0..10) |_| _ = try g.turn(0);
    const reply = try sock.receive(io, .init(&datagrams, &controls, &buffer), .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
    try testing.expectEqual(new, reply[0].from.getPort());
}

/// `g`'s answer to a datagram that is not QUIC, sent to `to`: where it comes from, or null.
fn asked(g: *Other.Server, to: quic.Address) !?quic.Address {
    var tx = udpio.Socket.bind(io, if (to == .ip4) .{ .ip4 = .unspecified(0) } else .{ .ip6 = .unspecified(0) }, .{}) catch return testkit.loopbackSkip("no loopback here", .{});
    defer tx.close(io);
    try tx.send(io, .{ .to = &to, .data = "\x00\x01stun" });
    var datagrams: [1]udpio.Datagram = undefined;
    var controls: [1]udpio.Batch.Control = undefined;
    var buffer: [2048]u8 = undefined;
    for (0..500) |_| {
        _ = try g.turn(0);
        const got = try tx.tryReceive(.init(&datagrams, &controls, &buffer));
        if (got.len != 0) return got[0].from;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    return null;
}

test "an answer to what is not QUIC leaves from the address and port that were asked, wherever the worker has moved" {
    const Address = quic.Address;
    const second: Address = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 2 }, .port = 0 } };
    const six: Address = .{ .ip6 = .loopback(0) };
    const every4: Address = .{ .ip4 = .unspecified(0) };
    const every6: Address = .{ .ip6 = .unspecified(0) };
    const mapped4: Address = .{ .ip6 = .fromAny(every4) };
    const Case = struct {
        name: []const u8,
        takes: bool = true,
        at: Address,
        to: ?root.Move = null,
        /// A connection that stays on the socket before, and so keeps it.
        stays: bool = false,
        /// Where the socket in use is asked, and the one before.
        ask: Address = second,
        ask_before: ?Address = null,
    };
    for ([_]Case{
        .{ .name = "a wildcard", .at = every4 },
        .{ .name = "a server's wildcards", .at = every4, .to = .{ .address = null }, .ask_before = second },
        .{ .name = "a client's wildcard", .takes = false, .at = every4, .to = .{ .address = null } },
        .{ .name = "a client's two wildcards", .takes = false, .at = every4, .to = .{ .address = null }, .stays = true, .ask_before = second },
        .{ .name = "every IPv4 address, on IPv6", .at = mapped4 },
        .{ .name = "from every address to every IPv4 address", .at = every6, .to = .{ .address = every4 }, .ask_before = second },
        .{ .name = "from IPv4 to IPv6", .at = app.any4, .to = .{ .address = six }, .ask = six, .ask_before = app.any4 },
        .{ .name = "from one address to a wildcard", .at = app.any4, .to = .{ .address = every4 }, .ask_before = app.any4 },
        .{ .name = "from a wildcard to one address", .at = every4, .to = .{ .address = app.any4 }, .ask = app.any4, .ask_before = second },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c.name});
        var other: Other = .{ .peer = undefined };
        try other.peer.init();
        var o = Other.options();
        o.address = c.at;
        o.endpoint.server = c.takes;
        var g: Other.Server = undefined;
        g.init(testing.allocator, io, (&other)[0..1], o) catch |err| return switch (err) {
            error.AddressUnavailable, error.AddressFamilyUnsupported => testkit.loopbackSkip("no such loopback here", .{}),
            else => err,
        };
        defer g.deinit();
        const w = &g.workers[0];
        var silent = try udp();
        defer silent.close(io);
        if (c.stays) try w.connect(.{ .remote = silent.address(), .tls = &app.client_tls, .config = &Other.plain }, null);
        const before = w.socket.address().getPort();
        if (c.to) |to| _ = try w.move(to);
        try testing.expectEqual(c.ask_before != null, w.prior != null);
        var to = c.ask;
        to.setPort(w.socket.address().getPort());
        try testing.expectEqual(@as(?Address, to), try asked(&g, to));
        if (c.ask_before) |a| {
            to = a;
            to.setPort(before);
            try testing.expectEqual(@as(?Address, to), try asked(&g, to));
        }
    }
}

test "sendNonQuic that names no address leaves from where the worker is reached" {
    for ([_]bool{ true, false }) |takes| {
        errdefer std.debug.print("takes clients: {}\n", .{takes});
        var other: Other = .{ .peer = undefined };
        try other.peer.init();
        var o = Other.options();
        o.endpoint.server = takes;
        var g: Other.Server = undefined;
        g.init(testing.allocator, io, (&other)[0..1], o) catch |err| return switch (err) {
            error.AddressUnavailable, error.AddressFamilyUnsupported => testkit.loopbackSkip("no loopback here", .{}),
            else => err,
        };
        defer g.deinit();
        const w = &g.workers[0];
        var sock = try udp();
        defer sock.close(io);
        // This one keeps the socket before.
        try w.connect(.{ .remote = sock.address(), .tls = &app.client_tls, .config = &Other.plain }, null);
        _ = try w.move(.{ .address = app.any4 });
        try testing.expect(w.prior != null);
        // Nor does one whose socket has gone: at the peer's port there is none of ours.
        for ([_]?quic.Address{ null, sock.address() }) |from| {
            try w.sendNonQuic(sock.address(), from, "hello");
            var datagrams: [1]udpio.Datagram = undefined;
            var controls: [1]udpio.Batch.Control = undefined;
            var buffer: [2048]u8 = undefined;
            const got = try sock.receive(io, .init(&datagrams, &controls, &buffer), .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
            try testing.expectEqualStrings("hello", got[0].data);
            try testing.expectEqual(w.address().getPort(), got[0].from.getPort());
        }
    }
    // Nor does one that names all of them, whatever the family of the peer.
    for ([_]quic.Address{ .{ .ip4 = .unspecified(0) }, .{ .ip6 = .unspecified(0) } }) |every| {
        errdefer std.debug.print("at {any}\n", .{every});
        var other: Other = .{ .peer = undefined };
        try other.peer.init();
        var o = Other.options();
        o.address = every;
        if (every == .ip6) o.ip6_only = false;
        var g: Other.Server = undefined;
        g.init(testing.allocator, io, (&other)[0..1], o) catch |err| return switch (err) {
            error.AddressUnavailable, error.AddressFamilyUnsupported => testkit.loopbackSkip("no IPv6 here", .{}),
            else => err,
        };
        defer g.deinit();
        var sock = try udp();
        defer sock.close(io);
        var buffer: [2048]u8 = undefined;
        try g.workers[0].sendNonQuic(sock.address(), g.workers[0].address(), "hello");
        try testing.expectEqualStrings("hello", try next(&sock, &buffer));
    }
}

/// Runs of `size` octets each, as the kernel would have given them.
fn arrive(w: *Other.Server.Worker, from: []const quic.Address, data: []u8, size: u16) void {
    for (w.slots[0..from.len], from) |*d, a| d.* = .{ .from = a, .data = data, .meta = .{ .segment_size = size }, .truncated = false, .control_truncated = false };
    w.got = w.slots[0..from.len];
}

test "a run of which one datagram is not QUIC: the App has that one, the endpoint the others" {
    var other: Other = .{ .peer = undefined };
    try other.peer.init();
    var g: Other.Server = undefined;
    try g.init(testing.allocator, io, (&other)[0..1], Other.options());
    defer g.deinit();
    const w = &g.workers[0];
    var sock = try udp();
    defer sock.close(io);
    var data: [2400]u8 = @splat('.');
    data[0..2].* = "\x00\x01".*;
    // A version nobody knows, which is answered.
    data[1200..1215].* = .{ 0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0 };
    arrive(w, &.{sock.address()}, &data, 1200);
    _ = try g.turn(0);
    var buffer: [2048]u8 = undefined;
    try testing.expectEqualStrings("re:\x00\x01.", (try next(&sock, &buffer))[0..6]);
    const versions = try next(&sock, &buffer);
    try testing.expectEqual(@as(u8, 0x80), versions[0] & 0x80);
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, versions[1..5], .big));
    // Nothing can be sent to port 0, so nobody is asked.
    arrive(w, &.{.{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } }}, &data, 1200);
    _ = try g.turn(0);
    try testing.expectEqual(@as(u64, 1), g.stats(0).non_quic);
    try testing.expectEqual(@as(u32, 1), other.seen.load(.acquire));
}

test "an App that moves out of nonQuic: what was received before and not looked at is lost" {
    var other: Other = .{ .peer = undefined, .moves = .{ .address = app.any4 } };
    try other.peer.init();
    var g: Other.Server = undefined;
    try g.init(testing.allocator, io, (&other)[0..1], Other.options());
    defer g.deinit();
    var sock = try udp();
    defer sock.close(io);
    var data = "\x00stun".*;
    const a = sock.address();
    arrive(&g.workers[0], &.{ a, a, a }, &data, 0);
    for (0..3) |_| _ = try g.turn(0);
    try testing.expectEqual(@as(u32, 1), other.seen.load(.acquire));
}

test "what is not QUIC, by its first octets" {
    const isNonQuic = @import("worker.zig").isNonQuic;
    for ([_][]const u8{ "\x00", "\x3f\xff", "\x01\x00\x00\x00\x00", "\x80\x00\x00\x00", "\x80\x00\x00\x00\x01", "\xbf\x01\x00\x00\x00\x00" }) |x| try testing.expect(isNonQuic(x));
    // Version Negotiation, of the least octets it is told by.
    for ([_][]const u8{ "", "\x40", "\xc0\x00\x00\x00\x01", "\x80\x00\x00\x00\x00", "\xbf\x00\x00\x00\x00\x08" }) |x| try testing.expect(!isNonQuic(x));
}

test "a ceiling: what the App holds counts, by its own hook and not by the options" {
    var other: Other = .{ .peer = undefined };
    try other.peer.init();
    var o = Other.options();
    o.endpoint.ceiling = .{ .octets = 1 << 20 };
    var g: Other.Server = undefined;
    try g.init(testing.allocator, io, (&other)[0..1], o);
    other.held.octets.store(300_000, .release);
    _ = try g.turn(0);
    try testing.expect(g.stats(0).memory_held >= 300_000);
    other.held.octets.store(0, .release);
    g.deinit();
    o.endpoint.ceiling.?.shared = &other.held;
    try testing.expectError(error.InvalidConfig, g.init(testing.allocator, io, (&other)[0..1], o));
}

test "a worker with a thread of its own is not driven by anybody else" {
    if (!testkit.child.supported) return testkit.skip("no child here", .{});
    var x: Peer = undefined;
    try x.init();
    var g: Group = undefined;
    try app.make(&g, testing.allocator, (&x)[0..1], serverOptions2());
    defer g.deinit();
    const S = struct {
        fn turns(y: *Group) u8 {
            _ = y.turn(0) catch {};
            return 0;
        }
    };
    try testing.expectEqual(testkit.child.Outcome{ .exited = 0 }, try testkit.child.run(S.turns, .{&g}, .{ .limit_ms = 5000 }));
    try g.start();
    try testing.expect(try testkit.child.run(S.turns, .{&g}, .{ .limit_ms = 5000 }) == .signaled);
}
