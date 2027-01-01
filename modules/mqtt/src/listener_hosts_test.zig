// SPDX-License-Identifier: MIT

//! `TcpServer` against clients that take more than their share, over real sockets: the connections of one address
//! (`max_connections_per_address`), the caller's word at accept (`admission`), and how many sockets are in their
//! TLS handshake at once (`Config.max_connections`, counted at accept).

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const net = std.Io.net;
const mqtt = @import("root.zig");
const testkit = @import("testkit");

fn serveTask(srv: *mqtt.TcpServer) void {
    srv.serve() catch {};
}

/// A listener on the loopback and its `serve`.
const Rig = struct {
    threaded: std.Io.Threaded,
    b: mqtt.Broker,
    srv: mqtt.TcpServer,
    serving: std.Io.Future(void),

    fn io(r: *Rig) std.Io {
        return r.threaded.io();
    }

    /// `r` must not move afterwards. `error.SkipZigTest`: no loopback here.
    fn begin(r: *Rig, config: mqtt.BrokerConfig) !void {
        r.threaded = std.Io.Threaded.init(testing.allocator, .{});
        errdefer r.threaded.deinit();
        r.b = mqtt.Broker.init(testing.allocator, config);
        errdefer r.b.deinit();
        r.srv = mqtt.TcpServer.init(r.io(), &r.b);
        r.srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    }

    fn serve(r: *Rig) !void {
        r.serving = try r.io().concurrent(serveTask, .{&r.srv});
    }

    fn end(r: *Rig) void {
        r.srv.shutdown();
        r.serving.await(r.io());
        r.srv.deinit();
        r.b.deinit();
        r.threaded.deinit();
    }

    fn connect(r: *Rig) !net.Stream {
        return r.srv.boundAddress().connect(r.io(), .{ .mode = .stream });
    }

    /// A connection whose source address is `source` (any 127.x.y.z is the loopback's).
    fn connectFrom(r: *Rig, source: [4]u8) !net.Stream {
        const linux = std.os.linux;
        const to = r.srv.boundAddress();
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SocketFailed;
        const fd: i32 = @intCast(rc);
        errdefer _ = linux.close(fd);
        const from: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &source) };
        if (linux.errno(linux.bind(fd, @ptrCast(&from), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.BindFailed;
        const dest: linux.sockaddr.in = .{
            .port = std.mem.nativeToBig(u16, to.ip4.port),
            .addr = std.mem.bytesToValue(u32, &to.ip4.bytes),
        };
        if (linux.errno(linux.connect(fd, @ptrCast(&dest), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
        return .{ .socket = .{ .handle = fd, .address = to } };
    }

    /// CONNECT as `id` and the broker's CONNACK.
    fn hello(r: *Rig, stream: net.Stream, id: []const u8) !void {
        var buf: [64]u8 = undefined;
        var w = stream.writer(r.io(), &.{});
        try w.interface.writeAll(try mqtt.packet.encodeConnect(&buf, .{ .client_id = id, .keep_alive_s = 30 }));
        var rbuf: [8]u8 = undefined;
        var reader = stream.reader(r.io(), &rbuf);
        const ack = try reader.interface.takeArray(4);
        try testing.expectEqual(@as(u8, 0x20), ack[0]);
        try testing.expectEqual(@as(u8, 0), ack[3]);
    }

    /// The listener closed `stream` and sent nothing on it.
    fn closed(r: *Rig, stream: net.Stream) !void {
        var rbuf: [8]u8 = undefined;
        var reader = stream.reader(r.io(), &rbuf);
        try testing.expectError(error.EndOfStream, reader.interface.takeByte());
    }

    /// Waits, for 5 s at most, until `what` holds.
    fn until(r: *Rig, ctx: anytype, comptime what: fn (@TypeOf(ctx)) bool) !void {
        for (0..500) |_| {
            if (what(ctx)) return;
            try r.io().sleep(.fromMilliseconds(10), .awake);
        }
        return error.TestUnexpectedResult;
    }
};

/// 127.0.0.1 as the listener's table names it.
const local: [9]u8 = .{ 4, 127, 0, 0, 1, 0, 0, 0, 0 };

fn oneLeft(r: *Rig) bool {
    return r.srv.hosts.of(local) == 1;
}

fn noneLeft(r: *Rig) bool {
    return r.srv.hosts.count() == 0;
}

test "max_connections_per_address: an address has so many connections at a listener and its next socket is closed with nothing on it; another address is served meanwhile; a place given back is one more" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.begin(.{});
    r.srv.max_connections_per_address = 2;
    try r.serve();
    defer r.end();
    const io = r.io();

    const first = r.connect() catch |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    var first_open = true;
    defer if (first_open) first.close(io);
    try r.hello(first, "first");
    const second = try r.connect();
    defer second.close(io);
    try r.hello(second, "second");

    const third = try r.connect();
    defer third.close(io);
    try r.closed(third);
    try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 0, .address = 1, .admission = 0 }, r.srv.refused());
    try testing.expectEqual(@as(u32, 2), r.srv.hosts.of(local));

    // The neighbour is not held to what this address took.
    const far = try r.connectFrom(.{ 127, 0, 0, 2 });
    defer far.close(io);
    try r.hello(far, "far");
    try testing.expectEqual(@as(u32, 1), r.srv.hosts.of(.{ 4, 127, 0, 0, 2, 0, 0, 0, 0 }));

    first.close(io);
    first_open = false;
    try r.until(&r, oneLeft);
    const again = try r.connect();
    defer again.close(io);
    try r.hello(again, "again");
    try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 0, .address = 1, .admission = 0 }, r.srv.refused());
}

test "max_connections_per_address: the default lets one address have a quarter of the broker's connections; 0 lets it have them all" {
    for ([_]?u32{ null, 0 }) |given| {
        var r: Rig = undefined;
        try r.begin(.{ .max_connections = 8 });
        r.srv.max_connections_per_address = given;
        try r.serve();
        defer r.end();
        const io = r.io();
        const served: usize = if (given == null) 2 else 8;

        var streams: [9]net.Stream = undefined;
        var opened: usize = 0;
        defer for (streams[0..opened]) |s| s.close(io);
        for (&streams, 0..) |*s, i| {
            s.* = r.connect() catch |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
            opened += 1;
            var id: [8]u8 = undefined;
            if (i < served) try r.hello(s.*, try std.mem.print(&id, "c{d}", .{i})) else try r.closed(s.*);
        }
        const refused = r.srv.refused();
        if (given == null) {
            try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 0, .address = 7, .admission = 0 }, refused);
        } else {
            // The ninth is the broker's bound, met at accept.
            try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 1, .address = 0, .admission = 0 }, refused);
        }
    }
}

const Door = struct {
    asked: std.atomic.Value(u32) = .init(0),
    refusing: std.atomic.Value(bool) = .init(false),
    back: std.atomic.Value(u32) = .init(0),
    tokens: std.atomic.Value(usize) = .init(0),
    strangers: std.atomic.Value(u32) = .init(0),

    fn admit(ctx: ?*anyopaque, address: *const net.IpAddress) mqtt.TcpServer.Admission.Verdict {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        const n = d.asked.fetchAdd(1, .monotonic) + 1;
        if (!std.mem.eql(u8, &address.ip4.bytes, &.{ 127, 0, 0, 1 })) _ = d.strangers.fetchAdd(1, .monotonic);
        return if (d.refusing.load(.monotonic)) .refuse else .{ .accept = n };
    }

    fn gone(ctx: ?*anyopaque, address: *const net.IpAddress, token: usize) void {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        if (!std.mem.eql(u8, &address.ip4.bytes, &.{ 127, 0, 0, 1 })) _ = d.strangers.fetchAdd(1, .monotonic);
        _ = d.tokens.fetchAdd(token, .monotonic);
        _ = d.back.fetchAdd(1, .monotonic);
    }

    fn allBack(d: *Door) bool {
        return d.back.load(.monotonic) == 2;
    }
};

test "admission: asked at accept with the client's address; a refusal closes the socket and takes no place; a socket past the address's share is not asked about; `gone` comes once for each accept" {
    var door: Door = .{};
    var r: Rig = undefined;
    try r.begin(.{});
    r.srv.max_connections_per_address = 2;
    r.srv.admission = .{ .ctx = &door, .admit = Door.admit, .gone = Door.gone };
    try r.serve();
    var ended = false;
    defer if (!ended) r.end();
    const io = r.io();

    const first = r.connect() catch |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    var first_open = true;
    defer if (first_open) first.close(io);
    try r.hello(first, "first");

    door.refusing.store(true, .monotonic);
    const banned = try r.connect();
    defer banned.close(io);
    try r.closed(banned);
    try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 0, .address = 0, .admission = 1 }, r.srv.refused());
    try testing.expectEqual(@as(u32, 1), r.srv.hosts.of(local));
    door.refusing.store(false, .monotonic);

    const second = try r.connect();
    var second_open = true;
    defer if (second_open) second.close(io);
    try r.hello(second, "second");
    const third = try r.connect();
    defer third.close(io);
    try r.closed(third);
    try testing.expectEqual(@as(u32, 3), door.asked.load(.monotonic));
    try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 0, .address = 1, .admission = 1 }, r.srv.refused());
    try testing.expectEqual(@as(u32, 0), door.back.load(.monotonic));

    first.close(io);
    first_open = false;
    second.close(io);
    second_open = false;
    try r.until(&door, Door.allBack);
    try r.until(&r, noneLeft);
    r.end();
    ended = true;
    try testing.expectEqual(@as(u32, 2), door.back.load(.monotonic));
    try testing.expectEqual(@as(usize, 1 + 3), door.tokens.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), door.strangers.load(.monotonic));
}

fn oneBack(d: *Door) bool {
    return d.back.load(.monotonic) == 1;
}

test "a socket that no task can be started for is closed, and its place and its token come back" {
    // Two tasks and no more: `serve` and its upkeep have them.
    var threaded = std.Io.Threaded.init(testing.allocator, .{ .concurrent_limit = .limited(2) });
    defer threaded.deinit();
    const io = threaded.io();
    var door: Door = .{};
    var b = mqtt.Broker.init(testing.allocator, .{});
    defer b.deinit();
    var srv = mqtt.TcpServer.init(io, &b);
    srv.admission = .{ .ctx = &door, .admit = Door.admit, .gone = Door.gone };
    srv.bind("127.0.0.1", 0) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer srv.deinit();
    var serving = try io.concurrent(serveTask, .{&srv});
    defer {
        srv.shutdown();
        serving.await(io);
    }

    const stream = srv.boundAddress().connect(io, .{ .mode = .stream }) catch |err|
        return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
    defer stream.close(io);
    var rbuf: [8]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    try testing.expectError(error.EndOfStream, reader.interface.takeByte());
    for (0..500) |_| {
        if (oneBack(&door)) break;
        try io.sleep(.fromMilliseconds(10), .awake);
    }
    try testing.expectEqual(@as(u32, 1), door.asked.load(.monotonic));
    try testing.expectEqual(@as(u32, 1), door.back.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), door.tokens.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), srv.hosts.count());
    // Not a refusal: the client was welcome.
    try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 0, .address = 0, .admission = 0 }, srv.refused());
}

/// A TLS layer whose handshake waits for `gate` and then fails.
const Slow = struct {
    io: std.Io,
    gate: std.Io.Event = .unset,
    now: std.atomic.Value(u32) = .init(0),
    most: std.atomic.Value(u32) = .init(0),
    begun: std.atomic.Value(u32) = .init(0),

    fn open(ctx: *anyopaque, _: std.Io, _: net.Stream) mqtt.BrokerTransportError!mqtt.SecureStream {
        const s: *Slow = @ptrCast(@alignCast(ctx));
        const n = s.now.fetchAdd(1, .monotonic) + 1;
        _ = s.most.fetchMax(n, .monotonic);
        _ = s.begun.fetchAdd(1, .monotonic);
        s.gate.wait(s.io) catch {};
        _ = s.now.fetchSub(1, .monotonic);
        return error.TransportFailed;
    }
};

const Crowd = struct {
    r: *Rig,
    slow: *Slow,

    fn settled(c: Crowd) bool {
        return c.slow.begun.load(.monotonic) == 2 and c.r.srv.refused().full == 8;
    }
};

test "a socket is counted at accept: no more TLS handshakes run at once than the broker has connections, and the rest are closed before theirs begins" {
    var r: Rig = undefined;
    try r.begin(.{ .max_connections = 2 });
    var slow: Slow = .{ .io = r.io() };
    r.srv.secure = .{ .ctx = &slow, .openFn = Slow.open };
    r.srv.max_connections_per_address = 0;
    try r.serve();
    var ended = false;
    defer if (!ended) r.end();
    // Set on every way out: the handshakes wait for it.
    defer slow.gate.set(r.io());
    const io = r.io();

    var streams: [10]net.Stream = undefined;
    var opened: usize = 0;
    defer for (streams[0..opened]) |s| s.close(io);
    for (&streams) |*s| {
        s.* = r.connect() catch |err| return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        opened += 1;
    }
    try r.until(Crowd{ .r = &r, .slow = &slow }, Crowd.settled);
    try testing.expectEqual(@as(u32, 2), slow.most.load(.monotonic));
    try testing.expectEqual(mqtt.TcpServer.Refused{ .full = 8, .address = 0, .admission = 0 }, r.srv.refused());

    slow.gate.set(io);
    r.end();
    ended = true;
    try testing.expectEqual(@as(u32, 2), slow.begun.load(.monotonic));
    try testing.expectEqual(@as(u32, 2), slow.most.load(.monotonic));
}
