// SPDX-License-Identifier: MIT

//! What the loopback of the host does not show: a send buffer that is really full, because a queue
//! holds what was sent, a network that loses and reorders, and an MTU that is not huge. Each test forks, and the
//! child makes a network namespace of its own (a process with threads cannot). It needs no privilege;
//! where that is not permitted the test skips and says so.

const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const testkit = @import("testkit");
const tc = @import("tc");
const quic = @import("quic");
const app = @import("test_app.zig");
const Pair = app.Pair;
const Job = app.Job;

const no_namespace = 77;

const Ifreq = extern struct {
    name: [16]u8,
    value: extern union { flags: i16, mtu: i32, pad: [24]u8 },
};

fn isolate(queue: ?tc.QdiscSpec, mtu: i32) bool {
    if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNET)) != .SUCCESS) return false;
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var request: Ifreq = .{ .name = @splat(0), .value = .{ .pad = @splat(0) } };
    request.name[0..2].* = "lo".*;
    request.value.mtu = mtu;
    if (linux.errno(linux.ioctl(fd, linux.SIOCSIFMTU, @intFromPtr(&request))) != .SUCCESS) return false;
    request.value = .{ .pad = @splat(0) };
    request.value.flags = 1; // IFF_UP
    if (linux.errno(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&request))) != .SUCCESS) return false;
    var s = tc.Socket.open(testing.allocator) catch return false;
    defer s.close();
    if (queue) |x| s.qdiscAdd(.{ .ifindex = 1 }, x) catch return false;
    return true;
}

fn inNamespace(queue: ?tc.QdiscSpec, body: *const fn () anyerror!void) !void {
    return inNamespaceOf(1500, queue, body);
}

fn inNamespaceOf(mtu: i32, queue: ?tc.QdiscSpec, body: *const fn () anyerror!void) !void {
    const pid = linux.fork();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        if (!isolate(queue, mtu)) linux.exit_group(no_namespace);
        body() catch |err| {
            if (err == error.SkipZigTest) linux.exit_group(no_namespace);
            std.debug.print("in the namespace: {t}\n", .{err});
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }
    var status: i32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(pid), &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        break;
    }
    if (status == no_namespace << 8) return testkit.skip("no unprivileged network namespace with queues here", .{});
    try testing.expectEqual(@as(i32, 0), status);
}

fn fullSocket() anyerror!void {
    for ([_]bool{ true, false }) |batches| {
        var p: Pair = .{};
        try p.init(.{ .send_buffer = 1, .batches = batches });
        defer p.deinit();
        try p.start();
        var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 300_000 }, .{ .remote = p.server.address(), .octets = 300_000 } };
        try p.run(&jobs);
        for ([_]*app.Group{ &p.server, &p.client }) |g| {
            try testing.expect(g.stats(0).full != 0);
            try testing.expectEqual(@as(u64, 0), g.stats(0).lost);
        }
        // The rest of a batch goes on where it was cut.
        for ([_]usize{ 0, Pair.most }) |i| try testing.expectEqual(@as(u64, 0), p.apps[i].duplicates.load(.acquire));
    }
}

// netem would not do: it gives the sender its buffer back while it delays a packet.
test "a send buffer that is full most of the time: the rest is kept, connections are held, and all arrives" {
    try inNamespace(.{ .tbf = .{ .rate = 25_000_000, .burst = 8192, .limit = 8 << 20 } }, fullSocket);
}

/// One port for whoever does not name one.
fn onePort() anyerror!void {
    const path = "/proc/sys/net/ipv4/ip_local_port_range";
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return testkit.skip("the range of ports cannot be set here", .{});
    const range = "40000 40000";
    const wrote = linux.write(@intCast(rc), range, range.len);
    _ = linux.close(@intCast(rc));
    try testing.expectEqual(range.len, wrote);
    var apps: [4]app.Peer = undefined;
    for (&apps) |*x| try x.init();
    var a: app.Group = undefined;
    try app.make(&a, testing.allocator, apps[0..2], .{ .address = app.any4, .endpoint = app.endpoint(true) });
    defer a.deinit();
    try testing.expectEqual(@as(u16, 40000), a.address().getPort());
    var b: app.Group = undefined;
    try testing.expectError(error.AddressInUse, b.init(testing.allocator, app.io, apps[2..4], .{ .address = app.any4, .endpoint = app.endpoint(true) }));
}

test "a port the kernel chooses is not one that another group shares" {
    try inNamespace(null, onePort);
}

fn badNetwork() anyerror!void {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    var jobs = [_]Job{ .{ .remote = p.server.address(), .octets = 500_000 }, .{ .remote = p.server.address(), .octets = 100_000 } };
    try p.run(&jobs);
}

test "loss and reordering: all arrives" {
    try inNamespace(.{ .netem = .{ .delay_ns = std.time.ns_per_ms, .loss_pct = 2, .reorder_pct = 5 } }, badNetwork);
}

fn probesTooLarge() anyerror!void {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    const large: quic.connection.Config = .{ .max_datagram = 4000 };
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 300_000, .config = &large }};
    try p.run(&jobs);
    // The probes above 1472 octets, and nothing else.
    const s = p.client.stats(0);
    try testing.expect(s.oversize != 0 and s.oversize == s.lost);
}

test "a ceiling above the MTU: the probes are lost, not sent in fragments, and the connection works" {
    try inNamespace(null, probesTooLarge);
}

fn noRoom() anyerror!void {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    const short: quic.connection.Config = .{ .handshake_timeout_ms = 300 };
    // The second one shows that the worker goes on.
    for (0..2) |_| {
        var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 1, .config = &short }};
        try testing.expect(p.client.post(0, &jobs[0].task));
        try p.wait(@as([]Job, &jobs), app.allOver);
        try testing.expectEqual(.handshake_timeout, jobs[0].closed.?);
    }
    const s = p.client.stats(0);
    try testing.expect(s.oversize != 0 and s.oversize == s.lost);
    try testing.expectEqual(@as(u64, 0), p.server.stats(0).receives);
}

test "an MTU below what QUIC needs: nothing arrives, neither whole nor in fragments, and the worker goes on" {
    // 1200 octets and the headers of UDP and IPv4 are 1228.
    try inNamespaceOf(1227, null, noRoom);
}

fn justRoom() anyerror!void {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    var jobs = [_]Job{.{ .remote = p.server.address(), .octets = 300_000 }};
    try p.run(&jobs);
    try testing.expect(p.client.stats(0).oversize != 0);
}

test "an MTU of exactly what QUIC needs" {
    try inNamespaceOf(1228, null, justRoom);
}
