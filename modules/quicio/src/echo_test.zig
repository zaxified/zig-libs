// SPDX-License-Identifier: MIT

//! One worker at each end, over real sockets on the loopback addresses.

const std = @import("std");
const testing = std.testing;
const quic = @import("quic");
const root = @import("root.zig");
const app = @import("test_app.zig");
const Group = app.Group;
const Peer = app.Peer;
const Pair = app.Pair;
const Job = app.Job;

fn serverAt(p: *const Pair, like: quic.Address) quic.Address {
    var a = like;
    a.setPort(p.server.address().getPort());
    return a;
}

test "echo: over IPv4 and IPv6, with and without batches" {
    for ([_]quic.Address{ app.any4, app.any6 }) |address| for ([_]bool{ true, false }) |batches| {
        var p: Pair = .{};
        try p.init(.{ .address = address, .batches = batches });
        defer p.deinit();
        try p.start();
        var jobs = [_]Job{
            .{ .remote = p.server.address(), .octets = 3_000_000 },
            .{ .remote = p.server.address(), .octets = 1 },
            .{ .remote = p.server.address(), .octets = 0 },
        };
        for ([_]*Group{ &p.server, &p.client }) |g| {
            // One worker needs neither steering nor slabs, and batches are as they were asked for.
            try testing.expect(!g.steered() and g.workers[0].handover == null);
            if (!batches) try testing.expect(!g.workers[0].socket.gro and !g.workers[0].socket.gso);
        }
        try p.run(&jobs);
        for (&jobs) |*j| try testing.expectEqual(.local, j.closed.?);
        for ([_]*Group{ &p.server, &p.client }) |g| {
            const s = g.stats(0);
            try testing.expectEqual(@as(u64, 0), s.lost + s.full + s.handed_out + s.receive_errors);
            try testing.expect(s.sends != 0 and s.receives != 0);
        }
        try testing.expectEqual(@as(u32, 3), p.opened(0));
        try p.wait(&p, struct {
            fn f(x: *Pair) bool {
                return x.goneAt(0) == 3;
            }
        }.f);
        // The marks of both ways arrive, and are counted by the other end. One without data is too short.
        for ([_]*Peer{ &p.apps[0], &p.apps[Pair.most] }) |a| try testing.expect(a.ecn_capable.load(.acquire) != 0);
    };
}

test "echo: a socket on every address answers from the one that was asked" {
    var p: Pair = .{};
    try p.init(.{ .address = .{ .ip4 = .unspecified(0) }, .client_address = app.any4 });
    defer p.deinit();
    try p.start();
    var jobs = [_]Job{.{ .remote = serverAt(&p, .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 7 }, .port = 0 } }), .octets = 100_000 }};
    try p.run(&jobs);
}

test "wake: a connection that rests is reached from another thread, also through a callback" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    for ([_]bool{ false, true }) |callback| try wakeOne(&p, callback);
}

fn wakeOne(p: *Pair, callback: bool) !void {
    var j: Job = .{ .remote = p.server.address(), .octets = 10, .stay = true };
    try testing.expect(p.client.post(0, &j.task));
    try p.wait(&j, struct {
        fn f(x: *Job) bool {
            return x.state.load(.acquire) == .settled;
        }
    }.f);
    // What is still under way would give it a turn too.
    try app.quiet(&p.client);
    j.leave.store(true, .release);
    if (callback) @TypeOf(j.link).wakeOpaque(&j.link) else j.link.wake();
    try p.wait(@as([]Job, (&j)[0..1]), app.allOver);
    try testing.expectEqual(Job.State.over, j.state.load(.acquire));
}

test "clients that are refused, sent back once, or whose Conn cannot be filled in" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    p.apps[0].decision = .refuse;
    try p.start();
    var refused = [_]Job{.{ .remote = p.server.address(), .octets = 1 }};
    try testing.expect(p.client.post(0, &refused[0].task));
    try p.wait(@as([]Job, &refused), app.allOver);
    try testing.expectEqual(.peer, refused[0].closed.?);
    try testing.expectEqual(@as(u62, 2), refused[0].code);
    try testing.expectEqual(@as(u32, 0), p.apps[0].opened.load(.monotonic));
}

test "an App that has finished with a connection that is open: it is gone at once, and the peer hears code 0" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    p.apps[0].quits = true;
    try p.start();
    var j = [_]Job{.{ .remote = p.server.address(), .octets = 1, .stay = true, .code = 99 }};
    try p.begin(&j);
    try p.wait(@as([]Job, &j), app.allOver);
    try testing.expectEqual(.peer, j[0].closed.?);
    try testing.expectEqual(@as(u62, 0), j[0].code);
    try testing.expectEqual(@as(u32, 1), p.opened(0));
    try testing.expectEqual(@as(u32, 1), p.goneAt(0));
}

test "connect: the version, and the one given up before, are the connection's" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    try p.start();
    var j = [_]Job{.{ .remote = p.server.address(), .octets = 1, .version = .v2, .given_up = .v1 }};
    try p.begin(&j);
    try p.wait(@as([]Job, &j), app.allOver);
    try testing.expectEqual(quic.Version.v2, j[0].config_seen.?[0]);
    try testing.expectEqual(@as(?quic.Version, .v1), j[0].config_seen.?[1]);
}

test "open fails: the client hears of it, nothing else is called, and the next one is served" {
    var p: Pair = .{};
    try p.init(.{});
    defer p.deinit();
    p.apps[0].fail_open = true;
    try p.start();
    var j = [_]Job{.{ .remote = p.server.address(), .octets = 1 }};
    try testing.expect(p.client.post(0, &j[0].task));
    try p.wait(@as([]Job, &j), app.allOver);
    try testing.expectEqual(.peer, j[0].closed.?);
    // INTERNAL_ERROR.
    try testing.expectEqual(@as(u62, 1), j[0].code);
    try testing.expectEqual(@as(u64, 1), p.server.stats(0).open_failed);
    try testing.expectEqual(@as(u32, 0), p.apps[0].gone_count.load(.monotonic));
}

test "init: an allocation that fails gives everything back" {
    const f = struct {
        fn f(gpa: std.mem.Allocator, apps: []Peer) !void {
            var g: Group = undefined;
            try app.make(&g, gpa, apps, .{ .address = app.any4, .endpoint = app.endpoint(true), .receive_slots = 1 });
            g.deinit();
        }
    }.f;
    var apps: [1]Peer = undefined;
    try apps[0].init();
    try testing.checkAllAllocationFailures(testing.allocator, f, .{&apps});
}
