// SPDX-License-Identifier: MIT

//! The keys of an endpoint: tokens, stateless resets and the generator that every connection ID, seed
//! and nonce comes from. Nothing of them below the caller after a call (`testkit.stackprobe`, optimized
//! builds only), and nothing in the memory an endpoint had once it is gone.

const std = @import("std");
const testing = std.testing;
const sp = @import("testkit").stackprobe;
const quic = @import("root.zig");
const endpoint = @import("endpoint.zig");
const token = @import("token.zig");
const burn = @import("burn.zig");
const connection = @import("connection.zig");
const packet = @import("packet.zig");
const connection_paths = @import("connection_paths.zig");
const api = @import("sim/api.zig");
const Watching = @import("connection_memory_test.zig").Watching;
const Rig = @import("endpoint_rules_test.zig").Rig;

const P = sp.Probe(.{ .window = 128 * 1024, .min_burn = burn.reset_burn });
const Pdraw = sp.Probe(.{ .window = 128 * 1024, .min_burn = burn.draw_burn });
/// Through a call of the endpoint that ends in one of them.
const Pcall = sp.Probe(.{ .window = 256 * 1024, .repeats = 1 });

var key: token.Key = undefined;
var other: token.Key = undefined;
/// The key as HMAC uses it.
var pads: [2][64]u8 = undefined;
const cid: quic.Cid = .{ .len = 8, .buf = @splat('c') };
const from: quic.Address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 1234 } };
var tag: [16]u8 = undefined;
var retry: [token.retry_len]u8 = undefined;
var new: [token.new_token_len]u8 = undefined;
var verdict: token.Verdict = .none;

fn callReset() void {
    token.reset(&tag, &key, cid.slice());
}
fn callRetry() void {
    token.sealRetry(&retry, &key, &@splat(9), &from, &cid, &cid, 1000);
}
fn callNew() void {
    token.sealNewToken(&new, &key, &@splat(9), &from, 1000, 0);
}
fn callVerify(what: []const u8) void {
    verdict = token.verify(what, .{ .now = &other, .before = &key }, &from, &cid, 1001);
}

test "STACKPROBE: tokens and reset tokens leave nothing of their keys" {
    try sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha256.hash("quic endpoint probe key", &key, .{});
    std.crypto.hash.sha2.Sha256.hash("quic endpoint probe key before", &other, .{});
    for (&pads, [2]u8{ 0x36, 0x5c }) |*p, x| {
        p.* = @splat(x);
        for (p[0..32], key) |*b, k| b.* ^= k;
    }
    const all = [_][]const u8{ &key, &other, &pads[0], &pads[1] };
    _ = try P.run("token.reset", callReset, .{}, &all, .{});
    _ = try P.run("token.sealRetry", callRetry, .{}, &all, .{ .burn = false });
    _ = try P.run("token.sealNewToken", callNew, .{}, &all, .{ .burn = false });
    _ = try P.run("token.verify", callVerify, .{&retry}, &all, .{ .burn = false });
    try testing.expect(verdict == .retry);
    _ = try P.run("token.verify", callVerify, .{&new}, &all, .{ .burn = false });
    try testing.expect(verdict == .new_token);
}

var e: *endpoint.Endpoint = undefined;
var batch: endpoint.Batch = undefined;
var reply: [endpoint.max_reply]u8 = undefined;
var outcome: ?endpoint.Outcome = null;
var now: u64 = 0;

fn callReceive() void {
    outcome = e.receive(now, &batch, &reply);
}

test "STACKPROBE: an endpoint leaves nothing of its keys, and of its generator" {
    try sp.skipUnlessOptimized();
    var r: Rig = try .init(.{});
    defer r.deinit();
    e = r.server();
    std.crypto.hash.sha2.Sha256.hash("quic endpoint probe key", &key, .{});
    // Its own keys are what it uses; the token key of a town is a constant.
    e.own_reset = key;
    const sent = try r.initial(.{});
    var short: [60]u8 = @splat(0x41);
    const e_state = std.mem.asBytes(&e.csprng);
    const needles = [_][]const u8{ &e.own_token, &e.own_reset, e_state[0..32], e_state };
    now = r.t.now;
    for (0..4) |i| {
        batch = .{ .local = r.t.hosts[0].address, .remote = from, .bytes = if (i % 2 == 0) &short else r.copy(sent) };
        // The state before the call is no secret after it: what came from it can be told, what comes
        // next cannot. Looked for is the state as it is now.
        _ = try Pcall.run("Endpoint.receive", callReceive, .{}, &needles, .{ .burn = false, .residue = false });
        switch (outcome.?) {
            .reply => {},
            .incoming => |id| if (i == 1) {
                try testing.expect(e.retry(now, id, &reply) != null);
            } else e.release(try e.accept(now, id, .{ .tls = &r.t.tls })),
            .other_worker => unreachable,
        }
    }
}

var made: endpoint.Endpoint = undefined;
var made_ok = false;

fn callInit(c: *const endpoint.Config, seed: *const [32]u8) void {
    made_ok = if (made.init(testing.allocator, c, seed)) true else |_| false;
}

test "STACKPROBE: making an endpoint leaves nothing of the keys it draws" {
    try sp.skipUnlessOptimized();
    const cfg: connection.Config = .{};
    const c: endpoint.Config = .{ .connection = &cfg, .server = true, .max_connections = 4, .unix_at_zero = 0 };
    var seed: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("quic endpoint probe seed", &seed, .{});
    // What it will draw: the key of the names, and its own two.
    var same: std.Random.DefaultCsprng = .init(seed);
    var drawn: [80]u8 = undefined;
    for ([_][]u8{ drawn[0..16], drawn[16..48], drawn[48..] }) |x| same.fill(x);
    _ = try Pcall.run("Endpoint.init", callInit, .{ &c, &seed }, &.{ drawn[0..16], drawn[16..48], drawn[48..], &seed }, .{ .burn = false, .residue = false });
    try testing.expect(made_ok);
    defer made.deinit();
    try testing.expectEqualSlices(u8, drawn[0..16], &made.routes.key.bytes);
    try testing.expectEqualSlices(u8, drawn[16..48], &made.own_token);
    try testing.expectEqualSlices(u8, drawn[48..], &made.own_reset);
}

var accepted: endpoint.AcceptError!endpoint.Handle = undefined;

fn callAccept(id: endpoint.WaitingId, how: endpoint.Accept) void {
    accepted = e.accept(now, id, how);
}

test "STACKPROBE: a new connection leaves nothing of its seed" {
    try sp.skipUnlessOptimized();
    var r: Rig = try .init(.{});
    defer r.deinit();
    e = r.server();
    now = r.t.now;
    const id = r.hit(e, from, try r.initial(.{})).?.incoming;
    // What the endpoint is going to draw: a connection ID, and then the seed.
    var same = e.csprng;
    var drawn: [8]u8 = undefined;
    var seed: [32]u8 = undefined;
    same.fill(&drawn);
    same.fill(&seed);
    _ = try Pcall.run("Endpoint.accept", callAccept, .{ id, endpoint.Accept{ .tls = &r.t.tls } }, &.{&seed}, .{ .burn = false, .residue = false });
    const c = e.get(try accepted).?;
    try testing.expectEqualSlices(u8, &drawn, c.local_cid.slice());
    // It was the seed: what the connection draws from walks on in steps from its last octets.
    var state = std.mem.readInt(u64, seed[24..32], .little);
    for (0..100) |_| {
        if (state == c.random_state) break;
        state +%= 0x9e3779b97f4a7c15;
    } else return error.AnotherSeed;
}

var asking: *connection.Connection = undefined;

fn callMakeKey(out: *[16]u8, seed: *const [32]u8) void {
    connection_paths.makeKey(out, seed);
}

fn callChallenge(out: *[8]u8, number: u32) void {
    out.* = connection_paths.challenge(asking, number);
}

test "STACKPROBE: the key of the challenges and what it is made of stay where they are" {
    try sp.skipUnlessOptimized();
    var r: Rig = try .init(.{});
    defer r.deinit();
    _ = try r.t.connect(0, .{ .stay = true });
    try r.t.run(std.time.ns_per_s);
    asking = for (r.server().slots) |*s| {
        if (s.c) |c| break c;
    } else return error.NoConnection;
    var out: [8]u8 = undefined;
    _ = try Pcall.run("paths.challenge", callChallenge, .{ &out, @as(u32, 7) }, &.{&asking.challenge_key}, .{ .burn = false, .residue = false });
    try testing.expectEqual(connection_paths.challenge(asking, 7), out);
    var seed: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("quic challenge probe seed", &seed, .{});
    var fresh: [16]u8 = undefined;
    _ = try Pcall.run("paths.makeKey", callMakeKey, .{ &fresh, &seed }, &.{ &seed, &fresh }, .{ .burn = false, .residue = false });
}

test "endpoint: its own keys are drawn from the seed, each for itself" {
    const cfg: connection.Config = .{};
    const c: endpoint.Config = .{ .connection = &cfg, .server = true, .max_connections = 1, .unix_at_zero = 0 };
    var two: [2]endpoint.Endpoint = undefined;
    var keys: [4]token.Key = undefined;
    for (&two, 0..) |*x, i| {
        try x.init(testing.allocator, &c, &@splat(@intCast(i)));
        keys[2 * i ..][0..2].* = .{ x.own_token, x.own_reset };
        x.deinit();
    }
    // Neither what was in the memory before, which is the same octet everywhere.
    for (&keys, 0..) |*k, i| {
        try testing.expect(!std.mem.allEqual(u8, k, k[0]));
        for (keys[0..i]) |*o| try testing.expect(!std.mem.eql(u8, k, o));
    }
}

test "endpoint: nothing of its keys in the memory it had, and the caller's are as they were" {
    var watch: Watching = .{ .child = testing.allocator };
    defer watch.needles.deinit(testing.allocator);
    const cfg: connection.Config = .{};
    var given: [3]token.Key = undefined;
    for (&given, 0..) |*k, i| std.crypto.hash.sha2.Sha256.hash(&.{ 'k', @intCast(i) }, k, .{});
    const same = given;
    var c: endpoint.Config = .{ .connection = &cfg, .server = true, .max_connections = 10, .unix_at_zero = 0 };
    for ([_]bool{ false, true }) |own| {
        if (!own) c.keys = .{ .token = &given[0], .token_before = &given[1], .reset = &given[2] } else c.keys = .{};
        const memory = try testing.allocator.create(endpoint.Endpoint);
        defer testing.allocator.destroy(memory);
        var seed: [32]u8 = "a seed with 32 different octets.".*;
        seed[0] = @intFromBool(own);
        try memory.init(watch.allocator(), &c, &seed);
        const all = std.mem.asBytes(memory);
        // The caller's keys and the seed are not in it, not even while it lives.
        for (&given) |*k| try watch.watch(k);
        try watch.watch(&seed);
        try testing.expectEqual(@as(usize, 0), watch.look(all));
        const outside = watch.needles.items.len;
        try watch.watch(std.mem.asBytes(&memory.csprng));
        try watch.watch(&memory.own_token);
        try watch.watch(&memory.own_reset);
        try testing.expect(watch.needles.items.len >= outside + 4 and watch.look(all) >= 4);
        const names = memory.routes.key.bytes;
        // Every kind of token once.
        var x: [1200]u8 = @splat(0x41);
        var b: endpoint.Batch = .{ .local = from, .remote = from, .bytes = &x };
        try testing.expect(memory.receive(0, &b, &reply).? == .reply);
        memory.deinit();
        // In a mode with safety this has been written over anyway.
        try testing.expectEqual(@as(usize, 0), watch.look(all));
        try testing.expect(std.mem.find(u8, all, &names) == null);
        try testing.expectEqual(@as(usize, 0), watch.found);
        try testing.expect(watch.freed >= 5);
        watch.freed = 0;
    }
    try testing.expectEqual(same, given);
}
