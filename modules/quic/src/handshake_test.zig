// SPDX-License-Identifier: MIT

//! `handshake.zig` between a client and a server that are no connections: two sinks that keep octets
//! per level and secrets per direction.

const std = @import("std");
const testing = std.testing;
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const handshake = @import("handshake.zig");
const types = @import("types.zig");
const Watching = @import("connection_memory_test.zig").Watching;
const real = @import("sim/real.zig");
const TransportError = @import("error_code.zig").TransportError;
const Handshake = handshake.Handshake;
const Level = handshake.Level;

/// Not a `Connection`: what a sink has to be, and no more.
const Plain = struct {
    out: [4]std.ArrayList(u8) = @splat(.empty),
    given: [2][4]?[]u8 = @splat(@splat(null)),
    params: ?[]u8 = null,
    alerted: ?TransportError = null,
    alerts: u8 = 0,
    /// How many secrets there were when the first octet of a level came.
    before_first: [4]?u8 = @splat(null),
    count: u8 = 0,

    fn deinit(s: *Plain) void {
        for (&s.out) |*l| l.deinit(testing.allocator);
        for (&s.given) |*d| for (d) |x| if (x) |y| testing.allocator.free(y);
        if (s.params) |p| testing.allocator.free(p);
    }

    pub fn cryptoOut(s: *Plain, level: Level, bytes: []const u8) error{OutOfMemory}!void {
        const i = @backingInt(level);
        if (s.before_first[i] == null) s.before_first[i] = s.count;
        try s.out[i].appendSlice(testing.allocator, bytes);
    }

    pub fn installSecret(s: *Plain, dir: handshake.Direction, level: Level, suite: handshake.Suite, secret: []const u8) error{OutOfMemory}!void {
        std.debug.assert(secret.len == suite.secretLength());
        const at = &s.given[@backingInt(dir)][@backingInt(level)];
        std.debug.assert(at.* == null);
        at.* = try testing.allocator.dupe(u8, secret);
        s.count += 1;
    }

    pub fn peerParameters(s: *Plain, bytes: []const u8) void {
        std.debug.assert(s.params == null);
        s.params = testing.allocator.dupe(u8, bytes) catch unreachable; // the test's own allocator
    }

    pub fn alert(s: *Plain, code: TransportError) void {
        s.alerted = code;
        s.alerts += 1;
    }
};

const Pair = struct {
    world: *real.World,
    entropy: [tlsclient.Client.Options.entropy_len]u8 = @splat(7),
    quic_cfg: tlsserver.server.Quic = .{ .transport_parameters = "" },
    cfg: tlsserver.Config = undefined,
    options: tlsclient.quic.Options = undefined,
    ends: [2]*Handshake = undefined,
    sinks: [2]Plain = .{ .{}, .{} },
    done: [2]bool = .{ false, false },
    taken: [2][4]usize = @splat(@splat(0)),

    fn init(p: *Pair, world: *real.World, alpn: []const []const u8) !void {
        return p.initWith(world, alpn, testing.allocator);
    }

    fn initWith(p: *Pair, world: *real.World, alpn: []const []const u8, gpa: std.mem.Allocator) !void {
        p.* = .{ .world = world };
        p.cfg = .{
            .certificate = .{ .fixed = &world.ck },
            .alpn_protocols = &.{"sim"},
            .random = world.csprng.random(),
            .quic = &p.quic_cfg,
            .tickets = &world.tickets,
        };
        p.options = .{
            .host = .{ .explicit = "localhost" },
            .ca = .self_signed,
            .alpn_protocols = alpn,
            .transport_parameters = "",
            .realtime_now = .{ .nanoseconds = @as(i96, world.now_ms) * std.time.ns_per_ms },
            .entropy = &p.entropy,
        };
        p.ends[0] = try .create(gpa, .{ .client = &p.options }, .{}, "from the client", "");
        errdefer p.ends[0].destroy();
        p.ends[1] = try .create(gpa, .{ .server = &p.cfg }, .{}, "from the server", "resumed");
    }

    fn deinit(p: *Pair) void {
        for (p.ends) |e| e.destroy();
        for (&p.sinks) |*s| s.deinit();
    }

    /// Carries octets over, `step` at a time, until nobody has any.
    fn run(p: *Pair, step: usize) !void {
        try p.ends[0].start(&p.sinks[0]);
        var moved = true;
        while (moved) {
            moved = false;
            for ([_]usize{ 0, 1 }) |from| for ([_]Level{ .initial, .handshake, .application }) |level| {
                // No packet of a level opens before its keys are there.
                if (level != .initial and p.sinks[from ^ 1].given[0][@backingInt(level)] == null) continue;
                const have = p.sinks[from].out[@backingInt(level)].items;
                const at = &p.taken[from][@backingInt(level)];
                const n = @min(step, have.len - at.*);
                if (n == 0) continue;
                moved = true;
                const part = have[at.*..][0..n];
                at.* += n;
                const r = try p.ends[from ^ 1].feed(level, part, &p.sinks[from ^ 1]);
                if (r.done) p.done[from ^ 1] = true;
                if (p.sinks[from ^ 1].alerted != null) return;
            };
        }
    }
};

test "handshake: two plain sinks get equal secrets, parameters and every octet, however it is cut" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    for ([_]usize{ 1, 7, 100_000 }) |step| {
        var p: Pair = undefined;
        try p.init(w, &.{"sim"});
        defer p.deinit();
        try p.run(step);
        try testing.expect(p.done[0] and p.done[1]);
        const c = &p.sinks[0];
        const s = &p.sinks[1];
        for ([_]Level{ .handshake, .application }) |level| {
            const i = @backingInt(level);
            try testing.expectEqualSlices(u8, c.given[1][i].?, s.given[0][i].?);
            try testing.expectEqualSlices(u8, c.given[0][i].?, s.given[1][i].?);
            try testing.expect(!std.mem.eql(u8, c.given[0][i].?, c.given[1][i].?));
        }
        try testing.expect(c.given[1][1] == null and s.given[0][1] == null);
        try testing.expectEqualStrings("from the client", s.params.?);
        try testing.expectEqualStrings("from the server", c.params.?);
        try testing.expectEqualStrings("sim", p.ends[0].alpn().?);
        try testing.expectEqualStrings("sim", p.ends[1].alpn().?);
        try testing.expectEqualStrings("localhost", p.ends[1].serverName().?);
        // A secret was there before the first octet of its level: the server's flight, the client's
        // Finished, the server's tickets.
        try testing.expect(s.before_first[2].? >= 1 and c.before_first[2].? >= 1 and s.before_first[3].? >= 3);
    }
}

test "handshake: no common protocol is an alert at both ends, and nothing comes after it" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    var p: Pair = undefined;
    try p.init(w, &.{"other"});
    defer p.deinit();
    try p.run(1000);
    // no_application_protocol (120).
    try testing.expectEqual(@as(?TransportError, .fromAlert(120)), p.sinks[1].alerted);
    const before = p.sinks[1].count;
    const r = try p.ends[1].feed(.initial, "more", &p.sinks[1]);
    try testing.expect(!r.done and r.early == null and p.sinks[1].count == before);
    try testing.expectEqual(@as(u8, 1), p.sinks[1].alerts);
}

test "handshake: a client that does not know the server says so once, and no more" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    var p: Pair = undefined;
    try p.init(w, &.{"sim"});
    defer p.deinit();
    p.options.host = .{ .explicit = "elsewhere" };
    const other: *Handshake = try .create(testing.allocator, .{ .client = &p.options }, .{}, "", "");
    p.ends[0].destroy();
    p.ends[0] = other;
    try p.run(1000);
    const c = &p.sinks[0];
    // The alert of TLS, not a fault of ours.
    try testing.expect(@backingInt(c.alerted.?) >> 8 == 1 and !p.done[0]);
    // The parameters of a server that is nobody: not given out.
    try testing.expect(c.params == null and c.given[1][3] == null);
    const said = c.out[2].items.len;
    const r = try p.ends[0].feed(.handshake, "more", c);
    try testing.expect(!r.done and c.alerts == 1 and c.out[2].items.len == said);
}

// In safe modes the standard library overwrites what is freed before the allocator sees it: there the
// second half cannot fail.
test "handshake: no traffic secret is in what it frees" {
    const w: *real.World = try .create(testing.allocator);
    defer w.destroy();
    var watch: Watching = .{ .child = testing.allocator };
    defer watch.needles.deinit(testing.allocator);
    var p: Pair = undefined;
    try p.initWith(w, &.{"sim"}, watch.allocator());
    var live = true;
    defer if (live) p.deinit();
    try p.run(1000);
    for (&p.sinks) |*s| for (&s.given) |*dir| for (dir) |x| if (x) |secret| try watch.watch(secret[0..32]);
    try testing.expect(watch.needles.items.len == 8);
    // TLS still has them.
    try testing.expect(watch.look(std.mem.asBytes(&p.ends[0].engine.client.tls)) != 0);
    try testing.expect(watch.look(std.mem.asBytes(&p.ends[1].engine.server.tls)) != 0);
    live = false;
    p.deinit();
    try testing.expect(watch.found == 0 and watch.freed >= 8);
}

test "handshake: what follows without TLS: tickets are passed over, anything else is refused" {
    // Two tickets and the start of a third, cut everywhere.
    const octets = [_]u8{ 4, 0, 0, 3, 'a', 'b', 'c' } ++ [_]u8{ 4, 0, 0, 0 } ++ [_]u8{ 4, 0, 1 };
    for (0..octets.len + 1) |cut| {
        var w: handshake.AfterHandshake = .{};
        const first = try w.walk(octets[0..cut]);
        const second = try w.walk(octets[cut..]);
        try testing.expectEqual(@as(u32, 3), first + second);
    }
    // KeyUpdate (24), CertificateRequest (13), and one right behind a ticket.
    var w: handshake.AfterHandshake = .{};
    try testing.expectError(error.UnexpectedMessage, w.walk(&.{ 24, 0, 0, 1, 0 }));
    w = .{};
    try testing.expectError(error.UnexpectedMessage, w.walk(&.{ 4, 0, 0, 1, 24, 13 }));
}
