// SPDX-License-Identifier: MIT

//! What a connection holds, what it does when there is no memory, and what is left of its keys. With
//! the packets of RFC 9001 appendix A.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const quic = @import("root.zig");
const real = @import("sim/real.zig");
const duo = @import("sim/duo.zig");
const rigmod = @import("sim/rig.zig");
const packet = @import("packet.zig");
const handshake = @import("handshake.zig");
const pool_mod = @import("pool.zig");
const connection = @import("connection.zig");
const quic_crypto = @import("quic-crypto");
const tlsserver = @import("tlsserver");
const Duo = duo.Duo;
const Setup = real.Setup;
const World = real.World;
const Connection = connection.Connection;
const ms = duo.ms;

/// Octets of `c` beside its pool's free chunks, which belong to every connection of that pool.
fn held(count: *const rigmod.Counting, s: *const real.Subject) usize {
    // What only the test needs.
    const test_only = @sizeOf(real.Subject.Held) + @sizeOf(pool_mod.Pool);
    var free = @as(usize, s.pool.free_count) * s.pool.chunk_size;
    for (&s.pool.small) |*l| free += l.count * l.size;
    return count.live - test_only - free;
}

/// std's software AES keeps its key schedules bitsliced, eight times the size.
const soft_aes = @sizeOf(quic_crypto.PacketKey) > 1024;
const Budget = if (soft_aes and @sizeOf(usize) == 8)
    struct { idle: usize = 28 * 1024, half_open: usize = 102 * 1024 }
else if (soft_aes)
    struct { idle: usize = 17 * 1024, half_open: usize = 68 * 1024 }
else
    // 8 KiB and 576 octets: the 192 that recognising a spurious loss took (2026-12-29) did not fit under 8 KiB,
    // nor the bits for the last numbers given up (2026-12-30) under 256 more, which left 5 octets; the 16 for the
    // delay asked of a peer and for the silence that ends a peer's wait (2026-12-31) took 64 more.
    struct { idle: usize = 8 * 1024 + 576, half_open: usize = 36 * 1024 };

test "conn: memory of an idle connection, and of a server in the middle of a handshake" {
    const budget: Budget = .{};
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    var count: [2]rigmod.Counting = @splat(.{ .child = testing.allocator });
    defer for (&count) |*c| c.deinit();
    try d.init(testing.allocator, .{ .client = .{ .world = w }, .allocators = .{ count[0].allocator(), count[1].allocator() } });
    defer d.deinit();
    const s = d.server();
    const stats = testkit.getEnv("QUIC_SIM_STATS") != null;
    if (stats) std.debug.print("server before the first octet: {d}, client: {d}\n", .{ held(&count[1], &d.ends[1]), held(&count[0], &d.ends[0]) });
    _ = try d.send(0);
    try d.deliver(1);
    _ = try d.send(1);
    const half = held(&count[1], &d.ends[1]);
    if (stats) {
        const e = s.tls.?.engine.server;
        std.debug.print("server, half open: {d}: Connection {d}, Handshake {d}, joiner {d}, flight {d}, early keys {d}, chunks {d} of {d}, sent packets {d}, parameters {d}\n", .{
            half,                                                       @sizeOf(Connection), @sizeOf(handshake.Handshake), e.joiner.len,                                                                                                        e.out.len,
            @sizeOf(@typeInfo(@TypeOf(s.keys.before.?)).pointer.child), s.pool.used,         s.pool.chunk_size,            (s.recovery.spaces[0].sent.ring.len + s.recovery.spaces[1].sent.ring.len + s.recovery.spaces[2].sent.ring.len) * 32, @sizeOf(quic.transport_params.Parameters),
        });
        std.debug.print("TLS object: server {d}, client {d}\n", .{ @sizeOf(@TypeOf(e.*)), @sizeOf(@TypeOf(d.client().tls.?.engine.client.*)) });
        inline for (.{ Connection, @TypeOf(s.recovery), @TypeOf(s.streams), @TypeOf(s.keys) }) |T| {
            std.debug.print("{s}:", .{@typeName(T)[@typeName(T).len -| 30..]});
            const info = @typeInfo(T).@"struct";
            inline for (info.field_names, info.field_types) |n, F| if (@sizeOf(F) >= 64) std.debug.print(" {s} {d}", .{ n, @sizeOf(F) });
            std.debug.print("\n", .{});
        }
        std.debug.print("client, waiting: {d}\n", .{held(&count[0], &d.ends[0])});
    }
    try testing.expect(half <= budget.half_open);
    try d.connect();

    // A request and its answer of 100 000 octets, everything read and acknowledged.
    const id = try d.client().openStream(.bidi);
    try d.client().finish(id);
    try d.settle();
    const chunk: [1000]u8 = @splat('a');
    var left: usize = 100_000;
    var got: usize = 0;
    while (got < 100_000) {
        while (left != 0) {
            const n = try s.write(id, chunk[0..@min(chunk.len, left)]);
            if (n == 0) break;
            left -= n;
            if (left == 0) try s.finish(id);
        }
        try d.wait(5 * ms);
        while (d.client().event()) |_| {}
        while (s.event()) |_| {}
        while (try s.acceptStream(.bidi)) |x| s.consume(x, 0);
        while (true) {
            const r = try d.client().peek(id);
            if (r.bytes.len == 0) break;
            got += r.bytes.len;
            const fin = r.fin;
            d.client().consume(id, r.bytes.len);
            if (fin) break;
        }
    }
    try d.wait(5000 * ms);
    for (0..2) |i| {
        while (d.ends[i].c.notice()) |_| {}
        while (d.ends[i].c.event()) |_| {}
        const idle = held(&count[i], &d.ends[i]);
        if (stats) std.debug.print("side {d} idle: {d} ({d} the struct), peak {d}, the pool keeps {d} chunks\n", .{ i, idle, @sizeOf(Connection), count[i].peak, d.ends[i].pool.free_count });
        try testing.expect(idle <= budget.idle);
        try testing.expectEqual(@as(usize, 0), d.ends[i].pool.used);
    }
}

test "conn: memory of an idle client that keeps sessions: the reader of tickets on top, and no TLS object" {
    const budget: Budget = .{};
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    var count: [2]rigmod.Counting = @splat(.{ .child = testing.allocator });
    defer for (&count) |*c| c.deinit();
    try d.init(testing.allocator, .{
        .client = .{ .world = w, .sessions = true },
        .server = .{ .world = w, .tickets = true },
        .allocators = .{ count[0].allocator(), count[1].allocator() },
    });
    defer d.deinit();
    try d.connect();
    try d.wait(5000 * ms);
    const c = d.client();
    while (c.notice()) |_| {}
    while (c.event()) |_| {}
    try testing.expect(w.sessions[0].usable and c.tls == null and c.ticket_reader != null);
    const idle = held(&count[0], &d.ends[0]);
    if (testkit.getEnv("QUIC_SIM_STATS") != null) std.debug.print("client that keeps sessions, idle: {d}, of these the reader of tickets {d}\n", .{ idle, @sizeOf(handshake.Tickets) });
    try testing.expect(idle <= budget.idle + @sizeOf(handshake.Tickets));
}

/// Has no memory for the reader of tickets, and for everything else what its child has.
const NoReader = struct {
    child: std.mem.Allocator,
    refused: usize = 0,

    fn allocator(n: *NoReader) std.mem.Allocator {
        return .{ .ptr = n, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const n: *NoReader = @ptrCast(@alignCast(ctx));
        if (len == @sizeOf(handshake.Tickets)) {
            n.refused += 1;
            return null;
        }
        return n.child.rawAlloc(len, a, ra);
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const n: *NoReader = @ptrCast(@alignCast(ctx));
        n.child.rawFree(mem, a, ra);
    }
};

test "conn: without memory for the reader of tickets a client goes on, and keeps none of those that come" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    var none: NoReader = .{ .child = testing.allocator };
    try d.init(testing.allocator, .{ .client = .{ .world = w, .sessions = true }, .server = .{ .world = w }, .allocators = .{ none.allocator(), null } });
    defer d.deinit();
    try d.connect();
    const c = d.client();
    try testing.expectEqual(@as(usize, 1), none.refused);
    try testing.expect(c.state == .confirmed and c.tls == null and c.ticket_reader == null);
    // An hour, the ticket "t", no extension.
    try d.attack(1, &.{.{ .crypto = .{ .offset = 0, .data = "\x04\x00\x00\x0f\x00\x00\x0e\x10\x00\x00\x00\x00\x01n\x00\x01t\x00\x00" } }}, .{ .pad_to = 50 });
    try testing.expect(!c.isOver() and !w.sessions[0].usable);
    try testing.expectEqual(@as(u32, 1), c.tickets);
}

test "conn: no memory at any step: the connection ends with INTERNAL_ERROR, or never starts" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    var failed: [2]usize = .{ 0, 0 };
    var unborn: usize = 0;
    var survived: usize = 0;
    for ([_]u1{ 0, 1 }) |side| {
        var at: usize = 0;
        while (true) : (at += 1) {
            errdefer std.debug.print("side {d}, allocation {d}\n", .{ side, at });
            var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = at });
            var allocators: [2]?std.mem.Allocator = .{ null, null };
            allocators[side] = failing.allocator();
            const setup: Setup = .{ .world = w, .client_auth = true, .new_token = true };
            d.init(testing.allocator, .{ .client = setup, .allocators = allocators }) catch |e| {
                try testing.expectEqual(error.OutOfMemory, e);
                unborn += 1;
                continue;
            };
            defer d.deinit();
            try d.wait(100 * ms);
            d.server().sendNewToken("a token") catch {};
            const data: [3000]u8 = @splat('d');
            if (d.client().openStream(.bidi)) |id| {
                _ = d.client().write(id, &data) catch 0;
                d.client().finish(id) catch {};
                try d.wait(50 * ms);
                while (d.server().acceptStream(.bidi) catch null) |x| {
                    if (d.server().peek(x)) |r| d.server().consume(x, r.bytes.len) else |_| {}
                    _ = d.server().write(x, &data) catch 0;
                    d.server().finish(x) catch {};
                }
            } else |_| {}
            try d.wait(100 * ms);
            if (!failing.has_induced_failure) {
                for (&d.ends) |*e| try testing.expect(e.c.state == .confirmed);
                break;
            }
            const c = d.ends[side].c;
            // Every number a packet was protected with has been noted, or it might be used again under
            // the same key. (One key all the time: nobody updates here.)
            const sealed = c.keys.sealed;
            for ([_]u64{ sealed[0], sealed[2], sealed[1] + sealed[3] }, &c.recovery.spaces) |n, *space| {
                try testing.expectEqual(space.next - (if (space.skips) |k| k.count - 1 else 0), n);
            }
            if (c.isOver()) {
                try testing.expectEqual(@as(?quic.TransportError, .internal_error), d.fault(side));
                failed[side] += 1;
            } else survived += 1;
            // Its close is heard, or it could not even be made.
            try d.wait(60_000 * ms);
            try testing.expect(d.client().finished() and d.server().finished());
        }
    }
    if (testkit.getEnv("QUIC_SIM_STATS") != null) std.debug.print("no memory: {d} never began, {d} clients and {d} servers closed, {d} went on\n", .{ unborn, failed[0], failed[1], survived });
    try testing.expect(unborn > 5 and failed[0] > 5 and failed[1] > 5);
}

/// Fails one allocation of a connection and says what it was for. Nothing grows in place.
const Growth = struct {
    child: std.mem.Allocator,
    c: ?*const Connection = null,
    /// Counted from when `c` was set.
    fail_at: usize = std.math.maxInt(usize),
    n: usize = 0,
    /// Only `transmit` makes the tables grow; a `write` may ask for blocks of the same size.
    sending: bool = false,
    failed: Kind = .none,

    const Kind = enum { none, ring, frames, other };

    fn allocator(g: *Growth) std.mem.Allocator {
        return .{ .ptr = g, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const g: *Growth = @ptrCast(@alignCast(ctx));
        if (g.c) |c| {
            g.n += 1;
            if (g.n - 1 == g.fail_at) {
                const ring = &c.recovery.spaces[2].sent;
                const frames = &c.streams.descs;
                const frame_size = @sizeOf(@typeInfo(@TypeOf(frames.items)).pointer.child);
                g.failed = if (!g.sending)
                    .other
                else if (ring.len == ring.ring.len and len == 2 * ring.ring.len * 32)
                    .ring
                else if (frames.items.len == frames.capacity and frames.capacity != 0 and len > frames.capacity * frame_size and len % frame_size == 0)
                    .frames
                else
                    .other;
                return null;
            }
        }
        return g.child.rawAlloc(len, a, ra);
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const g: *Growth = @ptrCast(@alignCast(ctx));
        g.child.rawFree(mem, a, ra);
    }
};

test "conn: the tables of packets and frames in flight grow under load, shrink after it, and may fail to grow" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    // How often each kind of growth was refused.
    var ring_failed: usize = 0;
    var frames_failed: usize = 0;
    var lived: usize = 0;
    var at: usize = 0;
    while (true) : (at += 1) {
        errdefer std.debug.print("allocation {d}\n", .{at});
        var g: Growth = .{ .child = testing.allocator, .fail_at = at };
        try d.init(testing.allocator, .{ .client = .{ .world = w }, .allocators = .{ g.allocator(), null } });
        defer d.deinit();
        try d.connect();
        try d.wait(2000 * ms);
        const c = d.client();
        const ring = &c.recovery.spaces[2].sent;
        try testing.expectEqual(@as(usize, 8), ring.ring.len);
        try testing.expect(c.streams.descs.capacity <= 8);
        g.c = c;

        var opened: [4]quic.StreamId = undefined;
        var ids: []quic.StreamId = opened[0..0];
        while (ids.len < opened.len) {
            opened[ids.len] = c.openStream(.uni) catch break;
            ids.len += 1;
        }
        const data: [400]u8 = @splat('g');
        var most: [2]usize = .{ 0, 0 };
        var written: usize = 0;
        var read: usize = 0;
        // No memory for the octets themselves is an error of the call, not of the connection.
        for (0..6) |_| {
            for (0..40) |_| for (ids) |id| {
                written += c.write(id, &data) catch 0;
            };
            g.sending = true;
            _ = try d.send(0);
            g.sending = false;
            most = .{ @max(most[0], ring.ring.len), @max(most[1], c.streams.descs.capacity) };
            try d.deliver(1);
            read += try readAll(d.server(), ids);
            _ = try d.send(1);
            try d.deliver(0);
            d.now += 30 * ms;
        }
        g.c = null;
        if (g.failed == .none) {
            try testing.expect(most[0] >= 32 and most[1] >= 32);
            try d.wait(5000 * ms);
            try testing.expectEqual(@as(usize, 8), ring.ring.len);
            try testing.expect(c.streams.descs.capacity <= 8);
            break;
        }
        switch (g.failed) {
            .ring => ring_failed += 1,
            .frames => frames_failed += 1,
            .none, .other => {},
        }
        // Without a place for the packet there is no packet. Without one for a frame the packet goes with
        // the frames it has, and only a packet that would have none ends the connection.
        if (g.failed == .ring) try testing.expect(c.isOver());
        if (c.isOver()) {
            try testing.expectEqual(@as(?quic.TransportError, .internal_error), d.fault(0));
        } else {
            for (0..40) |_| {
                try d.wait(50 * ms);
                read += try readAll(d.server(), ids);
            }
            try testing.expectEqual(written, read);
            if (g.failed == .frames) lived += 1;
        }
        try d.wait(60_000 * ms);
        try testing.expect(d.client().finished() and d.server().finished());
    }
    try testing.expect(ring_failed >= 2 and frames_failed >= 2 and lived >= 1);
}

fn readAll(c: *Connection, ids: []const quic.StreamId) !usize {
    var n: usize = 0;
    while (try c.acceptStream(.uni)) |_| {}
    for (ids) |id| while (c.peek(id)) |r| {
        if (r.bytes.len == 0) break;
        n += r.bytes.len;
        c.consume(id, r.bytes.len);
    } else |_| {};
    return n;
}

// ── keys ────────────────────────────────────────────────────────────────────

/// Looks for key octets in every block as it is freed.
pub const Watching = struct {
    child: std.mem.Allocator,
    needles: std.ArrayList([32]u8) = .empty,
    found: usize = 0,
    freed: usize = 0,

    pub fn allocator(w: *Watching) std.mem.Allocator {
        return .{ .ptr = w, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    /// Every 32 octets of `bytes` that look like part of a key.
    pub fn watch(w: *Watching, bytes: []const u8) !void {
        var i: usize = 0;
        while (i + 32 <= bytes.len) : (i += 16) {
            const x = bytes[i..][0..32];
            var seen: [256]bool = @splat(false);
            var kinds: usize = 0;
            for (x) |b| {
                kinds += @intFromBool(!seen[b]);
                seen[b] = true;
            }
            if (kinds >= 20) try w.needles.append(testing.allocator, x.*);
        }
    }

    pub fn look(w: *const Watching, bytes: []const u8) usize {
        var n: usize = 0;
        for (w.needles.items) |*x| n += @intFromBool(std.mem.find(u8, bytes, x) != null);
        return n;
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const w: *Watching = @ptrCast(@alignCast(ctx));
        return w.child.rawAlloc(len, a, ra);
    }
    // Always a new block, so that the old one is looked at.
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, mem: []u8, a: std.mem.Alignment, ra: usize) void {
        const w: *Watching = @ptrCast(@alignCast(ctx));
        const n = w.look(mem);
        if (n != 0 and w.found == 0) std.debug.print("{d} in a block of {d}\n", .{ n, mem.len });
        w.found += n;
        w.freed += 1;
        w.child.rawFree(mem, a, ra);
    }
};

test "conn: no key outlives its level, an update or the connection" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    var watch: [2]Watching = @splat(.{ .child = testing.allocator });
    defer for (&watch) |*x| x.needles.deinit(testing.allocator);
    try d.init(testing.allocator, .{ .client = .{ .world = w }, .allocators = .{ watch[0].allocator(), watch[1].allocator() } });
    var live = true;
    defer if (live) d.deinit();

    for (&watch, &d.ends) |*x, *e| try x.watch(std.mem.asBytes(&e.c.keys.before.?.initial));
    for (0..6) |_| for ([_]u1{ 0, 1 }) |from| {
        _ = try d.send(from);
        try d.deliver(from ^ 1);
        for (&watch, &d.ends) |*x, *e| {
            const k = &e.c.keys;
            if (k.has(.read, .handshake)) try x.watch(std.mem.asBytes(&k.before.?.handshake));
        }
    };
    try d.connect();
    // Initial and Handshake: gone from the connection, and from the block they were in.
    for (&watch, &d.ends) |*x, *e| {
        try testing.expect(x.needles.items.len > 10);
        try testing.expectEqual(@as(usize, 0), x.look(std.mem.asBytes(e.c)));
        try testing.expectEqual(@as(usize, 0), x.found);
        try x.watch(std.mem.asBytes(&e.c.keys.write));
        try x.watch(std.mem.asBytes(&e.c.keys.read));
        try x.watch(std.mem.asBytes(&e.c.keys.read_odd));
        try x.watch(e.c.keys.write_secret[0..32]);
        try x.watch(e.c.keys.read_secret[0..32]);
        // They are found while they are in use: the search sees them.
        try testing.expect(x.look(std.mem.asBytes(e.c)) > 5);
    }
    // Two updates replace both packet keys and both secrets; the header keys stay.
    const old_header = [2][]const u8{ std.mem.asBytes(&d.client().keys.write.header), std.mem.asBytes(&d.client().keys.read.header) };
    for (0..2) |_| {
        const phase = d.client().keys.write_phase;
        d.client().updateKeys();
        d.client().ping_owed = true;
        try d.wait(100 * ms);
        d.client().ping_owed = true;
        try d.wait(4000 * ms);
        try testing.expect(d.client().keys.write_phase != phase and d.client().keys.other == .next);
    }
    const rest = watch[0].look(std.mem.asBytes(d.client()));
    var header: usize = 0;
    for (old_header) |h| header += watch[0].look(h);
    try testing.expectEqual(header, rest);

    for (&watch, &d.ends) |*x, *e| {
        try x.watch(std.mem.asBytes(&e.c.keys.write));
        try x.watch(e.c.keys.read_secret[0..32]);
    }
    live = false;
    d.deinit();
    for (&watch) |*x| {
        errdefer std.debug.print("found {d}, freed {d}, looked for {d}\n", .{ x.found, x.freed, x.needles.items.len });
        try testing.expect(x.found == 0 and x.freed > 15);
    }
}

// ── RFC 9001 appendix A ─────────────────────────────────────────────────────

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    @setEvalBranchQuota(100_000);
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

const a2_crypto = hex("060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868" ++
    "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578" ++
    "616d706c652e636f6dff01000100000a00080006001d00170018001000070005" ++
    "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba" ++
    "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400" ++
    "0d0010000e0403050306030203080408050806002d00020101001c0002400100" ++
    "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000" ++
    "75300901100f088394c8f03e51570806048000ffff");
const a3_packet = hex("cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a" ++
    "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3" ++
    "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84" ++
    "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4" ++
    "2158407dd074ee");

test "conn: the Initials of RFC 9001 appendix A go through receive" {
    const w: *World = try .create(testing.allocator);
    defer w.destroy();
    const cid = quic.Cid.init(&hex("8394c8f03e515708")) catch unreachable;
    const setup: Setup = .{ .world = w, .original = cid, .client_cid_len = 0 };

    // A.2, protected as the RFC has it.
    var s: quic_crypto.InitialSecrets = undefined;
    quic_crypto.deriveInitialSecrets(&s, cid.slice());
    var k: quic_crypto.Keys = undefined;
    try k.initInto(.aes_128_gcm_sha256, .v1, &s.client_initial_secret);
    var plain: [1162]u8 = @splat(0);
    plain[0..a2_crypto.len].* = a2_crypto;
    var wire: [1200]u8 = undefined;
    const header = hex("c300000001088394c8f03e5157080000449e00000002");
    wire[0..22].* = header;
    _ = try k.packet.seal(2, &header, &plain, wire[22..]);
    try quic_crypto.headerprot.apply(&wire, .long, 18, 4, k.header.mask(wire[22..38]));
    try testing.expectEqualSlices(u8, &hex("c000000001088394c8f03e5157080000449e7b9aec34"), wire[0..22]);
    try testing.expectEqualSlices(u8, &hex("e221af44860018ab0856972e194cd934"), wire[1184..]);

    const d = try testing.allocator.create(Duo);
    defer testing.allocator.destroy(d);
    try d.init(testing.allocator, .{ .client = setup });
    defer d.deinit();
    d.hit(1, &wire);
    const server = d.server();
    try testing.expectEqual(@as(u64, 1), server.stats.packets_received);
    // Read to its end by TLS: it has no signature algorithm for our Ed25519 key.
    try testing.expectEqual(@as(?quic.TransportError, .fromAlert(40)), d.fault(1));

    // A.3: a ServerHello with a share for somebody else, well formed all the same.
    _ = try d.send(0);
    var reply = a3_packet;
    d.hit(0, &reply);
    const client = d.client();
    try testing.expectEqual(@as(u64, 1), client.stats.packets_received);
    try testing.expectEqualSlices(u8, &hex("f067a5502a4262b5"), client.remote_ids.cid().slice());
    try testing.expect(client.keys.has(.read, .handshake) and !client.isOver());
}
