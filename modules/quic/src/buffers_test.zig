// SPDX-License-Identifier: MIT

//! The receive buffer against a plain octet array, the send buffer against a list of octets with
//! random loss and acknowledgement.

const std = @import("std");
const testing = std.testing;
const Pool = @import("pool.zig").Pool;
const recv_buffer = @import("recv_buffer.zig");
const send_buffer = @import("send_buffer.zig");
const RecvBuffer = recv_buffer.RecvBuffer;
const SendBuffer = send_buffer.SendBuffer;
const Neighbours = @import("sim/neighbours.zig").Neighbours;

const space = 9000;

test "receive buffer against an octet array: any order, overlaps, the first octet wins" {
    try receiveModel(testing.allocator, if (@import("testkit").longForm("QUIC_FUZZ")) 600 else 300);
    var near: Neighbours = .init(testing.allocator);
    defer near.deinit();
    // The second pass is for what neighbouring chunks change, not for new orders.
    try receiveModel(near.allocator(), 150);
}

fn receiveModel(gpa: std.mem.Allocator, seeds: usize) !void {
    var pool = Pool.init(gpa, .{ .chunk_size = 1024, .max_free = 4 });
    defer pool.deinit();
    for (0..seeds) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        var b: RecvBuffer = .empty;
        defer b.deinit(&pool);
        var model: [space]u8 = undefined;
        var have: [space]bool = @splat(false);
        var read: usize = 0;
        var final: ?usize = null;
        // Where the buffer last gave all its chunks back.
        var cleared: usize = 0;
        const total = 1 + r.uintLessThan(usize, space);
        var data: [700]u8 = undefined;
        for (0..80) |step| {
            const off = r.uintLessThan(usize, total);
            const n = @min(r.uintAtMost(usize, data.len), total - off);
            r.bytes(data[0..n]);
            const fin = off + n == total and r.boolean();
            _ = try b.insert(&pool, off, data[0..n], fin, 1 << 20);
            if (fin) final = total;
            for (data[0..n], off..) |x, i| if (!have[i]) {
                have[i] = true;
                model[i] = x;
            };
            var ready = read;
            while (ready < total and have[ready]) ready += 1;
            try testing.expectEqual(@as(u64, ready), b.ready_end);
            var top = ready;
            for (have[ready..total], ready..) |h, i| if (h) {
                top = i + 1;
            };
            try testing.expectEqual(@as(u64, final orelse top), b.high());
            // Ranges are what has arrived beyond the contiguous part.
            var runs: usize = 0;
            for (have[ready..total], ready..) |h, i| {
                if (h and (i == 0 or !have[i - 1])) runs += 1;
            }
            try testing.expectEqual(runs, b.ranges.count());
            if (step % 3 == 0) {
                var want = r.uintAtMost(usize, 2000);
                while (true) {
                    const got = b.readable(&pool);
                    try testing.expectEqual(@min(ready - read, 1024 - read % 1024), got.bytes.len);
                    try testing.expectEqualSlices(u8, model[read..][0..got.bytes.len], got.bytes);
                    try testing.expectEqual(final != null and read + got.bytes.len == final.?, got.fin);
                    const take = @min(want, got.bytes.len);
                    if (take == 0) break;
                    try testing.expectEqual(@as(u64, take), b.consume(&pool, take));
                    read += take;
                    want -= take;
                    if (std.mem.findScalar(bool, have[read..total], true) == null) cleared = read;
                }
            }
            // Chunks exist from the read offset on, where data was written; none once everything
            // buffered was consumed.
            var chunks: usize = 0;
            var c = read / 1024;
            while (c * 1024 < total) : (c += 1) {
                const from = @max(c * 1024, cleared);
                if (std.mem.findScalar(bool, have[from..@max(from, @min(total, (c + 1) * 1024))], true) != null) chunks += 1;
            }
            try testing.expectEqual(chunks, b.chunks.len);
            try testing.expectEqual(chunks, pool.used);
        }
        // Asking for more than there is gives what there is.
        const left = b.ready_end - b.read_off;
        try testing.expectEqual(left, b.consume(&pool, std.math.maxInt(u64)));
    }
}

test "receive buffer: octets that begin two chunks behind the last one leave no chunk between them" {
    var pool = Pool.init(testing.allocator, .{ .chunk_size = 1024 });
    defer pool.deinit();
    var b: RecvBuffer = .empty;
    defer b.deinit(&pool);
    _ = try b.insert(&pool, 0, "a", false, 4096);
    _ = try b.insert(&pool, 2048, "c", false, 4096);
    try testing.expectEqual(@as(u32, 2), b.chunks.len);
    // Then the one between them.
    _ = try b.insert(&pool, 1024, "b", false, 4096);
    try testing.expectEqual(@as(u32, 3), b.chunks.len);
    for (0..3) |i| try testing.expectEqual(@as(u64, i), b.chunks.at(@intCast(i)).index);
}

test "receive buffer: final size rules of RFC 9000 §4.5" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var b: RecvBuffer = .empty;
    defer b.deinit(&pool);
    _ = try b.insert(&pool, 10, "abc", false, 1 << 20);
    // A final size under data already received.
    try testing.expectError(error.FinalSize, b.insert(&pool, 0, "0123456789ab", true, 1 << 20));
    try testing.expectError(error.FinalSize, b.insert(&pool, 12, "", true, 1 << 20));
    try testing.expectEqual(@as(?u64, null), b.finalSize());
    _ = try b.insert(&pool, 13, "", true, 1 << 20);
    try testing.expectEqual(@as(?u64, 13), b.finalSize());
    // Beyond it, or another one.
    try testing.expectError(error.FinalSize, b.insert(&pool, 13, "x", false, 1 << 20));
    try testing.expectError(error.FinalSize, b.insert(&pool, 0, "0123456789abcd", false, 1 << 20));
    try testing.expectError(error.FinalSize, b.insert(&pool, 14, "", true, 1 << 20));
    try testing.expectError(error.FinalSize, b.insert(&pool, 0, "0", true, 1 << 20));
    // The same one again, and data inside it.
    _ = try b.insert(&pool, 13, "", true, 1 << 20);
    _ = try b.insert(&pool, 0, "0123456789", false, 1 << 20);
    const got = b.readable(&pool);
    try testing.expectEqualStrings("0123456789abc", got.bytes);
    try testing.expect(got.fin);
}

test "receive buffer: at most 1000 gaps, and filling one makes room" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var b: RecvBuffer = .empty;
    defer b.deinit(&pool);
    const window = 1 << 19;
    for (0..1000) |i| _ = try b.insert(&pool, 2 * i + 1, "x", false, window);
    try testing.expectEqual(@as(u32, 1000), b.ranges.count());
    try testing.expectError(error.TooManyGaps, b.insert(&pool, 2500, "x", false, window));
    try testing.expectEqual(@as(u32, 1000), b.ranges.count());
    // Growing a range, and data at the read offset, are not a new gap.
    _ = try b.insert(&pool, 2000, "yy", false, window);
    _ = try b.insert(&pool, 0, "a", false, window);
    try testing.expectEqual(@as(u32, 999), b.ranges.count());
    try testing.expectEqual(@as(u64, 2), b.ready_end);
    _ = try b.insert(&pool, 2500, "x", false, window);
    try testing.expectEqual(@as(u32, 1000), b.ranges.count());
}

test "receive buffer: the number of gaps follows the window" {
    try testing.expectEqual(@as(u64, 1000), recv_buffer.maxGaps(0));
    try testing.expectEqual(@as(u64, 1000), recv_buffer.maxGaps(1000 * 1024 + 1023));
    try testing.expectEqual(@as(u64, 6144), recv_buffer.maxGaps(6 << 20));
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var b: RecvBuffer = .empty;
    defer b.deinit(&pool);
    for (0..2048) |i| _ = try b.insert(&pool, 2 * i + 1, "x", false, 2 << 20);
    try testing.expectError(error.TooManyGaps, b.insert(&pool, 5000, "x", false, 2 << 20));
}

test "receive buffer: a tiny fragment that opens a range is marked" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var b: RecvBuffer = .empty;
    defer b.deinit(&pool);
    const x: [128]u8 = @splat('x');
    const window = 1 << 20;
    try testing.expectEqual(.tiny_range, try b.insert(&pool, 1000, x[0..127], false, window));
    try testing.expectEqual(.none, try b.insert(&pool, 2000, &x, false, window));
    // Growing a range and data in order open none.
    try testing.expectEqual(.none, try b.insert(&pool, 1127, "x", false, window));
    try testing.expectEqual(.none, try b.insert(&pool, 0, "x", false, window));
}

test "receive buffer: the CRYPTO bound counts from the read offset" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var b: RecvBuffer = .empty;
    defer b.deinit(&pool);
    try testing.expectError(error.BoundExceeded, b.insertBounded(&pool, 4093, "abcd", 4096));
    try testing.expectEqual(@as(usize, 0), b.chunks.len);
    _ = try b.insertBounded(&pool, 4092, "abcd", 4096);
    _ = try b.insertBounded(&pool, 0, "0123", 4096);
    _ = b.consume(&pool, 4);
    _ = try b.insertBounded(&pool, 4096, "abcd", 4096);
    try testing.expectError(error.BoundExceeded, b.insertBounded(&pool, 4100, "a", 4096));
}

const Released = struct {
    count: usize = 0,
    octets: usize = 0,

    fn call(ctx: ?*anyopaque, bytes: []const u8) void {
        const r: *Released = @ptrCast(@alignCast(ctx.?));
        r.count += 1;
        r.octets += bytes.len;
    }
};

const Frag = struct { offset: u64, len: u64, fin: bool };

test "send buffer: chunks that lie directly behind one another are still two" {
    var near: Neighbours = .init(testing.allocator);
    defer near.deinit();
    for ([_]usize{ 1500, 2048, 1024 }, [_]usize{ 1, 1000, 1024 }) |first, second| {
        var pool = Pool.init(near.allocator(), .{ .chunk_size = 1024 });
        defer pool.deinit();
        const a = try pool.get();
        const c = try pool.get();
        try testing.expectEqual(a + 1024, c);
        @memset(a[0..2048], 0);
        pool.put(c, 0);
        pool.put(a, 0); // the next one out
        var data: [3072]u8 = undefined;
        for (&data, 0..) |*x, i| x.* = @truncate(i * 31 + 7);
        const all = first + second;
        var b: SendBuffer = .empty;
        defer b.deinit(&pool);
        try testing.expectEqual(first, try b.write(&pool, data[0..first], first));
        try testing.expectEqual(second, try b.write(&pool, data[first..all], second));
        try testing.expectEqual(std.math.divCeil(usize, all, 1024), b.pieces.len);
        var out: [3072]u8 = undefined;
        b.copyOut(0, out[0..all]);
        try testing.expectEqualSlices(u8, data[0..all], out[0..all]);
        b.markSent(testing.allocator, b.next(all, all).?);
        try testing.expectEqual(@as(u32, 0), try b.onAcked(&pool, 0, 1000, false));
        try testing.expectEqual(@as(u32, 1024), try b.onAcked(&pool, 1000, 30, false));
        _ = try b.onAcked(&pool, 1030, all - 1030, false);
        try testing.expectEqual(@as(usize, 0), pool.used);
        // Wiped: only the link of the free list is left.
        for ([_][*]u8{ a, c }) |x| try testing.expect(std.mem.allEqual(u8, x[@sizeOf(usize)..1024], 0));
    }
}

test "send buffer against an octet list with random loss and acknowledgement" {
    try sendModel(testing.allocator);
}

test "send buffer against an octet list, its chunks directly behind one another" {
    var near: Neighbours = .init(testing.allocator);
    defer near.deinit();
    try sendModel(near.allocator());
}

fn sendModel(gpa: std.mem.Allocator) !void {
    var pool = Pool.init(gpa, .{ .chunk_size = 1024, .max_free = 4 });
    defer pool.deinit();
    var source: [space]u8 = undefined;
    const seeds: usize = if (@import("testkit").longForm("QUIC_FUZZ")) 600 else 300;
    for (0..seeds) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        r.bytes(&source);
        var b: SendBuffer = .empty;
        var released: Released = .{};
        var borrowed: usize = 0;
        var borrowed_octets: usize = 0;
        var acked: [space]bool = @splat(false);
        var lost: [space]bool = @splat(false);
        var written: usize = 0;
        var sent: usize = 0;
        var fin = false;
        var fin_sent = false;
        var fin_acked = false;
        var fin_lost = false;
        var flight: [64]Frag = undefined;
        var n_flight: usize = 0;
        var out: [800]u8 = undefined;
        var drain = false;
        var steps: usize = 0;
        while (!(drain and b.allAcked())) : (steps += 1) {
            try testing.expect(steps < 100_000);
            if (steps == 150) drain = true;
            if (drain and !fin) {
                fin = true;
                b.fin = true;
            }
            switch (r.uintLessThan(u8, 8)) {
                0 => if (!fin) {
                    const n = @min(r.uintAtMost(usize, 1500), space - written);
                    const room = r.uintAtMost(usize, 1500);
                    const got = try b.write(&pool, source[written..][0..n], room);
                    try testing.expectEqual(@min(n, room), got);
                    written += got;
                },
                1 => if (!fin) {
                    const n = @min(r.uintAtMost(usize, 900), space - written);
                    if (n != 0) {
                        try b.writeBorrowed(&pool, source[written..][0..n], .{ .ctx = &released, .func = Released.call });
                        borrowed += 1;
                        borrowed_octets += n;
                        written += n;
                    }
                },
                2 => if (!drain and r.uintLessThan(u8, 8) == 0) {
                    fin = true;
                    b.fin = true;
                },
                3, 4 => {
                    if (n_flight == flight.len) continue;
                    const max_len = 1 + r.uintLessThan(usize, out.len);
                    const limit = if (drain) space else r.uintAtMost(usize, space);
                    // What the model would send: the lowest lost run, else new data.
                    var want: ?Frag = null;
                    if (std.mem.findScalar(bool, lost[0..written], true)) |i| {
                        var n: usize = 0;
                        while (i + n < written and lost[i + n] and n < max_len) n += 1;
                        want = .{ .offset = i, .len = n, .fin = fin and i + n == written };
                    } else {
                        const n = @min(written - sent, max_len, limit -| sent);
                        const f = fin and sent + n == written and (!fin_sent or fin_lost);
                        if (n != 0 or f) want = .{ .offset = sent, .len = n, .fin = f };
                    }
                    const got = b.next(max_len, limit);
                    try testing.expectEqual(want == null, got == null);
                    const g = got orelse continue;
                    try testing.expectEqual(want.?.offset, g.offset);
                    try testing.expectEqual(want.?.len, g.len);
                    try testing.expectEqual(want.?.fin, g.fin);
                    try testing.expectEqual(g.offset, b.nextOffset());
                    const off: usize = @intCast(g.offset);
                    const len: usize = @intCast(g.len);
                    b.copyOut(off, out[0..len]);
                    try testing.expectEqualSlices(u8, source[off..][0..len], out[0..len]);
                    b.markSent(testing.allocator, .{ .offset = g.offset, .len = g.len, .fin = g.fin });
                    if (std.mem.findScalar(bool, lost[0..written], true) != null) {
                        @memset(lost[off..][0..len], false);
                    } else sent = off + len;
                    if (g.fin) {
                        fin_sent = true;
                        fin_lost = false;
                    }
                    flight[n_flight] = .{ .offset = g.offset, .len = g.len, .fin = g.fin };
                    n_flight += 1;
                },
                else => |op| {
                    if (n_flight == 0) continue;
                    const i = r.uintLessThan(usize, n_flight);
                    const f = flight[i];
                    const off: usize = @intCast(f.offset);
                    const len: usize = @intCast(f.len);
                    // A copy of a fragment may be reported after another of it was.
                    if (r.uintLessThan(u8, 8) != 0) {
                        n_flight -= 1;
                        flight[i] = flight[n_flight];
                    }
                    if (op == 7 and (!drain or r.boolean())) {
                        try b.onLost(testing.allocator, f.offset, f.len, f.fin);
                        for (off..off + len) |k| {
                            if (!acked[k]) lost[k] = true;
                        }
                        if (f.fin and !fin_acked) fin_lost = true;
                    } else {
                        _ = try b.onAcked(&pool, f.offset, f.len, f.fin);
                        @memset(acked[off..][0..len], true);
                        @memset(lost[off..][0..len], false);
                        if (f.fin) {
                            fin_acked = true;
                            fin_lost = false;
                        }
                    }
                },
            }
            var base: usize = 0;
            while (base < written and acked[base]) base += 1;
            try testing.expectEqual(@as(u64, base), b.base);
            try testing.expectEqual(@as(u64, sent), b.sent);
            try testing.expectEqual(@as(u64, written), b.end);
            try testing.expectEqual(std.mem.findScalar(bool, lost[0..written], true) != null, b.hasLost());
            var held: usize = 0;
            var i: u32 = 0;
            while (i < b.pieces.len) : (i += 1) {
                const p = b.pieces.at(i);
                try testing.expect(p.offset + p.len > base or p.len == 0);
                if (p.owned) held += @intCast(p.len);
            }
            try testing.expectEqual(held, b.held);
        }
        try testing.expectEqual(borrowed, released.count);
        try testing.expectEqual(borrowed_octets, released.octets);
        try testing.expectEqual(@as(usize, 0), pool.used);
        try testing.expectEqual(null, b.holes);
        b.deinit(&pool);
        try testing.expectEqual(borrowed, released.count);
    }
}

test "send buffer: reset releases every borrowed piece once and keeps the final size" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var released: Released = .{};
    var b: SendBuffer = .empty;
    _ = try b.write(&pool, "0123456789", 100);
    try b.writeBorrowed(&pool, "abcdef", .{ .ctx = &released, .func = Released.call });
    _ = try b.write(&pool, "xy", 100);
    try b.writeBorrowed(&pool, "ghij", .{ .ctx = &released, .func = Released.call });
    b.markSent(testing.allocator, b.next(13, 100).?);
    _ = try b.onAcked(&pool, 4, 5, false);
    try b.onLost(testing.allocator, 0, 13, false);
    var out: [22]u8 = undefined;
    b.copyOut(0, &out);
    try testing.expectEqualStrings("0123456789abcdefxyghij", &out);
    try testing.expectEqual(@as(u32, 12), b.abort(&pool));
    try testing.expectEqual(@as(usize, 2), released.count);
    try testing.expectEqual(@as(u64, 13), b.sent);
    try testing.expectEqual(@as(u64, 13), b.end);
    try testing.expectEqual(null, b.next(100, 100));
    b.deinit(&pool);
    try testing.expectEqual(@as(usize, 2), released.count);
}

test "pool: chunks handed out again are kept again" {
    var count = std.testing.FailingAllocator.init(testing.allocator, .{});
    var pool = Pool.init(count.allocator(), .{ .max_free = 2 });
    defer pool.deinit();
    for (0..3) |_| {
        const a = try pool.get();
        const b = try pool.get();
        pool.put(a, 0);
        pool.put(b, 0);
    }
    try testing.expectEqual(@as(usize, 2), count.allocations);
}

test "send buffer: a write that runs out of memory part of the way says how much it took" {
    const x: [5000]u8 = @splat('x');
    var partial: usize = 0;
    for (0..8) |fail_at| {
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_at });
        var pool = Pool.init(failing.allocator(), .{});
        defer pool.deinit();
        var b: SendBuffer = .empty;
        defer b.deinit(&pool);
        const n = b.write(&pool, &x, x.len) catch {
            try testing.expectEqual(@as(u64, 0), b.end);
            continue;
        };
        try testing.expectEqual(@as(u64, n), b.end);
        if (n < x.len) partial += 1;
    }
    try testing.expect(partial != 0);
}

test "send buffer: no room for an octet, reports past what was sent, and reports after a reset" {
    var pool = Pool.init(testing.allocator, .{});
    defer pool.deinit();
    var b: SendBuffer = .empty;
    defer b.deinit(&pool);
    _ = try b.write(&pool, "0123456789", 100);
    b.markSent(testing.allocator, b.next(4, 100).?);
    try b.onLost(testing.allocator, 0, 4, false);
    try testing.expectEqual(null, b.next(0, 100));
    // An acknowledgement of more than was sent counts for what was sent.
    _ = try b.onAcked(&pool, 0, 100, false);
    try testing.expectEqual(@as(u64, 4), b.base);

    var c: SendBuffer = .empty;
    defer c.deinit(&pool);
    _ = try c.write(&pool, "0123456789", 100);
    c.markSent(testing.allocator, c.next(4, 100).?);
    _ = c.abort(&pool);
    try testing.expectEqual(c.sent, c.base);
    try c.onLost(testing.allocator, 0, 4, false);
    try testing.expect(!c.hasLost());
}
