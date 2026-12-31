// SPDX-License-Identifier: MIT

//! Which tokens of NEW_TOKEN frames were shown already, so that the first use of one can count as proof
//! of its client's address (RFC 9000 §8.1.4: only if replays are prevented).
//!
//! A table of fixed size that the endpoints of all threads of a process share. An entry is 64 bits: 55
//! of the token's random nonce and the hour its token ends in, so no entry has to be taken out: one
//! whose hour is over is free. Eight entries lie in a bucket of one cache line, chosen by other bits of
//! the nonce. A full bucket says "used": a client then waits a round trip as before, and nothing else
//! happens. A token is never called new twice, also when two threads see it at one moment.
//!
//! Hosts do not share the table, so a token says in which one its use is remembered (`id`): the first
//! use lifts the limit only at the process that gave the token out, and not after a restart of it
//! (but for two tables that drew the same 24 bits: one use at each).

const std = @import("std");
const token = @import("token.zig");

pub const UsedTokens = struct {
    buckets: []Bucket,
    /// What tokens given out with this table carry. Never 0: that is a token of a server without one.
    id: u24,

    pub const slots = 8;
    pub const Bucket = struct { entries: [slots]std.atomic.Value(u64) align(64) };

    const used: u64 = 1 << 63;
    const hour_shift = 55;
    const mark_mask: u64 = (1 << hour_shift) - 1;
    /// A token is good from 5 s before it was made until 5 s after its day: its hour, the one after, and
    /// the 25 before.
    const hours_live = 26;
    const tries = 4;

    /// How many buckets hold `tokens` of them at most half full on average, for so many clients that
    /// come back with a token within 25 hours: 16 to 32 octets a token, since the count is a power of
    /// two. About one token in a hundred finds its bucket full even so, and its client waits the round
    /// trip.
    pub fn bucketsFor(tokens: usize) usize {
        return std.math.ceilPowerOfTwo(usize, @max(1, tokens / (slots / 2))) catch unreachable;
    }

    /// `buckets`: a power of two of them, the caller's, emptied here. `random`: drawn anew for each
    /// process, so that hosts which share the token key differ.
    pub fn init(buckets: []Bucket, random: u32) UsedTokens {
        std.debug.assert(std.math.isPowerOfTwo(buckets.len));
        for (buckets) |*b| b.entries = @splat(.init(0));
        const id: u24 = @truncate(random);
        return .{ .buckets = buckets, .id = if (id == 0) 1 else id };
    }

    /// A table that was written before, taken up as it is: `buckets` are the ones an earlier `init` got (a mapping
    /// that several processes share, or one that outlived the process which made it), and `id` is what that
    /// `init` returned, so the tokens given out then are remembered here. Nothing is emptied. Null: `id` is 0,
    /// which no table has, or the count is no power of two.
    ///
    /// What the buckets hold is not checked, and need not be: an entry that nobody wrote says at worst that a
    /// token was used, and its client waits a round trip. **Octets that were lost are another matter**: a token
    /// whose entry is gone counts as new once more, so memory that may have lost writes (a file after a crash of
    /// the machine) is not to be taken up; `init` it.
    pub fn adopt(buckets: []Bucket, id: u24) ?UsedTokens {
        if (id == 0 or buckets.len == 0 or !std.math.isPowerOfTwo(buckets.len)) return null;
        return .{ .buckets = buckets, .id = id };
    }

    /// True once for each token: nobody has shown it here before, and now it is remembered until
    /// `expiry`. `nonce` is the token's own, which nobody but its server can choose; `unix` is now.
    /// False as well when the table has no room for it.
    pub fn firstUse(m: *const UsedTokens, nonce: *const token.Nonce, expiry: i64, unix: i64) bool {
        const bucket = &m.buckets[@intCast(std.mem.readInt(u64, nonce[0..8], .little) & (m.buckets.len - 1))].entries;
        const now = hourOf(unix);
        const mine = used | @as(u64, hourOf(expiry)) << hour_shift | (std.mem.readInt(u64, nonce[8..16], .little) & mark_mask);
        for (0..tries) |_| {
            var free: ?usize = null;
            var was: u64 = 0;
            for (bucket, 0..) |*entry, i| {
                const x = entry.load(.acquire);
                if (x == mine) return false;
                if (free == null and !live(x, now)) {
                    free = i;
                    was = x;
                }
            }
            const i = free orelse return false;
            // Somebody took the place meanwhile, perhaps for this very token: look again.
            if (bucket[i].cmpxchgStrong(was, mine, .seq_cst, .seq_cst) != null) continue;
            // Threads that agree on the hour agree on which places are free, so one of them loses the
            // exchange above. At the turn of an hour they may not: a place is over for the one and not yet
            // for the other, and each takes its own. Whoever then sees the other is not the first. Each
            // writes its place and reads the other's, which only `seq_cst` orders: with less, both could
            // read what was there before (not on x86-64, where the exchange is a full barrier).
            for (bucket, 0..) |*entry, j| {
                if (j != i and entry.load(.seq_cst) == mine) return false;
            }
            return true;
        }
        return false;
    }

    fn hourOf(unix: i64) u8 {
        return @truncate(@as(u64, @bitCast(@divFloor(unix, std.time.s_per_hour))));
    }

    /// Does the entry stand for a token that may still be shown? Hours are counted modulo 256, so an old
    /// entry looks alive again for 26 hours of every 256: a place lost for that long, nothing more.
    fn live(entry: u64, now: u8) bool {
        if (entry & used == 0) return false;
        const hour: u8 = @truncate(entry >> hour_shift);
        return hour +% 1 -% now <= hours_live;
    }
};

const testing = std.testing;

fn nonceOf(bucket: u64, mark: u64) token.Nonce {
    var n: token.Nonce = @splat(0);
    std.mem.writeInt(u64, n[0..8], bucket, .little);
    std.mem.writeInt(u64, n[8..16], mark, .little);
    return n;
}

test "used tokens: each is new once, until its hour is over; then its place is another's" {
    var memory: [4]UsedTokens.Bucket = undefined;
    const m: UsedTokens = .init(&memory, 0x5500_0000);
    // Never 0, whatever was drawn.
    try testing.expectEqual(@as(u24, 1), m.id);
    var other: [1]UsedTokens.Bucket = undefined;
    try testing.expectEqual(@as(u24, 0xabcdef), UsedTokens.init(&other, 0x12abcdef).id);

    const day = token.new_token_seconds;
    const noon: i64 = 1_800_000_000;
    const a = nonceOf(1, 77);
    try testing.expect(m.firstUse(&a, noon + day, noon));
    try testing.expect(!m.firstUse(&a, noon + day, noon));
    // To the end of its day and the five seconds after it.
    try testing.expect(!m.firstUse(&a, noon + day, noon + day + token.skew_seconds));
    // Another token of the same bucket, and the same mark in another bucket.
    try testing.expect(m.firstUse(&nonceOf(1, 78), noon + day, noon));
    try testing.expect(m.firstUse(&nonceOf(2, 77), noon + day, noon));
    // The bits above the 55 of the mark are not part of it, the bits of the bucket above the table's size neither.
    try testing.expect(!m.firstUse(&nonceOf(1, 77 | 1 << 60), noon + day, noon));
    try testing.expect(!m.firstUse(&nonceOf(5, 77), noon + day, noon));

    // A bucket holds eight; the ninth token is not remembered, so it is not new.
    for (0..8) |i| try testing.expect(m.firstUse(&nonceOf(3, 100 + i), noon + day, noon));
    try testing.expect(!m.firstUse(&nonceOf(3, 200), noon + day, noon));
    try testing.expect(!m.firstUse(&nonceOf(3, 200), noon + day, noon));
    // Two hours after their day the places are free, one for each newcomer.
    const later = noon + day + 2 * std.time.s_per_hour;
    for (0..8) |i| try testing.expect(m.firstUse(&nonceOf(3, 300 + i), later + day, later));
    try testing.expect(!m.firstUse(&nonceOf(3, 400), later + day, later));
    for (0..8) |i| try testing.expect(!m.firstUse(&nonceOf(3, 300 + i), later + day, later));
}

test "used tokens: an entry lives through every hour its token is good in, over the turn of the count" {
    // The hour of the expiry is kept modulo 256. A bucket full of tokens made at one moment has no place
    // for a newcomer from five seconds before that moment (a clock behind) to five seconds after their day:
    // made at the first second of an hour the former is 26 hours before the hour kept, made at the last
    // second the latter is one hour after it.
    const day = token.new_token_seconds;
    for (0..300) |h| for ([_]i64{ 0, 3599 }) |second| {
        var memory: [1]UsedTokens.Bucket = undefined;
        const m: UsedTokens = .init(&memory, 9);
        const made: i64 = 1_800_000_000 + @as(i64, @intCast(h)) * 3600 + second;
        for (0..8) |i| try testing.expect(m.firstUse(&nonceOf(0, 1000 + i), made + day, made - token.skew_seconds));
        var t = made - token.skew_seconds;
        while (t < made + day + token.skew_seconds) : (t += 600) {
            try testing.expect(!m.firstUse(&nonceOf(0, 5000), t + day, t));
        }
        try testing.expect(!m.firstUse(&nonceOf(0, 5000), made + 2 * day, made + day + token.skew_seconds));
        // Two hours on all eight are over.
        try testing.expect(m.firstUse(&nonceOf(0, 5000), made + 3 * day, made + day + 2 * 3600));
    };
    // Before the count of seconds began the hours go on downwards.
    var memory: [1]UsedTokens.Bucket = undefined;
    const m: UsedTokens = .init(&memory, 9);
    const early: i64 = -30 * 3600 - 1;
    for (0..8) |i| try testing.expect(m.firstUse(&nonceOf(0, i), early + day, early));
    try testing.expect(!m.firstUse(&nonceOf(0, 9), early + day + 5, early + day + 5));
    try testing.expect(m.firstUse(&nonceOf(0, 9), early + 2 * day + 2 * 3600, early + day + 2 * 3600));
    try testing.expectEqual(@as(u8, 255), UsedTokens.hourOf(-1));
    try testing.expectEqual(@as(u8, 0), UsedTokens.hourOf(0));
    try testing.expectEqual(@as(u8, 1), UsedTokens.hourOf(256 * 3600 + 3600));
}

test "used tokens: how many buckets" {
    try testing.expectEqual(@as(usize, 1), UsedTokens.bucketsFor(0));
    try testing.expectEqual(@as(usize, 1), UsedTokens.bucketsFor(7));
    try testing.expectEqual(@as(usize, 2), UsedTokens.bucketsFor(8));
    try testing.expectEqual(@as(usize, 262_144), UsedTokens.bucketsFor(1_000_000));
    try testing.expectEqual(@as(usize, 64), @sizeOf(UsedTokens.Bucket));
}

test "used tokens: a table taken up again remembers what was used, under the id its tokens carry; one made anew does not" {
    var memory: [4]UsedTokens.Bucket = undefined;
    const first: UsedTokens = .init(&memory, 0x00c0ffee);
    const day = token.new_token_seconds;
    const noon: i64 = 1_800_000_000;
    try testing.expect(first.firstUse(&nonceOf(1, 77), noon + day, noon));

    // The process that made it is gone; the memory stayed.
    const second = UsedTokens.adopt(&memory, first.id).?;
    try testing.expectEqual(first.id, second.id);
    try testing.expectEqual(@as(usize, 4), second.buckets.len);
    try testing.expect(!second.firstUse(&nonceOf(1, 77), noon + day, noon));
    try testing.expect(second.firstUse(&nonceOf(1, 78), noon + day, noon));
    // And what the second one remembers the first one sees: two processes over one mapping.
    try testing.expect(!first.firstUse(&nonceOf(1, 78), noon + day, noon));

    // No table has the id 0, and a count that is no power of two is not one that `init` took.
    try testing.expect(UsedTokens.adopt(&memory, 0) == null);
    try testing.expect(UsedTokens.adopt(memory[0..3], first.id) == null);
    try testing.expect(UsedTokens.adopt(memory[0..0], first.id) == null);
    try testing.expect(UsedTokens.adopt(memory[0..1], first.id) != null);

    // `init` forgets.
    const third: UsedTokens = .init(&memory, 0x00c0ffee);
    try testing.expect(third.firstUse(&nonceOf(1, 77), noon + day, noon));
}

test "used tokens: of threads that show the same tokens at once, one hears that a token is new" {
    const n_threads = 4;
    const n_buckets = 256;
    // Twice as many as there are places, and each thread shows them in the same order.
    const n_tokens = 16 * n_buckets;
    const noon: i64 = 1_800_000_000;
    const buckets = try testing.allocator.alloc(UsedTokens.Bucket, n_buckets);
    defer testing.allocator.free(buckets);
    const m: UsedTokens = .init(buckets, 3);
    // Every place holds a token of three days ago: each is taken from an entry that is over, not from an empty one.
    for (0..UsedTokens.slots * n_buckets) |i| {
        try testing.expect(m.firstUse(&nonceOf(i % n_buckets, 1_000_000 + i), noon - 2 * token.new_token_seconds, noon - 3 * token.new_token_seconds));
    }
    const Worker = struct {
        fn run(memory: *const UsedTokens, firsts: *[n_tokens]std.atomic.Value(u8), start: *std.atomic.Value(bool)) void {
            while (!start.load(.acquire)) std.atomic.spinLoopHint();
            for (0..n_tokens) |i| {
                if (memory.firstUse(&nonceOf(i % n_buckets, i), noon + token.new_token_seconds, noon)) _ = firsts[i].fetchAdd(1, .monotonic);
            }
        }
    };
    const firsts = try testing.allocator.create([n_tokens]std.atomic.Value(u8));
    defer testing.allocator.destroy(firsts);
    firsts.* = @splat(.init(0));
    var start: std.atomic.Value(bool) = .init(false);
    var threads: [n_threads]std.Thread = undefined;
    for (&threads) |*t| t.* = try std.Thread.spawn(.{}, Worker.run, .{ &m, firsts, &start });
    start.store(true, .release);
    for (threads) |t| t.join();
    var once: usize = 0;
    for (firsts) |*f| {
        const n = f.load(.monotonic);
        try testing.expect(n <= 1);
        once += n;
    }
    // Half of them have a place. Fewer are new where two threads met with one token and neither was the first.
    try testing.expect(once <= UsedTokens.slots * n_buckets and once > UsedTokens.slots * n_buckets / 2);
    // And each of those is remembered.
    for (firsts, 0..) |*f, i| {
        if (f.load(.monotonic) == 1) try testing.expect(!m.firstUse(&nonceOf(i % n_buckets, i), noon + token.new_token_seconds, noon));
    }
}
