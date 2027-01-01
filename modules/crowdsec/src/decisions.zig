// SPDX-License-Identifier: MIT

//! `Decisions`: addresses and prefixes with a verdict and an end, for many readers and one writer.
//!
//! A question (`find`) is asked when a connection is accepted, so it takes no memory and waits for nobody but a
//! writer that changes one entry. An address may have many decisions, each with an end of its own, and a daemon ends
//! them one by one by their number; so each is kept, and the answer is the gravest one that has not ended.
//!
//! The table is a hash table with a chain for each place. A chain is kept in the order of the answer, the gravest
//! and among those the longest first, so the first one that fits is it. Prefixes are found by asking once for each
//! length that is there at all: a list of addresses and a few prefixes costs two or three looks.

const std = @import("std");
const keyedhash = @import("keyedhash");
const netaddr = @import("netaddr");

/// What is to happen, by gravity. A type the module does not know (an installation may have its own) is `other`.
pub const Kind = enum(u8) {
    other,
    captcha,
    ban,

    pub fn of(text: []const u8) Kind {
        if (std.ascii.eqlIgnoreCase(text, "ban")) return .ban;
        if (std.ascii.eqlIgnoreCase(text, "captcha")) return .captcha;
        return .other;
    }
};

pub const Verdict = struct {
    kind: Kind,
    /// The decision's number in the daemon.
    id: u64,
    /// Who decided, for `Decisions.originName`.
    origin: u8,
    /// What the decision is about: the address itself, or a prefix it is in.
    prefix: netaddr.Prefix,
    /// What is left of it.
    left_ms: u64,
};

pub const Decision = struct {
    prefix: netaddr.Prefix,
    kind: Kind,
    id: u64,
    /// From `Decisions.origin`; a number that is not from there is "other".
    origin: u8 = 0,
    /// On the clock the questions are asked by.
    until_ms: u64,
};

pub const Put = enum {
    added,
    /// The number was there, and is what was said now.
    updated,
    /// `max` are there. It was not put in.
    full,
    /// There is no memory for one more. It was not put in.
    no_memory,
};

/// Origins with a name of their own; the ones after them, and the first place, are "other".
pub const max_origins = 32;
const max_origin_len = 64;

const none = std.math.maxInt(u32);
const lengths = 129;

const Record = struct {
    /// Masked, and an IPv4 address in its mapped form.
    key: [16]u8,
    id: u64,
    until_ms: u64,
    next: u32,
    /// As of an IPv6 prefix: an IPv4 one has 96 more.
    bits: u8,
    kind: Kind,
    origin: u8,
    used: bool,

    fn before(a: *const Record, b: *const Record) bool {
        if (a.kind != b.kind) return @backingInt(a.kind) > @backingInt(b.kind);
        return a.until_ms > b.until_ms;
    }
};

const Table = struct {
    heads: []u32 = &.{},
    records: []Record = &.{},
    free: u32 = none,
    count: u32 = 0,
    of_length: [lengths]u32 = @splat(0),
    present: std.StaticBitSet(lengths) = .empty,
    /// By origin, and IPv4 (0) or IPv6 (1).
    active: [max_origins][2]u32 = @splat(@splat(0)),

    fn deinit(t: *Table, allocator: std.mem.Allocator) void {
        allocator.free(t.heads);
        allocator.free(t.records);
        t.* = undefined;
    }

    /// An empty table for `capacity` records, a power of two.
    fn init(allocator: std.mem.Allocator, capacity: u32) std.mem.Allocator.Error!Table {
        const heads = try allocator.alloc(u32, capacity);
        errdefer allocator.free(heads);
        const records = try allocator.alloc(Record, capacity);
        @memset(heads, none);
        for (records, 1..) |*r, next| {
            r.used = false;
            r.next = if (next == records.len) none else @intCast(next);
        }
        return .{ .heads = heads, .records = records, .free = 0 };
    }

    fn headOf(t: *const Table, hash: *const keyedhash.Key, key: *const [16]u8, bits: u8) *u32 {
        return &t.heads[@intCast(hash.hashTagged(bits, key) & (t.heads.len - 1))];
    }

    /// There is a free record.
    fn insert(t: *Table, hash: *const keyedhash.Key, new: Record) void {
        const i = t.free;
        t.free = t.records[i].next;
        t.records[i] = new;
        const r = &t.records[i];
        var link = t.headOf(hash, &r.key, r.bits);
        while (link.* != none and !r.before(&t.records[link.*])) link = &t.records[link.*].next;
        r.next = link.*;
        link.* = i;
        t.count += 1;
        t.of_length[r.bits] += 1;
        t.present.set(r.bits);
        t.active[r.origin][@intFromBool(!isV4(r))] += 1;
    }

    fn remove(t: *Table, hash: *const keyedhash.Key, key: *const [16]u8, bits: u8, id: u64) bool {
        if (t.heads.len == 0) return false;
        var link = t.headOf(hash, key, bits);
        while (link.* != none) : (link = &t.records[link.*].next) {
            const r = &t.records[link.*];
            if (r.id != id or r.bits != bits or !std.mem.eql(u8, &r.key, key)) continue;
            t.unlink(link);
            return true;
        }
        return false;
    }

    fn unlink(t: *Table, link: *u32) void {
        const i = link.*;
        const r = &t.records[i];
        link.* = r.next;
        t.active[r.origin][@intFromBool(!isV4(r))] -= 1;
        t.of_length[r.bits] -= 1;
        if (t.of_length[r.bits] == 0) t.present.unset(r.bits);
        t.count -= 1;
        r.used = false;
        r.next = t.free;
        t.free = i;
    }

    fn isV4(r: *const Record) bool {
        return r.bits >= 96 and (netaddr.Ip{ .v6 = r.key }).isIpv4Mapped();
    }

    fn find(t: *const Table, hash: *const keyedhash.Key, address: netaddr.Ip, now_ms: u64) ?*const Record {
        const plain = address.unmap();
        const whole = plain.as16();
        var best: ?*const Record = null;
        var it = t.present.iterator(.{ .direction = .reverse });
        while (it.next()) |n| {
            const bits: u8 = @intCast(n);
            // An IPv6 prefix that is shorter says nothing of IPv4, though `::ffff:0:0/96` lies in it.
            if (plain == .v4 and bits < 96) break;
            const key = masked(whole, bits);
            var i = t.headOf(hash, &key, bits).*;
            while (i != none) : (i = t.records[i].next) {
                const r = &t.records[i];
                if (r.until_ms <= now_ms or r.bits != bits or !std.mem.eql(u8, &r.key, &key)) continue;
                if (best == null or r.before(best.?)) best = r;
                break;
            }
            // Nothing is graver. The narrowest one is as good as any.
            if (best) |b| if (b.kind == .ban) break;
        }
        return best;
    }
};

fn masked(key: [16]u8, bits: u8) [16]u8 {
    return (netaddr.Prefix{ .addr = .{ .v6 = key }, .bits = bits }).masked().addr.v6;
}

/// The key and the length of a prefix in the table. One that is longer than its address is the whole address, as
/// `netaddr.Prefix.masked` has it.
fn place(prefix: netaddr.Prefix) struct { [16]u8, u8 } {
    const bits = if (prefix.addr == .v4) @as(u8, @min(prefix.bits, 32)) + 96 else @min(prefix.bits, 128);
    return .{ masked(prefix.addr.as16(), bits), bits };
}

fn prefixOf(r: *const Record) netaddr.Prefix {
    if (Table.isV4(r)) return .{ .addr = (netaddr.Ip{ .v6 = r.key }).unmap(), .bits = r.bits - 96 };
    return .{ .addr = .{ .v6 = r.key }, .bits = r.bits };
}

/// Many readers or one writer, held for a few steps. Nobody sleeps with it.
const Lock = struct {
    state: std.atomic.Value(u32) = .init(0),

    const writing: u32 = 1 << 31;

    fn read(l: *Lock) void {
        var wait: Wait = .{};
        while (true) {
            if (l.state.fetchAdd(1, .acquire) & writing == 0) return;
            _ = l.state.fetchSub(1, .monotonic);
            while (l.state.load(.monotonic) & writing != 0) wait.turn();
        }
    }

    fn readDone(l: *Lock) void {
        _ = l.state.fetchSub(1, .release);
    }

    /// One writer at a time is the caller's to see to.
    fn write(l: *Lock) void {
        var wait: Wait = .{};
        var seen = l.state.fetchOr(writing, .acquire);
        while (seen & ~writing != 0) : (seen = l.state.load(.acquire)) wait.turn();
    }

    fn writeDone(l: *Lock) void {
        _ = l.state.fetchAnd(~writing, .release);
    }

    const Wait = struct {
        turns: u32 = 0,

        fn turn(w: *Wait) void {
            w.turns += 1;
            // The one that holds it may have lost its processor to us.
            if (w.turns % 64 == 0) std.Thread.yield() catch {} else std.atomic.spinLoopHint();
        }
    };
};

/// Every function that changes something is for one thread at a time; `find`, `count`, `active` and `originName`
/// are for any, also while that one is at work.
pub const Decisions = struct {
    gpa: std.mem.Allocator,
    hash: keyedhash.Key,
    /// Decisions at once.
    max: u32,
    lock: Lock = .{},
    table: Table = .{},
    names: [max_origins][max_origin_len]u8 = undefined,
    name_lens: [max_origins]u8 = undefined,
    names_len: std.atomic.Value(u8) = .init(1),

    /// Takes no memory until something is put in, and then grows by doubling: a decision takes 44 octets, in a table of up to twice as many.
    pub fn init(allocator: std.mem.Allocator, max: u32) Decisions {
        return .{ .gpa = allocator, .hash = .local(), .max = max };
    }

    pub fn deinit(d: *Decisions) void {
        d.table.deinit(d.gpa);
        d.* = undefined;
    }

    /// The gravest verdict about `address` that has not ended at `now_ms`; of two alike the one about the narrower prefix
    /// for a ban, and the one that lasts longer for the others. Takes no memory and does not sleep.
    pub fn find(d: *Decisions, address: netaddr.Ip, now_ms: u64) ?Verdict {
        d.lock.read();
        defer d.lock.readDone();
        const r = d.table.find(&d.hash, address, now_ms) orelse return null;
        return .{ .kind = r.kind, .id = r.id, .origin = r.origin, .prefix = prefixOf(r), .left_ms = r.until_ms - now_ms };
    }

    /// Decisions that are there, also those that have ended and were not swept yet.
    pub fn count(d: *Decisions) u32 {
        d.lock.read();
        defer d.lock.readDone();
        return d.table.count;
    }

    /// Of one origin, about IPv4 (0) and IPv6 (1).
    pub fn active(d: *Decisions, which: u8) [2]u32 {
        if (which >= max_origins) return .{ 0, 0 };
        d.lock.read();
        defer d.lock.readDone();
        return d.table.active[which];
    }

    pub fn put(d: *Decisions, decision: Decision) Put {
        return d.putInto(&d.table, &d.lock, decision);
    }

    /// Whether it was there.
    pub fn drop(d: *Decisions, prefix: netaddr.Prefix, id: u64) bool {
        const key, const bits = place(prefix);
        d.lock.write();
        defer d.lock.writeDone();
        return d.table.remove(&d.hash, &key, bits, id);
    }

    /// Takes out what has ended, a few at a time so that no question waits for all of them. Returns how many.
    pub fn sweep(d: *Decisions, now_ms: u64) u32 {
        const at_once = 256;
        var n: u32 = 0;
        var from: usize = 0;
        while (from < d.table.records.len) : (from += at_once) {
            d.lock.write();
            defer d.lock.writeDone();
            for (d.table.records[from..@min(from + at_once, d.table.records.len)]) |*r| {
                if (!r.used or r.until_ms > now_ms) continue;
                _ = d.table.remove(&d.hash, &r.key, r.bits, r.id);
                n += 1;
            }
        }
        return n;
    }

    /// The place of an origin's name; 0, which is "other", when there are too many or the name is too long.
    pub fn origin(d: *Decisions, name: []const u8) u8 {
        const len = d.names_len.load(.monotonic);
        for (1..len) |i| if (std.mem.eql(u8, name, d.names[i][0..d.name_lens[i]])) return @intCast(i);
        if (len == max_origins or name.len == 0 or name.len > max_origin_len) return 0;
        @memcpy(d.names[len][0..name.len], name);
        d.name_lens[len] = @intCast(name.len);
        d.names_len.store(len + 1, .release);
        return len;
    }

    pub fn originName(d: *const Decisions, which: u8) []const u8 {
        if (which == 0 or which >= d.names_len.load(.acquire)) return "other";
        return d.names[which][0..d.name_lens[which]];
    }

    pub fn originCount(d: *const Decisions) u8 {
        return d.names_len.load(.acquire);
    }

    /// A set that takes the place of this one in one step when it is whole; until then nobody sees it.
    pub const Fresh = struct {
        d: *Decisions,
        table: Table = .{},

        pub fn put(f: *Fresh, decision: Decision) Put {
            return f.d.putInto(&f.table, null, decision);
        }

        /// Not after `install`.
        pub fn discard(f: *Fresh) void {
            f.table.deinit(f.d.gpa);
            f.* = undefined;
        }

        pub fn install(f: *Fresh) void {
            f.d.replace(f.table);
            f.* = undefined;
        }
    };

    pub fn fresh(d: *Decisions) Fresh {
        return .{ .d = d };
    }

    fn replace(d: *Decisions, table: Table) void {
        d.lock.write();
        var old = d.table;
        d.table = table;
        d.lock.writeDone();
        // Whoever read it has ended.
        old.deinit(d.gpa);
    }

    fn putInto(d: *Decisions, t: *Table, lock: ?*Lock, decision: Decision) Put {
        const key, const bits = place(decision.prefix);
        const new: Record = .{
            .key = key,
            .id = decision.id,
            .until_ms = decision.until_ms,
            .next = none,
            .bits = bits,
            .kind = decision.kind,
            .origin = if (decision.origin < max_origins) decision.origin else 0,
            .used = true,
        };
        {
            if (lock) |l| l.write();
            defer if (lock) |l| l.writeDone();
            if (t.remove(&d.hash, &key, bits, decision.id)) {
                t.insert(&d.hash, new);
                return .updated;
            }
        }
        if (t.count >= d.max) return .full;
        if (t.free == none) {
            // Only this thread changes the table, so it can be read while others read it.
            var bigger = Table.init(d.gpa, @max(64, @as(u32, @intCast(t.records.len)) * 2)) catch return .no_memory;
            for (t.records) |r| bigger.insert(&d.hash, r);
            if (lock != null) d.replace(bigger) else {
                t.deinit(d.gpa);
                t.* = bigger;
            }
        }
        if (lock) |l| l.write();
        defer if (lock) |l| l.writeDone();
        t.insert(&d.hash, new);
        return .added;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const gpa = testing.allocator;

fn ip(text: []const u8) netaddr.Ip {
    return netaddr.parseIp(text).?;
}

fn net(text: []const u8) netaddr.Prefix {
    return netaddr.parsePrefix(text) orelse {
        const a = ip(text);
        return .{ .addr = a, .bits = a.bitLen() };
    };
}

test "an address, a prefix, and what lies beside them" {
    var d: Decisions = .init(gpa, 100);
    defer d.deinit();
    try testing.expectEqual(null, d.find(ip("192.0.2.1"), 0));
    try testing.expectEqual(.added, d.put(.{ .prefix = net("192.0.2.1"), .kind = .ban, .id = 1, .until_ms = 1000 }));
    try testing.expectEqual(.added, d.put(.{ .prefix = net("198.51.100.77/24"), .kind = .ban, .id = 2, .until_ms = 1000 }));
    try testing.expectEqual(.added, d.put(.{ .prefix = net("2001:db8::1"), .kind = .ban, .id = 3, .until_ms = 1000 }));
    try testing.expectEqual(.added, d.put(.{ .prefix = net("2001:db8:1::/48"), .kind = .ban, .id = 4, .until_ms = 1000 }));
    const cases = [_]struct { []const u8, ?u64 }{
        .{ "192.0.2.1", 1 },
        .{ "::ffff:192.0.2.1", 1 },
        .{ "192.0.2.2", null },
        .{ "198.51.100.0", 2 },
        .{ "198.51.100.255", 2 },
        .{ "198.51.101.0", null },
        .{ "::ffff:198.51.100.9", 2 },
        .{ "2001:db8::1", 3 },
        .{ "2001:db8::2", null },
        .{ "2001:db8:1:ffff::9", 4 },
        .{ "2001:db8:2::", null },
        .{ "::192.0.2.1", null },
    };
    for (cases) |c| {
        const got = d.find(ip(c[0]), 999);
        try testing.expectEqual(c[1], if (got) |v| v.id else null);
    }
    const v = d.find(ip("198.51.100.9"), 400).?;
    try testing.expect(v.prefix.eql(net("198.51.100.0/24")));
    try testing.expectEqual(600, v.left_ms);
    try testing.expect(d.find(ip("2001:db8:1::5"), 0).?.prefix.eql(net("2001:db8:1::/48")));
    // The end is the first moment without it.
    try testing.expectEqual(1, d.find(ip("192.0.2.1"), 999).?.left_ms);
    try testing.expectEqual(null, d.find(ip("192.0.2.1"), 1000));
}

test "IPv6 prefixes that hold the mapped addresses say nothing of IPv4, and the mapped prefix is all of it" {
    var d: Decisions = .init(gpa, 100);
    defer d.deinit();
    _ = d.put(.{ .prefix = net("::/0"), .kind = .ban, .id = 1, .until_ms = 10 });
    _ = d.put(.{ .prefix = net("::/64"), .kind = .ban, .id = 2, .until_ms = 10 });
    try testing.expectEqual(null, d.find(ip("192.0.2.1"), 0));
    try testing.expectEqual(1, d.find(ip("2001:db8::1"), 0).?.id);
    try testing.expectEqual(2, d.find(ip("::1"), 0).?.id);
    _ = d.put(.{ .prefix = net("0.0.0.0/0"), .kind = .ban, .id = 3, .until_ms = 10 });
    try testing.expectEqual(3, d.find(ip("192.0.2.1"), 0).?.id);
    try testing.expect(d.find(ip("192.0.2.1"), 0).?.prefix.eql(net("0.0.0.0/0")));
    try testing.expectEqual([2]u32{ 1, 2 }, d.active(0));
}

test "of many decisions about one address the gravest that has not ended is the answer, in whatever order they came" {
    const all = [_]Decision{
        .{ .prefix = net("192.0.2.1"), .kind = .other, .id = 1, .until_ms = 900 },
        .{ .prefix = net("192.0.2.1"), .kind = .captcha, .id = 2, .until_ms = 300 },
        .{ .prefix = net("192.0.2.1"), .kind = .captcha, .id = 3, .until_ms = 500 },
        .{ .prefix = net("192.0.2.0/24"), .kind = .ban, .id = 4, .until_ms = 200 },
        .{ .prefix = net("192.0.2.1"), .kind = .ban, .id = 5, .until_ms = 100 },
        .{ .prefix = net("192.0.0.0/16"), .kind = .captcha, .id = 6, .until_ms = 700 },
    };
    var prng: std.Random.DefaultPrng = .init(7);
    for (0..50) |_| {
        var order = all;
        prng.random().shuffle(Decision, &order);
        var d: Decisions = .init(gpa, 100);
        defer d.deinit();
        for (order) |one| try testing.expectEqual(.added, d.put(one));
        for ([_]struct { u64, ?u64 }{ .{ 0, 5 }, .{ 99, 5 }, .{ 100, 4 }, .{ 199, 4 }, .{ 200, 6 }, .{ 699, 6 }, .{ 700, 1 }, .{ 899, 1 }, .{ 900, null } }) |c| {
            const got = d.find(ip("192.0.2.1"), c[0]);
            try testing.expectEqual(c[1], if (got) |v| v.id else null);
        }
        // Ended one by one: what is left answers.
        try testing.expect(d.drop(net("192.0.2.1"), 5));
        try testing.expect(!d.drop(net("192.0.2.1"), 5));
        try testing.expect(!d.drop(net("192.0.2.1"), 4));
        try testing.expect(d.drop(net("192.0.2.0/24"), 4));
        try testing.expect(d.drop(net("192.0.0.0/16"), 6));
        try testing.expectEqual(3, d.find(ip("192.0.2.1"), 0).?.id);
    }
}

test "a number that is there is what was said last" {
    var d: Decisions = .init(gpa, 2);
    defer d.deinit();
    const one = net("192.0.2.1");
    _ = d.put(.{ .prefix = one, .kind = .captcha, .id = 1, .until_ms = 100 });
    _ = d.put(.{ .prefix = one, .kind = .captcha, .id = 2, .until_ms = 200 });
    // Also where there is no room for one more.
    try testing.expectEqual(.updated, d.put(.{ .prefix = one, .kind = .ban, .id = 1, .until_ms = 50, .origin = d.origin("x") }));
    try testing.expectEqual(2, d.count());
    try testing.expectEqual(Kind.ban, d.find(one.addr, 0).?.kind);
    try testing.expectEqual(2, d.find(one.addr, 50).?.id);
    try testing.expectEqual([2]u32{ 1, 0 }, d.active(0));
    try testing.expectEqual([2]u32{ 1, 0 }, d.active(1));
    try testing.expectEqual(.full, d.put(.{ .prefix = one, .kind = .ban, .id = 3, .until_ms = 900 }));
    try testing.expectEqual(null, d.find(one.addr, 200));
    try testing.expect(d.drop(one, 2));
    try testing.expectEqual(.added, d.put(.{ .prefix = one, .kind = .ban, .id = 3, .until_ms = 900 }));
}

test "sweep takes out what has ended, and its place is used again" {
    var d: Decisions = .init(gpa, 1000);
    defer d.deinit();
    for (0..1000) |i| {
        const a: netaddr.Ip = .{ .v4 = .{ 10, 0, @intCast(i >> 8), @truncate(i) } };
        try testing.expectEqual(.added, d.put(.{ .prefix = .{ .addr = a, .bits = 32 }, .kind = .ban, .id = i, .until_ms = i + 1 }));
    }
    const capacity = d.table.records.len;
    try testing.expectEqual(0, d.sweep(0));
    try testing.expectEqual(700, d.sweep(700));
    try testing.expectEqual(0, d.sweep(700));
    try testing.expectEqual(300, d.count());
    try testing.expectEqual(null, d.find(ip("10.0.2.187"), 0));
    try testing.expectEqual(700, d.find(ip("10.0.2.188"), 0).?.id);
    for (0..700) |i| {
        const a: netaddr.Ip = .{ .v4 = .{ 10, 1, @intCast(i >> 8), @truncate(i) } };
        try testing.expectEqual(.added, d.put(.{ .prefix = .{ .addr = a, .bits = 24 }, .kind = .ban, .id = i, .until_ms = 5000 }));
    }
    try testing.expectEqual(capacity, d.table.records.len);
    try testing.expectEqual(1000, d.sweep(5000));
    // No length is asked for any more.
    try testing.expectEqual(0, d.table.present.count());
}

test "a fresh set is seen whole or not at all, and one that is discarded never" {
    var d: Decisions = .init(gpa, 1000);
    defer d.deinit();
    _ = d.put(.{ .prefix = net("192.0.2.1"), .kind = .ban, .id = 1, .until_ms = 10 });
    var gone = d.fresh();
    for (0..200) |i| _ = gone.put(.{ .prefix = net("192.0.2.2"), .kind = .ban, .id = i, .until_ms = 10 });
    try testing.expectEqual(null, d.find(ip("192.0.2.2"), 0));
    gone.discard();
    var f = d.fresh();
    _ = f.put(.{ .prefix = net("192.0.2.3"), .kind = .ban, .id = 3, .until_ms = 10 });
    try testing.expectEqual(.updated, f.put(.{ .prefix = net("192.0.2.3"), .kind = .captcha, .id = 3, .until_ms = 10 }));
    try testing.expectEqual(1, d.find(ip("192.0.2.1"), 0).?.id);
    f.install();
    try testing.expectEqual(null, d.find(ip("192.0.2.1"), 0));
    try testing.expectEqual(Kind.captcha, d.find(ip("192.0.2.3"), 0).?.kind);
    try testing.expectEqual(1, d.count());
    // An empty one is a set, too.
    var empty = d.fresh();
    empty.install();
    try testing.expectEqual(0, d.count());
    try testing.expectEqual(null, d.find(ip("192.0.2.3"), 0));
    try testing.expectEqual(0, d.sweep(100));
    try testing.expect(!d.drop(net("192.0.2.3"), 3));
}

test "without memory for more, what is there stays and the rest is refused" {
    var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = 2 });
    var d: Decisions = .init(failing.allocator(), 1000);
    defer d.deinit();
    for (0..64) |i| try testing.expectEqual(.added, d.put(.{ .prefix = net("192.0.2.1"), .kind = .ban, .id = i, .until_ms = 10 }));
    try testing.expectEqual(.no_memory, d.put(.{ .prefix = net("192.0.2.1"), .kind = .ban, .id = 64, .until_ms = 99 }));
    try testing.expectEqual(64, d.count());
    try testing.expectEqual(10, d.find(ip("192.0.2.1"), 0).?.left_ms);
}

test "origins: a name has one place, and those that have none are other" {
    var d: Decisions = .init(gpa, 10);
    defer d.deinit();
    try testing.expectEqual(1, d.origin("crowdsec"));
    try testing.expectEqual(2, d.origin("CAPI"));
    try testing.expectEqual(1, d.origin("crowdsec"));
    try testing.expectEqual(0, d.origin(""));
    try testing.expectEqual(0, d.origin(&@as([65]u8, @splat('x'))));
    try testing.expectEqual(3, d.origin(&@as([64]u8, @splat('x'))));
    var buf: [8]u8 = undefined;
    for (4..40) |i| try testing.expectEqual(if (i < max_origins) i else 0, d.origin(try std.mem.print(&buf, "l{d}", .{i})));
    try testing.expectEqual(max_origins, d.originCount());
    try testing.expectEqualStrings("CAPI", d.originName(2));
    try testing.expectEqualStrings("l31", d.originName(31));
    for ([_]u8{ 0, 32, 255 }) |i| try testing.expectEqualStrings("other", d.originName(i));
    for ([_]u8{ 32, 255 }, 1..) |i, n| {
        _ = d.put(.{ .prefix = net("192.0.2.1"), .kind = .ban, .id = i, .until_ms = 10, .origin = i });
        try testing.expectEqual([2]u32{ 0, 0 }, d.active(i));
        try testing.expectEqual([2]u32{ @intCast(n), 0 }, d.active(0));
    }
}

test "kinds: the daemon's words, in any case" {
    try testing.expectEqual(.ban, Kind.of("ban"));
    try testing.expectEqual(.ban, Kind.of("Ban"));
    try testing.expectEqual(.captcha, Kind.of("captcha"));
    try testing.expectEqual(.other, Kind.of("throttle"));
}

/// The same set, kept as a list and asked by looking at all of it.
const Model = struct {
    list: std.ArrayList(Decision) = .empty,

    fn at(m: *Model, prefix: netaddr.Prefix, id: u64) ?usize {
        for (m.list.items, 0..) |one, i| if (one.id == id and one.prefix.eql(prefix)) return i;
        return null;
    }

    /// The kind and the end of the answer: which of two that are alike it names is not laid down.
    fn find(m: *const Model, a: netaddr.Ip, now: u64) ?Kind {
        var best: ?Kind = null;
        for (m.list.items) |one| {
            if (one.until_ms <= now or !one.prefix.contains(a)) continue;
            if (best == null or @backingInt(one.kind) > @backingInt(best.?)) best = one.kind;
        }
        return best;
    }
};

test "against a list that is looked through: any order of changes and questions" {
    for (0..40) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const r = prng.random();
        var d: Decisions = .init(gpa, 300);
        defer d.deinit();
        var m: Model = .{};
        defer m.list.deinit(gpa);
        var now: u64 = 0;
        const Gen = struct {
            fn addr(rand: std.Random) netaddr.Ip {
                // Few addresses, so that they meet.
                if (rand.boolean()) return .{ .v4 = .{ 10, 0, rand.uintLessThan(u8, 3), rand.uintLessThan(u8, 8) } };
                var a = netaddr.parseIp("2001:db8::").?;
                a.v6[7] = rand.uintLessThan(u8, 3);
                a.v6[15] = rand.uintLessThan(u8, 8);
                return a;
            }
            fn prefix(rand: std.Random) netaddr.Prefix {
                const a = addr(rand);
                const bits: u8 = if (rand.boolean()) a.bitLen() else if (a == .v4) rand.intRangeAtMost(u8, 20, 32) else rand.intRangeAtMost(u8, 56, 128);
                return (netaddr.Prefix{ .addr = a, .bits = bits }).masked();
            }
        };
        for (0..3000) |_| switch (r.uintLessThan(u8, 20)) {
            0...6 => {
                const one: Decision = .{
                    .prefix = Gen.prefix(r),
                    .kind = r.enumValue(Kind),
                    .id = r.uintLessThan(u64, 40),
                    .until_ms = now + r.uintLessThan(u64, 400),
                };
                const there = m.at(one.prefix, one.id);
                const want: Put = if (there != null) .updated else if (m.list.items.len >= 300) .full else .added;
                try testing.expectEqual(want, d.put(one));
                if (there) |i| m.list.items[i] = one else if (want == .added) try m.list.append(gpa, one);
            },
            7...9 => {
                const prefix = if (m.list.items.len != 0 and r.boolean()) m.list.items[r.uintLessThan(usize, m.list.items.len)].prefix else Gen.prefix(r);
                const id = r.uintLessThan(u64, 40);
                const there = m.at(prefix, id);
                try testing.expectEqual(there != null, d.drop(prefix, id));
                if (there) |i| _ = m.list.swapRemove(i);
            },
            10 => {
                now += r.uintLessThan(u64, 60);
                var n: u32 = 0;
                var i = m.list.items.len;
                while (i > 0) {
                    i -= 1;
                    if (m.list.items[i].until_ms > now) continue;
                    _ = m.list.swapRemove(i);
                    n += 1;
                }
                try testing.expectEqual(n, d.sweep(now));
            },
            11 => if (r.uintLessThan(u8, 10) == 0) {
                var f = d.fresh();
                for (m.list.items) |one| try testing.expectEqual(.added, f.put(one));
                f.install();
            },
            else => {
                const a = Gen.addr(r);
                const at = now + r.uintLessThan(u64, 100);
                const got = d.find(a, at);
                try testing.expectEqual(m.find(a, at), if (got) |v| v.kind else null);
                if (got) |v| {
                    const i = m.at(v.prefix, v.id) orelse return error.TestUnexpectedResult;
                    try testing.expectEqual(m.list.items[i].until_ms, at + v.left_ms);
                    try testing.expect(v.prefix.contains(a));
                }
            },
        };
        try testing.expectEqual(m.list.items.len, d.count());
    }
}

test "a prefix that is longer than its address is the whole address" {
    var d: Decisions = .init(gpa, 10);
    defer d.deinit();
    for ([_][]const u8{ "192.0.2.10", "2001:db8::10" }, 1..) |text, id| {
        const long: netaddr.Prefix = .{ .addr = ip(text), .bits = 255 };
        try testing.expectEqual(.added, d.put(.{ .prefix = long, .kind = .ban, .id = id, .until_ms = 100 }));
        const v = d.find(ip(text), 0).?;
        try testing.expectEqual(ip(text).bitLen(), v.prefix.bits);
        try testing.expectEqual(.updated, d.put(.{ .prefix = v.prefix, .kind = .ban, .id = id, .until_ms = 200 }));
        try testing.expect(d.drop(long, id));
    }
    try testing.expectEqual(0, d.count());
}

test "the lock: a reader waits for the writer, and the writer for the readers that are there" {
    const Other = struct {
        fn read(l: *Lock, in: *std.atomic.Value(bool)) void {
            l.read();
            in.store(true, .release);
            l.readDone();
        }
        fn write(l: *Lock, in: *std.atomic.Value(bool)) void {
            l.write();
            in.store(true, .release);
            l.writeDone();
        }
    };
    for ([_]bool{ true, false }) |writing_first| {
        var l: Lock = .{};
        var in: std.atomic.Value(bool) = .init(false);
        if (writing_first) l.write() else l.read();
        const thread = try std.Thread.spawn(.{}, struct {
            fn run(lock: *Lock, entered: *std.atomic.Value(bool), reads: bool) void {
                if (reads) Other.read(lock, entered) else Other.write(lock, entered);
            }
        }.run, .{ &l, &in, writing_first });
        try testing.io.sleep(.fromMilliseconds(20), .awake);
        const early = in.load(.acquire);
        if (writing_first) l.writeDone() else l.readDone();
        thread.join();
        try testing.expect(!early);
        try testing.expect(in.load(.acquire));
        try testing.expectEqual(0, l.state.load(.monotonic));
    }
}

test "questions from many threads while one writes: what stays banned is banned in every answer" {
    var d: Decisions = .init(gpa, 20_000);
    defer d.deinit();
    const always = net("203.0.113.0/24");
    _ = d.put(.{ .prefix = always, .kind = .ban, .id = 1, .until_ms = 1 << 40 });
    const Asker = struct {
        fn run(set: *Decisions, stop: *std.atomic.Value(bool), wrong: *std.atomic.Value(u32), asked: *std.atomic.Value(u32)) void {
            while (!stop.load(.acquire)) {
                const v = set.find(ip("203.0.113.9"), 5);
                if (v == null or v.?.id != 1 or !v.?.prefix.eql(net("203.0.113.0/24"))) _ = wrong.fetchAdd(1, .monotonic);
                if (set.find(ip("203.0.114.9"), 5) != null) _ = wrong.fetchAdd(1, .monotonic);
                _ = asked.fetchAdd(1, .monotonic);
            }
        }
    };
    var stop: std.atomic.Value(bool) = .init(false);
    var wrong: std.atomic.Value(u32) = .init(0);
    var asked: std.atomic.Value(u32) = .init(0);
    var threads: [4]std.Thread = undefined;
    var n: usize = 0;
    defer {
        stop.store(true, .release);
        for (threads[0..n]) |t| t.join();
    }
    for (&threads) |*t| {
        t.* = try std.Thread.spawn(.{}, Asker.run, .{ &d, &stop, &wrong, &asked });
        n += 1;
    }
    while (asked.load(.monotonic) == 0) std.Thread.yield() catch {};
    for (0..4) |round| {
        for (0..5000) |i| {
            const a: netaddr.Ip = .{ .v4 = .{ 10, @intCast(round), @intCast(i >> 8), @truncate(i) } };
            try testing.expectEqual(.added, d.put(.{ .prefix = .{ .addr = a, .bits = 32 }, .kind = .ban, .id = i, .until_ms = 3 }));
        }
        try testing.expectEqual(5000, d.sweep(4));
        var f = d.fresh();
        _ = f.put(.{ .prefix = always, .kind = .ban, .id = 1, .until_ms = 1 << 40 });
        f.install();
    }
    try testing.expectEqual(0, wrong.load(.monotonic));
}
