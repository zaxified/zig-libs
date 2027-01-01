// SPDX-License-Identifier: MIT

//! Which address of a place answered last, so that the next connection begins there (RFC 8305 section 4 prefers used
//! addresses). Else a name with an IPv6 address that is dead costs every new connection the time until the second attempt,
//! and its ticket, which goes with the first one and serves once.
//!
//! That holds for ten minutes. Then the order of RFC 6724 has a trial, or one bad moment of the first address would keep the client
//! from it for good (RFC 6555 section 4.2).

const std = @import("std");
const netaddr = @import("netaddr");
const exchange = @import("client_exchange.zig");
const addresses = @import("client_addresses.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Address = exchange.Address;

/// Places remembered. Behind them the one used longest ago is forgotten.
const most = 256;
/// How long an address is in front, from the first time and not from the last.
const default_term_ns = 10 * std.time.ns_per_min;

pub const History = struct {
    gpa: Allocator,
    io: Io,
    /// Where this machine sends from. In a test, the test's.
    source: *const fn (netaddr.Ip) ?netaddr.Ip = addresses.sourceOf,
    term_ns: u64 = default_term_ns,
    lock: Io.Mutex = .init,
    entries: []Entry,
    used: usize = 0,
    turn: u64 = 0,

    const Entry = struct {
        id: Id,
        address: Address,
        /// From where it was reached. In another network that is another one, and there the past says nothing (RFC 8305).
        from: netaddr.Ip,
        since: u64,
        touched: u64,
        /// What a round trip there took when it was last measured, in nanoseconds. 0: it was not.
        round_trip: u64 = 0,
    };

    const Hash = std.crypto.hash.sha2.Sha256;
    const Id = [Hash.digest_length]u8;

    pub fn init(gpa: Allocator, io: Io) error{OutOfMemory}!History {
        return .{ .gpa = gpa, .io = io, .entries = try gpa.alloc(Entry, most) };
    }

    pub fn deinit(m: *History) void {
        m.gpa.free(m.entries);
        m.* = undefined;
    }

    /// A connection to `a` came up. `key` is `Route.key`.
    pub fn worked(m: *History, key: []const u8, a: Address, now: u64) void {
        const from = m.source(addresses.ipOf(&a)) orelse return;
        const id = idOf(key);
        m.lock.lockUncancelable(m.io);
        defer m.lock.unlock(m.io);
        const known = m.find(&id);
        // Else a client that connects often would never try another one.
        const since = if (known) |e| (if (e.address.eql(&a) and now -| e.since < m.term_ns) e.since else now) else now;
        // Of the same way there, which is as long as it was.
        const round_trip = if (known) |e| (if (e.address.eql(&a) and e.from.eql(from)) e.round_trip else 0) else 0;
        const e = known orelse m.room();
        m.turn += 1;
        e.* = .{ .id = id, .address = a, .from = from, .since = since, .touched = m.turn, .round_trip = round_trip };
    }

    /// A connection to `a`, the one that came up last, has measured what a round trip takes.
    pub fn measured(m: *History, key: []const u8, a: Address, ns: u64) void {
        const id = idOf(key);
        m.lock.lockUncancelable(m.io);
        defer m.lock.unlock(m.io);
        const e = m.find(&id) orelse return;
        if (e.address.eql(&a)) e.round_trip = @max(1, ns);
    }

    /// What a round trip to the address that answered last took, in nanoseconds. Null: nothing was measured, or
    /// this machine sends from elsewhere now, and there the past says nothing.
    pub fn roundTrip(m: *History, key: []const u8) ?u64 {
        const id = idOf(key);
        const last = blk: {
            m.lock.lockUncancelable(m.io);
            defer m.lock.unlock(m.io);
            const e = m.find(&id) orelse return null;
            break :blk e.*;
        };
        if (last.round_trip == 0) return null;
        const from = m.source(addresses.ipOf(&last.address)) orelse return null;
        return if (from.eql(last.from)) last.round_trip else null;
    }

    /// No connection to `a` came about, or it was of no use.
    pub fn failed(m: *History, key: []const u8, a: Address) void {
        const id = idOf(key);
        m.lock.lockUncancelable(m.io);
        defer m.lock.unlock(m.io);
        const e = m.find(&id) orelse return;
        if (e.address.eql(&a)) m.drop(e);
    }

    /// Who is there does not speak for the origin.
    pub fn forget(m: *History, key: []const u8) void {
        const id = idOf(key);
        m.lock.lockUncancelable(m.io);
        defer m.lock.unlock(m.io);
        if (m.find(&id)) |e| m.drop(e);
    }

    fn drop(m: *History, e: *Entry) void {
        m.used -= 1;
        e.* = m.entries[m.used];
    }

    /// Puts the one that answered last in front, if it is in `list`. The others keep their order. True: its time is over, and
    /// it is second. The first one is on trial, and a ticket is not to be spent on it.
    pub fn arrange(m: *History, key: []const u8, list: []Address, now: u64) bool {
        if (list.len < 2) return false;
        const id = idOf(key);
        const last = blk: {
            m.lock.lockUncancelable(m.io);
            defer m.lock.unlock(m.io);
            const e = m.find(&id) orelse return false;
            m.turn += 1;
            e.touched = m.turn;
            break :blk e.*;
        };
        const i = for (list, 0..) |*a, i| {
            if (a.eql(&last.address)) break i;
        } else return false;
        // The usual first one, and so without a trial.
        if (i == 0) return false;
        const from = m.source(addresses.ipOf(&last.address)) orelse return false;
        if (!from.eql(last.from)) return false;
        const to: usize = @intFromBool(now -| last.since >= m.term_ns);
        std.mem.copyBackwards(Address, list[to + 1 .. i + 1], list[to..i]);
        list[to] = last.address;
        return to == 1;
    }

    fn idOf(key: []const u8) Id {
        var id: Id = undefined;
        Hash.hash(key, &id, .{});
        return id;
    }

    fn find(m: *History, id: *const Id) ?*Entry {
        for (m.entries[0..m.used]) |*e| if (std.mem.eql(u8, &e.id, id)) return e;
        return null;
    }

    fn room(m: *History) *Entry {
        if (m.used < m.entries.len) {
            m.used += 1;
            return &m.entries[m.used - 1];
        }
        var oldest = &m.entries[0];
        for (m.entries) |*e| if (e.touched < oldest.touched) {
            oldest = e;
        };
        return oldest;
    }
};

/// How long a new connection is alone before one over TCP is begun beside it, in milliseconds
/// (`Options.Discovery.race_ms`, which is `fixed_ms`); 0: for ever. A path whose round trip was measured has one
/// and a half of it, in which a handshake that lost no packet is over, and 10 ms for what both ends compute.
pub fn headStart(fixed_ms: u32, round_trip_ns: ?u64) u64 {
    if (fixed_ms == 0) return 0;
    const ns = round_trip_ns orelse return fixed_ms;
    return (ns +| ns / 2) / std.time.ns_per_ms + 10;
}

const testing = std.testing;

test headStart {
    const ms = std.time.ns_per_ms;
    try testing.expectEqual(100, headStart(100, null));
    // No race is no race, whatever was measured.
    try testing.expectEqual(0, headStart(0, null));
    try testing.expectEqual(0, headStart(0, 20 * ms));
    // Sooner than the fixed time on a fast path, later on a slow one.
    try testing.expectEqual(10, headStart(100, 1));
    try testing.expectEqual(40, headStart(100, 20 * ms));
    try testing.expectEqual(460, headStart(100, 300 * ms));
    try testing.expectEqual(std.math.maxInt(u64) / ms + 10, headStart(1, std.math.maxInt(u64)));
}

fn at(n: u8) Address {
    return .{ .ip4 = .{ .bytes = .{ 192, 0, 2, n }, .port = 443 } };
}

fn expectOrder(m: *History, key: []const u8, given: []const u8, want: []const u8) !void {
    try expectOrderAt(m, 0, key, given, want, false);
}

fn expectOrderAt(m: *History, now: u64, key: []const u8, given: []const u8, want: []const u8, trial: bool) !void {
    var list: [4]Address = undefined;
    var got: [4]u8 = undefined;
    for (list[0..given.len], given) |*a, n| a.* = at(n);
    try testing.expectEqual(trial, m.arrange(key, list[0..given.len], now));
    for (got[0..given.len], list[0..given.len]) |*n, a| n.* = a.ip4.bytes[3];
    try testing.expectEqualSlices(u8, want, got[0..given.len]);
}

test "history: the last one that answered comes first, where it is on the list, until it fails" {
    const Here = struct {
        var net: u8 = 1;
        fn from(_: netaddr.Ip) ?netaddr.Ip {
            return if (net == 0) null else .{ .v4 = .{ 10, 0, 0, net } };
        }
    };
    var m: History = try .init(testing.allocator, testing.io);
    defer m.deinit();
    m.source = Here.from;
    try expectOrder(&m, "a", &.{ 1, 2, 3 }, &.{ 1, 2, 3 });
    m.worked("a", at(3), 0);
    try expectOrder(&m, "a", &.{ 1, 2, 3, 4 }, &.{ 3, 1, 2, 4 });
    try expectOrder(&m, "a", &.{ 3, 1 }, &.{ 3, 1 });
    // Never one the lookup did not find.
    try expectOrder(&m, "a", &.{ 1, 2 }, &.{ 1, 2 });
    try expectOrder(&m, "b", &.{ 1, 3 }, &.{ 1, 3 });
    // In another network it counts for nothing, nor without a way there.
    for ([_]u8{ 2, 0 }) |net| {
        Here.net = net;
        try expectOrder(&m, "a", &.{ 1, 3 }, &.{ 1, 3 });
    }
    Here.net = 1;
    m.failed("a", at(1));
    try expectOrder(&m, "a", &.{ 1, 3 }, &.{ 3, 1 });
    m.failed("a", at(3));
    try expectOrder(&m, "a", &.{ 1, 3 }, &.{ 1, 3 });
}

test "history: the round trip of the address that answered last is kept while the machine sends from where it did" {
    const Here = struct {
        var net: u8 = 1;
        fn from(_: netaddr.Ip) ?netaddr.Ip {
            return if (net == 0) null else .{ .v4 = .{ 10, 0, 0, net } };
        }
    };
    Here.net = 1;
    var m: History = try .init(testing.allocator, testing.io);
    defer m.deinit();
    m.source = Here.from;
    // Nothing of a place that is not known, and nothing before a measurement.
    m.measured("a", at(1), 5);
    try testing.expectEqual(null, m.roundTrip("a"));
    m.worked("a", at(1), 0);
    try testing.expectEqual(null, m.roundTrip("a"));
    m.measured("a", at(1), 40_000_000);
    try testing.expectEqual(40_000_000, m.roundTrip("a").?);
    try testing.expectEqual(null, m.roundTrip("b"));
    // Of another address than the one that answered last it is no word.
    m.measured("a", at(2), 7);
    try testing.expectEqual(40_000_000, m.roundTrip("a").?);
    // The next connection to the same address keeps it; one that measured nothing at all is still a measurement.
    m.worked("a", at(1), 1);
    try testing.expectEqual(40_000_000, m.roundTrip("a").?);
    m.measured("a", at(1), 0);
    try testing.expectEqual(1, m.roundTrip("a").?);
    // From another network, or without a way: nothing, and a connection made there begins anew.
    for ([_]u8{ 2, 0 }) |net| {
        Here.net = net;
        try testing.expectEqual(null, m.roundTrip("a"));
    }
    Here.net = 2;
    m.worked("a", at(1), 2);
    try testing.expectEqual(null, m.roundTrip("a"));
    Here.net = 1;
    try testing.expectEqual(null, m.roundTrip("a"));
    // Another address came up: what the first one took is not its own.
    m.measured("a", at(1), 9);
    Here.net = 2;
    try testing.expectEqual(9, m.roundTrip("a").?);
    m.worked("a", at(3), 3);
    try testing.expectEqual(null, m.roundTrip("a"));
    m.measured("a", at(3), 11);
    m.failed("a", at(3));
    try testing.expectEqual(null, m.roundTrip("a"));
}

test "history: at the limit the place used longest ago is forgotten" {
    var m: History = try .init(testing.allocator, testing.io);
    defer m.deinit();
    m.source = struct {
        fn f(ip: netaddr.Ip) ?netaddr.Ip {
            return ip;
        }
    }.f;
    var buf: [8]u8 = undefined;
    for (0..most) |i| m.worked(try std.mem.print(&buf, "{d}", .{i}), at(2), 0);
    try expectOrder(&m, "0", &.{ 1, 2 }, &.{ 2, 1 });
    m.worked("new", at(2), 0);
    try testing.expectEqual(most, m.used);
    try expectOrder(&m, "1", &.{ 1, 2 }, &.{ 1, 2 });
    for ([_][]const u8{ "0", "2", "new" }) |key| try expectOrder(&m, key, &.{ 1, 2 }, &.{ 2, 1 });
}

test "history: ten minutes after an address came to the front the usual first one has a trial, however often it was used" {
    const min = std.time.ns_per_min;
    var m: History = try .init(testing.allocator, testing.io);
    defer m.deinit();
    m.source = struct {
        fn f(ip: netaddr.Ip) ?netaddr.Ip {
            return ip;
        }
    }.f;
    const given = [_]u8{ 1, 2, 3, 4 };
    m.worked("a", at(3), 5 * min);
    for (6..15) |t| {
        try expectOrderAt(&m, t * min, "a", &given, &.{ 3, 1, 2, 4 }, false);
        m.worked("a", at(3), t * min);
    }
    try expectOrderAt(&m, 15 * min - 1, "a", &given, &.{ 3, 1, 2, 4 }, false);
    // The one that is known to answer is next, and has the ticket.
    try expectOrderAt(&m, 15 * min, "a", &given, &.{ 1, 3, 2, 4 }, true);
    try expectOrderAt(&m, 15 * min, "a", &.{ 1, 3 }, &.{ 1, 3 }, true);
    try expectOrderAt(&m, 15 * min, "a", &.{ 3, 1 }, &.{ 3, 1 }, false);
    // The trial failed: ten more. And it did not.
    m.worked("a", at(3), 16 * min);
    try expectOrderAt(&m, 26 * min - 1, "a", &given, &.{ 3, 1, 2, 4 }, false);
    try expectOrderAt(&m, 26 * min, "a", &given, &.{ 1, 3, 2, 4 }, true);
    m.worked("a", at(1), 26 * min);
    try expectOrderAt(&m, 60 * min, "a", &given, &given, false);
    m.worked("a", at(2), 60 * min);
    m.forget("b");
    try expectOrderAt(&m, 60 * min, "a", &given, &.{ 2, 1, 3, 4 }, false);
    m.forget("a");
    try expectOrderAt(&m, 60 * min, "a", &given, &given, false);
}
