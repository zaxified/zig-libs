// SPDX-License-Identifier: MIT

//! Which address of a place answered last, so that the next connection begins there (RFC 8305 section 4 prefers used
//! addresses). Else a name with an IPv6 address that is dead costs every new connection the time until the second attempt,
//! and its ticket, which goes with the first one and serves once.

const std = @import("std");
const netaddr = @import("netaddr");
const exchange = @import("client_exchange.zig");
const addresses = @import("client_addresses.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Address = exchange.Address;

/// Places remembered. Behind them the one used longest ago is forgotten.
const most = 256;

pub const History = struct {
    gpa: Allocator,
    io: Io,
    /// Where this machine sends from. In a test, the test's.
    source: *const fn (netaddr.Ip) ?netaddr.Ip = addresses.sourceOf,
    lock: Io.Mutex = .init,
    entries: []Entry,
    used: usize = 0,
    turn: u64 = 0,

    const Entry = struct {
        id: Id,
        address: Address,
        /// From where it was reached. In another network that is another one, and there the past says nothing (RFC 8305).
        from: netaddr.Ip,
        touched: u64,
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
    pub fn worked(m: *History, key: []const u8, a: Address) void {
        const from = m.source(addresses.ipOf(&a)) orelse return;
        const id = idOf(key);
        m.lock.lockUncancelable(m.io);
        defer m.lock.unlock(m.io);
        const e = m.find(&id) orelse m.room();
        m.turn += 1;
        e.* = .{ .id = id, .address = a, .from = from, .touched = m.turn };
    }

    /// No connection to `a` came about.
    pub fn failed(m: *History, key: []const u8, a: Address) void {
        const id = idOf(key);
        m.lock.lockUncancelable(m.io);
        defer m.lock.unlock(m.io);
        const e = m.find(&id) orelse return;
        if (!e.address.eql(&a)) return;
        m.used -= 1;
        e.* = m.entries[m.used];
    }

    /// Puts the one that answered last in front, if it is in `list`. The others keep their order.
    pub fn arrange(m: *History, key: []const u8, list: []Address) void {
        if (list.len < 2) return;
        const id = idOf(key);
        const last = blk: {
            m.lock.lockUncancelable(m.io);
            defer m.lock.unlock(m.io);
            const e = m.find(&id) orelse return;
            m.turn += 1;
            e.touched = m.turn;
            break :blk e.*;
        };
        const i = for (list, 0..) |*a, i| {
            if (a.eql(&last.address)) break i;
        } else return;
        const from = m.source(addresses.ipOf(&last.address)) orelse return;
        if (!from.eql(last.from)) return;
        std.mem.copyBackwards(Address, list[1 .. i + 1], list[0..i]);
        list[0] = last.address;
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

const testing = std.testing;

fn at(n: u8) Address {
    return .{ .ip4 = .{ .bytes = .{ 192, 0, 2, n }, .port = 443 } };
}

fn expectOrder(m: *History, key: []const u8, given: []const u8, want: []const u8) !void {
    var list: [4]Address = undefined;
    var got: [4]u8 = undefined;
    for (list[0..given.len], given) |*a, n| a.* = at(n);
    m.arrange(key, list[0..given.len]);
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
    m.worked("a", at(3));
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

test "history: at the limit the place used longest ago is forgotten" {
    var m: History = try .init(testing.allocator, testing.io);
    defer m.deinit();
    m.source = struct {
        fn f(ip: netaddr.Ip) ?netaddr.Ip {
            return ip;
        }
    }.f;
    var buf: [8]u8 = undefined;
    for (0..most) |i| m.worked(try std.mem.print(&buf, "{d}", .{i}), at(2));
    try expectOrder(&m, "0", &.{ 1, 2 }, &.{ 2, 1 });
    m.worked("new", at(2));
    try testing.expectEqual(most, m.used);
    try expectOrder(&m, "1", &.{ 1, 2 }, &.{ 1, 2 });
    for ([_][]const u8{ "0", "2", "new" }) |key| try expectOrder(&m, key, &.{ 1, 2 }, &.{ 2, 1 });
}
