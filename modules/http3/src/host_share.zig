// SPDX-License-Identifier: MIT

//! What one host may have of a server: connections at a worker, and handlers of the server's own pool.
//!
//! A host is what an address token names (`quic`): an IPv4 address, or the first 64 bits of an IPv6 address, at any
//! port. It is named here by a keyed hash of that, drawn anew by each process, so nobody outside can make two hosts
//! meet or choose where one lands.
//!
//! Both count only clients whose address is proved (`serve.Admission`, "Who is let in" in SPEC): anybody can write
//! somebody else's address on a datagram, and a count by what is written there is one that anybody can use up.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const Sip = std.crypto.auth.siphash.SipHash64(1, 3);

pub const key_length = Sip.key_length;

/// The name of the host of `a` under `key`.
pub fn hostOf(key: *const [key_length]u8, a: *const Io.net.IpAddress) u64 {
    const mapped = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff";
    var octets: [9]u8 = @splat(0);
    switch (a.*) {
        .ip4 => |x| {
            octets[0] = 4;
            octets[1..5].* = x.bytes;
        },
        // A socket for both families writes an IPv4 client as ::ffff:a.b.c.d.
        .ip6 => |x| if (std.mem.eql(u8, x.bytes[0..12], mapped)) {
            octets[0] = 4;
            octets[1..5].* = x.bytes[12..16].*;
        } else {
            octets[0] = 6;
            octets[1..9].* = x.bytes[0..8].*;
        },
    }
    return Sip.toInt(&octets, key);
}

/// The connections of each host at one worker. That worker's thread alone.
pub const Connections = struct {
    /// Of one host. 0: as many as there is room for, and nothing is counted.
    most: u32,
    hosts: std.AutoHashMapUnmanaged(u64, u32) = .empty,

    pub const Entered = enum { in, full, no_memory };

    pub fn deinit(x: *Connections, gpa: Allocator) void {
        x.hosts.deinit(gpa);
        x.* = undefined;
    }

    /// How many `host` has.
    pub fn of(x: *const Connections, host: u64) u32 {
        return x.hosts.get(host) orelse 0;
    }

    /// One more of `host`, if it has fewer than `most`. `.in` is given back with `leave`.
    pub fn enter(x: *Connections, gpa: Allocator, host: u64) Entered {
        std.debug.assert(x.most != 0);
        const at = x.hosts.getOrPut(gpa, host) catch return .no_memory;
        if (!at.found_existing) at.value_ptr.* = 0;
        if (at.value_ptr.* >= x.most) return .full;
        at.value_ptr.* += 1;
        return .in;
    }

    pub fn leave(x: *Connections, host: u64) void {
        const n = x.hosts.getPtr(host).?;
        n.* -= 1;
        // The table is as large as the hosts that are here, not as those that ever were.
        if (n.* == 0) _ = x.hosts.remove(host);
    }
};

/// The handlers of each host in one pool: those that run and those that wait for a thread. Any thread.
///
/// Two rows of sums, a host in one place of each and held to the smaller of its two, so that it takes a host that
/// meets it in both rows to be counted with it. The sums of a pool are few (its threads and its line), which is
/// what makes rows of this size enough; connections are counted by name (`Connections`).
pub const Handlers = struct {
    /// Of one host, and of all clients together whose address is not proved yet. Not 0.
    most: u32,
    rows: [2][places]std.atomic.Value(u32) = @splat(@splat(.init(0))),
    unplaced: std.atomic.Value(u32) = .init(0),

    pub const places = 1024;
    /// In place of `placeOf`: a client whose address is not proved yet.
    pub const nowhere: u32 = std.math.maxInt(u32);

    /// Where `host` counts: its place in the first row, and in bits 16 and up that in the second.
    pub fn placeOf(host: u64) u32 {
        const first: u32 = @intCast(host % places);
        const second: u32 = @intCast((host >> 32) % places);
        return first | second << 16;
    }

    /// One more handler of whoever counts at `where`, if that is within `most`. True is given back with `end`.
    pub fn begin(x: *Handlers, where: u32) bool {
        if (where == nowhere) {
            if (x.unplaced.fetchAdd(1, .monotonic) < x.most) return true;
            _ = x.unplaced.fetchSub(1, .monotonic);
            return false;
        }
        const a = &x.rows[0][where & 0xffff];
        const b = &x.rows[1][where >> 16];
        const had = @min(a.fetchAdd(1, .monotonic), b.fetchAdd(1, .monotonic));
        if (had < x.most) return true;
        _ = a.fetchSub(1, .monotonic);
        _ = b.fetchSub(1, .monotonic);
        return false;
    }

    pub fn end(x: *Handlers, where: u32) void {
        if (where == nowhere) {
            _ = x.unplaced.fetchSub(1, .monotonic);
            return;
        }
        _ = x.rows[0][where & 0xffff].fetchSub(1, .monotonic);
        _ = x.rows[1][where >> 16].fetchSub(1, .monotonic);
    }

    /// How many handlers whoever counts at `where` has, at most.
    pub fn of(x: *const Handlers, where: u32) u32 {
        if (where == nowhere) return x.unplaced.load(.monotonic);
        return @min(x.rows[0][where & 0xffff].load(.monotonic), x.rows[1][where >> 16].load(.monotonic));
    }
};

const testing = std.testing;

test "a host is an IPv4 address or an IPv6 /64, at any port, and a mapped IPv4 address is that IPv4 address" {
    const key: [key_length]u8 = @splat(7);
    const other: [key_length]u8 = @splat(8);
    const a = try Io.net.IpAddress.parse("192.0.2.7", 443);
    const a_port = try Io.net.IpAddress.parse("192.0.2.7", 50000);
    const a_mapped = try Io.net.IpAddress.parse("::ffff:192.0.2.7", 1);
    const b = try Io.net.IpAddress.parse("192.0.2.8", 443);
    try testing.expectEqual(hostOf(&key, &a), hostOf(&key, &a_port));
    try testing.expectEqual(hostOf(&key, &a), hostOf(&key, &a_mapped));
    try testing.expect(hostOf(&key, &a) != hostOf(&key, &b));
    try testing.expect(hostOf(&key, &a) != hostOf(&other, &a));

    const x = try Io.net.IpAddress.parse("2001:db8:1:2:3:4:5:6", 443);
    const x_near = try Io.net.IpAddress.parse("2001:db8:1:2:ffff::1", 9);
    const y = try Io.net.IpAddress.parse("2001:db8:1:3:3:4:5:6", 443);
    try testing.expectEqual(hostOf(&key, &x), hostOf(&key, &x_near));
    try testing.expect(hostOf(&key, &x) != hostOf(&key, &y));
    // The four octets of an IPv4 address are not the first four of an IPv6 prefix.
    const like = try Io.net.IpAddress.parse("c000:207::", 443);
    try testing.expect(hostOf(&key, &a) != hostOf(&key, &like));
}

test "connections: a host has `most` and the next is full; a place given back is one more; an empty host leaves the table" {
    var x: Connections = .{ .most = 2 };
    defer x.deinit(testing.allocator);
    try testing.expectEqual(Connections.Entered.in, x.enter(testing.allocator, 1));
    try testing.expectEqual(Connections.Entered.in, x.enter(testing.allocator, 1));
    try testing.expectEqual(Connections.Entered.full, x.enter(testing.allocator, 1));
    try testing.expectEqual(@as(u32, 2), x.of(1));
    // Another host has its own.
    try testing.expectEqual(Connections.Entered.in, x.enter(testing.allocator, 2));
    try testing.expectEqual(@as(u32, 1), x.of(2));
    x.leave(1);
    try testing.expectEqual(@as(u32, 1), x.of(1));
    try testing.expectEqual(Connections.Entered.in, x.enter(testing.allocator, 1));
    try testing.expectEqual(Connections.Entered.full, x.enter(testing.allocator, 1));
    x.leave(1);
    x.leave(1);
    x.leave(2);
    try testing.expectEqual(@as(u32, 0), x.of(1));
    try testing.expectEqual(@as(u32, 0), x.hosts.count());
}

test "connections: without memory for the table nobody is let in and nothing is counted" {
    var none = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var x: Connections = .{ .most = 2 };
    defer x.deinit(testing.allocator);
    try testing.expectEqual(Connections.Entered.no_memory, x.enter(none.allocator(), 1));
    try testing.expectEqual(@as(u32, 0), x.of(1));
}

test "handlers: a host has `most`, one that meets it in one row only is not counted with it, and the unproved have one share together" {
    var x: Handlers = .{ .most = 3 };
    const host: u64 = 5 | 9 << 32;
    const at = Handlers.placeOf(host);
    try testing.expectEqual(@as(u32, 5 | 9 << 16), at);
    // The same place in the first row, another in the second; and the other way round.
    const first_only = Handlers.placeOf(5 | 10 << 32);
    const second_only = Handlers.placeOf(6 | 9 << 32);
    // A place is the name modulo the row.
    try testing.expectEqual(at, Handlers.placeOf(host + Handlers.places + (Handlers.places << 32)));
    // And each row is used whole.
    try testing.expectEqual(@as(u32, 600 | 700 << 16), Handlers.placeOf(600 | 700 << 32));

    for (0..3) |_| try testing.expect(x.begin(at));
    try testing.expect(!x.begin(at));
    try testing.expectEqual(@as(u32, 3), x.of(at));
    // The refusal left nothing behind, in either row.
    try testing.expectEqual(@as(u32, 3), x.rows[0][5].load(.monotonic));
    try testing.expectEqual(@as(u32, 3), x.rows[1][9].load(.monotonic));

    for (0..3) |_| try testing.expect(x.begin(first_only));
    try testing.expect(!x.begin(first_only));
    for (0..3) |_| try testing.expect(x.begin(second_only));
    try testing.expect(!x.begin(second_only));
    try testing.expectEqual(@as(u32, 6), x.rows[0][5].load(.monotonic));
    try testing.expectEqual(@as(u32, 6), x.rows[1][9].load(.monotonic));
    // What the others added to its rows gives it no more.
    try testing.expect(!x.begin(at));

    for (0..3) |_| x.end(first_only);
    for (0..3) |_| x.end(second_only);
    x.end(at);
    try testing.expectEqual(@as(u32, 2), x.of(at));
    try testing.expect(x.begin(at));
    try testing.expect(!x.begin(at));

    for (0..3) |_| try testing.expect(x.begin(Handlers.nowhere));
    try testing.expect(!x.begin(Handlers.nowhere));
    try testing.expectEqual(@as(u32, 3), x.of(Handlers.nowhere));
    x.end(Handlers.nowhere);
    try testing.expect(x.begin(Handlers.nowhere));
    // And they are not in the rows.
    try testing.expectEqual(@as(u32, 3), x.of(at));
    for (0..3) |_| x.end(Handlers.nowhere);
    for (0..3) |_| x.end(at);
    try testing.expectEqual(@as(u32, 0), x.unplaced.load(.monotonic));
    for (x.rows) |row| for (row) |n| try testing.expectEqual(@as(u32, 0), n.load(.monotonic));
}
