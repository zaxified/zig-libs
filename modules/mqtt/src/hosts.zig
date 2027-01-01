// SPDX-License-Identifier: MIT

//! The connections of each client address at one listener (`TcpServer.max_connections_per_address`).
//!
//! A host is an IPv4 address, or the first 64 bits of an IPv6 address (what one subscriber line is given to number
//! itself in), at any port. The table holds the hosts that have a connection now, under a hash key of its own that
//! nobody outside knows, so a client cannot choose addresses that meet in it.

const std = @import("std");
const keyedhash = @import("keyedhash");

/// A host: the family, then the IPv4 address or the IPv6 /64.
pub const Host = [9]u8;

/// The host of `a`.
pub fn hostOf(a: *const std.Io.net.IpAddress) Host {
    const mapped = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff";
    var host: Host = @splat(0);
    switch (a.*) {
        .ip4 => |x| {
            host[0] = 4;
            host[1..5].* = x.bytes;
        },
        // A listener for both families writes an IPv4 client as ::ffff:a.b.c.d.
        .ip6 => |x| if (std.mem.eql(u8, x.bytes[0..12], mapped)) {
            host[0] = 4;
            host[1..5].* = x.bytes[12..16].*;
        } else {
            host[0] = 6;
            host[1..9].* = x.bytes[0..8].*;
        },
    }
    return host;
}

/// How many connections each host has. Any thread: the accept loop enters, each connection's task leaves.
pub const Hosts = struct {
    lock: std.atomic.Mutex = .unlocked,
    map: keyedhash.AutoMap(Host, u32) = .empty,

    pub const Entered = enum { in, full, no_memory };

    pub fn deinit(x: *Hosts, gpa: std.mem.Allocator) void {
        x.map.deinit(gpa);
        x.* = undefined;
    }

    fn acquire(x: *Hosts) void {
        while (!x.lock.tryLock()) std.atomic.spinLoopHint();
    }

    /// How many `host` has.
    pub fn of(x: *Hosts, host: Host) u32 {
        x.acquire();
        defer x.lock.unlock();
        return x.map.get(host) orelse 0;
    }

    /// How many hosts have a connection.
    pub fn count(x: *Hosts) usize {
        x.acquire();
        defer x.lock.unlock();
        return x.map.count();
    }

    /// One more of `host`, if it has fewer than `most` (which is not 0). `.in` is given back with `leave`.
    pub fn enter(x: *Hosts, gpa: std.mem.Allocator, host: Host, most: u32) Entered {
        std.debug.assert(most != 0);
        x.acquire();
        defer x.lock.unlock();
        const at = x.map.getOrPut(gpa, host) catch return .no_memory;
        if (!at.found_existing) at.value_ptr.* = 0;
        if (at.value_ptr.* >= most) return .full;
        at.value_ptr.* += 1;
        return .in;
    }

    pub fn leave(x: *Hosts, host: Host) void {
        x.acquire();
        defer x.lock.unlock();
        const n = x.map.getPtr(host).?;
        n.* -= 1;
        // As large as the hosts that are here, not as those that ever were.
        if (n.* == 0) _ = x.map.remove(host);
    }
};

const testing = std.testing;

test "a host is an IPv4 address or an IPv6 /64, at any port, and a mapped IPv4 address is that IPv4 address" {
    const parse = std.Io.net.IpAddress.parse;
    const v4 = hostOf(&try parse("192.0.2.7", 1883));
    try testing.expectEqualSlices(u8, &.{ 4, 192, 0, 2, 7, 0, 0, 0, 0 }, &v4);
    try testing.expectEqual(v4, hostOf(&try parse("192.0.2.7", 8883)));
    try testing.expect(!std.mem.eql(u8, &v4, &hostOf(&try parse("192.0.2.8", 1883))));
    try testing.expectEqual(v4, hostOf(&try parse("::ffff:192.0.2.7", 1)));

    const v6 = hostOf(&try parse("2001:db8:1:2:3:4:5:6", 1883));
    try testing.expectEqualSlices(u8, &.{ 6, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2 }, &v6);
    try testing.expectEqual(v6, hostOf(&try parse("2001:db8:1:2:ffff:ffff:ffff:ffff", 2)));
    try testing.expect(!std.mem.eql(u8, &v6, &hostOf(&try parse("2001:db8:1:3:3:4:5:6", 1883))));
    // The same four octets in the other family are another host.
    try testing.expect(!std.mem.eql(u8, &v4, &hostOf(&try parse("c000:207::", 1))));
}

test "a host has `most` and the next is full; a place given back is one more; an empty host leaves the table" {
    var x: Hosts = .{};
    defer x.deinit(testing.allocator);
    const a: Host = .{ 4, 192, 0, 2, 1, 0, 0, 0, 0 };
    const b: Host = .{ 4, 192, 0, 2, 2, 0, 0, 0, 0 };
    try testing.expectEqual(Hosts.Entered.in, x.enter(testing.allocator, a, 2));
    try testing.expectEqual(Hosts.Entered.in, x.enter(testing.allocator, a, 2));
    try testing.expectEqual(Hosts.Entered.full, x.enter(testing.allocator, a, 2));
    try testing.expectEqual(@as(u32, 2), x.of(a));
    // Another host is not counted with it.
    try testing.expectEqual(Hosts.Entered.in, x.enter(testing.allocator, b, 1));
    try testing.expectEqual(Hosts.Entered.full, x.enter(testing.allocator, b, 1));
    try testing.expectEqual(@as(usize, 2), x.count());

    x.leave(a);
    try testing.expectEqual(@as(u32, 1), x.of(a));
    try testing.expectEqual(Hosts.Entered.in, x.enter(testing.allocator, a, 2));
    try testing.expectEqual(Hosts.Entered.full, x.enter(testing.allocator, a, 2));
    x.leave(a);
    x.leave(a);
    try testing.expectEqual(@as(u32, 0), x.of(a));
    try testing.expectEqual(@as(usize, 1), x.count());
    x.leave(b);
    try testing.expectEqual(@as(usize, 0), x.count());
}

test "without memory for the table nobody is let in and nothing is counted" {
    var none = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var x: Hosts = .{};
    defer x.deinit(testing.allocator);
    const a: Host = .{ 6, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1 };
    try testing.expectEqual(Hosts.Entered.no_memory, x.enter(none.allocator(), a, 1));
    try testing.expectEqual(@as(u32, 0), x.of(a));
    try testing.expectEqual(@as(usize, 0), x.count());
}
