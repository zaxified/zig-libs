// SPDX-License-Identifier: MIT

//! In which order the addresses of a name are tried (RFC 8305 section 4). `client_pool.zig` tries them, one a little after
//! the other.

const std = @import("std");
const builtin = @import("builtin");
const netaddr = @import("netaddr");
const exchange = @import("client_exchange.zig");

const Io = std.Io;
const Address = exchange.Address;

/// Of one family that are looked at at all: a hosts file may have many lines for a name.
const most = netaddr.max_sort_candidates / 2;

/// What a lookup finds, one after another.
pub const Found = struct {
    lists: [2][most]Address = undefined,
    counts: [2]u8 = .{ 0, 0 },

    /// Beyond `most` of a family, and what is there already: nothing. So many of one family push out none of the other.
    pub fn add(f: *Found, a: Address) void {
        const i: usize = switch (a) {
            .ip4 => 0,
            .ip6 => 1,
        };
        const list = f.lists[i][0..f.counts[i]];
        if (list.len == most) return;
        for (list) |*b| if (b.eql(&a)) return;
        f.lists[i][list.len] = a;
        f.counts[i] += 1;
    }

    /// Best first (RFC 6724), then the families in turn, beginning with the one of the best.
    pub fn arrange(f: *const Found, out: *[exchange.max_addresses]Address) u8 {
        return f.arrangeWith(out, sourceOf);
    }

    fn arrangeWith(f: *const Found, out: *[exchange.max_addresses]Address, source: *const fn (netaddr.Ip) ?netaddr.Ip) u8 {
        // IPv6 in front: of two that are as good as each other it is the first (as curl has it), whatever the lookup said.
        var ips: [2 * most]netaddr.Ip = undefined;
        var n: usize = 0;
        for ([_]usize{ 1, 0 }) |i| for (f.lists[i][0..f.counts[i]]) |*a| {
            ips[n] = ipOf(a);
            n += 1;
        };
        if (n == 0) return 0;
        netaddr.sortDestinations(ips[0..n], source) catch unreachable; // `most`
        const first = std.meta.activeTag(ips[0]);
        var turns: [2][most]netaddr.Ip = undefined;
        var counts: [2]usize = .{ 0, 0 };
        for (ips[0..n]) |ip| {
            const k = @intFromBool(ip != first);
            turns[k][counts[k]] = ip;
            counts[k] += 1;
        }
        var len: u8 = 0;
        for (0..most) |i| for (&turns, counts) |*list, count| if (i < count and len < out.len) {
            out[len] = f.find(list[i]);
            len += 1;
        };
        return len;
    }

    /// With its port, and its interface.
    fn find(f: *const Found, ip: netaddr.Ip) Address {
        for (&f.lists, f.counts) |*list, count| for (list[0..count]) |*a| if (ipOf(a).eql(ip)) return a.*;
        unreachable;
    }

    fn ipOf(a: *const Address) netaddr.Ip {
        return switch (a.*) {
            .ip4 => |x| .{ .v4 = x.bytes },
            .ip6 => |x| .{ .v6 = x.bytes },
        };
    }

    /// Where this machine would send from; null: it has no way there, and such an address comes last.
    fn sourceOf(ip: netaddr.Ip) ?netaddr.Ip {
        return if (comptime builtin.os.tag == .linux) netaddr.systemSource(ip) else ip;
    }
};

/// Asks the system for the addresses of `name`, on this thread.
pub fn lookup(io: Io, name: Io.net.HostName, port: u16, out: *[exchange.max_addresses]Address) exchange.Error!u8 {
    // The lookup must not block on it; a hosts file may have many lines for a name.
    var buf: [256]Io.net.HostName.LookupResult = undefined;
    var results: Io.Queue(Io.net.HostName.LookupResult) = .init(&buf);
    name.lookup(io, &results, .{ .port = port }) catch |err| return switch (err) {
        error.Canceled => error.Canceled,
        error.UnknownHostName, error.NoAddressReturned => error.UnknownHostName,
        else => error.ConnectFailed,
    };
    var found: Found = .{};
    while (results.getOneUncancelable(io)) |r| switch (r) {
        .address => |a| found.add(a),
        .canonical_name => {},
    } else |_| {}
    const n = found.arrange(out);
    return if (n == 0) error.UnknownHostName else n;
}

const testing = std.testing;

fn expectOrder(source: *const fn (netaddr.Ip) ?netaddr.Ip, given: []const []const u8, want: []const []const u8) !void {
    var f: Found = .{};
    for (given) |text| f.add(try .parse(text, 443));
    var out: [exchange.max_addresses]Address = undefined;
    const n = f.arrangeWith(&out, source);
    errdefer for (out[0..n]) |a| std.debug.print("  {f}\n", .{a});
    try testing.expectEqual(want.len, n);
    for (want, out[0..n]) |text, *a| {
        const b: Address = try .parse(text, 443);
        try testing.expect(b.eql(a));
    }
}

const Source = struct {
    fn both(ip: netaddr.Ip) ?netaddr.Ip {
        return switch (ip) {
            .v4 => netaddr.parseIp("198.51.100.7").?,
            .v6 => netaddr.parseIp("2001:db8:77::7").?,
        };
    }

    fn only4(ip: netaddr.Ip) ?netaddr.Ip {
        return if (ip == .v4) both(ip) else null;
    }
};

test "the families take turns, and the one with the best address begins" {
    // As a lookup gives them: all of one family, then all of the other.
    try expectOrder(Source.both, &.{ "192.0.2.1", "192.0.2.2", "192.0.2.3", "2001:db8::1", "2001:db8::2" }, &.{ "2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2", "192.0.2.3" });
    try expectOrder(Source.both, &.{ "2001:db8::1", "2001:db8::2", "2001:db8::3", "192.0.2.1" }, &.{ "2001:db8::1", "192.0.2.1", "2001:db8::2", "2001:db8::3" });
    // No way there over IPv6: it is still tried, but does not begin.
    try expectOrder(Source.only4, &.{ "2001:db8::1", "192.0.2.1", "192.0.2.2" }, &.{ "192.0.2.1", "2001:db8::1", "192.0.2.2" });
    try expectOrder(Source.both, &.{ "192.0.2.1", "192.0.2.2" }, &.{ "192.0.2.1", "192.0.2.2" });
    try expectOrder(Source.both, &.{ "192.0.2.1", "192.0.2.1", "2001:db8::1", "192.0.2.1", "2001:db8::1" }, &.{ "2001:db8::1", "192.0.2.1" });
    try expectOrder(Source.both, &.{}, &.{});
}

test "many addresses of one family do not push the other one out" {
    var f: Found = .{};
    for (0..200) |i| f.add(.{ .ip4 = .{ .bytes = .{ 192, 0, 2, @intCast(i) }, .port = 1 } });
    const six: Address = try .parse("2001:db8::1", 1);
    f.add(six);
    var out: [exchange.max_addresses]Address = undefined;
    try testing.expectEqual(out.len, f.arrangeWith(&out, Source.both));
    try testing.expect(out[0].eql(&six));
    for (out[1..]) |a| try testing.expect(a == .ip4);
    // With what this machine really has.
    try testing.expectEqual(out.len, f.arrange(&out));
}
