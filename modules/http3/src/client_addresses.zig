// SPDX-License-Identifier: MIT

//! In which order the addresses of a name are tried (RFC 8305 section 4). `client_pool.zig` tries them, one a little after
//! the other.

const std = @import("std");
const builtin = @import("builtin");
const http = @import("http");
const netaddr = @import("netaddr");
const netlink = @import("netlink");
const exchange = @import("client_exchange.zig");
const https_records = @import("https_records.zig");

const Io = std.Io;
const Address = exchange.Address;

/// `http.Client.RequestOptions.addresses`: where the caller wants the connection to go, and nowhere else. They are tried in
/// his order.
pub const Pin = struct {
    list: [exchange.max_addresses]Address = undefined,
    len: u8 = 0,

    /// Of one address in a key: its family, port, octets and interface.
    const width = 1 + 2 + 16 + 4;
    pub const max_key = exchange.max_addresses * width;

    comptime {
        std.debug.assert(exchange.max_addresses >= http.Client.max_addresses);
    }

    /// `port` for those without one of their own.
    pub fn of(given: []const Address, port: u16) Pin {
        var p: Pin = .{};
        for (given[0..@min(given.len, p.list.len)]) |a| {
            p.list[p.len] = a;
            if (a.getPort() == 0) p.list[p.len].setPort(port);
            p.len += 1;
        }
        return p;
    }

    /// The same for the same addresses, in whatever order they are and how often; empty for none. So a connection
    /// serves only who allows every place it may have been made to, and no one waits where another list may lead him.
    pub fn key(p: *const Pin, buf: *[max_key]u8) []const u8 {
        var rows: [exchange.max_addresses][width]u8 = undefined;
        for (rows[0..p.len], p.list[0..p.len]) |*row, *a| {
            row.* = @splat(0);
            std.mem.writeInt(u16, row[1..3], a.getPort(), .big);
            switch (a.*) {
                .ip4 => |x| {
                    row[0] = 4;
                    row[3..7].* = x.bytes;
                },
                .ip6 => |x| {
                    row[0] = 6;
                    row[3..19].* = x.bytes;
                    std.mem.writeInt(u32, row[19..23], x.interface.index, .big);
                },
            }
        }
        std.mem.sort([width]u8, rows[0..p.len], {}, struct {
            fn less(_: void, x: [width]u8, y: [width]u8) bool {
                return std.mem.lessThan(u8, &x, &y);
            }
        }.less);
        var n: usize = 0;
        for (rows[0..p.len], 0..) |*row, i| {
            if (i != 0 and std.mem.eql(u8, row, &rows[i - 1])) continue;
            buf[n..][0..width].* = row.*;
            n += width;
        }
        return buf[0..n];
    }
};

test Pin {
    const v4 = struct {
        fn f(last: u8, port: u16) Address {
            return .{ .ip4 = .{ .bytes = .{ 192, 0, 2, last }, .port = port } };
        }
    }.f;
    const v6 = struct {
        fn f(port: u16, zone: u32) Address {
            return .{ .ip6 = .{ .bytes = .{ 0xfe, 0x80 } ++ @as([13]u8, @splat(0)) ++ .{1}, .port = port, .interface = .{ .index = zone } } };
        }
    }.f;
    var bufs: [2][Pin.max_key]u8 = undefined;
    const Case = struct { a: []const Address, b: []const Address, same: bool };
    for ([_]Case{
        .{ .a = &.{}, .b = &.{}, .same = true },
        .{ .a = &.{ v4(1, 0), v4(2, 0) }, .b = &.{ v4(2, 443), v4(1, 443), v4(2, 0) }, .same = true },
        .{ .a = &.{v4(1, 0)}, .b = &.{}, .same = false },
        .{ .a = &.{v4(1, 0)}, .b = &.{v4(2, 0)}, .same = false },
        .{ .a = &.{v4(1, 0)}, .b = &.{ v4(1, 0), v4(2, 0) }, .same = false },
        .{ .a = &.{v4(1, 0)}, .b = &.{v4(1, 444)}, .same = false },
        // One address on two links is two hosts.
        .{ .a = &.{v6(0, 1)}, .b = &.{v6(0, 2)}, .same = false },
        .{ .a = &.{v6(0, 1)}, .b = &.{v6(443, 1)}, .same = true },
    }) |case| {
        const a = Pin.of(case.a, 443);
        const b = Pin.of(case.b, 443);
        try std.testing.expectEqual(case.same, std.mem.eql(u8, a.key(&bufs[0]), b.key(&bufs[1])));
    }
    // His order, and no more than are tried.
    const many: [20]Address = @splat(v4(9, 0));
    try std.testing.expectEqual(exchange.max_addresses, Pin.of(&many, 1).len);
    const two = Pin.of(&.{ v4(2, 5), v4(1, 0) }, 443);
    try std.testing.expect(two.list[0].eql(&v4(2, 5)) and two.list[1].eql(&v4(1, 443)));
}

/// Of one family that are looked at at all: a hosts file may have many lines for a name.
const most = netaddr.max_sort_candidates / 2;

pub fn ipOf(a: *const Address) netaddr.Ip {
    return switch (a.*) {
        .ip4 => |x| .{ .v4 = x.bytes },
        .ip6 => |x| .{ .v6 = x.bytes },
    };
}

/// Where this machine would send from; null: it has no way there, and such an address comes last.
pub fn sourceOf(ip: netaddr.Ip) ?netaddr.Ip {
    return if (comptime builtin.os.tag == .linux) netaddr.systemSource(ip) else ip;
}

/// Through what this machine would send to an address: the interface, and the next router if there is one (none: the
/// address is on the link). `interface` 0: the system did not say.
pub const Through = struct {
    interface: u32 = 0,
    gateway: [16]u8 = @splat(0),

    pub fn known(t: Through) bool {
        return t.interface != 0;
    }

    /// Both are known, and they are not the same.
    pub fn other(a: Through, b: Through) bool {
        return a.known() and b.known() and (a.interface != b.interface or !std.mem.eql(u8, &a.gateway, &b.gateway));
    }
};

/// Where a connection's datagrams leave from, and through what.
pub const Way = struct {
    from: netaddr.Ip,
    through: Through = .{},

    /// Another network than `b`, as far as the two say.
    pub fn other(a: Way, b: Way) bool {
        return !a.from.eql(b.from) or a.through.other(b.through);
    }
};

/// One thread's questions to the routes of the system (Linux: rtnetlink, as `ip route get`, which needs no privilege).
/// The socket is opened at the first question and kept. Where the process may not have one, or the system has no
/// answer, nothing is known.
pub const Routes = struct {
    gpa: std.mem.Allocator,
    socket: ?netlink.Socket = null,
    /// The process may not have such a socket: it is not asked for again.
    refused: bool = false,

    pub fn deinit(r: *Routes) void {
        if (r.socket) |*s| s.close();
        r.socket = null;
    }

    pub fn ask(r: *Routes, ip: netaddr.Ip) Through {
        if (comptime builtin.os.tag != .linux) return .{};
        if (r.socket == null) {
            if (r.refused) return .{};
            r.socket = netlink.Socket.open(r.gpa) catch |err| {
                // No descriptor, no memory: that may be otherwise the next time.
                r.refused = err == error.AccessDenied or err == error.ProtocolNotSupported;
                return .{};
            };
        }
        const to = ip.unmap();
        const route = r.socket.?.routeGet(.{ .dst = switch (to) {
            .v4 => |*b| b,
            .v6 => |*b| b,
        } }) catch return .{};
        var t: Through = .{ .interface = route.oif };
        // An IPv4 route through an IPv6 router has it in `via`.
        const router = if (route.gateway_len != 0) route.gatewayBytes() else route.viaBytes();
        @memcpy(t.gateway[0..router.len], router);
        return t;
    }
};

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
};

/// A name out of an answer of the DNS, to be looked up: what holds for it are the lengths of the DNS, and not the rules for the
/// names of hosts. `_8443._https.a.example` is one (RFC 9460 section 2.3), and so is a target with "_". Null: it cannot
/// be asked for.
pub fn nameOfDns(text: []const u8) ?Io.net.HostName {
    if (text.len > https_records.max_name) return null;
    var labels = std.mem.splitScalar(u8, text, '.');
    while (labels.next()) |label| {
        if (label.len == 0 or label.len > 63) return null;
        for (label) |c| if (!https_records.Name.allowed(c)) return null;
    }
    return .{ .bytes = text };
}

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

test "a name of the DNS: its lengths count, and nothing that is only for hosts" {
    const l63: [63]u8 = @splat('a');
    const long = l63 ++ "." ++ l63 ++ "." ++ l63 ++ "." ++ l63[0..61];
    for ([_][]const u8{ "_8443._https.a.example", "svc_1.a.example", "-x-.example", "a", &l63, long }) |name|
        try testing.expectEqualStrings(name, nameOfDns(name).?.bytes);
    for ([_][]const u8{ "", ".", "a.", ".a", "a..b", "a b", "a\x00", l63 ++ "a", long ++ "a" }) |name|
        try testing.expect(nameOfDns(name) == null);
}
