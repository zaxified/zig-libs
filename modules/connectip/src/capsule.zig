// SPDX-License-Identifier: MIT

//! The three capsules of RFC 9484 section 4.7, as values: what stands behind the type and the length of a capsule
//! (`http3.capsule` reads and writes those). ADDRESS_ASSIGN tells the peer which addresses it may send from,
//! ADDRESS_REQUEST asks the peer for some, ROUTE_ADVERTISEMENT tells it where it may send to. Each one carries the
//! whole list, and replaces the one before. Nothing here keeps state or allocates.

const std = @import("std");
const netaddr = @import("netaddr");
const quic = @import("quic");
const varint = quic.varint;
const Ip = netaddr.Ip;

pub const address_assign: u62 = 0x01;
pub const address_request: u62 = 0x02;
pub const route_advertisement: u62 = 0x03;

/// Entries of one ADDRESS_REQUEST that are kept; a capsule with more is not read.
pub const max_addresses = 16;
/// Entries of one ADDRESS_ASSIGN that are kept: what an end has, and an answer to each entry of a request.
pub const max_assigned = 2 * max_addresses;
/// Ranges of one ROUTE_ADVERTISEMENT that are kept; a capsule with more is not read.
pub const max_routes = 64;

/// The longest entries: a Request ID of eight octets in front of an IPv6 prefix, and a range of IPv6.
const address_len_max = 8 + 1 + 16 + 1;
const route_len_max = 1 + 16 + 16 + 1;

/// The longest value of any of the three that holds no more than the limits above.
pub const max_value_len = @max(max_assigned * address_len_max, max_routes * route_len_max);

pub const ReadError = error{
    /// Against a rule of section 4.7: the stream is to be aborted (RFC 9297 section 3.3).
    Malformed,
    /// Sound so far, and with more entries than are kept.
    TooMany,
};

/// One Assigned Address or Requested Address (Figures 8 and 10).
pub const Address = struct {
    /// Of an assignment: the request it answers, or 0 for none. Of a request: never 0, and never used twice.
    request_id: u62 = 0,
    /// A whole prefix, or one address (`bits` of 32 or 128). The bits behind the prefix are zero.
    prefix: netaddr.Prefix,

    /// The answer to a request that was not granted: the unspecified address in its full length.
    pub fn refusal(request_id: u62, family: std.meta.Tag(Ip)) Address {
        return .{ .request_id = request_id, .prefix = switch (family) {
            .v4 => .{ .addr = .{ .v4 = @splat(0) }, .bits = 32 },
            .v6 => .{ .addr = .{ .v6 = @splat(0) }, .bits = 128 },
        } };
    }

    /// In a request: any address or prefix of the family will do, of the length that `prefix.bits` says. In an
    /// assignment the unspecified address is a refusal only in its full length (`isRefusal`): 0.0.0.0/0 is the
    /// whole of IPv4, assigned.
    pub fn isUnspecified(a: Address) bool {
        return a.prefix.addr.isUnspecified();
    }

    /// In an assignment: nothing was assigned for this request (section 4.7.1: the unspecified address with the
    /// longest prefix its family has).
    pub fn isRefusal(a: Address) bool {
        return a.prefix.addr.isUnspecified() and a.prefix.bits == a.prefix.width();
    }

    fn sound(a: Address) bool {
        return a.prefix.bits <= a.prefix.width() and a.prefix.masked().addr.eql(a.prefix.addr);
    }
};

/// One IP Address Range (Figure 12): both ends count.
pub const Route = struct {
    range: netaddr.IpRange,
    /// The protocol that may be sent there; 0 for every one. ICMP may always.
    protocol: u8 = 0,

    /// The whole of a family, for every protocol.
    pub const all4: Route = .{ .range = .{ .from = .{ .v4 = @splat(0) }, .to = .{ .v4 = @splat(0xff) } } };
    pub const all6: Route = .{ .range = .{ .from = .{ .v6 = @splat(0) }, .to = .{ .v6 = @splat(0xff) } } };

    pub fn of(to: netaddr.Prefix, protocol: u8) Route {
        return .{ .range = to.range(), .protocol = protocol };
    }

    /// True when a packet to `ip` whose upper protocol is `protocol` may be sent by this route.
    pub fn allows(r: Route, ip: Ip, protocol: u8) bool {
        if (!r.range.contains(ip)) return false;
        return r.protocol == 0 or r.protocol == protocol or protocol == icmpOf(ip);
    }
};

/// The protocol number of ICMP in the family of `ip`: it passes every limit on protocols (sections 4.6 and 4.7.3).
pub fn icmpOf(ip: Ip) u8 {
    return switch (ip) {
        .v4 => 1,
        .v6 => 58,
    };
}

fn version(ip: Ip) u8 {
    return switch (ip) {
        .v4 => 4,
        .v6 => 6,
    };
}

/// An address of the family that `v` names, from the front of `rest`.
fn takeIp(v: u8, rest: *[]const u8) error{Malformed}!Ip {
    const n: usize = switch (v) {
        4 => 4,
        6 => 16,
        else => return error.Malformed,
    };
    if (rest.len < n) return error.Malformed;
    defer rest.* = rest.*[n..];
    return Ip.fromSlice(rest.*[0..n]).?;
}

/// The entries of an ADDRESS_ASSIGN or an ADDRESS_REQUEST value, in `out`. An ADDRESS_REQUEST has one at the
/// least, and none of its Request IDs is 0: `readRequest`. The whole value is read before the count is looked
/// at: what breaks a rule is malformed however long the list is.
pub fn readAddresses(value: []const u8, out: []Address) ReadError![]Address {
    return readEntries(value, out, false);
}

fn readEntries(value: []const u8, out: []Address, comptime request: bool) ReadError![]Address {
    var rest = value;
    var n: usize = 0;
    while (rest.len != 0) : (n += 1) {
        const id = varint.read(rest) catch return error.Malformed;
        rest = rest[id.len..];
        if (rest.len == 0) return error.Malformed;
        const v = rest[0];
        rest = rest[1..];
        const ip = try takeIp(v, &rest);
        if (rest.len == 0) return error.Malformed;
        const a: Address = .{ .request_id = id.value, .prefix = .{ .addr = ip, .bits = rest[0] } };
        rest = rest[1..];
        if (!a.sound()) return error.Malformed;
        if (request) {
            if (a.request_id == 0) return error.Malformed;
            for (out[0..@min(n, out.len)]) |before| if (before.request_id == a.request_id) return error.Malformed;
        }
        if (n < out.len) out[n] = a;
    }
    if (n > out.len) return error.TooMany;
    return out[0..n];
}

/// `readAddresses` with the rules an ADDRESS_REQUEST has beyond it (section 4.7.2): one entry at the least, no
/// Request ID that is 0, and none twice in the capsule (held against the entries that are kept). Whether an ID
/// was used in an earlier capsule is not known here.
pub fn readRequest(value: []const u8, out: []Address) ReadError![]Address {
    const list = try readEntries(value, out, true);
    if (list.len == 0) return error.Malformed;
    return list;
}

pub const WriteError = error{
    NoSpaceLeft,
    /// A prefix longer than its family has, or with bits set behind it; ranges out of the order of section 4.7.3.
    Invalid,
};

/// The value of an ADDRESS_ASSIGN or an ADDRESS_REQUEST with `list`, in `out`.
pub fn writeAddresses(out: []u8, list: []const Address) WriteError![]u8 {
    var at: usize = 0;
    for (list) |a| {
        if (!a.sound()) return error.Invalid;
        at += varint.write(out[at..], a.request_id) catch return error.NoSpaceLeft;
        const ip = a.prefix.addr.asSlice();
        if (out.len - at < 2 + ip.len) return error.NoSpaceLeft;
        out[at] = version(a.prefix.addr);
        @memcpy(out[at + 1 ..][0..ip.len], ip);
        out[at + 1 + ip.len] = a.prefix.bits;
        at += 2 + ip.len;
    }
    return out[0..at];
}

/// The rules of section 4.7.3 for the ranges of one capsule: each a range of one family; sorted by family, then by
/// protocol, then by address, with nothing shared between two of one protocol; and none of protocol 0 sharing an
/// address with one of another protocol.
pub fn routesInOrder(list: []const Route) bool {
    for (list, 0..) |b, i| {
        if (!b.range.isValid()) return false;
        if (i != 0 and !follows(list[i - 1], b)) return false;
    }
    // Those of protocol 0 come first in their family, so the first of them is where the others are compared from.
    for (list, 0..) |a, i| {
        if (a.protocol != 0) continue;
        for (list[i + 1 ..]) |b| {
            if (b.protocol != 0 and a.range.overlaps(b.range)) return false;
        }
    }
    return true;
}

/// True when `b` may stand right behind `a`: the order of section 4.7.3 between two neighbours.
fn follows(a: Route, b: Route) bool {
    const va = version(a.range.from);
    const vb = version(b.range.from);
    if (va != vb) return va < vb;
    if (a.protocol != b.protocol) return a.protocol < b.protocol;
    return a.range.to.compare(b.range.from) == .lt;
}

/// The ranges of a ROUTE_ADVERTISEMENT value, in `out`. The whole value is read before the count is looked at:
/// a range that is none, and two neighbours out of their order, are malformed however long the list is. What
/// protocol 0 may not share with another protocol is looked at in the ranges that are kept.
pub fn readRoutes(value: []const u8, out: []Route) ReadError![]Route {
    var rest = value;
    var n: usize = 0;
    var last: ?Route = null;
    while (rest.len != 0) : (n += 1) {
        const v = rest[0];
        rest = rest[1..];
        const from = try takeIp(v, &rest);
        const to = try takeIp(v, &rest);
        if (rest.len == 0) return error.Malformed;
        const r: Route = .{ .range = .{ .from = from, .to = to }, .protocol = rest[0] };
        rest = rest[1..];
        if (!r.range.isValid()) return error.Malformed;
        if (last) |before| if (!follows(before, r)) return error.Malformed;
        last = r;
        if (n < out.len) out[n] = r;
    }
    if (!routesInOrder(out[0..@min(n, out.len)])) return error.Malformed;
    if (n > out.len) return error.TooMany;
    return out[0..n];
}

/// The value of a ROUTE_ADVERTISEMENT with `list`, in `out`.
pub fn writeRoutes(out: []u8, list: []const Route) WriteError![]u8 {
    if (!routesInOrder(list)) return error.Invalid;
    var at: usize = 0;
    for (list) |r| {
        const from = r.range.from.asSlice();
        const to = r.range.to.asSlice();
        if (out.len - at < 2 + 2 * from.len) return error.NoSpaceLeft;
        out[at] = version(r.range.from);
        @memcpy(out[at + 1 ..][0..from.len], from);
        @memcpy(out[at + 1 + from.len ..][0..to.len], to);
        out[at + 1 + 2 * from.len] = r.protocol;
        at += 2 + 2 * from.len;
    }
    return out[0..at];
}

/// One capsule of `kind` with `value` (RFC 9297 section 3.2: the type, the length, the value). The caller flushes.
pub fn write(w: *std.Io.Writer, kind: u62, value: []const u8) std.Io.Writer.Error!void {
    var header: [16]u8 = undefined;
    const a = varint.write(&header, kind) catch unreachable; // 16 octets hold two integers of 8
    // A slice of this address space has less than 2^62 octets.
    const b = varint.write(header[a..], @intCast(value.len)) catch unreachable;
    try w.writeAll(header[0 .. a + b]);
    try w.writeAll(value);
}

const testing = std.testing;

const zeros: [16]u8 = @splat(0);

test "a capsule is its type, its length and its value" {
    var buf: [400]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try write(&w, address_assign, &.{ 0, 4, 192, 0, 2, 11, 32 });
    try write(&w, route_advertisement, "");
    // A length that needs two octets.
    const long: [300]u8 = @splat(9);
    try write(&w, 0x1234, &long);
    const out = w.buffered();
    try testing.expectEqualSlices(u8, &.{ 1, 7, 0, 4, 192, 0, 2, 11, 32, 3, 0, 0x52, 0x34, 0x41, 0x2c }, out[0..15]);
    try testing.expectEqualSlices(u8, &long, out[15..]);
    var small: [8]u8 = undefined;
    var full: std.Io.Writer = .fixed(&small);
    try testing.expectError(error.WriteFailed, write(&full, address_assign, &.{ 0, 4, 192, 0, 2, 11, 32 }));
}

fn prefix(text: []const u8) netaddr.Prefix {
    return netaddr.parsePrefix(text).?;
}

fn range(text: []const u8) netaddr.IpRange {
    return netaddr.parseIpRange(text).?;
}

test "addresses are written as Figure 8 has them, octet by octet, and read back" {
    var buf: [128]u8 = undefined;
    var out: [4]Address = undefined;
    // Request ID 0 in one octet, version 4, the address, the length of the prefix.
    const one = try writeAddresses(&buf, &.{.{ .prefix = prefix("192.0.2.11/32") }});
    try testing.expectEqualSlices(u8, &.{ 0, 4, 192, 0, 2, 11, 32 }, one);
    // A Request ID that needs two octets (RFC 9000 section 16), version 6, a prefix of 64 bits.
    const two = try writeAddresses(&buf, &.{
        .{ .request_id = 300, .prefix = prefix("2001:db8:1:2::/64") },
        .{ .request_id = 1, .prefix = prefix("10.0.0.0/8") },
    });
    try testing.expectEqualSlices(u8, &([_]u8{ 0x41, 0x2c, 6, 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2 } ++ zeros[0..8].* ++ [_]u8{ 64, 1, 4, 10, 0, 0, 0, 8 }), two);
    const back = try readAddresses(two, &out);
    try testing.expectEqual(2, back.len);
    try testing.expectEqual(300, back[0].request_id);
    try testing.expect(back[0].prefix.eql(prefix("2001:db8:1:2::/64")));
    try testing.expectEqual(1, back[1].request_id);
    try testing.expect(back[1].prefix.eql(prefix("10.0.0.0/8")));
    // The Request ID in eight octets is the same number.
    const wide = [_]u8{ 0xc0, 0, 0, 0, 0, 0, 0, 7, 4, 10, 1, 2, 3, 32 };
    try testing.expectEqual(7, (try readAddresses(&wide, &out))[0].request_id);
    // No entry at all is an ADDRESS_ASSIGN that takes every address away.
    try testing.expectEqual(0, (try readAddresses("", &out)).len);
    try testing.expectEqual(0, (try writeAddresses(&buf, &.{})).len);
}

test "an address that breaks a rule of section 4.7.1 is malformed, at every place an entry can be cut" {
    var out: [4]Address = undefined;
    const good = [_]u8{ 0, 4, 192, 0, 2, 0, 24, 0, 6 } ++ [_]u8{0xfe} ++ zeros[0..15].* ++ [_]u8{8};
    try testing.expectEqual(2, (try readAddresses(&good, &out)).len);
    // Cut anywhere but between the two entries.
    for (1..good.len) |n| {
        if (n == 7) continue;
        try testing.expectError(error.Malformed, readAddresses(good[0..n], &out));
    }
    // A version that is neither.
    try testing.expectError(error.Malformed, readAddresses(&.{ 0, 5, 192, 0, 2, 0, 24 }, &out));
    try testing.expectError(error.Malformed, readAddresses(&.{ 0, 0, 192, 0, 2, 0, 24 }, &out));
    // A prefix longer than the address.
    try testing.expectError(error.Malformed, readAddresses(&.{ 0, 4, 192, 0, 2, 0, 33 }, &out));
    try testing.expectEqual(1, (try readAddresses(&.{ 0, 4, 192, 0, 2, 0, 32 }, &out)).len);
    try testing.expectError(error.Malformed, readAddresses(&([_]u8{ 0, 6 } ++ zeros ++ [_]u8{129}), &out));
    try testing.expectEqual(1, (try readAddresses(&([_]u8{ 0, 6 } ++ zeros ++ [_]u8{128}), &out)).len);
    // Bits behind the prefix: the last one of a /31, and of a /0.
    try testing.expectError(error.Malformed, readAddresses(&.{ 0, 4, 192, 0, 2, 1, 31 }, &out));
    try testing.expectEqual(1, (try readAddresses(&.{ 0, 4, 192, 0, 2, 2, 31 }, &out)).len);
    try testing.expectError(error.Malformed, readAddresses(&.{ 0, 4, 128, 0, 0, 0, 0 }, &out));
    try testing.expectEqual(1, (try readAddresses(&.{ 0, 4, 0, 0, 0, 0, 0 }, &out)).len);
}

test "more addresses than are kept is its own answer, and comes only for a list that is sound" {
    var out: [2]Address = undefined;
    const one = [_]u8{ 0, 4, 10, 0, 0, 1, 32 };
    const three = one ++ one ++ one;
    try testing.expectEqual(2, (try readAddresses(three[0..14], &out)).len);
    try testing.expectError(error.TooMany, readAddresses(&three, &out));
    // The third is malformed: that is said, not the count. And so is one further behind, and a cut at the end.
    try testing.expectError(error.Malformed, readAddresses(&(one ++ one ++ [_]u8{ 0, 4, 10, 0, 0, 1, 40 }), &out));
    try testing.expectError(error.Malformed, readAddresses(&(three ++ one ++ [_]u8{ 0, 7, 10, 0, 0, 1, 32 }), &out));
    try testing.expectError(error.Malformed, readAddresses(&(three ++ [_]u8{ 0, 4, 10 }), &out));
    // What was kept of a list too long is its front.
    try testing.expect(out[0].prefix.eql(prefix("10.0.0.1/32")) and out[1].prefix.eql(prefix("10.0.0.1/32")));
    var buf: [13]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, writeAddresses(&buf, &.{ .{ .prefix = prefix("10.0.0.1/32") }, .{ .prefix = prefix("10.0.0.2/32") } }));
    try testing.expectError(error.NoSpaceLeft, writeAddresses(buf[0..0], &.{.{ .prefix = prefix("10.0.0.1/32") }}));
    try testing.expectError(error.NoSpaceLeft, writeAddresses(buf[0..6], &.{.{ .prefix = prefix("10.0.0.1/32") }}));
    try testing.expectEqual(7, (try writeAddresses(buf[0..7], &.{.{ .prefix = prefix("10.0.0.1/32") }})).len);
    // What would be malformed for the reader is not written.
    try testing.expectError(error.Invalid, writeAddresses(&buf, &.{.{ .prefix = .{ .addr = .{ .v4 = .{ 10, 0, 0, 1 } }, .bits = 24 } }}));
    try testing.expectError(error.Invalid, writeAddresses(&buf, &.{.{ .prefix = .{ .addr = .{ .v4 = .{ 10, 0, 0, 0 } }, .bits = 33 } }}));
}

test "a request has an entry at the least, no Request ID 0 and none twice; a refusal is the unspecified address in full length" {
    var out: [4]Address = undefined;
    try testing.expectError(error.Malformed, readRequest("", &out));
    try testing.expectError(error.Malformed, readRequest(&.{ 0, 4, 0, 0, 0, 0, 32 }, &out));
    try testing.expectError(error.Malformed, readRequest(&.{ 1, 4, 0, 0, 0, 0, 32, 0, 4, 0, 0, 0, 0, 32 }, &out));
    const any = try readRequest(&.{ 1, 4, 0, 0, 0, 0, 32 }, &out);
    try testing.expect(any[0].isUnspecified());
    try testing.expect(!(Address{ .prefix = prefix("10.0.0.1/32") }).isUnspecified());
    // Two entries of one number; the same two with numbers of their own; and an assignment, where a number
    // stands as often as the request it answers had entries granted.
    const twice = [_]u8{ 1, 4, 0, 0, 0, 0, 32, 2, 4, 10, 0, 0, 1, 32, 1, 4, 10, 0, 0, 2, 32 };
    try testing.expectError(error.Malformed, readRequest(&twice, &out));
    try testing.expectEqual(3, (try readAddresses(&twice, &out)).len);
    try testing.expectEqual(2, (try readRequest(twice[0..14], &out)).len);
    // Too many of them is said for a request that is sound; a number 0 behind what is kept is malformed first.
    var two: [2]Address = undefined;
    try testing.expectError(error.TooMany, readRequest(&.{ 1, 4, 0, 0, 0, 0, 32, 2, 4, 0, 0, 0, 0, 32, 3, 4, 0, 0, 0, 0, 32 }, &two));
    try testing.expectError(error.Malformed, readRequest(&.{ 1, 4, 0, 0, 0, 0, 32, 2, 4, 0, 0, 0, 0, 32, 0, 4, 0, 0, 0, 0, 32 }, &two));
    try testing.expectError(error.Malformed, readRequest(&.{ 1, 4, 0, 0, 0, 0, 32, 2, 4, 0, 0, 0, 0, 32, 2, 4, 0, 0, 0, 0, 32 }, &two));

    var buf: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{ 9, 4, 0, 0, 0, 0, 32 }, try writeAddresses(&buf, &.{.refusal(9, .v4)}));
    try testing.expectEqualSlices(u8, &([_]u8{ 9, 6 } ++ zeros ++ [_]u8{128}), try writeAddresses(&buf, &.{.refusal(9, .v6)}));
    try testing.expect(Address.refusal(9, .v6).isUnspecified());
    // Only in its full length is the unspecified address a refusal: shorter, it is a prefix that was assigned.
    try testing.expect(Address.refusal(9, .v4).isRefusal() and Address.refusal(9, .v6).isRefusal());
    try testing.expect(!(Address{ .prefix = prefix("0.0.0.0/0") }).isRefusal());
    try testing.expect(!(Address{ .prefix = prefix("::/64") }).isRefusal());
    try testing.expect(!(Address{ .prefix = prefix("10.0.0.1/32") }).isRefusal());
    try testing.expect((Address{ .prefix = prefix("0.0.0.0/0") }).isUnspecified());
}

test "routes are written as Figure 12 has them and read back" {
    var buf: [128]u8 = undefined;
    var out: [4]Route = undefined;
    const value = try writeRoutes(&buf, &.{
        .{ .range = range("192.0.2.0-192.0.2.255") },
        .{ .range = range("2001:db8::-2001:db8::ffff"), .protocol = 17 },
    });
    try testing.expectEqualSlices(u8, &([_]u8{ 4, 192, 0, 2, 0, 192, 0, 2, 255, 0, 6, 0x20, 0x01, 0x0d, 0xb8 } ++ zeros[0..12].* ++
        [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ zeros[0..10].* ++ [_]u8{ 0xff, 0xff, 17 }), value);
    const back = try readRoutes(value, &out);
    try testing.expectEqual(2, back.len);
    try testing.expect(back[0].range.eql(range("192.0.2.0-192.0.2.255")));
    try testing.expectEqual(0, back[0].protocol);
    try testing.expect(back[1].range.eql(range("2001:db8::-2001:db8::ffff")));
    try testing.expectEqual(17, back[1].protocol);
    try testing.expectEqual(0, (try readRoutes("", &out)).len);
    // The whole of a family, and a prefix as a range.
    try testing.expectEqualSlices(u8, &.{ 4, 0, 0, 0, 0, 255, 255, 255, 255, 0 }, try writeRoutes(&buf, &.{.all4}));
    try testing.expectEqual(34, (try writeRoutes(&buf, &.{.all6})).len);
    try testing.expect(Route.of(prefix("10.1.0.0/16"), 6).range.eql(range("10.1.0.0-10.1.255.255")));
    try testing.expectEqual(6, Route.of(prefix("10.1.0.0/16"), 6).protocol);
}

test "the order of section 4.7.3: by family, then protocol, then address, with nothing shared" {
    const a = Route.of(prefix("10.0.0.0/24"), 0);
    const b = Route.of(prefix("10.0.1.0/24"), 0);
    const tcp = Route.of(prefix("10.9.0.0/24"), 6);
    const udp = Route.of(prefix("10.8.0.0/24"), 17);
    const six = Route.of(prefix("2001:db8::/32"), 0);
    try testing.expect(routesInOrder(&.{}));
    try testing.expect(routesInOrder(&.{ a, b, tcp, udp, six }));
    // The family first.
    try testing.expect(!routesInOrder(&.{ six, a }));
    // Then the protocol, whatever the addresses are.
    try testing.expect(!routesInOrder(&.{ udp, tcp }));
    try testing.expect(routesInOrder(&.{ tcp, udp }));
    try testing.expect(!routesInOrder(&.{ tcp, a }));
    // The protocol counts within a family only.
    try testing.expect(routesInOrder(&.{ udp, six }));
    // Then the address: the end of one strictly below the start of the next.
    try testing.expect(!routesInOrder(&.{ b, a }));
    try testing.expect(!routesInOrder(&.{ a, a }));
    try testing.expect(!routesInOrder(&.{ .{ .range = range("10.0.0.0-10.0.0.9") }, .{ .range = range("10.0.0.9-10.0.0.20") } }));
    try testing.expect(routesInOrder(&.{ .{ .range = range("10.0.0.0-10.0.0.9") }, .{ .range = range("10.0.0.10-10.0.0.20") } }));
    // Two protocols may share addresses; protocol 0 with another may not, wherever the two stand.
    try testing.expect(routesInOrder(&.{ Route.of(prefix("10.0.0.0/24"), 6), Route.of(prefix("10.0.0.0/24"), 17) }));
    try testing.expect(!routesInOrder(&.{ a, Route.of(prefix("10.0.0.128/25"), 17) }));
    try testing.expect(!routesInOrder(&.{ a, b, tcp, Route.of(prefix("10.0.1.7/32"), 17) }));
    try testing.expect(routesInOrder(&.{ a, Route.of(prefix("10.0.1.0/24"), 17) }));
    // The same addresses in the other family are not shared.
    try testing.expect(routesInOrder(&.{ .all4, Route.of(prefix("::/0"), 17) }));
    // A range that runs backwards, or from one family into the other.
    try testing.expect(routesInOrder(&.{.{ .range = range("10.0.0.0-10.0.0.9") }}));
    try testing.expect(!routesInOrder(&.{.{ .range = .{ .from = .{ .v4 = .{ 10, 0, 0, 9 } }, .to = .{ .v4 = .{ 10, 0, 0, 8 } } } }}));
    try testing.expect(!routesInOrder(&.{.{ .range = .{ .from = .{ .v4 = .{ 10, 0, 0, 9 } }, .to = .{ .v6 = @splat(0xff) } } }}));
}

test "routes that break a rule are malformed for the reader and not written by the writer" {
    var out: [4]Route = undefined;
    var buf: [128]u8 = undefined;
    const good = [_]u8{ 4, 10, 0, 0, 0, 10, 0, 0, 255, 0, 4, 10, 0, 1, 0, 10, 0, 1, 255, 0 };
    try testing.expectEqual(2, (try readRoutes(&good, &out)).len);
    for (1..good.len) |n| {
        if (n == 10) continue;
        try testing.expectError(error.Malformed, readRoutes(good[0..n], &out));
    }
    try testing.expectError(error.Malformed, readRoutes(&.{ 5, 10, 0, 0, 0, 10, 0, 0, 255, 0 }, &out));
    // The start above the end; equal ends are one address.
    try testing.expectError(error.Malformed, readRoutes(&.{ 4, 10, 0, 0, 2, 10, 0, 0, 1, 0 }, &out));
    try testing.expectEqual(1, (try readRoutes(&.{ 4, 10, 0, 0, 2, 10, 0, 0, 2, 0 }, &out)).len);
    // The second before the first.
    try testing.expectError(error.Malformed, readRoutes(&(good[10..].* ++ good[0..10].*), &out));
    try testing.expectError(error.Invalid, writeRoutes(&buf, &.{ Route.of(prefix("10.0.1.0/24"), 0), Route.of(prefix("10.0.0.0/24"), 0) }));
    // One more than is kept; and a list that long whose last range runs backwards is malformed first.
    var small: [1]Route = undefined;
    try testing.expectError(error.TooMany, readRoutes(&good, &small));
    try testing.expectError(error.Malformed, readRoutes(&(good[0..10].* ++ [_]u8{ 4, 10, 0, 1, 9, 10, 0, 1, 0, 0 }), &small));
    // So is what breaks a rule further behind than is kept: a range that is none, a neighbour out of its order,
    // a cut.
    try testing.expectError(error.Malformed, readRoutes(&(good ++ [_]u8{ 4, 10, 0, 3, 9, 10, 0, 3, 0, 0 }), &small));
    try testing.expectError(error.Malformed, readRoutes(&(good ++ good[0..10].*), &small));
    try testing.expectError(error.Malformed, readRoutes(&(good ++ [_]u8{ 4, 10, 0, 3 }), &small));
    try testing.expectError(error.TooMany, readRoutes(&(good ++ [_]u8{ 4, 10, 0, 3, 0, 10, 0, 3, 9, 0 }), &small));
    // The rule on protocol 0 is held against the ranges that are kept.
    var pair: [2]Route = undefined;
    const shared = good ++ [_]u8{ 4, 10, 0, 0, 7, 10, 0, 0, 7, 17 };
    try testing.expectError(error.Malformed, readRoutes(&shared, out[0..3]));
    try testing.expectError(error.TooMany, readRoutes(&shared, &pair));
    try testing.expectError(error.NoSpaceLeft, writeRoutes(buf[0..9], &.{.all4}));
    try testing.expectError(error.NoSpaceLeft, writeRoutes(buf[0..0], &.{.all4}));
    try testing.expectEqual(10, (try writeRoutes(buf[0..10], &.{.all4})).len);
    try testing.expectError(error.NoSpaceLeft, writeRoutes(buf[0..19], &.{ .all4, .all6 }));
}

test "a route lets a packet through by its address and its protocol, and ICMP of the family whatever the protocol" {
    const tcp = Route.of(prefix("192.0.2.0/24"), 6);
    const ip: Ip = .{ .v4 = .{ 192, 0, 2, 7 } };
    try testing.expect(tcp.allows(ip, 6));
    try testing.expect(!tcp.allows(ip, 17));
    try testing.expect(tcp.allows(ip, 1));
    // ICMPv6's number is no ICMP in IPv4.
    try testing.expect(!tcp.allows(ip, 58));
    try testing.expect(!tcp.allows(.{ .v4 = .{ 192, 0, 3, 7 } }, 6));
    try testing.expect(!tcp.allows(.{ .v4 = .{ 192, 0, 3, 7 } }, 1));
    const any = Route.of(prefix("2001:db8::/32"), 0);
    const six: Ip = netaddr.parseIp("2001:db8::1").?;
    try testing.expect(any.allows(six, 6) and any.allows(six, 0) and any.allows(six, 255));
    const udp = Route.of(prefix("2001:db8::/32"), 17);
    try testing.expect(udp.allows(six, 58));
    try testing.expect(!udp.allows(six, 1));
    try testing.expect(!udp.allows(ip, 17));
    try testing.expect(Route.all4.allows(ip, 47) and !Route.all4.allows(six, 47));
    try testing.expect(Route.all6.allows(six, 47) and !Route.all6.allows(ip, 47));
}

test "as many ranges as are kept are read, and one more is too many" {
    var list: [max_routes + 1]Route = undefined;
    for (&list, 0..) |*r, i| r.* = .of(.{ .addr = .{ .v4 = .{ 10, @intCast(i), 0, 0 } }, .bits = 16 }, 0);
    var value: [(max_routes + 1) * route_len_max]u8 = undefined;
    var out: [max_routes]Route = undefined;
    try testing.expectEqual(max_routes, (try readRoutes(try writeRoutes(&value, list[0..max_routes]), &out)).len);
    try testing.expectError(error.TooMany, readRoutes(try writeRoutes(&value, &list), &out));
}

test "the limits fit the longest entries" {
    try testing.expectEqual(26, address_len_max);
    try testing.expectEqual(34, route_len_max);
    try testing.expectEqual(64 * 34, max_value_len);
}
