// SPDX-License-Identifier: MIT

//! Fuzz harness of what reads a peer's octets or text without a socket: the three capsules, the IP header with its
//! chain of extension headers, the taking of a hop, scopes through templates, the Context ID of a datagram. Every
//! choice comes out of one slice of drawn octets, so a saved input of `--fuzz` and a seed of the driver are read
//! alike. What the readers accept is checked against the rules said a second time here, without their code.

const std = @import("std");
const testing = std.testing;
const netaddr = @import("netaddr");
const testkit = @import("testkit");
const root = @import("root.zig");
const make = @import("packets_test.zig");
const capsule = root.capsule;
const packet = root.packet;
const Address = root.Address;
const Route = root.Route;
const Template = root.Template;
const Scope = root.Scope;
const hit = testkit.fuzz.driver.hit;

/// The drawn octets, one choice at a time; zeros once they are used up.
const Tape = struct {
    bytes: []const u8,
    at: usize = 0,

    fn byte(t: *Tape) u8 {
        if (t.at >= t.bytes.len) return 0;
        defer t.at += 1;
        return t.bytes[t.at];
    }

    /// Less than `n`, which is 256 at the most.
    fn below(t: *Tape, n: usize) usize {
        return t.byte() % n;
    }
};

/// An address of a small space, so that two drawn ones often meet: 10.0.0.x, or 2001:db8::x.
fn drawIp(tape: *Tape) netaddr.Ip {
    const last: u8 = @intCast(tape.below(8) * 32);
    if (tape.below(2) == 0) return .{ .v4 = .{ 10, 0, 0, last } };
    var b: [16]u8 = @splat(0);
    b[0..4].* = .{ 0x20, 0x01, 0x0d, 0xb8 };
    b[15] = last;
    return .{ .v6 = b };
}

fn version(ip: netaddr.Ip) u8 {
    return if (ip == .v4) 4 else 6;
}

/// The value of an ADDRESS_ASSIGN or ADDRESS_REQUEST, written by hand: each entry its number as an integer of
/// RFC 9000 in `wanted_octets` (in two where one does not hold it), the version, the address, the length.
fn encodeAddresses(out: []u8, list: []const Address, wanted_octets: usize) []u8 {
    var n: usize = 0;
    for (list) |a| {
        var id: u64 = a.request_id;
        const id_octets: usize = if (wanted_octets == 1 and id >= 64) 2 else wanted_octets;
        var i = id_octets;
        while (i > 0) {
            i -= 1;
            out[n + i] = @truncate(id);
            id >>= 8;
        }
        out[n] |= @as(u8, @intCast(std.math.log2_int(usize, id_octets))) << 6;
        n += id_octets;
        out[n] = version(a.prefix.addr);
        const ip = a.prefix.addr.asSlice();
        @memcpy(out[n + 1 ..][0..ip.len], ip);
        out[n + 1 + ip.len] = a.prefix.bits;
        n += 2 + ip.len;
    }
    return out[0..n];
}

fn expectSameAddresses(want: []const Address, got: []const Address) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| {
        try testing.expectEqual(w.request_id, g.request_id);
        try testing.expectEqual(w.prefix.bits, g.prefix.bits);
        try testing.expect(w.prefix.addr.eql(g.prefix.addr));
    }
}

/// True when an entry of `list` has the number of one before it that a reader with room for `kept` entries still
/// holds: what `capsule.readRequest` can see of a number used twice.
fn numberedTwice(list: []const Address, kept: usize) bool {
    for (list, 0..) |a, i| {
        for (list[0..@min(i, kept)]) |before_it| if (before_it.request_id == a.request_id) return true;
    }
    return false;
}

/// A list of entries, rules or no rules, written by hand: read exactly when every prefix is one, and as a request
/// exactly when it also has an entry, no number 0 and no number twice. Then the same octets with one of them
/// changed.
fn anyAddresses(tape: *Tape) !void {
    var list: [capsule.max_assigned + 1]Address = undefined;
    // Mostly a few; sometimes around the two limits.
    const n = switch (tape.below(8)) {
        0 => capsule.max_addresses + tape.below(2),
        1 => capsule.max_assigned + tape.below(2),
        else => tape.below(4),
    };
    var sound = true;
    var numbered = n != 0;
    for (list[0..n]) |*a| {
        const ip = drawIp(tape);
        const width: u8 = ip.bitLen();
        // Mostly of the full length, which has nothing behind it; sometimes shorter, sometimes longer than any.
        // A long list keeps the rules, so that its length is what is judged.
        const bits: u8 = if (n > 4) width else switch (tape.below(8)) {
            0 => width + 1,
            1 => @intCast(tape.below(width)),
            2 => 0,
            else => width,
        };
        a.* = .{ .request_id = if (n <= 4 and tape.below(4) == 0) 0 else 1 + @as(u62, tape.byte()), .prefix = .{ .addr = ip, .bits = bits } };
        if (bits > width or !a.prefix.masked().addr.eql(ip)) sound = false;
        if (a.request_id == 0) numbered = false;
    }
    var value_buf: [(capsule.max_assigned + 1) * 26]u8 = undefined;
    const value = encodeAddresses(&value_buf, list[0..n], @as(usize, 1) << @intCast(tape.below(4)));

    var out: [capsule.max_assigned]Address = undefined;
    if (capsule.readAddresses(value, &out)) |got| {
        try testing.expect(sound and n <= capsule.max_assigned);
        try expectSameAddresses(list[0..n], got);
        // What the writer makes of it is read as the same.
        var again_buf: [capsule.max_assigned * 26]u8 = undefined;
        var again: [capsule.max_assigned]Address = undefined;
        try expectSameAddresses(got, try capsule.readAddresses(try capsule.writeAddresses(&again_buf, got), &again));
        hit("addresses read");
    } else |err| switch (err) {
        error.Malformed => {
            try testing.expect(!sound);
            hit("addresses against a rule");
        },
        error.TooMany => {
            try testing.expect(n > capsule.max_assigned);
            hit("more addresses than are kept");
        },
    }
    var wanted: [capsule.max_addresses]Address = undefined;
    const twice = numberedTwice(list[0..n], wanted.len);
    if (capsule.readRequest(value, &wanted)) |got| {
        try testing.expect(sound and numbered and !twice and n <= capsule.max_addresses);
        try expectSameAddresses(list[0..n], got);
        hit("a request read");
    } else |err| switch (err) {
        error.Malformed => {
            try testing.expect(!sound or !numbered or twice);
            if (sound and numbered) hit("a request with a number twice") else hit("a request against a rule");
        },
        error.TooMany => {
            try testing.expect(sound and numbered and !twice and n > capsule.max_addresses);
            hit("a request for more than is answered");
        },
    }
    // The writer refuses what the reader would.
    if (n <= capsule.max_assigned) {
        var written_buf: [capsule.max_assigned * 26]u8 = undefined;
        try testing.expectEqual(sound, if (capsule.writeAddresses(&written_buf, list[0..n])) |_| true else |_| false);
    }

    if (value.len == 0) return;
    // One octet changed, or the last one cut off: read or refused, and what is read keeps the rules.
    var changed = value;
    if (tape.below(2) == 0) changed[tape.below(@min(value.len, 256))] ^= @as(u8, 1) << @intCast(tape.below(8)) else changed = value[0 .. value.len - 1];
    const got = capsule.readAddresses(changed, &out) catch {
        hit("changed addresses refused");
        return;
    };
    for (got) |a| {
        try testing.expect(a.prefix.bits <= a.prefix.addr.bitLen());
        try testing.expect(a.prefix.masked().addr.eql(a.prefix.addr));
    }
    hit("changed addresses read");
}

/// RFC 9484 section 4.7.3, said pair by pair.
fn inOrder(list: []const Route) bool {
    for (list, 0..) |a, i| {
        if (version(a.range.from) != version(a.range.to)) return false;
        if (a.range.from.compare(a.range.to) == .gt) return false;
        for (list[i + 1 ..]) |b| {
            const va = version(a.range.from);
            const vb = version(b.range.from);
            if (va > vb) return false;
            if (va != vb) continue;
            if (a.protocol > b.protocol) return false;
            // Of one protocol, each begins behind the end of the one before it.
            if (a.protocol == b.protocol and a.range.to.compare(b.range.from) != .lt) return false;
            // One for every protocol shares no address with one for a single protocol.
            if (a.protocol == 0 and b.protocol != 0 and
                a.range.from.compare(b.range.to) != .gt and b.range.from.compare(a.range.to) != .gt) return false;
        }
    }
    return true;
}

fn encodeRoutes(out: []u8, list: []const Route) []u8 {
    var n: usize = 0;
    for (list) |r| {
        const from = r.range.from.asSlice();
        const to = r.range.to.asSlice();
        out[n] = version(r.range.from);
        @memcpy(out[n + 1 ..][0..from.len], from);
        @memcpy(out[n + 1 + from.len ..][0..to.len], to);
        out[n + 1 + from.len + to.len] = r.protocol;
        n += 2 + from.len + to.len;
    }
    return out[0..n];
}

/// A list of ranges, in their order or not, written by hand: read exactly when it is in order, and refused by the
/// writer exactly when the reader would refuse it.
fn anyRoutes(tape: *Tape) !void {
    var list: [capsule.max_routes + 1]Route = undefined;
    const n = if (tape.below(16) == 0) capsule.max_routes + tape.below(2) else tape.below(5);
    if (n > 4) {
        // As many as are kept, or one more: each a single address behind the last.
        for (list[0..n], 0..) |*r, i| {
            const ip: netaddr.Ip = .{ .v4 = .{ 10, 0, @intCast(i >> 8), @intCast(i & 0xff) } };
            r.* = .{ .range = .{ .from = ip, .to = ip } };
        }
    } else {
        // In their order more often than drawn ends alone would be: half of them sorted by what the rules sort by.
        for (list[0..n]) |*r| {
            const a = drawIp(tape);
            var b = drawIp(tape);
            if (version(a) != version(b)) b = a;
            const swapped = a.compare(b) == .gt and tape.below(8) != 0;
            r.* = .{ .range = .{ .from = if (swapped) b else a, .to = if (swapped) a else b }, .protocol = ([_]u8{ 0, 6, 17 })[tape.below(3)] };
        }
        if (tape.below(2) == 0) std.mem.sort(Route, list[0..n], {}, before);
    }
    var value_buf: [(capsule.max_routes + 1) * 34]u8 = undefined;
    const value = encodeRoutes(&value_buf, list[0..n]);
    const ordered = inOrder(list[0..n]);

    var out: [capsule.max_routes]Route = undefined;
    if (capsule.readRoutes(value, &out)) |got| {
        try testing.expect(ordered and n <= capsule.max_routes);
        try testing.expectEqual(n, got.len);
        for (list[0..n], got) |w, g| {
            try testing.expect(w.range.from.eql(g.range.from) and w.range.to.eql(g.range.to));
            try testing.expectEqual(w.protocol, g.protocol);
        }
        var again_buf: [capsule.max_routes * 34]u8 = undefined;
        try testing.expectEqualSlices(u8, value, try capsule.writeRoutes(&again_buf, got));
        hit("routes read");
    } else |err| switch (err) {
        error.Malformed => {
            try testing.expect(!ordered);
            hit("routes out of order");
        },
        error.TooMany => {
            try testing.expect(n > capsule.max_routes);
            hit("more routes than are kept");
        },
    }
    try testing.expectEqual(ordered, capsule.routesInOrder(list[0..n]));
    if (n <= capsule.max_routes) {
        var written_buf: [capsule.max_routes * 34]u8 = undefined;
        try testing.expectEqual(ordered, if (capsule.writeRoutes(&written_buf, list[0..n])) |_| true else |_| false);
    }
    // Where a packet may go is said by the ranges one by one.
    if (ordered and n != 0) {
        const ip = drawIp(tape);
        const protocol = ([_]u8{ 1, 6, 17, 58 })[tape.below(4)];
        var allowed = false;
        for (list[0..n]) |r| {
            const inside = version(ip) == version(r.range.from) and ip.compare(r.range.from) != .lt and ip.compare(r.range.to) != .gt;
            const icmp: u8 = if (ip == .v4) 1 else 58;
            if (inside and (r.protocol == 0 or r.protocol == protocol or protocol == icmp)) allowed = true;
            try testing.expectEqual(inside and (r.protocol == 0 or r.protocol == protocol or protocol == icmp), r.allows(ip, protocol));
        }
        if (allowed) hit("a packet a route allows") else hit("a packet no route allows");
    }
    if (value.len == 0) return;
    // A cut value is never a list.
    try testing.expectError(error.Malformed, capsule.readRoutes(value[0 .. value.len - 1 - tape.below(@min(value.len, 8))], &out));
}

fn before(_: void, a: Route, b: Route) bool {
    if (version(a.range.from) != version(b.range.from)) return version(a.range.from) < version(b.range.from);
    if (a.protocol != b.protocol) return a.protocol < b.protocol;
    return a.range.from.compare(b.range.from) == .lt;
}

/// An IPv4 packet with drawn lengths: taken exactly when its header fits it and its length is the one it says.
/// Then a hop is taken from it: the checksum still holds, and nothing else is other.
fn anyPacket4(tape: *Tape) !void {
    var buf: [96]u8 = undefined;
    const payload_len = tape.below(24);
    // Drawn, because a header that says it is longer takes the front of the payload for its options.
    for (buf[64..][0..payload_len]) |*b| b.* = tape.byte();
    const p = make.ip4(&buf, .{ 10, 0, 0, tape.byte() }, .{ 192, 0, 2, tape.byte() }, tape.byte(), buf[64..][0..payload_len]);
    p[8] = switch (tape.below(4)) {
        0 => 0,
        1 => 1,
        else => tape.byte(),
    };
    // The header length: five words, as it is; or any, with the options it then has drawn too.
    const words: u8 = if (tape.below(4) == 0) @intCast(tape.below(16)) else 5;
    p[0] = 0x40 | words;
    const said: u16 = switch (tape.below(8)) {
        0 => @intCast(p.len + 1),
        1 => @intCast(p.len - 1),
        else => @intCast(p.len),
    };
    std.mem.writeInt(u16, p[2..4], said, .big);
    // The checksum over the header as long as it says it is, where the packet holds that much.
    const header_len = @as(usize, words) * 4;
    const fits = words >= 5 and header_len <= p.len;
    if (fits) {
        p[10] = 0;
        p[11] = 0;
        std.mem.writeInt(u16, p[10..12], make.checksum(p[0..header_len]), .big);
    }
    const h = packet.parse(p) catch {
        try testing.expect(!fits or said != p.len);
        hit("IPv4: refused");
        return;
    };
    try testing.expect(fits and said == p.len);
    try testing.expect(h.src.eql(.{ .v4 = p[12..16].* }) and h.dst.eql(.{ .v4 = p[16..20].* }));
    try testing.expectEqual(p[9], h.protocol);
    try testing.expectEqual(p[8], h.hops);
    var copy_buf: [96]u8 = undefined;
    const copy = copy_buf[0..p.len];
    @memcpy(copy, p);
    if (!packet.takeHop(p)) {
        try testing.expect(h.hops <= 1);
        try testing.expectEqualSlices(u8, copy, p);
        hit("IPv4: no hop left");
        return;
    }
    try testing.expect(h.hops > 1);
    try testing.expectEqual(h.hops - 1, p[8]);
    try testing.expectEqual(0, make.checksum(p[0..header_len]));
    copy[8] -= 1;
    @memcpy(copy[10..12], p[10..12]);
    try testing.expectEqualSlices(u8, copy, p);
    hit("IPv4: a hop taken");
}

/// An IPv6 packet with a chain of drawn extension headers: its protocol is the first header that is none, or what
/// a later fragment names; more than eight of them, or a cut anywhere, is no packet.
fn anyPacket6(tape: *Tape) !void {
    const kinds = [_]u8{ 0, 43, 60, 135, 139, 140, 44, 51 };
    var extensions: [10]make.Extension = undefined;
    const n = if (tape.below(8) == 0) 8 + tape.below(3) else tape.below(4);
    for (extensions[0..n]) |*e| {
        const kind = kinds[tape.below(kinds.len)];
        e.* = .{ .kind = kind, .len = switch (kind) {
            44 => 8,
            51 => @intCast(8 + 4 * tape.below(3)),
            else => @intCast(8 + 8 * tape.below(2)),
        } };
    }
    // Not an extension header, whatever is drawn.
    const protocol = ([_]u8{ 6, 17, 58, 50, 59, 4, 41 })[tape.below(7)];
    var buf: [40 + 10 * 16 + 8]u8 = undefined;
    const p = make.ip6(&buf, netaddr.parseIp6("2001:db8::1").?, netaddr.parseIp6("2001:db8::2").?, protocol, extensions[0..n], "payload!"[0..tape.below(9)]);
    p[7] = tape.byte();
    // What the chain says, walked by the list that made it: a fragment with an offset ends it.
    var expected = protocol;
    var counted = n;
    if (n != 0 and tape.below(2) == 0) {
        const which = tape.below(n);
        if (extensions[which].kind == 44) {
            var at: usize = 40;
            for (extensions[0..which]) |e| at += e.len;
            p[at + 2] = 0x01;
            expected = if (which + 1 < n) extensions[which + 1].kind else protocol;
            counted = which + 1;
        }
    }
    errdefer {
        std.debug.print("  IPv6 with {d} extension headers, {d} of them walked:", .{ n, counted });
        for (extensions[0..n]) |e| std.debug.print(" {d}/{d}", .{ e.kind, e.len });
        std.debug.print(" then {d}\n", .{protocol});
    }
    if (packet.parse(p)) |h| {
        try testing.expect(counted <= 8);
        try testing.expectEqual(expected, h.protocol);
        try testing.expectEqual(p[7], h.hops);
        try testing.expect(h.src.eql(.{ .v6 = p[8..24].* }) and h.dst.eql(.{ .v6 = p[24..40].* }));
        if (counted != n) hit("IPv6: a later fragment") else if (n != 0) hit("IPv6: extension headers") else hit("IPv6: no extension header");
        const hops = p[7];
        if (packet.takeHop(p)) {
            try testing.expect(hops > 1);
            try testing.expectEqual(hops - 1, p[7]);
        } else {
            try testing.expect(hops <= 1);
            try testing.expectEqual(hops, p[7]);
        }
    } else |_| {
        try testing.expect(counted > 8);
        hit("IPv6: too many extension headers");
    }
    // One octet less, and one more, than the packet says it has.
    try testing.expectError(error.Malformed, packet.parse(p[0 .. p.len - 1]));
    try testing.expectError(error.Malformed, packet.parse(buf[0 .. p.len + 1]));
    // Cut somewhere, with the length it then has written into it: read, and as the same, exactly when every
    // header that is walked still stands whole before the cut.
    if (n == 0) return;
    const cut = 40 + tape.below(p.len - 40);
    std.mem.writeInt(u16, p[4..6], @intCast(cut - 40), .big);
    var chain_end: usize = 40;
    for (extensions[0..counted]) |e| chain_end += e.len;
    if (packet.parse(p[0..cut])) |h| {
        try testing.expect(cut >= chain_end and counted <= 8);
        try testing.expectEqual(expected, h.protocol);
        hit("IPv6: cut behind its chain");
    } else |_| {
        try testing.expect(cut < chain_end or counted > 8);
        hit("IPv6: cut inside its chain");
    }
}

/// The entries of an ADDRESS_ASSIGN value, walked by hand; null for what is none.
fn walkAddresses(value: []const u8, out: []Address) ?[]Address {
    var at: usize = 0;
    var n: usize = 0;
    while (at < value.len) : (n += 1) {
        const id_len = @as(usize, 1) << @intCast(value[at] >> 6);
        if (value.len - at < id_len + 1) return null;
        var id: u64 = value[at] & 0x3f;
        for (value[at + 1 ..][0 .. id_len - 1]) |b| id = id << 8 | b;
        at += id_len;
        const ip_len: usize = switch (value[at]) {
            4 => 4,
            6 => 16,
            else => return null,
        };
        if (value.len - at < 2 + ip_len) return null;
        const octets = value[at + 1 ..][0..ip_len];
        const bits = value[at + 1 + ip_len];
        at += 2 + ip_len;
        if (bits > ip_len * 8) return null;
        // No bit stands behind the prefix.
        for (octets, 0..) |octet, i| {
            const of_prefix: usize = if (bits >= (i + 1) * 8) 8 else if (bits <= i * 8) 0 else bits - i * 8;
            if (of_prefix < 8 and octet & (@as(u8, 0xff) >> @intCast(of_prefix)) != 0) return null;
        }
        out[n] = .{ .request_id = @intCast(id), .prefix = .{ .addr = netaddr.Ip.fromSlice(octets).?, .bits = bits } };
    }
    return out[0..n];
}

/// The ranges of a ROUTE_ADVERTISEMENT value, walked by hand, each with its start not behind its end; null for
/// what is none. Their order is not looked at.
fn walkRoutes(value: []const u8, out: []Route) ?[]Route {
    var at: usize = 0;
    var n: usize = 0;
    while (at < value.len) : (n += 1) {
        const ip_len: usize = switch (value[at]) {
            4 => 4,
            6 => 16,
            else => return null,
        };
        if (value.len - at < 2 + 2 * ip_len) return null;
        const from = value[at + 1 ..][0..ip_len];
        const to = value[at + 1 + ip_len ..][0..ip_len];
        if (std.mem.order(u8, from, to) == .gt) return null;
        out[n] = .{ .range = .{ .from = netaddr.Ip.fromSlice(from).?, .to = netaddr.Ip.fromSlice(to).? }, .protocol = value[at + 1 + 2 * ip_len] };
        at += 2 + 2 * ip_len;
    }
    return out[0..n];
}

/// What section 4.7.3 asks of two ranges that stand one behind the other.
fn neighbours(a: Route, b: Route) bool {
    if (version(a.range.from) != version(b.range.from)) return version(a.range.from) < version(b.range.from);
    if (a.protocol != b.protocol) return a.protocol < b.protocol;
    return std.mem.order(u8, a.range.to.asSlice(), b.range.from.asSlice()) == .lt;
}

/// Any octets as the value of each of the three capsules: octets as they are drawn, or a list in its form with
/// drawn octets over some of it, behind it, or with its end cut off. Each reader says what a walk by hand says,
/// into a buffer of few entries so that a list too long is one of the answers, and reads nothing beyond the value.
fn anyValue(tape: *Tape) !void {
    var buf: [240]u8 = undefined;
    var len: usize = 0;
    if (tape.below(2) == 0) {
        len = tape.below(64);
        for (buf[0..len]) |*b| b.* = tape.byte();
    } else {
        if (tape.below(2) == 0) {
            var list: [5]Address = undefined;
            const n = tape.below(list.len + 1);
            for (list[0..n]) |*a| {
                const ip = drawIp(tape);
                a.* = .{ .request_id = @intCast(tape.below(4)), .prefix = .{ .addr = ip, .bits = ip.bitLen() } };
            }
            len = encodeAddresses(&buf, list[0..n], 1).len;
        } else {
            var list: [5]Route = undefined;
            const n = tape.below(list.len + 1);
            for (list[0..n]) |*r| {
                const ip = drawIp(tape);
                r.* = .{ .range = .{ .from = ip, .to = ip }, .protocol = ([_]u8{ 0, 6, 17 })[tape.below(3)] };
            }
            if (tape.below(4) != 0) std.mem.sort(Route, list[0..n], {}, before);
            len = encodeRoutes(&buf, list[0..n]).len;
        }
        if (len != 0) for (0..tape.below(3)) |_| {
            buf[tape.below(len)] = tape.byte();
        };
        switch (tape.below(4)) {
            0 => for (0..tape.below(12)) |_| {
                buf[len] = tape.byte();
                len += 1;
            },
            1 => len -= tape.below(@min(len, 8) + 1),
            else => {},
        }
    }
    // In a buffer of its own length, so that a read past its end is caught.
    const value = try testing.allocator.dupe(u8, buf[0..len]);
    defer testing.allocator.free(value);

    var walked_buf: [40]Address = undefined;
    const walked = walkAddresses(value, &walked_buf);
    var kept: [3]Address = undefined;
    if (capsule.readAddresses(value, &kept)) |got| {
        try expectSameAddresses(walked orelse return error.ReadWhatIsNoList, got);
        hit("any value: addresses");
    } else |err| switch (err) {
        error.Malformed => {
            try testing.expect(walked == null);
            hit("any value: no addresses");
        },
        error.TooMany => {
            try testing.expect(walked.?.len > kept.len);
            hit("any value: more addresses than are kept");
        },
    }
    var wanted: [2]Address = undefined;
    const no_request = no: {
        const list = walked orelse break :no true;
        if (list.len == 0 or numberedTwice(list, wanted.len)) break :no true;
        for (list) |a| if (a.request_id == 0) break :no true;
        break :no false;
    };
    if (capsule.readRequest(value, &wanted)) |got| {
        try testing.expect(!no_request);
        try expectSameAddresses(walked.?, got);
        hit("any value: a request");
    } else |err| switch (err) {
        error.Malformed => {
            try testing.expect(no_request);
            hit("any value: no request");
        },
        error.TooMany => {
            try testing.expect(!no_request and walked.?.len > wanted.len);
            hit("any value: a request for more than is kept");
        },
    }

    var ranges_buf: [40]Route = undefined;
    const ranges = walkRoutes(value, &ranges_buf);
    var kept_routes: [3]Route = undefined;
    const no_routes = no: {
        const list = ranges orelse break :no true;
        var i: usize = 1;
        while (i < list.len) : (i += 1) if (!neighbours(list[i - 1], list[i])) break :no true;
        // What one for every protocol may not share is held against the ranges that are kept.
        break :no !inOrder(list[0..@min(list.len, kept_routes.len)]);
    };
    if (capsule.readRoutes(value, &kept_routes)) |got| {
        try testing.expect(!no_routes);
        try testing.expectEqual(ranges.?.len, got.len);
        for (ranges.?, got) |w, g| {
            try testing.expect(w.range.from.eql(g.range.from) and w.range.to.eql(g.range.to));
            try testing.expectEqual(w.protocol, g.protocol);
        }
        hit("any value: routes");
    } else |err| switch (err) {
        error.Malformed => {
            try testing.expect(no_routes);
            hit("any value: no routes");
        },
        error.TooMany => {
            try testing.expect(!no_routes and ranges.?.len > kept_routes.len);
            hit("any value: more routes than are kept");
        },
    }
}

/// Any octets as a packet: refused or read, and never read beyond what is there.
fn anyOctets(tape: *Tape) !void {
    var buf: [80]u8 = undefined;
    const len = tape.below(buf.len + 1);
    for (buf[0..len]) |*b| b.* = tape.byte();
    if (len != 0 and tape.below(2) == 0) buf[0] = (if (tape.below(2) == 0) @as(u8, 0x40) else 0x60) | (buf[0] & 0x0f);
    // Half of them with the length they have written where their version looks for it.
    if (len >= 6 and tape.below(2) == 0) {
        if (buf[0] >> 4 == 4) std.mem.writeInt(u16, buf[2..4], @intCast(len), .big);
        if (buf[0] >> 4 == 6 and len >= 40) std.mem.writeInt(u16, buf[4..6], @intCast(len - 40), .big);
    }
    // In a buffer of its own length, so that a read past its end is caught.
    const exact = try testing.allocator.dupe(u8, buf[0..len]);
    defer testing.allocator.free(exact);
    if (packet.parse(exact)) |h| {
        try testing.expect(len >= 20);
        try testing.expectEqual(@as(u8, if (h.src == .v4) 4 else 6), exact[0] >> 4);
        hit("any octets: a packet");
    } else |_| hit("any octets: no packet");

    // And as a datagram: the packet stands behind Context ID 0, in any of its four lengths.
    const got = root.client.unwrap(exact);
    const id_len: usize = if (len == 0) 0 else @as(usize, 1) << @intCast(exact[0] >> 6);
    if (len == 0 or len < id_len) {
        try testing.expectEqual(null, got);
        return;
    }
    var id: u64 = exact[0] & 0x3f;
    for (exact[1..id_len]) |b| id = id << 8 | b;
    if (id == 0) {
        try testing.expectEqualSlices(u8, exact[id_len..], got.?);
        hit("a datagram of the tunnel");
    } else {
        try testing.expectEqual(null, got);
        hit("a datagram of another Context ID");
    }
}

/// Templates a proxy can serve.
const readable_templates = [_][]const u8{
    root.default_path,
    "/ip{?target,ipproto}",
    "/ip?t={target}&p={ipproto}",
    "/p/{ipproto}/t/{target}",
    "/x{?a,ipproto}{&target,b}",
    "/{target,ipproto}",
    "/only/{target}",
    "/only{?ipproto}",
    "/vpn",
};

fn drawScope(tape: *Tape, name_buf: *[64]u8) Scope {
    const protocol: ?u8 = if (tape.below(2) == 0) null else tape.byte();
    switch (tape.below(4)) {
        0 => return .{ .protocol = protocol },
        1 => {
            const ip = drawIp(tape);
            return .{ .target = .{ .prefix = .{ .addr = ip, .bits = ip.bitLen() } }, .protocol = protocol };
        },
        2 => {
            const ip = drawIp(tape);
            const prefix: netaddr.Prefix = .{ .addr = ip, .bits = @intCast(tape.below(@as(usize, ip.bitLen()) + 1)) };
            return .{ .target = .{ .prefix = prefix.masked() }, .protocol = protocol };
        },
        else => {
            const alphabet = "abz019-_AZ";
            const labels = 1 + tape.below(3);
            var n: usize = 0;
            for (0..labels) |i| {
                if (i != 0) {
                    name_buf[n] = '.';
                    n += 1;
                }
                // No number, decimal or hexadecimal, begins with one of these: the last label is none.
                name_buf[n] = if (i == labels - 1) "gkq"[tape.below(3)] else alphabet[tape.below(alphabet.len)];
                n += 1;
                for (0..tape.below(8)) |_| {
                    name_buf[n] = alphabet[tape.below(alphabet.len)];
                    n += 1;
                }
            }
            return .{ .target = .{ .name = name_buf[0..n] }, .protocol = protocol };
        },
    }
}

fn expectSameScope(want: Scope, got: Scope) !void {
    try testing.expectEqual(want.protocol, got.protocol);
    try testing.expectEqual(std.meta.activeTag(want.target), std.meta.activeTag(got.target));
    switch (want.target) {
        .any => {},
        .prefix => |prefix| {
            try testing.expectEqual(prefix.bits, got.target.prefix.bits);
            try testing.expect(prefix.addr.eql(got.target.prefix.addr));
        },
        .name => |name| try testing.expectEqualStrings(name, got.target.name),
    }
}

/// What every scope that was read has to be.
fn expectSound(s: Scope) !void {
    switch (s.target) {
        .any => {},
        .prefix => |prefix| {
            try testing.expect(prefix.bits <= prefix.addr.bitLen());
            try testing.expect(prefix.masked().addr.eql(prefix.addr));
        },
        .name => |name| {
            try testing.expect(name.len != 0 and name.len <= 253);
            try testing.expect(name[0] != '.' and name[name.len - 1] != '.');
            try testing.expect(std.mem.find(u8, name, "..") == null);
            var digits_only = true;
            for (name) |c| switch (c) {
                'a'...'z', 'A'...'Z', '-', '_' => digits_only = false,
                '0'...'9' => {},
                '.' => digits_only = true,
                else => return error.NotAHostName,
            };
            try testing.expect(!digits_only);
        },
    }
}

/// A URL as a server hands it over: the path, and what follows the first "?".
fn matchUrl(t: Template, url: []const u8, name_buf: *[root.scope.max_name + 1]u8) root.scope.MatchError!Scope {
    const cut = std.mem.findScalar(u8, url, '?') orelse url.len;
    return t.match(url[0..cut], url[@min(cut + 1, url.len)..], name_buf);
}

/// A scope through a template and back: the same, as far as the template has a variable for it. Then the same
/// request with one octet changed, taken out or put in.
fn roundTrip(tape: *Tape) !void {
    var name_buf: [64]u8 = undefined;
    const to = drawScope(tape, &name_buf);
    const text = readable_templates[tape.below(readable_templates.len)];
    const t: Template = try .parsePath(text);
    try testing.expect(t.readable());
    var url_buf: [256]u8 = undefined;
    const url = try t.expand(&url_buf, to);
    var back_buf: [root.scope.max_name + 1]u8 = undefined;
    // A template without a variable asks for no limit of that kind.
    var want = to;
    if (std.mem.find(u8, text, "target") == null) want.target = .any;
    if (std.mem.find(u8, text, "ipproto") == null) want.protocol = null;
    try expectSameScope(want, try matchUrl(t, url, &back_buf));
    switch (want.target) {
        .any => hit("no target there and back"),
        .prefix => hit("a prefix there and back"),
        .name => hit("a name there and back"),
    }

    var changed_buf: [257]u8 = undefined;
    const at = tape.below(url.len);
    const c = "a0%:/?&=.-*{ \x00\xff"[tape.below(15)];
    const changed: []const u8 = switch (tape.below(3)) {
        0 => replaced: {
            @memcpy(changed_buf[0..url.len], url);
            changed_buf[at] = c;
            break :replaced changed_buf[0..url.len];
        },
        1 => removed: {
            @memcpy(changed_buf[0..at], url[0..at]);
            @memcpy(changed_buf[at .. url.len - 1], url[at + 1 ..]);
            break :removed changed_buf[0 .. url.len - 1];
        },
        else => inserted: {
            @memcpy(changed_buf[0..at], url[0..at]);
            changed_buf[at] = c;
            @memcpy(changed_buf[at + 1 .. url.len + 1], url[at..]);
            break :inserted changed_buf[0 .. url.len + 1];
        },
    };
    const got = matchUrl(t, changed, &back_buf) catch |err| {
        switch (err) {
            error.NoMatch => hit("changed: not this template's"),
            error.InvalidTarget => hit("changed: no target"),
            error.InvalidProtocol => hit("changed: no protocol"),
            error.InvalidEncoding => hit("changed: no encoding"),
        }
        return;
    };
    hit("changed: a scope still");
    try expectSound(got);
    // What was read is a scope that this template asks for in the same way, or in its canonical one.
    var again_buf: [512]u8 = undefined;
    var third_buf: [root.scope.max_name + 1]u8 = undefined;
    try expectSameScope(got, try matchUrl(t, try t.expand(&again_buf, got), &third_buf));
}

/// What `anyTemplate` puts together, rules or no rules.
const pieces = [_][]const u8{
    "/",                 "/a",       "x",         "-",             "?",         "&",
    "t=",                "{target}", "{ipproto}", "{&ipproto}",    "{?target}", "{target,ipproto}",
    "{?target,ipproto}", "{foo}",    "{?foo}",    "{?foo,target}", "{+target}", "{target:3}",
    "{}",                "{",        "}",         "#",             " ",         ":",
    "%2F",               "%",        "|",
};

/// A template of any pieces: refused, or one that expands; and what one that says it is readable expands to is
/// read back as the same scope. One that says it is not is left at that.
fn anyTemplate(tape: *Tape) !void {
    var text_buf: [160]u8 = undefined;
    var n: usize = 0;
    if (tape.below(8) != 0) {
        text_buf[0] = '/';
        n = 1;
    }
    for (0..tape.below(7)) |_| {
        const piece = pieces[tape.below(pieces.len)];
        @memcpy(text_buf[n..][0..piece.len], piece);
        n += piece.len;
    }
    const text = text_buf[0..n];
    const t = Template.parsePath(text) catch {
        hit("a template refused");
        return;
    };
    var name_buf: [64]u8 = undefined;
    const to = drawScope(tape, &name_buf);
    var url_buf: [512]u8 = undefined;
    const url = try t.expand(&url_buf, to);
    var back_buf: [root.scope.max_name + 1]u8 = undefined;
    if (!t.readable()) {
        hit("a template nobody can read");
        return;
    }
    var want = to;
    if (std.mem.find(u8, text, "target") == null) want.target = .any;
    if (std.mem.find(u8, text, "ipproto") == null) want.protocol = null;
    try expectSameScope(want, try matchUrl(t, url, &back_buf));
    hit("a template read back");
}

fn harness(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var raw: [160]u8 = undefined;
    var tape: Tape = .{ .bytes = raw[0..src.slice(&raw)] };
    switch (tape.below(8)) {
        0 => try anyAddresses(&tape),
        1 => try anyRoutes(&tape),
        2 => try anyPacket4(&tape),
        3 => try anyPacket6(&tape),
        4 => try anyOctets(&tape),
        5 => try roundTrip(&tape),
        6 => try anyValue(&tape),
        else => try anyTemplate(&tape),
    }
}

fn fuzzOne(_: void, smith: *testing.Smith) !void {
    try harness(testing.Smith, smith, testing.allocator);
}

test "fuzz: capsules, packets, scopes and templates of any octets" {
    try testing.fuzz({}, fuzzOne, .{});
}

test "fuzz driver: CONNECTIP_FUZZ" {
    try testkit.fuzz.driver.run(harness, .{ .prefix = "CONNECTIP_FUZZ", .name = "connectip-octets" });
}
