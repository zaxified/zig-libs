// SPDX-License-Identifier: MIT

//! Fuzz harness of what reads a peer's text or octets without a socket: targets and templates, the frame of a
//! datagram, the default policy. Every choice comes out of one slice of drawn octets, so a saved input of `--fuzz`
//! and a seed of the driver are read alike.

const std = @import("std");
const testing = std.testing;
const netaddr = @import("netaddr");
const testkit = @import("testkit");
const root = @import("root.zig");
const frame = root.frame;
const Target = root.Target;
const Template = root.Template;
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

/// Templates a proxy can serve.
const readable_templates = [_][]const u8{
    root.default_path,
    "/masque{?target_host,target_port}",
    "/masque?h={target_host}&p={target_port}",
    "/p/{target_port}/h/{target_host}",
    "/x{?a,target_port}{&target_host,b}",
    "/{target_host,target_port}",
};

/// What `anyTemplate` puts together, rules or no rules.
const pieces = [_][]const u8{
    "/",                          "/a",            "x",             "-",                  "?",              "&",
    "h=",                         "{target_host}", "{target_port}", "{&target_port}",     "{?target_host}", "{target_host,target_port}",
    "{?target_host,target_port}", "{foo}",         "{?foo}",        "{?foo,target_host}", "{+target_host}", "{target_host:3}",
    "{}",                         "{",             "}",             "#",                  " ",              ":",
};

fn drawTarget(tape: *Tape, name_buf: *[64]u8) Target {
    const port: u16 = @max(1, @as(u16, tape.byte()) << 8 | tape.byte());
    switch (tape.below(3)) {
        0 => return .{ .host = .{ .ip = .{ .v4 = .{ tape.byte(), tape.byte(), tape.byte(), tape.byte() } } }, .port = port },
        1 => {
            var b: [16]u8 = undefined;
            for (&b) |*x| x.* = tape.byte();
            // As `parseHost` gives it: a mapped address is the IPv4 one.
            const ip: netaddr.Ip = .{ .v6 = b };
            return .{ .host = .{ .ip = ip.unmap() }, .port = port };
        },
        else => {
            const alphabet = "abz019-_AZ";
            const labels = 1 + tape.below(3);
            var n: usize = 0;
            for (0..labels) |i| {
                const last = i == labels - 1;
                if (i != 0) {
                    name_buf[n] = '.';
                    n += 1;
                }
                // No number, decimal or hexadecimal, begins with one of these: the last label is none.
                name_buf[n] = if (last) "gkq"[tape.below(3)] else alphabet[tape.below(alphabet.len)];
                n += 1;
                for (0..tape.below(8)) |_| {
                    name_buf[n] = alphabet[tape.below(alphabet.len)];
                    n += 1;
                }
            }
            return .{ .host = .{ .name = name_buf[0..n] }, .port = port };
        },
    }
}

fn expectSame(want: Target, got: Target) !void {
    try testing.expectEqual(want.port, got.port);
    switch (want.host) {
        .ip => |ip| {
            try testing.expect(got.host == .ip);
            try testing.expect(ip.eql(got.host.ip));
        },
        .name => |name| {
            try testing.expect(got.host == .name);
            try testing.expectEqualStrings(name, got.host.name);
        },
    }
}

/// A URL as a server hands it over: the path, and what follows the first "?".
fn matchUrl(t: Template, url: []const u8, name_buf: *[root.target.max_name + 1]u8) root.target.MatchError!Target {
    const cut = std.mem.findScalar(u8, url, '?') orelse url.len;
    return t.match(url[0..cut], url[@min(cut + 1, url.len)..], name_buf);
}

/// What every target that was read has to be, said without the reader's own code.
fn expectSound(to: Target) !void {
    try testing.expect(to.port != 0);
    switch (to.host) {
        .ip => |ip| switch (ip) {
            .v4 => {},
            // ::ffff:0:0/96 is never given as IPv6: whoever judges it would not see the IPv4 address it reaches.
            .v6 => |b| try testing.expect(!(std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff)),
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
            // The last label is no decimal number.
            try testing.expect(!digits_only);
        },
    }
}

/// A target through a template and back; then the same request with one octet changed, taken out or put in.
fn roundTrip(tape: *Tape) !void {
    var name_buf: [64]u8 = undefined;
    const to = drawTarget(tape, &name_buf);
    const t: Template = try .parsePath(readable_templates[tape.below(readable_templates.len)]);
    try testing.expect(t.readable());
    var url_buf: [256]u8 = undefined;
    const url = try t.expand(&url_buf, to);
    var back_buf: [root.target.max_name + 1]u8 = undefined;
    try expectSame(to, try matchUrl(t, url, &back_buf));
    if (to.host == .ip) hit("an address there and back") else hit("a name there and back");

    var changed_buf: [257]u8 = undefined;
    const at = tape.below(url.len);
    const c = "a0%:/?&=.-{ \x00\xff"[tape.below(14)];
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
            error.InvalidHost => hit("changed: no host"),
            error.InvalidPort => hit("changed: no port"),
            error.InvalidEncoding => hit("changed: no encoding"),
        }
        return;
    };
    hit("changed: a target still");
    try expectSound(got);
    // What was read is a target that this template asks for in the same way, or in its canonical one.
    var again_buf: [512]u8 = undefined;
    var third_buf: [root.target.max_name + 1]u8 = undefined;
    try expectSame(got, try matchUrl(t, try t.expand(&again_buf, got), &third_buf));
}

/// A template of any pieces: refused, or one that expands; and what it expands to is read back as the same
/// target exactly when the template says it is readable, and is no request of it otherwise.
fn anyTemplate(tape: *Tape) !void {
    var text_buf: [160]u8 = undefined;
    var n: usize = 0;
    if (tape.below(8) != 0) {
        text_buf[0] = '/';
        n = 1;
    }
    if (tape.below(2) == 0) {
        for (0..tape.below(7)) |_| {
            const piece = pieces[tape.below(pieces.len)];
            @memcpy(text_buf[n..][0..piece.len], piece);
            n += piece.len;
        }
    } else {
        // Half of them with each variable once, so that the rules are kept more often than not: the two in a
        // drawn order and form, and a drawn piece of text in front of, between and behind them.
        const joints = [_][]const u8{ "", "/", "x", "-", ":", "?", "&", "?a=", "{foo}", "{?foo}", "%2F", "~" };
        const hosts = [_][]const u8{ "{target_host}", "{?target_host}", "{&target_host}", "{?x,target_host}" };
        const ports = [_][]const u8{ "{target_port}", "{?target_port}", "{&target_port}", "{&target_port,y}" };
        const host_first = tape.below(2) == 0;
        const host = hosts[tape.below(hosts.len)];
        const port = ports[tape.below(ports.len)];
        for ([_][]const u8{
            joints[tape.below(joints.len)],
            if (host_first) host else port,
            joints[tape.below(joints.len)],
            if (host_first) port else host,
            joints[tape.below(joints.len)],
        }) |piece| {
            @memcpy(text_buf[n..][0..piece.len], piece);
            n += piece.len;
        }
    }
    const t = Template.parsePath(text_buf[0..n]) catch {
        hit("a template refused");
        return;
    };
    var name_buf: [64]u8 = undefined;
    const to = drawTarget(tape, &name_buf);
    var url_buf: [512]u8 = undefined;
    const url = try t.expand(&url_buf, to);
    var back_buf: [root.target.max_name + 1]u8 = undefined;
    const got = matchUrl(t, url, &back_buf);
    if (t.readable()) {
        try expectSame(to, try got);
        hit("a template read back");
    } else {
        try testing.expectError(error.NoMatch, got);
        hit("a template nobody can read");
    }
}

/// Any octets as an HTTP Datagram, against the integer of RFC 9000 section 16 read by hand.
fn anyFrame(tape: *Tape) !void {
    var buf: [24]u8 = undefined;
    const len = tape.below(buf.len + 1);
    for (buf[0..len]) |*b| b.* = tape.byte();
    // One in four with Context ID 0, in any of its four lengths: drawn octets seldom spell it.
    if (len != 0 and tape.below(4) == 0) {
        buf[0] &= 0xc0;
        const id_octets = @as(usize, 1) << @intCast(buf[0] >> 6);
        @memset(buf[1..@min(id_octets, len)], 0);
    }
    const d = buf[0..len];
    const got = frame.unwrap(d);
    const id_len: usize = if (len == 0) 0 else @as(usize, 1) << @intCast(d[0] >> 6);
    if (len == 0 or len < id_len) {
        try testing.expect(got == .malformed);
        hit("a datagram without a whole Context ID");
    } else {
        var id: u64 = d[0] & 0x3f;
        for (d[1..id_len]) |b| id = id << 8 | b;
        if (id == 0) {
            try testing.expectEqualSlices(u8, d[id_len..], got.udp);
            hit("a datagram of UDP");
        } else {
            try testing.expectEqual(id, @as(u64, got.unknown));
            hit("a datagram of another Context ID");
        }
    }
    // The first octets alone say the same as the whole.
    const first = d[0..@min(len, frame.max_prefix_len)];
    try testing.expectEqual(if (got == .udp) frame.Kind.udp else frame.Kind.other, frame.kind(first, len));
    // As the beginning of a longer datagram, of a length around the limit: only the length tells the two kinds of
    // Context ID 0 apart, and it is the payload's length that counts.
    if (len >= frame.max_prefix_len) {
        const whole: u64 = 65520 + @as(u64, tape.below(32));
        const kind = frame.kind(first, whole);
        if (got != .udp) {
            try testing.expectEqual(frame.Kind.other, kind);
        } else if (whole - id_len > 65527) {
            try testing.expectEqual(frame.Kind.too_long, kind);
            hit("the beginning of a datagram longer than UDP has");
        } else {
            try testing.expectEqual(frame.Kind.udp, kind);
            hit("the beginning of a long datagram of UDP");
        }
    }
    // What `wrap` makes is read as the payload it was given.
    var out: [buf.len + frame.prefix_len]u8 = undefined;
    try testing.expectEqualSlices(u8, d, frame.unwrap(try frame.wrap(&out, d)).udp);
}

/// The default policy sees through the two ways of writing an IPv4 address as an IPv6 one, and lets no IPv6
/// address through that is not global unicast.
fn anyAddress(tape: *Tape) !void {
    const q = [4]u8{ tape.byte(), tape.byte(), tape.byte(), tape.byte() };
    const public = root.isPublic(.{ .v4 = q });
    const mapped = @as([10]u8, @splat(0)) ++ [2]u8{ 0xff, 0xff } ++ q;
    const nat64 = [4]u8{ 0x00, 0x64, 0xff, 0x9b } ++ @as([8]u8, @splat(0)) ++ q;
    try testing.expectEqual(public, root.isPublic(.{ .v6 = mapped }));
    try testing.expectEqual(public, root.isPublic(.{ .v6 = nat64 }));
    // Never: this host, the networks nobody routes, multicast and what lies above it.
    if (q[0] == 0 or q[0] == 10 or q[0] == 127 or q[0] >= 224 or (q[0] == 169 and q[1] == 254) or
        (q[0] == 192 and q[1] == 168) or (q[0] == 172 and q[1] & 0xf0 == 16))
    {
        try testing.expect(!public);
    }
    if (public) hit("a public IPv4 address") else hit("an IPv4 address of special use");

    var b: [16]u8 = undefined;
    for (&b) |*x| x.* = tape.byte();
    // Half of them where the registries are: the first octets from a short list.
    const heads = [_][2]u8{ .{ 0x20, 0x01 }, .{ 0x20, 0x02 }, .{ 0x3f, 0xff }, .{ 0xfe, 0x80 }, .{ 0xfc, 0x00 }, .{ 0xff, 0x02 }, .{ 0x00, 0x00 }, .{ 0x26, 0x06 } };
    if (tape.below(2) == 0) b[0..2].* = heads[tape.below(heads.len)];
    const ip: netaddr.Ip = .{ .v6 = b };
    if (root.isPublic(ip)) {
        try testing.expect(b[0] >> 5 == 1 or ip.unmap() == .v4 or std.mem.eql(u8, b[0..12], nat64[0..12]));
        hit("a public IPv6 address");
    } else hit("an IPv6 address of special use");
}

fn harness(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var raw: [96]u8 = undefined;
    var tape: Tape = .{ .bytes = raw[0..src.slice(&raw)] };
    switch (tape.below(4)) {
        0 => try roundTrip(&tape),
        1 => try anyTemplate(&tape),
        2 => try anyFrame(&tape),
        else => try anyAddress(&tape),
    }
}

fn fuzzOne(_: void, smith: *testing.Smith) !void {
    try harness(testing.Smith, smith, testing.allocator);
}

test "fuzz: targets, templates, datagrams and addresses of any octets" {
    try testing.fuzz({}, fuzzOne, .{});
}

test "fuzz driver: CONNECTUDP_FUZZ" {
    try testkit.fuzz.driver.run(harness, .{ .prefix = "CONNECTUDP_FUZZ", .name = "connectudp-text" });
}
