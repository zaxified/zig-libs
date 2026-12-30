// SPDX-License-Identifier: MIT

//! `message.check` beside the plain form it had before it was made fast (2026-12-27): octet by octet, name by
//! name. The two have to say the same of any section.

const std = @import("std");
const qpack = @import("qpack");
const priority = @import("priority.zig");
const message = @import("message.zig");
const Kind = message.Kind;
const Message = message.Message;
const testing = std.testing;

fn plain(kind: Kind, fields: []const qpack.Field) error{Malformed}!Message {
    var m: Message = .{};
    var method: ?[]const u8 = null;
    var scheme: ?[]const u8 = null;
    var path: ?[]const u8 = null;
    var authority: ?[]const u8 = null;
    var protocol: ?[]const u8 = null;
    var host: ?[]const u8 = null;
    var status: ?[]const u8 = null;
    var regular = false;
    for (fields) |f| {
        if (f.name.len == 0) return error.Malformed;
        if (!validValue(f.value)) return error.Malformed;
        if (f.name[0] == ':') {
            // Pseudo-header fields come first, and trailers have none.
            if (regular or kind == .trailers) return error.Malformed;
            const slot: *?[]const u8 = if (kind == .response)
                if (eql(f.name, ":status")) &status else return error.Malformed
            else if (eql(f.name, ":method"))
                &method
            else if (eql(f.name, ":scheme"))
                &scheme
            else if (eql(f.name, ":path"))
                &path
            else if (eql(f.name, ":authority"))
                &authority
            else if (eql(f.name, ":protocol"))
                &protocol
            else
                return error.Malformed;
            if (slot.* != null) return error.Malformed;
            slot.* = f.value;
            continue;
        }
        regular = true;
        if (!validName(f.name) or connectionSpecific(f.name)) return error.Malformed;
        if (eql(f.name, "te") and !(kind == .request and eql(f.value, "trailers"))) return error.Malformed;
        if (kind == .trailers) {
            // Fields that frame a message or name its target have no place behind it (RFC 9110
            // section 6.5.1).
            if (eql(f.name, "content-length") or eql(f.name, "host")) return error.Malformed;
            continue;
        }
        if (eql(f.name, "content-length")) {
            const n = decimal(f.value) orelse return error.Malformed;
            if (m.content_length) |prev| if (prev != n) return error.Malformed;
            m.content_length = n;
        } else if (eql(f.name, "host")) {
            if (host != null) return error.Malformed;
            host = f.value;
        } else if (eql(f.name, "priority")) {
            if (priority.parse(f.value)) |p| m.priority = p;
        }
    }
    switch (kind) {
        .trailers => {},
        .response => {
            const s = status orelse return error.Malformed;
            if (s.len != 3) return error.Malformed;
            m.status = @intCast(decimal(s) orelse return error.Malformed);
            // 101 has no meaning in HTTP/3 (section 4.5).
            if (m.status < 100 or m.status == 101) return error.Malformed;
        },
        .request => {
            const meth = method orelse return error.Malformed;
            if (!token(meth)) return error.Malformed;
            m.method = if (eql(meth, "HEAD")) .head else if (eql(meth, "CONNECT")) .connect else if (eql(meth, "OPTIONS")) .options else .other;
            for ([_]?[]const u8{ authority, host }) |a| if (a) |v| {
                if (!validAuthority(v)) return error.Malformed;
            };
            if (authority) |a| if (host) |h| if (!std.ascii.eqlIgnoreCase(a, h)) return error.Malformed;
            if (protocol) |p| {
                // With CONNECT alone, whose target then has every part a GET has (RFC 8441 section 4).
                if (m.method != .connect or !token(p) or authority == null) return error.Malformed;
                m.protocol = p;
            } else if (m.method == .connect) {
                if (scheme != null or path != null or authority == null) return error.Malformed;
                return m;
            }
            const sc = scheme orelse return error.Malformed;
            const p = path orelse return error.Malformed;
            if (!token(sc)) return error.Malformed;
            const web = std.ascii.eqlIgnoreCase(sc, "http") or std.ascii.eqlIgnoreCase(sc, "https");
            if (web and authority == null and host == null) return error.Malformed;
            if (p.len == 0) return error.Malformed;
            // No fragment either, as `http.h1.isValidRequestTarget` has it.
            for (p) |c| if (c <= 0x20 or c >= 0x7f or c == '#') return error.Malformed;
            if (web and p[0] != '/' and !(m.method == .options and eql(p, "*"))) return error.Malformed;
        },
    }
    return m;
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

fn tokenChar(c: u8) bool {
    return switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

fn token(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (!tokenChar(c)) return false;
    return true;
}

fn validName(s: []const u8) bool {
    for (s) |c| if (!tokenChar(c) or std.ascii.isUpper(c)) return false;
    return true;
}

fn validValue(s: []const u8) bool {
    for (s) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return false;
    if (s.len == 0) return true;
    for ([_]u8{ s[0], s[s.len - 1] }) |c| if (c == ' ' or c == '\t') return false;
    return true;
}

fn validAuthority(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (c <= 0x20 or c >= 0x7f or c == '@' or c == '/' or c == '?' or c == '#') return false;
    return true;
}

fn connectionSpecific(name: []const u8) bool {
    for ([_][]const u8{ "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" }) |n| {
        if (eql(name, n)) return true;
    }
    return false;
}

fn decimal(s: []const u8) ?u64 {
    if (s.len == 0 or s.len > 19) return null;
    var n: u64 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') return null;
        n = n * 10 + (c - '0');
    }
    return n;
}

fn fld(name: []const u8, value: []const u8) qpack.Field {
    return .{ .name = name, .value = value };
}

/// How many sections of each kind passed, and how many did not.
var passed: [3]usize = @splat(0);
var failed: [3]usize = @splat(0);

fn same(kind: Kind, fields: []const qpack.Field) !void {
    const want = plain(kind, fields);
    const got = message.check(kind, fields);
    if (want) |_| passed[@backingInt(kind)] += 1 else |_| failed[@backingInt(kind)] += 1;
    // What passes goes to `http.mux` in a server, which then leaves out what was looked at here.
    if (kind == .request) try @import("message_mux_test.zig").agree(fields);
    if (std.meta.eql(want, got)) return;
    std.debug.print("{t}: plain says {any}, check {any}, of\n", .{ kind, want, got });
    for (fields) |f| std.debug.print("  \"{f}\" = \"{f}\"\n", .{ std.zig.fmtString(f.name), std.zig.fmtString(f.value) });
    return error.TheyDiffer;
}

const kinds = [_]Kind{ .request, .response, .trailers };
const get = [_]qpack.Field{ fld(":method", "GET"), fld(":scheme", "https"), fld(":authority", "a.example"), fld(":path", "/") };
const chat = [_]qpack.Field{ fld(":method", "CONNECT"), fld(":protocol", "websocket"), fld(":scheme", "https"), fld(":path", "/chat"), fld(":authority", "a") };

/// `fields` with the one at `at` replaced by `f`, or `f` behind them.
fn with(buf: *[8]qpack.Field, fields: []const qpack.Field, at: usize, f: qpack.Field) []const qpack.Field {
    @memcpy(buf[0..fields.len], fields);
    buf[at] = f;
    return buf[0..@max(fields.len, at + 1)];
}

const longest = 70;

/// Every octet at every place of the `field` of a section, for each length to `longest`. The others are `fill`.
fn everyOctet(kind: Kind, fields: []const qpack.Field, at: usize, name: []const u8, fill: u8, first: u8) !void {
    var buf: [8]qpack.Field = undefined;
    var text: [longest]u8 = @splat(fill);
    text[0] = first;
    for (0..longest + 1) |len| {
        const section = with(&buf, fields, at, fld(name, text[0..len]));
        try same(kind, section);
        for (0..len) |i| {
            const was = text[i];
            defer text[i] = was;
            for (0..256) |c| {
                text[i] = @intCast(c);
                try same(kind, section);
            }
        }
    }
}

test "every octet at every place of a value" {
    passed = @splat(0);
    failed = @splat(0);
    try everyOctet(.response, &.{fld(":status", "200")}, 1, "x", 'v', 'v');
    // Of 256 octets 32 are never good, and a space and a tab only inside.
    const places = longest * (longest + 1) / 2;
    const ends = 2 * longest - 1;
    try testing.expectEqual(@as(usize, longest + 1 + places * (256 - 32) - ends * 2), passed[1]);
}

test "every octet at every place of a request's value, of a path, an authority and a host" {
    try everyOctet(.request, &get, 4, "x", 'v', 'v');
    try everyOctet(.request, &get, 3, ":path", 'p', '/');
    try everyOctet(.request, &get, 2, ":authority", 'a', 'a');
    try everyOctet(.request, get[0..2] ++ get[3..4], 3, "host", 'h', 'h');
}

test "every octet at every place of a method, a scheme, a protocol and a name" {
    const short = 20;
    var buf: [8]qpack.Field = undefined;
    for (0..short + 1) |len| {
        var text: [short]u8 = @splat('t');
        for (0..len) |i| {
            defer text[i] = 't';
            for (0..256) |c| {
                text[i] = @intCast(c);
                try same(.request, with(&buf, &get, 0, fld(":method", text[0..len])));
                try same(.request, with(&buf, &get, 1, fld(":scheme", text[0..len])));
                try same(.request, with(&buf, &chat, 1, fld(":protocol", text[0..len])));
                try same(.request, with(&buf, &get, 4, fld(text[0..len], "1")));
                try same(.trailers, &.{fld(text[0..len], "1")});
            }
        }
    }
}

const names = [_][]const u8{ ":method", ":scheme", ":path", ":authority", ":protocol", ":status", "te", "host", "priority", "content-length", "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" };
const values = [_][]const u8{ "", "trailers", "u=1", "12", "GET", "HEAD", "OPTIONS", "CONNECT", "https", "HTTP", "urn", "/", "*", "a.example", "A.example", "200", "101", "099", "a b", " a", "a\x00", "websocket" };

/// A section of each kind that is right without `f`, with `f` in each of its places.
fn everywhere(f: qpack.Field) !void {
    var buf: [8]qpack.Field = undefined;
    for ([_]struct { Kind, []const qpack.Field }{
        .{ .request, &get },
        .{ .request, &chat },
        .{ .response, &.{ fld(":status", "200"), fld("x", "y") } },
        .{ .trailers, &.{fld("x", "y")} },
    }) |base| {
        const kind, const fields = base;
        for (0..fields.len + 1) |at| {
            try same(kind, with(&buf, fields, at, f));
            // And in front of the one that was there.
            @memcpy(buf[0..at], fields[0..at]);
            buf[at] = f;
            @memcpy(buf[at + 1 ..][0 .. fields.len - at], fields[at..]);
            try same(kind, buf[0 .. fields.len + 1]);
        }
    }
}

test "every known name, and with one octet changed, left out or added" {
    var buf: [32]u8 = undefined;
    for (names) |name| {
        for (values) |v| {
            try everywhere(fld(name, v));
            @memcpy(buf[1..][0..name.len], name);
            for ([_]u8{ 'a', ':', '-', 0 }) |c| {
                buf[0] = c;
                try everywhere(fld(buf[0 .. name.len + 1], v));
            }
            for ([_]u8{ 'a', ':', '-', 0 }) |c| {
                buf[name.len + 1] = c;
                try everywhere(fld(buf[1..][0 .. name.len + 1], v));
            }
            for (0..name.len) |i| {
                @memcpy(buf[0..i], name[0..i]);
                @memcpy(buf[i..][0 .. name.len - i - 1], name[i + 1 ..]);
                try everywhere(fld(buf[0 .. name.len - 1], v));
            }
        }
        for (0..name.len) |i| {
            @memcpy(buf[0..name.len], name);
            for (0..256) |c| {
                buf[i] = @intCast(c);
                try everywhere(fld(buf[0..name.len], "12"));
            }
        }
    }
}

test "sections drawn at random" {
    passed = @splat(0);
    failed = @splat(0);
    var prng: std.Random.DefaultPrng = .init(20261227);
    const r = prng.random();
    const usual = [_]qpack.Field{ get[0], get[1], get[2], get[3], fld("host", "a.example"), fld("content-length", "12"), fld("content-length", "12"), fld("priority", "u=1, i"), fld("te", "trailers"), fld("x-request-id", "5f0c1a7e-93b2-4d8e"), fld("etag", "\"33a6\""), fld(":status", "200"), fld(":method", "CONNECT"), fld(":method", "OPTIONS"), fld(":path", "*"), fld(":protocol", "websocket") };
    for (0..60_000) |_| {
        var section: [10]qpack.Field = undefined;
        var n: usize = 0;
        const kind = kinds[r.uintLessThan(usize, kinds.len)];
        // Mostly the head of a message, then what comes.
        if (r.uintLessThan(u8, 8) != 0) switch (kind) {
            .request => {
                const base: []const qpack.Field = if (r.boolean()) &get else &chat;
                @memcpy(section[0..base.len], base);
                n = base.len;
                if (r.uintLessThan(u8, 4) == 0) r.shuffle(qpack.Field, section[0..n]);
                n -= @intFromBool(r.uintLessThan(u8, 8) == 0);
            },
            .response => {
                section[0] = fld(":status", "204");
                n = 1;
            },
            .trailers => {},
        };
        for (0..r.uintLessThan(usize, section.len - n)) |_| {
            section[n] = if (r.uintLessThan(u8, 8) == 0)
                fld(names[r.uintLessThan(usize, names.len)], values[r.uintLessThan(usize, values.len)])
            else
                usual[if (r.uintLessThan(u8, 8) == 0) r.uintLessThan(usize, usual.len) else 7 + r.uintLessThan(usize, 4)];
            n += 1;
        }
        try same(kind, section[0..n]);
    }
    for (passed, failed) |yes, no| try testing.expect(yes > 1000 and no > 1000);
}
