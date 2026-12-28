// SPDX-License-Identifier: MIT

//! What makes a field section a message of HTTP (RFC 9114 sections 4.1.2 to 4.4): names, values,
//! pseudo-header fields, connection-specific fields and the declared content length. A section that
//! fails here is "malformed", a stream error of type H3_MESSAGE_ERROR. What a server does with a
//! request that passes (its target, its codings) is the server's business.

const std = @import("std");
const qpack = @import("qpack");
const priority = @import("priority.zig");
const Priority = priority.Priority;

pub const Kind = enum { request, response, trailers };
pub const Method = enum { other, head, connect, options };

pub const Message = struct {
    method: Method = .other,
    /// Of a response.
    status: u16 = 0,
    content_length: ?u64 = null,
    /// Of a `priority` field that parses.
    priority: ?Priority = null,
    /// `:protocol`: an extended CONNECT (RFC 9220).
    protocol: ?[]const u8 = null,
};

pub fn check(kind: Kind, fields: []const qpack.Field) error{Malformed}!Message {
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
        const known: Known = .of(f.name);
        if (f.name[0] == ':') {
            // Pseudo-header fields come first, and trailers have none.
            if (regular or kind == .trailers) return error.Malformed;
            const slot: *?[]const u8 = if (kind == .response)
                if (known == .status) &status else return error.Malformed
            else switch (known) {
                .method => &method,
                .scheme => &scheme,
                .path => &path,
                .authority => &authority,
                .protocol => &protocol,
                else => return error.Malformed,
            };
            if (slot.* != null) return error.Malformed;
            slot.* = f.value;
            continue;
        }
        regular = true;
        switch (known) {
            .none => if (!validName(f.name)) return error.Malformed,
            .connection_specific => return error.Malformed,
            .te => if (!(kind == .request and eql(f.value, "trailers"))) return error.Malformed,
            // Fields that frame a message or name its target have no place behind it (RFC 9110
            // section 6.5.1).
            .content_length => {
                if (kind == .trailers) return error.Malformed;
                const n = decimal(f.value) orelse return error.Malformed;
                if (m.content_length) |prev| if (prev != n) return error.Malformed;
                m.content_length = n;
            },
            .host => {
                if (kind == .trailers or host != null) return error.Malformed;
                host = f.value;
            },
            .priority => if (kind != .trailers) {
                if (priority.parse(f.value)) |p| m.priority = p;
            },
            // They begin with a colon.
            .status, .method, .scheme, .path, .authority, .protocol => unreachable,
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
            if (any(outsidePath, p)) return error.Malformed;
            if (web and p[0] != '/' and !(m.method == .options and eql(p, "*"))) return error.Malformed;
        },
    }
    return m;
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

/// The names that mean something here.
const Known = enum {
    none,
    status,
    method,
    scheme,
    path,
    authority,
    protocol,
    te,
    host,
    priority,
    content_length,
    connection_specific,

    /// By the length first, so that a name is compared with four others at most.
    fn of(name: []const u8) Known {
        return switch (name.len) {
            2 => if (is(name, "te")) .te else .none,
            4 => if (is(name, "host")) .host else .none,
            5 => if (is(name, ":path")) .path else .none,
            7 => if (is(name, ":status")) .status else if (is(name, ":method")) .method else if (is(name, ":scheme")) .scheme else if (is(name, "upgrade")) .connection_specific else .none,
            8 => if (is(name, "priority")) .priority else .none,
            9 => if (is(name, ":protocol")) .protocol else .none,
            10 => if (is(name, ":authority")) .authority else if (is(name, "connection") or is(name, "keep-alive")) .connection_specific else .none,
            14 => if (is(name, "content-length")) .content_length else .none,
            16 => if (is(name, "proxy-connection")) .connection_specific else .none,
            17 => if (is(name, "transfer-encoding")) .connection_specific else .none,
            else => .none,
        };
    }

    /// `name` has the length of `known` already. Words of it, the last of which may overlap the one before.
    inline fn is(name: []const u8, comptime known: []const u8) bool {
        const Word = if (known.len >= 8) u64 else if (known.len >= 4) u32 else u16;
        const n = @sizeOf(Word);
        var differ: Word = 0;
        comptime var at: usize = 0;
        inline while (at < known.len) : (at += n) {
            const from = comptime @min(at, known.len - n);
            differ |= std.mem.readInt(Word, name[from..][0..n], .little) ^ comptime std.mem.readInt(Word, known[from..][0..n], .little);
        }
        return differ == 0;
    }
};

/// What an octet may be part of.
const Class = packed struct(u8) { token: bool, name: bool, unused: u6 = 0 };

const classes: [256]Class = blk: {
    var t: [256]Class = @splat(.{ .token = false, .name = false });
    for ('0'..'9' + 1) |c| t[c] = .{ .token = true, .name = true };
    for ('a'..'z' + 1) |c| t[c] = .{ .token = true, .name = true };
    for ('A'..'Z' + 1) |c| t[c] = .{ .token = true, .name = false };
    for ("!#$%&'*+-.^_`|~") |c| t[c] = .{ .token = true, .name = true };
    break :blk t;
};

fn token(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (!classes[c].token) return false;
    return true;
}

fn validName(s: []const u8) bool {
    for (s) |c| if (!classes[c].name) return false;
    return true;
}

/// Whether an octet of `s` is one `bad` finds. It looks at every octet, some of them twice.
inline fn any(comptime bad: anytype, s: []const u8) bool {
    inline for (.{ 16, 8, 4 }) |n| if (s.len >= n) {
        var at: usize = 0;
        while (at + n < s.len) : (at += n) if (bad(n, s[at..][0..n].*)) return true;
        return bad(n, s[s.len - n ..][0..n].*);
    };
    for (s) |c| if (bad(1, [1]u8{c})) return true;
    return false;
}

inline fn outsideValue(comptime n: usize, octets: @Vector(n, u8)) bool {
    const V = @Vector(n, u8);
    const control = (octets < @as(V, @splat(0x20))) & (octets != @as(V, @splat('\t')));
    return @reduce(.Or, control | (octets == @as(V, @splat(0x7f))));
}

inline fn outsidePath(comptime n: usize, octets: @Vector(n, u8)) bool {
    const V = @Vector(n, u8);
    return @reduce(.Or, (octets <= @as(V, @splat(0x20))) | (octets >= @as(V, @splat(0x7f))) | (octets == @as(V, @splat('#'))));
}

inline fn outsideAuthority(comptime n: usize, octets: @Vector(n, u8)) bool {
    const V = @Vector(n, u8);
    const delimiter = (octets == @as(V, @splat('@'))) | (octets == @as(V, @splat('/'))) | (octets == @as(V, @splat('?')));
    return outsidePath(n, octets) or @reduce(.Or, delimiter);
}

fn validValue(s: []const u8) bool {
    if (s.len == 0) return true;
    for ([_]u8{ s[0], s[s.len - 1] }) |c| if (c == ' ' or c == '\t') return false;
    return !any(outsideValue, s);
}

fn validAuthority(s: []const u8) bool {
    return s.len != 0 and !any(outsideAuthority, s);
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

const get = [_]qpack.Field{ fld(":method", "GET"), fld(":scheme", "https"), fld(":authority", "a.example"), fld(":path", "/") };

test "messages that pass" {
    const t = std.testing;
    _ = try check(.request, &get);
    const full = get ++ [_]qpack.Field{ fld("te", "trailers"), fld("content-length", "12"), fld("content-length", "12"), fld("host", "A.example"), fld("priority", "u=1"), fld("x", "a b\tc") };
    const m = try check(.request, &full);
    try t.expectEqual(@as(?u64, 12), m.content_length);
    try t.expectEqual(@as(u3, 1), m.priority.?.urgency);
    try t.expectEqual(Method.head, (try check(.request, &.{ fld(":method", "HEAD"), fld(":scheme", "https"), fld(":path", "/x?y"), fld("host", "a") })).method);
    try t.expectEqual(Method.connect, (try check(.request, &.{ fld(":method", "CONNECT"), fld(":authority", "a:443") })).method);
    const extended = [_]qpack.Field{ fld(":method", "CONNECT"), fld(":protocol", "websocket"), fld(":scheme", "https"), fld(":path", "/chat"), fld(":authority", "a") };
    const tunnel = try check(.request, &extended);
    try t.expectEqual(Method.connect, tunnel.method);
    try t.expectEqualStrings("websocket", tunnel.protocol.?);
    for (0..extended.len) |left_out| {
        var some: [extended.len - 1]qpack.Field = undefined;
        for (&some, 0..) |*f, i| f.* = extended[if (i < left_out) i else i + 1];
        try t.expectError(error.Malformed, check(.request, &some));
    }
    for ([_][5]qpack.Field{
        .{ fld(":method", "GET"), extended[1], extended[2], extended[3], extended[4] },
        .{ extended[0], fld(":protocol", ""), extended[2], extended[3], extended[4] },
        .{ extended[0], fld(":protocol", "web socket"), extended[2], extended[3], extended[4] },
        .{ extended[0], extended[1], extended[2], fld(":path", "chat"), extended[4] },
    }) |bad| try t.expectError(error.Malformed, check(.request, &bad));
    try t.expectError(error.Malformed, check(.request, &(extended ++ .{extended[1]})));
    try t.expectError(error.Malformed, check(.request, &.{ extended[0], extended[1], extended[2], extended[3], fld("host", "a") }));
    try t.expectError(error.Malformed, check(.response, &.{ fld(":status", "200"), extended[1] }));
    _ = try check(.request, &.{ fld(":method", "OPTIONS"), fld(":scheme", "https"), fld(":authority", "a"), fld(":path", "*") });
    _ = try check(.request, &.{ fld(":method", "GET"), fld(":scheme", "urn"), fld(":path", "x:y") });
    try t.expectEqual(@as(u16, 204), (try check(.response, &.{fld(":status", "204")})).status);
    _ = try check(.trailers, &.{ fld("x-sum", "1"), fld("x-empty", "") });
    _ = try check(.trailers, &.{});
}

test "messages that are malformed" {
    const t = std.testing;
    const extra = [_]qpack.Field{
        fld("connection", "close"),    fld("keep-alive", "timeout=5"), fld("proxy-connection", "keep-alive"),
        fld("transfer-encoding", "x"), fld("upgrade", "websocket"),    fld("te", "gzip"),
        fld(":method", "GET"),         fld(":status", "200"),          fld(":foo", "bar"),
        fld("Upper", "x"),             fld("sp ace", "x"),             fld("", "x"),
        fld("x", "a\r\nb"),            fld("x", "a\x00"),              fld("x", " a"),
        fld("x", "a\t"),               fld("content-length", "+5"),    fld("content-length", ""),
        fld("content-length", "1, 1"), fld("host", "b.example"),       fld("x", "a\x7f"),
    };
    for (extra) |e| {
        const all = get ++ [_]qpack.Field{e};
        try t.expectError(error.Malformed, check(.request, &all));
    }
    try t.expectError(error.Malformed, check(.request, &(get ++ [_]qpack.Field{ fld("content-length", "1"), fld("content-length", "2") })));
    // A pseudo-header field behind a regular one.
    try t.expectError(error.Malformed, check(.request, &.{ fld(":method", "GET"), fld(":scheme", "https"), fld(":authority", "a"), fld("x", "y"), fld(":path", "/") }));
    // Each mandatory one missing.
    for (0..get.len) |skip| {
        var rest: [get.len - 1]qpack.Field = undefined;
        var n: usize = 0;
        for (get, 0..) |e, i| if (i != skip) {
            rest[n] = e;
            n += 1;
        };
        try t.expectError(error.Malformed, check(.request, &rest));
    }
    for ([_][]const u8{ "", "x y", "no-slash", "*", "/\x80", "/public#/../admin", "/a?q#f" }) |p| {
        try t.expectError(error.Malformed, check(.request, &.{ fld(":method", "GET"), fld(":scheme", "https"), fld(":authority", "a"), fld(":path", p) }));
    }
    for ([_][]const u8{ "", "u@a", "a/b", "a b" }) |a| {
        try t.expectError(error.Malformed, check(.request, &.{ fld(":method", "GET"), fld(":scheme", "https"), fld(":authority", a), fld(":path", "/") }));
    }
    try t.expectError(error.Malformed, check(.request, &.{ fld(":method", "CONNECT"), fld(":authority", "a"), fld(":path", "/") }));
    for ([_][]const u8{ "20", "2000", "abc", "099", "101" }) |s| try t.expectError(error.Malformed, check(.response, &.{fld(":status", s)}));
    try t.expectError(error.Malformed, check(.response, &.{}));
    try t.expectError(error.Malformed, check(.response, &.{ fld(":status", "200"), fld(":path", "/") }));
    try t.expectError(error.Malformed, check(.response, &.{ fld(":status", "200"), fld("te", "trailers") }));
    for ([_]qpack.Field{ fld(":status", "200"), fld("content-length", "1"), fld("host", "a"), fld("connection", "x"), fld("te", "trailers") }) |e| {
        try t.expectError(error.Malformed, check(.trailers, &.{e}));
    }
}

test "requests and responses at the edges of what is allowed" {
    const t = std.testing;
    const base = [_]qpack.Field{ fld(":method", "GET"), fld(":scheme", "https"), fld(":authority", "a"), fld(":path", "/!~") };
    _ = try check(.request, &base);
    try t.expectEqual(@as(u16, 100), (try check(.response, &.{fld(":status", "100")})).status);
    // Nineteen digits, each of them up to 9.
    const long = base ++ [_]qpack.Field{fld("content-length", "9999999999999999999")};
    try t.expectEqual(@as(?u64, 9999999999999999999), (try check(.request, &long)).content_length);
    const bad = [_][4]qpack.Field{
        .{ fld(":method", ""), base[1], base[2], base[3] },
        .{ fld(":method", "G T"), base[1], base[2], base[3] },
        .{ base[0], fld(":scheme", "ht tp"), base[2], base[3] },
        .{ base[0], base[1], base[2], fld(":path", "/a b") },
        .{ base[0], base[1], base[2], fld(":path", "/a\x7f") },
        .{ base[0], base[1], fld(":authority", "a\x7f"), base[3] },
    };
    for (bad) |fields| try t.expectError(error.Malformed, check(.request, &fields));
    const two_hosts = base ++ [_]qpack.Field{ fld("host", "a"), fld("host", "a") };
    try t.expectError(error.Malformed, check(.request, &two_hosts));
}
