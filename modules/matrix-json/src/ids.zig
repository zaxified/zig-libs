// SPDX-License-Identifier: MIT

//! Matrix identifiers (specification, appendix "Identifier Grammar"): views
//! into the caller's text, checked as a client has to check what a server
//! sends, i.e. the historical forms are accepted. An accepted user, room or
//! event ID may hold spaces, `/` and control characters: percent-encode it
//! before it goes into a URL path, escape it before it goes to a terminal.

const std = @import("std");
const netaddr = @import("netaddr");

/// Longest user ID, room ID, room alias or event ID, sigil and server included.
pub const max_id_length = 255;

/// Longest server name `ServerName.parse` accepts: a 255-byte host, a colon, five
/// digits. For sizing buffers; each part has its own check.
pub const max_server_name_length = 261;

pub const IdError = error{
    TooLong,
    /// Does not start with the sigil of its kind.
    MissingSigil,
    /// No `:` between the local part and the server name (or algorithm and name).
    MissingColon,
    /// A character the grammar excludes, or text that is not UTF-8.
    InvalidCharacter,
    InvalidServerName,
    /// A part that may not be empty is.
    Empty,
};

/// A server name: host and optional port. Compare case-sensitively.
pub const ServerName = struct {
    raw: []const u8,
    /// Without the port; an IPv6 literal keeps its brackets.
    host: []const u8,
    port: ?u16,

    pub fn parse(text: []const u8) error{InvalidServerName}!ServerName {
        if (text.len == 0) return error.InvalidServerName;
        const host_len = if (text[0] == '[') blk: {
            const close = std.mem.findScalar(u8, text, ']') orelse return error.InvalidServerName;
            if (netaddr.parseIp6(text[1..close]) == null) return error.InvalidServerName;
            break :blk close + 1;
        } else blk: {
            const end = std.mem.findScalar(u8, text, ':') orelse text.len;
            if (end == 0 or end > 255) return error.InvalidServerName;
            for (text[0..end]) |c| {
                if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '.') return error.InvalidServerName;
            }
            break :blk end;
        };
        if (host_len == text.len) return .{ .raw = text, .host = text, .port = null };
        if (text[host_len] != ':') return error.InvalidServerName;
        const digits = text[host_len + 1 ..];
        // `1*5DIGIT`: leading zeros are in the grammar, so not `netaddr.parsePort`.
        if (digits.len == 0 or digits.len > 5) return error.InvalidServerName;
        var port: u32 = 0;
        for (digits) |c| {
            if (!std.ascii.isDigit(c)) return error.InvalidServerName;
            port = port * 10 + (c - '0');
        }
        return .{
            .raw = text,
            .host = text[0..host_len],
            .port = std.math.cast(u16, port) orelse return error.InvalidServerName,
        };
    }
};

/// `@localpart:server`.
pub const UserId = struct {
    raw: []const u8,
    localpart: []const u8,
    server: []const u8,

    /// What a client accepts: any local part without `:` and NUL, because
    /// historical user IDs are still in use.
    pub fn parse(text: []const u8) IdError!UserId {
        const parts = try parseDelimited(text, '@');
        return .{ .raw = text, .localpart = parts.localpart, .server = parts.server };
    }

    /// Whether the local part follows the grammar for new user IDs
    /// (`a-z 0-9 - . = _ / +`, not empty).
    pub fn isConforming(id: UserId) bool {
        for (id.localpart) |c| switch (c) {
            'a'...'z', '0'...'9', '-', '.', '=', '_', '/', '+' => {},
            else => return false,
        };
        return id.localpart.len != 0;
    }
};

/// `#localpart:server`.
pub const RoomAlias = struct {
    raw: []const u8,
    localpart: []const u8,
    server: []const u8,

    pub fn parse(text: []const u8) IdError!RoomAlias {
        const parts = try parseDelimited(text, '#');
        return .{ .raw = text, .localpart = parts.localpart, .server = parts.server };
    }
};

/// `!opaque` or `!opaque:server`, depending on the room version. Opaque: the
/// server part, where there is one, says nothing about where the room lives,
/// so it is not split out.
pub const RoomId = struct {
    raw: []const u8,

    pub fn parse(text: []const u8) IdError!RoomId {
        try checkOpaque(text, '!');
        return .{ .raw = text };
    }
};

/// `$opaque` or, in room versions 1 and 2, `$opaque:server`. Opaque, but a
/// `:` occurs only in the second form and must be followed by a server name.
pub const EventId = struct {
    raw: []const u8,

    pub fn parse(text: []const u8) IdError!EventId {
        try checkOpaque(text, '$');
        if (std.mem.findScalar(u8, text, ':')) |colon| _ = try ServerName.parse(text[colon + 1 ..]);
        return .{ .raw = text };
    }
};

/// `mxc://server/media-id`.
pub const MxcUri = struct {
    server: []const u8,
    media_id: []const u8,

    pub fn parse(text: []const u8) error{InvalidMxcUri}!MxcUri {
        const scheme = "mxc://";
        if (!std.mem.startsWith(u8, text, scheme)) return error.InvalidMxcUri;
        const rest = text[scheme.len..];
        const slash = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidMxcUri;
        const media_id = rest[slash + 1 ..];
        _ = ServerName.parse(rest[0..slash]) catch return error.InvalidMxcUri;
        // The ID goes into a request path: nothing but these characters may pass.
        if (media_id.len == 0) return error.InvalidMxcUri;
        for (media_id) |c| {
            if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_') return error.InvalidMxcUri;
        }
        return .{ .server = rest[0..slash], .media_id = media_id };
    }

    pub fn format(uri: MxcUri, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("mxc://{s}/{s}", .{ uri.server, uri.media_id });
    }
};

/// `algorithm:name`: a signing key (`ed25519:1`), a device key
/// (`curve25519:JLAFKJWSCS`) or a one-time key (`signed_curve25519:AAAAHQ`).
pub const KeyId = struct {
    algorithm: []const u8,
    name: []const u8,

    pub fn parse(text: []const u8) IdError!KeyId {
        const colon = std.mem.findScalar(u8, text, ':') orelse return error.MissingColon;
        if (colon == 0 or colon + 1 == text.len) return error.Empty;
        return .{ .algorithm = text[0..colon], .name = text[colon + 1 ..] };
    }

    pub fn format(id: KeyId, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{s}:{s}", .{ id.algorithm, id.name });
    }
};

/// The "Common Namespaced Identifier Grammar": `a-z`, then `a-z 0-9 - _ .`,
/// at most 255 characters.
pub fn isNamespacedId(text: []const u8) bool {
    if (text.len == 0 or text.len > 255 or !std.ascii.isLower(text[0])) return false;
    for (text) |c| switch (c) {
        'a'...'z', '0'...'9', '-', '_', '.' => {},
        else => return false,
    };
    return true;
}

/// The "Opaque Identifier Grammar": `0-9 A-Z a-z - . _ ~`, 1 to 255 characters.
pub fn isOpaqueId(text: []const u8) bool {
    if (text.len == 0 or text.len > 255) return false;
    for (text) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_', '~' => {},
        else => return false,
    };
    return true;
}

fn checkSigil(text: []const u8, sigil: u8) IdError!void {
    if (text.len > max_id_length) return error.TooLong;
    if (text.len == 0 or text[0] != sigil) return error.MissingSigil;
    if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidCharacter;
}

fn checkOpaque(text: []const u8, sigil: u8) IdError!void {
    try checkSigil(text, sigil);
    if (text.len == 1) return error.Empty;
    if (std.mem.findScalar(u8, text, 0) != null) return error.InvalidCharacter;
}

fn parseDelimited(text: []const u8, sigil: u8) IdError!struct { localpart: []const u8, server: []const u8 } {
    try checkSigil(text, sigil);
    const colon = std.mem.findScalar(u8, text, ':') orelse return error.MissingColon;
    const localpart = text[1..colon];
    if (std.mem.findScalar(u8, localpart, 0) != null) return error.InvalidCharacter;
    const server = text[colon + 1 ..];
    _ = try ServerName.parse(server);
    return .{ .localpart = localpart, .server = server };
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "server names: the specification's examples, split" {
    const ok = [_]struct { []const u8, []const u8, ?u16 }{
        .{ "matrix.org", "matrix.org", null },
        .{ "matrix.org:8888", "matrix.org", 8888 },
        .{ "1.2.3.4", "1.2.3.4", null },
        .{ "1.2.3.4:1234", "1.2.3.4", 1234 },
        .{ "[1234:5678::abcd]", "[1234:5678::abcd]", null },
        .{ "[1234:5678::abcd]:5678", "[1234:5678::abcd]", 5678 },
        .{ "a:00080", "a", 80 },
        .{ "a:65535", "a", 65535 },
    };
    for (ok) |c| {
        const s = try ServerName.parse(c[0]);
        try testing.expectEqualStrings(c[0], s.raw);
        try testing.expectEqualStrings(c[1], s.host);
        try testing.expectEqual(c[2], s.port);
    }
    const bad = [_][]const u8{
        "",     ":8448",  "a:",       "a:65536", "a:000080", "a:+80",     "a:8a", "a b",     "a_b",
        "é.org",
        "[::1", "[::1]x", "[::1]x80", "[::1]:",  "[]",       "[1.2.3.4]", "a/b",  "a:80:80",
    };
    for (bad) |text| try testing.expectError(error.InvalidServerName, ServerName.parse(text));
    _ = try ServerName.parse(&@as([255]u8, @splat('a')));
    _ = try ServerName.parse(&@as([255]u8, @splat('a')) ++ ":12345");
    try testing.expectError(error.InvalidServerName, ServerName.parse(&@as([256]u8, @splat('a'))));
}

test "user IDs and aliases: split at the first colon, historical forms kept" {
    const id = try UserId.parse("@john.doe:example.com:8448");
    try testing.expectEqualStrings("@john.doe:example.com:8448", id.raw);
    try testing.expectEqualStrings("john.doe", id.localpart);
    try testing.expectEqualStrings("example.com:8448", id.server);
    try testing.expect(id.isConforming());
    for ([_][]const u8{ "@A:b", "@é:b", "@ :b", "@:b" }) |text| try testing.expect(!(try UserId.parse(text)).isConforming());

    const alias = try RoomAlias.parse("#Zig lidé:example.com");
    try testing.expectEqualStrings("Zig lidé", alias.localpart);
    try testing.expectEqualStrings("example.com", alias.server);

    const bad = [_]struct { []const u8, IdError }{
        .{ "", error.MissingSigil },             .{ "a:b", error.MissingSigil },
        .{ "#a:b", error.MissingSigil },         .{ "@a", error.MissingColon },
        .{ "@a:", error.InvalidServerName },     .{ "@a:b c", error.InvalidServerName },
        .{ "@a\x00:b", error.InvalidCharacter }, .{ "@\xff:b", error.InvalidCharacter },
    };
    for (bad) |c| try testing.expectError(c[1], UserId.parse(c[0]));
    try testing.expectError(error.MissingSigil, RoomAlias.parse("@a:b"));
}

test "identifier length: 255 bytes pass, 256 do not" {
    const tail = ":b";
    const longest = "@" ++ @as([252]u8, @splat('a')) ++ tail;
    _ = try UserId.parse(longest);
    try testing.expectError(error.TooLong, UserId.parse("@a" ++ longest[1..]));
    _ = try EventId.parse("$" ++ @as([254]u8, @splat('a')));
    try testing.expectError(error.TooLong, EventId.parse("$" ++ @as([255]u8, @splat('a'))));
}

test "room and event IDs are opaque after the sigil" {
    for ([_][]const u8{ "!a:b", "!a", "!31hneApxJ_1o-63DmFrpeqnkFfWppnzWso1JvH3ogLM", "!a:not a server" }) |text| {
        try testing.expectEqualStrings(text, (try RoomId.parse(text)).raw);
    }
    _ = try EventId.parse("$acR1l0raoZnm60CBwAVgqbZqoO/mYU81xysh1u7XcJk");
    _ = try EventId.parse("$a:b.example:8448");
    try testing.expectError(error.InvalidServerName, EventId.parse("$a:not a server"));
    try testing.expectError(error.MissingSigil, RoomId.parse("$a"));
    try testing.expectError(error.MissingSigil, EventId.parse("!a"));
    try testing.expectError(error.Empty, RoomId.parse("!"));
    try testing.expectError(error.InvalidCharacter, RoomId.parse("!a\x00"));
}

test "mxc URIs: split, formatted back, nothing that could leave the path segment" {
    const uri = try MxcUri.parse("mxc://example.org:8448/SEsfnsuifSDFSSEF_-1");
    try testing.expectEqualStrings("example.org:8448", uri.server);
    try testing.expectEqualStrings("SEsfnsuifSDFSSEF_-1", uri.media_id);
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("mxc://example.org:8448/SEsfnsuifSDFSSEF_-1", try std.mem.print(&buf, "{f}", .{uri}));
    for ([_][]const u8{ "mxc://a", "mxc://a/", "mxc:///b", "http://a/b", "mxc://a/..", "mxc://a/b/c", "mxc://a/b?c", "mxc://a/%2e", "MXC://a/b" }) |text| {
        try testing.expectError(error.InvalidMxcUri, MxcUri.parse(text));
    }
}

test "key IDs split at the first colon" {
    const id = try KeyId.parse("signed_curve25519:AAAAHQ");
    try testing.expectEqualStrings("signed_curve25519", id.algorithm);
    try testing.expectEqualStrings("AAAAHQ", id.name);
    var buf: [32]u8 = undefined;
    try testing.expectEqualStrings("signed_curve25519:AAAAHQ", try std.mem.print(&buf, "{f}", .{id}));
    try testing.expectEqualStrings("a:b", (try KeyId.parse("x:a:b")).name);
    try testing.expectError(error.MissingColon, KeyId.parse("ed25519"));
    for ([_][]const u8{ ":1", "ed25519:", ":" }) |text| try testing.expectError(error.Empty, KeyId.parse(text));
}

test "namespaced and opaque identifier grammars" {
    for ([_][]const u8{ "m.room.message", "com.example.x_1-2", "a" }) |t| try testing.expect(isNamespacedId(t));
    for ([_][]const u8{ "", "1a", ".a", "a A", "aB", "a~" }) |t| try testing.expect(!isNamespacedId(t));
    for ([_][]const u8{ "A", "0-._~z" }) |t| try testing.expect(isOpaqueId(t));
    for ([_][]const u8{ "", "a/b", "a b", "a+" }) |t| try testing.expect(!isOpaqueId(t));
    const full: [255]u8 = @splat('a');
    try testing.expect(isNamespacedId(&full) and isOpaqueId(&full));
    try testing.expect(!isNamespacedId(full ++ "a") and !isOpaqueId(full ++ "a"));
}

test "character sets: every byte" {
    const digits = "0123456789";
    const lower = "abcdefghijklmnopqrstuvwxyz";
    const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    for (0..128) |i| {
        const c: u8 = @intCast(i);
        const in = struct {
            fn in(set: []const u8, byte: u8) bool {
                return std.mem.findScalar(u8, set, byte) != null;
            }
        }.in;
        try testing.expectEqual(in(lower ++ digits ++ "-_.", c), isNamespacedId(&.{ 'a', c }));
        try testing.expectEqual(in(lower, c), isNamespacedId(&.{c}));
        try testing.expectEqual(in(lower ++ upper ++ digits ++ "-._~", c), isOpaqueId(&.{c}));
        if (UserId.parse(&.{ '@', c, ':', 'b' })) |id| {
            try testing.expectEqual(in(lower ++ digits ++ "-.=_/+", c), id.isConforming());
        } else |_| try testing.expect(c == 0 or c == ':');
        try testing.expectEqual(in(lower ++ upper ++ digits ++ "-.", c), if (ServerName.parse(&.{ 'a', c, 'b' })) |_| true else |_| false);
        try testing.expectEqual(in(lower ++ upper ++ digits ++ "-_", c), if (MxcUri.parse(&("mxc://a/".* ++ .{c}))) |_| true else |_| false);
    }
}
