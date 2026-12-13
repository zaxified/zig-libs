// SPDX-License-Identifier: MIT

//! `matrix:` URIs and `matrix.to` links (specification, appendix "URIs"):
//! parse and write a user, a room by ID or alias, or an event, with its `via`
//! servers and (for `matrix:`) its `action`.
//!
//! Percent-decoding makes the parts differ from the text, so `parseUri` and
//! `parseMatrixTo` put them in an allocator the caller owns (an arena);
//! identifiers are checked by `ids.zig`. The writers take the same `Link`.

const std = @import("std");
const ids = @import("ids.zig");
const Allocator = std.mem.Allocator;

const UserId = ids.UserId;
const RoomId = ids.RoomId;
const RoomAlias = ids.RoomAlias;
const EventId = ids.EventId;
const ServerName = ids.ServerName;

pub const ParseError = ids.IdError || Allocator.Error || error{
    /// A `matrix:` URI must start with `matrix:`, a link with `https://matrix.to/#/`.
    WrongScheme,
    WrongBaseUrl,
    /// A space or control character in a `matrix:` URI, or a second `?` in a link.
    InvalidUrl,
    /// A `%` not followed by two hex digits.
    InvalidEscape,
    NoIdentifier,
    TooManyIdentifiers,
    InvalidPartsNumber,
    /// A type other than `u`, `r`, `e`, `roomid` (or the old `user`, `room`, `event`).
    UnknownType,
    UnknownIdentifierPair,
    UnknownIdentifier,
    /// An event without its room.
    MissingRoom,
    /// A query item without a name, or with a name outside `1*unreserved`.
    InvalidQueryItem,
    TooManyActions,
};

pub const Room = union(enum) {
    id: RoomId,
    alias: RoomAlias,
};

pub const Entity = union(enum) {
    user: UserId,
    room: RoomId,
    alias: RoomAlias,
    /// An event in a room. A room named by alias is deprecated (specification
    /// v1.11): accepted and written all the same.
    event: struct { room: Room, event: EventId },
};

pub const Action = union(enum) {
    join,
    chat,
    /// Any other value, percent-decoded; the specification defines two.
    other: []const u8,
};

pub const Link = struct {
    entity: Entity,
    via: []const ServerName = &.{},
    /// `matrix:` only: a `matrix.to` link has no `action`.
    action: ?Action = null,
};

// ── parsing ──────────────────────────────────────────────────────────────────

const uri_scheme = "matrix:";
const to_base = "https://matrix.to/#/";

/// `matrix:[//authority/]type/id[/type/id][?query][#fragment]`. The authority
/// and the fragment are reserved by the specification and ignored. The old
/// types `user`, `room`, `event` are read as `u`, `r`, `e`. An event is
/// `room/…/e/…`, the room first. Spaces and control characters are refused.
/// Custom query items (`name=value`, name of unreserved characters) are
/// skipped, their values checked for bad escapes; there is no field for them.
pub fn parseUri(a: Allocator, text: []const u8) ParseError!Link {
    if (text.len < uri_scheme.len or !std.ascii.eqlIgnoreCase(text[0..uri_scheme.len], uri_scheme)) return error.WrongScheme;
    for (text) |c| if (c <= ' ' or c == 0x7f) return error.InvalidUrl;
    var rest = text[uri_scheme.len..];
    if (std.mem.findScalar(u8, rest, '#')) |i| rest = rest[0..i];
    var query: ?[]const u8 = null;
    if (std.mem.findScalar(u8, rest, '?')) |i| {
        query = rest[i + 1 ..];
        rest = rest[0..i];
    }
    if (std.mem.startsWith(u8, rest, "//")) {
        rest = rest[std.mem.findScalarPos(u8, rest, 2, '/') orelse return error.NoIdentifier ..];
    }
    rest = stripSlashes(rest);
    if (rest.len == 0) return error.NoIdentifier;
    const slashes = std.mem.countScalar(u8, rest, '/');
    if (slashes != 1 and slashes != 3) return error.InvalidPartsNumber;

    var it = std.mem.splitScalar(u8, rest, '/');
    const first = try parseTyped(a, it.next().?, it.next().?);
    const entity: Entity = if (it.next()) |type_2| blk: {
        const second = try parseTyped(a, type_2, it.next().?);
        break :blk try joinEvent(first, second);
    } else switch (first) {
        .event_only => return error.MissingRoom,
        .entity => |e| e,
    };

    var link: Link = .{ .entity = entity };
    if (query) |q| try parseQuery(a, q, &link, .uri);
    return link;
}

/// `https://matrix.to/#/identifier[/event][?via=server&…]`, identifiers with
/// their sigils, percent-encoded or not (older clients did not encode). The
/// room comes first. Query items other than `via`, custom ones as for `parseUri`
/// (an `action` included), are skipped.
pub fn parseMatrixTo(a: Allocator, text: []const u8) ParseError!Link {
    if (!std.mem.startsWith(u8, text, to_base)) return error.WrongBaseUrl;
    var rest = text[to_base.len..];
    if (std.mem.endsWith(u8, rest, "/")) rest = rest[0 .. rest.len - 1];
    var query: ?[]const u8 = null;
    if (std.mem.findScalar(u8, rest, '?')) |i| {
        query = rest[i + 1 ..];
        rest = rest[0..i];
        if (std.mem.findScalar(u8, query.?, '?') != null) return error.InvalidUrl;
    }
    rest = stripSlashes(rest);
    if (rest.len == 0) return error.NoIdentifier;
    const slashes = std.mem.countScalar(u8, rest, '/');
    if (slashes > 1) return error.TooManyIdentifiers;

    var link: Link = undefined;
    if (std.mem.findScalar(u8, rest, '/')) |i| {
        const first = try decode(a, rest[0..i], 0);
        const second = try decode(a, rest[i + 1 ..], 0);
        if (first.len == 0 or second.len == 0) return error.UnknownIdentifierPair;
        const room: Room = switch (first[0]) {
            '!' => .{ .id = try RoomId.parse(first) },
            '#' => .{ .alias = try RoomAlias.parse(first) },
            else => return error.UnknownIdentifierPair,
        };
        if (second[0] != '$') return error.UnknownIdentifierPair;
        link = .{ .entity = .{ .event = .{ .room = room, .event = try EventId.parse(second) } } };
    } else {
        const id = try decode(a, rest, 0);
        link = .{ .entity = switch (id[0]) {
            '@' => .{ .user = try UserId.parse(id) },
            '!' => .{ .room = try RoomId.parse(id) },
            '#' => .{ .alias = try RoomAlias.parse(id) },
            '$' => return error.MissingRoom,
            else => return error.UnknownIdentifier,
        } };
    }
    if (query) |q| try parseQuery(a, q, &link, .matrix_to);
    return link;
}

fn stripSlashes(s: []const u8) []const u8 {
    var t = s;
    if (std.mem.startsWith(u8, t, "/")) t = t[1..];
    if (std.mem.endsWith(u8, t, "/")) t = t[0 .. t.len - 1];
    return t;
}

const Typed = union(enum) { entity: Entity, event_only: EventId };

/// One `type/id` pair of a `matrix:` path.
fn parseTyped(a: Allocator, type_: []const u8, id_without_sigil: []const u8) ParseError!Typed {
    const Kind = enum { u, user, r, room, e, event, roomid };
    const kind = std.meta.stringToEnum(Kind, type_) orelse return error.UnknownType;
    const sigil: u8 = switch (kind) {
        .u, .user => '@',
        .r, .room => '#',
        .e, .event => '$',
        .roomid => '!',
    };
    const id = try decode(a, id_without_sigil, sigil);
    return switch (sigil) {
        '@' => .{ .entity = .{ .user = try UserId.parse(id) } },
        '#' => .{ .entity = .{ .alias = try RoomAlias.parse(id) } },
        '!' => .{ .entity = .{ .room = try RoomId.parse(id) } },
        else => .{ .event_only = try EventId.parse(id) },
    };
}

/// Two pairs make an event: a room, then an event.
fn joinEvent(first: Typed, second: Typed) ParseError!Entity {
    const event = switch (second) {
        .event_only => |e| e,
        .entity => return error.UnknownIdentifierPair,
    };
    const room: Room = switch (first) {
        .entity => |e| switch (e) {
            .room => |r| .{ .id = r },
            .alias => |r| .{ .alias = r },
            else => return error.UnknownIdentifierPair,
        },
        .event_only => return error.UnknownIdentifierPair,
    };
    return .{ .event = .{ .room = room, .event = event } };
}

const Form = enum { uri, matrix_to };

fn parseQuery(a: Allocator, query: []const u8, link: *Link, form: Form) ParseError!void {
    var via: std.ArrayList(ServerName) = .empty;
    var items = std.mem.splitScalar(u8, query, '&');
    while (items.next()) |item| {
        if (item.len == 0) continue;
        const eq = std.mem.findScalar(u8, item, '=');
        const raw_key = item[0 .. eq orelse item.len];
        const key = try decode(a, raw_key, 0);
        const value = try decode(a, if (eq) |i| item[i + 1 ..] else "", 0);
        if (std.mem.eql(u8, key, "via")) {
            try via.append(a, try ServerName.parse(value));
        } else if (form == .uri and std.mem.eql(u8, key, "action")) {
            if (link.action != null) return error.TooManyActions;
            link.action = if (std.mem.eql(u8, value, "join")) .join else if (std.mem.eql(u8, value, "chat")) .chat else .{ .other = value };
        } else if (!isCustomName(raw_key)) return error.InvalidQueryItem;
        // Any other item with a well-formed name is a custom one: skipped.
    }
    link.via = try via.toOwnedSlice(a);
}

/// `custom-item-name = 1*unreserved`.
fn isCustomName(name: []const u8) bool {
    if (name.len == 0) return false;
    for (name) |c| if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '.' and c != '_' and c != '~') return false;
    return true;
}

/// `prefix` (when not 0) followed by `text` with `%XX` decoded.
fn decode(a: Allocator, text: []const u8, prefix: u8) ParseError![]u8 {
    const out = try a.alloc(u8, text.len + @intFromBool(prefix != 0));
    var n: usize = 0;
    if (prefix != 0) {
        out[0] = prefix;
        n = 1;
    }
    var i: usize = 0;
    while (i < text.len) : (n += 1) {
        if (text[i] != '%') {
            out[n] = text[i];
            i += 1;
            continue;
        }
        if (i + 2 >= text.len) return error.InvalidEscape;
        const hi = std.fmt.charToDigit(text[i + 1], 16) catch return error.InvalidEscape;
        const lo = std.fmt.charToDigit(text[i + 2], 16) catch return error.InvalidEscape;
        out[n] = hi << 4 | lo;
        i += 3;
    }
    return out[0..n];
}

// ── writing ──────────────────────────────────────────────────────────────────

pub const WriteError = std.Io.Writer.Error || error{
    /// A `matrix.to` link has no `action`.
    ActionNotInMatrixTo,
};

/// `matrix:roomid/…`, `matrix:u/…`, `matrix:r/…`, `matrix:roomid/…/e/…`, then
/// `?via=…&via=…&action=…`. Parts are percent-encoded; `parseUri` reads it back.
pub fn writeUri(w: *std.Io.Writer, link: Link) std.Io.Writer.Error!void {
    try w.writeAll(uri_scheme);
    switch (link.entity) {
        .user => |id| try writeTyped(w, "u", id.raw),
        .room => |id| try writeTyped(w, "roomid", id.raw),
        .alias => |id| try writeTyped(w, "r", id.raw),
        .event => |ev| {
            switch (ev.room) {
                .id => |id| try writeTyped(w, "roomid", id.raw),
                .alias => |id| try writeTyped(w, "r", id.raw),
            }
            try w.writeAll("/e/");
            try writeEncoded(w, ev.event.raw[1..], .path);
        },
    }
    var sep: u8 = '?';
    for (link.via) |server| {
        try w.print("{c}via={s}", .{ sep, server.raw });
        sep = '&';
    }
    if (link.action) |action| {
        try w.print("{c}action=", .{sep});
        switch (action) {
            .join => try w.writeAll("join"),
            .chat => try w.writeAll("chat"),
            .other => |text| try writeEncoded(w, text, .query),
        }
    }
}

fn writeTyped(w: *std.Io.Writer, type_: []const u8, raw: []const u8) std.Io.Writer.Error!void {
    try w.writeAll(type_);
    try w.writeByte('/');
    try writeEncoded(w, raw[1..], .path);
}

/// `https://matrix.to/#/` and the identifiers with their sigils, encoded, then
/// `?via=…`.
pub fn writeMatrixTo(w: *std.Io.Writer, link: Link) WriteError!void {
    if (link.action != null) return error.ActionNotInMatrixTo;
    try w.writeAll(to_base);
    switch (link.entity) {
        .user => |id| try writeEncoded(w, id.raw, .path),
        .room => |id| try writeEncoded(w, id.raw, .path),
        .alias => |id| try writeEncoded(w, id.raw, .path),
        .event => |ev| {
            try writeEncoded(w, switch (ev.room) {
                .id => |id| id.raw,
                .alias => |id| id.raw,
            }, .path);
            try w.writeByte('/');
            try writeEncoded(w, ev.event.raw, .path);
        },
    }
    var sep: u8 = '?';
    for (link.via) |server| {
        try w.print("{c}via={s}", .{ sep, server.raw });
        sep = '&';
    }
}

/// `path`: what ruma encodes (controls, non-ASCII, space `"#<>?`{}/\`), and `%`,
/// which ruma leaves bare and so cannot read back. `query`: all but unreserved.
fn writeEncoded(w: *std.Io.Writer, bytes: []const u8, comptime set: enum { path, query }) std.Io.Writer.Error!void {
    for (bytes) |c| {
        const keep = switch (set) {
            .path => switch (c) {
                0x21, 0x24, 0x26...0x2e, 0x30...0x3b, 0x3d, 0x40...0x5b, 0x5d...0x5f, 0x61...0x7a, 0x7c, 0x7e => true,
                else => false,
            },
            .query => std.ascii.isAlphanumeric(c) or c == '-' or c == '.' or c == '_' or c == '~',
        };
        if (keep) try w.writeByte(c) else try w.print("%{X:0>2}", .{c});
    }
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

fn arenaParse(comptime f: anytype, text: []const u8, arena: *std.heap.ArenaAllocator) !Link {
    return f(arena.allocator(), text);
}

fn written(comptime f: anytype, buf: []u8, link: Link) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try f(&w, link);
    return w.buffered();
}

test "the specification's examples, both forms, read and written back" {
    const cases = [_]struct { uri: []const u8, to: []const u8, to_encoded: []const u8 }{
        .{ .uri = "matrix:r/somewhere:example.org", .to = "https://matrix.to/#/%23somewhere:example.org", .to_encoded = "https://matrix.to/#/%23somewhere%3Aexample.org" },
        .{ .uri = "matrix:roomid/somewhere:example.org?via=elsewhere.ca", .to = "https://matrix.to/#/!somewhere:example.org?via=elsewhere.ca", .to_encoded = "https://matrix.to/#/%21somewhere%3Aexample.org?via=elsewhere.ca" },
        .{ .uri = "matrix:roomid/somewhere:example.org/e/event:example.org?via=elsewhere.ca", .to = "https://matrix.to/#/!somewhere:example.org/$event:example.org?via=elsewhere.ca", .to_encoded = "https://matrix.to/#/%21somewhere%3Aexample.org/%24event%3Aexample.org?via=elsewhere.ca" },
        .{ .uri = "matrix:u/alice:example.org", .to = "https://matrix.to/#/@alice:example.org", .to_encoded = "https://matrix.to/#/%40alice%3Aexample.org" },
    };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var buf: [256]u8 = undefined;
    for (cases) |c| {
        const from_uri = try arenaParse(parseUri, c.uri, &arena);
        const from_to = try arenaParse(parseMatrixTo, c.to, &arena);
        const from_encoded = try arenaParse(parseMatrixTo, c.to_encoded, &arena);
        try testing.expectEqualStrings(c.uri, try written(writeUri, &buf, from_uri));
        try testing.expectEqualStrings(c.to, try written(writeMatrixTo, &buf, from_to));
        try testing.expectEqualStrings(c.to, try written(writeMatrixTo, &buf, from_encoded));
        try testing.expectEqualStrings(c.uri, try written(writeUri, &buf, from_encoded));
        try testing.expectEqualStrings(c.to, try written(writeMatrixTo, &buf, from_uri));
    }
    // The specification's fourth example, with its action.
    const chat = try arenaParse(parseUri, "matrix:u/alice:example.org?action=chat", &arena);
    try testing.expectEqualStrings("@alice:example.org", chat.entity.user.raw);
    try testing.expect(chat.action.? == .chat);
    try testing.expectEqualStrings("matrix:u/alice:example.org?action=chat", try written(writeUri, &buf, chat));
    try testing.expectError(error.ActionNotInMatrixTo, written(writeMatrixTo, &buf, chat));
}

test "parts: user, room, alias, event, via, action" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const ev = (try arenaParse(parseUri, "matrix:roomid/r:a.org/e/ev?via=x.org&via=y.org:8448&action=join", &arena));
    try testing.expectEqualStrings("!r:a.org", ev.entity.event.room.id.raw);
    try testing.expectEqualStrings("$ev", ev.entity.event.event.raw);
    try testing.expectEqual(@as(usize, 2), ev.via.len);
    try testing.expectEqualStrings("y.org", ev.via[1].host);
    try testing.expectEqual(@as(?u16, 8448), ev.via[1].port);
    try testing.expect(ev.action.? == .join);

    const alias_ev = try arenaParse(parseUri, "matrix:r/Zig%20lid%C3%A9:a.org/e/x:b.org", &arena);
    try testing.expectEqualStrings("#Zig lidé:a.org", alias_ev.entity.event.room.alias.raw);
    try testing.expectEqualStrings("$x:b.org", alias_ev.entity.event.event.raw);

    // Old types, an authority, a fragment, a trailing slash, any case of the scheme.
    const old = try arenaParse(parseUri, "MATRIX://auth.example/user/a:b/?action=chat#frag", &arena);
    try testing.expectEqualStrings("@a:b", old.entity.user.raw);
    const other = try arenaParse(parseUri, "matrix:u/a:b?action=wave%21&via=c", &arena);
    try testing.expectEqualStrings("wave!", other.action.?.other);
    // A room ID with a slash and a percent sign survives.
    const odd = try arenaParse(parseMatrixTo, "https://matrix.to/#/!a%2Fb%25c:d", &arena);
    try testing.expectEqualStrings("!a/b%c:d", odd.entity.room.raw);
    var buf: [128]u8 = undefined;
    try testing.expectEqualStrings("https://matrix.to/#/!a%2Fb%25c:d", try written(writeMatrixTo, &buf, odd));
    try testing.expectEqualStrings("matrix:roomid/a%2Fb%25c:d", try written(writeUri, &buf, odd));
}

test "matrix.to links as older clients wrote them" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const alias = try arenaParse(parseMatrixTo, "https://matrix.to/#/#somewhere:example.org/", &arena);
    try testing.expectEqualStrings("#somewhere:example.org", alias.entity.alias.raw);
    const ev = try arenaParse(parseMatrixTo, "https://matrix.to/#/#a:b/$e:c?via=x", &arena);
    try testing.expectEqualStrings("#a:b", ev.entity.event.room.alias.raw);
    try testing.expectEqual(@as(usize, 1), ev.via.len);
}

test "refusals, each by its error" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const uri = [_]struct { []const u8, ParseError }{
        .{ "", error.WrongScheme },
        .{ "https://matrix.to/#/@a:b", error.WrongScheme },
        .{ "matrix:", error.NoIdentifier },
        .{ "matrix://auth", error.NoIdentifier },
        .{ "matrix:u", error.InvalidPartsNumber },
        .{ "matrix:u/a:b/c", error.InvalidPartsNumber },
        .{ "matrix:x/a:b", error.UnknownType },
        .{ "matrix:e/ev", error.MissingRoom },
        .{ "matrix:u/a:b/e/ev", error.UnknownIdentifierPair },
        .{ "matrix:e/ev/roomid/r:b", error.UnknownIdentifierPair },
        .{ "matrix:roomid/r:b/u/a:b", error.UnknownIdentifierPair },
        .{ "matrix:u/a", error.MissingColon },
        .{ "matrix:u/", error.InvalidPartsNumber },
        .{ "matrix:u/a:not%20a%20server", error.InvalidServerName },
        .{ "matrix:u/a:b c", error.InvalidUrl },
        .{ "matrix:u/a:b\n", error.InvalidUrl },
        .{ "matrix:u/a:b\x7f", error.InvalidUrl },
        .{ "matrix:e/ev/e/ev2", error.UnknownIdentifierPair },
        .{ "matrix:u/%zz:b", error.InvalidEscape },
        .{ "matrix:u/a:b%4", error.InvalidEscape },
        .{ "matrix:u/%FF:b", error.InvalidCharacter },
        .{ "matrix:u/a:b?=x", error.InvalidQueryItem },
        .{ "matrix:u/a:b?fo%6F=1", error.InvalidQueryItem },
        .{ "matrix:u/a:b?foo=%zz", error.InvalidEscape },
        .{ "matrix:u/a:b?via", error.InvalidServerName },
        .{ "matrix:u/a:b?via=a%2", error.InvalidEscape },
        .{ "matrix:u/a:b?action=join&action=chat", error.TooManyActions },
    };
    for (uri) |c| try testing.expectError(c[1], parseUri(a, c[0]));
    const to = [_]struct { []const u8, ParseError }{
        .{ "", error.WrongBaseUrl },
        .{ "http://matrix.to/#/@a:b", error.WrongBaseUrl },
        .{ "https://matrix.to/", error.WrongBaseUrl },
        .{ "https://matrix.to/#/", error.NoIdentifier },
        .{ "https://matrix.to/#//", error.NoIdentifier },
        .{ "https://matrix.to/#/@a:b/c/d", error.TooManyIdentifiers },
        .{ "https://matrix.to/#/$e:b", error.MissingRoom },
        .{ "https://matrix.to/#/+g:b", error.UnknownIdentifier },
        .{ "https://matrix.to/#/%2Bg:b", error.UnknownIdentifier },
        .{ "https://matrix.to/#/!r:b/@u:b", error.UnknownIdentifierPair },
        .{ "https://matrix.to/#/$e:b/!r:b", error.UnknownIdentifierPair },
        .{ "https://matrix.to/#//$e", error.MissingRoom },
        .{ "https://matrix.to/#///$e", error.UnknownIdentifierPair },
        .{ "https://matrix.to/#/@a:b?via=x?y", error.InvalidUrl },
        .{ "https://matrix.to/#/@a:b?=x", error.InvalidQueryItem },
        .{ "https://matrix.to/#/@a:b?via=a b", error.InvalidServerName },
        .{ "https://matrix.to/#/@a:b%", error.InvalidEscape },
    };
    for (to) |c| try testing.expectError(c[1], parseMatrixTo(a, c[0]));
}

test "custom query items are skipped" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const l = try arenaParse(parseUri, "matrix:u/a:b?org.example.x=1%262&via=c.org&flag&action=chat&_~-.=", &arena);
    try testing.expectEqual(@as(usize, 1), l.via.len);
    try testing.expect(l.action.? == .chat);
    const t = try arenaParse(parseMatrixTo, "https://matrix.to/#/@a:b?foo=bar&via=c.org&action=join", &arena);
    try testing.expectEqualStrings("c.org", t.via[0].raw);
    try testing.expect(t.action == null);
}

test "allocation failure frees what it took" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(a: Allocator) !void {
            var arena: std.heap.ArenaAllocator = .init(a);
            defer arena.deinit();
            _ = try parseUri(arena.allocator(), "matrix:roomid/r:a.org/e/ev?via=x.org&via=y.org&action=join");
            _ = try parseMatrixTo(arena.allocator(), "https://matrix.to/#/%21r%3Aa.org/%24ev?via=x.org");
        }
    }.run, .{});
}

test "write: an identifier with every awkward byte reads back" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const id_text = "!a b/c\\d%e#f?g<h>i`j{k}l\"m\xc3\xa9\x01:x.org";
    const link: Link = .{
        .entity = .{ .event = .{ .room = .{ .id = try RoomId.parse(id_text) }, .event = try EventId.parse("$e/%v") } },
        .via = &.{try ServerName.parse("[::1]:80")},
        .action = .{ .other = "a&b=c d" },
    };
    var buf: [256]u8 = undefined;
    const text = try written(writeUri, &buf, link);
    try testing.expectEqualStrings("matrix:roomid/a%20b%2Fc%5Cd%25e%23f%3Fg%3Ch%3Ei%60j%7Bk%7Dl%22m%C3%A9%01:x.org/e/e%2F%25v?via=[::1]:80&action=a%26b%3Dc%20d", text);
    const back = try parseUri(arena.allocator(), text);
    try testing.expectEqualStrings(id_text, back.entity.event.room.id.raw);
    try testing.expectEqualStrings("$e/%v", back.entity.event.event.raw);
    try testing.expectEqualStrings("a&b=c d", back.action.?.other);
    var link_no_action = link;
    link_no_action.action = null;
    const to_text = try written(writeMatrixTo, &buf, link_no_action);
    const to_back = try parseMatrixTo(arena.allocator(), to_text);
    try testing.expectEqualStrings(id_text, to_back.entity.event.room.id.raw);
    try testing.expectEqualStrings("[::1]", to_back.via[0].host);
}

test "write: the bytes both encodings keep stay bare" {
    var buf: [128]u8 = undefined;
    // Path set (what ruma leaves): `!`, `;`, `_`, `z`, `~`, `-`, `.`, `:` and the rest of the unreserved and sub-delimiters.
    const room: Link = .{ .entity = .{ .room = try RoomId.parse("!a;_z~-.:x.org") }, .action = null };
    try testing.expectEqualStrings("https://matrix.to/#/!a;_z~-.:x.org", try written(writeMatrixTo, &buf, room));
    try testing.expectEqualStrings("matrix:roomid/a;_z~-.:x.org", try written(writeUri, &buf, room));
    // Query set: alphanumerics and `-._~` only.
    const other: Link = .{ .entity = room.entity, .action = .{ .other = "a-b.c_d~e;f" } };
    try testing.expectEqualStrings("matrix:roomid/a;_z~-.:x.org?action=a-b.c_d~e%3Bf", try written(writeUri, &buf, other));
}
