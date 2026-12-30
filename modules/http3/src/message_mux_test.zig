// SPDX-License-Identifier: MIT

//! `message.check` beside `http.mux.checkHead`. The server's session says `fields_checked`, so the mux does not
//! scan the octets of a head a second time. That is right as long as every request `message.check` lets pass gets
//! the same from `checkHead` with and without that: `agree`. `message_model_test.zig` calls it for every request
//! of its own that passes, so each octet at each place of a name, a value, a method, a scheme, a protocol, a path,
//! an authority and a host has been through it, and so have its sections drawn at random.

const std = @import("std");
const qpack = @import("qpack");
const http = @import("http");
const message = @import("message.zig");
const mux = http.mux;
const hpack = http.hpack;
const testing = std.testing;

/// How the heads ended that `agree` has seen, for a test to tell that it saw each kind.
pub var seen: struct { ok: usize = 0, malformed: usize = 0, status: usize = 0, refused: usize = 0 } = .{};

/// Whatever the session's options are: a tunnel and a compressed body taken or not, the body there or to come.
const Way = struct { tunnels: bool, gzip: bool, body_len: ?usize };
const ways = [_]Way{
    .{ .tunnels = true, .gzip = true, .body_len = null },
    .{ .tunnels = false, .gzip = false, .body_len = 12 },
};

fn head(arena: std.mem.Allocator, list: []const hpack.Field, way: Way, checked: bool) !Result {
    return mux.checkHead(arena, list, .{
        .allow_connect = way.tunnels,
        .websocket = way.tunnels,
        .connect_protocols = if (way.tunnels) &.{"connect-udp"} else &.{},
        .decode_gzip = way.gzip,
        .body_len = way.body_len,
        .needs_authority = true,
        .fields_checked = checked,
    });
}

const Result = @typeInfo(@typeInfo(@TypeOf(mux.checkHead)).@"fn".return_type.?).error_union.payload;

/// `fields` are a request for `message.check`: then `checkHead` says the same of them whether it scans them or not.
pub fn agree(fields: []const qpack.Field) !void {
    _ = message.check(.request, fields) catch {
        seen.refused += 1;
        return;
    };
    const list: []const hpack.Field = @ptrCast(fields);
    var room: [2][512]u8 = undefined;
    for (ways) |way| {
        var arenas: [2]std.heap.FixedBufferAllocator = .{ .init(&room[0]), .init(&room[1]) };
        const scanned = try head(arenas[0].allocator(), list, way, false);
        const trusted = try head(arenas[1].allocator(), list, way, true);
        switch (scanned) {
            .ok => seen.ok += 1,
            .malformed => seen.malformed += 1,
            .status => seen.status += 1,
        }
        if (same(scanned, trusted)) continue;
        std.debug.print("checkHead says {any} of what it scans, and {any} of the same when it was told that they are checked:\n", .{ scanned, trusted });
        for (fields) |f| std.debug.print("  \"{f}\" = \"{f}\"\n", .{ std.zig.fmtString(f.name), std.zig.fmtString(f.value) });
        return error.TheyDiffer;
    }
}

fn same(a: Result, b: Result) bool {
    if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
    switch (a) {
        .malformed => return true,
        .status => |s| return s == b.status,
        .ok => |x| {
            const y = b.ok;
            if (x.method != y.method or x.content_length != y.content_length or x.gzip != y.gzip) return false;
            if ((x.authority == null) != (y.authority == null) or (x.connect_protocol == null) != (y.connect_protocol == null)) return false;
            for ([_][2][]const u8{
                .{ x.method_token, y.method_token }, .{ x.target, y.target },                           .{ x.path, y.path },
                .{ x.query, y.query },               .{ x.authority orelse "", y.authority orelse "" }, .{ x.connect_protocol orelse "", y.connect_protocol orelse "" },
            }) |pair| if (!std.mem.eql(u8, pair[0], pair[1])) return false;
            return true;
        },
    }
}

fn fld(name: []const u8, value: []const u8) qpack.Field {
    return .{ .name = name, .value = value };
}

const get = [_]qpack.Field{ fld(":method", "GET"), fld(":scheme", "https"), fld(":authority", "a.example"), fld(":path", "/") };

test "what the mux leaves out for a session that has checked its fields, message.check refuses" {
    // One for each rule left out, and each is malformed for the mux when it scans.
    const bad = [_]qpack.Field{
        fld("Upper", "x"),          fld("sp ace", "x"),             fld("x\x7f", "x"),                fld("x", "a\r\nb: c"),
        fld("x", "a\x00"),          fld("x", " a"),                 fld("x", "a\t"),                  fld("x", "a\x7f"),
        fld("connection", "close"), fld("keep-alive", "timeout=5"), fld("proxy-connection", "close"), fld("transfer-encoding", "chunked"),
        fld("upgrade", "h2c"),      fld("te", "gzip"),
    };
    const way = ways[0];
    var room: [512]u8 = undefined;
    for (bad) |f| {
        const fields = get ++ [_]qpack.Field{f};
        try testing.expectError(error.Malformed, message.check(.request, &fields));
        var arena: std.heap.FixedBufferAllocator = .init(&room);
        try testing.expect(try head(arena.allocator(), @ptrCast(@as([]const qpack.Field, &fields)), way, false) == .malformed);
    }
    const chat = [_]qpack.Field{ fld(":method", "CONNECT"), fld(":protocol", "websocket"), fld(":scheme", "https"), fld(":path", "/chat"), fld(":authority", "a") };
    for ([_][2]usize{ .{ 0, 0 }, .{ 0, 1 }, .{ 0, 3 }, .{ 1, 1 } }, [_]qpack.Field{ fld(":method", "G T"), fld(":scheme", "ht tp"), fld(":path", "/a b"), fld(":protocol", "web socket") }) |where, f| {
        var fields: [5]qpack.Field = undefined;
        const base: []const qpack.Field = if (where[0] == 0) &get else &chat;
        @memcpy(fields[0..base.len], base);
        fields[where[1]] = f;
        try testing.expectError(error.Malformed, message.check(.request, fields[0..base.len]));
        var arena: std.heap.FixedBufferAllocator = .init(&room);
        try testing.expect(try head(arena.allocator(), @ptrCast(@as([]const qpack.Field, fields[0..base.len])), way, false) == .malformed);
    }
}

test "what message.check lets pass and the mux does not is refused by the mux all the same" {
    seen = .{};
    // A host the mux takes for none, a tunnel it does not make, a path it answers itself, and a request that is right.
    try agree(&.{ get[0], get[1], fld(":authority", "a,b"), get[3] });
    try agree(&(get ++ [_]qpack.Field{fld("host", "a.example")}));
    try agree(&.{ get[0], get[1], get[3], fld("host", "a{b}") });
    try agree(&.{ fld(":method", "CONNECT"), fld(":protocol", "websocket"), fld(":scheme", "https"), fld(":path", "/chat"), fld(":authority", "a") });
    try agree(&.{ fld(":method", "CONNECT"), fld(":protocol", "other"), fld(":scheme", "https"), fld(":path", "/chat"), fld(":authority", "a") });
    try agree(&.{ get[0], get[1], get[2], fld(":path", "/a%00") });
    try agree(&.{ get[0], get[1], get[2], fld(":path", "/a/../b?c") });
    try agree(&(get ++ [_]qpack.Field{ fld("content-length", "12"), fld("content-encoding", "gzip") }));
    try agree(&(get ++ [_]qpack.Field{fld("x", "a\x7f")}));
    try testing.expect(seen.ok >= 6);
    try testing.expect(seen.malformed >= 5);
    try testing.expect(seen.status >= 3);
    try testing.expectEqual(@as(usize, 1), seen.refused);
}
