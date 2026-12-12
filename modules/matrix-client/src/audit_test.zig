// SPDX-License-Identifier: MIT

//! Tests the mutation audit asked for: what the first schemata run left alive.
//! Expected values come from the specification (the Unicode general categories
//! of the folded characters, RFC 3986 §2.3 for the unreserved set, LEB128) and
//! from the module's documented rules, never from what the code printed.

const std = @import("std");
const matrix_json = @import("matrix-json");
const api = @import("api.zig");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");
const media = @import("media.zig");
const snapshot_test = @import("snapshot_test.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Rooms = rooms.Rooms;
const me = "@me:e";

fn applyText(s: *Rooms, text: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try sync.parse(a, try matrix_json.parse(a, text, .{}));
    try testing.expectEqual(0, r.skipped);
    try s.apply(r);
}

fn snap(s: *const Rooms) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    try s.snapshot(&out.writer);
    return out.toOwnedSlice();
}

fn name(s: *const Rooms, room: []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    try s.get(room).?.writeName(&out.writer, me);
    return out.toOwnedSlice();
}

// ── varints and forged snapshots ────────────────────────────────────────────

test "counts of every LEB128 length survive a snapshot" {
    const values = [_]u64{ 0, 1, 127, 128, 129, 16383, 16384, 1 << 32, (1 << 53) - 1 };
    var text: std.Io.Writer.Allocating = .init(testing.allocator);
    defer text.deinit();
    try text.writer.writeAll("{\"next_batch\":\"s\",\"rooms\":{\"join\":{");
    for (values, 0..) |v, i| {
        if (i != 0) try text.writer.writeByte(',');
        try text.writer.print("\"!r{d}:e\":{{\"unread_notifications\":{{\"highlight_count\":{d},\"notification_count\":{d}}}}}", .{ i, v, values[values.len - 1 - i] });
    }
    try text.writer.writeAll("}}}");
    var a: Rooms = try .init(testing.allocator, me);
    defer a.deinit();
    try applyText(&a, text.written());
    const bytes = try snap(&a);
    defer testing.allocator.free(bytes);
    var b = try Rooms.restore(testing.allocator, me, bytes);
    defer b.deinit();
    try snapshot_test.expectSame(&a, &b);
    for (values, 0..) |v, i| {
        var id: [8]u8 = undefined;
        const r = b.get(try std.fmt.bufPrint(&id, "!r{d}:e", .{i})).?;
        try testing.expectEqual(v, r.highlights);
        try testing.expectEqual(values[values.len - 1 - i], r.notifications);
    }
    // 128 is two bytes in LEB128: 0x80 0x01.
    try testing.expect(std.mem.find(u8, bytes, "\x80\x01") != null);
}

const head = "MXRS\x01\x05@me:e\x00";

fn expectCorrupt(body: []const u8) !void {
    const bytes = try snapshot_test.seal(testing.allocator, body);
    defer testing.allocator.free(bytes);
    var got = Rooms.restore(testing.allocator, me, bytes);
    if (got) |*ok| {
        ok.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.Corrupt, err);
}

fn expectRestores(body: []const u8) !void {
    const bytes = try snapshot_test.seal(testing.allocator, body);
    defer testing.allocator.free(bytes);
    var ok = try Rooms.restore(testing.allocator, me, bytes);
    ok.deinit();
}

test "a varint is the shortest form and at most 64 bits" {
    try expectRestores(head ++ "\x00");
    // 0 as two bytes, and 2^64 (truncated to 0) as ten.
    try expectCorrupt(head ++ "\x80\x00");
    try expectCorrupt(head ++ "\x80\x80\x80\x80\x80\x80\x80\x80\x80\x02");
    // The longest legal form is 2^64 - 1.
    try expectCorrupt(head ++ "\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01");
}

test "the magic, a repeated room and a name that is not UTF-8" {
    try expectCorrupt("MXRT\x01\x05@me:e\x00\x00");
    const z10: [10]u8 = @splat(0);
    const z12: [12]u8 = @splat(0);
    const room = "\x04!r:e" ++ z12;
    try expectRestores(head ++ "\x01" ++ room);
    try expectCorrupt(head ++ "\x02" ++ room ++ room);
    const with_member = "\x04!r:e" ++ z10 ++ "\x01" ++ "\x04@a:e\x00";
    try expectRestores(head ++ "\x01" ++ with_member ++ "\x01\x02ab" ++ "\x00" ++ "\x00");
    try expectCorrupt(head ++ "\x01" ++ with_member ++ "\x01\x02\xff\xfe" ++ "\x00" ++ "\x00");
}

// ── folding ─────────────────────────────────────────────────────────────────

fn ambiguous(cp: u21) !bool {
    var buf: [8]u8 = undefined;
    const bytes: []const u8 = if (cp == 0) "\\u0000" else buf[0..try std.unicode.utf8Encode(cp, &buf)];
    var text: std.Io.Writer.Allocating = .init(testing.allocator);
    defer text.deinit();
    try text.writer.writeAll("{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r:e\":{\"state\":{\"events\":[");
    try text.writer.writeAll("{\"type\":\"m.room.member\",\"state_key\":\"@a:e\",\"content\":{\"membership\":\"join\",\"displayname\":\"ab\"}},");
    try text.writer.print("{{\"type\":\"m.room.member\",\"state_key\":\"@b:e\",\"content\":{{\"membership\":\"join\",\"displayname\":\"a{s}b\"}}}}", .{bytes});
    try text.writer.writeAll("]}}}}}");
    var s: Rooms = try .init(testing.allocator, me);
    defer s.deinit();
    try applyText(&s, text.written());
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try s.get("!r:e").?.writeMemberName(&out.writer, "@a:e");
    return std.mem.eql(u8, out.written(), "ab (@a:e)");
}

test "the characters a display name is compared without, at the edges of each range" {
    // White space, controls, format characters and tags (Unicode Zs, Cc, Cf and
    // the like), the first and the last of each run ...
    for ([_]u21{ 0x0, 0x20, 0x7f, 0xa0, 0xad, 0x61c, 0x1680, 0x180e, 0x2000, 0x200f, 0x2028, 0x202f, 0x205f, 0x206f, 0x3000, 0xfeff, 0xe0000, 0xe007f }) |cp| {
        errdefer std.debug.print("U+{X} should not tell names apart\n", .{cp});
        try testing.expect(try ambiguous(cp));
    }
    // ... and the visible or unassigned characters next to them.
    for ([_]u21{ 0x21, 0x7e, 0xa1, 0xae, 0x61b, 0x61d, 0x167f, 0x1681, 0x180d, 0x180f, 0x1fff, 0x2010, 0x2027, 0x2030, 0x205e, 0x2070, 0x2fff, 0x3001, 0xfefe, 0xff00, 0xdffff, 0xe0080 }) |cp| {
        errdefer std.debug.print("U+{X} should tell names apart\n", .{cp});
        try testing.expect(!try ambiguous(cp));
    }
}

// ── naming, counts, state ───────────────────────────────────────────────────

fn memberEv(comptime user: []const u8, comptime membership: []const u8) []const u8 {
    return "{\"type\":\"m.room.member\",\"state_key\":\"@" ++ user ++ ":e\",\"content\":{\"membership\":\"" ++ membership ++ "\"}}";
}

fn roomWith(comptime summary: []const u8, comptime events: []const u8) []const u8 {
    return "{\"next_batch\":\"s\",\"rooms\":{\"join\":{\"!r:e\":{" ++ summary ++ "\"state\":{\"events\":[" ++ events ++ "]}}}}}";
}

test "naming of a room with nobody else in it, or nobody known" {
    // The server counts three, the members list knows only one who left: no
    // fallback to those who were here.
    var s: Rooms = try .init(testing.allocator, me);
    defer s.deinit();
    try applyText(&s, roomWith("\"summary\":{\"m.joined_member_count\":3,\"m.invited_member_count\":0},", memberEv("me", "join") ++ "," ++ memberEv("bob", "leave")));
    const two = try name(&s, "!r:e");
    defer testing.allocator.free(two);
    try testing.expectEqualStrings("2 members", two);

    // Alone: those who were here, at most five, the user not among them.
    var t: Rooms = try .init(testing.allocator, me);
    defer t.deinit();
    try applyText(&t, roomWith("", memberEv("me", "join") ++ "," ++ memberEv("a", "leave") ++ "," ++ memberEv("b", "ban") ++ "," ++ memberEv("c", "leave") ++ "," ++ memberEv("d", "leave") ++ "," ++ memberEv("e", "leave") ++ "," ++ memberEv("f", "leave") ++ "," ++ memberEv("g", "leave")));
    const five = try name(&t, "!r:e");
    defer testing.allocator.free(five);
    try testing.expectEqualStrings("Empty room (was @a:e, @b:e, @c:e, @d:e and @e:e)", five);

    // The user left too.
    var u: Rooms = try .init(testing.allocator, me);
    defer u.deinit();
    try applyText(&u, roomWith("", memberEv("me", "leave") ++ "," ++ memberEv("bob", "leave")));
    const was = try name(&u, "!r:e");
    defer testing.allocator.free(was);
    try testing.expectEqualStrings("Empty room (was @bob:e)", was);

    // Counts that say alone, a member list that knows someone present: those
    // present, not those who left.
    var v: Rooms = try .init(testing.allocator, me);
    defer v.deinit();
    try applyText(&v, roomWith("\"summary\":{\"m.joined_member_count\":1,\"m.invited_member_count\":0},", memberEv("me", "join") ++ "," ++ memberEv("bob", "join") ++ "," ++ memberEv("carol", "leave")));
    const bob = try name(&v, "!r:e");
    defer testing.allocator.free(bob);
    try testing.expectEqualStrings("Empty room (was @bob:e)", bob);
}

test "a preview takes away the counts, and a later encryption event names the algorithm" {
    var s: Rooms = try .init(testing.allocator, me);
    defer s.deinit();
    try applyText(&s, "{\"next_batch\":\"s1\",\"rooms\":{\"join\":{\"!r:e\":{\"summary\":{\"m.joined_member_count\":5,\"m.invited_member_count\":2},\"unread_notifications\":{\"highlight_count\":3,\"notification_count\":4}}}}}");
    const r = s.get("!r:e").?;
    try testing.expectEqual(5, r.joined_count.?);
    try testing.expectEqual(3, r.highlights);
    try applyText(&s, "{\"next_batch\":\"s2\",\"rooms\":{\"invite\":{\"!r:e\":{\"invite_state\":{\"events\":[]}}}}}");
    try testing.expectEqual(null, r.joined_count);
    try testing.expectEqual(null, r.invited_count);
    try testing.expectEqual(0, r.highlights);
    try testing.expectEqual(0, r.notifications);
    try applyText(&s, "{\"next_batch\":\"s3\",\"rooms\":{\"join\":{\"!r:e\":{}}}}");
    try testing.expectEqual(null, r.joined_count);

    var t: Rooms = try .init(testing.allocator, me);
    defer t.deinit();
    const enc = "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"content\":{\"algorithm\":\"";
    try applyText(&t, roomWith("", enc ++ "alg.one\"}}"));
    try testing.expectEqualStrings("alg.one", t.get("!r:e").?.encryption.?);
    try applyText(&t, roomWith("", enc ++ "alg.two\"}}"));
    try testing.expectEqualStrings("alg.two", t.get("!r:e").?.encryption.?);
    // One that names none changes nothing.
    try applyText(&t, roomWith("", enc ++ "\"}}"));
    try testing.expectEqualStrings("alg.two", t.get("!r:e").?.encryption.?);

    // An avatar that is empty text is no avatar.
    var u: Rooms = try .init(testing.allocator, me);
    defer u.deinit();
    try applyText(&u, roomWith("", "{\"type\":\"m.room.member\",\"state_key\":\"@a:e\",\"content\":{\"membership\":\"join\",\"avatar_url\":\"\"}}"));
    try testing.expectEqual(null, u.get("!r:e").?.members.get("@a:e").?.avatar_url);
}

test "the bytes of a snapshot do not depend on the order the state came in" {
    var fwd: std.Io.Writer.Allocating = .init(testing.allocator);
    defer fwd.deinit();
    var rev: std.Io.Writer.Allocating = .init(testing.allocator);
    defer rev.deinit();
    const kinds = [_][]const u8{ "t.a", "t.b", "t.c", "t.d", "t.e", "t.f" };
    const keys = [_][]const u8{ "", "k1", "k2", "k3", "k10" };
    var all: [30][]u8 = undefined;
    var n: usize = 0;
    for (kinds) |k| for (keys) |key| {
        all[n] = try std.fmt.allocPrint(testing.allocator, "{{\"type\":\"{s}\",\"state_key\":\"{s}\",\"content\":{{}}}}", .{ k, key });
        n += 1;
    };
    defer for (all) |e| testing.allocator.free(e);
    for (all, 0..) |e, i| {
        if (i != 0) try fwd.writer.writeByte(',');
        try fwd.writer.writeAll(e);
        if (i != 0) try rev.writer.writeByte(',');
        try rev.writer.writeAll(all[all.len - 1 - i]);
    }
    var a: Rooms = try .init(testing.allocator, me);
    defer a.deinit();
    var b: Rooms = try .init(testing.allocator, me);
    defer b.deinit();
    var ta: std.Io.Writer.Allocating = .init(testing.allocator);
    defer ta.deinit();
    try ta.writer.print("{{\"next_batch\":\"s\",\"rooms\":{{\"join\":{{\"!r:e\":{{\"state\":{{\"events\":[{s}]}}}}}}}}}}", .{fwd.written()});
    var tb: std.Io.Writer.Allocating = .init(testing.allocator);
    defer tb.deinit();
    try tb.writer.print("{{\"next_batch\":\"s\",\"rooms\":{{\"join\":{{\"!r:e\":{{\"state\":{{\"events\":[{s}]}}}}}}}}}}", .{rev.written()});
    try applyText(&a, ta.written());
    try applyText(&b, tb.written());
    const x = try snap(&a);
    defer testing.allocator.free(x);
    const y = try snap(&b);
    defer testing.allocator.free(y);
    try testing.expectEqualSlices(u8, x, y);
    // Sorted by type, then by state key, as bytes: "k1" < "k10" < "k2".
    const at = std.mem.find(u8, x, "t.a\x02k1").?;
    try testing.expect(at < std.mem.find(u8, x, "t.a\x03k10").?);
    try testing.expect(std.mem.find(u8, x, "t.a\x03k10").? < std.mem.find(u8, x, "t.a\x02k2").?);
    try testing.expect(std.mem.find(u8, x, "t.a\x02k3").? < std.mem.find(u8, x, "t.b\x00").?);
}

// ── requests and file names ─────────────────────────────────────────────────

test "a path part keeps the unreserved characters of RFC 3986 and encodes the rest" {
    var c: usize = 1;
    while (c < 256) : (c += 1) {
        const ch: u8 = @intCast(c);
        var kind: [2]u8 = .{ 'k', ch };
        var req = try api.accountData(testing.allocator, "u", &kind);
        defer req.deinit(testing.allocator);
        var want: [32]u8 = undefined;
        const unreserved = std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '.' or ch == '_' or ch == '~';
        const tail = if (unreserved) try std.fmt.bufPrint(&want, "k{c}", .{ch}) else try std.fmt.bufPrint(&want, "k%{X:0>2}", .{ch});
        try testing.expect(std.mem.endsWith(u8, req.target, tail));
        try testing.expectEqual(req.target.len, "/_matrix/client/v3/user/u/account_data/".len + tail.len);
    }
}

test "file names: what is kept and what is not" {
    const a = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    const ar = arena.allocator();
    try testing.expectEqual(null, try media.safeFileName(ar, "\xff/ok.png"));
    try testing.expectEqual(null, try media.safeFileName(ar, "a\x00b"));
    try testing.expectEqual(null, try media.safeFileName(ar, "a\u{202a}b"));
    for ([_][]const u8{ "a\u{61b}b", "a\u{61d}b", "a\u{2010}b", "a\u{202f}b" }) |ok| {
        try testing.expectEqualStrings(ok, (try media.safeFileName(ar, ok)).?);
    }
    // RFC 8187: other character sets than UTF-8 are not read.
    const d = try media.disposition(ar, "attachment; filename*=ISO-8859-1''cat.png");
    try testing.expectEqual(null, d.file_name);
}
