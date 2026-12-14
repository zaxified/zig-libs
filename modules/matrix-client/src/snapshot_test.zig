// SPDX-License-Identifier: MIT

//! `Rooms.snapshot` and `Rooms.restore`. The bytes of the frozen snapshot were
//! laid out by hand from the format in rooms.zig and their CRC taken with
//! Python's zlib, not produced by the code under test.

const std = @import("std");
const matrix_json = @import("matrix-json");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Rooms = rooms.Rooms;

pub const me = "@me:e";

fn ev(comptime kind: []const u8, comptime key: []const u8, comptime content: []const u8) []const u8 {
    return "{\"type\":\"" ++ kind ++ "\",\"state_key\":\"" ++ key ++ "\",\"sender\":\"@a:e\",\"content\":" ++ content ++ "}";
}

fn mem(comptime user: []const u8, comptime membership: []const u8, comptime extra: []const u8) []const u8 {
    return ev("m.room.member", "@" ++ user ++ ":e", "{\"membership\":\"" ++ membership ++ "\"" ++ extra ++ "}");
}

/// A joined room with everything a room can hold, an invitation, a knock and a
/// room that was left.
const rich = "{\"next_batch\":\"s1\",\"rooms\":{" ++
    "\"leave\":{\"!l:e\":{\"state\":{\"events\":[" ++ ev("m.room.name", "", "{\"name\":\"L\"}") ++ "]}}}," ++
    "\"invite\":{\"!i:e\":{\"invite_state\":{\"events\":[" ++ ev("m.room.name", "", "{\"name\":\"I\"}") ++ "," ++ mem("a", "invite", ",\"displayname\":\"Ia\"") ++ "," ++ mem("me", "invite", "") ++ "]}}}," ++
    "\"knock\":{\"!k:e\":{\"knock_state\":{\"events\":[" ++ ev("m.room.name", "", "{\"name\":\"K\"}") ++ "]}}}," ++
    "\"join\":{\"!r:e\":{" ++
    "\"summary\":{\"m.heroes\":[\"@a:e\",\"@b:e\"],\"m.joined_member_count\":2,\"m.invited_member_count\":1}," ++
    "\"unread_notifications\":{\"highlight_count\":1,\"notification_count\":2}," ++
    "\"state\":{\"events\":[" ++
    ev("m.room.create", "", "{}") ++ "," ++
    ev("m.room.name", "", "{\"name\":\"Nm\"}") ++ "," ++
    ev("m.room.canonical_alias", "", "{\"alias\":\"#r:e\"}") ++ "," ++
    ev("m.room.encryption", "", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}") ++ "," ++
    ev("m.room.topic", "", "{\"topic\":\"T\"}") ++ "," ++
    ev("t.a", "", "{}") ++ "," ++ ev("t.b", "", "{}") ++ "," ++ ev("t.c", "k", "{\"x\":[1,2]}") ++ "," ++
    mem("a", "join", ",\"displayname\":\"Al\",\"avatar_url\":\"mxc://e/a\"") ++ "," ++
    mem("b", "join", ",\"displayname\":\"al\"") ++ "," ++
    mem("c", "invite", ",\"displayname\":\"Cc\"") ++ "," ++
    mem("d", "leave", "") ++
    "]},\"timeline\":{\"prev_batch\":\"p\",\"limited\":true,\"events\":[]}}}}}";

fn build(gpa: Allocator, text: []const u8) !Rooms {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var s: Rooms = try .init(gpa, me);
    errdefer s.deinit();
    const r = try sync.parse(a, try matrix_json.parse(a, text, .{}));
    try testing.expectEqual(0, r.skipped);
    try s.apply(r);
    return s;
}

fn take(s: *const Rooms) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    errdefer out.deinit();
    try s.snapshot(&out.writer);
    return out.toOwnedSlice();
}

fn expectText(a: ?[]const u8, b: ?[]const u8) !void {
    if (a == null or b == null) return testing.expectEqual(a == null, b == null);
    try testing.expectEqualStrings(a.?, b.?);
}

/// Every field, in the same order.
pub fn expectSame(a: *const Rooms, b: *const Rooms) !void {
    try testing.expectEqualStrings(a.own_user_id, b.own_user_id);
    try expectText(a.next_batch, b.next_batch);
    try testing.expectEqual(a.map.count(), b.map.count());
    for (a.map.keys(), a.map.values(), b.map.keys(), b.map.values()) |ka, ra, kb, rb| {
        try testing.expectEqualStrings(ka, kb);
        try testing.expectEqualStrings(ra.id, rb.id);
        try testing.expectEqual(ra.membership, rb.membership);
        try expectText(ra.encryption, rb.encryption);
        try expectText(ra.name, rb.name);
        try expectText(ra.canonical_alias, rb.canonical_alias);
        try testing.expectEqual(ra.highlights, rb.highlights);
        try testing.expectEqual(ra.notifications, rb.notifications);
        try expectText(ra.prev_batch, rb.prev_batch);
        try expectText(ra.inviter, rb.inviter);
        try testing.expectEqual(ra.joined_count, rb.joined_count);
        try testing.expectEqual(ra.invited_count, rb.invited_count);
        try testing.expectEqual(ra.heroes == null, rb.heroes == null);
        if (ra.heroes) |ha| {
            try testing.expectEqual(ha.len, rb.heroes.?.len);
            for (ha, rb.heroes.?) |x, y| try testing.expectEqualStrings(x, y);
        }
        try testing.expectEqual(ra.members.count(), rb.members.count());
        for (ra.members.keys(), ra.members.values(), rb.members.keys(), rb.members.values()) |ua, ma, ub, mb| {
            try testing.expectEqualStrings(ua, ub);
            try testing.expectEqual(ma.membership, mb.membership);
            try expectText(ma.display_name, mb.display_name);
            try expectText(ma.avatar_url, mb.avatar_url);
            try expectText(ma.folded, mb.folded);
        }
        try testing.expectEqual(ra.names.count(), rb.names.count());
        var names = ra.names.iterator();
        while (names.next()) |e| try testing.expectEqual(e.value_ptr.*, rb.names.get(e.key_ptr.*).?);
        try testing.expectEqual(ra.state.count(), rb.state.count());
        var state = ra.state.iterator();
        while (state.next()) |e| try testing.expectEqualStrings(e.value_ptr.*, rb.state.get(e.key_ptr.*).?);
    }
}

/// The bytes of `body` sealed as a snapshot: its CRC appended.
pub fn seal(gpa: Allocator, body: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, body.len + 4);
    @memcpy(out[0..body.len], body);
    std.mem.writeInt(u32, out[body.len..][0..4], std.hash.Crc32.hash(body), .little);
    return out;
}

/// `bytes` with the first `needle` replaced, sealed again.
fn patched(bytes: []const u8, needle: []const u8, with: []const u8) ![]u8 {
    const body = bytes[0 .. bytes.len - 4];
    const at = std.mem.find(u8, body, needle) orelse return error.NeedleNotFound;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try out.appendSlice(testing.allocator, body[0..at]);
    try out.appendSlice(testing.allocator, with);
    try out.appendSlice(testing.allocator, body[at + needle.len ..]);
    return seal(testing.allocator, out.items);
}

test "a snapshot brings the rooms back as they were" {
    var s = try build(testing.allocator, rich);
    defer s.deinit();
    const bytes = try take(&s);
    defer testing.allocator.free(bytes);

    var back = try Rooms.restore(testing.allocator, me, bytes);
    defer back.deinit();
    try expectSame(&s, &back);
    try testing.expectEqual(4, back.map.count());
    try testing.expectEqualStrings("@a:e", back.get("!i:e").?.inviter.?);
    const nobody = try patched(bytes, "\x01\x04@a:e", "\x01\x04a@:e"); // the first one is the inviter
    defer testing.allocator.free(nobody);
    try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, nobody));

    // What was known answers as before: names, clashes, state.
    const r = back.get("!r:e").?;
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.writeMemberName(&w, "@a:e");
    try testing.expectEqualStrings("Al (@a:e)", w.buffered());
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const topic = (try r.stateContent(arena.allocator(), "m.room.topic", "")).?;
    try testing.expectEqualStrings("T", topic.object.get("topic").?.string);

    // The same rooms, the same bytes, whatever order the hash maps hold.
    const again = try take(&back);
    defer testing.allocator.free(again);
    try testing.expectEqualSlices(u8, bytes, again);

    // Going on from the snapshot: the sync that follows has what the first one had.
    const next = "{\"next_batch\":\"s2\",\"rooms\":{\"join\":{\"!r:e\":{\"timeline\":{\"events\":[" ++ comptime mem("b", "leave", ",\"displayname\":\"al\"") ++ "]}}}}}";
    var a2: std.heap.ArenaAllocator = .init(testing.allocator);
    defer a2.deinit();
    const resp = try sync.parse(a2.allocator(), try matrix_json.parse(a2.allocator(), next, .{}));
    try back.apply(resp);
    try s.apply(resp);
    try expectSame(&s, &back);
    w = .fixed(&buf);
    try back.get("!r:e").?.writeMemberName(&w, "@a:e");
    try testing.expectEqualStrings("Al", w.buffered());
}

test "an encrypted room stays encrypted across a snapshot" {
    var s = try build(testing.allocator, rich);
    defer s.deinit();
    const bytes = try take(&s);
    defer testing.allocator.free(bytes);
    var back = try Rooms.restore(testing.allocator, me, bytes);
    defer back.deinit();
    const alg = "m.megolm.v1.aes-sha2";
    try testing.expectEqualStrings(alg, back.get("!r:e").?.encryption.?);

    // Left, invited again, joined with no state at all: never in clear.
    const text = [_][]const u8{
        "{\"next_batch\":\"a\",\"rooms\":{\"leave\":{\"!r:e\":{}}}}",
        "{\"next_batch\":\"b\",\"rooms\":{\"invite\":{\"!r:e\":{\"invite_state\":{\"events\":[]}}}}}",
        "{\"next_batch\":\"c\",\"rooms\":{\"join\":{\"!r:e\":{}}}}",
    };
    for (text) |t| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        const resp = try sync.parse(arena.allocator(), try matrix_json.parse(arena.allocator(), t, .{}));
        try back.apply(resp);
        try testing.expectEqualStrings(alg, back.get("!r:e").?.encryption.?);
    }

    // Encrypted with an algorithm nobody named: empty, and still not null.
    var empty: Rooms = try .init(testing.allocator, me);
    defer empty.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const resp = try sync.parse(arena.allocator(), try matrix_json.parse(arena.allocator(), "{\"next_batch\":\"n\",\"rooms\":{\"join\":{\"!r:e\":{\"state\":{\"events\":[" ++ comptime ev("m.room.encryption", "", "{}") ++ "]}}}}}", .{}));
    try empty.apply(resp);
    const b2 = try take(&empty);
    defer testing.allocator.free(b2);
    var back2 = try Rooms.restore(testing.allocator, me, b2);
    defer back2.deinit();
    try testing.expectEqualStrings("", back2.get("!r:e").?.encryption.?);
}

/// By hand: "MXRS", version 2, own ID "@me:e", next_batch "n", one room "!r:e"
/// (membership joined = 0), then twelve zero bytes: no encryption, name, alias,
/// no counts, prev_batch, heroes, members or state. The CRC-32 of these 32
/// bytes is from Python's zlib.crc32.
const frozen_body = "MXRS\x02" ++ "\x05@me:e" ++ "\x01\x01n" ++ "\x01" ++ "\x04!r:e" ++ "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
const frozen_crc: u32 = 0x5ec2e39f;

test "the format is fixed" {
    var s: Rooms = try .init(testing.allocator, me);
    defer s.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const resp = try sync.parse(arena.allocator(), try matrix_json.parse(arena.allocator(), "{\"next_batch\":\"n\",\"rooms\":{\"join\":{\"!r:e\":{}}}}", .{}));
    try s.apply(resp);
    const bytes = try take(&s);
    defer testing.allocator.free(bytes);
    try testing.expectEqual(frozen_body.len + 4, bytes.len);
    try testing.expectEqualSlices(u8, frozen_body, bytes[0..frozen_body.len]);
    try testing.expectEqual(frozen_crc, std.mem.readInt(u32, bytes[frozen_body.len..][0..4], .little));

    // Bytes that were not made here are read all the same.
    var back = try Rooms.restore(testing.allocator, me, bytes);
    defer back.deinit();
    try testing.expectEqualStrings("n", back.next_batch.?);
    try testing.expectEqual(rooms.Membership.joined, back.get("!r:e").?.membership);

    // Version 1, with the same room, and with an invitation to it: it did not say whose.
    for ([_]u8{ 0, 1 }, [_]u32{ 0x5c1ce4b8, 0xc7b9a8d7 }, [_]rooms.Membership{ .joined, .invited }) |byte, crc, membership| {
        var old = (frozen_body ++ "\x00\x00\x00\x00").*;
        old[4] = 1;
        old[frozen_body.len - 12] = byte;
        std.mem.writeInt(u32, old[frozen_body.len..], crc, .little);
        var was = try Rooms.restore(testing.allocator, me, &old);
        defer was.deinit();
        try testing.expectEqual(membership, was.get("!r:e").?.membership);
        try testing.expectEqual(null, was.get("!r:e").?.inviter);
    }

    // No rooms at all, and no token.
    var none: Rooms = try .init(testing.allocator, me);
    defer none.deinit();
    const b2 = try take(&none);
    defer testing.allocator.free(b2);
    var back2 = try Rooms.restore(testing.allocator, me, b2);
    defer back2.deinit();
    try expectSame(&none, &back2);
    try testing.expectEqual(null, back2.next_batch);
}

test "a snapshot that is not taken" {
    var s = try build(testing.allocator, rich);
    defer s.deinit();
    const good = try take(&s);
    defer testing.allocator.free(good);
    const body = good[0 .. good.len - 4];

    // Who it is for, what it is, which version.
    try testing.expectError(error.WrongAccount, Rooms.restore(testing.allocator, "@you:e", good));
    try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, ""));
    try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, "MXRS"));
    const bad_magic = try testing.allocator.dupe(u8, good);
    defer testing.allocator.free(bad_magic);
    bad_magic[0] = 'X';
    try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, bad_magic));
    const bad_version = try testing.allocator.dupe(u8, good);
    defer testing.allocator.free(bad_version);
    for ([_]u8{ 0, 3 }) |v| {
        bad_version[4] = v;
        try testing.expectError(error.UnsupportedVersion, Rooms.restore(testing.allocator, me, bad_version));
    }
    // A checksum that does not match.
    const bad_crc = try testing.allocator.dupe(u8, good);
    defer testing.allocator.free(bad_crc);
    bad_crc[good.len - 1] ^= 1;
    try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, bad_crc));

    // Sealed again after the change, so only the reading can refuse it.
    const longer = try testing.allocator.alloc(u8, body.len + 1);
    defer testing.allocator.free(longer);
    @memcpy(longer[0..body.len], body);
    longer[body.len] = 0;
    const trailing = try seal(testing.allocator, longer);
    defer testing.allocator.free(trailing);
    try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, trailing));

    const cases = [_]struct { []const u8, []const u8 }{
        // A length written with a needless zero byte.
        .{ "\x01\x02s1", "\x81\x00\x02s1" },
        // A flag that is neither 0 nor 1.
        .{ "\x01\x02s1", "\x02\x02s1" },
        // More rooms than bytes could hold.
        .{ "\x02s1\x04\x04!l:e", "\x02s1\x7f\x04!l:e" },
        // A room twice.
        .{ "\x04!i:e", "\x04!l:e" },
        // Not a room ID.
        .{ "\x04!k:e", "\x04xk:e" },
        // A name that is empty, an alias that is none.
        .{ "\x01\x02Nm", "\x01\x00" },
        .{ "\x04#r:e", "\x03r:e" },
        // A number longer than 64 bits.
        .{ "\x01\x02Nm", "\x01\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f" },
        // Heroes: yourself, six of them.
        .{ "\x01\x02\x04@a:e\x04@b:e", "\x01\x02\x04@a:e\x05@me:e" },
        .{ "\x01\x02\x04@a:e\x04@b:e", "\x01\x06\x04@a:e\x04@a:e\x04@a:e\x04@a:e\x04@a:e\x04@a:e" },
        // Members: twice, not a user ID, a membership that does not exist, a name of nothing, an avatar of nothing.
        .{ "\x04@b:e\x00\x01\x02al", "\x04@a:e\x00\x01\x02al" },
        .{ "\x04@b:e\x00\x01\x02al", "\x04xb:e\x00\x01\x02al" },
        .{ "\x02Cc", "\x03\xe2\x80\x8b" },
        .{ "\x01\x09mxc://e/a", "\x01\x00" },
        // Encryption in the state of a joined room, none in the field: "m.megolm..." has no name left.
        .{ "\x01\x14m.megolm.v1.aes-sha2", "\x00" },
        // State: twice, a member among it, a key that is not there.
        .{ "\x03t.b\x00", "\x03t.a\x00" },
        .{ "\x0cm.room.topic", "\x0dm.room.member" },
    };
    for (cases) |c| {
        const forged = patched(good, c[0], c[1]) catch |err| {
            std.debug.print("needle of case not found: {any}\n", .{c[0]});
            return err;
        };
        defer testing.allocator.free(forged);
        if (Rooms.restore(testing.allocator, me, forged)) |taken| {
            var r = taken;
            r.deinit();
            std.debug.print("accepted, but should not be: {any}\n", .{c[0]});
            return error.Accepted;
        } else |err| try testing.expectEqual(error.Corrupt, err);
    }
}

test "membership numbers and counts that do not exist" {
    var s = try build(testing.allocator, rich);
    defer s.deinit();
    const good = try take(&s);
    defer testing.allocator.free(good);
    // The room's membership byte follows its ID; the member's, its user ID.
    for ([_][]const u8{ "\x04!r:e\x00", "\x04@b:e\x00" }) |needle| {
        const at = std.mem.find(u8, good, needle).?;
        const forged = try testing.allocator.dupe(u8, good[0 .. good.len - 4]);
        defer testing.allocator.free(forged);
        forged[at + needle.len - 1] = 9;
        const sealed = try seal(testing.allocator, forged);
        defer testing.allocator.free(sealed);
        try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, sealed));
    }
}

test "every cut and every changed byte of a snapshot is refused or read, nothing worse" {
    var s = try build(testing.allocator, rich);
    defer s.deinit();
    const good = try take(&s);
    defer testing.allocator.free(good);
    // Cut short, with and without a checksum that fits what is left.
    for (0..good.len) |n| {
        try testing.expectError(error.Corrupt, Rooms.restore(testing.allocator, me, good[0..n]));
        if (n < 4) continue;
        const sealed = try seal(testing.allocator, good[0 .. n - 4]);
        defer testing.allocator.free(sealed);
        if (Rooms.restore(testing.allocator, me, sealed)) |r| {
            var back = r;
            back.deinit();
            return error.CutAccepted;
        } else |_| {}
    }
    // One byte changed to every value; the checksum fixed after, so the
    // reading is what has to cope.
    const body = good[0 .. good.len - 4];
    var accepted: usize = 0;
    for (0..body.len) |i| for ([_]u8{ 0, 1, 2, 0x7f, 0x80, 0xff }) |v| {
        if (body[i] == v) continue;
        const copy = try testing.allocator.dupe(u8, body);
        defer testing.allocator.free(copy);
        copy[i] = v;
        const sealed = try seal(testing.allocator, copy);
        defer testing.allocator.free(sealed);
        var back = Rooms.restore(testing.allocator, me, sealed) catch continue;
        defer back.deinit();
        accepted += 1;
        // Whatever was taken in can be written and read again.
        const again = try take(&back);
        defer testing.allocator.free(again);
        var second = try Rooms.restore(testing.allocator, me, again);
        defer second.deinit();
        try expectSame(&back, &second);
    };
    // Text bytes change into other text.
    try testing.expect(accepted > 100);
}

test "a snapshot and its reading run out of memory at every point" {
    var s = try build(testing.allocator, rich);
    defer s.deinit();
    const good = try take(&s);
    defer testing.allocator.free(good);

    var n: usize = 0;
    while (true) : (n += 1) {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = n });
        var back = Rooms.restore(failing.allocator(), me, good) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        defer back.deinit();
        try expectSame(&s, &back);
        break;
    }
    try testing.expect(n > 50);

    // The snapshot allocates for the order of the state. Rooms built on a
    // failing allocator, which then fails n allocations from now.
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{});
    var f = try build(failing.allocator(), rich);
    defer f.deinit();
    n = 0;
    while (true) : (n += 1) {
        failing.fail_index = failing.alloc_index + n;
        const bytes = take(&f) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        defer testing.allocator.free(bytes);
        try testing.expectEqualSlices(u8, good, bytes);
        break;
    }
    try testing.expect(n >= 3);
}

test "an invitation that shows encryption is no encrypted room, and is read back so" {
    var s: Rooms = try .init(testing.allocator, me);
    defer s.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const text = "{\"next_batch\":\"n\",\"rooms\":{\"invite\":{\"!i:e\":{\"invite_state\":{\"events\":[" ++ comptime ev("m.room.encryption", "", "{\"algorithm\":\"x\"}") ++ "]}}}}}";
    try s.apply(try sync.parse(arena.allocator(), try matrix_json.parse(arena.allocator(), text, .{})));
    try testing.expectEqual(null, s.get("!i:e").?.encryption);
    const bytes = try take(&s);
    defer testing.allocator.free(bytes);
    var back = try Rooms.restore(testing.allocator, me, bytes);
    defer back.deinit();
    try expectSame(&s, &back);
}
