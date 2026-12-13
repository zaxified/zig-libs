// SPDX-License-Identifier: MIT

//! Two accounts talking through a real homeserver on this machine. Runs only
//! with `MATRIX_CLIENT_HOMESERVER=http://127.0.0.1:<port>`, where the accounts
//! `alice` and `bob` exist with the password `pw-<name>-long`
//! (`tools/tuwunel.sh` sets that up).

const std = @import("std");
const api = @import("api.zig");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");
const client = @import("client.zig");

const testing = std.testing;
const Value = std.json.Value;

const User = struct {
    arena: std.heap.ArenaAllocator,
    c: client.Client,
    rooms: rooms.Rooms,
    refusal: client.Refusal = .{ .status = 0 },

    fn init(u: *User, base: []const u8, name: []const u8) !void {
        u.* = .{ .arena = .init(testing.allocator), .c = undefined, .rooms = undefined };
        errdefer u.arena.deinit();
        u.c = try .init(testing.io, testing.allocator, base, .{ .allow_plain_http = true });
        errdefer u.c.deinit();
        const a = u.arena.allocator();
        const password = try std.fmt.allocPrint(a, "pw-{s}-long", .{name});
        try u.c.login(a, .{ .user = name, .secret = .{ .password = password }, .device_name = "interop" }, &u.refusal);
        const s = (try u.c.session()).?;
        defer u.c.freeSession(s);
        try testing.expect(s.refresh_token != null);
        u.rooms = try .init(testing.allocator, s.user_id);
    }

    fn deinit(u: *User) void {
        u.rooms.deinit();
        u.c.deinit();
        u.arena.deinit();
    }

    fn call(u: *User, made: api.Error!api.Request) !std.json.ObjectMap {
        var req = try made;
        defer req.deinit(testing.allocator);
        const v = try u.c.call(u.arena.allocator(), &req, &u.refusal);
        return v.object;
    }

    fn next(u: *User, timeout_ms: u32) !sync.Response {
        const r = try u.c.syncOnce(u.arena.allocator(), .{ .since = u.rooms.next_batch, .timeout_ms = timeout_ms }, &u.refusal);
        try testing.expectEqual(0, r.skipped);
        try u.rooms.apply(r);
        return r;
    }

    fn object(u: *User, text: []const u8) !Value {
        return std.json.parseFromSliceLeaky(Value, u.arena.allocator(), text, .{});
    }

    fn say(u: *User, room_id: []const u8, text: []const u8, txn: []const u8) ![]const u8 {
        const content = try u.object(try std.fmt.allocPrint(u.arena.allocator(), "{{\"msgtype\":\"m.text\",\"body\":\"{s}\"}}", .{text}));
        return u.c.sendEvent(u.arena.allocator(), room_id, "m.room.message", txn, content, &u.refusal);
    }

    fn expectRoomName(u: *User, room_id: []const u8, expected: []const u8) !void {
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try u.rooms.get(room_id).?.writeName(&w, u.rooms.own_user_id);
        try testing.expectEqualStrings(expected, w.buffered());
    }
};

test "two accounts on a homeserver" {
    const base = testing.environ.getPosix("MATRIX_CLIENT_HOMESERVER") orelse return error.SkipZigTest;
    var alice: User = undefined;
    try alice.init(base, "alice");
    defer alice.deinit();
    var bob: User = undefined;
    try bob.init(base, "bob");
    defer bob.deinit();

    const versions = try alice.call(api.versions(testing.allocator));
    try testing.expect(versions.get("versions").?.array.items.len > 0);

    // Names without the server's default decoration.
    for ([_]struct { *User, []const u8 }{ .{ &alice, "Alice" }, .{ &bob, "Bob" } }) |pair| {
        const u, const name = pair;
        const target = try std.fmt.allocPrint(testing.allocator, "/_matrix/client/v3/profile/{s}/displayname", .{u.rooms.own_user_id});
        _ = try u.call(api.Request{ .method = .put, .target = target, .body = try std.fmt.allocPrint(testing.allocator, "{{\"displayname\":\"{s}\"}}", .{name}) });
    }

    const created = try alice.call(api.createRoom(testing.allocator, try alice.object("{\"preset\":\"trusted_private_chat\",\"is_direct\":true}")));
    const room_id = created.get("room_id").?.string;
    _ = try alice.call(api.invite(testing.allocator, room_id, bob.rooms.own_user_id));
    _ = try bob.next(0);
    try testing.expectEqual(.invited, bob.rooms.get(room_id).?.membership);
    _ = try bob.call(api.join(testing.allocator, room_id, &.{}));
    _ = try bob.next(0);
    try testing.expectEqual(.joined, bob.rooms.get(room_id).?.membership);
    try bob.expectRoomName(room_id, "Alice");
    _ = try alice.next(0);
    try alice.expectRoomName(room_id, "Bob");

    // The same transaction twice is one event; another one is another.
    var buf: [client.Client.txn_id_length]u8 = undefined;
    const txn = alice.c.newTxnId(&buf);
    const first = try alice.say(room_id, "hello", txn);
    try testing.expectEqualStrings(first, try alice.say(room_id, "hello", txn));
    _ = try alice.say(room_id, "again", "other");
    const heard = try bob.next(5_000);
    const events = heard.joined[0].timeline.events;
    var said: usize = 0;
    for (events) |e| if (std.mem.eql(u8, e.kind, "m.room.message")) {
        said += 1;
        if (said == 1) {
            try testing.expectEqualStrings("hello", e.text("body").?);
            try testing.expectEqualStrings(first, e.event_id.?);
        }
    };
    try testing.expectEqual(2, said);
    _ = try bob.call(api.receipt(testing.allocator, room_id, first, .read));
    _ = try bob.call(api.typing(testing.allocator, room_id, bob.rooms.own_user_id, 3_000));
    _ = try alice.next(0);

    // A long poll that ends without news, and one that a message ends.
    _ = try bob.next(0);
    const before = std.Io.Clock.awake.now(testing.io);
    const quiet = try bob.next(1_000);
    try testing.expectEqual(0, quiet.joined.len);
    try testing.expect(before.untilNow(testing.io, .awake).toMilliseconds() >= 900);

    // Back through history, page by page, to the creation.
    var from: ?[]const u8 = null;
    var seen: usize = 0;
    var kind: []const u8 = "";
    while (true) {
        const page = try sync.parsePage(bob.arena.allocator(), .{ .object = try bob.call(api.messages(testing.allocator, room_id, .{ .from = from, .limit = 3 })) });
        try testing.expectEqual(0, page.skipped);
        try testing.expect(page.events.len <= 3);
        seen += page.events.len;
        if (page.events.len != 0) kind = page.events[page.events.len - 1].kind;
        from = page.end orelse break;
        if (page.events.len == 0) break;
    }
    try testing.expect(seen >= 8);
    try testing.expectEqualStrings("m.room.create", kind);

    const members = try sync.parsePage(bob.arena.allocator(), .{ .object = try bob.call(api.members(testing.allocator, room_id)) });
    try testing.expectEqual(2, members.events.len);

    // Encryption on; a name; a redaction; what the state says afterwards.
    _ = try alice.call(api.sendState(testing.allocator, room_id, "m.room.encryption", "", try alice.object("{\"algorithm\":\"m.megolm.v1.aes-sha2\"}")));
    _ = try alice.call(api.sendState(testing.allocator, room_id, "m.room.name", "", try alice.object("{\"name\":\"Plans\"}")));
    _ = try alice.call(api.redact(testing.allocator, room_id, first, "r1", "typo"));
    _ = try bob.next(5_000);
    try bob.expectRoomName(room_id, "Plans");
    try testing.expectEqualStrings("m.megolm.v1.aes-sha2", bob.rooms.get(room_id).?.encryption.?);
    var fresh: rooms.Rooms = try .init(testing.allocator, bob.rooms.own_user_id);
    defer fresh.deinit();
    try fresh.apply(try bob.c.syncOnce(bob.arena.allocator(), .{ .timeout_ms = 0 }, &bob.refusal));
    const again = fresh.get(room_id).?;
    try testing.expectEqualStrings("Plans", again.name.?);
    try testing.expectEqual(bob.rooms.get(room_id).?.members.count(), again.members.count());
    try testing.expectEqual(bob.rooms.get(room_id).?.state.count(), again.state.count());

    // Account data and a message straight to a device.
    _ = try bob.call(api.setAccountData(testing.allocator, bob.rooms.own_user_id, "org.example.x", try bob.object("{\"k\":1}")));
    const stored = try bob.call(api.accountData(testing.allocator, bob.rooms.own_user_id, "org.example.x"));
    try testing.expectEqual(1, stored.get("k").?.integer);
    _ = try alice.call(api.sendToDevice(testing.allocator, "org.example.x", "d1", try alice.object("{\"@bob:localhost\":{\"*\":{\"hi\":true}}}")));
    const direct = try bob.next(5_000);
    try testing.expectEqualStrings("org.example.x", direct.to_device[0].kind);
    try testing.expectEqualStrings(alice.rooms.own_user_id, direct.to_device[0].sender.?);

    // A token the server does not know, and the way out of it.
    {
        var s = (try bob.c.session()).?;
        defer bob.c.freeSession(s);
        const good = s.access_token;
        s.access_token = "nonsense";
        defer s.access_token = good;
        try bob.c.restore(s);
    }
    _ = try bob.call(api.whoami(testing.allocator));
    {
        const s = (try bob.c.session()).?;
        defer bob.c.freeSession(s);
        try testing.expect(!std.mem.eql(u8, "nonsense", s.access_token));
    }

    _ = try bob.call(api.leave(testing.allocator, room_id));
    _ = try bob.next(5_000);
    try testing.expectEqual(.left, bob.rooms.get(room_id).?.membership);
    try testing.expectError(error.Refused, bob.say(room_id, "x", "t"));
    try testing.expect(bob.refusal.is("M_FORBIDDEN"));

    const old = (try bob.c.session()).?;
    defer bob.c.freeSession(old);
    try bob.c.logout(bob.arena.allocator(), &bob.refusal);
    try bob.c.restore(old);
    try testing.expectError(error.LoggedOut, bob.call(api.whoami(testing.allocator)));
    try testing.expectError(error.Refused, bob.c.login(bob.arena.allocator(), .{ .user = "bob", .secret = .{ .password = "wrong" } }, &bob.refusal));
    try testing.expect(bob.refusal.is("M_FORBIDDEN"));
}

/// A 1x1 PNG (made with zlib and struct: IHDR, IDAT, IEND, CRCs checked by `file`-like readers).
const png_hex = "89504e470d0a1a0a0000000d4948445200000001000000010802000000907753de0000000c49444154789c63f8cfc0000003010100c9fe92ef0000000049454e44ae426082";

test "media on a homeserver" {
    const base = testing.environ.getPosix("MATRIX_CLIENT_HOMESERVER") orelse return error.SkipZigTest;
    var alice: User = undefined;
    try alice.init(base, "alice");
    defer alice.deinit();
    var bob: User = undefined;
    try bob.init(base, "bob");
    defer bob.deinit();
    const a = alice.arena.allocator();

    var png: [png_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&png, png_hex);

    // The server's own limit, when it says one.
    if (try alice.c.uploadLimit(a, &alice.refusal)) |limit| try testing.expect(limit >= png.len);

    // A file, streamed up from a reader of known length and back to a writer.
    var src: std.Io.Reader = .fixed(&png);
    const uri = try alice.c.upload(a, "cat.png", "image/png", &src, png.len, &alice.refusal);
    try testing.expect(std.mem.startsWith(u8, uri, "mxc://localhost/"));
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const got = try bob.c.download(bob.arena.allocator(), uri, .{}, &out.writer, 1 << 20, &bob.refusal);
    try testing.expectEqualSlices(u8, &png, out.written());
    try testing.expectEqual(png.len, got.size);
    try testing.expectEqualStrings("image/png", got.content_type);
    try testing.expectEqualStrings("cat.png", got.file_name.?);

    // Another name for the download; a limit one byte short.
    out.clearRetainingCapacity();
    const named = try bob.c.download(bob.arena.allocator(), uri, .{ .file_name = "dog.png" }, &out.writer, 1 << 20, &bob.refusal);
    try testing.expectEqualStrings("dog.png", named.file_name.?);
    try testing.expectError(error.TooLarge, bob.c.download(bob.arena.allocator(), uri, .{}, &out.writer, png.len - 1, &bob.refusal));

    // A thumbnail of an image smaller than asked for is the image, or a scaled one.
    out.clearRetainingCapacity();
    const thumb = try bob.c.thumbnail(bob.arena.allocator(), uri, .{ .width = 32, .height = 32, .method = .crop }, &out.writer, 1 << 20, &bob.refusal);
    try testing.expect(std.mem.startsWith(u8, thumb.content_type, "image/"));
    try testing.expect(thumb.size > 0);

    // A file that was never uploaded.
    out.clearRetainingCapacity();
    try testing.expectError(error.Refused, bob.c.download(bob.arena.allocator(), "mxc://localhost/neverUploaded", .{ .timeout_ms = 1 }, &out.writer, 1 << 20, &bob.refusal));
    try testing.expect(bob.refusal.status == 404 or bob.refusal.status == 504);
    try testing.expectEqual(0, out.written().len);

    // A longer file in several buffers.
    const big = try testing.allocator.alloc(u8, 300_000);
    defer testing.allocator.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 2654435761 >> 7);
    var big_src: std.Io.Reader = .fixed(big);
    const big_uri = try alice.c.upload(a, null, "application/octet-stream", &big_src, big.len, &alice.refusal);
    var back: std.Io.Writer.Allocating = .init(testing.allocator);
    defer back.deinit();
    const whole = try bob.c.download(bob.arena.allocator(), big_uri, .{}, &back.writer, big.len, &bob.refusal);
    try testing.expectEqual(big.len, whole.size);
    try testing.expectEqualSlices(u8, big, back.written());
    try testing.expectEqualStrings("application/octet-stream", whole.content_type);
    try testing.expect(!whole.showable());
}
