// SPDX-License-Identifier: MIT

const std = @import("std");
const http = @import("http");
const matrix_json = @import("matrix-json");
const api = @import("api.zig");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");
const client = @import("client.zig");
const media = @import("media.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Client = client.Client;
const Refusal = client.Refusal;

const me = "@me:example.org";
const room_id = "!r:example.org";

// ── requests ────────────────────────────────────────────────────────────────

fn expectRequest(made: api.Error!api.Request, method: http.Method, target: []const u8, body: ?[]const u8) !void {
    var r = try made;
    defer r.deinit(testing.allocator);
    try testing.expectEqual(method, r.method);
    try testing.expectEqualStrings(target, r.target);
    if (body) |b| try testing.expectEqualStrings(b, r.body.?) else try testing.expectEqual(null, r.body);
}

test "requests" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const content = try matrix_json.parse(arena.allocator(), "{\"body\":\"a\\\"b\",\"n\":12345678901234567890}", .{});
    const body = "{\"body\":\"a\\\"b\",\"n\":12345678901234567890}";
    const v3 = "/_matrix/client/v3/";

    try expectRequest(api.versions(gpa), .get, "/_matrix/client/versions", null);
    try expectRequest(api.loginFlows(gpa), .get, v3 ++ "login", null);
    try expectRequest(api.login(gpa, .{ .user = "me", .secret = .{ .password = "p\"w" } }), .post, v3 ++ "login", "{\"type\":\"m.login.password\",\"identifier\":{\"type\":\"m.id.user\",\"user\":\"me\"},\"password\":\"p\\\"w\",\"refresh_token\":true}");
    try expectRequest(api.login(gpa, .{ .user = "me", .secret = .{ .token = "t" }, .device_id = "D", .device_name = "N", .refresh_token = false }), .post, v3 ++ "login", "{\"type\":\"m.login.token\",\"token\":\"t\",\"device_id\":\"D\",\"initial_device_display_name\":\"N\",\"refresh_token\":false}");
    try expectRequest(api.refresh(gpa, "r"), .post, v3 ++ "refresh", "{\"refresh_token\":\"r\"}");
    try expectRequest(api.logout(gpa), .post, v3 ++ "logout", "{}");
    try expectRequest(api.whoami(gpa), .get, v3 ++ "account/whoami", null);
    try expectRequest(api.sync(gpa, .{ .timeout_ms = 0 }), .get, v3 ++ "sync?timeout=0&use_state_after=true", null);
    try expectRequest(api.sync(gpa, .{ .since = "s 1&", .filter = "{}", .full_state = true, .set_presence = .offline }), .get, v3 ++ "sync?since=s%201%26&timeout=30000&filter=%7B%7D&full_state=true&set_presence=offline&use_state_after=true", null);
    try expectRequest(api.createFilter(gpa, me, content), .post, v3 ++ "user/%40me%3Aexample.org/filter", body);
    try expectRequest(api.setAccountData(gpa, me, "m.direct", content), .put, v3 ++ "user/%40me%3Aexample.org/account_data/m.direct", body);
    try expectRequest(api.accountData(gpa, me, "m.direct"), .get, v3 ++ "user/%40me%3Aexample.org/account_data/m.direct", null);
    try expectRequest(api.sendToDevice(gpa, "m.x", "t", content), .put, v3 ++ "sendToDevice/m.x/t", "{\"messages\":" ++ body ++ "}");
    try expectRequest(api.createRoom(gpa, content), .post, v3 ++ "createRoom", body);
    try expectRequest(api.join(gpa, "#a/b?c:example.org", &.{ "one.example", "two.example" }), .post, v3 ++ "join/%23a%2Fb%3Fc%3Aexample.org?via=one.example&via=two.example", "{}");
    const r = v3 ++ "rooms/%21r%3Aexample.org/";
    try expectRequest(api.leave(gpa, room_id), .post, r ++ "leave", "{}");
    try expectRequest(api.forget(gpa, room_id), .post, r ++ "forget", "{}");
    try expectRequest(api.invite(gpa, room_id, me), .post, r ++ "invite", "{\"user_id\":\"@me:example.org\"}");
    try expectRequest(api.sendEvent(gpa, room_id, "m.room.message", "t1", content), .put, r ++ "send/m.room.message/t1", body);
    try expectRequest(api.sendState(gpa, room_id, "m.room.name", "", content), .put, r ++ "state/m.room.name", body);
    try expectRequest(api.sendState(gpa, room_id, "m.room.member", me, content), .put, r ++ "state/m.room.member/%40me%3Aexample.org", body);
    try expectRequest(api.redact(gpa, room_id, "$e", "t", "why"), .put, r ++ "redact/%24e/t", "{\"reason\":\"why\"}");
    try expectRequest(api.redact(gpa, room_id, "$e", "t", null), .put, r ++ "redact/%24e/t", "{}");
    try expectRequest(api.messages(gpa, room_id, .{}), .get, r ++ "messages?dir=b&limit=20", null);
    try expectRequest(api.messages(gpa, room_id, .{ .from = "f", .to = "t", .direction = .forwards, .limit = 5, .filter = "{}" }), .get, r ++ "messages?dir=f&from=f&to=t&limit=5&filter=%7B%7D", null);
    try expectRequest(api.members(gpa, room_id), .get, r ++ "members", null);
    try expectRequest(api.typing(gpa, room_id, me, 5000), .put, r ++ "typing/%40me%3Aexample.org", "{\"typing\":true,\"timeout\":5000}");
    try expectRequest(api.typing(gpa, room_id, me, null), .put, r ++ "typing/%40me%3Aexample.org", "{\"typing\":false}");
    try expectRequest(api.receipt(gpa, room_id, "$e", .read), .post, r ++ "receipt/m.read/%24e", "{}");
    try expectRequest(api.receipt(gpa, room_id, "$e", .private), .post, r ++ "receipt/m.read.private/%24e", "{}");
}

test "which requests go without a token, and how long they may wait" {
    const gpa = testing.allocator;
    const login: api.Login = .{ .user = "me", .secret = .{ .password = "p" } };
    for ([_]api.Error!api.Request{ api.versions(gpa), api.loginFlows(gpa), api.login(gpa, login), api.refresh(gpa, "r") }) |made| {
        var r = try made;
        defer r.deinit(gpa);
        try testing.expect(!r.authenticated);
        try testing.expectEqual(0, r.wait_ms);
    }
    var r = try api.sync(gpa, .{ .timeout_ms = 1234 });
    defer r.deinit(gpa);
    try testing.expect(r.authenticated);
    try testing.expectEqual(1234, r.wait_ms);
}

test "arguments no request can carry" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "", ".", ".." }) |bad| {
        try testing.expectError(error.InvalidArgument, api.leave(gpa, bad));
        try testing.expectError(error.InvalidArgument, api.sendEvent(gpa, room_id, "m.x", bad, .{ .object = .empty }));
    }
    const bad = "\xff";
    try testing.expectError(error.InvalidArgument, api.invite(gpa, room_id, bad));
    try testing.expectError(error.InvalidArgument, api.refresh(gpa, bad));
    try testing.expectError(error.InvalidArgument, api.redact(gpa, room_id, "$e", "t", bad));
    try testing.expectError(error.InvalidArgument, api.login(gpa, .{ .user = bad, .secret = .{ .password = "p" } }));
    try testing.expectError(error.InvalidArgument, api.login(gpa, .{ .user = "u", .secret = .{ .password = bad } }));
    try testing.expectError(error.InvalidArgument, api.login(gpa, .{ .user = "u", .secret = .{ .token = bad } }));
    try testing.expectError(error.InvalidArgument, api.login(gpa, .{ .user = "u", .secret = .{ .token = "t" }, .device_id = bad }));
    try testing.expectError(error.InvalidArgument, api.login(gpa, .{ .user = "u", .secret = .{ .token = "t" }, .device_name = bad }));
    const many: [17][]const u8 = @splat("s");
    try testing.expectError(error.InvalidArgument, api.join(gpa, room_id, &many));
    var most = try api.join(gpa, room_id, many[0..16]);
    most.deinit(gpa);
}

// ── /sync ───────────────────────────────────────────────────────────────────

const World = struct {
    arena: std.heap.ArenaAllocator,
    rooms: rooms.Rooms,

    fn init() !World {
        return .{ .arena = .init(testing.allocator), .rooms = try .init(testing.allocator, me) };
    }

    fn deinit(w: *World) void {
        w.rooms.deinit();
        w.arena.deinit();
    }

    fn feed(w: *World, text: []const u8) !sync.Response {
        const a = w.arena.allocator();
        const r = try sync.parse(a, try matrix_json.parse(a, text, .{}));
        try w.rooms.apply(r);
        return r;
    }

    /// `body` is the content of `rooms.join.<room_id>`.
    fn joined(w: *World, body: []const u8) !void {
        const text = try std.fmt.allocPrint(w.arena.allocator(), "{{\"next_batch\":\"n\",\"rooms\":{{\"join\":{{\"{s}\":{s}}}}}}}", .{ room_id, body });
        const r = try w.feed(text);
        try testing.expectEqual(0, r.skipped);
    }

    fn room(w: *World) *const rooms.Room {
        return w.rooms.get(room_id).?;
    }

    fn expectName(w: *World, expected: []const u8) !void {
        var buf: [256]u8 = undefined;
        var out: std.Io.Writer = .fixed(&buf);
        try w.room().writeName(&out, me);
        try testing.expectEqualStrings(expected, out.buffered());
    }

    fn expectMember(w: *World, user_id: []const u8, expected: []const u8) !void {
        var buf: [256]u8 = undefined;
        var out: std.Io.Writer = .fixed(&buf);
        try w.room().writeMemberName(&out, user_id);
        try testing.expectEqualStrings(expected, out.buffered());
    }
};

fn member(comptime user: []const u8, comptime membership: []const u8, comptime name: []const u8) []const u8 {
    return "{\"type\":\"m.room.member\",\"state_key\":\"@" ++ user ++ ":example.org\",\"sender\":\"@" ++ user ++
        ":example.org\",\"content\":{\"membership\":\"" ++ membership ++ "\",\"displayname\":\"" ++ name ++ "\",\"avatar_url\":\"mxc://example.org/" ++ user ++ "\"}}";
}

fn stateOf(comptime kind: []const u8, comptime content: []const u8) []const u8 {
    return "{\"type\":\"" ++ kind ++ "\",\"state_key\":\"\",\"sender\":\"@a:example.org\",\"content\":" ++ content ++ "}";
}

/// What tuwunel 2.1.0 answered, shortened: an invitation, the join, the leave.
const tuwunel = [_][]const u8{
    \\{"next_batch":"119","rooms":{"invite":{"!5a_2NuhNeWF7MbwDlevRoKhK-tEHnjwRR6CZ_wJ_U2A":{"invite_state":{"events":[{"content":{"room_version":"12"},"sender":"@alice:localhost","state_key":"","type":"m.room.create"},{"content":{"name":"R"},"sender":"@alice:localhost","state_key":"","type":"m.room.name"},{"content":{"displayname":"bob 💕","membership":"invite"},"sender":"@alice:localhost","state_key":"@bob:localhost","type":"m.room.member"}]}}}},"account_data":{"events":[{"content":{"global":{}},"type":"m.push_rules"}]}}
    ,
    \\{"next_batch":"128","rooms":{"join":{"!5a_2NuhNeWF7MbwDlevRoKhK-tEHnjwRR6CZ_wJ_U2A":{"summary":{"m.heroes":["@alice:localhost"],"m.joined_member_count":2,"m.invited_member_count":0},"unread_notifications":{"highlight_count":0,"notification_count":1},"timeline":{"limited":true,"prev_batch":"128","events":[{"content":{"displayname":"alice 💕","membership":"join"},"event_id":"$iPkmmCewfS3Mk3ayR2prcAMlYeykV7hYFTDzlP0GefI","origin_server_ts":1797086141643,"sender":"@alice:localhost","state_key":"@alice:localhost","type":"m.room.member","unsigned":{"age":10}},{"content":{"body":"hi","msgtype":"m.text"},"event_id":"$nKuQCYJ0TWq7_xqNW0c1juCs9UdFpXSEAavMuRmRV1E","origin_server_ts":1797086141651,"sender":"@alice:localhost","type":"m.room.message","unsigned":{"age":4}}]},"ephemeral":{"events":[{"content":{"user_ids":["@alice:localhost"]},"type":"m.typing"}]}}}},"device_one_time_keys_count":{"signed_curve25519":0},"device_unused_fallback_key_types":[]}
    ,
    \\{"next_batch":"132","rooms":{"leave":{"!5a_2NuhNeWF7MbwDlevRoKhK-tEHnjwRR6CZ_wJ_U2A":{"timeline":{"prev_batch":"131","events":[{"content":{"displayname":"bob 💕","membership":"leave"},"event_id":"$3FQ8r8IuKxIMeE9qKllHHt-_yy-VkUn4pQlWyCZtjxU","origin_server_ts":1797086141656,"sender":"@bob:localhost","state_key":"@bob:localhost","type":"m.room.member"}]},"account_data":{"events":[]}}}},"device_one_time_keys_count":{"signed_curve25519":0},"device_unused_fallback_key_types":[]}
};

test "a room from invitation to leave, as tuwunel tells it" {
    var w: World = try .init();
    defer w.deinit();
    const id = "!5a_2NuhNeWF7MbwDlevRoKhK-tEHnjwRR6CZ_wJ_U2A";
    const first = try w.feed(tuwunel[0]);
    try testing.expectEqual(0, first.skipped);
    try testing.expectEqualStrings("m.push_rules", first.account_data[0].kind);
    try testing.expectEqual(null, first.unused_fallback_keys);
    const room = w.rooms.get(id).?;
    try testing.expectEqual(.invited, room.membership);
    try testing.expectEqualStrings("R", room.name.?);

    const second = try w.feed(tuwunel[1]);
    try testing.expectEqual(.joined, room.membership);
    // The preview is gone; this response (shortened) does not name the room.
    try testing.expectEqual(null, room.name);
    try testing.expectEqual(1, room.notifications);
    try testing.expectEqualStrings("128", room.prev_batch.?);
    try testing.expectEqual(.join, room.members.get("@alice:localhost").?.membership);
    const message = second.joined[0].timeline.events[1];
    try testing.expect(second.joined[0].timeline.limited);
    try testing.expectEqualStrings("hi", message.text("body").?);
    try testing.expectEqualStrings("@alice:localhost", message.sender.?);
    try testing.expectEqual(1797086141651, message.origin_server_ts.?);
    try testing.expectEqual(null, message.state_key);
    try testing.expectEqualStrings("m.typing", second.joined[0].ephemeral[0].kind);
    try testing.expectEqual(0, second.one_time_keys.?.object.get("signed_curve25519").?.integer);
    try testing.expectEqual(0, second.unused_fallback_keys.?.len);

    _ = try w.feed(tuwunel[2]);
    try testing.expectEqual(.left, room.membership);
    try testing.expectEqualStrings("132", w.rooms.next_batch.?);
}

test "malformed parts are left out, the rest is read" {
    var w: World = try .init();
    defer w.deinit();
    const r = try w.feed(
        \\{"next_batch":"n","to_device":{"events":[{"type":"a","content":{}},{"type":"a"},{"content":{}},{"type":1,"content":{}},
        \\{"type":"a","content":[]},{"type":"a","content":{},"sender":1},{"type":"a","content":{},"state_key":1},{"type":"a","content":{},"event_id":1},7,
        \\{"type":"b","content":{},"sender":null,"origin_server_ts":"x"}]},
        \\"presence":{"events":{}},"device_lists":{"changed":["@a:b",1],"left":["@c:d"]},"device_one_time_keys_count":[],
        \\"rooms":{"join":{"nonsense":{},"!a:b":7,"!ok:b":{"timeline":{"limited":"yes"},"summary":{"m.joined_member_count":-1}}},"invite":[],
        \\"knock":{"!k:b":{"knock_state":{"events":[]}}}}}
    );
    try testing.expectEqual(2, r.to_device.len);
    try testing.expectEqualStrings("b", r.to_device[1].kind);
    try testing.expectEqual(null, r.to_device[1].origin_server_ts);
    // 8 events, the presence list, a device user, two rooms.
    try testing.expectEqual(12, r.skipped);
    try testing.expectEqualStrings("@a:b", r.devices_changed[0]);
    try testing.expectEqualStrings("@c:d", r.devices_left[0]);
    try testing.expectEqual(null, r.one_time_keys);
    try testing.expectEqual(1, r.joined.len);
    try testing.expect(!r.joined[0].timeline.limited);
    try testing.expectEqual(null, r.joined[0].summary.joined);
    try testing.expectEqual(.knocked, w.rooms.get("!k:b").?.membership);

    const a = w.arena.allocator();
    for ([_][]const u8{ "[]", "{}", "{\"next_batch\":1}" }) |bad| {
        try testing.expectError(error.Malformed, sync.parse(a, try matrix_json.parse(a, bad, .{})));
    }
}

test "a page of older messages" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const page = try sync.parsePage(a, try matrix_json.parse(a, "{\"start\":\"s\",\"end\":\"e\",\"chunk\":[{\"type\":\"a\",\"content\":{}},1],\"state\":[{\"type\":\"b\",\"content\":{}}]}", .{}));
    try testing.expectEqual(1, page.events.len);
    try testing.expectEqualStrings("b", page.state[0].kind);
    try testing.expectEqualStrings("e", page.end.?);
    try testing.expectEqual(1, page.skipped);
    const last = try sync.parsePage(a, try matrix_json.parse(a, "{\"chunk\":[]}", .{}));
    try testing.expectEqual(null, last.end);
    for ([_][]const u8{ "1", "{}", "{\"chunk\":{}}" }) |bad| {
        try testing.expectError(error.Malformed, sync.parsePage(a, try matrix_json.parse(a, bad, .{})));
    }
}

// ── rooms ───────────────────────────────────────────────────────────────────

test "state comes from the timeline, unless state_after speaks" {
    var w: World = try .init();
    defer w.deinit();
    const a = w.arena.allocator();
    try w.joined("{\"state\":{\"events\":[" ++ comptime stateOf("m.room.name", "{\"name\":\"old\"}") ++ "," ++ stateOf("m.room.topic", "{\"topic\":\"T\",\"n\":1.5}") ++
        "]},\"timeline\":{\"events\":[" ++ stateOf("m.room.name", "{\"name\":\"new\"}") ++ "]}}");
    try w.expectName("new");
    const topic = (try w.room().stateContent(a, "m.room.topic", "")).?;
    try testing.expectEqualStrings("T", topic.object.get("topic").?.string);
    try testing.expectEqual(null, try w.room().stateContent(a, "m.room.topic", "x"));
    try testing.expectEqualStrings("new", (try w.room().stateContent(a, "m.room.name", "")).?.object.get("name").?.string);

    try w.joined("{\"state_after\":{\"events\":[]},\"timeline\":{\"events\":[" ++ comptime stateOf("m.room.name", "{\"name\":\"not it\"}") ++ "]}}");
    try w.expectName("new");
    try w.joined("{\"state_after\":{\"events\":[" ++ comptime stateOf("m.room.name", "{\"name\":\"after\"}") ++ "]}}");
    try w.expectName("after");
}

test "the names of a room" {
    var w: World = try .init();
    defer w.deinit();
    try w.joined("{\"state\":{\"events\":[" ++ comptime stateOf("m.room.canonical_alias", "{\"alias\":\"#al:example.org\"}") ++ "," ++ stateOf("m.room.name", "{\"name\":\"N\"}") ++ "]}}");
    try w.expectName("N");
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime stateOf("m.room.name", "{\"name\":\"\"}") ++ "]}}");
    try w.expectName("#al:example.org");
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime stateOf("m.room.canonical_alias", "{\"alias\":\"no alias\"}") ++ "]}}");
    try w.expectName("Empty room");

    // No summary: counted from the members we know.
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime (member("me", "join", "Me") ++ "," ++ member("a", "join", "Al") ++ "," ++ member("b", "invite", "Bo") ++ "," ++ member("c", "leave", "Cy")) ++ "]}}");
    try w.expectName("Al and Bo");
    // With a summary, which may list the user themselves.
    try w.joined("{\"summary\":{\"m.heroes\":[\"@me:example.org\",\"@b:example.org\"],\"m.joined_member_count\":3,\"m.invited_member_count\":1}}");
    try w.expectName("Bo and 2 others");
    try w.joined("{\"summary\":{\"m.joined_member_count\":2}}");
    try w.expectName("Bo and 1 other");
    try w.joined("{\"summary\":{\"m.heroes\":[\"@a:example.org\",\"@b:example.org\",\"@x:example.org\"],\"m.joined_member_count\":9}}");
    try w.expectName("Al, Bo, @x:example.org and 6 others");
    try w.joined("{\"summary\":{\"m.heroes\":[]}}");
    try w.expectName("9 members");
    try w.joined("{\"summary\":{\"m.heroes\":[\"@c:example.org\"],\"m.joined_member_count\":1,\"m.invited_member_count\":0}}");
    try w.expectName("Empty room (was Cy)");
    try w.joined("{\"summary\":{\"m.heroes\":[\"@1:e\",\"@2:e\",\"@3:e\",\"@4:e\",\"@5:e\",\"@6:e\"],\"m.joined_member_count\":7}}");
    try w.expectName("@1:e, @2:e, @3:e, @4:e, @5:e and 1 other");
}

test "a member cannot pass for another" {
    var w: World = try .init();
    defer w.deinit();
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime (member("a", "join", "Al") ++ "," ++ member("b", "invite", "Bo") ++ "," ++ member("e", "join", "@a:example.org")) ++ "]}}");
    try w.expectMember("@a:example.org", "Al");
    try w.expectMember("@e:example.org", "@a:example.org (@e:example.org)");
    try w.expectMember("@nobody:example.org", "@nobody:example.org");
    try testing.expectEqualStrings("mxc://example.org/a", w.room().members.get("@a:example.org").?.avatar_url.?);
    // Bo takes Al's name: both show who they are.
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime member("b", "join", "Al") ++ "]}}");
    try w.expectMember("@a:example.org", "Al (@a:example.org)");
    try w.expectMember("@b:example.org", "Al (@b:example.org)");
    // Al leaves: the name is free for Bo, not for Al.
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime member("a", "leave", "Al") ++ "]}}");
    try w.expectMember("@a:example.org", "Al (@a:example.org)");
    try w.expectMember("@b:example.org", "Al");
    // No name, and a member event that is none.
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime (member("b", "join", "") ++ "," ++ member("a", "nonsense", "X") ++ "," ++ member("", "join", "X")) ++ "]}}");
    try w.expectMember("@b:example.org", "@b:example.org");
    try w.expectMember("@a:example.org", "Al");
    // Names that only look different, and one that imitates the form with an ID.
    for ([_][]const u8{
        comptime member("b", "join", "al"),               comptime member("b", "join", " A l "),
        comptime member("b", "join", "A\\u200bl\\u202e"), comptime member("b", "join", "\\u00a0Al\\u3000"),
    }) |event| {
        try w.joined(try std.fmt.allocPrint(w.arena.allocator(), "{{\"timeline\":{{\"events\":[{s},{s}]}}}}", .{ comptime member("a", "join", "Al"), event }));
        try w.expectMember("@a:example.org", "Al (@a:example.org)");
    }
    try w.joined("{\"timeline\":{\"events\":[" ++ comptime (member("b", "join", "Al (@a:example.org)") ++ "," ++ member("c", "join", "\\u200b ")) ++ "]}}");
    try w.expectMember("@a:example.org", "Al");
    try w.expectMember("@b:example.org", "Al (@a:example.org) (@b:example.org)");
    try w.expectMember("@c:example.org", "@c:example.org");
    try testing.expectEqual(null, try w.room().stateContent(w.arena.allocator(), "m.room.member", "@a:example.org"));
}

test "an encrypted room stays encrypted" {
    var w: World = try .init();
    defer w.deinit();
    try w.joined("{}");
    try testing.expectEqual(null, w.room().encryption);
    try w.joined("{\"state\":{\"events\":[" ++ comptime stateOf("m.room.encryption", "{\"algorithm\":\"m.megolm.v1.aes-sha2\"}") ++ "]}}");
    for ([_][]const u8{
        "{\"state\":{\"events\":[" ++ comptime stateOf("m.room.encryption", "{}") ++ "]}}",
        "{\"state\":{\"events\":[" ++ comptime stateOf("m.room.encryption", "{\"algorithm\":\"\"}") ++ "]}}",
    }) |text| {
        try w.joined(text);
        try testing.expectEqualStrings("m.megolm.v1.aes-sha2", w.room().encryption.?);
    }
    _ = try w.feed("{\"next_batch\":\"n\",\"rooms\":{\"leave\":{\"" ++ room_id ++ "\":{}}}}");
    _ = try w.feed("{\"next_batch\":\"n\",\"rooms\":{\"invite\":{\"" ++ room_id ++ "\":{\"invite_state\":{\"events\":[]}}}}}");
    try w.joined("{}");
    try testing.expectEqualStrings("m.megolm.v1.aes-sha2", w.room().encryption.?);

    // An algorithm nobody named is still encryption; an invitation proves none.
    var other: World = try .init();
    defer other.deinit();
    _ = try other.feed("{\"next_batch\":\"n\",\"rooms\":{\"invite\":{\"" ++ room_id ++ "\":{\"invite_state\":{\"events\":[" ++ comptime stateOf("m.room.encryption", "{\"algorithm\":\"x\"}") ++ "]}}}}}");
    try testing.expectEqual(null, other.room().encryption);
    try other.joined("{\"state\":{\"events\":[" ++ comptime stateOf("m.room.encryption", "{\"algorithm\":1}") ++ "]}}");
    try testing.expectEqualStrings("", other.room().encryption.?);
}

test "counts are what the last response says, a missing one is 0" {
    var w: World = try .init();
    defer w.deinit();
    try w.joined("{\"unread_notifications\":{\"highlight_count\":2,\"notification_count\":3}}");
    try testing.expectEqual(2, w.room().highlights);
    try testing.expectEqual(3, w.room().notifications);
    try w.joined("{\"unread_notifications\":{\"notification_count\":4}}");
    try testing.expectEqual(0, w.room().highlights);
    try testing.expectEqual(4, w.room().notifications);
    try w.joined("{\"unread_notifications\":{\"highlight_count\":5}}");
    try testing.expectEqual(5, w.room().highlights);
    try testing.expectEqual(0, w.room().notifications);
    // No object at all: nothing is unread.
    try w.joined("{}");
    try testing.expectEqual(0, w.room().highlights);
    try testing.expectEqual(0, w.room().notifications);
    w.rooms.forget("!other:example.org");
    w.rooms.forget(room_id);
    try testing.expectEqual(null, w.rooms.get(room_id));
}

test "an invitation's state does not survive the join" {
    var w: World = try .init();
    defer w.deinit();
    _ = try w.feed("{\"next_batch\":\"n\",\"rooms\":{\"invite\":{\"" ++ room_id ++ "\":{\"invite_state\":{\"events\":[" ++ comptime (stateOf("m.room.name", "{\"name\":\"Bank\"}") ++ "," ++ stateOf("m.room.topic", "{}") ++ "," ++ member("a", "join", "Al")) ++ "]}}}}}");
    try w.expectName("Bank");
    try w.joined("{}");
    try w.expectName("Empty room");
    try testing.expectEqual(0, w.room().members.count());
    try testing.expectEqual(null, try w.room().stateContent(w.arena.allocator(), "m.room.topic", ""));
    // A left room keeps what it had.
    try w.joined("{\"state\":{\"events\":[" ++ comptime stateOf("m.room.name", "{\"name\":\"N\"}") ++ "]}}");
    _ = try w.feed("{\"next_batch\":\"n\",\"rooms\":{\"leave\":{\"" ++ room_id ++ "\":{}}}}");
    try w.expectName("N");
}

test "the way back into history" {
    var w: World = try .init();
    defer w.deinit();
    try w.joined("{\"timeline\":{\"prev_batch\":\"p1\"}}");
    try w.joined("{\"timeline\":{\"prev_batch\":\"p2\"}}");
    try testing.expectEqualStrings("p1", w.room().prev_batch.?);
    try w.joined("{\"timeline\":{\"prev_batch\":\"p3\",\"limited\":true}}");
    try testing.expectEqualStrings("p3", w.room().prev_batch.?);
}

test "a response that ran out of memory can be applied again" {
    const text = "{\"next_batch\":\"n\",\"rooms\":{\"join\":{\"" ++ room_id ++ "\":{\"summary\":{\"m.heroes\":[\"@a:e\"]},\"timeline\":{\"prev_batch\":\"p\",\"events\":[" ++
        comptime (member("a", "join", "Al") ++ "," ++ member("b", "join", "Al") ++ "," ++ member("a", "join", "Bo") ++ "," ++ stateOf("m.room.name", "{\"name\":\"N\"}") ++ "," ++
            stateOf("m.room.encryption", "{\"algorithm\":\"x\"}")) ++ "]}}},\"invite\":{\"!i:e\":{\"invite_state\":{\"events\":[" ++ stateOf("m.room.name", "{\"name\":\"I\"}") ++ "]}}}}}";
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const response = try sync.parse(a, try matrix_json.parse(a, text, .{}));
    var n: usize = 0;
    while (true) : (n += 1) {
        var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = n });
        var s = rooms.Rooms.init(failing.allocator(), me) catch continue;
        defer s.deinit();
        const complete = if (s.apply(response)) |_| true else |_| false;
        if (!complete) {
            try testing.expectEqual(null, s.next_batch);
            failing.fail_index = std.math.maxInt(usize);
            try s.apply(response);
        }
        const r = s.get(room_id).?;
        try testing.expectEqualStrings("N", r.name.?);
        try testing.expectEqual(2, r.members.count());
        try testing.expectEqual(1, r.names.get("al").?);
        try testing.expectEqual(1, r.names.get("bo").?);
        try testing.expectEqualStrings("n", s.next_batch.?);
        if (complete) break;
    }
    try testing.expect(n > 20);
}

// ── the client ──────────────────────────────────────────────────────────────

/// Answers requests in order, checking each.
const Script = struct {
    steps: []const Step,
    next: usize = 0,
    failure: ?anyerror = null,

    const Step = struct {
        method: http.Method = .get,
        path: []const u8,
        token: ?[]const u8 = null,
        /// The host the request goes to, when it is not the homeserver's.
        host: ?[]const u8 = null,
        status: u16 = 200,
        headers: []const http.Header = &.{},
        answer: []const u8 = "{}",
    };

    fn options(s: *Script) client.Options {
        return .{ .http = .{ .round_tripper = .{ .ctx = s, .round_trip = roundTrip } } };
    }

    fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const s: *Script = @ptrCast(@alignCast(ctx.?));
        s.check(req) catch |err| {
            s.failure = s.failure orelse err;
            return error.Intercepted;
        };
        const step = s.steps[s.next];
        s.next += 1;
        return c.synthetic(.{ .status = step.status, .headers = step.headers, .body = step.answer });
    }

    fn check(s: *Script, req: http.Client.RoundTripRequest) !void {
        if (s.next == s.steps.len) return error.UnexpectedRequest;
        const step = s.steps[s.next];
        try testing.expectEqual(step.method, req.method);
        try testing.expectEqual(http.Url.Scheme.https, req.url.scheme);
        try testing.expectEqualStrings(step.path, req.url.path);
        if (step.host) |h| try testing.expectEqualStrings(h, req.url.host);
        var token: ?[]const u8 = null;
        var json = false;
        for (req.headers) |h| {
            if (std.mem.eql(u8, h.name, "Authorization")) token = h.value;
            if (std.mem.eql(u8, h.name, "Content-Type")) json = std.mem.eql(u8, h.value, "application/json");
        }
        try testing.expectEqual(req.body != null, json);
        if (step.token) |t| {
            try testing.expectEqualStrings("Bearer ", token.?[0..7]);
            try testing.expectEqualStrings(t, token.?[7..]);
        } else try testing.expectEqual(null, token);
    }

    fn done(s: *Script) !void {
        if (s.failure) |err| return err;
        try testing.expectEqual(s.steps.len, s.next);
    }
};

const Rig = struct {
    script: Script,
    c: Client,
    arena: std.heap.ArenaAllocator,
    refusal: Refusal,
    stored: usize,

    fn init(r: *Rig, steps: []const Script.Step, stored: ?client.Session) !void {
        r.script = .{ .steps = steps };
        r.stored = 0;
        r.refusal = undefined;
        var o = r.script.options();
        o.on_tokens = .{ .ctx = r, .store = store };
        r.c = try .init(testing.io, testing.allocator, "https://hs.example.org/base/", o);
        errdefer r.c.deinit();
        if (stored) |s| try r.c.restore(s);
        r.arena = .init(testing.allocator);
    }

    fn store(ctx: ?*anyopaque, _: client.Session) void {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        r.stored += 1;
    }

    fn deinit(r: *Rig) void {
        r.c.deinit();
        r.arena.deinit();
    }

    fn whoami(r: *Rig) !std.json.Value {
        var req = try api.whoami(testing.allocator);
        defer req.deinit(testing.allocator);
        return r.c.call(r.arena.allocator(), &req, &r.refusal);
    }

    fn expectTokens(r: *Rig, access: []const u8, renew: ?[]const u8) !void {
        const s = (try r.c.session()).?;
        defer r.c.freeSession(s);
        try testing.expectEqualStrings(me, s.user_id);
        try testing.expectEqualStrings("DEV", s.device_id);
        try testing.expectEqualStrings(access, s.access_token);
        if (renew) |t| try testing.expectEqualStrings(t, s.refresh_token.?) else try testing.expectEqual(null, s.refresh_token);
    }
};

const base = "/base/_matrix/client/v3/";
const unknown_token = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"x\"}";
const unknown_token_soft = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"x\",\"soft_logout\":true}";
const session: client.Session = .{ .user_id = me, .device_id = "DEV", .access_token = "A1", .refresh_token = "R1" };

test "a request that asks for User-Interactive Authentication" {
    const ask = "{\"flows\":[{\"stages\":[\"m.login.password\"]}],\"params\":{},\"session\":\"s1\"}";
    const path = base ++ "keys/device_signing/upload";
    const steps = [_]Script.Step{
        .{ .method = .post, .path = path, .token = "A1", .status = 401, .answer = ask },
        .{ .method = .post, .path = path, .token = "A1", .status = 401, .answer = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Wrong.\",\"completed\":[]," ++ ask[1..] },
        .{ .method = .post, .path = path, .token = "A1", .status = 401, .answer = "[1]" },
        .{ .method = .post, .path = path, .token = "A1" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    var body = "{}".*;
    var target = "/_matrix/client/v3/keys/device_signing/upload".*;
    const req: api.Request = .{ .method = .post, .target = &target, .body = &body };
    for ([_][]const u8{ "", "M_FORBIDDEN" }) |errcode| {
        try testing.expectError(error.Refused, r.c.call(a, &req, &r.refusal));
        try testing.expectEqual(401, r.refusal.status);
        try testing.expectEqualStrings(errcode, r.refusal.errcode);
        const answer = r.refusal.answer.object;
        try testing.expectEqualStrings("s1", answer.get("session").?.string);
        try testing.expectEqualStrings("m.login.password", answer.get("flows").?.array.items[0].object.get("stages").?.array.items[0].string);
    }
    try testing.expectError(error.Refused, r.c.call(a, &req, &r.refusal));
    try testing.expectEqual(.null, std.meta.activeTag(r.refusal.answer));
    _ = try r.c.call(a, &req, &r.refusal);
    try r.expectTokens("A1", "R1"); // no renewal, no logout
    try r.script.done();
}

test "login, sync, send, logout" {
    const steps = [_]Script.Step{
        .{ .method = .post, .path = base ++ "login", .answer = "{\"user_id\":\"@me:example.org\",\"device_id\":\"DEV\",\"access_token\":\"A1\",\"refresh_token\":\"R1\",\"expires_in_ms\":1}" },
        .{ .path = base ++ "sync", .token = "A1", .answer = "{\"next_batch\":\"n\"}" },
        .{ .method = .put, .path = base ++ "rooms/%21r%3Aexample.org/send/m.room.message/t", .token = "A1", .answer = "{\"event_id\":\"$e\"}" },
        .{ .method = .post, .path = base ++ "logout", .token = "A1" },
    };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    try testing.expectError(error.NotLoggedIn, r.whoami());
    try testing.expectEqual(null, try r.c.session());
    try r.c.login(a, .{ .user = "me", .secret = .{ .password = "pw" } }, &r.refusal);
    try r.expectTokens("A1", "R1");
    try testing.expectEqual(1, r.stored);
    const s = try r.c.syncOnce(a, .{}, &r.refusal);
    try testing.expectEqualStrings("n", s.next_batch);
    const id = try r.c.sendEvent(a, room_id, "m.room.message", "t", .{ .object = .empty }, &r.refusal);
    try testing.expectEqualStrings("$e", id);
    try r.c.logout(a, &r.refusal);
    try testing.expectEqual(null, try r.c.session());
    try r.script.done();
}

test "refused logins" {
    const steps = [_]Script.Step{
        .{ .method = .post, .path = base ++ "login", .status = 403, .answer = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Wrong.\"}" },
        .{ .method = .post, .path = base ++ "login", .status = 502, .answer = "<html>" },
        .{ .method = .post, .path = base ++ "login", .status = 307, .headers = &.{.{ .name = "Location", .value = "https://other.example/" }} },
        .{ .method = .post, .path = base ++ "login", .answer = "{\"user_id\":\"@me:example.org\",\"device_id\":\"DEV\",\"access_token\":\"a b\"}" },
        .{ .method = .post, .path = base ++ "login", .answer = "{\"user_id\":\"me\",\"device_id\":\"DEV\",\"access_token\":\"A\"}" },
        .{ .method = .post, .path = base ++ "login", .answer = "{\"user_id\":\"@me:example.org\",\"device_id\":\"DEV\"}" },
        .{ .method = .post, .path = base ++ "login", .answer = "[]" },
        .{ .method = .post, .path = base ++ "login", .answer = "{" },
    };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const l: api.Login = .{ .user = "me", .secret = .{ .password = "pw" } };
    const a = r.arena.allocator();
    try testing.expectError(error.Refused, r.c.login(a, l, &r.refusal));
    try testing.expect(r.refusal.is("M_FORBIDDEN"));
    try testing.expectEqual(403, r.refusal.status);
    try testing.expectEqualStrings("Wrong.", r.refusal.message);
    try testing.expectError(error.Refused, r.c.login(a, l, &r.refusal));
    try testing.expectEqual(502, r.refusal.status);
    try testing.expectEqualStrings("", r.refusal.errcode);
    try testing.expectError(error.Refused, r.c.login(a, l, &r.refusal));
    try testing.expectEqual(307, r.refusal.status);
    for (0..5) |_| try testing.expectError(error.MalformedAnswer, r.c.login(a, l, &r.refusal));
    try testing.expectEqual(null, try r.c.session());
    try testing.expectEqual(0, r.stored);
    try r.script.done();
}

test "an expired token is renewed once and the request repeated" {
    const steps = [_]Script.Step{
        .{ .path = base ++ "account/whoami", .token = "A1", .status = 401, .answer = unknown_token_soft },
        .{ .method = .post, .path = base ++ "refresh", .answer = "{\"access_token\":\"A2\",\"refresh_token\":\"R2\"}" },
        .{ .path = base ++ "account/whoami", .token = "A2", .answer = "{\"user_id\":\"@me:example.org\"}" },
        // A server may keep the refresh token.
        .{ .path = base ++ "account/whoami", .token = "A2", .status = 401, .answer = unknown_token },
        .{ .method = .post, .path = base ++ "refresh", .answer = "{\"access_token\":\"A3\"}" },
        // The new token does not work either: no second round.
        .{ .path = base ++ "account/whoami", .token = "A3", .status = 401, .answer = unknown_token_soft },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const v = try r.whoami();
    try testing.expectEqualStrings(me, v.object.get("user_id").?.string);
    try r.expectTokens("A2", "R2");
    try testing.expectEqual(1, r.stored);
    try testing.expectError(error.SoftLogout, r.whoami());
    try r.expectTokens("A3", "R2");
    try testing.expectEqual(2, r.stored);
    try r.script.done();
}

test "ways for a session to end" {
    const Case = struct { session: client.Session, steps: []const Script.Step, err: anyerror, kept: bool };
    var no_refresh = session;
    no_refresh.refresh_token = null;
    const first: Script.Step = .{ .path = base ++ "account/whoami", .token = "A1", .status = 401, .answer = unknown_token };
    const first_soft: Script.Step = .{ .path = base ++ "account/whoami", .token = "A1", .status = 401, .answer = unknown_token_soft };
    const renewal: Script.Step = .{ .method = .post, .path = base ++ "refresh", .status = 401 };
    for ([_]Case{
        .{ .session = no_refresh, .steps = &.{first}, .err = error.LoggedOut, .kept = false },
        .{ .session = no_refresh, .steps = &.{first_soft}, .err = error.SoftLogout, .kept = true },
        // The answer to the renewal decides, not the first one.
        .{ .session = session, .steps = &.{ first_soft, with(renewal, 401, unknown_token) }, .err = error.LoggedOut, .kept = false },
        .{ .session = session, .steps = &.{ first, with(renewal, 401, unknown_token_soft) }, .err = error.SoftLogout, .kept = true },
        .{ .session = session, .steps = &.{ first, with(renewal, 403, "{\"errcode\":\"M_FORBIDDEN\"}") }, .err = error.LoggedOut, .kept = false },
        // A limit, a proxy, a server in trouble: that ends nothing.
        .{ .session = session, .steps = &.{ first, with(renewal, 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\"}") }, .err = error.Refused, .kept = true },
        .{ .session = session, .steps = &.{ first, with(renewal, 403, "<html>") }, .err = error.Refused, .kept = true },
        .{ .session = session, .steps = &.{ first, with(renewal, 500, "{\"errcode\":\"M_UNKNOWN\"}") }, .err = error.Refused, .kept = true },
        .{ .session = session, .steps = &.{ first, with(renewal, 503, "") }, .err = error.Refused, .kept = true },
        .{ .session = session, .steps = &.{ first, with(renewal, 200, "{}") }, .err = error.MalformedAnswer, .kept = true },
        .{ .session = session, .steps = &.{ first, with(renewal, 200, "{\"access_token\":\"\"}") }, .err = error.MalformedAnswer, .kept = true },
        .{ .session = session, .steps = &.{with(first, 403, "{\"errcode\":\"M_FORBIDDEN\"}")}, .err = error.Refused, .kept = true },
    }) |case| {
        var r: Rig = undefined;
        try r.init(case.steps, case.session);
        defer r.deinit();
        try testing.expectError(case.err, r.whoami());
        try r.script.done();
        const left = try r.c.session();
        defer if (left) |s| r.c.freeSession(s);
        try testing.expectEqual(case.kept, left != null);
        try testing.expectEqual(0, r.stored);
    }
}

fn with(step: Script.Step, status: u16, answer: []const u8) Script.Step {
    var out = step;
    out.status = status;
    out.answer = answer;
    return out;
}

test "logging out of a session the server does not know" {
    for ([_][]const u8{ unknown_token, unknown_token_soft }) |answer| {
        const steps = [_]Script.Step{.{ .method = .post, .path = base ++ "logout", .token = "A1", .status = 401, .answer = answer }};
        var s = session;
        s.refresh_token = null;
        var r: Rig = undefined;
        try r.init(&steps, s);
        defer r.deinit();
        try r.c.logout(r.arena.allocator(), &r.refusal);
        try testing.expectEqual(null, try r.c.session());
        try r.script.done();
    }
}

test "a request is not repeated as another user" {
    const Switch = struct {
        c: *Client = undefined,
        requests: u32 = 0,

        // While the first request is under way, somebody else logs in.
        fn roundTrip(ctx: ?*anyopaque, h: *http.Client, _: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.requests += 1;
            s.c.restore(.{ .user_id = "@you:example.org", .device_id = "D", .access_token = "B1", .refresh_token = "S1" }) catch return error.Intercepted;
            return h.synthetic(.{ .status = 401, .body = unknown_token });
        }
    };
    var s: Switch = .{};
    var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org", .{ .http = .{ .round_tripper = .{ .ctx = &s, .round_trip = Switch.roundTrip } } });
    defer c.deinit();
    s.c = &c;
    try c.restore(session);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var refusal: Refusal = undefined;
    try testing.expectError(error.LoggedOut, c.sendEvent(arena.allocator(), room_id, "m.x", "t", .{ .object = .empty }, &refusal));
    try testing.expectEqual(1, s.requests);
    const now = (try c.session()).?;
    defer c.freeSession(now);
    try testing.expectEqualStrings("B1", now.access_token);
}

test "a rate limit is waited out" {
    const limited: Script.Step = .{ .path = base ++ "account/whoami", .token = "A1", .status = 429, .answer = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"\",\"retry_after_ms\":1}" };
    var too_long = limited;
    too_long.headers = &.{.{ .name = "Retry-After", .value = "31" }};
    const steps = [_]Script.Step{
        limited,  limited,                                                  limited, .{ .path = base ++ "account/whoami", .token = "A1" },
        limited,  limited,                                                  limited, limited,
        // The header counts, not the field.
        too_long, with(limited, 429, "{\"errcode\":\"M_LIMIT_EXCEEDED\"}"),
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    _ = try r.whoami();
    try testing.expectError(error.Refused, r.whoami());
    try testing.expectEqual(1, r.refusal.retry_after_ms.?);
    try testing.expectError(error.Refused, r.whoami());
    try testing.expectEqual(31_000, r.refusal.retry_after_ms.?);
    try testing.expectError(error.Refused, r.whoami());
    try testing.expectEqual(null, r.refusal.retry_after_ms);
    try r.script.done();
}

test "answers that are not what was asked for" {
    const send_path = base ++ "rooms/%21r%3Aexample.org/send/m.x/t";
    const steps = [_]Script.Step{
        .{ .path = base ++ "sync", .token = "A1" },
        .{ .method = .put, .path = send_path, .token = "A1" },
        .{ .method = .put, .path = send_path, .token = "A1", .answer = "1" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    try testing.expectError(error.MalformedAnswer, r.c.syncOnce(a, .{}, &r.refusal));
    for (0..2) |_| try testing.expectError(error.MalformedAnswer, r.c.sendEvent(a, room_id, "m.x", "t", .{ .object = .empty }, &r.refusal));
    // Not sent: the client would give up before the server answers.
    try testing.expectError(error.WaitTooLong, r.c.syncOnce(a, .{ .timeout_ms = 60_001 }, &r.refusal));
    try r.script.done();
    try testing.expectEqual(90_000, r.c.options.http.total_timeout_ms);
}

test "a homeserver address and a stored session are checked" {
    const gpa = testing.allocator;
    try testing.expectError(error.BadBaseUrl, Client.init(testing.io, gpa, "hs.example.org", .{}));
    try testing.expectError(error.BadBaseUrl, Client.init(testing.io, gpa, "https://hs.example.org/?a", .{}));
    try testing.expectError(error.BadBaseUrl, Client.init(testing.io, gpa, "https://hs.example.org/#a", .{}));
    try testing.expectError(error.InsecureBaseUrl, Client.init(testing.io, gpa, "http://127.0.0.1:8008", .{}));
    var c: Client = try .init(testing.io, gpa, "http://127.0.0.1:8008", .{ .allow_plain_http = true });
    defer c.deinit();
    var bad = session;
    for ([_][]const u8{ "", "a\r\nX: y", "a b", "\x7f" }) |token| {
        bad.access_token = token;
        try testing.expectError(error.InvalidArgument, c.restore(bad));
    }
    bad = session;
    bad.user_id = "me";
    try testing.expectError(error.InvalidArgument, c.restore(bad));
}

test "transaction IDs do not repeat" {
    var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org", .{});
    defer c.deinit();
    var one: [Client.txn_id_length]u8 = undefined;
    var two: [Client.txn_id_length]u8 = undefined;
    const a = c.newTxnId(&one);
    const b = c.newTxnId(&two);
    try testing.expectEqual(Client.txn_id_length, a.len);
    try testing.expectEqualStrings(a[0..17], b[0..17]);
    try testing.expect(!std.mem.eql(u8, a, b));
}

test "several tasks, one renewal" {
    // The server knows only the new token, and renews once.
    const Server = struct {
        renewals: std.atomic.Value(u32) = .init(0),
        wrong: std.atomic.Value(u32) = .init(0),

        fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.endsWith(u8, req.url.path, "/refresh")) {
                if (s.renewals.fetchAdd(1, .monotonic) != 0) _ = s.wrong.fetchAdd(1, .monotonic);
                return c.synthetic(.{ .body = "{\"access_token\":\"A2\",\"refresh_token\":\"R2\"}" });
            }
            for (req.headers) |h| if (std.mem.eql(u8, h.value, "Bearer A2")) return c.synthetic(.{ .body = "{}" });
            return c.synthetic(.{ .status = 401, .body = unknown_token });
        }

        fn task(c: *Client, wrong: *std.atomic.Value(u32)) void {
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            var refusal: Refusal = undefined;
            for (0..20) |_| {
                var req = api.whoami(testing.allocator) catch return;
                defer req.deinit(testing.allocator);
                _ = c.call(arena.allocator(), &req, &refusal) catch {
                    _ = wrong.fetchAdd(1, .monotonic);
                };
            }
        }
    };
    var server: Server = .{};
    var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org", .{ .http = .{ .round_tripper = .{ .ctx = &server, .round_trip = Server.roundTrip } } });
    defer c.deinit();
    try c.restore(session);
    var group: std.Io.Group = .init;
    for (0..4) |_| group.async(testing.io, Server.task, .{ &c, &server.wrong });
    try group.await(testing.io);
    try testing.expectEqual(0, server.wrong.load(.monotonic));
    try testing.expectEqual(1, server.renewals.load(.monotonic));
}

// ── discovery ───────────────────────────────────────────────────────────────

test "the published address of a homeserver" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectEqualStrings("https://m.example.org/x", try client.wellKnownBase(a, "{\"m.homeserver\":{\"base_url\":\"https://m.example.org/x/\"}}"));
    for ([_][]const u8{
        "",                                                           "[]",
        "{}",                                                         "{\"m.homeserver\":1}",
        "{\"m.homeserver\":{}}",                                      "{\"m.homeserver\":{\"base_url\":\"m.example.org\"}}",
        "{\"m.homeserver\":{\"base_url\":\"http://m.example.org\"}}", "{\"m.homeserver\":{\"base_url\":\"https://m.example.org?a\"}}",
    }) |bad| try testing.expectError(error.BadWellKnown, client.wellKnownBase(a, bad));

    const well_known = "/.well-known/matrix/client";
    const steps = [_]Script.Step{
        .{ .path = well_known, .answer = "{\"m.homeserver\":{\"base_url\":\"https://m.example.org\"}}" },
        .{ .path = well_known, .status = 404 },
        .{ .path = well_known, .status = 500 },
    };
    var script: Script = .{ .steps = &steps };
    var h: http.Client = .init(testing.io, testing.allocator, script.options().http);
    defer h.deinit();
    try testing.expectEqualStrings("https://m.example.org", try client.discover(&h, a, "example.org:8448"));
    try testing.expectEqualStrings("https://example.org:8448", try client.discover(&h, a, "example.org:8448"));
    try testing.expectError(error.BadWellKnown, client.discover(&h, a, "example.org"));
    try testing.expectError(error.InvalidServerName, client.discover(&h, a, "example.org/x"));
    try script.done();
}

// ── media ───────────────────────────────────────────────────────────────────

const media_base = "/base/_matrix/client/v1/media/";

fn location(comptime url: []const u8) []const http.Header {
    return &.{.{ .name = "Location", .value = url }};
}

test "a download is streamed, and what it says about itself is read" {
    const steps = [_]Script.Step{.{
        .path = media_base ++ "download/example.org/AbC-_9",
        .token = "A1",
        .headers = &.{
            .{ .name = "Content-Type", .value = "Image/PNG; charset=binary" },
            .{ .name = "Content-Disposition", .value = "inline; filename=\"../cat.png\"" },
        },
        .answer = "12345",
    }};
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const got = try r.c.download(r.arena.allocator(), "mxc://example.org/AbC-_9", .{}, &out.writer, 100, &r.refusal);
    try testing.expectEqualStrings("12345", out.written());
    try testing.expectEqual(5, got.size);
    try testing.expectEqualStrings("image/png", got.content_type);
    try testing.expectEqual(media.Disposition.@"inline", got.disposition);
    // The directory in front of the name is cut off.
    try testing.expectEqualStrings("cat.png", got.file_name.?);
    try testing.expect(got.showable());
    try r.script.done();
}

test "a download longer than the limit is refused, one that fits exactly is not" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .answer = "12345" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .answer = "12345" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .answer = "" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.TooLarge, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 4, &r.refusal));
    // The length said so before a byte was read.
    try testing.expectEqual(0, out.written().len);
    const got = try r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 5, &r.refusal);
    try testing.expectEqual(5, got.size);
    // No header: octet-stream, an attachment, no name; nothing to show.
    const none = try r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 0, &r.refusal);
    try testing.expectEqual(0, none.size);
    try testing.expectEqualStrings("application/octet-stream", none.content_type);
    try testing.expectEqual(media.Disposition.attachment, none.disposition);
    try testing.expectEqual(null, none.file_name);
    try testing.expect(!none.showable());
    try r.script.done();
}

test "a download the server refuses" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 504, .answer = "{\"errcode\":\"M_NOT_YET_UPLOADED\",\"error\":\"wait\"}" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 404, .answer = "<html>" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 301, .headers = location("https://cdn.example.org/x") },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.Refused, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try testing.expectEqual(504, r.refusal.status);
    try testing.expect(r.refusal.is("M_NOT_YET_UPLOADED"));
    try testing.expectError(error.Refused, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try testing.expectEqual(404, r.refusal.status);
    try testing.expectEqualStrings("", r.refusal.errcode);
    // Only 307 and 308 are redirects of the specification.
    try testing.expectError(error.Refused, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try testing.expectEqual(301, r.refusal.status);
    try testing.expectEqual(0, out.written().len);
    try r.script.done();
}

test "a fourth redirect is one too many; a same-origin one keeps the token" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("/base/other") },
        .{ .path = "/base/other", .token = "A1", .status = 308, .headers = location("https://cdn.example.org/blob?x=1") },
        .{ .path = "/blob", .host = "cdn.example.org", .status = 307, .headers = location("/again") },
        .{ .path = "/again", .host = "cdn.example.org", .status = 308, .headers = location("https://hs.example.org/last") },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.TooManyRedirects, r.c.download(r.arena.allocator(), "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try r.script.done();
}

test "a download redirected three times arrives; the token does not follow it away, nor back" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("https://cdn.example.org/1") },
        .{ .path = "/1", .host = "cdn.example.org", .status = 307, .headers = location("/2") },
        .{ .path = "/2", .host = "cdn.example.org", .status = 308, .headers = location("https://hs.example.org/3") },
        .{ .path = "/3", .host = "hs.example.org", .answer = "blob", .headers = &.{.{ .name = "Content-Type", .value = "text/plain" }} },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const got = try r.c.download(r.arena.allocator(), "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal);
    try testing.expectEqualStrings("blob", out.written());
    try testing.expectEqualStrings("text/plain", got.content_type);
    try r.script.done();
}

test "redirects the specification does not allow" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307 },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("http://cdn.example.org/clear") },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("ftp://cdn.example.org/x") },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.BadRedirect, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try testing.expectError(error.RedirectRefused, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    // Another scheme is no path on the homeserver.
    try testing.expectError(error.BadRedirect, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try r.script.done();
}

test "an expired token is renewed for a download too" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 401, .answer = unknown_token },
        .{ .method = .post, .path = base ++ "refresh", .answer = "{\"access_token\":\"A2\",\"refresh_token\":\"R2\"}" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A2", .answer = "x" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const got = try r.c.download(r.arena.allocator(), "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal);
    try testing.expectEqual(1, got.size);
    try r.script.done();
}

test "a thumbnail is streamed like a download" {
    const steps = [_]Script.Step{.{
        .path = media_base ++ "thumbnail/example.org/a",
        .token = "A1",
        .headers = &.{ .{ .name = "Content-Type", .value = "image/jpeg" }, .{ .name = "Content-Disposition", .value = "inline; filename=\"thumbnail.jpg\"" } },
        .answer = "jpg",
    }};
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const got = try r.c.thumbnail(r.arena.allocator(), "mxc://example.org/a", .{ .width = 32, .height = 32, .method = .crop }, &out.writer, 10, &r.refusal);
    try testing.expectEqualStrings("jpg", out.written());
    try testing.expectEqualStrings("thumbnail.jpg", got.file_name.?);
    try r.script.done();
}

test "what an upload refuses before it sends anything, and the server's limit" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "config", .token = "A1", .answer = "{\"m.upload.size\":50000000}" },
        .{ .path = media_base ++ "config", .token = "A1", .answer = "{}" },
        .{ .path = media_base ++ "config", .token = "A1", .answer = "{\"m.upload.size\":-1}" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    var src: std.Io.Reader = .fixed("abc");
    for ([_][]const u8{ "", "image", "image/png\r\nX: y", "/", "text/plain;\r\nX-Evil: 1" }) |bad| {
        try testing.expectError(error.InvalidArgument, r.c.upload(a, null, bad, &src, 3, &r.refusal));
    }
    try testing.expectError(error.InvalidArgument, r.c.upload(a, "\xff", "image/png", &src, 3, &r.refusal));
    try testing.expectEqual(50_000_000, (try r.c.uploadLimit(a, &r.refusal)).?);
    try testing.expectEqual(null, try r.c.uploadLimit(a, &r.refusal));
    try testing.expectEqual(null, try r.c.uploadLimit(a, &r.refusal));
    try r.script.done();
}

test "a refusal from a host that never got the token says nothing about the token" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("https://cdn.example.org/1") },
        .{ .path = "/1", .host = "cdn.example.org", .status = 401, .answer = unknown_token },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("https://cdn.example.org/2") },
        .{ .path = "/2", .host = "cdn.example.org", .status = 429, .headers = &.{.{ .name = "Retry-After", .value = "1" }}, .answer = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"retry_after_ms\":1}" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    // No /refresh request is in the script: one would fail it.
    try testing.expectError(error.Refused, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try testing.expectEqual(401, r.refusal.status);
    try testing.expect(r.refusal.is("M_UNKNOWN_TOKEN"));
    try r.expectTokens("A1", "R1");
    // Nor does it decide how long this task sleeps: one request, no retry.
    try testing.expectError(error.Refused, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal));
    try testing.expectEqual(429, r.refusal.status);
    try testing.expectEqual(0, out.written().len);
    try r.script.done();
}

test "the homeserver's own refusal, also after a redirect on its origin, still renews the token" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("/base/other") },
        .{ .path = "/base/other", .token = "A1", .status = 401, .answer = unknown_token },
        .{ .method = .post, .path = base ++ "refresh", .answer = "{\"access_token\":\"A2\",\"refresh_token\":\"R2\"}" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A2", .status = 307, .headers = location("/base/other") },
        .{ .path = "/base/other", .token = "A2", .answer = "ok" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    _ = try r.c.download(r.arena.allocator(), "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal);
    try testing.expectEqualStrings("ok", out.written());
    try r.script.done();
}

const long_tail: [4000]u8 = @splat('q');

test "a redirect target of several kilobytes is followed" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("https://cdn.example.org/" ++ long_tail) },
        .{ .path = "/" ++ long_tail, .host = "cdn.example.org", .answer = "far" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    _ = try r.c.download(r.arena.allocator(), "mxc://example.org/a", .{}, &out.writer, 100, &r.refusal);
    try testing.expectEqualStrings("far", out.written());
    try r.script.done();
}

// ── what the mutation audit asked for ───────────────────────────────────────

test "an answer that runs out of memory half way is not read as a plainer refusal" {
    const body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\",\"soft_logout\":true,\"retry_after_ms\":5}";
    var seen_oom = false;
    var i: usize = 0;
    while (i < 40) : (i += 1) {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
        var arena: std.heap.ArenaAllocator = .init(failing.allocator());
        defer arena.deinit();
        if (Refusal.parse(arena.allocator(), 403, null, body)) |r| {
            try testing.expectEqualStrings("M_FORBIDDEN", r.errcode);
            try testing.expectEqualStrings("no", r.message);
            try testing.expect(r.soft_logout);
            try testing.expectEqual(5, r.retry_after_ms.?);
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            seen_oom = true;
        }
    }
    try testing.expect(seen_oom);
}

test "a request without a session that is told its token is unknown renews nothing" {
    const steps = [_]Script.Step{.{ .path = "/base/_matrix/client/versions", .status = 401, .answer = unknown_token }};
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    var req = try api.versions(testing.allocator);
    defer req.deinit(testing.allocator);
    try testing.expectError(error.Refused, r.c.call(r.arena.allocator(), &req, &r.refusal));
    try r.expectTokens("A1", "R1");
    try r.script.done();
}

test "the longest wait a client accepts is accepted, one more is not" {
    const steps = [_]Script.Step{
        .{ .path = base ++ "sync", .token = "A1", .answer = "{\"next_batch\":\"x\"}" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .answer = "x" },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    const max = r.c.options.max_wait_ms;
    try testing.expectError(error.WaitTooLong, r.c.syncOnce(a, .{ .timeout_ms = max + 1 }, &r.refusal));
    _ = try r.c.syncOnce(a, .{ .timeout_ms = max }, &r.refusal);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try testing.expectError(error.WaitTooLong, r.c.download(a, "mxc://example.org/a", .{ .timeout_ms = max + 1 }, &out.writer, 10, &r.refusal));
    _ = try r.c.download(a, "mxc://example.org/a", .{ .timeout_ms = max }, &out.writer, 10, &r.refusal);
    try r.script.done();
}

test "the server's limit must be an object, and a well-known that is not 200 is no answer" {
    const steps = [_]Script.Step{.{ .path = media_base ++ "config", .token = "A1", .answer = "[]" }};
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    try testing.expectError(error.MalformedAnswer, r.c.uploadLimit(r.arena.allocator(), &r.refusal));
    try r.script.done();

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const wk = [_]Script.Step{.{ .path = "/.well-known/matrix/client", .status = 500, .answer = "{\"m.homeserver\":{\"base_url\":\"https://m.example.org\"}}" }};
    var script: Script = .{ .steps = &wk };
    var h: http.Client = .init(testing.io, testing.allocator, script.options().http);
    defer h.deinit();
    try testing.expectError(error.BadWellKnown, client.discover(&h, arena.allocator(), "example.org"));
    try script.done();
}

test "a relative Location is followed, text with a colon before the first slash is not" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("other/x:y") },
        .{ .path = media_base ++ "download/example.org/other/x:y", .token = "A1", .answer = "ok" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("1a:b") },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location(":x") },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    _ = try r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 10, &r.refusal);
    try testing.expectEqualStrings("ok", out.written());
    try testing.expectError(error.BadRedirect, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 10, &r.refusal));
    try testing.expectError(error.BadRedirect, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 10, &r.refusal));
    try r.script.done();
}

test "another port is another origin, and a clear-text hop from https is refused even where plain http is allowed" {
    const steps = [_]Script.Step{
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("https://hs.example.org:8448/p") },
        .{ .path = "/p", .host = "hs.example.org", .answer = "ok" },
        .{ .path = media_base ++ "download/example.org/a", .token = "A1", .status = 307, .headers = location("https://cdn.example.org/1") },
        .{ .path = "/1", .host = "cdn.example.org", .status = 307, .headers = location("http://cdn.example.org/2") },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    r.c.options.allow_plain_http = true;
    const a = r.arena.allocator();
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    _ = try r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 10, &r.refusal);
    try testing.expectError(error.RedirectRefused, r.c.download(a, "mxc://example.org/a", .{}, &out.writer, 10, &r.refusal));
    try r.script.done();
}

test "logout: a login that lands between reading the epoch and the request is not logged out" {
    // The gap has no hook of its own: the mutex's wake-up in `unlock` is the
    // one call into `Io` there. A task holds the lock so that logout's first
    // `lock` waits (state `contended`); its `unlock` then wakes, and that wake
    // is where the other login comes in.
    const Wake = struct {
        var orig: *const fn (?*anyopaque, *const u32, u32) void = undefined;
        var watched: ?*const u32 = null;
        var wakes: u32 = 0;
        var target: *Client = undefined;

        fn wake(ud: ?*anyopaque, ptr: *const u32, n: u32) void {
            orig(ud, ptr, n);
            if (watched != ptr) return;
            wakes += 1;
            if (wakes == 2) target.restore(.{ .user_id = "@you:example.org", .device_id = "D", .access_token = "B1", .refresh_token = "S1" }) catch {};
        }

        fn logout(c: *Client, out: *?anyerror) void {
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            var refusal: Refusal = undefined;
            out.* = null;
            c.logout(arena.allocator(), &refusal) catch |err| {
                out.* = err;
            };
        }
    };
    var vt = testing.io.vtable.*;
    Wake.orig = vt.futexWake;
    vt.futexWake = Wake.wake;
    const io: std.Io = .{ .userdata = testing.io.userdata, .vtable = &vt };

    var script: Script = .{ .steps = &.{} };
    var c: Client = try .init(io, testing.allocator, "https://hs.example.org/base/", script.options());
    defer c.deinit();
    try c.restore(session);
    Wake.target = &c;
    Wake.wakes = 0;
    Wake.watched = @ptrCast(&c.lock.state.raw);
    defer Wake.watched = null;

    var result: ?anyerror = error.NotRun;
    c.lock.lockUncancelable(io);
    var group: std.Io.Group = .init;
    group.concurrent(io, Wake.logout, .{ &c, &result }) catch {
        c.lock.unlock(io);
        return error.SkipZigTest;
    };
    var waited: usize = 0;
    while (c.lock.state.load(.acquire) != .contended and waited < 5000) : (waited += 1) try std.Io.sleep(io, .fromMilliseconds(1), .awake);
    c.lock.unlock(io);
    try group.await(io);
    try testing.expectEqual(2, Wake.wakes);

    // Nothing was sent as the new user, and the new session stays.
    try testing.expectEqual(null, result);
    try script.done();
    const left = (try c.session()).?;
    defer c.freeSession(left);
    try testing.expectEqualStrings("B1", left.access_token);
}

test "a rate limit's wait is taken up to the limit, and only for a 429" {
    const body = "{\"errcode\":\"M_LIMIT_EXCEEDED\",\"error\":\"\",\"retry_after_ms\":1}";
    const path = base ++ "account/whoami";
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var refusal: Refusal = undefined;
    var req = try api.whoami(testing.allocator);
    defer req.deinit(testing.allocator);

    // A wait of exactly `max_retry_wait_ms` is waited out.
    {
        const steps = [_]Script.Step{
            .{ .path = path, .token = "A1", .status = 429, .answer = body },
            .{ .path = path, .token = "A1" },
        };
        var script: Script = .{ .steps = &steps };
        var o = script.options();
        o.max_retry_wait_ms = 1;
        var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org/base/", o);
        defer c.deinit();
        try c.restore(session);
        _ = try c.call(arena.allocator(), &req, &refusal);
        try script.done();
    }
    // The same field on another status is not a rate limit: one request.
    {
        const steps = [_]Script.Step{.{ .path = path, .token = "A1", .status = 503, .answer = body }};
        var script: Script = .{ .steps = &steps };
        var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org/base/", script.options());
        defer c.deinit();
        try c.restore(session);
        try testing.expectError(error.Refused, c.call(arena.allocator(), &req, &refusal));
        try testing.expectEqual(503, refusal.status);
        try script.done();
    }
}

test "only a 200 is an answer" {
    for ([_]u16{ 201, 204, 299 }) |status| {
        const steps = [_]Script.Step{.{ .path = base ++ "account/whoami", .token = "A1", .status = status, .answer = "{\"user_id\":\"@me:example.org\"}" }};
        var r: Rig = undefined;
        try r.init(&steps, session);
        defer r.deinit();
        try testing.expectError(error.Refused, r.whoami());
        try testing.expectEqual(status, r.refusal.status);
        try r.script.done();
    }
}

test "an answer that repeats a key is read with the last value" {
    const steps = [_]Script.Step{.{ .method = .put, .path = base ++ "rooms/%21r%3Aexample.org/send/m.x/t", .token = "A1", .answer = "{\"event_id\":\"$a\",\"event_id\":\"$b\"}" }};
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const id = try r.c.sendEvent(r.arena.allocator(), room_id, "m.x", "t", .{ .object = .empty }, &r.refusal);
    try testing.expectEqualStrings("$b", id);
    try r.script.done();
}

test "an answer with an object over max_object_members is refused before the parse" {
    var wide: std.ArrayList(u8) = .empty;
    defer wide.deinit(testing.allocator);
    try wide.appendSlice(testing.allocator, "{\"event_id\":\"$a\"");
    // One past the floor of the work budget: only raising the cap lets it in.
    for (0..20_000) |i| try wide.print(testing.allocator, ",\"k{d}\":0", .{i});
    try wide.append(testing.allocator, '}');
    const step: Script.Step = .{ .method = .put, .path = base ++ "rooms/%21r%3Aexample.org/send/m.x/t", .token = "A1", .answer = wide.items };
    for ([_]usize{ 20_000, 20_001 }) |cap| {
        var r: Rig = undefined;
        try r.init(&.{step}, session);
        defer r.deinit();
        r.c.options.max_object_members = cap;
        const got = r.c.sendEvent(r.arena.allocator(), room_id, "m.x", "t", .{ .object = .empty }, &r.refusal);
        if (cap == 20_000) try testing.expectError(error.TooManyMembers, got) else try testing.expectEqualStrings("$a", try got);
        try r.script.done();
    }
}

test "who invited the user is known until they join or are gone" {
    var known: rooms.Rooms = try .init(testing.allocator, "@me:e");
    defer known.deinit();
    const invite = "{\"type\":\"m.room.member\",\"state_key\":\"@me:e\",\"sender\":\"@a:e\",\"content\":{\"membership\":\"invite\"}}";
    const Case = struct { events: []const u8, kind: []const u8 = "invite", inviter: ?[]const u8 = null };
    for ([_]Case{
        .{ .events = invite, .inviter = "@a:e" },
        // Another invitation, by somebody else, and one that says nothing.
        .{ .events = "{\"type\":\"m.room.member\",\"state_key\":\"@me:e\",\"sender\":\"@b:e\",\"content\":{\"membership\":\"invite\"}}", .inviter = "@b:e" },
        .{ .events = "" },
        // Another member, another event, no invitation, no sender, or one that is nobody.
        .{ .events = "{\"type\":\"m.room.member\",\"state_key\":\"@c:e\",\"sender\":\"@a:e\",\"content\":{\"membership\":\"invite\"}}" },
        .{ .events = "{\"type\":\"m.room.members\",\"state_key\":\"@me:e\",\"sender\":\"@a:e\",\"content\":{\"membership\":\"invite\"}}" },
        .{ .events = "{\"type\":\"m.room.member\",\"state_key\":\"@me:e\",\"sender\":\"@a:e\",\"content\":{\"membership\":\"leave\"}}" },
        .{ .events = "{\"type\":\"m.room.member\",\"state_key\":\"@me:e\",\"content\":{\"membership\":\"invite\"}}" },
        .{ .events = "{\"type\":\"m.room.member\",\"state_key\":\"@me:e\",\"sender\":\"a\",\"content\":{\"membership\":\"invite\"}}" },
        .{ .events = invite, .inviter = "@a:e" },
        .{ .events = invite, .kind = "knock" },
        .{ .events = invite, .inviter = "@a:e" },
        .{ .events = invite, .kind = "join" },
        .{ .events = invite, .inviter = "@a:e" },
        .{ .events = invite, .kind = "leave" },
    }) |case| {
        var arena: std.heap.ArenaAllocator = .init(testing.allocator);
        defer arena.deinit();
        const a = arena.allocator();
        const preview = std.mem.eql(u8, case.kind, "invite") or std.mem.eql(u8, case.kind, "knock");
        const inner = if (preview) try a.print("{s}_state", .{case.kind}) else "state";
        const text = try a.print("{{\"next_batch\":\"n\",\"rooms\":{{\"{s}\":{{\"!r:e\":{{\"{s}\":{{\"events\":[{s}]}}}}}}}}}}", .{ case.kind, inner, case.events });
        try known.apply(try sync.parse(a, try matrix_json.parse(a, text, .{})));
        const got = known.get("!r:e").?.inviter;
        try testing.expectEqual(case.inviter == null, got == null);
        if (case.inviter) |want| try testing.expectEqualStrings(want, got.?);
    }
}
