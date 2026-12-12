// SPDX-License-Identifier: MIT

//! A bot that logs in, joins the rooms it is invited to and answers "ping".
//! The homeserver is a script in this process, so it runs without a network;
//! `allow_plain_http` and an address are all that a real one would change.
//! Built against the PUBLISHED modules only.

const std = @import("std");
const http = @import("http");
const matrix_client = @import("matrix-client");
const api = matrix_client.api;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var gpa_state: std.heap.DebugAllocator(.{}) = .init;
    defer if (gpa_state.deinit() == .leak) @panic("leak");
    const gpa = gpa_state.allocator();
    var buf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buf);
    const out = &stdout.interface;

    var homeserver: Homeserver = .{};
    var client: matrix_client.Client = try .init(io, gpa, "https://hs.example.org", .{
        .http = .{ .round_tripper = .{ .ctx = &homeserver, .round_trip = Homeserver.answer } },
    });
    defer client.deinit();

    var refusal: matrix_client.Refusal = undefined;
    {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        for ([_][]const u8{ "wrong", "secret" }) |password| {
            client.login(arena.allocator(), .{ .user = "bot", .secret = .{ .password = password } }, &refusal) catch |err| switch (err) {
                error.Refused => try out.print("login refused: {s} ({s})\n", .{ refusal.errcode, refusal.message }),
                else => return err,
            };
        }
    }
    const session = (try client.session()).?;
    defer client.freeSession(session);
    try out.print("logged in as {s}, device {s}\n", .{ session.user_id, session.device_id });

    var rooms: matrix_client.Rooms = try .init(gpa, session.user_id);
    defer rooms.deinit();
    // A real bot never stops.
    for (0..2) |_| {
        // Everything of one response lives in here.
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const news = try client.syncOnce(arena, .{ .since = rooms.next_batch }, &refusal);
        try rooms.apply(news);

        for (news.invited) |invitation| {
            var req = try api.join(gpa, invitation.room_id, &.{});
            defer req.deinit(gpa);
            _ = try client.call(arena, &req, &refusal);
            try out.print("joined {s}\n", .{invitation.room_id});
        }
        for (news.joined) |update| {
            const room = rooms.get(update.room_id).?;
            for (update.timeline.events) |event| {
                if (!std.mem.eql(u8, event.kind, "m.room.message")) continue;
                const sender = event.sender orelse continue;
                if (std.mem.eql(u8, sender, session.user_id)) continue;
                const body = event.text("body") orelse continue;
                try out.writeByte('[');
                try room.writeName(out, session.user_id);
                try out.writeAll("] ");
                try room.writeMemberName(out, sender);
                try out.print(": {s}\n", .{body});
                // This module cannot encrypt, and clear text has no place there.
                if (room.encryption != null or !std.mem.eql(u8, body, "ping")) continue;
                var content: std.json.Value = .{ .object = .empty };
                try content.object.put(arena, "msgtype", .{ .string = "m.notice" });
                try content.object.put(arena, "body", .{ .string = "pong" });
                var txn: [matrix_client.Client.txn_id_length]u8 = undefined;
                const id = try client.sendEvent(arena, update.room_id, "m.room.message", client.newTxnId(&txn), content, &refusal);
                try out.print("answered with {s}\n", .{id});
            }
        }
    }
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    try client.logout(arena.allocator(), &refusal);
    try out.print("logged out, position {s}\n", .{rooms.next_batch.?});
    try out.flush();
}

const Homeserver = struct {
    syncs: u32 = 0,

    fn answer(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const hs: *Homeserver = @ptrCast(@alignCast(ctx.?));
        const path = req.url.path;
        if (std.mem.endsWith(u8, path, "/login")) {
            if (std.mem.find(u8, req.body.?, "\"secret\"") == null)
                return c.synthetic(.{ .status = 403, .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"Wrong password.\"}" });
            return c.synthetic(.{ .body = "{\"user_id\":\"@bot:example.org\",\"device_id\":\"BOT\",\"access_token\":\"token\"}" });
        }
        if (std.mem.endsWith(u8, path, "/sync")) {
            hs.syncs += 1;
            return c.synthetic(.{ .body = if (hs.syncs == 1) invitation else conversation });
        }
        if (std.mem.find(u8, path, "/send/") != null) return c.synthetic(.{ .body = "{\"event_id\":\"$pong\"}" });
        return c.synthetic(.{ .body = "{}" });
    }

    const invitation =
        \\{"next_batch":"s1","rooms":{"invite":{"!room:example.org":{"invite_state":{"events":[]}}}}}
    ;
    const conversation =
        \\{"next_batch":"s2","rooms":{"join":{"!room:example.org":{
        \\ "state_after":{"events":[
        \\  {"type":"m.room.member","state_key":"@bot:example.org","sender":"@bot:example.org","content":{"membership":"join"}},
        \\  {"type":"m.room.member","state_key":"@al:example.org","sender":"@al:example.org","content":{"membership":"join","displayname":"Al"}},
        \\  {"type":"m.room.member","state_key":"@al:evil.example","sender":"@al:evil.example","content":{"membership":"join","displayname":"Al"}}]},
        \\ "timeline":{"events":[
        \\  {"type":"m.room.message","event_id":"$1","sender":"@al:example.org","content":{"msgtype":"m.text","body":"hello"}},
        \\  {"type":"m.room.message","event_id":"$2","sender":"@al:example.org","content":{"msgtype":"m.text","body":"ping"}}]}}}}}
    ;
};
