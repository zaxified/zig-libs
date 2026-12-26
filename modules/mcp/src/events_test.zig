// SPDX-License-Identifier: MIT
//! Tests of `events.zig`, through `Server.handleMessage*` wherever a client
//! can see it. Wire text marked "spec" is copied from ext-events
//! `specification/beta/events/events.mdx` at 537c03d.

const std = @import("std");
const testing = std.testing;
const mcp = @import("root.zig");
const ev = @import("events.zig");
const Events = ev.Events;

const meta_2026 = "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\",\"io.modelcontextprotocol/clientInfo\":{\"name\":\"c\",\"version\":\"1\"},\"io.modelcontextprotocol/clientCapabilities\":{}}";
/// 2026-02-19T15:30:00Z, the time of the spec's example event.
const spec_time = 1_771_515_000_000;

/// A server with events on it, a clock that stands still, and one transport
/// channel per peer.
const Rig = struct {
    gpa: std.mem.Allocator,
    server: mcp.Server,
    events: Events,
    wall: i64 = spec_time,
    steady: i64 = 1_000_000,
    channels: [4]Channel = @splat(.{}),
    ended: u32 = 0,
    problems: [3]u32 = @splat(0),

    /// What a peer's stream took. `room` is what it still takes: a line that
    /// does not fit is refused whole, as a transport's queue does it.
    const Channel = struct {
        out: std.ArrayList(u8) = .empty,
        /// What `took` gave out last.
        given: std.ArrayList(u8) = .empty,
        room: usize = std.math.maxInt(usize),
        closed: bool = false,
        writer: std.Io.Writer = undefined,
        rig: *Rig = undefined,

        fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const c: *Channel = @alignCast(@fieldParentPtr("writer", w));
            std.debug.assert(splat == 1 or data[data.len - 1].len == 0);
            var n: usize = 0;
            for (data) |d| n += d.len;
            if (n > c.room) return error.WriteFailed;
            c.room -= n;
            for (data) |d| c.out.appendSlice(testing.allocator, d) catch return error.WriteFailed;
            return n;
        }
    };

    fn init(r: *Rig, gpa: std.mem.Allocator, options: ev.Options) !void {
        r.* = .{ .gpa = gpa, .server = .init(gpa, .{ .name = "t", .version = "1" }), .events = undefined };
        var o = options;
        o.clock = .{ .ctx = r, .now = now };
        o.report = report;
        o.report_ctx = r;
        r.events = try .init(gpa, testing.io, o);
        r.events.next_epoch = 0xABC; // cursors a test can name
        r.server.push = true;
        for (&r.channels) |*c| {
            c.rig = r;
            c.writer = .{ .vtable = &.{ .drain = Channel.drain }, .buffer = &.{} };
        }
        try r.events.attach(&r.server);
    }

    fn deinit(r: *Rig) void {
        r.events.deinit();
        r.server.deinit();
        for (&r.channels) |*c| {
            c.out.deinit(testing.allocator);
            c.given.deinit(testing.allocator);
        }
    }

    fn now(ctx: ?*anyopaque, which: ev.Clock.Which) i64 {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        return if (which == .wall) r.wall else r.steady;
    }

    fn report(ctx: ?*anyopaque, _: []const u8, problem: ev.Problem) void {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        r.problems[@backingInt(problem)] += 1;
    }

    fn sink(r: *Rig) mcp.PushSink {
        return .{ .ctx = r, .writerFor = writerFor, .end = end };
    }

    fn writerFor(ctx: ?*anyopaque, peer: u64) ?*std.Io.Writer {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        const c = &r.channels[@intCast(peer)];
        return if (c.closed) null else &c.writer;
    }

    /// What a held response's transport does: the last lines need no room.
    fn end(ctx: ?*anyopaque, peer: u64, last: []const u8) void {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        r.ended += 1;
        const c = &r.channels[@intCast(peer)];
        if (!c.closed) c.out.appendSlice(testing.allocator, last) catch @panic("OOM");
    }

    fn advance(r: *Rig, ms: i64) void {
        r.wall += ms;
        r.steady += ms;
    }

    /// Send a request of `peer`; the answer, and what a stream says before it,
    /// go to the peer's channel. Returns what this one wrote.
    fn send(r: *Rig, peer: u64, auth: ?*const mcp.AuthInfo, id: []const u8, method: []const u8, params: []const u8) ![]const u8 {
        const msg = try testing.allocator.print("{{\"jsonrpc\":\"2.0\",\"id\":{s},\"method\":\"{s}\",\"params\":{{{s}{s}{s}}}}}", .{ id, method, params, if (params.len != 0) "," else "", meta_2026 });
        defer testing.allocator.free(msg);
        const c = &r.channels[@intCast(peer)];
        const before = c.out.items.len;
        try r.server.handleMessageAs(msg, &c.writer, peer, auth);
        return c.out.items[before..];
    }

    fn poll(r: *Rig, params: []const u8) ![]const u8 {
        return r.send(0, null, "1", "events/poll", params);
    }

    fn stream(r: *Rig, params: []const u8) ![]const u8 {
        return r.send(0, null, "1", "events/stream", params);
    }

    fn emit(r: *Rig, name: []const u8, data: []const u8) !usize {
        return r.events.emit(r.sink(), name, .{ .data = data, .time_ms = r.wall });
    }

    /// What the peer's channel took since the last call; valid until the next.
    fn took(r: *Rig, peer: usize) []const u8 {
        const c = &r.channels[peer];
        std.mem.swap(std.ArrayList(u8), &c.out, &c.given);
        c.out.clearRetainingCapacity();
        return c.given.items;
    }
};

const server_info = "\"_meta\":{\"io.modelcontextprotocol/serverInfo\":{\"name\":\"t\",\"version\":\"1\"}}";
const sub_1 = "\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":1}";
const close_1 = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"resultType\":\"complete\",\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":1,\"io.modelcontextprotocol/serverInfo\":{\"name\":\"t\",\"version\":\"1\"}}}}\n";

inline fn pollResult(comptime members: []const u8) []const u8 {
    return "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"resultType\":\"complete\"," ++ members ++ "," ++ server_info ++ "}}\n";
}

inline fn errorLine(comptime inner: []const u8) []const u8 {
    return "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{" ++ inner ++ "}}\n";
}

inline fn notification(comptime what: []const u8, comptime params: []const u8) []const u8 {
    return "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/" ++ what ++ "\",\"params\":{" ++ params ++ "," ++ sub_1 ++ "}}\n";
}

const simple: ev.EventType = .{ .name = "x", .description = "d" };

/// An upstream whose answers a test writes down.
const Script = struct {
    calls: u32 = 0,
    cursor: ?[]const u8 = null,
    cursor_buf: [64]u8 = undefined,
    max_events: usize = 0,
    max_age_ms: ?u64 = null,
    events: []const ev.Event = &.{},
    next: []const u8 = "c0",
    has_more: bool = false,
    truncated: bool = false,
    next_poll_ms: ?u32 = null,
    failure: ?mcp.ProtocolError = null,
    ok: bool = true,

    fn check(ctx: ?*anyopaque, c: *ev.Check) bool {
        const s: *Script = @ptrCast(@alignCast(ctx.?));
        s.calls += 1;
        s.cursor = null;
        if (c.cursor) |x| {
            @memcpy(s.cursor_buf[0..x.len], x);
            s.cursor = s.cursor_buf[0..x.len];
        }
        s.max_events = c.max_events;
        s.max_age_ms = c.max_age_ms;
        if (s.failure) |pe| return c.failWith(pe);
        for (s.events) |e| c.add(e) catch return false;
        c.next = s.next;
        c.has_more = s.has_more;
        c.truncated = s.truncated;
        c.next_poll_ms = s.next_poll_ms;
        return s.ok;
    }
};

/// Refusals and hook calls a test can set and count.
const Gate = struct {
    refuse: ?mcp.ProtocolError = null,
    refuse_subscribe: ?mcp.ProtocolError = null,
    asked: u32 = 0,
    began: u32 = 0,
    over: u32 = 0,
    last_id: u64 = 0,
    principal: [16]u8 = undefined,
    principal_len: usize = 0,
    had_auth: bool = false,

    fn authorize(ctx: ?*anyopaque, sub: *const ev.Subscriber) ?mcp.ProtocolError {
        const g: *Gate = @ptrCast(@alignCast(ctx.?));
        g.asked += 1;
        g.had_auth = sub.auth != null;
        const p = sub.principal orelse "";
        g.principal_len = p.len;
        @memcpy(g.principal[0..p.len], p);
        return g.refuse;
    }
    fn subscribe(ctx: ?*anyopaque, sub: *const ev.Subscriber) ?mcp.ProtocolError {
        const g: *Gate = @ptrCast(@alignCast(ctx.?));
        if (g.refuse_subscribe) |pe| return pe;
        g.began += 1;
        g.last_id = sub.id;
        return null;
    }
    fn unsubscribe(ctx: ?*anyopaque, sub: *const ev.Subscriber) void {
        const g: *Gate = @ptrCast(@alignCast(ctx.?));
        std.debug.assert(sub.auth == null);
        g.over += 1;
    }
    fn hooked(g: *Gate) ev.EventType {
        return .{ .name = "x", .description = "d", .on_subscribe = subscribe, .on_unsubscribe = unsubscribe, .ctx = g };
    }
};

// ── what the spec shows ─────────────────────────────────────────────────────

test "spec: events/list" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    r.server.page_size = 1;
    const input =
        \\{ "type": "object", "properties": {
        \\  "from": { "type": "string", "description": "Glob pattern for sender address" },
        \\  "subject_contains": { "type": "string" },
        \\  "redact_pii": { "type": "boolean", "default": false, "description": "Strip PII from event payloads" } } }
    ;
    const payload =
        \\{ "type": "object", "properties": { "messageId": { "type": "string" }, "receivedAt": { "type": "string", "format": "date-time" } } }
    ;
    try r.events.addType(.{ .name = "email.received", .title = "Email received", .description = "Fires when a new email arrives in the inbox", .push = false, .input_schema = input, .payload_schema = payload });
    try r.events.addType(.{ .name = "incident.created", .description = "Fires when a new PagerDuty incident is created", .meta_json = " { \"a\" : 1 } " });
    try testing.expectEqualStrings(pollResult("\"events\":[{\"name\":\"email.received\",\"title\":\"Email received\",\"description\":\"Fires when a new email arrives in the inbox\",\"delivery\":[\"poll\"]," ++
        "\"inputSchema\":{\"type\":\"object\",\"properties\":{\"from\":{\"type\":\"string\",\"description\":\"Glob pattern for sender address\"},\"subject_contains\":{\"type\":\"string\"},\"redact_pii\":{\"type\":\"boolean\",\"default\":false,\"description\":\"Strip PII from event payloads\"}}}," ++
        "\"payloadSchema\":{\"type\":\"object\",\"properties\":{\"messageId\":{\"type\":\"string\"},\"receivedAt\":{\"type\":\"string\",\"format\":\"date-time\"}}}}],\"nextCursor\":\"ZTox\""), try r.send(0, null, "1", "events/list", ""));
    try testing.expectEqualStrings(pollResult("\"events\":[{\"name\":\"incident.created\",\"description\":\"Fires when a new PagerDuty incident is created\",\"delivery\":[\"poll\",\"push\"],\"inputSchema\":{\"type\":\"object\"},\"payloadSchema\":{\"type\":\"object\"},\"_meta\":{\"a\":1}}]"), try r.send(0, null, "1", "events/list", "\"cursor\":\"ZTox\""));
    // The cursor of another list is not one of this list.
    try testing.expectEqualStrings(errorLine("\"code\":-32602,\"message\":\"Invalid cursor\""), try r.send(0, null, "1", "events/list", "\"cursor\":\"dDox\""));
}

const spec_event: ev.Event = .{
    .id = "evt_001",
    .time_ms = spec_time,
    .data = "{\"messageId\":\"msg_xyz\",\"from\":\"dsp@anthropic.com\",\"subject\":\"MCP spec review\"}",
};

test "spec: events/poll, with the upstream's own cursors" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var s: Script = .{ .next = "historyId_99840" };
    try r.events.addType(.{ .name = "email.received", .description = "d", .check = Script.check, .ctx = &s });
    // null = start from now: a position, and no event even when the check has one.
    s.events = &.{spec_event};
    try testing.expectEqualStrings(pollResult("\"events\":[],\"cursor\":\"historyId_99840\",\"truncated\":false,\"hasMore\":false,\"nextPollMs\":30000"), try r.poll("\"name\":\"email.received\",\"arguments\":{\"from\":\"*@anthropic.com\",\"redact_pii\":true},\"cursor\":null,\"maxAgeMs\":300000,\"maxEvents\":50"));
    try testing.expectEqual(null, s.max_age_ms); // ignored without a cursor
    s.next = "historyId_99842";
    try testing.expectEqualStrings(pollResult("\"events\":[{\"eventId\":\"evt_001\",\"name\":\"email.received\",\"timestamp\":\"2026-02-19T15:30:00Z\",\"data\":{\"messageId\":\"msg_xyz\",\"from\":\"dsp@anthropic.com\",\"subject\":\"MCP spec review\"}}],\"cursor\":\"historyId_99842\",\"truncated\":false,\"hasMore\":false,\"nextPollMs\":30000"), try r.poll("\"name\":\"email.received\",\"cursor\":\"historyId_99840\",\"maxAgeMs\":300000,\"maxEvents\":50"));
    try testing.expectEqualStrings("historyId_99840", s.cursor.?);
    try testing.expectEqual(50, s.max_events);
    try testing.expectEqual(300_000, s.max_age_ms.?);
}

test "spec: events/stream, every message of it" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var s: Script = .{ .next = "historyId_99840" };
    try r.events.addType(.{ .name = "email.received", .description = "d", .check = Script.check, .ctx = &s });
    try testing.expectEqualStrings(
        \\{"jsonrpc":"2.0","method":"notifications/events/active","params":{"cursor":"historyId_99840","truncated":false,"heartbeatMs":15000,"_meta":{"io.modelcontextprotocol/subscriptionId":1}}}
        \\
    , try r.stream("\"name\":\"email.received\",\"arguments\":{\"from\":\"*@anthropic.com\",\"redact_pii\":true},\"cursor\":null,\"maxAgeMs\":300000,\"heartbeatMs\":15000"));
    _ = r.took(0);

    s.events = &.{spec_event};
    s.next = "historyId_99842";
    r.advance(5000);
    try testing.expectEqual(1000, r.events.tick(r.sink()));
    try testing.expectEqualStrings(
        \\{"jsonrpc":"2.0","method":"notifications/events/event","params":{"eventId":"evt_001","name":"email.received","timestamp":"2026-02-19T15:30:00Z","data":{"messageId":"msg_xyz","from":"dsp@anthropic.com","subject":"MCP spec review"},"cursor":"historyId_99842","_meta":{"io.modelcontextprotocol/subscriptionId":1}}}
        \\
    , r.took(0));

    s.failure = .{ .code = -32603, .message = "UpstreamError", .data_json = "{\"reason\":\"Gmail API 503\"}" };
    r.advance(5000);
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(
        \\{"jsonrpc":"2.0","method":"notifications/events/error","params":{"error":{"code":-32603,"message":"UpstreamError","data":{"reason":"Gmail API 503"}},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}}
        \\
    , r.took(0));

    s = .{ .next = "historyId_99850" };
    r.advance(15_000);
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(
        \\{"jsonrpc":"2.0","method":"notifications/events/heartbeat","params":{"cursor":"historyId_99850","_meta":{"io.modelcontextprotocol/subscriptionId":1}}}
        \\
    , r.took(0));

    // The final frame is the spec's with the server's identity in `_meta`, as
    // on every result of this module.
    try testing.expectEqual(1, try r.events.terminate(r.sink(), "email.received", .{ .code = ev.code.forbidden, .message = "Forbidden", .data_json = "{\"reason\":\"Access revoked\"}" }, null));
    try testing.expectEqualStrings(
        \\{"jsonrpc":"2.0","method":"notifications/events/terminated","params":{"error":{"code":-32024,"message":"Forbidden","data":{"reason":"Access revoked"}},"_meta":{"io.modelcontextprotocol/subscriptionId":1}}}
        \\
    ++ close_1, r.took(0));
    try testing.expectEqual(0, r.events.subscriptionCount());
    try testing.expectEqual(1, r.ended);
}

test "the declaration: in server/discover only, with what setCapabilityExtras declares" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try testing.expect(std.mem.find(u8, try r.send(0, null, "1", "server/discover", ""), "\"extensions\":{\"io.modelcontextprotocol/events\":{\"listChanged\":true}}") != null);
    r.server.push = false;
    for ([_][2][]const u8{
        .{ "", "\"extensions\":{\"io.modelcontextprotocol/events\":{}}" },
        .{ " { } ", "\"extensions\":{\"io.modelcontextprotocol/events\":{}}" },
        .{ " { \"a/b\" : {}\n } ", "\"extensions\":{\"io.modelcontextprotocol/events\":{},\"a/b\" : {}},\"experimental\":{\"z\":1}" },
    }) |case| {
        try r.server.setCapabilityExtras(case[0], if (std.mem.find(u8, case[1], "experimental") != null) "{\"z\":1}" else "");
        const got = try r.send(0, null, "1", "server/discover", "");
        try testing.expect(std.mem.find(u8, got, case[1]) != null);
    }
    // One text for both (one address) is still two members.
    const same = " { \"a/b\" : {}\n } ";
    try r.server.setCapabilityExtras(same, same);
    const twice = try r.send(0, null, "1", "server/discover", "");
    try testing.expect(std.mem.find(u8, twice, "\"experimental\": { \"a/b\"") != null);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try r.server.handleMessage("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-11-25\",\"capabilities\":{}}}", &out.writer);
    try testing.expect(std.mem.find(u8, out.written(), "\"a/b\" : {}") != null);
    try testing.expect(std.mem.find(u8, out.written(), ev.extension_id) == null);

    try testing.expectError(error.InvalidCapabilityJson, r.server.setCapabilityExtras("{\"io.modelcontextprotocol/events\":{}}", ""));
    try testing.expectError(error.ReservedMethod, r.server.addMethod(.{ .name = "events/poll", .handler = undefined }));
    try testing.expectError(error.AlreadyAttached, r.events.attach(&r.server));
}

test "attach refuses a server that serves or declares the extension by other means" {
    const gpa = testing.allocator;
    var a = mcp.Server.init(gpa, .{ .name = "t", .version = "1" });
    defer a.deinit();
    var e: Events = try .init(gpa, testing.io, .{});
    defer e.deinit();
    try a.setCapabilityExtras("{\"io.modelcontextprotocol/events\":{}}", "");
    try testing.expectError(error.AlreadyAttached, e.attach(&a));
    try a.setCapabilityExtras("", "");
    try a.addMethod(.{ .name = "events/stream", .handler = undefined });
    try testing.expectError(error.DuplicateMethod, e.attach(&a));
    try testing.expectEqual(null, a.events);
}

test "events/* is not a method without the extension, nor in the session era" {
    var plain = mcp.Server.init(testing.allocator, .{ .name = "t", .version = "1" });
    defer plain.deinit();
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    const not_found = errorLine("\"code\":-32601,\"message\":\"Method not found\"");
    for ([_][]const u8{ "events/list", "events/poll", "events/stream", "events/subscribe", "events/unsubscribe" }) |m| {
        var buf: [512]u8 = undefined;
        out.clearRetainingCapacity();
        try plain.handleMessage(try std.mem.print(&buf, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{{\"name\":\"x\",{s}}}}}", .{ m, meta_2026 }), &out.writer);
        try testing.expectEqualStrings(not_found, out.written());
        out.clearRetainingCapacity();
        try r.server.handleMessage(try std.mem.print(&buf, "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{s}\",\"params\":{{\"name\":\"x\"}}}}", .{m}), &out.writer);
        try testing.expectEqualStrings(not_found, out.written());
        // A notification is dropped.
        out.clearRetainingCapacity();
        try r.server.handleMessage(try std.mem.print(&buf, "{{\"jsonrpc\":\"2.0\",\"method\":\"{s}\",\"params\":{{\"name\":\"x\",{s}}}}}", .{ m, meta_2026 }), &out.writer);
        try testing.expectEqualStrings("", out.written());
    }
    try testing.expectEqual(0, r.events.subscriptionCount());
}

test "a request that breaks a rule is refused with the spec's code and data, and leaves nothing" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_arguments_bytes = 64 });
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .input_schema = "{\"type\":\"object\",\"properties\":{\"n\":{\"type\":\"integer\"}},\"required\":[]}" });
    try r.events.addType(.{ .name = "only-poll", .description = "d", .push = false });
    try r.events.addType(.{ .name = "only-push", .description = "d", .poll = false });
    const Case = struct { m: []const u8, p: []const u8, e: []const u8 };
    for ([_]Case{
        .{ .m = "events/poll", .p = "\"name\":\"nope\"", .e = errorLine("\"code\":-32023,\"message\":\"Unknown event type\",\"data\":{\"kind\":\"event\"}") },
        .{ .m = "events/poll", .p = "", .e = errorLine("\"code\":-32602,\"message\":\"Missing name\"") },
        .{ .m = "events/poll", .p = "\"name\":7", .e = errorLine("\"code\":-32602,\"message\":\"Invalid name\"") },
        .{ .m = "events/poll", .p = "\"name\":\"only-push\"", .e = errorLine("\"code\":-32026,\"message\":\"This event type does not offer poll delivery\",\"data\":{\"feature\":\"deliveryMode\",\"value\":\"poll\"}") },
        .{ .m = "events/stream", .p = "\"name\":\"only-poll\"", .e = errorLine("\"code\":-32026,\"message\":\"This event type does not offer push delivery\",\"data\":{\"feature\":\"deliveryMode\",\"value\":\"push\"}") },
        .{ .m = "events/subscribe", .p = "\"name\":\"x\"", .e = errorLine("\"code\":-32026,\"message\":\"This server does not offer webhook delivery\",\"data\":{\"feature\":\"deliveryMode\",\"value\":\"webhook\"}") },
        .{ .m = "events/unsubscribe", .p = "\"name\":\"x\"", .e = errorLine("\"code\":-32026,\"message\":\"This server does not offer webhook delivery\",\"data\":{\"feature\":\"deliveryMode\",\"value\":\"webhook\"}") },
        .{ .m = "events/poll", .p = "\"name\":\"x\",\"arguments\":[1]", .e = errorLine("\"code\":-32602,\"message\":\"Invalid arguments\"") },
        .{ .m = "events/stream", .p = "\"name\":\"x\",\"cursor\":5", .e = errorLine("\"code\":-32602,\"message\":\"Invalid cursor\"") },
        .{ .m = "events/poll", .p = "\"name\":\"x\",\"maxAgeMs\":-1", .e = errorLine("\"code\":-32602,\"message\":\"Invalid maxAgeMs\"") },
        .{ .m = "events/poll", .p = "\"name\":\"x\",\"maxAgeMs\":1.5", .e = errorLine("\"code\":-32602,\"message\":\"Invalid maxAgeMs\"") },
        .{ .m = "events/poll", .p = "\"name\":\"x\",\"maxEvents\":0", .e = errorLine("\"code\":-32602,\"message\":\"Invalid maxEvents\"") },
        .{ .m = "events/poll", .p = "\"name\":\"x\",\"maxEvents\":\"9\"", .e = errorLine("\"code\":-32602,\"message\":\"Invalid maxEvents\"") },
        .{ .m = "events/stream", .p = "\"name\":\"x\",\"heartbeatMs\":0", .e = errorLine("\"code\":-32602,\"message\":\"Invalid heartbeatMs\"") },
        .{ .m = "events/poll", .p = "\"name\":\"x\",\"arguments\":{\"long\":\"0123456789012345678901234567890123456789012345678901234567890123\"}", .e = errorLine("\"code\":-32602,\"message\":\"The arguments are too long\"") },
    }) |c| try testing.expectEqualStrings(c.e, try r.send(0, null, "1", c.m, c.p));
    const bad = try r.poll("\"name\":\"x\",\"arguments\":{\"n\":\"one\"}");
    try testing.expect(std.mem.startsWith(u8, bad, "{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32602,\"message\":\"Invalid arguments: /n: "));
    try testing.expectEqual(0, r.events.subscriptionCount());

    // Without a transport that pushes there is no push, and a type that has
    // nothing else is not listed.
    r.server.push = false;
    try testing.expect(std.mem.find(u8, try r.stream("\"name\":\"x\""), "-32026") != null);
    const listed = try r.send(0, null, "1", "events/list", "");
    try testing.expect(std.mem.find(u8, listed, "only-push") == null);
    try testing.expect(std.mem.find(u8, listed, "\"push\"") == null);
}

test "null, a missing member and a whole number written as 5.0 are what they mean" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var s: Script = .{};
    try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
    _ = try r.poll("\"name\":\"x\",\"arguments\":null,\"cursor\":\"a\",\"maxAgeMs\":null,\"maxEvents\":null");
    try testing.expectEqual(100, s.max_events);
    try testing.expectEqual(null, s.max_age_ms);
    _ = try r.poll("\"name\":\"x\",\"cursor\":\"a\",\"maxAgeMs\":0,\"maxEvents\":5.0");
    try testing.expectEqual(5, s.max_events);
    try testing.expectEqual(0, s.max_age_ms.?);
    _ = try r.poll("\"name\":\"x\",\"cursor\":\"a\",\"maxEvents\":9007199254740991");
    try testing.expectEqual(1000, s.max_events);
}

// ── the ring ────────────────────────────────────────────────────────────────

test "poll of an emit-fed type: positions, eviction, foreign cursors, the age floor" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .ring_events = 3, .default_poll_events = 2 });
    defer r.deinit();
    try r.events.addType(simple);
    const c0 = "e0000000000000abc.0";
    // No cursor: the present position.
    try testing.expectEqualStrings(pollResult("\"events\":[],\"cursor\":\"" ++ c0 ++ "\",\"truncated\":false,\"hasMore\":false,\"nextPollMs\":30000"), try r.poll("\"name\":\"x\""));
    for ([_][]const u8{ "{\"n\":1}", "{\"n\":2}", "{\"n\":3}" }) |d| {
        _ = try r.emit("x", d);
        r.advance(1000);
    }
    const occ = struct {
        inline fn of(comptime n: []const u8, comptime sec: []const u8) []const u8 {
            return "{\"eventId\":\"0000000000000abc-" ++ n ++ "\",\"name\":\"x\",\"timestamp\":\"2026-02-19T15:30:0" ++ sec ++ "Z\",\"data\":{\"n\":" ++ n ++ "}}";
        }
    }.of;
    try testing.expectEqualStrings(pollResult("\"events\":[" ++ occ("1", "0") ++ "," ++ occ("2", "1") ++ "],\"cursor\":\"e0000000000000abc.2\",\"truncated\":false,\"hasMore\":true,\"nextPollMs\":30000"), try r.poll("\"name\":\"x\",\"cursor\":\"" ++ c0 ++ "\""));
    try testing.expectEqualStrings(pollResult("\"events\":[" ++ occ("3", "2") ++ "],\"cursor\":\"e0000000000000abc.3\",\"truncated\":false,\"hasMore\":false,\"nextPollMs\":30000"), try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.2\""));
    // Nothing older than 1.5 s: event 3 only, and the client is told.
    try testing.expectEqualStrings(pollResult("\"events\":[" ++ occ("3", "2") ++ "],\"cursor\":\"e0000000000000abc.3\",\"truncated\":true,\"hasMore\":false,\"nextPollMs\":30000"), try r.poll("\"name\":\"x\",\"cursor\":\"" ++ c0 ++ "\",\"maxAgeMs\":1500"));
    // A fourth pushes the first out.
    _ = try r.emit("x", "{\"n\":4}");
    try testing.expectEqualStrings(pollResult("\"events\":[" ++ occ("2", "1") ++ "],\"cursor\":\"e0000000000000abc.2\",\"truncated\":true,\"hasMore\":true,\"nextPollMs\":30000"), try r.poll("\"name\":\"x\",\"cursor\":\"" ++ c0 ++ "\",\"maxEvents\":1"));
    // Cursors this ring never gave: the oldest position, and no events yet.
    for ([_][]const u8{ "e0000000000000abd.2", "e0000000000000abc.5", "e0000000000000abc.", "e0000000000000abc.-1", "e0000000000000abc.99999999999999999999", "historyId_1", "", "e000000000000+abc.2" }) |c| {
        var buf: [128]u8 = undefined;
        try testing.expectEqualStrings(pollResult("\"events\":[],\"cursor\":\"e0000000000000abc.1\",\"truncated\":true,\"hasMore\":true,\"nextPollMs\":30000"), try r.poll(try std.mem.print(&buf, "\"name\":\"x\",\"cursor\":\"{s}\"", .{c})));
    }
    // Time empties the ring too, at the read.
    r.advance(10 * 60 * 1000 + 1);
    try testing.expectEqualStrings(pollResult("\"events\":[],\"cursor\":\"e0000000000000abc.4\",\"truncated\":true,\"hasMore\":false,\"nextPollMs\":30000"), try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.2\""));
    try testing.expectEqual(0, r.events.types.items[0].ring_bytes);
}

test "the ring's byte bound, and an answer's" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .ring_bytes = 300, .max_poll_bytes = 200, .max_event_bytes = 1000 });
    defer r.deinit();
    try r.events.addType(simple);
    const data = "{\"d\":\"0123456789012345678901234567890123456789012345678901234567\"}";
    for (0..5) |_| _ = try r.emit("x", data);
    const t = r.events.types.items[0];
    try testing.expectEqual(3, t.ring.len);
    try testing.expect(t.ring_bytes <= 300);
    // At 200 bytes no further event is begun: two of about 160.
    const got = try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.2\"");
    try testing.expectEqual(2, std.mem.countScalar(u8, got, '@') + std.mem.count(u8, got, "eventId"));
    try testing.expect(std.mem.find(u8, got, "\"hasMore\":true") != null);
    // One event over the whole ring's bound is still delivered once.
    var big: [402]u8 = @splat('a');
    big[0..6].* = "{\"d\":\"".*;
    big[400..].* = "\"}".*;
    _ = try r.emit("x", &big);
    try testing.expectEqual(1, t.ring.len);
    try testing.expectEqual(5, t.evicted);
}

test "emit refuses what the wire cannot carry" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_event_bytes = 40 });
    defer r.deinit();
    var s: Script = .{};
    try r.events.addType(.{ .name = "x", .description = "d", .payload_schema = "{\"type\":\"object\",\"properties\":{\"n\":{\"type\":\"integer\"}}}" });
    try r.events.addType(.{ .name = "checked", .description = "d", .check = Script.check, .ctx = &s });
    const e = &r.events;
    try testing.expectError(error.UnknownEventType, e.emit(r.sink(), "y", .{ .data = "{}" }));
    try testing.expectError(error.NotEmitFed, e.emit(r.sink(), "checked", .{ .data = "{}" }));
    for ([_][]const u8{ "", "[]", "1", "{", "{} {}", "{\"n\":1,}" }) |d| try testing.expectError(error.InvalidEvent, e.emit(r.sink(), "x", .{ .data = d }));
    try testing.expectError(error.PayloadMismatch, e.emit(r.sink(), "x", .{ .data = "{\"n\":\"1\"}" }));
    try testing.expectError(error.EventTooLarge, e.emit(r.sink(), "x", .{ .data = "{\"n\":1}", .key = "0123456789012345678901234567890123" }));
    try testing.expectError(error.InvalidEvent, e.emit(r.sink(), "x", .{ .data = "{}", .meta_json = "[]" }));
    try testing.expectError(error.InvalidEvent, e.emit(r.sink(), "x", .{ .data = "{}", .id = "\xff" }));
    try testing.expectError(error.InvalidEvent, e.emit(r.sink(), "x", .{ .data = "{}", .time_ms = 253_402_300_800_000 }));
    try testing.expectError(error.InvalidEvent, e.emit(r.sink(), "x", .{ .data = "{}", .time_ms = -62_135_596_800_001 }));
    const long: [ev.max_event_id_len + 1]u8 = @splat('i');
    try testing.expectError(error.InvalidEvent, e.emit(r.sink(), "x", .{ .data = "{}", .id = &long }));
    r.events.options.max_event_bytes = 200;
    try testing.expectError(error.InvalidEvent, e.emit(r.sink(), "x", .{ .data = "{}", .meta_json = "{\"io.modelcontextprotocol/subscriptionId\":9}" }));
    try testing.expectEqual(0, r.events.types.items[0].ring.len);
    try testing.expectEqual(0, try e.emit(r.sink(), "x", .{ .data = "{}", .id = long[0..ev.max_event_id_len] }));
}

test "addType refuses what events/list could not carry" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    const e = &r.events;
    try e.addType(simple);
    try testing.expectError(error.DuplicateEventType, e.addType(simple));
    try testing.expectError(error.InvalidEventType, e.addType(.{ .name = "", .description = "d" }));
    try testing.expectError(error.InvalidEventType, e.addType(.{ .name = "a", .description = "\xff" }));
    try testing.expectError(error.InvalidEventType, e.addType(.{ .name = "a", .description = "d", .poll = false, .push = false }));
    var s: Script = .{};
    try testing.expectError(error.InvalidEventType, e.addType(.{ .name = "a", .description = "d", .check = Script.check, .select = Pick.byTeam, .ctx = &s }));
    for ([_][]const u8{ "", "true", "{", "{}", "{\"type\":\"array\"}", "{\"type\":[\"object\"]}" }) |text|
        try testing.expectError(error.InvalidSchema, e.addType(.{ .name = "a", .description = "d", .input_schema = text }));
    try testing.expectError(error.InvalidSchema, e.addType(.{ .name = "a", .description = "d", .payload_schema = "true" }));
    try testing.expectError(error.InvalidSchema, e.addType(.{ .name = "a", .description = "d", .meta_json = "1" }));
    if (e.addType(.{ .name = "a", .description = "d", .input_schema = "{\"type\":\"object\",\"properties\":{\"a\":{\"type\":\"object\",\"x-mcp-header\":\"A\"}}}" })) |_| return error.TestUnexpectedResult else |x| try testing.expect(x != error.InvalidSchema);
    try testing.expectEqual(1, e.types.items.len);
}

// ── checks ──────────────────────────────────────────────────────────────────

test "a check's answer is checked: what is wrong with an event drops the event, with the rest the request fails" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_event_bytes = 30 });
    defer r.deinit();
    var s: Script = .{ .next = "c9", .events = &.{
        .{ .id = "1", .data = "{\"n\":1}", .time_ms = 0 },
        .{ .data = "{}" },
        .{ .id = "2", .data = "nope" },
        .{ .id = "3", .data = "{\"n\":\"s\"}" },
        .{ .id = "4", .data = "{\"n\":1111111111111111111111111111111111}" },
        .{ .id = "5", .data = "{\"n\":5}", .time_ms = spec_time - 1000, .meta_json = "{\"k\":1}" },
    }, .next_poll_ms = 7 };
    try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s, .payload_schema = "{\"type\":\"object\",\"properties\":{\"n\":{\"type\":\"integer\"}}}" });
    // The first is older than the client wants: skipped, and it is told.
    try testing.expectEqualStrings(pollResult("\"events\":[{\"eventId\":\"5\",\"name\":\"x\",\"timestamp\":\"2026-02-19T15:29:59Z\",\"data\":{\"n\":5},\"_meta\":{\"k\":1}}],\"cursor\":\"c9\",\"truncated\":true,\"hasMore\":false,\"nextPollMs\":7"), try r.poll("\"name\":\"x\",\"cursor\":\"c0\",\"maxAgeMs\":2000"));
    try testing.expectEqualSlices(u32, &.{ 2, 1, 1 }, &r.problems);

    try testing.expectEqualStrings(errorLine("\"code\":-32603,\"message\":\"Event check returned too many events\""), try r.poll("\"name\":\"x\",\"cursor\":\"c0\",\"maxEvents\":2"));
    s = .{ .next = "" };
    try testing.expectEqualStrings(errorLine("\"code\":-32603,\"message\":\"Event check returned no valid cursor\""), try r.poll("\"name\":\"x\",\"cursor\":\"c0\""));
    s = .{ .ok = false };
    try testing.expectEqualStrings(errorLine("\"code\":-32603,\"message\":\"Event check failed\""), try r.poll("\"name\":\"x\""));
    s = .{ .failure = ev.forbidden("no") };
    try testing.expectEqualStrings(errorLine("\"code\":-32024,\"message\":\"no\""), try r.poll("\"name\":\"x\""));
    // A stream that cannot begin is refused, not opened.
    try testing.expectEqualStrings(errorLine("\"code\":-32024,\"message\":\"no\""), try r.stream("\"name\":\"x\""));
    try testing.expectEqual(0, r.events.subscriptionCount());
}

test "a checked stream: replay page by page, the transport full in the middle of one" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .default_poll_events = 3 });
    defer r.deinit();
    const three = [_]ev.Event{ .{ .id = "1", .data = "{}" }, .{ .id = "2", .data = "{}" }, .{ .id = "3", .data = "{}" } };
    var s: Script = .{ .events = three[0..2], .next = "c2", .has_more = true, .truncated = true };
    try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
    const event = struct {
        inline fn of(comptime id: []const u8, comptime cursor: []const u8) []const u8 {
            return notification("event", "\"eventId\":\"" ++ id ++ "\",\"name\":\"x\",\"timestamp\":\"2026-02-19T15:30:00Z\",\"data\":{},\"cursor\":\"" ++ cursor ++ "\"");
        }
    }.of;
    // Only the last event of a page carries the new cursor.
    try testing.expectEqualStrings(notification("active", "\"cursor\":\"c0\",\"truncated\":true,\"heartbeatMs\":30000") ++ event("1", "c0") ++ event("2", "c2"), try r.stream("\"name\":\"x\",\"cursor\":\"c0\",\"maxAgeMs\":60000"));
    _ = r.took(0);
    // More to come: due at once. The truncation was told; the floor still holds.
    s = .{ .events = &three, .next = "c3", .truncated = true };
    r.wall -= 0;
    const line = event("1", "c2").len;
    r.channels[0].room = 2 * line + 10;
    try testing.expectEqual(100, r.events.tick(r.sink()));
    try testing.expectEqualStrings("c2", s.cursor.?);
    try testing.expectEqual(60_000, s.max_age_ms.?);
    try testing.expectEqualStrings(event("1", "c2") ++ event("2", "c2"), r.took(0));
    // Room again: the page is read again and goes on where it stopped.
    r.channels[0].room = std.math.maxInt(usize);
    r.advance(1000);
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(event("3", "c3"), blk: {
        // The time is the call's for an event that has none.
        const got = r.took(0);
        break :blk if (std.mem.find(u8, got, "15:30:01Z") != null) event("3", "c3") else got;
    });
    // From there on, no floor, and the interval.
    s = .{ .next = "c3" };
    r.advance(4999);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(0, s.calls);
    r.advance(1);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(1, s.calls);
    try testing.expectEqual(null, s.max_age_ms);
    // A new gap is a new `active`.
    s = .{ .next = "c7", .truncated = true };
    r.advance(5000);
    _ = r.events.tick(r.sink());
    r.advance(5000);
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(notification("active", "\"cursor\":\"c7\",\"truncated\":true,\"heartbeatMs\":30000"), r.took(0));
    // What the client may no longer have ends the stream.
    s = .{ .failure = ev.forbidden("gone") };
    r.advance(5000);
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(notification("terminated", "\"error\":{\"code\":-32024,\"message\":\"gone\"}") ++ close_1, r.took(0));
    try testing.expectEqual(0, r.events.subscriptionCount());
}

/// An upstream with `n` events, whose cursor is a number of them, a multiple of
/// `step`. Counts what it is asked for.
const Log = struct {
    n: usize,
    size: usize = 10,
    step: usize = 1,
    /// Pages of this size, whatever `max_events` says.
    fixed: ?usize = null,
    /// Every such event breaks the rules (it is an array).
    bad_every: usize = std.math.maxInt(usize),
    checks: usize = 0,
    handed: usize = 0,
    octets: usize = 0,

    fn check(ctx: ?*anyopaque, c: *ev.Check) bool {
        const log: *Log = @ptrCast(@alignCast(ctx.?));
        log.checks += 1;
        const from = std.fmt.parseInt(usize, c.cursor orelse "0", 10) catch return false;
        var to = @min(log.n, from +| (log.fixed orelse c.max_events));
        var next = to;
        if (to != log.n) {
            next = to - to % log.step;
            if (next > from) to = next else next = from;
        }
        for (from + 1..to + 1) |k| {
            const data = c.arena.alloc(u8, log.size) catch return false;
            @memset(data, ' ');
            data[0..2].* = if (k % log.bad_every == 0) "[]".* else "{}".*;
            // Not blank, or compact JSON would be short.
            if (log.size > 10 and data[0] == '{') {
                @memset(data, 'a');
                data[0..6].* = "{\"d\":\"".*;
                data[data.len - 2 ..][0..2].* = "\"}".*;
            }
            log.handed += 1;
            log.octets += data.len;
            c.add(.{ .id = c.arena.print("{d}", .{k}) catch return false, .data = data }) catch return false;
        }
        c.next = c.arena.print("{d}", .{next}) catch return false;
        c.has_more = next != log.n;
        return true;
    }

    fn eventType(log: *Log) ev.EventType {
        return .{ .name = "x", .description = "d", .check = check, .ctx = log };
    }

    /// Every good event after `after` once and in order in what a stream with
    /// request id `id` got; the last one there.
    fn expectOnce(log: *const Log, text: []const u8, id: []const u8, after: usize) !usize {
        var mark_buf: [96]u8 = undefined;
        const mark = try std.mem.print(&mark_buf, "\"io.modelcontextprotocol/subscriptionId\":{s}}}", .{id});
        var last = after;
        var lines = std.mem.tokenizeScalar(u8, text, '\n');
        while (lines.next()) |line| {
            const at = std.mem.find(u8, line, "\"eventId\":\"") orelse continue;
            if (std.mem.find(u8, line, mark) == null) continue;
            const digits = line[at + "\"eventId\":\"".len ..];
            const k = try std.fmt.parseInt(usize, digits[0..std.mem.findScalar(u8, digits, '"').?], 10);
            var want = last + 1;
            if (want % log.bad_every == 0) want += 1;
            try testing.expectEqual(want, k);
            last = k;
        }
        return last;
    }
};

test "a checked stream: a page is bounded by bytes, the rest follows at once and once" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var log: Log = .{ .n = 300, .size = 10_000, .bad_every = 7 };
    try r.events.addType(log.eventType());
    const first = try r.stream("\"name\":\"x\",\"cursor\":\"0\"");
    try testing.expectEqual(7, std.mem.count(u8, first, "eventId")); // 64 KiB and what goes over it
    var ticks: usize = 0;
    while (r.events.tick(r.sink()) == 0) ticks += 1;
    try testing.expectEqual(300, try log.expectOnce(r.took(0), "1", 0));
    try testing.expect(ticks > 1);
    // The first page is read whole, and the part that went out once more; then
    // about as much as is sent.
    try testing.expect(log.handed < 100 + 2 * 300);
}

test "a checked stream without room: one line waits, and nothing is checked until it is gone" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var log: Log = .{ .n = 200, .size = 1000 };
    try r.events.addType(log.eventType());
    var id_buf: [8]u8 = undefined;
    const streams = 40;
    for (0..streams) |i| _ = try r.send(0, null, try std.mem.print(&id_buf, "{d}", .{i}), "events/stream", "\"name\":\"x\",\"cursor\":\"0\"");
    r.channels[0].room = 0;
    const opened = log.checks;
    try testing.expectEqual(streams, opened);
    // Each is checked twice, a part of them in each call: for the part that
    // went out with the answer, which needs no room, and for what follows.
    var ticks: usize = 0;
    while (true) : (ticks += 1) {
        const before = log.checks;
        const wait = r.events.tick(r.sink());
        try testing.expect(log.checks - before <= 16);
        if (wait != 0) break;
    }
    try testing.expect(ticks >= 2 * streams / 16);
    try testing.expectEqual(opened + 2 * streams, log.checks);
    const octets = log.octets;
    for (0..20) |_| {
        r.advance(1000);
        while (r.events.tick(r.sink()) == 0) {}
    }
    try testing.expectEqual(opened + 2 * streams, log.checks);
    try testing.expectEqual(octets, log.octets);
    try testing.expectEqual(streams, r.events.subscriptionCount());
    // Room: every stream gets the rest, from where it stood.
    r.channels[0].room = std.math.maxInt(usize);
    while (r.events.tick(r.sink()) == 0) {}
    const got = r.took(0);
    for (0..streams) |i| try testing.expectEqual(200, try log.expectOnce(got, try std.mem.print(&id_buf, "{d}", .{i}), 0));
}

test "a checked stream: a hook with pages of one size goes on for a client that is slow" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var log: Log = .{ .n = 200, .size = 25_000, .fixed = 50 };
    try r.events.addType(log.eventType());
    _ = try r.stream("\"name\":\"x\",\"cursor\":\"0\"");
    // Room for two events at a time: every page is cut many times.
    var last = try log.expectOnce(r.took(0), "1", 0);
    for (0..400) |_| {
        r.channels[0].room = 60_000;
        r.advance(1000);
        while (r.events.tick(r.sink()) == 0) {}
        last = try log.expectOnce(r.took(0), "1", last);
        if (last == 200) break;
    }
    try testing.expectEqual(200, last);
}

test "a checked stream: out of memory at any point of a page leaks nothing and loses nothing" {
    var whole = false;
    for (0..2000) |fail_at| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        var r: Rig = undefined;
        try r.init(failing.allocator(), .{});
        defer r.deinit();
        // Each line is too long for what an arena has left.
        var log: Log = .{ .n = 0, .size = 9000 };
        try r.events.addType(log.eventType());
        _ = try r.stream("\"name\":\"x\",\"cursor\":\"0\"");
        _ = r.took(0);
        log.n = 12;
        failing.fail_index = failing.alloc_index + fail_at;
        r.advance(5000);
        while (r.events.tick(r.sink()) == 0) {}
        whole = !failing.has_induced_failure;
        failing.fail_index = std.math.maxInt(usize);
        for (0..5) |_| {
            r.advance(10_000);
            while (r.events.tick(r.sink()) == 0) {}
        }
        try testing.expectEqual(12, try log.expectOnce(r.took(0), "1", 0));
        if (whole) break;
    }
    try testing.expect(whole);
}

test "a checked stream: an upstream that cuts its pages elsewhere the second time repeats nothing" {
    var room: usize = std.math.maxInt(usize);
    for (0..2) |_| {
        var r: Rig = undefined;
        try r.init(testing.allocator, .{ .check_interval_ms = 1000 });
        defer r.deinit();
        var log: Log = .{ .n = 0, .step = 12 };
        try r.events.addType(log.eventType());
        _ = try r.stream("\"name\":\"x\",\"cursor\":\"0\"");
        _ = r.took(0);
        // All but the last of nineteen, in the second run.
        r.channels[0].room = room;
        log.n = 19;
        r.advance(1000);
        _ = r.events.tick(r.sink());
        const first = r.took(0);
        const last = try log.expectOnce(first, "1", 0);
        try testing.expectEqual(@as(usize, if (room == std.math.maxInt(usize)) 19 else 18), last);
        room = first.len - 1;
        // Now the nineteen end at 12 for a check that is asked for as many.
        r.channels[0].room = std.math.maxInt(usize);
        log.n = 40;
        r.advance(1000);
        while (r.events.tick(r.sink()) == 0) {}
        try testing.expectEqual(40, try log.expectOnce(r.took(0), "1", last));
    }
}

test "a tick with more work than one call does goes round every stream" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .check_interval_ms = 1000 });
    defer r.deinit();
    var log: Log = .{ .n = 0 };
    try r.events.addType(log.eventType());
    var id_buf: [8]u8 = undefined;
    for (0..50) |i| _ = try r.send(0, null, try std.mem.print(&id_buf, "{d}", .{i}), "events/stream", "\"name\":\"x\",\"cursor\":\"0\"");
    _ = r.took(0);
    log.n = 1;
    r.advance(1000);
    try testing.expectEqual(0, r.events.tick(r.sink()));
    // One of those that had their turn goes, and one that waits for it.
    try testing.expect(r.events.cancelStream(0, "49"));
    try testing.expect(r.events.cancelStream(0, "3"));
    while (r.events.tick(r.sink()) == 0) {}
    const got = r.took(0);
    for (0..49) |i| if (i != 3) try testing.expectEqual(1, try log.expectOnce(got, try std.mem.print(&id_buf, "{d}", .{i}), 0));
    // A wait learned in the first call is not lost: all are due in a second.
    log.checks = 0;
    r.advance(999);
    while (r.events.tick(r.sink()) == 0) {}
    try testing.expectEqual(0, log.checks);
    r.advance(1);
    while (r.events.tick(r.sink()) == 0) {}
    try testing.expectEqual(48, log.checks);
}

test "model: a checked stream sends every event once and in order, whatever room there is" {
    for (0..300) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const rand = prng.random();
        var r: Rig = undefined;
        try r.init(testing.allocator, .{ .default_poll_events = rand.intRangeAtMost(usize, 12, 40), .check_interval_ms = 1000 });
        defer r.deinit();
        // No more than a page: a cursor that cannot move within one never does.
        const step = rand.intRangeAtMost(usize, 1, 12);
        var log: Log = .{
            .n = step * rand.uintLessThan(usize, 10),
            .size = if (rand.boolean()) 10 else rand.intRangeAtMost(usize, 100, 30_000),
            .step = step,
            .bad_every = rand.intRangeAtMost(usize, 2, 50),
        };
        try r.events.addType(log.eventType());
        var last = try log.expectOnce(try r.stream("\"name\":\"x\",\"cursor\":\"0\""), "1", 0);
        _ = r.took(0);
        for (0..30) |_| {
            switch (rand.uintLessThan(u8, 4)) {
                0 => log.n += step * rand.uintLessThan(usize, 4),
                1 => r.channels[0].room = rand.uintLessThan(usize, 100_000),
                2 => r.advance(rand.intRangeAtMost(i64, 1, 1000)),
                else => _ = r.events.tick(r.sink()),
            }
            last = try log.expectOnce(r.took(0), "1", last);
        }
        r.channels[0].room = std.math.maxInt(usize);
        for (0..3) |_| {
            while (r.events.tick(r.sink()) == 0) {}
            r.advance(1000);
        }
        last = try log.expectOnce(r.took(0), "1", last);
        try testing.expectEqual(log.n - @intFromBool(log.n != 0 and log.n % log.bad_every == 0), last);
    }
}

// ── streams of emit-fed types ───────────────────────────────────────────────

const Pick = struct {
    /// `ev.key` is the team; `arguments.team` the one asked for. An event for
    /// "secret" goes out without its payload.
    fn byTeam(_: ?*anyopaque, arena: std.mem.Allocator, sub: *const ev.Subscriber, e: *ev.Event) bool {
        const team = sub.arguments.object.get("team") orelse return true;
        if (!std.mem.eql(u8, team.string, e.key)) return false;
        if (std.mem.eql(u8, e.key, "secret")) e.data = arena.dupe(u8, "{\"redacted\":true}") catch return false;
        if (std.mem.eql(u8, e.key, "broken")) e.data = "[]";
        return true;
    }
};

test "emit reaches the subscribers select accepts, each with what select made of it" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .select = Pick.byTeam });
    _ = try r.send(0, null, "1", "events/stream", "\"name\":\"x\",\"arguments\":{\"team\":\"a\"}");
    _ = try r.send(1, null, "1", "events/stream", "\"name\":\"x\",\"arguments\":{\"team\":\"secret\"}");
    _ = try r.send(2, null, "\"s\"", "events/stream", "\"name\":\"x\"");
    for (0..3) |i| _ = r.took(i);
    try testing.expectEqual(2, try r.events.emit(r.sink(), "x", .{ .id = "i", .data = "{ \"v\" : 1.50 }", .key = "a", .time_ms = spec_time + 7, .meta_json = "{\"trace\":\"t\"}" }));
    try testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/event\",\"params\":{\"eventId\":\"i\",\"name\":\"x\",\"timestamp\":\"2026-02-19T15:30:00.007Z\",\"data\":{\"v\":1.5},\"cursor\":\"e0000000000000abc.1\",\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":1,\"trace\":\"t\"}}}\n", r.took(0));
    try testing.expectEqualStrings("", r.took(1));
    try testing.expect(std.mem.find(u8, r.took(2), "\"io.modelcontextprotocol/subscriptionId\":\"s\"") != null);
    try testing.expectEqual(2, try r.events.emit(r.sink(), "x", .{ .data = "{\"v\":2}", .key = "secret" }));
    try testing.expect(std.mem.find(u8, r.took(1), "\"data\":{\"redacted\":true},\"cursor\":\"e0000000000000abc.2\"") != null);
    // What was passed over still moves the position: the heartbeat says so.
    r.advance(30_000);
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(notification("heartbeat", "\"cursor\":\"e0000000000000abc.2\""), r.took(0));
    // A payload select broke does not go out, and is reported.
    _ = try r.send(3, null, "1", "events/stream", "\"name\":\"x\",\"arguments\":{\"team\":\"broken\"}");
    _ = r.took(3);
    _ = r.took(2);
    try testing.expectEqual(1, try r.events.emit(r.sink(), "x", .{ .data = "{}", .key = "broken" }));
    try testing.expectEqualStrings("", r.took(3));
    try testing.expectEqual(1, r.problems[0]);
}

test "a stream that opens with a cursor replays, then lives; a long replay goes on with tick or emit" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    var big: [20_000]u8 = @splat('a');
    big[0..6].* = "{\"d\":\"".*;
    big[big.len - 2 ..].* = "\"}".*;
    for (0..10) |_| _ = try r.emit("x", &big);
    const got = try r.stream("\"name\":\"x\",\"cursor\":\"e0000000000000abc.0\"");
    try testing.expect(std.mem.startsWith(u8, got, notification("active", "\"cursor\":\"e0000000000000abc.0\",\"truncated\":false,\"heartbeatMs\":30000")));
    try testing.expectEqual(4, std.mem.count(u8, got, "eventId"));
    _ = r.took(0);
    try testing.expectEqual(0, r.events.tick(r.sink()));
    try testing.expectEqual(4, std.mem.count(u8, r.took(0), "eventId"));
    try testing.expectEqual(1, try r.emit("x", "{}"));
    const rest = r.took(0);
    try testing.expectEqual(3, std.mem.count(u8, rest, "eventId"));
    try testing.expect(std.mem.endsWith(u8, rest, "\"data\":{},\"cursor\":\"e0000000000000abc.11\"," ++ sub_1 ++ "}}\n"));
    // A cursor from before a restart: the stream begins with what there is.
    const old = try r.send(1, null, "1", "events/stream", "\"name\":\"x\",\"cursor\":\"e1111111111111111.3\",\"maxAgeMs\":0,\"heartbeatMs\":1");
    try testing.expect(std.mem.startsWith(u8, old, notification("active", "\"cursor\":\"e0000000000000abc.0\",\"truncated\":true,\"heartbeatMs\":5000")));
}

test "a client that does not read loses its place in the ring, is told, and is let go" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .ring_events = 2 });
    defer r.deinit();
    try r.events.addType(simple);
    _ = try r.stream("\"name\":\"x\"");
    _ = r.took(0);
    r.channels[0].room = 0;
    for (0..5) |_| try testing.expectEqual(0, try r.emit("x", "{}"));
    // Room again: events 1 to 3 are gone, 4 and 5 come.
    r.channels[0].room = std.math.maxInt(usize);
    try testing.expectEqual(1000, r.events.tick(r.sink()));
    const got = r.took(0);
    try testing.expect(std.mem.startsWith(u8, got, notification("active", "\"cursor\":\"e0000000000000abc.3\",\"truncated\":true,\"heartbeatMs\":30000")));
    try testing.expectEqual(2, std.mem.count(u8, got, "eventId"));

    r.channels[0].room = 0;
    _ = try r.emit("x", "{}");
    r.advance(29_999);
    try testing.expectEqual(100, r.events.tick(r.sink()));
    try testing.expectEqual(1, r.events.subscriptionCount());
    r.advance(1);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(0, r.events.subscriptionCount());
    try testing.expectEqual(1, r.ended);
}

test "an idle client that does not read is let go too: its heartbeats do not fit" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    _ = try r.stream("\"name\":\"x\",\"heartbeatMs\":5000");
    r.channels[0].room = 0;
    r.advance(5000);
    try testing.expectEqual(100, r.events.tick(r.sink()));
    // Read in time: it stays, and has its heartbeat.
    r.channels[0].room = std.math.maxInt(usize);
    r.advance(4999);
    try testing.expectEqual(1000, r.events.tick(r.sink()));
    r.channels[0].room = 0;
    r.advance(5000);
    _ = r.events.tick(r.sink());
    r.advance(5000);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(0, r.events.subscriptionCount());
}

test "a heartbeat that fits does not hide that the next event does not" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .select = Pick.byTeam });
    _ = try r.stream("\"name\":\"x\",\"arguments\":{\"team\":\"a\"}");
    _ = r.took(0);
    const big = "{\"d\":\"" ++ @as([2000]u8, @splat('a')) ++ "\"}";
    r.advance(10_000);
    r.channels[0].room = 1000;
    try testing.expectEqual(0, try r.events.emit(r.sink(), "x", .{ .data = big, .key = "a" }));
    r.advance(20_000);
    try testing.expectEqual(100, r.events.tick(r.sink()));
    try testing.expect(std.mem.find(u8, r.took(0), "heartbeat") != null);
    r.advance(9_999);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(1, r.events.subscriptionCount());
    // The event goes out in time: the count begins anew.
    r.channels[0].room = 3000;
    _ = r.events.tick(r.sink());
    try testing.expect(std.mem.find(u8, r.took(0), "aaa") != null);
    try testing.expectEqual(0, try r.events.emit(r.sink(), "x", .{ .data = big, .key = "a" }));
    r.advance(29_999);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(1, r.events.subscriptionCount());
    r.advance(1);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(0, r.events.subscriptionCount());
    // Ended without a reason, but with its answer.
    try testing.expect(std.mem.endsWith(u8, r.took(0), close_1));
}

test "the end of a stream that is behind: the reason reaches a client without room" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    _ = try r.stream("\"name\":\"x\"");
    _ = r.took(0);
    r.channels[0].room = 0;
    try testing.expectEqual(0, try r.emit("x", "{}"));
    try testing.expectEqual(1, try r.events.terminate(r.sink(), "x", ev.forbidden("over"), null));
    try testing.expectEqualStrings(notification("terminated", "\"error\":{\"code\":-32024,\"message\":\"over\"}") ++ close_1, r.took(0));
    // A transport with nothing to close gets the same on its writer.
    r.channels[0].room = std.math.maxInt(usize);
    _ = try r.stream("\"name\":\"x\"");
    _ = r.took(0);
    var plain = r.sink();
    plain.end = null;
    try testing.expectEqual(1, try r.events.terminate(plain, "x", ev.forbidden("over"), null));
    try testing.expectEqualStrings(notification("terminated", "\"error\":{\"code\":-32024,\"message\":\"over\"}") ++ close_1, r.took(0));
    try testing.expectEqual(1, r.ended);
}

test "without any tick: streams live on emit alone, and nothing grows" {
    var counting: std.testing.FailingAllocator = .init(testing.allocator, .{});
    var r: Rig = undefined;
    try r.init(counting.allocator(), .{ .ring_events = 50, .lease_ms = 1000 });
    defer r.deinit();
    var gate: Gate = .{};
    try r.events.addType(gate.hooked());
    var s: Script = .{};
    try r.events.addType(.{ .name = "checked", .description = "d", .check = Script.check, .ctx = &s });
    _ = try r.send(0, null, "1", "events/stream", "\"name\":\"x\"");
    _ = try r.send(1, null, "1", "events/stream", "\"name\":\"x\"");
    _ = try r.send(2, null, "1", "events/stream", "\"name\":\"checked\"");
    for (0..3) |i| _ = r.took(i);
    r.channels[1].room = 0; // stopped reading
    r.channels[2].closed = true; // gone, and the transport did not say so
    var after_warm_up: usize = 0;
    for (0..2000) |i| {
        r.advance(100);
        try testing.expectEqual(1, try r.emit("x", "{\"n\":1}"));
        try testing.expectEqual(1, std.mem.count(u8, r.took(0), "eventId"));
        // A client that polls once and never again, a thousand times over.
        var buf: [64]u8 = undefined;
        _ = try r.send(3, null, "1", "events/poll", try std.mem.print(&buf, "\"name\":\"x\",\"arguments\":{{\"n\":{d}}}", .{i}));
        _ = r.took(3);
        const held = counting.allocated_bytes - counting.freed_bytes;
        if (i == 200) after_warm_up = held;
        if (i > 200) try testing.expect(held <= after_warm_up + 4096);
        try testing.expect(r.events.subscriptionCount() <= 3 + 11);
    }
    // The leases of the first polls ended although nothing ticked.
    try testing.expect(gate.over >= 1980);
    try testing.expectEqual(50, r.events.types.items[0].ring.len);
    // The one that stopped reading comes back to where the ring is.
    r.channels[1].room = std.math.maxInt(usize);
    try testing.expectEqual(2, try r.emit("x", "{}"));
    try testing.expectEqual(50, std.mem.count(u8, r.took(1), "eventId"));
    // What does not happen: no heartbeat, no check.
    try testing.expectEqual(1, s.calls);
}

test "one peer, many streams: ids, cancel, a used id, the end of the peer" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var gate: Gate = .{};
    try r.events.addType(gate.hooked());
    for ([_][]const u8{ "1", "2", "\"2\"" }) |id| _ = try r.send(0, null, id, "events/stream", "\"name\":\"x\"");
    _ = try r.send(1, null, "1", "events/stream", "\"name\":\"x\"");
    try testing.expectEqual(4, gate.began);
    try testing.expectEqualStrings(errorLine("\"code\":-32600,\"message\":\"Request id is in use by an open stream\""), try r.stream("\"name\":\"x\""));
    const long_id = "\"" ++ @as([200]u8, @splat('i')) ++ "\"";
    try testing.expect(std.mem.find(u8, try r.send(0, null, long_id, "events/stream", "\"name\":\"x\""), "-32602") != null);
    _ = r.took(0);
    // Cancelled: no answer, no more events.
    try r.server.handleMessage("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{\"requestId\":2}}", &r.channels[0].writer);
    try testing.expectEqual(1, gate.over);
    try testing.expectEqual(3, try r.emit("x", "{}"));
    const got = r.took(0);
    try testing.expect(std.mem.find(u8, got, "subscriptionId\":2") == null);
    try testing.expect(std.mem.find(u8, got, "subscriptionId\":\"2\"") != null);
    // A graceful end answers each.
    try testing.expectEqual(2, try r.server.endSubscriptions(&r.channels[0].writer, 0));
    const end = r.took(0);
    try testing.expect(std.mem.find(u8, end, close_1) != null);
    try testing.expectEqual(2, std.mem.countScalar(u8, end, '\n'));
    r.server.forgetPeer(1);
    try testing.expectEqual(4, gate.over);
    try testing.expectEqual(0, r.events.subscriptionCount());
}

test "removeType and list_changed" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    const ack = try r.send(1, null, "1", "subscriptions/listen", "\"notifications\":{\"eventsListChanged\":true,\"promptsListChanged\":false}");
    try testing.expect(std.mem.find(u8, ack, "\"notifications\":{\"eventsListChanged\":true}") != null);
    _ = try r.send(2, null, "1", "subscriptions/listen", "\"notifications\":{\"toolsListChanged\":true}");
    for (1..3) |i| _ = r.took(i);
    for ([_]Events.RemoveReason{ .removed, .payload_schema_changed, .input_schema_changed }, [_][]const u8{
        "{\"code\":-32023,\"message\":\"Event type removed\",\"data\":{\"kind\":\"event\"}}",
        "{\"code\":-32026,\"message\":\"The event type's payloadSchema changed\",\"data\":{\"feature\":\"payloadSchema\",\"reason\":\"schema_changed\"}}",
        "{\"code\":-32026,\"message\":\"The event type's inputSchema changed\",\"data\":{\"feature\":\"inputSchema\",\"reason\":\"schema_changed\"}}",
    }) |why, expected| {
        _ = try r.stream("\"name\":\"x\"");
        _ = r.took(0);
        try testing.expect(r.events.removeType(r.sink(), "x", why));
        const got = r.took(0);
        try testing.expect(std.mem.find(u8, got, expected) != null);
        try testing.expect(std.mem.endsWith(u8, got, close_1));
        try testing.expect(!r.events.removeType(r.sink(), "x", why));
        try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.0\""), "-32023") != null);
        try r.events.addType(simple);
        // The cursor of the old registration is not a position of the new one.
        try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.0\""), "\"truncated\":true") != null);
    }
    try testing.expectEqual(1, r.server.notifyEventsListChanged(r.sink()));
    try testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/events/list_changed\",\"params\":{\"_meta\":{\"io.modelcontextprotocol/subscriptionId\":1}}}\n", r.took(1));
    try testing.expectEqualStrings("", r.took(2));
    r.server.push = false;
    try testing.expectEqual(0, r.server.notifyEventsListChanged(r.sink()));
}

// ── who may, how many, how long ─────────────────────────────────────────────

test "authorize: on each poll, when a stream opens, and while it is open" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var gate: Gate = .{};
    var def = gate.hooked();
    def.authorize = Gate.authorize;
    try r.events.addType(def);
    const alice: mcp.AuthInfo = .{ .client_id = "cli", .subject = "alice" };
    const app: mcp.AuthInfo = .{ .client_id = "cli" };
    _ = try r.send(0, &alice, "1", "events/poll", "\"name\":\"x\"");
    try testing.expectEqualStrings("sub:alice", gate.principal[0..gate.principal_len]);
    try testing.expect(gate.had_auth);
    _ = try r.send(0, &app, "1", "events/poll", "\"name\":\"x\"");
    try testing.expectEqualStrings("client:cli", gate.principal[0..gate.principal_len]);
    try testing.expectEqual(2, gate.began);
    gate.refuse = ev.forbidden("not yours");
    try testing.expectEqualStrings(errorLine("\"code\":-32024,\"message\":\"not yours\""), try r.send(0, &alice, "1", "events/stream", "\"name\":\"x\""));
    try testing.expectEqual(2, gate.began); // refused before anything is set up
    gate.refuse = null;
    _ = try r.send(0, &alice, "1", "events/stream", "\"name\":\"x\"");
    _ = r.took(0);
    const asked = gate.asked;
    r.advance(59_999);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(asked, gate.asked);
    r.advance(1);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(asked + 1, gate.asked);
    try testing.expect(!gate.had_auth); // no request, no token
    try testing.expectEqualStrings("sub:alice", gate.principal[0..gate.principal_len]);
    gate.refuse = ev.forbidden("revoked");
    _ = r.took(0);
    r.advance(60_000);
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(notification("terminated", "\"error\":{\"code\":-32024,\"message\":\"revoked\"}") ++ close_1, r.took(0));

    const long: [ev.max_principal_len + 1]u8 = @splat('p');
    const huge: mcp.AuthInfo = .{ .client_id = "cli", .subject = &long };
    try testing.expect(std.mem.find(u8, try r.send(0, &huge, "1", "events/poll", "\"name\":\"x\""), "-32024") != null);
}

test "a stream ends with the token it was opened with, and gets nothing after it" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    const now_s = spec_time / 1000;
    const alice: mcp.AuthInfo = .{ .subject = "alice", .expires_at = now_s + 90 };
    const bob: mcp.AuthInfo = .{ .subject = "bob" };
    const never: mcp.AuthInfo = .{ .subject = "eve", .expires_at = std.math.maxInt(i64) };
    for ([_]*const mcp.AuthInfo{ &alice, &bob, &never }, 0..) |who, peer| {
        _ = try r.send(peer, who, "1", "events/stream", "\"name\":\"x\"");
        _ = r.took(peer);
    }
    r.advance(89_500);
    // Due when it expires.
    try testing.expectEqual(500, r.events.tick(r.sink()));
    try testing.expectEqual(3, try r.emit("x", "{}"));
    for (0..3) |peer| _ = r.took(peer);
    r.advance(499);
    try testing.expectEqual(3, try r.emit("x", "{}"));
    for (0..3) |peer| _ = r.took(peer);
    r.advance(1);
    try testing.expectEqual(2, try r.emit("x", "{}"));
    try testing.expectEqualStrings("", r.took(0));
    _ = r.events.tick(r.sink());
    try testing.expectEqualStrings(notification("terminated", "\"error\":{\"code\":-32024,\"message\":\"The access token has expired\"}") ++ close_1, r.took(0));
    try testing.expectEqual(2, r.events.subscriptionCount());
}

test "a client and a user of the same name are two principals" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_per_principal = 1 });
    defer r.deinit();
    try r.events.addType(simple);
    const user: mcp.AuthInfo = .{ .client_id = "cli", .subject = "alice" };
    const app: mcp.AuthInfo = .{ .client_id = "alice" };
    _ = try r.send(0, &user, "1", "events/stream", "\"name\":\"x\"");
    try testing.expect(std.mem.find(u8, try r.send(1, &app, "1", "events/stream", "\"name\":\"x\""), "events/active") != null);
    try testing.expect(std.mem.find(u8, try r.send(1, &app, "2", "events/stream", "\"name\":\"x\""), "-32025") != null);
}

test "poll leases: one per principal, name and arguments; renewed by a poll, ended by time or terminate" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .lease_ms = 10_000 });
    defer r.deinit();
    var gate: Gate = .{ .refuse_subscribe = .{ .code = ev.code.resource_exhausted, .message = "upstream full" } };
    try r.events.addType(gate.hooked());
    try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\""), "upstream full") != null);
    try testing.expectEqual(0, r.events.subscriptionCount());
    gate.refuse_subscribe = null;
    // The order of members and the number's spelling are not another subscription.
    const got = try r.poll("\"name\":\"x\",\"arguments\":{\"a\":{\"y\":[1,{\"q\":2,\"p\":1}],\"x\":null},\"b\":\"\\u0041\"}");
    try testing.expect(std.mem.find(u8, got, "\"nextPollMs\":5000") != null);
    const id = gate.last_id;
    r.advance(9_999);
    _ = try r.poll("\"name\":\"x\",\"arguments\":{\"b\":\"A\",\"a\":{\"x\":null,\"y\":[1,{\"p\":1,\"q\":2}]}}");
    try testing.expectEqual(1, gate.began);
    r.advance(9_999);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(0, gate.over);
    _ = try r.poll("\"name\":\"x\",\"arguments\":{\"b\":\"B\"}");
    try testing.expectEqual(2, gate.began);
    r.advance(1);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(1, gate.over);
    try testing.expectEqual(1, r.events.subscriptionCount());

    // Ended by the server: told once, then it begins anew.
    try testing.expectEqual(0, try r.events.terminate(r.sink(), "x", ev.forbidden("no"), id));
    try testing.expectEqual(0, try r.events.terminate(r.sink(), "nope", ev.forbidden("no"), null));
    try testing.expectEqual(1, try r.events.terminate(r.sink(), "x", .{ .code = ev.code.forbidden, .message = "over", .data_json = "{\"r\":1}" }, gate.last_id));
    try testing.expectEqual(0, try r.events.terminate(r.sink(), "x", ev.forbidden("again"), null));
    try testing.expectEqual(2, gate.over);
    try testing.expectEqualStrings(errorLine("\"code\":-32024,\"message\":\"over\",\"data\":{\"r\":1}"), try r.poll("\"name\":\"x\",\"arguments\":{\"b\":\"B\"}"));
    try testing.expectEqual(0, r.events.subscriptionCount());
    try testing.expectEqual(2, gate.over);
    _ = try r.poll("\"name\":\"x\",\"arguments\":{\"b\":\"B\"}");
    try testing.expectEqual(3, gate.began);
    try testing.expect(r.events.removeType(r.sink(), "x", .removed));
    try testing.expectEqual(3, gate.over);
}

test "quotas: in all, and for one principal" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_subscriptions = 3, .max_per_principal = 2 });
    defer r.deinit();
    try r.events.addType(simple);
    const alice: mcp.AuthInfo = .{ .client_id = "cli", .subject = "alice" };
    const bob: mcp.AuthInfo = .{ .client_id = "cli", .subject = "bob" };
    _ = try r.send(0, &alice, "1", "events/stream", "\"name\":\"x\"");
    _ = try r.send(0, &alice, "2", "events/stream", "\"name\":\"x\"");
    try testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":3,\"error\":{\"code\":-32025,\"message\":\"Too many subscriptions for this principal\",\"data\":{\"limit\":\"subscriptionsPerPrincipal\",\"max\":2}}}\n", try r.send(0, &alice, "3", "events/stream", "\"name\":\"x\""));
    _ = try r.send(0, &bob, "3", "events/stream", "\"name\":\"x\"");
    try testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":4,\"error\":{\"code\":-32025,\"message\":\"Too many subscriptions\",\"data\":{\"limit\":\"subscriptions\",\"max\":3}}}\n", try r.send(0, null, "4", "events/stream", "\"name\":\"x\""));
    // A poll of a type without hooks keeps no state and needs no place.
    try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\""), "\"result\"") != null);
    try testing.expectEqual(3, r.events.subscriptionCount());
}

test "1024 subscribers: one emit reaches all" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_per_principal = 1024 });
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .select = Pick.byTeam });
    for (0..1024) |i| {
        var buf: [16]u8 = undefined;
        _ = try r.send(0, null, try std.mem.print(&buf, "{d}", .{i}), "events/stream", "\"name\":\"x\",\"arguments\":{\"team\":\"a\"}");
    }
    _ = r.took(0);
    try testing.expectEqual(1024, try r.events.emit(r.sink(), "x", .{ .data = "{}", .key = "a" }));
    try testing.expectEqual(1024, std.mem.count(u8, r.took(0), "eventId"));
    try testing.expectEqual(0, try r.events.emit(r.sink(), "x", .{ .data = "{}", .key = "b" }));
}

// ── time stamps, memory, a model ────────────────────────────────────────────

test "timestamps" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    _ = try r.stream("\"name\":\"x\"");
    for ([_]i64{ 0, -1, 951_782_400_000, 1_709_251_199_999, 4_107_542_400_000, -62_135_596_800_000, 253_402_300_799_999 }, [_][]const u8{
        "1970-01-01T00:00:00Z",
        "1969-12-31T23:59:59.999Z",
        "2000-02-29T00:00:00Z",
        "2024-02-29T23:59:59.999Z",
        "2100-03-01T00:00:00Z",
        "0001-01-01T00:00:00Z",
        "9999-12-31T23:59:59.999Z",
    }) |ms, text| {
        _ = r.took(0);
        _ = try r.events.emit(r.sink(), "x", .{ .data = "{}", .time_ms = ms });
        const got = r.took(0);
        const at = std.mem.find(u8, got, "\"timestamp\":\"").? + 13;
        try testing.expectEqualStrings(text, got[at..std.mem.findScalarPos(u8, got, at, '"').?]);
    }
}

fn everything(gpa: std.mem.Allocator) !void {
    var r: Rig = undefined;
    try r.init(gpa, .{ .ring_events = 2 });
    defer r.deinit();
    var gate: Gate = .{};
    var s: Script = .{ .events = &.{.{ .id = "1", .data = "{}" }}, .next = "c1" };
    var def = gate.hooked();
    def.select = Pick.byTeam;
    // Hooks that began are over exactly once, whatever failed in between.
    defer std.debug.assert(gate.over <= gate.began);
    try r.events.addType(def);
    try r.events.addType(.{ .name = "checked", .title = "t", .description = "d", .meta_json = "{\"a\":1}", .check = Script.check, .ctx = &s });
    _ = try r.send(0, null, "1", "events/list", "");
    _ = try r.send(0, null, "1", "events/stream", "\"name\":\"x\",\"arguments\":{\"team\":\"secret\"}");
    _ = try r.send(1, null, "1", "events/stream", "\"name\":\"checked\",\"cursor\":\"c0\"");
    _ = try r.send(2, null, "1", "events/poll", "\"name\":\"x\"");
    _ = try r.events.emit(r.sink(), "x", .{ .data = "{\"a\":1}", .key = "secret", .meta_json = "{\"b\":2}" });
    s.next = "c2";
    s.truncated = true;
    r.channels[1].room = 0;
    r.advance(5000);
    _ = r.events.tick(r.sink()); // the truncation has no room, then the event
    r.channels[1].room = 200;
    _ = r.events.tick(r.sink());
    r.channels[1].room = std.math.maxInt(usize);
    _ = r.events.tick(r.sink());
    _ = try r.send(2, null, "1", "events/poll", "\"name\":\"x\",\"cursor\":\"e0000000000000abc.0\"");
    _ = try r.events.terminate(r.sink(), "x", ev.forbidden("no"), null);
    _ = try r.server.endSubscriptions(&r.channels[1].writer, 1);
    _ = r.events.removeType(r.sink(), "x", .removed);
    if (gate.over != gate.began) return error.TestUnexpectedResult;
}

test "out of memory anywhere is an error or a delay, never a leak or a double end" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            everything(gpa) catch |e| return switch (e) {
                // An answer that could not be built; `tick` and `emit` go on.
                error.OutOfMemory, error.WriteFailed => error.OutOfMemory,
                else => e,
            };
        }
    }.run, .{});
}

test "model: whatever the order of emits, polls and full transports, a client misses nothing it is not told of" {
    for (0..300) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const rand = prng.random();
        var r: Rig = undefined;
        try r.init(testing.allocator, .{ .ring_events = rand.intRangeAtMost(usize, 1, 8), .default_poll_events = 3 });
        defer r.deinit();
        try r.events.addType(simple);
        _ = try r.stream("\"name\":\"x\"");
        _ = r.took(0);
        var emitted: u64 = 0;
        // Per client: the number of the last event it knows of. 0 streams, 1 polls.
        var seen: [2]u64 = .{ 0, 0 };
        var cursor_buf: [64]u8 = undefined;
        var cursor: []const u8 = "e0000000000000abc.0";
        for (0..60) |_| switch (rand.uintLessThan(u8, 5)) {
            0, 1 => {
                emitted += 1;
                var buf: [32]u8 = undefined;
                _ = try r.emit("x", try std.mem.print(&buf, "{{\"n\":{d}}}", .{emitted}));
            },
            2 => _ = r.events.tick(r.sink()),
            3 => r.channels[0].room = if (rand.boolean()) std.math.maxInt(usize) else rand.uintLessThan(usize, 900),
            else => {
                var buf: [128]u8 = undefined;
                const got = try r.send(1, null, "1", "events/poll", try std.mem.print(&buf, "\"name\":\"x\",\"cursor\":\"{s}\"", .{cursor}));
                const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, got, .{});
                defer parsed.deinit();
                _ = r.took(1);
                const res = parsed.value.object.get("result").?.object;
                var gap = res.get("truncated").?.bool;
                for (res.get("events").?.array.items) |e| {
                    const n: u64 = @intCast(e.object.get("data").?.object.get("n").?.integer);
                    try testing.expect(if (gap) n > seen[1] + 1 else n == seen[1] + 1);
                    gap = false;
                    seen[1] = n;
                }
                try testing.expect(!gap);
                try testing.expectEqual(res.get("hasMore").?.bool, seen[1] < emitted);
                const c = res.get("cursor").?.string;
                @memcpy(cursor_buf[0..c.len], c);
                cursor = cursor_buf[0..c.len];
            },
        } else {
            r.channels[0].room = std.math.maxInt(usize);
            _ = r.events.tick(r.sink());
        }
        var gap = false;
        var lines = std.mem.tokenizeScalar(u8, r.took(0), '\n');
        while (lines.next()) |line| {
            const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, line, .{});
            defer parsed.deinit();
            const p = parsed.value.object.get("params").?.object;
            if (p.get("truncated")) |t| {
                try testing.expect(t.bool);
                gap = true;
                continue;
            }
            const n: u64 = @intCast(p.get("data").?.object.get("n").?.integer);
            try testing.expect(if (gap) n > seen[0] + 1 else n == seen[0] + 1);
            gap = false;
            seen[0] = n;
        }
        try testing.expectEqual(emitted, seen[0]);
    }
}

// ── edges a delta mutation run found untested ───────────────────────────────

test "cursor epochs start at random, and an object serves one server, a server one object" {
    const gpa = testing.allocator;
    var a: Events = try .init(gpa, testing.io, .{});
    defer a.deinit();
    var b: Events = try .init(gpa, testing.io, .{});
    defer b.deinit();
    try testing.expect(a.next_epoch != b.next_epoch);
    var one = mcp.Server.init(gpa, .{ .name = "t", .version = "1" });
    defer one.deinit();
    var two = mcp.Server.init(gpa, .{ .name = "t", .version = "1" });
    defer two.deinit();
    try a.attach(&one);
    try testing.expectError(error.AlreadyAttached, a.attach(&two));
    try testing.expectError(error.AlreadyAttached, b.attach(&one));
}

test "removeType and terminate leave other types alone; the longest line grows with the longest name" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    const none = r.events.maxLineBytes();
    try r.events.addType(simple);
    try testing.expectEqual(none + 6, r.events.maxLineBytes());
    try r.events.addType(.{ .name = "other", .description = "d" });
    try testing.expectEqual(none + 6 * 5, r.events.maxLineBytes());
    _ = try r.send(0, null, "1", "events/stream", "\"name\":\"other\"");
    // What the other stream still lacks is not sent by an `emit` of this type.
    r.channels[0].room = 0;
    try testing.expectEqual(0, try r.emit("other", "{}"));
    r.channels[0].room = std.math.maxInt(usize);
    try testing.expectEqual(0, try r.emit("x", "{}"));
    try testing.expectEqual(0, try r.events.terminate(r.sink(), "x", ev.forbidden("no"), null));
    try testing.expect(r.events.removeType(r.sink(), "x", .removed));
    try testing.expectEqual(1, r.events.subscriptionCount());
}

test "an event exactly as old as the ring and the client allow is still there" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .ring_age_ms = 1000 });
    defer r.deinit();
    try r.events.addType(simple);
    _ = try r.emit("x", "{}");
    r.advance(1000);
    const got = try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.0\"");
    try testing.expectEqual(1, std.mem.count(u8, got, "eventId"));
    try testing.expect(std.mem.find(u8, got, "\"truncated\":false") != null);
}

test "a heartbeat_ms below the floor is raised to it, and no client is granted more" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .heartbeat_ms = 1000 });
    defer r.deinit();
    try r.events.addType(simple);
    try testing.expect(std.mem.find(u8, try r.stream("\"name\":\"x\""), "\"heartbeatMs\":5000") != null);
    r.events.options.heartbeat_ms = 30_000;
    try testing.expect(std.mem.find(u8, try r.send(1, null, "1", "events/stream", "\"name\":\"x\",\"heartbeatMs\":60000"), "\"heartbeatMs\":30000") != null);
}

test "opening a stream: expired leases make room, a failed first write leaves nothing" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_subscriptions = 1, .lease_ms = 1000 });
    defer r.deinit();
    var gate: Gate = .{};
    try r.events.addType(gate.hooked());
    _ = try r.poll("\"name\":\"x\"");
    r.advance(1000);
    // No `tick` ran: the request itself ends the lease.
    try testing.expect(std.mem.find(u8, try r.stream("\"name\":\"x\""), "events/active") != null);
    try testing.expect(r.events.cancelStream(0, "1"));

    r.channels[0].room = 0;
    try testing.expectError(error.WriteFailed, r.stream("\"name\":\"x\""));
    try testing.expectEqual(0, r.events.subscriptionCount());

    // The first line fits, the replay behind it does not.
    r.channels[0].room = std.math.maxInt(usize);
    _ = try r.emit("x", "{}");
    r.channels[0].room = 250;
    try testing.expectError(error.WriteFailed, r.stream("\"name\":\"x\",\"cursor\":\"e0000000000000abc.0\""));
    try testing.expectEqual(0, r.events.subscriptionCount());
}

test "a new stream of an emit-fed type replays nothing without a cursor" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    _ = try r.emit("x", "{}");
    const got = try r.stream("\"name\":\"x\"");
    try testing.expectEqual(0, std.mem.count(u8, got, "eventId"));
    try testing.expectEqual(1000, r.events.tick(r.sink()));
    try testing.expectEqualStrings("", r.took(0)[got.len..]);
}

test "forgetPeer ends the streams of that peer only" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    _ = try r.send(0, null, "1", "events/stream", "\"name\":\"x\"");
    _ = try r.send(1, null, "1", "events/stream", "\"name\":\"x\"");
    r.server.forgetPeer(1);
    try testing.expectEqual(1, r.events.subscriptionCount());
}

test "events/list: a push-only type without push is not listed, and poll is offered only by who has it" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(.{ .name = "pushed", .description = "d", .poll = false });
    const with = try r.send(0, null, "1", "events/list", "");
    try testing.expect(std.mem.find(u8, with, "\"delivery\":[\"push\"]") != null);
    r.server.push = false;
    try testing.expect(std.mem.find(u8, try r.send(0, null, "1", "events/list", ""), "pushed") == null);
}

test "eventsListChanged is not granted by a server without events" {
    var server = mcp.Server.init(testing.allocator, .{ .name = "t", .version = "1" });
    defer server.deinit();
    server.push = true;
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try server.handleMessageAs("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"subscriptions/listen\",\"params\":{\"notifications\":{\"eventsListChanged\":true}," ++ meta_2026 ++ "}}", &aw.writer, 0, null);
    try testing.expect(std.mem.find(u8, aw.written(), "eventsListChanged") == null);
}

test "parameters a request cannot have" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const answer = try r.events.answerPoll(arena.allocator(), .{ .integer = 1 }, null);
    try testing.expectEqualStrings("Invalid params", answer.refused.message);
    const long: [ev.max_cursor_len + 1]u8 = @splat('e');
    try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\",\"cursor\":\"" ++ long ++ "\""), "Invalid cursor") != null);
    try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\",\"maxEvents\":-1.0"), "Invalid maxEvents") != null);
}

test "text that only looks like a cursor of this ring is not a position in it" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(simple);
    for (0..12) |_| _ = try r.emit("x", "{}");
    const own = try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.1\"");
    try testing.expect(std.mem.find(u8, own, "\"truncated\":false") != null);
    for ([_][]const u8{
        "e0000000000000abc.000000000000000000001",
        "x0000000000000abc.1",
        "e0000000000000abc 1",
        "e00000000000_0abc.1",
        "e0000000000000abc.1_0",
        "e0000000000000abc.+1",
    }) |cursor| {
        var buf: [128]u8 = undefined;
        const got = try r.poll(try std.mem.print(&buf, "\"name\":\"x\",\"cursor\":\"{s}\"", .{cursor}));
        try testing.expect(std.mem.find(u8, got, "\"truncated\":true") != null);
        try testing.expectEqual(0, std.mem.count(u8, got, "eventId"));
    }
}

test "leases: one per type; a renewed one keeps its id; a checked type suggests half the lease" {
    const Seen = struct {
        var ids: [4]u64 = undefined;
        var n: usize = 0;
        fn check(_: ?*anyopaque, c: *ev.Check) bool {
            ids[n] = c.subscriber.id;
            n += 1;
            c.next = "c";
            return true;
        }
        fn subscribe(_: ?*anyopaque, _: *const ev.Subscriber) ?mcp.ProtocolError {
            return null;
        }
    };
    Seen.n = 0;
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .lease_ms = 10_000 });
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .check = Seen.check, .on_subscribe = Seen.subscribe });
    try r.events.addType(.{ .name = "y", .description = "d", .check = Seen.check, .on_subscribe = Seen.subscribe });
    try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\""), "\"nextPollMs\":5000") != null);
    _ = try r.poll("\"name\":\"x\"");
    try testing.expectEqual(Seen.ids[0], Seen.ids[1]);
    try testing.expect(Seen.ids[0] != 0);
    _ = try r.poll("\"name\":\"y\"");
    try testing.expectEqual(2, r.events.subscriptionCount());
}

test "a caller without a principal is not the one who has a name" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_per_principal = 1 });
    defer r.deinit();
    try r.events.addType(simple);
    const alice: mcp.AuthInfo = .{ .subject = "alice" };
    _ = try r.send(0, &alice, "1", "events/stream", "\"name\":\"x\"");
    try testing.expect(std.mem.find(u8, try r.send(1, null, "1", "events/stream", "\"name\":\"x\""), "events/active") != null);
}

test "a check's cursor that is too long or not UTF-8 is an error" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    var s: Script = .{};
    try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
    const long: [ev.max_cursor_len + 1]u8 = @splat('c');
    for ([_][]const u8{ &long, "\xff" }) |next| {
        s.next = next;
        try testing.expect(std.mem.find(u8, try r.poll("\"name\":\"x\""), "no valid cursor") != null);
    }
    // Exactly as old as `maxAgeMs` allows is not too old.
    const one = [_]ev.Event{.{ .id = "1", .data = "{}", .time_ms = spec_time - 1000 }};
    s = .{ .events = &one, .next = "c" };
    const got = try r.poll("\"name\":\"x\",\"cursor\":\"c\",\"maxAgeMs\":1000");
    try testing.expectEqual(1, std.mem.count(u8, got, "eventId"));
    try testing.expect(std.mem.find(u8, got, "\"truncated\":false") != null);
}

test "what a select function hands back is checked unless it is the event itself" {
    const Change = struct {
        fn select(_: ?*anyopaque, _: std.mem.Allocator, _: *const ev.Subscriber, e: *ev.Event) bool {
            // The same start and a shorter end is not the same text.
            if (std.mem.eql(u8, e.key, "data")) e.data = e.data[0 .. e.data.len - 1];
            if (std.mem.eql(u8, e.key, "meta")) e.meta_json = e.meta_json[0 .. e.meta_json.len - 1];
            // Another text of the same length.
            if (std.mem.eql(u8, e.key, "other")) e.meta_json = "{\"b\":2}";
            return true;
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .select = Change.select });
    _ = try r.stream("\"name\":\"x\"");
    _ = r.took(0);
    for ([_][]const u8{ "data", "meta" }) |key| {
        try testing.expectEqual(0, try r.events.emit(r.sink(), "x", .{ .data = "{}", .meta_json = "{\"a\":1}", .key = key }));
    }
    try testing.expectEqualStrings("", r.took(0));
    try testing.expectEqual(2, r.problems[@backingInt(ev.Problem.invalid)]);
    try testing.expectEqual(1, try r.events.emit(r.sink(), "x", .{ .data = "{}", .meta_json = "{\"a\":1}", .key = "other" }));
    try testing.expect(std.mem.find(u8, r.took(0), "\"b\":2") != null);
}

test "an event's bounds hold for the text given and for the compact one" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_event_bytes = 20 });
    defer r.deinit();
    try r.events.addType(simple);
    // Over the limit as given, within it compact: the given one counts.
    try testing.expectError(error.EventTooLarge, r.emit("x", "{                    }"));
    try testing.expectError(error.EventTooLarge, r.events.emit(r.sink(), "x", .{ .data = "{                 }", .key = "ab" }));
    // Within it as given, over it compact.
    try testing.expectError(error.EventTooLarge, r.emit("x", "{\"a\":1e20}"));
    // An empty `_meta` is none.
    _ = try r.events.emit(r.sink(), "x", .{ .data = "{}", .meta_json = "{}" });
    try testing.expectEqual(null, std.mem.find(u8, try r.poll("\"name\":\"x\",\"cursor\":\"e0000000000000abc.0\""), "\"data\":{},\"_meta\""));
}

test "JSON nested or wide beyond the server's bounds is not taken from the application either" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .max_event_bytes = 64 * 1024 });
    defer r.deinit();
    try r.events.addType(simple);
    const depth = mcp.max_json_depth;
    const deep = "{\"a\":" ++ @as([depth]u8, @splat('[')) ++ @as([depth]u8, @splat(']')) ++ "}";
    try testing.expectError(error.InvalidEvent, r.emit("x", deep));
    var wide: std.Io.Writer.Allocating = .init(testing.allocator);
    defer wide.deinit();
    try wide.writer.writeByte('{');
    for (0..1001) |i| try wide.writer.print("{s}\"{d}\":0", .{ if (i == 0) "" else ",", i });
    try wide.writer.writeByte('}');
    try testing.expectError(error.InvalidEvent, r.emit("x", wide.written()));
    // An error's `data` nested too deep is left out; wrapping names it.
    _ = try r.stream("\"name\":\"x\"");
    _ = r.took(0);
    _ = try r.events.terminate(r.sink(), "x", .{ .code = 1, .message = "m", .data_json = deep }, null);
    try testing.expect(std.mem.find(u8, r.took(0), "\"message\":\"m\"}") != null);
    _ = try r.stream("\"name\":\"x\"");
    _ = r.took(0);
    _ = try r.events.terminate(r.sink(), "x", .{ .code = 1, .message = "m", .data_json = "[1]", .wrap_data = "w" }, null);
    try testing.expect(std.mem.find(u8, r.took(0), "\"data\":{\"w\":[1]}") != null);
}

test "authorize is repeated once an interval, and a tick says when" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .reauthorize_ms = 500 });
    defer r.deinit();
    var gate: Gate = .{};
    try r.events.addType(.{ .name = "x", .description = "d", .authorize = Gate.authorize, .ctx = &gate });
    _ = try r.stream("\"name\":\"x\"");
    try testing.expectEqual(500, r.events.tick(r.sink()));
    r.advance(500);
    _ = r.events.tick(r.sink());
    const asked = gate.asked;
    r.advance(1);
    try testing.expectEqual(499, r.events.tick(r.sink()));
    try testing.expectEqual(asked, gate.asked);
}

test "a stream that passed over what it lacked is behind no more" {
    const Gone = struct {
        fn select(ctx: ?*anyopaque, _: std.mem.Allocator, _: *const ev.Subscriber, _: *ev.Event) bool {
            const keep: *bool = @ptrCast(@alignCast(ctx.?));
            return keep.*;
        }
    };
    var keep = true;
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .select = Gone.select, .ctx = &keep });
    _ = try r.stream("\"name\":\"x\",\"heartbeatMs\":5000");
    r.channels[0].room = 0;
    _ = try r.emit("x", "{}");
    // By now it is not for this stream any more.
    keep = false;
    r.channels[0].room = std.math.maxInt(usize);
    _ = r.events.tick(r.sink());
    // Later one heartbeat does not fit, the next one does.
    r.channels[0].room = 0;
    r.advance(5000);
    _ = r.events.tick(r.sink());
    r.channels[0].room = std.math.maxInt(usize);
    r.advance(1000);
    _ = r.events.tick(r.sink());
    r.advance(5000);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(1, r.events.subscriptionCount());
    // And one that takes nothing from now on is let go.
    r.channels[0].room = 0;
    for (0..2) |_| {
        r.advance(5000);
        _ = r.events.tick(r.sink());
    }
    try testing.expectEqual(0, r.events.subscriptionCount());
}

test "an emit whose newest event is passed over does not count the stream" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d", .select = Pick.byTeam });
    _ = try r.stream("\"name\":\"x\",\"arguments\":{\"team\":\"a\"}");
    r.channels[0].room = 0;
    try testing.expectEqual(0, try r.events.emit(r.sink(), "x", .{ .data = "{}", .key = "a" }));
    r.channels[0].room = std.math.maxInt(usize);
    _ = r.took(0);
    try testing.expectEqual(0, try r.events.emit(r.sink(), "x", .{ .data = "{}", .key = "b" }));
    try testing.expectEqual(1, std.mem.count(u8, r.took(0), "eventId"));
}

test "a call of tick is bounded by what it sends and what it only looks at" {
    const Never = struct {
        fn select(_: ?*anyopaque, _: std.mem.Allocator, _: *const ev.Subscriber, _: *ev.Event) bool {
            return false;
        }
    };
    var r: Rig = undefined;
    try r.init(testing.allocator, .{});
    defer r.deinit();
    try r.events.addType(.{ .name = "x", .description = "d" });
    try r.events.addType(.{ .name = "none", .description = "d", .select = Never.select });
    var id_buf: [8]u8 = undefined;
    // 24 streams of two events of 30 KB each: over 1 MiB of lines.
    for (0..24) |i| _ = try r.send(0, null, try std.mem.print(&id_buf, "{d}", .{i}), "events/stream", "\"name\":\"x\"");
    r.channels[0].room = 0;
    const big = "{\"d\":\"" ++ @as([30_000]u8, @splat('a')) ++ "\"}";
    for (0..2) |_| _ = try r.emit("x", big);
    r.channels[0].room = std.math.maxInt(usize);
    _ = r.took(0);
    try testing.expectEqual(0, r.events.tick(r.sink()));
    try testing.expect(std.mem.count(u8, r.took(0), "eventId") < 48);
    while (r.events.tick(r.sink()) == 0) {}
    for (0..24) |i| try testing.expect(r.events.cancelStream(0, try std.mem.print(&id_buf, "{d}", .{i})));

    // 6 streams with 1000 events to pass over each: 256 counted for each.
    for (0..6) |i| _ = try r.send(1, null, try std.mem.print(&id_buf, "{d}", .{i}), "events/stream", "\"name\":\"none\"");
    r.channels[1].closed = true;
    for (0..1000) |_| _ = try r.emit("none", "{}");
    r.channels[1].closed = false;
    try testing.expectEqual(0, r.events.tick(r.sink()));
    while (r.events.tick(r.sink()) == 0) {}
}

test "what a check hands in counts into a tick's work, sent or not" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .check_interval_ms = 1000 });
    defer r.deinit();
    var s: Script = .{};
    try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
    var id_buf: [8]u8 = undefined;
    for (0..12) |i| _ = try r.send(0, null, try std.mem.print(&id_buf, "{d}", .{i}), "events/stream", "\"name\":\"x\"");
    // Ten events without an id each: left out, 200 KB of them looked at.
    const data = "{\"d\":\"" ++ @as([20_000]u8, @splat('a')) ++ "\"}";
    const unusable: [10]ev.Event = @splat(.{ .data = data });
    s = .{ .events = &unusable, .next = "c" };
    r.advance(1000);
    try testing.expectEqual(0, r.events.tick(r.sink()));
    try testing.expect(s.calls <= 6);
}

test "a truncation that had no room is told once, and no check runs before it went out" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .check_interval_ms = 1000 });
    defer r.deinit();
    var s: Script = .{};
    try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
    _ = try r.stream("\"name\":\"x\"");
    _ = r.took(0);
    s = .{ .next = "c1", .truncated = true };
    r.channels[0].room = 0;
    r.advance(1000);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(1, s.calls);
    r.advance(5000);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(1, s.calls);
    // It goes out, and the upstream is asked in the same call.
    r.channels[0].room = std.math.maxInt(usize);
    _ = r.events.tick(r.sink());
    try testing.expectEqual(2, s.calls);
    try testing.expectEqual(1, std.mem.count(u8, r.took(0), "events/active"));
}

test "a line that could not be kept is read again later, not at once" {
    for (0..200) |fail_at| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        var r: Rig = undefined;
        try r.init(failing.allocator(), .{ .check_interval_ms = 1000 });
        defer r.deinit();
        var s: Script = .{};
        try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
        _ = try r.stream("\"name\":\"x\"");
        s = .{ .next = "c1", .truncated = true };
        r.channels[0].room = 0;
        failing.fail_index = failing.alloc_index + fail_at;
        r.advance(1000);
        _ = r.events.tick(r.sink());
        const done = !failing.has_induced_failure;
        failing.fail_index = std.math.maxInt(usize);
        const calls = s.calls;
        r.advance(1);
        _ = r.events.tick(r.sink());
        try testing.expectEqual(calls, s.calls);
        if (done) break;
    }
}

test "what a slow client took is found again when the upstream cuts its pages elsewhere" {
    const data = "{\"d\":\"" ++ @as([100]u8, @splat('a')) ++ "\"}";
    const ab = [_]ev.Event{ .{ .id = "a", .data = data }, .{ .id = "b", .data = data }, .{ .id = "c", .data = data } };
    const de = [_]ev.Event{ .{ .id = "d", .data = data }, .{ .id = "e", .data = data } };
    // `has_more` false: from the start at once. True with room to ask for
    // more: ask for more first. True with nothing left to ask for: from the start.
    for ([_]struct { more: bool, page: usize, events: usize, ticks: usize }{
        .{ .more = false, .page = 100, .events = 3, .ticks = 1 },
        .{ .more = true, .page = 10, .events = 3, .ticks = 8 },
        .{ .more = true, .page = 3, .events = 3, .ticks = 1 },
    }) |case| {
        var r: Rig = undefined;
        try r.init(testing.allocator, .{ .default_poll_events = case.page, .check_interval_ms = 1000 });
        defer r.deinit();
        var s: Script = .{};
        try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
        _ = try r.stream("\"name\":\"x\"");
        _ = r.took(0);
        // Room for two of the three.
        s = .{ .events = ab[0..case.events], .next = "c1", .has_more = true };
        r.channels[0].room = 700;
        r.advance(1000);
        _ = r.events.tick(r.sink());
        try testing.expectEqual(2, std.mem.count(u8, r.took(0), "eventId"));
        s = .{ .events = &de, .next = "c2", .has_more = case.more };
        r.channels[0].room = std.math.maxInt(usize);
        for (0..case.ticks) |_| _ = r.events.tick(r.sink());
        const got = r.took(0);
        try testing.expect(std.mem.find(u8, got, "\"eventId\":\"d\"") != null);
    }
}

test "the number of events asked for follows what a client takes" {
    for ([_]usize{ 10, 20_000 }) |size| {
        var r: Rig = undefined;
        try r.init(testing.allocator, .{ .default_poll_events = 10, .check_interval_ms = 1000 });
        defer r.deinit();
        var log: Log = .{ .n = 0, .size = size };
        try r.events.addType(log.eventType());
        _ = try r.stream("\"name\":\"x\",\"cursor\":\"0\"");
        _ = r.took(0);
        // Room for one line: the second of the page does not fit.
        log.n = 60;
        r.channels[0].room = size + 300;
        r.advance(1000);
        _ = r.events.tick(r.sink());
        r.channels[0].room = std.math.maxInt(usize);
        _ = r.took(0);
        var handed = log.handed;
        const checks = log.checks;
        _ = r.events.tick(r.sink());
        try testing.expectEqual(2, log.handed - handed);
        var most: usize = 0;
        for (0..40) |_| {
            handed = log.handed;
            _ = r.events.tick(r.sink());
            most = @max(most, log.handed - handed);
        }
        // Small events: up to a whole page again. Large ones, where those two
        // already are half a page's bytes: no more than was taken.
        try testing.expectEqual(@as(usize, if (size == 10) 10 else 2), most);
        try testing.expect(log.checks > checks);
    }
}

test "a new checked stream is not asked again before its interval, and a kept line counts into a tick's work" {
    var r: Rig = undefined;
    try r.init(testing.allocator, .{ .check_interval_ms = 1000 });
    defer r.deinit();
    var s: Script = .{};
    try r.events.addType(.{ .name = "x", .description = "d", .check = Script.check, .ctx = &s });
    var id_buf: [8]u8 = undefined;
    for (0..16) |i| _ = try r.send(0, null, try std.mem.print(&id_buf, "{d}", .{i}), "events/stream", "\"name\":\"x\"");
    _ = r.took(0);
    while (r.events.tick(r.sink()) == 0) {}
    try testing.expectEqual(16, s.calls);
    // A line of 30 KB kept for each.
    const data = "{\"d\":\"" ++ @as([30_000]u8, @splat('a')) ++ "\"}";
    const one = [_]ev.Event{.{ .id = "1", .data = data }};
    s = .{ .events = &one, .next = "c" };
    r.channels[0].room = 0;
    r.advance(1000);
    while (r.events.tick(r.sink()) == 0) {}
    s = .{ .next = "c" };
    r.channels[0].room = std.math.maxInt(usize);
    try testing.expectEqual(0, r.events.tick(r.sink()));
    const sent = std.mem.count(u8, r.took(0), "eventId");
    try testing.expect(sent > 0 and sent < 16);
}
