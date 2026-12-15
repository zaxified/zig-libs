// SPDX-License-Identifier: MIT

//! The no-panic sweep (CONVENTIONS.md §8): what an answer from the server, a
//! call order or an allocation failure can do to the client, probed from
//! outside. Everything here runs out of memory at every allocation
//! (`checkAllAllocationFailures`: the call fails with `OutOfMemory` and leaks
//! nothing) or plays two tasks against one `Client`.

const std = @import("std");
const http = @import("http");
const matrix_json = @import("matrix-json");
const api = @import("api.zig");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");
const media = @import("media.zig");
const client = @import("client.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Client = client.Client;
const Refusal = client.Refusal;

const me = "@me:example.org";

// ── a scripted homeserver that tells what every call needs ──────────────────

const Server = struct {
    renewed: bool = false,
    /// Set by a test that wants a hook while a request is in flight.
    on_logout: ?*const fn (ctx: ?*anyopaque) void = null,
    on_logout_ctx: ?*anyopaque = null,

    fn options(s: *Server) client.Options {
        return .{ .http = .{ .round_tripper = .{ .ctx = s, .round_trip = roundTrip } } };
    }

    fn token(req: http.Client.RoundTripRequest) ?[]const u8 {
        for (req.headers) |h| if (std.mem.eql(u8, h.name, "Authorization")) return h.value;
        return null;
    }

    fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const s: *Server = @ptrCast(@alignCast(ctx.?));
        const path = req.url.path;
        if (std.mem.endsWith(u8, path, "/login")) return c.synthetic(.{ .body = "{\"user_id\":\"@me:example.org\",\"device_id\":\"DEV\",\"access_token\":\"A1\",\"refresh_token\":\"R1\"}" });
        if (std.mem.endsWith(u8, path, "/refresh")) {
            s.renewed = true;
            return c.synthetic(.{ .body = "{\"access_token\":\"A2\",\"refresh_token\":\"R2\"}" });
        }
        if (std.mem.endsWith(u8, path, "/logout")) {
            if (s.on_logout) |f| f(s.on_logout_ctx);
            return c.synthetic(.{ .body = "{}" });
        }
        if (std.mem.eql(u8, req.url.host, "cdn.example.net")) {
            return c.synthetic(.{ .headers = &.{
                .{ .name = "Content-Type", .value = "Text/Plain; charset=utf-8" },
                .{ .name = "Content-Disposition", .value = "inline; filename*=UTF-8''a%20b.txt" },
            }, .body = "hello" });
        }
        // Every other call needs the renewed token, and learns it the hard way.
        if (token(req)) |t| if (!std.mem.eql(u8, t, "Bearer A2") and std.mem.find(u8, path, "/media/") == null and std.mem.find(u8, path, "/sync") == null) {
            return c.synthetic(.{ .status = 401, .body = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"x\"}" });
        };
        if (std.mem.find(u8, path, "/media/download/") != null) {
            return c.synthetic(.{ .status = 307, .headers = &.{.{ .name = "Location", .value = "https://cdn.example.net/blob?x=1" }} });
        }
        if (std.mem.find(u8, path, "/media/thumbnail/") != null) {
            return c.synthetic(.{ .headers = &.{.{ .name = "Content-Type", .value = "image/png" }}, .body = "png" });
        }
        if (std.mem.endsWith(u8, path, "/media/config")) return c.synthetic(.{ .body = "{\"m.upload.size\":1000}" });
        if (std.mem.endsWith(u8, path, "/sync")) {
            return c.synthetic(.{ .body = "{\"next_batch\":\"n\",\"rooms\":{\"join\":{\"!r:example.org\":{\"timeline\":{\"events\":[" ++
                "{\"type\":\"m.room.member\",\"state_key\":\"@me:example.org\",\"content\":{\"membership\":\"join\",\"displayname\":\"Me\"}}]}}}}}" });
        }
        if (std.mem.find(u8, path, "/send/") != null) return c.synthetic(.{ .body = "{\"event_id\":\"$e\"}" });
        return c.synthetic(.{ .body = "{\"user_id\":\"@me:example.org\"}" });
    }
};

fn whoami(c: *Client, arena: Allocator, refusal: *Refusal) !void {
    var req = try api.whoami(c.gpa);
    defer req.deinit(c.gpa);
    _ = try c.call(arena, &req, refusal);
}

/// Every call of the client once, under a failing allocator.
fn wholeSession(gpa: Allocator) !void {
    var server: Server = .{};
    var c: Client = try .init(testing.io, gpa, "https://hs.example.org/base/", server.options());
    defer c.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var refusal: Refusal = undefined;

    try c.login(a, .{ .user = "me", .secret = .{ .password = "pw" } }, &refusal);
    {
        const s = (try c.session()).?;
        defer c.freeSession(s);
        try c.restore(s);
    }
    try whoami(&c, a, &refusal); // 401, renewal, repetition
    try testing.expect(server.renewed);

    var rs: rooms.Rooms = try .init(gpa, me);
    defer rs.deinit();
    const response = try c.syncOnce(a, .{ .since = null, .timeout_ms = 0 }, &refusal);
    try rs.apply(response);
    var snap: std.Io.Writer.Allocating = .init(gpa);
    defer snap.deinit();
    rs.snapshot(&snap.writer) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory,
        else => |e| return e,
    };

    var txn: [Client.txn_id_length]u8 = undefined;
    _ = try c.sendEvent(a, "!r:example.org", "m.room.message", c.newTxnId(&txn), .{ .object = .empty }, &refusal);
    _ = try c.uploadLimit(a, &refusal);

    var buf: [64]u8 = undefined;
    var out: std.Io.Writer = .fixed(&buf);
    const got = try c.download(a, "mxc://example.org/AbC", .{ .file_name = "x y" }, &out, 64, &refusal);
    try testing.expectEqualStrings("text/plain", got.content_type);
    try testing.expectEqualStrings("hello", out.buffered());
    var out2: std.Io.Writer = .fixed(&buf);
    _ = try c.thumbnail(a, "mxc://example.org/AbC", .{ .width = 10, .height = 10 }, &out2, 64, &refusal);

    try c.logout(a, &refusal);
    try testing.expectEqual(null, try c.session());
}

test "every call of a session runs out of memory at every allocation and leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, wholeSession, .{});
}

fn discovery(gpa: Allocator) !void {
    const Answers = struct {
        fn roundTrip(_: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
            if (std.mem.eql(u8, req.url.host, "a.example")) return c.synthetic(.{ .body = "{\"m.homeserver\":{\"base_url\":\"https://m.example.org/x/\"}}" });
            return c.synthetic(.{ .status = 404 });
        }
    };
    var h: http.Client = .init(testing.io, gpa, .{ .round_tripper = .{ .ctx = null, .round_trip = Answers.roundTrip } });
    defer h.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    try testing.expectEqualStrings("https://m.example.org/x", try client.discover(&h, arena.allocator(), "a.example"));
    try testing.expectEqualStrings("https://b.example:8448", try client.discover(&h, arena.allocator(), "b.example:8448"));
}

test "discovery runs out of memory at every allocation and leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, discovery, .{});
}

// ── the request builders ────────────────────────────────────────────────────

fn builders(gpa: Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const content = try matrix_json.parse(arena.allocator(), "{\"body\":\"a\",\"n\":[1,{\"x\":null}]}", .{});
    const made = [_]api.Error!api.Request{
        api.versions(gpa),
        api.loginFlows(gpa),
        api.login(gpa, .{ .user = "me", .secret = .{ .password = "p" }, .device_id = "D", .device_name = "N" }),
        api.login(gpa, .{ .user = "me", .secret = .{ .token = "t" } }),
        api.refresh(gpa, "r"),
        api.logout(gpa),
        api.whoami(gpa),
        api.sync(gpa, .{ .since = "s", .filter = "{}", .full_state = true, .set_presence = .offline }),
        api.createFilter(gpa, me, content),
        api.setAccountData(gpa, me, "m.direct", content),
        api.accountData(gpa, me, "m.direct"),
        api.sendToDevice(gpa, "m.x", "t", content),
        api.createRoom(gpa, content),
        api.join(gpa, "#a:example.org", &.{ "one.example", "two.example" }),
        api.leave(gpa, "!r:e"),
        api.forget(gpa, "!r:e"),
        api.invite(gpa, "!r:e", me),
        api.sendEvent(gpa, "!r:e", "m.x", "t", content),
        api.sendState(gpa, "!r:e", "m.x", "", content),
        api.sendState(gpa, "!r:e", "m.x", me, content),
        api.redact(gpa, "!r:e", "$e", "t", "why"),
        api.messages(gpa, "!r:e", .{ .from = "f", .to = "t", .filter = "{}" }),
        api.members(gpa, "!r:e"),
        api.typing(gpa, "!r:e", me, 5),
        api.receipt(gpa, "!r:e", "$e", .read),
        api.download(gpa, "mxc://example.org/AbC", .{ .file_name = "x", .timeout_ms = 5 }),
        api.thumbnail(gpa, "mxc://example.org/AbC", .{ .width = 1, .height = 2, .method = .crop, .animated = true }),
        api.upload(gpa, "f"),
        api.mediaConfig(gpa),
    };
    var first: ?anyerror = null;
    for (made) |m| {
        var r = m catch |err| {
            first = first orelse err;
            continue;
        };
        r.deinit(gpa);
    }
    if (first) |err| return err;
}

test "the request builders run out of memory at every allocation and leak nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, builders, .{});
}

// ── the readers of answers ──────────────────────────────────────────────────

fn readers(gpa: Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const text = "{\"next_batch\":\"n\",\"rooms\":{\"join\":{\"!r:e\":{\"summary\":{\"m.heroes\":[\"@a:e\"]},\"state\":{\"events\":[" ++
        "{\"type\":\"m.room.name\",\"state_key\":\"\",\"content\":{\"name\":\"N\"}}]},\"timeline\":{\"prev_batch\":\"p\",\"events\":[" ++
        "{\"type\":\"m.room.member\",\"state_key\":\"@a:e\",\"content\":{\"membership\":\"join\",\"displayname\":\"A\"}}]}}},\"invite\":{\"!i:e\":{\"invite_state\":{\"events\":[]}}}}," ++
        "\"to_device\":{\"events\":[{\"type\":\"m.x\",\"content\":{}}]},\"device_lists\":{\"changed\":[\"@a:e\"]},\"device_one_time_keys_count\":{\"x\":1},\"device_unused_fallback_key_types\":[\"x\"]}";
    const value = try matrix_json.parse(a, text, .{});
    const response = try sync.parse(a, value);
    var rs: rooms.Rooms = try .init(gpa, me);
    defer rs.deinit();
    try rs.apply(response);
    _ = try sync.parsePage(a, try matrix_json.parse(a, "{\"chunk\":[{\"type\":\"m.x\",\"content\":{}}],\"state\":[],\"end\":\"e\"}", .{}));
    _ = try rs.get("!r:e").?.stateContent(a, "m.room.name", "");
    _ = try media.contentType(a, "Image/PNG; charset=x");
    _ = try media.disposition(a, "inline; filename*=UTF-8''a%20b; filename=\"c\"");
    _ = try media.safeFileName(a, "a/b");
    _ = try Refusal.parse(a, 429, "3", "{\"errcode\":\"M_X\",\"error\":\"e\",\"retry_after_ms\":5}");
    _ = try client.wellKnownBase(a, "{\"m.homeserver\":{\"base_url\":\"https://m.example.org\"}}");
}

test "the readers of answers run out of memory at every allocation and leak nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, readers, .{});
}

// ── two tasks, one client ───────────────────────────────────────────────────

test "a logout that finishes after another login does not end that login" {
    const Hook = struct {
        c: *Client,
        fn run(ctx: ?*anyopaque) void {
            const h: *@This() = @ptrCast(@alignCast(ctx.?));
            // Another task logs in while the logout is on the wire.
            h.c.restore(.{ .user_id = me, .device_id = "NEW", .access_token = "B1" }) catch unreachable;
        }
    };
    var server: Server = .{};
    var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org", server.options());
    defer c.deinit();
    var hook: Hook = .{ .c = &c };
    server.on_logout = Hook.run;
    server.on_logout_ctx = &hook;
    try c.restore(.{ .user_id = me, .device_id = "OLD", .access_token = "A2" });
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var refusal: Refusal = undefined;
    try c.logout(arena.allocator(), &refusal);
    const s = (try c.session()) orelse return error.NewLoginWasEnded;
    defer c.freeSession(s);
    try testing.expectEqualStrings("NEW", s.device_id);
}

// ── what the caller puts in a request ───────────────────────────────────────

test "text that is not UTF-8 inside content is refused, not sent as an array of numbers" {
    const gpa = testing.allocator;
    const bad: std.json.Value = .{ .string = "\xff" };
    var object: std.json.ObjectMap = .empty;
    defer object.deinit(gpa);
    try object.put(gpa, "body", bad);
    const content: std.json.Value = .{ .object = object };
    try testing.expectError(error.InvalidArgument, api.sendEvent(gpa, "!r:e", "m.x", "t", content));
    try testing.expectError(error.InvalidArgument, api.sendState(gpa, "!r:e", "m.x", "", content));
    try testing.expectError(error.InvalidArgument, api.createRoom(gpa, content));
    try testing.expectError(error.InvalidArgument, api.setAccountData(gpa, me, "m.x", content));
    try testing.expectError(error.InvalidArgument, api.createFilter(gpa, me, content));
    try testing.expectError(error.InvalidArgument, api.sendToDevice(gpa, "m.x", "t", content));
}

// ── how much memory an answer can cost ─────────────────────────────────────

const Canned = struct {
    status: u16 = 200,
    body: []const u8,

    fn roundTrip(ctx: ?*anyopaque, c: *http.Client, _: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const s: *Canned = @ptrCast(@alignCast(ctx.?));
        return c.synthetic(.{ .status = s.status, .body = s.body });
    }

    fn open(s: *Canned, extra: client.Options) !Client {
        var o = extra;
        o.http.round_tripper = .{ .ctx = s, .round_trip = roundTrip };
        var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org", o);
        errdefer c.deinit();
        try c.restore(.{ .user_id = me, .device_id = "D", .access_token = "A1" });
        return c;
    }
};

fn manyZeros(n: usize) ![]u8 {
    const text = try testing.allocator.alloc(u8, 2 * n + 1);
    for (0..n) |i| {
        text[2 * i] = if (i == 0) '[' else ',';
        text[2 * i + 1] = '0';
    }
    text[2 * n] = ']';
    return text;
}

test "an answer whose tree would hold more than the budget is refused, one that fits is read" {
    const text = try manyZeros(100_000); // 200 KB of text, ~20 MB as std.json holds it
    defer testing.allocator.free(text);
    var canned: Canned = .{ .body = text };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var refusal: Refusal = undefined;

    var small = try canned.open(.{ .max_answer_memory = 1 << 20 });
    defer small.deinit();
    try testing.expectError(error.AnswerTooBig, whoami(&small, arena.allocator(), &refusal));

    var enough = try canned.open(.{ .max_answer_memory = 64 << 20 });
    defer enough.deinit();
    try whoami(&enough, arena.allocator(), &refusal);

    // The text limit is its own: more than that is `BodyTooLarge`, as before.
    var short = try canned.open(.{ .max_response = 1000 });
    defer short.deinit();
    try testing.expectError(error.BodyTooLarge, whoami(&short, arena.allocator(), &refusal));
}

test "the largest answer read is max_response bytes: that many are read, one more is not" {
    const text = try manyZeros(3); // "[0,0,0]"
    defer testing.allocator.free(text);
    var canned: Canned = .{ .body = text };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var refusal: Refusal = undefined;
    var exact = try canned.open(.{ .max_response = text.len });
    defer exact.deinit();
    try whoami(&exact, arena.allocator(), &refusal);
    var less = try canned.open(.{ .max_response = text.len - 1 });
    defer less.deinit();
    try testing.expectError(error.BodyTooLarge, whoami(&less, arena.allocator(), &refusal));
}

test "the budget refuses at its limit, counts nothing back, and tells itself from the child's end" {
    const Budget = @import("budget.zig").Budget;
    var b: Budget = .init(testing.allocator, 100);
    const a = b.allocator();
    const one = try a.alloc(u8, 60);
    try testing.expectError(error.OutOfMemory, a.alloc(u8, 41));
    try testing.expect(b.exceeded);
    b.exceeded = false;
    // An arena keeps what was "freed", so the count does not go down either.
    a.free(one);
    try testing.expectEqual(60, b.used);
    try testing.expectError(error.OutOfMemory, a.alloc(u8, 41));
    const two = try a.alloc(u8, 40); // exactly the limit
    try testing.expectEqual(100, b.used);
    try testing.expect(!a.resize(two, 41));
    a.free(two);
    // The child failing is not the budget's doing.
    var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var c: Budget = .init(failing.allocator(), 100);
    try testing.expectError(error.OutOfMemory, c.allocator().alloc(u8, 1));
    try testing.expect(!c.exceeded);
}

test "lists growing alternately over an arena stay within the budget's reach" {
    // Each growth leaves the old block in the arena (it takes back the last
    // allocation only). A count that went down on free would let the arena
    // grow to a multiple of the limit; this one stops it. The arena reserves
    // up to 1.4x what was requested (measured on std.json trees, 0.17.1), so
    // that is the bound, with the one block of a list as slack for the node
    // that the last request opened.
    const Budget = @import("budget.zig").Budget;
    const limit = 1 << 20;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var b: Budget = .init(arena.allocator(), limit);
    const gpa = b.allocator();
    var x: std.ArrayList(u64) = .empty;
    var y: std.ArrayList(u64) = .empty;
    var refused = false;
    for (0..400_000) |i| {
        x.append(gpa, i) catch {
            refused = true;
            break;
        };
        y.append(gpa, i) catch {
            refused = true;
            break;
        };
    }
    try testing.expect(refused);
    try testing.expect(b.exceeded);
    try testing.expect(b.used <= limit);
    const reach = limit + limit * 2 / 5 + @sizeOf(u64) * x.capacity;
    try testing.expect(arena.queryCapacity() <= reach);
}

test "an error answer is read up to a small limit and no further" {
    const pad = try testing.allocator.alloc(u8, 200 * 1024);
    defer testing.allocator.free(pad);
    @memset(pad, 'x');
    const body = try std.fmt.allocPrint(testing.allocator, "{{\"errcode\":\"M_FORBIDDEN\",\"error\":\"{s}\"}}", .{pad});
    defer testing.allocator.free(body);
    var canned: Canned = .{ .status = 403, .body = body };
    var c = try canned.open(.{});
    defer c.deinit();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var refusal: Refusal = undefined;
    try testing.expectError(error.Refused, whoami(&c, arena.allocator(), &refusal));
    try testing.expectEqual(403, refusal.status);
    try testing.expectEqualStrings("", refusal.errcode);
    // One that fits is read as ever.
    var small: Canned = .{ .status = 403, .body = "{\"errcode\":\"M_FORBIDDEN\",\"error\":\"no\"}" };
    var d = try small.open(.{});
    defer d.deinit();
    try testing.expectError(error.Refused, whoami(&d, arena.allocator(), &refusal));
    try testing.expectEqualStrings("M_FORBIDDEN", refusal.errcode);
}

test "an event built by hand with a content that is no object has no text" {
    const e: sync.Event = .{ .kind = "m.x", .sender = null, .state_key = null, .event_id = null, .origin_server_ts = null, .content = .null, .raw = .null };
    try testing.expectEqual(null, e.text("body"));
}

test "a Value that has no JSON text is refused by every builder that takes one" {
    const gpa = testing.allocator;
    var deep: std.json.Value = .null;
    var arrays: [api.max_value_depth + 2]std.json.Array = undefined;
    var made: usize = 0;
    defer for (arrays[0..made]) |*a| a.deinit();
    for (&arrays) |*a| {
        a.* = .init(gpa);
        made += 1;
        try a.append(deep);
        deep = .{ .array = a.* };
    }
    const bad = [_]std.json.Value{
        .{ .float = std.math.nan(f64) },
        .{ .float = std.math.inf(f64) },
        .{ .number_string = "1.e5" },
        .{ .number_string = "" },
        .{ .number_string = "01" },
        .{ .number_string = "1 " },
        deep,
    };
    for (bad) |v| {
        try testing.expectError(error.InvalidArgument, api.sendEvent(gpa, "!r:e", "m.x", "t", v));
        try testing.expectError(error.InvalidArgument, api.createRoom(gpa, v));
    }
    var keys: std.json.ObjectMap = .empty;
    defer keys.deinit(gpa);
    try keys.put(gpa, "\xff", .null);
    try testing.expectError(error.InvalidArgument, api.sendEvent(gpa, "!r:e", "m.x", "t", .{ .object = keys }));
    for ([_][]const u8{ "0", "-0", "1.5", "-12e+3", "1E5", "0.25e-2" }) |t| {
        var r = try api.sendEvent(gpa, "!r:e", "m.x", "t", .{ .number_string = t });
        r.deinit(gpa);
    }
    var r = try api.sendEvent(gpa, "!r:e", "m.x", "t", .{ .float = 2.5 });
    r.deinit(gpa);
}

test "a Value nested max_value_depth deep is accepted, one level more is refused" {
    const gpa = testing.allocator;
    const n = api.max_value_depth;
    inline for (.{ true, false }) |is_array| {
        var arrays: [n + 1]std.json.Array = undefined;
        var maps: [n + 1]std.json.ObjectMap = undefined;
        var made: usize = 0;
        defer for (0..made) |i| if (is_array) arrays[i].deinit() else maps[i].deinit(gpa);
        var v: std.json.Value = .null;
        for (0..n + 1) |i| {
            if (is_array) {
                arrays[i] = .init(gpa);
                made += 1;
                try arrays[i].append(v);
                v = .{ .array = arrays[i] };
            } else {
                maps[i] = .empty;
                made += 1;
                try maps[i].put(gpa, "k", v);
                v = .{ .object = maps[i] };
            }
            if (i + 1 == n) {
                var r = try api.sendEvent(gpa, "!r:e", "m.x", "t", v);
                r.deinit(gpa);
            }
        }
        try testing.expectError(error.InvalidArgument, api.sendEvent(gpa, "!r:e", "m.x", "t", v));
    }
}

test "number_string is a JSON number (RFC 8259) or it is refused" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "0", "-0", "7", "10", "1.5", "0.1e2", "1e5", "1e+5", "1e-5", "1E5", "-1.5E-10" }) |t| {
        var r = try api.sendEvent(gpa, "!r:e", "m.x", "t", .{ .number_string = t });
        r.deinit(gpa);
    }
    for ([_][]const u8{ "", "-", "+1", "01", "-01", ".5", "-.5", "1.", "1.e5", "1e", "1e+", "1e-", "e5", "1e5.5", "0x1", " 1", "1 ", "1-" }) |t| {
        try testing.expectError(error.InvalidArgument, api.sendEvent(gpa, "!r:e", "m.x", "t", .{ .number_string = t }));
    }
}
