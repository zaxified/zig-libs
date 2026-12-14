// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for matrix-client: `MATRIX_CLIENT_FUZZ=<runs>[,<first
//! seed>]` (testkit's driver; `_ONLY` selects a harness).
//!
//!   - `matrix-client-rooms`: random `/sync` responses, checked against a list of
//!     members kept on the side: who is in the room, whose name needs the user
//!     ID, that encryption stays, that a response applied twice is applied once.
//!   - `matrix-client-snapshot`: rooms from random responses written out and read
//!     back equal, then the bytes damaged (checksum right or wrong): refused or
//!     read, and what was read can be written and read again.
//!   - `matrix-client-damaged`: the same text with bytes damaged: refused or
//!     applied, never a trap or a leak. Read as an error answer and a page too.
//!   - `matrix-client-oauth-callback`: redirects made of parameters right, wrong,
//!     missing and repeated, in random order and encoding: the outcome is the one
//!     that the list of them says. Then with bytes damaged.
//!   - `matrix-client-oauth-metadata`: server metadata with every required value
//!     there or not: accepted exactly when all are. Then damaged: what is accepted
//!     has only addresses that a request may go to.
//!   - `matrix-client-oauth-tokens`: whole logins and renewals with random answers of
//!     the token endpoint: a whole session, or the old one, or none.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const matrix_json = @import("matrix-json");
const api = @import("api.zig");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");
const client = @import("client.zig");
const oauth = @import("oauth.zig");
const http = @import("http");
const snapshot_test = @import("snapshot_test.zig");

const driver = testkit.fuzz.driver;
const Allocator = std.mem.Allocator;

const me = "@me:e";
const room_id = "!r:e";
const users = [_][]const u8{ me, "@a:e", "@b:e", "@c:e" };
/// Every second one reads like the one before.
const names = [_][]const u8{ "Al", "a l", "Bo", "\\u200bBO", "", "x@y" };
const same = [_]?u8{ 0, 0, 1, 1, null, 2 };
const memberships = [_][]const u8{ "join", "invite", "leave", "ban", "knock" };

const Model = struct {
    membership: [users.len]?usize = @splat(null),
    name: [users.len]usize = @splat(0),
    encrypted: bool = false,
    title: usize = 0,
    in: rooms.Membership = .left,
    known: bool = false,

    fn clear(m: *Model) void {
        m.membership = @splat(null);
        m.title = 0;
    }

    fn present(m: Model, i: usize) bool {
        return if (m.membership[i]) |k| k < 2 else false;
    }
};

const Out = std.ArrayList(u8);

fn event(src: anytype, a: Allocator, out: *Out, m: *Model, preview: bool, counts: bool) !void {
    if (out.items[out.items.len - 1] != '[') try out.append(a, ',');
    switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => {
            const t = src.index(3);
            try out.print(a, "{{\"type\":\"m.room.name\",\"state_key\":\"\",\"content\":{{\"name\":\"{s}\"}}}}", .{([_][]const u8{ "", "One", "Two" })[t]});
            if (counts) m.title = t;
        },
        1 => {
            try out.appendSlice(a, "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m\"}}");
            if (counts and !preview) m.encrypted = true;
        },
        2 => try out.appendSlice(a, "{\"type\":\"m.room.message\",\"event_id\":\"$e\",\"content\":{\"body\":\"hi\"}}"),
        else => {
            const u = src.index(users.len);
            const k = src.index(memberships.len);
            const n = src.index(names.len);
            try out.print(a, "{{\"type\":\"m.room.member\",\"state_key\":\"{s}\",\"content\":{{\"membership\":\"{s}\",\"displayname\":\"{s}\"}}}}", .{ users[u], memberships[k], names[n] });
            if (counts) {
                m.membership[u] = k;
                m.name[u] = n;
            }
        },
    }
}

fn events(src: anytype, a: Allocator, out: *Out, m: *Model, preview: bool, counts: bool) !void {
    try out.appendSlice(a, "{\"events\":[");
    for (0..src.index(5)) |_| try event(src, a, out, m, preview, counts);
    try out.appendSlice(a, "]}");
}

fn response(src: anytype, a: Allocator, out: *Out, m: *Model) !void {
    const in: rooms.Membership = switch (src.valueRangeAtMost(u8, 0, 7)) {
        0 => .invited,
        1 => .knocked,
        2 => .left,
        else => .joined,
    };
    const preview = in == .invited or in == .knocked;
    if (preview or m.in == .invited or m.in == .knocked) m.clear();
    m.in = in;
    m.known = true;
    const key: []const u8, const state: []const u8 = switch (in) {
        .invited => .{ "invite", "invite_state" },
        .knocked => .{ "knock", "knock_state" },
        .left => .{ "leave", "state" },
        .joined => .{ "join", "state" },
    };
    try out.print(a, "{{\"next_batch\":\"n\",\"rooms\":{{\"{s}\":{{\"" ++ room_id ++ "\":{{", .{key});
    const after = !preview and src.value(bool);
    try out.print(a, "\"{s}\":", .{if (after) "state_after" else state});
    try events(src, a, out, m, preview, true);
    if (!preview) {
        // With `state_after` the timeline says nothing about the state.
        try out.appendSlice(a, ",\"timeline\":");
        try events(src, a, out, m, false, !after);
        if (after) driver.hit("state-after");
    }
    try out.appendSlice(a, "}}}}");
}

fn check(s: *const rooms.Rooms, m: Model) !void {
    const r = s.get(room_id).?;
    try testing.expectEqual(m.in, r.membership);
    try testing.expectEqual(m.encrypted, r.encryption != null);
    try testing.expectEqualStrings(([_][]const u8{ "", "One", "Two" })[m.title], r.name orelse "");
    var known: usize = 0;
    for (users, 0..) |user, i| {
        const k = m.membership[i] orelse continue;
        known += 1;
        try testing.expectEqualStrings(memberships[k], @tagName(r.members.get(user).?.membership));
        var buf: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try r.writeMemberName(&w, user);
        const id = same[m.name[i]] orelse {
            try testing.expectEqualStrings(user, w.buffered());
            continue;
        };
        var clash = id == 2;
        for (0..users.len) |j| if (j != i and m.present(j) and same[m.name[j]] == id) {
            clash = true;
        };
        try testing.expectEqual(clash, std.mem.endsWith(u8, w.buffered(), ")"));
        if (clash) driver.hit("name-with-id") else driver.hit("name-alone");
    }
    try testing.expectEqual(known, r.members.count());
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.writeName(&w, me);
    try testing.expect(w.buffered().len != 0);
}

fn fuzzRooms(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var s: rooms.Rooms = try .init(gpa, me);
    defer s.deinit();
    var m: Model = .{};
    for (0..src.valueRangeAtMost(u8, 1, 5)) |_| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var text: Out = .empty;
        try response(src, a, &text, &m);
        const r = try sync.parse(a, try matrix_json.parse(a, text.items, .{}));
        try testing.expectEqual(0, r.skipped);
        try s.apply(r);
        if (src.value(bool)) {
            try s.apply(r);
            driver.hit("twice");
        }
        try check(&s, m);
    }
}

fn fuzzSnapshot(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var s: rooms.Rooms = try .init(gpa, me);
    defer s.deinit();
    var m: Model = .{};
    for (0..src.valueRangeAtMost(u8, 1, 4)) |_| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var text: Out = .empty;
        try response(src, a, &text, &m);
        try s.apply(try sync.parse(a, try matrix_json.parse(a, text.items, .{})));
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try s.snapshot(&out.writer);
    var back = try rooms.Rooms.restore(gpa, me, out.written());
    defer back.deinit();
    try snapshot_test.expectSame(&s, &back);
    driver.hit("restored");

    // Damage the body.
    const body = try gpa.dupe(u8, out.written()[0 .. out.written().len - 4]);
    defer gpa.free(body);
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        const at = src.index(body.len);
        body[at] = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => 0,
            1 => 0xff,
            2 => body[at] ^ (@as(u8, 1) << @intCast(src.index(8))),
            else => src.value(u8),
        };
    }
    const cut = if (src.value(bool)) body.len else src.index(body.len + 1);
    const checksummed = src.value(bool);
    const bytes = if (checksummed) try snapshot_test.seal(gpa, body[0..cut]) else try gpa.dupe(u8, body[0..cut]);
    defer gpa.free(bytes);
    var damaged = rooms.Rooms.restore(gpa, me, bytes) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {
            if (checksummed) driver.hit("refused-body") else driver.hit("refused-unsealed");
            return;
        },
    };
    defer damaged.deinit();
    driver.hit("accepted-damaged");
    var again: std.Io.Writer.Allocating = .init(gpa);
    defer again.deinit();
    try damaged.snapshot(&again.writer);
    var second = try rooms.Rooms.restore(gpa, me, again.written());
    defer second.deinit();
    try snapshot_test.expectSame(&damaged, &second);
}

fn fuzzDamaged(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var text: Out = .empty;
    var m: Model = .{};
    try response(src, a, &text, &m);
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        const c = if (src.value(bool)) "{}[],:\"\\0123456789aejs@!#$ \x00\xff"[src.index(28)] else src.value(u8);
        const at = src.index(text.items.len);
        if (src.value(bool)) text.items[at] = c else _ = text.orderedRemove(at);
    }
    try feed(gpa, text.items);
}

/// Anything the network may bring.
fn feed(gpa: Allocator, text: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    _ = try client.Refusal.parse(a, 400, text[0..@min(text.len, 4)], text);
    _ = try client.Refusal.parseOAuth(a, 400, text[0..@min(text.len, 4)], text);
    _ = client.wellKnownBase(a, text) catch {};
    var refusal: client.Refusal = undefined;
    for ([_]oauth.ResponseMode{ .query, .fragment }) |mode| {
        gpa.free(authorization(mode, false).code(gpa, a, text, &refusal) catch continue);
    }
    const value = matrix_json.parse(a, text, .{ .duplicate_keys = .last }) catch return driver.hit("no-json");
    _ = sync.parsePage(a, value) catch {};
    try checkMetadata(a, value);
    const r = sync.parse(a, value) catch return driver.hit("refused");
    if (r.skipped != 0) driver.hit("skipped");
    driver.hit("applied");
    var s: rooms.Rooms = try .init(gpa, me);
    defer s.deinit();
    try s.apply(r);
    for (s.map.values()) |room| {
        var w: std.Io.Writer.Allocating = .init(gpa);
        defer w.deinit();
        try room.writeName(&w.writer, me);
    }
}

// ── OAuth 2.0 ───────────────────────────────────────────────────────────────

const login_state: [43]u8 = @splat('s');

/// Never deinitialized: nothing in it is allocated.
fn authorization(mode: oauth.ResponseMode, names_issuer: bool) oauth.Authorization {
    return .{
        .gpa = undefined,
        .url = "",
        .device_id = "AAABBBCCCDDD",
        .client_id = "c",
        .redirect_uri = "http://127.0.0.1:1/cb",
        .response_mode = mode,
        .issuer = "https://e/",
        .names_issuer = names_issuer,
        .token_endpoint = "https://e/token",
        .revocation_endpoint = "https://e/revoke",
        .state = login_state,
        .verifier = @splat('v'),
    };
}

/// `text` with some characters as `%XX`, those that have a meaning always.
fn encode(src: anytype, a: Allocator, out: *Out, text: []const u8) !void {
    for (text) |ch| {
        if (std.mem.findScalar(u8, "&=%+#? ", ch) != null or ch >= 0x80 or ch < 0x20 or src.index(8) == 0) {
            try out.print(a, "%{X:0>2}", .{ch});
        } else try out.append(a, ch);
    }
}

fn fuzzCallback(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const mode: oauth.ResponseMode = if (src.value(bool)) .query else .fragment;
    const names_issuer = src.index(4) == 0;
    const login = authorization(mode, names_issuer);

    const Parameter = enum { state, code, @"error", error_description, iss, other };
    const values = [_][]const []const u8{
        &.{ &login_state, &login_state, &login_state, "", "s", login_state[0..42] ++ "t", &(login_state ++ "s".*) },
        &.{ "abc", "a b/c+d&e=%", "" },
        &.{ "access_denied", "server_error", "", "a\x1bb", "a\"b" },
        &.{ "No.", "a\\b", "" },
        &.{ "https://e/", "https://e/", "https://evil/", "" },
        &.{"x"},
    };
    var seen: [values.len]?[]const u8 = @splat(null);
    var twice = false;
    var parameters: Out = .empty;
    for (0..src.valueRangeAtMost(u8, 1, 6)) |_| {
        // Mostly what belongs there.
        const p: Parameter = @fromBackingInt(@intCast(if (src.index(3) == 0) src.index(values.len) else src.index(2)));
        const i: usize = @backingInt(p);
        const v = values[i][src.index(values[i].len)];
        if (seen[i] != null and p != .other) twice = true;
        seen[i] = v;
        if (parameters.items.len != 0) try parameters.append(a, '&');
        try encode(src, a, &parameters, @tagName(p));
        try parameters.append(a, '=');
        try encode(src, a, &parameters, v);
    }
    const in_query = (src.index(8) != 0) == (mode == .query);
    const text = try std.mem.concat(a, u8, &.{ if (src.value(bool)) "/cb" else "http://127.0.0.1:1/cb", if (in_query) "?" else "#", parameters.items });

    const field = struct {
        fn f(s: []const ?[]const u8, p: Parameter) ?[]const u8 {
            return s[@backingInt(p)];
        }
    }.f;
    const right = if (field(&seen, .state)) |s| std.mem.eql(u8, s, &login_state) else false;
    const issuer_ok = if (field(&seen, .iss)) |iss| std.mem.eql(u8, iss, "https://e/") else !names_issuer;
    var refusal: client.Refusal = .{ .status = 1 };
    if (login.code(gpa, a, text, &refusal)) |code| {
        defer gpa.free(code);
        driver.hit("code");
        try testing.expect(in_query == (mode == .query) and right and !twice and issuer_ok and field(&seen, .@"error") == null);
        try testing.expectEqualStrings(field(&seen, .code).?, code);
        try testing.expect(code.len != 0);
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        error.StateMismatch => {
            driver.hit("state");
            try testing.expect(in_query != (mode == .query) or !right or twice);
        },
        error.Refused => {
            driver.hit("refused-login");
            try testing.expect(right and !twice and issuer_ok);
            try testing.expectEqualStrings(field(&seen, .@"error").?, refusal.errcode);
            try testing.expectEqual(0, refusal.status);
        },
        error.MalformedAnswer => {
            driver.hit("malformed-login");
            const code = field(&seen, .code) orelse "";
            const errcode = field(&seen, .@"error");
            try testing.expect(right);
            try testing.expect(twice or !issuer_ok or (errcode == null and code.len == 0) or (errcode != null and !std.mem.startsWith(u8, errcode.?, "access") and !std.mem.startsWith(u8, errcode.?, "server")));
        },
    }

    const damaged = try a.dupe(u8, text);
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| damaged[src.index(damaged.len)] = src.value(u8);
    gpa.free(login.code(gpa, a, damaged, &refusal) catch |err| return if (err == error.OutOfMemory) err);
}

/// What was accepted can be requested, opened and printed.
fn checkMetadata(a: Allocator, value: std.json.Value) !void {
    const m = oauth.Metadata.parse(a, value, false) catch |err| return if (err == error.OutOfMemory) err;
    driver.hit("metadata");
    for ([_]?[]const u8{ m.issuer, m.authorization_endpoint, m.token_endpoint, m.revocation_endpoint, m.registration_endpoint, m.device_authorization_endpoint, m.account_management_uri }) |uri| {
        const u = try http.Url.parse(uri orelse continue);
        try testing.expectEqual(http.Url.Scheme.https, u.scheme);
        for (uri.?) |ch| try testing.expect(ch > 0x20 and ch < 0x7f and std.mem.findScalar(u8, "\"<>\\^`{|}#", ch) == null);
    }
    _ = m.accountUrl(a, null, "D") catch |err| if (err == error.OutOfMemory) return err;
}

fn fuzzMetadata(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const Field = struct { []const u8, []const u8, bool };
    const bad_uris = [_][]const u8{ "\"http://e/x\"", "\"https://e/ x\"", "\"https://e/#x\"", "\"//e/x\"", "\"\"", "1", "null", "\"https://u@e/\"", "\"https://e/\\u0007\"" };
    const fields = [_]Field{
        .{ "issuer", "\"https://e/\"", true },
        .{ "authorization_endpoint", "\"https://e/a?b=c\"", true },
        .{ "token_endpoint", "\"https://e/t\"", true },
        .{ "revocation_endpoint", "\"https://e:8448/r\"", true },
        .{ "registration_endpoint", "\"HTTPS://e/c\"", true },
        .{ "device_authorization_endpoint", "\"https://[::1]/d\"", false },
        .{ "account_management_uri", "\"https://e/m\"", false },
    };
    const lists = [_]struct { []const u8, []const []const u8, usize }{
        .{ "response_types_supported", &.{"code"}, 1 },
        .{ "grant_types_supported", &.{ "authorization_code", "refresh_token", oauth.device_grant }, 2 },
        .{ "response_modes_supported", &.{ "query", "fragment" }, 2 },
        .{ "code_challenge_methods_supported", &.{"S256"}, 1 },
        .{ "prompt_values_supported", &.{"create"}, 0 },
        .{ "account_management_actions_supported", &.{"org.matrix.profile"}, 0 },
    };
    var good = true;
    var text: Out = .empty;
    try text.appendSlice(a, "{\"x\":0");
    // One slip in a whole document is enough.
    const slip = src.index(40);
    var at: usize = 0;
    for (fields) |f| {
        const name, const uri, const required = f;
        defer at += 1;
        if (at == slip) {
            const missing = src.value(bool);
            if (!missing or required) good = false;
            if (missing) continue;
        }
        try text.print(a, ",\"{s}\":{s}", .{ name, if (at == slip) bad_uris[src.index(bad_uris.len)] else uri });
    }
    for (lists) |l| {
        const name, const items, const required = l;
        defer at += 1;
        if (at == slip and src.value(bool)) {
            good = false;
            try text.print(a, ",\"{s}\":{s}", .{ name, ([_][]const u8{ "1", "\"code\"", "[1]", "{}", "null" })[src.index(5)] });
            continue;
        }
        const gone = if (at == slip) src.index(items.len) else items.len;
        if (gone < required) good = false;
        try text.print(a, ",\"{s}\":[\"x\"", .{name});
        for (items, 0..) |item, i| if (i != gone) try text.print(a, ",\"{s}\"", .{item});
        try text.append(a, ']');
    }
    try text.append(a, '}');
    const value = try matrix_json.parse(a, text.items, .{});
    const accepted = if (oauth.Metadata.parse(a, value, false)) |_| true else |err| if (err == error.OutOfMemory) return err else false;
    try testing.expectEqual(good, accepted);
    if (!good) driver.hit("metadata-refused");
    try checkMetadata(a, value);

    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| text.items[src.index(text.items.len)] = src.value(u8);
    try checkMetadata(a, matrix_json.parse(a, text.items, .{}) catch |err| return if (err == error.OutOfMemory) err);
}

const metadata_text = "{\"issuer\":\"https://e/\",\"authorization_endpoint\":\"https://e/a\",\"token_endpoint\":\"https://e/token\",\"revocation_endpoint\":\"https://e/revoke\",\"registration_endpoint\":\"https://e/c\"," ++
    "\"response_types_supported\":[\"code\"],\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],\"response_modes_supported\":[\"query\",\"fragment\"],\"code_challenge_methods_supported\":[\"S256\"]}";

fn fuzzTokens(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    const Server = struct {
        src: *S,
        a: Allocator,
        renewing: bool,
        /// What the last answer of the token endpoint was worth.
        whole: bool = false,
        refused: bool = false,
        renewed: bool = false,
        revoked: u32 = 0,

        fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.endsWith(u8, req.url.path, "/auth_metadata")) return c.synthetic(.{ .body = metadata_text });
            if (std.mem.endsWith(u8, req.url.path, "/revoke")) {
                s.revoked += 1;
                return c.synthetic(.{ .body = "" });
            }
            if (std.mem.endsWith(u8, req.url.path, "/token")) return s.tokens(c) catch error.OutOfMemory;
            if (s.renewing and !s.renewed) return c.synthetic(.{ .status = 401, .body = if (s.src.value(bool)) "{\"errcode\":\"M_UNKNOWN_TOKEN\"}" else "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"soft_logout\":true}" });
            return c.synthetic(.{ .body = "{\"user_id\":\"@a:e\",\"device_id\":\"AAABBBCCCDDD\"}" });
        }

        fn tokens(s: *@This(), c: *http.Client) !http.Client.Response {
            s.renewed = true;
            switch (s.src.index(6)) {
                0 => {
                    s.refused = true;
                    const status = ([_]u16{ 400, 401, 403, 429, 500, 302 })[s.src.index(6)];
                    return c.synthetic(.{ .status = status, .body = ([_][]const u8{ "{\"error\":\"invalid_grant\"}", "<html>", "", "{\"error\":1}" })[s.src.index(4)] });
                },
                1 => {
                    var bytes: [64]u8 = undefined;
                    const n = s.src.index(bytes.len);
                    for (bytes[0..n]) |*b| b.* = s.src.value(u8);
                    return c.synthetic(.{ .body = bytes[0..n] });
                },
                else => {},
            }
            const good_access = s.src.index(6) != 0;
            const good_type = s.src.index(6) != 0;
            const access: []const u8 = if (good_access) "\"A2\"" else ([_][]const u8{ "\"\"", "\"a b\"", "1", "\"a\\n\"" })[s.src.index(4)];
            const kind: []const u8 = if (good_type) ([_][]const u8{ "\"Bearer\"", "\"bearer\"" })[s.src.index(2)] else ([_][]const u8{ "\"mac\"", "null", "\"Bearer \"" })[s.src.index(3)];
            const more = ([_][]const u8{ "", ",\"refresh_token\":\"R2\"", ",\"expires_in\":-1e400", ",\"refresh_token\":3" })[s.src.index(4)];
            s.whole = good_access and good_type;
            return c.synthetic(.{ .body = try s.a.print("{{\"access_token\":{s},\"token_type\":{s}{s}}}", .{ access, kind, more }) });
        }
    };
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var server: Server = .{ .src = src, .a = a, .renewing = src.value(bool) };
    var c: client.Client = try .init(testing.io, gpa, "https://hs", .{ .http = .{ .round_tripper = .{ .ctx = &server, .round_trip = Server.roundTrip } } });
    defer c.deinit();
    try c.restore(.{ .user_id = "@a:e", .device_id = "AAABBBCCCDDD", .access_token = "A1", .refresh_token = "R1", .client_id = "c" });
    var refusal: client.Refusal = undefined;
    const outcome: client.OAuthError!void = if (server.renewing) renewal: {
        var req = try api.whoami(gpa);
        defer req.deinit(gpa);
        break :renewal if (c.call(a, &req, &refusal)) |_| {} else |err| err;
    } else c.finishOAuth(a, &authorization(.query, false), "/cb?code=x&state=" ++ login_state, &refusal);
    const now = try c.session();
    defer if (now) |s| c.freeSession(s);
    if (outcome) |_| {
        driver.hit("new-tokens");
        try testing.expect(server.whole);
        try testing.expectEqualStrings("A2", now.?.access_token);
        try testing.expectEqualStrings("c", now.?.client_id.?);
        try testing.expectEqual(0, server.revoked);
    } else |err| switch (err) {
        error.OutOfMemory => return err,
        error.LoggedOut => {
            driver.hit("logged-out");
            try testing.expect(server.renewing and server.refused and now == null);
        },
        else => {
            driver.hit("old-session");
            try testing.expect(!server.whole);
            try testing.expectEqualStrings("A1", now.?.access_token);
            try testing.expectEqualStrings("R1", now.?.refresh_token.?);
        },
    }
}

const harnesses = .{
    .{ fuzzRooms, "matrix-client-rooms" },
    .{ fuzzSnapshot, "matrix-client-snapshot" },
    .{ fuzzDamaged, "matrix-client-damaged" },
    .{ fuzzCallback, "matrix-client-oauth-callback" },
    .{ fuzzMetadata, "matrix-client-oauth-metadata" },
    .{ fuzzTokens, "matrix-client-oauth-tokens" },
};

test "fuzz driver: MATRIX_CLIENT_FUZZ" {
    // Not `try run` one after another: that ends at the first one `_ONLY` leaves out.
    var ran = false;
    inline for (harnesses) |h| {
        if (driver.run(h[0], .{ .prefix = "MATRIX_CLIENT_FUZZ", .name = h[1], .scale = 1 })) {
            ran = true;
        } else |err| if (err != error.SkipZigTest) return err;
    }
    if (!ran) return error.SkipZigTest;
}

test "fuzz harnesses: the first seeds pass in the suite" {
    inline for (harnesses) |h| for (0..1000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        h[0](driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print(h[1] ++ " seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    };
}

const corpus = [_][]const u8{
    testkit.fuzz.seed("{\"next_batch\":\"n\",\"rooms\":{\"join\":{\"!r:e\":{\"timeline\":{\"events\":[]}}}}}"),
    testkit.fuzz.seed("{\"errcode\":\"M_UNKNOWN_TOKEN\",\"soft_logout\":true}"),
    testkit.fuzz.seed("/cb?code=x&state=" ++ login_state),
    testkit.fuzz.seed(metadata_text[0..300]),
    testkit.fuzz.seed("{\"m.homeserver\":{\"base_url\":\"https://e\"}}"),
};

test "fuzz: raw text as any answer" {
    const Run = struct {
        fn one(_: void, s: *testing.Smith) !void {
            var buf: [300]u8 = undefined;
            try feed(testing.allocator, buf[0..s.slice(&buf)]);
        }
    };
    try testing.fuzz({}, Run.one, .{ .corpus = &corpus });
}
