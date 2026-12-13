// SPDX-License-Identifier: MIT

//! Requests of the client-server API (specification v1.19) as data: method,
//! target and JSON body. Nothing is sent here.
//!
//! A `Value` given by the caller is checked before it is written: text in
//! strings and keys must be UTF-8 (std would write any other as an array of
//! numbers), a float must be finite, a `number_string` a JSON number, and the
//! nesting at most `max_value_depth`; anything else is `error.InvalidArgument`.
//!
//! Every part of a path that comes from outside is percent-encoded, so a room
//! alias with `/` or `#` in it cannot reach another endpoint.

const std = @import("std");
const http = @import("http");
const matrix_json = @import("matrix-json");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

pub const Request = struct {
    method: http.Method,
    /// Path and query, to be put behind the homeserver's base URL.
    target: []u8,
    body: ?[]u8 = null,
    /// Send the access token with it.
    authenticated: bool = true,
    /// How long the server may hold the request before it answers.
    wait_ms: u32 = 0,

    /// Wipes the body: it may hold a password or a refresh token.
    pub fn deinit(r: *Request, gpa: Allocator) void {
        gpa.free(r.target);
        if (r.body) |b| {
            std.crypto.secureZero(u8, b);
            gpa.free(b);
        }
        r.* = undefined;
    }
};

/// `InvalidArgument`: an empty or dot-only path part, text that is not UTF-8, or
/// a `Value` that has no JSON text (see `checkValue`).
pub const Error = Allocator.Error || error{InvalidArgument};

// ── without an account ──────────────────────────────────────────────────────

pub fn versions(gpa: Allocator) Error!Request {
    return open(try get(gpa, &.{.{ .lit = "/_matrix/client/versions" }}, &.{}));
}

pub fn loginFlows(gpa: Allocator) Error!Request {
    return open(try get(gpa, &.{.{ .lit = v3 ++ "login" }}, &.{}));
}

pub const Login = struct {
    /// A full user ID or its localpart.
    user: []const u8,
    /// A password, or with `token` a login token (`m.login.token`).
    secret: union(enum) { password: []const u8, token: []const u8 },
    /// The device to log in again as (after a soft logout); null makes a new one.
    device_id: ?[]const u8 = null,
    /// Name of a new device, as the user's other devices will show it.
    device_name: ?[]const u8 = null,
    /// Ask for an access token that expires and a refresh token.
    refresh_token: bool = true,
};

/// Send it with `Client.login`, which keeps the answer's tokens and wipes it.
pub fn login(gpa: Allocator, l: Login) Error!Request {
    const common = .{
        .device_id = l.device_id,
        .initial_device_display_name = l.device_name,
        .refresh_token = l.refresh_token,
    };
    try utf8(&.{ l.user, l.device_id orelse "", l.device_name orelse "" });
    return open(switch (l.secret) {
        .password => |password| blk: {
            try utf8(&.{password});
            break :blk try send(gpa, .post, &.{.{ .lit = v3 ++ "login" }}, .{
                .type = "m.login.password",
                .identifier = .{ .type = "m.id.user", .user = l.user },
                .password = password,
                .device_id = common.device_id,
                .initial_device_display_name = common.initial_device_display_name,
                .refresh_token = common.refresh_token,
            });
        },
        .token => |token| blk: {
            try utf8(&.{token});
            break :blk try send(gpa, .post, &.{.{ .lit = v3 ++ "login" }}, .{
                .type = "m.login.token",
                .token = token,
                .device_id = common.device_id,
                .initial_device_display_name = common.initial_device_display_name,
                .refresh_token = common.refresh_token,
            });
        },
    });
}

/// `Client.call` does this by itself.
pub fn refresh(gpa: Allocator, refresh_token: []const u8) Error!Request {
    try utf8(&.{refresh_token});
    return open(try send(gpa, .post, &.{.{ .lit = v3 ++ "refresh" }}, .{ .refresh_token = refresh_token }));
}

// ── account ─────────────────────────────────────────────────────────────────

pub fn logout(gpa: Allocator) Error!Request {
    return send(gpa, .post, &.{.{ .lit = v3 ++ "logout" }}, empty);
}

pub fn whoami(gpa: Allocator) Error!Request {
    return get(gpa, &.{.{ .lit = v3 ++ "account/whoami" }}, &.{});
}

pub const Presence = enum { offline, online, unavailable };

pub const Sync = struct {
    /// `next_batch` of the response before; null for everything.
    since: ?[]const u8 = null,
    /// How long the server waits for news. 0 answers at once.
    timeout_ms: u32 = 30_000,
    /// A filter ID, or a filter as JSON text.
    filter: ?[]const u8 = null,
    full_state: bool = false,
    set_presence: Presence = .online,
};

/// Asks for `state_after` (v1.16), which leaves no doubt about the state after
/// a gap; `sync.parse` reads the answer of a server that does not know it too.
pub fn sync(gpa: Allocator, s: Sync) Error!Request {
    var number: [10]u8 = undefined;
    var r = try get(gpa, &.{.{ .lit = v3 ++ "sync" }}, &.{
        .{ "since", s.since },
        .{ "timeout", std.fmt.bufPrint(&number, "{d}", .{s.timeout_ms}) catch unreachable },
        .{ "filter", s.filter },
        .{ "full_state", if (s.full_state) "true" else null },
        .{ "set_presence", if (s.set_presence == .online) null else @tagName(s.set_presence) },
        .{ "use_state_after", "true" },
    });
    r.wait_ms = s.timeout_ms;
    return r;
}

pub fn createFilter(gpa: Allocator, user_id: []const u8, filter: Value) Error!Request {
    try checkValue(filter);
    return send(gpa, .post, &.{ .{ .lit = v3 ++ "user/" }, .{ .seg = user_id }, .{ .lit = "/filter" } }, filter);
}

pub fn setAccountData(gpa: Allocator, user_id: []const u8, kind: []const u8, content: Value) Error!Request {
    try checkValue(content);
    return send(gpa, .put, &.{ .{ .lit = v3 ++ "user/" }, .{ .seg = user_id }, .{ .lit = "/account_data/" }, .{ .seg = kind } }, content);
}

pub fn accountData(gpa: Allocator, user_id: []const u8, kind: []const u8) Error!Request {
    return get(gpa, &.{ .{ .lit = v3 ++ "user/" }, .{ .seg = user_id }, .{ .lit = "/account_data/" }, .{ .seg = kind } }, &.{});
}

/// `to`: user ID → device ID → content.
pub fn sendToDevice(gpa: Allocator, kind: []const u8, txn_id: []const u8, to: Value) Error!Request {
    try checkValue(to);
    return send(gpa, .put, &.{ .{ .lit = v3 ++ "sendToDevice/" }, .{ .seg = kind }, .{ .lit = "/" }, .{ .seg = txn_id } }, .{ .messages = to });
}

// ── rooms ───────────────────────────────────────────────────────────────────

/// `options` is the body as the specification gives it (`name`, `invite`,
/// `preset`, `initial_state`, …).
pub fn createRoom(gpa: Allocator, options: Value) Error!Request {
    try checkValue(options);
    return send(gpa, .post, &.{.{ .lit = v3 ++ "createRoom" }}, options);
}

/// `via`: servers to join through, for a room the homeserver is not in.
pub fn join(gpa: Allocator, room_id_or_alias: []const u8, via: []const []const u8) Error!Request {
    const max_via = 16;
    if (via.len > max_via) return error.InvalidArgument;
    var query: [max_via]Pair = undefined;
    for (via, query[0..via.len]) |server, *q| q.* = .{ "via", server };
    return sendQuery(gpa, .post, &.{ .{ .lit = v3 ++ "join/" }, .{ .seg = room_id_or_alias } }, query[0..via.len], empty);
}

pub fn leave(gpa: Allocator, room_id: []const u8) Error!Request {
    return send(gpa, .post, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/leave" } }, empty);
}

/// Gives up the history of a room already left.
pub fn forget(gpa: Allocator, room_id: []const u8) Error!Request {
    return send(gpa, .post, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/forget" } }, empty);
}

pub fn invite(gpa: Allocator, room_id: []const u8, user_id: []const u8) Error!Request {
    try utf8(&.{user_id});
    return send(gpa, .post, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/invite" } }, .{ .user_id = user_id });
}

/// Sending the same `txn_id` again makes no second event.
pub fn sendEvent(gpa: Allocator, room_id: []const u8, kind: []const u8, txn_id: []const u8, content: Value) Error!Request {
    try checkValue(content);
    return send(gpa, .put, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/send/" }, .{ .seg = kind }, .{ .lit = "/" }, .{ .seg = txn_id } }, content);
}

pub fn sendState(gpa: Allocator, room_id: []const u8, kind: []const u8, state_key: []const u8, content: Value) Error!Request {
    try checkValue(content);
    if (state_key.len == 0) return send(gpa, .put, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/state/" }, .{ .seg = kind } }, content);
    return send(gpa, .put, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/state/" }, .{ .seg = kind }, .{ .lit = "/" }, .{ .seg = state_key } }, content);
}

pub fn redact(gpa: Allocator, room_id: []const u8, event_id: []const u8, txn_id: []const u8, reason: ?[]const u8) Error!Request {
    try utf8(&.{reason orelse ""});
    return send(gpa, .put, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/redact/" }, .{ .seg = event_id }, .{ .lit = "/" }, .{ .seg = txn_id } }, .{ .reason = reason });
}

pub const Messages = struct {
    /// `prev_batch` of a timeline, or `end` of the page before.
    from: ?[]const u8 = null,
    to: ?[]const u8 = null,
    direction: enum { backwards, forwards } = .backwards,
    limit: u32 = 20,
    filter: ?[]const u8 = null,
};

pub fn messages(gpa: Allocator, room_id: []const u8, m: Messages) Error!Request {
    var number: [10]u8 = undefined;
    return get(gpa, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/messages" } }, &.{
        .{ "dir", if (m.direction == .backwards) "b" else "f" },
        .{ "from", m.from },
        .{ "to", m.to },
        .{ "limit", std.fmt.bufPrint(&number, "{d}", .{m.limit}) catch unreachable },
        .{ "filter", m.filter },
    });
}

/// Who is in the room; needed in full before a message is encrypted when the
/// sync filter loads members lazily.
pub fn members(gpa: Allocator, room_id: []const u8) Error!Request {
    return get(gpa, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/members" } }, &.{});
}

/// `timeout_ms` null: stopped typing.
pub fn typing(gpa: Allocator, room_id: []const u8, user_id: []const u8, timeout_ms: ?u32) Error!Request {
    return send(gpa, .put, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/typing/" }, .{ .seg = user_id } }, .{ .typing = timeout_ms != null, .timeout = timeout_ms });
}

pub const Receipt = enum {
    /// Seen by everyone in the room.
    read,
    /// Seen by the user's own devices only.
    private,

    fn text(r: Receipt) []const u8 {
        return switch (r) {
            .read => "m.read",
            .private => "m.read.private",
        };
    }
};

pub fn receipt(gpa: Allocator, room_id: []const u8, event_id: []const u8, kind: Receipt) Error!Request {
    return send(gpa, .post, &.{ .{ .lit = v3 ++ "rooms/" }, .{ .seg = room_id }, .{ .lit = "/receipt/" }, .{ .lit = kind.text() }, .{ .lit = "/" }, .{ .seg = event_id } }, empty);
}

// ── media (authenticated, v1.11) ────────────────────────────────────────────

const v1 = "/_matrix/client/v1/";

pub const Download = struct {
    /// Asks the server to name the file so (`Content-Disposition`).
    file_name: ?[]const u8 = null,
    /// How long the server may wait for content that is not uploaded yet
    /// (its default: 20 s).
    timeout_ms: ?u32 = null,
};

/// `mxc` is `mxc://server/id`; any other text is `error.InvalidArgument`. Send
/// it with `Client.download`: the answer is not JSON.
pub fn download(gpa: Allocator, mxc: []const u8, d: Download) Error!Request {
    const uri = matrix_json.MxcUri.parse(mxc) catch return error.InvalidArgument;
    var number: [10]u8 = undefined;
    const query: []const Pair = &.{.{ "timeout_ms", timeoutText(&number, d.timeout_ms) }};
    var r = if (d.file_name) |name| blk: {
        try utf8(&.{name});
        break :blk try get(gpa, &.{ .{ .lit = v1 ++ "media/download/" }, .{ .seg = uri.server }, .{ .lit = "/" }, .{ .seg = uri.media_id }, .{ .lit = "/" }, .{ .seg = name } }, query);
    } else try get(gpa, &.{ .{ .lit = v1 ++ "media/download/" }, .{ .seg = uri.server }, .{ .lit = "/" }, .{ .seg = uri.media_id } }, query);
    r.wait_ms = d.timeout_ms orelse default_media_wait_ms;
    return r;
}

pub const Thumbnail = struct {
    /// The size wanted; the server never returns less unless the content is smaller.
    width: u32,
    height: u32,
    method: ?enum { crop, scale } = null,
    /// Null: the server's default (no animation).
    animated: ?bool = null,
    timeout_ms: ?u32 = null,
};

pub fn thumbnail(gpa: Allocator, mxc: []const u8, t: Thumbnail) Error!Request {
    const uri = matrix_json.MxcUri.parse(mxc) catch return error.InvalidArgument;
    var w: [10]u8 = undefined;
    var h: [10]u8 = undefined;
    var number: [10]u8 = undefined;
    var r = try get(gpa, &.{ .{ .lit = v1 ++ "media/thumbnail/" }, .{ .seg = uri.server }, .{ .lit = "/" }, .{ .seg = uri.media_id } }, &.{
        .{ "width", std.fmt.bufPrint(&w, "{d}", .{t.width}) catch unreachable },
        .{ "height", std.fmt.bufPrint(&h, "{d}", .{t.height}) catch unreachable },
        .{ "method", if (t.method) |m| @tagName(m) else null },
        .{ "animated", if (t.animated) |a| (if (a) "true" else "false") else null },
        .{ "timeout_ms", timeoutText(&number, t.timeout_ms) },
    });
    r.wait_ms = t.timeout_ms orelse default_media_wait_ms;
    return r;
}

/// The server's wait for content that is not there yet, when the request does not say.
const default_media_wait_ms = 20_000;

fn timeoutText(buf: *[10]u8, ms: ?u32) ?[]const u8 {
    return if (ms) |n| std.fmt.bufPrint(buf, "{d}", .{n}) catch unreachable else null;
}

/// The request line and query of an upload; the body is the file, streamed by
/// `Client.upload`, so `body` is null. The upload endpoint is still under
/// `/_matrix/media/v3` in v1.19.
pub fn upload(gpa: Allocator, file_name: ?[]const u8) Error!Request {
    if (file_name) |n| try utf8(&.{n});
    return .{ .method = .post, .target = try target(gpa, &.{.{ .lit = "/_matrix/media/v3/upload" }}, &.{.{ "filename", file_name }}) };
}

/// `m.upload.size` of the answer is the largest upload.
pub fn mediaConfig(gpa: Allocator) Error!Request {
    return get(gpa, &.{.{ .lit = v1 ++ "media/config" }}, &.{});
}

// ── building ────────────────────────────────────────────────────────────────

const v3 = "/_matrix/client/v3/";

/// `.{}` would be written as `[]`.
const empty: struct {} = .{};

const Part = union(enum) { lit: []const u8, seg: []const u8 };
/// A null value leaves the pair out.
const Pair = struct { []const u8, ?[]const u8 };

fn open(r: Request) Request {
    var out = r;
    out.authenticated = false;
    return out;
}

fn get(gpa: Allocator, parts: []const Part, query: []const Pair) Error!Request {
    return .{ .method = .get, .target = try target(gpa, parts, query) };
}

fn send(gpa: Allocator, method: http.Method, parts: []const Part, body: anytype) Error!Request {
    return sendQuery(gpa, method, parts, &.{}, body);
}

fn sendQuery(gpa: Allocator, method: http.Method, parts: []const Part, query: []const Pair, body: anytype) Error!Request {
    const path = try target(gpa, parts, query);
    errdefer gpa.free(path);
    return .{ .method = method, .target = path, .body = try json(gpa, body) };
}

/// Measured first and allocated once, so that no shorter copy of a password is
/// left behind by a growing buffer.
fn json(gpa: Allocator, value: anytype) Allocator.Error![]u8 {
    const options: std.json.Stringify.Options = .{ .emit_null_optional_fields = false };
    var none: [0]u8 = .{};
    var count: std.Io.Writer.Discarding = .init(&none);
    std.json.Stringify.value(value, options, &count.writer) catch unreachable;
    const out = try gpa.alloc(u8, @intCast(count.fullCount()));
    var w: std.Io.Writer = .fixed(out);
    std.json.Stringify.value(value, options, &w) catch unreachable;
    return out;
}

fn target(gpa: Allocator, parts: []const Part, query: []const Pair) Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    for (parts) |p| switch (p) {
        .lit => |text| w.writeAll(text) catch return error.OutOfMemory,
        .seg => |text| {
            // `.` and `..` mean the same when encoded, so they cannot be sent.
            if (text.len == 0 or std.mem.eql(u8, text, ".") or std.mem.eql(u8, text, "..")) return error.InvalidArgument;
            encode(w, text) catch return error.OutOfMemory;
        },
    };
    var sep: u8 = '?';
    for (query) |q| if (q[1]) |text| {
        w.print("{c}{s}=", .{ sep, q[0] }) catch return error.OutOfMemory;
        encode(w, text) catch return error.OutOfMemory;
        sep = '&';
    };
    return out.toOwnedSlice();
}

fn encode(w: *std.Io.Writer, text: []const u8) std.Io.Writer.Error!void {
    for (text) |c| switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '.', '_', '~' => try w.writeByte(c),
        else => try w.print("%{X:0>2}", .{c}),
    };
}

/// The deepest nesting of a `Value` handed to a builder.
pub const max_value_depth = 128;

/// Whether `value` has a JSON text: what `std.json` would turn into an array of
/// numbers (text that is not UTF-8), into `nan`, or into broken JSON (a
/// `number_string` that is no number) is refused, and so is a tree deeper than
/// `max_value_depth`, which no server takes.
fn checkValue(value: Value) error{InvalidArgument}!void {
    return checkDepth(value, max_value_depth);
}

fn checkDepth(value: Value, depth: usize) error{InvalidArgument}!void {
    switch (value) {
        .null, .bool, .integer => {},
        .float => |f| if (!std.math.isFinite(f)) return error.InvalidArgument,
        .number_string => |t| if (!isJsonNumber(t)) return error.InvalidArgument,
        .string => |t| try utf8(&.{t}),
        .array => |a| {
            if (depth == 0) return error.InvalidArgument;
            for (a.items) |item| try checkDepth(item, depth - 1);
        },
        .object => |o| {
            if (depth == 0) return error.InvalidArgument;
            for (o.keys(), o.values()) |key, item| {
                try utf8(&.{key});
                try checkDepth(item, depth - 1);
            }
        },
    }
}

/// RFC 8259 `number`.
fn isJsonNumber(t: []const u8) bool {
    var i: usize = 0;
    if (i < t.len and t[i] == '-') i += 1;
    if (i == t.len) return false;
    if (t[i] == '0') {
        i += 1;
    } else if (std.ascii.isDigit(t[i])) {
        while (i < t.len and std.ascii.isDigit(t[i])) i += 1;
    } else return false;
    if (i < t.len and t[i] == '.') {
        i += 1;
        const start = i;
        while (i < t.len and std.ascii.isDigit(t[i])) i += 1;
        if (i == start) return false;
    }
    if (i < t.len and (t[i] == 'e' or t[i] == 'E')) {
        i += 1;
        if (i < t.len and (t[i] == '+' or t[i] == '-')) i += 1;
        const start = i;
        while (i < t.len and std.ascii.isDigit(t[i])) i += 1;
        if (i == start) return false;
    }
    return i == t.len;
}

/// `std.json` writes text that is not UTF-8 as an array of numbers.
fn utf8(texts: []const []const u8) error{InvalidArgument}!void {
    for (texts) |text| if (!std.unicode.utf8ValidateSlice(text)) return error.InvalidArgument;
}
