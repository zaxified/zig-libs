// SPDX-License-Identifier: MIT

//! One account on one homeserver, over `http`: puts the access token on
//! requests, renews it when it expires, waits when the server asks to.

const std = @import("std");
const http = @import("http");
const matrix_json = @import("matrix-json");
const WipingAllocator = @import("wipealloc").WipingAllocator;
const api = @import("api.zig");
const sync = @import("sync.zig");

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// What the server said when it refused. Text lives in the arena of the call.
pub const Refusal = struct {
    status: u16,
    /// `M_FORBIDDEN`, …; empty when the answer was not a Matrix error (a proxy).
    errcode: []const u8 = "",
    /// For a person to read; written by the server.
    message: []const u8 = "",
    /// The session still exists: log in again with the same device ID.
    soft_logout: bool = false,
    retry_after_ms: ?u64 = null,

    pub fn is(r: Refusal, errcode: []const u8) bool {
        return std.mem.eql(u8, r.errcode, errcode);
    }

    /// Reads an error answer; whatever is missing or malformed stays empty.
    /// `retry_after`: the header of that name.
    pub fn parse(arena: Allocator, status: u16, retry_after: ?[]const u8, body: []const u8) Allocator.Error!Refusal {
        var r: Refusal = .{ .status = status };
        if (matrix_json.parse(arena, body, .{ .duplicate_keys = .last, .max_depth = 16 })) |value| {
            if (value == .object) {
                const o = value.object;
                if (o.get("errcode")) |v| if (v == .string) {
                    r.errcode = v.string;
                };
                if (o.get("error")) |v| if (v == .string) {
                    r.message = v.string;
                };
                if (o.get("soft_logout")) |v| r.soft_logout = v == .bool and v.bool;
                if (o.get("retry_after_ms")) |v| if (v == .integer) {
                    r.retry_after_ms = std.math.cast(u64, v.integer);
                };
            }
        } else |err| if (err == error.OutOfMemory) return error.OutOfMemory;
        // The header's other form, a date, is not read.
        if (retry_after) |after| if (std.fmt.parseInt(u32, after, 10)) |s| {
            r.retry_after_ms = @as(u64, s) * 1000;
        } else |_| {};
        return r;
    }
};

pub const Session = struct {
    user_id: []const u8,
    device_id: []const u8,
    access_token: []const u8,
    refresh_token: ?[]const u8 = null,
};

pub const Options = struct {
    http: http.Client.Options = .{},
    /// Accept an `http://` homeserver. The access token and passwords then
    /// cross the network in clear: for a server on this machine.
    allow_plain_http: bool = false,
    /// The largest answer read.
    max_response: usize = 64 * 1024 * 1024,
    /// How long one answer may take to arrive once it has started.
    body_timeout_ms: u32 = 120_000,
    /// Added to the time a request may wait at the server (`Request.wait_ms`).
    /// Replaces `http.total_timeout_ms` unless that is larger.
    grace_ms: u32 = 30_000,
    /// The longest `api.Sync.timeout_ms` this client can wait for.
    max_wait_ms: u32 = 60_000,
    /// When the server limits the rate: how often to try again, and the longest
    /// wait to accept. Beyond either the refusal is returned.
    rate_limit_retries: u8 = 3,
    max_retry_wait_ms: u32 = 30_000,
    /// Called with new tokens before they are first used. Store them: the old
    /// refresh token stops working with that first use.
    on_tokens: ?TokenHook = null,
};

pub const TokenHook = struct {
    ctx: ?*anyopaque = null,
    /// The session is borrowed for the call. Must not call the client.
    store: *const fn (ctx: ?*anyopaque, session: Session) void,
};

pub const InitError = Allocator.Error || error{
    /// Not a URL, or one with a query.
    BadBaseUrl,
    /// `http://` without `allow_plain_http`.
    InsecureBaseUrl,
};

pub const Error = http.Client.Error || api.Error || error{
    /// The server refused; see the `Refusal`.
    Refused,
    /// The session is gone. Encryption keys of this device must not be used
    /// again.
    LoggedOut,
    /// The server wants a new login for the same device (`api.Login.device_id`);
    /// keys stay good.
    SoftLogout,
    /// An authenticated request without a session.
    NotLoggedIn,
    /// The answer is not what the specification says.
    MalformedAnswer,
    /// `Request.wait_ms` over `Options.max_wait_ms`.
    WaitTooLong,
};

/// May be used from several tasks: a token is renewed once for all of them.
pub const Client = struct {
    io: std.Io,
    gpa: Allocator,
    options: Options,
    /// Without a `/` at the end.
    base_url: []const u8,
    http_client: http.Client,
    lock: std.Io.Mutex = .init,
    /// Guarded by `lock`; its strings are wiped when replaced.
    current: ?Session = null,
    /// Guarded by `lock`; another number for another login.
    epoch: u64 = 0,
    txn_prefix: u64,
    txn_next: std.atomic.Value(u64) = .init(0),

    /// `base_url` comes from `discover` or the user.
    pub fn init(io: std.Io, gpa: Allocator, base_url: []const u8, options: Options) InitError!Client {
        const url = http.Url.parse(base_url) catch return error.BadBaseUrl;
        if (std.mem.findAny(u8, base_url, "?#") != null) return error.BadBaseUrl;
        if (url.scheme != .https and !options.allow_plain_http) return error.InsecureBaseUrl;
        var o = options;
        o.http.total_timeout_ms = @max(o.http.total_timeout_ms, o.max_wait_ms +| o.grace_ms);
        // Only against a repeated transaction ID after a restart, no secret.
        var prefix: u64 = undefined;
        io.random(std.mem.asBytes(&prefix));
        return .{
            .io = io,
            .gpa = gpa,
            .options = o,
            .base_url = try gpa.dupe(u8, std.mem.trimEnd(u8, base_url, "/")),
            .http_client = .init(io, gpa, o.http),
            .txn_prefix = prefix,
        };
    }

    pub fn deinit(c: *Client) void {
        c.http_client.deinit();
        if (c.current) |s| c.freeSession(s);
        c.gpa.free(c.base_url);
        c.* = undefined;
    }

    // ── session ─────────────────────────────────────────────────────────────

    /// Takes up a stored session. Copied.
    pub fn restore(c: *Client, stored: Session) (Allocator.Error || std.Io.Cancelable || error{InvalidArgument})!void {
        const new = try c.copySession(stored);
        errdefer c.freeSession(new);
        try c.lock.lock(c.io);
        defer c.lock.unlock(c.io);
        c.enter(new);
    }

    /// A copy of the session, to store; free it with `freeSession`.
    pub fn session(c: *Client) (Allocator.Error || std.Io.Cancelable)!?Session {
        try c.lock.lock(c.io);
        defer c.lock.unlock(c.io);
        return c.copySession(c.current orelse return null) catch |err| switch (err) {
            error.InvalidArgument => unreachable, // checked when it came in
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    /// Wipes the tokens.
    pub fn freeSession(c: *Client, s: Session) void {
        c.gpa.free(s.user_id);
        c.gpa.free(s.device_id);
        c.wipeFree(s.access_token);
        if (s.refresh_token) |t| c.wipeFree(t);
    }

    fn wipeFree(c: *Client, secret: []const u8) void {
        std.crypto.secureZero(u8, @constCast(secret));
        c.gpa.free(secret);
    }

    fn copySession(c: *Client, s: Session) (Allocator.Error || error{InvalidArgument})!Session {
        if (!validToken(s.access_token)) return error.InvalidArgument;
        _ = matrix_json.UserId.parse(s.user_id) catch return error.InvalidArgument;
        const user_id = try c.gpa.dupe(u8, s.user_id);
        errdefer c.gpa.free(user_id);
        const device_id = try c.gpa.dupe(u8, s.device_id);
        errdefer c.gpa.free(device_id);
        const access = try c.gpa.dupe(u8, s.access_token);
        errdefer c.wipeFree(access);
        const refresh = if (s.refresh_token) |t| try c.gpa.dupe(u8, t) else null;
        return .{ .user_id = user_id, .device_id = device_id, .access_token = access, .refresh_token = refresh };
    }

    /// With `lock` held.
    fn enter(c: *Client, new: ?Session) void {
        c.replace(new);
        c.epoch += 1;
    }

    /// With `lock` held.
    fn replace(c: *Client, new: ?Session) void {
        if (c.current) |old| c.freeSession(old);
        c.current = new;
    }

    /// Logs in and keeps the session. `refusal` is set on `error.Refused`.
    pub fn login(c: *Client, arena: Allocator, l: api.Login, refusal: *Refusal) Error!void {
        var req = try api.login(c.gpa, l);
        defer req.deinit(c.gpa);
        var wiping: WipingAllocator = .{ .child = c.gpa };
        var scratch: std.heap.ArenaAllocator = .init(wiping.allocator());
        defer scratch.deinit();
        const o = try c.answerObject(scratch.allocator(), arena, &req, refusal);
        const new = c.copySession(.{
            .user_id = text(o, "user_id") orelse return error.MalformedAnswer,
            .device_id = text(o, "device_id") orelse return error.MalformedAnswer,
            .access_token = text(o, "access_token") orelse return error.MalformedAnswer,
            .refresh_token = text(o, "refresh_token"),
        }) catch |err| return switch (err) {
            error.InvalidArgument => error.MalformedAnswer,
            error.OutOfMemory => error.OutOfMemory,
        };
        c.lock.lock(c.io) catch |err| {
            c.freeSession(new);
            return err;
        };
        defer c.lock.unlock(c.io);
        c.enter(new);
        if (c.options.on_tokens) |hook| hook.store(hook.ctx, new);
    }

    /// Ends the session on the server, and here when that succeeded or the
    /// server no longer knew it.
    pub fn logout(c: *Client, arena: Allocator, refusal: *Refusal) Error!void {
        var req = try api.logout(c.gpa);
        defer req.deinit(c.gpa);
        _ = c.call(arena, &req, refusal) catch |err| switch (err) {
            error.LoggedOut, error.SoftLogout => {},
            else => |e| return e,
        };
        try c.lock.lock(c.io);
        defer c.lock.unlock(c.io);
        c.enter(null);
    }

    // ── calls ───────────────────────────────────────────────────────────────

    /// Sends a request and gives the answer's JSON. `refusal` is set on
    /// `error.Refused` and `error.SoftLogout`, and on `error.LoggedOut` unless
    /// another task ended the session.
    ///
    /// A connection that fails is not tried again here: whether a request may
    /// be repeated is for its sender to know (one with a transaction ID may).
    pub fn call(c: *Client, arena: Allocator, req: *const api.Request, refusal: *Refusal) Error!Value {
        if (req.wait_ms > c.options.max_wait_ms) return error.WaitTooLong;
        var retries: u8 = 0;
        var renewed = false;
        // Who the request is sent as; a repetition goes out as nobody else.
        var epoch: ?u64 = null;
        while (true) {
            var header: ?[]u8 = null;
            defer if (header) |h| c.wipeFree(h);
            if (req.authenticated) header = try c.authorization(&epoch);
            return c.exchange(arena, arena, req, header, refusal) catch |err| {
                if (err != error.Refused) return err;
                if (refusal.status == 429) if (refusal.retry_after_ms) |ms| {
                    if (retries == c.options.rate_limit_retries or ms > c.options.max_retry_wait_ms) return err;
                    retries += 1;
                    try std.Io.sleep(c.io, .fromMilliseconds(@intCast(ms)), .awake);
                    continue;
                };
                if (req.authenticated and refusal.is("M_UNKNOWN_TOKEN")) {
                    if (renewed or !try c.renew(arena, header.?, refusal)) return c.loggedOut(header.?, refusal);
                    renewed = true;
                    continue;
                }
                return err;
            };
        }
    }

    /// `call` for `api.sync`, read.
    pub fn syncOnce(c: *Client, arena: Allocator, s: api.Sync, refusal: *Refusal) Error!sync.Response {
        var req = try api.sync(c.gpa, s);
        defer req.deinit(c.gpa);
        const value = try c.call(arena, &req, refusal);
        return sync.parse(arena, value) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.Malformed => error.MalformedAnswer,
        };
    }

    /// Sends a message event and gives its event ID. After a failed connection
    /// call it again with the same `txn_id`: the event is made once.
    pub fn sendEvent(c: *Client, arena: Allocator, room_id: []const u8, kind: []const u8, txn_id: []const u8, content: Value, refusal: *Refusal) Error![]const u8 {
        var req = try api.sendEvent(c.gpa, room_id, kind, txn_id, content);
        defer req.deinit(c.gpa);
        const value = try c.call(arena, &req, refusal);
        if (value != .object) return error.MalformedAnswer;
        return text(value.object, "event_id") orelse error.MalformedAnswer;
    }

    pub const txn_id_length = 33;

    /// A transaction ID this client has not used.
    pub fn newTxnId(c: *Client, buf: *[txn_id_length]u8) []const u8 {
        return std.fmt.bufPrint(buf, "{x:0>16}.{x:0>16}", .{ c.txn_prefix, c.txn_next.fetchAdd(1, .monotonic) }) catch unreachable;
    }

    // ── inside ──────────────────────────────────────────────────────────────

    const bearer = "Bearer ";

    /// The header's value with the current token; wipe it.
    fn authorization(c: *Client, epoch: *?u64) Error![]u8 {
        try c.lock.lock(c.io);
        defer c.lock.unlock(c.io);
        if (epoch.*) |e| if (e != c.epoch) return error.LoggedOut;
        epoch.* = c.epoch;
        const s = c.current orelse return error.NotLoggedIn;
        return std.mem.concat(c.gpa, u8, &.{ bearer, s.access_token });
    }

    /// Whether `header`'s token is still the one in use. With `lock` held.
    fn inUse(c: *Client, header: []const u8) bool {
        const s = c.current orelse return false;
        return std.mem.eql(u8, s.access_token, header[bearer.len..]);
    }

    /// Gets new tokens for the ones `header` was made from, unless another task
    /// already did. False: there is no way to renew.
    fn renew(c: *Client, arena: Allocator, header: []const u8, refusal: *Refusal) Error!bool {
        try c.lock.lock(c.io);
        defer c.lock.unlock(c.io);
        if (c.current == null) return error.LoggedOut;
        if (!c.inUse(header)) return true;
        const old = c.current.?;
        var req = try api.refresh(c.gpa, old.refresh_token orelse return false);
        defer req.deinit(c.gpa);
        var wiping: WipingAllocator = .{ .child = c.gpa };
        var scratch: std.heap.ArenaAllocator = .init(wiping.allocator());
        defer scratch.deinit();
        const o = c.answerObject(scratch.allocator(), arena, &req, refusal) catch |err| {
            // Servers disagree on the code for a dead refresh token. A proxy's
            // error or a server in trouble says nothing about it.
            if (err == error.Refused and refusal.errcode.len != 0 and refusal.status / 100 == 4 and refusal.status != 429) return false;
            return err;
        };
        const new = c.copySession(.{
            .user_id = old.user_id,
            .device_id = old.device_id,
            .access_token = text(o, "access_token") orelse return error.MalformedAnswer,
            .refresh_token = text(o, "refresh_token") orelse old.refresh_token,
        }) catch |err| return switch (err) {
            error.InvalidArgument => error.MalformedAnswer,
            error.OutOfMemory => error.OutOfMemory,
        };
        c.replace(new);
        if (c.options.on_tokens) |hook| hook.store(hook.ctx, new);
        return true;
    }

    /// A soft logout keeps the session, to log in again as the same device.
    fn loggedOut(c: *Client, header: []const u8, refusal: *const Refusal) Error {
        if (refusal.soft_logout) return error.SoftLogout;
        try c.lock.lock(c.io);
        defer c.lock.unlock(c.io);
        if (c.inUse(header)) c.enter(null);
        return error.LoggedOut;
    }

    fn answerObject(c: *Client, scratch: Allocator, arena: Allocator, req: *const api.Request, refusal: *Refusal) Error!std.json.ObjectMap {
        const value = try c.exchange(scratch, arena, req, null, refusal);
        return if (value == .object) value.object else error.MalformedAnswer;
    }

    /// One request. The answer goes to `scratch`, a refusal to `arena`.
    fn exchange(c: *Client, scratch: Allocator, arena: Allocator, req: *const api.Request, header: ?[]const u8, refusal: *Refusal) Error!Value {
        const url = try std.mem.concat(c.gpa, u8, &.{ c.base_url, req.target });
        defer c.gpa.free(url);
        var headers: [2]http.Header = undefined;
        var n: usize = 0;
        if (header) |h| {
            headers[n] = .{ .name = "Authorization", .value = h };
            n += 1;
        }
        if (req.body != null) {
            headers[n] = .{ .name = "Content-Type", .value = "application/json" };
            n += 1;
        }
        var res = try c.http_client.request(req.method, url, .{
            .headers = headers[0..n],
            .body = req.body,
            // A redirect would carry a password or a message to a place the
            // homeserver's address did not name.
            .follow_redirects = false,
        });
        defer res.deinit();
        const body = try res.readAllAllocTimeout(scratch, c.options.max_response, c.options.body_timeout_ms);
        if (res.status != 200) {
            refusal.* = try .parse(arena, res.status, res.header("retry-after"), body);
            return error.Refused;
        }
        return matrix_json.parse(scratch, body, .{ .duplicate_keys = .last }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.MalformedAnswer,
        };
    }
};

// ── discovery ───────────────────────────────────────────────────────────────

pub const DiscoverError = http.Client.Error || Allocator.Error || error{
    InvalidServerName,
    /// The server publishes an address that cannot be used; ask the user for one.
    BadWellKnown,
};

/// The base URL of the homeserver behind a server name (the part of a user ID
/// behind the first colon), from `https://<name>/.well-known/matrix/client`.
/// A server that publishes nothing is tried at its own name and port, as
/// matrix-rust-sdk does. Check the result with
/// `api.versions` before giving it a password.
pub fn discover(client: *http.Client, arena: Allocator, server_name: []const u8) DiscoverError![]const u8 {
    const name = matrix_json.ServerName.parse(server_name) catch return error.InvalidServerName;
    var res = try client.request(.get, try std.fmt.allocPrint(arena, "https://{s}/.well-known/matrix/client", .{name.host}), .{});
    defer res.deinit();
    if (res.status == 404) return std.fmt.allocPrint(arena, "https://{s}", .{server_name});
    if (res.status != 200) return error.BadWellKnown;
    return wellKnownBase(arena, try res.readAllAllocTimeout(arena, 64 * 1024, 30_000));
}

/// `m.homeserver.base_url` of a `/.well-known/matrix/client` document.
pub fn wellKnownBase(arena: Allocator, body: []const u8) (Allocator.Error || error{BadWellKnown})![]const u8 {
    const value = matrix_json.parse(arena, body, .{ .duplicate_keys = .last, .max_depth = 32 }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.BadWellKnown,
    };
    if (value != .object) return error.BadWellKnown;
    const server = value.object.get("m.homeserver") orelse return error.BadWellKnown;
    if (server != .object) return error.BadWellKnown;
    const base = text(server.object, "base_url") orelse return error.BadWellKnown;
    const url = http.Url.parse(base) catch return error.BadWellKnown;
    if (url.scheme != .https or std.mem.findAny(u8, base, "?#") != null) return error.BadWellKnown;
    return std.mem.trimEnd(u8, base, "/");
}

fn text(o: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = o.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

/// What fits a header line as it is.
fn validToken(token: []const u8) bool {
    if (token.len == 0) return false;
    for (token) |ch| if (ch <= ' ' or ch >= 0x7f) return false;
    return true;
}
