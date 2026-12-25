// SPDX-License-Identifier: MIT

//! One account on one homeserver, over `http`: puts the access token on
//! requests, renews it when it expires, waits when the server asks to.

const std = @import("std");
const http = @import("http");
const matrix_json = @import("matrix-json");
const WipingAllocator = @import("wipealloc").WipingAllocator;
const api = @import("api.zig");
const sync = @import("sync.zig");
const media = @import("media.zig");
const oauth = @import("oauth.zig");
const oauthdevice = @import("oauthdevice");
const Budget = @import("budget.zig").Budget;

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// What the server said when it refused. Text lives in the arena of the call.
pub const Refusal = struct {
    /// 0 when it came by a redirect of the browser (`finishOAuth`) and has none.
    status: u16,
    /// `M_FORBIDDEN`, …; from an OAuth 2.0 endpoint its code (`access_denied`,
    /// `invalid_grant`); empty when the answer was neither (a proxy).
    errcode: []const u8 = "",
    /// For a person to read; written by the server.
    message: []const u8 = "",
    /// The session still exists: log in again with the same device ID.
    soft_logout: bool = false,
    retry_after_ms: ?u64 = null,
    /// The whole answer if it was a JSON object, else null. A 401 that asks for
    /// User-Interactive Authentication has its `session` and `flows` here: send
    /// the request again with `auth` in the body, which names the session.
    answer: Value = .null,

    pub fn is(r: Refusal, errcode: []const u8) bool {
        return std.mem.eql(u8, r.errcode, errcode);
    }

    /// Reads an error answer; whatever is missing or malformed stays empty.
    /// `retry_after`: the header of that name.
    pub fn parse(arena: Allocator, status: u16, retry_after: ?[]const u8, body: []const u8) Allocator.Error!Refusal {
        var r: Refusal = .{ .status = status };
        if (matrix_json.parse(arena, body, .{ .duplicate_keys = .last, .max_depth = 16 })) |value| {
            if (value == .object) {
                r.answer = value;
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

    /// `parse` for an OAuth 2.0 endpoint (RFC 6749 §5.2): `error` is the code and
    /// `error_description` the text, unless it is a Matrix error after all.
    pub fn parseOAuth(arena: Allocator, status: u16, retry_after: ?[]const u8, body: []const u8) Allocator.Error!Refusal {
        var r = try parse(arena, status, retry_after, body);
        if (r.errcode.len != 0 or r.answer != .object) return r;
        r.errcode = r.message;
        r.message = text(r.answer.object, "error_description") orelse "";
        return r;
    }
};

pub const Session = struct {
    user_id: []const u8,
    device_id: []const u8,
    access_token: []const u8,
    refresh_token: ?[]const u8 = null,
    /// Set when the login was one of the OAuth 2.0 API: the tokens are then
    /// renewed and revoked at the server's OAuth 2.0 endpoints, as this client.
    /// Store it with the rest.
    client_id: ?[]const u8 = null,
};

pub const Options = struct {
    /// `wipe_buffers` is always on, whatever is set here: every request carries
    /// the access token, and the login's the password.
    http: http.Client.Options = .{},
    /// Accept an `http://` homeserver. The access token and passwords then
    /// cross the network in clear: for a server on this machine.
    allow_plain_http: bool = false,
    /// The largest answer read (its text; the parse takes far more, see
    /// `max_answer_memory`). An error answer is read up to 64 KiB only.
    max_response: usize = 64 * 1024 * 1024,
    /// Most members of one object in an answer (`matrix_json.ParseOptions.max_members`,
    /// `error.TooManyMembers` beyond it). Raise it for an account whose maps are
    /// larger: the budget on the sum of members² over one answer
    /// (`jsontext.probeWorkBudget`) grows with it, so one object of that size
    /// is always let through.
    max_object_members: usize = matrix_json.default_max_members,
    /// What the parse of one answer may hold, in bytes (`error.AnswerTooBig`
    /// beyond it): the bytes requested for the text and the tree, none counted
    /// back, so never less than the resident memory (measured 0.5 to 0.9 of it,
    /// and about half for an ordinary `/sync`); the arena's reserved address
    /// space can be up to 1.4 times the limit. std's JSON tree takes 27x
    /// (`[[],…]`) to 93x (`[0,0,…]`) of the text of a hostile answer, and an
    /// ordinary `/sync` counts about 17.5x its text, so the default passes about
    /// 29 MiB of one and `max_response` is not reachable with it. A client with a
    /// very large account sets this to about 18 times the text it wants to
    /// accept, or filters (`lazy_load_members`, a timeline limit) so that the
    /// first sync stays small. The typed views of `sync.parse` are made after the
    /// parse in the caller's arena and are not counted: a few times the text.
    max_answer_memory: usize = 512 * 1024 * 1024,
    /// How long one answer may take to arrive once it has started.
    body_timeout_ms: u32 = 120_000,
    /// How long a `download` or `thumbnail` body may stay silent: a read that
    /// returns restarts the clock, so a slow but moving file is never cut off,
    /// and a peer that stops ends the call with `error.Timeout`, never with a
    /// short file that looks complete. A file has no total limit (it is as slow
    /// as `out`). 60 s: reqwest's `read_timeout` and Go's `http.Client` have no
    /// default at all, so every program picks its own, and browsers give up on
    /// a silent response after 300 s (Firefox `network.http.response.timeout`)
    /// or less; a stall of a minute is a dead connection for a CDN. 0 = off.
    media_stall_ms: u32 = 60_000,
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
    /// Reading the answer would take more than `Options.max_answer_memory`.
    AnswerTooBig,
    /// An object of the answer is over `Options.max_object_members`, or the
    /// answer's objects together are over the work budget that goes with it.
    /// The same request gets the same answer: raise the limit, do not repeat it.
    TooManyMembers,
    /// `Request.wait_ms` over `Options.max_wait_ms`.
    WaitTooLong,
    /// A download is longer than the limit given. What came before the limit was
    /// written.
    TooLarge,
    /// An upload's source ended before `length` bytes. The request is dropped;
    /// the server stores nothing of a body it did not get whole.
    SourceTooShort,
    /// An upload's source failed.
    SourceFailed,
};

pub const OAuthError = Error || error{
    /// `oauth.Authorization.CallbackError`: drop this redirect, wait for another.
    StateMismatch,
    /// The server does not do the device authorization grant.
    NotOffered,
    /// The prompt hook returned an error.
    PromptDeclined,
    /// A request of the device grant failed (connection, TLS, timeout);
    /// `Refusal.message` says how.
    HttpFailed,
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
        var http_options = o.http;
        http_options.wipe_buffers = true;
        // `oauthdevice` reads its answers without a limit of its own. Every other
        // answer has one that ends sooner.
        if (http_options.body_read_timeout_ms == 0) http_options.body_read_timeout_ms = o.body_timeout_ms;
        return .{
            .io = io,
            .gpa = gpa,
            .options = o,
            .base_url = try gpa.dupe(u8, std.mem.trimEnd(u8, base_url, "/")),
            .http_client = .init(io, gpa, http_options),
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

    /// Takes up a stored session. Copied. Replaces any session, also one another
    /// task made meanwhile: the last writer wins.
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
        if (s.client_id) |id| c.gpa.free(id);
    }

    fn wipeFree(c: *Client, secret: []const u8) void {
        std.crypto.secureZero(u8, @constCast(secret));
        c.gpa.free(secret);
    }

    fn copySession(c: *Client, s: Session) (Allocator.Error || error{InvalidArgument})!Session {
        if (!validToken(s.access_token)) return error.InvalidArgument;
        if (s.client_id) |id| if (!oauth.isClientId(id)) return error.InvalidArgument;
        _ = matrix_json.UserId.parse(s.user_id) catch return error.InvalidArgument;
        const user_id = try c.gpa.dupe(u8, s.user_id);
        errdefer c.gpa.free(user_id);
        const device_id = try c.gpa.dupe(u8, s.device_id);
        errdefer c.gpa.free(device_id);
        const access = try c.gpa.dupe(u8, s.access_token);
        errdefer c.wipeFree(access);
        const client_id = if (s.client_id) |id| try c.gpa.dupe(u8, id) else null;
        errdefer if (client_id) |id| c.gpa.free(id);
        const refresh_token = if (s.refresh_token) |t| try c.gpa.dupe(u8, t) else null;
        return .{ .user_id = user_id, .device_id = device_id, .access_token = access, .refresh_token = refresh_token, .client_id = client_id };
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

    /// Logs in and keeps the session. `refusal` is set on `error.Refused`. Replaces
    /// any session, also one another task made while this was on the wire: the
    /// last writer wins.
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
        return c.enterNew(new);
    }

    /// Takes `new` over and tells `on_tokens`.
    fn enterNew(c: *Client, new: Session) std.Io.Cancelable!void {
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
        // Only the session this call started with ends: another task may have
        // logged in while the request was on the wire.
        const started = started: {
            try c.lock.lock(c.io);
            defer c.lock.unlock(c.io);
            if (c.current) |s| if (s.client_id != null) return c.logoutOAuth(arena, s, refusal);
            break :started c.epoch;
        };
        var req = try api.logout(c.gpa);
        defer req.deinit(c.gpa);
        _ = c.callFrom(arena, &req, refusal, started) catch |err| switch (err) {
            error.LoggedOut, error.SoftLogout => {},
            else => |e| return e,
        };
        try c.lock.lock(c.io);
        defer c.lock.unlock(c.io);
        if (c.epoch == started) c.enter(null);
    }

    // ── OAuth 2.0 ───────────────────────────────────────────────────────────

    /// The most of an answer of an OAuth 2.0 endpoint that is read (libpq's limit).
    const max_oauth_answer = 256 * 1024;

    /// What the server says about its OAuth 2.0 API, checked; null when it has
    /// none, and takes a password (`login`) instead. Ask for it at every login:
    /// it may change.
    pub fn oauthMetadata(c: *Client, arena: Allocator, refusal: *Refusal) Error!?oauth.Metadata {
        const url = try std.mem.concat(c.gpa, u8, &.{ c.base_url, "/_matrix/client/v1/auth_metadata" });
        defer c.gpa.free(url);
        const value = c.oauthRequest(arena, arena, url, null, refusal) catch |err| {
            if (err == error.Refused and (refusal.status == 404 or refusal.is("M_UNRECOGNIZED"))) return null;
            return err;
        };
        return try oauth.Metadata.parse(arena, value, c.options.allow_plain_http);
    }

    /// Registers the client with the server and gives its `client_id` (RFC 7591).
    /// To be done at the start of every login: a server may forget a client that
    /// has no session.
    pub fn registerOAuth(c: *Client, arena: Allocator, m: *const oauth.Metadata, r: oauth.Registration, refusal: *Refusal) Error![]const u8 {
        const body = try r.json(c.gpa);
        defer c.gpa.free(body);
        const value = try c.oauthRequest(arena, arena, m.registration_endpoint, .{ .type = "application/json", .bytes = body }, refusal);
        // The grants of the answer are not compared with those asked for: tuwunel
        // 2.1.0 leaves the device grant out of it and takes it all the same.
        const id = if (value == .object) text(value.object, "client_id") else null;
        if (id == null or !oauth.isClientId(id.?)) return error.MalformedAnswer;
        return id.?;
    }

    /// The second half of a login with the authorization code grant: `callback`
    /// is the URI the browser was sent back to, or the target of its request.
    /// Exchanges the code in it for tokens, asks whose they are and keeps the
    /// session. On `error.StateMismatch` nothing was sent and `a` is still good. Replaces
    /// any session, as `login`.
    pub fn finishOAuth(c: *Client, arena: Allocator, a: *const oauth.Authorization, callback: []const u8, refusal: *Refusal) OAuthError!void {
        const code = try a.code(c.gpa, arena, callback, refusal);
        defer c.wipeFree(code);
        var wiping: WipingAllocator = .{ .child = c.gpa };
        var scratch: std.heap.ArenaAllocator = .init(wiping.allocator());
        defer scratch.deinit();
        const tokens = try c.requestTokens(scratch.allocator(), arena, a.token_endpoint, &.{
            .{ .name = "grant_type", .value = "authorization_code" },
            .{ .name = "code", .value = code },
            .{ .name = "redirect_uri", .value = a.redirect_uri },
            .{ .name = "client_id", .value = a.client_id },
            .{ .name = "code_verifier", .value = &a.verifier },
        }, refusal);
        return c.enterOAuth(arena, a.revocation_endpoint, .{
            .user_id = "",
            .device_id = a.device_id,
            .access_token = tokens.access,
            .refresh_token = tokens.refresh,
            .client_id = a.client_id,
        }, refusal);
    }

    pub const DeviceLogin = struct {
        /// From `registerOAuth`, with `device_grant`.
        client_id: []const u8,
        /// The device to log in again as (after a soft logout); null makes a new one.
        device_id: ?[]const u8 = null,
        /// Shows the user where to go and which code to type there. The addresses
        /// are `http(s)` and everything is printable ASCII.
        prompt: oauth.PromptHook,
    };

    /// Logs in with the device authorization grant (RFC 8628): the user lets the
    /// client in with a browser anywhere, and this waits for it, as long as the
    /// server does (`Refusal.errcode` `expired_token`; about half an hour). Cancel
    /// the task to give up. `access_denied`: the user said no. Replaces any session,
    /// as `login`.
    pub fn loginDevice(c: *Client, arena: Allocator, m: *const oauth.Metadata, d: DeviceLogin, refusal: *Refusal) OAuthError!void {
        const device_endpoint = m.device_authorization_endpoint orelse return error.NotOffered;
        if (!oauth.isClientId(d.client_id)) return error.InvalidArgument;
        const new_device = if (d.device_id == null) oauth.newDeviceId(c.io) catch |err| return entropy(err) else undefined;
        const device_id = d.device_id orelse &new_device;
        const scope = try oauth.scope(c.gpa, device_id);
        defer c.gpa.free(scope);
        var wiping: WipingAllocator = .{ .child = c.gpa };
        const a = wiping.allocator();
        var prompt: oauth.CheckedPrompt = .{ .inner = d.prompt, .allow_plain_http = c.options.allow_plain_http };
        var diagnostic: oauthdevice.Diagnostic = .{};
        var token = oauthdevice.tokenResponse(&c.http_client, a, .{
            .endpoints = .{ .device_authorization = device_endpoint, .token = m.token_endpoint },
            .client_id = d.client_id,
            .scope = scope,
            .prompt = prompt.hook(),
            .allow_http = c.options.allow_plain_http,
            .any_error_status = true,
            .io = c.io,
        }, &diagnostic) catch |err| {
            refusal.* = .{ .status = diagnostic.status, .errcode = try arena.dupe(u8, diagnostic.code()), .message = try arena.dupe(u8, diagnostic.message()) };
            return switch (err) {
                error.OutOfMemory => error.OutOfMemory,
                error.Canceled => error.Canceled,
                error.HttpFailed => error.HttpFailed,
                error.AuthorizationFailed, error.UnexpectedStatus => error.Refused,
                error.PromptDeclined => if (prompt.malformed) error.MalformedAnswer else error.PromptDeclined,
                error.NoDeviceEndpoint => error.NotOffered,
                // The last three are about options that are not used here and
                // endpoints that `Metadata.parse` has checked.
                error.UnexpectedContentType, error.ResponseTooLarge, error.InvalidResponse, error.IntervalOverflow, error.IssuerMismatch, error.InsecureEndpoint, error.ReservedParameter => error.MalformedAnswer,
            };
        };
        defer token.deinit(a);
        if (!isBearer(token.token_type)) return error.MalformedAnswer;
        return c.enterOAuth(arena, m.revocation_endpoint, .{
            .user_id = "",
            .device_id = device_id,
            .access_token = token.access_token,
            .refresh_token = token.refresh_token,
            .client_id = d.client_id,
        }, refusal);
    }

    /// Completes a session from new tokens with the user they belong to and
    /// takes it over. Tokens that cannot be kept are revoked.
    fn enterOAuth(c: *Client, arena: Allocator, revocation_endpoint: []const u8, s: Session, refusal: *Refusal) Error!void {
        const new = c.identify(arena, s, refusal) catch |err| {
            if (err == error.Canceled) return err;
            var unread: Refusal = undefined;
            c.revoke(arena, revocation_endpoint, s, &unread) catch |e| if (e == error.Canceled) return e;
            return err;
        };
        return c.enterNew(new);
    }

    fn identify(c: *Client, arena: Allocator, s: Session, refusal: *Refusal) Error!Session {
        if (!validToken(s.access_token)) return error.MalformedAnswer;
        const header = try std.mem.concat(c.gpa, u8, &.{ bearer, s.access_token });
        defer c.wipeFree(header);
        var req = try api.whoami(c.gpa);
        defer req.deinit(c.gpa);
        const value = try c.exchange(arena, arena, &req, header, refusal);
        if (value != .object) return error.MalformedAnswer;
        // Keys of this device published under another would be a mess to find.
        const device_id = text(value.object, "device_id") orelse return error.MalformedAnswer;
        if (!std.mem.eql(u8, device_id, s.device_id)) return error.MalformedAnswer;
        var whole = s;
        whole.user_id = text(value.object, "user_id") orelse return error.MalformedAnswer;
        return c.copySession(whole) catch |err| switch (err) {
            error.InvalidArgument => error.MalformedAnswer,
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    /// With `lock` held, so that no renewal replaces the token meanwhile: a
    /// server says yes to the revocation of a token it does not know.
    fn logoutOAuth(c: *Client, arena: Allocator, s: Session, refusal: *Refusal) Error!void {
        const m = try c.oauthMetadata(arena, refusal) orelse return error.Refused;
        try c.revoke(arena, m.revocation_endpoint, s, refusal);
        c.enter(null);
    }

    /// Revokes the tokens of `s` (RFC 7009). Either token ends both; the refresh
    /// token is the one that cannot have expired unnoticed.
    fn revoke(c: *Client, arena: Allocator, url: []const u8, s: Session, refusal: *Refusal) Error!void {
        var wiping: WipingAllocator = .{ .child = c.gpa };
        var scratch: std.heap.ArenaAllocator = .init(wiping.allocator());
        defer scratch.deinit();
        const body = try oauth.form(scratch.allocator(), &.{}, &.{
            .{ .name = "token", .value = s.refresh_token orelse s.access_token },
            .{ .name = "token_type_hint", .value = if (s.refresh_token != null) "refresh_token" else "access_token" },
            .{ .name = "client_id", .value = s.client_id.? },
        });
        _ = try c.oauthExchange(scratch.allocator(), arena, url, .{ .type = http.form.urlencoded_type, .bytes = body }, refusal);
    }

    const Tokens = struct { access: []const u8, refresh: ?[]const u8 };

    /// The answer lives in `scratch`, which wipes.
    fn requestTokens(c: *Client, scratch: Allocator, arena: Allocator, url: []const u8, pairs: []const http.form.Pair, refusal: *Refusal) Error!Tokens {
        const body = try oauth.form(scratch, &.{}, pairs);
        const value = try c.oauthRequest(scratch, arena, url, .{ .type = http.form.urlencoded_type, .bytes = body }, refusal);
        if (value != .object) return error.MalformedAnswer;
        const o = value.object;
        if (!isBearer(text(o, "token_type") orelse return error.MalformedAnswer)) return error.MalformedAnswer;
        return .{ .access = text(o, "access_token") orelse return error.MalformedAnswer, .refresh = text(o, "refresh_token") };
    }

    const Body = struct { type: []const u8, bytes: []const u8 };

    fn oauthRequest(c: *Client, scratch: Allocator, arena: Allocator, url: []const u8, body: ?Body, refusal: *Refusal) Error!Value {
        const answer = try c.oauthExchange(scratch, arena, url, body, refusal);
        return matrix_json.parse(scratch, answer, .{ .max_depth = 16 }) catch |err| switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.MalformedAnswer,
        };
    }

    /// One request without the session: a GET, or a POST of `body`. No redirect is
    /// followed: it would carry a code or a token to a place the metadata did not name.
    fn oauthExchange(c: *Client, scratch: Allocator, arena: Allocator, url: []const u8, body: ?Body, refusal: *Refusal) Error![]u8 {
        var headers = [2]http.Header{ .{ .name = "Accept", .value = "application/json" }, undefined };
        if (body) |b| headers[1] = .{ .name = "Content-Type", .value = b.type };
        var res = try c.http_client.request(if (body == null) .get else .post, url, .{
            .headers = headers[0..if (body == null) 1 else 2],
            .body = if (body) |b| b.bytes else null,
            .follow_redirects = false,
        });
        defer res.deinit();
        const answer = res.readAllAllocTimeout(scratch, max_oauth_answer, c.options.body_timeout_ms) catch |err| switch (err) {
            error.BodyTooLarge => return error.AnswerTooBig,
            else => |e| return e,
        };
        // 201: a registration.
        if (res.status == 200 or (res.status == 201 and body != null)) return answer;
        refusal.* = try .parseOAuth(arena, res.status, res.header("retry-after"), answer);
        return error.Refused;
    }

    fn entropy(err: std.Io.RandomSecureError) Error {
        return switch (err) {
            error.Canceled => error.Canceled,
            error.EntropyUnavailable => error.EntropyUnavailable,
        };
    }

    // ── calls ───────────────────────────────────────────────────────────────

    /// Sends a request and gives the answer's JSON. `refusal` is set on
    /// `error.Refused` and `error.SoftLogout`, and on `error.LoggedOut` unless
    /// another task ended the session.
    ///
    /// A connection that fails is not tried again here: whether a request may
    /// be repeated is for its sender to know (one with a transaction ID may).
    pub fn call(c: *Client, arena: Allocator, req: *const api.Request, refusal: *Refusal) Error!Value {
        return c.callFrom(arena, req, refusal, null);
    }

    /// `call` as the session of `epoch` (null: whichever is current): when
    /// another login has come in since, nothing is sent and the answer is `LoggedOut`.
    fn callFrom(c: *Client, arena: Allocator, req: *const api.Request, refusal: *Refusal, epoch: ?u64) Error!Value {
        if (req.wait_ms > c.options.max_wait_ms) return error.WaitTooLong;
        const Exchange = struct {
            c: *Client,
            arena: Allocator,
            req: *const api.Request,
            refusal: *Refusal,
            const Result = Value;
            fn run(e: @This(), header: ?[]const u8) Error!Value {
                return e.c.exchange(e.arena, e.arena, e.req, header, e.refusal);
            }
        };
        return c.authorized(arena, req, refusal, epoch, Exchange{ .c = c, .arena = arena, .req = req, .refusal = refusal });
    }

    /// The rules for tokens and rate limits around one attempt (`attempt.run`
    /// with the `Authorization` value, or null for a request without a session).
    fn authorized(c: *Client, arena: Allocator, req: *const api.Request, refusal: *Refusal, started: ?u64, attempt: anytype) Error!@TypeOf(attempt).Result {
        var retries: u8 = 0;
        var renewed = false;
        // Who the request is sent as; a repetition goes out as nobody else.
        var epoch: ?u64 = started;
        while (true) {
            var header: ?[]u8 = null;
            defer if (header) |h| c.wipeFree(h);
            if (req.authenticated) header = try c.authorization(&epoch);
            return attempt.run(header) catch |err| {
                if (err != error.Refused) return err;
                // A refusal is about the token only when that request carried it.
                if (@hasDecl(@TypeOf(attempt), "foreign") and attempt.foreign()) return err;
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

    // ── media ───────────────────────────────────────────────────────────────

    /// A CDN answers with one redirect; more is a loop.
    const max_media_redirects = 3;
    /// The most of an error answer that is read.
    const max_error_body = 64 * 1024;
    /// The longest redirect target: what servers commonly take as a request line
    /// (a presigned CDN URL carries a long token).
    const max_location = 8 * 1024;

    /// Streams the content behind an `mxc://` URI to `out`, at most `max_bytes`
    /// of it (`error.TooLarge` otherwise: a `Content-Length` over the limit is
    /// refused before anything is written, a longer body after `max_bytes`).
    /// Redirects are followed as the specification allows (307 and 308, at most
    /// three, never to a plain `http://` from `https://`), and the access token
    /// goes only to the homeserver's own origin. The body has no total limit (it
    /// is as slow as `out` and the network), only `Options.media_stall_ms` of
    /// silence: a stall is `error.Timeout`, and what was written before it stays
    /// in `out`. Cancel the task to stop a download that moves.
    pub fn download(c: *Client, arena: Allocator, mxc: []const u8, d: api.Download, out: *std.Io.Writer, max_bytes: u64, refusal: *Refusal) Error!media.Content {
        var req = try api.download(c.gpa, mxc, d);
        defer req.deinit(c.gpa);
        return c.fetch(arena, &req, out, max_bytes, refusal);
    }

    /// `download` of a thumbnail.
    pub fn thumbnail(c: *Client, arena: Allocator, mxc: []const u8, t: api.Thumbnail, out: *std.Io.Writer, max_bytes: u64, refusal: *Refusal) Error!media.Content {
        var req = try api.thumbnail(c.gpa, mxc, t);
        defer req.deinit(c.gpa);
        return c.fetch(arena, &req, out, max_bytes, refusal);
    }

    /// Streams exactly `length` bytes of `source` to the content repository and
    /// gives the `mxc://` URI. `content_type` is the media type the file will be
    /// served with. A reader cannot be replayed, so an expired token is renewed
    /// and `error.Refused` (`M_UNKNOWN_TOKEN`) returned for the caller to upload
    /// again with a fresh reader; so is a rate limit (`refusal.retry_after_ms`).
    pub fn upload(c: *Client, arena: Allocator, file_name: ?[]const u8, content_type: []const u8, source: *std.Io.Reader, length: u64, refusal: *Refusal) Error![]const u8 {
        if (std.mem.findAny(u8, content_type, "\r\n") != null or std.mem.findScalar(u8, http.body.checkMediaType(content_type).media_type, '/') == null) return error.InvalidArgument;
        var req = try api.upload(c.gpa, file_name);
        defer req.deinit(c.gpa);
        var epoch: ?u64 = null;
        const header = try c.authorization(&epoch);
        defer c.wipeFree(header);
        return c.uploadOnce(arena, &req, header, content_type, source, length, refusal) catch |err| {
            if (err != error.Refused or !refusal.is("M_UNKNOWN_TOKEN")) return err;
            const original = refusal.*;
            if (!try c.renew(arena, header, refusal)) return c.loggedOut(header, refusal);
            refusal.* = original;
            return err;
        };
    }

    /// `m.upload.size` of the server: the largest upload, or null when it does
    /// not say.
    pub fn uploadLimit(c: *Client, arena: Allocator, refusal: *Refusal) Error!?u64 {
        var req = try api.mediaConfig(c.gpa);
        defer req.deinit(c.gpa);
        const value = try c.call(arena, &req, refusal);
        if (value != .object) return error.MalformedAnswer;
        const size = value.object.get("m.upload.size") orelse return null;
        return if (size == .integer) std.math.cast(u64, size.integer) else null;
    }

    fn fetch(c: *Client, arena: Allocator, req: *const api.Request, out: *std.Io.Writer, max_bytes: u64, refusal: *Refusal) Error!media.Content {
        if (req.wait_ms > c.options.max_wait_ms) return error.WaitTooLong;
        const Get = struct {
            c: *Client,
            arena: Allocator,
            req: *const api.Request,
            out: *std.Io.Writer,
            max_bytes: u64,
            refusal: *Refusal,
            /// Set when the refusal came from a host that was never sent the token.
            from_foreign: *bool,
            const Result = media.Content;
            fn run(g: @This(), header: ?[]const u8) Error!media.Content {
                g.from_foreign.* = false;
                return g.c.fetchOnce(g.arena, g.req, header, g.out, g.max_bytes, g.refusal, g.from_foreign);
            }
            pub fn foreign(g: @This()) bool {
                return g.from_foreign.*;
            }
        };
        var from_foreign = false;
        return c.authorized(arena, req, refusal, null, Get{ .c = c, .arena = arena, .req = req, .out = out, .max_bytes = max_bytes, .refusal = refusal, .from_foreign = &from_foreign });
    }

    fn fetchOnce(c: *Client, arena: Allocator, req: *const api.Request, header: ?[]const u8, out: *std.Io.Writer, max_bytes: u64, refusal: *Refusal, from_foreign: *bool) Error!media.Content {
        const home = http.Url.parse(c.base_url) catch unreachable; // checked in `init`
        var url_text = try std.mem.concat(c.gpa, u8, &.{ c.base_url, req.target });
        defer c.gpa.free(url_text);
        var send_token = header != null;
        var hops: u8 = 0;
        while (true) {
            var headers: [1]http.Header = undefined;
            if (send_token) headers[0] = .{ .name = "Authorization", .value = header.? };
            var res = try c.http_client.request(.get, url_text, .{
                .headers = headers[0..@intFromBool(send_token)],
                .follow_redirects = false,
                .body_read_timeout_ms = c.options.media_stall_ms,
            });
            defer res.deinit();
            if (res.status == 307 or res.status == 308) {
                if (hops == max_media_redirects) return error.TooManyRedirects;
                hops += 1;
                const location = res.header("location") orelse return error.BadRedirect;
                // A colon in the first segment is a scheme or a mistake (RFC 3986 §4.2);
                // `resolveLocation` reads the mistake as a path.
                if (hasScheme(location) and !std.ascii.startsWithIgnoreCase(location, "https://") and !std.ascii.startsWithIgnoreCase(location, "http://")) return error.BadRedirect;
                var buf: [max_location]u8 = undefined;
                const here = http.Url.parse(url_text) catch return error.BadRedirect;
                const resolved = http.resolveLocation(here, location, &buf) catch return error.BadRedirect;
                const next = http.Url.parse(resolved) catch return error.BadRedirect;
                // A token or a file does not go back to clear text.
                if (here.scheme == .https and next.scheme != .https) return error.RedirectRefused;
                if (next.scheme != .https and !c.options.allow_plain_http) return error.RedirectRefused;
                // The CDN is not the homeserver: it gets no token, and never
                // gets one again on this chain.
                if (!sameOrigin(home, next)) send_token = false;
                const copy = try c.gpa.dupe(u8, resolved);
                c.gpa.free(url_text);
                url_text = copy;
                continue;
            }
            if (res.status != 200) {
                const body = try res.readAllAllocTimeout(arena, max_error_body, c.options.body_timeout_ms);
                refusal.* = try .parse(arena, res.status, res.header("retry-after"), body);
                from_foreign.* = !send_token;
                return error.Refused;
            }
            if (res.header("content-length")) |text_length| {
                if (std.fmt.parseInt(u64, text_length, 10)) |n| {
                    if (n > max_bytes) return error.TooLarge;
                } else |_| {}
            }
            const content_type = try media.contentType(arena, res.header("content-type"));
            const disposed = try media.disposition(arena, res.header("content-disposition"));
            const body = res.reader();
            var written: u64 = 0;
            while (written < max_bytes) {
                written += body.stream(out, .limited64(max_bytes - written)) catch |err| switch (err) {
                    error.EndOfStream => break,
                    error.ReadFailed => return res.readFailure(),
                    error.WriteFailed => return error.WriteFailed,
                };
            }
            if (written == max_bytes) {
                // Whole, or cut at the limit?
                _ = body.peekByte() catch |err| switch (err) {
                    error.EndOfStream => return .{ .content_type = content_type, .disposition = disposed.disposition, .file_name = disposed.file_name, .size = written },
                    error.ReadFailed => return res.readFailure(),
                };
                return error.TooLarge;
            }
            return .{ .content_type = content_type, .disposition = disposed.disposition, .file_name = disposed.file_name, .size = written };
        }
    }

    fn uploadOnce(c: *Client, arena: Allocator, req: *const api.Request, header: []const u8, content_type: []const u8, source: *std.Io.Reader, length: u64, refusal: *Refusal) Error![]const u8 {
        const url = try std.mem.concat(c.gpa, u8, &.{ c.base_url, req.target });
        defer c.gpa.free(url);
        const headers = [_]http.Header{
            .{ .name = "Authorization", .value = header },
            .{ .name = "Content-Type", .value = content_type },
        };
        var up = try c.http_client.requestStreaming(.post, url, .{ .headers = &headers, .follow_redirects = false }, length);
        source.streamExact64(up.writer(), length) catch |err| {
            up.abort();
            return switch (err) {
                error.EndOfStream => error.SourceTooShort,
                error.ReadFailed => error.SourceFailed,
                error.WriteFailed => error.WriteFailed,
            };
        };
        var res = try up.finish();
        defer res.deinit();
        const body = try res.readAllAllocTimeout(arena, max_error_body, c.options.body_timeout_ms);
        if (res.status != 200) {
            refusal.* = try .parse(arena, res.status, res.header("retry-after"), body);
            return error.Refused;
        }
        const value = matrix_json.parse(arena, body, .{ .duplicate_keys = .last, .max_members = c.options.max_object_members }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.TooManyMembers => return error.TooManyMembers,
            else => return error.MalformedAnswer,
        };
        if (value != .object) return error.MalformedAnswer;
        const uri = text(value.object, "content_uri") orelse return error.MalformedAnswer;
        _ = matrix_json.MxcUri.parse(uri) catch return error.MalformedAnswer;
        return uri;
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
        // Not constant-time on purpose: both sides are this client's own copies
        // of one token, and no outsider chooses either or can see the time.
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
        const refresh_token = old.refresh_token orelse return false;
        var wiping: WipingAllocator = .{ .child = c.gpa };
        var scratch: std.heap.ArenaAllocator = .init(wiping.allocator());
        defer scratch.deinit();
        // An OAuth 2.0 endpoint does not say whether the device still exists; the
        // refusal of the access token did.
        const soft = old.client_id != null and refusal.soft_logout;
        // Asked for every time, as matrix-rust-sdk does: an address kept from
        // the login would end the session when the server moves it. Its refusal
        // is none of the token.
        const metadata = if (old.client_id == null) null else try c.oauthMetadata(scratch.allocator(), refusal) orelse return error.Refused;
        const tokens = (if (metadata) |m| c.requestTokens(scratch.allocator(), arena, m.token_endpoint, &.{
            .{ .name = "grant_type", .value = "refresh_token" },
            .{ .name = "refresh_token", .value = refresh_token },
            .{ .name = "client_id", .value = old.client_id.? },
        }, refusal) else c.refresh(scratch.allocator(), arena, refresh_token, refusal)) catch |err| {
            // Servers disagree on the code for a dead refresh token. A proxy's
            // error or a server in trouble says nothing about it.
            if (err == error.Refused and refusal.errcode.len != 0 and refusal.status / 100 == 4 and refusal.status != 429) {
                if (soft) refusal.soft_logout = true;
                return false;
            }
            return err;
        };
        const new = c.copySession(.{
            .user_id = old.user_id,
            .device_id = old.device_id,
            .access_token = tokens.access,
            .refresh_token = tokens.refresh orelse old.refresh_token,
            .client_id = old.client_id,
        }) catch |err| return switch (err) {
            error.InvalidArgument => error.MalformedAnswer,
            error.OutOfMemory => error.OutOfMemory,
        };
        c.replace(new);
        if (c.options.on_tokens) |hook| hook.store(hook.ctx, new);
        return true;
    }

    /// `POST /refresh`, for a session of `login`.
    fn refresh(c: *Client, scratch: Allocator, arena: Allocator, refresh_token: []const u8, refusal: *Refusal) Error!Tokens {
        var req = try api.refresh(c.gpa, refresh_token);
        defer req.deinit(c.gpa);
        const o = try c.answerObject(scratch, arena, &req, refusal);
        return .{ .access = text(o, "access_token") orelse return error.MalformedAnswer, .refresh = text(o, "refresh_token") };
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
        if (res.status != 200) {
            // An error answer is short; one that is not has no text to read.
            const body = res.readAllAllocTimeout(scratch, max_error_body, c.options.body_timeout_ms) catch |err| switch (err) {
                error.BodyTooLarge => "",
                else => |e| return e,
            };
            refusal.* = try .parse(arena, res.status, res.header("retry-after"), body);
            return error.Refused;
        }
        var budget: Budget = .init(scratch, c.options.max_answer_memory);
        const body = res.readAllAllocTimeout(budget.allocator(), c.options.max_response, c.options.body_timeout_ms) catch |err| return if (err == error.OutOfMemory and budget.exceeded) error.AnswerTooBig else err;
        return matrix_json.parse(budget.allocator(), body, .{ .duplicate_keys = .last, .max_members = c.options.max_object_members }) catch |err| switch (err) {
            error.OutOfMemory => if (budget.exceeded) error.AnswerTooBig else error.OutOfMemory,
            error.TooManyMembers => error.TooManyMembers,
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

/// Whether a URL reference opens with a colon before any `/`, `?` or `#`: a
/// scheme (RFC 3986 §4.2), or text that is no relative reference either (its
/// first path segment may not hold one). Both are refused unless `http(s)`.
fn hasScheme(ref: []const u8) bool {
    const colon = std.mem.findAny(u8, ref, ":/?#") orelse return false;
    return ref[colon] == ':';
}

fn sameOrigin(a: http.Url, b: http.Url) bool {
    return a.scheme == b.scheme and a.port == b.port and std.ascii.eqlIgnoreCase(a.host, b.host);
}

fn text(o: std.json.ObjectMap, key: []const u8) ?[]const u8 {
    const v = o.get(key) orelse return null;
    return if (v == .string) v.string else null;
}

fn isBearer(token_type: []const u8) bool {
    return std.ascii.eqlIgnoreCase(token_type, "Bearer");
}

/// What fits a header line as it is.
fn validToken(token: []const u8) bool {
    if (token.len == 0) return false;
    for (token) |ch| if (ch <= ' ' or ch >= 0x7f) return false;
    return true;
}
