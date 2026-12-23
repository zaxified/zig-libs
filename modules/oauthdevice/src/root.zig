// SPDX-License-Identifier: MIT

//! OAuth 2.0 Device Authorization Grant (RFC 8628) — the client side, over this
//! collection's `http` client: discover the issuer's endpoints (OpenID Connect
//! Discovery / RFC 8414), ask for a device code, show the user where to enter it,
//! and poll the token endpoint until the user has approved. What a command-line
//! program needs to get a bearer token without a browser of its own.
//!
//! Behaviour is libpq's built-in OAuth flow (PostgreSQL 18/19, `libpq-oauth`),
//! the reference: strict issuer equality (RFC 9207), HTTPS endpoints only, no
//! redirects, `application/json` answers of at most 256 KiB, JSON without
//! duplicate fields and with the types the RFCs give, a missing `interval`
//! taken as 5 s and `slow_down` adding 5 s for good, the user prompted once the
//! first token request has answered (so a broken token endpoint fails before
//! anyone is asked to act). `pg`'s `Config.oauth_token` hook is one consumer:
//! see the module's README for the few lines that connect the two.

const std = @import("std");
const Allocator = std.mem.Allocator;
const http = @import("http");

pub const meta = .{
    .doc = "OAuth 2.0 device authorization grant (RFC 8628) client over `http`: issuer discovery, device code, user prompt, token polling; libpq's built-in flow as the reference",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    .concurrency = .reentrant,
    .model_after = "libpq's built-in OAuth device flow (libpq-oauth, PostgreSQL 18/19); oauth2 crates' device flow",
    .deps = .{"http"},
};

/// The largest answer read from any endpoint (libpq's MAX_OAUTH_RESPONSE_SIZE).
pub const max_response = 256 * 1024;
/// Most fields of the top-level object of an answer: `parseJson` keeps them in a
/// map with a fixed hash seed, so their number is bounded.
const max_fields = 1000;
/// The deepest nesting a JSON answer may have, its top-level object counted
/// as the first level (libpq's MAX_OAUTH_NESTING_LEVEL): a field's value
/// may hold `max_nesting - 1` levels of containers.
pub const max_nesting = 16;
/// The polling interval when the server names none (RFC 8628 §3.2).
pub const default_interval_s = 5;

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    /// The HTTP exchange failed (connection, TLS, timeout); `Diagnostic`
    /// names the step. Not returned for a token poll: that is retried with
    /// a backoff until `expires_in` (`AuthorizationFailed`, `expired_token`).
    HttpFailed,
    /// A status the step does not allow (`Diagnostic` has it).
    UnexpectedStatus,
    /// An answer that is not `application/json`.
    UnexpectedContentType,
    /// An answer longer than `max_response`.
    ResponseTooLarge,
    /// An answer that is not a JSON object of the expected fields: not
    /// JSON, nested past `max_nesting`, a field twice, a required one
    /// missing, a known one of another type.
    InvalidResponse,
    /// The discovery document's `issuer` is not `Options.issuer` exactly.
    IssuerMismatch,
    /// The issuer offers no device authorization endpoint.
    NoDeviceEndpoint,
    /// An endpoint that is not `https://` (and `Options.allow_http` is off).
    InsecureEndpoint,
    /// The prompt hook declined.
    PromptDeclined,
    /// The provider answered with an error other than `authorization_pending`
    /// or `slow_down` (`access_denied`, `expired_token`, …), or refused the
    /// device authorization; `Diagnostic` has its description and code.
    AuthorizationFailed,
    /// `slow_down` pushed the interval past what an `i32` holds.
    IntervalOverflow,
    /// `Options.device_params` or `token_params` names a parameter the flow sets itself
    /// (`client_id`, `client_secret`, `device_code`, `grant_type`, `scope`).
    ReservedParameter,
};

/// What went wrong, in libpq's words, and the provider's own for a program to act on.
pub const Diagnostic = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,
    /// The status of the last answer; 0 when the last request got none.
    status: u16 = 0,
    code_buf: [64]u8 = undefined,
    code_len: usize = 0,

    /// The provider's `error` (`access_denied`, `expired_token`, RFC 8628 §3.5) after
    /// `error.AuthorizationFailed`, its first 64 bytes; otherwise empty.
    pub fn code(d: *const Diagnostic) []const u8 {
        return d.code_buf[0..d.code_len];
    }

    pub fn message(d: *const Diagnostic) []const u8 {
        return d.buf[0..d.len];
    }

    fn set(d: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        const text: []const u8 = std.fmt.bufPrint(&d.buf, fmt, args) catch &d.buf;
        d.len = text.len;
    }
};

/// What the user is asked to do (libpq's PGpromptOAuthDevice).
pub const Prompt = struct {
    verification_uri: []const u8,
    user_code: []const u8,
    /// The URI with the code in it, when the provider gives one.
    verification_uri_complete: ?[]const u8,
    /// Seconds the code stays valid.
    expires_in: i32,

    /// libpq's default text (printed to standard error when no hook
    /// handles the prompt).
    pub fn write(p: Prompt, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("Visit {s} and enter the code: {s}\n", .{ p.verification_uri, p.user_code });
    }
};

pub const PromptHook = struct {
    ctx: ?*anyopaque = null,
    /// Show `p` to the user; an error declines (the flow fails).
    show: *const fn (ctx: ?*anyopaque, p: Prompt) error{Declined}!void,
};

/// How the client secret reaches the provider (RFC 6749 §2.3.1; Go's `oauth2.AuthStyle`,
/// the Rust crate's `AuthType`).
pub const ClientAuth = enum {
    /// HTTP Basic of the form-encoded id and secret when there is a secret (libpq's way, the
    /// default); a public client sends `client_id` in the body.
    basic,
    /// `client_id` and, when there is one, `client_secret` in the request body.
    body,
};

/// The two endpoints the flow needs, when the provider has no discovery document.
pub const Endpoints = struct {
    /// RFC 8628 §3.1's device authorization endpoint.
    device_authorization: []const u8,
    token: []const u8,
};

pub const Options = struct {
    /// The issuer identifier expected (libpq's `oauth_issuer`). Not read with `endpoints`.
    issuer: []const u8 = "",
    /// The discovery document's URL (the database server's, or the
    /// issuer's `/.well-known/openid-configuration`). Not read with `endpoints`.
    discovery_uri: []const u8 = "",
    /// The endpoints given directly: no discovery request is made and `issuer` and
    /// `discovery_uri` are not read (Go's `oauth2.Config.Endpoint`). The https rule
    /// of `allow_http` still holds for both.
    endpoints: ?Endpoints = null,
    client_id: []const u8,
    /// Sent as `client_auth` says (HTTP Basic by default, RFC 6749 §2.3.1) when given.
    client_secret: ?[]const u8 = null,
    client_auth: ClientAuth = .basic,
    /// Extra form parameters of the device authorization request (`audience`, `resource`, ...;
    /// Go's `oauth2.SetAuthURLParam`), after the flow's own. A name the flow sets itself is
    /// `error.ReservedParameter`.
    device_params: []const http.form.Pair = &.{},
    /// The same for every token request.
    token_params: []const http.form.Pair = &.{},
    /// Asked for when non-empty.
    scope: ?[]const u8 = null,
    prompt: PromptHook,
    /// `http://` endpoints accepted (libpq's PGOAUTHDEBUG=UNSAFE): tests
    /// and local development only.
    allow_http: bool = false,
    /// An error body (RFC 6749 §5.2) counts with any 4xx status, not only with the 400 and
    /// 401 that libpq takes: the Matrix Authentication Service answers
    /// `authorization_pending` with 403. A 4xx without such a body stays
    /// `error.UnexpectedStatus`.
    any_error_status: bool = false,
    /// Waits between polls (`std.Io.sleep`); a canceled wait ends the flow.
    io: std.Io,
};

/// The token answer: the access token with its type, lifetime, refresh token and scope
/// (RFC 6749 §5.1; Go's `oauth2.Token`). Owned by the caller.
pub const Token = struct {
    access_token: []u8,
    token_type: []u8,
    /// Seconds the access token lives, rounded down; null when the provider names none.
    expires_in: ?i32 = null,
    refresh_token: ?[]u8 = null,
    scope: ?[]u8 = null,

    /// Wipes the secrets (access and refresh token), then frees everything.
    pub fn deinit(t: *Token, gpa: Allocator) void {
        std.crypto.secureZero(u8, t.access_token);
        gpa.free(t.access_token);
        gpa.free(t.token_type);
        if (t.refresh_token) |r| {
            std.crypto.secureZero(u8, r);
            gpa.free(r);
        }
        if (t.scope) |s| gpa.free(s);
        t.* = undefined;
    }
};

/// The access token, owned by the caller (a secret: wipe it before freeing).
pub fn token(c: *http.Client, gpa: Allocator, opts: Options, diag: ?*Diagnostic) Error![]u8 {
    const t = try run(c, gpa, opts, diag, false);
    gpa.free(t.token_type);
    return t.access_token;
}

/// The same flow as `token`, returning the whole answer. Unlike `token`, it reads the
/// optional fields `expires_in` (a number), `refresh_token` and `scope` (strings) and refuses
/// the answer when one has another type (`InvalidResponse`); `token` ignores them, as libpq.
pub fn tokenResponse(c: *http.Client, gpa: Allocator, opts: Options, diag: ?*Diagnostic) Error!Token {
    return run(c, gpa, opts, diag, true);
}

/// Appends `extra` to `list`, refusing the names the flow sets itself.
fn addExtra(a: Allocator, list: *std.ArrayList(http.form.Pair), extra: []const http.form.Pair, d: *Diagnostic) Error!void {
    for (extra) |p| {
        for ([_][]const u8{ "client_id", "client_secret", "device_code", "grant_type", "scope" }) |r| if (std.mem.eql(u8, p.name, r)) {
            d.set("cannot run OAuth device authorization: parameter \"{s}\" is set by the flow", .{p.name});
            return error.ReservedParameter;
        };
        try list.append(a, p);
    }
}

fn run(c: *http.Client, gpa: Allocator, opts: Options, diag: ?*Diagnostic, comptime full: bool) Error!Token {
    var local: Diagnostic = .{};
    const d = diag orelse &local;
    d.* = .{};
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var device_ep: []const u8 = undefined;
    var token_ep: []const u8 = undefined;
    if (opts.endpoints) |ep| {
        device_ep = ep.device_authorization;
        token_ep = ep.token;
    } else {
        // Discovery. libpq restricts every request to https (curl's protocol
        // list), this one included: a plain-http discovery document would let
        // whoever is on the path pick the endpoints that receive the device
        // code and the client secret.
        if (!opts.allow_http and !isHttps(opts.discovery_uri)) {
            d.set("cannot run OAuth device authorization: discovery URI \"{s}\" must use HTTPS", .{opts.discovery_uri});
            return error.InsecureEndpoint;
        }
        const disc = try exchange(c, a, .get, opts.discovery_uri, null, null, d, "could not fetch OpenID discovery document");
        if (disc.status != 200) {
            d.set("could not fetch OpenID discovery document: unexpected response code {d}", .{disc.status});
            return error.UnexpectedStatus;
        }
        const provider = try parseJson(a, disc, &.{
            .{ .name = "issuer", .kind = .string, .required = true },
            .{ .name = "token_endpoint", .kind = .string, .required = true },
            .{ .name = "device_authorization_endpoint", .kind = .string },
            .{ .name = "grant_types_supported", .kind = .strings },
        }, d, "could not parse OpenID discovery document");
        const issuer = provider.get("issuer").?.string;
        if (!std.mem.eql(u8, issuer, opts.issuer)) {
            d.set("could not parse OpenID discovery document: issuer identifier ({s}) does not match oauth_issuer ({s})", .{ issuer, opts.issuer });
            return error.IssuerMismatch;
        }
        device_ep = (provider.get("device_authorization_endpoint") orelse {
            d.set("cannot run OAuth device authorization: issuer \"{s}\" does not provide a device authorization endpoint", .{issuer});
            return error.NoDeviceEndpoint;
        }).string;
        token_ep = provider.get("token_endpoint").?.string;
    }
    if (!opts.allow_http) {
        if (!isHttps(device_ep)) {
            d.set("cannot run OAuth device authorization: device authorization endpoint \"{s}\" must use HTTPS", .{device_ep});
            return error.InsecureEndpoint;
        }
        if (!isHttps(token_ep)) {
            d.set("cannot run OAuth device authorization: token endpoint \"{s}\" must use HTTPS", .{token_ep});
            return error.InsecureEndpoint;
        }
    }

    // The device authorization request.
    const basic = if (opts.client_secret) |secret| (if (opts.client_auth == .basic) try basicAuth(a, opts.client_id, secret) else null) else null;
    var pairs: std.ArrayList(http.form.Pair) = .empty;
    if (opts.scope) |sc| if (sc.len > 0) try pairs.append(a, .{ .name = "scope", .value = sc });
    if (basic == null) try pairs.append(a, .{ .name = "client_id", .value = opts.client_id });
    if (opts.client_auth == .body) if (opts.client_secret) |secret| try pairs.append(a, .{ .name = "client_secret", .value = secret });
    try addExtra(a, &pairs, opts.device_params, d);
    const authz_res = try exchange(c, a, .post, device_ep, try http.form.encodeAlloc(a, pairs.items), basic, d, "could not obtain device authorization");
    if (authz_res.status != 200) return tokenError(a, authz_res, opts, d, "could not obtain device authorization");
    const authz = try parseJson(a, authz_res, &.{
        .{ .name = "device_code", .kind = .string, .required = true },
        .{ .name = "user_code", .kind = .string, .required = true },
        .{ .name = "verification_uri", .kind = .string },
        .{ .name = "verification_url", .kind = .string },
        .{ .name = "verification_uri_complete", .kind = .string },
        .{ .name = "expires_in", .kind = .number, .required = true },
        .{ .name = "interval", .kind = .number },
    }, d, "could not parse device authorization");
    const verification = authz.get("verification_uri") orelse authz.get("verification_url") orelse {
        d.set("could not parse device authorization: field \"verification_uri\" is missing", .{});
        return error.InvalidResponse;
    };
    var interval: i32 = if (authz.get("interval")) |v| clampCeil(v.number) else default_interval_s;
    const prompt: Prompt = .{
        .verification_uri = verification.string,
        .user_code = authz.get("user_code").?.string,
        .verification_uri_complete = if (authz.get("verification_uri_complete")) |v| v.string else null,
        .expires_in = clampFloor(authz.get("expires_in").?.number),
    };

    // Polling, the user prompted after the first answer.
    const device_code = authz.get("device_code").?.string;
    var prompted = false;
    // Seconds slept since the device code was issued, and the transport
    // failures in a row (RFC 8628 §3.5 backoff). The deadline is counted in
    // waits, not read from a clock: request time is not in it, so the last
    // poll may come a little after `expires_in`, and the provider answers
    // `expired_token` then.
    var slept: i64 = 0;
    var failures: u32 = 0;
    const lifetime: i64 = prompt.expires_in;
    // Each poll's request and answer live in an arena of their own, reset
    // before the next poll: a provider that keeps answering
    // `authorization_pending` (libpq has no deadline either) costs one
    // answer's memory, not one per poll.
    var poll_arena: std.heap.ArenaAllocator = .init(gpa);
    defer poll_arena.deinit();
    const pa = poll_arena.allocator();
    while (true) {
        _ = poll_arena.reset(.retain_capacity);
        var tp: std.ArrayList(http.form.Pair) = .empty;
        try tp.append(pa, .{ .name = "device_code", .value = device_code });
        try tp.append(pa, .{ .name = "grant_type", .value = "urn:ietf:params:oauth:grant-type:device_code" });
        if (basic == null) try tp.append(pa, .{ .name = "client_id", .value = opts.client_id });
        if (opts.client_auth == .body) if (opts.client_secret) |secret| try tp.append(pa, .{ .name = "client_secret", .value = secret });
        try addExtra(pa, &tp, opts.token_params, d);
        const res = exchange(c, pa, .post, token_ep, try http.form.encodeAlloc(pa, tp.items), basic, d, "could not obtain access token") catch |e| {
            // Only a failure on the wire is retried (connect, TLS, timeout,
            // reset, a body cut short); an answer the module refuses is not.
            if (e != error.HttpFailed) return e;
            failures +|= 1;
            const delay = backoff(interval, failures);
            if (slept + delay >= lifetime) {
                var last: [256]u8 = undefined;
                const cause = last[0..@min(d.len, last.len)];
                @memcpy(cause, d.buf[0..cause.len]);
                d.set("could not obtain access token: the device code expired while the token endpoint was unreachable ({s}) (expired_token)", .{cause});
                const ec = "expired_token";
                @memcpy(d.code_buf[0..ec.len], ec);
                d.code_len = ec.len;
                return error.AuthorizationFailed;
            }
            try opts.io.sleep(.fromSeconds(delay), .awake);
            slept += delay;
            continue;
        };
        failures = 0;
        var got: ?Doc = null;
        var slow_down = false;
        if (res.status == 200) {
            got = try parseJson(pa, res, if (full) &.{
                .{ .name = "access_token", .kind = .string, .required = true },
                .{ .name = "token_type", .kind = .string, .required = true },
                .{ .name = "expires_in", .kind = .number },
                .{ .name = "refresh_token", .kind = .string },
                .{ .name = "scope", .kind = .string },
            } else &.{
                .{ .name = "access_token", .kind = .string, .required = true },
                .{ .name = "token_type", .kind = .string, .required = true },
            }, d, "could not parse access token response");
        } else if (try errorBody(pa, res, opts, d, "could not obtain access token")) |err| {
            const code = err.get("error").?.string;
            slow_down = std.mem.eql(u8, code, "slow_down");
            if (!slow_down and !std.mem.eql(u8, code, "authorization_pending")) {
                recordError(d, "could not obtain access token", err, res.status, opts.client_secret != null);
                return error.AuthorizationFailed;
            }
        } else return error.UnexpectedStatus;
        if (!prompted) {
            opts.prompt.show(opts.prompt.ctx, prompt) catch {
                d.set("device prompt failed", .{});
                return error.PromptDeclined;
            };
            prompted = true;
        }
        if (got) |tok| {
            const access = try gpa.dupe(u8, tok.get("access_token").?.string);
            errdefer gpa.free(access);
            const ttype = try gpa.dupe(u8, tok.get("token_type").?.string);
            errdefer gpa.free(ttype);
            var out: Token = .{ .access_token = access, .token_type = ttype };
            if (full) {
                if (tok.get("expires_in")) |v| out.expires_in = clampFloor(v.number);
                if (tok.get("refresh_token")) |v| out.refresh_token = try gpa.dupe(u8, v.string);
                errdefer if (out.refresh_token) |r| gpa.free(r);
                if (tok.get("scope")) |v| out.scope = try gpa.dupe(u8, v.string);
            }
            return out;
        }
        if (slow_down) {
            interval = std.math.add(i32, interval, 5) catch {
                d.set("could not obtain access token: slow_down interval overflow", .{});
                return error.IntervalOverflow;
            };
        }
        try opts.io.sleep(.fromSeconds(interval), .awake);
        slept += interval;
    }
}

/// The longest wait after transport failures, unless the interval is already
/// longer (then twice the interval: a failure always waits longer than a poll).
pub const max_backoff_s = 60;

/// The wait before the next poll after `failures` (>= 1) transport failures in a
/// row: the interval doubled each time (RFC 8628 §3.5), at most `max_backoff_s`
/// and never less than twice the interval. A server answer starts the count again.
fn backoff(interval: i32, failures: u32) i64 {
    const base: i64 = interval;
    const cap = @max(@as(i64, max_backoff_s), 2 * base);
    var wait = base;
    var i: u32 = 0;
    while (i < failures and wait < cap) : (i += 1) wait *= 2;
    return @min(wait, cap);
}

fn isHttps(url: []const u8) bool {
    return url.len >= "https://".len and std.ascii.eqlIgnoreCase(url[0.."https://".len], "https://");
}

/// HTTP Basic credentials, each part form-encoded first (RFC 6749 §2.3.1).
fn basicAuth(a: Allocator, id: []const u8, secret: []const u8) Allocator.Error![]const u8 {
    var plain: std.Io.Writer.Allocating = .init(a);
    http.form.escape(&plain.writer, id) catch return error.OutOfMemory;
    plain.writer.writeByte(':') catch return error.OutOfMemory;
    http.form.escape(&plain.writer, secret) catch return error.OutOfMemory;
    const raw = plain.written();
    const enc = std.base64.standard.Encoder;
    const out = try a.alloc(u8, "Basic ".len + enc.calcSize(raw.len));
    @memcpy(out[0.."Basic ".len], "Basic ");
    _ = enc.encode(out["Basic ".len..], raw);
    return out;
}

/// libpq's parse_interval: rounded up, at least 1, at most `i32` max.
fn clampCeil(x: f64) i32 {
    const c = @ceil(x);
    if (!(c >= 1)) return 1;
    if (c >= @as(f64, std.math.maxInt(i32))) return std.math.maxInt(i32);
    return @intFromFloat(c);
}

/// libpq's parse_expires_in: rounded down, clamped to `i32`.
fn clampFloor(x: f64) i32 {
    const f = @floor(x);
    if (f >= @as(f64, std.math.maxInt(i32))) return std.math.maxInt(i32);
    if (!(f > @as(f64, std.math.minInt(i32)))) return std.math.minInt(i32);
    return @intFromFloat(f);
}

const Response = struct { status: u16, body: []const u8, content_type: ?[]const u8 };

fn exchange(c: *http.Client, a: Allocator, method: http.Method, url: []const u8, body: ?[]const u8, basic: ?[]const u8, d: *Diagnostic, ctx: []const u8) Error!Response {
    var headers: [3]http.Header = undefined;
    var n: usize = 0;
    headers[n] = .{ .name = "Accept", .value = "application/json" };
    n += 1;
    if (body != null) {
        headers[n] = .{ .name = "Content-Type", .value = http.form.urlencoded_type };
        n += 1;
    }
    if (basic) |b| {
        headers[n] = .{ .name = "Authorization", .value = b };
        n += 1;
    }
    d.status = 0;
    var res = c.request(method, url, .{ .headers = headers[0..n], .body = body, .follow_redirects = false }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        else => {
            d.set("{s}: {t}", .{ ctx, e });
            return error.HttpFailed;
        },
    };
    defer res.deinit();
    d.status = res.status;
    const ct = if (res.header("content-type")) |v| try a.dupe(u8, v) else null;
    const data = res.readAllAlloc(a, max_response) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.BodyTooLarge => {
            d.set("{s}: response is too large", .{ctx});
            return error.ResponseTooLarge;
        },
        else => {
            d.set("{s}: {t}", .{ ctx, e });
            return error.HttpFailed;
        },
    };
    return .{ .status = res.status, .body = data, .content_type = ct };
}

fn tokenError(a: Allocator, res: Response, opts: Options, d: *Diagnostic, ctx: []const u8) Error {
    const err = try errorBody(a, res, opts, d, ctx) orelse return error.UnexpectedStatus;
    recordError(d, ctx, err, res.status, opts.client_secret != null);
    return error.AuthorizationFailed;
}

/// The error body of a refusal; null, and said in `d`, when the status is not one that has one.
fn errorBody(a: Allocator, res: Response, opts: Options, d: *Diagnostic, ctx: []const u8) Error!?Doc {
    const expected = res.status == 400 or res.status == 401;
    if (expected or (opts.any_error_status and res.status / 100 == 4)) {
        if (parseJson(a, res, &.{
            .{ .name = "error", .kind = .string, .required = true },
            .{ .name = "error_description", .kind = .string },
        }, d, "could not parse token error response")) |err| return err else |e| if (expected or e == error.OutOfMemory) return e;
    }
    d.set("{s}: unexpected response code {d}", .{ ctx, res.status });
    return null;
}

/// libpq's record_token_error: the description (or, for a 401 without one,
/// what is wrong with the client's credentials), then the code.
fn recordError(d: *Diagnostic, ctx: []const u8, err: Doc, status: u16, used_basic: bool) void {
    const code = err.get("error").?.string;
    d.code_len = @min(code.len, d.code_buf.len);
    @memcpy(d.code_buf[0..d.code_len], code[0..d.code_len]);
    if (err.get("error_description")) |desc| {
        d.set("{s}: {s} ({s})", .{ ctx, desc.string, code });
    } else if (status == 401) {
        const why = if (used_basic) "provider rejected the oauth_client_secret" else "provider requires client authentication, and no oauth_client_secret is set";
        d.set("{s}: {s} ({s})", .{ ctx, why, code });
    } else d.set("{s}: ({s})", .{ ctx, code });
}

// ── JSON ─────────────────────────────────────────────────────────────────────

const Kind = enum { string, number, strings };
const Spec = struct { name: []const u8, kind: Kind, required: bool = false };
const Value = union(Kind) { string: []const u8, number: f64, strings: []const []const u8 };

const Doc = struct {
    specs: []const Spec,
    values: []?Value,

    fn get(doc: Doc, name: []const u8) ?Value {
        for (doc.specs, doc.values) |s, v| if (std.mem.eql(u8, s.name, name)) return v;
        return null;
    }
};

/// The top-level object's fields named in `specs` (others are skipped), as
/// libpq's parse_oauth_json reads them: the content type was checked by the
/// caller; a field twice, a known one of another type, a required one
/// missing, nesting past `max_nesting` or anything not a JSON object is
/// `InvalidResponse`.
fn parseJson(a: Allocator, res: Response, comptime specs: []const Spec, d: *Diagnostic, ctx: []const u8) Error!Doc {
    try checkContentType(res.content_type, d, ctx);
    const body = res.body;
    const values = try a.alloc(?Value, specs.len);
    @memset(values, null);
    var seen: std.StringHashMapUnmanaged(void) = .empty;
    var sc: std.json.Scanner = .initCompleteInput(a, body);
    const bad = struct {
        fn f(dd: *Diagnostic, c: []const u8, comptime fmt: []const u8, args: anytype) Error {
            var tmp: [400]u8 = undefined;
            const what = std.fmt.bufPrint(&tmp, fmt, args) catch "malformed";
            dd.set("{s}: {s}", .{ c, what });
            return error.InvalidResponse;
        }
    }.f;
    // The scanner's errors: a failed allocation is the caller's
    // `OutOfMemory`, anything else is not JSON (review 2026-12-03).
    const notJson = struct {
        fn f(dd: *Diagnostic, c: []const u8, e: anyerror) Error {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            dd.set("{s}: the response is not JSON", .{c});
            return error.InvalidResponse;
        }
    }.f;
    const first = sc.next() catch |e| return notJson(d, ctx, e);
    if (first != .object_begin) return bad(d, ctx, "top-level element must be an object", .{});
    while (true) {
        const key_tok = sc.nextAlloc(a, .alloc_always) catch |e| return notJson(d, ctx, e);
        const key = switch (key_tok) {
            .allocated_string => |k| k,
            .object_end => break,
            else => return bad(d, ctx, "the response is not JSON", .{}),
        };
        if (seen.count() >= max_fields) return bad(d, ctx, "too many fields", .{});
        const gop = try seen.getOrPut(a, key);
        if (gop.found_existing) return bad(d, ctx, "field \"{s}\" is duplicated", .{key});
        const t = sc.peekNextTokenType() catch |e| return notJson(d, ctx, e);
        var known = false;
        inline for (specs, 0..) |spec, i| if (std.mem.eql(u8, spec.name, key)) {
            known = true;
            switch (spec.kind) {
                .string => {
                    if (t != .string) return bad(d, ctx, "field \"{s}\" must be a string", .{key});
                    const v = sc.nextAlloc(a, .alloc_always) catch |e| return notJson(d, ctx, e);
                    values[i] = .{ .string = v.allocated_string };
                },
                .number => {
                    if (t != .number) return bad(d, ctx, "field \"{s}\" must be a number", .{key});
                    const v = sc.nextAlloc(a, .alloc_always) catch |e| return notJson(d, ctx, e);
                    values[i] = .{ .number = std.fmt.parseFloat(f64, v.allocated_number) catch return bad(d, ctx, "field \"{s}\" must be a number", .{key}) };
                },
                .strings => {
                    if (t != .array_begin) return bad(d, ctx, "field \"{s}\" must be an array of strings", .{key});
                    _ = sc.next() catch unreachable;
                    var list: std.ArrayList([]const u8) = .empty;
                    while (true) {
                        const el = sc.nextAlloc(a, .alloc_always) catch |e| return notJson(d, ctx, e);
                        switch (el) {
                            .array_end => break,
                            .allocated_string => |s| try list.append(a, s),
                            else => return bad(d, ctx, "field \"{s}\" must be an array of strings", .{key}),
                        }
                    }
                    values[i] = .{ .strings = list.items };
                },
            }
        };
        if (!known) try skipValue(&sc, d, ctx);
    }
    const end = sc.next() catch |e| return notJson(d, ctx, e);
    if (end != .end_of_document) return bad(d, ctx, "the response is not JSON", .{});
    inline for (specs, 0..) |s, i| if (s.required and values[i] == null) return bad(d, ctx, "field \"{s}\" is missing", .{s.name});
    return .{ .specs = specs, .values = values };
}

/// libpq's check_content_type: `application/json`, case aside, then the
/// end or parameters (`;`, optional spaces or tabs before it).
fn checkContentType(ct: ?[]const u8, d: *Diagnostic, ctx: []const u8) Error!void {
    const want = "application/json";
    const v = ct orelse {
        d.set("{s}: no content type was provided", .{ctx});
        return error.UnexpectedContentType;
    };
    ok: {
        if (v.len < want.len or !std.ascii.eqlIgnoreCase(v[0..want.len], want)) break :ok;
        if (v.len == want.len) return;
        // Only parameters may follow: optional whitespace, then ';'.
        for (v[want.len..]) |ch| switch (ch) {
            ';' => return,
            ' ', '\t' => {},
            else => break :ok,
        };
    }
    d.set("{s}: unexpected content type: \"{s}\"", .{ ctx, v });
    return error.UnexpectedContentType;
}

/// Skips one field's value. The top-level object is the first level, so the
/// value may open `max_nesting - 1` levels (libpq counts the same way; the
/// libpq differential found the off-by-one, 2026-12-04).
fn skipValue(sc: *std.json.Scanner, d: *Diagnostic, ctx: []const u8) Error!void {
    var depth: usize = 0;
    while (true) {
        const t = sc.next() catch |e| {
            if (e == error.OutOfMemory) return error.OutOfMemory;
            d.set("{s}: the response is not JSON", .{ctx});
            return error.InvalidResponse;
        };
        switch (t) {
            .object_begin, .array_begin => {
                depth += 1;
                if (depth + 1 > max_nesting) {
                    d.set("{s}: JSON is too deeply nested", .{ctx});
                    return error.InvalidResponse;
                }
            },
            .object_end, .array_end => depth -= 1,
            .end_of_document => {
                d.set("{s}: the response is not JSON", .{ctx});
                return error.InvalidResponse;
            },
            // A string with escapes comes in parts; only its last part
            // (`.string`) ends it. Read as the value's end, the rest of the
            // string became the next key (review 2026-12-03).
            .partial_string, .partial_string_escaped_1, .partial_string_escaped_2, .partial_string_escaped_3, .partial_string_escaped_4, .partial_number => continue,
            else => {},
        }
        if (depth == 0) return;
    }
}

test "isHttps: the scheme, case aside; nothing shorter than it" {
    try std.testing.expect(isHttps("https://"));
    try std.testing.expect(isHttps("HTTPS://h"));
    try std.testing.expect(!isHttps("https:/"));
    try std.testing.expect(!isHttps("http"));
    try std.testing.expect(!isHttps(""));
    try std.testing.expect(!isHttps("http://h"));
}

test "clampCeil and clampFloor: libpq's interval and expires_in bounds" {
    try std.testing.expectEqual(@as(i32, 1), clampCeil(std.math.nan(f64)));
    try std.testing.expectEqual(@as(i32, 1), clampCeil(0));
    try std.testing.expectEqual(@as(i32, 1), clampCeil(-7));
    try std.testing.expectEqual(@as(i32, 3), clampCeil(2.1));
    try std.testing.expectEqual(@as(i32, std.math.maxInt(i32)), clampCeil(1e12));
    try std.testing.expectEqual(@as(i32, std.math.maxInt(i32)), clampCeil(2147483646.5));
    try std.testing.expectEqual(@as(i32, 2147483646), clampCeil(2147483645.5));
    try std.testing.expectEqual(@as(i32, 2), clampFloor(2.9));
    try std.testing.expectEqual(@as(i32, -3), clampFloor(-2.1));
    try std.testing.expectEqual(@as(i32, std.math.maxInt(i32)), clampFloor(1e12));
    try std.testing.expectEqual(@as(i32, std.math.maxInt(i32)), clampFloor(2147483647.9));
    try std.testing.expectEqual(@as(i32, std.math.minInt(i32)), clampFloor(-1e12));
    try std.testing.expectEqual(@as(i32, std.math.minInt(i32)), clampFloor(-2147483648.0));
    try std.testing.expectEqual(@as(i32, std.math.minInt(i32) + 1), clampFloor(-2147483647.0));
    try std.testing.expectEqual(@as(i32, std.math.minInt(i32)), clampFloor(std.math.nan(f64)));
}

test {
    _ = @import("flow_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("libpq_replay_test.zig");
}
