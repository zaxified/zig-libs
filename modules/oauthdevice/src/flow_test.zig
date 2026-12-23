// SPDX-License-Identifier: MIT

//! The device flow against a scripted provider: `http.Client`'s round tripper
//! answers each request in turn and records what was sent; waits are recorded,
//! not slept. Expected values are RFC 8628's, RFC 6749's and libpq's
//! (`libpq-oauth`) rules, as the module's SPEC lists them.

const std = @import("std");
const http = @import("http");
const od = @import("root.zig");
const testing = std.testing;

const Step = struct {
    method: http.Method,
    url: []const u8,
    status: u16 = 200,
    content_type: ?[]const u8 = "application/json",
    body: []const u8,
    /// The request never gets an answer: the transport fails.
    fail: bool = false,
};

const Provider = struct {
    steps: []const Step,
    at: usize = 0,
    /// What each request carried: its body and Authorization header.
    bodies: [80][256]u8 = undefined,
    body_lens: [80]usize = @splat(0),
    auth: [80]?[]const u8 = @splat(null),
    auth_buf: [80][128]u8 = undefined,
    /// Each request's Accept and Content-Type headers ("" when absent).
    accept: [80][]const u8 = @splat(""),
    ctype: [80][]const u8 = @splat(""),
    log: std.ArrayList(u8) = .empty,

    fn tripper(p: *Provider) http.Client.RoundTripper {
        return .{ .ctx = p, .round_trip = roundTrip };
    }

    fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const p: *Provider = @ptrCast(@alignCast(ctx.?));
        const i = p.at;
        if (i >= p.steps.len) return error.ConnectFailed;
        p.at += 1;
        const s = p.steps[i];
        var url_buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&url_buf);
        w.print("{t}://{s}{s}", .{ req.url.scheme, req.url.host, req.url.path }) catch unreachable;
        std.testing.expectEqualStrings(s.url, w.buffered()) catch @panic("unexpected URL");
        std.testing.expectEqual(s.method, req.method) catch @panic("unexpected method");
        if (req.body) |b| {
            @memcpy(p.bodies[i][0..b.len], b);
            p.body_lens[i] = b.len;
        }
        for (req.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, "authorization")) {
                @memcpy(p.auth_buf[i][0..h.value.len], h.value);
                p.auth[i] = p.auth_buf[i][0..h.value.len];
            }
            // The values the module sends are string literals: kept as they are.
            if (std.mem.eql(u8, h.name, "Accept")) p.accept[i] = h.value;
            if (std.mem.eql(u8, h.name, "Content-Type")) p.ctype[i] = h.value;
        }
        p.log.appendSlice(std.testing.allocator, "R") catch {};
        if (s.fail) return error.ConnectFailed;
        var hs: [1]http.Header = undefined;
        const headers: []const http.Header = if (s.content_type) |ct| blk: {
            hs[0] = .{ .name = "Content-Type", .value = ct };
            break :blk &hs;
        } else &.{};
        return c.synthetic(.{ .status = s.status, .headers = headers, .body = s.body });
    }

    fn body(p: *const Provider, i: usize) []const u8 {
        return p.bodies[i][0..p.body_lens[i]];
    }
};

/// An `Io` whose sleep records the duration instead of waiting.
const Clock = struct {
    waits: [80]i64 = undefined,
    n: usize = 0,

    fn sleep(ud: ?*anyopaque, t: std.Io.Timeout) std.Io.Cancelable!void {
        const c: *Clock = @ptrCast(@alignCast(ud.?));
        c.waits[c.n] = @intCast(@divTrunc(t.duration.raw.nanoseconds, std.time.ns_per_s));
        c.n += 1;
    }

    fn io(c: *Clock) std.Io {
        const vt = comptime blk: {
            var v = std.Io.failing.vtable.*;
            v.sleep = sleep;
            break :blk v;
        };
        return .{ .userdata = c, .vtable = &vt };
    }
};

const Prompter = struct {
    shown: usize = 0,
    decline: bool = false,
    log: ?*std.ArrayList(u8) = null,
    uri_buf: [64]u8 = undefined,
    uri_len: usize = 0,
    code_buf: [32]u8 = undefined,
    code_len: usize = 0,
    complete: bool = false,
    expires_in: i32 = 0,

    fn hook(p: *Prompter) od.PromptHook {
        return .{ .ctx = p, .show = show };
    }
    fn show(ctx: ?*anyopaque, pr: od.Prompt) error{Declined}!void {
        const p: *Prompter = @ptrCast(@alignCast(ctx.?));
        p.shown += 1;
        if (p.log) |l| l.appendSlice(std.testing.allocator, "P") catch {};
        @memcpy(p.uri_buf[0..pr.verification_uri.len], pr.verification_uri);
        p.uri_len = pr.verification_uri.len;
        @memcpy(p.code_buf[0..pr.user_code.len], pr.user_code);
        p.code_len = pr.user_code.len;
        p.complete = pr.verification_uri_complete != null;
        p.expires_in = pr.expires_in;
        if (p.decline) return error.Declined;
    }
};

const iss = "https://issuer.example";
const disc_url = "https://issuer.example/.well-known/openid-configuration";
const discovery_ok = "{\"issuer\":\"https://issuer.example\",\"token_endpoint\":\"https://issuer.example/token\",\"device_authorization_endpoint\":\"https://issuer.example/device\",\"grant_types_supported\":[\"urn:ietf:params:oauth:grant-type:device_code\"],\"x\":{\"y\":[1,2,{\"z\":null}]}}";
const device_ok = "{\"device_code\":\"DC\",\"user_code\":\"UC-42\",\"verification_uri\":\"https://issuer.example/activate\",\"expires_in\":600.7,\"interval\":1.5}";
const pending = "{\"error\":\"authorization_pending\"}";
const granted = "{\"access_token\":\"tok-123\",\"token_type\":\"Bearer\",\"expires_in\":3600}";

const Out = struct { provider: *Provider, clock: *Clock, prompter: *Prompter, diag: *od.Diagnostic };
const RunOptions = struct { secret: ?[]const u8 = null, scope: ?[]const u8 = "db openid", issuer: []const u8 = iss, allow_http: bool = false, decline: bool = false, gpa: std.mem.Allocator = testing.allocator, discovery_uri: []const u8 = disc_url };

fn run(steps: []const Step, opts_in: RunOptions, out: Out) od.Error![]u8 {
    out.provider.* = .{ .steps = steps };
    out.prompter.* = .{ .decline = opts_in.decline, .log = &out.provider.log };
    var c = http.Client.init(std.testing.io, testing.allocator, .{ .round_tripper = out.provider.tripper() });
    defer c.deinit();
    return od.token(&c, opts_in.gpa, .{
        .issuer = opts_in.issuer,
        .discovery_uri = opts_in.discovery_uri,
        .client_id = "cid",
        .client_secret = opts_in.secret,
        .scope = opts_in.scope,
        .prompt = out.prompter.hook(),
        .allow_http = opts_in.allow_http,
        .io = out.clock.io(),
    }, out.diag);
}

const Ctx = struct {
    p: Provider = undefined,
    c: Clock = .{},
    pr: Prompter = .{},
    d: od.Diagnostic = .{},

    fn out(x: *Ctx) Out {
        return .{ .provider = &x.p, .clock = &x.c, .prompter = &x.pr, .diag = &x.d };
    }
    fn deinit(x: *Ctx) void {
        x.p.log.deinit(testing.allocator);
    }
};

test "the flow: discovery, device code, the first poll, the prompt, waits of the interval, the token" {
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = pending },
        .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = pending },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, .{}, x.out());
    defer testing.allocator.free(tok);
    try testing.expectEqualStrings("tok-123", tok);
    // Prompted once, after the first token request answered.
    try testing.expectEqualStrings("RRRPRR", x.p.log.items);
    try testing.expectEqualStrings("https://issuer.example/activate", x.pr.uri_buf[0..x.pr.uri_len]);
    try testing.expectEqualStrings("UC-42", x.pr.code_buf[0..x.pr.code_len]);
    try testing.expect(!x.pr.complete);
    try testing.expectEqual(@as(i32, 600), x.pr.expires_in);
    // interval 1.5 rounds up to 2; two waits between three polls.
    try testing.expectEqualSlices(i64, &.{ 2, 2 }, x.c.waits[0..x.c.n]);
    // No secret: client_id in the body, no Authorization; the scope asked for.
    try testing.expectEqualStrings("scope=db+openid&client_id=cid", x.p.body(1));
    try testing.expectEqual(@as(?[]const u8, null), x.p.auth[1]);
    try testing.expectEqualStrings("device_code=DC&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=cid", x.p.body(2));
    // Every request asks for JSON; the POSTs say their body is a form, the GET has none.
    for (0..5) |i| try testing.expectEqualStrings("application/json", x.p.accept[i]);
    try testing.expectEqualStrings("", x.p.ctype[0]);
    for (1..5) |i| try testing.expectEqualStrings("application/x-www-form-urlencoded", x.p.ctype[i]);
    // A successful flow leaves the Diagnostic empty.
    try testing.expectEqualStrings("", x.d.message());
}

const tok_url = "https://issuer.example/token";
const dev_url = "https://issuer.example/device";
/// Interval 2, `expires_in` as given.
fn deviceExpiring(comptime secs: []const u8) []const u8 {
    return "{\"device_code\":\"DC\",\"user_code\":\"UC-42\",\"verification_uri\":\"https://issuer.example/activate\",\"expires_in\":" ++ secs ++ ",\"interval\":2}";
}
fn f() Step {
    return .{ .method = .post, .url = tok_url, .fail = true, .body = "" };
}
fn pend() Step {
    return .{ .method = .post, .url = tok_url, .status = 400, .body = pending };
}
fn grant() Step {
    return .{ .method = .post, .url = tok_url, .body = granted };
}
const front = [_]Step{
    .{ .method = .get, .url = disc_url, .body = discovery_ok },
    .{ .method = .post, .url = dev_url, .body = device_ok },
};

test "RFC 8628 3.5: a poll that fails on the wire is retried, the wait doubling from the interval; an answer starts it again" {
    // Interval 2 (1.5 rounded up). Hand-derived: failures 1,2,3 wait 2*2=4, 2*4=8, 2*8=16;
    // the pending answer resets the count, so it waits the plain interval 2; one more
    // failure waits 4 again, then the token.
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&(front ++ [_]Step{ f(), f(), f(), pend(), f(), grant() }), .{}, x.out());
    defer testing.allocator.free(tok);
    try testing.expectEqualStrings("tok-123", tok);
    try testing.expectEqualSlices(i64, &.{ 4, 8, 16, 2, 4 }, x.c.waits[0..x.c.n]);
    // The user is asked once, after the first answer (the pending one), not after a failure.
    try testing.expectEqual(@as(usize, 1), x.pr.shown);
    try testing.expectEqualStrings("RRRRRRPRR", x.p.log.items);
}

test "RFC 8628 3.5: the backoff stops at 60 s (twice the interval when that is longer)" {
    // Interval 2: 4, 8, 16, 32, then 64 would be over the cap: 60.
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&(front ++ [_]Step{ f(), f(), f(), f(), f(), grant() }), .{}, x.out());
    defer testing.allocator.free(tok);
    try testing.expectEqualSlices(i64, &.{ 4, 8, 16, 32, 60 }, x.c.waits[0..x.c.n]);
    // Interval 40 (a slow server): the cap is twice that, 80; every failure waits longer than a poll.
    var y: Ctx = .{};
    defer y.deinit();
    const tok2 = try run(&[_]Step{
        front[0],
        .{ .method = .post, .url = dev_url, .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"verification_uri\":\"https://issuer.example/a\",\"expires_in\":900,\"interval\":40}" },
        f(),
        f(),
        grant(),
    }, .{}, y.out());
    defer testing.allocator.free(tok2);
    try testing.expectEqualSlices(i64, &.{ 80, 80 }, y.c.waits[0..y.c.n]);
}

test "RFC 8628 3.5: slow_down still adds 5 s, and the backoff doubles the raised interval" {
    var x: Ctx = .{};
    defer x.deinit();
    const slow: Step = .{ .method = .post, .url = tok_url, .status = 400, .body = "{\"error\":\"slow_down\"}" };
    const tok = try run(&(front ++ [_]Step{ slow, f(), grant() }), .{}, x.out());
    defer testing.allocator.free(tok);
    // Interval 2 -> 7 (slept 7); a failure waits 2*7 = 14.
    try testing.expectEqualSlices(i64, &.{ 7, 14 }, x.c.waits[0..x.c.n]);
}

fn expiring(comptime secs: []const u8, n_fail: usize, x: *Ctx) od.Error![]u8 {
    const steps = [_]Step{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = dev_url, .body = deviceExpiring(secs) },
    } ++ @as([8]Step, @splat(f()));
    return run(steps[0 .. 2 + n_fail], .{}, x.out());
}

test "RFC 8628 3.5: failures end with the expiry error once the next poll would come at or after expires_in" {
    // expires_in 28: waits 4 (slept 4), 8 (12); the third would be 16 -> 28 >= 28: the flow ends there.
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, expiring("28", 3, &x));
        try testing.expectEqualSlices(i64, &.{ 4, 8 }, x.c.waits[0..x.c.n]);
        try testing.expectEqualStrings("expired_token", x.d.code());
        try testing.expectEqual(@as(u16, 0), x.d.status);
        try testing.expectEqualStrings("could not obtain access token: the device code expired while the token endpoint was unreachable (could not obtain access token: ConnectFailed) (expired_token)", x.d.message());
        // 3 failed polls; the user was never asked (the endpoint never answered).
        try testing.expectEqual(@as(usize, 0), x.pr.shown);
        try testing.expectEqual(@as(usize, 5), x.p.at);
    }
    // expires_in 29: one more wait (16, slept 28 < 29), the next, 32, is over.
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, expiring("29", 4, &x));
        try testing.expectEqualSlices(i64, &.{ 4, 8, 16 }, x.c.waits[0..x.c.n]);
        try testing.expectEqualStrings("expired_token", x.d.code());
    }
    // expires_in 0 (already expired): the first failure ends it, no wait.
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, expiring("0", 1, &x));
        try testing.expectEqual(@as(usize, 0), x.c.n);
    }
}

test "RFC 8628 3.5: only a failure on the wire is retried; every answer the flow refuses still ends it" {
    const Case = struct { second: Step, err: od.Error, code: []const u8 = "" };
    for ([_]Case{
        .{ .second = .{ .method = .post, .url = tok_url, .status = 400, .body = "{\"error\":\"invalid_grant\"}" }, .err = error.AuthorizationFailed, .code = "invalid_grant" },
        .{ .second = .{ .method = .post, .url = tok_url, .status = 400, .body = "{\"error\":\"access_denied\"}" }, .err = error.AuthorizationFailed, .code = "access_denied" },
        .{ .second = .{ .method = .post, .url = tok_url, .status = 400, .body = "{\"error\":\"expired_token\"}" }, .err = error.AuthorizationFailed, .code = "expired_token" },
        .{ .second = .{ .method = .post, .url = tok_url, .status = 503, .body = "{}" }, .err = error.UnexpectedStatus },
        .{ .second = .{ .method = .post, .url = tok_url, .content_type = "text/html", .body = "x" }, .err = error.UnexpectedContentType },
        .{ .second = .{ .method = .post, .url = tok_url, .body = "[]" }, .err = error.InvalidResponse },
    }) |cs| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(cs.err, run(&(front ++ [_]Step{ f(), cs.second }), .{}, x.out()));
        // The failure was waited out (4 s), then the refusal ended the flow.
        try testing.expectEqualSlices(i64, &.{4}, x.c.waits[0..x.c.n]);
        try testing.expectEqualStrings(cs.code, x.d.code());
    }
}

test "RFC 8628 3.5: seventy failures in a row (the doubling must stop at the cap, never overflow)" {
    // Interval 2, a lifetime far away. The doubling is cut at the cap: 4, 8, 16, 32, then 60
    // for every later failure. An unbounded doubling of an i64 overflows after 62 steps.
    var x: Ctx = .{};
    defer x.deinit();
    const far = [_]Step{ front[0], .{ .method = .post, .url = dev_url, .body = deviceExpiring("2000000000") } };
    const tok = try run(&(far ++ @as([70]Step, @splat(f())) ++ [_]Step{grant()}), .{}, x.out());
    defer testing.allocator.free(tok);
    try testing.expectEqual(@as(usize, 70), x.c.n);
    try testing.expectEqualSlices(i64, &.{ 4, 8, 16, 32, 60 }, x.c.waits[0..5]);
    for (x.c.waits[5..70]) |w| try testing.expectEqual(@as(i64, 60), w);
}

test "RFC 8628 3.5: the time spent waiting between polls counts toward expires_in" {
    const steps_head = [_]Step{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = dev_url, .body = deviceExpiring("10") },
    };
    // Interval 2, three pending answers (slept 2+2+2 = 6), then a failure: delay 4, 6 + 4 >= 10: expired.
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, run(&(steps_head ++ [_]Step{ pend(), pend(), pend(), f() }), .{}, x.out()));
        try testing.expectEqualSlices(i64, &.{ 2, 2, 2 }, x.c.waits[0..x.c.n]);
        try testing.expectEqualStrings("expired_token", x.d.code());
    }
    // expires_in 11: the failure's wait of 4 fits (6 + 4 = 10 < 11); the next failure, 8, does not (10 + 8 >= 11).
    {
        const head11 = [_]Step{ steps_head[0], .{ .method = .post, .url = dev_url, .body = deviceExpiring("11") } };
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, run(&(head11 ++ [_]Step{ pend(), pend(), pend(), f(), f() }), .{}, x.out()));
        try testing.expectEqualSlices(i64, &.{ 2, 2, 2, 4 }, x.c.waits[0..x.c.n]);
        try testing.expectEqualStrings("expired_token", x.d.code());
    }
}

test "RFC 8628 3.5: a slow_down interval is what the deadline counts and what the backoff doubles" {
    // Interval 2 -> 7 by slow_down (7 s slept); a failure waits 2 * 7 = 14: 7 + 14 = 21.
    const slow: Step = .{ .method = .post, .url = tok_url, .status = 400, .body = "{\"error\":\"slow_down\"}" };
    {
        var x: Ctx = .{};
        defer x.deinit();
        const head = [_]Step{ front[0], .{ .method = .post, .url = dev_url, .body = deviceExpiring("21") } };
        try testing.expectError(error.AuthorizationFailed, run(&(head ++ [_]Step{ slow, f() }), .{}, x.out()));
        try testing.expectEqualSlices(i64, &.{7}, x.c.waits[0..x.c.n]);
        try testing.expectEqualStrings("expired_token", x.d.code());
    }
    // expires_in 22: that wait fits (21 < 22); the next failure's wait, 28, does not.
    {
        var x: Ctx = .{};
        defer x.deinit();
        const head = [_]Step{ front[0], .{ .method = .post, .url = dev_url, .body = deviceExpiring("22") } };
        try testing.expectError(error.AuthorizationFailed, run(&(head ++ [_]Step{ slow, f(), f() }), .{}, x.out()));
        try testing.expectEqualSlices(i64, &.{ 7, 14 }, x.c.waits[0..x.c.n]);
    }
}

/// Hands out memory filled with 0xFF, as reused memory may be: nothing may be
/// read before it is written. (Not 0xAA: an optional's flag is its low bit,
/// and 0xAA would read as null.) In Debug and ReleaseSafe `Allocator.alloc`
/// fills new memory with 0xAA itself, so this bites in ReleaseFast only.
const Dirty = struct {
    fn allocator() std.mem.Allocator {
        return .{ .ptr = undefined, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(_: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p = testing.allocator.rawAlloc(len, al, ra) orelse return null;
        @memset(p[0..len], 0xFF);
        return p;
    }
    fn resize(_: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
        return testing.allocator.rawResize(m, al, n, ra);
    }
    fn remap(_: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        return testing.allocator.rawRemap(m, al, n, ra);
    }
    fn free(_: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(m, al, ra);
    }
};

test "fields the provider leaves out read as absent, over memory that held something else" {
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&.{
        .{ .method = .get, .url = disc_url, .body = "{\"issuer\":\"https://issuer.example\",\"token_endpoint\":\"https://issuer.example/token\",\"device_authorization_endpoint\":\"https://issuer.example/device\"}" },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, .{ .gpa = Dirty.allocator() }, x.out());
    defer Dirty.allocator().free(tok);
    try testing.expectEqualStrings("tok-123", tok);
    try testing.expect(!x.pr.complete);
}

test "a Diagnostic used before is cleared; a message longer than its buffer is cut, not lost" {
    var x: Ctx = .{};
    defer x.deinit();
    x.d.len = 3;
    const tok = try run(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, .{}, x.out());
    testing.allocator.free(tok);
    try testing.expectEqualStrings("", x.d.message());
    var y: Ctx = .{};
    defer y.deinit();
    const long_issuer = "https://" ++ @as([600]u8, @splat('i'));
    try testing.expectError(error.IssuerMismatch, run(&.{.{ .method = .get, .url = disc_url, .body = discovery_ok }}, .{ .issuer = long_issuer }, y.out()));
    try testing.expectEqual(@as(usize, 512), y.d.message().len);
    try testing.expectStringStartsWith(y.d.message(), "could not parse OpenID discovery document: issuer identifier (https://issuer.example) does not match oauth_issuer (https://iii");
}

test "a client secret goes as HTTP Basic of the form-encoded id and secret, and client_id leaves the body" {
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, .{ .secret = "s e:c", .scope = "" }, x.out());
    defer testing.allocator.free(tok);
    // base64("cid:s+e%3Ac")
    try testing.expectEqualStrings("Basic Y2lkOnMrZSUzQWM=", x.p.auth[1].?);
    try testing.expectEqualStrings("Basic Y2lkOnMrZSUzQWM=", x.p.auth[2].?);
    // An empty scope is not sent; nothing else is.
    try testing.expectEqualStrings("", x.p.body(1));
    try testing.expectEqualStrings("device_code=DC&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code", x.p.body(2));
    // Granted at the first poll: the prompt still comes, after it.
    try testing.expectEqualStrings("RRRP", x.p.log.items);
}

test "slow_down adds five seconds for good; a missing interval is five; one under a second is one" {
    {
        var x: Ctx = .{};
        defer x.deinit();
        const tok = try run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"verification_url\":\"https://g.example/x\",\"expires_in\":5}" },
            .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = "{\"error\":\"slow_down\"}" },
            .{ .method = .post, .url = "https://issuer.example/token", .status = 401, .body = pending },
            .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
        }, .{}, x.out());
        defer testing.allocator.free(tok);
        try testing.expectEqualSlices(i64, &.{ 10, 10 }, x.c.waits[0..x.c.n]);
        // verification_url (Google's spelling) is taken.
        try testing.expectEqualStrings("https://g.example/x", x.pr.uri_buf[0..x.pr.uri_len]);
    }
    {
        var x: Ctx = .{};
        defer x.deinit();
        const tok = try run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"verification_uri\":\"https://v\",\"verification_uri_complete\":\"https://v?c=U\",\"expires_in\":5,\"interval\":0.2}" },
            .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = pending },
            .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
        }, .{}, x.out());
        defer testing.allocator.free(tok);
        try testing.expectEqualSlices(i64, &.{1}, x.c.waits[0..x.c.n]);
        try testing.expect(x.pr.complete);
    }
}

test "slow_down past an i32 interval ends the flow; verification_uri wins over verification_url; neither is refused" {
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.IntervalOverflow, run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"verification_uri\":\"https://v\",\"expires_in\":5,\"interval\":2147483643}" },
            .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = "{\"error\":\"slow_down\"}" },
        }, .{}, x.out()));
        try testing.expectEqualStrings("could not obtain access token: slow_down interval overflow", x.d.message());
    }
    {
        // 2147483642 + 5 is the largest interval: still waited.
        var x: Ctx = .{};
        defer x.deinit();
        const tok = try run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"verification_uri\":\"https://v\",\"expires_in\":5,\"interval\":2147483642}" },
            .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = "{\"error\":\"slow_down\"}" },
            .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
        }, .{}, x.out());
        testing.allocator.free(tok);
        try testing.expectEqualSlices(i64, &.{2147483647}, x.c.waits[0..x.c.n]);
    }
    {
        var x: Ctx = .{};
        defer x.deinit();
        const tok = try run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"verification_url\":\"https://url\",\"verification_uri\":\"https://uri\",\"expires_in\":5}" },
            .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
        }, .{}, x.out());
        testing.allocator.free(tok);
        try testing.expectEqualStrings("https://uri", x.pr.uri_buf[0..x.pr.uri_len]);
    }
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.InvalidResponse, run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"expires_in\":5}" },
        }, .{}, x.out()));
        try testing.expectEqualStrings("could not parse device authorization: field \"verification_uri\" is missing", x.d.message());
    }
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.InvalidResponse, run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = "{\"device_code\":\"DC\",\"user_code\":\"U\",\"verification_uri\":\"https://v\",\"expires_in\":5,\"interval\":\"5\"}" },
        }, .{}, x.out()));
        try testing.expectEqualStrings("could not parse device authorization: field \"interval\" must be a number", x.d.message());
    }
}

test "the provider's refusal: its description and code; a 401 without one names the client credentials" {
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
            .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = "{\"error\":\"access_denied\",\"error_description\":\"the user said no\"}" },
        }, .{}, x.out()));
        try testing.expectEqualStrings("could not obtain access token: the user said no (access_denied)", x.d.message());
        // Not prompted: the first poll already failed for good.
        try testing.expectEqual(@as(usize, 0), x.pr.shown);
    }
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .status = 401, .body = "{\"error\":\"invalid_client\"}" },
        }, .{ .secret = "bad" }, x.out()));
        try testing.expectEqualStrings("could not obtain device authorization: provider rejected the oauth_client_secret (invalid_client)", x.d.message());
    }
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.AuthorizationFailed, run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .status = 401, .body = "{\"error\":\"invalid_client\"}" },
        }, .{}, x.out()));
        try testing.expectEqualStrings("could not obtain device authorization: provider requires client authentication, and no oauth_client_secret is set (invalid_client)", x.d.message());
    }
    // The same at the token endpoint, a 400 without a description, other statuses.
    const cases = [_]struct { dev_status: u16 = 200, dev_body: []const u8 = device_ok, tok_status: u16 = 400, tok_body: []const u8 = "", secret: ?[]const u8 = null, err: od.Error, msg: []const u8, code: []const u8 = "" }{
        .{ .tok_status = 401, .tok_body = "{\"error\":\"invalid_client\"}", .secret = "bad", .err = error.AuthorizationFailed, .msg = "could not obtain access token: provider rejected the oauth_client_secret (invalid_client)", .code = "invalid_client" },
        .{ .tok_status = 401, .tok_body = "{\"error\":\"invalid_client\"}", .err = error.AuthorizationFailed, .msg = "could not obtain access token: provider requires client authentication, and no oauth_client_secret is set (invalid_client)", .code = "invalid_client" },
        .{ .tok_body = "{\"error\":\"expired_token\"}", .err = error.AuthorizationFailed, .msg = "could not obtain access token: (expired_token)", .code = "expired_token" },
        .{ .tok_status = 500, .tok_body = "{}", .err = error.UnexpectedStatus, .msg = "could not obtain access token: unexpected response code 500" },
        .{ .dev_status = 400, .dev_body = "{\"error\":\"invalid_scope\",\"error_description\":\"no such scope\"}", .err = error.AuthorizationFailed, .msg = "could not obtain device authorization: no such scope (invalid_scope)", .code = "invalid_scope" },
        // A code longer than any in the RFCs is cut, not refused.
        .{ .tok_body = "{\"error\":\"" ++ @as([65]u8, @splat('e')) ++ "\"}", .err = error.AuthorizationFailed, .msg = "could not obtain access token: (" ++ @as([65]u8, @splat('e')) ++ ")", .code = &@as([64]u8, @splat('e')) },
        .{ .dev_status = 503, .dev_body = "{}", .err = error.UnexpectedStatus, .msg = "could not obtain device authorization: unexpected response code 503" },
    };
    for (cases) |cs| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(cs.err, run(&.{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .status = cs.dev_status, .body = cs.dev_body },
            .{ .method = .post, .url = "https://issuer.example/token", .status = cs.tok_status, .body = cs.tok_body },
        }, .{ .secret = cs.secret }, x.out()));
        try testing.expectEqualStrings(cs.msg, x.d.message());
        try testing.expectEqualStrings(cs.code, x.d.code());
        try testing.expectEqual(if (cs.dev_status != 200) cs.dev_status else cs.tok_status, x.d.status);
    }
}

test "discovery: the issuer must match exactly, the endpoints must be HTTPS, a device endpoint must exist" {
    const cases = [_]struct { disc: []const u8, issuer: []const u8 = iss, allow_http: bool = false, err: od.Error, msg: []const u8 }{
        .{ .disc = discovery_ok, .issuer = "HTTPS://ISSUER.EXAMPLE", .err = error.IssuerMismatch, .msg = "could not parse OpenID discovery document: issuer identifier (https://issuer.example) does not match oauth_issuer (HTTPS://ISSUER.EXAMPLE)" },
        .{ .disc = discovery_ok, .issuer = "https://issuer.example/", .err = error.IssuerMismatch, .msg = "could not parse OpenID discovery document: issuer identifier (https://issuer.example) does not match oauth_issuer (https://issuer.example/)" },
        .{ .disc = "{\"issuer\":\"https://issuer.example\",\"token_endpoint\":\"https://issuer.example/token\"}", .err = error.NoDeviceEndpoint, .msg = "cannot run OAuth device authorization: issuer \"https://issuer.example\" does not provide a device authorization endpoint" },
        .{ .disc = "{\"issuer\":\"https://issuer.example\",\"token_endpoint\":\"https://issuer.example/token\",\"device_authorization_endpoint\":\"http://issuer.example/device\"}", .err = error.InsecureEndpoint, .msg = "cannot run OAuth device authorization: device authorization endpoint \"http://issuer.example/device\" must use HTTPS" },
        .{ .disc = "{\"issuer\":\"https://issuer.example\",\"token_endpoint\":\"http://issuer.example/token\",\"device_authorization_endpoint\":\"HTTPS://issuer.example/device\"}", .err = error.InsecureEndpoint, .msg = "cannot run OAuth device authorization: token endpoint \"http://issuer.example/token\" must use HTTPS" },
    };
    for (cases) |cs| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(cs.err, run(&.{.{ .method = .get, .url = disc_url, .body = cs.disc }}, .{ .issuer = cs.issuer }, x.out()));
        try testing.expectEqualStrings(cs.msg, x.d.message());
    }
    // allow_http: an http endpoint goes on to the device request.
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&.{
        .{ .method = .get, .url = disc_url, .body = "{\"issuer\":\"https://issuer.example\",\"token_endpoint\":\"http://issuer.example/token\",\"device_authorization_endpoint\":\"http://issuer.example/device\"}" },
        .{ .method = .post, .url = "http://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "http://issuer.example/token", .body = granted },
    }, .{ .allow_http = true }, x.out());
    testing.allocator.free(tok);
}

test "answers: more than 1000 top-level fields are refused" {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(testing.allocator);
    try body.appendSlice(testing.allocator, "{\"x0\":0");
    for (1..1001) |i| try body.print(testing.allocator, ",\"x{d}\":0", .{i});
    try body.append(testing.allocator, '}');
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(od.Error.InvalidResponse, run(&.{.{ .method = .get, .url = disc_url, .status = 200, .content_type = "application/json", .body = body.items }}, .{}, x.out()));
    try testing.expectEqualStrings("could not parse OpenID discovery document: too many fields", x.d.message());
}

test "answers: status, content type, size, and JSON as libpq reads it" {
    const p = "could not parse OpenID discovery document: ";
    const cases = [_]struct { status: u16 = 200, ct: ?[]const u8 = "application/json", body: []const u8, err: od.Error, msg: []const u8 }{
        .{ .status = 302, .body = discovery_ok, .err = error.UnexpectedStatus, .msg = "could not fetch OpenID discovery document: unexpected response code 302" },
        .{ .ct = null, .body = discovery_ok, .err = error.UnexpectedContentType, .msg = p ++ "no content type was provided" },
        .{ .ct = "text/html", .body = discovery_ok, .err = error.UnexpectedContentType, .msg = p ++ "unexpected content type: \"text/html\"" },
        .{ .ct = "text/html; charset=utf-8", .body = discovery_ok, .err = error.UnexpectedContentType, .msg = p ++ "unexpected content type: \"text/html; charset=utf-8\"" },
        .{ .ct = "application/jsom", .body = discovery_ok, .err = error.UnexpectedContentType, .msg = p ++ "unexpected content type: \"application/jsom\"" },
        .{ .ct = "application/jsonx", .body = discovery_ok, .err = error.UnexpectedContentType, .msg = p ++ "unexpected content type: \"application/jsonx\"" },
        .{ .ct = "application/jsonx; q=1", .body = discovery_ok, .err = error.UnexpectedContentType, .msg = p ++ "unexpected content type: \"application/jsonx; q=1\"" },
        .{ .ct = "application/json x", .body = discovery_ok, .err = error.UnexpectedContentType, .msg = p ++ "unexpected content type: \"application/json x\"" },
        .{ .body = "[1]", .err = error.InvalidResponse, .msg = p ++ "top-level element must be an object" },
        .{ .body = "nope", .err = error.InvalidResponse, .msg = p ++ "the response is not JSON" },
        .{ .body = "{\"issuer\":\"a\",\"issuer\":\"a\",\"token_endpoint\":\"b\"}", .err = error.InvalidResponse, .msg = p ++ "field \"issuer\" is duplicated" },
        .{ .body = "{\"issuer\":1,\"token_endpoint\":\"b\"}", .err = error.InvalidResponse, .msg = p ++ "field \"issuer\" must be a string" },
        .{ .body = "{\"token_endpoint\":\"b\"}", .err = error.InvalidResponse, .msg = p ++ "field \"issuer\" is missing" },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"grant_types_supported\":[1]}", .err = error.InvalidResponse, .msg = p ++ "field \"grant_types_supported\" must be an array of strings" },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"grant_types_supported\":\"x\"}", .err = error.InvalidResponse, .msg = p ++ "field \"grant_types_supported\" must be an array of strings" },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\"} x", .err = error.InvalidResponse, .msg = p ++ "the response is not JSON" },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\"}{}", .err = error.InvalidResponse, .msg = p ++ "the response is not JSON" },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"x\":[1,", .err = error.InvalidResponse, .msg = p ++ "the response is not JSON" },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"deep\":" ++ @as([17]u8, @splat('[')) ++ @as([17]u8, @splat(']')) ++ "}", .err = error.InvalidResponse, .msg = p ++ "JSON is too deeply nested" },
        // The top-level object is the first of the 16 levels: a value opening
        // 16 more is one too many (libpq differential, 2026-12-04).
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"deep\":" ++ @as([16]u8, @splat('[')) ++ @as([16]u8, @splat(']')) ++ "}", .err = error.InvalidResponse, .msg = p ++ "JSON is too deeply nested" },
    };
    for (cases) |cs| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(cs.err, run(&.{.{ .method = .get, .url = disc_url, .status = cs.status, .content_type = cs.ct, .body = cs.body }}, .{}, x.out()));
        try testing.expectEqualStrings(cs.msg, x.d.message());
    }
    // A request that never reaches the provider: the transport's error, named.
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.HttpFailed, run(&.{}, .{}, x.out()));
        try testing.expectEqualStrings("could not fetch OpenID discovery document: ConnectFailed", x.d.message());
    }
    // The status is that of the last request, not of one before it.
    {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.HttpFailed, run(&.{.{ .method = .get, .url = disc_url, .body = discovery_ok }}, .{}, x.out()));
        try testing.expectEqual(@as(u16, 0), x.d.status);
    }
    // Parameters after the type are allowed, the case of the type too.
    for ([_][]const u8{ "application/json; charset=utf-8", "Application/JSON\t;x=y" }) |ct| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.IssuerMismatch, run(&.{.{ .method = .get, .url = disc_url, .content_type = ct, .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\"}" }}, .{}, x.out()));
    }
    // An unknown string value with escapes is skipped whole, last field or
    // not, at the top level and nested (review 2026-12-03: its rest was read
    // as the next key, and as the last field it underflowed the depth).
    for ([_][]const u8{
        "{\"x\":\"a\\nb\",\"issuer\":\"a\",\"token_endpoint\":\"b\"}",
        "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"x\":\"a\\/b\\u00e9\"}",
        "{\"issuer\":\"a\",\"x\":{\"k\\\"\":[\"\\t\"]},\"token_endpoint\":\"b\"}",
    }) |body| {
        var e: Ctx = .{};
        defer e.deinit();
        try testing.expectError(error.IssuerMismatch, run(&.{.{ .method = .get, .url = disc_url, .body = body }}, .{}, e.out()));
    }
    // Sixteen levels, the top-level object counted, are still read: a
    // value of 15 (libpq's MAX_OAUTH_NESTING_LEVEL, checked live 2026-12-04).
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.IssuerMismatch, run(&.{.{ .method = .get, .url = disc_url, .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"deep\":" ++ @as([15]u8, @splat('[')) ++ @as([15]u8, @splat(']')) ++ "}" }}, .{}, x.out()));
}

test "an answer past 256 KiB is refused" {
    const big = "{\"issuer\":\"" ++ @as([od.max_response]u8, @splat('a')) ++ "\",\"token_endpoint\":\"b\"}";
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.ResponseTooLarge, run(&.{.{ .method = .get, .url = disc_url, .body = big }}, .{}, x.out()));
    try testing.expectEqualStrings("could not fetch OpenID discovery document: response is too large", x.d.message());
    // Exactly 256 KiB is read.
    const pre = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"p\":\"";
    const exact = pre ++ @as([od.max_response - pre.len - 2]u8, @splat('a')) ++ "\"}";
    comptime std.debug.assert(exact.len == od.max_response);
    var y: Ctx = .{};
    defer y.deinit();
    try testing.expectError(error.IssuerMismatch, run(&.{.{ .method = .get, .url = disc_url, .body = exact }}, .{}, y.out()));
}

test "the prompt declined ends the flow; the default text is libpq's" {
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.PromptDeclined, run(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = pending },
    }, .{ .decline = true }, x.out()));
    try testing.expectEqualStrings("device prompt failed", x.d.message());
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try (od.Prompt{ .verification_uri = "https://v", .user_code = "ABC", .verification_uri_complete = null, .expires_in = 1 }).write(&w);
    try testing.expectEqualStrings("Visit https://v and enter the code: ABC\n", w.buffered());
}

test "review 2026-12-03: the discovery URI must be HTTPS too, as libpq's every request" {
    {
        var x: Ctx = .{};
        defer x.deinit();
        // refused before any request: the provider has no step to answer
        try testing.expectError(error.InsecureEndpoint, run(&.{}, .{ .discovery_uri = "http://issuer.example/.well-known/openid-configuration" }, x.out()));
        try testing.expectEqualStrings("cannot run OAuth device authorization: discovery URI \"http://issuer.example/.well-known/openid-configuration\" must use HTTPS", x.d.message());
        try testing.expectEqual(@as(usize, 0), x.p.at);
    }
    // allow_http lets it through
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&.{
        .{ .method = .get, .url = "http://issuer.example/.well-known/openid-configuration", .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, .{ .allow_http = true, .discovery_uri = "http://issuer.example/.well-known/openid-configuration" }, x.out());
    testing.allocator.free(tok);
}

/// Counts the bytes live through `testing.allocator` and their peak.
const Peak = struct {
    var live: usize = 0;
    var peak: usize = 0;
    fn allocator() std.mem.Allocator {
        return .{ .ptr = undefined, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn note(old: usize, new: usize) void {
        live = live - old + new;
        peak = @max(peak, live);
    }
    fn alloc(_: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p = testing.allocator.rawAlloc(len, al, ra) orelse return null;
        note(0, len);
        return p;
    }
    fn resize(_: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
        if (!testing.allocator.rawResize(m, al, n, ra)) return false;
        note(m.len, n);
        return true;
    }
    fn remap(_: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const p = testing.allocator.rawRemap(m, al, n, ra) orelse return null;
        note(m.len, n);
        return p;
    }
    fn free(_: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(m, al, ra);
        note(m.len, 0);
    }
};

test "review 2026-12-03: polling holds one answer at a time, not one per poll" {
    const pad: [100_000]u8 = @splat('x');
    const big_pending = "{\"error\":\"authorization_pending\",\"pad\":\"" ++ pad ++ "\"}";
    const tp = "https://issuer.example/token";
    var x: Ctx = .{};
    defer x.deinit();
    Peak.live = 0;
    Peak.peak = 0;
    const tok = try run(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = tp, .status = 400, .body = big_pending },
        .{ .method = .post, .url = tp, .status = 400, .body = big_pending },
        .{ .method = .post, .url = tp, .status = 400, .body = big_pending },
        .{ .method = .post, .url = tp, .status = 400, .body = big_pending },
        .{ .method = .post, .url = tp, .status = 400, .body = big_pending },
        .{ .method = .post, .url = tp, .body = granted },
    }, .{ .gpa = Peak.allocator() }, x.out());
    defer Peak.allocator().free(tok);
    try testing.expectEqualStrings("tok-123", tok);
    // five answers of 100 kB kept would pass 500 kB; one at a time (the
    // arena keeps its capacity, growth included) stays under
    try testing.expect(Peak.peak < 450_000);
}

fn flowUnder(gpa: std.mem.Allocator) !void {
    var x: Ctx = .{};
    defer x.deinit();
    const tok = try run(&.{
        // an unknown value nested 12 deep: the scanner's nesting stack grows
        // (a second byte past 8 levels) while the value is skipped
        .{ .method = .get, .url = disc_url, .body = "{\"deep\":[[[[[[[[[[[[1]]]]]]]]]]]]," ++ discovery_ok[1..] },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = pending },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, .{ .gpa = gpa }, x.out());
    gpa.free(tok);
}

test "review 2026-12-03: a failed allocation is OutOfMemory at every step, never a JSON refusal" {
    try testing.checkAllAllocationFailures(testing.allocator, flowUnder, .{});
}

/// `od.tokenResponse` over the scripted provider, with `tweak` applied to the options.
fn runFull(steps: []const Step, out: Out, tweak: *const fn (*od.Options) void) od.Error!od.Token {
    return runFullGpa(testing.allocator, steps, out, tweak);
}

fn runFullGpa(gpa: std.mem.Allocator, steps: []const Step, out: Out, tweak: *const fn (*od.Options) void) od.Error!od.Token {
    out.provider.* = .{ .steps = steps };
    out.prompter.* = .{ .log = &out.provider.log };
    var c = http.Client.init(std.testing.io, testing.allocator, .{ .round_tripper = out.provider.tripper() });
    defer c.deinit();
    var o: od.Options = .{
        .issuer = iss,
        .discovery_uri = disc_url,
        .client_id = "cid",
        .client_secret = "sec",
        .scope = null,
        .prompt = out.prompter.hook(),
        .io = out.clock.io(),
    };
    tweak(&o);
    return od.tokenResponse(&c, gpa, o, out.diag);
}

fn tweakBody(o: *od.Options) void {
    o.client_auth = .body;
}

test "any_error_status: an error body counts with any 4xx, as the Matrix Authentication Service sends it" {
    const anyStatus = struct {
        fn f(o: *od.Options) void {
            o.any_error_status = true;
        }
    }.f;
    const strict = struct {
        fn f(_: *od.Options) void {}
    }.f;
    const first = [_]Step{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
    };
    // MAS 1.31.0's answer to a poll, 2026-12-14.
    const waiting: Step = .{ .method = .post, .url = "https://issuer.example/token", .status = 403, .body = "{\"error\":\"authorization_pending\",\"error_description\":\"The authorization request is still pending\"}" };
    {
        var x: Ctx = .{};
        defer x.deinit();
        var tok = try runFull(&(first ++ .{ waiting, waiting, Step{ .method = .post, .url = "https://issuer.example/token", .body = granted } }), x.out(), anyStatus);
        defer tok.deinit(testing.allocator);
        try testing.expectEqualStrings("tok-123", tok.access_token);
        try testing.expectEqual(1, x.pr.shown);
    }
    const Case = struct { tweak: *const fn (*od.Options) void, status: u16, body: []const u8, err: od.Error, code: []const u8 = "", msg: []const u8 };
    for ([_]Case{
        .{ .tweak = strict, .status = 403, .body = waiting.body, .err = error.UnexpectedStatus, .msg = "could not obtain access token: unexpected response code 403" },
        .{ .tweak = anyStatus, .status = 403, .body = "{\"error\":\"access_denied\"}", .err = error.AuthorizationFailed, .code = "access_denied", .msg = "could not obtain access token: (access_denied)" },
        .{ .tweak = anyStatus, .status = 403, .body = "<html>", .err = error.UnexpectedStatus, .msg = "could not obtain access token: unexpected response code 403" },
        .{ .tweak = anyStatus, .status = 503, .body = waiting.body, .err = error.UnexpectedStatus, .msg = "could not obtain access token: unexpected response code 503" },
        // Where the RFC puts the body, a wrong one is still the provider's fault.
        .{ .tweak = anyStatus, .status = 400, .body = "{}", .err = error.InvalidResponse, .msg = "could not parse token error response: field \"error\" is missing" },
    }) |case| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(case.err, runFull(&(first ++ .{Step{ .method = .post, .url = "https://issuer.example/token", .status = case.status, .body = case.body }}), x.out(), case.tweak));
        try testing.expectEqualStrings(case.msg, x.d.message());
        try testing.expectEqualStrings(case.code, x.d.code());
        try testing.expectEqual(case.status, x.d.status);
    }
    // The device authorization request too.
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.AuthorizationFailed, runFull(&.{ first[0], .{ .method = .post, .url = "https://issuer.example/device", .status = 403, .body = "{\"error\":\"unauthorized_client\"}" } }, x.out(), anyStatus));
    try testing.expectEqualStrings("unauthorized_client", x.d.code());
}

test "client_auth .body: client_id and client_secret in the form body, no Authorization header (RFC 6749 section 2.3.1)" {
    var x: Ctx = .{};
    defer x.deinit();
    var tok = try runFull(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, x.out(), tweakBody);
    defer tok.deinit(testing.allocator);
    try testing.expect(x.p.auth[1] == null and x.p.auth[2] == null);
    try testing.expectEqualStrings("client_id=cid&client_secret=sec", x.p.body(1));
    try testing.expectEqualStrings("device_code=DC&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=cid&client_secret=sec", x.p.body(2));
}

fn tweakExtra(o: *od.Options) void {
    o.scope = "db";
    o.device_params = &.{ .{ .name = "audience", .value = "https://api/x y" }, .{ .name = "resource", .value = "r1" } };
    o.token_params = &.{.{ .name = "resource", .value = "r2" }};
}

test "device_params and token_params follow the flow's own parameters, form-encoded" {
    var x: Ctx = .{};
    defer x.deinit();
    var tok = try runFull(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = pending },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, x.out(), tweakExtra);
    defer tok.deinit(testing.allocator);
    try testing.expectEqualStrings("scope=db&audience=https%3A%2F%2Fapi%2Fx+y&resource=r1", x.p.body(1));
    try testing.expectEqualStrings("device_code=DC&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&resource=r2", x.p.body(2));
    try testing.expectEqualStrings("device_code=DC&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&resource=r2", x.p.body(3));
}

fn tweakReserved(o: *od.Options) void {
    o.device_params = &.{.{ .name = "grant_type", .value = "x" }};
}

fn tweakReservedToken(o: *od.Options) void {
    o.token_params = &.{.{ .name = "client_id", .value = "x" }};
}

test "an extra parameter named like one the flow sets is refused, before the request is sent" {
    var x: Ctx = .{};
    defer x.deinit();
    const steps = [_]Step{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    };
    try testing.expectError(error.ReservedParameter, runFull(&steps, x.out(), tweakReserved));
    try testing.expectEqualStrings("R", x.p.log.items); // discovery only
    var x2: Ctx = .{};
    defer x2.deinit();
    try testing.expectError(error.ReservedParameter, runFull(&steps, x2.out(), tweakReservedToken));
    try testing.expectEqualStrings("RR", x2.p.log.items); // the device request went, the first poll did not
}

fn tweakEndpoints(o: *od.Options) void {
    o.issuer = "";
    o.discovery_uri = "";
    o.endpoints = .{ .device_authorization = "https://issuer.example/device", .token = "https://issuer.example/token" };
}

fn tweakEndpointsHttp(o: *od.Options) void {
    tweakEndpoints(o);
    o.endpoints = .{ .device_authorization = "https://issuer.example/device", .token = "http://issuer.example/token" };
}

fn tweakNothing(o: *od.Options) void {
    o.issuer = "";
    o.discovery_uri = "";
}

test "endpoints given: no discovery request; the https rule still holds; neither given is an insecure (empty) discovery URI" {
    var x: Ctx = .{};
    defer x.deinit();
    var tok = try runFull(&.{
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    }, x.out(), tweakEndpoints);
    defer tok.deinit(testing.allocator);
    try testing.expectEqualStrings("RRP", x.p.log.items);
    var x2: Ctx = .{};
    defer x2.deinit();
    try testing.expectError(error.InsecureEndpoint, runFull(&.{}, x2.out(), tweakEndpointsHttp));
    var x6: Ctx = .{};
    defer x6.deinit();
    // Neither given: the empty discovery URI is refused as any non-https one.
    try testing.expectError(error.InsecureEndpoint, runFull(&.{}, x6.out(), tweakNothing));
}

fn tweakNone(_: *od.Options) void {}

test "tokenResponse: type, lifetime, refresh token and scope; token() ignores them, even malformed" {
    var x: Ctx = .{};
    defer x.deinit();
    var tok = try runFull(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = "{\"access_token\":\"AT\",\"token_type\":\"bearer\",\"expires_in\":3599.9,\"refresh_token\":\"RT\",\"scope\":\"a b\",\"x\":1}" },
    }, x.out(), tweakNone);
    defer tok.deinit(testing.allocator);
    try testing.expectEqualStrings("AT", tok.access_token);
    try testing.expectEqualStrings("bearer", tok.token_type);
    try testing.expectEqual(@as(?i32, 3599), tok.expires_in);
    try testing.expectEqualStrings("RT", tok.refresh_token.?);
    try testing.expectEqualStrings("a b", tok.scope.?);
    // The optional fields absent: null.
    var x3: Ctx = .{};
    defer x3.deinit();
    var bare = try runFull(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = "{\"access_token\":\"AT\",\"token_type\":\"Bearer\"}" },
    }, x3.out(), tweakNone);
    defer bare.deinit(testing.allocator);
    try testing.expect(bare.expires_in == null and bare.refresh_token == null and bare.scope == null);
    // A string `expires_in`: refused by tokenResponse, ignored by token().
    const odd = "{\"access_token\":\"AT\",\"token_type\":\"Bearer\",\"expires_in\":\"3600\"}";
    const steps = [_]Step{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = odd },
    };
    var x4: Ctx = .{};
    defer x4.deinit();
    try testing.expectError(error.InvalidResponse, runFull(&steps, x4.out(), tweakNone));
    var x5: Ctx = .{};
    defer x5.deinit();
    const plain = try run(&steps, .{ .secret = "sec" }, x5.out());
    defer testing.allocator.free(plain);
    try testing.expectEqualStrings("AT", plain);
}

// ── killing tests of the 2026-12-06 delta mutation run ─────────────────────────

test "delta mutation 2026-12-06: every name the flow sets itself is refused in device_params and in token_params" {
    const names = [_][]const u8{ "client_id", "client_secret", "device_code", "grant_type", "scope" };
    const steps = [_]Step{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = granted },
    };
    inline for (names) |n| {
        const T = struct {
            fn dev(o: *od.Options) void {
                o.device_params = &.{.{ .name = n, .value = "x" }};
            }
            fn tok(o: *od.Options) void {
                o.token_params = &.{.{ .name = n, .value = "x" }};
            }
        };
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.ReservedParameter, runFull(&steps, x.out(), T.dev));
        try testing.expectEqualStrings("R", x.p.log.items);
        var x2: Ctx = .{};
        defer x2.deinit();
        try testing.expectError(error.ReservedParameter, runFull(&steps, x2.out(), T.tok));
        try testing.expectEqualStrings("RR", x2.p.log.items);
    }
}

test "delta mutation 2026-12-06: with client_auth .body a 401 without a description still names the client secret, as with Basic" {
    const inv = "{\"error\":\"invalid_client\"}";
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.AuthorizationFailed, runFull(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .status = 401, .body = inv },
    }, x.out(), tweakBody));
    try testing.expectEqualStrings("could not obtain device authorization: provider rejected the oauth_client_secret (invalid_client)", x.d.message());
    var x2: Ctx = .{};
    defer x2.deinit();
    try testing.expectError(error.AuthorizationFailed, runFull(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .status = 401, .body = inv },
    }, x2.out(), tweakBody));
    try testing.expectEqualStrings("could not obtain access token: provider rejected the oauth_client_secret (invalid_client)", x2.d.message());
}

test "delta mutation 2026-12-06: a token answer without access_token or without token_type is refused by token() and by tokenResponse()" {
    const bodies = [_][]const u8{ "{\"token_type\":\"Bearer\"}", "{\"access_token\":\"AT\"}" };
    for (bodies) |b| {
        const steps = [_]Step{
            .{ .method = .get, .url = disc_url, .body = discovery_ok },
            .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
            .{ .method = .post, .url = "https://issuer.example/token", .body = b },
        };
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.InvalidResponse, runFull(&steps, x.out(), tweakNone));
        var x2: Ctx = .{};
        defer x2.deinit();
        try testing.expectError(error.InvalidResponse, run(&steps, .{}, x2.out()));
    }
}

fn fullUnder(gpa: std.mem.Allocator) !void {
    var x: Ctx = .{};
    defer x.deinit();
    var tok = try runFullGpa(gpa, &.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .body = "{\"access_token\":\"AT\",\"token_type\":\"bearer\",\"expires_in\":3599.9,\"refresh_token\":\"RT\",\"scope\":\"a b\"}" },
    }, x.out(), tweakNone);
    tok.deinit(gpa);
}

test "delta mutation 2026-12-06: tokenResponse frees what it already copied when a later copy fails, at every allocation" {
    try testing.checkAllAllocationFailures(testing.allocator, fullUnder, .{});
}
