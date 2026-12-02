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
};

const Provider = struct {
    steps: []const Step,
    at: usize = 0,
    /// What each request carried: its body and Authorization header.
    bodies: [8][256]u8 = undefined,
    body_lens: [8]usize = @splat(0),
    auth: [8]?[]const u8 = @splat(null),
    auth_buf: [8][128]u8 = undefined,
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
        for (req.headers) |h| if (std.ascii.eqlIgnoreCase(h.name, "authorization")) {
            @memcpy(p.auth_buf[i][0..h.value.len], h.value);
            p.auth[i] = p.auth_buf[i][0..h.value.len];
        };
        p.log.appendSlice(std.testing.allocator, "R") catch {};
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
    waits: [8]i64 = undefined,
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
const RunOptions = struct { secret: ?[]const u8 = null, scope: ?[]const u8 = "db openid", issuer: []const u8 = iss, allow_http: bool = false, decline: bool = false };

fn run(steps: []const Step, opts_in: RunOptions, out: Out) od.Error![]u8 {
    out.provider.* = .{ .steps = steps };
    out.prompter.* = .{ .decline = opts_in.decline, .log = &out.provider.log };
    var c = http.Client.init(std.testing.io, testing.allocator, .{ .round_tripper = out.provider.tripper() });
    defer c.deinit();
    return od.token(&c, testing.allocator, .{
        .issuer = opts_in.issuer,
        .discovery_uri = disc_url,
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
}

test "discovery: the issuer must match exactly, the endpoints must be HTTPS, a device endpoint must exist" {
    const cases = [_]struct { disc: []const u8, issuer: []const u8 = iss, allow_http: bool = false, err: od.Error, msg: []const u8 }{
        .{ .disc = discovery_ok, .issuer = "https://issuer.example/", .err = error.IssuerMismatch, .msg = "issuer identifier (https://issuer.example) does not match oauth_issuer (https://issuer.example/)" },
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

test "answers: status, content type, size, and JSON as libpq reads it" {
    const cases = [_]struct { status: u16 = 200, ct: ?[]const u8 = "application/json", body: []const u8, err: od.Error }{
        .{ .status = 302, .body = discovery_ok, .err = error.UnexpectedStatus },
        .{ .ct = null, .body = discovery_ok, .err = error.UnexpectedContentType },
        .{ .ct = "text/html", .body = discovery_ok, .err = error.UnexpectedContentType },
        .{ .ct = "application/jsonx", .body = discovery_ok, .err = error.UnexpectedContentType },
        .{ .ct = "application/json x", .body = discovery_ok, .err = error.UnexpectedContentType },
        .{ .body = "[1]", .err = error.InvalidResponse },
        .{ .body = "{\"issuer\":\"a\",\"issuer\":\"a\",\"token_endpoint\":\"b\"}", .err = error.InvalidResponse },
        .{ .body = "{\"issuer\":1,\"token_endpoint\":\"b\"}", .err = error.InvalidResponse },
        .{ .body = "{\"token_endpoint\":\"b\"}", .err = error.InvalidResponse },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"grant_types_supported\":[1]}", .err = error.InvalidResponse },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\"} x", .err = error.InvalidResponse },
        .{ .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"deep\":" ++ @as([17]u8, @splat('[')) ++ @as([17]u8, @splat(']')) ++ "}", .err = error.InvalidResponse },
    };
    for (cases) |cs| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(cs.err, run(&.{.{ .method = .get, .url = disc_url, .status = cs.status, .content_type = cs.ct, .body = cs.body }}, .{}, x.out()));
    }
    // Parameters after the type are allowed, the case of the type too.
    for ([_][]const u8{ "application/json; charset=utf-8", "Application/JSON\t;x=y" }) |ct| {
        var x: Ctx = .{};
        defer x.deinit();
        try testing.expectError(error.IssuerMismatch, run(&.{.{ .method = .get, .url = disc_url, .content_type = ct, .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\"}" }}, .{}, x.out()));
    }
    // Sixteen deep is still read.
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.IssuerMismatch, run(&.{.{ .method = .get, .url = disc_url, .body = "{\"issuer\":\"a\",\"token_endpoint\":\"b\",\"deep\":" ++ @as([16]u8, @splat('[')) ++ @as([16]u8, @splat(']')) ++ "}" }}, .{}, x.out()));
}

test "an answer past 256 KiB is refused" {
    const big = "{\"issuer\":\"" ++ @as([od.max_response]u8, @splat('a')) ++ "\",\"token_endpoint\":\"b\"}";
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.ResponseTooLarge, run(&.{.{ .method = .get, .url = disc_url, .body = big }}, .{}, x.out()));
}

test "the prompt declined ends the flow; the default text is libpq's" {
    var x: Ctx = .{};
    defer x.deinit();
    try testing.expectError(error.PromptDeclined, run(&.{
        .{ .method = .get, .url = disc_url, .body = discovery_ok },
        .{ .method = .post, .url = "https://issuer.example/device", .body = device_ok },
        .{ .method = .post, .url = "https://issuer.example/token", .status = 400, .body = pending },
    }, .{ .decline = true }, x.out()));
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try (od.Prompt{ .verification_uri = "https://v", .user_code = "ABC", .verification_uri_complete = null, .expires_in = 1 }).write(&w);
    try testing.expectEqualStrings("Visit https://v and enter the code: ABC\n", w.buffered());
}
