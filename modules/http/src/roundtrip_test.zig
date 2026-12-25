// SPDX-License-Identifier: MIT

//! `Client.Options.round_tripper` and `Client.synthetic`: a client with no
//! network. Every test here is socket-free.

const std = @import("std");
const testing = std.testing;

const http = @import("root.zig");
const Client = @import("Client.zig");

const Rig = struct {
    calls: u32 = 0,
    last_path: [64]u8 = undefined,
    last_path_len: usize = 0,
    last_method: http.Method = .get,
    last_body_len: ?usize = null,

    fn trip(ctx: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        r.calls += 1;
        @memcpy(r.last_path[0..req.url.path.len], req.url.path);
        r.last_path_len = req.url.path.len;
        r.last_method = req.method;
        r.last_body_len = if (req.body) |b| b.len else null;
        if (std.mem.eql(u8, req.url.path, "/old")) {
            return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/new" }} });
        }
        if (std.mem.eql(u8, req.url.path, "/loop")) {
            return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/loop" }} });
        }
        if (std.mem.eql(u8, req.url.path, "/gone")) return c.synthetic(.{ .status = 404, .body = "nope" });
        return c.synthetic(.{ .headers = &.{.{ .name = "X-Seen", .value = "yes" }}, .body = "canned" });
    }
};

fn client(io: std.Io, rig: *Rig) Client {
    return Client.init(io, testing.allocator, .{ .round_tripper = .{ .ctx = rig, .round_trip = Rig.trip } });
}

test "round_tripper: a request is answered with no socket, head and body as built" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var rig: Rig = .{};
    var c = client(threaded.io(), &rig);
    defer c.deinit();

    var res = try c.request(.get, "http://example.invalid/hello", .{});
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqualStrings("OK", res.reason);
    try testing.expectEqualStrings("yes", res.header("x-seen").?);
    try testing.expectEqualStrings("6", res.header("content-length").?);
    const body = try res.readAllAlloc(testing.allocator, 100);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("canned", body);
    try testing.expectEqual(@as(u32, 1), rig.calls);

    // The same over `requestPlain`, and https is refused there.
    var p = try c.requestPlain(.get, "http://example.invalid/gone", .{});
    defer p.deinit();
    try testing.expectEqual(@as(u16, 404), p.status);
    try testing.expectError(error.UnsupportedScheme, c.requestPlain(.get, "https://example.invalid/", .{}));
}

test "round_tripper: redirects are followed hop by hop, a 302 turns a POST into a GET" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var rig: Rig = .{};
    var c = client(threaded.io(), &rig);
    defer c.deinit();

    var res = try c.request(.post, "http://example.invalid/old", .{ .body = "payload" });
    defer res.deinit();
    try testing.expectEqual(@as(u16, 200), res.status);
    try testing.expectEqual(@as(u32, 2), rig.calls);
    try testing.expectEqualStrings("/new", rig.last_path[0..rig.last_path_len]);
    try testing.expectEqual(http.Method.get, rig.last_method);
    try testing.expectEqual(@as(?usize, null), rig.last_body_len);

    var rig2: Rig = .{};
    var c2 = client(threaded.io(), &rig2);
    defer c2.deinit();
    try testing.expectError(error.TooManyRedirects, c2.request(.get, "http://example.invalid/loop", .{}));
    try testing.expectEqual(@as(u32, c2.options.max_redirects) + 1, rig2.calls);

    // follow_redirects = false hands the 302 back.
    var rig3: Rig = .{};
    var c3 = client(threaded.io(), &rig3);
    defer c3.deinit();
    var r3 = try c3.request(.get, "http://example.invalid/old", .{ .follow_redirects = false });
    defer r3.deinit();
    try testing.expectEqual(@as(u16, 302), r3.status);
    try testing.expectEqual(@as(u32, 1), rig3.calls);
}

test "synthetic: no body for 204, a bad header is refused, nothing leaks" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var c = Client.init(threaded.io(), testing.allocator, .{});
    defer c.deinit();

    var r = try c.synthetic(.{ .status = 204, .body = "ignored" });
    defer r.deinit();
    const body = try r.readAllAlloc(testing.allocator, 10);
    defer testing.allocator.free(body);
    try testing.expectEqual(@as(usize, 0), body.len);
    try testing.expect(r.header("content-length") == null);

    try testing.expectError(error.InvalidHeader, c.synthetic(.{ .headers = &.{.{ .name = "X", .value = "a\r\nb: c" }} }));
    try testing.expectError(error.InvalidHeader, c.synthetic(.{ .headers = &.{.{ .name = "", .value = "a" }} }));
}

test "synthetic: an interceptor answers by itself" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const I = struct {
        fn intercept(_: ?*anyopaque, chain: *Client.Chain) Client.Error!Client.Response {
            return chain.client.synthetic(.{ .status = 418, .body = "short-circuited" });
        }
    };
    const list = [_]Client.Interceptor{.{ .intercept = I.intercept }};
    var c = Client.init(threaded.io(), testing.allocator, .{ .interceptors = &list });
    defer c.deinit();
    var res = try c.request(.get, "http://example.invalid/", .{});
    defer res.deinit();
    try testing.expectEqual(@as(u16, 418), res.status);
    const body = try res.readAllAlloc(testing.allocator, 100);
    defer testing.allocator.free(body);
    try testing.expectEqualStrings("short-circuited", body);
}

// ── mutation 2026-11-28 (delta audit) ───────────────────────────────────────
//
// Expected values are RFC 9110 §15.4 / Go's `net/http` `redirectBehavior`: a
// 301, 302 or 303 turns a POST into a GET without its body, a 307 or 308
// keeps method and body; the redirect chain is bounded; a downgrade from
// https to http is refused unless allowed.

const Trace = struct {
    const max = 8;
    calls: u32 = 0,
    methods: [max]http.Method = undefined,
    tokens: [max][16]u8 = undefined,
    token_lens: [max]usize = undefined,
    body_lens: [max]?usize = undefined,
    header_counts: [max]usize = undefined,
    first_header_value: [max][16]u8 = undefined,
    first_header_len: [max]usize = undefined,
    paths: [max][32]u8 = undefined,
    path_lens: [max]usize = undefined,

    fn path(t: *const Trace, i: usize) []const u8 {
        return t.paths[i][0..t.path_lens[i]];
    }

    fn token(t: *const Trace, i: usize) []const u8 {
        return t.tokens[i][0..t.token_lens[i]];
    }

    fn trip(ctx: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
        const t: *Trace = @ptrCast(@alignCast(ctx.?));
        const i = t.calls;
        t.calls += 1;
        t.methods[i] = req.method;
        t.token_lens[i] = req.method_token.len;
        @memcpy(t.tokens[i][0..req.method_token.len], req.method_token);
        t.body_lens[i] = if (req.body) |b| b.len else null;
        t.header_counts[i] = req.headers.len;
        t.first_header_len[i] = if (req.headers.len != 0) req.headers[0].value.len else 0;
        if (req.headers.len != 0) @memcpy(t.first_header_value[i][0..req.headers[0].value.len], req.headers[0].value);
        t.path_lens[i] = req.url.path.len;
        @memcpy(t.paths[i][0..req.url.path.len], req.url.path);
        const p = req.url.path;
        const to_new: []const http.Header = &.{.{ .name = "Location", .value = "/new" }};
        if (std.mem.eql(u8, p, "/r301")) return c.synthetic(.{ .status = 301, .headers = to_new });
        if (std.mem.eql(u8, p, "/r302")) return c.synthetic(.{ .status = 302, .headers = to_new });
        if (std.mem.eql(u8, p, "/r303")) return c.synthetic(.{ .status = 303, .headers = to_new });
        if (std.mem.eql(u8, p, "/r307")) return c.synthetic(.{ .status = 307, .headers = to_new });
        if (std.mem.eql(u8, p, "/r308")) return c.synthetic(.{ .status = 308, .headers = to_new });
        if (std.mem.eql(u8, p, "/chain")) return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/r307" }} });
        if (std.mem.eql(u8, p, "/noloc301")) return c.synthetic(.{ .status = 301 });
        if (std.mem.eql(u8, p, "/noloc307")) return c.synthetic(.{ .status = 307 });
        if (std.mem.eql(u8, p, "/noloc308")) return c.synthetic(.{ .status = 308 });
        if (std.mem.eql(u8, p, "/dg")) return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "http://example.invalid/after" }} });
        if (std.mem.eql(u8, p, "/tohttps")) return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "https://example.invalid/secure" }} });
        return c.synthetic(.{ .body = "end" });
    }
};

fn traceClient(io: std.Io, t: *Trace, max_redirects: u8) Client {
    return Client.init(io, testing.allocator, .{ .max_redirects = max_redirects, .round_tripper = .{ .ctx = t, .round_trip = Trace.trip } });
}

test "mutation 2026-11-28: round_tripper redirects: 301/302/303 POST becomes GET without a body, 307/308 keep both" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    inline for (.{ .{ "/r301", false }, .{ "/r302", false }, .{ "/r303", false }, .{ "/r307", true }, .{ "/r308", true } }) |case| {
        var t: Trace = .{};
        var c = traceClient(threaded.io(), &t, 10);
        defer c.deinit();
        var res = try c.request(.post, "http://example.invalid" ++ case[0], .{ .body = "payload" });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        try testing.expectEqual(@as(u32, 2), t.calls);
        try testing.expectEqual(http.Method.post, t.methods[0]);
        try testing.expectEqual(@as(?usize, 7), t.body_lens[0]);
        try testing.expectEqualStrings("/new", t.path(1));
        if (case[1]) {
            try testing.expectEqual(http.Method.post, t.methods[1]);
            try testing.expectEqual(@as(?usize, 7), t.body_lens[1]);
        } else {
            try testing.expectEqual(http.Method.get, t.methods[1]);
            try testing.expectEqual(@as(?usize, null), t.body_lens[1]);
        }
    }
}

test "mutation 2026-11-28: round_tripper redirects: a later hop is judged against the method the chain has by then" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var t: Trace = .{};
    var c = traceClient(threaded.io(), &t, 10);
    defer c.deinit();
    // POST -302-> GET -307-> GET: the 307 keeps the GET it finds, it does not
    // go back to the caller's POST.
    var res = try c.request(.post, "http://example.invalid/chain", .{ .body = "payload" });
    defer res.deinit();
    try testing.expectEqual(@as(u32, 3), t.calls);
    try testing.expectEqual(http.Method.post, t.methods[0]);
    try testing.expectEqual(http.Method.get, t.methods[1]);
    try testing.expectEqual(http.Method.get, t.methods[2]);
    try testing.expectEqual(@as(?usize, null), t.body_lens[2]);
    try testing.expectEqualStrings("/new", t.path(2));
}

test "mutation 2026-11-28: round_tripper redirects: a missing Location, the hop budget, follow_redirects = false" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var t: Trace = .{};
    var c = traceClient(threaded.io(), &t, 2);
    defer c.deinit();
    // 301 without Location is a refusal; 307 and 308 without one are answers.
    try testing.expectError(error.BadRedirect, c.request(.get, "http://example.invalid/noloc301", .{}));
    for ([_][]const u8{ "http://example.invalid/noloc307", "http://example.invalid/noloc308" }) |url| {
        var res = try c.request(.get, url, .{});
        defer res.deinit();
        try testing.expect(res.status == 307 or res.status == 308);
    }
    // follow_redirects = false: the 3xx is the answer, one call.
    var t2: Trace = .{};
    var c2 = traceClient(threaded.io(), &t2, 2);
    defer c2.deinit();
    var r2 = try c2.request(.get, "http://example.invalid/r302", .{ .follow_redirects = false });
    defer r2.deinit();
    try testing.expectEqual(@as(u16, 302), r2.status);
    try testing.expectEqual(@as(u32, 1), t2.calls);
}

test "mutation 2026-11-28: round_tripper sees the request as the caller made it, on every hop" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var t: Trace = .{};
    var c = traceClient(threaded.io(), &t, 10);
    defer c.deinit();
    const hdrs = [_]http.Header{.{ .name = "X-Probe", .value = "abc" }};
    var res = try c.request(.other, "http://example.invalid/r307", .{ .method_token = "PURGE", .headers = &hdrs, .body = "zz" });
    defer res.deinit();
    try testing.expectEqual(@as(u32, 2), t.calls);
    for (0..2) |i| {
        try testing.expectEqual(http.Method.other, t.methods[i]);
        try testing.expectEqualStrings("PURGE", t.token(i));
        try testing.expectEqual(@as(usize, 1), t.header_counts[i]);
        try testing.expectEqualStrings("abc", t.first_header_value[i][0..t.first_header_len[i]]);
        try testing.expectEqual(@as(?usize, 2), t.body_lens[i]);
    }
    // Validation happens before the first hop.
    var t2: Trace = .{};
    var c2 = traceClient(threaded.io(), &t2, 10);
    defer c2.deinit();
    const bad = [_]http.Header{.{ .name = "Bad Name", .value = "x" }};
    try testing.expectError(error.InvalidHeader, c2.request(.get, "http://example.invalid/", .{ .headers = &bad }));
    try testing.expectError(error.InvalidHeader, c2.request(.other, "http://example.invalid/", .{}));
    try testing.expectError(error.InvalidHeader, c2.request(.get, "http://example.invalid/", .{ .method_token = "GET" }));
    try testing.expectEqual(@as(u32, 0), t2.calls);
}

test "mutation 2026-11-28: round_tripper redirects: scheme downgrade, plain-only, redirect filter" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    {
        var t: Trace = .{};
        var c = traceClient(threaded.io(), &t, 10);
        defer c.deinit();
        try testing.expectError(error.RedirectRefused, c.request(.get, "https://example.invalid/dg", .{}));
        try testing.expectEqual(@as(u32, 1), t.calls);
        var res = try c.request(.get, "https://example.invalid/dg", .{ .allow_https_to_http_redirect = true });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
    }
    {
        // requestPlain never reaches https, not even through a redirect.
        var t: Trace = .{};
        var c = traceClient(threaded.io(), &t, 10);
        defer c.deinit();
        try testing.expectError(error.UnsupportedScheme, c.requestPlain(.get, "http://example.invalid/tohttps", .{}));
        try testing.expectEqual(@as(u32, 1), t.calls);
        // `request` follows it.
        var res = try c.request(.get, "http://example.invalid/tohttps", .{});
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
    }
    {
        const F = struct {
            var deny_first: bool = false;
            fn allow(_: ?*anyopaque, from: http.Url, to: http.Url) bool {
                const first = std.mem.eql(u8, from.path, to.path);
                return if (first) !deny_first else false;
            }
        };
        const filt: Client.RedirectFilter = .{ .allow = F.allow };
        var t: Trace = .{};
        var c = traceClient(threaded.io(), &t, 10);
        defer c.deinit();
        F.deny_first = true;
        try testing.expectError(error.RedirectRefused, c.request(.get, "http://example.invalid/r302", .{ .redirect_filter = filt }));
        try testing.expectEqual(@as(u32, 0), t.calls);
        F.deny_first = false;
        try testing.expectError(error.RedirectRefused, c.request(.get, "http://example.invalid/r302", .{ .redirect_filter = filt }));
        try testing.expectEqual(@as(u32, 1), t.calls);
    }
}

test "mutation 2026-11-28: synthetic: reason, framing headers, bodiless statuses, header validation" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var c = Client.init(threaded.io(), testing.allocator, .{});
    defer c.deinit();
    // Reason: given, else the standard phrase.
    {
        var r = try c.synthetic(.{ .status = 418, .reason = "Short and Stout" });
        defer r.deinit();
        try testing.expectEqualStrings("Short and Stout", r.reason);
        var r2 = try c.synthetic(.{ .status = 404 });
        defer r2.deinit();
        try testing.expectEqualStrings("Not Found", r2.reason);
    }
    // Content-Length is added; a caller's own or a Transfer-Encoding replaces it.
    {
        var r = try c.synthetic(.{ .body = "abcdefg" });
        defer r.deinit();
        try testing.expectEqualStrings("7", r.header("content-length").?);
        var own = try c.synthetic(.{ .headers = &.{.{ .name = "content-length", .value = "3" }}, .body = "abc" });
        defer own.deinit();
        var n_len: usize = 0;
        var it = own.head.iterate();
        while (it.next()) |f| {
            if (std.ascii.eqlIgnoreCase(f.name, "content-length")) n_len += 1;
        }
        try testing.expectEqual(@as(usize, 1), n_len);
        var te = try c.synthetic(.{ .headers = &.{.{ .name = "Transfer-Encoding", .value = "chunked" }}, .body = "3\r\nabc\r\n0\r\n\r\n" });
        defer te.deinit();
        try testing.expect(te.header("content-length") == null);
    }
    // 1xx, 204 and 304 carry no body and no Content-Length; 200 and 404 do.
    inline for (.{ .{ 100, false }, .{ 199, false }, .{ 204, false }, .{ 304, false }, .{ 200, true }, .{ 404, true }, .{ 205, true } }) |case| {
        var r = try c.synthetic(.{ .status = case[0], .body = "xy" });
        defer r.deinit();
        const body = try r.readAllAlloc(testing.allocator, 10);
        defer testing.allocator.free(body);
        try testing.expectEqual(case[1], body.len == 2);
        try testing.expectEqual(case[1], r.header("content-length") != null);
    }
    // A header that cannot be framed is refused, each way it can be wrong.
    for ([_]http.Header{
        .{ .name = "a:b", .value = "x" },
        .{ .name = "a b", .value = "x" },
        .{ .name = "a\r", .value = "x" },
        .{ .name = "a\n", .value = "x" },
        .{ .name = "ok", .value = "x\ry" },
        .{ .name = "ok", .value = "x\ny" },
        .{ .name = "", .value = "x" },
    }) |bad| {
        try testing.expectError(error.InvalidHeader, c.synthetic(.{ .headers = &.{bad} }));
    }
    // Several headers and a body: the head is sized for all of them.
    var r = try c.synthetic(.{ .headers = &.{ .{ .name = "A", .value = "1" }, .{ .name = "B", .value = "22" }, .{ .name = "C", .value = "333" } }, .body = "z" });
    defer r.deinit();
    try testing.expectEqualStrings("333", r.header("c").?);
    try testing.expectEqualStrings("1", r.header("content-length").?);
}

test "round_tripper redirects: the method token goes with the extension method only, QUERY is kept on 302" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const Rt = struct {
        methods: [2]http.Method = undefined,
        token_lens: [2]usize = undefined,
        calls: usize = 0,

        fn trip(ctx: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
            const r: *@This() = @ptrCast(@alignCast(ctx.?));
            r.methods[r.calls] = req.method;
            r.token_lens[r.calls] = req.method_token.len;
            r.calls += 1;
            if (r.calls == 1) return c.synthetic(.{ .status = 302, .headers = &.{.{ .name = "Location", .value = "/b" }} });
            return c.synthetic(.{});
        }
    };
    for ([_][]const u8{ "PURGE", "QUERY", "" }) |token| {
        const query = !std.mem.eql(u8, token, "PURGE");
        const method: http.Method = if (token.len == 0) .query else .other;
        var rt: Rt = .{};
        var c = Client.init(threaded.io(), testing.allocator, .{ .round_tripper = .{ .ctx = &rt, .round_trip = Rt.trip } });
        defer c.deinit();
        var res = try c.request(method, "http://example.invalid/a", .{ .method_token = token });
        res.deinit();
        try testing.expectEqual(@as(usize, 2), rt.calls);
        try testing.expectEqual(@as(http.Method, if (query) method else .get), rt.methods[1]);
        try testing.expectEqual(@as(usize, if (query) token.len else 0), rt.token_lens[1]);
    }
}

test "round_tripper: a response says the protocol it is given" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var c = Client.init(threaded.io(), testing.allocator, .{});
    defer c.deinit();
    for ([_]Client.Proto{ .http1_0, .http1_1, .http2, .http3 }, [_][]const u8{ "HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0" }) |proto, text| {
        var res = try c.synthetic(.{ .proto = proto });
        defer res.deinit();
        try testing.expectEqual(proto, res.proto());
        try testing.expectEqualStrings(text, res.proto().text());
    }
    var res = try c.synthetic(.{});
    defer res.deinit();
    try testing.expectEqual(Client.Proto.http1_1, res.proto());
}

test "synthetic: a streamed body says why it failed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var c = Client.init(threaded.io(), testing.allocator, .{ .decompress = .gzip(1 << 20) });
    defer c.deinit();
    const Why = struct {
        cause: ?Client.Error,
        asked: u32 = 0,
        fn why(ctx: ?*anyopaque) ?Client.Error {
            const w: *@This() = @ptrCast(@alignCast(ctx.?));
            w.asked += 1;
            return w.cause;
        }
    };
    const gzip_header = "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03";
    const Case = struct { cause: ?Client.Error = null, asks: bool = true, given: []const u8 = "abc", length: ?u64 = null, gz: bool = false, fails: bool = true, want: Client.Error };
    for ([_]Case{
        .{ .cause = error.Canceled, .want = error.Canceled },
        .{ .cause = error.Timeout, .length = 10, .want = error.Timeout },
        .{ .cause = error.StreamReset, .given = gzip_header, .gz = true, .want = error.StreamReset },
        .{ .cause = null, .want = error.ReadFailed },
        .{ .cause = error.Canceled, .asks = false, .want = error.ReadFailed },
        // The source did not fail, it ended: the cause is not its to name.
        .{ .cause = error.Canceled, .length = 10, .fails = false, .want = error.ReadFailed },
    }, 0..) |case, n| {
        errdefer std.debug.print("case {d}\n", .{n});
        var w: Why = .{ .cause = case.cause };
        var source: FailingSource = .init(case.given, case.fails);
        var res = try c.synthetic(.{
            .headers = if (case.gz) &.{.{ .name = "Content-Encoding", .value = "gzip" }} else &.{},
            .decompress = case.gz,
            .stream = .{ .reader = &source.reader, .length = case.length, .ctx = &w, .failure = if (case.asks) Why.why else null },
        });
        defer res.deinit();
        try testing.expectEqual(@as(u32, 0), w.asked);
        try testing.expectError(case.want, res.readAllAlloc(testing.allocator, 100));
        try testing.expectEqual(case.want, res.readFailure());
        try testing.expectEqual(case.asks and case.fails, w.asked != 0);
    }
}

/// `given`, then the end or a failure.
const FailingSource = struct {
    given: []const u8,
    fails: bool,
    reader: std.Io.Reader,

    fn init(given: []const u8, fails: bool) FailingSource {
        return .{ .given = given, .fails = fails, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 } };
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const s: *FailingSource = @alignCast(@fieldParentPtr("reader", r));
        if (s.given.len == 0) return if (s.fails) error.ReadFailed else error.EndOfStream;
        const n = try w.write(limit.sliceConst(s.given));
        s.given = s.given[n..];
        return n;
    }
};

/// Takes a streamed body in, answers with `answers[i]`.
const BodyTaker = struct {
    answers: []const Client.Error!u16,
    calls: usize = 0,
    bodies: [4][32]u8 = undefined,
    body_lens: [4]usize = undefined,
    lengths: [4]?u64 = undefined,
    methods: [4]http.Method = undefined,

    fn trip(ctx: ?*anyopaque, c: *Client, req: Client.RoundTripRequest) Client.Error!Client.Response {
        const t: *BodyTaker = @ptrCast(@alignCast(ctx.?));
        const i = t.calls;
        t.calls += 1;
        t.methods[i] = req.method;
        var w: std.Io.Writer = .fixed(&t.bodies[i]);
        const s = req.stream orelse return error.MalformedResponse;
        t.lengths[i] = s.length;
        s.streamTo(&w) catch |err| return switch (err) {
            error.WriteFailed => error.OutOfMemory,
            error.RequestBodyFailed => error.RequestBodyFailed,
        };
        t.body_lens[i] = w.end;
        const status = t.answers[i] catch |err| return err;
        return c.synthetic(.{ .status = status, .headers = &.{.{ .name = "Location", .value = "/elsewhere" }} });
    }

    fn body(t: *const BodyTaker, i: usize) []const u8 {
        return t.bodies[i][0..t.body_lens[i]];
    }
};

test "round_tripper: putFile and putFilePlain give it the file" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "up.bin", .data = "file content" });
    const Never = struct {
        fn intercept(_: ?*anyopaque, _: *Client.Chain) Client.Error!Client.Response {
            return error.Intercepted;
        }
    };
    const list = [_]Client.Interceptor{.{ .intercept = Never.intercept }};
    for ([_]bool{ false, true }) |plain| {
        // A redirect is an answer like any other, as over the network.
        var t: BodyTaker = .{ .answers = &.{ 201, 307, 303, error.RequestBodyFailed } };
        var c = Client.init(io, testing.allocator, .{ .interceptors = &list, .round_tripper = .{ .ctx = &t, .round_trip = BodyTaker.trip } });
        defer c.deinit();
        for ([_]u16{ 201, 307, 303 }, 0..) |status, i| {
            const url = "http://example.invalid/x";
            const got = if (plain) try c.putFilePlain(url, tmp.dir, "up.bin", .{}) else try c.putFile(url, tmp.dir, "up.bin", .{});
            try testing.expectEqual(status, got);
            try testing.expectEqual(i + 1, t.calls);
            try testing.expectEqualStrings("file content", t.body(i));
            try testing.expectEqual(@as(?u64, 12), t.lengths[i]);
            try testing.expectEqual(http.Method.put, t.methods[i]);
        }
        // The file is what failed: `putFile` reports that as a read.
        const failed = if (plain) c.putFilePlain("http://example.invalid/x", tmp.dir, "up.bin", .{}) else c.putFile("http://example.invalid/x", tmp.dir, "up.bin", .{});
        try testing.expectError(error.ReadFailed, failed);
        for ([_]Client.RequestOptions{ .{ .body = "" }, .{ .body_stream = .{ .reader = undefined } } }) |o| {
            const refused = if (plain) c.putFilePlain("http://example.invalid/x", tmp.dir, "up.bin", o) else c.putFile("http://example.invalid/x", tmp.dir, "up.bin", o);
            try testing.expectError(error.BodyNotAllowed, refused);
        }
        if (plain) try testing.expectError(error.UnsupportedScheme, c.putFilePlain("https://example.invalid/x", tmp.dir, "up.bin", .{}));
        try testing.expectEqual(@as(usize, 4), t.calls);
    }
}

test "interceptors: a retry must bring a new body_stream" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const Retry = struct {
        fresh: ?*std.Io.Reader,
        fn intercept(ctx: ?*anyopaque, chain: *Client.Chain) Client.Error!Client.Response {
            const r: *@This() = @ptrCast(@alignCast(ctx.?));
            var res = try chain.proceed();
            if (res.status != 503) return res;
            res.deinit();
            if (r.fresh) |f| chain.options.body_stream.?.reader = f;
            return chain.proceed();
        }
    };
    const url = "http://example.invalid/";
    for ([_]bool{ false, true }) |bring| {
        for ([_]u32{ 0, 5000 }) |timeout| {
            var first: std.Io.Reader = .fixed("0123456789");
            var second: std.Io.Reader = .fixed("again");
            var retry: Retry = .{ .fresh = if (bring) &second else null };
            const list = [_]Client.Interceptor{.{ .ctx = &retry, .intercept = Retry.intercept }};
            var t: BodyTaker = .{ .answers = &.{ 503, 200, 200 } };
            var c = Client.init(threaded.io(), testing.allocator, .{ .interceptors = &list, .total_timeout_ms = timeout, .round_tripper = .{ .ctx = &t, .round_trip = BodyTaker.trip } });
            defer c.deinit();
            // Four octets of ten: what is left would pass for a body.
            const result = c.request(.post, url, .{ .body_stream = .{ .reader = &first, .length = 4 } });
            try testing.expectEqualStrings("0123", t.body(0));
            if (bring) {
                var res = try result;
                res.deinit();
                try testing.expectEqualStrings("agai", t.body(1));
                // Another request may use the same reader again.
                var more = try c.request(.post, url, .{ .body_stream = .{ .reader = &first, .length = 6 } });
                more.deinit();
                try testing.expectEqualStrings("456789", t.body(2));
            } else {
                try testing.expectError(error.RequestBodyFailed, result);
                try testing.expectEqual(@as(usize, 1), t.calls);
            }
        }
    }
}
