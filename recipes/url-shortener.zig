// SPDX-License-Identifier: MIT

//! URL shortener: a REST API whose links survive a restart, rate limited per client.
//!
//! Shows: `router` with shared state (`Router.state`) and per-route middleware
//! (`Router.with`), `ratelimit` keyed by the socket peer, `filestore` as a
//! small durable key-value store, `http.Server.listen`.
//!
//! Run: `zig build && ./zig-out/bin/url-shortener` (data in ./url-data), then
//!   curl -i -d '{"url":"https://ziglang.org/"}' http://127.0.0.1:8081/shorten
//!   curl -i http://127.0.0.1:8081/<code>
//!
//! Limits:
//! - A URL may be 2048 bytes long, a non-ASCII byte counting as three: the
//!   form it takes in `Location`, where `redirect` allows no more.
//! - `ratelimit` is a token bucket, not a sliding window. Burst 3 and one token
//!   per 5 s mean at most 5 POSTs in any 10 seconds per client, 2 per 10 s
//!   sustained. Redirects are not limited.
//! - The client is the socket peer, so behind a reverse proxy all clients share
//!   one bucket: then use `.forwarded_ip_trusted = .loopback` (or a set).
//! - Limiter state is in memory and resets on restart.
//! - Plain HTTP on the loopback, no authentication: anyone who reaches the port
//!   can create links.

const std = @import("std");
const http = @import("http");
const router = @import("router");
const ratelimit = @import("ratelimit");
const filestore = @import("filestore");

const App = struct {
    gpa: std.mem.Allocator,
    store: filestore.Store,
};

fn shorten(ctx: *router.Ctx) anyerror!void {
    const app: *App = @ptrCast(@alignCast(ctx.state.?));
    var arena_state = std.heap.ArenaAllocator.init(app.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const body = ctx.req.reader().allocRemaining(arena, .limited(8192)) catch |err| switch (err) {
        error.StreamTooLong => return fail(ctx, 413),
        else => return err,
    };
    const Input = struct { url: []const u8 };
    const input = std.json.parseFromSliceLeaky(Input, arena, body, .{}) catch return fail(ctx, 400);
    // Absolute http(s) URL with a host, no userinfo, no spaces or control bytes.
    // A link that `redirect` would refuse later is refused now.
    var location_len: usize = 0;
    for (input.url) |c| location_len += if (c < 0x80) 1 else 3; // as percent-encoded
    if (location_len > 2048) return fail(ctx, 400);
    _ = http.Url.parse(input.url) catch return fail(ctx, 400);

    // The code is derived from the URL, so the same URL gets the same code.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(input.url, &digest, .{});
    const code = std.fmt.bytesToHex(digest[0..8].*, .lower);

    // `null`: create only, never overwrite what a code already points at.
    _ = app.store.casPutBytes(arena, "urls", &code, input.url, null) catch |err| switch (err) {
        error.VersionMismatch => {
            const old = try app.store.getBytes(arena, "urls", &code);
            if (old == null or !std.mem.eql(u8, old.?, input.url)) return fail(ctx, 409);
        },
        else => return err,
    };

    var out: [64]u8 = undefined;
    const json = try std.mem.print(&out, "{{\"code\":\"{s}\"}}\n", .{code});
    ctx.res.setStatus(201);
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.writeAll(json);
}

fn follow(ctx: *router.Ctx) anyerror!void {
    const app: *App = @ptrCast(@alignCast(ctx.state.?));
    var arena_state = std.heap.ArenaAllocator.init(app.gpa);
    defer arena_state.deinit();

    const code = ctx.params.get("code").?;
    // `InvalidName`: not a name the store would ever have written.
    const url = app.store.getBytes(arena_state.allocator(), "urls", code) catch |err| switch (err) {
        error.InvalidName => return fail(ctx, 404),
        else => return err,
    };
    try ctx.res.redirect(ctx.req, url orelse return fail(ctx, 404), 302);
}

fn fail(ctx: *router.Ctx, status: u16) anyerror!void {
    ctx.res.setStatus(status);
    try ctx.res.writeAll("error\n");
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    // Writes are atomic and fsynced by default.
    var app: App = .{ .gpa = gpa, .store = try filestore.Store.init(io, "url-data") };

    var limiter = ratelimit.Limiter.init(gpa, .{
        .burst = 3,
        .rate_per_s = 0.2,
        // The socket peer; `X-Forwarded-For` is ignored, a client cannot forge it.
        .key = .{ .forwarded_ip_trusted = .none },
        .hash_key = .random(io),
    });
    defer limiter.deinit();

    var r = router.Router.init(gpa);
    defer r.deinit();
    r.state = &app;

    const limited = try r.with(&.{limiter.middleware()});
    try limited.post("/shorten", shorten);
    try r.get("/{code}", follow);

    var server = http.Server.init(io, gpa, .{
        .handler = r.handler(),
        .context = &r,
        .addr = "127.0.0.1",
        .port = 8081,
    });
    defer server.deinit();
    std.log.info("listening on http://127.0.0.1:8081", .{});
    try server.listen();
}
