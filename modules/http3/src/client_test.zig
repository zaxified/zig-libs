// SPDX-License-Identifier: MIT

//! `Client` behind `http.Client` over loopback, against `Server`: what a request and its answer carry.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const serve = @import("serve.zig");
const client = @import("client.zig");
const h = @import("serve_harness.zig");

const io = testing.io;
const gpa = testing.allocator;

/// A server, and `http.Client` over HTTP/3 to it.
pub const Rig = struct {
    server: serve.Server = undefined,
    h3: client.Client = undefined,
    http: http.Client = undefined,
    url_buf: [64]u8 = undefined,

    /// In place.
    pub fn init(r: *Rig, server: serve.Options, options: client.Options, outer: http.Client.Options) !void {
        r.* = .{};
        try h.begin(&r.server, gpa, server);
        errdefer r.server.deinit();
        try r.h3.init(gpa, io, options);
        var o = outer;
        o.round_tripper = r.h3.roundTripper();
        r.http = .init(io, gpa, o);
    }

    pub fn deinit(r: *Rig) void {
        r.http.deinit();
        r.h3.deinit();
        r.server.deinit();
    }

    /// Of a path at the server.
    pub fn url(r: *Rig, path: []const u8) []const u8 {
        return std.mem.print(&r.url_buf, "https://localhost:{d}{s}", .{ r.server.address().getPort(), path }) catch unreachable;
    }
};

/// The server's certificate signs itself.
pub const plain: client.Options = .{ .mode = .http3_only, .tls = .{ .trust = .self_signed } };

fn hello(_: *http.Server.Request, w: *http.Server.ResponseWriter) anyerror!void {
    try w.setHeader("x-from", "there");
    try w.writeAll("Hello over HTTP/3\n");
}

test "client: a GET through http.Client" {
    var r: Rig = undefined;
    try r.init(h.plain(hello, null), plain, .{});
    defer r.deinit();
    for (0..2) |_| {
        var res = try r.http.request(.get, r.url("/"), .{});
        defer res.deinit();
        try testing.expectEqual(200, res.status);
        try testing.expectEqual(.http3, res.proto());
        try testing.expectEqualStrings("there", res.head.header("X-From").?);
        const body = try res.readAllAlloc(gpa, 1000);
        defer gpa.free(body);
        try testing.expectEqualStrings("Hello over HTTP/3\n", body);
    }
    const s = r.h3.stats();
    try testing.expectEqual(1, s.connections_opened);
    try testing.expectEqual(2, s.answered);
}
