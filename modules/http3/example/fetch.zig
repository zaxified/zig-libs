// SPDX-License-Identifier: MIT

//! Fetches a URL twice, over HTTP/3 when its server has that:
//!
//!     zig build run-example-http3 -- https://example.com/

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len != 2) return error.Usage;

    // TCP: the first request to a server, and whatever does not come about over HTTP/3.
    var tcp: http.Client = .init(init.io, init.gpa, .{ .http2 = .alpn() });
    defer tcp.deinit();
    // UDP: to servers that have said that they have HTTP/3.
    var h3: http3.Client = undefined;
    try h3.init(init.gpa, init.io, .{ .mode = .{ .discover = &tcp } });
    defer h3.deinit();
    // The one to ask: redirects, cookies, retries and time limits are its own, whatever is below.
    var client: http.Client = .init(init.io, init.gpa, .{ .round_tripper = h3.roundTripper() });
    defer client.deinit();

    for (0..2) |_| {
        var res = try client.request(.get, args[1], .{});
        defer res.deinit();
        const body = try res.readAllAlloc(init.gpa, 16 << 20);
        defer init.gpa.free(body);
        std.debug.print("{d} over {t}, {d} octets\n", .{ res.status, res.proto(), body.len });
    }
}
