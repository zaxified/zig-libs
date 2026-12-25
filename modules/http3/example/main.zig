// SPDX-License-Identifier: MIT

//! One handler over HTTP/1.1, HTTP/2 and HTTP/3 at one port number:
//!
//!     zig build run-example-http3 -- 4433 chain.pem key.pem
//!
//! With one argument, a URL, a client instead (`fetch.zig`). Without arguments a demonstration that ends by
//! itself (`demo.zig`), and HTTP/3 over a transport that is not ours (`own_transport.zig`).

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const tlsserver = @import("tlsserver");

fn hello(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    try rw.setHeader("content-type", "text/plain");
    try rw.writer().print("{s} {s} over {t}\n", .{ req.method_token, req.path, req.protocol });
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len == 2) return @import("fetch.zig").main(init);
    if (args.len != 4) {
        try @import("demo.zig").run(init);
        return @import("own_transport.zig").run(init);
    }
    const port = try std.fmt.parseInt(u16, args[1], 10);
    const chain = try std.Io.Dir.cwd().readFileAlloc(io, args[2], init.arena.allocator(), .limited(1 << 20));
    const key = try std.Io.Dir.cwd().readFileAlloc(io, args[3], init.arena.allocator(), .limited(1 << 20));
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(gpa, chain, key);
    defer pair.deinit(gpa);
    const certificate = pair.certifiedKey();
    // One configuration for both; each server brings its own random numbers and, for HTTP/3, its ALPN name.
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined,
    };

    // UDP: HTTP/3, on threads of its own.
    var quick: http3.Server = undefined;
    try quick.init(gpa, io, .{
        .http = .{ .handler = hello },
        .tls = &tls,
        .address = try .parse("0.0.0.0", port),
    });
    defer quick.deinit();
    try quick.start();

    // TCP: HTTP/1.1 and HTTP/2, which tell their clients about the other one.
    var buf: [http3.alt_svc_len]u8 = undefined;
    var classic: http.Server = .init(io, gpa, .{
        .handler = hello,
        .addr = "0.0.0.0",
        .port = port,
        .tls = .{ .config = &tls },
        .alt_svc = http3.altSvc(&buf, port, 86400),
    });
    defer classic.deinit();
    try classic.bind();
    try classic.serve();
}
