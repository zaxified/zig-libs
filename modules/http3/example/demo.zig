// SPDX-License-Identifier: MIT

//! Both servers in this process, and what a client learns over HTTP/1.1 and HTTP/2: the same handler
//! answers, and `alt-svc` says where HTTP/3 is. Then a client that goes there by itself.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const tlsserver = @import("tlsserver");
const print = std.debug.print;

fn hello(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    try rw.writer().print("{s} {s} over {t}", .{ req.method_token, req.path, req.protocol });
}

pub fn run(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(gpa, certificate_pem, key_pem);
    defer pair.deinit(gpa);
    const certificate = pair.certifiedKey();
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined, // each server brings its own
    };

    var quick: http3.Server = undefined;
    // What contradicts itself is an error here, not when the first client comes.
    if (quick.init(gpa, io, .{ .http = .{ .handler = hello }, .tls = &tls, .address = .{ .ip4 = .loopback(0) }, .workers = 0 })) |_| {
        return error.Unexpected;
    } else |err| switch (err) {
        error.InvalidOptions => {},
        else => return err,
    }

    // The kernel chooses a port for UDP; whether it is free for TCP too is luck, so a few tries.
    var buf: [http3.alt_svc_len]u8 = undefined;
    var classic: http.Server = undefined;
    var tries: u32 = 0;
    const port = while (true) : (tries += 1) {
        try quick.init(gpa, io, .{
            .http = .{ .handler = hello, .goaway_grace = 10 * std.time.ns_per_ms },
            .tls = &tls,
            .address = .{ .ip4 = .loopback(0) },
        });
        errdefer quick.deinit();
        const port = quick.address().getPort();
        classic = .init(io, gpa, .{ .handler = hello, .port = port, .tls = .{ .config = &tls }, .alt_svc = http3.altSvc(&buf, port, 86400) });
        errdefer classic.deinit();
        if (classic.bind()) |_| break port else |err| if (tries == 9) return err;
        classic.deinit();
        quick.deinit();
    };
    defer quick.deinit();
    defer classic.deinit();
    try quick.start();
    const accepting = try std.Thread.spawn(.{}, struct {
        fn serve(s: *http.Server) void {
            s.serve() catch |err| print("tcp: {t}\n", .{err});
        }
    }.serve, .{&classic});
    defer accepting.join();
    defer classic.shutdown();

    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "https://127.0.0.1:{d}/news", .{port});
    for ([_]bool{ false, true }) |h2| {
        // The certificate is this program's own.
        var client: http.Client = .init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify }, .http2 = if (h2) .alpn() else null });
        defer client.deinit();
        var res = try client.request(.get, url, .{});
        defer res.deinit();
        var body: [64]u8 = undefined;
        const n = try res.reader().readSliceShort(&body);
        print("{s} (alt-svc: {s})\n", .{ body[0..n], res.header("alt-svc") orelse "none" });
    }

    {
        var tcp: http.Client = .init(io, gpa, .{ .tls = .{ .verify = .insecure_no_verify } });
        defer tcp.deinit();
        var h3: http3.Client = undefined;
        try h3.init(gpa, io, .{
            .mode = .{ .discover = &tcp },
            .tls = .{ .trust = .self_signed },
            // A demonstration of HTTP/3: rather late than over TCP.
            .discovery = .{ .fallback_ms = 10_000 },
        });
        defer h3.deinit();
        var client: http.Client = .init(io, gpa, .{ .round_tripper = h3.roundTripper() });
        defer client.deinit();
        for (0..2) |_| {
            var res = try client.request(.get, url, .{});
            defer res.deinit();
            const body = try res.readAllAlloc(gpa, 64);
            defer gpa.free(body);
            print("one client: {s}\n", .{body});
        }
    }

    quick.stop(.{});
    try quick.wait();
    print("http/3 at port {d}: {d} requests\n", .{ port, quick.stats().requests });
}

/// For "localhost", signed by itself, for this program alone.
const certificate_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBmjCCAUGgAwIBAgIUWSvxvU7O8kMlUaWNY59djajQblEwCgYIKoZIzj0EAwIw
    \\FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MTIyNTA3NTMzOFoYDzIxMjYxMjAx
    \\MDc1MzM4WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO
    \\PQMBBwNCAAREb0cqRM6fYWFRFIZ1XvMP0xzVk/euxHKvHzGQqjlPKglTRKdO+EoX
    \\qZIvPDXaP+Ku7KNYQEGm76PeIav/XCZwo28wbTAdBgNVHQ4EFgQUuCL1HlCoHdMx
    \\xnwtTkbIlfE4olswHwYDVR0jBBgwFoAUuCL1HlCoHdMxxnwtTkbIlfE4olswDwYD
    \\VR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZI
    \\zj0EAwIDRwAwRAIgbuKogIaj4bVkW9Yjh9iXCI08g/IHgSLPAaz8kJMGQxICIEZ6
    \\vDfkRchskq7mOzK3tLEIKjkLgt9SXvvyS0hm8Pwv
    \\-----END CERTIFICATE-----
;
const key_pem =
    \\-----BEGIN PRIVATE KEY-----
    \\MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgoqqxdir9C0FNpnFm
    \\UN9lxcuTg9L/DBRlKfjpreM9foihRANCAAREb0cqRM6fYWFRFIZ1XvMP0xzVk/eu
    \\xHKvHzGQqjlPKglTRKdO+EoXqZIvPDXaP+Ku7KNYQEGm76PeIav/XCZw
    \\-----END PRIVATE KEY-----
;
