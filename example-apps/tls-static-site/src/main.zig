// SPDX-License-Identifier: MIT

//! `tls-static-site`: a directory of files served over HTTPS, HTTP/2 and
//! HTTP/1.1, with security headers and gzip.
//!
//! What it shows:
//!   - `http.Server` with `Options.tls` (TLS 1.3 from `tlsserver`, no OpenSSL)
//!     and `Options.compression`;
//!   - a certificate chain and key read from PEM by `tlsserver.CertKeyPair`,
//!     the key wiped from the read buffer afterwards;
//!   - `entropy.SecureSource` as the TLS configuration's randomness;
//!   - `staticfiles` behind `router` (dotfiles, symlinks and directory
//!     listings refused by default);
//!   - `security-headers` as middleware over every response.
//!
//! `smoke.sh` makes a throwaway certificate and asks with curl.

const std = @import("std");
const http = @import("http");
const router = @import("router");
const staticfiles = @import("staticfiles");
const security_headers = @import("security-headers");
const tlsserver = @import("tlsserver");
const entropy = @import("entropy");

// `std.log.info` is silent in ReleaseFast unless the level says otherwise,
// and the line "listening on …" is what a supervisor (and smoke.sh) waits for.
pub const std_options: std.Options = .{ .log_level = .info };

fn serveFile(ctx: *router.Ctx) anyerror!void {
    const files: *const staticfiles.Handler = @ptrCast(@alignCast(ctx.state.?));
    try files.serve(ctx.req, ctx.res);
}

fn usage() noreturn {
    std.log.err("usage: tls-static-site --cert chain.pem --key key.pem [--root public] [--port 8443]", .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();

    var cert_path: ?[]const u8 = null;
    var key_path: ?[]const u8 = null;
    var root_path: []const u8 = "public";
    var port: u16 = 8443;
    const args = try init.minimal.args.toSlice(arena);
    var i: usize = 1;
    while (i + 1 < args.len) : (i += 2) {
        const name = args[i];
        const value = args[i + 1];
        if (std.mem.eql(u8, name, "--cert")) {
            cert_path = value;
        } else if (std.mem.eql(u8, name, "--key")) {
            key_path = value;
        } else if (std.mem.eql(u8, name, "--root")) {
            root_path = value;
        } else if (std.mem.eql(u8, name, "--port")) {
            port = std.fmt.parseInt(u16, value, 10) catch usage();
        } else usage();
    }
    if (i != args.len or cert_path == null or key_path == null) usage();

    const cwd = std.Io.Dir.cwd();
    const chain_pem = try cwd.readFileAlloc(io, cert_path.?, arena, .limited(1 << 20));
    const key_pem = try cwd.readFileAlloc(io, key_path.?, gpa, .limited(1 << 20));
    defer gpa.free(key_pem);

    var pair: tlsserver.CertKeyPair = undefined;
    const loaded = pair.fromPem(gpa, chain_pem, key_pem);
    std.crypto.secureZero(u8, key_pem); // the key now lives in `pair` only
    try loaded;
    defer pair.deinit(gpa);
    const certified = pair.certifiedKey();

    // A required field, used here by `check`; `http.Server` puts a generator of
    // its own, seeded by the OS, into each connection's copy.
    var random_source: entropy.SecureSource = .{ .io = io };
    const tls_config: tlsserver.Config = .{
        .certificate = .{ .fixed = &certified },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = random_source.interface(),
    };
    try tls_config.check(); // fail here, not in every handshake

    var public = try cwd.openDir(io, root_path, .{});
    defer public.close(io);
    // Dotfiles, symlinks and directory listings are refused by default.
    var files = staticfiles.Handler.init(io, public, .{ .cache_control = "public, max-age=300" });

    const headers = try security_headers.SecurityHeaders.init(.{
        .content_security_policy = "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
    });

    var r = router.Router.init(gpa);
    defer r.deinit();
    r.state = &files;
    try r.use(headers.middleware());
    try r.get("/*path", serveFile); // HEAD comes with GET

    var server = http.Server.init(io, gpa, .{
        .handler = r.handler(),
        .context = &r,
        .addr = "127.0.0.1",
        .port = port,
        .tls = .{ .config = &tls_config },
        .compression = .{},
    });
    defer server.deinit();
    try server.bind();
    std.log.info("listening on https://127.0.0.1:{d}", .{port});
    try server.serve();
}
