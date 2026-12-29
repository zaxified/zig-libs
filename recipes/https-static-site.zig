// SPDX-License-Identifier: MIT

//! HTTPS static site: files over TLS 1.3 with security headers and gzip.
//!
//! Shows: `http.Server` with `Options.tls` and `Options.compression`, a
//! certificate loaded by `tlsserver.CertKeyPair`, `entropy.SecureSource` for
//! the TLS config's randomness (the server replaces it with a generator of its
//! own per connection), `staticfiles` behind `router`, `security-headers` as
//! middleware.
//!
//! Run, in a directory that holds ./public:
//!   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
//!     -keyout key.pem -out cert.pem -days 7 -subj /CN=localhost \
//!     -addext subjectAltName=DNS:localhost,IP:127.0.0.1
//!   ./zig-out/bin/https-static-site cert.pem key.pem
//!   curl --cacert cert.pem --compressed https://127.0.0.1:8443/
//!
//! Limits:
//! - The certificate is read once; a renewed one needs a restart.
//! - TLS 1.3 only, no port 80 redirect, loopback address only: change `.addr`
//!   and `.port` to publish.
//! - Compression is gzip, done per request. `staticfiles.Options.precompressed`
//!   serves ready-made .br and .zst files instead.
//! - The `Content-Security-Policy` allows only the site's own resources: no
//!   inline script or style.
//! - `security-headers` sends HSTS: on a real host name browsers will then
//!   insist on HTTPS for a long time.

const std = @import("std");
const http = @import("http");
const router = @import("router");
const staticfiles = @import("staticfiles");
const security_headers = @import("security-headers");
const tlsserver = @import("tlsserver");
const entropy = @import("entropy");

fn serveFile(ctx: *router.Ctx) anyerror!void {
    const files: *const staticfiles.Handler = @ptrCast(@alignCast(ctx.state.?));
    try files.serve(ctx.req, ctx.res);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3) {
        std.log.err("usage: https-static-site <cert.pem> <key.pem>", .{});
        std.process.exit(2);
    }
    const cwd = std.Io.Dir.cwd();
    const chain_pem = try cwd.readFileAlloc(io, args[1], arena, .limited(1 << 20));
    const key_pem = try cwd.readFileAlloc(io, args[2], gpa, .limited(1 << 20));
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

    var public = try cwd.openDir(io, "public", .{});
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
        .port = 8443,
        .tls = .{ .config = &tls_config },
        .compression = .{},
    });
    defer server.deinit();
    std.log.info("listening on https://127.0.0.1:8443", .{});
    try server.listen();
}
