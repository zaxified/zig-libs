// SPDX-License-Identifier: MIT

//! `Client.TlsOptions.anchors` and `system_roots`: a server behind a private
//! CA. Its certificate is the collection's P-256 test vector (a self-signed CA
//! certificate with the SAN `localhost`), which no system store knows, so the
//! strict path runs here: chain and name.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");

const Client = @import("Client.zig");
const Server = @import("Server.zig");

const net = std.Io.net;

fn hello(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    return rw.writeAll("hello");
}

/// In place: an `https://` server with the test certificate, and where it listens.
const Rig = struct {
    threaded: std.Io.Threaded,
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    tls: tlsserver.Config,
    server: Server,
    thread: std.Thread,
    at: [1]net.IpAddress,
    url_buf: [64]u8,

    fn start(r: *Rig) !void {
        const gpa = testing.allocator;
        r.threaded = .init(gpa, .{});
        errdefer r.threaded.deinit();
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&r.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer r.pair.deinit(gpa);
        r.identity = r.pair.certifiedKey();
        r.tls = .{
            .certificate = .{ .fixed = &r.identity },
            .random = undefined, // replaced per connection by the server
        };
        r.server = Server.init(r.threaded.io(), gpa, .{ .handler = hello, .tls = .{ .config = &r.tls } });
        errdefer r.server.deinit();
        r.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        r.at = .{r.server.boundAddress()};
        r.thread = try std.Thread.spawn(.{}, serve, .{&r.server});
    }

    fn serve(s: *Server) void {
        s.serve() catch {};
    }

    fn stop(r: *Rig) void {
        r.server.shutdown();
        r.thread.join();
        r.server.deinit();
        r.pair.deinit(testing.allocator);
        r.threaded.deinit();
    }

    /// The server's certificate, DER.
    fn certificate(r: *const Rig) []const u8 {
        return r.pair.chain[0];
    }

    /// One GET of the server under `host`, which is not resolved: the address is given.
    fn get(r: *Rig, client: *Client, host: []const u8) !void {
        const url = try std.mem.print(&r.url_buf, "https://{s}:{d}/", .{ host, r.at[0].getPort() });
        var res = try client.request(.get, url, .{ .addresses = &r.at });
        defer res.deinit();
        try testing.expectEqual(@as(u16, 200), res.status);
        const body = try res.readAllAlloc(testing.allocator, 64);
        defer testing.allocator.free(body);
        try testing.expectEqualStrings("hello", body);
    }
};

test "TlsOptions.anchors: a server behind a private CA verifies with the caller's anchor and no system store" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start();
    defer r.stop();
    const io = r.threaded.io();

    const anchors = [_][]const u8{r.certificate()};
    var client = Client.init(io, testing.allocator, .{ .tls = .{ .anchors = &anchors, .system_roots = false } });
    defer client.deinit();
    try r.get(&client, "localhost");
    // The name is still checked: the certificate is for `localhost` only.
    try testing.expectError(error.TlsFailed, r.get(&client, "other.example"));
    // Nothing of the system was read, by the dial or when asked.
    try client.loadCaBundle();
    try testing.expect(!client.ca_scanned);

    // Beside the system store the anchor counts as well; a host without a store cannot show it.
    var both = Client.init(io, testing.allocator, .{ .tls = .{ .anchors = &anchors } });
    defer both.deinit();
    if (both.loadCaBundle()) |_| {
        try r.get(&both, "localhost");
        try testing.expect(both.ca_scanned);
    } else |_| {}
}

test "TlsOptions.anchors: without the anchor, or with somebody else's, the same server is TlsFailed" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start();
    defer r.stop();
    const io = r.threaded.io();

    const other = comptime tlsserver.testKeyVector("p384-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, other.cert_pem, other.key_pem);
    defer pair.deinit(testing.allocator);
    const somebody = [_][]const u8{pair.chain[0]};
    for ([_][]const []const u8{ &.{}, &somebody }) |anchors| {
        var client = Client.init(io, testing.allocator, .{ .tls = .{ .anchors = anchors, .system_roots = false } });
        defer client.deinit();
        try testing.expectError(error.TlsFailed, r.get(&client, "localhost"));
    }
    // More anchors than `tlsclient` takes: no dial gets through, the right one among them or not.
    const many: [17][]const u8 = @splat(r.certificate());
    var crowded = Client.init(io, testing.allocator, .{ .tls = .{ .anchors = &many, .system_roots = false } });
    defer crowded.deinit();
    try testing.expectError(error.TlsFailed, r.get(&crowded, "localhost"));
    // Not verified at all, the anchors are not looked at.
    var careless = Client.init(io, testing.allocator, .{ .tls = .{ .verify = .insecure_no_verify, .anchors = &many } });
    defer careless.deinit();
    try r.get(&careless, "localhost");

    // With the system store and no anchor it is as unknown (a host without a store fails at the load).
    var plain = Client.init(io, testing.allocator, .{});
    defer plain.deinit();
    if (r.get(&plain, "localhost")) |_| return error.TestUnexpectedResult else |err| try testing.expect(err == error.TlsFailed or err == error.CertificateBundleLoadFailure);
}

test "TlsOptions.system_roots off: a shared CA bundle is neither loaded nor trusted" {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    var r: Rig = undefined;
    try r.start();
    defer r.stop();
    const io = r.threaded.io();
    const gpa = testing.allocator;

    // A shared bundle that somebody filled: with the server's certificate, so that trusting it shows.
    var ca: Client.CaBundle = .{};
    defer ca.deinit(gpa);
    const der = r.certificate();
    try ca.bundle.bytes.appendSlice(gpa, der);
    const now_s: i64 = @intCast(@divFloor(std.Io.Clock.real.now(io).nanoseconds, std.time.ns_per_s));
    try ca.bundle.parseCert(gpa, 0, now_s);
    ca.scanned = true;

    var trusting = Client.init(io, gpa, .{ .shared_ca = &ca });
    defer trusting.deinit();
    try r.get(&trusting, "localhost");

    var own = Client.init(io, gpa, .{ .shared_ca = &ca, .tls = .{ .system_roots = false } });
    defer own.deinit();
    try testing.expectError(error.TlsFailed, r.get(&own, "localhost"));

    // And one that nobody loaded stays so.
    var empty: Client.CaBundle = .{};
    defer empty.deinit(gpa);
    var apart = Client.init(io, gpa, .{ .shared_ca = &empty, .tls = .{ .system_roots = false } });
    defer apart.deinit();
    try apart.loadCaBundle();
    try testing.expectError(error.TlsFailed, r.get(&apart, "localhost"));
    try testing.expect(!empty.scanned and !apart.ca_scanned);
}
