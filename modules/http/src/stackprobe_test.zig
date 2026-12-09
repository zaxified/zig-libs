// SPDX-License-Identifier: MIT

//! Dead-stack probe for the proxy credentials (`testkit.stackprobe`):
//! `client_proxy.Endpoint.parse` decodes `user:password` into a 512-byte stack
//! scratch to validate it, and `Endpoint.writeAuthorization` decodes the same
//! credentials into a stack buffer to build the `Proxy-Authorization` line.
//! Both end in `std.crypto.secureZero`; no test saw a missing wipe in an
//! optimized build (whole-module mutation run, burn calls 10908/10909).
//! ReleaseFast only (`skipUnlessOptimized`, a runtime skip, so the body is
//! type-checked in every mode).
//!
//! `residue = false`: the frames below each burn belong to callees
//! (`decodeCredentials`, the base64 encoder) and hold public data or the
//! encoded form, not the decoded text; the needle check (the decoded
//! `user:password`, and for `writeAuthorization` its base64 form, in any
//! 16-byte window) is what pins the wipe, and the burn must exist (`burn =
//! true`: a zero run of the scratch's size).

const std = @import("std");
const sp = @import("testkit").stackprobe;
const client_proxy = @import("client_proxy.zig");

const P = sp.Probe(.{ .window = 32 * 1024 });

// The userinfo is percent-encoded on purpose (`%65` is `e`, `%40` is `@`): the
// decoded form only ever exists in the decode scratch, so a needle of the
// decoded text can come from nowhere else. 24 bytes, many distinct.
const raw: []const u8 = "http://alice:s3cr%65t-pa%40ss%21w0rd@proxy.example:3128";
const decoded: []const u8 = "alice:s3cret-pa@ss!w0rd";
/// `decoded` in base64 -- password-equivalent, the form `writeAuthorization`
/// puts on the wire; its stack copy must be wiped as well.
const encoded: []const u8 = "YWxpY2U6czNjcmV0LXBhQHNzIXcwcmQ=";

var out_buf: [256]u8 = undefined;
var out_w: std.Io.Writer = .fixed(&out_buf);

fn authorize(ep: client_proxy.Endpoint) anyerror!void {
    out_w = .fixed(&out_buf);
    try ep.writeAuthorization(&out_w);
}

test "STACKPROBE: no proxy credential residue after Endpoint.parse" {
    try sp.skipUnlessOptimized();
    const secrets = [_][]const u8{decoded};
    _ = try P.run("Endpoint.parse", client_proxy.Endpoint.parse, .{raw}, &secrets, .{ .residue = false });
}

test "STACKPROBE: no proxy credential residue after Endpoint.writeAuthorization" {
    try sp.skipUnlessOptimized();
    const ep = try client_proxy.Endpoint.parse(raw);
    const secrets = [_][]const u8{ decoded, encoded };
    _ = try P.run("Endpoint.writeAuthorization", authorize, .{ep}, &secrets, .{ .residue = false });
    // The call really produced the line (so the burn is not trivially "nothing ran").
    try std.testing.expect(std.mem.startsWith(u8, out_w.buffered(), "Proxy-Authorization: Basic "));
}

// ── tls_listener.Session.create: the per-connection CSPRNG ────────────────
//
// `create` seeds a `DefaultCsprng` from the OS; that CSPRNG draws every
// random value of the connection's handshakes (ephemeral key shares
// included), so its seed and its state are as secret as the session keys.
// The seed is unknown to the test (it comes from `io.randomSecure`): the
// residue rule (no unburned frame below the burn) covers it, and the
// CSPRNG's state after the call is the needle (any 16-byte window of it in
// a dead frame -- the keystream `ChaCha.init` produced).

const tlsserver = @import("tlsserver");
const Server = @import("Server.zig");

const CreateProbe = sp.Probe(.{ .window = 64 * 1024 });
var created: [8]?*Server.tls_listener.Session = @splat(null);
var n_created: usize = 0;
/// The CSPRNG state of the session the last call created (heap to static,
/// no stack copy): the engine reads its needles after each call.
var csprng_state: [@sizeOf(@FieldType(std.Random.DefaultCsprng, "state"))]u8 = undefined;

fn createSession(gpa: std.mem.Allocator, io: std.Io, o: Server.tls_listener.Options) anyerror!void {
    const s = try Server.tls_listener.Session.create(gpa, io, o);
    created[n_created] = s;
    n_created += 1;
    @memcpy(&csprng_state, std.mem.asBytes(&s.csprng.state));
}

test "STACKPROBE: tls_listener.Session.create leaves no seed or CSPRNG state on the dead stack" {
    try sp.skipUnlessOptimized();
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = std.heap.page_allocator;
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, std.testing.allocator, kv.cert_pem, kv.key_pem);
    defer pair.deinit(std.testing.allocator);
    const ck = pair.certifiedKey();
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = undefined };
    n_created = 0;
    defer for (created[0..n_created]) |s| s.?.destroy();
    // Each repeat creates a new session with a new seed and the needles are
    // read after each call, so they are that session's state; the residue
    // rule covers the rest.
    const secrets = [_][]const u8{&csprng_state};
    _ = try CreateProbe.run("Session.create", createSession, .{ gpa, threaded.io(), .{ .config = &cfg } }, &secrets, .{});
}
