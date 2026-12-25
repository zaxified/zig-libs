// SPDX-License-Identifier: MIT

//! Live interoperability with netopeer2 (libnetconf2), a NETCONF server of
//! another implementation, over TLS, SSH and Call Home. Skips unless
//! `tools/netopeer2_interop.py` set the variables; it starts the server, makes
//! the keys (in `NETCONF_PEER_DIR`) and runs the tests.

const std = @import("std");
const deadline = @import("deadline");
const ssh = @import("ssh");
const testkit = @import("testkit");
const tlsclient = @import("tlsclient");

const callhome = @import("callhome.zig");
const capabilities = @import("capabilities.zig");
const framing = @import("framing.zig");
const client_mod = @import("client.zig");
const reply_mod = @import("reply.zig");
const TlsTransport = @import("tls.zig").TlsTransport;
const Host = @import("tls_test.zig").Host;

const testing = std.testing;
const net = std.Io.net;
const Tls = tlsclient.Client;
const Client = client_mod.Client;

fn env(name: []const u8) ?[]const u8 {
    return std.process.Environ.getPosix(testing.environ, name);
}

fn envPort(name: []const u8) !u16 {
    const value = env(name) orelse return testkit.skip("set {s} (tools/netopeer2_interop.py)", .{name});
    return std.fmt.parseInt(u16, value, 10);
}

const nacm = "urn:ietf:params:xml:ns:yang:ietf-netconf-acm";
const nacm_filter = "<nacm xmlns=\"" ++ nacm ++ "\"/>";

/// What a manager does in a session, against ietf-netconf-acm (writable in the
/// image). The group it adds is removed again.
fn exercise(c: *Client, want: framing.Dialect) !void {
    try c.hello();
    try testing.expectEqual(want, c.dialect());
    try testing.expect(c.sessionId() != null);

    {
        var r = try c.get(.{ .subtree = "<netconf-state xmlns=\"urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring\"><capabilities/></netconf-state>" });
        defer r.deinit();
        try testing.expect(std.mem.find(u8, try r.expectData(), "urn:ietf:params:netconf:base:1.1") != null);
    }
    {
        var r = try c.lock(.running);
        defer r.deinit();
        try r.expectOk();
    }
    // Locked already, by us: netopeer2 refuses with operation-failed (RFC 6241
    // §7.5 asks for lock-denied, which it sends for another session's lock).
    {
        var r = try c.lock(.running);
        defer r.deinit();
        try testing.expectError(error.RpcError, r.expectOk());
        const e = r.firstError().?;
        std.debug.print("netopeer2 second lock: tag={s} message={?s}\n", .{ e.tag_text, e.message });
        try testing.expectEqual(reply_mod.ErrorTag.operation_failed, e.tag);
    }
    {
        var r = try c.editConfig(.{ .target = .running, .payload = .{
            .config = "<nacm xmlns=\"" ++ nacm ++ "\"><groups><group><name>zigtest</name><user-name>zig</user-name></group></groups></nacm>",
        } });
        defer r.deinit();
        try r.expectOk();
    }
    {
        var r = try c.getConfig(.running, .{ .subtree = nacm_filter });
        defer r.deinit();
        try testing.expect(std.mem.find(u8, try r.expectData(), "zigtest") != null);
    }
    // A value the model refuses: a decoded <rpc-error>, the session goes on.
    {
        var r = try c.editConfig(.{ .target = .running, .payload = .{
            .config = "<nacm xmlns=\"" ++ nacm ++ "\"><enable-nacm>banana</enable-nacm></nacm>",
        } });
        defer r.deinit();
        try testing.expectError(error.RpcError, r.expectOk());
        const e = r.firstError().?;
        std.debug.print("netopeer2 refused edit: tag={s} type={s} message={?s} path={?s}\n", .{ e.tag_text, e.type_text, e.message, e.path });
        try testing.expectEqual(@as(?reply_mod.ErrorSeverity, .err), e.severity);
        try testing.expect(e.tag != .unknown);
        try testing.expect(e.message != null);
    }
    {
        var r = try c.unlock(.running);
        defer r.deinit();
        try r.expectOk();
    }
    // netconf-config-change (RFC 6470) on the default stream.
    {
        var r = try c.createSubscription(.{});
        defer r.deinit();
        try r.expectOk();
    }
    {
        var r = try c.editConfig(.{ .target = .running, .payload = .{
            .config = "<nacm xmlns=\"" ++ nacm ++ "\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><groups><group nc:operation=\"delete\"><name>zigtest</name></group></groups></nacm>",
        } });
        defer r.deinit();
        try r.expectOk();
    }
    {
        var n = try c.awaitNotification();
        defer n.deinit();
        try testing.expect(n.event_time.len != 0);
        const event = n.event orelse return error.NoEvent;
        std.debug.print("netopeer2 notification: {s}\n", .{event[0..@min(event.len, 80)]});
        try testing.expect(std.mem.find(u8, event, "netconf-config-change") != null);
    }
    try c.closeSession();
}

fn readFile(dir: []const u8, name: []const u8) ![]u8 {
    var path_buf: [512]u8 = undefined;
    const path = try std.mem.print(&path_buf, "{s}/{s}", .{ dir, name });
    return std.Io.Dir.cwd().readFileAlloc(testing.io, path, testing.allocator, .limited(64 * 1024));
}

/// Our TLS side with the certificates the script made.
fn peerHost() !*Host {
    const dir = env("NETCONF_PEER_DIR") orelse return testkit.skip("set NETCONF_PEER_DIR (tools/netopeer2_interop.py)", .{});
    const cert = try readFile(dir, "client.crt");
    defer testing.allocator.free(cert);
    const key = try readFile(dir, "client.key");
    defer testing.allocator.free(key);
    const ca = try readFile(dir, "ca.crt");
    defer testing.allocator.free(ca);
    const ca_key = try readFile(dir, "ca.key");
    defer testing.allocator.free(ca_key);
    return Host.createFrom(cert, key, ca, ca_key);
}

fn session(h: *Host, advertise: []const []const u8, want: framing.Dialect) !void {
    var adapter: TlsTransport(Tls) = .init(&h.tls, &h.sw.interface);
    var c = try Client.init(testing.allocator, adapter.transport(), .{ .capabilities = advertise });
    defer c.deinit();
    try exercise(&c, want);
    try adapter.close();
}

fn bounded(comptime func: anytype, args: std.meta.ArgsTuple(@TypeOf(func))) !void {
    try deadline.run(testing.io, deadline.fromMillis(testing.io, 30_000), func, args);
}

fn direct(h: *Host, stream: net.Stream, advertise: []const []const u8, want: framing.Dialect) !void {
    try open(h, stream);
    try session(h, advertise, want);
}

fn runDirect(advertise: []const []const u8, want: framing.Dialect) !void {
    const port = try envPort("NETCONF_PEER_TLS_PORT");
    const h = try peerHost();
    defer h.destroy();
    const to: net.IpAddress = try .parse("127.0.0.1", port);
    var stream = try to.connect(testing.io, .{ .mode = .stream });
    defer stream.close(testing.io);
    try bounded(direct, .{ h, stream, advertise, want });
}

test "live interop: netopeer2 over TLS, chunked framing" {
    try runDirect(&capabilities.default_client_capabilities, .chunked);
}

test "live interop: netopeer2 over TLS, end-of-message framing" {
    try runDirect(&.{capabilities.cap_base_1_0}, .end_of_message);
}

fn open(h: *Host, stream: net.Stream) !void {
    h.open(stream);
    var entropy: [Tls.Options.entropy_len]u8 = undefined;
    var opts = try h.options(true, &entropy);
    opts.host = .{ .explicit = "device1.example" };
    try Tls.initInto(&h.tls, &h.sr.interface, &h.sw.interface, opts);
}

fn contend(first: *Host, second: *Host) !void {
    var a1: TlsTransport(Tls) = .init(&first.tls, &first.sw.interface);
    var c1 = try Client.init(testing.allocator, a1.transport(), .{});
    defer c1.deinit();
    try c1.hello();
    var a2: TlsTransport(Tls) = .init(&second.tls, &second.sw.interface);
    var c2 = try Client.init(testing.allocator, a2.transport(), .{});
    defer c2.deinit();
    try c2.hello();
    {
        var r = try c1.lock(.running);
        defer r.deinit();
        try r.expectOk();
    }
    {
        var r = try c2.lock(.running);
        defer r.deinit();
        try testing.expectError(error.RpcError, r.expectOk());
        const e = r.firstError().?;
        try testing.expectEqual(reply_mod.ErrorTag.lock_denied, e.tag);
        try testing.expectEqual(c1.sessionId(), e.info_session_id);
    }
    try c1.closeSession();
    try a1.close();
    try c2.closeSession();
    try a2.close();
}

test "live interop: netopeer2 names the session that holds a lock" {
    const port = try envPort("NETCONF_PEER_TLS_PORT");
    const to: net.IpAddress = try .parse("127.0.0.1", port);
    const first = try peerHost();
    defer first.destroy();
    const second = try peerHost();
    defer second.destroy();
    var s1 = try to.connect(testing.io, .{ .mode = .stream });
    defer s1.close(testing.io);
    var s2 = try to.connect(testing.io, .{ .mode = .stream });
    defer s2.close(testing.io);
    try bounded(open, .{ first, s1 });
    try bounded(open, .{ second, s2 });
    try bounded(contend, .{ first, second });
}

fn calledOverTls(h: *Host, listener: *callhome.Listener) !void {
    var incoming = try listener.accept(testing.io);
    defer incoming.close(testing.io);
    const devices = [_]callhome.Device{.{ .id = "netopeer2", .proof = .{ .name = "device1.example" } }};
    _ = try incoming.run(testing.io, 20_000, Host.callHome, .{ h, incoming.stream, true, &devices });
    incoming.established();
    try session(h, &capabilities.default_client_capabilities, .chunked);
}

test "live interop: netopeer2 calls home over TLS" {
    const port = try envPort("NETCONF_PEER_TLS_CALLHOME_PORT");
    const h = try peerHost();
    defer h.destroy();
    var listener = try callhome.Listener.init(testing.io, try .parse("127.0.0.1", port), .{});
    defer listener.deinit(testing.io);
    try bounded(calledOverTls, .{ h, &listener });
}

fn calledOverSsh(listener: *callhome.Listener, pin: *callhome.HostKeyPin, password: []const u8) !void {
    const gpa = testing.allocator;
    var incoming = try listener.accept(testing.io);
    defer incoming.close(testing.io);
    var in: [64 * 1024]u8 = undefined;
    var out: [64 * 1024]u8 = undefined;
    var sr = incoming.stream.reader(testing.io, &in);
    var sw = incoming.stream.writer(testing.io, &out);
    var t = try ssh.transport.connect(&sr.interface, &sw.interface, gpa, .{ .verifier = pin.verifier() });
    defer t.deinit();
    incoming.established();
    var scratch: [4096]u8 = undefined;
    try t.requestService("ssh-userauth", &scratch);
    try ssh.userauth.authenticatePassword(&t, gpa, "root", password, .{});
    var channel = try ssh.openSession(&t, gpa, .{});
    defer channel.deinit();
    try channel.subsystem("netconf");
    var adapter: client_mod.SshTransport = .init(&channel);
    var c = try Client.init(gpa, adapter.transport(), .{});
    defer c.deinit();
    try exercise(&c, .chunked);
}

test "live interop: netopeer2 calls home over SSH, pinned host key" {
    const port = try envPort("NETCONF_PEER_SSH_CALLHOME_PORT");
    const password = env("NETCONF_TEST_PASSWORD") orelse return testkit.skip("set NETCONF_TEST_PASSWORD", .{});
    const hex = env("NETCONF_PEER_SSH_FINGERPRINT") orelse return testkit.skip("set NETCONF_PEER_SSH_FINGERPRINT", .{});
    var fp: callhome.Fingerprint = undefined;
    _ = try std.fmt.hexToBytes(&fp, hex);
    const devices = [_]callhome.Device{.{ .id = "netopeer2", .proof = .{ .host_key = fp } }};
    var pin: callhome.HostKeyPin = try .init(&devices);
    var listener = try callhome.Listener.init(testing.io, try .parse("127.0.0.1", port), .{});
    defer listener.deinit(testing.io);
    try bounded(calledOverSsh, .{ &listener, &pin, password });
}
