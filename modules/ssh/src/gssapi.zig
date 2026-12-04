// SPDX-License-Identifier: MIT

//! GSS-API for the RFC 4462 §3 `gssapi-with-mic` user authentication,
//! through a mechanism the caller supplies: this module has no Kerberos of
//! its own and links no libgssapi (the same seam as the `pg` module's
//! `gss.Provider`). A consumer brings its binding of MIT krb5, Heimdal or
//! SSPI; Go `x/crypto/ssh` has the same split (`GSSAPIClient` /
//! `GSSAPIServer` interfaces, implemented outside the package).
//!
//! The mechanism offered and accepted is Kerberos V5 (OID 1.2.840.113554.1.2.2),
//! the only one OpenSSH and Go speak. The protocol around it lives in
//! `userauth.zig`: `ClientMethod.gssapi_with_mic` (client) and
//! `AuthConfig.gssapi` (server).

const std = @import("std");
const Allocator = std.mem.Allocator;
const messages = @import("messages.zig");

pub const Error = Allocator.Error || error{
    /// The mechanism failed (no credentials, the KDC refused, a token or a
    /// MIC did not verify); its own diagnostics are the provider's to report.
    GssFailed,
};

/// The DER encoding of the Kerberos V5 mechanism OID, as RFC 4462 §3.2 puts
/// it on the wire (`string mech OID`).
pub const krb5_oid = [_]u8{ 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02 };

/// RFC 4462 message numbers (§3.3–§3.9).
pub const msg_response: u8 = 60;
pub const msg_token: u8 = 61;
pub const msg_exchange_complete: u8 = 63;
pub const msg_error: u8 = 64;
pub const msg_errtok: u8 = 65;
pub const msg_mic: u8 = 66;

/// Context-establishment rounds either side allows before giving up
/// (Kerberos needs one or two).
pub const max_rounds = 16;

/// One step of establishing a context.
pub const Step = struct {
    /// The token for the peer, allocated with the `gpa` passed in (freed by
    /// the caller); empty when there is none to send.
    token: []u8 = &.{},
    /// The context is established (GSS_S_COMPLETE).
    complete: bool,
    /// Server side only: the authenticated initiator's name
    /// (`gss_display_name` of the source, e.g. `alice@EXAMPLE.COM`), valid
    /// until the context's `deinit`. Meaningful once `complete`.
    src_name: []const u8 = "",
};

/// An initiator (client) security context.
pub const ClientContext = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// gss_init_sec_context: the next token, given the server's last one
        /// (null for the first step).
        step: *const fn (ptr: *anyopaque, gpa: Allocator, server_token: ?[]const u8) Error!Step,
        /// gss_get_mic over `message`, allocated with `gpa`.
        get_mic: *const fn (ptr: *anyopaque, gpa: Allocator, message: []const u8) Error![]u8,
        /// gss_delete_sec_context.
        deinit: *const fn (ptr: *anyopaque) void,
    };

    pub fn step(c: ClientContext, gpa: Allocator, server_token: ?[]const u8) Error!Step {
        return c.vtable.step(c.ptr, gpa, server_token);
    }
    pub fn getMic(c: ClientContext, gpa: Allocator, message: []const u8) Error![]u8 {
        return c.vtable.get_mic(c.ptr, gpa, message);
    }
    pub fn deinit(c: ClientContext) void {
        c.vtable.deinit(c.ptr);
    }
};

/// The client's GSS-API (`ClientMethod.gssapi_with_mic`; Go
/// `GSSAPIWithMICAuthMethod(client, target)`).
pub const Client = struct {
    ctx: ?*anyopaque = null,
    /// The host-based service name of the server, `host@<target>`
    /// (GSS_C_NT_HOSTBASED_SERVICE; OpenSSH and Go build it the same way).
    target: []const u8,
    /// Delegate the client's credentials (OpenSSH `GSSAPIDelegateCredentials`).
    delegate: bool = false,
    /// A new context towards `service_host` (`host@<target>`).
    start: *const fn (ctx: ?*anyopaque, gpa: Allocator, service_host: []const u8, delegate: bool) Error!ClientContext,
};

/// An acceptor (server) security context.
pub const ServerContext = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// gss_accept_sec_context on the client's token.
        accept: *const fn (ptr: *anyopaque, gpa: Allocator, client_token: []const u8) Error!Step,
        /// gss_verify_mic: `mic` over `message`, `GssFailed` if it does not verify.
        verify_mic: *const fn (ptr: *anyopaque, message: []const u8, mic: []const u8) Error!void,
        /// gss_delete_sec_context.
        deinit: *const fn (ptr: *anyopaque) void,
    };

    pub fn accept(c: ServerContext, gpa: Allocator, client_token: []const u8) Error!Step {
        return c.vtable.accept(c.ptr, gpa, client_token);
    }
    pub fn verifyMic(c: ServerContext, message: []const u8, mic: []const u8) Error!void {
        return c.vtable.verify_mic(c.ptr, message, mic);
    }
    pub fn deinit(c: ServerContext) void {
        c.vtable.deinit(c.ptr);
    }
};

/// `host@<target>` into `buf`.
pub fn serviceHost(buf: []u8, target: []const u8) error{NoSpaceLeft}![]const u8 {
    return std.fmt.bufPrint(buf, "host@{s}", .{target});
}

/// RFC 4462 §3.5: the data the MIC covers, `string session_id || byte
/// SSH_MSG_USERAUTH_REQUEST || string user || string service || string
/// "gssapi-with-mic"`, into `w`.
pub fn writeMicField(w: *std.Io.Writer, session_id: []const u8, user: []const u8, service: []const u8) std.Io.Writer.Error!void {
    try messages.writeString(w, session_id);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_USERAUTH_REQUEST));
    try messages.writeString(w, user);
    try messages.writeString(w, service);
    try messages.writeString(w, "gssapi-with-mic");
}

test "writeMicField: RFC 4462 §3.5 layout" {
    var buf: [128]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try writeMicField(&w, "SID", "alice", "ssh-connection");
    const want = "\x00\x00\x00\x03SID\x32\x00\x00\x00\x05alice\x00\x00\x00\x0essh-connection\x00\x00\x00\x0fgssapi-with-mic";
    try std.testing.expectEqualSlices(u8, want, w.buffered());
}

test "serviceHost: host@target, bounded" {
    var buf: [32]u8 = undefined;
    try std.testing.expectEqualStrings("host@srv.example.com", try serviceHost(&buf, "srv.example.com"));
    var tiny: [5]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, serviceHost(&tiny, "x"));
}

test "krb5_oid: DER of 1.2.840.113554.1.2.2" {
    try std.testing.expectEqual(@as(u8, 0x06), krb5_oid[0]);
    try std.testing.expectEqual(@as(usize, krb5_oid.len - 2), krb5_oid[1]);
}

// ── tests: our client against our server through a mock mechanism ───────────

const testing = std.testing;
const transport = @import("transport.zig");
const userauth = @import("userauth.zig");
const server_mod = @import("server.zig");

/// A two-message mock mechanism: the client sends "c1", the server answers
/// "s1" and is complete, the client takes "s1" and is complete. MIC =
/// SHA-256("mock-mic" || message), as `tools/interop.zig` and its Go peer use.
const Mock = struct {
    pub fn mic(out: *[32]u8, message: []const u8) void {
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        h.update("mock-mic");
        h.update(message);
        h.final(out);
    }

    pub const ClientState = struct {
        steps: u8 = 0,
        bad_mic: bool = false,
        saw_target: [64]u8 = undefined,
        saw_target_len: usize = 0,

        const vtable: ClientContext.VTable = .{ .step = step, .get_mic = getMic, .deinit = deinitFn };

        fn step(p: *anyopaque, gpa: Allocator, server_token: ?[]const u8) Error!Step {
            const self: *ClientState = @ptrCast(@alignCast(p));
            self.steps += 1;
            if (server_token == null) return .{ .token = try gpa.dupe(u8, "c1"), .complete = false };
            if (std.mem.eql(u8, server_token.?, "s1")) return .{ .complete = true };
            return error.GssFailed;
        }
        fn getMic(p: *anyopaque, gpa: Allocator, message: []const u8) Error![]u8 {
            const self: *ClientState = @ptrCast(@alignCast(p));
            const out = try gpa.alloc(u8, 32);
            mic(out[0..32], message);
            if (self.bad_mic) out[0] ^= 1;
            return out;
        }
        fn deinitFn(_: *anyopaque) void {}

        fn start(ctx: ?*anyopaque, _: Allocator, service_host: []const u8, _: bool) Error!ClientContext {
            const self: *ClientState = @ptrCast(@alignCast(ctx.?));
            self.saw_target_len = @min(service_host.len, self.saw_target.len);
            @memcpy(self.saw_target[0..self.saw_target_len], service_host[0..self.saw_target_len]);
            return .{ .ptr = self, .vtable = &vtable };
        }

        pub fn client(self: *ClientState, target: []const u8) Client {
            return .{ .ctx = self, .target = target, .start = start };
        }
    };

    pub const ServerState = struct {
        const vtable: ServerContext.VTable = .{ .accept = accept, .verify_mic = verifyMic, .deinit = deinitFn };
        fn accept(_: *anyopaque, gpa: Allocator, token: []const u8) Error!Step {
            if (!std.mem.eql(u8, token, "c1")) return error.GssFailed;
            return .{ .token = try gpa.dupe(u8, "s1"), .complete = true, .src_name = "alice@EXAMPLE.COM" };
        }
        fn verifyMic(_: *anyopaque, message: []const u8, m: []const u8) Error!void {
            var want: [32]u8 = undefined;
            mic(&want, message);
            if (!std.mem.eql(u8, &want, m)) return error.GssFailed;
        }
        fn deinitFn(_: *anyopaque) void {}

        fn start(ctx: ?*anyopaque, _: Allocator) Error!ServerContext {
            return .{ .ptr = ctx.?, .vtable = &vtable };
        }
        fn allow(_: ?*anyopaque, req: *const userauth.AuthRequest, src_name: []const u8) userauth.Decision {
            return if (std.mem.eql(u8, src_name, "alice@EXAMPLE.COM") and std.mem.eql(u8, req.user, "alice")) .accepted else .reject;
        }

        pub fn config(self: *ServerState) userauth.GssapiServer {
            return .{ .ctx = self, .start = start, .allow_login = allow };
        }
    };
};

const LoopCase = struct {
    user: []const u8 = "alice",
    client_gss: bool = true,
    bad_mic: bool = false,
    server_gss: bool = true,
};

const LoopOut = struct {
    client_err: ?anyerror = null,
    server_err: ?anyerror = null,
    method: ?userauth.AuthMethod = null,
    failure: userauth.AuthFailure = .no_acceptable_method,
    saw_target: []const u8 = "",
    state: Mock.ClientState = .{},
};

const LoopPeer = struct {
    port: u16,
    case: LoopCase,
    out: *LoopOut,

    fn run(self: *LoopPeer) void {
        self.body() catch |e| {
            self.out.client_err = e;
        };
    }

    fn body(self: *LoopPeer) !void {
        const gpa = testing.allocator;
        var threaded = std.Io.Threaded.init(gpa, .{});
        defer threaded.deinit();
        const io = threaded.io();
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", self.port);
        const stream = try addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var rbuf: [32 * 1024]u8 = undefined;
        var wbuf: [32 * 1024]u8 = undefined;
        var sr = stream.reader(io, &rbuf);
        var sw = stream.writer(io, &wbuf);
        var t = try transport.connect(&sr.interface, &sw.interface, gpa, .{ .verifier = .{ .verifyFn = struct {
            fn f(_: *anyopaque, _: transport.HostKeyInfo) transport.HostKeyVerdict {
                return .accept;
            }
        }.f } });
        defer t.deinit();
        self.out.state.bad_mic = self.case.bad_mic;
        const gss: userauth.ClientMethod = .{ .gssapi_with_mic = self.out.state.client("srv.example.com") };
        const pw: userauth.ClientMethod = .{ .password = "pw" };
        const methods: []const userauth.ClientMethod = if (self.case.client_gss) &.{gss} else &.{pw};
        try userauth.authenticateWith(&t, gpa, self.case.user, methods, .{});
        try t.sendDisconnect(@fromBackingInt(@intCast(11)), "done");
    }
};

fn gssLoop(case: LoopCase, out: *LoopOut) !void {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var port: u16 = 0;
    var listener = for (0..32) |_| {
        var pb: [2]u8 = undefined;
        io.random(&pb);
        port = 20000 + (std.mem.readInt(u16, &pb, .big) % 20000);
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
        if (addr.listen(io, .{ .reuse_address = true })) |l| break l else |_| {}
    } else return error.SkipZigTest;
    defer listener.deinit(io);

    var peer: LoopPeer = .{ .port = port, .case = case, .out = out };
    const th = try std.Thread.spawn(.{}, LoopPeer.run, .{&peer});
    defer th.join();
    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if ((std.posix.poll(&fds, 30_000) catch 0) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    defer stream.close(io);
    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);
    const keys = [_]server_mod.HostKey{.{ .ed25519 = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x35)) catch unreachable }};
    var t = try server_mod.accept(&sr.interface, &sw.interface, gpa, .{ .host_keys = &keys });
    defer t.deinit();
    var ss: Mock.ServerState = .{};
    const res = userauth.serveUserauth(&t, gpa, .{
        .password = .{ .checkFn = struct {
            fn f(_: *anyopaque, user: []const u8, p: []const u8) bool {
                return std.mem.eql(u8, user, "alice") and std.mem.eql(u8, p, "pw");
            }
        }.f },
        .gssapi = if (case.server_gss) ss.config() else null,
        .failure = &out.failure,
        .max_attempts = 2,
    }) catch |e| {
        out.server_err = e;
        return;
    };
    out.method = res.method;
}

test "gssapi-with-mic loopback: our client and server through a mock mechanism" {
    var out: LoopOut = .{};
    try gssLoop(.{}, &out);
    if (out.client_err) |e| {
        std.debug.print("client: {t} server: {?t} failure: {t}\n", .{ e, out.server_err, out.failure });
        return e;
    }
    if (out.server_err) |e| return e;
    try testing.expectEqual(userauth.AuthMethod.gssapi_with_mic, out.method.?);
    try testing.expectEqualStrings("host@srv.example.com", out.state.saw_target[0..out.state.saw_target_len]);
    try testing.expectEqual(@as(u8, 2), out.state.steps);
}

test "gssapi-with-mic loopback REJECT: a bad MIC and an unallowed user are refused as gssapi_refused" {
    var out: LoopOut = .{};
    try gssLoop(.{ .bad_mic = true }, &out);
    try testing.expectEqual(@as(?anyerror, error.AuthenticationFailed), out.client_err);
    try testing.expectEqual(userauth.AuthFailure.gssapi_refused, out.failure);
    var out2: LoopOut = .{};
    try gssLoop(.{ .user = "bob" }, &out2);
    try testing.expectEqual(@as(?anyerror, error.AuthenticationFailed), out2.client_err);
    try testing.expectEqual(userauth.AuthFailure.gssapi_refused, out2.failure);
}

test "gssapi-with-mic: a client without the seam ignores the listed method; a server without config never lists it" {
    // The server lists gssapi-with-mic and password; a client with only a
    // password logs in by password and never starts a GSS exchange.
    var out: LoopOut = .{};
    try gssLoop(.{ .client_gss = false }, &out);
    if (out.client_err) |e| return e;
    try testing.expectEqual(userauth.AuthMethod.password, out.method.?);
    try testing.expectEqual(@as(u8, 0), out.state.steps);
    // A server without `AuthConfig.gssapi` refuses the method: the client
    // that only has GSS fails without its mechanism ever being started.
    var out2: LoopOut = .{};
    try gssLoop(.{ .server_gss = false }, &out2);
    try testing.expectEqual(@as(?anyerror, error.AuthenticationFailed), out2.client_err);
    try testing.expectEqual(@as(u8, 0), out2.state.steps);
    try testing.expectEqual(@as(?userauth.AuthMethod, userauth.AuthMethod.fromWire("gssapi-with-mic")), .gssapi_with_mic);
}
