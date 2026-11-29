// SPDX-License-Identifier: MIT

//! The connection startup state machine, sans I/O: from the StartupMessage
//! to the first ReadyForQuery. The caller moves bytes; this machine decides.
//!
//!     var s = Startup.init(gpa, options);
//!     defer s.deinit();
//!     try s.begin(writer);            // the StartupMessage; flush it
//!     while (true) {                  // for each decoded backend message:
//!         switch (try s.handle(msg, writer)) {
//!             .more => {},            // flush `writer` if it holds a reply, read on
//!             .notice => |fields| {}, // borrowed until the next read
//!             .ready => break,
//!         }
//!     }
//!
//! It accepts only the messages the protocol allows in each state, so a server
//! cannot skip authentication, send NegotiateProtocolVersion after it, send a
//! 3.2-sized cancel key on a 3.0 connection or announce a second key. Before a
//! password leaves, the method must be one the caller allows. Behaviour follows
//! libpq: protocol 3.0 requested by default, downgraded on
//! NegotiateProtocolVersion within `min_protocol`.

const std = @import("std");
const wire = @import("wire.zig");

const Writer = std.Io.Writer;

/// Authentication methods, as libpq's `require_auth` names them.
pub const Method = enum { password, md5, scram_sha_256, gss, sspi, none };

/// Which methods the caller accepts. `none` is the server letting the client
/// in without any challenge (trust); disallowing it, as libpq's
/// `require_auth` does, refuses a server that skips authentication.
pub const Methods = std.EnumSet(Method);

pub const Options = struct {
    /// The startup parameters. Must name `user` (the protocol requires it).
    params: []const wire.StartupParam,
    /// The version requested; libpq requests 3.0 unless told otherwise.
    max_protocol: wire.ProtocolVersion = .v3_0,
    /// The lowest version accepted if the server negotiates down.
    min_protocol: wire.ProtocolVersion = .v3_0,
    /// Sent only if the server asks for it, by an allowed method.
    password: ?[]const u8 = null,
    allowed: Methods = .full,
};

pub const Event = union(enum) {
    /// Read the next message. If `handle` wrote a reply, flush it first.
    more,
    /// A NoticeResponse; the fields borrow from the message just handled.
    notice: wire.Fields,
    /// The first ReadyForQuery: the connection is up.
    ready,
};

pub const Error = wire.EncodeError || std.mem.Allocator.Error || error{
    /// A message the protocol does not allow in this state.
    ProtocolViolation,
    /// The server answered with ErrorResponse; see `serverError`.
    ServerError,
    /// The server supports no version within `min_protocol..max_protocol`.
    ProtocolVersionUnsupported,
    /// The server asked for a method the caller does not allow.
    AuthMethodNotAllowed,
    /// The server asked for a method this module does not implement (yet).
    AuthMethodUnsupported,
    /// The server asked for a password and none was given.
    PasswordRequired,
};

const State = enum { idle, awaiting_auth, authenticating, after_auth, ready, failed };

/// The parts of a startup ErrorResponse a caller reports, copied.
pub const ServerError = struct {
    severity: []u8,
    code: []u8,
    message: []u8,
    detail: ?[]u8,
    hint: ?[]u8,
};

pub const Startup = struct {
    gpa: std.mem.Allocator,
    options: Options,
    state: State = .idle,
    /// The version in effect: the requested one until the server negotiates down.
    protocol: wire.ProtocolVersion,
    negotiated: bool = false,
    /// The method the server challenged with, `none` if it let us in directly.
    method: ?Method = null,
    used_password: bool = false,
    backend_pid: ?i32 = null,
    cancel_key_buf: [wire.max_cancel_key_len]u8 = undefined,
    cancel_key_len: usize = 0,
    transaction_status: wire.TransactionStatus = .idle,
    /// ParameterStatus values, owned.
    parameters: std.StringArrayHashMapUnmanaged([]u8) = .empty,
    server_error: ?ServerError = null,

    pub fn init(gpa: std.mem.Allocator, options: Options) Startup {
        return .{ .gpa = gpa, .options = options, .protocol = options.max_protocol };
    }

    pub fn deinit(s: *Startup) void {
        var it = s.parameters.iterator();
        while (it.next()) |e| {
            s.gpa.free(e.key_ptr.*);
            s.gpa.free(e.value_ptr.*);
        }
        s.parameters.deinit(s.gpa);
        if (s.server_error) |e| freeServerError(s.gpa, e);
        std.crypto.secureZero(u8, &s.cancel_key_buf);
        s.* = undefined;
    }

    /// Writes the StartupMessage.
    pub fn begin(s: *Startup, w: *Writer) Error!void {
        std.debug.assert(s.state == .idle);
        if (@backingInt(s.options.min_protocol) > @backingInt(s.options.max_protocol)) return error.InvalidArgument;
        try wire.writeStartup(w, s.options.max_protocol, s.options.params);
        s.state = .awaiting_auth;
    }

    pub fn cancelKey(s: *const Startup) []const u8 {
        return s.cancel_key_buf[0..s.cancel_key_len];
    }

    /// A ParameterStatus value the server reported, e.g. "server_version".
    pub fn parameter(s: *const Startup, name: []const u8) ?[]const u8 {
        return s.parameters.get(name);
    }

    pub fn serverError(s: *const Startup) ?ServerError {
        return s.server_error;
    }

    /// Handles one backend message. Anything the protocol does not allow
    /// here is `ProtocolViolation`, and the machine stays failed.
    pub fn handle(s: *Startup, msg: wire.Backend, w: *Writer) Error!Event {
        const ev = s.step(msg, w) catch |e| {
            s.state = .failed;
            return e;
        };
        return ev;
    }

    fn step(s: *Startup, msg: wire.Backend, w: *Writer) Error!Event {
        switch (msg) {
            .notice_response => |f| return switch (s.state) {
                .awaiting_auth, .authenticating, .after_auth => .{ .notice = f },
                else => error.ProtocolViolation,
            },
            .error_response => |f| {
                if (s.state == .idle or s.state == .ready or s.state == .failed) return error.ProtocolViolation;
                try s.keepError(f);
                return error.ServerError;
            },
            else => {},
        }
        switch (s.state) {
            .awaiting_auth => switch (msg) {
                .negotiate_protocol_version => |n| {
                    try s.negotiate(n.newest_version, n.unrecognized);
                    return .more;
                },
                .authentication => |a| return s.authenticate(a, w),
                else => return error.ProtocolViolation,
            },
            .authenticating => switch (msg) {
                .authentication => |a| switch (a) {
                    .ok => {
                        s.state = .after_auth;
                        return .more;
                    },
                    // A second challenge after the first answer: not a
                    // sequence any method this module speaks uses.
                    else => return error.ProtocolViolation,
                },
                else => return error.ProtocolViolation,
            },
            .after_auth => switch (msg) {
                .parameter_status => |p| {
                    try s.keepParameter(p.name, p.value);
                    return .more;
                },
                .backend_key_data => |k| {
                    if (s.backend_pid != null) return error.ProtocolViolation;
                    // Before 3.2 the key is exactly 4 bytes.
                    if (s.protocol == .v3_0 and k.key.len != wire.min_cancel_key_len) return error.ProtocolViolation;
                    s.backend_pid = k.pid;
                    @memcpy(s.cancel_key_buf[0..k.key.len], k.key);
                    s.cancel_key_len = k.key.len;
                    return .more;
                },
                .ready_for_query => |t| {
                    s.transaction_status = t;
                    s.state = .ready;
                    return .ready;
                },
                else => return error.ProtocolViolation,
            },
            .idle, .ready, .failed => return error.ProtocolViolation,
        }
    }

    fn negotiate(s: *Startup, newest: u32, unrecognized: wire.CStringList) Error!void {
        if (s.negotiated) return error.ProtocolViolation;
        s.negotiated = true;
        const requested = @backingInt(s.protocol);
        // Same major, not above what we asked for.
        if (newest >> 16 != requested >> 16 or newest > requested) return error.ProtocolViolation;
        if (newest < @backingInt(s.options.min_protocol)) return error.ProtocolVersionUnsupported;
        s.protocol = std.enums.fromInt(wire.ProtocolVersion, newest) orelse return error.ProtocolVersionUnsupported;
        // The server may only name `_pq_.` options we actually sent.
        var it = unrecognized.iterator();
        while (it.next()) |name| {
            var sent = false;
            for (s.options.params) |p| sent = sent or (std.mem.startsWith(u8, p.name, "_pq_.") and std.mem.eql(u8, p.name, name));
            if (!sent) return error.ProtocolViolation;
        }
    }

    fn authenticate(s: *Startup, a: wire.Authentication, w: *Writer) Error!Event {
        switch (a) {
            .ok => {
                if (!s.options.allowed.contains(.none)) return error.AuthMethodNotAllowed;
                s.method = .none;
                s.state = .after_auth;
                return .more;
            },
            .cleartext_password => {
                const pw = try s.passwordFor(.password);
                try wire.writePassword(w, pw);
                s.used_password = true;
            },
            .md5_password => |salt| {
                const pw = try s.passwordFor(.md5);
                var reply: [35]u8 = undefined;
                defer std.crypto.secureZero(u8, &reply);
                md5Response(&reply, pw, s.user() orelse return error.InvalidArgument, salt);
                try wire.writePassword(w, &reply);
                s.used_password = true;
            },
            .sasl => |mechs| {
                var it = mechs.iterator();
                var scram = false;
                while (it.next()) |m| scram = scram or std.mem.eql(u8, m, "SCRAM-SHA-256");
                if (!scram) return error.AuthMethodUnsupported;
                if (!s.options.allowed.contains(.scram_sha_256)) return error.AuthMethodNotAllowed;
                // SCRAM-SHA-256 is the next piece of this module (SPEC.md, Backlog).
                return error.AuthMethodUnsupported;
            },
            .gss, .sspi => {
                if (!s.options.allowed.contains(if (a == .gss) .gss else .sspi)) return error.AuthMethodNotAllowed;
                // Through a caller-supplied provider (SPEC.md, Backlog).
                return error.AuthMethodUnsupported;
            },
            .kerberos_v5 => return error.AuthMethodUnsupported,
            // Continuations without a started exchange.
            .gss_continue, .sasl_continue, .sasl_final => return error.ProtocolViolation,
        }
        s.state = .authenticating;
        return .more;
    }

    fn passwordFor(s: *Startup, method: Method) Error![]const u8 {
        if (!s.options.allowed.contains(method)) return error.AuthMethodNotAllowed;
        s.method = method;
        return s.options.password orelse error.PasswordRequired;
    }

    /// The `user` startup parameter; begin() refuses a packet without one.
    fn user(s: *const Startup) ?[]const u8 {
        for (s.options.params) |p| if (std.mem.eql(u8, p.name, "user")) return p.value;
        return null;
    }

    fn keepParameter(s: *Startup, name: []const u8, value: []const u8) Error!void {
        const v = try s.gpa.dupe(u8, value);
        errdefer s.gpa.free(v);
        const gop = try s.parameters.getOrPut(s.gpa, name);
        if (gop.found_existing) {
            s.gpa.free(gop.value_ptr.*);
        } else {
            gop.key_ptr.* = s.gpa.dupe(u8, name) catch |e| {
                _ = s.parameters.pop();
                return e;
            };
        }
        gop.value_ptr.* = v;
    }

    fn keepError(s: *Startup, f: wire.Fields) Error!void {
        const gpa = s.gpa;
        const sev = try gpa.dupe(u8, f.get('V') orelse f.get('S') orelse "");
        errdefer gpa.free(sev);
        const code = try gpa.dupe(u8, f.get('C') orelse "");
        errdefer gpa.free(code);
        const message = try gpa.dupe(u8, f.get('M') orelse "");
        errdefer gpa.free(message);
        const detail = if (f.get('D')) |d| try gpa.dupe(u8, d) else null;
        errdefer if (detail) |d| gpa.free(d);
        const hint = if (f.get('H')) |h| try gpa.dupe(u8, h) else null;
        if (s.server_error) |old| freeServerError(gpa, old);
        s.server_error = .{ .severity = sev, .code = code, .message = message, .detail = detail, .hint = hint };
    }
};

fn freeServerError(gpa: std.mem.Allocator, e: ServerError) void {
    gpa.free(e.severity);
    gpa.free(e.code);
    gpa.free(e.message);
    if (e.detail) |d| gpa.free(d);
    if (e.hint) |h| gpa.free(h);
}

/// The MD5 password response: "md5" ++ hex(md5(hex(md5(password ++ user)) ++ salt)).
/// (PostgreSQL protocol documentation, AuthenticationMD5Password.)
fn md5Response(out: *[35]u8, password: []const u8, user_name: []const u8, salt: [4]u8) void {
    const Md5 = std.crypto.hash.Md5;
    var inner: [Md5.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &inner);
    var h = Md5.init(.{});
    h.update(password);
    h.update(user_name);
    h.final(&inner);
    var inner_hex: [2 * Md5.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &inner_hex);
    _ = std.fmt.bufPrint(&inner_hex, "{x}", .{&inner}) catch unreachable;
    var outer: [Md5.digest_length]u8 = undefined;
    h = Md5.init(.{});
    h.update(&inner_hex);
    h.update(&salt);
    h.final(&outer);
    out[0..3].* = "md5".*;
    _ = std.fmt.bufPrint(out[3..], "{x}", .{&outer}) catch unreachable;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const frame = @import("frame.zig");

/// Feeds a recorded or hand-built backend byte stream through the machine
/// until it is ready or fails; returns the last event or error.
fn drive(s: *Startup, stream: []const u8, w: *Writer) Error!Event {
    var rest = stream;
    while (rest.len > 0) {
        const n = frame.next(rest, frame.max_payload_len) catch return error.ProtocolViolation;
        const m = switch (n) {
            .need => return error.ProtocolViolation,
            .message => |m| m,
        };
        rest = rest[m.consumed..];
        const msg = wire.decode(m.msg) catch return error.ProtocolViolation;
        const ev = try s.handle(msg, w);
        if (ev == .ready) return ev;
    }
    return .more;
}

fn tmsg(comptime tag: u8, comptime payload: []const u8) []const u8 {
    const out = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        break :blk [_]u8{tag} ++ len ++ payload[0..payload.len].*;
    };
    return &out;
}

const user_params = [_]wire.StartupParam{ .{ .name = "user", .value = "postgres" }, .{ .name = "database", .value = "postgres" } };
const auth_ok = tmsg('R', "\x00\x00\x00\x00");
const key4 = tmsg('K', "\x00\x00\x00\x07abcd");
const key32 = tmsg('K', "\x00\x00\x00\x07" ++ "0123456789abcdef0123456789abcdef");
const ready_idle = tmsg('Z', "I");
const version_param = tmsg('S', "server_version\x0019.0\x00");

test "the recorded PostgreSQL 19.0 startup brings the machine up at 3.2" {
    // The startup half of the recorded session: the same parameters the session sent.
    const params = [_]wire.StartupParam{
        .{ .name = "user", .value = "postgres" },
        .{ .name = "database", .value = "postgres" },
        .{ .name = "application_name", .value = "pg-interop" },
        .{ .name = "_pq_.zig_libs_unknown", .value = "1" },
    };
    var s = Startup.init(testing.allocator, .{ .params = &params, .max_protocol = .v3_2, .allowed = .initOne(.none) });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    const transcript = @embedFile("testdata/session_trust.bin");
    try testing.expectEqual(Event.ready, try drive(&s, transcript, &w));
    try testing.expectEqual(@as(usize, 0), w.buffered().len); // trust: nothing to answer
    try testing.expectEqual(wire.ProtocolVersion.v3_2, s.protocol);
    try testing.expectEqual(Method.none, s.method.?);
    try testing.expect(!s.used_password);
    try testing.expectEqual(@as(usize, 32), s.cancelKey().len);
    try testing.expect(s.backend_pid.? > 0);
    try testing.expect(std.mem.startsWith(u8, s.parameter("server_version").?, "19.0"));
    try testing.expectEqualStrings("pg-interop", s.parameter("application_name").?);
    try testing.expectEqual(wire.TransactionStatus.idle, s.transaction_status);
}

test "cleartext: the password goes out once, then the server's ok completes startup" {
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "secret" });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectEqual(Event.more, try drive(&s, comptime tmsg('R', "\x00\x00\x00\x03"), &w));
    try testing.expectEqualSlices(u8, comptime tmsg('p', "secret\x00"), w.buffered());
    try testing.expect(s.used_password);
    w = .fixed(&buf);
    try testing.expectEqual(Event.ready, try drive(&s, auth_ok ++ version_param ++ key4 ++ ready_idle, &w));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
    try testing.expectEqual(Method.password, s.method.?);
    try testing.expectEqualStrings("abcd", s.cancelKey());
}

test "md5: the response is md5(hex(md5(password ++ user)) ++ salt)" {
    // md5("postgres" ++ "postgres") is the well-known stored hash 3175bce1d3201d16594cebf9d7eb3f9d.
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "postgres" });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    _ = try drive(&s, comptime tmsg('R', "\x00\x00\x00\x05\x01\x02\x03\x04"), &w);
    // Expected outer digest, computed from the stored hash independently of md5Response.
    var outer: [16]u8 = undefined;
    var h = std.crypto.hash.Md5.init(.{});
    h.update("3175bce1d3201d16594cebf9d7eb3f9d");
    h.update("\x01\x02\x03\x04");
    h.final(&outer);
    var want: [35]u8 = undefined;
    _ = try std.fmt.bufPrint(&want, "md5{x}", .{&outer});
    var want_msg: [5 + 36]u8 = undefined;
    @memcpy(want_msg[0..5], "p\x00\x00\x00\x28");
    @memcpy(want_msg[5..40], &want);
    want_msg[40] = 0;
    try testing.expectEqualSlices(u8, &want_msg, w.buffered());
}

test "no password is sent by a method the caller does not allow, or without one given" {
    var buf: [256]u8 = undefined;
    {
        var allowed: Methods = .empty;
        allowed.insert(.scram_sha_256);
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "secret", .allowed = allowed });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectError(error.AuthMethodNotAllowed, drive(&s, comptime tmsg('R', "\x00\x00\x00\x03"), &w));
        try testing.expectEqual(@as(usize, 0), w.buffered().len);
        // A failed machine stays failed, whatever comes next.
        try testing.expectError(error.ProtocolViolation, drive(&s, comptime tmsg('R', "\x00\x00\x00\x05salt"), &w));
    }
    {
        var s = Startup.init(testing.allocator, .{ .params = &user_params });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectError(error.PasswordRequired, drive(&s, comptime tmsg('R', "\x00\x00\x00\x05salt"), &w));
        try testing.expectEqual(@as(usize, 0), w.buffered().len);
    }
}

test "a server that skips authentication is refused when the caller requires a method" {
    var allowed: Methods = .empty;
    allowed.insert(.scram_sha_256);
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x", .allowed = allowed });
    defer s.deinit();
    var buf: [64]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    try testing.expectError(error.AuthMethodNotAllowed, drive(&s, auth_ok, &w));
}

test "protocol negotiation: down to 3.0 within the minimum, refused below it, once, before authentication" {
    var buf: [256]u8 = undefined;
    const npv30 = comptime tmsg('v', "\x00\x03\x00\x00\x00\x00\x00\x00");
    {
        // 3.2 requested, the server offers 3.0: continue at 3.0, where a 32-byte key is a violation.
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .max_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectEqual(Event.ready, try drive(&s, npv30 ++ auth_ok ++ key4 ++ ready_idle, &w));
        try testing.expectEqual(wire.ProtocolVersion.v3_0, s.protocol);
    }
    {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .max_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolViolation, drive(&s, npv30 ++ auth_ok ++ key32, &w));
    }
    {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .max_protocol = .v3_2, .min_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolVersionUnsupported, drive(&s, npv30, &w));
    }
    const bad = [_][]const u8{
        npv30 ++ npv30, // twice
        auth_ok ++ npv30, // after authentication
        comptime tmsg('v', "\x00\x04\x00\x00\x00\x00\x00\x00"), // another major
        comptime tmsg('v', "\x00\x03\x00\x03\x00\x00\x00\x00"), // above what was requested
        comptime tmsg('v', "\x00\x03\x00\x02\x00\x00\x00\x01_pq_.never_sent\x00"), // an option we did not send
    };
    for (bad) |b| {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .max_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolViolation, drive(&s, b, &w));
    }
}

test "messages out of their state are protocol violations" {
    const bad = [_][]const u8{
        version_param, // ParameterStatus before authentication
        ready_idle, // ReadyForQuery before authentication
        auth_ok ++ key4 ++ key4, // a second cancel key
        auth_ok ++ comptime tmsg('D', "\x00\x00"), // a data row during startup
        auth_ok ++ auth_ok, // authentication twice
        comptime tmsg('R', "\x00\x00\x00\x0br=abc"), // SASL continuation without SASL
        comptime (tmsg('R', "\x00\x00\x00\x03") ++ tmsg('R', "\x00\x00\x00\x03")), // a second challenge
    };
    var buf: [256]u8 = undefined;
    for (bad) |b| {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x" });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolViolation, drive(&s, b, &w));
        // And the machine stays failed.
        try testing.expectError(error.ProtocolViolation, s.handle(.{ .ready_for_query = .idle }, &w));
    }
}

test "a startup ErrorResponse is kept for the caller; notices pass through" {
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x" });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    const notice = (try wire.decode(.{ .tag = 'N', .payload = "SNOTICE\x00Mhello\x00\x00" }));
    const ev = try s.handle(notice, &w);
    try testing.expectEqualStrings("hello", ev.notice.get('M').?);
    try testing.expectError(error.ServerError, drive(&s, comptime tmsg('E', "SFATAL\x00VFATAL\x00C28P01\x00Mpassword authentication failed for user \"postgres\"\x00\x00"), &w));
    const e = s.serverError().?;
    try testing.expectEqualStrings("28P01", e.code);
    try testing.expectEqualStrings("FATAL", e.severity);
    try testing.expect(std.mem.indexOf(u8, e.message, "password authentication failed") != null);
    try testing.expectEqual(@as(?[]u8, null), e.detail);
}

test "methods not implemented yet are reported as such, after the policy check" {
    var buf: [256]u8 = undefined;
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x" });
    defer s.deinit();
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectError(error.AuthMethodUnsupported, drive(&s, comptime tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00"), &w));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "allocation failure at any point leaks nothing" {
    const stream = auth_ok ++ version_param ++ comptime tmsg('S', "TimeZone\x00UTC\x00") ++ version_param ++ key4 ++ ready_idle;
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator, bytes: []const u8) !void {
            var s = Startup.init(gpa, .{ .params = &user_params });
            defer s.deinit();
            var buf: [128]u8 = undefined;
            var w: Writer = .fixed(&buf);
            try s.begin(&w);
            _ = try drive(&s, bytes, &w);
        }
    }.run, .{stream});
}

/// Replays a recorded password session (`tools/interop.zig`, user postgres,
/// password "pw-zig-libs") through the machine. Returns what the machine wrote
/// in answer to the first message (the challenge).
fn replayAuth(transcript: []const u8, reply_buf: []u8) !struct { reply: []const u8, s: Startup, notices: usize } {
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "pw-zig-libs" });
    errdefer s.deinit();
    var begin_buf: [128]u8 = undefined;
    var bw: Writer = .fixed(&begin_buf);
    try s.begin(&bw);
    var w: Writer = .fixed(reply_buf);
    var rest = transcript;
    var reply_len: ?usize = null;
    var notices: usize = 0;
    while (true) {
        const m = switch (try frame.next(rest, frame.max_payload_len)) {
            .need => return error.TranscriptTruncated,
            .message => |m| m,
        };
        rest = rest[m.consumed..];
        const ev = try s.handle(try wire.decode(m.msg), &w);
        if (reply_len == null) reply_len = w.buffered().len;
        switch (ev) {
            .ready => break,
            .notice => notices += 1,
            .more => {},
        }
    }
    // Nothing is written after the first answer.
    try testing.expectEqual(reply_len.?, w.buffered().len);
    return .{ .reply = w.buffered(), .s = s, .notices = notices };
}

test "the recorded PostgreSQL 19.0 cleartext-password startup: the server accepted the password message" {
    var buf: [64]u8 = undefined;
    var r = try replayAuth(@embedFile("testdata/session_password.bin"), &buf);
    defer r.s.deinit();
    try testing.expectEqualSlices(u8, tmsg('p', "pw-zig-libs\x00"), r.reply);
    try testing.expectEqual(Method.password, r.s.method.?);
    try testing.expect(r.s.used_password);
    try testing.expectEqual(@as(usize, 4), r.s.cancelKey().len); // protocol 3.0 by default
    try testing.expectEqual(wire.ProtocolVersion.v3_0, r.s.protocol);
}

test "the recorded PostgreSQL 19.0 md5 startup: the server accepted the response computed from its salt" {
    const transcript = @embedFile("testdata/session_md5.bin");
    var buf: [64]u8 = undefined;
    var r = try replayAuth(transcript, &buf);
    defer r.s.deinit();
    try testing.expectEqual(Method.md5, r.s.method.?);
    // The salt the server sent: bytes 9..13 of its first message (tag, length, code 5, salt).
    try testing.expectEqualSlices(u8, "R\x00\x00\x00\x0c\x00\x00\x00\x05", transcript[0..9]);
    const salt = transcript[9..13];
    // md5(password ++ user), then md5(hex of that ++ salt), computed here independently.
    var inner: [16]u8 = undefined;
    var h = std.crypto.hash.Md5.init(.{});
    h.update("pw-zig-libs");
    h.update("postgres");
    h.final(&inner);
    var inner_hex: [32]u8 = undefined;
    _ = try std.fmt.bufPrint(&inner_hex, "{x}", .{&inner});
    var outer: [16]u8 = undefined;
    h = std.crypto.hash.Md5.init(.{});
    h.update(&inner_hex);
    h.update(salt);
    h.final(&outer);
    var want: [35]u8 = undefined;
    _ = try std.fmt.bufPrint(&want, "md5{x}", .{&outer});
    try testing.expectEqualStrings(&want, r.reply[5 .. r.reply.len - 1]);
    // PostgreSQL 19.0 warns once the md5 login succeeded: MD5 passwords are deprecated.
    try testing.expectEqual(@as(usize, 1), r.notices);
}
