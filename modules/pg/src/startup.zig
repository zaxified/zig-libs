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
const builtin = @import("builtin");
const wire = @import("wire.zig");
const burn = @import("burn.zig");
const scram = @import("scram.zig");
const gss = @import("gss.zig");
const oauth = @import("oauth.zig");

const Writer = std.Io.Writer;

/// Authentication methods, as libpq's `require_auth` names them.
pub const Method = enum { password, md5, scram_sha_256, oauth, gss, sspi, none };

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
    /// libpq's `channel_binding`: with TLS, SCRAM-SHA-256-PLUS when the
    /// server offers it (`prefer`), or only that (`require`: every other
    /// method, and an AuthenticationOk without a bound exchange, is refused).
    channel_binding: enum { disable, prefer, require } = .prefer,
    /// The connection runs over TLS.
    ssl_in_use: bool = false,
    /// `scram.tlsServerEndPoint` of the server's certificate, null when it
    /// cannot be computed (choosing -PLUS then fails, as in libpq).
    channel_binding_data: ?[]const u8 = null,
    /// Where the SCRAM client nonce comes from (`std.Io.randomSecure`).
    /// Required only when the server asks for SCRAM.
    io: ?std.Io = null,
    scram_limits: scram.Limits = .{},
    /// libpq's `scram_client_key` / `scram_server_key` (SCRAM pass-through,
    /// what postgres_fdw forwards): each replaces the key the password
    /// would give; with both, no password is needed.
    scram_client_key: ?*const [32]u8 = null,
    scram_server_key: ?*const [32]u8 = null,
    /// OAuth's state across a connect's attempts; null: a server asking for
    /// OAUTHBEARER is refused (`OAuthNotConfigured`).
    oauth: ?*oauth.Session = null,
    /// Kerberos / GSS: the caller's provider (`Config.gss`); null: a server
    /// asking for GSS or SSPI authentication is refused
    /// (`AuthMethodUnsupported`).
    gss: ?gss.Provider = null,
    /// The context's target (`<krbsrvname>@<host>`, delegation).
    gss_target: gss.Target = .{ .service_host = "" },
    /// The connection is GSS-encrypted (`gssencmode`): the server authenticated
    /// the user inside it, so its AuthenticationOk satisfies `gss`, as in libpq.
    gss_enc: bool = false,
    /// Tests only (ignored outside `zig test`): a fixed SCRAM client nonce,
    /// so a recorded session can be replayed.
    test_nonce: ?[]const u8 = null,
};

pub const Event = union(enum) {
    /// Read the next message. If `handle` wrote a reply, flush it first.
    more,
    /// A NoticeResponse; the fields borrow from the message just handled.
    notice: wire.Fields,
    /// The first ReadyForQuery: the connection is up.
    ready,
};

pub const Error = wire.EncodeError || std.mem.Allocator.Error || oauth.Error || gss.Error || error{
    /// The server ended GSS authentication (AuthenticationOk) before the
    /// context was established: the server did not authenticate itself.
    GssIncomplete,
    /// OAuth discovery done and a token in hand: the connection is to be
    /// made again (to the same address) to present it.
    OAuthRetry,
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
    /// `channel_binding = require`, and the authentication offered none.
    ChannelBindingRequired,
    /// SCRAM-SHA-256-PLUS chosen, and the server certificate's hash could
    /// not be computed (`Options.channel_binding_data` null).
    ChannelBindingUnavailable,
    /// SCRAM: the server's signature does not prove it knows the password.
    ServerAuthenticationFailed,
    /// SCRAM: the server asked for more PBKDF2 iterations than allowed.
    ScramIterationsRefused,
    /// SCRAM needs a random nonce and `Options.io` is not set, or it failed.
    RandomUnavailable,
};

/// The most distinct ParameterStatus names kept (libpq has no limit; the
/// server reports about twenty).
pub const max_parameters = 256;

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
    /// AuthenticationOk arrived. An ErrorResponse before it is the server
    /// refusing this attempt (libpq may retry with another encryption
    /// method); one after it ends the connection.
    auth_ok: bool = false,
    backend_pid: ?i32 = null,
    cancel_key_buf: [wire.max_cancel_key_len]u8 = undefined,
    cancel_key_len: usize = 0,
    transaction_status: wire.TransactionStatus = .idle,
    /// ParameterStatus values, owned.
    parameters: std.StringArrayHashMapUnmanaged([]u8) = .empty,
    server_error: ?ServerError = null,
    scram_client: ?scram.Client = null,
    /// The GSS context of a GSS (or SSPI) authentication, and whether it is
    /// established.
    gss_ctx: ?gss.Context = null,
    gss_complete: bool = false,
    oauth_step: enum { none, bearer_sent, discovery_sent, server_error } = .none,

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
        if (s.scram_client) |*c| c.deinit();
        if (s.gss_ctx) |c| c.deinit();
        std.crypto.secureZero(u8, &s.cancel_key_buf);
        s.* = undefined;
    }

    /// Writes the StartupMessage.
    pub fn begin(s: *Startup, w: *Writer) Error!void {
        // Once per machine.
        if (s.state != .idle) return error.InvalidArgument;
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
        const ev = burn.run(burn.step_burn, Error!Event, step, .{ s, msg, w }) catch |e| {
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
                        // OAuth: only after a token was presented.
                        if (s.oauth_step != .none and s.oauth_step != .bearer_sent) return error.ProtocolViolation;
                        // After SCRAM, only a server that proved itself.
                        if (s.scram_client) |*c| if (!c.verified()) return error.ProtocolViolation;
                        // After GSS, only an established context: the
                        // server authenticated too (mutual authentication).
                        if (s.gss_ctx != null and !s.gss_complete) return error.GssIncomplete;
                        if (s.options.channel_binding == .require) {
                            const c = if (s.scram_client) |*c| c else return error.ChannelBindingRequired;
                            if (!c.channelBound()) return error.ChannelBindingRequired;
                        }
                        s.auth_ok = true;
                        s.state = .after_auth;
                        return .more;
                    },
                    .gss_continue => |data| {
                        if (s.gss_ctx == null or s.gss_complete) return error.ProtocolViolation;
                        try s.gssStep(data, w);
                        return .more;
                    },
                    .sasl_continue => |data| {
                        if (s.oauth_step != .none) return s.oauthError(data, w);
                        const c = if (s.scram_client) |*c| c else return error.ProtocolViolation;
                        var buf: [512]u8 = undefined;
                        const ck = s.options.scram_client_key;
                        const sk = s.options.scram_server_key;
                        // The password only for a key not given (libpq's
                        // pass-through: both keys, no password needed).
                        const password: ?[]u8 = if (ck != null and sk != null) null else try scram.preparePassword(s.gpa, s.options.password orelse return error.PasswordRequired);
                        defer if (password) |p| {
                            std.crypto.secureZero(u8, p);
                            s.gpa.free(p);
                        };
                        const cred: scram.core.Client.Credential = .{
                            .password = password,
                            .client_key = if (ck) |k| k else null,
                            .server_key = if (sk) |k| k else null,
                        };
                        const final = c.clientFinalWith(data, cred, s.options.scram_limits, &buf) catch |e| return scramError(e);
                        try wire.writeSaslResponse(w, final);
                        return .more;
                    },
                    .sasl_final => |data| {
                        if (s.oauth_step != .none) return error.OAuthUnexpectedData;
                        const c = if (s.scram_client) |*c| c else return error.ProtocolViolation;
                        c.verifyServerFinal(data) catch |e| return scramError(e);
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
                if (!s.options.allowed.contains(.none) and !(s.options.gss_enc and s.options.allowed.contains(.gss))) return error.AuthMethodNotAllowed;
                if (s.options.channel_binding == .require) return error.ChannelBindingRequired;
                s.method = .none;
                s.auth_ok = true;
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
                // The response goes on the wire: declassified for ctgrind
                // before the encoder scans it (a no-op without `-fvalgrind`).
                std.valgrind.memcheck.makeMemDefined(&reply);
                try wire.writePassword(w, &reply);
                s.used_password = true;
            },
            .sasl => |mechs| {
                // libpq's pg_SASL_init: -PLUS when TLS is in use and binding
                // is not disabled; -PLUS offered without TLS is a stripped
                // connection; else the first of SCRAM-SHA-256 and
                // OAUTHBEARER the server lists.
                if (s.options.channel_binding == .require and !s.options.ssl_in_use) return error.ChannelBindingRequired;
                var plus = false;
                var plain = false;
                var bearer = false;
                var it = mechs.iterator();
                while (it.next()) |m| {
                    if (std.mem.eql(u8, m, scram.mechanism_plus)) {
                        if (!s.options.ssl_in_use) return error.ProtocolViolation;
                        if (s.options.channel_binding != .disable) plus = true;
                    } else if (std.mem.eql(u8, m, scram.mechanism)) {
                        if (!bearer) plain = true;
                    } else if (std.mem.eql(u8, m, oauth.mechanism)) {
                        if (!plain) bearer = true;
                    }
                }
                if (plus) bearer = false;
                if (bearer) return s.oauthBegin(w);
                if (!plus and !plain) return error.AuthMethodUnsupported;
                if (s.options.channel_binding == .require and !plus) return error.ChannelBindingRequired;
                const binding: scram.Binding = if (plus)
                    .{ .tls_server_end_point = s.options.channel_binding_data orelse return error.ChannelBindingUnavailable }
                else if (s.options.channel_binding != .disable and s.options.ssl_in_use)
                    .client_supports
                else
                    .none;
                if (s.options.scram_client_key != null and s.options.scram_server_key != null) {
                    // SCRAM pass-through: the keys stand in for the password.
                    if (!s.options.allowed.contains(.scram_sha_256)) return error.AuthMethodNotAllowed;
                    s.method = .scram_sha_256;
                } else _ = try s.passwordFor(.scram_sha_256);
                var raw: [scram.nonce_raw_len]u8 = undefined;
                defer std.crypto.secureZero(u8, &raw);
                var nonce_buf: [scram.nonce_len]u8 = undefined;
                const nonce = if (builtin.is_test and s.options.test_nonce != null) s.options.test_nonce.? else blk: {
                    const io = s.options.io orelse return error.RandomUnavailable;
                    io.randomSecure(&raw) catch return error.RandomUnavailable;
                    break :blk scram.nonceFromRandom(&raw, &nonce_buf);
                };
                // PostgreSQL takes the user from the startup packet and ignores
                // the SCRAM user name; libpq sends it empty.
                s.scram_client = scram.Client.initBound("", nonce, binding) catch return error.InvalidArgument;
                var first_buf: [600]u8 = undefined;
                const first = s.scram_client.?.clientFirst(&first_buf) catch return error.InvalidArgument;
                try wire.writeSaslInitialResponse(w, if (plus) scram.mechanism_plus else scram.mechanism, first);
                s.used_password = true;
            },
            .gss, .sspi => {
                const m: Method = if (a == .gss) .gss else .sspi;
                if (!s.options.allowed.contains(m)) return error.AuthMethodNotAllowed;
                // Through the caller's provider; libpq handles SSPI with
                // GSSAPI where it has no SSPI, and so does the provider.
                const p = s.options.gss orelse return error.AuthMethodUnsupported;
                s.gss_ctx = try p.start(p.ctx, s.gpa, s.options.gss_target);
                s.method = m;
                try s.gssStep(null, w);
            },
            .kerberos_v5 => return error.AuthMethodUnsupported,
            // Continuations without a started exchange.
            .gss_continue, .sasl_continue, .sasl_final => return error.ProtocolViolation,
        }
        s.state = .authenticating;
        return .more;
    }

    /// One step of the GSS context: the server's token (null at first) in,
    /// a GSSResponse out when the provider has a token for the server.
    fn gssStep(s: *Startup, server_token: ?[]const u8, w: *Writer) Error!void {
        const st = try s.gss_ctx.?.step(s.gpa, server_token);
        defer s.gpa.free(st.token);
        s.gss_complete = st.complete;
        // GSSResponse: 'p' and the token, as SASLResponse is laid out.
        if (st.token.len > 0) try wire.writeSaslResponse(w, st.token);
    }

    /// OAUTHBEARER's initial response: the token if there is one (or the
    /// hook gives one, the discovery document being known), else a
    /// discovery request.
    fn oauthBegin(s: *Startup, w: *Writer) Error!Event {
        if (!s.options.allowed.contains(.oauth)) return error.AuthMethodNotAllowed;
        if (s.options.channel_binding == .require) return error.ChannelBindingRequired;
        const sess = s.options.oauth orelse return error.OAuthNotConfigured;
        s.method = .oauth;
        try sess.prepare();
        if (sess.token == null and sess.discovery_uri != null) try sess.requestToken();
        var aw: Writer.Allocating = .init(s.gpa);
        defer {
            std.crypto.secureZero(u8, aw.writer.buffer);
            aw.deinit();
        }
        oauth.initialResponse(&aw.writer, sess.token) catch |e| return switch (e) {
            error.WriteFailed => error.OutOfMemory,
            else => |x| x,
        };
        try wire.writeSaslInitialResponse(w, oauth.mechanism, aw.written());
        s.oauth_step = if (sess.token != null) .bearer_sent else .discovery_sent;
        s.state = .authenticating;
        return .more;
    }

    /// The server's error result after our initial response. libpq writes
    /// its `\x01` answer first, whatever it then makes of the result (the
    /// caller flushes it before closing a connection that fails here).
    fn oauthError(s: *Startup, data: []const u8, w: *Writer) Error!Event {
        const sess = s.options.oauth.?;
        switch (s.oauth_step) {
            .server_error, .none => return error.OAuthUnexpectedData,
            .bearer_sent => {
                try wire.writeSaslResponse(w, oauth.error_reply);
                // The token was refused: the server's error follows.
                try sess.takeError(data);
                s.oauth_step = .server_error;
                return .more;
            },
            .discovery_sent => {
                try wire.writeSaslResponse(w, oauth.error_reply);
                try sess.takeError(data);
                if (sess.discovery_uri == null) return error.OAuthNoDiscovery;
                try sess.requestToken();
                return error.OAuthRetry;
            },
        }
    }

    fn passwordFor(s: *Startup, method: Method) Error![]const u8 {
        if (!s.options.allowed.contains(method)) return error.AuthMethodNotAllowed;
        if (method != .scram_sha_256 and s.options.channel_binding == .require) return error.ChannelBindingRequired;
        s.method = method;
        return s.options.password orelse error.PasswordRequired;
    }

    /// The `user` startup parameter; begin() refuses a packet without one.
    fn user(s: *const Startup) ?[]const u8 {
        for (s.options.params) |p| if (std.mem.eql(u8, p.name, "user")) return p.value;
        return null;
    }

    fn keepParameter(s: *Startup, name: []const u8, value: []const u8) Error!void {
        // A server that names ever new parameters would grow the map without
        // bound; PostgreSQL reports about twenty.
        if (s.parameters.count() >= max_parameters and !s.parameters.contains(name)) return error.ProtocolViolation;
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

fn scramError(e: scram.Error) Error {
    return switch (e) {
        error.ServerSignatureMismatch => error.ServerAuthenticationFailed,
        error.IterationCountRefused => error.ScramIterationsRefused,
        error.MalformedServerMessage, error.NonceMismatch, error.ServerRejected, error.InvalidState => error.ProtocolViolation,
        error.NoSpaceLeft => error.TooLarge,
    };
}

fn freeServerError(gpa: std.mem.Allocator, e: ServerError) void {
    gpa.free(e.severity);
    gpa.free(e.code);
    gpa.free(e.message);
    if (e.detail) |d| gpa.free(d);
    if (e.hint) |h| gpa.free(h);
}

/// The MD5 password secret the server stores: "md5" ++ hex(md5(password ++
/// user)), as PQencryptPasswordConn builds it.
pub fn md5Secret(out: *[35]u8, password: []const u8, user_name: []const u8) void {
    burn.run(burn.md5_burn, void, md5SecretBody, .{ out, password, user_name });
}

fn md5SecretBody(out: *[35]u8, password: []const u8, user_name: []const u8) void {
    const Md5 = std.crypto.hash.Md5;
    var digest: [Md5.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &digest);
    var h = Md5.init(.{});
    h.update(password);
    h.update(user_name);
    h.final(&digest);
    out[0..3].* = "md5".*;
    hexLower(out[3..], &digest);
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
    // The inner digest is what the server stores: as good as the password.
    // Its hex goes through no table (ctgrind: no index by a secret byte).
    var inner_hex: [2 * Md5.digest_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &inner_hex);
    hexLower(&inner_hex, &inner);
    var outer: [Md5.digest_length]u8 = undefined;
    h = Md5.init(.{});
    h.update(&inner_hex);
    h.update(&salt);
    h.final(&outer);
    out[0..3].* = "md5".*;
    hexLower(out[3..], &outer);
}

/// Lower-case hex without a lookup table: each nibble by arithmetic.
fn hexLower(out: []u8, in: []const u8) void {
    for (in, 0..) |b, i| {
        out[2 * i] = hexDigit(b >> 4);
        out[2 * i + 1] = hexDigit(b & 0xf);
    }
}

fn hexDigit(n: u8) u8 {
    // n + '0', plus ('a' - '0' - 10) when n > 9, without a branch.
    const over: u8 = @truncate((@as(u16, 9) -% n) >> 8);
    return n + '0' + (over & ('a' - '0' - 10));
}

test "hexLower matches std's hex" {
    var all: [256]u8 = undefined;
    for (&all, 0..) |*b, i| b.* = @intCast(i);
    var ours: [512]u8 = undefined;
    hexLower(&ours, &all);
    var want: [512]u8 = undefined;
    _ = try std.fmt.bufPrint(&want, "{x}", .{&all});
    try testing.expectEqualStrings(&want, &ours);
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
    try testing.expectError(error.AuthMethodUnsupported, drive(&s, comptime tmsg('R', "\x00\x00\x00\x07"), &w)); // GSS
    var t = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x" });
    defer t.deinit();
    try t.begin(&w);
    w = .fixed(&buf);
    try testing.expectError(error.AuthMethodUnsupported, drive(&t, comptime tmsg('R', "\x00\x00\x00\x0aOTHER-MECH\x00\x00"), &w));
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

test "begin is once per machine; distinct parameters are capped" {
    var buf: [256]u8 = undefined;
    var s = Startup.init(testing.allocator, .{ .params = &user_params });
    defer s.deinit();
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    try testing.expectError(error.InvalidArgument, s.begin(&w));
    for (0..max_parameters) |i| {
        var name: [8]u8 = undefined;
        try s.keepParameter(try std.fmt.bufPrint(&name, "p{d}", .{i}), "v");
    }
    // An existing name may change; a new one is refused.
    try s.keepParameter("p0", "w");
    try testing.expectError(error.ProtocolViolation, s.keepParameter("new", "v"));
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

const scram_transcript = @embedFile("testdata/session_scram.bin");

/// The recorded SCRAM session's messages, split, and the client nonce the
/// machine used when it was recorded (the first 24 characters of the
/// server's r=, which must extend ours).
const ScramRecording = struct {
    msgs: [32]frame.Message = undefined,
    n: usize = 0,
    nonce: []const u8 = "",

    fn load() !ScramRecording {
        var r: ScramRecording = .{};
        var rest: []const u8 = scram_transcript;
        while (rest.len > 0) {
            const m = switch (try frame.next(rest, frame.max_payload_len)) {
                .need => return error.TranscriptTruncated,
                .message => |m| m,
            };
            rest = rest[m.consumed..];
            r.msgs[r.n] = m.msg;
            r.n += 1;
            if (r.n == r.msgs.len) break;
        }
        // msgs[1] is AuthenticationSASLContinue: code 11, then "r=<nonce>,s=…,i=…".
        const data = r.msgs[1].payload[4..];
        if (!std.mem.startsWith(u8, data, "r=")) return error.UnexpectedTranscript;
        r.nonce = data[2..][0..scram.nonce_len];
        return r;
    }

    /// Drives a machine over the recorded messages, `skip` left out and
    /// `final_override` in place of the server-final data, until ready or error.
    fn drive(r: *const ScramRecording, s: *Startup, w: *Writer, skip: ?usize, final_override: ?[]const u8) Error!Event {
        for (r.msgs[0..r.n], 0..) |m, i| {
            if (skip == i) continue;
            var msg = wire.decode(m) catch return error.ProtocolViolation;
            if (final_override) |f| if (msg == .authentication and msg.authentication == .sasl_final) {
                msg = .{ .authentication = .{ .sasl_final = f } };
            };
            const ev = try s.handle(msg, w);
            if (ev == .ready) return ev;
        }
        return .more;
    }
};

fn scramStartup(r: *const ScramRecording, password: []const u8) Startup {
    return Startup.init(testing.allocator, .{ .params = &user_params, .password = password, .test_nonce = r.nonce });
}

test "the recorded PostgreSQL 19.0 SCRAM-SHA-256 startup: the server accepted our proof and we verified its signature" {
    const r = try ScramRecording.load();
    var s = scramStartup(&r, "pw-zig-libs");
    defer s.deinit();
    var buf: [512]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectEqual(Event.ready, try r.drive(&s, &w, null, null));
    try testing.expectEqual(Method.scram_sha_256, s.method.?);
    try testing.expect(s.scram_client.?.verified());
    try testing.expect(s.used_password);
    // What the machine sent: SASLInitialResponse (n,,n=,r=<nonce>) and SASLResponse (c=biws,…,p=…).
    var sent = w.buffered();
    const first = switch (try frame.next(sent, frame.max_payload_len)) {
        .message => |m| m,
        .need => return error.TestExpectedMessage,
    };
    try testing.expectEqual(@as(u8, 'p'), first.msg.tag);
    try testing.expect(std.mem.startsWith(u8, first.msg.payload, "SCRAM-SHA-256\x00"));
    try testing.expect(std.mem.endsWith(u8, first.msg.payload, r.nonce));
    try testing.expect(std.mem.indexOf(u8, first.msg.payload, "n,,n=,r=") != null);
    sent = sent[first.consumed..];
    const second = switch (try frame.next(sent, frame.max_payload_len)) {
        .message => |m| m,
        .need => return error.TestExpectedMessage,
    };
    try testing.expect(std.mem.startsWith(u8, second.msg.payload, "c=biws,r="));
    try testing.expect(std.mem.indexOf(u8, second.msg.payload, ",p=") != null);
    try testing.expectEqual(second.consumed, sent.len);
}

test "SCRAM pass-through: scram_client_key and scram_server_key log in without the password (the recorded 19.0 session)" {
    const r = try ScramRecording.load();
    // The keys of "pw-zig-libs" under the recorded salt and count (RFC 5802
    // §3, re-derived here with std).
    const sf = r.msgs[1].payload[4..];
    var it = std.mem.splitScalar(u8, sf, ',');
    _ = it.next();
    const salt_b64 = it.next().?[2..];
    const iters = try std.fmt.parseInt(u32, it.next().?[2..], 10);
    var salt: [64]u8 = undefined;
    const sn = try std.base64.standard.Decoder.calcSizeForSlice(salt_b64);
    try std.base64.standard.Decoder.decode(salt[0..sn], salt_b64);
    const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
    var salted: [32]u8 = undefined;
    try std.crypto.pwhash.pbkdf2(&salted, "pw-zig-libs", salt[0..sn], iters, Mac);
    var ck: [32]u8 = undefined;
    var sk: [32]u8 = undefined;
    Mac.create(&ck, "Client Key", &salted);
    Mac.create(&sk, "Server Key", &salted);

    var buf: [512]u8 = undefined;
    {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .test_nonce = r.nonce, .scram_client_key = &ck, .scram_server_key = &sk });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectEqual(Event.ready, try r.drive(&s, &w, null, null));
        try testing.expect(s.scram_client.?.verified());
    }
    // The server key alone still needs the password for the proof.
    {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .test_nonce = r.nonce, .scram_server_key = &sk });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectError(error.PasswordRequired, r.drive(&s, &w, null, null));
    }
    // A wrong server key: the genuine server's signature is refused.
    {
        var bad = sk;
        bad[31] ^= 0x80;
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .test_nonce = r.nonce, .scram_client_key = &ck, .scram_server_key = &bad });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectError(error.ServerAuthenticationFailed, r.drive(&s, &w, null, null));
    }
}

test "SCRAM: a wrong password, a forged server signature, or an Ok without the server's proof are refused" {
    const r = try ScramRecording.load();
    var buf: [512]u8 = undefined;
    {
        // With another password our expected server signature differs from the recorded one.
        var s = scramStartup(&r, "wrong");
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ServerAuthenticationFailed, r.drive(&s, &w, null, null));
    }
    {
        var s = scramStartup(&r, "pw-zig-libs");
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ServerAuthenticationFailed, r.drive(&s, &w, null, "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="));
    }
    {
        // The SASLFinal (message 2) dropped: AuthenticationOk alone must not let us in.
        var s = scramStartup(&r, "pw-zig-libs");
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolViolation, r.drive(&s, &w, 2, null));
    }
    {
        // channel_binding=require cannot be met without TLS.
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "pw-zig-libs", .test_nonce = r.nonce, .channel_binding = .require });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectError(error.ChannelBindingRequired, r.drive(&s, &w, null, null));
        try testing.expectEqual(@as(usize, 0), w.buffered().len);
    }
    {
        // A server's iteration count over the caller's cap: refused before any PBKDF2 work.
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "pw-zig-libs", .test_nonce = r.nonce, .scram_limits = .{ .max_iterations = 4095 } });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ScramIterationsRefused, r.drive(&s, &w, null, null));
    }
    {
        // No nonce source outside tests' fixed nonce.
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "pw-zig-libs" });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.RandomUnavailable, r.drive(&s, &w, null, null));
    }
}

test "SASL mechanism choice as libpq's pg_SASL_init: -PLUS over TLS, the GS2 flag, channel_binding" {
    const both = comptime tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00");
    const plain_only = comptime tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00");
    const hash: [32]u8 = @splat(1);
    const CB = @FieldType(Options, "channel_binding");
    const Case = struct { offer: []const u8, cb: CB, ssl: bool, data: ?[]const u8 = &hash, want: anyerror![]const u8 };
    for ([_]Case{
        // TLS, -PLUS offered: bound unless disabled.
        .{ .offer = both, .cb = .prefer, .ssl = true, .want = "SCRAM-SHA-256-PLUS\x00" ++ "\x00\x00\x00\x00p=tls-server-end-point,," },
        .{ .offer = both, .cb = .require, .ssl = true, .want = "SCRAM-SHA-256-PLUS\x00" ++ "\x00\x00\x00\x00p=tls-server-end-point,," },
        .{ .offer = both, .cb = .disable, .ssl = true, .want = "SCRAM-SHA-256\x00" ++ "\x00\x00\x00\x00n,," },
        // TLS, only SCRAM-SHA-256: "y" (we could bind), or refused under require.
        .{ .offer = plain_only, .cb = .prefer, .ssl = true, .want = "SCRAM-SHA-256\x00" ++ "\x00\x00\x00\x00y,," },
        .{ .offer = plain_only, .cb = .disable, .ssl = true, .want = "SCRAM-SHA-256\x00" ++ "\x00\x00\x00\x00n,," },
        .{ .offer = plain_only, .cb = .require, .ssl = true, .want = error.ChannelBindingRequired },
        // No TLS: "n"; -PLUS offered is a stripped connection; require refused.
        .{ .offer = plain_only, .cb = .prefer, .ssl = false, .want = "SCRAM-SHA-256\x00" ++ "\x00\x00\x00\x00n,," },
        .{ .offer = both, .cb = .prefer, .ssl = false, .want = error.ProtocolViolation },
        .{ .offer = plain_only, .cb = .require, .ssl = false, .want = error.ChannelBindingRequired },
        // require without TLS is refused before the offer is read.
        .{ .offer = both, .cb = .require, .ssl = false, .want = error.ChannelBindingRequired },
        // -PLUS chosen and no certificate hash.
        .{ .offer = both, .cb = .prefer, .ssl = true, .data = null, .want = error.ChannelBindingUnavailable },
    }) |c| {
        var buf: [512]u8 = undefined;
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x", .channel_binding = c.cb, .ssl_in_use = c.ssl, .channel_binding_data = c.data, .test_nonce = "nonce" });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        if (c.want) |want| {
            _ = try drive(&s, c.offer, &w);
            // SASLInitialResponse: 'p', length, mechanism, response length, response.
            const out = w.buffered();
            try testing.expectEqual(@as(u8, 'p'), out[0]);
            const body = out[5..];
            const nul = std.mem.indexOfScalar(u8, body, 0).?;
            try testing.expectEqualStrings(want[0 .. std.mem.indexOfScalar(u8, want, 0).? + 1], body[0 .. nul + 1]);
            const gs2_want = want[std.mem.indexOfScalar(u8, want, 0).? + 5 ..];
            try testing.expect(std.mem.startsWith(u8, body[nul + 5 ..], gs2_want));
        } else |e| {
            try testing.expectError(e, drive(&s, c.offer, &w));
        }
    }
}

test "channel_binding=require: AuthenticationOk counts only after a bound exchange" {
    // Without any SASL exchange, over TLS.
    var buf: [256]u8 = undefined;
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x", .channel_binding = .require, .ssl_in_use = true });
    defer s.deinit();
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    try testing.expectError(error.ChannelBindingRequired, drive(&s, auth_ok, &w));
    // A cleartext request is never answered.
    var t = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x", .channel_binding = .require, .ssl_in_use = true });
    defer t.deinit();
    w = .fixed(&buf);
    try t.begin(&w);
    w = .fixed(&buf);
    try testing.expectError(error.ChannelBindingRequired, drive(&t, comptime tmsg('R', "\x00\x00\x00\x03"), &w));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "begin refuses a minimum protocol above the requested one, as libpq does" {
    // libpq: "min_protocol_version" is greater than "max_protocol_version".
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .max_protocol = .v3_0, .min_protocol = .v3_2 });
    defer s.deinit();
    var buf: [128]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try testing.expectError(error.InvalidArgument, s.begin(&w));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "notices and errors are taken only while authenticating; before startup, after it and after a failure they are violations" {
    const notice: wire.Backend = .{ .notice_response = .{ .bytes = "SNOTICE\x00Mhi\x00" } };
    const err: wire.Backend = .{ .error_response = .{ .bytes = "SFATAL\x00C28P01\x00Mno\x00" } };
    var buf: [256]u8 = undefined;
    for ([_]u8{ 0, 1, 2 }) |which| for ([_]wire.Backend{ notice, err }) |msg| {
        var s = Startup.init(testing.allocator, .{ .params = &user_params });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        switch (which) {
            0 => {}, // before begin
            1 => { // after the first ReadyForQuery
                try s.begin(&w);
                w = .fixed(&buf);
                try testing.expectEqual(Event.ready, try drive(&s, auth_ok ++ key4 ++ ready_idle, &w));
            },
            else => { // after a failure
                try s.begin(&w);
                try testing.expectError(error.ServerError, s.handle(err, &w));
            },
        }
        const kept = s.serverError() != null;
        try testing.expectError(error.ProtocolViolation, s.handle(msg, &w));
        // A refused message is not kept.
        try testing.expectEqual(kept, s.serverError() != null);
    };
}

test "AuthenticationOk is recorded; ReadyForQuery carries the transaction status and ends startup" {
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "secret" });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectEqual(Event.more, try drive(&s, comptime tmsg('R', "\x00\x00\x00\x03"), &w));
    try testing.expect(!s.auth_ok);
    try testing.expectEqual(Event.more, try drive(&s, auth_ok ++ key4, &w));
    try testing.expect(s.auth_ok);
    // ReadyForQuery 'T': in a transaction block (protocol documentation).
    try testing.expectEqual(Event.ready, try drive(&s, comptime tmsg('Z', "T"), &w));
    try testing.expectEqual(wire.TransactionStatus.in_transaction, s.transaction_status);
    // Startup is over: no further message is part of it.
    try testing.expectError(error.ProtocolViolation, s.handle(.{ .parameter_status = .{ .name = "a", .value = "b" } }, &w));
}

test "NegotiateProtocolVersion: the major version must match, and only _pq_ options we sent may be named" {
    var buf: [256]u8 = undefined;
    {
        // Another, lower major: not a minor version of the one requested.
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .max_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolViolation, drive(&s, comptime tmsg('v', "\x00\x02\x00\x00\x00\x00\x00\x00"), &w));
    }
    {
        // "database" was sent, but it is not a protocol option: the server cannot name it.
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .max_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolViolation, drive(&s, comptime tmsg('v', "\x00\x03\x00\x00\x00\x00\x00\x01database\x00"), &w));
    }
    const with_option = [_]wire.StartupParam{ .{ .name = "user", .value = "u" }, .{ .name = "_pq_.a", .value = "1" } };
    {
        // A different _pq_ option than the one sent.
        var s = Startup.init(testing.allocator, .{ .params = &with_option, .max_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ProtocolViolation, drive(&s, comptime tmsg('v', "\x00\x03\x00\x00\x00\x00\x00\x01_pq_.b\x00"), &w));
    }
    {
        // The one sent.
        var s = Startup.init(testing.allocator, .{ .params = &with_option, .max_protocol = .v3_2 });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectEqual(Event.more, try drive(&s, comptime tmsg('v', "\x00\x03\x00\x00\x00\x00\x00\x01_pq_.a\x00"), &w));
        try testing.expectEqual(wire.ProtocolVersion.v3_0, s.protocol);
    }
}

/// The MD5 PasswordMessage the protocol documentation defines: "md5" ++
/// hex(md5(hex(md5(password ++ user)) ++ salt)), NUL-terminated, in a 'p' message.
fn expectedMd5Message(password: []const u8, user_name: []const u8, salt: []const u8) [41]u8 {
    var inner: [16]u8 = undefined;
    var h = std.crypto.hash.Md5.init(.{});
    h.update(password);
    h.update(user_name);
    h.final(&inner);
    var inner_hex: [32]u8 = undefined;
    _ = std.fmt.bufPrint(&inner_hex, "{x}", .{&inner}) catch unreachable;
    var outer: [16]u8 = undefined;
    h = std.crypto.hash.Md5.init(.{});
    h.update(&inner_hex);
    h.update(salt);
    h.final(&outer);
    var msg: [41]u8 = undefined;
    @memcpy(msg[0..5], "p\x00\x00\x00\x28");
    _ = std.fmt.bufPrint(msg[5..40], "md5{x}", .{&outer}) catch unreachable;
    msg[40] = 0;
    return msg;
}

test "md5: the user is the startup parameter named user, wherever it stands, and the password counts as used" {
    const params = [_]wire.StartupParam{ .{ .name = "database", .value = "other" }, .{ .name = "user", .value = "alice" } };
    var s = Startup.init(testing.allocator, .{ .params = &params, .password = "pw" });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expect(!s.used_password);
    _ = try drive(&s, comptime tmsg('R', "\x00\x00\x00\x05\x01\x02\x03\x04"), &w);
    try testing.expectEqualSlices(u8, &expectedMd5Message("pw", "alice", "\x01\x02\x03\x04"), w.buffered());
    try testing.expect(s.used_password);

    // The recorded md5 login likewise.
    var rbuf: [64]u8 = undefined;
    var r = try replayAuth(@embedFile("testdata/session_md5.bin"), &rbuf);
    defer r.s.deinit();
    try testing.expect(r.s.used_password);
}

test "GSS and SSPI are refused by policy first, and named unsupported only when allowed" {
    const r7 = comptime tmsg('R', "\x00\x00\x00\x07"); // AuthenticationGSS
    const r9 = comptime tmsg('R', "\x00\x00\x00\x09"); // AuthenticationSSPI
    const Case = struct { allowed: Methods, msg: []const u8, want: Error };
    const cases = [_]Case{
        .{ .allowed = .initOne(.password), .msg = r7, .want = error.AuthMethodNotAllowed },
        .{ .allowed = .initOne(.password), .msg = r9, .want = error.AuthMethodNotAllowed },
        .{ .allowed = .initOne(.gss), .msg = r7, .want = error.AuthMethodUnsupported },
        .{ .allowed = .initOne(.gss), .msg = r9, .want = error.AuthMethodNotAllowed },
        .{ .allowed = .initOne(.sspi), .msg = r7, .want = error.AuthMethodNotAllowed },
        .{ .allowed = .initOne(.sspi), .msg = r9, .want = error.AuthMethodUnsupported },
    };
    var buf: [128]u8 = undefined;
    for (cases) |c| {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x", .allowed = c.allowed });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(c.want, drive(&s, c.msg, &w));
    }
}

test "AuthenticationOk inside GSS encryption satisfies a required gss, and only that" {
    const ok = comptime tmsg('R', "\x00\x00\x00\x00");
    const Case = struct { allowed: Methods, gss_enc: bool, ok: bool };
    const cases = [_]Case{
        .{ .allowed = .initOne(.gss), .gss_enc = true, .ok = true },
        .{ .allowed = .initOne(.gss), .gss_enc = false, .ok = false },
        .{ .allowed = .initOne(.password), .gss_enc = true, .ok = false },
        .{ .allowed = .initOne(.none), .gss_enc = false, .ok = true },
    };
    // `!gss`: everything but gss. libpq (live, PostgreSQL 19.0) accepts it even
    // inside GSS encryption, as `none` is allowed.
    var not_gss: Methods = .empty;
    for ([_]Method{ .password, .md5, .scram_sha_256, .oauth, .sspi, .none }) |m| not_gss.insert(m);
    var buf: [128]u8 = undefined;
    for (cases ++ [_]Case{ .{ .allowed = not_gss, .gss_enc = true, .ok = true }, .{ .allowed = not_gss, .gss_enc = false, .ok = true } }) |c| {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .allowed = c.allowed, .gss_enc = c.gss_enc });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        if (c.ok) _ = try drive(&s, ok, &w) else try testing.expectError(error.AuthMethodNotAllowed, drive(&s, ok, &w));
    }
}

test "the SCRAM client nonce is drawn from the random source" {
    const offer = comptime tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00");
    var nonces: [2][scram.nonce_len]u8 = undefined;
    for (&nonces) |*n| {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x", .io = testing.io });
        defer s.deinit();
        var buf: [256]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        _ = try drive(&s, offer, &w);
        // SASLInitialResponse ends with the client-first-message "n,,n=,r=<nonce>".
        const out = w.buffered();
        n.* = out[out.len - scram.nonce_len ..][0..scram.nonce_len].*;
        try testing.expect(std.mem.endsWith(u8, out[0 .. out.len - scram.nonce_len], "n,,n=,r="));
        for (n) |ch| try testing.expect(std.ascii.isAlphanumeric(ch) or ch == '+' or ch == '/');
    }
    // Two draws of 18 random bytes do not coincide.
    try testing.expect(!std.mem.eql(u8, &nonces[0], &nonces[1]));
}

test "a server's SCRAM nonce too long for the client-final buffer is refused as too large, not as a violation" {
    const pad: [480]u8 = @splat('A');
    const stream = comptime tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00") ++ tmsg('R', "\x00\x00\x00\x0br=nonce" ++ pad ++ ",s=c2FsdA==,i=1");
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .password = "x", .test_nonce = "nonce" });
    defer s.deinit();
    var buf: [1024]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    try testing.expectError(error.TooLarge, drive(&s, stream, &w));
}

test "a startup ErrorResponse keeps the non-localized severity, the detail and the hint" {
    var buf: [256]u8 = undefined;
    {
        // S may be translated; V (PostgreSQL 9.6+) never is, and is the one kept.
        var s = Startup.init(testing.allocator, .{ .params = &user_params });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ServerError, drive(&s, comptime tmsg('E', "SCHYBA\x00VERROR\x00C23505\x00Mduplicate\x00Ddetail text\x00Hhint text\x00\x00"), &w));
        const e = s.serverError().?;
        try testing.expectEqualStrings("ERROR", e.severity);
        try testing.expectEqualStrings("23505", e.code);
        try testing.expectEqualStrings("duplicate", e.message);
        try testing.expectEqualStrings("detail text", e.detail.?);
        try testing.expectEqualStrings("hint text", e.hint.?);
    }
    {
        // Without V, S.
        var s = Startup.init(testing.allocator, .{ .params = &user_params });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        try testing.expectError(error.ServerError, drive(&s, comptime tmsg('E', "SFATAL\x00Mm\x00\x00"), &w));
        try testing.expectEqualStrings("FATAL", s.serverError().?.severity);
    }
}

test "keeping an error never leaks, on failure, on success or when one replaces another" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator, bytes: []const u8) !void {
            var s = Startup.init(gpa, .{ .params = &user_params });
            defer s.deinit();
            var buf: [128]u8 = undefined;
            var w: Writer = .fixed(&buf);
            try s.begin(&w);
            _ = drive(&s, bytes, &w) catch |e| switch (e) {
                error.ServerError => {},
                else => return e,
            };
        }
    }.run, .{comptime tmsg('E', "SERROR\x00C23505\x00Mduplicate\x00Ddetail\x00Hhint\x00\x00")});

    // A second error replaces the first (a state that handle() never reaches
    // twice, so keepError is called directly).
    var s = Startup.init(testing.allocator, .{ .params = &user_params });
    defer s.deinit();
    try s.keepError(.{ .bytes = "SERROR\x00C1\x00Ma\x00Dd\x00Hh\x00" });
    try s.keepError(.{ .bytes = "SFATAL\x00C2\x00Mb\x00Dd2\x00Hh2\x00" });
    try testing.expectEqualStrings("b", s.serverError().?.message);
}

const oauth_offer = tmsg('R', "\x00\x00\x00\x0aOAUTHBEARER\x00\x00");
const sasl_final_msg = tmsg('R', "\x00\x00\x00\x0cx");

fn saslContinueMsg(comptime data: []const u8) []const u8 {
    return tmsg('R', "\x00\x00\x00\x0b" ++ data);
}

/// A session holding a token already (so the first response is a bearer one).
fn tokenSession(token: []const u8) !oauth.Session {
    return .{
        .gpa = testing.allocator,
        .issuer = "https://ex.com",
        .client_id = "cid",
        .token = try testing.allocator.dupe(u8, token),
    };
}

test "OAUTHBEARER with a token: the bearer response, the error result answered with \\x01, and nothing after it" {
    var sess = try tokenSession("tok");
    defer sess.deinit();
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .oauth = &sess });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectEqual(Event.more, try drive(&s, oauth_offer, &w));
    try testing.expectEqual(Method.oauth, s.method.?);
    // RFC 7628 §3.1: n,,^Aauth=Bearer <token>^A^A (21 bytes).
    try testing.expectEqualStrings(tmsg('p', "OAUTHBEARER\x00\x00\x00\x00\x15n,,\x01auth=Bearer tok\x01\x01"), w.buffered());
    // §3.2.3: the client answers the error result with a single ^A.
    w = .fixed(&buf);
    try testing.expectEqual(Event.more, try drive(&s, comptime saslContinueMsg("{\"status\":\"invalid_token\"}"), &w));
    try testing.expectEqualStrings(tmsg('p', "\x01"), w.buffered());
    // The exchange is over: another challenge is not part of it.
    w = .fixed(&buf);
    try testing.expectError(error.OAuthUnexpectedData, drive(&s, comptime saslContinueMsg("{\"status\":\"invalid_token\"}"), &w));
}

test "OAUTHBEARER: an error result with another status than invalid_token ends the exchange" {
    var sess = try tokenSession("tok");
    defer sess.deinit();
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .oauth = &sess });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    _ = try drive(&s, oauth_offer, &w);
    try testing.expectError(error.OAuthTokenRejected, drive(&s, comptime saslContinueMsg("{\"status\":\"invalid_request\"}"), &w));
}

test "OAUTHBEARER: SASLFinal is never part of the exchange" {
    var sess = try tokenSession("tok");
    defer sess.deinit();
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .oauth = &sess });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    _ = try drive(&s, oauth_offer, &w);
    try testing.expectError(error.OAuthUnexpectedData, drive(&s, sasl_final_msg, &w));
}

test "OAUTHBEARER without a token or a known discovery document: the server's answer must name one" {
    // No hook either: with a discovery document in the answer the missing
    // token is the next problem; without one, the missing document is.
    var sess: oauth.Session = .{ .gpa = testing.allocator, .issuer = "https://ex.com", .client_id = "cid" };
    defer sess.deinit();
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .oauth = &sess });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    _ = try drive(&s, oauth_offer, &w);
    // The discovery request: an empty auth=.
    try testing.expectEqualStrings(tmsg('p', "OAUTHBEARER\x00\x00\x00\x00\x0bn,,\x01auth=\x01\x01"), w.buffered());
    w = .fixed(&buf);
    try testing.expectError(error.OAuthNoDiscovery, drive(&s, comptime saslContinueMsg("{\"status\":\"invalid_token\"}"), &w));
    // libpq answers the error result before it gives up.
    try testing.expectEqualStrings(tmsg('p', "\x01"), w.buffered());
}

test "OAUTHBEARER: channel_binding=require refuses it even over TLS" {
    var sess = try tokenSession("tok");
    defer sess.deinit();
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .oauth = &sess, .channel_binding = .require, .ssl_in_use = true });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectError(error.ChannelBindingRequired, drive(&s, oauth_offer, &w));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "SASL: -PLUS over TLS wins over OAUTHBEARER listed with it" {
    var sess = try tokenSession("tok");
    defer sess.deinit();
    const hash: [32]u8 = @splat(1);
    var s = Startup.init(testing.allocator, .{
        .params = &user_params,
        .password = "x",
        .oauth = &sess,
        .ssl_in_use = true,
        .channel_binding_data = &hash,
        .test_nonce = "nonce",
    });
    defer s.deinit();
    var buf: [512]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    _ = try drive(&s, comptime tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00OAUTHBEARER\x00\x00"), &w);
    try testing.expect(std.mem.startsWith(u8, w.buffered()[5..], "SCRAM-SHA-256-PLUS\x00"));
    try testing.expect(s.method.? != Method.oauth);
}

test "SCRAM: the password is SASLprep'd before it keys the proof (RFC 4013 as PostgreSQL applies it)" {
    // The recorded server knows "pw-zig-libs"; a SOFT HYPHEN is mapped to
    // nothing, so this password proves the same secret.
    const r = try ScramRecording.load();
    var s = scramStartup(&r, "pw-zig\u{00AD}-libs");
    defer s.deinit();
    var buf: [512]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectEqual(Event.ready, try r.drive(&s, &w, null, null));
    try testing.expect(s.scram_client.?.verified());
}

/// The ClientKey and ServerKey of "pw-zig-libs" under the recorded salt and
/// count (RFC 5802 section 3, derived with std).
fn recordedKeys(r: *const ScramRecording) ![2][32]u8 {
    const sf = r.msgs[1].payload[4..];
    var it = std.mem.splitScalar(u8, sf, ',');
    _ = it.next();
    const salt_b64 = it.next().?[2..];
    const iters = try std.fmt.parseInt(u32, it.next().?[2..], 10);
    var salt: [64]u8 = undefined;
    const sn = try std.base64.standard.Decoder.calcSizeForSlice(salt_b64);
    try std.base64.standard.Decoder.decode(salt[0..sn], salt_b64);
    const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
    var salted: [32]u8 = undefined;
    try std.crypto.pwhash.pbkdf2(&salted, "pw-zig-libs", salt[0..sn], iters, Mac);
    var keys: [2][32]u8 = undefined;
    Mac.create(&keys[0], "Client Key", &salted);
    Mac.create(&keys[1], "Server Key", &salted);
    return keys;
}

test "mutation 2026-12-03: one SCRAM key given, the password supplies the other (the recorded 19.0 session)" {
    const r = try ScramRecording.load();
    const keys = try recordedKeys(&r);
    var buf: [512]u8 = undefined;
    const Given = enum { client, server };
    for ([_]Given{ .client, .server }) |given| {
        var s = Startup.init(testing.allocator, .{
            .params = &user_params,
            .password = "pw-zig-libs",
            .test_nonce = r.nonce,
            .scram_client_key = if (given == .client) &keys[0] else null,
            .scram_server_key = if (given == .server) &keys[1] else null,
        });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectEqual(Event.ready, try r.drive(&s, &w, null, null));
        try testing.expect(s.scram_client.?.verified());
    }
}

test "mutation 2026-12-03: SCRAM pass-through needs both keys, is a policy-checked SCRAM login and names its method" {
    const offer = comptime tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00");
    const ck: [32]u8 = @splat(1);
    const sk: [32]u8 = @splat(2);
    var buf: [512]u8 = undefined;
    // One key and no password: the missing password is reported at the offer
    // (passwordFor), before anything is sent.
    for ([_][2]?*const [32]u8{ .{ &ck, null }, .{ null, &sk } }) |keys| {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .test_nonce = "nonce", .scram_client_key = keys[0], .scram_server_key = keys[1] });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectError(error.PasswordRequired, drive(&s, offer, &w));
        try testing.expectEqual(@as(usize, 0), w.buffered().len);
    }
    // Both keys: no password needed, the method is recorded, the response goes out.
    {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .test_nonce = "nonce", .scram_client_key = &ck, .scram_server_key = &sk });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectEqual(Event.more, try drive(&s, offer, &w));
        try testing.expectEqual(Method.scram_sha_256, s.method.?);
        try testing.expect(w.buffered().len != 0);
    }
    // Both keys, but require_auth does not allow SCRAM: refused as with a password.
    {
        var s = Startup.init(testing.allocator, .{ .params = &user_params, .test_nonce = "nonce", .allowed = .initOne(.password), .scram_client_key = &ck, .scram_server_key = &sk });
        defer s.deinit();
        var w: Writer = .fixed(&buf);
        try s.begin(&w);
        w = .fixed(&buf);
        try testing.expectError(error.AuthMethodNotAllowed, drive(&s, offer, &w));
    }
}

test "mutation 2026-12-03: a bearer token the exchange cannot carry is OAuthTokenInvalid, not an allocation failure" {
    var sess = try tokenSession("a\x01b");
    defer sess.deinit();
    var s = Startup.init(testing.allocator, .{ .params = &user_params, .oauth = &sess });
    defer s.deinit();
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try s.begin(&w);
    w = .fixed(&buf);
    try testing.expectError(error.OAuthTokenInvalid, drive(&s, oauth_offer, &w));
}
