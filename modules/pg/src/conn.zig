// SPDX-License-Identifier: MIT

//! Connecting, as libpq's PQconnectdb does it, over `std.Io`.
//!
//!     var c = try pg.conn.connect(gpa, io, &resolved, .{ .env = env }, &diag);
//!     defer c.close();
//!     // c.reader() / c.writer() / c.flush(): the protocol after startup.
//!
//! The order is libpq's:
//! - hosts in the configured order (shuffled with `load_balance_hosts=random`),
//!   each host's addresses in lookup order;
//! - per address, the encryption methods `sslmode` allows: TLS first, then
//!   plaintext (`prefer`), plaintext first (`allow`), one of them only
//!   (`disable`, `require`, `verify-*`); a Unix socket is always plaintext;
//! - the startup machine (`startup.Startup`) to the first ReadyForQuery.
//!
//! What moves on and what stops is libpq's:
//! - a failed socket connect tries the next address, then the next host;
//! - "the database system is starting up" (SQLSTATE 57P03) tries the next host;
//! - a refused TLS handshake, or an ErrorResponse before AuthenticationOk,
//!   reconnects with the next allowed encryption method, else ends;
//! - everything else (a failed authentication by policy, a protocol violation,
//!   a closed connection, an error after AuthenticationOk) ends the attempt
//!   and the whole connect: later hosts are not tried.
//!
//! TLS (`tlsclient`):
//! - `SSLRequest`, then exactly one byte. `S`: the TLS handshake, refused if
//!   any byte is already buffered behind the answer (an injection before
//!   the handshake; CVE-2021-23222). `N`: the next method on the same
//!   connection. `E`: the connection ends, the text unread (it is not
//!   authenticated; CVE-2024-10977).
//! - `sslnegotiation=direct`: TLS at once, and the server must select ALPN
//!   "postgresql". libpq offers it on every handshake; so does this.
//! - The root certificates: `sslrootcert`, else `~/.postgresql/root.crt`;
//!   `system` is the system store. Present, the chain is verified in every
//!   mode (so `require` and `prefer` verify too, as libpq's do). Missing:
//!   `verify-ca` and `verify-full` fail, the other modes do not verify.
//! - `verify-full` checks the host name with libpq's rules (`tlsname`), in
//!   `tlsclient`'s `verify_connection` hook, against `host` (not `hostaddr`).
//! - SNI carries `host` when `sslsni=1` and the host is not an address
//!   (libpq's test: only digits and dots, or a colon).
//! - `ssl_min_protocol_version` / `ssl_max_protocol_version`: TLS 1.2 and 1.3
//!   (`tlsclient` has nothing older: a minimum below 1.2 is 1.2, a maximum
//!   below it cannot connect).
//!
//! Not here yet (SPEC.md, Backlog): a client certificate (`sslcert`,
//! `sslkey`, `sslpassword`), CRLs, `sslkeylogfile`, SCRAM-SHA-256-PLUS,
//! `target_session_attrs` other than `any`, `requirepeer`, TCP keepalives,
//! and `connect_timeout` (checked, not enforced: libpq bounds each address's
//! whole attempt, which needs the per-operation timeouts).

const std = @import("std");
const tlsclient = @import("tlsclient");
const keycodec = @import("keycodec");
const config = @import("config.zig");
const startup = @import("startup.zig");
const wire = @import("wire.zig");
const frame = @import("frame.zig");
const tlsname = @import("tlsname.zig");
const scram = @import("scram.zig");

const net = std.Io.net;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const Certificate = std.crypto.Certificate;

pub const default_port: u16 = 5432;
/// The ALPN protocol PostgreSQL 17+ servers speak.
pub const alpn_protocol = "postgresql";

/// libpq's limits on what an unauthenticated server may send during startup:
/// an authentication request or NegotiateProtocolVersion of at most 2000
/// bytes, an ErrorResponse of at most 30000.
const max_auth_message = 2000;
const max_error_message = 30000;
/// The largest message accepted after AuthenticationOk (ParameterStatus,
/// NoticeResponse, BackendKeyData).
const max_startup_message = 1 << 16;

pub const Options = struct {
    /// The environment the configuration was resolved in: the home directory
    /// (`~/.postgresql/root.crt`), file reads, and the variables libpq sends
    /// as startup options (PGDATESTYLE, PGTZ, PGGEQO).
    env: config.Environment,
    scram_limits: scram.Limits = .{},
};

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    /// No address of any host could be reached; `Diagnostic` names the last.
    ConnectionFailed,
    /// `port` is not a number.
    InvalidPort,
    /// `connect_timeout` is not a number.
    InvalidConnectTimeout,
    /// The connection closed or failed in the middle of the exchange.
    ConnectionLost,
    /// `sslmode` requires TLS and the server answered `N`.
    SslNotSupported,
    /// The server answered the SSLRequest with an error, which is not read
    /// (the server is not authenticated yet).
    SslErrorResponse,
    /// The answer to the SSLRequest was neither `S`, `N` nor `E`.
    SslInvalidResponse,
    /// Bytes arrived behind the `S` answer, before the TLS handshake.
    UnencryptedDataAfterSslResponse,
    /// `verify-ca` / `verify-full` and no root certificate file.
    RootCertificateMissing,
    /// The root certificate file holds no usable certificate.
    RootCertificateInvalid,
    /// The system root store could not be read (`sslrootcert=system`).
    SystemRootCertificatesUnavailable,
    /// The TLS handshake failed (an alert, a protocol error, no common version).
    TlsHandshakeFailed,
    /// The server's certificate chain did not verify against the roots.
    ServerCertificateInvalid,
    /// `verify-full`: the certificate does not name `host`, or no `host` is set.
    ServerNameMismatch,
    /// `sslnegotiation=direct` and the server selected no ALPN protocol.
    DirectSslWithoutAlpn,
    /// `ssl_max_protocol_version` below TLS 1.2.
    TlsVersionUnsupported,
    /// `gssencmode=require`: GSSAPI encryption needs a `GssProvider`, which
    /// is not wired in (SPEC.md).
    GssEncryptionRequired,
    /// `target_session_attrs` other than `any` (not done yet).
    TargetSessionAttrsUnsupported,
    /// `requirepeer` on a Unix socket (not done yet).
    RequirePeerUnsupported,
    /// The system has no secure random source.
    RandomUnavailable,
} || startup.Error;

/// What went wrong last, for the message a caller shows.
pub const Diagnostic = struct {
    /// The host (index into `Resolved.hosts`) of the last attempt.
    host_index: ?usize = null,
    /// The server's SQLSTATE and message, when the server refused.
    sqlstate: ?[5]u8 = null,
    message_buf: [256]u8 = undefined,
    message_len: usize = 0,

    pub fn message(d: *const Diagnostic) []const u8 {
        return d.message_buf[0..d.message_len];
    }

    fn setServerError(d: *Diagnostic, e: startup.ServerError) void {
        d.sqlstate = if (e.code.len == 5) e.code[0..5].* else null;
        d.message_len = @min(e.message.len, d.message_buf.len);
        @memcpy(d.message_buf[0..d.message_len], e.message[0..d.message_len]);
    }
};

const sock_read_len = tlsclient.Client.min_buffer_len + max_startup_message;
const sock_write_len = tlsclient.Client.min_buffer_len;
const tls_read_len = std.crypto.tls.max_ciphertext_len + max_startup_message;
const tls_write_len = 1 << 14;
const info_len = 1 << 16;
const slab_len = sock_read_len + sock_write_len + tls_read_len + tls_write_len + info_len;

pub const Conn = struct {
    gpa: Allocator,
    io: std.Io,
    stream: ?net.Stream = null,
    slab: []u8,
    sock_r: net.Stream.Reader = undefined,
    sock_w: net.Stream.Writer = undefined,
    tls: ?tlsclient.Client = null,
    tls_info: tlsclient.Client.ConnectionInfo = undefined,
    /// The host (index into `Resolved.hosts`) connected to.
    host_index: usize = 0,
    protocol: wire.ProtocolVersion = .v3_0,
    backend_pid: ?i32 = null,
    cancel_key_buf: [wire.max_cancel_key_len]u8 = undefined,
    cancel_key_len: usize = 0,
    transaction_status: wire.TransactionStatus = .idle,
    /// The authentication method the server used.
    auth_method: ?startup.Method = null,
    /// ParameterStatus values, owned.
    parameters: std.StringArrayHashMapUnmanaged([]u8) = .empty,
    /// The server's leaf certificate (DER, owned) when TLS is in use.
    peer_certificate: ?[]u8 = null,

    /// The protocol stream from the server (decrypted when TLS is in use).
    pub fn reader(c: *Conn) *Reader {
        if (c.tls) |*t| return &t.reader;
        return &c.sock_r.interface;
    }

    /// The protocol stream to the server; `flush` sends it.
    pub fn writer(c: *Conn) *Writer {
        if (c.tls) |*t| return &t.writer;
        return &c.sock_w.interface;
    }

    pub fn flush(c: *Conn) Writer.Error!void {
        if (c.tls) |*t| try t.writer.flush();
        try c.sock_w.interface.flush();
    }

    pub fn sslInUse(c: *const Conn) bool {
        return c.tls != null;
    }

    pub fn parameter(c: *const Conn, name: []const u8) ?[]const u8 {
        return c.parameters.get(name);
    }

    pub fn cancelKey(c: *const Conn) []const u8 {
        return c.cancel_key_buf[0..c.cancel_key_len];
    }

    /// Sends Terminate (and TLS close_notify), closes, frees.
    pub fn close(c: *Conn) void {
        if (c.stream != null) {
            wire.writeTerminate(c.writer()) catch {};
            if (c.tls) |*t| t.end() catch {};
            c.flush() catch {};
        }
        c.dropConnection();
        c.freeSession();
        std.crypto.secureZero(u8, &c.cancel_key_buf);
        const gpa = c.gpa;
        gpa.free(c.slab);
        gpa.destroy(c);
    }

    fn dropConnection(c: *Conn) void {
        c.tls = null;
        if (c.stream) |s| s.close(c.io);
        c.stream = null;
    }

    fn freeSession(c: *Conn) void {
        var it = c.parameters.iterator();
        while (it.next()) |e| {
            c.gpa.free(e.key_ptr.*);
            c.gpa.free(e.value_ptr.*);
        }
        c.parameters.deinit(c.gpa);
        c.parameters = .empty;
        if (c.peer_certificate) |p| c.gpa.free(p);
        c.peer_certificate = null;
    }

    fn attach(c: *Conn, stream: net.Stream) void {
        c.stream = stream;
        var off: usize = 0;
        c.sock_r = stream.reader(c.io, c.slab[off..][0..sock_read_len]);
        off += sock_read_len;
        c.sock_w = stream.writer(c.io, c.slab[off..][0..sock_write_len]);
    }

    fn tlsBuffers(c: *Conn) struct { []u8, []u8, []u8 } {
        const off = sock_read_len + sock_write_len;
        return .{
            c.slab[off..][0..tls_read_len],
            c.slab[off + tls_read_len ..][0..tls_write_len],
            c.slab[off + tls_read_len + tls_write_len ..][0..info_len],
        };
    }
};

const Method = enum { plaintext, ssl };

/// The encryption methods one address allows, and those that failed.
const Methods = struct {
    allowed: std.EnumSet(Method),
    failed: std.EnumSet(Method) = .empty,
    plaintext_first: bool,

    fn init(ssl_mode: config.SslMode, unix: bool) Methods {
        if (unix) return .{ .allowed = .initOne(.plaintext), .plaintext_first = true };
        var m: Methods = .{ .allowed = .empty, .plaintext_first = ssl_mode == .allow };
        if (ssl_mode != .disable) m.allowed.insert(.ssl);
        switch (ssl_mode) {
            .disable, .allow, .prefer => m.allowed.insert(.plaintext),
            else => {},
        }
        return m;
    }

    fn next(m: *const Methods) ?Method {
        const order: [2]Method = if (m.plaintext_first) .{ .plaintext, .ssl } else .{ .ssl, .plaintext };
        for (order) |x| if (m.allowed.contains(x) and !m.failed.contains(x)) return x;
        return null;
    }
};

/// The TLS settings shared by every attempt of one `connect`, loaded on the
/// first handshake (as libpq reads its files only then).
const Tls = struct {
    loaded: bool = false,
    bundle: Certificate.Bundle = .empty,
    lock: std.Io.RwLock = .init,
    have_root: bool = false,
    load_error: ?Error = null,

    fn deinit(t: *Tls, gpa: Allocator) void {
        t.bundle.deinit(gpa);
    }

    fn load(t: *Tls, gpa: Allocator, io: std.Io, r: *const config.Resolved, env: config.Environment) void {
        if (t.loaded) return;
        t.loaded = true;
        t.loadRoots(gpa, io, r, env) catch |e| {
            t.load_error = e;
        };
    }

    fn loadRoots(t: *Tls, gpa: Allocator, io: std.Io, r: *const config.Resolved, env: config.Environment) Error!void {
        const verify = r.ssl_mode == .verify_ca or r.ssl_mode == .verify_full;
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const path: ?[]const u8 = if (nonEmpty(r.get("sslrootcert"))) |p| p else if (env.homeDir()) |h|
            std.fmt.bufPrint(&path_buf, "{s}/.postgresql/root.crt", .{h}) catch null
        else
            null;
        const now = std.Io.Clock.real.now(io);
        if (path != null and std.mem.eql(u8, path.?, "system")) {
            t.bundle.rescan(gpa, io, now) catch return error.SystemRootCertificatesUnavailable;
            t.have_root = true;
            return;
        }
        const text = if (path) |p| env.readFileFn(env.ctx, gpa, p) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ReadFailed => return error.RootCertificateInvalid,
        } else null;
        const pem = text orelse {
            if (verify) return error.RootCertificateMissing;
            return;
        };
        defer gpa.free(pem);
        const added = addPemCertificates(&t.bundle, gpa, pem, now.toSeconds()) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.RootCertificateInvalid,
        };
        if (added == 0) return error.RootCertificateInvalid;
        t.have_root = true;
    }
};

/// Adds every CERTIFICATE block of `pem` to `bundle`; returns how many.
fn addPemCertificates(bundle: *Certificate.Bundle, gpa: Allocator, pem: []const u8, now_sec: i64) !usize {
    var it = keycodec.pem.Iterator.init(pem);
    var n: usize = 0;
    while (try it.next()) |block| {
        if (!std.mem.eql(u8, block.label, "CERTIFICATE")) continue;
        const bound = block.decodedLenBound();
        try bundle.bytes.ensureUnusedCapacity(gpa, bound);
        const start: u32 = @intCast(bundle.bytes.items.len);
        const der = try block.decode(bundle.bytes.unusedCapacitySlice()[0..bound]);
        bundle.bytes.items.len += der.len;
        const before = bundle.map.count();
        try bundle.parseCert(gpa, start, now_sec);
        if (bundle.map.count() > before) n += 1;
    }
    return n;
}

/// Connects to the first host that accepts, as libpq does.
pub fn connect(gpa: Allocator, io: std.Io, r: *const config.Resolved, options: Options, diag: ?*Diagnostic) Error!*Conn {
    var d_local: Diagnostic = .{};
    const d = diag orelse &d_local;
    d.* = .{};
    if (r.target_session_attrs != .any) return error.TargetSessionAttrsUnsupported;
    if (r.gss_enc_mode == .require) return error.GssEncryptionRequired;
    // Checked as libpq checks it; not enforced yet (SPEC.md, Backlog).
    _ = try connectTimeout(r);

    const c = try gpa.create(Conn);
    errdefer gpa.destroy(c);
    c.* = .{ .gpa = gpa, .io = io, .slab = try gpa.alloc(u8, slab_len) };
    errdefer gpa.free(c.slab);

    var tls: Tls = .{};
    defer tls.deinit(gpa);

    const order = try gpa.alloc(usize, r.hosts.len);
    defer gpa.free(order);
    for (order, 0..) |*o, i| o.* = i;
    if (r.load_balance_hosts == .random) shuffle(io, usize, order);

    var last: Error = error.ConnectionFailed;
    for (order) |hi| {
        d.host_index = hi;
        const h = r.hosts[hi];
        const port = parsePort(h.port) catch |e| switch (e) {
            error.InvalidPort => return error.InvalidPort,
            error.OutOfRange => continue,
        };
        var addrs: AddressList = .{};
        addrs.resolve(io, h, port) catch continue;
        if (r.load_balance_hosts == .random) shuffle(io, net.IpAddress, addrs.ip[0..addrs.len]);
        for (0..addrs.count()) |ai| {
            switch (try attempt(c, r, options, &tls, hi, addrs.get(ai), d)) {
                .ready => return c,
                .next_address => last = error.ConnectionFailed,
                .next_host => {
                    last = error.ServerError;
                    break;
                },
            }
        }
    }
    return last;
}

const Address = union(enum) {
    ip: net.IpAddress,
    unix: []const u8,
};

const AddressList = struct {
    ip: [32]net.IpAddress = undefined,
    len: usize = 0,
    unix_buf: [net.UnixAddress.max_len + 1]u8 = undefined,
    unix_len: ?usize = null,

    fn count(l: *const AddressList) usize {
        return if (l.unix_len != null) 1 else l.len;
    }

    fn get(l: *const AddressList, i: usize) Address {
        if (l.unix_len) |n| return .{ .unix = l.unix_buf[0..n] };
        return .{ .ip = l.ip[i] };
    }

    fn resolve(l: *AddressList, io: std.Io, h: config.Host, port: u16) !void {
        switch (h.kind) {
            .unix_socket => {
                // libpq: "<dir>/.s.PGSQL.<port>", shorter than sun_path; a
                // leading '@' is the abstract namespace.
                const p = std.fmt.bufPrint(&l.unix_buf, "{s}/.s.PGSQL.{d}", .{ h.host.?, port }) catch return error.PathTooLong;
                if (p.len >= net.UnixAddress.max_len) return error.PathTooLong;
                if (p[0] == '@') l.unix_buf[0] = 0;
                l.unix_len = p.len;
            },
            .address => {
                l.ip[0] = try net.IpAddress.parse(h.hostaddr.?, port);
                l.len = 1;
            },
            .name => {
                const name = h.host.?;
                // An address literal needs no lookup.
                if (net.IpAddress.parse(name, port)) |ip| {
                    l.ip[0] = ip;
                    l.len = 1;
                    return;
                } else |_| {}
                const hn = try net.HostName.init(name);
                // std's hosts-file reader queues one result per matching line,
                // uncapped, and nothing drains the queue while lookup runs.
                var buf: [256]net.HostName.LookupResult = undefined;
                var q: std.Io.Queue(net.HostName.LookupResult) = .init(&buf);
                try hn.lookup(io, &q, .{ .port = port });
                while (q.getOne(io)) |res| switch (res) {
                    .address => |a| if (l.len < l.ip.len) {
                        l.ip[l.len] = a;
                        l.len += 1;
                    },
                    .canonical_name => {},
                } else |err| switch (err) {
                    error.Closed => {},
                    error.Canceled => return error.Canceled,
                }
                if (l.len == 0) return error.NoAddressReturned;
            },
        }
    }
};

const Outcome = enum { ready, next_address, next_host };

/// One address: the encryption methods in libpq's order, reconnecting where
/// libpq does.
fn attempt(c: *Conn, r: *const config.Resolved, options: Options, tls: *Tls, hi: usize, addr: Address, d: *Diagnostic) Error!Outcome {
    const io = c.io;
    var methods = Methods.init(r.ssl_mode, addr == .unix);
    if (addr == .unix and nonEmpty(r.get("requirepeer")) != null) return error.RequirePeerUnsupported;
    var method = methods.next() orelse return error.SslNotSupported;
    connection: while (true) {
        const stream = (switch (addr) {
            // `.timeout` stays `.none`: std's Io.Threaded panics on any other
            // value ("TODO implement netConnectIpPosix with timeout").
            .ip => |ip| ip.connect(io, .{ .mode = .stream }),
            .unix => |p| (net.UnixAddress{ .path = p }).connect(io),
        }) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            else => return .next_address,
        };
        c.attach(stream);
        // A direct TLS handshake has nothing to negotiate on the old socket.
        negotiate: while (true) {
            if (method == .ssl) {
                if (r.ssl_negotiation == .postgres) {
                    switch (try sslRequest(c)) {
                        .accepted => {},
                        .refused => {
                            methods.failed.insert(.ssl);
                            method = methods.next() orelse return fail(c, error.SslNotSupported);
                            continue :negotiate;
                        },
                    }
                }
                handshake(c, r, options, tls, hi) catch |e| switch (e) {
                    error.OutOfMemory, error.Canceled, error.RandomUnavailable, error.TlsVersionUnsupported => return fail(c, e),
                    else => {
                        methods.failed.insert(.ssl);
                        c.dropConnection();
                        method = methods.next() orelse return e;
                        continue :connection;
                    },
                };
            }
            break :negotiate;
        }
        switch (try runStartup(c, r, options, hi, d)) {
            .ready => {
                c.host_index = hi;
                return .ready;
            },
            .cannot_connect_now => {
                c.dropConnection();
                c.freeSession();
                return .next_host;
            },
            .refused => {
                methods.failed.insert(method);
                c.dropConnection();
                c.freeSession();
                method = methods.next() orelse return error.ServerError;
                continue :connection;
            },
        }
    }
}

fn fail(c: *Conn, e: Error) Error {
    c.dropConnection();
    c.freeSession();
    return e;
}

/// SSLRequest and its one-byte answer.
fn sslRequest(c: *Conn) Error!enum { accepted, refused } {
    const w = &c.sock_w.interface;
    wire.writeSslRequest(w) catch return fail(c, error.ConnectionLost);
    w.flush() catch return fail(c, error.ConnectionLost);
    const rd = &c.sock_r.interface;
    const answer = rd.takeByte() catch return fail(c, error.ConnectionLost);
    switch (answer) {
        'S' => {
            // Whatever is buffered already came before the handshake, in
            // the clear: a man in the middle's (CVE-2021-23222).
            if (rd.bufferedLen() != 0) return fail(c, error.UnencryptedDataAfterSslResponse);
            return .accepted;
        },
        'N' => {
            if (rd.bufferedLen() != 0) return fail(c, error.ProtocolViolation);
            return .refused;
        },
        // Not read: the server is not authenticated (CVE-2024-10977).
        'E' => return fail(c, error.SslErrorResponse),
        else => return fail(c, error.SslInvalidResponse),
    }
}

/// The host check of verify-full, run by tlsclient once the chain verified.
const NameCheck = struct {
    host: ?[]const u8,

    fn verify(ctx: ?*anyopaque, info: *const tlsclient.Client.ConnectionInfo) anyerror!void {
        const self: *const NameCheck = @ptrCast(@alignCast(ctx.?));
        const host = self.host orelse return error.ServerNameMismatch;
        const certs = info.peerCertificates();
        if (certs.len == 0) return error.ServerNameMismatch;
        tlsname.verify(certs[0], host) catch return error.ServerNameMismatch;
    }
};

fn tlsVersion(v: ?[]const u8) ?std.crypto.tls.ProtocolVersion {
    const s = nonEmpty(v) orelse return null;
    // config.resolve accepted only libpq's four names.
    if (std.ascii.eqlIgnoreCase(s, "TLSv1.3")) return .tls_1_3;
    if (std.ascii.eqlIgnoreCase(s, "TLSv1.2")) return .tls_1_2;
    if (std.ascii.eqlIgnoreCase(s, "TLSv1.1")) return .tls_1_1;
    return .tls_1_0;
}

/// libpq's SNI rule: no SNI for a host of only digits and dots, or with a colon.
fn sniName(r: *const config.Resolved, host: ?[]const u8) []const u8 {
    const sni = r.get("sslsni") orelse "1";
    if (sni.len == 0 or sni[0] != '1') return "";
    const h = host orelse return "";
    if (h.len == 0) return "";
    if (std.mem.indexOfScalar(u8, h, ':') != null) return "";
    for (h) |ch| if (!(std.ascii.isDigit(ch) or ch == '.')) return h;
    return "";
}

fn handshake(c: *Conn, r: *const config.Resolved, options: Options, tls: *Tls, hi: usize) Error!void {
    const io = c.io;
    tls.load(c.gpa, io, r, options.env);
    if (tls.load_error) |e| return e;
    const host = r.hosts[hi].host;
    var min = tlsVersion(r.get("ssl_min_protocol_version")) orelse .tls_1_2;
    var max = tlsVersion(r.get("ssl_max_protocol_version")) orelse .tls_1_3;
    if (@backingInt(max) < @backingInt(std.crypto.tls.ProtocolVersion.tls_1_2)) return error.TlsVersionUnsupported;
    if (@backingInt(min) < @backingInt(std.crypto.tls.ProtocolVersion.tls_1_2)) min = .tls_1_2;
    if (@backingInt(max) > @backingInt(std.crypto.tls.ProtocolVersion.tls_1_3)) max = .tls_1_3;

    var entropy: [tlsclient.Client.Options.entropy_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &entropy);
    io.randomSecure(&entropy) catch return error.RandomUnavailable;
    const tls_r, const tls_w, const info_buf = c.tlsBuffers();
    c.tls_info = .init(info_buf);
    var check: NameCheck = .{ .host = host };
    c.tls = @as(tlsclient.Client, undefined);
    tlsclient.Client.initInto(&c.tls.?, &c.sock_r.interface, &c.sock_w.interface, .{
        .host = .no_verification,
        .server_name = sniName(r, host),
        .ca = if (tls.have_root) .{ .bundle = .{ .gpa = c.gpa, .io = io, .lock = &tls.lock, .bundle = &tls.bundle } } else .no_verification,
        .read_buffer = tls_r,
        .write_buffer = tls_w,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
        .alpn_protocols = &.{alpn_protocol},
        .min_version = min,
        .max_version = max,
        .connection_info = &c.tls_info,
        .verify_connection = if (r.ssl_mode == .verify_full) .{ .context = &check, .verify = NameCheck.verify } else null,
    }) catch |e| {
        c.tls = null;
        return switch (e) {
            error.Canceled => error.Canceled,
            error.TlsConnectionRejected => error.ServerNameMismatch,
            error.TlsCertificateNotVerified, error.CertificateIssuerMismatch, error.CertificateExpired, error.CertificateNotYetValid, error.CertificateSignatureInvalid => error.ServerCertificateInvalid,
            else => error.TlsHandshakeFailed,
        };
    };
    if (r.ssl_negotiation == .direct and c.tls.?.alpn_protocol == null) {
        c.tls = null;
        return error.DirectSslWithoutAlpn;
    }
    const certs = c.tls_info.peerCertificates();
    if (certs.len > 0) c.peer_certificate = try c.gpa.dupe(u8, certs[0]);
}

const StartupOutcome = enum { ready, refused, cannot_connect_now };

fn runStartup(c: *Conn, r: *const config.Resolved, options: Options, hi: usize, d: *Diagnostic) Error!StartupOutcome {
    var arena: std.heap.ArenaAllocator = .init(c.gpa);
    defer arena.deinit();
    const params = try startupParams(arena.allocator(), r, options.env);
    var s = startup.Startup.init(c.gpa, .{
        .params = params,
        .max_protocol = r.max_protocol,
        .min_protocol = r.min_protocol,
        .password = r.password(hi),
        .allowed = r.allowed_auth,
        .channel_binding = switch (r.channel_binding) {
            .disable => .disable,
            .prefer => .prefer,
            .require => .require,
        },
        .io = c.io,
        .scram_limits = options.scram_limits,
    });
    defer s.deinit();
    const w = c.writer();
    s.begin(w) catch |e| return fail(c, e);
    c.flush() catch return fail(c, error.ConnectionLost);
    while (true) {
        const msg = readMessage(c.reader(), s.auth_ok) catch |e| return fail(c, e);
        const ev = s.handle(msg, w) catch |e| {
            if (e == error.ServerError) {
                const se = s.serverError().?;
                d.setServerError(se);
                if (!s.auth_ok) {
                    if (std.mem.eql(u8, se.code, "57P03")) return .cannot_connect_now;
                    return .refused;
                }
            }
            return fail(c, e);
        };
        c.flush() catch return fail(c, error.ConnectionLost);
        switch (ev) {
            .more, .notice => {},
            .ready => break,
        }
    }
    c.protocol = s.protocol;
    c.backend_pid = s.backend_pid;
    c.cancel_key_len = s.cancel_key_len;
    @memcpy(c.cancel_key_buf[0..s.cancel_key_len], s.cancelKey());
    c.transaction_status = s.transaction_status;
    c.auth_method = s.method;
    c.parameters = s.parameters;
    s.parameters = .empty;
    return .ready;
}

fn readMessage(rd: *Reader, authenticated: bool) Error!wire.Backend {
    const h = rd.takeArray(frame.header_len) catch return error.ConnectionLost;
    const hdr = frame.parseHeader(h) catch return error.ProtocolViolation;
    const limit: u32 = if (authenticated) max_startup_message else switch (hdr.tag) {
        'E' => max_error_message,
        else => max_auth_message,
    };
    if (hdr.payload_len > limit - 4) return error.ProtocolViolation;
    const payload = rd.take(hdr.payload_len) catch return error.ConnectionLost;
    return wire.decode(.{ .tag = hdr.tag, .payload = payload }) catch error.ProtocolViolation;
}

/// The startup parameters, as libpq builds its startup packet: user,
/// database, replication, options, application_name (else the fallback),
/// client_encoding, then PGDATESTYLE / PGTZ / PGGEQO unless "default".
fn startupParams(a: Allocator, r: *const config.Resolved, env: config.Environment) Allocator.Error![]wire.StartupParam {
    var list: std.ArrayList(wire.StartupParam) = .empty;
    const fixed = [_][2][]const u8{
        .{ "user", "user" },
        .{ "database", "dbname" },
        .{ "replication", "replication" },
        .{ "options", "options" },
    };
    for (fixed) |f| if (nonEmpty(r.get(f[1]))) |v| try list.append(a, .{ .name = f[0], .value = v });
    if (r.get("application_name") orelse r.get("fallback_application_name")) |v| if (v.len > 0)
        try list.append(a, .{ .name = "application_name", .value = v });
    if (nonEmpty(r.get("client_encoding"))) |v| try list.append(a, .{ .name = "client_encoding", .value = v });
    const env_opts = [_][2][]const u8{ .{ "PGDATESTYLE", "datestyle" }, .{ "PGTZ", "timezone" }, .{ "PGGEQO", "geqo" } };
    for (env_opts) |e| if (env.getenvFn(env.ctx, e[0])) |v| {
        if (!std.ascii.eqlIgnoreCase(v, "default")) try list.append(a, .{ .name = e[1], .value = v });
    };
    return list.toOwnedSlice(a);
}

fn parsePort(p: ?[]const u8) error{ InvalidPort, OutOfRange }!u16 {
    const s = nonEmpty(p) orelse return default_port;
    const n = std.fmt.parseInt(i64, std.mem.trim(u8, s, " \t\n\r\x0b\x0c"), 10) catch return error.InvalidPort;
    if (n < 1 or n > 65535) return error.OutOfRange;
    return @intCast(n);
}

fn connectTimeout(r: *const config.Resolved) Error!std.Io.Timeout {
    const s = nonEmpty(r.get("connect_timeout")) orelse return .none;
    const n = std.fmt.parseInt(i64, std.mem.trim(u8, s, " \t\n\r\x0b\x0c"), 10) catch return error.InvalidConnectTimeout;
    if (n <= 0) return .none;
    return .{ .duration = .{ .raw = .fromSeconds(n), .clock = .awake } };
}

fn shuffle(io: std.Io, comptime T: type, items: []T) void {
    var seed: [8]u8 = undefined;
    io.random(&seed);
    var prng: std.Random.DefaultPrng = .init(std.mem.readInt(u64, &seed, .little));
    prng.random().shuffle(T, items);
}

fn nonEmpty(v: ?[]const u8) ?[]const u8 {
    const s = v orelse return null;
    return if (s.len == 0) null else s;
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "Methods: libpq's order per sslmode; a Unix socket is plaintext only" {
    const Case = struct { mode: config.SslMode, unix: bool, want: []const Method };
    for ([_]Case{
        .{ .mode = .disable, .unix = false, .want = &.{.plaintext} },
        .{ .mode = .allow, .unix = false, .want = &.{ .plaintext, .ssl } },
        .{ .mode = .prefer, .unix = false, .want = &.{ .ssl, .plaintext } },
        .{ .mode = .require, .unix = false, .want = &.{.ssl} },
        .{ .mode = .verify_ca, .unix = false, .want = &.{.ssl} },
        .{ .mode = .verify_full, .unix = false, .want = &.{.ssl} },
        .{ .mode = .verify_full, .unix = true, .want = &.{.plaintext} },
        .{ .mode = .prefer, .unix = true, .want = &.{.plaintext} },
    }) |case| {
        var m = Methods.init(case.mode, case.unix);
        for (case.want) |want| {
            const got = m.next().?;
            try testing.expectEqual(want, got);
            m.failed.insert(got);
        }
        try testing.expectEqual(@as(?Method, null), m.next());
    }
}

test "sniName: libpq's rule, and sslsni=0" {
    var r: config.Resolved = undefined;
    r.values = @splat(null);
    try testing.expectEqualStrings("db.example.com", sniName(&r, "db.example.com"));
    try testing.expectEqualStrings("", sniName(&r, "127.0.0.1"));
    try testing.expectEqualStrings("", sniName(&r, "1.2.3"));
    try testing.expectEqualStrings("", sniName(&r, "::1"));
    try testing.expectEqualStrings("", sniName(&r, "fe80::1%eth0"));
    try testing.expectEqualStrings("1a.example", sniName(&r, "1a.example"));
    try testing.expectEqualStrings("", sniName(&r, null));
    r.values[@import("conninfo.zig").optionIndex("sslsni").?] = "0";
    try testing.expectEqualStrings("", sniName(&r, "db.example.com"));
}

test "parsePort: default, range, garbage" {
    try testing.expectEqual(@as(u16, 5432), try parsePort(null));
    try testing.expectEqual(@as(u16, 5432), try parsePort(""));
    try testing.expectEqual(@as(u16, 6543), try parsePort(" 6543 "));
    try testing.expectError(error.OutOfRange, parsePort("0"));
    try testing.expectError(error.OutOfRange, parsePort("65536"));
    try testing.expectError(error.InvalidPort, parsePort("54x"));
}

test "addPemCertificates: the test CA, other blocks skipped, a bad block refused" {
    const ca = @embedFile("testdata/tls/ca.pem");
    var b: Certificate.Bundle = .empty;
    defer b.deinit(testing.allocator);
    const mixed = "junk\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" ++ ca;
    try testing.expectEqual(@as(usize, 1), try addPemCertificates(&b, testing.allocator, mixed, 0));
    // The same certificate again adds nothing.
    try testing.expectEqual(@as(usize, 0), try addPemCertificates(&b, testing.allocator, ca, 0));
    try testing.expectError(error.InvalidPem, addPemCertificates(&b, testing.allocator, "-----BEGIN CERTIFICATE-----\n!!!!\n", 0));
}
