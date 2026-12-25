// SPDX-License-Identifier: MIT

//! One connection of a `Client`: the socket, TLS, the HTTP/2 session, and the
//! task that reads it.
//!
//! The task that dials a connection stays its only reader
//! (`h2_client.Session.poll`), so a GOAWAY, a PING of the server and the end
//! of the connection are seen when they come, with or without a call. The
//! calls run on other tasks, each of which holds the session's `Sync` only
//! while it looks or writes.
//!
//! What nobody can wait out here is a write: a peer that takes nothing leaves
//! the writer in the socket, and with it the session's lock. So writers leave
//! the time they began in `write_since`, and the client's watch task ends a
//! connection whose write has stood still, or whose server has been silent
//! past the keepalive timeout, by shutting the socket down (`kill`). That needs
//! no lock and wakes the reader and the writer alike.

const std = @import("std");
const http = @import("http");
const tlsclient = @import("tlsclient");
const call_mod = @import("call.zig");
const target_mod = @import("target.zig");

const Io = std.Io;
const net = Io.net;
const Allocator = std.mem.Allocator;
const Reader = Io.Reader;
const Writer = Io.Writer;
const h2c = http.h2_client;
const tls = tlsclient;
const Address = target_mod.Address;

/// TLS for a `Client`: the server has to choose `h2` by ALPN, as gRPC wants.
pub const Tls = struct {
    trust: Trust = .system,
    /// The name the server's certificate has to carry; null: the host of the
    /// authority (`ClientOptions.authority`, else the target). Never a name
    /// or address a resolver gave.
    server_name: ?[]const u8 = null,
    /// The client's own certificate, for a server that asks for one.
    client_auth: ?tls.Client.ClientAuth = null,

    pub const Trust = union(enum) {
        /// The system's certificate store, read once, at the first dial.
        system,
        /// A bundle of the caller's, borrowed: it must outlive the client.
        bundle: *http.Client.CaBundle,
        /// Any certificate. For tests: whoever is on the way can read all.
        insecure_no_verify,
    };
};

pub const DialError = net.IpAddress.ConnectError || tls.Client.InitError || h2c.Error || error{
    /// The server did not choose `h2` by ALPN.
    NoHttp2,
    CertificateBundleLoadFailure,
    EntropyUnavailable,
};

/// What every connection of a client has in common.
pub const Config = struct {
    gpa: Allocator,
    io: Io,
    tls: ?Tls,
    server_name: []const u8,
    authority: []const u8,
    /// The system store of `Tls.trust == .system`, the client's.
    system_ca: *http.Client.CaBundle,
    call: call_mod.Options,
    h2: h2c.Options,
    read_buffer_size: usize,
    write_buffer_size: usize,
};

/// The longest piece handed to the socket at once: a peer that has taken none
/// of it within `write_timeout_ms` is stuck, however large the message is.
const write_piece = 64 * 1024;

pub const Conn = struct {
    gpa: Allocator,
    io: Io,
    address: Address,
    stream: net.Stream,
    sr: net.Stream.Reader,
    sw: net.Stream.Writer,
    /// std's socket writer, under `write_since` and `write_piece`.
    std_sw: *const Writer.VTable,
    tls_client: ?tls.Client = null,
    slab: []u8,
    /// The session's writer: its flush goes through TLS to the socket.
    out: Writer = .{ .vtable = &.{ .drain = outDrain, .flush = outFlush }, .buffer = &.{} },
    session: h2c.Session = undefined,
    sync: h2c.Session.Sync,
    /// What the calls of this connection run on.
    channel: call_mod.Channel,

    // ── the client's lock ──
    /// The reading task's own, and one for each call.
    refs: u32 = 1,
    /// Calls with a stream here.
    active: u32 = 0,
    /// Who hands it out to calls; null: nobody any more (GOAWAY, a loss, an
    /// address that is no longer wanted), it ends with its last call.
    owner: ?*anyopaque = null,
    /// A connection lost before this without having answered a call counts as
    /// a failed dial (`nowMs`).
    proven_at: i64 = 0,

    // ── anybody's ──
    /// The server's SETTINGS_MAX_CONCURRENT_STREAMS as last seen.
    limit: std.atomic.Value(u32) = .init(std.math.maxInt(u32)),
    /// A response head came: the server is one that works.
    answered: std.atomic.Value(bool) = .init(false),
    killed: std.atomic.Value(bool) = .init(false),
    /// `nowMs` of the last octets read, and of the start of a socket write
    /// that has not returned (0: none).
    last_read: std.atomic.Value(i64),
    write_since: std.atomic.Value(i64) = .init(0),

    // ── the watch task's ──
    /// When the PING that waits for a sign of life was due; with the client's
    /// lock, as the next one.
    ping_at: ?i64 = null,
    /// Why the watch task ended it: a string constant.
    why: ?[]const u8 = null,

    /// Connect, TLS with ALPN `h2`, HTTP/2 preface, and the server's SETTINGS:
    /// what comes back is READY. Blocks; bound it from outside by canceling.
    pub fn open(cfg: *const Config, address: Address) DialError!*Conn {
        const gpa = cfg.gpa;
        const io = cfg.io;
        const record = tls.Client.min_buffer_len;
        const sock_r, const sock_w, const plain_r, const plain_w = if (cfg.tls != null)
            .{ record, record, record + cfg.read_buffer_size, cfg.write_buffer_size }
        else
            .{ cfg.read_buffer_size, cfg.write_buffer_size, 0, 0 };

        const conn = try gpa.create(Conn);
        errdefer gpa.destroy(conn);
        const slab = try gpa.alloc(u8, sock_r + sock_w + plain_r + plain_w);
        errdefer gpa.free(slab);

        // `.timeout` stays none: `Io.Threaded` has not implemented it.
        const stream = try address.connect(io, .{ .mode = .stream, .timeout = .none });
        errdefer stream.close(io);
        // A message goes out in small writes (head, prefix, payload): without
        // this each call can wait for a delayed ACK.
        if (@TypeOf(stream.socket.handle) == std.posix.socket_t) http.Server.setTcpNoDelay(stream.socket.handle);

        conn.* = .{
            .gpa = gpa,
            .io = io,
            .address = address,
            .stream = stream,
            .sr = stream.reader(io, slab[0..sock_r]),
            .sw = stream.writer(io, slab[sock_r..][0..sock_w]),
            .std_sw = undefined,
            .slab = slab,
            .sync = .init(io),
            .channel = undefined,
            .last_read = .init(nowMs(io)),
        };
        // The interfaces find their owners by address: only from here on.
        conn.std_sw = conn.sw.interface.vtable;
        conn.sw.interface.vtable = &.{ .drain = socketDrain };
        if (cfg.tls) |*t| try conn.startTls(cfg, t, slab[sock_r + sock_w ..][0..plain_r], slab[sock_r + sock_w + plain_r ..]);

        conn.session = try h2c.Session.init(gpa, conn.plainReader(), &conn.out, cfg.h2);
        errdefer conn.session.deinit();
        conn.session.share(&conn.sync);
        conn.channel = .{
            .gpa = gpa,
            .session = &conn.session,
            .sync = &conn.sync,
            .authority = cfg.authority,
            .options = cfg.call,
        };
        // Hooks run once for a call, not once for an attempt: `Client` calls them.
        conn.channel.options.interceptors = &.{};
        conn.channel.options.scheme = if (cfg.tls != null) "https" else "http";

        // READY is "the connection works", not "somebody accepted a socket".
        conn.sync.lock();
        defer conn.sync.unlock();
        _ = conn.session.offersConnect(null) catch |err| {
            if (conn.sr.err) |e| if (e == error.Canceled) return error.Canceled;
            return err;
        };
        conn.note();
        return conn;
    }

    fn startTls(conn: *Conn, cfg: *const Config, t: *const Tls, read_buffer: []u8, write_buffer: []u8) DialError!void {
        const io = conn.io;
        const ca: ?*http.Client.CaBundle = switch (t.trust) {
            .system => cfg.system_ca,
            .bundle => |b| b,
            .insecure_no_verify => null,
        };
        if (t.trust == .system) cfg.system_ca.load(cfg.gpa, io) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            else => error.CertificateBundleLoadFailure,
        };
        var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
        // No fallback to a weak seed: this makes key shares.
        io.randomSecure(&entropy) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            else => error.EntropyUnavailable,
        };
        defer std.crypto.secureZero(u8, &entropy);
        conn.tls_client = @as(tls.Client, undefined);
        errdefer conn.tls_client = null;
        tls.Client.initInto(&conn.tls_client.?, &conn.sr.interface, &conn.sw.interface, .{
            .host = if (ca == null) .no_verification else .{ .explicit = cfg.server_name },
            .ca = if (ca) |b| .{ .bundle = .{ .gpa = cfg.gpa, .io = io, .lock = &b.lock, .bundle = &b.bundle } } else .no_verification,
            .read_buffer = read_buffer,
            .write_buffer = write_buffer,
            .entropy = &entropy,
            .realtime_now = Io.Clock.real.now(io),
            // HTTP/2 frames and END_STREAM tell a cut stream from an ended one.
            .allow_truncation_attacks = true,
            .alpn_protocols = &.{"h2"},
            .client_auth = t.client_auth,
        }) catch |err| {
            if (conn.sr.err) |e| if (e == error.Canceled) return error.Canceled;
            if (conn.sw.err) |e| if (e == error.Canceled) return error.Canceled;
            return err;
        };
        const chosen = conn.tls_client.?.alpn_protocol orelse return error.NoHttp2;
        if (!std.mem.eql(u8, chosen, "h2")) return error.NoHttp2;
    }

    /// The last reference is gone.
    pub fn destroy(conn: *Conn) void {
        const gpa = conn.gpa;
        conn.session.deinit();
        conn.stream.close(conn.io);
        gpa.free(conn.slab);
        gpa.destroy(conn);
    }

    /// End the connection from any task: whoever reads or writes it fails.
    pub fn kill(conn: *Conn) void {
        if (conn.killed.swap(true, .acq_rel)) return;
        conn.stream.shutdown(conn.io, .both) catch {};
    }

    /// GOAWAY and close_notify when nobody is writing, then `kill`.
    pub fn sayGoodbye(conn: *Conn) void {
        if (!conn.killed.load(.acquire) and conn.sync.mutex.tryLock()) {
            defer conn.sync.unlock();
            conn.session.shutdown();
            if (conn.tls_client) |*t| {
                t.end() catch {};
                conn.sw.interface.flush() catch {};
            }
        }
        conn.kill();
    }

    /// PING, to be waited for by `last_read`. On a task of its own: it may
    /// have to wait for the session's lock and for the socket.
    pub fn ping(conn: *Conn) void {
        conn.sync.lock();
        defer conn.sync.unlock();
        conn.session.ping();
    }

    /// Take over what `active`'s users look at without the session's lock.
    pub fn note(conn: *Conn) void {
        conn.last_read.store(nowMs(conn.io), .release);
        conn.limit.store(conn.session.conn.remote_settings.max_concurrent_streams orelse std.math.maxInt(u32), .release);
    }

    fn plainReader(conn: *Conn) *Reader {
        return if (conn.tls_client) |*t| &t.reader else &conn.sr.interface;
    }

    fn outDrain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const conn: *Conn = @alignCast(@fieldParentPtr("out", w));
        const plain = if (conn.tls_client) |*t| &t.writer else &conn.sw.interface;
        return plain.writeSplat(data, splat);
    }

    /// TLS's own flush only seals records into the socket's buffer.
    fn outFlush(w: *Writer) Writer.Error!void {
        const conn: *Conn = @alignCast(@fieldParentPtr("out", w));
        if (conn.tls_client) |*t| try t.writer.flush();
        try conn.sw.interface.flush();
    }

    fn socketDrain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const sw: *net.Stream.Writer = @alignCast(@fieldParentPtr("interface", w));
        const conn: *Conn = @alignCast(@fieldParentPtr("sw", sw));
        // The writer is a call's task, the connection is everybody's: canceled
        // in the middle of a frame it would take all other calls with it. The
        // cancelation waits until the write is over, which `kill` bounds.
        const was = conn.io.swapCancelProtection(.blocked);
        defer _ = conn.io.swapCancelProtection(was);
        conn.write_since.store(nowMs(conn.io), .release);
        defer conn.write_since.store(0, .release);
        if (data[0].len > write_piece) return conn.std_sw.drain(w, &.{data[0][0..write_piece]}, 1);
        return conn.std_sw.drain(w, data[0..1], if (data.len == 1) splat else 1);
    }
};

/// Milliseconds of the monotonic clock; never 0, which means "none" above.
pub fn nowMs(io: Io) i64 {
    return @max(1, Io.Clock.awake.now(io).toMilliseconds());
}
