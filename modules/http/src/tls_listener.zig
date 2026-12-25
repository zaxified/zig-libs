// SPDX-License-Identifier: MIT

//! The TLS side of `Server`'s native HTTPS listener (`Options.tls`): one
//! `tlsserver.Connection` per accepted socket, with the buffers it needs, and
//! two small adapters that give the serving loops a reader and a writer that
//! have no record boundary to trip over.
//!
//! `tlsserver`'s own `reader()` / `writer()` are zero-copy: they cannot hand
//! out more contiguous octets than one record holds, which is a limit a
//! request head spread over two records, or a chunk line cut by a record
//! boundary, would hit. The adapters here have a buffer of their own and pull
//! (or push) record by record through `stream` / `drain`, which cross records.

const std = @import("std");
const tlsserver = @import("tlsserver");
const burn = @import("burn.zig");

const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// `Server.Options.tls`.
pub const Options = struct {
    /// The TLS configuration every connection starts from (certificate or
    /// selector, suites, ALPN, tickets, client authentication, ...). Its
    /// `random` is replaced by a per-connection CSPRNG seeded from the OS,
    /// whatever it holds. `alpn_protocols` decides the HTTP version: `h2`
    /// negotiated means HTTP/2 over TLS with the server's handler, anything
    /// else (or no ALPN) HTTP/1.1; leave `h2` out to serve only HTTP/1.1.
    config: *const tlsserver.Config,
    /// The size of the per-connection TLS output buffer (it holds the first
    /// handshake flight: `tlsserver.server.minOutputLen`). 0 = derived from a
    /// fixed certificate, and 48 KiB for a certificate selector (set it from
    /// `minOutputLen` of the largest key the selector can pick).
    output_buffer_len: usize = 0,
};

/// A reader over the application data of a `tlsserver.Connection`, with a
/// buffer of its own.
pub const AppReader = struct {
    conn: *tlsserver.Connection,
    reader: Reader,

    fn streamFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const a: *AppReader = @alignCast(@fieldParentPtr("reader", r));
        return a.conn.reader().stream(w, limit);
    }
};

/// A writer that seals what it is given into `tlsserver.Connection`'s records.
/// Not through `Connection.writer`: under an h2 dispatcher the handlers write
/// on other threads than the one that reads, which only `append` allows.
pub const AppWriter = struct {
    conn: *tlsserver.Connection,
    writer: Writer,

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const a: *AppWriter = @alignCast(@fieldParentPtr("writer", w));
        a.conn.append(&.{w.buffer[0..w.end]}, 1) catch return error.WriteFailed;
        w.end = 0;
        a.conn.append(data, splat) catch return error.WriteFailed;
        return Writer.countSplat(data, splat);
    }

    fn flush(w: *Writer) Writer.Error!void {
        const a: *AppWriter = @alignCast(@fieldParentPtr("writer", w));
        try Writer.defaultFlush(w);
        a.conn.flush() catch return error.WriteFailed;
    }
};

/// One connection's TLS state, heap-allocated (the connection must not move).
pub const Session = struct {
    gpa: std.mem.Allocator,
    cfg: tlsserver.Config,
    csprng: std.Random.DefaultCsprng,
    io: std.Io,
    /// Held while the connection seals or opens (`tlsserver.Connection.guard`).
    mutex: std.Io.Mutex = .init,
    /// What the raw transport reads into / writes from (the server's TLS
    /// record buffers): the `TimeoutReader`'s and `TimeoutWriter`'s buffers.
    in_buf: []u8,
    out_buf: []u8,
    joiner: []u8,
    conn: tlsserver.Connection = undefined,
    app_in: AppReader = undefined,
    app_out: AppWriter = undefined,
    started: bool = false,

    /// The connection's CSPRNG is seeded here: the seed and the keystream
    /// `ChaCha.init` derives from it are wiped from the stack before return
    /// (on every path), as the session keys they decide.
    pub fn create(gpa: std.mem.Allocator, io: std.Io, o: Options) !*Session {
        const s = createBody(gpa, io, o) catch |e| {
            burn.stack(create_stack_burn);
            return e;
        };
        burn.stack(create_stack_burn);
        return s;
    }

    /// Deeper than `createBody`'s frames reach (`stackprobe_test.zig` measures
    /// them: under 1 KiB on x86-64 ReleaseFast).
    const create_stack_burn = 4096;

    noinline fn createBody(gpa: std.mem.Allocator, io: std.Io, o: Options) !*Session {
        const s = try gpa.create(Session);
        errdefer gpa.destroy(s);
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        try io.randomSecure(&seed);
        const out_len = if (o.output_buffer_len != 0) o.output_buffer_len else switch (o.config.certificate) {
            .fixed => |ck| @max(tlsserver.server.full_record_output_len, tlsserver.server.minOutputLen(o.config, ck)),
            .select => 48 * 1024,
        };
        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        errdefer gpa.free(in_buf);
        const out_buf = try gpa.alloc(u8, out_len);
        errdefer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        errdefer gpa.free(joiner);
        s.* = .{
            .gpa = gpa,
            .io = io,
            .cfg = o.config.*,
            .csprng = std.Random.DefaultCsprng.init(seed),
            .in_buf = in_buf,
            .out_buf = out_buf,
            .joiner = joiner,
        };
        s.cfg.random = s.csprng.random();
        // No 0-RTT on this listener (`Server.Options.tls`). `bind` refuses such
        // a config; this holds against one set or swapped in afterwards.
        s.cfg.early_data = null;
        return s;
    }

    pub fn destroy(s: *Session) void {
        if (s.started) s.conn.deinit();
        std.crypto.secureZero(u8, s.joiner);
        s.gpa.free(s.joiner);
        s.gpa.free(s.in_buf);
        s.gpa.free(s.out_buf);
        const gpa = s.gpa;
        // The CSPRNG's state decides the connection's handshake randomness;
        // `s.* = undefined` writes nothing in an optimized build.
        std.crypto.secureZero(u8, std.mem.asBytes(&s.csprng));
        s.* = undefined;
        gpa.destroy(s);
    }

    /// Run the handshake over `raw_in` / `raw_out` (buffers `in_buf` /
    /// `out_buf`), and set the adapters up over `read_buf` / `write_buf`.
    /// Returns the negotiated ALPN protocol, borrowed from the connection.
    pub fn handshake(s: *Session, raw_in: *Reader, raw_out: *Writer, read_buf: []u8, write_buf: []u8) !?[]const u8 {
        s.conn = tlsserver.Connection.init(&s.cfg, raw_in, raw_out, s.joiner);
        s.conn.guard = .{ .ctx = s, .lock = lock, .unlock = unlock };
        s.started = true;
        try s.conn.handshake();
        s.app_in = .{
            .conn = &s.conn,
            .reader = .{ .vtable = &.{ .stream = AppReader.streamFn }, .buffer = read_buf, .seek = 0, .end = 0 },
        };
        s.app_out = .{
            .conn = &s.conn,
            .writer = .{ .vtable = &.{ .drain = AppWriter.drain, .flush = AppWriter.flush }, .buffer = write_buf },
        };
        return s.conn.server.alpnProtocol();
    }

    fn lock(ctx: *anyopaque) void {
        const s: *Session = @ptrCast(@alignCast(ctx));
        s.mutex.lockUncancelable(s.io);
    }

    fn unlock(ctx: *anyopaque) void {
        const s: *Session = @ptrCast(@alignCast(ctx));
        s.mutex.unlock(s.io);
    }

    /// close_notify, best effort.
    pub fn close(s: *Session) void {
        if (!s.started) return;
        s.app_out.writer.flush() catch {};
        s.conn.close() catch {};
    }
};
