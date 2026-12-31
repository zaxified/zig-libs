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
const Early = @import("Server.zig").StreamOptions.Early;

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

/// A `tlsserver` replay guard behind a lock, for a configuration that takes
/// 0-RTT (`Options.config.early_data`). The server runs each connection's
/// handshake on that connection's task, so the guard is asked by several at
/// once, and one over a plain strike register
/// (`tlsserver.server.strikeRegisterGuard`) has no lock of its own. Wrap it:
/// `.replay = lock.guard()`. It lives as long as the configuration does.
pub const ReplayLock = struct {
    io: std.Io,
    /// The guard that decides; asked by one task at a time.
    inner: tlsserver.server.ReplayGuard,
    mutex: std.Io.Mutex = .init,

    pub fn guard(l: *ReplayLock) tlsserver.server.ReplayGuard {
        return .{ .ctx = l, .admit = admit };
    }

    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const l: *ReplayLock = @ptrCast(@alignCast(ctx.?));
        l.mutex.lockUncancelable(l.io);
        defer l.mutex.unlock(l.io);
        return l.inner.admit(l.inner.ctx, ticket, now_ms);
    }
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
    s: *Session,
    writer: Writer,

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const a: *AppWriter = @alignCast(@fieldParentPtr("writer", w));
        try a.s.put(&.{w.buffer[0..w.end]}, 1);
        w.end = 0;
        try a.s.put(data, splat);
        return Writer.countSplat(data, splat);
    }

    fn flush(w: *Writer) Writer.Error!void {
        const a: *AppWriter = @alignCast(@fieldParentPtr("writer", w));
        try Writer.defaultFlush(w);
        try a.s.push();
    }
};

/// One connection's TLS state, heap-allocated (the connection must not move).
pub const Session = struct {
    gpa: std.mem.Allocator,
    cfg: tlsserver.Config,
    csprng: std.Random.DefaultCsprng,
    io: std.Io,
    /// Held while the connection seals or opens (`tlsserver.Connection.guard`),
    /// and without `share` also while it sends.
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

    // ── after `share`: sealed under the mutex, sent outside it ───────────
    //
    // The connection "sends" into `queue` while a task writes. That task puts
    // it on the transport once the mutex is free, so whoever reads never waits
    // for a peer that takes nothing. `queue` is filled under the mutex, in the
    // order of sealing, and emptied by one task.

    /// The transport, unbuffered then; null before `share`.
    raw: ?*Writer = null,
    /// The connection's `output`: `out_buf` is its buffer.
    relay: Writer = undefined,
    /// Sealed records that wait for the writing task. Under the mutex.
    queue: std.ArrayList(u8) = .empty,
    /// The records that task is sending. Its own.
    batch: std.ArrayList(u8) = .empty,
    /// From the first octets of a flush to its end: `queue` has somebody to
    /// send it. Changed by the writing task alone, under the mutex.
    writing: bool = false,
    /// A send failed, perhaps in the middle of a record: none follows. Under
    /// the mutex.
    failed: bool = false,

    /// Sealed octets after which the writing task sends before it seals more.
    const batch_max = 32 * 1024;
    /// What the reading task may add to `queue` (a KeyUpdate answer, an alert:
    /// tens of octets each) while a send waits. A peer that asks for more and
    /// takes none of it loses the connection.
    const late_max = 16 * 1024;
    /// What the writing task itself leads to: less than a batch, a piece of its
    /// data of the same length, the record that was open.
    const queue_max = 2 * batch_max + tlsserver.server.full_record_output_len + late_max;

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
        return s;
    }

    pub fn destroy(s: *Session) void {
        if (s.started) s.conn.deinit();
        s.queue.deinit(s.gpa); // sealed records: nothing to wipe
        s.batch.deinit(s.gpa);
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
    ///
    /// With `early_data` in the configuration and a client that resumes with
    /// 0-RTT it returns before the client's Finished: what the reader hands
    /// out then is early data, what the writer sends goes out ahead of the
    /// handshake's end, and `early` says so until a later read has taken the
    /// Finished.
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
            .s = s,
            .writer = .{ .vtable = &.{ .drain = AppWriter.drain, .flush = AppWriter.flush }, .buffer = write_buf },
        };
        return s.conn.server.alpnProtocol();
    }

    /// `Server.StreamOptions.early` of this connection: true while the
    /// client's Finished is not verified, which is the time its requests are
    /// early data. Asked by the task that reads (the one that moves the
    /// handshake on), after `handshake`.
    pub fn early(s: *Session) Early {
        return .{ .ctx = s, .pending = earlyPending };
    }

    fn earlyPending(ctx: ?*anyopaque) bool {
        const s: *Session = @ptrCast(@alignCast(ctx.?));
        // Under the connection's guard: once `share` was called, a writer on
        // another task that fails changes the state this reads.
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        return !s.conn.server.isConnected();
    }

    /// From here on the connection may be read by one task and written by
    /// another at the same time, and a send that waits does not stop the
    /// reading. Called when `handshake` has returned, before there is a second
    /// task; with 0-RTT that is before the client's Finished, so what the
    /// reading task sends when the handshake completes under it (the
    /// NewSessionTickets) goes this way too. Writers take turns, as ever, and
    /// flush when they are done. Costs a
    /// copy of the sealed octets and a list for them (up to about 80 KiB, for
    /// flushes that long; it stays), and a second, short one while the reading
    /// task has something to say during a send.
    pub fn share(s: *Session) void {
        const raw = s.conn.output;
        std.debug.assert(raw.end == 0);
        s.raw = raw;
        s.relay = .{ .vtable = &.{ .drain = relayDrain, .flush = relayFlush }, .buffer = raw.buffer };
        raw.buffer = &.{};
        s.conn.output = &s.relay;
    }

    /// Seal `data`, its last slice `splat` times; send whole batches of it.
    fn put(s: *Session, data: []const []const u8, splat: usize) Writer.Error!void {
        if (s.raw == null) return s.conn.append(data, splat) catch return error.WriteFailed;
        try s.beginWriting();
        for (data, 1..) |bytes, i| for (0..if (i == data.len) splat else 1) |_| {
            var rest = bytes;
            while (rest.len != 0) {
                const n = @min(rest.len, batch_max);
                s.conn.append(&.{rest[0..n]}, 1) catch return s.stopWriting();
                rest = rest[n..];
                try s.sendQueue(.when_long);
            }
        };
    }

    /// Seal the last record and send everything.
    fn push(s: *Session) Writer.Error!void {
        if (s.raw == null) return s.conn.flush() catch return error.WriteFailed;
        try s.beginWriting();
        s.conn.flush() catch return s.stopWriting();
        try s.sendQueue(.all);
    }

    /// The connection could not take the data. The writing task is done for, and
    /// says so, or what the reading task has to say later would wait in `queue`
    /// for nobody. What is sealed goes first: a record behind a gap is no record.
    fn stopWriting(s: *Session) Writer.Error {
        s.sendQueue(.all) catch {};
        return error.WriteFailed;
    }

    fn beginWriting(s: *Session) Writer.Error!void {
        if (s.writing) return;
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        if (s.failed) return error.WriteFailed;
        s.writing = true;
    }

    /// `all`: until the queue is empty, and then nobody writes any more.
    fn sendQueue(s: *Session, how: enum { when_long, all }) Writer.Error!void {
        const raw = s.raw.?;
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        while (s.queue.items.len >= @as(usize, if (how == .all) 1 else batch_max)) {
            std.mem.swap(std.ArrayList(u8), &s.queue, &s.batch);
            s.mutex.unlock(s.io);
            const sent = send(raw, s.batch.items);
            s.mutex.lockUncancelable(s.io);
            s.batch.clearRetainingCapacity();
            if (s.queue.capacity == 0) std.mem.swap(std.ArrayList(u8), &s.queue, &s.batch);
            sent catch |err| {
                s.failed = true;
                return err;
            };
        }
        if (how == .when_long) return;
        s.writing = false;
        s.batch.clearAndFree(s.gpa);
    }

    fn send(raw: *Writer, bytes: []const u8) Writer.Error!void {
        try raw.writeAll(bytes);
        try raw.flush();
    }

    /// The connection sends its records, with the mutex held.
    fn relayFlush(w: *Writer) Writer.Error!void {
        const s: *Session = @alignCast(@fieldParentPtr("relay", w));
        if (s.failed) return error.WriteFailed;
        if (!s.writing) {
            // The reading task, and nobody else is sending.
            send(s.raw.?, w.buffered()) catch |err| {
                s.failed = true;
                return err;
            };
        } else {
            if (s.queue.items.len > queue_max) return error.WriteFailed;
            s.queue.appendSlice(s.gpa, w.buffered()) catch return error.WriteFailed;
        }
        w.end = 0;
    }

    /// The connection fills the buffer itself and only ever flushes.
    fn relayDrain(_: *Writer, _: []const []const u8, _: usize) Writer.Error!usize {
        return error.WriteFailed;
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

/// A session with no connection behind it: what `destroy` and the relay need.
fn bareSession(gpa: std.mem.Allocator, io: std.Io) !*Session {
    const s = try gpa.create(Session);
    s.* = .{
        .gpa = gpa,
        .io = io,
        .cfg = undefined,
        .csprng = std.Random.DefaultCsprng.init(@splat(0)),
        .in_buf = try gpa.alloc(u8, 1),
        .out_buf = try gpa.alloc(u8, 1),
        .joiner = try gpa.alloc(u8, 1),
    };
    return s;
}

test "TLS session: what the reader adds while a send waits has a limit" {
    const s = try bareSession(std.testing.allocator, std.testing.io);
    defer s.destroy();
    s.writing = true;
    var one: [1]u8 = undefined;
    s.relay = .{ .vtable = &.{ .drain = Session.relayDrain, .flush = Session.relayFlush }, .buffer = &one };
    try s.queue.appendNTimes(s.gpa, 0, Session.queue_max);
    // At the limit a record is still taken, over it none.
    try s.relay.writeByte(1);
    try s.relay.flush();
    try std.testing.expectEqual(Session.queue_max + 1, s.queue.items.len);
    try s.relay.writeByte(2);
    try std.testing.expectError(error.WriteFailed, s.relay.flush());
    try std.testing.expectEqual(Session.queue_max + 1, s.queue.items.len);
}

test "TLS session: the list of a send that failed is freed with the connection" {
    const s = try bareSession(std.testing.allocator, std.testing.io);
    errdefer s.destroy();
    try s.batch.ensureTotalCapacity(s.gpa, 100);
    s.destroy(); // the testing allocator sees what stays
}
