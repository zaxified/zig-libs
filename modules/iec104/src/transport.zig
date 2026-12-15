// SPDX-License-Identifier: MIT

//! The byte-stream seam both roles ride on, plus the two adapters onto it:
//! `TcpTransport` (a real socket, for demos and live interop) and
//! `LoopTransport` (an in-memory pipe, which is what makes a full
//! master-to-outstation round trip testable with no network at all).
//!
//! Keeping the seam in its own file is what lets `client` and `outstation`
//! share it without either importing the other.

const std = @import("std");
const apci = @import("apci.zig");

// Skip diagnostics are opt-in: `zig build test` must be silent on
// success (any stderr triggers the build runner's `failed command:`
// line even when the step succeeded), while the skip *count* still
// shows up in the summary regardless. Set ZIG_LIBS_VERBOSE_SKIP to any
// non-empty value to see the reasons. (std.posix.getenv doesn't exist
// in 0.16 — std.testing.environ + Environ.getPosix is the repo's
// existing env-read pattern for tests, see netconf's `envVar`.)
const testkit = @import("testkit");
const verboseSkip = testkit.verboseSkip;

pub const TransportError = error{
    /// The underlying byte stream failed while reading.
    ReadFailed,
    /// The underlying byte stream failed while writing.
    WriteFailed,
    /// The peer closed the stream.
    EndOfStream,
    /// The blocking operation was canceled through the `std.Io` cancellation
    /// protocol (`Future.cancel`). Surfaced instead of `ReadFailed`/
    /// `WriteFailed` so a caller can tell a canceled wait from a real
    /// transport failure.
    Canceled,
};

/// The byte-stream seam: one `read`, one `write`. `read` returning 0 means
/// "nothing available this round" and is **not** end of stream — that is
/// `error.EndOfStream` — and not a cancellation either, which is
/// `error.Canceled`. Conflating the three is what turns a canceled shutdown
/// into a caller that polls forever. A caller that wants a read timeout
/// implements it inside its own `read`; there is no timer thread here.
pub const Transport = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        read: *const fn (ctx: *anyopaque, buf: []u8) TransportError!usize,
        write: *const fn (ctx: *anyopaque, bytes: []const u8) TransportError!void,
    };

    pub fn read(self: Transport, buf: []u8) TransportError!usize {
        return self.vtable.read(self.ctx, buf);
    }

    pub fn write(self: Transport, bytes: []const u8) TransportError!void {
        return self.vtable.write(self.ctx, bytes);
    }
};

// ── optional real transport: IEC 104 over std.Io.net ───────────────────────
// Demo/interop convenience only — nothing in the codec, the state machine or
// the offline tests needs it.

/// The registered IEC 60870-5-104 TCP port (IANA `iec-104`).
pub const default_port: u16 = 2404;

/// `std.Io.Reader` over a stream whose underlying read can be bounded with a
/// timeout. The stock `Stream.Reader` has no timeout, and the readiness wait
/// this transport used to do with `poll(2)` on the raw descriptor is invisible
/// to any `std.Io` implementation but the one backed by the kernel: it is not
/// a cancellation point and no simulated clock or network can see it. A read
/// submitted through `io.operateTimeout` is both.
///
/// With `timeout_ms == null` a read waits as long as the peer takes. A read
/// that times out sets `timed_out` and fails with `ReadFailed`; every other
/// failure leaves its cause in `err` (`Canceled` included, which
/// `Io.Reader.Error` cannot carry).
const TimedReader = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    interface: std.Io.Reader,
    timeout_ms: ?u32 = null,
    timed_out: bool = false,
    err: ?std.Io.net.Stream.Reader.Error = null,

    fn init(stream: std.Io.net.Stream, io: std.Io, buffer: []u8) TimedReader {
        return .{
            .io = io,
            .stream = stream,
            .interface = .{
                .vtable = &.{ .stream = streamImpl, .readVec = readVec },
                .buffer = buffer,
                .seek = 0,
                .end = 0,
            },
        };
    }

    fn streamImpl(io_r: *std.Io.Reader, io_w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const dest = limit.slice(try io_w.writableSliceGreedy(1));
        var data: [1][]u8 = .{dest};
        const n = try readVec(io_r, &data);
        io_w.advance(n);
        return n;
    }

    fn readVec(io_r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
        const r: *TimedReader = @alignCast(@fieldParentPtr("interface", io_r));
        var iovecs: [8][]u8 = undefined;
        const dest_n, const data_size = try io_r.writableVector(&iovecs, data);
        const op: std.Io.Operation = .{ .net_read = .{
            .socket_handle = r.stream.socket.handle,
            .data = iovecs[0..dest_n],
        } };
        r.timed_out = false;
        const done = if (r.timeout_ms) |ms|
            r.io.operateTimeout(op, .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } })
        else
            r.io.operate(op);
        const result = done catch |e| {
            switch (e) {
                error.Timeout => r.timed_out = true,
                error.Canceled => r.err = error.Canceled,
                error.ConcurrencyUnavailable => r.err = error.SystemResources,
            }
            return error.ReadFailed;
        };
        const got = result.net_read catch |e| {
            r.err = e;
            return error.ReadFailed;
        };
        if (got.data_len == 0) return error.EndOfStream;
        if (got.data_len > data_size) {
            io_r.end += got.data_len - data_size;
            return data_size;
        }
        return got.data_len;
    }
};

/// Blocking TCP transport over `std.Io.net`, for demos and live interop.
///
/// It reads **one whole APDU per `read`**: two octets (start + length), then
/// exactly the octets the length field announces. That keeps the adapter from
/// over-reading into a buffer the caller cannot see, which a generic
/// "read whatever is available" adapter cannot avoid.
///
/// Pin the value in place before wrapping it: the persistent reader/writer
/// point into this struct's own buffers, so it must not be copied after the
/// first `read`/`write`. Set `SO_RCVTIMEO` via `setReadTimeout` if the caller
/// needs `poll` to return on an idle link instead of blocking.
pub const TcpTransport = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    rbuf: [4096]u8 = undefined,
    wbuf: [apci.max_apdu_len]u8 = undefined,
    reader: ?TimedReader = null,
    writer: ?std.Io.net.Stream.Writer = null,
    /// Milliseconds a read may wait before reporting "nothing this round".
    /// Null blocks indefinitely.
    read_timeout_ms: ?u32 = null,

    pub fn connect(io: std.Io, address: std.Io.net.IpAddress) !TcpTransport {
        return .{ .io = io, .stream = try address.connect(io, .{ .mode = .stream }) };
    }

    pub fn close(self: *TcpTransport) void {
        self.stream.close(self.io);
    }

    /// Bounds how long a read blocks, so the caller's `poll` returns on an
    /// idle link and the t1/t2/t3 timers can still fire. Implemented as a
    /// timed read through `std.Io` (`io.operateTimeout`) rather than
    /// `SO_RCVTIMEO` or `poll(2)`, so a simulated `Io` sees the wait too.
    pub fn setReadTimeout(self: *TcpTransport, milliseconds: u32) !void {
        self.read_timeout_ms = milliseconds;
    }

    fn waitReadable(self: *TcpTransport) TransportError!bool {
        return self.waitReadableMs(self.read_timeout_ms);
    }

    /// True when the socket has something to read (or the stream ended, which
    /// the read that follows reports); false when `budget_ms` ran out first and
    /// the caller should be told "nothing this round". Null waits for ever.
    ///
    /// The wait is a read into the reader's own buffer, bounded with
    /// `io.operateTimeout`, so nothing is lost and a canceled wait is
    /// `error.Canceled`, not an idle round.
    fn waitReadableMs(self: *TcpTransport, budget_ms: ?u32) TransportError!bool {
        const ms = budget_ms orelse return true;
        const tr = &self.reader.?;
        if (tr.interface.bufferedLen() != 0) return true;
        const outer = tr.timeout_ms;
        tr.timeout_ms = ms;
        defer tr.timeout_ms = outer;
        tr.interface.fill(1) catch |e| switch (e) {
            error.EndOfStream => return true,
            error.ReadFailed => {
                if (tr.timed_out) return false;
                return self.readFailure();
            },
        };
        return true;
    }

    /// Read exactly `dest.len` octets, waiting no longer than the read
    /// timeout for **each** further octet. `eof_err` is what a clean close
    /// means at this point in the frame.
    fn readAllBounded(
        self: *TcpTransport,
        r: *std.Io.Reader,
        dest: []u8,
        budget_ms: ?u32,
        eof_err: TransportError,
    ) TransportError!void {
        var got: usize = 0;
        // `readVec` may legitimately return 0 without meaning end of stream,
        // so a run of them must not become a spin even though `poll` gates
        // each turn.
        var empty_reads: u8 = 0;
        while (got < dest.len) {
            if (r.bufferedLen() == 0 and !try self.waitReadableMs(budget_ms)) {
                // Mid-frame silence is not a graceful idle.
                return error.ReadFailed;
            }
            // `readVec`, not `readSliceShort`: the latter is short only at end
            // of stream — it loops until the buffer is full, so it blocks
            // exactly like `readSliceAll` and reintroduces the defect this
            // function exists to remove. `readVec` returns whatever one read
            // produced, which is what lets the budget be re-checked between
            // octets.
            var data: [1][]u8 = .{dest[got..]};
            const n = r.readVec(&data) catch |e| switch (e) {
                error.EndOfStream => return eof_err,
                error.ReadFailed => return self.readFailure(),
            };
            if (n == 0) {
                empty_reads += 1;
                if (empty_reads > 16) return error.ReadFailed;
            } else empty_reads = 0;
            got += n;
        }
    }

    /// Distinguish a canceled wait from a genuine read failure. `Io.Reader`'s
    /// error set cannot carry `Canceled`; the concrete reader records it here.
    fn readFailure(self: *TcpTransport) TransportError {
        if (self.reader.?.err) |e| if (e == error.Canceled) return error.Canceled;
        return error.ReadFailed;
    }

    /// The writer side of `readFailure`.
    fn writeFailure(self: *TcpTransport) TransportError {
        if (self.writer.?.err) |e| if (e == error.Canceled) return error.Canceled;
        return error.WriteFailed;
    }

    pub fn transport(self: *TcpTransport) Transport {
        return .{ .ctx = self, .vtable = &.{ .read = readFn, .write = writeFn } };
    }

    // Pairing a Reader and a Writer on the same stream is safe: each keeps its
    // own copy of the two-word `Stream` and its own buffer. The `Stream.Reader`
    // "stops writes reaching the wire" hazard noted in
    // `modules/bacnet/src/sc_interop.zig` does not reproduce — see the
    // regression test at the end of this file, which pins it.
    fn ensure(self: *TcpTransport) void {
        if (self.reader == null) self.reader = TimedReader.init(self.stream, self.io, &self.rbuf);
        if (self.writer == null) self.writer = self.stream.writer(self.io, &self.wbuf);
    }

    fn readFn(ctx: *anyopaque, buf: []u8) TransportError!usize {
        const self: *TcpTransport = @ptrCast(@alignCast(ctx));
        self.ensure();
        // Every underlying read of this frame waits at most the timeout: a peer
        // that stops mid-frame fails the read instead of parking it.
        self.reader.?.timeout_ms = self.read_timeout_ms;
        if (buf.len < apci.max_apdu_len) return error.ReadFailed;
        const r = &self.reader.?.interface;
        // Anything already buffered by a previous read counts as readable.
        if (r.bufferedLen() == 0 and !try self.waitReadable()) return 0;

        // ⚠ The budget has to be carried through the WHOLE frame. It used to
        // be one `poll` up front, and `poll` returns as soon as a single octet
        // is readable — so both `readSliceAll`s below blocked in the kernel
        // with no deadline at all. A peer that sends one byte (or a complete,
        // legal `68 FD` header promising 253 more) and then stops parked the
        // read forever, and with it every t1/t2/t3 timer, because `poll` calls
        // `transport.read` synchronously and `conn.tick` never runs again.
        // Cost to the attacker: one connection and one octet. Measured: still
        // parked at 10x the configured timeout
        // (W2 re-audit, `iec104` F1).
        const deadline_ms = self.read_timeout_ms;
        try self.readAllBounded(r, buf[0..2], deadline_ms, error.EndOfStream);
        if (buf[0] != apci.start_byte) return error.ReadFailed;
        const n: usize = buf[1];
        if (n < apci.min_length or n > apci.max_length) return error.ReadFailed;
        // Past the header there is no graceful idle: a timeout here means the
        // peer stopped mid-frame and the connection is unusable, so even a
        // clean close counts as a failure. A cancel is still a cancel.
        try self.readAllBounded(r, buf[2..][0..n], deadline_ms, error.ReadFailed);
        return 2 + n;
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const self: *TcpTransport = @ptrCast(@alignCast(ctx));
        self.ensure();
        const w = &self.writer.?.interface;
        w.writeAll(bytes) catch return self.writeFailure();
        w.flush() catch return self.writeFailure();
    }
};

// ââ in-memory pipe ââââââââââââââââââââââââââââââ

/// An in-memory full-duplex pipe standing in for a socket: what the client
/// writes lands in `to_peer`, what the peer wants delivered sits in
/// `from_peer`. Every client test runs against it, offline.
pub const LoopTransport = struct {
    to_peer: [4096]u8 = undefined,
    to_peer_len: usize = 0,
    from_peer: [4096]u8 = undefined,
    from_peer_len: usize = 0,
    from_peer_pos: usize = 0,

    pub fn transport(self: *LoopTransport) Transport {
        return .{ .ctx = self, .vtable = &.{ .read = readFn, .write = writeFn } };
    }

    /// Queues bytes for the client to read.
    pub fn deliver(self: *LoopTransport, bytes: []const u8) void {
        @memcpy(self.from_peer[self.from_peer_len..][0..bytes.len], bytes);
        self.from_peer_len += bytes.len;
    }

    /// Everything the client has written so far.
    pub fn sent(self: *const LoopTransport) []const u8 {
        return self.to_peer[0..self.to_peer_len];
    }

    pub fn clearSent(self: *LoopTransport) void {
        self.to_peer_len = 0;
    }

    fn readFn(ctx: *anyopaque, buf: []u8) TransportError!usize {
        const self: *LoopTransport = @ptrCast(@alignCast(ctx));
        const avail = self.from_peer_len - self.from_peer_pos;
        if (avail == 0) return 0;
        const n = @min(avail, buf.len);
        @memcpy(buf[0..n], self.from_peer[self.from_peer_pos..][0..n]);
        self.from_peer_pos += n;
        return n;
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const self: *LoopTransport = @ptrCast(@alignCast(ctx));
        if (self.to_peer_len + bytes.len > self.to_peer.len) return error.WriteFailed;
        @memcpy(self.to_peer[self.to_peer_len..][0..bytes.len], bytes);
        self.to_peer_len += bytes.len;
    }
};

// ── regression: the paired Stream.Reader / Stream.Writer over a real socket ──
//
// `TcpTransport` pairs a `std.Io.net.Stream.Reader` and a
// `std.Io.net.Stream.Writer` on the **same** stream (see `ensure`). A prior
// report — see `modules/bacnet/src/sc_interop.zig` — claimed that merely
// creating a `Stream.Reader` on a socket stops subsequent writes through the
// paired `Stream.Writer` from reaching the wire under `std.Io.Threaded`. That
// claim does **not** reproduce: reader and writer each hold their own copy of
// the two-word `Stream` and their own buffer; neither touches the fd's flags,
// and both `netRead`/`netWrite` are plain `readv`/`sendmsg`. The paired pattern
// is sound.
//
// The real hazard in code shaped like this is a **readiness/buffer mismatch**:
// a buffered `Reader` can already hold a whole APDU that a later `poll(2)` on
// the raw fd will never report as readable — so a naive `read` that always
// polls before reading would stall on coalesced frames. `readFn` guards against
// exactly this with the `r.bufferedLen() == 0` check before `waitReadable()`.
//
// This test pins both properties with **no env gate and no external peer**: an
// in-process loopback socket, a write → read → write sequence, and a peer that
// answers with two APDUs coalesced into one segment so the guard is exercised.
// Removing the `bufferedLen()` check in `readFn` makes the second `read` stall
// and this test fail — which is what gives it teeth.

const testing = std.testing;

const RegressionPeer = struct {
    got_first: bool = false,
    got_second: bool = false,
    first_len: usize = 0,
    second_len: usize = 0,
    /// The ephemeral port the peer's listener got; written before `ready`.
    /// It was a fixed 15683, which a parallel run, or another module's test
    /// port in the same range, could hold first.
    port: u16 = 0,
};

fn regressionSleepMs(ms: u64) void {
    var req: std.posix.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: std.posix.timespec = undefined;
    while (std.posix.errno(std.posix.system.nanosleep(&req, &rem)) == .INTR) req = rem;
}

/// Reads once, waiting up to `ms`, and returns the byte count (0 on timeout).
fn regressionReadOnce(fd: std.posix.fd_t, buf: []u8, ms: i32) usize {
    var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
    const ready = std.posix.poll(&fds, ms) catch return 0;
    if (ready == 0) return 0;
    return std.posix.read(fd, buf) catch 0;
}

/// The peer side: listen, accept, observe the transport's first write, answer
/// with two coalesced APDUs, then observe the transport's second write. It uses
/// the raw descriptor deliberately — it is an *observer* of what reached the
/// wire, not the code under test.
fn regressionPeer(res: *RegressionPeer, ready: *std.atomic.Value(bool)) void {
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = std.Io.net.IpAddress.parse("127.0.0.1", 0) catch return;
    var server = addr.listen(io, .{ .reuse_address = true }) catch return;
    defer server.socket.close(io);
    res.port = server.socket.address.getPort();
    ready.store(true, .release);

    const conn = server.accept(io) catch return;
    defer conn.close(io);
    const fd = conn.socket.handle;

    var buf: [64]u8 = undefined;
    res.first_len = regressionReadOnce(fd, &buf, 2000);
    res.got_first = res.first_len == apci.apci_len;

    // Two U-format APDUs written in one syscall, so the transport's Reader
    // over-reads the second into its own buffer — the coalesced case.
    const a = apci.encodeU(.testfr_con);
    const b = apci.encodeU(.startdt_con);
    var reply: [2 * apci.apci_len]u8 = undefined;
    @memcpy(reply[0..apci.apci_len], &a);
    @memcpy(reply[apci.apci_len..], &b);
    _ = std.posix.system.write(fd, &reply, reply.len);

    res.second_len = regressionReadOnce(fd, &buf, 2000);
    res.got_second = res.second_len == apci.apci_len;
}

test "TcpTransport delivers write->read->write over a real socket (no env gate)" {
    var res = RegressionPeer{};
    var ready = std.atomic.Value(bool).init(false);
    const th = std.Thread.spawn(.{}, regressionPeer, .{ &res, &ready }) catch |e| {
        if (verboseSkip()) std.debug.print("SKIPPED: cannot spawn thread ({t})\n", .{e});
        return error.SkipZigTest;
    };

    // Wait for the peer to be listening before dialling in.
    var spin: usize = 0;
    while (!ready.load(.acquire)) : (spin += 1) {
        // 30 s: a watchdog. It was 1 s, which a loaded machine can spend
        // just starting the peer thread.
        if (spin > 15_000) {
            th.join();
            return error.PeerNeverListened;
        }
        regressionSleepMs(2);
    }

    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", res.port);

    var tt: TcpTransport = undefined;
    var tries: usize = 0;
    while (true) : (tries += 1) {
        tt = TcpTransport.connect(io, addr) catch |e| {
            if (tries > 500) {
                th.join();
                return e;
            }
            regressionSleepMs(2);
            continue;
        };
        break;
    }
    defer tt.close();
    try tt.setReadTimeout(200);
    const t = tt.transport();

    // Write #1 — issued *before* any read, the write the bug report agreed
    // does reach the wire.
    const f1 = apci.encodeU(.startdt_act);
    try t.write(&f1);

    // Read both coalesced replies back through the real adapter. The second
    // one is served from the Reader's internal buffer, not the socket — the
    // `bufferedLen()` guard is what keeps it from stalling.
    var rbuf: [apci.max_apdu_len]u8 = undefined;
    try testing.expectEqual(apci.apci_len, try regressionReadFrame(t, &rbuf));
    try testing.expectEqual(apci.apci_len, try regressionReadFrame(t, &rbuf));
    // Nothing else was sent: the reader must not claim octets beyond the two
    // frames it took off the socket (a third read is an idle link, not garbage).
    try testing.expectEqual(@as(usize, 0), try t.read(&rbuf));

    // Write #2 — issued *after* the reads, the write the report claimed never
    // reaches the wire.
    const f2 = apci.encodeU(.stopdt_act);
    try t.write(&f2);

    th.join();
    try testing.expect(res.got_first); // write #1 reached the peer
    try testing.expect(res.got_second); // write #2 reached the peer, post-read
}

/// Polls the adapter until it yields one frame, so a slow peer does not turn a
/// single-shot 0 into a false failure.
fn regressionReadFrame(t: Transport, buf: []u8) !usize {
    var tries: usize = 0;
    while (tries < 30) : (tries += 1) {
        const n = try t.read(buf);
        if (n != 0) return n;
    }
    return error.ReadTimeout;
}

// ── cancellation ───────────────────────────────────────────────────────────
//
// `Future.cancel` does unblock a thread parked in a socket read, but the
// reason is erased twice on the way out: `Io.Reader.Error` has no `Canceled`
// variant (only the concrete reader's out-of-band `err` field keeps it), and
// this file used to fold every reader failure into `error.ReadFailed`. Both
// tests below run against a listener that accepts and then never writes, so
// the read really is parked when the cancel arrives.

fn acceptOne(
    server: *std.Io.net.Server,
    io: std.Io,
) std.Io.net.Server.AcceptError!std.Io.net.Stream {
    return server.accept(io);
}

/// The blocking call under test, on its own thread so it can be canceled.
fn readOnce(t: *TcpTransport, buf: []u8) TransportError!usize {
    return t.transport().read(buf);
}

/// A connected `TcpTransport` plus the accepted peer that will stay silent.
const SilentPeer = struct {
    tt: TcpTransport,
    peer: std.Io.net.Stream,

    /// `error.SkipZigTest` when loopback is not usable, which is how the rest
    /// of the collection's socket tests behave on a sandboxed runner.
    fn open(io: std.Io, server: *std.Io.net.Server) !SilentPeer {
        var accept_fut = try io.concurrent(acceptOne, .{ server, io });
        const tt = TcpTransport.connect(io, server.socket.address) catch |err| {
            if (accept_fut.cancel(io)) |s| s.close(io) else |_| {}
            return testkit.loopbackSkip("loopback connect failed ({t})", .{err});
        };
        return .{ .tt = tt, .peer = try accept_fut.await(io) };
    }

    fn close(self: *SilentPeer, io: std.Io) void {
        self.peer.close(io);
        self.tt.close();
    }
};

fn silentListener(io: std.Io) !std.Io.net.Server {
    // Port 0: an ephemeral port cannot collide with a parallel test run.
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    return addr.listen(io, .{ .reuse_address = true }) catch |err| {
        return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
    };
}

test "a canceled blocking read surfaces Canceled, not ReadFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    var buf: [apci.max_apdu_len]u8 = undefined;
    var fut = try io.concurrent(readOnce, .{ &fixture.tt, &buf });
    // Long enough that the read is certainly parked in the kernel.
    try io.sleep(.fromMilliseconds(200), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
}

test "a cancel during the read timeout's poll is not reported as an idle round" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    // With a timeout set, the read never reaches `std.Io` at all: it waits in
    // `poll(2)`, which restarts on the cancel's signal. The cancel therefore
    // only becomes visible after the full 600 ms elapse — and a `waitReadable`
    // that did not ask `std.Io` would return `false`, making `read` answer `0`
    // for "nothing available this round" and the caller poll on forever.
    try fixture.tt.setReadTimeout(600);
    var buf: [apci.max_apdu_len]u8 = undefined;
    var fut = try io.concurrent(readOnce, .{ &fixture.tt, &buf });
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
}

test "a peer that stops MID-FRAME hits the read timeout, not an unbounded park" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    try fixture.tt.setReadTimeout(200);
    // A COMPLETE, LEGAL APCI header promising 253 more octets — then silence.
    // The old code polled once, saw these two bytes, and then blocked in
    // `readSliceAll` with no deadline at all: still parked at 10x the
    // timeout, with every t1/t2/t3 timer frozen behind it
    // (W2 re-audit, `iec104` F1).
    _ = std.os.linux.write(fixture.peer.socket.handle, &[_]u8{ 0x68, 0xFD }, 2);

    var buf: [apci.max_apdu_len]u8 = undefined;
    const t0 = monoMs();
    const r = readOnce(&fixture.tt, &buf);
    const elapsed = monoMs() -| t0;

    try testing.expectError(error.ReadFailed, r);
    // Generous ceiling: the point is that it returns at all, on the budget's
    // order of magnitude rather than never.
    if (elapsed > 2000) {
        std.debug.print("\nmid-frame read returned after {d} ms for a 200 ms timeout\n", .{elapsed});
        return error.ReadTimeoutNotEnforcedMidFrame;
    }
}

test "a peer that sends one octet and stops also hits the read timeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    try fixture.tt.setReadTimeout(200);
    _ = std.os.linux.write(fixture.peer.socket.handle, &[_]u8{0x68}, 1);

    var buf: [apci.max_apdu_len]u8 = undefined;
    const t0 = monoMs();
    const r = readOnce(&fixture.tt, &buf);
    const elapsed = monoMs() -| t0;
    try testing.expectError(error.ReadFailed, r);
    if (elapsed > 2000) return error.ReadTimeoutNotEnforcedMidFrame;
}

/// A peer that sends `bytes` once, then stays silent; the read must fail.
fn expectReadFailsOn(bytes: []const u8) !void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);
    try fixture.tt.setReadTimeout(300);
    _ = std.os.linux.write(fixture.peer.socket.handle, bytes.ptr, bytes.len);
    var buf: [apci.max_apdu_len]u8 = undefined;
    try testing.expectError(error.ReadFailed, readOnce(&fixture.tt, &buf));
}

test "a malformed header is refused, not read on" {
    // Wrong start octet, with a complete-looking body behind it.
    try expectReadFailsOn(&[_]u8{ 0x00, 0x04, 1, 2, 3, 4 });
    // Length below the four control octets, then enough octets to be read as a frame.
    try expectReadFailsOn(&[_]u8{ 0x68, 0x02, 0, 0 });
    // Length above 253, followed by the 254 octets it promises.
    var big: [256]u8 = @splat(0);
    big[0] = 0x68;
    big[1] = 0xFE;
    try expectReadFailsOn(&big);
}

test "an idle link reads as zero, a small buffer and a closed peer are told apart" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);

    try fixture.tt.setReadTimeout(100);
    var buf: [apci.max_apdu_len]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), try readOnce(&fixture.tt, &buf));
    var small: [10]u8 = undefined;
    try testing.expectError(error.ReadFailed, readOnce(&fixture.tt, &small));

    // A clean close before the first octet is the end of the stream, not a failure.
    fixture.peer.close(io);
    try testing.expectError(error.EndOfStream, readOnce(&fixture.tt, &buf));
    fixture.tt.close();
}

fn monoMs() u64 {
    var ts: std.os.linux.timespec = undefined;
    _ = std.os.linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / 1_000_000;
}

test "a frame with the largest length octet (253) is read whole" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);
    try fixture.tt.setReadTimeout(500);
    var frame: [apci.max_apdu_len]u8 = @splat(0);
    frame[0] = apci.start_byte;
    frame[1] = apci.max_length;
    _ = std.os.linux.write(fixture.peer.socket.handle, &frame, frame.len);
    var buf: [apci.max_apdu_len]u8 = undefined;
    try testing.expectEqual(apci.max_apdu_len, try readOnce(&fixture.tt, &buf));
}

/// A reader that answers `empties` reads with zero octets, then one octet per read.
const TrickleReader = struct {
    interface: std.Io.Reader,
    empties: usize,

    fn init(empties: usize) TrickleReader {
        return .{
            .interface = .{ .vtable = &.{ .stream = streamFn, .readVec = readVecFn }, .buffer = @constCast(&[_]u8{}), .seek = 0, .end = 0 },
            .empties = empties,
        };
    }

    fn streamFn(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        return error.EndOfStream;
    }

    fn readVecFn(io_r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
        const self: *TrickleReader = @alignCast(@fieldParentPtr("interface", io_r));
        if (self.empties > 0) {
            self.empties -= 1;
            return 0;
        }
        data[0][0] = 7;
        return 1;
    }
};

test "readAllBounded: sixteen empty reads in a row are tolerated, the seventeenth ends it; octet-wise reads are not empty ones" {
    var tt: TcpTransport = undefined;
    var dest: [3]u8 = undefined;
    var ok = TrickleReader.init(16);
    try tt.readAllBounded(&ok.interface, &dest, null, error.EndOfStream);
    try testing.expectEqualSlices(u8, &[_]u8{ 7, 7, 7 }, &dest);

    var spin = TrickleReader.init(17);
    try testing.expectError(error.ReadFailed, tt.readAllBounded(&spin.interface, &dest, null, error.EndOfStream));

    // 40 reads of one octet each never count as empty reads.
    var long: [40]u8 = undefined;
    var trickle = TrickleReader.init(0);
    try tt.readAllBounded(&trickle.interface, &long, null, error.EndOfStream);
    try testing.expectEqual(@as(u8, 7), long[39]);
}

test "a canceled write is Canceled, any other write failure stays WriteFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);
    fixture.tt.ensure();
    fixture.tt.writer.?.err = error.Canceled;
    try testing.expect(fixture.tt.writeFailure() == error.Canceled);
    fixture.tt.writer.?.err = error.ConnectionResetByPeer;
    try testing.expect(fixture.tt.writeFailure() == error.WriteFailed);
}

test "coalesced frames on a blocking read leave the next frame intact" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);
    // No read timeout: the read goes straight to the socket, which hands over
    // both frames at once, and the second is kept in the reader's own buffer.
    const a = apci.encodeU(.testfr_act);
    const b = apci.encodeU(.startdt_act);
    const c = apci.encodeU(.stopdt_act);
    var two: [2 * apci.apci_len]u8 = undefined;
    @memcpy(two[0..apci.apci_len], &a);
    @memcpy(two[apci.apci_len..], &b);
    _ = std.os.linux.write(fixture.peer.socket.handle, &two, two.len);
    var buf: [apci.max_apdu_len]u8 = undefined;
    try testing.expectEqual(apci.apci_len, try readOnce(&fixture.tt, &buf));
    try testing.expectEqualSlices(u8, &a, buf[0..apci.apci_len]);
    try testing.expectEqual(apci.apci_len, try readOnce(&fixture.tt, &buf));
    try testing.expectEqualSlices(u8, &b, buf[0..apci.apci_len]);
    // A frame that arrives later lands right behind them, not behind phantom octets.
    _ = std.os.linux.write(fixture.peer.socket.handle, &c, c.len);
    try testing.expectEqual(apci.apci_len, try readOnce(&fixture.tt, &buf));
    try testing.expectEqualSlices(u8, &c, buf[0..apci.apci_len]);
}
