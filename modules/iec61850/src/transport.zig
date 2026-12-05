// SPDX-License-Identifier: MIT

//! The two seams this module rides on, and the optional adapters onto them.
//!
//! * **`Transport`** — a byte stream, for MMS. One `read`, one `write`. A
//!   caller that wants a read timeout implements it inside its own `read`;
//!   there is no timer thread here.
//! * **`Link`** — whole layer-2 frames, for GOOSE and SV. `send` takes a
//!   complete Ethernet frame including both MAC addresses and the EtherType,
//!   and `recv` returns one.
//!
//! **This module deliberately does not open a raw socket.** GOOSE needs
//! `AF_PACKET`/`SOCK_RAW`, which is a capability decision (`CAP_NET_RAW`) and a
//! platform decision, and neither belongs inside a codec. The sibling
//! `rawsock` module does exactly that job; this module takes **no dependency**
//! on it, so wiring the two together is three lines in the caller:
//!
//! ```zig
//! // In the consumer, not here:
//! var sock = try rawsock.PacketSocket.open(.{ .ifname = "eth0", .protocol = 0x88B8 });
//! const link = iec61850.Link{
//!     .ctx = &sock,
//!     .vtable = &.{ .send = mySend, .recv = myRecv },
//! };
//! ```
//!
//! where `mySend`/`myRecv` are two-line shims over the socket's own calls. The
//! same shape works over a pcap replay, a netns bridge, a simulation harness or
//! a test double — which is what `LoopLink` below is.

const std = @import("std");
const tpkt = @import("tpkt.zig");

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
    ReadFailed,
    WriteFailed,
    /// The peer closed the stream.
    EndOfStream,
    /// The blocking operation was canceled through the `std.Io` cancellation
    /// protocol (`Future.cancel`). Surfaced instead of `ReadFailed`/
    /// `WriteFailed` so a caller can tell a canceled wait from a real
    /// transport failure.
    Canceled,
};

/// A byte stream. `read` returning 0 means "nothing available this round" and
/// is **not** end of stream — that is `error.EndOfStream` — and not a
/// cancellation either, which is `error.Canceled`.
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

pub const LinkError = error{
    SendFailed,
    RecvFailed,
};

/// Whole layer-2 frames, for GOOSE and SV.
pub const Link = struct {
    ctx: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        send: *const fn (ctx: *anyopaque, frame: []const u8) LinkError!void,
        /// Returns 0 when nothing is available this round.
        recv: *const fn (ctx: *anyopaque, buf: []u8) LinkError!usize,
    };

    pub fn send(self: Link, frame: []const u8) LinkError!void {
        return self.vtable.send(self.ctx, frame);
    }

    pub fn recv(self: Link, buf: []u8) LinkError!usize {
        return self.vtable.recv(self.ctx, buf);
    }
};

/// The registered ISO-on-TCP port (IANA `iso-tsap`). Every IEC 61850 server
/// listens here, and it is privileged — a test server needs either root, a
/// network namespace, or a different port.
pub const default_port: u16 = 102;

// ── optional real transport: ISO-on-TCP over std.Io.net ────────────────────
// Demo/interop convenience only — nothing in the codecs, the client's PDU
// logic or the offline tests needs it.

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

/// Blocking TCP transport over `std.Io.net`.
///
/// It reads **one whole TPKT per `read`**: four octets of header, then exactly
/// the octets the length field announces. That keeps the adapter from
/// over-reading into a buffer the caller cannot see.
///
/// Pin the value in place before wrapping it: the persistent reader/writer
/// point into this struct's own buffers, so it must not be copied after the
/// first `read`/`write`.
pub const TcpTransport = struct {
    io: std.Io,
    stream: std.Io.net.Stream,
    rbuf: [16384]u8 = undefined,
    wbuf: [16384]u8 = undefined,
    reader: ?TimedReader = null,
    writer: ?std.Io.net.Stream.Writer = null,
    read_timeout_ms: ?u32 = null,

    pub fn connect(io: std.Io, address: std.Io.net.IpAddress) !TcpTransport {
        return .{ .io = io, .stream = try address.connect(io, .{ .mode = .stream }) };
    }

    pub fn fromStream(io: std.Io, stream: std.Io.net.Stream) TcpTransport {
        return .{ .io = io, .stream = stream };
    }

    pub fn close(self: *TcpTransport) void {
        self.stream.close(self.io);
    }

    /// Bounds how long a read blocks. Implemented as a timed read
    /// through `std.Io` (`io.operateTimeout`) rather than `SO_RCVTIMEO` or
    /// `poll(2)`, so a simulated `Io` sees the wait too.
    ///
    /// The bound covers the **whole frame**, not its first octet. It used to
    /// gate only the entry to the read, so a peer that sent one octet and
    /// stopped parked the caller in `readSliceAll` indefinitely — 20x past a
    /// configured 100 ms bound, measured — and the module's own serial
    /// multi-peer loop then served nobody at all.
    pub fn setReadTimeout(self: *TcpTransport, milliseconds: u32) void {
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

    /// Read exactly `dest.len` octets, waiting no longer than the read timeout
    /// for **each** further octet. `eof_err` is what a clean close means at
    /// this point in the frame.
    ///
    /// This exists because `readSliceAll` is unbounded: it blocks in the kernel
    /// until the buffer is full. The poll in front of it only guarded the
    /// *entry* to the read, so one octet was enough to make `waitReadable`
    /// return true and park the caller forever on the remaining three header
    /// octets — 20x past a configured 100 ms bound, measured. The module's own
    /// multi-peer server loop reads its links serially, so that one octet from
    /// one unauthenticated connection stopped every other association.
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
            // produced, which is what lets the budget be re-checked.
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

    fn readFn(ctx: *anyopaque, buf: []u8) TransportError!usize {
        const self: *TcpTransport = @ptrCast(@alignCast(ctx));
        self.ensure();
        // Every underlying read of this frame waits at most the timeout: a peer
        // that stops mid-frame fails the read instead of parking it.
        self.reader.?.timeout_ms = self.read_timeout_ms;
        if (buf.len < tpkt.header_len) return error.ReadFailed;
        const r = &self.reader.?.interface;
        // Entry: nothing at all yet is a graceful idle round.
        if (r.bufferedLen() == 0 and !try self.waitReadable()) return 0;
        // Past the first octet it is not: the peer has started a frame, so a
        // stall is a stall and the deadline has to bound the WHOLE frame.
        try self.readAllBounded(r, buf[0..tpkt.header_len], self.read_timeout_ms, error.EndOfStream);
        const total = tpkt.peekLength(buf[0..tpkt.header_len]) catch return error.ReadFailed;
        // Load-bearing: without it the slice below runs to a wire-chosen
        // `total` of up to 65535 past the end of the caller's buffer.
        if (total > buf.len) return error.ReadFailed;
        // Past the header there is no graceful idle: a stall here means the
        // peer stopped mid-packet and the connection is unusable, so even a
        // clean close counts as a failure. A cancel is still a cancel.
        try self.readAllBounded(r, buf[tpkt.header_len..total], self.read_timeout_ms, error.ReadFailed);
        return total;
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) TransportError!void {
        const self: *TcpTransport = @ptrCast(@alignCast(ctx));
        self.ensure();
        const w = &self.writer.?.interface;
        w.writeAll(bytes) catch return self.writeFailure();
        w.flush() catch return self.writeFailure();
    }
};

// ── in-memory doubles ──────────────────────────────────────────────────────

/// An in-memory full-duplex pipe standing in for a socket.
pub const LoopTransport = struct {
    to_peer: [65536]u8 = undefined,
    to_peer_len: usize = 0,
    from_peer: [65536]u8 = undefined,
    from_peer_len: usize = 0,
    from_peer_pos: usize = 0,

    pub fn transport(self: *LoopTransport) Transport {
        return .{ .ctx = self, .vtable = &.{ .read = readFn, .write = writeFn } };
    }

    pub fn deliver(self: *LoopTransport, bytes: []const u8) void {
        @memcpy(self.from_peer[self.from_peer_len..][0..bytes.len], bytes);
        self.from_peer_len += bytes.len;
    }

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
        // Hand back exactly one TPKT, like the real adapter does.
        const head = self.from_peer[self.from_peer_pos..self.from_peer_len];
        const total = tpkt.peekLength(head) catch @min(avail, buf.len);
        const n = @min(@min(total, avail), buf.len);
        @memcpy(buf[0..n], head[0..n]);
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

/// A layer-2 double: frames written go into a queue a test can inspect, and a
/// test can deliver frames to be received. This is what makes a full
/// publisher-to-subscriber round trip runnable with no network.
pub const LoopLink = struct {
    out: [16][2048]u8 = undefined,
    out_len: [16]usize = @splat(0),
    out_count: usize = 0,
    in: [16][2048]u8 = undefined,
    in_len: [16]usize = @splat(0),
    in_count: usize = 0,
    in_pos: usize = 0,
    /// Frames dropped because the queue was full — a test asserts on it rather
    /// than losing them silently.
    dropped: usize = 0,

    pub fn link(self: *LoopLink) Link {
        return .{ .ctx = self, .vtable = &.{ .send = sendFn, .recv = recvFn } };
    }

    pub fn sentFrame(self: *const LoopLink, i: usize) []const u8 {
        return self.out[i][0..self.out_len[i]];
    }

    pub fn deliver(self: *LoopLink, frame: []const u8) void {
        if (self.in_count == self.in.len or frame.len > self.in[0].len) {
            self.dropped += 1;
            return;
        }
        @memcpy(self.in[self.in_count][0..frame.len], frame);
        self.in_len[self.in_count] = frame.len;
        self.in_count += 1;
    }

    /// Moves everything one side sent into the other side's receive queue.
    pub fn pump(a: *LoopLink, b: *LoopLink) void {
        var i: usize = 0;
        while (i < a.out_count) : (i += 1) b.deliver(a.sentFrame(i));
        a.out_count = 0;
    }

    fn sendFn(ctx: *anyopaque, frame: []const u8) LinkError!void {
        const self: *LoopLink = @ptrCast(@alignCast(ctx));
        if (self.out_count == self.out.len or frame.len > self.out[0].len) {
            self.dropped += 1;
            return error.SendFailed;
        }
        @memcpy(self.out[self.out_count][0..frame.len], frame);
        self.out_len[self.out_count] = frame.len;
        self.out_count += 1;
    }

    fn recvFn(ctx: *anyopaque, buf: []u8) LinkError!usize {
        const self: *LoopLink = @ptrCast(@alignCast(ctx));
        if (self.in_pos >= self.in_count) return 0;
        const n = self.in_len[self.in_pos];
        if (n > buf.len) return error.RecvFailed;
        @memcpy(buf[0..n], self.in[self.in_pos][0..n]);
        self.in_pos += 1;
        return n;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "the loop transport hands back one TPKT per read" {
    var lt: LoopTransport = .{};
    const t = lt.transport();
    try t.write(&[_]u8{ 1, 2, 3 });
    try testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3 }, lt.sent());

    // Two packets delivered at once come back one at a time.
    lt.deliver(&[_]u8{ 0x03, 0x00, 0x00, 0x06, 0xAA, 0xBB });
    lt.deliver(&[_]u8{ 0x03, 0x00, 0x00, 0x05, 0xCC });
    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 6), try t.read(&buf));
    try testing.expectEqual(@as(usize, 5), try t.read(&buf));
    try testing.expectEqual(@as(usize, 0), try t.read(&buf));
}

test "the loop transport refuses to overflow" {
    var lt: LoopTransport = .{};
    const big = @as([65536]u8, @splat(0));
    try lt.transport().write(&big);
    try testing.expectError(error.WriteFailed, lt.transport().write(&[_]u8{1}));
}

test "the loop link carries frames between two sides" {
    var a: LoopLink = .{};
    var b: LoopLink = .{};
    try a.link().send(&[_]u8{ 0x01, 0x0C, 0xCD });
    try a.link().send(&[_]u8{0xAA});
    a.pump(&b);
    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 3), try b.link().recv(&buf));
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x0C, 0xCD }, buf[0..3]);
    try testing.expectEqual(@as(usize, 1), try b.link().recv(&buf));
    try testing.expectEqual(@as(usize, 0), try b.link().recv(&buf));
    try testing.expectEqual(@as(usize, 0), b.dropped);
}

test "a full send queue is reported, not silently dropped" {
    var a: LoopLink = .{};
    var i: usize = 0;
    while (i < 16) : (i += 1) try a.link().send(&[_]u8{0xAA});
    try testing.expectError(error.SendFailed, a.link().send(&[_]u8{0xAA}));
    try testing.expectEqual(@as(usize, 1), a.dropped);
}

test "a frame larger than the receive buffer is an error, not a truncation" {
    var a: LoopLink = .{};
    a.deliver(&@as([100]u8, @splat(0xAA)));
    var small: [10]u8 = undefined;
    try testing.expectError(error.RecvFailed, a.link().recv(&small));
}

// ── regression: the paired Stream.Reader / Stream.Writer over a real socket ──
//
// `TcpTransport` pairs a `std.Io.net.Stream.Reader` and a
// `std.Io.net.Stream.Writer` on the **same** stream (see `ensure`). A prior
// report — see `modules/bacnet/src/sc_interop.zig` — claimed that creating a
// `Stream.Reader` on a socket stops subsequent writes through the paired
// `Stream.Writer` from reaching the wire under `std.Io.Threaded`. That claim
// does **not** reproduce: reader and writer each hold their own copy of the
// two-word `Stream` and their own buffer, neither touches the fd's flags, and
// both `netRead`/`netWrite` are plain `readv`/`sendmsg`. The paired pattern is
// sound.
//
// The genuine hazard in code like this is a **readiness/buffer mismatch**: a
// buffered `Reader` can already hold a whole TPKT that a later `poll(2)` on the
// raw fd will never report as readable, so a naive `read` that always polls
// first would stall on coalesced frames. `readFn` guards against it with the
// `r.bufferedLen() == 0` check before `waitReadable()`.
//
// This test pins both properties with **no env gate and no external peer**: an
// in-process loopback socket, a write → read → write sequence, and a peer that
// answers with two TPKTs coalesced into one segment so the guard is exercised.
// Removing the `bufferedLen()` check in `readFn` makes the second `read` stall
// and this test fail.

const RegressionPeer = struct {
    got_first: bool = false,
    got_second: bool = false,
    first_len: usize = 0,
    second_len: usize = 0,
    /// The ephemeral port the peer's listener got; written before `ready`.
    /// It was a fixed 15684, which a parallel run, or another module's test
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

fn regressionReadOnce(fd: std.posix.fd_t, buf: []u8, ms: i32) usize {
    var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
    const ready = std.posix.poll(&fds, ms) catch return 0;
    if (ready == 0) return 0;
    return std.posix.read(fd, buf) catch 0;
}

/// The peer side: an *observer* of what reached the wire, using the raw
/// descriptor rather than the code under test.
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
    res.got_first = res.first_len == tpkt.header_len + 1;

    // Two one-octet-payload TPKTs written in one syscall, so the transport's
    // Reader over-reads the second into its own buffer — the coalesced case.
    var a: [tpkt.header_len + 1]u8 = undefined;
    var b: [tpkt.header_len + 1]u8 = undefined;
    _ = tpkt.encode(&[_]u8{0xA1}, &a) catch return;
    _ = tpkt.encode(&[_]u8{0xB2}, &b) catch return;
    var reply: [2 * (tpkt.header_len + 1)]u8 = undefined;
    @memcpy(reply[0..a.len], &a);
    @memcpy(reply[a.len..], &b);
    _ = std.posix.system.write(fd, &reply, reply.len);

    res.second_len = regressionReadOnce(fd, &buf, 2000);
    res.got_second = res.second_len == tpkt.header_len + 1;
}

test "TcpTransport delivers write->read->write over a real socket (no env gate)" {
    var res = RegressionPeer{};
    var ready = std.atomic.Value(bool).init(false);
    const th = std.Thread.spawn(.{}, regressionPeer, .{ &res, &ready }) catch |e| {
        if (verboseSkip()) std.debug.print("SKIPPED: cannot spawn thread ({t})\n", .{e});
        return error.SkipZigTest;
    };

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
    tt.setReadTimeout(200);
    const t = tt.transport();

    // Write #1 — before any read.
    var f1: [tpkt.header_len + 1]u8 = undefined;
    _ = try tpkt.encode(&[_]u8{0x11}, &f1);
    try t.write(&f1);

    // Read both coalesced replies; the second is served from the Reader's
    // internal buffer, which the `bufferedLen()` guard makes possible.
    var rbuf: [4096]u8 = undefined;
    try testing.expectEqual(@as(usize, tpkt.header_len + 1), try regressionReadFrame(t, &rbuf));
    try testing.expectEqual(@as(usize, tpkt.header_len + 1), try regressionReadFrame(t, &rbuf));

    // Write #2 — after the reads.
    var f2: [tpkt.header_len + 1]u8 = undefined;
    _ = try tpkt.encode(&[_]u8{0x22}, &f2);
    try t.write(&f2);

    th.join();
    try testing.expect(res.got_first);
    try testing.expect(res.got_second);
}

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

/// `readOnce`, plus a flag set when the read has returned on its own.
fn readOnceFlagged(t: *TcpTransport, buf: []u8, done: *std.atomic.Value(u32)) TransportError!usize {
    defer done.store(1, .release);
    return t.transport().read(buf);
}

/// Poll a completion flag. The deadline is a watchdog, never the assertion.
fn awaitDone(io: std.Io, done: *const std.atomic.Value(u32), watchdog_ms: i64) bool {
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    while (done.load(.acquire) == 0) {
        const waited = start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
        if (waited > watchdog_ms * std.time.ns_per_ms) return false;
        io.sleep(.fromMilliseconds(5), .awake) catch return done.load(.acquire) != 0;
    }
    return true;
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

    var buf: [4096]u8 = undefined;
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
    fixture.tt.setReadTimeout(600);
    var buf: [4096]u8 = undefined;
    var fut = try io.concurrent(readOnce, .{ &fixture.tt, &buf });
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
}

test "one octet does not park the read past its timeout (re-audit F-B)" {
    // `setReadTimeout` documents "Bounds how long a read blocks". The poll
    // only guarded the ENTRY to the read: once one octet was available,
    // `waitReadable` returned true and `readSliceAll(buf[0..4])` blocked in
    // the kernel with no deadline, waiting for the other three header octets.
    // Measured 20x past a configured 100 ms bound. The module's own multi-peer
    // server loop reads its links serially, so one unauthenticated connection
    // sending one octet stopped every other association — a total, one-packet
    // denial of service on a protection-and-control front end.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    fixture.tt.setReadTimeout(100);
    // One octet — a legal TPKT version byte — then silence, socket kept open.
    const one = [_]u8{tpkt.version};
    _ = std.posix.system.write(fixture.peer.socket.handle, &one, 1);

    var buf: [4096]u8 = undefined;
    var done: std.atomic.Value(u32) = .init(0);
    var fut = try io.concurrent(readOnceFlagged, .{ &fixture.tt, &buf, &done });
    // Wait for the read to come back BY ITSELF. It respects the bound, so
    // it has returned `error.ReadFailed` (mid-frame silence is not a
    // graceful idle) and `cancel` hands that result back. If it is still
    // parked when the 20 s watchdog expires, `cancel` answers `Canceled`
    // and the test is red, not hung. This used to be a fixed 1200 ms sleep.
    // A loaded machine can outlast that with a CORRECT read still on its
    // way back, which was a false red.
    const returned = awaitDone(io, &done, 20_000);
    const result = fut.cancel(io);
    if (!returned) std.debug.print("F-B: the read was still parked 20 s past its 100 ms bound\n", .{});
    try testing.expectError(error.ReadFailed, result);
}

test "a TPKT larger than the caller's buffer is refused, not sliced past the end (re-audit F-D)" {
    // `total` comes off the wire and reaches 65535. Without this guard
    // `buf[header_len..total]` runs past the caller's buffer: a trap in Debug,
    // an out-of-bounds write from network data in ReleaseFast. The guard was
    // load-bearing and entirely unpinned — deleting it left the suite green.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    // A well-formed TPKT header announcing 600 octets, into a 128-byte buffer.
    const header = [_]u8{ tpkt.version, 0, 0x02, 0x58 };
    _ = std.posix.system.write(fixture.peer.socket.handle, &header, header.len);

    var small: [128]u8 = undefined;
    fixture.tt.setReadTimeout(200);
    try testing.expectError(error.ReadFailed, fixture.tt.transport().read(&small));

    // A frame that DOES fit is still accepted, so the guard is a bound and
    // not a blanket refusal.
    var body: [8]u8 = undefined;
    @memset(&body, 0);
    const ok_frame = [_]u8{ tpkt.version, 0, 0, 12 } ++ body;
    _ = std.posix.system.write(fixture.peer.socket.handle, &ok_frame, ok_frame.len);
    var big: [4096]u8 = undefined;
    try testing.expectEqual(@as(usize, 12), try fixture.tt.transport().read(&big));
}

// ── whole-module mutation audit 2026-11-18: in-memory double pins ──────────

test "LoopLink: queue and frame-size limits are exact, pump moves each frame once" {
    const a = try testing.allocator.create(LoopLink);
    defer testing.allocator.destroy(a);
    a.* = .{};
    const b = try testing.allocator.create(LoopLink);
    defer testing.allocator.destroy(b);
    b.* = .{};
    const full: [2048]u8 = @splat(0x5A);
    const over: [2049]u8 = @splat(0x5A);
    // send: 2048 octets fit, 2049 do not.
    try a.link().send(&full);
    try testing.expectError(error.SendFailed, a.link().send(&over));
    try testing.expectEqual(@as(usize, 1), a.dropped);
    // pump delivers exactly the one frame, and only once.
    LoopLink.pump(a, b);
    LoopLink.pump(a, b);
    try testing.expectEqual(@as(usize, 1), b.in_count);
    // recv: a buffer of exactly the frame size takes it; then the queue is empty.
    var buf: [2048]u8 = undefined;
    try testing.expectEqual(@as(usize, 2048), try b.link().recv(&buf));
    try testing.expectEqual(@as(usize, 0), try b.link().recv(&buf));
    // An empty poll does not skip the next frame.
    b.deliver("z");
    try testing.expectEqual(@as(usize, 1), try b.link().recv(&buf));
    try testing.expectEqual(@as(u8, 'z'), buf[0]);
    // deliver: oversized frames and a full queue are counted, not stored.
    b.deliver(&over);
    try testing.expectEqual(@as(usize, 1), b.dropped);
    while (b.in_count < b.in.len) b.deliver("x");
    b.deliver("y");
    try testing.expectEqual(@as(usize, 2), b.dropped);
    // recv into a buffer smaller than the frame is an error.
    var small: [0]u8 = undefined;
    try testing.expectError(error.RecvFailed, b.link().recv(&small));
}

// ── whole-module mutation audit 2026-11-18 (second pass): socket and double pins ──

test "TcpTransport.read: a buffer shorter than a TPKT header is refused, one of exactly four is not" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    fixture.tt.setReadTimeout(100);
    var three: [3]u8 = undefined;
    try testing.expectError(error.ReadFailed, fixture.tt.transport().read(&three));
    // Four octets are a legal buffer: the silent peer is an idle round, not a failure.
    var four: [4]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), try fixture.tt.transport().read(&four));
}

test "TcpTransport.read: a TPKT exactly as long as the caller's buffer is delivered" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    const frame = [_]u8{ tpkt.version, 0, 0, 8, 1, 2, 3, 4 };
    _ = std.posix.system.write(fixture.peer.socket.handle, &frame, frame.len);
    var exact: [8]u8 = undefined;
    fixture.tt.setReadTimeout(500);
    try testing.expectEqual(@as(usize, 8), try fixture.tt.transport().read(&exact));
    try testing.expectEqualSlices(u8, &frame, &exact);
}

/// The write half of `readOnce`: pushes frames at a peer that never reads
/// until the socket buffers are full and the write blocks.
fn writeUntilBlocked(t: *TcpTransport) TransportError!void {
    const chunk: [65536]u8 = @splat(0);
    var i: usize = 0;
    while (i < 4096) : (i += 1) try t.transport().write(&chunk);
}

test "a canceled blocking write surfaces Canceled, not WriteFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    var fut = try io.concurrent(writeUntilBlocked, .{&fixture.tt});
    // Long enough that the kernel buffers are full and the write is parked.
    try io.sleep(.fromMilliseconds(500), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
}

test "LoopTransport: clearSent forgets what was written, and the next write starts over" {
    const lt = try testing.allocator.create(LoopTransport);
    defer testing.allocator.destroy(lt);
    lt.* = .{};
    try lt.transport().write("abc");
    try testing.expectEqualStrings("abc", lt.sent());
    lt.clearSent();
    try testing.expectEqual(@as(usize, 0), lt.sent().len);
    try lt.transport().write("de");
    try testing.expectEqualStrings("de", lt.sent());
}

// ── delta audit 2026-12-05: the timed reader's bookkeeping ─────────────────

test "a timeout round does not leave its flag behind for a later cancel" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    // Round one: nothing arrives, the wait times out, the read answers "idle".
    fixture.tt.setReadTimeout(30);
    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), try fixture.tt.transport().read(&buf));
    try testing.expect(fixture.tt.reader.?.timed_out);

    // Round two is canceled. A stale `timed_out` would make it look like a
    // second idle round and the caller would poll on for ever.
    fixture.tt.setReadTimeout(600);
    var fut = try io.concurrent(readOnce, .{ &fixture.tt, &buf });
    try io.sleep(.fromMilliseconds(100), .awake);
    try testing.expectError(error.Canceled, fut.cancel(io));
}

test "waitReadableMs: a wait of its own length restores the reader's timeout, and a closed peer is readable" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    fixture.tt.ensure();
    fixture.tt.reader.?.timeout_ms = 777;
    try testing.expect(!try fixture.tt.waitReadableMs(20));
    try testing.expectEqual(@as(?u32, 777), fixture.tt.reader.?.timeout_ms);

    // A clean close is "readable": the read that follows reports the end of the
    // stream, it is not an idle round.
    fixture.peer.shutdown(io, .both) catch {};
    try testing.expect(try fixture.tt.waitReadableMs(500));
}

test "a peer that closes before a frame is EndOfStream under a read timeout, not an idle round" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    fixture.tt.setReadTimeout(500);
    fixture.peer.shutdown(io, .both) catch {};
    var buf: [64]u8 = undefined;
    try testing.expectError(error.EndOfStream, fixture.tt.transport().read(&buf));
}

test "TimedReader.stream stops at the caller's writer: octets beyond it stay buffered" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    const ten = "0123456789";
    _ = std.posix.system.write(fixture.peer.socket.handle, ten, ten.len);
    fixture.tt.ensure();
    fixture.tt.reader.?.timeout_ms = 500;
    var small: [4]u8 = undefined;
    var w: std.Io.Writer = .fixed(&small);
    const n = try fixture.tt.reader.?.interface.stream(&w, .limited(4));
    try testing.expectEqual(@as(usize, 4), n);
    try testing.expectEqualStrings("0123", &small);
    try testing.expectEqual(@as(usize, 6), fixture.tt.reader.?.interface.bufferedLen());
}

/// An `Io` fault injector: a timed wait that the scheduler cannot run concurrently.
fn noConcurrency(_: ?*anyopaque, _: *std.Io.Batch, _: std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void {
    return error.ConcurrencyUnavailable;
}

test "a timed read on an Io that cannot run it concurrently fails as a resource error" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try silentListener(io);
    defer server.deinit(io);
    var fixture = try SilentPeer.open(io, &server);
    defer fixture.close(io);

    var vtable = io.vtable.*;
    vtable.batchAwaitConcurrent = noConcurrency;
    fixture.tt.io = .{ .userdata = io.userdata, .vtable = &vtable };
    fixture.tt.setReadTimeout(30);
    var buf: [64]u8 = undefined;
    try testing.expectError(error.ReadFailed, fixture.tt.transport().read(&buf));
    try testing.expectEqual(@as(?std.Io.net.Stream.Reader.Error, error.SystemResources), fixture.tt.reader.?.err);
    try testing.expect(!fixture.tt.reader.?.timed_out);
    fixture.tt.io = io;
}
