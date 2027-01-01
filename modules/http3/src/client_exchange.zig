// SPDX-License-Identifier: MIT

//! One request of a client and its answer, between the thread that asks and the one that drives connections
//! (its OWNER). Both hold a reference; the lock is held for moments, and nobody waits with it.
//!
//! The caller waits at `bell`, which the owner rings when something it may wait for has changed. The owner waits
//! at nothing: the caller puts the exchange into the owner's `Mailbox`, once however much has changed.
//!
//! **What was sent is what was sent.** The owner sends the head under the lock and says so (`Stage.sent`). A caller
//! that sets `quit` before that knows that nothing has left and nothing will, so it may ask elsewhere. An early request
//! does not count as sent until its connection is up: whoever sends one has agreed that it may arrive twice.

const std = @import("std");
const datagram = @import("datagram.zig");
const http = @import("http");
const qpack = @import("qpack");
const transport = @import("transport.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
pub const Error = http.Client.Error;
pub const Field = qpack.Field;
pub const HeaderList = qpack.HeaderList;
pub const Address = transport.Address;

/// Addresses of one name that are tried.
pub const max_addresses = 16;

/// Octets that one side puts in and the other takes out. What was handed out stays where it is until it is given back.
pub const Ring = struct {
    buf: []u8 = &.{},
    at: usize = 0,
    len: usize = 0,

    /// The octets that came first, as many as lie side by side.
    pub fn readable(r: *const Ring) []const u8 {
        return r.buf[r.at..][0..@min(r.len, r.buf.len - r.at)];
    }

    pub fn consume(r: *Ring, n: usize) void {
        std.debug.assert(n <= r.len);
        r.at += n;
        if (r.at >= r.buf.len) r.at -= r.buf.len;
        r.len -= n;
    }

    /// Room, as much as lies side by side.
    pub fn writable(r: *const Ring) []u8 {
        if (r.len == r.buf.len) return &.{};
        const end = r.at + r.len;
        return if (end < r.buf.len) r.buf[end..] else r.buf[end - r.buf.len .. r.at];
    }

    pub fn produce(r: *Ring, n: usize) void {
        std.debug.assert(n <= r.buf.len - r.len);
        r.len += n;
    }

    pub fn full(r: *const Ring) bool {
        return r.len == r.buf.len;
    }
};

/// Exchanges of which the owner has to look at. Any thread puts in.
pub const Mailbox = struct {
    io: Io,
    lock: Io.Mutex = .init,
    first: ?*Exchange = null,
    last: ?*Exchange = null,
    closed: bool = false,
    ctx: *anyopaque,
    /// Has the owner look here, soon. Any thread, without the mailbox's lock.
    nudge: *const fn (ctx: *anyopaque) void,

    fn put(m: *Mailbox, x: *Exchange) bool {
        {
            m.lock.lockUncancelable(m.io);
            defer m.lock.unlock(m.io);
            if (m.closed) return false;
            x.next = null;
            if (m.last) |l| l.next = x else m.first = x;
            m.last = x;
        }
        m.nudge(m.ctx);
        return true;
    }

    /// The owner: all of them, linked by `next`, first come first. `close`: no more come.
    pub fn takeAll(m: *Mailbox, close: bool) ?*Exchange {
        m.lock.lockUncancelable(m.io);
        defer m.lock.unlock(m.io);
        if (close) m.closed = true;
        defer {
            m.first = null;
            m.last = null;
        }
        return m.first;
    }
};

/// Where a request goes.
pub const Route = struct {
    /// "name:port>host:port", lower case, and what `client_addresses.Pin` adds. Requests with the same one share a
    /// connection.
    key: []const u8,
    name_len: u16,
    /// Octets at the end of `key`: the addresses the caller gave. 0: he gave none, and the name is looked up.
    pin_len: u16 = 0,
    /// Of the origin.
    name_port: u16,
    /// To connect to.
    port: u16,

    /// Who has to be there: what the certificate is for.
    pub fn name(r: *const Route) []const u8 {
        return r.key[0..r.name_len];
    }

    /// Whose addresses are asked for: the origin's, or an alternative's (RFC 7838).
    pub fn host(r: *const Route) []const u8 {
        const at = std.mem.findScalarPos(u8, r.key, r.name_len, '>').? + 1;
        return r.key[at..std.mem.findScalarLast(u8, r.key[0 .. r.key.len - r.pin_len], ':').?];
    }

    /// `client_addresses.Pin.key` of the addresses the caller gave; empty: they are looked up.
    pub fn pin(r: *const Route) []const u8 {
        return r.key[r.key.len - r.pin_len ..];
    }
};

/// What a connection has shown of the place it goes to.
pub const Sign = union(enum) {
    /// Who has to be there is there, at this address. Null: another one was there before, and serves.
    up: ?Address,
    /// Nobody was reached at this address, and it was not our wish to end the attempt; or a connection to it took requests and
    /// answered none, or took none while some waited.
    useless: Address,
    /// It has answered a request.
    answered,
    /// What a round trip to this address takes, in nanoseconds, as a connection that serves has measured it: when
    /// it came up, and again when it ended, if it had answered a request.
    round_trip: struct { address: Address, ns: u64 },
};

/// It goes up, but for two steps: back from `connected` when that connection takes no more requests (`Pool.leave`), and
/// from `sent` when the server did not take early data (`Pool.takeBack`).
pub const Stage = enum {
    /// Nothing is known of a connection.
    queued,
    /// None may be made: there are as many as may be.
    held,
    /// One is being made.
    dialing,
    /// There is one; the request waits for its turn.
    connected,
    /// The head is out, and the server is who it should be.
    sent,
};

pub const Exchange = struct {
    gpa: Allocator,
    io: Io,
    refs: std.atomic.Value(u8) = .init(2),
    lock: Io.Mutex = .init,
    bell: std.atomic.Value(u32) = .init(0),
    /// The caller waits, or is about to.
    parked: bool = false,

    // ── the request: written before the owner sees it
    /// Every text of `route` and `fields`.
    text: []u8 = &.{},
    route: Route = undefined,
    fields: []const Field = &.{},
    has_body: bool = false,
    /// A CONNECT with `:protocol`: it waits until the server has said that it takes one (RFC 9220), and after a 2xx the
    /// two bodies are the directions of a tunnel, each at its own pace. `tunnel_buf` holds the buffers of `reader` and
    /// `upload`.
    tunnel: bool = false,
    tunnel_buf: []u8 = &.{},
    /// The bounds of its datagrams; null: it has none.
    datagrams: ?datagram.Options = null,
    /// It may be sent before the handshake is done, where anybody who records it can send it again.
    early_ok: bool = false,
    /// What went through its memory is zeroed.
    wipe: bool = false,
    /// The caller wants the interim answers, too.
    wants_interims: bool = false,
    /// The largest buffer for the body of the answer.
    buffer: u32 = 64 << 10,

    // ── the caller's word, under the lock
    /// It wants no more. Nothing is sent that is not sent.
    quit: bool = false,
    up: Ring = .{},
    up_end: bool = false,
    addresses: [max_addresses]Address = undefined,
    address_count: u8 = 0,
    /// The first of them is on trial (`client_history.zig`).
    trial: bool = false,
    /// `addresses` is answered, with `lookup_error` if that is set.
    resolved: bool = false,
    lookup_error: ?Error = null,

    // ── the owner's word, under the lock
    stage: Stage = .queued,
    /// The owner needs addresses of `route.host`, and asks this caller.
    wants_addresses: bool = false,
    was_early: bool = false,
    /// The server wants no more of the body.
    up_closed: bool = false,
    status: u16 = 0,
    head: ?HeaderList = null,
    /// The most a datagram of it takes now; null: none can be sent.
    datagram_max: ?usize = null,
    /// Received and not taken, and to be sent.
    datagrams_in: datagram.Queue = .{},
    datagrams_out: datagram.Queue = .{},
    /// The caller found `datagrams_out` full and waits for room (`Datagrams.sendBy`).
    datagrams_full: bool = false,
    /// The caller's, while it listens (`Datagrams.listen`): the owner tells it what comes, and `datagrams_in` stays
    /// empty.
    datagrams_listener: ?datagram.Listener = null,
    /// Those the caller has not taken yet. All of them came before `head`.
    interims: std.ArrayList(HeaderList) = .empty,
    down: Ring = .{},
    /// What came whole together with the end of the connection, behind `down`.
    rest: std.ArrayList(u8) = .empty,
    rest_at: usize = 0,
    /// More of `rest` is on its way: neither `down_end` nor `failure` counts yet.
    settling: bool = false,
    down_end: bool = false,
    /// `down` is full and the owner stopped.
    down_blocked: bool = false,
    trailers: ?HeaderList = null,
    /// A call of `trailer` waited as long as it may: the calls after it do not wait again.
    end_given_up: bool = false,
    failure: ?Error = null,
    /// The server said that it did nothing for this request (RFC 9114 section 4.1.1).
    unprocessed: bool = false,
    /// Its connection ended without an answer to any request.
    barren: bool = false,
    /// `failure` is the end of its connection, which had taken it: what the server did with it is not known.
    cut: bool = false,
    /// The server takes no `tunnel`. Nothing was sent; `failure` is set too.
    no_tunnel: bool = false,

    // ── the mailbox: under the lock
    /// Null: the owner has let go.
    box: ?*Mailbox = null,
    /// It lies in there.
    posted: bool = false,
    /// The mailbox's.
    next: ?*Exchange = null,

    // ── the owner's
    /// Where it waits, and the connection it is on.
    origin: ?*anyopaque = null,
    place: ?*anyopaque = null,
    id: transport.StreamId = undefined,
    dirty: bool = false,
    up_done: bool = false,
    body_ready: bool = false,
    ended: bool = false,
    interim_heads: u8 = 0,
    spill: std.ArrayList(u8) = .empty,

    // ── the caller's
    reader: Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
    /// How long one read may wait. 0: for ever.
    read_timeout_ms: u32 = 0,
    read_error: ?Error = null,
    /// The writer of a tunnel.
    upload: Upload = undefined,

    pub fn unref(x: *Exchange) void {
        if (x.refs.fetchSub(1, .acq_rel) != 1) return;
        const gpa = x.gpa;
        const bufs = [_][]u8{ x.tunnel_buf, x.text, x.up.buf, x.down.buf, x.rest.allocatedSlice(), x.spill.allocatedSlice() };
        for (bufs) |b| {
            if (x.wipe) std.crypto.secureZero(u8, b);
            gpa.free(b);
        }
        gpa.free(x.fields);
        if (x.head) |*h| h.deinit(gpa);
        for (x.interims.items) |*h| h.deinit(gpa);
        x.datagrams_in.deinit(gpa);
        x.datagrams_out.deinit(gpa);
        x.interims.deinit(gpa);
        if (x.trailers) |*t| t.deinit(gpa);
        gpa.destroy(x);
    }

    pub fn acquire(x: *Exchange) void {
        x.lock.lockUncancelable(x.io);
    }

    pub fn release(x: *Exchange) void {
        x.lock.unlock(x.io);
    }

    // ── the owner's side ────────────────────────────────────────────────

    /// Something changed. Under the lock. Of a tunnel two threads may wait, and both look.
    pub fn ring(x: *Exchange) void {
        if (!x.parked) return;
        x.parked = false;
        _ = x.bell.fetchAdd(1, .release);
        // The readers and writers of a tunnel and of its datagrams may all be asleep.
        x.io.futexWake(u32, &x.bell.raw, std.math.maxInt(u32));
    }

    /// Under the lock. The first one counts, and none after the end.
    pub fn fail(x: *Exchange, err: Error) void {
        if (x.failure != null or x.down_end) return;
        x.failure = err;
        x.ring();
    }

    /// The owner lets go; `x` may be gone when this returns. Not under the lock.
    pub fn letGo(x: *Exchange) void {
        x.acquire();
        x.box = null;
        // A writer may wait for room that nobody makes any more.
        x.ring();
        const posted = x.posted;
        x.release();
        // Else `took` does it, which still finds it in the mailbox.
        if (!posted) x.unref();
    }

    /// The owner took it out of the mailbox. False: it had let go before, and `x` may be gone.
    pub fn took(x: *Exchange) bool {
        x.acquire();
        x.posted = false;
        const gone = x.box == null;
        x.release();
        if (gone) x.unref();
        return !gone;
    }

    // ── the caller's side ───────────────────────────────────────────────

    /// Hands it to its owner. False: that one is no more, and has no reference.
    pub fn submit(x: *Exchange, box: *Mailbox) bool {
        x.acquire();
        x.box = box;
        x.poke();
        const taken = x.posted;
        if (!taken) x.box = null;
        x.release();
        if (!taken) x.unref();
        return taken;
    }

    /// Has the owner look. Under the lock, in which the owner lets go: so its mailbox is there.
    pub fn poke(x: *Exchange) void {
        const box = x.box orelse return;
        if (!x.posted) x.posted = box.put(x);
    }

    /// Until the owner rings, or `until`; it may also return for nothing. Under the lock, which it gives up meanwhile.
    pub fn park(x: *Exchange, until: ?Io.Timestamp) Io.Cancelable!void {
        x.parked = true;
        const seen = x.bell.load(.acquire);
        x.release();
        defer x.acquire();
        return x.io.futexWaitTimeout(u32, &x.bell.raw, seen, if (until) |t| .{ .deadline = .{ .raw = t, .clock = .awake } } else .none);
    }

    /// The caller wants no more of it, and gives up its reference.
    pub fn drop(x: *Exchange) void {
        x.acquire();
        if (x.box != null) {
            x.quit = true;
            x.poke();
        }
        x.release();
        x.unref();
    }

    /// The caller's reader of the body of the answer.
    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const x: *Exchange = @alignCast(@fieldParentPtr("reader", r));
        if (limit == .nothing) return 0;
        x.acquire();
        defer x.release();
        const until: ?Io.Timestamp = after(x.io, x.read_timeout_ms);
        while (true) {
            const first = x.down.readable();
            if (first.len != 0) {
                const part = limit.sliceConst(first);
                // The owner only appends meanwhile.
                x.release();
                const wrote = w.write(part);
                x.acquire();
                const n = try wrote;
                x.down.consume(n);
                if (x.down_blocked and x.down.len <= x.down.buf.len / 2) {
                    x.down_blocked = false;
                    x.poke();
                }
                return n;
            }
            if (!x.settling) {
                const more = x.rest.items[x.rest_at..];
                if (more.len != 0) {
                    // Nobody touches it any more.
                    x.release();
                    const wrote = w.write(limit.sliceConst(more));
                    x.acquire();
                    const n = try wrote;
                    x.rest_at += n;
                    return n;
                }
                if (x.down_end) return error.EndOfStream;
                if (x.failure) |err| return x.failRead(err);
            }
            if (passed(x.io, until)) return x.failRead(error.Timeout);
            x.park(until) catch return x.failRead(error.Canceled);
        }
    }

    fn failRead(x: *Exchange, err: Error) error{ReadFailed} {
        if (x.read_error == null) x.read_error = err;
        return error.ReadFailed;
    }

    /// For `http.Client.synthetic`. The caller's reference is the response's.
    pub fn body(x: *Exchange) http.Client.SyntheticBody {
        return .{ .reader = &x.reader, .ctx = x, .close = close, .failure = whyFailed, .trailer_at = trailerAt };
    }

    fn close(ctx: ?*anyopaque) void {
        drop(@ptrCast(@alignCast(ctx.?)));
    }

    fn whyFailed(ctx: ?*anyopaque) ?Error {
        const x: *Exchange = @ptrCast(@alignCast(ctx.?));
        if (x.read_error) |err| return err;
        if (!x.tunnel) return null;
        if (x.upload.why) |err| return err;
        x.acquire();
        defer x.release();
        return x.failure;
    }

    // ── datagrams, for the caller ───────────────────────────────────────

    pub fn datagramHandle(x: *Exchange) ?datagram.Datagrams {
        if (x.datagrams == null) return null;
        return .{ .ctx = x, .id = 0, .table = &datagram_table };
    }

    const datagram_table: datagram.Datagrams.Table = .{ .maxSize = datagramSize, .send = datagramSend, .receive = datagramReceive, .listen = datagramListen };

    /// Under the lock from the first call to the last line, and the owner calls a listener under it too: what was
    /// queued is told first, and for null no call is under way when this returns.
    fn datagramListen(ctx: *anyopaque, _: u62, listener: ?datagram.Listener) void {
        const x: *Exchange = @ptrCast(@alignCast(ctx));
        x.acquire();
        defer x.release();
        if (listener) |l| while (x.datagrams_in.take()) |item| {
            l.call(l.ctx, item);
            datagram.Queue.free(x.gpa, item);
        };
        x.datagrams_listener = listener;
    }

    fn datagramSize(ctx: *anyopaque, _: u62) ?usize {
        const x: *Exchange = @ptrCast(@alignCast(ctx));
        x.acquire();
        defer x.release();
        return if (x.datagram_max) |most| @min(most, x.datagrams.?.octets) else null;
    }

    fn datagramSend(ctx: *anyopaque, _: u62, bytes: []const u8, wait: datagram.Wait) (datagram.SendError || datagram.SendByError)!void {
        const x: *Exchange = @ptrCast(@alignCast(ctx));
        x.acquire();
        defer x.release();
        const until = x.datagramUntil(wait);
        while (true) {
            if (x.failure != null or x.box == null or x.quit or x.up_end or x.up_closed) return error.Closed;
            const most = x.datagram_max orelse return error.Unsupported;
            if (bytes.len > most or bytes.len > x.datagrams.?.octets) return error.TooLarge;
            if (x.datagrams_out.push(x.gpa, x.datagrams.?, bytes)) |_| break else |err| switch (err) {
                error.Full => {},
                error.OutOfMemory => return error.OutOfMemory,
            }
            if (wait == .none) return error.QueueFull;
            if (passed(x.io, until)) return error.Timeout;
            // The owner rings when it has taken one out.
            x.datagrams_full = true;
            try x.park(until);
        }
        x.poke();
    }

    fn datagramUntil(x: *const Exchange, wait: datagram.Wait) ?Io.Timestamp {
        return switch (wait) {
            // `after` reads 0 as no end; a wait of nothing ends at once.
            .ms => |ms| after(x.io, ms) orelse Io.Clock.awake.now(x.io),
            .none, .forever => null,
        };
    }

    fn datagramReceive(ctx: *anyopaque, _: u62, buf: []u8, wait: datagram.Wait) datagram.ReceiveByError!?[]u8 {
        const x: *Exchange = @ptrCast(@alignCast(ctx));
        x.acquire();
        defer x.release();
        const until = x.datagramUntil(wait);
        while (true) {
            if (try x.datagrams_in.read(x.gpa, buf)) |bytes| return bytes;
            if (x.failure != null) return error.Closed;
            if (x.down_end or wait == .none) return null;
            if (passed(x.io, until)) return error.Timeout;
            try x.park(until);
        }
    }

    /// For `http.Client.synthetic`, beside `body`: the server has accepted.
    pub fn tunnelEnds(x: *Exchange) http.Client.SyntheticTunnel {
        return .{ .reader = &x.reader, .writer = &x.upload.writer, .ctx = x, .set_read_timeout = setReadTimeout, .end = endUpload, .shutdown = cutOff };
    }

    fn setReadTimeout(ctx: ?*anyopaque, limit: u32) void {
        const x: *Exchange = @ptrCast(@alignCast(ctx.?));
        x.read_timeout_ms = limit;
    }

    /// Nothing more goes to the server.
    pub fn endUpload(ctx: ?*anyopaque) void {
        const x: *Exchange = @ptrCast(@alignCast(ctx.?));
        x.acquire();
        defer x.release();
        x.up_end = true;
        x.poke();
    }

    /// Any thread: whoever reads or writes returns.
    fn cutOff(ctx: ?*anyopaque) void {
        const x: *Exchange = @ptrCast(@alignCast(ctx.?));
        x.acquire();
        defer x.release();
        x.quit = true;
        x.fail(error.ConnectionClosed);
        x.ring();
        x.poke();
    }

    /// Asked only for a body that was read to its end (`http.Client.SyntheticBody.trailer_at`), so no octet waits for a
    /// reader that will not come: the wait below is for the end of the stream alone. With a declared length the body
    /// ends before the stream does, and the trailers come behind it.
    ///
    /// The wait is `body_read_timeout_ms` long, once for the response: a caller that asks for several fields of a
    /// stream that does not end pays it at the first. With no limit (0, the default) it is as long as a read of the
    /// body would be: until the stream ends or fails, or the connection does.
    fn trailerAt(ctx: ?*anyopaque, index: usize) ?http.Header {
        const x: *Exchange = @ptrCast(@alignCast(ctx.?));
        x.acquire();
        defer x.release();
        x.awaitTrailers();
        // They do not change once they are here.
        const list = x.trailers orelse return null;
        if (index >= list.fields.len) return null;
        return .{ .name = list.fields[index].name, .value = list.fields[index].value };
    }

    /// Under the lock. Until the trailers are here, the stream has ended or failed, or one read of the body would
    /// have been given up, which is remembered. A cancellation ends it too, and stays pending.
    fn awaitTrailers(x: *Exchange) void {
        if (x.end_given_up) return;
        const until: ?Io.Timestamp = after(x.io, x.read_timeout_ms);
        while (x.trailers == null and (x.settling or (!x.down_end and x.failure == null))) {
            if (passed(x.io, until)) {
                x.end_given_up = true;
                return;
            }
            x.park(until) catch return x.io.recancel();
        }
    }
};

/// What a caller writes the body of its request to. Nothing is buffered in front of the ring, but for a tunnel.
pub const Upload = struct {
    x: *Exchange,
    until: ?Io.Timestamp,
    writer: Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    /// Why it failed; null: the exchange itself knows, or the server wants no more.
    why: ?Error = null,

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const u: *Upload = @alignCast(@fieldParentPtr("writer", w));
        // A tunnel's writer has a buffer.
        try u.put(w.buffered());
        w.end = 0;
        var total: usize = 0;
        for (data, 1..) |part, i| {
            for (0..if (i == data.len) splat else 1) |_| {
                try u.put(part);
                total += part.len;
            }
        }
        return total;
    }

    fn put(u: *Upload, bytes: []const u8) Io.Writer.Error!void {
        const x = u.x;
        var left = bytes;
        x.acquire();
        defer x.release();
        while (left.len != 0) {
            // An answer that is whole needs no more of the question; a tunnel has a direction of its own to end.
            if (x.failure != null or x.up_closed or x.up_end or x.quit or (if (x.tunnel) x.box == null else x.down_end)) return error.WriteFailed;
            const room = x.up.writable();
            if (room.len == 0) {
                if (passed(x.io, u.until)) {
                    u.why = error.Timeout;
                    return error.WriteFailed;
                }
                x.park(u.until) catch {
                    u.why = error.Canceled;
                    return error.WriteFailed;
                };
                continue;
            }
            const n = @min(room.len, left.len);
            @memcpy(room[0..n], left[0..n]);
            left = left[n..];
            x.up.produce(n);
            x.poke();
        }
    }
};

/// A moment `ms` from now, or null for 0.
pub fn after(io: Io, ms: u64) ?Io.Timestamp {
    if (ms == 0) return null;
    // A hundred years are for ever.
    const capped: i96 = @min(ms, 100 * 365 * std.time.ms_per_day);
    return .{ .nanoseconds = Io.Clock.awake.now(io).nanoseconds + capped * std.time.ns_per_ms };
}

pub fn passed(io: Io, at: ?Io.Timestamp) bool {
    return if (at) |t| Io.Clock.awake.now(io).nanoseconds >= t.nanoseconds else false;
}

pub fn earlier(a: ?Io.Timestamp, b: ?Io.Timestamp) ?Io.Timestamp {
    const x = a orelse return b;
    const y = b orelse return a;
    return if (x.nanoseconds < y.nanoseconds) x else y;
}

test Ring {
    const testing = std.testing;
    var buf: [5]u8 = undefined;
    var r: Ring = .{ .buf = &buf };
    try testing.expectEqual(0, r.readable().len);
    try testing.expectEqual(5, r.writable().len);
    @memcpy(r.writable()[0..4], "abcd");
    r.produce(4);
    try testing.expectEqualStrings("abcd", r.readable());
    r.consume(3);
    try testing.expectEqual(1, r.writable().len);
    r.writable()[0] = 'e';
    r.produce(1);
    try testing.expectEqual(3, r.writable().len);
    @memcpy(r.writable(), "fgh");
    r.produce(3);
    try testing.expect(r.full());
    try testing.expectEqual(0, r.writable().len);
    try testing.expectEqualStrings("de", r.readable());
    r.consume(2);
    try testing.expectEqualStrings("fgh", r.readable());
    r.consume(3);
    try testing.expectEqual(0, r.len);
    const none: Ring = .{};
    try testing.expectEqual(0, none.readable().len + none.writable().len);
}

test "interim responses nobody took go with the exchange" {
    const gpa = std.testing.allocator;
    const x = try gpa.create(Exchange);
    x.* = .{ .gpa = gpa, .io = std.testing.io, .refs = .init(1) };
    for (0..2) |_| try x.interims.append(gpa, .{ .fields = try gpa.alloc(Field, 1), .storage = try gpa.alloc(u8, 3) });
    x.unref();
}

test "datagrams go until the request has its end, and what came before the end of the response is still read" {
    const testing = std.testing;
    const gpa = testing.allocator;
    var box: Mailbox = .{ .io = testing.io, .ctx = undefined, .nudge = struct {
        fn nothing(_: *anyopaque) void {}
    }.nothing };
    const x = try gpa.create(Exchange);
    x.* = .{ .gpa = gpa, .io = testing.io, .refs = .init(1), .box = &box, .datagrams = .{}, .datagram_max = 100 };
    defer x.unref();
    const d = x.datagramHandle().?;
    try d.send("goes");
    try testing.expectEqual(1, x.datagrams_out.len());
    // The caller has left, has ended what he sends, or the server wants no more of it.
    inline for (.{ "quit", "up_end", "up_closed" }) |over| {
        @field(x, over) = true;
        try testing.expectError(error.Closed, d.send("late"));
        @field(x, over) = false;
    }
    try testing.expectEqual(1, x.datagrams_out.len());

    var buf: [16]u8 = undefined;
    try testing.expectEqual(null, try d.tryReceive(&buf));
    x.datagrams_in.pushDropping(gpa, x.datagrams.?, "came", 0);
    x.down_end = true;
    try testing.expectEqualStrings("came", (try d.receive(&buf)).?);
    // No more will come, so nobody waits for it.
    try testing.expectEqual(null, try d.receive(&buf));
    x.box = null;
    try testing.expectError(error.Closed, d.send("late"));
}

/// What the owner does a while later: a datagram has come, or the response has ended.
fn laterAtOwner(x: *Exchange, what: enum { datagram, end }) void {
    std.testing.io.sleep(.fromMilliseconds(20), .awake) catch {};
    x.acquire();
    defer x.release();
    switch (what) {
        .datagram => x.datagrams_in.pushDropping(x.gpa, x.datagrams.?, "came", 0),
        .end => x.down_end = true,
    }
    x.ring();
}

test "a caller's waits with a time: Timeout when nothing came or no room was made, and at once without a time to wait" {
    const testing = std.testing;
    const gpa = testing.allocator;
    var box: Mailbox = .{ .io = testing.io, .ctx = undefined, .nudge = struct {
        fn nothing(_: *anyopaque) void {}
    }.nothing };
    const x = try gpa.create(Exchange);
    x.* = .{ .gpa = gpa, .io = testing.io, .refs = .init(1), .box = &box, .datagrams = .{ .queue = 1 }, .datagram_max = 100 };
    defer x.unref();
    const d = x.datagramHandle().?;
    var buf: [16]u8 = undefined;

    // Nothing is there. Without a time it is said at once, and no flag asks the owner for anything.
    try testing.expectError(error.Timeout, d.receiveBy(&buf, 0));
    var began = Io.Clock.awake.now(testing.io).nanoseconds;
    try testing.expectError(error.Timeout, d.receiveBy(&buf, 30));
    try testing.expect(Io.Clock.awake.now(testing.io).nanoseconds - began >= 30 * std.time.ns_per_ms);
    // One that comes while the caller waits is read, long before the minute is over.
    var owner = try std.Thread.spawn(.{}, laterAtOwner, .{ x, .datagram });
    try testing.expectEqualStrings("came", (try d.receiveBy(&buf, 60_000)).?);
    owner.join();
    // The end of the response is no Timeout: none will come.
    owner = try std.Thread.spawn(.{}, laterAtOwner, .{ x, .end });
    try testing.expectEqual(null, try d.receiveBy(&buf, 60_000));
    owner.join();

    // A queue of one that is full.
    try d.send("1st");
    try testing.expectError(error.QueueFull, d.send("2nd"));
    try testing.expectError(error.Timeout, d.sendBy("2nd", 0));
    try testing.expect(!x.datagrams_full);
    began = Io.Clock.awake.now(testing.io).nanoseconds;
    try testing.expectError(error.Timeout, d.sendBy("2nd", 30));
    try testing.expect(Io.Clock.awake.now(testing.io).nanoseconds - began >= 30 * std.time.ns_per_ms);
    // The owner is asked to say when it has taken one out.
    try testing.expect(x.datagrams_full);
    try testing.expectEqual(1, x.datagrams_out.len());
    // What a wait cannot mend is said before any wait.
    const long: [101]u8 = @splat('x');
    try testing.expectError(error.TooLarge, d.sendBy(&long, 60_000));
    x.up_end = true;
    try testing.expectError(error.Closed, d.sendBy("2nd", 60_000));
}
