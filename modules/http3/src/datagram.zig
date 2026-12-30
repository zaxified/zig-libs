// SPDX-License-Identifier: MIT

//! HTTP datagrams (RFC 9297) of one request, for whoever answers it or sent it: the handle `Datagrams`, and the
//! queue behind it. `server.ServerConnection.datagramsOf`, `serve.Server.datagrams` and `client.Client.datagrams` give
//! the handle. A datagram may be lost and may overtake another; what must arrive belongs on the stream, for instance in
//! a DATAGRAM capsule (`capsule`), which is also the way when `maxSize` is null.

const std = @import("std");
const Allocator = std.mem.Allocator;

/// The bounds of each direction of one request. A queue that is full gives up its oldest (received) or refuses
/// (`send`). Memory is used by a request that has datagrams only.
pub const Options = struct {
    /// Datagrams held at once.
    queue: u16 = 32,
    /// Payload octets held at once.
    octets: u32 = 64 * 1024,
    /// Server: the most octets of datagrams received and not yet read, of all requests of one connection; over it
    /// the oldest of the connection go.
    connection_octets: u32 = 1 << 20,
    /// Server: datagrams kept that came before the head of their request was read, of all requests of one
    /// connection (RFC 9297 section 2.1; `session.Ahead`). 0: they are dropped.
    ahead: u8 = 4,
    /// How long such a one waits for the head, in milliseconds.
    ahead_wait_ms: u32 = 500,
};

pub const SendError = error{
    /// The request or its connection is over, or our side of it is.
    Closed,
    /// No datagrams can be sent: the peer takes none, or has not said yet. A capsule on the stream is what is left.
    Unsupported,
    /// Longer than `maxSize`, or than the queue holds at all.
    TooLarge,
    /// The queue is full: drop it, which is as good, or try later.
    QueueFull,
    OutOfMemory,
};

pub const ReceiveError = error{
    /// The connection or the request is gone.
    Closed,
    /// The wait was canceled.
    Canceled,
    /// The datagram is longer than the buffer: it is dropped, and the next call gives the next one.
    BufferTooSmall,
};

/// Of `Datagrams.sendBy`: `SendError` without `QueueFull`, which it waits out.
pub const SendByError = error{
    Closed,
    Unsupported,
    TooLarge,
    OutOfMemory,
    /// The queue was full for all of the time given.
    Timeout,
    /// The wait was canceled.
    Canceled,
};

/// Of `Datagrams.receiveBy`.
pub const ReceiveByError = ReceiveError || error{
    /// None came in the time given.
    Timeout,
};

/// How long a call waits: not at all, for as long as it takes, or so many milliseconds.
pub const Wait = union(enum) { none, forever, ms: u32 };

/// Who is told of each datagram as it comes (`Datagrams.listen`). `payload` is good until `call` returns.
pub const Listener = struct {
    ctx: ?*anyopaque,
    call: *const fn (ctx: ?*anyopaque, payload: []const u8) void,
};

/// The datagrams of one request. A value: copy it, keep it as long as the request lives (in a handler, until it
/// returns; at a client, until the response's `deinit`).
pub const Datagrams = struct {
    ctx: *anyopaque,
    id: u62,
    table: *const Table,

    /// What stands behind a handle. `send` waits only with `.ms`, and says `QueueFull` only without it; `receive`
    /// says `Timeout` only with `.ms`.
    pub const Table = struct {
        maxSize: *const fn (ctx: *anyopaque, id: u62) ?usize,
        send: *const fn (ctx: *anyopaque, id: u62, bytes: []const u8, wait: Wait) (SendError || SendByError)!void,
        receive: *const fn (ctx: *anyopaque, id: u62, buf: []u8, wait: Wait) ReceiveByError!?[]u8,
        listen: *const fn (ctx: *anyopaque, id: u62, listener: ?Listener) void,
    };

    /// The most `send` takes now, a hint: it follows the path. Null when none can be sent.
    pub fn maxSize(d: Datagrams) ?usize {
        return d.table.maxSize(d.ctx, d.id);
    }

    /// Copies `bytes`. It goes out when the connection has room for it, or never.
    pub fn send(d: Datagrams, bytes: []const u8) SendError!void {
        return d.table.send(d.ctx, d.id, bytes, .none) catch |err| switch (err) {
            error.Timeout, error.Canceled => unreachable, // it did not wait
            else => |e| e,
        };
    }

    /// `send` that waits for room in the queue of this request, `timeout_ms` at the most, where `send` says
    /// `QueueFull`: for a sender that would rather be slowed down than lose what it sends. The queue empties as
    /// fast as the connection takes datagrams, which is as fast as its congestion control lets them go. With 0 it
    /// does not wait, and a full queue is `Timeout`.
    pub fn sendBy(d: Datagrams, bytes: []const u8, timeout_ms: u32) SendByError!void {
        return d.table.send(d.ctx, d.id, bytes, .{ .ms = timeout_ms }) catch |err| switch (err) {
            error.QueueFull => unreachable, // it waited, and said `Timeout`
            else => |e| e,
        };
    }

    /// The oldest received, in `buf`; waits for one. Null: the peer ended its side of the request and none is left.
    pub fn receive(d: Datagrams, buf: []u8) ReceiveError!?[]u8 {
        return d.table.receive(d.ctx, d.id, buf, .forever) catch |err| switch (err) {
            error.Timeout => unreachable, // the wait has no end
            else => |e| e,
        };
    }

    /// `receive` that waits `timeout_ms` at the most: `error.Timeout` when none came, and the request goes on. For
    /// a tunnel that has something else to do when its peer is silent (a keep-alive, an idle limit of its own).
    pub fn receiveBy(d: Datagrams, buf: []u8, timeout_ms: u32) ReceiveByError!?[]u8 {
        return d.table.receive(d.ctx, d.id, buf, .{ .ms = timeout_ms });
    }

    /// `receive` that does not wait: null when there is none now.
    pub fn tryReceive(d: Datagrams, buf: []u8) ReceiveError!?[]u8 {
        return d.table.receive(d.ctx, d.id, buf, .none) catch |err| switch (err) {
            error.Timeout => unreachable, // it did not wait
            else => |e| e,
        };
    }

    /// From now on every datagram that comes for this request is given to `listener` as it comes, in the order
    /// of coming, and none is queued: nobody has to sit in `receive` for them. Those that are queued now are given
    /// first, inside this call. Null ends it, and the queue is as before; when the call returns, no call of the
    /// listener is under way and none will come.
    ///
    /// The listener runs on the task that drives the connection, **with the connection's lock held**: it has to
    /// be quick and may call nothing of this handle, of the request or of its connection (a wait for the lock that
    /// it holds never ends). Handing the payload to a socket or a queue of its own is what it is for. While one is
    /// set `receive` gets nothing.
    ///
    /// Take it away before what its `ctx` points to goes: in a handler before it returns, at a client before the
    /// response's `deinit`.
    pub fn listen(d: Datagrams, listener: ?Listener) void {
        d.table.listen(d.ctx, d.id, listener);
    }
};

/// A queue of copies, bounded in number and octets. The octets are wiped before they are freed.
pub const Queue = struct {
    const Item = struct { bytes: []u8, seq: u64 = 0 };

    items: std.Deque(Item) = .empty,
    octets: usize = 0,

    pub fn len(q: *const Queue) usize {
        return q.items.len;
    }

    pub fn fits(q: *const Queue, o: Options, n: usize) bool {
        return q.items.len < o.queue and n <= o.octets and q.octets <= o.octets - n;
    }

    /// Copies `bytes` to the end. `error.Full`: there is no room.
    pub fn push(q: *Queue, gpa: Allocator, o: Options, bytes: []const u8) error{ Full, OutOfMemory }!void {
        if (!q.fits(o, bytes.len)) return error.Full;
        const copy = try gpa.dupe(u8, bytes);
        errdefer gpa.free(copy);
        try q.items.pushBack(gpa, .{ .bytes = copy });
        q.octets += copy.len;
    }

    /// As `push`, but the oldest make room. What can never fit is dropped.
    /// `seq` says when it came, among the queues that share a bound.
    pub fn pushDropping(q: *Queue, gpa: Allocator, o: Options, bytes: []const u8, seq: u64) void {
        if (bytes.len > o.octets or o.queue == 0) return;
        while (!q.fits(o, bytes.len)) q.drop(gpa);
        // Without memory it is lost, as a datagram may be.
        q.push(gpa, o, bytes) catch return;
        q.items.backPtr().?.seq = seq;
    }

    /// The `seq` of the oldest.
    pub fn oldest(q: *const Queue) ?u64 {
        return if (q.items.front()) |x| x.seq else null;
    }

    pub fn front(q: *const Queue) ?[]u8 {
        return if (q.items.front()) |x| x.bytes else null;
    }

    /// Takes the oldest out: the caller owns it, and gives it to `free` or back with `putBack`.
    pub fn take(q: *Queue) ?[]u8 {
        const item = (q.items.popFront() orelse return null).bytes;
        q.octets -= item.len;
        return item;
    }

    /// In front again. It was in the queue a moment ago, so there is room in its memory.
    pub fn putBack(q: *Queue, gpa: Allocator, item: []u8) void {
        q.items.pushFront(gpa, .{ .bytes = item }) catch return free(gpa, item);
        q.octets += item.len;
    }

    pub fn free(gpa: Allocator, item: []u8) void {
        std.crypto.secureZero(u8, item);
        gpa.free(item);
    }

    pub fn drop(q: *Queue, gpa: Allocator) void {
        free(gpa, q.take() orelse return);
    }

    /// The oldest into `buf`; null when there is none. One that does not fit is dropped.
    pub fn read(q: *Queue, gpa: Allocator, buf: []u8) error{BufferTooSmall}!?[]u8 {
        const item = q.front() orelse return null;
        if (item.len > buf.len) {
            q.drop(gpa);
            return error.BufferTooSmall;
        }
        const out = buf[0..item.len];
        @memcpy(out, item);
        q.drop(gpa);
        return out;
    }

    pub fn clear(q: *Queue, gpa: Allocator) void {
        while (q.len() != 0) q.drop(gpa);
    }

    pub fn deinit(q: *Queue, gpa: Allocator) void {
        q.clear(gpa);
        q.items.deinit(gpa);
        q.* = .{};
    }
};

const testing = std.testing;

test "a queue of datagrams holds what its bounds allow, gives up the oldest, and drops one that does not fit the buffer" {
    const gpa = testing.allocator;
    var q: Queue = .{};
    defer q.deinit(gpa);
    const o: Options = .{ .queue = 3, .octets = 8 };
    try q.push(gpa, o, "ab");
    try q.push(gpa, o, "");
    try testing.expectError(error.Full, q.push(gpa, o, "1234567"));
    try q.push(gpa, o, "cd");
    try testing.expectError(error.Full, q.push(gpa, o, ""));
    // One longer than all of it has no room in an empty queue either.
    var empty: Queue = .{};
    try testing.expectError(error.Full, empty.push(gpa, o, "123456789"));
    // The oldest go until there is room.
    q.pushDropping(gpa, o, "12345678", 0);
    try testing.expectEqual(1, q.len());
    try testing.expectEqual(8, q.octets);
    // Longer than all of it: dropped itself, and nothing else is.
    q.pushDropping(gpa, o, "123456789", 0);
    try testing.expectEqual(1, q.len());
    var small: [4]u8 = undefined;
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("12345678", (try q.read(gpa, &buf)).?);
    // One that does not fit the buffer does not stand in the way of the next.
    try q.push(gpa, o, "123456");
    try q.push(gpa, o, "7");
    try testing.expectError(error.BufferTooSmall, q.read(gpa, &small));
    try testing.expectEqualStrings("7", (try q.read(gpa, &buf)).?);
    try testing.expectEqual(@as(?[]u8, null), try q.read(gpa, &buf));
    // One as long as the buffer fits it.
    try q.push(gpa, o, "1234");
    try testing.expectEqualStrings("1234", (try q.read(gpa, &small)).?);
    try q.push(gpa, o, "x");
    try q.push(gpa, o, "y");
    const first = q.take().?;
    q.putBack(gpa, first);
    try testing.expectEqualStrings("x", (try q.read(gpa, &buf)).?);
    try testing.expectEqual(1, q.octets);
}

test "a queue of datagrams without memory stays as it was" {
    for (0..2) |fail_at| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = fail_at });
        var q: Queue = .{};
        defer q.deinit(failing.allocator());
        try testing.expectError(error.OutOfMemory, q.push(failing.allocator(), .{}, "ab"));
        try testing.expectEqual(0, q.len());
        try testing.expectEqual(0, q.octets);
    }
}
