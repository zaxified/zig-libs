// SPDX-License-Identifier: MIT

//! `SharedChannelStream` over an SSH in small: packets, a window for each
//! side, and a re-exchange in which nobody may send anything else between his
//! `k` and his `n`. The same over the module `ssh` is in `tools/interop.zig`.

const std = @import("std");
const sftp = @import("root.zig");
const parallel_test = @import("parallel_test.zig");
const Tube = parallel_test.Tube;
const SharedChannelStream = sftp.SharedChannelStream;
const Io = std.Io;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const testing = std.testing;
const gpa = testing.allocator;
const io = testing.io;

const Kind = enum(u8) { data = 'd', window = 'w', eof = 'e', ignore = 'i', start = 'k', new_keys = 'n' };
const Packet = struct { kind: Kind, body: []const u8 };

const Transport = struct {
    reader: *Reader,
    writer: *Writer,
    /// Came during a re-exchange.
    pending: std.ArrayList(u8) = .empty,
    head: usize = 0,
    scratch: [1 << 16]u8 = undefined,
    /// A re-exchange after so many packets.
    rekey_after: usize = std.math.maxInt(usize),
    packets: usize = 0,
    exchanges: usize = 0,

    fn deinit(t: *Transport) void {
        t.pending.deinit(gpa);
    }

    pub fn hasPending(t: *const Transport) bool {
        return t.head < t.pending.items.len;
    }

    fn put(t: *Transport, kind: Kind, body: []const u8) !void {
        try t.writer.writeByte(@backingInt(kind));
        try t.writer.writeInt(u16, @intCast(body.len), .big);
        try t.writer.writeAll(body);
        try t.writer.flush();
        t.packets += 1;
    }

    fn get(t: *Transport) !Packet {
        const kind = std.enums.fromInt(Kind, try t.reader.takeByte()) orelse return error.TestNoPacket;
        const len = try t.reader.takeInt(u16, .big);
        try t.reader.readSliceAll(t.scratch[0..len]);
        t.packets += 1;
        return .{ .kind = kind, .body = t.scratch[0..len] };
    }

    fn send(t: *Transport, kind: Kind, body: []const u8) !void {
        if (t.packets >= t.rekey_after) try t.rekey(false);
        try t.put(kind, body);
    }

    fn rekey(t: *Transport, begun: bool) !void {
        try t.put(.start, "");
        if (!begun) while (true) {
            const p = try t.get();
            if (p.kind == .start) break;
            if (p.kind == .new_keys) return error.TestOutOfOrder;
            var head: [3]u8 = .{ @backingInt(p.kind), 0, 0 };
            std.mem.writeInt(u16, head[1..3], @intCast(p.body.len), .big);
            try t.pending.appendSlice(gpa, &head);
            try t.pending.appendSlice(gpa, p.body);
        };
        try t.put(.new_keys, "");
        // The other side has sent nothing between the two.
        if ((try t.get()).kind != .new_keys) return error.TestOutOfOrder;
        t.packets = 0;
        t.exchanges += 1;
    }

    fn receive(t: *Transport) !?Packet {
        if (t.hasPending()) {
            const rest = t.pending.items[t.head..];
            const len = std.mem.readInt(u16, rest[1..3], .big);
            const kind: Kind = @fromBackingInt(rest[0]);
            @memcpy(t.scratch[0..len], rest[3..][0..len]);
            t.head += 3 + @as(usize, len);
            if (!t.hasPending()) {
                t.pending.clearRetainingCapacity();
                t.head = 0;
            }
            return .{ .kind = kind, .body = t.scratch[0..len] };
        }
        if (t.packets >= t.rekey_after) {
            try t.rekey(false);
            return null;
        }
        const p = try t.get();
        switch (p.kind) {
            .ignore => return null,
            .start => {
                try t.rekey(true);
                return null;
            },
            .new_keys => return error.TestOutOfOrder,
            else => return p,
        }
    }
};

const State = struct {
    remote_window: u32,
    /// What the other side may still send.
    local_window: u32,
    /// Taken in and not given back.
    owed: u32 = 0,
    got_eof: bool = false,
    got_close: bool = false,

    fn write(s: *State, t: *Transport, data: []const u8) !void {
        // `SharedChannelStream` lets nobody wait here.
        if (data.len > s.remote_window) return error.TestWouldWait;
        if (t.packets >= t.rekey_after) try t.rekey(false);
        s.remote_window -= @intCast(data.len);
        try t.put(.data, data);
    }

    fn giveBack(s: *State, t: *Transport, n: usize) !void {
        s.owed += @intCast(n);
        if (s.owed < 4) return;
        var body: [4]u8 = undefined;
        std.mem.writeInt(u32, &body, s.owed, .big);
        s.local_window += s.owed;
        s.owed = 0;
        try t.send(.window, &body);
    }

    /// The data, if it was that.
    fn takeIn(s: *State, p: Packet) !?[]const u8 {
        switch (p.kind) {
            .data => {
                if (p.body.len > s.local_window) return error.TestWindowOverrun;
                s.local_window -= @intCast(p.body.len);
                return p.body;
            },
            .window => s.remote_window += std.mem.readInt(u32, p.body[0..4], .big),
            .eof => s.got_eof = true,
            else => return error.TestNoPacket,
        }
        return null;
    }
};

/// As `ssh.connection.Session`: what comes is given back at once.
const ClientSide = struct {
    t: *Transport,
    ch: State,
    stdout: std.ArrayList(u8) = .empty,

    fn init(t: *Transport, window: u32) ClientSide {
        return .{ .t = t, .ch = .{ .remote_window = window, .local_window = window } };
    }

    fn deinit(c: *ClientSide) void {
        c.stdout.deinit(gpa);
    }

    pub fn writeData(c: *ClientSide, data: []const u8) !void {
        if (c.ch.got_close) return error.ChannelClosed;
        return c.ch.write(c.t, data);
    }

    pub fn pumpPacket(c: *ClientSide) !?enum { taken } {
        const p = try c.t.receive() orelse return null;
        const data = try c.ch.takeIn(p) orelse return .taken;
        try c.stdout.appendSlice(gpa, data);
        try c.ch.giveBack(c.t, data.len);
        return .taken;
    }
};

/// As `ssh.serverconn.Channel`: it is given back when it has been read.
const ServerSide = struct {
    conn: *Conn,
    state: State,
    in: std.ArrayList(u8) = .empty,
    head: usize = 0,
    connection: Conn,

    const Conn = struct {
        t: *Transport,
        channel: *ServerSide,

        pub fn pumpPacket(c: *Conn) !void {
            const p = try c.t.receive() orelse return;
            const data = try c.channel.state.takeIn(p) orelse return;
            try c.channel.in.appendSlice(gpa, data);
        }
    };

    fn set(c: *ServerSide, t: *Transport, window: u32) void {
        c.* = .{
            .conn = &c.connection,
            .connection = .{ .t = t, .channel = c },
            .state = .{ .remote_window = window, .local_window = window },
        };
    }

    fn deinit(c: *ServerSide) void {
        c.in.deinit(gpa);
    }

    pub fn write(c: *ServerSide, data: []const u8) !void {
        if (c.state.got_close) return error.ChannelClosed;
        return c.state.write(c.conn.t, data);
    }

    pub fn buffered(c: *const ServerSide) []const u8 {
        return c.in.items[c.head..];
    }

    pub fn gotEof(c: *const ServerSide) bool {
        return c.state.got_eof or c.state.got_close;
    }

    pub fn read(c: *ServerSide, buf: []u8) !usize {
        const n = @min(buf.len, c.buffered().len);
        if (n == 0) return error.TestWouldWait;
        @memcpy(buf[0..n], c.buffered()[0..n]);
        c.head += n;
        if (c.head == c.in.items.len) {
            c.in.clearRetainingCapacity();
            c.head = 0;
        }
        try c.state.giveBack(c.conn.t, n);
        return n;
    }
};

/// A client's side under test; the test plays the other one, packet by packet.
const Script = struct {
    up: Tube,
    down: Tube,
    buffers: [4][256]u8,
    ours: Transport,
    peer: Transport,
    channel: ClientSide,
    stream: SharedChannelStream(ClientSide),
    rb: [64]u8,
    wb: [64]u8,

    fn init(s: *Script, window: u32) !void {
        s.up = .init(&s.buffers[0], &s.buffers[1]);
        s.down = .init(&s.buffers[2], &s.buffers[3]);
        s.ours = .{ .reader = &s.down.reader, .writer = &s.up.writer };
        s.peer = .{ .reader = &s.up.reader, .writer = &s.down.writer };
        s.channel = .init(&s.ours, window);
        s.stream.init(gpa, io, &s.channel, &s.rb, &s.wb) catch return error.SkipZigTest;
    }

    fn deinit(s: *Script) void {
        s.ours.deinit();
        s.peer.deinit();
        s.channel.deinit();
        s.up.deinit();
        s.down.deinit();
    }

    fn expect(s: *Script, kind: Kind, body: []const u8) !void {
        const p = try s.peer.get();
        try testing.expectEqual(kind, p.kind);
        try testing.expectEqualStrings(body, p.body);
    }
};

fn readWord(r: *Reader, into: []u8) Reader.Error!void {
    return r.readSliceAll(into);
}

fn writeWord(w: *Writer, word: []const u8) Writer.Error!void {
    try w.writeAll(word);
    try w.flush();
}

fn concurrent(function: anytype, args: anytype) !@TypeOf(io.concurrent(function, args) catch unreachable) {
    return io.concurrent(function, args) catch return error.SkipZigTest;
}

test "who waits for the peer does not hold up who writes" {
    var s: Script = undefined;
    try s.init(100);
    defer s.deinit();
    var word: [6]u8 = undefined;
    var reading = try concurrent(readWord, .{ &s.stream.reader, &word });
    defer reading.cancel(io) catch {};
    s.down.waitForWait(1);
    try writeWord(&s.stream.writer, "question");
    try s.expect(.data, "question");
    try s.peer.put(.ignore, "");
    try s.peer.put(.data, "answer");
    try reading.await(io);
    try testing.expectEqualStrings("answer", &word);
    try s.expect(.window, &.{ 0, 0, 0, 6 });
    try s.stream.finish();
}

test "a packet that has begun holds up who writes until its end, or the end of all" {
    for ([_]bool{ true, false }) |ends_well| {
        var s: Script = undefined;
        try s.init(100);
        defer s.deinit();
        var word: [2]u8 = undefined;
        var reading = try concurrent(readWord, .{ &s.stream.reader, &word });
        defer reading.cancel(io) catch {};
        s.down.waitForWait(1);
        try writeWord(&s.down.writer, "d\x00");
        // Now it is the rest of the packet that is waited for.
        s.down.waitForWait(2);
        var writing = try concurrent(writeWord, .{ &s.stream.writer, "word" });
        defer writing.cancel(io) catch {};
        if (ends_well) {
            try writeWord(&s.down.writer, "\x02ok");
            try reading.await(io);
            try testing.expectEqualStrings("ok", &word);
            try writing.await(io);
            try s.expect(.data, "word");
            try s.stream.finish();
        } else {
            s.down.close();
            try testing.expectError(error.ReadFailed, reading.await(io));
            try testing.expect(s.stream.err != null);
            writing.await(io) catch {};
            try testing.expectError(error.ReadFailed, s.stream.reader.takeByte());
            // Nobody can go on with half a packet.
            try testing.expectError(error.BrokenTransport, s.stream.finish());
        }
    }
}

fn cancelIt(reading: *Io.Future(Reader.Error!void)) Reader.Error!void {
    return reading.cancel(io);
}

test "who reads is canceled in the middle of a packet: it is taken in whole, and the transport is good" {
    var s: Script = undefined;
    try s.init(100);
    defer s.deinit();
    var word: [20]u8 = undefined;
    var reading = try concurrent(readWord, .{ &s.stream.reader, &word });
    s.down.waitForWait(1);
    try writeWord(&s.down.writer, "d\x00");
    s.down.waitForWait(2);
    var canceling = try concurrent(cancelIt, .{&reading});
    for (0..100) |_| parallel_test.pause();
    try writeWord(&s.down.writer, "\x02okd\x00\x03two");
    // It had to wait for more, and was canceled there.
    try testing.expectError(error.ReadFailed, canceling.await(io));
    try s.stream.finish();
    try s.peer.put(.data, "more");
    while (!std.mem.endsWith(u8, s.channel.stdout.items, "more")) _ = try s.channel.pumpPacket();
}

test "who reads is canceled between two packets: the transport is good" {
    var s: Script = undefined;
    try s.init(100);
    defer s.deinit();
    var word: [4]u8 = undefined;
    var reading = try concurrent(readWord, .{ &s.stream.reader, &word });
    s.down.waitForWait(1);
    try testing.expectError(error.ReadFailed, reading.cancel(io));
    // Later ones notice it too.
    try testing.expectError(error.ReadFailed, s.stream.reader.takeByte());
    try s.stream.finish();
    try s.peer.put(.data, "more");
    _ = try s.channel.pumpPacket();
    try testing.expectEqualStrings("more", s.channel.stdout.items);
}

/// A peer that sends empty packets for ever, and never lets one end where what
/// is there ends: the first octets hold one and the first octet of the next.
const Flood = struct {
    reader: Reader = .{ .vtable = &.{ .stream = undefined, .readVec = readVec }, .buffer = &.{}, .seek = 0, .end = 0 },
    at: usize = 0,
    fills: std.atomic.Value(usize) = .init(0),
    /// Set just before the cancelation.
    asked: std.atomic.Value(bool) = .init(false),
    /// How often it goes on after that, so that the test ends without the fix.
    left: usize = 20_000,

    fn readVec(r: *Reader, _: [][]u8) Reader.Error!usize {
        const f: *Flood = @alignCast(@fieldParentPtr("reader", r));
        if (f.asked.load(.acquire)) {
            if (f.left == 0) return error.EndOfStream;
            f.left -= 1;
            // It gives the other task time to cancel; the packet is shielded.
            io.sleep(.fromMicroseconds(20), .awake) catch return error.ReadFailed;
        }
        const n: usize = if (f.at == 0) 4 else 3;
        for (0..n) |_| {
            r.buffer[r.end] = if (f.at % 3 == 0) @backingInt(Kind.ignore) else 0;
            r.end += 1;
            f.at += 1;
        }
        _ = f.fills.fetchAdd(1, .acq_rel);
        return 0;
    }
};

test "who reads is canceled while the peer always has begun the next packet" {
    var s: Script = undefined;
    try s.init(100);
    defer s.deinit();
    try s.stream.finish();
    var buffer: [64]u8 = undefined;
    var flood: Flood = .{};
    flood.reader.buffer = &buffer;
    s.ours.reader = &flood.reader;
    s.stream.init(gpa, io, &s.channel, &s.rb, &s.wb) catch return error.SkipZigTest;
    var word: [4]u8 = undefined;
    var reading = try concurrent(readWord, .{ &s.stream.reader, &word });
    while (flood.fills.load(.acquire) < 10) parallel_test.pause();
    flood.asked.store(true, .release);
    const read = reading.cancel(io);
    const why = s.stream.err;
    // Before anything can fail: it ends the task that sends.
    const finished = s.stream.finish();
    // It ended by the cancelation, not by the end of the stream, and between
    // two packets.
    try testing.expect(flood.left != 0);
    try testing.expectError(error.ReadFailed, read);
    try testing.expectEqual(error.Canceled, why.?);
    try finished;
    s.ours.reader = &s.down.reader;
}

/// A reader that stands still when it has put octets into its buffer and has
/// not come back yet, until the peer has seen the beginning of a re-exchange.
const Slow = struct {
    reader: Reader,
    buffer: [64]u8,
    tube: *Tube,
    filled: Io.Event = .unset,
    go: Io.Event = .unset,
    looked: bool = false,

    fn readVec(r: *Reader, _: [][]u8) Reader.Error!usize {
        const w: *Slow = @alignCast(@fieldParentPtr("reader", r));
        w.tube.reader.fill(1) catch |err| return err;
        const n = @min(w.tube.reader.bufferedLen(), r.buffer.len - r.end);
        @memcpy(r.buffer[r.end..][0..n], w.tube.reader.buffered()[0..n]);
        w.tube.reader.toss(n);
        @atomicStore(usize, &r.end, r.end + n, .seq_cst);
        if (w.filled.isSet()) return 0;
        w.filled.set(io);
        w.go.waitUncancelable(io);
        for (0..2000) |_| parallel_test.pause();
        if (@atomicLoad(usize, &r.seek, .seq_cst) != 0) w.looked = true;
        return 0;
    }

    fn stream(_: *Reader, _: *Writer, _: Io.Limit) Reader.StreamError!usize {
        unreachable;
    }
};

test "what one is reading in, another does not touch" {
    var s: Script = undefined;
    try s.init(100);
    defer s.deinit();
    try s.stream.finish();
    var slow: Slow = .{ .reader = undefined, .buffer = undefined, .tube = &s.down };
    slow.reader = .{ .vtable = &.{ .stream = Slow.stream, .readVec = Slow.readVec }, .buffer = &slow.buffer, .seek = 0, .end = 0 };
    s.ours.reader = &slow.reader;
    s.stream.init(gpa, io, &s.channel, &s.rb, &s.wb) catch return error.SkipZigTest;
    var word: [4]u8 = undefined;
    var reading = try concurrent(readWord, .{ &s.stream.reader, &word });
    defer reading.cancel(io) catch {};
    s.down.waitForWait(1);
    try s.peer.put(.data, "late");
    slow.filled.waitUncancelable(io);
    // Now somebody begins a re-exchange, and has to read himself.
    s.ours.rekey_after = 0;
    var writing = try concurrent(writeWord, .{ &s.stream.writer, "word" });
    defer writing.cancel(io) catch {};
    try s.expect(.start, "");
    s.ours.rekey_after = std.math.maxInt(usize);
    slow.go.set(io);
    try s.peer.put(.start, "");
    try s.expect(.new_keys, "");
    try s.peer.put(.new_keys, "");
    try reading.await(io);
    try writing.await(io);
    try testing.expectEqualStrings("late", &word);
    try testing.expect(!slow.looked);
    try s.stream.finish();
}

/// Says no to the allocation number so and so.
const Scarce = struct {
    left: usize,

    fn allocator(s: *Scarce) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }

    fn alloc(c: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *Scarce = @ptrCast(@alignCast(c));
        if (s.left == 0) return null;
        s.left -= 1;
        return gpa.rawAlloc(len, alignment, ra);
    }

    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        gpa.rawFree(memory, alignment, ra);
    }
};

test "no memory for a packet: an end, and never half of one before another" {
    for (0..4) |left| {
        var s: Script = undefined;
        try s.init(1 << 20);
        defer s.deinit();
        try s.stream.finish();
        var scarce: Scarce = .{ .left = left };
        s.stream.init(scarce.allocator(), io, &s.channel, &s.rb, &s.wb) catch return error.SkipZigTest;
        var word: [1000]u8 = undefined;
        var failed = false;
        for (1..word.len) |n| {
            @memset(word[0..n], @truncate(n));
            writeWord(&s.stream.writer, word[0..n]) catch {
                failed = true;
                break;
            };
        }
        try testing.expect(failed);
        try testing.expectError(error.WriteFailed, writeWord(&s.stream.writer, "more"));
        try testing.expectError(error.WriteFailed, s.stream.finish());
        s.up.close();
        while (s.peer.get()) |p| try testing.expectEqual(Kind.data, p.kind) else |err| try testing.expectEqual(error.EndOfStream, err);
        try testing.expectEqual(@as(usize, 0), s.peer.reader.bufferedLen());
    }
}

test "whoever writes goes on when the window opens, with a reader or without" {
    for ([_]bool{ true, false }) |with_reader| {
        var s: Script = undefined;
        try s.init(5);
        defer s.deinit();
        var word: [3]u8 = undefined;
        var reading: ?Io.Future(Reader.Error!void) = null;
        defer if (reading) |*r| r.cancel(io) catch {};
        if (with_reader) {
            reading = try concurrent(readWord, .{ &s.stream.reader, &word });
            s.down.waitForWait(1);
        }
        var writing = try concurrent(writeWord, .{ &s.stream.writer, "0123456789ab" });
        defer writing.cancel(io) catch {};
        try s.expect(.data, "01234");
        s.down.waitForWait(1);
        try s.peer.put(.window, &.{ 0, 0, 0, 1 });
        try s.expect(.data, "5");
        // Answers that come while it waits are kept.
        try s.peer.put(.data, "ans");
        try s.peer.put(.window, &.{ 0, 0, 0, 100 });
        try s.expect(.data, "6789ab");
        try writing.await(io);
        if (reading) |*r| try r.await(io) else try readWord(&s.stream.reader, &word);
        try testing.expectEqualStrings("ans", &word);
        try s.stream.finish();
    }
}

test "a re-exchange begun by either side, with data on the way that no readability tells of" {
    for ([_]bool{ true, false }) |we_begin| {
        var s: Script = undefined;
        try s.init(100);
        defer s.deinit();
        var word: [4]u8 = undefined;
        var reading = try concurrent(readWord, .{ &s.stream.reader, &word });
        defer reading.cancel(io) catch {};
        s.down.waitForWait(1);
        if (we_begin) {
            s.ours.rekey_after = 0;
            var writing = try concurrent(writeWord, .{ &s.stream.writer, "word" });
            defer writing.cancel(io) catch {};
            try s.expect(.start, "");
            s.ours.rekey_after = std.math.maxInt(usize);
            // The peer had these under way; then nothing comes any more.
            try s.peer.put(.data, "la");
            try s.peer.put(.data, "te");
            try s.peer.put(.start, "");
            try s.expect(.new_keys, "");
            try s.peer.put(.new_keys, "");
            try reading.await(io);
            try writing.await(io);
            var data = false;
            var window = false;
            while (!data or !window) switch ((try s.peer.get()).kind) {
                .data => data = true,
                .window => window = true,
                else => return error.TestUnexpectedResult,
            };
        } else {
            try writeWord(&s.stream.writer, "word");
            try s.expect(.data, "word");
            try s.peer.put(.start, "");
            try s.expect(.start, "");
            // All of ours waits for the end of it.
            var writing = try concurrent(writeWord, .{ &s.stream.writer, "more" });
            defer writing.cancel(io) catch {};
            try s.expect(.new_keys, "");
            try s.peer.put(.new_keys, "");
            try writing.await(io);
            try s.expect(.data, "more");
            try s.peer.put(.data, "late");
            try reading.await(io);
        }
        try testing.expectEqualStrings("late", &word);
        try testing.expectEqual(@as(usize, 1), s.ours.exchanges);
        try s.stream.finish();
    }
}

test "a peer that takes nothing does not hold up who reads" {
    var s: Script = undefined;
    try s.init(1 << 20);
    defer s.deinit();
    s.up.limit = 10;
    // Far more than the peer has room for, and it is not waited for.
    var much: [100_000]u8 = undefined;
    for (&much, 0..) |*x, i| x.* = @truncate(i *% 31);
    try writeWord(&s.stream.writer, &much);
    s.up.waitForBlockedWriter();
    for (0..50) |_| {
        try s.peer.put(.data, "answer");
        try testing.expectEqualStrings("answer", try s.stream.reader.take(6));
    }
    var finishing = try concurrent(SharedChannelStream(ClientSide).finish, .{&s.stream});
    var i: usize = 0;
    var given_back: usize = 0;
    while (i < much.len or given_back < 50) {
        const p = try s.peer.get();
        if (p.kind == .window) {
            given_back += 1;
            continue;
        }
        try testing.expectEqualSlices(u8, much[i..][0..p.body.len], p.body);
        i += p.body.len;
    }
    try finishing.await(io);
}

test "finish gives the transport back, with what was read ahead" {
    var s: Script = undefined;
    try s.init(100);
    defer s.deinit();
    try s.down.writer.writeAll("d\x00\x03onei\x00\x00d\x00\x03two");
    try s.down.writer.flush();
    try testing.expectEqualStrings("one", try s.stream.reader.take(3));
    try s.stream.finish();
    try testing.expectEqual(&s.down.reader, s.ours.reader);
    try testing.expectEqual(null, try s.channel.pumpPacket());
    _ = try s.channel.pumpPacket();
    try testing.expectEqualStrings("two", s.channel.stdout.items);
    try s.channel.writeData("directly");
}

test "a network that takes nothing more, one that sends nonsense, and an end" {
    var s: Script = undefined;
    try s.init(1000);
    {
        defer s.deinit();
        s.up.broken = true;
        // The first may look good: it only went into memory.
        while (true) writeWord(&s.stream.writer, "x") catch break;
        try testing.expectError(error.WriteFailed, s.stream.finish());
    }
    try s.init(1000);
    {
        defer s.deinit();
        try s.down.writer.writeAll("?\x00\x00d\x00\x01x");
        try s.down.writer.flush();
        try testing.expectError(error.ReadFailed, s.stream.reader.takeByte());
        try testing.expectEqual(@as(?anyerror, error.TestNoPacket), s.stream.err);
        // What comes after it is not looked at.
        try testing.expectError(error.ReadFailed, s.stream.reader.takeByte());
        try testing.expectError(error.BrokenTransport, s.stream.finish());
    }
    try s.init(1000);
    {
        defer s.deinit();
        try s.peer.put(.data, "last");
        try s.peer.put(.eof, "");
        try testing.expectEqualStrings("last", try s.stream.reader.take(4));
        try testing.expectError(error.EndOfStream, s.stream.reader.takeByte());
        try writeWord(&s.stream.writer, "half open");
        try s.stream.finish();
        s.channel.ch.got_close = true;
        s.channel.ch.remote_window = 0;
        s.stream.init(gpa, io, &s.channel, &s.rb, &s.wb) catch return error.SkipZigTest;
        try testing.expectError(error.WriteFailed, writeWord(&s.stream.writer, "shut"));
        try testing.expectEqual(@as(?anyerror, error.ChannelClosed), s.stream.err);
        try s.stream.finish();
    }
}

test "an Io without tasks is told so, and the transport is left alone" {
    var threaded: Io.Threaded = .init(gpa, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    var r: Reader = .fixed("");
    var none: [0]u8 = .{};
    var w: Writer = .fixed(&none);
    var t: Transport = .{ .reader = &r, .writer = &w };
    var c: ClientSide = .init(&t, 1);
    var s: SharedChannelStream(ClientSide) = undefined;
    try testing.expectError(error.ConcurrencyUnavailable, s.init(gpa, threaded.io(), &c, &.{}, &.{}));
    try testing.expectEqual(&r, t.reader);
    try testing.expectEqual(&w, t.writer);
}

fn writeByLot(w: *Writer, seed: u64, len: usize, done: *Io.Semaphore, p: *Pair) anyerror!void {
    // Or the others wait for ever for what does not come.
    errdefer p.hangUp();
    defer done.post(io);
    var data: std.Random.DefaultPrng = .init(seed);
    var lot: std.Random.DefaultPrng = .init(seed + 1);
    var buf: [3000]u8 = undefined;
    var left = len;
    while (left != 0) {
        const n = @min(left, lot.random().intRangeAtMost(usize, 1, buf.len));
        for (buf[0..n]) |*x| x.* = data.random().int(u8);
        try w.writeAll(buf[0..n]);
        if (lot.random().uintLessThan(u8, 4) == 0) try w.flush();
        left -= n;
    }
    try w.flush();
}

/// Goes on after that: the other side may still begin a re-exchange, and
/// somebody has to answer it.
fn readByLot(r: *Reader, seed: u64, len: usize, done: *Io.Semaphore, p: *Pair) anyerror!void {
    // Or the others wait for ever for what does not come.
    errdefer p.hangUp();
    {
        defer done.post(io);
        try readData(r, seed, len);
    }
    try testing.expectError(error.ReadFailed, r.takeByte());
}

fn readData(r: *Reader, seed: u64, len: usize) !void {
    var data: std.Random.DefaultPrng = .init(seed);
    var lot: std.Random.DefaultPrng = .init(seed + 2);
    var buf: [3000]u8 = undefined;
    var left = len;
    while (left != 0) {
        const n = @min(left, lot.random().intRangeAtMost(usize, 1, buf.len));
        try r.readSliceAll(buf[0..n]);
        for (buf[0..n]) |x| try testing.expectEqual(data.random().int(u8), x);
        left -= n;
    }
}

/// Both ends shared, over two tubes.
const Pair = struct {
    up: Tube,
    down: Tube,
    buffers: [4][300]u8,
    transports: [2]Transport,
    client: ClientSide,
    server: ServerSide,
    client_stream: SharedChannelStream(ClientSide),
    server_stream: SharedChannelStream(ServerSide),
    more: [4][4096]u8,

    fn init(p: *Pair, limit: usize, window: u32, rekeys: [2]usize) !void {
        p.up = .init(&p.buffers[0], &p.buffers[1]);
        p.down = .init(&p.buffers[2], &p.buffers[3]);
        p.up.limit = limit;
        p.down.limit = limit;
        p.transports = .{
            .{ .reader = &p.down.reader, .writer = &p.up.writer, .rekey_after = rekeys[0] },
            .{ .reader = &p.up.reader, .writer = &p.down.writer, .rekey_after = rekeys[1] },
        };
        p.client = .init(&p.transports[0], window);
        p.server.set(&p.transports[1], window);
        p.client_stream.init(gpa, io, &p.client, &p.more[0], &p.more[1]) catch return error.SkipZigTest;
        errdefer p.client_stream.finish() catch {};
        p.server_stream.init(gpa, io, &p.server, &p.more[2], &p.more[3]) catch return error.SkipZigTest;
    }

    fn hangUp(p: *Pair) void {
        p.up.close();
        p.down.close();
    }

    fn deinit(p: *Pair) void {
        p.hangUp();
        p.client_stream.finish() catch {};
        p.server_stream.finish() catch {};
        p.client.deinit();
        p.server.deinit();
        for (&p.transports) |*t| t.deinit();
        p.up.deinit();
        p.down.deinit();
    }
};

test "both ways at once by lot, windows and pipes narrow, re-exchanges from both sides" {
    for (0..12) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var p: Pair = undefined;
        try p.init(random.intRangeAtMost(usize, 1, 3000), random.intRangeAtMost(u32, 8, 5000), .{
            random.intRangeAtMost(usize, 3, 40), random.intRangeAtMost(usize, 3, 40),
        });
        defer p.deinit();
        const len = 60_000;
        var done: Io.Semaphore = .{};
        var tasks: [4]Io.Future(anyerror!void) = undefined;
        var n: usize = 0;
        defer for (tasks[0..n]) |*t| t.cancel(io) catch {};
        errdefer {
            // Whoever still waits ends with this.
            p.hangUp();
            std.debug.print("seed {d}: {?t} {?t}\n", .{ seed, p.client_stream.err, p.server_stream.err });
        }
        tasks[0] = try concurrent(writeByLot, .{ &p.client_stream.writer, seed, len, &done, &p });
        n = 1;
        tasks[1] = try concurrent(readByLot, .{ &p.server_stream.reader, seed, len, &done, &p });
        n = 2;
        tasks[2] = try concurrent(writeByLot, .{ &p.server_stream.writer, seed + 100, len, &done, &p });
        n = 3;
        tasks[3] = try concurrent(readByLot, .{ &p.client_stream.reader, seed + 100, len, &done, &p });
        n = 4;
        for (0..4) |_| done.waitUncancelable(io);
        // Every packet is a whole one, so this is an end between two.
        p.hangUp();
        for (&tasks) |*t| try t.await(io);
        try testing.expect(p.transports[0].exchanges > 1);
    }
}

fn thereAndBack(c: *sftp.Connection, seed: u64) anyerror!void {
    const client = try c.acquire();
    defer c.release(client);
    var name_buf: [20]u8 = undefined;
    const name = try std.mem.print(&name_buf, "file{d}", .{seed});
    var prng: std.Random.DefaultPrng = .init(seed);
    const data = try gpa.alloc(u8, 150_000);
    defer gpa.free(data);
    prng.random().bytes(data);
    var source: Reader = .fixed(data);
    _ = try client.uploadFile(name, &source, .{}, .{});
    var got: Writer.Allocating = .init(gpa);
    defer got.deinit();
    _ = try client.downloadFile(name, &got.writer, .{});
    try testing.expectEqualSlices(u8, data, got.written());
}

test "a Connection and serveParallel, each over a shared channel" {
    if (@import("server_test.zig").no_directory_fs) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs: sftp.DirectoryFs = try .init(gpa, io, tmp.dir, .{});
    var server: sftp.Server = try .init(gpa, fs.fileSystem(), .{});
    defer server.deinit();
    var p: Pair = undefined;
    try p.init(20_000, 30_000, .{ 41, 53 });
    defer p.deinit();
    var serving = try concurrent(sftp.Server.serveParallel, .{ &server, io, &p.server_stream.reader, &p.server_stream.writer, sftp.ParallelOptions{} });
    defer serving.cancel(io) catch {};
    var connection: sftp.Connection = undefined;
    try connection.init(gpa, io, &p.client_stream.reader, &p.client_stream.writer, .{});
    defer connection.deinit();
    var tasks: [5]Io.Future(anyerror!void) = undefined;
    var n: usize = 0;
    defer for (tasks[0..n]) |*t| t.cancel(io) catch {};
    while (n < tasks.len) : (n += 1) tasks[n] = try concurrent(thereAndBack, .{ &connection, n });
    for (&tasks) |*t| try t.await(io);
    try testing.expect(p.transports[0].exchanges > 1);
}
