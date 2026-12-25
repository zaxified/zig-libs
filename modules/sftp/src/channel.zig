// SPDX-License-Identifier: MIT

//! A `std.Io.Reader` and a `std.Io.Writer` over an SSH channel.

const std = @import("std");
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Makes a byte stream of `Channel`, which is `ssh.connection.Session` or
/// anything with the same
///
/// - `writeData([]const u8) !void`: sends all of it, and while the peer's
///   window is closed takes in what comes and appends it to `stdout`;
/// - `pumpOnce() !Event`: takes in one message, data goes to `stdout`;
/// - `stdout: std.ArrayList(u8)`;
/// - `ch: struct { got_eof: bool, got_close: bool, … }`.
///
/// or, for a server, `ssh.serverconn.Channel` or anything with the same
///
/// - `write([]const u8) !void`: the same, as to who waits;
/// - `read([]u8) !usize`: at least one octet, or 0 at the end.
///
/// This module does not import `ssh`: any other byte stream does as well.
///
/// **Why both sides cannot wait for each other.** Client and channel are used
/// by one thread, so an upload that waits for the window does not read
/// answers. The rule is that *who is blocked in a write takes in what comes*:
/// `writeData` puts the answers aside in `stdout` and grants the server new
/// window for them, so the server is never stuck with an answer it cannot
/// send, goes on reading, and opens our window again. The other half of the
/// rule is here: the reader gives out what lies in `stdout` before it waits
/// for a message, because what it waits for may have come long ago. What is
/// put aside is bounded by the answers to the outstanding requests, a few
/// hundred octets each in an upload, and in any case by the channel's
/// `max_output`.
///
/// The `ChannelStream` must stay where it is while its `reader` and `writer`
/// are in use.
pub fn ChannelStream(comptime Channel: type) type {
    return struct {
        channel: *Channel,
        /// Of `channel.stdout`: how much has been read already.
        taken: usize = 0,
        /// Why `reader` or `writer` failed.
        err: ?anyerror = null,
        reader: Reader,
        writer: Writer,

        const Self = @This();

        /// `read_buffer` must not be empty for `Client`. With 32 KiB and more
        /// in `write_buffer`, small requests share a packet of the channel.
        pub fn init(channel: *Channel, read_buffer: []u8, write_buffer: []u8) Self {
            return .{
                .channel = channel,
                .reader = .{ .vtable = &.{ .stream = stream }, .buffer = read_buffer, .seek = 0, .end = 0 },
                .writer = .{ .vtable = &.{ .drain = drain }, .buffer = write_buffer },
            };
        }

        /// `Client`'s channel collects what came in `stdout`; `Server`'s hands it over.
        const serves = !@hasField(Channel, "stdout");

        fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
            const self: *Self = @alignCast(@fieldParentPtr("reader", r));
            const channel = self.channel;
            if (serves) {
                const buffer = limit.slice(try w.writableSliceGreedy(1));
                const n = channel.read(buffer) catch |err| {
                    self.err = err;
                    return error.ReadFailed;
                };
                if (n == 0) return error.EndOfStream;
                w.advance(n);
                return n;
            }
            while (self.taken == channel.stdout.items.len) {
                channel.stdout.clearRetainingCapacity();
                self.taken = 0;
                if (channel.ch.got_eof or channel.ch.got_close) return error.EndOfStream;
                _ = channel.pumpOnce() catch |err| {
                    self.err = err;
                    return error.ReadFailed;
                };
            }
            const n = try w.write(limit.sliceConst(channel.stdout.items[self.taken..]));
            self.taken += n;
            return n;
        }

        fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const self: *Self = @alignCast(@fieldParentPtr("writer", w));
            try self.send(w.buffered());
            w.end = 0;
            var n: usize = 0;
            for (data[0 .. data.len - 1]) |part| {
                try self.send(part);
                n += part.len;
            }
            for (0..splat) |_| {
                try self.send(data[data.len - 1]);
                n += data[data.len - 1].len;
            }
            return n;
        }

        fn send(self: *Self, data: []const u8) Writer.Error!void {
            if (data.len == 0) return;
            (if (serves) self.channel.write(data) else self.channel.writeData(data)) catch |err| {
                self.err = err;
                return error.WriteFailed;
            };
        }
    };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A channel with a window, and a server behind it that answers every whole
/// 10 octets with 3 and gives the window back only when it can answer: it
/// takes nothing in while an answer of its own does not fit our window.
const TightChannel = struct {
    stdout: std.ArrayList(u8) = .empty,
    ch: struct { got_eof: bool = false, got_close: bool = false } = .{},
    /// What we may send, and the server may.
    out_window: usize = 7,
    in_window: usize = 4,
    received: usize = 0,
    owed: usize = 0,
    fails: bool = false,
    pumps: usize = 0,

    fn deinit(c: *TightChannel) void {
        c.stdout.deinit(testing.allocator);
    }

    pub fn writeData(c: *TightChannel, data: []const u8) !void {
        if (c.fails) return error.ChannelClosed;
        var rest = data;
        while (rest.len != 0) {
            while (c.out_window == 0) _ = try c.pumpOnce();
            const n = @min(rest.len, c.out_window);
            c.out_window -= n;
            c.owed += (c.received + n) / 10 - c.received / 10;
            c.received += n;
            rest = rest[n..];
        }
    }

    pub fn pumpOnce(c: *TightChannel) !enum { data, window, eof } {
        c.pumps += 1;
        if (c.fails) return error.ChannelClosed;
        if (c.owed != 0) {
            if (c.in_window < 3) return error.TestServerStuck;
            try c.stdout.appendSlice(testing.allocator, "ans");
            c.owed -= 1;
            // `pumpOnce` of ssh tops the window up as it takes data in.
            return .data;
        }
        if (c.out_window == 0) {
            c.out_window = 7;
            return .window;
        }
        c.ch.got_eof = true;
        return .eof;
    }
};

test "a write larger than the window puts the answers aside, and the reader finds them" {
    var channel: TightChannel = .{};
    defer channel.deinit();
    var rb: [16]u8 = undefined;
    var wb: [8]u8 = undefined;
    var s: ChannelStream(TightChannel) = .init(&channel, &rb, &wb);
    const data: [1000]u8 = @splat('d');
    try s.writer.writeAll(&data);
    try s.writer.splatByteAll('e', 50);
    try s.writer.flush();
    try testing.expectEqual(@as(usize, 1050), channel.received);
    // Every answer but the last ones came while we were writing.
    try testing.expect(channel.stdout.items.len >= 100 * 3);
    const waited = channel.pumps;
    try testing.expectEqualStrings("ansans", try s.reader.take(6));
    try testing.expectEqual(waited, channel.pumps);
    var rest: [105 * 3 - 6]u8 = undefined;
    try s.reader.readSliceAll(&rest);
    try testing.expectError(error.EndOfStream, s.reader.takeByte());
    // Read to the end, the channel's memory is used again from the front.
    try testing.expectEqual(@as(usize, 0), channel.stdout.items.len);
}

test "what the channel failed with is kept" {
    var channel: TightChannel = .{ .fails = true };
    defer channel.deinit();
    var rb: [16]u8 = undefined;
    var s: ChannelStream(TightChannel) = .init(&channel, &rb, &.{});
    try testing.expectError(error.ReadFailed, s.reader.takeByte());
    try testing.expectEqual(@as(?anyerror, error.ChannelClosed), s.err);
    s.err = null;
    try testing.expectError(error.WriteFailed, s.writer.writeAll("x"));
    try testing.expectEqual(@as(?anyerror, error.ChannelClosed), s.err);
}

/// Gives and takes 5 octets at a time.
const Halves = struct {
    in: []const u8,
    out: std.ArrayList(u8) = .empty,
    fails: bool = false,

    pub fn read(c: *Halves, buf: []u8) !usize {
        if (c.fails) return error.ChannelClosed;
        const n = @min(buf.len, c.in.len, 5);
        @memcpy(buf[0..n], c.in[0..n]);
        c.in = c.in[n..];
        return n;
    }

    pub fn write(c: *Halves, data: []const u8) !void {
        if (c.fails) return error.ChannelClosed;
        try c.out.appendSlice(testing.allocator, data);
    }
};

test "a channel of the server's side" {
    var channel: Halves = .{ .in = "request and more" };
    defer channel.out.deinit(testing.allocator);
    var rb: [16]u8 = undefined;
    var wb: [8]u8 = undefined;
    var s: ChannelStream(Halves) = .init(&channel, &rb, &wb);
    try testing.expectEqualStrings("request and more", try s.reader.take(16));
    try testing.expectError(error.EndOfStream, s.reader.takeByte());
    try s.writer.writeAll("an answer");
    try s.writer.flush();
    try testing.expectEqualStrings("an answer", channel.out.items);
    channel.fails = true;
    try testing.expectError(error.ReadFailed, s.reader.takeByte());
    try testing.expectEqual(@as(?anyerror, error.ChannelClosed), s.err);
}
