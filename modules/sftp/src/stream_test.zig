// SPDX-License-Identifier: MIT

//! `FileReader` and `FileWriter` against the server in memory, which answers
//! out of order, short, in pieces and with a no, and against `sftp.Server`.

const std = @import("std");
const testing = std.testing;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const sftp = @import("root.zig");
const Client = sftp.Client;
const FileReader = sftp.FileReader;
const FileWriter = sftp.FileWriter;
const Server = @import("test_server.zig").Server;
const server_test = @import("server_test.zig");

const gpa = testing.allocator;

/// `n` octets that differ from place to place.
fn pattern(n: usize) ![]u8 {
    const data = try gpa.alloc(u8, n);
    for (data, 0..) |*b, i| b.* = @truncate(i ^ (i >> 8) ^ (i >> 16));
    return data;
}

const Shuffle = struct {
    prng: std.Random.DefaultPrng,

    fn choices(s: *Shuffle) Server.Choices {
        return .{ .context = s, .pick = pick };
    }

    fn pick(context: *anyopaque, most: usize) usize {
        const s: *Shuffle = @ptrCast(@alignCast(context));
        return s.prng.random().uintAtMost(usize, most);
    }
};

/// A server in memory and a client of it. Stays where it is.
const Bench = struct {
    server: Server,
    client: Client,
    buffer: [4096]u8,

    fn init(b: *Bench, options: Client.Options) !void {
        b.server = .init(gpa, &b.buffer);
        errdefer b.server.deinit();
        b.client = try .init(gpa, &b.server.reader, b.server.writer(), options);
    }

    fn deinit(b: *Bench) void {
        b.client.deinit();
        b.server.deinit();
    }

    fn open(b: *Bench, name: []const u8) !sftp.File {
        return b.client.open(name, .{ .read = true, .write = true, .create = true }, .{});
    }
};

test "reads, writes and other calls at once, answered out of order and short" {
    const data = try pattern(60_000);
    defer gpa.free(data);
    for (0..30) |seed| {
        var shuffle: Shuffle = .{ .prng = .init(seed) };
        var b: Bench = undefined;
        try b.init(.{ .max_outstanding = if (seed % 3 == 0) 3 else 64 });
        defer b.deinit();
        const c = &b.client;
        b.server.choices = shuffle.choices();
        b.server.longest_read = if (seed % 2 == 0) 700 else std.math.maxInt(u32);
        try b.server.put("in", data, 0o100644);
        const in = try b.open("in");
        const out = try b.open("out");

        var rbuf: [9000]u8 = undefined;
        var wbuf: [2000]u8 = undefined;
        var r: FileReader = undefined;
        try r.init(c, in, &rbuf, .{ .chunk = 1000, .requests = 6 });
        defer r.deinit();
        var w: FileWriter = undefined;
        try w.init(c, out, &wbuf, .{ .chunk = 1500, .requests = 5 });
        defer w.deinit();

        const random = shuffle.prng.random();
        var at: usize = 0;
        var buf: [3000]u8 = undefined;
        while (true) {
            const n = r.interface.readSliceShort(buf[0..random.intRangeAtMost(usize, 1, buf.len)]) catch return error.TestUnexpectedResult;
            try testing.expectEqualSlices(u8, data[at..][0..n], buf[0..n]);
            try w.interface.writeAll(buf[0..n]);
            at += n;
            try testing.expectEqual(@as(u64, at), r.pos());
            try testing.expectEqual(@as(u64, at), w.pos());
            // No more is asked for than the buffer holds.
            try testing.expect(r.download.next - r.pos() <= rbuf.len);
            switch (random.uintLessThan(u8, 8)) {
                0 => try testing.expectEqual(@as(?u64, 60_000), (try c.stat("in")).size),
                1 => try w.interface.flush(),
                2 => {
                    var some: [100]u8 = undefined;
                    try testing.expectEqual(@as(usize, 100), try c.readAt(in, &some, 17));
                    try testing.expectEqualSlices(u8, data[17..117], &some);
                },
                else => {},
            }
            if (n == 0) break;
        }
        try testing.expectEqual(data.len, at);
        try w.interface.flush();
        try testing.expectEqual(@as(u64, data.len), w.confirmed());
        try testing.expectEqualSlices(u8, data, b.server.get("out").?);
        try c.close(in);
        try c.close(out);
        try testing.expectEqual(@as(usize, 0), b.server.openHandles());
    }
}

test "one file into another on one client, over sftp.Server and a directory" {
    if (server_test.no_directory_fs) return error.SkipZigTest;
    var b: server_test.Bench = undefined;
    try b.init(.{}, .{ .max_read = 4096 });
    defer b.deinit();
    const c = &b.client;
    const data = try pattern(100_000);
    defer gpa.free(data);
    try b.fs.root.writeFile(testing.io, .{ .sub_path = "a", .data = data });
    const from = try c.open("a", .{ .read = true }, .{});
    const to = try c.open("b", .{ .write = true, .create = true }, .{});

    var rbuf: [20_000]u8 = undefined;
    var wbuf: [512]u8 = undefined;
    var r: FileReader = undefined;
    try r.init(c, from, &rbuf, .{});
    defer r.deinit();
    var w: FileWriter = undefined;
    try w.init(c, to, &wbuf, .{});
    defer w.deinit();
    try testing.expectEqual(data.len, try r.interface.streamRemaining(&w.interface));
    try c.close(to); // flushes
    try testing.expectError(error.WriteFailed, w.interface.flush());
    try testing.expectEqual(@as(?sftp.stream.Error, error.Closed), w.err);
    try c.close(from);
    try testing.expectError(error.ReadFailed, r.interface.takeByte());
    const got = try b.fs.root.readFileAlloc(testing.io, "b", gpa, .unlimited);
    defer gpa.free(got);
    try testing.expectEqualSlices(u8, data, got);
    try testing.expectEqual(@as(usize, 0), b.openHandles());
}

test "the end, a file that grows and shrinks, seek and discard" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const c = &b.client;
    const data = try pattern(5000);
    defer gpa.free(data);
    try b.server.put("f", data[0..3000], 0o100644);
    const f = try b.open("f");
    var rbuf: [1024]u8 = undefined;
    var r: FileReader = undefined;
    try r.init(c, f, &rbuf, .{ .chunk = 256, .offset = 10 });
    defer r.deinit();

    var out: [4000]u8 = undefined;
    try testing.expectEqual(@as(usize, 2990), try r.interface.readSliceShort(&out));
    try testing.expectEqualSlices(u8, data[10..3000], out[0..2990]);
    // The end again, and then what has been appended.
    try testing.expectError(error.EndOfStream, r.interface.takeByte());
    try c.writeAt(f, data[3000..], 3000);
    try testing.expectEqual(@as(usize, 2000), try r.interface.readSliceShort(&out));
    try testing.expectEqualSlices(u8, data[3000..], out[0..2000]);

    // Seek: back, forward within what is buffered (nothing is asked again), far.
    try r.seekTo(100);
    try testing.expectEqualSlices(u8, data[100..140], try r.interface.take(40));
    const reads = b.server.served.get(.read);
    try r.seekTo(150);
    try testing.expectEqual(reads, b.server.served.get(.read));
    try testing.expectEqualSlices(u8, data[150..160], try r.interface.take(10));
    try r.seekTo(4999);
    try testing.expectEqual(@as(u8, data[4999]), try r.interface.takeByte());
    try r.seekTo(2000);
    try r.interface.discardAll(1500);
    try testing.expectEqual(@as(u64, 3500), r.pos());
    try testing.expectEqual(@as(u8, data[3500]), try r.interface.takeByte());

    // Shrunk under the reader: what was read ahead may still come, then the end.
    try r.seekTo(0);
    _ = try r.interface.take(10);
    try c.setstat("f", .{ .size = 2000 });
    b.server.nodes.items[0].data.items.len = 2000;
    try r.seekTo(1990);
    var tail: [100]u8 = undefined;
    try testing.expectEqual(@as(usize, 10), try r.interface.readSliceShort(&tail));
    try r.seekTo(std.math.maxInt(u64));
    try testing.expectError(error.EndOfStream, r.interface.takeByte());
}

test "a line at a time out of a buffer of one line, and a buffer of one octet" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const text = "one\ntwo two\nthree\n";
    try b.server.put("f", text, 0o100644);
    const f = try b.open("f");
    var lbuf: [8]u8 = undefined;
    var r: FileReader = undefined;
    try r.init(&b.client, f, &lbuf, .{});
    defer r.deinit();
    for ([_][]const u8{ "one", "two two", "three" }) |want| {
        try testing.expectEqualStrings(want, (try r.interface.takeDelimiter('\n')).?);
    }
    try testing.expectEqual(null, try r.interface.takeDelimiter('\n'));

    var one: [1]u8 = undefined;
    var tiny: FileReader = undefined;
    try tiny.init(&b.client, f, &one, .{});
    defer tiny.deinit();
    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    _ = try tiny.interface.streamRemaining(&sink.writer);
    try testing.expectEqualStrings(text, sink.written());

    var w: FileWriter = undefined;
    try w.init(&b.client, f, &.{}, .{});
    defer w.deinit();
    try w.seekTo(4);
    try w.interface.print("{d}", .{123456});
    try w.interface.splatByteAll('x', 3);
    try w.interface.flush();
    try testing.expectEqualStrings("one\n123456xxxhree\n", b.server.get("f").?);
}

test "a refused read comes after what is before it, and stays until a seek" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const data = try pattern(10_000);
    defer gpa.free(data);
    try b.server.put("f", data, 0o100644);
    b.server.bad_octet = 6000;
    const f = try b.open("f");
    var rbuf: [8192]u8 = undefined;
    var r: FileReader = undefined;
    try r.init(&b.client, f, &rbuf, .{ .chunk = 1000 });
    defer r.deinit();
    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    try testing.expectError(error.ReadFailed, r.interface.streamRemaining(&sink.writer));
    try testing.expectEqualSlices(u8, data[0..6000], sink.written());
    try testing.expectEqual(@as(?sftp.stream.Error, error.PermissionDenied), r.err);
    try testing.expectEqualStrings("permission_denied", r.refusal.text());
    try testing.expectError(error.ReadFailed, r.interface.takeByte());
    b.server.bad_octet = null;
    try testing.expectError(error.ReadFailed, r.interface.takeByte());
    try r.seekTo(6000);
    try testing.expectEqual(data[6000], try r.interface.takeByte());
}

test "a refused write is told by a later write or flush, and by close, never lost" {
    const data = try pattern(20_000);
    defer gpa.free(data);
    for (0..20) |seed| {
        var shuffle: Shuffle = .{ .prng = .init(seed) };
        var b: Bench = undefined;
        try b.init(.{});
        defer b.deinit();
        const c = &b.client;
        b.server.choices = shuffle.choices();
        b.server.bad_octet = 7500;
        const f = try b.open("f");
        var wbuf: [700]u8 = undefined;
        var w: FileWriter = undefined;
        try w.init(c, f, &wbuf, .{ .chunk = 1000, .requests = 1 + @as(u16, @intCast(seed % 4)) });
        defer w.deinit();
        var at: usize = 0;
        const failed = while (at < data.len) : (at += 500) {
            w.interface.writeAll(data[at..][0..500]) catch break true;
            // Another call takes the answers in as well.
            if (seed % 2 == 0) _ = try c.stat("f");
        } else false;
        if (!failed) try testing.expectError(error.WriteFailed, w.interface.flush());
        try testing.expectError(error.WriteFailed, w.interface.flush());
        try testing.expectError(error.WriteFailed, w.interface.writeAll(data));
        try testing.expectEqual(@as(?sftp.stream.Error, error.RemoteFailure), w.err);
        // Up to the refused chunk, whatever came after it.
        try testing.expect(w.confirmed() <= 7500);
        try testing.expectEqualSlices(u8, data[0..@intCast(w.confirmed())], b.server.get("f").?[0..@intCast(w.confirmed())]);
        try testing.expectError(error.WriteFailed, w.seekTo(0));
        try testing.expectError(error.RemoteFailure, c.close(f));
        try testing.expectEqual(@as(usize, 0), b.server.openHandles());
    }
}

test "close flushes: a write that only close learns of, and data only in the buffer" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const c = &b.client;
    var f = try b.open("f");
    var wbuf: [100]u8 = undefined;
    var w: FileWriter = undefined;
    try w.init(c, f, &wbuf, .{});
    defer w.deinit();
    try w.interface.writeAll("kept");
    try c.close(f);
    try testing.expectEqualStrings("kept", b.server.get("f").?);

    f = try b.open("g");
    var w2: FileWriter = undefined;
    try w2.init(c, f, &wbuf, .{});
    defer w2.deinit();
    b.server.bad_octet = 0;
    try w2.interface.writeAll("lost");
    try testing.expectError(error.RemoteFailure, c.close(f));
    try testing.expectEqual(@as(usize, 0), b.server.openHandles());
}

test "the transport fails: a reader goes on, a writer is done for" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const c = &b.client;
    const data = try pattern(3000);
    defer gpa.free(data);
    try b.server.put("f", data, 0o100644);
    const f = try b.open("f");
    var rbuf: [1000]u8 = undefined;
    var r: FileReader = undefined;
    try r.init(c, f, &rbuf, .{ .chunk = 500 });
    defer r.deinit();
    var wbuf: [100]u8 = undefined;
    var w: FileWriter = undefined;
    try w.init(c, f, &wbuf, .{});
    defer w.deinit();

    // The stream answers nothing for a while.
    const Flaky = struct {
        fn stream(_: *Reader, _: *Writer, _: std.Io.Limit) Reader.StreamError!usize {
            return error.ReadFailed;
        }
    };
    const real = b.server.reader.vtable;
    const flaky: Reader.VTable = .{ .stream = Flaky.stream };
    _ = try r.interface.take(10);
    r.interface.tossBuffered();
    b.server.reader.vtable = &flaky;
    var one: [1]u8 = undefined;
    while (r.interface.readSliceShort(&one)) |_| r.interface.tossBuffered() else |err| try testing.expectEqual(error.ReadFailed, err);
    try testing.expectEqual(@as(?sftp.stream.Error, error.ReadFailed), r.err);
    b.server.reader.vtable = real;
    const at = r.pos();
    try testing.expectEqual(data[@intCast(at)], try r.interface.takeByte());

    try w.interface.writeAll("abc");
    b.server.reader.vtable = &flaky;
    try testing.expectError(error.WriteFailed, w.interface.flush());
    b.server.reader.vtable = real;
    try testing.expectError(error.WriteFailed, w.interface.flush());
    try testing.expectEqual(@as(u64, 0), w.confirmed());
}

test "before file data is sent, no read ahead is left on the way" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const data = try pattern(10_000);
    defer gpa.free(data);
    try b.server.put("f", data, 0o100644);
    const f = try b.open("f");
    const g = try b.open("g");
    var rbuf: [4096]u8 = undefined;
    var r: FileReader = undefined;
    try r.init(&b.client, f, &rbuf, .{ .chunk = 512 });
    defer r.deinit();
    _ = try r.interface.take(100);
    try testing.expect(r.download.waiting());
    var w: FileWriter = undefined;
    try w.init(&b.client, g, &.{}, .{});
    defer w.deinit();
    try w.interface.writeAll("x");
    try testing.expect(!r.download.waiting());
    try r.interface.discardAll(5000);
    try testing.expect(r.download.waiting());
    try b.client.writeAt(g, "y", 0);
    try testing.expect(!r.download.waiting());
    // Those a seek has abandoned bring their data all the same.
    try r.seekTo(0);
    _ = try r.interface.take(1);
    try r.seekTo(9000);
    try testing.expect(b.client.session.readsOutstanding());
    try w.interface.writeAll("z");
    try testing.expect(!b.client.session.readsOutstanding());
    try testing.expectEqual(data[9000], try r.interface.takeByte());
}

test "deinit with answers to come, and a client that goes first" {
    var b: Bench = undefined;
    try b.init(.{ .max_outstanding = 4 });
    var server_alive = true;
    defer if (server_alive) b.server.deinit();
    const data = try pattern(10_000);
    defer gpa.free(data);
    try b.server.put("f", data, 0o100644);
    const f = try b.open("f");
    var rbuf: [4096]u8 = undefined;
    for (0..10) |_| {
        var r: FileReader = undefined;
        try r.init(&b.client, f, &rbuf, .{ .chunk = 512 });
        _ = try r.interface.take(100);
        r.deinit();
        var w: FileWriter = undefined;
        try w.init(&b.client, f, &.{}, .{ .chunk = 3 });
        try w.interface.writeAll(data[0..10]);
        w.deinit();
    }
    try testing.expectEqual(@as(?u64, 10_000), (try b.client.stat("f")).size);

    var r: FileReader = undefined;
    try r.init(&b.client, f, &rbuf, .{});
    var w: FileWriter = undefined;
    try w.init(&b.client, f, &rbuf, .{});
    _ = try r.interface.take(1);
    b.client.deinit();
    r.interface.tossBuffered();
    try testing.expectError(error.ReadFailed, r.interface.takeByte());
    try testing.expectError(error.WriteFailed, w.interface.flush());
    try testing.expectError(error.Closed, r.seekTo(0));
    r.deinit();
    w.deinit();
    b.server.deinit();
    server_alive = false;
}

fn readAllOf(allocator: std.mem.Allocator, data: []const u8, seed: u64) !void {
    var shuffle: Shuffle = .{ .prng = .init(seed) };
    var buffer: [4096]u8 = undefined;
    var server: Server = .init(gpa, &buffer);
    defer server.deinit();
    server.choices = shuffle.choices();
    try server.put("f", data, 0o100644);
    var c: Client = try .init(allocator, &server.reader, server.writer(), .{});
    defer c.deinit();
    const f = try c.open("f", .{ .read = true, .write = true }, .{});
    var rbuf: [2048]u8 = undefined;
    var r: FileReader = undefined;
    try r.init(&c, f, &rbuf, .{ .chunk = 256 });
    defer r.deinit();
    var wbuf: [64]u8 = undefined;
    var w: FileWriter = undefined;
    try w.init(&c, f, &wbuf, .{ .chunk = 300 });
    defer w.deinit();
    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    _ = r.interface.streamRemaining(&sink.writer) catch |err| {
        if (r.err) |e| if (e == error.OutOfMemory) return error.OutOfMemory;
        return err;
    };
    try testing.expectEqualSlices(u8, data, sink.written());
}

test "every allocation may fail, and nothing leaks" {
    const data = try pattern(3000);
    defer gpa.free(data);
    for (0..4) |seed| try testing.checkAllAllocationFailures(gpa, readAllOf, .{ data, seed });
}
