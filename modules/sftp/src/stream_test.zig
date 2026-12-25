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

/// One remote file into another over `sftp.Server`, with a stream at one end:
/// chunks that lie whole in the client's buffer of 4096, and larger ones;
/// windows of one request on either side, and wide ones.
fn copyWithStream(comptime way: enum { download, upload }) !void {
    if (server_test.no_directory_fs) return error.SkipZigTest;
    const data = try pattern(50_000);
    defer gpa.free(data);
    for ([_]u32{ 700, 2048, 8192 }) |chunk| for ([_]u16{ 1, 3, 64 }) |requests| for ([_]u16{ 1, 40 }) |other| {
        errdefer std.debug.print("chunk {d}, requests {d} and {d}\n", .{ chunk, requests, other });
        var b: server_test.Bench = undefined;
        try b.init(.{}, .{});
        defer b.deinit();
        const c = &b.client;
        try b.fs.root.writeFile(testing.io, .{ .sub_path = "from", .data = data });
        const from = try c.open("from", .{ .read = true }, .{});
        const to = try c.open("to", .{ .write = true, .create = true }, .{});
        var buf: [3000]u8 = undefined;
        const options: sftp.TransferOptions = .{ .chunk = chunk, .requests = requests };
        switch (way) {
            .download => {
                var w: FileWriter = undefined;
                try w.init(c, to, buf[0..1000], .{ .requests = other, .chunk = 300 });
                defer w.deinit();
                try testing.expectEqual(@as(u64, data.len), try c.download(from, &w.interface, options));
                try w.interface.flush();
            },
            .upload => {
                var r: FileReader = undefined;
                try r.init(c, from, &buf, .{ .requests = other, .chunk = 700 });
                defer r.deinit();
                try testing.expectEqual(@as(u64, data.len), try c.upload(to, &r.interface, options));
            },
        }
        const got = try b.fs.root.readFileAlloc(testing.io, "to", gpa, .unlimited);
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, data, got);
        for ([_]sftp.File{ from, to }) |file| try c.close(file);
        try testing.expectEqual(@as(usize, 0), b.openHandles());
    };
}

test "a download into a stream of the same client" {
    try copyWithStream(.download);
}

test "an upload out of a stream of the same client" {
    try copyWithStream(.upload);
}

/// Sits between a transfer and a stream of the same client, and between two
/// pieces of what it passes on uses the client for something else.
const Meddler = struct {
    b: *Bench,
    random: std.Random,
    data: []const u8,
    in: *FileReader,
    out: *FileWriter,
    /// Two more streams, over files with the same octets.
    side_in: *FileReader,
    side_out: *FileWriter,
    side_at: usize = 0,
    side_done: usize = 0,
    file: sftp.File,
    depth: usize = 0,
    err: ?anyerror = null,
    sink: Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
    source: Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn meddle(m: *Meddler) anyerror!void {
        const c = &m.b.client;
        var buf: [900]u8 = undefined;
        switch (m.random.uintLessThan(u8, 9)) {
            0 => try testing.expectEqual(@as(?u64, m.data.len), (try c.stat("in")).size),
            1 => {
                const at = m.random.uintLessThan(usize, m.data.len - buf.len);
                try testing.expectEqual(buf.len, try c.readAt(m.file, &buf, at));
                try testing.expectEqualSlices(u8, m.data[at..][0..buf.len], &buf);
            },
            2 => {
                if (m.side_at == m.data.len) {
                    try m.side_in.seekTo(0);
                    m.side_at = 0;
                }
                const n = m.side_in.interface.readSliceShort(buf[0..m.random.intRangeAtMost(usize, 1, buf.len)]) catch return m.side_in.err.?;
                try testing.expectEqualSlices(u8, m.data[m.side_at..][0..n], buf[0..n]);
                m.side_at += n;
            },
            3, 4 => {
                const n = @min(m.random.uintLessThan(usize, 1500), m.data.len - m.side_done);
                m.side_out.interface.writeAll(m.data[m.side_done..][0..n]) catch return m.side_out.err.?;
                m.side_done += n;
            },
            5 => m.side_out.interface.flush() catch return m.side_out.err.?,
            6 => {
                // A transfer inside the transfer, and its own meddling.
                if (m.depth == 2) return;
                m.depth += 1;
                defer m.depth -= 1;
                var seen: Checked = .{ .m = m };
                try testing.expectEqual(@as(u64, m.data.len), try c.download(m.file, &seen.sink, .{ .chunk = 1100, .requests = 3 }));
                try testing.expectEqual(m.data.len, seen.at);
            },
            else => {},
        }
    }

    fn drain(i: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const m: *Meddler = @alignCast(@fieldParentPtr("sink", i));
        var n: usize = 0;
        for (data, 0..) |part, k| for (0..if (k == data.len - 1) splat else 1) |_| {
            var rest = part;
            while (rest.len != 0) {
                const some = m.random.intRangeAtMost(usize, 1, rest.len);
                try m.out.interface.writeAll(rest[0..some]);
                rest = rest[some..];
                n += some;
                m.meddle() catch |err| {
                    m.err = m.err orelse err;
                    return error.WriteFailed;
                };
            }
        };
        return n;
    }

    fn stream(i: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const m: *Meddler = @alignCast(@fieldParentPtr("source", i));
        m.meddle() catch |err| {
            m.err = m.err orelse err;
            return error.ReadFailed;
        };
        return m.in.interface.stream(w, limit);
    }

    /// Compares what it gets, after some meddling.
    const Checked = struct {
        m: *Meddler,
        at: usize = 0,
        sink: Writer = .{ .vtable = &.{ .drain = check }, .buffer = &.{} },

        fn check(i: *Writer, data: []const []const u8, _: usize) Writer.Error!usize {
            const k: *Checked = @alignCast(@fieldParentPtr("sink", i));
            k.m.meddle() catch |err| {
                k.m.err = k.m.err orelse err;
                return error.WriteFailed;
            };
            if (!std.mem.eql(u8, k.m.data[k.at..][0..data[0].len], data[0])) return error.WriteFailed;
            k.at += data[0].len;
            return data[0].len;
        }
    };
};

test "transfers, streams and calls inside one another, octet by octet" {
    const data = try pattern(12_000);
    defer gpa.free(data);
    for (0..60) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        var shuffle: Shuffle = .{ .prng = .init(seed) };
        const random = shuffle.prng.random();
        var b: Bench = undefined;
        try b.init(.{ .max_outstanding = ([_]u16{ 1, 2, 3, 7, 64 })[seed % 5] });
        defer b.deinit();
        const c = &b.client;
        b.server.choices = shuffle.choices();
        b.server.longest_read = random.intRangeAtMost(u32, 200, 3000);
        try b.server.put("in", data, 0o100644);
        const in = try b.open("in");
        const files = [_]sftp.File{ try b.open("down"), try b.open("up"), try b.open("side") };

        var bufs: [4][2500]u8 = undefined;
        var reader: FileReader = undefined;
        try reader.init(c, in, bufs[0][0..random.intRangeAtMost(usize, 1, 2500)], .{ .chunk = 600, .requests = 4 });
        defer reader.deinit();
        var side_in: FileReader = undefined;
        try side_in.init(c, in, &bufs[1], .{ .chunk = 400, .requests = 5 });
        defer side_in.deinit();
        var writer: FileWriter = undefined;
        try writer.init(c, files[0], bufs[2][0..random.uintAtMost(usize, 2500)], .{ .chunk = 350, .requests = random.intRangeAtMost(u16, 1, 5) });
        defer writer.deinit();
        var side_out: FileWriter = undefined;
        try side_out.init(c, files[2], &bufs[3], .{ .chunk = 500, .requests = 2 });
        defer side_out.deinit();

        var m: Meddler = .{ .b = &b, .random = random, .data = data, .in = &reader, .out = &writer, .side_in = &side_in, .side_out = &side_out, .file = in };
        errdefer std.debug.print("meddler: {?}\n", .{m.err});
        const options: sftp.TransferOptions = .{ .chunk = random.intRangeAtMost(u32, 300, 3500), .requests = random.intRangeAtMost(u16, 1, 9) };
        try testing.expectEqual(@as(u64, data.len), try c.download(in, &m.sink, options));
        try testing.expectEqual(@as(u64, data.len), try c.upload(files[1], &m.source, options));

        for (files) |file| try c.close(file);
        try testing.expectEqualSlices(u8, data, b.server.get("down").?);
        try testing.expectEqualSlices(u8, data, b.server.get("up").?);
        try testing.expectEqualSlices(u8, data[0..m.side_done], b.server.get("side").?);
        try c.close(in);
        try testing.expectEqual(@as(usize, 0), b.server.openHandles());
        try testing.expectEqual(@as(usize, 0), b.server.writes_behind_data);
    }
}

test "file data behind the last offset there is, and a writer that was closed" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const c = &b.client;
    const f = try b.open("f");
    const end = std.math.maxInt(u64);
    for ([_]u64{ end, end - 2 }) |offset| {
        var w: FileWriter = undefined;
        try w.init(c, f, &.{}, .{ .offset = offset });
        defer w.deinit();
        try testing.expectError(error.WriteFailed, w.interface.writeAll("four"));
        try testing.expectEqual(@as(?sftp.stream.Error, error.OffsetTooLarge), w.err);
        var buf: [8]u8 = undefined;
        var seeks: FileWriter = undefined;
        try seeks.init(c, f, &buf, .{});
        defer seeks.deinit();
        try seeks.seekTo(offset);
        try seeks.interface.writeAll("four");
        try testing.expect(seeks.pos() >= offset);
        try testing.expectError(error.WriteFailed, seeks.interface.flush());
        try testing.expectError(error.OffsetTooLarge, c.writeAt(f, "four", offset));
    }
    try testing.expectEqual(@as(usize, 0), b.server.served.get(.write));

    var w: FileWriter = undefined;
    try w.init(c, f, &.{}, .{});
    defer w.deinit();
    try c.close(f);
    try testing.expectEqual(@as(?sftp.stream.Error, error.Closed), w.finish());
}

test "a chunk whose first octets were held is given to the sink in order" {
    var b: Bench = undefined;
    try b.init(.{});
    defer b.deinit();
    const s = &b.client.session;
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    var d: sftp.Download = try .init(gpa, s, try .from("h"), .{ .length = 6, .chunk = 6, .requests = 1 });
    defer d.deinit();
    try d.pump(s, b.client.writer);
    try d.hold(.{ .id = d.ring[0].id.?, .context = 0, .kind = .read, .response = .{ .data = "abc" } });
    try d.pump(s, b.client.writer);
    // `settle` has not been called.
    try d.accept(.{ .id = d.ring[0].id.?, .context = 0, .kind = .read, .response = .{ .data = "def" } }, &out.writer);
    try testing.expectEqualStrings("abcdef", out.written());
    try testing.expectEqual(.complete, d.outcome);
}
