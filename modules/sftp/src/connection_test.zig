// SPDX-License-Identifier: MIT

//! `Connection`: several tasks with a client each over one stream, against
//! `Server` with a file system that can be made to stand still.

const std = @import("std");
const sftp = @import("root.zig");
const parallel_test = @import("parallel_test.zig");
const server_test = @import("server_test.zig");
const wire = sftp.wire;
const Server = sftp.Server;
const Connection = sftp.Connection;
const Client = sftp.Client;
const Tube = parallel_test.Tube;
const MemoryFs = parallel_test.MemoryFs;
const Io = std.Io;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const testing = std.testing;
const gpa = testing.allocator;
const io = testing.io;

/// A server in a task, and a connection to it.
const Rig = struct {
    server: Server,
    up: Tube,
    down: Tube,
    buffers: [4][512]u8,
    task: Io.Future(Server.ServeError!void),
    connection: Connection,

    const Kind = enum { one_by_one, side_by_side };

    fn init(r: *Rig, fs: sftp.FileSystem, kind: Kind, limit: usize, options: Client.Options) !void {
        r.server = try .init(gpa, fs, .{});
        errdefer r.server.deinit();
        r.up = .init(&r.buffers[0], &r.buffers[1]);
        r.down = .init(&r.buffers[2], &r.buffers[3]);
        r.up.limit = limit;
        r.down.limit = limit;
        errdefer r.up.deinit();
        errdefer r.down.deinit();
        r.task = switch (kind) {
            .one_by_one => io.concurrent(Server.serve, .{ &r.server, &r.up.reader, &r.down.writer }),
            .side_by_side => io.concurrent(Server.serveParallel, .{ &r.server, io, &r.up.reader, &r.down.writer, sftp.ParallelOptions{} }),
        } catch return error.SkipZigTest;
        errdefer r.task.cancel(io) catch {};
        r.connection.init(gpa, io, &r.down.reader, &r.up.writer, options) catch |err| switch (err) {
            error.ConcurrencyUnavailable => return error.SkipZigTest,
            else => return err,
        };
    }

    /// Ends the connection first, then the server.
    fn deinit(r: *Rig) void {
        r.connection.deinit();
        r.up.close();
        r.down.close();
        r.task.cancel(io) catch {};
        r.server.deinit();
        r.up.deinit();
        r.down.deinit();
    }
};

fn pattern(seed: u64, len: usize) ![]u8 {
    const data = try gpa.alloc(u8, len);
    var prng: std.Random.DefaultPrng = .init(seed);
    prng.random().bytes(data);
    return data;
}

/// Everything a task may do with a file of its own.
fn oneTask(c: *Connection, seed: u64) anyerror!void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    const client = try c.acquire();
    defer c.release(client);
    var name_buf: [20]u8 = undefined;
    const name = try std.mem.print(&name_buf, "file{d}", .{seed});
    for (0..4) |round| {
        const data = try pattern(seed * 10 + round, random.intRangeAtMost(usize, 1, 60_000));
        defer gpa.free(data);
        const options: sftp.TransferOptions = .{ .chunk = random.intRangeAtMost(u32, 200, 40_000), .requests = random.intRangeAtMost(u16, 1, 64) };
        var buf: [3000]u8 = undefined;
        if (random.boolean()) {
            var source: Reader = .fixed(data);
            try testing.expectEqual(@as(u64, data.len), try client.uploadFile(name, &source, .{}, options));
        } else {
            const file = try client.open(name, .{ .write = true, .create = true, .truncate = true }, .{});
            var w: sftp.FileWriter = undefined;
            try w.init(client, file, &buf, .{ .chunk = 900 });
            defer w.deinit();
            try w.interface.writeAll(data);
            try client.close(file);
        }
        try testing.expectEqual(@as(?u64, data.len), (try client.stat(name)).size);
        try testing.expectError(error.NoSuchFile, client.stat("none"));
        try testing.expectEqual(wire.StatusCode.no_such_file, client.last_refusal.code);
        if (random.boolean()) {
            var got: Writer.Allocating = .init(gpa);
            defer got.deinit();
            _ = try client.downloadFile(name, &got.writer, options);
            try testing.expectEqualSlices(u8, data, got.written());
        } else {
            const file = try client.open(name, .{ .read = true }, .{});
            var r: sftp.FileReader = undefined;
            try r.init(client, file, &buf, .{ .chunk = 700 });
            defer r.deinit();
            const got = try r.interface.allocRemaining(gpa, .unlimited);
            defer gpa.free(got);
            try testing.expectEqualSlices(u8, data, got);
            try client.close(file);
        }
        var dir = try client.openDir(".");
        while (try client.readDir(&dir)) |entry| try testing.expect(std.mem.startsWith(u8, entry.name, "file"));
        try client.closeDir(&dir);
    }
}

test "many tasks at once over one connection, each with its files" {
    if (server_test.no_directory_fs) return error.SkipZigTest;
    // Wide pipes, and ones in which either side has to wait to write.
    for ([_]Rig.Kind{ .side_by_side, .one_by_one }) |kind| for ([_]usize{ 1 << 20, 5000 }) |limit| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var fs: sftp.DirectoryFs = try .init(gpa, io, tmp.dir, .{});
        var r: Rig = undefined;
        try r.init(fs.fileSystem(), kind, limit, .{});
        defer r.deinit();
        var tasks: [7]Io.Future(anyerror!void) = undefined;
        var n: usize = 0;
        defer for (tasks[0..n]) |*t| t.cancel(io) catch {};
        while (n < tasks.len) : (n += 1)
            tasks[n] = io.concurrent(oneTask, .{ &r.connection, n }) catch return error.SkipZigTest;
        for (&tasks) |*t| try t.await(io);
        for (r.server.handles) |slot| try testing.expect(slot.what == .nothing);
        for (r.connection.places.items) |place| try testing.expect(place.state == .free);
        try testing.expect(r.connection.places.items.len <= 7 * 64);
    };
}

fn readAll(client: *Client, file: sftp.File, buf: []u8) Client.Error!usize {
    return client.readAt(file, buf, 0);
}

test "one waits for an answer: the others go on, and canceling it is its own affair" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    try fs.put('b', "bbbb");
    var r: Rig = undefined;
    try r.init(fs.fileSystem(), .side_by_side, 1 << 20, .{});
    defer r.deinit();
    const slow = try r.connection.acquire();
    defer r.connection.release(slow);
    const other = try r.connection.acquire();
    defer r.connection.release(other);
    // What one has opened the other may use.
    const a = try other.open("a", .{ .read = true }, .{});
    const b = try slow.open("b", .{ .read = true }, .{});
    fs.held_file = 'a';
    var buf: [10]u8 = undefined;
    var buf_b: [10]u8 = undefined;
    var task = io.concurrent(readAll, .{ slow, a, &buf }) catch return error.SkipZigTest;
    fs.waitForWaiting(1);
    try testing.expectEqual(@as(usize, 4), try other.readAt(b, &buf_b, 0));
    try testing.expectError(error.ReadFailed, task.cancel(io));
    try testing.expectEqual(@as(usize, 4), try other.readAt(b, &buf_b, 0));
    // The client is good for more; the old answer is dropped when it comes.
    try testing.expectEqual(@as(usize, 4), try slow.readAt(b, &buf_b, 0));
    fs.release();
    try testing.expectEqual(@as(usize, 10), try slow.readAt(a, &buf, 0));
    try testing.expectEqualStrings("0123456789", &buf);
    try testing.expect(r.connection.err == null);
}

fn openFile(client: *Client, name: []const u8) Client.Error!sftp.File {
    return client.open(name, .{ .read = true }, .{});
}

test "a client that goes with an OPEN under way leaves no file open" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var r: Rig = undefined;
    try r.init(fs.fileSystem(), .one_by_one, 1 << 20, .{ .max_outstanding = 1 });
    defer r.deinit();
    const other = try r.connection.acquire();
    defer r.connection.release(other);
    for (0..3) |_| {
        const gone = try r.connection.acquire();
        fs.held_paths = true;
        var task = io.concurrent(openFile, .{ gone, "a" }) catch return error.SkipZigTest;
        fs.waitForWaiting(1);
        try testing.expectError(error.ReadFailed, task.cancel(io));
        r.connection.release(gone);
        fs.release();
        // Served after the OPEN; the next one goes out behind a CLOSE.
        _ = try other.stat("a");
        _ = try other.stat("a");
        try testing.expectEqual(fs.opened, fs.closed);
    }
    try testing.expectEqual(@as(usize, 3), fs.closed);
    // Places are used again.
    try testing.expect(r.connection.places.items.len <= 4);
}

test "a HANDLE that came and was not looked at is closed when its client goes" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var r: Rig = undefined;
    // One request each: no place is to spare.
    try r.init(fs.fileSystem(), .one_by_one, 1 << 20, .{ .max_outstanding = 1 });
    defer r.deinit();
    const other = try r.connection.acquire();
    defer r.connection.release(other);
    for (0..3) |round| {
        const gone = try r.connection.acquire();
        fs.held_paths = true;
        var task = io.concurrent(openFile, .{ gone, "a" }) catch return error.SkipZigTest;
        fs.waitForWaiting(1);
        try testing.expectError(error.ReadFailed, task.cancel(io));
        fs.release();
        // The answer to the OPEN came before this one.
        _ = try other.stat("a");
        try testing.expect(fs.opened == fs.closed + 1);
        // Another takes over its part while the CLOSE is still to be written.
        r.connection.release(gone);
        const next = try r.connection.acquire();
        defer r.connection.release(next);
        if (round != 0) _ = try next.stat("a");
        _ = try other.stat("a");
        _ = try other.stat("a");
        try testing.expectEqual(fs.opened, fs.closed);
    }
}

test "a CLOSE a client has not written yet is written when it goes" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    for ([_]usize{ 0, 1, 60, 500 }) |before| {
        var r: Rig = undefined;
        try r.init(fs.fileSystem(), .one_by_one, 1 << 20, .{});
        defer r.deinit();
        const other = try r.connection.acquire();
        defer r.connection.release(other);
        const gone = try r.connection.acquire();
        const a = try gone.open("a", .{ .read = true, .write = true }, .{});
        // Whatever stands before it, and wherever it is cut.
        const data: [500]u8 = @splat('x');
        _ = try gone.session.request(gone.writer, .{ .write = .{ .handle = a.handle.slice(), .offset = 0, .data = data[0..before] } }, 0);
        _ = try gone.session.request(gone.writer, .{ .close = a.handle.slice() }, 0);
        r.connection.release(gone);
        _ = try other.stat("a");
        _ = try other.stat("a");
        try testing.expectEqual(fs.opened, fs.closed);
    }
}

fn comeAndGo(c: *Connection, rounds: usize) anyerror!void {
    for (0..rounds) |_| c.release(try c.acquire());
}

test "clients come and go in several tasks at the same time" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var r: Rig = undefined;
    try r.init(fs.fileSystem(), .one_by_one, 1 << 20, .{ .max_outstanding = 3 });
    defer r.deinit();
    var tasks: [4]Io.Future(anyerror!void) = undefined;
    var n: usize = 0;
    defer for (tasks[0..n]) |*t| t.cancel(io) catch {};
    while (n < tasks.len) : (n += 1)
        tasks[n] = io.concurrent(comeAndGo, .{ &r.connection, 3000 }) catch return error.SkipZigTest;
    for (&tasks) |*t| try t.await(io);
    // Each has counted only those who were there.
    try testing.expect(r.connection.places.items.len <= 4 * 3);
}

fn uploadForever(client: *Client, file: sftp.File, data: []const u8) anyerror!void {
    while (true) {
        var source: Reader = .fixed(data);
        _ = try client.upload(file, &source, .{});
    }
}

test "canceled in the middle of writing: what is cut is not a request" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "");
    try fs.put('b', "bbbb");
    const data = try pattern(1, 30_000);
    defer gpa.free(data);
    for (0..20) |round| {
        var r: Rig = undefined;
        // Narrow: it is nearly always writing.
        try r.init(fs.fileSystem(), .side_by_side, 700, .{});
        defer r.deinit();
        const busy = try r.connection.acquire();
        defer r.connection.release(busy);
        const other = try r.connection.acquire();
        defer r.connection.release(other);
        const a = try busy.open("a", .{ .write = true }, .{});
        const b = try busy.open("b", .{ .read = true }, .{});
        var task = io.concurrent(uploadForever, .{ busy, a, data }) catch return error.SkipZigTest;
        var buf: [10]u8 = undefined;
        for (0..round) |_| try testing.expectEqual(@as(usize, 4), try other.readAt(b, &buf, 0));
        r.up.waitForBlockedWriter();
        if (task.cancel(io)) |_| return error.TestExpectedError else |err| switch (err) {
            error.ReadFailed, error.WriteFailed => {},
            else => return err,
        }
        for (0..5) |_| try testing.expectEqual(@as(usize, 4), try other.readAt(b, &buf, 0));
        try testing.expect(r.connection.err == null);
    }
}

test "the end of the connection is an end for all, now and later" {
    for ([_]enum { closed, garbage, unknown, unwritable }{ .closed, .garbage, .unknown, .unwritable }) |how| {
        var fs: MemoryFs = .{};
        defer fs.deinit();
        try fs.put('a', "0123456789");
        var r: Rig = undefined;
        try r.init(fs.fileSystem(), .side_by_side, 1 << 20, .{});
        defer r.deinit();
        var clients: [3]*Client = undefined;
        for (&clients) |*c| c.* = try r.connection.acquire();
        defer for (clients) |c| r.connection.release(c);
        const a = try clients[0].open("a", .{ .read = true }, .{});
        fs.held_file = 'a';
        var bufs: [3][10]u8 = undefined;
        var tasks: [2]Io.Future(Client.Error!usize) = undefined;
        for (&tasks, clients[0..2], bufs[0..2], 0..) |*t, c, *buf, i| {
            t.* = io.concurrent(readAll, .{ c, a, buf }) catch return error.SkipZigTest;
            fs.waitForWaiting(i + 1);
        }
        const now: Client.Error, const reason: Client.TransportError = switch (how) {
            .closed => .{ error.ConnectionClosed, error.ConnectionClosed },
            .garbage => .{ error.ReadFailed, error.PacketTooLong },
            .unknown => .{ error.ReadFailed, error.UnknownRequest },
            .unwritable => .{ error.ReadFailed, error.WriteFailed },
        };
        switch (how) {
            .closed => r.down.close(),
            .garbage => try r.down.writer.writeAll("Login incorrect.\n"),
            .unknown => try wire.writeResponse(&r.down.writer, 1000, 12345, .{ .status = .{ .code = .ok } }),
            .unwritable => {
                r.up.broken = true;
                try testing.expectError(error.WriteFailed, clients[2].stat("a"));
            },
        }
        if (how != .closed and how != .unwritable) try r.down.writer.flush();
        for (&tasks) |*t| try testing.expectError(now, t.await(io));
        try testing.expectEqual(@as(?Client.TransportError, reason), r.connection.err);
        if (clients[2].stat("a")) |_| return error.TestExpectedError else |err| switch (err) {
            error.WriteFailed, error.SessionBroken => {},
            else => return err,
        }
        const late = try r.connection.acquire();
        defer r.connection.release(late);
        try testing.expectError(error.WriteFailed, late.stat("a"));
    }
}

/// Reads and writes its own file until it is told to stop, or canceled.
fn busyTask(c: *Connection, name: u8, seed: u64, rounds: usize) anyerror!void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    const client = try c.acquire();
    defer c.release(client);
    var data: [150]u8 = undefined;
    for (0..rounds) |_| {
        random.bytes(&data);
        const file = try client.open(&.{name}, .{ .read = true, .write = true }, .{});
        try client.writeAt(file, &data, 0);
        var got: [150]u8 = undefined;
        try testing.expectEqual(got.len, try client.readAt(file, &got, 0));
        try testing.expectEqualSlices(u8, &data, &got);
        try client.close(file);
    }
}

test "some are canceled at any moment, and the rest never notices" {
    for (0..30) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        var fs: MemoryFs = .{ .lot = .init(seed) };
        defer fs.deinit();
        for ("abcd") |name| try fs.put(name, &@as([200]u8, @splat(0)));
        var r: Rig = undefined;
        try r.init(fs.fileSystem(), if (seed % 3 == 0) .one_by_one else .side_by_side, if (seed % 2 == 0) 300 else 1 << 20, .{ .max_outstanding = 3 });
        defer r.deinit();
        var tasks: [4]Io.Future(anyerror!void) = undefined;
        var n: usize = 0;
        defer for (tasks[0..n]) |*t| t.cancel(io) catch {};
        while (n < 4) : (n += 1)
            tasks[n] = io.concurrent(busyTask, .{ &r.connection, @as(u8, @intCast('a' + n)), seed + n, @as(usize, if (n < 2) 15 else 1 << 30) }) catch return error.SkipZigTest;
        for (0..seed * 3) |_| std.Thread.yield() catch {};
        for (tasks[2..]) |*t| {
            if (t.cancel(io)) |_| return error.TestExpectedError else |err| switch (err) {
                error.ReadFailed, error.WriteFailed, error.SessionBroken => {},
                else => return err,
            }
        }
        for (tasks[0..2]) |*t| try t.await(io);
        try testing.expect(r.connection.err == null);
        try testing.expect(!fs.broke_promise);
    }
}

test "a client that cannot be made, and options" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var threaded: Io.Threaded = .init(gpa, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    var in: server_test.Pipe = undefined;
    var server: Server = try .init(gpa, fs.fileSystem(), .{});
    defer server.deinit();
    var buf: [4096]u8 = undefined;
    in = .init(&server, &buf);
    defer in.deinit();
    var c: Connection = undefined;
    try testing.expectError(error.ConcurrencyUnavailable, c.init(gpa, threaded.io(), &in.reader, &in.to_server.writer, .{}));

    var r: Rig = undefined;
    try r.init(fs.fileSystem(), .one_by_one, 1 << 20, .{ .max_outstanding = 4096 });
    defer r.deinit();
    var clients: [17]*Client = undefined;
    var n: usize = 0;
    defer for (clients[0..n]) |x| r.connection.release(x);
    while (r.connection.acquire()) |x| : (n += 1) {
        clients[n] = x;
    } else |err| try testing.expectEqual(error.TooManyClients, err);
    try testing.expectEqual(@as(usize, 16), n);
    try testing.expectEqual(@as(u64, 255 * 1024), clients[15].session.limits.max_read);
    try testing.expectEqual(@as(?u64, 10), (try clients[15].stat("a")).size);
}
