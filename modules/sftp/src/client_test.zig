// SPDX-License-Identifier: MIT

//! The client and the transfers against the server in memory.

const std = @import("std");
const testing = std.testing;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const sftp = @import("root.zig");
const wire = sftp.wire;
const Client = sftp.Client;
const Server = @import("test_server.zig").Server;

const gpa = testing.allocator;

const all_extensions = blk: {
    const list = std.enums.values(sftp.Extension);
    var pairs: [list.len]wire.Pairs.Pair = undefined;
    for (list, &pairs) |e, *p| p.* = .{ .name = e.wireName(), .data = e.wireVersion() };
    const final = pairs;
    break :blk final;
};

/// `n` octets that differ from place to place.
fn pattern(n: usize) ![]u8 {
    const data = try gpa.alloc(u8, n);
    for (data, 0..) |*b, i| b.* = @truncate(i ^ (i >> 8) ^ (i >> 16));
    return data;
}

/// Picks by a fixed sequence of random numbers.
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

test "a file goes there and comes back" {
    var rb: [100]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    const data = try pattern(300_000);
    defer gpa.free(data);

    var source: Reader = .fixed(data);
    try testing.expectEqual(@as(u64, 300_000), try c.uploadFile("f", &source, .{ .permissions = 0o600 }, .{}));
    try testing.expectEqualSlices(u8, data, server.get("f").?);
    try testing.expectEqual(@as(?u32, 0o100600), (try c.stat("f")).permissions);

    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    try testing.expectEqual(@as(u64, 300_000), try c.downloadFile("f", &sink.writer, .{}));
    try testing.expectEqualSlices(u8, data, sink.written());
    try testing.expectEqual(@as(usize, 0), server.openHandles());
}

test "answers out of order and in short pieces give the same file" {
    const data = try pattern(200_001);
    defer gpa.free(data);
    for (0..20) |seed| {
        var shuffle: Shuffle = .{ .prng = .init(seed) };
        var rb: [4096]u8 = undefined;
        var server: Server = .init(gpa, &rb);
        defer server.deinit();
        server.choices = shuffle.choices();
        try server.put("f", data, 0o100644);
        var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
        defer c.deinit();
        var sink: Writer.Allocating = .init(gpa);
        defer sink.deinit();
        _ = try c.downloadFile("f", &sink.writer, .{ .chunk = 5000, .requests = 16 });
        try testing.expectEqualSlices(u8, data, sink.written());

        var source: Reader = .fixed(data);
        _ = try c.uploadFile("g", &source, .{}, .{ .chunk = 7000, .requests = 9 });
        try testing.expectEqualSlices(u8, data, server.get("g").?);
        try testing.expectEqual(@as(usize, 0), server.openHandles());
    }
}

test "a short read is asked for again: the end is what the server calls the end" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    server.longest_read = 100;
    const data = try pattern(1050);
    defer gpa.free(data);
    try server.put("f", data, 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    try testing.expectEqual(@as(u64, 1050), try c.downloadFile("f", &sink.writer, .{}));
    try testing.expectEqualSlices(u8, data, sink.written());
}

test "a part of a file: offset and length, at and over the end" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    const data = try pattern(10_000);
    defer gpa.free(data);
    try server.put("f", data, 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    const f = try c.open("f", .{ .read = true, .write = true }, .{});
    const cases = [_]struct { u64, usize, usize }{
        .{ 0, 10_000, 10_000 },
        .{ 0, 10_001, 10_000 },
        .{ 9_990, 100, 10 },
        .{ 10_000, 5, 0 },
        .{ 99_999, 5, 0 },
        .{ 123, 0, 0 },
        .{ 500, 1024, 1024 },
        .{ std.math.maxInt(u64), 8, 0 },
    };
    for (cases) |case| {
        const buffer = try gpa.alloc(u8, case[1]);
        defer gpa.free(buffer);
        const n = try c.readAt(f, buffer, case[0]);
        try testing.expectEqual(case[2], n);
        if (n != 0) try testing.expectEqualSlices(u8, data[@intCast(case[0])..][0..n], buffer[0..n]);
    }
    // With a length nothing is asked for beyond it.
    const before = server.served.get(.read);
    var buffer: [2048]u8 = undefined;
    var sink: Writer = .fixed(&buffer);
    try testing.expectEqual(@as(u64, 2048), try c.download(f, &sink, .{ .length = 2048, .chunk = 1024 }));
    try testing.expectEqual(before + 2, server.served.get(.read));
    // The start and the length have to fit a u64 together, or the file ends first.
    try testing.expectEqual(@as(u64, 0), try c.download(f, &sink, .{ .offset = std.math.maxInt(u64) - 1, .length = 100 }));

    try c.writeAt(f, "NEW", 9_999);
    try testing.expectEqual(@as(usize, 10_002), server.get("f").?.len);
    try testing.expectEqualStrings("NEW", server.get("f").?[9_999..]);
    try c.writeAt(f, "", 5);
    try c.close(f);
}

test "resume: a download and an upload go on where they stopped" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    const data = try pattern(100_000);
    defer gpa.free(data);
    try server.put("f", data, 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();

    server.bad_octet = 60_000;
    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    var progress: sftp.Progress = .{};
    try testing.expectError(error.PermissionDenied, c.downloadFile("f", &sink.writer, .{ .chunk = 7_000, .progress = &progress }));
    try testing.expectEqualStrings("permission_denied", c.last_refusal.text());
    try testing.expectEqual(@as(u64, 56_000), progress.confirmed);
    try testing.expectEqual(@as(usize, 56_000), sink.written().len);
    server.bad_octet = null;
    _ = try c.downloadFile("f", &sink.writer, .{ .offset = progress.confirmed });
    try testing.expectEqualSlices(u8, data, sink.written());

    server.bad_octet = 60_000;
    var source: Reader = .fixed(data);
    try testing.expectError(error.RemoteFailure, c.uploadFile("g", &source, .{}, .{ .chunk = 7_000, .progress = &progress }));
    try testing.expectEqual(@as(u64, 56_000), progress.confirmed);
    // Later writes have landed: longer than what is good.
    try testing.expectEqual(@as(usize, 100_000), server.get("g").?.len);
    server.bad_octet = null;
    source = .fixed(data[56_000..]);
    try testing.expectEqual(@as(u64, 44_000), try c.uploadFile("g", &source, .{}, .{ .offset = 56_000 }));
    try testing.expectEqualSlices(u8, data, server.get("g").?);
    try testing.expectEqual(@as(usize, 0), server.openHandles());
}

const Stopper = struct {
    progress: sftp.Progress = .{ .callback = watch },
    at: u64,
    calls: usize = 0,

    fn watch(p: *sftp.Progress) sftp.Progress.Control {
        const s: *Stopper = @fieldParentPtr("progress", p);
        s.calls += 1;
        return if (p.confirmed >= s.at) .stop else .go_on;
    }
};

test "stop: the client goes on, though the table is full of abandoned requests" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    const data = try pattern(100_000);
    defer gpa.free(data);
    try server.put("f", data, 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{ .max_outstanding = 8 });
    defer c.deinit();
    const f = try c.open("f", .{ .read = true }, .{});

    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    var stopper: Stopper = .{ .at = 10_000 };
    try testing.expectError(error.Stopped, c.download(f, &sink.writer, .{ .chunk = 1000, .progress = &stopper.progress }));
    try testing.expectEqual(@as(usize, 10), stopper.calls);
    try testing.expectEqualSlices(u8, data[0..10_000], sink.written());
    // The answer that stopped it freed the only free place.
    try testing.expectEqual(@as(usize, 1), c.session.available());

    // An upload fills the table at once, and stops with it all but full.
    const g = try c.open("g", .{ .write = true, .create = true }, .{});
    var source: Reader = .fixed(data);
    stopper = .{ .at = 1 };
    try testing.expectError(error.Stopped, c.upload(g, &source, .{ .chunk = 1000, .progress = &stopper.progress }));
    try testing.expectEqual(@as(usize, 1), c.session.available());
    while (c.session.available() != 0) c.session.abandon(try c.session.request(c.writer, .{ .stat = "f" }, 0));

    // No place at all: the next call waits for one, and is answered.
    try testing.expectEqual(@as(?u64, 100_000), (try c.stat("f")).size);
    // All of them full, and a whole transfer after that.
    while (c.session.available() != 0) c.session.abandon(try c.session.request(c.writer, .{ .stat = "f" }, 0));
    sink.clearRetainingCapacity();
    try testing.expectEqual(@as(u64, 100_000), try c.download(f, &sink.writer, .{}));
    try testing.expectEqualSlices(u8, data, sink.written());
}

/// A reader that has a timeout, as a socket with one has: `ReadFailed` when
/// nothing comes.
const Mute = struct {
    server: *Server,
    failing: bool = false,
    waits: usize = 0,
    reader: Reader,

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const m: *Mute = @alignCast(@fieldParentPtr("reader", r));
        if (m.failing) {
            m.waits += 1;
            return error.ReadFailed;
        }
        return m.server.reader.vtable.stream(&m.server.reader, w, limit);
    }
};

test "a server that never answers is the reader's timeout, with a full table too" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &.{});
    defer server.deinit();
    try server.put("f", "abc", 0o100644);
    var mute: Mute = .{ .server = &server, .reader = .{ .vtable = &.{ .stream = Mute.stream }, .buffer = &rb, .seek = 0, .end = 0 } };
    var c: Client = try .init(gpa, &mute.reader, server.writer(), .{ .max_outstanding = 3 });
    defer c.deinit();

    mute.failing = true;
    for (0..3) |i| {
        try testing.expectError(error.ReadFailed, c.stat("f"));
        try testing.expectEqual(i + 1, c.session.outstanding());
    }
    // The table is full of requests nobody waits for: one read, one error, no
    // waiting of our own, and no fourth request.
    try testing.expectError(error.ReadFailed, c.stat("f"));
    try testing.expectEqual(@as(usize, 4), mute.waits);
    try testing.expectEqual(@as(usize, 3), c.session.outstanding());

    // It answers after all: the old answers are dropped, the new one is right.
    mute.failing = false;
    try testing.expectEqual(@as(?u64, 3), (try c.stat("f")).size);
    try testing.expectError(error.NoSuchFile, c.stat("g"));
}

test "a file opened for nobody is closed" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &.{});
    defer server.deinit();
    try server.put("f", "abc", 0o100644);
    var mute: Mute = .{ .server = &server, .reader = .{ .vtable = &.{ .stream = Mute.stream }, .buffer = &rb, .seek = 0, .end = 0 } };
    var c: Client = try .init(gpa, &mute.reader, server.writer(), .{ .max_outstanding = 1 });
    defer c.deinit();
    mute.failing = true;
    try testing.expectError(error.ReadFailed, c.open("f", .{ .read = true }, .{}));
    mute.failing = false;
    _ = try c.stat("f");
    try testing.expectEqual(@as(usize, 0), server.openHandles());
    try testing.expectEqual(@as(usize, 1), server.served.get(.close));
}

test "local errors have names of their own" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    const data = try pattern(50_000);
    defer gpa.free(data);
    try server.put("f", data, 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();

    var small: [20_000]u8 = undefined;
    var sink: Writer = .fixed(&small);
    var progress: sftp.Progress = .{};
    try testing.expectError(error.SinkFailed, c.downloadFile("f", &sink, .{ .chunk = 9_000, .progress = &progress }));

    // 25 000 octets, then the source breaks.
    var broken: Limping = .{ .left = 25_000 };
    try testing.expectError(error.SourceFailed, c.uploadFile("g", &broken.reader, .{}, .{ .chunk = 10_000, .progress = &progress }));
    try testing.expectEqual(@as(u64, 20_000), progress.confirmed);
    try testing.expectEqual(@as(usize, 20_000), server.get("g").?.len);

    try testing.expectError(error.InvalidPath, c.stat("a\x00b"));
    const long = try gpa.alloc(u8, 40_000);
    defer gpa.free(long);
    @memset(long, 'a');
    try testing.expectError(error.PacketTooLarge, c.stat(long));
    try testing.expectError(error.UnsupportedExtension, c.posixRename("f", "h"));
    _ = try c.stat("f");
    try testing.expectEqual(@as(usize, 0), server.openHandles());
}

const Limping = struct {
    left: usize,
    reader: Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const l: *Limping = @alignCast(@fieldParentPtr("reader", r));
        if (l.left == 0) return error.ReadFailed;
        const n = limit.minInt(@min(l.left, 777));
        try w.splatByteAll('x', n);
        l.left -= n;
        return n;
    }
};

test "a small file costs few requests, a large one fills the window" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    try server.put("small", "abc", 0o100644);
    const data = try pattern(1_000_000);
    defer gpa.free(data);
    try server.put("large", data, 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    var sink: Writer.Discarding = .init(&.{});
    try testing.expectEqual(@as(u64, 3), try c.downloadFile("small", &sink.writer, .{}));
    // Two at the start, one for the rest of the first.
    try testing.expectEqual(@as(usize, 3), server.served.get(.read));
    server.most_waiting = 0;
    _ = try c.downloadFile("large", &sink.writer, .{ .chunk = 1000, .requests = 40 });
    try testing.expectEqual(@as(usize, 40), server.most_waiting);
    server.most_waiting = 0;
    _ = try c.downloadFile("large", &sink.writer, .{ .chunk = 1000, .window = 10_999 });
    try testing.expectEqual(@as(usize, 10), server.most_waiting);
    server.most_waiting = 0;
    _ = try c.downloadFile("large", &sink.writer, .{ .chunk = 1000, .window = 1 });
    try testing.expectEqual(@as(usize, 1), server.most_waiting);
}

test "limits@openssh.com sets the chunk; a server that takes it back leaves 32 KiB" {
    const data = try pattern(500_000);
    defer gpa.free(data);
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    server.extensions = &.{.{ .name = "limits@openssh.com", .data = "1" }};
    server.limits = .{ .max_packet = 262144, .max_read = 261120, .max_write = 100_000 };
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    var source: Reader = .fixed(data);
    _ = try c.uploadFile("f", &source, .{}, .{});
    try testing.expectEqual(@as(usize, 5), server.served.get(.write));
    // More than the server takes is cut to it.
    source = .fixed(data);
    _ = try c.uploadFile("f", &source, .{}, .{ .chunk = 1_000_000 });
    try testing.expectEqual(@as(usize, 10), server.served.get(.write));

    var other: Server = .init(gpa, &rb);
    defer other.deinit();
    other.extensions = server.extensions;
    other.limits = server.limits;
    var unasked: Client = try .init(gpa, &other.reader, other.writer(), .{ .ask_limits = false });
    defer unasked.deinit();
    try testing.expectEqual(@as(usize, 0), other.served.get(.limits));
    try testing.expectEqual(@as(u32, 32768), unasked.session.writeChunk());
}

test "a listing in batches, names as they are, other calls between" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    const names = [_][]const u8{ ".", "..", "a", "../../.profile", "b\x00c", "d/e", "" };
    for (names) |n| try server.put(n, n, 0o100644);
    server.names_at_once = 3;
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    var dir = try c.openDir(".");
    var plain: usize = 0;
    for (names[2..]) |want| {
        const entry = (try c.readDir(&dir)).?;
        // Overwrites every buffer of the client.
        for (0..3) |_| _ = c.stat("a very long name that is not there") catch {};
        try testing.expectEqualStrings(want, entry.name);
        try testing.expectEqual(@as(?u64, want.len), entry.attributes.size);
        plain += @intFromBool(entry.isPlain());
    }
    try testing.expectEqual(@as(usize, 1), plain);
    try testing.expectEqual(null, try c.readDir(&dir));
    try testing.expectEqual(null, try c.readDir(&dir));
    try c.closeDir(&dir);
    try testing.expectEqual(@as(usize, 0), server.openHandles());
    try testing.expectError(error.NoSuchFile, c.openDir("nowhere"));
}

test "a listing whose packets are empty ends" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    try server.put("d", "", 0o040755);
    server.names_at_once = 0;
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    var dir = try c.openDir("d");
    try testing.expectEqual(null, try c.readDir(&dir));
    try testing.expectEqual(null, try c.readDir(&dir));
    try testing.expectEqual(@as(usize, 1), server.served.get(.readdir));
    try c.closeDir(&dir);
}

test "a listing of nothing but dots ends, and does not go on for ever" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    try server.put("a", "", 0o100644);
    try server.put(".", "", 0o040755);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    // Two such packets are what `.` and `..` can take, one name a packet.
    server.dots_first = 2;
    var dir = try c.openDir(".");
    try testing.expectEqualStrings("a", (try c.readDir(&dir)).?.name);
    try testing.expectEqual(null, try c.readDir(&dir));
    try c.closeDir(&dir);
    // A third one is no listing any more.
    server.dots_first = 1000;
    var endless = try c.openDir(".");
    const before = server.served.get(.readdir);
    try testing.expectError(error.UnexpectedAnswer, c.readDir(&endless));
    try testing.expectEqual(before + 3, server.served.get(.readdir));
    try testing.expectError(error.UnexpectedAnswer, c.readDir(&endless));
    try testing.expectEqual(before + 3, server.served.get(.readdir));
    try c.closeDir(&endless);
    try testing.expectEqual(@as(usize, 0), server.openHandles());
}

test "a batch of names that did not arrive is not passed over" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &.{});
    defer server.deinit();
    try server.put("first", "", 0o100644);
    try server.put("second", "", 0o100644);
    try server.put(".", "", 0o040755);
    server.names_at_once = 1;
    var mute: Mute = .{ .server = &server, .reader = .{ .vtable = &.{ .stream = Mute.stream }, .buffer = &rb, .seek = 0, .end = 0 } };
    var failing: testing.FailingAllocator = .init(gpa, .{});
    var c: Client = try .init(failing.allocator(), &mute.reader, server.writer(), .{});
    defer c.deinit();

    var dir = try c.openDir(".");
    mute.failing = true;
    try testing.expectError(error.ReadFailed, c.readDir(&dir));
    mute.failing = false;
    try testing.expectError(error.ReadFailed, c.readDir(&dir));
    try c.closeDir(&dir);

    // Every allocation of the first `readDir` in turn.
    var n: usize = 0;
    while (true) : (n += 1) {
        var listing = try c.openDir(".");
        defer c.closeDir(&listing) catch {};
        failing.fail_index = failing.alloc_index + n;
        failing.resize_fail_index = failing.resize_index + n;
        const got = c.readDir(&listing);
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        if (got) |entry| {
            try testing.expectEqualStrings("first", entry.?.name);
            break;
        } else |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectError(error.OutOfMemory, c.readDir(&listing));
        }
    }
    try testing.expect(n != 0);
}

test "makePath makes what is missing and minds what is there" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    try server.put("/a", "", 0o040755);
    try server.put("/f", "", 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    try c.makePath("/a//b/c/");
    try testing.expect(server.get("/a//b/c") != null);
    try testing.expectEqual(@as(usize, 2), server.served.get(.mkdir));
    try c.makePath("/a//b/c");
    try testing.expectEqual(@as(usize, 2), server.served.get(.mkdir));
    try c.makePath("rel/x");
    try testing.expect(server.get("rel") != null and server.get("rel/x") != null);
    try testing.expectError(error.NotDir, c.makePath("/f/x"));
    try c.makePath("/");
    try c.makePath("");
}

test "every other call reaches the server as what it is" {
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    server.extensions = &all_extensions;
    try server.put("f", "abc", 0o100644);
    var c: Client = try .init(gpa, &server.reader, server.writer(), .{});
    defer c.deinit();
    const f = try c.open("f", .{ .read = true }, .{});
    try testing.expectEqual(@as(?u64, 3), (try c.fstat(f)).size);
    try testing.expectEqual(@as(?u64, 3), (try c.lstat("f")).size);
    try c.setstat("f", .{ .size = 1 });
    try c.fsetstat(f, .{ .size = 1 });
    try c.lsetstat("f", .{ .permissions = 0o600 });
    try c.rename("f", "g");
    try c.posixRename("f", "g");
    try c.hardlink("f", "g");
    try c.symlink("f", "g");
    try c.fsync(f);
    try c.copyData(f, f, .{});
    try c.copyData(f, f, .{ .length = 0 });
    try testing.expectEqual(@as(u64, 40960), (try c.statvfs("/")).bytesAvailable());
    try testing.expectEqual(@as(u64, 40960), (try c.fstatvfs(f)).bytesAvailable());
    inline for (.{ Client.readlink, Client.realpath, Client.expandPath, Client.homeDirectory }) |call| {
        const got = try call(&c, gpa, "x");
        defer gpa.free(got);
        try testing.expectEqualStrings("/home/x", got);
    }
    const echo = try c.extended(gpa, "echo", "abc");
    defer gpa.free(echo);
    try testing.expectEqualStrings("abc", echo);
    try testing.expectEqualStrings("", try c.extended(gpa, "yes", ""));
    try testing.expectError(error.UnsupportedOperation, c.extended(gpa, "other", ""));
    try c.remove("f");
    try testing.expectError(error.NoSuchFile, c.rmdir("f"));
    try c.close(f);
    try testing.expectError(error.RemoteFailure, c.close(f));
    for ([_]sftp.Request.Kind{ .setstat, .fsetstat, .lsetstat, .rename, .posix_rename, .hardlink, .symlink, .fsync, .copy_data, .statvfs, .fstatvfs, .readlink, .realpath, .expand_path, .home_directory, .remove, .rmdir, .lstat, .fstat }) |kind|
        try testing.expectEqual(@as(usize, 1), server.served.get(kind));
}

test "the stream ends: at the greeting, in a call, in a transfer" {
    for (0..5) |n| {
        var rb: [4096]u8 = undefined;
        var server: Server = .init(gpa, &rb);
        defer server.deinit();
        server.closes_after = n;
        const data = try pattern(10_000);
        defer gpa.free(data);
        try server.put("f", data, 0o100644);
        var c = Client.init(gpa, &server.reader, server.writer(), .{}) catch |err| {
            try testing.expectEqual(@as(usize, 0), n);
            try testing.expectEqual(error.ConnectionClosed, err);
            continue;
        };
        defer c.deinit();
        var sink: Writer.Allocating = .init(gpa);
        defer sink.deinit();
        try testing.expectError(error.ConnectionClosed, c.downloadFile("f", &sink.writer, .{ .chunk = 1000 }));
    }
    var empty: Reader = .fixed("");
    var out: [16]u8 = undefined;
    var w: Writer = .fixed(&out);
    try testing.expectError(error.UnbufferedReader, Client.init(gpa, &empty, &w, .{}));
}

test "no memory at any point: an error, and nothing leaks" {
    const Run = struct {
        fn run(a: std.mem.Allocator, data: []const u8) !void {
            var rb: [64]u8 = undefined;
            var shuffle: Shuffle = .{ .prng = .init(3) };
            var server: Server = .init(testing.allocator, &rb);
            defer server.deinit();
            server.choices = shuffle.choices();
            server.extensions = &all_extensions;
            try server.put("f", data, 0o100644);
            var c: Client = try .init(a, &server.reader, server.writer(), .{});
            defer c.deinit();
            var sink: Writer.Discarding = .init(&.{});
            _ = try c.downloadFile("f", &sink.writer, .{ .chunk = 500 });
            var source: Reader = .fixed(data);
            _ = try c.uploadFile("g", &source, .{}, .{ .chunk = 500 });
            var dir = try c.openDir("f");
            errdefer c.closeDir(&dir) catch {};
            while (try c.readDir(&dir)) |_| {}
            try c.closeDir(&dir);
        }
    };
    const data = try pattern(5_000);
    defer gpa.free(data);
    try testing.checkAllAllocationFailures(gpa, Run.run, .{data});
}

test "two transfers share a session without a client" {
    const data = try pattern(40_000);
    defer gpa.free(data);
    var rb: [4096]u8 = undefined;
    var server: Server = .init(gpa, &rb);
    defer server.deinit();
    try server.put("f", data, 0o100644);
    try server.put("g", "", 0o100644);
    var s: sftp.Session = try .init(gpa, .{ .max_outstanding = 10 });
    defer s.deinit();
    const w = server.writer();
    try s.start(w);
    var handles: [2]sftp.Handle = undefined;
    var opened: usize = 0;
    var down: ?sftp.Download = null;
    defer if (down) |*d| d.deinit();
    var up: ?sftp.Upload = null;
    defer if (up) |*u| u.deinit();
    var sink: Writer.Allocating = .init(gpa);
    defer sink.deinit();
    var source: Reader = .fixed(data);
    while (true) {
        try server.reader.fill(1);
        var bytes: []const u8 = server.reader.buffered();
        while (try s.feed(&bytes)) |event| switch (event) {
            .ready => {
                _ = try s.request(w, .{ .open = .{ .path = "f", .flags = .{ .read = true } } }, 100);
                _ = try s.request(w, .{ .open = .{ .path = "g", .flags = .{ .write = true } } }, 101);
            },
            .answer => |answer| switch (answer.context) {
                100, 101 => |n| {
                    handles[@intCast(n - 100)] = try .from(answer.response.handle);
                    opened += 1;
                    if (opened == 2) {
                        down = try .init(gpa, &s, handles[0], .{ .chunk = 3000, .context = 1 });
                        up = try .init(gpa, &s, handles[1], .{ .chunk = 2000, .context = 2, .requests = 6 });
                    }
                },
                1 => try down.?.accept(answer, &sink.writer),
                2 => {
                    try testing.expectError(error.NotOurs, down.?.accept(answer, &sink.writer));
                    try up.?.accept(answer);
                },
                else => return error.TestUnexpectedResult,
            },
            .dropped, .orphan => return error.TestUnexpectedResult,
        };
        server.reader.tossBuffered();
        if (down) |*d| {
            try up.?.pump(&s, w, &source);
            try d.pump(&s, w);
            if (d.finished() and up.?.finished()) break;
        }
    }
    try testing.expectEqual(sftp.Download.Outcome.end_of_file, down.?.outcome);
    try testing.expectEqual(sftp.Upload.Outcome.complete, up.?.outcome);
    try testing.expectEqualSlices(u8, data, sink.written());
    try testing.expectEqualSlices(u8, data, server.get("g").?);
}
