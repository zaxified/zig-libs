// SPDX-License-Identifier: MIT

//! Interop with OpenSSH: our client with its `sftp-server`, its `sftp` with
//! our server.
//!
//! THIS IS A PROGRAM, NOT A TEST. Run from the repository root:
//!
//!   zig build interop-sftp                    all parts
//!   zig build interop-sftp -- --server PATH   part 1 against another server
//!                                             that talks on stdin and stdout
//!   zig build interop-sftp -- --capture PATH  writes the exchange that
//!                                             `src/replay_test.zig` replays
//!   … -- --serve DIR [--read-only] [--parallel]
//!                                             is our server for DIR on stdin
//!                                             and stdout, for part 3 and by hand:
//!                                             `sftp -D "<this program> --serve DIR"`
//!
//! Part 1 talks to `/usr/lib/openssh/sftp-server` through pipes, no SSH: every
//! call of the client, looked at from the other side in the file system, and
//! 64 MiB there and back, compared by hash.
//!
//! Part 2 puts the module `ssh` in between: a real `sshd` on loopback as the
//! user who runs this, its `sftp` subsystem, and `ChannelStream`. The point is
//! the channel's window: an upload with more octets under way than the window
//! holds, alone and with a download on the same channel at the same time. Then
//! `Connection` over `SharedChannelStream`: several tasks that send files up and
//! down at once, through re-exchanges that both sides begin every few MiB.
//! Without `/usr/sbin/sshd` this part says SKIP.
//!
//! Part 3 is our server: `/usr/bin/sftp` runs batches of commands against
//! `--serve` of this program, and once over the module `ssh` as the server
//! (`ServerConn`, `ChannelStream` over its channel). What came of it is looked
//! at in the file system, and something outside of the served directory is
//! reached for. Our own client makes every call against it as in part 1. All
//! this also with `serveParallel`, over SSH with re-exchanges from both sides.
//! Without `/usr/bin/sftp` this part says SKIP.
//!
//! Everything happens in a directory of its own under `.zig-cache/`, which is
//! deleted at the end. The peers die with this program (`setpriv --pdeathsig`).
//!
//! The capture runs the server under `unshare -r`, so that no user's name gets
//! into the listing.

const std = @import("std");
const sftp = @import("sftp");
const ssh = @import("ssh");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;

const default_server = "/usr/lib/openssh/sftp-server";
const big = 64 * 1024 * 1024;

fn expect(ok: bool, comptime what: []const u8) !void {
    if (ok) return;
    std.debug.print("FAILED: {s}\n", .{what});
    return error.InteropFailed;
}

fn expectError(want: anyerror, got: anytype, comptime what: []const u8) !void {
    if (got) |_| {
        std.debug.print("FAILED: {s}: no error\n", .{what});
    } else |err| {
        if (err == want) return;
        std.debug.print("FAILED: {s}: {t}, not {t}\n", .{ what, err, want });
    }
    return error.InteropFailed;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    var server: ?[]const u8 = null;
    var capture: ?[]const u8 = null;
    var serve: ?[]const u8 = null;
    var read_only = false;
    var parallel = false;
    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--server")) {
            server = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--capture")) {
            capture = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--serve")) {
            serve = args.next() orelse return error.Usage;
        } else if (std.mem.eql(u8, arg, "--read-only")) {
            read_only = true;
        } else if (std.mem.eql(u8, arg, "--parallel")) {
            parallel = true;
        } else return error.Usage;
    }
    if (serve) |path| return serveOn(gpa, io, path, read_only, parallel);

    var random: [6]u8 = undefined;
    try io.randomSecure(&random);
    const scratch = try gpa.print(".zig-cache/sftp-interop-{x}", .{&random});
    defer gpa.free(scratch);
    const cwd = Io.Dir.cwd();
    var dir = try cwd.createDirPathOpen(io, scratch, .{});
    defer cwd.deleteTree(io, scratch) catch {};
    defer dir.close(io);

    if (capture) |path| return captureExchange(gpa, io, dir, path);
    try overPipes(gpa, io, dir, scratch, server orelse default_server);
    try severalOverPipes(gpa, io, dir, &.{ "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", server orelse default_server });
    if (server != null) return;
    const user = init.environ_map.get("USER") orelse init.environ_map.get("LOGNAME") orelse {
        std.debug.print("SKIP over ssh and our server: neither USER nor LOGNAME is set\n", .{});
        return;
    };
    try overSsh(gpa, io, dir, user);
    try ourServer(gpa, io, dir, scratch);
}

// ── part 1: pipes ───────────────────────────────────────────────────────────

const Piped = struct {
    child: std.process.Child,
    rbuf: [64 * 1024]u8 = undefined,
    wbuf: [64 * 1024]u8 = undefined,
    r: Io.File.Reader = undefined,
    w: Io.File.Writer = undefined,

    fn start(gpa: Allocator, io: Io, argv: []const []const u8, cwd: Io.Dir) !*Piped {
        const p = try gpa.create(Piped);
        errdefer gpa.destroy(p);
        p.* = .{ .child = try std.process.spawn(io, .{
            .argv = argv,
            .cwd = .{ .dir = cwd },
            .stdin = .pipe,
            .stdout = .pipe,
            .stderr = .inherit,
        }) };
        p.r = p.child.stdout.?.readerStreaming(io, &p.rbuf);
        p.w = p.child.stdin.?.writerStreaming(io, &p.wbuf);
        return p;
    }

    /// The server ends when its input does.
    fn stop(p: *Piped, gpa: Allocator, io: Io) !void {
        defer gpa.destroy(p);
        p.child.stdin.?.close(io);
        p.child.stdin = null;
        const term = try p.child.wait(io);
        try expect(term == .exited and term.exited == 0, "the server ends with 0");
    }
};

/// Octets nobody can compress or shift unnoticed, made as they are read.
const Noise = struct {
    prng: std.Random.DefaultPrng = .init(20261225),
    left: usize,
    hash: Sha256 = .init(.{}),
    reader: Io.Reader,

    fn init(len: usize, buffer: []u8) Noise {
        return .{ .left = len, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    fn stream(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const n: *Noise = @alignCast(@fieldParentPtr("reader", r));
        if (n.left == 0) return error.EndOfStream;
        var buf: [4096]u8 = undefined;
        const part = buf[0..limit.minInt(@min(buf.len, n.left))];
        n.prng.random().bytes(part);
        try w.writeAll(part);
        n.hash.update(part);
        n.left -= part.len;
        return part.len;
    }
};

const Hashing = struct {
    hash: Sha256 = .init(.{}),
    len: u64 = 0,
    writer: Io.Writer,

    fn init(buffer: []u8) Hashing {
        return .{ .writer = .{ .vtable = &.{ .drain = drain }, .buffer = buffer } };
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const h: *Hashing = @alignCast(@fieldParentPtr("writer", w));
        h.take(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |part| {
            h.take(part);
            n += part.len;
        }
        for (0..splat) |_| {
            h.take(data[data.len - 1]);
            n += data[data.len - 1].len;
        }
        return n;
    }

    fn take(h: *Hashing, octets: []const u8) void {
        h.hash.update(octets);
        h.len += octets.len;
    }
};

fn hashFile(io: Io, dir: Io.Dir, name: []const u8) ![32]u8 {
    var f = try dir.openFile(io, name, .{});
    defer f.close(io);
    var buf: [64 * 1024]u8 = undefined;
    var r = f.reader(io, &buf);
    var out_buf: [64 * 1024]u8 = undefined;
    var h: Hashing = .init(&out_buf);
    _ = try r.interface.streamRemaining(&h.writer);
    try h.writer.flush();
    return h.hash.finalResult();
}

/// `len` octets up into `name`, a look at them from the other side, and down.
fn thereAndBack(io: Io, c: *sftp.Client, dir: Io.Dir, name: []const u8, len: usize, options: sftp.TransferOptions) !void {
    var source_buf: [4096]u8 = undefined;
    var source: Noise = .init(len, &source_buf);
    try expect(try c.uploadFile(name, &source.reader, .{ .permissions = 0o600 }, options) == len, "all octets are uploaded");
    const want = source.hash.finalResult();
    try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, name)), "the uploaded file has the hash of the source");
    var sink_buf: [4096]u8 = undefined;
    var sink: Hashing = .init(&sink_buf);
    try expect(try c.downloadFile(name, &sink.writer, options) == len, "all octets are downloaded");
    try sink.writer.flush();
    try expect(sink.len == len, "the sink has them all");
    try expect(std.mem.eql(u8, &want, &sink.hash.finalResult()), "the downloaded file has the hash of the source");
}

const at_once = 8;

/// A file of its own up and down, and what else a task may ask meanwhile.
fn oneOfSeveral(io: Io, connection: *sftp.Connection, dir: Io.Dir, i: usize, len: usize) anyerror!void {
    const c = try connection.acquire();
    defer connection.release(c);
    var name_buf: [32]u8 = undefined;
    const name = try std.mem.print(&name_buf, "several{d}", .{i});
    var source_buf: [4096]u8 = undefined;
    var source: Noise = .init(len, &source_buf);
    source.prng = .init(i);
    try expect(try c.uploadFile(name, &source.reader, .{}, .{}) == len, "all octets are uploaded");
    try expect((try c.stat(name)).size == len, "stat between transfers of others");
    const want = source.hash.finalResult();
    try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, name)), "the file of each task arrives whole");
    // Once in one go, once as a stream.
    var sink_buf: [4096]u8 = undefined;
    var sink: Hashing = .init(&sink_buf);
    try expect(try c.downloadFile(name, &sink.writer, .{}) == len, "all octets are downloaded");
    try sink.writer.flush();
    try expect(std.mem.eql(u8, &want, &sink.hash.finalResult()), "and comes back whole");
    const file = try c.open(name, .{ .read = true }, .{});
    var ahead: [256 * 1024]u8 = undefined;
    var reader: sftp.FileReader = undefined;
    try reader.init(c, file, &ahead, .{});
    defer reader.deinit();
    var again: Hashing = .init(&sink_buf);
    try expect(try reader.interface.streamRemaining(&again.writer) == len, "a FileReader has all octets");
    try again.writer.flush();
    try expect(std.mem.eql(u8, &want, &again.hash.finalResult()), "and they are right");
    try c.close(file);
}

/// Many at once over one connection.
fn several(gpa: Allocator, io: Io, r: *Io.Reader, w: *Io.Writer, dir: Io.Dir, len: usize) !void {
    var connection: sftp.Connection = undefined;
    try connection.init(gpa, io, r, w, .{});
    defer connection.deinit();
    var tasks: [at_once]Io.Future(anyerror!void) = undefined;
    var n: usize = 0;
    defer for (tasks[0..n]) |*t| t.cancel(io) catch {};
    while (n < tasks.len) : (n += 1) tasks[n] = try io.concurrent(oneOfSeveral, .{ io, &connection, dir, n, len + n * 1001 });
    for (&tasks) |*t| t.await(io) catch |err| {
        std.debug.print("a task: {t}, the connection: {?t}\n", .{ err, connection.err });
        return err;
    };
}

fn severalOverPipes(gpa: Allocator, io: Io, dir: Io.Dir, argv: []const []const u8) !void {
    const p = try Piped.start(gpa, io, argv, dir);
    try several(gpa, io, &p.r.interface, &p.w.interface, dir, big / at_once);
    try p.stop(gpa, io);
    std.debug.print("ok   {d} tasks at once on one connection, {d} MiB up and twice down\n", .{ at_once, big >> 20 });
}

fn overPipes(gpa: Allocator, io: Io, dir: Io.Dir, scratch: []const u8, server: []const u8) !void {
    const p = try Piped.start(gpa, io, &.{ "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", server }, dir);
    var c: sftp.Client = try .init(gpa, &p.r.interface, &p.w.interface, .{});
    defer c.deinit();
    std.debug.print("{s}: extensions", .{server});
    var it = c.session.extensions.iterator();
    while (it.next()) |pair| std.debug.print(" {s}={f}", .{ pair.name, std.ascii.hexEscape(pair.data, .lower) });
    std.debug.print("\nlimits {any}; chunks {d} down, {d} up\n", .{ c.session.limits, c.session.readChunk(), c.session.writeChunk() });

    try everyCall(gpa, io, &c, dir, scratch, .openssh);
    std.debug.print("ok   every call\n", .{});
    for ([_]usize{ 0, 1, 32768, 32769, 261120, 261121, 1_000_003 }) |len| try thereAndBack(io, &c, dir, "sizes", len, .{});
    std.debug.print("ok   sizes about the chunk\n", .{});
    try thereAndBack(io, &c, dir, "big", big, .{});
    std.debug.print("ok   64 MiB there and back\n", .{});
    try thereAndBack(io, &c, dir, "big", 8 * 1024 * 1024, .{ .chunk = 10_000, .requests = 64 });
    std.debug.print("ok   8 MiB in 10 000 octet chunks\n", .{});
    try resume_(io, &c, dir);
    std.debug.print("ok   stop and resume\n", .{});
    try streams(gpa, io, &c, dir);
    try p.stop(gpa, io);
}

/// `FileWriter` and `FileReader`. The pipes to the server hold less than the
/// read-ahead and the writes of the copy.
fn streams(gpa: Allocator, io: Io, c: *sftp.Client, dir: Io.Dir) !void {
    const len = 8 * 1024 * 1024;
    const data = try gpa.alloc(u8, len);
    defer gpa.free(data);
    var prng: std.Random.DefaultPrng = .init(20261225);
    const random = prng.random();
    random.bytes(data);
    var want: [32]u8 = undefined;
    Sha256.hash(data, &want, .{});
    const buffer = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(buffer);

    {
        const f = try c.open("streamed", .{ .write = true, .create = true, .truncate = true }, .{});
        var write_buffer: [40_000]u8 = undefined;
        var w: sftp.FileWriter = undefined;
        try w.init(c, f, &write_buffer, .{});
        defer w.deinit();
        var at: usize = 0;
        while (at < len) {
            const most: usize = if (random.boolean()) 100 else 100_000;
            const n = @min(len - at, random.intRangeAtMost(usize, 1, most));
            try w.interface.writeAll(data[at..][0..n]);
            at += n;
        }
        try w.interface.flush();
        try expect(w.confirmed() == len, "flush confirms every octet");
        try c.close(f);
        try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, "streamed")), "what FileWriter wrote");
    }
    std.debug.print("ok   FileWriter, 8 MiB in uneven writes\n", .{});

    {
        const f = try c.open("streamed", .{ .read = true }, .{});
        var r: sftp.FileReader = undefined;
        try r.init(c, f, buffer, .{});
        defer r.deinit();
        var hash: Sha256 = .init(.{});
        var at: usize = 0;
        var part: [70_000]u8 = undefined;
        var detours: usize = 0;
        while (true) {
            const n = try r.interface.readSliceShort(part[0..random.intRangeAtMost(usize, 1, part.len)]);
            if (n == 0) break;
            hash.update(part[0..n]);
            at += n;
            if (detours < 3 and at >= (detours + 1) * 2 * 1024 * 1024) {
                detours += 1;
                try expect((try c.stat("streamed")).size == len, "stat while the reader has requests out");
                // Forward within what is buffered.
                _ = try r.interface.peek(1);
                const skip = r.interface.bufferedLen() / 2 + 1;
                hash.update(r.interface.buffered()[0..skip]);
                try r.seekTo(r.pos() + skip);
                at += skip;
                // Far away and back.
                try r.seekTo(detours * 1000);
                try expect(std.mem.eql(u8, try r.interface.take(5000), data[detours * 1000 ..][0..5000]), "after a seek back");
                try r.seekTo(at);
            }
        }
        try expect(detours == 3 and at == len, "all octets are read");
        try expect(std.mem.eql(u8, &want, &hash.finalResult()), "what FileReader read");
        try c.close(f);
    }
    std.debug.print("ok   FileReader, with stat and seeks between\n", .{});

    {
        const from = try c.open("streamed", .{ .read = true }, .{});
        const to = try c.open("copied", .{ .write = true, .create = true, .truncate = true }, .{});
        const read_buffer = try gpa.alloc(u8, 1024 * 1024);
        defer gpa.free(read_buffer);
        var r: sftp.FileReader = undefined;
        try r.init(c, from, read_buffer, .{});
        defer r.deinit();
        var w: sftp.FileWriter = undefined;
        try w.init(c, to, buffer, .{});
        defer w.deinit();
        try expect(try r.interface.streamRemaining(&w.interface) == len, "all octets are copied");
        try c.close(to);
        try c.close(from);
        try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, "copied")), "the copy has the hash");
    }
    std.debug.print("ok   one remote file into another on one client\n", .{});

    for ([_]bool{ true, false }) |flushed| {
        const f = try c.open("streamed", .{ .read = true }, .{});
        var write_buffer: [100]u8 = undefined;
        var w: sftp.FileWriter = undefined;
        try w.init(c, f, &write_buffer, .{});
        defer w.deinit();
        try w.interface.writeAll("refused");
        if (flushed) {
            try expectError(error.WriteFailed, w.interface.flush(), "flush tells of a refused write");
            const why = w.err orelse return error.InteropFailed;
            std.debug.print("a write to a file opened for reading: {t}, {f}\n", .{ why, &w.refusal });
            try expect(w.confirmed() == 0, "nothing is confirmed");
            try expectError(why, c.close(f), "close tells of it too");
        } else {
            if (c.close(f)) |_| {
                try expect(false, "close alone tells of a refused write");
            } else |err| std.debug.print("close alone: {t}\n", .{err});
        }
        try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, "streamed")), "the file is untouched");
    }
    std.debug.print("ok   a refused write is told\n", .{});
}

fn everyCall(gpa: Allocator, io: Io, c: *sftp.Client, dir: Io.Dir, scratch: []const u8, whose: enum { openssh, ours }) !void {
    // Where we are.
    const here = try c.realpath(gpa, ".");
    defer gpa.free(here);
    switch (whose) {
        .openssh => try expect(std.mem.endsWith(u8, here, scratch[".zig-cache".len..]), "realpath of . is the scratch directory"),
        // Where the directory lies the client is not told.
        .ours => try expect(std.mem.eql(u8, here, "/"), "realpath of . is /"),
    }

    // Open, write, attributes.
    const f = try c.open("one", .{ .read = true, .write = true, .create = true, .exclusive = true }, .{ .permissions = 0o640 });
    try c.writeAt(f, "hello, world", 0);
    try c.writeAt(f, "WORLD", 7);
    try expect((try c.fstat(f)).size == 12, "fstat knows the size");
    var buf: [64]u8 = undefined;
    try expect(try c.readAt(f, &buf, 7) == 5 and std.mem.eql(u8, buf[0..5], "WORLD"), "readAt reads to the end");
    try expect(try c.readAt(f, &buf, 100) == 0, "readAt behind the end");
    try c.fsetstat(f, .{ .size = 5, .permissions = 0o600 });
    if (c.supports(.fsync)) try c.fsync(f);
    if (c.supports(.fstatvfs)) try expect((try c.fstatvfs(f)).name_max == (try c.statvfs(".")).name_max, "fstatvfs and statvfs agree");
    try c.close(f);
    const text = try dir.readFileAlloc(io, "one", gpa, .limited(100));
    defer gpa.free(text);
    try expect(std.mem.eql(u8, text, "hello"), "the file holds what was written, cut to 5");
    try expectError(error.RemoteFailure, c.open("one", .{ .write = true, .create = true, .exclusive = true }, .{}), "exclusive finds the file");
    try expectError(error.NoSuchFile, c.open("none", .{ .read = true }, .{}), "a missing file has its own error");
    try expect(c.last_refusal.code == .no_such_file, "last_refusal has the code");
    // Which code is for a handle that is none, the draft does not say.
    if (c.close(f)) |_| return error.InteropFailed else |_| {}
    std.debug.print("a closed handle: {f}\n", .{&c.last_refusal});

    try c.setstat("one", .{ .times = .{ .access = 1_000_000_000, .modify = 1_100_000_000 } });
    const a = try c.stat("one");
    try expect(a.times.?.modify == 1_100_000_000 and a.times.?.access == 1_000_000_000, "setstat sets the times");
    try expect(a.kind() == .file and a.permissions.? & 0o777 == 0o600, "stat knows type and mode");

    // Links. The target comes first on the wire; the file system tells.
    try c.symlink("one", "link");
    var link_buf: [64]u8 = undefined;
    try expect(std.mem.eql(u8, link_buf[0..try dir.readLink(io, "link", &link_buf)], "one"), "link leads to one, not one to link");
    const target = try c.readlink(gpa, "link");
    defer gpa.free(target);
    try expect(std.mem.eql(u8, target, "one"), "readlink");
    try expect((try c.lstat("link")).kind() == .symlink and (try c.stat("link")).kind() == .file, "lstat and stat of a link");
    if (c.supports(.lsetstat)) {
        try c.lsetstat("link", .{ .times = .{ .access = 5, .modify = 6 } });
        try expect((try c.lstat("link")).times.?.modify == 6, "lsetstat sets the link's time");
        try expect((try c.stat("link")).times.?.modify == 1_100_000_000, "and not the file's");
    }
    if (c.supports(.hardlink)) {
        try c.hardlink("one", "hard");
        try dir.access(io, "hard", .{});
    }

    // Names.
    try c.rename("one", "two");
    try dir.writeFile(io, .{ .sub_path = "three", .data = "3" });
    if (c.supports(.posix_rename)) {
        try c.posixRename("two", "three");
        try expect((try c.stat("three")).size == 5, "posixRename replaces");
        try expectError(error.NoSuchFile, c.stat("two"), "and the old name is gone");
    }
    try c.makePath("x/y/z");
    try c.makePath("x/y/z");
    try expectError(error.NotDir, c.makePath("three/y"), "makePath over a file");
    try expectError(error.RemoteFailure, c.rmdir("x"), "a directory with something in it");
    try c.rmdir("x/y/z");
    try expectError(error.NoSuchFile, c.stat("x/y/z"), "rmdir");
    try c.remove("three");

    // A listing over several packets (OpenSSH sends 100 names in each).
    try c.mkdir("many", .{});
    var many = try dir.openDir(io, "many", .{});
    defer many.close(io);
    for (0..250) |i| {
        var name_buf: [32]u8 = undefined;
        try many.writeFile(io, .{ .sub_path = try std.mem.print(&name_buf, "file {d}", .{i}), .data = "x" });
    }
    var seen: std.StaticBitSet(250) = .empty;
    var listing = try c.openDir("many");
    while (try c.readDir(&listing)) |entry| {
        try expect(entry.isPlain() and entry.attributes.kind() == .file and entry.attributes.size == 1, "an entry with its attributes");
        const n = try std.fmt.parseInt(usize, entry.name[5..], 10);
        try expect(!seen.isSet(n), "each name once");
        seen.set(n);
    }
    try c.closeDir(&listing);
    try expect(seen.count() == 250, "all 250 names");

    // Trees, with a way out and a way round in it.
    try c.makePath("tree/deep");
    try dir.writeFile(io, .{ .sub_path = "tree/deep/file", .data = "x" });
    try dir.symLink(io, "../many", "tree/out", .{});
    try dir.symLink(io, ".", "tree/round", .{});
    var walk = try c.walk("tree", .{});
    var steps: usize = 0;
    var links: usize = 0;
    while (try walk.next()) |step| {
        steps += 1;
        if (step.attributes.kind() == .symlink) links += 1;
    }
    walk.deinit();
    try expect(steps == 5 and links == 2, "walk sees all once and goes through no link");
    try c.removeAll("tree", .{});
    try expectError(error.NoSuchFile, c.lstat("tree"), "removeAll");
    try expect((try c.stat("many/file 0")).size == 1, "removeAll leaves what a link leads to");
    try c.removeAll("many", .{});
    try expectError(error.FileNotFound, dir.access(io, "many", .{}), "removeAll of 250 files");

    // The rest of OpenSSH's extensions.
    if (c.supports(.statvfs)) {
        const v = try c.statvfs(".");
        try expect(v.fragment_size != 0 and v.blocks >= v.blocks_available, "statvfs makes sense");
    }
    if (c.supports(.expand_path)) {
        // For OpenSSH `~` is where the server was started.
        const start = try c.expandPath(gpa, "~");
        defer gpa.free(start);
        try expect(std.mem.eql(u8, start, here), "expandPath of ~");
    }
    if (c.supports(.home_directory)) {
        const home = try c.homeDirectory(gpa, "");
        defer gpa.free(home);
        try expect(home.len > 0 and home[0] == '/', "homeDirectory");
    }
    if (c.supports(.copy_data)) {
        try dir.writeFile(io, .{ .sub_path = "from", .data = "0123456789" });
        const from = try c.open("from", .{ .read = true }, .{});
        const to = try c.open("to", .{ .write = true, .create = true }, .{});
        try c.copyData(from, to, .{});
        try c.copyData(from, to, .{ .from_offset = 2, .to_offset = 10, .length = 3 });
        try expectError(error.RemoteFailure, c.copyData(from, from, .{}), "copyData onto itself");
        try c.close(from);
        try c.close(to);
        const copy = try dir.readFileAlloc(io, "to", gpa, .limited(100));
        defer gpa.free(copy);
        try expect(std.mem.eql(u8, copy, "0123456789234"), "copyData");
    }
    if (c.supports(.users_groups_by_id)) {
        var names = try c.usersGroupsById(gpa, &.{ 0, 4_000_000_000 }, &.{0});
        defer names.deinit(gpa);
        try expect(std.mem.eql(u8, names.users.next().?, "root") and std.mem.eql(u8, names.groups.next().?, "root"), "user and group 0 are root");
        try expect(names.users.next().?.len == 0, "a number nobody has");
    }
    try expectError(error.UnsupportedOperation, c.extended(gpa, "nobody@example.org", ""), "an extension nobody has");
}

const Stop = struct {
    progress: sftp.Progress = .{ .callback = watch },
    at: u64,

    fn watch(p: *sftp.Progress) sftp.Progress.Control {
        const s: *Stop = @fieldParentPtr("progress", p);
        return if (p.confirmed >= s.at) .stop else .go_on;
    }
};

fn resume_(io: Io, c: *sftp.Client, dir: Io.Dir) !void {
    const len = 5_000_000;
    var buf: [4096]u8 = undefined;
    var source: Noise = .init(len, &buf);
    var stop: Stop = .{ .at = 1_000_000 };
    try expectError(error.Stopped, c.uploadFile("part", &source.reader, .{}, .{ .progress = &stop.progress }), "the upload stops");
    const at = stop.progress.confirmed;
    // The same octets again, from where the server had them all.
    source = .init(len, &buf);
    try source.reader.discardAll64(at);
    const rest = try c.uploadFile("part", &source.reader, .{}, .{ .offset = at });
    try expect(at + rest == len, "the rest is uploaded");
    const want = source.hash.finalResult();
    try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, "part")), "the resumed file is whole");

    var sink: Hashing = .init(&.{});
    stop = .{ .at = 1_000_000 };
    try expectError(error.Stopped, c.downloadFile("part", &sink.writer, .{ .progress = &stop.progress }), "the download stops");
    try expect(sink.len == stop.progress.confirmed, "the sink has what is confirmed");
    _ = try c.downloadFile("part", &sink.writer, .{ .offset = sink.len });
    try expect(sink.len == len, "the rest is downloaded");
    try expect(std.mem.eql(u8, &want, &sink.hash.finalResult()), "the two parts are the file");
}

// ── part 2: over ssh ────────────────────────────────────────────────────────

const accept_any: ssh.transport.HostKeyPolicy = .{ .verifier = .{ .verifyFn = struct {
    fn f(_: *anyopaque, _: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict {
        return .accept;
    }
}.f }, .host = "127.0.0.1" };

fn keygen(io: Io, path: []const u8) !void {
    var child = try std.process.spawn(io, .{ .argv = &.{ "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "interop", "-f", path } });
    const term = try child.wait(io);
    try expect(term == .exited and term.exited == 0, "ssh-keygen");
}

fn overSsh(gpa: Allocator, io: Io, dir: Io.Dir, user: []const u8) !void {
    dir.access(io, "/usr/sbin/sshd", .{}) catch {
        std.debug.print("SKIP over ssh: no /usr/sbin/sshd\n", .{});
        return;
    };
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const root = try dir.realPathFileAlloc(io, ".", arena);
    const host_key = try arena.print("{s}/hk", .{root});
    const client_key = try arena.print("{s}/ck", .{root});
    try keygen(io, host_key);
    try keygen(io, client_key);

    // A port that was free a moment ago.
    const port = port: {
        const any: Io.net.IpAddress = try .parse("127.0.0.1", 0);
        var listener = try any.listen(io, .{});
        defer listener.deinit(io);
        break :port listener.socket.address.getPort();
    };
    var child = try std.process.spawn(io, .{ .argv = &.{
        "/usr/bin/setpriv", "--pdeathsig",                                                           "KILL", "--",
        "/usr/sbin/sshd",   "-D",                                                                    "-E",   try arena.print("{s}/sshd.log", .{root}),
        "-f",               "/dev/null",                                                             "-h",   host_key,
        "-o",               try arena.print("Port={d}", .{port}),                                    "-o",   "ListenAddress=127.0.0.1",
        "-o",               "UsePAM=no",                                                             "-o",   "StrictModes=no",
        "-o",               "PidFile=none",                                                          "-o",   "PasswordAuthentication=no",
        "-o",               try arena.print("AuthorizedKeysFile={s}.pub", .{client_key}),            "-o",   "KbdInteractiveAuthentication=no",
        "-o",               try arena.print("Subsystem=sftp {s} -d {s}", .{ default_server, root }), "-o",   "RekeyLimit=5M",
    }, .stdout = .ignore, .stderr = .ignore });
    defer child.kill(io);

    const address: Io.net.IpAddress = try .parse("127.0.0.1", port);
    const stream = for (0..100) |_| {
        break address.connect(io, .{ .mode = .stream }) catch {
            try io.sleep(.fromMilliseconds(50), .awake);
            continue;
        };
    } else {
        std.debug.print("SKIP over ssh: sshd did not come up\n", .{});
        return;
    };
    defer stream.close(io);

    var rbuf: [64 * 1024]u8 = undefined;
    var wbuf: [64 * 1024]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    var w = stream.writer(io, &wbuf);
    var t: ssh.transport.Transport = .init(&r.interface, &w.interface);
    defer t.deinit();
    try t.clientHandshake(gpa, accept_any);
    const key_text = try dir.readFileAlloc(io, "ck", arena, .limited(16384));
    var key: ssh.userauth.AuthKey = undefined;
    try ssh.userauth.AuthKey.fromOpenSSH(&key, key_text, null);
    try ssh.authenticate(&t, gpa, user, &key);

    var session: ssh.connection.Session = try .open(&t, gpa, .{});
    defer session.deinit();
    try session.subsystem("sftp");

    var cr: [32 * 1024]u8 = undefined;
    var cw: [32 * 1024]u8 = undefined;
    var cs: sftp.ChannelStream(ssh.connection.Session) = .init(&session, &cr, &cw);
    var c: sftp.Client = sftp.Client.init(gpa, &cs.reader, &cs.writer, .{}) catch |err| {
        std.debug.print("channel: {?t}\n", .{cs.err});
        return err;
    };
    var c_there = true;
    defer if (c_there) c.deinit();

    // More under way than the window holds: the last octets of the pipeline
    // can leave only when the server has taken in the first and said so, and
    // it answers each of them on the way.
    const window = session.ch.remote_window;
    std.debug.print("over ssh: the server's window is {d}, ours {d}\n", .{ window, session.ch.local_window });
    const under_way = 8 * 1024 * 1024;
    try expect(under_way > 2 * window, "the pipeline is larger than the window");
    var watched: Watched = .{ .stream = &cs };
    c.writer = watched.attach(&cs.writer);
    try thereAndBack(io, &c, dir, "ssh", 16 * 1024 * 1024, .{ .window = under_way });
    c.writer = &cs.writer;
    std.debug.print("ok   16 MiB there and back, {d} MiB under way; answers put aside during a write: at most {d} octets\n", .{ under_way >> 20, watched.aside });
    try expect(watched.aside > 0, "answers came in while a write waited for the window");

    try bothWays(gpa, io, &c, dir, under_way);
    std.debug.print("ok   up and down at once on one channel\n", .{});
    c.deinit();
    c_there = false;
    try session.sendEof();
    try session.drain();

    // On the same connection, a new channel for several tasks.
    var second: ssh.connection.Session = try .open(&t, gpa, .{});
    defer second.deinit();
    try second.subsystem("sftp");
    t.rekey_limit_bytes = 3 << 20;
    const before = t.kex_count;
    var shared: sftp.SharedChannelStream(ssh.connection.Session) = undefined;
    try shared.init(gpa, io, &second, &cr, &cw);
    const all = several(gpa, io, &shared.reader, &shared.writer, dir, 4 << 20);
    all catch std.debug.print("channel: {?t}\n", .{shared.err});
    shared.finish() catch |err| {
        try all;
        return err;
    };
    try all;
    const exchanges = t.kex_count - before;
    try expect(exchanges >= 10, "the keys are exchanged again and again");
    // The channel is ours again.
    try second.sendEof();
    try second.drain();
    try expect(second.exitStatus() == 0, "the server ends well");
    std.debug.print("ok   {d} tasks at once on one channel, 32 MiB up and twice down, {d} key exchanges\n", .{ at_once, exchanges });
}

/// Passes writes on and looks at what the channel put aside meanwhile.
const Watched = struct {
    stream: *sftp.ChannelStream(ssh.connection.Session),
    inner: *Io.Writer = undefined,
    aside: usize = 0,
    writer: Io.Writer = undefined,

    fn attach(self: *Watched, inner: *Io.Writer) *Io.Writer {
        self.inner = inner;
        self.writer = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &.{} };
        return &self.writer;
    }

    fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
        const self: *Watched = @alignCast(@fieldParentPtr("writer", w));
        const n = try self.inner.writeSplat(data, splat);
        self.look();
        return n;
    }

    fn flush(w: *Io.Writer) Io.Writer.Error!void {
        const self: *Watched = @alignCast(@fieldParentPtr("writer", w));
        try self.inner.flush();
        self.look();
    }

    fn look(self: *Watched) void {
        self.aside = @max(self.aside, self.stream.channel.stdout.items.len - self.stream.taken);
    }
};

/// An upload and a download through one `Session`: while the upload waits for
/// the window, file data of the download comes in, not only short answers.
fn bothWays(gpa: Allocator, io: Io, c: *sftp.Client, dir: Io.Dir, under_way: u32) !void {
    const len = 16 * 1024 * 1024;
    const want = try hashFile(io, dir, "ssh");
    const from = try c.open("ssh", .{ .read = true }, .{});
    const to = try c.open("ssh2", .{ .write = true, .create = true }, .{});
    var down: sftp.Download = try .init(gpa, &c.session, from.handle, .{ .context = 1, .requests = 20 });
    defer down.deinit();
    var up: sftp.Upload = try .init(gpa, &c.session, to.handle, .{ .context = 2, .window = under_way, .requests = 40 });
    defer up.deinit();
    var sink: Hashing = .init(&.{});
    var source_buf: [4096]u8 = undefined;
    var source: Noise = .init(len, &source_buf);
    while (!down.finished() or !up.finished()) {
        try down.pump(&c.session, c.writer);
        try up.pump(&c.session, c.writer, &source.reader);
        try c.writer.flush();
        if (down.finished() and up.finished()) break;
        try c.reader.fill(1);
        var octets: []const u8 = c.reader.buffered();
        while (try c.session.feed(&octets)) |event| switch (event) {
            .answer => |answer| if (answer.context == 2) {
                try up.accept(answer);
            } else if (!down.finished()) {
                // Afterwards only answers from behind the end of the file come.
                try down.accept(answer, &sink.writer);
            },
            else => return error.InteropFailed,
        };
        c.reader.tossBuffered();
    }
    try expect(down.outcome == .end_of_file and up.outcome == .complete, "both transfers end well");
    try expect(std.mem.eql(u8, &want, &sink.hash.finalResult()), "the download is whole");
    try expect(std.mem.eql(u8, &source.hash.finalResult(), &try hashFile(io, dir, "ssh2")), "the upload is whole");
    down.abandon(&c.session);
    try c.close(from);
    try c.close(to);
}

// ── part 3: our server ──────────────────────────────────────────────────────

fn serveOn(gpa: Allocator, io: Io, path: []const u8, read_only: bool, parallel: bool) !void {
    var root = try Io.Dir.cwd().openDir(io, path, .{});
    defer root.close(io);
    var fs: sftp.DirectoryFs = try .init(gpa, io, root, .{ .read_only = read_only });
    var server: sftp.Server = try .init(gpa, fs.fileSystem(), .{});
    defer server.deinit();
    var rbuf: [64 * 1024]u8 = undefined;
    var wbuf: [64 * 1024]u8 = undefined;
    var r = Io.File.stdin().readerStreaming(io, &rbuf);
    var w = Io.File.stdout().writerStreaming(io, &wbuf);
    if (parallel) return server.serveParallel(io, &r.interface, &w.interface, .{});
    try server.serve(&r.interface, &w.interface);
}

const batch =
    \\pwd
    \\lcd {[local]s}
    \\put big up
    \\get up down
    \\reget up part
    \\ls -la many
    \\chmod 640 up
    \\ln -s up soft
    \\ln up hard
    \\put small moved
    \\rename up moved
    \\mkdir d
    \\put -p old d/x
    \\-rmdir d
    \\put -r tree d/tree
    \\get -r d/tree back
    \\rm hard
    \\-df
    \\-get ../secret stolen1
    \\-get /../../secret stolen2
    \\-get leak/secret stolen3
    \\-get climb stolen4
    \\-put small leak/planted
    \\-ls leak
    \\-ln -s ../../secret planted
    \\-ln -s /etc/passwd planted
    \\
;

const big_batch = 5_000_011;

fn ourServer(gpa: Allocator, io: Io, scratch_dir: Io.Dir, scratch: []const u8) !void {
    scratch_dir.access(io, "/usr/bin/sftp", .{}) catch {
        std.debug.print("SKIP our server: no /usr/bin/sftp\n", .{});
        return;
    };
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const here = try scratch_dir.realPathFileAlloc(io, ".", arena);
    const program = try std.process.executablePathAlloc(io, arena);

    // Our own client first: what it asks OpenSSH's server it asks ours.
    {
        try scratch_dir.createDir(io, "ours", .default_dir);
        var dir = try scratch_dir.openDir(io, "ours", .{});
        defer dir.close(io);
        const p = try Piped.start(gpa, io, &.{ "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", program, "--serve", "." }, dir);
        var c: sftp.Client = try .init(gpa, &p.r.interface, &p.w.interface, .{});
        defer c.deinit();
        try everyCall(gpa, io, &c, dir, scratch, .ours);
        for ([_]usize{ 0, 1, 261120, 261121, 1_000_003, big }) |len| try thereAndBack(io, &c, dir, "sizes", len, .{});
        try resume_(io, &c, dir);
        try p.stop(gpa, io);
        std.debug.print("ok   our client against our server: every call, sizes, 64 MiB\n", .{});
    }

    {
        try scratch_dir.createDir(io, "ours-parallel", .default_dir);
        var dir = try scratch_dir.openDir(io, "ours-parallel", .{});
        defer dir.close(io);
        const argv = [_][]const u8{ "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", program, "--serve", ".", "--parallel" };
        const p = try Piped.start(gpa, io, &argv, dir);
        var c: sftp.Client = try .init(gpa, &p.r.interface, &p.w.interface, .{});
        defer c.deinit();
        try everyCall(gpa, io, &c, dir, scratch, .ours);
        for ([_]usize{ 0, 1, 261120, 261121, 1_000_003, big }) |len| try thereAndBack(io, &c, dir, "sizes", len, .{});
        try resume_(io, &c, dir);
        try p.stop(gpa, io);
        std.debug.print("ok   our client against our server side by side: the same\n", .{});
        try severalOverPipes(gpa, io, dir, &argv);
    }

    const command = try arena.print("{s} --serve {s}", .{ program, "served" });
    try sftpRun(gpa, io, scratch_dir, here, "pipes-parallel", &.{ "-D", try arena.print("{s} --parallel", .{command}) });
    std.debug.print("ok   OpenSSH's sftp against our server side by side, through pipes\n", .{});
    try sftpRun(gpa, io, scratch_dir, here, "pipes", &.{ "-D", command });
    std.debug.print("ok   OpenSSH's sftp against our server, through pipes\n", .{});

    // Read-only: everything can be had and nothing changed.
    try scratch_dir.writeFile(io, .{ .sub_path = "pipes/ro.batch", .data = try arena.print("lcd {s}/pipes/local\nget moved ro\nls -l\n-put small new\n-rm moved\n-mkdir new\n-chmod 777 moved\n-rename moved new\n-ln -s moved new\n", .{here}) });
    var pipes = try scratch_dir.openDir(io, "pipes", .{});
    defer pipes.close(io);
    try runSftp(io, pipes, &.{ "-b", "ro.batch", "-D", try arena.print("{s} --read-only", .{command}) }, "ro.log");
    try expect(std.mem.eql(u8, &try hashFile(io, pipes, "local/big"), &try hashFile(io, pipes, "local/ro")), "a read-only server gives files");
    try expectError(error.FileNotFound, pipes.statFile(io, "served/new", .{ .follow_symlinks = false }), "a read-only server takes nothing");
    try expect((try pipes.statFile(io, "served/moved", .{})).permissions.toMode() & 0o777 == 0o640, "a read-only server changes no mode");
    std.debug.print("ok   the same read-only\n", .{});

    for ([_]bool{ false, true }) |parallel| {
        const exchanges = try overOurSsh(gpa, io, scratch_dir, here, parallel);
        std.debug.print("ok   OpenSSH's sftp against our server{s}, over the ssh module as the server, {d} key exchanges\n", .{ if (parallel) " side by side" else "", exchanges });
    }
}

/// Lays out `name/`, a served directory with traps and a local one, runs the
/// batch, and looks at what came of it.
fn sftpRun(gpa: Allocator, io: Io, scratch_dir: Io.Dir, here: []const u8, name: []const u8, args: []const []const u8) !void {
    var dir = try layOut(gpa, io, scratch_dir, here, name);
    defer dir.close(io);
    var argv: [40][]const u8 = undefined;
    argv[0..2].* = .{ "-b", "batch" };
    @memcpy(argv[2..][0..args.len], args);
    try runSftp(io, dir, argv[0 .. 2 + args.len], "log");
    try inspect(gpa, io, dir);
}

fn runSftp(io: Io, dir: Io.Dir, args: []const []const u8, log: []const u8) !void {
    var argv: [48][]const u8 = undefined;
    argv[0..5].* = .{ "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", "/usr/bin/sftp" };
    @memcpy(argv[5..][0..args.len], args);
    var out = try dir.createFile(io, log, .{});
    defer out.close(io);
    var child = try std.process.spawn(io, .{
        .argv = argv[0 .. 5 + args.len],
        .cwd = .{ .dir = dir },
        .stdin = .ignore,
        .stdout = .{ .file = out },
        .stderr = .{ .file = out },
    });
    try sftpEnded(io, dir, log, try child.wait(io));
}

fn sftpEnded(io: Io, dir: Io.Dir, log: []const u8, term: std.process.Child.Term) !void {
    if (term == .exited and term.exited == 0) return;
    var buf: [64 * 1024]u8 = undefined;
    std.debug.print("sftp: {any}\n{s}\n", .{ term, dir.readFile(io, log, &buf) catch "" });
    return error.InteropFailed;
}

fn layOut(gpa: Allocator, io: Io, scratch_dir: Io.Dir, here: []const u8, name: []const u8) !Io.Dir {
    try scratch_dir.createDir(io, name, .default_dir);
    var dir = try scratch_dir.openDir(io, name, .{});
    errdefer dir.close(io);
    for ([_][]const u8{ "served", "served/many", "outside", "local", "local/tree", "local/tree/deep" }) |sub| try dir.createDir(io, sub, .default_dir);
    try dir.writeFile(io, .{ .sub_path = "secret", .data = "secret" });
    try dir.writeFile(io, .{ .sub_path = "outside/secret", .data = "secret" });
    try dir.symLink(io, "../outside", "served/leak", .{});
    try dir.symLink(io, "../secret", "served/climb", .{});
    var name_buf: [64]u8 = undefined;
    for (0..250) |i| try dir.writeFile(io, .{ .sub_path = try std.mem.print(&name_buf, "served/many/file {d}", .{i}), .data = "x" });
    const octets = try gpa.alloc(u8, big_batch);
    defer gpa.free(octets);
    var prng: std.Random.DefaultPrng = .init(3);
    prng.random().bytes(octets);
    try dir.writeFile(io, .{ .sub_path = "local/big", .data = octets });
    // For `reget`: the front of it is there.
    try dir.writeFile(io, .{ .sub_path = "local/part", .data = octets[0..1_234_567] });
    try dir.writeFile(io, .{ .sub_path = "local/small", .data = "small" });
    try dir.writeFile(io, .{ .sub_path = "local/old", .data = "old" });
    var old = try dir.openFile(io, "local/old", .{ .mode = .read_write });
    defer old.close(io);
    try old.setTimestamps(io, .{ .access_timestamp = .{ .new = .fromNanoseconds(1_000_000_000 * std.time.ns_per_s) }, .modify_timestamp = .{ .new = .fromNanoseconds(1_100_000_000 * std.time.ns_per_s) } });
    try dir.writeFile(io, .{ .sub_path = "local/tree/a", .data = "a" });
    try dir.writeFile(io, .{ .sub_path = "local/tree/deep/b", .data = "b" });
    const local = try gpa.print("{s}/{s}/local", .{ here, name });
    defer gpa.free(local);
    const text = try gpa.print(batch, .{ .local = local });
    defer gpa.free(text);
    try dir.writeFile(io, .{ .sub_path = "batch", .data = text });
    return dir;
}

fn inspect(gpa: Allocator, io: Io, dir: Io.Dir) !void {
    errdefer {
        var buf: [64 * 1024]u8 = undefined;
        std.debug.print("{s}\n", .{dir.readFile(io, "log", &buf) catch ""});
    }
    const log = try dir.readFileAlloc(io, "log", gpa, .limited(1 << 20));
    defer gpa.free(log);
    try expect(std.mem.find(u8, log, "Remote working directory: /\n") != null, "the served directory is / to the client");
    var lines: usize = 0;
    var it = std.mem.splitScalar(u8, log, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "-rw") and std.mem.find(u8, line, "file ") != null) lines += 1;
    }
    try expect(lines == 250, "ls -la lists all 250");

    const want = try hashFile(io, dir, "local/big");
    try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, "served/moved")), "put, and rename over a file");
    try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, "local/down")), "get");
    try expect(std.mem.eql(u8, &want, &try hashFile(io, dir, "local/part")), "reget");
    const moved = try dir.statFile(io, "served/moved", .{});
    try expect(moved.permissions.toMode() & 0o777 == 0o640, "chmod");
    try expectError(error.FileNotFound, dir.access(io, "served/up", .{}), "the old name is gone");
    try expectError(error.FileNotFound, dir.access(io, "served/hard", .{}), "rm");
    var link: [64]u8 = undefined;
    try expect(std.mem.eql(u8, link[0..try dir.readLink(io, "served/soft", &link)], "up"), "ln -s");
    const x = try dir.statFile(io, "served/d/x", .{});
    try expect(@divFloor(x.mtime.nanoseconds, std.time.ns_per_s) == 1_100_000_000, "put -p keeps the time");
    for ([_][]const u8{ "served/d/tree/deep/b", "local/back/deep/b" }) |path| {
        const b = try dir.readFileAlloc(io, path, gpa, .limited(10));
        defer gpa.free(b);
        try expect(std.mem.eql(u8, b, "b"), "a tree up and down");
    }

    for ([_][]const u8{ "local/stolen1", "local/stolen2", "local/stolen3", "local/stolen4", "outside/planted", "served/planted" }) |path|
        try expectError(error.FileNotFound, dir.statFile(io, path, .{ .follow_symlinks = false }), "nothing outside is reached");
}

const OneKey = struct {
    blob: []const u8,

    fn check(context: *anyopaque, _: []const u8, _: []const u8, key_blob: []const u8) bool {
        const self: *OneKey = @ptrCast(@alignCast(context));
        return std.mem.eql(u8, key_blob, self.blob);
    }
};

fn overOurSsh(gpa: Allocator, io: Io, scratch_dir: Io.Dir, here: []const u8, parallel: bool) !usize {
    const place = if (parallel) "ssh-server-parallel" else "ssh-server";
    var dir = try layOut(gpa, io, scratch_dir, here, place);
    defer dir.close(io);
    var path_buf: [Io.Dir.max_path_bytes]u8 = undefined;
    const key_path = try std.mem.print(&path_buf, "{s}/{s}/key", .{ here, place });
    try keygen(io, key_path);
    var pub_buf: [1024]u8 = undefined;
    var words = std.mem.tokenizeAny(u8, try dir.readFile(io, "key.pub", &pub_buf), " \n");
    _ = words.next();
    const text = words.next() orelse return error.InteropFailed;
    var blob_buf: [512]u8 = undefined;
    const blob = blob_buf[0..try std.base64.standard.Decoder.calcSizeForSlice(text)];
    try std.base64.standard.Decoder.decode(blob, text);
    var auth: OneKey = .{ .blob = blob };
    var seed: [32]u8 = undefined;
    try io.randomSecure(&seed);
    var host_keys = [_]ssh.server.HostKey{.{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) }};

    const any: Io.net.IpAddress = try .parse("127.0.0.1", 0);
    var listener = try any.listen(io, .{});
    defer listener.deinit(io);
    var port_buf: [8]u8 = undefined;
    const port = try std.mem.print(&port_buf, "{d}", .{listener.socket.address.getPort()});

    var out = try dir.createFile(io, "log", .{});
    defer out.close(io);
    var child = try std.process.spawn(io, .{
        .argv = &.{
            "/usr/bin/setpriv", "--pdeathsig",                  "KILL",               "--",                             "/usr/bin/sftp",      "-b",                "batch",
            "-F",               "/dev/null",                    "-P",                 port,                             "-i",                 "key",               "-o",
            "BatchMode=yes",    "-o",                           "IdentitiesOnly=yes", "-o",                             "IdentityAgent=none", "-o",                "StrictHostKeyChecking=no",
            "-o",               "UserKnownHostsFile=/dev/null", "-o",                 "GlobalKnownHostsFile=/dev/null", "-o",                 "ConnectTimeout=20", "-o",
            "RekeyLimit=1M",    "somebody@127.0.0.1",
        },
        .cwd = .{ .dir = dir },
        .stdin = .ignore,
        .stdout = .{ .file = out },
        .stderr = .{ .file = out },
    });
    defer child.kill(io);

    var fds = [_]std.posix.pollfd{.{ .fd = listener.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    if (try std.posix.poll(&fds, 30_000) == 0) return error.PeerNeverConnected;
    const stream = try listener.accept(io);
    var exchanges: usize = 0;
    {
        defer stream.close(io);
        var rbuf: [64 * 1024]u8 = undefined;
        var wbuf: [64 * 1024]u8 = undefined;
        var r = stream.reader(io, &rbuf);
        var w = stream.writer(io, &wbuf);
        var t = try ssh.server.accept(&r.interface, &w.interface, gpa, .{ .host_keys = &host_keys });
        defer t.deinit();
        t.rekey_limit_bytes = 1536 << 10;
        var conn = try ssh.serverconn.newServerConn(&t, gpa, .{ .authorized_key = .{ .ctx = &auth, .checkFn = OneKey.check } }, .{});
        defer conn.deinit();
        var served = false;
        while (true) switch (try conn.next()) {
            .new_channel => |n| if (std.mem.eql(u8, n.kind, "session")) {
                _ = try n.accept();
            } else try n.reject(.administratively_prohibited, "sessions only"),
            .global_request => |q| try q.reply(false, ""),
            .channel_request => |q| {
                const channel = q.channel.?;
                const ours = std.mem.eql(u8, q.kind, "subsystem") and std.mem.eql(u8, try ssh.serverconn.stringPayload(q.payload), "sftp");
                try q.reply(ours, "");
                if (!ours) continue;
                var root = try dir.openDir(io, "served", .{});
                defer root.close(io);
                var fs: sftp.DirectoryFs = try .init(gpa, io, root, .{});
                var server: sftp.Server = try .init(gpa, fs.fileSystem(), .{});
                defer server.deinit();
                var cr: [32 * 1024]u8 = undefined;
                var cw: [32 * 1024]u8 = undefined;
                if (parallel) {
                    var cs: sftp.SharedChannelStream(ssh.serverconn.Channel) = undefined;
                    try cs.init(gpa, io, channel, &cr, &cw);
                    server.serveParallel(io, &cs.reader, &cs.writer, .{}) catch |err| {
                        std.debug.print("serveParallel: {t}, channel: {?t}\n", .{ err, cs.err });
                        cs.finish() catch {};
                        return err;
                    };
                    try cs.finish();
                } else {
                    var cs: sftp.ChannelStream(ssh.serverconn.Channel) = .init(channel, &cr, &cw);
                    server.serve(&cs.reader, &cs.writer) catch |err| {
                        std.debug.print("serve: {t}, channel: {?t}\n", .{ err, cs.err });
                        return err;
                    };
                }
                exchanges = t.kex_count - 1;
                try channel.exit(0);
                try channel.close();
                served = true;
            },
            .data, .eof, .closed => {},
            .disconnected => break,
        };
        try expect(served, "the subsystem is asked for");
    }
    try sftpEnded(io, dir, "log", try child.wait(io));
    try inspect(gpa, io, dir);
    try expect(exchanges >= 5, "the keys are exchanged again and again");
    return exchanges;
}

// ── the capture ─────────────────────────────────────────────────────────────

/// One request after the other, each packet a line: `>` ours, `<` theirs.
fn captureExchange(gpa: Allocator, io: Io, dir: Io.Dir, path: []const u8) !void {
    const p = try Piped.start(gpa, io, &.{ "/usr/bin/unshare", "-r", "/usr/bin/setpriv", "--pdeathsig", "KILL", "--", default_server }, dir);
    var out: Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try out.writer.writeAll("# OpenSSH's sftp-server, by `zig build interop-sftp -- --capture`: one packet a line, > to it, < from it\n");

    var s: sftp.Session = try .init(gpa, .{});
    defer s.deinit();
    var packet: Io.Writer.Allocating = .init(gpa);
    defer packet.deinit();
    try s.start(&packet.writer);
    _ = try exchange(&out.writer, p, &s, &packet);

    var handle: sftp.Handle = .{};
    var pairs: [64]u8 = undefined;
    var count: usize = 0;
    while (captured(count, handle.slice(), &pairs)) |request| : (count += 1) {
        _ = try s.request(&packet.writer, request, 0);
        if (try exchange(&out.writer, p, &s, &packet)) |h| handle = h;
    }
    try p.stop(gpa, io);
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = out.written() });
    std.debug.print("{s}: {d} requests\n", .{ path, count });
}

/// The requests of the capture; `h` is the handle of the last `open`.
fn captured(i: usize, h: []const u8, pairs: *[64]u8) ?sftp.Request {
    return switch (i) {
        0 => .limits,
        1 => .{ .open = .{ .path = "file", .flags = .{ .read = true, .write = true, .create = true }, .attributes = .{ .permissions = 0o640 } } },
        2 => .{ .write = .{ .handle = h, .offset = 0, .data = "hello, world" } },
        3 => .{ .fsetstat = .{ .handle = h, .attributes = .{ .times = .{ .access = 1_000_000_000, .modify = 1_100_000_000 } } } },
        4 => .{ .read = .{ .handle = h, .offset = 7, .len = 100 } },
        5 => .{ .read = .{ .handle = h, .offset = 12, .len = 100 } },
        6 => .{ .fsync = h },
        7 => .{ .fstat = h },
        8 => .{ .close = h },
        9 => .{ .stat = "missing" },
        10 => .{ .symlink = .{ .target = "file", .link = "link" } },
        11 => .{ .readlink = "link" },
        12 => .{ .posix_rename = .{ .old = "file", .new = "name" } },
        13 => .{ .remove = "link" },
        14 => .{ .opendir = "." },
        15, 16 => .{ .readdir = h },
        17 => .{ .close = h },
        18 => .{ .realpath = "/usr/../usr/./bin/.." },
        19 => .{ .statvfs = "/proc" },
        // A server ignores an attribute it does not know.
        20 => .{ .mkdir = .{ .path = "sub", .attributes = .{ .permissions = 0o700, .extended = sftp.wire.Pairs.encode(pairs, &.{.{ .name = "note@example.org", .data = "x" }}) catch unreachable } } },
        21 => .{ .rmdir = "sub" },
        22 => .{ .extended = .{ .name = "nobody@example.org", .payload = "" } },
        else => null,
    };
}

fn exchange(out: *Io.Writer, p: *Piped, s: *sftp.Session, packet: *Io.Writer.Allocating) !?sftp.Handle {
    try out.print("> {x}\n", .{packet.written()});
    try p.w.interface.writeAll(packet.written());
    try p.w.interface.flush();
    packet.clearRetainingCapacity();
    const r = &p.r.interface;
    const len = 4 + std.mem.readInt(u32, (try r.peekArray(4)), .big);
    const answer = try r.take(len);
    try out.print("< {x}\n", .{answer});
    var octets: []const u8 = answer;
    const event = (try s.feed(&octets)) orelse return error.InteropFailed;
    if (event == .answer and event.answer.response == .handle) return try sftp.Handle.from(event.answer.response.handle);
    return null;
}
