// SPDX-License-Identifier: MIT

//! The server: against our client over a real directory, and by hand against
//! clients that mean no good.

const std = @import("std");
const builtin = @import("builtin");
const sftp = @import("root.zig");
const wire = sftp.wire;
const Server = sftp.Server;
const FileSystem = sftp.FileSystem;
const DirectoryFs = sftp.DirectoryFs;
const Client = sftp.Client;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const testing = std.testing;
const gpa = testing.allocator;
const io = testing.io;

/// Joins a client to a server in one thread: what the client has written is
/// served when it reads.
pub const Pipe = struct {
    server: *Server,
    to_server: Writer.Allocating = .init(gpa),
    to_client: Writer.Allocating = .init(gpa),
    taken: usize = 0,
    err: ?Server.FeedError = null,
    reader: Reader,

    pub fn init(server: *Server, buffer: []u8) Pipe {
        return .{ .server = server, .reader = .{ .vtable = &.{ .stream = stream }, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    pub fn deinit(p: *Pipe) void {
        p.to_server.deinit();
        p.to_client.deinit();
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const p: *Pipe = @alignCast(@fieldParentPtr("reader", r));
        if (p.taken == p.to_client.written().len) {
            p.to_client.clearRetainingCapacity();
            p.taken = 0;
            var bytes: []const u8 = p.to_server.written();
            while (p.server.feed(&bytes, &p.to_client.writer) catch |err| {
                p.err = err;
                return error.ReadFailed;
            }) {}
            p.to_server.clearRetainingCapacity();
            if (p.to_client.written().len == 0) return error.EndOfStream;
        }
        const n = try w.write(limit.sliceConst(p.to_client.written()[p.taken..]));
        p.taken += n;
        return n;
    }
};

/// A client, a server and a directory between them.
pub const Bench = struct {
    tmp: testing.TmpDir,
    fs: DirectoryFs,
    server: Server,
    pipe: Pipe,
    client: Client,
    buffer: [4096]u8,

    /// `outer/inner` is served: there is something outside to reach for.
    pub fn init(b: *Bench, options: DirectoryFs.Options, server_options: Server.Options) !void {
        b.tmp = testing.tmpDir(.{});
        errdefer b.tmp.cleanup();
        try b.tmp.dir.createDir(io, "served", .default_dir);
        try b.tmp.dir.createDir(io, "outside", .default_dir);
        try b.tmp.dir.writeFile(io, .{ .sub_path = "secret", .data = "secret" });
        try b.tmp.dir.writeFile(io, .{ .sub_path = "outside/secret", .data = "secret" });
        const root = try b.tmp.dir.openDir(io, "served", .{});
        errdefer root.close(io);
        b.fs = try .init(gpa, io, root, options);
        b.server = try .init(gpa, b.fs.fileSystem(), server_options);
        errdefer b.server.deinit();
        b.pipe = .init(&b.server, &b.buffer);
        errdefer b.pipe.deinit();
        b.client = try .init(gpa, &b.pipe.reader, &b.pipe.to_server.writer, .{});
    }

    pub fn deinit(b: *Bench) void {
        b.client.deinit();
        b.pipe.deinit();
        b.server.deinit();
        b.fs.root.close(io);
        b.tmp.cleanup();
    }

    pub fn openHandles(b: *const Bench) usize {
        var n: usize = 0;
        for (b.server.handles) |slot| n += @intFromBool(slot.what != .nothing);
        return n;
    }

    fn expectFile(b: *Bench, name: []const u8, want: []const u8) !void {
        const got = try b.fs.root.readFileAlloc(io, name, gpa, .unlimited);
        defer gpa.free(got);
        try testing.expectEqualStrings(want, got);
    }

    fn download(b: *Bench, name: []const u8) ![]u8 {
        var out: Writer.Allocating = .init(gpa);
        errdefer out.deinit();
        _ = try b.client.downloadFile(name, &out.writer, .{});
        return out.toOwnedSlice();
    }
};

pub const no_directory_fs = switch (builtin.os.tag) {
    .windows, .wasi => true,
    else => false,
};

test "every operation, client against server, over a directory" {
    if (no_directory_fs) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{}, .{});
    defer b.deinit();
    const c = &b.client;
    const root = b.fs.root;
    for (std.enums.values(wire.Extension)) |e| {
        const has = switch (e) {
            .limits, .posix_rename, .hardlink, .fsync, .lsetstat => true,
            else => false,
        };
        try testing.expectEqual(has, c.supports(e));
    }
    try testing.expectEqual(@as(u64, 255 * 1024), c.session.limits.max_read);
    try testing.expectEqual(@as(u64, 64), c.session.limits.max_open_handles);

    const f = try c.open("one", .{ .read = true, .write = true, .create = true, .exclusive = true }, .{ .permissions = 0o640 });
    try c.writeAt(f, "hello, world", 0);
    try c.writeAt(f, "WORLD", 7);
    var buf: [64]u8 = undefined;
    try testing.expectEqual(@as(usize, 5), try c.readAt(f, &buf, 7));
    try testing.expectEqualStrings("WORLD", buf[0..5]);
    try testing.expectEqual(@as(usize, 0), try c.readAt(f, &buf, std.math.maxInt(u64) - 100));
    try testing.expectError(error.RemoteFailure, c.writeAt(f, "x", std.math.maxInt(u64) - 100));
    try c.fsync(f);
    try c.fsetstat(f, .{ .size = 5, .permissions = 0o600, .times = .{ .access = 10, .modify = 20 } });
    const fa = try c.fstat(f);
    try testing.expectEqual(@as(?u64, 5), fa.size);
    try testing.expectEqual(@as(?u32, 0o100600), fa.permissions);
    try testing.expectEqual(@as(u32, 20), fa.times.?.modify);
    try c.close(f);
    try b.expectFile("one", "hello");

    try testing.expectError(error.RemoteFailure, c.open("one", .{ .write = true, .create = true, .exclusive = true }, .{}));
    try testing.expectEqualStrings("File already exists", c.last_refusal.text());
    try testing.expectError(error.NoSuchFile, c.open("none", .{ .read = true }, .{}));
    try testing.expectError(error.NoSuchFile, c.open("none/x", .{ .write = true, .create = true }, .{}));
    try testing.expectError(error.NoSuchFile, c.open("one/x", .{ .read = true }, .{}));

    // Append goes to the end whatever the offset says; truncate begins anew.
    const a = try c.open("one", .{ .append = true }, .{});
    try c.writeAt(a, "!", 0);
    try testing.expectError(error.PermissionDenied, c.readAt(a, &buf, 0));
    try c.close(a);
    try b.expectFile("one", "hello!");
    try c.close(try c.open("one", .{ .write = true, .create = true, .truncate = true }, .{}));
    try b.expectFile("one", "");

    try c.setstat("one", .{ .size = 3, .permissions = 0o644, .times = .{ .access = 1, .modify = 1_100_000_000 } });
    const s = try c.stat("/one");
    try testing.expectEqual(@as(?u64, 3), s.size);
    try testing.expectEqual(@as(u32, 1_100_000_000), s.times.?.modify);
    // Bits and owners it does not give away.
    try c.setstat("one", .{ .permissions = 0o6755 });
    try testing.expectEqual(@as(?u32, 0o100755), (try c.stat("one")).permissions);
    try testing.expectError(error.PermissionDenied, c.setstat("one", .{ .owner = .{ .uid = 0, .gid = 0 } }));

    try c.symlink("one", "link");
    try testing.expectEqualStrings("one", buf[0..try root.readLink(io, "link", &buf)]);
    const target = try c.readlink(gpa, "link");
    defer gpa.free(target);
    try testing.expectEqualStrings("one", target);
    try testing.expectEqual(wire.Attributes.Kind.symlink, (try c.lstat("link")).kind());
    try testing.expectEqual(wire.Attributes.Kind.file, (try c.stat("link")).kind());
    try c.lsetstat("link", .{ .times = .{ .access = 5, .modify = 6 } });
    try testing.expectEqual(@as(u32, 6), (try c.lstat("link")).times.?.modify);
    try testing.expectEqual(@as(u32, 1_100_000_000), (try c.stat("link")).times.?.modify);
    try testing.expectError(error.RemoteFailure, c.readlink(gpa, "one"));

    try c.hardlink("one", "hard");
    try testing.expectError(error.RemoteFailure, c.rename("one", "hard"));
    try c.rename("one", "two");
    try c.posixRename("two", "hard");
    try c.remove("link");
    // Two names of one file: POSIX leaves both.
    try c.remove("two");
    try testing.expectError(error.NoSuchFile, c.remove("two"));

    try c.makePath("x/y/z");
    try c.mkdir("x/m", .{ .permissions = 0o700 });
    try testing.expectEqual(@as(?u32, 0o040700), (try c.stat("x/m")).permissions);
    try testing.expectError(error.RemoteFailure, c.mkdir("x/m", .{}));
    try testing.expectError(error.RemoteFailure, c.mkdir("/", .{}));
    try testing.expectError(error.RemoteFailure, c.rmdir("x"));
    try testing.expectError(error.RemoteFailure, c.remove("x/m"));
    try c.rmdir("x/m/");
    // Into itself.
    try testing.expectError(error.RemoteFailure, c.rename("x", "x/y/x"));
    try testing.expectError(error.RemoteFailure, c.posixRename("x", "x/y/x"));
    try c.posixRename("x", "xx");
    try c.posixRename("xx", "x");

    // Offsets and sizes that are negative to some system calls.
    const o = try c.open("x/o", .{ .read = true, .write = true, .create = true }, .{});
    const far = std.math.maxInt(u64) - 100;
    try testing.expectEqual(@as(usize, 0), try c.readAt(o, &buf, far));
    try testing.expectError(error.RemoteFailure, c.writeAt(o, "x", far));
    try testing.expectError(error.RemoteFailure, c.fsetstat(o, .{ .size = far }));
    try c.close(o);
    try c.remove("x/o");

    const here = try c.realpath(gpa, ".");
    defer gpa.free(here);
    try testing.expectEqualStrings("/", here);
    const there = try c.realpath(gpa, "/x/./y//../y/new");
    defer gpa.free(there);
    try testing.expectEqualStrings("/x/y/new", there);
    try testing.expectError(error.NoSuchFile, c.realpath(gpa, "/none/new"));

    try testing.expectError(error.UnsupportedOperation, c.extended(gpa, "nobody@example.org", ""));
    try testing.expectEqual(@as(usize, 0), b.openHandles());
}

test "a large file both ways, and a large directory" {
    if (no_directory_fs) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{}, .{ .max_read = 10_000 });
    defer b.deinit();
    const data = try gpa.alloc(u8, 700_001);
    defer gpa.free(data);
    for (data, 0..) |*o, i| o.* = @truncate(i *% 31 ^ (i >> 9));
    var source: Reader = .fixed(data);
    try testing.expectEqual(@as(u64, data.len), try b.client.uploadFile("big", &source, .{}, .{}));
    const back = try b.download("big");
    defer gpa.free(back);
    try testing.expectEqualSlices(u8, data, back);

    var many = try b.fs.root.createDirPathOpen(io, "many", .{});
    defer many.close(io);
    for (0..250) |i| {
        // Long names, so that the octets of a packet run out before the names.
        var name: [200]u8 = @splat('n');
        _ = try std.mem.print(&name, "{d:0>3}", .{i});
        try many.writeFile(io, .{ .sub_path = &name, .data = "x" });
    }
    var seen: std.StaticBitSet(250) = .empty;
    var dir = try b.client.openDir("many");
    while (try b.client.readDir(&dir)) |entry| {
        const i = try std.fmt.parseInt(usize, entry.name[0..3], 10);
        try testing.expect(!seen.isSet(i));
        seen.set(i);
        try testing.expect(entry.attributes.kind() == .file and entry.attributes.size == 1);
        try testing.expect(std.mem.endsWith(u8, entry.long_name, entry.name));
    }
    try b.client.closeDir(&dir);
    try testing.expectEqual(@as(usize, 250), seen.count());
}

test "nothing outside the directory is reached" {
    if (no_directory_fs) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{}, .{});
    defer b.deinit();
    const c = &b.client;
    const root = b.fs.root;
    try root.createDirPath(io, "a/b");
    try root.writeFile(io, .{ .sub_path = "a/in", .data = "in" });
    const absolute = try b.tmp.dir.realPathFileAlloc(io, "secret", gpa);
    defer gpa.free(absolute);
    try root.symLink(io, "../secret", "out", .{});
    try root.symLink(io, "../../secret", "a/out", .{});
    try root.symLink(io, absolute, "out_absolute", .{});
    try root.symLink(io, "..", "up", .{});
    try root.symLink(io, "../outside", "dir_out", .{});
    try root.symLink(io, "a/b/../../../secret", "round", .{});
    try root.symLink(io, "b/..", "a/here", .{});
    try root.symLink(io, "a/../out", "chain", .{});
    try root.symLink(io, "../new_outside", "dangling_out", .{});
    // These stay inside.
    try root.symLink(io, "a/in", "good", .{});
    try root.symLink(io, "../a/b/../in", "a/good", .{});
    try root.symLink(io, "a/new", "dangling", .{});
    try root.symLink(io, "a", "dir", .{});
    try root.symLink(io, "loop", "loop", .{});

    for ([_][]const u8{ "out", "a/out", "out_absolute", "up/secret", "dir_out/secret", "round", "chain", "dir/out", "dir_out/../secret", "a/here/../../out" }) |path| {
        errdefer std.debug.print("{s}\n", .{path});
        try testing.expectError(error.PermissionDenied, b.download(path));
        try testing.expectError(error.PermissionDenied, c.stat(path));
        try testing.expectError(error.PermissionDenied, c.setstat(path, .{ .size = 0 }));
        try testing.expectError(error.PermissionDenied, c.open(path, .{ .write = true, .create = true }, .{}));
    }
    try testing.expectError(error.PermissionDenied, c.open("dangling_out", .{ .write = true, .create = true }, .{}));
    for ([_][]const u8{ "dir_out/new", "up/new", "dir_out/secret" }) |path| {
        try testing.expectError(error.PermissionDenied, c.mkdir(path, .{}));
        try testing.expectError(error.PermissionDenied, c.remove(path));
        try testing.expectError(error.PermissionDenied, c.rmdir(path));
        try testing.expectError(error.PermissionDenied, c.symlink("x", path));
        try testing.expectError(error.PermissionDenied, c.lstat(path));
        try testing.expectError(error.PermissionDenied, c.readlink(gpa, path));
        try testing.expectError(error.PermissionDenied, c.rename("a/in", path));
        try testing.expectError(error.PermissionDenied, c.posixRename(path, "taken"));
        try testing.expectError(error.PermissionDenied, c.hardlink(path, "taken"));
    }
    try testing.expectError(error.PermissionDenied, c.openDir("dir_out"));
    try testing.expectError(error.PermissionDenied, c.openDir("up"));
    try testing.expectError(error.PermissionDenied, c.realpath(gpa, "dir_out/x"));
    try testing.expectError(error.RemoteFailure, c.stat("loop"));
    // The client's own `..` stops at the top.
    for ([_][]const u8{ "../secret", "/../../secret", "a/../../secret" }) |path|
        try testing.expectError(error.NoSuchFile, c.stat(path));
    for ([_][]const u8{ "/../a/in", "good", "a/good", "dir/in", "dir/b/../in", "a/here/in", "dir/../a/in" }) |path| {
        errdefer std.debug.print("{s}\n", .{path});
        const got = try b.download(path);
        defer gpa.free(got);
        try testing.expectEqualStrings("in", got);
    }
    var source: Reader = .fixed("new");
    _ = try c.uploadFile("dangling", &source, .{}, .{});
    try b.expectFile("a/new", "new");
    // A link that leads out can still be looked at and removed, not moved.
    try testing.expectEqual(wire.Attributes.Kind.symlink, (try c.lstat("out")).kind());
    try testing.expectError(error.PermissionDenied, c.rename("out", "moved"));
    try c.remove("out");
    // The root itself.
    for ([_][]const u8{ "/", "", "..", "a/.." }) |path| {
        try testing.expectError(error.PermissionDenied, c.rmdir(path));
        try testing.expectError(error.PermissionDenied, c.rename(path, "x"));
        try testing.expectEqual(wire.Attributes.Kind.directory, (try c.stat(path)).kind());
    }

    // Links the client makes.
    for ([_][]const u8{ "/etc/passwd", "../x", "b/../../../x", "in/..", "../../x" }) |target|
        try testing.expectError(error.PermissionDenied, c.symlink(target, if (target[0] == '.' and target[3] == '.') "a/l" else "l"));
    try c.symlink("../good", "a/l");
    try c.symlink("./a/b", "l");

    // And after all that:
    const secret = try b.tmp.dir.readFileAlloc(io, "secret", gpa, .unlimited);
    defer gpa.free(secret);
    try testing.expectEqualStrings("secret", secret);
    try testing.expectError(error.FileNotFound, b.tmp.dir.access(io, "new_outside", .{}));
    var outside = try b.tmp.dir.openDir(io, "outside", .{ .iterate = true });
    defer outside.close(io);
    var it = outside.iterate();
    try testing.expectEqualStrings("secret", (try it.next(io)).?.name);
    try testing.expectEqual(null, try it.next(io));
}

const linux = std.os.linux;

/// Owner and group of the name itself, a link's own.
fn ownerOf(dir: std.Io.Dir, path: [*:0]const u8) ![2]u32 {
    var st: linux.Statx = undefined;
    try testing.expectEqual(.SUCCESS, linux.errno(linux.statx(dir.handle, path, linux.AT.SYMLINK_NOFOLLOW, .{ .UID = true, .GID = true }, &st)));
    return .{ st.uid, st.gid };
}

test "owners: setstat and lsetstat change them, of a link or of what it leads to" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{ .change_owner = true }, .{});
    defer b.deinit();
    const c = &b.client;
    const root = b.fs.root;
    try root.writeFile(io, .{ .sub_path = "f", .data = "x" });
    try root.symLink(io, "f", "l", .{});

    // A group of ours other than the usual one, so that a change can be seen;
    // without one the calls still have to succeed.
    const uid: u32 = linux.getuid();
    const gid: u32 = linux.getgid();
    var groups: [64]linux.gid_t = undefined;
    const rc = linux.getgroups(groups.len, &groups);
    const count = if (linux.errno(rc) == .SUCCESS) rc else 0;
    const other: u32 = for (groups[0..count]) |g| {
        if (g != gid) break g;
    } else gid;

    try c.setstat("f", .{ .owner = .{ .uid = uid, .gid = gid } });
    try c.lsetstat("l", .{ .owner = .{ .uid = uid, .gid = other } });
    try testing.expectEqual([2]u32{ uid, other }, try ownerOf(root, "l"));
    try testing.expectEqual([2]u32{ uid, gid }, try ownerOf(root, "f"));
    // Through the link: what it leads to changes, the link does not.
    try c.lsetstat("l", .{ .owner = .{ .uid = uid, .gid = gid } });
    try c.setstat("l", .{ .owner = .{ .uid = uid, .gid = other } });
    try testing.expectEqual([2]u32{ uid, gid }, try ownerOf(root, "l"));
    try testing.expectEqual([2]u32{ uid, other }, try ownerOf(root, "f"));

    try testing.expectError(error.NoSuchFile, c.setstat("none", .{ .owner = .{ .uid = uid, .gid = gid } }));
    // Giving a file away is for root.
    if (uid != 0) try testing.expectError(error.PermissionDenied, c.setstat("f", .{ .owner = .{ .uid = 0, .gid = gid } }));
}

test "a link does not move to where it would lead out" {
    if (no_directory_fs) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{}, .{});
    defer b.deinit();
    const c = &b.client;
    const root = b.fs.root;
    try root.createDirPath(io, "a/b");
    try root.createDirPath(io, "c/d");
    try root.writeFile(io, .{ .sub_path = "f", .data = "in" });
    // Good where it is made: two directories up is the served one.
    try c.symlink("../../secret", "a/b/l");
    for ([_][]const u8{ "a/l", "l" }) |new| {
        try testing.expectError(error.PermissionDenied, c.rename("a/b/l", new));
        try testing.expectError(error.PermissionDenied, c.posixRename("a/b/l", new));
        try testing.expectError(error.PermissionDenied, c.hardlink("a/b/l", new));
        try testing.expectError(error.FileNotFound, root.statFile(io, new, .{ .follow_symlinks = false }));
    }
    // At the same depth or deeper it may.
    try c.hardlink("a/b/l", "c/d/hard");
    try c.rename("a/b/l", "c/d/moved");
    try c.posixRename("c/d/moved", "a/b/l");
    // What is no link moves as before.
    try c.rename("f", "a/b/f");
    try c.posixRename("a/b/f", "f");
    // Nor does an absolute link that was there before.
    try root.symLink(io, "/nowhere", "a/abs", .{});
    try testing.expectError(error.PermissionDenied, c.rename("a/abs", "a/abs2"));
    try testing.expectError(error.PermissionDenied, c.hardlink("a/abs", "a/abs2"));
}

test "symlinks switched off: none is made, neither by a hard link" {
    if (no_directory_fs) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{ .allow_symlinks = false }, .{});
    defer b.deinit();
    const c = &b.client;
    const root = b.fs.root;
    try root.writeFile(io, .{ .sub_path = "f", .data = "in" });
    try root.symLink(io, "f", "l", .{});
    try testing.expectError(error.PermissionDenied, c.symlink("f", "new"));
    try testing.expectError(error.PermissionDenied, c.hardlink("l", "new"));
    try testing.expectError(error.FileNotFound, root.statFile(io, "new", .{ .follow_symlinks = false }));
    // A file is linked, and a link that was there is used, moved and removed.
    try c.hardlink("f", "hard");
    const got = try b.download("l");
    defer gpa.free(got);
    try testing.expectEqualStrings("in", got);
    try c.rename("l", "l2");
    try c.remove("l2");
}

test "the served directory keeps its mode and owner; an absolute link text stays on the host" {
    if (no_directory_fs) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{ .change_owner = true }, .{});
    defer b.deinit();
    const c = &b.client;
    const root = b.fs.root;
    try root.createDir(io, "d", .default_dir);
    try root.symLink(io, ".", "self", .{});
    const before = (try c.stat("/")).permissions;
    for ([_][]const u8{ "/", "", ".", "..", "d/..", "self" }) |path| {
        errdefer std.debug.print("{s}\n", .{path});
        try testing.expectError(error.PermissionDenied, c.setstat(path, .{ .permissions = 0 }));
        try testing.expectError(error.PermissionDenied, c.setstat(path, .{ .owner = .{ .uid = 1, .gid = 1 } }));
    }
    try testing.expectEqual(before, (try c.stat("/")).permissions);
    // A directory below it is the client's.
    try c.setstat("d", .{ .permissions = 0o750 });
    try testing.expectEqual(@as(?u32, 0o040750), (try c.stat("d")).permissions);

    const absolute = try b.tmp.dir.realPathFileAlloc(io, "secret", gpa);
    defer gpa.free(absolute);
    try root.symLink(io, absolute, "abs", .{});
    try testing.expectError(error.PermissionDenied, c.readlink(gpa, "abs"));
    try testing.expectEqual(wire.Attributes.Kind.symlink, (try c.lstat("abs")).kind());
}

/// `std.testing.io` with a hand in it: right before a chosen call of a chosen
/// kind, something else happens to the directory.
const Meddler = struct {
    var before: enum { open_dir, stat_file, open_file, create_file, delete_file } = undefined;
    var countdown: usize = 0;
    var act: *const fn (std.Io.Dir) anyerror!void = undefined;
    var where: std.Io.Dir = undefined;
    var failed: ?anyerror = null;
    var vtable: std.Io.VTable = undefined;

    fn install() std.Io {
        vtable = io.vtable.*;
        vtable.dirOpenDir = openDir;
        vtable.dirStatFile = statFile;
        vtable.dirOpenFile = openFile;
        vtable.dirCreateFile = createFile;
        vtable.dirDeleteFile = deleteFile;
        countdown = 0;
        failed = null;
        return .{ .userdata = io.userdata, .vtable = &vtable };
    }

    fn step(kind: @TypeOf(before)) void {
        if (kind != before or countdown == 0) return;
        countdown -= 1;
        if (countdown == 0) act(where) catch |err| {
            failed = err;
        };
    }

    fn openDir(u: ?*anyopaque, d: std.Io.Dir, p: []const u8, o: std.Io.Dir.OpenOptions) std.Io.Dir.OpenError!std.Io.Dir {
        step(.open_dir);
        return io.vtable.dirOpenDir(u, d, p, o);
    }
    fn statFile(u: ?*anyopaque, d: std.Io.Dir, p: []const u8, o: std.Io.Dir.StatFileOptions) std.Io.Dir.StatFileError!std.Io.Dir.Stat {
        step(.stat_file);
        return io.vtable.dirStatFile(u, d, p, o);
    }
    fn openFile(u: ?*anyopaque, d: std.Io.Dir, p: []const u8, o: std.Io.Dir.OpenFileOptions) std.Io.File.OpenError!std.Io.File {
        step(.open_file);
        return io.vtable.dirOpenFile(u, d, p, o);
    }
    fn createFile(u: ?*anyopaque, d: std.Io.Dir, p: []const u8, o: std.Io.Dir.CreateFileOptions) std.Io.File.OpenError!std.Io.File {
        step(.create_file);
        return io.vtable.dirCreateFile(u, d, p, o);
    }
    fn deleteFile(u: ?*anyopaque, d: std.Io.Dir, p: []const u8) std.Io.Dir.DeleteFileError!void {
        step(.delete_file);
        return io.vtable.dirDeleteFile(u, d, p);
    }

    fn dirForLink(d: std.Io.Dir) anyerror!void {
        try d.rename("a", d, "was_a", io);
        try d.symLink(io, "../outside", "a", .{});
    }
    fn fileForLink(d: std.Io.Dir) anyerror!void {
        d.deleteFile(io, "f") catch |err| if (err != error.FileNotFound) return err;
        try d.symLink(io, "../secret", "f", .{});
    }
};

test "a name swapped for a link in the middle of a request leads nowhere" {
    if (no_directory_fs) return error.SkipZigTest;
    const Case = struct { @TypeOf(Meddler.before), usize, *const fn (std.Io.Dir) anyerror!void, []const u8, wire.OpenFlags };
    const read: wire.OpenFlags = .{ .read = true };
    const make: wire.OpenFlags = .{ .write = true, .create = true, .truncate = true };
    for ([_]Case{
        // The directory, before it is opened, and before it is opened again after a `..`.
        .{ .open_dir, 1, Meddler.dirForLink, "a/secret", read },
        .{ .open_dir, 1, Meddler.dirForLink, "a/secret", make },
        .{ .open_dir, 3, Meddler.dirForLink, "a/b/../secret", read },
        // After it was opened: the walk stays in the old one.
        .{ .open_dir, 2, Meddler.dirForLink, "a/b/none", read },
        .{ .stat_file, 1, Meddler.dirForLink, "a/none", read },
        // The file, before and after the look at it, there and not there.
        .{ .stat_file, 1, Meddler.fileForLink, "f", read },
        .{ .open_file, 1, Meddler.fileForLink, "f", read },
        .{ .open_file, 1, Meddler.fileForLink, "f", make },
        .{ .create_file, 1, Meddler.fileForLink, "g/../f", make },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var b: Bench = undefined;
        try b.init(.{}, .{});
        defer b.deinit();
        const root = b.fs.root;
        try root.createDirPath(io, "a/b");
        try root.createDir(io, "g", .default_dir);
        if (case[0] != .create_file) try root.writeFile(io, .{ .sub_path = "f", .data = "mine" });
        b.fs.io = Meddler.install();
        defer b.fs.io = io;
        Meddler.before = case[0];
        Meddler.act = case[2];
        Meddler.where = root;
        Meddler.countdown = case[1];
        const opened = b.client.open(case[3], case[4], .{});
        try testing.expectEqual(@as(usize, 0), Meddler.countdown);
        try testing.expectEqual(@as(?anyerror, null), Meddler.failed);
        if (opened) |_| return error.TestUnexpectedResult else |err| switch (err) {
            error.PermissionDenied, error.NoSuchFile, error.RemoteFailure => {},
            else => return err,
        }
        for ([_][]const u8{ "secret", "outside/secret" }) |name| {
            const secret = try b.tmp.dir.readFileAlloc(io, name, gpa, .unlimited);
            defer gpa.free(secret);
            try testing.expectEqualStrings("secret", secret);
        }
    }
}

test "read-only: everything that changes something is refused, and says so beforehand" {
    if (no_directory_fs) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{ .read_only = true }, .{});
    defer b.deinit();
    const c = &b.client;
    try b.fs.root.writeFile(io, .{ .sub_path = "f", .data = "text" });
    try b.fs.root.createDir(io, "d", .default_dir);
    const got = try b.download("f");
    defer gpa.free(got);
    try testing.expectEqualStrings("text", got);
    for ([_]wire.OpenFlags{ .{ .write = true }, .{ .append = true }, .{ .read = true, .create = true }, .{ .read = true, .truncate = true } }) |flags|
        try testing.expectError(error.PermissionDenied, c.open("f", flags, .{}));
    const f = try c.open("f", .{ .read = true }, .{});
    try testing.expectError(error.PermissionDenied, c.writeAt(f, "x", 0));
    try testing.expectError(error.PermissionDenied, c.fsetstat(f, .{ .size = 0 }));
    try c.close(f);
    try testing.expectError(error.PermissionDenied, c.setstat("f", .{ .size = 0 }));
    try testing.expectError(error.PermissionDenied, c.mkdir("e", .{}));
    try testing.expectError(error.PermissionDenied, c.rmdir("d"));
    try testing.expectError(error.PermissionDenied, c.remove("f"));
    try testing.expectError(error.PermissionDenied, c.rename("f", "g"));
    try testing.expectError(error.PermissionDenied, c.symlink("f", "g"));
    for ([_]wire.Extension{ .posix_rename, .hardlink, .fsync, .lsetstat }) |e| try testing.expect(!c.supports(e));
    try b.expectFile("f", "text");
}

test "only regular files are opened" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var b: Bench = undefined;
    try b.init(.{}, .{});
    defer b.deinit();
    try testing.expectEqual(@as(usize, 0), std.os.linux.mknodat(b.fs.root.handle, "pipe", std.os.linux.S.IFIFO | 0o600, 0));
    try testing.expectEqual(wire.Attributes.Kind.fifo, (try b.client.stat("pipe")).kind());
    for ([_]wire.OpenFlags{ .{ .read = true }, .{ .write = true, .create = true } }) |flags|
        try testing.expectError(error.RemoteFailure, b.client.open("pipe", flags, .{}));
    try testing.expectError(error.RemoteFailure, b.client.open("/", .{ .read = true }, .{}));
}

// ── a server alone ──────────────────────────────────────────────────────────

/// A file system of three functions that counts.
const Small = struct {
    opened: usize = 0,
    closed: usize = 0,
    asked: usize = 0,
    names: usize = 0,
    fails_at: ?usize = null,
    cancel: bool = false,

    fn of(context: *anyopaque) *Small {
        return @ptrCast(@alignCast(context));
    }
    fn open(context: *anyopaque, _: []const u8, _: wire.OpenFlags, _: wire.Attributes) FileSystem.Error!FileSystem.Node {
        if (of(context).cancel) return error.Canceled;
        of(context).opened += 1;
        return 7;
    }
    fn close(context: *anyopaque, node: FileSystem.Node) FileSystem.Error!void {
        std.debug.assert(node == 7);
        of(context).closed += 1;
    }
    fn read(context: *anyopaque, _: FileSystem.Node, buffer: []u8, _: u64) FileSystem.Error!usize {
        of(context).asked = buffer.len;
        @memset(buffer, 'r');
        return buffer.len;
    }
    fn openDir(context: *anyopaque, _: []const u8) FileSystem.Error!FileSystem.Node {
        return open(context, "", .{}, .{});
    }
    fn nextEntry(context: *anyopaque, _: FileSystem.Node) FileSystem.Error!?wire.Entry {
        const small = of(context);
        if (small.fails_at == small.names) return error.PermissionDenied;
        small.names += 1;
        return .{ .name = "x" };
    }
    const all: FileSystem.VTable = .{ .open = open, .close = close, .read = read, .write = write, .openDir = openDir, .nextEntry = nextEntry, .closeDir = close };

    fn write(_: *anyopaque, _: FileSystem.Node, _: []const u8, _: u64) FileSystem.Error!void {
        return error.NoSpaceLeft;
    }

    fn fileSystem(small: *Small, vtable: *const FileSystem.VTable) FileSystem {
        return .{ .context = small, .vtable = vtable };
    }
};

/// Sends requests as they are, no client's care around them.
const Raw = struct {
    server: Server,
    out: Writer.Allocating = .init(gpa),
    in: Writer.Allocating = .init(gpa),

    fn init(fs: FileSystem, options: Server.Options) !Raw {
        var r: Raw = .{ .server = try .init(gpa, fs, options) };
        errdefer r.deinit();
        try wire.writeInit(&r.in.writer, 100, .{});
        var bytes: []const u8 = r.in.written();
        try testing.expect(try r.server.feed(&bytes, &r.out.writer));
        return r;
    }

    fn deinit(r: *Raw) void {
        r.server.deinit();
        r.out.deinit();
        r.in.deinit();
    }

    fn ask(r: *Raw, request: wire.Request) !wire.Response {
        r.in.clearRetainingCapacity();
        r.out.clearRetainingCapacity();
        try wire.writeRequest(&r.in.writer, std.math.maxInt(u32), 9, request);
        var bytes: []const u8 = r.in.written();
        try testing.expect(try r.server.feed(&bytes, &r.out.writer));
        try testing.expectEqual(@as(usize, 0), bytes.len);
        const got = try wire.parseResponse(r.out.written()[4..]);
        try testing.expectEqual(@as(u32, 9), got.id);
        return got.response;
    }

    fn expectCode(r: *Raw, code: wire.StatusCode, request: wire.Request) !void {
        try testing.expectEqual(code, (try r.ask(request)).status.code);
    }
};

test "handles: unknown, closed, of the wrong kind, too many" {
    var small: Small = .{};
    var r: Raw = try .init(small.fileSystem(&Small.all), .{ .max_handles = 2 });
    var gone = false;
    defer if (!gone) r.deinit();
    for ([_][]const u8{ "", "\x00\x00\x00\x00", &@as([8]u8, @splat(0)), &@as([8]u8, @splat(0xff)), &@as([9]u8, @splat(0)), &@as([256]u8, @splat('h')) }) |h| {
        try r.expectCode(.failure, .{ .close = h });
        try r.expectCode(.failure, .{ .read = .{ .handle = h, .offset = 0, .len = 1 } });
        try r.expectCode(.failure, .{ .readdir = h });
    }
    const first: sftp.Handle = try .from((try r.ask(.{ .open = .{ .path = "f", .flags = .{ .read = true } } })).handle);
    try testing.expectEqual(@as(usize, 8), first.slice().len);
    try r.expectCode(.permission_denied, .{ .write = .{ .handle = first.slice(), .offset = 0, .data = "x" } });
    try r.expectCode(.failure, .{ .readdir = first.slice() });
    const dir: sftp.Handle = try .from((try r.ask(.{ .opendir = "d" })).handle);
    try r.expectCode(.failure, .{ .read = .{ .handle = dir.slice(), .offset = 0, .len = 1 } });
    // The table is full; the file system is not asked.
    try r.expectCode(.failure, .{ .open = .{ .path = "f", .flags = .{} } });
    try r.expectCode(.failure, .{ .opendir = "d" });
    try testing.expectEqual(@as(usize, 2), small.opened);
    try r.expectCode(.ok, .{ .close = first.slice() });
    try r.expectCode(.failure, .{ .close = first.slice() });
    // The place again, but not the handle.
    const second: sftp.Handle = try .from((try r.ask(.{ .open = .{ .path = "f", .flags = .{} } })).handle);
    try testing.expect(!std.mem.eql(u8, first.slice(), second.slice()));
    try r.expectCode(.failure, .{ .read = .{ .handle = first.slice(), .offset = 0, .len = 1 } });
    try testing.expectEqual(@as(usize, 1), small.closed);
    r.deinit();
    gone = true;
    try testing.expectEqual(@as(usize, 3), small.closed);
}

test "a READ and a READDIR are bounded, whatever is asked for" {
    var small: Small = .{};
    var r: Raw = try .init(small.fileSystem(&Small.all), .{ .max_read = 1000 });
    defer r.deinit();
    const f: sftp.Handle = try .from((try r.ask(.{ .open = .{ .path = "f", .flags = .{} } })).handle);
    try testing.expectEqual(@as(usize, 1000), (try r.ask(.{ .read = .{ .handle = f.slice(), .offset = 0, .len = std.math.maxInt(u32) } })).data.len);
    try testing.expectEqual(@as(usize, 1000), small.asked);
    try testing.expectEqual(@as(usize, 0), (try r.ask(.{ .read = .{ .handle = f.slice(), .offset = 0, .len = 0 } })).data.len);
    try testing.expectEqual(@as(usize, 1000), small.asked);
    small.fails_at = 230;
    const d: sftp.Handle = try .from((try r.ask(.{ .opendir = "d" })).handle);
    for ([_]u32{ 100, 100, 30 }) |n| try testing.expectEqual(n, (try r.ask(.{ .readdir = d.slice() })).names.count);
    // The names before the error, then the error, once, then the end.
    try r.expectCode(.permission_denied, .{ .readdir = d.slice() });
    try r.expectCode(.eof, .{ .readdir = d.slice() });
    try testing.expectEqual(@as(usize, 230), small.names);
}

test "what the file system does not have is unsupported and not announced" {
    var small: Small = .{};
    var r: Raw = try .init(small.fileSystem(&.{}), .{});
    defer r.deinit();
    const hello = try wire.parseVersion(r.out.written()[4..]);
    try testing.expectEqual(@as(u32, 1), hello.extensions.count);
    const two: wire.Request.TwoPaths = .{ .old = "a", .new = "b" };
    for ([_]wire.Request{
        .{ .open = .{ .path = "a", .flags = .{} } },
        .{ .opendir = "a" },
        .{ .stat = "a" },
        .{ .lstat = "a" },
        .{ .setstat = .{ .path = "a", .attributes = .{} } },
        .{ .mkdir = .{ .path = "a", .attributes = .{} } },
        .{ .rmdir = "a" },
        .{ .remove = "a" },
        .{ .rename = two },
        .{ .symlink = .{ .target = "a", .link = "b" } },
        .{ .readlink = "a" },
        .{ .realpath = "a" },
        .{ .posix_rename = two },
        .{ .hardlink = two },
        .{ .lsetstat = .{ .path = "a", .attributes = .{} } },
        .{ .statvfs = "a" },
        .{ .expand_path = "~" },
        .{ .home_directory = "" },
        .{ .extended = .{ .name = "x", .payload = "y" } },
    }) |request| try r.expectCode(.op_unsupported, request);
    try r.expectCode(.failure, .{ .stat = "a\x00b" });
    const limits = try wire.Limits.parse((try r.ask(.limits)).extended);
    try testing.expectEqual(@as(u64, 256 * 1024), limits.max_packet);
    try testing.expectEqual(@as(u64, 255 * 1024), limits.max_write);
}

test "what ends the session, and what comes after" {
    const Case = struct { []const u8, Server.FeedError };
    const greeting = "\x00\x00\x00\x05\x01\x00\x00\x00\x03";
    for ([_]Case{
        .{ "\x00\x00\x00\x00", error.MalformedPacket },
        .{ "\x7f\xff\xff\xff", error.PacketTooLong },
        .{ "GET / HTTP/1.1\r\n", error.PacketTooLong },
        .{ "\x00\x00\x00\x05\x01\x00\x00\x00\x02", error.UnsupportedVersion },
        .{ "\x00\x00\x00\x03\x01\x00\x00", error.MalformedPacket },
        // A request before the greeting, a greeting after it.
        .{ "\x00\x00\x00\x0a\x11\x00\x00\x00\x01\x00\x00\x00\x01a", error.UnexpectedPacket },
        .{ greeting ++ greeting, error.UnexpectedPacket },
        .{ greeting ++ "\x00\x00\x00\x0a\x11\x00\x00\x00\x01\x00\x00\x00\x02a", error.MalformedPacket },
        .{ greeting ++ "\x00\x00\x00\x05\x65\x00\x00\x00\x01", error.UnexpectedPacket },
    }) |case| {
        var small: Small = .{};
        var s: Server = try .init(gpa, small.fileSystem(&.{}), .{});
        defer s.deinit();
        var sink: Writer.Discarding = .init(&.{});
        var bytes = case[0];
        try testing.expectError(case[1], while (true) {
            if (!(s.feed(&bytes, &sink.writer) catch |err| break err)) break;
        });
        try testing.expectError(error.SessionBroken, s.feed(&bytes, &sink.writer));
    }
}

test "serve: until the client goes, in the middle of a packet too" {
    var small: Small = .{};
    const greeting = "\x00\x00\x00\x05\x01\x00\x00\x00\x03";
    const Case = struct { []const u8, ?Server.ServeError };
    for ([_]Case{
        .{ "", null },
        .{ greeting, null },
        .{ greeting ++ "\x00\x00", error.ConnectionClosed },
        .{ greeting ++ "\x00\x00\x00\x0a\x11", error.ConnectionClosed },
        .{ greeting ++ greeting, error.UnexpectedPacket },
    }) |case| {
        var s: Server = try .init(gpa, small.fileSystem(&.{}), .{});
        defer s.deinit();
        var r: Reader = .fixed(case[0]);
        var one: [1]u8 = undefined;
        if (r.buffer.len == 0) r.buffer = &one;
        var out: [1000]u8 = undefined;
        var w: Writer = .fixed(&out);
        if (s.serve(&r, &w)) |_| try testing.expectEqual(case[1], null) else |err| try testing.expectEqual(case[1], @as(?Server.ServeError, err));
        // The answers before the error are out.
        try testing.expectEqual(case[0].len >= greeting.len, w.end != 0);
    }
    // A cancelation in the file system comes out as one.
    small.cancel = true;
    var r: Raw = try .init(small.fileSystem(&Small.all), .{});
    defer r.deinit();
    try testing.expectError(error.Canceled, r.ask(.{ .open = .{ .path = "f", .flags = .{} } }));
}

test "names for the numbers of users and groups" {
    const Names = struct {
        fn user(_: *anyopaque, id: u32) FileSystem.Error!?[]const u8 {
            return switch (id) {
                0 => "root",
                7 => error.PermissionDenied,
                8 => &@as([20_000]u8, @splat('n')),
                else => null,
            };
        }
    };
    var small: Small = .{};
    var s: Server = try .init(gpa, small.fileSystem(&.{ .userName = Names.user }), .{});
    defer s.deinit();
    var buffer: [4096]u8 = undefined;
    var pipe: Pipe = .init(&s, &buffer);
    defer pipe.deinit();
    var c: Client = try .init(gpa, &pipe.reader, &pipe.to_server.writer, .{});
    defer c.deinit();
    try testing.expect(c.supports(.users_groups_by_id));
    var names = try c.usersGroupsById(gpa, &.{ 5, 0, 0xffffffff }, &.{0});
    defer names.deinit(gpa);
    for ([_][]const u8{ "", "root", "" }) |want| try testing.expectEqualStrings(want, names.users.next().?);
    // The server has no names for groups, and says so for each.
    try testing.expectEqualStrings("", names.groups.next().?);
    var none = try c.usersGroupsById(gpa, &.{}, &.{});
    defer none.deinit(gpa);
    try testing.expectEqual(null, none.users.next());
    try testing.expectError(error.PermissionDenied, c.usersGroupsById(gpa, &.{ 0, 7 }, &.{}));
    // More than one answer holds.
    var big = try c.usersGroupsById(gpa, &.{8}, &.{});
    defer big.deinit(gpa);
    try testing.expectError(error.RemoteFailure, c.usersGroupsById(gpa, &.{ 8, 8 }, &.{}));
    try testing.expectError(error.RemoteFailure, c.usersGroupsById(gpa, &@as([9000]u32, @splat(1)), &.{}));
}

test "options out of range" {
    var small: Small = .{};
    const fs = small.fileSystem(&.{});
    for ([_]Server.Options{ .{ .max_packet = 33_999 }, .{ .max_packet = (1 << 28) + 1 }, .{ .max_handles = 0 }, .{ .max_read = 0 }, .{ .max_read = (1 << 28) + 1 } }) |options|
        try testing.expectError(error.InvalidOptions, Server.init(gpa, fs, options));
    if (no_directory_fs) try testing.expectError(error.UnsupportedPlatform, DirectoryFs.init(gpa, io, .cwd(), .{}));
}

test "the long name" {
    var buf: [200]u8 = undefined;
    const Case = struct { wire.Entry, []const u8 };
    for ([_]Case{
        .{ .{ .name = "f", .attributes = .{ .size = 12, .permissions = 0o100640, .owner = .{ .uid = 1000, .gid = 5 }, .times = .{ .access = 0, .modify = 1_100_000_000 } } }, "-rw-r-----    1 1000     5              12 Nov  9  2004 f" },
        .{ .{ .name = "d", .attributes = .{ .permissions = 0o041777 } }, "drwxrwxrwt    1 ?        ?               0 Jan  1  1970 d" },
        .{ .{ .name = "s", .attributes = .{ .permissions = 0o106644 } }, "-rwSr-Sr--    1 ?        ?               0 Jan  1  1970 s" },
    }) |case| {
        var w: Writer = .fixed(&buf);
        try sftp.server.writeLongName(&w, case[0]);
        try testing.expectEqualStrings(case[1], w.buffered());
    }
}
