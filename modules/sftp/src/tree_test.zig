// SPDX-License-Identifier: MIT

//! `Client.walk` and `Client.removeAll`: over a real directory, and against
//! servers that show trees no file system has.

const std = @import("std");
const sftp = @import("root.zig");
const wire = sftp.wire;
const bench = @import("server_test.zig");
const FileSystem = sftp.FileSystem;
const Client = sftp.Client;

const testing = std.testing;
const gpa = testing.allocator;
const io = testing.io;

fn growTree(root: std.Io.Dir) !void {
    var d = try root.createDirPathOpen(io, "t/d", .{});
    defer d.close(io);
    try d.createDir(io, "empty", .default_dir);
    try d.createDir(io, "many", .default_dir);
    var name: [32]u8 = undefined;
    for (0..230) |i| try d.writeFile(io, .{ .sub_path = try std.mem.print(&name, "many/{d}", .{i}), .data = "x" });
    try root.writeFile(io, .{ .sub_path = "t/a", .data = "a" });
    try root.writeFile(io, .{ .sub_path = "beside", .data = "b" });
    try root.symLink(io, "d", "t/in", .{});
    try root.symLink(io, "../../outside", "t/out", .{});
    try root.symLink(io, "t/d", "way", .{});
}

test "walk: everything once, a directory first, no link followed" {
    if (bench.no_directory_fs) return error.SkipZigTest;
    var b: bench.Bench = undefined;
    try b.init(.{}, .{});
    defer b.deinit();
    try growTree(b.fs.root);

    var seen: std.StringArrayHashMapUnmanaged(wire.Attributes.Kind) = .empty;
    defer {
        for (seen.keys()) |k| gpa.free(k);
        seen.deinit(gpa);
    }
    var w = try b.client.walk("t/", .{});
    defer w.deinit();
    while (try w.next()) |step| {
        try testing.expectEqual(step.depth, std.mem.countScalar(u8, step.path, '/'));
        if (std.mem.findScalarLast(u8, step.path, '/')) |i| try testing.expectEqual(.directory, seen.get(step.path[0..i]).?);
        const path = try gpa.dupe(u8, step.path);
        errdefer gpa.free(path);
        try seen.putNoClobber(gpa, path, step.attributes.kind());
        // Another call in between.
        if (seen.count() % 50 == 0) _ = try b.client.stat("beside");
    }
    try testing.expectEqual(@as(usize, 1 + 4 + 2 + 230), seen.count());
    try testing.expectEqual(.symlink, seen.get("t/in").?);
    try testing.expectEqual(.symlink, seen.get("t/out").?);
    try testing.expectEqual(.file, seen.get("t/d/many/229").?);
    _ = try b.client.stat("beside");
    try testing.expectEqual(@as(usize, 0), b.openHandles());

    // From a link, with a `/` behind it too; from a file; from `/`; from nothing.
    for ([_][]const u8{ "way", "way/", "way//" }) |path| {
        var l = try b.client.walk(path, .{});
        defer l.deinit();
        const step = (try l.next()).?;
        try testing.expectEqualStrings("way", step.path);
        try testing.expectEqual(.symlink, step.attributes.kind());
        try testing.expectEqual(null, try l.next());
    }
    var f = try b.client.walk("t/a", .{});
    defer f.deinit();
    try testing.expectEqual(.file, (try f.next()).?.attributes.kind());
    try testing.expectEqual(null, try f.next());
    var none = try b.client.walk("none", .{});
    defer none.deinit();
    try testing.expectError(error.NoSuchFile, none.next());
    var root = try b.client.walk("/", .{});
    defer root.deinit();
    try testing.expectEqualStrings("/", (try root.next()).?.path);
    var count: usize = 0;
    while (try root.next()) |step| {
        try testing.expect(step.path[0] == '/' and step.path[1] != '/');
        if (std.mem.eql(u8, step.path, "/t/d")) root.skip();
        count += 1;
    }
    try testing.expectEqual(@as(usize, 3 + 4), count);
}

test "removeAll: the tree and nothing a link leads to" {
    if (bench.no_directory_fs) return error.SkipZigTest;
    var b: bench.Bench = undefined;
    try b.init(.{}, .{});
    defer b.deinit();
    const c = &b.client;
    const root = b.fs.root;
    try growTree(root);

    for ([_][]const u8{ "", "/", "//", ".", "t/.", "t/..", "..", "t/../" }) |path| try testing.expectError(error.UnsafeName, c.removeAll(path, .{}));
    try testing.expectError(error.NoSuchFile, c.removeAll("none", .{}));
    // Only the link goes.
    try c.removeAll("way/", .{});
    try testing.expectError(error.NoSuchFile, c.lstat("way"));
    try root.access(io, "t/d/many/0", .{});
    try testing.expectError(error.TooDeep, c.removeAll("t", .{ .max_depth = 1 }));
    try c.removeAll("t", .{});
    try testing.expectError(error.NoSuchFile, c.lstat("t"));
    try c.removeAll("beside", .{});
    try testing.expectError(error.FileNotFound, root.access(io, "beside", .{}));
    try b.tmp.dir.access(io, "outside/secret", .{});
    try testing.expectEqual(@as(usize, 0), b.openHandles());
}

/// What a server can say when nothing holds it back.
const Liar = struct {
    /// Every directory has these in it.
    names: []const wire.Entry,
    /// What `lstat` says of a path that ends in the name.
    links: []const u8 = "",
    /// How many there are, when they can be removed; listings show at most two.
    left: ?usize = null,
    cursor: [64]usize = @splat(0),
    opened: usize = 0,
    removed: usize = 0,
    stubborn: bool = false,
    read_fails: bool = false,

    const E = FileSystem.Error;

    fn self(context: *anyopaque) *Liar {
        return @ptrCast(@alignCast(context));
    }

    fn lstat(context: *anyopaque, path: []const u8) E!wire.Attributes {
        const l = self(context);
        if (std.mem.endsWith(u8, path, "gone")) return error.NoSuchFile;
        if (l.links.len != 0 and std.mem.endsWith(u8, path, l.links)) return .{ .permissions = 0o120777 };
        if (std.mem.endsWith(u8, path, "file")) return .{ .permissions = 0o100644 };
        return .{ .permissions = 0o040755 };
    }

    fn openDir(context: *anyopaque, path: []const u8) E!usize {
        const l = self(context);
        if (std.mem.endsWith(u8, path, "shut")) return error.PermissionDenied;
        l.cursor[l.opened % 64] = 0;
        l.opened += 1;
        return (l.opened - 1) % 64;
    }

    fn nextEntry(context: *anyopaque, node: usize) E!?wire.Entry {
        const l = self(context);
        const i = l.cursor[node];
        if (i == l.names.len) {
            if (l.read_fails) return error.RemoteFailure;
            return null;
        }
        if (l.left) |left| if (i >= @min(left, 2)) return null;
        l.cursor[node] += 1;
        return l.names[i];
    }

    fn remove(context: *anyopaque, path: []const u8) E!void {
        const l = self(context);
        if (std.mem.find(u8, path, "..") != null) return error.PermissionDenied;
        l.removed += 1;
        if (l.left) |*left| left.* -= 1;
    }

    fn rmdir(context: *anyopaque, _: []const u8) E!void {
        const l = self(context);
        if (l.stubborn or l.left orelse 0 != 0) return error.RemoteFailure;
    }

    const vtable: FileSystem.VTable = .{ .lstat = lstat, .openDir = openDir, .nextEntry = nextEntry, .remove = remove, .rmdir = rmdir };
};

const Lies = struct {
    server: sftp.Server,
    pipe: bench.Pipe,
    client: Client,
    buffer: [4096]u8,

    fn init(l: *Lies, liar: *Liar) !void {
        l.server = try .init(gpa, .{ .context = liar, .vtable = &Liar.vtable }, .{});
        errdefer l.server.deinit();
        l.pipe = .init(&l.server, &l.buffer);
        errdefer l.pipe.deinit();
        l.client = try .init(gpa, &l.pipe.reader, &l.pipe.to_server.writer, .{});
    }

    fn deinit(l: *Lies) void {
        l.client.deinit();
        l.pipe.deinit();
        l.server.deinit();
    }

    fn expectClosed(l: *Lies) !void {
        _ = try l.client.lstat("x");
        for (l.server.handles) |slot| try testing.expect(slot.what == .nothing);
    }
};

fn dirEntry(name: []const u8) wire.Entry {
    return .{ .name = name, .attributes = .{ .permissions = 0o040755 } };
}

test "a tree without a bottom" {
    var liar: Liar = .{ .names = &.{ dirEntry("d"), .{ .name = "file", .attributes = .{ .permissions = 0o100644 } } } };
    var l: Lies = undefined;
    try l.init(&liar);
    defer l.deinit();
    {
        var w = try l.client.walk("r", .{ .max_depth = 10 });
        defer w.deinit();
        var deep: usize = 0;
        var files: usize = 0;
        while (w.next() catch |err| deep: {
            try testing.expectEqual(error.TooDeep, err);
            deep += 1;
            break :deep try w.next();
        }) |step| {
            try testing.expect(step.depth <= 10);
            if (step.attributes.kind() == .file) files += 1;
        }
        // It went on behind the place, and came to an end.
        try testing.expectEqual(@as(usize, 1), deep);
        try testing.expectEqual(@as(usize, 10), files);
    }
    try l.expectClosed();
    try testing.expectError(error.TooDeep, l.client.removeAll("r", .{}));
    try testing.expectEqual(@as(usize, 0), liar.removed);
    try l.expectClosed();
    try testing.expectError(error.TooDeep, l.client.removeAll("r", .{ .max_depth = 0 }));
}

test "names that lead out of the tree, and types that are not so" {
    var liar: Liar = .{
        .names = &.{
            dirEntry("../x"),
            dirEntry("a/b"),
            dirEntry(""),
            dirEntry("link"),
            .{ .name = "gone" },
            .{ .name = "file" },
            dirEntry("shut"),
        },
        .links = "link",
        .read_fails = true,
    };
    var l: Lies = undefined;
    try l.init(&liar);
    defer l.deinit();
    {
        var w = try l.client.walk("r", .{});
        defer w.deinit();
        try testing.expectEqualStrings("r", (try w.next()).?.path);
        for (0..3) |_| try testing.expectError(error.UnsafeName, w.next());
        // The listing says a directory; it is not gone into.
        try testing.expectEqualStrings("r/link", (try w.next()).?.path);
        // Without a type in the listing it is asked for.
        const file = (try w.next()).?;
        try testing.expectEqualStrings("r/file", file.path);
        try testing.expectEqual(.file, file.attributes.kind());
        try testing.expectEqualStrings("r/shut", (try w.next()).?.path);
        try testing.expectError(error.PermissionDenied, w.next());
        try testing.expectError(error.RemoteFailure, w.next());
        try testing.expectEqual(null, try w.next());
        try testing.expectEqual(null, try w.next());
        try testing.expectEqual(@as(usize, 1), liar.opened);
    }
    try l.expectClosed();
    try testing.expectError(error.UnsafeName, l.client.removeAll("r", .{}));
    try testing.expectEqual(@as(usize, 0), liar.removed);
    liar.read_fails = false;
    liar.names = liar.names[3..6];
    try l.client.removeAll("r", .{});
    try testing.expectEqual(@as(usize, 2), liar.removed);
    try l.expectClosed();
}

test "removeAll goes over a listing again while that helps" {
    const files: [4]wire.Entry = @splat(.{ .name = "file" });
    var liar: Liar = .{ .names = &files, .left = 7 };
    var l: Lies = undefined;
    try l.init(&liar);
    defer l.deinit();
    try l.client.removeAll("r", .{});
    try testing.expectEqual(@as(usize, 7), liar.removed);
    try testing.expectEqual(@as(usize, 4), liar.opened);
    // Nothing is left to remove, and the server still says no.
    liar.stubborn = true;
    liar.left = 1;
    try testing.expectError(error.RemoteFailure, l.client.removeAll("r", .{}));
    try testing.expectEqual(@as(usize, 6), liar.opened);
    try l.expectClosed();
}
