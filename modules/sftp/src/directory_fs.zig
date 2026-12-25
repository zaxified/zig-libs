// SPDX-License-Identifier: MIT

//! A `FileSystem` over one local directory, and nothing outside of it.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Dir = std.Io.Dir;
const wire = @import("wire.zig");
const Attributes = wire.Attributes;
const FileSystem = @import("file_system.zig").FileSystem;
const Error = FileSystem.Error;
const Node = FileSystem.Node;

/// Serves a directory as the client's `/`.
///
/// **How it is confined.** A path is walked name by name. Each directory is
/// opened relative to the one before, never through a link, and the last name
/// is used relative to the last directory by a call that does not follow
/// links either. A link on the way is read, and what it says is walked in its
/// place by the same rules, so a link that stays inside works. One with an
/// absolute target, or that climbs above the directory, is
/// `PermissionDenied`. `..` in the client's own path stops at `/`.
///
/// So it does not matter when somebody swaps a name for a link: before the
/// walk gets there the link is walked, afterwards the call fails. What this
/// does not cover: a hard link, or a mount, that is inside is inside,
/// wherever its data is; and a directory that is moved out of the tree while
/// a request is working in it is worked in to the end of that request.
///
/// **Only regular files are opened.** A named pipe would hold up the server.
/// Somebody with local access can still put one there between the look and the
/// open.
///
/// **Links that others follow.** The walk here refuses a link that leads out;
/// another program on the host that serves or reads the same directory follows
/// it. `symlink`, `rename`, `posixRename` and `hardlink` make no such link and
/// move none to where it would be one. **What is in a directory that is moved
/// is not looked at**: a link that was good deep down can lead out after the
/// directory above it has moved up. Where others follow links, switch
/// `Options.allow_symlinks` off; that does not mend links that are there.
///
/// One session. The value must stay where it is while its `fileSystem` is used;
/// with `Server.serveParallel` its allocator is used by several tasks.
pub const DirectoryFs = struct {
    gpa: Allocator,
    io: Io,
    root: Dir,
    options: Options,
    /// What `readlink` and `realpath` return lies here.
    text: [max_path + 1]u8 = undefined,

    pub const Options = struct {
        /// Whatever would change something is `PermissionDenied`.
        read_only: bool = false,
        /// Let the client set setuid, setgid and sticky bits. Off, they are
        /// left out of what it asks for: a server that runs as root would
        /// make setuid files for it.
        special_bits: bool = false,
        /// Let the client change owners, if the process may.
        change_owner: bool = false,
        /// Let the client make links: `symlink`, and a hard link to a link.
        /// Off, both are `PermissionDenied`; links that are there still work
        /// and can be renamed and removed. For a directory in which other
        /// programs follow links.
        allow_symlinks: bool = true,
    };

    pub const InitError = error{
        /// Windows and WASI: the calls this needs are not all there, and a
        /// weaker confinement is not offered.
        UnsupportedPlatform,
    };

    const supported = switch (builtin.os.tag) {
        .windows, .wasi, .freestanding, .uefi, .other => false,
        else => true,
    };

    /// The longest path walked, links put in.
    const max_path = 4096;
    /// Links in one path, as in Linux.
    const max_links = 40;
    /// Directories opened for one path.
    const max_steps = 1024;

    /// `root` is the caller's and has to stay open. Its own path may go
    /// through links.
    pub fn init(gpa: Allocator, io: Io, root: Dir, options: Options) InitError!DirectoryFs {
        if (!supported) return error.UnsupportedPlatform;
        return .{ .gpa = gpa, .io = io, .root = root, .options = options };
    }

    pub fn fileSystem(d: *DirectoryFs) FileSystem {
        return .{ .context = d, .vtable = if (d.options.read_only) &reading else &writing, .side_by_side = true };
    }

    const reading: FileSystem.VTable = if (!supported) .{} else .{
        .open = open,
        .close = close,
        .read = read,
        .write = write,
        .fstat = fstat,
        .fileId = fileId,
        .fileIdAt = fileIdAt,
        .fsetstat = fsetstat,
        .stat = stat,
        .lstat = lstat,
        .setstat = setstat,
        .openDir = openDir,
        .nextEntry = nextEntry,
        .closeDir = closeDir,
        .mkdir = mkdir,
        .rmdir = rmdir,
        .remove = remove,
        .rename = rename,
        .symlink = symlink,
        .readlink = readlink,
        .realpath = realpath,
    };

    const writing: FileSystem.VTable = if (!supported) .{} else all: {
        var v = reading;
        v.posixRename = posixRename;
        v.hardlink = hardlink;
        v.fsync = fsync;
        v.lsetstat = lsetstat;
        break :all v;
    };

    fn self(context: *anyopaque) *DirectoryFs {
        return @ptrCast(@alignCast(context));
    }

    /// The same, for an operation that changes something.
    fn changing(context: *anyopaque) Error!*DirectoryFs {
        const d = self(context);
        return if (d.options.read_only) error.PermissionDenied else d;
    }

    // ── the walk ────────────────────────────────────────────────────────────

    const Last = enum {
        /// A link in the last place is walked too.
        follow,
        /// It is what is asked for.
        keep,
    };

    const Walk = struct {
        d: *DirectoryFs,
        /// The directory of the names walked so far, or null when it has to
        /// be opened again, from the root, after a `..`.
        dir: ?Dir,
        /// The names walked, none of them a link when it was looked at, with
        /// `/` between.
        done: [max_path]u8 = undefined,
        done_len: usize = 0,
        /// What is still to walk: the end of this buffer.
        todo: [max_path]u8 = undefined,
        todo_at: usize = max_path,
        /// Up to here `todo` comes from links and not from the client.
        links_to: usize = 0,
        links: usize = 0,
        steps: usize = 0,
        /// With `dir`, the place that was asked for: a name in it, or `.` for
        /// `dir` itself.
        name: []const u8 = ".",

        /// The place `path` says. Whether anything is there is not known.
        fn init(w: *Walk, d: *DirectoryFs, path: []const u8, last: Last) Error!void {
            w.* = .{ .d = d, .dir = d.root };
            errdefer w.deinit();
            if (path.len > max_path) return error.RemoteFailure;
            w.todo_at -= path.len;
            @memcpy(w.todo[w.todo_at..], path);
            while (w.next()) |name| {
                if (std.mem.eql(u8, name, "..")) {
                    try w.up();
                    continue;
                }
                const dir = try w.here();
                const is_last = w.atEnd();
                if (is_last and last == .keep) return w.finish(name);
                if (!is_last) {
                    w.steps += 1;
                    if (w.steps > max_steps) return error.RemoteFailure;
                    if (dir.openDir(d.io, name, .{ .follow_symlinks = false })) |child| {
                        w.leave();
                        w.dir = child;
                        try w.push(name);
                        continue;
                    } else |err| switch (err) {
                        // What a link gives differs by system, and a file in
                        // the way gives the same.
                        error.NotDir, error.SymLinkLoop => {},
                        else => return refused(err),
                    }
                }
                var target: [max_path]u8 = undefined;
                const len = dir.readLink(d.io, name, &target) catch |err| switch (err) {
                    error.NotLink, error.FileNotFound => {
                        if (is_last) return w.finish(name);
                        return error.NoSuchFile;
                    },
                    else => return refused(err),
                };
                try w.expand(target[0..len]);
            }
            _ = try w.here();
        }

        fn deinit(w: *Walk) void {
            w.leave();
        }

        fn leave(w: *Walk) void {
            if (w.dir) |dir| if (dir.handle != w.d.root.handle) dir.close(w.d.io);
            w.dir = null;
        }

        fn skip(w: *Walk) void {
            while (w.todo_at < max_path) {
                const rest = w.todo[w.todo_at..];
                if (rest[0] == '/') {
                    w.todo_at += 1;
                } else if (rest[0] == '.' and (rest.len == 1 or rest[1] == '/')) {
                    w.todo_at += 1;
                } else break;
            }
        }

        fn next(w: *Walk) ?[]const u8 {
            w.skip();
            if (w.todo_at == max_path) return null;
            const rest = w.todo[w.todo_at..];
            const name = rest[0 .. std.mem.findScalar(u8, rest, '/') orelse rest.len];
            w.todo_at += name.len;
            return name;
        }

        fn atEnd(w: *Walk) bool {
            w.skip();
            return w.todo_at == max_path;
        }

        fn push(w: *Walk, name: []const u8) Error!void {
            if (w.done_len + 1 + name.len > max_path) return error.RemoteFailure;
            if (w.done_len != 0) {
                w.done[w.done_len] = '/';
                w.done_len += 1;
            }
            @memcpy(w.done[w.done_len..][0..name.len], name);
            w.done_len += name.len;
        }

        fn finish(w: *Walk, name: []const u8) Error!void {
            try w.push(name);
            w.name = w.done[w.done_len - name.len .. w.done_len];
        }

        fn up(w: *Walk) Error!void {
            if (w.done_len == 0) {
                // A link that climbs out does not lead to `/`, it leads out.
                return if (w.todo_at <= w.links_to) error.PermissionDenied;
            }
            w.done_len = std.mem.findScalarLast(u8, w.done[0..w.done_len], '/') orelse 0;
            w.leave();
        }

        /// The directory of `done`. A name in it that has become a link or a
        /// file in the meantime is an error.
        fn here(w: *Walk) Error!Dir {
            if (w.dir) |dir| return dir;
            var dir = w.d.root;
            errdefer if (dir.handle != w.d.root.handle) dir.close(w.d.io);
            var it = std.mem.tokenizeScalar(u8, w.done[0..w.done_len], '/');
            while (it.next()) |name| {
                w.steps += 1;
                if (w.steps > max_steps) return error.RemoteFailure;
                const child = dir.openDir(w.d.io, name, .{ .follow_symlinks = false }) catch |err| return refused(err);
                if (dir.handle != w.d.root.handle) dir.close(w.d.io);
                dir = child;
            }
            w.dir = dir;
            return dir;
        }

        /// Puts what a link says before what is still to walk.
        fn expand(w: *Walk, target: []const u8) Error!void {
            w.links += 1;
            if (w.links > max_links) return error.RemoteFailure;
            if (target.len == 0) return error.NoSuchFile;
            if (target[0] == '/') return error.PermissionDenied;
            if (w.todo_at != max_path) {
                // The look for more names has gone over the `/` behind the link.
                w.todo_at -= 1;
                w.todo[w.todo_at] = '/';
            }
            if (target.len > w.todo_at) return error.RemoteFailure;
            w.links_to = @max(w.links_to, w.todo_at);
            w.todo_at -= target.len;
            @memcpy(w.todo[w.todo_at..][0..target.len], target);
        }

        /// How deep the directory is that `name` is in.
        fn depth(w: *const Walk) usize {
            return std.mem.countScalar(u8, w.done[0..w.done_len], '/');
        }

        /// The name to make, remove or move: not the root, not `x/..`.
        fn entry(w: *const Walk) Error![]const u8 {
            return if (std.mem.eql(u8, w.name, ".")) error.PermissionDenied else w.name;
        }
    };

    // ── files ───────────────────────────────────────────────────────────────

    const OpenFile = struct { file: Io.File, append: bool, id: u64 };

    fn open(context: *anyopaque, path: []const u8, flags: wire.OpenFlags, attributes: Attributes) Error!Node {
        const d = self(context);
        const writes = flags.write or flags.append;
        if (writes or flags.create or flags.truncate) _ = try changing(context);
        const reads = flags.read or !writes;
        const only_new = flags.create and flags.exclusive;
        var w: Walk = undefined;
        try w.init(d, path, if (only_new) .keep else .follow);
        defer w.deinit();
        const dir = w.dir.?;
        if (std.mem.eql(u8, w.name, ".")) return error.RemoteFailure;

        const node = d.gpa.create(OpenFile) catch return error.RemoteFailure;
        errdefer d.gpa.destroy(node);
        // Twice around when somebody else makes or removes the file between
        // the two calls; not for ever.
        for (0..8) |_| {
            if (!only_new) {
                if (d.openThere(dir, w.name, reads, writes or flags.truncate)) |file| {
                    errdefer file.close(d.io);
                    if (flags.truncate) file.setLength(d.io, 0) catch |err| return refused(err);
                    const st = file.stat(d.io) catch |err| return refused(err);
                    node.* = .{ .file = file, .append = flags.append, .id = idOf(st) };
                    return @intFromPtr(node);
                } else |err| if (err != error.NoSuchFile or !flags.create) return err;
            }
            // `createFile` follows links, unless the file has to be new.
            const file = dir.createFile(d.io, w.name, .{
                .read = reads,
                .truncate = false,
                .exclusive = true,
                .permissions = if (attributes.permissions) |mode| d.permissions(mode) else .default_file,
            }) catch |err| {
                if (err == error.PathAlreadyExists and !only_new) continue;
                return refused(err);
            };
            errdefer file.close(d.io);
            const st = file.stat(d.io) catch |err| return refused(err);
            node.* = .{ .file = file, .append = flags.append, .id = idOf(st) };
            return @intFromPtr(node);
        }
        return error.RemoteFailure;
    }

    /// Opens a regular file that is there, and nothing else.
    fn openThere(d: *DirectoryFs, dir: Dir, name: []const u8, reads: bool, writes: bool) Error!Io.File {
        // Before the open, which waits when it is a pipe, and after it, for
        // it may be another file by then.
        const before = dir.statFile(d.io, name, .{ .follow_symlinks = false }) catch |err| return refused(err);
        if (before.kind != .file) return error.RemoteFailure;
        const file = dir.openFile(d.io, name, .{
            .mode = if (!writes) .read_only else if (reads) .read_write else .write_only,
            .follow_symlinks = false,
        }) catch |err| return refused(err);
        errdefer file.close(d.io);
        const after = file.stat(d.io) catch |err| return refused(err);
        if (after.kind != .file) return error.RemoteFailure;
        return file;
    }

    /// Files of different mounts may have the same: they wait for each other
    /// then, and nothing is wrong.
    fn idOf(st: Io.File.Stat) u64 {
        return @truncate(@as(u128, @bitCast(@as(i128, st.inode))));
    }

    fn fileId(_: *anyopaque, node: Node) u64 {
        return openFile(node).id;
    }

    fn fileIdAt(context: *anyopaque, path: []const u8, follow: bool) Error!u64 {
        const d = self(context);
        var w: Walk = undefined;
        try w.init(d, path, if (follow) .follow else .keep);
        defer w.deinit();
        return idOf(w.dir.?.statFile(d.io, w.name, .{ .follow_symlinks = false }) catch |err| return refused(err));
    }

    fn openFile(node: Node) *OpenFile {
        return @ptrFromInt(node);
    }

    fn close(context: *anyopaque, node: Node) Error!void {
        const d = self(context);
        const f = openFile(node);
        f.file.close(d.io);
        d.gpa.destroy(f);
    }

    fn read(context: *anyopaque, node: Node, buffer: []u8, offset: u64) Error!usize {
        // Behind this no system has a file, and some take it for negative.
        if (offset > @as(u64, std.math.maxInt(i64)) - buffer.len) return 0;
        return openFile(node).file.readPositionalAll(self(context).io, buffer, offset) catch |err| refused(err);
    }

    fn write(context: *anyopaque, node: Node, data: []const u8, offset: u64) Error!void {
        const d = try changing(context);
        const f = openFile(node);
        const at = if (f.append) f.file.length(d.io) catch |err| return refused(err) else offset;
        if (at > @as(u64, std.math.maxInt(i64)) - data.len) return error.RemoteFailure;
        f.file.writePositionalAll(d.io, data, at) catch |err| return refused(err);
    }

    fn fsync(context: *anyopaque, node: Node) Error!void {
        openFile(node).file.sync(self(context).io) catch |err| return refused(err);
    }

    // ── attributes ──────────────────────────────────────────────────────────

    fn stat(context: *anyopaque, path: []const u8) Error!Attributes {
        return self(context).look(path, .follow);
    }

    fn lstat(context: *anyopaque, path: []const u8) Error!Attributes {
        return self(context).look(path, .keep);
    }

    fn look(d: *DirectoryFs, path: []const u8, last: Last) Error!Attributes {
        var w: Walk = undefined;
        try w.init(d, path, last);
        defer w.deinit();
        return describe(w.dir.?.statFile(d.io, w.name, .{ .follow_symlinks = false }) catch |err| return refused(err));
    }

    fn fstat(context: *anyopaque, node: Node) Error!Attributes {
        return describe(openFile(node).file.stat(self(context).io) catch |err| return refused(err));
    }

    fn describe(st: Io.File.Stat) Attributes {
        const kind: u32 = switch (st.kind) {
            .file => 0o100000,
            .directory => 0o040000,
            .sym_link => 0o120000,
            .block_device => 0o060000,
            .character_device => 0o020000,
            .named_pipe => 0o010000,
            .unix_domain_socket => 0o140000,
            else => 0,
        };
        return .{
            .size = st.size,
            .permissions = kind | @as(u32, @intCast(st.permissions.toMode() & 0o7777)),
            .times = .{ .access = seconds(st.atime orelse st.mtime), .modify = seconds(st.mtime) },
        };
    }

    fn seconds(t: Io.Timestamp) u32 {
        return std.math.lossyCast(u32, t.toSeconds());
    }

    fn permissions(d: *const DirectoryFs, mode: u32) Io.File.Permissions {
        return .fromMode(@intCast(mode & @as(u32, if (d.options.special_bits) 0o7777 else 0o777)));
    }

    fn setstat(context: *anyopaque, path: []const u8, a: Attributes) Error!void {
        return (try changing(context)).change(path, a, .follow);
    }

    fn lsetstat(context: *anyopaque, path: []const u8, a: Attributes) Error!void {
        return (try changing(context)).change(path, a, .keep);
    }

    fn change(d: *DirectoryFs, path: []const u8, a: Attributes, last: Last) Error!void {
        var w: Walk = undefined;
        try w.init(d, path, last);
        defer w.deinit();
        const dir = w.dir.?;
        if (a.owner != null and !d.options.change_owner) return error.PermissionDenied;
        // The served directory is the host's: with its mode gone, no later
        // session could do anything.
        if (w.done_len == 0 and std.mem.eql(u8, w.name, ".") and (a.owner != null or a.permissions != null))
            return error.PermissionDenied;
        if (a.size) |size| {
            const file = try d.openThere(dir, w.name, false, true);
            defer file.close(d.io);
            file.setLength(d.io, size) catch |err| return refused(err);
        }
        // The owner first: changing it takes setuid bits away.
        if (a.owner) |o| try chownAt(dir, w.name, o.uid, o.gid);
        if (a.permissions) |mode|
            dir.setFilePermissions(d.io, w.name, d.permissions(mode), .{ .follow_symlinks = false }) catch |err| return refused(err);
        if (a.times) |t| dir.setTimestamps(d.io, w.name, .{
            .follow_symlinks = false,
            .access_timestamp = .{ .new = timestamp(t.access) },
            .modify_timestamp = .{ .new = timestamp(t.modify) },
        }) catch |err| return refused(err);
    }

    /// Sets the owner of `name` in `dir`, of a link itself and not of what it
    /// leads to (`fchownat` with `AT_SYMLINK_NOFOLLOW`).
    ///
    /// Not `Dir.setFileOwner`: in std 0.17.1 that function of `Io.Threaded` is
    /// `@panic("TODO implement dirSetFileOwner")` and ends the process. A
    /// system other than Linux needs libc linked for this, and without it the
    /// answer is `UnsupportedOperation`.
    fn chownAt(dir: Dir, name: []const u8, uid: u32, gid: u32) Error!void {
        const path = std.posix.toPosixPath(name) catch return error.RemoteFailure;
        if (builtin.os.tag != .linux and !builtin.link_libc) return error.UnsupportedOperation;
        const system = if (builtin.os.tag == .linux) std.os.linux else std.c;
        while (true) {
            const rc = system.fchownat(dir.handle, &path, uid, gid, system.AT.SYMLINK_NOFOLLOW);
            switch (system.errno(rc)) {
                .SUCCESS => return,
                .INTR => continue,
                .ACCES, .PERM, .ROFS => return error.PermissionDenied,
                .NOENT, .NOTDIR => return error.NoSuchFile,
                .OPNOTSUPP => return error.UnsupportedOperation,
                else => return error.RemoteFailure,
            }
        }
    }

    fn fsetstat(context: *anyopaque, node: Node, a: Attributes) Error!void {
        const d = try changing(context);
        const file = openFile(node).file;
        if (a.owner != null and !d.options.change_owner) return error.PermissionDenied;
        if (a.size) |size| file.setLength(d.io, size) catch |err| return refused(err);
        if (a.owner) |o| file.setOwner(d.io, o.uid, o.gid) catch |err| return refused(err);
        if (a.permissions) |mode| file.setPermissions(d.io, d.permissions(mode)) catch |err| return refused(err);
        if (a.times) |t| file.setTimestamps(d.io, .{
            .access_timestamp = .{ .new = timestamp(t.access) },
            .modify_timestamp = .{ .new = timestamp(t.modify) },
        }) catch |err| return refused(err);
    }

    fn timestamp(s: u32) Io.Timestamp {
        return .fromNanoseconds(@as(i96, s) * std.time.ns_per_s);
    }

    // ── directories ─────────────────────────────────────────────────────────

    const Listing = struct { dir: Dir, it: Dir.Iterator };

    fn openDir(context: *anyopaque, path: []const u8) Error!Node {
        const d = self(context);
        var w: Walk = undefined;
        try w.init(d, path, .follow);
        defer w.deinit();
        const listing = d.gpa.create(Listing) catch return error.RemoteFailure;
        errdefer d.gpa.destroy(listing);
        const dir = w.dir.?.openDir(d.io, w.name, .{ .iterate = true, .follow_symlinks = false }) catch |err| return refused(err);
        listing.* = .{ .dir = dir, .it = dir.iterate() };
        return @intFromPtr(listing);
    }

    /// Without `.` and `..`.
    fn nextEntry(context: *anyopaque, node: Node) Error!?wire.Entry {
        const d = self(context);
        const listing: *Listing = @ptrFromInt(node);
        while (listing.it.next(d.io) catch |err| return refused(err)) |found| {
            const st = listing.dir.statFile(d.io, found.name, .{ .follow_symlinks = false }) catch |err| switch (err) {
                // Gone since.
                error.FileNotFound => continue,
                error.Canceled => return error.Canceled,
                else => return .{ .name = found.name },
            };
            return .{ .name = found.name, .attributes = describe(st) };
        }
        return null;
    }

    fn closeDir(context: *anyopaque, node: Node) Error!void {
        const d = self(context);
        const listing: *Listing = @ptrFromInt(node);
        listing.dir.close(d.io);
        d.gpa.destroy(listing);
    }

    fn mkdir(context: *anyopaque, path: []const u8, a: Attributes) Error!void {
        const d = try changing(context);
        var w: Walk = undefined;
        try w.init(d, path, .keep);
        defer w.deinit();
        if (std.mem.eql(u8, w.name, ".")) return error.FileAlreadyExists;
        w.dir.?.createDir(d.io, w.name, if (a.permissions) |mode| d.permissions(mode) else .default_dir) catch |err| return refused(err);
    }

    fn rmdir(context: *anyopaque, path: []const u8) Error!void {
        const d = try changing(context);
        var w: Walk = undefined;
        try w.init(d, path, .keep);
        defer w.deinit();
        w.dir.?.deleteDir(d.io, try w.entry()) catch |err| return refused(err);
    }

    fn remove(context: *anyopaque, path: []const u8) Error!void {
        const d = try changing(context);
        var w: Walk = undefined;
        try w.init(d, path, .keep);
        defer w.deinit();
        w.dir.?.deleteFile(d.io, try w.entry()) catch |err| return refused(err);
    }

    // ── two names ───────────────────────────────────────────────────────────

    fn rename(context: *anyopaque, old: []const u8, new: []const u8) Error!void {
        const d = try changing(context);
        var from: Walk = undefined;
        try from.init(d, old, .keep);
        defer from.deinit();
        var to: Walk = undefined;
        try to.init(d, new, .keep);
        defer to.deinit();
        if (inside(&to, &from)) return error.RemoteFailure;
        _ = try d.linkMayStand(&from, &to);
        from.dir.?.renamePreserve(try from.entry(), to.dir.?, try to.entry(), d.io) catch |err| return refused(err);
    }

    fn posixRename(context: *anyopaque, old: []const u8, new: []const u8) Error!void {
        const d = try changing(context);
        var from: Walk = undefined;
        try from.init(d, old, .keep);
        defer from.deinit();
        var to: Walk = undefined;
        try to.init(d, new, .keep);
        defer to.deinit();
        if (inside(&to, &from)) return error.RemoteFailure;
        _ = try d.linkMayStand(&from, &to);
        from.dir.?.rename(try from.entry(), to.dir.?, try to.entry(), d.io) catch |err| return refused(err);
    }

    /// A directory does not move into itself. The systems say so with a code
    /// that `std.Io` takes for a bug of the program, in Debug with a panic.
    fn inside(a: *const Walk, b: *const Walk) bool {
        const outer = b.done[0..b.done_len];
        const inner = a.done[0..a.done_len];
        return inner.len > outer.len and inner[outer.len] == '/' and std.mem.startsWith(u8, inner, outer);
    }

    fn hardlink(context: *anyopaque, old: []const u8, new: []const u8) Error!void {
        const d = try changing(context);
        var from: Walk = undefined;
        try from.init(d, old, .keep);
        defer from.deinit();
        var to: Walk = undefined;
        try to.init(d, new, .keep);
        defer to.deinit();
        if (try d.linkMayStand(&from, &to) and !d.options.allow_symlinks) return error.PermissionDenied;
        from.dir.?.hardLink(try from.entry(), to.dir.?, try to.entry(), d.io, .{ .follow_symlinks = false }) catch |err| return refused(err);
    }

    /// Whether a link with this text, in a directory `depth` below the served
    /// one, stays inside it for whoever follows it: relative, climbing only in
    /// front and not above the top.
    fn stays(target: []const u8, depth: usize) bool {
        if (target.len != 0 and target[0] == '/') return false;
        var climbs: usize = 0;
        var names: usize = 0;
        var it = std.mem.tokenizeScalar(u8, target, '/');
        while (it.next()) |part| {
            if (std.mem.eql(u8, part, ".")) continue;
            if (!std.mem.eql(u8, part, "..")) {
                names += 1;
            } else if (names == 0) {
                climbs += 1;
            } else return false;
        }
        return climbs <= depth;
    }

    /// Whether `from` is a link; one that would lead out at `to` is refused.
    fn linkMayStand(d: *DirectoryFs, from: *const Walk, to: *const Walk) Error!bool {
        var target: [max_path]u8 = undefined;
        const len = from.dir.?.readLink(d.io, try from.entry(), &target) catch |err| switch (err) {
            error.NotLink, error.FileNotFound => return false,
            else => return refused(err),
        };
        if (!stays(target[0..len], to.depth())) return error.PermissionDenied;
        return true;
    }

    /// The target has to be relative, and may climb only in front and not
    /// above the directory: other programs follow links without a walk like
    /// ours. A directory that is moved up later can still turn a good link
    /// into one that leads out; for us it stays `PermissionDenied`.
    fn symlink(context: *anyopaque, target: []const u8, link: []const u8) Error!void {
        const d = try changing(context);
        if (!d.options.allow_symlinks) return error.PermissionDenied;
        var w: Walk = undefined;
        try w.init(d, link, .keep);
        defer w.deinit();
        const name = try w.entry();
        if (target.len == 0) return error.NoSuchFile;
        if (!stays(target, w.depth())) return error.PermissionDenied;
        w.dir.?.symLink(d.io, target, name, .{}) catch |err| return refused(err);
    }

    fn readlink(context: *anyopaque, path: []const u8) Error![]const u8 {
        const d = self(context);
        var w: Walk = undefined;
        try w.init(d, path, .keep);
        defer w.deinit();
        const n = w.dir.?.readLink(d.io, w.name, &d.text) catch |err| return refused(err);
        // A link of the host's: the text is one of the host's paths.
        if (n != 0 and d.text[0] == '/') return error.PermissionDenied;
        return d.text[0..n];
    }

    /// The last name need not be there, as with OpenSSH.
    fn realpath(context: *anyopaque, path: []const u8) Error![]const u8 {
        const d = self(context);
        var w: Walk = undefined;
        try w.init(d, path, .follow);
        defer w.deinit();
        d.text[0] = '/';
        @memcpy(d.text[1..][0..w.done_len], w.done[0..w.done_len]);
        return d.text[0 .. 1 + w.done_len];
    }

    fn refused(err: anyerror) Error {
        return switch (err) {
            error.Canceled => error.Canceled,
            error.FileNotFound, error.NotDir => error.NoSuchFile,
            error.AccessDenied, error.PermissionDenied, error.ReadOnlyFileSystem => error.PermissionDenied,
            error.PathAlreadyExists => error.FileAlreadyExists,
            error.NoSpaceLeft, error.DiskQuota => error.NoSpaceLeft,
            error.OperationUnsupported => error.UnsupportedOperation,
            else => error.RemoteFailure,
        };
    }
};
