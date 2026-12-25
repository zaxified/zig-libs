// SPDX-License-Identifier: MIT

//! `Server.serveParallel`: scripts in which a file system stands still until
//! it is told to go on, and runs by lot against the same requests served one
//! after the other. No test waits for time to pass: a server that does things
//! one by one hangs in the scripts.

const std = @import("std");
const sftp = @import("root.zig");
const parallel = @import("parallel.zig");
const server_test = @import("server_test.zig");
const wire = sftp.wire;
const Server = sftp.Server;
const FileSystem = sftp.FileSystem;
const Io = std.Io;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const Mark = parallel.Mark;

const testing = std.testing;
const gpa = testing.allocator;
const io = testing.io;

/// Lets other tasks run. A target without threads has nothing to let run, and
/// no such call (wasm32-wasi).
pub fn pause() void {
    if (!@import("builtin").single_threaded) std.Thread.yield() catch {};
}

/// One direction of a connection between two tasks.
pub const Tube = struct {
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    data: std.ArrayList(u8) = .empty,
    taken: usize = 0,
    /// The writer waits while so many octets lie here.
    limit: usize = 1 << 20,
    closed: bool = false,
    /// Every write fails.
    broken: bool = false,
    blocked_writers: usize = 0,
    /// Times a reader has found nothing and began to wait.
    waits: usize = 0,
    reader: Reader,
    writer: Writer,

    pub fn init(read_buffer: []u8, write_buffer: []u8) Tube {
        return .{
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = read_buffer, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = drain }, .buffer = write_buffer },
        };
    }

    pub fn deinit(t: *Tube) void {
        t.data.deinit(gpa);
    }

    /// What is in it is still read.
    pub fn close(t: *Tube) void {
        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        t.closed = true;
        t.changed.broadcast(io);
    }

    pub fn waitForBlockedWriter(t: *Tube) void {
        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        while (t.blocked_writers == 0) t.changed.waitUncancelable(io, &t.mutex);
    }

    /// Until a reader has begun to wait for the `n`th time.
    pub fn waitForWait(t: *Tube, n: usize) void {
        t.mutex.lockUncancelable(io);
        defer t.mutex.unlock(io);
        while (t.waits < n) t.changed.waitUncancelable(io, &t.mutex);
    }

    fn stream(r: *Reader, w: *Writer, limit: Io.Limit) Reader.StreamError!usize {
        const t: *Tube = @alignCast(@fieldParentPtr("reader", r));
        t.mutex.lock(io) catch return error.ReadFailed;
        defer t.mutex.unlock(io);
        if (t.taken == t.data.items.len and !t.closed) {
            t.waits += 1;
            t.changed.broadcast(io);
        }
        while (t.taken == t.data.items.len) {
            if (t.closed) return error.EndOfStream;
            t.changed.wait(io, &t.mutex) catch return error.ReadFailed;
        }
        const n = try w.write(limit.sliceConst(t.data.items[t.taken..]));
        t.taken += n;
        if (t.taken == t.data.items.len) {
            t.data.clearRetainingCapacity();
            t.taken = 0;
        }
        t.changed.broadcast(io);
        return n;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const t: *Tube = @alignCast(@fieldParentPtr("writer", w));
        try t.put(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data, 0..) |part, i| for (0..if (i == data.len - 1) splat else 1) |_| {
            try t.put(part);
            n += part.len;
        };
        return n;
    }

    fn put(t: *Tube, bytes: []const u8) Writer.Error!void {
        t.mutex.lock(io) catch return error.WriteFailed;
        defer t.mutex.unlock(io);
        var rest = bytes;
        while (rest.len != 0) {
            if (t.closed or t.broken) return error.WriteFailed;
            const room = t.limit -| (t.data.items.len - t.taken);
            if (room == 0) {
                t.blocked_writers += 1;
                defer t.blocked_writers -= 1;
                t.changed.broadcast(io);
                t.changed.wait(io, &t.mutex) catch return error.WriteFailed;
                continue;
            }
            const n = @min(room, rest.len);
            t.data.appendSlice(gpa, rest[0..n]) catch return error.WriteFailed;
            rest = rest[n..];
            t.changed.broadcast(io);
        }
    }
};

/// Files in memory. It checks what `side_by_side` promises, can be made to
/// stand still, and gives its threads a reason to change places.
pub const MemoryFs = struct {
    mutex: Io.Mutex = .init,
    changed: Io.Condition = .init,
    files: std.ArrayList(*File) = .empty,
    names: [4]?*File = @splat(null),
    nodes: std.ArrayList(Node) = .empty,
    opened: usize = 0,
    closed: usize = 0,
    /// Of `read` and `write`: begun since the beginning.
    begun: usize = 0,
    most_at_once: usize = 0,
    at_once: usize = 0,
    /// Those of this file wait while it says so.
    held_file: ?u8 = null,
    held_writes_only: bool = false,
    held_paths: bool = false,
    waiting: usize = 0,
    in_path: usize = 0,
    broke_promise: bool = false,
    ids: bool = true,
    side_by_side: bool = true,
    lot: ?std.Random.DefaultPrng = null,

    const File = struct { data: std.ArrayList(u8), mode: u32, id: u64 };
    const Node = struct {
        /// null: a directory.
        file: ?*File,
        name: u8 = 0,
        append: bool = false,
        open: bool = true,
        /// Names given out already.
        listed: usize = 0,
        uses: [16]?Use = @splat(null),
    };
    /// What a call does with a file. Said in other words than `Mark` does, so
    /// that a mistake there is not one here too.
    const Use = struct {
        whole: bool = false,
        from: u64 = 0,
        len: u64 = 0,
        changes: bool = false,

        fn clash(a: Use, b: Use) bool {
            if (!a.changes and !b.changes) return false;
            if (a.whole or b.whole) return true;
            if (a.len == 0 or b.len == 0) return false;
            return a.from < @as(u128, b.from) + b.len and b.from < @as(u128, a.from) + a.len;
        }
    };
    /// Of every directory.
    const entries = 150;

    pub fn deinit(m: *MemoryFs) void {
        for (m.files.items) |f| {
            f.data.deinit(gpa);
            gpa.destroy(f);
        }
        m.files.deinit(gpa);
        m.nodes.deinit(gpa);
    }

    pub fn put(m: *MemoryFs, name: u8, data: []const u8) !void {
        const f = try gpa.create(File);
        f.* = .{ .data = .empty, .mode = 0o100644, .id = m.files.items.len + 1 };
        try m.files.append(gpa, f);
        try f.data.appendSlice(gpa, data);
        m.names[name - 'a'] = f;
    }

    pub fn fileSystem(m: *MemoryFs) FileSystem {
        return .{ .context = m, .vtable = if (m.ids) &with_ids else &without_ids, .side_by_side = m.side_by_side };
    }

    const without_ids: FileSystem.VTable = .{
        .open = open,
        .close = close,
        .read = read,
        .write = write,
        .fstat = fstat,
        .fsetstat = fsetstat,
        .fsync = fsync,
        .fstatvfs = fstatvfs,
        .stat = stat,
        .lstat = stat,
        .setstat = setstat,
        .lsetstat = setstat,
        .openDir = openDir,
        .nextEntry = nextEntry,
        .closeDir = closeDir,
        .rename = rename,
        .remove = remove,
        .realpath = realpath,
    };
    const with_ids: FileSystem.VTable = v: {
        var v = without_ids;
        v.fileId = fileId;
        v.fileIdAt = fileIdAt;
        break :v v;
    };

    fn of(context: *anyopaque) *MemoryFs {
        return @ptrCast(@alignCast(context));
    }

    /// Lets go of the lock for a while, or until it may go on.
    fn dawdle(m: *MemoryFs, name: ?u8, writes: bool) FileSystem.Error!void {
        if (name != null and m.held_file == name and (writes or !m.held_writes_only)) {
            m.waiting += 1;
            defer m.waiting -= 1;
            m.changed.broadcast(io);
            while (m.held_file == name) try m.changed.wait(io, &m.mutex);
        }
        if (name == null and m.held_paths and m.in_path != 0) {
            m.waiting += 1;
            defer m.waiting -= 1;
            m.changed.broadcast(io);
            while (m.held_paths) try m.changed.wait(io, &m.mutex);
        }
        const yields = if (m.lot) |*lot| lot.random().uintLessThan(u8, 12) else 0;
        for (0..yields) |_| {
            m.mutex.unlock(io);
            pause();
            m.mutex.lockUncancelable(io);
        }
    }

    pub fn release(m: *MemoryFs) void {
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        m.held_file = null;
        m.held_paths = false;
        m.changed.broadcast(io);
    }

    pub fn waitForWaiting(m: *MemoryFs, n: usize) void {
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        while (m.waiting < n) m.changed.waitUncancelable(io, &m.mutex);
    }

    fn at(m: *MemoryFs, path: []const u8) FileSystem.Error!*?*File {
        if (path.len != 1 or path[0] < 'a' or path[0] >= 'a' + m.names.len) return error.NoSuchFile;
        return &m.names[path[0] - 'a'];
    }

    fn enter(m: *MemoryFs) void {
        m.mutex.lockUncancelable(io);
        if (m.in_path != 0) m.broke_promise = true;
        m.in_path += 1;
    }

    fn leave(m: *MemoryFs) void {
        m.in_path -= 1;
        m.mutex.unlock(io);
    }

    fn begin(m: *MemoryFs, node: usize, use: Use) usize {
        var free: usize = 0;
        const file = m.nodes.items[node].file;
        for (m.nodes.items, 0..) |n, i| for (n.uses) |other| {
            const o = other orelse continue;
            if (if (m.ids and file != null) n.file != file else i != node) continue;
            if (use.clash(o)) m.broke_promise = true;
        };
        const n = &m.nodes.items[node];
        if (!n.open) m.broke_promise = true;
        while (n.uses[free] != null) free += 1;
        n.uses[free] = use;
        m.at_once += 1;
        m.most_at_once = @max(m.most_at_once, m.at_once);
        return free;
    }

    fn end(m: *MemoryFs, node: usize, i: usize) void {
        m.nodes.items[node].uses[i] = null;
        m.at_once -= 1;
    }

    fn open(c: *anyopaque, path: []const u8, flags: wire.OpenFlags, _: wire.Attributes) FileSystem.Error!FileSystem.Node {
        const m = of(c);
        m.enter();
        defer m.leave();
        try m.dawdle(null, false);
        const place = try m.at(path);
        if (place.* == null) {
            if (!flags.create) return error.NoSuchFile;
            m.put(path[0], "") catch return error.RemoteFailure;
        }
        const file = place.*.?;
        if (flags.truncate) file.data.clearRetainingCapacity();
        m.nodes.append(gpa, .{ .file = file, .name = path[0], .append = flags.append }) catch return error.RemoteFailure;
        m.opened += 1;
        return m.nodes.items.len - 1;
    }

    fn fileId(c: *anyopaque, node: FileSystem.Node) u64 {
        const m = of(c);
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        return m.nodes.items[node].file.?.id;
    }

    fn fileIdAt(c: *anyopaque, path: []const u8, _: bool) FileSystem.Error!u64 {
        const m = of(c);
        m.enter();
        defer m.leave();
        try m.dawdle(null, false);
        return ((try m.at(path)).* orelse return error.NoSuchFile).id;
    }

    fn close(c: *anyopaque, node: FileSystem.Node) FileSystem.Error!void {
        const m = of(c);
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        // Nobody uses the handle now, or will.
        const n = &m.nodes.items[node];
        if (!n.open) m.broke_promise = true;
        for (n.uses) |use| if (use != null) {
            m.broke_promise = true;
        };
        n.open = false;
        try m.dawdle(null, false);
        m.closed += 1;
    }

    fn openDir(c: *anyopaque, _: []const u8) FileSystem.Error!FileSystem.Node {
        const m = of(c);
        m.enter();
        defer m.leave();
        try m.dawdle(null, false);
        m.nodes.append(gpa, .{ .file = null }) catch return error.RemoteFailure;
        m.opened += 1;
        return m.nodes.items.len - 1;
    }

    const closeDir = close;

    fn nextEntry(c: *anyopaque, node: FileSystem.Node) FileSystem.Error!?wire.Entry {
        const m = of(c);
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        const i = m.begin(node, .{ .whole = true, .changes = true });
        defer m.end(node, i);
        const listed = m.nodes.items[node].listed;
        if (listed % 40 == 0) try m.dawdle(null, false);
        if (listed == entries) return null;
        m.nodes.items[node].listed = listed + 1;
        const names = "abcdefghijklmnopqrstuvwxyz";
        return .{ .name = names[listed % names.len ..], .long_name = "", .attributes = .{ .size = listed } };
    }

    fn read(c: *anyopaque, node: FileSystem.Node, buffer: []u8, offset: u64) FileSystem.Error!usize {
        const m = of(c);
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        m.begun += 1;
        const i = m.begin(node, .{ .from = offset, .len = buffer.len });
        defer m.end(node, i);
        try m.dawdle(m.nodes.items[node].name, false);
        const data = m.nodes.items[node].file.?.data.items;
        if (offset >= data.len) return 0;
        const from: usize = @intCast(offset);
        const n = @min(buffer.len, data.len - from);
        @memcpy(buffer[0..n], data[from..][0..n]);
        return n;
    }

    fn write(c: *anyopaque, node: FileSystem.Node, data: []const u8, offset: u64) FileSystem.Error!void {
        const m = of(c);
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        m.begun += 1;
        const append = m.nodes.items[node].append;
        const i = m.begin(node, .{ .whole = append, .from = offset, .len = data.len, .changes = true });
        defer m.end(node, i);
        try m.dawdle(m.nodes.items[node].name, true);
        const f = m.nodes.items[node].file.?;
        // Nothing makes no file longer, wherever it is put.
        if (data.len == 0) return;
        if (!append and offset > 1 << 20) return error.NoSpaceLeft;
        const from: usize = if (append) f.data.items.len else @intCast(offset);
        if (from + data.len > f.data.items.len) resize(f, from + data.len) catch return error.NoSpaceLeft;
        @memcpy(f.data.items[from..][0..data.len], data);
    }

    fn resize(f: *File, len: usize) !void {
        const had = f.data.items.len;
        try f.data.resize(gpa, len);
        if (len > had) @memset(f.data.items[had..], 0);
    }

    fn describe(f: *const File) wire.Attributes {
        return .{ .size = f.data.items.len, .permissions = f.mode };
    }

    fn change(f: *File, a: wire.Attributes) FileSystem.Error!void {
        if (a.size) |size| resize(f, @intCast(size)) catch return error.NoSpaceLeft;
        if (a.permissions) |mode| f.mode = mode;
    }

    fn fstat(c: *anyopaque, node: FileSystem.Node) FileSystem.Error!wire.Attributes {
        const m = of(c);
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        const i = m.begin(node, .{ .whole = true });
        defer m.end(node, i);
        try m.dawdle(null, false);
        return describe(m.nodes.items[node].file.?);
    }

    fn fsync(c: *anyopaque, node: FileSystem.Node) FileSystem.Error!void {
        _ = try fstat(c, node);
    }

    fn fstatvfs(c: *anyopaque, node: FileSystem.Node) FileSystem.Error!wire.StatVfs {
        _ = try fstat(c, node);
        return std.mem.zeroes(wire.StatVfs);
    }

    fn fsetstat(c: *anyopaque, node: FileSystem.Node, a: wire.Attributes) FileSystem.Error!void {
        const m = of(c);
        m.mutex.lockUncancelable(io);
        defer m.mutex.unlock(io);
        const i = m.begin(node, .{ .whole = true, .changes = true });
        defer m.end(node, i);
        try m.dawdle(null, false);
        return change(m.nodes.items[node].file.?, a);
    }

    fn stat(c: *anyopaque, path: []const u8) FileSystem.Error!wire.Attributes {
        const m = of(c);
        m.enter();
        defer m.leave();
        try m.dawdle(null, false);
        return describe((try m.at(path)).* orelse return error.NoSuchFile);
    }

    fn setstat(c: *anyopaque, path: []const u8, a: wire.Attributes) FileSystem.Error!void {
        const m = of(c);
        m.enter();
        defer m.leave();
        try m.dawdle(null, false);
        return change((try m.at(path)).* orelse return error.NoSuchFile, a);
    }

    fn rename(c: *anyopaque, old: []const u8, new: []const u8) FileSystem.Error!void {
        const m = of(c);
        m.enter();
        defer m.leave();
        try m.dawdle(null, false);
        const from = try m.at(old);
        const to = try m.at(new);
        if (from.* == null) return error.NoSuchFile;
        if (to.* != null) return error.FileAlreadyExists;
        to.* = from.*;
        from.* = null;
    }

    fn remove(c: *anyopaque, path: []const u8) FileSystem.Error!void {
        const m = of(c);
        m.enter();
        defer m.leave();
        try m.dawdle(null, false);
        const place = try m.at(path);
        if (place.* == null) return error.NoSuchFile;
        place.* = null;
    }

    fn realpath(_: *anyopaque, path: []const u8) FileSystem.Error![]const u8 {
        return path;
    }
};

/// A server in a task of its own, and the test as its client.
const Rig = struct {
    fs: *MemoryFs,
    server: Server,
    up: Tube,
    down: Tube,
    buffers: [2][256]u8,
    task: ?Io.Future(Server.ServeError!void),
    answers: std.AutoHashMapUnmanaged(u32, []u8) = .empty,
    next_id: u32 = 1,

    fn init(r: *Rig, fs: *MemoryFs, server_options: Server.Options, options: sftp.ParallelOptions) !void {
        return r.initOver(fs, fs.fileSystem(), server_options, options);
    }

    fn initOver(r: *Rig, fs: *MemoryFs, system: FileSystem, server_options: Server.Options, options: sftp.ParallelOptions) !void {
        r.* = .{
            .fs = fs,
            .server = try .init(gpa, system, server_options),
            .up = .init(&r.buffers[0], &.{}),
            .down = .init(&r.buffers[1], &.{}),
            .buffers = undefined,
            .task = null,
        };
        errdefer r.server.deinit();
        try wire.writeInit(&r.up.writer, 100, .{});
        r.task = io.concurrent(Server.serveParallel, .{ &r.server, io, &r.up.reader, &r.down.writer, options }) catch return error.SkipZigTest;
        errdefer _ = r.task.?.cancel(io) catch {};
        gpa.free(try r.packet());
    }

    /// Ends the task as a client does that goes away, unless it has ended.
    fn finish(r: *Rig) Server.ServeError!void {
        r.up.close();
        var task = r.task orelse return;
        r.task = null;
        return task.await(io);
    }

    fn deinit(r: *Rig) void {
        if (r.task) |*task| task.cancel(io) catch {};
        r.server.deinit();
        r.up.deinit();
        r.down.deinit();
        var it = r.answers.valueIterator();
        while (it.next()) |a| gpa.free(a.*);
        r.answers.deinit(gpa);
    }

    fn send(r: *Rig, request: wire.Request) !u32 {
        const id = r.next_id;
        r.next_id += 1;
        try wire.writeRequest(&r.up.writer, std.math.maxInt(u32), id, request);
        return id;
    }

    fn packet(r: *Rig) ![]u8 {
        const len = try r.down.reader.takeInt(u32, .big);
        const body = try gpa.alloc(u8, len);
        errdefer gpa.free(body);
        try r.down.reader.readSliceAll(body);
        return body;
    }

    /// Takes in answers until this one is there. The rest is kept.
    fn answer(r: *Rig, id: u32) !wire.Response {
        while (!r.answers.contains(id)) {
            const body = try r.packet();
            const got = try wire.parseResponse(body);
            try testing.expect(!r.answers.contains(got.id) and got.id < r.next_id);
            try r.answers.put(gpa, got.id, body);
        }
        return (try wire.parseResponse(r.answers.get(id).?)).response;
    }

    fn open(r: *Rig, name: []const u8, flags: wire.OpenFlags) !wire.Handle {
        return .from((try r.answer(try r.send(.{ .open = .{ .path = name, .flags = flags, .attributes = .{} } }))).handle);
    }

    fn read(r: *Rig, handle: *const wire.Handle, offset: u64, len: u32) !u32 {
        return r.send(.{ .read = .{ .handle = handle.slice(), .offset = offset, .len = len } });
    }
};

test "a READ that takes long holds up neither other files nor the rest of its own" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    try fs.put('b', "bbbb");
    var r: Rig = undefined;
    try r.init(&fs, .{}, .{});
    defer r.deinit();
    const a = try r.open("a", .{ .read = true });
    const b = try r.open("b", .{ .read = true });
    fs.held_file = 'a';
    // More of them than there are workers.
    var slow: [30]u32 = undefined;
    for (&slow, 0..) |*id, i| id.* = try r.read(&a, i % 10, 1);
    try testing.expectEqualStrings("bb", (try r.answer(try r.read(&b, 2, 9))).data);
    try testing.expectEqual(@as(?u64, 4), (try r.answer(try r.send(.{ .stat = "b" }))).attributes.size);
    // Truncating changes a file; it is known not to be the slow one.
    const c = try r.open("c", .{ .write = true, .create = true, .truncate = true });
    try testing.expectEqual(.ok, (try r.answer(try r.send(.{ .setstat = .{ .path = "b", .attributes = .{ .size = 5 } } }))).status.code);
    try testing.expectEqual(.ok, (try r.answer(try r.send(.{ .write = .{ .handle = c.slice(), .offset = 0, .data = "new" } }))).status.code);
    try testing.expectEqual(.ok, (try r.answer(try r.send(.{ .close = b.slice() }))).status.code);
    // Closing the slow one waits for its READs, and nobody waits for that.
    const closing = try r.send(.{ .close = a.slice() });
    const late = try r.read(&a, 0, 1);
    try testing.expectEqual(.ok, (try r.answer(try r.send(.{ .close = c.slice() }))).status.code);
    try testing.expectEqual(@as(?u64, 3), (try r.answer(try r.send(.{ .stat = "c" }))).attributes.size);
    // Several of the slow file at once, but not all workers.
    fs.waitForWaiting(4);
    for (slow) |id| try testing.expect(!r.answers.contains(id));
    fs.release();
    for (slow, 0..) |id, i| try testing.expectEqual(@as(u8, '0') + @as(u8, @intCast(i % 10)), (try r.answer(id)).data[0]);
    try testing.expectEqual(.ok, (try r.answer(closing)).status.code);
    try testing.expectEqual(.failure, (try r.answer(late)).status.code);
    try r.finish();
    try testing.expectEqual(fs.opened, fs.closed);
    try testing.expect(!fs.broke_promise);
}

test "the client goes away with requests under way: all are served, every file is closed once" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var r: Rig = undefined;
    try r.init(&fs, .{}, .{ .requests = 4 });
    defer r.deinit();
    const a = try r.open("a", .{ .read = true, .write = true });
    fs.held_file = 'a';
    var ids: [4]u32 = undefined;
    ids[0] = try r.read(&a, 0, 4);
    ids[1] = try r.send(.{ .write = .{ .handle = a.slice(), .offset = 2, .data = "xx" } });
    ids[2] = try r.read(&a, 0, 4);
    ids[3] = try r.send(.{ .close = a.slice() });
    fs.waitForWaiting(1);
    r.up.close();
    fs.release();
    try testing.expectEqualStrings("0123", (try r.answer(ids[0])).data);
    try testing.expectEqual(.ok, (try r.answer(ids[1])).status.code);
    try testing.expectEqualStrings("01xx", (try r.answer(ids[2])).data);
    try testing.expectEqual(.ok, (try r.answer(ids[3])).status.code);
    try r.finish();
    try testing.expectEqual(@as(usize, 1), fs.closed);
}

test "a CLOSE waits for requests that touch no octet, or the last one there is" {
    const end = std.math.maxInt(u64);
    for ([_]enum { empty_write, last_write, last_read }{ .empty_write, .last_write, .last_read }) |case| {
        var fs: MemoryFs = .{};
        defer fs.deinit();
        try fs.put('a', "0123456789");
        var r: Rig = undefined;
        try r.init(&fs, .{}, .{});
        defer r.deinit();
        const a = try r.open("a", .{ .read = true, .write = true });
        fs.held_file = 'a';
        const slow = switch (case) {
            .empty_write => try r.send(.{ .write = .{ .handle = a.slice(), .offset = 0, .data = "" } }),
            .last_write => try r.send(.{ .write = .{ .handle = a.slice(), .offset = end, .data = "x" } }),
            .last_read => try r.read(&a, end, 5),
        };
        fs.waitForWaiting(1);
        const closing = try r.send(.{ .close = a.slice() });
        // A second one for the same handle finds nothing, but not before that.
        const again = try r.send(.{ .close = a.slice() });
        for (0..20) |_| _ = try r.answer(try r.send(.limits));
        try testing.expect(!r.answers.contains(closing) and !r.answers.contains(again));
        fs.release();
        _ = try r.answer(slow);
        try testing.expectEqual(.ok, (try r.answer(closing)).status.code);
        try testing.expectEqual(.failure, (try r.answer(again)).status.code);
        try r.finish();
        try testing.expect(!fs.broke_promise);
        try testing.expectEqual(@as(usize, 1), fs.closed);
    }
}

/// A READ that no cancelation reaches, and a path that is asked for ever.
const Deaf = struct {
    inner: FileSystem,
    asking: Io.Event = .unset,
    asked: Io.Event = .unset,

    fn of(c: *anyopaque) *Deaf {
        return @ptrCast(@alignCast(c));
    }
    fn open(c: *anyopaque, path: []const u8, flags: wire.OpenFlags, a: wire.Attributes) FileSystem.Error!FileSystem.Node {
        return of(c).inner.vtable.open.?(of(c).inner.context, path, flags, a);
    }
    fn close(c: *anyopaque, node: FileSystem.Node) FileSystem.Error!void {
        return of(c).inner.vtable.close.?(of(c).inner.context, node);
    }
    fn fileId(c: *anyopaque, node: FileSystem.Node) u64 {
        return of(c).inner.vtable.fileId.?(of(c).inner.context, node);
    }
    fn fileIdAt(c: *anyopaque, _: []const u8, _: bool) FileSystem.Error!u64 {
        const d = of(c);
        d.asking.set(io);
        defer d.asked.set(io);
        var never: Io.Event = .unset;
        try never.wait(io);
        return 0;
    }
    fn setstat(_: *anyopaque, _: []const u8, _: wire.Attributes) FileSystem.Error!void {}
    fn read(c: *anyopaque, _: FileSystem.Node, _: []u8, _: u64) FileSystem.Error!usize {
        of(c).asked.waitUncancelable(io);
        // Time for the other one to go on, if it does.
        for (0..2000) |_| pause();
        return error.Canceled;
    }
    const vtable: FileSystem.VTable = .{ .open = open, .close = close, .fileId = fileId, .fileIdAt = fileIdAt, .setstat = setstat, .read = read };
};

test "canceled while the file system is asked where a path leads: nothing more is begun" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var deaf: Deaf = .{ .inner = fs.fileSystem() };
    var r: Rig = undefined;
    try r.initOver(&fs, .{ .context = &deaf, .vtable = &Deaf.vtable, .side_by_side = true }, .{}, .{ .workers = 2 });
    defer r.deinit();
    const a = try r.open("a", .{ .read = true });
    _ = try r.read(&a, 0, 1);
    _ = try r.send(.{ .setstat = .{ .path = "b", .attributes = .{} } });
    deaf.asking.waitUncancelable(io);
    const late = try r.send(.limits);
    r.up.close();
    try testing.expectError(error.Canceled, r.task.?.cancel(io));
    r.task = null;
    r.down.close();
    while (r.packet()) |body| {
        defer gpa.free(body);
        try testing.expect((try wire.parseResponse(body)).id != late);
    } else |err| try testing.expectEqual(error.EndOfStream, err);
}

test "with the table of handles full an OPEN waits for the CLOSE before it" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    try fs.put('b', "0123456789");
    var r: Rig = undefined;
    try r.init(&fs, .{ .max_handles = 2 }, .{});
    defer r.deinit();
    const a = try r.open("a", .{ .read = true });
    const b = try r.open("b", .{ .read = true });
    try testing.expectEqualStrings("Too many open files", (try r.answer(try r.send(.{ .open = .{ .path = "b", .flags = .{ .read = true }, .attributes = .{} } }))).status.message);
    fs.held_file = 'a';
    _ = try r.read(&a, 0, 1);
    _ = try r.send(.{ .close = a.slice() });
    const again = try r.send(.{ .open = .{ .path = "b", .flags = .{ .read = true }, .attributes = .{} } });
    try testing.expectEqualStrings("0", (try r.answer(try r.read(&b, 0, 1))).data);
    fs.waitForWaiting(1);
    fs.release();
    try testing.expect(try r.answer(again) == .handle);
}

test "a client that never takes an answer: what is held for it is bounded, and cancel leaves nothing" {
    for ([_]u8{ 1, 3, 8 }) |workers| {
        var fs: MemoryFs = .{};
        defer fs.deinit();
        try fs.put('a', &@as([64]u8, @splat('a')));
        var r: Rig = undefined;
        try r.init(&fs, .{}, .{ .workers = workers, .requests = 10 });
        defer r.deinit();
        const a = try r.open("a", .{ .read = true });
        r.down.limit = 100;
        r.up.limit = 300;
        // As much as goes in.
        var sent: usize = 0;
        while (sent < 1000) : (sent += 1) {
            if (r.up.limit - r.up.data.items.len < 60) break;
            _ = try r.read(&a, 0, 64);
        }
        r.down.waitForBlockedWriter();
        const ended = r.task.?.cancel(io);
        r.task = null;
        // Whichever of the tasks says so first.
        if (ended) |_| return error.TestExpectedError else |err| switch (err) {
            error.ReadFailed, error.WriteFailed, error.Canceled => {},
            else => return err,
        }
        try testing.expect(fs.begun <= 2 + @as(usize, workers));
        try testing.expectEqual(@as(usize, 0), fs.at_once);
        try testing.expectEqual(@as(usize, 0), fs.closed);
        try testing.expectError(error.SessionBroken, r.server.serveParallel(io, &r.up.reader, &r.down.writer, .{}));
    }
}

test "cancel while the file system hangs, and at any other moment" {
    for (0..40) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var fs: MemoryFs = .{ .lot = .init(seed) };
        defer fs.deinit();
        try fs.put('a', "0123456789");
        try fs.put('b', "0123456789");
        {
            var r: Rig = undefined;
            try r.init(&fs, .{}, .{ .workers = random.intRangeAtMost(u8, 1, 6) });
            defer r.deinit();
            const a = try r.open("a", .{ .read = true });
            const b = try r.open("b", .{ .read = true, .write = true });
            if (seed % 2 == 0) fs.held_file = 'a';
            for (0..random.uintLessThan(usize, 40)) |_| _ = switch (random.uintLessThan(u8, 4)) {
                0 => try r.read(&a, 3, 3),
                1 => try r.read(&b, 3, 3),
                2 => try r.send(.{ .write = .{ .handle = b.slice(), .offset = 2, .data = "xx" } }),
                else => try r.send(.{ .close = if (random.boolean()) a.slice() else b.slice() }),
            };
        }
        try testing.expectEqual(@as(usize, 2), fs.opened);
        try testing.expectEqual(@as(usize, 2), fs.closed);
        try testing.expectEqual(@as(usize, 0), fs.at_once);
    }
}

test "a packet that is none ends the session, after what came before it" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var r: Rig = undefined;
    try r.init(&fs, .{}, .{});
    defer r.deinit();
    const a = try r.open("a", .{ .read = true });
    fs.held_file = 'a';
    const id = try r.read(&a, 0, 3);
    fs.waitForWaiting(1);
    try r.up.writer.writeAll(&.{ 0, 0, 0, 1, 200 });
    fs.release();
    try testing.expectEqualStrings("012", (try r.answer(id)).data);
    try testing.expectError(error.MalformedPacket, r.finish());
    r.down.close();
    try testing.expectError(error.EndOfStream, r.packet());
}

test "a writer that fails ends the session" {
    var fs: MemoryFs = .{};
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var r: Rig = undefined;
    try r.init(&fs, .{}, .{});
    defer r.deinit();
    const a = try r.open("a", .{ .read = true });
    r.down.broken = true;
    for (0..20) |_| _ = try r.read(&a, 0, 3);
    try testing.expectError(error.WriteFailed, r.finish());
}

test "one after the other: a file system that asks for it, and no task to be had" {
    var fs: MemoryFs = .{ .side_by_side = false };
    defer fs.deinit();
    try fs.put('a', "0123456789");
    var threaded: Io.Threaded = .init(gpa, .{ .concurrent_limit = .nothing });
    defer threaded.deinit();
    for ([_]bool{ false, true }) |side_by_side| {
        fs.side_by_side = side_by_side;
        var in: Writer.Allocating = .init(gpa);
        defer in.deinit();
        try wire.writeInit(&in.writer, 100, .{});
        for (0..5) |i| try wire.writeRequest(&in.writer, std.math.maxInt(u32), @intCast(i), .{ .stat = if (i == 3) "b" else "a" });
        var buf: [40]u8 = undefined;
        var source: Reader = .fixed(in.written());
        var limited = source.limited(.unlimited, &buf);
        var out: Writer.Allocating = .init(gpa);
        defer out.deinit();
        var server: Server = try .init(gpa, fs.fileSystem(), .{});
        defer server.deinit();
        try server.serveParallel(threaded.io(), &limited.interface, &out.writer, .{});
        var bytes: []const u8 = out.written();
        for (0..6) |i| {
            const len = std.mem.readInt(u32, bytes[0..4], .big);
            if (i != 0) {
                const got = try wire.parseResponse(bytes[4..][0..len]);
                try testing.expectEqual(i - 1, got.id);
                try testing.expectEqual(i == 4, got.response == .status);
            }
            bytes = bytes[4 + len ..];
        }
        try testing.expectEqual(@as(usize, 0), bytes.len);
    }
}

test "which requests wait for which" {
    const file: Server.Slot = .{ .key = 7, .what = .{ .file = .{ .node = 0, .reads = true, .writes = true, .appends = false } } };
    var only_read = file;
    only_read.what.file.writes = false;
    var appends = file;
    appends.what.file.appends = true;
    var other = file;
    other.key = 8;
    const listing: Server.Slot = .{ .what = .{ .dir = .{ .node = 0 } } };
    const h = "handle";
    const close: Mark = .of(.{ .close = h }, &file, 0);
    const Case = struct { Mark, Mark, bool };
    const read = struct {
        fn f(slot: *const Server.Slot, from: u64, len: u32) Mark {
            return .of(.{ .read = .{ .handle = h, .offset = from, .len = len } }, slot, 0);
        }
    }.f;
    const write = struct {
        fn f(slot: *const Server.Slot, from: u64, data: []const u8) Mark {
            return .of(.{ .write = .{ .handle = h, .offset = from, .data = data } }, slot, 1);
        }
    }.f;
    const stat: Mark = .of(.{ .stat = "p" }, null, 0);
    const setstat: Mark = .of(.{ .setstat = .{ .path = "p", .attributes = .{} } }, null, 0);
    const plain_open: Mark = .of(.{ .open = .{ .path = "p", .flags = .{ .read = true }, .attributes = .{} } }, null, 0);
    const truncating: Mark = .of(.{ .open = .{ .path = "p", .flags = .{ .write = true, .truncate = true }, .attributes = .{} } }, null, 0);
    const leading = struct {
        fn f(m: Mark, to: @FieldType(Mark, "leads_to")) Mark {
            var n = m;
            n.leads_to = to;
            return n;
        }
    }.f;
    var nameless = file;
    nameless.key = null;
    const end = std.math.maxInt(u64);
    // earlier, later, whether the later one waits
    for ([_]Case{
        .{ read(&file, 0, 10), read(&file, 5, 10), false },
        .{ write(&file, 0, "0123456789"), read(&file, 9, 1), true },
        .{ write(&file, 0, "0123456789"), read(&file, 10, 1), false },
        .{ read(&file, 10, 5), write(&file, 5, "01234"), false },
        .{ read(&file, 10, 5), write(&file, 5, "012345"), true },
        .{ read(&file, end - 1, 9), write(&file, end - 1, "0"), true },
        .{ write(&file, end, "0"), write(&file, end, "0"), true },
        .{ write(&file, 0, "0123456789"), write(&file, 10, "0"), false },
        // A WRITE further back makes a hole, which would be the end of the
        // file for a READ that came too early or too late.
        .{ write(&file, 20, "0"), read(&file, 10, 5), true },
        .{ read(&file, 10, 5), write(&file, 20, "0"), true },
        // What is about the whole file is about it also for nothing, and at
        // the last offset there is.
        .{ write(&file, 0, ""), close, true },
        .{ write(&file, end, "0"), close, true },
        .{ write(&file, end, ""), close, true },
        .{ read(&file, end, 5), close, true },
        .{ read(&file, 0, 0), close, true },
        .{ read(&file, end, 0), .of(.{ .close = h }, &only_read, 0), true },
        .{ close, read(&file, end, 5), true },
        .{ read(&file, end, 5), .of(.{ .fsetstat = .{ .handle = h, .attributes = .{} } }, &file, 0), true },
        .{ write(&file, 0, ""), .of(.{ .fsetstat = .{ .handle = h, .attributes = .{} } }, &file, 0), true },
        .{ .of(.{ .fsetstat = .{ .handle = h, .attributes = .{} } }, &file, 0), read(&file, end, 5), true },
        .{ read(&file, end, 5), write(&appends, 0, "0"), true },
        .{ write(&appends, 0, ""), write(&file, 0, ""), true },
        .{ write(&file, end, "0"), .of(.{ .fstat = h }, &file, 0), true },
        .{ .of(.{ .readdir = h }, &listing, 2), .of(.{ .readdir = h }, &listing, 2), true },
        .{ .of(.{ .readdir = h }, &listing, 2), .of(.{ .close = h }, &listing, 2), true },
        .{ write(&file, 0, "0"), read(&other, 0, 9), false },
        .{ write(&appends, 0, "0"), read(&file, 50, 9), true },
        .{ write(&file, 0, "0"), .of(.{ .fstat = h }, &file, 0), true },
        .{ .of(.{ .fsetstat = .{ .handle = h, .attributes = .{} } }, &file, 0), read(&file, 7, 7), true },
        .{ .of(.{ .fsync = h }, &file, 0), read(&file, 7, 7), false },
        .{ write(&file, 3, "0"), .of(.{ .fsync = h }, &file, 0), true },
        .{ read(&file, 3, 1), .of(.{ .close = h }, &file, 0), true },
        .{ .of(.{ .close = h }, &only_read, 0), plain_open, false },
        .{ .of(.{ .close = h }, &file, 0), .of(.{ .rename = .{ .old = "p", .new = "q" } }, null, 0), true },
        .{ stat, stat, true },
        .{ .of(.{ .mkdir = .{ .path = "p", .attributes = .{} } }, null, 0), .of(.{ .remove = "q" }, null, 0), true },
        // A path may be any file.
        .{ write(&file, 0, "0"), stat, true },
        .{ read(&file, 0, 1), stat, false },
        .{ write(&file, 0, "0"), plain_open, false },
        .{ write(&file, 0, "0"), truncating, true },
        .{ read(&file, 0, 1), truncating, true },
        .{ read(&file, 0, 1), leading(truncating, .{ .id = 7 }), true },
        .{ read(&file, 0, 1), leading(truncating, .{ .id = 8 }), false },
        .{ read(&file, 0, 1), leading(truncating, .none), false },
        .{ leading(setstat, .{ .id = 8 }), read(&other, 0, 1), true },
        .{ leading(setstat, .{ .id = 7 }), read(&other, 0, 1), false },
        .{ write(&file, 0, "0"), leading(stat, .{ .id = 7 }), true },
        .{ write(&file, 0, "0"), leading(stat, .{ .id = 8 }), false },
        // Only a handle is known: any path may lead to its file.
        .{ .of(.{ .fsync = h }, &nameless, 3), leading(truncating, .{ .id = 8 }), true },
        .{ truncating, read(&other, 0, 1), true },
        .{ setstat, .of(.{ .fstat = h }, &file, 0), true },
        .{ stat, write(&file, 0, "0"), true },
        .{ stat, read(&file, 0, 1), false },
        .{ leading(stat, .{ .id = 8 }), write(&file, 0, "0"), false },
        .{ .of(.{ .readdir = h }, null, 0), stat, false },
        .{ .of(.limits, null, 0), .of(.limits, null, 0), false },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        try testing.expectEqual(case[2], case[1].mustWait(case[0]));
    }
    // Without the number of the file, by handle.
    const w: Mark = .of(.{ .write = .{ .handle = h, .offset = 0, .data = "0" } }, &nameless, 3);
    try testing.expect(Mark.of(.{ .fstat = h }, &nameless, 3).mustWait(w));
    try testing.expect(!Mark.of(.{ .fstat = h }, &nameless, 4).mustWait(w));
}

/// The same requests to a server that serves them one after the other, as
/// they are made, and to one that serves them side by side.
fn againstTheSerialOne(seed: u64) !void {
    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    var plain: MemoryFs = .{};
    defer plain.deinit();
    var fs: MemoryFs = .{ .lot = .init(seed) };
    defer fs.deinit();
    for ([_]*MemoryFs{ &plain, &fs }) |m| for ("abc") |name| {
        try m.put(name, &@as([200]u8, @splat(name)));
    };
    // The table does not get full: then an OPEN may find a place that a CLOSE
    // after it has made free, and get a yes where the other server says no.
    const options: Server.Options = .{ .max_read = 100, .max_handles = 400 };
    var serial: Server = try .init(gpa, plain.fileSystem(), options);
    defer serial.deinit();
    var expected: std.AutoHashMapUnmanaged(u32, []u8) = .empty;
    defer {
        var it = expected.valueIterator();
        while (it.next()) |e| gpa.free(e.*);
        expected.deinit(gpa);
    }
    var in: Writer.Allocating = .init(gpa);
    defer in.deinit();
    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    try wire.writeInit(&in.writer, 100, .{});
    var bytes: []const u8 = in.written();
    try testing.expect(try serial.feed(&bytes, &out.writer));

    var r: Rig = undefined;
    try r.init(&fs, options, .{
        .workers = random.intRangeAtMost(u8, 1, 8),
        .requests = random.intRangeAtMost(u16, 1, 60),
        .held = if (random.boolean()) 100 else 1 << 20,
    });
    defer r.deinit();
    // The handle of the one, and of the other once it is needed: until then
    // the OPEN may be under way, with others behind it.
    const Pair = struct { a: wire.Handle, id: u32, b: ?wire.Handle = null };
    var handles: std.ArrayList(Pair) = .empty;
    defer handles.deinit(gpa);
    const names = [_][]const u8{ "a", "b", "c", "d" };
    var fill: [60]u8 = undefined;
    for (0..300) |step| {
        var none: Pair = .{ .a = try .from("none"), .id = 0, .b = try .from("none") };
        const pair: *Pair = if (handles.items.len == 0) &none else &handles.items[
            // The last ones are open more often.
            handles.items.len - 1 - @min(random.uintLessThan(usize, handles.items.len), random.uintLessThan(usize, 7))
        ];
        @memset(&fill, @truncate(step));
        const len = if (random.uintLessThan(u8, 6) == 0) 0 else random.intRangeAtMost(u8, 1, fill.len);
        // Within the file, further back, and both ends of what an offset can be.
        const at = switch (random.uintLessThan(u8, 10)) {
            0, 1 => 0,
            2 => std.math.maxInt(u64) - random.uintLessThan(u64, 3),
            3, 4 => random.uintAtMost(u64, 500),
            else => random.uintAtMost(u64, 200 - len),
        };
        const name = names[random.uintLessThan(usize, 4)];
        const pick = random.uintLessThan(u8, 26);
        const by_handle = switch (pick) {
            0...12, 17...19, 21, 22 => true,
            else => false,
        };
        if (by_handle and pair.b == null) {
            const got = try r.answer(pair.id);
            if (got != .handle) return error.TestExpectedHandle;
            pair.b = try .from(got.handle);
        }
        const both = if (by_handle) [_][]const u8{ pair.a.slice(), pair.b.?.slice() } else [_][]const u8{ "", "" };
        const flags: wire.OpenFlags = .{ .read = true, .write = random.boolean(), .create = random.boolean(), .append = random.uintLessThan(u8, 5) == 0, .truncate = random.uintLessThan(u8, 5) == 0 };
        const mode = random.uintLessThan(u32, 0o1000);
        const new = names[random.uintLessThan(usize, 4)];
        const size: ?u64 = if (random.boolean()) random.uintAtMost(u64, 400) else null;
        var requests: [2]wire.Request = undefined;
        for (&requests, both) |*q, handle| q.* = switch (pick) {
            0...5 => .{ .read = .{ .handle = handle, .offset = at, .len = len } },
            6...10 => .{ .write = .{ .handle = handle, .offset = at, .data = fill[0..len] } },
            11 => .{ .fstat = handle },
            12 => .{ .fsetstat = .{ .handle = handle, .attributes = .{ .size = size, .permissions = mode } } },
            13 => .{ .stat = name },
            14 => .{ .setstat = .{ .path = name, .attributes = .{ .size = size, .permissions = mode } } },
            15 => .{ .rename = .{ .old = name, .new = new } },
            16 => .{ .remove = name },
            17 => .{ .close = handle },
            18 => .{ .fsync = handle },
            19 => .{ .fstatvfs = handle },
            20 => .{ .opendir = name },
            21, 22 => .{ .readdir = handle },
            23 => .{ .lstat = name },
            24 => .{ .lsetstat = .{ .path = name, .attributes = .{ .size = size, .permissions = mode } } },
            else => .{ .open = .{ .path = name, .flags = flags, .attributes = .{} } },
        };
        const id = try r.send(requests[1]);
        in.clearRetainingCapacity();
        out.clearRetainingCapacity();
        try wire.writeRequest(&in.writer, std.math.maxInt(u32), id, requests[0]);
        bytes = in.written();
        try testing.expect(try serial.feed(&bytes, &out.writer));
        const body = try gpa.dupe(u8, out.written()[4..]);
        try expected.put(gpa, id, body);
        const want = (try wire.parseResponse(body)).response;
        if (want == .handle) try handles.append(gpa, .{ .a = try .from(want.handle), .id = id });
    }
    r.up.close();
    var it = expected.iterator();
    while (it.next()) |e| {
        _ = try r.answer(e.key_ptr.*);
        const got = r.answers.get(e.key_ptr.*).?;
        errdefer std.debug.print("request {d}\n", .{e.key_ptr.*});
        if ((try wire.parseResponse(e.value_ptr.*)).response != .handle)
            try testing.expectEqualSlices(u8, e.value_ptr.*, got)
        else
            try testing.expect((try wire.parseResponse(got)).response == .handle);
    }
    try r.finish();
    for (plain.names, fs.names) |a, b| {
        try testing.expectEqual(a == null, b == null);
        if (a) |f| try testing.expectEqualSlices(u8, f.data.items, b.?.data.items);
    }
    try testing.expect(!fs.broke_promise);
    try testing.expectEqual(plain.opened, fs.opened);
    try testing.expectEqual(plain.closed, fs.closed);
}

test "by lot: the answers are those of a server that serves one after the other" {
    for (0..150) |seed| {
        errdefer std.debug.print("seed {d}\n", .{seed});
        try againstTheSerialOne(seed);
    }
}

/// Says no to the allocation number so and so, whoever asks.
const Scarce = struct {
    mutex: Io.Mutex = .init,
    left: usize,

    fn allocator(s: *Scarce) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = std.mem.Allocator.noResize, .remap = std.mem.Allocator.noRemap, .free = free } };
    }

    fn alloc(c: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *Scarce = @ptrCast(@alignCast(c));
        {
            s.mutex.lockUncancelable(io);
            defer s.mutex.unlock(io);
            if (s.left == 0) return null;
            s.left -= 1;
        }
        return gpa.rawAlloc(len, alignment, ra);
    }

    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        gpa.rawFree(memory, alignment, ra);
    }
};

test "memory that runs out ends the session and leaves nothing" {
    var ended: usize = 0;
    for (0..60) |left| {
        var fs: MemoryFs = .{};
        defer fs.deinit();
        try fs.put('a', "0123456789");
        var scarce: Scarce = .{ .left = left };
        var server: Server = Server.init(scarce.allocator(), fs.fileSystem(), .{}) catch continue;
        var in: Writer.Allocating = .init(gpa);
        defer in.deinit();
        try wire.writeInit(&in.writer, 100, .{});
        for (0..20) |i| try wire.writeRequest(&in.writer, std.math.maxInt(u32), @intCast(i), .{ .stat = "a" });
        var buf: [40]u8 = undefined;
        var source: Reader = .fixed(in.written());
        var limited = source.limited(.unlimited, &buf);
        var out: Writer.Allocating = .init(gpa);
        defer out.deinit();
        server.serveParallel(io, &limited.interface, &out.writer, .{}) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            ended += 1;
        };
        server.deinit();
    }
    try testing.expect(ended != 0);
}

test "over a directory: our client, files both ways" {
    if (server_test.no_directory_fs) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var fs: sftp.DirectoryFs = try .init(gpa, io, tmp.dir, .{});
    var server: Server = try .init(gpa, fs.fileSystem(), .{});
    defer server.deinit();
    var buffers: [4][4096]u8 = undefined;
    var up: Tube = .init(&buffers[0], &buffers[1]);
    defer up.deinit();
    var down: Tube = .init(&buffers[2], &buffers[3]);
    defer down.deinit();
    var task = io.concurrent(Server.serveParallel, .{ &server, io, &up.reader, &down.writer, sftp.ParallelOptions{} }) catch return error.SkipZigTest;
    errdefer task.cancel(io) catch {};
    {
        errdefer up.close();
        var client: sftp.Client = try .init(gpa, &down.reader, &up.writer, .{});
        defer client.deinit();
        const data = try gpa.alloc(u8, 1_000_003);
        defer gpa.free(data);
        var prng: std.Random.DefaultPrng = .init(1);
        prng.random().bytes(data);
        for ([_]u32{ 1000, 32768, 200_000 }) |chunk| {
            var source: Reader = .fixed(data);
            _ = try client.uploadFile("one", &source, .{}, .{ .chunk = chunk });
            try testing.expectEqual(@as(?u64, data.len), (try client.stat("one")).size);
            var got: Writer.Allocating = .init(gpa);
            defer got.deinit();
            _ = try client.downloadFile("one", &got.writer, .{ .chunk = chunk });
            try testing.expectEqualSlices(u8, data, got.written());
        }
        // A CLOSE right behind WRITEs of nothing: the file is still there for them.
        for (0..300) |_| {
            const f = try client.open("two", .{ .write = true, .create = true }, .{});
            for (0..7) |_| {
                const id = try client.session.request(client.writer, .{ .write = .{ .handle = f.handle.slice(), .offset = 0, .data = "" } }, 0);
                client.session.abandon(id);
            }
            try client.close(f);
        }
        // Two handles of one file: `fileId` keeps their order.
        const w = try client.open("one", .{ .write = true, .append = true }, .{});
        const rd = try client.open("one", .{ .read = true }, .{});
        try testing.expectEqual(server.handles[0].key.?, server.handles[1].key.?);
        try client.close(w);
        try client.close(rd);
        up.close();
    }
    try task.await(io);
}
