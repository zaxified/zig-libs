// SPDX-License-Identifier: MIT

//! One file in place of another under a running program. The order of the
//! steps is the whole point, so it is written over an interface (`Files`,
//! and in the tests one that refuses what Windows refuses).

const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;

pub const Files = struct {
    io: Io,
    dir: Io.Dir,

    pub fn rename(f: Files, from: []const u8, to: []const u8) !void {
        return f.dir.rename(from, f.dir, to, f.io);
    }
    pub fn delete(f: Files, name: []const u8) !void {
        return f.dir.deleteFile(f.io, name);
    }
    pub fn link(f: Files, from: []const u8, to: []const u8) !void {
        return f.dir.hardLink(from, f.dir, to, f.io, .{});
    }
    pub fn copy(f: Files, from: []const u8, to: []const u8) !void {
        return f.dir.copyFile(from, f.dir, to, f.io, .{});
    }
};

/// `new` becomes `program`, which stays as `previous`.
///
/// POSIX: the program's name never points to nothing (a second name for the
/// old file, then one atomic rename over it). Windows lets nobody delete or
/// replace a running program, but rename it: two renames, and the first is
/// taken back when the second fails. There is no one-step form on Windows: a
/// crash or power loss between the two leaves no file under the program's
/// name, and `previous` has to be renamed back by hand or by a launcher.
pub fn forward(files: anytype, windows: bool, program: []const u8, new: []const u8, previous: []const u8) !void {
    files.delete(previous) catch {};
    if (windows) {
        try files.rename(program, previous);
        files.rename(new, program) catch |e| {
            files.rename(previous, program) catch {};
            return e;
        };
        return;
    }
    files.link(program, previous) catch try files.copy(program, previous);
    files.rename(new, program) catch |e| {
        files.delete(previous) catch {};
        return e;
    };
}

/// `previous` becomes `program` again; on Windows what ran stays as `aside`.
pub fn back(files: anytype, windows: bool, program: []const u8, previous: []const u8, aside: []const u8) !void {
    if (!windows) return files.rename(previous, program);
    files.delete(aside) catch {};
    try files.rename(program, aside);
    files.rename(previous, program) catch |e| {
        files.rename(aside, program) catch {};
        return e;
    };
}

/// A small file, whole or not at all.
pub fn writeWhole(io: Io, dir: Io.Dir, name: []const u8, text: []const u8) !void {
    var f = try dir.createFileAtomic(io, name, .{ .replace = true });
    defer f.deinit(io);
    try f.file.writeStreamingAll(io, text);
    try f.file.sync(io);
    try f.replace(io);
    try syncDir(io, dir);
}

/// Makes renames in `dir` durable. Best effort: not every file system can sync
/// a directory, and Windows offers no handle for it.
pub fn syncDir(io: Io, dir: Io.Dir) Io.Cancelable!void {
    if (builtin.os.tag == .windows) return;
    // `dir` may be a path-only handle, which cannot be synced.
    const d = dir.openDir(io, ".", .{ .iterate = true }) catch |e| return if (e == error.Canceled) error.Canceled;
    defer d.close(io);
    const file: Io.File = .{ .handle = d.handle, .flags = .{ .nonblocking = false } };
    file.sync(io) catch |e| if (e == error.Canceled) return error.Canceled;
}

// ---- tests -----------------------------------------------------------------

const testing = std.testing;

/// Names and what is in them; `running` is what the process has open.
const Fake = struct {
    names: [4]?[]const u8 = @splat(null),
    content: [4]u8 = @splat(0),
    running: u8,
    windows: bool,
    /// The steps left before everything fails (a full disk, a virus scanner).
    left: usize = 99,
    can_link: bool = true,
    /// At some point the program's name had no file.
    gap: bool = false,
    /// Only the n-th step (counted from 1) is refused; the others work.
    only: ?usize = null,
    count: usize = 0,

    fn at(f: *Fake, name: []const u8) ?usize {
        for (f.names, 0..) |n, i| if (n) |x| if (std.mem.eql(u8, x, name)) return i;
        return null;
    }
    fn put(f: *Fake, name: []const u8, c: u8) void {
        const i = f.at(name) orelse for (f.names, 0..) |n, i| {
            if (n == null) break i;
        } else unreachable;
        f.names[i] = name;
        f.content[i] = c;
    }
    fn get(f: *Fake, name: []const u8) ?u8 {
        return f.content[f.at(name) orelse return null];
    }
    fn step(f: *Fake) !void {
        f.count += 1;
        if (f.only == f.count) return error.Refused;
        if (f.left == 0) return error.Refused;
        f.left -= 1;
    }
    fn after(f: *Fake) void {
        if (f.at("app") == null) f.gap = true;
    }
    fn rename(f: *Fake, from: []const u8, to: []const u8) !void {
        try f.step();
        const i = f.at(from) orelse return error.FileNotFound;
        if (f.at(to)) |j| {
            if (f.windows and f.content[j] == f.running) return error.AccessDenied;
            f.names[j] = null;
        }
        f.names[i] = to;
        f.after();
    }
    fn delete(f: *Fake, name: []const u8) !void {
        const i = f.at(name) orelse return error.FileNotFound;
        if (f.windows and f.content[i] == f.running) return error.AccessDenied;
        f.names[i] = null;
        f.after();
    }
    fn link(f: *Fake, from: []const u8, to: []const u8) !void {
        if (!f.can_link) return error.OperationUnsupported;
        return f.copy(from, to);
    }
    fn copy(f: *Fake, from: []const u8, to: []const u8) !void {
        try f.step();
        f.put(to, f.get(from) orelse return error.FileNotFound);
    }
};

test "forward and back, as Linux and as Windows let it" {
    for ([_]bool{ false, true }) |windows| for ([_]bool{ true, false }) |can_link| {
        var f: Fake = .{ .running = '1', .windows = windows, .can_link = can_link };
        f.put("app", '1');
        f.put("app.new", '2');
        f.put("app.old", '0'); // of an update before
        try forward(&f, windows, "app", "app.new", "app.old");
        try testing.expectEqual('2', f.get("app").?);
        try testing.expectEqual('1', f.get("app.old").?);
        try testing.expectEqual(null, f.get("app.new"));
        try testing.expectEqual(windows, f.gap);
        // the new one runs, and goes back
        f.running = '2';
        f.gap = false;
        try back(&f, windows, "app", "app.old", "app.bad");
        try testing.expectEqual('1', f.get("app").?);
        try testing.expectEqual(@as(?u8, if (windows) '2' else null), f.get("app.bad"));
        try testing.expectEqual(windows, f.gap);
    };
}

test "a step that fails leaves the program as it was" {
    for ([_]bool{ false, true }) |windows| for (0..2) |n| {
        var f: Fake = .{ .running = '1', .windows = windows, .left = n };
        f.put("app", '1');
        f.put("app.new", '2');
        if (forward(&f, windows, "app", "app.new", "app.old")) |_| return error.TestUnexpectedResult else |_| {}
        // (with everything refused from then on not even the way back works
        // on Windows; the old file is there under its other name)
        if (windows and n == 1) {
            try testing.expectEqual('1', f.get("app.old").?);
        } else try testing.expectEqual('1', f.get("app").?);
    };
}

test "a refused step is taken back, whatever the others do" {
    // Windows: the second rename (new over program) fails, the first is undone
    {
        var f: Fake = .{ .running = '1', .windows = true, .only = 2 };
        f.put("app", '1');
        f.put("app.new", '2');
        if (forward(&f, true, "app", "app.new", "app.old")) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqual(@as(?u8, '1'), f.get("app"));
        try testing.expectEqual(@as(?u8, '2'), f.get("app.new"));
        try testing.expectEqual(@as(?u8, null), f.get("app.old"));
    }
    // POSIX: the rename fails after the second name was made: that name goes again
    for ([_]bool{ true, false }) |can_link| {
        var f: Fake = .{ .running = '1', .windows = false, .only = 2, .can_link = can_link };
        f.put("app", '1');
        f.put("app.new", '2');
        if (forward(&f, false, "app", "app.new", "app.old")) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqual(@as(?u8, '1'), f.get("app"));
        try testing.expectEqual(@as(?u8, '2'), f.get("app.new"));
        try testing.expectEqual(@as(?u8, null), f.get("app.old"));
    }
    // back on Windows: the second rename fails, the program is put back from `aside`
    {
        var f: Fake = .{ .running = '2', .windows = true, .only = 2 };
        f.put("app", '2');
        f.put("app.old", '1');
        if (back(&f, true, "app", "app.old", "app.bad")) |_| return error.TestUnexpectedResult else |_| {}
        try testing.expectEqual(@as(?u8, '2'), f.get("app"));
        try testing.expectEqual(@as(?u8, '1'), f.get("app.old"));
        try testing.expectEqual(@as(?u8, null), f.get("app.bad"));
    }
}
