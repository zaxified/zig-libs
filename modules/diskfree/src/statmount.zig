// SPDX-License-Identifier: MIT
//! "Which mount is this path on?" asked of the kernel: `statx(2)`
//! (`STATX_MNT_ID_UNIQUE`) then `statmount(2)` (Linux 6.8 and later), with
//! `/proc/self/mountinfo` as the fallback. Layouts and constants from the UAPI
//! header `linux/mount.h` and `statmount(2)`.
//!
//! The answer is a `mountinfo.MountinfoEntry`, field for field what the path's
//! row in `/proc/self/mountinfo` says. It costs a few microseconds however
//! many mounts there are, where reading the table grows with their number
//! (see SPEC.md). There is no listing through `listmount(2)`: reading the file
//! is faster for a whole table.
//!
//! Unlike `lookup.containing`, which is lexical, `mountOf` follows symlinks
//! and needs the path to exist.

const std = @import("std");
const linux = std.os.linux;
const mountinfo = @import("mountinfo.zig");
const lookup = @import("lookup.zig");

/// `struct mnt_id_req`, the first published size (24 bytes), which every
/// kernel with `statmount` accepts.
const MntIdReq = extern struct {
    size: u32 = @sizeOf(MntIdReq),
    spare: u32 = 0,
    mnt_id: u64,
    param: u64,
};

/// The fixed part of `struct statmount`; strings follow it, at the offsets the
/// `u32` string fields give.
const Statmount = extern struct {
    size: u32,
    mnt_opts: u32,
    mask: u64,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_magic: u64,
    sb_flags: u32,
    fs_type: u32,
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_attr: u64,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
    propagate_from: u64,
    mnt_root: u32,
    mnt_point: u32,
    mnt_ns_id: u64,
    fs_subtype: u32,
    sb_source: u32,
    opt_num: u32,
    opt_array: u32,
    opt_sec_num: u32,
    opt_sec_array: u32,
    supported_mask: u64,
    mnt_uidmap_num: u32,
    mnt_uidmap: u32,
    mnt_gidmap_num: u32,
    mnt_gidmap: u32,
    spare2: [43]u64,
};

comptime {
    std.debug.assert(@sizeOf(Statmount) == 512);
    std.debug.assert(@offsetOf(Statmount, "mnt_attr") == 64);
    std.debug.assert(@offsetOf(Statmount, "supported_mask") == 144);
}

const want = struct {
    const sb_basic: u64 = 0x1;
    const mnt_basic: u64 = 0x2;
    const propagate_from: u64 = 0x4;
    const mnt_root: u64 = 0x8;
    const mnt_point: u64 = 0x10;
    const fs_type: u64 = 0x20;
    const mnt_opts: u64 = 0x80;
    const fs_subtype: u64 = 0x100;
    const sb_source: u64 = 0x200;
    const opt_sec_array: u64 = 0x800;
    const supported_mask: u64 = 0x1000;

    /// What a row needs; a kernel that cannot say all of it is not used.
    const needed = sb_basic | mnt_basic | propagate_from | mnt_root | mnt_point |
        fs_type | mnt_opts | fs_subtype | sb_source | opt_sec_array;
    const all = needed | supported_mask;
};

/// How often a mount that vanishes between two calls is asked about again.
const attempts = 3;

/// The largest `statmount` buffer tried (the mountinfo read limit).
const max_buffer = mountinfo.mountinfo_read_limit;

/// The mount `path` is on, or `null` when neither source can say (no
/// `/proc`, or the mount went away each time it was asked). The caller frees
/// the entry with `entry.free(gpa)`. `path` may be relative.
///
/// Errors: `error.FileNotFound`, `error.NotDir`, `error.AccessDenied`,
/// `error.SymLinkLoop`, `error.NameTooLong` and `error.InvalidPath` are about
/// the path, and are the same whichever source answers;
/// `error.TableTruncated` means the fallback read hit its limit before the row.
pub fn mountOf(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !?mountinfo.MountinfoEntry {
    return fromKernel(gpa, path) catch |err| switch (err) {
        error.UseTable => fromTable(gpa, io, path),
        else => |e| e,
    };
}

const Stat = union(enum) {
    id: u64,
    /// The kernel has no such id (too old, or `statx` is filtered out).
    unsupported,
};

fn statId(path: []const u8, unique: bool) !Stat {
    if (std.mem.findScalar(u8, path, 0) != null) return error.InvalidPath;
    const path_z = std.posix.toPosixPath(path) catch return error.NameTooLong;
    var sx: linux.Statx = undefined;
    const mask: linux.STATX = if (unique) .{ .MNT_ID_UNIQUE = true } else .{ .MNT_ID = true };
    const rc = linux.statx(linux.AT.FDCWD, &path_z, linux.AT.NO_AUTOMOUNT, mask, &sx);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOSYS, .PERM, .INVAL => return .unsupported,
        .NOENT => return error.FileNotFound,
        .NOTDIR => return error.NotDir,
        .ACCES => return error.AccessDenied,
        .LOOP => return error.SymLinkLoop,
        .NAMETOOLONG => return error.NameTooLong,
        .NOMEM => return error.OutOfMemory,
        else => return error.Unexpected,
    }
    const got = if (unique) sx.mask.MNT_ID_UNIQUE else sx.mask.MNT_ID;
    return if (got) .{ .id = sx.mnt_id } else .unsupported;
}

/// `error.UseTable`: this kernel (or its sandbox) cannot answer in full.
fn fromKernel(gpa: std.mem.Allocator, path: []const u8) !?mountinfo.MountinfoEntry {
    var buf = try gpa.alignedAlloc(u8, .of(Statmount), 4096);
    defer gpa.free(buf);
    var tries: usize = 0;
    while (tries < attempts) {
        const id = switch (try statId(path, true)) {
            .id => |id| id,
            .unsupported => return error.UseTable,
        };
        const req: MntIdReq = .{ .mnt_id = id, .param = want.all };
        const rc = linux.syscall4(.statmount, @intFromPtr(&req), @intFromPtr(buf.ptr), buf.len, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => return try entryFrom(gpa, buf),
            // Unmounted since the statx: ask again which mount the path is on.
            .NOENT => tries += 1,
            .OVERFLOW => {
                if (buf.len >= max_buffer) return error.UseTable;
                const len = buf.len * 4;
                gpa.free(buf);
                buf = &.{};
                buf = try gpa.alignedAlloc(u8, .of(Statmount), len);
            },
            .NOMEM => return error.OutOfMemory,
            else => return error.UseTable,
        }
    }
    return null;
}

/// The NUL-terminated string at `offset` into the string area.
fn string(strings: []const u8, offset: u32) error{UseTable}![]const u8 {
    if (offset >= strings.len) return error.UseTable;
    const rest = strings[offset..];
    const end = std.mem.findScalar(u8, rest, 0) orelse return error.UseTable;
    return rest[0..end];
}

/// `mountinfo`'s sixth field from `mnt_attr`; `error.UseTable` for a bit whose
/// spelling is not known here.
fn mountOptions(w: *std.Io.Writer, attr: u64) !void {
    const rdonly = 0x1;
    const nosuid = 0x2;
    const nodev = 0x4;
    const noexec = 0x8;
    const atime = 0x70; // relatime 0, noatime 0x10, strictatime 0x20
    const noatime = 0x10;
    const strictatime = 0x20;
    const nodiratime = 0x80;
    const nosymfollow = 0x200000;
    if (attr & ~@as(u64, rdonly | nosuid | nodev | noexec | atime | nodiratime | nosymfollow) != 0) return error.UseTable;
    try w.writeAll(if (attr & rdonly != 0) "ro" else "rw");
    if (attr & nosuid != 0) try w.writeAll(",nosuid");
    if (attr & nodev != 0) try w.writeAll(",nodev");
    if (attr & noexec != 0) try w.writeAll(",noexec");
    if (attr & atime != 0 and attr & atime != noatime and attr & atime != strictatime) return error.UseTable;
    if (attr & atime == noatime) try w.writeAll(",noatime");
    if (attr & nodiratime != 0) try w.writeAll(",nodiratime");
    if (attr & atime == 0) try w.writeAll(",relatime");
    if (attr & nosymfollow != 0) try w.writeAll(",nosymfollow");
}

/// The head of `mountinfo`'s last field, from `sb_flags`; the filesystem's own
/// options follow it.
fn superOptions(w: *std.Io.Writer, flags: u32) !void {
    const rdonly = 0x1;
    const synchronous = 0x10;
    const dirsync = 0x80;
    const lazytime = 0x2000000;
    if (flags & ~@as(u32, rdonly | synchronous | dirsync | lazytime) != 0) return error.UseTable;
    try w.writeAll(if (flags & rdonly != 0) "ro" else "rw");
    if (flags & synchronous != 0) try w.writeAll(",sync");
    if (flags & dirsync != 0) try w.writeAll(",dirsync");
    if (flags & lazytime != 0) try w.writeAll(",lazytime");
}

/// `mountinfo`'s optional fields, in the order `proc(5)` lists them.
fn propagation(w: *std.Io.Writer, sm: *const Statmount) !void {
    const unbindable = 0x20000;
    const shared = 0x100000;
    var sep: []const u8 = "";
    if (sm.mnt_propagation & shared != 0) {
        try w.print("shared:{d}", .{sm.mnt_peer_group});
        sep = " ";
    }
    if (sm.mnt_master != 0) {
        try w.print("{s}master:{d}", .{ sep, sm.mnt_master });
        sep = " ";
        if (sm.propagate_from != 0 and sm.propagate_from != sm.mnt_master)
            try w.print(" propagate_from:{d}", .{sm.propagate_from});
    }
    if (sm.mnt_propagation & unbindable != 0) try w.print("{s}unbindable", .{sep});
}

fn entryFrom(gpa: std.mem.Allocator, buf: []align(@alignOf(Statmount)) const u8) !mountinfo.MountinfoEntry {
    const sm: *const Statmount = @ptrCast(buf.ptr);
    if (sm.size < @sizeOf(Statmount) or sm.size > buf.len) return error.UseTable;
    // Without `supported_mask` a missing string cannot be told from an old
    // kernel that does not know it.
    if (sm.mask & want.supported_mask == 0 or sm.supported_mask & want.needed != want.needed) return error.UseTable;
    const always = want.sb_basic | want.mnt_basic | want.mnt_root | want.mnt_point | want.fs_type;
    if (sm.mask & always != always) return error.UseTable;
    // Security-module options (`seclabel`) stand between the flags and the
    // filesystem's options in the file; take the whole row from there.
    if (sm.mask & want.opt_sec_array != 0 and sm.opt_sec_num != 0) return error.UseTable;

    const strings = buf[@sizeOf(Statmount)..sm.size];
    const root = try string(strings, sm.mnt_root);
    const mount_point = try string(strings, sm.mnt_point);
    const fs_type = try string(strings, sm.fs_type);
    const subtype = if (sm.mask & want.fs_subtype != 0) try string(strings, sm.fs_subtype) else "";
    const source = if (sm.mask & want.sb_source != 0) try string(strings, sm.sb_source) else "";
    const fs_options = if (sm.mask & want.mnt_opts != 0) try string(strings, sm.mnt_opts) else "";

    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    const w = &text.writer;

    const root_dup = try gpa.dupe(u8, root);
    errdefer gpa.free(root_dup);
    const point_dup = try gpa.dupe(u8, mount_point);
    errdefer gpa.free(point_dup);
    const source_dup = try gpa.dupe(u8, source);
    errdefer gpa.free(source_dup);
    const type_dup = if (subtype.len == 0)
        try gpa.dupe(u8, fs_type)
    else
        try std.mem.concat(gpa, u8, &.{ fs_type, ".", subtype });
    errdefer gpa.free(type_dup);

    mountOptions(w, sm.mnt_attr) catch |e| return writeError(e);
    const options_dup = try gpa.dupe(u8, text.written());
    errdefer gpa.free(options_dup);
    text.clearRetainingCapacity();
    propagation(w, sm) catch |e| return writeError(e);
    const optional_dup = try gpa.dupe(u8, text.written());
    errdefer gpa.free(optional_dup);
    text.clearRetainingCapacity();
    superOptions(w, sm.sb_flags) catch |e| return writeError(e);
    if (fs_options.len != 0) w.print(",{s}", .{fs_options}) catch |e| return writeError(e);
    const super_dup = try gpa.dupe(u8, text.written());

    return .{
        .mount_id = sm.mnt_id_old,
        .parent_id = sm.mnt_parent_id_old,
        .dev_major = sm.sb_dev_major,
        .dev_minor = sm.sb_dev_minor,
        .root = root_dup,
        .mount_point = point_dup,
        .options = options_dup,
        .optional_fields = optional_dup,
        .fs_type = type_dup,
        .mount_source = source_dup,
        .super_options = super_dup,
    };
}

/// The only writer here is an allocating one, so `WriteFailed` is memory.
fn writeError(e: anyerror) error{ OutOfMemory, UseTable } {
    return if (e == error.UseTable) error.UseTable else error.OutOfMemory;
}

/// The fallback: the row whose mount id `statx` names, so the kernel resolves
/// the path here too. Before Linux 5.8 there is no such id, and the path is
/// resolved first and looked up in the table by name.
fn fromTable(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !?mountinfo.MountinfoEntry {
    var tries: usize = 0;
    while (tries < attempts) : (tries += 1) {
        const stat = try statId(path, false);
        const read = (try mountinfo.readMountinfoLimited(gpa, io, mountinfo.mountinfo_read_limit)) orelse return null;
        defer read.deinit(gpa);
        const found: ?usize = switch (stat) {
            .id => |id| for (read.entries, 0..) |e, i| {
                if (e.mount_id == id) break i;
            } else null,
            .unsupported => blk: {
                const real = try std.Io.Dir.cwd().realPathFileAlloc(io, path, gpa);
                defer gpa.free(real);
                break :blk try lookup.containing(read.entries, real);
            },
        };
        if (found) |i| return try clone(gpa, read.entries[i]);
        if (read.truncated) return error.TableTruncated;
    }
    return null;
}

fn clone(gpa: std.mem.Allocator, e: mountinfo.MountinfoEntry) !mountinfo.MountinfoEntry {
    const root = try gpa.dupe(u8, e.root);
    errdefer gpa.free(root);
    const mount_point = try gpa.dupe(u8, e.mount_point);
    errdefer gpa.free(mount_point);
    const options = try gpa.dupe(u8, e.options);
    errdefer gpa.free(options);
    const optional_fields = try gpa.dupe(u8, e.optional_fields);
    errdefer gpa.free(optional_fields);
    const fs_type = try gpa.dupe(u8, e.fs_type);
    errdefer gpa.free(fs_type);
    const mount_source = try gpa.dupe(u8, e.mount_source);
    errdefer gpa.free(mount_source);
    const super_options = try gpa.dupe(u8, e.super_options);
    var out = e;
    out.root = root;
    out.mount_point = mount_point;
    out.options = options;
    out.optional_fields = optional_fields;
    out.fs_type = fs_type;
    out.mount_source = mount_source;
    out.super_options = super_options;
    return out;
}

const testing = std.testing;

fn expectSameRow(a: mountinfo.MountinfoEntry, b: mountinfo.MountinfoEntry) !void {
    try testing.expectEqual(a.mount_id, b.mount_id);
    try testing.expectEqual(a.parent_id, b.parent_id);
    try testing.expectEqual(a.dev_major, b.dev_major);
    try testing.expectEqual(a.dev_minor, b.dev_minor);
    try testing.expectEqualStrings(a.root, b.root);
    try testing.expectEqualStrings(a.mount_point, b.mount_point);
    try testing.expectEqualStrings(a.options, b.options);
    try testing.expectEqualStrings(a.optional_fields, b.optional_fields);
    try testing.expectEqualStrings(a.fs_type, b.fs_type);
    try testing.expectEqualStrings(a.mount_source, b.mount_source);
    try testing.expectEqualStrings(a.super_options, b.super_options);
}

/// Ask both sources about `path` and require one answer. `false` where the
/// kernel path cannot be used here.
fn compare(gpa: std.mem.Allocator, io: std.Io, path: []const u8) !bool {
    const kernel = fromKernel(gpa, path) catch |err| switch (err) {
        error.UseTable => return false,
        else => |e| {
            try testing.expectError(e, fromTable(gpa, io, path));
            return true;
        },
    };
    defer if (kernel) |k| k.free(gpa);
    const table = try fromTable(gpa, io, path);
    defer if (table) |t| t.free(gpa);
    try testing.expectEqual(kernel == null, table == null);
    if (kernel) |k| try expectSameRow(table.?, k);
    return true;
}

test "mountOf: the kernel path and the mountinfo fallback give the same row for every mount here" {
    const gpa = testing.allocator;
    const io = testing.io;
    const table = (try mountinfo.readMountinfo(gpa, io)) orelse return error.SkipZigTest;
    defer mountinfo.freeAll(gpa, table);
    var compared: usize = 0;
    for (table) |row| {
        if (try compare(gpa, io, row.mount_point)) compared += 1;
    }
    if (compared == 0) return error.SkipZigTest;
    try testing.expect(try compare(gpa, io, "."));
}

test "mountOf: a path that is not there is an error in both ways" {
    const gpa = testing.allocator;
    const io = testing.io;
    const missing = "/proc/this-name-does-not-exist";
    try testing.expectError(error.FileNotFound, mountOf(gpa, io, missing));
    try testing.expectError(error.FileNotFound, fromTable(gpa, io, missing));
    try testing.expectError(error.InvalidPath, mountOf(gpa, io, "/a\x00b"));
    try testing.expectError(error.InvalidPath, fromTable(gpa, io, "/a\x00b"));
}

test "mountOf: rows with every option kind come out as the file spells them" {
    const gpa = testing.allocator;
    var buf: [1024]u8 align(@alignOf(Statmount)) = @splat(0);
    const sm: *Statmount = @ptrCast(&buf);
    const strings = "/sub dir\x00/mnt/a b\x00fuse\x00sshfs\x00host:/x y\x00user_id=0\x00";
    @memcpy(buf[@sizeOf(Statmount)..][0..strings.len], strings);
    sm.size = @sizeOf(Statmount) + strings.len;
    sm.mask = want.all;
    sm.supported_mask = want.all;
    sm.mnt_root = 0;
    sm.mnt_point = 9;
    sm.fs_type = 18;
    sm.fs_subtype = 23;
    sm.sb_source = 29;
    sm.mnt_opts = 39;
    sm.mnt_id_old = 41;
    sm.mnt_parent_id_old = 40;
    sm.sb_dev_major = 8;
    sm.sb_dev_minor = 1;
    sm.sb_flags = 0x1 | 0x10 | 0x80 | 0x2000000;
    sm.mnt_attr = 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x80 | 0x200000;
    sm.mnt_propagation = 0x100000 | 0x80000;
    sm.mnt_peer_group = 7;
    sm.mnt_master = 3;
    sm.propagate_from = 2;
    const e = try entryFrom(gpa, &buf);
    defer e.free(gpa);
    try testing.expectEqualStrings("/sub dir", e.root);
    try testing.expectEqualStrings("/mnt/a b", e.mount_point);
    try testing.expectEqualStrings("fuse.sshfs", e.fs_type);
    try testing.expectEqualStrings("host:/x y", e.mount_source);
    try testing.expectEqualStrings("ro,nosuid,nodev,noexec,noatime,nodiratime,nosymfollow", e.options);
    try testing.expectEqualStrings("shared:7 master:3 propagate_from:2", e.optional_fields);
    try testing.expectEqualStrings("ro,sync,dirsync,lazytime,user_id=0", e.super_options);
    try testing.expectEqual(@as(u32, 41), e.mount_id);
    try testing.expectEqual(@as(u32, 40), e.parent_id);

    // What is not known here goes to the table: a new attribute bit, security
    // options, a kernel that cannot report a needed string, a bad offset.
    const good = sm.*;
    sm.mnt_attr = 0x100000; // idmapped
    try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
    sm.* = good;
    sm.sb_flags = 0x40;
    try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
    sm.* = good;
    sm.opt_sec_num = 1;
    try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
    sm.* = good;
    sm.supported_mask = want.all & ~want.sb_source;
    try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
    sm.* = good;
    sm.mnt_point = strings.len;
    try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
}

test "mountOf: the error for a path the kernel refuses is the same from both sources" {
    const gpa = testing.allocator;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(testing.io, &path_buf);
    try tmp.dir.symLink(io, "loop", "loop", .{});
    try tmp.dir.createDir(io, "shut", .fromMode(0));
    defer tmp.dir.setFilePermissions(io, "shut", .fromMode(0o700), .{}) catch {};

    const Case = struct { suffix: []const u8, want: anyerror };
    for ([_]Case{
        .{ .suffix = "/loop", .want = error.SymLinkLoop },
        .{ .suffix = "/" ++ @as([300]u8, @splat('n')), .want = error.NameTooLong },
        .{ .suffix = "/shut/in", .want = error.AccessDenied },
    }) |case| {
        // Root passes the closed directory.
        if (case.want == error.AccessDenied and linux.getuid() == 0) continue;
        const path = try std.mem.concat(gpa, u8, &.{ path_buf[0..n], case.suffix });
        defer gpa.free(path);
        try testing.expectError(case.want, mountOf(gpa, io, path));
        try testing.expectError(case.want, fromTable(gpa, io, path));
    }
    try testing.expectError(error.NotDir, mountOf(gpa, io, "/proc/self/status/x"));
    try testing.expectError(error.NotDir, fromTable(gpa, io, "/proc/self/status/x"));
}

test "mountOf: atime modes, propagation and the sizes the kernel reports" {
    const gpa = testing.allocator;
    var buf: [1024]u8 align(@alignOf(Statmount)) = @splat(0);
    const sm: *Statmount = @ptrCast(&buf);
    sm.size = @sizeOf(Statmount) + 1;
    sm.mask = want.all;
    sm.supported_mask = want.all;
    const good = sm.*;

    const Case = struct { attr: u64 = 0, propagation: u64 = 0, master: u64 = 0, from: u64 = 0, options: []const u8, fields: []const u8 };
    for ([_]Case{
        .{ .attr = 0x20, .options = "rw", .fields = "" },
        .{ .master = 3, .options = "rw,relatime", .fields = "master:3" },
        .{ .master = 3, .from = 3, .options = "rw,relatime", .fields = "master:3" },
        .{ .propagation = 0x20000, .options = "rw,relatime", .fields = "unbindable" },
    }) |case| {
        sm.* = good;
        sm.mnt_attr = case.attr;
        sm.mnt_propagation = case.propagation;
        sm.mnt_master = case.master;
        sm.propagate_from = case.from;
        const e = try entryFrom(gpa, &buf);
        defer e.free(gpa);
        try testing.expectEqualStrings(case.options, e.options);
        try testing.expectEqualStrings(case.fields, e.optional_fields);
    }

    sm.* = good;
    sm.mnt_attr = 0x30; // two atime modes at once
    try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
    for ([_]u32{ 100, buf.len + 1 }) |size| {
        sm.* = good;
        sm.size = size;
        try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
    }
    for ([_]u64{ want.supported_mask, want.mnt_root }) |missing| {
        sm.* = good;
        sm.mask = want.all & ~missing;
        try testing.expectError(error.UseTable, entryFrom(gpa, &buf));
    }
}

test "mountOf: every allocation failure is OutOfMemory and leaks nothing" {
    const io = testing.io;
    for ([_]bool{ false, true }) |table| {
        try testing.checkAllAllocationFailures(testing.allocator, struct {
            fn run(gpa: std.mem.Allocator, io_: std.Io, by_table: bool) !void {
                const found = if (by_table) try fromTable(gpa, io_, "/") else try mountOf(gpa, io_, "/");
                if (found) |e| e.free(gpa);
            }
        }.run, .{ io, table });
    }
}

// The fixture test below runs in a child with its own user and mount
// namespace: it needs mounts of its own and must not touch the host's.

/// Exit status of the child: the namespace could not be made.
const no_namespace = 77;

fn ok(rc: usize) !void {
    if (linux.errno(rc) != .SUCCESS) return error.FixtureSyscall;
}

fn writeFile(path: [*:0]const u8, data: []const u8) !void {
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY }, 0);
    try ok(rc);
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    try ok(linux.write(fd, data.ptr, data.len));
}

fn tmpfs(source: [*:0]const u8, dir: [*:0]const u8) !void {
    try ok(linux.mount(source, dir, "tmpfs", 0, 0));
}

fn childFixture(dir: [*:0]const u8) !void {
    const gpa = std.heap.page_allocator; // global-alloc-ok: a test's forked child, which ends with _exit
    var threaded: std.Io.Threaded = .init_single_threaded;
    const io = threaded.io();
    try ok(linux.chdir(dir));
    for ([_][*:0]const u8{ "a", "b", "c", "d" }) |name| try ok(linux.mkdir(name, 0o700));
    try tmpfs("fx-a", "a");
    try tmpfs("fx-b", "b");
    try ok(linux.mkdir("b/inside", 0o700));
    try ok(linux.symlink("../b/inside", "a/link"));
    try ok(linux.mount("b/inside", "c", null, linux.MS.BIND, 0));
    try tmpfs("fx-under", "d");
    try tmpfs("fx-over", "d");

    // Space, backslash, tab and newline, which the file writes as octal escapes:
    // in a mount point, in the root of a bind mount and in a source.
    const odd = "s p\\a\tb\nc";
    const odd_source = "so ur\\ce\ttab\nnl";
    try ok(linux.mkdir(odd, 0o700));
    try tmpfs(odd_source, odd);
    try ok(linux.mkdir("b/" ++ odd, 0o700));
    try ok(linux.mkdir("odd-bind", 0o700));
    try ok(linux.mount("b/" ++ odd, "odd-bind", null, linux.MS.BIND, 0));
    // An overlay whose lower directories have a space and a comma, which stand
    // escaped in the super options. Not every namespace may mount one.
    for ([_][*:0]const u8{ "low er", "com,ma", "merged" }) |name| try ok(linux.mkdir(name, 0o700));
    const data: [*:0]const u8 = "lowerdir=low er:com\\,ma";
    const overlay = linux.errno(linux.mount("fx-ov", "merged", "overlay", 0, @intFromPtr(data))) == .SUCCESS;
    if (overlay) {
        _ = try compare(gpa, io, "merged");
        const e = (try fromTable(gpa, io, "merged")) orelse return error.NoAnswer;
        defer e.free(gpa);
        if (std.mem.find(u8, e.super_options, "low\\040er") == null or
            std.mem.find(u8, e.super_options, "\\054ma") == null) return error.WrongOptions;
    }

    // A detached copy of a mount has an id that is in no table.
    const detached = linux.syscall3(.open_tree, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr("a"), 1); // OPEN_TREE_CLONE
    if (linux.errno(detached) == .SUCCESS) {
        defer _ = linux.close(@intCast(detached));
        var fd_buf: [32]u8 = undefined;
        const by_fd = try std.mem.print(&fd_buf, "/proc/self/fd/{d}", .{detached});
        if (try fromTable(gpa, io, by_fd)) |e| {
            e.free(gpa);
            return error.FoundDetached;
        }
    }

    const Case = struct { path: []const u8, source: []const u8, root: []const u8 };
    for ([_]Case{
        .{ .path = "a", .source = "fx-a", .root = "/" },
        .{ .path = "a/link", .source = "fx-b", .root = "/" }, // a symlink into another mount
        .{ .path = "a/link/..", .source = "fx-b", .root = "/" },
        .{ .path = "c", .source = "fx-b", .root = "/inside" }, // a bind mount
        .{ .path = "d", .source = "fx-over", .root = "/" }, // two mounts on one directory
        .{ .path = odd, .source = odd_source, .root = "/" },
        .{ .path = "odd-bind", .source = "fx-b", .root = "/" ++ odd },
    }) |case| {
        // Where there is no statmount the fallback alone is checked.
        _ = try compare(gpa, io, case.path);
        const e = (try fromTable(gpa, io, case.path)) orelse return error.NoAnswer;
        defer e.free(gpa);
        if (!std.mem.eql(u8, e.mount_source, case.source) or !std.mem.eql(u8, e.root, case.root))
            return error.WrongMount;
    }
}

test "mountOf: symlink, bind and stacked mounts, in a mount namespace of their own" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(testing.io, &path_buf);
    const dir = try testing.allocator.dupeSentinel(u8, path_buf[0..n], 0);
    defer testing.allocator.free(dir);

    const uid = linux.getuid();
    const gid = linux.getgid();
    var uid_map: [32]u8 = undefined;
    var gid_map: [32]u8 = undefined;
    const uid_line = try std.mem.print(&uid_map, "0 {d} 1", .{uid});
    const gid_line = try std.mem.print(&gid_map, "0 {d} 1", .{gid});

    const pid = linux.fork();
    try ok(pid);
    if (pid == 0) {
        // Only raw syscalls and a single-threaded Io from here; never return.
        if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNS)) != .SUCCESS)
            linux.exit_group(no_namespace);
        writeFile("/proc/self/setgroups", "deny") catch linux.exit_group(no_namespace);
        writeFile("/proc/self/uid_map", uid_line) catch linux.exit_group(no_namespace);
        writeFile("/proc/self/gid_map", gid_line) catch linux.exit_group(no_namespace);
        if (linux.errno(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0)) != .SUCCESS)
            linux.exit_group(no_namespace);
        childFixture(dir) catch |err| {
            std.debug.print("statmount fixture: {t}\n", .{err});
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }
    var status: i32 = 0;
    try ok(linux.waitpid(@intCast(pid), &status, 0));
    const raw: u32 = @bitCast(status);
    try testing.expectEqual(@as(u32, 0), raw & 0x7f); // not killed by a signal
    const code = (raw >> 8) & 0xff;
    if (code == no_namespace) return error.SkipZigTest;
    try testing.expectEqual(@as(u32, 0), code);
}
