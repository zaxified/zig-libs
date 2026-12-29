// SPDX-License-Identifier: MIT

//! `burnoff <src dir> <out dir> <depfile>`: a copy of a module's `src/` with
//! every stack clearing switched off (`src/burnoff.zig` says what that means
//! and what is refused). Run by build.zig for `stackprobe-<m> -Dburn=off`,
//! never by hand: the copy lives in the build cache and the depfile names
//! every file read, so a changed source makes a new copy.
//!
//! Everything that is not Zig is copied as it is. A test file (`*_test.zig`)
//! keeps its routines; only the line by which a hand-written probe skips
//! ReleaseSafe is opened (`burnoff.openSafe`), so that the depth can be read
//! in that mode. Any refusal ends the run with the file, the line and exit code 1; no
//! file is ever passed through because the rewrite did not understand it.

const std = @import("std");
const burnoff = @import("burnoff");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    var args = try init.minimal.args.iterateAllocator(gpa);
    defer args.deinit();
    _ = args.skip();
    const src_path = args.next() orelse return usage();
    const out_path = args.next() orelse return usage();
    const dep_path = args.next() orelse return usage();
    if (args.next() != null) return usage();

    const cwd = std.Io.Dir.cwd();
    var src = try cwd.openDir(io, src_path, .{ .iterate = true });
    defer src.close(io);
    const out_was_there = if (cwd.access(io, out_path, .{})) |_| true else |_| false;
    try cwd.createDirPath(io, out_path);
    var out = try cwd.openDir(io, out_path, .{});
    defer out.close(io);

    // The copy never goes where the sources are: written there, it would be
    // the sources with their clearings off. Neither directory may be the
    // other or lie inside it, whatever links the two paths go through.
    var src_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    var out_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const src_real = src_buf[0..try src.realPath(io, &src_buf)];
    const out_real = out_buf[0..try out.realPath(io, &out_buf)];
    if (within(src_real, out_real) or within(out_real, src_real)) {
        std.debug.print("burnoff: {s} and {s}: the copy must lie outside the sources, and the sources outside the copy\n", .{ src_path, out_path });
        // Leave nothing behind in the sources: the directory made a moment ago is empty.
        if (!out_was_there) cwd.deleteDir(io, out_path) catch {};
        std.process.exit(2);
    }

    var deps: std.ArrayList(u8) = .empty;
    defer deps.deinit(gpa);
    try deps.print(gpa, "{s}:", .{out_path});

    var done: std.ArrayList(u8) = .empty;
    defer done.deinit(gpa);
    var routines: usize = 0;
    var burn_files: usize = 0;
    var safe_lines: usize = 0;
    var walker = try src.walk(gpa);
    defer walker.deinit();
    while (try walker.next(io)) |e| {
        switch (e.kind) {
            .directory => {
                try out.createDirPath(io, e.path);
                continue;
            },
            .file => {},
            else => {
                std.debug.print("burnoff: {s}/{s}: neither a file nor a directory\n", .{ src_path, e.path });
                std.process.exit(1);
            },
        }
        const data = try src.readFileAlloc(io, e.path, gpa, .limited(1 << 30));
        defer gpa.free(data);
        try deps.print(gpa, " \\\n  {s}/{s}", .{ src_path, e.path });
        if (std.fs.path.dirname(e.path)) |d| try out.createDirPath(io, d);

        if (!std.mem.endsWith(u8, e.basename, ".zig")) {
            try out.writeFile(io, .{ .sub_path = e.path, .data = data });
            continue;
        }
        if (std.mem.endsWith(u8, e.basename, "_test.zig")) {
            // A test file keeps its own routines (a probe's controls clear on
            // purpose); only its skip of ReleaseSafe is opened.
            const opened = try burnoff.openSafe(gpa, data);
            defer gpa.free(opened.text);
            safe_lines += opened.lines;
            try out.writeFile(io, .{ .sub_path = e.path, .data = opened.text });
            continue;
        }
        var line: usize = 0;
        const r = burnoff.rewrite(gpa, e.basename, data, &line) catch |err| {
            const why = switch (err) {
                error.NoClearingRoutine => "a burn.zig without a clearing routine of the known form",
                error.UnknownClearing => "a clearing outside a routine of the known form (it would stay on)",
                error.SwitchLineChanged => "names clearing_off, but not on the line `pub const clearing_off = false;`",
                error.OutOfMemory => "out of memory",
            };
            std.debug.print("burnoff: {s}/{s}:{d}: {s}\n", .{ src_path, e.path, line, why });
            std.process.exit(1);
        };
        defer gpa.free(r.text);
        routines += r.routines;
        if (std.mem.eql(u8, e.basename, "burn.zig")) burn_files += 1;
        if (r.routines != 0 or r.switched) try done.print(gpa, "{s}/{s}\t{d}\t{s}\n", .{ src_path, e.path, r.routines, if (r.switched) "clearing_off = true" else "" });
        try out.writeFile(io, .{ .sub_path = e.path, .data = r.text });
    }
    try deps.append(gpa, '\n');
    try cwd.writeFile(io, .{ .sub_path = dep_path, .data = deps.items });

    // What was done, beside the copy: one line for the directory (the number
    // of `burn.zig` files and of clearing routines switched off), then one per
    // file that was changed.
    var head: [1024]u8 = undefined;
    const first = try std.mem.print(&head, "{s}\t{d} burn.zig\t{d} clearing routines off\t{d} skips of ReleaseSafe opened\n", .{ src_path, burn_files, routines, safe_lines });
    try done.insertSlice(gpa, 0, first);
    try out.writeFile(io, .{ .sub_path = summary_name, .data = done.items });
}

/// Whether the directory `inner` is `outer` or lies inside it; both are real paths.
fn within(inner: []const u8, outer: []const u8) bool {
    if (!std.mem.startsWith(u8, inner, outer)) return false;
    return inner.len == outer.len or outer[outer.len - 1] == '/' or inner[outer.len] == '/';
}

/// The summary written into the copy. No module has a source of this name.
const summary_name = "BURNOFF.tsv";

fn usage() void {
    std.debug.print("usage: burnoff <src dir> <out dir> <depfile>\n", .{});
    std.process.exit(2);
}
