// SPDX-License-Identifier: MIT

//! The rewrite behind `zig build stackprobe-<m> -Dburn=off`: a module's sources
//! with every stack clearing switched off, for measuring how deep a call
//! dirties the stack.
//!
//! A stack probe with the clearings on answers one question per clearing: is
//! it large enough? The depth the call really reached is hidden under the
//! zeros. With the clearings off the depth can be read from the paint, and
//! the size of a clearing, its margin and the verdict on any other size are
//! arithmetic (`stackprobe.snapshotDepth`).
//!
//! The sources themselves are not touched. `tools/burnoff.zig` copies a
//! module's `src/` into the build cache and passes every Zig file that is not
//! a test file through `rewrite`:
//!
//!   * a **clearing routine** is a `noinline fn … void` whose body declares
//!     the buffer every clearing of the collection clears,
//!     `var buf: [<size> / @sizeOf(V)]V align(16) = undefined;`. It gets a
//!     first statement that returns at once, after writing a 16-octet **mark**
//!     (`mark_magic`, then `<size>`) where the lowest octet of the buffer
//!     would have been, and raising the count of `calls_module`. The probe
//!     finds the marks in its snapshot: where each clearing would have ended,
//!     and its size;
//!   * the line `pub const clearing_off = false;` of `stackprobe.zig` becomes
//!     `true`, so the probe knows which of the two builds it is in.
//!
//! It refuses instead of guessing: a copy left with a clearing on would report
//! a depth that is wrong and looks right. A `burn.zig` without a clearing
//! routine, a clearing buffer outside a routine of the known form (under any
//! name, with or without a comment after it), a second such buffer in one
//! routine, and a volatile store, `secureZero` or `@memset` in a `burn.zig`
//! outside such a routine are errors, and the build fails with the file and
//! the line. What it cannot see: a clearing of another form in a file that is
//! not a `burn.zig`. Such a one stays on and shows as `zeros=` on the depth
//! line if it clears 1 KiB or more.

const std = @import("std");

/// First half of a mark; the second half is the clearing's size in octets.
/// Eight different octets, none of them a paint value.
pub const mark_magic: u64 = 0x9E37_79B9_7F4A_7C15;

/// Octets of one mark.
pub const mark_len = 16;

/// The module every copy imports beside its own: `pub var calls: usize`, raised
/// by each clearing routine that was switched off. build.zig makes it; a mark
/// can be written over by a later frame, the count cannot.
pub const calls_module = "zl_burnoff";

pub const Error = error{
    /// A `burn.zig` in which no clearing routine was found.
    NoClearingRoutine,
    /// A clearing buffer, or in a `burn.zig` a volatile store or `secureZero`,
    /// outside a routine of the known form.
    UnknownClearing,
    /// `stackprobe.zig` names `clearing_off` but not on the one line this
    /// rewrite turns over.
    SwitchLineChanged,
    OutOfMemory,
};

pub const Result = struct {
    /// The rewritten file; the caller frees it.
    text: []u8,
    /// Clearing routines switched off.
    routines: usize,
    /// The `clearing_off` line was turned over.
    switched: bool,
};

// In two halves, so that this line does not itself hold a clearing buffer's
// text: this file is rewritten too, in testkit's own copy.
const buffer_tail = " / @sizeOf(V)]V" ++ " align(16) = undefined;";
const buffer_head = "var buf: [";
const switch_line = "pub const clearing_off = false;";

fn indentOf(line: []const u8) usize {
    var n: usize = 0;
    while (n < line.len and line[n] == ' ') n += 1;
    return n;
}

fn isRoutineHead(line: []const u8) bool {
    const t = std.mem.trim(u8, line, " \r");
    const named = std.mem.startsWith(u8, t, "noinline fn ") or std.mem.startsWith(u8, t, "pub noinline fn ");
    return named and std.mem.endsWith(u8, t, ") void {");
}

/// The size expression of a clearing buffer's declaration, or null.
fn bufferSize(line: []const u8) ?[]const u8 {
    const t = std.mem.trim(u8, line, " \r");
    if (!std.mem.startsWith(u8, t, buffer_head) or !std.mem.endsWith(u8, t, buffer_tail)) return null;
    const size = t[buffer_head.len .. t.len - buffer_tail.len];
    return if (size.len == 0) null else size;
}

/// `rest` is a line from its first octet that is not a space: the brace that
/// closes a routine, alone or before a comment.
fn closesRoutine(rest: []const u8) bool {
    if (rest.len == 0 or rest[0] != '}') return false;
    const after = std.mem.trimStart(u8, rest[1..], " ");
    return after.len == 0 or std.mem.startsWith(u8, after, "//");
}

/// A comment line, or a line of a multiline string literal: not code.
fn isComment(line: []const u8) bool {
    const t = std.mem.trim(u8, line, " \r");
    return std.mem.startsWith(u8, t, "//") or std.mem.startsWith(u8, t, "\\\\");
}

/// `text` with its clearing routines switched off. `basename` decides the
/// rules of a `burn.zig` and of `stackprobe.zig`. On an error `line_out`
/// holds the line that was refused (0: the file as a whole).
pub fn rewrite(gpa: std.mem.Allocator, basename: []const u8, text: []const u8, line_out: *usize) Error!Result {
    line_out.* = 0;
    const is_burn = std.mem.eql(u8, basename, "burn.zig");

    var lines: std.ArrayList([]const u8) = .empty;
    defer lines.deinit(gpa);
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| try lines.append(gpa, l);

    // For each line: the size expression to insert after it (a routine's
    // head), and whether the line lies inside a clearing routine.
    const insert = try gpa.alloc(?[]const u8, lines.items.len);
    defer gpa.free(insert);
    @memset(insert, null);
    const inside = try gpa.alloc(bool, lines.items.len);
    defer gpa.free(inside);
    @memset(inside, false);

    var routines: usize = 0;
    var i: usize = 0;
    while (i < lines.items.len) : (i += 1) {
        if (!isRoutineHead(lines.items[i])) continue;
        const indent = indentOf(lines.items[i]);
        // The routine ends at the first `}` at the head's own indent; a comment
        // may follow the brace. Any other line at that indent or left of it
        // before the end is a form this rewrite does not understand: the
        // routine is then not a known one, and a buffer in it is refused below.
        var end = i + 1;
        var understood = false;
        while (end < lines.items.len) : (end += 1) {
            const l = std.mem.trimEnd(u8, lines.items[end], " \r");
            if (l.len == 0 or indentOf(l) > indent) continue;
            understood = indentOf(l) == indent and closesRoutine(l[indent..]);
            break;
        }
        if (!understood) continue;
        // Exactly one buffer: the mark carries one size.
        var found: ?[]const u8 = null;
        for (lines.items[i + 1 .. end], i + 1..) |l, k| {
            const s = bufferSize(l) orelse continue;
            if (found != null) {
                line_out.* = k + 1;
                return error.UnknownClearing;
            }
            found = s;
        }
        const size = found orelse continue;
        insert[i] = size;
        @memset(inside[i .. end + 1], true);
        routines += 1;
        i = end;
    }

    var switched: usize = 0;
    var names_switch = false;
    for (lines.items, 0..) |l, k| {
        if (std.mem.find(u8, l, "pub const clearing_off") != null) names_switch = true;
        if (std.mem.eql(u8, std.mem.trim(u8, l, " \r"), switch_line)) switched += 1;
        if (inside[k] or isComment(l)) continue;
        // The buffer under any name and with anything after it on the line.
        const stray_buffer = std.mem.find(u8, l, buffer_tail) != null;
        const stray_store = is_burn and (std.mem.find(u8, l, "volatile") != null or
            std.mem.find(u8, l, "secureZero") != null or std.mem.find(u8, l, "@memset") != null);
        if (stray_buffer or stray_store) {
            line_out.* = k + 1;
            return error.UnknownClearing;
        }
    }
    if (is_burn and routines == 0) return error.NoClearingRoutine;
    if (std.mem.eql(u8, basename, "stackprobe.zig") and names_switch and switched != 1) return error.SwitchLineChanged;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (lines.items, 0..) |l, k| {
        if (k != 0) try out.append(gpa, '\n');
        if (switched == 1 and std.mem.eql(u8, std.mem.trim(u8, l, " \r"), switch_line)) {
            try out.appendNTimes(gpa, ' ', indentOf(l));
            try out.appendSlice(gpa, "pub const clearing_off = true;");
        } else {
            try out.appendSlice(gpa, l);
        }
        const size = insert[k] orelse continue;
        const pad = indentOf(l) + 4;
        const block = [_][]const u8{
            "if (true) { // generated: the clearing is off, a mark stands where it would have ended",
            "    const zl_burnoff_size: usize = ",
            "    const zl_burnoff_at = (@frameAddress() -% (zl_burnoff_size / 16) * 16) & ~@as(usize, 15);",
            "    @as(*align(16) volatile [2]u64, @ptrFromInt(zl_burnoff_at)).* = .{ ",
            "    @import(\"" ++ calls_module ++ "\").calls +%= 1;",
            "    return;",
            "}",
        };
        for (block, 0..) |b, n| {
            try out.append(gpa, '\n');
            try out.appendNTimes(gpa, ' ', pad);
            try out.appendSlice(gpa, b);
            if (n == 1) {
                try out.appendSlice(gpa, size);
                try out.append(gpa, ';');
            }
            if (n == 3) try out.print(gpa, "0x{x}, zl_burnoff_size }};", .{mark_magic});
        }
    }
    return .{ .text = try out.toOwnedSlice(gpa), .routines = routines, .switched = switched == 1 };
}

const own_skip = "if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;";
const own_skip_opened = "if (builtin.mode == .debug) return error.SkipZigTest;";

pub const Opened = struct {
    /// The text with the lines changed; the caller frees it.
    text: []u8,
    /// Lines changed.
    lines: usize,
};

/// `text` with the hand-written probes' own skip opened for ReleaseSafe. A
/// probe file of its own skips itself in Debug and ReleaseSafe with one line,
/// the same in every such file (122 of them, 2026-12-29), because a dead
/// frame cannot be read where `undefined` is filled. With the clearings off
/// nothing is read from a dead frame: the depth is the lowest octet that is
/// not paint, and it is wanted in ReleaseSafe too. Only a line that is
/// exactly that statement changes; a probe that skips in other words keeps
/// skipping, which shows as a missing depth line and never as a wrong one.
pub fn openSafe(gpa: std.mem.Allocator, text: []const u8) error{OutOfMemory}!Opened {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var changed: usize = 0;
    var first = true;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| {
        if (!first) try out.append(gpa, '\n');
        first = false;
        if (std.mem.eql(u8, std.mem.trim(u8, l, " \r"), own_skip)) {
            try out.appendNTimes(gpa, ' ', indentOf(l));
            try out.appendSlice(gpa, own_skip_opened);
            changed += 1;
        } else {
            try out.appendSlice(gpa, l);
        }
    }
    return .{ .text = try out.toOwnedSlice(gpa), .lines = changed };
}

test "openSafe: the probes' own skip of Debug and ReleaseSafe skips Debug alone, nothing else changes" {
    const gpa = std.testing.allocator;
    const text =
        \\test "STACKPROBE: a call" {
        \\    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
        \\    try probe();
        \\}
        \\fn skipUnlessOptimized() !void {
        \\    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
        \\}
        \\// if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
        \\test "another" {
        \\    if (builtin.mode == .safe) return error.SkipZigTest;
        \\    if (builtin.mode == .debug or builtin.mode == .safe) return;
        \\}
        \\
    ;
    const r = try openSafe(gpa, text);
    defer gpa.free(r.text);
    try std.testing.expectEqual(@as(usize, 2), r.lines);
    try std.testing.expectEqualStrings(
        \\test "STACKPROBE: a call" {
        \\    if (builtin.mode == .debug) return error.SkipZigTest;
        \\    try probe();
        \\}
        \\fn skipUnlessOptimized() !void {
        \\    if (builtin.mode == .debug) return error.SkipZigTest;
        \\}
        \\// if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
        \\test "another" {
        \\    if (builtin.mode == .safe) return error.SkipZigTest;
        \\    if (builtin.mode == .debug or builtin.mode == .safe) return;
        \\}
        \\
    , r.text);
    // A file without the line comes back octet for octet, with or without a last newline.
    for ([_][]const u8{ "", "\n", "const a = 1;", "const a = 1;\r\n\r\n" }) |same| {
        const s = try openSafe(gpa, same);
        defer gpa.free(s.text);
        try std.testing.expectEqual(@as(usize, 0), s.lines);
        try std.testing.expectEqualStrings(same, s.text);
    }
}

const usual =
    \\pub noinline fn stack(comptime n: usize) void {
    \\    // Volatile 16-byte vector stores.
    \\    const V = @Vector(2, u64);
    \\    var buf: [n / @sizeOf(V)]V align(16) = undefined;
    \\    const p: [*]align(16) volatile V = &buf;
    \\    for (0..buf.len) |i| p[i] = @splat(0);
    \\}
    \\
    \\pub const key_burn = 4 * 1024;
    \\
;

test "rewrite: the usual clearing routine returns at once behind a mark of its size" {
    const gpa = std.testing.allocator;
    var line: usize = 0;
    const r = try rewrite(gpa, "burn.zig", usual, &line);
    defer gpa.free(r.text);
    try std.testing.expectEqual(@as(usize, 1), r.routines);
    try std.testing.expect(!r.switched);
    var it = std.mem.splitScalar(u8, r.text, '\n');
    try std.testing.expectEqualStrings("pub noinline fn stack(comptime n: usize) void {", it.next().?);
    try std.testing.expectEqualStrings("    if (true) { // generated: the clearing is off, a mark stands where it would have ended", it.next().?);
    try std.testing.expectEqualStrings("        const zl_burnoff_size: usize = n;", it.next().?);
    _ = it.next();
    try std.testing.expectEqualStrings("        @as(*align(16) volatile [2]u64, @ptrFromInt(zl_burnoff_at)).* = .{ 0x9e3779b97f4a7c15, zl_burnoff_size };", it.next().?);
    try std.testing.expectEqualStrings("        @import(\"zl_burnoff\").calls +%= 1;", it.next().?);
    try std.testing.expectEqualStrings("        return;", it.next().?);
    try std.testing.expectEqualStrings("    }", it.next().?);
    // The routine's own lines follow unchanged, and so does the rest.
    try std.testing.expectEqualStrings("    // Volatile 16-byte vector stores.", it.next().?);
    try std.testing.expect(std.mem.endsWith(u8, r.text, "    for (0..buf.len) |i| p[i] = @splat(0);\n}\n\npub const key_burn = 4 * 1024;\n"));
}

test "rewrite: a named size, a nested routine and two routines in one file" {
    const gpa = std.testing.allocator;
    const text =
        \\const S = struct {
        \\    noinline fn burnStack() void {
        \\        const V = @Vector(2, u64);
        \\        var buf: [mul_stack_burn / @sizeOf(V)]V align(16) = undefined;
        \\        const p: [*]align(16) volatile V = &buf;
        \\        for (0..buf.len) |i| p[i] = @splat(0);
        \\    }
        \\};
        \\pub noinline fn burnStackDkg() void {
        \\    if (fast) {
        \\        var buf: [dkg_burn]u8 align(16) = undefined;
        \\        wipe(&buf);
        \\        return;
        \\    }
        \\    const V = @Vector(2, u64);
        \\    var buf: [dkg_burn / @sizeOf(V)]V align(16) = undefined;
        \\    const p: [*]align(16) volatile V = &buf;
        \\    for (0..buf.len) |i| p[i] = @splat(0);
        \\}
    ;
    var line: usize = 0;
    const r = try rewrite(gpa, "root.zig", text, &line);
    defer gpa.free(r.text);
    try std.testing.expectEqual(@as(usize, 2), r.routines);
    try std.testing.expect(std.mem.find(u8, r.text, "    noinline fn burnStack() void {\n        if (true) {") != null);
    try std.testing.expect(std.mem.find(u8, r.text, "            const zl_burnoff_size: usize = mul_stack_burn;\n") != null);
    try std.testing.expect(std.mem.find(u8, r.text, "pub noinline fn burnStackDkg() void {\n    if (true) {") != null);
    try std.testing.expect(std.mem.find(u8, r.text, "        const zl_burnoff_size: usize = dkg_burn;\n") != null);
}

test "rewrite: a file without a clearing comes back as it is" {
    const gpa = std.testing.allocator;
    const text = "const std = @import(\"std\");\npub fn f() void {\n    const p: *volatile u8 = undefined;\n    _ = p;\n}\n";
    var line: usize = 0;
    const r = try rewrite(gpa, "root.zig", text, &line);
    defer gpa.free(r.text);
    try std.testing.expectEqual(@as(usize, 0), r.routines);
    try std.testing.expectEqualStrings(text, r.text);
}

test "rewrite refuses a burn.zig it cannot switch off as a whole" {
    const gpa = std.testing.allocator;
    var line: usize = 0;
    // No clearing routine at all.
    try std.testing.expectError(error.NoClearingRoutine, rewrite(gpa, "burn.zig", "pub const key_burn = 4096;\n", &line));
    // The routine is not `noinline fn … void`: its buffer is outside a known routine.
    const inlined =
        \\pub fn stack(comptime n: usize) void {
        \\    const V = @Vector(2, u64);
        \\    var buf: [n / @sizeOf(V)]V align(16) = undefined;
        \\    const p: [*]align(16) volatile V = &buf;
        \\    for (0..buf.len) |i| p[i] = @splat(0);
        \\}
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "burn.zig", inlined, &line));
    try std.testing.expectEqual(@as(usize, 3), line);
    // The same buffer in any other file is refused too.
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "root.zig", inlined, &line));
    // A second routine of another form beside the known one: it would stay on.
    const second = usual ++
        \\pub noinline fn wipeFrame(comptime n: usize) void {
        \\    var buf: [n]u8 = undefined;
        \\    std.crypto.secureZero(u8, &buf);
        \\}
        \\
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "burn.zig", second, &line));
    try std.testing.expectEqual(@as(usize, 12), line);
    const second_volatile = usual ++
        \\pub noinline fn other(comptime n: usize) void {
        \\    var buf: [n]u8 = undefined;
        \\    const p: [*]volatile u8 = &buf;
        \\    for (0..n) |i| p[i] = 0;
        \\}
        \\
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "burn.zig", second_volatile, &line));
    try std.testing.expectEqual(@as(usize, 12), line);
    // Outside a burn.zig a volatile store is ordinary code.
    const ok = try rewrite(gpa, "root.zig", second_volatile, &line);
    defer gpa.free(ok.text);
    try std.testing.expectEqual(@as(usize, 1), ok.routines);
    // A second clearing that zeroes with `@memset`.
    const second_memset = usual ++
        \\pub noinline fn wipe2(comptime n: usize) void {
        \\    var b: [n]u8 = undefined;
        \\    @memset(&b, 0);
        \\    std.mem.doNotOptimizeAway(&b);
        \\}
        \\
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "burn.zig", second_memset, &line));
    try std.testing.expectEqual(@as(usize, 12), line);
}

test "rewrite: a comment after the closing brace ends the routine, so the next one is switched off too" {
    const gpa = std.testing.allocator;
    const text =
        \\pub noinline fn a(comptime n: usize) void {
        \\    const V = @Vector(2, u64);
        \\    var buf: [n / @sizeOf(V)]V align(16) = undefined;
        \\    const p: [*]align(16) volatile V = &buf;
        \\    for (0..buf.len) |i| p[i] = @splat(0);
        \\} // end of a
        \\pub noinline fn b(comptime n: usize) void {
        \\    const V = @Vector(2, u64);
        \\    var buf: [2 * n / @sizeOf(V)]V align(16) = undefined;
        \\    const p: [*]align(16) volatile V = &buf;
        \\    for (0..buf.len) |i| p[i] = @splat(0);
        \\}
        \\
    ;
    var line: usize = 0;
    const r = try rewrite(gpa, "burn.zig", text, &line);
    defer gpa.free(r.text);
    try std.testing.expectEqual(@as(usize, 2), r.routines);
    try std.testing.expect(std.mem.find(u8, r.text, "        const zl_burnoff_size: usize = n;\n") != null);
    try std.testing.expect(std.mem.find(u8, r.text, "        const zl_burnoff_size: usize = 2 * n;\n") != null);
}

test "rewrite refuses a clearing buffer in a form it does not know, in any file" {
    const gpa = std.testing.allocator;
    var line: usize = 0;
    // Two buffers in one routine: the mark could carry only one of the sizes.
    const two =
        \\pub noinline fn stack(comptime n: usize) void {
        \\    const V = @Vector(2, u64);
        \\    if (small) {
        \\        var buf: [2 * n / @sizeOf(V)]V align(16) = undefined;
        \\        clear(&buf);
        \\        return;
        \\    }
        \\    var buf: [n / @sizeOf(V)]V align(16) = undefined;
        \\    clear(&buf);
        \\}
        \\
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "burn.zig", two, &line));
    try std.testing.expectEqual(@as(usize, 8), line);
    // The buffer with a comment after it, and under another name.
    const commented =
        \\noinline fn burnStack() void {
        \\    const V = @Vector(2, u64);
        \\    var buf: [mul_burn / @sizeOf(V)]V align(16) = undefined; // scratch
        \\    clear(&buf);
        \\}
        \\
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "root.zig", commented, &line));
    try std.testing.expectEqual(@as(usize, 3), line);
    const renamed =
        \\noinline fn burnStack() void {
        \\    const V = @Vector(2, u64);
        \\    var pad: [mul_burn / @sizeOf(V)]V align(16) = undefined;
        \\    clear(&pad);
        \\}
        \\
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "root.zig", renamed, &line));
    try std.testing.expectEqual(@as(usize, 3), line);
    // A body line at the head's own indent: the end of the routine cannot be told, so it is not a known one.
    const unformatted =
        \\pub noinline fn stack(comptime n: usize) void {
        \\const V = @Vector(2, u64);
        \\    var buf: [n / @sizeOf(V)]V align(16) = undefined;
        \\    clear(&buf);
        \\}
        \\
    ;
    try std.testing.expectError(error.UnknownClearing, rewrite(gpa, "root.zig", unformatted, &line));
    try std.testing.expectEqual(@as(usize, 3), line);
}

test "rewrite turns the probe's switch over, and refuses when its line has changed" {
    const gpa = std.testing.allocator;
    var line: usize = 0;
    const r = try rewrite(gpa, "stackprobe.zig", "const a = 1;\npub const clearing_off = false;\nconst b = 2;\n", &line);
    defer gpa.free(r.text);
    try std.testing.expect(r.switched);
    try std.testing.expectEqualStrings("const a = 1;\npub const clearing_off = true;\nconst b = 2;\n", r.text);
    try std.testing.expectError(error.SwitchLineChanged, rewrite(gpa, "stackprobe.zig", "pub const clearing_off: bool = false;\n", &line));
    // The line twice: which of them the probe reads is not for this rewrite to guess.
    try std.testing.expectError(error.SwitchLineChanged, rewrite(gpa, "stackprobe.zig", "pub const clearing_off = false;\npub const clearing_off = false;\n", &line));
    // Another file may say the same words: it is not the switch.
    const other = try rewrite(gpa, "notes.zig", "// pub const clearing_off is in stackprobe.zig\n", &line);
    defer gpa.free(other.text);
    try std.testing.expect(!other.switched);
}
