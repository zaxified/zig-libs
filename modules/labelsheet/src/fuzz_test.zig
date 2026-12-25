// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver (`LABELSHEET_FUZZ=<runs>[,<first seed>]`, testkit's
//! driver). The oracles are properties: no label off the paper or over its
//! neighbour, every position of a sheet used once, `pages` agreeing with `place`.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const driver = testkit.fuzz.driver;
const ls = @import("root.zig");

fn ensure(ok: bool) !void {
    if (!ok) return error.PropertyFailed;
}

fn drawMm(comptime S: type, src: *S, most: u16) f64 {
    return switch (src.valueRangeAtMost(u8, 0, 19)) {
        0 => @bitCast(src.value(u64)),
        1 => std.math.nan(f64),
        2 => std.math.inf(f64),
        3 => -1,
        4 => -0.0004,
        5 => 0,
        6 => 0.0005,
        7 => std.math.floatMax(f64),
        else => @as(f64, @floatFromInt(src.valueRangeAtMost(u16, 0, most))) / 4,
    };
}

fn drawCount(comptime S: type, src: *S) u16 {
    return switch (src.valueRangeAtMost(u8, 0, 7)) {
        0 => src.value(u16),
        1 => src.valueRangeAtMost(u16, 0, 101),
        else => src.valueRangeAtMost(u16, 1, 6),
    };
}

fn drawSheet(comptime S: type, src: *S) ls.Sheet {
    const width = drawMm(S, src, 300);
    const height = drawMm(S, src, 200);
    return .{
        .left = drawMm(S, src, 40),
        .top = drawMm(S, src, 40),
        .width = width,
        .height = height,
        .pitch_x = if (src.value(bool)) width + drawMm(S, src, 20) else drawMm(S, src, 300),
        .pitch_y = if (src.value(bool)) height + drawMm(S, src, 20) else drawMm(S, src, 200),
        .cols = drawCount(S, src),
        .rows = drawCount(S, src),
        .paper_width = if (src.value(bool)) 210 else drawMm(S, src, 2000),
        .paper_height = if (src.value(bool)) 297 else drawMm(S, src, 2000),
    };
}

fn sheetHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var sheet = drawSheet(S, src);
    // A published sheet now and then, so positions are reached often.
    if (src.valueRangeAtMost(u8, 0, 4) == 0) sheet = ls.sheets[src.index(ls.sheets.len)].sheet;

    const start: u32 = switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => src.value(u32),
        1 => sheet.perSheet() +| src.valueRangeAtMost(u32, 0, 1),
        2 => src.valueRangeAtMost(u32, 0, 2),
        else => if (sheet.perSheet() == 0) 1 else src.valueRangeAtMost(u32, 1, sheet.perSheet()),
    };
    const count: u32 = if (src.value(bool)) src.valueRangeAtMost(u32, 0, 300) else src.value(u32);
    // Used positions of the first sheet, ascending; now and then one out of line.
    var used_buf: [32]u32 = undefined;
    var used_len: usize = 0;
    var last_used: u32 = 0;
    for (0..src.valueRangeAtMost(u8, 0, if (src.value(bool)) 0 else 8)) |_| {
        last_used +|= if (src.valueRangeAtMost(u8, 0, 30) == 0) 0 else src.valueRangeAtMost(u32, 1, 9);
        used_buf[used_len] = last_used;
        used_len += 1;
    }
    const used = used_buf[0..used_len];
    const opts: ls.Options = .{
        .used = used,
        .start = start,
        .order = src.value(ls.Order),
        .offset_x = if (src.value(bool)) 0 else drawMm(S, src, 60),
        .offset_y = if (src.value(bool)) 0 else drawMm(S, src, 60),
    };

    sheet.valid() catch |fault| {
        try testing.expectError(fault, sheet.pagesFor(count, opts));
        try testing.expectError(fault, sheet.place(count, opts));
        return;
    };
    driver.hit("valid");
    const per = sheet.perSheet();
    try ensure(per >= 1 and per <= @as(u32, ls.max_across) * ls.max_across);

    const bad_start = start == 0 or start > per;
    const bad_offset = !(@abs(opts.offset_x) <= ls.max_offset and @abs(opts.offset_y) <= ls.max_offset);
    var bad_used = false;
    var taken: u32 = 0; // used positions from `start` on
    var prev: u32 = 0;
    for (used) |u| {
        if (u <= prev or u > per) bad_used = true;
        prev = u;
        if (u >= start) taken += 1;
    }
    const free: u32 = if (bad_start or bad_used) 0 else per - (start - 1) - taken;
    const no_room = !bad_start and !bad_used and free == 0;
    if (sheet.pagesFor(count, opts)) |total| {
        try ensure(!bad_start and !bad_used and !no_room);
        try ensure((count == 0) == (total == 0));
        if (count != 0 and !bad_offset) {
            const last = try sheet.place(count - 1, opts);
            try ensure(@as(u64, last.page) + 1 == total);
        }
        if (used.len == 0) try ensure(try sheet.pages(count, start) == total);
    } else |err| try ensure((err == error.BadStart and bad_start) or (err == error.BadUsed and (bad_used or no_room)));

    const n = if (src.value(bool)) src.value(u32) else src.valueRangeAtMost(u32, 0, 200);
    if (sheet.place(n, opts)) |p| {
        try ensure(!bad_start and !bad_offset and !bad_used and !no_room);
        try ensure(p.col < sheet.cols and p.row < sheet.rows);
        const i: u32 = if (opts.order == .across)
            @as(u32, p.row) * sheet.cols + p.col
        else
            @as(u32, p.col) * sheet.rows + p.row;
        if (p.page == 0) {
            // Free, and exactly `n` free ones between `start` and it.
            var k: u32 = 0;
            for (used) |u| try ensure(u != i + 1);
            var at = start - 1;
            while (at < i) : (at += 1) {
                k += 1;
                for (used) |u| k -= @intFromBool(u == at + 1);
            }
            try ensure(i >= start - 1 and k == n);
        } else {
            try ensure(n >= free);
            try ensure(@as(u64, p.page - 1) * per + i == n - free);
        }
        // Inside the paper once the printer's offset is taken back.
        const x = p.x - opts.offset_x;
        const y = p.y - opts.offset_y;
        const tol_x = 0.0015 + 1e-9 * sheet.paper_width;
        const tol_y = 0.0015 + 1e-9 * sheet.paper_height;
        try ensure(x >= -tol_x and x + sheet.width <= sheet.paper_width + tol_x);
        try ensure(y >= -tol_y and y + sheet.height <= sheet.paper_height + tol_y);
        driver.hit("placed");
        if (used.len != 0) driver.hit("used");
    } else |err| try ensure((err == error.BadStart and bad_start) or (err == error.BadUsed and (bad_used or no_room)) or (err == error.BadOffset and bad_offset));

    if (per > 144) return;
    // A whole sheet: every position once, no label over its neighbour.
    var seen: [144]bool = @splat(false);
    for (0..per) |k| {
        const p = try sheet.place(@intCast(k), .{ .order = opts.order });
        try ensure(p.page == 0 and p.col < sheet.cols and p.row < sheet.rows);
        const i = @as(usize, p.row) * sheet.cols + p.col;
        try ensure(!seen[i]);
        seen[i] = true;
        if (p.col != 0) {
            const before = if (opts.order == .across) k - 1 else k - sheet.rows;
            const left = try sheet.place(@intCast(before), .{ .order = opts.order });
            try ensure(left.col + 1 == p.col and left.row == p.row);
            try ensure(p.x >= left.x and p.x >= left.x + sheet.width - (0.0015 + 1e-9 * sheet.paper_width));
        }
        if (p.row != 0) {
            const before = if (opts.order == .across) k - sheet.cols else k - 1;
            const above = try sheet.place(@intCast(before), .{ .order = opts.order });
            try ensure(above.row + 1 == p.row and above.col == p.col);
            try ensure(p.y >= above.y and p.y >= above.y + sheet.height - (0.0015 + 1e-9 * sheet.paper_height));
        }
    }
    for (seen[0..per]) |u| try ensure(u);
    if (per > 1) driver.hit("sheet");
}

test "fuzz driver: LABELSHEET_FUZZ" {
    try driver.run(sheetHarness, .{ .prefix = "LABELSHEET_FUZZ", .name = "labelsheet-sheet" });
}

// The same harness over fixed seeds, in every test run.
test "fuzz harness, 2000 seeds" {
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        sheetHarness(driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
}

fn explore(_: void, smith: *testing.Smith) !void {
    var script: [256]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try sheetHarness(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

test "fuzz: sheet, exploration" {
    try testing.fuzz({}, explore, .{});
}
