// SPDX-License-Identifier: MIT

//! labelsheet — where each label goes on a sheet of labels: the measures of a
//! sheet, a check of them, the page and position of the n-th label from any
//! starting position or around used ones, and a list of common A4 and US
//! Letter sheets. Millimetres from the upper left corner of the paper; no
//! drawing.

const std = @import("std");

pub const meta = .{
    .doc = "Label sheets: the measures of a sheet with a validity check, the page and position of the n-th label from any start position, across or down, with a printer offset, and a list of common A4 and US Letter sheets.",
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "Microsoft Access / Word label setup, gLabels templates",
    .deps = .{},
};

/// The most columns or rows of a sheet.
pub const max_across: u16 = 100;
/// The furthest a printer offset may move the labels, in mm.
pub const max_offset: f64 = 10;
/// Rounding of measures that fill the paper exactly.
const slack: f64 = 0.001;

pub const Error = error{
    /// A measure is infinite or not a number.
    NotFinite,
    /// A label or the paper without a size, or a negative margin.
    BadSize,
    /// No columns or rows, or more than `max_across`.
    BadCount,
    /// The labels of neighbouring columns or rows would cover each other.
    Overlap,
    /// The last column or row ends beyond the paper.
    OffPaper,
};

/// All in mm. The pitch is from the edge of one label to the same edge of the
/// next; it is not read along a direction with a single label.
pub const Sheet = struct {
    left: f64,
    top: f64,
    width: f64,
    height: f64,
    pitch_x: f64,
    pitch_y: f64,
    cols: u16,
    rows: u16,
    paper_width: f64 = 210,
    paper_height: f64 = 297,

    pub fn valid(s: Sheet) Error!void {
        for ([_]f64{ s.left, s.top, s.width, s.height, s.pitch_x, s.pitch_y, s.paper_width, s.paper_height }) |v| {
            if (!std.math.isFinite(v)) return error.NotFinite;
        }
        if (!(s.width > 0 and s.height > 0 and s.paper_width > 0 and s.paper_height > 0)) return error.BadSize;
        if (s.left < 0 or s.top < 0) return error.BadSize;
        if (s.cols == 0 or s.rows == 0 or s.cols > max_across or s.rows > max_across) return error.BadCount;
        // `> 0` as well: a label narrower than the slack would otherwise let the
        // pitch be negative and the neighbours run off the left or top edge.
        if (s.cols > 1 and !(s.pitch_x > 0 and s.pitch_x >= s.width - slack)) return error.Overlap;
        if (s.rows > 1 and !(s.pitch_y > 0 and s.pitch_y >= s.height - slack)) return error.Overlap;
        if (origin(s.left, s.pitch_x, s.cols - 1) + s.width > s.paper_width + slack) return error.OffPaper;
        if (origin(s.top, s.pitch_y, s.rows - 1) + s.height > s.paper_height + slack) return error.OffPaper;
    }

    /// Labels on one sheet (0 for a sheet without columns or rows).
    pub fn perSheet(s: Sheet) u32 {
        return @as(u32, s.cols) * s.rows;
    }

    /// Sheets needed for `count` labels when the first goes to position
    /// `start` (1..`perSheet`, counted in the printing order).
    pub fn pages(s: Sheet, count: u32, start: u32) (Error || error{ BadStart, BadUsed })!u32 {
        return s.pagesFor(count, .{ .start = start });
    }

    /// Sheets needed for `count` labels placed with `opts`, its `used`
    /// positions included (`order` and the offsets change nothing here).
    pub fn pagesFor(s: Sheet, count: u32, opts: Options) (Error || error{ BadStart, BadUsed })!u32 {
        try s.valid();
        const free = try s.freeOnFirst(opts);
        if (count == 0) return 0;
        if (count <= free) return 1;
        // Not more than `count`, as the first sheet takes at least one.
        return @intCast((@as(u64, count) - free - 1) / s.perSheet() + 2);
    }

    /// Positions of the first sheet that get a label: those from `start` on
    /// that are not in `used`. At least one.
    fn freeOnFirst(s: Sheet, opts: Options) error{ BadStart, BadUsed }!u32 {
        const per = s.perSheet();
        if (opts.start == 0 or opts.start > per) return error.BadStart;
        var before: u32 = 0;
        var free = per - (opts.start - 1);
        for (opts.used) |u| {
            if (u <= before or u > per) return error.BadUsed;
            before = u;
            if (u >= opts.start) free -= 1;
        }
        if (free == 0) return error.BadUsed;
        return free;
    }

    /// Where label `n` (from 0) goes.
    pub fn place(s: Sheet, n: u32, opts: Options) (Error || error{ BadStart, BadUsed, BadOffset })!Place {
        try s.valid();
        const per = s.perSheet();
        const free = try s.freeOnFirst(opts);
        if (!(@abs(opts.offset_x) <= max_offset and @abs(opts.offset_y) <= max_offset)) return error.BadOffset;
        var page: u32 = 0;
        var i: u32 = undefined;
        if (n < free) {
            // The n-th free position: step over each used one up to it.
            i = opts.start - 1 + n;
            for (opts.used) |u| {
                if (u >= opts.start and u - 1 <= i) i += 1;
            }
        } else {
            const later = n - free;
            // Page `n` at the latest, so it fits.
            page = later / per + 1;
            i = later % per;
        }
        const col: u16 = @intCast(switch (opts.order) {
            .across => i % s.cols,
            .down => i / s.rows,
        });
        const row: u16 = @intCast(switch (opts.order) {
            .across => i / s.cols,
            .down => i % s.rows,
        });
        return .{
            .page = page,
            .col = col,
            .row = row,
            .x = origin(s.left, s.pitch_x, col) + opts.offset_x,
            .y = origin(s.top, s.pitch_y, row) + opts.offset_y,
        };
    }
};

/// From the sheet's margin each time, never a running sum: nothing drifts.
fn origin(margin: f64, pitch: f64, i: u16) f64 {
    return if (i == 0) margin else margin + @as(f64, @floatFromInt(i)) * pitch;
}

pub const Order = enum {
    /// Left to right, then the next row.
    across,
    /// Top to bottom, then the next column.
    down,
};

pub const Options = struct {
    /// First position used on the first sheet, 1..`perSheet`, in `order`.
    start: u32 = 1,
    /// Positions of the first sheet that are already used, any of them: each
    /// 1..`perSheet` in `order`, ascending, none twice. Labels go to the other
    /// positions from `start` on; at least one must be left (`error.BadUsed`).
    used: []const u32 = &.{},
    order: Order = .across,
    /// What the printer is off by, in mm; added to every position. A label
    /// moved this way may reach past the paper.
    offset_x: f64 = 0,
    offset_y: f64 = 0,
};

pub const Place = struct {
    /// Sheet, from 0.
    page: u32,
    col: u16,
    row: u16,
    /// Upper left corner of the label.
    x: f64,
    y: f64,
};

// ── common sheets ───────────────────────────────────────────────────────────

pub const Mark = enum {
    /// The measures are those of a published template of others (not read
    /// from the maker of the paper); see SPEC and NOTICE.
    published,
    /// Margins computed as if the block of labels were centred on the paper;
    /// the size and the pitch are nominal ones.
    computed,
};

pub const Named = struct {
    name: []const u8,
    /// Product codes the same measures are sold under.
    codes: []const u8 = "",
    sheet: Sheet,
    mark: Mark,
};

fn a4(left: f64, top: f64, width: f64, height: f64, pitch_x: f64, pitch_y: f64, cols: u16, rows: u16) Sheet {
    return .{ .left = left, .top = top, .width = width, .height = height, .pitch_x = pitch_x, .pitch_y = pitch_y, .cols = cols, .rows = rows };
}

fn letter(left: f64, top: f64, width: f64, height: f64, pitch_x: f64, pitch_y: f64, cols: u16, rows: u16) Sheet {
    var s = a4(left, top, width, height, pitch_x, pitch_y, cols, rows);
    s.paper_width = 215.9;
    s.paper_height = 279.4;
    return s;
}

/// Common A4 sheets, then US Letter ones (paper 215.9 x 279.4). None was measured on paper: print a test page and set
/// the offset before printing on stock.
pub const sheets = [_]Named{
    .{ .name = "70x36", .codes = "Zweckform 3490, Herma 4360", .mark = .published, .sheet = a4(0, 4.5, 70, 36, 70, 36, 3, 8) },
    .{ .name = "70x37", .codes = "Zweckform 3474", .mark = .computed, .sheet = a4(0, 0, 70, 37.125, 70, 37.125, 3, 8) },
    .{ .name = "70x41", .codes = "Zweckform 3481", .mark = .published, .sheet = a4(0, 5, 70, 41, 70, 41, 3, 7) },
    .{ .name = "70x42.3", .mark = .computed, .sheet = a4(0, 0.45, 70, 42.3, 70, 42.3, 3, 7) },
    .{ .name = "105x37", .codes = "Herma 4620", .mark = .published, .sheet = a4(0, 0, 105, 37.04, 105, 37.04, 2, 8) },
    .{ .name = "105x42.3", .codes = "Herma 4625", .mark = .published, .sheet = a4(0, 0, 105, 42.3, 105, 42.3, 2, 7) },
    .{ .name = "105x48", .codes = "Herma 4457", .mark = .published, .sheet = a4(0, 5.5, 105, 48, 105, 48, 2, 6) },
    .{ .name = "105x74", .mark = .computed, .sheet = a4(0, 0.5, 105, 74, 105, 74, 2, 4) },
    .{ .name = "105x148.5", .mark = .computed, .sheet = a4(0, 0, 105, 148.5, 105, 148.5, 2, 2) },
    .{ .name = "210x297", .mark = .computed, .sheet = a4(0, 0, 210, 297, 210, 297, 1, 1) },
    .{ .name = "52.5x29.7", .mark = .computed, .sheet = a4(0, 0, 52.5, 29.7, 52.5, 29.7, 4, 10) },
    .{ .name = "48.3x25.4", .codes = "Herma 4102", .mark = .published, .sheet = a4(8.5, 8.5, 48.3, 25.4, 48.3, 25.4, 4, 11) },
    .{ .name = "48.5x25.4", .codes = "Zweckform 4780", .mark = .published, .sheet = a4(8.11, 19.01, 48.5, 25.4, 48.5, 25.4, 4, 10) },
    .{ .name = "63.5x29.6", .codes = "Herma 4098", .mark = .published, .sheet = a4(7.8, 15.5, 63.5, 29.6, 66.5, 29.6, 3, 9) },
    .{ .name = "63.5x38.1", .codes = "Herma 4103", .mark = .published, .sheet = a4(6.75, 15.5, 63.5, 38.1, 66.5, 38.1, 3, 7) },
    .{ .name = "96x50.8", .codes = "Herma 4099", .mark = .published, .sheet = a4(8, 21.5, 96, 50.8, 99, 50.8, 2, 5) },
    .{ .name = "L4770", .codes = "Avery L4770, J8654, L7654", .mark = .published, .sheet = a4(10, 22, 45.7, 25.4, 48.5, 25.4, 4, 10) },
    .{ .name = "L7159", .codes = "Avery L7159", .mark = .computed, .sheet = a4(7.25, 12.9, 63.5, 33.9, 66, 33.9, 3, 8) },
    .{ .name = "L7160", .codes = "Avery L7160, J8160", .mark = .computed, .sheet = a4(7.25, 15.15, 63.5, 38.1, 66, 38.1, 3, 7) },
    .{ .name = "L7161", .codes = "Avery L7161, J8161", .mark = .published, .sheet = a4(7.41, 8.11, 63.57, 46.74, 65.93, 46.74, 3, 6) },
    .{ .name = "L7162", .codes = "Avery L7162", .mark = .published, .sheet = a4(3.99, 12.98, 99.1, 33.9, 102.48, 33.9, 2, 8) },
    .{ .name = "L7163", .codes = "Avery L7163", .mark = .computed, .sheet = a4(4.65, 15.15, 99.1, 38.1, 101.6, 38.1, 2, 7) },
    .{ .name = "L7164", .codes = "Avery L7164, J8164", .mark = .published, .sheet = a4(7.35, 3.53, 63.5, 71.98, 66, 71.98, 3, 4) },
    .{ .name = "L7165", .codes = "Avery L7165, J8165", .mark = .published, .sheet = a4(4.67, 13.04, 99.06, 67.73, 101.64, 67.73, 2, 4) },
    .{ .name = "L7169", .codes = "Avery L7169", .mark = .published, .sheet = a4(5.01, 7.06, 99.1, 138.99, 101.49, 138.99, 2, 2) },
    .{ .name = "L7651", .codes = "Avery L7651, L8651, J8651", .mark = .published, .sheet = a4(4.7, 10.9, 38.1, 21.2, 40.6, 21.2, 5, 13) },
    // US Letter, in inches times 25.4.
    .{ .name = "5160", .codes = "Avery 5160, 5260, 8160", .mark = .published, .sheet = letter(4.7625, 12.7, 66.675, 25.4, 69.85, 25.4, 3, 10) },
    .{ .name = "5161", .codes = "Avery 5161, 5261, 8161", .mark = .published, .sheet = letter(3.96875, 12.7, 101.6, 25.4, 106.3625, 25.4, 2, 10) },
    .{ .name = "5163", .codes = "Avery 5163, 5263, 8163", .mark = .published, .sheet = letter(3.96875, 12.7, 101.6, 50.8, 106.3625, 50.8, 2, 5) },
    .{ .name = "5164", .codes = "Avery 5164, 5264, 8164", .mark = .published, .sheet = letter(3.96875, 12.7, 101.6, 254.0 / 3.0, 106.3625, 254.0 / 3.0, 2, 3) },
    .{ .name = "5167", .codes = "Avery 5167, 5267, 8167", .mark = .published, .sheet = letter(7.14375, 12.7, 44.45, 12.7, 52.3875, 12.7, 4, 20) },
};

/// The sheet of this `name` in `sheets`.
pub fn find(name: []const u8) ?Named {
    for (sheets) |s| {
        if (std.mem.eql(u8, s.name, name)) return s;
    }
    return null;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test {
    _ = @import("fuzz_test.zig");
}

fn isLetter(s: Named) bool {
    return s.sheet.paper_width == 215.9;
}

test "every built-in sheet is valid, on A4 or US Letter, and has its own name" {
    var us: usize = 0;
    for (sheets, 0..) |s, i| {
        try s.sheet.valid();
        us += @intFromBool(isLetter(s));
        try testing.expectEqual(@as(f64, if (isLetter(s)) 279.4 else 297), s.sheet.paper_height);
        if (!isLetter(s)) try testing.expectEqual(@as(f64, 210), s.sheet.paper_width);
        try testing.expectEqualStrings(s.name, find(s.name).?.name);
        for (sheets[0..i]) |other| try testing.expect(!std.mem.eql(u8, s.name, other.name));
    }
    try testing.expectEqual(@as(usize, 5), us);
    try testing.expectEqual(@as(?Named, null), find("70x99"));
}

test "a computed margin is the centred one" {
    for (sheets) |s| {
        if (s.mark != .computed) continue;
        const sh = s.sheet;
        const right = sh.paper_width - (origin(sh.left, sh.pitch_x, sh.cols - 1) + sh.width);
        const bottom = sh.paper_height - (origin(sh.top, sh.pitch_y, sh.rows - 1) + sh.height);
        try testing.expectApproxEqAbs(sh.left, right, 0.0051);
        try testing.expectApproxEqAbs(sh.top, bottom, 0.0051);
    }
}

test "a published sheet has the measures of its template" {
    // From the XML of the gLabels templates named in SPEC, converted to mm.
    const templates = [_]struct { name: []const u8, part: []const u8, sheet: Sheet }{
        .{ .name = "70x36", .part = "Herma 4360", .sheet = a4(0.000, 4.500, 70.000, 36.000, 70.000, 36.000, 3, 8) },
        .{ .name = "70x41", .part = "Zweckform 3481", .sheet = a4(0.000, 5.000, 70.000, 41.000, 70.000, 41.000, 3, 7) },
        .{ .name = "105x37", .part = "Herma 4620", .sheet = a4(0.000, 0.000, 105.128, 37.042, 105.128, 37.042, 2, 8) },
        .{ .name = "105x42.3", .part = "Herma 4625", .sheet = a4(0.000, 0.000, 105.000, 42.300, 105.000, 42.300, 2, 7) },
        .{ .name = "105x48", .part = "Herma 4457", .sheet = a4(0.000, 5.500, 105.000, 48.000, 105.000, 48.000, 2, 6) },
        .{ .name = "48.3x25.4", .part = "Herma 4102", .sheet = a4(8.500, 8.500, 48.300, 25.400, 48.300, 25.400, 4, 11) },
        .{ .name = "48.5x25.4", .part = "Zweckform 4780", .sheet = a4(8.114, 19.011, 48.500, 25.400, 48.500, 25.400, 4, 10) },
        .{ .name = "63.5x29.6", .part = "Herma 4098", .sheet = a4(7.800, 15.500, 63.500, 29.600, 66.500, 29.600, 3, 9) },
        .{ .name = "63.5x38.1", .part = "Herma 4103", .sheet = a4(6.750, 15.500, 63.500, 38.100, 66.500, 38.100, 3, 7) },
        .{ .name = "96x50.8", .part = "Herma 4099", .sheet = a4(8.000, 21.500, 96.000, 50.800, 99.000, 50.800, 2, 5) },
        .{ .name = "L4770", .part = "Avery L4770", .sheet = a4(10.000, 22.000, 45.700, 25.400, 48.500, 25.400, 4, 10) },
        .{ .name = "L7161", .part = "Avery L7161", .sheet = a4(7.408, 8.114, 63.571, 46.778, 65.934, 46.743, 3, 6) },
        .{ .name = "L7162", .part = "Avery L7162", .sheet = a4(3.986, 12.982, 99.095, 33.902, 102.482, 33.902, 2, 8) },
        .{ .name = "L7164", .part = "Avery L7164", .sheet = a4(7.352, 3.528, 63.500, 71.980, 65.998, 71.980, 3, 4) },
        .{ .name = "L7165", .part = "Avery 7165", .sheet = a4(4.670, 13.040, 99.060, 67.730, 101.640, 67.730, 2, 4) },
        .{ .name = "L7169", .part = "Avery L7169", .sheet = a4(5.009, 7.056, 99.095, 138.994, 101.494, 138.994, 2, 2) },
        .{ .name = "L7651", .part = "Avery 8651", .sheet = a4(4.699, 10.901, 38.100, 21.198, 40.601, 21.198, 5, 13) },
    };
    var published: usize = 0;
    for (sheets) |s| published += @intFromBool(s.mark == .published and !isLetter(s));
    try testing.expectEqual(templates.len, published);
    for (templates) |t| {
        errdefer std.debug.print("{s} ({s})\n", .{ t.name, t.part });
        const s = find(t.name).?;
        try testing.expectEqual(Mark.published, s.mark);
        var want = t.sheet;
        // Two labels of the template's width are wider than the paper.
        if (std.mem.eql(u8, t.name, "105x37")) {
            want.width = 105;
            want.pitch_x = 105;
        }
        // The template's labels are higher than their pitch.
        if (std.mem.eql(u8, t.name, "L7161")) want.height = want.pitch_y;
        inline for (.{ "left", "top", "width", "height", "pitch_x", "pitch_y" }) |field|
            try testing.expectApproxEqAbs(@field(want, field), @field(s.sheet, field), 0.0051);
        try testing.expectEqual(want.cols, s.sheet.cols);
        try testing.expectEqual(want.rows, s.sheet.rows);
    }
}

test "a US Letter sheet has the measures two sources agree on" {
    // Millimetres of the LibreOffice label list (rounded there to 0.01 and, for
    // one margin, to a thousandth of an inch) and inches of the second source
    // (SPEC names both), converted.
    const inch = 25.4;
    const Entry = struct { name: []const u8, sheet: Sheet };
    const lo_office = [_]Entry{
        .{ .name = "5160", .sheet = letter(4.78, 12.70, 66.68, 25.40, 69.85, 25.40, 3, 10) },
        .{ .name = "5161", .sheet = letter(3.96, 12.70, 101.60, 25.40, 106.36, 25.40, 2, 10) },
        .{ .name = "5163", .sheet = letter(3.96, 12.70, 101.60, 50.80, 106.36, 50.80, 2, 5) },
        .{ .name = "5164", .sheet = letter(3.96, 12.70, 101.60, 84.67, 106.36, 84.67, 2, 3) },
        .{ .name = "5167", .sheet = letter(7.14, 12.70, 44.45, 12.70, 52.40, 12.70, 4, 20) },
    };
    const second = [_]Entry{
        .{ .name = "5160", .sheet = letter(0.1875 * inch, 0.5 * inch, 2.625 * inch, inch, 2.75 * inch, inch, 3, 10) },
        .{ .name = "5161", .sheet = letter(0.15625 * inch, 0.5 * inch, 4 * inch, inch, 4.1875 * inch, inch, 2, 10) },
        .{ .name = "5163", .sheet = letter(0.15625 * inch, 0.5 * inch, 4 * inch, 2 * inch, 4.1875 * inch, 2 * inch, 2, 5) },
        .{ .name = "5164", .sheet = letter(0.15625 * inch, 0.5 * inch, 4 * inch, 3.333333333 * inch, 4.1875 * inch, 3.333333333 * inch, 2, 3) },
        .{ .name = "5167", .sheet = letter(0.28125 * inch, 0.5 * inch, 1.75 * inch, 0.5 * inch, 2.0625 * inch, 0.5 * inch, 4, 20) },
    };
    for (lo_office ++ second) |source| {
        const want = source.sheet;
        const s = find(source.name).?;
        try testing.expectEqual(Mark.published, s.mark);
        inline for (.{ "left", "top", "width", "height", "pitch_x", "pitch_y" }) |field|
            try testing.expectApproxEqAbs(@field(want, field), @field(s.sheet, field), 0.018);
        try testing.expectEqual(want.cols, s.sheet.cols);
        try testing.expectEqual(want.rows, s.sheet.rows);
    }
}

test "the last label of sheets with their own margins and gaps" {
    // Catches a pitch or margin put in the wrong column of the table.
    for ([_]struct { []const u8, f64, f64 }{
        .{ "48.3x25.4", 153.4, 262.5 },
        .{ "63.5x29.6", 140.8, 252.3 },
        .{ "96x50.8", 107, 224.7 },
        .{ "L7162", 106.47, 250.28 },
        .{ "L7169", 106.5, 146.05 },
    }) |want| {
        const s = find(want[0]).?.sheet;
        const p = try s.place(s.perSheet() - 1, .{});
        try testing.expectApproxEqAbs(want[1], p.x, 1e-9);
        try testing.expectApproxEqAbs(want[2], p.y, 1e-9);
    }
}

test "place: across and down, over to the next sheet" {
    const s = find("70x37").?.sheet;
    try testing.expectEqual(Place{ .page = 0, .col = 1, .row = 0, .x = 70, .y = 0 }, try s.place(1, .{}));
    try testing.expectEqual(Place{ .page = 0, .col = 0, .row = 1, .x = 0, .y = 37.125 }, try s.place(3, .{}));
    try testing.expectEqual(Place{ .page = 0, .col = 0, .row = 1, .x = 0, .y = 37.125 }, try s.place(1, .{ .order = .down }));
    try testing.expectEqual(Place{ .page = 0, .col = 1, .row = 0, .x = 70, .y = 0 }, try s.place(8, .{ .order = .down }));
    try testing.expectEqual(Place{ .page = 1, .col = 0, .row = 0, .x = 0, .y = 0 }, try s.place(24, .{}));
}

test "place: start position counts only on the first sheet; 1, last, past the last" {
    const s = find("70x37").?.sheet;
    const last = try s.place(0, .{ .start = 24 });
    try testing.expectEqual(@as(u16, 2), last.col);
    try testing.expectEqual(@as(u16, 7), last.row);
    const next = try s.place(1, .{ .start = 24 });
    try testing.expectEqual(Place{ .page = 1, .col = 0, .row = 0, .x = 0, .y = 0 }, next);
    try testing.expectError(error.BadStart, s.place(0, .{ .start = 25 }));
    try testing.expectError(error.BadStart, s.place(0, .{ .start = 0 }));
    try testing.expectError(error.BadStart, s.pages(1, 25));
    try testing.expectError(error.BadStart, s.pages(1, 0));
}

test "pages: none for no labels, a full sheet is one, one more is two" {
    const s = find("70x37").?.sheet;
    try testing.expectEqual(@as(u32, 0), try s.pages(0, 7));
    try testing.expectEqual(@as(u32, 1), try s.pages(24, 1));
    try testing.expectEqual(@as(u32, 2), try s.pages(25, 1));
    try testing.expectEqual(@as(u32, 2), try s.pages(24, 2));
    const one = find("210x297").?.sheet;
    const most = std.math.maxInt(u32);
    try testing.expectEqual(@as(u32, most), try one.pages(most, 1));
    try testing.expectEqual(@as(u32, most - 1), (try one.place(most - 1, .{})).page);
    try testing.expectEqual((try s.pages(most, 24)) - 1, (try s.place(most - 1, .{ .start = 24 })).page);
}

test "offsets move every label; more than the limit or not a number is refused" {
    const s = find("48.5x25.4").?.sheet;
    const p = try s.place(0, .{ .offset_x = -1.5, .offset_y = 2 });
    try testing.expectApproxEqAbs(@as(f64, 6.61), p.x, 1e-9);
    try testing.expectApproxEqAbs(@as(f64, 21.01), p.y, 1e-9);
    _ = try s.place(0, .{ .offset_x = -10, .offset_y = 10 });
    try testing.expectError(error.BadOffset, s.place(0, .{ .offset_x = 10.5 }));
    try testing.expectError(error.BadOffset, s.place(0, .{ .offset_y = std.math.nan(f64) }));
}

test "no drift: row 13 is the margin plus twelve pitches" {
    const s = find("L7651").?.sheet;
    const p = try s.place(64, .{});
    try testing.expectEqual(@as(u16, 12), p.row);
    try testing.expectEqual(s.top + 12.0 * s.pitch_y, p.y);
}

test "valid: each fault has its error" {
    const good: Sheet = .{ .left = 5, .top = 5, .width = 50, .height = 20, .pitch_x = 50, .pitch_y = 22, .cols = 4, .rows = 10 };
    try good.valid();
    var s = good;
    s.width = 0;
    try testing.expectError(error.BadSize, s.valid());
    s = good;
    s.left = -1;
    try testing.expectError(error.BadSize, s.valid());
    s = good;
    s.pitch_y = std.math.inf(f64);
    try testing.expectError(error.NotFinite, s.valid());
    s = good;
    s.cols = 0;
    try testing.expectError(error.BadCount, s.valid());
    try testing.expectError(error.BadCount, s.pages(1, 1));
    try testing.expectError(error.BadCount, s.place(0, .{}));
    s = good;
    s.rows = max_across + 1;
    try testing.expectError(error.BadCount, s.valid());
    s = good;
    s.pitch_x = 49;
    try testing.expectError(error.Overlap, s.valid());
    // Labels thinner than the slack: the pitch still has to go forwards.
    s = good;
    s.width = 0.0005;
    s.pitch_x = -0.0004;
    try testing.expectError(error.Overlap, s.valid());
    s.pitch_x = 0;
    try testing.expectError(error.Overlap, s.valid());
    s = good;
    s.height = 0.0005;
    s.pitch_y = -0.0004;
    try testing.expectError(error.Overlap, s.valid());
    s.pitch_y = 0;
    try testing.expectError(error.Overlap, s.valid());
    s = good;
    s.cols = 5;
    try testing.expectError(error.OffPaper, s.valid());
    s = good;
    s.top = 80;
    try testing.expectError(error.OffPaper, s.valid());
    s = good;
    s.cols = 1;
    s.pitch_x = 0;
    try s.valid();
}

test "valid: every size, margin and count is checked; a thousandth of a mm is forgiven" {
    const good: Sheet = .{ .left = 5, .top = 5, .width = 50, .height = 20, .pitch_x = 50, .pitch_y = 22, .cols = 4, .rows = 10 };
    const Case = struct { []const u8, f64, Error };
    for ([_]Case{
        .{ "height", 0, error.BadSize },
        .{ "paper_width", 0, error.BadSize },
        .{ "paper_height", 0, error.BadSize },
        .{ "top", -1, error.BadSize },
    }) |c| {
        var s = good;
        inline for (.{ "height", "paper_width", "paper_height", "top" }) |name| {
            if (std.mem.eql(u8, c[0], name)) @field(s, name) = c[1];
        }
        try testing.expectError(c[2], s.valid());
    }
    var s = good;
    s.rows = 0;
    try testing.expectError(error.BadCount, s.valid());
    s = good;
    s.width = 1;
    s.pitch_x = 1;
    s.cols = max_across + 1;
    try testing.expectError(error.BadCount, s.valid());
    // Just under the size of a label is still no overlap.
    s = good;
    s.pitch_x = 49.9995;
    s.pitch_y = 19.9995;
    try s.valid();
    // One row: its pitch is not read.
    s = good;
    s.rows = 1;
    s.pitch_y = 0;
    try s.valid();
    // Just past the paper is still on it.
    s = good;
    s.paper_width = 5 + 3 * 50 + 50 - 0.0005;
    s.paper_height = 5 + 9 * 22 + 20 - 0.0005;
    try s.valid();
    s.paper_width -= 0.001;
    try testing.expectError(error.OffPaper, s.valid());
}

test "used positions: labels take the free ones, then whole sheets" {
    const s = find("70x37").?.sheet; // 3 x 8
    const used = [_]u32{ 1, 3, 4, 24 };
    const at = struct {
        fn f(sh: Sheet, n: u32, o: Options) !struct { u32, u32 } {
            const p = try sh.place(n, o);
            return .{ p.page, @as(u32, p.row) * sh.cols + p.col + 1 };
        }
    }.f;
    const o: Options = .{ .used = &used };
    try testing.expectEqual(.{ @as(u32, 0), @as(u32, 2) }, try at(s, 0, o));
    try testing.expectEqual(.{ @as(u32, 0), @as(u32, 5) }, try at(s, 1, o));
    try testing.expectEqual(.{ @as(u32, 0), @as(u32, 23) }, try at(s, 19, o));
    try testing.expectEqual(.{ @as(u32, 1), @as(u32, 1) }, try at(s, 20, o));
    try testing.expectEqual(.{ @as(u32, 1), @as(u32, 24) }, try at(s, 43, o));
    try testing.expectEqual(.{ @as(u32, 2), @as(u32, 1) }, try at(s, 44, o));
    try testing.expectEqual(@as(u32, 0), try s.pagesFor(0, o));
    try testing.expectEqual(@as(u32, 1), try s.pagesFor(20, o));
    try testing.expectEqual(@as(u32, 2), try s.pagesFor(21, o));
    try testing.expectEqual(@as(u32, 2), try s.pagesFor(44, o));
    try testing.expectEqual(@as(u32, 3), try s.pagesFor(45, o));
    // With a start: used positions before it change nothing.
    const later: Options = .{ .used = &used, .start = 4 };
    try testing.expectEqual(.{ @as(u32, 0), @as(u32, 5) }, try at(s, 0, later));
    try testing.expectEqual(@as(u32, 2), try s.pagesFor(20, later));
    // Down the columns, the positions are counted in that order.
    const down = try s.place(0, .{ .used = &.{ 1, 2 }, .order = .down });
    try testing.expectEqual(@as(u16, 2), down.row);
    try testing.expectEqual(@as(u16, 0), down.col);
}

test "used positions: ascending, inside the sheet, one left" {
    const s = find("105x148.5").?.sheet; // 2 x 2
    for ([_][]const u32{ &.{0}, &.{5}, &.{ 2, 2 }, &.{ 3, 2 }, &.{ 1, 2, 3, 4 } }) |used| {
        try testing.expectError(error.BadUsed, s.place(0, .{ .used = used }));
        try testing.expectError(error.BadUsed, s.pagesFor(1, .{ .used = used }));
    }
    try testing.expectError(error.BadUsed, s.place(0, .{ .start = 3, .used = &.{ 3, 4 } }));
    _ = try s.place(0, .{ .start = 3, .used = &.{ 1, 2 } });
    try testing.expectError(error.BadStart, s.pagesFor(1, .{ .start = 5 }));
}
