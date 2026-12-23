// SPDX-License-Identifier: MIT
// The layout of styles.xml follows XlsxWriter (BSD-2-Clause, commit
// 6cb4444f8b38c2fe0a8b7668bb7e94d8f57113b3); see ../NOTICE.

//! The styles of a workbook, each distinct one stored once.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const text = @import("text.zig");

pub const NumberFormat = union(enum) {
    general,
    /// A format every spreadsheet knows by number, shown as the reader's
    /// locale has it: 4 is `#,##0.00`, 9 `0%`, 14 a date, 22 a date with time.
    builtin: u8,
    /// A format code, always in US syntax (`,` groups, `.` decimals).
    code: []const u8,
};

pub const Style = struct {
    /// `general` on a cell with a date or a time becomes the built-in one.
    format: NumberFormat = .general,
    bold: bool = false,
    /// Struck through.
    strike: bool = false,
    /// Null: on for a text with a line break.
    wrap: ?bool = null,
    /// Steps of indentation, at most 250.
    indent: u8 = 0,
    /// Makes Excel treat the text as typed after an apostrophe. Null: on for a
    /// text that would be a formula if typed (`csvsafe`).
    quote_prefix: ?bool = null,
};

pub const StyleId = enum(u16) { default = 0, _ };

/// Cell formats Excel takes.
pub const max_styles = 65_490;
pub const first_custom_format = 164;

pub const Error = Allocator.Error || error{ TooManyStyles, BadStyle };

pub const Temporal = enum(u2) { none = 0, date = 1, time = 2, datetime = 3 };

/// What a cell's own content adds to the style it was given.
pub const Traits = struct {
    quote: bool = false,
    wrap: bool = false,
    link: bool = false,
    temporal: Temporal = .none,

    fn index(t: Traits) usize {
        return @as(usize, @intFromBool(t.quote)) | @as(usize, @intFromBool(t.wrap)) << 1 |
            @as(usize, @intFromBool(t.link)) << 2 | @as(usize, @backingInt(t.temporal)) << 3;
    }
};

/// One `<xf>`.
const Xf = struct {
    format: u16 = 0,
    font: u8 = 0,
    wrap: bool = false,
    indent: u8 = 0,
    quote: bool = false,
};

// A font's number is the sum of what it has: all eight are always written.
const font_bold = 1;
const font_link = 2;
const font_strike = 4;
const font_count = 8;

const fonts = blk: {
    var list: []const u8 = std.fmt.comptimePrint("<fonts count=\"{d}\">", .{font_count});
    for (0..font_count) |i| {
        list = list ++ "<font>" ++
            (if (i & font_bold != 0) "<b/>" else "") ++
            (if (i & font_strike != 0) "<strike/>" else "") ++
            (if (i & font_link != 0) "<u/>" else "") ++
            "<sz val=\"11\"/>" ++
            (if (i & font_link != 0) "<color rgb=\"FF0563C1\"/>" else "") ++
            "<name val=\"Calibri\"/><family val=\"2\"/></font>";
    }
    break :blk list ++ "</fonts>";
};

const unresolved = std.math.maxInt(u16);

/// A style as asked for.
const Asked = struct { xf: Xf, wrap: ?bool, quote: ?bool };

/// The `<xf>` of each kind of content met so far.
const Variants = [32]u16;

pub const Styles = struct {
    xfs: std.AutoArrayHashMapUnmanaged(Xf, void) = .empty,
    /// Custom format codes, owned; the index is the id less 164.
    codes: std.StringArrayHashMapUnmanaged(void) = .empty,
    /// The index is the `StyleId`.
    asked: std.AutoArrayHashMapUnmanaged(Asked, Variants) = .empty,

    pub fn init(gpa: Allocator) Error!Styles {
        var s: Styles = .{};
        errdefer s.deinit(gpa);
        _ = try s.add(gpa, .{});
        // The first `<xf>` is what a cell without `s=` has.
        _ = try s.resolve(gpa, .default, .{});
        return s;
    }

    pub fn deinit(s: *Styles, gpa: Allocator) void {
        for (s.codes.keys()) |k| gpa.free(k);
        s.codes.deinit(gpa);
        s.xfs.deinit(gpa);
        s.asked.deinit(gpa);
    }

    fn formatId(s: *Styles, gpa: Allocator, f: NumberFormat) Error!u16 {
        switch (f) {
            .general => return 0,
            .builtin => |n| {
                if (n >= first_custom_format) return error.BadStyle;
                return n;
            },
            .code => |c| {
                if (c.len == 0 or c.len > 255 or !text.isPlain(c) or text.hasEscape(c)) return error.BadStyle;
                if (s.codes.getIndex(c)) |i| return @intCast(first_custom_format + i);
                if (s.codes.count() >= max_styles - first_custom_format) return error.TooManyStyles;
                const owned = try gpa.dupe(u8, c);
                errdefer gpa.free(owned);
                try s.codes.put(gpa, owned, {});
                return @intCast(first_custom_format + s.codes.count() - 1);
            },
        }
    }

    fn xfIndex(s: *Styles, gpa: Allocator, xf: Xf) Error!u16 {
        if (s.xfs.getIndex(xf)) |i| return @intCast(i);
        if (s.xfs.count() >= max_styles) return error.TooManyStyles;
        try s.xfs.put(gpa, xf, {});
        return @intCast(s.xfs.count() - 1);
    }

    /// The handle of a style; equal styles give equal handles.
    pub fn add(s: *Styles, gpa: Allocator, style: Style) Error!StyleId {
        if (style.indent > 250) return error.BadStyle;
        const a: Asked = .{
            .xf = .{
                .format = try s.formatId(gpa, style.format),
                .font = @as(u8, if (style.bold) font_bold else 0) | @as(u8, if (style.strike) font_strike else 0),
                .indent = style.indent,
            },
            .wrap = style.wrap,
            .quote = style.quote_prefix,
        };
        if (s.asked.getIndex(a)) |i| return @fromBackingInt(@as(u16, @intCast(i)));
        if (s.asked.count() >= max_styles) return error.TooManyStyles;
        try s.asked.put(gpa, a, @splat(unresolved));
        return @fromBackingInt(@as(u16, @intCast(s.asked.count() - 1)));
    }

    /// The `s=` of a cell with this style and this content.
    pub fn resolve(s: *Styles, gpa: Allocator, id: StyleId, t: Traits) Error!u16 {
        const i = @backingInt(id);
        if (i >= s.asked.count()) return error.BadStyle;
        const a = s.asked.keys()[i];
        const slot = &s.asked.values()[i][t.index()];
        if (slot.* != unresolved) return slot.*;
        var xf = a.xf;
        xf.wrap = a.wrap orelse t.wrap;
        xf.quote = a.quote orelse t.quote;
        if (t.link) xf.font |= font_link;
        if (xf.format == 0) xf.format = switch (t.temporal) {
            .none => 0,
            .date => 14,
            .time => 21,
            .datetime => 22,
        };
        slot.* = try s.xfIndex(gpa, xf);
        return slot.*;
    }

    /// `xl/styles.xml`.
    pub fn write(s: *const Styles, w: *Writer) Writer.Error!void {
        try w.writeAll("<styleSheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\">");
        if (s.codes.count() != 0) {
            try w.print("<numFmts count=\"{d}\">", .{s.codes.count()});
            for (s.codes.keys(), 0..) |code, i| {
                try w.print("<numFmt numFmtId=\"{d}\" formatCode=\"", .{first_custom_format + i});
                try text.writeXml(w, code);
                try w.writeAll("\"/>");
            }
            try w.writeAll("</numFmts>");
        }
        try w.writeAll(fonts ++
            "<fills count=\"2\"><fill><patternFill patternType=\"none\"/></fill><fill><patternFill patternType=\"gray125\"/></fill></fills>" ++
            "<borders count=\"1\"><border><left/><right/><top/><bottom/><diagonal/></border></borders>" ++
            "<cellStyleXfs count=\"1\"><xf numFmtId=\"0\" fontId=\"0\" fillId=\"0\" borderId=\"0\"/></cellStyleXfs>");
        try w.print("<cellXfs count=\"{d}\">", .{s.xfs.count()});
        for (s.xfs.keys()) |xf| {
            try w.print("<xf numFmtId=\"{d}\" fontId=\"{d}\" fillId=\"0\" borderId=\"0\" xfId=\"0\"", .{ xf.format, xf.font });
            if (xf.quote) try w.writeAll(" quotePrefix=\"1\"");
            if (xf.format != 0) try w.writeAll(" applyNumberFormat=\"1\"");
            if (xf.font != 0) try w.writeAll(" applyFont=\"1\"");
            if (!xf.wrap and xf.indent == 0) {
                try w.writeAll("/>");
                continue;
            }
            try w.writeAll(" applyAlignment=\"1\"><alignment");
            // Excel ignores an indent without a horizontal alignment.
            if (xf.indent != 0) try w.print(" horizontal=\"left\" indent=\"{d}\"", .{xf.indent});
            if (xf.wrap) try w.writeAll(" wrapText=\"1\"");
            try w.writeAll("/></xf>");
        }
        try w.writeAll("</cellXfs><cellStyles count=\"1\"><cellStyle name=\"Normal\" xfId=\"0\" builtinId=\"0\"/></cellStyles></styleSheet>");
    }
};

test "equal styles are stored once, and so are equal codes" {
    const gpa = std.testing.allocator;
    var s = try Styles.init(gpa);
    defer s.deinit(gpa);
    const a = try s.add(gpa, .{ .format = .{ .code = "0.000" } });
    const b = try s.add(gpa, .{ .format = .{ .code = "0.000" } });
    const c = try s.add(gpa, .{ .format = .{ .code = "0.000" }, .bold = true });
    try std.testing.expectEqual(a, b);
    try std.testing.expect(a != c);
    try std.testing.expectEqual(StyleId.default, try s.add(gpa, .{}));
    try std.testing.expectEqual(@as(usize, 1), s.codes.count());
    // Nothing is stored until a cell uses it.
    try std.testing.expectEqual(@as(usize, 1), s.xfs.count());
    const x = try s.resolve(gpa, a, .{});
    try std.testing.expectEqual(x, try s.resolve(gpa, b, .{}));
    try std.testing.expectEqual(@as(usize, 2), s.xfs.count());
}

test "content adds to a style only where the style leaves it open" {
    const gpa = std.testing.allocator;
    var s = try Styles.init(gpa);
    defer s.deinit(gpa);
    const off = try s.add(gpa, .{ .wrap = false, .quote_prefix = false, .format = .{ .builtin = 4 } });
    const plain = try s.resolve(gpa, off, .{});
    try std.testing.expectEqual(plain, try s.resolve(gpa, off, .{ .wrap = true, .quote = true }));
    // A format of its own wins over the date's.
    try std.testing.expectEqual(plain, try s.resolve(gpa, off, .{ .temporal = .date }));
    try std.testing.expect(try s.resolve(gpa, .default, .{ .temporal = .date }) !=
        try s.resolve(gpa, .default, .{ .temporal = .datetime }));
    try std.testing.expectError(error.BadStyle, s.resolve(gpa, @fromBackingInt(99), .{}));
    const long: [256]u8 = @splat('0');
    for ([_][]const u8{ "a\nb", "", &long }) |code| try std.testing.expectError(error.BadStyle, s.add(gpa, .{ .format = .{ .code = code } }));
    _ = try s.add(gpa, .{ .format = .{ .code = long[1..] } });
    _ = try s.add(gpa, .{ .indent = 250 });
    try std.testing.expectError(error.BadStyle, s.add(gpa, .{ .indent = 251 }));
    try std.testing.expectError(error.BadStyle, s.add(gpa, .{ .format = .{ .builtin = 164 } }));
}

test "as many styles as Excel takes, and no more" {
    const gpa = std.testing.allocator;
    var s = try Styles.init(gpa);
    defer s.deinit(gpa);
    const nth = struct {
        fn nth(i: usize) Style {
            return .{ .format = .{ .builtin = @intCast(i % 164) }, .indent = @intCast(i / 164 % 250), .bold = i >= 164 * 250 };
        }
    }.nth;
    // Two cell formats for each style, until there are too many of them.
    var i: usize = 1;
    while (true) : (i += 1) {
        const id = try s.add(gpa, nth(i));
        _ = s.resolve(gpa, id, .{}) catch |e| break try std.testing.expectEqual(error.TooManyStyles, e);
        _ = s.resolve(gpa, id, .{ .link = true }) catch |e| break try std.testing.expectEqual(error.TooManyStyles, e);
    }
    try std.testing.expectEqual(@as(usize, max_styles), s.xfs.count());
    while (true) : (i += 1) _ = s.add(gpa, nth(i)) catch |e| break try std.testing.expectEqual(error.TooManyStyles, e);
    try std.testing.expectEqual(@as(usize, max_styles), s.asked.count());

    var codes = try Styles.init(gpa);
    defer codes.deinit(gpa);
    var buf: [16]u8 = undefined;
    for (0..max_styles - first_custom_format) |n| _ = try codes.formatId(gpa, .{ .code = try std.mem.print(&buf, "0.{d}", .{n}) });
    try std.testing.expectError(error.TooManyStyles, codes.formatId(gpa, .{ .code = "0" }));
    try std.testing.expectEqual(max_styles - 1, try codes.formatId(gpa, .{ .code = buf[0..7] }));
}

test "a font's number names what it has, struck through included" {
    const gpa = std.testing.allocator;
    var s = try Styles.init(gpa);
    defer s.deinit(gpa);
    const struck = try s.add(gpa, .{ .strike = true });
    try std.testing.expect(struck != try s.add(gpa, .{}));
    const all = try s.add(gpa, .{ .strike = true, .bold = true });
    // resolved first: it may move the list
    const one = try s.resolve(gpa, struck, .{});
    const three = try s.resolve(gpa, all, .{ .link = true });
    try std.testing.expectEqual(font_strike, s.xfs.keys()[one].font);
    try std.testing.expectEqual(font_bold + font_strike + font_link, s.xfs.keys()[three].font);

    var out: Writer.Allocating = .init(gpa);
    defer out.deinit();
    try s.write(&out.writer);
    const xml = out.written();
    const from = std.mem.find(u8, xml, "<fonts count=\"8\">").?;
    const to = std.mem.find(u8, xml, "</fonts>").?;
    var it = std.mem.splitSequence(u8, xml[from..to], "<font>");
    _ = it.next();
    var i: usize = 0;
    while (it.next()) |font| : (i += 1) {
        try std.testing.expectEqual(i & font_bold != 0, std.mem.find(u8, font, "<b/>") != null);
        try std.testing.expectEqual(i & font_strike != 0, std.mem.find(u8, font, "<strike/>") != null);
        try std.testing.expectEqual(i & font_link != 0, std.mem.find(u8, font, "<u/>") != null);
    }
    try std.testing.expectEqual(@as(usize, font_count), i);
}
