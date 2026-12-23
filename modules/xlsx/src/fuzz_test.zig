// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses (`XLSX_FUZZ=<runs>[,<seed>]`, testkit's driver).
//!
//! `xlsx-text`: any valid UTF-8 written as a cell's text and read back by a
//! decoder of our own that works left to right. `xlsx-row`: any cells, hostile
//! strings among them; the writer takes or refuses them, an XML parser reads every
//! part, a taken row has its cells and a refused one left nothing. Those of the
//! reader are in `fuzz_read_test.zig`.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const xml = @import("xml");
const readPart = @import("writer_test.zig").readPart;
const text = @import("text.zig");
const cell = @import("cell.zig");
const writer = @import("writer.zig");
const read = @import("fuzz_read_test.zig");
const fuzz_driver = testkit.fuzz.driver;

/// Pieces the escaping is about, so that they meet often.
const pieces = [_][]const u8{
    "_",    "_x",   "x",  "0",        "4",  "1", "A",        "f",        "_x005F_",   "_x0041",
    "\x00", "\x01", "\t", "\n",       "\r", "&", "<",        ">",        "\"",        "'",
    " ",    ";",
    "é",
    "€",
    "%",    "#",    "%4", "https://", "=",  "-", "\u{FFFE}", "\u{FFFF}", "\u{1F600}", "]]>",
};

pub fn draw(comptime S: type, src: *S, buf: []u8) []u8 {
    var n: usize = 0;
    for (0..src.index(24)) |_| {
        const p = pieces[src.index(pieces.len)];
        if (n + p.len > buf.len) break;
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

/// `parseInt` would take a `_` between the digits.
fn hex4(s: *const [4]u8) ?u16 {
    for (s) |c| if (!std.ascii.isHex(c)) return null;
    return std.fmt.parseInt(u16, s, 16) catch unreachable;
}

/// What a reader of the content of `<t>` gets.
fn decode(gpa: std.mem.Allocator, xml_text: []const u8, out: *std.ArrayList(u8)) !void {
    var i: usize = 0;
    while (i < xml_text.len) {
        const c = xml_text[i];
        try testing.expect(c >= 0x20 or c == '\t' or c == '\n');
        try testing.expect(c != '<');
        // Not in XML: only as an escape.
        try testing.expect(!std.mem.startsWith(u8, xml_text[i..], "\u{FFFE}") and !std.mem.startsWith(u8, xml_text[i..], "\u{FFFF}"));
        if (c == '&') {
            const entities = [_]struct { []const u8, u8 }{ .{ "&amp;", '&' }, .{ "&lt;", '<' }, .{ "&gt;", '>' } };
            for (entities) |e| {
                if (std.mem.startsWith(u8, xml_text[i..], e[0])) {
                    try out.append(gpa, e[1]);
                    i += e[0].len;
                    break;
                }
            } else return error.BareAmpersand;
        } else if (c == '_' and i + 7 <= xml_text.len and xml_text[i + 1] == 'x' and xml_text[i + 6] == '_') {
            if (hex4(xml_text[i + 2 ..][0..4])) |code| {
                var u: [3]u8 = undefined;
                const len = try std.unicode.utf8Encode(code, &u);
                try out.appendSlice(gpa, u[0..len]);
                i += 7;
            } else {
                try out.append(gpa, '_');
                i += 1;
            }
        } else {
            try out.append(gpa, c);
            i += 1;
        }
    }
}

pub fn textTarget(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [160]u8 = undefined;
    const s = draw(S, src, &buf);
    var written: std.Io.Writer.Allocating = .init(gpa);
    defer written.deinit();
    try text.writeString(&written.writer, s);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    try decode(gpa, written.written(), &got);
    const want = try std.mem.replaceOwned(u8, gpa, s, "\r\n", "\n");
    defer gpa.free(want);
    try testing.expectEqualStrings(want, got.items);
    if (s.len != 0) fuzz_driver.hit("text");

    const clipped = text.clip(s, src.index(8));
    try testing.expect(std.unicode.utf8ValidateSlice(clipped));
    var name: [cell.sheet_name_len]u8 = undefined;
    try testing.expect(cell.validSheetName(cell.sheetName(&name, s)));
}

pub fn rowTarget(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var bufs: [4][160]u8 = undefined;
    var cells: [4]writer.Cell = undefined;
    for (&cells, &bufs) |*c, *buf| {
        var s = draw(S, src, buf);
        // Sometimes not UTF-8 at all.
        if (s.len != 0 and src.index(8) == 0) s[src.index(s.len)] = 0xff;
        const small: u8 = @intCast(src.index(64));
        c.* = .{
            .value = switch (src.index(7)) {
                0 => .empty,
                1 => .{ .text = s },
                2 => .{ .number = s },
                3 => .{ .link = .{ .url = s, .text = s } },
                4 => .{ .date = .{ .year = 1890 + @as(i32, small), .month = small % 14, .day = small % 33 } },
                5 => .{ .time = .{ .hour = small % 26, .minute = small } },
                else => .{ .float = if (small == 0) std.math.inf(f64) else @floatFromInt(small) },
            },
            .formula = if (src.index(6) == 0) s else null,
        };
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var wb = try writer.Writer.init(gpa, &out.writer, .{});
    defer wb.deinit();
    const sheet = try wb.addSheet("S", .{});
    const taken = if (sheet.row(&cells, .{})) true else |e| switch (e) {
        error.InvalidUtf8, error.InvalidNumber, error.NotFinite, error.InvalidDate => false,
        error.DateOutOfRange, error.BadFormula, error.BadUrl => false,
        else => return e,
    };
    if (taken) fuzz_driver.hit("taken") else fuzz_driver.hit("refused");
    _ = try sheet.finish();
    try wb.finish();
    try checkBook(gpa, out.written(), if (taken) &cells else null);
}

/// The parts that hold what the caller gave, read by a parser that is not ours
/// to bend: the `xml` module's.
fn checkBook(gpa: std.mem.Allocator, file: []const u8, cells: ?[]const writer.Cell) !void {
    for ([_][]const u8{ "xl/workbook.xml", "xl/styles.xml" }) |name| {
        const part = try readPart(gpa, file, name);
        defer gpa.free(part);
        var doc = try xml.parse(gpa, part, .{});
        doc.deinit();
    }
    const sheet = try readPart(gpa, file, "xl/worksheets/sheet1.xml");
    defer gpa.free(sheet);
    var doc = try xml.parse(gpa, sheet, .{});
    defer doc.deinit();
    const given = cells orelse return testing.expect(std.mem.find(u8, sheet, "<sheetData></sheetData>") != null);
    var want: usize = 0;
    var links: usize = 0;
    for (given) |c| {
        if (c.value != .empty or c.formula != null) want += 1;
        if (c.value == .link and c.value.link.url.len != 0) links += 1;
    }
    try testing.expectEqual(want, std.mem.count(u8, sheet, "<c r="));
    if (links == 0) return;
    fuzz_driver.hit("links");
    const rels = try readPart(gpa, file, "xl/worksheets/_rels/sheet1.xml.rels");
    defer gpa.free(rels);
    var targets = try xml.parse(gpa, rels, .{});
    defer targets.deinit();
    var seen: usize = 0;
    for (targets.root.children) |child| switch (child.content) {
        .element => |el| {
            seen += 1;
            for (el.attributes) |a| if (std.mem.eql(u8, a.local, "Target")) try expectUri(a.value);
        },
        else => {},
    };
    try testing.expectEqual(links, seen);
}

/// RFC 3986 as far as the writer promises it.
fn expectUri(s: []const u8) !void {
    try testing.expect(std.mem.count(u8, s, "#") <= 1);
    for (s, 0..) |c, i| switch (c) {
        '%' => for (s[i + 1 ..][0..@min(2, s.len - i - 1)]) |h| {
            try testing.expect(std.ascii.isHex(h));
            try testing.expect(s.len - i >= 3);
        } else try testing.expect(i + 1 < s.len),
        ' ', '"', '<', '>', '[', ']', '^', '`', '{', '|', '}', '\\' => return error.NotEncoded,
        else => {},
    };
}

// `Smith` answers a ranged draw with its minimum outside `--fuzz`, so the
// choices are read from one slice instead.
fn textSmith(_: void, smith: *testing.Smith) !void {
    var script: [512]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try textTarget(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

fn rowSmith(_: void, smith: *testing.Smith) !void {
    var script: [512]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try rowTarget(testkit.fuzz.ScriptSource, &src, testing.allocator);
}

test "fuzz: text" {
    try testing.fuzz({}, textSmith, .{});
}

test "fuzz: row" {
    try testing.fuzz({}, rowSmith, .{});
}

test "fuzz driver: XLSX_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ textTarget, .{ .prefix = "XLSX_FUZZ", .name = "xlsx-text" } },
        .{ rowTarget, .{ .prefix = "XLSX_FUZZ", .name = "xlsx-row" } },
        .{ read.roundTarget, .{ .prefix = "XLSX_FUZZ", .name = "xlsx-round" } },
        .{ read.partsTarget, .{ .prefix = "XLSX_FUZZ", .name = "xlsx-parts" } },
        .{ read.zipTarget, .{ .prefix = "XLSX_FUZZ", .name = "xlsx-zip" } },
    });
}

test "fuzz harnesses: a fixed set of seeds" {
    for (0..1500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        errdefer std.debug.print("seed {d}\n", .{seed});
        try textTarget(fuzz_driver.Rng, &rng, testing.allocator);
        if (seed % 5 == 0) try rowTarget(fuzz_driver.Rng, &rng, testing.allocator);
    }
}
