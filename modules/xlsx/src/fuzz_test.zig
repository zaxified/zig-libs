// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses (`XLSX_FUZZ=<runs>[,<seed>]`, testkit's driver).
//!
//! `xlsx-text`: any valid UTF-8 written as a cell's text and read back by a
//! decoder of our own that works left to right. `xlsx-row`: any cells, hostile
//! strings among them; the writer takes or refuses them and the sheet stays
//! well formed.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const text = @import("text.zig");
const cell = @import("cell.zig");
const writer = @import("writer.zig");
const fuzz_driver = testkit.fuzz.driver;

/// Pieces the escaping is about, so that they meet often.
const pieces = [_][]const u8{
    "_",    "_x",   "x",        "0",        "4",         "1",   "A", "f", "_x005F_", "_x0041",
    "\x00", "\x01", "\t",       "\n",       "\r",        "&",   "<", ">", "\"",      "'",
    " ",    ";",
    "é",
    "€",
    "=",    "-",    "\u{FFFE}", "\u{FFFF}", "\u{1F600}", "]]>",
};

fn draw(comptime S: type, src: *S, buf: []u8) []u8 {
    var n: usize = 0;
    for (0..src.index(24)) |_| {
        const p = pieces[src.index(pieces.len)];
        if (n + p.len > buf.len) break;
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

/// What a reader of the content of `<t>` gets.
fn decode(gpa: std.mem.Allocator, xml: []const u8, out: *std.ArrayList(u8)) !void {
    var i: usize = 0;
    while (i < xml.len) {
        const c = xml[i];
        try testing.expect(c >= 0x20 or c == '\t' or c == '\n');
        try testing.expect(c != '<');
        if (c == '&') {
            const entities = [_]struct { []const u8, u8 }{ .{ "&amp;", '&' }, .{ "&lt;", '<' }, .{ "&gt;", '>' } };
            for (entities) |e| {
                if (std.mem.startsWith(u8, xml[i..], e[0])) {
                    try out.append(gpa, e[1]);
                    i += e[0].len;
                    break;
                }
            } else return error.BareAmpersand;
        } else if (c == '_' and i + 7 <= xml.len and xml[i + 1] == 'x' and xml[i + 6] == '_') {
            if (std.fmt.parseInt(u16, xml[i + 2 .. i + 6], 16)) |code| {
                var u: [3]u8 = undefined;
                const len = try std.unicode.utf8Encode(code, &u);
                try out.appendSlice(gpa, u[0..len]);
                i += 7;
            } else |_| {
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
    var xml: std.Io.Writer.Allocating = .init(gpa);
    defer xml.deinit();
    try text.writeString(&xml.writer, s);
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(gpa);
    try decode(gpa, xml.written(), &got);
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
    if (sheet.row(&cells, .{})) {
        fuzz_driver.hit("taken");
    } else |e| switch (e) {
        error.InvalidUtf8, error.InvalidNumber, error.NotFinite, error.InvalidDate => fuzz_driver.hit("refused"),
        error.DateOutOfRange, error.BadFormula, error.BadUrl => fuzz_driver.hit("refused"),
        else => return e,
    }
    _ = try sheet.finish();
    try wb.finish();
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
