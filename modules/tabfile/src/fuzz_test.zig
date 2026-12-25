// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`TABFILE_FUZZ=<runs>[,<seed>]`, testkit's
//! driver): files of both formats, fixed ones and ones made from the choices,
//! some with bytes damaged, copied, opened under options from the choices and
//! read to the end twice. Any error is an answer; a panic is not, and the two
//! readings must agree.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const tabfile = @import("root.zig");
const tests = @import("tests.zig");
const fuzz_driver = testkit.fuzz.driver;

const io = testing.io;

const texts = [_][]const u8{
    "sep=;\ncode;name\n1;\"a\nb\"\n2;\"c\"\"d\"\n;;\nTotal;3\n",
    "Title\n\nName\tQty\tDay\nbolt\t1,5\t1.2.2026\nnut\t\"\t\n",
    "\xef\xbb\xbfa,b\n\xc5\xbe,2\n",
    "\xff\xfea\x00;\x00b\x00\n\x001\x00;\x002\x00\n\x00",
    "\xe8;\x8a;\xa9\r1;2;3\r",
};

/// What a field of a made file is.
const words = [_][]const u8{
    "",   "a",        "b",       "code", "Name", "Total",    "total:",   "1",        "1,5",  "-2.50",
    "0",  "1.2.2026", "\"x;y\"", "\"",   "x\ny", "\"q\nr\"", "\"\"\"\"", "\xc5\xbe", "\xe8", "  ",
    "'9", "#N/A",     "a|b",     "a\tb", "Code", "\"a",      "b\"",      "1 000",    "%",    "sep=",
};

/// A cell of a made sheet, without its reference.
const cells = [_][]const u8{
    " t=\"inlineStr\"><is><t>a</t></is></c>",
    " t=\"inlineStr\"><is><t>code</t></is></c>",
    " t=\"inlineStr\"><is><t>Name</t></is></c>",
    " t=\"inlineStr\"><is><t>Total</t></is></c>",
    " t=\"inlineStr\"><is><t>12,5</t></is></c>",
    " t=\"inlineStr\"><is><t></t></is></c>",
    "><v>1</v></c>",
    " s=\"1\"><v>46023</v></c>",
    " s=\"1\"><v>46023.25</v></c>",
    " s=\"1\"><v>60</v></c>",
    " s=\"1\"><v>0.5</v></c>",
    " s=\"2\"><v>7</v></c>",
    " s=\"3\"><v>0.21</v></c>",
    " s=\"3\"/>",
    " t=\"e\"><v>#REF!</v></c>",
    " t=\"b\"><v>1</v></c>",
    " t=\"d\"><v>2026-01-02T03:04:05</v></c>",
    "><f>SUM(A1:A2)</f><v>5</v></c>",
    "><f>SUM(B1:D1)</f></c>",
    "><f>SUBTOTAL(9,B$1:B2)</f><v>1</v></c>",
    " t=\"str\"><f>\"x\"</f><v>x</v></c>",
    "><f>1+1</f></c>",
};

const Made = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn put(m: *Made, bytes: []const u8) void {
        const n = @min(bytes.len, m.buf.len - m.len);
        @memcpy(m.buf[m.len..][0..n], bytes[0..n]);
        m.len += n;
    }
};

fn pick(src: std.Random, n: usize) usize {
    return src.uintLessThan(usize, n);
}

fn makeText(src: std.Random, m: *Made) void {
    const sep = ";,\t|"[pick(src, 4)..][0..1];
    const end = ([_][]const u8{ "\n", "\r\n", "\r" })[pick(src, 3)];
    if (pick(src, 8) == 0) {
        m.put("sep=");
        m.put(sep);
        m.put(end);
    }
    // Now and then wider than the first buffer of fields.
    const width = if (pick(src, 16) == 0) 60 + pick(src, 80) else 1 + pick(src, 5);
    // Now and then far more lines than a sample takes.
    const lines = if (pick(src, 24) == 0) 200 + pick(src, 400) else pick(src, 12);
    for (0..lines) |_| {
        // and one wide line in a table that is not
        const n = if (pick(src, 32) == 0) 60 + pick(src, 80) else if (pick(src, 4) == 0) pick(src, 8) else width;
        for (0..n) |i| {
            if (i != 0) m.put(sep);
            // a wide line of short fields, so that several of them fit
            m.put(words[pick(src, if (n > 8) 3 else words.len)]);
        }
        m.put(end);
    }
    // UTF-16, as some programs save a text.
    if (pick(src, 8) == 0 and m.len < m.buf.len / 2 - 2) {
        var i = m.len;
        while (i > 0) {
            i -= 1;
            m.buf[2 + 2 * i] = m.buf[i];
            m.buf[3 + 2 * i] = 0;
        }
        m.buf[0] = 0xff;
        m.buf[1] = 0xfe;
        m.len = 2 + 2 * m.len;
    }
}

fn makeBook(src: std.Random, gpa: std.mem.Allocator) ![]u8 {
    var xml: std.Io.Writer.Allocating = .init(gpa);
    defer xml.deinit();
    const w = &xml.writer;
    const long = pick(src, 32) == 0;
    const rows = if (long) 201 + pick(src, 40) else pick(src, 10);
    var at: usize = 0;
    const left = pick(src, 4);
    if (pick(src, 8) == 0) {
        const width = 3 + pick(src, 3);
        for (0..2 + pick(src, 4)) |row| {
            at += 1;
            try w.print("<row r=\"{d}\">", .{at});
            // the first row is one caption short, at either end or inside
            const gap = if (row == 0) pick(src, width) else width;
            for (0..width) |col| {
                if (col == gap) continue;
                const cell = if (row == 0 or pick(src, 4) != 0) cells[pick(src, 3)] else cells[pick(src, cells.len)];
                try w.print("<c r=\"{c}{d}\"{s}", .{ 'A' + @as(u8, @intCast(col)), at, cell });
            }
            try w.writeAll("</row>");
        }
        return tests.workbookOf("", xml.written());
    }
    for (0..rows) |_| {
        at += 1 + pick(src, 8) / 6;
        try w.print("<row r=\"{d}\"{s}>", .{ at, if (pick(src, 8) == 0) " hidden=\"1\"" else "" });
        var col = left + pick(src, 8) / 6;
        const n = if (long) 2 else pick(src, 6);
        for (0..n) |_| {
            // Now and then a cell far to the right.
            if (pick(src, 32) == 0) col += 20;
            try w.writeAll("<c r=\"");
            if (col >= 26) try w.writeByte('A' + @as(u8, @intCast(col / 26 - 1)));
            try w.print("{c}{d}\"{s}", .{ 'A' + @as(u8, @intCast(col % 26)), at, cells[pick(src, cells.len)] });
            col += 1 + pick(src, 8) / 7;
            if (col >= 26 * 26) break;
        }
        try w.writeAll("</row>");
    }
    return tests.workbookOf("", xml.written());
}

fn options(src: std.Random) tabfile.Options {
    var o: tabfile.Options = .{ .known_names = &.{ "code", "name" }, .max_columns = 16, .max_record_bytes = 512 };
    // the same with room for the wide texts
    if (pick(src, 8) == 0) o = .{ .max_columns = 100 };
    if (pick(src, 2) == 0) return o;
    o.delimiter = ([_]?u8{ null, null, 0, ';', ',', '\t', '"', '\n', 'a' })[pick(src, 9)];
    o.delimiters = ([_][]const u8{ ";\t,|", ",;", "", "a \"\n" })[pick(src, 4)];
    o.quote = ([_]u8{ '"', '"', '\'', 0, ';', '\n' })[pick(src, 6)];
    o.header = switch (pick(src, 3)) {
        0 => .auto,
        1 => .none,
        else => .{ .row = @intCast(pick(src, 8) * ([_]u32{ 1, 1, 1, 50 })[pick(src, 4)]) },
    };
    o.max_header_row = ([_]u32{ 0, 0, 8, 250, std.math.maxInt(u32) })[pick(src, 5)];
    if (pick(src, 4) == 0) o.known_names = &.{};
    if (pick(src, 4) == 0) o.total_captions = &.{ "1", "a" };
    o.sheet = if (pick(src, 16) == 0) 1 else null;
    o.max_columns = ([_]u32{ 0, 1, 2, 3, 16, 65, 100, std.math.maxInt(u32) })[pick(src, 8)];
    o.max_record_bytes = ([_]usize{ 0, 4, 64, 512, 4096, std.math.maxInt(usize) })[pick(src, 6)];
    o.max_quoted_lines = ([_]usize{ 0, 1, 64, std.math.maxInt(usize) })[pick(src, 4)];
    return o;
}

fn copyOptions(src: std.Random) tabfile.CopyOptions {
    if (pick(src, 4) != 0) return .{};
    return .{
        .encoding = ([_]?tabfile.Encoding{ null, .{ .encoding = .utf8 }, .{ .encoding = .cp852 }, .{ .utf16 = .le }, .{ .utf16 = .be }, .{ .utf32 = .le } })[pick(src, 6)],
        .default_page = if (pick(src, 2) == 0) .windows_1250 else .ibm866,
        .max_bytes = ([_]u64{ 0, 64, 100 << 20 })[pick(src, 3)],
    };
}

var files: ?tests.Files = null;
var opened: usize = 0;
var refused: usize = 0;

pub fn fuzzTarget(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    // One faithful draw, so that a corpus entry or a `--fuzz` input names a
    // scenario (see testkit's `fuzz.zig`); every choice comes out of it.
    var input: [33]u8 = undefined;
    const got = src.slice(&input);
    var prng = std.Random.DefaultPrng.init(std.hash.Wyhash.hash(0, input[0..got]));
    const random = prng.random();
    var m: Made = .{};
    const which = pick(random, texts.len + 8);
    if (which < texts.len) {
        m.put(texts[which]);
    } else if (which < texts.len + 4) {
        makeText(random, &m);
    } else {
        const book = try makeBook(random, testing.allocator);
        defer testing.allocator.free(book);
        m.put(book);
    }

    // Half of the files are read as they are.
    const edits = if (pick(random, 2) == 0) 0 else 1 + pick(random, 8);
    for (0..edits) |_| {
        if (m.len == 0) break;
        const at = pick(random, m.len);
        const b: u8 = @intCast(pick(random, 256));
        switch (pick(random, 5)) {
            0 => m.buf[at] = b,
            1 => m.buf[at] ^= @as(u8, 1) << @intCast(b % 8),
            2 => m.len = at,
            // what text files are made of
            3 => m.buf[at] = "\"\n\r;,\t \x00"[b % 8],
            else => {
                // a piece of the file repeated over another
                const from = @as(usize, b) * m.len / 256;
                const size = @min(16, m.len - @max(from, at));
                std.mem.copyForwards(u8, m.buf[at..][0..size], m.buf[from..][0..size]);
            },
        }
    }

    const how = options(random);
    const decode = copyOptions(random);
    if (files == null) files = try .init();
    const f = &files.?;
    try f.put(m.buf[0..m.len]);
    read(f, gpa, decode, how) catch |e| switch (e) {
        error.OutOfMemory, error.ReadFailed, error.WriteFailed, error.TestUnexpectedResult, error.TestExpectedEqual => return e,
        else => {
            refused += 1;
            return;
        },
    };
    opened += 1;
}

fn read(f: *tests.Files, gpa: std.mem.Allocator, decode: tabfile.CopyOptions, how: tabfile.Options) !void {
    _ = try tabfile.copy(io, f.input, f.private, decode);
    const s = try tabfile.Source.open(gpa, io, f.private, how);
    defer s.deinit();
    const layout = s.layout;
    try testing.expect(layout.columns <= how.max_columns);
    try testing.expect(layout.names.len == 0 or layout.names.len == layout.columns);
    try testing.expect(s.sheet() == 0 or s.sheet() < s.sheets().len);
    var first: ?u64 = null;
    for (0..2) |_| {
        var hash = std.hash.Wyhash.init(0);
        var rows: usize = 0;
        var failed: ?anyerror = null;
        while (s.next() catch |e| blk: {
            // final until `rewind`
            try testing.expect(if (s.next()) |_| false else |again| again == e);
            failed = e;
            break :blk null;
        }) |row| : (rows += 1) {
            // a row cannot come from nowhere
            try testing.expect(rows < 10_000);
            try testing.expect(row.cells.len >= layout.columns and row.cells.len <= how.max_columns);
            hash.update(std.mem.asBytes(&row.at));
            for (row.cells) |c| switch (c) {
                .text => |t| hash.update(t),
                .number => |x| hash.update(x.raw),
                .bad => |x| hash.update(x.raw),
                else => hash.update(@tagName(c)),
            };
        }
        if (failed == null) try testing.expectEqual(@as(?tabfile.Row, null), try s.next());
        hash.update(std.mem.asBytes(&rows));
        const got = hash.final();
        if (first) |want| try testing.expectEqual(want, got);
        first = got;
        try s.rewind();
    }
}

fn closeFiles() void {
    if (files) |*f| f.deinit();
    files = null;
}
fn fuzzTargetSmith(_: void, smith: *testing.Smith) !void {
    try fuzzTarget(testing.Smith, smith, testing.allocator);
}

test "fuzz: damaged files" {
    defer closeFiles();
    try testing.fuzz({}, fuzzTargetSmith, .{});
}

test "fuzz driver: TABFILE_FUZZ" {
    defer closeFiles();
    try fuzz_driver.runAll(.{.{ fuzzTarget, .{ .prefix = "TABFILE_FUZZ", .name = "tabfile-read" } }});
}

test "fuzz harness: 3000 damaged files, some read and some refused" {
    defer closeFiles();
    opened = 0;
    refused = 0;
    for (0..3000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzTarget(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    try testing.expect(opened > 900 and refused > 500);
}
