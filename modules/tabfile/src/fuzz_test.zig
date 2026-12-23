// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`TABFILE_FUZZ=<runs>[,<seed>]`, testkit's
//! driver): valid files of both formats with bytes damaged, copied, opened and
//! read to the end twice. Any error is an answer; a panic is not.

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

var book: ?[]u8 = null;

fn bookBytes() ![]const u8 {
    if (book == null) {
        const rows = "<row r=\"1\"><c r=\"B1\" t=\"inlineStr\"><is><t>a</t></is></c><c r=\"C1\" t=\"inlineStr\"><is><t>b</t></is></c></row>" ++
            "<row r=\"2\" hidden=\"1\"><c r=\"A2\"><v>1</v></c><c r=\"B2\" s=\"1\"><v>46023.25</v></c><c r=\"C2\" t=\"e\"><v>#REF!</v></c></row>" ++
            "<row r=\"3\"><c r=\"B3\" s=\"2\"><v>7</v></c><c r=\"C3\"><f>SUM(B1:B2)</f></c></row>";
        book = try tests.workbook("", rows);
    }
    return book.?;
}

var files: ?tests.Files = null;
var opened: usize = 0;
var refused: usize = 0;

pub fn fuzzTarget(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    // All of it from one byte string: its first byte picks the file, each four
    // after it damage one place.
    var input: [33]u8 = undefined;
    const got = src.slice(&input);
    const which = if (got == 0) 0 else input[0] % (texts.len + 3);
    const edits = input[@min(got, 1)..got];
    const n = edits.len;
    const base = if (which < texts.len) texts[which] else try bookBytes();
    var buf: [8192]u8 = undefined;
    var len: usize = @min(base.len, buf.len);
    @memcpy(buf[0..len], base[0..len]);

    var i: usize = 0;
    while (i + 4 <= n and len != 0) : (i += 4) {
        const at = std.mem.readInt(u16, edits[i + 1 ..][0..2], .little) % len;
        const b = edits[i + 3];
        switch (edits[i] % 5) {
            0 => buf[at] = b,
            1 => buf[at] ^= @as(u8, 1) << @intCast(b % 8),
            2 => len = at,
            3 => {
                // what text files are made of
                buf[at] = "\"\n\r;,\t \x00"[b % 8];
            },
            else => {
                // a piece of the file repeated over another
                const from = @as(usize, b) * len / 256;
                const size = @min(16, len - @max(from, at));
                std.mem.copyForwards(u8, buf[at..][0..size], buf[from..][0..size]);
            },
        }
    }

    if (files == null) files = try .init();
    const f = &files.?;
    try f.put(buf[0..len]);
    read(f, gpa) catch |e| switch (e) {
        error.OutOfMemory, error.ReadFailed, error.WriteFailed => return e,
        else => {
            refused += 1;
            return;
        },
    };
    opened += 1;
}

fn read(f: *tests.Files, gpa: std.mem.Allocator) !void {
    _ = try tabfile.copy(io, f.input, f.private, .{});
    const s = try tabfile.Source.open(gpa, io, f.private, .{ .known_names = &.{ "code", "name" }, .max_columns = 16, .max_record_bytes = 512 });
    defer s.deinit();
    for (0..2) |_| {
        var rows: usize = 0;
        while (try s.next()) |row| : (rows += 1) {
            // a row cannot come from nowhere
            try testing.expect(rows < 10_000);
            for (row.cells) |c| switch (c) {
                .text => |t| std.mem.doNotOptimizeAway(std.hash.Wyhash.hash(0, t)),
                .number => |x| std.mem.doNotOptimizeAway(std.hash.Wyhash.hash(0, x.raw)),
                .bad => |x| std.mem.doNotOptimizeAway(std.hash.Wyhash.hash(0, x.raw)),
                else => {},
            };
        }
        try s.rewind();
    }
}

fn closeFiles() void {
    if (files) |*f| f.deinit();
    files = null;
    if (book) |b| testing.allocator.free(b);
    book = null;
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
    try testing.expect(opened > 500 and refused > 300);
}
