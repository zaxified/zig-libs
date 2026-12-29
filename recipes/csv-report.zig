// SPDX-License-Identifier: MIT

//! CSV report: exact decimal sums of `amount` per month and category.
//!
//! Shows: `csvstream` record and field splitting with a header, `decimal` for
//! money (no floating point anywhere), `datefmt` to reject a date that does not
//! exist.
//!
//! Run: `./zig-out/bin/csv-report file.csv`, where the file has a header with
//! `date` (YYYY-MM-DD), `category` and `amount` (`-12.50`: two decimals, point,
//! no thousands separator), in any order, other columns ignored.
//!
//! Limits:
//! - The first bad record stops the run; only blank lines are skipped.
//! - A record is one line: a quoted field with a line break in it is an error.
//! - The file is read into memory, at most 64 MiB; comma delimiter, at most 64
//!   columns.
//! - Column widths count bytes, so non-ASCII categories misalign the table.
//! - Amounts have no currency; mixing currencies gives a meaningless sum.

const std = @import("std");
const csvstream = @import("csvstream");
const datefmt = @import("datefmt");
const decimal = @import("decimal");

const Decimal = decimal.Decimal;
const Row = struct { key: []const u8, month: []const u8, category: []const u8, sum: Decimal };
const max_columns = 64;

fn lessThan(_: void, a: Row, b: Row) bool {
    return std.mem.order(u8, a.key, b.key) == .lt;
}

/// Optional '-', digits, '.', two digits. `Decimal.parse` alone takes more
/// (exponents, a leading '+'), which a report of money should not.
fn isAmount(s: []const u8) bool {
    const body = if (std.mem.startsWith(u8, s, "-")) s[1..] else s;
    if (body.len < 4 or body[body.len - 3] != '.') return false;
    for (body, 0..) |c, i| {
        if (i != body.len - 3 and !std.ascii.isDigit(c)) return false;
    }
    return true;
}

fn bad(line_no: u64, what: []const u8, text: []const u8) noreturn {
    std.log.err("line {d}: {s} '{s}'", .{ line_no, what, text });
    std.process.exit(1);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 2) {
        std.log.err("usage: csv-report <file.csv>", .{});
        std.process.exit(2);
    }
    const data = try std.Io.Dir.cwd().readFileAlloc(io, args[1], arena, .limited(64 << 20));

    var sums: std.array_hash_map.String(Row) = .empty;
    var it = csvstream.LineIterator.init(csvstream.stripBom(data), '"', 0);

    // Everything lives in the arena, so split fields are not freed one by one.
    const header_line = it.next() orelse return error.EmptyFile;
    var header_buf: [max_columns][]const u8 = undefined;
    const header_fields = try csvstream.splitFields(header_line.bytes, &header_buf, ',', '"', arena);
    var header = try csvstream.Header.init(arena, header_fields);

    // Checked once, so that a file without data rows is refused too.
    if (header.get(header_fields, "date") == null) return error.MissingDateColumn;
    if (header.get(header_fields, "category") == null) return error.MissingCategoryColumn;
    if (header.get(header_fields, "amount") == null) return error.MissingAmountColumn;

    while (it.next()) |record| { // blank lines are skipped by the iterator
        const line_no = record.line_number;
        var buf: [max_columns][]const u8 = undefined;
        const fields = try csvstream.splitFields(record.bytes, &buf, ',', '"', arena);
        header.validateArity(fields) catch bad(line_no, "wrong number of fields in", record.bytes);

        const date = header.get(fields, "date").?; // present: checked above, arity too
        const category = header.get(fields, "category").?;
        const amount = header.get(fields, "amount").?;

        _ = datefmt.parseIsoDate(date) catch bad(line_no, "bad date", date);
        if (!isAmount(amount)) bad(line_no, "bad amount", amount);
        const value = Decimal.parse(amount) catch bad(line_no, "amount out of range", amount);

        const key = try arena.print("{s}\x00{s}", .{ date[0..7], category });
        const entry = try sums.getOrPut(arena, key);
        if (entry.found_existing) {
            entry.value_ptr.sum = try entry.value_ptr.sum.add(value); // overflow checked
        } else {
            entry.value_ptr.* = .{ .key = key, .month = key[0..7], .category = key[8..], .sum = value };
        }
    }

    const rows = try arena.dupe(Row, sums.values());
    std.mem.sort(Row, rows, {}, lessThan);

    var num_buf: [128]u8 = undefined;
    var category_width: usize = "category".len;
    var sum_width: usize = "total".len;
    for (rows) |r| {
        category_width = @max(category_width, r.category.len);
        sum_width = @max(sum_width, (try r.sum.toStringFixed(&num_buf, 2, .half_even)).len);
    }

    var out_buf: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &out_buf);
    const w = &out.interface;
    try w.writeAll("month    ");
    try w.alignBuffer("category", category_width, .left, ' ');
    try w.writeAll("  ");
    try w.alignBuffer("total", sum_width, .right, ' ');
    try w.writeByte('\n');
    for (rows) |r| {
        try w.print("{s}  ", .{r.month});
        try w.alignBuffer(r.category, category_width, .left, ' ');
        try w.writeAll("  ");
        try w.alignBuffer(try r.sum.toStringFixed(&num_buf, 2, .half_even), sum_width, .right, ' ');
        try w.writeByte('\n');
    }
    try w.flush();
}
