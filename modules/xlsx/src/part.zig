// SPDX-License-Identifier: MIT

//! One XML part of a workbook on its way from the archive: inflated, parsed and
//! checked as it is read, and what can go wrong with it.

const std = @import("std");
const Allocator = std.mem.Allocator;
const zipstream = @import("zipstream");
const xml = @import("xml");
const cell = @import("cell.zig");

pub const Error = error{
    /// Not a zip archive at all: a CSV or a web page under a workbook's name.
    NotZip,
    /// A zip archive that ends too soon or is damaged.
    DamagedZip,
    /// The workbook needs a password.
    Encrypted,
    /// An `.xls` workbook of Excel 97-2003 or older.
    XlsFile,
    /// An `.xlsb` workbook: the same package with binary parts.
    XlsbFile,
    /// A zip archive with no workbook in it: a document, an `.ods`, any other.
    NotAWorkbook,
    MissingPart,
    /// The archive has a part twice, and it depends on the program which of the
    /// two it reads.
    DuplicatePart,
    /// Not well-formed XML, or values that name no place or no string, or two
    /// different ones. Most often also what a damaged part gives: its XML is
    /// found broken before its checksum is known to be wrong.
    MalformedPart,
    /// A part's bytes are well-formed, but not those that were written.
    ChecksumMismatch,
    /// A part in UTF-16 or another encoding than UTF-8.
    UnsupportedEncoding,
    /// A part compressed otherwise than Deflate, the one method the standard allows.
    UnsupportedCompression,
    /// `Diagnostics.limit` says which.
    LimitExceeded,
    NoSuchSheet,
    /// No worksheet: a chart, a dialog, or a macro sheet, whose cells are the
    /// steps of a program.
    NotAWorksheet,
    /// The source failed, or its read was canceled.
    ReadFailed,
} || Allocator.Error;

/// The member of `ReadOptions` that was exceeded.
pub const Limit = enum {
    max_parts,
    max_part_bytes,
    max_ratio,
    max_held_ratio,
    max_sheets,
    max_workbook_bytes,
    max_styles,
    max_strings,
    max_string_bytes,
    max_rows,
    max_columns,
    max_text,
    max_row_bytes,
    max_merged,
    max_links,
    max_link_bytes,
    max_shared_formula_bytes,
    /// No option: a tag, an attribute or a nesting no workbook has.
    xml,
};

/// Where and why reading failed. Plain data: it may be copied.
pub const Diagnostics = struct {
    name_buf: [128]u8 = undefined,
    name_len: usize = 0,
    /// Bytes of the part's XML before the place.
    offset: u64 = 0,
    /// The row and the column of the cell being read, counted from 0. Null when
    /// it is none, as between two cells, or one a sheet does not have:
    /// `cellName` takes what is here.
    row: ?u32 = null,
    column: ?u32 = null,
    limit: ?Limit = null,
    /// What the XML parser objected to.
    xml: ?xml.reader.Error = null,

    /// The part's name in the archive, at most its first 128 bytes; "" when the
    /// failure is not in a part.
    pub fn part(d: *const Diagnostics) []const u8 {
        return d.name_buf[0..d.name_len];
    }

    pub fn start(d: *Diagnostics, name: []const u8) void {
        d.* = .{};
        d.name_len = @min(name.len, d.name_buf.len);
        @memcpy(d.name_buf[0..d.name_len], name[0..d.name_len]);
    }

    pub fn over(d: *Diagnostics, limit: Limit) error{LimitExceeded} {
        d.limit = limit;
        return error.LimitExceeded;
    }
};

pub const Options = struct {
    /// Filled in when `Reader.init` or `Reader.openSheet` fails. An open sheet
    /// has its own (`SheetReader.diagnostics`).
    diagnostics: ?*Diagnostics = null,
    /// What times are rounded to.
    time_unit: cell.TimeUnit = .millisecond,

    /// Files in the archive. Its directory is read into memory whole, with the
    /// folders and the comments it lists; only the size of the file bounds it.
    max_parts: u32 = 65_536,
    /// XML of one part, uncompressed. A sheet is streamed: this bounds time, some
    /// 5 to 20 seconds for each GiB. A million rows of 20 columns have 1 GiB.
    max_part_bytes: u64 = 2 << 30,
    /// How many times larger than its compressed bytes a part may be, once it
    /// is over 64 MiB. Sheets of equal rows were measured at 12 to 22, of equal
    /// long texts at up to 140; Deflate can reach 1032.
    max_ratio: u32 = 250,
    /// The same for a part that is kept in memory, such as the shared strings.
    max_held_ratio: u32 = 250,
    max_sheets: u32 = 10_000,
    /// The names of sheets and parts, number formats and relationships together,
    /// 64 bytes more for each relationship.
    max_workbook_bytes: usize = 16 << 20,
    /// Cell formats, fonts and number formats, each; at most 65 536.
    max_styles: u32 = 65_536,
    /// Shared strings, and their bytes together, 8 more for each.
    max_strings: usize = 1 << 25,
    max_string_bytes: usize = 512 << 20,
    /// A row's number, at most `max_rows` of the module. No bound for how many
    /// rows come: a file may repeat one, up to `max_part_bytes`.
    max_rows: u32 = cell.max_rows,
    /// A column's number, and the cells of a row; at most `max_columns` of the module.
    max_columns: u32 = cell.max_columns,
    /// Bytes of one cell's text or formula.
    max_text: usize = 1 << 20,
    /// Bytes of all texts of one row, shared strings not counted.
    max_row_bytes: usize = 64 << 20,
    max_merged: usize = 1 << 20,
    max_links: usize = 1 << 17,
    /// The addresses of a sheet's links together, 64 bytes more for each.
    max_link_bytes: usize = 64 << 20,
    /// Give a cell that shares a formula the text of it, the relative references
    /// moved to the cell (`Formula.text`). Off, its text is "" and only the
    /// first cell has one.
    shift_shared_formulas: bool = false,
    /// With `shift_shared_formulas`, per sheet. Counted: the texts of the
    /// first cells, their index (some 40 bytes each for numbers that follow one
    /// another, at most 300), and for each cell that shares one the text read
    /// and the text made. One long formula shared by a million cells costs that
    /// many times its length. What is held can pass the figure by the spare room
    /// of the lists, less than three times over.
    max_shared_formula_bytes: usize = 256 << 20,

    /// For files that strangers send to a server: a sheet of a few hundred
    /// thousand rows, not the largest there are. The other limits stay.
    pub const upload: Options = .{
        .max_parts = 10_000,
        .max_part_bytes = 512 << 20,
        .max_sheets = 1000,
        .max_workbook_bytes = 4 << 20,
        .max_string_bytes = 64 << 20,
        .max_row_bytes = 16 << 20,
        .max_link_bytes = 16 << 20,
        .max_shared_formula_bytes = 64 << 20,
    };
};

/// Parts no larger than this are never refused for their ratio.
const ratio_from = 64 << 20;

/// The name of an entry as a part's.
pub fn storedName(e: *const zipstream.Entry) []const u8 {
    return std.mem.cutPrefix(u8, e.name, "/") orelse e.name;
}

/// The entry of a part, its name compared without case (ECMA-376 part 2). Of
/// two that are the same so far, one program reads the first, another the last,
/// and a third the one whose case is right.
fn find(archive: *const zipstream.Archive, name: []const u8) error{ MissingPart, DuplicatePart }!*const zipstream.Entry {
    var found: ?*const zipstream.Entry = null;
    for (archive.entries.items) |*e| {
        if (!std.ascii.eqlIgnoreCase(storedName(e), name)) continue;
        if (found != null) return error.DuplicatePart;
        found = e;
    }
    return found orelse error.MissingPart;
}

/// A part's name from a relationship's target: from the package's root when it
/// starts with `/`, else from the folder of the part that has the relationship.
pub fn resolve(arena: Allocator, folder: []const u8, target: []const u8) Allocator.Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.ensureTotalCapacityPrecise(arena, folder.len + 1 + target.len);
    const absolute = target.len != 0 and (target[0] == '/' or target[0] == '\\');
    for ([_][]const u8{ if (absolute) "" else folder, target }) |path| {
        var it = std.mem.tokenizeAny(u8, path, "/\\");
        while (it.next()) |segment| {
            if (std.mem.eql(u8, segment, ".")) continue;
            if (std.mem.eql(u8, segment, "..")) {
                out.items.len = std.mem.findScalarLast(u8, out.items, '/') orelse 0;
                continue;
            }
            if (out.items.len != 0) out.appendAssumeCapacity('/');
            out.appendSliceAssumeCapacity(segment);
        }
    }
    return out.items;
}

/// The folder of a part, "" at the root.
pub fn folderOf(name: []const u8) []const u8 {
    return name[0 .. std.mem.findScalarLast(u8, name, '/') orelse 0];
}

/// The limit a part of these sizes exceeds.
fn tooLarge(size: u64, compressed: u64, options: *const Options, held: bool) ?Limit {
    if (size > options.max_part_bytes) return .max_part_bytes;
    if (size <= ratio_from) return null;
    const limit: Limit, const ratio = if (held) .{ .max_held_ratio, options.max_held_ratio } else .{ .max_ratio, options.max_ratio };
    return if (size > compressed *| ratio) limit else null;
}

/// An open part. Large, and it points into itself: it stays where it is.
pub const Part = struct {
    /// False: only `open` and `close` may be called, all else is undefined.
    is_open: bool = false,
    diag: *Diagnostics = undefined,
    /// Bytes of its XML.
    size: u64 = undefined,
    entry: zipstream.EntryReader = undefined,
    deflated: bool = undefined,
    xml: xml.Reader = undefined,
    /// The namespace of the root element. The elements of a part are told by
    /// it, so that Strict and Transitional workbooks read alike.
    ns: [256]u8 = undefined,
    ns_len: usize = undefined,
    window: [std.compress.flate.max_window_len]u8 = undefined,

    /// `held`: what is read stays in memory.
    pub fn open(p: *Part, gpa: Allocator, archive: *zipstream.Archive, name: []const u8, diag: *Diagnostics, options: *const Options, held: bool) Error!void {
        diag.start(name);
        const entry = try find(archive, name);
        if (entry.encrypted) return error.Encrypted;
        p.deflated = switch (entry.method()) {
            0 => false,
            8 => true,
            else => return error.UnsupportedCompression,
        };
        // The declared sizes suffice: no more is ever read or given out.
        const size = entry.uncompressed_size;
        if (tooLarge(size, entry.compressed_size, options, held)) |limit| return diag.over(limit);
        p.diag = diag;
        p.size = size;
        p.ns_len = 0;
        p.entry.open(archive, entry, &p.window, .{ .max_output = size }) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.ReadFailed => error.ReadFailed,
            else => error.DamagedZip,
        };
        p.xml = .init(gpa, p.entry.reader(), .{
            .max_depth = 256,
            .max_attribute_value = 1 << 20,
            .max_tag_len = 2 << 20,
            .max_open_bytes = 1 << 20,
        });
        p.is_open = true;
    }

    pub fn close(p: *Part) void {
        if (!p.is_open) return;
        p.is_open = false;
        p.xml.deinit();
        p.entry.deinit();
    }

    pub fn over(p: *Part, limit: Limit) error{LimitExceeded} {
        p.diag.offset = p.xml.offset();
        return p.diag.over(limit);
    }

    /// A value that cannot be.
    pub fn malformed(p: *Part) error{MalformedPart} {
        p.diag.offset = p.xml.offset();
        return error.MalformedPart;
    }

    fn fail(p: *Part, e: xml.reader.Error) Error {
        p.diag.offset = p.xml.offset();
        switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.UnsupportedEncoding => return error.UnsupportedEncoding,
            error.ReadFailed => {
                if (p.entry.crcMismatch()) return error.ChecksumMismatch;
                if (p.deflated) if (p.entry.decompress.err) |inner| if (inner != error.ReadFailed) return error.DamagedZip;
                return error.ReadFailed;
            },
            error.MaxDepthExceeded,
            error.TooManyAttributes,
            error.NameTooLong,
            error.AttributeValueTooLong,
            error.TagTooLong,
            error.OpenElementsTooLarge,
            => {
                p.diag.xml = e;
                return p.diag.over(.xml);
            },
            else => {
                p.diag.xml = e;
                return error.MalformedPart;
            },
        }
    }

    pub fn next(p: *Part) Error!xml.reader.Event {
        return p.xml.next() catch |e| p.fail(e);
    }

    /// Read to the end of the innermost open element.
    pub fn skip(p: *Part) Error!void {
        p.xml.skipElement() catch |e| return p.fail(e);
    }

    /// The next child of the innermost open element, or null once that has
    /// ended. The child is to be read to its end (`skip`) before the next call.
    /// Text between the children is passed over.
    pub fn child(p: *Part) Error!?xml.reader.ElementStart {
        while (true) switch (try p.next()) {
            .element_start => |e| return e,
            .element_end => return null,
            .end_of_document => return null,
            else => {},
        };
    }

    /// The root element, whose namespace becomes that of the part.
    pub fn root(p: *Part) Error!xml.reader.ElementStart {
        const e = (try p.child()) orelse return p.malformed();
        if (e.name.uri.len > p.ns.len) return p.malformed();
        @memcpy(p.ns[0..e.name.uri.len], e.name.uri);
        p.ns_len = e.name.uri.len;
        return e;
    }

    /// Is this an element of the part's own namespace called `local`?
    pub fn is(p: *const Part, name: xml.reader.Name, local: []const u8) bool {
        return name.is(p.ns[0..p.ns_len], local);
    }

    /// After the root's end: nothing but the end of the document may follow,
    /// and the length and the checksum of the whole must be right.
    pub fn finish(p: *Part) Error!void {
        while (true) switch (try p.next()) {
            .end_of_document => break,
            else => {},
        };
        if (p.xml.offset() == p.size) return;
        p.diag.offset = p.xml.offset();
        return error.DamagedZip;
    }
};

/// `xsd:boolean`; null for anything else.
pub fn parseBool(s: []const u8) ?bool {
    for ([_][]const u8{ "1", "true" }) |t| if (std.ascii.eqlIgnoreCase(s, t)) return true;
    for ([_][]const u8{ "0", "false" }) |f| if (std.ascii.eqlIgnoreCase(s, f)) return false;
    return null;
}

/// White space as XML has it.
pub fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

/// Digits only, white space around them allowed. A number too large for the
/// type is `maxInt`.
pub fn parseUnsigned(comptime T: type, s: []const u8) ?T {
    const t = trim(s);
    if (t.len == 0) return null;
    var n: T = 0;
    for (t) |c| {
        if (!std.ascii.isDigit(c)) return null;
        n = n *| 10 +| (c - '0');
    }
    return n;
}

test "targets of relationships" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const cases = [_][3][]const u8{
        .{ "xl", "worksheets/sheet1.xml", "xl/worksheets/sheet1.xml" },
        .{ "xl", "/xl/worksheets/sheet1.xml", "xl/worksheets/sheet1.xml" },
        .{ "xl/worksheets", "../tables/t.xml", "xl/tables/t.xml" },
        .{ "xl/a", ".././../x.xml", "x.xml" },
        .{ "", "xl/workbook.xml", "xl/workbook.xml" },
        .{ "xl", "../../../x", "x" },
        .{ "xl", "worksheets\\sheet1.xml", "xl/worksheets/sheet1.xml" },
        .{ "xl", "\\xl\\a.xml", "xl/a.xml" },
        .{ "xl", "", "xl" },
        .{ "", "", "" },
    };
    for (cases) |c| try std.testing.expectEqualStrings(c[2], try resolve(arena.allocator(), c[0], c[1]));
    try std.testing.expectEqualStrings("xl/worksheets", folderOf("xl/worksheets/sheet1.xml"));
    try std.testing.expectEqualStrings("", folderOf("workbook.xml"));
}

test "parts too large, and too much larger than their bytes in the file" {
    const expect = std.testing.expectEqual;
    const o: Options = .{ .max_part_bytes = 100 << 20, .max_ratio = 1000, .max_held_ratio = 100 };
    for ([_]bool{ false, true }) |held| {
        try expect(@as(?Limit, null), tooLarge(64 << 20, 0, &o, held));
        try expect(@as(?Limit, .max_part_bytes), tooLarge((100 << 20) + 1, 100 << 20, &o, held));
    }
    const size = 100 << 20;
    try expect(@as(?Limit, null), tooLarge(size, size / 1000 + 1, &o, false));
    try expect(@as(?Limit, .max_ratio), tooLarge(size, size / 1000, &o, false));
    try expect(@as(?Limit, null), tooLarge(size, size / 100, &o, true));
    try expect(@as(?Limit, .max_held_ratio), tooLarge(size, size / 100 - 1, &o, true));
    // A ratio that is met to the byte.
    try expect(@as(?Limit, null), tooLarge(100_000_000, 100_000, &o, false));
    try expect(@as(?Limit, .max_ratio), tooLarge(100_000_001, 100_000, &o, false));
    try expect(@as(?Limit, .max_ratio), tooLarge((64 << 20) + 1, 0, &o, false));
}

test "values of attributes" {
    try std.testing.expectEqual(@as(?bool, true), parseBool("TRUE"));
    try std.testing.expectEqual(@as(?bool, false), parseBool("0"));
    try std.testing.expectEqual(@as(?bool, null), parseBool("2"));
    try std.testing.expectEqual(@as(?u32, 17), parseUnsigned(u32, " 17\n"));
    try std.testing.expectEqual(@as(?u32, std.math.maxInt(u32)), parseUnsigned(u32, "4294967296000"));
    for ([_][]const u8{ "", " ", "-1", "+1", "1.0", "1 1", "x" }) |s|
        try std.testing.expectEqual(@as(?u32, null), parseUnsigned(u32, s));
}
