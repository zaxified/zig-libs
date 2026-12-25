// SPDX-License-Identifier: MIT
// The behaviour follows calamine (MIT, commit
// b42945c9723513867e1242ab371db36a312ea0cf); see ../NOTICE. Where it does not:
// ../SPEC.md, "What differs from calamine".

//! The reader: a workbook's sheets row by row. Nothing of a sheet stays in
//! memory but the row at hand.

const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const zipstream = @import("zipstream");
const xml = @import("xml");
const cell = @import("cell.zig");
const container = @import("container.zig");
const numfmt = @import("numfmt.zig");
const parts = @import("part.zig");
const styles = @import("styles.zig");
const formula = @import("formula.zig");
const text = @import("text.zig");

const Part = parts.Part;
const Error = parts.Error;
const Diagnostics = parts.Diagnostics;
const Options = parts.Options;
const Shows = numfmt.Shows;
const Value = cell.Value;
const StyleId = styles.StyleId;
const trim = parts.trim;

pub const Visibility = enum {
    visible,
    /// Shown again from the menu.
    hidden,
    /// Shown again only by a program.
    very_hidden,
};

pub const SheetKind = enum { worksheet, chart, dialog, macro, other };

pub const SheetInfo = struct {
    name: []const u8,
    visibility: Visibility,
    /// Only a worksheet has rows to read.
    kind: SheetKind,
    /// The part's name in the archive; "" when the workbook does not say it.
    part: []const u8,
    /// The part is not in the archive: `openSheet` gives `MissingPart`.
    missing: bool,
};

/// A formula, without the leading `=`, as the file has it.
pub const Formula = struct {
    /// "" for a cell that shares the formula of another one: see `shared`.
    /// With `ReadOptions.shift_shared_formulas` such a cell has the first one's
    /// text moved to its place, when that one came before it.
    text: []const u8,
    /// The number of a formula that several cells share. The first of them has
    /// the text; in the others its relative references are to be shifted.
    shared: ?u32 = null,
    /// The cells it is for, with an array formula and the first of a shared one.
    range: ?cell.Range = null,
};

/// A cell of a row. Its slices are valid until the next call of
/// `SheetReader.next` or `SheetReader.finish`.
pub const ReadCell = struct {
    /// Counted from 0.
    col: u32,
    /// `.empty` for a cell that has only a style, or a formula without a value.
    /// Numbers are `.float`, or a day or a time where the format shows one.
    /// Never `.number` or `.link`.
    value: Value = .empty,
    /// What is stored, when it is a number: for a date the day's number and the
    /// time as its fraction, whatever part of it the format shows.
    number: ?f64 = null,
    /// What the file has between `<v>` and `</v>`, for a cell that is not a text.
    raw: []const u8 = "",
    style: StyleId = .default,
    /// What the cell's number format shows, whatever the value is.
    shows: Shows = .number,
    /// The value is not what the cell says it is, and an import should mark it:
    /// a `.text` where a number, a boolean or a day is declared, or a `.float`
    /// under a format of days where the number names no day.
    misfit: bool = false,
    formula: ?Formula = null,
};

/// `cells` and all it holds is valid until the next call of `SheetReader.next`
/// or `SheetReader.finish`.
pub const Row = struct {
    /// Counted from 0. Rows without cells may be missing. A file made by a
    /// spreadsheet has its rows in order; nothing here makes sure of it.
    index: u32,
    /// Only the cells the file has, by ascending column, no column twice.
    cells: []const ReadCell,
    /// Hidden by hand or by a filter.
    hidden: bool,
    /// Depth in the outline.
    outline: u3,
};

pub const ReadLink = struct {
    range: cell.Range,
    /// The address as the file has it, percent-encoded; "" for a place in the
    /// workbook. Whether it is safe to open is the caller's question.
    url: []const u8,
    /// A place in the workbook (`Sheet2!A1`), or the part after `#`.
    location: []const u8,
};

/// What stands in the file behind the rows. Valid until `SheetReader.close`.
pub const Extras = struct {
    /// Merged cells; the value is in the first one.
    merged: []const cell.Range = &.{},
    links: []const ReadLink = &.{},
    /// The autofilter's range, header included.
    filter: ?cell.Range = null,
    /// Merged cells, links and filters left out because they name no cells.
    skipped: u32 = 0,
};

/// Text that lives as long as the book or the sheet, within a limit.
const Keep = struct {
    arena: std.heap.ArenaAllocator,
    left: usize,
    limit: parts.Limit,

    fn init(gpa: Allocator, max: usize, limit: parts.Limit) Keep {
        return .{ .arena = .init(gpa), .left = max, .limit = limit };
    }

    fn take(k: *Keep, p: *Part, n: usize) error{LimitExceeded}!void {
        if (n > k.left) return p.over(k.limit);
        k.left -= n;
    }

    fn dupe(k: *Keep, p: *Part, s: []const u8) Error![]const u8 {
        try k.take(p, s.len);
        return k.arena.allocator().dupe(u8, s);
    }

    /// `parts.resolve`: many sheets may name one long target.
    fn resolve(k: *Keep, p: *Part, folder: []const u8, target: []const u8) Error![]const u8 {
        try k.take(p, folder.len +| target.len);
        return parts.resolve(k.arena.allocator(), folder, target);
    }
};

/// The shared strings: one buffer, and where each string ends.
const Strings = struct {
    bytes: std.ArrayList(u8) = .empty,
    ends: std.ArrayList(usize) = .empty,

    fn deinit(s: *Strings, gpa: Allocator) void {
        s.bytes.deinit(gpa);
        s.ends.deinit(gpa);
        s.* = .{};
    }

    fn get(s: *const Strings, i: usize) ?[]const u8 {
        if (i >= s.ends.items.len) return null;
        return s.bytes.items[if (i == 0) 0 else s.ends.items[i - 1]..s.ends.items[i]];
    }
};

/// The shared string being read, as `RowText` is the cell's text being read.
const StringSink = struct {
    gpa: Allocator,
    out: *Strings,
    from: usize,
    max_text: usize,
    max_bytes: usize,

    fn append(s: *StringSink, p: *Part, bytes: []const u8) Error!void {
        if (bytes.len > s.max_text -| s.value().len) return p.over(.max_text);
        if (bytes.len > s.max_bytes -| s.out.bytes.items.len) return p.over(.max_string_bytes);
        try s.out.bytes.appendSlice(s.gpa, bytes);
    }

    fn value(s: *StringSink) []u8 {
        return s.out.bytes.items[s.from..];
    }

    fn shrink(s: *StringSink, len: usize) void {
        s.out.bytes.items.len = s.from + len;
    }
};

/// The texts of one row. A buffer that has become too small is kept until the
/// row's end, so that what was given out of it stays where it is.
const RowText = struct {
    gpa: Allocator,
    max_text: usize,
    max_bytes: usize,
    buf: []u8 = &.{},
    /// The value being read is `buf[from..end]`.
    from: usize = 0,
    end: usize = 0,
    /// Bytes in `retired`.
    before: usize = 0,
    retired: std.ArrayList([]u8) = .empty,

    fn deinit(t: *RowText) void {
        t.reset();
        t.retired.deinit(t.gpa);
        t.gpa.free(t.buf);
    }

    fn reset(t: *RowText) void {
        for (t.retired.items) |b| t.gpa.free(b);
        t.retired.clearRetainingCapacity();
        t.from = 0;
        t.end = 0;
        t.before = 0;
    }

    fn begin(t: *RowText) void {
        t.from = t.end;
    }

    fn append(t: *RowText, p: *Part, bytes: []const u8) Error!void {
        if (bytes.len > t.max_text -| (t.end - t.from)) return p.over(.max_text);
        if (bytes.len > t.max_bytes -| (t.before + t.end)) return p.over(.max_row_bytes);
        if (bytes.len > t.buf.len - t.end) try t.grow(bytes.len);
        @memcpy(t.buf[t.end..][0..bytes.len], bytes);
        t.end += bytes.len;
    }

    fn grow(t: *RowText, more: usize) Allocator.Error!void {
        const kept = t.end - t.from;
        const size = @max(4096, t.buf.len *| 2, (kept + more) *| 2);
        try t.retired.ensureUnusedCapacity(t.gpa, 1);
        const buf = try t.gpa.alloc(u8, size);
        @memcpy(buf[0..kept], t.buf[t.from..t.end]);
        t.retired.appendAssumeCapacity(t.buf);
        t.before += t.from;
        t.buf = buf;
        t.from = 0;
        t.end = kept;
    }

    fn value(t: *RowText) []u8 {
        return t.buf[t.from..t.end];
    }

    fn shrink(t: *RowText, len: usize) void {
        t.end = t.from + len;
    }
};

/// The text of the element just started, up to its end; elements in it are
/// passed over.
fn readContent(p: *Part, sink: anytype) Error!void {
    while (true) switch (try p.next()) {
        .text, .cdata => |t| try sink.append(p, t.bytes),
        .element_start => try p.skip(),
        .element_end, .end_of_document => return,
        else => {},
    };
}

/// A `<t>`: its ends are trimmed unless it says otherwise, as calamine does.
fn readT(p: *Part, sink: anytype, start: xml.reader.ElementStart) Error!void {
    var preserve = false;
    for (start.attributes) |a| {
        if (std.mem.eql(u8, a.local, "space") and std.mem.eql(u8, a.uri, xml.xml_ns)) preserve = std.mem.eql(u8, a.value, "preserve");
    }
    const from = sink.value().len;
    try readContent(p, sink);
    const got = sink.value()[from..];
    if (got.len == 0) return;
    const kept: []const u8 = if (preserve) got else trim(got);
    @memmove(got[0..kept.len], kept);
    sink.shrink(from + text.decode(got[0..kept.len]).len);
}

/// An `<si>` or an `<is>`: one text, or runs of text that make up one. Their
/// looks and the reading aids of East Asian text (`<rPh>`) are left out.
fn readString(p: *Part, sink: anytype) Error!void {
    while (try p.child()) |e| {
        if (p.is(e.name, "t")) {
            try readT(p, sink, e);
        } else if (p.is(e.name, "r")) {
            while (try p.child()) |inner| {
                if (p.is(inner.name, "t")) try readT(p, sink, inner) else try p.skip();
            }
        } else try p.skip();
    }
}

const Relationship = struct {
    /// The last segment of its type: `worksheet`.
    kind: []const u8,
    target: []const u8,
    external: bool,
};

/// Values under keys that the file chose. Not a hash map: whoever chooses the
/// keys can make all of them collide there, and each look-up a search through
/// all. Here the worst case is n log n.
fn Table(comptime Key: type, comptime V: type) type {
    return struct {
        entries: std.ArrayList(Entry) = .empty,

        const Self = @This();
        const Entry = struct { key: Key, value: V };

        fn order(a: Key, b: Key) std.math.Order {
            if (builtin.is_test) comparisons += 1;
            return if (Key == []const u8) std.mem.order(u8, a, b) else std.math.order(a, b);
        }

        /// To be called once, between the last entry and the first `get`.
        fn sort(t: *Self) void {
            std.mem.sort(Entry, t.entries.items, {}, struct {
                fn less(_: void, a: Entry, b: Entry) bool {
                    return order(a.key, b.key) == .lt;
                }
            }.less);
        }

        /// Of several with this key the one added last.
        fn get(t: *const Self, key: Key) ?*const V {
            const items = t.entries.items;
            const after = std.sort.upperBound(Entry, items, key, struct {
                fn compare(k: Key, e: Entry) std.math.Order {
                    return order(k, e.key);
                }
            }.compare);
            return if (after != 0 and order(items[after - 1].key, key) == .eq) &items[after - 1].value else null;
        }
    };
}

/// How often the tables compared two keys, for the tests.
threadlocal var comparisons: usize = 0;

const Relationships = Table([]const u8, Relationship);

/// The first part of this kind inside the package, before `sort`.
fn firstOfKind(rels: *const Relationships, kind: []const u8) ?[]const u8 {
    for (rels.entries.items) |*e| if (!e.value.external and std.mem.eql(u8, e.value.kind, kind)) return e.value.target;
    return null;
}

/// What an entry of it costs besides its texts, about.
const relationship_cost = 64;

/// The relationships an open part lists in their order, the texts in `keep`;
/// `entries` is the caller's to free.
fn readRelationships(gpa: Allocator, p: *Part, keep: *Keep) Error!Relationships {
    var list: Relationships = .{};
    errdefer list.entries.deinit(gpa);
    _ = try p.root();
    while (try p.child()) |e| : (try p.skip()) {
        if (!p.is(e.name, "Relationship")) continue;
        const id = e.attr("", "Id") orelse continue;
        const target = e.attr("", "Target") orelse continue;
        const kind = e.attr("", "Type") orelse continue;
        const mode = e.attr("", "TargetMode") orelse "";
        try keep.take(p, relationship_cost);
        try list.entries.append(gpa, .{ .key = try keep.dupe(p, id), .value = .{
            .kind = try keep.dupe(p, kind[if (std.mem.findScalarLast(u8, kind, '/')) |i| i + 1 else 0..]),
            .target = try keep.dupe(p, target),
            .external = std.ascii.eqlIgnoreCase(mode, "External"),
        } });
    }
    try p.finish();
    return list;
}

/// The part with the relationships of `name`.
fn relationshipsPart(arena: Allocator, name: []const u8) Allocator.Error![]const u8 {
    const folder = parts.folderOf(name);
    const base = if (folder.len == 0) name else name[folder.len + 1 ..];
    return arena.print("{s}{s}_rels/{s}.rels", .{ folder, if (folder.len == 0) "" else "/", base });
}

/// A cell format: the style, and what its number format shows.
const Format = struct { style: styles.Style, shows: Shows };

/// A workbook opened for reading. Memory: the archive's directory, the names,
/// the shared strings and the styles; each open sheet has its own besides.
///
/// Sheets open at the same time do not disturb one another, and each may be read
/// by a thread of its own when the allocator and the source may be used from
/// several threads. All other calls, `openSheet` and `SheetReader.close`
/// included, are for one thread at a time; `sheets`, `style` and `formatCode`
/// may be used from any thread while no other call runs.
///
/// While a sheet is open the reader must stay where it is: the sheet points to it.
pub const Reader = struct {
    gpa: Allocator,
    options: Options,
    archive: zipstream.Archive,
    keep: Keep,
    /// In the order of the tabs.
    sheets: []const SheetInfo = &.{},
    /// The sheet in front when the workbook was saved, an index into `sheets`;
    /// 0 when the file does not say, or names one it does not have.
    active_sheet: usize = 0,
    date_system: cell.DateSystem = .excel_1900,

    strings_part: []const u8 = "",
    styles_part: []const u8 = "",
    /// The two below are filled in.
    loaded: bool = false,
    strings: Strings = .{},
    style_keep: Keep,
    formats: []const Format = &.{},

    /// Finds the workbook and lists its sheets; the shared strings and the
    /// styles are read by the first `openSheet`. `source` (`FileSource`,
    /// `MemorySource` or your own) and `options.diagnostics` must outlive the
    /// reader. A cancelation (`error.Canceled`) that meets a read of the source
    /// arrives here, in `openSheet` and in `SheetReader.next` as `ReadFailed`.
    pub fn init(gpa: Allocator, source: zipstream.Source, options: Options) Error!Reader {
        var unused: Diagnostics = .{};
        const diag = options.diagnostics orelse &unused;
        diag.start("");
        const kind = try container.identify(source);
        switch (kind) {
            .encrypted => return error.Encrypted,
            .xls => return error.XlsFile,
            .zip, .other => {},
        }
        var r: Reader = .{
            .gpa = gpa,
            .options = options,
            .archive = undefined,
            .keep = .init(gpa, options.max_workbook_bytes, .max_workbook_bytes),
            .style_keep = .init(gpa, options.max_workbook_bytes, .max_workbook_bytes),
        };
        // So `cellName` has a name for every cell and every place of an error.
        r.options.max_rows = @min(options.max_rows, cell.max_rows);
        r.options.max_columns = @min(options.max_columns, cell.max_columns);
        // 0 is no limit there.
        const max_parts = @max(options.max_parts, 1);
        r.archive.initSource(gpa, source, .{ .max_entries = max_parts }) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.ReadFailed => error.ReadFailed,
            error.ZipTooManyEntries => diag.over(.max_parts),
            error.ZipNoEndRecord => if (kind == .zip) error.DamagedZip else error.NotZip,
            else => error.DamagedZip,
        };
        errdefer r.archive.deinit();
        errdefer r.keep.arena.deinit();
        const p = try gpa.create(Part);
        defer gpa.destroy(p);
        p.is_open = false;
        try r.readBook(p, diag);
        return r;
    }

    /// Every sheet must have been closed.
    pub fn deinit(r: *Reader) void {
        r.strings.deinit(r.gpa);
        r.style_keep.arena.deinit();
        r.keep.arena.deinit();
        r.archive.deinit();
        r.* = undefined;
    }

    /// The sheet with exactly this name, for `openSheet`.
    pub fn findSheet(r: *const Reader, name: []const u8) ?usize {
        for (r.sheets, 0..) |s, i| if (std.mem.eql(u8, s.name, name)) return i;
        return null;
    }

    /// The style of a cell, as far as this module knows styles. Its format code
    /// is valid until `deinit`.
    pub fn style(r: *const Reader, id: StyleId) styles.Style {
        const i = @backingInt(id);
        return if (i < r.formats.len) r.formats[i].style else .{};
    }

    /// The number format's code, valid until `deinit`; null for one of the
    /// built-in formats that differ from language to language.
    pub fn formatCode(r: *const Reader, id: StyleId) ?[]const u8 {
        return switch (r.style(id).format) {
            .general => "General",
            .builtin => |n| numfmt.builtinCode(n),
            .code => |c| c,
        };
    }

    fn open(r: *Reader, p: *Part, name: []const u8, diag: *Diagnostics) Error!void {
        return p.open(r.gpa, &r.archive, name, diag, &r.options, true);
    }

    fn readBook(r: *Reader, p: *Part, diag: *Diagnostics) Error!void {
        const arena = r.keep.arena.allocator();
        const book_part = part: {
            r.open(p, "_rels/.rels", diag) catch |e| return if (e == error.MissingPart) error.NotAWorkbook else e;
            defer p.close();
            var list = try readRelationships(r.gpa, p, &r.keep);
            defer list.entries.deinit(r.gpa);
            const target = firstOfKind(&list, "officeDocument") orelse return error.NotAWorkbook;
            break :part try r.keep.resolve(p, "", target);
        };
        if (std.ascii.endsWithIgnoreCase(book_part, ".bin")) return error.XlsbFile;
        const folder = parts.folderOf(book_part);

        var rels: Relationships = .{};
        defer rels.entries.deinit(r.gpa);
        if (r.open(p, try relationshipsPart(arena, book_part), diag)) {
            defer p.close();
            rels = try readRelationships(r.gpa, p, &r.keep);
            if (firstOfKind(&rels, "sharedStrings")) |target| r.strings_part = try r.keep.resolve(p, folder, target);
            if (firstOfKind(&rels, "styles")) |target| r.styles_part = try r.keep.resolve(p, folder, target);
            rels.sort();
        } else |e| if (e != error.MissingPart) return e;

        try r.open(p, book_part, diag);
        defer p.close();
        var sheets: std.ArrayList(SheetInfo) = .empty;
        var active: ?usize = null;
        if (!p.is((try p.root()).name, "workbook")) return error.NotAWorkbook;
        while (try p.child()) |e| {
            if (p.is(e.name, "sheets")) {
                while (try p.child()) |s| : (try p.skip()) {
                    if (!p.is(s.name, "sheet")) continue;
                    if (sheets.items.len >= r.options.max_sheets) return p.over(.max_sheets);
                    try sheets.append(arena, try r.sheetInfo(p, s, &rels, folder));
                }
                continue;
            }
            if (p.is(e.name, "bookViews")) {
                // One for each window; the first is the one that counts.
                while (try p.child()) |v| : (try p.skip()) {
                    if (active == null and p.is(v.name, "workbookView")) active = parts.parseUnsigned(usize, v.attr("", "activeTab") orelse "0") orelse 0;
                }
                continue;
            }
            if (p.is(e.name, "workbookPr")) {
                const flag = parts.parseBool(e.attr("", "date1904") orelse "0") orelse false;
                r.date_system = if (flag) .excel_1904 else .excel_1900;
            }
            try p.skip();
        }
        try p.finish();
        try r.findMissing(sheets.items);
        r.sheets = sheets.items;
        if (active) |i| if (i < r.sheets.len) {
            r.active_sheet = i;
        };
    }

    /// Clears `missing` where the archive has the part. The sheets are sorted
    /// for it: a search of the archive for each would be 10 000 times 65 536.
    fn findMissing(r: *Reader, sheets: []SheetInfo) Allocator.Error!void {
        const by_part = try r.gpa.alloc(*SheetInfo, sheets.len);
        defer r.gpa.free(by_part);
        for (by_part, sheets) |*b, *s| b.* = s;
        std.mem.sort(*SheetInfo, by_part, {}, struct {
            fn less(_: void, a: *SheetInfo, b: *SheetInfo) bool {
                return std.ascii.orderIgnoreCase(a.part, b.part) == .lt;
            }
        }.less);
        for (r.archive.entries.items) |*e| {
            const name = parts.storedName(e);
            if (name.len == 0) continue;
            const from = std.sort.lowerBound(*SheetInfo, by_part, name, struct {
                fn compare(n: []const u8, s: *SheetInfo) std.math.Order {
                    return std.ascii.orderIgnoreCase(n, s.part);
                }
            }.compare);
            for (by_part[from..]) |s| {
                // All of one part are cleared together, once.
                if (!s.missing or !std.ascii.eqlIgnoreCase(s.part, name)) break;
                s.missing = false;
            }
        }
    }

    fn sheetInfo(r: *Reader, p: *Part, e: xml.reader.ElementStart, rels: *const Relationships, folder: []const u8) Error!SheetInfo {
        var info: SheetInfo = .{ .name = "", .visibility = .visible, .kind = .other, .part = "", .missing = true };
        for (e.attributes) |a| {
            if (a.uri.len != 0) {
                // `r:id`: the namespace has a Strict and a Transitional name.
                if (!std.mem.eql(u8, a.local, "id")) continue;
                const rel = rels.get(a.value) orelse continue;
                const kinds = [_]struct { []const u8, SheetKind }{
                    .{ "worksheet", .worksheet }, .{ "chartsheet", .chart },       .{ "dialogsheet", .dialog },
                    .{ "xlMacrosheet", .macro },  .{ "xlIntlMacrosheet", .macro },
                };
                for (kinds) |k| {
                    if (std.mem.eql(u8, rel.kind, k[0])) info.kind = k[1];
                }
                if (!rel.external) info.part = try r.keep.resolve(p, folder, rel.target);
            } else if (std.mem.eql(u8, a.local, "name")) {
                info.name = try r.keep.dupe(p, a.value);
            } else if (std.mem.eql(u8, a.local, "state")) {
                if (std.mem.eql(u8, a.value, "hidden")) info.visibility = .hidden;
                if (std.mem.eql(u8, a.value, "veryHidden")) info.visibility = .very_hidden;
            }
        }
        return info;
    }

    /// What all sheets need, once.
    fn load(r: *Reader, p: *Part, diag: *Diagnostics) Error!void {
        if (r.loaded) return;
        errdefer {
            r.strings.deinit(r.gpa);
            r.formats = &.{};
            r.style_keep.arena.deinit();
            r.style_keep = .init(r.gpa, r.options.max_workbook_bytes, .max_workbook_bytes);
        }
        // Either may be missing: a cell that needs a string that is not there says so.
        if (r.strings_part.len != 0) if (r.open(p, r.strings_part, diag)) {
            defer p.close();
            try r.readStrings(p);
        } else |e| if (e != error.MissingPart) return e;
        if (r.styles_part.len != 0) if (r.open(p, r.styles_part, diag)) {
            defer p.close();
            try r.readStyles(p);
        } else |e| if (e != error.MissingPart) return e;
        r.loaded = true;
    }

    fn readStrings(r: *Reader, p: *Part) Error!void {
        const s = &r.strings;
        _ = try p.root();
        while (try p.child()) |e| {
            if (!p.is(e.name, "si")) {
                try p.skip();
                continue;
            }
            // An empty one counts too: the cells go by the number.
            const n = s.ends.items.len;
            if (n >= r.options.max_strings) return p.over(.max_strings);
            // Where each one ends costs memory too.
            const ends = (n + 1) *| @sizeOf(usize);
            if (ends > r.options.max_string_bytes) return p.over(.max_string_bytes);
            var sink: StringSink = .{
                .gpa = r.gpa,
                .out = s,
                .from = s.bytes.items.len,
                .max_text = r.options.max_text,
                .max_bytes = r.options.max_string_bytes - ends,
            };
            try readString(p, &sink);
            try s.ends.append(r.gpa, s.bytes.items.len);
        }
        try p.finish();
    }

    fn readStyles(r: *Reader, p: *Part) Error!void {
        const arena = r.style_keep.arena.allocator();
        const max = @min(r.options.max_styles, 65_536);
        const Xf = struct { format: u32, font: u32, quote: bool, wrap: bool = false, indent: u8 = 0 };
        const Font = struct { bold: bool = false, strike: bool = false };
        // What a code shows is found once: many formats may use one long code.
        const Code = struct { text: []const u8, shows: Shows };
        var codes: Table(u32, Code) = .{};
        var fonts: std.ArrayList(Font) = .empty;
        var xfs: std.ArrayList(Xf) = .empty;
        _ = try p.root();
        while (try p.child()) |group| {
            if (p.is(group.name, "numFmts")) {
                while (try p.child()) |e| : (try p.skip()) {
                    if (!p.is(e.name, "numFmt")) continue;
                    const id = parts.parseUnsigned(u32, e.attr("", "numFmtId") orelse continue) orelse continue;
                    const code = e.attr("", "formatCode") orelse continue;
                    if (codes.entries.items.len >= max) return p.over(.max_styles);
                    try codes.entries.append(arena, .{ .key = id, .value = .{ .text = try r.style_keep.dupe(p, code), .shows = numfmt.classify(code) } });
                }
            } else if (p.is(group.name, "fonts")) {
                while (try p.child()) |e| {
                    if (!p.is(e.name, "font")) {
                        try p.skip();
                        continue;
                    }
                    if (fonts.items.len >= max) return p.over(.max_styles);
                    var font: Font = .{};
                    while (try p.child()) |f| : (try p.skip()) {
                        const on = parts.parseBool(f.attr("", "val") orelse "1") orelse true;
                        if (p.is(f.name, "b")) font.bold = on;
                        if (p.is(f.name, "strike")) font.strike = on;
                    }
                    try fonts.append(arena, font);
                }
            } else if (p.is(group.name, "cellXfs")) {
                while (try p.child()) |e| {
                    if (!p.is(e.name, "xf")) {
                        try p.skip();
                        continue;
                    }
                    if (xfs.items.len >= max) return p.over(.max_styles);
                    var xf: Xf = .{
                        .format = parts.parseUnsigned(u32, e.attr("", "numFmtId") orelse "0") orelse 0,
                        .font = parts.parseUnsigned(u32, e.attr("", "fontId") orelse "0") orelse 0,
                        .quote = parts.parseBool(e.attr("", "quotePrefix") orelse "0") orelse false,
                    };
                    while (try p.child()) |a| : (try p.skip()) {
                        if (!p.is(a.name, "alignment")) continue;
                        xf.wrap = parts.parseBool(a.attr("", "wrapText") orelse "0") orelse false;
                        xf.indent = parts.parseUnsigned(u8, a.attr("", "indent") orelse "0") orelse 0;
                    }
                    try xfs.append(arena, xf);
                }
            } else try p.skip();
        }
        try p.finish();

        codes.sort();
        const formats = try arena.alloc(Format, xfs.items.len);
        for (formats, xfs.items) |*f, xf| {
            const font: Font = if (xf.font < fonts.items.len) fonts.items[xf.font] else .{};
            f.* = .{
                .style = .{
                    .bold = font.bold,
                    .strike = font.strike,
                    .wrap = xf.wrap,
                    .indent = xf.indent,
                    .quote_prefix = xf.quote,
                },
                .shows = .number,
            };
            // A code of the file's own wins over a format known by number.
            if (codes.get(xf.format)) |code| {
                if (std.ascii.eqlIgnoreCase(code.text, "General")) continue;
                f.style.format = .{ .code = code.text };
                f.shows = code.shows;
            } else if (xf.format != 0 and xf.format < styles.first_custom_format) {
                f.style.format = .{ .builtin = @intCast(xf.format) };
                f.shows = numfmt.classifyBuiltin(xf.format);
            }
        }
        r.formats = formats;
    }

    /// Open a sheet of `sheets` for reading from its first row; `SheetReader.close`
    /// ends it. Several may be open, also the same one more than once. The first
    /// call reads the shared strings and the styles of the whole workbook.
    pub fn openSheet(r: *Reader, index: usize) Error!*SheetReader {
        var unused: Diagnostics = .{};
        const diag = r.options.diagnostics orelse &unused;
        diag.start("");
        if (index >= r.sheets.len) return error.NoSuchSheet;
        const info = &r.sheets[index];
        const s = try r.gpa.create(SheetReader);
        errdefer r.gpa.destroy(s);
        s.part.is_open = false;
        try r.load(&s.part, diag);
        diag.start("");
        switch (info.kind) {
            .worksheet => if (info.part.len == 0) return error.MissingPart,
            .other => return if (info.part.len == 0) error.MissingPart else error.NotAWorksheet,
            .chart, .dialog, .macro => return error.NotAWorksheet,
        }
        errdefer diag.* = s.diagnostics;
        s.diagnostics = .{};
        try s.start(r, info);
        return s;
    }
};

/// The rows of one sheet, from the first to the last.
pub const SheetReader = struct {
    book: *Reader,
    info: *const SheetInfo,
    /// Where and why `next` or `finish` failed.
    diagnostics: Diagnostics,
    part: Part,
    /// The cells in use as the file declares them, which may be wrong or missing.
    dimension: ?cell.Range,
    /// Bytes of XML the sheet has, for a progress bar with `position`.
    size: u64,
    /// Filled in once `next` has given null, or by `finish`.
    extras: Extras,

    state: enum { rows, done, failed },
    failure: Error,
    /// The row after the last one.
    next_row: u32,
    /// The columns `<cols>` hides, for `columnHidden`.
    hidden_columns: std.StaticBitSet(cell.max_columns),
    cells: std.ArrayList(ReadCell),
    text: RowText,
    keep: Keep,
    merged: std.ArrayList(cell.Range),
    links: std.ArrayList(ReadLink),
    /// The first cells of the shared formulas, for `shift_shared_formulas`.
    masters: std.ArrayList(Master),
    /// A binary trie of their numbers, node 0 the root: 32 steps to any of
    /// them, whatever numbers a file picks. A child is a node, in the last
    /// step a master's index and 1; 0 is none.
    numbers: std.ArrayList([2]u32),
    master_texts: std.heap.ArenaAllocator,
    /// What is left of `max_shared_formula_bytes`.
    shared_left: usize,

    const Master = struct { text: []const u8, row: u32, col: u32 };

    fn start(s: *SheetReader, r: *Reader, info: *const SheetInfo) Error!void {
        const o = &r.options;
        try s.part.open(r.gpa, &r.archive, info.part, &s.diagnostics, o, false);
        s.book = r;
        s.info = info;
        s.dimension = null;
        s.size = s.part.size;
        s.extras = .{};
        s.state = .rows;
        s.failure = undefined;
        s.next_row = 0;
        s.hidden_columns = .empty;
        s.cells = .empty;
        s.text = .{ .gpa = r.gpa, .max_text = o.max_text, .max_bytes = o.max_row_bytes };
        s.keep = .init(r.gpa, o.max_link_bytes, .max_link_bytes);
        s.merged = .empty;
        s.links = .empty;
        s.masters = .empty;
        s.numbers = .empty;
        s.master_texts = .init(r.gpa);
        s.shared_left = o.max_shared_formula_bytes;
        errdefer s.release();
        if (!s.part.is((try s.part.root()).name, "worksheet")) return error.NotAWorksheet;
        while (try s.part.child()) |e| {
            if (s.part.is(e.name, "sheetData")) return;
            // Only here: the format puts it in front of the rows, and what
            // came later would be of no use to a caller that has read them.
            if (s.part.is(e.name, "cols")) try s.readCols() else try s.readOther(e);
        }
        try s.end();
    }

    fn release(s: *SheetReader) void {
        s.part.close();
        s.cells.deinit(s.book.gpa);
        s.text.deinit();
        s.keep.arena.deinit();
        s.masters.deinit(s.book.gpa);
        s.numbers.deinit(s.book.gpa);
        s.master_texts.deinit();
    }

    /// Is the column hidden, `col` counted from 0? A hidden column's cells are
    /// given like any other's. Known from `openSheet` on: the format names the
    /// columns before the rows.
    pub fn columnHidden(s: *const SheetReader, col: u32) bool {
        return col < cell.max_columns and s.hidden_columns.isSet(col);
    }

    pub fn close(s: *SheetReader) void {
        s.release();
        s.book.gpa.destroy(s);
    }

    /// Bytes of the sheet's XML read so far, of `size`; `size` after its end and
    /// after an error.
    pub fn position(s: *const SheetReader) u64 {
        return if (s.part.is_open and s.state == .rows) s.part.xml.offset() else s.size;
    }

    /// The next row the file has, valid until the next call. Null after the
    /// last one: the sheet was then read to its end and its checksum was right.
    /// Until then a damaged or cut file may still turn out to be one. An error
    /// is final and comes again; one read from the source that was canceled
    /// (`error.Canceled`) arrives as `ReadFailed`.
    pub fn next(s: *SheetReader) Error!?Row {
        return s.advance(false);
    }

    /// Pass over the rows that are left, for `extras`. What `next` gave is no
    /// longer valid.
    pub fn finish(s: *SheetReader) Error!void {
        _ = try s.advance(true);
    }

    fn advance(s: *SheetReader, to_end: bool) Error!?Row {
        switch (s.state) {
            .rows => {},
            .done => return null,
            .failed => return s.failure,
        }
        return s.read(to_end) catch |e| {
            s.state = .failed;
            s.failure = e;
            return e;
        };
    }

    fn read(s: *SheetReader, to_end: bool) Error!?Row {
        const p = &s.part;
        if (to_end) {
            // The rows' element is the innermost open one.
            try p.skip();
        } else while (try p.child()) |e| {
            if (p.is(e.name, "row")) return try s.readRow(e);
            try p.skip();
        }
        s.diagnostics.row = null;
        while (try p.child()) |e| {
            // More rows, which programs that take the last ones would see.
            if (p.is(e.name, "sheetData")) return p.malformed();
            try s.readOther(e);
        }
        try s.end();
        return null;
    }

    /// The root has ended.
    fn end(s: *SheetReader) Error!void {
        try s.part.finish();
        s.part.close();
        try s.resolveLinks();
        s.extras.merged = s.merged.items;
        s.extras.links = s.links.items;
        s.state = .done;
    }

    fn readRow(s: *SheetReader, e: xml.reader.ElementStart) Error!Row {
        const p = &s.part;
        const o = &s.book.options;
        s.text.reset();
        s.cells.clearRetainingCapacity();
        s.diagnostics.row = if (s.next_row < o.max_rows) s.next_row else null;
        var index: ?u32 = null;
        var row: Row = .{ .index = undefined, .cells = undefined, .hidden = false, .outline = 0 };
        for (e.attributes) |a| {
            if (a.uri.len != 0) continue;
            if (std.mem.eql(u8, a.local, "r")) {
                const n = parts.parseUnsigned(u32, a.value) orelse return p.malformed();
                if (n == 0) return p.malformed();
                index = n - 1;
                s.diagnostics.row = null;
                if (n > o.max_rows) return p.over(.max_rows);
                s.diagnostics.row = index;
            } else if (std.mem.eql(u8, a.local, "hidden")) {
                row.hidden = parts.parseBool(a.value) orelse false;
            } else if (std.mem.eql(u8, a.local, "outlineLevel")) {
                row.outline = @intCast(@min(parts.parseUnsigned(u8, a.value) orelse 0, 7));
            }
        }

        var next_col: u32 = 0;
        var sorted = true;
        while (try p.child()) |c| {
            if (!p.is(c.name, "c")) {
                try p.skip();
                continue;
            }
            const col = try s.readCell(c, &index, next_col);
            if (col < next_col) sorted = false;
            next_col = col + 1;
        }
        row.index = index orelse s.next_row;
        if (row.index >= o.max_rows) return p.over(.max_rows);
        // Only now: a cell may stand before the one that says which row this is.
        if (o.shift_shared_formulas) try s.shareFormulas(row.index);
        s.next_row = row.index + 1;
        if (!sorted) s.sortCells();
        row.cells = s.cells.items;
        return row;
    }

    /// By column; of two cells in one place the later one stays.
    fn sortCells(s: *SheetReader) void {
        const items = s.cells.items;
        std.mem.sort(ReadCell, items, {}, struct {
            fn less(_: void, a: ReadCell, b: ReadCell) bool {
                return a.col < b.col;
            }
        }.less);
        var n: usize = 0;
        for (items, 0..) |c, i| {
            if (i + 1 < items.len and items[i + 1].col == c.col) continue;
            items[n] = c;
            n += 1;
        }
        s.cells.items.len = n;
    }

    /// The `t=` of a cell.
    const Kind = enum {
        n,
        s,
        str,
        inlineStr,
        b,
        e,
        d,
        unknown,
    };

    /// Appends the cell and gives its column. `row` is the row's number, which
    /// a cell may bring when the row did not, but not contradict.
    fn readCell(s: *SheetReader, start_tag: xml.reader.ElementStart, row: *?u32, next_col: u32) Error!u32 {
        const p = &s.part;
        const max_columns = s.book.options.max_columns;
        const max_rows = s.book.options.max_rows;
        var c: ReadCell = .{ .col = next_col };
        errdefer s.diagnostics.column = if (c.col < max_columns) c.col else null;
        var kind: Kind = .n;
        var style: u32 = 0;
        for (start_tag.attributes) |a| {
            if (a.uri.len != 0 or a.local.len != 1) continue;
            switch (a.local[0]) {
                'r' => {
                    if (a.value.len == 0) continue;
                    const ref = cell.parseRef(a.value) orelse return p.malformed();
                    c.col = ref.col orelse return p.malformed();
                    if (ref.row) |n| if (row.*) |known| {
                        // Some programs go by the row, others by the cell.
                        if (n != known) return p.malformed();
                    } else {
                        row.* = n;
                        s.diagnostics.row = if (n < max_rows) n else null;
                        if (n >= max_rows) return p.over(.max_rows);
                    };
                },
                's' => style = parts.parseUnsigned(u32, a.value) orelse 0,
                't' => kind = std.meta.stringToEnum(Kind, a.value) orelse .unknown,
                else => {},
            }
        }
        if (c.col >= max_columns or s.cells.items.len >= max_columns) return p.over(.max_columns);
        const formats = s.book.formats;
        if (style >= formats.len) style = 0;
        if (formats.len != 0) {
            c.style = @fromBackingInt(@as(u16, @intCast(style)));
            c.shows = formats[style].shows;
        }

        var raw: ?[]u8 = null;
        var inline_text: ?[]const u8 = null;
        while (try p.child()) |e| {
            if (p.is(e.name, "v")) {
                s.text.begin();
                try readContent(p, &s.text);
                raw = s.text.value();
            } else if (p.is(e.name, "is")) {
                s.text.begin();
                try readString(p, &s.text);
                inline_text = s.text.value();
            } else if (p.is(e.name, "f")) {
                c.formula = try s.readFormula(e);
            } else try p.skip();
        }
        if (inline_text) |t| {
            c.value = .{ .text = t };
        } else if (raw) |v| try s.setValue(&c, kind, v);
        try s.cells.append(s.book.gpa, c);
        return c.col;
    }

    fn readFormula(s: *SheetReader, e: xml.reader.ElementStart) Error!Formula {
        var f: Formula = .{ .text = "" };
        if (e.attributes.len != 0) {
            const kind = e.attr("", "t") orelse "";
            if (std.mem.eql(u8, kind, "shared")) f.shared = parts.parseUnsigned(u32, e.attr("", "si") orelse "");
            if (e.attr("", "ref")) |ref| f.range = cell.parseRange(ref);
        }
        s.text.begin();
        try readContent(&s.part, &s.text);
        f.text = s.text.value();
        return f;
    }

    fn charge(s: *SheetReader, bytes: usize) Error!void {
        if (bytes > s.shared_left) return s.part.over(.max_shared_formula_bytes);
        s.shared_left -= bytes;
    }

    /// Keep the first cells of the row's shared formulas and give the others
    /// their texts, in the order of the file.
    fn shareFormulas(s: *SheetReader, row: u32) Error!void {
        for (s.cells.items) |*c| {
            const f = if (c.formula) |*f| f else continue;
            const n = f.shared orelse continue;
            s.diagnostics.column = c.col;
            if (f.text.len != 0) try s.keepMaster(n, .{ .text = f.text, .row = row, .col = c.col }) else f.text = try s.sharedText(n, row, c.col) orelse "";
        }
        s.diagnostics.column = null;
    }

    /// The master of number `n`, 1-based; 0 when there is none.
    fn masterOf(s: *const SheetReader, n: u32) u32 {
        if (s.numbers.items.len == 0) return 0;
        var at: u32 = 0;
        var bit: u6 = 32;
        while (bit != 0) {
            bit -= 1;
            at = s.numbers.items[at][@as(u1, @truncate(n >> @intCast(bit)))];
            if (at == 0) return 0;
        }
        return at;
    }

    /// A later first cell of the same number replaces the earlier one.
    fn keepMaster(s: *SheetReader, n: u32, m: Master) Error!void {
        var own = m;
        try s.charge(m.text.len);
        own.text = try s.master_texts.allocator().dupe(u8, m.text);
        const found = s.masterOf(n);
        if (found != 0) {
            s.masters.items[found - 1] = own;
            return;
        }
        const gpa = s.book.gpa;
        if (s.numbers.items.len == 0) try s.addNode();
        var at: u32 = 0;
        var bit: u6 = 32;
        while (bit != 0) {
            bit -= 1;
            const side: u1 = @truncate(n >> @intCast(bit));
            if (bit == 0) {
                try s.charge(@sizeOf(Master));
                try s.masters.append(gpa, own);
                s.numbers.items[at][side] = @intCast(s.masters.items.len);
            } else if (s.numbers.items[at][side] == 0) {
                const node = std.math.cast(u32, s.numbers.items.len) orelse return s.part.over(.max_shared_formula_bytes);
                try s.addNode();
                s.numbers.items[at][side] = node;
                at = node;
            } else at = s.numbers.items[at][side];
        }
    }

    fn addNode(s: *SheetReader) Error!void {
        try s.charge(@sizeOf([2]u32));
        try s.numbers.append(s.book.gpa, .{ 0, 0 });
    }

    /// Null when the number's first cell has not come.
    fn sharedText(s: *SheetReader, n: u32, row: u32, col: u32) Error!?[]const u8 {
        const found = s.masterOf(n);
        if (found == 0) return null;
        const m = s.masters.items[found - 1];
        try s.charge(m.text.len);
        s.text.begin();
        const Sink = struct {
            text: *RowText,
            part: *Part,
            pub fn put(out: @This(), bytes: []const u8) Error!void {
                try out.text.append(out.part, bytes);
            }
        };
        try formula.shift(m.text, @as(i64, row) - m.row, @as(i64, col) - m.col, Sink{ .text = &s.text, .part = &s.part });
        const out = s.text.value();
        try s.charge(out.len);
        return out;
    }

    fn setValue(s: *SheetReader, c: *ReadCell, kind: Kind, v: []u8) Error!void {
        if (kind == .str) {
            c.value = .{ .text = text.decode(v) };
            return;
        }
        const t = trim(v);
        // An empty `<v>` is no value, whatever the type; so in calamine.
        if (t.len == 0) return;
        c.raw = v;
        switch (kind) {
            .str => unreachable,
            .s => {
                const i = parts.parseUnsigned(usize, t) orelse return s.part.malformed();
                c.value = .{ .text = s.book.strings.get(i) orelse return s.part.malformed() };
                c.raw = "";
                return;
            },
            .n => if (parseNumber(t)) |n| {
                c.number = n;
                c.value = valueOf(n, c.shows, s.book.date_system, s.book.options.time_unit) orelse float: {
                    c.misfit = c.shows != .elapsed;
                    break :float .{ .float = n };
                };
                return;
            },
            .b => if (parts.parseBool(t)) |on| {
                c.value = .{ .boolean = on };
                return;
            },
            .e => {
                c.value = .{ .err = t };
                return;
            },
            .d => if (cell.parseIso(t, s.book.options.time_unit)) |iso| {
                c.value = switch (iso) {
                    .date => |d| .{ .date = d },
                    .time => |clock| .{ .time = clock },
                    .both => |b| switch (c.shows) {
                        .date => .{ .date = b.day },
                        .time, .elapsed => .{ .time = b.moment.time },
                        .number, .datetime => .{ .datetime = b.moment },
                    },
                };
                return;
            },
            // The text of an `inlineStr` is in an `<is>`, not in a `<v>`.
            .inlineStr, .unknown => {},
        }
        c.value = .{ .text = v };
        c.misfit = true;
    }

    /// `<col min max hidden>`, `min` and `max` counted from 1. Ranges may
    /// overlap and may run past the last column; one that names no column is
    /// passed over. A bit each, so a range costs the same however wide it is.
    fn readCols(s: *SheetReader) Error!void {
        const p = &s.part;
        while (try p.child()) |c| : (try p.skip()) {
            if (!p.is(c.name, "col")) continue;
            if (!(parts.parseBool(c.attr("", "hidden") orelse "") orelse false)) continue;
            const min = parts.parseUnsigned(u32, c.attr("", "min") orelse "") orelse continue;
            const max = parts.parseUnsigned(u32, c.attr("", "max") orelse "") orelse continue;
            if (min == 0 or min > max or min > cell.max_columns) continue;
            s.hidden_columns.setRangeValue(.{ .start = min - 1, .end = @min(max, cell.max_columns) }, true);
        }
    }

    /// A child of the sheet's root that is not its rows.
    fn readOther(s: *SheetReader, e: xml.reader.ElementStart) Error!void {
        const p = &s.part;
        const gpa = s.keep.arena.allocator();
        if (p.is(e.name, "dimension")) {
            if (e.attr("", "ref")) |ref| s.dimension = cell.parseRange(ref);
        } else if (p.is(e.name, "autoFilter")) {
            s.extras.filter = cell.parseRange(e.attr("", "ref") orelse "");
            if (s.extras.filter == null) s.extras.skipped +|= 1;
        } else if (p.is(e.name, "mergeCells")) {
            while (try p.child()) |m| : (try p.skip()) {
                if (!p.is(m.name, "mergeCell")) continue;
                const range = cell.parseRange(m.attr("", "ref") orelse "") orelse {
                    s.extras.skipped +|= 1;
                    continue;
                };
                if (s.merged.items.len >= s.book.options.max_merged) return p.over(.max_merged);
                try s.merged.append(gpa, range);
            }
            return;
        } else if (p.is(e.name, "hyperlinks")) {
            while (try p.child()) |h| : (try p.skip()) {
                if (!p.is(h.name, "hyperlink")) continue;
                const range = cell.parseRange(h.attr("", "ref") orelse "") orelse {
                    s.extras.skipped +|= 1;
                    continue;
                };
                if (s.links.items.len >= s.book.options.max_links) return p.over(.max_links);
                var link: ReadLink = .{ .range = range, .url = "", .location = "" };
                for (h.attributes) |a| {
                    // The relationship's id, until `resolveLinks`.
                    if (a.uri.len != 0 and std.mem.eql(u8, a.local, "id")) link.url = try s.keep.dupe(p, a.value);
                    if (a.uri.len == 0 and std.mem.eql(u8, a.local, "location")) link.location = try s.keep.dupe(p, a.value);
                }
                try s.links.append(gpa, link);
            }
            return;
        }
        try p.skip();
    }

    /// The addresses of the links are in a part of their own, read in the place
    /// of the sheet's, which is closed.
    fn resolveLinks(s: *SheetReader) Error!void {
        const p = &s.part;
        const gpa = s.book.gpa;
        const any = for (s.links.items) |l| {
            if (l.url.len != 0) break true;
        } else false;
        var rels: Relationships = .{};
        defer rels.entries.deinit(gpa);
        if (any) {
            const name = try relationshipsPart(s.keep.arena.allocator(), s.info.part);
            if (p.open(gpa, &s.book.archive, name, &s.diagnostics, &s.book.options, true)) {
                defer p.close();
                rels = try readRelationships(gpa, p, &s.keep);
                rels.sort();
            } else |e| if (e != error.MissingPart) return e;
        }
        var n: usize = 0;
        for (s.links.items) |l| {
            var link = l;
            if (l.url.len != 0) link.url = if (rels.get(l.url)) |rel| rel.target else "";
            if (link.url.len == 0 and link.location.len == 0) {
                s.extras.skipped +|= 1;
                continue;
            }
            s.links.items[n] = link;
            n += 1;
        }
        s.links.items.len = n;
    }
};

/// A stored number as its format shows it; null when it names no day or no
/// time of one.
fn valueOf(n: f64, shows: Shows, system: cell.DateSystem, unit: cell.TimeUnit) ?Value {
    switch (shows) {
        .number => return .{ .float = n },
        .elapsed => return if (n <= 1) .{ .time = cell.timeFromSerial(n, unit) catch return null } else null,
        .time => return .{ .time = cell.timeFromSerial(n, unit) catch return null },
        .date => return .{ .date = cell.dayOfSerial(n, system) catch return null },
        .datetime => {
            if (cell.dateTimeFromSerial(n, system, unit)) |d| return .{ .datetime = d } else |_| {}
            // Before the first day there is still a time.
            if (system == .excel_1900 and n < 1) return .{ .time = cell.timeFromSerial(n, unit) catch return null };
            return null;
        },
    }
}

/// A decimal number as XML Schema writes a double, without its `INF` and `NaN`.
/// Null for anything else, and for one too large for a double.
fn parseNumber(s: []const u8) ?f64 {
    var i: usize = 0;
    const negative = s[0] == '-';
    if (negative or s[0] == '+') i += 1;
    var mantissa: u64 = 0;
    var digits: usize = 0;
    var fraction: usize = 0;
    while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
        mantissa = mantissa *% 10 +% (s[i] - '0');
        digits += 1;
    }
    if (i < s.len and s[i] == '.') {
        i += 1;
        while (i < s.len and std.ascii.isDigit(s[i])) : (i += 1) {
            mantissa = mantissa *% 10 +% (s[i] - '0');
            digits += 1;
            fraction += 1;
        }
    }
    if (digits == 0) return null;
    // Up to 15 digits and a power of ten that a double holds exactly: one
    // division gives the nearest double.
    if (i == s.len and digits <= 15) {
        const v = @as(f64, @floatFromInt(mantissa)) / powers_of_ten[fraction];
        return if (negative) -v else v;
    }
    if (i < s.len) {
        if (s[i] != 'e' and s[i] != 'E') return null;
        i += 1;
        if (i < s.len and (s[i] == '-' or s[i] == '+')) i += 1;
        if (i == s.len) return null;
        for (s[i..]) |c| if (!std.ascii.isDigit(c)) return null;
    }
    const v = std.fmt.parseFloat(f64, s) catch return null;
    return if (std.math.isFinite(v)) v else null;
}

const powers_of_ten: [16]f64 = .{ 1, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15 };

test "numbers" {
    const expect = std.testing.expectEqual;
    for ([_][]const u8{
        "0",               "1",                  "12.5",               "0.1",   "-7.25",              "+3",                     ".5",       "5.",
        "1E-3",            "1.1000000000000001", "46023.520833333336", "1e300", "123456789012345",    "1234567890123456789012", "4.9e-324", "0.30000000000000004",
        "999999999999999", "0.000000000000001",  "-0.99999999999999",  "1e+5",  "0.1234567890123456", ".1234567890123456",
    }) |s| try expect(try std.fmt.parseFloat(f64, s), parseNumber(s).?);
    try std.testing.expect(std.math.signbit(parseNumber("-0").?));
    for ([_][]const u8{ "-", "+", ".", "e5", "1e", "1e+", "1,5", "0x10", "1_000", "inf", "NaN", "INF", "1 2", "1e999", "--1", "1.2.3", "1e5.5", "1f", "1e5x", "1e1_0" }) |s| {
        errdefer std.debug.print("{s}\n", .{s});
        try expect(@as(?f64, null), parseNumber(s));
    }
}

test "keys that collide in a hash map cost no more here" {
    const gpa = std.testing.allocator;
    const n = 1 << 12;
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var names: Table([]const u8, usize) = .{};
    var numbers: Table(u32, usize) = .{};
    // Where a map of twice the size would put each: all in one 64th of it.
    var i: usize = 0;
    while (names.entries.items.len < n) : (i += 1) {
        const id = try arena.print("rId{d}", .{i});
        if (std.hash.Wyhash.hash(0, id) & (2 * n - 1) < 2 * n / 64) try names.entries.append(arena, .{ .key = id, .value = names.entries.items.len });
    }
    for (0..n) |k| try numbers.entries.append(arena, .{ .key = @intCast((k * 7) % n), .value = k });
    comparisons = 0;
    names.sort();
    for (names.entries.items) |*e| try std.testing.expectEqual(&e.value, names.get(e.key).?);
    try std.testing.expect(comparisons > n);
    // 4096 has 12 bits: some 25 for each to sort, 14 to find. All against all is 8 million.
    try std.testing.expect(comparisons < n * 64);
    comparisons = 0;
    numbers.sort();
    for (0..n) |k| try std.testing.expectEqual(k, numbers.get(@intCast((k * 7) % n)).?.*);
    try std.testing.expect(comparisons < n * 64);
    try std.testing.expectEqual(@as(?*const usize, null), numbers.get(n));
    try std.testing.expectEqual(@as(?*const usize, null), names.get("rId"));
}

test "of equal keys the last one counts" {
    const gpa = std.testing.allocator;
    var t: Table(u32, usize) = .{};
    defer t.entries.deinit(gpa);
    try std.testing.expectEqual(@as(?*const usize, null), t.get(0));
    for ([_]u32{ 5, 1, 5, 3, 1, 5, 9 }, 0..) |k, v| try t.entries.append(gpa, .{ .key = k, .value = v });
    t.sort();
    for ([_]u32{ 1, 3, 5, 9 }, [_]usize{ 4, 3, 5, 6 }) |k, v| try std.testing.expectEqual(v, t.get(k).?.*);
    for ([_]u32{ 0, 2, 4, 10 }) |k| try std.testing.expectEqual(@as(?*const usize, null), t.get(k));
}

test "a day stays a day, whatever the time is rounded to" {
    const eve = 46_014 + 86_399.6 / 86_400.0;
    const day: cell.Date = .{ .year = 2025, .month = 12, .day = 23 };
    const next: cell.Date = .{ .year = 2025, .month = 12, .day = 24 };
    for ([_]cell.TimeUnit{ .second, .millisecond, .microsecond }) |unit|
        try std.testing.expectEqual(Value{ .date = day }, valueOf(eve, .date, .excel_1900, unit).?);
    try std.testing.expectEqual(Value{ .datetime = .{ .date = next, .time = .{ .hour = 0 } } }, valueOf(eve, .datetime, .excel_1900, .second).?);
    try std.testing.expectEqual(day, valueOf(eve, .datetime, .excel_1900, .millisecond).?.datetime.date);
}

test "what a number is under each format" {
    const expect = std.testing.expectEqual;
    const day: cell.Date = .{ .year = 2026, .month = 1, .day = 1 };
    const noon: cell.Time = .{ .hour = 12 };
    const n = 46023.5;
    const of = struct {
        fn of(v: f64, shows: Shows) ?Value {
            return valueOf(v, shows, .excel_1900, .millisecond);
        }
    }.of;
    try expect(Value{ .float = n }, of(n, .number).?);
    try expect(Value{ .date = day }, of(n, .date).?);
    try expect(Value{ .time = noon }, of(n, .time).?);
    try expect(Value{ .datetime = .{ .date = day, .time = noon } }, of(n, .datetime).?);
    try expect(@as(?Value, null), of(n, .elapsed));
    try expect(Value{ .time = noon }, of(0.5, .elapsed).?);
    try expect(Value{ .time = .{ .hour = 24 } }, of(1, .elapsed).?);
    try expect(Value{ .time = .{ .hour = 24 } }, of(1, .time).?);
    try expect(Value{ .time = noon }, of(0.5, .datetime).?);
    try expect(@as(?Value, null), of(0.5, .date));
    for ([_]Shows{ .date, .datetime }) |shows| for ([_]f64{ 60, -1, 3_000_000 }) |v| try expect(@as(?Value, null), of(v, shows));
    try expect(@as(?Value, null), of(-0.5, .time));
    try expect(@as(?Value, null), of(-0.5, .elapsed));
    // Day 0 is one in the other system.
    try expect(Value{ .datetime = .{ .date = .{ .year = 1904, .month = 1, .day = 1 }, .time = noon } }, valueOf(0.5, .datetime, .excel_1904, .second).?);
}
