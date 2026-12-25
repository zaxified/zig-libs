// SPDX-License-Identifier: MIT

//! The rows of the private copy, from a text file or a workbook.

const std = @import("std");
const csvstream = @import("csvstream");
const xlsx = @import("xlsx");
const root = @import("root.zig");
const copy = @import("copy.zig");
const detect = @import("detect.zig");

const Allocator = std.mem.Allocator;
const Error = root.Error;
const Value = root.Value;
const Row = root.Row;

const sample_len = 64 * 1024;

pub const Source = struct {
    gpa: Allocator,
    io: std.Io,
    file: std.Io.File,
    options: root.Options,
    layout: root.Layout,
    /// Records and rows with nothing in them, passed over since the last start.
    blank_rows: u64 = 0,
    /// Merged ranges of the sheet, known once `next` has given null. The value
    /// of a range is in its first cell.
    merged_ranges: usize = 0,
    diagnostics: root.Diagnostics = .{},

    arena: std.heap.ArenaAllocator,
    row_arena: std.heap.ArenaAllocator,
    cells: std.ArrayList(Value) = .empty,
    failure: ?Error = null,
    csv: ?csvstream.StreamReader = null,
    fields: [][]const u8 = &.{},
    book: ?*Book = null,

    const Book = struct {
        file_source: xlsx.FileSource,
        reader: xlsx.Reader,
        diagnostics: xlsx.Diagnostics = .{},
        sheet: ?*xlsx.SheetReader = null,
        index: usize = 0,
    };

    /// Recognise the table of `file`, a private copy made by `tabfile.copy` (or
    /// any UTF-8 text without NULs, or any workbook). The file stays the
    /// caller's and must outlive the source unchanged.
    pub fn open(gpa: Allocator, io: std.Io, file: std.Io.File, options: root.Options) Error!*Source {
        if (options.diagnostics) |d| d.* = .{};
        const s = try gpa.create(Source);
        s.* = .{
            .gpa = gpa,
            .io = io,
            .file = file,
            .options = options,
            .layout = .{ .format = .text, .quote = options.quote },
            .arena = .init(gpa),
            .row_arena = .init(gpa),
        };
        errdefer s.deinit();
        errdefer if (options.diagnostics) |d| {
            d.* = s.diagnostics;
        };
        var head: [8]u8 = undefined;
        const n = file.readPositionalAll(io, &head, 0) catch |e| return copy.failed(io, e, error.ReadFailed);
        if (copy.isWorkbook(head[0..n])) try s.openBook() else try s.openText();
        return s;
    }

    pub fn deinit(s: *Source) void {
        const gpa = s.gpa;
        if (s.csv) |*r| r.deinit();
        if (s.book) |b| {
            if (b.sheet) |open_sheet| open_sheet.close();
            b.reader.deinit();
            gpa.destroy(b);
        }
        s.cells.deinit(gpa);
        gpa.free(s.fields);
        s.row_arena.deinit();
        s.arena.deinit();
        gpa.destroy(s);
    }

    /// The sheets of a workbook, in the order of the tabs; none for a text.
    pub fn sheets(s: *const Source) []const xlsx.SheetInfo {
        return if (s.book) |b| b.reader.sheets else &.{};
    }

    /// The sheet being read, an index into `sheets()`.
    pub fn sheet(s: *const Source) usize {
        return if (s.book) |b| b.index else 0;
    }

    /// Is column `column` of the table hidden, `row.cells[column]` of every row?
    /// Workbooks only: a hidden column's cells are read like others, as a hidden
    /// row's are.
    pub fn columnHidden(s: *const Source, column: usize) bool {
        const b = s.book orelse return false;
        const sh = b.sheet orelse return false;
        return sh.columnHidden(std.math.cast(u32, column +| s.layout.first_column) orelse return false);
    }

    /// The next row that has anything in it, valid until the next call. An
    /// error is final until `rewind`. A damaged workbook may show only at its
    /// end: commit nothing before this has given null.
    pub fn next(s: *Source) Error!?Row {
        if (s.failure) |e| return e;
        _ = s.row_arena.reset(.retain_capacity);
        const row = if (s.book != null) s.nextSheetRow() else s.nextRecord();
        return row catch |e| {
            s.failure = e;
            return e;
        };
    }

    /// Start again from the first row.
    pub fn rewind(s: *Source) Error!void {
        s.failure = null;
        s.diagnostics = .{};
        s.blank_rows = 0;
        s.merged_ranges = 0;
        const restarted = if (s.book != null) s.restartSheet() else s.restartText();
        // Nothing is open after a failed restart: `next` gives the same error.
        restarted catch |e| {
            s.failure = e;
            return e;
        };
    }

    fn over(s: *Source, limit: root.Limit) error{LimitExceeded} {
        s.diagnostics.limit = limit;
        return error.LimitExceeded;
    }

    // ── text files ──────────────────────────────────────────────────────────

    fn openText(s: *Source) Error!void {
        const o = &s.options;
        if (o.quote == '\n' or o.quote == '\r') return error.InvalidDialect;
        const buf = try s.gpa.alloc(u8, sample_len);
        defer s.gpa.free(buf);
        const got = s.file.readPositionalAll(s.io, buf, 0) catch |e| return copy.failed(s.io, e, error.ReadFailed);
        const cut = got == buf.len;
        var sample: []const u8 = csvstream.stripBom(buf[0..got]);
        if (std.mem.findScalar(u8, sample, 0) != null) return error.NotATable;

        var scratch_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer scratch_state.deinit();
        const scratch = scratch_state.allocator();

        var lines_before: u32 = 0;
        var given: ?u8 = o.delimiter;
        if (detect.sepLine(sample)) |sep| {
            s.layout.sep_line = true;
            lines_before = 1;
            sample = sample[sep.len..];
            if (given == null) given = sep.delimiter;
        }
        const chosen: detect.Delimiter = if (given) |d|
            .{ .byte = d, .sure = .given }
        else
            try detect.delimiter(scratch, sample, cut, o.delimiters, o.quote, o.max_quoted_lines, o.known_names);
        const d = chosen.byte;
        if (d == '\n' or d == '\r' or (o.quote != 0 and d == o.quote)) return error.InvalidDialect;
        s.layout.delimiter = if (d == 0) null else d;
        s.layout.delimiter_sure = chosen.sure;

        var list = try detect.records(scratch, sample, cut, d, o.quote, o.max_quoted_lines);
        const u = detect.usual(list, if (d == 0) 1 else 2);
        const columns: u32 = if (u.count == 0) @intFromBool(list.len != 0) else u.count;
        // Where a header is looked for.
        var start: usize = if (u.count == 0) 0 else u.start;
        var header: ?usize = null;
        switch (o.header) {
            .none => s.layout.header_sure = .given,
            .row => |at| {
                header = for (list, 0..) |r, i| {
                    if (r.at + lines_before == at) break i;
                } else null;
                if (header == null) {
                    const reached = if (list.len == 0) lines_before else list[list.len - 1].at + lines_before;
                    if (at <= reached or at > o.max_header_row) return error.NoSuchRow;
                    const bytes = try s.readOnTo(scratch, at) orelse return error.NoSuchRow;
                    const more = try scratch.alloc(detect.Record, list.len + 1);
                    @memcpy(more[0..list.len], list);
                    more[list.len] = .{ .at = at - lines_before, .count = 0, .bytes = bytes };
                    list = more;
                    header = list.len - 1;
                }
                s.layout.header_sure = .given;
            },
            .auto => {
                const need = @min(2, columns);
                header = for (list, 0..) |r, i| {
                    if (need != 0 and try detect.known(scratch, r, d, o.quote, o.known_names) >= need) break i;
                } else null;
                if (header != null) {
                    s.layout.header_sure = .certain;
                } else if (u.count != 0 and u.start != 0 and try s.headsShort(scratch, list, u.start - 1, columns, d)) {
                    // As a choice between a header and a title of one cell less.
                    header = u.start - 1;
                    s.layout.header_sure = .guess;
                } else if (start < list.len) {
                    const table = start;
                    start = try s.pastTitles(scratch, list, table, columns, d);
                    var filled = false;
                    var values = false;
                    for (try s.split(scratch, list[start].bytes, d)) |f| {
                        if (f.len != 0) filled = true;
                        if (detect.looksLikeValue(f)) values = true;
                    }
                    if (filled and !values) header = start;
                    s.layout.header_sure = .likely;
                    if (header != null) {
                        const below = for (list[start + 1 ..]) |r| {
                            const found = for (try s.split(scratch, r.bytes, d)) |f| {
                                if (detect.looksLikeValue(f)) break true;
                            } else false;
                            if (found) break true;
                        } else false;
                        // What looks like a title may be a row of data with
                        // a first cell only: the lines marked away say so.
                        if (!below or start != table) s.layout.header_sure = .guess;
                    }
                }
            },
        }
        if (header) |h| {
            if (list[h].cut) {
                s.diagnostics.row = list[h].at + lines_before;
                return s.over(.record_size);
            }
            start = h;
        } else {
            // Without a header only a line of one field is above a table of more:
            // what may be data is not marked away. Fields, not filled ones:
            // `Novak;;` may well be the first row of the data.
            start = for (list, 0..) |r, i| {
                if (r.count >= @min(2, columns)) break i;
            } else 0;
        }
        // A header's own width is checked by `split` below.
        if (header == null and columns > o.max_columns) {
            s.diagnostics.row = list[start].at + lines_before;
            return s.over(.columns);
        }
        s.layout.columns = columns;
        if (start < list.len) s.layout.table_row = list[start].at + lines_before;
        if (header) |h| {
            const names = try s.split(scratch, list[h].bytes, d);
            // A header a caption short of the records under it: of a column of
            // row names in front, or of the empty field a delimiter at the end
            // of every record leaves behind. Over `max_columns` the header stays
            // as it is, and the records say what is wrong.
            const short = names.len >= 2 and names.len + 1 == columns and columns <= o.max_columns and
                h + 1 < list.len and list[h + 1].count == columns;
            const width = names.len + @intFromBool(short);
            const own = try s.arena.allocator().alloc([]const u8, width);
            @memset(own, "");
            const front = short and !try s.endsEmpty(scratch, list[h + 1 ..], columns, d);
            for (names, own[@intFromBool(front)..][0..names.len]) |name, *to| to.* = try s.arena.allocator().dupe(u8, name);
            s.layout.names = own;
            s.layout.columns = @intCast(width);
            s.layout.header_row = s.layout.table_row;
        }
        // The limit may be far more than any record has: `splitRecord` grows it.
        s.fields = try s.gpa.alloc([]const u8, @min(o.max_columns, 64));
        try s.restartText();
    }

    /// Is record `h`, one field less than the table, its header? Every field of
    /// it a text, and a value in the full record under it: else that one may
    /// well be the header, under a title of two cells.
    fn headsShort(s: *Source, arena: Allocator, list: []const detect.Record, h: usize, columns: u32, d: u8) Error!bool {
        if (list[h].count < 2 or list[h].count + 1 != columns) return false;
        for (try s.split(arena, list[h].bytes, d)) |f| {
            if (f.len == 0 or detect.looksLikeValue(f)) return false;
        }
        for (try s.split(arena, list[h + 1].bytes, d)) |f| {
            if (detect.looksLikeValue(f)) return true;
        }
        return false;
    }

    /// Is the last field of every full record empty?
    fn endsEmpty(s: *Source, arena: Allocator, list: []const detect.Record, columns: u32, d: u8) Error!bool {
        for (list) |r| {
            if (r.count != columns) continue;
            const fields = try s.split(arena, r.bytes, d);
            if (fields[fields.len - 1].len != 0) return false;
        }
        return true;
    }

    /// The header's place under titles: lines with no text past their first
    /// field, as merged cells (`Price list;;;`) and empty quoted rows are
    /// exported, over a line with a caption in every column. `start` when there is no such line under them.
    fn pastTitles(s: *Source, arena: Allocator, list: []const detect.Record, start: usize, columns: u32, d: u8) Error!usize {
        if (columns < 2) return start;
        var i = start;
        titles: while (i < list.len and list[i].count == columns) : (i += 1) {
            for (try s.split(arena, list[i].bytes, d), 0..) |f, at| {
                if (f.len != 0 and at != 0) break :titles;
            }
        }
        if (i == start or i == list.len or list[i].count != columns) return start;
        for (try s.split(arena, list[i].bytes, d)) |f| {
            if (f.len == 0 or detect.looksLikeValue(f)) return start;
        }
        return i;
    }

    fn split(s: *Source, arena: Allocator, bytes: []const u8, d: u8) Error![]const []const u8 {
        const buf = try arena.alloc([]const u8, @min(csvstream.countFields(bytes, d, s.options.quote), s.options.max_columns +| 1));
        if (buf.len > s.options.max_columns) return s.over(.columns);
        return csvstream.splitFields(bytes, buf, d, s.options.quote, arena) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.FieldBufferTooSmall => s.over(.columns),
            // Only a strict split gives the others.
            else => error.InvalidDialect,
        };
    }

    /// The record that starts on line `at`, which is beyond the sample; null
    /// when the file has none there.
    fn readOnTo(s: *Source, arena: Allocator, at: u32) Error!?[]const u8 {
        var reader = try s.textReader();
        defer reader.deinit();
        const d = s.layout.delimiter orelse 0;
        while (try s.record(&reader)) |rec| {
            if (rec.line_number < at) continue;
            if (rec.line_number > at or detect.isBlank(rec.bytes, d)) return null;
            if (rec.bytes.len > s.options.max_record_bytes) {
                s.diagnostics.row = at;
                return s.over(.record_size);
            }
            return try arena.dupe(u8, rec.bytes);
        }
        return null;
    }

    fn record(s: *Source, reader: *csvstream.StreamReader) Error!?csvstream.LineSlice {
        return reader.next() catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.RecordTooLong => {
                s.diagnostics.row = std.math.cast(u32, reader.lines.line);
                return s.over(.record_size);
            },
            else => copy.failed(s.io, e, error.ReadFailed),
        };
    }

    fn restartText(s: *Source) Error!void {
        if (s.csv) |*r| r.deinit();
        s.csv = null;
        s.csv = try s.textReader();
    }

    fn textReader(s: *Source) Error!csvstream.StreamReader {
        return csvstream.StreamReader.init(s.io, s.gpa, s.file, .{
            .delimiter = s.layout.delimiter orelse 0,
            .quote = s.options.quote,
            .chunk_size = s.options.max_record_bytes,
            .max_record_len = s.options.max_record_bytes,
            .quoted_newlines = .span,
            .max_quoted_lines = s.options.max_quoted_lines,
            // A record may have fewer or more fields than the table and still
            // hold a quoted line break.
            .field_check = .none,
        }) catch |e| return switch (e) {
            error.InvalidDialect => error.InvalidDialect,
            else => copy.failed(s.io, e, error.ReadFailed),
        };
    }

    fn nextRecord(s: *Source) Error!?Row {
        const reader = &s.csv.?;
        const d = s.layout.delimiter orelse 0;
        while (true) {
            const rec = try s.record(reader) orelse return null;
            const at: u32 = @intCast(@min(rec.line_number, std.math.maxInt(u32)));
            if (s.layout.sep_line and at == 1) continue;
            if (detect.isBlank(rec.bytes, d)) {
                s.blank_rows += 1;
                continue;
            }
            s.diagnostics.row = at;
            if (rec.bytes.len > s.options.max_record_bytes) return s.over(.record_size);
            const arena = s.row_arena.allocator();
            const fields = try s.splitRecord(arena, rec.bytes, d);
            s.cells.clearRetainingCapacity();
            try s.cells.ensureTotalCapacity(s.gpa, @max(fields.len, s.layout.columns));
            for (fields) |f| s.cells.appendAssumeCapacity(if (f.len == 0) .empty else .{ .text = f });
            while (s.cells.items.len < s.layout.columns) s.cells.appendAssumeCapacity(.empty);
            // A stray quote takes the rest of its line into the last field.
            if (rec.unbalanced_quote and fields.len != 0) {
                s.cells.items[fields.len - 1] = .{ .bad = .{ .why = .unclosed_quote, .raw = fields[fields.len - 1] } };
            }
            // One that closed lines further down has swallowed rows: the record
            // is not the table's width and a field holds what separates fields
            // and records. Empty fields at the end are not width: a delimiter
            // at the end of a line is common.
            var filled = fields.len;
            while (filled != 0 and fields[filled - 1].len == 0) filled -= 1;
            if (rec.spanned and (fields.len < s.layout.columns or filled > s.layout.columns)) for (fields, 0..) |f, i| {
                if (std.mem.findScalar(u8, f, '\n') != null and std.mem.findScalar(u8, f, d) != null) {
                    s.cells.items[i] = .{ .bad = .{ .why = .unclosed_quote, .raw = f } };
                }
            };
            var row: Row = .{ .at = at, .place = s.place(at), .cells = s.cells.items };
            if (row.place == .data) row.total = s.captionTotal(row.cells);
            return row;
        }
    }

    /// The fields of a record, at most `max_columns`, in `fields`.
    fn splitRecord(s: *Source, arena: Allocator, bytes: []const u8, d: u8) Error![]const []const u8 {
        while (true) {
            return csvstream.splitFields(bytes, s.fields, d, s.options.quote, arena) catch |e| switch (e) {
                error.OutOfMemory => error.OutOfMemory,
                error.FieldBufferTooSmall => {
                    const max = s.options.max_columns;
                    if (s.fields.len >= max) return s.over(.columns);
                    s.fields = try s.gpa.realloc(s.fields, @min(max, s.fields.len *| 2));
                    continue;
                },
                // Only a strict split gives the others.
                else => error.InvalidDialect,
            };
        }
    }

    fn place(s: *const Source, at: u32) Row.Place {
        const table = s.layout.table_row orelse return .data;
        if (at < table) return .above;
        return if (s.layout.header_row == at) .header else .data;
    }

    fn captionTotal(s: *const Source, cells: []const Value) ?Row.Total {
        var filled: usize = 0;
        var first: ?Value = null;
        for (cells) |c| if (c != .empty) {
            filled += 1;
            if (first == null) first = c;
        };
        const f = first orelse return null;
        if (f != .text or filled >= s.layout.columns) return null;
        return if (detect.isOneOf(f.text, s.options.total_captions)) .caption else null;
    }

    // ── workbooks ───────────────────────────────────────────────────────────

    fn bookError(s: *Source, diag: *const xlsx.Diagnostics, e: xlsx.ReadError) Error {
        if (diag.row) |r| s.diagnostics.row = r + 1;
        s.diagnostics.column = diag.column;
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.ReadFailed => error.ReadFailed,
            error.NotZip, error.NotAWorkbook, error.NotAWorksheet => error.NotATable,
            error.XlsFile => error.OldWorkbook,
            error.XlsbFile => error.BinaryWorkbook,
            error.Encrypted => error.PasswordProtected,
            error.LimitExceeded => s.over(.workbook),
            error.NoSuchSheet => error.NoSuchSheet,
            error.DamagedZip, error.MissingPart, error.DuplicatePart, error.MalformedPart, error.ChecksumMismatch, error.UnsupportedEncoding, error.UnsupportedCompression => error.Damaged,
        };
    }

    fn openBook(s: *Source) Error!void {
        s.layout.format = .workbook;
        const b = try s.gpa.create(Book);
        var options = s.options.workbook;
        options.diagnostics = &b.diagnostics;
        options.max_columns = @min(options.max_columns, xlsx.max_columns);
        b.* = .{
            .file_source = xlsx.FileSource.init(s.io, s.file) catch {
                s.gpa.destroy(b);
                return error.ReadFailed;
            },
            .reader = undefined,
        };
        b.reader = xlsx.Reader.init(s.gpa, b.file_source.source(), options) catch |e| {
            const mapped = s.bookError(&b.diagnostics, e);
            s.gpa.destroy(b);
            return mapped;
        };
        s.book = b;
        b.index = s.options.sheet orelse defaultSheet(&b.reader);
        if (b.index >= b.reader.sheets.len) return error.NoSuchSheet;
        try s.recogniseSheet();
        try s.restartSheet();
    }

    fn defaultSheet(r: *const xlsx.Reader) usize {
        const shown = struct {
            fn shown(info: xlsx.SheetInfo) bool {
                return info.kind == .worksheet and info.visibility == .visible;
            }
        }.shown;
        if (r.active_sheet < r.sheets.len and shown(r.sheets[r.active_sheet])) return r.active_sheet;
        for (r.sheets, 0..) |info, i| if (shown(info)) return i;
        for (r.sheets, 0..) |info, i| if (info.kind == .worksheet) return i;
        return 0;
    }

    fn restartSheet(s: *Source) Error!void {
        const b = s.book.?;
        if (b.sheet) |sh| sh.close();
        b.sheet = null;
        b.sheet = b.reader.openSheet(b.index) catch |e| return s.bookError(&b.diagnostics, e);
    }

    fn sheetRow(s: *Source) Error!?xlsx.Row {
        const b = s.book.?;
        const sh = b.sheet.?;
        return sh.next() catch |e| return s.bookError(&sh.diagnostics, e);
    }

    fn isFilled(c: xlsx.ReadCell) bool {
        if (c.formula != null) return true;
        return switch (c.value) {
            .empty => false,
            .text => |t| t.len != 0,
            else => true,
        };
    }

    const Sampled = struct {
        first: u32,
        last: u32,
        /// Cells that are one of the caller's names.
        known: u32,
        /// Texts only, none of which looks like a value.
        texts: bool,
    };

    fn recogniseSheet(s: *Source) Error!void {
        const o = &s.options;
        var scratch_state: std.heap.ArenaAllocator = .init(s.gpa);
        defer scratch_state.deinit();
        const scratch = scratch_state.allocator();

        var list: std.ArrayList(detect.Record) = .empty;
        var rows: std.ArrayList(Sampled) = .empty;
        const wanted: ?u32 = if (o.header == .row) o.header.row else null;
        var found_wanted = false;
        try s.restartSheet();
        while (try s.sheetRow()) |row| {
            const at = row.index +| 1;
            var r: Sampled = .{ .first = 0, .last = 0, .known = 0, .texts = true };
            var filled: u32 = 0;
            for (row.cells) |c| {
                if (!isFilled(c)) continue;
                if (filled == 0) r.first = c.col;
                r.last = c.col;
                filled += 1;
                if (c.value == .text and c.formula == null) {
                    if (detect.looksLikeValue(c.value.text)) r.texts = false;
                    if (detect.isOneOf(c.value.text, o.known_names)) r.known += 1;
                } else r.texts = false;
            }
            if (filled == 0) continue;
            const is_wanted = wanted == at;
            if (list.items.len < detect.max_records or is_wanted) {
                try list.append(scratch, .{ .at = at, .count = filled });
                try rows.append(scratch, r);
            }
            if (is_wanted) found_wanted = true;
            if (list.items.len >= detect.max_records and (wanted == null or found_wanted or at > wanted.?)) break;
        }

        const u = detect.usual(list.items, 1);
        var header: ?usize = null;
        // A header with a caption less than the columns under it.
        var short = false;
        switch (o.header) {
            .none => s.layout.header_sure = .given,
            .row => |at| {
                header = for (list.items, 0..) |r, i| {
                    if (r.at == at) break i;
                } else return error.NoSuchRow;
                s.layout.header_sure = .given;
            },
            .auto => {
                const need = @min(2, u.count);
                header = for (rows.items, 0..) |r, i| {
                    if (need != 0 and r.known >= need) break i;
                } else null;
                if (header != null) {
                    s.layout.header_sure = .certain;
                } else {
                    header = for (rows.items, list.items, 0..) |r, l, i| {
                        if (r.texts and l.count >= u.count) break i;
                        if (r.texts and l.count >= 2 and l.count + 1 == u.count and shortHeader(rows.items, list.items, i, u.count)) {
                            short = true;
                            break i;
                        }
                        // Values in a full row: the data has begun.
                        if (l.count >= u.count) break null;
                    } else null;
                    s.layout.header_sure = .likely;
                    if (header) |h| {
                        const below = for (rows.items[h + 1 ..]) |r| {
                            if (!r.texts) break true;
                        } else false;
                        if (!below) s.layout.header_sure = .guess;
                    }
                }
            },
        }
        // Without a header the table starts at the first row of two cells, of
        // one in a table of one column: a preamble of two comes back as data.
        const start = header orelse for (list.items, 0..) |r, i| {
            if (r.count >= @min(2, u.count)) break i;
        } else 0;
        if (start >= list.items.len) return;

        // With a header, a stray note left of it does not widen the table, but
        // a column without a caption that the data rows start in does.
        var first: u32 = std.math.maxInt(u32);
        var last: u32 = 0;
        if (header) |h| {
            first = rows.items[h].first;
            last = rows.items[h].last;
            const starts = try scratch.alloc(detect.Record, rows.items.len - h - 1);
            for (rows.items[h + 1 ..], starts) |r, *to| to.* = .{ .at = 0, .count = r.first + 1 };
            if (detect.mostFrequent(starts)) |common| first = @min(first, common - 1);
            if (short) {
                for (rows.items[h + 1 ..], starts) |r, *to| to.* = .{ .at = 0, .count = r.last + 1 };
                if (detect.mostFrequent(starts)) |common| last = @max(last, common - 1);
            }
        } else {
            for (rows.items[start..]) |r| {
                first = @min(first, r.first);
                last = @max(last, r.last);
            }
        }
        const columns = last -| first + 1;
        if (columns > o.max_columns) {
            s.diagnostics.row = list.items[start].at;
            return s.over(.columns);
        }
        s.layout.first_column = first;
        s.layout.columns = columns;
        s.layout.table_row = list.items[start].at;
        if (header == null) return;
        s.layout.header_row = s.layout.table_row;

        const names = try s.arena.allocator().alloc([]const u8, columns);
        @memset(names, "");
        try s.restartSheet();
        while (try s.sheetRow()) |row| {
            if (row.index +| 1 != s.layout.header_row.?) continue;
            for (row.cells) |c| {
                if (c.col < first or c.col - first >= columns) continue;
                const own = s.arena.allocator();
                names[c.col - first] = switch (s.value(c)) {
                    .date => |d| try own.print("{d:0>4}-{d:0>2}-{d:0>2}", .{ @as(u32, @intCast(d.year)), d.month, d.day }),
                    .datetime => |d| try own.print("{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}", .{ @as(u32, @intCast(d.date.year)), d.date.month, d.date.day, d.time.hour, d.time.minute, d.time.second }),
                    else => try own.dupe(u8, switch (c.value) {
                        .text => |t| t,
                        else => c.raw,
                    }),
                };
            }
            break;
        }
        s.layout.names = names;
    }

    /// Is row `i`, texts with a cell less than the table, its header? It must
    /// lie over the rows below it, and the next full one must be no better: texts
    /// only with values under it.
    fn shortHeader(rows: []const Sampled, list: []const detect.Record, i: usize, width: u32) bool {
        if (i + 1 >= rows.len) return false;
        var first: u32 = std.math.maxInt(u32);
        var last: u32 = 0;
        for (rows[i + 1 ..]) |r| {
            first = @min(first, r.first);
            last = @max(last, r.last);
        }
        if (rows[i].first < first or rows[i].last > last) return false;
        for (list[i + 1 ..], i + 1..) |l, j| {
            if (l.count < width) continue;
            if (!rows[j].texts) return true;
            for (rows[j + 1 ..]) |r| {
                if (!r.texts) return false;
            }
            return true;
        }
        return true;
    }

    fn value(s: *const Source, c: xlsx.ReadCell) Value {
        const b = s.book.?;
        const raw_or_text = if (c.raw.len != 0 or c.value != .text) c.raw else c.value.text;
        if (c.misfit) return .{ .bad = .{ .why = .misfit, .raw = raw_or_text } };
        return switch (c.value) {
            .empty => if (c.formula != null) .{ .bad = .{ .why = .not_calculated, .raw = "" } } else .empty,
            .text => |t| if (t.len == 0) .empty else .{ .text = t },
            .float => |f| .{ .number = .{ .value = f, .raw = c.raw, .format = b.reader.formatCode(c.style) orelse "" } },
            .boolean => |v| .{ .boolean = v },
            .date => |d| withTime(b.reader.date_system, b.reader.options.time_unit, d, c.number),
            .time => |t| .{ .time = t },
            .datetime => |d| .{ .datetime = d },
            .err => |e| .{ .bad = .{ .why = .cell_error, .raw = e } },
            // The reader gives neither of them.
            .number, .link => .empty,
        };
    }

    /// A day's format hides a time of day; the value keeps it.
    fn withTime(system: xlsx.DateSystem, unit: xlsx.TimeUnit, day: xlsx.Date, number: ?f64) Value {
        const n = number orelse return .{ .date = day };
        const both = xlsx.dateTimeFromSerial(n, system, unit) catch return .{ .date = day };
        const t = both.time;
        const midnight = t.hour == 0 and t.minute == 0 and t.second == 0 and t.microsecond == 0;
        if (midnight or !std.meta.eql(both.date, day)) return .{ .date = day };
        return .{ .datetime = both };
    }

    /// A reference of an A1 formula: `B2`, `$B$2`, or a part of a range of
    /// whole columns (`B`) or whole rows (`2`).
    const Ref = struct {
        column: bool,
        row: ?u64,
        anchored: bool,

        fn parse(token: []const u8) ?Ref {
            var i: usize = 0;
            if (i < token.len and token[i] == '$') i += 1;
            const letters = i;
            while (i < token.len and std.ascii.isAlphabetic(token[i])) i += 1;
            const column = i != letters;
            if (i - letters > 3) return null;
            var anchored = !column and letters != 0;
            if (column and i < token.len and token[i] == '$') {
                anchored = true;
                i += 1;
            }
            const digits = i;
            var n: u64 = 0;
            while (i < token.len and std.ascii.isDigit(token[i])) : (i += 1) n = n *| 10 +| (token[i] - '0');
            if (i != token.len or (!column and i == digits)) return null;
            return .{ .column = column, .row = if (i == digits) null else n, .anchored = anchored };
        }
    };

    fn tokenEnd(f: []const u8, from: usize) usize {
        var i = from;
        while (i < f.len and (std.ascii.isAlphanumeric(f[i]) or f[i] == '$' or f[i] == '_' or f[i] == '.')) i += 1;
        return i;
    }

    /// Past a reference behind `!`: a cell, a range or a name of another sheet.
    fn skipRef(f: []const u8, from: usize) usize {
        const end = tokenEnd(f, from);
        return if (end < f.len and f[end] == ':') tokenEnd(f, end + 1) else end;
    }

    /// Does the formula sum cells of other rows and none of its own?
    /// `SUM(B2:D2)` in row 2 is a column of every row, `SUM($B$2:B3)` in row 3
    /// a running balance, `SUM(B2:B9)` below them a total.
    fn sumsOtherRows(formula: []const u8, at: u32) bool {
        const f = std.mem.trimStart(u8, formula, " +");
        if (!std.ascii.startsWithIgnoreCase(f, "SUM(") and !std.ascii.startsWithIgnoreCase(f, "SUBTOTAL(")) return false;
        var other = false;
        var i: usize = std.mem.findScalar(u8, f, '(').? + 1;
        while (i < f.len) {
            const c = f[i];
            // A text, a sheet's quoted name, or `[…]` of a table or a file.
            if (c == '"' or c == '\'' or c == '[') {
                const close: u8 = if (c == '[') ']' else c;
                i = (std.mem.findScalarPos(u8, f, i + 1, close) orelse return false) + 1;
                if (c == '\'' and i < f.len and f[i] == '!') i = skipRef(f, i + 1);
                continue;
            }
            const end = tokenEnd(f, i);
            if (end == i) {
                i += 1;
                continue;
            }
            const token = f[i..end];
            i = end;
            const next_byte: u8 = if (i < f.len) f[i] else 0;
            if (next_byte == '!') {
                i = skipRef(f, i + 1);
                continue;
            }
            // Letters before `(` name a function (`LOG10(`), not a cell.
            if (next_byte == '(') continue;
            const a = Ref.parse(token) orelse continue;
            if (next_byte == ':') {
                const last = tokenEnd(f, i + 1);
                // `Sheet1:Sheet3!A1`.
                if (last < f.len and f[last] == '!') {
                    i = skipRef(f, last + 1);
                    continue;
                }
                if (Ref.parse(f[i + 1 .. last])) |b| if (last >= f.len or f[last] != '(') {
                    i = last;
                    if (a.row != null and b.row != null) {
                        if (at >= @min(a.row.?, b.row.?) and at <= @max(a.row.?, b.row.?)) return false;
                        other = true;
                    } else if (a.column and b.column and a.row == null and b.row == null) {
                        // Whole columns hold every row, this one too.
                        return false;
                    }
                    continue;
                };
            }
            // One cell: with its row fixed it is a constant, a rate or a price.
            if (!a.column or a.anchored) continue;
            const row = a.row orelse continue;
            if (row == at) return false;
            other = true;
        }
        return other;
    }

    fn nextSheetRow(s: *Source) Error!?Row {
        const b = s.book.?;
        while (true) {
            const row = (try s.sheetRow()) orelse {
                s.merged_ranges = b.sheet.?.extras.merged.len;
                return null;
            };
            const at = row.index +| 1;
            s.diagnostics.row = at;
            const first = s.layout.first_column;
            const place_of = s.place(at);
            var width: usize = s.layout.columns;
            var filled = false;
            for (row.cells) |c| {
                if (!isFilled(c)) continue;
                filled = true;
                if (c.col < first) continue;
                if (c.col - first >= s.options.max_columns) {
                    // A note beside the titles is no column of the table.
                    if (place_of == .above) continue;
                    s.diagnostics.column = c.col;
                    return s.over(.columns);
                }
                width = @max(width, c.col - first + 1);
            }
            if (!filled) {
                s.blank_rows += 1;
                continue;
            }
            try s.cells.resize(s.gpa, width);
            @memset(s.cells.items, .empty);
            var outside: u32 = 0;
            var total: ?Row.Total = null;
            for (row.cells) |c| {
                if (!isFilled(c)) continue;
                if (c.col < first or c.col - first >= width) {
                    outside += 1;
                    continue;
                }
                s.cells.items[c.col - first] = s.value(c);
                if (c.formula) |f| {
                    if (place_of == .data and sumsOtherRows(f.text, at)) total = .formula;
                }
            }
            if (place_of == .data and total == null) total = s.captionTotal(s.cells.items);
            return .{ .at = at, .place = place_of, .cells = s.cells.items, .hidden = row.hidden, .total = total, .outside = outside };
        }
    }
};

test "a formula that sums other rows" {
    const yes = [_]struct { []const u8, u32 }{
        .{ "SUM(B2:B9)", 10 },
        .{ "subtotal(9,$C$2:$C$4)", 5 },
        .{ "SUM(B2,B3)", 4 },
        .{ "SUM(B$2:B3)", 4 }, // a balance that leaves out its own row
        .{ "SUM(2:5)", 9 },
        .{ "SUM(B2:B3)*1E3", 4 },
        .{ "SUM('My 2024'!B4,B2:B3)", 4 },
        .{ "SUM(B5:B9)", 2 },
        .{ "SUM(B2:#REF!)", 4 },
        .{ "SUM(B2:LOG10(C3))", 4 },
    };
    const no = [_]struct { []const u8, u32 }{
        .{ "SUM(B2:D2)", 2 },
        .{ "SUM(LOG10(B2),C2)", 2 },
        .{ "B2*C2", 9 },
        .{ "SUM($B$2:B3)", 3 }, // a running balance
        .{ "SUM(B5)*$H$1", 5 }, // a constant
        .{ "SUM(B5,$H1)", 5 },
        .{ "SUM(B2,H$1)", 2 },
        .{ "SUM(Sheet1!B4)", 4 },
        .{ "SUM(Sheet1!B9:B12)", 4 },
        .{ "SUM(Sheet2!B3:D3)", 3 },
        .{ "SUM('My 2024'!B3)", 4 },
        .{ "SUM('It''s 2'!B3)", 4 },
        .{ "SUM(Sheet1:Sheet3!A1)", 4 },
        .{ "SUM(B2*1E3)", 2 },
        .{ "SUM(B4*1E3)", 4 },
        .{ "SUM(B:B)", 3 }, // whole columns hold its own row
        .{ "SUM(B4,B2:B3)", 4 },
        .{ "SUM(IF(A4=\"B9\",1,0))", 4 },
        .{ "SUM(Table1[Q1],B4)", 4 },
        .{ "SUM(1,2)", 3 },
        .{ "SUM($H$1)", 4 },
        .{ "SUM(B:B,C2)", 3 },
        .{ "SUM(IF(x=\"B9\",1,0))", 4 },
        .{ "SUM(Table1[Q1])", 4 },
        .{ "SUM(LOG10(2))", 4 },
        .{ "SUM(Q1:Q4!B2)", 9 },
        .{ "SUM(RATE2)", 4 },
        .{ "SUM(Q1_total)", 4 },
        .{ "SUM(tax_B2)", 4 },
        .{ "SUM(rate.B2)", 4 },
    };
    for (yes) |c| {
        errdefer std.debug.print("{s} in {d}\n", .{ c[0], c[1] });
        try std.testing.expect(Source.sumsOtherRows(c[0], c[1]));
    }
    for (no) |c| {
        errdefer std.debug.print("{s} in {d}\n", .{ c[0], c[1] });
        try std.testing.expect(!Source.sumsOtherRows(c[0], c[1]));
    }
}
