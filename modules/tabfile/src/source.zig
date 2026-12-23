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
        const n = file.readPositionalAll(io, &head, 0) catch return error.ReadFailed;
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
        if (s.book != null) return s.restartSheet();
        return s.restartText();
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
        const got = s.file.readPositionalAll(s.io, buf, 0) catch return error.ReadFailed;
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
            try detect.delimiter(scratch, sample, cut, o.delimiters, o.quote, o.max_quoted_lines);
        const d = chosen.byte;
        if (d == '\n' or d == '\r' or (o.quote != 0 and d == o.quote)) return error.InvalidDialect;
        s.layout.delimiter = if (d == 0) null else d;
        s.layout.delimiter_sure = chosen.sure;

        const list = try detect.records(scratch, sample, cut, d, o.quote, o.max_quoted_lines);
        const u = try detect.usual(scratch, list, if (d == 0) 1 else 2);
        const columns: u32 = if (u.count == 0) @intFromBool(list.len != 0) else u.count;
        var start: usize = if (u.count == 0) 0 else u.start;
        var header: ?usize = null;
        switch (o.header) {
            .none => s.layout.header_sure = .given,
            .row => |at| {
                header = for (list, 0..) |r, i| {
                    if (r.at + lines_before == at) break i;
                } else return error.NoSuchRow;
                s.layout.header_sure = .given;
            },
            .auto => {
                const need = @min(2, columns);
                header = for (list, 0..) |r, i| {
                    if (need != 0 and try s.matches(scratch, r, d) >= need) break i;
                } else null;
                if (header != null) {
                    s.layout.header_sure = .certain;
                } else if (start < list.len) {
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
                        if (!below) s.layout.header_sure = .guess;
                    }
                }
            },
        }
        if (header) |h| start = h;
        s.layout.columns = columns;
        if (start < list.len) s.layout.table_row = list[start].at + lines_before;
        if (header) |h| {
            const names = try s.split(scratch, list[h].bytes, d);
            const own = try s.arena.allocator().alloc([]const u8, names.len);
            for (names, own) |name, *to| to.* = try s.arena.allocator().dupe(u8, name);
            s.layout.names = own;
            s.layout.columns = @intCast(names.len);
            s.layout.header_row = s.layout.table_row;
        }
        s.fields = try s.gpa.alloc([]const u8, o.max_columns);
        try s.restartText();
    }

    fn split(s: *Source, arena: Allocator, bytes: []const u8, d: u8) Error![]const []const u8 {
        const buf = try arena.alloc([]const u8, @min(csvstream.countFields(bytes, d, s.options.quote), s.options.max_columns + 1));
        if (buf.len > s.options.max_columns) return s.over(.columns);
        return csvstream.splitFields(bytes, buf, d, s.options.quote, arena) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.FieldBufferTooSmall => s.over(.columns),
            // Only a strict split gives the others.
            else => error.InvalidDialect,
        };
    }

    /// Cells of a record that are one of the caller's names.
    fn matches(s: *Source, arena: Allocator, r: detect.Record, d: u8) Error!u32 {
        if (s.options.known_names.len == 0) return 0;
        var n: u32 = 0;
        for (try s.split(arena, r.bytes, d)) |f| {
            if (detect.isOneOf(f, s.options.known_names)) n += 1;
        }
        return n;
    }

    fn restartText(s: *Source) Error!void {
        if (s.csv) |*r| r.deinit();
        s.csv = null;
        const columns = s.layout.columns;
        s.csv = csvstream.StreamReader.init(s.io, s.gpa, s.file, .{
            .delimiter = s.layout.delimiter orelse 0,
            .quote = s.options.quote,
            .chunk_size = s.options.max_record_bytes,
            .max_record_len = s.options.max_record_bytes,
            .quoted_newlines = .span,
            .max_quoted_lines = s.options.max_quoted_lines,
            .field_check = if (columns > 1) .{ .count = columns } else .none,
        }) catch |e| return switch (e) {
            error.InvalidDialect => error.InvalidDialect,
            else => error.ReadFailed,
        };
    }

    fn nextRecord(s: *Source) Error!?Row {
        const reader = &s.csv.?;
        const d = s.layout.delimiter orelse 0;
        while (true) {
            const maybe = reader.next() catch |e| return switch (e) {
                error.OutOfMemory => error.OutOfMemory,
                error.RecordTooLong => {
                    s.diagnostics.row = std.math.cast(u32, reader.lines.line);
                    return s.over(.record_size);
                },
                else => error.ReadFailed,
            };
            const rec = maybe orelse return null;
            const at: u32 = @intCast(@min(rec.line_number, std.math.maxInt(u32)));
            if (s.layout.sep_line and at == 1) continue;
            if (detect.isBlank(rec.bytes, d)) {
                s.blank_rows += 1;
                continue;
            }
            s.diagnostics.row = at;
            if (rec.bytes.len > s.options.max_record_bytes) return s.over(.record_size);
            const arena = s.row_arena.allocator();
            const fields = csvstream.splitFields(rec.bytes, s.fields, d, s.options.quote, arena) catch |e| return switch (e) {
                error.OutOfMemory => error.OutOfMemory,
                error.FieldBufferTooSmall => s.over(.columns),
                else => error.InvalidDialect,
            };
            s.cells.clearRetainingCapacity();
            try s.cells.ensureTotalCapacity(s.gpa, @max(fields.len, s.layout.columns));
            for (fields) |f| s.cells.appendAssumeCapacity(if (f.len == 0) .empty else .{ .text = f });
            while (s.cells.items.len < s.layout.columns) s.cells.appendAssumeCapacity(.empty);
            // A stray quote takes the rest of its line into the last field.
            if (rec.unbalanced_quote and fields.len != 0) {
                s.cells.items[fields.len - 1] = .{ .bad = .{ .why = .unclosed_quote, .raw = fields[fields.len - 1] } };
            }
            var row: Row = .{ .at = at, .place = s.place(at), .cells = s.cells.items };
            if (row.place == .data) row.total = s.captionTotal(row.cells);
            return row;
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

        const u = try detect.usual(scratch, list.items, 1);
        var start: usize = 0;
        for (list.items, 0..) |r, i| if (r.count >= u.count) {
            start = i;
            break;
        };
        var header: ?usize = null;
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
        if (header) |h| start = h;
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
            const common = try detect.usual(scratch, starts, 1);
            if (common.count != 0) first = @min(first, common.count - 1);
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
                const text = switch (c.value) {
                    .text => |t| t,
                    else => c.raw,
                };
                names[c.col - first] = try s.arena.allocator().dupe(u8, text);
            }
            break;
        }
        s.layout.names = names;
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

    /// Does the formula sum cells of other rows? `SUM(B2:D2)` in row 2 is a
    /// column of every row, `SUM(B2:B9)` below them is a total.
    fn sumsOtherRows(formula: []const u8, at: u32) bool {
        const f = std.mem.trimStart(u8, formula, " +");
        if (!std.ascii.startsWithIgnoreCase(f, "SUM(") and !std.ascii.startsWithIgnoreCase(f, "SUBTOTAL(")) return false;
        var i: usize = std.mem.findScalar(u8, f, '(').? + 1;
        while (i < f.len) {
            const c = f[i];
            // A range of whole columns, `B:B`.
            if (c == ':' and i > 0 and i + 1 < f.len and std.ascii.isAlphabetic(f[i - 1]) and std.ascii.isAlphabetic(f[i + 1])) return true;
            if (!std.ascii.isAlphabetic(c)) {
                i += 1;
                continue;
            }
            while (i < f.len and std.ascii.isAlphabetic(f[i])) i += 1;
            if (i < f.len and f[i] == '$') i += 1;
            var n: u64 = 0;
            const digits = i;
            while (i < f.len and std.ascii.isDigit(f[i])) : (i += 1) n = n *| 10 +| (f[i] - '0');
            // Letters before `(` name a function (`LOG10(`), not a cell.
            if (i != digits and n != at and !(i < f.len and f[i] == '(')) return true;
        }
        return false;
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
            var width: usize = s.layout.columns;
            var filled = false;
            for (row.cells) |c| {
                if (!isFilled(c)) continue;
                filled = true;
                if (c.col < first) continue;
                if (c.col - first >= s.options.max_columns) {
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
            const place_of = s.place(at);
            var outside: u32 = 0;
            var total: ?Row.Total = null;
            for (row.cells) |c| {
                if (!isFilled(c)) continue;
                if (c.col < first) {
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
    try std.testing.expect(Source.sumsOtherRows("SUM(B2:B9)", 10));
    try std.testing.expect(Source.sumsOtherRows("subtotal(9,$C$2:$C$4)", 5));
    try std.testing.expect(Source.sumsOtherRows("SUM(B:B)", 3));
    try std.testing.expect(!Source.sumsOtherRows("SUM(B2:D2)", 2));
    try std.testing.expect(!Source.sumsOtherRows("SUM(LOG10(B2),C2)", 2));
    try std.testing.expect(!Source.sumsOtherRows("B2*C2", 9));
}
