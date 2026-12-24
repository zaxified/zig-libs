// SPDX-License-Identifier: MIT

//! Recognition from a sample: the delimiter, where the table starts and which
//! row is its header. No std hash map: the texts are a stranger's.

const std = @import("std");
const csvstream = @import("csvstream");
const unitext = @import("unitext");
const root = @import("root.zig");

const Allocator = std.mem.Allocator;

pub const max_records = 200;

/// One record of a text sample, or one filled row of a sheet's.
pub const Record = struct {
    /// 1-based line or row.
    at: u32,
    /// Fields of a record; filled cells of a sheet's row.
    count: u32,
    bytes: []const u8 = "",
    /// The end of the sample, not of the record, ends `bytes`.
    cut: bool = false,
};

/// The records of a sample that have something in them, at most `max_records`.
/// `cut`: the sample ends before the file does, so its last record may too.
pub fn records(arena: Allocator, sample: []const u8, cut: bool, sep: u8, quote: u8, max_quoted_lines: usize) Allocator.Error![]const Record {
    var out: std.ArrayList(Record) = .empty;
    var it = csvstream.LineIterator.initSpan(sample, quote, 0, .{ .delimiter = sep, .max_quoted_lines = max_quoted_lines });
    var pending: ?csvstream.LineSlice = it.next();
    while (pending) |r| : (pending = it.next()) {
        if (cut and out.items.len != 0 and r.byte_offset + r.bytes.len >= sample.len) break;
        if (isBlank(r.bytes, sep)) continue;
        const n = csvstream.countFields(r.bytes, sep, quote);
        // A quoted field the sample ends in falls back to its first line: fewer
        // line feeds are left than would have made the quote stray anyway.
        const rest = sample[@intCast(r.byte_offset)..];
        const torn = cut and (r.byte_offset + r.bytes.len >= sample.len or
            (r.unbalanced_quote and std.mem.countScalar(u8, rest, '\n') <= max_quoted_lines));
        try out.append(arena, .{ .at = @intCast(r.line_number), .count = @intCast(@min(n, std.math.maxInt(u32))), .bytes = r.bytes, .cut = torn });
        if (out.items.len == max_records) break;
    }
    return out.items;
}

/// Nothing but seps, as the rows below an Excel table are written.
pub fn isBlank(bytes: []const u8, sep: u8) bool {
    for (bytes) |b| if (b != sep and b != ' ' and b != '\r') return false;
    return true;
}

pub const Usual = struct {
    /// The count of at least `least` with the most `matching`² per record from
    /// its first match on, the larger of two equals; 0 when there is none. So a
    /// long preamble of one shape does not outweigh the table under it.
    count: u32 = 0,
    /// Records that have it, the first of them and the last.
    matching: usize = 0,
    start: usize = 0,
    last: usize = 0,
};

pub fn usual(list: []const Record, least: u32) Usual {
    var u: Usual = .{};
    for (list, 0..) |first, at| {
        if (first.count < least) continue;
        // Counted at its first record only.
        const seen = for (list[0..at]) |r| {
            if (r.count == first.count) break true;
        } else false;
        if (seen) continue;
        var matching: usize = 0;
        var last = at;
        for (list[at..], at..) |r, i| if (r.count == first.count) {
            matching += 1;
            last = i;
        };
        if (u.matching != 0) {
            const mine = matching * matching * (list.len - u.start);
            const theirs = u.matching * u.matching * (list.len - at);
            if (mine < theirs or (mine == theirs and first.count < u.count)) continue;
        }
        u = .{ .count = first.count, .matching = matching, .start = at, .last = last };
    }
    return u;
}

/// The most frequent count, the larger of two equals.
pub fn mostFrequent(list: []const Record) ?u32 {
    var best: ?u32 = null;
    var best_n: usize = 0;
    for (list) |r| {
        var n: usize = 0;
        for (list) |other| n += @intFromBool(other.count == r.count);
        if (n > best_n or (n == best_n and r.count > best.?)) {
            best = r.count;
            best_n = n;
        }
    }
    return best;
}

/// Cells of a record that are one of `names`.
pub fn known(arena: Allocator, r: Record, sep: u8, quote: u8, names: []const []const u8) Allocator.Error!u32 {
    if (names.len == 0) return 0;
    const buf = try arena.alloc([]const u8, csvstream.countFields(r.bytes, sep, quote));
    const fields = csvstream.splitFields(r.bytes, buf, sep, quote, arena) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        // The buffer holds them all and the split is not strict.
        else => unreachable,
    };
    var n: u32 = 0;
    for (fields) |f| n += @intFromBool(isOneOf(f, names));
    return n;
}

/// Does every `,` of the matching records stand between two digits?
fn decimalCommas(list: []const Record, count: u32) bool {
    for (list) |r| {
        if (r.count != count) continue;
        for (r.bytes, 0..) |b, i| {
            if (b != ',') continue;
            if (i == 0 or i + 1 == r.bytes.len) return false;
            if (!std.ascii.isDigit(r.bytes[i - 1]) or !std.ascii.isDigit(r.bytes[i + 1])) return false;
        }
    }
    return true;
}

pub const Delimiter = struct { byte: u8, sure: root.Confidence };

/// The delimiter of a sample. A candidate that splits a record into two of
/// `names` wins. Else it fits when nine of ten records from its first match on
/// have the same number of fields, more than one; a few other lines after the
/// last match are a trailer and do not count. Of those that fit: the larger
/// share, then the table that starts earlier (a header without the character
/// speaks against it), then the caller's order.
pub fn delimiter(arena: Allocator, sample: []const u8, cut: bool, candidates: []const u8, quote: u8, max_quoted_lines: usize, names: []const []const u8) Allocator.Error!Delimiter {
    const Fit = struct {
        byte: u8,
        named: bool,
        matching: usize,
        total: usize,
        /// Records above the first match, and the line it is on.
        above: usize,
        line: u32,
        all: bool,
        /// Its commas may as well be decimal marks.
        decimal: bool,
    };
    var best: ?Fit = null;
    var fits: usize = 0;
    var named_fits: usize = 0;
    var tie = false;
    for (candidates) |d| {
        if (d == quote or d == '\n' or d == '\r' or d == 0) continue;
        const list = try records(arena, sample, cut, d, quote, max_quoted_lines);
        const u = usual(list, 2);
        if (u.matching == 0) continue;
        const named = for (list) |r| {
            if (try known(arena, r, d, quote, names) >= 2) break true;
        } else false;
        const trailing = list.len - 1 - u.last;
        // Not under more lines without the character than the table has: that
        // is a list with a comma here and there.
        var bare_above: usize = 0;
        for (list[0..u.start]) |r| bare_above += @intFromBool(r.count < 2);
        const short_tail = trailing <= 3 and trailing < u.matching and bare_above <= u.matching;
        const total = if (short_tail) u.last + 1 - u.start else list.len - u.start;
        const decimal = d == ',' and decimalCommas(list, u.count);
        if (!named) {
            if (u.matching * 10 < total * 9) continue;
            // One line with a comma at the end of a list is no table.
            if (u.matching != list.len and (u.matching < 2 or u.matching * 4 < list.len)) continue;
            // `Price`, `1,50`, `0,80`: one column of numbers.
            if (decimal and std.mem.findScalar(u8, list[0].bytes, ',') == null) continue;
        }
        const fit: Fit = .{
            .byte = d,
            .named = named,
            .matching = u.matching,
            .total = total,
            .above = u.start,
            .line = list[u.start].at,
            .all = u.matching == list.len,
            .decimal = decimal,
        };
        fits += 1;
        named_fits += @intFromBool(named);
        if (best) |b| {
            if (b.named and !named) continue;
            if (b.named == named) {
                const mine = fit.matching * b.total;
                const theirs = b.matching * fit.total;
                if (mine < theirs or (mine == theirs and fit.line > b.line)) continue;
                if (mine == theirs and fit.line == b.line) {
                    tie = true;
                    continue;
                }
            }
        }
        tie = false;
        best = fit;
    }
    const b = best orelse return .{ .byte = 0, .sure = .guess };
    const sure: root.Confidence = if (b.named)
        (if (named_fits == 1) .certain else if (tie) .guess else .likely)
        // A table that is the smaller part of its own file is a guess.
    else if (tie or b.decimal or b.above > b.matching)
        .guess
    else if (fits == 1 and b.all)
        .certain
    else
        .likely;
    return .{ .byte = b.byte, .sure = sure };
}

/// `sep=X` as Excel reads it in the first line: X, and the bytes of the line.
pub fn sepLine(sample: []const u8) ?struct { delimiter: u8, len: usize } {
    if (sample.len < 5 or !std.ascii.eqlIgnoreCase(sample[0..4], "sep=")) return null;
    const d = sample[4];
    if (d == '\n' or d == '\r' or d == '"' or d == 0 or d >= 0x80) return null;
    var end: usize = 5;
    if (end < sample.len and sample[end] == '\r') end += 1;
    if (end < sample.len) {
        if (sample[end] != '\n') return null;
        end += 1;
    }
    return .{ .delimiter = d, .len = end };
}

/// Digits with what numbers, days, times and amounts are written with.
pub fn looksLikeValue(text: []const u8) bool {
    var digits = false;
    var i: usize = 0;
    while (i < text.len) {
        const c = text[i];
        if (std.ascii.isDigit(c)) {
            digits = true;
        } else if (std.mem.findScalar(u8, " .,:+-/%$", c) == null) {
            // No-break space, narrow no-break space, euro.
            const n: usize = for ([_][]const u8{ "\u{a0}", "\u{202f}", "\u{20ac}" }) |s| {
                if (std.mem.startsWith(u8, text[i..], s)) break s.len;
            } else return false;
            i += n;
            continue;
        }
        i += 1;
    }
    return digits;
}

/// A caption as it is compared: without the spaces around it and a colon or a
/// star behind it.
fn bare(text: []const u8) []const u8 {
    return std.mem.trim(u8, std.mem.trimEnd(u8, std.mem.trim(u8, text, " \t"), ":*"), " \t");
}

/// Is `text` one of `names`, without case?
pub fn isOneOf(text: []const u8, names: []const []const u8) bool {
    const t = bare(text);
    if (t.len == 0) return false;
    return for (names) |name| {
        if (eqlFolded(t, bare(name))) break true;
    } else false;
}

fn eqlFolded(a: []const u8, b: []const u8) bool {
    var i: usize = 0;
    var j: usize = 0;
    while (i < a.len and j < b.len) {
        const x = codePoint(a, &i);
        const y = codePoint(b, &j);
        if (unitext.foldCp(x) != unitext.foldCp(y)) return false;
    }
    return i == a.len and j == b.len;
}

/// A byte that is no UTF-8 stands for itself.
fn codePoint(s: []const u8, i: *usize) u21 {
    const at = i.*;
    const n = std.unicode.utf8ByteSequenceLength(s[at]) catch 1;
    if (n > 1 and at + n <= s.len) {
        if (std.unicode.utf8Decode(s[at..][0..n])) |cp| {
            i.* = at + n;
            return cp;
        } else |_| {}
    }
    i.* = at + 1;
    return s[at];
}

const testing = std.testing;

fn expectDelimiter(want: u8, sample: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try delimiter(arena.allocator(), sample, false, ";\t,|", '"', 64, &.{});
    try testing.expectEqual(want, got.byte);
}

test "delimiter: decimal commas, titles, quotes, one column" {
    // a sniffer that ranks `,` first answers it here: both are consistent
    try expectDelimiter(';', "1,5;2,5\n3,5;4,5\n");
    // the header has no comma, so the `;` table starts earlier
    try expectDelimiter(';', "a;b\n1,5;x\n2,5;y\n");
    // three title lines above the table lower no share
    try expectDelimiter(';', "Report\nMade today\n\nName;Qty\nbolt;2\nnut;3\n");
    try expectDelimiter('\t', "a\tb\n1\t2\n");
    try expectDelimiter('|', "a|b\n1|2\n");
    try expectDelimiter(',', "name,note\nx,\"a;b;c\"\ny,\"d\ne;f\"\n");
    try expectDelimiter(0, "name\nbolt\nnut\n");
    try expectDelimiter(0, "name\nbolt\nnut\nwasher\npin\nrod\ncap, round\n");
    try expectDelimiter(0, "name\nbolt\nnut\nwasher, big\npin, small\nrod\n");
}

test "delimiter: names, decimal marks, a trailer and how sure it is" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const statement = "Account;123\nOwner;X\nFrom;1.1.2026\nTo;31.1.2026\nDate;Amount;Note\n2.1.2026;5,00;a\n3.1.2026;6,00;b\n";
    const cases = [_]struct { []const u8, []const []const u8, u8, root.Confidence }{
        .{ statement, &.{ "date", "amount" }, ';', .certain },
        // the table is three lines of seven
        .{ statement, &.{}, ';', .guess },
        // names split by nothing else win over the caller's order and the share
        .{ "x;y\n1;2\n3;4\n5;6\nDate|Amount\n", &.{ "date", "amount" }, '|', .certain },
        .{ "1,5\n2,5\n", &.{}, ',', .guess },
        .{ "a,b\n1,2\n3,4\n", &.{}, ',', .certain },
        .{ "Cena\n1,50\n0,80\n2,30\n", &.{}, 0, .guess },
        // one bare integer among them changes nothing
        .{ "Cena\n1,50\n2\n0,80\n", &.{}, 0, .guess },
        .{ "Name;Qty\nbolt;2\nnut;3\nwasher;4\nExported 2026-12-01\n", &.{}, ';', .likely },
        // four lines after the last match are no trailer
        .{ "Name;Qty\nbolt;2\nnut;3\nwasher;4\npin;5\nw\nx\ny\nz\n", &.{}, 0, .guess },
        // two matches: two lines after them are no trailer
        .{ "Name;Qty\nbolt;2\nx\ny\n", &.{}, 0, .guess },
        .{ "Report\n\nName;Qty\nbolt;2\n", &.{}, ';', .likely },
    };
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        const got = try delimiter(arena.allocator(), c[0], false, ";\t,|", '"', 64, c[1]);
        try testing.expectEqual(c[2], got.byte);
        try testing.expectEqual(c[3], got.sure);
    }
}

test "usual: the table under a long preamble, ties to the larger count" {
    const counts = struct {
        fn of(comptime list: []const u32) u32 {
            var records_: [list.len]Record = undefined;
            for (list, &records_) |n, *r| r.* = .{ .at = 0, .count = n };
            return usual(&records_, 2).count;
        }
    }.of;
    try testing.expectEqual(@as(u32, 3), counts(&.{ 2, 2, 2, 2, 3, 3, 3 }));
    try testing.expectEqual(@as(u32, 3), counts(&.{ 3, 3, 3, 2, 3 }));
    try testing.expectEqual(@as(u32, 3), counts(&.{ 2, 3 }));
    try testing.expectEqual(@as(u32, 0), counts(&.{ 1, 1 }));
}

test "delimiter: the caller's order wins a tie and says so" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try delimiter(arena.allocator(), "1,5;2,5\n3,5;4,5\n", false, ",;", '"', 64, &.{});
    try testing.expectEqual(@as(u8, ','), got.byte);
    try testing.expectEqual(root.Confidence.guess, got.sure);
}

test "values and captions" {
    try testing.expect(looksLikeValue("1\u{a0}234,50 \u{20ac}"));
    try testing.expect(looksLikeValue("1.2.2026"));
    try testing.expect(!looksLikeValue("A1"));
    try testing.expect(!looksLikeValue(" - "));
    try testing.expect(isOneOf(" ČÍSLO: ", &.{"číslo"}));
    try testing.expect(!isOneOf("čísla", &.{"číslo"}));
    try testing.expectEqual(@as(u8, ','), sepLine("sep=,\r\na;b").?.delimiter);
    try testing.expectEqual(@as(?@TypeOf(sepLine("").?), null), sepLine("sep=,x\n"));
}

test "records: blank ones are passed over, at most max_records are taken" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const list = try records(arena.allocator(), "a;b\n;;\n ; \n\n1;2\n", false, ';', '"', 64);
    try testing.expectEqual(@as(usize, 2), list.len);
    try testing.expectEqual(@as(u32, 5), list[1].at);
    var many: [(max_records + 50) * 4]u8 = undefined;
    for (&many, 0..) |*b, i| b.* = "a;b\n"[i % 4];
    try testing.expectEqual(@as(usize, max_records), (try records(arena.allocator(), &many, false, ';', '"', 64)).len);
    try testing.expect(isBlank(" ;\r; ", ';'));
    try testing.expect(!isBlank(" ;x", ';'));
}

test "delimiter: the edges of each rule" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const Case = struct { sample: []const u8, names: []const []const u8 = &.{}, candidates: []const u8 = ";\t,|", byte: u8, sure: root.Confidence };
    const names: []const []const u8 = &.{ "date", "amount" };
    const cases = [_]Case{
        // a quote, a line end or a NUL is no delimiter
        .{ .sample = "a\"b\nc\"d\n", .candidates = "\"", .byte = 0, .sure = .guess },
        .{ .sample = "a\rb\nc\rd\n", .candidates = "\r", .byte = 0, .sure = .guess },
        // one of the names alone decides nothing
        .{ .sample = "Report, date\nName;Qty\nbolt;2\nnut;3\n", .names = names, .byte = ';', .sure = .likely },
        // a line that is not of the table has no say about its commas
        .{ .sample = "Cena\n1,1\n1,2\n1,3\n1,4\n1,5\n1,6\n1,7\n1,8\n1,9\nsay, this, that\n", .byte = 0, .sure = .guess },
        // a comma with a digit on one side only is no decimal mark
        .{ .sample = "Name\nbolt,5\nnut,6\n", .byte = ',', .sure = .likely },
        .{ .sample = "Name\n1,a\n2,b\n", .byte = ',', .sure = .likely },
        // one line, or a few under many, is no table
        .{ .sample = "name\nbolt\ncap, round\n", .byte = 0, .sure = .guess },
        .{ .sample = "a\nb\nc\nd\ne\nf\ng\nh\ni\nx, y\nz, w\n", .byte = 0, .sure = .guess },
        // the names win over a candidate with the larger share
        .{ .sample = "Date;Amount\na,b\nc,d\ne,f\n", .names = names, .byte = ';', .sure = .certain },
        // of equal shares the earlier table, and that is not certain
        .{ .sample = "a;b\nx,y;z\nv,w;u\n", .byte = ';', .sure = .likely },
        // a tie that a third candidate breaks is no tie
        .{ .sample = "a|b\nc;d,e|f\ng;h,i|j\n", .byte = '|', .sure = .likely },
        // two that the names split
        .{ .sample = "Date;Amount\nDate,Amount\n1;2\n", .names = names, .byte = ';', .sure = .likely },
        .{ .sample = "Date;Amount;,Date,Amount\n", .names = names, .byte = ';', .sure = .guess },
        .{ .sample = "a,b;c\nd,e;f\n", .byte = ';', .sure = .guess },
    };
    for (cases) |c| {
        errdefer std.debug.print("{s}\n", .{c.sample});
        const got = try delimiter(arena.allocator(), c.sample, false, c.candidates, '"', 64, c.names);
        try testing.expectEqual(c.byte, got.byte);
        try testing.expectEqual(c.sure, got.sure);
    }
}

test "usual and mostFrequent: where a count is first met, and what wins a tie" {
    const of = struct {
        fn list(comptime counts: []const u32) [counts.len]Record {
            var out: [counts.len]Record = undefined;
            for (counts, &out) |n, *r| r.* = .{ .at = 0, .count = n };
            return out;
        }
    }.list;
    const late = of(&.{ 3, 1, 1, 1, 1, 1, 1, 1, 3, 3, 3 });
    try testing.expectEqual(@as(usize, 0), usual(&late, 2).start);
    try testing.expectEqual(@as(usize, 4), usual(&late, 2).matching);
    // 3 from the eleventh record (9 of 4) over one 2 after it
    try testing.expectEqual(@as(u32, 3), usual(&of(&.{ 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 3, 3, 3, 2 }), 2).count);
    // equal scores: the larger count, whichever comes first
    try testing.expectEqual(@as(u32, 3), usual(&of(&.{ 2, 1, 2, 3 }), 2).count);
    try testing.expectEqual(@as(u32, 3), usual(&of(&.{ 3, 1, 3, 2 }), 2).count);
    try testing.expectEqual(@as(?u32, 3), mostFrequent(&of(&.{ 2, 3, 2, 3 })));
    try testing.expectEqual(@as(?u32, 3), mostFrequent(&of(&.{ 3, 2, 3, 2 })));
    try testing.expectEqual(@as(?u32, null), mostFrequent(&.{}));
}

test "names are compared whole, and the sep line takes an ASCII byte" {
    try testing.expect(!isOneOf("Qty", &.{"Qt"}));
    try testing.expect(!isOneOf("Qt", &.{"Qty"}));
    try testing.expect(!isOneOf(":", &.{"*"}));
    try testing.expectEqual(@as(?@TypeOf(sepLine("").?), null), sepLine("sep=\xc3\n"));
}
