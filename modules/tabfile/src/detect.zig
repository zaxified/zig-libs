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
        try out.append(arena, .{ .at = @intCast(r.line_number), .count = @intCast(@min(n, std.math.maxInt(u32))), .bytes = r.bytes });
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
    /// The most frequent count of at least `least`, the larger of two equals;
    /// 0 when there is none.
    count: u32 = 0,
    /// Records that have it, and the first of them.
    matching: usize = 0,
    start: usize = 0,
};

pub fn usual(arena: Allocator, list: []const Record, least: u32) Allocator.Error!Usual {
    const counts = try arena.alloc(u32, list.len);
    for (list, counts) |r, *c| c.* = r.count;
    std.mem.sort(u32, counts, {}, std.sort.asc(u32));
    var u: Usual = .{};
    var i: usize = 0;
    while (i < counts.len) {
        var j = i + 1;
        while (j < counts.len and counts[j] == counts[i]) j += 1;
        if (counts[i] >= least and j - i >= u.matching) {
            u.matching = j - i;
            u.count = counts[i];
        }
        i = j;
    }
    for (list, 0..) |r, at| if (r.count == u.count) {
        u.start = at;
        break;
    };
    return u;
}

pub const Delimiter = struct { byte: u8, sure: root.Confidence };

/// The delimiter of a sample. A candidate fits when nine of ten records from
/// its first match on have the same number of fields, more than one. Of those
/// that fit: the larger share, then the table that starts earlier (a header
/// without the character speaks against it), then the caller's order.
pub fn delimiter(arena: Allocator, sample: []const u8, cut: bool, candidates: []const u8, quote: u8, max_quoted_lines: usize) Allocator.Error!Delimiter {
    var best: ?struct { byte: u8, matching: usize, total: usize, start: u32 } = null;
    var fits: usize = 0;
    var tie = false;
    for (candidates) |d| {
        if (d == quote or d == '\n' or d == '\r' or d == 0) continue;
        const list = try records(arena, sample, cut, d, quote, max_quoted_lines);
        const u = try usual(arena, list, 2);
        if (u.matching == 0) continue;
        const total = list.len - u.start;
        if (u.matching * 10 < total * 9) continue;
        // One line with a comma at the end of a list is no table.
        if (u.matching != list.len and (u.matching < 2 or u.matching * 4 < list.len)) continue;
        fits += 1;
        const start = list[u.start].at;
        if (best) |b| {
            const mine = u.matching * b.total;
            const theirs = b.matching * total;
            if (mine < theirs or (mine == theirs and start > b.start)) continue;
            if (mine == theirs and start == b.start) {
                tie = true;
                continue;
            }
        }
        tie = false;
        best = .{ .byte = d, .matching = u.matching, .total = total, .start = start };
    }
    const b = best orelse return .{ .byte = 0, .sure = .guess };
    return .{
        .byte = b.byte,
        .sure = if (tie) .guess else if (fits == 1 and b.matching == b.total) .certain else .likely,
    };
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
    const got = try delimiter(arena.allocator(), sample, false, ";\t,|", '"', 64);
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
}

test "delimiter: the caller's order wins a tie and says so" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const got = try delimiter(arena.allocator(), "1,5;2,5\n3,5;4,5\n", false, ",;", '"', 64);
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
