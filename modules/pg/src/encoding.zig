// SPDX-License-Identifier: MIT

//! PostgreSQL's client encodings: their names, libpq's numbers for them, how
//! long a character is, and which byte sequences are valid characters.
//!
//! The byte rules are the encodings' own (EUC, Shift JIS, Big5/GBK/UHC,
//! GB18030, JOHAB, UTF-8 per RFC 3629 and the Unicode Standard's table of
//! well-formed sequences). Where libpq is laxer or stricter than a standard,
//! this module follows what libpq does; `tools/interop.zig` checks it
//! against the pinned libpq's PQmblen, PQmblenBounded, pg_char_to_encoding,
//! pg_encoding_to_char and its escape functions, input by input. The names,
//! numbers and aliases are the documented ones (the "PostgreSQL Character
//! Sets" table) plus what the pinned libpq was observed to accept; no
//! PostgreSQL table is copied.

const std = @import("std");

/// A client encoding, numbered as libpq numbers it (PQclientEncoding,
/// pg_encoding_to_char). Number 7 (MULE_INTERNAL) no longer exists in the
/// pinned release.
pub const Encoding = enum(u8) {
    sql_ascii = 0,
    euc_jp = 1,
    euc_cn = 2,
    euc_kr = 3,
    euc_tw = 4,
    euc_jis_2004 = 5,
    utf8 = 6,
    latin1 = 8,
    latin2 = 9,
    latin3 = 10,
    latin4 = 11,
    latin5 = 12,
    latin6 = 13,
    latin7 = 14,
    latin8 = 15,
    latin9 = 16,
    latin10 = 17,
    win1256 = 18,
    win1258 = 19,
    win866 = 20,
    win874 = 21,
    koi8r = 22,
    win1251 = 23,
    win1252 = 24,
    iso_8859_5 = 25,
    iso_8859_6 = 26,
    iso_8859_7 = 27,
    iso_8859_8 = 28,
    win1250 = 29,
    win1253 = 30,
    win1254 = 31,
    win1255 = 32,
    win1257 = 33,
    koi8u = 34,
    sjis = 35,
    big5 = 36,
    gbk = 37,
    uhc = 38,
    gb18030 = 39,
    johab = 40,
    shift_jis_2004 = 41,

    /// The canonical name, as the server reports it and pg_encoding_to_char
    /// prints it.
    pub fn name(e: Encoding) []const u8 {
        return names[@backingInt(e)];
    }

    /// libpq's number for the encoding.
    pub fn id(e: Encoding) i32 {
        return @backingInt(e);
    }

    pub fn fromId(n: i64) ?Encoding {
        if (n < 0 or n >= names.len or names[@intCast(n)].len == 0) return null;
        return @fromBackingInt(@intCast(n));
    }

    /// pg_char_to_encoding: the name with everything but letters and
    /// digits dropped, any case, against the canonical names and aliases.
    pub fn fromName(text: []const u8) ?Encoding {
        var buf: [32]u8 = undefined;
        var n: usize = 0;
        for (text) |c| {
            if (!std.ascii.isAlphanumeric(c)) continue;
            if (n == buf.len) return null;
            buf[n] = std.ascii.toLower(c);
            n += 1;
        }
        const key = buf[0..n];
        for (aliases) |a| if (std.mem.eql(u8, a[0], key)) return a[1];
        for (names, 0..) |canon, i| {
            if (canon.len == 0) continue;
            var cbuf: [32]u8 = undefined;
            var m: usize = 0;
            for (canon) |c| if (std.ascii.isAlphanumeric(c)) {
                cbuf[m] = std.ascii.toLower(c);
                m += 1;
            };
            if (std.mem.eql(u8, cbuf[0..m], key)) return @fromBackingInt(@intCast(i));
        }
        return null;
    }

    /// Whether a server (database) can use the encoding; the others exist
    /// only on the client side (pg_valid_server_encoding).
    pub fn isServerEncoding(e: Encoding) bool {
        return switch (e) {
            .sjis, .big5, .gbk, .uhc, .gb18030, .johab, .shift_jis_2004 => false,
            else => true,
        };
    }

    /// The longest character in bytes.
    pub fn maxLength(e: Encoding) u3 {
        return switch (e) {
            .utf8, .euc_tw, .gb18030 => 4,
            .euc_jp, .euc_jis_2004, .euc_cn, .euc_kr, .johab => 3,
            .sjis, .shift_jis_2004, .big5, .gbk, .uhc => 2,
            else => 1,
        };
    }

    pub fn isMultibyte(e: Encoding) bool {
        return e.maxLength() > 1;
    }

    /// The length of the character that starts at `s[0]` by its first
    /// bytes alone, as PQmblen reports it: no validation, a stray byte
    /// counts as one. GB18030 looks at the second byte (an absent one
    /// counts as not a digit). `s` must not be empty.
    pub fn charLength(e: Encoding, s: []const u8) u3 {
        const c = s[0];
        if (c < 0x80) return 1;
        return switch (e) {
            .utf8 => if (c & 0xe0 == 0xc0) 2 else if (c & 0xf0 == 0xe0) 3 else if (c & 0xf8 == 0xf0) 4 else 1,
            .euc_jp, .euc_jis_2004, .euc_kr, .johab => if (c == 0x8f) 3 else 2,
            .euc_cn => if (c == 0x8e or c == 0x8f) 3 else 2,
            .euc_tw => if (c == 0x8e) 4 else if (c == 0x8f) 3 else 2,
            .sjis, .shift_jis_2004 => if (c >= 0xa1 and c <= 0xdf) 1 else 2,
            .big5, .gbk, .uhc => 2,
            .gb18030 => if (s.len > 1 and s[1] >= '0' and s[1] <= '9') 4 else 2,
            else => 1,
        };
    }

    /// PQmblenBounded: `charLength`, but no further than the first NUL.
    pub fn charLengthBounded(e: Encoding, s: []const u8) usize {
        const n = e.charLength(s);
        return std.mem.indexOfScalar(u8, s[0..@min(n, s.len)], 0) orelse @min(n, s.len);
    }

    /// The screen columns of the character whose first byte is `lead`, as
    /// libpq's error cursor counts them: PQdsplen by the first byte, a
    /// control character (PQdsplen 0 or -1) taken as one column. East Asian
    /// characters take two; EUC-JP's half-width katakana (after SS2) and
    /// Shift JIS's (0xa1..0xdf) one. UTF-8 is one here: its wide characters
    /// need Unicode data (`message.Display.wide`).
    pub fn columns(e: Encoding, lead: u8) u2 {
        if (lead < 0x80) return 1;
        return switch (e) {
            .euc_jp, .euc_jis_2004 => if (lead == 0x8e) 1 else 2,
            .sjis, .shift_jis_2004 => if (lead >= 0xa1 and lead <= 0xdf) 1 else 2,
            .euc_cn, .euc_kr, .euc_tw, .johab, .big5, .gbk, .uhc, .gb18030 => 2,
            else => 1,
        };
    }

    /// The length of the valid character at the start of `s`, or null when
    /// the bytes there are not one (invalid, or cut off by the end of `s`).
    /// A NUL is never part of a character; ASCII is always one byte.
    pub fn validChar(e: Encoding, s: []const u8) ?u3 {
        const c = s[0];
        if (c == 0) return null;
        if (c < 0x80) return 1;
        const n = e.charLength(s);
        if (s.len < n) return null;
        const t = s[1..n];
        const ok = switch (e) {
            .utf8 => validUtf8(s[0..n]),
            .euc_jp, .euc_jis_2004 => switch (c) {
                // SS2: a half-width katakana (JIS X 0201).
                0x8e => t[0] >= 0xa1 and t[0] <= 0xdf,
                // SS3: JIS X 0212 / 0213 plane 2.
                0x8f => eucByte(t[0]) and eucByte(t[1]),
                else => eucByte(c) and eucByte(t[0]),
            },
            // Two-byte characters only; a 0x8e/0x8f lead is never valid.
            .euc_kr, .euc_cn => n == 2 and eucByte(c) and eucByte(t[0]),
            // libpq checks only the trail byte of a two-byte character.
            .euc_tw => switch (n) {
                2 => eucByte(t[0]),
                // SS2: a CNS 11643 plane, then a two-byte character.
                4 => t[0] >= 0xa1 and t[0] <= 0xa7 and eucByte(t[1]) and eucByte(t[2]),
                else => false,
            },
            // As EUC_TW: the trail bytes only, the 0x8f lead's two included.
            .johab => allEuc(t),
            .sjis, .shift_jis_2004 => n == 1 or (sjisLead(c) and sjisTrail(t[0])),
            // Any trail byte but NUL, and never the pair libpq writes in
            // place of an invalid character.
            .big5, .gbk, .uhc => t[0] != 0 and !(c == 0x8d and t[0] == ' '),
            .gb18030 => if (n == 4)
                c >= 0x81 and c <= 0xfe and t[1] >= 0x81 and t[1] <= 0xfe and t[2] >= '0' and t[2] <= '9'
            else
                c >= 0x81 and c <= 0xfe and ((t[0] >= 0x40 and t[0] <= 0x7e) or (t[0] >= 0x80 and t[0] <= 0xfe)),
            else => true,
        };
        return if (ok) n else null;
    }

    /// How many bytes at the start of `s` are whole valid characters
    /// (pg_encoding_verifymbstr): `s.len` when all of it is.
    pub fn validPrefix(e: Encoding, s: []const u8) usize {
        var i: usize = 0;
        while (i < s.len) {
            const n = e.validChar(s[i..]) orelse return i;
            i += n;
        }
        return i;
    }

    /// The two bytes libpq writes in place of an invalid character when it
    /// must still produce output (PQescapeStringConn): a sequence the server
    /// rejects in this encoding. Only for a multibyte encoding.
    pub fn invalidSequence(e: Encoding) [2]u8 {
        return if (e == .utf8) .{ 0xc0, ' ' } else .{ 0x8d, ' ' };
    }
};

const names = blk: {
    var n: [42][]const u8 = undefined;
    for (&n) |*x| x.* = "";
    for (std.enums.values(Encoding)) |e| {
        const tag = @tagName(e);
        var up: [tag.len]u8 = undefined;
        for (tag, 0..) |c, i| up[i] = std.ascii.toUpper(c);
        const final = up;
        n[@backingInt(e)] = &final;
    }
    break :blk n;
};

/// The aliases beyond the canonical names, already in the compared form
/// (lower case, letters and digits). The documented ones, and the Windows
/// code page and ISO 8859 spellings the pinned libpq accepts.
const aliases = [_]struct { []const u8, Encoding }{
    .{ "win950", .big5 },         .{ "windows950", .big5 },
    .{ "win936", .gbk },          .{ "windows936", .gbk },
    .{ "koi8", .koi8r },          .{ "mskanji", .sjis },
    .{ "shiftjis", .sjis },       .{ "win932", .sjis },
    .{ "windows932", .sjis },     .{ "win949", .uhc },
    .{ "windows949", .uhc },      .{ "unicode", .utf8 },
    .{ "alt", .win866 },          .{ "win", .win1251 },
    .{ "abc", .win1258 },         .{ "tcvn", .win1258 },
    .{ "tcvn5712", .win1258 },    .{ "vscii", .win1258 },
    .{ "windows866", .win866 },   .{ "windows874", .win874 },
    .{ "windows1250", .win1250 }, .{ "windows1251", .win1251 },
    .{ "windows1252", .win1252 }, .{ "windows1253", .win1253 },
    .{ "windows1254", .win1254 }, .{ "windows1255", .win1255 },
    .{ "windows1256", .win1256 }, .{ "windows1257", .win1257 },
    .{ "windows1258", .win1258 }, .{ "iso88591", .latin1 },
    .{ "iso88592", .latin2 },     .{ "iso88593", .latin3 },
    .{ "iso88594", .latin4 },     .{ "iso88599", .latin5 },
    .{ "iso885910", .latin6 },    .{ "iso885913", .latin7 },
    .{ "iso885914", .latin8 },    .{ "iso885915", .latin9 },
    .{ "iso885916", .latin10 },
};

/// The EUC code set range of a lead or trail byte.
fn eucByte(b: u8) bool {
    return b >= 0xa1 and b <= 0xfe;
}

fn allEuc(t: []const u8) bool {
    for (t) |b| if (!eucByte(b)) return false;
    return true;
}

fn sjisLead(b: u8) bool {
    return (b >= 0x81 and b <= 0x9f) or (b >= 0xe0 and b <= 0xfc);
}

fn sjisTrail(b: u8) bool {
    return (b >= 0x40 and b <= 0x7e) or (b >= 0x80 and b <= 0xfc);
}

/// A well-formed UTF-8 sequence of exactly `s.len` bytes (Unicode Table
/// 3-7): no overlong forms, no surrogates, nothing above U+10FFFF.
fn validUtf8(s: []const u8) bool {
    const c = s[0];
    switch (s.len) {
        2 => return c >= 0xc2 and cont(s[1]),
        3 => {
            const lo: u8, const hi: u8 = switch (c) {
                0xe0 => .{ 0xa0, 0xbf },
                0xed => .{ 0x80, 0x9f },
                else => .{ 0x80, 0xbf },
            };
            return s[1] >= lo and s[1] <= hi and cont(s[2]);
        },
        4 => {
            const lo: u8, const hi: u8 = switch (c) {
                0xf0 => .{ 0x90, 0xbf },
                0xf4 => .{ 0x80, 0x8f },
                0xf1...0xf3 => .{ 0x80, 0xbf },
                else => return false,
            };
            return s[1] >= lo and s[1] <= hi and cont(s[2]) and cont(s[3]);
        },
        else => return false,
    }
}

fn cont(b: u8) bool {
    return b >= 0x80 and b <= 0xbf;
}

const testing = std.testing;

test "names, numbers and aliases" {
    try testing.expectEqualStrings("UTF8", Encoding.utf8.name());
    try testing.expectEqualStrings("SHIFT_JIS_2004", Encoding.shift_jis_2004.name());
    try testing.expectEqual(@as(i32, 39), Encoding.gb18030.id());
    try testing.expectEqual(Encoding.utf8, Encoding.fromName("utf-8").?);
    try testing.expectEqual(Encoding.utf8, Encoding.fromName("-Unicode-").?);
    try testing.expectEqual(Encoding.latin5, Encoding.fromName("ISO_8859_9").?);
    try testing.expectEqual(Encoding.iso_8859_5, Encoding.fromName("iso-8859-5").?);
    try testing.expectEqual(Encoding.sql_ascii, Encoding.fromName("sql-ascii").?);
    try testing.expectEqual(@as(?Encoding, null), Encoding.fromName("UTF8x"));
    try testing.expectEqual(@as(?Encoding, null), Encoding.fromName("MULE_INTERNAL"));
    try testing.expectEqual(@as(?Encoding, null), Encoding.fromName(""));
    try testing.expectEqual(@as(?Encoding, null), Encoding.fromId(7));
    try testing.expectEqual(@as(?Encoding, null), Encoding.fromId(42));
    try testing.expectEqual(@as(?Encoding, null), Encoding.fromId(-1));
    try testing.expectEqual(Encoding.koi8u, Encoding.fromId(34).?);
    try testing.expect(!Encoding.gbk.isServerEncoding());
    try testing.expect(Encoding.euc_tw.isServerEncoding());
}

test "character lengths by the first bytes" {
    try testing.expectEqual(@as(u3, 1), Encoding.utf8.charLength("\x80"));
    try testing.expectEqual(@as(u3, 4), Encoding.utf8.charLength("\xf7"));
    try testing.expectEqual(@as(u3, 1), Encoding.utf8.charLength("\xf8"));
    try testing.expectEqual(@as(u3, 4), Encoding.gb18030.charLength("\x81\x30"));
    try testing.expectEqual(@as(u3, 2), Encoding.gb18030.charLength("\x81"));
    try testing.expectEqual(@as(u3, 1), Encoding.sjis.charLength("\xa1"));
    try testing.expectEqual(@as(usize, 1), Encoding.euc_jp.charLengthBounded("\x8f\xa1\x00"[0..1]));
    try testing.expectEqual(@as(usize, 2), Encoding.euc_jp.charLengthBounded("\x8f\xa1\x00"));
}

test "valid characters" {
    try testing.expectEqual(@as(?u3, 3), Encoding.utf8.validChar("\xe2\x82\xac"));
    try testing.expectEqual(@as(?u3, null), Encoding.utf8.validChar("\xed\xa0\x80")); // a surrogate
    try testing.expectEqual(@as(?u3, null), Encoding.utf8.validChar("\xc0\x80")); // overlong
    try testing.expectEqual(@as(?u3, null), Encoding.utf8.validChar("\xe2\x82")); // cut off
    try testing.expectEqual(@as(usize, 4), Encoding.utf8.validPrefix("ab\xc3\xa9\xff"));
    try testing.expectEqual(@as(?u3, null), Encoding.sql_ascii.validChar("\x00"));
    try testing.expectEqual(@as(?u3, 1), Encoding.latin1.validChar("\xff"));
}

test "lengths and validity the recorded maps do not reach" {
    try testing.expectEqual(@as(u3, 4), Encoding.utf8.maxLength());
    try testing.expectEqual(@as(u3, 3), Encoding.euc_jp.maxLength());
    try testing.expectEqual(@as(u3, 2), Encoding.sjis.maxLength());
    try testing.expectEqual(@as(u3, 1), Encoding.latin1.maxLength());
    try testing.expect(Encoding.big5.isMultibyte() and Encoding.johab.isMultibyte() and !Encoding.win1252.isMultibyte());
    // Bounded: no further than the character, a NUL behind it does not count.
    try testing.expectEqual(@as(usize, 2), Encoding.utf8.charLengthBounded("\xc3\xa9a\x00"));
    // A half-width katakana is one byte in Shift JIS.
    try testing.expectEqual(@as(?u3, 1), Encoding.sjis.validChar("\xb1"));
    // GB18030's third byte 0x81 is in range.
    try testing.expectEqual(@as(?u3, 4), Encoding.gb18030.validChar("\x81\x30\x81\x30"));
}

test "mutation 2026-12-03: screen columns by the lead byte, at each range's edges (PQdsplen)" {
    const cases = [_]struct { Encoding, u8, u2 }{
        // ASCII is one column everywhere; the first byte past it is not.
        .{ .big5, 0x7f, 1 },           .{ .big5, 0x80, 2 },
        // EUC-JP: SS2 (half-width katakana) one, SS3 two.
        .{ .euc_jp, 0x8e, 1 },         .{ .euc_jp, 0x8f, 2 },
        .{ .euc_jis_2004, 0x8e, 1 },   .{ .euc_jp, 0xa4, 2 },
        // Shift JIS: 0xa1..0xdf one, both neighbours two.
        .{ .sjis, 0xa0, 2 },           .{ .sjis, 0xa1, 1 },
        .{ .sjis, 0xdf, 1 },           .{ .sjis, 0xe0, 2 },
        .{ .shift_jis_2004, 0xb1, 1 },
        // A single-byte encoding's high half is one column.
        .{ .latin1, 0xe9, 1 },
        .{ .win1251, 0xc0, 1 },
    };
    for (cases) |c| try testing.expectEqual(c[2], c[0].columns(c[1]));
}
