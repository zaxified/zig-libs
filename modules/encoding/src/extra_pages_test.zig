// SPDX-License-Identifier: MIT
//! `encoding.pages` (CP855/858/860/862/863/865, EBCDIC 037/1047/1140) and
//! `Custom256`. Expected values are not read from our tables: the table anchor is
//! `testdata/extra_pages_oracle.tsv`, three foreign implementations that agree on
//! every byte (golang.org/x/text charmap, glibc iconv, CPython codecs; recipe
//! `tools/gen_extra_oracle.py`), the sample strings are CPython's `str.encode`
//! (glibc iconv for IBM1047, which CPython lacks).

const std = @import("std");
const testing = std.testing;
const enc = @import("root.zig");
const hex = @import("testkit").hex.alloc;

const page_names = .{ "cp855", "cp858", "cp860", "cp862", "cp863", "cp865", "ibm037", "ibm1047", "ibm1140" };

/// The oracle's code point of `byte` in `name` (-1: none).
fn oracle(name: []const u8, byte: u8) !i32 {
    const rows = @embedFile("testdata/extra_pages_oracle.tsv");
    var lines = std.mem.splitScalar(u8, rows, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        if (!std.mem.eql(u8, f.next().?, name)) continue;
        if (try std.fmt.parseInt(u8, f.next().?, 10) != byte) continue;
        return try std.fmt.parseInt(i32, f.next().?, 10);
    }
    return error.NoRow;
}

test "every byte of every opt-in page decodes as the three foreign oracles say" {
    inline for (page_names) |name| {
        const P = @field(enc.pages, name);
        for (0..256) |b| {
            const want = try oracle(name, @intCast(b));
            const got = P.decodeByte(@intCast(b));
            if (want < 0) {
                try testing.expect(got == null);
            } else {
                try testing.expectEqual(@as(u21, @intCast(want)), got.?);
            }
            // the bulk decoder agrees with decodeByte
            var out: [4]u8 = undefined;
            const p = P.decodeToUtf8(&.{@as(u8, @intCast(b))}, &out, false);
            try testing.expectEqual(core_input_empty, p.status);
            var expect_buf: [4]u8 = undefined;
            const n = try std.unicode.utf8Encode(if (want < 0) 0xFFFD else @intCast(want), &expect_buf);
            try testing.expectEqualSlices(u8, expect_buf[0..n], out[0..p.written]);
        }
    }
}

const core_input_empty = @import("core.zig").Status.input_empty;

test "encode is the inverse of decode (first byte wins) for every code point the page has" {
    inline for (page_names) |name| {
        const P = @field(enc.pages, name);
        for (0..256) |b| {
            const want = try oracle(name, @intCast(b));
            if (want < 0) continue;
            var first: ?u8 = null;
            for (0..256) |c| if (try oracle(name, @intCast(c)) == want) {
                first = @intCast(c);
                break;
            };
            try testing.expectEqual(first.?, P.encodeCp(@intCast(want)).?);
        }
        // no code point outside the page encodes, none above the BMP does
        try testing.expect(P.encodeCp(0x1F600) == null);
        try testing.expect(P.encodeCp(0xFFFD) == null);
    }
}

const Sample = struct { utf8: []const u8, bytes: []const u8 };

fn expectSample(comptime P: type, s: Sample) !void {
    const gpa = testing.allocator;
    const b = try hex(testing.allocator, s.bytes);
    defer testing.allocator.free(b);
    const enc_out = try enc.encodeCustom(gpa, s.utf8, P, .fatal);
    defer gpa.free(enc_out);
    try testing.expectEqualSlices(u8, b, enc_out);
    const dec_out = try enc.decodeCustom(gpa, b, P);
    defer gpa.free(dec_out);
    try testing.expectEqualStrings(s.utf8, dec_out);
}

test "sample texts, both directions (CPython str.encode; iconv for IBM1047)" {
    try expectSample(enc.pages.cp855, .{ .utf8 = "Привет, мир", .bytes = "dde1b7eba8e52c20d2b7e1" });
    try expectSample(enc.pages.cp858, .{ .utf8 = "Café € ñ", .bytes = "4361668220d520a4" });
    try expectSample(enc.pages.cp860, .{ .utf8 = "ação São Paulo ã", .bytes = "6187846f2053846f205061756c6f2084" });
    try expectSample(enc.pages.cp862, .{ .utf8 = "שלום עולם", .bytes = "998c858d2092858c8d" });
    try expectSample(enc.pages.cp863, .{ .utf8 = "Français é à", .bytes = "4672616e8761697320822085" });
    try expectSample(enc.pages.cp865, .{ .utf8 = "Blåbærsyltetøy", .bytes = "426c8662917273796c7465749b79" });
    try expectSample(enc.pages.ibm037, .{ .utf8 = "Hello, wörld! [x]", .bytes = "c8859393966b40a6cc9993845a40baa7bb" });
    try expectSample(enc.pages.ibm1140, .{ .utf8 = "Price: 5 €", .bytes = "d7998983857a40f5409f" });
    try expectSample(enc.pages.ibm1047, .{ .utf8 = "Hello, wörld! [x]^", .bytes = "c8859393966b40a6cc9993845a40ada7bd5f" });
}

test "cp858 is cp850 with the euro where cp850 has the dotless i; 1140 is 037 with the euro" {
    try testing.expectEqual(@as(?u21, 0x20AC), enc.pages.cp858.decodeByte(0xD5));
    const d850 = try enc.decodeToUtf8(testing.allocator, "\xd5", .cp850);
    defer testing.allocator.free(d850);
    try testing.expectEqualStrings("\u{131}", d850);
    try testing.expectEqual(@as(?u21, 0x20AC), enc.pages.ibm1140.decodeByte(0x9F));
    try testing.expectEqual(@as(?u21, 0x00A4), enc.pages.ibm037.decodeByte(0x9F));
    try testing.expect(enc.pages.cp858.encodeCp(0x0131) == null);
}

test "EBCDIC is not ASCII-compatible: ASCII text goes through the table, '?' and NCR are the page's own bytes" {
    const gpa = testing.allocator;
    // 037: é = 0x51, euro unmappable -> '?' = 0x6F (CPython errors="replace")
    const q = try enc.encodeCustom(gpa, "é€", enc.pages.ibm037, .question_mark);
    defer gpa.free(q);
    try testing.expectEqualSlices(u8, "\x51\x6f", q);
    // html_ncr: "&#8364;" in 037 bytes (CPython '&#8364;'.encode('cp037'))
    const n = try enc.encodeCustom(gpa, "€", enc.pages.ibm037, .html_ncr);
    defer gpa.free(n);
    try testing.expectEqualSlices(u8, "\x50\x7b\xf8\xf3\xf6\xf4\x5e", n);
    const ig = try enc.encodeCustom(gpa, "é€é", enc.pages.ibm037, .ignore);
    defer gpa.free(ig);
    try testing.expectEqualSlices(u8, "\x51\x51", ig);
    try testing.expectError(error.Unmappable, enc.encodeCustom(gpa, "a€", enc.pages.ibm037, .fatal));
    // the same bytes read as ASCII would be wrong: 0x41 is not 'A'
    try testing.expectEqual(@as(?u21, 0xA0), enc.pages.ibm037.decodeByte(0x41));
    try testing.expectEqual(@as(?u8, 0xC1), enc.pages.ibm037.encodeCp('A'));
    try testing.expectEqual(@as(?u8, 0x00), enc.pages.ibm037.encodeCp(0)); // byte 0 is a real byte
}

test "Custom256 encode: ill-formed UTF-8 is U+FFFD (unmappable), a cut sequence waits for more or becomes U+FFFD" {
    const P = enc.pages.ibm037;
    var out: [32]u8 = undefined;
    // ill-formed bytes become the page's '?'
    var p = P.encodeInto("a\xffb", &out, true, .question_mark);
    try testing.expectEqualSlices(u8, "\x81\x6f\x82", out[0..p.written]);
    try testing.expect(p.replaced);
    // a lone continuation byte (0x80, the first byte past ASCII) is ill-formed too, not U+0080 (which the page maps)
    p = P.encodeInto("\x80", &out, true, .question_mark);
    try testing.expectEqualSlices(u8, "\x6f", out[0..p.written]);
    try testing.expect(p.replaced);
    // fatal: stops before the ill-formed byte and names U+FFFD
    p = P.encodeInto("a\xffb", &out, true, .fatal);
    try testing.expectEqual(@as(@TypeOf(p.status), .unmappable), p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expectEqual(@as(u21, 0xFFFD), p.code_point);
    // 'é' split in two calls: the first (not last) leaves the lead byte unread
    p = P.encodeInto("a\xc3", &out, false, .question_mark);
    try testing.expectEqual(@as(@TypeOf(p.status), .input_empty), p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    p = P.encodeInto("\xc3\xa9", &out, true, .question_mark);
    try testing.expectEqualSlices(u8, "\x51", out[0..p.written]);
    // the same cut as the final input is ill-formed: '?'
    p = P.encodeInto("\xc3", &out, true, .question_mark);
    try testing.expectEqualSlices(u8, "\x6f", out[0..p.written]);
    // output room: less than max_substitute bytes -> output_full, nothing consumed
    p = P.encodeInto("abc", out[0..5], true, .question_mark);
    try testing.expectEqual(@as(@TypeOf(p.status), .output_full), p.status);
    try testing.expectEqual(@as(usize, 0), p.read);
}

test "Custom256 decode: output_full resumes, a hole is U+FFFD or fatal" {
    const P = enc.pages.ibm037;
    var out: [2]u8 = undefined;
    // 0xC1 'A' is 1 byte, 0x51 'é' is 2 bytes; room 2 takes 'é' then stops before the next
    var p = P.decodeToUtf8("\x51\x51", &out, false);
    try testing.expectEqual(@as(@TypeOf(p.status), .output_full), p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expectEqualSlices(u8, "\xc3\xa9", out[0..p.written]);
    // a page with a hole
    const holey = comptime blk: {
        var t = @import("extra_tables.zig").ibm037;
        t[0x20] = 0xFFFF;
        break :blk t;
    };
    const H = enc.Custom256(holey);
    var big: [8]u8 = undefined;
    p = H.decodeToUtf8("\xc1\x20\xc1", &big, false);
    try testing.expectEqualSlices(u8, "A\xef\xbf\xbdA", big[0..p.written]);
    try testing.expect(p.replaced);
    p = H.decodeToUtf8("\xc1\x20\xc1", &big, true);
    try testing.expectEqual(@as(@TypeOf(p.status), .malformed), p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expect(H.decodeByte(0x20) == null);
}

test "Custom256 requires no ASCII: byte 0 stays encodable and duplicates pick the first byte" {
    const dup = comptime blk: {
        var t = @import("extra_tables.zig").ibm037;
        t[0x70] = t[0x60]; // two bytes, one code point: the first (0x60) must encode it
        break :blk t;
    };
    const D = enc.Custom256(dup);
    try testing.expectEqual(@as(?u8, 0x60), D.encodeCp(dup[0x60]));
    try testing.expectEqual(@as(?u8, 0x00), D.encodeCp(0));
}

test "DOS pages keep the Custom contract: ASCII passes, ill-formed UTF-8 passes through, unmappable is '?'" {
    const P = enc.pages.cp855;
    var out: [16]u8 = undefined;
    const p = P.encodeInto("A\xffЖ€", &out, true, .question_mark);
    // 'Ж' U+0416 is byte 0xEA in CP855 (CPython 'Ж'.encode('cp855')); € has no CP855 byte
    try testing.expectEqualSlices(u8, "A\xff\xea?", out[0..p.written]);
}
