// SPDX-License-Identifier: MIT
//! Tests that close the survivors of the 2026-11-28 mutation audit of
//! `cjk.zig`. Every expected value is derived from the WHATWG Encoding
//! Standard (the decoder/encoder algorithms of sections 10-13) or from the
//! vendored index tables that `cjk_test.zig` anchors to the Standard's index
//! files; none is copied from a run of this code.

const std = @import("std");
const testing = std.testing;
const cjk = @import("cjk.zig");
const core = @import("core.zig");
const t = @import("cjk_tables.zig");

const Cjk = cjk.Cjk;

fn expectDecode(enc: Cjk, bytes: []const u8, want: []const u8) !void {
    const a = testing.allocator;
    const got = try cjk.decodeToUtf8(a, bytes, enc);
    defer a.free(got);
    try testing.expectEqualStrings(want, got);
}

fn expectEncode(enc: Cjk, utf8: []const u8, opts: cjk.Encoder.Options, want: []const u8) !void {
    const a = testing.allocator;
    const got = try cjk.encodeFromUtf8(a, utf8, enc, opts);
    defer a.free(got);
    try testing.expectEqualSlices(u8, want, got);
}

fn utf8Of(cp: u21, buf: *[4]u8) []const u8 {
    const n = std.unicode.utf8Encode(cp, buf) catch unreachable;
    return buf[0..n];
}

test "mutation 2026-11-28: labels - form feed is trimmed, an over-long label is refused, padding does not count" {
    try testing.expectEqual(Cjk.shift_jis, Cjk.fromLabel("\x0cshift_jis\x0c").?);
    try testing.expectEqual(Cjk.gbk, Cjk.fromLabel("\t\n\x0c\r gbk \r\x0c\n\t").?);
    var long: [200]u8 = undefined;
    @memset(&long, 'a');
    try testing.expect(Cjk.fromLabel(long[0..65]) == null);
    try testing.expect(Cjk.fromLabel(&long) == null);
    // 87 blanks around a valid label: trimmed before the 64-byte limit applies
    var pad: [90]u8 = undefined;
    @memset(&pad, ' ');
    @memcpy(pad[43..46], "gbk");
    try testing.expectEqual(Cjk.gbk, Cjk.fromLabel(&pad).?);
}

test "mutation 2026-11-28: maxUtf8Len takes n bytes in one call with the longest carried gb18030 state" {
    var buf: [128]u8 = undefined;
    var n: usize = 1;
    while (n <= 8) : (n += 1) {
        var d: cjk.Decoder = .init(.gb18030, .{});
        const p0 = d.decodeInto("\x81\x30\x81", &buf, false); // lead, second, third carried
        try testing.expectEqual(core.Status.input_empty, p0.status);
        try testing.expectEqual(@as(usize, 0), p0.written);
        var src: [8]u8 = undefined;
        @memset(src[0..n], 0xFF);
        const p = d.decodeInto(src[0..n], buf[0..d.maxUtf8Len(n)], false);
        try testing.expectEqual(core.Status.input_empty, p.status);
        try testing.expectEqual(n, p.read);
    }
}

test "mutation 2026-11-28: gb18030 four-byte pointers 1237575 (U+10FFFF) and 1237576 (error)" {
    const a = testing.allocator;
    // (0xE3-0x81)*12600 + (0x32-0x30)*1260 + (0x9A-0x81)*10 + 5 = 1237575
    const top = try cjk.decodeFatal(a, "\xe3\x32\x9a\x35", .gb18030);
    defer a.free(top);
    try testing.expectEqualStrings("\u{10FFFF}", top);
    try testing.expectError(error.Malformed, cjk.decodeFatal(a, "\xe3\x32\x9a\x36", .gb18030));
    var d: cjk.Decoder = .init(.gb18030, .{});
    var buf: [16]u8 = undefined;
    const p = d.decodeInto("\xe3\x32\x9a\x36", &buf, true);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
}

test "mutation 2026-11-28: gb18030 four-byte form - a 4th byte just outside 0x30..0x39 is an error and is read again" {
    try expectDecode(.gb18030, "\x81\x30\x81\x2f", "\u{FFFD}0\u{FFFD}/");
    try expectDecode(.gb18030, "\x81\x30\x81\x3a", "\u{FFFD}0\u{FFFD}:");
}

test "mutation 2026-11-28: Shift_JIS EUDC range is exactly pointers 8836..10715" {
    // pointer = (lead - 0xC1) * 188 + trail - 0x41 (or 0x40 below 0x7F)
    try expectDecode(.shift_jis, "\xf0\x40", "\u{E000}"); // 8836
    try expectDecode(.shift_jis, "\xf9\xfc", "\u{E757}"); // 10715 = 0xE000 - 8836 + 10715
    // 8835 (just below) is in no index: an error, also in fatal mode
    try testing.expectError(error.Malformed, cjk.decodeFatal(testing.allocator, "\xef\xfc", .shift_jis));
    try expectDecode(.shift_jis, "\xef\xfc", "\u{FFFD}");
    // 10716 (just above) is the index again
    var u: [4]u8 = undefined;
    const v = t.jis0208_dec[10716];
    try expectDecode(.shift_jis, "\xfa\x40", if (v == 0xFFFF) "\u{FFFD}" else utf8Of(v, &u));
}

test "mutation 2026-11-28: a fatal decoder reports read up to and including the byte that completed the error" {
    var buf: [16]u8 = undefined;
    var d: cjk.Decoder = .init(.euc_kr, .{ .fatal = true });
    const p = d.decodeInto("a\xff", &buf, true);
    try testing.expectEqual(core.Status.malformed, p.status);
    try testing.expectEqual(@as(usize, 2), p.read);
    try testing.expectEqual(@as(usize, 1), p.written);
    // an error found at the end of the stream (a cut lead byte): everything was read
    var d2: cjk.Decoder = .init(.euc_kr, .{ .fatal = true });
    const p2 = d2.decodeInto("ab\x81", &buf, true);
    try testing.expectEqual(core.Status.malformed, p2.status);
    try testing.expectEqual(@as(usize, 3), p2.read);
    try testing.expectEqual(@as(usize, 2), p2.written);
}

test "mutation 2026-11-28: the replaced flag follows U+FFFD (decoder) and every substitute (encoder)" {
    var buf: [64]u8 = undefined;
    {
        var d: cjk.Decoder = .init(.euc_kr, .{});
        const p = d.decodeInto("a\xffb", &buf, true);
        try testing.expectEqualStrings("a\u{FFFD}b", buf[0..p.written]);
        try testing.expect(p.replaced);
        var d2: cjk.Decoder = .init(.euc_kr, .{});
        const q = d2.decodeInto("abc", &buf, true);
        try testing.expect(!q.replaced);
    }
    const cases = [_]struct { core.Unmappable, []const u8 }{
        .{ .question_mark, "a?b" },
        .{ .ignore, "ab" },
        .{ .html_ncr, "a&#128512;b" },
    };
    for (cases) |c| {
        var e: cjk.Encoder = .init(.euc_kr, .{ .unmappable = c[0] });
        const p = e.encodeInto("a\u{1F600}b", &buf, true);
        try testing.expectEqual(core.EncodeStatus.input_empty, p.status);
        try testing.expectEqualStrings(c[1], buf[0..p.written]);
        try testing.expect(p.replaced);
    }
    var e: cjk.Encoder = .init(.euc_kr, .{ .unmappable = .html_ncr });
    try testing.expect(!e.encodeInto("abc", &buf, true).replaced);
}

test "mutation 2026-11-28: after a final call the decoder and the encoder start over (ISO-2022-JP states)" {
    var buf: [64]u8 = undefined;
    var d: cjk.Decoder = .init(.iso_2022_jp, .{});
    const p0 = d.decodeInto("\x1b(J", &buf, true); // Roman state, nothing written
    try testing.expectEqual(@as(usize, 0), p0.written);
    const p1 = d.decodeInto("\\", &buf, true); // a new stream: ASCII again, so 0x5C is a backslash
    try testing.expectEqualStrings("\\", buf[0..p1.written]);
    var df: cjk.Decoder = .init(.euc_kr, .{ .fatal = true });
    _ = df.decodeInto("a", &buf, true);
    try testing.expectEqual(core.Status.malformed, df.decodeInto("\xff", &buf, true).status); // still fatal

    var e: cjk.Encoder = .init(.iso_2022_jp, .{});
    const e0 = e.encodeInto("\u{3042}", &buf, true); // ends in ASCII again
    try testing.expectEqualSlices(u8, "\x1b$B$\"\x1b(B", buf[0..e0.written]);
    const e1 = e.encodeInto("a", &buf, true); // a new stream: no stale jis0208 state, no escape
    try testing.expectEqualSlices(u8, "a", buf[0..e1.written]);
    var ej: cjk.Encoder = .init(.euc_kr, .{ .unmappable = .html_ncr });
    _ = ej.encodeInto("a", &buf, true);
    const e2 = ej.encodeInto("\u{1F600}", &buf, true); // the unmappable mode survives the reset
    try testing.expectEqualSlices(u8, "&#128512;", buf[0..e2.written]);
}

test "mutation 2026-11-28: ISO-2022-JP decoder asks for the documented headroom before a two-byte character" {
    var big: [64]u8 = undefined;
    var d: cjk.Decoder = .init(.iso_2022_jp, .{});
    const p0 = d.decodeInto("\x1b$B", &big, false);
    try testing.expectEqual(@as(usize, 3), p0.read);
    // room 3 < decoder_headroom: output_full, nothing consumed
    const p1 = d.decodeInto("$\"", big[0..3], false);
    try testing.expectEqual(core.Status.output_full, p1.status);
    try testing.expectEqual(@as(usize, 0), p1.read);
    try testing.expectEqual(@as(usize, 0), p1.written);
    const p2 = d.decodeInto("$\"", big[0..cjk.decoder_headroom], false);
    try testing.expectEqual(core.Status.input_empty, p2.status);
    try testing.expectEqualStrings("\u{3042}", big[0..p2.written]);
}

test "mutation 2026-11-28: ISO-2022-JP decoder, every byte pair in the jis0208 state" {
    // Standard 13.2.1: lead state 0x21..0x7E -> trail state; trail state: 0x21..0x7E -> the index
    // (pointer = (lead - 0x21) * 94 + trail - 0x21) or an error, any other byte an error (not
    // read again); an out-of-range lead byte is one error and the next byte starts afresh
    // (a lead byte cut by the end is one more error). 0x1B is the escape and is not swept.
    var out: [32]u8 = undefined;
    var src: [5]u8 = "\x1b$B\x00\x00".*;
    var lead: usize = 0;
    while (lead < 256) : (lead += 1) {
        if (lead == 0x1B) continue;
        var trail: usize = 0;
        while (trail < 256) : (trail += 1) {
            if (trail == 0x1B) continue;
            src[3] = @intCast(lead);
            src[4] = @intCast(trail);
            var d: cjk.Decoder = .init(.iso_2022_jp, .{});
            const p = d.decodeInto(&src, &out, true);
            try testing.expectEqual(core.Status.input_empty, p.status);
            var u: [4]u8 = undefined;
            var want_buf: [8]u8 = undefined;
            var want: []const u8 = "\u{FFFD}\u{FFFD}";
            if (lead >= 0x21 and lead <= 0x7E) {
                want = "\u{FFFD}";
                if (trail >= 0x21 and trail <= 0x7E) {
                    const v = t.jis0208_dec[(lead - 0x21) * 94 + (trail - 0x21)];
                    if (v != 0xFFFF) {
                        const s = utf8Of(v, &u);
                        @memcpy(want_buf[0..s.len], s);
                        want = want_buf[0..s.len];
                    }
                }
            }
            try testing.expectEqualSlices(u8, want, out[0..p.written]);
            // the same with the pair cut after the lead byte: the trail byte meets the state machine
            // (the inline fast path only ever sees a whole pair)
            var d2: cjk.Decoder = .init(.iso_2022_jp, .{});
            var out2: [32]u8 = undefined;
            const c1 = d2.decodeInto(src[0..4], &out2, false);
            const c2 = d2.decodeInto(src[4..5], out2[c1.written..], true);
            try testing.expectEqualSlices(u8, want, out2[0 .. c1.written + c2.written]);
        }
    }
}

test "mutation 2026-11-28: ISO-2022-JP decoder, every byte in the ASCII, Roman and katakana states" {
    var out: [32]u8 = undefined;
    var b: usize = 0;
    while (b < 256) : (b += 1) {
        if (b == 0x1B) continue;
        const byte: u8 = @intCast(b);
        // ASCII state (the fast path): 0x00..0x7F but SO/SI; the rest is an error
        var d: cjk.Decoder = .init(.iso_2022_jp, .{});
        const p = d.decodeInto(&.{ 'A', byte, 'B' }, &out, true);
        const ok = b < 0x80 and b != 0x0E and b != 0x0F;
        if (ok) {
            try testing.expectEqualSlices(u8, &.{ 'A', byte, 'B' }, out[0..p.written]);
        } else {
            try testing.expectEqualStrings("A\u{FFFD}B", out[0..p.written]);
        }
        // Roman state: 0x5C is the yen sign, 0x7E the overline
        var dr: cjk.Decoder = .init(.iso_2022_jp, .{});
        const pr = dr.decodeInto(&.{ 0x1B, '(', 'J', byte }, &out, true);
        if (b == 0x5C) {
            try testing.expectEqualStrings("\u{A5}", out[0..pr.written]);
        } else if (b == 0x7E) {
            try testing.expectEqualStrings("\u{203E}", out[0..pr.written]);
        } else if (ok) {
            try testing.expectEqualSlices(u8, &.{byte}, out[0..pr.written]);
        } else {
            try testing.expectEqualStrings("\u{FFFD}", out[0..pr.written]);
        }
        // katakana state: 0x21..0x5F -> U+FF61 + (byte - 0x21), anything else is an error
        var dk: cjk.Decoder = .init(.iso_2022_jp, .{});
        const pk = dk.decodeInto(&.{ 0x1B, '(', 'I', byte }, &out, true);
        if (b >= 0x21 and b <= 0x5F) {
            var u: [4]u8 = undefined;
            try testing.expectEqualSlices(u8, utf8Of(@intCast(0xFF61 + (b - 0x21)), &u), out[0..pk.written]);
        } else {
            try testing.expectEqualStrings("\u{FFFD}", out[0..pk.written]);
        }
    }
}

test "mutation 2026-11-28: ISO-2022-JP - an escape that follows a failed escape start is not an error by itself" {
    // ESC $ B sets the output flag; the second ESC fails the escape start (one error, the flag is
    // unset, the byte is read again), so the final ESC $ B is a plain state change.
    try expectDecode(.iso_2022_jp, "\x1b$B\x1b\x1b$B", "\u{FFFD}");
    // two escapes in a row without that failure: the second one is the error
    try expectDecode(.iso_2022_jp, "\x1b$B\x1b$B", "\u{FFFD}");
}

/// The encoders whose U+FFFD is unmappable (gb18030 encodes it as four bytes).
const no_fffd = [_]Cjk{ .shift_jis, .euc_jp, .iso_2022_jp, .euc_kr, .gbk, .big5 };

test "mutation 2026-11-28: encoders - lone invalid bytes and ill-formed UTF-8 are one U+FFFD per maximal subpart" {
    const ncr: cjk.Encoder.Options = .{ .unmappable = .html_ncr };
    for (no_fffd) |enc| {
        // a lone continuation byte, an overlong lead, an out-of-range lead: each is one error
        var b: usize = 0x80;
        while (b < 0x100) : (b += 1) {
            if (b >= 0xC2 and b <= 0xF4) continue; // lead bytes of well-formed sequences
            try expectEncode(enc, &.{ 'a', @intCast(b), 'b' }, ncr, "a&#65533;b");
        }
        // overlong (E0 80..9F), surrogate (ED A0..BF) and too-large (F4 90.., F5..) forms
        try expectEncode(enc, "\xe0\x82\xa7", ncr, "&#65533;&#65533;&#65533;");
        try expectEncode(enc, "\xed\xa0\x80", ncr, "&#65533;&#65533;&#65533;");
        try expectEncode(enc, "\xf0\x80\x80\x80", ncr, "&#65533;&#65533;&#65533;&#65533;");
        try expectEncode(enc, "\xf4\x90\x80\x80", ncr, "&#65533;&#65533;&#65533;&#65533;");
        try expectEncode(enc, "\xc1\xbf", ncr, "&#65533;&#65533;");
        // a 2/3-byte lead followed by a byte that is no continuation: the lead is one error and the
        // next byte is read again (here 'Q' and 'A' survive)
        try expectEncode(enc, "\xce\x51", ncr, "&#65533;Q");
        try expectEncode(enc, "\xe3\x41\x81", ncr, "&#65533;A&#65533;");
        // U+07E4 is in no CJK index (not even by accident of an overlong or short read)
        try expectEncode(enc, "\xdf\xa4\x80", ncr, "&#2020;&#65533;");
    }
}

fn encodeBytewise(enc: Cjk, src: []const u8, out: []u8) ![]const u8 {
    var e: cjk.Encoder = .init(enc, .{ .unmappable = .html_ncr });
    var w: usize = 0;
    for (src) |b| {
        // one byte per call: a multi-byte sequence goes through `pending` and the state machine only
        const p = e.encodeInto(&.{b}, out[w..], false);
        try testing.expectEqual(core.EncodeStatus.input_empty, p.status);
        try testing.expectEqual(@as(usize, 1), p.read);
        w += p.written;
    }
    const p = e.encodeInto("", out[w..], true);
    try testing.expectEqual(core.EncodeStatus.input_empty, p.status);
    return out[0 .. w + p.written];
}

fn expectSameEncoding(enc: Cjk, src: []const u8) !void {
    var o1: [512]u8 = undefined;
    var o2: [512]u8 = undefined;
    var e: cjk.Encoder = .init(enc, .{ .unmappable = .html_ncr });
    const p = e.encodeInto(src, &o1, true);
    try testing.expectEqual(core.EncodeStatus.input_empty, p.status);
    try testing.expectEqualSlices(u8, try encodeBytewise(enc, src, &o2), o1[0..p.written]);
}

fn expectSameEncodingFramed(enc: Cjk, seq: []const u8) !void {
    try expectSameEncoding(enc, seq);
    var buf: [8]u8 = undefined;
    buf[0] = 'a';
    @memcpy(buf[1..][0..seq.len], seq);
    buf[1 + seq.len] = 'b';
    try expectSameEncoding(enc, buf[0 .. seq.len + 2]);
}

test "mutation 2026-11-28: encoders - ill-formed and cut UTF-8: whole buffer equals one byte per call" {
    // The byte-per-call run never takes the encoders' inline fast paths for a multi-byte sequence, so
    // it is the Standard's state machine on its own; the whole-buffer run has the fast paths on.
    for (std.enums.values(Cjk)) |enc| {
        var seq: [4]u8 = undefined;
        var b0: usize = 0x80;
        while (b0 < 0x100) : (b0 += 1) {
            var b1: usize = 0;
            while (b1 < 0x100) : (b1 += 1) {
                seq[0] = @intCast(b0);
                seq[1] = @intCast(b1);
                try expectSameEncodingFramed(enc, seq[0..2]);
            }
        }
        const leads3 = [_]u8{ 0xC1, 0xDF, 0xE0, 0xE1, 0xE3, 0xE4, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF4 };
        const thirds = [_]u8{ 0x00, 0x41, 0x7F, 0x80, 0x81, 0xA0, 0xA7, 0xBF, 0xC0, 0xFF };
        for (leads3) |l| {
            var b1: usize = 0;
            while (b1 < 0x100) : (b1 += 1) {
                for (thirds) |th| {
                    seq[0] = l;
                    seq[1] = @intCast(b1);
                    seq[2] = th;
                    try expectSameEncodingFramed(enc, seq[0..3]);
                }
            }
        }
        const seconds = [_]u8{ 0x41, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF };
        const tails = [_]u8{ 0x41, 0x80, 0xBF };
        var l: u8 = 0xF0;
        while (l <= 0xF4) : (l += 1) {
            for (seconds) |s1| for (tails) |s2| for (tails) |s3| {
                seq = .{ l, s1, s2, s3 };
                try expectSameEncodingFramed(enc, &seq);
            };
        }
    }
}

test "mutation 2026-11-28: ill-formed UTF-8 whose continuation byte is outside the range of its lead is one error per subpart" {
    const ncr: cjk.Encoder.Options = .{ .unmappable = .html_ncr };
    for (no_fffd) |enc| {
        // E0 allows A0..BF, F0 allows 90..BF: the next lower value is an error, not a continuation
        try expectEncode(enc, "\xe0\x9f\xbf", ncr, "&#65533;&#65533;&#65533;");
        try expectEncode(enc, "\xf0\x8f\x80\x80", ncr, "&#65533;&#65533;&#65533;&#65533;");
        // a byte above BF is no continuation either: the lead is one error, the byte is read again
        try expectEncode(enc, "\xe3\xc0\x80", ncr, "&#65533;&#65533;&#65533;");
        try expectEncode(enc, "\xe3\xff\x80", ncr, "&#65533;&#65533;&#65533;");
        try expectEncode(enc, "\xc3\xc0", ncr, "&#65533;&#65533;");
        // F0 A0 is a maximal subpart (one error), then C0 and 80
        try expectEncode(enc, "\xf0\xa0\xc0\x80", ncr, "&#65533;&#65533;&#65533;");
    }
}

test "mutation 2026-11-28: encoder gives back nothing below the documented headroom; the closing escape needs 3 bytes" {
    var buf: [64]u8 = undefined;
    // U+1F600 is in no EUC-KR index: only the slow path can write its NCR (9 bytes)
    var e: cjk.Encoder = .init(.euc_kr, .{ .unmappable = .html_ncr });
    const p15 = e.encodeInto("\u{1F600}", buf[0 .. cjk.encoder_headroom - 1], false);
    try testing.expectEqual(core.EncodeStatus.output_full, p15.status);
    try testing.expectEqual(@as(usize, 0), p15.read);
    try testing.expectEqual(@as(usize, 0), p15.written);
    const p16 = e.encodeInto("\u{1F600}", buf[0..cjk.encoder_headroom], false);
    try testing.expectEqual(core.EncodeStatus.input_empty, p16.status);
    try testing.expectEqualSlices(u8, "&#128512;", buf[0..p16.written]);
    // the final call that only has to close the jis0208 state needs exactly 3 bytes (ESC ( B)
    var ei: cjk.Encoder = .init(.iso_2022_jp, .{});
    const q0 = ei.encodeInto("\u{3042}", &buf, false);
    try testing.expectEqualSlices(u8, "\x1b$B$\"", buf[0..q0.written]);
    const q = ei.encodeInto("", buf[0..3], true);
    try testing.expectEqual(core.EncodeStatus.input_empty, q.status);
    try testing.expectEqualSlices(u8, "\x1b(B", buf[0..q.written]);
}

test "mutation 2026-11-28: encoder stops at a full buffer and writes no ASCII past it" {
    var buf: [5]u8 = undefined;
    var e: cjk.Encoder = .init(.euc_kr, .{});
    const p = e.encodeInto("abcdefgh", &buf, false);
    try testing.expectEqual(core.EncodeStatus.output_full, p.status);
    try testing.expect(p.written <= buf.len);
    try testing.expectEqual(p.written, p.read); // ASCII is copied one to one
    try testing.expectEqualSlices(u8, "abcdefgh"[0..p.written], buf[0..p.written]);
}

test "mutation 2026-11-28: ISO-2022-JP encoder fatal names U+FFFD for SO/SI/ESC; other encoders name the code point" {
    var buf: [32]u8 = undefined;
    for ([_]u8{ 0x0E, 0x0F, 0x1B }) |c| {
        var e: cjk.Encoder = .init(.iso_2022_jp, .{ .unmappable = .fatal });
        const p = e.encodeInto(&.{ 'a', c }, &buf, true);
        try testing.expectEqual(core.EncodeStatus.unmappable, p.status);
        try testing.expectEqual(@as(u21, 0xFFFD), p.code_point);
        try testing.expectEqual(@as(usize, 2), p.read);
        try testing.expectEqualSlices(u8, "a", buf[0..p.written]);
    }
    var s: cjk.Encoder = .init(.shift_jis, .{ .unmappable = .fatal });
    const q = s.encodeInto("x\u{1F600}", &buf, true);
    try testing.expectEqual(core.EncodeStatus.unmappable, q.status);
    try testing.expectEqual(@as(u21, 0x1F600), q.code_point);
}

test "mutation 2026-11-28: ISO-2022-JP encoder - DEL stays in the Roman state, and in a jis0208 state it returns to ASCII" {
    try expectEncode(.iso_2022_jp, "\u{A5}\x7f", .{}, "\x1b(J\x5c\x7f\x1b(B");
    try expectEncode(.iso_2022_jp, "\u{A5}\\", .{}, "\x1b(J\x5c\x1b(B\x5c");
    try expectEncode(.iso_2022_jp, "\u{3042}\x7f", .{}, "\x1b$B$\"\x1b(B\x7f");
}

test "mutation 2026-11-28: the allocating API grows its buffer (output larger than 1.5 x input)" {
    const a = testing.allocator;
    var bad: [1000]u8 = undefined;
    @memset(&bad, 0xFF);
    var want_d: [3000]u8 = undefined;
    for (0..1000) |i| @memcpy(want_d[i * 3 ..][0..3], "\u{FFFD}");
    for ([_]Cjk{ .euc_kr, .gb18030, .shift_jis, .big5 }) |enc| {
        const got = try cjk.decodeToUtf8(a, &bad, enc);
        defer a.free(got);
        try testing.expectEqualSlices(u8, &want_d, got);
    }
    // 1000 invalid bytes are 1000 NCRs of 8 bytes each: far more than 1.5 x the input
    var want_e: [8000]u8 = undefined;
    for (0..1000) |i| @memcpy(want_e[i * 8 ..][0..8], "&#65533;");
    const ncr: cjk.Encoder.Options = .{ .unmappable = .html_ncr };
    for (no_fffd) |enc| {
        try expectEncode(enc, &bad, ncr, &want_e);
    }
    // the feeding API too
    var d: cjk.Decoder = .init(.euc_kr, .{});
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    try d.feed(a, &out, &bad);
    try d.finish(a, &out);
    try testing.expectEqualSlices(u8, &want_d, out.items);
    var e: cjk.Encoder = .init(.euc_kr, ncr);
    var eo: std.ArrayList(u8) = .empty;
    defer eo.deinit(a);
    try e.feed(a, &eo, &bad);
    try e.finish(a, &eo);
    try testing.expectEqualSlices(u8, &want_e, eo.items);
}
