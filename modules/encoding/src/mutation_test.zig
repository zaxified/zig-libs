// SPDX-License-Identifier: MIT
//! Tests added by the 2026-11-28 whole-module mutation audit (root.zig, core.zig, utf8_simd.zig,
//! sb_tables `info`/`lookupLabel`). Every test closes a gap that a mutant of those files slipped
//! through: the `Progress.replaced` flags, exact-fit and too-small output rooms, the state reset after
//! the last call, long inputs through the vector paths, encoder reuse, the growth loops of the
//! allocating entry points.
//!
//! Expected values come from the WHATWG Encoding Standard, the Unicode scalar-value definition, the
//! doc comments of the functions under test and `std.unicode` (an independent implementation), never
//! from running this module.

const std = @import("std");
const testing = std.testing;
const encoding = @import("root.zig");
const core = @import("core.zig");
const simd = @import("utf8_simd.zig");

/// UTF-8 of one scalar value.
fn cpUtf8(cp: u21, out: *[4]u8) []const u8 {
    const n = std.unicode.utf8Encode(cp, out) catch unreachable;
    return out[0..n];
}

/// A tiny page: 0x80 = U+20AC (3 bytes in UTF-8), 0x81 = U+00E9 (2 bytes), every other high byte undefined.
const page_table: [128]u16 = blk: {
    var t: [128]u16 = @splat(0xFFFF);
    t[0] = 0x20AC;
    t[1] = 0x00E9;
    break :blk t;
};
const MiniPage = encoding.Custom(page_table);

/// `s` repeated `n` times (comptime; the array `**` operator is gone in Zig 0.17).
fn rep(comptime s: []const u8, comptime n: usize) []const u8 {
    return comptime blk: {
        var b: [s.len * n]u8 = undefined;
        for (0..n) |i| @memcpy(b[i * s.len ..][0..s.len], s);
        const final = b;
        break :blk &final;
    };
}

// ── single-byte core ────────────────────────────────────────────────────

test "mutation 2026-11-28: single-byte decode: exact-fit output room, replaced flag, fatal" {
    var buf: [8]u8 = undefined;
    // é is two bytes in UTF-8; `dst` holds exactly two.
    var p = MiniPage.decodeToUtf8("\x81", buf[0..2], false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expectEqual(@as(usize, 2), p.written);
    try testing.expectEqualStrings("é", buf[0..2]);
    try testing.expect(!p.replaced);
    // € needs three bytes: two are not enough, nothing is consumed.
    p = MiniPage.decodeToUtf8("\x80", buf[0..2], false);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.read);
    try testing.expectEqual(@as(usize, 0), p.written);
    // An undefined byte is U+FFFD and says so.
    p = MiniPage.decodeToUtf8("a\x82", &buf, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 4), p.written);
    try testing.expectEqualStrings("a\u{FFFD}", buf[0..4]);
    try testing.expect(p.replaced);
    // Fatal: stops at it, what came before was written.
    p = MiniPage.decodeToUtf8("a\x82", &buf, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expectEqual(@as(usize, 1), p.written);
}

test "mutation 2026-11-28: single-byte encode: the replaced flag in every unmappable mode" {
    var buf: [32]u8 = undefined;
    var p = MiniPage.encodeInto("é", &buf, true, .question_mark);
    try testing.expectEqual(@as(usize, 1), p.written);
    try testing.expectEqual(@as(u8, 0x81), buf[0]);
    try testing.expect(!p.replaced);
    // U+3042 is not in the page; its decimal is 12354.
    p = MiniPage.encodeInto("あ", &buf, true, .question_mark);
    try testing.expectEqualStrings("?", buf[0..p.written]);
    try testing.expect(p.replaced);
    p = MiniPage.encodeInto("あ", &buf, true, .ignore);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(p.replaced);
    p = MiniPage.encodeInto("あ", &buf, true, .html_ncr);
    try testing.expectEqualStrings("&#12354;", buf[0..p.written]);
    try testing.expect(p.replaced);
    p = MiniPage.encodeInto("あ", &buf, true, .fatal);
    try testing.expectEqual(encoding.EncodeStatus.unmappable, p.status);
    try testing.expectEqual(@as(u21, 0x3042), p.code_point);
    try testing.expectEqual(@as(usize, 0), p.read);
    try testing.expectEqual(@as(usize, 0), p.written);
}

// ── UTF-8 decoder (core.decodeUtf8) ─────────────────────────────────────

test "mutation 2026-11-28: Utf8State.pending follows an unfinished sequence" {
    var st: core.Utf8State = .{};
    try testing.expect(!st.pending());
    var buf: [16]u8 = undefined;
    var p = core.decodeUtf8(&st, "\xE2\x82", &buf, false, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 2), p.read);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(!p.replaced);
    try testing.expect(st.pending());
    p = core.decodeUtf8(&st, "\xAC", &buf, false, false);
    try testing.expectEqual(@as(usize, 3), p.written);
    try testing.expectEqualStrings("€", buf[0..3]);
    try testing.expect(!p.replaced); // a well-formed sequence that was merely split is no replacement
    try testing.expect(!st.pending());
}

test "mutation 2026-11-28: decodeUtf8: replaced is set for ill-formed input only" {
    var buf: [16]u8 = undefined;
    var st: core.Utf8State = .{};
    // An invalid lead byte.
    var p = core.decodeUtf8(&st, "\xFF", &buf, true, false);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
    // A lone continuation byte.
    st = .{};
    p = core.decodeUtf8(&st, "\x80", &buf, true, false);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
    // A cut sequence followed by a non-continuation: one U+FFFD, then the byte again.
    st = .{};
    p = core.decodeUtf8(&st, "\xE2\x41", &buf, true, false);
    try testing.expectEqualStrings("\u{FFFD}A", buf[0..p.written]);
    try testing.expect(p.replaced);
    // A well-formed 3-byte sequence through the state machine (cut by the end of the first chunk).
    st = .{};
    p = core.decodeUtf8(&st, "\xE2\x82", &buf, false, false);
    try testing.expect(!p.replaced);
    p = core.decodeUtf8(&st, "\xAC\xE2\x82\xAC", &buf, true, false);
    try testing.expectEqualStrings("€€", buf[0..p.written]);
    try testing.expect(!p.replaced);
    // Fatal mode.
    st = .{};
    p = core.decodeUtf8(&st, "a\xE2\x41", &buf, true, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
    try testing.expectEqual(@as(usize, 1), p.written);
}

test "mutation 2026-11-28: decodeUtf8: documented output room (6 bytes before a non-ASCII step) is enough, 5 is not" {
    var buf: [16]u8 = undefined;
    var st: core.Utf8State = .{};
    // A well-formed sequence copied whole.
    var p = core.decodeUtf8(&st, "\xC3\xA9", buf[0..6], true, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 2), p.written);
    st = .{};
    p = core.decodeUtf8(&st, "\xC3\xA9", buf[0..5], true, false);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.read);
    // An ill-formed byte through the state machine.
    st = .{};
    p = core.decodeUtf8(&st, "\xFF", buf[0..6], true, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 3), p.written);
    // An ASCII byte after a whole sequence needs one byte, not the six of the state machine.
    st = .{};
    p = core.decodeUtf8(&st, "\xC3\xA9a", buf[0..7], true, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 3), p.read);
    try testing.expectEqual(@as(usize, 3), p.written);
    try testing.expectEqualStrings("éa", buf[0..3]);
}

test "mutation 2026-11-28: decodeUtf8: the flush of a pending sequence needs 3 bytes, then the state is clear" {
    var buf: [16]u8 = undefined;
    var st: core.Utf8State = .{};
    _ = core.decodeUtf8(&st, "\xE2\x82", &buf, false, false);
    var p = core.decodeUtf8(&st, "", buf[0..2], true, false);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(!p.replaced);
    try testing.expect(st.pending()); // nothing was lost
    p = core.decodeUtf8(&st, "", buf[0..3], true, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 3), p.written);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..3]);
    try testing.expect(p.replaced);
    // The stream ended: a second end-of-stream call has nothing to flush.
    p = core.decodeUtf8(&st, "", &buf, true, false);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(!p.replaced);
    try testing.expect(!st.pending());
    // Fatal: the cut sequence at the end is an error.
    st = .{};
    _ = core.decodeUtf8(&st, "\xE2\x82", &buf, false, true);
    p = core.decodeUtf8(&st, "", &buf, true, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
}

test "mutation 2026-11-28: decodeUtf8: a pending sequence is ended by the first ASCII byte of a long chunk" {
    var big: [128]u8 = undefined;
    var st: core.Utf8State = .{};
    _ = core.decodeUtf8(&st, "\xE2", &big, false, false);
    const asc: [40]u8 = @splat('a');
    const p = core.decodeUtf8(&st, &asc, &big, true, false);
    try testing.expectEqual(@as(usize, 43), p.written);
    try testing.expectEqualStrings("\u{FFFD}", big[0..3]);
    try testing.expectEqualSlices(u8, &asc, big[3..43]);
    try testing.expect(p.replaced);
}

// ── UTF-16 decoder ──────────────────────────────────────────────────────

test "mutation 2026-11-28: decodeUtf16: every BMP scalar, alone and four at a time" {
    var cp: u32 = 0;
    while (cp <= 0xFFFF) : (cp += 1) {
        if (cp >= 0xD800 and cp <= 0xDFFF) continue;
        var wb: [4]u8 = undefined;
        const want = cpUtf8(@intCast(cp), &wb);
        const lo: u8 = @truncate(cp);
        const hi: u8 = @truncate(cp >> 8);
        inline for ([_]core.Endian{ .le, .be }) |e| {
            const unit: [2]u8 = if (e == .le) .{ lo, hi } else .{ hi, lo };
            var out: [32]u8 = undefined;
            var st: core.Utf16State = .{};
            const p = core.decodeUtf16(e, &st, &unit, &out, true, false);
            try testing.expectEqual(@as(usize, 2), p.read);
            try testing.expectEqualSlices(u8, want, out[0..p.written]);
            try testing.expect(!p.replaced);
            // The four-unit fast path.
            const quad = unit ++ unit ++ unit ++ unit;
            st = .{};
            const q = core.decodeUtf16(e, &st, &quad, &out, true, false);
            try testing.expectEqual(@as(usize, 8), q.read);
            try testing.expectEqual(want.len * 4, q.written);
            for (0..4) |k| try testing.expectEqualSlices(u8, want, out[k * want.len ..][0..want.len]);
        }
    }
}

test "mutation 2026-11-28: decodeUtf16: a unit split across calls, rooms, replaced, odd byte read count" {
    var buf: [16]u8 = undefined;
    var st: core.Utf16State = .{};
    // One byte: carried into the state, and counted as read.
    var p = core.decodeUtf16(.le, &st, "\x41", &buf, false, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expectEqual(@as(usize, 0), p.written);
    // The second byte needs the documented 7 bytes of room: 6 is not enough.
    p = core.decodeUtf16(.le, &st, "\x00", buf[0..6], false, false);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.read);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = core.decodeUtf16(.le, &st, "\x00", buf[0..7], false, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expectEqualStrings("A", buf[0..p.written]);
    try testing.expect(!p.replaced);

    // A unit whose first byte came in the earlier call and that is a lone trail surrogate (U+DC00).
    st = .{};
    _ = core.decodeUtf16(.le, &st, "\x00", &buf, false, false);
    p = core.decodeUtf16(.le, &st, "\xDC", &buf, false, false);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
    st = .{};
    _ = core.decodeUtf16(.le, &st, "\x00", &buf, false, true);
    p = core.decodeUtf16(.le, &st, "\xDC", &buf, false, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);

    // A lone trail surrogate in the middle of a call.
    st = .{};
    p = core.decodeUtf16(.le, &st, "\x00\xDC", &buf, true, false);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
}

test "mutation 2026-11-28: decodeUtf16: the flush of a lead surrogate needs 3 bytes, then the state is clear" {
    var buf: [16]u8 = undefined;
    var st: core.Utf16State = .{};
    var p = core.decodeUtf16(.le, &st, "\x00\xD8", &buf, false, false); // U+D800 lead
    try testing.expectEqual(@as(usize, 2), p.read);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = core.decodeUtf16(.le, &st, "", buf[0..2], true, false);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(st.pending());
    p = core.decodeUtf16(.le, &st, "", buf[0..3], true, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
    p = core.decodeUtf16(.le, &st, "", &buf, true, false);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(!p.replaced);
    try testing.expect(!st.pending());
    // Fatal.
    st = .{};
    _ = core.decodeUtf16(.le, &st, "\x00\xD8", &buf, false, true);
    p = core.decodeUtf16(.le, &st, "", &buf, true, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
}

test "mutation 2026-11-28: decodeUtf16: surrogate pairs are no replacement, an unpaired lead is" {
    var buf: [16]u8 = undefined;
    var st: core.Utf16State = .{};
    // U+1F600 = D83D DE00.
    var p = core.decodeUtf16(.le, &st, "\x3D\xD8\x00\xDE", &buf, true, false);
    try testing.expectEqualStrings("\u{1F600}", buf[0..p.written]);
    try testing.expect(!p.replaced);
    // The pair split across two calls.
    st = .{};
    _ = core.decodeUtf16(.be, &st, "\xD8\x3D", &buf, false, false);
    p = core.decodeUtf16(.be, &st, "\xDE\x00", &buf, true, false);
    try testing.expectEqualStrings("\u{1F600}", buf[0..p.written]);
    try testing.expect(!p.replaced);
    // A lead followed by a non-trail unit: one U+FFFD, the unit is read again.
    st = .{};
    p = core.decodeUtf16(.le, &st, "\x3D\xD8\x41\x00", &buf, true, false);
    try testing.expectEqualStrings("\u{FFFD}A", buf[0..p.written]);
    try testing.expect(p.replaced);
    st = .{};
    p = core.decodeUtf16(.le, &st, "\x3D\xD8\x41\x00", &buf, true, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
    // A reversed pair (trail, then lead) is two errors: the lone trail, and the lead left at the end.
    st = .{};
    p = core.decodeUtf16(.le, &st, "\x00\xDE\x3D\xD8", &buf, true, false);
    try testing.expectEqualStrings("\u{FFFD}\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
    st = .{};
    p = core.decodeUtf16(.le, &st, "\x00\xDE\x3D\xD8", &buf, true, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
}

// ── UTF-32 decoder ──────────────────────────────────────────────────────

test "mutation 2026-11-28: decodeUtf32: scalar value boundaries, replaced, fatal" {
    const units = [_]u32{ 0, 0x41, 0xD7FF, 0xD800, 0xDBFF, 0xDC00, 0xDFFF, 0xE000, 0x10FFFF, 0x110000, 0xFFFFFFFF };
    inline for ([_]core.Endian{ .le, .be }) |e| {
        for (units) |u| {
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, u, if (e == .le) .little else .big);
            const scalar = u <= 0x10FFFF and !(u >= 0xD800 and u <= 0xDFFF);
            var wb: [4]u8 = undefined;
            const want = if (scalar) cpUtf8(@intCast(u), &wb) else "\u{FFFD}";
            var out: [8]u8 = undefined;
            var st: core.Utf32State = .{};
            const p = core.decodeUtf32(e, &st, &bytes, &out, true, false);
            try testing.expectEqual(encoding.Status.input_empty, p.status);
            try testing.expectEqualSlices(u8, want, out[0..p.written]);
            try testing.expectEqual(!scalar, p.replaced);
            st = .{};
            const f = core.decodeUtf32(e, &st, &bytes, &out, true, true);
            try testing.expectEqual(if (scalar) encoding.Status.input_empty else encoding.Status.malformed, f.status);
        }
    }
}

test "mutation 2026-11-28: decodeUtf32: a unit split across calls, rooms, flush, state reset" {
    var buf: [16]u8 = undefined;
    // A bad unit completed from the carried bytes: replaced / fatal (D800 and 0x110000, little endian).
    const bad = [_][4]u8{ .{ 0x00, 0xD8, 0x00, 0x00 }, .{ 0x00, 0x00, 0x11, 0x00 } };
    for (bad) |b| {
        var st: core.Utf32State = .{};
        var p = core.decodeUtf32(.le, &st, b[0..2], &buf, false, false);
        try testing.expectEqual(@as(usize, 2), p.read);
        p = core.decodeUtf32(.le, &st, b[2..4], &buf, false, false);
        try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
        try testing.expect(p.replaced);
        st = .{};
        _ = core.decodeUtf32(.le, &st, b[0..2], &buf, false, true);
        p = core.decodeUtf32(.le, &st, b[2..4], &buf, false, true);
        try testing.expectEqual(encoding.Status.malformed, p.status);
    }
    // The completing call needs 4 bytes of room; 3 are not enough and the bytes are not lost.
    var st: core.Utf32State = .{};
    _ = core.decodeUtf32(.le, &st, "\x41\x00\x00", &buf, false, false);
    var p = core.decodeUtf32(.le, &st, "\x00", buf[0..3], false, false);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = core.decodeUtf32(.le, &st, "", buf[0..4], false, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqualStrings("A", buf[0..p.written]);
    // The flush of a cut unit at the end of the stream needs 3 bytes; afterwards the state is clear.
    st = .{};
    _ = core.decodeUtf32(.le, &st, "\x41\x00", &buf, false, false);
    p = core.decodeUtf32(.le, &st, "", buf[0..2], true, false);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = core.decodeUtf32(.le, &st, "", buf[0..3], true, false);
    try testing.expectEqualStrings("\u{FFFD}", buf[0..p.written]);
    try testing.expect(p.replaced);
    p = core.decodeUtf32(.le, &st, "", &buf, true, false);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(!p.replaced);
    try testing.expect(!st.pending());
    // Fatal flush.
    st = .{};
    _ = core.decodeUtf32(.le, &st, "\x41\x00", &buf, false, true);
    p = core.decodeUtf32(.le, &st, "", &buf, true, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
}

// ── UTF-8 to UTF-16 / UTF-32 ────────────────────────────────────────────

test "mutation 2026-11-28: utf8ToUtf16: replaced, flush room, state reset, pending sequence before a long ASCII run" {
    var buf: [128]u8 = undefined;
    var st: core.Utf8State = .{};
    var p = core.utf8ToUtf16(.le, &st, "\xFF", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0xFD, 0xFF }, buf[0..p.written]);
    try testing.expect(p.replaced);
    st = .{};
    p = core.utf8ToUtf16(.le, &st, "\xC3\xA9", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0xE9, 0x00 }, buf[0..p.written]);
    try testing.expect(!p.replaced);
    // The flush of a cut sequence: U+FFFD is two bytes.
    st = .{};
    _ = core.utf8ToUtf16(.be, &st, "\xE2", &buf, false);
    p = core.utf8ToUtf16(.be, &st, "", buf[0..1], true);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = core.utf8ToUtf16(.be, &st, "", buf[0..2], true);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqualSlices(u8, &.{ 0xFF, 0xFD }, buf[0..p.written]);
    try testing.expect(p.replaced);
    p = core.utf8ToUtf16(.be, &st, "", &buf, true);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(!p.replaced);
    // A cut sequence, then a long ASCII run in the next call: the sequence ends first.
    st = .{};
    _ = core.utf8ToUtf16(.le, &st, "\xE2", &buf, false);
    const asc: [40]u8 = @splat('a');
    p = core.utf8ToUtf16(.le, &st, &asc, &buf, true);
    try testing.expectEqual(@as(usize, 82), p.written);
    try testing.expectEqualSlices(u8, &.{ 0xFD, 0xFF }, buf[0..2]);
    for (0..40) |k| {
        try testing.expectEqual(@as(u8, 'a'), buf[2 + 2 * k]);
        try testing.expectEqual(@as(u8, 0), buf[3 + 2 * k]);
    }
}

test "mutation 2026-11-28: utf8ToUtf32: lone continuation, replaced, flush room, state reset" {
    var buf: [32]u8 = undefined;
    var st: core.Utf8State = .{};
    var p = core.utf8ToUtf32(.le, &st, "\x80", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0xFD, 0xFF, 0x00, 0x00 }, buf[0..p.written]);
    try testing.expect(p.replaced);
    st = .{};
    p = core.utf8ToUtf32(.le, &st, "\xFF", &buf, true);
    try testing.expect(p.replaced);
    st = .{};
    p = core.utf8ToUtf32(.le, &st, "\xC3\xA9", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0xE9, 0x00, 0x00, 0x00 }, buf[0..p.written]);
    try testing.expect(!p.replaced);
    // The flush of a cut sequence: U+FFFD is four bytes.
    st = .{};
    _ = core.utf8ToUtf32(.le, &st, "\xF0\x9F", &buf, false);
    p = core.utf8ToUtf32(.le, &st, "", buf[0..3], true);
    try testing.expectEqual(encoding.Status.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = core.utf8ToUtf32(.le, &st, "", buf[0..4], true);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 4), p.written);
    try testing.expectEqualSlices(u8, &.{ 0xFD, 0xFF, 0x00, 0x00 }, buf[0..4]);
    try testing.expect(p.replaced);
    p = core.utf8ToUtf32(.le, &st, "", &buf, true);
    try testing.expectEqual(@as(usize, 0), p.written);
    try testing.expect(!p.replaced);
}

/// Pieces of every UTF-8 length, with every lead byte that the vector converters branch on:
/// E0 (U+0800..), F1, F2, F3 and F4 leads, and the extremes.
const pieces = [_]u21{ 0x41, 0x7F, 0x80, 0x7FF, 0x800, 0x900, 0xE01, 0xFFF, 0x1000, 0xD7FF, 0xE000, 0xFFFD, 0xFFFF, 0x10000, 0x40000, 0x80000, 0xC0000, 0x10FFFF };

fn buildLongText(a: std.mem.Allocator, pad: usize) !std.ArrayList(u8) {
    var t: std.ArrayList(u8) = .empty;
    errdefer t.deinit(a);
    for (0..pad) |_| try t.append(a, 'x');
    for (0..6) |_| for (pieces) |cp| {
        var b: [4]u8 = undefined;
        try t.appendSlice(a, cpUtf8(cp, &b));
    };
    return t;
}

test "mutation 2026-11-28: long text through the vector UTF-8 to UTF-16/32 paths and back" {
    const a = testing.allocator;
    for (0..40) |pad| {
        var t = try buildLongText(a, pad);
        defer t.deinit(a);
        const units = try std.unicode.utf8ToUtf16LeAlloc(a, t.items);
        defer a.free(units);
        const le = std.mem.sliceAsBytes(units);
        const got_le = try encoding.encodeUtf16(a, t.items, .le, false);
        defer a.free(got_le);
        try testing.expectEqualSlices(u8, le, got_le);
        const got_be = try encoding.encodeUtf16(a, t.items, .be, false);
        defer a.free(got_be);
        for (0..units.len) |k| {
            try testing.expectEqual(le[2 * k], got_be[2 * k + 1]);
            try testing.expectEqual(le[2 * k + 1], got_be[2 * k]);
        }
        const back16 = try encoding.decodeUtf16(a, got_be, .be);
        defer a.free(back16);
        try testing.expectEqualSlices(u8, t.items, back16);
        // UTF-32 from the scalar values.
        var want32: std.ArrayList(u8) = .empty;
        defer want32.deinit(a);
        var it = std.unicode.Utf8View.initUnchecked(t.items).iterator();
        while (it.nextCodepoint()) |cp| {
            var w: [4]u8 = undefined;
            std.mem.writeInt(u32, &w, cp, .big);
            try want32.appendSlice(a, &w);
        }
        const got32 = try encoding.encodeUtf32(a, t.items, .be, false);
        defer a.free(got32);
        try testing.expectEqualSlices(u8, want32.items, got32);
        const back32 = try encoding.decodeUtf32(a, got32, .be);
        defer a.free(back32);
        try testing.expectEqualSlices(u8, t.items, back32);
    }
}

// ── validUtf8 and the vector validator ──────────────────────────────────

test "mutation 2026-11-28: validUtf8 agrees with std on short multi-byte strings" {
    const cases = [_][]const u8{ "", "a", "é", "€", "\u{1F600}", "a€b", "\xC3", "\xE2\x82", "\xC0\x80", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\x80", "ab\xFF", "\xC3\xA9\xC3\xA9" };
    for (cases) |c| try testing.expectEqual(std.unicode.utf8ValidateSlice(c), core.validUtf8(c));
}

/// The index of the first byte that cannot be part of well-formed UTF-8 (std's rules).
fn firstInvalid(s: []const u8) usize {
    var i: usize = 0;
    while (i < s.len) {
        const n = std.unicode.utf8ByteSequenceLength(s[i]) catch return i;
        if (i + n > s.len) return i;
        _ = std.unicode.utf8Decode(s[i..][0..n]) catch return i;
        i += n;
    }
    return i;
}

fn randCp(r: std.Random, len: usize) u21 {
    switch (len) {
        1 => return r.intRangeAtMost(u21, 0x20, 0x7E),
        2 => return r.intRangeAtMost(u21, 0x80, 0x7FF),
        3 => while (true) {
            const c = r.intRangeAtMost(u21, 0x800, 0xFFFF);
            if (c < 0xD800 or c > 0xDFFF) return c;
        },
        else => return r.intRangeAtMost(u21, 0x10000, 0x10FFFF),
    }
}

/// Fill `out` with well-formed UTF-8 of random scalars; the last character has `tail_len` bytes.
fn fillValid(r: std.Random, out: []u8, tail_len: usize) void {
    const body = out.len - tail_len;
    var i: usize = 0;
    while (i < body) {
        const want = r.intRangeAtMost(usize, 1, 4);
        const l = if (i + want <= body) want else 1;
        i += std.unicode.utf8Encode(randCp(r, l), out[i..]) catch unreachable;
    }
    _ = std.unicode.utf8Encode(randCp(r, tail_len), out[body..]) catch unreachable;
}

test "mutation 2026-11-28: validPrefix accepts a well-formed input of a multiple of 32 bytes whole" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    var buf: [768]u8 = undefined;
    var dst: [768]u8 = undefined;
    for ([_]usize{ 32, 64, 96, 128, 160, 224, 256, 384, 512, 640, 768 }) |n| {
        for (1..5) |tail| {
            for (0..8) |_| {
                fillValid(r, buf[0..n], tail);
                try testing.expect(std.unicode.utf8ValidateSlice(buf[0..n]));
                try testing.expectEqual(n, simd.validPrefix(buf[0..n]));
                @memset(&dst, 0);
                try testing.expectEqual(n, simd.copyValidPrefix(buf[0..n], dst[0..n]));
                try testing.expectEqualSlices(u8, buf[0..n], dst[0..n]);
            }
        }
    }
    // All ASCII, one to four blocks, and an ASCII run after a non-ASCII block.
    const asc: [128]u8 = @splat('a');
    for ([_]usize{ 32, 64, 96, 128 }) |n| try testing.expectEqual(n, simd.validPrefix(asc[0..n]));
    var mixed: [96]u8 = undefined;
    fillValid(r, mixed[0..32], 2);
    @memset(mixed[32..], 'a');
    try testing.expectEqual(@as(usize, 96), simd.validPrefix(&mixed));
    // A two-byte character whose last byte is the last byte of a block, then an ASCII block.
    var edge: [64]u8 = undefined;
    @memset(edge[0..30], 'x');
    edge[30] = 0xC3;
    edge[31] = 0xBF;
    @memset(edge[32..], 'a');
    try testing.expectEqual(@as(usize, 64), simd.validPrefix(&edge));
    // A three-byte character split across the boundary of two groups of four blocks.
    var straddle: [256]u8 = undefined;
    @memset(straddle[0..126], 'a');
    straddle[126] = 0xE2;
    straddle[127] = 0x82;
    straddle[128] = 0xAC;
    @memset(straddle[129..], 'b');
    try testing.expectEqual(@as(usize, 256), simd.validPrefix(&straddle));
}

test "mutation 2026-11-28: validPrefix never goes past the first ill-formed byte (planted errors, handmade cases)" {
    var buf: [640]u8 = undefined;
    var dst: [640]u8 = undefined;
    // A group of four blocks of continuation bytes only has no byte with bit 6 set.
    const cont: [128]u8 = @splat(0x80);
    try testing.expectEqual(@as(usize, 0), simd.validPrefix(&cont));
    const cont2: [128]u8 = @splat(0xBF);
    try testing.expectEqual(@as(usize, 0), simd.validPrefix(&cont2));
    // A sequence cut at the end of a group, then a group of ASCII.
    @memset(buf[0..126], 'a');
    buf[126] = 0xE2;
    buf[127] = 0x82;
    @memset(buf[128..256], 'b');
    try testing.expect(simd.validPrefix(buf[0..256]) <= 126);
    // The same, in the block loop.
    @memset(buf[0..62], 'a');
    buf[62] = 0xE2;
    buf[63] = 0x82;
    @memset(buf[64..96], 'b');
    try testing.expect(simd.validPrefix(buf[0..96]) <= 62);

    // A stray continuation byte at the start of the second group of four blocks, the block before it
    // ending in a lead byte: the first byte of the group must be judged against the real previous block.
    var g: [256]u8 = undefined;
    @memset(&g, 'a');
    g[128] = 0x80;
    g[159] = 0xE2;
    g[160] = 0x80;
    g[161] = 0x80;
    try testing.expect(simd.validPrefix(&g) <= 128);
    // The same with two stray bytes at the group start (mutant 10427: the group's first block judged
    // against itself instead of the previous block, whose lane-1 check alone caught the one-byte case).
    g[129] = 0x80;
    try testing.expect(simd.validPrefix(&g) <= 128);

    var prng = std.Random.DefaultPrng.init(0xbad);
    const r = prng.random();
    const bad = [_][]const u8{ "\x80", "\xBF", "\xC0\x80", "\xC1\xBF", "\xE0\x80\x80", "\xE0\x9F\xBF", "\xED\xA0\x80", "\xED\xBF\xBF", "\xF0\x80\x80\x80", "\xF0\x8F\xBF\xBF", "\xF4\x90\x80\x80", "\xF5\x80\x80\x80", "\xFF", "\xE2\x82", "\xF0\x9F\x92", "\xC2" };
    const sizes = [_]usize{ 32, 64, 100, 128, 160, 200, 256, 300, 384, 512, 640 };
    for (0..600) |_| {
        const n = sizes[r.uintLessThan(usize, sizes.len)];
        fillValid(r, buf[0..n], r.intRangeAtMost(usize, 1, 4));
        const b = bad[r.uintLessThan(usize, bad.len)];
        const pos = r.uintLessThan(usize, n - b.len + 1);
        @memcpy(buf[pos..][0..b.len], b);
        const first = firstInvalid(buf[0..n]);
        const got = simd.validPrefix(buf[0..n]);
        try testing.expect(got <= first);
        @memset(&dst, 0);
        try testing.expectEqual(got, simd.copyValidPrefix(buf[0..n], dst[0..n]));
        try testing.expectEqualSlices(u8, buf[0..got], dst[0..got]);
    }
}

// ── Encoding / label helpers ────────────────────────────────────────────

test "mutation 2026-11-28: Encoding predicates" {
    try testing.expect(!encoding.Encoding.utf8.isSingleByte());
    try testing.expect(encoding.Encoding.windows_1252.isSingleByte());
    try testing.expect(encoding.Encoding.cp437.isSingleByte());
    try testing.expect(encoding.Encoding.utf8.isAsciiCompatible());
    try testing.expect(encoding.Encoding.iso_8859_2.isAsciiCompatible());
    try testing.expect(encoding.Encoding.utf8.canEncodeEverything());
    try testing.expect(!encoding.Encoding.windows_1250.canEncodeEverything());
}

test "mutation 2026-11-28: a label longer than the lookup buffer is unknown, not a crash" {
    const long: [100]u8 = @splat('x');
    try testing.expectEqual(@as(?encoding.Encoding, null), encoding.Encoding.parse(&long));
    try testing.expect(encoding.lookupLabel(&long) == null);
    try testing.expect(encoding.lookupLabel(rep(" ", 70)) == null);
}

test "mutation 2026-11-28: decode: a UTF-16BE BOM selects big endian" {
    const a = testing.allocator;
    const d = try encoding.decode(a, "\xfe\xff\x00A", .utf8);
    defer a.free(d.text);
    try testing.expectEqualStrings("A", d.text);
    try testing.expectEqual(@as(?encoding.Bom, .utf16be), d.bom);
    const d2 = try encoding.decode(a, "\xff\xfeA\x00", .utf8);
    defer a.free(d2.text);
    try testing.expectEqualStrings("A", d2.text);
    try testing.expectEqual(@as(?encoding.Bom, .utf16le), d2.bom);
}

// ── Decoder / Encoder objects ───────────────────────────────────────────

test "mutation 2026-11-28: Decoder: maxUtf8Len holds three bytes per input byte" {
    const a = testing.allocator;
    var d: encoding.Decoder = .init(.{ .encoding = .windows_1252 }, .{});
    try testing.expect(d.maxUtf8Len(100) >= 300);
    const src: [100]u8 = @splat(0x80); // € in windows-1252: three bytes each
    const dst = try a.alloc(u8, d.maxUtf8Len(src.len));
    defer a.free(dst);
    const p = d.decodeInto(&src, dst, true);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 100), p.read);
    try testing.expectEqual(@as(usize, 300), p.written);
}

test "mutation 2026-11-28: Decoder: a fatal decoder is still fatal after the stream ended" {
    var d: encoding.Decoder = .init(.{ .encoding = .windows_1253 }, .{ .fatal = true });
    var buf: [16]u8 = undefined;
    var p = d.decodeInto("A", &buf, true);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    try testing.expectEqual(@as(usize, 1), p.written);
    // 0xAA is undefined in windows-1253 (WHATWG index).
    p = d.decodeInto("\xAA", &buf, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
    // The UTF-8 decoder too.
    var u: encoding.Decoder = .init(.{ .encoding = .utf8 }, .{ .fatal = true });
    p = u.decodeInto("\xE2\x82", &buf, false);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    p = u.decodeInto("\xAC", &buf, true);
    try testing.expectEqual(encoding.Status.input_empty, p.status);
    p = u.decodeInto("\xFF", &buf, true);
    try testing.expectEqual(encoding.Status.malformed, p.status);
}

test "mutation 2026-11-28: allocating decode and encode grow when the text is denser than the first guess" {
    const a = testing.allocator;
    // 0x80 is a euro sign (three bytes) in windows-1252: 200 of them are 600 bytes, the first guess is 266.
    const dense: [200]u8 = @splat(0x80);
    const got = try encoding.decodeToUtf8(a, &dense, .windows_1252);
    defer a.free(got);
    try testing.expectEqual(@as(usize, 600), got.len);
    for (0..200) |k| try testing.expectEqualStrings("€", got[3 * k ..][0..3]);
    // U+20AC is not in ISO-8859-1: `&#8364;` (seven bytes) for each of 200 euro signs, from 600 input bytes.
    const euros = rep("€", 200);
    const ncr = try encoding.encodeFromUtf8Opts(a, euros, .iso_8859_1, .{ .unmappable = .html_ncr });
    defer a.free(ncr);
    try testing.expectEqualStrings(rep("&#8364;", 200), ncr);
    // The same through a custom page.
    const cd = try encoding.decodeCustom(a, rep("\x80", 300), MiniPage);
    defer a.free(cd);
    try testing.expectEqualStrings(rep("€", 300), cd);
    const cn = try encoding.encodeCustom(a, rep("あ", 50), MiniPage, .html_ncr);
    defer a.free(cn);
    try testing.expectEqualStrings(rep("&#12354;", 50), cn);
    // A sequence cut by the end of the text passes through (the lead byte, then the stray continuation).
    const cut = try encoding.encodeCustom(a, "abc\xE2\x82", MiniPage, .question_mark);
    defer a.free(cut);
    try testing.expectEqualStrings("abc\xE2\x82", cut);
}

test "mutation 2026-11-28: Encoder.feed in fatal mode reports the unmappable character" {
    const a = testing.allocator;
    var e: encoding.Encoder = .init(.{ .encoding = .iso_8859_1 }, .{ .unmappable = .fatal });
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    try testing.expectError(error.Unmappable, e.feed(a, &out, "A€"));
    try testing.expectError(error.Unmappable, encoding.encodeFromUtf8Opts(a, "€", .iso_8859_1, .{ .unmappable = .fatal }));
}

test "mutation 2026-11-28: Encoder: the BOM needs its room, is written once per stream and again for a reused encoder" {
    var buf: [32]u8 = undefined;
    // UTF-16LE: two bytes of BOM.
    var e: encoding.Encoder = .init(.{ .utf16 = .le }, .{ .bom = true });
    var p = e.encodeInto("A", buf[0..1], false);
    try testing.expectEqual(encoding.EncodeStatus.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = e.encodeInto("A", buf[0..2], false);
    try testing.expectEqual(@as(usize, 2), p.written);
    try testing.expectEqualSlices(u8, &.{ 0xFF, 0xFE }, buf[0..2]);
    p = e.encodeInto("A", &buf, true); // the BOM is not written twice
    try testing.expectEqual(encoding.EncodeStatus.input_empty, p.status);
    try testing.expectEqualSlices(u8, &.{ 'A', 0 }, buf[0..p.written]);
    // The encoder was reset by the last call: a second stream starts with a BOM again.
    p = e.encodeInto("b", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0xFF, 0xFE, 'b', 0 }, buf[0..p.written]);
    // UTF-16BE.
    var eb: encoding.Encoder = .init(.{ .utf16 = .be }, .{ .bom = true });
    p = eb.encodeInto("b", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0xFE, 0xFF, 0, 'b' }, buf[0..p.written]);
    // UTF-32: four bytes.
    var e32: encoding.Encoder = .init(.{ .utf32 = .le }, .{ .bom = true });
    p = e32.encodeInto("A", buf[0..3], false);
    try testing.expectEqual(encoding.EncodeStatus.output_full, p.status);
    try testing.expectEqual(@as(usize, 0), p.written);
    p = e32.encodeInto("A", buf[0..4], false);
    try testing.expectEqual(@as(usize, 4), p.written);
    try testing.expectEqualSlices(u8, &.{ 0xFF, 0xFE, 0, 0 }, buf[0..4]);
    var e32b: encoding.Encoder = .init(.{ .utf32 = .be }, .{ .bom = true });
    p = e32b.encodeInto("", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0xFE, 0xFF }, buf[0..p.written]);
    p = e32b.encodeInto("", &buf, true);
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0xFE, 0xFF }, buf[0..p.written]);
    // `bom` applies to UTF-16/32 targets only.
    var es: encoding.Encoder = .init(.{ .encoding = .windows_1250 }, .{ .bom = true });
    p = es.encodeInto("a", &buf, true);
    try testing.expectEqualSlices(u8, "a", buf[0..p.written]);
}

test "mutation 2026-11-28: Encoder: a sequence completed from the carried bytes reports its replacement" {
    var buf: [16]u8 = undefined;
    var e: encoding.Encoder = .init(.{ .encoding = .iso_8859_1 }, .{});
    var p = e.encodeInto("\xE2\x82", &buf, false);
    try testing.expectEqual(encoding.EncodeStatus.input_empty, p.status);
    try testing.expectEqual(@as(usize, 2), p.read);
    try testing.expectEqual(@as(usize, 0), p.written);
    // U+20AC is not in ISO-8859-1: '?', and it was a replacement.
    p = e.encodeInto("\xAC", &buf, true);
    try testing.expectEqual(@as(usize, 1), p.read);
    try testing.expectEqualStrings("?", buf[0..p.written]);
    try testing.expect(p.replaced);
    // The flag survives the rest of the call.
    _ = e.encodeInto("\xE2\x82", &buf, false);
    p = e.encodeInto("\xACabc", &buf, true);
    try testing.expectEqualStrings("?abc", buf[0..p.written]);
    try testing.expect(p.replaced);
    // And nothing was replaced when nothing needed it.
    _ = e.encodeInto("\xC3", &buf, false);
    p = e.encodeInto("\xA9", &buf, true);
    try testing.expectEqualSlices(u8, &.{0xE9}, buf[0..p.written]);
    try testing.expect(!p.replaced);
}

test "mutation 2026-11-28: maxEncodedLen holds the whole input in one call, in every target" {
    const a = testing.allocator;
    var text: [128]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(0x1234);
    const r = prng.random();
    const targets = [_]encoding.Encoder.Kind{ .{ .encoding = .utf8 }, .{ .encoding = .windows_1250 }, .{ .encoding = .iso_8859_1 }, .{ .utf16 = .le }, .{ .utf16 = .be }, .{ .utf32 = .le }, .{ .utf32 = .be } };
    for (targets) |kind| {
        for ([_]bool{ false, true }) |ncr| {
            for ([_]bool{ false, true }) |bom| {
                if (bom and kind == .encoding) continue;
                for (0..40) |_| {
                    const n = r.uintLessThan(usize, text.len + 1);
                    fillValid(r, text[0..@max(n, 4)], r.intRangeAtMost(usize, 1, 4));
                    const src = text[0..n];
                    var e: encoding.Encoder = .init(kind, .{ .unmappable = if (ncr) .html_ncr else .question_mark, .bom = bom });
                    const dst = try a.alloc(u8, e.maxEncodedLen(src.len));
                    defer a.free(dst);
                    const p = e.encodeInto(src, dst, true);
                    try testing.expectEqual(encoding.EncodeStatus.input_empty, p.status);
                    try testing.expectEqual(src.len, p.read);
                }
            }
        }
    }
    // Every input byte of a UTF-16 / UTF-32 target is one unit (ASCII): the documented growth is exact enough.
    var e16: encoding.Encoder = .init(.{ .utf16 = .le }, .{});
    const dst16 = try a.alloc(u8, e16.maxEncodedLen(100));
    defer a.free(dst16);
    const asc: [100]u8 = @splat('a');
    try testing.expectEqual(encoding.EncodeStatus.input_empty, e16.encodeInto(&asc, dst16, true).status);
    var e32: encoding.Encoder = .init(.{ .utf32 = .le }, .{});
    const dst32 = try a.alloc(u8, e32.maxEncodedLen(100));
    defer a.free(dst32);
    try testing.expectEqual(encoding.EncodeStatus.input_empty, e32.encodeInto(&asc, dst32, true).status);
    var ncr: encoding.Encoder = .init(.{ .encoding = .iso_8859_1 }, .{ .unmappable = .html_ncr });
    const dstn = try a.alloc(u8, ncr.maxEncodedLen(99));
    defer a.free(dstn);
    const euros = rep("€", 33); // 99 bytes, 33 x `&#8364;`
    const pn = ncr.encodeInto(euros, dstn, true);
    try testing.expectEqual(encoding.EncodeStatus.input_empty, pn.status);
    try testing.expectEqual(@as(usize, 33 * 7), pn.written);
}

// ── detect ──────────────────────────────────────────────────────────────

test "mutation 2026-11-28: detect: a cut multi-byte tail counts as UTF-8 only when more follows" {
    const cut_ok = [_][]const u8{ "\xC2", "\xDF", "\xE0", "\xE0\xA0", "\xE1", "\xEC", "\xED", "\xED\x9F", "\xEE", "\xEF", "\xEF\xBF", "\xF0", "\xF0\x90", "\xF0\x90\x80", "\xF1", "\xF3", "\xF4", "\xF4\x8F", "\xF4\x8F\xBF" };
    const cut_bad = [_][]const u8{ "\xC0", "\xC1", "\xE0\x80", "\xE0\x9F", "\xED\xA0", "\xF0\x80", "\xF0\x8F", "\xF4\x90", "\xF5", "\xF8", "\xFF", "\x80", "\xBF" };
    var buf: [16]u8 = undefined;
    const prefix = "abc\xC3\xA9";
    @memcpy(buf[0..prefix.len], prefix);
    for (cut_ok) |tail| {
        @memcpy(buf[prefix.len..][0..tail.len], tail);
        const s = buf[0 .. prefix.len + tail.len];
        try testing.expectEqual(encoding.Detection.utf8, encoding.detect(s, true));
        try testing.expectEqual(encoding.Detection.unknown, encoding.detect(s, false));
    }
    for (cut_bad) |tail| {
        @memcpy(buf[prefix.len..][0..tail.len], tail);
        const s = buf[0 .. prefix.len + tail.len];
        try testing.expectEqual(encoding.Detection.unknown, encoding.detect(s, true));
        try testing.expectEqual(encoding.Detection.unknown, encoding.detect(s, false));
    }
    // The other answers.
    try testing.expectEqual(encoding.Detection.ascii, encoding.detect("plain", false));
    try testing.expectEqual(encoding.Detection.utf8, encoding.detect("caf\xC3\xA9", false));
    try testing.expectEqual(encoding.Detection.utf8_bom, encoding.detect("\xEF\xBB\xBFx", false));
    try testing.expectEqual(encoding.Detection.utf16le_bom, encoding.detect("\xFF\xFEx\x00", false));
    try testing.expectEqual(encoding.Detection.utf16be_bom, encoding.detect("\xFE\xFF\x00x", false));
    // A cut tail in a long text (the vector validator stops short of it).
    var long: [200]u8 = undefined;
    @memset(&long, 'a');
    long[198] = 0xE2;
    long[199] = 0x82;
    try testing.expectEqual(encoding.Detection.utf8, encoding.detect(&long, true));
    try testing.expectEqual(encoding.Detection.unknown, encoding.detect(&long, false));
}
