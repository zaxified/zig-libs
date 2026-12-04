// SPDX-License-Identifier: MIT

//! Minimal definite-length BER/DER tag-length-value reader and writer.
//!
//! Both halves of this module speak BER: IEC 62351-6's GOOSE/SV `Extension`
//! is a tagged structure appended to the 61850-8-1 link-layer PDU, and IEC
//! 62351-4's ACSE authentication fields are context-tagged elements inside an
//! AARQ/AARE. Neither needs a general ASN.1 engine — a handful of
//! single-octet tags with definite lengths covers both — so this is
//! deliberately small rather than a second `std.crypto.Certificate.der`.
//!
//! Deliberate restrictions, all of them enforced rather than assumed:
//!
//! - **Definite lengths only.** The indefinite form (`0x80`) is rejected.
//!   Nothing in either profile uses it, and accepting it would mean scanning
//!   forward for an end-of-contents marker inside attacker-supplied bytes.
//! - **Single-octet tags only.** A high-tag-number form (low five bits all
//!   set, `0x1F`) is rejected. Every tag both profiles use is low-number.
//! - **Non-minimal lengths are rejected.** A length that could have been
//!   encoded in fewer octets (`81 05` for 5, or a leading zero) is an error,
//!   so one encoding maps to one length and a re-encode is byte-exact.
//! - **Every content slice is bounds-checked against the buffer** before it
//!   is produced, so a declared length that overruns is a typed error and
//!   never a slice past the end.

const std = @import("std");
const asn1ber = @import("asn1ber");

/// Strict DER lengths, low-number tags, up to `@sizeOf(usize)` length octets.
const rules: asn1ber.Rules = .{ .policy = .der };

pub const Error = error{
    /// The buffer ends inside the tag, the length, or the content.
    Truncated,
    /// Indefinite length, a non-minimal length encoding, or a length that
    /// does not fit in a `usize`.
    InvalidLength,
    /// High-tag-number form (`tag & 0x1f == 0x1f`).
    UnsupportedTag,
    /// `readTagged` found a different tag than the caller required.
    UnexpectedTag,
    /// The output buffer is too small for the element being written.
    BufferTooSmall,
};

/// One decoded TLV. `content` borrows from the input buffer; `encoded_len` is
/// the whole element (identifier + length octets + content), so a caller
/// walking siblings advances by exactly that.
pub const Element = struct {
    tag: u8,
    content: []const u8,
    encoded_len: usize,

    /// True for a constructed element (identifier bit 6 set).
    pub fn isConstructed(e: Element) bool {
        return e.tag & 0x20 != 0;
    }
};

/// Number of octets `writeHeader` spends on the length field for `n`
/// (X.690 §8.1.3.5, minimal: `0x80 | k` and k octets above 0x7f).
pub fn lengthSize(n: usize) usize {
    return asn1ber.lengthSize(n);
}

/// Total encoded size of an element with `content_len` content octets.
pub fn encodedSize(content_len: usize) usize {
    return asn1ber.tlvSize(content_len);
}

/// Decode the element at the start of `bytes` (`asn1ber`'s `.der` policy).
pub fn read(bytes: []const u8) Error!Element {
    // Two octets before anything else: a lone `0x1f` is `Truncated` here.
    if (bytes.len < 2) return error.Truncated;
    const e = asn1ber.readTlv(rules, bytes) catch |err| return switch (err) {
        error.Truncated, error.Overrun => error.Truncated,
        error.HighTagNumber => error.UnsupportedTag,
        // The last four are `.ber`-only and cannot occur under `.der`.
        error.IndefiniteLength, error.LengthTooLong, error.NonMinimalLength, error.InvalidTag, error.IndefinitePrimitive, error.MissingEoc, error.TooDeep => error.InvalidLength,
    };
    return .{ .tag = e.identifier(), .content = e.content, .encoded_len = e.raw.len };
}

/// `read`, additionally requiring a specific tag.
pub fn readTagged(bytes: []const u8, tag: u8) Error!Element {
    const e = try read(bytes);
    if (e.tag != tag) return error.UnexpectedTag;
    return e;
}

/// Write an identifier + length into `out`, returning the header size. The
/// caller writes `content_len` content octets immediately after it.
pub fn writeHeader(out: []u8, tag: u8, content_len: usize) Error!usize {
    return asn1ber.encodeHeader(out, tag, content_len) catch error.BufferTooSmall;
}

/// Write a complete element (header + `content`) into `out`, returning the
/// slice of `out` that was written.
pub fn writeElement(out: []u8, tag: u8, content: []const u8) Error![]u8 {
    const total = encodedSize(content.len);
    if (out.len < total) return error.BufferTooSmall;
    const hdr = try writeHeader(out, tag, content.len);
    @memcpy(out[hdr..][0..content.len], content);
    return out[0..total];
}

/// Walk the direct children of a constructed element's content.
pub const Iterator = struct {
    bytes: []const u8,
    pos: usize = 0,

    pub fn next(it: *Iterator) Error!?Element {
        if (it.pos >= it.bytes.len) return null;
        const e = try read(it.bytes[it.pos..]);
        it.pos += e.encoded_len;
        return e;
    }
};

pub fn iterate(content: []const u8) Iterator {
    return .{ .bytes = content };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "read: short form" {
    const e = try read(&.{ 0x04, 0x03, 0xaa, 0xbb, 0xcc, 0xff });
    try testing.expectEqual(@as(u8, 0x04), e.tag);
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb, 0xcc }, e.content);
    try testing.expectEqual(@as(usize, 5), e.encoded_len);
}

test "read: long form" {
    var buf: [4 + 200]u8 = undefined;
    buf[0] = 0x04;
    buf[1] = 0x81;
    buf[2] = 200;
    @memset(buf[3..][0..200], 0x5a);
    const e = try read(buf[0 .. 3 + 200]);
    try testing.expectEqual(@as(usize, 200), e.content.len);
    try testing.expectEqual(@as(usize, 203), e.encoded_len);
}

test "read: rejects indefinite, non-minimal, truncated and high-tag forms" {
    try testing.expectError(error.InvalidLength, read(&.{ 0x30, 0x80, 0x00, 0x00 }));
    // 0x81 0x05 could have been the short form.
    try testing.expectError(error.InvalidLength, read(&.{ 0x04, 0x81, 0x05, 1, 2, 3, 4, 5 }));
    // Leading zero octet in the long form.
    try testing.expectError(error.InvalidLength, read(&.{ 0x04, 0x82, 0x00, 0x81 }));
    try testing.expectError(error.Truncated, read(&.{ 0x04, 0x05, 1, 2 }));
    try testing.expectError(error.UnsupportedTag, read(&.{ 0xbf, 0x01, 0x00 }));
    try testing.expectError(error.Truncated, read(&.{0x04}));
    // Pinned edges of the error order: a lone high-tag octet is Truncated
    // (two octets are required first), the reserved 0xff is InvalidLength.
    try testing.expectError(error.Truncated, read(&.{0x1f}));
    try testing.expectError(error.InvalidLength, read(&.{ 0x30, 0xff, 0x00 }));
    try testing.expectError(error.InvalidLength, read(&.{ 0x30, 0x80 }));
}

test "writeHeader/writeElement round-trip across the length-form boundary" {
    var content: [300]u8 = undefined;
    for (&content, 0..) |*c, i| c.* = @truncate(i);
    var out: [400]u8 = undefined;
    for ([_]usize{ 0, 1, 127, 128, 255, 256, 300 }) |n| {
        const written = try writeElement(&out, 0x85, content[0..n]);
        try testing.expectEqual(encodedSize(n), written.len);
        const e = try read(written);
        try testing.expectEqual(@as(u8, 0x85), e.tag);
        try testing.expectEqualSlices(u8, content[0..n], e.content);
        try testing.expectEqual(written.len, e.encoded_len);
    }
}

test "writeElement: buffer too small" {
    var out: [3]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, writeElement(&out, 0x04, &.{ 1, 2, 3 }));
}

test "iterate: walks siblings" {
    const bytes = [_]u8{ 0x80, 0x01, 0xaa, 0x81, 0x02, 0xbb, 0xcc };
    var it = iterate(&bytes);
    const a = (try it.next()).?;
    try testing.expectEqual(@as(u8, 0x80), a.tag);
    const b = (try it.next()).?;
    try testing.expectEqual(@as(u8, 0x81), b.tag);
    try testing.expect(try it.next() == null);
}

/// The corpus-entry format `Smith.slice` reads: a little-endian u32 length,
/// then the frame. Was a local copy in every file that needed it -- 33 across 12
/// modules in three shapes -- each with its own note about the same trap (the
/// array has to be container-level or the returned slice dangles with the RIGHT
/// length and garbage behind it). It lives in `testkit.fuzz` now, with tests
/// that drive the real `std.testing.Smith` over what it produces.
const fuzzSeed = @import("testkit").fuzz.seedHex;

/// BER encodings: primitive and constructed, short and long form lengths, the
/// multi-octet tag form, and every truncation the reader has an error for.
const ber_seeds = [_][]const u8{
    fuzzSeed("020105"), // INTEGER 5
    fuzzSeed("0403aabbcc"), // OCTET STRING, three octets
    fuzzSeed("0500"), // NULL
    fuzzSeed("06052863ca2203"), // OBJECT IDENTIFIER
    fuzzSeed("30060201050500"), // SEQUENCE of two children
    fuzzSeed("a107060528ca220203"), // a context-constructed [1]
    fuzzSeed("601c80020780a107060528ca220203be0d280b06025101a005a803800105"), // a whole AARQ
    fuzzSeed("048140" ++ (strRepeat("aa", 64))), // long-form length, one length octet
    fuzzSeed("04820040" ++ (strRepeat("bb", 64))), // long-form length, two length octets
    fuzzSeed("1f81020105"), // a multi-octet tag number
    fuzzSeed("0403aabb"), // a declared length past the end
    fuzzSeed("0484ffffffff"), // a length that cannot fit the buffer
    fuzzSeed("02"), // a tag with no length octet
    fuzzSeed("3006020105"), // a constructed element whose children run out
};

test "fuzz: BER reader never panics and never escapes the buffer" {
    try testing.fuzz({}, fuzzRead, .{ .corpus = &ber_seeds });
}

fn fuzzRead(_: void, smith: *std.testing.Smith) !void {
    var buf: [96]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length.
    // `Smith.bytes` consumes the whole remaining seed, and the ranged draw then
    // finds fewer than eight octets left and returns the range MINIMUM — so the
    // length was 0 for every seed and this harness only ever saw the empty
    // input. Measured on 2026-09-06 over the corpus above: **0 of 14
    // non-empty and 0 that the reader accepted before, 14 of 14 non-empty and
    // 6 accepted after.**
    //
    // ⚠ Two seeds had to be SHRUNK to get there. `Smith.slice` returns 0
    // whenever the length it read exceeds the destination buffer, and `buf` is
    // 96 octets: the long-form-length seeds were 131 and 132 octets and arrived
    // EMPTY — 12 of 14, not 14 — until they were cut to 67 and 68. A seed
    // longer than the harness's buffer is silently no seed at all.
    const len: usize = smith.slice(&buf);
    const bytes = buf[0..len];
    const e = read(bytes) catch return;
    // Any element the reader accepts must sit wholly inside the input.
    try testing.expect(e.encoded_len <= bytes.len);
    try testing.expect(e.content.len <= bytes.len);
    if (e.isConstructed()) {
        var it = iterate(e.content);
        while (it.next() catch return) |child| {
            try testing.expect(child.encoded_len <= e.content.len);
        }
    }
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "mutation: length-size edges, exact output buffers, 8- and 9-octet lengths" {
    try testing.expectEqual(@as(usize, 1), lengthSize(0x7f));
    try testing.expectEqual(@as(usize, 2), lengthSize(0x80));
    try testing.expectEqual(@as(usize, 2), lengthSize(0xff));
    try testing.expectEqual(@as(usize, 3), lengthSize(0x100));
    try testing.expectEqual(@as(usize, 3), lengthSize(0xffff));
    try testing.expectEqual(@as(usize, 4), lengthSize(0x1_0000));
    try testing.expectEqual(@as(usize, 4), lengthSize(0xff_ffff));
    try testing.expectEqual(@as(usize, 5), lengthSize(0x100_0000));
    try testing.expectEqual(@as(usize, 1 + 4 + 0xff_ffff), encodedSize(0xff_ffff));
    try testing.expectEqual(@as(usize, 1 + 5 + 0x100_0000), encodedSize(0x100_0000));
    // X.690 §8.1.3.5: 2^32 needs 0x85 + five octets, 2^64 - 1 needs 0x88 +
    // eight. These used to count five octets for anything over 0xffffff, and
    // writeHeader wrote a four-octet length truncated from n.
    if (@sizeOf(usize) == 8) {
        const n32: usize = @as(usize, 1) << 32;
        try testing.expectEqual(@as(usize, 6), lengthSize(n32));
        try testing.expectEqual(@as(usize, 1 + 6 + n32), encodedSize(n32));
        try testing.expectEqual(@as(usize, 9), lengthSize(std.math.maxInt(usize)));
        var h: [9]u8 = undefined;
        try testing.expectEqual(@as(usize, 7), try writeHeader(&h, 0x04, n32));
        try testing.expectEqualSlices(u8, &.{ 0x04, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00 }, h[0..7]);
        try testing.expectError(error.BufferTooSmall, writeHeader(h[0..6], 0x04, n32));
    }

    var h4: [4]u8 = undefined;
    try testing.expectEqual(@as(usize, 4), try writeHeader(&h4, 0x30, 0x1ff));
    var h3: [3]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, writeHeader(&h3, 0x30, 0x1ff));
    var e5: [5]u8 = undefined;
    try testing.expectEqualSlices(u8, "\x04\x03abc", try writeElement(&e5, 0x04, "abc"));
    var e4: [4]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, writeElement(&e4, 0x04, "abc"));

    // Eight length octets are legal on a 64-bit usize (this one says 2^56 and
    // the buffer is short: Truncated, not InvalidLength) ...
    const big8 = [_]u8{ 0x30, 0x88, 1, 0, 0, 0, 0, 0, 0, 0 };
    try testing.expectError(error.Truncated, read(&big8));
    // ... nine are not, even when the low eight octets would fit the buffer.
    var nine: [2 + 9 + 0x90]u8 = @splat(0);
    nine[0] = 0x30;
    nine[1] = 0x89;
    nine[2] = 1;
    nine[10] = 0x90;
    try testing.expectError(error.InvalidLength, read(&nine));
}
