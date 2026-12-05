// SPDX-License-Identifier: MIT

//! asn1ber — the identifier/length ("TLV header") layer of ITU-T X.690 BER and
//! DER, read under an explicit strictness policy and written in minimal form.
//!
//! Only headers: a type's content octets (INTEGER, OID, BIT STRING …) are the
//! consumer's business. The reader never reads a content octet, except under
//! `.ber` when an indefinite-length element is resolved: finding its
//! end-of-contents marker walks the nested headers (X.690 §8.1.3.6).
//!
//! ```zig
//! const asn1ber = @import("asn1ber");
//! const e = try asn1ber.readTlv(.{ .policy = .der, .max_length_octets = 3 }, bytes);
//! if (e.identifier() != 0x30) return error.NotASequence;
//! var hdr: asn1ber.Header = .init(0x04, payload.len); // minimal header bytes
//! ```

const std = @import("std");

pub const meta = .{
    .doc = "X.690 BER/DER tag-length-value headers: a reader with a strictness policy (DER, definite-length BER, full BER with high tags and bounded indefinite lengths) and a minimal-form header writer; no allocation, no panic on any input",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "ITU-T X.690 (2021) §8.1, §10.1; Go encoding/asn1 + golang.org/x/crypto/cryptobyte (DER), libiec61850/asn1c BER decoders (full BER)",
    .deps = .{},
};

// ── tags ────────────────────────────────────────────────────────────────────

/// Bits 8-7 of the identifier octet (X.690 §8.1.2.2, Table 1).
pub const Class = enum(u2) {
    universal = 0,
    application = 1,
    context = 2,
    private = 3,
};

/// A decoded identifier (X.690 §8.1.2): class, primitive/constructed (bit 6)
/// and the tag number. Numbers 0..30 take one octet; 31 and up take the
/// high-tag-number form (§8.1.2.4), which only the `.ber` policy reads.
pub const Tag = struct {
    class: Class,
    constructed: bool,
    number: u32,

    /// The tag of a single identifier octet whose low five bits are not
    /// `0x1f` (a low-number tag).
    pub fn fromOctet(octet: u8) Tag {
        return .{
            .class = @fromBackingInt(@as(u2, @truncate(octet >> 6))),
            .constructed = octet & 0x20 != 0,
            .number = octet & 0x1f,
        };
    }

    /// Octets the identifier occupies on the wire (1 below 31, else 1 + the
    /// base-128 groups of the number).
    pub fn encodedLen(self: Tag) usize {
        if (self.number < 31) return 1;
        var n: usize = 1;
        var v = self.number;
        while (v != 0) : (v >>= 7) n += 1;
        return n;
    }

    /// Writes the identifier octets into `out` (minimal: §8.1.2.4.2 c, no
    /// leading 0x80 group) and returns how many it wrote.
    pub fn encode(self: Tag, out: []u8) error{NoSpaceLeft}!usize {
        const first: u8 = (@as(u8, @backingInt(self.class)) << 6) | (if (self.constructed) @as(u8, 0x20) else 0);
        if (self.number < 31) {
            if (out.len < 1) return error.NoSpaceLeft;
            out[0] = first | @as(u8, @intCast(self.number));
            return 1;
        }
        const n = self.encodedLen() - 1;
        if (out.len < n + 1) return error.NoSpaceLeft;
        out[0] = first | 0x1f;
        var v = self.number;
        var i = n;
        while (i > 0) : (i -= 1) {
            const g: u8 = @intCast(v & 0x7f);
            out[i] = if (i == n) g else g | 0x80;
            v >>= 7;
        }
        return n + 1;
    }
};

/// Most identifier octets `Tag.encode` writes (a `u32` number: 1 + 5).
pub const max_tag_len = 6;

// ── policy ──────────────────────────────────────────────────────────────────

/// What the reader accepts. Every policy refuses a length that runs past the
/// input and a length field wider than `Rules.max_length_octets`.
pub const Policy = enum {
    /// DER (X.690 §10.1): definite length in the minimal form only — the
    /// short form below 128, otherwise no leading zero length octet
    /// (§8.1.3.5 note 2 + §10.1); low-number tags only.
    der,
    /// BER restricted to definite lengths: short or long form, a non-minimal
    /// long form included (`81 05`, `82 00 05`; §8.1.3.5 allows it); the
    /// indefinite form and the high-tag-number form are refused.
    ber_definite,
    /// Full BER: the high-tag-number form (§8.1.2.4; numbers up to 2^32 - 1,
    /// minimal groups only) and the indefinite form on a constructed element
    /// (§8.1.3.6), resolved by walking the nested elements to the
    /// end-of-contents octets (§8.1.5) under a depth budget.
    ber,
};

pub const Rules = struct {
    policy: Policy,
    /// Most octets a long-form length may carry after its initial octet
    /// (1 ..= @sizeOf(usize)). 0xff (127 octets, reserved by §8.1.3.5 c) is
    /// therefore always refused.
    max_length_octets: u8 = @sizeOf(usize),
    /// `.ber` only: the depth budget of `readTlv`. Each indefinite level costs
    /// one and the innermost element still needs a budget of 1 (a definite
    /// element only needs that; see `readTlvBudget`), so `max_depth = N`
    /// reads up to N - 1 nested indefinite-length levels and refuses the Nth
    /// with `TooDeep`.
    max_depth: u8 = 24,
};

pub const Error = error{
    /// The input ends inside the identifier or the length octets.
    Truncated,
    /// A high-tag-number identifier (low five bits `0x1f`) under a policy
    /// that reads low-number tags only.
    HighTagNumber,
    /// `.ber`: a high-tag-number identifier whose number does not fit `u32`,
    /// takes more than five subsequent octets, starts with the non-minimal
    /// group `0x80` (§8.1.2.4.2 c) or is below 31.
    InvalidTag,
    /// The indefinite form (`0x80`) under a definite-length policy.
    IndefiniteLength,
    /// `.ber`: the indefinite form on a primitive element (§8.1.3.2 a).
    IndefinitePrimitive,
    /// A long-form length with more octets than `Rules.max_length_octets`
    /// (the reserved `0xff` included).
    LengthTooLong,
    /// `.der`: a long form that the short form or fewer octets could carry.
    NonMinimalLength,
    /// A definite length larger than the octets left after the header.
    Overrun,
    /// `.ber`: an indefinite-length element whose end-of-contents never comes.
    MissingEoc,
    /// `.ber`: indefinite-length nesting past the depth budget.
    TooDeep,
};

// ── reading ─────────────────────────────────────────────────────────────────

pub const Length = union(enum) {
    definite: usize,
    /// Only under `.ber`.
    indefinite,
};

/// A decoded identifier and the octets it took.
pub const TagRead = struct { tag: Tag, len: usize };

/// A decoded length field and the octets it took.
pub const LengthRead = struct { length: Length, len: usize };

/// Decodes the identifier octets at the front of `bytes`.
pub fn readTag(comptime rules: Rules, bytes: []const u8) Error!TagRead {
    if (bytes.len < 1) return error.Truncated;
    const first = bytes[0];
    if (first & 0x1f != 0x1f) return .{ .tag = .fromOctet(first), .len = 1 };
    if (rules.policy != .ber) return error.HighTagNumber;
    // High-tag-number form: base-128 groups, bit 8 = more follow.
    var number: u32 = 0;
    var i: usize = 1;
    while (true) : (i += 1) {
        if (i >= bytes.len) return error.Truncated;
        if (i == 1 and bytes[i] == 0x80) return error.InvalidTag;
        if (i > 5) return error.InvalidTag;
        const b = bytes[i];
        const shifted = @mulWithOverflow(number, 128);
        if (shifted[1] != 0) return error.InvalidTag;
        const added = @addWithOverflow(shifted[0], @as(u32, b & 0x7f));
        if (added[1] != 0) return error.InvalidTag;
        number = added[0];
        if (b & 0x80 == 0) break;
    }
    if (number < 31) return error.InvalidTag;
    return .{
        .tag = .{ .class = @fromBackingInt(@as(u2, @truncate(first >> 6))), .constructed = first & 0x20 != 0, .number = number },
        .len = i + 1,
    };
}

/// Decodes the length octets at the front of `bytes`. The indefinite form is
/// returned as such under `.ber` (whether the element may carry it is
/// `readHeader`'s check); the definite length is not checked against what
/// follows.
pub fn readLength(comptime rules: Rules, bytes: []const u8) Error!LengthRead {
    comptime std.debug.assert(rules.max_length_octets >= 1 and rules.max_length_octets <= @sizeOf(usize));
    if (bytes.len < 1) return error.Truncated;
    const first = bytes[0];
    if (first < 0x80) return .{ .length = .{ .definite = first }, .len = 1 };
    if (first == 0x80) {
        if (rules.policy != .ber) return error.IndefiniteLength;
        return .{ .length = .indefinite, .len = 1 };
    }
    const n: usize = first & 0x7f;
    if (n > rules.max_length_octets) return error.LengthTooLong;
    if (n > bytes.len - 1) return error.Truncated;
    const octets = bytes[1..][0..n];
    var v: usize = 0;
    for (octets) |b| v = (v << 8) | b;
    if (rules.policy == .der and (octets[0] == 0 or v < 0x80)) return error.NonMinimalLength;
    return .{ .length = .{ .definite = v }, .len = 1 + n };
}

/// An element's identifier and length, and the header octets they took.
pub const Header = struct {
    tag: Tag,
    length: Length,
    /// Identifier + length octets.
    len: usize,
};

/// Decodes identifier and length at the front of `bytes`. Never reads a
/// content octet; a definite length is not checked against the input.
pub fn readHeader(comptime rules: Rules, bytes: []const u8) Error!Header {
    const t = try readTag(rules, bytes);
    const l = try readLength(rules, bytes[t.len..]);
    if (l.length == .indefinite and !t.tag.constructed) return error.IndefinitePrimitive;
    return .{ .tag = t.tag, .length = l.length, .len = t.len + l.len };
}

/// One element at the front of the input. `content` excludes the header and,
/// for an indefinite length, the two end-of-contents octets; `raw` includes
/// both.
pub const Tlv = struct {
    tag: Tag,
    content: []const u8,
    raw: []const u8,
    indefinite: bool = false,

    /// The first identifier octet — the whole identifier for a low-number tag,
    /// the only kind `.der` and `.ber_definite` read. Under `.ber` a high-tag
    /// element shares its first octet (`0x1f | class | constructed`) with every
    /// other high tag of that class: compare `tag`, not this octet.
    pub fn identifier(self: Tlv) u8 {
        return self.raw[0];
    }

    /// Identifier + length octets.
    pub fn headerLen(self: Tlv) usize {
        return @intFromPtr(self.content.ptr) - @intFromPtr(self.raw.ptr);
    }
};

/// Reads one element from the front of `bytes`: its header and a view of its
/// content, bounds-checked. Under `.ber` an indefinite-length element costs
/// one unit of `rules.max_depth` per nesting level (N - 1 levels fit in N).
pub fn readTlv(comptime rules: Rules, bytes: []const u8) Error!Tlv {
    return readTlvBudget(rules, bytes, rules.max_depth);
}

/// `readTlv` with an explicit depth budget (`.ber`; 0 is `TooDeep` before
/// anything is read). Other policies ignore `budget`.
pub fn readTlvBudget(comptime rules: Rules, bytes: []const u8, budget: u8) Error!Tlv {
    if (rules.policy == .ber and budget == 0) return error.TooDeep;
    const h = try readHeader(rules, bytes);
    switch (h.length) {
        .definite => |n| {
            if (n > bytes.len - h.len) return error.Overrun;
            return .{ .tag = h.tag, .content = bytes[h.len..][0..n], .raw = bytes[0 .. h.len + n] };
        },
        .indefinite => {
            if (rules.policy != .ber) unreachable; // readLength refuses it
            const span = try scanToEoc(rules, bytes[h.len..], budget - 1);
            return .{
                .tag = h.tag,
                .content = bytes[h.len..][0..span],
                .raw = bytes[0 .. h.len + span + 2],
                .indefinite = true,
            };
        },
    }
}

/// Content octets before the end-of-contents marker (§8.1.5) of an
/// indefinite-length body.
fn scanToEoc(comptime rules: Rules, bytes: []const u8, budget: u8) Error!usize {
    if (budget == 0) return error.TooDeep;
    var off: usize = 0;
    while (true) {
        if (bytes.len - off < 2) return error.MissingEoc;
        if (bytes[off] == 0x00 and bytes[off + 1] == 0x00) return off;
        const e = try readTlvBudget(rules, bytes[off..], budget);
        off += e.raw.len; // at least 2: a header is two octets or more
    }
}

// ── writing ─────────────────────────────────────────────────────────────────

/// Octets of the minimal length field for `n` content octets (§10.1).
pub fn lengthSize(n: usize) usize {
    if (n < 0x80) return 1;
    return 1 + (@bitSizeOf(usize) - @clz(n) + 7) / 8;
}

/// Bytes a TLV with a single identifier octet and `n` content octets takes.
pub fn tlvSize(n: usize) usize {
    return 1 + lengthSize(n) + n;
}

/// Most octets a length field takes (`0x80 | k` + k octets).
pub const max_length_len = 1 + @sizeOf(usize);

/// Writes the minimal length field for `n` into `out`; returns its size.
pub fn encodeLength(out: []u8, n: usize) error{NoSpaceLeft}!usize {
    const size = lengthSize(n);
    if (out.len < size) return error.NoSpaceLeft;
    if (size == 1) {
        out[0] = @intCast(n);
        return 1;
    }
    out[0] = 0x80 | @as(u8, @intCast(size - 1));
    var v = n;
    var i = size - 1;
    while (i > 0) : (i -= 1) {
        out[i] = @truncate(v);
        v >>= 8;
    }
    return size;
}

/// Writes one identifier octet and the minimal length for `n` into `out`;
/// returns the header size. The caller writes the `n` content octets next.
pub fn encodeHeader(out: []u8, identifier: u8, n: usize) error{NoSpaceLeft}!usize {
    if (out.len < 1 + lengthSize(n)) return error.NoSpaceLeft;
    out[0] = identifier;
    return 1 + try encodeLength(out[1..], n);
}

/// A minimal header (one identifier octet) in a value: for writers that
/// prepend (backwards encoders) or append it themselves.
pub const HeaderBytes = struct {
    buf: [1 + max_length_len]u8,
    len: u8,

    pub fn init(identifier: u8, n: usize) HeaderBytes {
        var h: HeaderBytes = .{ .buf = undefined, .len = 0 };
        h.len = @intCast(encodeHeader(&h.buf, identifier, n) catch unreachable); // buf fits any usize
        return h;
    }

    pub fn slice(self: *const HeaderBytes) []const u8 {
        return self.buf[0..self.len];
    }
};

/// The minimal length field for `n` in a value (backwards encoders).
pub const LengthBytes = struct {
    buf: [max_length_len]u8,
    len: u8,

    pub fn init(n: usize) LengthBytes {
        var l: LengthBytes = .{ .buf = undefined, .len = 0 };
        l.len = @intCast(encodeLength(&l.buf, n) catch unreachable); // buf fits any usize
        return l;
    }

    pub fn slice(self: *const LengthBytes) []const u8 {
        return self.buf[0..self.len];
    }
};

/// Writes one identifier octet and the minimal length for `n` to `w`.
pub fn writeHeader(w: *std.Io.Writer, identifier: u8, n: usize) std.Io.Writer.Error!void {
    const h: HeaderBytes = .init(identifier, n);
    try w.writeAll(h.slice());
}

// ── tests ───────────────────────────────────────────────────────────────────

test {
    _ = @import("fuzz_test.zig");
}

const testing = std.testing;

const der: Rules = .{ .policy = .der };
const def: Rules = .{ .policy = .ber_definite };
const full: Rules = .{ .policy = .ber };

test "X.690 §8.1.3.4: short form, every policy" {
    inline for (.{ der, def, full }) |r| {
        const e = try readTlv(r, &.{ 0x04, 0x02, 0xaa, 0xbb, 0xcc });
        try testing.expectEqual(@as(u8, 0x04), e.identifier());
        try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, e.content);
        try testing.expectEqual(@as(usize, 4), e.raw.len);
        try testing.expectEqual(@as(usize, 2), e.headerLen());
        try testing.expectEqual(Tag{ .class = .universal, .constructed = false, .number = 4 }, e.tag);
    }
}

test "X.690 §8.1.3.5: long form, 201 as 81 C9; non-minimal only outside DER" {
    var buf: [3 + 201]u8 = @splat(0x5a);
    buf[0..3].* = .{ 0x04, 0x81, 0xc9 };
    inline for (.{ der, def, full }) |r| {
        const e = try readTlv(r, &buf);
        try testing.expectEqual(@as(usize, 201), e.content.len);
        try testing.expectEqual(@as(usize, 3), e.headerLen());
    }
    // §8.1.3.5 allows `81 05` and a leading zero octet; §10.1 (DER) does not.
    const short_as_long = [_]u8{ 0x04, 0x81, 0x05, 1, 2, 3, 4, 5 };
    const leading_zero = [_]u8{ 0x04, 0x82, 0x00, 0x05, 1, 2, 3, 4, 5 };
    try testing.expectError(error.NonMinimalLength, readTlv(der, &short_as_long));
    try testing.expectError(error.NonMinimalLength, readTlv(der, &leading_zero));
    inline for (.{ def, full }) |r| {
        try testing.expectEqual(@as(usize, 5), (try readTlv(r, &short_as_long)).content.len);
        try testing.expectEqual(@as(usize, 5), (try readTlv(r, &leading_zero)).content.len);
    }
    // DER boundary: 0x80 is the first value the long form may carry.
    var b80: [3 + 0x80]u8 = @splat(0);
    b80[0..3].* = .{ 0x04, 0x81, 0x80 };
    try testing.expectEqual(@as(usize, 0x80), (try readTlv(der, &b80)).content.len);
}

test "length field width: max_length_octets and the reserved 0xff" {
    const three: Rules = .{ .policy = .der, .max_length_octets = 3 };
    const four_octets = [_]u8{ 0x04, 0x84, 0x01, 0x00, 0x00, 0x00 };
    try testing.expectError(error.LengthTooLong, readTlv(three, &four_octets));
    // With room for four octets the same header reads, and the content is short.
    try testing.expectError(error.Overrun, readTlv(.{ .policy = .der, .max_length_octets = 4 }, &four_octets));
    // 0xff: 127 octets, reserved (§8.1.3.5 c).
    inline for (.{ der, def, full }) |r| try testing.expectError(error.LengthTooLong, readTlv(r, &.{ 0x30, 0xff, 0x00 }));
    // The width is checked before truncation (the caller's error order).
    try testing.expectError(error.LengthTooLong, readTlv(three, &.{ 0x04, 0x84 }));
}

test "X.690 §8.1.3.6: indefinite length only under .ber, constructed only" {
    const seq = [_]u8{ 0x30, 0x80, 0x04, 0x01, 0xaa, 0x00, 0x00, 0xee };
    try testing.expectError(error.IndefiniteLength, readTlv(der, &seq));
    try testing.expectError(error.IndefiniteLength, readTlv(def, &seq));
    const e = try readTlv(full, &seq);
    try testing.expect(e.indefinite);
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x01, 0xaa }, e.content);
    try testing.expectEqual(@as(usize, 7), e.raw.len);
    // §8.1.3.2 a: a primitive element is never indefinite.
    try testing.expectError(error.IndefinitePrimitive, readTlv(full, &.{ 0x04, 0x80, 0x00, 0x00 }));
    // Nested indefinite inside indefinite, and an EOC that never comes.
    const nested = [_]u8{ 0x30, 0x80, 0xa0, 0x80, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00 };
    try testing.expectEqual(@as(usize, 10), (try readTlv(full, &nested)).raw.len);
    try testing.expectError(error.MissingEoc, readTlv(full, &.{ 0x30, 0x80, 0x05, 0x00 }));
    try testing.expectError(error.MissingEoc, readTlv(full, &.{ 0x30, 0x80, 0x00 }));
}

test ".ber: the depth budget bounds a hostile a0 80 a0 80 …" {
    var hostile: [2 * 64]u8 = undefined;
    for (0..64) |i| hostile[2 * i ..][0..2].* = .{ 0xa0, 0x80 };
    try testing.expectError(error.TooDeep, readTlv(full, &hostile));
    try testing.expectError(error.TooDeep, readTlvBudget(full, &.{ 0x05, 0x00 }, 0));
    // Budget 1 reads a definite element but not one indefinite level.
    _ = try readTlvBudget(full, &.{ 0x05, 0x00 }, 1);
    try testing.expectError(error.TooDeep, readTlvBudget(full, &.{ 0x30, 0x80, 0x00, 0x00 }, 1));
    _ = try readTlvBudget(full, &.{ 0x30, 0x80, 0x00, 0x00 }, 2);
    // Other policies ignore the budget.
    _ = try readTlvBudget(der, &.{ 0x05, 0x00 }, 0);
}

test ".ber: max_depth = N reads exactly N - 1 nested indefinite levels (review 2026-12-05)" {
    // k levels of `a0 80`, a definite NULL, k end-of-contents markers.
    const k_max = 8;
    var buf: [2 * k_max + 2 + 2 * k_max]u8 = undefined;
    inline for (.{ 1, 2, 3, 8 }) |n| {
        const r: Rules = .{ .policy = .ber, .max_depth = n };
        for ([_]usize{ n - 1, n }) |k| {
            for (0..k) |i| buf[2 * i ..][0..2].* = .{ 0xa0, 0x80 };
            buf[2 * k ..][0..2].* = .{ 0x05, 0x00 };
            @memset(buf[2 * k + 2 ..][0 .. 2 * k], 0x00);
            const len = 2 * k + 2 + 2 * k;
            if (k == n) {
                try testing.expectError(error.TooDeep, readTlv(r, buf[0..len]));
            } else {
                const e = try readTlv(r, buf[0..len]);
                try testing.expectEqual(len, e.raw.len);
            }
        }
    }
}

test "X.690 §8.1.2.4: high tag numbers, .ber only, minimal groups" {
    // [APPLICATION 72] constructed: 7f 48 (MMS FileOpen is [72] context: bf 48).
    const ctx72 = [_]u8{ 0xbf, 0x48, 0x01, 0x00 };
    try testing.expectError(error.HighTagNumber, readTlv(der, &ctx72));
    try testing.expectError(error.HighTagNumber, readTlv(def, &ctx72));
    const e = try readTlv(full, &ctx72);
    try testing.expectEqual(Tag{ .class = .context, .constructed = true, .number = 72 }, e.tag);
    try testing.expectEqual(@as(usize, 3), e.headerLen());
    // Two groups: 201 = 0x81 0x49.
    try testing.expectEqual(@as(u32, 201), (try readTag(full, &.{ 0x5f, 0x81, 0x49 })).tag.number);
    // Leading 0x80 group (§8.1.2.4.2 c), a number below 31, > u32, > 5 groups.
    try testing.expectError(error.InvalidTag, readTag(full, &.{ 0x1f, 0x80, 0x48 }));
    try testing.expectError(error.InvalidTag, readTag(full, &.{ 0x1f, 0x1e }));
    try testing.expectError(error.InvalidTag, readTag(full, &.{ 0x1f, 0x90, 0x80, 0x80, 0x80, 0x00 }));
    try testing.expectEqual(std.math.maxInt(u32), (try readTag(full, &.{ 0x1f, 0x8f, 0xff, 0xff, 0xff, 0x7f })).tag.number);
    try testing.expectError(error.InvalidTag, readTag(full, &.{ 0x1f, 0x81, 0x80, 0x80, 0x80, 0x80, 0x00 }));
    try testing.expectError(error.Truncated, readTag(full, &.{ 0x1f, 0x81 }));
    // Round trip through Tag.encode.
    for ([_]u32{ 0, 30, 31, 127, 128, 16383, 16384, std.math.maxInt(u32) }) |num| {
        const tag: Tag = .{ .class = .private, .constructed = true, .number = num };
        var out: [max_tag_len]u8 = undefined;
        const n = try tag.encode(&out);
        try testing.expectEqual(tag.encodedLen(), n);
        const back = try readTag(full, out[0..n]);
        try testing.expectEqual(tag, back.tag);
        try testing.expectEqual(n, back.len);
    }
    var one: [1]u8 = undefined;
    try testing.expectError(error.NoSpaceLeft, (Tag{ .class = .context, .constructed = false, .number = 31 }).encode(&one));
}

test "truncation and overrun: every bound, no read past the input" {
    inline for (.{ der, def, full }) |r| {
        try testing.expectError(error.Truncated, readTlv(r, &.{}));
        try testing.expectError(error.Truncated, readTlv(r, &.{0x04}));
        try testing.expectError(error.Truncated, readTlv(r, &.{ 0x04, 0x82, 0x01 }));
        try testing.expectError(error.Overrun, readTlv(r, &.{ 0x04, 0x03, 0xaa }));
        try testing.expectError(error.Overrun, readTlv(r, &.{ 0x04, 0x81, 0xff, 0xaa }));
    }
    // A full-width length is an overrun, not a wrapped sum.
    try testing.expectError(error.Overrun, readTlv(def, &.{ 0x04, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff }));
    // High-tag identifier checked before the missing length octet (`.der`).
    try testing.expectError(error.HighTagNumber, readTlv(der, &.{0x1f}));
}

test "writer: minimal lengths, X.690 §10.1, read back under .der" {
    var buf: [16]u8 = undefined;
    const cases = [_]struct { n: usize, enc: []const u8 }{
        .{ .n = 0, .enc = &.{0x00} },
        .{ .n = 0x7f, .enc = &.{0x7f} },
        .{ .n = 0x80, .enc = &.{ 0x81, 0x80 } },
        .{ .n = 201, .enc = &.{ 0x81, 0xc9 } },
        .{ .n = 0x100, .enc = &.{ 0x82, 0x01, 0x00 } },
        .{ .n = 0xffff, .enc = &.{ 0x82, 0xff, 0xff } },
        .{ .n = 0x10000, .enc = &.{ 0x83, 0x01, 0x00, 0x00 } },
        .{ .n = 0x1000000, .enc = &.{ 0x84, 0x01, 0x00, 0x00, 0x00 } },
    };
    for (cases) |c| {
        const n = try encodeLength(&buf, c.n);
        try testing.expectEqualSlices(u8, c.enc, buf[0..n]);
        try testing.expectEqual(lengthSize(c.n), n);
        const l = try readLength(der, buf[0..n]);
        try testing.expectEqual(c.n, l.length.definite);
        const lb: LengthBytes = .init(c.n);
        try testing.expectEqualSlices(u8, c.enc, lb.slice());
        const hb: HeaderBytes = .init(0x30, c.n);
        try testing.expectEqual(@as(u8, 0x30), hb.slice()[0]);
        try testing.expectEqualSlices(u8, c.enc, hb.slice()[1..]);
        try testing.expectEqual(tlvSize(c.n), hb.len + c.n);
    }
    try testing.expectEqual(@as(usize, 1 + @sizeOf(usize)), lengthSize(std.math.maxInt(usize)));
    try testing.expectError(error.NoSpaceLeft, encodeLength(buf[0..1], 0x80));
    try testing.expectError(error.NoSpaceLeft, encodeHeader(buf[0..2], 0x04, 0x80));
    try testing.expectEqual(@as(usize, 3), try encodeHeader(buf[0..3], 0x04, 0x80));
    try testing.expectEqualSlices(u8, &.{ 0x04, 0x81, 0x80 }, buf[0..3]);

    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try writeHeader(&aw.writer, 0x02, 0x1234);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x82, 0x12, 0x34 }, aw.written());
}

test "edges: a wrapped high tag number, 81 7f under DER, EOC needs two zero octets, empty outputs" {
    // A sixth group's worth of bits: 0x10 << 28 overflows u32 even though the
    // low bits read back as 0x7f (>= 31) — refused, not wrapped.
    try testing.expectError(error.InvalidTag, readTag(full, &.{ 0x1f, 0x90, 0x80, 0x80, 0x80, 0x7f }));
    // §10.1: 127 has a short form, so `81 7f` is not DER; BER allows it.
    var b7f: [2 + 1 + 0x7f]u8 = @splat(0);
    b7f[0..3].* = .{ 0x04, 0x81, 0x7f };
    try testing.expectError(error.NonMinimalLength, readTlv(der, &b7f));
    try testing.expectEqual(@as(usize, 0x7f), (try readTlv(def, &b7f)).content.len);
    // §8.1.5: end-of-contents is two zero octets; a [UNIVERSAL 0] element of
    // length 1 inside an indefinite body is content, not the end.
    const e = try readTlv(full, &.{ 0x30, 0x80, 0x00, 0x01, 0xaa, 0x00, 0x00 });
    try testing.expectEqual(@as(usize, 3), e.content.len);
    try testing.expectEqual(@as(usize, 7), e.raw.len);
    // Nothing fits an empty output.
    var empty: [0]u8 = .{};
    try testing.expectError(error.NoSpaceLeft, encodeHeader(&empty, 0x04, 0));
    try testing.expectError(error.NoSpaceLeft, encodeLength(&empty, 0));
    try testing.expectError(error.NoSpaceLeft, (Tag{ .class = .universal, .constructed = false, .number = 4 }).encode(&empty));
}

test "Tag.fromOctet: class, constructed, number" {
    try testing.expectEqual(Tag{ .class = .universal, .constructed = true, .number = 16 }, Tag.fromOctet(0x30));
    try testing.expectEqual(Tag{ .class = .application, .constructed = false, .number = 1 }, Tag.fromOctet(0x41));
    try testing.expectEqual(Tag{ .class = .context, .constructed = true, .number = 3 }, Tag.fromOctet(0xa3));
    try testing.expectEqual(Tag{ .class = .private, .constructed = false, .number = 30 }, Tag.fromOctet(0xde));
}
