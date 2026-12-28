// SPDX-License-Identifier: MIT

//! hpack — HPACK header compression for HTTP/2 (RFC 7541), the codec core
//! the future HTTP/2 framing layer sits on. Pure wire codec: no sockets, no
//! I/O — operates on byte slices, allocator-based, and never panics on
//! malformed input (clean errors only).
//!
//! Contents: `Encoder` and `Decoder` (each owning its own dynamic table,
//! §2.3.2/§4), all four header-field representations (§6.1 indexed, §6.2.1
//! incremental literal, §6.2.2 without indexing, §6.2.3 never-indexed),
//! dynamic-table size updates (§6.3), N-bit prefix integers (§5.1) and
//! string literals with the full canonical Huffman code (§5.2 + Appendix B),
//! including the EOS/padding validity rules. The decoder enforces a
//! caller-set maximum header-list size so a hostile peer cannot expand a
//! small block into unbounded memory (decompression-bomb guard).
//!
//! Provenance: clean-room implementation from RFC 7541 only. The static
//! table is the RFC 7541 Appendix A data and the Huffman code table is the
//! RFC 7541 Appendix B data (transcribed from the spec); no third-party
//! HPACK source was consulted or copied. Verified against the RFC 7541
//! Appendix C worked examples (C.1–C.6) as known-answer tests below.

const std = @import("std");
const Allocator = std.mem.Allocator;
const zeroize = @import("zeroize.zig");

// ── public vocabulary ───────────────────────────────────────────────────────

/// One header field. Decoded fields' `name`/`value` are owned by the
/// `HeaderList` they came in; fields passed to `Encoder.encodeBlock` are
/// borrowed for the duration of the call.
pub const Field = struct {
    name: []const u8,
    value: []const u8,
    /// Encoder: emit as never-indexed (§6.2.3), keep it out of the dynamic
    /// table and send the value as raw octets, never Huffman-coded (for
    /// e.g. passwords / cookies with secrets). `authorization`,
    /// `proxy-authorization` and a `cookie` under 20 octets get this
    /// without asking (see `Encoder.Options.default_sensitive`).
    /// Decoder: set when the peer sent the field never-indexed, so an
    /// intermediary re-encoding the list can preserve the protection.
    sensitive: bool = false,
};

/// Everything `Decoder.decodeBlock` can fail with.
pub const DecodeError = error{
    /// Structurally malformed block: truncated input, index 0 / index out
    /// of range, or a size update after the first header field.
    InvalidHpack,
    /// A §5.1 integer exceeds this implementation's 2^32-1 cap (also used
    /// for overlong zero-padded continuations).
    IntegerOverflow,
    /// Invalid Huffman data: explicit EOS symbol, or final padding that is
    /// longer than 7 bits or not all ones (§5.2).
    HuffmanError,
    /// A §6.3 dynamic table size update exceeds the decoder's configured
    /// maximum (SETTINGS_HEADER_TABLE_SIZE).
    TableSizeExceeded,
    /// The decoded header list exceeds `Decoder.Options.max_header_list_size`.
    HeaderListTooLarge,
} || Allocator.Error;

/// Default dynamic-table size, per RFC 7540 SETTINGS_HEADER_TABLE_SIZE.
pub const default_max_table_size: usize = 4096;

/// Hard ceiling on any dynamic-table maximum (decoder or encoder). A larger
/// requested value is clamped to this, so neither a caller's setting nor a
/// peer's SETTINGS_HEADER_TABLE_SIZE can make the table (and the O(n)
/// oldest-entry eviction) grow without bound. 1 MiB.
pub const max_table_size_limit: usize = 1 << 20;

/// Default decoder bound on one decoded header list (name + value + 32 per
/// field, the RFC 7540 SETTINGS_MAX_HEADER_LIST_SIZE accounting).
pub const default_max_header_list_size: usize = 64 * 1024;

/// A decoded header block. Owns every `name`/`value` slice.
pub const HeaderList = struct {
    fields: []Field,
    /// Every name and value of `fields`, in one allocation, when the list
    /// came out of `Decoder.decodeBlock`: a block decodes into two
    /// allocations rather than two per field. Empty for a list built by
    /// hand, whose strings are then owned one by one.
    storage: []u8 = &.{},

    pub fn deinit(hl: *HeaderList, gpa: Allocator) void {
        // Decoded names and values are request data (Authorization, cookies):
        // zero before the block goes back to the allocator.
        if (hl.storage.len > 0) {
            zeroize.zeroize(hl.storage);
            gpa.free(hl.storage);
        } else {
            for (hl.fields) |f| {
                zeroize.zeroize(@constCast(f.name));
                zeroize.zeroize(@constCast(f.value));
                gpa.free(f.name);
                gpa.free(f.value);
            }
        }
        gpa.free(hl.fields);
        hl.* = undefined;
    }
};

// ── §5.1 integer representation ─────────────────────────────────────────────

const max_int: u64 = std.math.maxInt(u32);

/// Append `value` with an N-bit prefix (§5.1). `flags` carries the
/// representation's pattern bits above the prefix.
fn appendInt(
    gpa: Allocator,
    out: *std.ArrayList(u8),
    flags: u8,
    prefix_bits: u4,
    value: u64,
) Allocator.Error!void {
    const max_prefix: u64 = (@as(u64, 1) << prefix_bits) - 1;
    if (value < max_prefix) {
        try out.append(gpa, flags | @as(u8, @intCast(value)));
        return;
    }
    // Build the continuation bytes locally and land them in one append:
    // a u64 is at most the prefix octet plus ten 7-bit groups.
    var tmp: [11]u8 = undefined;
    tmp[0] = flags | @as(u8, @intCast(max_prefix));
    var n: usize = 1;
    var v = value - max_prefix;
    while (v >= 0x80) {
        tmp[n] = @as(u8, @intCast(v & 0x7f)) | 0x80;
        n += 1;
        v >>= 7;
    }
    tmp[n] = @intCast(v);
    n += 1;
    try out.appendSlice(gpa, tmp[0..n]);
}

/// Bounded input cursor for decoding.
const Cursor = struct {
    buf: []const u8,
    pos: usize = 0,

    fn done(c: *const Cursor) bool {
        return c.pos >= c.buf.len;
    }

    fn take(c: *Cursor) DecodeError!u8 {
        if (c.pos >= c.buf.len) return error.InvalidHpack;
        const b = c.buf[c.pos];
        c.pos += 1;
        return b;
    }

    fn takeSlice(c: *Cursor, n: usize) DecodeError![]const u8 {
        if (c.buf.len - c.pos < n) return error.InvalidHpack;
        const s = c.buf[c.pos..][0..n];
        c.pos += n;
        return s;
    }
};

/// Decode a §5.1 integer whose first byte (already consumed) is `first`.
/// Values are capped at 2^32-1; anything larger — including overlong
/// zero-padded continuations — is `error.IntegerOverflow`.
fn readInt(c: *Cursor, first: u8, prefix_bits: u4) DecodeError!u64 {
    const max_prefix: u64 = (@as(u64, 1) << prefix_bits) - 1;
    var value: u64 = first & @as(u8, @intCast(max_prefix));
    if (value < max_prefix) return value;
    var shift: u6 = 0;
    while (true) {
        const b = try c.take();
        if (shift >= 32) return error.IntegerOverflow;
        value += @as(u64, b & 0x7f) << shift;
        if (value > max_int) return error.IntegerOverflow;
        if (b & 0x80 == 0) return value;
        shift += 7;
    }
}

// ── Appendix B canonical Huffman code ───────────────────────────────────────

const HuffCode = struct { code: u32, len: u6 };

/// RFC 7541 Appendix B: code for every octet 0–255 plus EOS (index 256).
const huff_codes = [257]HuffCode{
    .{ .code = 0x1ff8, .len = 13 },     .{ .code = 0x7fffd8, .len = 23 },
    .{ .code = 0xfffffe2, .len = 28 },  .{ .code = 0xfffffe3, .len = 28 },
    .{ .code = 0xfffffe4, .len = 28 },  .{ .code = 0xfffffe5, .len = 28 },
    .{ .code = 0xfffffe6, .len = 28 },  .{ .code = 0xfffffe7, .len = 28 },
    .{ .code = 0xfffffe8, .len = 28 },  .{ .code = 0xffffea, .len = 24 },
    .{ .code = 0x3ffffffc, .len = 30 }, .{ .code = 0xfffffe9, .len = 28 },
    .{ .code = 0xfffffea, .len = 28 },  .{ .code = 0x3ffffffd, .len = 30 },
    .{ .code = 0xfffffeb, .len = 28 },  .{ .code = 0xfffffec, .len = 28 },
    .{ .code = 0xfffffed, .len = 28 },  .{ .code = 0xfffffee, .len = 28 },
    .{ .code = 0xfffffef, .len = 28 },  .{ .code = 0xffffff0, .len = 28 },
    .{ .code = 0xffffff1, .len = 28 },  .{ .code = 0xffffff2, .len = 28 },
    .{ .code = 0x3ffffffe, .len = 30 }, .{ .code = 0xffffff3, .len = 28 },
    .{ .code = 0xffffff4, .len = 28 },  .{ .code = 0xffffff5, .len = 28 },
    .{ .code = 0xffffff6, .len = 28 },  .{ .code = 0xffffff7, .len = 28 },
    .{ .code = 0xffffff8, .len = 28 },  .{ .code = 0xffffff9, .len = 28 },
    .{ .code = 0xffffffa, .len = 28 },  .{ .code = 0xffffffb, .len = 28 },
    .{ .code = 0x14, .len = 6 },        .{ .code = 0x3f8, .len = 10 },
    .{ .code = 0x3f9, .len = 10 },      .{ .code = 0xffa, .len = 12 },
    .{ .code = 0x1ff9, .len = 13 },     .{ .code = 0x15, .len = 6 },
    .{ .code = 0xf8, .len = 8 },        .{ .code = 0x7fa, .len = 11 },
    .{ .code = 0x3fa, .len = 10 },      .{ .code = 0x3fb, .len = 10 },
    .{ .code = 0xf9, .len = 8 },        .{ .code = 0x7fb, .len = 11 },
    .{ .code = 0xfa, .len = 8 },        .{ .code = 0x16, .len = 6 },
    .{ .code = 0x17, .len = 6 },        .{ .code = 0x18, .len = 6 },
    .{ .code = 0x0, .len = 5 },         .{ .code = 0x1, .len = 5 },
    .{ .code = 0x2, .len = 5 },         .{ .code = 0x19, .len = 6 },
    .{ .code = 0x1a, .len = 6 },        .{ .code = 0x1b, .len = 6 },
    .{ .code = 0x1c, .len = 6 },        .{ .code = 0x1d, .len = 6 },
    .{ .code = 0x1e, .len = 6 },        .{ .code = 0x1f, .len = 6 },
    .{ .code = 0x5c, .len = 7 },        .{ .code = 0xfb, .len = 8 },
    .{ .code = 0x7ffc, .len = 15 },     .{ .code = 0x20, .len = 6 },
    .{ .code = 0xffb, .len = 12 },      .{ .code = 0x3fc, .len = 10 },
    .{ .code = 0x1ffa, .len = 13 },     .{ .code = 0x21, .len = 6 },
    .{ .code = 0x5d, .len = 7 },        .{ .code = 0x5e, .len = 7 },
    .{ .code = 0x5f, .len = 7 },        .{ .code = 0x60, .len = 7 },
    .{ .code = 0x61, .len = 7 },        .{ .code = 0x62, .len = 7 },
    .{ .code = 0x63, .len = 7 },        .{ .code = 0x64, .len = 7 },
    .{ .code = 0x65, .len = 7 },        .{ .code = 0x66, .len = 7 },
    .{ .code = 0x67, .len = 7 },        .{ .code = 0x68, .len = 7 },
    .{ .code = 0x69, .len = 7 },        .{ .code = 0x6a, .len = 7 },
    .{ .code = 0x6b, .len = 7 },        .{ .code = 0x6c, .len = 7 },
    .{ .code = 0x6d, .len = 7 },        .{ .code = 0x6e, .len = 7 },
    .{ .code = 0x6f, .len = 7 },        .{ .code = 0x70, .len = 7 },
    .{ .code = 0x71, .len = 7 },        .{ .code = 0x72, .len = 7 },
    .{ .code = 0xfc, .len = 8 },        .{ .code = 0x73, .len = 7 },
    .{ .code = 0xfd, .len = 8 },        .{ .code = 0x1ffb, .len = 13 },
    .{ .code = 0x7fff0, .len = 19 },    .{ .code = 0x1ffc, .len = 13 },
    .{ .code = 0x3ffc, .len = 14 },     .{ .code = 0x22, .len = 6 },
    .{ .code = 0x7ffd, .len = 15 },     .{ .code = 0x3, .len = 5 },
    .{ .code = 0x23, .len = 6 },        .{ .code = 0x4, .len = 5 },
    .{ .code = 0x24, .len = 6 },        .{ .code = 0x5, .len = 5 },
    .{ .code = 0x25, .len = 6 },        .{ .code = 0x26, .len = 6 },
    .{ .code = 0x27, .len = 6 },        .{ .code = 0x6, .len = 5 },
    .{ .code = 0x74, .len = 7 },        .{ .code = 0x75, .len = 7 },
    .{ .code = 0x28, .len = 6 },        .{ .code = 0x29, .len = 6 },
    .{ .code = 0x2a, .len = 6 },        .{ .code = 0x7, .len = 5 },
    .{ .code = 0x2b, .len = 6 },        .{ .code = 0x76, .len = 7 },
    .{ .code = 0x2c, .len = 6 },        .{ .code = 0x8, .len = 5 },
    .{ .code = 0x9, .len = 5 },         .{ .code = 0x2d, .len = 6 },
    .{ .code = 0x77, .len = 7 },        .{ .code = 0x78, .len = 7 },
    .{ .code = 0x79, .len = 7 },        .{ .code = 0x7a, .len = 7 },
    .{ .code = 0x7b, .len = 7 },        .{ .code = 0x7ffe, .len = 15 },
    .{ .code = 0x7fc, .len = 11 },      .{ .code = 0x3ffd, .len = 14 },
    .{ .code = 0x1ffd, .len = 13 },     .{ .code = 0xffffffc, .len = 28 },
    .{ .code = 0xfffe6, .len = 20 },    .{ .code = 0x3fffd2, .len = 22 },
    .{ .code = 0xfffe7, .len = 20 },    .{ .code = 0xfffe8, .len = 20 },
    .{ .code = 0x3fffd3, .len = 22 },   .{ .code = 0x3fffd4, .len = 22 },
    .{ .code = 0x3fffd5, .len = 22 },   .{ .code = 0x7fffd9, .len = 23 },
    .{ .code = 0x3fffd6, .len = 22 },   .{ .code = 0x7fffda, .len = 23 },
    .{ .code = 0x7fffdb, .len = 23 },   .{ .code = 0x7fffdc, .len = 23 },
    .{ .code = 0x7fffdd, .len = 23 },   .{ .code = 0x7fffde, .len = 23 },
    .{ .code = 0xffffeb, .len = 24 },   .{ .code = 0x7fffdf, .len = 23 },
    .{ .code = 0xffffec, .len = 24 },   .{ .code = 0xffffed, .len = 24 },
    .{ .code = 0x3fffd7, .len = 22 },   .{ .code = 0x7fffe0, .len = 23 },
    .{ .code = 0xffffee, .len = 24 },   .{ .code = 0x7fffe1, .len = 23 },
    .{ .code = 0x7fffe2, .len = 23 },   .{ .code = 0x7fffe3, .len = 23 },
    .{ .code = 0x7fffe4, .len = 23 },   .{ .code = 0x1fffdc, .len = 21 },
    .{ .code = 0x3fffd8, .len = 22 },   .{ .code = 0x7fffe5, .len = 23 },
    .{ .code = 0x3fffd9, .len = 22 },   .{ .code = 0x7fffe6, .len = 23 },
    .{ .code = 0x7fffe7, .len = 23 },   .{ .code = 0xffffef, .len = 24 },
    .{ .code = 0x3fffda, .len = 22 },   .{ .code = 0x1fffdd, .len = 21 },
    .{ .code = 0xfffe9, .len = 20 },    .{ .code = 0x3fffdb, .len = 22 },
    .{ .code = 0x3fffdc, .len = 22 },   .{ .code = 0x7fffe8, .len = 23 },
    .{ .code = 0x7fffe9, .len = 23 },   .{ .code = 0x1fffde, .len = 21 },
    .{ .code = 0x7fffea, .len = 23 },   .{ .code = 0x3fffdd, .len = 22 },
    .{ .code = 0x3fffde, .len = 22 },   .{ .code = 0xfffff0, .len = 24 },
    .{ .code = 0x1fffdf, .len = 21 },   .{ .code = 0x3fffdf, .len = 22 },
    .{ .code = 0x7fffeb, .len = 23 },   .{ .code = 0x7fffec, .len = 23 },
    .{ .code = 0x1fffe0, .len = 21 },   .{ .code = 0x1fffe1, .len = 21 },
    .{ .code = 0x3fffe0, .len = 22 },   .{ .code = 0x1fffe2, .len = 21 },
    .{ .code = 0x7fffed, .len = 23 },   .{ .code = 0x3fffe1, .len = 22 },
    .{ .code = 0x7fffee, .len = 23 },   .{ .code = 0x7fffef, .len = 23 },
    .{ .code = 0xfffea, .len = 20 },    .{ .code = 0x3fffe2, .len = 22 },
    .{ .code = 0x3fffe3, .len = 22 },   .{ .code = 0x3fffe4, .len = 22 },
    .{ .code = 0x7ffff0, .len = 23 },   .{ .code = 0x3fffe5, .len = 22 },
    .{ .code = 0x3fffe6, .len = 22 },   .{ .code = 0x7ffff1, .len = 23 },
    .{ .code = 0x3ffffe0, .len = 26 },  .{ .code = 0x3ffffe1, .len = 26 },
    .{ .code = 0xfffeb, .len = 20 },    .{ .code = 0x7fff1, .len = 19 },
    .{ .code = 0x3fffe7, .len = 22 },   .{ .code = 0x7ffff2, .len = 23 },
    .{ .code = 0x3fffe8, .len = 22 },   .{ .code = 0x1ffffec, .len = 25 },
    .{ .code = 0x3ffffe2, .len = 26 },  .{ .code = 0x3ffffe3, .len = 26 },
    .{ .code = 0x3ffffe4, .len = 26 },  .{ .code = 0x7ffffde, .len = 27 },
    .{ .code = 0x7ffffdf, .len = 27 },  .{ .code = 0x3ffffe5, .len = 26 },
    .{ .code = 0xfffff1, .len = 24 },   .{ .code = 0x1ffffed, .len = 25 },
    .{ .code = 0x7fff2, .len = 19 },    .{ .code = 0x1fffe3, .len = 21 },
    .{ .code = 0x3ffffe6, .len = 26 },  .{ .code = 0x7ffffe0, .len = 27 },
    .{ .code = 0x7ffffe1, .len = 27 },  .{ .code = 0x3ffffe7, .len = 26 },
    .{ .code = 0x7ffffe2, .len = 27 },  .{ .code = 0xfffff2, .len = 24 },
    .{ .code = 0x1fffe4, .len = 21 },   .{ .code = 0x1fffe5, .len = 21 },
    .{ .code = 0x3ffffe8, .len = 26 },  .{ .code = 0x3ffffe9, .len = 26 },
    .{ .code = 0xffffffd, .len = 28 },  .{ .code = 0x7ffffe3, .len = 27 },
    .{ .code = 0x7ffffe4, .len = 27 },  .{ .code = 0x7ffffe5, .len = 27 },
    .{ .code = 0xfffec, .len = 20 },    .{ .code = 0xfffff3, .len = 24 },
    .{ .code = 0xfffed, .len = 20 },    .{ .code = 0x1fffe6, .len = 21 },
    .{ .code = 0x3fffe9, .len = 22 },   .{ .code = 0x1fffe7, .len = 21 },
    .{ .code = 0x1fffe8, .len = 21 },   .{ .code = 0x7ffff3, .len = 23 },
    .{ .code = 0x3fffea, .len = 22 },   .{ .code = 0x3fffeb, .len = 22 },
    .{ .code = 0x1ffffee, .len = 25 },  .{ .code = 0x1ffffef, .len = 25 },
    .{ .code = 0xfffff4, .len = 24 },   .{ .code = 0xfffff5, .len = 24 },
    .{ .code = 0x3ffffea, .len = 26 },  .{ .code = 0x7ffff4, .len = 23 },
    .{ .code = 0x3ffffeb, .len = 26 },  .{ .code = 0x7ffffe6, .len = 27 },
    .{ .code = 0x3ffffec, .len = 26 },  .{ .code = 0x3ffffed, .len = 26 },
    .{ .code = 0x7ffffe7, .len = 27 },  .{ .code = 0x7ffffe8, .len = 27 },
    .{ .code = 0x7ffffe9, .len = 27 },  .{ .code = 0x7ffffea, .len = 27 },
    .{ .code = 0x7ffffeb, .len = 27 },  .{ .code = 0xffffffe, .len = 28 },
    .{ .code = 0x7ffffec, .len = 27 },  .{ .code = 0x7ffffed, .len = 27 },
    .{ .code = 0x7ffffee, .len = 27 },  .{ .code = 0x7ffffef, .len = 27 },
    .{ .code = 0x7fffff0, .len = 27 },  .{ .code = 0x3ffffee, .len = 26 },
    .{ .code = 0x3fffffff, .len = 30 },
};

const eos_symbol: u16 = 256;

/// Binary decode tree built at comptime from `huff_codes`. Node 0 is the
/// root; `next[bit] == 0` means "no child" (never hit for a complete code);
/// `sym >= 0` marks a leaf.
const HuffNode = struct { next: [2]u16, sym: i16 };

const huff_tree: [513]HuffNode = buildHuffTree();

fn buildHuffTree() [513]HuffNode {
    @setEvalBranchQuota(200_000);
    var nodes = @as([513]HuffNode, @splat(.{ .next = .{ 0, 0 }, .sym = -1 }));
    var n_nodes: u16 = 1;
    for (huff_codes, 0..) |hc, sym| {
        var node: u16 = 0;
        var pos: u6 = hc.len;
        while (pos > 0) {
            pos -= 1;
            const bit: u1 = @intCast((hc.code >> pos) & 1);
            var child = nodes[node].next[bit];
            if (child == 0) {
                child = n_nodes;
                nodes[node].next[bit] = child;
                n_nodes += 1;
            } else if (nodes[child].sym >= 0) {
                @compileError("huffman table conflict: code is not prefix-free");
            }
            if (pos == 0) {
                if (nodes[child].next[0] != 0 or nodes[child].next[1] != 0)
                    @compileError("huffman table conflict: code is not prefix-free");
                nodes[child].sym = @intCast(sym);
            }
            node = child;
        }
    }
    if (n_nodes != 513) @compileError("huffman table incomplete");
    return nodes;
}

/// Encoded length in octets of `s` under the Appendix B code.
fn huffmanEncodedLen(s: []const u8) usize {
    var bits: usize = 0;
    for (s) |b| bits += huff_codes[b].len;
    return (bits + 7) / 8;
}

/// Huffman-encode `s`, padding the final partial octet with EOS-prefix ones.
/// `out` must have `huffmanEncodedLen(s)` octets of unused capacity: the
/// length is known before the first octet is written, so the encoder
/// reserves once rather than checking on every octet.
fn huffmanEncodeAssumeCapacity(out: *std.ArrayList(u8), s: []const u8) void {
    var acc: u64 = 0;
    var nbits: u6 = 0;
    for (s) |b| {
        const hc = huff_codes[b];
        acc = (acc << hc.len) | hc.code;
        nbits += hc.len;
        while (nbits >= 8) {
            nbits -= 8;
            out.appendAssumeCapacity(@truncate(acc >> nbits));
        }
    }
    if (nbits > 0) {
        const byte: u8 = @truncate((acc << @intCast(8 - @as(u4, @intCast(nbits)))) |
            (@as(u64, 0xff) >> nbits));
        out.appendAssumeCapacity(byte);
    }
}

fn huffmanEncode(gpa: Allocator, out: *std.ArrayList(u8), s: []const u8) Allocator.Error!void {
    try out.ensureUnusedCapacity(gpa, huffmanEncodedLen(s));
    huffmanEncodeAssumeCapacity(out, s);
}

/// Huffman-decode `input` into a fresh allocation, enforcing the §5.2
/// EOS/padding rules and capping the output at `limit` octets
/// (`error.HeaderListTooLarge` beyond — the decompression-bomb guard).
fn huffmanDecodeAlloc(gpa: Allocator, input: []const u8, limit: usize) DecodeError![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    _ = try huffmanDecodeAppend(gpa, &out, input, limit);
    return out.toOwnedSlice(gpa);
}

// ── table-driven decode: 4 bits per step ────────────────────────────────────
//
// The shortest Appendix B code is 5 bits, so a 4-bit step can complete at
// most one symbol (checked at comptime while the table is built). One step
// is then a single load: `huff_dtable[state][nibble]` says which symbol (if
// any) completed, whether the step ran into the explicit-EOS error, and
// which tree node the walk stands on at the nibble boundary — the state for
// the next step. Both tables are derived from the same `huff_tree` the
// bit-walk reference uses, so they cannot drift from the RFC data (and a
// differential fuzz harness at the bottom of this file holds the two
// decoders equal on arbitrary bytes).

const HuffStep = struct { next: u16, sym: i16 };
/// `next` value marking a step that completed the EOS symbol — a decoding
/// error per §5.2 (also used to poison the rows of leaf-node states, which
/// a correct walk can never stand on at a boundary).
const huff_step_fail = std.math.maxInt(u16);

const huff_dtable: [513][16]HuffStep = blk: {
    @setEvalBranchQuota(2_000_000);
    var table: [513][16]HuffStep = undefined;
    for (0..513) |state| {
        for (0..16) |nibble| {
            table[state][nibble] = .{ .next = huff_step_fail, .sym = -1 };
            if (huff_tree[state].sym >= 0 and state != 0) continue; // leaf: poisoned row
            var node: u16 = @intCast(state);
            var sym: i16 = -1;
            var ok = true;
            var bit_i: u3 = 4;
            while (bit_i > 0) {
                bit_i -= 1;
                const bit: u1 = @intCast((nibble >> bit_i) & 1);
                const child = huff_tree[node].next[bit];
                if (child == 0) @compileError("huffman table incomplete"); // complete code: never
                if (huff_tree[child].sym >= 0) {
                    if (huff_tree[child].sym == eos_symbol) {
                        ok = false; // explicit EOS: the whole step is an error
                        break;
                    }
                    if (sym >= 0) @compileError("two symbols in one nibble: shortest code < 5 bits?");
                    sym = huff_tree[child].sym;
                    node = 0;
                } else {
                    node = child;
                }
            }
            if (ok) table[state][nibble] = .{ .next = node, .sym = sym };
        }
    }
    break :blk table;
};

/// Per-node walk position: how many bits deep the node is, and whether the
/// path to it is all ones (an EOS prefix) — exactly the two facts the §5.2
/// padding rule needs about the final state.
const HuffMeta = struct { depth: u8, all_ones: bool };
const huff_meta: [513]HuffMeta = blk: {
    @setEvalBranchQuota(200_000);
    var meta: [513]HuffMeta = @splat(.{ .depth = 0, .all_ones = true });
    // BFS from the root: every node's path facts derive from its parent's.
    var queue: [513]u16 = undefined;
    queue[0] = 0;
    var head: usize = 0;
    var tail: usize = 1;
    while (head < tail) {
        const node = queue[head];
        head += 1;
        for (huff_tree[node].next, 0..) |child, bit| {
            if (child == 0) continue;
            meta[child] = .{
                .depth = meta[node].depth + 1,
                .all_ones = meta[node].all_ones and bit == 1,
            };
            if (huff_tree[child].sym < 0) {
                queue[tail] = child;
                tail += 1;
            }
        }
    }
    break :blk meta;
};

/// Huffman-decode `input` onto the end of `out`, under the same rules;
/// returns how many octets were appended.
fn huffmanDecodeAppend(gpa: Allocator, out: *std.ArrayList(u8), input: []const u8, limit: usize) DecodeError!usize {
    const start = out.items.len;
    // Decoded output can't exceed 8/5 of the input (shortest code, 5 bits);
    // reserving it up front makes the per-symbol append branch-free. The
    // reservation is capped by the limit the caller enforces anyway.
    try zeroize.ensureUnusedCapacityWiped(gpa, out, @min(limit +| 1, (input.len * 8) / 5 + 1));
    var node: u16 = 0;
    for (input) |byte| {
        const hi = huff_dtable[node][byte >> 4];
        if (hi.next == huff_step_fail) return error.HuffmanError;
        if (hi.sym >= 0) {
            if (out.items.len - start >= limit) return error.HeaderListTooLarge;
            out.appendAssumeCapacity(@intCast(hi.sym));
        }
        const lo = huff_dtable[hi.next][byte & 0xf];
        if (lo.next == huff_step_fail) return error.HuffmanError;
        if (lo.sym >= 0) {
            if (out.items.len - start >= limit) return error.HeaderListTooLarge;
            out.appendAssumeCapacity(@intCast(lo.sym));
        }
        node = lo.next;
    }
    // §5.2: padding must be a prefix of EOS (all ones), at most 7 bits.
    if (node != 0 and (huff_meta[node].depth > 7 or !huff_meta[node].all_ones)) return error.HuffmanError;
    return out.items.len - start;
}

/// The original bit-walk decoder, kept as the differential-testing
/// reference for `huff_dtable` (see the fuzz harness at the bottom): both
/// derive from `huff_tree`, but this one applies the §5.2 rules bit by bit,
/// the way the RFC states them.
fn huffmanDecodeBitwalk(gpa: Allocator, out: *std.ArrayList(u8), input: []const u8, limit: usize) DecodeError!usize {
    const start = out.items.len;
    var node: u16 = 0;
    var depth: u8 = 0; // bits consumed since the last symbol boundary
    var all_ones = true;
    for (input) |byte| {
        var bit_i: u4 = 8;
        while (bit_i > 0) {
            bit_i -= 1;
            const bit: u1 = @intCast((byte >> @intCast(bit_i)) & 1);
            const child = huff_tree[node].next[bit];
            if (child == 0) return error.HuffmanError; // unreachable for a complete code
            if (huff_tree[child].sym >= 0) {
                const sym: u16 = @intCast(huff_tree[child].sym);
                // §5.2: an explicitly encoded EOS is a decoding error.
                if (sym == eos_symbol) return error.HuffmanError;
                if (out.items.len - start >= limit) return error.HeaderListTooLarge;
                try out.append(gpa, @intCast(sym));
                node = 0;
                depth = 0;
                all_ones = true;
            } else {
                node = child;
                depth += 1;
                if (bit == 0) all_ones = false;
            }
        }
    }
    // §5.2: padding must be a prefix of EOS (all ones), at most 7 bits.
    if (node != 0 and (depth > 7 or !all_ones)) return error.HuffmanError;
    return out.items.len - start;
}

// ── Appendix A static table ─────────────────────────────────────────────────

const StaticEntry = struct { name: []const u8, value: []const u8 };

/// Name -> the RFC index of the first static entry carrying it, and how
/// many consecutive entries do (Appendix A lists the entries that share a
/// name together: `:status` is 8..14, `:method` 2..3). An encoder lookup is
/// then one map probe and at most seven value compares, where it used to
/// walk all 61 entries twice per field -- measured at 850 instructions per
/// field even when every field was an indexed hit.
const StaticNameRun = struct { first: u8, count: u8 };
const static_names = blk: {
    var kvs: [static_table.len]struct { []const u8, StaticNameRun } = undefined;
    var n: usize = 0;
    var i: usize = 0;
    while (i < static_table.len) {
        const name = static_table[i].name;
        var j = i;
        while (j < static_table.len and std.mem.eql(u8, static_table[j].name, name)) j += 1;
        kvs[n] = .{ name, .{ .first = @intCast(i + 1), .count = @intCast(j - i) } };
        n += 1;
        i = j;
    }
    break :blk std.StaticStringMap(StaticNameRun).initComptime(kvs[0..n]);
};

/// RFC 7541 Appendix A: the 61 static entries. The array is 0-based;
/// RFC index `i` lives at `static_table[i - 1]`.
const static_table = [61]StaticEntry{
    .{ .name = ":authority", .value = "" },
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":method", .value = "POST" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":path", .value = "/index.html" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":status", .value = "200" },
    .{ .name = ":status", .value = "204" },
    .{ .name = ":status", .value = "206" },
    .{ .name = ":status", .value = "304" },
    .{ .name = ":status", .value = "400" },
    .{ .name = ":status", .value = "404" },
    .{ .name = ":status", .value = "500" },
    .{ .name = "accept-charset", .value = "" },
    .{ .name = "accept-encoding", .value = "gzip, deflate" },
    .{ .name = "accept-language", .value = "" },
    .{ .name = "accept-ranges", .value = "" },
    .{ .name = "accept", .value = "" },
    .{ .name = "access-control-allow-origin", .value = "" },
    .{ .name = "age", .value = "" },
    .{ .name = "allow", .value = "" },
    .{ .name = "authorization", .value = "" },
    .{ .name = "cache-control", .value = "" },
    .{ .name = "content-disposition", .value = "" },
    .{ .name = "content-encoding", .value = "" },
    .{ .name = "content-language", .value = "" },
    .{ .name = "content-length", .value = "" },
    .{ .name = "content-location", .value = "" },
    .{ .name = "content-range", .value = "" },
    .{ .name = "content-type", .value = "" },
    .{ .name = "cookie", .value = "" },
    .{ .name = "date", .value = "" },
    .{ .name = "etag", .value = "" },
    .{ .name = "expect", .value = "" },
    .{ .name = "expires", .value = "" },
    .{ .name = "from", .value = "" },
    .{ .name = "host", .value = "" },
    .{ .name = "if-match", .value = "" },
    .{ .name = "if-modified-since", .value = "" },
    .{ .name = "if-none-match", .value = "" },
    .{ .name = "if-range", .value = "" },
    .{ .name = "if-unmodified-since", .value = "" },
    .{ .name = "last-modified", .value = "" },
    .{ .name = "link", .value = "" },
    .{ .name = "location", .value = "" },
    .{ .name = "max-forwards", .value = "" },
    .{ .name = "proxy-authenticate", .value = "" },
    .{ .name = "proxy-authorization", .value = "" },
    .{ .name = "range", .value = "" },
    .{ .name = "referer", .value = "" },
    .{ .name = "refresh", .value = "" },
    .{ .name = "retry-after", .value = "" },
    .{ .name = "server", .value = "" },
    .{ .name = "set-cookie", .value = "" },
    .{ .name = "strict-transport-security", .value = "" },
    .{ .name = "transfer-encoding", .value = "" },
    .{ .name = "user-agent", .value = "" },
    .{ .name = "vary", .value = "" },
    .{ .name = "via", .value = "" },
    .{ .name = "www-authenticate", .value = "" },
};

// ── §2.3.2 / §4 dynamic table ───────────────────────────────────────────────

/// §4.1: per-entry overhead added to `name.len + value.len`.
const entry_overhead: usize = 32;

const DynamicTable = struct {
    /// `entries.items[len - 1]` is the newest (dynamic index 1).
    entries: std.ArrayList(TableEntry) = .empty,
    /// Sum of entry sizes (§4.1).
    size: usize = 0,
    /// Current maximum (§4.2); insertions evict down to this.
    max_size: usize,
    /// Number of entries evicted so far. Entry `entries.items[j]` has the
    /// sequence number `evicted + j`; dynamic index `i` (1 = newest) is the
    /// entry with sequence `evicted + len - i`, so a sequence number is a
    /// stable name for an entry across inserts and evictions (§2.3.3 shifts
    /// every index on an insert; sequences do not).
    evicted: u64 = 0,
    /// Encoder side only: `name_index` / `pair_index` map a hash of the
    /// entry's name / of (name, value) to the sequence of the NEWEST entry with
    /// that hash, which is the one a newest-first scan would meet first. The
    /// decoder addresses by index and never searches, so it keeps `indexed`
    /// false and pays nothing.
    indexed: bool = false,
    name_index: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    pair_index: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    /// Keys removed from each index since it was last rehashed (`forget`).
    name_removed: u32 = 0,
    pair_removed: u32 = 0,

    /// `name ++ value` in a single allocation, split at `name_len` — one
    /// alloc and one free per entry instead of two, and the compare the
    /// encoder's search runs walks adjacent bytes.
    const TableEntry = struct {
        buf: []u8,
        name_len: usize,
        /// `hashName` / `hashPair` of this entry; 0 unless the table is `indexed`.
        name_hash: u64 = 0,
        pair_hash: u64 = 0,

        fn name(e: TableEntry) []const u8 {
            return e.buf[0..e.name_len];
        }
        fn value(e: TableEntry) []const u8 {
            return e.buf[e.name_len..];
        }
    };

    fn hashName(name: []const u8) u64 {
        return std.hash.Wyhash.hash(0, name);
    }

    /// `name_hash` seeds the value hash, so (name, value) splits that share
    /// a concatenation ("ab"+"c" / "a"+"bc") hash apart.
    fn hashPair(name_hash: u64, value: []const u8) u64 {
        return std.hash.Wyhash.hash(name_hash, value);
    }

    fn entrySize(name: []const u8, value: []const u8) usize {
        return name.len + value.len + entry_overhead;
    }

    fn deinit(t: *DynamicTable, gpa: Allocator) void {
        for (t.entries.items) |e| {
            zeroize.zeroize(e.buf);
            gpa.free(e.buf);
        }
        t.entries.deinit(gpa);
        t.name_index.deinit(gpa);
        t.pair_index.deinit(gpa);
        t.* = undefined;
    }

    fn count(t: *const DynamicTable) usize {
        return t.entries.items.len;
    }

    /// Dynamic index `i` (1 = newest), or null when out of range.
    fn get(t: *const DynamicTable, i: usize) ?TableEntry {
        if (i == 0 or i > t.entries.items.len) return null;
        return t.entries.items[t.entries.items.len - i];
    }

    /// The entry with sequence number `seq` (must be live).
    fn bySeq(t: *const DynamicTable, seq: u64) TableEntry {
        return t.entries.items[@intCast(seq - t.evicted)];
    }

    /// Dynamic index (1 = newest) of the live entry with sequence `seq`.
    fn indexOfSeq(t: *const DynamicTable, seq: u64) usize {
        return @intCast(t.evicted + t.entries.items.len - seq);
    }

    /// Drop `hash` from an index. std's map leaves a tombstone where an entry
    /// was removed and never rehashes by itself, so under a long churn of
    /// header values every miss would walk the whole index: rehash in place
    /// once an eighth of the capacity was removed.
    fn forget(map: *std.AutoHashMapUnmanaged(u64, u64), removed: *u32, hash: u64) void {
        if (!map.remove(hash)) return;
        removed.* += 1;
        if (removed.* <= map.capacity() / 8) return;
        map.rehash(std.hash_map.AutoContext(u64){});
        removed.* = 0;
    }

    fn evictOldest(t: *DynamicTable, gpa: Allocator) void {
        const e = t.entries.orderedRemove(0);
        if (t.indexed) {
            // The oldest entry can be the newest of its hash only when it is
            // the last one left with that hash; otherwise the map already
            // points at a newer entry and stays.
            if (t.name_index.get(e.name_hash) == t.evicted) forget(&t.name_index, &t.name_removed, e.name_hash);
            if (t.pair_index.get(e.pair_hash) == t.evicted) forget(&t.pair_index, &t.pair_removed, e.pair_hash);
        }
        t.evicted += 1;
        t.size -= e.buf.len + entry_overhead;
        zeroize.zeroize(e.buf);
        gpa.free(e.buf);
    }

    /// §4.3: lower the maximum and evict until the table fits.
    fn setMaxSize(t: *DynamicTable, gpa: Allocator, new_max: usize) void {
        t.max_size = new_max;
        while (t.size > t.max_size) t.evictOldest(gpa);
    }

    /// §4.4: insert (duping name/value), evicting from the oldest end. An
    /// entry larger than the whole table empties it and is not inserted —
    /// that is not an error.
    fn add(t: *DynamicTable, gpa: Allocator, name: []const u8, value: []const u8) Allocator.Error!void {
        const esize = entrySize(name, value);
        if (esize > t.max_size) {
            while (t.entries.items.len > 0) t.evictOldest(gpa);
            return;
        }
        while (t.size + esize > t.max_size) t.evictOldest(gpa);
        const buf = try gpa.alloc(u8, name.len + value.len);
        errdefer {
            zeroize.zeroize(buf);
            gpa.free(buf);
        }
        @memcpy(buf[0..name.len], name);
        @memcpy(buf[name.len..], value);
        var entry: TableEntry = .{ .buf = buf, .name_len = name.len };
        if (t.indexed) {
            // Reserve first: nothing below may fail once the entry is in.
            try t.name_index.ensureUnusedCapacity(gpa, 1);
            try t.pair_index.ensureUnusedCapacity(gpa, 1);
            entry.name_hash = hashName(name);
            entry.pair_hash = hashPair(entry.name_hash, value);
        }
        try t.entries.append(gpa, entry);
        if (t.indexed) {
            const seq = t.evicted + t.entries.items.len - 1;
            t.name_index.putAssumeCapacity(entry.name_hash, seq);
            t.pair_index.putAssumeCapacity(entry.pair_hash, seq);
        }
        t.size += esize;
    }

    /// Combined-address-space lookup (§2.3.3): 1..61 static, 62.. dynamic.
    fn lookup(t: *const DynamicTable, index: u64) ?StaticEntry {
        if (index == 0) return null;
        if (index <= static_table.len) return static_table[@intCast(index - 1)];
        const e = t.get(@intCast(index - static_table.len)) orelse return null;
        return .{ .name = e.name(), .value = e.value() };
    }
};

// ── Decoder ─────────────────────────────────────────────────────────────────

/// HPACK decoder: owns the receiving side's dynamic table. One decoder per
/// HTTP/2 connection; feed it every header block in connection order.
pub const Decoder = struct {
    gpa: Allocator,
    table: DynamicTable,
    /// Ceiling for §6.3 size updates — our SETTINGS_HEADER_TABLE_SIZE.
    settings_max_table_size: usize,
    /// Decompression-bomb guard: cap on one decoded list's total size
    /// (name.len + value.len + 32 per field).
    max_header_list_size: usize,

    pub const Options = struct {
        /// The SETTINGS_HEADER_TABLE_SIZE we advertised to the peer: both
        /// the initial dynamic-table maximum and the ceiling any §6.3 size
        /// update may set. Clamped to `max_table_size_limit` (1 MiB).
        max_table_size: usize = default_max_table_size,
        /// Maximum decoded header-list size accepted from the peer.
        max_header_list_size: usize = default_max_header_list_size,
    };

    pub fn init(gpa: Allocator, options: Options) Decoder {
        const max_table = @min(options.max_table_size, max_table_size_limit);
        return .{
            .gpa = gpa,
            .table = .{ .max_size = max_table },
            .settings_max_table_size = max_table,
            .max_header_list_size = options.max_header_list_size,
        };
    }

    pub fn deinit(d: *Decoder) void {
        d.table.deinit(d.gpa);
        d.* = undefined;
    }

    /// Lower/raise our advertised SETTINGS_HEADER_TABLE_SIZE. Lowering also
    /// shrinks the live table immediately so memory is bounded even before
    /// the peer acknowledges with a §6.3 update.
    /// `new_max` is clamped to `max_table_size_limit` (1 MiB).
    pub fn setMaxTableSize(d: *Decoder, requested_max: usize) void {
        const new_max = @min(requested_max, max_table_size_limit);
        d.settings_max_table_size = new_max;
        if (new_max < d.table.max_size) d.table.setMaxSize(d.gpa, new_max);
    }

    /// Decode one complete header block. The returned list owns all its
    /// strings — free with `HeaderList.deinit`. On any error the dynamic
    /// table may have been partially updated; per RFC 7541 §2.2 / RFC 7540
    /// §4.3 a decoding error is a connection error, so the decoder must not
    /// be reused afterwards.
    /// A field while its block is being decoded: offsets into the block's
    /// string storage, which may still move as it grows. The slices are cut
    /// once the storage is final.
    const Span = struct {
        name_off: usize,
        name_len: usize,
        value_off: usize,
        value_len: usize,
        sensitive: bool,
    };

    pub fn decodeBlock(d: *Decoder, block: []const u8) DecodeError!HeaderList {
        var c: Cursor = .{ .buf = block };
        // Every name and value of the block lands in `storage`, indexed
        // fields copied from the tables and literals decoded straight into
        // it -- two allocations per block instead of two per field.
        // Both lists start at a size the block itself implies rather than at
        // zero: growing from empty is three or four allocate-copy-free rounds
        // per block, all of them on the request's hot path. A field costs at
        // least one octet of block, and its decoded name and value are a few
        // times the indexed reference that stood for them.
        var storage: std.ArrayList(u8) = try .initCapacity(d.gpa, block.len * 4 + 64);
        errdefer {
            zeroize.zeroize(storage.allocatedSlice());
            storage.deinit(d.gpa);
        }
        var spans: std.ArrayList(Span) = try .initCapacity(d.gpa, @min(block.len, 16));
        defer spans.deinit(d.gpa);

        var list_size: usize = 0;
        var seen_field = false;
        while (!c.done()) {
            const first = try c.take();
            if (first & 0x80 != 0) {
                // §6.1 indexed header field.
                const index = try readInt(&c, first, 7);
                const e = d.table.lookup(index) orelse return error.InvalidHpack;
                try d.appendField(&storage, &spans, &list_size, e.name, e.value, false);
                seen_field = true;
            } else if (first & 0x40 != 0) {
                // §6.2.1 literal with incremental indexing. The table takes
                // its copy from `storage`, after the field is in it: a name
                // looked up in the dynamic table is a slice the table's own
                // eviction could free.
                const span = try d.readNameValue(&c, first, 6, &storage, &spans, &list_size, false);
                try d.table.add(
                    d.gpa,
                    storage.items[span.name_off..][0..span.name_len],
                    storage.items[span.value_off..][0..span.value_len],
                );
                seen_field = true;
            } else if (first & 0x20 != 0) {
                // §6.3 dynamic table size update — only before any field.
                if (seen_field) return error.InvalidHpack;
                const new_max = try readInt(&c, first, 5);
                if (new_max > d.settings_max_table_size) return error.TableSizeExceeded;
                d.table.setMaxSize(d.gpa, @intCast(new_max));
            } else {
                // §6.2.2 without indexing (0000) / §6.2.3 never indexed (0001).
                const sensitive = first & 0x10 != 0;
                _ = try d.readNameValue(&c, first, 4, &storage, &spans, &list_size, sensitive);
                seen_field = true;
            }
        }

        const buf = try zeroize.toOwnedSliceWiped(d.gpa, &storage);
        errdefer {
            zeroize.zeroize(buf);
            d.gpa.free(buf);
        }
        const fields = try d.gpa.alloc(Field, spans.items.len);
        for (spans.items, fields) |sp, *f| f.* = .{
            .name = buf[sp.name_off..][0..sp.name_len],
            .value = buf[sp.value_off..][0..sp.value_len],
            .sensitive = sp.sensitive,
        };
        return .{ .fields = fields, .storage = buf };
    }

    // Introspection (used by tests; handy for debugging/GOAWAY diagnostics).

    /// Current dynamic-table size in octets (§4.1 accounting).
    pub fn dynamicTableSize(d: *const Decoder) usize {
        return d.table.size;
    }

    /// Number of dynamic-table entries.
    pub fn dynamicTableCount(d: *const Decoder) usize {
        return d.table.count();
    }

    /// Dynamic-table entry `i` (1 = newest). Slices are valid only until
    /// the next `decodeBlock`/`setMaxTableSize` call.
    pub fn dynamicTableEntry(d: *const Decoder, i: usize) ?Field {
        const e = d.table.get(i) orelse return null;
        return .{ .name = e.name(), .value = e.value() };
    }

    /// Read the (name, value) of a literal representation whose name is
    /// either an index in the `prefix_bits` prefix or a literal string.
    /// Both returned slices are gpa-owned.
    /// Decode a literal's name and value onto `storage` and record the
    /// field; returns its span.
    fn readNameValue(
        d: *Decoder,
        c: *Cursor,
        first: u8,
        prefix_bits: u4,
        storage: *std.ArrayList(u8),
        spans: *std.ArrayList(Span),
        list_size: *usize,
        sensitive: bool,
    ) DecodeError!Span {
        const name_index = try readInt(c, first, prefix_bits);
        const name_off = storage.items.len;
        const name_len = if (name_index != 0) blk: {
            const e = d.table.lookup(name_index) orelse return error.InvalidHpack;
            try zeroize.appendSliceWiped(d.gpa, storage, e.name);
            break :blk e.name.len;
        } else try d.readString(c, storage, list_size.*);
        const value_off = storage.items.len;
        const value_len = try d.readString(c, storage, list_size.*);
        try d.accountField(list_size, name_len, value_len);
        const span: Span = .{
            .name_off = name_off,
            .name_len = name_len,
            .value_off = value_off,
            .value_len = value_len,
            .sensitive = sensitive,
        };
        try spans.append(d.gpa, span);
        return span;
    }

    /// Decode one §5.2 string literal onto `storage`; returns its length.
    fn readString(d: *Decoder, c: *Cursor, storage: *std.ArrayList(u8), used: usize) DecodeError!usize {
        const budget = d.max_header_list_size -| used;
        const first = try c.take();
        const huffman = first & 0x80 != 0;
        const len = try readInt(c, first, 7);
        if (len > c.buf.len - c.pos) return error.InvalidHpack;
        const raw = try c.takeSlice(@intCast(len));
        if (!huffman) {
            if (raw.len > budget) return error.HeaderListTooLarge;
            try zeroize.appendSliceWiped(d.gpa, storage, raw);
            return raw.len;
        }
        return huffmanDecodeAppend(d.gpa, storage, raw, budget);
    }

    /// §4.1 accounting of a field against SETTINGS_MAX_HEADER_LIST_SIZE.
    fn accountField(d: *Decoder, list_size: *usize, name_len: usize, value_len: usize) DecodeError!void {
        const fsize = name_len + value_len + entry_overhead;
        if (fsize > d.max_header_list_size - list_size.*) return error.HeaderListTooLarge;
        list_size.* += fsize;
    }

    /// Record a field whose name and value already exist (an indexed hit).
    fn appendField(
        d: *Decoder,
        storage: *std.ArrayList(u8),
        spans: *std.ArrayList(Span),
        list_size: *usize,
        name: []const u8,
        value: []const u8,
        sensitive: bool,
    ) DecodeError!void {
        try d.accountField(list_size, name.len, value.len);
        try zeroize.ensureUnusedCapacityWiped(d.gpa, storage, name.len + value.len);
        const name_off = storage.items.len;
        storage.appendSliceAssumeCapacity(name);
        const value_off = storage.items.len;
        storage.appendSliceAssumeCapacity(value);
        try spans.append(d.gpa, .{
            .name_off = name_off,
            .name_len = name.len,
            .value_off = value_off,
            .value_len = value.len,
            .sensitive = sensitive,
        });
    }
};

// ── Encoder ─────────────────────────────────────────────────────────────────

/// The credentials `Encoder.Options.default_sensitive` covers: names as
/// they travel in HTTP/2 (lowercase, §8.2.1 of RFC 9113).
pub fn isDefaultSensitive(f: Field) bool {
    if (std.mem.eql(u8, f.name, "authorization")) return true;
    if (std.mem.eql(u8, f.name, "proxy-authorization")) return true;
    return std.mem.eql(u8, f.name, "cookie") and f.value.len < 20;
}

/// HPACK encoder: owns the sending side's dynamic table. One encoder per
/// HTTP/2 connection; encode every header block through it in order.
///
/// Strategy: exact (name, value) match in the static or dynamic table →
/// §6.1 indexed; otherwise a §6.2.1 literal with incremental indexing
/// (name-indexed when the name is known), which also inserts the field into
/// the dynamic table. Fields marked `sensitive` — and, by default,
/// credentials (`isDefaultSensitive`) — are sent §6.2.3 never-indexed, stay
/// out of the table, and carry their value as raw octets: the Huffman
/// encoder indexes its code table by each octet, a cache side channel on
/// the very values the field is protecting (constant-time sweep,
/// 2026-10-18). The decoder cannot be helped that way: what the peer
/// Huffman-coded is walked as it came.
pub const Encoder = struct {
    gpa: Allocator,
    table: DynamicTable,
    huffman: HuffmanMode,
    default_sensitive: bool,
    /// Pending §6.3 updates to emit at the start of the next block: when
    /// the limit was lowered then raised between blocks, both the minimum
    /// and the final value must be signalled (§4.2).
    pending_min: ?usize = null,
    pending_final: ?usize = null,
    /// Per block position `i < recent_len`: where field `i` of the previous
    /// block ended up (an exact match or its own insert; encoding below). A response head repeats its fields at the
    /// same positions block after block (`:status`, the security headers), so
    /// `encodeField` first checks that one candidate with a plain compare
    /// against the table entry, and only on a miss pays `findField`'s
    /// static-name lookup, two hashes and two map probes. A hint, never
    /// trusted: the candidate entry's own bytes must equal the field's
    /// (never a pointer compare against the caller's previous slices, which
    /// a reused buffer refills with new bytes at the same address), and a
    /// dynamic entry must still be live. Byte-identical to the search: an
    /// exact pair has one answer as long as it is live, since `encodeField`
    /// inserts a pair only when no live entry holds it.
    recent: [recent_len]u64 = @splat(recent_none),

    const recent_len = 32;
    /// A `recent` slot: 0 none, `1..static_table.len` a
    /// static index, `recent_dynamic + seq` a dynamic-table sequence number.
    const recent_none: u64 = 0;
    const recent_dynamic: u64 = 64;

    pub const HuffmanMode = enum {
        /// Huffman-encode a string whenever that is no longer than the raw
        /// octets (ties go to Huffman, matching the RFC 7541 Appendix C
        /// examples).
        auto,
        /// Always send raw octets.
        never,
    };

    pub const Options = struct {
        /// Dynamic-table maximum. Must not exceed the peer's
        /// SETTINGS_HEADER_TABLE_SIZE (4096 unless it said otherwise).
        /// Clamped to `max_table_size_limit` (1 MiB).
        max_table_size: usize = default_max_table_size,
        huffman: HuffmanMode = .auto,
        /// Treat `authorization`, `proxy-authorization` and a `cookie`
        /// value under 20 octets as `sensitive` even when the caller did
        /// not mark them — nghttp2's never-index policy (it covers
        /// `authorization` and short cookies, which are guessable once an
        /// attacker can probe the dynamic table, RFC 7541 §7.1.3), plus the
        /// proxy credential. `false` indexes them like any other field, as
        /// Go's x/net/http2 does.
        default_sensitive: bool = true,
    };

    pub fn init(gpa: Allocator, options: Options) Encoder {
        return .{
            .gpa = gpa,
            .table = .{ .max_size = @min(options.max_table_size, max_table_size_limit), .indexed = true },
            .huffman = options.huffman,
            .default_sensitive = options.default_sensitive,
        };
    }

    pub fn deinit(e: *Encoder) void {
        e.table.deinit(e.gpa);
        e.* = undefined;
    }

    /// Change the dynamic-table maximum (e.g. the peer lowered its
    /// SETTINGS_HEADER_TABLE_SIZE). Takes effect immediately on the table;
    /// the required §6.3 update(s) are emitted at the start of the next
    /// `encodeBlock`.
    /// `requested_max` is clamped to `max_table_size_limit` (1 MiB).
    pub fn setMaxTableSize(e: *Encoder, requested_max: usize) void {
        const new_max = @min(requested_max, max_table_size_limit);
        e.pending_min = @min(e.pending_min orelse new_max, new_max);
        e.pending_final = new_max;
        e.table.setMaxSize(e.gpa, new_max);
    }

    /// Encode `fields` as one header block, appending to `out`. Note:
    /// `out` is grown with the encoder's allocator, so it must be a list
    /// managed by the same allocator that was passed to `init`.
    pub fn encodeBlock(
        e: *Encoder,
        fields: []const Field,
        out: *std.ArrayList(u8),
    ) Allocator.Error!void {
        if (e.pending_min) |min| {
            try appendInt(e.gpa, out, 0x20, 5, min);
            const final = e.pending_final.?;
            if (final != min) try appendInt(e.gpa, out, 0x20, 5, final);
            e.pending_min = null;
            e.pending_final = null;
        }
        for (fields, 0..) |f, i| try e.encodeField(f, if (i < recent_len) &e.recent[i] else null, out);
    }

    /// The combined index of `f`'s exact match if `hint` (a `recent` slot)
    /// still names an entry holding exactly `f`, else null.
    fn recall(e: *const Encoder, hint: u64, f: Field) ?u64 {
        if (hint == recent_none) return null;
        if (hint < recent_dynamic) {
            const s = static_table[@intCast(hint - 1)];
            if (!std.mem.eql(u8, s.name, f.name) or !std.mem.eql(u8, s.value, f.value)) return null;
            return hint;
        }
        const t = &e.table;
        const seq = hint - recent_dynamic;
        if (seq < t.evicted) return null; // evicted since
        const en = t.bySeq(seq);
        if (!std.mem.eql(u8, en.name(), f.name) or !std.mem.eql(u8, en.value(), f.value)) return null;
        return static_table.len + t.indexOfSeq(seq);
    }

    /// The `recent` encoding of combined index `index` (an exact match).
    fn remember(e: *const Encoder, index: u64) u64 {
        if (index <= static_table.len) return index;
        const t = &e.table;
        return recent_dynamic + t.evicted + t.entries.items.len - (index - static_table.len);
    }

    /// Current dynamic-table size in octets (§4.1 accounting).
    pub fn dynamicTableSize(e: *const Encoder) usize {
        return e.table.size;
    }

    /// Number of dynamic-table entries.
    pub fn dynamicTableCount(e: *const Encoder) usize {
        return e.table.count();
    }

    /// Dynamic-table entry `i` (1 = newest). Slices are valid only until
    /// the next `encodeBlock`/`setMaxTableSize` call.
    pub fn dynamicTableEntry(e: *const Encoder, i: usize) ?Field {
        const entry = e.table.get(i) orelse return null;
        return .{ .name = entry.name(), .value = entry.value() };
    }

    /// `slot`: this block position's `recent` entry, or null past `recent_len`.
    fn encodeField(e: *Encoder, f: Field, slot: ?*u64, out: *std.ArrayList(u8)) Allocator.Error!void {
        if (f.sensitive or (e.default_sensitive and isDefaultSensitive(f))) {
            // §6.2.3 literal never indexed. The name may still travel by
            // index (only the value is the secret); the value goes raw.
            try e.encodeLiteral(f, 0x10, 4, e.findNameIndex(f.name), out, .never);
            return;
        }
        if (slot) |s| if (e.recall(s.*, f)) |index| {
            try appendInt(e.gpa, out, 0x80, 7, index);
            return;
        };
        const m = e.findField(f);
        if (m.exact) |index| {
            // Â§6.1 indexed.
            if (slot) |s| s.* = e.remember(index);
            try appendInt(e.gpa, out, 0x80, 7, index);
            return;
        }
        // Â§6.2.1 literal with incremental indexing.
        try e.encodeLiteral(f, 0x40, 6, m.name, out, .auto);
        try e.table.add(e.gpa, f.name, f.value);
        // Inserted unless larger than the whole table (`add` then empties it;
        // a slot left stale is harmless, `recall` verifies it).
        if (slot) |s| if (DynamicTable.entrySize(f.name, f.value) <= e.table.max_size) {
            s.* = recent_dynamic + e.table.evicted + e.table.entries.items.len - 1;
        };
    }

    /// Emit a literal representation with pattern `flags` / `prefix_bits`,
    /// using a name index when the name exists in either table.
    fn encodeLiteral(
        e: *Encoder,
        f: Field,
        flags: u8,
        prefix_bits: u4,
        name_index: ?u64,
        out: *std.ArrayList(u8),
        value_mode: HuffmanMode,
    ) Allocator.Error!void {
        if (name_index) |index| {
            try appendInt(e.gpa, out, flags, prefix_bits, index);
        } else {
            try appendInt(e.gpa, out, flags, prefix_bits, 0);
            try e.appendString(out, f.name, e.huffman);
        }
        try e.appendString(out, f.value, if (value_mode == .never) .never else e.huffman);
    }

    /// Emit a §5.2 string literal, Huffman-coded per `mode`.
    fn appendString(e: *Encoder, out: *std.ArrayList(u8), s: []const u8, mode: HuffmanMode) Allocator.Error!void {
        if (mode == .auto) {
            const hlen = huffmanEncodedLen(s);
            if (hlen <= s.len) {
                try appendInt(e.gpa, out, 0x80, 7, hlen);
                try out.ensureUnusedCapacity(e.gpa, hlen);
                huffmanEncodeAssumeCapacity(out, s);
                return;
            }
        }
        try appendInt(e.gpa, out, 0x00, 7, s.len);
        try out.appendSlice(e.gpa, s);
    }

    /// Combined index of an exact (name, value) match; static entries win.
    /// One walk answering both questions `encodeField` asks: the combined
    /// index of an exact name+value match, and of the first name-only match
    /// (static entries win, as before). The old shape ran `findExact` and,
    /// on the common miss, walked the whole table AGAIN for the name.
    const Match = struct { exact: ?u64 = null, name: ?u64 = null };

    fn findField(e: *const Encoder, f: Field) Match {
        var m: Match = .{};
        if (static_names.get(f.name)) |run| {
            m.name = run.first;
            var i: usize = run.first;
            while (i < run.first + run.count) : (i += 1) {
                if (std.mem.eql(u8, static_table[i - 1].value, f.value)) {
                    m.exact = i;
                    return m;
                }
            }
        }
        const t = &e.table;
        if (t.entries.items.len == 0) return m;
        // Two probes instead of a newest-first scan comparing every name.
        // A hit is verified against the entry's bytes; a 64-bit collision
        // (the map then names an entry of another key) falls back to the scan,
        // so the answer is the scan's answer in every case.
        const nh = DynamicTable.hashName(f.name);
        if (m.name == null) {
            const seq = t.name_index.get(nh) orelse return m; // no such name, so no pair either
            const en = t.bySeq(seq);
            if (!std.mem.eql(u8, en.name(), f.name)) return e.scanDynamic(f, m);
            m.name = static_table.len + t.indexOfSeq(seq);
        }
        const pseq = t.pair_index.get(DynamicTable.hashPair(nh, f.value)) orelse return m;
        const ep = t.bySeq(pseq);
        if (!std.mem.eql(u8, ep.name(), f.name) or !std.mem.eql(u8, ep.value(), f.value))
            return e.scanDynamic(f, m);
        m.exact = static_table.len + t.indexOfSeq(pseq);
        return m;
    }

    /// Name-only index for a sensitive field: unlike `findField` it never
    /// hashes or compares the value, so the secret does not pick a map
    /// bucket or end a comparison early.
    fn findNameIndex(e: *const Encoder, name: []const u8) ?u64 {
        if (static_names.get(name)) |run| return run.first;
        const t = &e.table;
        if (t.entries.items.len == 0) return null;
        const seq = t.name_index.get(DynamicTable.hashName(name)) orelse return null;
        if (std.mem.eql(u8, t.bySeq(seq).name(), name)) return static_table.len + t.indexOfSeq(seq);
        var i: usize = 1; // 64-bit name-hash collision: the scan decides
        while (i <= t.count()) : (i += 1) {
            if (std.mem.eql(u8, t.get(i).?.name(), name)) return static_table.len + i;
        }
        return null;
    }

    /// The linear newest-first dynamic-table scan the index replaces; the
    /// collision fallback. `m` carries the static-table result in.
    fn scanDynamic(e: *const Encoder, f: Field, m_in: Match) Match {
        var m = m_in;
        const n = e.table.count();
        var i: usize = 1;
        while (i <= n) : (i += 1) {
            const entry = e.table.get(i).?;
            if (!std.mem.eql(u8, entry.name(), f.name)) continue;
            if (m.name == null) m.name = static_table.len + i;
            if (std.mem.eql(u8, entry.value(), f.value)) {
                m.exact = static_table.len + i;
                return m;
            }
        }
        return m;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// Comptime hex-string (spaces/newlines ignored) → bytes.
fn hx(comptime hex: []const u8) []const u8 {
    return comptime blk: {
        @setEvalBranchQuota(100_000);
        var out: []const u8 = &.{};
        var hi: ?u8 = null;
        for (hex) |ch| {
            if (ch == ' ' or ch == '\n') continue;
            const d = std.fmt.charToDigit(ch, 16) catch unreachable;
            if (hi) |h| {
                out = out ++ &[_]u8{h * 16 + d};
                hi = null;
            } else hi = d;
        }
        if (hi != null) unreachable;
        break :blk out;
    };
}

fn expectFields(hl: HeaderList, expected: []const Field) !void {
    try testing.expectEqual(expected.len, hl.fields.len);
    for (expected, hl.fields) |e, a| {
        try testing.expectEqualStrings(e.name, a.name);
        try testing.expectEqualStrings(e.value, a.value);
        try testing.expectEqual(e.sensitive, a.sensitive);
    }
}

/// One RFC Appendix C step: encoder produces the exact RFC bytes, decoder
/// returns the exact fields, and both dynamic tables match the RFC state
/// (`expected_table` newest-first, `expected_size` in octets).
fn expectStep(
    enc: *Encoder,
    dec: *Decoder,
    fields: []const Field,
    expected_bytes: []const u8,
    expected_table: []const Field,
    expected_size: usize,
) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    try enc.encodeBlock(fields, &out);
    try testing.expectEqualSlices(u8, expected_bytes, out.items);

    var hl = try dec.decodeBlock(out.items);
    defer hl.deinit(testing.allocator);
    try expectFields(hl, fields);

    try testing.expectEqual(expected_size, enc.dynamicTableSize());
    try testing.expectEqual(expected_size, dec.dynamicTableSize());
    try testing.expectEqual(expected_table.len, enc.dynamicTableCount());
    try testing.expectEqual(expected_table.len, dec.dynamicTableCount());
    for (expected_table, 1..) |t, i| {
        const de = dec.dynamicTableEntry(i).?;
        try testing.expectEqualStrings(t.name, de.name);
        try testing.expectEqualStrings(t.value, de.value);
        const ee = enc.dynamicTableEntry(i).?;
        try testing.expectEqualStrings(t.name, ee.name);
        try testing.expectEqualStrings(t.value, ee.value);
    }
}

fn expectDecodeError(expected: anyerror, block: []const u8) !void {
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();
    try testing.expectError(expected, dec.decodeBlock(block));
}

test "static name runs cover the static table exactly" {
    var covered: usize = 0;
    for (static_table, 1..) |s, i| {
        const run = static_names.get(s.name).?;
        try testing.expect(run.first <= i and i < run.first + run.count);
        try testing.expectEqualStrings(s.name, static_table[run.first - 1].name);
        try testing.expectEqualStrings(s.name, static_table[run.first + run.count - 2].name);
        if (i == run.first) covered += run.count;
    }
    try testing.expectEqual(static_table.len, covered);
    try testing.expectEqual(@as(u8, 8), static_names.get(":status").?.first);
    try testing.expectEqual(@as(u8, 7), static_names.get(":status").?.count);
    try testing.expect(static_names.get("x-not-static") == null);
}

test "integer: RFC 7541 C.1 examples" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    // C.1.1: 10, 5-bit prefix.
    try appendInt(gpa, &out, 0, 5, 10);
    try testing.expectEqualSlices(u8, &.{0x0a}, out.items);
    // C.1.2: 1337, 5-bit prefix.
    out.clearRetainingCapacity();
    try appendInt(gpa, &out, 0, 5, 1337);
    try testing.expectEqualSlices(u8, &.{ 0x1f, 0x9a, 0x0a }, out.items);
    // C.1.3: 42, full-octet prefix.
    out.clearRetainingCapacity();
    try appendInt(gpa, &out, 0, 8, 42);
    try testing.expectEqualSlices(u8, &.{0x2a}, out.items);

    var c: Cursor = .{ .buf = &.{0x0a} };
    try testing.expectEqual(@as(u64, 10), try readInt(&c, try c.take(), 5));
    c = .{ .buf = &.{ 0x1f, 0x9a, 0x0a } };
    try testing.expectEqual(@as(u64, 1337), try readInt(&c, try c.take(), 5));
    c = .{ .buf = &.{0x2a} };
    try testing.expectEqual(@as(u64, 42), try readInt(&c, try c.take(), 8));
}

test "integer: round-trips, boundaries and errors" {
    const gpa = testing.allocator;
    const values = [_]u64{ 0, 1, 30, 31, 32, 127, 128, 254, 255, 256, 16383, 16384, max_int };
    for (values) |v| {
        inline for ([_]u4{ 1, 4, 5, 6, 7, 8 }) |prefix| {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            try appendInt(gpa, &out, 0, prefix, v);
            var c: Cursor = .{ .buf = out.items };
            try testing.expectEqual(v, try readInt(&c, try c.take(), prefix));
            try testing.expect(c.done());
        }
    }

    // Truncated continuation.
    var c: Cursor = .{ .buf = &.{0x1f} };
    try testing.expectError(error.InvalidHpack, readInt(&c, try c.take(), 5));
    c = .{ .buf = &.{ 0x1f, 0x80 } };
    try testing.expectError(error.InvalidHpack, readInt(&c, try c.take(), 5));
    // Value above the 2^32-1 cap.
    c = .{ .buf = &.{ 0x1f, 0xff, 0xff, 0xff, 0xff, 0x0f } };
    try testing.expectError(error.IntegerOverflow, readInt(&c, try c.take(), 5));
    // Overlong zero-padded continuation.
    c = .{ .buf = &.{ 0x1f, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00 } };
    try testing.expectError(error.IntegerOverflow, readInt(&c, try c.take(), 5));
}

test "huffman: Appendix B table is a complete canonical code" {
    var kraft: u64 = 0;
    for (huff_codes) |hc| {
        try testing.expect(hc.len >= 5 and hc.len <= 30);
        try testing.expect(hc.code < @as(u64, 1) << hc.len);
        kraft += @as(u64, 1) << @intCast(30 - hc.len);
    }
    // A complete prefix code satisfies Kraft's equality exactly.
    try testing.expectEqual(@as(u64, 1) << 30, kraft);
}

test "huffman: round-trips every octet and assorted strings" {
    const gpa = testing.allocator;
    var all: [256]u8 = undefined;
    for (&all, 0..) |*b, i| b.* = @intCast(i);

    const cases = [_][]const u8{ "", "a", "www.example.com", "no-cache", &all };
    for (cases) |s| {
        var enc: std.ArrayList(u8) = .empty;
        defer enc.deinit(gpa);
        try huffmanEncode(gpa, &enc, s);
        try testing.expectEqual(huffmanEncodedLen(s), enc.items.len);
        const dec = try huffmanDecodeAlloc(gpa, enc.items, 1 << 20);
        defer gpa.free(dec);
        try testing.expectEqualStrings(s, dec);
    }
}

test "huffman: EOS and padding rules" {
    const gpa = testing.allocator;
    // 'a' = 00011 + 3 one-bits of padding = 0x1f.
    const a = try huffmanDecodeAlloc(gpa, &.{0x1f}, 16);
    defer gpa.free(a);
    try testing.expectEqualStrings("a", a);
    // Padding of exactly 7 ones after '0' (00000) = 0000 0111 1111 1... no:
    // '0' + 3 ones fits one byte: 0000 0111 = 0x07.
    const zero = try huffmanDecodeAlloc(gpa, &.{0x07}, 16);
    defer gpa.free(zero);
    try testing.expectEqualStrings("0", zero);
    // Padding not all ones.
    try testing.expectError(error.HuffmanError, huffmanDecodeAlloc(gpa, &.{0x06}, 16));
    // Padding of 8 bits (no symbol consumed) is longer than 7.
    try testing.expectError(error.HuffmanError, huffmanDecodeAlloc(gpa, &.{0xff}, 16));
    // Explicitly encoded EOS (30 ones) is a decoding error.
    try testing.expectError(error.HuffmanError, huffmanDecodeAlloc(gpa, &.{ 0xff, 0xff, 0xff, 0xff }, 16));
    // Output cap (decompression-bomb guard).
    var enc: std.ArrayList(u8) = .empty;
    defer enc.deinit(gpa);
    try huffmanEncode(gpa, &enc, strRepeat("0", 100));
    try testing.expectError(error.HeaderListTooLarge, huffmanDecodeAlloc(gpa, enc.items, 99));
}

test "static table: Appendix A spot checks" {
    try testing.expectEqual(@as(usize, 61), static_table.len);
    try testing.expectEqualStrings(":authority", static_table[0].name);
    try testing.expectEqualStrings("GET", static_table[1].value);
    try testing.expectEqualStrings(":status", static_table[7].name);
    try testing.expectEqualStrings("200", static_table[7].value);
    try testing.expectEqualStrings("accept-encoding", static_table[15].name);
    try testing.expectEqualStrings("gzip, deflate", static_table[15].value);
    try testing.expectEqualStrings("www-authenticate", static_table[60].name);
}

test "RFC 7541 C.2.1: literal with incremental indexing" {
    var enc: Encoder = .init(testing.allocator, .{ .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();
    try expectStep(
        &enc,
        &dec,
        &.{.{ .name = "custom-key", .value = "custom-header" }},
        hx("400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572"),
        &.{.{ .name = "custom-key", .value = "custom-header" }},
        55,
    );
}

test "RFC 7541 C.2.2: literal without indexing (decode)" {
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();
    var hl = try dec.decodeBlock(hx("040c 2f73 616d 706c 652f 7061 7468"));
    defer hl.deinit(testing.allocator);
    try expectFields(hl, &.{.{ .name = ":path", .value = "/sample/path" }});
    try testing.expectEqual(@as(usize, 0), dec.dynamicTableCount());
}

test "RFC 7541 C.2.3: literal never indexed" {
    var enc: Encoder = .init(testing.allocator, .{ .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();
    try expectStep(
        &enc,
        &dec,
        &.{.{ .name = "password", .value = "secret", .sensitive = true }},
        hx("1008 7061 7373 776f 7264 0673 6563 7265 74"),
        &.{},
        0,
    );
}

test "RFC 7541 C.2.4: indexed header field" {
    var enc: Encoder = .init(testing.allocator, .{ .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();
    try expectStep(
        &enc,
        &dec,
        &.{.{ .name = ":method", .value = "GET" }},
        hx("82"),
        &.{},
        0,
    );
}

// The three C.3/C.4 request header lists.
const c3_request_1 = [_]Field{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":authority", .value = "www.example.com" },
};
const c3_request_2 = [_]Field{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "http" },
    .{ .name = ":path", .value = "/" },
    .{ .name = ":authority", .value = "www.example.com" },
    .{ .name = "cache-control", .value = "no-cache" },
};
const c3_request_3 = [_]Field{
    .{ .name = ":method", .value = "GET" },
    .{ .name = ":scheme", .value = "https" },
    .{ .name = ":path", .value = "/index.html" },
    .{ .name = ":authority", .value = "www.example.com" },
    .{ .name = "custom-key", .value = "custom-value" },
};
const c3_table_1 = [_]Field{
    .{ .name = ":authority", .value = "www.example.com" },
};
const c3_table_2 = [_]Field{
    .{ .name = "cache-control", .value = "no-cache" },
    .{ .name = ":authority", .value = "www.example.com" },
};
const c3_table_3 = [_]Field{
    .{ .name = "custom-key", .value = "custom-value" },
    .{ .name = "cache-control", .value = "no-cache" },
    .{ .name = ":authority", .value = "www.example.com" },
};

test "RFC 7541 C.3: request examples without Huffman" {
    var enc: Encoder = .init(testing.allocator, .{ .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();

    try expectStep(&enc, &dec, &c3_request_1, hx(
        "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d",
    ), &c3_table_1, 57);
    try expectStep(&enc, &dec, &c3_request_2, hx(
        "8286 84be 5808 6e6f 2d63 6163 6865",
    ), &c3_table_2, 110);
    try expectStep(&enc, &dec, &c3_request_3, hx(
        "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65",
    ), &c3_table_3, 164);
}

test "RFC 7541 C.4: request examples with Huffman" {
    var enc: Encoder = .init(testing.allocator, .{ .huffman = .auto });
    defer enc.deinit();
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();

    try expectStep(&enc, &dec, &c3_request_1, hx(
        "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
    ), &c3_table_1, 57);
    try expectStep(&enc, &dec, &c3_request_2, hx(
        "8286 84be 5886 a8eb 1064 9cbf",
    ), &c3_table_2, 110);
    try expectStep(&enc, &dec, &c3_request_3, hx(
        "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf",
    ), &c3_table_3, 164);
}

// The three C.5/C.6 response header lists (dynamic table limited to 256).
const c5_response_1 = [_]Field{
    .{ .name = ":status", .value = "302" },
    .{ .name = "cache-control", .value = "private" },
    .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:21 GMT" },
    .{ .name = "location", .value = "https://www.example.com" },
};
const c5_response_2 = [_]Field{
    .{ .name = ":status", .value = "307" },
    .{ .name = "cache-control", .value = "private" },
    .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:21 GMT" },
    .{ .name = "location", .value = "https://www.example.com" },
};
const c5_response_3 = [_]Field{
    .{ .name = ":status", .value = "200" },
    .{ .name = "cache-control", .value = "private" },
    .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:22 GMT" },
    .{ .name = "location", .value = "https://www.example.com" },
    .{ .name = "content-encoding", .value = "gzip" },
    .{
        .name = "set-cookie",
        .value = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
    },
};
const c5_table_1 = [_]Field{
    .{ .name = "location", .value = "https://www.example.com" },
    .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:21 GMT" },
    .{ .name = "cache-control", .value = "private" },
    .{ .name = ":status", .value = "302" },
};
const c5_table_2 = [_]Field{
    .{ .name = ":status", .value = "307" },
    .{ .name = "location", .value = "https://www.example.com" },
    .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:21 GMT" },
    .{ .name = "cache-control", .value = "private" },
};
const c5_table_3 = [_]Field{
    .{
        .name = "set-cookie",
        .value = "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
    },
    .{ .name = "content-encoding", .value = "gzip" },
    .{ .name = "date", .value = "Mon, 21 Oct 2013 20:13:22 GMT" },
};

test "RFC 7541 C.5: response examples without Huffman (eviction)" {
    var enc: Encoder = .init(testing.allocator, .{ .max_table_size = 256, .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(testing.allocator, .{ .max_table_size = 256 });
    defer dec.deinit();

    try expectStep(&enc, &dec, &c5_response_1, hx(
        \\4803 3330 3258 0770 7269 7661 7465 611d
        \\4d6f 6e2c 2032 3120 4f63 7420 3230 3133
        \\2032 303a 3133 3a32 3120 474d 546e 1768
        \\7474 7073 3a2f 2f77 7777 2e65 7861 6d70
        \\6c65 2e63 6f6d
    ), &c5_table_1, 222);
    try expectStep(&enc, &dec, &c5_response_2, hx(
        "4803 3330 37c1 c0bf",
    ), &c5_table_2, 222);
    try expectStep(&enc, &dec, &c5_response_3, hx(
        \\88c1 611d 4d6f 6e2c 2032 3120 4f63 7420
        \\3230 3133 2032 303a 3133 3a32 3220 474d
        \\54c0 5a04 677a 6970 7738 666f 6f3d 4153
        \\444a 4b48 514b 425a 584f 5157 454f 5049
        \\5541 5851 5745 4f49 553b 206d 6178 2d61
        \\6765 3d33 3630 303b 2076 6572 7369 6f6e
        \\3d31
    ), &c5_table_3, 215);
}

test "RFC 7541 C.6: response examples with Huffman (eviction)" {
    var enc: Encoder = .init(testing.allocator, .{ .max_table_size = 256, .huffman = .auto });
    defer enc.deinit();
    var dec: Decoder = .init(testing.allocator, .{ .max_table_size = 256 });
    defer dec.deinit();

    try expectStep(&enc, &dec, &c5_response_1, hx(
        \\4882 6402 5885 aec3 771a 4b61 96d0 7abe
        \\9410 54d4 44a8 2005 9504 0b81 66e0 82a6
        \\2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8
        \\e9ae 82ae 43d3
    ), &c5_table_1, 222);
    try expectStep(&enc, &dec, &c5_response_2, hx(
        "4883 640e ffc1 c0bf",
    ), &c5_table_2, 222);
    try expectStep(&enc, &dec, &c5_response_3, hx(
        \\88c1 6196 d07a be94 1054 d444 a820 0595
        \\040b 8166 e084 a62d 1bff c05a 839b d9ab
        \\77ad 94e7 821d d7f2 e6c7 b335 dfdf cd5b
        \\3960 d5af 2708 7f36 72c1 ab27 0fb5 291f
        \\9587 3160 65c0 03ed 4ee5 b106 3d50 07
    ), &c5_table_3, 215);
}

test "size update: encoder emits, decoder applies (§6.3)" {
    const gpa = testing.allocator;
    var enc: Encoder = .init(gpa, .{ .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(gpa, .{});
    defer dec.deinit();

    // Populate both tables.
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try enc.encodeBlock(&.{.{ .name = "custom-key", .value = "custom-header" }}, &out);
    var hl = try dec.decodeBlock(out.items);
    hl.deinit(gpa);
    try testing.expectEqual(@as(usize, 1), dec.dynamicTableCount());

    // Shrink to 0, then raise to 100: both updates must be signalled.
    enc.setMaxTableSize(0);
    enc.setMaxTableSize(100);
    try testing.expectEqual(@as(usize, 0), enc.dynamicTableCount());
    out.clearRetainingCapacity();
    try enc.encodeBlock(&.{}, &out);
    try testing.expectEqualSlices(u8, &.{ 0x20, 0x3f, 0x45 }, out.items);

    hl = try dec.decodeBlock(out.items);
    hl.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), dec.dynamicTableCount());
    try testing.expectEqual(@as(usize, 100), dec.table.max_size);

    // An update above the decoder's SETTINGS value is rejected.
    var small: Decoder = .init(gpa, .{ .max_table_size = 100 });
    defer small.deinit();
    var upd: std.ArrayList(u8) = .empty;
    defer upd.deinit(gpa);
    try appendInt(gpa, &upd, 0x20, 5, 101);
    try testing.expectError(error.TableSizeExceeded, small.decodeBlock(upd.items));

    // A size update after the first field is malformed.
    try expectDecodeError(error.InvalidHpack, &.{ 0x82, 0x20 });
}

test "decoder: malformed inputs return clean errors" {
    // Index 0.
    try expectDecodeError(error.InvalidHpack, &.{0x80});
    // Index beyond static + (empty) dynamic table.
    try expectDecodeError(error.InvalidHpack, &.{0xc5});
    // Name index beyond the tables in a literal.
    try expectDecodeError(error.InvalidHpack, &.{ 0x7f, 0x2f, 0x00 });
    // Truncated integer.
    try expectDecodeError(error.InvalidHpack, &.{0xff});
    try expectDecodeError(error.InvalidHpack, &.{ 0xff, 0x80, 0x80 });
    // Integer overflow.
    try expectDecodeError(error.IntegerOverflow, &.{ 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f });
    // Truncated string literal.
    try expectDecodeError(error.InvalidHpack, &.{ 0x00, 0x05, 'a', 'b' });
    // String length integer itself truncated.
    try expectDecodeError(error.InvalidHpack, &.{ 0x00, 0x7f });
    // Bad Huffman padding inside a string literal.
    try expectDecodeError(error.HuffmanError, &.{ 0x00, 0x81, 0xff, 0x01, 'x' });
    // Explicit EOS inside a string literal.
    try expectDecodeError(error.HuffmanError, &.{ 0x00, 0x84, 0xff, 0xff, 0xff, 0xff, 0x01, 'x' });
    // Empty block is fine.
    var dec: Decoder = .init(testing.allocator, .{});
    defer dec.deinit();
    var hl = try dec.decodeBlock(&.{});
    defer hl.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), hl.fields.len);
}

test "decoder: header-list size limit bounds memory" {
    const gpa = testing.allocator;
    var enc: Encoder = .init(gpa, .{});
    defer enc.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try enc.encodeBlock(&.{
        .{ .name = "x-a", .value = "ok" },
        .{ .name = "x-large", .value = strRepeat("0123456789", 10) },
    }, &out);

    // Large enough limit: fine.
    var dec_ok: Decoder = .init(gpa, .{ .max_header_list_size = 512 });
    defer dec_ok.deinit();
    var hl = try dec_ok.decodeBlock(out.items);
    hl.deinit(gpa);

    // Tight limit: the second field blows the budget.
    var dec_small: Decoder = .init(gpa, .{ .max_header_list_size = 64 });
    defer dec_small.deinit();
    try testing.expectError(error.HeaderListTooLarge, dec_small.decodeBlock(out.items));

    // The cap applies while Huffman-inflating, before the full string
    // materializes (decompression-bomb guard).
    var dec_tiny: Decoder = .init(gpa, .{ .max_header_list_size = 40 });
    defer dec_tiny.deinit();
    try testing.expectError(error.HeaderListTooLarge, dec_tiny.decodeBlock(out.items));
}

test "dynamic table: oversized entry clears the table (§4.4)" {
    const gpa = testing.allocator;
    var enc: Encoder = .init(gpa, .{ .max_table_size = 64, .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(gpa, .{ .max_table_size = 64 });
    defer dec.deinit();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try enc.encodeBlock(&.{.{ .name = "x-small", .value = "v" }}, &out);
    var hl = try dec.decodeBlock(out.items);
    hl.deinit(gpa);
    try testing.expectEqual(@as(usize, 1), dec.dynamicTableCount());

    out.clearRetainingCapacity();
    try enc.encodeBlock(&.{.{ .name = "x-big", .value = strRepeat("0123456789", 8) }}, &out);
    hl = try dec.decodeBlock(out.items);
    defer hl.deinit(gpa);
    try expectFields(hl, &.{.{ .name = "x-big", .value = strRepeat("0123456789", 8) }});
    try testing.expectEqual(@as(usize, 0), enc.dynamicTableCount());
    try testing.expectEqual(@as(usize, 0), dec.dynamicTableCount());
    try testing.expectEqual(@as(usize, 0), dec.dynamicTableSize());
}

test "round trip: assorted header lists through both Huffman modes" {
    const gpa = testing.allocator;
    const blocks = [_][]const Field{
        &.{
            .{ .name = ":method", .value = "POST" },
            .{ .name = ":path", .value = "/submit?q=a%20b" },
            .{ .name = "content-type", .value = "application/json" },
            .{ .name = "x-custom", .value = "Value With CAPS and spaces" },
            .{ .name = "authorization", .value = "Bearer abc.def.ghi", .sensitive = true },
        },
        &.{
            .{ .name = ":method", .value = "POST" },
            .{ .name = "x-custom", .value = "Value With CAPS and spaces" },
            .{ .name = "x-empty", .value = "" },
            .{ .name = "x-binary", .value = "\x00\x01\xfe\xff\x7f\x80" },
        },
        &.{
            .{ .name = "cookie", .value = "session=deadbeef", .sensitive = true },
            .{ .name = "x-custom", .value = "changed" },
        },
    };

    inline for ([_]Encoder.HuffmanMode{ .auto, .never }) |mode| {
        var enc: Encoder = .init(gpa, .{ .huffman = mode });
        defer enc.deinit();
        var dec: Decoder = .init(gpa, .{});
        defer dec.deinit();
        for (blocks) |fields| {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            try enc.encodeBlock(fields, &out);
            var hl = try dec.decodeBlock(out.items);
            defer hl.deinit(gpa);
            try expectFields(hl, fields);
            // Encoder and decoder tables stay in lockstep.
            try testing.expectEqual(enc.dynamicTableSize(), dec.dynamicTableSize());
            try testing.expectEqual(enc.dynamicTableCount(), dec.dynamicTableCount());
        }
        // Sensitive fields never entered the dynamic table.
        var i: usize = 1;
        while (dec.dynamicTableEntry(i)) |e| : (i += 1) {
            try testing.expect(!std.mem.eql(u8, e.name, "authorization"));
            try testing.expect(!std.mem.eql(u8, e.name, "cookie"));
        }
    }
}

test "decoder: setMaxTableSize shrinks the live table" {
    const gpa = testing.allocator;
    var enc: Encoder = .init(gpa, .{ .huffman = .never });
    defer enc.deinit();
    var dec: Decoder = .init(gpa, .{});
    defer dec.deinit();

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try enc.encodeBlock(&.{
        .{ .name = "x-one", .value = "1" },
        .{ .name = "x-two", .value = "2" },
    }, &out);
    var hl = try dec.decodeBlock(out.items);
    hl.deinit(gpa);
    try testing.expectEqual(@as(usize, 2), dec.dynamicTableCount());

    dec.setMaxTableSize(40); // each entry is 38 octets — only the newest fits
    try testing.expectEqual(@as(usize, 1), dec.dynamicTableCount());
    try testing.expectEqualStrings("x-two", dec.dynamicTableEntry(1).?.name);
    dec.setMaxTableSize(0);
    try testing.expectEqual(@as(usize, 0), dec.dynamicTableCount());
}

// ── fuzz: HPACK header-block decode, never panic on arbitrary bytes ────────
//
// `decodeBlock` is the one function in this file that ever sees fully
// attacker-controlled bytes (an HTTP/2 peer's HEADERS/CONTINUATION payload,
// reassembled by `h2.zig` before being handed here) — every integer, string
// length, Huffman code, and dynamic-table index in it is hostile input.

// ⚠ Both harnesses used to open with `smith.bytes(&buf)` followed by
// `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain — so `len` was 0 on every
// input a corpus can carry, and the decoder was handed an EMPTY block. An
// empty HPACK block is *legal* (see "Empty block is fine" below), so this
// collapse produced a clean success on every run and nothing about it looked
// wrong. One `slice` draw reads the corpus entry's own length header instead.
//
// 512 octets is comfortably past the largest block this module owns: the
// RFC 7541 C.5 third response is 98 octets.

/// `testkit.fuzz.seedHex`, aliased so the corpus below reads as the Appendix C
/// blocks it is quoting. A corpus entry is not the frame: the length draw reads
/// a little-endian `u32` first, so a raw block would arrive minus its own first
/// four octets. `testkit/src/fuzz.zig` carries the other two hazards.
const seedHex = @import("testkit").fuzz.seedHex;

/// HPACK header blocks, in the format the length draw reads.
///
/// The RFC 7541 Appendix C worked examples this file already pins as
/// known-answer tests, plus the refusals from "decoder: malformed inputs return
/// clean errors". ⚠ The harness gives each block a FRESH decoder, so a block
/// quoted from the middle of a C.3/C.4/C.5/C.6 sequence references a dynamic
/// table that does not exist yet and is refused rather than decoded — which is
/// itself the "index beyond the tables" hostile shape, and is why the
/// self-contained insert-then-reference block below is in the list too.
const decode_block_seeds = [_][]const u8{
    seedHex("400a637573746f6d2d6b65790d637573746f6d2d686561646572"), // C.2.1 literal with incremental indexing
    seedHex("040c2f73616d706c652f70617468"), // C.2.2 literal without indexing
    seedHex("1008" ++ "70617373776f7264" ++ "06" ++ "736563726574"), // C.2.3 literal never indexed (password/secret)
    seedHex("82"), // C.2.4 indexed header field (static index 2)
    seedHex("82868441" ++ "0f7777772e6578616d706c652e636f6d"), // C.3 first request, no Huffman
    seedHex("828684be" ++ "58086e6f2d6361636865"), // C.3 second: `be` needs the table the first block built
    seedHex("828785bf" ++ "400a637573746f6d2d6b65790c637573746f6d2d76616c7565"), // C.3 third
    seedHex("82868441" ++ "8cf1e3c2e5f23a6ba0ab90f4ff"), // C.4 first request, Huffman-coded authority
    seedHex("828684be" ++ "5886a8eb10649cbf"), // C.4 second
    seedHex("828785bf" ++ "408825a849e95ba97d7f8925a849e95bb8e8b4bf"), // C.4 third
    seedHex("4803333032" ++ "580770726976617465" ++
        "611d4d6f6e2c203231204f637420323031332032303a31333a323120474d54" ++
        "6e1768747470733a2f2f7777772e6578616d706c652e636f6d"), // C.5 first response, no Huffman
    seedHex("4803333037c1c0bf"), // C.5 second: three dynamic-table references
    seedHex("48826402" ++ "5885aec3771a4b" ++ "6196d07abe941054d444a8200595040b8166e082a62d1bff" ++
        "6e919d29ad171863c78f0b97c8e9ae82ae43d3"), // C.6 first response, all four values Huffman-coded
    seedHex("4883640effc1c0bf"), // C.6 second
    seedHex("400a637573746f6d2d6b65790d637573746f6d2d686561646572be"), // insert, then reference the new entry at index 62
    seedHex("203f45"), // two dynamic-table size updates in one block (§6.3)
    seedHex("80"), // index 0 is not a header field
    seedHex("c5"), // an index past the static and (empty) dynamic tables
    seedHex("7f2f00"), // a literal whose NAME index is past the tables
    seedHex("ff"), // a prefix integer with no continuation octets
    seedHex("ff8080"), // a continuation that never terminates
    seedHex("ffffffffff0f"), // a prefix integer that overflows
    seedHex("00056162"), // a string literal shorter than its declared length
    seedHex("007f"), // the string length integer itself truncated
    seedHex("0081ff0178"), // bad Huffman padding inside a string literal
    seedHex("0084ffffffff0178"), // an explicit EOS inside a string literal
    seedHex("8220"), // a size update after the first field is malformed
};

const fz = @import("fuzz_test.zig");
const BlockMark = fz.Marker(enum { rejected, decoded, with_fields });
const HuffMark = fz.Marker(enum { refused, decoded });

test "fuzz: Decoder.decodeBlock never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzDecodeBlockSmith, .{ .corpus = &decode_block_seeds });
}

test "fuzz driver: HTTP_FUZZ (hpack-block)" {
    try fz.fuzz_driver.run(fuzzDecodeBlock, .{ .prefix = "HTTP_FUZZ", .name = "http-hpack-block" });
}

test "fuzz harness: hpack block, 300 seeds, reaches every outcome" {
    try BlockMark.reach(fuzzDecodeBlock, "http-hpack-block", 300);
}

fn fuzzDecodeBlockSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzDecodeBlock, smith, script[0..n]);
}

fn fuzzDecodeBlock(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &decode_block_seeds);

    var dec: Decoder = .init(gpa, .{});
    defer dec.deinit();
    var hl = dec.decodeBlock(buf[0..len]) catch return BlockMark.mark(.rejected);
    BlockMark.mark(.decoded);
    if (hl.fields.len != 0) BlockMark.mark(.with_fields);
    hl.deinit(gpa);
}

test "corpus: every header-block seed reaches the decoder, and the fields decoded are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, drawing
    // exactly the way the harness does.
    //
    // Fields decoded is the number that matters, and this file says why in its
    // own words: "Empty block is fine" — `decodeBlock(&.{})` returns a
    // zero-field list with no error. So "some seeds were accepted" was TRUE
    // for the collapsed draw too, on every one of its runs. A field an empty
    // block cannot produce is what falls if the draw ever collapses again.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var fields: usize = 0;
    for (decode_block_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;

        var dec: Decoder = .init(testing.allocator, .{});
        defer dec.deinit();
        var hl = dec.decodeBlock(buf[0..len]) catch continue;
        defer hl.deinit(testing.allocator);
        accepted += 1;
        fields += hl.fields.len;
    }
    try testing.expectEqual(decode_block_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 27 seeds non-empty, 0 accepted and 0 fields
    // decoded before the draw was fixed; 27 / 10 / 22 after.
    try testing.expectEqual(@as(usize, 10), accepted);
    try testing.expectEqual(@as(usize, 22), fields);
}

// ── differential: the table-driven Huffman decoder vs the bit-walk ─────────
//
// `huff_dtable`/`huff_meta` and `huffmanDecodeBitwalk` derive from the same
// tree, but the table bakes the §5.2 rules in at comptime — this holds the
// two equal (same bytes out, or the same error) on arbitrary input, which
// is the guard that lets the fast path be trusted with hostile bytes.

fn expectHuffmanDecodersAgree(input: []const u8) !void {
    var fast: std.ArrayList(u8) = .empty;
    defer fast.deinit(testing.allocator);
    var ref: std.ArrayList(u8) = .empty;
    defer ref.deinit(testing.allocator);
    const fast_res = huffmanDecodeAppend(testing.allocator, &fast, input, 4096);
    const ref_res = huffmanDecodeBitwalk(testing.allocator, &ref, input, 4096);
    if (ref_res) |_| {
        _ = try fast_res;
        try testing.expectEqualSlices(u8, ref.items, fast.items);
    } else |ref_err| {
        try testing.expectError(ref_err, fast_res);
    }
}

test "huffman: table decoder matches the bit-walk on round-trips and edges" {
    // Round-trips through the module's own encoder.
    const samples = [_][]const u8{
        "www.example.com",
        "no-cache",
        "custom-key",
        "custom-value",
        "Mon, 21 Oct 2013 20:13:21 GMT",
        "https://www.example.com",
        "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        "\x00\x01\xfe\xff binary-ish \x7f",
        "",
    };
    inline for (samples) |s| {
        var enc_buf: std.ArrayList(u8) = .empty;
        defer enc_buf.deinit(testing.allocator);
        try huffmanEncode(testing.allocator, &enc_buf, s);
        try expectHuffmanDecodersAgree(enc_buf.items);
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        _ = try huffmanDecodeAppend(testing.allocator, &out, enc_buf.items, 4096);
        try testing.expectEqualSlices(u8, s, out.items);
    }
    // Edges the padding rule cares about.
    try expectHuffmanDecodersAgree(&.{0xff}); // 8 bits of EOS prefix: too much padding
    try expectHuffmanDecodersAgree(&.{ 0xff, 0xff, 0xff, 0xff }); // into the EOS code itself
    try expectHuffmanDecodersAgree(&.{0x00}); // '0' + 3 pad bits of zeros: bad padding
    try expectHuffmanDecodersAgree(&.{0x07}); // '0' + 3 one-bits: valid
}

/// Huffman-coded strings, in the format the length draw reads.
///
/// Every one of these is lifted out of an Appendix C block above — the string
/// literal's octets with its length prefix removed — so the corpus is the
/// RFC's own coded data rather than bytes chosen to look plausible. Then the
/// four padding edges the value test beside this one already pins: those are
/// where the two decoders can disagree, since the table bakes the §5.2 padding
/// rules in at comptime and the bit-walk applies them at run time.
const huffman_seeds = [_][]const u8{
    seedHex("f1e3c2e5f23a6ba0ab90f4ff"), // C.4: "www.example.com"
    seedHex("a8eb10649cbf"), // C.4: "no-cache"
    seedHex("25a849e95ba97d7f"), // C.4: "custom-key"
    seedHex("25a849e95bb8e8b4bf"), // C.4: "custom-value"
    seedHex("6402"), // C.6: "302"
    seedHex("640eff"), // C.6: "307" — the 3-octet spelling, with padding
    seedHex("aec3771a4b"), // C.6: "private"
    seedHex("d07abe941054d444a8200595040b8166e082a62d1bff"), // C.6: "Mon, 21 Oct 2013 20:13:21 GMT"
    seedHex("9d29ad171863c78f0b97c8e9ae82ae43d3"), // C.6: "https://www.example.com"
    seedHex("9bd9ab"), // C.6: "gzip"
    seedHex("94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007"), // C.6: the 55-octet set-cookie
    seedHex("ff"), // 8 bits of EOS prefix: too much padding
    seedHex("ffffffff"), // into the EOS code itself
    seedHex("00"), // '0' plus three zero pad bits: bad padding
    seedHex("07"), // '0' plus three one bits: valid
};

test "fuzz: huffman table decoder always agrees with the bit-walk" {
    try testing.fuzz({}, fuzzHuffmanDifferentialSmith, .{ .corpus = &huffman_seeds });
}

test "fuzz driver: HTTP_FUZZ (hpack-huffman)" {
    try fz.fuzz_driver.run(fuzzHuffmanDifferential, .{ .prefix = "HTTP_FUZZ", .name = "http-hpack-huffman" });
}

test "fuzz harness: huffman differential, 300 seeds, reaches every outcome" {
    try HuffMark.reach(fuzzHuffmanDifferential, "http-hpack-huffman", 300);
}

fn fuzzHuffmanDifferentialSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [fz.script_cap]u8 = undefined;
    const n = smith.slice(&script);
    try fz.runFrom(fuzzHuffmanDifferential, smith, script[0..n]);
}

fn fuzzHuffmanDifferential(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [256]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &huffman_seeds);
    try expectHuffmanDecodersAgree(buf[0..len]);
    // The agreed outcome, for the reach report.
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    if (huffmanDecodeAppend(gpa, &out, buf[0..len], 4096)) |_| {
        if (out.items.len != 0) HuffMark.mark(.decoded);
    } else |_| HuffMark.mark(.refused);
}

test "corpus: every huffman seed reaches both decoders, and the octets decoded are pinned" {
    // Octets, not calls: `huffmanDecodeAppend("")` succeeds with nothing
    // written and the two decoders trivially agree on it, so the collapsed
    // draw made this differential assert that two decoders produce the same
    // empty string — for every input, for as long as it ran. Decoded octets is
    // the number an empty input cannot produce.
    var nonempty: usize = 0;
    var decoded: usize = 0;
    var refused: usize = 0;
    for (huffman_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;

        try expectHuffmanDecodersAgree(buf[0..len]);

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        if (huffmanDecodeAppend(testing.allocator, &out, buf[0..len], 4096)) |_| {
            decoded += out.items.len;
        } else |_| refused += 1;
    }
    try testing.expectEqual(huffman_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 15 seeds non-empty, 0 octets decoded and 0
    // refusals before the draw was fixed; 15 / 171 / 3 after.
    try testing.expectEqual(@as(usize, 171), decoded);
    try testing.expectEqual(@as(usize, 3), refused);
}

// ── encoder search index: differential against the previous findField ───────

/// `Encoder.findField` as it was before the dynamic-table index: static
/// run, then a newest-first `mem.eql` scan of the whole dynamic table. Kept
/// only as the test oracle.
fn findFieldOld(e: *const Encoder, f: Field) Encoder.Match {
    var m: Encoder.Match = .{};
    if (static_names.get(f.name)) |run| {
        m.name = run.first;
        var i: usize = run.first;
        while (i < run.first + run.count) : (i += 1) {
            if (std.mem.eql(u8, static_table[i - 1].value, f.value)) {
                m.exact = i;
                return m;
            }
        }
    }
    const n = e.table.count();
    var i: usize = 1;
    while (i <= n) : (i += 1) {
        const entry = e.table.get(i).?;
        if (!std.mem.eql(u8, entry.name(), f.name)) continue;
        if (m.name == null) m.name = static_table.len + i;
        if (std.mem.eql(u8, entry.value(), f.value)) {
            m.exact = static_table.len + i;
            return m;
        }
    }
    return m;
}

/// `Encoder.encodeField` with the old search, on an encoder whose own
/// `findField` is never consulted. Same emission code, so any byte difference
/// comes from the search result alone.
fn encodeFieldOld(e: *Encoder, f: Field, out: *std.ArrayList(u8)) !void {
    if (f.sensitive or (e.default_sensitive and isDefaultSensitive(f))) {
        try e.encodeLiteral(f, 0x10, 4, findFieldOld(e, f).name, out, .never);
        return;
    }
    const m = findFieldOld(e, f);
    if (m.exact) |index| {
        try appendInt(e.gpa, out, 0x80, 7, index);
        return;
    }
    try e.encodeLiteral(f, 0x40, 6, m.name, out, .auto);
    try e.table.add(e.gpa, f.name, f.value);
}

const diff_static_names = [_][]const u8{
    ":status", ":method",       ":path",         "content-type", "content-length", "date",
    "server",  "cache-control", "vary",          "set-cookie",   "etag",           "accept-encoding",
    "cookie",  "location",      "authorization",
};
const diff_static_values = [_][]const u8{
    "200",         "204",           "206",       "304", "404",      "500",        "201", "GET", "POST", "/",
    "/index.html", "gzip, deflate", "text/html", "",    "no-cache", "max-age=60",
};

fn diffField(rnd: std.Random, buf: *[80]u8) Field {
    var f: Field = undefined;
    // Name: static (~50 %), a few custom repeated names, or a fresh random one.
    switch (rnd.uintLessThan(u8, 10)) {
        0...4 => f.name = diff_static_names[rnd.uintLessThan(usize, diff_static_names.len)],
        5...7 => {
            const custom = [_][]const u8{ "x-a", "x-b", "x-request-id", "x-trace", "x-abcdefghijklmnop" };
            f.name = custom[rnd.uintLessThan(usize, custom.len)];
        },
        else => {
            const n = 1 + rnd.uintLessThan(usize, 12);
            for (buf[0..n]) |*c| c.* = 'a' + rnd.uintLessThan(u8, 26);
            f.name = buf[0..n];
        },
    }
    // Value: a small pool (repeats), or random of varied length (0..60).
    if (rnd.uintLessThan(u8, 10) < 6) {
        f.value = diff_static_values[rnd.uintLessThan(usize, diff_static_values.len)];
    } else {
        // Mostly short over 3 symbols (so repeats occur), sometimes long.
        const n = if (rnd.uintLessThan(u8, 8) == 0) rnd.uintLessThan(usize, 60) else rnd.uintLessThan(usize, 3);
        for (buf[20..][0..n]) |*c| c.* = 'a' + rnd.uintLessThan(u8, 3);
        f.value = buf[20..][0..n];
    }
    f.sensitive = rnd.uintLessThan(u8, 20) == 0;
    return f;
}

test "encoder search: indexed findField equals the old scan; bytes identical (random sequences)" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x7541_0001);
    const rnd = prng.random();
    var total_fields: usize = 0;
    var dyn_exact: usize = 0;
    var dyn_name_only: usize = 0;
    var evictions: u64 = 0;

    for (0..60) |round| {
        const max: usize = switch (round % 5) {
            0 => 96, // tiny: ~2 entries, constant eviction
            1 => 300,
            2 => 1000,
            3 => 4096,
            else => 0, // no table at all until an update raises it
        };
        const mode: Encoder.HuffmanMode = if (round % 2 == 0) .auto else .never;
        var enc = Encoder.init(gpa, .{ .max_table_size = max, .huffman = mode });
        defer enc.deinit();
        var ref = Encoder.init(gpa, .{ .max_table_size = max, .huffman = mode });
        defer ref.deinit();
        var dec = Decoder.init(gpa, .{ .max_table_size = 4096 });
        defer dec.deinit();

        for (0..40) |_| {
            // Occasionally change the table size: both encoders alike.
            if (rnd.uintLessThan(u8, 8) == 0) {
                const sizes = [_]usize{ 0, 40, 96, 200, 512, 4096 };
                const ns = sizes[rnd.uintLessThan(usize, sizes.len)];
                enc.setMaxTableSize(ns);
                ref.setMaxTableSize(ns);
            }
            var fields: [8]Field = undefined;
            var bufs: [8][80]u8 = undefined;
            const nf = 1 + rnd.uintLessThan(usize, fields.len);
            for (fields[0..nf], 0..) |*f, i| f.* = diffField(rnd, &bufs[i]);

            var a: std.ArrayList(u8) = .empty;
            defer a.deinit(gpa);
            var b: std.ArrayList(u8) = .empty;
            defer b.deinit(gpa);

            // Encoder pre-block updates, then field by field so the index answer
            // is compared against the oracle at the exact table state it is asked in.
            try enc.encodeBlock(&.{}, &a); // emits pending §6.3 updates only
            try ref.encodeBlock(&.{}, &b);
            for (fields[0..nf]) |f| {
                const got = enc.findField(f);
                const want = findFieldOld(&enc, f);
                try testing.expectEqual(want.exact, got.exact);
                try testing.expectEqual(want.name, got.name);
                // The collision fallback is the old scan verbatim (when the
                // static table had no exact hit; otherwise findField returns early).
                if (want.exact == null or want.exact.? > static_table.len) {
                    var m0: Encoder.Match = .{};
                    if (static_names.get(f.name)) |run| m0.name = run.first;
                    const sc = enc.scanDynamic(f, m0);
                    try testing.expectEqual(want.exact, sc.exact);
                    try testing.expectEqual(want.name, sc.name);
                }
                total_fields += 1;
                if (got.exact) |x| {
                    if (x > static_table.len) dyn_exact += 1;
                } else if (got.name) |x| {
                    if (x > static_table.len) dyn_name_only += 1;
                }
                const before = enc.table.evicted;
                try enc.encodeField(f, null, &a);
                try encodeFieldOld(&ref, f, &b);
                evictions += enc.table.evicted - before;
                try testing.expectEqual(ref.table.count(), enc.table.count());
                try testing.expectEqual(ref.table.size, enc.table.size);
            }
            try testing.expectEqualSlices(u8, b.items, a.items);

            // What was emitted must decode to the fields that went in
            // (sensitive ones included; the decoder only tracks the flag).
            var hl = try dec.decodeBlock(a.items);
            defer hl.deinit(gpa);
            try testing.expectEqual(nf, hl.fields.len);
            for (fields[0..nf], hl.fields) |f, g| {
                try testing.expectEqualStrings(f.name, g.name);
                try testing.expectEqualStrings(f.value, g.value);
            }
        }
        // Index and table stay consistent: every live entry is reachable.
        var i: usize = 1;
        while (enc.table.get(i)) |te| : (i += 1) {
            const f: Field = .{ .name = te.name(), .value = te.value() };
            try testing.expectEqual(findFieldOld(&enc, f).exact, enc.findField(f).exact);
            try testing.expect(enc.findField(f).exact != null);
        }
        // Nothing stale: the maps never hold more keys than live entries.
        try testing.expect(enc.table.name_index.count() <= enc.table.count());
        try testing.expect(enc.table.pair_index.count() <= enc.table.count());
    }
    // The run must actually have exercised dynamic hits and eviction.
    if (total_fields <= 5000 or dyn_exact <= 100 or dyn_name_only <= 200 or evictions <= 200)
        std.debug.print("coverage: fields={d} dyn_exact={d} dyn_name_only={d} evictions={d}\n", .{ total_fields, dyn_exact, dyn_name_only, evictions });
    try testing.expect(total_fields > 5000);
    try testing.expect(dyn_exact > 100);
    try testing.expect(dyn_name_only > 200);
    try testing.expect(evictions > 200);
}

test "encoder hint: positional repeats, buffers refilled in place, eviction -- bytes identical to the search" {
    // `encodeBlock` with its per-position hints against the old scan field by
    // field. Blocks repeat their fields position by position (a response head)
    // with a few changes each: a field redrawn into its own buffer (same
    // address, new bytes), one byte of a value flipped in place, two
    // positions swapped, `sensitive` toggled. Up to 40 fields, past `recent_len`.
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x7541_0017);
    const rnd = prng.random();
    var hits: usize = 0;
    var stale: usize = 0;
    var evicted_hints: usize = 0;
    var past_len: usize = 0;
    for (0..40) |round| {
        const max: usize = switch (round % 4) {
            0 => 96,
            1 => 300,
            2 => 4096,
            else => 0,
        };
        const mode: Encoder.HuffmanMode = if (round % 2 == 0) .auto else .never;
        var enc = Encoder.init(gpa, .{ .max_table_size = max, .huffman = mode });
        defer enc.deinit();
        var ref = Encoder.init(gpa, .{ .max_table_size = max, .huffman = mode });
        defer ref.deinit();
        var dec = Decoder.init(gpa, .{ .max_table_size = 4096 });
        defer dec.deinit();
        var fields: [40]Field = undefined;
        var bufs: [40][80]u8 = undefined;
        var nf = 1 + rnd.uintLessThan(usize, fields.len);
        for (&fields, 0..) |*f, i| f.* = diffField(rnd, &bufs[i]);
        for (0..40) |_| {
            if (rnd.uintLessThan(u8, 10) == 0) {
                const sizes = [_]usize{ 0, 40, 96, 200, 512, 4096 };
                const ns = sizes[rnd.uintLessThan(usize, sizes.len)];
                enc.setMaxTableSize(ns);
                ref.setMaxTableSize(ns);
            }
            if (rnd.uintLessThan(u8, 8) == 0) nf = 1 + rnd.uintLessThan(usize, fields.len);
            for (0..rnd.uintLessThan(usize, 4)) |_| {
                const i = rnd.uintLessThan(usize, nf);
                switch (rnd.uintLessThan(u8, 4)) {
                    0 => fields[i] = diffField(rnd, &bufs[i]),
                    1 => if (fields[i].value.len > 0) {
                        // Only a value that lives in a test buffer may change.
                        const p = @intFromPtr(fields[i].value.ptr);
                        for (&bufs) |*b| if (p >= @intFromPtr(b) and p < @intFromPtr(b) + b.len) {
                            const v: [*]u8 = @ptrFromInt(p);
                            v[0] = if (v[0] == 'a') 'b' else 'a';
                            break;
                        };
                    },
                    2 => std.mem.swap(Field, &fields[i], &fields[rnd.uintLessThan(usize, nf)]),
                    else => fields[i].sensitive = !fields[i].sensitive,
                }
            }
            for (fields[0..@min(nf, Encoder.recent_len)], enc.recent[0..@min(nf, Encoder.recent_len)]) |f, h| {
                if (enc.recall(h, f) != null) {
                    hits += 1;
                } else if (h != Encoder.recent_none) {
                    stale += 1;
                    if (h >= Encoder.recent_dynamic and h - Encoder.recent_dynamic < enc.table.evicted) evicted_hints += 1;
                }
            }
            if (nf > Encoder.recent_len) past_len += 1;
            var a: std.ArrayList(u8) = .empty;
            defer a.deinit(gpa);
            var b: std.ArrayList(u8) = .empty;
            defer b.deinit(gpa);
            try enc.encodeBlock(fields[0..nf], &a);
            try ref.encodeBlock(&.{}, &b);
            for (fields[0..nf]) |f| try encodeFieldOld(&ref, f, &b);
            try testing.expectEqualSlices(u8, b.items, a.items);
            try testing.expectEqual(ref.table.count(), enc.table.count());
            try testing.expectEqual(ref.table.size, enc.table.size);
            var hl = try dec.decodeBlock(a.items);
            defer hl.deinit(gpa);
            for (fields[0..nf], hl.fields) |f, g| {
                try testing.expectEqualStrings(f.name, g.name);
                try testing.expectEqualStrings(f.value, g.value);
            }
        }
    }
    if (hits <= 2000 or stale <= 500 or evicted_hints <= 100 or past_len <= 100)
        std.debug.print("coverage: hits={d} stale={d} evicted_hints={d} past_len={d}\n", .{ hits, stale, evicted_hints, past_len });
    try testing.expect(hits > 2000);
    try testing.expect(stale > 500);
    try testing.expect(evicted_hints > 100);
    try testing.expect(past_len > 100);
}

test "encoder hint: a slot names the static index or the entry the field went into; none for a secret or an entry too large" {
    const gpa = testing.allocator;
    var enc = Encoder.init(gpa, .{});
    defer enc.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    const block = [_]Field{
        .{ .name = ":status", .value = "200" }, // static index 8
        .{ .name = "x-a", .value = "1" }, // inserted: sequence 0
        .{ .name = "authorization", .value = "secret" }, // never indexed
    };
    try enc.encodeBlock(&block, &out);
    try testing.expectEqual(@as(u64, 8), enc.recent[0]);
    try testing.expectEqual(Encoder.recent_dynamic + 0, enc.recent[1]);
    try testing.expectEqual(Encoder.recent_none, enc.recent[2]);
    // The last static index is still static (61 = `www-authenticate: ""`).
    var last = Encoder.init(gpa, .{});
    defer last.deinit();
    try last.encodeBlock(&.{.{ .name = "www-authenticate", .value = "" }}, &out);
    try testing.expectEqual(@as(u64, static_table.len), last.recent[0]);
    out.clearRetainingCapacity();
    try last.encodeBlock(&.{.{ .name = "www-authenticate", .value = "" }}, &out);
    try testing.expectEqualSlices(u8, &.{0x80 | 61}, out.items);
    out.clearRetainingCapacity();
    // The same block again: both by index from the hints, the secret raw again.
    out.clearRetainingCapacity();
    try enc.encodeBlock(&block, &out);
    try testing.expectEqualSlices(u8, &.{ 0x88, 0xbe }, out.items[0..2]);
    try testing.expectEqual(@as(u8, 0x10 | 0x0f), out.items[2]); // §6.2.3, name index 23 = 15 + 8
    // `x-a` at a position whose hint names nothing: found by the search at
    // combined index 64 (two newer entries), and the slot then names sequence 0.
    out.clearRetainingCapacity();
    try enc.encodeBlock(&.{ .{ .name = "x-b", .value = "2" }, .{ .name = "x-q", .value = "9" }, .{ .name = "x-a", .value = "1" } }, &out);
    try testing.expectEqual(Encoder.recent_dynamic + 1, enc.recent[0]);
    try testing.expectEqual(Encoder.recent_dynamic + 2, enc.recent[1]);
    try testing.expectEqual(Encoder.recent_dynamic + 0, enc.recent[2]);
    try testing.expectEqual(@as(u8, 0x80 | 64), out.items[out.items.len - 1]);

    // After an eviction the slot still names the sequence, not the index.
    var two = Encoder.init(gpa, .{ .max_table_size = 2 * (32 + 2) });
    defer two.deinit();
    for ([_][]const u8{ "a", "b", "c" }, [_][]const u8{ "1", "2", "3" }) |n, v|
        try two.encodeBlock(&.{.{ .name = n, .value = v }}, &out); // "c" evicts "a" (sequence 0)
    try testing.expectEqual(@as(u64, 1), two.table.evicted);
    try testing.expectEqual(Encoder.recent_dynamic + 2, two.recent[0]);
    out.clearRetainingCapacity();
    try two.encodeBlock(&.{.{ .name = "b", .value = "2" }}, &out); // found at 63 = sequence 1
    try testing.expectEqualSlices(u8, &.{0x80 | 63}, out.items);
    try testing.expectEqual(Encoder.recent_dynamic + 1, two.recent[0]);

    // An entry larger than the whole table is never inserted: no hint.
    var small = Encoder.init(gpa, .{ .max_table_size = 40 });
    defer small.deinit();
    out.clearRetainingCapacity();
    try small.encodeBlock(&.{.{ .name = "x-long", .value = "0123456789" }}, &out);
    try testing.expectEqual(@as(usize, 0), small.table.count());
    try testing.expectEqual(Encoder.recent_none, small.recent[0]);
    // One that just fits is, and is named.
    try small.encodeBlock(&.{.{ .name = "x", .value = "1234567" }}, &out);
    try testing.expectEqual(@as(usize, 1), small.table.count());
    try testing.expectEqual(Encoder.recent_dynamic + 0, small.recent[0]);
}

test "encoder search: same name+value re-added after eviction, and duplicate names (newest wins)" {
    const gpa = testing.allocator;
    var enc = Encoder.init(gpa, .{ .max_table_size = 4096 });
    defer enc.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    // Three values under one custom name: index of the name = the newest.
    try enc.encodeBlock(&.{
        .{ .name = "x-k", .value = "1" },
        .{ .name = "x-k", .value = "2" },
        .{ .name = "x-k", .value = "3" },
    }, &out);
    var m = enc.findField(.{ .name = "x-k", .value = "9" });
    try testing.expectEqual(@as(?u64, 62), m.name); // newest = dynamic index 1
    try testing.expectEqual(@as(?u64, null), m.exact);
    m = enc.findField(.{ .name = "x-k", .value = "1" });
    try testing.expectEqual(@as(?u64, 64), m.exact); // oldest of the three
    // Shrink so only the newest survives, then the older pair is gone from the index too.
    enc.setMaxTableSize(DynamicTable.entrySize("x-k", "3"));
    try testing.expectEqual(@as(usize, 1), enc.dynamicTableCount());
    m = enc.findField(.{ .name = "x-k", .value = "1" });
    try testing.expectEqual(@as(?u64, 62), m.name);
    try testing.expectEqual(@as(?u64, null), m.exact);
    enc.setMaxTableSize(0);
    m = enc.findField(.{ .name = "x-k", .value = "3" });
    try testing.expectEqual(@as(?u64, null), m.name);
    try testing.expectEqual(@as(?u64, null), m.exact);
    // Same pair re-added after the table was emptied.
    enc.setMaxTableSize(4096);
    try enc.encodeBlock(&.{.{ .name = "x-k", .value = "1" }}, &out);
    m = enc.findField(.{ .name = "x-k", .value = "1" });
    try testing.expectEqual(@as(?u64, 62), m.exact);
}

test "sensitive fields: never indexed, value raw even under .auto; credentials by default (nghttp2 policy)" {
    const gpa = testing.allocator;
    const bearer = "Bearer eyJhbGciOiJFUzI1NiJ9.e30.c2ln"; // Huffman would be shorter
    try testing.expect(huffmanEncodedLen(bearer) < bearer.len);

    var enc: Encoder = .init(gpa, .{});
    defer enc.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);

    // Unmarked `authorization`: §6.2.3 with static name index 23
    // (0x1f, 23 - 15 = 8), then the value with H = 0 and its raw octets.
    try enc.encodeBlock(&.{.{ .name = "authorization", .value = bearer }}, &out);
    try testing.expectEqualSlices(u8, &.{ 0x1f, 0x08, bearer.len }, out.items[0..3]);
    try testing.expectEqualStrings(bearer, out.items[3..]);
    try testing.expectEqual(@as(usize, 0), enc.dynamicTableCount());

    // A short cookie is never indexed; a long one is indexed as before.
    out.clearRetainingCapacity();
    try enc.encodeBlock(&.{.{ .name = "cookie", .value = "sid=0123456789" }}, &out);
    try testing.expectEqual(@as(u8, 0x10), out.items[0] & 0xf0);
    try testing.expectEqual(@as(u8, 0), out.items[2] & 0x80);
    try testing.expectEqual(@as(usize, 0), enc.dynamicTableCount());
    out.clearRetainingCapacity();
    try enc.encodeBlock(&.{.{ .name = "cookie", .value = "theme=dark; lang=cs-CZ" }}, &out);
    try testing.expectEqual(@as(u8, 0x40), out.items[0] & 0xc0);
    try testing.expectEqual(@as(usize, 1), enc.dynamicTableCount());

    // `proxy-authorization` (static 49), and a caller-marked field with a
    // name the encoder must send literally: name may be Huffman, value not.
    out.clearRetainingCapacity();
    try enc.encodeBlock(&.{.{ .name = "proxy-authorization", .value = bearer }}, &out);
    try testing.expectEqualSlices(u8, &.{ 0x1f, 49 - 15, bearer.len }, out.items[0..3]);
    out.clearRetainingCapacity();
    try enc.encodeBlock(&.{.{ .name = "x-api-key", .value = bearer, .sensitive = true }}, &out);
    try testing.expectEqual(@as(u8, 0x10), out.items[0]);
    const name_len = out.items[1] & 0x7f;
    try testing.expect(out.items[1] & 0x80 != 0); // the name went Huffman
    try testing.expectEqual(@as(u8, bearer.len), out.items[2 + name_len]); // H = 0
    try testing.expectEqualStrings(bearer, out.items[3 + name_len ..]);

    // The decoder sees each as sensitive, so a relay keeps the protection.
    var dec: Decoder = .init(gpa, .{});
    defer dec.deinit();
    var hl = try dec.decodeBlock(out.items);
    defer hl.deinit(gpa);
    try testing.expect(hl.fields[0].sensitive);
}

test "sensitive fields: default_sensitive = false indexes credentials like any field" {
    const gpa = testing.allocator;
    var enc: Encoder = .init(gpa, .{ .default_sensitive = false });
    defer enc.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try enc.encodeBlock(&.{.{ .name = "authorization", .value = "Basic dXNlcjpwYXNz" }}, &out);
    try testing.expectEqual(@as(u8, 0x40), out.items[0] & 0xc0);
    try testing.expectEqual(@as(usize, 1), enc.dynamicTableCount());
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

test "re-audit 2026-10-28: hpack: Decoder table-size ceiling is clamped to max_table_size_limit" {
    const gpa = testing.allocator;
    var d = Decoder.init(gpa, .{ .max_table_size = std.math.maxInt(usize) });
    defer d.deinit();
    try testing.expectEqual(max_table_size_limit, d.table.max_size);
    try testing.expectEqual(max_table_size_limit, d.settings_max_table_size);

    d.setMaxTableSize(1024);
    try testing.expectEqual(@as(usize, 1024), d.settings_max_table_size);
    // One past the limit (boundary), then far past it.
    d.setMaxTableSize(max_table_size_limit + 1);
    try testing.expectEqual(max_table_size_limit, d.settings_max_table_size);
    d.setMaxTableSize(1024);
    d.setMaxTableSize(std.math.maxInt(usize));
    try testing.expectEqual(max_table_size_limit, d.settings_max_table_size);
    // Exactly the limit is kept.
    d.setMaxTableSize(1024);
    d.setMaxTableSize(max_table_size_limit);
    try testing.expectEqual(max_table_size_limit, d.settings_max_table_size);
}

test "re-audit 2026-10-28: hpack: Encoder table size is clamped to max_table_size_limit" {
    const gpa = testing.allocator;
    var e = Encoder.init(gpa, .{ .max_table_size = std.math.maxInt(usize) });
    defer e.deinit();
    try testing.expectEqual(max_table_size_limit, e.table.max_size);

    e.setMaxTableSize(1024);
    try testing.expectEqual(@as(usize, 1024), e.table.max_size);
    e.setMaxTableSize(std.math.maxInt(usize));
    try testing.expectEqual(max_table_size_limit, e.table.max_size);
    try testing.expectEqual(@as(?usize, max_table_size_limit), e.pending_final);
}

// ── whole-module mutation run 2026-11-06: tests the schemata asked for ──────

test "HeaderList.deinit frees the strings of a hand-built list one by one" {
    const gpa = testing.allocator;
    const fields = try gpa.alloc(Field, 2);
    fields[0] = .{ .name = try gpa.dupe(u8, "x"), .value = try gpa.dupe(u8, "y") };
    fields[1] = .{ .name = try gpa.dupe(u8, "k"), .value = try gpa.dupe(u8, "v") };
    var hl: HeaderList = .{ .fields = fields };
    hl.deinit(gpa); // the leak checker fails the test when a string is skipped
}

test "Huffman decode: the output limit counts a symbol completing in either nibble, both decoders" {
    const gpa = testing.allocator;
    // 'a' is the 5-bit code 00011: in "aa" the second symbol completes in the
    // high nibble of byte 1, in "aaa" the third completes in the low nibble.
    const cases = [_]struct { input: []const u8, limit: usize, want: ?[]const u8 }{
        .{ .input = "\x18\xff", .limit = 1, .want = null },
        .{ .input = "\x18\xff", .limit = 2, .want = "aa" },
        .{ .input = "\x18\xc7", .limit = 2, .want = null },
        .{ .input = "\x18\xc7", .limit = 3, .want = "aaa" },
        .{ .input = "\x18\xc7", .limit = 0, .want = null },
    };
    for (cases) |c| {
        inline for (.{ huffmanDecodeAppend, huffmanDecodeBitwalk }) |decode| {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            if (c.want) |want| {
                _ = try decode(gpa, &out, c.input, c.limit);
                try testing.expectEqualStrings(want, out.items);
            } else {
                try testing.expectError(error.HeaderListTooLarge, decode(gpa, &out, c.input, c.limit));
            }
        }
    }
}

test "Huffman decode: an explicit EOS is an error whichever nibble completes it" {
    const gpa = testing.allocator;
    // 30 one bits are EOS. Alone it completes in the low nibble of byte 3;
    // behind one 5-bit symbol ('a') in the high nibble of byte 4.
    for ([_][]const u8{ "\xff\xff\xff\xff", "\x1f\xff\xff\xff\xff" }) |input| {
        inline for (.{ huffmanDecodeAppend, huffmanDecodeBitwalk }) |decode| {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            try testing.expectError(error.HuffmanError, decode(gpa, &out, input, 1000));
        }
    }
}

test "Huffman decode: the NUL octet survives at every bit alignment, both decoders" {
    const gpa = testing.allocator;
    // Symbol 0 is a 13-bit code, so after 0..7 five-bit 'a' codes it completes
    // in the high or the low nibble of different bytes; a decoder that tests
    // `sym > 0` instead of `>= 0` loses it.
    var plain: [12]u8 = undefined;
    for (0..8) |n| {
        @memset(plain[0..n], 'a');
        plain[n] = 0;
        plain[n + 1] = 0;
        const s = plain[0 .. n + 2];
        var enc: std.ArrayList(u8) = .empty;
        defer enc.deinit(gpa);
        try huffmanEncode(gpa, &enc, s);
        inline for (.{ huffmanDecodeAppend, huffmanDecodeBitwalk }) |decode| {
            var out: std.ArrayList(u8) = .empty;
            defer out.deinit(gpa);
            _ = try decode(gpa, &out, enc.items, 1000);
            try testing.expectEqualSlices(u8, s, out.items);
        }
    }
}

// ── freed-block wipes: decoded header bytes never go back unzeroed ──────────
//
// Each test hands the codec a `ScrubAlloc` and fails if a block that held the
// marker goes back to it un-zeroed. ⚠ Meaningful in ReleaseFast only: a safe
// build's `free` poisons the block itself, hiding a missing wipe. Run:
// `scripts/modtest http -Doptimize=ReleaseFast -Dtest-filter=wipe:`.

const wipe_marker = "WIPE-SECRET-hpw-0123456789";

/// `0x00` literal (no indexing, new name) or, with `index`, `0x40` literal with
/// incremental indexing; raw (non-Huffman) strings, each under 127 octets.
fn wipeLiteral(buf: []u8, first: u8, name: []const u8, value: []const u8) []u8 {
    var n: usize = 0;
    buf[n] = first;
    n += 1;
    buf[n] = @intCast(name.len);
    n += 1;
    @memcpy(buf[n..][0..name.len], name);
    n += name.len;
    buf[n] = @intCast(value.len);
    n += 1;
    @memcpy(buf[n..][0..value.len], value);
    n += value.len;
    return buf[0..n];
}

test "wipe: HeaderList.deinit zeroes decoded storage (shrink that cannot resize, and one that can)" {
    for ([_]bool{ false, true }) |can_resize| {
        var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = can_resize };
        var dec: Decoder = .init(w.allocator(), .{});
        defer dec.deinit();
        var blk: [128]u8 = undefined;
        var hl = try dec.decodeBlock(wipeLiteral(&blk, 0x00, "x-secret", wipe_marker));
        try testing.expectEqualStrings(wipe_marker, hl.fields[0].value);
        hl.deinit(w.allocator());
        try testing.expectEqual(@as(usize, 0), w.dirty_frees);
    }
}

test "wipe: HeaderList.deinit zeroes the strings of a hand-built list" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = true };
    const gpa = w.allocator();
    const fields = try gpa.alloc(Field, 1);
    fields[0] = .{ .name = try gpa.dupe(u8, wipe_marker), .value = try gpa.dupe(u8, wipe_marker) };
    var hl: HeaderList = .{ .fields = fields };
    hl.deinit(gpa);
    // Two blocks held the marker (name and value); both went back zeroed.
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

test "wipe: decoder storage growth frees clean blocks (many long fields from one table entry)" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = false };
    var dec: Decoder = .init(w.allocator(), .{});
    defer dec.deinit();
    var blk: [160]u8 = undefined;
    var val: [115]u8 = @splat('.');
    @memcpy(val[0..wipe_marker.len], wipe_marker);
    var hl1 = try dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-secret", &val));
    hl1.deinit(w.allocator());
    // 200 indexed references to that entry (index 62): 200 B of block, ~20 KB of
    // storage over a first allocation of 200 * 4 + 64.
    const refs: [200]u8 = @splat(0xBE);
    var hl2 = try dec.decodeBlock(&refs);
    try testing.expectEqual(@as(usize, 200), hl2.fields.len);
    hl2.deinit(w.allocator());
    // The live table entry has not been freed yet: every other block was clean.
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

test "an indexed field with an empty name and value: evicted, and freed with the table" {
    // `40 00 00`: legal to HPACK (RFC 7541 §6.2.1); its entry owns a block of
    // no octets. The wipe rounded that block's address up past the last one.
    for ([_][]const u8{ "\x40\x00\x00", "\x40\x00\x00\x40\x00\x00" }) |block| {
        for ([_]bool{ false, true }) |evict| {
            var dec: Decoder = .init(testing.allocator, .{});
            defer dec.deinit();
            var fields = try dec.decodeBlock(block);
            defer fields.deinit(testing.allocator);
            try testing.expectEqual(block.len / 3, fields.fields.len);
            try testing.expectEqual(block.len / 3, dec.table.count());
            if (!evict) continue;
            var none = try dec.decodeBlock("\x20"); // table size 0
            defer none.deinit(testing.allocator);
            try testing.expectEqual(@as(usize, 0), dec.table.count());
        }
    }
}

test "wipe: dynamic-table eviction by a size update zeroes the entry" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = true };
    var dec: Decoder = .init(w.allocator(), .{});
    defer dec.deinit();
    var blk: [128]u8 = undefined;
    var hl = try dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-secret", wipe_marker));
    hl.deinit(w.allocator());
    try testing.expectEqual(@as(usize, 1), dec.dynamicTableCount());
    var hl2 = try dec.decodeBlock(&.{0x20}); // size update to 0
    hl2.deinit(w.allocator());
    try testing.expectEqual(@as(usize, 0), dec.dynamicTableCount());
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

test "wipe: dynamic-table eviction by overflowing inserts zeroes the oldest entry" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = true };
    var dec: Decoder = .init(w.allocator(), .{ .max_table_size = 200 });
    defer dec.deinit();
    var blk: [128]u8 = undefined;
    // Each entry is 8 + 25 + 32 = 65 octets: the fourth pushes the first out.
    for (0..4) |_| {
        var hl = try dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-secret", wipe_marker));
        hl.deinit(w.allocator());
    }
    try testing.expectEqual(@as(usize, 3), dec.dynamicTableCount());
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

test "wipe: an entry larger than the whole table empties it zeroed" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = true };
    var dec: Decoder = .init(w.allocator(), .{ .max_table_size = 128 });
    defer dec.deinit();
    var blk: [160]u8 = undefined;
    var hl = try dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-secret", wipe_marker));
    hl.deinit(w.allocator());
    try testing.expectEqual(@as(usize, 1), dec.dynamicTableCount());
    var hl2 = try dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-big", &@as([120]u8, @splat('.'))));
    hl2.deinit(w.allocator());
    try testing.expectEqual(@as(usize, 0), dec.dynamicTableCount());
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

test "wipe: Decoder.deinit zeroes the dynamic table" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = true };
    var dec: Decoder = .init(w.allocator(), .{});
    var blk: [128]u8 = undefined;
    var hl = try dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-secret", wipe_marker));
    hl.deinit(w.allocator());
    try testing.expectEqual(@as(usize, 0), w.dirty_frees); // live entry, nothing freed yet
    dec.deinit();
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

test "wipe: an allocation failure at any point frees only zeroed blocks" {
    // Whichever allocation fails (storage, spans, the table entry, the table's
    // entry list, a shrink, the field list), the blocks that go back hold no marker.
    var blk: [128]u8 = undefined;
    var fail_at: usize = 1;
    while (fail_at <= 8) : (fail_at += 1) {
        for ([_]bool{ false, true }) |can_resize| {
            var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = can_resize, .fail_at = fail_at - 1 };
            var dec: Decoder = .init(w.allocator(), .{});
            if (dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-secret", wipe_marker))) |hl| {
                var l = hl;
                l.deinit(w.allocator());
            } else |err| try testing.expectEqual(error.OutOfMemory, err);
            dec.deinit();
            try testing.expectEqual(@as(usize, 0), w.dirty_frees);
        }
    }
}

test "wipe: storage growth through name references (indexed name, empty value) frees clean blocks" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = false };
    var dec: Decoder = .init(w.allocator(), .{});
    defer dec.deinit();
    var blk: [160]u8 = undefined;
    var hl1 = try dec.decodeBlock(wipeLiteral(&blk, 0x40, wipe_marker, "."));
    hl1.deinit(w.allocator());
    // `0x0f 0x2f 0x00`: literal without indexing, name = entry 62, empty value:
    // 3 octets of block, 25 octets of storage.
    var refs: [3 * 60]u8 = undefined;
    for (0..60) |k| @memcpy(refs[k * 3 ..][0..3], &[_]u8{ 0x0f, 0x2f, 0x00 });
    var hl2 = try dec.decodeBlock(&refs);
    try testing.expectEqual(@as(usize, 60), hl2.fields.len);
    hl2.deinit(w.allocator());
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

/// Whether the last of `appends` (octet counts, after `refs` indexed fields of
/// `f` octets each) outgrows the storage `decodeBlock` allocates for a block of
/// `block_len` octets: first block * 4 + 64, then `ensureUnusedCapacityWiped`'s
/// doubling.
fn wipeLastAppendGrows(refs: usize, f: usize, block_len: usize, tail: []const usize) bool {
    var cap: usize = block_len * 4 + 64;
    var used: usize = 0;
    var grew = false;
    for (0..refs + tail.len) |k| {
        const n = if (k < refs) f else tail[k - refs];
        grew = used + n > cap;
        if (grew) {
            cap = @max(cap, 64);
            while (cap < used + n) cap *= 2;
        }
        used += n;
    }
    return grew;
}

test "wipe: growth inside a raw string literal and inside a Huffman literal frees clean blocks" {
    var vbuf: [100]u8 = @splat('.');
    @memcpy(vbuf[0..wipe_marker.len], wipe_marker);
    const f = "x-secret".len + vbuf.len;
    // Huffman-coded value of 60 'a': a 5-bit code, 38 octets; the decoder reserves 61.
    var hv: std.ArrayList(u8) = .empty;
    defer hv.deinit(testing.allocator);
    try huffmanEncode(testing.allocator, &hv, &@as([60]u8, @splat('a')));
    try testing.expect(hv.items.len < 127);
    for ([_]bool{ false, true }) |huff| {
        const lit_len: usize = if (huff) 3 + 1 + hv.items.len else 3 + 1 + 100;
        const tail = if (huff) [_]usize{ 1, hv.items.len * 8 / 5 + 1 } else [_]usize{ 1, 100 };
        var refs: usize = 1;
        while (!wipeLastAppendGrows(refs, f, refs + lit_len, &tail)) : (refs += 1) {
            try testing.expect(refs < 400);
        }
        var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = false };
        var dec: Decoder = .init(w.allocator(), .{});
        defer dec.deinit();
        var blk: [160]u8 = undefined;
        var hl1 = try dec.decodeBlock(wipeLiteral(&blk, 0x40, "x-secret", &vbuf));
        hl1.deinit(w.allocator());
        var big: std.ArrayList(u8) = .empty;
        defer big.deinit(testing.allocator);
        try big.appendNTimes(testing.allocator, 0xBE, refs);
        try big.appendSlice(testing.allocator, &.{ 0x00, 0x01, 'x' });
        if (huff) {
            try big.append(testing.allocator, 0x80 | @as(u8, @intCast(hv.items.len)));
            try big.appendSlice(testing.allocator, hv.items);
        } else {
            try big.append(testing.allocator, 100);
            try big.appendSlice(testing.allocator, &@as([100]u8, @splat('v')));
        }
        var hl2 = try dec.decodeBlock(big.items);
        try testing.expectEqual(refs + 1, hl2.fields.len);
        hl2.deinit(w.allocator());
        try testing.expectEqual(@as(usize, 0), w.dirty_frees);
    }
}

test "wipe: Encoder.deinit and eviction zero the values it indexed" {
    var w: zeroize.ScrubAlloc = .{ .child = testing.allocator, .needle = wipe_marker, .can_resize = true };
    var enc: Encoder = .init(w.allocator(), .{ .max_table_size = 200, .default_sensitive = false });
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(testing.allocator);
    // Reserved up front so `out` (caller-owned, holds the raw values) never grows
    // through the watched allocator.
    try out.ensureTotalCapacity(testing.allocator, 4096);
    for (0..4) |_| { // the fourth distinct entry evicts the first
        const fields = [_]Field{.{ .name = "x-secret", .value = wipe_marker }};
        try enc.encodeBlock(&fields, &out);
        const fields2 = [_]Field{.{ .name = "x-other", .value = wipe_marker ++ "1" }};
        try enc.encodeBlock(&fields2, &out);
    }
    enc.deinit();
    try testing.expectEqual(@as(usize, 0), w.dirty_frees);
}

/// Slots a lookup of an absent hash walks: std's maps probe linearly until a
/// slot that was never used, and a removed one does not count.
fn maxMissProbes(map: *const std.AutoHashMapUnmanaged(u64, u64)) usize {
    const cap = map.capacity();
    var most: usize = 0;
    for (0..2000) |k| {
        var i: usize = @intCast((std.hash_map.AutoContext(u64){}).hash(1_000_000 + k * 7919) & (cap - 1));
        var n: usize = 0;
        while (n < cap and !map.metadata.?[i].isFree()) : (n += 1) i = (i + 1) & (cap - 1);
        most = @max(most, n);
    }
    return most;
}

test "a long header churn leaves the encoder's indices short to probe" {
    const gpa = testing.allocator;
    var enc: Encoder = .init(gpa, .{});
    defer enc.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var name: [24]u8 = undefined;
    var value: [24]u8 = undefined;
    for (0..20_000) |i| {
        out.clearRetainingCapacity();
        try enc.encodeBlock(&.{.{
            .name = try std.mem.print(&name, "x-churn-{d}", .{i}),
            .value = try std.mem.print(&value, "v{d}", .{i}),
        }}, &out);
    }
    try testing.expect(enc.table.count() > 8);
    try testing.expect(maxMissProbes(&enc.table.name_index) < enc.table.name_index.capacity() / 2);
    try testing.expect(maxMissProbes(&enc.table.pair_index) < enc.table.pair_index.capacity() / 2);
    var i: usize = 1;
    while (enc.table.get(i)) |te| : (i += 1) {
        try testing.expect(enc.findField(.{ .name = te.name(), .value = te.value() }).exact != null);
    }
}
