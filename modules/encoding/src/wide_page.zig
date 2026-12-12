// SPDX-License-Identifier: MIT
//! `Custom256`: a single-byte page whose low half is NOT ASCII (EBCDIC).
//! The interface is that of `Custom` (`decodeByte`, `encodeCp`, `decodeToUtf8`,
//! `encodeInto`), so `decodeCustom` / `encodeCustom` take it too.
//!
//! Provenance: original work of the zig-libs authors (MIT).

const std = @import("std");
const core = @import("core.zig");

/// A single-byte page of your own where `decode_table[b]` is the code point of
/// byte `b` for ALL 256 bytes (`0xFFFF` = no character: decodes to U+FFFD,
/// `fatal` refuses it). Unlike `Custom` nothing is assumed about ASCII: the
/// bytes 0x00..0x7F are not the ASCII characters, and an ASCII character is
/// encoded through the table like any other.
///
/// Encoding differences from `Custom` (an ASCII page passes ill-formed UTF-8
/// through byte for byte, which has no meaning in EBCDIC): an ill-formed UTF-8
/// byte is U+FFFD, that is an unmappable code point; the substitute of
/// `.question_mark` is the page's own `?`, and `.html_ncr` writes `&#NNNN;`
/// in the page's own bytes. A page must therefore map `? & # ;` and the ten
/// digits (checked at compile time). When two bytes decode to one code point
/// the FIRST one encodes it.
pub fn Custom256(comptime decode_table: [256]u16) type {
    return struct {
        /// The table this page was built from.
        pub const decode = decode_table;
        /// A decode-table entry with no character.
        pub const unmapped = core.unmapped;

        const utf8: [256][4]u8 = blk: {
            @setEvalBranchQuota(100_000);
            var tab: [256][4]u8 = undefined;
            for (decode_table, 0..) |cp, i| {
                var b: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(if (cp == unmapped) 0xFFFD else cp, &b) catch unreachable;
                tab[i] = .{ b[0], b[1], b[2], n };
            }
            const final = tab;
            break :blk final;
        };

        /// Code point -> byte over the BMP in two levels (`0xFFFF` = none: byte
        /// 0 is a real byte here, unlike `core.SingleByte`).
        const rev = blk: {
            @setEvalBranchQuota(200_000);
            var hi: [256]u8 = @splat(0);
            var n: usize = 0;
            for (decode_table) |cp| {
                if (cp == unmapped) continue;
                if (hi[cp >> 8] == 0) {
                    n += 1;
                    hi[cp >> 8] = n;
                }
            }
            var blocks: [n + 1][256]u16 = @splat(@splat(0xFFFF));
            for (decode_table, 0..) |cp, i| {
                if (cp == unmapped) continue;
                const slot = &blocks[hi[cp >> 8]][cp & 0xFF];
                if (slot.* == 0xFFFF) slot.* = @intCast(i);
            }
            const Rev = struct { hi: [256]u8, blocks: [n + 1][256]u16 };
            const final: Rev = .{ .hi = hi, .blocks = blocks };
            break :blk final;
        };

        /// The code point of `byte`, or null when the page has none.
        pub fn decodeByte(byte: u8) ?u21 {
            const cp = decode_table[byte];
            return if (cp == unmapped) null else cp;
        }

        /// The byte of `cp`, or null when the page lacks it.
        pub fn encodeCp(cp: u21) ?u8 {
            if (cp > 0xFFFF) return null;
            const b = rev.blocks[rev.hi[cp >> 8]][cp & 0xFF];
            return if (b == 0xFFFF) null else @intCast(b);
        }

        // The bytes of the substitutes, resolved once; a page without them does not compile.
        const q_byte = req('?');
        const amp_byte = req('&');
        const hash_byte = req('#');
        const semi_byte = req(';');
        const digit_byte: [10]u8 = blk: {
            var d: [10]u8 = undefined;
            for (&d, 0..) |*x, i| x.* = req('0' + @as(u8, @intCast(i)));
            break :blk d;
        };

        fn req(comptime c: u8) u8 {
            return encodeCp(c) orelse @compileError("encoding.Custom256: the page must map '?', '&', '#', ';' and the digits");
        }

        /// Caller-buffer decode to UTF-8; stateless (see `Decoder.decodeInto`
        /// for the contract of `Progress`). `fatal`: stop at an unmapped byte.
        pub fn decodeToUtf8(src: []const u8, dst: []u8, fatal: bool) core.Progress {
            var r: usize = 0;
            var w: usize = 0;
            var replaced = false;
            while (r < src.len) {
                const e = &utf8[src[r]];
                const len = e[3];
                if (dst.len - w < len) return .{ .status = .output_full, .read = r, .written = w, .replaced = replaced };
                if (decode_table[src[r]] == unmapped) {
                    if (fatal) return .{ .status = .malformed, .read = r, .written = w, .replaced = replaced };
                    replaced = true;
                }
                @memcpy(dst[w..][0..len], e[0..len]);
                r += 1;
                w += len;
            }
            return .{ .status = .input_empty, .read = r, .written = w, .replaced = replaced };
        }

        /// Caller-buffer encode from UTF-8 (see `Encoder.encodeInto`; `dst`
        /// needs `core.max_substitute` bytes of room per step). A sequence cut
        /// by the end of `src` is left unread unless `last` (then it is
        /// ill-formed: U+FFFD).
        pub fn encodeInto(src: []const u8, dst: []u8, last: bool, mode: core.Unmappable) core.EncodeProgress {
            var r: usize = 0;
            var w: usize = 0;
            var replaced = false;
            while (r < src.len) {
                if (dst.len - w < core.max_substitute) return .{ .status = .output_full, .read = r, .written = w, .replaced = replaced };
                var cp: u21 = 0xFFFD; // ill-formed input
                var n: usize = 1;
                const b0 = src[r];
                if (b0 < 0x80) {
                    cp = b0;
                } else if (std.unicode.utf8ByteSequenceLength(b0)) |len| {
                    if (r + len > src.len) {
                        if (!last) return .{ .status = .input_empty, .read = r, .written = w, .replaced = replaced };
                    } else if (std.unicode.utf8Decode(src[r..][0..len])) |c| {
                        cp = c;
                        n = len;
                    } else |_| {}
                } else |_| {}
                if (encodeCp(cp)) |b| {
                    dst[w] = b;
                    w += 1;
                    r += n;
                    continue;
                }
                switch (mode) {
                    .question_mark => {
                        dst[w] = q_byte;
                        w += 1;
                    },
                    .ignore => {},
                    .html_ncr => {
                        var tmp: [8]u8 = undefined;
                        const digits = std.fmt.bufPrint(&tmp, "{d}", .{cp}) catch unreachable;
                        dst[w] = amp_byte;
                        dst[w + 1] = hash_byte;
                        w += 2;
                        for (digits) |ch| {
                            dst[w] = digit_byte[ch - '0'];
                            w += 1;
                        }
                        dst[w] = semi_byte;
                        w += 1;
                    },
                    .fatal => return .{ .status = .unmappable, .read = r, .written = w, .replaced = replaced, .code_point = cp },
                }
                replaced = true;
                r += n;
            }
            return .{ .status = .input_empty, .read = r, .written = w, .replaced = replaced };
        }
    };
}
