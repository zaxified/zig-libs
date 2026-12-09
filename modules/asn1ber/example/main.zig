// SPDX-License-Identifier: MIT

//! What a consumer of `asn1ber` does: it writes a small DER structure with
//! minimal headers, walks it back element by element under the strict policy,
//! reads the same value from a peer that sent it as indefinite-length BER, and
//! tells a refusal apart by its error, and writes the record forward with
//! `Builder`. Checks only what the module documents.
//!
//! This is an example in the gate sense — it is built by
//! `zig build check-examples` against the PUBLISHED module (`deps` only, no
//! `test_deps`, no access to anything the module does not export).

const std = @import("std");
const asn1ber = @import("asn1ber");

/// A check that survives every optimize mode (the examples are RUN in the
/// lane's mode; a debug-only assert would vanish in ReleaseFast).
fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

const der: asn1ber.Rules = .{ .policy = .der, .max_length_octets = 4 };
const ber: asn1ber.Rules = .{ .policy = .ber, .max_depth = 8 };

/// SEQUENCE { INTEGER 5, OCTET STRING <payload> } into `out`, DER.
fn writeRecord(out: []u8, payload: []const u8) ![]u8 {
    const int_len = asn1ber.tlvSize(1);
    const str_len = asn1ber.tlvSize(payload.len);
    var at = try asn1ber.encodeHeader(out, 0x30, int_len + str_len);
    at += try asn1ber.encodeHeader(out[at..], 0x02, 1);
    if (out.len - at < 1) return error.NoSpaceLeft;
    out[at] = 5;
    at += 1;
    const h: asn1ber.HeaderBytes = .init(0x04, payload.len);
    if (out.len - at < h.slice().len + payload.len) return error.NoSpaceLeft;
    @memcpy(out[at..][0..h.slice().len], h.slice());
    at += h.slice().len;
    @memcpy(out[at..][0..payload.len], payload);
    return out[0 .. at + payload.len];
}

/// The payload of a record, walking the SEQUENCE's children.
fn readRecord(comptime rules: asn1ber.Rules, bytes: []const u8) ![]const u8 {
    const seq = try asn1ber.readTlv(rules, bytes);
    if (seq.identifier() != 0x30) return error.NotARecord;
    var rest = seq.content;
    const version = try asn1ber.readTlv(rules, rest);
    if (version.identifier() != 0x02 or version.content.len != 1 or version.content[0] != 5) return error.NotARecord;
    rest = rest[version.raw.len..];
    const payload = try asn1ber.readTlv(rules, rest);
    if (payload.identifier() != 0x04) return error.NotARecord;
    return payload.content;
}

pub fn main() !void {
    // 1. Write and read back: a 200-octet payload takes the long form `81 c8`.
    var buf: [512]u8 = undefined;
    var payload: [200]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    const rec = try writeRecord(&buf, &payload);
    must(rec[0] == 0x30 and rec[1] == 0x81, @src());
    must(std.mem.eql(u8, try readRecord(der, rec), &payload), @src());

    // 2. The same record from a BER peer: indefinite outer length, `80 … 00 00`.
    const indefinite = [_]u8{ 0x30, 0x80, 0x02, 0x01, 0x05, 0x04, 0x02, 0xaa, 0xbb, 0x00, 0x00 };
    must(std.mem.eql(u8, try readRecord(ber, &indefinite), &.{ 0xaa, 0xbb }), @src());
    // DER refuses it, and says why.
    must(asn1ber.readTlv(der, &indefinite) == error.IndefiniteLength, @src());

    // 3. A non-minimal length is BER, not DER.
    const padded = [_]u8{ 0x04, 0x82, 0x00, 0x02, 0xaa, 0xbb };
    must(asn1ber.readTlv(der, &padded) == error.NonMinimalLength, @src());
    const e = try asn1ber.readTlv(.{ .policy = .ber_definite }, &padded);
    must(e.content.len == 2 and e.headerLen() == 4, @src());

    // 4. A length that claims more than is there is an error, never a slice
    //    past the end; a hostile nesting is bounded.
    must(asn1ber.readTlv(der, &.{ 0x04, 0x05, 0xaa }) == error.Overrun, @src());
    const deep = [_]u8{ 0xa0, 0x80 };
    var hostile: [64]u8 = undefined;
    for (0..32) |i| hostile[2 * i ..][0..2].* = deep;
    must(asn1ber.readTlv(ber, &hostile) == error.TooDeep, @src());

    // 5. High tag numbers (MMS uses [72]) only under full BER.
    var tag_buf: [asn1ber.max_tag_len]u8 = undefined;
    const n = try (asn1ber.Tag{ .class = .context, .constructed = true, .number = 72 }).encode(&tag_buf);
    must(n == 2 and tag_buf[0] == 0xbf and tag_buf[1] == 0x48, @src());
    must((try asn1ber.readTag(ber, tag_buf[0..n])).tag.number == 72, @src());
    must(asn1ber.readTag(der, tag_buf[0..n]) == error.HighTagNumber, @src());

    // 6. Writing to a std.Io.Writer, and the length alone for a backwards encoder.
    var wbuf: [8]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wbuf);
    try asn1ber.writeHeader(&w, 0x31, 0x1234);
    must(std.mem.eql(u8, w.buffered(), &.{ 0x31, 0x82, 0x12, 0x34 }), @src());
    const l: asn1ber.LengthBytes = .init(0x80);
    must(std.mem.eql(u8, l.slice(), &.{ 0x81, 0x80 }), @src());
    must(asn1ber.lengthSize(0x80) == 2, @src());

    // 7. The same record written forward: no length is computed by hand, the
    //    builder fixes each one up when its element closes (here the long form).
    var long: [200]u8 = undefined;
    @memset(&long, 0x5a);
    var by_hand: [256]u8 = undefined;
    const want = try writeRecord(&by_hand, &long);
    var fwd: [256]u8 = undefined;
    var b: asn1ber.Builder = .init(&fwd);
    try b.begin(0x30);
    try b.tlv(0x02, &.{5});
    try b.tlv(0x04, &long);
    try b.end();
    const got = try b.finish();
    must(std.mem.eql(u8, got, want), @src());
    must(std.mem.eql(u8, try readRecord(der, got), &long), @src());
    var small: [16]u8 = undefined;
    var tight: asn1ber.Builder = .init(&small);
    try tight.begin(0x30);
    must(tight.tlv(0x04, &long) == error.NoSpaceLeft, @src());
    must(tight.finish() == error.StillOpen, @src());
}
