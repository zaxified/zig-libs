// SPDX-License-Identifier: MIT

//! The BER subset LDAP uses (X.690; RFC 4511 §5.1): single-octet identifier
//! octets, definite lengths (short form and long form), and the primitive
//! types INTEGER, ENUMERATED, BOOLEAN, OCTET STRING, NULL plus constructed
//! containers. Encoding always uses the shortest length and integer forms
//! (so it is also valid DER for these types); decoding accepts any definite
//! length form, including non-minimal long forms, and refuses indefinite
//! lengths and multi-octet identifiers.

const std = @import("std");

/// Universal and LDAP identifier octets used by RFC 4511.
pub const tag = struct {
    pub const boolean: u8 = 0x01;
    pub const integer: u8 = 0x02;
    pub const octet_string: u8 = 0x04;
    pub const null_: u8 = 0x05;
    pub const enumerated: u8 = 0x0a;
    pub const sequence: u8 = 0x30;
    pub const set: u8 = 0x31;
    /// Context-specific class bit; OR the number (< 31) and, for constructed
    /// forms, `constructed`.
    pub const context: u8 = 0x80;
    pub const application: u8 = 0x40;
    pub const constructed: u8 = 0x20;
};

/// Number of octets the length field of a TLV with `len` content octets takes.
pub fn lengthSize(len: usize) usize {
    if (len < 0x80) return 1;
    var n: usize = 1;
    var v = len;
    while (v != 0) : (v >>= 8) n += 1;
    return n;
}

/// Total size of a TLV with a single-octet tag and `len` content octets.
pub fn tlvSize(len: usize) usize {
    return 1 + lengthSize(len) + len;
}

/// Writes the length octets for `len` content octets (shortest form).
pub fn writeLength(w: *std.Io.Writer, len: usize) std.Io.Writer.Error!void {
    if (len < 0x80) return w.writeByte(@intCast(len));
    const n = lengthSize(len) - 1;
    try w.writeByte(0x80 | @as(u8, @intCast(n)));
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        try w.writeByte(@truncate(len >> @intCast(8 * i)));
    }
}

/// Writes identifier and length octets of a constructed or primitive value
/// whose `len` content octets the caller writes next.
pub fn writeHeader(w: *std.Io.Writer, t: u8, len: usize) std.Io.Writer.Error!void {
    try w.writeByte(t);
    try writeLength(w, len);
}

pub fn writeOctets(w: *std.Io.Writer, t: u8, bytes: []const u8) std.Io.Writer.Error!void {
    try writeHeader(w, t, bytes.len);
    try w.writeAll(bytes);
}

/// Number of content octets of the minimal two's-complement form of `v`.
pub fn intContentSize(v: i64) usize {
    var n: usize = 1;
    var x = v;
    while (x > 127 or x < -128) : (x >>= 8) n += 1;
    return n;
}

pub fn intSize(v: i64) usize {
    return tlvSize(intContentSize(v));
}

/// INTEGER (or, with `t = tag.enumerated`, ENUMERATED), minimal two's complement.
pub fn writeInt(w: *std.Io.Writer, t: u8, v: i64) std.Io.Writer.Error!void {
    const n = intContentSize(v);
    try writeHeader(w, t, n);
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        try w.writeByte(@truncate(@as(u64, @bitCast(v)) >> @intCast(8 * i)));
    }
}

pub fn writeBool(w: *std.Io.Writer, t: u8, v: bool) std.Io.Writer.Error!void {
    try writeHeader(w, t, 1);
    try w.writeByte(if (v) 0xff else 0x00);
}

// ---- decoding ---------------------------------------------------------------

pub const DecodeError = error{ProtocolViolation};

/// One decoded TLV: identifier octet and a view of the content octets.
pub const Element = struct {
    tag: u8,
    content: []const u8,
};

/// Cursor over a BER byte string. Every `next*` returns a view into the
/// original buffer; nothing is copied or allocated.
pub const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    pub fn init(buf: []const u8) Reader {
        return .{ .buf = buf };
    }

    pub fn atEnd(r: Reader) bool {
        return r.pos == r.buf.len;
    }

    /// Next TLV whatever its tag. Refuses a multi-octet identifier (low five
    /// bits all set), an indefinite length, a length that does not fit in
    /// 4 octets and a length that reaches past the end of the buffer.
    pub fn next(r: *Reader) DecodeError!Element {
        const rest = r.buf[r.pos..];
        if (rest.len < 2) return error.ProtocolViolation;
        const t = rest[0];
        if (t & 0x1f == 0x1f) return error.ProtocolViolation;
        const first = rest[1];
        var hdr: usize = 2;
        var len: usize = undefined;
        if (first < 0x80) {
            len = first;
        } else {
            const n: usize = first & 0x7f;
            if (n == 0 or n > 4 or rest.len < 2 + n) return error.ProtocolViolation;
            len = 0;
            for (rest[2 .. 2 + n]) |b| len = (len << 8) | b;
            hdr += n;
        }
        if (len > rest.len - hdr) return error.ProtocolViolation;
        r.pos += hdr + len;
        return .{ .tag = t, .content = rest[hdr..][0..len] };
    }

    /// Next TLV, which must carry tag `t`; returns its content.
    pub fn expect(r: *Reader, t: u8) DecodeError![]const u8 {
        const e = try r.next();
        if (e.tag != t) return error.ProtocolViolation;
        return e.content;
    }

    /// Tag of the next TLV without consuming it, or null at the end.
    pub fn peekTag(r: Reader) ?u8 {
        if (r.pos >= r.buf.len) return null;
        return r.buf[r.pos];
    }
};

/// Decodes the content octets of an INTEGER or ENUMERATED (1..8 octets).
pub fn decodeInt(content: []const u8) DecodeError!i64 {
    if (content.len == 0 or content.len > 8) return error.ProtocolViolation;
    var v: i64 = if (content[0] & 0x80 != 0) -1 else 0;
    for (content) |b| v = (v << 8) | b;
    return v;
}

/// Decodes the content octets of a BOOLEAN: any non-zero octet is TRUE (BER).
pub fn decodeBool(content: []const u8) DecodeError!bool {
    if (content.len != 1) return error.ProtocolViolation;
    return content[0] != 0;
}
