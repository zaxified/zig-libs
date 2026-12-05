// SPDX-License-Identifier: MIT

//! LDAP controls (RFC 4511 §4.1.11) and the Simple Paged Results control
//! (RFC 2696). Transport-free: encoders write to a `std.Io.Writer`, decoders
//! read a byte slice.
//!
//! ```
//! Control ::= SEQUENCE {
//!     controlType   LDAPOID,
//!     criticality   BOOLEAN DEFAULT FALSE,
//!     controlValue  OCTET STRING OPTIONAL }
//! ```
//! A criticality of FALSE is left out, as DER (and every client) does.

const std = @import("std");
const ber = @import("ber.zig");

const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const DecodeError = ber.DecodeError;

/// A request or response control. On a request, `critical = true` makes the
/// server refuse the operation (`unavailable_critical_extension`) when it does
/// not implement the control, instead of ignoring it.
pub const Control = struct {
    oid: []const u8,
    critical: bool = false,
    /// The BER (or other) encoding of the control's own data, if it has any.
    value: ?[]const u8 = null,
};

/// OIDs of common controls.
pub const oid = struct {
    /// RFC 2696 Simple Paged Results.
    pub const paged_results = "1.2.840.113556.1.4.319";
    /// RFC 3296 ManageDsaIT: treat referral and alias entries as ordinary entries.
    pub const manage_dsa_it = "2.16.840.1.113730.3.4.2";
    /// RFC 3672 Subentries.
    pub const subentries = "1.3.6.1.4.1.4203.1.10.1";
    /// RFC 4528 Assertion.
    pub const assertion = "1.3.6.1.1.12";
    /// RFC 4527 Pre-Read.
    pub const pre_read = "1.3.6.1.1.13.1";
    /// RFC 4527 Post-Read.
    pub const post_read = "1.3.6.1.1.13.2";
};

fn controlBodySize(c: Control) usize {
    var n = ber.tlvSize(c.oid.len);
    if (c.critical) n += 3;
    if (c.value) |v| n += ber.tlvSize(v.len);
    return n;
}

fn controlsContentSize(cs: []const Control) usize {
    var n: usize = 0;
    for (cs) |c| n += ber.tlvSize(controlBodySize(c));
    return n;
}

/// Bytes `writeControls` writes: 0 for no controls, else the `[0]` wrapper
/// and every control.
pub fn controlsSize(cs: []const Control) usize {
    if (cs.len == 0) return 0;
    return ber.tlvSize(controlsContentSize(cs));
}

/// Writes `controls [0] Controls OPTIONAL` of an LDAPMessage (nothing for an
/// empty list: an empty `[0]` is not valid, RFC 4511 §4.1.11 SIZE (1..MAX)).
pub fn writeControls(w: *Writer, cs: []const Control) Writer.Error!void {
    if (cs.len == 0) return;
    try ber.writeHeader(w, ber.tag.context | ber.tag.constructed | 0, controlsContentSize(cs));
    for (cs) |c| {
        try ber.writeHeader(w, ber.tag.sequence, controlBodySize(c));
        try ber.writeOctets(w, ber.tag.octet_string, c.oid);
        if (c.critical) try ber.writeBool(w, ber.tag.boolean, true);
        if (c.value) |v| try ber.writeOctets(w, ber.tag.octet_string, v);
    }
}

/// Decodes the content of a `[0]` controls field into `a` (copies everything).
pub fn decode(a: Allocator, content: []const u8) (DecodeError || Allocator.Error)![]Control {
    var r = ber.Reader.init(content);
    var out: std.ArrayList(Control) = .empty;
    while (!r.atEnd()) {
        var c = ber.Reader.init(try r.expect(ber.tag.sequence));
        const type_oid = try a.dupe(u8, try c.expect(ber.tag.octet_string));
        var ctl: Control = .{ .oid = type_oid };
        if (c.peekTag() == ber.tag.boolean) ctl.critical = try ber.decodeBool(try c.expect(ber.tag.boolean));
        if (c.peekTag() == ber.tag.octet_string) ctl.value = try a.dupe(u8, try c.expect(ber.tag.octet_string));
        if (!c.atEnd()) return error.ProtocolViolation;
        try out.append(a, ctl);
    }
    return out.items;
}

/// The control of type `type_oid` in `cs`, or null.
pub fn find(cs: []const Control, type_oid: []const u8) ?Control {
    for (cs) |c| if (std.mem.eql(u8, c.oid, type_oid)) return c;
    return null;
}

/// Simple Paged Results (RFC 2696). The control value is the same SEQUENCE in
/// requests and responses:
/// `realSearchControlValue ::= SEQUENCE { size INTEGER (0..maxInt), cookie OCTET STRING }`.
/// In a request `size` is the page size wanted, in a response the server's
/// estimate of the result set (0 = unknown). An empty cookie in a response
/// ends the paged search.
pub const paged = struct {
    pub const Value = struct {
        size: u31,
        cookie: []const u8,
    };

    pub fn valueSize(size: u31, cookie: []const u8) usize {
        return ber.tlvSize(ber.intSize(size) + ber.tlvSize(cookie.len));
    }

    pub fn writeValue(w: *Writer, size: u31, cookie: []const u8) Writer.Error!void {
        try ber.writeHeader(w, ber.tag.sequence, ber.intSize(size) + ber.tlvSize(cookie.len));
        try ber.writeInt(w, ber.tag.integer, size);
        try ber.writeOctets(w, ber.tag.octet_string, cookie);
    }

    /// The request control for a page of `size` entries, continuing at `cookie`
    /// (empty for the first page); the value is allocated in `a`.
    pub fn control(a: Allocator, size: u31, cookie: []const u8, critical: bool) Allocator.Error!Control {
        const buf = try a.alloc(u8, valueSize(size, cookie));
        var w = Writer.fixed(buf);
        writeValue(&w, size, cookie) catch unreachable; // sized by valueSize
        return .{ .oid = oid.paged_results, .critical = critical, .value = buf };
    }

    /// Parses a control value; `cookie` borrows from `bytes`.
    pub fn parseValue(bytes: []const u8) DecodeError!Value {
        var r = ber.Reader.init(bytes);
        var s = ber.Reader.init(try r.expect(ber.tag.sequence));
        if (!r.atEnd()) return error.ProtocolViolation;
        const raw = try ber.decodeInt(try s.expect(ber.tag.integer));
        const size = std.math.cast(u31, raw) orelse return error.ProtocolViolation;
        const cookie = try s.expect(ber.tag.octet_string);
        if (!s.atEnd()) return error.ProtocolViolation;
        return .{ .size = size, .cookie = cookie };
    }

    /// The paged-results value among a response's controls, or null when the
    /// server sent none (it does not page: the search is complete).
    pub fn fromResponse(cs: []const Control) DecodeError!?Value {
        const c = find(cs, oid.paged_results) orelse return null;
        return try parseValue(c.value orelse return error.ProtocolViolation);
    }
};
