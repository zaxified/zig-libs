// SPDX-License-Identifier: MIT

//! RFC 4511 messages: encoders for the three requests the client sends and
//! decoders for the responses it understands. Transport-free: encoders write
//! to a `std.Io.Writer`, decoders read a byte slice.

const std = @import("std");
const ber = @import("ber.zig");
const filter = @import("filter.zig");
const types = @import("types.zig");
const controls = @import("controls.zig");

const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const DecodeError = ber.DecodeError;

pub const ldap_version = 3;

/// protocolOp identifier octets (RFC 4511 §4.2.1: APPLICATION class).
pub const op = struct {
    pub const bind_request: u8 = 0x60; // [APPLICATION 0], constructed
    pub const bind_response: u8 = 0x61;
    pub const unbind_request: u8 = 0x42; // [APPLICATION 2], primitive NULL
    pub const search_request: u8 = 0x63;
    pub const search_entry: u8 = 0x64;
    pub const search_done: u8 = 0x65;
    pub const search_reference: u8 = 0x73; // [APPLICATION 19]
    pub const extended_response: u8 = 0x78; // [APPLICATION 24]
};

/// The OID of the Notice of Disconnection (RFC 4511 §4.4.1).
pub const notice_of_disconnection_oid = "1.3.6.1.4.1.1466.20036";

// ---- requests --------------------------------------------------------------

pub fn writeBindRequest(w: *Writer, id: i32, name: []const u8, password: []const u8) Writer.Error!void {
    // BindRequest ::= [APPLICATION 0] SEQUENCE { version INTEGER, name LDAPDN,
    //   authentication CHOICE { simple [0] OCTET STRING, ... } }
    const body = ber.intSize(ldap_version) + ber.tlvSize(name.len) + ber.tlvSize(password.len);
    try ber.writeHeader(w, ber.tag.sequence, ber.intSize(id) + ber.tlvSize(body));
    try ber.writeInt(w, ber.tag.integer, id);
    try ber.writeHeader(w, op.bind_request, body);
    try ber.writeInt(w, ber.tag.integer, ldap_version);
    try ber.writeOctets(w, ber.tag.octet_string, name);
    try ber.writeOctets(w, ber.tag.context | 0, password);
}

pub fn writeUnbindRequest(w: *Writer, id: i32) Writer.Error!void {
    // UnbindRequest ::= [APPLICATION 2] NULL
    try ber.writeHeader(w, ber.tag.sequence, ber.intSize(id) + 2);
    try ber.writeInt(w, ber.tag.integer, id);
    try ber.writeHeader(w, op.unbind_request, 0);
}

pub fn writeSearchRequest(
    w: *Writer,
    id: i32,
    req: types.SearchRequest,
) (filter.FilterError || Writer.Error)!void {
    const fsize = try filter.filterSize(req.filter);
    var attrs: usize = 0;
    for (req.attributes) |a| attrs += ber.tlvSize(a.len);
    const bool_size = 3;
    const body = ber.tlvSize(req.base.len) + 3 + 3 + ber.intSize(req.size_limit) +
        ber.intSize(req.time_limit_s) + bool_size + fsize + ber.tlvSize(attrs);
    try ber.writeHeader(w, ber.tag.sequence, ber.intSize(id) + ber.tlvSize(body) + controls.controlsSize(req.controls));
    try ber.writeInt(w, ber.tag.integer, id);
    try ber.writeHeader(w, op.search_request, body);
    try ber.writeOctets(w, ber.tag.octet_string, req.base);
    try ber.writeInt(w, ber.tag.enumerated, @backingInt(req.scope));
    try ber.writeInt(w, ber.tag.enumerated, @backingInt(req.deref_aliases));
    try ber.writeInt(w, ber.tag.integer, req.size_limit);
    try ber.writeInt(w, ber.tag.integer, req.time_limit_s);
    try ber.writeBool(w, ber.tag.boolean, req.types_only);
    try filter.writeFilter(w, req.filter);
    try ber.writeHeader(w, ber.tag.sequence, attrs);
    for (req.attributes) |a| try ber.writeOctets(w, ber.tag.octet_string, a);
    try controls.writeControls(w, req.controls);
}

// ---- responses -------------------------------------------------------------

/// An LDAPMessage with its protocolOp still undecoded. `body` is the content
/// of the protocolOp and borrows from the buffer given to the parser.
/// `controls` is the content of the optional `[0]` controls field (RFC 4511
/// §4.1.11); `controls.decode` reads it.
pub const Message = struct {
    id: i64,
    op: u8,
    body: []const u8,
    controls: ?[]const u8 = null,
};

/// Parses a complete LDAPMessage (its outer SEQUENCE included).
pub fn parseMessage(bytes: []const u8) DecodeError!Message {
    var r = ber.Reader.init(bytes);
    const content = try r.expect(ber.tag.sequence);
    if (!r.atEnd()) return error.ProtocolViolation;
    return parseContent(content);
}

/// Parses an LDAPMessage whose outer SEQUENCE header is already stripped.
pub fn parseContent(content: []const u8) DecodeError!Message {
    var r = ber.Reader.init(content);
    const id = try ber.decodeInt(try r.expect(ber.tag.integer));
    if (id < 0) return error.ProtocolViolation;
    const o = try r.next();
    var ctl: ?[]const u8 = null;
    if (r.peekTag() == (ber.tag.context | ber.tag.constructed | 0)) ctl = (try r.next()).content;
    return .{ .id = id, .op = o.tag, .body = o.content, .controls = ctl };
}

/// Decodes the LDAPResult components at the cursor (resultCode, matchedDN,
/// diagnosticMessage, optional referral), leaving the cursor after them. The
/// returned strings borrow from the reader's buffer; the referral URLs are
/// consumed, not returned (`decodeResultAlloc` keeps them).
pub fn decodeResultAt(r: *ber.Reader) DecodeError!types.LdapResult {
    return (try decodeResultParts(r)).result;
}

const ResultParts = struct {
    result: types.LdapResult,
    /// Content octets of the `referral [3]`, if present.
    referral: ?[]const u8,
};

fn decodeResultParts(r: *ber.Reader) DecodeError!ResultParts {
    const raw = try ber.decodeInt(try r.expect(ber.tag.enumerated));
    const code = std.math.cast(u32, raw) orelse return error.ProtocolViolation;
    const matched = try r.expect(ber.tag.octet_string);
    const diag = try r.expect(ber.tag.octet_string);
    var referral: ?[]const u8 = null;
    if (r.peekTag() == (ber.tag.context | ber.tag.constructed | 3)) referral = (try r.next()).content;
    return .{
        .result = .{ .code = @fromBackingInt(@intCast(code)), .matched_dn = matched, .diagnostic = diag },
        .referral = referral,
    };
}

/// Decodes a BindResponse / SearchResultDone body (an LDAPResult, possibly
/// followed by serverSaslCreds, which is ignored).
pub fn decodeResult(body: []const u8) DecodeError!types.LdapResult {
    var r = ber.Reader.init(body);
    return decodeResultAt(&r);
}

/// Decodes a SearchResultDone body (an LDAPResult) into `a`, referral URLs
/// included (RFC 4511 §4.1.10: `Referral ::= SEQUENCE SIZE (1..MAX) OF uri`).
/// A referral that holds anything but OCTET STRINGs is a ProtocolViolation; an
/// empty one is read as none.
pub fn decodeResultAlloc(a: Allocator, body: []const u8) (DecodeError || Allocator.Error)!types.LdapResult {
    var r = ber.Reader.init(body);
    const parts = try decodeResultParts(&r);
    var out = try dupeResult(a, parts.result);
    if (parts.referral) |content| {
        var list = ber.Reader.init(content);
        var uris: std.ArrayList([]const u8) = .empty;
        while (!list.atEnd()) {
            const u = try list.expect(ber.tag.octet_string);
            try uris.append(a, try a.dupe(u8, u));
        }
        out.referrals = uris.items;
    }
    return out;
}

pub fn dupeResult(a: Allocator, res: types.LdapResult) Allocator.Error!types.LdapResult {
    const dn = try a.dupe(u8, res.matched_dn);
    const diag = try a.dupe(u8, res.diagnostic);
    return .{ .code = res.code, .matched_dn = dn, .diagnostic = diag, .referrals = &.{} };
}

/// True when an unsolicited ExtendedResponse body (RFC 4511 §4.4) is the
/// Notice of Disconnection.
pub fn isNoticeOfDisconnection(body: []const u8) DecodeError!bool {
    var r = ber.Reader.init(body);
    _ = try decodeResultAt(&r);
    while (!r.atEnd()) {
        const e = try r.next();
        if (e.tag == (ber.tag.context | 10)) { // responseName
            return std.mem.eql(u8, e.content, notice_of_disconnection_oid);
        }
    }
    return false;
}

/// Decodes a SearchResultEntry body into `a` (copies everything).
pub fn decodeEntry(a: Allocator, body: []const u8) (DecodeError || Allocator.Error)!types.Entry {
    var r = ber.Reader.init(body);
    const dn = try a.dupe(u8, try r.expect(ber.tag.octet_string));
    var list = ber.Reader.init(try r.expect(ber.tag.sequence));
    var attrs: std.ArrayList(types.Attribute) = .empty;
    while (!list.atEnd()) {
        var pa = ber.Reader.init(try list.expect(ber.tag.sequence));
        const typ = try a.dupe(u8, try pa.expect(ber.tag.octet_string));
        var set = ber.Reader.init(try pa.expect(ber.tag.set));
        var vals: std.ArrayList([]const u8) = .empty;
        while (!set.atEnd()) {
            const v = try set.expect(ber.tag.octet_string);
            try vals.append(a, try a.dupe(u8, v));
        }
        try attrs.append(a, .{ .type = typ, .values = vals.items });
    }
    return .{ .dn = dn, .attributes = attrs.items };
}

/// Decodes a SearchResultReference body (one or more URIs) into `a`.
pub fn decodeReference(a: Allocator, body: []const u8) (DecodeError || Allocator.Error)![]const []const u8 {
    var r = ber.Reader.init(body);
    var uris: std.ArrayList([]const u8) = .empty;
    while (!r.atEnd()) {
        const u = try r.expect(ber.tag.octet_string);
        try uris.append(a, try a.dupe(u8, u));
    }
    return uris.items;
}
