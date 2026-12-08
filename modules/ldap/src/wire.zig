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
    pub const modify_request: u8 = 0x66; // [APPLICATION 6]
    pub const modify_response: u8 = 0x67;
    pub const add_request: u8 = 0x68; // [APPLICATION 8]
    pub const add_response: u8 = 0x69;
    pub const delete_request: u8 = 0x4a; // [APPLICATION 10], primitive LDAPDN
    pub const delete_response: u8 = 0x6b;
    pub const modify_dn_request: u8 = 0x6c; // [APPLICATION 12]
    pub const modify_dn_response: u8 = 0x6d;
    pub const compare_request: u8 = 0x6e; // [APPLICATION 14]
    pub const compare_response: u8 = 0x6f;
    pub const extended_request: u8 = 0x77; // [APPLICATION 23]
    pub const extended_response: u8 = 0x78; // [APPLICATION 24]
};

/// OIDs of the extended operations this module knows.
pub const start_tls_oid = "1.3.6.1.4.1.1466.20037"; // RFC 4511 §4.14.1
pub const password_modify_oid = "1.3.6.1.4.1.4203.1.11.1"; // RFC 3062
pub const who_am_i_oid = "1.3.6.1.4.1.4203.1.11.3"; // RFC 4532

/// The OID of the Notice of Disconnection (RFC 4511 §4.4.1).
pub const notice_of_disconnection_oid = "1.3.6.1.4.1.1466.20036";

// ---- requests --------------------------------------------------------------

// secret-api-ok: the password is a caller-owned slice written to the writer; no stack copy, no computation.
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

// ---- write operations, extended ---------------------------------------------

/// SEQUENCE { messageID, protocolOp header } — the caller then writes the op's
/// `body` octets and the controls.
fn writeHead(w: *Writer, id: i32, op_tag: u8, body: usize, ctls: []const types.Control) Writer.Error!void {
    try ber.writeHeader(w, ber.tag.sequence, ber.intSize(id) + ber.tlvSize(body) + controls.controlsSize(ctls));
    try ber.writeInt(w, ber.tag.integer, id);
    try ber.writeHeader(w, op_tag, body);
}

/// Content size of an Attribute / PartialAttribute: type + SET OF value.
fn attributeContentSize(a: types.Attribute) usize {
    var vals: usize = 0;
    for (a.values) |v| vals += ber.tlvSize(v.len);
    return ber.tlvSize(a.type.len) + ber.tlvSize(vals);
}

fn writeAttribute(w: *Writer, a: types.Attribute) Writer.Error!void {
    var vals: usize = 0;
    for (a.values) |v| vals += ber.tlvSize(v.len);
    try ber.writeHeader(w, ber.tag.sequence, attributeContentSize(a));
    try ber.writeOctets(w, ber.tag.octet_string, a.type);
    try ber.writeHeader(w, ber.tag.set, vals);
    for (a.values) |v| try ber.writeOctets(w, ber.tag.octet_string, v);
}

/// BindRequest with `sasl [3] SEQUENCE { mechanism LDAPString, credentials OCTET STRING OPTIONAL }`.
pub fn writeBindSaslRequest(w: *Writer, id: i32, req: types.SaslBindRequest) Writer.Error!void {
    var inner = ber.tlvSize(req.mechanism.len);
    if (req.credentials) |c| inner += ber.tlvSize(c.len);
    const body = ber.intSize(ldap_version) + ber.tlvSize(req.name.len) + ber.tlvSize(inner);
    try writeHead(w, id, op.bind_request, body, req.controls);
    try ber.writeInt(w, ber.tag.integer, ldap_version);
    try ber.writeOctets(w, ber.tag.octet_string, req.name);
    try ber.writeHeader(w, ber.tag.context | ber.tag.constructed | 3, inner);
    try ber.writeOctets(w, ber.tag.octet_string, req.mechanism);
    if (req.credentials) |c| try ber.writeOctets(w, ber.tag.octet_string, c);
    try controls.writeControls(w, req.controls);
}

/// AddRequest ::= [APPLICATION 8] SEQUENCE { entry LDAPDN, attributes AttributeList }
pub fn writeAddRequest(w: *Writer, id: i32, req: types.AddRequest) Writer.Error!void {
    var list: usize = 0;
    for (req.attributes) |a| list += ber.tlvSize(attributeContentSize(a));
    try writeHead(w, id, op.add_request, ber.tlvSize(req.dn.len) + ber.tlvSize(list), req.controls);
    try ber.writeOctets(w, ber.tag.octet_string, req.dn);
    try ber.writeHeader(w, ber.tag.sequence, list);
    for (req.attributes) |a| try writeAttribute(w, a);
    try controls.writeControls(w, req.controls);
}

/// ModifyRequest ::= [APPLICATION 6] SEQUENCE { object LDAPDN,
///   changes SEQUENCE OF change SEQUENCE { operation ENUMERATED, modification PartialAttribute } }
pub fn writeModifyRequest(w: *Writer, id: i32, req: types.ModifyRequest) Writer.Error!void {
    var list: usize = 0;
    for (req.changes) |c| list += ber.tlvSize(3 + ber.tlvSize(attributeContentSize(c.modification)));
    try writeHead(w, id, op.modify_request, ber.tlvSize(req.dn.len) + ber.tlvSize(list), req.controls);
    try ber.writeOctets(w, ber.tag.octet_string, req.dn);
    try ber.writeHeader(w, ber.tag.sequence, list);
    for (req.changes) |c| {
        try ber.writeHeader(w, ber.tag.sequence, 3 + ber.tlvSize(attributeContentSize(c.modification)));
        try ber.writeInt(w, ber.tag.enumerated, @backingInt(c.operation));
        try writeAttribute(w, c.modification);
    }
    try controls.writeControls(w, req.controls);
}

/// DelRequest ::= [APPLICATION 10] LDAPDN
pub fn writeDeleteRequest(w: *Writer, id: i32, req: types.DeleteRequest) Writer.Error!void {
    try writeHead(w, id, op.delete_request, req.dn.len, req.controls);
    try w.writeAll(req.dn);
    try controls.writeControls(w, req.controls);
}

/// ModifyDNRequest ::= [APPLICATION 12] SEQUENCE { entry, newrdn, deleteoldrdn BOOLEAN,
///   newSuperior [0] LDAPDN OPTIONAL }
pub fn writeModifyDnRequest(w: *Writer, id: i32, req: types.ModifyDnRequest) Writer.Error!void {
    var body = ber.tlvSize(req.dn.len) + ber.tlvSize(req.new_rdn.len) + 3;
    if (req.new_superior) |s| body += ber.tlvSize(s.len);
    try writeHead(w, id, op.modify_dn_request, body, req.controls);
    try ber.writeOctets(w, ber.tag.octet_string, req.dn);
    try ber.writeOctets(w, ber.tag.octet_string, req.new_rdn);
    try ber.writeBool(w, ber.tag.boolean, req.delete_old_rdn);
    if (req.new_superior) |s| try ber.writeOctets(w, ber.tag.context | 0, s);
    try controls.writeControls(w, req.controls);
}

/// CompareRequest ::= [APPLICATION 14] SEQUENCE { entry LDAPDN, ava AttributeValueAssertion }
pub fn writeCompareRequest(w: *Writer, id: i32, req: types.CompareRequest) Writer.Error!void {
    const ava = ber.tlvSize(req.attribute.len) + ber.tlvSize(req.value.len);
    try writeHead(w, id, op.compare_request, ber.tlvSize(req.dn.len) + ber.tlvSize(ava), req.controls);
    try ber.writeOctets(w, ber.tag.octet_string, req.dn);
    try ber.writeHeader(w, ber.tag.sequence, ava);
    try ber.writeOctets(w, ber.tag.octet_string, req.attribute);
    try ber.writeOctets(w, ber.tag.octet_string, req.value);
    try controls.writeControls(w, req.controls);
}

/// ExtendedRequest ::= [APPLICATION 23] SEQUENCE { requestName [0] LDAPOID,
///   requestValue [1] OCTET STRING OPTIONAL }
pub fn writeExtendedRequest(w: *Writer, id: i32, req: types.ExtendedRequest) Writer.Error!void {
    var body = ber.tlvSize(req.name.len);
    if (req.value) |v| body += ber.tlvSize(v.len);
    try writeHead(w, id, op.extended_request, body, req.controls);
    try ber.writeOctets(w, ber.tag.context | 0, req.name);
    if (req.value) |v| try ber.writeOctets(w, ber.tag.context | 1, v);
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

/// A BindResponse (RFC 4511 §4.2.2): the LDAPResult and `serverSaslCreds [7]`.
pub const BindParts = struct {
    result: types.LdapResult,
    /// Borrowed from `body`.
    server_creds: ?[]const u8,
};

pub fn decodeBindResponse(body: []const u8) DecodeError!BindParts {
    var r = ber.Reader.init(body);
    const parts = try decodeResultParts(&r);
    var creds: ?[]const u8 = null;
    if (r.peekTag() == (ber.tag.context | 7)) creds = (try r.next()).content;
    return .{ .result = parts.result, .server_creds = creds };
}

/// Decodes a SearchResultDone body (an LDAPResult) into `a`, referral URLs
/// included (RFC 4511 §4.1.10: `Referral ::= SEQUENCE SIZE (1..MAX) OF uri`).
/// A referral that holds anything but OCTET STRINGs is a ProtocolViolation; an
/// empty one is read as none.
pub fn decodeResultAlloc(a: Allocator, body: []const u8) (DecodeError || Allocator.Error)!types.LdapResult {
    var r = ber.Reader.init(body);
    return decodeResultAllocAt(a, &r);
}

fn decodeResultAllocAt(a: Allocator, r: *ber.Reader) (DecodeError || Allocator.Error)!types.LdapResult {
    const parts = try decodeResultParts(r);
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

/// A decoded ExtendedResponse (RFC 4511 §4.12), copied into the allocator.
pub const ExtendedParts = struct {
    result: types.LdapResult,
    name: ?[]const u8,
    value: ?[]const u8,
};

/// Decodes an ExtendedResponse body: the LDAPResult, then `responseName [10]`
/// and `responseValue [11]`, each optional.
pub fn decodeExtendedAlloc(a: Allocator, body: []const u8) (DecodeError || Allocator.Error)!ExtendedParts {
    var r = ber.Reader.init(body);
    const result = try decodeResultAllocAt(a, &r);
    var out: ExtendedParts = .{ .result = result, .name = null, .value = null };
    if (r.peekTag() == (ber.tag.context | 10)) out.name = try a.dupe(u8, (try r.next()).content);
    if (r.peekTag() == (ber.tag.context | 11)) out.value = try a.dupe(u8, (try r.next()).content);
    if (!r.atEnd()) return error.ProtocolViolation;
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

// ---- Password Modify (RFC 3062) ---------------------------------------------

/// PasswdModifyRequestValue ::= SEQUENCE { userIdentity [0] OCTET STRING OPTIONAL,
///   oldPasswd [1] OCTET STRING OPTIONAL, newPasswd [2] OCTET STRING OPTIONAL }
fn passwordModifyContentSize(user: ?[]const u8, old: ?[]const u8, new: ?[]const u8) usize {
    var n: usize = 0;
    inline for (.{ user, old, new }) |f| {
        if (f) |v| n += ber.tlvSize(v.len);
    }
    return n;
}

pub fn passwordModifyValueSize(user: ?[]const u8, old: ?[]const u8, new: ?[]const u8) usize {
    return ber.tlvSize(passwordModifyContentSize(user, old, new));
}

pub fn writePasswordModifyValue(w: *Writer, user: ?[]const u8, old: ?[]const u8, new: ?[]const u8) Writer.Error!void {
    try ber.writeHeader(w, ber.tag.sequence, passwordModifyContentSize(user, old, new));
    if (user) |v| try ber.writeOctets(w, ber.tag.context | 0, v);
    if (old) |v| try ber.writeOctets(w, ber.tag.context | 1, v);
    if (new) |v| try ber.writeOctets(w, ber.tag.context | 2, v);
}

/// The generated password of a Password Modify response value
/// (`PasswdModifyResponseValue ::= SEQUENCE { genPasswd [0] OCTET STRING OPTIONAL }`),
/// borrowed from `value`, or null when it holds none.
pub fn decodePasswordModifyResponse(value: []const u8) DecodeError!?[]const u8 {
    var r = ber.Reader.init(value);
    var s = ber.Reader.init(try r.expect(ber.tag.sequence));
    if (!r.atEnd()) return error.ProtocolViolation;
    if (s.atEnd()) return null;
    const pw = try s.expect(ber.tag.context | 0);
    if (!s.atEnd()) return error.ProtocolViolation;
    return pw;
}
