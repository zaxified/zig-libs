// SPDX-License-Identifier: MIT

//! Tests that came out of the 2026-12-08 whole-module mutation audit: each one
//! kills a mutant the older suites let through. Messages are built here, byte by
//! byte, from RFC 4511's ASN.1 (not by the module's own encoders); expected values
//! come from the RFCs named at each test.

const std = @import("std");
const testing = std.testing;
const ldap = @import("root.zig");
const wire = ldap.wire;

const gpa = testing.allocator;

// ── helpers: a tiny independent BER builder ─────────────────────────────

fn tlv(a: std.mem.Allocator, tag: u8, content: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.append(a, tag);
    if (content.len < 128) {
        try out.append(a, @intCast(content.len));
    } else {
        try out.append(a, 0x82);
        try out.append(a, @intCast(content.len >> 8));
        try out.append(a, @intCast(content.len & 0xff));
    }
    try out.appendSlice(a, content);
    return out.toOwnedSlice(a);
}

fn cat(a: std.mem.Allocator, parts: []const []const u8) ![]u8 {
    return std.mem.concat(a, u8, parts);
}

/// LDAPResult components: resultCode, matchedDN, diagnosticMessage.
fn result(a: std.mem.Allocator, code: u8, matched: []const u8, diag: []const u8) ![]u8 {
    return cat(a, &.{ &.{ 0x0a, 0x01, code }, try tlv(a, 0x04, matched), try tlv(a, 0x04, diag) });
}

/// An LDAPMessage: id, protocolOp `op` with `body`, then raw `ctl` bytes.
fn message(a: std.mem.Allocator, id: u8, op: u8, body: []const u8, ctl: []const u8) ![]u8 {
    return tlv(a, 0x30, try cat(a, &.{ &.{ 0x02, 0x01, id }, try tlv(a, op, body), ctl }));
}

/// A client reading `script`, writing to `out`.
const Rig = struct {
    rd: std.Io.Reader,
    wr: std.Io.Writer,
    c: ldap.Client,

    fn init(r: *Rig, script: []const u8, out: []u8) void {
        r.rd = std.Io.Reader.fixed(script);
        r.wr = std.Io.Writer.fixed(out);
        r.c = ldap.Client.init(&r.rd, &r.wr);
    }
};

/// controls [0] holding one control: oid "1.2", critical TRUE, value "v".
const ctl_tail = [_]u8{ 0xa0, 0x0d, 0x30, 0x0b, 0x04, 0x03, '1', '.', '2', 0x01, 0x01, 0xff, 0x04, 0x01, 'v' };
const ctl_one = [_]ldap.Control{.{ .oid = "1.2", .critical = true, .value = "v" }};

// ── controls on every request ───────────────────────────────────────────

fn expectTail(comptime f: anytype, req: anytype) !void {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try f(&w, 1, req);
    const got = w.buffered();
    try testing.expect(got.len < 130);
    try testing.expectEqual(@as(u8, 0x30), got[0]);
    // the outer length covers the controls
    try testing.expectEqual(got.len - 2, @as(usize, got[1]));
    try testing.expect(std.mem.endsWith(u8, got, &ctl_tail));
}

test "mutation 2026-12-08: every request carries its controls after the operation, inside the message length" {
    try expectTail(wire.writeAddRequest, ldap.AddRequest{ .dn = "cn=a", .attributes = &.{}, .controls = &ctl_one });
    try expectTail(wire.writeModifyRequest, ldap.ModifyRequest{ .dn = "cn=a", .changes = &.{}, .controls = &ctl_one });
    try expectTail(wire.writeDeleteRequest, ldap.DeleteRequest{ .dn = "cn=a", .controls = &ctl_one });
    try expectTail(wire.writeModifyDnRequest, ldap.ModifyDnRequest{ .dn = "cn=a", .new_rdn = "cn=b", .controls = &ctl_one });
    try expectTail(wire.writeCompareRequest, ldap.CompareRequest{ .dn = "cn=a", .attribute = "cn", .value = "b", .controls = &ctl_one });
    try expectTail(wire.writeExtendedRequest, ldap.ExtendedRequest{ .name = "1.2", .controls = &ctl_one });
    try expectTail(wire.writeBindSaslRequest, ldap.SaslBindRequest{ .mechanism = "EXTERNAL", .controls = &ctl_one });
}

// ── decoders refuse trailing bytes ──────────────────────────────────────

test "mutation 2026-12-08: a control, a paged value and a Password Modify response refuse trailing elements" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    // control SEQUENCE { "1", "v", "x" }: a third element after the value
    try testing.expectError(error.ProtocolViolation, ldap.controls.decode(arena.allocator(), "\x30\x09\x04\x01\x31\x04\x01\x76\x04\x01\x78"));
    // RFC 2696 value SEQUENCE { INTEGER 5, OCTET STRING "", NULL }
    try testing.expectError(error.ProtocolViolation, ldap.controls.paged.parseValue("\x30\x07\x02\x01\x05\x04\x00\x05\x00"));
    // RFC 3062 response: an empty SEQUENCE followed by a NULL
    try testing.expectError(error.ProtocolViolation, wire.decodePasswordModifyResponse("\x30\x00\x05\x00"));
    // a paging control without a value is refused
    try testing.expectError(error.ProtocolViolation, ldap.controls.paged.fromResponse(&.{.{ .oid = ldap.controls.oid.paged_results }}));
}

// ── filters ─────────────────────────────────────────────────────────────

test "mutation 2026-12-08: a filter that ends right after ~, > or < is refused" {
    for ([_][]const u8{ "(cn~", "(cn>", "(cn<" }) |f| try testing.expectError(error.InvalidFilter, ldap.filterSize(f));
}

// ── LDAP URLs (RFC 4516) ────────────────────────────────────────────────

test "mutation 2026-12-08: URL host and port, a missing dn, scope case, DEL and hex digits" {
    const u = try ldap.url.parse("ldap://example.com:1234");
    try testing.expectEqualStrings("example.com", u.host);
    try testing.expectEqual(@as(?u16, 1234), u.effectivePort());
    try testing.expectEqualStrings("", u.dn);
    try testing.expectEqualStrings("", u.attributes);
    // RFC 4516 §2.4: the scope is case-insensitive
    try testing.expectEqual(ldap.Scope.base_object, (try ldap.url.parse("ldap://h/dc=x??BASE")).scope);
    try testing.expectEqual(ldap.Scope.whole_subtree, (try ldap.url.parse("ldap://h/dc=x??SUB")).scope);
    // a raw DEL octet, a bad first or second hex digit
    try testing.expectError(error.InvalidEscape, ldap.url.parse("ldap://h/dc=\x7f"));
    try testing.expectError(error.InvalidEscape, ldap.url.parse("ldap://h/%g4"));
    try testing.expectError(error.InvalidEscape, ldap.url.parse("ldap://h/%4g"));
    // RFC 3986 §3.2.2: an unbracketed host holds no ':'
    try testing.expectError(error.InvalidHost, ldap.url.parse("ldap://h:1:2/"));
    try testing.expectError(error.InvalidHost, ldap.url.parse("ldap://::1/"));
}

// ── Client: unsolicited notices, stray ids, wrong operations ────────────

fn notice(a: std.mem.Allocator) ![]u8 {
    // RFC 4511 §4.4.1: ExtendedResponse, id 0, unavailable (52), responseName [10]
    return message(a, 0, 0x78, try cat(a, &.{ try result(a, 52, "", ""), try tlv(a, 0x8a, wire.notice_of_disconnection_oid) }), "");
}

test "mutation 2026-12-08: a Notice of Disconnection ends bindSasl and extended; stray ids and wrong operations are not answers" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var out: [256]u8 = undefined;
    var rig: Rig = undefined;

    const ok_bind = try message(a, 1, 0x61, try result(a, 0, "", ""), "");
    const ok_ext = try message(a, 1, 0x78, try result(a, 0, "", ""), "");

    // the notice first, then what would be a valid answer
    rig.init(try cat(a, &.{ try notice(a), ok_bind }), &out);
    try testing.expectError(error.ConnectionLost, rig.c.bindSasl(gpa, .{ .mechanism = "EXTERNAL" }));
    rig.init(try cat(a, &.{ try notice(a), ok_ext }), &out);
    try testing.expectError(error.ConnectionLost, rig.c.extended(gpa, .{ .name = "1.2" }));

    // an answer to another request (id 7, invalidCredentials / a refusal) is skipped
    rig.init(try cat(a, &.{ try message(a, 7, 0x61, try result(a, 49, "", ""), ""), ok_bind }), &out);
    var r = try rig.c.bindSasl(gpa, .{ .mechanism = "EXTERNAL" });
    defer r.deinit(gpa);
    try testing.expectEqual(ldap.ResultCode.success, r.result.code);
    rig.init(try cat(a, &.{ try message(a, 7, 0x78, try result(a, 49, "", ""), ""), ok_ext }), &out);
    var e = try rig.c.extended(gpa, .{ .name = "1.2" });
    defer e.deinit();
    try testing.expectEqual(ldap.ResultCode.success, e.result.code);

    // the right id with another operation (SearchResultDone) is a protocol violation
    const done = try message(a, 1, 0x65, try result(a, 0, "", ""), "");
    rig.init(done, &out);
    try testing.expectError(error.ProtocolViolation, rig.c.bindSasl(gpa, .{ .mechanism = "EXTERNAL" }));
    rig.init(done, &out);
    try testing.expectError(error.ProtocolViolation, rig.c.extended(gpa, .{ .name = "1.2" }));
}

test "mutation 2026-12-08: bindSasl truncates the matched DN and the diagnostic to 256 bytes" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const long_dn = try a.alloc(u8, 300);
    @memset(long_dn, 'm');
    const long_diag = try a.alloc(u8, 300);
    @memset(long_diag, 'd');
    var out: [256]u8 = undefined;
    var rig: Rig = undefined;
    rig.init(try message(a, 1, 0x61, try result(a, 49, long_dn, long_diag), ""), &out);
    var r = try rig.c.bindSasl(gpa, .{ .mechanism = "EXTERNAL" });
    defer r.deinit(gpa);
    try testing.expectEqual(@as(usize, 256), r.result.matched_dn.len);
    try testing.expectEqual(@as(usize, 256), r.result.diagnostic.len);
    try testing.expect(std.mem.allEqual(u8, r.result.matched_dn, 'm'));
    try testing.expect(std.mem.allEqual(u8, r.result.diagnostic, 'd'));
}

// ── SCRAM error mapping (RFC 7677 §3 exchange) ──────────────────────────

const server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";
const scram_opts: ldap.Client.ScramOptions = .{ .user = "user", .password = "pencil", .nonce = "rOprNGfwEbeRWgbNEkqO" };

fn bindStep(a: std.mem.Allocator, id: u8, code: u8, creds: ?[]const u8) ![]u8 {
    const c: []const u8 = if (creds) |s| try tlv(a, 0x87, s) else "";
    return message(a, id, 0x61, try cat(a, &.{ try result(a, code, "", ""), c }), "");
}

test "mutation 2026-12-08: SCRAM: a missing final challenge, a bad challenge, a prohibited password, an allocation failure" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var out: [512]u8 = undefined;
    var rig: Rig = undefined;

    // in progress at the second step without the server's final message: protocol violation
    rig.init(try cat(a, &.{ try bindStep(a, 1, 14, server_first), try bindStep(a, 2, 14, null) }), &out);
    try testing.expectError(error.ProtocolViolation, rig.c.bindScram(gpa, scram_opts));

    // a server-first that is not RFC 5802's: protocol violation
    rig.init(try bindStep(a, 1, 14, "garbage"), &out);
    try testing.expectError(error.ProtocolViolation, rig.c.bindScram(gpa, scram_opts));

    // RFC 4013 table C.2.1: a control character is prohibited in a SASLprep'd password
    var bad = scram_opts;
    bad.password = "pen\x07cil";
    rig.init(try bindStep(a, 1, 14, server_first), &out);
    try testing.expectError(error.InvalidCredential, rig.c.bindScram(gpa, bad));

    // valid credentials never turn into InvalidCredential, whichever allocation fails
    const script = try cat(a, &.{ try bindStep(a, 1, 14, server_first), try bindStep(a, 2, 0, server_final) });
    var ok_runs: usize = 0;
    for (0..40) |i| {
        var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = i });
        rig.init(script, &out);
        if (rig.c.bindScram(failing.allocator(), scram_opts)) |res| {
            try testing.expect(res.isSuccess());
            ok_runs += 1;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
    try testing.expect(ok_runs > 0);
}

// ── StartTLS, Password Modify, search ───────────────────────────────────

test "mutation 2026-12-08: StartTLS bytes after a refusal are not an error; a failed Password Modify has no generated password" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var out: [256]u8 = undefined;
    var rig: Rig = undefined;
    // unavailable (52), then bytes: the connection stays plain LDAP, the refusal is a value
    rig.init(try cat(a, &.{ try message(a, 1, 0x78, try result(a, 52, "", ""), ""), "xyz" }), &out);
    const res = try rig.c.startTls(gpa);
    try testing.expectEqual(ldap.ResultCode.unavailable, res.code);

    // insufficientAccessRights (50) with a responseValue [11] holding genPasswd "abc"
    const value = try tlv(a, 0x30, try tlv(a, 0x80, "abc"));
    rig.init(try message(a, 1, 0x78, try cat(a, &.{ try result(a, 50, "", ""), try tlv(a, 0x8b, value) }), ""), &out);
    var pm = try rig.c.passwordModify(gpa, .{ .user_identity = "cn=a" });
    defer pm.deinit();
    try testing.expectEqual(ldap.ResultCode.insufficient_access_rights, pm.response.result.code);
    try testing.expectEqual(@as(?[]const u8, null), pm.generated_password);
}

test "mutation 2026-12-08: search returns the done's controls, searchPaged sends the caller's, the result bound stops reading" {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var out: [512]u8 = undefined;
    var rig: Rig = undefined;

    rig.init(try message(a, 1, 0x65, try result(a, 0, "", ""), &ctl_tail), &out);
    var s = try rig.c.search(gpa, .{ .base = "", .scope = .base_object });
    defer s.deinit();
    try testing.expectEqual(@as(usize, 1), s.controls.len);
    try testing.expectEqualStrings("1.2", s.controls[0].oid);

    // searchPaged: the request carries the caller's control (then the paging control)
    rig.init(try message(a, 1, 0x65, try result(a, 0, "", ""), ""), &out);
    var p = try rig.c.searchPaged(gpa, .{ .base = "", .scope = .base_object, .controls = &ctl_one }, 10);
    p.deinit();
    const sent = rig.wr.buffered();
    try testing.expect(std.mem.find(u8, sent, ctl_tail[2..]) != null);

    // an entry (or a reference) past the bound ends the read at once, without waiting for the done
    const entry = try message(a, 1, 0x64, try cat(a, &.{ try tlv(a, 0x04, "cn=a"), try tlv(a, 0x30, "") }), "");
    rig.init(entry, &out);
    rig.c.max_result_size = 1;
    try testing.expectError(error.ResultTooLarge, rig.c.search(gpa, .{ .base = "", .scope = .base_object }));
    const reference = try message(a, 1, 0x73, try tlv(a, 0x04, "ldap://x/"), "");
    rig.init(reference, &out);
    rig.c.max_result_size = 1;
    try testing.expectError(error.ResultTooLarge, rig.c.search(gpa, .{ .base = "", .scope = .base_object }));
}
