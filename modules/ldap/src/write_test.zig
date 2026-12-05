// SPDX-License-Identifier: MIT

//! Tests for the write operations, the Extended operation, Password Modify and
//! WhoAmI. Expected bytes derived by hand from the ASN.1 of RFC 4511 §4.6-§4.12,
//! RFC 3062 §2 and RFC 4532; the arithmetic is in the comments. None was
//! produced by the code under test.

const std = @import("std");
const testing = std.testing;
const ldap = @import("root.zig");
const wire = ldap.wire;

fn hexLen(comptime s: []const u8) usize {
    @setEvalBranchQuota(100_000);
    var n: usize = 0;
    for (s) |c| {
        if (c != ' ' and c != '\n') n += 1;
    }
    return n / 2;
}

fn hx(comptime s: []const u8) *const [hexLen(s)]u8 {
    const holder = struct {
        const bytes = blk: {
            @setEvalBranchQuota(100_000);
            var out: [hexLen(s)]u8 = undefined;
            var i: usize = 0;
            var hi: ?u8 = null;
            for (s) |c| {
                if (c == ' ' or c == '\n') continue;
                const v = std.fmt.charToDigit(c, 16) catch unreachable;
                if (hi) |h| {
                    out[i] = h << 4 | v;
                    i += 1;
                    hi = null;
                } else hi = v;
            }
            break :blk out;
        };
    };
    return &holder.bytes;
}

/// Runs `call` on a client whose server answers `response`; the bytes the client
/// sent must be `request`.
fn Harness(comptime request: []const u8, comptime response: []const u8) type {
    return struct {
        rd: std.Io.Reader = std.Io.Reader.fixed(hx(response)),
        out: [256]u8 = undefined,
        wr: std.Io.Writer = undefined,
        c: ldap.Client = undefined,

        fn start(h: *@This()) void {
            h.rd = std.Io.Reader.fixed(hx(response));
            h.wr = std.Io.Writer.fixed(&h.out);
            h.c = ldap.Client.init(&h.rd, &h.wr);
        }

        fn finish(h: *@This()) !void {
            try testing.expectEqualSlices(u8, hx(request), h.wr.buffered());
        }
    };
}

fn expectWire(comptime f: anytype, req: anytype, comptime expected: []const u8) !void {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try f(&w, 1, req);
    try testing.expectEqualSlices(u8, hx(expected), w.buffered());
}

const dn_a = "04 04 63 6e 3d 61"; // "cn=a"

test "write: AddRequest bytes" {
    // objectClass: [top] = 30 14 (04 0b "objectClass" 31 05 04 03 "top"), cn: [a] = 30 09 ...
    // list 22 + 11 = 33 (21); body 6 + 35 = 41 (29); message 3 + 43 = 46 (2e)
    try expectWire(wire.writeAddRequest, ldap.AddRequest{
        .dn = "cn=a",
        .attributes = &.{
            .{ .type = "objectClass", .values = &.{"top"} },
            .{ .type = "cn", .values = &.{"a"} },
        },
    }, "30 2e 02 01 01 68 29 " ++ dn_a ++ " 30 21 " ++
        "30 14 04 0b 6f 62 6a 65 63 74 43 6c 61 73 73 31 05 04 03 74 6f 70 " ++
        "30 09 04 02 63 6e 31 03 04 01 61");
}

test "write: ModifyRequest bytes (replace with a value, delete a whole attribute)" {
    // change 1: 0a 01 02 + 30 09 (cn: [b]) = 14 (0e); change 2: 0a 01 01 + 30 08 (mail, empty SET) = 13 (0d);
    // list 16 + 15 = 31 (1f); body 6 + 33 = 39 (27); message 3 + 41 = 44 (2c)
    try expectWire(wire.writeModifyRequest, ldap.ModifyRequest{
        .dn = "cn=a",
        .changes = &.{
            .{ .operation = .replace, .modification = .{ .type = "cn", .values = &.{"b"} } },
            .{ .operation = .delete, .modification = .{ .type = "mail", .values = &.{} } },
        },
    }, "30 2c 02 01 01 66 27 " ++ dn_a ++ " 30 1f " ++
        "30 0e 0a 01 02 30 09 04 02 63 6e 31 03 04 01 62 " ++
        "30 0d 0a 01 01 30 08 04 04 6d 61 69 6c 31 00");
    // the add operation is 0, increment (RFC 4525) 3
    try testing.expectEqual(@as(u8, 0), @backingInt(ldap.ChangeOp.add));
    try testing.expectEqual(@as(u8, 3), @backingInt(ldap.ChangeOp.increment));
}

test "write: DelRequest, ModifyDNRequest, CompareRequest bytes" {
    // [APPLICATION 10] primitive: 4a 04 "cn=a"; message 3 + 6 = 9
    try expectWire(wire.writeDeleteRequest, ldap.DeleteRequest{ .dn = "cn=a" }, "30 09 02 01 01 4a 04 63 6e 3d 61");
    // body 6 + 6 + 3 + 6 (80 04 "dc=x") = 21 (15); message 3 + 23 = 26 (1a)
    try expectWire(wire.writeModifyDnRequest, ldap.ModifyDnRequest{ .dn = "cn=a", .new_rdn = "cn=b", .new_superior = "dc=x" }, "30 1a 02 01 01 6c 15 " ++ dn_a ++ " 04 04 63 6e 3d 62 01 01 ff 80 04 64 63 3d 78");
    // without newSuperior, deleteoldrdn FALSE: body 15 (0f); message 20 (14)
    try expectWire(wire.writeModifyDnRequest, ldap.ModifyDnRequest{ .dn = "cn=a", .new_rdn = "cn=b", .delete_old_rdn = false }, "30 14 02 01 01 6c 0f " ++ dn_a ++ " 04 04 63 6e 3d 62 01 01 00");
    // ava 30 07 (04 02 "cn" 04 01 "b") = 9; body 15 (0f); message 20 (14)
    try expectWire(wire.writeCompareRequest, ldap.CompareRequest{ .dn = "cn=a", .attribute = "cn", .value = "b" }, "30 14 02 01 01 6e 0f " ++ dn_a ++ " 30 07 04 02 63 6e 04 01 62");
}

const who_oid = "31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 34 32 30 33 2e 31 2e 31 31 2e 33"; // 1.3.6.1.4.1.4203.1.11.3 (23)
const pwm_oid = "31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 34 32 30 33 2e 31 2e 31 31 2e 31"; // ...11.1

test "write: ExtendedRequest and the RFC 3062 / RFC 4532 requests" {
    // [0] name 80 17 + 23; body 25 (19); message 3 + 27 = 30 (1e)
    try expectWire(wire.writeExtendedRequest, ldap.ExtendedRequest{ .name = wire.who_am_i_oid }, "30 1e 02 01 01 77 19 80 17 " ++ who_oid);
    // with a value: [1] 81 02 05 00; body 25 + 4 = 29 (1d); message 34 (22)
    try expectWire(wire.writeExtendedRequest, ldap.ExtendedRequest{ .name = wire.who_am_i_oid, .value = "\x05\x00" }, "30 22 02 01 01 77 1d 80 17 " ++ who_oid ++ " 81 02 05 00");
    // StartTLS name RFC 4511 §4.14.1: 1.3.6.1.4.1.1466.20037 (22)
    try expectWire(wire.writeExtendedRequest, ldap.ExtendedRequest{ .name = wire.start_tls_oid }, "30 1d 02 01 01 77 18 80 16 " ++
        "31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 37");
    // PasswdModifyRequestValue: 80 04 "cn=a", 81 01 "o", 82 01 "n" = 12 -> 30 0c
    var buf: [32]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try wire.writePasswordModifyValue(&w, "cn=a", "o", "n");
    try testing.expectEqualSlices(u8, hx("30 0c 80 04 63 6e 3d 61 81 01 6f 82 01 6e"), w.buffered());
    try testing.expectEqual(w.buffered().len, wire.passwordModifyValueSize("cn=a", "o", "n"));
    var w2 = std.Io.Writer.fixed(&buf);
    try wire.writePasswordModifyValue(&w2, null, null, null);
    try testing.expectEqualSlices(u8, hx("30 00"), w2.buffered());
}

test "write: Client operations send the request and return the result as a value" {
    const exists = "30 0c 02 01 01 69 07 0a 01 44 04 00 04 00"; // add response, entryAlreadyExists (68 = 0x44)
    var h: Harness("30 14 02 01 01 6e 0f " ++ dn_a ++ " 30 07 04 02 63 6e 04 01 62", "30 0c 02 01 01 6f 07 0a 01 06 04 00 04 00") = .{};
    h.start();
    const r = try h.c.compare(testing.allocator, .{ .dn = "cn=a", .attribute = "cn", .value = "b" });
    try testing.expectEqual(ldap.ResultCode.compare_true, r.code);
    try testing.expectError(error.LdapFailure, r.check());
    try h.finish();

    var h2: Harness("30 09 02 01 01 4a 04 63 6e 3d 61", exists) = .{};
    h2.start();
    // wrong response operation for a delete (an add response): protocol violation
    try testing.expectError(error.ProtocolViolation, h2.c.delete(testing.allocator, .{ .dn = "cn=a" }));

    var h3: Harness("30 2e 02 01 01 68 29 " ++ dn_a ++ " 30 21 " ++
        "30 14 04 0b 6f 62 6a 65 63 74 43 6c 61 73 73 31 05 04 03 74 6f 70 " ++
        "30 09 04 02 63 6e 31 03 04 01 61", exists) = .{};
    h3.start();
    const a = try h3.c.add(testing.allocator, .{ .dn = "cn=a", .attributes = &.{
        .{ .type = "objectClass", .values = &.{"top"} },
        .{ .type = "cn", .values = &.{"a"} },
    } });
    try testing.expectEqual(ldap.ResultCode.entry_already_exists, a.code);
    try testing.expect(!a.isSuccess());
    try h3.finish();

    // success of modify / delete / modifyDN: their response operations 67, 6b, 6d
    var h4: Harness("30 09 02 01 01 4a 04 63 6e 3d 61", "30 0c 02 01 01 6b 07 0a 01 00 04 00 04 00") = .{};
    h4.start();
    try (try h4.c.delete(testing.allocator, .{ .dn = "cn=a" })).check();
    try h4.finish();
    var h5: Harness("30 14 02 01 01 6c 0f " ++ dn_a ++ " 04 04 63 6e 3d 62 01 01 00", "30 0c 02 01 01 6d 07 0a 01 00 04 00 04 00") = .{};
    h5.start();
    try (try h5.c.modifyDn(testing.allocator, .{ .dn = "cn=a", .new_rdn = "cn=b", .delete_old_rdn = false })).check();
    var h6: Harness("30 2c 02 01 01 66 27 " ++ dn_a ++ " 30 1f " ++
        "30 0e 0a 01 02 30 09 04 02 63 6e 31 03 04 01 62 " ++
        "30 0d 0a 01 01 30 08 04 04 6d 61 69 6c 31 00", "30 0c 02 01 01 67 07 0a 01 00 04 00 04 00") = .{};
    h6.start();
    try (try h6.c.modify(testing.allocator, .{ .dn = "cn=a", .changes = &.{
        .{ .operation = .replace, .modification = .{ .type = "cn", .values = &.{"b"} } },
        .{ .operation = .delete, .modification = .{ .type = "mail", .values = &.{} } },
    } })).check();
    try h6.finish();
}

test "write: result formatting like go-ldap's Error" {
    var buf: [64]u8 = undefined;
    const r: ldap.LdapResult = .{ .code = .invalid_credentials, .matched_dn = "", .diagnostic = "bad" };
    const s = try std.fmt.bufPrint(&buf, "{f}", .{r});
    try testing.expectEqualStrings("LDAP Result Code 49 \"invalidCredentials\": bad", s);
}

test "extended: WhoAmI and Password Modify through the client" {
    // WhoAmI response: success, responseValue [11] "dn:cn=a" (7): body 7 + 9 = 16 (10); message 21 (15)
    var h: Harness("30 1e 02 01 01 77 19 80 17 " ++ who_oid, "30 15 02 01 01 78 10 0a 01 00 04 00 04 00 8b 07 64 6e 3a 63 6e 3d 61") = .{};
    h.start();
    var who = try h.c.whoAmI(testing.allocator);
    defer who.deinit();
    try testing.expectEqualStrings("dn:cn=a", who.authz_id);
    try h.finish();

    // Password Modify with all three fields; the server answers genPasswd "abc":
    // value 30 05 80 03 "abc" (7); body 7 + 9 = 16 (10); message 21 (15)
    // request: body 2 + 23 + 2 + 14 = 41 (29); message 3 + 43 = 46 (2e)
    var h2: Harness("30 2e 02 01 01 77 29 80 17 " ++ pwm_oid ++ " 81 0e 30 0c 80 04 63 6e 3d 61 81 01 6f 82 01 6e", "30 15 02 01 01 78 10 0a 01 00 04 00 04 00 8b 07 30 05 80 03 61 62 63") = .{};
    h2.start();
    var pw = try h2.c.passwordModify(testing.allocator, .{ .user_identity = "cn=a", .old_password = "o", .new_password = "n" });
    defer pw.deinit();
    try testing.expectEqualStrings("abc", pw.generated_password.?);
    try h2.finish();

    // a refusal (unwillingToPerform = 53 = 0x35) has no generated password and is not an error
    var h3: Harness("30 2e 02 01 01 77 29 80 17 " ++ pwm_oid ++ " 81 0e 30 0c 80 04 63 6e 3d 61 81 01 6f 82 01 6e", "30 0c 02 01 01 78 07 0a 01 35 04 00 04 00") = .{};
    h3.start();
    var pw3 = try h3.c.passwordModify(testing.allocator, .{ .user_identity = "cn=a", .old_password = "o", .new_password = "n" });
    defer pw3.deinit();
    try testing.expectEqual(ldap.ResultCode.unwilling_to_perform, pw3.response.result.code);
    try testing.expect(pw3.generated_password == null);
}

test "extended: response decoding refusals and the empty password value" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const p = try wire.decodeExtendedAlloc(a, hx("0a 01 00 04 00 04 00 8a 03 31 2e 32 8b 01 7a"));
    try testing.expectEqualStrings("1.2", p.name.?);
    try testing.expectEqualStrings("z", p.value.?);
    // trailing element, wrong order of the optional fields
    try testing.expectError(error.ProtocolViolation, wire.decodeExtendedAlloc(a, hx("0a 01 00 04 00 04 00 8b 01 7a 8a 03 31 2e 32")));
    try testing.expectError(error.ProtocolViolation, wire.decodeExtendedAlloc(a, hx("0a 01 00 04 00 04 00 05 00")));
    // genPasswd: absent in "30 00", refused when malformed
    try testing.expect((try wire.decodePasswordModifyResponse(hx("30 00"))) == null);
    try testing.expectError(error.ProtocolViolation, wire.decodePasswordModifyResponse(hx("30 03 04 01 61")));
    try testing.expectError(error.ProtocolViolation, wire.decodePasswordModifyResponse(hx("30 05 80 01 61 80 00")));
}

test "write: operations under allocation failure" {
    const S = struct {
        fn run(gpa: std.mem.Allocator) !void {
            var rd = std.Io.Reader.fixed(hx("30 15 02 01 01 78 10 0a 01 00 04 00 04 00 8b 07 30 05 80 03 61 62 63"));
            var out: [128]u8 = undefined;
            var wr = std.Io.Writer.fixed(&out);
            var c = ldap.Client.init(&rd, &wr);
            var pw = try c.passwordModify(gpa, .{ .new_password = "n" });
            pw.deinit();
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, S.run, .{});
}

const starttls_oid = "31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 37"; // 1.3.6.1.4.1.1466.20037 (22)
const starttls_req = "30 1d 02 01 01 77 18 80 16 " ++ starttls_oid;

test "StartTLS: request, success, switch of transport" {
    // success response: body 7 + 24 (8a 16 + 22) = 31 (1f); message 3 + 33 = 36 (24)
    var h: Harness(starttls_req, "30 24 02 01 01 78 1f 0a 01 00 04 00 04 00 8a 16 " ++ starttls_oid) = .{};
    h.start();
    const r = try h.c.startTls(testing.allocator);
    try testing.expect(r.isSuccess());
    try h.finish();
    // the caller upgrades and hands over the new stream: the next message goes there (id 2)
    var rd2 = std.Io.Reader.fixed(hx("30 0c 02 01 02 61 07 0a 01 00 04 00 04 00"));
    var out2: [64]u8 = undefined;
    var wr2 = std.Io.Writer.fixed(&out2);
    h.c.setTransport(&rd2, &wr2);
    try testing.expect((try h.c.bindSimple(testing.allocator, "", "")).isSuccess());
    try testing.expectEqualSlices(u8, hx("30 0c 02 01 02 60 07 02 01 03 04 00 80 00"), wr2.buffered());
    try testing.expectEqualSlices(u8, hx(starttls_req), h.wr.buffered()); // nothing more went to the old writer
}

test "StartTLS: a refusal is a value, bytes after a success are refused" {
    // protocolError (2): the connection stays plain
    var h: Harness(starttls_req, "30 0c 02 01 01 78 07 0a 01 02 04 00 04 00") = .{};
    h.start();
    const r = try h.c.startTls(testing.allocator);
    try testing.expectEqual(ldap.ResultCode.protocol_error, r.code);
    // a byte after the success answer, before any handshake
    var h2: Harness(starttls_req, "30 24 02 01 01 78 1f 0a 01 00 04 00 04 00 8a 16 " ++ starttls_oid ++ " 16") = .{};
    h2.start();
    try testing.expectError(error.ProtocolViolation, h2.c.startTls(testing.allocator));
}

const ext_mech = "45 58 54 45 52 4e 41 4c"; // EXTERNAL

test "SASL bind: request bytes (RFC 4511 §4.2 sasl [3])" {
    // sasl [3] { "EXTERNAL", "" }: inner 10 + 2 = 12 (0c) -> a3 0c; body 3 + 2 + 14 = 19 (13); message 24 (18)
    try expectWire(wire.writeBindSaslRequest, ldap.SaslBindRequest{ .mechanism = "EXTERNAL", .credentials = "" }, "30 18 02 01 01 60 13 02 01 03 04 00 a3 0c 04 08 " ++ ext_mech ++ " 04 00");
    // credentials omitted: inner 10 (0a); body 17 (11); message 22 (16)
    try expectWire(wire.writeBindSaslRequest, ldap.SaslBindRequest{ .mechanism = "EXTERNAL" }, "30 16 02 01 01 60 11 02 01 03 04 00 a3 0a 04 08 " ++ ext_mech);
    // with a bind DN "cn=a" and credentials "xyz": inner 10 + 5 = 15 (0f) -> 17; body 3 + 6 + 17 = 26 (1a); message 31 (1f)
    try expectWire(wire.writeBindSaslRequest, ldap.SaslBindRequest{ .name = "cn=a", .mechanism = "EXTERNAL", .credentials = "xyz" }, "30 1f 02 01 01 60 1a 02 01 03 " ++ dn_a ++ " a3 0f 04 08 " ++ ext_mech ++ " 04 03 78 79 7a");
}

test "SASL bind: a two-step exchange with serverSaslCreds" {
    // step 1 answer: saslBindInProgress (14), serverSaslCreds [7] "abc": body 7 + 5 = 12 (0c); message 17 (11)
    // step 2 (id 2) answer: success without creds
    const step1 = "30 11 02 01 01 61 0c 0a 01 0e 04 00 04 00 87 03 61 62 63";
    const step2 = "30 0c 02 01 02 61 07 0a 01 00 04 00 04 00";
    var rd = std.Io.Reader.fixed(hx(step1 ++ " " ++ step2));
    var out: [128]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);
    var a = try c.bindSasl(testing.allocator, .{ .mechanism = "EXTERNAL" });
    defer a.deinit(testing.allocator);
    try testing.expectEqual(ldap.ResultCode.sasl_bind_in_progress, a.result.code);
    try testing.expectEqualStrings("abc", a.server_creds.?);
    var b = try c.bindSasl(testing.allocator, .{ .mechanism = "EXTERNAL", .credentials = "xyz" });
    defer b.deinit(testing.allocator);
    try testing.expect(b.result.isSuccess());
    try testing.expect(b.server_creds == null);
    // inner 10 + 5 = 15 (0f) -> 17; body 3 + 2 + 17 = 22 (16); message 27 (1b), id 2
    try testing.expectEqualSlices(u8, hx("30 16 02 01 01 60 11 02 01 03 04 00 a3 0a 04 08 " ++ ext_mech ++
        " 30 1b 02 01 02 60 16 02 01 03 04 00 a3 0f 04 08 " ++ ext_mech ++ " 04 03 78 79 7a"), wr.buffered());
}

test "SASL bind: EXTERNAL helper, refusal, malformed response, allocation failure" {
    var h: Harness("30 18 02 01 01 60 13 02 01 03 04 00 a3 0c 04 08 " ++ ext_mech ++ " 04 00", "30 0f 02 01 01 61 0a 0a 01 31 04 00 04 03 62 61 64") = .{};
    h.start();
    const r = try h.c.bindExternal(testing.allocator, "");
    try testing.expectEqual(ldap.ResultCode.invalid_credentials, r.code);
    try testing.expectEqualStrings("bad", r.diagnostic);
    try h.finish();
    // serverSaslCreds followed by something else is a protocol violation by the next reader;
    // here the BindResponse is read element by element: a wrong tag where [7] may stand is ignored,
    // a truncated [7] is refused
    try testing.expectError(error.ProtocolViolation, wire.decodeBindResponse(hx("0a 01 00 04 00 04 00 87 05 61")));
    const p = try wire.decodeBindResponse(hx("0a 01 00 04 00 04 00"));
    try testing.expect(p.server_creds == null);
    const S = struct {
        fn run(gpa: std.mem.Allocator) !void {
            var rd = std.Io.Reader.fixed(hx("30 11 02 01 01 61 0c 0a 01 0e 04 00 04 00 87 03 61 62 63"));
            var out: [128]u8 = undefined;
            var wr = std.Io.Writer.fixed(&out);
            var c = ldap.Client.init(&rd, &wr);
            var a = try c.bindSasl(gpa, .{ .mechanism = "EXTERNAL" });
            a.deinit(gpa);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, S.run, .{});
}
