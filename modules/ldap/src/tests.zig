// SPDX-License-Identifier: MIT

//! Tests. Every expected byte string below was derived by hand from the ASN.1
//! of RFC 4511 (Appendix B), the string grammar of RFC 4515 and the BER rules
//! of X.690, and written out as hex in the comment or the literal itself; none
//! of them was produced by the code under test. The ones marked "asn1parse"
//! were additionally read back with `openssl asn1parse -inform DER`, an
//! independent BER reader.

const std = @import("std");
const testing = std.testing;
const ldap = @import("root.zig");
const ber = ldap.ber;
const wire = ldap.wire;

// ---- helpers ---------------------------------------------------------------

fn hexLen(comptime s: []const u8) usize {
    @setEvalBranchQuota(100_000);
    var n: usize = 0;
    for (s) |c| {
        if (c != ' ' and c != '\n') n += 1;
    }
    return n / 2;
}

/// "30 0c 02" → bytes. Spaces are ignored.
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

/// `n` copies of the byte `c`, at comptime (array `**` is gone in Zig 0.17).
fn rep(comptime c: u8, comptime n: usize) *const [n]u8 {
    const holder = struct {
        const bytes: [n]u8 = @splat(c);
    };
    return &holder.bytes;
}

fn expectFilter(text: []const u8, comptime expected_hex: []const u8) !void {
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ldap.writeFilter(&w, text);
    try testing.expectEqualSlices(u8, hx(expected_hex), w.buffered());
    try testing.expectEqual(w.buffered().len, try ldap.filterSize(text));
}

fn expectBadFilter(text: []const u8) !void {
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try testing.expectError(error.InvalidFilter, ldap.writeFilter(&w, text));
    try testing.expectEqual(@as(usize, 0), w.buffered().len); // nothing half-written
    try testing.expectError(error.InvalidFilter, ldap.filterSize(text));
}

// ---- BER -------------------------------------------------------------------

fn expectLength(len: usize, comptime expected_hex: []const u8) !void {
    var buf: [16]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ber.writeLength(&w, len);
    try testing.expectEqualSlices(u8, hx(expected_hex), w.buffered());
    try testing.expectEqual(hexLen(expected_hex), ber.lengthSize(len));
}

test "BER length: short and long forms (X.690 8.1.3)" {
    try expectLength(0, "00");
    try expectLength(127, "7f");
    try expectLength(128, "81 80");
    try expectLength(255, "81 ff");
    try expectLength(256, "82 01 00");
    try expectLength(65535, "82 ff ff");
    try expectLength(65536, "83 01 00 00");
    try expectLength(0x01020304, "84 01 02 03 04");
}

fn expectInt(v: i64, comptime expected_hex: []const u8) !void {
    var buf: [16]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ber.writeInt(&w, ber.tag.integer, v);
    try testing.expectEqualSlices(u8, hx(expected_hex), w.buffered());
    try testing.expectEqual(hexLen(expected_hex), ber.intSize(v));
    // and back
    var r = ber.Reader.init(w.buffered());
    try testing.expectEqual(v, try ber.decodeInt(try r.expect(ber.tag.integer)));
}

test "BER INTEGER: minimal two's complement (X.690 8.3)" {
    try expectInt(0, "02 01 00");
    try expectInt(1, "02 01 01");
    try expectInt(127, "02 01 7f");
    try expectInt(128, "02 02 00 80");
    try expectInt(255, "02 02 00 ff");
    try expectInt(256, "02 02 01 00");
    try expectInt(300, "02 02 01 2c");
    try expectInt(32767, "02 02 7f ff");
    try expectInt(32768, "02 03 00 80 00");
    try expectInt(-1, "02 01 ff");
    try expectInt(-128, "02 01 80");
    try expectInt(-129, "02 02 ff 7f");
    try expectInt(2147483647, "02 04 7f ff ff ff");
    try expectInt(4294967295, "02 05 00 ff ff ff ff");
}

test "BER BOOLEAN and ENUMERATED" {
    var buf: [16]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ber.writeBool(&w, ber.tag.boolean, true);
    try ber.writeBool(&w, ber.tag.boolean, false);
    try ber.writeInt(&w, ber.tag.enumerated, 2);
    try testing.expectEqualSlices(u8, hx("01 01 ff 01 01 00 0a 01 02"), w.buffered());
    try testing.expect(try ber.decodeBool(&.{0x01}));
    try testing.expect(!(try ber.decodeBool(&.{0x00})));
    try testing.expectError(error.ProtocolViolation, ber.decodeBool(&.{}));
    try testing.expectError(error.ProtocolViolation, ber.decodeBool(&.{ 0, 0 }));
}

test "BER Reader refusals" {
    // indefinite length
    var r = ber.Reader.init(hx("30 80 02 01 01 00 00"));
    try testing.expectError(error.ProtocolViolation, r.next());
    // content longer than the buffer
    r = ber.Reader.init(hx("04 05 61 62"));
    try testing.expectError(error.ProtocolViolation, r.next());
    // long-form length cut off
    r = ber.Reader.init(hx("04 82 01"));
    try testing.expectError(error.ProtocolViolation, r.next());
    // header cut off
    r = ber.Reader.init(hx("04"));
    try testing.expectError(error.ProtocolViolation, r.next());
    r = ber.Reader.init(&.{});
    try testing.expectError(error.ProtocolViolation, r.next());
    // multi-octet identifier
    r = ber.Reader.init(hx("1f 81 00 00"));
    try testing.expectError(error.ProtocolViolation, r.next());
    // length of length beyond 4 octets
    r = ber.Reader.init(hx("04 85 00 00 00 00 01 61"));
    try testing.expectError(error.ProtocolViolation, r.next());
    // wrong tag
    r = ber.Reader.init(hx("04 01 61"));
    try testing.expectError(error.ProtocolViolation, r.expect(ber.tag.integer));
    // ... which still consumes the element (the cursor moves before the tag
    // check), while a refused header leaves the cursor where it was.
    try testing.expect(r.atEnd());
    r = ber.Reader.init(hx("04 85 00 00 00 00 01 61"));
    try testing.expectError(error.ProtocolViolation, r.next());
    try testing.expectEqual(@as(usize, 0), r.pos);
    // four length octets are the most, and the reserved 0xff is refused
    r = ber.Reader.init(hx("04 84 00 00 00 01 61"));
    try testing.expectEqualStrings("a", try r.expect(ber.tag.octet_string));
    r = ber.Reader.init(hx("30 ff 00"));
    try testing.expectError(error.ProtocolViolation, r.next());
    // integers: empty, 9 octets
    try testing.expectError(error.ProtocolViolation, ber.decodeInt(&.{}));
    try testing.expectError(error.ProtocolViolation, ber.decodeInt(hx("00 01 02 03 04 05 06 07 08")));
}

test "BER Reader accepts a non-minimal long-form length" {
    var r = ber.Reader.init(hx("04 82 00 02 61 62"));
    try testing.expectEqualStrings("ab", try r.expect(ber.tag.octet_string));
    try testing.expect(r.atEnd());
}

// ---- requests --------------------------------------------------------------

fn encode(buf: []u8, comptime f: anytype, args: anytype) ![]const u8 {
    var w = std.Io.Writer.fixed(buf);
    try @call(.auto, f, .{&w} ++ args);
    return w.buffered();
}

test "BindRequest: anonymous, id 1" {
    // LDAPMessage SEQUENCE(0c) { messageID INTEGER 1 = 02 01 01,
    //   [APPLICATION 0] BindRequest (60 07) { version INTEGER 3 = 02 01 03,
    //     name OCTET STRING "" = 04 00, simple [0] "" = 80 00 } }   (asn1parse)
    var buf: [64]u8 = undefined;
    const out = try encode(&buf, wire.writeBindRequest, .{ @as(i32, 1), "", "" });
    try testing.expectEqualSlices(u8, hx("30 0c 02 01 01 60 07 02 01 03 04 00 80 00"), out);
}

test "BindRequest: name and password" {
    // name "cn=a" = 04 04 63 6e 3d 61, simple [0] "pw" = 80 02 70 77:
    // BindRequest content 3 + 6 + 4 = 13 (0d); message content 3 + 2 + 13 = 18 (12).   (asn1parse)
    var buf: [64]u8 = undefined;
    const out = try encode(&buf, wire.writeBindRequest, .{ @as(i32, 1), "cn=a", "pw" });
    try testing.expectEqualSlices(u8, hx("30 12 02 01 01 60 0d 02 01 03 04 04 63 6e 3d 61 80 02 70 77"), out);
}

test "BindRequest: long-form lengths and a large message id" {
    // password of 200 bytes: 80 81 c8 + 200; BindRequest content 3 + 2 + 3 + 200 = 208 (81 d0);
    // id 0x7fffffff = 02 04 7f ff ff ff; message content 6 + 3 + 208 = 217 (81 d9).
    var buf: [300]u8 = undefined;
    const pw = rep('x', 200);
    const out = try encode(&buf, wire.writeBindRequest, .{ @as(i32, 0x7fffffff), "", pw });
    const head = hx("30 81 d9 02 04 7f ff ff ff 60 81 d0 02 01 03 04 00 80 81 c8");
    try testing.expectEqualSlices(u8, head, out[0..head.len]);
    try testing.expectEqualSlices(u8, pw, out[head.len..]);
    try testing.expectEqual(@as(usize, 3 + 217), out.len);
}

test "UnbindRequest" {
    // [APPLICATION 2] NULL = 42 00; message content 3 + 2 = 5.   (asn1parse)
    var buf: [16]u8 = undefined;
    const out = try encode(&buf, wire.writeUnbindRequest, .{@as(i32, 3)});
    try testing.expectEqualSlices(u8, hx("30 05 02 01 03 42 00"), out);
}

test "SearchRequest: byte for byte" {
    // base "dc=x" 04 04 64 63 3d 78 (6); scope wholeSubtree 0a 01 02; derefAliases 0a 01 00;
    // sizeLimit 02 01 00; timeLimit 02 01 00; typesOnly 01 01 00 (3 each, 15);
    // filter present "objectClass": 87 0b + 11 = 13; attributes 30 0a { 04 02 "cn", 04 04 "mail" } (12).
    // SearchRequest content 6 + 15 + 13 + 12 = 46 (2e); message 3 + 2 + 46 = 51 (33).   (asn1parse)
    var buf: [128]u8 = undefined;
    const out = try encode(&buf, wire.writeSearchRequest, .{ @as(i32, 2), ldap.SearchRequest{
        .base = "dc=x",
        .scope = .whole_subtree,
        .attributes = &.{ "cn", "mail" },
    } });
    try testing.expectEqualSlices(u8, hx(
        \\30 33 02 01 02 63 2e 04 04 64 63 3d 78 0a 01 02 0a 01 00 02 01 00 02 01 00 01 01 00
        \\87 0b 6f 62 6a 65 63 74 43 6c 61 73 73 30 0a 04 02 63 6e 04 04 6d 61 69 6c
    ), out);
}

test "SearchRequest: limits, types_only, empty base, no attributes" {
    // base "" 04 00 (2); scope baseObject 0a 01 00; deref 0a 01 00; sizeLimit 300 = 02 02 01 2c;
    // timeLimit 10 = 02 01 0a; typesOnly TRUE 01 01 ff; filter (a=b) = a3 06 04 01 61 04 01 62 (8);
    // attributes 30 00 (2).  content 2 + 3 + 3 + 4 + 3 + 3 + 8 + 2 = 28 (1c); message 3 + 2 + 28 = 33 (21).
    var buf: [128]u8 = undefined;
    const out = try encode(&buf, wire.writeSearchRequest, .{ @as(i32, 5), ldap.SearchRequest{
        .base = "",
        .scope = .base_object,
        .filter = "(a=b)",
        .size_limit = 300,
        .time_limit_s = 10,
        .types_only = true,
    } });
    try testing.expectEqualSlices(u8, hx(
        \\30 21 02 01 05 63 1c 04 00 0a 01 00 0a 01 00 02 02 01 2c 02 01 0a 01 01 ff
        \\a3 06 04 01 61 04 01 62 30 00
    ), out);
}

test "SearchRequest: single_level scope and a bad filter writes nothing" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try testing.expectError(error.InvalidFilter, wire.writeSearchRequest(&w, 1, .{ .base = "", .scope = .single_level, .filter = "oops" }));
    try testing.expectEqual(@as(usize, 0), w.buffered().len);
    try wire.writeSearchRequest(&w, 1, .{ .base = "", .scope = .single_level, .filter = "(a=b)" });
    // scope enum is the 8th octet pair: 30 1f 02 01 01 63 1a 04 00 0a 01 01 ...
    try testing.expectEqualSlices(u8, hx("0a 01 01 0a 01 00"), w.buffered()[9..15]);
}

// ---- filters (RFC 4515) ----------------------------------------------------

test "filter: equality, present, ordering, approx" {
    // equality [3] { OCTET STRING attr, OCTET STRING value }
    try expectFilter("(cn=a)", "a3 07 04 02 63 6e 04 01 61");
    // present [7] attr (primitive, tag 0x87)
    try expectFilter("(cn=*)", "87 02 63 6e");
    // greaterOrEqual [5], lessOrEqual [6], approxMatch [8]
    try expectFilter("(a>=b)", "a5 06 04 01 61 04 01 62");
    try expectFilter("(a<=b)", "a6 06 04 01 61 04 01 62");
    try expectFilter("(a~=b)", "a8 06 04 01 61 04 01 62");
    // empty assertion value (RFC 4515 §3 `(seeAlso=)` is valid)
    try expectFilter("(seeAlso=)", "a3 0b 04 07 73 65 65 41 6c 73 6f 04 00");
    // attribute options and numeric OIDs are attribute descriptions
    try expectFilter("(cn;lang-fr=a)", "a3 0f 04 0a 63 6e 3b 6c 61 6e 67 2d 66 72 04 01 61");
    try expectFilter("(2.5.4.3=a)", "a3 0c 04 07 32 2e 35 2e 34 2e 33 04 01 61");
}

test "filter: and, or, not" {
    // and [0], or [1] hold the concatenated child filters; not [2] holds one filter.
    try expectFilter("(&(a=b)(c=d))", "a0 10 a3 06 04 01 61 04 01 62 a3 06 04 01 63 04 01 64");
    try expectFilter("(|(a=b)(c=d))", "a1 10 a3 06 04 01 61 04 01 62 a3 06 04 01 63 04 01 64");
    try expectFilter("(!(a=b))", "a2 08 a3 06 04 01 61 04 01 62");
    try expectFilter("(&(a=b))", "a0 08 a3 06 04 01 61 04 01 62");
    try expectFilter("(!(!(a=*)))", "a2 05 a2 03 87 01 61");
}

test "filter: RFC 4515 section 4 nested example" {
    // (&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))
    // objectClass=Person: a3 15 04 0b "objectClass" 04 06 "Person"            (23 bytes)
    // sn=Jensen:          a3 0c 04 02 "sn" 04 06 "Jensen"                     (14)
    // cn=Babs J*:         a4 0e 04 02 "cn" 30 08 { 80 06 "Babs J" }           (16)
    // or: a1 1e (30 bytes); and: a0 37 (23 + 32 = 55)
    try expectFilter("(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))",
        \\a0 37 a3 15 04 0b 6f 62 6a 65 63 74 43 6c 61 73 73 04 06 50 65 72 73 6f 6e
        \\a1 1e a3 0c 04 02 73 6e 04 06 4a 65 6e 73 65 6e
        \\a4 0e 04 02 63 6e 30 08 80 06 42 61 62 73 20 4a
    );
}

test "filter: substrings (initial, any, final)" {
    // substrings [4] { attr, SEQUENCE { initial [0] / any [1] / final [2] } }
    try expectFilter("(cn=ab*cd*ef)", "a4 12 04 02 63 6e 30 0c 80 02 61 62 81 02 63 64 82 02 65 66");
    try expectFilter("(cn=ab*)", "a4 0a 04 02 63 6e 30 04 80 02 61 62");
    try expectFilter("(cn=*ab)", "a4 0a 04 02 63 6e 30 04 82 02 61 62");
    try expectFilter("(cn=*ab*)", "a4 0a 04 02 63 6e 30 04 81 02 61 62");
    try expectFilter("(cn=a*b*c*d)", "a4 12 04 02 63 6e 30 0c 80 01 61 81 01 62 81 01 63 82 01 64");
    // RFC 4515 §4: (o=univ*of*mich*) = initial "univ", any "of", any "mich"
    try expectFilter("(o=univ*of*mich*)",
        \\a4 15 04 01 6f 30 10 80 04 75 6e 69 76 81 02 6f 66 81 04 6d 69 63 68
    );
    // an empty `any` between two stars is skipped
    try expectFilter("(cn=a**b)", "a4 0c 04 02 63 6e 30 06 80 01 61 82 01 62");
}

test "filter: escapes" {
    // RFC 4515 §4: (cn=*\2A*) — any piece is the single byte '*'
    try expectFilter("(cn=*\\2A*)", "a4 09 04 02 63 6e 30 03 81 01 2a");
    // an escaped star is data, so this is equality, not substrings
    try expectFilter("(cn=\\2a)", "a3 07 04 02 63 6e 04 01 2a");
    // \28 \29 \5c, either hex case
    try expectFilter("(o=a\\28b\\29\\5c)", "a3 0a 04 01 6f 04 05 61 28 62 29 5c");
    try expectFilter("(o=\\5C\\5c)", "a3 07 04 01 6f 04 02 5c 5c");
    // RFC 4515 §4: (filename=C:\5cMyFile)
    try expectFilter("(filename=C:\\5cMyFile)", "a3 15 04 08 66 69 6c 65 6e 61 6d 65 04 09 43 3a 5c 4d 79 46 69 6c 65");
    // RFC 4515 §4: (bin=\00\00\00\04) — NUL must be escaped, and can be
    try expectFilter("(bin=\\00\\00\\00\\04)", "a3 0b 04 03 62 69 6e 04 04 00 00 00 04");
    // RFC 4515 §4: (sn=Lu\c4\8di\c4\87) — UTF-8 as escapes
    try expectFilter("(sn=Lu\\c4\\8di\\c4\\87)", "a3 0d 04 02 73 6e 04 07 4c 75 c4 8d 69 c4 87");
    // the same string with the UTF-8 bytes raw
    try expectFilter("(sn=Lu\xc4\x8di\xc4\x87)", "a3 0d 04 02 73 6e 04 07 4c 75 c4 8d 69 c4 87");
    // a star next to an escape inside substrings
    try expectFilter("(cn=a\\2ab*)", "a4 0b 04 02 63 6e 30 05 80 03 61 2a 62");
}

test "filter: extensible match" {
    // extensibleMatch [9] { matchingRule [1], type [2], matchValue [3], dnAttributes [4] }
    try expectFilter("(cn:dn:1.2.3:=Fred)", "a9 14 81 05 31 2e 32 2e 33 82 02 63 6e 83 04 46 72 65 64 84 01 ff");
    // RFC 4515 §4: (:1.2.3:=Wilma) — no attribute
    try expectFilter("(:1.2.3:=Wilma)", "a9 0e 81 05 31 2e 32 2e 33 83 05 57 69 6c 6d 61");
    // RFC 4515 §4: (:DN:2.4.6.8.10:=Dino) — `DN` in any case
    try expectFilter("(:DN:2.4.6.8.10:=Dino)", "a9 15 81 0a 32 2e 34 2e 36 2e 38 2e 31 30 83 04 44 69 6e 6f 84 01 ff");
    // dn only, no rule
    try expectFilter("(cn:dn:=x)", "a9 0a 82 02 63 6e 83 01 78 84 01 ff");
    // attribute only
    try expectFilter("(cn:=x)", "a9 07 82 02 63 6e 83 01 78");
    // a rule with escapes in the value
    try expectFilter("(cn:2.5:=a\\2ab)", "a9 0e 81 03 32 2e 35 82 02 63 6e 83 03 61 2a 62");
    // inside a composite
    try expectFilter("(!(cn:=x))", "a2 09 a9 07 82 02 63 6e 83 01 78");
}

test "filter: long-form lengths" {
    // equality with a 200-byte value: content 3 + 3 + 200 = 206 (81 ce)
    const text = "(a=" ++ rep('x', 200) ++ ")";
    var buf: [400]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ldap.writeFilter(&w, text);
    const head = hx("a3 81 ce 04 01 61 04 81 c8");
    try testing.expectEqualSlices(u8, head, w.buffered()[0..head.len]);
    try testing.expectEqual(head.len + 200, w.buffered().len);
    // a composite whose content is longer than 127: three 49-byte equalities
    // (`(a=` + 44 y + `)`): each a3 31 04 01 61 04 2c + 44 = 2 + 49 = 51; and content 153 (81 99)
    const one = "(a=" ++ rep('y', 44) ++ ")";
    w = std.Io.Writer.fixed(&buf);
    try ldap.writeFilter(&w, "(&" ++ one ++ one ++ one ++ ")");
    try testing.expectEqualSlices(u8, hx("a0 81 99 a3 31 04 01 61 04 2c"), w.buffered()[0..10]);
    try testing.expectEqual(@as(usize, 3 + 153), w.buffered().len);
}

test "filter: RFC 4526 absolute true and false" {
    // `(&)` = [0] AND with an empty SET = a0 00; `(|)` = [1] OR, empty = a1 00.
    try expectFilter("(&)", "a0 00");
    try expectFilter("(|)", "a1 00");
    // nested: `(!(&))` = a2 02 a0 00; `(&(|)(cn=*))` = a0 06 a1 00 87 02 63 6e
    try expectFilter("(!(&))", "a2 02 a0 00");
    try expectFilter("(&(|)(cn=*))", "a0 06 a1 00 87 02 63 6e");
    try expectFilter("(|(&)(|))", "a1 04 a0 00 a1 00");
    // round trip through the module's own BER reader: tag, then zero content
    var buf: [16]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ldap.writeFilter(&w, "(&)");
    var r = ldap.ber.Reader.init(w.buffered());
    const e = try r.next();
    try testing.expectEqual(@as(u8, 0xa0), e.tag);
    try testing.expectEqual(@as(usize, 0), e.content.len);
    try testing.expect(r.atEnd());
}

test "filter: refusals" {
    try expectBadFilter("");
    try expectBadFilter("cn=a"); // no parentheses
    try expectBadFilter("(cn=a"); // unbalanced
    try expectBadFilter("cn=a)");
    try expectBadFilter("(cn=a))");
    try expectBadFilter("(cn=a)x"); // trailing junk
    try expectBadFilter("(cn=a)(cn=b)");
    try expectBadFilter(" (cn=a)"); // no whitespace
    try expectBadFilter("(cn=a) ");
    try expectBadFilter("( cn=a)");
    try expectBadFilter("((cn=a))");
    try expectBadFilter("()");
    try expectBadFilter("(&"); // RFC 4526 `(&)` needs its parenthesis
    try expectBadFilter("(|");
    try expectBadFilter("(&)x");
    try expectBadFilter("(& )"); // no whitespace
    try expectBadFilter("(&x)");
    try expectBadFilter("(&(cn=a)(|)x)");
    try expectBadFilter("(!)");
    try expectBadFilter("(&(cn=a)"); // unbalanced composite
    try expectBadFilter("(&(cn=a)x)");
    try expectBadFilter("(!(a=b)(c=d))"); // not takes exactly one
    try expectBadFilter("(cn)");
    try expectBadFilter("(=a)"); // no attribute
    try expectBadFilter("(c n=a)"); // bad attribute character
    try expectBadFilter("(c_n=a)");
    try expectBadFilter("(cn=a\\zz)"); // bad escape
    try expectBadFilter("(cn=a\\2)"); // truncated escape
    try expectBadFilter("(cn=a\\)"); // lone backslash
    try expectBadFilter("(cn=a\\");
    try expectBadFilter("(cn=a(b)"); // raw `(` in a value
    try expectBadFilter("(cn=a\x00b)"); // raw NUL
    try expectBadFilter("(cn>=a*b)"); // star only in equality
    try expectBadFilter("(cn~=*)");
    try expectBadFilter("(cn=**)"); // nothing to match
    try expectBadFilter("(cn>a)"); // `>` needs `=`
    try expectBadFilter("(cn:=)x");
    try expectBadFilter("(:=x)"); // neither attribute nor rule
    try expectBadFilter("(:dn:=x)"); // dn is not a rule
    try expectBadFilter("(cn:1.2:3.4:=x)"); // two rules
    try expectBadFilter("(cn:dn:1.2:dn:=x)");
    try expectBadFilter("(cn:1.2=x)"); // missing colon before =
    try expectBadFilter("(cn:)");
    try expectBadFilter("(cn::=x)"); // empty rule
    try expectBadFilter("(cn:1.2:=a*b)");
}

test "filter: attribute descriptions and rules are RFC 4512's (found by the libldap differential, 2026-12-04)" {
    // libldap refused `(.5.4.4=…)` and this module sent it.
    try expectBadFilter("(.5.4.4=x)"); // numericoid starting with a dot
    try expectBadFilter("(2.5.=x)"); // ... ending with one
    try expectBadFilter("(2..5=x)"); // empty number
    try expectBadFilter("(2.5a=x)"); // a letter in a numericoid
    try expectBadFilter("(-cn=x)"); // descr starts with a letter
    try expectBadFilter("(c.n=x)"); // no dot in a descr
    try expectBadFilter("(cn;=x)"); // empty option
    try expectBadFilter("(cn;lang-en;=x)");
    try expectBadFilter("(cn;lang.en=x)"); // option: keychars only
    try expectBadFilter("(;x=y)");
    try expectBadFilter("(.5:=x)"); // in an extensible match too
    try expectBadFilter("(cn:1..2:=x)"); // a rule is an oid
    try expectBadFilter("(cn:a;b:=x)"); // ... with no options
    try expectBadFilter("(cn:-x:=x)");
    // Valid ones still encode.
    try expectFilter("(2.5.4.3=x)", "a3 0c 04 07 32 2e 35 2e 34 2e 33 04 01 78");
    try expectFilter("(02.05=x)", "a3 0a 04 05 30 32 2e 30 35 04 01 78"); // leading zeros, as libldap
    try expectFilter("(cn;lang-en;x-1=*)", "87 0e 63 6e 3b 6c 61 6e 67 2d 65 6e 3b 78 2d 31");
    try expectFilter("(cn-2:caseExactMatch:=x)", "a9 19 81 0e 63 61 73 65 45 78 61 63 74 4d 61 74 63 68 82 04 63 6e 2d 32 83 01 78");
}

test "filter: nesting limit" {
    const n = ldap.max_filter_depth;
    var buf: [1024]u8 = undefined;
    var text: [1024]u8 = undefined;

    // n - 1 nots around one simple filter = depth n
    var len: usize = 0;
    for (0..n - 1) |_| {
        @memcpy(text[len..][0..2], "(!");
        len += 2;
    }
    @memcpy(text[len..][0..5], "(a=b)");
    len += 5;
    for (0..n - 1) |_| {
        text[len] = ')';
        len += 1;
    }
    var w = std.Io.Writer.fixed(&buf);
    try ldap.writeFilter(&w, text[0..len]);
    try testing.expect(w.buffered().len > 0);

    // one more is refused
    var deeper: [1100]u8 = undefined;
    @memcpy(deeper[0..2], "(!");
    @memcpy(deeper[2..][0..len], text[0..len]);
    deeper[2 + len] = ')';
    try expectBadFilter(deeper[0 .. 3 + len]);
}

// ---- response decoding -----------------------------------------------------

test "decode: BindResponse success" {
    // [APPLICATION 1] { ENUMERATED 0 = 0a 01 00, matchedDN "" = 04 00, diagnosticMessage "" = 04 00 }
    const m = try wire.parseMessage(hx("30 0c 02 01 01 61 07 0a 01 00 04 00 04 00"));
    try testing.expectEqual(@as(i64, 1), m.id);
    try testing.expectEqual(wire.op.bind_response, m.op);
    const r = try wire.decodeResult(m.body);
    try testing.expectEqual(ldap.ResultCode.success, r.code);
    try testing.expectEqualStrings("", r.matched_dn);
    try testing.expectEqualStrings("", r.diagnostic);
}

test "decode: BindResponse invalidCredentials with text, referral and sasl creds ignored" {
    // 0a 01 31 (49), 04 00, 04 03 "bad": content 10 (0a)
    const m = try wire.parseMessage(hx("30 0f 02 01 01 61 0a 0a 01 31 04 00 04 03 62 61 64"));
    const r = try wire.decodeResult(m.body);
    try testing.expectEqual(ldap.ResultCode.invalid_credentials, r.code);
    try testing.expectEqualStrings("bad", r.diagnostic);
    // referral [3] { URI } and serverSaslCreds [7] after the result are skipped
    const m2 = try wire.parseMessage(hx("30 18 02 01 01 61 13 0a 01 0a 04 00 04 00 a3 05 04 03 6c 64 61 87 03 01 02 03"));
    const r2 = try wire.decodeResult(m2.body);
    try testing.expectEqual(ldap.ResultCode.referral, r2.code);
}

test "decode: SearchResultEntry with several attributes and values" {
    // objectName "cn=a,dc=x" 04 09 (11); attributes 30 30 {
    //   30 09 { 04 02 "cn", 31 03 { 04 01 "a" } }                               (11)
    //   30 12 { 04 04 "mail", 31 0a { 04 03 "a@x", 04 03 "b@x" } }             (20)
    //   30 0f { 04 0b "description", 31 00 } }                                 (17)
    // entry content 11 + 50 = 61 (3d); message 3 + 63 = 66 (42)
    const bytes = hx(
        \\30 42 02 01 02 64 3d 04 09 63 6e 3d 61 2c 64 63 3d 78 30 30
        \\30 09 04 02 63 6e 31 03 04 01 61
        \\30 12 04 04 6d 61 69 6c 31 0a 04 03 61 40 78 04 03 62 40 78
        \\30 0f 04 0b 64 65 73 63 72 69 70 74 69 6f 6e 31 00
    );
    const m = try wire.parseMessage(bytes);
    try testing.expectEqual(wire.op.search_entry, m.op);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const e = try wire.decodeEntry(arena.allocator(), m.body);
    try testing.expectEqualStrings("cn=a,dc=x", e.dn);
    try testing.expectEqual(@as(usize, 3), e.attributes.len);
    try testing.expectEqualStrings("cn", e.attributes[0].type);
    try testing.expectEqual(@as(usize, 1), e.attributes[0].values.len);
    try testing.expectEqualStrings("a", e.attributes[0].values[0]);
    const mail = e.values("MAIL").?; // case-insensitive
    try testing.expectEqual(@as(usize, 2), mail.len);
    try testing.expectEqualStrings("a@x", mail[0]);
    try testing.expectEqualStrings("b@x", mail[1]);
    try testing.expectEqual(@as(usize, 0), e.values("description").?.len);
    try testing.expect(e.values("sn") == null);
}

test "decode: SearchResultEntry without attributes, and with long-form lengths" {
    // dn "" and an empty attribute list: 04 00 30 00
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const m0 = try wire.parseMessage(hx("30 09 02 01 02 64 04 04 00 30 00"));
    const e0 = try wire.decodeEntry(arena.allocator(), m0.body);
    try testing.expectEqualStrings("", e0.dn);
    try testing.expectEqual(@as(usize, 0), e0.attributes.len);

    // attribute cn with one 200-byte value: value 04 81 c8 (203); SET 31 81 cb (206);
    // attribute 30 81 d2 { 04 02 "cn" + 206 = 210 } (213); list 30 81 d5 (216);
    // entry content 2 + 216 = 218 (81 da) → 221; message 3 + 221 = 224 (81 e0)
    const head = hx("30 81 e0 02 01 02 64 81 da 04 00 30 81 d5 30 81 d2 04 02 63 6e 31 81 cb 04 81 c8");
    var bytes: [head.len + 200]u8 = undefined;
    @memcpy(bytes[0..head.len], head);
    @memset(bytes[head.len..], 'v');
    const m = try wire.parseMessage(&bytes);
    const e = try wire.decodeEntry(arena.allocator(), m.body);
    try testing.expectEqual(@as(usize, 200), e.values("cn").?[0].len);
    try testing.expectEqualStrings(rep('v', 200), e.values("cn").?[0]);
}

test "decode: SearchResultDone with a non-success code" {
    // noSuchObject = 32 (0x20), matchedDN "dc=x", diagnostic ""
    const m = try wire.parseMessage(hx("30 10 02 01 02 65 0b 0a 01 20 04 04 64 63 3d 78 04 00"));
    try testing.expectEqual(wire.op.search_done, m.op);
    const r = try wire.decodeResult(m.body);
    try testing.expectEqual(ldap.ResultCode.no_such_object, r.code);
    try testing.expectEqualStrings("noSuchObject", r.code.name());
    try testing.expectEqualStrings("dc=x", r.matched_dn);
    // an unnamed code survives as a value
    const m2 = try wire.parseMessage(hx("30 0d 02 01 02 65 08 0a 02 01 00 04 00 04 00"));
    const r2 = try wire.decodeResult(m2.body);
    try testing.expectEqual(@as(u32, 256), @backingInt(r2.code));
    try testing.expectEqualStrings("unknown", r2.code.name());
}

test "decode: SearchResultReference" {
    // [APPLICATION 19] SEQUENCE OF URI: 73 0b { 04 09 "ldap://h/" }
    const m = try wire.parseMessage(hx("30 10 02 01 02 73 0b 04 09 6c 64 61 70 3a 2f 2f 68 2f"));
    try testing.expectEqual(wire.op.search_reference, m.op);
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const uris = try wire.decodeReference(arena.allocator(), m.body);
    try testing.expectEqual(@as(usize, 1), uris.len);
    try testing.expectEqualStrings("ldap://h/", uris[0]);
}

test "decode: controls after the protocolOp are skipped" {
    // controls [0] { SEQUENCE { OID "1.2" } } = a0 07 30 05 04 03 31 2e 32
    const m = try wire.parseMessage(hx("30 15 02 01 01 61 07 0a 01 00 04 00 04 00 a0 07 30 05 04 03 31 2e 32"));
    try testing.expectEqual(wire.op.bind_response, m.op);
}

test "decode: Notice of Disconnection" {
    // id 0, ExtendedResponse [APPLICATION 24] { unavailable (52 = 0x34), "", "",
    //   responseName [10] "1.3.6.1.4.1.1466.20036" (22 = 0x16) }: content 7 + 24 = 31 (1f); message 3 + 33 = 36 (24)
    const bytes = hx(
        \\30 24 02 01 00 78 1f 0a 01 34 04 00 04 00 8a 16
        \\31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 36
    );
    const m = try wire.parseMessage(bytes);
    try testing.expectEqual(@as(i64, 0), m.id);
    try testing.expect(try wire.isNoticeOfDisconnection(m.body));
    // any other responseName is not the notice
    const other = try wire.parseMessage(hx("30 13 02 01 00 78 0e 0a 01 00 04 00 04 00 8a 05 31 2e 32 2e 33"));
    try testing.expect(!try wire.isNoticeOfDisconnection(other.body));
}

test "decode: refusals" {
    // indefinite length
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 80 02 01 01 61 07 0a 01 00 04 00 04 00 00 00")));
    // outer length past the buffer / truncated
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 0c 02 01 01 61 07 0a 01 00 04 00 04")));
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 0c 02 01 01")));
    // inner length past the message
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 0c 02 01 01 61 08 0a 01 00 04 00 04 00")));
    // wrong outer tag, wrong id tag
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("31 0c 02 01 01 61 07 0a 01 00 04 00 04 00")));
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 0c 04 01 01 61 07 0a 01 00 04 00 04 00")));
    // negative id, empty id
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 0c 02 01 ff 61 07 0a 01 00 04 00 04 00")));
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 0b 02 00 61 07 0a 01 00 04 00 04 00")));
    // trailing bytes after the message
    try testing.expectError(error.ProtocolViolation, wire.parseMessage(hx("30 0c 02 01 01 61 07 0a 01 00 04 00 04 00 00")));
    // LDAPResult with the wrong tags: resultCode as INTEGER, matchedDN as INTEGER, a negative code, a missing field
    try testing.expectError(error.ProtocolViolation, wire.decodeResult(hx("02 01 00 04 00 04 00")));
    try testing.expectError(error.ProtocolViolation, wire.decodeResult(hx("0a 01 00 02 00 04 00")));
    try testing.expectError(error.ProtocolViolation, wire.decodeResult(hx("0a 01 ff 04 00 04 00")));
    try testing.expectError(error.ProtocolViolation, wire.decodeResult(hx("0a 01 00 04 00")));
    // entry: attribute not a SEQUENCE, values not a SET, value not an OCTET STRING
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try testing.expectError(error.ProtocolViolation, wire.decodeEntry(a, hx("04 00 30 03 04 01 61")));
    try testing.expectError(error.ProtocolViolation, wire.decodeEntry(a, hx("04 00 30 0a 30 08 04 02 63 6e 30 02 04 00")));
    try testing.expectError(error.ProtocolViolation, wire.decodeEntry(a, hx("04 00 30 0b 30 09 04 02 63 6e 31 03 02 01 01")));
    try testing.expectError(error.ProtocolViolation, wire.decodeEntry(a, hx("02 01 01")));
    try testing.expectError(error.ProtocolViolation, wire.decodeReference(a, hx("02 01 01")));
}

test "ResultCode names" {
    try testing.expectEqualStrings("success", ldap.ResultCode.success.name());
    try testing.expectEqualStrings("invalidCredentials", ldap.ResultCode.invalid_credentials.name());
    try testing.expectEqualStrings("sizeLimitExceeded", ldap.ResultCode.size_limit_exceeded.name());
    try testing.expectEqualStrings("unknown", @as(ldap.ResultCode, @fromBackingInt(@intCast(9))).name());
    try testing.expectEqual(@as(u32, 49), @backingInt(ldap.ResultCode.invalid_credentials));
    try testing.expectEqual(@as(u32, 80), @backingInt(ldap.ResultCode.other));
    // every named code has a distinct, non-"unknown" name
    for (std.enums.values(ldap.ResultCode)) |c| try testing.expect(!std.mem.eql(u8, c.name(), "unknown"));
}

// ---- Client over an in-memory stream ----------------------------------------

const bind_ok = "30 0c 02 01 01 61 07 0a 01 00 04 00 04 00";
const entry_a =
    \\30 42 02 01 02 64 3d 04 09 63 6e 3d 61 2c 64 63 3d 78 30 30
    \\30 09 04 02 63 6e 31 03 04 01 61
    \\30 12 04 04 6d 61 69 6c 31 0a 04 03 61 40 78 04 03 62 40 78
    \\30 0f 04 0b 64 65 73 63 72 69 70 74 69 6f 6e 31 00
;
// dn "cn=b,dc=x", one attribute cn = ["b"]
const entry_b = "30 1d 02 01 02 64 18 04 09 63 6e 3d 62 2c 64 63 3d 78 30 0b 30 09 04 02 63 6e 31 03 04 01 62";
const ref_h = "30 10 02 01 02 73 0b 04 09 6c 64 61 70 3a 2f 2f 68 2f";
const done_ok = "30 0c 02 01 02 65 07 0a 01 00 04 00 04 00";
const other_id = "30 0c 02 01 09 65 07 0a 01 00 04 00 04 00"; // id 9: not ours
// unsolicited (id 0) ExtendedResponse naming some other OID "1.2.3"
const unsolicited = "30 13 02 01 00 78 0e 0a 01 00 04 00 04 00 8a 05 31 2e 32 2e 33";
const disconnect =
    \\30 24 02 01 00 78 1f 0a 01 34 04 00 04 00 8a 16
    \\31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 36
;

const sent_bind = "30 0c 02 01 01 60 07 02 01 03 04 00 80 00";
const sent_search =
    \\30 33 02 01 02 63 2e 04 04 64 63 3d 78 0a 01 02 0a 01 00 02 01 00 02 01 00 01 01 00
    \\87 0b 6f 62 6a 65 63 74 43 6c 61 73 73 30 0a 04 02 63 6e 04 04 6d 61 69 6c
;
const sent_unbind = "30 05 02 01 03 42 00";

fn sessionOnce(gpa: std.mem.Allocator) !void {
    var rd = std.Io.Reader.fixed(hx(bind_ok ++ " " ++ other_id ++ " " ++ entry_a ++ " " ++ unsolicited ++ " " ++
        ref_h ++ " " ++ entry_b ++ " " ++ other_id ++ " " ++ done_ok));
    var out: [256]u8 = undefined;
    var wr = std.Io.Writer.fixed(&out);
    var c = ldap.Client.init(&rd, &wr);

    const b = try c.bindSimple(gpa, "", "");
    try testing.expectEqual(ldap.ResultCode.success, b.code);

    var res = try c.search(gpa, .{ .base = "dc=x", .scope = .whole_subtree, .attributes = &.{ "cn", "mail" } });
    defer res.deinit();
    try testing.expectEqual(ldap.ResultCode.success, res.done.code);
    try testing.expectEqual(@as(usize, 2), res.entries.len);
    try testing.expectEqualStrings("cn=a,dc=x", res.entries[0].dn);
    try testing.expectEqual(@as(usize, 2), res.entries[0].values("mail").?.len);
    try testing.expectEqualStrings("cn=b,dc=x", res.entries[1].dn);
    try testing.expectEqualStrings("b", res.entries[1].values("cn").?[0]);
    try testing.expectEqual(@as(usize, 1), res.references.len);
    try testing.expectEqualStrings("ldap://h/", res.references[0]);

    try c.unbind();
    try testing.expectEqualSlices(u8, hx(sent_bind ++ " " ++ sent_search ++ " " ++ sent_unbind), wr.buffered());
}

test "Client: bind, search (2 entries + reference + done), unbind" {
    try sessionOnce(testing.allocator);
}

test "Client: session survives every allocation failing in turn" {
    try testing.checkAllAllocationFailures(testing.allocator, sessionOnce, .{});
}

fn newClient(script: []const u8, rd: *std.Io.Reader, out: []u8, wr: *std.Io.Writer) ldap.Client {
    rd.* = std.Io.Reader.fixed(script);
    wr.* = std.Io.Writer.fixed(out);
    return ldap.Client.init(rd, wr);
}

test "Client: bind failure is a value and text is kept" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    var c = newClient(hx("30 0f 02 01 01 61 0a 0a 01 31 04 00 04 03 62 61 64"), &rd, &out, &wr);
    const r = try c.bindSimple(testing.allocator, "cn=a", "pw");
    try testing.expectEqual(ldap.ResultCode.invalid_credentials, r.code);
    try testing.expectEqualStrings("bad", r.diagnostic);
    try testing.expectEqualSlices(u8, hx("30 12 02 01 01 60 0d 02 01 03 04 04 63 6e 3d 61 80 02 70 77"), wr.buffered());
}

test "Client: bind result strings are truncated to the client buffers" {
    // diagnostic of 300 bytes: 04 82 01 2c; ENUMERATED 0 (3) + 04 00 (2) + 4 + 300 = 309 (82 01 35)
    // → BindResponse 61 82 01 35; message 3 + 4 + 309 = 316 (82 01 3c)
    const head = hx("30 82 01 3c 02 01 01 61 82 01 35 0a 01 00 04 00 04 82 01 2c");
    var script: [head.len + 300]u8 = undefined;
    @memcpy(script[0..head.len], head);
    @memset(script[head.len..], 'd');
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [64]u8 = undefined;
    var c = newClient(&script, &rd, &out, &wr);
    const r = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(@as(usize, 256), r.diagnostic.len);
}

test "Client: search reports a non-success done with the entries received" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // sizeLimitExceeded = 4
    var c = newClient(hx(entry_b ++ " 30 0c 02 01 01 65 07 0a 01 04 04 00 04 00"), &rd, &out, &wr);
    c.next_id = 1;
    var res = try c.search(testing.allocator, .{ .base = "", .scope = .base_object, .filter = "(cn=*)" });
    defer res.deinit();
    try testing.expectEqual(ldap.ResultCode.size_limit_exceeded, res.done.code);
    try testing.expectEqual(@as(usize, 0), res.entries.len); // entry_b carries id 2, not ours
}

test "Client: bad filter sends nothing" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    var c = newClient("", &rd, &out, &wr);
    try testing.expectError(error.InvalidFilter, c.search(testing.allocator, .{ .base = "", .scope = .base_object, .filter = "cn=a" }));
    try testing.expectEqual(@as(usize, 0), wr.buffered().len);
}

test "Client: Notice of Disconnection ends the call" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    var c = newClient(hx(disconnect), &rd, &out, &wr);
    try testing.expectError(error.ConnectionLost, c.bindSimple(testing.allocator, "", ""));
    c = newClient(hx(unsolicited ++ " " ++ disconnect), &rd, &out, &wr);
    try testing.expectError(error.ConnectionLost, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
}

test "Client: ids advance and wrap" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [64]u8 = undefined;
    var c = newClient("", &rd, &out, &wr);
    c.next_id = std.math.maxInt(i32);
    try c.unbind();
    try c.unbind();
    // 02 04 7f ff ff ff, then wrapped to 1
    try testing.expectEqualSlices(u8, hx("30 08 02 04 7f ff ff ff 42 00 30 05 02 01 01 42 00"), wr.buffered());
}

test "Client: stream failures are ConnectionLost" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // nothing to read
    var c = newClient("", &rd, &out, &wr);
    try testing.expectError(error.ConnectionLost, c.bindSimple(testing.allocator, "", ""));
    // cut off in the length, and in the content
    c = newClient(hx("30"), &rd, &out, &wr);
    try testing.expectError(error.ConnectionLost, c.bindSimple(testing.allocator, "", ""));
    c = newClient(hx("30 82 01"), &rd, &out, &wr);
    try testing.expectError(error.ConnectionLost, c.bindSimple(testing.allocator, "", ""));
    c = newClient(hx("30 0c 02 01 01 61 07 0a 01 00 04"), &rd, &out, &wr);
    try testing.expectError(error.ConnectionLost, c.bindSimple(testing.allocator, "", ""));
    // the connection drops mid-search, after one entry
    c = newClient(hx(bind_ok ++ " " ++ entry_b), &rd, &out, &wr);
    _ = try c.bindSimple(testing.allocator, "", "");
    try testing.expectError(error.ConnectionLost, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
    // the write side fails: a 1-byte writer cannot hold the request
    var tiny: [1]u8 = undefined;
    var wr2 = std.Io.Writer.fixed(&tiny);
    var rd2 = std.Io.Reader.fixed("");
    var c2 = ldap.Client.init(&rd2, &wr2);
    try testing.expectError(error.ConnectionLost, c2.bindSimple(testing.allocator, "", ""));
    try testing.expectError(error.ConnectionLost, c2.unbind());
}

test "Client: malformed or unexpected responses are ProtocolViolation" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // indefinite length
    var c = newClient(hx("30 80 02 01 01 61 07 0a 01 00 04 00 04 00 00 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    // wrong outer tag
    c = newClient(hx("31 0c 02 01 01 61 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    // length-of-length 9
    c = newClient(hx("30 89 00 00 00 00 00 00 00 00 01 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    // inner length past the message
    c = newClient(hx("30 0c 02 01 01 61 08 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    // empty message content
    c = newClient(hx("30 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    // a SearchResultDone answering a bind, a BindResponse answering a search
    c = newClient(hx("30 0c 02 01 01 65 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    c = newClient(hx("30 0c 02 01 01 61 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
    // a malformed entry
    c = newClient(hx("30 0a 02 01 01 64 05 04 00 30 01 04"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
    // a malformed Notice of Disconnection (id 0, ExtendedResponse without a result)
    c = newClient(hx("30 05 02 01 00 78 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
}

test "Client: responses above max_message_size are refused before reading them" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // claims 2 GiB; the script holds none of it
    var c = newClient(hx("30 84 80 00 00 00"), &rd, &out, &wr);
    try testing.expectError(error.MessageTooLarge, c.bindSimple(testing.allocator, "", ""));
    // a lowered cap: the 14-byte bind response has 12 content octets
    c = newClient(hx(bind_ok), &rd, &out, &wr);
    c.max_message_size = 11;
    try testing.expectError(error.MessageTooLarge, c.bindSimple(testing.allocator, "", ""));
    c = newClient(hx(bind_ok), &rd, &out, &wr);
    c.max_message_size = 12;
    _ = try c.bindSimple(testing.allocator, "", "");
}

test "review 2026-12-03: a name with an empty password is refused before sending" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    var c = newClient(hx(bind_ok), &rd, &out, &wr);
    try testing.expectError(error.EmptyPassword, c.bindSimple(testing.allocator, "cn=a", ""));
    try testing.expectEqual(@as(usize, 0), wr.buffered().len);
    // the anonymous bind (both empty) still goes
    const r = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(ldap.ResultCode.success, r.code);
}

test "review 2026-12-03: a search result past max_result_size ends the call" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // an entry, then a reference: each is checked when it arrives
    inline for (.{ entry_b ++ " " ++ done_ok, ref_h ++ " " ++ done_ok }) |script| {
        var c = newClient(hx(script), &rd, &out, &wr);
        c.next_id = 2;
        c.max_result_size = 0;
        try testing.expectError(error.ResultTooLarge, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
        // under the default bound the same answer is read whole
        c = newClient(hx(script), &rd, &out, &wr);
        c.next_id = 2;
        var res = try c.search(testing.allocator, .{ .base = "", .scope = .base_object });
        defer res.deinit();
        try testing.expectEqual(@as(usize, 1), res.entries.len + res.references.len);
    }
}

test "review 2026-12-03: the limits reach the protocol's INTEGER range" {
    var buf: [128]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    const max = std.math.maxInt(u31);
    try ldap.wire.writeSearchRequest(&w, 1, .{ .base = "", .scope = .base_object, .size_limit = max, .time_limit_s = max });
    // both go as 02 04 7f ff ff ff, the largest positive INTEGER of four octets
    try testing.expect(std.mem.indexOf(u8, w.buffered(), &.{ 0x02, 0x04, 0x7f, 0xff, 0xff, 0xff, 0x02, 0x04, 0x7f, 0xff, 0xff, 0xff }) != null);
}

// ---- mutation 2026-12-03: tests added for the survivors of the whole-module audit ----

test "mutation 2026-12-03: BER identifier octet: only all five low bits set is the multi-octet escape" {
    // 0x8f = [CONTEXT 15], 0x2f = constructed universal 15: low bits 01111, an ordinary identifier
    var r = ber.Reader.init(hx("8f 01 61 2f 00"));
    const e = try r.next();
    try testing.expectEqual(@as(u8, 0x8f), e.tag);
    try testing.expectEqualStrings("a", e.content);
    const e2 = try r.next();
    try testing.expectEqual(@as(u8, 0x2f), e2.tag);
    try testing.expectEqual(@as(usize, 0), e2.content.len);
    try testing.expect(r.atEnd());
    // 0x5f has all five low bits set: the escape, refused
    r = ber.Reader.init(hx("5f 01 61"));
    try testing.expectError(error.ProtocolViolation, r.next());
}

test "mutation 2026-12-03: BER length octets at the 0x7f / 0x80 and 4-octet boundaries" {
    // 0x80 is the indefinite form (X.690 8.1.3.6), never a short length of 128, even with 128 octets behind it
    const indef = hx("04 80") ++ rep('a', 128);
    var r = ber.Reader.init(indef);
    try testing.expectError(error.ProtocolViolation, r.next());
    // 0x7f is still the short form: 127 content octets
    const short = hx("04 7f") ++ rep('b', 127);
    r = ber.Reader.init(short);
    try testing.expectEqual(@as(usize, 127), (try r.next()).content.len);
    try testing.expect(r.atEnd());
    // first octet 0xc1: long form announcing 0x41 = 65 length octets, refused
    // (not "1 length octet" with the top bits dropped)
    r = ber.Reader.init(hx("04 c1 01 61"));
    try testing.expectError(error.ProtocolViolation, r.next());
    // four length octets are the most accepted
    r = ber.Reader.init(hx("04 84 00 00 00 01 61"));
    try testing.expectEqualStrings("a", try r.expect(ber.tag.octet_string));
    try testing.expect(r.atEnd());
    // a long-form length that ends exactly at the end of the buffer: zero content octets
    r = ber.Reader.init(hx("04 81 00"));
    const e = try r.next();
    try testing.expectEqual(@as(usize, 0), e.content.len);
    try testing.expect(r.atEnd());
}

test "mutation 2026-12-03: BER decodeInt takes 8 octets, decodeBool treats any non-zero octet as TRUE" {
    try testing.expectEqual(@as(i64, 0x0102030405060708), try ber.decodeInt(hx("01 02 03 04 05 06 07 08")));
    try testing.expectEqual(std.math.minInt(i64), try ber.decodeInt(hx("80 00 00 00 00 00 00 00")));
    try testing.expectEqual(@as(i64, -1), try ber.decodeInt(hx("ff ff ff ff ff ff ff ff")));
    try testing.expect(try ber.decodeBool(&.{0xff}));
    try testing.expect(try ber.decodeBool(&.{0x02}));
    try testing.expect(!(try ber.decodeBool(&.{0x00})));
}

test "mutation 2026-12-03: decode: result codes up to 2^32 - 1, none beyond" {
    // ENUMERATED 0x80000000 = 0a 05 00 80 00 00 00 (a leading 00 keeps it positive)
    const hi = try wire.decodeResult(hx("0a 05 00 80 00 00 00 04 00 04 00"));
    try testing.expectEqual(@as(u32, 0x80000000), @backingInt(hi.code));
    const top = try wire.decodeResult(hx("0a 05 00 ff ff ff ff 04 00 04 00"));
    try testing.expectEqual(@as(u32, 0xffffffff), @backingInt(top.code));
    try testing.expectError(error.ProtocolViolation, wire.decodeResult(hx("0a 05 01 00 00 00 00 04 00 04 00")));
}

test "mutation 2026-12-03: decode: the referral [3] is consumed, anything else is left" {
    // referral [3] SEQUENCE OF URI = a3 05 { 04 03 "abc" }
    var r = ber.Reader.init(hx("0a 01 0a 04 00 04 00 a3 05 04 03 61 62 63"));
    const res = try wire.decodeResultAt(&r);
    try testing.expectEqual(ldap.ResultCode.referral, res.code);
    try testing.expect(r.atEnd());
    // a primitive [3] (0x83) is not the referral; nor is a constructed [4] (0xa4)
    r = ber.Reader.init(hx("0a 01 00 04 00 04 00 83 01 61"));
    _ = try wire.decodeResultAt(&r);
    try testing.expectEqual(@as(?u8, 0x83), r.peekTag());
    r = ber.Reader.init(hx("0a 01 00 04 00 04 00 a4 00"));
    _ = try wire.decodeResultAt(&r);
    try testing.expectEqual(@as(?u8, 0xa4), r.peekTag());
}

test "mutation 2026-12-03: dupeResult copies both strings" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var dn = "dc=x".*;
    var diag = "bad".*;
    const out = try wire.dupeResult(arena.allocator(), .{ .code = .success, .matched_dn = &dn, .diagnostic = &diag });
    dn[0] = 'X';
    diag[0] = 'X';
    try testing.expectEqualStrings("dc=x", out.matched_dn);
    try testing.expectEqualStrings("bad", out.diagnostic);
}

test "mutation 2026-12-03: an ExtendedResponse without a responseName is not the notice" {
    try testing.expect(!try wire.isNoticeOfDisconnection(hx("0a 01 34 04 00 04 00")));
    // another context element (responseValue [11]) before the end: still not the notice
    try testing.expect(!try wire.isNoticeOfDisconnection(hx("0a 01 34 04 00 04 00 8b 01 61")));
}

fn nested(buf: []u8, comptime open: []const u8, k: usize) []const u8 {
    var len: usize = 0;
    for (0..k) |_| {
        @memcpy(buf[len..][0..open.len], open);
        len += open.len;
    }
    @memcpy(buf[len..][0..5], "(a=b)");
    len += 5;
    for (0..k) |_| {
        buf[len] = ')';
        len += 1;
    }
    return buf[0..len];
}

test "mutation 2026-12-03: filter nesting counts and/or levels, in the size pass as well" {
    const n = ldap.max_filter_depth;
    var text: [1024]u8 = undefined;
    var out: [1024]u8 = undefined;
    inline for (.{ "(&", "(|" }) |open| {
        // n - 1 wrappers around one simple filter = depth n: accepted by both entry points
        const ok = nested(&text, open, n - 1);
        var w = std.Io.Writer.fixed(&out);
        try ldap.writeFilter(&w, ok);
        // each wrapper adds a0/a1 + length; the 63 levels sizes 10, 12, ..., 128, 131, 134, 137
        try testing.expectEqual(@as(usize, 137), w.buffered().len);
        try testing.expectEqual(@as(usize, 137), try ldap.filterSize(ok));
        try testing.expectEqualSlices(u8, hx("81 86"), w.buffered()[1..3]);
        try testing.expectEqualSlices(u8, hx("a3 06 04 01 61 04 01 62"), w.buffered()[129..137]);
        // one more wrapper = depth n + 1: refused, nothing written
        try expectBadFilter(nested(&text, open, n));
    }
}

test "mutation 2026-12-03: filter: a composite must be closed by its own parenthesis" {
    try expectBadFilter("(&(a=b)x");
    try expectBadFilter("(|(a=b)x");
    try expectBadFilter("(!(a=b)x");
}

test "mutation 2026-12-03: filter: extensible match grammar edges" {
    // the filter ends right after a colon
    try expectBadFilter("(a:");
    try expectBadFilter("(a:dn:");
    // a token that runs to the end of the text
    try expectBadFilter("(a:b");
    // a token must be followed by a colon, not by the closing parenthesis
    try expectBadFilter("(a:b)=v)");
    // a second `dn` after the first one is the matching rule named "dn"
    // extensibleMatch [9] { matchingRule [1] "dn" (4), type [2] "a" (3), matchValue [3] "v" (3), dnAttributes [4] TRUE (3) } = 13 (0d)
    try expectFilter("(a:dn:dn:=v)", "a9 0d 81 02 64 6e 82 01 61 83 01 76 84 01 ff");
    // `dn` comes before the rule, never after it
    try expectBadFilter("(a:1.2:dn:=v)");
}

const FlushProbe = struct {
    w: std.Io.Writer,
    buf: [256]u8 = undefined,
    flushes: usize = 0,
    pending_at_flush: usize = 0,

    fn init(p: *FlushProbe) void {
        p.* = .{ .w = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &p.buf } };
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        _ = w;
        _ = data;
        _ = splat;
        return error.WriteFailed; // the 256-byte buffer holds every request below
    }

    fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const p: *FlushProbe = @fieldParentPtr("w", w);
        p.flushes += 1;
        p.pending_at_flush += w.end;
        w.end = 0;
    }
};

test "mutation 2026-12-03: every request is flushed after it is written" {
    var p: FlushProbe = undefined;
    var rd = std.Io.Reader.fixed(hx(bind_ok));
    p.init();
    var c = ldap.Client.init(&rd, &p.w);
    _ = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(@as(usize, 1), p.flushes);
    try testing.expectEqual(hx(sent_bind).len, p.pending_at_flush);

    rd = std.Io.Reader.fixed(hx(done_ok));
    p.init();
    c = ldap.Client.init(&rd, &p.w);
    c.next_id = 2;
    var res = try c.search(testing.allocator, .{ .base = "dc=x", .scope = .whole_subtree, .attributes = &.{ "cn", "mail" } });
    res.deinit();
    try testing.expectEqual(@as(usize, 1), p.flushes);
    try testing.expectEqual(hx(sent_search).len, p.pending_at_flush);

    rd = std.Io.Reader.fixed("");
    p.init();
    c = ldap.Client.init(&rd, &p.w);
    try c.unbind();
    try testing.expectEqual(@as(usize, 1), p.flushes);
    try testing.expectEqual(@as(usize, 7), p.pending_at_flush);
}

test "mutation 2026-12-03: bind skips answers with other ids, and id 0 is never an answer" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // an answer for id 9 (a SearchResultDone) in front of ours is skipped
    var c = newClient(hx(other_id ++ " " ++ bind_ok), &rd, &out, &wr);
    const r = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(ldap.ResultCode.success, r.code);
    // message id 0 is reserved for unsolicited notifications (RFC 4511 4.1.1.1): even when the
    // client's own id is 0, a BindResponse carrying 0 is not the answer
    c = newClient(hx("30 0c 02 01 00 61 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    c.next_id = 0;
    try testing.expectError(error.ConnectionLost, c.bindSimple(testing.allocator, "", ""));
}

test "mutation 2026-12-03: search: id 0 is unsolicited, a Notice of Disconnection ends the call" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // the notice is followed by a complete answer; it must not be reached
    var c = newClient(hx(disconnect ++ " " ++ done_ok), &rd, &out, &wr);
    c.next_id = 2;
    try testing.expectError(error.ConnectionLost, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
    // a SearchResultDone carrying id 0 is not the answer, even for a client whose id is 0
    c = newClient(hx("30 0c 02 01 00 65 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    c.next_id = 0;
    try testing.expectError(error.ConnectionLost, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
}

test "mutation 2026-12-03: only an ExtendedResponse can be the Notice of Disconnection" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // the bytes of `disconnect` with a SearchResultDone (0x65) in place of the ExtendedResponse (0x78)
    const not_ext =
        \\30 24 02 01 00 65 1f 0a 01 34 04 00 04 00 8a 16
        \\31 2e 33 2e 36 2e 31 2e 34 2e 31 2e 31 34 36 36 2e 32 30 30 33 36
    ;
    var c = newClient(hx(not_ext ++ " " ++ bind_ok), &rd, &out, &wr);
    const r = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(ldap.ResultCode.success, r.code);
    // and an id-0 message of another operation is skipped even when its body is garbage
    c = newClient(hx("30 0a 02 01 00 64 05 04 00 30 01 04 " ++ bind_ok), &rd, &out, &wr);
    _ = try c.bindSimple(testing.allocator, "", "");
}

test "mutation 2026-12-03: bind result: matchedDN is copied into the client, truncated to 256" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [64]u8 = undefined;
    // noSuchObject (0x20), matchedDN "dc=x" (04 04 ..), diagnostic "": BindResponse content 3 + 6 + 2 = 11 (0b); message 16 (10)
    var c = newClient(hx("30 10 02 01 01 61 0b 0a 01 20 04 04 64 63 3d 78 04 00"), &rd, &out, &wr);
    const r = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(ldap.ResultCode.no_such_object, r.code);
    try testing.expectEqualStrings("dc=x", r.matched_dn);
    try testing.expectEqual(@as(usize, 0), r.diagnostic.len);

    // matchedDN of 300 bytes: 04 82 01 2c; BindResponse content 3 + 4 + 300 + 2 = 309 (82 01 35); message 3 + 4 + 309 = 316 (82 01 3c)
    const head = hx("30 82 01 3c 02 01 01 61 82 01 35 0a 01 00 04 82 01 2c");
    var script: [head.len + 300 + 2]u8 = undefined;
    @memcpy(script[0..head.len], head);
    @memset(script[head.len..][0..300], 'd');
    script[head.len + 300] = 0x04;
    script[head.len + 301] = 0x00;
    c = newClient(&script, &rd, &out, &wr);
    const r2 = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqualSlices(u8, rep('d', 256), r2.matched_dn);
    try testing.expectEqual(@as(usize, 0), r2.diagnostic.len);
}

test "mutation 2026-12-03: search: a failing write is ConnectionLost" {
    var tiny: [1]u8 = undefined;
    var wr = std.Io.Writer.fixed(&tiny);
    var rd = std.Io.Reader.fixed("");
    var c = ldap.Client.init(&rd, &wr);
    try testing.expectError(error.ConnectionLost, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
}

test "mutation 2026-12-03: search: max_result_size is exceeded only by more than it" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // the done after the entry / reference allocates nothing (both strings empty), so the arena
    // holds the same bytes when the check runs as when the call returns
    inline for (.{ entry_b, ref_h }) |first| {
        const script = first ++ " " ++ done_ok;
        var c = newClient(hx(script), &rd, &out, &wr);
        c.next_id = 2;
        var res = try c.search(testing.allocator, .{ .base = "", .scope = .base_object });
        const cap = res.arena.queryCapacity();
        res.deinit();
        try testing.expect(cap > 1);
        // a bound equal to the size is fine
        c = newClient(hx(script), &rd, &out, &wr);
        c.next_id = 2;
        c.max_result_size = cap;
        var res2 = try c.search(testing.allocator, .{ .base = "", .scope = .base_object });
        res2.deinit();
        // one byte less is not
        c = newClient(hx(script), &rd, &out, &wr);
        c.next_id = 2;
        c.max_result_size = cap - 1;
        try testing.expectError(error.ResultTooLarge, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
    }
}

test "mutation 2026-12-03: search: the done's strings outlive the response buffer" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // SearchResultDone id 2: noSuchObject (0x20), matchedDN "dc=x", diagnostic "bad":
    // result content 3 + 6 + 5 = 14 (0e); 65 0e = 16; message 3 + 16 = 19 (13)
    var c = newClient(hx("30 13 02 01 02 65 0e 0a 01 20 04 04 64 63 3d 78 04 03 62 61 64"), &rd, &out, &wr);
    c.next_id = 2;
    var res = try c.search(testing.allocator, .{ .base = "", .scope = .base_object });
    defer res.deinit();
    try testing.expectEqual(ldap.ResultCode.no_such_object, res.done.code);
    try testing.expectEqualStrings("dc=x", res.done.matched_dn);
    try testing.expectEqualStrings("bad", res.done.diagnostic);
}

test "mutation 2026-12-03: message ids wrap only after maxInt(i32)" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [64]u8 = undefined;
    var c = newClient("", &rd, &out, &wr);
    c.next_id = std.math.maxInt(i32) - 1;
    try c.unbind();
    try c.unbind();
    try c.unbind();
    // 0x7ffffffe, 0x7fffffff, then 1
    try testing.expectEqualSlices(u8, hx("30 08 02 04 7f ff ff fe 42 00 30 08 02 04 7f ff ff ff 42 00 30 05 02 01 01 42 00"), wr.buffered());
}

test "mutation 2026-12-03: response length octets: 0x7f short, 0xc1 and 9 octets refused, 8 accepted" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    // a message of exactly 127 content octets in the short form: 3 + 2 + 3 + 2 + 2 + 115 = 127 (7f); BindResponse content 122 (7a)
    const short = hx("30 7f 02 01 01 61 7a 0a 01 00 04 00 04 73") ++ rep('d', 115);
    var c = newClient(short, &rd, &out, &wr);
    const r = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(@as(usize, 115), r.diagnostic.len);
    // first octet 0xc1: 65 length octets announced, refused (not "1 octet" with the top bit dropped)
    c = newClient(hx("30 c1 0c 02 01 01 61 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    // 9 length octets (value 12): refused although the value is small
    c = newClient(hx("30 89 00 00 00 00 00 00 00 00 0c 02 01 01 61 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    try testing.expectError(error.ProtocolViolation, c.bindSimple(testing.allocator, "", ""));
    // 8 length octets (value 12): accepted
    c = newClient(hx("30 88 00 00 00 00 00 00 00 0c 02 01 01 61 07 0a 01 00 04 00 04 00"), &rd, &out, &wr);
    const ok = try c.bindSimple(testing.allocator, "", "");
    try testing.expectEqual(ldap.ResultCode.success, ok.code);
}

// ---- parity: filter-value escaping, referral URLs, derefAliases ---------------

fn expectEscaped(value: []const u8, expected: []const u8) !void {
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ldap.escapeFilterValue(&w, value);
    try testing.expectEqualStrings(expected, w.buffered());
    try testing.expectEqual(expected.len, ldap.escapedFilterValueSize(value));
    const a = try ldap.allocEscapedFilterValue(testing.allocator, value);
    defer testing.allocator.free(a);
    try testing.expectEqualStrings(expected, a);
}

test "escapeFilterValue: exactly NUL ( ) * and backslash, as two lowercase hex digits" {
    try expectEscaped("", "");
    try expectEscaped("plain value 09 AZ", "plain value 09 AZ");
    try expectEscaped("a*b", "a\\2ab");
    try expectEscaped("(x)", "\\28x\\29");
    try expectEscaped("C:\\dir", "C:\\5cdir");
    try expectEscaped("a\x00b", "a\\00b");
    // the five at the ends and back to back
    try expectEscaped("*()\\\x00", "\\2a\\28\\29\\5c\\00");
    try expectEscaped("\\*", "\\5c\\2a");
    // the neighbours of each stay as they are: '\'' ')'+1='*'... ( ' ' '!' '+' ',' '[' ']' DEL
    try expectEscaped("\x01\x1f \x27+,[]\x7f=<>~&|!:/", "\x01\x1f \x27+,[]\x7f=<>~&|!:/");
    // UTF-8 and any other byte >= 0x80 stay raw
    try expectEscaped("Lu\xc4\x8di\xc4\x87\xff\x80", "Lu\xc4\x8di\xc4\x87\xff\x80");
}

test "escapeFilterValue: an escaped hostile value is one equality value and nothing else" {
    const hostile = "x)(uid=*))(|(uid=*";
    var vbuf: [128]u8 = undefined;
    var vw = std.Io.Writer.fixed(&vbuf);
    try ldap.escapeFilterValue(&vw, hostile);
    var fbuf: [160]u8 = undefined;
    const text = try std.fmt.bufPrint(&fbuf, "(uid={s})", .{vw.buffered()});
    var buf: [256]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ldap.writeFilter(&w, text);
    // a3 LL 04 03 "uid" 04 NN <the hostile bytes themselves>
    const f = w.buffered();
    try testing.expectEqual(@as(u8, 0xa3), f[0]);
    try testing.expectEqualSlices(u8, hx("04 03 75 69 64 04 12"), f[2..9]);
    try testing.expectEqualStrings(hostile, f[9..]);
    // unescaped, the same text is not that filter at all
    var raw: [160]u8 = undefined;
    const bad = try std.fmt.bufPrint(&raw, "(uid={s})", .{hostile});
    var w2 = std.Io.Writer.fixed(&buf);
    try testing.expectError(error.InvalidFilter, ldap.writeFilter(&w2, bad));
}

test "escapeFilterValue: every byte value round-trips through writeFilter" {
    var value: [256]u8 = undefined;
    for (&value, 0..) |*b, i| b.* = @intCast(i);
    const esc = try ldap.allocEscapedFilterValue(testing.allocator, &value);
    defer testing.allocator.free(esc);
    try testing.expectEqual(@as(usize, 256 + 5 * 2), esc.len);
    const text = try std.fmt.allocPrint(testing.allocator, "(cn={s})", .{esc});
    defer testing.allocator.free(text);
    var buf: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try ldap.writeFilter(&w, text);
    const f = w.buffered();
    // a3 82 01 08 | 04 02 "cn" | 04 82 01 00 <the 256 bytes>
    try testing.expectEqualSlices(u8, hx("a3 82 01 08 04 02 63 6e 04 82 01 00"), f[0..12]);
    try testing.expectEqualSlices(u8, &value, f[12..]);
}

test "escapeFilterValue: a failing writer is reported, nothing partial is claimed" {
    var buf: [3]u8 = undefined;
    var w = std.Io.Writer.fixed(&buf);
    try testing.expectError(error.WriteFailed, ldap.escapeFilterValue(&w, "a*b"));
}

test "SearchRequest: derefAliases is sent as the enumeration says" {
    // octet 14 of this message is the derefAliases value: 30 1f 02 01 05 63 1a 04 00 0a 01 00 0a 01 <d>
    const cases = [_]struct { d: ldap.DerefAliases, byte: u8 }{
        .{ .d = .never, .byte = 0 },
        .{ .d = .in_searching, .byte = 1 },
        .{ .d = .finding_base_obj, .byte = 2 },
        .{ .d = .always, .byte = 3 },
    };
    for (cases) |c| {
        var buf: [128]u8 = undefined;
        var w = std.Io.Writer.fixed(&buf);
        try wire.writeSearchRequest(&w, 5, .{ .base = "", .scope = .base_object, .filter = "(a=b)", .deref_aliases = c.d });
        try testing.expectEqualSlices(u8, hx("0a 01 00 0a 01"), w.buffered()[9..14]);
        try testing.expectEqual(c.byte, w.buffered()[14]);
        // the rest is the default request, unchanged
        try testing.expectEqualSlices(u8, hx("02 01 00 02 01 00 01 01 00 a3 06 04 01 61 04 01 62 30 00"), w.buffered()[15..]);
    }
    // the default is neverDerefAliases, as libldap, go-ldap and ldap3 default
    try testing.expectEqual(ldap.DerefAliases.never, (ldap.SearchRequest{ .base = "", .scope = .base_object }).deref_aliases);
}

// referral [3] { "abc", "de" }; code referral (10); matchedDN ""; diagnostic ""
const done_referral = "30 17 02 01 01 65 12 0a 01 0a 04 00 04 00 a3 09 04 03 61 62 63 04 02 64 65";

test "decodeResultAlloc: the referral URLs of a result, copied; none when absent or empty" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var body = hx("0a 01 0a 04 00 04 00 a3 09 04 03 61 62 63 04 02 64 65").*;
    const r = try wire.decodeResultAlloc(a, &body);
    @memset(&body, 'X'); // the result owns its copy
    try testing.expectEqual(ldap.ResultCode.referral, r.code);
    try testing.expectEqual(@as(usize, 2), r.referrals.len);
    try testing.expectEqualStrings("abc", r.referrals[0]);
    try testing.expectEqualStrings("de", r.referrals[1]);
    // absent
    const none = try wire.decodeResultAlloc(a, hx("0a 01 00 04 00 04 00"));
    try testing.expectEqual(@as(usize, 0), none.referrals.len);
    // an empty referral SEQUENCE: no URLs
    const empty = try wire.decodeResultAlloc(a, hx("0a 01 0a 04 00 04 00 a3 00"));
    try testing.expectEqual(@as(usize, 0), empty.referrals.len);
    // the matchedDN and the text survive next to it
    const both = try wire.decodeResultAlloc(a, hx("0a 01 0a 04 02 64 63 04 01 74 a3 05 04 03 78 79 7a"));
    try testing.expectEqualStrings("dc", both.matched_dn);
    try testing.expectEqualStrings("t", both.diagnostic);
    try testing.expectEqualStrings("xyz", both.referrals[0]);
    // something else than URIs in the referral
    try testing.expectError(error.ProtocolViolation, wire.decodeResultAlloc(a, hx("0a 01 0a 04 00 04 00 a3 03 02 01 05")));
    // a URI cut short inside the referral
    try testing.expectError(error.ProtocolViolation, wire.decodeResultAlloc(a, hx("0a 01 0a 04 00 04 00 a3 04 04 05 61 62")));
    // the plain decoder still just skips it (bind results carry no URLs)
    try testing.expectEqual(@as(usize, 0), (try wire.decodeResult(hx("0a 01 0a 04 00 04 00 a3 09 04 03 61 62 63 04 02 64 65"))).referrals.len);
}

fn referralSearch(gpa: std.mem.Allocator) !void {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    var c = newClient(hx(ref_h_id1 ++ " " ++ done_referral), &rd, &out, &wr);
    var res = try c.search(gpa, .{ .base = "dc=x", .scope = .whole_subtree, .filter = "(cn=a)" });
    defer res.deinit();
    try testing.expectEqual(ldap.ResultCode.referral, res.done.code);
    try testing.expectEqual(@as(usize, 2), res.done.referrals.len);
    try testing.expectEqualStrings("abc", res.done.referrals[0]);
    try testing.expectEqualStrings("de", res.done.referrals[1]);
    // the continuation reference is a separate list
    try testing.expectEqual(@as(usize, 1), res.references.len);
    try testing.expectEqualStrings("ldap://h/", res.references[0]);
    try testing.expectEqual(@as(usize, 0), res.entries.len);
}
const ref_h_id1 = "30 10 02 01 01 73 0b 04 09 6c 64 61 70 3a 2f 2f 68 2f";

test "Client: a search ending in a referral keeps its URLs apart from the continuation references" {
    try referralSearch(testing.allocator);
}

test "Client: a referral search survives every allocation failing in turn" {
    try testing.checkAllAllocationFailures(testing.allocator, referralSearch, .{});
}

test "Client: referral URLs count against max_result_size" {
    var rd: std.Io.Reader = undefined;
    var wr: std.Io.Writer = undefined;
    var out: [128]u8 = undefined;
    var c = newClient(hx(done_referral), &rd, &out, &wr);
    c.max_result_size = 1;
    try testing.expectError(error.ResultTooLarge, c.search(testing.allocator, .{ .base = "", .scope = .base_object }));
}
