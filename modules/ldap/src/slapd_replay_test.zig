// SPDX-License-Identifier: MIT

//! The module's external anchor, replayed with no server. Both files are
//! written by `zig build interop-ldap -- --capture` (`tools/interop.zig`):
//!
//!   - `testdata/slapd_session.bin`: every byte OpenLDAP 2.6.10's `slapd`
//!     sent during the scripted session of `scriptedSession` -- three binds,
//!     thirteen searches, an unbind -- over the directory `seedLdif` builds. The
//!     client below makes the same calls in the same order and must read the
//!     same results out of those bytes.
//!   - `testdata/libldap_requests.txt`: for each fixed case of `fixedCases`,
//!     the SearchRequest libldap 2.6.10 (`ldapsearch`) sent, or `refused`.
//!     This module's encoding of the same request must be the same BER value
//!     (lengths compared in minimal form), and it must refuse what libldap
//!     refuses -- except the filters listed in `divergent`, SPEC.md
//!     § Anchoring.

const std = @import("std");
const ldap = @import("root.zig");

const testing = std.testing;

const session = @embedFile("testdata/slapd_session.bin");
const requests = @embedFile("testdata/libldap_requests.txt");

const people = "ou=people,dc=example,dc=org";

test "slapd 2.6.10 session replay: binds, searches, references, limits, errors" {
    const gpa = testing.allocator;
    var r: std.Io.Reader = .fixed(session);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer.Discarding = .init(&sink_buf);
    var c = ldap.Client.init(&r, &sink.writer);

    try testing.expectEqual(ldap.ResultCode.invalid_credentials, (try c.bindSimple(gpa, "uid=alice," ++ people, "wonderlant")).code);
    try testing.expectEqual(ldap.ResultCode.success, (try c.bindSimple(gpa, "", "")).code);
    try testing.expectEqual(ldap.ResultCode.success, (try c.bindSimple(gpa, "uid=alice," ++ people, "wonderland")).code);

    {
        // Every user attribute of alice, UTF-8 and binary values included;
        // userPassword is not readable to her (`by * none`).
        var s = try c.search(gpa, .{ .base = people, .scope = .single_level, .filter = "(uid=alice)", .attributes = &.{ "*", "jpegPhoto" } });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.success, s.done.code);
        try testing.expectEqual(@as(usize, 1), s.entries.len);
        const e = s.entries[0];
        try testing.expectEqualStrings("uid=alice," ++ people, e.dn);
        const mail = e.values("mail").?;
        try testing.expectEqual(@as(usize, 2), mail.len);
        try testing.expectEqualStrings("alice@example.org", mail[0]);
        try testing.expectEqualStrings("a.novak@example.org", mail[1]);
        try testing.expectEqualStrings("Alice Novak", e.values("cn;lang-en").?[0]);
        try testing.expectEqualStrings("\xc5\xbelu\xc5\xa5ou\xc4\x8dk\xc3\xbd k\xc5\xaf\xc5\x88", e.values("description").?[0]);
        try testing.expectEqualSlices(u8, "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x00(\x00)*\\\n", e.values("jpegPhoto").?[0]);
        try testing.expect(e.values("userPassword") == null);
    }
    {
        // The whole tree: the referral object comes back as a continuation
        // reference with slapd's `??sub` suffix, not as an entry.
        var s = try c.search(gpa, .{ .base = "dc=example,dc=org", .scope = .whole_subtree, .filter = "(|(objectClass=organizationalUnit)(objectClass=referral)(uid=user0*))" });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.success, s.done.code);
        try testing.expectEqual(@as(usize, 11), s.entries.len); // ou=people, ou=aliases + user01..user09
        try testing.expectEqualStrings(people, s.entries[0].dn);
        try testing.expectEqual(@as(usize, 2), s.references.len); // the object's two `ref` values, in one message
        try testing.expectEqualStrings("ldap://remote.example/ou=remote,dc=example,dc=org??sub", s.references[0]);
        try testing.expectEqualStrings("ldaps://other.example/ou=remote,dc=example,dc=org??one", s.references[1]);
    }
    {
        // The client's size limit.
        var s = try c.search(gpa, .{ .base = people, .scope = .single_level, .filter = "(uid=user*)", .attributes = &.{"uid"}, .size_limit = 3 });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.size_limit_exceeded, s.done.code);
        try testing.expectEqual(@as(usize, 3), s.entries.len);
        for (s.entries) |e| try testing.expectEqual(@as(usize, 1), e.attributes.len);
    }
    {
        // typesOnly: types with no values.
        var s = try c.search(gpa, .{ .base = people, .scope = .single_level, .filter = "(uid=bob)", .types_only = true });
        defer s.deinit();
        try testing.expectEqual(@as(usize, 1), s.entries.len);
        const e = s.entries[0];
        try testing.expectEqual(@as(usize, 5), e.attributes.len); // objectClass uid cn sn telephoneNumber
        for (e.attributes) |at| try testing.expectEqual(@as(usize, 0), at.values.len);
        try testing.expect(e.values("telephoneNumber") != null);
    }
    {
        var s = try c.search(gpa, .{ .base = "ou=nowhere," ++ people, .scope = .base_object });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.no_such_object, s.done.code);
        try testing.expectEqualStrings(people, s.done.matched_dn);
        try testing.expectEqual(@as(usize, 0), s.entries.len);
    }
    {
        // A base below the referral object: the result code is `referral`
        // and its two URLs (the object's `ref` values with the unmatched
        // part of the base appended) are in `done.referrals`.
        var s = try c.search(gpa, .{ .base = "ou=deeper,ou=remote,dc=example,dc=org", .scope = .base_object });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.referral, s.done.code);
        try testing.expectEqualStrings("ou=remote,dc=example,dc=org", s.done.matched_dn);
        try testing.expectEqual(@as(usize, 2), s.done.referrals.len);
        try testing.expectEqualStrings("ldap://remote.example/ou=deeper,ou=remote,dc=example,dc=org??base", s.done.referrals[0]);
        try testing.expectEqualStrings("ldaps://other.example/ou=deeper,ou=remote,dc=example,dc=org??one", s.done.referrals[1]);
    }
    {
        // Escapes and an extensible match select carol; `1.1` asks for no
        // attributes.
        var s = try c.search(gpa, .{ .base = "dc=example,dc=org", .scope = .whole_subtree, .filter = "(&(description=\\28a\\2ab\\29\\5c)(cn:caseExactMatch:=Carol \\2a))", .attributes = &.{"1.1"} });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.success, s.done.code);
        try testing.expectEqual(@as(usize, 1), s.entries.len);
        try testing.expectEqualStrings("uid=carol," ++ people, s.entries[0].dn);
        try testing.expectEqual(@as(usize, 0), s.entries[0].attributes.len);
    }
    {
        // 51 people, the server's own limit is 40.
        var s = try c.search(gpa, .{ .base = people, .scope = .single_level, .filter = "(objectClass=inetOrgPerson)", .attributes = &.{"uid"} });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.size_limit_exceeded, s.done.code);
        try testing.expectEqual(@as(usize, 40), s.entries.len);
    }
    // derefAliases over `ou=aliases`: cn=a-alice -> uid=alice, cn=a-people ->
    // ou=people, cn=a-broken -> an entry that does not exist.
    const aliases = "ou=aliases,dc=example,dc=org";
    {
        // never: the alias entries themselves, with their aliasedObjectName.
        var s = try c.search(gpa, .{ .base = aliases, .scope = .single_level, .attributes = &.{ "cn", "aliasedObjectName" } });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.success, s.done.code);
        try testing.expectEqual(@as(usize, 3), s.entries.len);
        try testing.expectEqualStrings("cn=a-alice," ++ aliases, s.entries[0].dn);
        try testing.expectEqualStrings("uid=alice," ++ people, s.entries[0].values("aliasedObjectName").?[0]);
        try testing.expectEqualStrings("ou=people,dc=example,dc=org", s.entries[2].values("aliasedObjectName").?[0]);
    }
    {
        // always: the targets come back instead (a dangling alias gives nothing).
        var s = try c.search(gpa, .{ .base = aliases, .scope = .single_level, .attributes = &.{ "cn", "uid", "ou" }, .deref_aliases = .always });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.success, s.done.code);
        try testing.expectEqual(@as(usize, 2), s.entries.len);
        try testing.expectEqualStrings(people, s.entries[0].dn);
        try testing.expectEqualStrings("uid=alice," ++ people, s.entries[1].dn);
        try testing.expectEqualStrings("Alice Novak", s.entries[1].values("cn").?[0]);
    }
    {
        // finding the base: an alias as the base object is followed.
        var s = try c.search(gpa, .{ .base = "cn=a-people," ++ aliases, .scope = .base_object, .attributes = &.{"1.1"}, .deref_aliases = .finding_base_obj });
        defer s.deinit();
        try testing.expectEqual(@as(usize, 1), s.entries.len);
        try testing.expectEqualStrings(people, s.entries[0].dn);
    }
    {
        // searching only: the base alias is not followed, so nothing is below it.
        var s = try c.search(gpa, .{ .base = "cn=a-people," ++ aliases, .scope = .single_level, .filter = "(uid=alice)", .attributes = &.{"1.1"}, .deref_aliases = .in_searching });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.success, s.done.code);
        try testing.expectEqual(@as(usize, 0), s.entries.len);
    }
    {
        // a dangling alias as the base, followed: aliasProblem, with the alias as matchedDN.
        var s = try c.search(gpa, .{ .base = "cn=a-broken," ++ aliases, .scope = .base_object, .deref_aliases = .always });
        defer s.deinit();
        try testing.expectEqual(ldap.ResultCode.alias_problem, s.done.code);
        try testing.expectEqualStrings("cn=a-broken," ++ aliases, s.done.matched_dn);
        try testing.expectEqual(@as(usize, 0), s.entries.len);
    }
    try c.unbind();
    // Nothing of the transcript is left over: the session is the same one.
    try testing.expectEqual(@as(usize, 0), r.bufferedLen());
}

/// Fixed cases where libldap and this module knowingly differ on acceptance
/// (SPEC.md § Anchoring), with this module's verdict.
const divergent = [_]struct { []const u8, bool }{
    .{ "(&)", false }, // RFC 4526 absolute true: libldap encodes it
    .{ "(|)", false },
    .{ "( uid=alice)", false }, // whitespace libldap skips
    .{ "(&(uid=alice) (cn=x))", false },
    .{ "uid=alice", false }, // libldap adds the parentheses
    .{ "(cn=a**b)", true }, // libldap refuses an empty `any` piece
};

fn hex(a: std.mem.Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

/// Minimal-length re-encoding of BER (definite lengths), recursing into
/// constructed values. Independent of the module's `ber.zig`.
fn normalize(a: std.mem.Allocator, out: *std.ArrayList(u8), b: []const u8) !void {
    var i: usize = 0;
    while (i < b.len) {
        if (i + 2 > b.len) return error.Malformed;
        const tag = b[i];
        var len: usize = b[i + 1];
        i += 2;
        if (len & 0x80 != 0) {
            const k = len & 0x7f;
            if (k == 0 or k > 4 or i + k > b.len) return error.Malformed;
            len = 0;
            for (b[i..][0..k]) |x| len = (len << 8) | x;
            i += k;
        }
        if (len > b.len - i) return error.Malformed;
        const content = b[i..][0..len];
        i += len;
        var inner: std.ArrayList(u8) = .empty;
        if (tag & 0x20 != 0) try normalize(a, &inner, content) else try inner.appendSlice(a, content);
        try out.append(a, tag);
        const n = inner.items.len;
        if (n < 0x80) {
            try out.append(a, @intCast(n));
        } else if (n < 0x100) {
            try out.appendSlice(a, &.{ 0x81, @intCast(n) });
        } else {
            try out.appendSlice(a, &.{ 0x82, @intCast(n >> 8), @intCast(n & 0xff) });
        }
        try out.appendSlice(a, inner.items);
    }
}

test "libldap 2.6.10 SearchRequests: the same BER, the same refusals" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var lines = std.mem.tokenizeScalar(u8, requests, '\n');
    var n: usize = 0;
    var compared: usize = 0;
    var derefs: usize = 0;
    while (lines.next()) |line| : (n += 1) {
        var f = std.mem.splitScalar(u8, line, '\t');
        const filter = try hex(a, f.next().?);
        const scope = std.meta.stringToEnum(ldap.Scope, f.next().?).?;
        const base = try hex(a, f.next().?);
        const size_limit = try std.fmt.parseInt(u31, f.next().?, 10);
        const types_only = (try std.fmt.parseInt(u1, f.next().?, 10)) == 1;
        const deref: ldap.DerefAliases = @fromBackingInt(try std.fmt.parseInt(u2, f.next().?, 10));
        var attrs: std.ArrayList([]const u8) = .empty;
        const attr_field = f.next().?;
        if (attr_field.len != 0) {
            var it = std.mem.splitScalar(u8, attr_field, ',');
            while (it.next()) |x| try attrs.append(a, try hex(a, x));
        }
        const theirs_field = f.next().?;

        const ours_ok = if (ldap.filterSize(filter)) |_| true else |_| false;
        const theirs_ok = !std.mem.eql(u8, theirs_field, "refused");
        if (ours_ok != theirs_ok) {
            for (divergent) |d| {
                if (std.mem.eql(u8, d[0], filter)) {
                    try testing.expectEqual(d[1], ours_ok);
                    break;
                }
            } else {
                std.debug.print("case {d} {f}: libldap {s}, ours {s}\n", .{ n, std.zig.fmtString(filter), if (theirs_ok) "accepts" else "refuses", if (ours_ok) "accepts" else "refuses" });
                return error.TestUnexpectedResult;
            }
            continue;
        }
        if (!theirs_ok) continue;
        const theirs = try hex(a, theirs_field);
        // The message id libldap used (ldapsearch: 2, after its bind).
        try testing.expect(theirs.len > 4 and theirs[0] == 0x30);
        var ow: std.Io.Writer.Allocating = .init(a);
        try ldap.wire.writeSearchRequest(&ow.writer, 2, .{ .base = base, .scope = scope, .filter = filter, .attributes = attrs.items, .size_limit = size_limit, .types_only = types_only, .deref_aliases = deref });
        if (deref != .never) derefs += 1;
        var nt: std.ArrayList(u8) = .empty;
        var no: std.ArrayList(u8) = .empty;
        try normalize(a, &nt, theirs);
        try normalize(a, &no, ow.written());
        try testing.expectEqualSlices(u8, nt.items, no.items);
        compared += 1;
    }
    try testing.expectEqual(@as(usize, 69), n);
    try testing.expect(compared >= 40);
    // the cases with a derefAliases other than never (libldap's `-a`)
    try testing.expectEqual(@as(usize, 9), derefs);
}
