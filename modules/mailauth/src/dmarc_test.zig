// SPDX-License-Identifier: MIT

//! DMARC against the examples of RFC 9989 (§4.10, appendix B) and a zone per rule.

const std = @import("std");
const testing = std.testing;
const dkim = @import("dkim");
const mailauth = @import("root.zig");
const dmarc = mailauth.dmarc;

/// TXT records by name; every other name does not exist, except the parents of those listed and
/// the names in `present`. A record "!" is a server failure.
const Zone = struct {
    txt: []const [2][]const u8,
    present: []const []const u8 = &.{},
    questions: usize = 0,
    asked: [128][]const u8 = undefined,

    fn lookup(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const z: *Zone = @ptrCast(@alignCast(context.?));
        z.asked[z.questions] = testing.allocator.dupe(u8, name) catch return .temporary_failure;
        z.questions += 1;
        var answer: mailauth.Answer = .no_such_name;
        for (z.present) |p| if (std.ascii.eqlIgnoreCase(p, name)) {
            answer = .no_data;
        };
        for (z.txt) |r| if (std.ascii.eqlIgnoreCase(r[0], name)) {
            if (std.mem.eql(u8, r[1], "!")) return .temporary_failure;
            answer = .records;
            if (kind == .txt) out.txt(&.{r[1]}) else answer = .no_data;
        };
        return answer;
    }

    fn deinit(z: *Zone) void {
        for (z.asked[0..z.questions]) |n| testing.allocator.free(n);
    }

    fn check(z: *Zone, input: dmarc.Input) !dmarc.Result {
        return dmarc.check(testing.allocator, .{ .context = z, .lookupFn = lookup }, input, .{});
    }
};

fn signed(domain: []const u8) dkim.Result {
    return .{ .status = .pass, .reason = .none, .header_index = 0, .domain = domain };
}

fn spfPass(domain: []const u8) mailauth.spf.Result {
    return .{ .status = .pass, .reason = .matched, .identity = .mail_from, .domain = domain, .arena = .init(testing.allocator) };
}

const Expect = struct {
    txt: []const [2][]const u8,
    present: []const []const u8 = &.{},
    author: []const u8,
    signer: []const u8 = "other.test",
    status: dmarc.Status,
    reason: dmarc.Reason,
    at: []const u8 = "",
    policy: dmarc.Policy = .none,
    disposition: dmarc.Policy = .none,
};

fn expect(x: Expect) !void {
    var z: Zone = .{ .txt = x.txt, .present = x.present };
    defer z.deinit();
    var r = try z.check(.{ .author_domain = x.author, .dkim = &.{signed(x.signer)} });
    defer r.deinit();
    errdefer std.debug.print("{s} signed by {s}: {t} {t} at {s}, {t} {t}\n", .{ x.author, x.signer, r.status, r.reason, r.policy_domain, r.policy, r.disposition });
    try testing.expectEqual(x.status, r.status);
    try testing.expectEqual(x.reason, r.reason);
    try testing.expectEqualStrings(x.at, r.policy_domain);
    try testing.expectEqual(x.policy, r.policy);
    try testing.expectEqual(x.disposition, r.disposition);
    try testing.expectEqual(x.status == .pass, r.dkim_aligned != null);
}

test "RFC 9989 appendix B: the examples" {
    const plain = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1; p=none; rua=mailto:dmarc-feedback@example.com" }};
    const strict = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1; p=none; adkim=s; aspf=s" }};
    const b41 = [_][2][]const u8{ .{ "_dmarc.example.com", "v=DMARC1; p=reject" }, .{ "_dmarc.signing.example.com", "v=DMARC1; p=none" } };
    const b43 = [_][2][]const u8{ .{ "_dmarc.bank.example", "v=DMARC1; p=reject; psd=y" }, .{ "_dmarc.giant.bank.example", "v=DMARC1; p=reject" } };
    for ([_]struct { txt: []const [2][]const u8, from: []const u8, spf: []const u8 = "", dkim: []const u8 = "", spf_ok: bool = false, dkim_ok: bool = false, at: []const u8 = "example.com" }{
        // B.1.1
        .{ .txt = &strict, .from = "sender@example.com", .spf = "example.com", .spf_ok = true },
        .{ .txt = &plain, .from = "sender@example.com", .spf = "child.example.com", .spf_ok = true },
        .{ .txt = &strict, .from = "sender@example.com", .spf = "child.example.com" },
        .{ .txt = &plain, .from = "sender@child.example.com", .spf = "example.net" },
        // B.1.2
        .{ .txt = &strict, .from = "sender@example.com", .dkim = "example.com", .dkim_ok = true },
        .{ .txt = &plain, .from = "sender@child.example.com", .dkim = "example.com", .dkim_ok = true },
        .{ .txt = &strict, .from = "sender@child.example.com", .dkim = "example.com" },
        .{ .txt = &plain, .from = "sender@child.example.com", .dkim = "example.net" },
        // B.4.1 to B.4.3
        .{ .txt = &b41, .from = "a@example.com", .spf = "example.com", .dkim = "signing.example.com", .spf_ok = true, .dkim_ok = true },
        .{ .txt = &b41, .from = "a@a.b.c.d.e.f.g.h.i.j.k.example.com", .spf = "example.com", .dkim = "signing.example.com", .spf_ok = true, .dkim_ok = true },
        .{ .txt = &b43, .from = "a@giant.bank.example", .spf = "mail.giant.bank.example", .dkim = "mail.mega.bank.example", .spf_ok = true, .at = "giant.bank.example" },
    }, 0..) |x, i| {
        errdefer std.debug.print("example {d}\n", .{i});
        var z: Zone = .{ .txt = x.txt };
        defer z.deinit();
        var by_spf = spfPass(x.spf);
        defer by_spf.deinit();
        var r = try z.check(.{ .from = x.from, .spf = &by_spf, .dkim = &.{signed(x.dkim)} });
        defer r.deinit();
        try testing.expectEqual(x.spf_ok, r.spf_aligned);
        try testing.expectEqual(x.dkim_ok, r.dkim_aligned != null);
        try testing.expectEqual(if (x.spf_ok or x.dkim_ok) dmarc.Status.pass else .fail, r.status);
        try testing.expectEqualStrings(x.at, r.policy_domain);
    }
}

test "RFC 9989 4.10: the eight questions of a long name" {
    var z: Zone = .{ .txt = &.{} };
    defer z.deinit();
    var r = try z.check(.{ .author_domain = "a.b.c.d.e.f.g.h.i.j.mail.example.com" });
    defer r.deinit();
    try testing.expectEqual(dmarc.Status.none, r.status);
    const want = [_][]const u8{
        "_dmarc.a.b.c.d.e.f.g.h.i.j.mail.example.com", "_dmarc.g.h.i.j.mail.example.com", "_dmarc.h.i.j.mail.example.com",
        "_dmarc.i.j.mail.example.com",                 "_dmarc.j.mail.example.com",       "_dmarc.mail.example.com",
        "_dmarc.example.com",                          "_dmarc.com",
    };
    try testing.expectEqual(want.len, z.questions);
    for (want, z.asked[0..want.len]) |w, a| try testing.expectEqualStrings(w, a);
}

test "RFC 9989 4.10.2: the organizational domain" {
    // Records at mail.example.com and example.com: example.com.
    const two = [_][2][]const u8{ .{ "_dmarc.mail.example.com", "v=DMARC1; p=quarantine" }, .{ "_dmarc.example.com", "v=DMARC1; p=reject" } };
    try expect(.{ .txt = &two, .author = "a.mail.example.com", .signer = "example.com", .status = .pass, .reason = .aligned, .at = "example.com", .policy = .reject });
    // psd=n at mail.example.com makes that the organizational domain.
    const no = [_][2][]const u8{ .{ "_dmarc.mail.example.com", "v=DMARC1; p=quarantine; psd=n" }, .{ "_dmarc.example.com", "v=DMARC1; p=reject" } };
    try expect(.{ .txt = &no, .author = "a.mail.example.com", .signer = "example.com", .status = .fail, .reason = .not_aligned, .at = "mail.example.com", .policy = .quarantine, .disposition = .quarantine });
    try expect(.{ .txt = &no, .author = "a.mail.example.com", .signer = "b.mail.example.com", .status = .pass, .reason = .aligned, .at = "mail.example.com", .policy = .quarantine });
    // the signer's side has an organizational domain of its own below the author's
    try expect(.{ .txt = &no, .author = "example.com", .signer = "b.mail.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .reject, .disposition = .reject });
    // only a public suffix has a record
    const psd = [_][2][]const u8{.{ "_dmarc.com", "v=DMARC1; p=none; sp=reject; psd=y" }};
    try expect(.{ .txt = &psd, .author = "a.mail.example.com", .signer = "example.com", .status = .pass, .reason = .aligned, .at = "com", .policy = .reject });
    try expect(.{ .txt = &psd, .author = "a.mail.example.com", .signer = "example2.com", .status = .fail, .reason = .not_aligned, .at = "com", .policy = .reject, .disposition = .reject });
    // a public suffix that sends mail itself
    try expect(.{ .txt = &psd, .author = "com", .signer = "com", .status = .pass, .reason = .aligned, .at = "com" });
    // two suffixes of one country do not share an organization
    const uk = [_][2][]const u8{ .{ "_dmarc.co.uk", "v=DMARC1; p=reject; psd=y" }, .{ "_dmarc.a.co.uk", "v=DMARC1; p=reject" } };
    try expect(.{ .txt = &uk, .author = "a.co.uk", .signer = "b.co.uk", .status = .fail, .reason = .not_aligned, .at = "a.co.uk", .policy = .reject, .disposition = .reject });
    try expect(.{ .txt = &uk, .author = "x.y.a.co.uk", .signer = "z.a.co.uk", .status = .pass, .reason = .aligned, .at = "a.co.uk", .policy = .reject });
}

test "alignment modes" {
    const relaxed = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1; p=reject" }};
    const strict = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1; p=reject; adkim=s; aspf=s" }};
    for ([_]struct { signer: []const u8, relaxed: bool, strict: bool }{
        .{ .signer = "EXAMPLE.com", .relaxed = true, .strict = true },
        .{ .signer = "mail.example.com", .relaxed = true, .strict = false },
        .{ .signer = "notexample.com", .relaxed = false, .strict = false },
        .{ .signer = "example.com.evil.test", .relaxed = false, .strict = false },
        .{ .signer = "com", .relaxed = false, .strict = false },
        .{ .signer = "", .relaxed = false, .strict = false },
    }) |c| for ([_]bool{ false, true }) |s| {
        var z: Zone = .{ .txt = if (s) &strict else &relaxed };
        defer z.deinit();
        var by_spf = spfPass(c.signer);
        defer by_spf.deinit();
        var r = try z.check(.{ .author_domain = "example.com", .spf = &by_spf });
        defer r.deinit();
        const want = if (s) c.strict else c.relaxed;
        try testing.expectEqual(want, r.spf_aligned);
        var d = try z.check(.{ .author_domain = "example.com", .dkim = &.{ signed("other.test"), signed(c.signer) } });
        defer d.deinit();
        try testing.expectEqual(@as(?usize, if (want) 1 else null), d.dkim_aligned);
        try testing.expectEqual(if (want) dmarc.Status.pass else .fail, d.status);
    };
    // only a pass counts
    var z: Zone = .{ .txt = &relaxed };
    defer z.deinit();
    var soft = spfPass("example.com");
    defer soft.deinit();
    soft.status = .softfail;
    var bad = signed("example.com");
    bad.status = .permfail;
    var r = try z.check(.{ .author_domain = "example.com", .spf = &soft, .dkim = &.{bad} });
    defer r.deinit();
    try testing.expectEqual(dmarc.Status.fail, r.status);
    try testing.expectEqual(dmarc.Policy.reject, r.disposition);
}

test "a signature with a test key counts, one without is preferred" {
    const txt = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1; p=reject" }};
    var z: Zone = .{ .txt = &txt };
    defer z.deinit();
    var in_test = signed("example.com");
    in_test.testing = true;
    var one = try z.check(.{ .author_domain = "example.com", .dkim = &.{in_test} });
    defer one.deinit();
    try testing.expect(one.status == .pass and one.dkim_testing);
    var two = try z.check(.{ .author_domain = "example.com", .dkim = &.{ in_test, signed("a.example.com"), signed("example.com") } });
    defer two.deinit();
    try testing.expectEqual(@as(?usize, 1), two.dkim_aligned);
    try testing.expect(!two.dkim_testing);
}

test "which policy: p, sp, np, t" {
    const all = "v=DMARC1; p=reject; sp=quarantine; np=none";
    const at = [_][2][]const u8{.{ "_dmarc.example.com", all }};
    const here = [_][]const u8{"sub.example.com"};
    try expect(.{ .txt = &at, .author = "example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .reject, .disposition = .reject });
    try expect(.{ .txt = &at, .present = &here, .author = "sub.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .quarantine, .disposition = .quarantine });
    try expect(.{ .txt = &at, .author = "sub.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com" });
    const only_p = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1;p=quarantine;" }};
    try expect(.{ .txt = &only_p, .author = "sub.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .quarantine, .disposition = .quarantine });
    const np = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1;p=none;np=reject;t=y" }};
    try expect(.{ .txt = &np, .author = "sub.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .reject, .disposition = .quarantine });
    try expect(.{ .txt = &np, .present = &here, .author = "sub.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com" });
    const t = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1;p=quarantine;t=y" }};
    try expect(.{ .txt = &t, .author = "example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .quarantine });
    // sp of a record that is the author domain's own is not used
    const own = [_][2][]const u8{ .{ "_dmarc.sub.example.com", "v=DMARC1;p=none;sp=reject" }, .{ "_dmarc.example.com", "v=DMARC1;p=reject" } };
    try expect(.{ .txt = &own, .author = "sub.example.com", .status = .fail, .reason = .not_aligned, .at = "sub.example.com" });
}

test "records that do not count" {
    // two records at one name are none; the walk goes on
    const twice = [_][2][]const u8{ .{ "_dmarc.a.example.com", "v=DMARC1;p=none" }, .{ "_dmarc.a.example.com", "v=DMARC1;p=none" }, .{ "_dmarc.example.com", "v=DMARC1;p=reject" } };
    try expect(.{ .txt = &twice, .author = "a.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .reject, .disposition = .reject });
    // other TXT records do not disturb
    const mixed = [_][2][]const u8{ .{ "_dmarc.example.com", "v=spf1 -all" }, .{ "_dmarc.example.com", "v=DMARC1;p=reject" } };
    try expect(.{ .txt = &mixed, .author = "example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .reject, .disposition = .reject });
    // §4.10.1: a p, sp or np that is there and wrong, and no place for reports
    for ([_][]const u8{ "v=DMARC1; p=whatever", "v=DMARC1; p=", "v=DMARC1; p=\x01", "v=DMARC1; p=reject; sp=x", "v=DMARC1; p=reject; sp=\x01", "v=DMARC1; p=reject; np=", "v=DMARC1; p=bad; rua=mailto:x", "v=DMARC1; p=bad; rua=:x, , 1a:b" }) |text|
        try expect(.{ .txt = &.{.{ "_dmarc.example.com", text }}, .author = "example.com", .signer = "example.com", .status = .permerror, .reason = .invalid_policy, .at = "example.com" });
    // §4.7: an absent p is none, so sp still counts
    try expect(.{ .txt = &.{.{ "_dmarc.example.com", "v=DMARC1" }}, .author = "example.com", .status = .fail, .reason = .not_aligned, .at = "example.com" });
    try expect(.{ .txt = &.{.{ "_dmarc.example.com", "v=DMARC1; sp=reject" }}, .author = "sub.example.com", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .reject, .disposition = .reject });
    for ([_][]const u8{ "v=DMARC1; rua=mailto:d@example.com!10m", "v=DMARC1; p=reject; sp=x; rua=bad, https://r.example/" }) |text| {
        try expect(.{ .txt = &.{.{ "_dmarc.example.com", text }}, .author = "example.com", .status = .fail, .reason = .not_aligned, .at = "example.com" });
        try expect(.{ .txt = &.{.{ "_dmarc.example.com", text }}, .author = "example.com", .signer = "example.com", .status = .pass, .reason = .aligned, .at = "example.com" });
    }
}

test "DNS failures" {
    const down = [_][2][]const u8{.{ "_dmarc.example.com", "!" }};
    try expect(.{ .txt = &down, .author = "example.com", .signer = "example.com", .status = .temperror, .reason = .dns_failure });
    try expect(.{ .txt = &down, .author = "a.example.com", .status = .temperror, .reason = .dns_failure });
    // the record is there, the walk above it fails: only a name that needs the walk waits for it
    const above = [_][2][]const u8{ .{ "_dmarc.example.com", "v=DMARC1;p=reject" }, .{ "_dmarc.com", "!" } };
    try expect(.{ .txt = &above, .author = "example.com", .signer = "example.com", .status = .pass, .reason = .aligned, .at = "example.com", .policy = .reject });
    try expect(.{ .txt = &above, .author = "example.com", .signer = "a.example.com", .status = .temperror, .reason = .dns_failure, .at = "example.com", .policy = .reject });
    try expect(.{ .txt = &above, .author = "example.com", .signer = "other.test", .status = .fail, .reason = .not_aligned, .at = "example.com", .policy = .reject, .disposition = .reject });
}

test "a question that failed is not asked again" {
    var z: Zone = .{ .txt = &.{ .{ "_dmarc.example.com", "v=DMARC1;p=reject" }, .{ "_dmarc.com", "!" } } };
    defer z.deinit();
    var results: [100]dkim.Result = @splat(signed("a.example.com"));
    var r = try z.check(.{ .author_domain = "example.com", .dkim = &results });
    defer r.deinit();
    try testing.expectEqual(dmarc.Status.temperror, r.status);
    try testing.expectEqual(@as(usize, 2), z.questions);
}

test "the number of questions is bounded" {
    var z: Zone = .{ .txt = &.{.{ "_dmarc.com", "v=DMARC1;p=reject;np=none" }} };
    defer z.deinit();
    var names: [20][]u8 = undefined;
    var results: [20]dkim.Result = undefined;
    for (&names, &results, 0..) |*n, *d, i| {
        n.* = try testing.allocator.print("s{d}.b{d}.c{d}.d{d}.e{d}.f{d}.g{d}.h{d}.com", .{ i, i, i, i, i, i, i, i });
        d.* = signed(n.*);
    }
    defer for (names) |n| testing.allocator.free(n);
    var by_spf = spfPass("t.u.v.w.x.y.z.zz.com");
    defer by_spf.deinit();
    // each identifier has com above it, so each is aligned; make them not so
    by_spf.status = .pass;
    var r = try z.check(.{ .author_domain = "a.b.c.d.e.f.g.h.i.j.com", .spf = &by_spf, .dkim = &results });
    defer r.deinit();
    try testing.expect(z.questions <= dmarc.max_queries);
}

test "the From field decides whose policy it is" {
    const txt = [_][2][]const u8{.{ "_dmarc.example.com", "v=DMARC1;p=reject" }};
    var z: Zone = .{ .txt = &txt };
    defer z.deinit();
    for ([_]struct { from: ?[]const u8, reason: dmarc.Reason }{
        .{ .from = null, .reason = .no_single_from },
        .{ .from = " a@example.com, b@example.org", .reason = .from_several_domains },
        .{ .from = " nobody", .reason = .from_syntax },
        .{ .from = "", .reason = .from_without_address },
        .{ .from = " a@[192.0.2.1]", .reason = .from_invalid_domain },
        .{ .from = " a@\xc3\xa9.example", .reason = .from_non_ascii_domain },
    }) |c| {
        var r = try z.check(.{ .from = c.from });
        defer r.deinit();
        try testing.expectEqual(dmarc.Status.permerror, r.status);
        try testing.expectEqual(c.reason, r.reason);
    }
    try testing.expectEqual(@as(usize, 0), z.questions);
    var r = try z.check(.{ .from = " \"b@example.org\" <a@Example.com>\r\n", .dkim = &.{signed("example.com")} });
    defer r.deinit();
    try testing.expectEqual(dmarc.Status.pass, r.status);
    try testing.expectEqualStrings("Example.com", r.author_domain);
}

test "internationalized From domain (RFC 8616 §6)" {
    var z: Zone = .{ .txt = &.{.{ "_dmarc.xn--bcher-kva.example", "v=DMARC1;p=reject" }} };
    defer z.deinit();
    const from = "J\xc3\xb6 <j\xc3\xb6@B\xc3\xbccher.example>";
    var plain = try z.check(.{ .from = from });
    defer plain.deinit();
    try testing.expectEqual(dmarc.Reason.from_non_ascii_domain, plain.reason);
    var by = signed("b\xc3\xbccher.example");
    by.domain_ascii = "xn--bcher-kva.example";
    for ([_]dmarc.Input{ .{ .from = from, .dkim = &.{by} }, .{ .author_domain = "b\xc3\xbccher.example", .dkim = &.{by} } }) |input| {
        var r = try dmarc.check(testing.allocator, .{ .context = &z, .lookupFn = Zone.lookup }, input, .{ .idna = dkim.idnaToAscii });
        defer r.deinit();
        try testing.expectEqual(dmarc.Status.pass, r.status);
        try testing.expectEqualStrings("xn--bcher-kva.example", r.author_domain);
    }
    // two spellings of one domain are one domain; hostile text is no domain
    for ([_]struct { []const u8, dmarc.Reason }{
        .{ "a@b\xc3\xbccher.example, b@xn--bcher-kva.example", .not_aligned },
        .{ "a@\xff.example", .from_invalid_domain },
        .{ "a@" ++ @as([600]u8, @splat('\xc3')) ++ ".example", .from_invalid_domain },
    }) |c| {
        var r = try dmarc.check(testing.allocator, .{ .context = &z, .lookupFn = Zone.lookup }, .{ .from = c[0] }, .{ .idna = dkim.idnaToAscii });
        defer r.deinit();
        try testing.expectEqual(c[1], r.reason);
    }
}

test "record grammar" {
    for ([_][]const u8{ "", "v", "v=", "v=DMARC2", "v=dmarc1", "v=DMARC1x; p=none", " v=DMARC1", "p=none; v=DMARC1", "x=DMARC1", "v=DMARC1 p=none" }) |bad|
        try testing.expect(dmarc.Record.parse(bad) == null);
    const r = dmarc.Record.parse("v = DMARC1 ; P = Reject; pct=50; junk; =x; p=none; adkim=S; aspf=x; psd=N; t=Y; fo=1:d; ruf=mailto:a@b.example; rua=\x01; sp=quarantine;;").?;
    try testing.expectEqual(dmarc.Policy.reject, r.policy.?);
    try testing.expectEqual(dmarc.Policy.quarantine, r.subdomain_policy.?);
    try testing.expectEqual(dmarc.Alignment.strict, r.dkim_alignment);
    try testing.expectEqual(dmarc.Alignment.relaxed, r.spf_alignment);
    try testing.expectEqual(@as(?bool, false), r.public_suffix);
    try testing.expect(r.testing);
    try testing.expectEqualStrings("1:d", r.failure_options);
    try testing.expectEqualStrings("mailto:a@b.example", r.failure_reports);
    try testing.expectEqualStrings("", r.aggregate_reports);
    try testing.expect(dmarc.Record.parse("v\t=\tDMARC1").?.policy == null);
    try testing.expect(!dmarc.Record.parse("v=DMARC1").?.invalid_policy);
    try testing.expect(dmarc.Record.parse("v=DMARC1; p=x").?.invalid_policy);
}
