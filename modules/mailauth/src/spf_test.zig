// SPDX-License-Identifier: MIT

//! SPF where the openspf suite does not look: the reasons, the limits, hostile answers.

const std = @import("std");
const testing = std.testing;
const mailauth = @import("root.zig");
const spf = mailauth.spf;
const gpa = testing.allocator;

/// Rows of `name type value`; the type `down` is a server failure for every question.
const Zone = struct {
    rows: []const [3][]const u8,
    questions: usize = 0,

    fn lookup(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const z: *Zone = @ptrCast(@alignCast(context.?));
        z.questions += 1;
        var known = false;
        for (z.rows) |r| {
            if (!std.ascii.eqlIgnoreCase(r[0], name)) continue;
            known = true;
            if (std.mem.eql(u8, r[1], "down")) return .temporary_failure;
            if (!std.mem.eql(u8, r[1], @tagName(kind))) continue;
            switch (kind) {
                .txt => out.txt(&.{r[2]}),
                .a => out.ip4(netaddr.parseIp4(r[2]).?),
                .aaaa => out.ip6(netaddr.parseIp6(r[2]).?),
                .mx => out.mx(10, r[2]),
                .ptr => out.ptr(r[2]),
            }
        }
        if (out.count > 0) return .records;
        return if (known) .no_data else .no_such_name;
    }

    fn check(z: *Zone, ip: []const u8, from: []const u8, options: spf.Options) !spf.Result {
        z.questions = 0;
        const r = try spf.check(gpa, .{ .context = z, .lookupFn = lookup }, .{
            .ip = netaddr.parseIp(ip).?,
            .helo = "helo.example",
            .mail_from = from,
        }, 1_800_000_000, options);
        try testing.expect(z.questions <= spf.max_queries);
        return r;
    }
};
const netaddr = @import("netaddr");
const dkim = @import("dkim");

fn expect(rows: []const [3][]const u8, ip: []const u8, status: spf.Status, reason: spf.Reason, term: []const u8) !void {
    var z: Zone = .{ .rows = rows };
    var r = try z.check(ip, "a@d.example", .{});
    defer r.deinit();
    errdefer std.debug.print("{t} {t} {s} at {s}\n", .{ r.status, r.reason, r.term, r.term_domain });
    try testing.expectEqual(status, r.status);
    try testing.expectEqual(reason, r.reason);
    try testing.expectEqualStrings(term, r.term);
}

test "each verdict names its reason and its term" {
    const ip = "192.0.2.1";
    try expect(&.{}, ip, .none, .no_record, "");
    try expect(&.{.{ "d.example", "txt", "other" }}, ip, .none, .no_record, "");
    try expect(&.{.{ "d.example", "txt", "v=spf1 ip4:192.0.2.0/24 -all" }}, ip, .pass, .matched, "ip4:192.0.2.0/24");
    try expect(&.{.{ "d.example", "txt", "v=spf1 ip4:198.51.100.1" }}, ip, .neutral, .no_match, "");
    try expect(&.{ .{ "d.example", "txt", "v=spf1" }, .{ "d.example", "txt", "v=spf1 -all" } }, ip, .permerror, .multiple_records, "");
    try expect(&.{.{ "d.example", "txt", "v=spf1 a:x.y.example b:c -all" }}, ip, .permerror, .syntax_error, "b:c");
    try expect(&.{.{ "d.example", "txt", "v=spf1 include:i.example -all" }}, ip, .permerror, .include_without_record, "include:i.example");
    try expect(&.{.{ "d.example", "txt", "v=spf1 redirect=i.example" }}, ip, .permerror, .redirect_without_record, "redirect=i.example");
    try expect(&.{.{ "d.example", "txt", "v=spf1 redirect=%{l}..example" }}, ip, .permerror, .redirect_without_record, "redirect=%{l}..example");
    try expect(&.{ .{ "d.example", "txt", "v=spf1 redirect=i.example" }, .{ "i.example", "down", "" } }, ip, .temperror, .dns_failure, "redirect=i.example");
    try expect(&.{ .{ "d.example", "txt", "v=spf1 a:h.example -all" }, .{ "h.example", "down", "" } }, ip, .temperror, .dns_failure, "a:h.example");
    try expect(&.{ .{ "d.example", "txt", "v=spf1 mx:h.example -all" }, .{ "h.example", "mx", "m.example" }, .{ "m.example", "down", "" } }, ip, .temperror, .dns_failure, "mx:h.example");
    try expect(&.{ .{ "d.example", "txt", "v=spf1 -include:i.example ?all" }, .{ "i.example", "txt", "v=spf1 a:h.example" }, .{ "h.example", "a", ip } }, ip, .fail, .matched, "a:h.example");
    // the reverse zone is the client's: its failure is no match
    try expect(&.{ .{ "d.example", "txt", "v=spf1 ptr ~all" }, .{ "1.2.0.192.in-addr.arpa", "down", "" } }, ip, .softfail, .matched, "~all");
    try expect(&.{ .{ "d.example", "txt", "v=spf1 all redirect=nowhere.example" }, .{ "x", "a", ip } }, ip, .pass, .matched, "all");
}

test "limits" {
    const ip = "192.0.2.1";
    // the terms of an include and of a redirect count together
    try expect(&.{
        .{ "d.example", "txt", "v=spf1 include:i.example a:h.example a:h.example redirect=r.example" },
        .{ "i.example", "txt", "v=spf1 a:h.example a:h.example a:h.example a:h.example" },
        .{ "r.example", "txt", "v=spf1 a:h.example a:h.example a:h.example -all" },
        .{ "h.example", "a", "192.0.2.2" },
    }, ip, .permerror, .too_many_dns_terms, "a:h.example");
    // three empty answers, in three places
    const voids = [_][3][]const u8{
        .{ "d.example", "txt", "v=spf1 include:i.example mx:e.example exists:e.example -all" },
        .{ "i.example", "txt", "v=spf1 a:e.example" },
        .{ "e.example", "x", "" },
    };
    try expect(&voids, ip, .permerror, .too_many_void_lookups, "exists:e.example");
    var z: Zone = .{ .rows = &voids };
    var three = try z.check(ip, "a@d.example", .{ .max_void_lookups = 3 });
    defer three.deinit();
    try testing.expectEqual(spf.Status.fail, three.status);
    try testing.expectEqual(@as(u32, 3), three.void_lookups);
    try testing.expectEqual(@as(u32, 4), three.dns_terms);
    // the hosts of an mx without an IPv6 address are not empty terms
    try expect(&.{
        .{ "d.example", "txt", "v=spf1 mx -all" }, .{ "d.example", "mx", "m1.example" }, .{ "d.example", "mx", "m2.example" },
        .{ "d.example", "mx", "m3.example" },      .{ "d.example", "mx", "m4.example" }, .{ "m1.example", "a", ip },
        .{ "m2.example", "a", ip },                .{ "m3.example", "a", ip },           .{ "m4.example", "aaaa", "2001:db8::1" },
    }, "2001:db8::1", .pass, .matched, "mx");
    var hosts: [12][3][]const u8 = undefined;
    hosts[0] = .{ "d.example", "txt", "v=spf1 mx -all" };
    hosts[1] = .{ "m.example", "a", ip };
    for (hosts[2..]) |*h| h.* = .{ "d.example", "mx", "m.example" };
    try expect(&hosts, ip, .pass, .matched, "mx");
    try expect(&(hosts ++ [_][3][]const u8{.{ "d.example", "mx", "." }}), ip, .permerror, .too_many_mx_hosts, "mx");
    // record size
    const long = "v=spf1 " ++ @as([200]u8, @splat(' ')) ++ "-all";
    var l: Zone = .{ .rows = &.{.{ "d.example", "txt", long }} };
    var fits = try l.check(ip, "a@d.example", .{ .max_record_bytes = long.len });
    defer fits.deinit();
    try testing.expectEqual(spf.Status.fail, fits.status);
    var over = try l.check(ip, "a@d.example", .{ .max_record_bytes = long.len - 1 });
    defer over.deinit();
    try testing.expectEqual(spf.Reason.record_too_large, over.reason);
}

test "the most questions a check can ask" {
    // nine mx terms of ten hosts and a %{p} in the last exists, whose term it also pays for
    var rows: std.ArrayList([3][]const u8) = .empty;
    defer rows.deinit(gpa);
    try rows.append(gpa, .{ "d.example", "txt", "v=spf1 " ++ "mx mx mx mx mx mx mx mx " ++ "exists:%{p}.example -all exp=e.example" });
    try rows.append(gpa, .{ "e.example", "txt", "%{p}" });
    try rows.append(gpa, .{ "m.example", "a", "198.51.100.1" });
    for (0..10) |_| try rows.append(gpa, .{ "d.example", "mx", "m.example" });
    for (0..12) |_| try rows.append(gpa, .{ "1.2.0.192.in-addr.arpa", "ptr", "m.example" });
    var z: Zone = .{ .rows = rows.items };
    var r = try z.check("192.0.2.1", "a@d.example", .{});
    defer r.deinit();
    try testing.expectEqual(spf.Status.fail, r.status);
    try testing.expectEqual(@as(u32, 10), r.dns_terms);
    try testing.expectEqualStrings("unknown", r.explanation.?);
    try testing.expectEqual(@as(usize, 1 + 8 * 11 + 1 + 11 + 1), z.questions);
}

test "identities" {
    var z: Zone = .{ .rows = &.{
        .{ "d.example", "txt", "v=spf1 exists:%{l}.%{o}.%{h}.x.example -all" },
        .{ "helo.example", "txt", "v=spf1 exists:%{s}.x.example -all" },
        .{ "a.b.d.example.helo.example.x.example", "a", "127.0.0.2" },
        .{ "postmaster.d.example.helo.example.x.example", "a", "127.0.0.2" },
        .{ "postmaster@helo.example.x.example", "a", "127.0.0.2" },
    } };
    for ([_][]const u8{ "a.b@d.example", "a.b@d.example.", "@d.example", "d.example", "" }) |from| {
        var r = try z.check("192.0.2.1", from, .{});
        defer r.deinit();
        errdefer std.debug.print("{s}: {t} {t}\n", .{ from, r.status, r.reason });
        try testing.expectEqual(spf.Status.pass, r.status);
        try testing.expectEqual(if (from.len == 0) spf.Identity.helo else .mail_from, r.identity);
    }
    const long: [600]u8 = @splat('a');
    for ([_][]const u8{ "a@localhost", "a@b..example", "a@[192.0.2.1]", "a@\xc3\xa9.example", "a@b c.example", "a@", "@", &long }) |from| {
        var r = try z.check("192.0.2.1", from, .{});
        defer r.deinit();
        try testing.expectEqual(spf.Status.none, r.status);
        try testing.expectEqual(spf.Reason.malformed_domain, r.reason);
        try testing.expectEqual(@as(usize, 0), z.questions);
    }
}

test "the client's length of HELO or local part does not turn a verdict into none" {
    var z: Zone = .{ .rows = &.{.{ "d.example", "txt", "v=spf1 -all" }} };
    const long: [600]u8 = @splat('a');
    for ([_][2][]const u8{
        .{ "mail.one", "a@d.example" },
        .{ &long, "a@d.example" },
        .{ "mail.one", long ++ "@d.example" },
    }) |c| {
        var r = try spf.check(gpa, .{ .context = &z, .lookupFn = Zone.lookup }, .{ .ip = netaddr.parseIp("192.0.2.1").?, .helo = c[0], .mail_from = c[1] }, 0, .{});
        defer r.deinit();
        try testing.expectEqual(spf.Status.fail, r.status);
        try testing.expectEqual(spf.Reason.matched, r.reason);
    }
    // the values the macros see are cut to 512 bytes, `%{s}` from the start as before
    var m: Zone = .{ .rows = &.{
        .{ "d.example", "txt", "v=spf1 exists:%{s}.%{l}.%{h}.x.example -all exp=e.example" },
        .{ "e.example", "txt", "%{s} %{l} %{h}" },
    } };
    var r = try spf.check(gpa, .{ .context = &m, .lookupFn = Zone.lookup }, .{ .ip = netaddr.parseIp("192.0.2.1").?, .helo = &long, .mail_from = long ++ "@d.example" }, 0, .{ .max_explanation_bytes = 4096 });
    defer r.deinit();
    try testing.expectEqual(spf.Status.fail, r.status);
    const cut: [512]u8 = @splat('a');
    try testing.expectEqualStrings(cut ++ " " ++ cut ++ " " ++ cut, r.explanation.?);
}

test "a ptr term counts its empty answer also when %{p} asked first" {
    var z: Zone = .{ .rows = &.{.{ "d.example", "txt", "v=spf1 exists:%{p}.x.example ptr -all" }} };
    var r = try z.check("192.0.2.1", "a@d.example", .{ .max_void_lookups = 1 });
    defer r.deinit();
    try testing.expectEqual(spf.Reason.too_many_void_lookups, r.reason);
    try testing.expectEqualStrings("ptr", r.term);
}

test "internationalized mail (RFC 8616 §4)" {
    var z: Zone = .{ .rows = &.{
        .{ "xn--bcher-kva.example", "txt", "v=spf1 exists:%{o}.x.example -all" },
        .{ "xn--bcher-kva.example.x.example", "a", "127.0.0.2" },
        .{ "l.example", "txt", "v=spf1 exists:%{l}.x.example a:%{lr}.x.example include:%{s}.x.example ?all" },
        .{ "r.example", "txt", "v=spf1 redirect=%{l}.x.example" },
    } };
    var plain = try z.check("192.0.2.1", "a@b\xc3\xbccher.example", .{});
    defer plain.deinit();
    try testing.expectEqual(spf.Reason.malformed_domain, plain.reason);
    var r = try z.check("192.0.2.1", "a@b\xc3\xbccher.example", .{ .idna = dkim.idnaToAscii });
    defer r.deinit();
    try testing.expectEqual(spf.Status.pass, r.status);
    try testing.expectEqualStrings("xn--bcher-kva.example", r.domain);
    // a UTF-8 local part is no label: the terms that use it match nothing and ask nothing
    var l = try z.check("192.0.2.1", "j\xc3\xb6@l.example", .{});
    defer l.deinit();
    try testing.expectEqual(spf.Status.neutral, l.status);
    try testing.expectEqualStrings("?all", l.term);
    try testing.expectEqual(@as(usize, 1), z.questions);
    var redirected = try z.check("192.0.2.1", "j\xc3\xb6@r.example", .{});
    defer redirected.deinit();
    try testing.expectEqual(spf.Reason.no_match, redirected.reason);
    try testing.expectEqual(@as(usize, 1), z.questions);
    var bad = try z.check("192.0.2.1", "a@\xff.example", .{ .idna = dkim.idnaToAscii });
    defer bad.deinit();
    try testing.expectEqual(spf.Reason.malformed_domain, bad.reason);
}

test "an IPv4-mapped client is an IPv4 client" {
    const rows = [_][3][]const u8{.{ "d.example", "txt", "v=spf1 ip4:192.0.2.1 -all" }};
    try expect(&rows, "::ffff:192.0.2.1", .pass, .matched, "ip4:192.0.2.1");
    try expect(&.{.{ "d.example", "txt", "v=spf1 ip6:::ffff:192.0.2.1 -all" }}, "::ffff:192.0.2.1", .fail, .matched, "-all");
}

test "the explanation is somebody else's text" {
    const rows = [_][3][]const u8{
        .{ "d.example", "txt", "v=spf1 -all exp=%{l}.e.example" },
        .{ "ok.e.example", "txt", "%{s} from %{c} at %{r}: see http://d.example/?%{S}" },
        .{ "space.e.example", "txt", "%{l}" },
        .{ "bytes.e.example", "txt", "caf\xc3\xa9" },
        .{ "line.e.example", "txt", "a\r\nb" },
        .{ "syntax.e.example", "txt", "100%" },
        .{ "twice.e.example", "txt", "a" },
        .{ "twice.e.example", "txt", "b" },
        .{ "empty.e.example", "txt", "" },
        .{ "down.e.example", "down", "" },
        .{ "long.e.example", "txt", &@as([513]u8, @splat('x')) },
        .{ "grows.e.example", "txt", "%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}%{S}" },
    };
    var z: Zone = .{ .rows = &rows };
    var ok = try z.check("192.0.2.1", "ok@d.example", .{ .receiver = "mx.example.com" });
    defer ok.deinit();
    try testing.expectEqualStrings("ok@d.example from 192.0.2.1 at mx.example.com: see http://d.example/?ok%40d.example", ok.explanation.?);
    for ([_][]const u8{ "bytes", "line", "syntax", "twice", "empty", "down", "long", "grows", "missing", "a..b", "a\r\nb" }) |local| {
        const from = try gpa.print("{s}@d.example", .{local});
        defer gpa.free(from);
        var r = try z.check("192.0.2.1", from, .{});
        defer r.deinit();
        try testing.expectEqual(spf.Status.fail, r.status);
        try testing.expect(r.explanation == null);
    }
    // what the client said can carry a line break into a clean text
    var hostile: Zone = .{ .rows = &.{ .{ "d.example", "txt", "v=spf1 -all exp=e.example" }, .{ "e.example", "txt", "for %{l}" } } };
    var h = try hostile.check("192.0.2.1", "x\r\nSubject: y@d.example", .{});
    defer h.deinit();
    try testing.expect(h.status == .fail and h.explanation == null);
    var quiet = try hostile.check("192.0.2.1", "x@d.example", .{ .explain = false });
    defer quiet.deinit();
    try testing.expect(quiet.explanation == null);
    try testing.expectEqual(@as(usize, 1), hostile.questions);
}

test "names of the client that lead back to it" {
    const rows = [_][3][]const u8{
        .{ "d.example", "txt", "v=spf1 exists:%{p}.p.example -all" },
        .{ "1.2.0.192.in-addr.arpa", "ptr", "liar.d.example" },
        .{ "1.2.0.192.in-addr.arpa", "ptr", "other.example" },
        .{ "1.2.0.192.in-addr.arpa", "ptr", "mail.d.example." },
        .{ "liar.d.example", "a", "192.0.2.9" },
        .{ "other.example", "a", "192.0.2.1" },
        .{ "mail.d.example", "a", "192.0.2.1" },
        .{ "mail.d.example.p.example", "a", "127.0.0.2" },
    };
    try expect(&rows, "192.0.2.1", .pass, .matched, "exists:%{p}.p.example");
    try expect(&rows, "192.0.2.2", .fail, .matched, "-all");
}
