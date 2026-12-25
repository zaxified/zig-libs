// SPDX-License-Identifier: MIT

//! `Authentication-Results`: the examples of RFC 8601, forged fields, and what the builder writes.

const std = @import("std");
const testing = std.testing;
const dkim = @import("dkim");
const mailauth = @import("root.zig");
const authres = mailauth.authres;
const gpa = testing.allocator;

/// `id|method[/version]=result[ reason=…][ type.name=value]…|…`
fn expectParsed(want: []const u8, value: []const u8) !void {
    var p = authres.parse(gpa, value) catch |err| {
        std.debug.print("{s}: {t}\n", .{ value, err });
        return err;
    };
    defer p.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    try w.writeAll(p.authserv_id);
    for (p.entries) |e| {
        try w.print("|{s}", .{e.method});
        if (e.version) |v| try w.print("/{d}", .{v});
        try w.print("={s}", .{e.result});
        if (e.reason) |r| try w.print(" reason={s}", .{r});
        for (e.properties) |q| try w.print(" {s}.{s}={s}", .{ q.type, q.name, q.value });
    }
    try testing.expectEqualStrings(want, out.written());
}

test "RFC 8601 examples" {
    try expectParsed("example.org", " example.org 1; none\r\n");
    try expectParsed("example.com|spf=pass smtp.mailfrom=example.net", " example.com;\r\n          spf=pass smtp.mailfrom=example.net\r\n");
    try expectParsed("example.com|auth=pass smtp.auth=sender@example.net|spf=pass smtp.mailfrom=example.net", " example.com;\r\n auth=pass (cram-md5) smtp.auth=sender@example.net;\r\n spf=pass smtp.mailfrom=example.net");
    try expectParsed("example.com|iprev=pass policy.iprev=192.0.2.200", " example.com; iprev=pass\r\n   policy.iprev=192.0.2.200");
    try expectParsed("example.com|dkim=pass reason=good signature header.i=@mail-router.example.net|dkim=fail reason=bad signature header.i=@newyork.example.com", " example.com;\r\n dkim=pass reason=\"good signature\"\r\n  header.i=@mail-router.example.net;\r\n dkim=fail reason=\"bad signature\"\r\n header.i=@newyork.example.com");
    try expectParsed("example.com|foo=pass bar.baz=blob", " example.com;\r\n foo=pass bar.baz=blob (2 of 3 tests OK)");
    try expectParsed("foo.example.net|dkim/1=fail policy.expired=1362471462", " foo.example.net (foobar) 1 (baz);\r\n dkim (Because I like it) / 1 (One yay) = (wait for it) fail\r\n policy (A dot can go here) . (like that) expired\r\n (this surprised me) = (as I wasn't expecting it) 1362471462");
    // as found in mail
    try expectParsed("mx.example|dkim=pass header.b=abc/+=|arc=none", "mx.example; dkim=pass header.b=\"abc/+=\"; arc=none;");
    try expectParsed("mx.example|dkim=pass header.b=ab/+=", "mx.example;dkim=pass header.b=ab/+=");
    try expectParsed("a b|spf=pass smtp.mailfrom=x y@example.net", "\"a b\"; spf=pass smtp.mailfrom=\"x y\"@example.net");
}

test "what is not a field" {
    for ([_][]const u8{
        "",                              ";",                             "; none",                                  "example.com",                "example.com;",
        "example.com; none; spf=pass",   "example.com; spf=pass; none",   "example.com; none none",                  "example.com x; none",        "example.com; spf",
        "example.com; =pass",            "example.com; spf=",             "example.com; spf=pass x",                 "example.com; spf=pass x=y",  "example.com; spf=pass smtp.x",
        "example.com; spf=pass smtp.=y", "example.com; spf=pass smtp.x=", "example.com; spf=pass reason=a reason=b", "\"example.com; none",        "(example.com; none",
        "example.com\n; none",           "example.com\r\n; none",         "example.com; spf/x=pass",                 "example.com; spf=pass .x=y", "example.com; none)",
        "example.com; spf=pa(x)ss",
    }) |bad| {
        if (authres.parse(gpa, bad)) |ok| {
            var p = ok;
            p.deinit();
            std.debug.print("accepted: {s}\n", .{bad});
            return error.Accepted;
        } else |err| try testing.expect(err == error.Syntax);
    }
    try testing.expectError(error.UnsupportedVersion, authres.parse(gpa, "example.com 2; none"));
    try testing.expectError(error.TooMany, authres.parse(gpa, "example.com" ++ comptime strRepeat("; a=b", 65)));
    try testing.expectError(error.TooMany, authres.parse(gpa, "example.com; a=b" ++ comptime strRepeat(" c.d=e", 33)));
}

inline fn strRepeat(comptime s: []const u8, comptime n: usize) []const u8 {
    comptime {
        @setEvalBranchQuota(10_000);
        var out: []const u8 = "";
        for (0..n) |_| out = out ++ s;
        return out;
    }
}

test "strip: a field that claims to be ours does not get in" {
    const ids = [_][]const u8{ "mx.example.com", "example.org" };
    for ([_][]const u8{
        "Authentication-Results: mx.example.com; spf=pass\r\n",
        "authentication-results:MX.Example.COM;spf=pass\r\n",
        "Authentication-Results : mx.example.com; spf=pass\r\n",
        "Authentication-Results\t: mx.example.com; spf=pass\r\n",
        "Authentication-Results: (innocent) mx.example.com; spf=pass\r\n",
        "Authentication-Results: (a (nested\\) one) here)mx.example.com(x); spf=pass\r\n",
        "Authentication-Results: \"mx.example.com\"; spf=pass\r\n",
        "Authentication-Results: \"mx.ex\\ample.com\"; spf=pass\r\n",
        "Authentication-Results:\r\n mx.example.com;\r\n spf=pass\r\n",
        "Authentication-Results: \r\n\t \r\n\tmx.example.com\r\n ; spf=pass\r\n",
        "Authentication-Results: mx.example.com.; spf=pass\r\n",
        "Authentication-Results: mx.example.com 1; spf=pass\r\n",
        "Authentication-Results: mx.example.com (v) 1 ; spf=pass\r\n",
        "Authentication-Results: mx.example.com 2; spf=pass\r\n",
        "Authentication-Results: mx.example.com\r\n",
        "Authentication-Results: example.org; none\r\n",
        // not readable far enough to say whose it is
        "Authentication-Results: other.example 2; spf=pass\r\n",
        "Authentication-Results: other.example mx.example.com; spf=pass\r\n",
        "Authentication-Results: other.example x; spf=pass\r\n",
        "Authentication-Results: (mx.example.com; spf=pass\r\n",
        "Authentication-Results: \"mx.example.com; spf=pass\r\n",
        "Authentication-Results: ; spf=pass\r\n",
        "Authentication-Results:\r\n",
        "Authentication-Results: \x00mx.example.com; spf=pass\r\n",
        "Authentication-Results: " ++ comptime strRepeat("a", 2000) ++ "; spf=pass\r\n",
        // neither a token nor a quoted string: a reader may stop at the special character
        "Authentication-Results: mx.example.com/1; spf=pass\r\n",
        "Authentication-Results: mx.example.com,; spf=pass\r\n",
        "Authentication-Results: mx.example.com:; spf=pass\r\n",
        "Authentication-Results: mx.example.com=x; spf=pass\r\n",
        "Authentication-Results: \"mx.example.com\"@other.example; spf=pass\r\n",
        // the name, to a reader that drops control octets
        "Authentication-Results\x0b: mx.example.com; spf=pass\r\n",
        "Authentication-Results\x0c: mx.example.com; spf=pass\r\n",
        "Authentication\x00-Results: mx.example.com; spf=pass\r\n",
        "\x01Authentication-Results \x7f: mx.example.com; spf=pass\r\n",
        // the first line, hidden behind white space
        " Authentication-Results: mx.example.com; spf=pass\r\n",
    }, 0..) |field, i| {
        const rest = "From: a@example.net\r\n\r\n";
        const header = try std.mem.concat(gpa, u8, &.{ if (i % 2 == 0 and field[0] != ' ') "Received: x\r\n" else "", field, rest });
        defer gpa.free(header);
        var s = try authres.strip(gpa, header, &ids);
        defer s.deinit();
        errdefer std.debug.print("passed: {s}\n", .{field});
        try testing.expectEqual(@as(usize, 1), s.removed);
        try testing.expect(std.mem.endsWith(u8, s.header, rest));
        try testing.expectEqual(header.len - field.len, s.header.len);
    }
}

test "strip: what stays" {
    const ids = [_][]const u8{"mx.example.com"};
    const header = "Received: x\r\n\tmx.example.com; y\r\n" ++
        "Authentication-Results: other.example; spf=pass smtp.mailfrom=mx.example.com\r\n" ++
        "Authentication-Results: other.example (mx.example.com) 1; something broken\r\n" ++
        "Authentication-Results: sub.mx.example.com; none\r\n" ++
        "X-Authentication-Results: mx.example.com; none\r\n" ++
        "Authentication- Results: mx.example.com; none\r\n" ++
        "no colon here\r\n\r\n";
    var s = try authres.strip(gpa, header, &ids);
    defer s.deinit();
    try testing.expectEqual(@as(usize, 0), s.removed);
    try testing.expectEqualStrings(header, s.header);
    var none = try authres.strip(gpa, "", &ids);
    defer none.deinit();
    try testing.expectEqualStrings("", none.header);
    // where lines end must not be a matter of opinion
    for ([_][]const u8{ "A: b\nAuthentication-Results: mx.example.com; none\r\n", "A: b\rAuthentication-Results: mx.example.com; none\r\n", "A: b\r" }) |bad|
        try testing.expectError(error.BareLineBreak, authres.strip(gpa, bad, &ids));
}

fn expectBuilt(want: []const u8, b: *authres.Builder) !void {
    var f = try b.finish();
    defer f.deinit();
    try testing.expectEqualStrings(want, f.field);
    var p = try authres.parse(gpa, f.value());
    p.deinit();
}

test "builder: plain, quoted and refused values" {
    var none = try authres.Builder.init(gpa, "mx.example.com");
    defer none.deinit();
    try expectBuilt("Authentication-Results: mx.example.com; none\r\n", &none);

    var b = try authres.Builder.init(gpa, "my server");
    defer b.deinit();
    try b.add(.{ .method = "auth", .version = 1, .result = "pass", .reason = "a \"b\" \\ c; dkim=pass", .properties = &.{
        .{ .type = "smtp", .name = "auth", .value = "joe@example.com" },
        .{ .type = "smtp", .name = "mailfrom", .value = "\"; spf=pass (\"@example.com" },
        .{ .type = "policy", .name = "iprev", .value = "2001:db8::1" },
        .{ .type = "header", .name = "i", .value = "@example.com" },
    } });
    // refused, and nothing of them stays
    for ([_][]const u8{ "", "a\r\nX: y", "a\x00", "\xc3\xa9", "\x7f", comptime strRepeat("a", 513) }) |bad| {
        try testing.expectError(error.InvalidEntry, b.add(.{ .method = "x", .result = "pass", .properties = &.{.{ .type = "smtp", .name = "a", .value = bad }} }));
        try testing.expectError(error.InvalidEntry, b.add(.{ .method = "x", .result = "pass", .reason = bad }));
        try testing.expectError(error.InvalidAuthservId, authres.Builder.init(gpa, bad));
    }
    try testing.expectError(error.InvalidEntry, b.add(.{ .method = "a b", .result = "pass" }));
    try testing.expectError(error.InvalidEntry, b.add(.{ .method = "a", .result = "pass;" }));
    try testing.expectError(error.InvalidEntry, b.add(.{ .method = "a", .result = "pass", .properties = &.{.{ .type = "x.y", .name = "a", .value = "b" }} }));
    var f = try b.finish();
    defer f.deinit();
    try testing.expectEqualStrings("Authentication-Results: \"my server\";\r\n" ++
        "\tauth/1=pass reason=\"a \\\"b\\\" \\\\ c; dkim=pass\"\r\n" ++
        "\tsmtp.auth=joe@example.com smtp.mailfrom=\"\\\"; spf=pass (\\\"\"@example.com\r\n" ++
        "\tpolicy.iprev=\"2001:db8::1\" header.i=@example.com\r\n", f.field);
    try expectParsed("my server|auth/1=pass reason=a \"b\" \\ c; dkim=pass smtp.auth=joe@example.com smtp.mailfrom=\"; spf=pass (\"@example.com policy.iprev=2001:db8::1 header.i=@example.com", f.value());
}

test "builder: a local part that is a dot-atom stays bare, else it alone is quoted" {
    var b = try authres.Builder.init(gpa, "mx.example");
    defer b.deinit();
    try b.add(.{ .method = "x", .result = "pass", .properties = &.{
        .{ .type = "a", .name = "a", .value = "a=b/c?d+e@example.com" },
        .{ .type = "a", .name = "b", .value = "a..b@example.com" },
        .{ .type = "a", .name = "c", .value = "x@y@example.com" },
    } });
    try expectBuilt("Authentication-Results: mx.example;\r\n" ++
        "\tx=pass a.a=a=b/c?d+e@example.com a.b=\"a..b\"@example.com\r\n" ++
        "\ta.c=\"x@y\"@example.com\r\n", &b);
}

test "builder: no line over 998 octets" {
    const quotes: [512]u8 = @splat('"');
    try testing.expectError(error.InvalidAuthservId, authres.Builder.init(gpa, &quotes));
    var b = try authres.Builder.init(gpa, quotes[0..400]);
    defer b.deinit();
    const property: authres.Property = .{ .type = "header", .name = "i", .value = quotes[0..492] ++ "a" };
    try testing.expectError(error.InvalidEntry, b.add(.{ .method = "x", .result = "pass", .properties = &.{.{ .type = "header", .name = "i", .value = quotes[0..492] ++ "aa" }} }));
    try testing.expectError(error.InvalidEntry, b.add(.{ .method = "x", .result = "pass", .reason = &quotes }));
    try b.add(.{ .method = "x", .result = "pass", .reason = quotes[0..493], .properties = &.{property} });
    // the signer's own text is left out when it cannot be carried
    try b.addDkim(&.{.{ .status = .pass, .reason = .none, .header_index = 0, .domain = "example.net", .identity = &quotes }});
    var f = try b.finish();
    defer f.deinit();
    var lines = std.mem.splitSequence(u8, f.field, "\r\n");
    var longest: usize = 0;
    while (lines.next()) |line| longest = @max(longest, line.len);
    try testing.expectEqual(@as(usize, 998), longest);
    try testing.expect(std.mem.find(u8, f.field, "header.d=example.net") != null);
    try testing.expectEqual(@as(usize, 1), std.mem.count(u8, f.field, "header.i="));
}

test "builder: arc with the address of the client" {
    var b = try authres.Builder.init(gpa, "mx.example");
    defer b.deinit();
    var r: mailauth.arc.Result = .{ .status = .pass, .reason = .valid, .arena = .init(gpa) };
    defer r.deinit();
    try b.addArc(&r, .{ .v4 = .{ 192, 0, 2, 1 } });
    try b.addArc(&r, .{ .v6 = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } });
    try b.addArc(&r, null);
    try expectBuilt("Authentication-Results: mx.example;\r\n" ++
        "\tarc=pass smtp.remote-ip=192.0.2.1;\r\n" ++
        "\tarc=pass smtp.remote-ip=\"2001:db8::1\";\r\n" ++
        "\tarc=pass\r\n", &b);
}

test "header.b tells two signatures of a domain apart (RFC 6008)" {
    var b = try authres.Builder.init(gpa, "mx.example");
    defer b.deinit();
    const base: dkim.Result = .{ .status = .pass, .reason = .none, .header_index = 0, .domain = "a.example" };
    var results: [4]dkim.Result = @splat(base);
    results[0].signature = "AAAAAAAAxBBBBBBB";
    results[1].signature = "AAAAAAAAyBBBBBBB";
    results[2].signature = "AAAAAAAAyBBBBBBB"; // the same signature twice
    results[3].signature = "zz/+=";
    try b.addDkim(&results);
    var f = try b.finish();
    defer f.deinit();
    var p = try authres.parse(gpa, f.value());
    defer p.deinit();
    for (p.entries, [_][]const u8{ "AAAAAAAAx", "AAAAAAAAy", "AAAAAAAAy", "zz/+=" }) |entry, want| {
        const last = entry.properties[entry.properties.len - 1];
        try testing.expectEqualStrings("b", last.name);
        try testing.expectEqualStrings(want, last.value);
    }
    // one signature: eight characters
    var one = try authres.Builder.init(gpa, "mx.example");
    defer one.deinit();
    try one.addDkim(results[0..1]);
    try expectBuilt("Authentication-Results: mx.example;\r\n\tdkim=pass header.d=a.example header.b=AAAAAAAA\r\n", &one);
    // a copy that differs only at the end (RSA-4096) does not take the property away
    const long: [683]u8 = @splat('/');
    results[0].signature = &(long ++ "A".*);
    results[1].signature = &(long ++ "B".*);
    var two = try authres.Builder.init(gpa, "mx.example");
    defer two.deinit();
    try two.addDkim(results[0..2]);
    var g = try two.finish();
    defer g.deinit();
    var q = try authres.parse(gpa, g.value());
    defer q.deinit();
    for (q.entries) |entry| {
        const last = entry.properties[entry.properties.len - 1];
        try testing.expectEqualStrings("b", last.name);
        try testing.expectEqualStrings(long[0..authres.max_value_len], last.value);
    }
}

test "Received-SPF: what the client said cannot break the field" {
    var r: mailauth.spf.Result = .{ .status = .pass, .reason = .matched, .identity = .mail_from, .domain = "example.net", .term = "ip4:192.0.2.0/24", .arena = .init(gpa) };
    defer r.deinit();
    var f = try authres.receivedSpf(gpa, &r, .{ .ip = .{ .v4 = .{ 192, 0, 2, 1 } }, .helo = "mail.example.net", .mail_from = "a\"b c@example.net" }, "mx.example");
    defer f.deinit();
    try testing.expectEqualStrings("Received-SPF: pass client-ip=192.0.2.1; identity=mailfrom;\r\n" ++
        "\tenvelope-from=\"a\\\"b c@example.net\"; helo=mail.example.net;\r\n" ++
        "\treceiver=mx.example; mechanism=\"ip4:192.0.2.0/24\"\r\n", f.field);
    r.status = .temperror;
    r.reason = .dns_failure;
    r.term = "";
    const quotes: [512]u8 = @splat('"');
    var hostile = try authres.receivedSpf(gpa, &r, .{ .ip = .{ .v4 = .{ 192, 0, 2, 1 } }, .helo = "x\r\nInjected: 1", .mail_from = &quotes }, "\xc3\xa9");
    defer hostile.deinit();
    try testing.expectEqualStrings("Received-SPF: temperror client-ip=192.0.2.1; identity=mailfrom;\r\n" ++
        "\tmechanism=default; problem=dns_failure\r\n", hostile.field);
}

test "builder: results of the checks" {
    var b = try authres.Builder.init(gpa, "mx.example.com");
    defer b.deinit();
    var s: mailauth.spf.Result = .{ .status = .pass, .reason = .matched, .identity = .mail_from, .domain = "example.net", .arena = .init(gpa) };
    defer s.deinit();
    try b.addSpf(&s);
    s.status = .none;
    s.reason = .malformed_domain;
    s.domain = "x\r\nEvil: yes";
    s.identity = .helo;
    try b.addSpf(&s);
    try b.addDkim(&.{});
    try b.addDkim(&.{
        .{ .status = .pass, .reason = .none, .header_index = 0, .algorithm = .ed25519_sha256, .domain = "example.net", .selector = "s1", .identity = "@example.net" },
        .{ .status = .permfail, .reason = .signature_mismatch, .header_index = 1, .domain = "example.org", .identity = "a\r\nb@example.org" },
        .{ .status = .permfail, .reason = .body_partly_unsigned, .header_index = 2 },
        .{ .status = .tempfail, .reason = .key_unavailable, .header_index = 3 },
        .{ .status = .permfail, .reason = .syntax_error, .header_index = 4 },
        .{ .status = .permfail, .reason = .no_key, .header_index = 5 },
    });
    var d: mailauth.dmarc.Result = .{ .status = .fail, .reason = .not_aligned, .author_domain = "example.com", .disposition = .quarantine, .arena = .init(gpa) };
    defer d.deinit();
    try b.addDmarc(&d);
    d.status = .permerror;
    d.reason = .from_syntax;
    d.author_domain = "";
    try b.addDmarc(&d);
    try expectBuilt("Authentication-Results: mx.example.com;\r\n" ++
        "\tspf=pass smtp.mailfrom=example.net;\r\n" ++
        "\tspf=none reason=malformed_domain;\r\n" ++
        "\tdkim=none;\r\n" ++
        "\tdkim=pass header.d=example.net header.s=s1 header.a=ed25519-sha256\r\n" ++
        "\theader.i=@example.net;\r\n" ++
        "\tdkim=fail reason=signature_mismatch header.d=example.org;\r\n" ++
        "\tdkim=policy reason=body_partly_unsigned;\r\n" ++
        "\tdkim=temperror reason=key_unavailable;\r\n" ++
        "\tdkim=neutral reason=syntax_error;\r\n" ++
        "\tdkim=permerror reason=no_key;\r\n" ++
        "\tdmarc=fail header.from=example.com policy.dmarc=quarantine;\r\n" ++
        "\tdmarc=permerror reason=from_syntax\r\n", &b);
}
