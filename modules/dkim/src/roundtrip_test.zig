// SPDX-License-Identifier: MIT

//! Sign and verify against each other, and the cases a signer of this module never writes,
//! made by signing a hand-written `DKIM-Signature`.

const std = @import("std");
const testing = std.testing;
const rsa = @import("rsa");
const ct25519 = @import("ct25519");
const dkim = @import("root.zig");
const header = @import("header.zig");
const canon = @import("canon.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Allocator = std.mem.Allocator;

const gpa = testing.allocator;
const now: u64 = 1_800_000_000;

/// A 2048-bit key made for these tests.
const rsa_pem = @embedFile("testdata_key2048.pem");
/// The public half of a 512-bit key, under the 1024 of RFC 8301.
const small_key_record = "p=MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBAKVaLklTJicasSyrwSXJJ3sB3TzspXKhQ0v4QHfY16/zpn06WEwrW0Te9oOyztJfA/ozUpv0KxWAT2gGfdkI55kCAwEAAQ==";

const message =
    "Received: by one\r\n" ++
    "Received: by two\r\n" ++
    "From: Joe <joe@example.com>\r\n" ++
    "To: Suzie <suzie@example.net>\r\n" ++
    "Subject:  Is \t dinner\r\n\tready?  \r\n" ++
    "Date: Fri, 11 Jul 2003 21:00:37 -0700\r\n" ++
    "\r\n" ++
    "Hi.  \r\n" ++
    "\r\n" ++
    "We lost \t the game.\r\n" ++
    "\r\n" ++
    "\r\n";

fn edPair() !Ed25519.KeyPair {
    return Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x42)));
}

/// Answers every name with one record text.
const Zone = struct {
    record: []const u8,
    answer: std.meta.Tag(dkim.Answer) = .record,
    asked: [128]u8 = undefined,
    asked_len: usize = 0,

    fn lookup(z: *Zone) dkim.Lookup {
        return .{ .context = z, .lookupFn = run };
    }

    fn run(context: ?*anyopaque, name: []const u8, buf: []u8) dkim.Answer {
        const z: *Zone = @ptrCast(@alignCast(context.?));
        z.asked_len = @min(name.len, z.asked.len);
        @memcpy(z.asked[0..z.asked_len], name[0..z.asked_len]);
        return switch (z.answer) {
            .record => blk: {
                @memcpy(buf[0..z.record.len], z.record);
                break :blk .{ .record = buf[0..z.record.len] };
            },
            .none => .none,
            .temporary_failure => .temporary_failure,
        };
    }
};

fn edRecord(buf: []u8, extra: []const u8) ![]const u8 {
    var b64: [44]u8 = undefined;
    const pair = try edPair();
    return std.mem.print(buf, "v=DKIM1; k=ed25519;{s} p={s}", .{ extra, std.base64.standard.Encoder.encode(&b64, &pair.public_key.toBytes()) });
}

fn verifyOne(msg: []const u8, record: []const u8, options: dkim.VerifyOptions) !dkim.Result {
    var zone: Zone = .{ .record = record };
    var v = try dkim.verify(gpa, msg, zone.lookup(), now, options);
    defer v.deinit();
    try testing.expectEqual(@as(usize, 1), v.results.len);
    var r = v.results[0];
    r.domain = "";
    r.selector = "";
    r.identity = "";
    r.domain_ascii = "";
    r.signature = "";
    r.signed_headers = &.{};
    return r;
}

fn expectReason(want: dkim.Reason, msg: []const u8, record: []const u8) !void {
    const r = try verifyOne(msg, record, .{});
    try testing.expectEqual(want, r.reason);
    const status: dkim.Status = switch (want) {
        .none => .pass,
        .key_unavailable => .tempfail,
        else => .permfail,
    };
    try testing.expectEqual(status, r.status);
}

fn signed(msg: []const u8, options: dkim.SignOptions) ![]u8 {
    var sig = try dkim.sign(gpa, msg, options, now);
    defer sig.deinit();
    return std.mem.concat(gpa, u8, &.{ sig.field, msg });
}

fn edOptions(pair: *const Ed25519.KeyPair) dkim.SignOptions {
    return .{ .domain = "example.com", .selector = "sel", .key = .{ .ed25519 = pair } };
}

test "sign then verify: both key types, all canonicalizations, pieces of every size" {
    var sk: rsa.SecretKey = undefined;
    try rsa.SecretKey.fromPem(&sk, rsa_pem);
    defer sk.deinit();
    var der: [rsa.max_spki_der_len]u8 = undefined;
    var b64: [800]u8 = undefined;
    var record_buf: [900]u8 = undefined;
    const public = sk.publicKey();
    const rsa_record = try std.mem.print(&record_buf, "v=DKIM1; p={s}", .{
        std.base64.standard.Encoder.encode(&b64, try public.toSpkiDer(&der)),
    });
    var ed_buf: [128]u8 = undefined;
    const ed_record = try edRecord(&ed_buf, "");
    const pair = try edPair();

    var prng = std.Random.DefaultPrng.init(1);
    for ([_]dkim.Key{
        .{ .rsa = .{ .secret = &sk, .blinding = .{ .csprng = prng.random() } } },
        .{ .ed25519 = &pair },
    }) |key| {
        for ([_]dkim.Canonicalization{ .simple, .relaxed }) |h| {
            for ([_]dkim.Canonicalization{ .simple, .relaxed }) |b| {
                const options: dkim.SignOptions = .{
                    .domain = "example.com",
                    .selector = "sel",
                    .key = key,
                    .header_canonicalization = h,
                    .body_canonicalization = b,
                    .identity = "joe;x@Mail.example.com",
                    .expires_after = 60,
                };
                const msg = try signed(message, options);
                defer gpa.free(msg);
                var it = std.mem.splitSequence(u8, msg, "\r\n");
                while (it.next()) |line| {
                    if (line.len == 0) break;
                    try testing.expect(line.len <= 78);
                }
                var zone: Zone = .{ .record = if (key == .rsa) rsa_record else ed_record };
                var v = try dkim.verify(gpa, msg, zone.lookup(), now, .{});
                defer v.deinit();
                try testing.expectEqual(dkim.Reason.none, v.results[0].reason);
                try testing.expectEqualStrings("joe;x@Mail.example.com", v.results[0].identity);
                try testing.expectEqual(@as(?u64, now + 60), v.results[0].expiration);
                try testing.expectEqualStrings("sel._domainkey.example.com", zone.asked[0..zone.asked_len]);
                // From twice: once present, once more for oversigning
                var from: usize = 0;
                for (v.results[0].signed_headers) |n| {
                    if (std.mem.eql(u8, n, "From")) from += 1;
                }
                try testing.expectEqual(@as(usize, 2), from);
            }
        }
    }

    // pieces: the signature does not depend on how the message is cut
    var options = edOptions(&pair);
    var whole = try dkim.sign(gpa, message, options, now);
    defer whole.deinit();
    var split: usize = 0;
    while (split <= message.len) : (split += 1) {
        var s: dkim.Signer = try .init(gpa, options);
        defer s.deinit();
        try s.update(message[0..split]);
        try s.update(message[split..]);
        var sig = try s.finish(now);
        defer sig.deinit();
        try testing.expectEqualStrings(whole.field, sig.field);
    }
    try testing.expectEqualStrings(whole.field["DKIM-Signature:".len .. whole.field.len - 2], whole.value());

    options.body_canonicalization = .simple;
    const msg = try signed(message, options);
    defer gpa.free(msg);
    var zone: Zone = .{ .record = ed_record };
    var v: dkim.Verifier = .init(gpa, .{});
    defer v.deinit();
    for (0..msg.len) |i| try v.update(msg[i..][0..1]);
    var out = try v.finish(zone.lookup(), now);
    defer out.deinit();
    try testing.expectEqual(dkim.Status.pass, out.results[0].status);
}

test "what may change in transit and what may not" {
    const pair = try edPair();
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    var options = edOptions(&pair);
    const relaxed = try signed(message, options);
    defer gpa.free(relaxed);
    options.header_canonicalization = .simple;
    options.body_canonicalization = .simple;
    const simple = try signed(message, options);
    defer gpa.free(simple);

    const Case = struct { from: []const u8, to: []const u8, relaxed: dkim.Reason, simple: dkim.Reason };
    for ([_]Case{
        .{ .from = "Is \t dinner", .to = "Is dinner", .relaxed = .none, .simple = .signature_mismatch },
        .{ .from = "\r\nSubject:", .to = "\r\nSUBJECT :", .relaxed = .none, .simple = .signature_mismatch },
        .{ .from = "Hi.  \r\n", .to = "Hi.\r\n", .relaxed = .none, .simple = .body_hash_mismatch },
        .{ .from = "game.\r\n\r\n\r\n", .to = "game.\r\n", .relaxed = .none, .simple = .none },
        .{ .from = "game.\r\n\r\n\r\n", .to = "game.", .relaxed = .none, .simple = .none },
        .{ .from = "Received: by one\r\n", .to = "Received: by zero\r\n", .relaxed = .none, .simple = .none },
        .{ .from = "\r\nSubject:", .to = "\r\nSubject: other\r\nSubject:", .relaxed = .none, .simple = .none },
        .{ .from = "ready?  \r\n", .to = "ready?\r\nSubject: other\r\n", .relaxed = .signature_mismatch, .simple = .signature_mismatch },
        .{ .from = "\r\nFrom:", .to = "\r\nFrom: evil@example.org\r\nFrom:", .relaxed = .signature_mismatch, .simple = .signature_mismatch },
    }) |c| {
        for ([_][]const u8{ relaxed, simple }, [_]dkim.Reason{ c.relaxed, c.simple }) |msg, want| {
            const changed = try std.mem.replaceOwned(u8, gpa, msg, c.from, c.to);
            defer gpa.free(changed);
            expectReason(want, changed, record) catch |err| {
                std.debug.print("change {s} -> {s}\n", .{ c.from, c.to });
                return err;
            };
        }
    }
}

test "a second From on top: unsigned without oversigning, a broken signature with it" {
    const pair = try edPair();
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    var options = edOptions(&pair);
    for ([_]struct { []const []const u8, dkim.Reason }{
        .{ &.{"From"}, .signature_mismatch },
        .{ &.{}, .from_unsigned_instance },
    }) |c| {
        options.oversign = c[0];
        const msg = try signed(message, options);
        defer gpa.free(msg);
        try expectReason(.none, msg, record);
        const evil = try std.mem.concat(gpa, u8, &.{ "From: ceo@example.com\r\n", msg });
        defer gpa.free(evil);
        try expectReason(c[1], evil, record);
        var zone: Zone = .{ .record = record };
        var v = try dkim.verify(gpa, evil, zone.lookup(), now, .{});
        defer v.deinit();
        try testing.expectEqual(@as(usize, 2), v.from_fields);
        try testing.expectEqual(@as(?[]const u8, null), v.from);
    }
}

test "an empty body, in both canonicalizations, and a message without one" {
    const pair = try edPair();
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    var options = edOptions(&pair);
    // RFC 6376 §3.4.3 and §3.4.4 give the two hashes
    for ([_]struct { dkim.Canonicalization, []const u8 }{
        .{ .simple, "bh=frcCV1k9oG9oKj3dpUqdJg1PxRT2RSN/XKdLCPjaYaY=;" },
        .{ .relaxed, "bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;" },
    }) |c| {
        options.body_canonicalization = c[0];
        for ([_][]const u8{ "From: a@example.com\r\n\r\n", "From: a@example.com\r\n\r\n\r\n\r\n", "From: a@example.com\r\n", "From: a@example.com" }) |m| {
            var sig = try dkim.sign(gpa, m, options, now);
            defer sig.deinit();
            try testing.expect(std.mem.find(u8, sig.field, c[1]) != null);
            const msg = try std.mem.concat(gpa, u8, &.{ sig.field, m });
            defer gpa.free(msg);
            try expectReason(.none, msg, record);
        }
    }
}

/// Signs `headers` and `body` with a `DKIM-Signature` written by hand: `tags_in` go between
/// `c=` and `bh=`, `body_limit` is how much of the relaxed body `bh=` covers.
fn craft(tags_in: []const u8, headers: []const u8, body: []const u8, body_limit: usize) ![]u8 {
    const pair = try edPair();
    var canonical: std.ArrayList(u8) = .empty;
    defer canonical.deinit(gpa);
    const Sink = struct {
        list: *std.ArrayList(u8),
        pub fn write(s: @This(), bytes: []const u8) void {
            s.list.appendSlice(gpa, bytes) catch @panic("OOM");
        }
    };
    var state: canon.Body = .{ .how = .relaxed };
    state.update(body, Sink{ .list = &canonical });
    state.finish(Sink{ .list = &canonical });
    var hash: [32]u8 = undefined;
    Sha256.hash(canonical.items[0..@min(body_limit, canonical.items.len)], &hash, .{});
    var b64: [44]u8 = undefined;
    const field = try gpa.print("DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed; {s} bh={s}; b=", .{
        tags_in, std.base64.standard.Encoder.encode(&b64, &hash),
    });
    defer gpa.free(field);

    const whole = try std.mem.concat(gpa, u8, &.{ headers, "\r\n" });
    defer gpa.free(whole);
    var head: header.Head = .{};
    defer head.deinit(gpa);
    _ = (try head.feed(gpa, .{ .max_bytes = 4096, .max_fields = 32 }, whole)).?;
    var used: [32]bool = @splat(false);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    try header.appendSigned(&data, gpa, .relaxed, head.fields.items, &.{ "from", "subject" }, used[0..head.fields.items.len], null);
    try canon.appendHeader(&data, gpa, .relaxed, field);
    var digest: [32]u8 = undefined;
    Sha256.hash(data.items[0 .. data.items.len - 2], &digest, .{});
    const sig = try ct25519.signEd25519(&pair, &digest, null);
    var s64: [88]u8 = undefined;
    return std.mem.concat(gpa, u8, &.{ field, std.base64.standard.Encoder.encode(&s64, &sig.toBytes()), "\r\n", headers, "\r\n", body });
}

const base_tags = "d=example.com; s=sel; h=from:subject;";
const base_headers = "From: joe@example.com\r\nSubject: s\r\n";

fn expectCrafted(want: dkim.Reason, tags_in: []const u8, record_extra: []const u8) !void {
    const msg = try craft(tags_in, base_headers, "body\r\n", std.math.maxInt(usize));
    defer gpa.free(msg);
    var buf: [256]u8 = undefined;
    expectReason(want, msg, try edRecord(&buf, record_extra)) catch |err| {
        std.debug.print("tags {s} record {s}\n", .{ tags_in, record_extra });
        return err;
    };
}

test "tags of the signature" {
    try expectCrafted(.none, base_tags, "");
    try expectCrafted(.none, "d=example.com; s=sel; h=From : SUBJECT ; zz=unknown;", "");
    try expectCrafted(.none, base_tags ++ " i=@sub.example.com;", "");
    try expectCrafted(.none, base_tags ++ " i=j=3Bo@EXAMPLE.com;", "");
    try expectCrafted(.domain_mismatch, base_tags ++ " i=@badexample.com;", "");
    try expectCrafted(.domain_mismatch, base_tags ++ " i=@com;", "");
    try expectCrafted(.syntax_error, base_tags ++ " i=nobody;", "");
    try expectCrafted(.duplicate_tag, base_tags ++ " d=example.com;", "");
    try expectCrafted(.from_not_signed, "d=example.com; s=sel; h=subject;", "");
    try expectCrafted(.missing_tag, "d=example.com; s=sel;", "");
    try expectCrafted(.missing_tag, "d=example.com; h=from;", "");
    try expectCrafted(.syntax_error, "d=exa mple.com; s=sel; h=from;", "");
    try expectCrafted(.syntax_error, "d=example.com; s=a/b; h=from;", "");
    try expectCrafted(.syntax_error, base_tags ++ " t=12x;", "");
    try expectCrafted(.syntax_error, base_tags ++ " t=1234567890123;", "");
    try expectCrafted(.expired, base_tags ++ " x=1799999999;", "");
    try expectCrafted(.none, base_tags ++ " x=1800000000;", "");
    try expectCrafted(.syntax_error, base_tags ++ " t=1900000000; x=1900000000;", "");
    try expectCrafted(.none, base_tags ++ " q=foo/bar:dns/txt;", "");
    try expectCrafted(.unsupported_query_method, base_tags ++ " q=foo/bar;", "");
}

test "the key record" {
    try expectCrafted(.none, base_tags, " h=sha1:sha256; s=email; t=y;");
    try expectCrafted(.unacceptable_hash, base_tags, " h=sha1;");
    try expectCrafted(.unacceptable_service, base_tags, " s=other;");
    try expectCrafted(.subdomain_not_allowed, base_tags ++ " i=@sub.example.com;", " t=s;");
    try expectCrafted(.none, base_tags ++ " i=@Example.COM;", " t=s;");

    const msg = try craft(base_tags, base_headers, "body\r\n", std.math.maxInt(usize));
    defer gpa.free(msg);
    try expectReason(.key_revoked, msg, "v=DKIM1; k=ed25519; p=");
    try expectReason(.wrong_key_type, msg, "v=DKIM1; p=AAAA");
    try expectReason(.wrong_key_type, msg, "v=DKIM1; k=x448; p=AAAA");
    try expectReason(.key_syntax_error, msg, "v=DKIM1; k=ed25519; p=AAAA");
    try expectReason(.key_syntax_error, msg, "v=DKIM2; p=AAAA");
    try expectReason(.key_syntax_error, msg, "not a record");
    const long: [4097]u8 = @splat('a');
    var zone: Zone = .{ .record = &long };
    var buf: [128]u8 = undefined;
    const testing_record = try edRecord(&buf, " t=y;");
    try testing.expect((try verifyOne(msg, testing_record, .{})).testing);
    zone.answer = .none;
    var v = try dkim.verify(gpa, msg, zone.lookup(), now, .{});
    try testing.expectEqual(dkim.Reason.no_key, v.results[0].reason);
    v.deinit();
    zone.answer = .temporary_failure;
    v = try dkim.verify(gpa, msg, zone.lookup(), now, .{});
    try testing.expectEqual(dkim.Reason.key_unavailable, v.results[0].reason);
    try testing.expectEqual(dkim.Status.tempfail, v.results[0].status);
    v.deinit();
}

test "a signature this module refuses to read further" {
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    const tail = "d=example.com; s=sel; h=from; bh=AAAA; b=AAAA\r\nFrom: a@example.com\r\n\r\n";
    for ([_]struct { []const u8, dkim.Reason }{
        .{ "v=2; a=ed25519-sha256; ", .unsupported_version },
        .{ "a=ed25519-sha256; ", .missing_tag },
        .{ "v=1; a=rsa-sha1; ", .weak_algorithm },
        .{ "v=1; a=rsa-sha512; ", .unsupported_algorithm },
        .{ "v=1; a=ed25519-sha256; c=nowsp; ", .unsupported_canonicalization },
        .{ "v=1; a=ed25519-sha256; c=relaxed/simple/simple; ", .unsupported_canonicalization },
        .{ "v=1; a=ed25519-sha256; ", .syntax_error }, // bh= is not 32 bytes
        .{ "v=1; a=ed25519-sha256; ;", .syntax_error },
    }) |c| {
        const msg = try std.mem.concat(gpa, u8, &.{ "DKIM-Signature: ", c[0], tail });
        defer gpa.free(msg);
        expectReason(c[1], msg, record) catch |err| {
            std.debug.print("{s}\n", .{c[0]});
            return err;
        };
    }
}

test "l=: appended text is refused unless the caller allows it" {
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    // the whole body is covered
    {
        const msg = try craft(base_tags ++ " l=6;", base_headers, "body\r\n", 6);
        defer gpa.free(msg);
        try expectReason(.none, msg, record);
        const longer = try std.mem.concat(gpa, u8, &.{ msg, "appended\r\n" });
        defer gpa.free(longer);
        try expectReason(.body_partly_unsigned, longer, record);
        const r = try verifyOne(longer, record, .{ .allow_unsigned_body = true });
        try testing.expectEqual(dkim.Status.pass, r.status);
        try testing.expectEqual(@as(?u64, 6), r.body_length_limit);
        try testing.expectEqual(@as(u64, 10), r.unsigned_body_bytes);
        try testing.expectEqual(@as(u64, 10), (try verifyOne(longer, record, .{})).unsigned_body_bytes);
    }
    // l=0 signs nothing
    {
        const msg = try craft(base_tags ++ " l=0;", base_headers, "body\r\n", 0);
        defer gpa.free(msg);
        try expectReason(.body_partly_unsigned, msg, record);
    }
    // l= past the body
    {
        const msg = try craft(base_tags ++ " l=7;", base_headers, "body\r\n", 7);
        defer gpa.free(msg);
        try expectReason(.body_length_exceeds_body, msg, record);
        const huge = try craft(base_tags ++ " l=9999999999999999999999999999;", base_headers, "body\r\n", 7);
        defer gpa.free(huge);
        try expectReason(.body_length_exceeds_body, huge, record);
    }
}

test "a key under 1024 bits is not used" {
    const msg = "DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=sel; h=from; c=relaxed/relaxed;" ++
        " bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA\r\nFrom: a@example.com\r\n\r\n";
    try expectReason(.key_too_small, msg, small_key_record);
}

test "several signatures in one pass, and the limit on their number" {
    const pair = try edPair();
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    var options = edOptions(&pair);
    const first = try signed(message, options);
    defer gpa.free(first);
    options.body_canonicalization = .simple;
    options.headers = &.{ "From", "DKIM-Signature" };
    const second = try signed(first, options);
    defer gpa.free(second);
    var zone: Zone = .{ .record = record };
    {
        var v = try dkim.verify(gpa, second, zone.lookup(), now, .{});
        defer v.deinit();
        try testing.expectEqual(@as(usize, 2), v.results.len);
        for (v.results, 0..) |r, i| {
            try testing.expectEqual(dkim.Reason.none, r.reason);
            try testing.expectEqual(i, r.header_index);
        }
    }
    var v = try dkim.verify(gpa, second, zone.lookup(), now, .{ .max_signatures = 1 });
    defer v.deinit();
    try testing.expectEqual(@as(usize, 1), v.results.len);
    try testing.expectEqual(@as(usize, 1), v.signatures_ignored);
    var none = try dkim.verify(gpa, message, zone.lookup(), now, .{});
    defer none.deinit();
    try testing.expectEqual(@as(usize, 0), none.results.len);
}

test "what the signer refuses" {
    const pair = try edPair();
    const good = edOptions(&pair);
    var o = good;
    o.domain = "exa mple.com";
    try testing.expectError(error.InvalidDomain, dkim.Signer.init(gpa, o));
    o = good;
    o.selector = "";
    try testing.expectError(error.InvalidSelector, dkim.Signer.init(gpa, o));
    o = good;
    o.identity = "a@example.org";
    try testing.expectError(error.InvalidIdentity, dkim.Signer.init(gpa, o));
    o = good;
    o.headers = &.{"Subject"};
    o.oversign = &.{};
    try testing.expectError(error.FromNotSigned, dkim.Signer.init(gpa, o));
    o = good;
    o.headers = &.{ "From", "a:b" };
    try testing.expectError(error.InvalidHeaderName, dkim.Signer.init(gpa, o));
    o = good;
    o.expires_after = 0;
    try testing.expectError(error.InvalidExpiration, dkim.Signer.init(gpa, o));

    var small: rsa.SecretKey = undefined;
    try rsa.SecretKey.fromPem(&small, @embedFile("testdata_rfc8463_key.pem"));
    defer small.deinit();
    o = good;
    o.key = .{ .rsa = .{ .secret = &small, .blinding = .none } };
    try testing.expectError(error.KeyTooSmall, dkim.Signer.init(gpa, o));

    try testing.expectError(error.MissingFrom, dkim.sign(gpa, "Subject: x\r\n\r\n", good, now));
    for ([_][]const u8{ "From: a\n\r\n", "From: a\r\n\r\nx\ny", "From: a\r\n\r\nx\ry", "From: a\r\n\r\nx\r" }) |bad|
        try testing.expectError(error.BareLineBreak, dkim.sign(gpa, bad, good, now));
    try testing.expectError(error.InvalidTime, dkim.sign(gpa, "From: a\r\n", good, 1_000_000_000_000));
    o = good;
    o.max_header_bytes = 8;
    try testing.expectError(error.HeaderTooLarge, dkim.sign(gpa, message, o, now));
}

test "allocation failures leave nothing behind" {
    const pair = try edPair();
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    const msg = try signed(message, edOptions(&pair));
    defer gpa.free(msg);
    const Run = struct {
        fn run(a: Allocator, signed_msg: []const u8, rec: []const u8, key: *const Ed25519.KeyPair) !void {
            var sig = try dkim.sign(a, message, edOptions(key), now);
            sig.deinit();
            var zone: Zone = .{ .record = rec };
            var v = try dkim.verify(a, signed_msg, zone.lookup(), now, .{});
            defer v.deinit();
            try testing.expectEqual(dkim.Status.pass, v.results[0].status);
        }
    };
    try testing.checkAllAllocationFailures(gpa, Run.run, .{ msg, record, &pair });
}

/// `message` with a field of `format` above it, signed by the Ed25519 key.
fn signedAs(format: dkim.Format, instance: u32, options: dkim.SignOptions) ![]u8 {
    var s: dkim.Signer = try .init(gpa, options);
    defer s.deinit();
    s.format = format;
    s.instance = instance;
    try s.update(message);
    var sig = try s.finish(now);
    defer sig.deinit();
    return std.mem.concat(gpa, u8, &.{ sig.field, message });
}

fn checkedAs(format: dkim.Format, msg: []const u8, record: []const u8) !dkim.Verification {
    var zone: Zone = .{ .record = record };
    var v: dkim.Verifier = .init(gpa, .{});
    defer v.deinit();
    v.format = format;
    try v.update(msg);
    return v.finish(zone.lookup(), now);
}

test "a signature of one format is none for the other" {
    const pair = try edPair();
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, "");
    for ([_]dkim.Format{ .dkim, .arc_message }, [_]dkim.Format{ .arc_message, .dkim }) |format, other| {
        const msg = try signedAs(format, 7, edOptions(&pair));
        defer gpa.free(msg);
        try testing.expect(std.mem.startsWith(u8, msg, format.fieldName()));
        const rest = msg[format.fieldName().len + 1 ..];
        const names = switch (format) {
            .dkim => [_][]const u8{ "DKIM-Signature:", "dkim-signature:", "DKIM-SIGNATURE \t:", "DKIM-Signature:\r\n " },
            .arc_message => [_][]const u8{ "ARC-Message-Signature:", "arc-message-signature:", "ARC-MESSAGE-SIGNATURE \t:", "ARC-Message-Signature:\r\n " },
        };
        for (names) |name| {
            const written = try std.mem.concat(gpa, u8, &.{ name, rest });
            defer gpa.free(written);
            var own = try checkedAs(format, written, record);
            defer own.deinit();
            try testing.expectEqual(@as(usize, 1), own.results.len);
            try testing.expectEqual(dkim.Reason.none, own.results[0].reason);
            var foreign = try checkedAs(other, written, record);
            defer foreign.deinit();
            try testing.expectEqual(@as(usize, 0), foreign.results.len);
            // and under the other name it is refused
            const renamed = try std.mem.concat(gpa, u8, &.{ other.fieldName(), ":", rest });
            defer gpa.free(renamed);
            var taken = try checkedAs(other, renamed, record);
            defer taken.deinit();
            for (taken.results) |r| try testing.expect(r.status != .pass);
        }
    }
}

test "ARC-Message-Signature: what is checked, what is not" {
    const pair = try edPair();
    var buf: [128]u8 = undefined;
    const record = try edRecord(&buf, " t=s:y;");
    const first = try signedAs(.arc_message, 1, edOptions(&pair));
    defer gpa.free(first);
    const second = try signedAs(.arc_message, 2, edOptions(&pair));
    defer gpa.free(second);
    // of two, the one with the higher instance, wherever it stands
    const field = second[0 .. second.len - message.len];
    for ([_][]const u8{ field, "" }, [_][]const u8{ "", field }, [_]usize{ 0, 1 }) |above, below, index| {
        const one = first[0 .. first.len - message.len];
        const both = try std.mem.concat(gpa, u8, &.{ above, one, below, message });
        defer gpa.free(both);
        var v = try checkedAs(.arc_message, both, record);
        defer v.deinit();
        try testing.expectEqual(@as(usize, 1), v.results.len);
        try testing.expectEqual(index, v.results[0].header_index);
        try testing.expectEqual(dkim.Reason.none, v.results[0].reason);
        try testing.expectEqualStrings("", v.results[0].identity);
        try testing.expect(v.results[0].testing);
    }
    // hand-written fields: refused before any key is asked for
    const good = "i=1; a=ed25519-sha256; d=example.com; s=sel; h=from; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=AAAA";
    for ([_]struct { from: []const u8, to: []const u8, want: ?dkim.Reason }{
        .{ .from = "h=from", .to = "h=from:ARC-Seal", .want = .syntax_error },
        .{ .from = "h=from", .to = "h=from:a b", .want = .syntax_error },
        .{ .from = "h=from; ", .to = "", .want = .missing_tag },
        // no tag list, no instance: not taken at all
        .{ .from = "b=AAAA", .to = "b=AAAA; b=AAAA", .want = null },
        .{ .from = "i=1", .to = "i=0", .want = null },
        .{ .from = "i=1; ", .to = "", .want = null },
        .{ .from = "b=AAAA", .to = "b=AAAA; x=1", .want = .expired },
        .{ .from = "b=AAAA", .to = "b=AAAA; t=", .want = .syntax_error },
        .{ .from = "b=AAAA", .to = "b=AAAA; l=99999", .want = .body_length_exceeds_body },
        .{ .from = "b=AAAA", .to = "b=AAAA; q=x", .want = .unsupported_query_method },
        // not refused for these: the body hash is what is wrong
        .{ .from = "h=from", .to = "h=", .want = .body_hash_mismatch },
        .{ .from = "h=from", .to = "h=from::to", .want = .body_hash_mismatch },
        .{ .from = "i=1;", .to = "i=1; v=9;", .want = .body_hash_mismatch },
    }) |c| {
        const value = try std.mem.replaceOwned(u8, gpa, good, c.from, c.to);
        defer gpa.free(value);
        const msg = try std.mem.concat(gpa, u8, &.{ "ARC-Message-Signature: ", value, "\r\n", message });
        defer gpa.free(msg);
        var v = try checkedAs(.arc_message, msg, record);
        defer v.deinit();
        errdefer std.debug.print("{s}\n", .{value});
        try testing.expectEqual(c.want, if (v.results.len > 0) v.results[0].reason else null);
    }
    // a From field added above a signed one
    const added = try std.mem.concat(gpa, u8, &.{ "From: x@evil.test\r\n", first });
    defer gpa.free(added);
    var options = edOptions(&pair);
    options.oversign = &.{};
    const single = try signedAs(.arc_message, 1, options);
    defer gpa.free(single);
    const forged = try std.mem.concat(gpa, u8, &.{ "From: x@evil.test\r\n", single });
    defer gpa.free(forged);
    for ([_][]const u8{ added, forged }, [_]dkim.Reason{ .signature_mismatch, .from_unsigned_instance }) |msg, want| {
        var v = try checkedAs(.arc_message, msg, record);
        defer v.deinit();
        try testing.expectEqual(want, v.results[0].reason);
    }
}

test "Result.signature is the b= value without its folds" {
    const pair = try edPair();
    var buf: [256]u8 = undefined;
    const full = try signed(message, edOptions(&pair));
    defer gpa.free(full);
    var zone: Zone = .{ .record = try edRecord(&buf, "") };
    var v = try dkim.verify(gpa, full, zone.lookup(), now, .{});
    defer v.deinit();
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(gpa);
    const at = std.mem.find(u8, full, "b=").? + 2;
    for (full[at..std.mem.find(u8, full, "Received:").?]) |c| {
        if (c != ' ' and c != '\r' and c != '\n') try b.append(gpa, c);
    }
    try testing.expectEqualStrings(b.items, v.results[0].signature);
    try testing.expectEqualStrings("example.com", v.results[0].domain_ascii);
}

test "internationalized names: written as U-labels, asked for as A-labels" {
    const pair = try edPair();
    var options: dkim.SignOptions = .{ .domain = "b\xc3\xbccher.example", .selector = "s\xc3\xa9l", .key = .{ .ed25519 = &pair }, .identity = "j\xc3\xb6@post.b\xc3\xbccher.example" };
    try testing.expectError(error.InvalidDomain, dkim.sign(gpa, message, options, now));
    options.idna = dkim.idnaToAscii;
    const full = try signed(message, options);
    defer gpa.free(full);
    try testing.expect(std.mem.find(u8, full, "d=b\xc3\xbccher.example;") != null);

    var buf: [256]u8 = undefined;
    var zone: Zone = .{ .record = try edRecord(&buf, "") };
    var v = try dkim.verify(gpa, full, zone.lookup(), now, .{ .idna = dkim.idnaToAscii });
    defer v.deinit();
    const r = v.results[0];
    try testing.expectEqual(dkim.Reason.none, r.reason);
    try testing.expectEqualStrings("b\xc3\xbccher.example", r.domain);
    try testing.expectEqualStrings("xn--bcher-kva.example", r.domain_ascii);
    try testing.expectEqualStrings("xn--sl-bja._domainkey.xn--bcher-kva.example", zone.asked[0..zone.asked_len]);
    try testing.expectEqualStrings("j\xc3\xb6@post.b\xc3\xbccher.example", r.identity);
    // the default: refused as before, and nothing is asked
    zone.asked_len = 0;
    try expectReason(.syntax_error, full, zone.record);
    // `i=` may still be in A-labels (RFC 8616 §5), `t=s` then holds it against `d=`
    var mixed = options;
    mixed.identity = "a@xn--bcher-kva.example";
    const other = try signed(message, mixed);
    defer gpa.free(other);
    var strict_buf: [256]u8 = undefined;
    const got = try verifyOne(other, try edRecord(&strict_buf, " t=s;"), .{ .idna = dkim.idnaToAscii });
    try testing.expectEqual(dkim.Reason.none, got.reason);
    mixed.identity = "a@b\xc3\xbccher.test";
    try testing.expectError(error.InvalidIdentity, dkim.sign(gpa, message, mixed, now));

    // hostile names: never a question
    for ([_][]const u8{ "\xff.example", "\xc3\xbc..example", "\xc3\xbc/x.example", "\xc3\xbc" ++ @as([300]u8, @splat('a')) ++ ".example" }) |name| {
        const msg = try std.mem.concat(gpa, u8, &.{ "DKIM-Signature: v=1; a=ed25519-sha256; d=", name, "; s=sel; h=from; bh=AAAA; b=AAAA\r\n", message });
        defer gpa.free(msg);
        var none = try dkim.verify(gpa, msg, zone.lookup(), now, .{ .idna = dkim.idnaToAscii });
        defer none.deinit();
        try testing.expectEqual(dkim.Reason.syntax_error, none.results[0].reason);
        try testing.expectEqual(@as(usize, 0), zone.asked_len);
    }
}

test "z=: a fold inside an escape is read back" {
    const pair = try edPair();
    var options = edOptions(&pair);
    options.copied_headers = &.{"X-Odd"};
    const odd: [300]u8 = @splat(';');
    const full = try signed("X-Odd: " ++ odd ++ "\r\n" ++ message, options);
    defer gpa.free(full);
    var list: @import("tags.zig").List = .{};
    const end = std.mem.find(u8, full, "\r\nX-Odd: ").?;
    try @import("tags.zig").parse(&list, full["DKIM-Signature:".len..end]);
    const copy = list.get("z").?.value;
    try testing.expect(std.mem.find(u8, copy, "=\r\n") != null or std.mem.find(u8, copy, "=3\r\n") != null);
    var out: [512]u8 = undefined;
    try testing.expectEqualStrings("X-Odd: " ++ odd, try @import("tags.zig").qpDecode(copy, &out));
}

test "Signer.init: out of memory is not a bad name" {
    const pair = try edPair();
    var o = edOptions(&pair);
    o.idna = dkim.idnaToAscii;
    o.domain = "b\xc3\xbccher.example";
    o.identity = null;
    var s = try dkim.Signer.init(gpa, o);
    s.deinit();
    try testing.expectError(error.OutOfMemory, dkim.Signer.init(testing.failing_allocator, o));
}

test "z=: the copied fields are encoded, bounded and not used in verification" {
    const pair = try edPair();
    var options = edOptions(&pair);
    options.copied_headers = &.{ "Subject", "received", "Missing" };
    const full = try signed(message, options);
    defer gpa.free(full);
    var lines = std.mem.splitSequence(u8, full, "\r\n");
    while (lines.next()) |line| try testing.expect(line.len <= 78);
    var it = std.mem.splitSequence(u8, full, "Received: by one");
    var list: @import("tags.zig").List = .{};
    const field = it.first();
    try @import("tags.zig").parse(&list, field["DKIM-Signature:".len .. field.len - 2]);
    var out: [512]u8 = undefined;
    var items = std.mem.splitScalar(u8, list.get("z").?.value, '|');
    var copies: [3][]const u8 = undefined;
    var n: usize = 0;
    var used: usize = 0;
    while (items.next()) |item| : (n += 1) {
        copies[n] = try @import("tags.zig").qpDecode(item, out[used..]);
        used += copies[n].len;
    }
    try testing.expectEqual(@as(usize, 3), n);
    try testing.expectEqualStrings("Received: by one", copies[0]);
    try testing.expectEqualStrings("Received: by two", copies[1]);
    try testing.expectEqualStrings("Subject:  Is \t dinner\r\n\tready?  ", copies[2]);
    // a copy of a field that is not signed: the field may change, the signature holds
    var buf: [256]u8 = undefined;
    const record = try edRecord(&buf, "");
    const changed = try std.mem.replaceOwned(u8, gpa, full, "Received: by two\r\n", "Received: by nobody\r\n");
    defer gpa.free(changed);
    try expectReason(.none, changed, record);
    options.max_copied_bytes = 16;
    try testing.expectError(error.CopiedHeadersTooLarge, dkim.sign(gpa, message, options, now));
    options.copied_headers = &.{"a b"};
    try testing.expectError(error.InvalidHeaderName, dkim.sign(gpa, message, options, now));
}
