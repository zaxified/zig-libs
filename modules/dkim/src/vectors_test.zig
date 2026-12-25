// SPDX-License-Identifier: MIT

//! Published vectors: the signed message and keys of RFC 8463 appendix A, and the RFC 6376
//! appendix A message with the key of its appendix C.

const std = @import("std");
const testing = std.testing;
const rsa = @import("rsa");
const ct25519 = @import("ct25519");
const dkim = @import("root.zig");
const header = @import("header.zig");
const canon = @import("canon.zig");

const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

const rfc8463_message = @embedFile("testdata_rfc8463.eml");
const rfc8463_rsa_pem = @embedFile("testdata_rfc8463_key.pem");
/// The Ed25519 secret key of RFC 8463 A.1 (RFC 8032 §7.1 test 1), base64.
const rfc8463_seed = "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A=";

const rfc8463_ed_record = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
const rfc8463_rsa_record = "v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDkHlOQoBTzWRiGs5V6NpP3idY6Wk08a5qhdR6wy5bdOKb2jLQi" ++
    "Y/J16JYi0Qvx/byYzCNb3W91y3FutACDfzwQ/BC/e/8uBsCR+yz1Lxj+PL6lHvqMKrM3rG4hstT5QjvHO9PzoxZyVYLzBfO2EeC3Ip3G+2kryOTIKT+l/K4w3QIDAQAB";

fn lookup8463(_: ?*anyopaque, name: []const u8, _: []u8) dkim.Answer {
    if (std.mem.eql(u8, name, "brisbane._domainkey.football.example.com")) return .{ .record = rfc8463_ed_record };
    if (std.mem.eql(u8, name, "test._domainkey.football.example.com")) return .{ .record = rfc8463_rsa_record };
    return .none;
}

test "RFC 8463 appendix A: both signatures verify" {
    var v = try dkim.verify(testing.allocator, rfc8463_message, .{ .lookupFn = lookup8463 }, 1_528_637_909, .{});
    defer v.deinit();
    try testing.expectEqual(@as(usize, 2), v.results.len);
    for (v.results) |r| {
        try testing.expectEqual(dkim.Reason.none, r.reason);
        try testing.expectEqual(dkim.Status.pass, r.status);
        try testing.expectEqualStrings("football.example.com", r.domain);
        try testing.expectEqualStrings("@football.example.com", r.identity);
        try testing.expectEqual(@as(?u64, 1_528_637_909), r.timestamp);
        try testing.expectEqual(@as(usize, 8), r.signed_headers.len);
        try testing.expectEqual(dkim.Canonicalization.relaxed, r.body_canonicalization);
    }
    try testing.expectEqual(dkim.Algorithm.ed25519_sha256, v.results[0].algorithm.?);
    try testing.expectEqual(dkim.Algorithm.rsa_sha256, v.results[1].algorithm.?);
    try testing.expectEqualStrings(" Joe SixPack <joe@football.example.com>", v.from.?);
    try testing.expectEqual(@as(usize, 1), v.from_fields);
}

test "RFC 8463 appendix A: a changed body and a changed signed field fail" {
    const gpa = testing.allocator;
    const Case = struct { from: []const u8, to: []const u8, want: dkim.Reason };
    for ([_]Case{
        .{ .from = "hungry", .to = "Hungry", .want = .body_hash_mismatch },
        .{ .from = "dinner ready", .to = "lunch ready", .want = .signature_mismatch },
    }) |c| {
        const changed = try std.mem.replaceOwned(u8, gpa, rfc8463_message, c.from, c.to);
        defer gpa.free(changed);
        var v = try dkim.verify(gpa, changed, .{ .lookupFn = lookup8463 }, 1_528_637_909, .{});
        defer v.deinit();
        for (v.results) |r| {
            try testing.expectEqual(c.want, r.reason);
            try testing.expectEqual(dkim.Status.permfail, r.status);
        }
    }
}

/// The header data of the `index`th field of the RFC 8463 message, as it was signed.
fn signedData(gpa: std.mem.Allocator, index: usize, out: *std.ArrayList(u8), want: *std.ArrayList(u8)) !void {
    var head: header.Head = .{};
    defer head.deinit(gpa);
    _ = (try head.feed(gpa, .{ .max_bytes = 4096, .max_fields = 20 }, rfc8463_message)).?;
    const field = head.fields.items[index].raw;
    const b = std.mem.find(u8, field, " b=").? + 3;
    var used: [20]bool = @splat(false);
    const names = [_][]const u8{ "from", "to", "subject", "date", "message-id", "from", "subject", "date" };
    try header.appendSigned(out, gpa, .relaxed, head.fields.items, &names, used[0..head.fields.items.len], index);
    try canon.appendHeader(out, gpa, .relaxed, field[0..b]);
    out.items.len -= 2;
    for (field[b..]) |c| if (!std.ascii.isWhitespace(c)) try want.append(gpa, c);
}

test "RFC 8463 appendix A: signing the same data with the secret keys gives the same b=" {
    const gpa = testing.allocator;
    var encoded: [512]u8 = undefined;
    {
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(gpa);
        var want: std.ArrayList(u8) = .empty;
        defer want.deinit(gpa);
        try signedData(gpa, 0, &data, &want);
        var seed: [32]u8 = undefined;
        try std.base64.standard.Decoder.decode(&seed, rfc8463_seed);
        const pair = try Ed25519.KeyPair.generateDeterministic(seed);
        var digest: [32]u8 = undefined;
        Sha256.hash(data.items, &digest, .{});
        const sig = try ct25519.signEd25519(&pair, &digest, null);
        try testing.expectEqualStrings(want.items, std.base64.standard.Encoder.encode(&encoded, &sig.toBytes()));
    }
    {
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(gpa);
        var want: std.ArrayList(u8) = .empty;
        defer want.deinit(gpa);
        try signedData(gpa, 1, &data, &want);
        var sk: rsa.SecretKey = undefined;
        try rsa.SecretKey.fromPem(&sk, rfc8463_rsa_pem);
        defer sk.deinit();
        var raw: [rsa.max_modulus_len]u8 = undefined;
        const sig = try rsa.signPkcs1v15(&sk, Sha256, data.items, &raw);
        try testing.expectEqualStrings(want.items, std.base64.standard.Encoder.encode(&encoded, sig));
    }
}

// RFC 6376 appendix A.2. The RFC prints two spaces in "game.  Are" but its bh= is of the body
// with one (with c=simple the two differ); the text here is the one that was signed.
const rfc6376_message =
    \\DKIM-Signature: v=1; a=rsa-sha256; s=brisbane; d=example.com;
    \\      c=simple/simple; q=dns/txt; i=joe@football.example.com;
    \\      h=Received : From : To : Subject : Date : Message-ID;
    \\      bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
    \\      b=AuUoFEfDxTDkHlLXSZEpZj79LICEps6eda7W3deTVFOk4yAUoqOB
    \\      4nujc7YopdG5dWLSdNg6xNAZpOPr+kHxt1IrE+NahM6L/LbvaHut
    \\      KVdkLLkpVaVVQPzeRDI009SO2Il5Lu7rDNH6mZckBdrIx0orEtZV
    \\      4bmp/YzhwvcubU4=;
    \\Received: from client1.football.example.com  [192.0.2.1]
    \\      by submitserver.example.com with SUBMISSION;
    \\      Fri, 11 Jul 2003 21:01:54 -0700 (PDT)
    \\From: Joe SixPack <joe@football.example.com>
    \\To: Suzie Q <suzie@shopping.example.net>
    \\Subject: Is dinner ready?
    \\Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
    \\Message-ID: <20030712040037.46341.5F8J@football.example.com>
    \\
    \\Hi.
    \\
    \\We lost the game. Are you hungry yet?
    \\
    \\Joe.
    \\
;

const rfc6376_record = "v=DKIM1; p=MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDwIRP/UC3SBsEmGqZ9ZJW3/DkMoGeLnQg1fWn7/zYt" ++
    "IxN2SnFCjxOCKG9v3b4jYfcTNh5ijSsq631uBItLa7od+v/RtdC2UzJ1lWT947qR+Rcac2gbto/NMqJ0fzfVjH4OuKhitdY9tf6mcwGjaNBcWToIMmPSPDdQPNUYckcQ2QIDAQAB";

fn lookup6376(_: ?*anyopaque, name: []const u8, _: []u8) dkim.Answer {
    if (std.mem.eql(u8, name, "brisbane._domainkey.example.com")) return .{ .record = rfc6376_record };
    return .none;
}

test "RFC 6376 appendix A: the simple/simple rsa-sha256 signature verifies" {
    const gpa = testing.allocator;
    const msg = try std.mem.replaceOwned(u8, gpa, rfc6376_message, "\n", "\r\n");
    defer gpa.free(msg);
    var v = try dkim.verify(gpa, msg, .{ .lookupFn = lookup6376 }, 0, .{});
    defer v.deinit();
    try testing.expectEqual(@as(usize, 1), v.results.len);
    try testing.expectEqual(dkim.Reason.none, v.results[0].reason);
    try testing.expectEqualStrings("example.com", v.results[0].domain);
    try testing.expectEqualStrings("joe@football.example.com", v.results[0].identity);
}

// Signed by dkimpy 1.1.8 with `testdata_key2048.pem` and the Ed25519 seed 0x42…
// (`zig build interop-dkim -- --goldens`).
fn lookupGolden(context: ?*anyopaque, _: []const u8, _: []u8) dkim.Answer {
    return .{ .record = @as(*const []const u8, @ptrCast(@alignCast(context.?))).* };
}

test "messages signed by dkimpy verify" {
    const gpa = testing.allocator;
    var sk: rsa.SecretKey = undefined;
    try rsa.SecretKey.fromPem(&sk, @embedFile("testdata_key2048.pem"));
    defer sk.deinit();
    var der: [rsa.max_spki_der_len]u8 = undefined;
    var b64: [800]u8 = undefined;
    var rsa_buf: [900]u8 = undefined;
    const public = sk.publicKey();
    const rsa_record: []const u8 = try std.mem.print(&rsa_buf, "v=DKIM1; k=rsa; p={s}", .{
        std.base64.standard.Encoder.encode(&b64, try public.toSpkiDer(&der)),
    });
    const pair = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x42)));
    var ed_buf: [128]u8 = undefined;
    var pk: [44]u8 = undefined;
    const ed_record: []const u8 = try std.mem.print(&ed_buf, "v=DKIM1; k=ed25519; p={s}", .{
        std.base64.standard.Encoder.encode(&pk, &pair.public_key.toBytes()),
    });

    const goldens = [_]struct { []const u8, []const u8, dkim.Reason }{
        .{ @embedFile("testdata_dkimpy_rsa_relaxed.eml"), rsa_record, .none },
        .{ @embedFile("testdata_dkimpy_rsa_simple.eml"), rsa_record, .none },
        .{ @embedFile("testdata_dkimpy_ed_relaxed_simple.eml"), ed_record, .none },
        // l= over the whole body
        .{ @embedFile("testdata_dkimpy_ed_length.eml"), ed_record, .none },
    };
    for (goldens) |g| {
        var record = g[1];
        var v = try dkim.verify(gpa, g[0], .{ .context = @ptrCast(&record), .lookupFn = lookupGolden }, 2_000_000_000, .{});
        defer v.deinit();
        try testing.expectEqual(@as(usize, 1), v.results.len);
        try testing.expectEqual(g[2], v.results[0].reason);
    }
    // the l= golden really has one, and text appended to it is refused
    const with_length = goldens[3][0];
    try testing.expect(std.mem.find(u8, with_length, "l=") != null);
    const longer = try std.mem.concat(gpa, u8, &.{ with_length, "appended\r\n" });
    defer gpa.free(longer);
    var record = ed_record;
    var v = try dkim.verify(gpa, longer, .{ .context = @ptrCast(&record), .lookupFn = lookupGolden }, 2_000_000_000, .{});
    defer v.deinit();
    try testing.expectEqual(dkim.Reason.body_partly_unsigned, v.results[0].reason);
}
