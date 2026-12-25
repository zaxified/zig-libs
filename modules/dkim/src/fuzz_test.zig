// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses (`DKIM_FUZZ=<runs>[,<seed>]`, testkit's driver; harness names
//! `dkim-tags` and `dkim-message`).
//!
//! `dkim-tags`: tag lists and key records from random pieces. Every value the parser gives
//! lies in the text, and its raw range is followed by `;` or the end.
//!
//! `dkim-message`: a message from random pieces (header lines, a hostile `DKIM-Signature`,
//! line ends of every kind in the body).
//!   - the verdicts do not depend on how the message is cut into pieces;
//!   - what the signer accepts, the verifier passes, and the signature does not depend on the
//!     cut either.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const dkim = @import("root.zig");
const tags = @import("tags.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum {
    tags_ok,
    tags_refused,
    record_ok,
    message_refused,
    no_signature,
    refused_signature,
    reached_key,
    reached_body,
    signed,
};

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const Ed25519 = std.crypto.sign.Ed25519;
const now: u64 = 1_800_000_000;

const tag_pieces = [_][]const u8{
    "v",   "1", "DKIM1", "k",  "p",    "rsa",   "ed25519", "h",    "sha256",  "s",      "email", "*",  "t",  "y", ":",
    "=",   ";", " ",     "\t", "\r\n", "\r\n ", "AAAA",    "==",   "=3B",     "a",      "b",     "bh", "d",  "i", "l",
    "x",   "q", "c",     "@",  ".",    "from",  "dns/txt", "\x80", "relaxed", "simple", "/",     "_",  "99", "0", "p=AAAA",
    "v=1",
};

fn pieces(comptime S: type, src: *S, w: *std.Io.Writer, comptime list: []const []const u8, max: usize) void {
    for (0..src.index(max)) |_| w.writeAll(list[src.index(list.len)]) catch return;
}

pub fn fuzzTags(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&raw);
    pieces(S, src, &w, &tag_pieces, 24);
    const text = w.buffered();
    var list: tags.List = .{};
    if (tags.parse(&list, text)) {
        mark(.tags_ok);
        for (list.items[0..list.len]) |t| {
            if (t.raw_start > t.raw_end or t.raw_end > text.len) return error.BadRange;
            if (t.raw_end < text.len and text[t.raw_end] != ';') return error.BadRange;
            if (!std.mem.eql(u8, t.value, tags.trimFws(text[t.raw_start..t.raw_end]))) return error.BadValue;
            var out: [256]u8 = undefined;
            if (tags.base64Decode(t.value, &out)) |_| {} else |_| {}
            if (tags.qpDecode(t.value, &out)) |_| {} else |_| {}
        }
    } else |_| mark(.tags_refused);
    var record: dkim.KeyRecord = undefined;
    if (dkim.KeyRecord.parse(&record, text)) {
        mark(.record_ok);
        if (record.key_len > record.key_buf.len) return error.BadLength;
    } else |_| {}
}

const header_pieces = [_][]const u8{
    "From: a@example.com\r\n", "Subject: x\r\n",          "To:\tb \r\n\t c  \r\n", "from : d@example.org\r\n",
    "X-Empty:\r\n",            "DKIM-Signature: v=1\r\n", " folded\r\n",           "bad line\r\n",
    "A: b\n",                  "Subject: again\r\n",      "Date: now\r\n",         "Cc: \x80\x00\r\n",
};

const sig_pieces = [_][]const u8{
    "d=b\xc3\xbccher.example;",                          "s=\xc3\xa9;",        "i=@b\xc3\xbccher.example;", "\xc3",             "z=From:a|b;",
    " v=1;",                                             " a=ed25519-sha256;", " a=rsa-sha256;",            " a=rsa-sha1;",     " c=relaxed/relaxed;",
    " c=simple/simple;",                                 " d=example.com;",    " s=sel;",                   " h=from:subject;", " h=From : To : From;",
    " i=@a.example.com;",                                " i=@example.org;",   " l=0;",                     " l=3;",            " l=99999999999999999999999;",
    " x=1;",                                             " t=1;",              " q=dns/txt;",               " q=x;",            "\r\n ",
    " bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=;", " b=AAAA",            " b=;",                      ";",                " zz=q;",
    " d=a b;",
};

const body_pieces = [_][]const u8{ "a", "bc", " ", "\t", "\r\n", "\r\n", "\r", "\n", "  \r\n", "\r\n\r\n", ".", "x y" };

/// A key record every signature of the harness is checked against.
fn lookup(context: ?*anyopaque, _: []const u8, buf: []u8) dkim.Answer {
    const pair: *const Ed25519.KeyPair = @ptrCast(@alignCast(context.?));
    var b64: [44]u8 = undefined;
    const text = std.mem.print(buf, "v=DKIM1; k=ed25519; p={s}", .{std.base64.standard.Encoder.encode(&b64, &pair.public_key.toBytes())}) catch return .none;
    return .{ .record = text };
}

fn verifyCut(comptime S: type, src: *S, gpa: std.mem.Allocator, msg: []const u8, look: dkim.Lookup) !dkim.Verification {
    var v: dkim.Verifier = .init(gpa, .{ .max_header_bytes = 2048, .max_header_fields = 32, .max_signatures = 3, .idna = dkim.idnaToAscii });
    defer v.deinit();
    var rest = msg;
    while (rest.len > 0) {
        const n = 1 + src.index(@min(rest.len, 40));
        try v.update(rest[0..n]);
        rest = rest[n..];
    }
    return v.finish(look, now);
}

pub fn fuzzMessage(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const pair = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(7)));
    const look: dkim.Lookup = .{ .context = @constCast(&pair), .lookupFn = lookup };
    var raw: [3072]u8 = undefined;
    var w: std.Io.Writer = .fixed(&raw);
    const sign_it = src.index(4) == 0;
    if (!sign_it) {
        for (0..src.index(3)) |_| {
            w.writeAll("DKIM-Signature:") catch {};
            if (src.index(2) == 0) {
                // every tag a signature needs, then hostile ones
                w.writeAll(" v=1; a=ed25519-sha256; d=example.com; s=sel; h=from;" ++
                    " bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; c=relaxed/relaxed; b=AAAA;") catch {};
                if (src.index(2) == 0) pieces(S, src, &w, &sig_pieces, 3);
            } else pieces(S, src, &w, &sig_pieces, 12);
            w.writeAll("\r\n") catch {};
        }
    }
    w.writeAll("From: a@example.com\r\n") catch {};
    if (sign_it) pieces(S, src, &w, header_pieces[0..5], 6) else pieces(S, src, &w, &header_pieces, 6);
    if (src.index(8) != 0) w.writeAll("\r\n") catch {};
    pieces(S, src, &w, &body_pieces, 40);
    const msg = w.buffered();

    if (sign_it) {
        const options: dkim.SignOptions = .{
            .domain = "example.com",
            .selector = "sel",
            .key = .{ .ed25519 = &pair },
            .header_canonicalization = if (src.index(2) == 0) .simple else .relaxed,
            .body_canonicalization = if (src.index(2) == 0) .simple else .relaxed,
        };
        var whole = dkim.sign(gpa, msg, options, now) catch |err| switch (err) {
            error.BareLineBreak, error.MalformedHeader => return mark(.message_refused),
            else => return err,
        };
        defer whole.deinit();
        var s: dkim.Signer = try .init(gpa, options);
        defer s.deinit();
        var rest = msg;
        while (rest.len > 0) {
            const n = 1 + src.index(@min(rest.len, 40));
            try s.update(rest[0..n]);
            rest = rest[n..];
        }
        var cut = try s.finish(now);
        defer cut.deinit();
        if (!std.mem.eql(u8, whole.field, cut.field)) return error.CutChangesSignature;
        const full = try std.mem.concat(gpa, u8, &.{ whole.field, msg });
        defer gpa.free(full);
        var v = try verifyCut(S, src, gpa, full, look);
        defer v.deinit();
        if (v.results[0].status != .pass) return error.OwnSignatureRefused;
        return mark(.signed);
    }

    var one = dkim.verify(gpa, msg, look, now, .{ .max_header_bytes = 2048, .max_header_fields = 32, .max_signatures = 3, .idna = dkim.idnaToAscii }) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {
            if (verifyCut(S, src, gpa, msg, look)) |v| {
                var owned = v;
                owned.deinit();
                return error.CutAccepts;
            } else |other| if (other != err) return error.CutChangesError;
            return mark(.message_refused);
        },
    };
    defer one.deinit();
    var two = try verifyCut(S, src, gpa, msg, look);
    defer two.deinit();
    if (one.results.len != two.results.len or one.from_fields != two.from_fields) return error.CutChangesResult;
    if (one.results.len == 0) mark(.no_signature);
    for (one.results, two.results) |a, b| {
        if (a.reason != b.reason or a.status != b.status or a.unsigned_body_bytes != b.unsigned_body_bytes) return error.CutChangesResult;
        if ((a.status == .pass) != (a.reason == .none)) return error.BadStatus;
        switch (a.reason) {
            .none => return error.ForgedPass,
            .body_hash_mismatch => mark(.reached_body),
            .signature_mismatch, .body_length_exceeds_body => mark(.reached_key),
            else => mark(.refused_signature),
        }
    }
}

fn fuzzTagsSmith(_: void, smith: *testing.Smith) !void {
    try fuzzTags(testing.Smith, smith, testing.allocator);
}

fn fuzzMessageSmith(_: void, smith: *testing.Smith) !void {
    try fuzzMessage(testing.Smith, smith, testing.allocator);
}

test "fuzz: tag lists and key records" {
    try testing.fuzz({}, fuzzTagsSmith, .{});
}

test "fuzz: messages" {
    try testing.fuzz({}, fuzzMessageSmith, .{});
}

test "fuzz driver: DKIM_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ fuzzTags, .{ .prefix = "DKIM_FUZZ", .name = "dkim-tags" } },
        .{ fuzzMessage, .{ .prefix = "DKIM_FUZZ", .name = "dkim-message" } },
    });
}

test "fuzz harness: 1500 seeds reach every label" {
    counts = @splat(0);
    for (0..1500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        inline for (.{ fuzzTags, fuzzMessage }) |f| f(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
