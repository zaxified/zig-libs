// SPDX-License-Identifier: MIT

//! ARC against the ValiMail test suite, and chains sealed here.

const std = @import("std");
const testing = std.testing;
const dkim = @import("dkim");
const mailauth = @import("root.zig");
const arc = mailauth.arc;
const authres = mailauth.authres;
const gpa = testing.allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const now = 1_800_000_000;

const Key = struct { name: []const u8, text: []const u8 };
const Case = struct { name: []const u8, message: []const u8, cv: ?[]const u8 };
const Scenario = struct { description: []const u8, keys: []const Key, tests: []const Case };

const Zone = struct {
    keys: []const Key,
    questions: usize = 0,
    down: bool = false,

    fn ask(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const z: *Zone = @ptrCast(@alignCast(context.?));
        z.questions += 1;
        if (z.down) return .temporary_failure;
        for (z.keys) |k| if (std.ascii.eqlIgnoreCase(k.name, name)) {
            if (kind == .txt) out.txt(&.{k.text});
            return .records;
        };
        return .no_such_name;
    }

    fn verify(z: *Zone, message: []const u8) !arc.Result {
        return arc.verify(gpa, message, .{ .context = z, .lookupFn = ask }, now, .{});
    }
};

test "ValiMail suite" {
    const parsed = try std.json.parseFromSlice([]const Scenario, gpa, @embedFile("testdata/arc_suite.json"), .{});
    defer parsed.deinit();
    var cases: usize = 0;
    var failed: usize = 0;
    var from_unsigned: usize = 0;
    for (parsed.value) |s| for (s.tests) |t| {
        cases += 1;
        const message = try std.mem.replaceOwned(u8, gpa, t.message, "\n", "\r\n");
        defer gpa.free(message);
        var zone: Zone = .{ .keys = s.keys };
        var r = try zone.verify(message);
        defer r.deinit();
        try testing.expect(zone.questions <= arc.max_queries);
        try testing.expectEqual(r.status == .pass, r.sets.len > 0);
        if (r.status != .pass) try testing.expect(!r.from_signed);
        // A chain that passes without `From` in the newest message signature: anybody can add an
        // author to it, and the result says so.
        if (r.status == .pass and !r.from_signed) {
            from_unsigned += 1;
            const forged = try std.mem.concat(gpa, u8, &.{ "From: ceo@bank.example\r\n", message });
            defer gpa.free(forged);
            var f = try zone.verify(forged);
            defer f.deinit();
            try testing.expectEqual(arc.Status.pass, f.status);
            try testing.expect(!f.from_signed);
        }
        // Signed relaxed and without `c=`, as draft-andersen-arc-04 had it. RFC 8617 §4.1.2 takes
        // the meaning of the tag from RFC 6376, where the default is simple/simple.
        const draft_only = std.mem.eql(u8, t.name, "ams_fields_c_na");
        // left open by the suite: a chain that says that it failed
        const want = if (draft_only) "fail" else t.cv orelse "fail";
        if (std.mem.eql(u8, want, @tagName(r.status))) continue;
        failed += 1;
        std.debug.print("{s} / {s}: {t} ({t} at {d}, {t}), wanted {s}\n", .{ s.description, t.name, r.status, r.reason, r.instance, r.key_reason, want });
    };
    try testing.expectEqual(@as(usize, 0), failed);
    try testing.expectEqual(@as(usize, 187), cases);
    try testing.expect(from_unsigned > 0);
}

const start =
    "Received: from a by b\r\n" ++
    "DKIM-Signature: v=1; d=example.com\r\n" ++
    "From: Joe <joe@example.com>\r\n" ++
    "To: list@lists.example.org\r\n" ++
    "Subject: Is dinner ready?\r\n" ++
    "\r\n" ++
    "We lost the game.\r\n";

/// Servers on the way, each with a key of its own.
const Way = struct {
    pairs: [3]Ed25519.KeyPair,
    records: [3][128]u8,
    names: [3][64]u8,
    keys: [3]Key,

    fn init(w: *Way) !void {
        for (&w.pairs, &w.records, &w.names, &w.keys, 0..) |*pair, *record, *name, *key, i| {
            pair.* = try Ed25519.KeyPair.generateDeterministic(@splat(@intCast(i + 1)));
            var b64: [44]u8 = undefined;
            key.* = .{
                .name = try std.mem.print(name, "arc._domainkey.hop{d}.example", .{i}),
                .text = try std.mem.print(record, "v=DKIM1; k=ed25519; p={s}", .{std.base64.standard.Encoder.encode(&b64, &pair.public_key.toBytes())}),
            };
        }
    }

    fn options(w: *const Way, i: usize, received: arc.Status) arc.SealOptions {
        return .{ .domain = ([_][]const u8{ "hop0.example", "hop1.example", "hop2.example" })[i], .selector = "arc", .key = .{ .ed25519 = &w.pairs[i] }, .received = received };
    }

    fn verify(w: *const Way, message: []const u8) !arc.Result {
        var zone: Zone = .{ .keys = &w.keys };
        return zone.verify(message);
    }

    fn seal(w: *const Way, i: usize, message: []const u8, received: arc.Status) !arc.Sealed {
        var b: authres.Builder = try .init(gpa, w.options(i, .none).domain);
        defer b.deinit();
        try b.add(.{ .method = "spf", .result = "pass", .properties = &.{.{ .type = "smtp", .name = "mailfrom", .value = "example.com" }} });
        try b.add(.{ .method = "arc", .result = @tagName(received) });
        var f = try b.finish();
        defer f.deinit();
        return arc.seal(gpa, message, f, w.options(i, received), now);
    }

    /// Validates `message`, seals it as server `i` and frees it.
    fn hop(w: *const Way, i: usize, message: []u8) ![]u8 {
        defer gpa.free(message);
        var before = try w.verify(message);
        defer before.deinit();
        var sealed = try w.seal(i, message, before.status);
        defer sealed.deinit();
        return std.mem.concat(gpa, u8, &.{ sealed.fields, message });
    }
};

fn replaced(message: []const u8, from: []const u8, to: []const u8) ![]u8 {
    try testing.expect(std.mem.find(u8, message, from) != null);
    return std.mem.replaceOwned(u8, gpa, message, from, to);
}

test "three servers, one of them changes the message" {
    var w: Way = undefined;
    try w.init();
    var m = try w.hop(0, try gpa.dupe(u8, start));
    {
        const changed = try replaced(m, "Subject: Is", "Subject: [list] Is");
        gpa.free(m);
        m = changed;
    }
    // the message signature of the one before is broken by the change, before it seals anew
    {
        var r = try w.verify(m);
        defer r.deinit();
        try testing.expectEqual(arc.Reason.message_signature, r.reason);
        try testing.expectEqual(dkim.Reason.signature_mismatch, r.key_reason);
    }
    {
        var sealed = try w.seal(1, m, .pass); // it was `pass` when it came
        defer sealed.deinit();
        try testing.expectEqual(@as(u32, 2), sealed.instance);
        const next = try std.mem.concat(gpa, u8, &.{ sealed.fields, m });
        gpa.free(m);
        m = next;
    }
    m = try w.hop(2, m);
    defer gpa.free(m);
    var it = std.mem.splitSequence(u8, m, "\r\n");
    while (it.next()) |line| try testing.expect(line.len <= 80);
    var zone: Zone = .{ .keys = &w.keys };
    var r = try zone.verify(m);
    defer r.deinit();
    try testing.expectEqual(arc.Status.pass, r.status);
    try testing.expect(r.from_signed);
    try testing.expectEqual(@as(usize, 4), zone.questions);
    try testing.expectEqual(@as(usize, 3), r.sets.len);
    for (r.sets, 1.., [_][]const u8{ "hop0.example", "hop1.example", "hop2.example" }, [_][]const u8{ "none", "pass", "pass" }) |set, n, domain, status| {
        try testing.expectEqual(@as(u32, @intCast(n)), set.instance);
        try testing.expectEqualStrings(domain, set.domain);
        var p = try authres.parse(gpa, set.results);
        defer p.deinit();
        try testing.expectEqualStrings(domain, p.authserv_id);
        try testing.expectEqualStrings(status, p.entries[1].result);
    }

    // No byte of the ARC fields can be changed.
    const end = std.mem.find(u8, m, "Received:").?;
    var i: usize = 0;
    while (i < end) : (i += 11) {
        m[i] ^= 1;
        defer m[i] ^= 1;
        var changed = w.verify(m) catch continue; // no header section any more
        defer changed.deinit();
        errdefer std.debug.print("byte {d}: {c}\n", .{ i, m[i] });
        try testing.expect(changed.status != .pass);
    }
    // nor a set taken off, the newest or an older one
    const second = std.mem.findPos(u8, m, 10, "ARC-Seal:").?;
    const third = std.mem.findPos(u8, m, second + 10, "ARC-Seal:").?;
    var without = try w.verify(m[second..]);
    defer without.deinit();
    try testing.expectEqual(arc.Status.pass, without.status); // what the second server sent
    const gap = try std.mem.concat(gpa, u8, &.{ m[0..second], m[third..] });
    defer gpa.free(gap);
    var r2 = try w.verify(gap);
    defer r2.deinit();
    try testing.expectEqual(arc.Reason.incomplete_set, r2.reason);
    try testing.expectEqual(@as(u32, 2), r2.instance);
}

test "a broken chain is sealed alone and never extended" {
    var w: Way = undefined;
    try w.init();
    const good = try w.hop(0, try gpa.dupe(u8, start));
    defer gpa.free(good);
    const forged = try replaced(good, "smtp.mailfrom=example.com", "smtp.mailfrom=bank.example");
    defer gpa.free(forged);
    var r = try w.verify(forged);
    defer r.deinit();
    try testing.expectEqual(arc.Status.fail, r.status);
    try testing.expectEqual(arc.Reason.seal, r.reason);
    try testing.expectEqual(@as(u32, 1), r.instance);
    try testing.expectEqual(dkim.Reason.signature_mismatch, r.key_reason);

    var sealed = try w.seal(1, forged, .fail);
    defer sealed.deinit();
    try testing.expectEqual(@as(u32, 2), sealed.instance);
    try testing.expect(std.mem.find(u8, sealed.fields, " cv=fail;") != null);
    const marked = try std.mem.concat(gpa, u8, &.{ sealed.fields, forged });
    defer gpa.free(marked);
    var after = try w.verify(marked);
    defer after.deinit();
    try testing.expectEqual(arc.Reason.failed_before, after.reason);
    try testing.expectEqual(@as(u32, 2), after.instance);
    for ([_]arc.Status{ .none, .pass, .fail }) |received|
        try testing.expectError(error.AlreadyFailed, w.seal(2, marked, received));

    // The same seal over a message whose first set is another one: it covers its own set alone.
    var other = try w.seal(1, good, .fail);
    defer other.deinit();
    try testing.expectEqualStrings(sealed.fields, other.fields);
}

test "sealing: what is refused" {
    var w: Way = undefined;
    try w.init();
    try testing.expectError(error.ChainMismatch, w.seal(0, start, .pass));
    try testing.expectError(error.ChainMismatch, w.seal(0, start, .fail));
    const one = try w.hop(0, try gpa.dupe(u8, start));
    defer gpa.free(one);
    try testing.expectError(error.ChainMismatch, w.seal(1, one, .none));
    const unreadable = "ARC-Seal: x\r\n" ++ start;
    try testing.expectError(error.ChainMismatch, w.seal(1, unreadable, .none));
    try testing.expectError(error.ChainMismatch, w.seal(1, unreadable, .pass));
    var alone = try w.seal(1, unreadable, .fail);
    defer alone.deinit();
    try testing.expectEqual(@as(u32, 1), alone.instance);
    for ([_][]const u8{ "authentication-results", "ARC-Seal", "arc-message-signature", "ARC-Authentication-Results" }) |name| {
        var o = w.options(0, .none);
        o.headers = &.{ "From", name };
        try testing.expectError(error.InvalidHeaderName, arc.Sealer.init(gpa, o));
    }
}

test "fifty sets, not one more" {
    var w: Way = undefined;
    try w.init();
    var m = try gpa.dupe(u8, start);
    defer gpa.free(m);
    for (0..arc.max_sets) |i| {
        var sealed = try w.seal(i % 3, m, if (i == 0) .none else .pass);
        defer sealed.deinit();
        const next = try std.mem.concat(gpa, u8, &.{ sealed.fields, m });
        gpa.free(m);
        m = next;
    }
    var zone: Zone = .{ .keys = &w.keys };
    var r = try zone.verify(m);
    defer r.deinit();
    try testing.expectEqual(arc.Status.pass, r.status);
    try testing.expectEqual(@as(usize, arc.max_queries), zone.questions);
    try testing.expectError(error.TooManySets, w.seal(0, m, .pass));
    try testing.expectError(error.TooManySets, w.seal(0, m, .fail));
}

test "reasons" {
    var w: Way = undefined;
    try w.init();
    const one = try w.hop(0, try gpa.dupe(u8, start));
    defer gpa.free(one);
    for ([_]struct { from: []const u8, to: []const u8, reason: arc.Reason, instance: u32 = 0, key: dkim.Reason = .none }{
        .{ .from = "Results: i=1;", .to = "Results: i=51;", .reason = .syntax_error },
        .{ .from = "Results: i=1;", .to = "Results: i=0;", .reason = .syntax_error },
        .{ .from = "Results: i=1;", .to = "Results: i=001;", .reason = .syntax_error },
        .{ .from = "Results: i=1;", .to = "Results: i=1", .reason = .syntax_error },
        .{ .from = "Results: i=1;", .to = "Results: I=1;", .reason = .syntax_error },
        // comments around the position: read, and then the seal no longer fits
        .{ .from = "Results: i=1;", .to = "Results: (a) i (b;) = (c) 1 (d);", .reason = .seal, .instance = 1, .key = .signature_mismatch },
        .{ .from = "ARC-Seal: i=1;", .to = "ARC-Seal: i= (c) 1 (d (e));", .reason = .seal, .instance = 1, .key = .signature_mismatch },
        .{ .from = "ARC-Message-Signature: i=1;", .to = "ARC-Message-Signature: i=1 (c);", .reason = .message_signature, .instance = 1, .key = .signature_mismatch },
        .{ .from = "Results: i=1;", .to = "Results: i=2;", .reason = .incomplete_set, .instance = 1 },
        .{ .from = "Received:", .to = "ARC-Authentication-Results: i=1; x; none\r\nReceived:", .reason = .duplicate_field, .instance = 1 },
        .{ .from = "cv=none", .to = "cv=pass", .reason = .wrong_chain_status, .instance = 1 },
        .{ .from = "cv=none", .to = "cv=maybe", .reason = .syntax_error, .instance = 1 },
        .{ .from = "cv=none", .to = "cv=fail", .reason = .failed_before, .instance = 1 },
        .{ .from = "cv=none", .to = "cv=none; h=from", .reason = .syntax_error, .instance = 1 },
        .{ .from = "We lost", .to = "We won", .reason = .message_signature, .instance = 1, .key = .body_hash_mismatch },
        .{ .from = "d=hop0.example", .to = "d=hop9.example", .reason = .message_signature, .instance = 1, .key = .no_key },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c.to});
        const m = try replaced(one, c.from, c.to);
        defer gpa.free(m);
        var r = try w.verify(m);
        defer r.deinit();
        try testing.expectEqual(c.reason, r.reason);
        try testing.expectEqual(c.instance, r.instance);
        try testing.expectEqual(c.key, r.key_reason);
        try testing.expectEqual(arc.Status.fail, r.status);

        var b: authres.Builder = try .init(gpa, "mx.example");
        defer b.deinit();
        try b.addArc(&r, null);
        var f = try b.finish();
        defer f.deinit();
        try testing.expect(std.mem.find(u8, f.field, "arc=fail reason=") != null);
    }
    var none = try w.verify(start);
    defer none.deinit();
    try testing.expectEqual(arc.Reason.no_chain, none.reason);
    try testing.expectEqual(arc.Status.none, none.status);
    var zone: Zone = .{ .keys = &w.keys, .down = true };
    var down = try zone.verify(one);
    defer down.deinit();
    try testing.expectEqual(arc.Status.fail, down.status);
    try testing.expectEqual(dkim.Reason.key_unavailable, down.key_reason);
    // in pieces
    var v: arc.Verifier = .init(gpa, .{});
    defer v.deinit();
    for (0..one.len) |i| try v.update(one[i..][0..1]);
    zone.down = false;
    var pieces = try v.finish(.{ .context = &zone, .lookupFn = Zone.ask }, now);
    defer pieces.deinit();
    try testing.expectEqual(arc.Status.pass, pieces.status);
}
