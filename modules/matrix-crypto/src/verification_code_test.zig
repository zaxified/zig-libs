// SPDX-License-Identifier: MIT

//! Verification by QR code: with matrix-sdk-crypto on either side of the
//! camera, with codes that are not the right ones, and with a side that only says
//! that it has scanned one.

const std = @import("std");
const matrix_json = @import("matrix-json");
const matrix_sas = @import("matrix-sas");
const harness = @import("harness.zig");
const json = @import("json.zig");
const machine = @import("machine.zig");
const room_test = @import("room_test.zig");
const store = @import("store.zig");
const verification = @import("verification.zig");
const flow = @import("verification_test.zig");

const testing = std.testing;
const Value = std.json.Value;
const Methods = machine.VerificationMethods;
const Verification = machine.Verification;
const Verified = Verification.Verified;
const Pair = flow.Pair;
const Payload = matrix_sas.QrPayload;
const World = harness.World;
const set = room_test.set;
const alice = harness.alice;
const bob = "@bob:example.org";
const t0 = harness.t0;
const code = verification.code;

/// What is done with a code that `shower` (`Pair.side`) shows. Step 0: show it;
/// 1: the other one scans it; 2: the user at the first one says yes; 3 and 4: both
/// read that it is done.
pub const Step = struct {
    shower: u1,
    n: usize,

    pub const last = 4;

    pub fn role(s: Step) u1 {
        return if (s.n % 2 == 0) s.shower else ~s.shower;
    }

    pub fn click(s: Step, p: *Pair) !void {
        const m = p.side(s.role());
        const to = p.side(~s.role()).user_id;
        const io = p.w.fixed.io();
        switch (s.n) {
            0 => p.code = try m.verificationCode(p.w.a(), io, t0, to, p.id),
            1 => try m.scanVerificationCode(io, t0, to, p.id, p.code),
            2 => try m.confirmVerification(io, t0, to, p.id),
            else => {},
        }
    }

    pub fn do(s: Step, p: *Pair) !void {
        const m = p.side(s.role());
        _ = try p.sync(m);
        try s.click(p);
        try p.pump(m);
    }
};

/// A verification that is `ready` on both sides.
pub fn meet(p: *Pair) !void {
    try p.run(2);
    for ([_]u1{ 0, 1 }) |role| _ = try p.sync(p.side(role));
    for ([_]u1{ 0, 1 }) |role| try testing.expectEqual(Methods{ .sas = true, .show_code = true, .scan_code = true }, (try p.state(role)).ready);
}

fn start(p: *Pair, other: [2][]const u8, keys: Pair.Keys) !void {
    try p.init(other[0], other[1], keys);
    p.useCodes();
}

/// What each side holds for verified in the end: alice's machine, and the other one.
fn results(same_user: bool) [2]Verified {
    // Two users exchange their identities. Of two devices the one that knew the
    // identity verifies the new device, which learns the identity.
    if (!same_user) return @splat(.{ .device = false, .user = .signed });
    return .{ .{ .device = true, .user = .not_vouched }, .{ .device = false, .user = .verified } };
}

test "a code is shown and scanned, by either side, also across restarts" {
    for ([_][2][]const u8{ flow.of_bob, flow.of_bob, flow.of_alice }, [_]bool{ false, true, false }) |other, in_room|
        for ([_]u1{ 0, 1 }) |asker| for ([_]u1{ 0, 1 }) |shower| for ([_]bool{ false, true }) |again| {
            const same_user = std.mem.eql(u8, other[0], alice.user);
            var p: Pair = undefined;
            try start(&p, other, if (same_user) .public else .private);
            defer p.deinit();
            p.asker = asker;
            p.in_room = in_room;
            try meet(&p);
            for (0..Step.last + 1) |n| {
                const s: Step = .{ .shower = shower, .n = n };
                try s.do(&p);
                if (again) try p.restart();
                if (n == 0) {
                    const first = p.code;
                    p.w.fixed.secure_draws = 0;
                    try s.do(&p); // the same once more
                    p.w.fixed.secure_draws = std.math.maxInt(usize);
                    try testing.expectEqualSlices(u8, first, p.code);
                    const c = try Payload.decode(p.code);
                    const shows_alice = p.side(shower) == &p.w.m;
                    try testing.expectEqual(if (!same_user) .other_user else if (shows_alice) .self_trusted else @as(matrix_sas.qr.Mode, .self_untrusted), c.mode);
                    try testing.expectEqualStrings(p.id, c.flow_id);
                    try testing.expectEqual(16, c.secret.len);
                }
                if (n == 1) {
                    try testing.expectEqual(.scanned, try p.state(~shower));
                    _ = try p.sync(p.side(shower));
                    try testing.expectEqual(.confirm_scan, try p.state(shower));
                    try testing.expectEqual(null, (try p.stored(shower)).code_secret); // it has served
                    // Nothing is verified because somebody says that he has scanned it.
                    for ([_]u1{ 0, 1 }) |role| try p.expectNothingVerified(role);
                    try testing.expectError(error.WrongState, p.side(~shower).confirmVerification(p.w.fixed.io(), t0, p.side(shower).user_id, p.id));
                }
                if (n == 2) try testing.expectEqual(.scanned, try p.state(~shower));
            }
            const want = results(same_user);
            for ([_]u1{ 0, 1 }) |role| {
                try p.expectNoSecrets(role);
                try testing.expectEqual(Verification.State{ .done = want[@intFromBool(p.side(role) != &p.w.m)] }, try p.state(role));
            }
            try p.hear(&p.w.m, other[0]);
            try p.hear(&p.b.m, alice.user);
            try testing.expect((try p.w.m.identity(other[0])).?.verified);
            try testing.expect((try p.b.m.identity(alice.user)).?.verified);
            const d = (try p.w.m.device(p.w.a(), other[0], other[1])).?;
            try testing.expect(d.cross_signed); // the new device by this; bob's by himself, long ago
            try testing.expectEqual(if (same_user) .verified else machine.LocalTrust.unset, d.local_trust);
        };
}

test "both scan" {
    for ([_][2][]const u8{ flow.of_bob, flow.of_alice }) |other| {
        const same_user = std.mem.eql(u8, other[0], alice.user);
        var p: Pair = undefined;
        try start(&p, other, if (same_user) .public else .private);
        defer p.deinit();
        try meet(&p);
        var codes: [2][]const u8 = undefined;
        for (&codes, 0..) |*c, shower| {
            try (Step{ .shower = @intCast(shower), .n = 0 }).click(&p);
            c.* = p.code;
        }
        for (codes, 0..) |c, shower| {
            p.code = c;
            try (Step{ .shower = @intCast(shower), .n = 1 }).click(&p);
        }
        for ([_]u1{ 0, 1 }) |role| try p.pump(p.side(role));
        for ([_]u1{ 0, 1 }) |role| _ = try p.sync(p.side(role));
        // Each has found the right keys by itself: nobody is asked.
        const want = results(same_user);
        for ([_]u1{ 0, 1 }) |role| try testing.expectEqual(Verification.State{ .done = want[role] }, try p.state(role));
        for ([_]u1{ 1, 0, 1 }) |role| {
            try p.pump(p.side(role));
            _ = try p.sync(p.side(role));
        }
        for ([_]u1{ 0, 1 }) |role| try testing.expectEqual(Verification.State{ .done = want[role] }, try p.state(role));
    }
}

test "a start that does not show that both scanned" {
    const a_code = "AAAAAAAAAAA"; // not the secret of any code here
    for ([_]struct { bool, []const u8, []const u8, []const u8 }{
        .{ true, flow.of_bob[1], "m.reciprocate.v1", code.key_mismatch },
        .{ false, flow.of_bob[1], "m.reciprocate.v1", code.unexpected_message },
        .{ true, "ANOTHER", "m.reciprocate.v1", code.unexpected_message },
        .{ true, flow.of_bob[1], "m.sas.v1", code.unexpected_message },
    }) |case| {
        const shown_too, const from, const method, const why = case;
        var p: Pair = undefined;
        try start(&p, flow.of_bob, .private);
        defer p.deinit();
        try meet(&p);
        const io = p.w.fixed.io();
        if (shown_too) _ = try p.w.m.verificationCode(p.w.a(), io, t0, bob, p.id);
        try (Step{ .shower = 1, .n = 0 }).click(&p);
        try (Step{ .shower = 1, .n = 1 }).click(&p);
        try testing.expectEqual(.scanned, try p.state(0));
        const e = try json.build(p.w.a(), .{ .sender = bob, .type = "m.key.verification.start", .content = .{
            .transaction_id = p.id,
            .from_device = from,
            .method = method,
            .secret = @as([]const u8, a_code),
        } });
        _ = try p.w.m.receiveSync(p.w.a(), io, t0, .{ .to_device = &.{e}, .next_batch = "s" });
        try p.expectCancelled(0, why, true);
    }
}

/// `c` with another content.
fn changed(p: *Pair, what: anytype) ![]const u8 {
    var c = try Payload.decode(p.code);
    inline for (@typeInfo(@TypeOf(what)).@"struct".field_names) |name| @field(c, name) = @field(what, name);
    return c.encode(try p.w.a().alloc(u8, c.encodedLength()));
}

test "codes that are not the right ones" {
    const strange = (harness.Key.init(99)).public();
    for ([_][2][]const u8{ flow.of_bob, flow.of_alice }) |other| for ([_]u1{ 0, 1 }) |shower| {
        const same_user = std.mem.eql(u8, other[0], alice.user);
        var p: Pair = undefined;
        try start(&p, other, if (same_user) .public else .private);
        defer p.deinit();
        const a = p.w.a();
        const io = p.w.fixed.io();
        try meet(&p);
        try (Step{ .shower = shower, .n = 0 }).do(&p);
        const m = p.side(~shower);
        const to = p.side(shower).user_id;

        const filler: [4096]u8 = @splat('x');
        const room_left = 2953 - (p.code.len - 16);
        const InvalidCode = error.InvalidCode;
        for ([_]struct { []const u8, anyerror }{
            .{ "", InvalidCode },
            .{ "MATRIX", InvalidCode },
            .{ "https://example.org", InvalidCode },
            .{ p.code[0 .. p.code.len - 9], InvalidCode }, // a secret of 7 bytes
            .{ try changed(&p, .{ .secret = filler[0 .. room_left + 1] }), InvalidCode }, // more than a QR code holds
            .{ try changed(&p, .{ .flow_id = "another" }), error.OtherVerification },
            .{ try changed(&p, .{ .mode = if (same_user) .other_user else @as(matrix_sas.qr.Mode, .self_trusted) }), InvalidCode },
            .{ try changed(&p, .{ .mode = if (same_user) .other_user else @as(matrix_sas.qr.Mode, .self_untrusted) }), InvalidCode },
        }) |bad| {
            const before = m.generation;
            try testing.expectError(bad[1], m.scanVerificationCode(io, t0, to, p.id, bad[0]));
            try testing.expectEqual(before, m.generation);
        }
        if (same_user and shower == 0) {
            // A device whose identity nobody has verified is asked to take the word of another such device.
            const both = try changed(&p, .{ .mode = .self_untrusted });
            try testing.expectError(error.OwnIdentityNotVerified, m.scanVerificationCode(io, t0, to, p.id, both));
        }
        try testing.expectError(error.UnknownVerification, m.scanVerificationCode(io, t0, to, "another", p.code));
        try testing.expectError(error.UnknownVerification, m.verificationCode(a, io, t0, to, "another"));
        // The right one, with the longest secret there can be, ends well.
        const good = p.code;
        const c = try Payload.decode(good);
        try m.scanVerificationCode(io, t0, to, p.id, try changed(&p, .{ .secret = filler[0..room_left] }));
        try testing.expectEqual(.scanned, try p.state(~shower));
        try testing.expectError(error.WrongState, m.scanVerificationCode(io, t0, to, p.id, good));
        try testing.expectError(error.WrongState, m.verificationCode(a, io, t0, to, p.id));
        try p.pump(m);
        _ = try p.sync(p.side(shower));
        try p.expectCancelled(shower, code.key_mismatch, true); // it is not the secret
        try p.drop();

        for ([_]Payload{
            .{ .mode = c.mode, .flow_id = "", .first_key = strange, .second_key = c.second_key, .secret = "" },
            .{ .mode = c.mode, .flow_id = "", .first_key = c.first_key, .second_key = strange, .secret = "" },
            .{ .mode = c.mode, .flow_id = "", .first_key = c.second_key, .second_key = c.first_key, .secret = "" },
        }) |wrong| {
            try meet(&p);
            try (Step{ .shower = shower, .n = 0 }).do(&p);
            try m.scanVerificationCode(io, t0, to, p.id, try changed(&p, .{ .first_key = wrong.first_key, .second_key = wrong.second_key }));
            try p.expectCancelled(~shower, code.key_mismatch, true);
            try p.pump(m);
            _ = try p.sync(p.side(shower));
            try p.expectCancelled(shower, code.key_mismatch, false);
            for ([_]u1{ 0, 1 }) |role| try p.expectNothingVerified(role);
            try p.drop();
        }
    };
}

test "who can show and scan codes" {
    const Case = struct { Pair.Keys, [2]?anyerror, [2]?anyerror }; // what alice's and bob's machine can show, and scan
    const unknown = error.UnknownIdentity;
    const unverified = error.OwnIdentityNotVerified;
    for ([_]Case{
        .{ .none, .{ unknown, unknown }, .{ unknown, unknown } },
        .{ .public, .{ null, unverified }, .{ null, unverified } },
        .{ .private, .{ null, null }, .{ null, null } },
    }) |case| {
        var p: Pair = undefined;
        try start(&p, flow.of_bob, case[0]);
        defer p.deinit();
        const a = p.w.a();
        const io = p.w.fixed.io();
        for ([_]u1{ 0, 1 }) |role| {
            const m = p.side(role);
            const to = p.side(~role);
            try p.run(1);
            for ([_]u1{ 0, 1 }) |r| _ = try p.sync(p.side(r));
            try testing.expectError(error.WrongState, m.verificationCode(a, io, t0, to.user_id, p.id));
            try testing.expectError(error.WrongState, m.scanVerificationCode(io, t0, to.user_id, p.id, "x"));
            try p.step(1);
            for ([_]u1{ 0, 1 }) |r| _ = try p.sync(p.side(r));
            if (m.verificationCode(a, io, t0, to.user_id, p.id)) |_| {
                try testing.expectEqual(null, case[1][role]);
            } else |err| try testing.expectEqual(case[1][role].?, err);
            const right: Payload = .{
                .mode = .other_user,
                .flow_id = p.id,
                .first_key = p.w.person(to.user_id, if (role == 0) 10 else 50).master().public(),
                .second_key = p.w.person(m.user_id, if (role == 0) 50 else 10).master().public(),
                .secret = "12345678",
            };
            if (m.scanVerificationCode(io, t0, to.user_id, p.id, try right.encode(try a.alloc(u8, right.encodedLength())))) |_| {
                try testing.expectEqual(null, case[2][role]);
                try testing.expectEqual(.scanned, try p.state(role));
            } else |err| try testing.expectEqual(case[2][role].?, err);
            try p.drop();
        }
    }
}

test "what both can do is what each offers the other" {
    var p: Pair = undefined;
    try start(&p, flow.of_bob, .private);
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    for (0..16) |bits| {
        const us = &p.w.m;
        const it = &p.b.m;
        us.shows_codes = bits & 1 != 0;
        us.scans_codes = bits & 2 != 0;
        it.shows_codes = bits & 4 != 0;
        it.scans_codes = bits & 8 != 0;
        const id = try us.requestVerification(io, t0, bob, null);
        p.id = try a.dupe(u8, &id);
        const sent = json.object((try us.outgoing(a, io, t0))[0].body, "messages").?.object.get(bob).?.object.get("BOBDEVICE").?;
        for ([_][]const u8{ "m.sas.v1", "m.qr_code.show.v1", "m.qr_code.scan.v1", "m.reciprocate.v1" }, [_]bool{ true, us.shows_codes, us.scans_codes, us.shows_codes or us.scans_codes }) |name, offered|
            try testing.expectEqual(offered, json.lists(sent, "methods", name));
        try p.pump(us);
        const ours: Methods = .{ .sas = true, .show_code = us.shows_codes and it.scans_codes, .scan_code = us.scans_codes and it.shows_codes };
        const theirs: Methods = .{ .sas = true, .show_code = ours.scan_code, .scan_code = ours.show_code };
        try testing.expectEqual(theirs, (try flow.one(&p.w, it, t0)).state.asked.methods);
        try p.step(1);
        try testing.expectEqual(theirs, (try p.state(1)).ready);
        try testing.expectEqual(ours, (try flow.one(&p.w, us, t0)).state.ready);
        for ([_]*machine.Machine{ us, it }, [_]Methods{ ours, theirs }) |m, can| {
            const to = if (m == us) bob else alice.user;
            if (!can.show_code) try testing.expectError(error.NoCommonMethod, m.verificationCode(a, io, t0, to, p.id));
            if (!can.scan_code) try testing.expectError(error.NoCommonMethod, m.scanVerificationCode(io, t0, to, p.id, "x"));
        }
        try p.drop();
    }

    // Without `m.reciprocate.v1` the other two are worth nothing, and without emoji there is nothing to start.
    p.useCodes();
    for ([_][]const []const u8{
        &.{ "m.sas.v1", "m.qr_code.show.v1", "m.qr_code.scan.v1" },
        &.{ "m.reciprocate.v1", "m.qr_code.show.v1" },
        &.{ "m.reciprocate.v1", "m.qr_code.scan.v1" },
    }, [_]Methods{ .{ .sas = true }, .{ .scan_code = true }, .{ .show_code = true } }) |offered, want| {
        try p.run(2);
        const e = try flow.waiting(&p.w, &p.w.m, "ready");
        e.* = try set(a, e.*, &.{ "content", "methods" }, try json.strings(a, offered));
        try testing.expectEqual(want, (try flow.one(&p.w, &p.w.m, t0)).state.ready);
        if (!want.sas) try testing.expectError(error.NoCommonMethod, p.w.m.startSas(io, t0, bob, p.id));
        try p.drop();
    }
}

test "emoji instead of the code that was shown" {
    for ([_]u1{ 0, 1 }) |shower| {
        var p: Pair = undefined;
        try start(&p, flow.of_bob, .private);
        defer p.deinit();
        try meet(&p);
        try (Step{ .shower = shower, .n = 0 }).do(&p);
        try p.step(2);
        _ = try p.sync(p.side(1));
        for ([_]u1{ 0, 1 }) |role| {
            const to = p.side(~role).user_id;
            try testing.expectError(error.WrongState, p.side(role).verificationCode(p.w.a(), p.w.fixed.io(), t0, to, p.id));
            try testing.expectError(error.WrongState, p.side(role).scanVerificationCode(p.w.fixed.io(), t0, to, p.id, p.code));
        }
        for (3..Pair.last_step + 1) |n| try p.step(n);
        for ([_]u1{ 0, 1 }) |role| {
            try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .signed } }, try p.state(role));
            try p.expectNoSecrets(role);
        }
    }
}

test "who only says that he has scanned it" {
    var p: Pair = undefined;
    try start(&p, flow.of_bob, .private);
    defer p.deinit();
    const a = p.w.a();
    const io = p.w.fixed.io();
    const other = try json.base64Slice(a, "0123456789abcdef");
    for ([_]struct { []const u8, ?Value, []const u8 }{
        .{ "secret", null, code.key_mismatch },
        .{ "secret", .{ .string = "" }, code.key_mismatch },
        .{ "secret", .{ .string = other }, code.key_mismatch },
        .{ "secret", .{ .string = other[0..8] }, code.key_mismatch },
        .{ "secret", .{ .integer = 1 }, code.key_mismatch },
        .{ "from_device", .{ .string = "OTHER" }, code.unexpected_message },
        .{ "from_device", null, code.invalid_message },
        .{ "method", .{ .string = "m.sas.v1" }, code.unknown_method },
        .{ "method", null, code.unknown_method },
    }) |case| for ([_]u1{ 0, 1 }) |shower| {
        errdefer std.debug.print("{s}\n", .{case[0]});
        try meet(&p);
        for (0..2) |n| try (Step{ .shower = shower, .n = n }).do(&p);
        const m = p.side(shower);
        const e = try flow.waiting(&p.w, m, "start");
        e.* = try set(a, e.*, &.{ "content", case[0] }, case[1]);
        _ = try p.sync(m);
        try p.expectCancelled(shower, case[2], true);
        try p.expectNothingVerified(shower);
        try p.drop();
    };

    // The secret of a code that was never shown does not exist.
    try meet(&p);
    for (0..2) |n| try (Step{ .shower = 1, .n = n }).do(&p);
    const said = (try flow.waiting(&p.w, &p.b.m, "start")).*;
    _ = try p.w.server.take(bob, "BOBDEVICE");
    try p.drop();
    try meet(&p);
    try p.w.server.deliver(bob, "BOBDEVICE", try set(a, said, &.{ "content", "transaction_id" }, .{ .string = p.id }));
    _ = try p.sync(&p.b.m);
    try p.expectCancelled(1, code.unexpected_message, true);
    try p.drop();

    // The user sees no sign of success on the other device.
    for ([_]u1{ 0, 1 }) |shower| {
        try meet(&p);
        for (0..2) |n| try (Step{ .shower = shower, .n = n }).do(&p);
        const m = p.side(shower);
        _ = try p.sync(m);
        try testing.expectError(error.WrongState, m.cancelVerification(io, t0, p.side(~shower).user_id, p.id, .mismatched_sas));
        try m.cancelVerification(io, t0, p.side(~shower).user_id, p.id, .user);
        try p.pump(m);
        _ = try p.sync(p.side(~shower));
        try p.expectCancelled(~shower, code.user, false);
        for ([_]u1{ 0, 1 }) |role| try p.expectNothingVerified(role);
        try p.drop();
    }
}

test "a message out of its turn after a code was scanned" {
    var emoji: Pair = undefined;
    try start(&emoji, flow.of_bob, .private);
    defer emoji.deinit();
    const messages = try flow.Messages.collect(&emoji);
    for ([_]u1{ 0, 1 }) |shower| for ([_]bool{ false, true }) |at_scanner| for (flow.Messages.kinds, messages.list) |kind, message| {
        var p: Pair = undefined;
        try start(&p, flow.of_bob, .private);
        defer p.deinit();
        const a = p.w.a();
        const only = std.mem.eql(u8, kind, "request") or (at_scanner and std.mem.eql(u8, kind, "done"));
        errdefer std.debug.print("{s}, at the scanner {any}\n", .{ kind, at_scanner });
        try meet(&p);
        for (0..2) |n| try (Step{ .shower = shower, .n = n }).do(&p);
        const role = if (at_scanner) ~shower else shower;
        const m = p.side(role);
        const to = p.side(~role);
        _ = try p.sync(p.side(shower));
        var e = try set(a, message, &.{ "content", "transaction_id" }, .{ .string = p.id });
        e = try set(a, e, &.{"sender"}, .{ .string = to.user_id });
        if (json.get(json.get(e, "content").?, "from_device") != null) e = try set(a, e, &.{ "content", "from_device" }, .{ .string = to.device_id });
        try p.w.server.deliver(m.user_id, m.device_id, e);
        _ = try p.sync(m);
        if (!only) {
            try p.expectCancelled(role, code.unexpected_message, true);
            try p.expectNothingVerified(role);
        } else if (std.mem.eql(u8, kind, "request")) {
            const now = try p.state(role);
            try testing.expect(if (at_scanner) now == .scanned else now == .confirm_scan);
        } else try testing.expect(try p.state(role) == .done);
    };
}

test "keys that change before the user says yes" {
    const Change = enum { their_identity, our_reset, device_key };
    for ([_][2][]const u8{ flow.of_bob, flow.of_alice }) |other| for ([_]u1{ 0, 1 }) |shower| for ([_]u1{ 0, 1 }) |role| for (std.enums.values(Change)) |change| {
        const same_user = std.mem.eql(u8, other[0], alice.user);
        var p: Pair = undefined;
        try start(&p, other, if (same_user) .public else .private);
        defer p.deinit();
        const m = p.side(role);
        const to = p.side(~role);
        if (change == .our_reset and m != &p.w.m) continue;
        p.w.server.forgets_keys = true;
        try meet(&p);
        for (0..2) |n| try (Step{ .shower = shower, .n = n }).do(&p);
        _ = try p.sync(p.side(shower));
        switch (change) {
            .their_identity => try p.w.person(to.user_id, 70).publish(),
            .our_reset => {
                try m.bootstrapCrossSigning(p.w.fixed.io(), .reset);
                try p.pump(m);
            },
            .device_key => {
                const there: harness.Person = p.w.person(to.user_id, 50);
                there.removeDevice(to.device_id);
                try p.hear(m, to.user_id);
                try there.device(to.device_id, 90, false);
            },
        }
        try p.hear(m, to.user_id);
        for (2..4) |n| (Step{ .shower = shower, .n = n }).do(&p) catch |err| switch (err) {
            error.WrongState => {},
            else => return err,
        };
        errdefer std.debug.print("{s} {t}, shower {d}, role {d}\n", .{ other[1], change, shower, role });
        try p.expectCancelled(role, code.key_mismatch, true);
        if (change != .our_reset) try p.expectNothingVerified(role);
    };
}

test "a code that comes too late" {
    for ([_]bool{ false, true }) |shown_now| {
        var p: Pair = undefined;
        try start(&p, flow.of_bob, .private);
        defer p.deinit();
        try meet(&p);
        try (Step{ .shower = 1, .n = 0 }).click(&p);
        const io = p.w.fixed.io();
        const late = t0 + verification.lifetime_ms;
        if (shown_now) {
            try testing.expectError(error.WrongState, p.w.m.verificationCode(p.w.a(), io, late, bob, p.id));
        } else try testing.expectError(error.WrongState, p.w.m.scanVerificationCode(io, late, bob, p.id, p.code));
        try p.expectCancelled(0, code.timeout, true);
    }
}

test "no randomness, no code" {
    var p: Pair = undefined;
    try start(&p, flow.of_bob, .private);
    defer p.deinit();
    try meet(&p);
    const before = p.w.m.generation;
    p.w.fixed.secure_draws = 0;
    try testing.expectError(error.EntropyUnavailable, p.w.m.verificationCode(p.w.a(), p.w.fixed.io(), t0, bob, p.id));
    try testing.expectEqual(before, p.w.m.generation);
    p.w.fixed.secure_draws = 1;
    for (0..Step.last + 1) |n| try (Step{ .shower = 0, .n = n }).do(&p);
    for ([_]u1{ 0, 1 }) |role| try testing.expect(try p.state(role) == .done);
}

test "running out of memory with a code leaves everything as it was" {
    for ([_][2][]const u8{ flow.of_bob, flow.of_alice }) |other| for ([_]u1{ 0, 1 }) |shower| {
        const same_user = std.mem.eql(u8, other[0], alice.user);
        var p: Pair = undefined;
        try start(&p, other, if (same_user) .public else .private);
        defer p.deinit();
        try meet(&p);
        for (0..Step.last + 1) |n| {
            const s: Step = .{ .shower = shower, .n = n };
            const m = p.side(s.role());
            try (flow.Work{ .read = try p.w.server.take(m.user_id, m.device_id) }).starve(&p, m);
            if (n < 3) try (flow.Work{ .code = s }).starve(&p, m);
            try (flow.Work{ .look = {} }).starve(&p, m);
            try p.pump(m);
        }
        for ([_]u1{ 0, 1 }) |role| try testing.expect(try p.state(role) == .done);
    };
}

// ---- with matrix-sdk-crypto ----

const all_methods = [_][]const u8{ "m.sas.v1", "m.qr_code.show.v1", "m.qr_code.scan.v1", "m.reciprocate.v1" };

/// The code the SDK shows.
pub fn shown(t: flow.Theirs) ![]const u8 {
    const p = t.c.p;
    const text = (try p.call(.{ .op = "verification", .m = t.c.m, .user = t.user, .id = t.id, .act = "code" })).string;
    const decoder = std.base64.standard_no_pad.Decoder;
    const out = try p.arena.alloc(u8, try decoder.calcSizeForSlice(text));
    try decoder.decode(out, text);
    return out;
}

/// The SDK scans `bytes`.
pub fn scan(t: flow.Theirs, bytes: []const u8) !void {
    return t.actWith("scan", null, try json.base64Slice(t.c.p.arena, bytes));
}

pub fn offers(a: std.mem.Allocator) !Value {
    return json.strings(a, &all_methods);
}

test "matrix-sdk-crypto's new devices and ours verify each other with codes" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "code_own", @embedFile("testdata/code_own.jsonl"));
    const now = try peer.now();
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    var last: harness.Sdk = undefined;
    // Its new device, which does not know our identity: it shows, or it scans what we show.
    for ([_][]const u8{ "SDKSHOWS", "SDKSCANS" }, [_]bool{ true, false }) |name, it_shows| {
        const c: harness.Sdk = try .gossiping(&peer, &w.server, name, alice.user, name);
        last = c;
        _ = try c.sync(&.{alice.user});
        _ = try c.pump();
        _ = try w.refresh(alice.user);
        w.m.shows_codes = !it_shows;
        w.m.scans_codes = it_shows;
        const asked = try peer.call(.{ .op = "request_verification", .m = name, .user = alice.user, .device = alice.device, .methods = try offers(a) });
        try c.send(json.get(asked, "request").?);
        const id = json.string(asked, "id").?;
        const it: flow.Theirs = .{ .c = c, .user = alice.user, .id = id };
        try testing.expectEqual(Methods{ .sas = true, .show_code = !it_shows, .scan_code = it_shows }, (try flow.one(&w, &w.m, now)).state.asked.methods);
        try w.m.acceptVerification(io, now, alice.user, id);
        try w.pumpAt(now);
        _ = try c.sync(&.{});
        if (it_shows) {
            try w.m.scanVerificationCode(io, now, alice.user, id, try shown(it));
            try testing.expectEqual(.scanned, (try w.m.verification(a, alice.user, id)).?.state);
            try w.pumpAt(now);
            _ = try c.sync(&.{});
            try testing.expectEqualStrings("scanned", json.string(try it.state(), "qr").?);
            try it.act("confirm_scan");
        } else {
            try scan(it, try w.m.verificationCode(a, io, now, alice.user, id));
            try testing.expectEqual(.confirm_scan, (try flow.one(&w, &w.m, now)).state);
            try w.m.confirmVerification(io, now, alice.user, id);
            try w.pumpAt(now);
            _ = try c.sync(&.{alice.user});
            try testing.expect(try it.done()); // forgotten with the next one
            _ = try c.pump();
        }
        for (try flow.read(&w, &w.m, now)) |v| try testing.expect(v.state == .done);
        try testing.expectEqual(Verification.State{ .done = .{ .device = true, .user = .not_vouched } }, (try w.m.verification(a, alice.user, id)).?.state);
        try w.pumpAt(now);
        _ = try c.sync(&.{alice.user});
        if (it_shows) try testing.expect(try it.done());
        _ = try c.pump();
        try testing.expect(json.get(try peer.call(.{ .op = "identity", .m = name, .user = alice.user }), "verified").?.bool);
        try flow.listed(&w, alice.user, now);
        const d = (try w.m.device(a, alice.user, name)).?;
        try testing.expect(d.cross_signed);
        try testing.expectEqual(.verified, d.local_trust);
        // It asks for the secrets by itself, and gets them.
        _ = try flow.read(&w, &w.m, now);
        try w.pumpAt(now);
        _ = try c.sync(&.{});
        try testing.expect((try peer.call(.{ .op = "export_cross_signing", .m = name })) != .null);
    }

    // It has the private keys now, and our device is the new one.
    for ([_][]const u8{ "WESHOW", "WESCAN", "WEBOTH" }, [_]bool{ true, false, true }, [_]bool{ false, true, true }) |name, we_show, we_scan| {
        var b: harness.Other = undefined;
        try b.init(&w, alice.user, name);
        defer b.deinit();
        b.m.shows_codes = we_show;
        b.m.scans_codes = we_scan;
        _ = try last.sync(&.{alice.user});
        _ = try last.pump();
        const id = try b.m.requestVerification(io, now, alice.user, last.device);
        _ = try harness.pump(&w.server, &b.m, io, now);
        _ = try last.sync(&.{});
        const it: flow.Theirs = .{ .c = last, .user = alice.user, .id = &id };
        try it.actWith("accept", try offers(a), null);
        try testing.expectEqual(Methods{ .sas = true, .show_code = we_show, .scan_code = we_scan }, (try flow.one(&w, &b.m, now)).state.ready);
        if (we_show and we_scan) {
            const theirs = try shown(it);
            try scan(it, try b.m.verificationCode(a, io, now, alice.user, &id));
            try b.m.scanVerificationCode(io, now, alice.user, &id, theirs);
            _ = try harness.pump(&w.server, &b.m, io, now);
            _ = try last.sync(&.{});
            try testing.expect(!try it.done()); // our `start` is nothing to it
            _ = try flow.read(&w, &b.m, now);
        } else if (we_show) {
            try scan(it, try b.m.verificationCode(a, io, now, alice.user, &id));
            try testing.expectEqual(.confirm_scan, (try flow.one(&w, &b.m, now)).state);
            try b.m.confirmVerification(io, now, alice.user, &id);
        } else {
            try b.m.scanVerificationCode(io, now, alice.user, &id, try shown(it));
            _ = try harness.pump(&w.server, &b.m, io, now);
            _ = try last.sync(&.{});
            try it.act("confirm_scan");
            _ = try flow.read(&w, &b.m, now);
        }
        try testing.expectEqual(Verification.State{ .done = .{ .device = false, .user = .verified } }, (try b.m.verification(a, alice.user, &id)).?.state);
        try testing.expect((try b.m.identity(alice.user)).?.verified);
        _ = try harness.pump(&w.server, &b.m, io, now);
        _ = try last.sync(&.{alice.user});
        _ = try last.pump();
        try testing.expect(try it.done());
        // It signs our device, and gives it the secrets.
        _ = try flow.read(&w, &b.m, now);
        try testing.expect((try b.m.crossSigningStatus()).complete());
        try flow.listed(&w, alice.user, now);
        try testing.expect((try w.m.device(a, alice.user, name)).?.cross_signed);
    }
    try peer.finish();
}

test "matrix-sdk-crypto's user and ours verify each other with codes, or do not" {
    var w: World = undefined;
    try w.init();
    defer w.deinit();
    const a = w.a();
    const io = w.fixed.io();
    var peer: harness.Peer = try .init(a, "code_user", @embedFile("testdata/code_user.jsonl"));
    const now = try peer.now();
    try w.m.bootstrapCrossSigning(io, .missing);
    try w.pumpAll();
    w.m.shows_codes = true;
    w.m.scans_codes = true;
    const friend: harness.Sdk = try .init(&peer, &w.server, "friend", bob, "BOBDEVICE");
    _ = try friend.pump();
    try friend.bootstrap();
    _ = try peer.call(.{ .op = "track", .m = "friend", .users = try json.strings(a, &.{ bob, alice.user }) });
    _ = try friend.pump();
    try w.m.trackUsers(&.{bob});
    try w.pumpAll();

    const Case = enum { it_sees_no_success, we_see_no_success, wrong_code_for_us, wrong_code_for_it, we_scan, it_scans, both_scan, we_show_but_start };
    for (std.enums.values(Case)) |case| {
        const we_scan = case == .it_sees_no_success or case == .we_scan or case == .wrong_code_for_us;
        const id = try a.dupe(u8, &try w.m.requestVerification(io, now, bob, null));
        const it: flow.Theirs = .{ .c = friend, .user = alice.user, .id = id };
        try w.pumpAt(now);
        _ = try friend.sync(&.{});
        try it.actWith("accept", try offers(a), null);
        try testing.expectEqual(Methods{ .sas = true, .show_code = true, .scan_code = true }, (try flow.one(&w, &w.m, now)).state.ready);
        if (we_scan) {
            var bytes = try shown(it);
            if (case == .wrong_code_for_us) {
                var c = try Payload.decode(bytes);
                c.first_key = harness.Key.init(99).public();
                bytes = try c.encode(try a.alloc(u8, c.encodedLength()));
            }
            try w.m.scanVerificationCode(io, now, bob, id, bytes);
            try w.pumpAt(now);
            _ = try friend.sync(&.{});
            if (case == .wrong_code_for_us) {
                try harness.expectJson(a, "{\"code\":\"m.key_mismatch\",\"by_us\":false}", json.get(try it.state(), "cancelled").?);
                continue;
            }
            if (case == .it_sees_no_success) {
                try it.act("cancel_code");
                const s = (try flow.one(&w, &w.m, now)).state.cancelled;
                try testing.expectEqualStrings("m.user", s.code);
                try testing.expect(!s.by_us);
                continue;
            }
            try it.act("confirm_scan");
        } else {
            const ours = try w.m.verificationCode(a, io, now, bob, id);
            if (case == .wrong_code_for_it) {
                var c = try Payload.decode(ours);
                c.second_key = harness.Key.init(99).public();
                try testing.expectError(error.Refused, scan(it, try c.encode(try a.alloc(u8, c.encodedLength()))));
                try w.m.cancelVerification(io, now, bob, id, .user);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                continue;
            }
            if (case == .we_show_but_start) {
                _ = try shown(it);
                try w.m.startSas(io, now, bob, id);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                try it.act("accept_sas");
                try testing.expectEqual(.exchanging, (try flow.one(&w, &w.m, now)).state);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                _ = try friend.pump();
                try it.expectSame(try flow.one(&w, &w.m, now));
                continue;
            }
            if (case == .both_scan) {
                const theirs = try shown(it);
                try scan(it, ours);
                try w.m.scanVerificationCode(io, now, bob, id, theirs);
                try testing.expect((try flow.one(&w, &w.m, now)).state == .done);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                try testing.expect(try it.done());
                _ = try friend.pump();
                _ = try flow.read(&w, &w.m, now); // its `done`
                continue;
            }
            try scan(it, ours);
            try testing.expectEqual(.confirm_scan, (try flow.one(&w, &w.m, now)).state);
            if (case == .we_see_no_success) {
                try w.m.cancelVerification(io, now, bob, id, .user);
                try w.pumpAt(now);
                _ = try friend.sync(&.{});
                try harness.expectJson(a, "{\"code\":\"m.user\",\"by_us\":false}", json.get(try it.state(), "cancelled").?);
                continue;
            }
            try w.m.confirmVerification(io, now, bob, id);
            try w.pumpAt(now);
            _ = try friend.sync(&.{});
            try testing.expect(try it.done()); // forgotten with the next one
        }
        _ = try flow.read(&w, &w.m, now);
        try testing.expectEqual(Verification.State{ .done = .{ .device = false, .user = .signed } }, (try w.m.verification(a, bob, id)).?.state);
        try w.pumpAt(now);
        _ = try friend.sync(&.{});
        if (we_scan) try testing.expect(try it.done());
        _ = try friend.pump(); // its signature, and its `done` if it scanned
        _ = try flow.read(&w, &w.m, now);
        _ = try friend.sync(&.{alice.user});
        _ = try friend.pump();
        try testing.expect(json.get(try peer.call(.{ .op = "identity", .m = "friend", .user = alice.user }), "verified").?.bool);
        try flow.listed(&w, bob, now);
        try testing.expect((try w.m.identity(bob)).?.verified);
        try testing.expect((try w.m.device(a, bob, "BOBDEVICE")).?.verified);
    }
    try peer.finish();
}
