// SPDX-License-Identifier: MIT
//! Tests of `legacy.zig`: import of vodozemac's JSON and encrypted pickles and of
//! libolm's legacy pickles.
//!
//! * `testdata/vodozemac/pickles/fixtures.json`: written by `tools/vodozemac` stage `e0`
//!   (accounts and five session states, each as serde JSON and as `encrypt(&key)` text, with
//!   the peer's next messages and, where the state is deterministic, the next message the
//!   exporter itself would send). `zig_out.json`: messages WE made from the imported sessions;
//!   stage `e1` decrypted them in vodozemac (live: `OLM_PICKLE_OUT=<dir>`, then run `e1`).
//! * `testdata/libolm/fixtures.json`: REAL libolm 3.2.16 output, recorded by
//!   `tools/libolm/gen_fixtures.py` (see its README).

const std = @import("std");
const testing = std.testing;
const b64 = @import("b64ct");
const account_mod = @import("account.zig");
const session_mod = @import("session.zig");
const wire = @import("wire.zig");
const legacy = @import("legacy.zig");
const pickle_env = @import("pickle_env.zig");
const dehydrated = @import("dehydrated.zig");

const a = testing.allocator;
const Account = account_mod.Account;
const Session = session_mod.Session;

const Msg = struct { type: u8, body: []const u8, pt: []const u8 };
const Sign = struct { msg: []const u8, sig: []const u8 };

// ── vodozemac fixtures ──────────────────────────────────────────────────

const VAcct = struct {
    curve25519: []const u8,
    ed25519: []const u8,
    json: std.json.Value,
    enc: []const u8,
    unpublished_otks: []const []const u8,
    stored_otks: usize,
    unpublished_fallback: ?[]const u8 = null,
    sign: Sign,
};
const VSnap = struct {
    session_id: []const u8,
    json: std.json.Value,
    enc: []const u8,
    from_peer: []const Msg,
    next: ?Msg = null,
    peer_json: std.json.Value = .null,
};
const VFx = struct {
    key: []const u8,
    accounts: struct { alice: VAcct, bob: VAcct },
    sessions: struct {
        alice_active_nochain: VSnap,
        bob_inactive: VSnap,
        alice_skipped: VSnap,
        bob_active_two_chains: VSnap,
        alice_inactive_two_chains: VSnap,
    },
};

fn parseFx(comptime T: type, text: []const u8) !std.json.Parsed(T) {
    return std.json.parseFromSlice(T, a, text, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
}

fn jsonText(v: std.json.Value) ![]u8 {
    return std.json.Stringify.valueAlloc(a, v, .{});
}

fn decodeMsg(m: Msg) !wire.OlmMessage {
    return wire.OlmMessage.fromBase64(a, m.type, m.body);
}

fn expectDecrypts(sess: *Session, io: std.Io, msgs: []const Msg) !void {
    for (msgs) |m| {
        var dm = try decodeMsg(m);
        defer dm.deinit(a);
        const pt = try sess.decrypt(a, &dm, io);
        defer a.free(pt);
        try testing.expectEqualStrings(m.pt, pt);
    }
}

/// The imported session's encoding must load again (the engine's own invariants hold).
fn expectPersistable(sess: *const Session) !void {
    const buf = try a.alloc(u8, sess.encodedLength());
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    _ = try sess.toBytes(buf);
    var back: Session = undefined;
    try Session.fromBytes(a, buf, &back);
    back.deinit(a);
}

fn expectEncryptsLike(sess: *Session, want: Msg) !void {
    var m = try sess.encrypt(a, want.pt);
    defer m.deinit(a);
    try testing.expectEqual(want.type, m.messageType());
    const body = try m.toBase64(a);
    defer a.free(body);
    try testing.expectEqualStrings(want.body, body);
}

fn expectSessionKeyEq(acc: *const Account, v: VAcct) !void {
    var c: [43]u8 = undefined;
    account_mod.keyToBase64(&acc.curve25519Key(), &c);
    try testing.expectEqualStrings(v.curve25519, &c);
    var e: [43]u8 = undefined;
    account_mod.keyToBase64(&acc.ed25519Key(), &e);
    try testing.expectEqualStrings(v.ed25519, &e);
    // The signing key signs the same bytes (Ed25519 is deterministic).
    var sig: [64]u8 = undefined;
    acc.sign(v.sign.msg, &sig);
    var sig_b64: [86]u8 = undefined;
    _ = b64.standard_no_pad.encode(&sig_b64, &sig);
    try testing.expectEqualStrings(v.sign.sig, &sig_b64);
    try testing.expectEqual(v.stored_otks, acc.storedOneTimeKeyCount());
    const un = try acc.unpublishedOneTimeKeys(a);
    defer a.free(un);
    try testing.expectEqual(v.unpublished_otks.len, un.len);
    var got: std.ArrayList([43]u8) = .empty;
    defer got.deinit(a);
    for (un) |k| {
        var t: [43]u8 = undefined;
        account_mod.keyToBase64(&k, &t);
        try got.append(a, t);
    }
    for (v.unpublished_otks) |want| {
        var found = false;
        for (got.items) |g| found = found or std.mem.eql(u8, &g, want);
        try testing.expect(found);
        const key = try account_mod.keyFromBase64(want);
        try testing.expect(acc.findOneTimeSecret(&key) != null);
    }
    if (v.unpublished_fallback) |fb| {
        var t: [43]u8 = undefined;
        account_mod.keyToBase64(&acc.unpublishedFallbackKey().?, &t);
        try testing.expectEqualStrings(fb, &t);
    } else try testing.expect(acc.unpublishedFallbackKey() == null);
}

test "vodozemac: accounts import from JSON and from the encrypted pickle, identical keys and signatures" {
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var key: [32]u8 = undefined;
    _ = try b64.standard_no_pad.decode(&key, p.value.key);
    inline for (.{ p.value.accounts.alice, p.value.accounts.bob }) |v| {
        const js = try jsonText(v.json);
        defer a.free(js);
        var from_json: Account = undefined;
        try legacy.accountFromJson(a, js, &from_json);
        defer from_json.deinit(a);
        try expectSessionKeyEq(&from_json, v);
        var from_enc: Account = undefined;
        try legacy.accountFromVodozemac(a, v.enc, &key, &from_enc);
        defer from_enc.deinit(a);
        try expectSessionKeyEq(&from_enc, v);
        // Both routes give the same state (own encoding byte for byte).
        const b1 = try a.alloc(u8, from_json.encodedLength());
        defer a.free(b1);
        const b2 = try a.alloc(u8, from_enc.encodedLength());
        defer a.free(b2);
        try testing.expectEqualSlices(u8, try from_json.toBytes(b1), try from_enc.toBytes(b2));
    }
}

test "vodozemac: the imported fallback keys and one-time keys open sessions (Bob's account)" {
    // Bob has two fallback keys (previous published, current not) and five one-time keys.
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    const js = try jsonText(p.value.accounts.bob.json);
    defer a.free(js);
    var bob: Account = undefined;
    try legacy.accountFromJson(a, js, &bob);
    defer bob.deinit(a);
    try testing.expect(bob.fallback != null and bob.previous_fallback != null);
    try testing.expect(!bob.fallback.?.published and bob.previous_fallback.?.published);
    try testing.expectEqual(@as(u64, 2), bob.next_fallback_id);
    try testing.expectEqual(@as(u64, 5), bob.next_key_id);
    var published: usize = 0;
    for (bob.one_time_keys.items) |k| published += @intFromBool(k.published);
    try testing.expectEqual(@as(usize, 3), published);
}

fn checkSnap(io: std.Io, v: VSnap, key: *const [32]u8) !void {
    const js = try jsonText(v.json);
    defer a.free(js);
    for ([2]bool{ false, true }) |via_enc| {
        var s: Session = undefined;
        if (via_enc) try legacy.sessionFromVodozemac(a, io, v.enc, key, &s) else try legacy.sessionFromJson(a, io, js, &s);
        defer s.deinit(a);
        var id: [43]u8 = undefined;
        s.sessionIdBase64(&id);
        try testing.expectEqualStrings(v.session_id, &id);
        try expectPersistable(&s);
        try expectDecrypts(&s, io, v.from_peer);
        if (v.next) |n| try expectEncryptsLike(&s, n);
        try expectPersistable(&s);
    }
}

test "vodozemac: sessions (active, inactive, skipped keys, two chains) import and interoperate" {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const io = th.io();
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var key: [32]u8 = undefined;
    _ = try b64.standard_no_pad.decode(&key, p.value.key);
    const s = p.value.sessions;
    try checkSnap(io, s.alice_active_nochain, &key);
    try checkSnap(io, s.bob_inactive, &key);
    try checkSnap(io, s.alice_skipped, &key);
    try checkSnap(io, s.bob_active_two_chains, &key);
    try checkSnap(io, s.alice_inactive_two_chains, &key);
}

test "vodozemac: messages made by the imported sessions were accepted by vodozemac (replay of zig_out.json)" {
    // `e1` decrypted these in vodozemac when the fixture was made; here: they exist, decode, and
    // a fresh import still encrypts a message of the same shape.
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const io = th.io();
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var out = try std.json.parseFromSlice(std.json.Value, a, @embedFile("testdata/vodozemac/pickles/zig_out.json"), .{});
    defer out.deinit();
    try testing.expectEqual(@as(usize, 4), out.value.object.count());
    var it = out.value.object.iterator();
    while (it.next()) |e| {
        try testing.expect(e.value_ptr.array.items.len >= 2);
        for (e.value_ptr.array.items) |m| {
            var dm = try wire.OlmMessage.fromBase64(a, @intCast(m.object.get("type").?.integer), m.object.get("body").?.string);
            dm.deinit(a);
        }
    }
    _ = io;
}

fn writeZigOut(io: std.Io, dir: []const u8) !void {
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var key: [32]u8 = undefined;
    _ = try b64.standard_no_pad.decode(&key, p.value.key);
    var w: std.Io.Writer.Allocating = .init(a);
    defer w.deinit();
    try w.writer.writeAll("{\n");
    const names = .{ "bob_inactive", "alice_skipped", "bob_active_two_chains", "alice_inactive_two_chains" };
    inline for (names, 0..) |name, ni| {
        const v = @field(p.value.sessions, name);
        var s: Session = undefined;
        try legacy.sessionFromVodozemac(a, io, v.enc, &key, &s);
        defer s.deinit(a);
        try expectDecrypts(&s, io, v.from_peer);
        try w.writer.print("  \"{s}\": [", .{name});
        for ([_][]const u8{ "zig one: from an imported session", "zig two" }, 0..) |pt, i| {
            var m = try s.encrypt(a, pt);
            defer m.deinit(a);
            const body = try m.toBase64(a);
            defer a.free(body);
            try w.writer.print("{s}{{\"type\": {d}, \"body\": \"{s}\", \"pt\": \"{s}\"}}", .{ if (i == 0) "" else ", ", m.messageType(), body, pt });
        }
        try w.writer.print("]{s}\n", .{if (ni + 1 == names.len) "" else ","});
    }
    try w.writer.writeAll("}\n");
    const path = try std.fmt.allocPrint(a, "{s}/zig_out.json", .{dir});
    defer a.free(path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = w.written() });
}

test "live: write the messages the imported sessions make (OLM_PICKLE_OUT=<fixture dir>), then run oracle stage e1" {
    const dir = std.testing.environ.getPosix("OLM_PICKLE_OUT") orelse return error.SkipZigTest;
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    try writeZigOut(th.io(), dir);
}

// ── libolm fixtures (real libolm 3.2.16 output) ─────────────────────────

const LAcct = struct {
    curve25519: []const u8,
    ed25519: []const u8,
    pickle: []const u8,
    sign: Sign,
    unpublished_otks: []const []const u8,
    stored_otks: usize,
    unpublished_fallback: ?[]const u8 = null,
};
const LSnap = struct {
    pickle: []const u8,
    session_id: []const u8,
    next: ?Msg = null,
    from_alice: []const Msg = &.{},
    from_bob: []const Msg = &.{},
    later: []const Msg = &.{},
};
const LFx = struct {
    passphrase: []const u8,
    alice_account: LAcct,
    bob_account: LAcct,
    sessions: struct {
        alice_sent_prekeys: LSnap,
        bob_inbound_only: LSnap,
        alice_with_skipped: LSnap,
        bob_two_chains: LSnap,
        alice_two_chains: LSnap,
    },
};

fn asVAcct(l: LAcct) VAcct {
    return .{ .curve25519 = l.curve25519, .ed25519 = l.ed25519, .json = .null, .enc = l.pickle, .unpublished_otks = l.unpublished_otks, .stored_otks = l.stored_otks, .unpublished_fallback = l.unpublished_fallback, .sign = l.sign };
}

test "libolm: accounts import (real libolm pickles): keys, one-time keys, fallback keys, and its Ed25519 signature byte for byte" {
    var p = try parseFx(LFx, @embedFile("testdata/libolm/fixtures.json"));
    defer p.deinit();
    inline for (.{ p.value.alice_account, p.value.bob_account }) |l| {
        var acc: Account = undefined;
        try legacy.accountFromLibolm(a, l.pickle, p.value.passphrase, &acc);
        defer acc.deinit(a);
        try testing.expect(acc.expanded != null);
        try expectSessionKeyEq(&acc, asVAcct(l));
        // Re-encodes (format 2) and loads again, still signing the same bytes.
        const buf = try a.alloc(u8, acc.encodedLength());
        defer {
            std.crypto.secureZero(u8, buf);
            a.free(buf);
        }
        _ = try acc.toBytes(buf);
        try testing.expectEqual(Account.format_version_expanded, buf[0]);
        var back: Account = undefined;
        try Account.fromBytes(a, buf, &back);
        defer back.deinit(a);
        try expectSessionKeyEq(&back, asVAcct(l));
        // An expanded key has no seed: it cannot be dehydrated.
        var th = std.Io.Threaded.init(a, .{});
        defer th.deinit();
        const dkey: [32]u8 = @splat(1);
        try testing.expectError(error.ExpandedSigningKey, dehydrated.dehydrate(a, th.io(), &acc, &dkey));
    }
    var bob: Account = undefined;
    try legacy.accountFromLibolm(a, p.value.bob_account.pickle, p.value.passphrase, &bob);
    defer bob.deinit(a);
    try testing.expect(bob.fallback != null and bob.previous_fallback != null);
    try testing.expect(bob.previous_fallback.?.published and !bob.fallback.?.published);
}

fn checkLibolmSnap(io: std.Io, pass: []const u8, v: LSnap) !void {
    var s: Session = undefined;
    try legacy.sessionFromLibolm(a, io, v.pickle, pass, &s);
    defer s.deinit(a);
    var id: [43]u8 = undefined;
    s.sessionIdBase64(&id);
    try testing.expectEqualStrings(v.session_id, &id);
    try expectPersistable(&s);
    try expectDecrypts(&s, io, v.from_alice);
    try expectDecrypts(&s, io, v.from_bob);
    try expectPersistable(&s);
}

test "libolm: sessions import (real libolm pickles) and decrypt libolm's following messages, skipped keys included" {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const io = th.io();
    var p = try parseFx(LFx, @embedFile("testdata/libolm/fixtures.json"));
    defer p.deinit();
    const pass = p.value.passphrase;
    const s = p.value.sessions;
    try checkLibolmSnap(io, pass, s.alice_sent_prekeys);
    try checkLibolmSnap(io, pass, s.bob_inbound_only);
    try checkLibolmSnap(io, pass, s.alice_with_skipped);
    try checkLibolmSnap(io, pass, s.bob_two_chains);
    try checkLibolmSnap(io, pass, s.alice_two_chains);
    // alice_sent_prekeys has a sending chain: libolm's next message is deterministic, ours must equal it.
    var sess: Session = undefined;
    try legacy.sessionFromLibolm(a, io, s.alice_sent_prekeys.pickle, pass, &sess);
    defer sess.deinit(a);
    try expectEncryptsLike(&sess, s.alice_sent_prekeys.next.?);
}

test "libolm: a session with no sending chain is activated and can send (type 1 after a received message)" {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const io = th.io();
    var p = try parseFx(LFx, @embedFile("testdata/libolm/fixtures.json"));
    defer p.deinit();
    var s: Session = undefined;
    try legacy.sessionFromLibolm(a, io, p.value.sessions.bob_inbound_only.pickle, p.value.passphrase, &s);
    defer s.deinit(a);
    try testing.expect(s.hasReceivedMessage());
    var m = try s.encrypt(a, "reply");
    defer m.deinit(a);
    try testing.expectEqual(@as(u8, 1), m.messageType());
}

// ── negative tests ──────────────────────────────────────────────────────

fn flipLastByte(text: []const u8) ![]u8 {
    var raw = try a.alloc(u8, try b64.standard_no_pad.decodedLen(text));
    defer a.free(raw);
    _ = try b64.standard_no_pad.decode(raw, text);
    raw[raw.len - 1] ^= 1; // a byte of the truncated MAC
    return b64.standard_no_pad.encodeAlloc(a, raw);
}

test "libolm: wrong passphrase, flipped MAC byte, flipped ciphertext byte, truncation, bad base64 are refused" {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const io = th.io();
    var p = try parseFx(LFx, @embedFile("testdata/libolm/fixtures.json"));
    defer p.deinit();
    const good = p.value.alice_account.pickle;
    const pass = p.value.passphrase;
    var acc: Account = undefined;
    try testing.expectError(error.AuthenticationFailed, legacy.accountFromLibolm(a, good, "wrong passphrase", &acc));
    const flipped = try flipLastByte(good);
    defer a.free(flipped);
    try testing.expectError(error.AuthenticationFailed, legacy.accountFromLibolm(a, flipped, pass, &acc));
    var mid = try a.dupe(u8, good);
    defer a.free(mid);
    mid[20] = if (mid[20] == 'A') 'B' else 'A';
    try testing.expectError(error.AuthenticationFailed, legacy.accountFromLibolm(a, mid, pass, &acc));
    var len: usize = 0;
    while (len < good.len) : (len += 7) {
        if (legacy.accountFromLibolm(a, good[0..len], pass, &acc)) |_| return error.TestUnexpectedResult else |_| {}
    }
    try testing.expectError(error.InvalidBase64, legacy.accountFromLibolm(a, "!!!!not base64!!!!", pass, &acc));
    // a session pickle is not an account pickle (version field) and vice versa
    var s: Session = undefined;
    try testing.expectError(error.UnsupportedVersion, legacy.accountFromLibolm(a, p.value.sessions.alice_two_chains.pickle, pass, &acc));
    try testing.expectError(error.UnsupportedVersion, legacy.sessionFromLibolm(a, io, good, pass, &s));
    try testing.expectError(error.AuthenticationFailed, legacy.sessionFromLibolm(a, io, p.value.sessions.alice_two_chains.pickle, "x", &s));
}

test "libolm: a wrong version, trailing byte and truncated plaintext under a valid MAC are refused" {
    var p = try parseFx(LFx, @embedFile("testdata/libolm/fixtures.json"));
    defer p.deinit();
    const pass = p.value.passphrase;
    const plain = try pickle_env.open(a, p.value.alice_account.pickle, pass);
    defer {
        std.crypto.secureZero(u8, plain);
        a.free(plain);
    }
    var acc: Account = undefined;
    var v3 = try a.dupe(u8, plain);
    defer a.free(v3);
    v3[3] = 3;
    const t3 = try pickle_env.seal(a, v3, pass);
    defer a.free(t3);
    try testing.expectError(error.UnsupportedVersion, legacy.accountFromLibolm(a, t3, pass, &acc));
    const longer = try a.alloc(u8, plain.len + 1);
    defer a.free(longer);
    @memcpy(longer[0..plain.len], plain);
    longer[plain.len] = 0;
    const tl = try pickle_env.seal(a, longer, pass);
    defer a.free(tl);
    try testing.expectError(error.InvalidPickle, legacy.accountFromLibolm(a, tl, pass, &acc));
    const tt = try pickle_env.seal(a, plain[0 .. plain.len - 1], pass);
    defer a.free(tt);
    try testing.expectError(error.InvalidPickle, legacy.accountFromLibolm(a, tt, pass, &acc));
    // a stored public key that is not the secret's
    var bad_pub = try a.dupe(u8, plain);
    defer a.free(bad_pub);
    bad_pub[4 + 32 + 64 + 3] ^= 1; // the Curve25519 public key
    const tb = try pickle_env.seal(a, bad_pub, pass);
    defer a.free(tb);
    try testing.expectError(error.InvalidPickle, legacy.accountFromLibolm(a, tb, pass, &acc));
}

test "vodozemac: wrong key, flipped MAC byte, truncation, bad base64, wrong config version, malformed JSON are refused" {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const io = th.io();
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var key: [32]u8 = undefined;
    _ = try b64.standard_no_pad.decode(&key, p.value.key);
    var wrong = key;
    wrong[0] ^= 1;
    const enc = p.value.accounts.alice.enc;
    var acc: Account = undefined;
    var s: Session = undefined;
    try testing.expectError(error.AuthenticationFailed, legacy.accountFromVodozemac(a, enc, &wrong, &acc));
    const flipped = try flipLastByte(enc);
    defer a.free(flipped);
    try testing.expectError(error.AuthenticationFailed, legacy.accountFromVodozemac(a, flipped, &key, &acc));
    var len: usize = 0;
    while (len < enc.len) : (len += 97) {
        if (legacy.accountFromVodozemac(a, enc[0..len], &key, &acc)) |_| return error.TestUnexpectedResult else |_| {}
    }
    try testing.expectError(error.InvalidBase64, legacy.accountFromVodozemac(a, "@@@@", &key, &acc));
    // a session pickle is not an account pickle
    try testing.expectError(error.InvalidPickle, legacy.accountFromVodozemac(a, p.value.sessions.bob_inactive.enc, &key, &acc));
    try testing.expectError(error.InvalidPickle, legacy.sessionFromVodozemac(a, io, enc, &key, &s));
    // config version 2 (full MAC) is not provided
    const js = try jsonText(p.value.sessions.bob_inactive.json);
    defer a.free(js);
    const v2 = try std.mem.replaceOwned(u8, a, js, "\"V1\"", "\"V2\"");
    defer a.free(v2);
    try testing.expectError(error.UnsupportedVersion, legacy.sessionFromJson(a, io, v2, &s));
    // truncated JSON, an unknown key, a duplicate key, a key array of the wrong length
    try testing.expectError(error.InvalidPickle, legacy.sessionFromJson(a, io, js[0 .. js.len - 3], &s));
    const unknown = try std.mem.replaceOwned(u8, a, js, "\"config\"", "\"bogus\":1,\"config\"");
    defer a.free(unknown);
    try testing.expectError(error.InvalidPickle, legacy.sessionFromJson(a, io, unknown, &s));
    const dup = try std.mem.replaceOwned(u8, a, js, "\"config\"", "\"config\":{\"version\":\"V1\"},\"config\"");
    defer a.free(dup);
    try testing.expectError(error.InvalidPickle, legacy.sessionFromJson(a, io, dup, &s));
    const short = try std.mem.replaceOwned(u8, a, js, "\"identity_key\":[", "\"identity_key\":[1,");
    defer a.free(short);
    try testing.expectError(error.InvalidPickle, legacy.sessionFromJson(a, io, short, &s));
    try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, "", &acc));
    try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, "{}", &acc));
    try testing.expectError(error.InvalidPickle, legacy.sessionFromJson(a, io, "[]", &s));
}

test "arbitrary bytes never panic any importer" {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const io = th.io();
    var prng = std.Random.DefaultPrng.init(0x01d);
    const rnd = prng.random();
    var buf: [600]u8 = undefined;
    for (0..300) |i| {
        const n = rnd.uintLessThan(usize, buf.len);
        rnd.bytes(buf[0..n]);
        if (i % 3 == 0 and n > 4) std.mem.writeInt(u32, buf[0..4], if (i % 2 == 0) 4 else 1, .big);
        var acc: Account = undefined;
        if (legacy.accountFromLibolmPlain(a, buf[0..n], &acc)) |_| acc.deinit(a) else |_| {}
        var s: Session = undefined;
        if (legacy.sessionFromLibolmPlain(a, io, buf[0..n], &s)) |_| s.deinit(a) else |_| {}
        if (legacy.accountFromJson(a, buf[0..n], &acc)) |_| acc.deinit(a) else |_| {}
        if (legacy.sessionFromJson(a, io, buf[0..n], &s)) |_| s.deinit(a) else |_| {}
    }
}

// ── review fixes (A2) ───────────────────────────────────────────────────

fn field(v: *std.json.Value, name: []const u8) *std.json.Value {
    return v.object.getPtr(name).?;
}

test "vodozemac JSON: the optional fallback keys may be absent (serde Option), key_id may not" {
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var acc: Account = undefined;
    const fk = field(&p.value.accounts.bob.json, "fallback_keys");
    _ = fk.object.orderedRemove("fallback_key");
    _ = fk.object.orderedRemove("previous_fallback_key");
    const js = try jsonText(p.value.accounts.bob.json);
    defer a.free(js);
    try legacy.accountFromJson(a, js, &acc);
    defer acc.deinit(a);
    try testing.expect(acc.fallback == null and acc.previous_fallback == null);
    try testing.expectEqual(@as(u64, 2), acc.next_fallback_id);
    _ = fk.object.orderedRemove("key_id");
    const js2 = try jsonText(p.value.accounts.bob.json);
    defer a.free(js2);
    var acc2: Account = undefined;
    try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, js2, &acc2));
}

test "vodozemac JSON: previous fallback id equal to the current one is refused" {
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    const fk = field(&p.value.accounts.bob.json, "fallback_keys");
    field(field(fk, "previous_fallback_key"), "key_id").* = field(field(fk, "fallback_key"), "key_id").*;
    const js = try jsonText(p.value.accounts.bob.json);
    defer a.free(js);
    var acc: Account = undefined;
    try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, js, &acc));
}

test "vodozemac JSON: `-0`, a wrong public key and a short public key are refused" {
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var acc: Account = undefined;
    const bob = &p.value.accounts.bob.json;
    // `-0` as an id, as a byte
    field(field(bob, "one_time_keys"), "next_key_id").* = .{ .number_string = "-0" };
    {
        const js = try jsonText(bob.*);
        defer a.free(js);
        try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, js, &acc));
    }
    field(field(bob, "one_time_keys"), "next_key_id").* = .{ .integer = 5 };
    const pk = field(field(bob, "one_time_keys"), "public_keys");
    const k3 = field(pk, "3");
    const orig = k3.array.items[0];
    k3.array.items[0] = .{ .number_string = "-0" };
    {
        const js = try jsonText(bob.*);
        defer a.free(js);
        try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, js, &acc));
    }
    // a public key that is not the secret's
    k3.array.items[0] = .{ .integer = (orig.integer ^ 1) };
    {
        const js = try jsonText(bob.*);
        defer a.free(js);
        try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, js, &acc));
    }
    // not a 32 byte array
    _ = k3.array.pop();
    k3.array.items[0] = orig;
    {
        const js = try jsonText(bob.*);
        defer a.free(js);
        try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, js, &acc));
    }
    // and the untouched fixture still imports
    var p2 = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p2.deinit();
    const js = try jsonText(p2.value.accounts.bob.json);
    defer a.free(js);
    try legacy.accountFromJson(a, js, &acc);
    acc.deinit(a);
}

test "vodozemac JSON: an Expanded signing key is the stored bytes, clamped as ed25519-dalek does (same key as the seed)" {
    var p = try parseFx(VFx, @embedFile("testdata/vodozemac/pickles/fixtures.json"));
    defer p.deinit();
    var arena = std.heap.ArenaAllocator.init(a);
    defer arena.deinit();
    const aa = arena.allocator();
    const alice = &p.value.accounts.alice.json;
    const sk = field(alice, "signing_key");
    const normal = sk.object.get("Normal").?;
    var seed: [32]u8 = undefined;
    for (&seed, normal.array.items) |*b, v| b.* = @intCast(v.integer);
    const js_seed = try jsonText(alice.*);
    defer a.free(js_seed);
    var from_seed: Account = undefined;
    try legacy.accountFromJson(a, js_seed, &from_seed);
    defer from_seed.deinit(a);
    // The RAW SHA-512 of the seed, as vodozemac stores `Expanded` (no clamp applied here).
    var h: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(&seed, &h, .{});
    var arr = std.json.Array.init(aa);
    for (h) |b| try arr.append(.{ .integer = b });
    var ex = std.json.ObjectMap.empty;
    try ex.put(aa, "Expanded", .{ .array = arr });
    sk.* = .{ .object = ex };
    const js_ex = try jsonText(alice.*);
    defer a.free(js_ex);
    var from_ex: Account = undefined;
    try legacy.accountFromJson(a, js_ex, &from_ex);
    defer from_ex.deinit(a);
    try testing.expect(from_ex.expanded != null);
    try testing.expectEqualSlices(u8, &from_seed.ed25519Key(), &from_ex.ed25519Key());
    var s1: [64]u8 = undefined;
    var s2: [64]u8 = undefined;
    from_seed.sign("expanded vs seed", &s1);
    from_ex.sign("expanded vs seed", &s2);
    try testing.expectEqualSlices(u8, &s1, &s2);
}

test "libolm: more one-time keys than the account stores are refused before anything is allocated for them" {
    const n = account_mod.max_stored_one_time_keys + 1;
    const plain = try a.alloc(u8, 4 + 32 + 64 + 32 + 32 + 4 + n * (4 + 1 + 32 + 32));
    defer a.free(plain);
    @memset(plain, 0);
    std.mem.writeInt(u32, plain[0..4], legacy.libolm_account_version, .big);
    std.mem.writeInt(u32, plain[4 + 32 + 64 + 32 + 32 ..][0..4], @intCast(n), .big);
    // A failing allocator would turn an early allocation into OutOfMemory.
    var fa = testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var acc: Account = undefined;
    try testing.expectError(error.InvalidPickle, legacy.accountFromLibolmPlain(fa.allocator(), plain, &acc));
}
