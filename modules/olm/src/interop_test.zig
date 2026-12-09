// SPDX-License-Identifier: MIT
//! Differential tests against vodozemac 0.12.0 (`tools/vodozemac`, see its README).
//!
//! Default: REPLAY the committed fixtures in `testdata/vodozemac/<scenario>/`.
//! Each scenario is a conversation of five stages, vodozemac on one side and
//! this module on the other:
//!
//!   a_*  (vodozemac = Alice, Zig = Bob)    0_zig 1_voz 2_zig 3_voz 4_zig
//!   b_*  (Zig = Alice, vodozemac = Bob)    0_voz 1_zig 2_voz 3_zig 4_voz
//!
//! `_otk` uses a one-time key, `_fb` the fallback key. The Zig side of a replay
//! takes the state it committed (account, session) and decrypts what vodozemac
//! made, which are known-answer tests with fixed keys: out-of-order delivery,
//! the pre-key and normal types, the session id, the one-time key accounting,
//! both sides' Ed25519 signatures. The Zig-made messages in the fixtures were
//! accepted by vodozemac when they were generated.
//!
//! LIVE (`OLM_INTEROP_LIVE=<abs path of tools/vodozemac>`, after building the
//! harness): runs all four scenarios end to end, spawning the harness for its
//! stages and (re)writing the fixtures. Needs `--fresh` with `scripts/modtest`.

const std = @import("std");
const testing = std.testing;
const account_mod = @import("account.zig");
const dehydrated = @import("dehydrated.zig");
const session_mod = @import("session.zig");
const wire = @import("wire.zig");
const b64 = @import("b64ct");

const Account = account_mod.Account;
const Session = session_mod.Session;
const a = testing.allocator;

const JMsg = struct { type: u8, body: []const u8, pt: []const u8 };
const JSign = struct { msg: []const u8, sig: []const u8 };
const JKeys = struct {
    curve25519: []const u8,
    ed25519: []const u8,
    otks: ?[]const []const u8 = null,
    fallback: ?[]const u8 = null,
    sign: ?JSign = null,
};
const JDehyd = struct { key: []const u8, ciphertext: []const u8, nonce: []const u8 };
const Doc = struct {
    bob: ?JKeys = null,
    dehydrated: ?JDehyd = null,
    alice: ?JKeys = null,
    session_id: ?[]const u8 = null,
    key: ?[]const u8 = null,
    msgs: []const JMsg = &.{},
    order: []const usize = &.{},
    state: ?[]const u8 = null,
    fb_alice: ?[]const u8 = null,
    fb_msg: ?JMsg = null,
};

const sign_msg = "{\"algorithms\":[\"m.olm.v1.curve25519-aes-sha2\"],\"device_id\":\"ORACLE\"}";

const Env = struct {
    io: std.Io,
    scn: []const u8,
    /// live: the fixture directory (read and written); null: replay the embedded copies
    dir: ?[]const u8,
};

fn embedded(comptime scn: []const u8, comptime file: []const u8) []const u8 {
    return @embedFile("testdata/vodozemac/" ++ scn ++ "/" ++ file);
}

fn rawFixture(env: Env, file: []const u8) ![]u8 {
    if (env.dir) |d| {
        const path = try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ d, env.scn, file });
        defer a.free(path);
        return std.Io.Dir.cwd().readFileAlloc(env.io, path, a, .limited(1 << 22));
    }
    inline for (.{ "a_otk", "a_fb", "b_otk", "b_fb", "dehydr" }) |s| {
        if (std.mem.eql(u8, s, env.scn)) {
            const names = comptime if (s[0] == 'a') .{ "0_zig", "1_voz", "2_zig", "3_voz", "4_zig" } else if (s[0] == 'd') .{ "0_voz", "1_zig", "2_voz" } else .{ "0_voz", "1_zig", "2_voz", "3_zig", "4_voz" };
            inline for (names) |f| {
                if (std.mem.eql(u8, f ++ ".json", file)) return a.dupe(u8, embedded(s, f ++ ".json"));
            }
        }
    }
    return error.NoSuchFixture;
}

fn load(env: Env, file: []const u8) !std.json.Parsed(Doc) {
    const raw = try rawFixture(env, file);
    defer a.free(raw);
    return std.json.parseFromSlice(Doc, a, raw, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
}

fn store(env: Env, file: []const u8, doc: Doc) !void {
    const text = try std.json.Stringify.valueAlloc(a, doc, .{ .whitespace = .indent_2, .emit_null_optional_fields = false });
    defer a.free(text);
    const path = try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ env.dir.?, env.scn, file });
    defer a.free(path);
    const full = try std.mem.concat(a, u8, &.{ text, "\n" });
    defer a.free(full);
    try std.Io.Dir.cwd().writeFile(env.io, .{ .sub_path = path, .data = full });
}

// ── state blob: account ‖ optional session, base64 in the fixture ────────

fn packState(acct: *const Account, sess: ?*const Session) ![]u8 {
    const la = acct.encodedLength();
    const ls = if (sess) |s| s.encodedLength() else 0;
    const buf = try a.alloc(u8, 4 + la + 1 + ls);
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    std.mem.writeInt(u32, buf[0..4], @intCast(la), .little);
    _ = try acct.toBytes(buf[4..][0..la]);
    buf[4 + la] = @intFromBool(sess != null);
    if (sess) |s| _ = try s.toBytes(buf[5 + la ..][0..ls]);
    return b64.standard_no_pad.encodeAlloc(a, buf);
}

const Restored = struct {
    acct: Account,
    sess: ?Session,
    fn deinit(r: *Restored) void {
        r.acct.deinit(a);
        if (r.sess) |*s| s.deinit(a);
    }
};

fn unpackState(text: []const u8) !Restored {
    const raw = try b64.standard_no_pad.decodeAlloc(a, text);
    defer {
        std.crypto.secureZero(u8, raw);
        a.free(raw);
    }
    const la = std.mem.readInt(u32, raw[0..4], .little);
    var r: Restored = .{ .acct = undefined, .sess = null };
    try Account.fromBytes(a, raw[4..][0..la], &r.acct);
    errdefer r.acct.deinit(a);
    if (raw[4 + la] == 1) {
        var s: Session = undefined;
        try Session.fromBytes(a, raw[5 + la ..], &s);
        r.sess = s;
    }
    return r;
}

fn b64key(k: *const [32]u8) ![]u8 {
    var out: [43]u8 = undefined;
    account_mod.keyToBase64(k, &out);
    return a.dupe(u8, &out);
}

fn jmsg(m: *const wire.OlmMessage, pt: []const u8) !JMsg {
    return .{ .type = m.messageType(), .body = try m.toBase64(a), .pt = pt };
}

fn freeMsgs(ms: []const JMsg) void {
    for (ms) |m| a.free(m.body);
    a.free(ms);
}

fn decodeMsg(m: JMsg) !wire.OlmMessage {
    return wire.OlmMessage.fromBase64(a, m.type, m.body);
}

fn checkSignature(k: JKeys) !void {
    const ed = try account_mod.keyFromBase64(k.ed25519);
    const s = k.sign.?;
    var sig: [64]u8 = undefined;
    _ = try b64.standard_no_pad.decode(&sig, s.sig);
    try Account.verify(&ed, s.msg, &sig);
}

/// Decrypt `doc.msgs` in `doc.order`, comparing plaintexts; returns how many.
fn decryptAll(sess: *Session, io: std.Io, doc: Doc, want_type: ?u8) !usize {
    for (doc.order) |i| {
        const m = doc.msgs[i];
        if (want_type) |t| try testing.expectEqual(t, m.type);
        var dm = try decodeMsg(m);
        defer dm.deinit(a);
        const pt = try sess.decrypt(a, &dm, io);
        defer a.free(pt);
        try testing.expectEqualStrings(m.pt, pt);
    }
    return doc.order.len;
}

fn encryptN(sess: *Session, texts: []const []const u8, want_type: u8) ![]JMsg {
    const out = try a.alloc(JMsg, texts.len);
    var n: usize = 0;
    errdefer {
        for (out[0..n]) |m| a.free(m.body);
        a.free(out);
    }
    for (texts) |t| {
        var m = try sess.encrypt(a, t);
        defer m.deinit(a);
        try testing.expectEqual(want_type, m.messageType());
        out[n] = try jmsg(&m, t);
        n += 1;
    }
    return out;
}

// ── stages ───────────────────────────────────────────────────────────────

/// A: Zig = Bob makes his account. Written: 0_zig.
fn stageA0(env: Env) !void {
    var acct: Account = undefined;
    Account.init(env.io, &acct);
    defer acct.deinit(a);
    const g = try acct.generateOneTimeKeys(a, env.io, 2);
    defer g.deinit(a);
    _ = acct.generateFallbackKey(env.io);
    acct.markKeysAsPublished();
    var sig: [64]u8 = undefined;
    acct.sign(sign_msg, &sig);
    const curve = try b64key(&acct.curve25519Key());
    defer a.free(curve);
    const ed = try b64key(&acct.ed25519Key());
    defer a.free(ed);
    const o0 = try b64key(&g.created[0]);
    defer a.free(o0);
    const o1 = try b64key(&g.created[1]);
    defer a.free(o1);
    const fb = try b64key(&acct.fallback.?.public);
    defer a.free(fb);
    const sig64 = try b64.standard_no_pad.encodeAlloc(a, &sig);
    defer a.free(sig64);
    const state = try packState(&acct, null);
    defer a.free(state);
    try store(env, "0_zig.json", .{
        .bob = .{ .curve25519 = curve, .ed25519 = ed, .otks = &.{ o0, o1 }, .fallback = fb, .sign = .{ .msg = sign_msg, .sig = sig64 } },
        .state = state,
    });
}

/// A: Bob creates the inbound session from vodozemac's first pre-key message,
/// decrypts the rest and replies. Reads 0_zig, 1_voz; writes 2_zig.
fn stageA2(env: Env, write: bool) !void {
    const z0 = try load(env, "0_zig.json");
    defer z0.deinit();
    const v1 = try load(env, "1_voz.json");
    defer v1.deinit();
    const alice = v1.value.alice.?;
    try checkSignature(alice);
    var st = try unpackState(z0.value.state.?);
    defer st.deinit();
    // Our own signature, recomputed, is the committed one (Ed25519 is deterministic).
    var sig: [64]u8 = undefined;
    st.acct.sign(sign_msg, &sig);
    const sig64 = try b64.standard_no_pad.encodeAlloc(a, &sig);
    defer a.free(sig64);
    try testing.expectEqualStrings(z0.value.bob.?.sign.?.sig, sig64);

    const stored = st.acct.storedOneTimeKeyCount();
    const first = v1.value.msgs[v1.value.order[0]];
    try testing.expectEqual(@as(u8, 0), first.type);
    var pk = try decodeMsg(first);
    defer pk.deinit(a);
    const their = try account_mod.keyFromBase64(alice.curve25519);
    var sess: Session = undefined;
    const r = try Session.createInbound(&st.acct, a, &their, &pk.prekey, env.io, &sess);
    defer a.free(r.plaintext);
    defer sess.deinit(a);
    try testing.expectEqualStrings(first.pt, r.plaintext);
    var id: [43]u8 = undefined;
    sess.sessionIdBase64(&id);
    try testing.expectEqualStrings(v1.value.session_id.?, &id);
    try testing.expectEqual(if (std.mem.eql(u8, v1.value.key.?, "otk")) stored - 1 else stored, st.acct.storedOneTimeKeyCount());
    try testing.expect(sess.matches(&pk.prekey));
    var d = v1.value;
    d.order = d.order[1..];
    _ = try decryptAll(&sess, env.io, d, 0);
    if (!write) return;
    const replies = try encryptN(&sess, &.{ "kappa: zig reply one", "lambda: zig reply two" }, 1);
    defer freeMsgs(replies);
    const state = try packState(&st.acct, &sess);
    defer a.free(state);
    try store(env, "2_zig.json", .{ .msgs = replies, .order = &.{ 1, 0 }, .state = state });
}

/// A: reads 2_zig (state), 3_voz; decrypts vodozemac's round (out of order), sends the final message.
fn stageA4(env: Env, write: bool) !void {
    const z2 = try load(env, "2_zig.json");
    defer z2.deinit();
    const v3 = try load(env, "3_voz.json");
    defer v3.deinit();
    var st = try unpackState(z2.value.state.?);
    defer st.deinit();
    const sess = &st.sess.?;
    _ = try decryptAll(sess, env.io, v3.value, 1);
    if (!write) return;
    const fin = try encryptN(sess, &.{"mu: zig final"}, 1);
    defer freeMsgs(fin);
    const state = try packState(&st.acct, sess);
    defer a.free(state);
    try store(env, "4_zig.json", .{ .msgs = fin, .order = &.{0}, .state = state });
}

/// B: Zig = Alice opens a session to vodozemac Bob's `key` and sends three pre-key messages.
fn stageB1(env: Env, key: []const u8) !void {
    const v0 = try load(env, "0_voz.json");
    defer v0.deinit();
    const bob = v0.value.bob.?;
    try checkSignature(bob);
    var acct: Account = undefined;
    Account.init(env.io, &acct);
    defer acct.deinit(a);
    const their = try account_mod.keyFromBase64(bob.curve25519);
    const otk = try account_mod.keyFromBase64(if (std.mem.eql(u8, key, "otk")) bob.otks.?[0] else bob.fallback.?);
    var sess: Session = undefined;
    try Session.initOutbound(&acct, &their, &otk, env.io, &sess);
    defer sess.deinit(a);
    const msgs = try encryptN(&sess, &.{ "alpha: zig first pre-key message", "beta: second", "gamma: third" }, 0);
    defer freeMsgs(msgs);
    var sig: [64]u8 = undefined;
    acct.sign(sign_msg, &sig);
    const sig64 = try b64.standard_no_pad.encodeAlloc(a, &sig);
    defer a.free(sig64);
    const curve = try b64key(&acct.curve25519Key());
    defer a.free(curve);
    const ed = try b64key(&acct.ed25519Key());
    defer a.free(ed);
    var id: [43]u8 = undefined;
    sess.sessionIdBase64(&id);
    const state = try packState(&acct, &sess);
    defer a.free(state);
    try store(env, "1_zig.json", .{
        .alice = .{ .curve25519 = curve, .ed25519 = ed, .sign = .{ .msg = sign_msg, .sig = sig64 } },
        .session_id = &id,
        .key = key,
        .msgs = msgs,
        .order = &.{ 2, 0, 1 },
        .state = state,
    });
}

/// B: reads 1_zig (state), 2_voz; decrypts vodozemac Bob's replies (reversed), sends three normal messages.
fn stageB3(env: Env, write: bool) !void {
    const z1 = try load(env, "1_zig.json");
    defer z1.deinit();
    const v2 = try load(env, "2_voz.json");
    defer v2.deinit();
    var st = try unpackState(z1.value.state.?);
    defer st.deinit();
    const sess = &st.sess.?;
    try testing.expect(!sess.hasReceivedMessage());
    _ = try decryptAll(sess, env.io, v2.value, 1);
    try testing.expect(sess.hasReceivedMessage());
    if (!write) return;
    const msgs = try encryptN(sess, &.{ "delta: zig, now normal", "epsilon", "zeta" }, 1);
    defer freeMsgs(msgs);
    const state = try packState(&st.acct, sess);
    defer a.free(state);
    try store(env, "3_zig.json", .{ .msgs = msgs, .order = &.{ 2, 0, 1 }, .state = state });
}

/// B: reads 3_zig (state), 4_voz; decrypts vodozemac's final message.
fn stageB5(env: Env) !void {
    const z3 = try load(env, "3_zig.json");
    defer z3.deinit();
    const v4 = try load(env, "4_voz.json");
    defer v4.deinit();
    var st = try unpackState(z3.value.state.?);
    defer st.deinit();
    _ = try decryptAll(&st.sess.?, env.io, v4.value, 1);
}

// ── dehydrated devices (MSC3814), scenario `dehydr` ───────────────────────

fn decodeKey32(text: []const u8) ![32]u8 {
    var k: [32]u8 = undefined;
    const r = try b64.standard_no_pad.decode(&k, text);
    if (r.len != 32) return error.BadKey;
    return k;
}

fn lessThan(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.order(u8, x, y) == .lt;
}

/// Rehydrates `d` and checks it is the device `dev` describes (identity, the
/// one-time keys as a set, the fallback key); the account goes to `out`.
fn rehydrateChecked(d: JDehyd, dev: JKeys, out: *Account) !void {
    const key = try decodeKey32(d.key);
    try dehydrated.rehydrate(a, d.ciphertext, d.nonce, &key, out);
    errdefer out.deinit(a);
    try testing.expectEqualSlices(u8, &(try account_mod.keyFromBase64(dev.curve25519)), &out.curve25519Key());
    try testing.expectEqualSlices(u8, &(try account_mod.keyFromBase64(dev.ed25519)), &out.ed25519Key());
    const want = dev.otks.?;
    try testing.expectEqual(want.len, out.storedOneTimeKeyCount());
    const got = try a.alloc([]u8, want.len);
    defer {
        for (got) |g| a.free(g);
        a.free(got);
    }
    for (out.one_time_keys.items, got) |k, *g| g.* = try b64key(&k.public);
    std.mem.sort([]u8, got, {}, lessThan);
    for (want, got) |w, g| try testing.expectEqualStrings(w, g);
    const fb = try b64key(&out.fallback.?.public);
    defer a.free(fb);
    try testing.expectEqualStrings(dev.fallback.?, fb);
    try testing.expect(out.previous_fallback == null);
}

/// D: rehydrates vodozemac's device, opens Alice's session on it and decrypts
/// her messages (0_voz); then dehydrates a Zig device and has a Zig Alice
/// write to it (1_zig). In replay the committed 1_zig is rehydrated as well.
fn stageD1(env: Env, write: bool) !void {
    const v0 = try load(env, "0_voz.json");
    defer v0.deinit();
    var dev: Account = undefined;
    try rehydrateChecked(v0.value.dehydrated.?, v0.value.bob.?, &dev);
    defer dev.deinit(a);
    const first = v0.value.msgs[v0.value.order[0]];
    var pk = try decodeMsg(first);
    defer pk.deinit(a);
    const their = try account_mod.keyFromBase64(v0.value.alice.?.curve25519);
    var sess: Session = undefined;
    const before = dev.storedOneTimeKeyCount();
    const r = try Session.createInbound(&dev, a, &their, &pk.prekey, env.io, &sess);
    defer a.free(r.plaintext);
    defer sess.deinit(a);
    try testing.expectEqualStrings(first.pt, r.plaintext);
    try testing.expectEqual(before - 1, dev.storedOneTimeKeyCount());
    var id: [43]u8 = undefined;
    sess.sessionIdBase64(&id);
    try testing.expectEqualStrings(v0.value.session_id.?, &id);
    var rest = v0.value;
    rest.order = rest.order[1..];
    _ = try decryptAll(&sess, env.io, rest, 0);
    // The fallback key survived rehydration: a session to it opens and is not consumed.
    {
        const fm = v0.value.fb_msg.?;
        var fpk = try decodeMsg(fm);
        defer fpk.deinit(a);
        const fa = try account_mod.keyFromBase64(v0.value.fb_alice.?);
        var fs: Session = undefined;
        const left = dev.storedOneTimeKeyCount();
        const fr = try Session.createInbound(&dev, a, &fa, &fpk.prekey, env.io, &fs);
        defer a.free(fr.plaintext);
        defer fs.deinit(a);
        try testing.expectEqualStrings(fm.pt, fr.plaintext);
        try testing.expectEqual(left, dev.storedOneTimeKeyCount());
        try testing.expect(dev.fallback != null);
    }

    if (!write) {
        const z1 = try load(env, "1_zig.json");
        defer z1.deinit();
        var own: Account = undefined;
        try rehydrateChecked(z1.value.dehydrated.?, z1.value.bob.?, &own);
        own.deinit(a);
        const v2 = try load(env, "2_voz.json");
        defer v2.deinit();
        try testing.expectEqualStrings(z1.value.session_id.?, v2.value.session_id.?);
        return;
    }

    var zdev: Account = undefined;
    Account.init(env.io, &zdev);
    defer zdev.deinit(a);
    const g = try zdev.generateOneTimeKeys(a, env.io, 3);
    defer g.deinit(a);
    _ = zdev.generateFallbackKey(env.io);
    zdev.markKeysAsPublished();
    _ = zdev.generateFallbackKey(env.io); // the previous one is not part of the format
    const key: [32]u8 = @splat(0x3c);
    var d = try dehydrated.dehydrate(a, env.io, &zdev, &key);
    defer d.deinit(a);

    var alice: Account = undefined;
    Account.init(env.io, &alice);
    defer alice.deinit(a);
    var out_sess: Session = undefined;
    try Session.initOutbound(&alice, &zdev.identity.public_key, &g.created[2], env.io, &out_sess);
    defer out_sess.deinit(a);
    const msgs = try encryptN(&out_sess, &.{ "alpha: zig to the dehydrated zig device", "beta", "gamma" }, 0);
    defer freeMsgs(msgs);
    var oid: [43]u8 = undefined;
    out_sess.sessionIdBase64(&oid);

    var otks: [3][]u8 = undefined;
    for (&otks, g.created) |*o, k| o.* = try b64key(&k);
    defer for (otks) |o| a.free(o);
    std.mem.sort([]u8, &otks, {}, lessThan);
    const curve = try b64key(&zdev.curve25519Key());
    defer a.free(curve);
    const ed = try b64key(&zdev.ed25519Key());
    defer a.free(ed);
    const fb = try b64key(&zdev.fallback.?.public);
    defer a.free(fb);
    const acurve = try b64key(&alice.curve25519Key());
    defer a.free(acurve);
    const aed = try b64key(&alice.ed25519Key());
    defer a.free(aed);
    const key64 = try b64.standard_no_pad.encodeAlloc(a, &key);
    defer a.free(key64);
    try store(env, "1_zig.json", .{
        .bob = .{ .curve25519 = curve, .ed25519 = ed, .otks = &.{ otks[0], otks[1], otks[2] }, .fallback = fb },
        .dehydrated = .{ .key = key64, .ciphertext = d.ciphertext, .nonce = &d.nonce },
        .alice = .{ .curve25519 = acurve, .ed25519 = aed },
        .session_id = &oid,
        .key = "otk",
        .msgs = msgs,
        .order = &.{ 2, 0, 1 },
    });
}

test "replay: dehydrated devices both ways (vodozemac device rehydrated here; ours accepted by vodozemac)" {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    try stageD1(.{ .io = th.io(), .scn = "dehydr", .dir = null }, false);
}

fn replay(scn: []const u8) !void {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const env: Env = .{ .io = th.io(), .scn = scn, .dir = null };
    if (scn[0] == 'a') {
        try stageA2(env, false);
        try stageA4(env, false);
    } else {
        const v0 = try load(env, "0_voz.json");
        defer v0.deinit();
        try checkSignature(v0.value.bob.?);
        try stageB3(env, false);
        try stageB5(env);
    }
}

test "replay: vodozemac Alice -> Zig Bob, one-time key" {
    try replay("a_otk");
}
test "replay: vodozemac Alice -> Zig Bob, fallback key" {
    try replay("a_fb");
}
test "replay: Zig Alice -> vodozemac Bob, one-time key" {
    try replay("b_otk");
}
test "replay: Zig Alice -> vodozemac Bob, fallback key" {
    try replay("b_fb");
}

fn harness(env: Env, live_root: []const u8, stage: []const u8, key: ?[]const u8) !void {
    const script = try std.fmt.allocPrint(a, "{s}/stage.sh", .{live_root});
    defer a.free(script);
    const argv: []const []const u8 = if (key) |k|
        &.{ "bash", script, stage, env.scn, k }
    else
        &.{ "bash", script, stage, env.scn };
    const r = try std.process.run(a, env.io, .{ .argv = argv });
    defer a.free(r.stdout);
    defer a.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) {
        std.debug.print("harness {s} {s} failed:\n{s}\n{s}\n", .{ stage, env.scn, r.stdout, r.stderr });
        return error.HarnessFailed;
    }
    std.debug.print("{s}", .{r.stdout});
}

test "live: all four scenarios and dehydration against the vodozemac harness (OLM_INTEROP_LIVE)" {
    const root = std.testing.environ.getPosix("OLM_INTEROP_LIVE") orelse return error.SkipZigTest;
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const dir = try std.fmt.allocPrint(a, "{s}/../../src/testdata/vodozemac", .{root});
    defer a.free(dir);
    inline for (.{ .{ "a_otk", "otk" }, .{ "a_fb", "fallback" }, .{ "b_otk", "otk" }, .{ "b_fb", "fallback" } }) |sc| {
        const env: Env = .{ .io = th.io(), .scn = sc[0], .dir = dir };
        const kind: []const u8 = sc[1];
        if (sc[0][0] == 'a') {
            try stageA0(env);
            try harness(env, root, "a1", kind);
            try stageA2(env, true);
            try harness(env, root, "a3", null);
            try stageA4(env, true);
            try harness(env, root, "a5", null);
        } else {
            try harness(env, root, "b0", null);
            try stageB1(env, if (std.mem.eql(u8, kind, "otk")) "otk" else "fallback");
            try harness(env, root, "b2", null);
            try stageB3(env, true);
            try harness(env, root, "b4", null);
            try stageB5(env);
        }
    }
    const env: Env = .{ .io = th.io(), .scn = "dehydr", .dir = dir };
    try harness(env, root, "d0", null);
    try stageD1(env, true);
    try harness(env, root, "d2", null);
    try stageD1(env, false); // the fresh fixtures replay too
}
