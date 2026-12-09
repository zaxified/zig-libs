// SPDX-License-Identifier: MIT

//! Dead-stack probe for every secret entry point of the module
//! (`testkit.stackprobe`, CONVENTIONS.md §2.1.1): `Account.init` / `sign` /
//! `generateOneTimeKeys` / `generateFallbackKey` / `toBytes` / `fromBytes` and
//! `Session.initOutbound` / `createInbound` / `encrypt` / `decrypt` (with and
//! without a DH ratchet step) / `toBytes` / `fromBytes`, the sealed codecs
//! (`toSealedBytes` / `fromSealedBytes` of both) and MSC3814's
//! `dehydrated.dehydrate` / `rehydrate`. The wire codecs
//! (`wire.zig`) hold public data only and are not probed.
//!
//! Residue rule (needle-free) plus needles for what a caller hands over: the
//! secret inputs, the `out` buffers and the plaintext. Randomness comes from a
//! RECORDING `std.Io` (a copy of `Threaded`'s vtable whose `randomSecure`
//! hands out `SHA-512(label || draw index)` and logs each draw), so the keys
//! a call mints internally are needles too. Every wrapper rewinds the draw
//! counter, so a call is repeatable.
//!
//! The long-lived `Account` / `Session` hold their secrets by design; the
//! target is copies left in DEAD frames. ReleaseFast/ReleaseSmall only
//! (`skipUnlessOptimized`, a runtime skip so the body is type-checked in every
//! mode). The engine measures a NEGATIVE, a POSITIVE and a RESIDUE control in
//! the same binary before every call.

const std = @import("std");
const builtin = @import("builtin");
const sp = @import("testkit").stackprobe;
const account_mod = @import("account.zig");
const session_mod = @import("session.zig");
const wire = @import("wire.zig");
const pickle = @import("pickle.zig");
const dehydrated = @import("dehydrated.zig");
const legacy = @import("legacy.zig");
const pickle_env = @import("pickle_env.zig");

const Account = account_mod.Account;
const Session = session_mod.Session;
const X25519 = std.crypto.dh.X25519;
const Sha512 = std.crypto.hash.sha2.Sha512;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

/// `verbose = true` prints every call's depths (sizes a burn); keep it false
/// when committing (stderr from a passing test fails the full lane).
const verbose = false;

const P = sp.Probe(.{ .verbose = verbose });

// ── recording Io ────────────────────────────────────────────────────────────

var threaded: std.Io.Threaded = undefined;
var rec_vtable: std.Io.VTable = undefined;
var rec_label: u8 = 0;
var rec_counter: usize = 0;
var rec_log: [16][64]u8 = undefined;
var rec_len: [16]usize = @splat(0);
var rec_io: std.Io = undefined;

fn recSecure(_: ?*anyopaque, buf: []u8) std.Io.RandomSecureError!void {
    var o: usize = 0;
    var blk: usize = 0;
    var h: [64]u8 = undefined;
    while (o < buf.len) : (blk += 1) {
        var s = Sha512.init(.{});
        s.update("olm-probe-draw");
        s.update(&[_]u8{rec_label});
        s.update(std.mem.asBytes(&rec_counter));
        s.update(std.mem.asBytes(&blk));
        s.final(&h);
        const k = @min(64, buf.len - o);
        @memcpy(buf[o..][0..k], h[0..k]);
        o += k;
    }
    if (rec_counter < rec_log.len) {
        @memcpy(rec_log[rec_counter][0..@min(64, buf.len)], buf[0..@min(64, buf.len)]);
        rec_len[rec_counter] = buf.len;
    }
    rec_counter += 1;
}

fn setUpIo() void {
    threaded = std.Io.Threaded.init(std.testing.allocator, .{});
    const base = threaded.io();
    rec_vtable = base.vtable.*;
    rec_vtable.randomSecure = recSecure;
    rec_io = .{ .userdata = base.userdata, .vtable = &rec_vtable };
}

fn rewind() void {
    rec_counter = 0;
}

/// The bytes of draw `i` of the last (rewound) call: an X25519 seed is the secret key.
fn draw(i: usize) []const u8 {
    return rec_log[i][0..32];
}

// ── fixtures ────────────────────────────────────────────────────────────────

const pt1 = "olm probe plaintext: first message of the conversation";
const pt2 = "olm probe plaintext: second message, same chain";
const pt_reply = "olm probe plaintext: the reply of the other side";
const pt_enc = "olm probe plaintext: encrypt under the probe";

var keep_buf: [65536]u8 = undefined;
var keep_fba: std.heap.FixedBufferAllocator = undefined;
fn keep() std.mem.Allocator {
    return keep_fba.allocator();
}

var work_buf: [65536]u8 = undefined;
var work_fba: std.heap.FixedBufferAllocator = undefined;
fn work() std.mem.Allocator {
    work_fba = std.heap.FixedBufferAllocator.init(&work_buf);
    return work_fba.allocator();
}

var alice_pristine: Account = undefined;
var bob_pristine: Account = undefined;
var sa0: Session = undefined; // Alice, before her first message
var sb0: Session = undefined; // Bob, after the first pre-key message
var m1: wire.OlmMessage = undefined; // Alice's first (pre-key) message
var m2: wire.OlmMessage = undefined; // Alice's second message
var reply: wire.OlmMessage = undefined; // Bob's reply (DH ratchet step on Alice)
var otk_pub: [32]u8 = undefined;

var acct_work: Account = undefined;
var acct_out: Account = undefined;
var otk_buf: [8]account_mod.OneTimeKey = undefined;
var sess_work: Session = undefined;
var sess_out: Session = undefined;

var sig_out: [64]u8 = undefined;
var acct_ser: [512]u8 = undefined;
var acct_ser_len: usize = 0;
var sess_ser: [Session.max_encoded_length]u8 = undefined;
var sess_ser_len: usize = 0;
/// Irregular bytes: a needle needs a 16-byte window that does not repeat.
const pickle_key: pickle.PickleKey = blk: {
    var k: pickle.PickleKey = undefined;
    for (&k, 0..) |*b, i| b.* = @truncate((i * i * 113 + i * 29 + 0x5e) ^ (i << 3));
    break :blk k;
};
var acct_sealed: [512 + pickle.overhead]u8 = undefined;
var acct_sealed_len: usize = 0;
var sess_sealed: [Session.max_encoded_length + pickle.overhead]u8 = undefined;
var sess_sealed_len: usize = 0;
var dehyd: dehydrated.Dehydrated = undefined;

/// `dst` = `src` with its own one-time key list (the originals live in `keep`).
fn cloneAccount(dst: *Account, src: *const Account) void {
    dst.* = src.*;
    dst.one_time_keys = .initBuffer(&otk_buf);
    dst.one_time_keys.appendSliceAssumeCapacity(src.one_time_keys.items);
}

fn setUp(ci: u8) !void {
    keep_fba = std.heap.FixedBufferAllocator.init(&keep_buf);
    setUpIo();
    rec_label = ci;
    rewind();
    Account.init(rec_io, &alice_pristine);
    Account.init(rec_io, &bob_pristine);
    const g = try bob_pristine.generateOneTimeKeys(keep(), rec_io, 2);
    _ = g;
    _ = bob_pristine.generateFallbackKey(rec_io);
    bob_pristine.markKeysAsPublished();
    otk_pub = bob_pristine.one_time_keys.items[0].public;
    try Session.initOutbound(&alice_pristine, &bob_pristine.identity.public_key, &otk_pub, rec_io, &sa0);
    var tmp = sa0;
    m1 = try tmp.encrypt(keep(), pt1);
    m2 = try tmp.encrypt(keep(), pt2);
    var bob_tmp: Account = undefined;
    cloneAccount(&bob_tmp, &bob_pristine);
    const got = try Session.createInbound(&bob_tmp, keep(), &alice_pristine.identity.public_key, &m1.prekey, rec_io, &sb0);
    try std.testing.expectEqualStrings(pt1, got.plaintext);
    var tb = sb0;
    reply = try tb.encrypt(keep(), pt_reply);
}

// ── adapters: the only block that depends on the call shapes ────────────────

noinline fn callAccountInit() void {
    rewind();
    Account.init(rec_io, &acct_out);
}
noinline fn callSign() void {
    alice_pristine.sign(pt1, &sig_out);
}
noinline fn callGenerate() account_mod.AccountError!account_mod.GenerateResult {
    rewind();
    acct_work = alice_pristine;
    acct_work.one_time_keys = .empty;
    return acct_work.generateOneTimeKeys(work(), rec_io, 3);
}
noinline fn callFallback() ?[32]u8 {
    rewind();
    acct_work = alice_pristine;
    acct_work.one_time_keys = .empty;
    return acct_work.generateFallbackKey(rec_io);
}
noinline fn callAccountToBytes() Account.EncodeError![]u8 {
    return bob_pristine.toBytes(&acct_ser);
}
noinline fn callAccountFromBytes() Account.DecodeError!void {
    return Account.fromBytes(work(), acct_ser[0..acct_ser_len], &acct_out);
}
noinline fn callOutbound() session_mod.OutboundError!void {
    rewind();
    return Session.initOutbound(&alice_pristine, &bob_pristine.identity.public_key, &otk_pub, rec_io, &sess_out);
}
noinline fn callInbound() session_mod.InboundError!session_mod.InboundResult {
    rewind();
    cloneAccount(&acct_work, &bob_pristine);
    return Session.createInbound(&acct_work, work(), &alice_pristine.identity.public_key, &m1.prekey, rec_io, &sess_out);
}
noinline fn callEncrypt() session_mod.EncryptError!wire.OlmMessage {
    sess_work = sa0;
    return sess_work.encrypt(work(), pt_enc);
}
noinline fn callDecryptStep() @typeInfo(@TypeOf(Session.decrypt)).@"fn".return_type.? {
    rewind();
    sess_work = sa0;
    return sess_work.decrypt(work(), &reply, rec_io);
}
noinline fn callDecryptPlain() @typeInfo(@TypeOf(Session.decrypt)).@"fn".return_type.? {
    rewind();
    sess_work = sb0;
    return sess_work.decrypt(work(), &m2, rec_io);
}
noinline fn callSessionToBytes() Session.EncodeError![]u8 {
    return sa0.toBytes(&sess_ser);
}
noinline fn callSessionFromBytes() Session.DecodeError!void {
    return Session.fromBytes(work(), sess_ser[0..sess_ser_len], &sess_out);
}
noinline fn callAccountToSealed() Account.EncodeError![]u8 {
    rewind();
    return bob_pristine.toSealedBytes(rec_io, &pickle_key, &acct_sealed);
}
noinline fn callAccountFromSealed() Account.SealedDecodeError!void {
    return Account.fromSealedBytes(work(), acct_sealed[0..acct_sealed_len], &pickle_key, &acct_out);
}
noinline fn callSessionToSealed() Session.EncodeError![]u8 {
    rewind();
    return sa0.toSealedBytes(rec_io, &pickle_key, &sess_sealed);
}
noinline fn callSessionFromSealed() Session.SealedDecodeError!void {
    return Session.fromSealedBytes(work(), sess_sealed[0..sess_sealed_len], &pickle_key, &sess_out);
}
noinline fn callDehydrate() dehydrated.DehydrateError!dehydrated.Dehydrated {
    rewind();
    return dehydrated.dehydrate(work(), rec_io, &bob_pristine, &pickle_key);
}
var plain_pickle: [512]u8 = undefined;
var plain_pickle_len: usize = 0;
noinline fn callEncodePickle() void {
    dehydrated.encodePickle(&bob_pristine, plain_pickle[0..plain_pickle_len]);
}
noinline fn callDecodePickle() dehydrated.RehydrateError!void {
    return dehydrated.decodePickle(work(), plain_pickle[0..plain_pickle_len], &acct_out);
}
noinline fn callRehydrate() dehydrated.RehydrateError!void {
    return dehydrated.rehydrate(work(), dehyd.ciphertext, &dehyd.nonce, &pickle_key, &acct_out);
}
const libolm_pass = "olm probe libolm passphrase, irregular \x07\x91\xc3 bytes";
var libolm_text: []u8 = undefined;
var libolm_plain_buf: [512]u8 = undefined;
var libolm_prk: [32]u8 = undefined;
var libolm_h: [64]u8 = undefined;
var libolm_okm: [80]u8 = undefined;
noinline fn callLibolmAccount() legacy.ImportError!void {
    return legacy.accountFromLibolm(work(), libolm_text, libolm_pass, &acct_out);
}
noinline fn callSealLibolm() std.mem.Allocator.Error![]u8 {
    return pickle_env.seal(work(), plain_pickle[0..plain_pickle_len], libolm_pass);
}
// END ADAPTERS

/// libolm's account layout (version 4) for `acc` (expanded Ed25519 secret: SHA-512 of the seed, clamped).
fn libolmAccountPlain(acc: *const Account, out: []u8) []u8 {
    var o: usize = 0;
    const put = struct {
        fn f(buf: []u8, at: *usize, bytes: []const u8) void {
            @memcpy(buf[at.*..][0..bytes.len], bytes);
            at.* += bytes.len;
        }
        fn u32be(buf: []u8, at: *usize, v: u32) void {
            std.mem.writeInt(u32, buf[at.*..][0..4], v, .big);
            at.* += 4;
        }
    };
    put.u32be(out, &o, legacy.libolm_account_version);
    put.f(out, &o, &acc.signing.public_key.bytes);
    Sha512.hash(&acc.signing.secret_key.seed(), &libolm_h, .{});
    std.crypto.ecc.Edwards25519.scalar.clamp(libolm_h[0..32]);
    put.f(out, &o, &libolm_h);
    put.f(out, &o, &acc.identity.public_key);
    put.f(out, &o, &acc.identity.secret_key);
    put.u32be(out, &o, @intCast(acc.one_time_keys.items.len));
    for (acc.one_time_keys.items) |k| {
        put.u32be(out, &o, @intCast(k.id));
        put.f(out, &o, &[_]u8{@intFromBool(k.published)});
        put.f(out, &o, &k.public);
        put.f(out, &o, &k.secret);
    }
    put.f(out, &o, &[_]u8{1});
    const f = acc.fallback.?;
    put.u32be(out, &o, @intCast(f.id));
    put.f(out, &o, &[_]u8{@intFromBool(f.published)});
    put.f(out, &o, &f.public);
    put.f(out, &o, &f.secret);
    put.u32be(out, &o, @intCast(acc.next_key_id - 1));
    return out[0..o];
}

fn dhOut(sk: *const [32]u8, pk: *const [32]u8) [32]u8 {
    return X25519.scalarmult(sk.*, pk.*) catch unreachable;
}

fn kdfCk(ck: *const [32]u8) struct { mk: [32]u8, ck: [32]u8 } {
    var mk: [32]u8 = undefined;
    var next: [32]u8 = undefined;
    HmacSha256.create(&mk, &[_]u8{0x01}, ck);
    HmacSha256.create(&next, &[_]u8{0x02}, ck);
    return .{ .mk = mk, .ck = next };
}

test "STACKPROBE: no key, DH or ratchet residue on the dead stack (olm)" {
    try sp.skipUnlessOptimized();
    for (0..2) |ci| {
        try setUp(@intCast(ci));
        defer threaded.deinit();
        const a = &alice_pristine;
        const b = &bob_pristine;

        // Account.init: the Ed25519 seed (draw 0) and the Curve25519 secret (draw 1).
        _ = try P.run("Account.init", callAccountInit, .{}, &.{ draw(0), draw(1), &a.identity.secret_key }, .{});

        // Account.sign: the signing seed.
        const seed_a = a.signing.secret_key.seed();
        _ = try P.run("Account.sign", callSign, .{}, &.{&seed_a}, .{});

        // generateOneTimeKeys(3): three X25519 seeds (draws 0..2).
        _ = try P.run("Account.generateOneTimeKeys", callGenerate, .{}, &.{ draw(0), draw(1), draw(2) }, .{});

        // generateFallbackKey: one seed.
        _ = try P.run("Account.generateFallbackKey", callFallback, .{}, &.{draw(0)}, .{});

        // Account codec: the serialisation holds every secret.
        const ser = try b.toBytes(&acct_ser);
        acct_ser_len = ser.len;
        _ = try P.run("Account.toBytes", callAccountToBytes, .{}, &.{ ser, &b.identity.secret_key }, .{});
        _ = try P.run("Account.fromBytes", callAccountFromBytes, .{}, &.{ ser, &b.identity.secret_key }, .{});

        // Session.initOutbound: base key (draw 0), ratchet key T0 (draw 1), the three DH outputs, R0 / C0.
        {
            rewind();
            try Session.initOutbound(a, &b.identity.public_key, &otk_pub, rec_io, &sess_out);
            const base_sk = rec_log[0][0..32];
            const d1 = dhOut(&a.identity.secret_key, &otk_pub);
            const d2 = dhOut(base_sk, &b.identity.public_key);
            const d3 = dhOut(base_sk, &otk_pub);
            const rk = sess_out.ratchet.rk;
            const cks = sess_out.ratchet.cks.?;
            _ = try P.run("Session.initOutbound", callOutbound, .{}, &.{ draw(0), draw(1), &a.identity.secret_key, &d1, &d2, &d3, &rk, &cks }, .{});
        }

        // Session.createInbound: Bob's one-time and identity secrets, the DH outputs, the new ratchet key
        // (draw 0), R0 / C0 and the plaintext.
        {
            const otk_sk = b.one_time_keys.items[0].secret;
            const d1 = dhOut(&otk_sk, &a.identity.public_key);
            const d2 = dhOut(&b.identity.secret_key, &m1.prekey.base_key);
            const d3 = dhOut(&otk_sk, &m1.prekey.base_key);
            const rk = sb0.ratchet.rk;
            const ck0 = sb0.ratchet.chains[0].ck;
            _ = try P.run("Session.createInbound", callInbound, .{}, &.{ &otk_sk, &b.identity.secret_key, &d1, &d2, &d3, &rk, &ck0, draw(0), pt1 }, .{});
        }

        // Session.encrypt: root / chain key, the message key and the next chain key, the plaintext.
        {
            const s = &sa0.ratchet;
            const step = kdfCk(&s.cks.?);
            _ = try P.run("Session.encrypt", callEncrypt, .{}, &.{ &s.rk, &s.dhs.secret_key, &s.cks.?, &step.mk, &step.ck, pt_enc }, .{});
        }

        // Session.decrypt with a DH ratchet step (Alice receives Bob's first reply).
        {
            const s = &sa0.ratchet;
            rewind();
            var tmp = sa0;
            const pt = try tmp.decrypt(work(), &reply, rec_io);
            try std.testing.expectEqualStrings(pt_reply, pt);
            const new_sk = rec_log[0][0..32];
            const dh_recv = dhOut(&s.dhs.secret_key, &reply.normal.ratchet_key);
            const dh_send = dhOut(new_sk, &reply.normal.ratchet_key);
            _ = try P.run("Session.decrypt (DH step)", callDecryptStep, .{}, &.{ &s.rk, &s.dhs.secret_key, &s.cks.?, draw(0), &dh_recv, &dh_send, pt_reply }, .{});
        }

        // Session.decrypt of the next message of the same chain (no DH step).
        {
            const c = &sb0.ratchet.chains[0];
            const step = kdfCk(&c.ck);
            _ = try P.run("Session.decrypt (same chain)", callDecryptPlain, .{}, &.{ &sb0.ratchet.rk, &sb0.ratchet.dhs.secret_key, &c.ck, &step.mk, &step.ck, pt2 }, .{});
        }

        // Session codec.
        const sser = try sa0.toBytes(&sess_ser);
        sess_ser_len = sser.len;
        _ = try P.run("Session.toBytes", callSessionToBytes, .{}, &.{ sser[97..], &sa0.ratchet.rk }, .{});
        _ = try P.run("Session.fromBytes", callSessionFromBytes, .{}, &.{ sser[97..], &sa0.ratchet.rk }, .{});

        // Sealed codecs: the plaintext serialisation, the secrets in it and the pickle key.
        const otk0 = b.one_time_keys.items[0].secret;
        const seed_b = b.signing.secret_key.seed();
        acct_sealed_len = (try b.toSealedBytes(rec_io, &pickle_key, &acct_sealed)).len;
        _ = try P.run("Account.toSealedBytes", callAccountToSealed, .{}, &.{ ser, &b.identity.secret_key, &otk0, &pickle_key }, .{});
        _ = try P.run("Account.fromSealedBytes", callAccountFromSealed, .{}, &.{ ser, &b.identity.secret_key, &otk0, &pickle_key }, .{});
        sess_sealed_len = (try sa0.toSealedBytes(rec_io, &pickle_key, &sess_sealed)).len;
        _ = try P.run("Session.toSealedBytes", callSessionToSealed, .{}, &.{ sser[97..], &sa0.ratchet.rk, &pickle_key }, .{});
        _ = try P.run("Session.fromSealedBytes", callSessionFromSealed, .{}, &.{ sser[97..], &sa0.ratchet.rk, &pickle_key }, .{});

        // MSC3814 dehydration: identity, signing seed, one-time and fallback secrets, the key.
        const fb_sk = b.fallback.?.secret;
        _ = try P.run("dehydrated.dehydrate", callDehydrate, .{}, &.{ &b.identity.secret_key, &seed_b, &otk0, &fb_sk, &pickle_key }, .{});
        dehyd = try dehydrated.dehydrate(keep(), rec_io, b, &pickle_key);
        plain_pickle_len = dehydrated.pickleLength(b);
        dehydrated.encodePickle(b, plain_pickle[0..plain_pickle_len]);
        _ = try P.run("dehydrated.encodePickle", callEncodePickle, .{}, &.{ &b.identity.secret_key, &seed_b, &otk0, &fb_sk }, .{});
        _ = try P.run("dehydrated.decodePickle", callDecodePickle, .{}, &.{ &b.identity.secret_key, &seed_b, &otk0, &fb_sk }, .{});
        _ = try P.run("dehydrated.rehydrate", callRehydrate, .{}, &.{ &b.identity.secret_key, &seed_b, &otk0, &fb_sk, &pickle_key }, .{});

        // libolm text import and the envelope's seal: the passphrase, the HKDF output (AES and MAC keys),
        // the secrets inside.
        {
            // Static buffers: a needle held in the test's own frame would be found as residue.
            const plain = libolmAccountPlain(b, &libolm_plain_buf);
            @memcpy(plain_pickle[0..plain.len], plain);
            plain_pickle_len = plain.len;
            libolm_text = try pickle_env.seal(keep(), plain, libolm_pass);
            const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
            libolm_prk = Hkdf.extract(&[_]u8{0}, libolm_pass);
            Hkdf.expand(&libolm_okm, pickle_env.info, libolm_prk);
            const ed_a = plain[4 + 32 ..][0..32];
            const ed_prefix = plain[4 + 32 + 32 ..][0..32];
            _ = try P.run("legacy.accountFromLibolm", callLibolmAccount, .{}, &.{ libolm_pass, libolm_okm[0..32], libolm_okm[32..64], &b.identity.secret_key, &otk0, ed_a, ed_prefix, &fb_sk }, .{});
            _ = try P.run("pickle_env.seal", callSealLibolm, .{}, &.{ libolm_pass, libolm_okm[0..32], libolm_okm[32..64], &b.identity.secret_key, &otk0, ed_a }, .{});
        }
    }
}
