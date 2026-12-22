// SPDX-License-Identifier: MIT

//! Dead-stack probe for every secret entry point of the module
//! (`testkit.stackprobe`, CONVENTIONS.md §2.1.1): `Device.init` / `initFromSeed` /
//! `rotateSignedPreKey` / `generatePreKeys` / `signLabel` / `toBytes` / `fromBytes`,
//! `Session.initActive` / `initPassive` / `encrypt` / `decrypt` (DH step) /
//! `decryptKeyExchange` / `toBytes` / `fromBytes`, and the payload layer
//! (`encryptWithKeyInto`, `encryptInto`, `decrypt`, `parseKeyMaterialInto`). The wire
//! codecs and the public `Bundle` hold public data only and are not probed.
//!
//! Residue rule (needle-free) plus needles for what a caller hands over: the
//! secret inputs, the `out` buffers and the plaintext. Randomness comes from a
//! RECORDING `std.Io` (a copy of `Threaded`'s vtable whose `randomSecure` hands
//! out `SHA-512(label || draw index)` and logs each draw), so the keys a call
//! mints internally are needles too. Every wrapper rewinds the draw counter.
//!
//! The long-lived `Device` / `Session` hold their secrets by design; the target
//! is copies left in DEAD frames. ReleaseFast/ReleaseSmall only
//! (`skipUnlessOptimized`, a runtime skip so the body is type-checked in every
//! mode). The engine measures a NEGATIVE, a POSITIVE and a RESIDUE control in
//! the same binary before every call.

const std = @import("std");
const sp = @import("testkit").stackprobe;
const device_mod = @import("device.zig");
const session_mod = @import("session.zig");
const payload = @import("payload.zig");

const Device = device_mod.Device;
const Session = session_mod.Session;
const X25519 = std.crypto.dh.X25519;
const Sha512 = std.crypto.hash.sha2.Sha512;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;

/// `verbose = true` prints every call's depths (sizes a burn); keep it false
/// when committing (stderr from a passing test fails the full lane).
const verbose = false;

const P = sp.Probe(.{ .verbose = verbose });

// ── recording Io ────────────────────────────────────────────────────────────

var threaded: std.Io.Threaded = undefined;
var rec_vtable: std.Io.VTable = undefined;
var rec_label: u8 = 0;
var rec_counter: usize = 0;
var rec_log: [16][64]u8 = @splat(@splat(0));
var rec_io: std.Io = undefined;

fn recSecure(_: ?*anyopaque, buf: []u8) std.Io.RandomSecureError!void {
    var o: usize = 0;
    var blk: usize = 0;
    var h: [64]u8 = undefined;
    while (o < buf.len) : (blk += 1) {
        var s = Sha512.init(.{});
        s.update("omemo-probe-draw");
        s.update(&[_]u8{rec_label});
        s.update(std.mem.asBytes(&rec_counter));
        s.update(std.mem.asBytes(&blk));
        s.final(&h);
        const k = @min(64, buf.len - o);
        @memcpy(buf[o..][0..k], h[0..k]);
        o += k;
    }
    if (rec_counter < rec_log.len) @memcpy(rec_log[rec_counter][0..@min(64, buf.len)], buf[0..@min(64, buf.len)]);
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

/// The bytes of draw `i` of the last (rewound) call (an X25519 seed is the secret key).
fn draw(i: usize) []const u8 {
    return rec_log[i][0..32];
}

// ── fixtures ────────────────────────────────────────────────────────────────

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

/// Deterministic, high-entropy bytes (a hash of a label).
fn seedBytes(comptime N: usize, label: []const u8, i: u8) [N]u8 {
    var out: [N]u8 = undefined;
    var o: usize = 0;
    var ctr: u8 = 0;
    while (o < N) : (ctr += 1) {
        var h = Sha512.init(.{});
        h.update(label);
        h.update(&[_]u8{ i, ctr });
        var d: [64]u8 = undefined;
        h.final(&d);
        const k = @min(64, N - o);
        @memcpy(out[o..][0..k], d[0..k]);
        o += k;
    }
    return out;
}

var alice_dev: Device = undefined;
var bob_dev: Device = undefined;
var peer: device_mod.PeerBundle = undefined;
var sa0: Session = undefined; // Alice, before her first message
var sb0: Session = undefined; // Bob, after the key exchange
var m1: session_mod.Encrypted = undefined; // Alice's first message (key exchange)
var m2: session_mod.Encrypted = undefined; // Alice's second message (key exchange)
var reply: session_mod.Encrypted = undefined; // Bob's reply (DH ratchet step on Alice)
var km1: [48]u8 = undefined;
var km2: [48]u8 = undefined;
var km_reply: [48]u8 = undefined;
var km_enc: [48]u8 = undefined;
var seed_in: [32]u8 = undefined;

var dev_work: Device = undefined;
var dev_out: Device = undefined;
var pk_buf: [8]device_mod.PreKey = undefined;
var sess_work: Session = undefined;
var sess_out: Session = undefined;
var recv_out: payload.Received = undefined;

var dev_ser: []u8 = undefined;
var sess_ser: [Session.max_encoded_length]u8 = undefined;
var sess_ser_len: usize = 0;

var pay_key: [32]u8 = undefined;
var pay_plain: [57]u8 = undefined;
var pay_enc: payload.Encrypted = undefined;
var pay_out: payload.Encrypted = undefined;

/// `dst` = `src` with its own prekey list (the originals live in `keep`).
fn cloneDevice(dst: *Device, src: *const Device) void {
    dst.* = src.*;
    dst.prekeys = .initBuffer(&pk_buf);
    dst.prekeys.appendSliceAssumeCapacity(src.prekeys.items);
}

fn setUp(ci: u8) !void {
    keep_fba = std.heap.FixedBufferAllocator.init(&keep_buf);
    setUpIo();
    rec_label = ci;
    rewind();
    km1 = seedBytes(48, "omemo-km1", ci);
    km2 = seedBytes(48, "omemo-km2", ci);
    km_reply = seedBytes(48, "omemo-kmr", ci);
    km_enc = seedBytes(48, "omemo-kme", ci);
    seed_in = seedBytes(32, "omemo-seed", ci);
    pay_key = seedBytes(32, "omemo-paykey", ci);
    pay_plain = seedBytes(57, "omemo-payplain", ci);
    Device.init(rec_io, 1000, &alice_dev);
    Device.init(rec_io, 1000, &bob_dev);
    try bob_dev.generatePreKeys(keep(), rec_io, 3);
    var bundle = try bob_dev.bundle(keep());
    peer = try bundle.select(0);
    try Session.initActive(&alice_dev, &peer, rec_io, &sa0);
    var tmp = sa0;
    m1 = try tmp.encrypt(keep(), &km1);
    m2 = try tmp.encrypt(keep(), &km2);
    var bob_tmp: Device = undefined;
    cloneDevice(&bob_tmp, &bob_dev);
    const got = try Session.initPassive(&bob_tmp, keep(), m1.bytes, rec_io, &sb0);
    try std.testing.expectEqualSlices(u8, &km1, got);
    var tb = sb0;
    reply = try tb.encrypt(keep(), &km_reply);
    dev_ser = try bob_dev.toBytes(keep());
    pay_enc = try payload.encryptWithKey(keep(), &pay_key, &pay_plain);
}

// ── adapters: the only block that depends on the call shapes ────────────────

noinline fn callDeviceInit() void {
    rewind();
    Device.init(rec_io, 1000, &dev_out);
}
noinline fn callInitFromSeed() error{InvalidIdentityKey}!void {
    rewind();
    return Device.initFromSeed(&seed_in, rec_io, 1000, &dev_out);
}
noinline fn callRotate() error{ IdsExhausted, KeyMismatch }!void {
    rewind();
    dev_work = alice_dev;
    return dev_work.rotateSignedPreKey(rec_io, 2000);
}
noinline fn callGenPre() device_mod.DeviceError!void {
    rewind();
    dev_work = alice_dev;
    dev_work.prekeys = .empty;
    return dev_work.generatePreKeys(work(), rec_io, 3);
}
noinline fn callSignLabel() [64]u8 {
    return bob_dev.signLabel("omemo probe label");
}
noinline fn callDevToBytes() std.mem.Allocator.Error![]u8 {
    return bob_dev.toBytes(work());
}
noinline fn callDevFromBytes() Device.DecodeError!void {
    return Device.fromBytes(work(), dev_ser, &dev_out);
}
noinline fn callInitActive() session_mod.InitActiveError!void {
    rewind();
    return Session.initActive(&alice_dev, &peer, rec_io, &sess_out);
}
noinline fn callInitPassive() session_mod.InitPassiveError![]u8 {
    rewind();
    cloneDevice(&dev_work, &bob_dev);
    return Session.initPassive(&dev_work, work(), m1.bytes, rec_io, &sess_out);
}
noinline fn callEncrypt() session_mod.EncryptError!session_mod.Encrypted {
    sess_work = sa0;
    return sess_work.encrypt(work(), &km_enc);
}
noinline fn callDecryptStep() session_mod.DecryptError![]u8 {
    rewind();
    sess_work = sa0;
    return sess_work.decrypt(work(), reply.bytes, rec_io);
}
noinline fn callDecryptKx() session_mod.DecryptError![]u8 {
    rewind();
    sess_work = sb0;
    return sess_work.decryptKeyExchange(work(), m2.bytes, rec_io);
}
noinline fn callSessionToBytes() Session.EncodeError![]u8 {
    return sa0.toBytes(&sess_ser);
}
noinline fn callSessionFromBytes() Session.DecodeError!void {
    return Session.fromBytes(work(), sess_ser[0..sess_ser_len], &sess_out);
}
noinline fn callPayEncryptWithKey() payload.EncryptError!void {
    return payload.encryptWithKeyInto(work(), &pay_key, &pay_plain, &pay_out);
}
noinline fn callPayEncrypt() payload.EncryptError!void {
    rewind();
    return payload.encryptInto(work(), rec_io, &pay_plain, &pay_out);
}
noinline fn callPayDecrypt() payload.DecryptError![]u8 {
    return payload.decrypt(work(), &pay_enc.key_material, pay_enc.ciphertext);
}
noinline fn callParse() payload.ParseError!void {
    return payload.parseKeyMaterialInto(&recv_out, &km1);
}
// END ADAPTERS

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

/// The payload key schedule (HKDF-SHA256(0^32, key, "OMEMO Payload", 80)).
fn payKeys(key: *const [32]u8) [80]u8 {
    var prk = HkdfSha256.extract(&@as([32]u8, @splat(0)), key);
    var okm: [80]u8 = undefined;
    HkdfSha256.expand(&okm, "OMEMO Payload", prk);
    prk = undefined;
    return okm;
}

test "STACKPROBE: no key, DH or ratchet residue on the dead stack (omemo)" {
    try sp.skipUnlessOptimized();
    for (0..2) |ci| {
        try setUp(@intCast(ci));
        defer threaded.deinit();
        const a = &alice_dev;
        const b = &bob_dev;

        // Device.init: the identity seed (draw 0) and the signed prekey (draw 1).
        _ = try P.run("Device.init", callDeviceInit, .{}, &.{ draw(0), draw(1) }, .{});
        _ = try P.run("Device.initFromSeed", callInitFromSeed, .{}, &.{ &seed_in, draw(0) }, .{});
        _ = try P.run("Device.rotateSignedPreKey", callRotate, .{}, &.{ draw(0), &a.identity.dh.secret_key }, .{});
        _ = try P.run("Device.generatePreKeys", callGenPre, .{}, &.{ draw(0), draw(1), draw(2) }, .{});
        const seed_b = b.identity.ed25519.secret_key.seed();
        _ = try P.run("Device.signLabel", callSignLabel, .{}, &.{ &seed_b, &b.identity.dh.secret_key }, .{});

        // Device codec: the serialisation holds every secret.
        const bytes = try b.toBytes(keep());
        _ = try P.run("Device.toBytes", callDevToBytes, .{}, &.{ bytes, &seed_b, &b.spk.key_pair.secret_key }, .{});
        _ = try P.run("Device.fromBytes", callDevFromBytes, .{}, &.{ bytes, &seed_b, &b.spk.key_pair.secret_key }, .{});

        // Session.initActive: identity DH secret, ephemeral (draw 0), ratchet key (draw 1), the four DHs, RK / CKs.
        {
            rewind();
            try Session.initActive(a, &peer, rec_io, &sess_out);
            const ek = rec_log[0][0..32];
            const d1 = dhOut(&a.identity.dh.secret_key, &peer.signed_prekey);
            const d2 = dhOut(ek, &b.identity.dh.public_key);
            const d3 = dhOut(ek, &peer.signed_prekey);
            const d4 = dhOut(ek, &peer.prekey);
            const rk = sess_out.ratchet.rk;
            const cks = sess_out.ratchet.cks.?;
            _ = try P.run("Session.initActive", callInitActive, .{}, &.{ &a.identity.dh.secret_key, draw(0), draw(1), &d1, &d2, &d3, &d4, &rk, &cks }, .{});
        }

        // Session.initPassive: Bob's identity / signed prekey / one-time prekey secrets, the DHs, the new
        // ratchet key (draw 0), RK and the plaintext.
        {
            const opk_sk = b.prekeys.items[0].key_pair.secret_key;
            const ek = &sa0.exchange.ek;
            const d1 = dhOut(&b.spk.key_pair.secret_key, &a.identity.dh.public_key);
            const d2 = dhOut(&b.identity.dh.secret_key, ek);
            const d3 = dhOut(&b.spk.key_pair.secret_key, ek);
            const d4 = dhOut(&opk_sk, ek);
            const rk = sb0.ratchet.rk;
            _ = try P.run("Session.initPassive", callInitPassive, .{}, &.{ &b.identity.dh.secret_key, &b.spk.key_pair.secret_key, &opk_sk, &d1, &d2, &d3, &d4, &rk, draw(0), &km1 }, .{});
        }

        // Session.encrypt: root / chain key, message key and next chain key, the plaintext.
        {
            const s = &sa0.ratchet;
            const step = kdfCk(&s.cks.?);
            _ = try P.run("Session.encrypt", callEncrypt, .{}, &.{ &s.rk, &s.dhs.secret_key, &s.cks.?, &step.mk, &step.ck, &km_enc }, .{});
        }

        // Session.decrypt with a DH ratchet step (Alice receives Bob's first reply).
        {
            const s = &sa0.ratchet;
            rewind();
            var tmp = sa0;
            const pt = try tmp.decrypt(work(), reply.bytes, rec_io);
            try std.testing.expectEqualSlices(u8, &km_reply, pt);
            const new_sk = rec_log[0][0..32];
            const rkey = tmp.ratchet.dhr.?;
            const dh_recv = dhOut(&s.dhs.secret_key, &rkey);
            const dh_send = dhOut(new_sk, &rkey);
            _ = try P.run("Session.decrypt (DH step)", callDecryptStep, .{}, &.{ &s.rk, &s.dhs.secret_key, &s.cks.?, draw(0), &dh_recv, &dh_send, &km_reply }, .{});
        }

        // Session.decryptKeyExchange: the next message of the same chain (no DH step).
        {
            const s = &sb0.ratchet;
            const step = kdfCk(&s.ckr.?);
            _ = try P.run("Session.decryptKeyExchange", callDecryptKx, .{}, &.{ &s.rk, &s.dhs.secret_key, &s.ckr.?, &step.mk, &step.ck, &km2 }, .{});
        }

        // Session codec.
        const sser = try sa0.toBytes(&sess_ser);
        sess_ser_len = sser.len;
        _ = try P.run("Session.toBytes", callSessionToBytes, .{}, &.{ sser[75..], &sa0.ratchet.rk }, .{});
        _ = try P.run("Session.fromBytes", callSessionFromBytes, .{}, &.{ sser[75..], &sa0.ratchet.rk }, .{});

        // Payload layer: key, derived key schedule, plaintext.
        const ks = payKeys(&pay_key);
        _ = try P.run("payload.encryptWithKey", callPayEncryptWithKey, .{}, &.{ &pay_key, &ks, &pay_plain }, .{});
        _ = try P.run("payload.encrypt", callPayEncrypt, .{}, &.{ draw(0), &pay_plain }, .{});
        const ks2 = payKeys(&pay_enc.key_material.key);
        _ = try P.run("payload.decrypt", callPayDecrypt, .{}, &.{ &pay_enc.key_material.key, &ks2, &pay_plain }, .{});
        // A plain copy into the caller's `out`: no burn by design, needles only.
        _ = try P.run("payload.parseKeyMaterialInto", callParse, .{}, &.{&km1}, .{ .burn = false });
    }
}
