// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening line.
//! Run it through `../../../scripts/checks/ctgrind.sh omemo`, which builds
//! every mode/taint combination and prints the control table.
//!
//! Not wired into `zig build test-omemo`: memcheck's context count is
//! valgrind's own output. `zig build check-ctgrind` only compiles it.
//!
//! ## What this measures
//!
//! The secrets are the device's Ed25519 identity seed and the Curve25519
//! scalar derived from it, the signed-prekey and one-time-prekey secrets,
//! then the ratchet's root key, chain keys and current ratchet secret, the
//! payload key and the ratchet plaintext. Key generation draws from the
//! entropy source, whose output memcheck sees as defined; the harness
//! therefore builds the real objects through the real API and TAINTS the
//! secret fields in place before the operation under test.
//!
//!  * `session` — X3DH and the ratchet in use: Alice `initActive` (identity
//!    secret tainted), the payload layer (`payload.encrypt` under a tainted
//!    key, the tainted `key || tag` through the ratchet), `Session.encrypt`
//!    (an `OMEMOKeyExchange`), Bob's `initPassive` (identity, signed-prekey
//!    and prekey secrets tainted: X3DH, MAC verify, ratchet decrypt),
//!    `parseKeyMaterial` and `payload.decrypt` on the tainted plaintext, Bob's
//!    reply, an empty OMEMO message, and one more each way. The wire bytes,
//!    the decrypted lengths and the allocator index are marked defined: all
//!    public (see `declassifyLen`).
//!  * `device` — `initFromSeed` with a tainted seed (identity derivation,
//!    signed-prekey signature), `rotateSignedPreKey`, `generatePreKeys`,
//!    `signLabel`, `bundle` + `verify` + `select`, and the prekey lookups.
//!  * `codec` — `Device.toBytes`/`fromBytes` and `Session.toBytes`/`fromBytes`
//!    with every secret tainted.
//!
//! ## The propagation witness
//!
//! Every result is printed as `ctgrind_result={x}` over its bytes; the hex
//! formatter is not constant-time, so the total is non-zero while the in-file
//! count is the real figure.

const std = @import("std");
const builtin = @import("builtin");
const omemo = @import("root.zig");

const Device = omemo.Device;
const Session = omemo.Session;
const payload = omemo.payload;

const Target = enum { session, device, codec };
const Taint = enum { yes, no };

/// A `std.Io` whose `randomSecure` hands back DETERMINISTIC bytes (and delegates
/// the rest to a real inner `std.Io`, same construction as `entropy`'s own
/// `CountingIo` and bfv's harness): every key the module draws is reproducible,
/// so the harness's printed output has a stable digest. The bytes are NOT
/// tainted at the draw (that would taint the public keys derived from them);
/// the secret fields are tainted in place instead (`taint*` below).
const SyntheticIo = struct {
    inner: std.Io,
    vtable: std.Io.VTable = undefined,
    counter: u64 = 0,

    fn io(self: *SyntheticIo) std.Io {
        self.vtable = self.inner.vtable.*;
        self.vtable.randomSecure = onRandomSecure;
        self.vtable.swapCancelProtection = onSwapCancelProtection;
        return .{ .userdata = self, .vtable = &self.vtable };
    }

    fn onRandomSecure(userdata: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
        const self: *SyntheticIo = @ptrCast(@alignCast(userdata.?));
        self.counter += 1;
        var st = std.crypto.hash.sha3.Shake256.init(.{});
        st.update("ctgrind-omemo-harness-entropy-v1");
        st.update(std.mem.asBytes(&self.counter));
        st.squeeze(buffer);
    }

    fn onSwapCancelProtection(userdata: ?*anyopaque, new: std.Io.CancelProtection) std.Io.CancelProtection {
        const self: *SyntheticIo = @ptrCast(@alignCast(userdata.?));
        return self.inner.swapCancelProtection(new);
    }
};

fn taintBytes(t: Taint, bytes: []u8) void {
    if (t == .yes) std.valgrind.memcheck.makeMemUndefined(bytes);
}

fn taintDevice(t: Taint, d: *Device) void {
    taintBytes(t, &d.identity.dh.secret_key);
    taintBytes(t, &d.identity.ed25519.secret_key.bytes);
    taintBytes(t, &d.spk.key_pair.secret_key);
    if (d.old_spk) |*o| taintBytes(t, &o.key_pair.secret_key);
    for (d.prekeys.items) |*k| taintBytes(t, &k.key_pair.secret_key);
}

fn taintSession(t: Taint, s: *Session) void {
    const r = &s.ratchet;
    taintBytes(t, &r.dhs.secret_key);
    taintBytes(t, &r.rk);
    if (r.cks) |*c| taintBytes(t, c);
    if (r.ckr) |*c| taintBytes(t, c);
}

/// What goes on the wire is public. Left tainted, the receiver's MAC check
/// and the decoders would report public data.
fn declassify(bytes: []const u8) void {
    std.valgrind.memcheck.makeMemDefined(bytes);
}

/// A decrypted length comes out of the PKCS#7 unpad, so it is tainted; it is
/// the message's public length, and left tainted it poisons the harness's
/// own allocator (the bump index moved by it).
fn declassifyLen(pt: *[]u8, fba: *std.heap.FixedBufferAllocator) void {
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&pt.len));
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&fba.end_index));
}

/// Print the plaintext the harness SENT (public length), checked against the
/// returned one under -fvalgrind (see megolm's harness for why).
fn show(pt: []u8, sent: []const u8) !void {
    if (builtin.valgrind_support and pt.len != sent.len) return error.PlaintextLength;
    std.debug.print("ctgrind_result={x}\n", .{pt.ptr[0..sent.len]});
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse
        return error.UnknownTarget;
    const taint = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse
        return error.UnknownTaint;

    std.debug.print("valgrind_support={} target={t}\n", .{ builtin.valgrind_support, target });

    var heap: [1 << 18]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&heap);
    const gpa = fba.allocator();

    var threaded = std.Io.Threaded.init(std.heap.page_allocator, .{}); // global-alloc-ok: one-shot ctgrind diagnostic binary, no caller to take one from
    defer threaded.deinit();
    var synth: SyntheticIo = .{ .inner = threaded.io() };
    const io = synth.io();

    switch (target) {
        .session => {
            var alice: Device = undefined;
            Device.init(io, 100, &alice);
            var bob: Device = undefined;
            Device.init(io, 100, &bob);
            try bob.generatePreKeys(gpa, io, 3);
            try bob.rotateSignedPreKey(io, 200); // an old signed prekey as well
            var bundle = try bob.bundle(gpa);
            const peer = try bundle.select(1);
            taintDevice(taint, &alice);
            taintDevice(taint, &bob);

            var sa: Session = undefined;
            try Session.initActive(&alice, &peer, io, &sa);
            taintSession(taint, &sa);

            // Payload layer under a tainted key; `key || tag` through the ratchet.
            const content = "<envelope>a payload longer than one AES block</envelope>";
            var enc = try payload.encrypt(gpa, io, content);
            taintBytes(taint, &enc.key_material.key);
            const km = enc.key_material.toBytes();
            declassify(enc.ciphertext);
            declassify(&enc.key_material.tag);
            const kx = try sa.encrypt(gpa, &km);
            declassify(kx.bytes);

            var sb: Session = undefined;
            var got = try Session.initPassive(&bob, gpa, kx.bytes, io, &sb);
            declassifyLen(&got, &fba);
            try show(got, &km);
            taintSession(taint, &sb);
            const recv = try payload.parseKeyMaterial(got);
            var opened = try payload.decrypt(gpa, &recv.key_material, enc.ciphertext);
            declassifyLen(&opened, &fba);
            try show(opened, content);

            // Bob answers with an empty OMEMO message, then a key material.
            const e1 = try sb.encrypt(gpa, &payload.empty_key_material);
            declassify(e1.bytes);
            var g1 = try sa.decrypt(gpa, e1.bytes, io);
            declassifyLen(&g1, &fba);
            try show(g1, &payload.empty_key_material);
            _ = try payload.parseKeyMaterial(g1);

            const e2 = try sa.encrypt(gpa, &km);
            declassify(e2.bytes);
            var g2 = try sb.decrypt(gpa, e2.bytes, io);
            declassifyLen(&g2, &fba);
            try show(g2, &km);
            sa.deinit(gpa);
            sb.deinit(gpa);
        },
        .device => {
            var seed: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash("ctgrind-omemo-seed-v1", &seed, .{});
            taintBytes(taint, &seed);
            var d: Device = undefined;
            try Device.initFromSeed(&seed, io, 100, &d);
            try d.generatePreKeys(gpa, io, 3);
            try d.rotateSignedPreKey(io, 200);
            const label_sig = d.signLabel("ctgrind label");
            declassify(&label_sig);
            std.debug.print("ctgrind_result={x}\n", .{label_sig});
            // The signatures are public once published.
            declassify(&d.spk.signature);
            if (d.old_spk) |*o| declassify(&o.signature);
            var b = try d.bundle(gpa);
            declassify(&b.signed_prekey_signature);
            declassify(&b.identity_key);
            if (!b.verify()) return error.BundleVerify;
            _ = try b.select(0);
            _ = d.preKeyById(2);
            _ = d.signedPreKeyById(1);
            _ = d.hidePreKey(2);
            _ = d.deletePreKey(1);
            d.deleteHiddenPreKeys();
            std.debug.print("ctgrind_result={x}\n", .{d.identity.dh.secret_key});
            std.debug.print("ctgrind_result={x}\n", .{d.prekeys.items[0].key_pair.secret_key});
        },
        .codec => {
            var alice: Device = undefined;
            Device.init(io, 100, &alice);
            var bob: Device = undefined;
            Device.init(io, 100, &bob);
            try bob.generatePreKeys(gpa, io, 3);
            try bob.rotateSignedPreKey(io, 200);
            var bundle = try bob.bundle(gpa);
            const peer = try bundle.select(0);
            taintDevice(taint, &alice);
            taintDevice(taint, &bob);

            const bytes = try bob.toBytes(gpa);
            var back: Device = undefined;
            try Device.fromBytes(gpa, bytes, &back);
            std.debug.print("ctgrind_result={x}\n", .{back.identity.dh.secret_key});
            std.debug.print("ctgrind_result={x}\n", .{back.prekeys.items[0].key_pair.secret_key});

            var sa: Session = undefined;
            try Session.initActive(&alice, &peer, io, &sa);
            taintSession(taint, &sa);
            const enc = try sa.encrypt(gpa, "codec session");
            declassify(enc.bytes);
            var sbuf: [Session.max_encoded_length]u8 = undefined;
            const sbytes = try sa.toBytes(&sbuf);
            var sback: Session = undefined;
            try Session.fromBytes(gpa, sbytes, &sback);
            std.debug.print("ctgrind_result={x}\n", .{sback.ratchet.rk});
            std.debug.print("ctgrind_result={x}\n", .{sback.ratchet.dhs.secret_key});
            sback.deinit(gpa);
            sa.deinit(gpa);
        },
    }
}
