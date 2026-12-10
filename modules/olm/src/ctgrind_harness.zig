// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening line.
//! Run it through `../../../scripts/checks/ctgrind.sh olm`, which builds every
//! mode/taint combination and prints the control table.
//!
//! Not wired into `zig build test-olm`: memcheck's context count is valgrind's
//! own output. `zig build check-ctgrind` only compiles it.
//!
//! ## What this measures
//!
//! The secrets are the account's Curve25519 identity secret and Ed25519 signing
//! key, the one-time and fallback secret keys, and (after a session is built)
//! the ratchet's root key, chain keys and current ratchet secret. Key
//! generation draws from the entropy source, whose output memcheck sees as
//! defined; the harness therefore builds the real objects through the real API
//! and TAINTS the secret fields in place before the operation under test.
//!
//!  * `session` — 3DH both ways and the ratchet in use: Alice `initOutbound`
//!    (identity secret tainted), `encrypt` (a pre-key message), the wire
//!    encode/decode, Bob's `createInbound` (identity and one-time secrets
//!    tainted: 3DH, MAC verify, decrypt, one-time key removal), Bob's reply
//!    (normal message) decrypted by Alice, and one more each way. The wire
//!    messages, the decrypted length and the allocator index are marked
//!    defined: all public (see `declassify`).
//!  * `account` — `sign` with the tainted signing key and the strict
//!    `verify`, one-time/fallback key generation, then the lookups
//!    (`findOneTimeSecret`, `removeOneTimeKey`) with the secrets tainted.
//!  * `codec` — `Account.toBytes`/`fromBytes` and `Session.toBytes`/`fromBytes`
//!    with every secret tainted.
//!  * `import` — the importers of libolm's legacy pickles (`legacy.zig`,
//!    `pickle_env.zig`), on REAL libolm output (`testdata/libolm`): the envelope
//!    (`pickle_env.open` and `seal`) with the passphrase tainted (HKDF, HMAC, AES-CBC,
//!    the MAC verdict, the unpad), then `accountFromLibolmPlain` and
//!    `sessionFromLibolmPlain` on the decrypted layouts with every secret field
//!    tainted in place (identity and signing secrets, one-time and fallback secrets,
//!    root, chain and skipped message keys). The structure (version, counts, flags,
//!    public keys) stays defined: it is public. vodozemac's JSON form is NOT
//!    measured: its secrets are decimal text, which `std.json`/`parseInt` read digit
//!    by digit, a format property of a one-off migration path (SPEC Hardening line).
//!
//! ## The propagation witness
//!
//! Every result is printed as `ctgrind_result={x}` over its bytes; the hex
//! formatter is not constant-time, so the total is non-zero while the in-file
//! count is the real figure.

const std = @import("std");
const builtin = @import("builtin");
const olm = @import("root.zig");

const Target = enum { session, account, codec, import };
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
        st.update("ctgrind-olm-harness-entropy-v1");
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

fn taintAccount(t: Taint, a: *olm.Account) void {
    taintBytes(t, &a.identity.secret_key);
    taintBytes(t, &a.signing.secret_key.bytes);
    for (a.one_time_keys.items) |*k| taintBytes(t, &k.secret);
    if (a.fallback) |*f| taintBytes(t, &f.secret);
    if (a.previous_fallback) |*f| taintBytes(t, &f.secret);
}

fn taintSession(t: Taint, s: *olm.Session) void {
    const r = &s.ratchet;
    taintBytes(t, &r.dhs.secret_key);
    taintBytes(t, &r.rk);
    if (r.cks) |*c| taintBytes(t, c);
    if (r.ckr) |*c| taintBytes(t, c);
    for (r.chains[0..r.chain_count]) |*c| taintBytes(t, &c.ck);
}

/// What goes on the wire is public: the ciphertext and the MAC. Left tainted
/// the receiver's MAC check and the decoder would report public data.
fn declassifyMessage(m: *olm.Message) void {
    std.valgrind.memcheck.makeMemDefined(m.ciphertext);
    std.valgrind.memcheck.makeMemDefined(&m.mac);
}

fn declassifyOlm(m: *olm.OlmMessage) void {
    switch (m.*) {
        .prekey => |*p| declassifyMessage(&p.message),
        .normal => |*n| declassifyMessage(n),
    }
}

/// The plaintext LENGTH comes out of the PKCS#7 unpad, so it is tainted; it
/// is the message's public length, and left tainted it poisons the harness's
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

const LibolmFx = struct {
    passphrase: []const u8,
    bob_account: struct { pickle: []const u8 },
    sessions: struct { alice_with_skipped: struct { pickle: []const u8 }, bob_two_chains: struct { pickle: []const u8 } },
};

/// Marks the secret fields of libolm's account layout (version 4) tainted, in place.
fn taintLibolmAccount(t: Taint, plain: []u8) void {
    std.valgrind.memcheck.makeMemDefined(plain); // the layout was decrypted under a PUBLIC passphrase
    taintBytes(t, plain[36..100]); // Ed25519 expanded secret
    taintBytes(t, plain[132..164]); // Curve25519 secret
    const n_otk = std.mem.readInt(u32, plain[164..168], .big);
    var p: usize = 168;
    for (0..n_otk) |_| {
        taintBytes(t, plain[p + 4 + 1 + 32 ..][0..32]);
        p += 4 + 1 + 32 + 32;
    }
    const n_fb = plain[p];
    p += 1;
    for (0..n_fb) |_| {
        taintBytes(t, plain[p + 4 + 1 + 32 ..][0..32]);
        p += 4 + 1 + 32 + 32;
    }
}

/// Same for libolm's session layout (version 1): root key, the sending chain's secret and
/// chain key, every receiving chain key, every skipped message key.
fn taintLibolmSession(t: Taint, plain: []u8) void {
    std.valgrind.memcheck.makeMemDefined(plain);
    taintBytes(t, plain[101..133]);
    var p: usize = 133;
    const n_send = std.mem.readInt(u32, plain[p..][0..4], .big);
    p += 4;
    for (0..n_send) |_| {
        taintBytes(t, plain[p + 32 ..][0..64]); // secret, chain key
        p += 32 * 3 + 4;
    }
    const n_recv = std.mem.readInt(u32, plain[p..][0..4], .big);
    p += 4;
    for (0..n_recv) |_| {
        taintBytes(t, plain[p + 32 ..][0..32]);
        p += 32 * 2 + 4;
    }
    const n_mk = std.mem.readInt(u32, plain[p..][0..4], .big);
    p += 4;
    for (0..n_mk) |_| {
        taintBytes(t, plain[p + 32 ..][0..32]);
        p += 32 * 2 + 4;
    }
}

/// The `import` target, out of `main` so that the other targets' code is not reshuffled by it.
noinline fn runImport(taint: Taint, io: std.Io, gpa: std.mem.Allocator) !void {
    var parsed = try std.json.parseFromSlice(LibolmFx, std.heap.page_allocator, @embedFile("testdata/libolm/fixtures.json"), .{ .ignore_unknown_fields = true }); // global-alloc-ok: one-shot diagnostic binary; public fixture text
    defer parsed.deinit();
    const fx = parsed.value;
    // The envelope under a TAINTED passphrase: HKDF, HMAC, AES-CBC, the MAC verdict, the unpad. Its own
    // allocator: the plaintext length (the unpad's output, the pickle's public length) drives the
    // allocation, so the bump index of THIS allocator is tainted and must not reach the other one.
    var heap2: [1 << 14]u8 = undefined;
    var fba2 = std.heap.FixedBufferAllocator.init(&heap2);
    var pass: [64]u8 = undefined;
    @memcpy(pass[0..fx.passphrase.len], fx.passphrase);
    const key = pass[0..fx.passphrase.len];
    taintBytes(taint, key);
    const opened = try olm.pickle_env.open(fba2.allocator(), fx.bob_account.pickle, key);
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&opened.len));
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&fba2.end_index));
    std.valgrind.memcheck.makeMemDefined(opened);
    std.debug.print("ctgrind_result={x}\n", .{opened[0..8]});

    // The layouts, with the secret fields tainted in place (the structure is public).
    const apub = try olm.pickle_env.open(gpa, fx.bob_account.pickle, fx.passphrase);
    taintLibolmAccount(taint, apub);
    var acc: olm.Account = undefined;
    try olm.legacy.accountFromLibolmPlain(gpa, apub, &acc);
    std.debug.print("ctgrind_result={x}\n", .{acc.identity.secret_key});
    std.debug.print("ctgrind_result={x}\n", .{acc.one_time_keys.items[0].secret});
    std.debug.print("ctgrind_result={x}\n", .{acc.expanded.?.a});
    acc.deinit(gpa);
    inline for (.{ fx.sessions.alice_with_skipped.pickle, fx.sessions.bob_two_chains.pickle }) |text| {
        const splain = try olm.pickle_env.open(gpa, text, fx.passphrase);
        taintLibolmSession(taint, splain);
        var sess: olm.Session = undefined;
        try olm.legacy.sessionFromLibolmPlain(gpa, io, splain, &sess);
        std.debug.print("ctgrind_result={x}\n", .{sess.ratchet.rk});
        sess.deinit(gpa);
    }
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

    var alice: olm.Account = undefined;
    olm.Account.init(io, &alice);
    var bob: olm.Account = undefined;
    olm.Account.init(io, &bob);
    const gen = try bob.generateOneTimeKeys(gpa, io, 3);
    _ = bob.generateFallbackKey(io);
    _ = bob.generateFallbackKey(io);

    switch (target) {
        .session => {
            taintAccount(taint, &alice);
            taintAccount(taint, &bob);
            const bob_id = bob.curve25519Key();
            var sa: olm.Session = undefined;
            try olm.Session.initOutbound(&alice, &bob_id, &gen.created[1], io, &sa);
            taintSession(taint, &sa);

            const first = "first olm plaintext";
            var m1 = try sa.encrypt(gpa, first);
            declassifyOlm(&m1);
            const wire1 = try m1.encode(gpa);
            var m1b = try olm.OlmMessage.fromParts(gpa, m1.messageType(), wire1);

            var sb: olm.Session = undefined;
            var r = try olm.Session.createInbound(&bob, gpa, &alice.curve25519Key(), &m1b.prekey, io, &sb);
            declassifyLen(&r.plaintext, &fba);
            try show(r.plaintext, first);
            taintSession(taint, &sb);

            const reply = "a reply from bob, longer than one AES block";
            var m2 = try sb.encrypt(gpa, reply);
            declassifyOlm(&m2);
            var m2b = try olm.OlmMessage.fromParts(gpa, m2.messageType(), try m2.encode(gpa));
            var d2 = try sa.decrypt(gpa, &m2b, io);
            declassifyLen(&d2, &fba);
            try show(d2, reply);

            const third = "alice again, now a normal message";
            var m3 = try sa.encrypt(gpa, third);
            declassifyOlm(&m3);
            var d3 = try sb.decrypt(gpa, &m3, io);
            declassifyLen(&d3, &fba);
            try show(d3, third);
            sa.deinit(gpa);
            sb.deinit(gpa);
        },
        .account => {
            const fb_pub = bob.unpublishedFallbackKey().?;
            taintAccount(taint, &alice);
            taintAccount(taint, &bob);
            const msg = "ctgrind olm account message";
            var sig: [olm.account.signature_length]u8 = undefined;
            alice.sign(msg, &sig);
            std.valgrind.memcheck.makeMemDefined(&sig);
            try olm.Account.verify(&alice.ed25519Key(), msg, &sig);
            std.debug.print("ctgrind_result={x}\n", .{sig});
            // Lookups compare PUBLIC keys; the secrets they return stay tainted.
            const s1 = bob.findOneTimeSecret(&gen.created[0]).?;
            std.debug.print("ctgrind_result={x}\n", .{s1.*});
            const s2 = bob.findOneTimeSecret(&fb_pub).?;
            std.debug.print("ctgrind_result={x}\n", .{s2.*});
            _ = bob.removeOneTimeKey(&gen.created[2]);
            _ = bob.forgetFallbackKey();
            std.debug.print("ctgrind_result={x}\n", .{bob.one_time_keys.items[0].secret});
        },
        .import => try runImport(taint, io, gpa),
        .codec => {
            taintAccount(taint, &alice);
            taintAccount(taint, &bob);
            const bob_id = bob.curve25519Key();
            var buf: [8192]u8 = undefined;
            const ab = try bob.toBytes(&buf);
            var back: olm.Account = undefined;
            try olm.Account.fromBytes(gpa, ab, &back);
            std.debug.print("ctgrind_result={x}\n", .{back.identity.secret_key});
            std.debug.print("ctgrind_result={x}\n", .{back.one_time_keys.items[0].secret});

            var sa: olm.Session = undefined;
            try olm.Session.initOutbound(&alice, &bob_id, &gen.created[0], io, &sa);
            taintSession(taint, &sa);
            var m1 = try sa.encrypt(gpa, "codec session");
            declassifyOlm(&m1);
            var sbuf: [olm.Session.max_encoded_length]u8 = undefined;
            const sbytes = try sa.toBytes(&sbuf);
            var sback: olm.Session = undefined;
            try olm.Session.fromBytes(gpa, sbytes, &sback);
            std.debug.print("ctgrind_result={x}\n", .{sback.ratchet.rk});
            std.debug.print("ctgrind_result={x}\n", .{sback.ratchet.dhs.secret_key});
            sback.deinit(gpa);
            sa.deinit(gpa);
        },
    }
}
