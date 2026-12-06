// SPDX-License-Identifier: MIT

//! Dead-stack residue probe for every secret path of the module: the Double
//! Ratchet `initAlice`, `initBob`, `encrypt` and `decrypt` with a DH ratchet
//! step. Kept in the module per `CONVENTIONS.md` §9.
//!
//! Engine as `hpke`'s probe (form). ReleaseFast/ReleaseSmall only —
//! Debug and ReleaseSafe fill `undefined` with 0xaa. Randomness comes from a
//! RECORDING `std.Io`: a copy of `Threaded`'s vtable whose `randomSecure` hands
//! out `SHA-512(label ‖ draw index)` and logs every draw, so the secrets a call
//! mints internally (a new ratchet key) are needles. Each adapter rewinds the
//! draw counter, so a call is repeatable and a pre-run in `setUp` yields the
//! same draws.
//!
//! ⚠ The long-lived `ratchet.State` is a by-design holder of the root / chain
//! keys; the target is copies left in DEAD frames by the calls.
//!
//! ⛔ A zero is only readable next to the two controls in the same binary: a
//! NEGATIVE control (a call that never sees a secret, must find 0) and a
//! POSITIVE control (a call that parks a key in a local, must find it).

const std = @import("std");
const builtin = @import("builtin");
const compat = @import("test_shim.zig");
const ratchet = @import("ratchet.zig");
const X25519 = std.crypto.dh.X25519;
const Sha512 = std.crypto.hash.sha2.Sha512;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

// ── engine (as hpke/p256 probes form) ──
const WINDOW = 256 * 1024;
const LEAK = 32;
const W = 16; // needle window

/// Set `true` to print every call's residue and dirty depth (sizes a burn).
const verbose = false;

// ── needle set ──────────────────────────────────────────────────────────────

const max_windows = 8192;

const Needles = struct {
    win: [max_windows]u128 = undefined,
    owner: [max_windows]u8 = undefined,
    len: usize = 0,
    names: [32][]const u8 = undefined,
    n_names: usize = 0,

    fn addImage(self: *Needles, name: []const u8, image: []const u8) void {
        const id: u8 = @intCast(self.lookupName(name));
        var i: usize = 0;
        while (i + W <= image.len) : (i += 1) {
            self.win[self.len] = std.mem.readInt(u128, image[i..][0..W], .little);
            self.owner[self.len] = id;
            self.len += 1;
        }
    }

    fn lookupName(self: *Needles, name: []const u8) usize {
        for (self.names[0..self.n_names], 0..) |n, i| if (std.mem.eql(u8, n, name)) return i;
        self.names[self.n_names] = name;
        self.n_names += 1;
        return self.n_names - 1;
    }

    /// The image and its byte reversal (a big-endian value is often held
    /// little-endian, and the reverse).
    fn addBytes(self: *Needles, name: []const u8, b: []const u8) void {
        self.addImage(name, b);
        var r: [256]u8 = undefined;
        @memcpy(r[0..b.len], b);
        std.mem.reverse(u8, r[0..b.len]);
        self.addImage(name, r[0..b.len]);
    }

    fn sort(self: *Needles) void {
        const Ctx = struct {
            n: *Needles,
            pub fn lessThan(c: @This(), a: usize, b: usize) bool {
                return c.n.win[a] < c.n.win[b];
            }
            pub fn swap(c: @This(), a: usize, b: usize) void {
                std.mem.swap(u128, &c.n.win[a], &c.n.win[b]);
                std.mem.swap(u8, &c.n.owner[a], &c.n.owner[b]);
            }
        };
        std.sort.pdqContext(0, self.len, Ctx{ .n = self });
    }

    fn find(self: *const Needles, v: u128) ?u8 {
        var lo: usize = 0;
        var hi: usize = self.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (self.win[mid] < v) lo = mid + 1 else hi = mid;
        }
        return if (lo < self.len and self.win[lo] == v) self.owner[lo] else null;
    }
};

const Hits = [32]usize;

// ── the measured region ─────────────────────────────────────────────────────
//
// The region is addressed directly, below a fixed distance (`PAD`) under the
// probe's own stack position, and the measured call runs under a `PAD`-deep
// frame (`shim`), so its frames start inside the region. `paint` and
// `snapshot` run at the probe's own depth with frames far smaller than `PAD`:
// no instrument frame overlaps the region, so even the call's shallowest
// frames (a wrapper's by-value copies) are seen. The earlier form claimed an
// uninitialised buffer at the call's depth instead, and the claiming frame's
// own header and locals hid the top few hundred bytes (a stale
// negative-control hit there, and a positive control that went blind when
// the scan function grew a local).
const PAD = 2048;

var region_lo: usize = 0;
var region_hi: usize = 0;
var snap: [WINDOW]u8 = undefined;

/// An address inside a frame called from the probe — below the probe's
/// own frame, at the depth `paint`/`shim`/`snapshot` start at.
noinline fn stackHere() usize {
    var x: u8 = 0;
    std.mem.doNotOptimizeAway(&x);
    return @intFromPtr(&x);
}

noinline fn paint() void {
    const p: [*]volatile u8 = @ptrFromInt(region_lo);
    for (0..WINDOW) |i| p[i] = 0xC7;
}

/// Run `call` `PAD` bytes deeper than the probe, so its frames lie inside the
/// region. `pad` is touched after the call too, so it cannot be a tail call.
noinline fn shim(call: *const fn () void) void {
    var pad: [PAD]u8 = undefined;
    std.mem.doNotOptimizeAway(&pad);
    call();
    std.mem.doNotOptimizeAway(&pad);
}

noinline fn snapshot() void {
    const p: [*]const volatile u8 = @ptrFromInt(region_lo);
    for (&snap, 0..) |*d, i| d.* = p[i];
}

/// Count needle windows in the last snapshot, one per run of overlapping
/// windows. `hit_min_depth`/`hit_max_depth`: bytes below the region's top.
var hit_min_depth: usize = 0;
var hit_max_depth: usize = 0;

fn scan(needles: *const Needles) Hits {
    var hits: Hits = @splat(0);
    hit_min_depth = 0;
    hit_max_depth = 0;
    var skip_until: usize = 0;
    var i: usize = 0;
    while (i + W <= WINDOW) : (i += 1) {
        if (i < skip_until) continue;
        if (needles.find(std.mem.readInt(u128, snap[i..][0..W], .little))) |id| {
            hits[id] += 1;
            const d = WINDOW - i;
            if (hit_min_depth == 0 or d < hit_min_depth) hit_min_depth = d;
            if (d > hit_max_depth) hit_max_depth = d;
            skip_until = i + W;
        }
    }
    return hits;
}

/// How deep the last call's frames reached below the region's top.
fn dirtyDepth() usize {
    var i: usize = 0;
    while (i < WINDOW and snap[i] == 0xC7) : (i += 1) {}
    return WINDOW - i;
}

/// Negative control: public data only, same depth.
noinline fn callInnocent() void {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("public", &out, .{});
    std.mem.doNotOptimizeAway(&out);
}

/// Positive control: parks a secret in a stack local and returns.
var leak_src: [LEAK]u8 = undefined;
noinline fn callLeaky() void {
    var local: [512]u8 = undefined;
    @memset(&local, 0);
    local[100..][0..LEAK].* = leak_src;
    std.mem.doNotOptimizeAway(&local);
}

/// Zero the callee-saved registers before a measured call: they still hold
/// the TEST's values — needles it just computed — and the call's prologue
/// spills them into its frame, where the scan credits them to the call
/// (a negative-control "hit" of `x mod q` between two saved stack
/// pointers in `callInnocent`'s frame, gone when the setup code changed). The
/// compiler saves and restores the probe's own values around the asm.
inline fn scrubCalleeSaved() void {
    if (builtin.cpu.arch == .x86_64) asm volatile (
        \\xorl %%ebx, %%ebx
        \\xorl %%r12d, %%r12d
        \\xorl %%r13d, %%r13d
        \\xorl %%r14d, %%r14d
        \\xorl %%r15d, %%r15d
        ::: .{ .rbx = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true });
}

/// `inline`: as its own frame it ran the call deeper than the region top
/// `runProbe` computed.
inline fn measure(call: *const fn () void, n: *const Needles) Hits {
    scrubCalleeSaved();
    paint();
    shim(call);
    snapshot();
    return scan(n);
}

fn runProbe(label: []const u8, call: *const fn () void, n: *const Needles) !usize {
    region_hi = stackHere() - PAD;
    region_lo = region_hi - WINDOW;

    const neg = measure(callInnocent, n);
    const pos = measure(callLeaky, n);

    var total: Hits = @splat(0);
    var shallowest: usize = 0;
    var deepest: usize = 0;
    for (0..5) |_| {
        for (&total, measure(call, n)) |*t, x| t.* += x;
        if (hit_min_depth != 0 and (shallowest == 0 or hit_min_depth < shallowest)) shallowest = hit_min_depth;
        if (hit_max_depth > deepest) deepest = hit_max_depth;
    }
    scrubCalleeSaved();
    paint();
    shim(call);
    snapshot();
    const depth = dirtyDepth();

    var sum: usize = 0;
    for (total) |h| sum += h;
    var neg_sum: usize = 0;
    for (neg) |h| neg_sum += h;
    // Summed over every needle: images that share a window (a scalar and its
    // zero-extended form) report a hit under whichever name sorts first.
    var pos_sum: usize = 0;
    for (pos) |h| pos_sum += h;
    if (verbose or sum != 0 or neg_sum != 0 or pos_sum == 0) {
        std.debug.print("\n=== STACKPROBE doubleratchet: {s} ({t}, window {d} KiB): NEG={d} POS={d} dirty={d} B ===\n", .{ label, builtin.mode, WINDOW / 1024, neg_sum, pos_sum, depth });
        for (n.names[0..n.n_names], 0..) |name, i| {
            if (total[i] != 0) std.debug.print("    RESIDUE {s:<10} {d} (5 calls)\n", .{ name, total[i] });
        }
        if (sum != 0) std.debug.print("    hits {d}..{d} B below the region top\n", .{ shallowest, deepest });
    }
    try std.testing.expectEqual(@as(usize, 0), neg_sum);
    try std.testing.expect(pos_sum >= 1); // the scan can see a parked secret
    residueCheck(label);
    return sum;
}

fn skipUnlessOptimized() !void {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
}

/// Audit-local deterministic byte strings: hashes of a label, so no 16-byte
/// window of them is a run of zeros or of paint that a dead stack holds anyway.
fn seedBytes(comptime N: usize, label: []const u8, i: u8) [N]u8 {
    var out: [N]u8 = undefined;
    var h = std.crypto.hash.sha2.Sha512.init(.{});
    h.update(label);
    h.update(&[_]u8{i});
    var d: [64]u8 = undefined;
    h.final(&d);
    var o: usize = 0;
    var ctr: u8 = 0;
    while (o < N) : (ctr += 1) {
        var hh = std.crypto.hash.sha2.Sha512.init(.{});
        hh.update(&d);
        hh.update(&[_]u8{ctr});
        var blk: [64]u8 = undefined;
        hh.final(&blk);
        const k = @min(64, N - o);
        @memcpy(out[o..][0..k], blk[0..k]);
        o += k;
    }
    return out;
}

// ── recording Io ────────────────────────────────────────────────────────────

var threaded: std.Io.Threaded = undefined;
var rec_vtable: std.Io.VTable = undefined;
var rec_label: u8 = 0;
var rec_counter: usize = 0;
var rec_log: [16][64]u8 = undefined;
var rec_len: [16]usize = @splat(0);

fn recSecure(_: ?*anyopaque, buf: []u8) std.Io.RandomSecureError!void {
    var o: usize = 0;
    var blk: usize = 0;
    var h: [64]u8 = undefined;
    while (o < buf.len) : (blk += 1) {
        var s = Sha512.init(.{});
        s.update("signal-probe-draw");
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

var rec_io: std.Io = undefined;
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

// ── fixtures ────────────────────────────────────────────────────────────────

const n_cases = 2;
const msg = "signal dead-stack probe message, 40 bytes..";
const initial_pt = "initial plaintext";

var fba_buf: [8192]u8 = undefined;
var fba: std.heap.FixedBufferAllocator = undefined;
fn alloc() std.mem.Allocator {
    fba = std.heap.FixedBufferAllocator.init(&fba_buf);
    return fba.allocator();
}

var keep_buf: [32768]u8 = undefined;
var keep_fba: std.heap.FixedBufferAllocator = undefined;
/// Allocator for fixtures that must outlive a call (reset per case).
fn keep() std.mem.Allocator {
    return keep_fba.allocator();
}

fn kpFrom(label: []const u8, i: u8) X25519.KeyPair {
    return X25519.KeyPair.generateDeterministic(seedBytes(32, label, i));
}

var alice_state: ratchet.State = undefined;
var bob_state: ratchet.State = undefined;
var alice_pristine: ratchet.State = undefined;
var bob_pristine: ratchet.State = undefined;
var first_msg: ratchet.Message = undefined;
var sk_sink: [32]u8 = undefined;

var state_sink: ratchet.State = undefined;
var msg_sink: ratchet.Message = undefined;
var pt_sink: []u8 = undefined;

// ADAPTER: the only block that depends on the call shapes of the module API.
noinline fn callInitAlice() void {
    rewind();
    ratchet.State.initAlice(&shared_sk, shared_ad, bob_spk_kp.public_key, rec_io, &state_sink) catch unreachable;
}
noinline fn callInitBob() void {
    ratchet.State.initBob(&shared_sk, shared_ad, &bob_spk_kp, &state_sink);
}
noinline fn callEncrypt() void {
    alice_state = alice_pristine;
    msg_sink = alice_state.encrypt(alloc(), msg) catch unreachable;
}
noinline fn callDecrypt() void {
    rewind();
    bob_state = bob_pristine;
    pt_sink = bob_state.decrypt(alloc(), first_msg.header, first_msg.ciphertext, rec_io) catch unreachable;
}
// END ADAPTER

var shared_sk: [32]u8 = undefined;
var shared_ad: [ratchet.associated_data_length]u8 = undefined;
var bob_spk_kp: X25519.KeyPair = undefined;

fn setUp(ci: u8) !void {
    keep_fba = std.heap.FixedBufferAllocator.init(&keep_buf);
    setUpIo();
    rec_label = ci;
    // The seed of the ratchet: `SK`/`AD` as a key agreement would hand them over.
    shared_sk = seedBytes(32, "signal-sk", ci);
    shared_ad = seedBytes(ratchet.associated_data_length, "signal-ad", ci);
    bob_spk_kp = kpFrom("signal-bob-spk", ci);
    rewind();
    alice_pristine = try compat.State.initAlice(shared_sk, shared_ad, bob_spk_kp.public_key, rec_io);
    bob_pristine = compat.State.initBob(shared_sk, shared_ad, bob_spk_kp);
    var a2 = alice_pristine;
    first_msg = try a2.encrypt(keep(), msg);
    leak_src = bob_spk_kp.secret_key;
}

// ── needle helpers (an independent recomputation of the intermediates) ─────

fn dhOut(sk: [32]u8, pk: [32]u8) [32]u8 {
    return X25519.scalarmult(sk, pk) catch unreachable;
}

/// XEdDSA's secret scalar (sign-0 form) and the nonce `r`.
fn kdfRk(rk: [32]u8, dh_out: [32]u8) struct { rk: [32]u8, ck: [32]u8 } {
    const prk = HkdfSha256.extract(&rk, &dh_out);
    var okm: [64]u8 = undefined;
    HkdfSha256.expand(&okm, ratchet.kdf_rk_info, prk);
    return .{ .rk = okm[0..32].*, .ck = okm[32..].* };
}

fn addChain(n: *Needles, ck: [32]u8, tag: []const u8) void {
    _ = tag;
    var mk: [32]u8 = undefined;
    var next: [32]u8 = undefined;
    HmacSha256.create(&mk, &[_]u8{0x01}, &ck);
    HmacSha256.create(&next, &[_]u8{0x02}, &ck);
    n.addBytes("ck", &ck);
    n.addBytes("mk", &mk);
    n.addBytes("ck'", &next);
    var okm: [44]u8 = undefined;
    HkdfSha256.expand(&okm, ratchet.aead_info, mk);
    n.addBytes("aead key", okm[0..32]);
}

test "STACKPROBE: no key, DH or ratchet residue on the dead stack (doubleratchet)" {
    try skipUnlessOptimized();
    var bad: usize = 0;
    for (0..n_cases) |ci| {
        try setUp(@intCast(ci));
        var n: Needles = .{};

        // ratchet.initAlice: sk, ratchet key (draw 0), DH, KDF_RK output.
        rewind();
        const ra = try compat.State.initAlice(shared_sk, shared_ad, bob_spk_kp.public_key, rec_io);
        n = .{};
        n.addBytes("SK", &shared_sk);
        n.addBytes("dhs sk", &ra.dhs.secret_key);
        n.addBytes("dh_out", &dhOut(ra.dhs.secret_key, bob_spk_kp.public_key));
        n.addBytes("rk", &ra.rk);
        n.addBytes("cks", &ra.cks.?);
        n.addBytes("control", &leak_src);
        n.sort();
        bad += try runProbe("State.initAlice", callInitAlice, &n);

        // ratchet.initBob: sk and the ratchet key.
        n = .{};
        n.addBytes("SK", &shared_sk);
        n.addBytes("spk sk", &bob_spk_kp.secret_key);
        n.addBytes("control", &leak_src);
        n.sort();
        bad += try runProbe("State.initBob", callInitBob, &n);

        // encrypt: chain key, message key, next chain key, AEAD key.
        n = .{};
        n.addBytes("rk", &alice_pristine.rk);
        n.addBytes("dhs sk", &alice_pristine.dhs.secret_key);
        addChain(&n, alice_pristine.cks.?, "send");
        n.addBytes("control", &leak_src);
        n.sort();
        bad += try runProbe("State.encrypt", callEncrypt, &n);

        // decrypt with a DH ratchet step (Bob's first receive).
        const hdr = first_msg.header;
        const dh_recv = dhOut(bob_pristine.dhs.secret_key, hdr.dh);
        const recv = kdfRk(bob_pristine.rk, dh_recv);
        rewind();
        var b2 = bob_pristine;
        const pt0 = try b2.decrypt(alloc(), hdr, first_msg.ciphertext, rec_io);
        _ = pt0;
        const new_seed: [32]u8 = rec_log[0][0..32].*;
        const new_dhs = X25519.KeyPair.generateDeterministic(new_seed);
        const dh_send = dhOut(new_dhs.secret_key, hdr.dh);
        const send = kdfRk(recv.rk, dh_send);
        n = .{};
        n.addBytes("rk (old)", &bob_pristine.rk);
        n.addBytes("dhs sk (old)", &bob_pristine.dhs.secret_key);
        n.addBytes("dh_recv", &dh_recv);
        n.addBytes("new dhs sk", &new_dhs.secret_key);
        n.addBytes("dh_send", &dh_send);
        n.addBytes("rk (new)", &send.rk);
        n.addBytes("cks (new)", &send.ck);
        addChain(&n, recv.ck, "recv");
        n.addBytes("control", &leak_src);
        n.sort();
        bad += try runProbe("State.decrypt (DH ratchet)", callDecrypt, &n);
    }
    try std.testing.expectEqual(@as(usize, 0), bad);
}

// ── residue rule (`testkit.stackprobe.residueOf`, 2026-11-23) ───────────────
//
// The needles above are a model of the secrets. The shared engine's residue
// rule needs none: in a snapshot with a burn (the longest zero run, at least
// 512 B), a byte deeper than the burn's top that is neither zero nor paint is
// a frame the burn did not reach, whatever it held. It runs over this probe's
// own snapshot after every measured call (`runProbe`, on the snapshot of the last call), so no call is re-run
// (protocol rounds cannot be). Origin: falcon, 2026-11-23 — a keygen burn cut
// to 4 KiB passed the needle probe and failed this rule. A snapshot without
// such a run (a call that does not burn) is not judged. Failures print here
// and are asserted by the last test in this file.
var residue_failures: usize = 0;
/// Measured calls that are plain copies with no burn by design (burn-presence survey 2026-11-26).
const no_burn_by_design = [_][]const u8{"State.initBob"};
fn burnsByDesign(label: []const u8) bool {
    for (no_burn_by_design) |e| if (std.mem.endsWith(u8, label, e)) return false;
    return true;
}
fn residueCheck(label: []const u8) void {
    const r = @import("testkit").stackprobe.residueOf(&snap, 0xC7, 512);
    // Burn presence (2026-11-26): a snapshot with no zero run is "not judged" by the residue rule, so a
    // removed entry-point burn passed this probe unless a named needle survived (dtls 1.3, whole-module
    // mutation run). Every measured call must burn.
    if (r.burn_len == 0 and burnsByDesign(label)) {
        residue_failures += 1;
        std.debug.print("\n=== STACKPROBE burn missing ({t}): {s}: no zero run of the minimum burn length in the snapshot ===\n", .{ builtin.mode, label });
        return;
    }
    if (r.residue_bytes == 0) return;
    residue_failures += 1;
    std.debug.print("\n=== STACKPROBE residue rule ({t}): {s}: {d} B below the burn (burn {d} B from {d} B, deepest {d} B) ===\n", .{ builtin.mode, label, r.residue_bytes, r.burn_len, r.burn_top, r.residue_deepest });
}

test "STACKPROBE residue rule: no measured call left a frame below its burn" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    try std.testing.expectEqual(@as(usize, 0), residue_failures);
}
