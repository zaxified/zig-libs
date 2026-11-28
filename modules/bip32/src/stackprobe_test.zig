// SPDX-License-Identifier: MIT

//! Dead-stack residue probe for the key-handling entry points,
//! kept in the module per `CONVENTIONS.md` §9. Method:
//! the direct-region engine of `p256`'s `stackprobe_test.zig`
//! (painted region below the probe, call under a `PAD`-deep shim, snapshot
//! scanned for 32-byte needles) — the earlier "scan a local buffer"
//! form was blind to the top few hundred bytes of the measured call.
//! ReleaseFast/ReleaseSmall only — Debug and ReleaseSafe fill `undefined` with
//! 0xaa (the push lane runs it in ReleaseFast: `test.sh`'s `run_rf_only`).
//!
//! The needles are every secret the module derives, in the representations
//! its steps hold them in: big-endian bytes, the little-endian `u256` image
//! (`k256`'s scalar decode), the `Scalar` in-memory image, and the SHA-512
//! word image (the bytes of eight big-endian words loaded into native `u64`s,
//! as HMAC-SHA512's message schedule and state hold them). The hardened
//! derivation input `0x00 || privkey` is a needle of its own in word image: 31
//! of the key's 32 bytes, at the offset HMAC reads them.
//!
//! ⛔ A zero is only readable next to the two controls in the same binary: a
//! NEGATIVE control (a call that never sees a secret, must find 0) and a
//! POSITIVE control (a call that parks a secret in a local, must find it).

const std = @import("std");
const builtin = @import("builtin");
const bip32 = @import("bip32.zig");
const bip39 = @import("bip39.zig");
const k256 = @import("k256");
const Scalar = k256.Secp256k1.scalar.Scalar;

const WINDOW = 256 * 1024;

const Needle = struct { name: []const u8, bytes: [32]u8 };
const max_needles = 40;

const Needles = struct {
    items: [max_needles]Needle = undefined,
    len: usize = 0,

    fn add(self: *Needles, name: []const u8, bytes: [32]u8) void {
        self.items[self.len] = .{ .name = name, .bytes = bytes };
        self.len += 1;
    }

    /// A private scalar in every representation `k256` and HMAC hold it in.
    fn addKey(self: *Needles, comptime name: []const u8, be: [32]u8) void {
        self.add(name ++ ", big-endian", be);
        self.add(name ++ ", little-endian", le(be));
        self.add(name ++ ", Scalar in-memory", std.mem.asBytes(&(Scalar.fromBytes(be, .big) catch unreachable)).*);
        self.add(name ++ ", SHA-512 word image", wordImage(be));
    }

    fn slice(self: *const Needles) []const Needle {
        return self.items[0..self.len];
    }
};

fn le(be: [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.mem.writeInt(u256, &out, std.mem.readInt(u256, &be, .big), .little);
    return out;
}

/// Four big-endian 64-bit words as a little-endian machine stores them.
fn wordImage(be: [32]u8) [32]u8 {
    var out: [32]u8 = undefined;
    for (0..4) |w| std.mem.writeInt(u64, out[w * 8 ..][0..8], std.mem.readInt(u64, be[w * 8 ..][0..8], .big), .native);
    return out;
}

// ── the measured region ────────────────────────────────────────
//
// Direct-region engine, as `p256`'s probe: the region lies `PAD` bytes below
// the probe's own stack position and the measured call runs as `shim(call)`
// under a `PAD`-deep frame. The earlier "scan a local buffer" form
// was blind to the top few hundred bytes (the scanner's own header and
// locals), i.e. to the callers' and wrappers' frames. Calls are no-argument
// `noinline fn`s: inputs come from module-level `var`s and results go into
// module-level `var`s, so the harness's own locals never hold the secret.
const PAD = 2048;

var region_lo: usize = 0;
var snap: [WINDOW]u8 = undefined;

/// An address inside a frame called from the probe, at the depth
/// `paint`/`shim`/`snapshot` start at.
noinline fn stackHere() usize {
    var x: u8 = 0;
    std.mem.doNotOptimizeAway(&x);
    return @intFromPtr(&x);
}

noinline fn paint() void {
    const p: [*]volatile u8 = @ptrFromInt(region_lo);
    for (0..WINDOW) |i| p[i] = 0xC7;
}

/// Run `call` `PAD` bytes deeper than the probe; `pad` is touched after the
/// call too, so it cannot be a tail call.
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

/// Zero the callee-saved registers before a measured call: they still hold the
/// test's own values (needles it just computed) and the call's prologue spills
/// them into its frame, where the scan would credit them to the call.
inline fn scrubCalleeSaved() void {
    if (builtin.cpu.arch == .x86_64) asm volatile (
        \\xorl %%ebx, %%ebx
        \\xorl %%r12d, %%r12d
        \\xorl %%r13d, %%r13d
        \\xorl %%r14d, %%r14d
        \\xorl %%r15d, %%r15d
        ::: .{ .rbx = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true });
}

/// Paint the region, run `call` under `shim`, snapshot the region into `snap`.
/// `inline`: the region top is computed in the caller's own frame, and as a
/// frame of its own it would run the call deeper than that top.
inline fn measure(call: *const fn () void) void {
    region_lo = stackHere() - PAD - WINDOW;
    scrubCalleeSaved();
    paint();
    shim(call);
    snapshot();
    if (call != &callInnocent and call != &callLeaky) residueCheck("a call `measure` ran");
}

/// How deep the last call's frames reached below the region's top.
fn dirtyDepth() usize {
    var i: usize = 0;
    while (i < WINDOW and snap[i] == 0xC7) : (i += 1) {}
    return WINDOW - i;
}

/// Bytes below the region's top of the shallowest / deepest needle hit seen by
/// `countIn` since the last `resetDepths`.
var hit_min_depth: usize = 0;
var hit_max_depth: usize = 0;

fn resetDepths() void {
    hit_min_depth = 0;
    hit_max_depth = 0;
}

/// Occurrences of the 32-byte `needle` in the last snapshot.
fn countIn(needle: *const [32]u8) usize {
    var hits: usize = 0;
    var i: usize = 0;
    while (i + 32 <= WINDOW) : (i += 1) {
        if (snap[i] == needle[0] and std.mem.eql(u8, snap[i..][0..32], needle)) {
            hits += 1;
            const d = WINDOW - i;
            if (hit_min_depth == 0 or d < hit_min_depth) hit_min_depth = d;
            if (d > hit_max_depth) hit_max_depth = d;
        }
    }
    return hits;
}

/// Add to `hits[i]` the occurrences of `needles[i]` in the last snapshot,
/// except for the needle named `skip`.
fn countAll(needles: []const Needle, hits: []usize, skip: []const u8) void {
    for (needles, hits) |*nd, *h| {
        if (skip.len != 0 and std.mem.eql(u8, nd.name, skip)) continue;
        h.* += countIn(&nd.bytes);
    }
}

/// Negative control: public data only, same depth.
noinline fn callInnocent() void {
    var out: [64]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha512.create(&out, "public data", "public key");
    std.mem.doNotOptimizeAway(&out);
}

/// Positive control: parks a secret in a stack local and returns.
var leaky_secret: [32]u8 = undefined;
noinline fn callLeaky() void {
    var local: [512]u8 = undefined;
    @memset(&local, 0);
    local[100..132].* = leaky_secret;
    std.mem.doNotOptimizeAway(&local);
}

// ── the probed calls ─────────────────────────────────────────────────────
//
// Every wrapper wipes the secret result it was handed, the way a caller is
// told to (`ExtendedPrivKey.deinit`), so a hit is a copy the module left, not
// the probe's own.

const probe_seed: [32]u8 = blk: {
    var s: [32]u8 = undefined;
    for (&s, 0..) |*b, i| b.* = @intCast(0x40 + i);
    break :blk s;
};
const probe_entropy: [32]u8 = blk: {
    var s: [32]u8 = undefined;
    for (&s, 0..) |*b, i| b.* = @intCast(0x91 ^ (i * 7));
    break :blk s;
};
const probe_path = [_]u32{ bip32.hardened_offset + 44, bip32.hardened_offset + 0, 7 };

var master: bip32.ExtendedPrivKey = undefined;
var xprv_buf: [bip32.max_serialized_len]u8 = undefined;
var xprv: []const u8 = undefined;
var mnemonic_buf: [bip39.max_mnemonic_len]u8 = undefined;
var mnemonic: []const u8 = undefined;

/// Where the wrappers put a secret result: a global, not a local, so the
/// wrapper's own frame (inside the scanned window) never holds the copy a
/// caller is responsible for.
var sink_key: bip32.ExtendedPrivKey = undefined;
var sink_parsed: bip32.ParsedKey = undefined;

noinline fn callMasterFromSeed() void {
    bip32.masterFromSeed(&probe_seed, &sink_key) catch unreachable;
    sink_key.deinit();
}

noinline fn callCkdPrivHardened() void {
    bip32.ckdPriv(&master, bip32.hardened_offset + 1, &sink_key) catch unreachable;
    sink_key.deinit();
}

noinline fn callCkdPrivNormal() void {
    bip32.ckdPriv(&master, 1, &sink_key) catch unreachable;
    sink_key.deinit();
}

noinline fn callDerivePath() void {
    bip32.derivePath(&master, &probe_path, &sink_key) catch unreachable;
    sink_key.deinit();
}

noinline fn callNeuter() void {
    var k = bip32.neuter(&master) catch unreachable;
    k.deinit();
}

var sink_pub: bip32.ExtendedPubKey = undefined;

noinline fn callNeuterInto() void {
    bip32.neuterInto(&master, &sink_pub) catch unreachable;
    sink_pub.deinit();
}

noinline fn callSerializePriv() void {
    var out: [bip32.max_serialized_len]u8 = undefined;
    const s = bip32.serializePriv(&master, .mainnet, &out) catch unreachable;
    std.mem.doNotOptimizeAway(s.len);
    std.crypto.secureZero(u8, &out);
}

noinline fn callParseExtended() void {
    bip32.parseExtended(xprv, .mainnet, &sink_parsed) catch unreachable;
    sink_parsed.private.deinit();
}

noinline fn callMnemonicToEntropy() void {
    var out: [bip39.max_entropy_bytes]u8 = undefined;
    _ = bip39.mnemonicToEntropy(mnemonic, &out) catch unreachable;
    std.crypto.secureZero(u8, &out);
}

noinline fn callValidateMnemonic() void {
    bip39.validateMnemonic(mnemonic) catch unreachable;
}

noinline fn callEntropyToMnemonic() void {
    var out: [bip39.max_mnemonic_len]u8 = undefined;
    const s = bip39.entropyToMnemonic(&probe_entropy, &out) catch unreachable;
    std.mem.doNotOptimizeAway(s.len);
    std.crypto.secureZero(u8, &out);
}

noinline fn callMnemonicToSeed() void {
    var out: [64]u8 = undefined;
    bip39.mnemonicToSeed(mnemonic, "probe passphrase", &out) catch unreachable;
    std.crypto.secureZero(u8, &out);
}

/// Static, so the normalised copies are never on the scanned stack.
var normalize_heap: [64 * 1024]u8 = undefined;

noinline fn callMnemonicToEntropyIn() void {
    var out: [bip39.max_entropy_bytes]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&normalize_heap);
    _ = bip39.mnemonicToEntropyIn(fba.allocator(), .english, mnemonic, &out) catch unreachable;
    std.crypto.secureZero(u8, &out);
}

noinline fn callValidateMnemonicIn() void {
    var fba = std.heap.FixedBufferAllocator.init(&normalize_heap);
    bip39.validateMnemonicIn(fba.allocator(), .english, mnemonic) catch unreachable;
}

noinline fn callMnemonicToSeedNormalized() void {
    var out: [64]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&normalize_heap);
    bip39.mnemonicToSeedNormalized(fba.allocator(), mnemonic, "probe passphrase", &out) catch unreachable;
    std.crypto.secureZero(u8, &out);
}

/// `skip`: a needle this entry point is not held to. `neuter` returns the
/// chain code by value (`ExtendedPubKey.chain_code`), so the copy of the result
/// in its own frame, above any burn, is a copy of an OUTPUT the caller holds
/// anyway: no private-key material. In the plain ReleaseFast build the
/// compiler keeps that copy out of the dead stack; in the mutation-schemata
/// build (same logic, different code shape) it does not. A burn on `neuter`
/// does not remove it (a by-value return is copied into the wrapper's frame;
/// tried); `neuterInto` (out-pointer,) is the variant without it and is held to every needle. Every other
/// needle, the private key in all its images, still applies to `neuter`.
const probes = [_]struct { name: []const u8, call: *const fn () void, skip: []const u8 = "" }{
    .{ .name = "masterFromSeed", .call = callMasterFromSeed },
    .{ .name = "ckdPriv hardened", .call = callCkdPrivHardened },
    .{ .name = "ckdPriv normal", .call = callCkdPrivNormal },
    .{ .name = "derivePath", .call = callDerivePath },
    .{ .name = "neuter", .call = callNeuter, .skip = "master chain code, big-endian" },
    .{ .name = "neuterInto", .call = callNeuterInto },
    .{ .name = "serializePriv", .call = callSerializePriv },
    .{ .name = "parseExtended xprv", .call = callParseExtended },
    .{ .name = "mnemonicToEntropy", .call = callMnemonicToEntropy },
    .{ .name = "validateMnemonic", .call = callValidateMnemonic },
    .{ .name = "entropyToMnemonic", .call = callEntropyToMnemonic },
    .{ .name = "mnemonicToSeed", .call = callMnemonicToSeed },
    .{ .name = "mnemonicToSeedNormalized", .call = callMnemonicToSeedNormalized },
    .{ .name = "mnemonicToEntropyIn", .call = callMnemonicToEntropyIn },
    .{ .name = "validateMnemonicIn", .call = callValidateMnemonicIn },
};

fn buildNeedles(n: *Needles) !void {
    n.add("seed", probe_seed);
    n.add("seed, SHA-512 word image", wordImage(probe_seed));
    n.addKey("master key", master.privkey);
    n.add("master chain code, big-endian", master.chain_code);
    n.add("master chain code, SHA-512 word image", wordImage(master.chain_code));

    var h: bip32.ExtendedPrivKey = undefined;
    try bip32.ckdPriv(&master, bip32.hardened_offset + 1, &h);
    defer h.deinit();
    n.addKey("hardened child key", h.privkey);
    const il_h = try k256.Secp256k1.scalar.sub(h.privkey, master.privkey, .big);
    n.add("hardened IL, big-endian", il_h);
    n.add("hardened IL, SHA-512 word image", wordImage(il_h));
    var data: [32]u8 = undefined;
    data[0] = 0;
    data[1..32].* = master.privkey[0..31].*;
    n.add("0x00||master key, SHA-512 word image", wordImage(data));

    var c: bip32.ExtendedPrivKey = undefined;
    try bip32.ckdPriv(&master, 1, &c);
    defer c.deinit();
    n.addKey("normal child key", c.privkey);

    var leaf: bip32.ExtendedPrivKey = undefined;
    try bip32.derivePath(&master, &probe_path, &leaf);
    defer leaf.deinit();
    n.addKey("path leaf key", leaf.privkey);

    n.add("entropy", probe_entropy);
    var seed: [64]u8 = undefined;
    try bip39.mnemonicToSeed(mnemonic, "probe passphrase", &seed);
    n.add("bip39 seed[0..32]", seed[0..32].*);
    n.add("bip39 seed[32..64]", seed[32..64].*);
    n.add("bip39 seed[0..32], SHA-512 word image", wordImage(seed[0..32].*));
    n.add("bip39 seed[32..64], SHA-512 word image", wordImage(seed[32..64].*));
    // A 24-word mnemonic is longer than SHA-512's block, so HMAC keys on its
    // hash: that digest is the PBKDF2 password in all but name.
    var mh: [64]u8 = undefined;
    std.crypto.hash.sha2.Sha512.hash(mnemonic, &mh, .{});
    n.add("SHA-512(mnemonic)[0..32]", mh[0..32].*);
    n.add("SHA-512(mnemonic)[0..32], word image", wordImage(mh[0..32].*));
}

test "STACKPROBE (review 2026-10-08): no key, seed or entropy residue on the dead stack after bip32/bip39 calls" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;

    try bip32.masterFromSeed(&probe_seed, &master);
    defer master.deinit();
    xprv = try bip32.serializePriv(&master, .mainnet, &xprv_buf);
    mnemonic = try bip39.entropyToMnemonic(&probe_entropy, &mnemonic_buf);

    var needles: Needles = .{};
    try buildNeedles(&needles);
    const nd = needles.slice();
    leaky_secret = master.privkey;

    var neg: [max_needles]usize = @splat(0);
    measure(callInnocent);
    countAll(nd, neg[0..nd.len], "");

    var pos: [max_needles]usize = @splat(0);
    measure(callLeaky);
    countAll(nd, pos[0..nd.len], "");

    var hits: [probes.len][max_needles]usize = @splat(@splat(0));
    var depth: [probes.len]usize = undefined;
    var shallow: [probes.len]usize = undefined;
    var deep: [probes.len]usize = undefined;
    for (probes, &hits, &depth, &shallow, &deep) |pr, *h, *d, *s, *dp| {
        resetDepths();
        for (0..3) |_| {
            measure(pr.call);
            countAll(nd, h[0..nd.len], pr.skip);
        }
        s.* = hit_min_depth;
        dp.* = hit_max_depth;
        measure(pr.call);
        d.* = dirtyDepth();
    }

    var bad = false;
    for (neg[0..nd.len]) |x| bad = bad or x != 0;
    bad = bad or pos[2] < 1; // "master key, big-endian"
    for (&hits) |*h| for (h[0..nd.len]) |x| {
        bad = bad or x != 0;
    };
    // Printed only on failure: the lane treats stderr from a passing test as
    // a FAIL (scripts/lib/test-lib.sh).
    if (bad) {
        std.debug.print("\n=== STACKPROBE bip32 ({t}, window {d} KiB) NEG={any} POS(master key)={d} ===\n", .{ builtin.mode, WINDOW / 1024, neg[0..nd.len], pos[2] });
        for (probes, &hits, depth, shallow, deep) |pr, *h, d, s, dp| {
            std.debug.print("  {s:<20} dirty below the call={d} B, hits {d}..{d} B\n", .{ pr.name, d, s, dp });
            for (nd, h[0..nd.len]) |n, x| {
                if (x != 0) std.debug.print("    RESIDUE {s:<40} {d} (3 calls)\n", .{ n.name, x });
            }
        }
        return error.TestUnexpectedResult;
    }
}

// ── residue rule (`testkit.stackprobe.residueOf`, 2026-11-23) ───────────────
//
// The needles above are a model of the secrets. The shared engine's residue
// rule needs none: in a snapshot with a burn (the longest zero run, at least
// 512 B), a byte deeper than the burn's top that is neither zero nor paint is
// a frame the burn did not reach, whatever it held. It runs over this probe's
// own snapshot after every measured call (`measure`, the two controls excepted), so no call is re-run
// (protocol rounds cannot be). Origin: falcon, 2026-11-23 — a keygen burn cut
// to 4 KiB passed the needle probe and failed this rule. A snapshot without
// such a run (a call that does not burn) is not judged. Failures print here
// and are asserted by the last test in this file.
var residue_failures: usize = 0;
fn residueCheck(label: []const u8) void {
    const r = @import("testkit").stackprobe.residueOf(&snap, 0xC7, 512);
    // Burn presence (2026-11-26): a snapshot with no zero run is "not judged" by the residue rule, so a
    // removed entry-point burn passed this probe unless a named needle survived (dtls 1.3, whole-module
    // mutation run). Every measured call must burn.
    if (r.burn_len == 0) {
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
