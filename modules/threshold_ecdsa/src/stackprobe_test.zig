// SPDX-License-Identifier: MIT

//! Dead-stack residue probe for the `threshold_ecdsa` entry points that touch a secret,
//! kept in the module per `CONVENTIONS.md` §9. Covered: the Feldman resharing layer
//! (`reshare.feldman.Dealer.init` / `deal`, `reshare.feldman.Receiver.finish`); the
//! aux-info safe primes (`Primes.generate`) in `primes_stackprobe_test.zig`. NOT yet
//! covered (the cggmp24 campaign's grade-evidence phase): the keygen / aux-info / signing
//! parties, `refresh.shares.Party.init` / `round3` / `finish` and the composed drivers
//! `refresh.Party` / `reshare.Party`, whose aux-info parts run on 3072-bit primes. Their
//! burns (`common.prove_stack_burn` and the per-file constants) are sized, not yet probed.
//!
//! Method as `p256`'s `stackprobe_test.zig` (direct region): paint a stack region below
//! the probe, run one call under a `PAD`-deep shim, snapshot the region and look for
//! secrets in the snapshot — every 16-byte window of every secret's big-endian,
//! little-endian and in-memory image, and of every byte the call drew from its
//! `std.Random`. ReleaseFast/ReleaseSmall only — Debug and ReleaseSafe fill `undefined`
//! with 0xaa.
//!
//! ⛔ A zero is only readable next to the two controls in the same binary: a NEGATIVE
//! control (a call that never sees a secret, must find 0) and a POSITIVE control (a call
//! that parks a secret in a local, must find it).

const std = @import("std");
const protocol = @import("protocol.zig");
const spof = @import("spof.zig");
const builtin = @import("builtin");
const feldman = @import("reshare_feldman.zig");
const Fq = protocol.Fq;
const CoreKeyShare = protocol.CoreKeyShare;

const WINDOW = 4 * 1024 * 1024;

/// true: print every call's copies and dirty depth (to size a burn). A
/// passing test must print nothing: the lane counts stderr as a FAIL.
const verbose = false;
/// Set around the positive control, whose one copy is expected.
var quiet = false;

// ── recording RNG ────────────────────────────────────────────────────────

const Draw = struct { at: usize, len: usize, ret: usize };

const Recorder = struct {
    csprng: std.Random.DefaultCsprng,
    log: std.ArrayList(u8) = .empty,
    draws: std.ArrayList(Draw) = .empty,

    fn fill(ptr: *anyopaque, buf: []u8) void {
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.csprng.fill(buf);
        self.draws.append(std.heap.page_allocator, .{ .at = self.log.items.len, .len = buf.len, .ret = @returnAddress() }) catch @panic("probe OOM"); // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
        self.log.appendSlice(std.heap.page_allocator, buf) catch @panic("probe OOM"); // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
    }

    fn random(self: *Recorder) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

var recorder: Recorder = undefined;

// ── stack window ─────────────────────────────────────────────────────────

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

/// How deep the last call's frames reached below the region's top.
fn dirtyDepth() usize {
    var i: usize = 0;
    while (i < WINDOW and snap[i] == 0xC7) : (i += 1) {}
    return WINDOW - i;
}

/// Zero the callee-saved registers before a measured call: they still hold
/// the TEST's values (needles it just computed) and the call's prologue
/// spills them into its frame, where the scan would credit them to the call.
inline fn scrubCalleeSaved() void {
    if (builtin.cpu.arch == .x86_64) asm volatile (
        \\xorl %%ebx, %%ebx
        \\xorl %%r12d, %%r12d
        \\xorl %%r13d, %%r13d
        \\xorl %%r14d, %%r14d
        \\xorl %%r15d, %%r15d
        ::: .{ .rbx = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true });
}

/// `inline`: as its own frame it would run the call deeper than the region top.
inline fn measure(call: *const fn () void) void {
    scrubCalleeSaved();
    paint();
    shim(call);
    snapshot();
    if (call != &callInnocent and call != &callLeaky) {
        burn_expected = burnsByDesign(call);
        residueCheck("a call `measure` ran");
    }
}

// ── needles ──────────────────────────────────────────────────────────────

const Loc = struct { src: u16, off: u32 };

const Needles = struct {
    arena: std.heap.ArenaAllocator,
    names: std.ArrayList([]const u8) = .empty,
    map: std.AutoHashMapUnmanaged(u128, Loc) = .empty,

    fn init() Needles {
        return .{ .arena = .init(std.heap.page_allocator) }; // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
    }

    fn deinit(self: *Needles) void {
        self.arena.deinit();
    }

    fn add(self: *Needles, name: []const u8, bytes: []const u8) void {
        const a = self.arena.allocator();
        const src: u16 = @intCast(self.names.items.len);
        self.names.append(a, name) catch @panic("probe OOM");
        if (bytes.len < 16) return;
        for (0..bytes.len - 15) |off| {
            const w = bytes[off..][0..16];
            if (!highEntropy(w)) continue;
            const gop = self.map.getOrPut(a, std.mem.readInt(u128, w, .little)) catch @panic("probe OOM");
            if (!gop.found_existing) gop.value_ptr.* = .{ .src = src, .off = @intCast(off) };
        }
    }

    fn addSecret(self: *Needles, name: []const u8, be: *const [32]u8) void {
        var le: [32]u8 = undefined;
        for (be, 0..) |b, i| le[31 - i] = b;
        const s = Fq.fromBytes(be.*, .big) catch Fq.zero;
        const a = self.arena.allocator();
        self.add(a.print("{s} BE", .{name}) catch @panic("probe OOM"), a.dupe(u8, be) catch @panic("probe OOM"));
        self.add(a.print("{s} LE", .{name}) catch @panic("probe OOM"), a.dupe(u8, &le) catch @panic("probe OOM"));
        self.add(a.print("{s} mem", .{name}) catch @panic("probe OOM"), a.dupe(u8, std.mem.asBytes(&s)) catch @panic("probe OOM"));
    }

    fn addRaw(self: *Needles, name: []const u8, bytes: []const u8) void {
        self.add(name, self.arena.allocator().dupe(u8, bytes) catch @panic("probe OOM"));
    }

    /// Drops every needle window that also occurs in `public` — bytes the
    /// call publishes. Fiat-Shamir responses like Πfac's `z1 = e·p + α`
    /// carry the top bytes of a mask wider than `e·p` verbatim, by design.
    fn dropPublic(self: *Needles, public: []const u8) void {
        if (public.len < 16) return;
        for (0..public.len - 15) |off| _ = self.map.remove(std.mem.readInt(u128, public[off..][0..16], .little));
    }

    fn addRng(self: *Needles) void {
        self.add("RNG stream", recorder.log.items);
    }
};

fn highEntropy(w: *const [16]u8) bool {
    var seen: [256]bool = @splat(false);
    var distinct: usize = 0;
    for (w) |b| {
        if (!seen[b]) distinct += 1;
        seen[b] = true;
    }
    return distinct >= 10;
}

const Report = struct {
    /// Stack offsets where a needle window starts, counted once per run of
    /// consecutive matches (one copy of a 32-byte secret = 17 windows).
    copies: usize = 0,
    depth: usize = 0,
};

fn analyse(label: []const u8, needles: *const Needles) Report {
    var rep: Report = .{ .depth = dirtyDepth() };
    var prev: ?Loc = null;
    var i: usize = 0;
    while (i + 16 <= WINDOW) : (i += 1) {
        const key = std.mem.readInt(u128, snap[i..][0..16], .little);
        const hit = needles.map.get(key);
        defer prev = hit;
        const h = hit orelse continue;
        if (prev) |p| if (p.src == h.src and p.off + 1 == h.off) continue;
        rep.copies += 1;
        const name = needles.names.items[h.src];
        if (quiet) continue;
        std.debug.print("  RESIDUE [{s}] depth {d}: {s} @{d}", .{ label, WINDOW - i, name, h.off });
        if (std.mem.startsWith(u8, name, "RNG stream")) {
            const at = h.off + rng_base;
            for (recorder.draws.items, 0..) |d, n| {
                if (at >= d.at and at < d.at + d.len) {
                    std.debug.print(" (draw #{d}, {d} B at +{d}, ret anchor{s}0x{x})", .{ n, d.len, at - d.at, if (d.ret >= @intFromPtr(&anchor)) "+" else "-", if (d.ret >= @intFromPtr(&anchor)) d.ret - @intFromPtr(&anchor) else @intFromPtr(&anchor) - d.ret });
                    break;
                }
            }
        }
        std.debug.print("\n", .{});
    }
    if (verbose or (rep.copies != 0 and !quiet)) std.debug.print("  [{s}] copies={d} dirty={d} B\n", .{ label, rep.copies, rep.depth });
    return rep;
}

/// Where in `recorder.log` the current "RNG stream" needle source starts.
var rng_base: usize = 0;

/// Symbol the `ret` offsets above are relative to (for `addr2line`).
noinline fn anchor() void {
    std.mem.doNotOptimizeAway(@as(u8, 0));
}

// ── controls ─────────────────────────────────────────────────────────────

const innocent_in: [32]u8 = @splat(0x11);
var leak_src: [32]u8 = undefined;

noinline fn callInnocent() void {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&innocent_in, &out, .{});
    std.mem.doNotOptimizeAway(&out);
}

noinline fn callLeaky() void {
    var local: [512]u8 = undefined;
    @memset(&local, 0);
    local[100..132].* = leak_src;
    std.mem.doNotOptimizeAway(&local);
}

// ── resharing (Feldman layer), one dealer or receiver call at a time ─────────────────────

const Rs = struct {
    const old_n = 3;
    const new_n = 3;
    const dealer_ids = [_]u16{ 0, 2 };
    var old: [old_n]CoreKeyShare = undefined;
    var params: feldman.Params = undefined;
    var dealers: [dealer_ids.len]feldman.Dealer = undefined;
    /// Copies of every dealer's coefficients, taken before `deal` wipes them.
    var coefs: [dealer_ids.len][2][32]u8 = undefined;
    /// shares[old][new]
    var shares: [old_n][new_n]feldman.DealtShare = undefined;
    var dealings: [old_n]feldman.Dealing = @splat(.{ .commitments = &.{} });
    var mine: [old_n]feldman.DealtShare = undefined;
    var receiver: feldman.Receiver = undefined;
    var new: [new_n]CoreKeyShare = undefined;
    var cur: usize = 0;

    noinline fn dealerInit() void {
        feldman.Dealer.init(std.testing.allocator, &old[dealer_ids[cur]], &params, recorder.random(), &dealers[cur]) catch @panic("Dealer.init");
    }
    noinline fn deal() void {
        const i = dealer_ids[cur];
        dealings[i] = dealers[cur].deal(&shares[i]) catch @panic("Dealer.deal");
    }
    noinline fn finish() void {
        receiver.finish(&dealings, &mine, &new[cur]) catch @panic("Receiver.finish");
    }

    fn fill(n: *Needles) void {
        for (&old) |*s| n.addSecret("old x_i", &s.x);
        for (&coefs) |*cs| for (cs) |*c| n.addSecret("dealer coefficient", c);
        for (&shares) |*row| for (row) |*s| n.addSecret("dealt share", &s.s);
    }

    fn fillNew(n: *Needles) void {
        fill(n);
        for (new[0 .. cur + 1]) |*s| n.addSecret("new x'_j", &s.x);
    }
};

test "STACKPROBE: no secret on the dead stack after any reshare dealer or receiver call" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    recorder = .{ .csprng = .init(@splat(0x3d)) };
    defer {
        recorder.log.deinit(std.heap.page_allocator);
        recorder.draws.deinit(std.heap.page_allocator);
    }
    {
        var prng = std.Random.DefaultCsprng.init(@splat(0x3e));
        const dealer: spof.TrustedDealer = .{ .n = Rs.old_n, .t = 2 };
        try dealer.generateCoreShares(allocator, prng.random(), &Rs.old);
    }
    defer for (&Rs.old) |*s| s.deinit();
    Rs.params = .{
        .old_t = 2,
        .old_public_shares = Rs.old[0].public_shares,
        .shared_public_key = Rs.old[0].shared_public_key,
        .dealers = &Rs.dealer_ids,
        .new_t = 2,
        .new_n = Rs.new_n,
    };
    @memset(std.mem.asBytes(&Rs.coefs), 0);
    @memset(std.mem.asBytes(&Rs.shares), 0);

    var total: usize = 0;
    var label_buf: [64]u8 = undefined;
    var built: usize = 0;
    defer for (Rs.dealers[0..built]) |*d| d.deinit();
    for (0..Rs.dealer_ids.len) |k| {
        Rs.cur = k;
        total += probePlain(try std.mem.print(&label_buf, "Dealer.init {d}", .{k}), Rs.dealerInit, Rs.fill);
        built += 1;
        for (Rs.dealers[k].coefs, &Rs.coefs[k]) |*c, *o| o.* = c.*;
    }

    // Controls (after init: the needles are the old shares and the coefficients).
    {
        var n = Needles.init();
        defer n.deinit();
        Rs.fill(&n);
        region_lo = stackHere() - PAD - WINDOW;
        measure(callInnocent);
        try std.testing.expectEqual(@as(usize, 0), analyse("NEG control", &n).copies);
        leak_src = Rs.coefs[0][1];
        measure(callLeaky);
        quiet = true;
        defer quiet = false;
        try std.testing.expect(analyse("POS control", &n).copies >= 1);
    }

    for (0..Rs.dealer_ids.len) |k| {
        Rs.cur = k;
        total += probePlain(try std.mem.print(&label_buf, "Dealer.deal {d}", .{k}), Rs.deal, Rs.fill);
    }
    var finished: usize = 0;
    defer for (Rs.new[0..finished]) |*s| s.deinit();
    for (0..Rs.new_n) |j| {
        Rs.cur = j;
        try feldman.Receiver.init(allocator, &Rs.params, @intCast(j), &Rs.receiver);
        defer Rs.receiver.deinit();
        for (0..Rs.old_n) |i| Rs.mine[i] = Rs.shares[i][j];
        total += probePlain(try std.mem.print(&label_buf, "Receiver.finish {d}", .{j}), Rs.finish, Rs.fillNew);
        finished += 1;
    }
    std.crypto.secureZero(u8, std.mem.asBytes(&Rs.mine));
    if (verbose or total != 0) std.debug.print("TOTAL residue copies (reshare): {d}\n", .{total});
    try std.testing.expectEqual(@as(usize, 0), total);
}

fn probePlain(label: []const u8, comptime call: fn () void, comptime fill: fn (*Needles) void) usize {
    const start_at = recorder.log.items.len;
    region_lo = stackHere() - PAD - WINDOW;
    measure(call);
    var n = Needles.init();
    defer n.deinit();
    fill(&n);
    n.add("RNG stream (this call)", recorder.log.items[start_at..]);
    rng_base = start_at;
    defer rng_base = 0;
    return analyse(label, &n).copies;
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
/// Measured calls that are plain copies or wipes with no burn by design (burn-presence survey 2026-11-26).
const no_burn_calls = [_]*const fn () void{};
var burn_expected = true;
fn burnsByDesign(call: *const fn () void) bool {
    for (no_burn_calls) |c| if (c == call) return false;
    return true;
}
fn residueCheck(label: []const u8) void {
    const r = @import("testkit").stackprobe.residueOf(&snap, 0xC7, 512);
    // Burn presence (2026-11-26): a snapshot with no zero run is "not judged" by the residue rule, so a
    // removed entry-point burn passed this probe unless a named needle survived (dtls 1.3, whole-module
    // mutation run). Every measured call must burn.
    if (r.burn_len == 0 and burn_expected) {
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
