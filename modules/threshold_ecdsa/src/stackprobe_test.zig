// SPDX-License-Identifier: MIT

//! Dead-stack residue probe for the `threshold_ecdsa` entry points that touch a secret,
//! kept in the module per `CONVENTIONS.md` §9. Covered: the Feldman resharing layer
//! (`reshare.feldman.Dealer.init` / `deal`, `reshare.feldman.Receiver.finish`);
//! `refresh.shares.Party.init` / `round3` / `finish` and the composed `refresh.Party`
//! (`init` / `round3` / `finish`) and `reshare.Party` (`init` / `round1` / `round3` /
//! `finish` / `takeKeyShare`), each for every party of a three-party run; the aux-info
//! safe primes (`Primes.generate`) in `primes_stackprobe_test.zig`; the keygen / aux-info /
//! signing parties and the trusted dealer in `stackprobe_protocol_test.zig`, which reuses this
//! file's machinery.
//! `echo`, `round2` and `confirm` of the refresh / reshare parties hold only public data
//! and are not measured.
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

pub const WINDOW = 4 * 1024 * 1024;

/// true: print every call's copies and dirty depth (to size a burn). A
/// passing test must print nothing: the lane counts stderr as a FAIL.
pub const verbose = false;
/// Set around the positive control, whose one copy is expected.
pub var quiet = false;

// ── recording RNG ────────────────────────────────────────────────────────

pub const Draw = struct { at: usize, len: usize, ret: usize };

pub const Recorder = struct {
    csprng: std.Random.DefaultCsprng,
    log: std.ArrayList(u8) = .empty,
    draws: std.ArrayList(Draw) = .empty,

    fn fill(ptr: *anyopaque, buf: []u8) void {
        const self: *Recorder = @ptrCast(@alignCast(ptr));
        self.csprng.fill(buf);
        self.draws.append(std.heap.page_allocator, .{ .at = self.log.items.len, .len = buf.len, .ret = @returnAddress() }) catch @panic("probe OOM"); // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
        self.log.appendSlice(std.heap.page_allocator, buf) catch @panic("probe OOM"); // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
    }

    pub fn random(self: *Recorder) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

pub var recorder: Recorder = undefined;

// ── stack window ─────────────────────────────────────────────────────────

pub const PAD = 2048;

pub var region_lo: usize = 0;
pub var snap: [WINDOW]u8 = undefined;

/// An address inside a frame called from the probe, at the depth
/// `paint`/`shim`/`snapshot` start at.
pub noinline fn stackHere() usize {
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
pub inline fn measure(call: *const fn () void) void {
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

pub const Needles = struct {
    arena: std.heap.ArenaAllocator,
    names: std.ArrayList([]const u8) = .empty,
    map: std.AutoHashMapUnmanaged(u128, Loc) = .empty,

    pub fn init() Needles {
        return .{ .arena = .init(std.heap.page_allocator) }; // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
    }

    pub fn deinit(self: *Needles) void {
        self.arena.deinit();
    }

    pub fn add(self: *Needles, name: []const u8, bytes: []const u8) void {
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

    pub fn addSecret(self: *Needles, name: []const u8, be: *const [32]u8) void {
        var le: [32]u8 = undefined;
        for (be, 0..) |b, i| le[31 - i] = b;
        const s = Fq.fromBytes(be.*, .big) catch Fq.zero;
        const a = self.arena.allocator();
        self.add(a.print("{s} BE", .{name}) catch @panic("probe OOM"), a.dupe(u8, be) catch @panic("probe OOM"));
        self.add(a.print("{s} LE", .{name}) catch @panic("probe OOM"), a.dupe(u8, &le) catch @panic("probe OOM"));
        self.add(a.print("{s} mem", .{name}) catch @panic("probe OOM"), a.dupe(u8, std.mem.asBytes(&s)) catch @panic("probe OOM"));
    }

    pub fn addRaw(self: *Needles, name: []const u8, bytes: []const u8) void {
        self.add(name, self.arena.allocator().dupe(u8, bytes) catch @panic("probe OOM"));
    }

    /// Drops every needle window that also occurs in `public` — bytes the
    /// call publishes. Fiat-Shamir responses like Πfac's `z1 = e·p + α`
    /// carry the top bytes of a mask wider than `e·p` verbatim, by design.
    pub fn dropPublic(self: *Needles, public: []const u8) void {
        if (public.len < 16) return;
        for (0..public.len - 15) |off| _ = self.map.remove(std.mem.readInt(u128, public[off..][0..16], .little));
    }

    pub fn addRng(self: *Needles) void {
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

pub const Report = struct {
    /// Stack offsets where a needle window starts, counted once per run of
    /// consecutive matches (one copy of a 32-byte secret = 17 windows).
    copies: usize = 0,
    depth: usize = 0,
};

pub fn analyse(label: []const u8, needles: *const Needles) Report {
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
pub var rng_base: usize = 0;

/// Symbol the `ret` offsets above are relative to (for `addr2line`).
noinline fn anchor() void {
    std.mem.doNotOptimizeAway(@as(u8, 0));
}

// ── controls ─────────────────────────────────────────────────────────────

pub const innocent_in: [32]u8 = @splat(0x11);
pub var leak_src: [32]u8 = undefined;

pub noinline fn callInnocent() void {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(&innocent_in, &out, .{});
    std.mem.doNotOptimizeAway(&out);
}

pub noinline fn callLeaky() void {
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
    const sid = "zig-libs stackprobe: feldman";
    var old: [old_n]CoreKeyShare = undefined;
    var params: feldman.Params = undefined;
    var dealers: [dealer_ids.len]feldman.Dealer = undefined;
    /// Copies of every dealer's coefficients, taken before `deal` wipes them.
    var coefs: [dealer_ids.len][2][32]u8 = undefined;
    /// shares[old][new]
    var shares: [old_n][new_n]feldman.DealtShare = undefined;
    var dealings: [old_n]feldman.Dealing = @splat(.{ .session = @splat(0), .commitments = &.{} });
    var mine: [old_n]feldman.DealtShare = undefined;
    var receiver: feldman.Receiver = undefined;
    var new: [new_n]CoreKeyShare = undefined;
    var cur: usize = 0;

    noinline fn dealerInit() void {
        feldman.Dealer.init(std.testing.allocator, &old[dealer_ids[cur]], &params, sid, recorder.random(), &dealers[cur]) catch @panic("Dealer.init");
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
        try feldman.Receiver.init(allocator, &Rs.params, Rs.sid, @intCast(j), &Rs.receiver);
        defer Rs.receiver.deinit();
        for (0..Rs.old_n) |i| Rs.mine[i] = Rs.shares[i][j];
        total += probePlain(try std.mem.print(&label_buf, "Receiver.finish {d}", .{j}), Rs.finish, Rs.fillNew);
        finished += 1;
    }
    std.crypto.secureZero(u8, std.mem.asBytes(&Rs.mine));
    if (verbose or total != 0) std.debug.print("TOTAL residue copies (reshare): {d}\n", .{total});
    try std.testing.expectEqual(@as(usize, 0), total);
}

pub fn probePlain(label: []const u8, comptime call: fn () void, comptime fill: fn (*Needles) void) usize {
    return probePublic(label, call, fill, noPublic);
}

pub fn noPublic(_: *Needles) void {}

/// `probePlain` plus `public`, run after the call's RNG stream is added to the needles: it
/// drops the windows of bytes the call publishes (a decommitment draw, a proof response).
pub fn probePublic(label: []const u8, comptime call: fn () void, comptime fill: fn (*Needles) void, comptime public: fn (*Needles) void) usize {
    const start_at = recorder.log.items.len;
    region_lo = stackHere() - PAD - WINDOW;
    measure(call);
    var n = Needles.init();
    defer n.deinit();
    fill(&n);
    n.add("RNG stream (this call)", recorder.log.items[start_at..]);
    public(&n);
    rng_base = start_at;
    defer rng_base = 0;
    return analyse(label, &n).copies;
}

// ── share refresh: refresh.shares.Party and the composed refresh.Party ──────────────────
//
// One three-party (t = 2) run in lockstep, every secret-handling entry point of party i
// measured on its own: `init`, `round3`, `finish`. `echo` and `round2` hold only public
// data (commitments, echo hashes, the decommitment of points) and are not measured. The
// same driver runs `refresh.shares.Party` (needles: the old x_i, y_ij, s_ik, tau_ik, the DH
// points, the masks rho, the shares z_ji, the refreshed x'_i, the call's RNG stream) and
// `refresh.Party` (adds the fresh and the old Paillier / ring-Pedersen primes; its aux-info
// part runs on 1536-bit primes). Each call runs under the BIGGER of the two burns.

const sr = @import("share_refresh.zig");
const er = @import("refresh.zig");
const common = @import("common.zig");
const aux_info = @import("aux_info.zig");
const Int = @import("num.zig").Int;
const Shapes = @import("shapes_test.zig").Shapes;
const pt = @import("protocol_test.zig");
const AuxInfo = protocol.AuxInfo;
const Primes = aux_info.Primes;

const prime_bytes = 192;

/// A prime's in-memory limb image and big-endian bytes (as `primes_stackprobe_test.zig`).
pub fn addInt(nd: *Needles, name: []const u8, x: *const Int) void {
    const a = nd.arena.allocator();
    const le = a.dupe(u8, std.mem.asBytes(&x.v)[0..prime_bytes]) catch @panic("probe OOM");
    const be = a.alloc(u8, prime_bytes) catch @panic("probe OOM");
    for (be, 0..) |*b, j| b.* = le[prime_bytes - 1 - j];
    nd.add(name, le);
    nd.add(name, be);
}

fn Run(comptime composed: bool) type {
    return struct {
        const n = 3;
        const t = 2;
        const M = if (composed) er else sr;
        const Party = M.Party;
        const sid = "zig-libs stackprobe: refresh";

        var old: [n]CoreKeyShare = undefined;
        var old_aux: [n]AuxInfo = undefined;
        var old_primes: [n]Primes = undefined;
        var fresh: [n]Primes = undefined;
        var parties: [n]Party = undefined;
        var r1: [n]M.Round1 = undefined;
        var ec: [n]M.Echo = undefined;
        var r2: [n]M.Round2 = undefined;
        var proofs: [n][t - 1][32]u8 = undefined;
        var unis: [n][n]sr.Round3Unicast = undefined;
        var aux3: []aux_info.Round3 = &.{};
        var aux_ptrs: [n][n]*aux_info.Round3 = undefined;
        var recv: [n]*const aux_info.Round3 = undefined;
        var fin_b: [n]sr.Round3Broadcast = undefined;
        var fin_u: [n]sr.Round3Unicast = undefined;
        var new_s: [n]CoreKeyShare = undefined;
        var new_a: [n]AuxInfo = undefined;
        var rid: [32]u8 = undefined;
        var conf: [n]?er.Confirmation = @splat(null);
        var cur: usize = 0;
        /// Copies of the secrets, taken after `init` (round 3 wipes tau, finish y / coefs / x).
        var x_old: [n][32]u8 = @splat(@splat(0));
        var y: [n][n][32]u8 = @splat(@splat(@splat(0)));
        var coefs: [n][t][32]u8 = @splat(@splat(@splat(0)));
        var tau: [n][t - 1][32]u8 = @splat(@splat(@splat(0)));
        /// Derived after round 3: DH point y_ij*Y_ji, rho for i -> j and j -> i, z_ij = phi_i(I(j)).
        var dh: [n][n][33]u8 = @splat(@splat(@splat(0)));
        var rho_out: [n][n][32]u8 = @splat(@splat(@splat(0)));
        var rho_in: [n][n][32]u8 = @splat(@splat(@splat(0)));
        var z_out: [n][n][32]u8 = @splat(@splat(@splat(0)));

        fn shareOf(p: *Party) *sr.Party {
            return if (composed) &p.share else p;
        }

        noinline fn initCall() void {
            const rnd = recorder.random();
            if (composed) {
                Party.init(std.testing.allocator, &old[cur], &old_aux[cur], &fresh[cur], sid, rnd, &parties[cur]) catch @panic("Party.init");
            } else {
                Party.init(std.testing.allocator, &old[cur], sid, rnd, &parties[cur]) catch @panic("Party.init");
            }
        }

        noinline fn round3Call() void {
            const p = &parties[cur];
            if (composed) {
                p.round3(&r2, recorder.random(), &proofs[cur], &unis[cur], &aux_ptrs[cur]) catch @panic("Party.round3");
            } else {
                p.round3(&r2, &proofs[cur], &unis[cur]) catch @panic("Party.round3");
            }
        }

        noinline fn finishCall() void {
            const p = &parties[cur];
            if (composed) {
                conf[cur] = p.finish(&fin_b, &fin_u, &recv, recorder.random(), &new_s[cur], &new_a[cur]) catch @panic("Party.finish");
            } else {
                rid = p.finish(&fin_b, &fin_u, &new_s[cur]) catch @panic("Party.finish");
            }
        }

        fn capture(i: usize) void {
            const s = shareOf(&parties[i]);
            for (s.y, 0..) |yj, j| y[i][j] = yj;
            for (s.coefs, 0..) |c, k| coefs[i][k] = c;
            for (s.tau, 0..) |c, k| tau[i][k] = c;
        }

        /// Needs the round-3 state of party `i` (y_to_me, rid) and its y.
        fn derive(i: usize) void {
            const s = shareOf(&parties[i]);
            for (0..n) |j| {
                if (j == i) continue;
                const yj = protocol.point(&s.y_to_me[j]) catch unreachable;
                dh[i][j] = common.toSec1(common.mulSecret(yj, &s.y[j]));
                rho_out[i][j] = sr.mask(s.sid, &s.rid, @intCast(i), @intCast(j), &dh[i][j]);
                rho_in[i][j] = sr.mask(s.sid, &s.rid, @intCast(j), @intCast(i), &dh[i][j]);
                const c = Fq.fromBytes(unis[i][j].c, .big) catch unreachable;
                z_out[i][j] = c.sub(Fq.fromBytes(rho_out[i][j], .big) catch unreachable).toBytes(.big);
            }
        }

        fn fillAll(nd: *Needles) void {
            for (&x_old) |*s| nd.addSecret("old x_i", s);
            for (&y) |*row| for (row) |*s| nd.addSecret("y_ij", s);
            for (&coefs) |*row| for (row[1..]) |*s| nd.addSecret("s_ik", s);
            for (&tau) |*row| for (row) |*s| nd.addSecret("tau_ik", s);
            for (&dh) |*row| for (row) |*s| nd.addRaw("DH point", s);
            for (&rho_out) |*row| for (row) |*s| nd.addSecret("rho out", s);
            for (&rho_in) |*row| for (row) |*s| nd.addSecret("rho in", s);
            for (&z_out) |*row| for (row) |*s| nd.addSecret("z_ij", s);
            if (composed) {
                for (&fresh) |*pr| {
                    addInt(nd, "fresh p", &pr.p);
                    addInt(nd, "fresh q", &pr.q);
                    addInt(nd, "fresh hat_p", &pr.hat_p);
                    addInt(nd, "fresh hat_q", &pr.hat_q);
                }
                for (&old_aux) |*a| {
                    addInt(nd, "old p", &a.p);
                    addInt(nd, "old q", &a.q);
                }
            }
        }

        fn fillInit(nd: *Needles) void {
            fillAll(nd);
        }

        fn fillRound3(nd: *Needles) void {
            derive(cur);
            fillAll(nd);
        }

        fn fillFinish(nd: *Needles) void {
            fillAll(nd);
            for (new_s[0 .. cur + 1]) |*s| nd.addSecret("new x'_i", &s.x);
        }

        fn prepareFinish(i: usize) void {
            for (0..n) |j| {
                fin_b[j] = .{ .sch_proofs = &proofs[j] };
                fin_u[j] = unis[j][i];
                recv[j] = &aux3[j * n + i];
            }
        }

        fn run(label_prefix: []const u8) !void {
            const allocator = std.testing.allocator;
            recorder = .{ .csprng = .init(@splat(0x3d)) };
            defer {
                recorder.log.deinit(std.heap.page_allocator); // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
                recorder.draws.deinit(std.heap.page_allocator); // global-alloc-ok: the probe's recorder and needle index must not allocate from the allocator of the call it measures (testing.allocator), and live outside any test block
            }
            var d = try Shapes.committed(allocator);
            defer d.deinit();
            for (&old_primes, 0..) |*p, k| p.* = pt.primes(d.root(), k);
            for (&fresh, 0..) |*p, k| p.* = pt.primes(d.root(), n + k);
            defer for (&fresh) |*p| p.wipe();
            {
                var prng = std.Random.DefaultPrng.init(0x7e_f0_5a);
                const dealer: spof.TrustedDealer = .{ .n = n, .t = t, .hd_wallet = true };
                try dealer.generateKeyShares(allocator, &old_primes, prng.random(), &old, &old_aux);
            }
            for (&old_primes) |*p| p.wipe();
            defer for (&old, &old_aux) |*s, *a| {
                s.deinit();
                a.deinit();
            };
            for (&old, 0..) |*s, i| x_old[i] = s.x;
            aux3 = try allocator.alloc(aux_info.Round3, n * n);
            defer allocator.free(aux3);
            for (&aux_ptrs, 0..) |*row, i| for (row, 0..) |*o, k| {
                o.* = &aux3[i * n + k];
            };

            var total: usize = 0;
            var label_buf: [64]u8 = undefined;
            var built: usize = 0;
            defer for (parties[0..built]) |*p| p.deinit();
            for (0..n) |i| {
                cur = i;
                total += probePlain(try std.mem.print(&label_buf, "{s} init {d}", .{ label_prefix, i }), initCall, fillInit);
                built += 1;
                capture(i);
                r1[i] = parties[i].round1();
            }

            // Controls (after init: the needles are the shares and the samples).
            {
                var nd = Needles.init();
                defer nd.deinit();
                fillAll(&nd);
                region_lo = stackHere() - PAD - WINDOW;
                measure(callInnocent);
                try std.testing.expectEqual(@as(usize, 0), analyse("NEG control", &nd).copies);
                leak_src = y[0][1];
                measure(callLeaky);
                quiet = true;
                defer quiet = false;
                try std.testing.expect(analyse("POS control", &nd).copies >= 1);
            }

            // echo / round2: public data only, not measured
            for (&parties, &ec) |*p, *e| e.* = try p.echo(&r1);
            for (&parties, &r2) |*p, *m| m.* = try p.round2(&ec);

            for (0..n) |i| {
                cur = i;
                total += probePlain(try std.mem.print(&label_buf, "{s} round3 {d}", .{ label_prefix, i }), round3Call, fillRound3);
            }
            for (0..n) |i| derive(i);
            var finished: usize = 0;
            defer for (new_s[0..finished], new_a[0..finished]) |*s, *a| {
                s.deinit();
                if (composed) a.deinit();
            };
            for (0..n) |i| {
                cur = i;
                prepareFinish(i);
                total += probePlain(try std.mem.print(&label_buf, "{s} finish {d}", .{ label_prefix, i }), finishCall, fillFinish);
                finished += 1;
            }
            if (composed) for (&parties) |*p| try p.confirm(&conf);
            // the run really refreshed: the new shares differ from the old and validate
            for (&new_s, &old) |*s, *o| {
                try s.validate();
                try std.testing.expect(!std.mem.eql(u8, &s.x, &o.x));
            }
            if (verbose or total != 0) std.debug.print("TOTAL residue copies ({s}): {d}\n", .{ label_prefix, total });
            try std.testing.expectEqual(@as(usize, 0), total);
        }
    };
}

test "STACKPROBE: no secret on the dead stack after any refresh.shares party call" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    try Run(false).run("refresh.shares");
}

test "STACKPROBE: no secret on the dead stack after any composed refresh.Party call" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    try Run(true).run("refresh");
}

// ── composed reshare.Party: all five secret-handling entry points ──────────────────────────
//
// Three processes (old (2, 3) -> new (2, 3), dealers 0 and 1): P0 and P1 are both old
// dealers and new parties, P2 is new only. `init`, `round1` (deals / commits), `round3`
// (aux proofs), `finish` (receiver + aux) and `takeKeyShare` of every process are measured.
// `echo`, `round2` and `confirm` hold only public data and are not measured.

const ers = @import("reshare.zig");

const Rsh = struct {
    const old_n = 3;
    const new_n = 3;
    const dealer_ids = [_]u16{ 0, 1 };
    const sid = "zig-libs stackprobe: reshare";
    const Proc = struct { old: ?u16, new: u16 };
    const procs = [_]Proc{ .{ .old = 0, .new = 0 }, .{ .old = 1, .new = 1 }, .{ .old = null, .new = 2 } };

    var old: [old_n]CoreKeyShare = undefined;
    var fresh: [new_n]Primes = undefined;
    var params: ers.Params = undefined;
    var parties: [procs.len]ers.Party = undefined;
    var shares: [old_n][new_n]feldman.DealtShare = undefined;
    var dealings: [old_n]feldman.Dealing = @splat(.{ .session = @splat(0), .commitments = &.{} });
    var round1_msg: ers.Round1 = undefined;
    var aux_r1: [new_n]aux_info.Round1 = undefined;
    var ec: [new_n]aux_info.Echo = undefined;
    var r2: [new_n]*const aux_info.Round2 = undefined;
    var aux3: []aux_info.Round3 = &.{};
    var aux_ptrs: [new_n][new_n]*aux_info.Round3 = undefined;
    var recv: [new_n]*const aux_info.Round3 = undefined;
    var mine: [old_n]feldman.DealtShare = undefined;
    var conf: [new_n]?ers.Confirmation = @splat(null);
    var take_s: [new_n]CoreKeyShare = undefined;
    var take_a: [new_n]AuxInfo = undefined;
    var cur: usize = 0;
    var x_old: [old_n][32]u8 = @splat(@splat(0));
    var coefs: [dealer_ids.len][2][32]u8 = @splat(@splat(@splat(0)));
    var new_x: [new_n][32]u8 = @splat(@splat(0));

    noinline fn initCall() void {
        const pr = procs[cur];
        const seat: ers.NewSeat = .{ .index = pr.new, .primes = &fresh[cur] };
        ers.Party.init(std.testing.allocator, &params, sid, if (pr.old) |i| &old[i] else null, seat, recorder.random(), &parties[cur]) catch @panic("reshare.Party.init");
    }

    noinline fn round1Call() void {
        const out: []feldman.DealtShare = if (procs[cur].old) |i| &shares[i] else &.{};
        round1_msg = parties[cur].round1(out) catch @panic("reshare.Party.round1");
    }

    noinline fn round3Call() void {
        parties[cur].round3(&r2, recorder.random(), &aux_ptrs[cur]) catch @panic("reshare.Party.round3");
    }

    noinline fn finishCall() void {
        const c = parties[cur].finish(&dealings, &mine, &recv, recorder.random()) catch @panic("reshare.Party.finish");
        conf[cur] = c.?;
    }

    noinline fn takeCall() void {
        parties[cur].takeKeyShare(&take_s[cur], &take_a[cur]) catch @panic("reshare.Party.takeKeyShare");
    }

    fn fillAll(nd: *Needles) void {
        for (&x_old) |*s| nd.addSecret("old x_i", s);
        for (&coefs) |*cs| for (cs) |*c| nd.addSecret("dealer coefficient", c);
        for (&shares) |*row| for (row) |*s| nd.addSecret("dealt share", &s.s);
        for (&new_x) |*s| nd.addSecret("new x'_j", s);
        for (&fresh) |*pr| {
            addInt(nd, "fresh p", &pr.p);
            addInt(nd, "fresh q", &pr.q);
            addInt(nd, "fresh hat_p", &pr.hat_p);
            addInt(nd, "fresh hat_q", &pr.hat_q);
        }
    }

    fn fillNoop(nd: *Needles) void {
        fillAll(nd);
    }
};

test "STACKPROBE: no secret on the dead stack after any composed reshare.Party call" {
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    const R = Rsh;
    const allocator = std.testing.allocator;
    recorder = .{ .csprng = .init(@splat(0x3d)) };
    defer {
        recorder.log.deinit(std.heap.page_allocator);
        recorder.draws.deinit(std.heap.page_allocator);
    }
    var d = try Shapes.committed(allocator);
    defer d.deinit();
    for (&R.fresh, 0..) |*p, k| p.* = pt.primes(d.root(), k);
    defer for (&R.fresh) |*p| p.wipe();
    {
        var prng = std.Random.DefaultPrng.init(0x7e_5a_01);
        const dealer: spof.TrustedDealer = .{ .n = R.old_n, .t = 2, .hd_wallet = true };
        try dealer.generateCoreShares(allocator, prng.random(), &R.old);
    }
    defer for (&R.old) |*s| s.deinit();
    R.params = .{ .feldman = .{
        .old_t = 2,
        .old_public_shares = R.old[0].public_shares,
        .shared_public_key = R.old[0].shared_public_key,
        .chain_code = R.old[0].chain_code,
        .dealers = &R.dealer_ids,
        .new_t = 2,
        .new_n = R.new_n,
    } };
    @memset(std.mem.asBytes(&R.shares), 0);
    for (&R.old, 0..) |*s, i| R.x_old[i] = s.x;
    R.aux3 = try allocator.alloc(aux_info.Round3, R.new_n * R.new_n);
    defer allocator.free(R.aux3);
    for (&R.aux_ptrs, 0..) |*row, i| for (row, 0..) |*o, k| {
        o.* = &R.aux3[i * R.new_n + k];
    };

    var total: usize = 0;
    var label_buf: [64]u8 = undefined;
    var built: usize = 0;
    defer for (R.parties[0..built]) |*p| p.deinit();
    defer std.crypto.secureZero(u8, std.mem.asBytes(&R.mine));
    for (0..R.procs.len) |i| {
        R.cur = i;
        total += probePlain(try std.mem.print(&label_buf, "reshare init {d}", .{i}), R.initCall, R.fillNoop);
        built += 1;
        if (R.parties[i].dealer) |*dl| for (dl.coefs, &R.coefs[R.procs[i].old.?]) |*c, *o| {
            o.* = c.*;
        };
    }
    for (0..R.procs.len) |i| {
        R.cur = i;
        total += probePlain(try std.mem.print(&label_buf, "reshare round1 {d}", .{i}), R.round1Call, R.fillNoop);
        if (R.procs[i].old) |o| R.dealings[o] = R.round1_msg.dealing.?;
        R.aux_r1[R.procs[i].new] = R.round1_msg.aux.?;
    }
    // echo / round2: public data only, not measured
    for (&R.parties, &R.ec) |*p, *e| e.* = try p.echo(&R.aux_r1);
    for (&R.parties, &R.r2) |*p, *m| m.* = try p.round2(&R.ec);
    for (0..R.procs.len) |i| {
        R.cur = i;
        total += probePlain(try std.mem.print(&label_buf, "reshare round3 {d}", .{i}), R.round3Call, R.fillNoop);
    }
    for (0..R.procs.len) |i| {
        R.cur = i;
        const j = R.procs[i].new;
        for (0..R.old_n) |o| R.mine[o] = R.shares[o][j];
        for (0..R.new_n) |k| R.recv[k] = &R.aux3[k * R.new_n + j];
        total += probePlain(try std.mem.print(&label_buf, "reshare finish {d}", .{i}), R.finishCall, R.fillNoop);
        R.new_x[j] = R.parties[i].new_share.?.x;
    }
    for (&R.parties) |*p| try p.confirm(&R.conf);
    var taken: usize = 0;
    defer for (R.take_s[0..taken], R.take_a[0..taken]) |*s, *a| {
        s.deinit();
        a.deinit();
    };
    for (0..R.procs.len) |i| {
        R.cur = i;
        total += probePlain(try std.mem.print(&label_buf, "reshare takeKeyShare {d}", .{i}), R.takeCall, R.fillNoop);
        taken += 1;
    }
    for (&R.take_s, &R.take_a, 0..) |*s, *a, j| {
        try s.validate();
        try a.validate();
        try std.testing.expectEqualSlices(u8, &R.new_x[j], &s.x);
    }
    if (verbose or total != 0) std.debug.print("TOTAL residue copies (reshare.Party): {d}\n", .{total});
    try std.testing.expectEqual(@as(usize, 0), total);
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
pub var residue_failures: usize = 0;
/// Measured calls that are plain copies or wipes with no burn by design (burn-presence survey 2026-11-26).
pub var no_burn_calls: []const *const fn () void = &.{};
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
