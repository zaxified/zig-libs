// SPDX-License-Identifier: MIT

//! Dead-stack residue probe for the password paths that compute in this module:
//! `startup.md5Secret`, `Conn.encryptPassword(.md5)`'s body (the same
//! `md5Secret` call; a `Conn` needs a live socket, so it is probed through
//! `md5Secret`), and `Startup.handle` answering an AuthenticationMD5Password
//! and an AuthenticationCleartextPassword request. Kept in the module per
//! `CONVENTIONS.md` §9. The SCRAM math burns inside module `sasl` and is
//! probed there; the SCRAM branch of `Startup.handle` is not probed here.
//!
//! Engine as `x3dh`'s probe. ReleaseFast/ReleaseSmall only: Debug and
//! ReleaseSafe fill `undefined` with 0xaa. The Writer the password is encoded
//! into, the `Startup` machine, the options and the password live in globals,
//! not on the stack: they are legitimately held (the Writer buffer is wiped
//! with the connection), the dead stack is what is measured.
//!
//! A zero is only readable next to the two controls in the same binary: a
//! NEGATIVE control (a call that never sees a secret, must find 0) and a
//! POSITIVE control (a call that parks a key in a local, must find it).

const std = @import("std");
const builtin = @import("builtin");
const startup = @import("startup.zig");
const connmod = @import("conn.zig");
const wire = @import("wire.zig");
const Md5 = std.crypto.hash.Md5;
const Sha512 = std.crypto.hash.sha2.Sha512;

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
        std.debug.print("\n=== STACKPROBE pg: {s} ({t}, window {d} KiB): NEG={d} POS={d} dirty={d} B ===\n", .{ label, builtin.mode, WINDOW / 1024, neg_sum, pos_sum, depth });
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

// ── fixtures ────────────────────────────────────────────────────────────────

const n_cases = 2;
const user_name = "pgprobe_user";
const salt: [4]u8 = .{ 0x5a, 0xc3, 0x17, 0xe8 };

var pw_buf: [24]u8 = undefined;
var out35: [35]u8 = undefined;
var wbuf: [256]u8 = undefined;
var machine: startup.Startup = undefined;
const params = [_]wire.StartupParam{
    .{ .name = "user", .value = user_name },
    .{ .name = "database", .value = "pgprobe_db" },
};

/// A machine in `awaiting_auth` (the StartupMessage written), the password
/// given as `pw_buf` (a global slice).
fn freshMachine() !void {
    machine = startup.Startup.init(std.heap.page_allocator, .{ .params = &params, .password = &pw_buf }); // global-alloc-ok: probe fixture, never allocates on these paths
    var w: std.Io.Writer = .fixed(&wbuf);
    try machine.begin(&w);
}

noinline fn callMd5Secret() void {
    startup.md5Secret(&out35, &pw_buf, user_name);
}

/// `Conn.encryptPassword(.md5)` with an explicit algorithm never touches the
/// connection (no round trip), so a pointer that is never read stands in for
/// it: the call's own `[35]u8` local holds the stored secret (its hex is a
/// needle) and must be wiped before the frame dies.
noinline fn callEncryptPasswordMd5() void {
    const c: *connmod.Conn = undefined;
    const secret = connmod.Conn.encryptPassword(c, std.heap.page_allocator, &pw_buf, user_name, .md5) catch unreachable; // global-alloc-ok: probe fixture
    std.heap.page_allocator.free(secret); // global-alloc-ok: probe fixture
}

var step_msg: wire.Backend = undefined;

fn setUp(ci: u8) void {
    pw_buf = seedBytes(24, "pg-probe-password", ci);
    // The password goes into a C string: keep it free of NUL and printable-ish.
    for (&pw_buf) |*c| c.* = 0x21 + (c.* % 90);
    leak_src = seedBytes(LEAK, "pg-probe-control", ci);
}

/// md5(password ++ user): the stored hash and its hex, and the password ++
/// user block MD5 buffers.
fn md5Needles(n: *Needles) void {
    var inner: [16]u8 = undefined;
    var h = Md5.init(.{});
    h.update(&pw_buf);
    h.update(user_name);
    h.final(&inner);
    n.addBytes("md5 digest", &inner);
    var hex: [32]u8 = undefined;
    _ = std.fmt.bufPrint(&hex, "{x}", .{&inner}) catch unreachable;
    n.addBytes("md5 hex", &hex);
    var blk: [24 + user_name.len]u8 = undefined;
    @memcpy(blk[0..24], &pw_buf);
    @memcpy(blk[24..], user_name);
    n.addBytes("pw||user", &blk);
}

test "STACKPROBE: no password or MD5 digest on the dead stack (pg)" {
    try skipUnlessOptimized();
    var bad: usize = 0;
    for (0..n_cases) |ci| {
        setUp(@intCast(ci));

        var n: Needles = .{};
        n.addBytes("password", &pw_buf);
        md5Needles(&n);
        n.addBytes("control", &leak_src);
        n.sort();
        bad += try runProbe("md5Secret", callMd5Secret, &n);

        // Conn.encryptPassword(.md5): the wrapper's own [35]u8 holds the stored secret.
        bad += try runProbe("Conn.encryptPassword md5", callEncryptPasswordMd5, &n);

        // Startup.handle, AuthenticationMD5Password. The inner hex is what the
        // second MD5 hashes; the outer response is on the wire (public).
        try freshMachine();
        step_msg = .{ .authentication = .{ .md5_password = salt } };
        bad += try runStep("handle md5_password", &n);

        // Startup.handle, AuthenticationCleartextPassword.
        try freshMachine();
        step_msg = .{ .authentication = .cleartext_password };
        bad += try runStep("handle cleartext_password", &n);
    }
    try std.testing.expectEqual(@as(usize, 0), bad);
}

/// `runProbe` repeats the call, but a startup machine answers once: re-arm it
/// before every repetition through `rearm` (called by the engine's measure).
fn runStep(label: []const u8, n: *const Needles) !usize {
    return runProbe(label, callStepRearm, n);
}

noinline fn callStepRearm() void {
    // Re-arm: a fresh machine at awaiting_auth, then the measured answer.
    // `rearm` itself runs a StartupMessage encode (public) — no secret.
    const msg_copy = step_msg;
    machine.deinit();
    machine = startup.Startup.init(std.heap.page_allocator, .{ .params = &params, .password = &pw_buf }); // global-alloc-ok: probe fixture
    var w: std.Io.Writer = .fixed(&wbuf);
    machine.begin(&w) catch unreachable;
    w = .fixed(&wbuf);
    _ = machine.handle(msg_copy, &w) catch unreachable;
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
const no_burn_by_design = [_][]const u8{};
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
