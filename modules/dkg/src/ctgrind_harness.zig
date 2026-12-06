// SPDX-License-Identifier: MIT

//! ctgrind_harness — this module's `SPEC.md`/`README.md` make NO constant-time claim.
//! The harness measures where its own code branches on secrets anyway, with numbers, so
//! the posture is recorded rather than assumed (rows in `scripts/checks/ctgrind-expected.tsv`).
//!
//! Run via `zig build ctgrind -Dctgrind-module=dkg -Dctgrind-valgrind=true
//! -Doptimize=ReleaseFast` (`-Dctgrind-valgrind=false` for the trap row), then
//! `valgrind --tool=memcheck --error-exitcode=99 --num-callers=20
//! zig-out/ctgrind/ctgrind-dkg <target> <taint>`. NOT wired into `zig build test-dkg`.
//! `zig build check-ctgrind` compiles it as a rot guard only.
//!
//! ## Targets
//!
//! **`reshare`** — the Feldman resharing layer (`reshare.zig`) on `threshold_ecdsa.cggmp24`
//! key shares: three old `CoreKeyShare`s (trusted dealer, `t = 2`) whose secret `x` is
//! marked undefined, and every 48-byte draw of the dealers' coefficient randomness, go
//! through `ReshareDealer.init` / `deal` (Horner evaluation of the dealing polynomial,
//! `x·G` of every coefficient) and `ReshareReceiver.finish` (share checks `s·G`, the
//! Lagrange combination) to the new shares. Witness: the new shares, printed. The
//! composed drivers' aux-info parts (3072-bit Paillier / ring-Pedersen proofs) are left
//! out: they handle no share, and `threshold_ecdsa` has its own rows for the proofs.
//!
//! Removed 2026-12-06 with the GJKR DKG: the targets `coeffs` and `combine`.
//! `share_refresh` and the composed drivers have no target yet (the cggmp24 campaign's
//! grade-evidence phase).
//!
//! ## Rows
//!
//! CLAIM (`taint=yes`, built `-fvalgrind`), UNTAINTED negative control (`taint=no`, same
//! build), no-`-fvalgrind` TRAP (`taint=yes`, built without the switch). A zero in the
//! claim row means nothing unless control and trap are also zero and the total is
//! non-zero somewhere; the printed witness makes the total non-zero.

const std = @import("std");
const builtin = @import("builtin");
const tecdsa = @import("threshold_ecdsa");
const reshare = @import("reshare.zig");
const c24 = tecdsa.cggmp24;
const CoreKeyShare = c24.protocol.CoreKeyShare;

/// Wraps a real PRNG. Every `.bytes()` call is served genuine random bytes first, then —
/// if `tainted` — the whole buffer is marked undefined before the caller reads it.
const TaintAll = struct {
    inner: std.Random,
    tainted: bool,

    fn fill(ptr: *anyopaque, buf: []u8) void {
        const self: *TaintAll = @ptrCast(@alignCast(ptr));
        self.inner.bytes(buf);
        if (self.tainted) std.valgrind.memcheck.makeMemUndefined(buf);
    }

    fn random(self: *TaintAll) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

fn runReshare(allocator: std.mem.Allocator, tainted: bool) !void {
    var old: [3]CoreKeyShare = undefined;
    {
        var prng = std.Random.DefaultPrng.init(0x646b675f727368); // "dkg_rsh"
        const dealer: c24.spof.TrustedDealer = .{ .n = 3, .t = 2 };
        try dealer.generateCoreShares(allocator, prng.random(), &old);
    }
    defer for (&old) |*s| s.deinit();
    for (&old) |*s| if (tainted) std.valgrind.memcheck.makeMemUndefined(&s.x);

    const dealer_ids = [_]u16{ 0, 1, 2 };
    const params: reshare.Params = .{
        .old_t = 2,
        .old_public_shares = old[0].public_shares,
        .shared_public_key = old[0].shared_public_key,
        .dealers = &dealer_ids,
        .new_t = 2,
        .new_n = 3,
    };
    var inner_prng = std.Random.DefaultPrng.init(0x646b675f726e64); // "dkg_rnd"
    var wrapper: TaintAll = .{ .inner = inner_prng.random(), .tainted = tainted };

    var dealers: [3]reshare.ReshareDealer = undefined;
    var made: usize = 0;
    defer for (dealers[0..made]) |*d| d.deinit();
    var shares: [3][3]reshare.DealtShare = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shares));
    var dealings: [3]reshare.Dealing = undefined;
    while (made < 3) : (made += 1) {
        // the old share's x passes CoreKeyShare.validate inside init (x·G = X_i, x ≠ 0)
        try reshare.ReshareDealer.init(allocator, &old[made], &params, wrapper.random(), &dealers[made]);
        dealings[made] = try dealers[made].deal(&shares[made]);
    }
    for (0..3) |j| {
        var r: reshare.ReshareReceiver = undefined;
        try reshare.ReshareReceiver.init(allocator, &params, @intCast(j), &r);
        defer r.deinit();
        var mine: [3]reshare.DealtShare = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&mine));
        for (&mine, 0..) |*m, i| m.* = shares[i][j];
        var out: CoreKeyShare = undefined;
        try r.finish(&dealings, &mine, &out);
        defer out.deinit();
        std.debug.print("ctgrind_result={x}\n", .{out.x});
    }
}

const Target = enum { reshare };
const Taint = enum { yes, no };

fn parseTarget(s: []const u8) !Target {
    if (std.mem.eql(u8, s, "reshare")) return .reshare;
    return error.UnknownTarget;
}

fn parseTaint(s: []const u8) !Taint {
    if (std.mem.eql(u8, s, "yes")) return .yes;
    if (std.mem.eql(u8, s, "no")) return .no;
    return error.UnknownTaint;
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = try parseTarget(it.next() orelse return error.MissingTarget);
    const tainted = (try parseTaint(it.next() orelse return error.MissingTaint)) == .yes;

    std.debug.print("valgrind_support={}\n", .{builtin.valgrind_support});

    switch (target) {
        .reshare => {
            var da: std.heap.DebugAllocator(.{}) = .init; // global-alloc-ok: one-shot ctgrind diagnostic binary, no caller to take one from
            defer _ = da.deinit();
            try runReshare(da.allocator(), tainted);
        },
    }
}

// ── suggested scripts/checks/ctgrind.sh config (for the coordinator to paste in; this
// file does not and must not edit that script itself) ─────────────────────────────────
//
// TARGETS[dkg]="reshare"
// PATTERN[dkg/reshare]='reshare[.]zig|protocol[.]zig|common[.]zig|keygen[.]zig|secp256k1[.]zig|scalar[.]zig'
// LABEL[dkg/reshare]='dkg ReshareDealer/ReshareReceiver: old shares + dealer randomness -> new shares'
//
// Not measured yet: the row's counts and source digests are the coordinator's to pin.
