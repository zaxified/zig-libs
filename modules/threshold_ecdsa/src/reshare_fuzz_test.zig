// SPDX-License-Identifier: MIT

//! Fuzz harness for the bytes a resharing receiver takes from the old committee: each
//! dealer's Feldman commitments (SEC1 points) and its confidential share (a scalar), into
//! `Receiver.finish` (which runs `newPublicShares` first).
//!
//! The harness is generic over its source of choices (`testing.Smith` under `--fuzz`, the
//! driver's `Rng` otherwise). Each input is a DELTA over one honest (2,3) → (2,3) dealing by
//! dealers {0, 2}: all-zero delta = the honest dealing. The checked properties:
//!   - an input that leaves every dealer's used bytes intact (damage only in the non-dealer
//!     slot or in a point past the dealer's length) yields exactly the honest share;
//!   - an input that changes a dealer's used bytes is refused (`InvalidDealing` or
//!     `InvalidShare`), the blame names only dealers whose bytes changed, and the receiver is
//!     terminally `.failed` (a second `finish` is `WrongStage`).
//!   - a message with another session's id is refused first (`WrongSession`), keeps the stage
//!     and names its slot; the same call with the right id then goes on as above.
//! Driver: `TECDSA_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_ONLY` selects by
//! harness name). Harness name: tecdsa-reshare-receive.

const std = @import("std");
const protocol = @import("protocol.zig");
const spof = @import("spof.zig");
const testing = std.testing;
const testkit = @import("testkit");
const feldman = @import("reshare_feldman.zig");

const fuzz_driver = testkit.fuzz.driver;
const CoreKeyShare = protocol.CoreKeyShare;

const old_n = 3;
const old_t = 2;
const new_t = 2;
const new_n = 3;
const dealers = [_]u16{ 0, 2 };
/// Commitment slots per dealer in the image: one more than `new_t`, so a longer dealing
/// is reachable.
const max_c = new_t + 1;
const slot_len = 1 + max_c * 33 + 32;
const image_len = old_n * slot_len;
const sid = "tecdsa-reshare-receive";

const Label = enum { honest, ignored_damage, wrong_session, refused_dealing, refused_share, terminal };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn isDealer(k: usize) bool {
    for (dealers) |d| if (d == k) return true;
    return false;
}

/// The honest world: old shares, and each old index's dealing and the shares it sent.
const World = struct {
    old: [old_n]CoreKeyShare,
    commitments: [old_n][max_c][33]u8,
    shares: [old_n][new_n]feldman.DealtShare,
    params: feldman.Params,
    session: [32]u8,

    fn build(self: *World, gpa: std.mem.Allocator) !void {
        var prng = std.Random.DefaultPrng.init(0xd6_f022);
        const dealer: spof.TrustedDealer = .{ .n = old_n, .t = old_t, .hd_wallet = true };
        try dealer.generateCoreShares(gpa, prng.random(), &self.old);
        errdefer for (&self.old) |*s| s.deinit();
        self.params = .{
            .old_t = old_t,
            .old_public_shares = self.old[0].public_shares,
            .shared_public_key = self.old[0].shared_public_key,
            .chain_code = self.old[0].chain_code,
            .dealers = &dealers,
            .new_t = new_t,
            .new_n = new_n,
        };
        self.session = feldman.sessionId(sid, &self.params);
        self.commitments = @splat(@splat(@splat(0)));
        self.shares = @splat(@splat(.{ .session = self.session, .s = @splat(0) }));
        for (dealers) |i| {
            var d: feldman.Dealer = undefined;
            try feldman.Dealer.init(gpa, &self.old[i], &self.params, sid, prng.random(), &d);
            defer d.deinit();
            const dealing = try d.deal(&self.shares[i]);
            for (dealing.commitments, 0..) |c, k| self.commitments[i][k] = c;
        }
    }

    fn deinit(self: *World) void {
        for (&self.old) |*s| s.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&self.shares));
    }
};

fn smithEntry(_: void, smith: *testing.Smith) !void {
    try harness(testing.Smith, smith, testing.allocator);
}

/// Draws the delta: under `Smith` exactly one `slice`; under the driver's `Rng` one
/// region of the image damaged by 1-3 octets (or nothing), so every outcome is reached.
fn drawDelta(comptime S: type, src: *S, delta: *[image_len]u8) void {
    delta.* = @splat(0);
    if (S != fuzz_driver.Rng) {
        _ = src.slice(delta);
        return;
    }
    const region = src.index(6);
    if (region == 0) return;
    const k: usize = switch (region) {
        5 => 1, // the non-dealer slot
        else => dealers[src.index(dealers.len)],
    };
    const base = k * slot_len;
    const span: []u8 = switch (region) {
        1, 5 => delta[base..][0..slot_len], // anything in the slot
        2 => delta[base + 1 ..][0 .. new_t * 33], // the used commitments
        3 => delta[base + 1 + max_c * 33 ..][0..32], // the share
        else => delta[base..][0..1], // the length
    };
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| span[src.index(span.len)] ^= src.value(u8) | 1;
}

/// The next choice below `n`, taken off a full-width draw.
fn take(pick: *u64, n: usize) usize {
    defer pick.* /= n;
    return @intCast(pick.* % n);
}

fn harness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var world: World = undefined;
    try world.build(gpa);
    defer world.deinit();

    var delta: [image_len]u8 = undefined;
    drawDelta(S, src, &delta);
    const j: u16 = @intCast(src.value(u64) % new_n);

    // Apply the delta; note which dealers' USED bytes changed.
    var commitments = world.commitments;
    var shares: [old_n]feldman.DealtShare = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&shares));
    var dealings: [old_n]feldman.Dealing = undefined;
    var touched: u64 = 0;
    for (0..old_n) |k| {
        const d = delta[k * slot_len ..][0..slot_len];
        const len: usize = (new_t + @as(usize, d[0])) % (max_c + 1);
        var changed = len != new_t;
        for (0..max_c) |c| for (0..33) |b| {
            const x = d[1 + c * 33 + b];
            commitments[k][c][b] ^= x;
            if (c < len and x != 0) changed = true;
        };
        shares[k].session = world.session;
        for (0..32) |b| {
            const x = d[1 + max_c * 33 + b];
            shares[k].s[b] = world.shares[k][j].s[b] ^ x;
            if (x != 0) changed = true;
        }
        dealings[k] = .{ .session = world.session, .commitments = commitments[k][0..len] };
        if (changed and isDealer(k)) touched |= protocol.bit(@intCast(k));
    }

    var honest: CoreKeyShare = undefined;
    {
        var rx: feldman.Receiver = undefined;
        try feldman.Receiver.init(gpa, &world.params, sid, j, &rx);
        defer rx.deinit();
        var honest_dealings: [old_n]feldman.Dealing = undefined;
        var honest_shares: [old_n]feldman.DealtShare = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&honest_shares));
        for (0..old_n) |k| {
            honest_dealings[k] = .{ .session = world.session, .commitments = world.commitments[k][0..new_t] };
            honest_shares[k] = world.shares[k][j];
        }
        try rx.finish(&honest_dealings, &honest_shares, &honest);
    }
    defer honest.deinit();

    var rx: feldman.Receiver = undefined;
    try feldman.Receiver.init(gpa, &world.params, sid, j, &rx);
    defer rx.deinit();
    var got: CoreKeyShare = undefined;

    // First with another session's id in one or two slots: refused before anything is looked
    // at (whatever the damage), the stage kept, exactly those slots named; then again without.
    // The choices come from one full-width draw: `Smith` answers a bounded draw with the
    // range's minimum, so each `--fuzz` seed would take the same foreign dealing.
    var pick = src.value(u64);
    if (take(&pick, 4) == 0) {
        const other = feldman.sessionId("another run", &world.params);
        var foreign_dealings = dealings;
        var foreign_shares = shares;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&foreign_shares));
        var slots: u64 = 0;
        for (0..1 + take(&pick, 2)) |_| {
            const d = dealers[take(&pick, dealers.len)];
            slots |= protocol.bit(d);
            if (take(&pick, 2) == 0) foreign_dealings[d].session = other else foreign_shares[d].session = other;
        }
        if (rx.finish(&foreign_dealings, &foreign_shares, &got)) |_| {
            got.deinit();
            return error.ForeignSessionAccepted;
        } else |e| if (e != error.WrongSession) return error.ForeignSessionNotNamed;
        if (rx.blame != slots or rx.stage != .ready) return error.ForeignSessionMovedTheReceiver;
        mark(.wrong_session);
    }
    if (rx.finish(&dealings, &shares, &got)) |_| {
        defer got.deinit();
        if (touched != 0) return error.DamagedDealingAccepted;
        if (!std.mem.eql(u8, &got.x, &honest.x)) return error.ShareDiffersFromHonest;
        if (!std.mem.eql(u8, std.mem.sliceAsBytes(got.public_shares), std.mem.sliceAsBytes(honest.public_shares)))
            return error.TableDiffersFromHonest;
        if (std.mem.allEqual(u8, &delta, 0)) mark(.honest) else mark(.ignored_damage);
    } else |err| {
        if (touched == 0) return error.IntactDealingRefused;
        switch (err) {
            error.InvalidDealing => mark(.refused_dealing),
            error.InvalidShare => mark(.refused_share),
            else => return err,
        }
        if (rx.blame == 0 or rx.blame & ~touched != 0) return error.BlameNamesAnIntactDealer;
        if (rx.stage != .failed) return error.AbortNotRecorded;
        var again: CoreKeyShare = undefined;
        if (rx.finish(&dealings, &shares, &again)) |_| {
            again.deinit();
            return error.AbortNotTerminal;
        } else |e| if (e != error.WrongStage) return error.AbortNotTerminal;
        mark(.terminal);
    }
}

test "fuzz driver: TECDSA_FUZZ (reshare receive)" {
    // One input rebuilds the honest world (a dealer, two dealings, two receivers): about 7 ms
    // in ReleaseSafe, so a run is worth 40 of the budget's.
    try fuzz_driver.run(harness, .{ .prefix = "TECDSA_FUZZ", .name = "tecdsa-reshare-receive", .scale = 40 });
}

test "fuzz harness: reshare receive, seeds in every test run, reaches every outcome" {
    counts = @splat(0);
    for (0..60) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("tecdsa-reshare-receive seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: tecdsa-reshare-receive label {t} never hit in 60 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

test "fuzz: Receiver.finish on damaged dealings never panics and never accepts a change" {
    // `slice` first: the all-zero delta (the honest dealing) and one flipped share octet.
    var flip: [image_len]u8 = @splat(0);
    flip[1 + max_c * 33] = 1;
    try testing.fuzz({}, smithEntry, .{ .corpus = &.{ &@as([image_len]u8, @splat(0)), &flip } });
}
