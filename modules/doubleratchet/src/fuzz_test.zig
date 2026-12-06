// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for doubleratchet: `DOUBLERATCHET_FUZZ=<runs>[,<first seed>]`
//! (testkit's driver; `_ONLY` selects a harness by name). Harness names:
//! `doubleratchet-session` (a live Double Ratchet conversation, in order and
//! reversed; every delivery first tried with a flipped bit and a damaged
//! copy, which must be refused and leave the session able to take the genuine
//! message; a replay is refused) and `doubleratchet-state`
//! (`State.toBytes`/`fromBytes`: round trip, truncation / trailing
//! octet / bad version always refused, damaged and random bytes a verdict).
//!
//! X25519 ignores the top bit of a public key's last octet (RFC 7748), so a
//! flip of that bit is the same key; where the AEAD associated data does not
//! cover the raw octets such a flip is legitimately accepted, and the
//! harnesses name which positions they exempt.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
pub const fuzz_driver = testkit.fuzz.driver;
pub const Cursor = testkit.fuzz.Cursor;

/// Reach counters for one harness's labels. `mark` also feeds the driver's
/// `REACH` report; `reach` runs `seeds` seeds in the ordinary test binary and
/// fails with `error.HarnessDoesNotReach` if a label never fired.
pub fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        pub fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        pub fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

/// `frame` into `buf` with 0-3 octets damaged and maybe truncated.
pub fn damage(src: anytype, buf: []u8, frame: []const u8) usize {
    var n = @min(frame.len, buf.len);
    @memcpy(buf[0..n], frame[0..n]);
    for (0..src.valueRangeAtMost(u8, 0, 3)) |_| {
        if (n == 0) break;
        buf[src.index(n)] = src.value(u8);
    }
    if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
    return n;
}

/// Deterministic bytes from a knob cursor (its first octets seed a PRNG).
pub fn expand(knobs: *Cursor, out: []u8) void {
    var s: u64 = 0;
    for (0..8) |_| s = (s << 8) | knobs.byte();
    var prng = std.Random.DefaultPrng.init(s);
    prng.random().bytes(out);
}

/// Smith-side wrapper so `--fuzz` keeps working: the harness bodies are
/// generic over `S`; `testing.fuzz` hands them a `std.testing.Smith`.
pub fn smithWrap(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, smith: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, smith, testing.allocator);
        }
    }.f;
}

const rat = @import("ratchet.zig");
const X25519 = std.crypto.dh.X25519;

fn flipBit(knobs: *Cursor, bytes: []u8) usize {
    const at = (@as(usize, knobs.byte()) << 8 | knobs.byte()) % bytes.len;
    bytes[at] ^= @as(u8, 1) << @intCast(knobs.ranged(0, 7));
    return at;
}

fn keyPair(knobs: *Cursor) !X25519.KeyPair {
    var seed: [32]u8 = undefined;
    expand(knobs, &seed);
    return X25519.KeyPair.generateDeterministic(seed);
}

// ── ratchet ────────────────────────────────────────────────────────────────

const RatchetMark = Marker(enum { delivered, reversed, flipped_refused, damaged_refused, replay_refused, bob_replied, header_flip, ciphertext_flip });

fn deliver(gpa: std.mem.Allocator, io: std.Io, rx: *rat.State, wire: []const u8) ![]u8 {
    if (wire.len < rat.Header.encoded_length) return error.InvalidHeader;
    const h = try rat.Header.fromBytes(wire[0..rat.Header.encoded_length]);
    return rx.decrypt(gpa, h, wire[rat.Header.encoded_length..], io);
}

fn fuzzRatchet(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [24]u8 = undefined;
    const raw_len: usize = src.slice(&raw);
    var knobs: Cursor = .{ .bytes = raw[0..raw_len] };
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var sk: [32]u8 = undefined;
    expand(&knobs, &sk);
    var ad: [rat.associated_data_length]u8 = undefined;
    expand(&knobs, &ad);
    const bob_kp = try keyPair(&knobs);
    var alice: rat.State = undefined;
    try rat.State.initAlice(&sk, ad, bob_kp.public_key, io, &alice);
    defer alice.deinit(gpa);
    var bob: rat.State = undefined;
    rat.State.initBob(&sk, ad, &bob_kp, &bob);
    defer bob.deinit(gpa);

    const turns = knobs.ranged(2, 4);
    var turn: usize = 0;
    while (turn < turns) : (turn += 1) {
        // Alice speaks first; Bob can only send once he has received.
        const a_sends = turn % 2 == 0;
        const tx = if (a_sends) &alice else &bob;
        const rx = if (a_sends) &bob else &alice;
        const count = knobs.ranged(1, 3);
        var wires: [3][]u8 = undefined;
        var pts: [3][24]u8 = undefined;
        var plens: [3]usize = undefined;
        for (0..count) |i| {
            expand(&knobs, &pts[i]);
            plens[i] = knobs.ranged(0, 24);
            const m = try tx.encrypt(gpa, pts[i][0..plens[i]]);
            defer m.deinit(gpa);
            wires[i] = try gpa.alloc(u8, rat.Header.encoded_length + m.ciphertext.len);
            wires[i][0..rat.Header.encoded_length].* = m.header.toBytes();
            @memcpy(wires[i][rat.Header.encoded_length..], m.ciphertext);
        }
        defer for (0..count) |i| gpa.free(wires[i]);
        const reverse = knobs.byte() & 1 == 1;
        if (reverse) RatchetMark.mark(.reversed);
        for (0..count) |k| {
            const i = if (reverse) count - 1 - k else k;
            // Tampered copies first; each must be refused and leave `rx` intact.
            {
                const copy = try gpa.dupe(u8, wires[i]);
                defer gpa.free(copy);
                const at = flipBit(&knobs, copy);
                if (at < rat.Header.encoded_length) RatchetMark.mark(.header_flip) else RatchetMark.mark(.ciphertext_flip);
                // The top bit of the header's dh last octet is the same X25519 key
                // but the header octets are authenticated: still refused.
                if (deliver(gpa, io, rx, copy)) |p| {
                    gpa.free(p);
                    return error.FlippedMessageAccepted;
                } else |_| RatchetMark.mark(.flipped_refused);
                var buf: [rat.Header.encoded_length + 64]u8 = undefined;
                const n = damage(src, &buf, wires[i]);
                if (deliver(gpa, io, rx, buf[0..n])) |p| {
                    gpa.free(p);
                    if (!std.mem.eql(u8, buf[0..n], wires[i])) return error.DamagedMessageAccepted;
                    // identical bytes: it was delivered, treat the next as a replay
                    RatchetMark.mark(.delivered);
                    if (deliver(gpa, io, rx, wires[i])) |p2| {
                        gpa.free(p2);
                        return error.ReplayAccepted;
                    } else |_| RatchetMark.mark(.replay_refused);
                    continue;
                } else |_| RatchetMark.mark(.damaged_refused);
            }
            const p = deliver(gpa, io, rx, wires[i]) catch return error.GenuineMessageRefused;
            defer gpa.free(p);
            if (!std.mem.eql(u8, p, pts[i][0..plens[i]])) return error.PlaintextDiffers;
            RatchetMark.mark(.delivered);
            if (deliver(gpa, io, rx, wires[i])) |p2| {
                gpa.free(p2);
                return error.ReplayAccepted;
            } else |_| RatchetMark.mark(.replay_refused);
        }
        if (!a_sends) RatchetMark.mark(.bob_replied);
    }
}

test "fuzz: doubleratchet, genuine accepted / damaged refused" {
    try testing.fuzz({}, smithWrap(fuzzRatchet), .{});
}
test "fuzz driver: DOUBLERATCHET_FUZZ (ratchet)" {
    try fuzz_driver.run(fuzzRatchet, .{ .prefix = "DOUBLERATCHET_FUZZ", .name = "doubleratchet-session", .scale = 2 });
}
test "fuzz harness: ratchet, 200 seeds, reaches every outcome" {
    try RatchetMark.reach(fuzzRatchet, "doubleratchet-session", 200);
}

// ── ratchet state codec ────────────────────────────────────────────────────

const StateMark = Marker(enum { round_trip, skipped_present, truncated_refused, version_refused, trailing_refused, damaged_accepted, damaged_refused, random_refused });

fn fuzzState(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [24]u8 = undefined;
    const raw_len: usize = src.slice(&raw);
    var knobs: Cursor = .{ .bytes = raw[0..raw_len] };
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var sk: [32]u8 = undefined;
    expand(&knobs, &sk);
    var ad: [rat.associated_data_length]u8 = undefined;
    expand(&knobs, &ad);
    const bob_kp = try keyPair(&knobs);
    var alice: rat.State = undefined;
    try rat.State.initAlice(&sk, ad, bob_kp.public_key, io, &alice);
    defer alice.deinit(gpa);
    var bob: rat.State = undefined;
    rat.State.initBob(&sk, ad, &bob_kp, &bob);
    defer bob.deinit(gpa);

    // A few turns; the receiver takes only the LAST message of each burst, so
    // skipped keys accumulate in the state under test.
    const turns = knobs.ranged(0, 3);
    for (0..turns) |turn| {
        const a_sends = turn % 2 == 0;
        const tx = if (a_sends) &alice else &bob;
        const rx = if (a_sends) &bob else &alice;
        const count = knobs.ranged(1, 3);
        for (0..count) |i| {
            const m = try tx.encrypt(gpa, "m");
            defer m.deinit(gpa);
            if (i + 1 == count) gpa.free(try rx.decrypt(gpa, m.header, m.ciphertext, io));
        }
    }
    const subject = if (knobs.byte() & 1 == 1) &alice else &bob;
    if (subject.mkskipped.count() > 0) StateMark.mark(.skipped_present);

    // Heap, not stack: the largest encoding is 136 KB.
    const buf = try gpa.alloc(u8, rat.State.max_encoded_length + 1);
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const scratch = try gpa.alloc(u8, rat.State.max_encoded_length + 1);
    defer {
        std.crypto.secureZero(u8, scratch);
        gpa.free(scratch);
    }
    const wire = try subject.toBytes(buf);

    // Round trip: decodes, re-encodes to the same length, and keeps the secrets.
    var back: rat.State = undefined;
    rat.State.fromBytes(gpa, wire, &back) catch return error.GenuineStateRefused;
    {
        defer back.deinit(gpa);
        if (back.encodedLength() != wire.len) return error.RoundTripLengthDiffers;
        if (!std.mem.eql(u8, &back.rk, &subject.rk) or !std.mem.eql(u8, &back.dhs.public_key, &subject.dhs.public_key)) return error.RoundTripFieldDiffers;
        if (back.mkskipped.count() != subject.mkskipped.count()) return error.RoundTripSkippedDiffers;
        StateMark.mark(.round_trip);
    }

    // Truncation, a trailing octet and a wrong version are always refused.
    {
        const cut = src.index(wire.len);
        if (rat.State.fromBytes(gpa, wire[0..cut], &back)) |_| {
            back.deinit(gpa);
            return error.TruncatedStateAccepted;
        } else |_| StateMark.mark(.truncated_refused);
        @memcpy(scratch[0..wire.len], wire);
        scratch[wire.len] = src.value(u8);
        if (rat.State.fromBytes(gpa, scratch[0 .. wire.len + 1], &back)) |_| {
            back.deinit(gpa);
            return error.TrailingByteAccepted;
        } else |_| StateMark.mark(.trailing_refused);
        @memcpy(scratch[0..wire.len], wire);
        scratch[0] ^= @as(u8, 1) << @intCast(knobs.ranged(0, 7));
        if (rat.State.fromBytes(gpa, scratch[0..wire.len], &back)) |_| {
            back.deinit(gpa);
            return error.BadVersionAccepted;
        } else |_| StateMark.mark(.version_refused);
    }

    // Damaged copy: a verdict, never a panic; an accepted one is a coherent state.
    {
        const n = damage(src, scratch, wire);
        if (rat.State.fromBytes(gpa, scratch[0..n], &back)) |_| {
            defer back.deinit(gpa);
            if (back.encodedLength() != n) return error.AcceptedLengthDiffers;
            StateMark.mark(.damaged_accepted);
        } else |_| StateMark.mark(.damaged_refused);
    }
    // Arbitrary bytes.
    {
        const rn = src.index(300);
        src.bytes(scratch[0..rn]);
        if (rn > 0 and src.value(u8) & 1 == 1) scratch[0] = rat.State.format_version;
        if (rat.State.fromBytes(gpa, scratch[0..rn], &back)) |_| back.deinit(gpa) else |_| StateMark.mark(.random_refused);
    }
}

test "fuzz: doubleratchet state codec, round trip / damaged refused" {
    try testing.fuzz({}, smithWrap(fuzzState), .{});
}
test "fuzz driver: DOUBLERATCHET_FUZZ (state)" {
    try fuzz_driver.run(fuzzState, .{ .prefix = "DOUBLERATCHET_FUZZ", .name = "doubleratchet-state", .scale = 2 });
}
test "fuzz harness: state, 200 seeds, reaches every outcome" {
    try StateMark.reach(fuzzState, "doubleratchet-state", 200);
}

// ── CBC-HMAC / chains sessions (Olm-shaped suite) ──────────────────────────

const suite_t = @import("suite_test.zig");
const Olm = suite_t.Olm;

const OlmMark = Marker(enum { delivered, reversed, flipped_refused, replay_refused, bob_replied, mac_refused, chains_full, codec_round_trip, codec_refused });

/// `header ‖ mac(8) ‖ ciphertext` — the harness's own wire (framing is a profile's job).
fn deliverOlm(gpa: std.mem.Allocator, io: std.Io, rx: *Olm, wire: []const u8) ![]u8 {
    if (wire.len < rat.Header.encoded_length + 8) return error.InvalidHeader;
    const h = try rat.Header.fromBytes(wire[0..rat.Header.encoded_length]);
    const mac = wire[rat.Header.encoded_length..][0..8];
    return rx.decrypt(gpa, h, wire[rat.Header.encoded_length + 8 ..], mac, io);
}

fn fuzzOlm(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [24]u8 = undefined;
    const raw_len: usize = src.slice(&raw);
    var knobs: Cursor = .{ .bytes = raw[0..raw_len] };
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rk: [32]u8 = undefined;
    var ck: [32]u8 = undefined;
    expand(&knobs, &rk);
    expand(&knobs, &ck);
    const t0 = try keyPair(&knobs);
    var alice: Olm = undefined;
    Olm.initSenderFromChain(&rk, &ck, .{}, &t0, &alice);
    defer alice.deinit(gpa);
    var bob: Olm = undefined;
    try Olm.initReceiverFromChain(&rk, &ck, .{}, t0.public_key, io, &bob);
    defer bob.deinit(gpa);

    // Many short turns, so the chain store overflows (5 chains) in the longer runs.
    const turns = knobs.ranged(2, 9);
    var turn: usize = 0;
    while (turn < turns) : (turn += 1) {
        const a_sends = turn % 2 == 0;
        const tx = if (a_sends) &alice else &bob;
        const rx = if (a_sends) &bob else &alice;
        const count = knobs.ranged(1, 3);
        var wires: [3][]u8 = undefined;
        var pts: [3][24]u8 = undefined;
        var plens: [3]usize = undefined;
        for (0..count) |i| {
            expand(&knobs, &pts[i]);
            plens[i] = knobs.ranged(0, 24);
            const m = try tx.encrypt(gpa, pts[i][0..plens[i]]);
            defer m.deinit(gpa);
            wires[i] = try gpa.alloc(u8, rat.Header.encoded_length + 8 + m.ciphertext.len);
            wires[i][0..rat.Header.encoded_length].* = m.header.toBytes();
            wires[i][rat.Header.encoded_length..][0..8].* = m.mac[0..8].*;
            @memcpy(wires[i][rat.Header.encoded_length + 8 ..], m.ciphertext);
        }
        defer for (0..count) |i| gpa.free(wires[i]);
        const reverse = knobs.byte() & 1 == 1;
        if (reverse) OlmMark.mark(.reversed);
        for (0..count) |k| {
            const i = if (reverse) count - 1 - k else k;
            {
                const copy = try gpa.dupe(u8, wires[i]);
                defer gpa.free(copy);
                const at = flipBit(&knobs, copy);
                if (deliverOlm(gpa, io, rx, copy)) |p| {
                    gpa.free(p);
                    return error.FlippedMessageAccepted;
                } else |_| OlmMark.mark(.flipped_refused);
                if (at >= rat.Header.encoded_length and at < rat.Header.encoded_length + 8) OlmMark.mark(.mac_refused);
            }
            const p = deliverOlm(gpa, io, rx, wires[i]) catch return error.GenuineMessageRefused;
            defer gpa.free(p);
            if (!std.mem.eql(u8, p, pts[i][0..plens[i]])) return error.PlaintextDiffers;
            OlmMark.mark(.delivered);
            if (deliverOlm(gpa, io, rx, wires[i])) |p2| {
                gpa.free(p2);
                return error.ReplayAccepted;
            } else |_| OlmMark.mark(.replay_refused);
        }
        if (!a_sends) OlmMark.mark(.bob_replied);
    }

    // Only the longest runs fill the chain store (and evict the oldest chain).
    if (bob.chain_count == 5) OlmMark.mark(.chains_full);

    // The codec: round trip, then a damaged copy is a verdict, never a panic.
    const subject = if (knobs.byte() & 1 == 1) &alice else &bob;
    const buf = try gpa.alloc(u8, Olm.max_encoded_length + 1);
    defer {
        std.crypto.secureZero(u8, buf);
        gpa.free(buf);
    }
    const scratch = try gpa.alloc(u8, Olm.max_encoded_length + 1);
    defer {
        std.crypto.secureZero(u8, scratch);
        gpa.free(scratch);
    }
    const wire = try subject.toBytes(buf);
    var back: Olm = undefined;
    Olm.fromBytes(gpa, wire, &back) catch return error.GenuineStateRefused;
    {
        defer back.deinit(gpa);
        const again = try back.toBytes(scratch);
        if (!std.mem.eql(u8, wire, again)) return error.RoundTripDiffers;
        OlmMark.mark(.codec_round_trip);
    }
    const n = damage(src, scratch, wire);
    if (Olm.fromBytes(gpa, scratch[0..n], &back)) |_| {
        defer back.deinit(gpa);
        if (back.encodedLength() != n) return error.AcceptedLengthDiffers;
    } else |_| OlmMark.mark(.codec_refused);
}

test "fuzz: doubleratchet CBC-HMAC / chains sessions, genuine accepted / damaged refused" {
    try testing.fuzz({}, smithWrap(fuzzOlm), .{});
}
test "fuzz driver: DOUBLERATCHET_FUZZ (olm-shaped)" {
    try fuzz_driver.run(fuzzOlm, .{ .prefix = "DOUBLERATCHET_FUZZ", .name = "doubleratchet-olm", .scale = 2 });
}
test "fuzz harness: olm-shaped, 200 seeds, reaches every outcome" {
    try OlmMark.reach(fuzzOlm, "doubleratchet-olm", 200);
}
