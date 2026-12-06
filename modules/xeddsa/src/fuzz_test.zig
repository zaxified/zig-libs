// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for xeddsa: `XEDDSA_FUZZ=<runs>[,<first seed>]`
//! (testkit's driver; `_ONLY` selects a harness by name). Harness name:
//! `xeddsa-verify` (genuine signature accepted in both variants, a flipped bit /
//! other message / other key refused, arbitrary key and signature a verdict).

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

const xed = @import("root.zig");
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

// ── xeddsa ─────────────────────────────────────────────────────────────────

const XMark = Marker(enum { genuine_accepted, libsignal_accepted, flipped_sig_refused, other_msg_refused, other_key_refused, random_sig });

fn fuzzXeddsa(comptime S: type, src: *S, _: std.mem.Allocator) anyerror!void {
    var raw: [24]u8 = undefined;
    const raw_len: usize = src.slice(&raw);
    var knobs: Cursor = .{ .bytes = raw[0..raw_len] };
    const kp = try keyPair(&knobs);
    const other = try keyPair(&knobs);
    var z: xed.RandomData = undefined;
    expand(&knobs, &z);
    var msg: [40]u8 = undefined;
    expand(&knobs, &msg);
    const m = msg[0..knobs.ranged(0, 40)];

    const sig = xed.sign(&kp.secret_key, m, z);
    if (!xed.verify(kp.public_key, m, sig)) return error.GenuineSignatureRefused;
    XMark.mark(.genuine_accepted);
    const lsig = xed.libsignal.sign(&kp.secret_key, m, z);
    if (!xed.libsignal.verify(kp.public_key, m, lsig)) return error.GenuineLibsignalRefused;
    XMark.mark(.libsignal_accepted);

    var bad = sig;
    _ = flipBit(&knobs, &bad);
    if (xed.verify(kp.public_key, m, bad)) return error.FlippedSignatureAccepted;
    var lbad = lsig;
    _ = flipBit(&knobs, &lbad);
    if (xed.libsignal.verify(kp.public_key, m, lbad)) return error.FlippedLibsignalSignatureAccepted;
    XMark.mark(.flipped_sig_refused);

    var m2: [41]u8 = undefined;
    @memcpy(m2[0..m.len], m);
    m2[m.len] = 0x7e;
    if (xed.verify(kp.public_key, m2[0 .. m.len + 1], sig)) return error.OtherMessageAccepted;
    if (m.len > 0) {
        var m3 = m2;
        m3[knobs.ranged(0, @intCast(m.len - 1))] ^= 1;
        if (xed.verify(kp.public_key, m3[0..m.len], sig)) return error.OtherMessageAccepted;
    }
    XMark.mark(.other_msg_refused);
    if (!std.mem.eql(u8, &other.public_key, &kp.public_key) and xed.verify(other.public_key, m, sig)) return error.OtherKeyAccepted;
    XMark.mark(.other_key_refused);

    // Arbitrary key and signature: a verdict, never a panic.
    var pk: [32]u8 = undefined;
    src.bytes(&pk);
    var rs: xed.Signature = undefined;
    src.bytes(&rs);
    _ = xed.verify(pk, m, rs);
    _ = xed.libsignal.verify(pk, m, rs);
    XMark.mark(.random_sig);
}

test "fuzz: xeddsa, genuine accepted / flipped refused" {
    try testing.fuzz({}, smithWrap(fuzzXeddsa), .{});
}
test "fuzz driver: XEDDSA_FUZZ (xeddsa)" {
    try fuzz_driver.run(fuzzXeddsa, .{ .prefix = "XEDDSA_FUZZ", .name = "xeddsa-verify" });
}
test "fuzz harness: xeddsa, 100 seeds, reaches every outcome" {
    try XMark.reach(fuzzXeddsa, "xeddsa-verify", 100);
}
