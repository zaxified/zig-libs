// SPDX-License-Identifier: MIT

//! PBKDF2-HMAC-SHA-512 that keeps the two keyed pad states. `std.crypto.pwhash.pbkdf2`
//! runs `HmacSha512.create` in every iteration, which hashes the inner and the outer
//! key pad again: four SHA-512 compressions an iteration (two pads, two 64-byte
//! messages). With the states kept after the pads it is two. The result is the same
//! bytes (`std`'s pbkdf2 is the oracle in the tests).

const std = @import("std");
const burn = @import("burn.zig");

const Sha512 = std.crypto.hash.sha2.Sha512;
const Hmac = std.crypto.auth.hmac.sha2.HmacSha512;
const mac_length = Hmac.mac_length;

pub const Error = error{ WeakParameters, OutputTooLong };

/// Fills `dk` with `PBKDF2(HMAC-SHA-512, password, salt, rounds)`. The states that
/// hold the password are wiped before it returns.
pub fn pbkdf2(dk: []u8, password: []const u8, salt: []const u8, rounds: u32) Error!void {
    if (rounds < 1) return error.WeakParameters;
    if (dk.len / mac_length >= std.math.maxInt(u32)) return error.OutputTooLong;

    var inner: Sha512 = undefined;
    var outer: Sha512 = undefined;
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(&inner));
        std.crypto.secureZero(u8, std.mem.asBytes(&outer));
    }
    burn.run(burn.secret_burn, void, keyedStates, .{ &inner, &outer, password });

    var offset: usize = 0;
    while (offset < dk.len) : (offset += mac_length) {
        // At most 2^32 - 1 blocks: the guard above.
        const block: u32 = @intCast(offset / mac_length);
        var u: [mac_length]u8 = undefined;
        var acc: [mac_length]u8 = undefined;
        defer {
            std.crypto.secureZero(u8, &u);
            std.crypto.secureZero(u8, &acc);
        }
        // U_1 = PRF(P, S || INT(block + 1))
        var first = inner;
        first.update(salt);
        first.update(&std.mem.toBytes(std.mem.nativeToBig(u32, block + 1)));
        first.final(&u);
        var o = outer;
        o.update(&u);
        o.final(&u);
        std.crypto.secureZero(u8, std.mem.asBytes(&first));
        std.crypto.secureZero(u8, std.mem.asBytes(&o));
        acc = u;

        var i: u32 = 1;
        while (i < rounds) : (i += 1) {
            var h = inner;
            h.update(&u);
            h.final(&u);
            var oh = outer;
            oh.update(&u);
            oh.final(&u);
            for (&acc, u) |*a, b| a.* ^= b;
        }
        const out = dk[offset..];
        @memcpy(out[0..@min(out.len, mac_length)], acc[0..@min(out.len, mac_length)]);
    }
}

/// The SHA-512 states after the inner and the outer key pad. Under a burn of its own:
/// `std`'s `Hmac.init` leaves the padded password and both pads in its frame, and where it was
/// inlined (arm64 ReleaseFast) that was the frame of `pbkdf2`, where no wipe could name them
/// (the whole password and the outer pad, 2026-12-25).
fn keyedStates(inner: *Sha512, outer: *Sha512, password: []const u8) void {
    const keyed = Hmac.init(password);
    inner.* = keyed.hash;
    outer.* = Sha512.init(.{});
    outer.update(&keyed.o_key_pad);
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "published vectors (Python hashlib.pbkdf2_hmac, OpenSSL)" {
    const cases = [_]struct { []const u8, []const u8, u32, usize, []const u8 }{
        .{ "password", "salt", 1, 64, "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce" },
        .{ "password", "salt", 2, 64, "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e" },
        .{ "password", "salt", 4096, 64, "d197b1b33db0143e018b12f3d1d1479e6cdebdcc97c5c0f87f6902e072f457b5143f30602641b3d55cd335988cb36b84376060ecd532e039b742a239434af2d5" },
        .{ "passwordPASSWORDpassword", "saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, 64, "8c0511f4c6e597c6ac6315d8f0362e225f3c501495ba23b868c005174dc4ee71115b59f9e60cd9532fa33e0f75aefe30225c583a186cd82bd4daea9724a3d3b8" },
        .{ &@as([200]u8, @splat('p')), "s", 3, 65, "b65d8859db584bb91459566d85dc3c43b6a279f326caddf0bced59bbd21838a4cc98bbe21c38cd6b92a3af050138b75fab80b26443e1097cae28c84457964d7760" },
        .{ "", "", 2, 32, "a422663fda8609a1e2fd53541260edf886ec636605814c2e17b4c78d8f9e2332" },
    };
    for (cases) |c| {
        var dk: [65]u8 = undefined;
        try pbkdf2(dk[0..c[3]], c[0], c[1], c[2]);
        var want: [65]u8 = undefined;
        _ = try std.fmt.hexToBytes(want[0..c[3]], c[4]);
        try testing.expectEqualSlices(u8, want[0..c[3]], dk[0..c[3]]);
    }
}

test "the same bytes as std's pbkdf2: key lengths around the block, output lengths around the digest" {
    var password: [300]u8 = undefined;
    for (&password, 0..) |*c, i| c.* = @truncate(i *% 7 +% 3);
    for ([_]usize{ 0, 1, 64, 127, 128, 129, 300 }) |plen| {
        for ([_]usize{ 1, 32, 63, 64, 65, 130 }) |dlen| {
            for ([_]u32{ 1, 2, 7 }) |rounds| {
                var got: [130]u8 = undefined;
                var want: [130]u8 = undefined;
                try pbkdf2(got[0..dlen], password[0..plen], "salt\x00x", rounds);
                try std.crypto.pwhash.pbkdf2(want[0..dlen], password[0..plen], "salt\x00x", rounds, Hmac);
                try testing.expectEqualSlices(u8, want[0..dlen], got[0..dlen]);
            }
        }
    }
}

test "zero rounds are refused" {
    var dk: [8]u8 = undefined;
    try testing.expectError(error.WeakParameters, pbkdf2(&dk, "p", "s", 0));
}

test "an output of 2^32 - 1 blocks or more is refused before anything is written" {
    if (@bitSizeOf(usize) < 64) return error.SkipZigTest;
    // RFC 8018 §5.2 allows dkLen up to and including (2^32 - 1) * hLen; std's pbkdf2 and this one stop
    // just before it (256 GiB, nobody's key). The slice is never touched: the refusal comes first.
    const dangling: [*]u8 = @ptrFromInt(4096);
    const limit = @as(usize, std.math.maxInt(u32)) * mac_length;
    try testing.expectError(error.OutputTooLong, pbkdf2(dangling[0..limit], "p", "s", 1));
    try testing.expectError(error.OutputTooLong, pbkdf2(dangling[0 .. limit + mac_length], "p", "s", 1));
}
