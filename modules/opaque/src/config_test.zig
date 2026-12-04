// SPDX-License-Identifier: MIT
//! Every configuration, one table: wire sizes (RFC 9807 §7 / each OPRF suite's
//! Ne/Ns), the fake record answered end to end (§6.3.2.2), `expandMulti` against
//! std's HKDF-Expand for the configuration's hash, and the `ScryptKsf` adapter.

const std = @import("std");
const testing = std.testing;
const root = @import("root.zig");
const shim = @import("test_shim.zig");

const Row = struct { O: type, ne: usize, nsk: usize, nh: usize, ke1: usize, ke2: usize, record: usize, Hkdf: type };

const rows = [_]Row{
    .{ .O = root.Ristretto255Sha512, .ne = 32, .nsk = 32, .nh = 64, .ke1 = 96, .ke2 = 320, .record = 192, .Hkdf = std.crypto.kdf.hkdf.HkdfSha512 },
    .{ .O = root.P256Sha256, .ne = 33, .nsk = 32, .nh = 32, .ke1 = 98, .ke2 = 33 + 32 + (33 + 32 + 32) + 32 + 33 + 32, .record = 33 + 32 + 64, .Hkdf = std.crypto.kdf.hkdf.HkdfSha256 },
    .{ .O = root.Ristretto255Sha512X25519, .ne = 32, .nsk = 32, .nh = 64, .ke1 = 96, .ke2 = 320, .record = 192, .Hkdf = std.crypto.kdf.hkdf.HkdfSha512 },
};

test "configurations: wire sizes" {
    inline for (rows) |r| {
        const O = r.O;
        try testing.expectEqual(r.ne, O.Noe);
        try testing.expectEqual(r.nsk, O.Nsk);
        try testing.expectEqual(r.nh, O.Nh);
        try testing.expectEqual(r.ke1, O.KE1.encoded_length);
        try testing.expectEqual(r.ke2, O.KE2.encoded_length);
        try testing.expectEqual(r.nh, O.KE3.encoded_length);
        try testing.expectEqual(r.record, O.RegistrationRecord.encoded_length);
    }
}

test "configurations: expandMulti equals std HKDF-Expand over the configuration's hash" {
    inline for (rows) |r| {
        const O = r.O;
        var prk: [O.Nx]u8 = undefined;
        for (&prk, 0..) |*b, i| b.* = @truncate(i *% 29 +% 3);
        // Lengths across the block boundaries, including the longest this module asks for.
        for ([_]usize{ 1, O.Nx - 1, O.Nx, O.Nx + 1, 2 * O.Nx, O.masked_response_length }) |len| {
            var got: [255]u8 = undefined;
            var want: [255]u8 = undefined;
            O.expandMulti(got[0..len], &prk, &.{ "cred", "-id", "OprfKey" });
            r.Hkdf.expand(want[0..len], "cred-idOprfKey", prk);
            try testing.expectEqualSlices(u8, want[0..len], got[0..len]);
        }
        // An empty output is a no-op, not a panic.
        var none: [0]u8 = undefined;
        O.expandMulti(&none, &prk, &.{"x"});
    }
}

/// Registration is irrelevant to a fake record: the server answers an unregistered
/// user with `fakeRecord`, and the client sees a failed login, never a panic or a
/// distinguishable error shape.
fn fakeRecordAnswered(comptime O: type) !void {
    const sh = shim.ShimFor(O);
    var wide: [O.wide_length]u8 = undefined;
    for (&wide, 0..) |*b, i| b.* = @truncate(i *% 7 +% 1);
    const blind = sh.scalarFromWideBytes(wide);
    const server = try sh.deriveAkeKeyPair(@splat(0x11));
    var record: O.RegistrationRecord = undefined;
    try O.fakeRecord(&@as([O.Nseed]u8, @splat(0x22)), &@as([O.Nh]u8, @splat(0x33)), &record);
    try record.validate();
    try testing.expectEqualSlices(u8, &@as([O.Nn + O.Nh]u8, @splat(0)), &record.envelope.toBytes());

    const k1 = try sh.generateKE1("password", blind, @splat(0x44), @splat(0x55));
    const k2 = try sh.generateKE2(server.private_key, server.public_key, record, "nobody", @splat(0x66), k1.ke1, .{}, "ctx", @splat(0x77), @splat(0x88), @splat(0x99));
    try testing.expectError(error.EnvelopeRecovery, sh.generateKE3(k1.state, .{}, "ctx", k2.ke2, .identity));
}

test "configurations: a fake record is answered and the login fails as a wrong password" {
    try fakeRecordAnswered(root.Ristretto255Sha512);
    try fakeRecordAnswered(root.P256Sha256);
    try fakeRecordAnswered(root.Ristretto255Sha512X25519);
}

test "ScryptKsf: scrypt over a zero 16-byte salt, Nh bytes, RFC 9807 section 7 parameters" {
    const P = root.Ristretto255Sha512;
    try testing.expectEqual(@as(u6, 15), P.ScryptKsf.rfc9807_params.ln);
    try testing.expectEqual(@as(u30, 8), P.ScryptKsf.rfc9807_params.r);
    try testing.expectEqual(@as(u30, 1), P.ScryptKsf.rfc9807_params.p);
    const params: std.crypto.pwhash.scrypt.Params = .{ .ln = 4, .r = 8, .p = 1 };
    var adapter: P.ScryptKsf = .{ .allocator = testing.allocator, .params = params };
    const ksf = adapter.ksf();
    var in: [P.Nh]u8 = undefined;
    for (&in, 0..) |*b, i| b.* = @truncate(i);
    var got: [P.Nh]u8 = undefined;
    try ksf.stretchFn(ksf.ctx, in, &got);
    var want: [P.Nh]u8 = undefined;
    try std.crypto.pwhash.scrypt.kdf(testing.allocator, &want, &in, &@as([16]u8, @splat(0)), params);
    try testing.expectEqualSlices(u8, &want, &got);
}

test "ScryptKsf: a failing allocator is KsfFailed; a real round trip agrees and differs from Identity" {
    const O = root.P256Sha256;
    const sh = shim.ShimFor(O);
    var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var bad: O.ScryptKsf = .{ .allocator = failing.allocator(), .params = .{ .ln = 4, .r = 8, .p = 1 } };
    const in: [O.Nh]u8 = @splat(1);
    var out: [O.Nh]u8 = undefined;
    const bad_ksf = bad.ksf();
    try testing.expectError(error.KsfFailed, bad_ksf.stretchFn(bad_ksf.ctx, in, &out));

    var good: O.ScryptKsf = .{ .allocator = testing.allocator, .params = .{ .ln = 4, .r = 8, .p = 1 } };
    const ksf = good.ksf();
    var wide: [O.wide_length]u8 = undefined;
    for (&wide, 0..) |*b, i| b.* = @truncate(i *% 5 +% 9);
    const blind = sh.scalarFromWideBytes(wide);
    const server = try sh.deriveAkeKeyPair(@splat(0x11));
    const oprf_seed: [O.Nh]u8 = @splat(0x12);
    const req = try sh.createRegistrationRequest("pw", blind);
    const resp = try sh.createRegistrationResponse(req, server.public_key, "id", oprf_seed);
    const fin = try sh.finalizeRegistrationRequest("pw", blind, resp, .{}, @splat(0x13), ksf);
    const fin_id = try sh.finalizeRegistrationRequest("pw", blind, resp, .{}, @splat(0x13), .identity);
    try testing.expect(!std.mem.eql(u8, &fin.export_key, &fin_id.export_key));

    const k1 = try sh.generateKE1("pw", blind, @splat(0x14), @splat(0x15));
    const k2 = try sh.generateKE2(server.private_key, server.public_key, fin.record, "id", oprf_seed, k1.ke1, .{}, "", @splat(0x16), @splat(0x17), @splat(0x18));
    const k3 = try sh.generateKE3(k1.state, .{}, "", k2.ke2, ksf);
    try testing.expectEqualSlices(u8, &fin.export_key, &k3.export_key);
    const sk = try sh.serverFinish(k2.state, k3.ke3);
    try testing.expectEqualSlices(u8, &sk, &k3.session_key);
    // The identity KSF cannot open a scrypt registration.
    try testing.expectError(error.EnvelopeRecovery, sh.generateKE3(k1.state, .{}, "", k2.ke2, .identity));
}

// No-panic sweep: a KSF parameter set the caller got wrong (zero cost, zero
// parallelism, a memory size std refuses) is `KsfFailed`, never a panic, on every
// entry point's way in (`finalizeRegistrationRequest`/`generateKE3` call the same
// `stretchFn`).
test "KSF adapters: invalid parameters are KsfFailed" {
    const O = root.Ristretto255Sha512;
    const in: [O.Nh]u8 = @splat(7);
    var out: [O.Nh]u8 = undefined;

    for ([_]std.crypto.pwhash.scrypt.Params{
        .{ .ln = 0, .r = 8, .p = 1 },
        .{ .ln = 4, .r = 0, .p = 1 },
        .{ .ln = 4, .r = 8, .p = 0 },
        .{ .ln = 63, .r = 8, .p = 1 },
        .{ .ln = 4, .r = (1 << 30) - 1, .p = 4 },
    }) |params| {
        var a: O.ScryptKsf = .{ .allocator = testing.allocator, .params = params };
        const k = a.ksf();
        try testing.expectError(error.KsfFailed, k.stretchFn(k.ctx, in, &out));
    }

    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    for ([_]std.crypto.pwhash.argon2.Params{
        .{ .t = 0, .m = 1 << 10, .p = 1 },
        .{ .t = 1, .m = 1 << 10, .p = 0 },
        .{ .t = 1, .m = 0, .p = 1 },
        .{ .t = 1, .m = 7, .p = 1 },
        .{ .t = 1, .m = 8, .p = 2 },
    }) |params| {
        var a: O.Argon2idKsf = .{ .allocator = testing.allocator, .io = threaded.io(), .params = params };
        const k = a.ksf();
        try testing.expectError(error.KsfFailed, k.stretchFn(k.ctx, in, &out));
    }
}

test "a credential_identifier past 64 KiB is accepted (it is only HKDF input), the identities are the bounded ones" {
    const O = root.Ristretto255Sha512;
    const sh = shim.ShimFor(O);
    const big = try testing.allocator.alloc(u8, 70_000);
    defer testing.allocator.free(big);
    @memset(big, 'c');
    var wide: [O.wide_length]u8 = undefined;
    for (&wide, 0..) |*b, i| b.* = @truncate(i *% 3 +% 5);
    const blind = sh.scalarFromWideBytes(wide);
    const server = try sh.deriveAkeKeyPair(@splat(0x31));
    const req = try sh.createRegistrationRequest("pw", blind);
    const resp = try sh.createRegistrationResponse(req, server.public_key, big, @splat(0x32));
    const fin = try sh.finalizeRegistrationRequest("pw", blind, resp, .{}, @splat(0x33), .identity);
    const k1 = try sh.generateKE1("pw", blind, @splat(0x34), @splat(0x35));
    const k2 = try sh.generateKE2(server.private_key, server.public_key, fin.record, big, @splat(0x32), k1.ke1, .{}, "", @splat(0x36), @splat(0x37), @splat(0x38));
    const k3 = try sh.generateKE3(k1.state, .{}, "", k2.ke2, .identity);
    _ = try sh.serverFinish(k2.state, k3.ke3);
    // The 16-bit-prefixed fields, one past the bound: a typed error.
    const too_long = big[0..0x10000];
    try testing.expectError(error.IdentityTooLong, sh.generateKE2(server.private_key, server.public_key, fin.record, "id", @splat(0x32), k1.ke1, .{ .client = too_long }, "", @splat(0x36), @splat(0x37), @splat(0x38)));
    try testing.expectError(error.IdentityTooLong, sh.generateKE2(server.private_key, server.public_key, fin.record, "id", @splat(0x32), k1.ke1, .{}, too_long, @splat(0x36), @splat(0x37), @splat(0x38)));
}

test "expandMulti at its largest output (255 blocks) and deriveSecret at its largest Context (255 bytes)" {
    inline for (rows) |r| {
        const O = r.O;
        var prk: [O.Nx]u8 = undefined;
        for (&prk, 0..) |*b, i| b.* = @truncate(i *% 11 +% 5);
        var got: [255 * O.Nx]u8 = undefined;
        var want: [255 * O.Nx]u8 = undefined;
        O.expandMulti(&got, &prk, &.{"max"});
        r.Hkdf.expand(&want, "max", prk);
        try testing.expectEqualSlices(u8, &want, &got);

        const transcript: [255]u8 = @splat(0xa5);
        const secret = O.deriveSecret(&prk, "Boundary", &transcript);
        var info: [2 + 1 + "OPAQUE-Boundary".len + 1 + 255]u8 = undefined;
        info[0] = 0;
        info[1] = O.Nx;
        info[2] = "OPAQUE-Boundary".len;
        @memcpy(info[3..][0.."OPAQUE-Boundary".len], "OPAQUE-Boundary");
        info[3 + "OPAQUE-Boundary".len] = 255;
        @memcpy(info[4 + "OPAQUE-Boundary".len ..], &transcript);
        var expect: [O.Nx]u8 = undefined;
        r.Hkdf.expand(&expect, &info, prk);
        try testing.expectEqualSlices(u8, &expect, &secret);
    }
}
