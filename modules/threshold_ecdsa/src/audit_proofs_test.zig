// SPDX-License-Identifier: MIT

//! Negative tests for the arithmetic and guard code the honest-run suites never reach
//! (the mutation audit of 2026-12: mutants that survived every tier because nothing fed
//! the verifiers forged proofs or the entry points malformed input). Every test names the
//! mutant ids it targets (`mNNN`); expected values come from the spec / the crate's
//! semantics or from a single-field tampering of an honest proof, never from the code's
//! output. Proof-level tests are in `audit_proofs2_test.zig`.

const std = @import("std");
const num = @import("num.zig");
const common = @import("common.zig");
const params = @import("params.zig");
const hashrng = @import("hashrng.zig");
const hd = @import("hd.zig");
const spof = @import("spof.zig");
const protocol = @import("protocol.zig");
const codec = @import("codec.zig");
const tv = @import("testvec_test.zig");
const pt = @import("protocol_test.zig");
const spof_test = @import("spof_test.zig");
const Int = num.Int;
const Dm = num.Dm;
const testing = std.testing;

const spof_json = @embedFile("testdata/spof.json");

fn dmOf(x: u64) !Dm {
    return Dm.fromLimbsPublic(&(try Int.fromU64(x).toElem()));
}

// ── common.zig ──────────────────────────────────────────────────────────────────────

test "audit_proofs: Aux.init refuses s or t that is not a unit (m667 m668)" {
    // N̂ = 2^3071 + 1 is odd, 3072 bits and divisible by 3 (3071 is odd), so 3 is no unit.
    const hat_n = Int.pow2(3071).add(&Int.fromU64(1));
    const one = Int.fromU64(1);
    const three = Int.fromU64(3);
    _ = try common.Aux.init(&hat_n, &one, &one);
    try testing.expectError(error.InvalidParams, common.Aux.init(&hat_n, &three, &one));
    try testing.expectError(error.InvalidParams, common.Aux.init(&hat_n, &one, &three));
    try testing.expectError(error.InvalidParams, common.Aux.init(&hat_n, &Int.zero, &one));
    try testing.expectError(error.InvalidParams, common.Aux.init(&hat_n, &one, &Int.zero));
}

test "audit_proofs: modulusDm gate refuses an odd 2048-bit and a 4000-bit modulus (m669)" {
    const one = Int.fromU64(1);
    try testing.expect(common.modulusDm(&Int.pow2(2047).add(&one)) == null);
    try testing.expect(common.modulusDm(&Int.pow2(3999).add(&one)) == null);
    try testing.expect(common.modulusDm(&Int.pow2(3071).add(&one)) != null);
}

test "audit_proofs: securityOk overflow and boundary (m670 m671)" {
    // a single part above the cap is refused before it can overflow the running sum
    try testing.expect(!common.securityOk(&.{ std.math.maxInt(usize), 1 }, common.max_security_bits));
    // sum == cap is allowed, one more is not
    try testing.expect(common.securityOk(&.{ 1024, 1024 }, 2048));
    try testing.expect(!common.securityOk(&.{ 1024, 1025 }, 2048));
}

test "audit_proofs: toSec1 of the identity is 33 zero bytes (m673)" {
    const got = common.toSec1(common.Secp256k1.identityElement);
    try testing.expectEqualSlices(u8, &common.identity_sec1, &got);
    const back = try common.pointFromSec1(&got);
    try testing.expect(common.isIdentity(back));
}

test "audit_proofs: inHalfPm and absAtMost include the bound (m677 m678)" {
    const b = Int.pow2(9);
    const range = Int.pow2(10);
    try testing.expect(common.inHalfPm(&b, &range));
    try testing.expect(common.inHalfPm(&b.negate(), &range));
    try testing.expect(!common.inHalfPm(&b.add(&Int.fromU64(1)), &range));
    try testing.expect(!common.inHalfPm(&b.add(&Int.fromU64(1)).negate(), &range));
    try testing.expect(common.absAtMost(&b, &b));
    try testing.expect(common.absAtMost(&b.negate(), &b));
    try testing.expect(!common.absAtMost(&b.add(&Int.fromU64(1)), &b));
    try testing.expect(!common.absAtMost(&b.add(&Int.fromU64(1)).negate(), &b));
}

test "audit_proofs: elemBelow refuses x == m (m679)" {
    const m = try dmOf(15);
    _ = try common.elemBelow(&m, &Int.fromU64(14));
    try testing.expectError(error.InvalidInput, common.elemBelow(&m, &Int.fromU64(15)));
    try testing.expectError(error.InvalidInput, common.elemBelow(&m, &Int.fromU64(16)));
}

// ── num.zig ─────────────────────────────────────────────────────────────────────────

test "audit_proofs: fromMagnitudeBE overflow checks (m680 m681)" {
    var big: [1025]u8 = @splat(0);
    big[0] = 1; // 2^8192: one byte beyond the 1024-byte width
    try testing.expectError(error.Overflow, Int.fromMagnitudeBE(false, &big));
    big[0] = 0; // a leading zero byte is fine
    big[1] = 0x7f;
    _ = try Int.fromMagnitudeBE(false, &big);
    var top: [1024]u8 = @splat(0);
    top[0] = 0x80; // needs the sign bit
    try testing.expectError(error.Overflow, Int.fromMagnitudeBE(false, &top));
    try testing.expectError(error.Overflow, Int.fromMagnitudeBE(true, &top));
}

test "audit_proofs: fromHex refuses a non-zero nibble beyond 2048 (m682)" {
    try testing.expectError(error.Overflow, Int.fromHex("1" ++ @as([2048]u8, @splat('0'))));
    const ok = try Int.fromHex("0" ++ @as([2048]u8, @splat('0')));
    try testing.expect(ok.isZero());
}

test "audit_proofs: toBytesBE refuses a value wider than the buffer (m684)" {
    var out: [32]u8 = undefined;
    try testing.expectError(error.Overflow, Int.pow2(300).toBytesBE(&out));
    try testing.expectError(error.Overflow, Int.pow2(256).toBytesBE(&out));
    try Int.pow2(255).toBytesBE(&out);
    try testing.expectEqual(@as(u8, 0x80), out[0]);
}

test "audit_proofs: toElem refuses limbs above the Dm slot and negatives (m685)" {
    try testing.expectError(error.Overflow, Int.pow2(6144).toElem());
    try testing.expectError(error.Overflow, Int.pow2(7000).toElem());
    try testing.expectError(error.Overflow, Int.pow2(10).negate().toElem());
    _ = try Int.pow2(6143).toElem();
}

test "audit_proofs: isqrt refuses a negative (m686)" {
    try testing.expectError(error.Overflow, num.isqrt(&(try Int.fromHex("-4"))));
    try testing.expect((try num.isqrt(&Int.fromU64(16))).eql(&Int.fromU64(4)));
}

fn paillierKat(alloc: std.mem.Allocator) !struct { v: tv.Vectors, key: num.PaillierKey } {
    var v = try tv.Vectors.load(alloc);
    errdefer v.deinit();
    const f = tv.get(v.root(), &.{ "proofs", "enc" });
    return .{ .v = v, .key = try num.PaillierKey.fromInt(&tv.int(f, &.{ "public", "n0" })) };
}

test "audit_proofs: PaillierKey.encryptChecked signed-group and unit checks (m693 m694 m704 m705)" {
    var k = try paillierKat(testing.allocator);
    defer k.v.deinit();
    const key = &k.key;
    const one = Int.fromU64(1);
    // x = N is outside the signed group (m693)
    try testing.expectError(error.Overflow, key.encryptChecked(&key.n_int, &one));
    // r = 0 and r = N are not units mod N (m694)
    try testing.expectError(error.NotInvertible, key.encryptChecked(&one, &Int.zero));
    try testing.expectError(error.NotInvertible, key.encryptChecked(&one, &key.n_int));
    // the bounds of the signed group are ±⌊N/2⌋ (m704 upper, m705 lower)
    const half = key.n_int.shr1();
    _ = try key.encryptChecked(&half, &one);
    _ = try key.encryptChecked(&half.negate(), &one);
    try testing.expectError(error.Overflow, key.encryptChecked(&half.add(&one), &one));
    try testing.expectError(error.Overflow, key.encryptChecked(&half.negate().sub(&one), &one));
}

test "audit_proofs: PaillierKey.omulPublic exact errors (m695 m696 m697)" {
    var k = try paillierKat(testing.allocator);
    defer k.v.deinit();
    const key = &k.key;
    const two = Int.fromU64(2);
    const one = Int.fromU64(1);
    // |e| == N is out of range: Overflow, not NotInvertible (m695)
    try testing.expectError(error.Overflow, key.omulPublic(&key.n_int, &two));
    try testing.expectError(error.Overflow, key.omulPublic(&key.n_int.negate(), &two));
    // gcd(e, N) must be 1: e = 0 refused (m696)
    try testing.expectError(error.NotInvertible, key.omulPublic(&Int.zero, &two));
    // c must be a unit of Z_{N²}: c = 0 and c = N refused when called directly (m697)
    try testing.expectError(error.NotInvertible, key.omulPublic(&one, &Int.zero));
    try testing.expectError(error.NotInvertible, key.omulPublic(&one, &key.n_int));
    // control: a legal call returns c^e
    const r = try key.omulPublic(&one, &two);
    try testing.expectEqual(@as(u64, 2), r[0]);
}

test "audit_proofs: isSecretPrimeSize needs exactly 1536 bits (m701 m703)" {
    const one = Int.fromU64(1);
    try testing.expect(num.isSecretPrimeSize(&Int.pow2(1535).add(&one)));
    // extra bit above 1536 (m701)
    try testing.expect(!num.isSecretPrimeSize(&Int.pow2(1600).add(&Int.pow2(1535)).add(&one)));
    // bit 1535 clear: only 1535 bits (m703)
    try testing.expect(!num.isSecretPrimeSize(&Int.pow2(1534).add(&one)));
    // even
    try testing.expect(!num.isSecretPrimeSize(&Int.pow2(1535)));
}

// ── hashrng.zig ─────────────────────────────────────────────────────────────────────

const Scripted = struct {
    data: []const u8,
    pos: usize = 0,
    pub fn fill(self: *Scripted, out: []u8) void {
        @memcpy(out, self.data[self.pos..][0..out.len]);
        self.pos += out.len;
    }
};

test "audit_proofs: randomBelow(2^k) is genBits(k) and consumes k bits (m708)" {
    // four little-endian words; the top word 0x30000000 keeps its bits 28..31 clear of the
    // k = 100 draw (>> 28 gives 3) but a 101-bit draw would read 6
    const bytes = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0, 0, 0, 0x30, 0xee, 0xee, 0xee, 0xee };
    var a: Scripted = .{ .data = &bytes };
    const got = hashrng.randomBelow(&a, &Int.pow2(100));
    var want = Int.zero;
    want.v[0] = 0x0807060504030201;
    want.v[1] = 0x0c0b0a09 | (@as(u64, 0x30000000 >> 28) << 32);
    try testing.expect(got.eql(&want));
    try testing.expectEqual(@as(usize, 16), a.pos);
}

test "audit_proofs: multGroup skips a draw that is no unit (m711)" {
    const m = try dmOf(15);
    // draws (4 bits each, top nibble of the little-endian word): 5 (gcd 5), then 7
    const bytes = [_]u8{ 0, 0, 0, 0x50, 0, 0, 0, 0x70 };
    var s: Scripted = .{ .data = &bytes };
    const got = hashrng.multGroup(&s, &m);
    try testing.expect(got.eql(&Int.fromU64(7)));
}

test "audit_proofs: scalar re-draws after an all-zero block (m712)" {
    var bytes: [96]u8 = @splat(1);
    @memset(bytes[0..48], 0);
    var s: Scripted = .{ .data = &bytes };
    const got = hashrng.scalar(&s);
    try testing.expect(!std.mem.allEqual(u8, &got, 0));
    const want = std.crypto.ecc.Secp256k1.scalar.reduce48(@as([48]u8, @splat(1)), .big);
    try testing.expectEqualSlices(u8, &want, &got);
    try testing.expectEqual(@as(usize, 96), s.pos);
}

// ── hd.zig, spof.zig, schema.zig ────────────────────────────────────────────────────

test "audit_proofs: derivePublicShift refuses an identity parent (m640)" {
    const parent: hd.ExtendedPublicKey = .{ .public_key = common.identity_sec1, .chain_code = @splat(7) };
    try testing.expectError(error.InvalidPublicKey, hd.derivePublicShift(&parent, 0));
}

fn dealCore(alloc: std.mem.Allocator, n: u16, t: u16, out: []protocol.CoreKeyShare) !void {
    var prng = std.Random.DefaultPrng.init(0x5f0f);
    const d: spof.TrustedDealer = .{ .n = n, .t = t };
    try d.generateCoreShares(alloc, prng.random(), out);
}

test "audit_proofs: generateCoreShares refuses n > max_parties (m644)" {
    var shares: [protocol.max_parties + 1]protocol.CoreKeyShare = undefined;
    try testing.expectError(error.InvalidInput, dealCore(testing.allocator, protocol.max_parties + 1, 2, &shares));
}

test "audit_proofs: generateKeyShares refuses a short aux output (m651)" {
    var parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, spof_json, .{});
    defer parsed.deinit();
    var pr: [2]@import("aux_info.zig").Primes = undefined;
    for (&pr, 0..) |*p, j| p.* = spof_test.primes(parsed.value, j);
    var prng = std.Random.DefaultPrng.init(0x651);
    const d: spof.TrustedDealer = .{ .n = 2, .t = 2 };
    var shares: [2]protocol.CoreKeyShare = undefined;
    var aux: [1]protocol.AuxInfo = undefined;
    try testing.expectError(error.InvalidInput, d.generateKeyShares(testing.allocator, &pr, prng.random(), &shares, &aux));
}

test "audit_proofs: reconstructSecretKey refuses mixed or oversized share sets (m658 m659 m660 m663 m664)" {
    var shares: [2]protocol.CoreKeyShare = undefined;
    try dealCore(testing.allocator, 2, 2, &shares);
    defer for (&shares) |*s| s.deinit();
    var out: [32]u8 = undefined;
    // control: the two shares reconstruct
    try spof.reconstructSecretKey(&.{ &shares[0], &shares[1] }, &out);

    // different t (m658)
    var other = shares[1];
    other.t = 3;
    try testing.expectError(error.DifferentKeyShares, spof.reconstructSecretKey(&.{ &shares[0], &other }, &out));
    // different shared public key (m659)
    other = shares[1];
    other.shared_public_key[5] ^= 1;
    try testing.expectError(error.DifferentKeyShares, spof.reconstructSecretKey(&.{ &shares[0], &other }, &out));
    // fewer public shares (m660)
    other = shares[1];
    other.public_shares = shares[1].public_shares[0..1];
    try testing.expectError(error.DifferentKeyShares, spof.reconstructSecretKey(&.{ &shares[0], &other }, &out));
    // more than max_parties pointers (m663)
    var many: [protocol.max_parties + 1]*const protocol.CoreKeyShare = undefined;
    for (&many) |*p| p.* = &shares[0];
    try testing.expectError(error.InvalidShareIndex, spof.reconstructSecretKey(&many, &out));
    // share index beyond the public shares (m664)
    other = shares[1];
    other.i = 2;
    try testing.expectError(error.InvalidShareIndex, spof.reconstructSecretKey(&.{ &shares[0], &other }, &out));
}

test "audit_proofs: public aux info with N and pedersen lists of different length is malformed (m717)" {
    const alloc = testing.allocator;
    var data = try pt.Data.load(alloc);
    defer data.deinit();
    var aux: protocol.AuxInfo = undefined;
    try pt.auxInfo(alloc, data.root(), 1, &aux);
    defer aux.deinit();
    const enc = try codec.encodeAlloc(alloc, &codec.PublicAuxInfo.of(&aux));
    defer alloc.free(enc);
    const b = try alloc.dupe(u8, enc);
    defer alloc.free(b);
    const n = std.mem.readInt(u16, b[2..4], .big);
    // the pedersen list claims one entry fewer (3 integers of 384 bytes each) and is cut there
    std.mem.writeInt(u16, b[4 + @as(usize, n) * 384 ..][0..2], n - 1, .big);
    var out: codec.PublicAuxInfo = undefined;
    // exact error: a malformed encoding, not the later InvalidValue of `validate`
    try testing.expectError(error.InvalidEncoding, codec.decode(codec.PublicAuxInfo, alloc, b[0 .. b.len - 3 * 384], &out));
}
