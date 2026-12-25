// SPDX-License-Identifier: MIT

//! Dead-stack probe for the record layer's entry points (`testkit.stackprobe`):
//! residue below each burn, and the traffic secret / AEAD key state as
//! needles in any frame. ReleaseFast only (`skipUnlessOptimized`, a runtime
//! skip, so the body is type-checked in every mode).

const std = @import("std");
const record = @import("record.zig");
const sp = @import("testkit").stackprobe;

const P = sp.Probe(.{ .window = 128 * 1024 });

var secret32: [32]u8 = undefined;
var secret48: [48]u8 = undefined;
var prot: record.Protection = undefined;
var buf: [record.max_record_len]u8 = undefined;
var rec_len: usize = 0;

fn fill(out: []u8, label: []const u8) void {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(label, &h, .{});
    for (out, 0..) |*b, i| b.* = h[i % 32] ^ @as(u8, @truncate(i / 32));
}

/// The AEAD key state `prot` holds. Not the whole union: what a smaller variant leaves
/// of it is undefined, and undefined octets on the stack are no leak.
fn keyState() []const u8 {
    return switch (prot.aead) {
        .chacha => |*key| key,
        inline .aes128, .aes256 => |*ctx| switch (ctx.impl) {
            inline else => |*impl| std.mem.asBytes(impl),
        },
    };
}

// `prot.iv` (12 bytes) is not a needle: it is shorter than the 16-byte window,
// so listing it only made the probe warn; the key state and secret cover it.
fn probeSuite(comptime label: []const u8, suite: record.CipherSuite) !void {
    const secret: []const u8 = if (suite == .aes_256_gcm_sha384) &secret48 else &secret32;
    try record.Protection.init(&prot, suite, secret); // the variant `keyState` looks at
    _ = try P.run(label ++ " init", record.Protection.init, .{ &prot, suite, secret }, &[_][]const u8{ secret, keyState() }, .{});
    for ([_]usize{ 32, record.max_plaintext_len }) |len| {
        fill(buf[record.header_len..][0..len], "record probe content");
        prot.seq = 0;
        _ = try P.run(label ++ " seal", record.Protection.seal, .{ &prot, &buf, len, .application_data, 0 }, &[_][]const u8{keyState()}, .{});
        rec_len = record.header_len + len + 1 + record.tag_len;
        prot.seq = 0;
        _ = try P.run(label ++ " open", record.Protection.open, .{ &prot, buf[0..rec_len] }, &[_][]const u8{keyState()}, .{});
    }
}

test "STACKPROBE: no traffic secret, key state or IV residue after any record entry point" {
    try sp.skipUnlessOptimized();
    fill(&secret32, "record probe secret 32");
    fill(&secret48, "record probe secret 48");
    try probeSuite("aes128", .aes_128_gcm_sha256);
    try probeSuite("aes256", .aes_256_gcm_sha384);
    try probeSuite("chacha", .chacha20_poly1305_sha256);
}

test "STACKPROBE: with burn_records off the record entry points leave residue (the burn is what cleans)" {
    try sp.skipUnlessOptimized();
    fill(&secret32, "record probe secret 32");
    prot.wipe();
    try record.Protection.init(&prot, .aes_128_gcm_sha256, &secret32);
    prot.burn_records = false;
    fill(buf[record.header_len..][0..32], "record probe content");
    prot.seq = 0;
    try std.testing.expectError(error.DeadStackResidue, P.run("seal, burn off (expected to fail)", record.Protection.seal, .{ &prot, &buf, 32, .application_data, 0 }, &[_][]const u8{keyState()}, .{ .quiet = true }));
    prot.burn_records = true;
    prot.seq = 0;
    _ = try P.run("seal, burn on", record.Protection.seal, .{ &prot, &buf, 32, .application_data, 0 }, &[_][]const u8{keyState()}, .{});

    // The same for `open` (it decrypts in place: reseal before each probe).
    const open_len = record.header_len + 32 + 1 + record.tag_len;
    prot.seq = 0;
    _ = try record.Protection.seal(&prot, &buf, 32, .application_data, 0);
    prot.burn_records = false;
    prot.seq = 0;
    try std.testing.expectError(error.DeadStackResidue, P.run("open, burn off (expected to fail)", record.Protection.open, .{ &prot, buf[0..open_len] }, &[_][]const u8{keyState()}, .{ .quiet = true }));
    prot.burn_records = true;
    prot.seq = 0;
    _ = try record.Protection.seal(&prot, &buf, 32, .application_data, 0);
    prot.seq = 0;
    _ = try P.run("open, burn on", record.Protection.open, .{ &prot, buf[0..open_len] }, &[_][]const u8{keyState()}, .{});
}

// ── the key and IV derived from a traffic secret (wave 2 of the 2026-11-06 mutation run) ──

var derived_key: [32]u8 = undefined;
var derived_iv: [12]u8 = undefined;
var out_key: [32]u8 = undefined;
var out_iv: [12]u8 = undefined;

test "STACKPROBE: no derived AEAD key residue after init, trafficKeyIv and initKeyIv" {
    try sp.skipUnlessOptimized();
    fill(&secret32, "record probe secret 32");
    fill(&secret48, "record probe secret 48");
    inline for (.{ record.CipherSuite.aes_128_gcm_sha256, record.CipherSuite.aes_256_gcm_sha384, record.CipherSuite.chacha20_poly1305_sha256 }) |suite| {
        const secret: []const u8 = if (suite == .aes_256_gcm_sha384) &secret48 else &secret32;
        const klen = try record.Protection.trafficKeyIv(suite, secret, &derived_key, &derived_iv);
        const key = derived_key[0..klen];
        prot.wipe();
        _ = try P.run(@tagName(suite) ++ " init", record.Protection.init, .{ &prot, suite, secret }, &[_][]const u8{ secret, key }, .{});
        _ = try P.run(@tagName(suite) ++ " trafficKeyIv", record.Protection.trafficKeyIv, .{ suite, secret, &out_key, &out_iv }, &[_][]const u8{ secret, key }, .{});
        prot.wipe();
        _ = try P.run(@tagName(suite) ++ " initKeyIv", record.Protection.initKeyIv, .{ &prot, suite, key, &derived_iv }, &[_][]const u8{key}, .{});
    }
}

// ── keys.CertKeyPair.fromPem ────────────────────────────────────────────

const keys = @import("keys.zig");
const key_vectors = @import("key_vectors.zig");

var heap_buf: [256 * 1024]u8 = undefined; // an expanded ML-DSA-87 key is ~110 KiB
/// Past the deepest `burn.mldsa_key_burn` (0.77 MiB) and the burn's own frame.
const PKey = sp.Probe(.{ .window = 1536 * 1024 });
var pair: keys.CertKeyPair = undefined;
var nd_s1: [8192]u8 = undefined;
var nd_s2: [8192]u8 = undefined;
var nd_len: [2]usize = .{ 0, 0 };

test "STACKPROBE: no private-key residue after CertKeyPair.fromPem" {
    try sp.skipUnlessOptimized();
    inline for (key_vectors.cases) |c| {
        nd_len = .{ 0, 0 };
        var fba: std.heap.FixedBufferAllocator = .init(&heap_buf);
        const gpa = fba.allocator();
        // The needles are the loaded secret's bytes, known only afterwards:
        // load once, copy the secret out, wipe, then probe a second load.
        try keys.CertKeyPair.fromPem(&pair, gpa, c.cert_pem, c.key_pem);
        var secret: [66]u8 = undefined;
        const n: usize = switch (pair.key) {
            .ecdsa_p256 => |k| blk: {
                secret[0..32].* = k.toBytes();
                break :blk 32;
            },
            .ecdsa_p384 => |k| blk: {
                secret[0..48].* = k.toBytes();
                break :blk 48;
            },
            .ed25519 => |k| blk: {
                secret[0..32].* = k.seed();
                break :blk 32;
            },
            .ecdsa_p521 => |k| blk: {
                secret[0..66].* = k.toBytes();
                break :blk 66;
            },
            .rsa => 0, // `rsa` burns its own parse; residue is still checked
            // The signing seed `K` of the expanded key.
            inline .mldsa44, .mldsa65, .mldsa87 => |k| blk: {
                secret[0..32].* = k.key;
                // The expanded secret vectors in the NTT domain (uniform mod q: they make needles).
                const a = std.mem.asBytes(&k.s1_hat);
                const b = std.mem.asBytes(&k.s2_hat);
                @memcpy(nd_s1[0..a.len], a);
                @memcpy(nd_s2[0..b.len], b);
                nd_len = .{ a.len, b.len };
                break :blk 32;
            },
        };
        pair.deinit(gpa);
        fba.reset();
        _ = try PKey.run("fromPem " ++ c.name, keys.CertKeyPair.fromPem, .{ &pair, gpa, c.cert_pem, c.key_pem }, &[_][]const u8{ secret[0..n], nd_s1[0..nd_len[0]], nd_s2[0..nd_len[1]] }, .{});
        pair.deinit(gpa);
    }
}

// ── keys.CertKeyPair.fromPemDelegated (wave 2 of the 2026-11-06 mutation run) ──

const x509 = @import("x509");

/// The loaded secret's bytes, for a needle (the scalar, the seed, `K`); 0 for RSA.
fn secretOf(p: *const keys.CertKeyPair, secret: *[66]u8) usize {
    return switch (p.key) {
        .ecdsa_p256 => |k| blk: {
            secret[0..32].* = k.toBytes();
            break :blk 32;
        },
        .ecdsa_p384 => |k| blk: {
            secret[0..48].* = k.toBytes();
            break :blk 48;
        },
        .ed25519 => |k| blk: {
            secret[0..32].* = k.seed();
            break :blk 32;
        },
        .ecdsa_p521 => |k| blk: {
            secret[0..66].* = k.toBytes();
            break :blk 66;
        },
        .rsa => 0,
        inline .mldsa44, .mldsa65, .mldsa87 => |k| blk: {
            secret[0..32].* = k.key;
            break :blk 32;
        },
    };
}

test "STACKPROBE: no private-key residue after CertKeyPair.fromPemDelegated" {
    try sp.skipUnlessOptimized();
    var cred: [4 + 2 + 3 + 4096 + 5]u8 = undefined;
    inline for (key_vectors.cases) |c| {
        var fba: std.heap.FixedBufferAllocator = .init(&heap_buf);
        const gpa = fba.allocator();
        try keys.CertKeyPair.fromPem(&pair, gpa, c.cert_pem, c.key_pem);
        var secret: [66]u8 = undefined;
        const n = secretOf(&pair, &secret);
        // A credential for the very key (parse and SPKI match only).
        const spki = (try x509.spkiOf(pair.chain[0])).der;
        std.mem.writeInt(u32, cred[0..4], 60, .big);
        std.mem.writeInt(u16, cred[4..6], 0x0807, .big);
        std.mem.writeInt(u24, cred[6..9], @intCast(spki.len), .big);
        @memcpy(cred[9..][0..spki.len], spki);
        const at = 9 + spki.len;
        std.mem.writeInt(u16, cred[at..][0..2], 0x0807, .big);
        std.mem.writeInt(u16, cred[at + 2 ..][0..2], 1, .big);
        cred[at + 4] = 0;
        pair.deinit(gpa);
        fba.reset();
        _ = try PKey.run("fromPemDelegated " ++ c.name, keys.CertKeyPair.fromPemDelegated, .{ &pair, gpa, c.cert_pem, c.key_pem, cred[0 .. at + 5] }, &[_][]const u8{secret[0..n]}, .{});
        pair.deinit(gpa);
    }
}

// ── the size of the record burns ────────────────────────────────────────

const aesgcm = @import("aesgcm");
const burn = @import("burn.zig");
const builtin = @import("builtin");

/// One call per measurement: a second `open` of the same buffer fails.
const PReach = sp.Probe(.{ .window = 32 * 1024, .repeats = 1 });

const RecordOp = enum { seal, open, open_bad_tag };

/// The stack picture of one record call, with the burn on or off.
fn recordReport(op: RecordOp, len: usize, burn_on: bool) !sp.Report {
    const quiet: sp.Expect = .{ .burn = false, .residue = false, .quiet = true };
    prot.burn_records = burn_on;
    fill(buf[record.header_len..][0..len], "record probe content");
    prot.seq = 0;
    if (op == .seal)
        return PReach.run("reach seal", record.Protection.seal, .{ &prot, &buf, len, .application_data, 0 }, &.{}, quiet);
    const rec = try record.Protection.seal(&prot, &buf, len, .application_data, 0);
    if (op == .open_bad_tag) rec[rec.len - 1] ^= 1;
    prot.seq = 0;
    const r = try PReach.run("reach open", record.Protection.open, .{ &prot, rec }, &.{}, quiet);
    try std.testing.expectEqual(@as(u64, @intFromBool(op == .open)), prot.seq); // the branch we meant
    return r;
}

// The probes above cannot see a record burn that is too short for
// ChaCha20-Poly1305: the AEAD's own burn is then the longest zero run, and the
// residue between the two lies above it. This measures the reach itself: what
// the burn must cover, per suite, operation and length, against its size.
// ReleaseSafe too (its frames are deeper); Debug's are not the shipped ones.
test "STACKPROBE: the record burns cover the reach of every seal and open with a quarter to spare" {
    if (builtin.mode == .debug) return error.SkipZigTest;
    // Software AES is out of scope (CONVENTIONS §2.1.1).
    const hw_aes = if (builtin.cpu.arch == .x86_64) aesgcm.available(.aesni) else std.crypto.core.aes.has_hardware_support;
    fill(&secret32, "record probe secret 32");
    fill(&secret48, "record probe secret 48");
    for ([_]record.CipherSuite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }) |suite| {
        const aes = suite != .chacha20_poly1305_sha256;
        if (aes and !hw_aes) continue;
        const size: usize = if (aes) burn.record_aes_burn else burn.record_chacha_burn;
        try record.Protection.init(&prot, suite, if (suite == .aes_256_gcm_sha384) &secret48 else &secret32);
        for (std.enums.values(RecordOp)) |op| {
            for ([_]usize{ 0, 1, 15, 16, 33, 64, 100, 128, 200, 256, 480, 1024, 4096, record.max_plaintext_len }) |len| {
                const on = try recordReport(op, len, true);
                const off = try recordReport(op, len, false);
                // AES-GCM: everything below the burn's top. ChaCha20-Poly1305:
                // down to the top of its own burn, which takes over there.
                const end = if (aes) off.dirty_depth else off.burn_top;
                errdefer std.debug.print("{t} {t}, {d} bytes: burn {d}, {d} of zeros from {d}; the body needs it to {d}\n", .{ suite, op, len, size, on.burn_len, on.burn_top, end });
                try std.testing.expect(end > on.burn_top); // else: nothing was measured
                try std.testing.expect((end - on.burn_top) * 5 <= size * 4);
                try std.testing.expect(on.burn_len >= size);
                // A gap above the AEAD's own burn would move the top down to it.
                if (!aes) try std.testing.expect(on.burn_top + size > off.burn_top);
            }
        }
    }
    prot.wipe();
}
