// SPDX-License-Identifier: MIT

//! Presignature persistence (`presig_store.zig`): a 2-of-3 presigning under a derivation
//! path (trusted-dealer keys with a chain code, the committed primes), then the record
//! round trip (consumes the in-memory presignature; restored presignatures sign once),
//! every binding field and every tampered part refused, and the pool's take-once.

const std = @import("std");
const protocol = @import("protocol.zig");
const aux_info = @import("aux_info.zig");
const signing = @import("signing.zig");
const sim = @import("sim.zig");
const spof = @import("spof.zig");
const spof_test = @import("spof_test.zig");
const ps = @import("presig_store.zig");
const testing = std.testing;
const Value = std.json.Value;

const spof_json = @embedFile("testdata/spof.json");
const presigners = [_]u16{ 2, 0 };
const path = [_]u32{ 3, 0x7fff_fffe };

const Fixture = struct {
    shares: [3]protocol.CoreKeyShare,
    aux: [3]protocol.AuxInfo,
    presigs: [2]signing.Presignature,
    public: signing.PresignaturePublicData,
    /// A second, independent session (for "another session's public data").
    other_presigs: [2]signing.Presignature,
    other_public: signing.PresignaturePublicData,

    fn init(f: *Fixture) !void {
        const alloc = testing.allocator;
        const parsed = try std.json.parseFromSlice(Value, alloc, spof_json, .{});
        defer parsed.deinit();
        var primes: [3]aux_info.Primes = undefined;
        for (&primes, 0..) |*p, j| p.* = spof_test.primes(parsed.value, j);
        defer for (&primes) |*p| p.wipe();
        var prng = std.Random.DefaultPrng.init(0x5053_544f_5245);
        var s: sim.Sim = .{ .allocator = alloc, .random = prng.random() };
        try (spof.TrustedDealer{ .n = 3, .t = 2, .hd_wallet = true }).generateKeyShares(alloc, &primes, s.random, &f.shares, &f.aux);
        errdefer for (&f.shares, &f.aux) |*k, *a| {
            k.deinit();
            a.deinit();
        };
        try s.presign("zig-libs cggmp24 presig store", &presigners, &f.shares, &f.aux, .{ .derivation_path = &path }, &f.presigs, &f.public);
        errdefer f.public.deinit();
        try s.presign("zig-libs cggmp24 presig store: other", &presigners, &f.shares, &f.aux, .{ .derivation_path = &path }, &f.other_presigs, &f.other_public);
    }

    fn deinit(f: *Fixture) void {
        for (&f.presigs) |*p| p.wipe();
        for (&f.other_presigs) |*p| p.wipe();
        f.public.deinit();
        f.other_public.deinit();
        for (&f.shares, &f.aux) |*k, *a| {
            k.deinit();
            a.deinit();
        }
    }

    fn binding(f: *const Fixture, k: u16) ps.Binding {
        return .{
            .shared_public_key = f.shares[0].shared_public_key,
            .i = k,
            .signers = &presigners,
            .derivation_path = &path,
            .key_epoch = ps.keyEpoch(&f.shares[0]),
        };
    }
};

fn expectWiped(p: *const signing.Presignature) !void {
    try testing.expect(p.used);
    try testing.expect(std.mem.allEqual(u8, &p.tilde_k, 0));
    try testing.expect(std.mem.allEqual(u8, &p.tilde_chi, 0));
}

test "cggmp24 presig store: record round trip consumes the presignature; restored presignatures sign once; every binding field, tampered part and foreign session refused" {
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    const data = signing.DataToSign.digest("zig-libs cggmp24 presig store: message");
    const child = try f.shares[0].deriveChildPublicKey(&path);
    // every signer computes the same epoch
    for (&f.shares) |*k| try testing.expectEqualSlices(u8, &ps.keyEpoch(&f.shares[0]), &ps.keyEpoch(k));

    var rec: [2][ps.max_record_len]u8 = undefined;
    defer for (&rec) |*r| std.crypto.secureZero(u8, r);
    var recs: [2][]u8 = undefined;
    for (&f.presigs, 0..) |*p, k| {
        const b = f.binding(@intCast(k));
        try testing.expectError(error.BufferTooSmall, ps.dangerousToBytes(p, &b, rec[k][0 .. ps.recordLen(&b) - 1]));
        try testing.expect(!p.used); // an error leaves the presignature as it was
        recs[k] = try ps.dangerousToBytes(p, &b, &rec[k]);
        try testing.expectEqual(ps.recordLen(&b), recs[k].len);
        try expectWiped(p);
        // consumed: a second encoding is refused
        try testing.expectError(error.PresignatureUsed, ps.dangerousToBytes(p, &b, &rec[k]));
    }
    // a binding that is not well formed is refused before anything is written
    {
        var bad = f.binding(0);
        bad.i = 2;
        var dummy = f.other_presigs[0];
        defer dummy.wipe();
        try testing.expectError(error.InvalidBinding, ps.dangerousToBytes(&dummy, &bad, &rec[0]));
        bad = f.binding(0);
        bad.derivation_path = &.{0x8000_0000};
        try testing.expectError(error.InvalidBinding, ps.dangerousToBytes(&dummy, &bad, &rec[0]));
        bad = f.binding(0);
        bad.signers = &.{ 1, 1 };
        try testing.expectError(error.InvalidBinding, ps.dangerousToBytes(&dummy, &bad, &rec[0]));
        bad = f.binding(0);
        bad.shared_public_key = @splat(0); // the identity: not a key
        try testing.expectError(error.InvalidBinding, ps.dangerousToBytes(&dummy, &bad, &rec[0]));
        bad.shared_public_key[0] = 0x05; // not SEC1
        try testing.expectError(error.InvalidBinding, ps.dangerousToBytes(&dummy, &bad, &rec[0]));
        try testing.expect(!dummy.used);
        // a presignature restore would refuse: Γ invalid or the identity, a non-canonical scalar
        const b0 = f.binding(0);
        var p = dummy;
        p.gamma = @splat(0);
        try testing.expectError(error.InvalidPresignature, ps.dangerousToBytes(&p, &b0, &rec[0]));
        p = dummy;
        p.gamma[0] = 0x07;
        try testing.expectError(error.InvalidPresignature, ps.dangerousToBytes(&p, &b0, &rec[0]));
        p = dummy;
        @memset(&p.tilde_k, 0xff);
        try testing.expectError(error.InvalidPresignature, ps.dangerousToBytes(&p, &b0, &rec[0]));
        p = dummy;
        @memset(&p.tilde_chi, 0xff);
        try testing.expectError(error.InvalidPresignature, ps.dangerousToBytes(&p, &b0, &rec[0]));
        try testing.expect(!p.used);
        p.wipe();
    }

    // wrong binding: each field
    {
        const b0 = f.binding(0);
        var out: signing.Presignature = undefined;
        var b = b0;
        b.shared_public_key = f.shares[0].public_shares[1];
        try testing.expectError(error.BindingMismatch, ps.dangerousFromBytes(recs[0], &f.public, &b, &out));
        b = b0;
        b.key_epoch[5] ^= 1;
        try testing.expectError(error.BindingMismatch, ps.dangerousFromBytes(recs[0], &f.public, &b, &out));
        b = b0;
        b.i = 1;
        try testing.expectError(error.BindingMismatch, ps.dangerousFromBytes(recs[0], &f.public, &b, &out));
        b = b0;
        b.signers = &.{ 0, 2 };
        try testing.expectError(error.BindingMismatch, ps.dangerousFromBytes(recs[0], &f.public, &b, &out));
        b = b0;
        b.derivation_path = &.{3};
        try testing.expectError(error.BindingMismatch, ps.dangerousFromBytes(recs[0], &f.public, &b, &out));
        b = b0;
        b.derivation_path = &.{};
        try testing.expectError(error.BindingMismatch, ps.dangerousFromBytes(recs[0], &f.public, &b, &out));
        // signer 1's record under signer 0's binding
        try testing.expectError(error.BindingMismatch, ps.dangerousFromBytes(recs[1], &f.public, &b0, &out));
        // another session's public data
        try testing.expectError(error.PublicDataMismatch, ps.dangerousFromBytes(recs[0], &f.other_public, &b0, &out));
    }

    // tampered record: every byte of the secret part, Γ, the header, the length
    {
        const b0 = f.binding(0);
        var out: signing.Presignature = undefined;
        var bad: [ps.max_record_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &bad);
        const n = recs[0].len;
        var k: usize = n - 64;
        while (k < n) : (k += 7) {
            @memcpy(bad[0..n], recs[0]);
            bad[k] ^= 0x01;
            if (ps.dangerousFromBytes(bad[0..n], &f.public, &b0, &out)) |_| {
                return error.TestUnexpectedResult;
            } else |e| try testing.expect(e == error.PublicDataMismatch or e == error.InvalidEncoding);
        }
        // Γ (n − 97 .. n − 64): an off-curve or another point
        @memcpy(bad[0..n], recs[0]);
        bad[n - 97 + 20] ^= 0x40;
        if (ps.dangerousFromBytes(bad[0..n], &f.public, &b0, &out)) |_| return error.TestUnexpectedResult else |_| {}
        // header
        for ([_]usize{ 0, 1 }) |h| {
            @memcpy(bad[0..n], recs[0]);
            bad[h] ^= 0xff;
            try testing.expectError(error.InvalidEncoding, ps.dangerousFromBytes(bad[0..n], &f.public, &b0, &out));
        }
        // truncated, trailing byte, empty
        try testing.expectError(error.InvalidEncoding, ps.dangerousFromBytes(recs[0][0 .. n - 1], &f.public, &b0, &out));
        @memcpy(bad[0..n], recs[0]);
        bad[n] = 0;
        try testing.expectError(error.InvalidEncoding, ps.dangerousFromBytes(bad[0 .. n + 1], &f.public, &b0, &out));
        try testing.expectError(error.InvalidEncoding, ps.dangerousFromBytes("", &f.public, &b0, &out));
        // t out of range (offset 2 + 33 + 32 + 2 = 69), a repeated signer (offset 71)
        @memcpy(bad[0..n], recs[0]);
        bad[70] = 1;
        try testing.expectError(error.InvalidEncoding, ps.dangerousFromBytes(bad[0..n], &f.public, &b0, &out));
        @memcpy(bad[0..n], recs[0]);
        bad[71..73].* = bad[73..75].*;
        try testing.expectError(error.InvalidEncoding, ps.dangerousFromBytes(bad[0..n], &f.public, &b0, &out));
    }

    // honest restore, then sign once
    var restored: [2]signing.Presignature = undefined;
    for (&restored, 0..) |*r, k| {
        const b = f.binding(@intCast(k));
        try ps.dangerousFromBytes(recs[k], &f.public, &b, r);
        try testing.expect(!r.used);
    }
    const sig = try sim.signWithPresignatures(&restored, &f.public, data, null);
    try testing.expect(signing.verify(&child.public_key, .{ .data = data }, &sig));
    for (&restored) |*r| try expectWiped(r);
    // reuse refused across the round trip: neither signed again nor written out again
    try testing.expectError(error.PresignatureUsed, sim.signWithPresignatures(&restored, &f.public, data, null));
    const b0 = f.binding(0);
    try testing.expectError(error.PresignatureUsed, ps.dangerousToBytes(&restored[0], &b0, &rec[0]));
}

test "cggmp24 presig store: the pool takes a presignature once; put wipes it; a wrong binding burns the record" {
    const alloc = testing.allocator;
    var f: Fixture = undefined;
    try f.init();
    defer f.deinit();
    var mem = ps.MemoryPresignatureStore.init(alloc);
    defer mem.deinit();
    const pool: ps.PresignaturePool = .{ .store = mem.store() };

    const b0 = f.binding(0);
    const b1 = f.binding(1);
    // a presignature of another session is refused before it reaches the store, and wiped
    var foreign = f.other_presigs[0];
    try testing.expectError(error.PublicDataMismatch, pool.put(&foreign, &f.public, &b0));
    try expectWiped(&foreign);
    // signer 1's presignature under signer 0's position: refused the same way
    var swapped = f.other_presigs[1];
    try testing.expectError(error.PublicDataMismatch, pool.put(&swapped, &f.other_public, &b0));
    try testing.expectEqual(@as(usize, 0), mem.count());

    const id = try pool.put(&f.presigs[0], &f.public, &b0);
    try testing.expectEqualSlices(u8, &ps.presignatureId(&f.public, &b0), &id);
    try expectWiped(&f.presigs[0]);
    try testing.expectEqual(@as(usize, 1), mem.count());
    // put of a used presignature fails and stores nothing
    try testing.expectError(error.PresignatureUsed, pool.put(&f.presigs[0], &f.public, &b0));
    // both signers of one session share the store: signer 1 has an id of its own
    const id1 = try pool.put(&f.presigs[1], &f.public, &b1);
    try testing.expect(!std.mem.eql(u8, &id, &id1));
    try testing.expectEqual(@as(usize, 2), mem.count());
    // the same id twice is the store's refusal
    const st = mem.store();
    try testing.expectError(error.DuplicateId, st.vtable.put(st.ptr, id, "x"));

    // nothing under another session's id
    var out: [2]signing.Presignature = undefined;
    try testing.expect(!try pool.take(alloc, &f.other_public, &b0, &out[0]));
    try testing.expectEqual(@as(usize, 2), mem.count());
    // taken once each; the restored pair signs
    try testing.expect(try pool.take(alloc, &f.public, &b0, &out[0]));
    try testing.expect(try pool.take(alloc, &f.public, &b1, &out[1]));
    try testing.expect(!out[0].used and !out[1].used);
    try testing.expectEqual(@as(usize, 0), mem.count());
    var again: signing.Presignature = undefined;
    try testing.expect(!try pool.take(alloc, &f.public, &b0, &again));
    const data = signing.DataToSign.digest("zig-libs cggmp24 presig store: pool");
    const child = try f.shares[0].deriveChildPublicKey(&path);
    const sig = try sim.signWithPresignatures(&out, &f.public, data, null);
    try testing.expect(signing.verify(&child.public_key, .{ .data = data }, &sig));

    // a record taken under a wrong binding (same position and epoch, another path) is
    // refused and gone
    var other0 = f.other_presigs[0];
    _ = try pool.put(&other0, &f.other_public, &b0);
    var wrong = b0;
    wrong.derivation_path = &.{3};
    try testing.expectError(error.BindingMismatch, pool.take(alloc, &f.other_public, &wrong, &again));
    try testing.expect(!try pool.take(alloc, &f.other_public, &b0, &again));
    try testing.expectEqual(@as(usize, 0), mem.count());
}

fn taker(st: ps.PresignatureStore, id: ps.PresignatureId, wins: *std.atomic.Value(usize), go: *std.atomic.Value(bool)) void {
    while (!go.load(.acquire)) std.atomic.spinLoopHint();
    const got = st.vtable.take(st.ptr, id, std.heap.page_allocator) catch return; // global-alloc-ok: a thread entry point; testing.allocator is not thread-safe
    if (got) |b| {
        std.heap.page_allocator.free(b); // global-alloc-ok: frees the record taken above with the same allocator
        _ = wins.fetchAdd(1, .acq_rel);
    }
}

test "cggmp24 presig store: concurrent takes of one id hand the record out exactly once" {
    // page_allocator: the store's allocator must be thread-safe
    var mem = ps.MemoryPresignatureStore.init(std.heap.page_allocator);
    defer mem.deinit();
    const st = mem.store();
    const n_threads = 8;
    for (0..64) |round| {
        const id: ps.PresignatureId = @splat(@intCast(round));
        try st.vtable.put(st.ptr, id, "record");
        var wins: std.atomic.Value(usize) = .init(0);
        var go: std.atomic.Value(bool) = .init(false);
        var threads: [n_threads]std.Thread = undefined;
        var spawned: usize = 0;
        // a failed spawn must not leave the spawned ones spinning
        defer {
            go.store(true, .release);
            for (threads[0..spawned]) |t| t.join();
        }
        for (&threads) |*t| {
            t.* = try std.Thread.spawn(.{}, taker, .{ st, id, &wins, &go });
            spawned += 1;
        }
        go.store(true, .release);
        for (threads[0..spawned]) |t| t.join();
        spawned = 0;
        try testing.expectEqual(@as(usize, 1), wins.load(.acquire));
        try testing.expectEqual(@as(usize, 0), mem.count());
    }
}

test "cggmp24 presig store: record sizes" {
    try testing.expectEqual(@as(usize, 1317), ps.max_record_len);
    const b: ps.Binding = .{ .shared_public_key = @splat(0), .i = 0, .signers = &.{ 0, 1 }, .key_epoch = @splat(0) };
    try testing.expectEqual(@as(usize, 173), ps.recordLen(&b));
}
