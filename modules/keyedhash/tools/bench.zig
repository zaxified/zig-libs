// SPDX-License-Identifier: MIT

//! `keyedhash`'s two hashes against `std.hash.Wyhash` on short keys, and a
//! table lookup under each. `zig build bench-keyedhash` (ReleaseFast). A
//! program, not a test. On a target without AES instructions the AES column
//! repeats SipHash.

const std = @import("std");
const keyedhash = @import("keyedhash");

const n_keys = 4096;
const rounds = 7;

fn best(io: std.Io, comptime len: usize, keys: *const [n_keys][len]u8, comptime f: anytype, arg: anytype) f64 {
    var min: i96 = std.math.maxInt(i96);
    for (0..rounds) |_| {
        const t = std.Io.Clock.Timestamp.now(io, .awake);
        for (0..256) |_| {
            var acc: u64 = 0;
            for (keys) |*k| acc +%= f(arg, k);
            std.mem.doNotOptimizeAway(acc);
        }
        min = @min(min, t.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds);
    }
    return @as(f64, @floatFromInt(min)) / (256 * n_keys);
}

fn wy(seed: u64, k: []const u8) u64 {
    return std.hash.Wyhash.hash(seed, k);
}

fn keyed(key: *const keyedhash.Key, k: []const u8) u64 {
    return key.hash(k);
}

fn Lookup(comptime len: usize) type {
    return struct {
        plain: std.StringHashMapUnmanaged(u32) = .empty,
        keyed: keyedhash.StringHashMap(u32) = .empty,
        fast: keyedhash.StringHashMap(u32) = .empty,
        ctx: keyedhash.StringContext,
        ctx_aes: keyedhash.StringContext,

        fn getPlain(t: *const @This(), k: *const [len]u8) u64 {
            return t.plain.get(k).?;
        }
        fn getKeyed(t: *const @This(), k: *const [len]u8) u64 {
            return t.keyed.getContext(k, t.ctx).?;
        }
        fn getFast(t: *const @This(), k: *const [len]u8) u64 {
            return t.fast.getContext(k, t.ctx_aes).?;
        }
    };
}

fn run(comptime len: usize, io: std.Io, gpa: std.mem.Allocator, out: *std.Io.Writer) !void {
    var prng = std.Random.DefaultPrng.init(0x6b65_7965_6468_6173);
    const keys = try gpa.create([n_keys][len]u8);
    defer gpa.destroy(keys);
    for (keys) |*k| prng.random().bytes(k);

    const key: keyedhash.Key = .random(io);
    const key_aes = key.aes();
    var t: Lookup(len) = .{ .ctx = .{ .key = key }, .ctx_aes = .{ .key = key_aes } };
    defer t.plain.deinit(gpa);
    defer t.keyed.deinit(gpa);
    defer t.fast.deinit(gpa);
    for (keys, 0..) |*k, i| {
        try t.plain.put(gpa, k, @intCast(i));
        try t.keyed.putContext(gpa, k, @intCast(i), t.ctx);
        try t.fast.putContext(gpa, k, @intCast(i), t.ctx_aes);
    }

    const h_wy = best(io, len, keys, wy, @as(u64, 0));
    const h_sip = best(io, len, keys, keyed, &key);
    const h_aes = best(io, len, keys, keyed, &key_aes);
    const g_wy = best(io, len, keys, Lookup(len).getPlain, &t);
    const g_sip = best(io, len, keys, Lookup(len).getKeyed, &t);
    const g_aes = best(io, len, keys, Lookup(len).getFast, &t);
    try out.print("{d:>3} octets  hash: Wyhash {d:6.2} ns, SipHash-1-3 {d:6.2} ns, AES {d:6.2} ns   get: Wyhash {d:6.2} ns, SipHash-1-3 {d:6.2} ns, AES {d:6.2} ns\n", .{ len, h_wy, h_sip, h_aes, g_wy, g_sip, g_aes });
}

pub fn main(init: std.process.Init) !void {
    var buf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &buf);
    const out = &stdout.interface;
    try run(8, init.io, init.gpa, out);
    try run(16, init.io, init.gpa, out);
    try run(32, init.io, init.gpa, out);
    try run(48, init.io, init.gpa, out);
    try run(100, init.io, init.gpa, out);
    try out.flush();
}
