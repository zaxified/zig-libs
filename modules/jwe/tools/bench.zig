// SPDX-License-Identifier: MIT

//! Benchmark of `jwe`'s compact path (backlog item closed 2026-12-05): ours
//! only, no foreign side (go-jose is the interop oracle in `tools/interop.zig`,
//! not timed here), so SPEC.md § Performance carries the figures and the card
//! stays without a ratio.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-jwe` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Run from the repository
//! root. The module has no default algorithm pair; the rows are the direct key
//! (`dir`) with `A256GCM` (the common token shape) and `A256CBC-HS512`, and
//! `A256KW` + `A256GCM` (the wrapped-key shape), at 64 B, 4 KiB and 1 MiB of
//! plaintext. Each op is `encryptCompact` or `decryptCompact` (base64url and
//! header JSON included); the decrypted bytes must equal the plaintext.

const std = @import("std");
const bench = @import("benchkit");
const jwe = @import("jwe");

const Case = struct { alg: jwe.Alg, enc: jwe.Enc, klen: usize, name: []const u8 };
const cases = [_]Case{
    .{ .alg = .dir, .enc = .A256GCM, .klen = 32, .name = "dir+A256GCM" },
    .{ .alg = .dir, .enc = .@"A256CBC-HS512", .klen = 64, .name = "dir+A256CBC-HS512" },
    .{ .alg = .A256KW, .enc = .A256GCM, .klen = 32, .name = "A256KW+A256GCM" },
};
const sizes = [_]usize{ 64, 4 << 10, 1 << 20 };

const Ctx = struct {
    c: Case,
    key: []const u8,
    plain: []const u8,
    token: []const u8,
    prng: std.Random.DefaultCsprng,
};

fn encOnce(x: *Ctx) u64 {
    const a = std.heap.smp_allocator;
    const t = jwe.encryptCompact(a, x.c.alg, x.c.enc, .{ .symmetric = x.key }, x.plain, "", .{ .csprng = x.prng.random() }, .{}) catch @panic("bench-jwe: encrypt");
    defer a.free(t);
    return t.len;
}

fn decOnce(x: *Ctx) u64 {
    const a = std.heap.smp_allocator;
    const p = jwe.decryptCompact(a, .{ .symmetric = x.key }, x.token, .{}) catch @panic("bench-jwe: decrypt");
    defer a.free(p);
    return p.len;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const cyc: bench.Cycles = .open();
    defer cyc.close();
    var prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x4a)));

    try w.print("{s: <28} {s: >12} {s: >10}\n", .{ "row", "us/op", "MB/s" });
    for (cases) |cs| {
        const key = try arena.alloc(u8, cs.klen);
        prng.random().bytes(key);
        for (sizes) |size| {
            const plain = try arena.alloc(u8, size);
            prng.random().bytes(plain);
            var x: Ctx = .{ .c = cs, .key = key, .plain = plain, .token = undefined, .prng = prng };
            x.token = try jwe.encryptCompact(arena, cs.alg, cs.enc, .{ .symmetric = key }, plain, "", .{ .csprng = x.prng.random() }, .{});
            const back = try jwe.decryptCompact(arena, .{ .symmetric = key }, x.token, .{});
            if (!std.mem.eql(u8, back, plain)) return error.RoundTripMismatch;
            const rows = [_]struct { tag: []const u8, f: *const fn (*Ctx) u64 }{
                .{ .tag = "enc", .f = encOnce },
                .{ .tag = "dec", .f = decOnce },
            };
            inline for (rows) |r| {
                const row = bench.timeIt(io, cyc, r.f, .{&x}, true);
                var name_buf: [64]u8 = undefined;
                const name = try std.fmt.bufPrint(&name_buf, "{s}_{s}_{d}B", .{ r.tag, cs.name, size });
                try w.print("{s: <28} {d: >12.2} {d: >10.1}\n", .{ name, row.ns / 1000.0, @as(f64, @floatFromInt(size)) / row.ns * 1000.0 });
                try w.flush();
            }
        }
    }
    return 0;
}
