// SPDX-License-Identifier: MIT

//! Comparative benchmark: `k256` against libsecp256k1 v0.8.0 (the reference),
//! the program behind the `**Performance:**` line of the maturity card
//! (CONVENTIONS.md §9, kept instrument kind 3). BIP340 keypair/sign/verify
//! are `bip340`'s `bench-bip340`; this one times the module's own API.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-k256` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs `zig` on PATH and
//! the libsecp256k1 v0.8.0 SOURCE TREE (path below or `SECP256K1_SRC`): the C
//! side, `tools/c_bench/secp_bench.c`, is compiled by `zig cc -O3
//! -march=native` together with the library's `secp256k1.c`,
//! `precomputed_ecmult.c` and `precomputed_ecmult_gen.c` (upstream default
//! window and comb parameters, x86-64 field assembly, the `ecdh` and
//! `recovery` modules). The library's own build system is never run. If the
//! source tree is missing the program prints the fetch recipe and exits 2.
//! Run from the repository root.
//!
//! Workloads, one operation each, over a 32-byte message hash:
//!   pubkey    `combMulBase(sk)` + `toCompressedSec1` vs `ec_pubkey_create` +
//!             serialize (compressed)
//!   sign      `ecdsa_recover.sign` (RFC 6979, r || s || recid) vs
//!             `ecdsa_sign_recoverable` + serialize_compact
//!   verify    `sign.ecdsaVerifyPrehashed` with the 65-byte SEC1 key (ours
//!             parses it on every call; there is no parsed-key form) vs
//!             `ecdsa_verify` with key and signature parsed once
//!   verify33  the same with the 33-byte compressed key, parsed inside the
//!             operation on BOTH sides (`ec_pubkey_parse` + `ecdsa_verify`)
//!   recover   `ecdsa_recover.recoverPubkey` + compressed vs `ecdsa_recover`
//!             + serialize
//!   ecdh      `peer.mul(sk)` (the SECRET variable-base multiply) + affine x
//!             vs `secp256k1_ecdh` with a hash function that copies x
//! Inputs are written into `.zig-cache/bench-k256/` from fixed seeds.
//!
//! Method (`benchkit`): each side doubles its batch until it takes over
//! 100 ms and keeps the best of five; per workload the sides alternate for
//! `BENCH_ROUNDS` (default 3) rounds, each keeping its best; ratios are
//! ours/theirs by user-mode cycles when both sides count them, else by wall
//! time. Before timing anything libsecp256k1 must verify and recover our
//! signature, we must verify and recover its signature, the public keys and
//! the ECDH x must be equal, and the RFC 6979 signatures are compared byte
//! for byte. Arguments filter workloads by substring.

const std = @import("std");
const bench = @import("benchkit");
const Work = bench.Work(Op);
const k256 = @import("k256");
const P = k256.Secp256k1;
const rec = k256.ecdsa_recover;

const bench_name = "bench-k256";
const work_dir = ".zig-cache/bench-k256";
const default_src = ".zig-cache/foreign/secp256k1/secp256k1-0.8.0";
const fetch_recipe =
    \\bench-k256: libsecp256k1 v0.8.0 source not found at {s}
    \\  fetch it (and review it before compiling; never run its build system):
    \\    curl -L -o secp256k1-0.8.0.tar.gz https://github.com/bitcoin-core/secp256k1/archive/refs/tags/v0.8.0.tar.gz
    \\    echo "eb52b0e9239dff7dc26be5f9623567141b8720ec47da29eb3c1e0a660d17c8bb  secp256k1-0.8.0.tar.gz" | sha256sum -c
    \\    tar -xzf secp256k1-0.8.0.tar.gz   # then: SECP256K1_SRC=<dir>/secp256k1-0.8.0 zig build bench-k256
    \\
;

const Op = enum { pubkey, sign, verify, verify33, recover, ecdh };

const Ctx = struct {
    sk: [32]u8,
    hash: [32]u8,
    pub65: [65]u8,
    pub33: [33]u8,
    peer: P,
    sig: rec.Signature,
    rs: [64]u8,
    op: Op = undefined,
};

fn once(x: *Ctx) usize {
    switch (x.op) {
        .pubkey => {
            const q = P.combMulBase(x.sk, .big) catch unreachable;
            const out = q.toCompressedSec1();
            std.mem.doNotOptimizeAway(&out);
            return out.len;
        },
        .sign => {
            const s = rec.sign(&x.sk, x.hash) catch unreachable;
            std.mem.doNotOptimizeAway(&s);
            return 64;
        },
        .verify => {
            if (!k256.sign.ecdsaVerifyPrehashed(&x.pub65, x.hash, x.rs)) unreachable;
            return 1;
        },
        .verify33 => {
            if (!k256.sign.ecdsaVerifyPrehashed(&x.pub33, x.hash, x.rs)) unreachable;
            return 1;
        },
        .recover => {
            const q = rec.recoverPubkey(x.hash, x.sig.r, x.sig.s, x.sig.recid) catch unreachable;
            const out = q.toCompressedSec1();
            std.mem.doNotOptimizeAway(&out);
            return out.len;
        },
        .ecdh => {
            const q = x.peer.mul(x.sk, .big) catch unreachable;
            const shared = q.affineCoordinates().x.toBytes(.big);
            std.mem.doNotOptimizeAway(&shared);
            return 32;
        },
    }
}

fn randomKey(r: std.Random) [32]u8 {
    while (true) {
        var b: [32]u8 = undefined;
        r.bytes(&b);
        _ = P.combMulBase(b, .big) catch continue;
        // Below the group order with overwhelming probability; combMulBase
        // reduces, so check canonicity explicitly.
        _ = k256.Scalar.fromBytes(b, .big) catch continue;
        return b;
    }
}

fn fail(comptime what: []const u8) u8 {
    std.debug.print("bench-k256: FAILED -- " ++ what ++ "\n", .{});
    return 1;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    const src = init.environ_map.get("SECP256K1_SRC") orelse default_src;
    cwd.access(io, src, .{}) catch {
        std.debug.print(fetch_recipe, .{src});
        return 2;
    };
    const src_abs = try cwd.realPathFileAlloc(io, src, arena);
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var prng = std.Random.DefaultPrng.init(0x256c_be7c);
    const r = prng.random();
    var ctx: Ctx = undefined;
    ctx.sk = randomKey(r);
    const peer_sk = randomKey(r);
    r.bytes(&ctx.hash);
    const q = try P.combMulBase(ctx.sk, .big);
    ctx.pub65 = q.toUncompressedSec1();
    ctx.pub33 = q.toCompressedSec1();
    ctx.peer = try P.combMulBase(peer_sk, .big);
    ctx.sig = try rec.sign(&ctx.sk, ctx.hash);
    ctx.rs = ctx.sig.r ++ ctx.sig.s;
    try dir.writeFile(io, .{ .sub_path = "sk.bin", .data = &ctx.sk });
    try dir.writeFile(io, .{ .sub_path = "peer_sk.bin", .data = &peer_sk });
    try dir.writeFile(io, .{ .sub_path = "hash.bin", .data = &ctx.hash });
    try dir.writeFile(io, .{ .sub_path = "sig.zig.bin", .data = &(ctx.rs ++ [1]u8{ctx.sig.recid}) });

    const inc_api = try arena.print("-I{s}/include", .{src_abs});
    const inc_src = try arena.print("-I{s}/src", .{src_abs});
    const exe = try bench.buildForeign(arena, io, bench_name, &.{ "zig", "cc" }, abs, "modules/k256/tools/c_bench/secp_bench.c", &.{
        "-DENABLE_MODULE_ECDH=1",                                    "-DENABLE_MODULE_RECOVERY=1",
        "-DUSE_ASM_X86_64=1",                                        inc_api,
        inc_src,                                                     try arena.print("{s}/src/secp256k1.c", .{src_abs}),
        try arena.print("{s}/src/precomputed_ecmult.c", .{src_abs}), try arena.print("{s}/src/precomputed_ecmult_gen.c", .{src_abs}),
    });

    // Interop before timing: libsecp256k1 verified and recovered ours inside
    // `interop`; now ours checks its key, signature and ECDH secret.
    try bench.foreignOnce(arena, io, bench_name, exe, abs, "interop");
    const their_pk = try dir.readFileAlloc(io, "pk.c.bin", arena, .limited(4096));
    if (!std.mem.eql(u8, their_pk, &ctx.pub33)) return fail("the public keys differ");
    const their_sig = try dir.readFileAlloc(io, "sig.c.bin", arena, .limited(4096));
    if (their_sig.len != 65 or their_sig[64] > 3) return fail("libsecp256k1's signature has the wrong shape");
    if (!k256.sign.ecdsaVerifyPrehashed(&ctx.pub33, ctx.hash, their_sig[0..64].*))
        return fail("libsecp256k1's signature does not verify here");
    const back = try rec.recoverPubkey(ctx.hash, their_sig[0..32].*, their_sig[32..64].*, @intCast(their_sig[64]));
    if (!std.mem.eql(u8, &back.toCompressedSec1(), &ctx.pub33)) return fail("libsecp256k1's signature recovers another key");
    const their_x = try dir.readFileAlloc(io, "ecdh.c.bin", arena, .limited(4096));
    const our_x = (try ctx.peer.mul(ctx.sk, .big)).affineCoordinates().x.toBytes(.big);
    if (!std.mem.eql(u8, their_x, &our_x)) return fail("the ECDH x differs from libsecp256k1's");
    const identical = std.mem.eql(u8, their_sig, &(ctx.rs ++ [1]u8{ctx.sig.recid}));
    std.debug.print("bench-k256: interop OK (signatures verify and recover both ways, keys and ECDH x equal; RFC 6979 signatures byte-identical: {})\n", .{identical});
    if (!identical) return fail("the RFC 6979 signatures differ");

    const ws = [_]Work{
        .{ .name = "pubkey", .op = .pubkey, .ref = "secp.pubkey" },
        .{ .name = "sign", .op = .sign, .ref = "secp.sign" },
        .{ .name = "verify", .op = .verify, .ref = "secp.verify" },
        .{ .name = "verify33", .op = .verify33, .ref = "secp.verify33" },
        .{ .name = "recover", .op = .recover, .ref = "secp.recover" },
        .{ .name = "ecdh", .op = .ecdh, .ref = "secp.ecdh" },
    };

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{exe}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, &ws, w);
    try w.print("reference: {s}\nworst ours/libsecp256k1 = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (filters.len == 0)
        try w.print("card: **Performance:** ref {d:.2}–{d:.2}× libsecp256k1 v0.8.0 · fastest = ref (measured <today>)\n", .{ s.best_ref, s.worst_ref });
    try w.flush();
    return 0;
}
