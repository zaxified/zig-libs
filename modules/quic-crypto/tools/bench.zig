// SPDX-License-Identifier: MIT

//! Packet-protection benchmark for `quic-crypto`: `Protection(A).seal`/`open`
//! (the stateless call: the AEAD key schedule runs on every packet) against
//! `Protection(A).Keyed` (the key schedule kept per key epoch), then the two
//! run-time layers: `suite.PacketKey` against `Keyed`, and `HeaderKey.mask`
//! against `computeMask*`. It compares the module with itself; the RFC 9001 vectors in `src/` are the correctness
//! check, and the gate below checks the two shapes agree before anything is
//! timed.
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-quic-crypto` runs it
//! (always ReleaseFast); `zig build check-interop` compiles it. It needs
//! nothing outside this repository. Arguments filter workloads by substring.
//!
//! Workloads: seal_<aead>_<n> / open_<aead>_<n> for AES-128-GCM and
//! ChaCha20-Poly1305 (the latter has no per-key state: its ratio is ~1 by
//! construction), n = 64, 1200, 1400 payload bytes. suite_seal_* / suite_open_*:
//! the same packets for all three suites, first column `Keyed`, second
//! `PacketKey` (the suite is read at run time). mask_*: one header-protection
//! mask, first column the one-shot function, second the kept `HeaderKey`; each
//! mask goes into the next sample, so the rows are latencies. Method as `dtls`'s bench:
//! `benchkit.timeIt`, the two sides alternate for `BENCH_ROUNDS` rounds, ratio
//! = second / first by user-mode cycles, spread = (worst - best) / best.

const std = @import("std");
const bench = @import("benchkit");
const qc = @import("quic-crypto");
const aesgcm = @import("aesgcm");
const chachapoly = @import("chachapoly");

const bench_name = "bench-quic-crypto";
const sizes = [_]usize{ 64, 1200, 1400 };

var in_buf: [1500]u8 = undefined;
var out_buf: [1600]u8 = undefined;
var ct_buf: [1600]u8 = undefined;
const hdr = [_]u8{ 0x41, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0x12, 0x34 };
/// Read through a volatile pointer: the compiler must not know the suite.
var run_time_suite: qc.Suite = undefined;
const iv: [12]u8 = .{ 0x5b, 0x6e, 0x11, 0x02, 0x7a, 0x33, 0x9c, 0x40, 0x0d, 0xe1, 0x22, 0x47 };

fn Row(comptime A: type) type {
    return struct {
        const P = qc.Protection(A);
        var key: [A.key_length]u8 = undefined;
        var keyed: P.Keyed = undefined;
        var pn: u64 = 0;
        var len: usize = 0;
        var ct_len: usize = 0;

        fn setup(n: usize) void {
            for (&key, 0..) |*b, i| b.* = @truncate(i * 7 + 3);
            P.Keyed.initInto(&keyed, &key, iv);
            len = n;
            pn = 0;
        }

        fn sealStateless() u64 {
            pn +%= 1;
            return P.seal(&key, iv, pn, &hdr, in_buf[0..len], &out_buf) catch unreachable;
        }

        fn sealKeyed() u64 {
            pn +%= 1;
            return keyed.seal(pn, &hdr, in_buf[0..len], &out_buf) catch unreachable;
        }

        fn prepareOpen() void {
            ct_len = P.seal(&key, iv, 42, &hdr, in_buf[0..len], &ct_buf) catch unreachable;
        }

        fn openStateless() u64 {
            return P.open(&key, iv, 42, &hdr, ct_buf[0..ct_len], &out_buf) catch unreachable;
        }

        fn openKeyed() u64 {
            return keyed.open(42, &hdr, ct_buf[0..ct_len], &out_buf) catch unreachable;
        }

        fn gate() !void {
            pn = 98;
            const a = sealStateless();
            var first: [1600]u8 = undefined;
            @memcpy(first[0..a], out_buf[0..a]);
            pn = 98;
            const b = sealKeyed();
            if (a != b or !std.mem.eql(u8, first[0..a], out_buf[0..b])) return error.KeyedDiffers;
            prepareOpen();
            if (openStateless() != openKeyed()) return error.KeyedDiffers;
        }
    };
}

fn SuiteRow(comptime st: qc.Suite, comptime A: type) type {
    return struct {
        const P = qc.Protection(A);
        var generic: P.Keyed = undefined;
        var packet: qc.PacketKey = undefined;
        var keys: qc.PacketKeys(A.key_length) = undefined;
        var len: usize = 0;
        var ct_len: usize = 0;
        var pn: u64 = 0;

        fn setup(n: usize) !void {
            const hkdf = std.crypto.kdf.hkdf;
            const H = if (st == .aes_256_gcm_sha384) hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384) else hkdf.HkdfSha256;
            var secret: [H.prk_length]u8 = undefined;
            for (&secret, 0..) |*b, i| b.* = @truncate(i * 5 + 1);
            qc.derivePacketKeys(H, A.key_length, &keys, &secret);
            P.Keyed.initInto(&generic, &keys.key, keys.iv);
            @as(*volatile qc.Suite, &run_time_suite).* = st;
            var both: qc.Keys = undefined;
            try both.initInto(@as(*volatile qc.Suite, &run_time_suite).*, .v1, &secret);
            packet = both.packet;
            len = n;
            pn = 0;
            ct_len = try generic.seal(42, &hdr, in_buf[0..len], &ct_buf);
            const n2 = try packet.seal(42, &hdr, in_buf[0..len], &out_buf);
            if (n2 != ct_len or !std.mem.eql(u8, ct_buf[0..ct_len], out_buf[0..n2])) return error.SuiteDiffers;
        }
        fn sealGeneric() u64 {
            pn +%= 1;
            return generic.seal(pn, &hdr, in_buf[0..len], &out_buf) catch unreachable;
        }
        fn sealSuite() u64 {
            pn +%= 1;
            return packet.seal(pn, &hdr, in_buf[0..len], &out_buf) catch unreachable;
        }
        fn openGeneric() u64 {
            return generic.open(42, &hdr, ct_buf[0..ct_len], &out_buf) catch unreachable;
        }
        fn openSuite() u64 {
            return packet.open(42, &hdr, ct_buf[0..ct_len], &out_buf) catch unreachable;
        }
    };
}

fn MaskRow(comptime kind: enum { aes128, aes256, chacha20 }) type {
    return struct {
        const hp_len = if (kind == .aes128) 16 else 32;
        var hp: [hp_len]u8 = undefined;
        var kept: qc.HeaderKey = undefined;
        var sample: [16]u8 = undefined;

        fn oneShotMask() qc.headerprot.Mask {
            return (if (kind == .chacha20) qc.headerprot.computeMaskChaCha20(&hp, sample) else qc.headerprot.computeMaskAes(&hp, sample)) catch unreachable;
        }
        fn setup() !void {
            for (&hp, 0..) |*b, i| b.* = @truncate(i * 11 + 7);
            for (&sample, 0..) |*b, i| b.* = @truncate(i * 3 + 1);
            if (kind == .chacha20) try kept.initChaCha20(&hp) else try kept.initAes(&hp);
            const a = oneShotMask();
            const b = kept.mask(&sample);
            if (!std.mem.eql(u8, &a, &b)) return error.MaskDiffers;
        }
        /// The whole sample is stored at once: a one-octet store before the
        /// 16-octet load would add a store-forwarding stall to every row.
        fn next(m: qc.headerprot.Mask) void {
            const v: @Vector(2, u64) = @splat(@as(u64, std.mem.readInt(u32, m[0..4], .little)) << 8 | m[4]);
            sample = @bitCast(v);
        }
        fn oneShot() u64 {
            next(oneShotMask());
            return 1;
        }
        fn keyed() u64 {
            next(kept.mask(&sample));
            return 1;
        }
    };
}

fn ab(io: std.Io, cyc: bench.Cycles, rounds: usize, w: *std.Io.Writer, name: []const u8, comptime a: anytype, comptime b: anytype) !void {
    var sa: bench.Side = .{};
    var sb: bench.Side = .{};
    for (0..rounds) |_| {
        sa.add(bench.timeIt(io, cyc, a, .{}, false));
        sb.add(bench.timeIt(io, cyc, b, .{}, false));
    }
    if (sa.count != sb.count) return error.CountMismatch;
    const by = sa.best_cyc > 0 and sb.best_cyc > 0;
    try w.print("{s:<24} {d:>10.1} {d:>10.1} {d:>8.3} {d:>6.1}%\n", .{ name, sa.best_ns, sb.best_ns, sb.best(by) / sa.best(by), 100 * @max(sa.spread(by), sb.spread(by)) });
    try w.flush();
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;
    for (&in_buf, 0..) |*b, i| b.* = @truncate(i *% 31 +% 5);

    var obuf: [4096]u8 = undefined;
    var fw = std.Io.File.stdout().writerStreaming(io, &obuf);
    const w = &fw.interface;

    inline for (.{ aesgcm.Aes128Gcm, chachapoly.ChaCha20Poly1305 }) |A| {
        Row(A).setup(64);
        try Row(A).gate();
    }
    std.debug.print("{s}: gate OK (Keyed = stateless, seal and open)\n", .{bench_name});

    const cyc: bench.Cycles = .open();
    defer cyc.close();
    try w.print("{s:<24} {s:>10} {s:>10} {s:>8} {s:>7}\n", .{ "workload", "first ns", "second ns", "ratio", "spread" });
    inline for (.{ .{ aesgcm.Aes128Gcm, "aes128gcm" }, .{ chachapoly.ChaCha20Poly1305, "chacha20" } }) |pair| {
        const R = Row(pair[0]);
        inline for (sizes) |n| {
            const seal_name = std.fmt.comptimePrint("seal_{s}_{d}", .{ pair[1], n });
            if (bench.selected(seal_name, filters)) {
                R.setup(n);
                try ab(io, cyc, rounds, w, seal_name, R.sealStateless, R.sealKeyed);
            }
            const open_name = std.fmt.comptimePrint("open_{s}_{d}", .{ pair[1], n });
            if (bench.selected(open_name, filters)) {
                R.setup(n);
                R.prepareOpen();
                try ab(io, cyc, rounds, w, open_name, R.openStateless, R.openKeyed);
            }
        }
    }
    inline for (.{ .{ "aes128gcm", qc.Suite.aes_128_gcm_sha256, aesgcm.Aes128Gcm }, .{ "aes256gcm", qc.Suite.aes_256_gcm_sha384, aesgcm.Aes256Gcm }, .{ "chacha20", qc.Suite.chacha20_poly1305_sha256, chachapoly.ChaCha20Poly1305 } }) |t| {
        const R = SuiteRow(t[1], t[2]);
        inline for (sizes) |n| {
            try R.setup(n);
            const seal_name = std.fmt.comptimePrint("suite_seal_{s}_{d}", .{ t[0], n });
            if (bench.selected(seal_name, filters)) try ab(io, cyc, rounds, w, seal_name, R.sealGeneric, R.sealSuite);
            const open_name = std.fmt.comptimePrint("suite_open_{s}_{d}", .{ t[0], n });
            if (bench.selected(open_name, filters)) try ab(io, cyc, rounds, w, open_name, R.openGeneric, R.openSuite);
        }
    }
    inline for (.{ .aes128, .aes256, .chacha20 }) |kind| {
        const R = MaskRow(kind);
        try R.setup();
        const name = "mask_" ++ @tagName(kind);
        if (bench.selected(name, filters)) try ab(io, cyc, rounds, w, name, R.oneShot, R.keyed);
    }
    try w.print("rounds: {d}; ratio = second / first ({s}); a claim needs the spread below the effect\n", .{ rounds, if (cyc.fd != null) "user-mode cycles" else "wall time" });
    try w.flush();
    return 0;
}
