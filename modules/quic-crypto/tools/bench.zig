// SPDX-License-Identifier: MIT

//! Packet-protection benchmark for `quic-crypto`: `Protection(A).seal`/`open`
//! (the stateless call: the AEAD key schedule runs on every packet) against
//! `Protection(A).Keyed` (the key schedule kept per key epoch), then the two
//! run-time layers: `suite.PacketKey` against `Keyed`, and `HeaderKey.mask`
//! against `computeMask*` (the module against itself; the gate checks that the
//! two shapes agree). Then the `vs_*` rows: the module against rustls' `quic`
//! module (`rust_bench/`, rustls 0.23.49), with aws-lc-rs — the provider rustls
//! uses by default, the column that counts (`ref`) — and with ring (`alt`).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-quic-crypto` runs it
//! (always ReleaseFast); `zig build check-interop` compiles it. The `vs_*` rows
//! need cargo and the crates `tools/peers.sh` fetches (they are built offline
//! into `.interop-peers/quic-crypto/target`); the rest needs nothing outside
//! this repository. Arguments filter workloads by substring: `vs_` runs only the
//! comparison, a filter that matches no `vs_` row builds nothing foreign.
//!
//! `vs_*`, the same work on both sides:
//!   vs_seal_<aead>_<n>  a sender's packet: the 11-octet short header written,
//!     AEAD seal of n octets (64, 1200, 1400), the header-protection mask from
//!     the ciphertext sample and its application. rustls seals in place, this
//!     module from the payload buffer into the packet buffer.
//!   vs_open_<aead>_<n>  a receiver's: the datagram copied into a work buffer
//!     (both sides: rustls opens in place), mask, header unmasked, open.
//!   vs_initial          the Initial keys of a connection ID, both directions
//!     (packet key + header key each), then dropped.
//!   vs_keyupdate_<aead> the next 1-RTT packet keys of both directions from the
//!     current traffic secrets. rustls' `Secrets` come from an in-memory handshake.
//!   vs_retry            the Retry Integrity Tag of a 47-octet Retry packet.
//!     rustls has NO API for it (`info`): its side is the provider's AES-128-GCM
//!     keyed with the RFC's key on each call, as a rustls user writes it.
//! This side does more: it wipes the dead stack after every call that touches a
//! secret (SPEC.md § Secret residue), `vs_initial` also wipes the secrets and
//! the keys, and the run-time layer (`PacketKey`, `HeaderKey`) is a tagged union
//! where rustls has a `Box<dyn>`. rustls does neither wipe for packets; the
//! `vs_wipe_*` rows (`info`) are the clearing alone, against the reference.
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

// ── against rustls ───────────────────────────────────────────────────────────

/// Short header: first octet, 8 octets of connection ID, 2 of packet number —
/// the octets of `rust_bench`'s.
const wire_hdr = [_]u8{ 0x41, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0x00, 0x2a };
const pn_offset = 9;
const hl = wire_hdr.len;
const dcid = [_]u8{ 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };

fn Hash(comptime st: qc.Suite) type {
    const hkdf = std.crypto.kdf.hkdf;
    return if (st == .aes_256_gcm_sha384) hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384) else hkdf.HkdfSha256;
}

/// The keys rustls derives for `Side::Client` outgoing Initial-style packets
/// under this suite: extract with the v1 salt, "client in".
fn clientKeys(comptime st: qc.Suite, keys: *qc.Keys) !void {
    const H = Hash(st);
    var initial = H.extract(&qc.initial_salt_v1, &dcid);
    var secret: [H.prk_length]u8 = std.crypto.tls.hkdfExpandLabel(H, initial, "client in", "", H.prk_length);
    defer std.crypto.secureZero(u8, &secret);
    defer std.crypto.secureZero(u8, &initial);
    try keys.initInto(@as(*volatile qc.Suite, &run_time_suite).*, .v1, &secret);
}

fn Packet(comptime st: qc.Suite, comptime n: usize) type {
    return struct {
        var keys: qc.Keys = undefined;
        var payload: [n]u8 = undefined;
        var buf: [hl + n + 16]u8 = undefined;
        var work: [hl + n + 16]u8 = undefined;
        var plain: [n]u8 = undefined;
        /// The datagram the open rows receive (the seal row rewrites `buf`).
        var wire: [hl + n + 16]u8 = undefined;
        var pn: u64 = 0;

        fn setup() !void {
            @as(*volatile qc.Suite, &run_time_suite).* = st;
            try clientKeys(st, &keys);
            for (&payload, 0..) |*b, i| b.* = @truncate(i *% 31 +% 5);
        }

        fn protect(number: u64) void {
            buf[0..hl].* = wire_hdr;
            std.mem.writeInt(u16, buf[pn_offset..hl], @truncate(number), .big);
            _ = keys.packet.seal(number, buf[0..hl], &payload, buf[hl..]) catch unreachable;
            const mask = keys.header.mask(buf[pn_offset + 4 ..][0..16]);
            qc.headerprot.apply(&buf, .short, pn_offset, 2, mask) catch unreachable;
        }

        fn seal() u64 {
            pn +%= 1;
            protect(pn);
            std.mem.doNotOptimizeAway(&buf);
            return buf.len;
        }

        fn open() u64 {
            work = wire;
            const mask = keys.header.mask(work[pn_offset + 4 ..][0..16]);
            const r = qc.headerprot.remove(&work, .short, pn_offset, mask) catch unreachable;
            const h = pn_offset + r.pn_len;
            const len = keys.packet.open(42, work[0..h], work[h..], &plain) catch unreachable;
            std.mem.doNotOptimizeAway(&plain);
            return len;
        }

        fn prepareOpen() !void {
            protect(42);
            wire = buf;
            if (open() != n or !std.mem.eql(u8, &plain, &payload)) return error.RoundTrip;
        }
    };
}

fn initialKeys() u64 {
    const id = @as(*const volatile [8]u8, &dcid).*;
    var secrets: qc.InitialSecrets = undefined;
    qc.deriveInitialSecrets(&secrets, &id);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));
    var client: qc.Keys = undefined;
    var server: qc.Keys = undefined;
    client.initInto(.aes_128_gcm_sha256, .v1, &secrets.client_initial_secret) catch unreachable;
    server.initInto(.aes_128_gcm_sha256, .v1, &secrets.server_initial_secret) catch unreachable;
    std.mem.doNotOptimizeAway(&client);
    std.mem.doNotOptimizeAway(&server);
    client.wipe();
    server.wipe();
    return 1;
}

fn KeyUpdate(comptime st: qc.Suite) type {
    return struct {
        const len = st.secretLength();
        var client: [len]u8 = @splat(0x17);
        var server: [len]u8 = @splat(0x71);
        var out: [2]qc.PacketKey = undefined;

        fn once() u64 {
            const s = @as(*volatile qc.Suite, &run_time_suite).*;
            out[0].initNext(s, .v1, &client) catch unreachable;
            out[1].initNext(s, .v1, &server) catch unreachable;
            std.mem.doNotOptimizeAway(&out);
            return 1;
        }
    };
}

/// The Retry packet of `rust_bench`: version 1, empty DCID, 8 octets of SCID,
/// 32 of token.
var retry_packet: [47]u8 = blk: {
    var p: [47]u8 = @splat(0x5a);
    p[0] = 0xf0;
    p[1..7].* = .{ 0, 0, 0, 1, 0, 8 };
    break :blk p;
};

fn retryTag() u64 {
    const tag = qc.computeRetryTag(.v1, &dcid, &retry_packet) catch unreachable;
    std.mem.doNotOptimizeAway(&tag);
    return tag.len;
}

/// A copy of `src/burn.zig`'s `stack` (not exported): what the module clears
/// after a call.
noinline fn clearStack(comptime n: usize) void {
    const V = @Vector(2, u64);
    var buf: [n / @sizeOf(V)]V align(16) = undefined;
    const p: [*]align(16) volatile V = &buf;
    for (0..buf.len) |i| p[i] = @splat(0);
}

/// `keyed_burn` + `mask_burn` (AES) of an x86_64 build without AVX-512: the
/// clearing of one packet.
fn wipePacket() u64 {
    clearStack(2 * 1024);
    clearStack(256);
    return hl + 1200 + 16;
}

/// The three `kdf_burn`s of the public calls in `vs_initial` (a lower bound:
/// the burns of the calls inside are not counted).
fn wipeInitial() u64 {
    for (0..3) |_| clearStack(8 * 1024);
    return 1;
}

const Op = *const fn () u64;
const Ctx = struct { op: Op = undefined };

fn once(ctx: *const Ctx) u64 {
    return ctx.op();
}

fn hexLine(w: *std.Io.Writer, tag: []const u8, b: []const u8) !void {
    try w.print("{s} {x}\n", .{ tag, b });
}

const suites = .{ .{ "aes128gcm", qc.Suite.aes_128_gcm_sha256 }, .{ "aes256gcm", qc.Suite.aes_256_gcm_sha384 }, .{ "chacha20", qc.Suite.chacha20_poly1305_sha256 } };

/// Both sides must produce the same packets and the same Retry tag.
fn crossCheck(arena: std.mem.Allocator, io: std.Io, exe: []const u8) !void {
    var ours: std.Io.Writer.Allocating = .init(arena);
    for (0..2) |_| { // once per provider of the other side
        inline for (suites) |t| {
            const P = Packet(t[1], 1200);
            try P.setup();
            P.protect(42);
            try hexLine(&ours.writer, t[0], &P.buf);
        }
        const tag = try qc.computeRetryTag(.v1, &dcid, &retry_packet);
        try hexLine(&ours.writer, "retry", &tag);
    }
    const res = try std.process.run(arena, io, .{ .argv = &.{ exe, ".", "check" } });
    if (res.term != .exited or res.term.exited != 0 or !std.mem.eql(u8, res.stdout, ours.written())) {
        std.debug.print("{s}: rustls and quic-crypto disagree:\n{s}\n--- ours ---\n{s}{s}\n", .{ bench_name, res.stdout, ours.written(), res.stderr });
        return error.SidesDiffer;
    }
    std.debug.print("{s}: cross-check OK (packets of three suites and the Retry tag equal rustls', both providers)\n", .{bench_name});
}

fn buildRust(init: std.process.Init) ![]const u8 {
    const arena = init.arena.allocator();
    var env = try init.environ_map.clone(arena);
    const target = init.environ_map.get("CARGO_TARGET_DIR") orelse ".interop-peers/quic-crypto/target";
    try env.put("CARGO_TARGET_DIR", target);
    std.debug.print("{s}: building the rustls side ...\n", .{bench_name});
    const res = std.process.run(arena, init.io, .{
        .argv = &.{ "cargo", "build", "--release", "--locked", "--offline", "--quiet", "-j2", "--manifest-path", "modules/quic-crypto/tools/rust_bench/Cargo.toml" },
        .environ_map = &env,
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t})\n", .{ bench_name, e });
        return error.CargoFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: cargo build failed (run modules/quic-crypto/tools/peers.sh first):\n{s}\n", .{ bench_name, res.stderr });
        return error.CargoFailed;
    }
    return arena.print("{s}/release/rust_bench", .{target});
}

fn versus(init: std.process.Init, filters: []const [:0]const u8, rounds: usize, w: *std.Io.Writer) !void {
    const arena = init.arena.allocator();
    var ws: std.ArrayList(bench.Work(Op)) = .empty;
    const add = struct {
        fn f(a: std.mem.Allocator, list: *std.ArrayList(bench.Work(Op)), comptime name: []const u8, op: Op, ref: []const u8, info: bool) !void {
            try list.append(a, .{ .name = name, .op = op, .ref = try a.print("aws/{s}", .{ref}), .alt = try a.print("ring/{s}", .{ref}), .info = info });
        }
    }.f;
    inline for (.{ "seal", "open" }) |dir| {
        inline for (suites) |t| {
            inline for (sizes) |n| {
                const name = std.fmt.comptimePrint("vs_{s}_{s}_{d}", .{ dir, t[0], n });
                if (bench.selected(name, filters)) {
                    const P = Packet(t[1], n);
                    try P.setup();
                    if (comptime std.mem.eql(u8, dir, "open")) try P.prepareOpen();
                    try add(arena, &ws, name, if (comptime std.mem.eql(u8, dir, "open")) P.open else P.seal, name, false);
                }
            }
        }
    }
    if (bench.selected("vs_initial", filters)) try add(arena, &ws, "vs_initial", initialKeys, "vs_initial", false);
    inline for (suites) |t| {
        const name = "vs_keyupdate_" ++ t[0];
        if (bench.selected(name, filters)) {
            @as(*volatile qc.Suite, &run_time_suite).* = t[1];
            // The suite is one global: a row sets it itself.
            const K = struct {
                fn once() u64 {
                    @as(*volatile qc.Suite, &run_time_suite).* = t[1];
                    return KeyUpdate(t[1]).once();
                }
            };
            try add(arena, &ws, name, K.once, name, false);
        }
    }
    if (bench.selected("vs_retry", filters)) try add(arena, &ws, "vs_retry", retryTag, "vs_retry", true);
    if (bench.selected("vs_wipe_seal_1200", filters)) try add(arena, &ws, "vs_wipe_seal_1200", wipePacket, "vs_seal_aes128gcm_1200", true);
    if (bench.selected("vs_wipe_initial", filters)) try add(arena, &ws, "vs_wipe_initial", wipeInitial, "vs_initial", true);
    if (ws.items.len == 0) return;

    const exe = try buildRust(init);
    try crossCheck(arena, init.io, exe);
    var ctx: Ctx = .{};
    const s = try bench.drive(init.io, arena, .{ .name = bench_name, .exes = &.{exe}, .abs = ".", .filters = filters, .rounds = rounds }, &ctx, once, ws.items, w);
    try w.print("reference: {s}\nworst ours/ref = {d:.3} (best {d:.3}), worst ours/fastest = {d:.3}\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref, s.worst_fast orelse 0 });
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
    try versus(init, filters, rounds, w);
    return 0;
}
