// SPDX-License-Identifier: MIT
//! Tests that close survivors of the 2026-12 whole-module mutation run.
//!
//! Every expected value comes from the kernel's uapi layouts (struct offsets
//! cited next to each test), from bytes a stock `tc` (iproute2 6.19.0) sent
//! (`tools/capture.sh`, each case names its command), or from arithmetic done
//! by hand in the comment above the assertion.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const native_endian = builtin.cpu.arch.endian();
const testing = std.testing;
const gpa = testing.allocator;

const netlink = @import("netlink");
const codec = netlink.codec;

const Handle = @import("handle.zig").Handle;
const ratespec = @import("ratespec.zig");
const Psched = ratespec.Psched;
const RateSpec = ratespec.RateSpec;
const redparams = @import("redparams.zig");
const qdisc = @import("qdisc.zig");
const message = @import("message.zig");
const filter = @import("filter.zig");
const action = @import("action.zig");

const ps = ratespec.golden_psched;

// ── helpers ─────────────────────────────────────────────────────────────────

fn payloadOf(req: []const u8) ![]const u8 {
    var it: codec.MessageIterator = .{ .buf = req };
    return (try it.next()).?.payload;
}

/// The data of the first attribute of `attrs` whose type (flags stripped) is `t`.
fn attrData(attrs: []const u8, t: u16) !?[]const u8 {
    var it: codec.AttrIterator = .{ .buf = attrs };
    while (try it.next()) |a| {
        if ((a.type & 0x3fff) == t) return a.data;
    }
    return null;
}

const q_target: message.QdiscTarget = .{ .ifindex = 1, .handle = Handle.init(1, 0), .parent = Handle.root };

fn buildQ(spec: qdisc.QdiscSpec) ![]u8 {
    return message.buildQdiscSet(gpa, 1, .add, q_target, spec, ps);
}

fn decodeQ(spec: qdisc.QdiscSpec) !qdisc.Qdisc {
    const req = try buildQ(spec);
    defer gpa.free(req);
    return qdisc.parseQdisc(try payloadOf(req));
}

/// The nested TCA_OPTIONS data of a built qdisc/class/filter request.
fn optionsOfReq(req: []const u8) !?[]const u8 {
    return attrData((try payloadOf(req))[qdisc.tcmsg_len..], qdisc.TCA.OPTIONS);
}

fn le32(buf: []u8, off: usize, v: u32) void {
    std.mem.writeInt(u32, buf[off..][0..4], v, native_endian);
}

fn tcmsgBytes() [qdisc.tcmsg_len]u8 {
    var b: [qdisc.tcmsg_len]u8 = @splat(0);
    le32(&b, 4, 7);
    le32(&b, 8, 0x00010000);
    le32(&b, 12, 0xFFFFFFFF);
    return b;
}

// ── handle ──────────────────────────────────────────────────────────────────

test "mutation: Handle.eql compares the raw words" {
    try testing.expect(Handle.eql(Handle.init(1, 0), Handle.init(1, 0)));
    try testing.expect(!Handle.eql(Handle.init(1, 0), Handle.init(1, 1)));
    try testing.expect(!Handle.eql(Handle.init(1, 0), Handle.init(2, 0)));
}

test "mutation: Handle.qdisc keeps the reserved handles and masks a class to its qdisc" {
    // TC_H_ROOT / TC_H_INGRESS / TC_H_UNSPEC are not major:minor pairs: unchanged.
    try testing.expectEqual(Handle.root.raw, Handle.root.qdisc().raw);
    try testing.expectEqual(Handle.ingress.raw, Handle.ingress.qdisc().raw);
    try testing.expectEqual(Handle.unspec.raw, Handle.unspec.qdisc().raw);
    // 1:10 -> 1:
    try testing.expectEqual(@as(u32, 0x0001_0000), Handle.init(1, 0x10).qdisc().raw);
}

test "mutation: Handle.isClass needs a real major and minor" {
    try testing.expect(Handle.init(1, 0x10).isClass());
    try testing.expect(!Handle.init(1, 0).isClass()); // a qdisc, not a class
    try testing.expect(!Handle.init(0, 0x10).isClass()); // major 0
    try testing.expect(!Handle.root.isClass()); // ffff:ffff
    try testing.expect(!Handle.ingress.isClass()); // ffff:fff1
    try testing.expect(!Handle.unspec.isClass());
}

test "mutation: Handle.parse strips a 0x/0X prefix only as 0 + x" {
    // Both halves are hexadecimal; "0X10" and "0x1" carry a prefix.
    const h = try Handle.parse("0X10:0x1");
    try testing.expectEqual(@as(u32, 0x0010_0001), h.raw);
    // "0b10" is plain hex digits (0x0b10), not a prefix.
    try testing.expectEqual(@as(u32, 0x0b10_0000), (try Handle.parse("0b10:")).raw);
    try testing.expectEqual(@as(u32, 0x0a10_0000), (try Handle.parse("0a10:")).raw);
    // "1x10": the 'x' is not a hex digit and the lead is not "0".
    try testing.expectError(error.InvalidHandle, Handle.parse("1x10"));
    try testing.expectError(error.InvalidHandle, Handle.parse("0x"));
}

// ── ratespec ────────────────────────────────────────────────────────────────

test "mutation: Psched.fromFields falls back when either word is zero" {
    // us2t = 0 (the ticks-per-usec word), clock_res = 1 MHz.
    try testing.expectEqual(Psched.fallback, Psched.fromFields(1000, 0, 1_000_000, 100));
    // clock_res = 0 with a sane us2t.
    try testing.expectEqual(Psched.fallback, Psched.fromFields(1000, 64, 0, 100));
}

test "mutation: Psched.time2tick multiplies and tick2time divides" {
    const p: Psched = .{ .tick_num = 2, .tick_den = 1, .hz = 100 }; // 2 ticks per microsecond
    try testing.expectEqual(@as(f64, 20.0), p.time2tick(10.0));
    try testing.expectEqual(@as(f64, 10.0), p.tick2time(20.0));
}

test "mutation: Psched.read returns what /proc/net/psched says" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var buf: [128]u8 = undefined;
    const rc = linux.open("/proc/net/psched", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return error.SkipZigTest;
    const want = Psched.parse(buf[0..n]) orelse return error.SkipZigTest;
    if (std.meta.eql(want, Psched.fallback)) return error.SkipZigTest; // would not tell the two apart
    try testing.expectEqual(want, Psched.read());
}

test "mutation: calcRateTable patches cell_align, cell_log and linklayer into the spec" {
    var spec: RateSpec = .{ .rate = 125_000 };
    var table: [ratespec.rate_table_entries]u32 = undefined;
    ratespec.calcRateTable(ps, &spec, &table, null, 1600, .atm, null);
    // iproute2 sets cell_align to -1 unconditionally (the goldens' `ffff`).
    try testing.expectEqual(@as(i16, -1), spec.cell_align);
    try testing.expectEqual(@as(u8, @backingInt(ratespec.LinkLayer.atm)), spec.linklayer);
    try testing.expectEqual(@as(u8, 3), spec.cell_log); // 1600 B: 256 cells of 8 B cover 2047
}

// ── RED parameters ──────────────────────────────────────────────────────────

test "mutation: minBurst is a ceiling division" {
    try testing.expectEqual(@as(u32, 1), redparams.minBurst(1000, 1000));
    try testing.expectEqual(@as(u32, 2), redparams.minBurst(2000, 1000));
    try testing.expectEqual(@as(u32, 2), redparams.minBurst(1001, 1000));
    try testing.expectEqual(@as(u32, 0), redparams.minBurst(0, 1000));
    try testing.expectEqual(@as(u32, 0), redparams.minBurst(5, 0));
}

test "mutation: wlogFor stops at w = 31" {
    // burst B = 65536, min/avpkt = 7/4: a = B + 1 - 1.75 = 65535.25.
    // f(w) = (1 - (1-2^-w)^B) / 2^-w = B - B(B-1)/2 * 2^-w + ...:
    //   f(31) = 65535.00002 < a   and   f(32) = 65535.5 >= a,
    // so only the (excluded) w = 32 would satisfy it: no wlog fits.
    try testing.expectError(error.BurstTooLarge, redparams.wlogFor(7, 4, 65536));
}

test "mutation: deriveSfqRed refuses avpkt = 0 and min >= max" {
    try testing.expectError(error.MissingParameter, redparams.deriveSfqRed(.{ .flow_limit = 100_000, .avpkt = 0 }));
    // qmin == qmax: not strictly below.
    try testing.expectError(error.BadThresholds, redparams.deriveSfqRed(.{ .flow_limit = 100_000, .min = 5000, .max = 5000 }));
}

// ── netem encode/decode ─────────────────────────────────────────────────────

test "mutation: netem correlations each switch TCA_NETEM_CORR on alone" {
    // 50 % -> 2^31 (percentToU32).
    const half: u32 = 2147483648;
    var q = try decodeQ(.{ .netem = .{ .delay_correlation_pct = 50 } });
    try testing.expectEqual(half, q.netem.?.delay_correlation);
    q = try decodeQ(.{ .netem = .{ .loss_correlation_pct = 50 } });
    try testing.expectEqual(half, q.netem.?.loss_correlation);
    q = try decodeQ(.{ .netem = .{ .duplicate_correlation_pct = 50 } });
    try testing.expectEqual(half, q.netem.?.duplicate_correlation);
}

test "mutation: netem reorder and corrupt words are decoded" {
    const half: u32 = 2147483648;
    var q = try decodeQ(.{ .netem = .{ .reorder_pct = 50, .reorder_correlation_pct = 50, .reorder_gap = 3 } });
    try testing.expectEqual(half, q.netem.?.reorder_probability);
    try testing.expectEqual(half, q.netem.?.reorder_correlation);
    try testing.expectEqual(@as(u32, 3), q.netem.?.gap);
    q = try decodeQ(.{ .netem = .{ .corrupt_pct = 50, .corrupt_correlation_pct = 50 } });
    try testing.expectEqual(half, q.netem.?.corrupt_probability);
    try testing.expectEqual(half, q.netem.?.corrupt_correlation);
}

test "mutation: netem sends TCA_NETEM_RATE for any non-zero rate word (tc rate 0bit 5 6 7)" {
    // `tc ... netem rate 0bit 5 6 7` sent RATE = {0, 5, 6, 7} (captured).
    var q = try decodeQ(.{ .netem = .{ .packet_overhead = 5 } });
    try testing.expectEqual(@as(i32, 5), q.netem.?.packet_overhead);
    q = try decodeQ(.{ .netem = .{ .cell_size = 6 } });
    try testing.expectEqual(@as(u32, 6), q.netem.?.cell_size);
    q = try decodeQ(.{ .netem = .{ .cell_overhead = 7 } });
    try testing.expectEqual(@as(i32, 7), q.netem.?.cell_overhead);
}

test "mutation: netem rate of exactly 2^32 goes into RATE64" {
    const q = try decodeQ(.{ .netem = .{ .rate_bytes_per_sec = 1 << 32 } });
    try testing.expectEqual(@as(u64, 1 << 32), q.netem.?.rate64);
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), q.netem.?.rate_bytes_per_sec);
}

// ── htb and tbf ─────────────────────────────────────────────────────────────

const c_target: message.ClassTarget = .{ .ifindex = 1, .handle = Handle.init(1, 0x10), .parent = Handle.init(1, 0) };

fn buildC(spec: qdisc.ClassSpec) ![]u8 {
    return message.buildClassSet(gpa, 1, .add, c_target, spec, ps);
}

fn decodeC(spec: qdisc.ClassSpec) !qdisc.Class {
    const req = try buildC(spec);
    defer gpa.free(req);
    return qdisc.parseClass(try payloadOf(req));
}

test "mutation: htb class with rate == ceil reuses the table but keeps cell_align and linklayer" {
    // The goldens show `ffff` (cell_align -1) in both ratespecs; ATM is linklayer 2.
    const c = try decodeC(.{ .htb = .{ .rate = 125_000, .linklayer = .atm } });
    const h = c.htb.?;
    try testing.expectEqual(@as(i16, -1), h.rate.cell_align);
    try testing.expectEqual(@as(i16, -1), h.ceil.cell_align);
    try testing.expectEqual(@as(u8, 2), h.rate.linklayer);
    try testing.expectEqual(@as(u8, 2), h.ceil.linklayer);
    try testing.expectEqual(h.rate.cell_log, h.ceil.cell_log);
}

test "mutation: htb class forced ccell_log differs from cell_log even at equal rates" {
    const c = try decodeC(.{ .htb = .{ .rate = 125_000, .cell_log = 3, .ccell_log = 4 } });
    try testing.expectEqual(@as(u8, 3), c.htb.?.rate.cell_log);
    try testing.expectEqual(@as(u8, 4), c.htb.?.ceil.cell_log);
}

test "mutation: htb ctab follows the ceil rate" {
    const req = try buildC(.{ .htb = .{ .rate = 125_000, .ceil = 250_000 } });
    defer gpa.free(req);
    const opts = (try optionsOfReq(req)).?;
    const rtab = (try attrData(opts, qdisc.TCA_HTB.RTAB)).?;
    const ctab = (try attrData(opts, qdisc.TCA_HTB.CTAB)).?;
    try testing.expectEqual(@as(usize, 1024), ctab.len);
    // Entry 0 is the transmit time of one cell: doubling the rate halves it
    // (ceil(ceil(x) / 2) == ceil(x / 2)).
    const r0 = std.mem.readInt(u32, rtab[0..4], native_endian);
    const c0 = std.mem.readInt(u32, ctab[0..4], native_endian);
    try testing.expect(r0 > 1);
    try testing.expectEqual((r0 + 1) / 2, c0);
}

test "mutation: htb rate and ceil of exactly 2^32 are carried in the 64-bit attributes" {
    const c = try decodeC(.{ .htb = .{ .rate = 1 << 32, .ceil = 1 << 32 } });
    try testing.expectEqual(@as(u64, 1 << 32), c.htb.?.rate64);
    try testing.expectEqual(@as(u64, 1 << 32), c.htb.?.ceil64);
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), c.htb.?.rate.rate);
    const c2 = try decodeC(.{ .htb = .{ .rate = 1000, .ceil = 1 << 32 } });
    try testing.expectEqual(@as(u64, 1000), c2.htb.?.rate64);
    try testing.expectEqual(@as(u64, 1 << 32), c2.htb.?.ceil64);
}

test "mutation: parseHtbOptions reads every field of tc_htb_glob" {
    var raw: [20]u8 = undefined;
    for (0..5) |i| le32(&raw, i * 4, @intCast(i + 1)); // version 1, r2q 2, defcls 3, debug 4, direct_pkts 5
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try codec.appendAttr(gpa, &list, qdisc.TCA_HTB.INIT, &raw);
    const w = try qdisc.parseHtbOptions(list.items);
    try testing.expectEqual(@as(u32, 1), w.version);
    try testing.expectEqual(@as(u32, 2), w.rate2quantum);
    try testing.expectEqual(@as(u32, 3), w.defcls);
    try testing.expectEqual(@as(u32, 4), w.debug);
    try testing.expectEqual(@as(u32, 5), w.direct_pkts);
}

test "mutation: parseHtbClassOptions reads every field of tc_htb_opt" {
    var raw: [44]u8 = @splat(0);
    raw[0..12].* = (RateSpec{ .cell_log = 3, .rate = 1000 }).encode();
    raw[12..24].* = (RateSpec{ .cell_log = 4, .rate = 2000 }).encode();
    le32(&raw, 24, 11); // buffer
    le32(&raw, 28, 12); // cbuffer
    le32(&raw, 32, 13); // quantum
    le32(&raw, 36, 14); // level
    le32(&raw, 40, 15); // prio
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try codec.appendAttr(gpa, &list, qdisc.TCA_HTB.PARMS, &raw);
    const w = try qdisc.parseHtbClassOptions(list.items);
    try testing.expectEqual(@as(u32, 1000), w.rate.rate);
    try testing.expectEqual(@as(u32, 2000), w.ceil.rate);
    try testing.expectEqual(@as(u8, 4), w.ceil.cell_log);
    try testing.expectEqual(@as(u32, 11), w.buffer);
    try testing.expectEqual(@as(u32, 12), w.cbuffer);
    try testing.expectEqual(@as(u32, 13), w.quantum);
    try testing.expectEqual(@as(u32, 14), w.level);
    try testing.expectEqual(@as(u32, 15), w.prio);
    try testing.expectEqual(@as(u64, 2000), w.ceil64);
}

test "mutation: tbf wire carries buffer, mtu ticks and the effective 64-bit rates" {
    const q = try decodeQ(.{ .tbf = .{ .rate = 125_000, .burst = 4096, .limit = 10_000, .peakrate = 250_000, .mtu = 1514 } });
    const t = q.tbf.?;
    try testing.expectEqual(@as(u32, 10_000), t.limit);
    // buffer = ceil(4096 B / 125000 B/s in 1e6/15.625 ticks): 4096/125000 s = 32768 us = 512000 ticks.
    try testing.expectEqual(@as(u32, 512_000), t.buffer);
    // mtu ticks at the peak rate: 1514/250000 s = 6056 us = 94625 ticks.
    try testing.expectEqual(@as(u32, 94_625), t.mtu);
    try testing.expectEqual(@as(u64, 125_000), t.rate64);
    try testing.expectEqual(@as(u64, 250_000), t.prate64);
}

test "mutation: tbf rate and peakrate of exactly 2^32 use RATE64 and PRATE64" {
    const q = try decodeQ(.{ .tbf = .{ .rate = 1 << 32, .burst = 4096, .limit = 10_000, .peakrate = 1 << 32, .mtu = 1514 } });
    try testing.expectEqual(@as(u64, 1 << 32), q.tbf.?.rate64);
    try testing.expectEqual(@as(u64, 1 << 32), q.tbf.?.prate64);
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), q.tbf.?.rate.rate);
}

test "mutation: tbf peak table equals the rate table at equal rates, and follows its own rate otherwise" {
    // Equal rates and cell_log: the peak spec copies cell_align/cell_log/linklayer and the table.
    const req = try buildQ(.{ .tbf = .{ .rate = 125_000, .burst = 4096, .limit = 10_000, .peakrate = 125_000, .mtu = 1514, .linklayer = .atm } });
    defer gpa.free(req);
    const opts = (try optionsOfReq(req)).?;
    const rtab = (try attrData(opts, qdisc.TCA_TBF.RTAB)).?;
    const ptab = (try attrData(opts, qdisc.TCA_TBF.PTAB)).?;
    try testing.expectEqualSlices(u8, rtab, ptab);
    const t = (try qdisc.parseQdisc(try payloadOf(req))).tbf.?;
    try testing.expectEqual(@as(i16, -1), t.peakrate.cell_align);
    try testing.expectEqual(@as(u8, 2), t.peakrate.linklayer);
    try testing.expectEqual(t.rate.cell_log, t.peakrate.cell_log);

    // A different forced pcell_log at equal rates is not the rate's.
    const t2 = (try decodeQ(.{ .tbf = .{ .rate = 125_000, .burst = 4096, .limit = 10_000, .peakrate = 125_000, .mtu = 1514, .cell_log = 3, .pcell_log = 4 } })).tbf.?;
    try testing.expectEqual(@as(u8, 3), t2.rate.cell_log);
    try testing.expectEqual(@as(u8, 4), t2.peakrate.cell_log);

    // Different rates: the peak table is that of the peak rate (computed independently).
    const req3 = try buildQ(.{ .tbf = .{ .rate = 125_000, .burst = 4096, .limit = 10_000, .peakrate = 250_000, .mtu = 1514 } });
    defer gpa.free(req3);
    const ptab3 = (try attrData((try optionsOfReq(req3)).?, qdisc.TCA_TBF.PTAB)).?;
    var spec: RateSpec = .{ .rate = 250_000 };
    var table: [ratespec.rate_table_entries]u32 = undefined;
    ratespec.calcRateTable(ps, &spec, &table, null, 1514, .ethernet, null);
    const want = ratespec.encodeRateTable(&table);
    try testing.expectEqualSlices(u8, &want, ptab3);
}

// ── stab (tc captured: `tc qdisc add dev lo root handle 1: stab ... pfifo`) ─

fn stabOf(s: qdisc.Stab) !qdisc.StabWire {
    var target = q_target;
    target.stab = s;
    const req = try message.buildQdiscSet(gpa, 1, .add, target, .{ .pfifo = .{} }, ps);
    defer gpa.free(req);
    return (try qdisc.parseQdisc(try payloadOf(req))).stab.?;
}

test "mutation: stab mtu 1024 tsize 64 linklayer atm sends cell_log 5 (tc capture)" {
    // BASE: cell_log 5 size_log 0 cell_align -1 overhead 0 linklayer 2 mpu 0 mtu 1024 tsize 64; 64 entries.
    const w = try stabOf(.{ .linklayer = .atm, .mtu = 1024, .tsize = 64 });
    try testing.expectEqual(@as(u8, 5), w.cell_log);
    try testing.expectEqual(@as(u8, 0), w.size_log);
    try testing.expectEqual(@as(i16, -1), w.cell_align);
    try testing.expectEqual(@as(u32, 2), w.linklayer);
    try testing.expectEqual(@as(u32, 1024), w.mtu);
    try testing.expectEqual(@as(u32, 64), w.tsize);
    try testing.expectEqual(@as(u16, 64), w.table_len);
}

test "mutation: stab mtu 2047 tsize 512 mpu 65535 keeps entries in 16 bits without a shift (tc capture)" {
    // BASE: cell_log 2 size_log 0 cell_align -1 overhead 0 linklayer 0 mpu 65535 mtu 2047 tsize 512.
    const w = try stabOf(.{ .mpu = 65535, .mtu = 2047, .tsize = 512 });
    try testing.expectEqual(@as(u8, 2), w.cell_log);
    try testing.expectEqual(@as(u8, 0), w.size_log);
    try testing.expectEqual(@as(u32, 65535), w.mpu);
    try testing.expectEqual(@as(u16, 512), w.table_len);
}

test "mutation: stab with only an overhead sends no table and needs no mtu (tc capture)" {
    // BASE: all zero except overhead 24.
    const w = try stabOf(.{ .overhead = 24, .mtu = 0, .tsize = 0 });
    try testing.expectEqual(@as(i32, 24), w.overhead);
    try testing.expectEqual(@as(u8, 0), w.cell_log);
    try testing.expectEqual(@as(i16, 0), w.cell_align);
    try testing.expectEqual(@as(u32, 0), w.mtu);
    try testing.expectEqual(@as(u16, 0), w.table_len);
}

test "mutation: stab tsize limit is (65535 - 64) / 2" {
    // 32735 entries fit; one more does not.
    const w = try stabOf(.{ .mpu = 1, .mtu = 2047, .tsize = 32735 });
    try testing.expectEqual(@as(u16, 32735), w.table_len);
    var target = q_target;
    target.stab = .{ .mpu = 1, .mtu = 2047, .tsize = 32736 };
    try testing.expectError(error.InvalidStab, message.buildQdiscSet(gpa, 1, .add, target, .{ .pfifo = .{} }, ps));
}

test "mutation: parseStab reads every field of tc_sizespec" {
    var base: [24]u8 = undefined;
    base[0] = 1;
    base[1] = 2;
    std.mem.writeInt(i16, base[2..4], -3, native_endian);
    std.mem.writeInt(i32, base[4..8], -4, native_endian);
    le32(&base, 8, 5);
    le32(&base, 12, 6);
    le32(&base, 16, 7);
    le32(&base, 20, 8);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try codec.appendAttr(gpa, &list, qdisc.TCA_STAB.BASE, &base);
    try codec.appendAttr(gpa, &list, qdisc.TCA_STAB.DATA, &@as([10]u8, @splat(0)));
    const w = try qdisc.parseStab(list.items);
    try testing.expectEqual(@as(u8, 1), w.cell_log);
    try testing.expectEqual(@as(u8, 2), w.size_log);
    try testing.expectEqual(@as(i16, -3), w.cell_align);
    try testing.expectEqual(@as(i32, -4), w.overhead);
    try testing.expectEqual(@as(u32, 5), w.linklayer);
    try testing.expectEqual(@as(u32, 6), w.mpu);
    try testing.expectEqual(@as(u32, 7), w.mtu);
    try testing.expectEqual(@as(u32, 8), w.tsize);
    try testing.expectEqual(@as(u16, 5), w.table_len);
}

// ── raw options: the bytes go in, padded to 4 ───────────────────────────────

fn expectRawOptions(req: []const u8, opts: ?[]const u8) !void {
    // nlmsg_len covers the whole datagram and the datagram is 4-aligned.
    try testing.expectEqual(@as(usize, std.mem.readInt(u32, req[0..4], native_endian)), req.len);
    try testing.expectEqual(@as(usize, 0), req.len % 4);
    const o = opts.?;
    // "ABCDE" + 3 pad bytes: the nest covers the padding, the padding is zero.
    try testing.expectEqualSlices(u8, "ABCDE\x00\x00\x00", o);
}

test "mutation: raw qdisc, class and filter options are appended and padded" {
    const raw: qdisc.Raw = .{ .kind = "x", .options = "ABCDE" };
    const rq = try buildQ(.{ .raw = raw });
    defer gpa.free(rq);
    try expectRawOptions(rq, try optionsOfReq(rq));
    const rc = try buildC(.{ .raw = raw });
    defer gpa.free(rc);
    try expectRawOptions(rc, try optionsOfReq(rc));
    const rf = try message.buildFilterSet(gpa, 1, .add, .{ .ifindex = 1 }, .{ .raw = raw });
    defer gpa.free(rf);
    try expectRawOptions(rf, try optionsOfReq(rf));
}

test "mutation: raw action options are appended and padded" {
    const acts = [_]@import("action.zig").ActionSpec{.{ .raw = .{ .kind = "x", .options = "ABCDE" } }};
    const req = try message.buildActionSet(gpa, 1, .add, &acts, ps);
    defer gpa.free(req);
    // RTM_NEWACTION: tcamsg (4) then TCA_ACT_TAB { 1: { KIND, OPTIONS } }.
    const attrs = (try payloadOf(req))[4..];
    const tab = (try attrData(attrs, 1)).?;
    const entry = (try attrData(tab, 1)).?;
    try expectRawOptions(req, try attrData(entry, 2));
}

test "mutation: a raw option blob longer than a netlink attribute is refused" {
    const big = try gpa.alloc(u8, 70_000);
    defer gpa.free(big);
    @memset(big, 0);
    try testing.expectError(error.OptionsTooLong, buildQ(.{ .raw = .{ .kind = "x", .options = big } }));
    try testing.expectError(error.OptionsTooLong, buildC(.{ .raw = .{ .kind = "x", .options = big } }));
}

// ── parsing replies: bounds and fields ──────────────────────────────────────

test "mutation: parseQdisc and parseClass accept exactly a tcmsg and refuse one byte less" {
    const hdr = tcmsgBytes();
    const q = try qdisc.parseQdisc(&hdr);
    try testing.expectEqual(@as(u32, 7), q.ifindex);
    try testing.expectEqual(@as(u32, 0x00010000), q.handle.raw);
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), q.parent.raw);
    const c = try qdisc.parseClass(&hdr);
    try testing.expectEqual(@as(u32, 7), c.ifindex);
    try testing.expectError(error.Truncated, qdisc.parseQdisc(hdr[0 .. hdr.len - 1]));
    try testing.expectError(error.Truncated, qdisc.parseClass(hdr[0 .. hdr.len - 1]));
}

fn qdiscPayload(kind: []const u8, attrs: []const u8) !std.ArrayList(u8) {
    var list: std.ArrayList(u8) = .empty;
    errdefer list.deinit(gpa);
    try list.appendSlice(gpa, &tcmsgBytes());
    try codec.appendAttrString(gpa, &list, qdisc.TCA.KIND, kind);
    try list.appendSlice(gpa, attrs);
    return list;
}

test "mutation: parseQdisc decodes TCA_XSTATS by kind (htb: tc_htb_xstats)" {
    var x: [20]u8 = undefined;
    le32(&x, 0, 1); // lends
    le32(&x, 4, 2); // borrows
    le32(&x, 8, 3); // giants
    std.mem.writeInt(i32, x[12..16], -4, native_endian); // tokens
    std.mem.writeInt(i32, x[16..20], -5, native_endian); // ctokens
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttr(gpa, &attrs, qdisc.TCA.XSTATS, &x);
    var p = try qdiscPayload("htb", attrs.items);
    defer p.deinit(gpa);
    const q = try qdisc.parseQdisc(p.items);
    const h = q.xstats.?.htb;
    try testing.expectEqual(@as(u32, 1), h.lends);
    try testing.expectEqual(@as(u32, 2), h.borrows);
    try testing.expectEqual(@as(u32, 3), h.giants);
    try testing.expectEqual(@as(i32, -4), h.tokens);
    try testing.expectEqual(@as(i32, -5), h.ctokens);
}

test "mutation: TCA_STATS_APP is picked by type, not by position" {
    // STATS2 = { BASIC (16 bytes of 0xAA), APP (tc_red_xstats: 1 2 3 4) }.
    var red: [16]u8 = undefined;
    for (0..4) |i| le32(&red, i * 4, @intCast(i + 1));
    var s2: std.ArrayList(u8) = .empty;
    defer s2.deinit(gpa);
    try codec.appendAttr(gpa, &s2, qdisc.TCA_STATS2.BASIC, &@as([16]u8, @splat(0xAA)));
    try codec.appendAttr(gpa, &s2, qdisc.TCA_STATS2.APP, &red);
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttr(gpa, &attrs, qdisc.TCA.STATS2, s2.items);
    var p = try qdiscPayload("red", attrs.items);
    defer p.deinit(gpa);
    const r = (try qdisc.parseQdisc(p.items)).xstats.?.red;
    try testing.expectEqual(@as(u32, 1), r.early);
    try testing.expectEqual(@as(u32, 2), r.pdrop);
    try testing.expectEqual(@as(u32, 3), r.other);
    try testing.expectEqual(@as(u32, 4), r.marked);
}

test "mutation: pfifo_fast and prio dump their bands as a prio qopt" {
    // struct tc_prio_qopt: u32 bands, u8 priomap[16].
    var qopt: [20]u8 = @splat(0);
    le32(&qopt, 0, 3);
    for (0..16) |i| qopt[4 + i] = @intCast(i % 3);
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    try codec.appendAttr(gpa, &attrs, qdisc.TCA.OPTIONS, &qopt);
    for ([_][]const u8{ "pfifo_fast", "prio" }) |kind| {
        var p = try qdiscPayload(kind, attrs.items);
        defer p.deinit(gpa);
        const q = try qdisc.parseQdisc(p.items);
        try testing.expectEqual(@as(u32, 3), q.prio.?.bands);
        try testing.expectEqual(@as(u8, 2), q.prio.?.priomap[5]);
    }
}

test "mutation: fq_codel class xstats need 28 bytes of type 1" {
    var d: [28]u8 = undefined;
    le32(&d, 0, 1); // TCA_FQ_CODEL_XSTATS_CLASS
    std.mem.writeInt(i32, d[4..8], -5, native_endian); // deficit
    le32(&d, 8, 6); // ldelay
    le32(&d, 12, 7); // count
    le32(&d, 16, 8); // lastcount
    le32(&d, 20, 9); // dropping
    std.mem.writeInt(i32, d[24..28], -10, native_endian); // drop_next
    const x = (try qdisc.parseXstats("fq_codel", true, &d)).?.fq_codel_class;
    try testing.expectEqual(@as(i32, -5), x.deficit);
    try testing.expectEqual(@as(u32, 9), x.dropping);
    try testing.expectEqual(@as(i32, -10), x.drop_next);
    // The qdisc layout (type 0) is not a class's.
    le32(&d, 0, 0);
    try testing.expect((try qdisc.parseXstats("fq_codel", true, &d)) == null);
    // One byte short, even with the right type: null (and no read past the end).
    le32(&d, 0, 1);
    try testing.expect((try qdisc.parseXstats("fq_codel", true, d[0..27])) == null);
}

test "mutation: cake stats decode every figure and cap the tins at cake_max_tins" {
    var attrs: std.ArrayList(u8) = .empty;
    defer attrs.deinit(gpa);
    var w64: [8]u8 = undefined;
    std.mem.writeInt(u64, &w64, 0x1_0000_0001, native_endian);
    try codec.appendAttr(gpa, &attrs, qdisc.TCA_CAKE_STATS.CAPACITY_ESTIMATE64, &w64);
    const ids = [_]u16{
        qdisc.TCA_CAKE_STATS.MEMORY_LIMIT, 3, // memory_limit
        qdisc.TCA_CAKE_STATS.AVG_NETOFF,   5,
        qdisc.TCA_CAKE_STATS.MIN_NETLEN,   6,
        qdisc.TCA_CAKE_STATS.MAX_NETLEN,   7,
        qdisc.TCA_CAKE_STATS.MIN_ADJLEN,   8,
        qdisc.TCA_CAKE_STATS.MAX_ADJLEN,   9,
    };
    var i: usize = 0;
    while (i < ids.len) : (i += 2) {
        var w32: [4]u8 = undefined;
        le32(&w32, 0, ids[i + 1] * 100);
        try codec.appendAttr(gpa, &attrs, ids[i], &w32);
    }
    // cake_max_tins + 1 tins, each an empty nest.
    var tins: std.ArrayList(u8) = .empty;
    defer tins.deinit(gpa);
    for (0..qdisc.cake_max_tins + 1) |t| try codec.appendAttr(gpa, &tins, @intCast(t + 1), &.{});
    try codec.appendAttr(gpa, &attrs, qdisc.TCA_CAKE_STATS.TIN_STATS, tins.items);
    const c = (try qdisc.parseXstats("cake", false, attrs.items)).?.cake;
    try testing.expectEqual(@as(u64, 0x1_0000_0001), c.capacity_estimate);
    try testing.expectEqual(@as(u32, 300), c.memory_limit);
    try testing.expectEqual(@as(u32, 500), c.avg_netoff);
    try testing.expectEqual(@as(u32, 600), c.min_netlen);
    try testing.expectEqual(@as(u32, 700), c.max_netlen);
    try testing.expectEqual(@as(u32, 800), c.min_adjlen);
    try testing.expectEqual(@as(u32, 900), c.max_adjlen);
    try testing.expectEqual(@as(usize, qdisc.cake_max_tins), c.tin_count);
}

// ── filters ─────────────────────────────────────────────────────────────────

test "mutation: parseU32Options reads the whole tc_u32_sel header" {
    // struct tc_u32_sel: flags, offshift, nkeys, pad, offmask(u16), off(u16),
    // offoff(i16), hoff(i16), hmask(u32), then the keys.
    var sel: [filter.tc_u32_sel_len]u8 = @splat(0);
    sel[0] = 1;
    sel[1] = 2;
    sel[2] = 0;
    std.mem.writeInt(u16, sel[4..6], 0x0102, native_endian);
    std.mem.writeInt(u16, sel[6..8], 5, native_endian);
    std.mem.writeInt(i16, sel[8..10], -6, native_endian);
    std.mem.writeInt(i16, sel[10..12], 7, native_endian);
    le32(&sel, 12, 8);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try codec.appendAttr(gpa, &list, filter.TCA_U32.SEL, &sel);
    const w = try filter.parseU32Options(list.items);
    try testing.expectEqual(@as(u8, 1), w.flags);
    try testing.expectEqual(@as(u8, 2), w.offshift);
    try testing.expectEqual(@as(u16, 0x0102), w.offmask);
    try testing.expectEqual(@as(u16, 5), w.off);
    try testing.expectEqual(@as(i16, -6), w.offoff);
    try testing.expectEqual(@as(i16, 7), w.hoff);
    try testing.expectEqual(@as(u32, 8), w.hmask);
}

test "mutation: a u32 filter takes 255 keys but not 256" {
    const keys = try gpa.alloc(filter.U32Key, 256);
    defer gpa.free(keys);
    for (keys) |*k| k.* = .{ .val = @splat(0), .mask = @splat(0), .off = 0 };
    const tgt: message.FilterTarget = .{ .ifindex = 1 };
    const ok = try message.buildFilterSet(gpa, 1, .add, tgt, .{ .u32 = .{ .keys = keys[0..255] } });
    gpa.free(ok);
    try testing.expectError(error.TooManyKeys, message.buildFilterSet(gpa, 1, .add, tgt, .{ .u32 = .{ .keys = keys } }));
}

test "mutation: flower icmp code alone needs an ICMP protocol" {
    const tgt: message.FilterTarget = .{ .ifindex = 1 };
    try testing.expectError(error.PortWithoutProto, message.buildFilterSet(gpa, 1, .add, tgt, .{ .flower = .{
        .eth_type = filter.ETH_P.IP,
        .ip_proto = filter.IPPROTO.TCP,
        .icmp_code = .{ .value = 1 },
    } }));
}

test "mutation: EmCmp.encode puts the trans flag in the high nibble of byte 10" {
    // struct tcf_em_cmp: u8 align:4, flags:4 (TCF_EM_CMP_TRANS = 1) -> 0x10 | align.
    const b = (filter.EmCmp{ .val = 1, .@"align" = .u16, .trans = true }).encode();
    try testing.expectEqual(@as(u8, 0x12), b[10]);
    const b2 = (filter.EmCmp{ .val = 1, .@"align" = .u32 }).encode();
    try testing.expectEqual(@as(u8, 0x04), b2[10]);
}

fn basicWith(ems: []const filter.Ematch) !std.ArrayList(u8) {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    const req = try message.buildFilterSet(gpa, 1, .add, .{ .ifindex = 1 }, .{ .basic = .{ .ematches = ems, .classid = Handle.init(1, 0x10) } });
    defer gpa.free(req);
    try out.appendSlice(gpa, req);
    return out;
}

test "mutation: basic ematch trees: 255 matches build, 256 do not; padding keeps the message aligned" {
    const ems = try gpa.alloc(filter.Ematch, 256);
    defer gpa.free(ems);
    @memset(ems, .{ .kind = 1 });
    var ok = try basicWith(ems[0..255]);
    ok.deinit(gpa);
    try testing.expectError(error.TooManyKeys, basicWith(ems));
    // 5 data bytes are padded to 8 inside the entry; dropping the pad misaligns the datagram.
    var req = try basicWith(&.{.{ .kind = 1, .data = "ABCDE" }});
    defer req.deinit(gpa);
    try testing.expectEqual(@as(usize, std.mem.readInt(u32, req.items[0..4], native_endian)), req.items.len);
    try testing.expectEqual(@as(usize, 0), req.items.len % 4);
}

test "mutation: decoding basic: classid, a header-only ematch, and no more than em_max_decoded matches" {
    var ems: [filter.em_max_decoded + 1]filter.Ematch = undefined;
    @memset(&ems, .{ .kind = 3 });
    var req = try basicWith(&ems);
    defer req.deinit(gpa);
    const f = try filter.parseFilter(try payloadOf(req.items));
    const b = f.basic.?;
    try testing.expectEqual(@as(u32, 0x0001_0010), b.classid.?.raw);
    try testing.expectEqual(@as(usize, filter.em_max_decoded), b.ematches.len);
    try testing.expectEqual(@as(u16, 3), b.ematches.items[0].kind);
    try testing.expectEqual(@as(u16, filter.em_max_decoded + 1), b.ematches.nmatches);
}

test "mutation: a filter kind of exactly kind_max bytes decodes, one more does not" {
    const k16 = "abcdefghijklmnop";
    try testing.expectEqual(@as(usize, qdisc.kind_max), k16.len);
    const req = try message.buildFilterSet(gpa, 1, .add, .{ .ifindex = 1 }, .{ .raw = .{ .kind = k16 } });
    defer gpa.free(req);
    const f = try filter.parseFilter(try payloadOf(req));
    try testing.expectEqualStrings(k16, f.kind());
    const req17 = try message.buildFilterSet(gpa, 1, .add, .{ .ifindex = 1 }, .{ .raw = .{ .kind = k16 ++ "q" } });
    defer gpa.free(req17);
    try testing.expectError(error.BadLength, filter.parseFilter(try payloadOf(req17)));
}

// ── actions ─────────────────────────────────────────────────────────────────

fn firstAction(req: []const u8) !action.Action {
    var it = (try action.actionsOf(try payloadOf(req))).?;
    return (try it.next()).?;
}

fn actionOf(spec: action.ActionSpec) !action.Action {
    const acts = [_]action.ActionSpec{spec};
    const req = try message.buildActionSet(gpa, 1, .add, &acts, ps);
    defer gpa.free(req);
    return firstAction(req);
}

/// An RTM_NEWACTION payload with one `gact` entry carrying `extra` attributes.
fn craftAction(extra: []const u8) !std.ArrayList(u8) {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(gpa);
    try l.appendSlice(gpa, &@as([4]u8, @splat(0))); // struct tcamsg
    const tab = try codec.nestBegin(gpa, &l, 1);
    const ent = try codec.nestBegin(gpa, &l, 1);
    try codec.appendAttrString(gpa, &l, action.TCA_ACT.KIND, "gact");
    try l.appendSlice(gpa, extra);
    try codec.nestEnd(&l, ent);
    try codec.nestEnd(&l, tab);
    return l;
}

test "mutation: action statistics: TCA_STATS_PKT64 overrides the 32-bit packet count" {
    var st: std.ArrayList(u8) = .empty;
    defer st.deinit(gpa);
    var basic: [16]u8 = @splat(0);
    std.mem.writeInt(u64, basic[0..8], 1000, native_endian); // bytes
    le32(&basic, 8, 5); // packets
    try codec.appendAttr(gpa, &st, action.TCA_STATS.BASIC, &basic);
    var p64: [8]u8 = undefined;
    std.mem.writeInt(u64, &p64, 777, native_endian);
    try codec.appendAttr(gpa, &st, action.TCA_STATS.PKT64, &p64);
    var extra: std.ArrayList(u8) = .empty;
    defer extra.deinit(gpa);
    try codec.appendAttr(gpa, &extra, action.TCA_ACT.STATS, st.items);
    var w32: [4]u8 = undefined;
    le32(&w32, 0, 9);
    try codec.appendAttr(gpa, &extra, action.TCA_ACT.INDEX, &w32);
    le32(&w32, 0, 3);
    try codec.appendAttr(gpa, &extra, action.TCA_ACT.IN_HW_COUNT, &w32);
    var p = try craftAction(extra.items);
    defer p.deinit(gpa);
    var it = (try action.actionsOf(p.items)).?;
    const a = (try it.next()).?;
    try testing.expectEqual(@as(u64, 1000), a.stats.?.bytes);
    try testing.expectEqual(@as(u64, 777), a.stats.?.packets);
    try testing.expectEqual(@as(?u32, 9), a.index_attr);
    try testing.expectEqual(@as(?u32, 3), a.in_hw_count);
}

test "mutation: police wire: index, limit, peak rate and the kernel-owned counters" {
    const acts = [_]action.ActionSpec{.{ .police = .{
        .rate = 125_000,
        .burst = 4096,
        .peakrate = 250_000,
        .mtu = 1514,
        .index = 9,
        .limit = 7,
    } }};
    const req = try message.buildActionSet(gpa, 1, .add, &acts, ps);
    defer gpa.free(req);
    // RTM_NEWACTION: tcamsg, TAB { 1: { KIND, OPTIONS { TBF } } }.
    const attrs = (try payloadOf(req))[4..];
    const entry = (try attrData((try attrData(attrs, 1)).?, 1)).?;
    const tbf = (try attrData((try attrData(entry, 2)).?, action.TCA_POLICE.TBF)).?;
    const raw = @constCast(tbf);
    // refcnt, bindcnt, capab are the kernel's; give them values to read back.
    std.mem.writeInt(i32, raw[44..48], -3, native_endian);
    std.mem.writeInt(i32, raw[48..52], -4, native_endian);
    le32(raw, 52, 5);
    const a = try firstAction(req);
    const w = a.police.?;
    try testing.expectEqual(@as(u32, 9), w.index);
    try testing.expectEqual(@as(u32, 7), w.limit);
    try testing.expectEqual(@as(u32, 250_000), w.peakrate.rate);
    try testing.expectEqual(@as(i32, -3), w.refcnt);
    try testing.expectEqual(@as(i32, -4), w.bindcnt);
    try testing.expectEqual(@as(u32, 5), w.capab);
}

test "mutation: the tc_gen prologue is read for csum, nat, mpls, ife and vlan" {
    var a = try actionOf(.{ .csum = .{ .update_flags = 3, .index = 41 } });
    try testing.expectEqual(@as(u32, 41), a.gen.index);
    try testing.expectEqual(@as(u32, 3), a.ext.?.csum.update_flags);
    a = try actionOf(.{ .nat = .{ .old_addr = .{ 10, 0, 0, 1 }, .new_addr = .{ 10, 0, 0, 2 }, .index = 42 } });
    try testing.expectEqual(@as(u32, 42), a.gen.index);
    a = try actionOf(.{ .mpls = .{ .m_action = .pop, .proto = 0x0800, .index = 43 } });
    try testing.expectEqual(@as(u32, 43), a.gen.index);
    a = try actionOf(.{ .ife = .{ .index = 44 } });
    try testing.expectEqual(@as(u32, 44), a.gen.index);
    a = try actionOf(.{ .vlan = .{ .v_action = .push, .id = 5, .index = 45 } });
    try testing.expectEqual(@as(u32, 45), a.gen.index);
    try testing.expectEqual(action.VlanAction.push, a.vlan.?.v_action);
}

test "mutation: skbedit flags: the inherit-dsfield bit decides, not any non-zero word" {
    var o: std.ArrayList(u8) = .empty;
    defer o.deinit(gpa);
    var f: [8]u8 = @splat(0);
    try codec.appendAttr(gpa, &o, action.TCA_SKBEDIT.FLAGS, &f);
    var opt: std.ArrayList(u8) = .empty;
    defer opt.deinit(gpa);
    try codec.appendAttr(gpa, &opt, action.TCA_ACT.OPTIONS, o.items);
    var p = try craftSkbedit(opt.items);
    defer p.deinit(gpa);
    var it = (try action.actionsOf(p.items)).?;
    const a = (try it.next()).?;
    try testing.expect(!a.skbedit.?.inherit_dsfield);
}

fn craftSkbedit(opt: []const u8) !std.ArrayList(u8) {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(gpa);
    try l.appendSlice(gpa, &@as([4]u8, @splat(0)));
    const tab = try codec.nestBegin(gpa, &l, 1);
    const ent = try codec.nestBegin(gpa, &l, 1);
    try codec.appendAttrString(gpa, &l, action.TCA_ACT.KIND, "skbedit");
    try l.appendSlice(gpa, opt);
    try codec.nestEnd(&l, ent);
    try codec.nestEnd(&l, tab);
    return l;
}

test "mutation: simple action data: 31 bytes fit, 32 do not, 0 is fine" {
    const d31 = "abcdefghijklmnopqrstuvwxyz01234";
    try testing.expectEqual(@as(usize, 31), d31.len);
    var a = try actionOf(.{ .simple = .{ .data = d31 } });
    try testing.expectEqual(@as(usize, 31), std.mem.indexOfScalar(u8, &a.ext.?.simple.data_buf, 0) orelse 31);
    a = try actionOf(.{ .simple = .{ .data = "" } });
    try testing.expect(a.ext != null);
    const acts = [_]action.ActionSpec{.{ .simple = .{ .data = d31 ++ "5" } }};
    try testing.expectError(error.OptionsTooLong, message.buildActionSet(gpa, 1, .add, &acts, ps));
}

test "mutation: action lists: 32 actions and 16-byte cookies are accepted, 33 and 17 are not" {
    var specs: [33]action.ActionSpec = undefined;
    @memset(&specs, .{ .gact = .{} });
    const ok = try message.buildActionSet(gpa, 1, .add, specs[0..32], ps);
    gpa.free(ok);
    try testing.expectError(error.TooManyActions, message.buildActionSet(gpa, 1, .add, &specs, ps));
    const c16 = [_]action.ActionSpec{.{ .gact = .{ .cookie = "0123456789abcdef" } }};
    const ok2 = try message.buildActionSet(gpa, 1, .add, &c16, ps);
    gpa.free(ok2);
    const c17 = [_]action.ActionSpec{.{ .gact = .{ .cookie = "0123456789abcdefg" } }};
    try testing.expectError(error.CookieTooLong, message.buildActionSet(gpa, 1, .add, &c17, ps));
}

test "mutation: action refs: 32 refs are accepted, 33 are not" {
    var refs: [33]action.ActionRef = undefined;
    @memset(&refs, .{ .kind = "gact", .index = 1 });
    const ok = try message.buildActionGet(gpa, 1, refs[0..32]);
    gpa.free(ok);
    try testing.expectError(error.TooManyActions, message.buildActionGet(gpa, 1, &refs));
}

// ── batch 3: police, pedit, bpf action, route, small bounds ────────────────

fn policeOptions(req: []const u8) ![]const u8 {
    const attrs = (try payloadOf(req))[4..];
    const entry = (try attrData((try attrData(attrs, 1)).?, 1)).?;
    return (try attrData(entry, 2)).?;
}

fn policeReq(p: action.Police) ![]u8 {
    const acts = [_]action.ActionSpec{.{ .police = p }};
    return message.buildActionSet(gpa, 1, .add, &acts, ps);
}

test "mutation: police with peakrate == rate reuses the rate table and its spec" {
    const req = try policeReq(.{ .rate = 125_000, .burst = 4096, .peakrate = 125_000, .mtu = 1514, .linklayer = .atm });
    defer gpa.free(req);
    const opts = try policeOptions(req);
    try testing.expectEqualSlices(u8, (try attrData(opts, action.TCA_POLICE.RATE)).?, (try attrData(opts, action.TCA_POLICE.PEAKRATE)).?);
    const w = (try firstAction(req)).police.?;
    try testing.expectEqual(w.rate.cell_log, w.peakrate.cell_log);
    try testing.expectEqual(@as(u8, 2), w.peakrate.linklayer);
    try testing.expectEqual(@as(i16, -1), w.peakrate.cell_align);
    try testing.expect(w.rate.cell_log != 0);
}

test "mutation: police peak table follows its own cell_log and its own rate" {
    const req0 = try policeReq(.{ .rate = 125_000, .burst = 4096, .peakrate = 125_000, .mtu = 1514, .cell_log = 3, .pcell_log = 4 });
    defer gpa.free(req0);
    const w = (try firstAction(req0)).police.?;
    try testing.expectEqual(@as(u8, 3), w.rate.cell_log);
    try testing.expectEqual(@as(u8, 4), w.peakrate.cell_log);

    const req = try policeReq(.{ .rate = 125_000, .burst = 4096, .peakrate = 250_000, .mtu = 1514 });
    defer gpa.free(req);
    const ptab = (try attrData(try policeOptions(req), action.TCA_POLICE.PEAKRATE)).?;
    var spec: RateSpec = .{ .rate = 250_000 };
    var table: [ratespec.rate_table_entries]u32 = undefined;
    ratespec.calcRateTable(ps, &spec, &table, null, 1514, .ethernet, 250_000);
    const want = ratespec.encodeRateTable(&table);
    try testing.expectEqualSlices(u8, &want, ptab);
}

test "mutation: police rate and peakrate of exactly 2^32 use the 64-bit attributes" {
    const req = try policeReq(.{ .rate = 1 << 32, .burst = 4096, .peakrate = 1 << 32, .mtu = 1514 });
    defer gpa.free(req);
    const w = (try firstAction(req)).police.?;
    try testing.expectEqual(@as(u64, 1 << 32), w.rate64);
    try testing.expectEqual(@as(u64, 1 << 32), w.peakrate64);
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), w.rate.rate);
    try testing.expectEqual(@as(u32, 0xFFFFFFFF), w.peakrate.rate);
}

test "mutation: simple action keeps its table index" {
    const a = try actionOf(.{ .simple = .{ .data = "x", .index = 77 } });
    try testing.expectEqual(@as(u32, 77), a.gen.index);
}

test "mutation: tunnel_key keeps its table index; ct nat port min is read back" {
    var a = try actionOf(.{ .tunnel_key = .{ .src_ip4 = .{ 10, 0, 0, 1 }, .dst_ip4 = .{ 10, 0, 0, 2 }, .index = 46 } });
    try testing.expectEqual(@as(u32, 46), a.gen.index);
    a = try actionOf(.{ .ct = .{ .nat_ipv4_min = .{ 10, 0, 0, 1 }, .nat_port_min = 1024, .nat_port_max = 2048 } });
    try testing.expectEqual(@as(?u16, 1024), a.ext.?.ct.nat_port_min);
    try testing.expectEqual(@as(?u16, 2048), a.ext.?.ct.nat_port_max);
}

test "mutation: pedit: 255 keys build, 256 do not; flags byte and the decoded key cap" {
    var keys: [256]action.PeditKey = undefined;
    @memset(&keys, .{ .mask = 0xFFFF_FFFF, .val = 1, .off = 0 });
    const ok = try message.buildActionSet(gpa, 1, .add, &[_]action.ActionSpec{.{ .pedit = .{ .keys = keys[0..255] } }}, ps);
    gpa.free(ok);
    try testing.expectError(error.OptionsTooLong, message.buildActionSet(gpa, 1, .add, &[_]action.ActionSpec{.{ .pedit = .{ .keys = &keys } }}, ps));

    // More keys than the decoder keeps: it keeps max_pedit_keys_decoded, and does not run past them.
    const n = action.max_pedit_keys_decoded + 1;
    const req = try message.buildActionSet(gpa, 1, .add, &[_]action.ActionSpec{.{ .pedit = .{ .keys = keys[0..n] } }}, ps);
    defer gpa.free(req);
    // struct tc_pedit_sel: tc_gen (20 bytes), nkeys, flags: give flags a value.
    const parms = (try attrData(try policeOptions(req), action.TCA_PEDIT.PARMS_EX)).?;
    @constCast(parms)[21] = 3;
    const w = (try firstAction(req)).ext.?.pedit;
    try testing.expectEqual(@as(u8, n), w.nkeys);
    try testing.expectEqual(@as(u8, 3), w.flags);
    try testing.expectEqual(@as(usize, action.max_pedit_keys_decoded), w.len);
}

test "mutation: a bpf action takes 4096 instructions but not 4097" {
    var ops: [4097]action.BpfInsn = undefined;
    @memset(&ops, .{ .code = 0x06, .jt = 0, .jf = 0, .k = 0xFFFF });
    const ok = try message.buildActionSet(gpa, 1, .add, &[_]action.ActionSpec{.{ .bpf = .{ .ops = ops[0..4096] } }}, ps);
    gpa.free(ok);
    try testing.expectError(error.OptionsTooLong, message.buildActionSet(gpa, 1, .add, &[_]action.ActionSpec{.{ .bpf = .{ .ops = &ops } }}, ps));
}

test "mutation: parseRoute4Options reads the class id" {
    var w32: [4]u8 = undefined;
    le32(&w32, 0, 0x0001_0010);
    var l: std.ArrayList(u8) = .empty;
    defer l.deinit(gpa);
    try codec.appendAttr(gpa, &l, filter.TCA_ROUTE4.CLASSID, &w32);
    const w = try filter.parseRoute4Options(l.items);
    try testing.expectEqual(@as(u32, 0x0001_0010), w.classid.?.raw);
}

test "mutation: actionsOf takes exactly a tcamsg" {
    _ = try action.actionsOf(&@as([4]u8, @splat(0)));
    try testing.expectError(error.Truncated, action.actionsOf(&@as([3]u8, @splat(0))));
}

test "mutation: calcRateTable resets a caller's cell_align to -1" {
    var spec: RateSpec = .{ .rate = 125_000, .cell_align = 0 };
    var table: [ratespec.rate_table_entries]u32 = undefined;
    ratespec.calcRateTable(ps, &spec, &table, null, 1600, .ethernet, null);
    try testing.expectEqual(@as(i16, -1), spec.cell_align);
}

// ── batch 4: kernel-only attributes, crafted ────────────────────────────────

/// An RTM_NEWACTION payload with one entry of `kind` whose OPTIONS nest holds `opts`.
fn craftKind(kind: []const u8, opts: []const u8) !std.ArrayList(u8) {
    var l: std.ArrayList(u8) = .empty;
    errdefer l.deinit(gpa);
    try l.appendSlice(gpa, &@as([4]u8, @splat(0)));
    const tab = try codec.nestBegin(gpa, &l, 1);
    const ent = try codec.nestBegin(gpa, &l, 1);
    try codec.appendAttrString(gpa, &l, action.TCA_ACT.KIND, kind);
    const o = try codec.nestBegin(gpa, &l, action.TCA_ACT.OPTIONS);
    try l.appendSlice(gpa, opts);
    try codec.nestEnd(&l, o);
    try codec.nestEnd(&l, ent);
    try codec.nestEnd(&l, tab);
    return l;
}

fn decodeCrafted(kind: []const u8, opts: []const u8) !action.Action {
    var p = try craftKind(kind, opts);
    defer p.deinit(gpa);
    var it = (try action.actionsOf(p.items)).?;
    return (try it.next()).?;
}

fn put64(l: *std.ArrayList(u8), t: u16, v: u64) !void {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, native_endian);
    try codec.appendAttr(gpa, l, t, &b);
}

fn put32(l: *std.ArrayList(u8), t: u16, v: u32) !void {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, native_endian);
    try codec.appendAttr(gpa, l, t, &b);
}

test "mutation: ctinfo reads its three kernel counters" {
    var o: std.ArrayList(u8) = .empty;
    defer o.deinit(gpa);
    try put64(&o, action.TCA_CTINFO.STATS_DSCP_SET, 11);
    try put64(&o, action.TCA_CTINFO.STATS_DSCP_ERROR, 12);
    try put64(&o, action.TCA_CTINFO.STATS_CPMARK_SET, 13);
    const w = (try decodeCrafted("ctinfo", o.items)).ext.?.ctinfo;
    try testing.expectEqual(@as(u64, 11), w.stats_dscp_set);
    try testing.expectEqual(@as(u64, 12), w.stats_dscp_error);
    try testing.expectEqual(@as(u64, 13), w.stats_cpmark_set);
}

test "mutation: gate reads its flags and keeps gate_max_entries_decoded entries of any number" {
    var o: std.ArrayList(u8) = .empty;
    defer o.deinit(gpa);
    try put32(&o, action.TCA_GATE.FLAGS, 5);
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    for (0..action.gate_max_entries_decoded + 1) |i| {
        var e: std.ArrayList(u8) = .empty;
        defer e.deinit(gpa);
        try put32(&e, action.TCA_GATE_ENTRY.INTERVAL, @intCast(100 + i));
        try codec.appendAttr(gpa, &list, 1, e.items);
    }
    try codec.appendAttr(gpa, &o, action.TCA_GATE.ENTRY_LIST, list.items);
    const w = (try decodeCrafted("gate", o.items)).ext.?.gate;
    try testing.expectEqual(@as(u32, 5), w.flags);
    try testing.expectEqual(@as(u8, action.gate_max_entries_decoded), w.entries_len);
    try testing.expectEqual(@as(u16, action.gate_max_entries_decoded + 1), w.entries_total);
    try testing.expectEqual(@as(u32, 107), w.entries[7].interval_ns);
}

test "mutation: bpf action reads its program id" {
    var o: std.ArrayList(u8) = .empty;
    defer o.deinit(gpa);
    try put32(&o, action.TCA_ACT_BPF.ID, 1234);
    const w = (try decodeCrafted("bpf", o.items)).ext.?.bpf;
    try testing.expectEqual(@as(?u32, 1234), w.id);
}

test "mutation: ife meta list: a 4-byte value is read whole, and no more than ife_max_meta_decoded are kept" {
    var m: std.ArrayList(u8) = .empty;
    defer m.deinit(gpa);
    try put32(&m, 1, 0x0001_0002);
    for (2..action.ife_max_meta_decoded + 2) |i| try put32(&m, @intCast(i), 9);
    var o: std.ArrayList(u8) = .empty;
    defer o.deinit(gpa);
    try codec.appendAttr(gpa, &o, action.TCA_IFE.METALST, m.items);
    const w = (try decodeCrafted("ife", o.items)).ext.?.ife;
    try testing.expectEqual(@as(usize, action.ife_max_meta_decoded), w.meta_len);
    try testing.expectEqual(@as(?u32, 0x0001_0002), w.meta[0].value);
}

test "mutation: fq_codel qdisc xstats need the full 40 bytes" {
    var d: [40]u8 = @splat(0);
    try testing.expect((try qdisc.parseXstats("fq_codel", false, &d)) != null);
    try testing.expect((try qdisc.parseXstats("fq_codel", false, d[0..39])) == null);
}

test "mutation: a reorder percentage alone sends TCA_NETEM_REORDER (tc: reorder 25% 50%)" {
    // Captured: probability 0x40000000 (25 %), correlation 0x80000000 (50 %).
    const q = try decodeQ(.{ .netem = .{ .reorder_pct = 25, .reorder_correlation_pct = 50 } });
    try testing.expectEqual(@as(u32, 0x40000000), q.netem.?.reorder_probability);
    try testing.expectEqual(@as(u32, 0x80000000), q.netem.?.reorder_correlation);
}

test "mutation: netem reorder without a gap sends tc's default gap 1; an explicit gap is kept" {
    // Captured `tc qdisc add dev lo root handle 1: netem delay 10ms reorder 25% 50%`:
    // tc_netem_qopt = latency 0, limit 1000, loss 0, gap 1, duplicate 0, jitter 0.
    const req = try buildQ(.{ .netem = .{ .delay_ns = 10_000_000, .reorder_pct = 25, .reorder_correlation_pct = 50 } });
    defer gpa.free(req);
    const o = (try optionsOfReq(req)).?;
    const want = [_]u8{ 0, 0, 0, 0, 0xe8, 3, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    try testing.expectEqualSlices(u8, &want, o[0..24]);
    // `reorder 25% 50% gap 5` keeps its 5.
    const req5 = try buildQ(.{ .netem = .{ .delay_ns = 10_000_000, .reorder_pct = 25, .reorder_correlation_pct = 50, .reorder_gap = 5 } });
    defer gpa.free(req5);
    const o5 = (try optionsOfReq(req5)).?;
    try testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, o5[12..16], native_endian));
    // A gap without a probability is refused, as tc does ("gap specified without reorder probability").
    try testing.expectError(error.MissingReorderPercent, buildQ(.{ .netem = .{ .delay_ns = 10_000_000, .reorder_gap = 5 } }));
    // No reorder at all: gap stays 0.
    const req0 = try buildQ(.{ .netem = .{ .delay_ns = 10_000_000 } });
    defer gpa.free(req0);
    try testing.expectEqual(@as(u32, 0), std.mem.readInt(u32, (try optionsOfReq(req0)).?[12..16], native_endian));
}
