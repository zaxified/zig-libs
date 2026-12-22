// SPDX-License-Identifier: MIT
//! psched clock parameters, `struct tc_ratespec` and the classic **rate
//! table** computation shared by the shaping qdiscs (htb, tbf).
//!
//! Rate-limited qdiscs do not carry a rate in bytes/s alone: alongside it
//! they carry a 256-entry lookup table mapping a packet size (in `1 <<
//! cell_log` byte cells) to the time it takes to transmit at that rate,
//! expressed in **psched ticks**. Kernels since v3.8 no longer use the table
//! for lookups, but `tc` still computes and sends it and the kernel still
//! validates its presence, so a byte-compatible client must reproduce it
//! exactly — including iproute2's floating-point rounding.
//!
//! The tick↔microsecond ratio comes from `/proc/net/psched`
//! (`t2us us2t clock_res tfsc`, four hex words). Everything here is a pure
//! function of a `Psched` value so the goldens are host-independent; only
//! `Psched.read` touches the filesystem.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const native_endian = builtin.cpu.arch.endian();

/// `TIME_UNITS_PER_SEC` — iproute2 expresses "time" in microseconds.
pub const time_units_per_sec: f64 = 1_000_000;

/// Link-layer selector; the low 4 bits land in
/// `tc_ratespec.linklayer`.
pub const LinkLayer = enum(u8) {
    unspec = 0,
    ethernet = 1,
    atm = 2,

    /// `TC_LINKLAYER_MASK`.
    pub const mask: u8 = 0x0F;
};

/// ATM SAR constants (`linux/atm.h`) used by the ATM size adjustment.
const atm_cell_payload: u32 = 48;
const atm_cell_size: u32 = 53;

/// The kernel's packet-scheduler clock calibration, as `tc` reads it from
/// `/proc/net/psched`.
///
/// The ticks-per-microsecond ratio is kept as an **exact rational**
/// (`tick_num / tick_den`) rather than a `f64`. iproute2 computes it in
/// floating point — `ceil(1e6 * (size/rate) * tick_in_usec)` — which is
/// evaluated in 80-bit x87 registers on its (still common) i386 builds and in
/// 64-bit SSE registers on x86-64, and those two disagree by one tick on
/// inputs where `size/rate` is not exactly representable (e.g. 984 B at
/// 125000 B/s: 123000 vs 123001). Doing the same arithmetic exactly in
/// integers gives the mathematically correct ceiling, which is what the
/// higher-precision build produces — see SPEC.md.
///
/// * `tick_num`/`tick_den` — how many psched ticks one microsecond is worth;
///   every `*_TIME` field on the wire (htb buffer/cbuffer, tbf buffer/mtu,
///   the rate tables) is in these ticks.
/// * `hz` — the scheduler frequency iproute2 derives from the same file; used
///   only to pick a default burst (`rate / hz + mtu`).
pub const Psched = struct {
    tick_num: u64,
    tick_den: u64,
    hz: u64,

    /// iproute2's fallback when `/proc/net/psched` is missing: one tick per
    /// microsecond, and `hz` falls back to `HZ` (`sysconf(_SC_CLK_TCK)` = 100
    /// on every mainstream Linux build).
    pub const fallback: Psched = .{ .tick_num = 1, .tick_den = 1, .hz = 100 };

    /// Derive the calibration from the four hex words of `/proc/net/psched`.
    /// One microsecond is worth `(t2us / us2t) · (clock_res / 10^6)` ticks,
    /// kept as the fraction `t2us · clock_res / (us2t · 10^6)`. A clock
    /// resolution of exactly one nanosecond is the one special case: there the
    /// ticks-to-microseconds word is not meaningful and the ratio collapses to
    /// `clock_res / 10^6`. The scheduler frequency is the fourth word only on a
    /// microsecond-resolution clock; anywhere else it is the classic 100 Hz.
    pub fn fromFields(t2us_in: u32, us2t: u32, clock_res: u32, tfsc: u32) Psched {
        if (us2t == 0 or clock_res == 0) return fallback;
        var t2us = t2us_in;
        // Nanosecond clock: ignore the advertised ticks-to-microseconds word
        // by making the t2us/us2t quotient exactly one.
        if (clock_res == 1_000_000_000) t2us = us2t;
        if (t2us == 0) return fallback;
        return .{
            // tick_in_usec = (t2us / us2t) * (clock_res / 1e6)
            .tick_num = @as(u64, t2us) * @as(u64, clock_res),
            .tick_den = @as(u64, us2t) * 1_000_000,
            .hz = if (clock_res == 1_000_000) tfsc else 100,
        };
    }

    /// The calibration as iproute2 keeps it, for printing and for the
    /// non-wire `tick2time`/`calcXmitSize` conversions.
    pub fn tickInUsec(ps: Psched) f64 {
        return @as(f64, @floatFromInt(ps.tick_num)) / @as(f64, @floatFromInt(ps.tick_den));
    }

    /// Parse the raw text of `/proc/net/psched` (four whitespace-separated
    /// hex words). Returns null when the file does not have that shape.
    pub fn parse(text: []const u8) ?Psched {
        var words: [4]u32 = undefined;
        var it = std.mem.tokenizeAny(u8, text, " \t\r\n");
        for (&words) |*w| {
            const tok = it.next() orelse return null;
            w.* = std.fmt.parseInt(u32, tok, 16) catch return null;
        }
        return fromFields(words[0], words[1], words[2], words[3]);
    }

    /// Read the live calibration from `/proc/net/psched`, falling back to
    /// `Psched.fallback` when the file is missing or unreadable (a container
    /// with a hidden `/proc`, a non-Linux build). Never fails: an approximate
    /// calibration still produces a working — if not byte-identical to `tc` —
    /// request.
    pub fn read() Psched {
        if (comptime builtin.os.tag != .linux) return fallback;
        var buf: [128]u8 = undefined;
        const rc = linux.open("/proc/net/psched", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return fallback;
        const fd: i32 = @intCast(rc);
        defer _ = linux.close(fd);
        const n = linux.read(fd, &buf, buf.len);
        if (linux.errno(n) != .SUCCESS) return fallback;
        return parse(buf[0..n]) orelse fallback;
    }

    /// Microseconds → psched ticks.
    pub fn time2tick(ps: Psched, time_usec: f64) f64 {
        return time_usec * ps.tickInUsec();
    }

    /// Psched ticks → microseconds.
    pub fn tick2time(ps: Psched, ticks: f64) f64 {
        return ticks / ps.tickInUsec();
    }

    /// Transmit time: the time (in psched ticks) it takes to
    /// send `size` bytes at `rate` bytes/second, **rounded up**, saturating
    /// at `UINT_MAX`.
    ///
    /// ```text
    /// ticks = ceil(1e6 * size/rate * tick_num/tick_den)
    ///       = ceil(size * 1e6 * tick_num / (rate * tick_den))
    /// ```
    ///
    /// evaluated exactly in `u128` (see the `Psched` doc comment for why the
    /// floating-point form is not good enough).
    pub fn calcXmitTime(ps: Psched, rate: u64, size: u64) u32 {
        if (rate == 0) return std.math.maxInt(u32);
        const num = std.math.mul(u128, @as(u128, size), @as(u128, 1_000_000)) catch
            return std.math.maxInt(u32);
        const num2 = std.math.mul(u128, num, @as(u128, ps.tick_num)) catch
            return std.math.maxInt(u32);
        const den = std.math.mul(u128, @as(u128, rate), @as(u128, ps.tick_den)) catch
            return std.math.maxInt(u32);
        if (den == 0) return std.math.maxInt(u32);
        const ticks = std.math.divCeil(u128, num2, den) catch return std.math.maxInt(u32);
        if (ticks > std.math.maxInt(u32)) return std.math.maxInt(u32);
        return @intCast(ticks);
    }

    /// Transmit size, the inverse of `calcXmitTime`: how many bytes fit in
    /// `ticks` at `rate` bytes/second (rounded down). Used when decoding a
    /// dumped buffer/burst back into bytes.
    ///
    /// `rate` and `ticks` come straight off the wire (`TCA_*_RATE64`,
    /// `tc_htb_opt.buffer`, both kernel-controlled), so — unlike its sibling
    /// `calcXmitTime`, which guards every multiply — this used to multiply
    /// them unchecked. `rate * ticks * tick_den` overflows `u128` once
    /// `tick_den` (derived from this host's `/proc/net/psched`) grows past
    /// roughly `2^30`: `std.math.mul` here saturates the SAME way
    /// `calcXmitTime` already does, rather than trapping. F11 in the A1 audit.
    pub fn calcXmitSize(ps: Psched, rate: u64, ticks: u32) u64 {
        if (ps.tick_num == 0) return 0;
        const num = blk: {
            const a = std.math.mul(u128, @as(u128, rate), @as(u128, ticks)) catch
                break :blk std.math.maxInt(u128);
            break :blk std.math.mul(u128, a, @as(u128, ps.tick_den)) catch std.math.maxInt(u128);
        };
        const den = @as(u128, ps.tick_num) * 1_000_000;
        if (den == 0) return 0;
        const bytes = num / den;
        return @intCast(@min(bytes, std.math.maxInt(u64)));
    }
};

/// `struct tc_ratespec` (linux/pkt_sched.h) — 12 bytes, host byte order.
pub const RateSpec = struct {
    /// Packet sizes are looked up in the rate table in `1 << cell_log` byte
    /// cells; `calcRateTable` fills this in.
    cell_log: u8 = 0,
    linklayer: u8 = @backingInt(LinkLayer.ethernet),
    /// Per-packet link overhead in bytes (`tc … overhead N`).
    overhead: u16 = 0,
    /// Always -1 after a table computation (iproute2 sets it unconditionally).
    cell_align: i16 = -1,
    /// Minimum packet unit — sizes below this are billed as `mpu` bytes.
    mpu: u16 = 0,
    /// Rate in **bytes per second**, clamped to `~0U` when the real rate
    /// needs the 64-bit companion attribute.
    rate: u32 = 0,

    pub const wire_len = 12;

    pub fn encode(r: RateSpec) [wire_len]u8 {
        var out: [wire_len]u8 = undefined;
        out[0] = r.cell_log;
        out[1] = r.linklayer;
        std.mem.writeInt(u16, out[2..4], r.overhead, native_endian);
        std.mem.writeInt(i16, out[4..6], r.cell_align, native_endian);
        std.mem.writeInt(u16, out[6..8], r.mpu, native_endian);
        std.mem.writeInt(u32, out[8..12], r.rate, native_endian);
        return out;
    }

    pub fn decode(b: *const [wire_len]u8) RateSpec {
        return .{
            .cell_log = b[0],
            .linklayer = b[1],
            .overhead = std.mem.readInt(u16, b[2..4], native_endian),
            .cell_align = std.mem.readInt(i16, b[4..6], native_endian),
            .mpu = std.mem.readInt(u16, b[6..8], native_endian),
            .rate = std.mem.readInt(u32, b[8..12], native_endian),
        };
    }
};

/// Number of entries in a rate table (`TCA_HTB_RTAB`, `TCA_TBF_RTAB`, …).
pub const rate_table_entries = 256;
/// Wire size of one rate table.
pub const rate_table_len = rate_table_entries * 4;

/// The size the link actually bills for a `size`-byte packet: never less
/// than `mpu`, and on ATM every started 48-byte payload costs a whole
/// 53-byte cell.
fn billedSize(size: u32, mpu: u32, linklayer: LinkLayer) u32 {
    const floored = @max(size, mpu);
    if (linklayer != .atm) return floored;
    // Cannot fail: the divisor is a non-zero constant.
    const cells = std.math.divCeil(u32, floored, atm_cell_payload) catch unreachable;
    return cells * atm_cell_size;
}

/// Largest legal `cell_log`/`ccell_log`/`pcell_log`: `calcRateTable` shifts
/// `(i + 1)` (`i` up to 255, so 256) left by `cell_log` into a `u32` table
/// entry, and `256 << 24` already overflows that `u32` (wraps to 0 rather
/// than trapping, since `<<` is a plain bit shift, not `@shlExact`/a checked
/// multiply). One past that, at `cell_log >= 32`, the shift amount's
/// `@intCast` to `u5` panics outright instead. `checkCellLog` rejects both;
/// `deriveCellLog` below just never produces more than this on its own. See
/// F2/F7 in the A1 audit.
pub const max_cell_log: u8 = 23;

/// Pick the cell shift the way iproute2 does when the caller did not force
/// one: the smallest shift for which `mtu >> cell_log` fits a 256-entry
/// table. `mtu == 0` means "use iproute2's 2047 default". Capped at
/// `max_cell_log` — without the cap, `mtu` in `[2^31, 2^32)` derives
/// `cell_log = 24` and the rate table's cell-size shift silently overflows
/// `u32` (F7: `RTAB[255]` comes out `0`, not the largest entry in the
/// table). iproute2 has the same signed-overflow bug here (`tc_core.c`
/// uses a signed `int`), so this is a deliberate divergence, not a
/// byte-compatibility break: no golden exercises this range (see F4), and
/// saturating instead of wrapping is the behaviour the module's own SPEC
/// already promises for the rate arithmetic.
pub fn deriveCellLog(mtu_in: u32) u8 {
    const mtu = if (mtu_in == 0) 2047 else mtu_in;
    var cell_log: u8 = 0;
    while (cell_log < max_cell_log and (mtu >> @intCast(cell_log)) > 255) cell_log += 1;
    return cell_log;
}

/// Validate a caller-forced `cell_log`/`ccell_log`/`pcell_log` override
/// (`HtbClass.cell_log`, `Tbf.cell_log`, `Police.cell_log`, ... — see
/// `max_cell_log`'s doc comment for why the range ends at 23). `null` (“let
/// it derive from `mtu`”) always passes. Before this existed, any value
/// `>= 32` panicked in `calcRateTable`'s `@intCast` to the shift amount's
/// `u5` — in ReleaseSafe that is `integer does not fit in destination
/// type`, reachable straight from `buildClassSet`/`buildQdiscSet`/
/// `buildFilterSetWith` with no privilege needed. F2 in the A1 audit.
pub fn checkCellLog(v: ?u8) error{InvalidCellLog}!void {
    if (v) |cl| {
        if (cl > max_cell_log) return error.InvalidCellLog;
    }
}

/// Fill a 256-entry transmit-time table (entry `i` is the time to send
/// `(i + 1) << cell_log` bytes) and patch
/// `spec`'s `cell_log`/`cell_align`/`linklayer` to match. `rate_override`
/// lets a caller compute the table from a rate other than `spec.rate` — htb
/// and tbf deliberately use the **clamped 32-bit** `spec.rate` even when the
/// real rate needs `RATE64`, so pass null to follow them. An override above
/// `max_cell_log` is read as `max_cell_log` (`checkCellLog` refuses it).
pub fn calcRateTable(
    ps: Psched,
    spec: *RateSpec,
    table: *[rate_table_entries]u32,
    cell_log_override: ?u8,
    mtu: u32,
    linklayer: LinkLayer,
    rate_override: ?u64,
) void {
    const cell_log = if (cell_log_override) |cl| @min(cl, max_cell_log) else deriveCellLog(mtu);
    const bps: u64 = rate_override orelse spec.rate;
    for (table, 0..) |*e, i| {
        const cell_bytes: u32 = @as(u32, @intCast(i + 1)) << @intCast(cell_log);
        e.* = ps.calcXmitTime(bps, billedSize(cell_bytes, spec.mpu, linklayer));
    }
    spec.cell_align = -1;
    spec.cell_log = cell_log;
    spec.linklayer = @backingInt(linklayer) & LinkLayer.mask;
}

/// Serialize a rate table into its 1024-byte wire form (host byte order).
pub fn encodeRateTable(table: *const [rate_table_entries]u32) [rate_table_len]u8 {
    var out: [rate_table_len]u8 = undefined;
    for (table, 0..) |v, i| std.mem.writeInt(u32, out[i * 4 ..][0..4], v, native_endian);
    return out;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// The calibration of the machine the goldens in `goldens.zig` were captured
/// on: `/proc/net/psched` = `000003e8 00000040 000f4240 3b9aca00`, i.e.
/// t2us=1000, us2t=64, clock_res=1e6, tfsc=1e9 → 15.625 ticks/µs, hz = 1e9.
pub const golden_psched: Psched = Psched.fromFields(0x3e8, 0x40, 0x000f4240, 0x3b9aca00);

test "Psched.fromFields reproduces the golden host's calibration" {
    try testing.expectEqual(@as(f64, 15.625), golden_psched.tickInUsec());
    try testing.expectEqual(@as(u64, 1_000_000_000), golden_psched.hz);
}

test "Psched.parse accepts the /proc/net/psched text form" {
    const ps = Psched.parse("000003e8 00000040 000f4240 3b9aca00\n").?;
    try testing.expectEqual(@as(f64, 15.625), ps.tickInUsec());
    try testing.expectEqual(@as(u64, 1_000_000_000), ps.hz);
    try testing.expectEqual(@as(?Psched, null), Psched.parse("garbage"));
    try testing.expectEqual(@as(?Psched, null), Psched.parse("1 2 3"));
}

test "Psched.fromFields treats a nanosecond clock specially" {
    // clock_res == 1e9 → the t2us word is ignored (quotient forced to one).
    const ps = Psched.fromFields(1000, 1, 1_000_000_000, 0);
    try testing.expectEqual(@as(f64, 1000), ps.tickInUsec()); // 1/1 * 1e9/1e6
    try testing.expectEqual(@as(u64, 100), ps.hz); // clock_res != 1e6 → HZ
    // Degenerate divisor must not produce a NaN calibration.
    try testing.expectEqual(Psched.fallback.tickInUsec(), Psched.fromFields(1, 0, 0, 0).tickInUsec());
}

test "calcXmitTime rounds up" {
    const ps = golden_psched;
    // 8 bytes at 125000 B/s = 64 µs = 1000 ticks, exact.
    try testing.expectEqual(@as(u32, 1000), ps.calcXmitTime(125_000, 8));
    // 8 bytes at 1.25 GB/s = 0.0064 µs = 0.1 ticks → 1 (ceil, not 0).
    try testing.expectEqual(@as(u32, 1), ps.calcXmitTime(1_250_000_000, 8));
    // 2048 bytes at 1.25 GB/s = 1.6384 µs = 25.6 ticks → 26.
    try testing.expectEqual(@as(u32, 26), ps.calcXmitTime(1_250_000_000, 2048));
    // 1600 bytes at 125000 B/s → 12800 µs → 200000 ticks (htb's default burst).
    try testing.expectEqual(@as(u32, 200_000), ps.calcXmitTime(125_000, 1600));
    // Saturation instead of a wrap.
    try testing.expectEqual(std.math.maxInt(u32), ps.calcXmitTime(1, std.math.maxInt(u64)));
    try testing.expectEqual(std.math.maxInt(u32), ps.calcXmitTime(0, 1));
}

test "deriveCellLog matches iproute2's mtu-driven shift" {
    try testing.expectEqual(@as(u8, 3), deriveCellLog(1600));
    try testing.expectEqual(@as(u8, 3), deriveCellLog(1500));
    try testing.expectEqual(@as(u8, 3), deriveCellLog(2047)); // the mtu==0 default
    try testing.expectEqual(@as(u8, 3), deriveCellLog(0));
    try testing.expectEqual(@as(u8, 5), deriveCellLog(4096)); // 4096>>4 = 256 > 255
    try testing.expectEqual(@as(u8, 0), deriveCellLog(255));
}

test "deriveCellLog never exceeds max_cell_log, even for mtu >= 2^31 (F7)" {
    // Before the fix this returned 24 for `mtu == 2^31`, and
    // `calcRateTable`'s `raw = 256 << 24` silently wrapped to 0 in the last
    // table entry. `2^31 - 1` is the audit's documented last-safe value
    // (cell_log 23); everything at and above `2^31` used to cross into the
    // wrap.
    try testing.expectEqual(@as(u8, 23), deriveCellLog(2147483647)); // 2^31 - 1
    try testing.expectEqual(@as(u8, 23), deriveCellLog(2147483648)); // 2^31
    try testing.expectEqual(@as(u8, 23), deriveCellLog(std.math.maxInt(u32)));
}

test "checkCellLog accepts [0, max_cell_log] and null, rejects the rest (F2)" {
    try checkCellLog(null);
    try checkCellLog(0);
    try checkCellLog(max_cell_log);
    try testing.expectError(error.InvalidCellLog, checkCellLog(max_cell_log + 1));
    // The exact value the audit crashed `calcRateTable` with (`@intCast` to
    // the shift's `u5` panics at 32, since a `u5` only holds 0-31).
    try testing.expectError(error.InvalidCellLog, checkCellLog(32));
    try testing.expectError(error.InvalidCellLog, checkCellLog(200));
    try testing.expectError(error.InvalidCellLog, checkCellLog(255));
}

test "calcRateTable stays monotonic and in range at the F7 boundary" {
    // Regression pin for F7: with `deriveCellLog` capped, `mtu ==
    // maxInt(u32)` must no longer produce a table whose last entry drops
    // below its neighbour (the observed pre-fix shape was
    // `RTAB[254] == maxInt(u32)`, `RTAB[255] == 0`).
    const ps = golden_psched;
    var table: [rate_table_entries]u32 = undefined;
    var spec: RateSpec = .{ .rate = 125_000 };
    calcRateTable(ps, &spec, &table, null, std.math.maxInt(u32), .ethernet, null);
    try testing.expectEqual(@as(u8, max_cell_log), spec.cell_log);
    var i: usize = 1;
    while (i < rate_table_entries) : (i += 1) {
        try testing.expect(table[i] >= table[i - 1]);
    }
}

test "calcRateTable reproduces tc's tables for the captured rates" {
    const ps = golden_psched;
    var table: [rate_table_entries]u32 = undefined;

    // `htb rate 1mbit` → 125000 B/s, mtu 1600, ethernet.
    var spec: RateSpec = .{ .rate = 125_000 };
    calcRateTable(ps, &spec, &table, null, 1600, .ethernet, null);
    try testing.expectEqual(@as(u8, 3), spec.cell_log);
    try testing.expectEqual(@as(i16, -1), spec.cell_align);
    try testing.expectEqual(@as(u8, 1), spec.linklayer);
    for (table, 0..) |v, i| try testing.expectEqual(@as(u32, 1000) * @as(u32, @intCast(i + 1)), v);

    // `ceil 2mbit` → 250000 B/s: exactly half the transmit time.
    spec = .{ .rate = 250_000 };
    calcRateTable(ps, &spec, &table, null, 1600, .ethernet, null);
    for (table, 0..) |v, i| try testing.expectEqual(@as(u32, 500) * @as(u32, @intCast(i + 1)), v);

    // `rate 40gbit` → clamped to ~0U for the table (see `rate_override`).
    spec = .{ .rate = std.math.maxInt(u32) };
    calcRateTable(ps, &spec, &table, null, 1600, .ethernet, null);
    try testing.expectEqual(@as(u32, 1), table[0]);
    try testing.expectEqual(@as(u32, 8), table[255]);

    // `mtu 1500 rate 5mbit` → 625000 B/s, still cell_log 3.
    spec = .{ .rate = 625_000 };
    calcRateTable(ps, &spec, &table, null, 1500, .ethernet, null);
    try testing.expectEqual(@as(u32, 200), table[0]);
    try testing.expectEqual(@as(u32, 51_200), table[255]);
}

test "ATM link layer applies the SAR cell tax" {
    // 48-byte payload cells framed into 53-byte cells: 8 B → 1 cell → 53 B.
    try testing.expectEqual(@as(u32, 53), billedSize(8, 0, .atm));
    try testing.expectEqual(@as(u32, 53), billedSize(48, 0, .atm));
    try testing.expectEqual(@as(u32, 106), billedSize(49, 0, .atm));
    try testing.expectEqual(@as(u32, 8), billedSize(8, 0, .ethernet));
    try testing.expectEqual(@as(u32, 64), billedSize(8, 64, .ethernet)); // mpu floor
}

test "RateSpec encode/decode round-trip and byte layout" {
    const spec: RateSpec = .{
        .cell_log = 3,
        .linklayer = 1,
        .overhead = 0,
        .cell_align = -1,
        .mpu = 0,
        .rate = 125_000,
    };
    const enc = spec.encode();
    if (native_endian == .little) {
        // Byte-for-byte the tc_ratespec captured from `tc class add … rate 1mbit`.
        try testing.expectEqualSlices(u8, &.{
            0x03, 0x01, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x48, 0xe8, 0x01, 0x00,
        }, &enc);
    }
    const back = RateSpec.decode(&enc);
    try testing.expectEqual(spec, back);
}

test "calcXmitSize inverts calcXmitTime closely enough to print a burst" {
    const ps = golden_psched;
    try testing.expectEqual(@as(u64, 1600), ps.calcXmitSize(125_000, 200_000));
    try testing.expectEqual(@as(u64, 4096), ps.calcXmitSize(125_000, 512_000));
}

test "calcXmitSize saturates instead of overflowing u128 on hostile wire values (F11)" {
    // `rate` and `ticks` are kernel-controlled (TCA_*_RATE64 / tc_htb_opt.buffer
    // read back from a dump); before the fix this multiply trapped once
    // `tick_den` grew large enough. Reproduces the audit's exact hostile
    // calibration: `us2t = 45_000` -> `tick_den = 4.5e10`.
    const hostile = Psched.fromFields(1, 45_000, 1_000_000, 100);
    const bytes = hostile.calcXmitSize(std.math.maxInt(u64), std.math.maxInt(u32));
    try testing.expectEqual(std.math.maxInt(u64), bytes);
    // Positive control: an ordinary calibration is unaffected.
    try testing.expectEqual(@as(u64, 1600), golden_psched.calcXmitSize(125_000, 200_000));
}

test "no-panic: calcRateTable bounds a forced cell_log" {
    var table: [rate_table_entries]u32 = undefined;
    var spec: RateSpec = .{ .rate = 125_000 };
    for ([_]u8{ 24, 32, 255 }) |cl| {
        calcRateTable(golden_psched, &spec, &table, cl, 1600, .ethernet, null);
        try testing.expectEqual(@as(u8, max_cell_log), spec.cell_log);
        try testing.expect(table[255] >= table[254]);
    }
}

test "no-panic: calcXmitTime at the top of u128" {
    const ps: Psched = .{ .tick_num = std.math.maxInt(u64), .tick_den = std.math.maxInt(u64), .hz = 100 };
    try testing.expectEqual(@as(u32, std.math.maxInt(u32)), ps.calcXmitTime(1, std.math.maxInt(u64)));
    // Only the rounding step of the ceiling division leaves u128 here.
    const coarse: Psched = .{ .tick_num = 1, .tick_den = std.math.maxInt(u64), .hz = 100 };
    try testing.expectEqual(@as(u32, 1), coarse.calcXmitTime(std.math.maxInt(u64), std.math.maxInt(u64)));
}
