// SPDX-License-Identifier: MIT

//! OFFLINE differential anchor for `offsetAt` past the explicit transitions,
//! where the POSIX-TZ footer rule decides. Vectors (`posix_kat.zig`) come
//! from `tools/gen_posix_kat.py`, never from this module:
//!  - `zone_rows`: every zone of the table, 2037..2050, from Python's zoneinfo
//!    (its own footer parser) over the same tzdata release;
//!  - `rule_rows`: POSIX strings no release ships -- Jn and n day forms, rule
//!    times past 24 h or negative, offsets with minutes, rules that cross the
//!    UTC year -- answered by IANA tzcode's `localtime.c`; `dissent` names
//!    which of glibc, Python zoneinfo and Go's time package answer otherwise.
//!
//! For each zone or string: the offset at the range start, and at every
//! change the new offset at the instant itself, the old one a second before,
//! and the old one halfway since the previous change.

const std = @import("std");
const testing = std.testing;
const tz = @import("root.zig");
const kat = @import("posix_kat.zig");

fn expectRows(rows: []const kat.Row, zoneFor: anytype, label: anytype) !void {
    var failed: usize = 0;
    var prev: ?kat.Row = null;
    for (rows) |r| {
        const z = zoneFor.get(r.i);
        const same_group = if (prev) |p| p.i == r.i else false;
        var checks: [3]struct { at: i64, want: kat.Row } = undefined;
        var n: usize = 0;
        checks[n] = .{ .at = r.ts, .want = r };
        n += 1;
        if (same_group) {
            const p = prev.?;
            checks[n] = .{ .at = r.ts - 1, .want = p };
            n += 1;
            checks[n] = .{ .at = p.ts + @divFloor(r.ts - p.ts, 2), .want = p };
            n += 1;
        }
        for (checks[0..n]) |c| {
            const got = tz.offsetAt(z, c.at);
            if (got.off != c.want.off or got.dst != c.want.dst) {
                if (failed < 20) std.debug.print("posix kat: {s} at {d}: ours {d}/{}, want {d}/{}\n", .{ label.get(r.i), c.at, got.off, got.dst, c.want.off, c.want.dst });
                failed += 1;
            }
        }
        prev = r;
    }
    if (failed != 0) {
        std.debug.print("posix kat: {d} mismatches\n", .{failed});
        return error.PosixKatMismatch;
    }
}

const ZoneByIndex = struct {
    fn get(_: ZoneByIndex, i: u16) *const tz.Zone {
        return tz.find(kat.zone_names[i]).?;
    }
};
const ZoneLabel = struct {
    fn get(_: ZoneLabel, i: u16) []const u8 {
        return kat.zone_names[i];
    }
};

/// A zone with no explicit transitions: `offsetAt` goes straight to the
/// POSIX rule.
const rule_zones = blk: {
    var zs: [kat.rule_strings.len]tz.Zone = undefined;
    for (kat.rule_strings, &zs) |s, *z| z.* = .{ .name = s, .init_off = 0, .init_dst = false, .trans = &.{}, .posix = s };
    break :blk zs;
};
const RuleByIndex = struct {
    fn get(_: RuleByIndex, i: u16) *const tz.Zone {
        return &rule_zones[i];
    }
};
const RuleLabel = struct {
    fn get(_: RuleLabel, i: u16) []const u8 {
        return kat.rule_strings[i];
    }
};

test "posix kat: every zone's footer era matches Python zoneinfo (2037..2050)" {
    if (tz.zone_filter != null) return error.SkipZigTest; // -Dtz-zones: these tests need every zone
    try testing.expectEqual(tz.zones.len, kat.zone_names.len);
    try expectRows(&kat.zone_rows, ZoneByIndex{}, ZoneLabel{});
}

test "posix kat: POSIX strings no release ships match IANA tzcode" {
    if (tz.zone_filter != null) return error.SkipZigTest; // -Dtz-zones: these tests need every zone
    try expectRows(&kat.rule_rows, RuleByIndex{}, RuleLabel{});
}

// glibc and Go answer these differently from tzcode (`posix_kat.dissent`), so
// the expectations are also worked out by hand, from POSIX and RFC 9636 §3.3.1.
test "a POSIX rule that crosses into the next UTC year is read from the year it belongs to" {
    const jan1: i64 = 1_893_456_000; // 2030-01-01T00:00:00Z
    // DST from Dec 31 23:00 at UTC-11, that is Jan 1 10:00 UTC of the next year, to day 100.
    const late: tz.Zone = .{ .name = "late", .init_off = 0, .init_dst = false, .trans = &.{}, .posix = "XXX11YYY,J365/23,J100" };
    try testing.expectEqual(@as(i32, -11 * 3600), tz.offsetAt(&late, jan1).off);
    try testing.expectEqual(@as(i32, -11 * 3600), tz.offsetAt(&late, jan1 + 10 * 3600 - 1).off);
    try testing.expectEqual(@as(i32, -10 * 3600), tz.offsetAt(&late, jan1 + 10 * 3600).off);
    try testing.expectEqual(jan1 + 10 * 3600, tz.nextTransition(&late, jan1).?.ts);
    // The end instant itself is standard time again (day 100 at 02:00 daylight time).
    const end = jan1 + 99 * 86400 + 12 * 3600;
    try testing.expectEqual(@as(i32, -10 * 3600), tz.offsetAt(&late, end - 1).off);
    try testing.expectEqual(@as(i32, -11 * 3600), tz.offsetAt(&late, end).off);
    // A January rule far east of UTC starts in the previous UTC year: the first
    // Sunday of 2034 is January 1, and its 00:00 is Dec 31 10:00 UTC of 2033.
    const early: tz.Zone = .{ .name = "early", .init_off = 0, .init_dst = false, .trans = &.{}, .posix = "XXX-14YYY,M1.1.0/0,M7.1.0" };
    const jan1_2034: i64 = 2_019_686_400;
    try testing.expectEqual(@as(i32, 14 * 3600), tz.offsetAt(&early, jan1_2034 - 14 * 3600 - 1).off);
    try testing.expectEqual(@as(i32, 15 * 3600), tz.offsetAt(&early, jan1_2034 - 14 * 3600).off);
    // RFC 9636's DST all year: each end meets the next start.
    const always: tz.Zone = .{ .name = "always", .init_off = 0, .init_dst = false, .trans = &.{}, .posix = "EST5EDT,0/0,J365/25" };
    for ([_]i64{ -1, 0, 5 * 3600 - 1, 5 * 3600, 5 * 3600 + 1, 180 * 86400 }) |d| {
        const got = tz.offsetAt(&always, jan1 + d);
        try testing.expectEqual(@as(i32, -4 * 3600), got.off);
        try testing.expect(got.dst);
    }
    try testing.expectEqual(null, tz.nextTransition(&always, jan1));
    // The ends of the time range stay in range.
    _ = tz.offsetAt(&late, std.math.maxInt(i64));
    _ = tz.offsetAt(&late, std.math.minInt(i64));
}
