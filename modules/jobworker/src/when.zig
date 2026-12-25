// SPDX-License-Identifier: MIT

//! When an entry of the schedule is due: a cron expression read in a time
//! zone, or `@every <duration>`. No state and no clock.
//!
//! Every due time is a whole number of seconds of UTC, except those of
//! `@every`, which lie on a grid from the instant of the entry's registration.

const std = @import("std");
const jobqueue = @import("jobqueue");
const tz = @import("tz");
const Cron = jobqueue.Cron;

const ns_per_s: i64 = std.time.ns_per_s;

/// The zone a cron expression is read in. `@every` has none.
pub const TimeZone = union(enum) {
    utc,
    /// Seconds east of UTC the whole year round (3600 = UTC+1), less than a
    /// day either way.
    offset: i32,
    /// A zone with its daylight saving rules: `tz.find("Europe/Prague").?`.
    /// Borrowed for as long as the entry is there. Its `name` is what is
    /// stored with the entry.
    named: *const tz.Zone,
};

/// The longest `@every` period, in seconds (about 114 years).
pub const max_every_s: u64 = 1_000_000 * 3600;

pub const Rule = union(enum) {
    cron: struct {
        cron: Cron,
        /// The hour or the minute field begins with `*` (or `?`): the entry
        /// repeats through the day and follows real time over a change of the
        /// clocks. Else it names times of day.
        repeating: bool,
        /// Bit s: due in second s of each minute `cron` matches. A five-field
        /// expression has bit 0 alone.
        seconds: u64 = 1,
    },
    /// The period in ns.
    every: i64,

    pub fn parse(expr: []const u8) error{InvalidCron}!Rule {
        const e = std.mem.trim(u8, expr, " \t");
        if (e.len > 6 and std.ascii.startsWithIgnoreCase(e, "@every") and (e[6] == ' ' or e[6] == '\t'))
            return .{ .every = try period(std.mem.trim(u8, e[7..], " \t")) };
        const cron = try Cron.parse(e);
        // An expression that never comes due.
        if (cron.next(0) == null) return error.InvalidCron;
        return .{ .cron = .{ .cron = cron, .repeating = repeats(e) } };
    }

    /// `parse` for six fields: seconds (0 to 59, the syntax of the minute
    /// field) and then the five of `Cron`. `@every` and the aliases are as in
    /// `parse`; an alias is due in second 0.
    pub fn parseSeconds(expr: []const u8) error{InvalidCron}!Rule {
        const e = std.mem.trim(u8, expr, " \t");
        if (e.len != 0 and e[0] == '@') return parse(e);
        const gap = std.mem.findAny(u8, e, " \t") orelse return error.InvalidCron;
        const rest = std.mem.trim(u8, e[gap..], " \t");
        if (rest.len == 0 or rest[0] == '@') return error.InvalidCron;
        // The seconds field is read as the minute field of an expression.
        var buf: [512]u8 = undefined;
        const alone = std.mem.print(&buf, "{s} * * * *", .{e[0..gap]}) catch return error.InvalidCron;
        const seconds = (try Cron.parse(alone)).minutes;
        var rule = try parse(rest);
        rule.cron.seconds = seconds;
        return rule;
    }

    /// The first due time strictly after `after_ns`, or null. `anchor_ns` is
    /// where the grid of `@every` starts.
    pub fn next(r: Rule, zone: TimeZone, anchor_ns: i64, after_ns: i64) ?i64 {
        switch (r) {
            .every => |p| {
                const k = @divFloor(@as(i128, after_ns) - anchor_ns, p) + 1;
                return std.math.cast(i64, anchor_ns + k * p);
            },
            .cron => |c| switch (zone) {
                .utc => return nextMatch(c.cron, c.seconds, after_ns),
                .offset => |s| {
                    const off = @as(i64, s) * ns_per_s;
                    return (nextMatch(c.cron, c.seconds, after_ns +| off) orelse return null) -| off;
                },
                .named => |z| return zonedNext(c.cron, c.seconds, c.repeating, z, after_ns),
            },
        }
    }

    /// The latest due time in (`after_ns`, `until_ns`], or null. For a cron
    /// expression a bisection over seconds: about 30 calls of `next` for a
    /// gap of ten years.
    pub fn latest(r: Rule, zone: TimeZone, anchor_ns: i64, after_ns: i64, until_ns: i64) ?i64 {
        if (r == .every) {
            const p = r.every;
            const k = @divFloor(@as(i128, until_ns) - anchor_ns, p);
            const due = std.math.cast(i64, anchor_ns + k * p) orelse return null;
            return if (due > after_ns) due else null;
        }
        const first = r.next(zone, anchor_ns, after_ns) orelse return null;
        if (first > until_ns) return null;
        // In seconds; next(lo) <= until < next(hi). `next` is strict.
        var lo = @divFloor(after_ns, ns_per_s);
        var hi = @divFloor(until_ns, ns_per_s);
        while (hi - lo > 1) {
            const mid = lo + @divFloor(hi - lo, 2);
            const n = r.next(zone, anchor_ns, mid *| ns_per_s);
            if (n != null and n.? <= until_ns) lo = mid else hi = mid;
        }
        return r.next(zone, anchor_ns, @max(lo *| ns_per_s, after_ns));
    }
};

/// `Cron.next` with the seconds of `seconds` inside each matching minute.
fn nextMatch(cron: Cron, seconds: u64, after_ns: i64) ?i64 {
    if (seconds == 1) return cron.next(after_ns);
    // Before 1970 the first candidate is the epoch minute, as in `Cron.next`.
    var minute: i64 = 0;
    if (after_ns >= 0) {
        const s = @divFloor(after_ns, ns_per_s);
        const second: u6 = @intCast(@mod(s, 60));
        minute = (s - second) * ns_per_s;
        const later = seconds & (~@as(u64, 0) << (second + 1));
        if (later != 0 and cron.matches(minute))
            return std.math.add(i64, minute, @as(i64, @ctz(later)) * ns_per_s) catch null;
        minute = cron.next(minute) orelse return null;
    } else minute = cron.next(after_ns) orelse return null;
    return std.math.add(i64, minute, @as(i64, @ctz(seconds)) * ns_per_s) catch null;
}

/// Vixie cron's test: the minute or the hour field starts with a star.
fn repeats(expr: []const u8) bool {
    if (expr[0] == '@') return std.ascii.eqlIgnoreCase(expr, "@hourly");
    var it = std.mem.tokenizeAny(u8, expr, " \t");
    for (0..2) |_| {
        const f = it.next() orelse return false;
        if (f[0] == '*' or f[0] == '?') return true;
    }
    return false;
}

/// `1h30m`, `90s`: whole numbers with the units h, m and s, each at most once
/// and in that order, at least one second in all.
fn period(text: []const u8) error{InvalidCron}!i64 {
    var rest = text;
    var total: u64 = 0;
    for ([_]struct { u8, u64 }{ .{ 'h', 3600 }, .{ 'm', 60 }, .{ 's', 1 } }) |unit| {
        var i: usize = 0;
        while (i < rest.len and std.ascii.isDigit(rest[i])) i += 1;
        if (i == 0 or i == rest.len or rest[i] != unit[0]) continue;
        const n = std.fmt.parseInt(u64, rest[0..i], 10) catch return error.InvalidCron;
        if (n > max_every_s) return error.InvalidCron;
        total += n * unit[1];
        rest = rest[i + 1 ..];
    }
    if (rest.len != 0 or total == 0 or total > max_every_s) return error.InvalidCron;
    return @as(i64, @intCast(total)) * ns_per_s;
}

/// The first due time of `cron` in zone `z` after `after_ns`.
///
/// The time line is walked in stretches of one offset. A repeating expression
/// is due at every instant whose wall-clock time matches: twice in a repeated
/// hour, not at all for a skipped one. One that names times of day is due once
/// for each matching wall-clock time: at the first of two instants, and for a
/// time that was skipped at the instant of the jump.
fn zonedNext(cron: Cron, seconds: u64, repeating: bool, z: *const tz.Zone, after_ns: i64) ?i64 {
    var lower = @divFloor(after_ns, ns_per_s); // due > lower, in seconds
    var at = lower; // an instant of the stretch looked at
    while (true) {
        const off: i64 = tz.offsetAt(z, at).off;
        var start = lower +| off; // the wall clock: due > start
        if (!repeating) if (tz.prevTransition(z, at +| 1)) |p| {
            // Set back: the walls before p.ts + before have been shown.
            const before: i64 = tz.offsetAt(z, p.ts -| 1).off;
            if (before > off) start = @max(start, p.ts +| before -| 1);
        };
        const wall = @divExact(nextMatch(cron, seconds, start *| ns_per_s) orelse return null, ns_per_s);
        const due = wall -| off;
        if (tz.nextTransition(z, at)) |change| if (due >= change.ts) {
            // Set forward over `wall`: the jump is its instant.
            if (!repeating and wall < change.ts +| @as(i64, change.off))
                return std.math.mul(i64, change.ts, ns_per_s) catch null;
            lower = change.ts - 1;
            at = change.ts;
            continue;
        };
        return std.math.mul(i64, due, ns_per_s) catch null;
    }
}
