// SPDX-License-Identifier: MIT

//! A bar chart in text, the way a drawing program uses `chartscale`: it asks
//! for the ends, the ticks and the places, and does the drawing itself.
//! Monthly results with a loss in them, one column for each month, a value
//! axis on the left and labels for only as many months as there is room for.

const std = @import("std");
const chartscale = @import("chartscale");
const Decimal = @import("decimal").Decimal;

const results = [_][]const u8{ "12.5", "18.25", "-6.4", "3", "22.75", "31.1", "27", "-11.2", "8.6", "19.9" };
const rows = 15;
const columns = 60;

pub fn main() !void {
    var values: [results.len]Decimal = undefined;
    // Bars start at zero, so zero belongs to the axis.
    var low: Decimal = .zero;
    var high: Decimal = .zero;
    for (results, &values) |text, *v| {
        v.* = try Decimal.parse(text);
        if (v.raw < low.raw) low = v.*;
        if (v.raw > high.raw) high = v.*;
    }

    const axis = try chartscale.nice(low, high, 5, .{});
    // Row 0 is at the top: the scale runs downwards.
    const y: chartscale.Linear = .{ .lo = axis.lo, .hi = axis.hi, .from = rows - 1, .to = 0 };
    const x: chartscale.Band = .init(values.len, 0, columns, 0.4, 0.2);

    var page: [rows][columns]u8 = @splat(@splat(' '));
    var tick_of_row: [rows]?Decimal = @splat(null);
    for (0..axis.step.count) |i| {
        const tick = axis.step.at(@intCast(i));
        const row = nearest(y.pos(tick));
        tick_of_row[row] = tick;
        @memset(&page[row], if (tick.raw == 0) '-' else '.');
    }
    const zero = nearest(y.pos(.zero));
    for (values, 0..) |v, i| {
        const end = nearest(y.pos(v));
        const left = nearest(x.pos(i));
        for (@min(zero, end)..@max(zero, end) + 1) |row| {
            if (row != zero) @memset(page[row][left..][0..nearest(x.width)], '#');
        }
    }
    for (page, tick_of_row) |line, tick| {
        // The ticks are whole here (`axis.step.places()` is 0).
        if (tick) |t| {
            std.debug.print("{d:>5} |{s}\n", .{ @divExact(t.raw, Decimal.scale_factor), line });
        } else std.debug.print("      |{s}\n", .{line});
    }

    // Every month has its place; only some of them have room for a name.
    const first: chartscale.Date = .{ .year = 2026, .month = 3, .day = 1 };
    const last: chartscale.Date = .{ .year = 2026, .month = 12, .day = 31 };
    const step = try chartscale.dateStep(first, last, 5, .month);
    var months = try chartscale.dates(first, last, .month);
    if (months.count() != values.len) return error.MonthsDoNotMatchValues;
    var names: [columns]u8 = @splat(' ');
    var i: usize = 0;
    while (months.next()) |month| : (i += 1) {
        if (!try chartscale.labelled(month, .month, step)) continue;
        _ = try std.mem.print(names[nearest(x.pos(i))..], "{d:0>2}", .{month.month});
    }
    std.debug.print("       {s}\n", .{names});

    // The way back: what is under the pointer.
    const month = x.hit(27.0) orelse return error.PointerBesideTheChart;
    const value = try y.invert(4.0, .{ .places = axis.step.places(), .clamp = true });
    std.debug.print("pointer at column 27, row 4: month {d}, value {f}\n", .{ first.month + month, value });

    // Shares of the good months, rounded so that they still make 100 together.
    var good: [values.len]?Decimal = undefined;
    for (values, &good) |v, *g| g.* = if (v.raw > 0) v else null;
    var percents: [values.len]Decimal = undefined;
    try chartscale.shares(&good, &percents, 1);
    var sum: i128 = 0;
    for (percents) |p| sum += p.raw;
    if (sum != 100 * Decimal.scale_factor) return error.SharesDoNotAddUp;
    std.debug.print("share of the best month: {f} %\n", .{percents[5]});
}

fn nearest(at: f64) usize {
    return @intFromFloat(@round(at));
}
