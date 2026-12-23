// SPDX-License-Identifier: MIT

//! Named networks. A test picks one by name.

const std = @import("std");
const net = @import("net.zig");

const ms = 1000;
const s = 1000 * ms;

const base: net.Link = .{ .delay_us = 10 * ms, .rate = 2_500_000, .queue_limit = 64 };

fn both(name: []const u8, l: net.Link) net.Profile {
    return .{ .name = name, .up = l, .down = l };
}

fn with(comptime f: anytype) net.Link {
    var l = base;
    for (@typeInfo(@TypeOf(f)).@"struct".field_names) |n| @field(l, n) = @field(f, n);
    return l;
}

pub const all = [_]net.Profile{
    both("clean", base),
    both("lossy", with(.{ .loss_pm = 100 })),
    both("reorder", with(.{ .reorder_pm = 200, .reorder_us = 15 * ms, .jitter_us = 2 * ms })),
    both("duplicate", with(.{ .dup_pm = 150 })),
    both("long_thin", .{ .delay_us = 150 * ms, .rate = 125_000, .queue_limit = 32 }),
    both("short_fast", .{ .delay_us = 500, .rate = 125_000_000, .queue_limit = 200 }),
    both("bufferbloat", .{ .delay_us = 10 * ms, .rate = 125_000, .queue_limit = 500 }),
    .{ .name = "blackout", .up = base, .down = base, .blackouts = &.{.{ .from_us = 0, .to_us = 3 * s }} },
    .{ .name = "rebind", .up = base, .down = base, .rebinds = &.{
        .{ .at_us = 25 * ms, .kind = .port },
        .{ .at_us = 60 * ms, .kind = .address },
    } },
    both("marked", with(.{ .rate = 500_000, .mark_at = 4 })),
    .{
        .name = "everything",
        .up = with(.{ .loss_pm = 30, .dup_pm = 30, .reorder_pm = 50, .reorder_us = 12 * ms, .jitter_us = 1 * ms, .flip_pm = 20, .trunc_pm = 10, .mtu = 1300, .ecn = .erase, .mark_at = 8 }),
        .down = with(.{ .loss_pm = 30, .dup_pm = 30, .reorder_pm = 50, .reorder_us = 12 * ms, .jitter_us = 1 * ms, .flip_pm = 20, .trunc_pm = 10, .mtu = 1300, .ecn = .falsify, .mark_at = 8 }),
        .blackouts = &.{.{ .from_us = 40 * ms, .to_us = 240 * ms }},
        .rebinds = &.{.{ .at_us = 300 * ms, .kind = .port }},
    },
};

pub fn byName(name: []const u8) ?*const net.Profile {
    for (&all) |*p| if (std.mem.eql(u8, p.name, name)) return p;
    return null;
}
