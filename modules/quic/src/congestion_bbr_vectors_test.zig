// SPDX-License-Identifier: MIT

//! BBR against ngtcp2's (`bbr_vectors.zig`): the same scripted link, our controller. The link is
//! `congestion_bbr_link.zig`, which `tools/ngtcp2-bbr/bbr_curve.c` repeats in C.

const std = @import("std");
const testing = std.testing;
const bbr = @import("congestion_bbr.zig");
const link = @import("congestion_bbr_link.zig");
const vectors = @import("bbr_vectors.zig");
const testkit = @import("testkit");

fn letter(state: bbr.State) u8 {
    return switch (state) {
        .startup => 'S',
        .drain => 'D',
        .probe_bw_down => 'd',
        .probe_bw_cruise => 'c',
        .probe_bw_refill => 'r',
        .probe_bw_up => 'u',
        .probe_rtt => 'p',
    };
}

const Outcome = struct {
    /// Samples taken in another state than ngtcp2's.
    states: usize = 0,
    /// The largest relative difference of the window and of the rate, in 1/10000, over the samples
    /// where the states agree.
    window: u64 = 0,
    rate: u64 = 0,
    /// Samples where the window or the rate is not ngtcp2's to the octet.
    inexact: usize = 0,
};

fn off(have: u64, want: u64) u64 {
    return (if (have > want) have - want else want - have) * 10_000 / @max(1, want);
}

fn compare(c: *const vectors.Curve) !Outcome {
    // `QUIC_BBR_CURVES=all` prints every sample, any other value the line of each scenario.
    const show = if (testkit.getEnv("QUIC_BBR_CURVES")) |v| std.mem.eql(u8, v, "all") else false;
    var l: link.Link = .init(.{ .rate = c.rate, .rtt = c.rtt, .queue = c.queue, .events = c.events });
    var out: Outcome = .{};
    var next_sample: u64 = 0;
    var sample: usize = 0;
    while (try l.ack(c.end)) {
        if (l.now < next_sample) continue;
        try testing.expect(sample < c.windows.len);
        const m = &l.model;
        const state = letter(m.state);
        if (show) std.debug.print("{s} {d} ms: ngtcp2 {c} {d} {d}, ours {c} {d} {d}\n", .{ c.name, l.now / std.time.ns_per_ms, c.states[sample], c.windows[sample], c.rates[sample], state, m.window, m.bw });
        if (state != c.states[sample]) {
            out.states += 1;
        } else {
            out.window = @max(out.window, off(m.window, c.windows[sample]));
            out.rate = @max(out.rate, off(m.bw, c.rates[sample]));
            if (m.window != c.windows[sample] or m.bw != c.rates[sample]) out.inexact += 1;
        }
        sample += 1;
        next_sample = l.now - l.now % c.every + c.every;
    }
    try testing.expectEqual(c.windows.len, sample);
    return out;
}

// Measured against ngtcp2 v1.27.0: 693 samples in seven scenarios, every one in ngtcp2's state, 675 with its
// window and its rate to the octet and 18 (after a change of the link's rate and between drops) under 0.01 %
// off. The two keep the pacing rate in different units, so the last digits of a send time differ. The bound
// is 0.1 %.
test "BBR goes through the states of ngtcp2's, with its window and its rate" {
    var failed = false;
    for (&vectors.curves) |*c| {
        const o = try compare(c);
        const bad = o.states != 0 or o.window > 10 or o.rate > 10;
        if (bad or testkit.getEnv("QUIC_BBR_CURVES") != null) {
            std.debug.print("{s}: {d} of {d} samples in another state, {d} not to the octet; window {d}.{d:0>2} % off, rate {d}.{d:0>2} % off\n", .{ c.name, o.states, c.windows.len, o.inexact, o.window / 100, o.window % 100, o.rate / 100, o.rate % 100 });
            failed = failed or bad;
        }
    }
    if (failed) return error.CurveDiffers;
}
