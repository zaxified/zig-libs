// SPDX-License-Identifier: MIT

//! CUBIC and HyStart++ against the curves of ngtcp2 (`cubic_vectors.zig`): the same scripted link,
//! our controller. The model is the one of `tools/ngtcp2-cubic/cubic_curve.c`.

const std = @import("std");
const testing = std.testing;
const congestion = @import("congestion.zig");
const vectors = @import("cubic_vectors.zig");
const Path = @import("recovery_path.zig").Path;
const testkit = @import("testkit");

const mss = 1200;
const Packet = struct { sent: u64, arrives: u64 };

/// The largest relative difference from the curve, in 1/10000.
fn compare(gpa: std.mem.Allocator, c: *const vectors.Curve) !u64 {
    var p: Path = .init(.cubic, mss, 333 * std.time.ns_per_ms);
    const ring = try gpa.alloc(Packet, 1 << 17);
    defer gpa.free(ring);
    var head: usize = 0;
    var tail: usize = 0;
    var now: u64 = std.time.ns_per_ms;
    var link_free: u64 = 0;
    var next_sample: u64 = 0;
    var resume_at: u64 = 0;
    var event: usize = 0;
    var sample: usize = 0;
    var worst: u64 = 0;

    while (true) {
        if (now >= resume_at) {
            while (p.in_flight + mss <= p.congestion.window()) {
                link_free = @max(link_free, now) + mss * std.time.ns_per_s / c.rate;
                try testing.expect(tail - head < ring.len);
                ring[tail % ring.len] = .{ .sent = now, .arrives = link_free + c.rtt };
                tail += 1;
                p.last_sent = now;
                p.in_flight += mss;
            }
        }
        if (head == tail) {
            now = resume_at;
            continue;
        }
        const n: usize = @min(2, tail - head);
        const last = ring[(head + n - 1) % ring.len];
        now = @max(now, last.arrives);
        if (now > c.end) break;
        head += n;
        p.in_flight -= n * mss;
        p.rtt.latest = now - last.sent;
        p.rtt.smoothed = if (p.rtt.first_sample == null) p.rtt.latest else (7 * p.rtt.smoothed + p.rtt.latest) / 8;
        p.rtt.first_sample = p.rtt.first_sample orelse now;

        if (event < c.events.len and now >= c.events[event].at) {
            const e = c.events[event];
            event += 1;
            switch (e.kind) {
                .pause => resume_at = now + e.span,
                .loss, .persistent => {
                    try testing.expect(p.congestionEvent(now, last.sent));
                    if (e.kind == .persistent) p.persistentCongestion(null);
                },
            }
        }
        p.congestion.onAcked(&.{
            .now = now,
            .octets = if (p.inRecovery(last.sent)) 0 else n * mss,
            .sent = last.sent,
            .newest_sent = last.sent,
            .last_sent = p.last_sent,
            .rtt = p.rtt.latest,
            .smoothed_rtt = p.rtt.smoothed,
            .idle = p.in_flight == 0,
            .max_datagram = mss,
        });

        if (now >= next_sample) {
            const want = c.windows[sample];
            const have = p.congestion.window();
            const off = (if (have > want) have - want else want - have) * 10_000 / want;
            if (testkit.getEnv("QUIC_CUBIC_CURVES") != null) std.debug.print("{s} {d} ms: ngtcp2 {d}, ours {d}\n", .{ c.name, now / std.time.ns_per_ms, want, have });
            worst = @max(worst, off);
            sample += 1;
            next_sample = now - now % c.every + c.every;
        }
    }
    try testing.expectEqual(c.windows.len, sample);
    return worst;
}

test "CUBIC with HyStart++ stays within 1 % of ngtcp2's curve" {
    var failed = false;
    for (&vectors.curves) |*c| {
        const worst = try compare(testing.allocator, c);
        if (worst > 100 or testkit.getEnv("QUIC_CUBIC_CURVES") != null) {
            std.debug.print("{s}: {d}.{d:0>2} % off\n", .{ c.name, worst / 100, worst % 100 });
            failed = failed or worst > 100;
        }
    }
    if (failed) return error.CurveDiffers;
}
