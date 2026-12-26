// SPDX-License-Identifier: MIT
//! The scan behind a percentile, for the counts of either histogram.

/// The first position of `counts` at which the running sum reaches `target`,
/// `1 <= target <= total`, where `total` is the sum of all of them. Starts at
/// the end the answer is closer to, by count, and skips whole blocks (a vector
/// sum and one compare per block). No sum here can pass `total`.
pub fn positionAtRank(comptime C: type, counts: []const C, target: u64, total: u64) usize {
    const W = 32;
    // Wide enough for the sum of a block.
    const Sum = switch (C) {
        u8 => u16,
        u16 => u32,
        else => u64,
    };
    const blockSum = struct {
        inline fn f(block: *const [W]C) u64 {
            const v: @Vector(W, C) = block.*;
            return @reduce(.Add, @as(@Vector(W, Sum), v));
        }
    }.f;
    if (target <= total / 2) {
        var below: u64 = 0;
        var i: usize = 0;
        while (counts.len - i >= W) : (i += W) {
            const block = blockSum(counts[i..][0..W]);
            if (below + block >= target) break;
            below += block;
        }
        while (true) : (i += 1) {
            below += counts[i];
            if (below >= target) return i;
        }
    }
    // From the top: the answer is the highest position with more than
    // `total - target` samples at or above it.
    const rest = total - target;
    var above: u64 = 0;
    var i: usize = counts.len;
    while (i >= W) : (i -= W) {
        const block = blockSum(counts[i - W ..][0..W]);
        if (above + block > rest) break;
        above += block;
    }
    while (true) {
        i -= 1;
        above += counts[i];
        if (above > rest) return i;
    }
}
