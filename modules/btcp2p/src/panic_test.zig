// SPDX-License-Identifier: MIT
//! No-panic sweep 2026-12-22: a hand-built `addrv2.Entry` must not be read out of range, and a `block` that runs
//! out of memory half way must free what it had decoded. Both tests fail on the code as it was before the fix (a wrong
//! answer or a crash; a leak).

const std = @import("std");
const testing = std.testing;
const addrv2 = @import("addrv2.zig");
const block = @import("block.zig");

test "panic sweep: usable and toTimedNetAddr on an address of the wrong length for its network" {
    const bytes: [33]u8 = @splat(0xfc);
    for ([_]addrv2.NetworkId{ .ipv4, .ipv6, .torv3, .i2p, .cjdns }) |network| {
        const want = network.addrLen().?;
        for ([_]usize{ 0, 3, want - 1, want + 1 }) |len| {
            const e: addrv2.Entry = .{ .time = 0, .services = 0, .network = network, .addr = bytes[0..len], .port = 1 };
            try testing.expect(!e.usable());
            try testing.expect(e.toTimedNetAddr() == null);
        }
    }
}

/// A block header of zeros and two segwit transactions of one input (10-byte script), one output and one witness
/// item, so that every list the transaction decoder owns is non-empty.
const two_tx_block = blk: {
    const tx = [_]u8{ 1, 0, 0, 0, 0x00, 0x01, 1 } ++ @as([36]u8, @splat(1)) ++ [_]u8{10} ++
        @as([10]u8, @splat(0x51)) ++ [_]u8{ 0xff, 0xff, 0xff, 0xff, 1 } ++ @as([8]u8, @splat(0)) ++
        [_]u8{ 1, 0x51, 1, 1, 0xaa } ++ @as([4]u8, @splat(0));
    break :blk @as([80]u8, @splat(0)) ++ [_]u8{2} ++ tx ++ tx;
};

fn decodeTwo(allocator: std.mem.Allocator) !void {
    var b = try block.decodeBlock(allocator, &two_tx_block);
    defer b.deinit(allocator);
    try testing.expectEqual(@as(usize, 2), b.txns.len);
}

test "panic sweep: an allocation failure at any point of decodeBlock leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, decodeTwo, .{});
}
