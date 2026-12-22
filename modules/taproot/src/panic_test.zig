// SPDX-License-Identifier: MIT
//! No-panic sweep 2026-12-22: tests that fail (a crash, a hang, or an error of another name) without the fix.
//! They name errors by `@errorName`, so they compile against the code as it was before the fix too.

const std = @import("std");
const bip340 = @import("bip340");
const tree = @import("tree.zig");
const root = @import("root.zig");

const testing = std.testing;

test "panic sweep: a hand-built ControlBlock with a ragged path is false, not an out-of-range read" {
    const bytes: [33 + 32 + 1]u8 = @splat(0x5a);
    // `path` is a public field; `parse` never yields a length that is not 32 * m.
    const cb: tree.ControlBlock = .{
        .leaf_version = 0xc0,
        .output_parity = 0,
        .internal_key = @splat(0x11),
        .path = bytes[33..], // 33 bytes: one whole node and one stray byte
    };
    try testing.expect(!cb.verifyCommitment(@splat(0), "\x51"));
    // The fold itself stops at the last whole node, as the parsed block with 1 node does.
    const whole: tree.ControlBlock = .{ .leaf_version = 0xc0, .output_parity = 0, .internal_key = @splat(0x11), .path = bytes[33..65] };
    const leaf: [32]u8 = @splat(7);
    try testing.expectEqualSlices(u8, &whole.merkleRoot(leaf), &cb.merkleRoot(leaf));
    // And fewer than 32 bytes is no node at all.
    const short: tree.ControlBlock = .{ .leaf_version = 0xc0, .output_parity = 0, .internal_key = @splat(0x11), .path = bytes[33..40] };
    try testing.expectEqualSlices(u8, &leaf, &short.merkleRoot(leaf));
}

test "panic sweep: a Node DAG that shares a child is refused, not expanded to 2^40 leaves" {
    const k = try bip340.XOnlyPublicKey.fromBytes(.{
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    });
    var nodes: [41]tree.Node = undefined;
    nodes[0] = .{ .leaf = .{ .script = "\x51" } };
    for (1..nodes.len) |i| nodes[i] = .{ .branch = .{ &nodes[i - 1], &nodes[i - 1] } };
    // 16 MiB hold 65 536 leaves several times over; without the cap the walk keeps growing its list until this
    // allocator (here, in place of the machine's memory) stops it with `OutOfMemory`.
    const arena_mem = try testing.allocator.alloc(u8, 16 << 20);
    defer testing.allocator.free(arena_mem);
    var fba = std.heap.FixedBufferAllocator.init(arena_mem);
    if (tree.buildFromTree(fba.allocator(), k, &nodes[40])) |_| {
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqualStrings("TooManyLeaves", @errorName(e));
}

test "panic sweep: more leaves than max_leaves is TooManyLeaves for a depth list and a weight list" {
    const k = try bip340.XOnlyPublicKey.fromBytes(.{
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    });
    const n = 65537;
    const depth_list = try testing.allocator.alloc(tree.DepthLeaf, n);
    defer testing.allocator.free(depth_list);
    @memset(depth_list, .{ .depth = 1, .script = "\x51" });
    if (tree.buildFromLeaves(testing.allocator, k, depth_list)) |_| {
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqualStrings("TooManyLeaves", @errorName(e));

    const weights = try testing.allocator.alloc(tree.WeightedLeaf, n);
    defer testing.allocator.free(weights);
    @memset(weights, .{ .weight = 1, .script = "\x51" });
    if (tree.huffmanLeaves(testing.allocator, weights)) |list| {
        testing.allocator.free(list);
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqualStrings("TooManyLeaves", @errorName(e));
}

test "panic sweep: exactly max_leaves leaves still build" {
    const k = try bip340.XOnlyPublicKey.fromBytes(.{
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    });
    const weights = try testing.allocator.alloc(tree.WeightedLeaf, 1 << 16);
    defer testing.allocator.free(weights);
    @memset(weights, .{ .weight = 1, .script = "\x51" });
    const list = try tree.huffmanLeaves(testing.allocator, weights);
    defer testing.allocator.free(list);
    try testing.expectEqual(@as(usize, 1 << 16), list.len);
    var info = try tree.buildFromLeaves(testing.allocator, k, list);
    defer info.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1 << 16), info.leaves.len);
}

/// The output x and parity a block with this path commits to, computed with the public fold itself, so that only
/// the path-shape guards of `verifyCommitment` can turn it down.
fn verifiesOwnRoot(path: []const u8) !bool {
    const k = try bip340.XOnlyPublicKey.fromBytes(.{
        0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
        0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
    });
    var cb: tree.ControlBlock = .{ .leaf_version = 0xc0, .output_parity = 0, .internal_key = k.toBytes(), .path = path };
    const q = try root.tweakPublicKey(k, cb.merkleRoot(tree.tapLeafHash(0xc0, "\x51")));
    cb.output_parity = q.output.parity;
    return cb.verifyCommitment(q.output.x, "\x51");
}

test "panic sweep: verifyCommitment refuses a ragged path and a 129th node, and takes 128 nodes" {
    const bytes: [32 * 129]u8 = @splat(0x5a);
    try testing.expect(try verifiesOwnRoot(bytes[0..32]));
    // The fold ignores the stray byte, so the commitment itself matches: only the shape check says no.
    try testing.expect(!try verifiesOwnRoot(bytes[0..33]));
    try testing.expect(try verifiesOwnRoot(bytes[0 .. 32 * 128]));
    try testing.expect(!try verifiesOwnRoot(bytes[0 .. 32 * 129]));
}
