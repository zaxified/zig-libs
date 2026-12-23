// SPDX-License-Identifier: MIT

//! The steering program run by a small interpreter of the classic BPF subset it
//! uses (the kernel's verdict is in `socket_test.zig`).

const std = @import("std");
const testing = std.testing;
const steer = @import("steer.zig");

fn interpret(prog: []const steer.Instruction, payload: []const u8) u32 {
    var a: u32 = 0;
    var pc: usize = 0;
    while (pc < prog.len) {
        const i = prog[pc];
        pc += 1;
        switch (i.code) {
            0x80 => a = @intCast(payload.len),
            0x30 => {
                if (i.k >= payload.len) return 0;
                a = payload[i.k];
            },
            0x35 => pc += if (a >= i.k) i.jt else i.jf,
            0x45 => pc += if (a & i.k != 0) i.jt else i.jf,
            0xa4 => a ^= i.k,
            0x16 => return a,
            0x06 => return i.k,
            else => unreachable,
        }
    }
    unreachable;
}

test "steering program: short header names the socket, the rest goes to the hash" {
    const p = steer.program(.{ .offset = 1, .hash_mask = 0x80, .xor = 0x5a });
    try testing.expectEqual(@as(u32, 3), interpret(&p, &.{ 0x40, 3 ^ 0x5a, 9 }));
    try testing.expectEqual(@as(u32, 3), interpret(&p, &.{ 0x40, 3 ^ 0x5a }));
    try testing.expectEqual(steer.by_hash, interpret(&p, &.{ 0xc0, 3 ^ 0x5a }));
    try testing.expectEqual(steer.by_hash, interpret(&p, &.{0x40}));
    try testing.expectEqual(steer.by_hash, interpret(&p, &.{}));
}

test "steering program: offset, mask and xor are the caller's" {
    const p = steer.program(.{ .offset = 4, .hash_mask = 0x03, .xor = 0 });
    try testing.expectEqual(@as(u32, 7), interpret(&p, &.{ 0xfc, 0, 0, 0, 7 }));
    try testing.expectEqual(steer.by_hash, interpret(&p, &.{ 0x01, 0, 0, 0, 7 }));
    try testing.expectEqual(steer.by_hash, interpret(&p, &.{ 0x02, 0, 0, 0, 7 }));
    try testing.expectEqual(steer.by_hash, interpret(&p, &.{ 0x00, 0, 0, 0 }));
    const far = steer.program(.{ .offset = std.math.maxInt(u16), .hash_mask = 0, .xor = 0xff });
    try testing.expectEqual(@as(u32, 65536), far[1].k);
    try testing.expectEqual(steer.by_hash, interpret(&far, &.{ 1, 2, 3 }));
}

test "steering instruction is the kernel's sock_filter" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(steer.Instruction));
}
