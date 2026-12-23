// SPDX-License-Identifier: MIT

//! The classic BPF program that steers a `SO_REUSEPORT` group by one octet of
//! the UDP payload. Pure; `Socket.attachCidSteering` hands it to the kernel.

const std = @import("std");

/// `struct sock_filter` of `linux/filter.h`.
pub const Instruction = extern struct { code: u16, jt: u8, jf: u8, k: u32 };

pub const Steering = struct {
    /// Which payload octet names the socket.
    offset: u16 = 1,
    /// Datagrams whose first octet has any of these bits set are left to the
    /// kernel's hash (0x80: the QUIC long header).
    hash_mask: u8 = 0x80,
    /// The octet is XORed with this; the result is the socket's index in the
    /// group, in the order of `bind`. An index no socket has falls to the hash.
    xor: u8 = 0,
};

const ld_len = 0x80; // BPF_LD | BPF_W | BPF_LEN
const ld_byte = 0x30; // BPF_LD | BPF_B | BPF_ABS
const jge = 0x35; // BPF_JMP | BPF_JGE | BPF_K
const jset = 0x45; // BPF_JMP | BPF_JSET | BPF_K
const xor_k = 0xa4; // BPF_ALU | BPF_XOR | BPF_K
const ret_a = 0x16; // BPF_RET | BPF_A
const ret_k = 0x06; // BPF_RET | BPF_K

/// The answer that means "no choice": the kernel falls back to its hash.
pub const by_hash: u32 = 0xffff_ffff;

pub fn program(s: Steering) [8]Instruction {
    return .{
        // A load past the end makes a classic filter answer 0, which would send
        // every short datagram to the first socket: check the length first.
        .{ .code = ld_len, .jt = 0, .jf = 0, .k = 0 },
        .{ .code = jge, .jt = 0, .jf = 5, .k = @as(u32, s.offset) + 1 },
        .{ .code = ld_byte, .jt = 0, .jf = 0, .k = 0 },
        .{ .code = jset, .jt = 3, .jf = 0, .k = s.hash_mask },
        .{ .code = ld_byte, .jt = 0, .jf = 0, .k = s.offset },
        .{ .code = xor_k, .jt = 0, .jf = 0, .k = s.xor },
        .{ .code = ret_a, .jt = 0, .jf = 0, .k = 0 },
        .{ .code = ret_k, .jt = 0, .jf = 0, .k = by_hash },
    };
}

test {
    _ = @import("steer_test.zig");
}
