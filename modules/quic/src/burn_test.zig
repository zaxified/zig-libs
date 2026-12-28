// SPDX-License-Identifier: MIT

//! Where `burn.stack` clears: called alone on a painted stack of its own, in every optimize mode. The
//! residue tests (`connection_stackprobe_test.zig`, `endpoint_stackprobe_test.zig`) look for secrets, in
//! ReleaseFast and ReleaseSmall only, and do not notice a hole at the lower end of a large burn.

const std = @import("std");
const builtin = @import("builtin");
const burn = @import("burn.zig");
const testing = std.testing;

const paint = 0xc7;
/// Room for the largest burn, and for what a build without optimization keeps beside it.
var area: [64 << 10]u8 align(64) = undefined;

/// `f()` with the stack pointer at `top`. What a C function may destroy is named, whether `burn.stack` uses it or not.
noinline fn callOn(top: usize, f: *const fn () callconv(.c) void) void {
    switch (builtin.cpu.arch) {
        .x86_64 => asm volatile (
            \\ movq %%rsp, %%rbx
            \\ movq %%r12, %%rsp
            \\ callq *%%r13
            \\ movq %%rbx, %%rsp
            :
            : [top] "{r12}" (top),
              [f] "{r13}" (f),
            : .{ .rax = true, .rbx = true, .rcx = true, .rdx = true, .rsi = true, .rdi = true, .r8 = true, .r9 = true, .r10 = true, .r11 = true, .xmm0 = true, .xmm1 = true, .xmm2 = true, .xmm3 = true, .xmm4 = true, .xmm5 = true, .xmm6 = true, .xmm7 = true, .xmm8 = true, .xmm9 = true, .xmm10 = true, .xmm11 = true, .xmm12 = true, .xmm13 = true, .xmm14 = true, .xmm15 = true, .memory = true }),
        .aarch64 => asm volatile (
            \\ mov x19, sp
            \\ mov sp, x20
            \\ blr x21
            \\ mov sp, x19
            :
            : [top] "{x20}" (top),
              [f] "{x21}" (f),
            : .{ .x0 = true, .x1 = true, .x2 = true, .x3 = true, .x4 = true, .x5 = true, .x6 = true, .x7 = true, .x8 = true, .x9 = true, .x10 = true, .x11 = true, .x12 = true, .x13 = true, .x14 = true, .x15 = true, .x16 = true, .x17 = true, .x19 = true, .lr = true, .v0 = true, .v1 = true, .v2 = true, .v3 = true, .v4 = true, .v5 = true, .v6 = true, .v7 = true, .v16 = true, .v17 = true, .v18 = true, .v19 = true, .v20 = true, .v21 = true, .v22 = true, .v23 = true, .v24 = true, .v25 = true, .v26 = true, .v27 = true, .v28 = true, .v29 = true, .v30 = true, .v31 = true, .nzcv = true, .memory = true }),
        else => comptime unreachable,
    }
}

fn Alone(comptime n: usize) type {
    return struct {
        fn f() callconv(.c) void {
            burn.stack(n);
        }
    };
}

test "burn: the stack is cleared from the saved frame pointer down, without a hole" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    switch (builtin.cpu.arch) {
        .x86_64, .aarch64 => {},
        else => return error.SkipZigTest,
    }
    inline for (.{ burn.secret_burn, burn.mask_burn, burn.reset_burn, burn.challenge_burn, burn.draw_burn, burn.init_burn }) |n| {
        // Both places a frame can have within 32 octets.
        for ([_]usize{ 0, 16 }) |shift| {
            @memset(&area, paint);
            const top = area.len - 64 - shift;
            callOn(@intFromPtr(&area) + top, Alone(n).f);
            std.mem.doNotOptimizeAway(&area);
            // The longest run of zeros.
            var gap: usize = 0;
            var run: usize = 0;
            var i = top;
            while (i > 0) {
                const end = i;
                while (i > 0 and area[i - 1] == 0) i -= 1;
                if (end - i > run) {
                    run = end - i;
                    gap = top - end;
                }
                if (i > 0) i -= 1;
            }
            errdefer std.debug.print("{t}, burn of {d}, shift {d}: {d} octets cleared, {d} above them not\n", .{ builtin.mode, n, shift, run, gap });
            try testing.expect(run >= n);
            // The return address and the frame pointer; arm64 built for size saves one register more. A Debug
            // build keeps its variables there, and no burn is claimed to cover it.
            const above: usize = if (builtin.cpu.arch == .aarch64 and builtin.mode == .small) 32 else 16;
            if (builtin.mode != .debug) try testing.expect(gap <= above);
            for (area[top..]) |octet| try testing.expectEqual(@as(u8, paint), octet);
        }
    }
}
