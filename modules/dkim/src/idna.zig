// SPDX-License-Identifier: MIT

//! U-labels to A-labels (RFC 5891 through UTS #46) for internationalized mail (RFC 8616). The
//! only place that reaches the IDNA tables: a program that never names `idnaToAscii` does not
//! carry them.

const std = @import("std");
const unitext = @import("unitext");

/// Turns a name with non-ASCII labels into its ASCII form, allocated with `gpa`.
pub const ToAscii = *const fn (gpa: std.mem.Allocator, name: []const u8) error{ OutOfMemory, InvalidDomain }![]const u8;

/// The `ToAscii` of this repository: `unitext.idna.toAscii` with the DNS length rules.
pub fn idnaToAscii(gpa: std.mem.Allocator, name: []const u8) error{ OutOfMemory, InvalidDomain }![]const u8 {
    return unitext.idna.toAscii(gpa, name, .{ .verify_dns_length = true, .max_output = 4096 }) catch |err| switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidUtf8, error.TooLarge, error.InvalidDomain => error.InvalidDomain,
    };
}

test "U-labels become A-labels" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try std.testing.expectEqualStrings("xn--bcher-kva.example", try idnaToAscii(a, "b\xc3\xbccher.example"));
    try std.testing.expectError(error.InvalidDomain, idnaToAscii(a, "\xff.example"));
    try std.testing.expectError(error.InvalidDomain, idnaToAscii(a, "\xc3\xbc..example"));
}
