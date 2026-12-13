// SPDX-License-Identifier: MIT

//! Where something computed from a secret stops being one. Only ctgrind
//! notices; without `-fvalgrind` nothing here does anything.

const std = @import("std");
const define = std.valgrind.memcheck.makeMemDefined;

/// A signature.
pub inline fn bytes(b: []const u8) void {
    define(b);
}

/// An encrypted message of `olm` or `megolm`, as it goes to the server.
pub inline fn message(m: anytype) void {
    define(std.mem.asBytes(m));
    if (@typeInfo(@TypeOf(m.*)) == .@"struct") return define(m.ciphertext);
    switch (m.*) {
        .prekey => |*p| define(p.message.ciphertext),
        .normal => |*n| define(n.ciphertext),
    }
}

/// The text of a decrypted message: JSON, which is read byte by byte. Its
/// length comes out of the padding, and `arena`, where it lies, knows it too.
pub inline fn text(arena: *std.heap.ArenaAllocator, t: []const u8) []const u8 {
    if (arena.state.used_list) |node| define(std.mem.asBytes(node));
    var s = t;
    define(std.mem.asBytes(&s));
    define(s);
    return s;
}
