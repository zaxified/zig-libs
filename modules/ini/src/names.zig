// SPDX-License-Identifier: MIT

//! Section and key names as hash-table keys: keyed SipHash, optionally ASCII-case-folded.

const std = @import("std");
const keyedhash = @import("keyedhash");

/// Hash of a name, ASCII-case-folded when `fold`, under `key`; of a name of
/// group `group` when there is one.
pub fn hash(key: *const keyedhash.Key, group: ?u32, fold: bool, s: []const u8) u64 {
    if (!fold) return oneShot(key, group, s);
    var buf: [64]u8 = undefined;
    if (s.len <= buf.len) return oneShot(key, group, std.ascii.lowerString(&buf, s));
    var h = key.hasher();
    if (group) |g| h.update(std.mem.asBytes(&std.mem.nativeToLittle(u64, g)));
    var rest = s;
    while (rest.len != 0) {
        const n = @min(buf.len, rest.len);
        h.update(std.ascii.lowerString(&buf, rest[0..n]));
        rest = rest[n..];
    }
    return h.finalInt();
}

inline fn oneShot(key: *const keyedhash.Key, group: ?u32, s: []const u8) u64 {
    return if (group) |g| key.hashTagged(g, s) else key.hash(s);
}

pub fn eql(fold: bool, a: []const u8, b: []const u8) bool {
    return if (fold) std.ascii.eqlIgnoreCase(a, b) else std.mem.eql(u8, a, b);
}

test "hash: folding is the hash of the lower-case name, at every length" {
    const key: keyedhash.Key = .{ .bytes = "0123456789abcdef".* };
    var mixed: [200]u8 = undefined;
    var lower: [200]u8 = undefined;
    for (&mixed, &lower, 0..) |*m, *l, i| {
        m.* = @truncate(i *% 31 +% 60);
        l.* = std.ascii.toLower(m.*);
    }
    for (0..mixed.len + 1) |n| {
        try std.testing.expectEqual(hash(&key, null, false, lower[0..n]), hash(&key, null, true, mixed[0..n]));
        try std.testing.expectEqual(hash(&key, 7, false, lower[0..n]), hash(&key, 7, true, mixed[0..n]));
        try std.testing.expect(hash(&key, 7, false, lower[0..n]) != hash(&key, 8, false, lower[0..n]));
    }
}
