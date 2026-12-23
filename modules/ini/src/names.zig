// SPDX-License-Identifier: MIT

//! Section and key names as hash-table keys: keyed SipHash, optionally ASCII-case-folded.

const std = @import("std");
const keyedhash = @import("keyedhash");

/// Hash of a name of group `group`, ASCII-case-folded when `fold`, under `key`.
pub fn hash(key: keyedhash.Key, group: u32, fold: bool, s: []const u8) u64 {
    var h = key.hasher();
    h.update(std.mem.asBytes(&group));
    if (!fold) {
        h.update(s);
        return h.finalInt();
    }
    var buf: [64]u8 = undefined;
    var i: usize = 0;
    while (i < s.len) {
        const n = @min(buf.len, s.len - i);
        for (s[i..][0..n], buf[0..n]) |c, *o| o.* = std.ascii.toLower(c);
        h.update(buf[0..n]);
        i += n;
    }
    return h.finalInt();
}

pub fn eql(fold: bool, a: []const u8, b: []const u8) bool {
    return if (fold) std.ascii.eqlIgnoreCase(a, b) else std.mem.eql(u8, a, b);
}
