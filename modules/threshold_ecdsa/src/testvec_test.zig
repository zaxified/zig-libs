// SPDX-License-Identifier: MIT

//! Access to `testdata/vectors.json` (generated from the P0 oracle's committed fixtures
//! by `tools/cggmp24/emit_zig_vectors.py`; never edited by hand). Tests only.

const std = @import("std");
const num = @import("num.zig");
const Int = num.Int;

pub const json_bytes = @embedFile("testdata/vectors.json");

pub const Vectors = struct {
    parsed: std.json.Parsed(std.json.Value),

    pub fn load(allocator: std.mem.Allocator) !Vectors {
        return .{ .parsed = try std.json.parseFromSlice(std.json.Value, allocator, json_bytes, .{}) };
    }

    pub fn deinit(self: *Vectors) void {
        self.parsed.deinit();
    }

    pub fn root(self: *const Vectors) std.json.Value {
        return self.parsed.value;
    }
};

/// `v[k1][k2]…` for object keys.
pub fn get(v: std.json.Value, keys: []const []const u8) std.json.Value {
    var cur = v;
    for (keys) |k| cur = cur.object.get(k) orelse std.debug.panic("vectors.json: missing key {s}", .{k});
    return cur;
}

pub fn str(v: std.json.Value, keys: []const []const u8) []const u8 {
    return get(v, keys).string;
}

pub fn int(v: std.json.Value, keys: []const []const u8) Int {
    return Int.fromHex(str(v, keys)) catch @panic("vectors.json: bad integer");
}

/// Hex → bytes in `buf` (returns the slice).
pub fn bytes(buf: []u8, h: []const u8) []u8 {
    const out = std.fmt.hexToBytes(buf, h) catch @panic("vectors.json: bad hex");
    return out;
}

pub fn fixed(comptime n: usize, v: std.json.Value, keys: []const []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    const h = str(v, keys);
    if (h.len != 2 * n) @panic("vectors.json: wrong length");
    _ = bytes(&out, h);
    return out;
}

/// `s + 1 mod q` (tamper helper).
pub fn scalarPlusOne(s: *const [32]u8) [32]u8 {
    const Fq = std.crypto.ecc.Secp256k1.scalar.Scalar;
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    const a = Fq.fromBytes(s.*, .big) catch @panic("non-canonical");
    return a.add(Fq.fromBytes(one, .big) catch unreachable).toBytes(.big);
}

/// The ring-Pedersen parameters under `f.aux`.
pub fn aux(f: std.json.Value) !@import("common.zig").Aux {
    const Aux = @import("common.zig").Aux;
    return Aux.init(&int(f, &.{ "aux", "hat_n" }), &int(f, &.{ "aux", "s" }), &int(f, &.{ "aux", "t" }));
}
