// SPDX-License-Identifier: MIT
//! The optimal parser's rare branches, byte-exact against libzstd 1.5.7
//! (`testdata/opt_inputs.zig`; goldens from `tools/gen-opt-goldens.sh`).

const std = @import("std");
const zstd = @import("root.zig");
const params = @import("params.zig");
const stream_test = @import("stream_test.zig");
const param_test = @import("param_test.zig");
const inputs = @import("testdata/opt_inputs.zig");
const goldens = @import("testdata/opt_goldens.zig");

const bytes_dict = @embedFile("testdata/zd-bytes.zdict");

fn goldenOf(name: []const u8) !goldens.Golden {
    for (goldens.rows) |g| if (std.mem.eql(u8, g.name, name)) return g;
    return error.NoGolden;
}

fn runCase(gpa: std.mem.Allocator, c: inputs.Case) !void {
    const src = try gpa.alloc(u8, inputs.len(c.input));
    defer gpa.free(src);
    try inputs.fill(gpa, c.input, src);

    var adv: zstd.Advanced = .{};
    var hint: ?u32 = null;
    var it = std.mem.tokenizeScalar(u8, if (std.mem.eql(u8, c.params, "-")) "" else c.params, ',');
    while (it.next()) |tok| {
        // libzstd spells the switch as a number; `applyParam` reads it
        try std.testing.expect(try param_test.applyParam(&adv, &hint, tok));
    }

    var cdict: ?zstd.CDict = null;
    defer if (cdict) |*cd| cd.deinit();
    switch (c.dict) {
        .none => {},
        .cdict => {
            const dict = try gpa.alloc(u8, inputs.dictLen(c.input));
            defer gpa.free(dict);
            try inputs.fillDict(gpa, c.input, src, dict);
            cdict = try zstd.CDict.init(gpa, dict, c.level);
        },
        .cdict_full => cdict = try zstd.CDict.init(gpa, bytes_dict, c.level),
        .load_full => {},
        .cdict_adv => {
            const dict = try gpa.alloc(u8, inputs.dictLen(c.input));
            defer gpa.free(dict);
            try inputs.fillDict(gpa, c.input, src, dict);
            cdict = try zstd.CDict.initAdvanced(gpa, dict, .{ .level = c.level, .content_type = .raw_content, .advanced = adv });
        },
    }

    const out = try gpa.alloc(u8, zstd.compressBound(src.len));
    defer gpa.free(out);
    const n = try zstd.compress(gpa, out, src, .{
        .level = c.level,
        .checksum = false,
        .advanced = adv,
        .dictionary = if (cdict) |*cd| .{ .cdict = cd } else if (c.dict == .load_full) .{ .raw = .{ .bytes = bytes_dict } } else .none,
    });

    const g = try goldenOf(c.name);
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(out[0..n], &digest, .{});
    const hex = std.fmt.bytesToHex(digest, .lower);
    if (n != g.len or !std.mem.eql(u8, &hex, g.sha256)) {
        std.debug.print("{s}: {d} bytes {s}, libzstd {d} bytes {s}\n", .{ c.name, n, &hex, g.len, g.sha256 });
        return error.TestExpectedEqual;
    }
}

test "optimal parser corner inputs byte-exact against libzstd" {
    // `-Dprofile=small` compiles only `fast` and `dfast`
    if (!params.all_strategies) return error.SkipZigTest;
    for (inputs.cases) |c| try runCase(std.testing.allocator, c);
}

test "a wrapped window sends btopt blocks to the extDict parser" {
    if (!params.all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var src: [20_000]u8 = undefined;
    for (&src, 0..) |*b, i| b.* = @intCast((i * 7 + i / 911) % 251);
    const res = try stream_test.runOn(gpa, null, &src, 16, false, "w10,c1000,f0,c*,e0", .none);
    defer gpa.free(res.out);
    try std.testing.expect(res.ext_dict_blocks > 0);
}
