// SPDX-License-Identifier: MIT
//! Write the inputs of `testdata/chunk_cases.zig` and a manifest of its
//! cases for `tools/gen-chunk-goldens.sh`.
//!
//!   zig run --dep cases -Mroot=modules/zstd/tools/dump_chunks.zig \
//!       -Mcases=modules/zstd/src/testdata/chunk_cases.zig -- <out-dir>
//!
//! `<out-dir>/manifest.txt`: "c name x wlog clog hlog slog mml tlen strategy
//! c|b dictoff dictlen off:len..." and "s name level x mode schedule".

const std = @import("std");
const cases = @import("cases");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    var args = init.minimal.args.iterate();
    _ = args.next();
    const path = args.next() orelse return error.MissingOutDir;
    const dir = try std.Io.Dir.cwd().createDirPathOpen(io, path, .{});
    var manifest: std.ArrayList(u8) = .empty;
    defer manifest.deinit(gpa);
    for (cases.chunks) |c| {
        const buf = try gpa.alloc(u8, c.input.len);
        defer gpa.free(buf);
        c.input.fill(buf);
        try dir.writeFile(io, .{ .sub_path = c.name, .data = buf });
        try manifest.print(gpa, "c {s} {d} {d} {d} {d} {d} {d} {d} {d} {s} {d} {d} {s}\n", .{
            c.name,                    @intFromBool(c.correct_often), c.window_log,
            c.chain_log,               c.hash_log,                    c.search_log,
            c.min_match,               c.target_length,               @backingInt(c.strategy),
            if (c.block) "b" else "c", c.dict_off,                    c.dict_len,
            c.ops,
        });
    }
    for (cases.streams) |c| {
        const src = try gpa.alloc(u8, c.input.len);
        defer gpa.free(src);
        c.input.fill(src);
        try dir.writeFile(io, .{ .sub_path = c.name, .data = src });
        var x = false;
        var it = std.mem.tokenizeScalar(u8, c.schedule, ',');
        while (it.next()) |tok| x = x or std.mem.eql(u8, tok, "x");
        if (c.dict) |d| {
            const dict = try gpa.alloc(u8, d.input.len);
            defer gpa.free(dict);
            d.input.fill(dict);
            if (d.from_src) {
                const n = @min(dict.len, src.len / 2);
                @memcpy(dict[0..n], src[src.len / 3 ..][0..n]);
            }
            var name_buf: [64]u8 = undefined;
            try dir.writeFile(io, .{ .sub_path = try std.mem.print(&name_buf, "{s}.dict", .{c.name}), .data = dict });
        }
        try manifest.print(gpa, "s {s} {d} {d} {s} {s}\n", .{ c.name, c.level, @intFromBool(x), @tagName(c.dict_mode), c.schedule });
    }
    try dir.writeFile(io, .{ .sub_path = "manifest.txt", .data = manifest.items });
}
