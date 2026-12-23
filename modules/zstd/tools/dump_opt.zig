// SPDX-License-Identifier: MIT
//! Write the inputs and dictionaries of `testdata/opt_inputs.zig` and a
//! manifest of its cases for `tools/gen-opt-goldens.sh`.
//!
//!   zig run --dep inputs -Mroot=modules/zstd/tools/dump_opt.zig \
//!       -Minputs=modules/zstd/src/testdata/opt_inputs.zig -- <out-dir>
//!
//! `<out-dir>/manifest.txt`: "name level params dict", `dict` being "-",
//! "raw" (`<name>.dict`), "full" or "load" (`zd-bytes.zdict`, as a CDict or
//! loaded) or "adv" (`<name>.dict` through `ZSTD_createCDict_advanced2`); `<out-dir>/samples/`
//! holds the training samples.

const std = @import("std");
const inputs = @import("inputs");

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    var args = init.minimal.args.iterate();
    _ = args.next();
    const path = args.next() orelse return error.MissingOutDir;
    const dir = try std.Io.Dir.cwd().createDirPathOpen(io, path, .{});

    const samples = try dir.createDirPathOpen(io, "samples", .{});
    var sample: [inputs.sample_len]u8 = undefined;
    var name_buf: [64]u8 = undefined;
    for (0..inputs.samples) |i| {
        inputs.fillSample(i, &sample);
        try samples.writeFile(io, .{ .sub_path = try std.mem.print(&name_buf, "{d}", .{i}), .data = &sample });
    }

    var manifest: std.ArrayList(u8) = .empty;
    defer manifest.deinit(gpa);
    for (inputs.cases) |c| {
        const buf = try gpa.alloc(u8, inputs.len(c.input));
        defer gpa.free(buf);
        try inputs.fill(gpa, c.input, buf);
        try dir.writeFile(io, .{ .sub_path = c.name, .data = buf });
        if (c.dict == .cdict or c.dict == .cdict_adv) {
            const dict = try gpa.alloc(u8, inputs.dictLen(c.input));
            defer gpa.free(dict);
            try inputs.fillDict(gpa, c.input, buf, dict);
            const sub = try std.mem.print(&name_buf, "{s}.dict", .{c.name});
            try dir.writeFile(io, .{ .sub_path = sub, .data = dict });
        }
        const kind: []const u8 = switch (c.dict) {
            .none => "-",
            .cdict => "raw",
            .cdict_full => "full",
            .load_full => "load",
            .cdict_adv => "adv",
        };
        try manifest.print(gpa, "{s} {d} {s} {s}\n", .{ c.name, c.level, c.params, kind });
    }
    try dir.writeFile(io, .{ .sub_path = "manifest.txt", .data = manifest.items });
}
