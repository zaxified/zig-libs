// SPDX-License-Identifier: MIT

//! Compress and decompress a file with Zstandard, and check the round trip.
//!
//! Shows: `zstd.compressAlloc` with a content checksum, `zstd.decompressAlloc`
//! with a bound on the output size, writing a result so that the target is
//! either the old file or the complete new one.
//!
//! Run:
//!   ./zig-out/bin/zstd-file c report.txt report.txt.zst
//!   ./zig-out/bin/zstd-file d report.txt.zst report.txt
//!   ./zig-out/bin/zstd-file check report.txt
//! The .zst files are ordinary Zstandard frames, readable by the `zstd` tool.
//!
//! Limits:
//! - Whole files in memory: at most 1 GiB of data (for `d`, the compressed
//!   form of that), and `d` never writes more (a small hostile file cannot ask
//!   for it). For larger ones use the module's streaming API.
//! - An existing output file is replaced without asking.
//! - File times and permissions are not copied.

const std = @import("std");
const zstd = @import("zstd");

const max_size = 1 << 30;
const options: zstd.Options = .{ .checksum = true };

fn usage() noreturn {
    std.log.err("usage: zstd-file c|d <in> <out> | zstd-file check <file>", .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;

    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 3) usage();
    const Command = enum { c, d, check };
    const command = std.meta.stringToEnum(Command, args[1]) orelse usage();
    if (args.len != @as(usize, if (command == .check) 3 else 4)) usage();

    const cwd = std.Io.Dir.cwd();
    // `c` can grow incompressible data a little: `d` must still read it back.
    const read_limit = if (command == .d) zstd.compressBound(max_size) else max_size;
    const input = try cwd.readFileAlloc(io, args[2], gpa, .limited(read_limit));
    defer gpa.free(input);

    if (command == .check) {
        const packed_bytes = try zstd.compressAlloc(gpa, input, options);
        defer gpa.free(packed_bytes);
        const back = try zstd.decompressAlloc(gpa, packed_bytes, max_size);
        defer gpa.free(back);
        if (!std.mem.eql(u8, input, back)) return error.RoundTripMismatch;
        std.log.info("ok: {d} -> {d} -> {d} bytes, equal", .{ input.len, packed_bytes.len, back.len });
        return;
    }

    const output = if (command == .c)
        try zstd.compressAlloc(gpa, input, options)
    else
        try zstd.decompressAlloc(gpa, input, max_size); // verifies the checksum
    defer gpa.free(output);

    // A temporary file, renamed over the target once it is complete.
    var target = try cwd.createFileAtomic(io, args[3], .{ .replace = true });
    defer target.deinit(io);
    try target.file.writeStreamingAll(io, output);
    // `replace` only renames: without this a power loss can leave the new name
    // on an empty file, with the old content already gone.
    try target.file.sync(io);
    try target.replace(io);
}
