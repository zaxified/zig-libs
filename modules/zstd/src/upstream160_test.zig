// SPDX-License-Identifier: MIT
//! Defects libzstd 1.6.0 fixed and this port had taken over from 1.5.7.
//! Every frame here is hand-made; what is refused was accepted before.

const std = @import("std");
const zstd = @import("root.zig");
const kats = @import("testdata/dict_kats.zig");

const gpa = std.testing.allocator;

const magic = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd };

const BlockType = enum(u2) { raw, rle, compressed };

fn blockHeader(kind: BlockType, size: usize, last: bool) [3]u8 {
    var h: [3]u8 = undefined;
    std.mem.writeInt(u24, &h, @intCast((size << 3) | (@as(usize, @backingInt(kind)) << 1) | @intFromBool(last)), .little);
    return h;
}

/// A last compressed block: `lits` (under 32), then one match of 8 bytes at
/// `offset` after all of them.
fn matchBlock(f: *std.ArrayList(u8), lits: []const u8, offset: u32) !void {
    var b: std.ArrayList(u8) = .empty;
    defer b.deinit(gpa);
    try b.append(gpa, @intCast(lits.len << 3)); // raw literals, 1-byte header
    try b.appendSlice(gpa, lits);
    // one sequence, a one-symbol table for each code; the extra bits of the
    // offset under the end mark are `offset + 3` itself
    const v = offset + 3;
    const code = std.math.log2_int(u32, v);
    try b.appendSlice(gpa, &.{ 1, 0x54, @intCast(lits.len), code, 8 - 3 });
    try b.appendSlice(gpa, std.mem.asBytes(&std.mem.nativeToLittle(u32, v))[0 .. code / 8 + 1]);
    try f.appendSlice(gpa, &blockHeader(.compressed, b.items.len, true));
    try f.appendSlice(gpa, b.items);
}

/// `z` through `s` in inputs of one byte: the output in `out`.
fn byteByByte(s: *zstd.DecompressStream, z: []const u8, out: []u8) ![]u8 {
    var o: zstd.OutBuffer = .{ .dst = out };
    var hint: usize = 1;
    for (0..z.len) |k| {
        var in: zstd.InBuffer = .{ .src = z[k..][0..1] };
        while (in.pos < in.src.len) hint = try s.decompressStream(&o, &in);
    }
    if (hint != 0) return error.Truncated;
    return out[0..o.pos];
}

fn streamed(z: []const u8, out: []u8) ![]u8 {
    var s = try zstd.DecompressStream.init(gpa, .{});
    defer s.deinit();
    return byteByByte(&s, z, out);
}

test "a match past the window into the older lap of the ring buffer is refused" {
    // window and blocks of 1 KB, a ring of 3 KB and a little: the fourth
    // block starts it over, with all three earlier blocks still in it
    var content: [3072]u8 = undefined;
    for (&content, 0..) |*c, i| c.* = @truncate(i *% 167 +% i / 256);
    for ([_]struct { offset: u32, ok: bool }{
        .{ .offset = 1000, .ok = true },
        .{ .offset = 1024 + 4, .ok = true }, // as far as the window at the block's start
        .{ .offset = 1024 + 5, .ok = false },
        .{ .offset = 1500, .ok = false },
        .{ .offset = 3072, .ok = false },
    }) |c| {
        var f: std.ArrayList(u8) = .empty;
        defer f.deinit(gpa);
        try f.appendSlice(gpa, &magic ++ [_]u8{ 0, 0 });
        for (0..3) |i| {
            try f.appendSlice(gpa, &blockHeader(.raw, 1024, false));
            try f.appendSlice(gpa, content[i * 1024 ..][0..1024]);
        }
        try matchBlock(&f, "abcd", c.offset);
        var out: [4096]u8 = undefined;
        if (c.ok) {
            const got = try streamed(f.items, &out);
            try std.testing.expectEqual(@as(usize, 3072 + 4 + 8), got.len);
            try std.testing.expectEqualSlices(u8, got[3076 - c.offset ..][0..8], got[3076..]);
        } else try std.testing.expectError(error.CorruptionDetected, streamed(f.items, &out));
    }
}

test "a dictionary longer than the window is reachable in full until a window is decoded" {
    var dict: [3000]u8 = undefined;
    for (&dict, 0..) |*c, i| c.* = @truncate(i *% 91 +% i / 256);
    var f: std.ArrayList(u8) = .empty;
    defer f.deinit(gpa);
    try f.appendSlice(gpa, &magic ++ [_]u8{ 0, 0 });
    try f.appendSlice(gpa, &blockHeader(.raw, 2, false));
    try f.appendSlice(gpa, "xy");
    try matchBlock(&f, "abcd", 2900);
    var s = try zstd.DecompressStream.init(gpa, .{ .dictionary = &dict });
    defer s.deinit();
    var out: [64]u8 = undefined;
    const got = try byteByByte(&s, f.items, &out);
    try std.testing.expectEqualStrings("xyabcd", got[0..6]);
    try std.testing.expectEqualSlices(u8, dict[3000 + 6 - 2900 ..][0..8], got[6..]);
}

test "the literals' padding is zero, whatever the block before left there" {
    // literals raw (too near the block's end to be read in place), RLE and
    // Huffman-coded
    const text = try gpa.alloc(u8, 5000);
    defer gpa.free(text);
    var prng: std.Random.DefaultPrng = .init(1);
    for (text) |*c| c.* = "aaaabbbccdefghij"[prng.random().uintLessThan(usize, 16)];
    const huffman = try zstd.compressAlloc(gpa, text, .{ .level = 1 });
    defer gpa.free(huffman);
    var raw: std.ArrayList(u8) = .empty;
    defer raw.deinit(gpa);
    try raw.appendSlice(gpa, &magic ++ [_]u8{ 0, 0 });
    try matchBlock(&raw, "abcdefgh", 3);
    const rle = magic ++ [_]u8{ 0, 0 } ++ blockHeader(.compressed, 3, true) ++ [_]u8{ (20 << 3) | 1, 'r', 0 };
    var out: [8192]u8 = undefined;
    for ([_][]const u8{ huffman, raw.items, &rle }) |z| {
        var d = try zstd.Decompressor.init(gpa, .{});
        defer d.deinit();
        @memset(&d.st.lit_buf, 0xaa);
        _ = try d.decompress(&out, z);
        try std.testing.expectEqual(@as([*]const u8, &d.st.lit_buf), d.st.lit_src.ptr);
        try std.testing.expect(d.st.lit_end > 0);
        try std.testing.expect(std.mem.allEqual(u8, d.st.lit_buf[d.st.lit_end..][0..32], 0));
        try std.testing.expectEqual(@as(u8, 0xaa), d.st.lit_buf[d.st.lit_end + 32]);
    }
}

test "an empty block is a raw one, last or not" {
    var out: [16]u8 = undefined;
    const tail = blockHeader(.raw, 1, true) ++ [_]u8{'x'};
    try std.testing.expectEqualStrings("x", try streamed(&(magic ++ [_]u8{ 0, 0 } ++ blockHeader(.raw, 0, false) ++ tail), &out));
    try std.testing.expectError(error.CorruptionDetected, streamed(&(magic ++ [_]u8{ 0, 0 } ++ blockHeader(.compressed, 0, false) ++ tail), &out));
    try std.testing.expectEqualStrings("", try streamed(&(magic ++ [_]u8{ 0, 0 } ++ blockHeader(.raw, 0, true)), &out));
    try std.testing.expectError(error.CorruptionDetected, streamed(&(magic ++ [_]u8{ 0, 0 } ++ blockHeader(.compressed, 0, true)), &out));
}

test "a stream that ends in an empty block before its content size is refused" {
    var out: [16]u8 = undefined;
    // single segment, a content size of one byte
    for ([_]struct { size: u8, ok: bool }{ .{ .size = 3, .ok = true }, .{ .size = 4, .ok = false }, .{ .size = 2, .ok = false } }) |c| {
        const f = magic ++ [_]u8{ 0x20, c.size } ++ blockHeader(.raw, 3, false) ++ "abc".* ++ blockHeader(.raw, 0, true);
        if (c.ok) {
            try std.testing.expectEqualStrings("abc", try streamed(&f, &out));
        } else try std.testing.expectError(error.CorruptionDetected, streamed(&f, &out));
    }
}

test "input that starts inside a frame's header is not taken for a frame" {
    // the content size (2 bytes) and the block header after it read as a
    // magic number, and the rest as a frame of five bytes
    const inner = magic ++ [_]u8{ 0x20, 5 } ++ blockHeader(.raw, 5, true) ++ "hello".*;
    const f = magic ++ [_]u8{ 0x40, 0x38 } ++ inner;
    const out = try gpa.alloc(u8, 1 << 17);
    defer gpa.free(out);
    try std.testing.expectError(error.CorruptionDetected, zstd.decompress(gpa, out, &f));
    for (1..f.len) |cut| {
        var s = try zstd.DecompressStream.init(gpa, .{});
        defer s.deinit();
        var o: zstd.OutBuffer = .{ .dst = out };
        try std.testing.expectError(error.CorruptionDetected, struct {
            fn run(st: *zstd.DecompressStream, ob: *zstd.OutBuffer, parts: [2][]const u8) !void {
                for (parts) |part| {
                    var in: zstd.InBuffer = .{ .src = part };
                    while (in.pos < in.src.len) _ = try st.decompressStream(ob, &in);
                }
            }
        }.run(&s, &o, .{ f[0..cut], f[cut..] }));
        try std.testing.expectEqual(@as(usize, 0), o.pos);
    }
}

test "a reset ends the prefix of a frame that was started, and only then" {
    var f: std.ArrayList(u8) = .empty;
    defer f.deinit(gpa);
    try f.appendSlice(gpa, &magic ++ [_]u8{ 0, 0 });
    try matchBlock(&f, "abcd", 4 + 20); // 20 bytes back in the prefix
    var out: [512]u8 = undefined;
    var s = try zstd.DecompressStream.init(gpa, .{ .prefix = kats.raw_dict });
    defer s.deinit();
    s.reset(); // nothing taken yet: the prefix waits for the first frame
    try std.testing.expectEqualStrings(kats.raw_dict[kats.raw_dict.len - 20 ..][0..8], (try byteByByte(&s, f.items, &out))[4..]);

    var t = try zstd.DecompressStream.init(gpa, .{ .prefix = kats.raw_dict });
    defer t.deinit();
    var o: zstd.OutBuffer = .{ .dst = &out };
    var in: zstd.InBuffer = .{ .src = f.items[0..3] };
    _ = try t.decompressStream(&o, &in);
    t.reset();
    try std.testing.expectError(error.CorruptionDetected, byteByByte(&t, f.items, &out));
}

test "a digested dictionary's header is not history" {
    var dd = try zstd.DDict.init(gpa, kats.full_dict, .full);
    defer dd.deinit(gpa);
    const content = dd.history();
    try std.testing.expect(dd.header_size > 8 and content.len >= 8);
    var out: [64]u8 = undefined;
    for ([_]struct { back: usize, ok: bool }{ .{ .back = content.len, .ok = true }, .{ .back = content.len + 1, .ok = false }, .{ .back = kats.full_dict.len, .ok = false } }) |c| {
        var f: std.ArrayList(u8) = .empty;
        defer f.deinit(gpa);
        try f.appendSlice(gpa, &magic ++ [_]u8{ 0, 0x38 });
        try matchBlock(&f, "abcd", @intCast(4 + c.back));
        // one-shot and streamed, digested and not: one answer
        for ([_]zstd.DecompressOptions{ .{ .ddict = &dd }, .{ .dictionary = kats.full_dict } }) |opts| {
            var d = try zstd.Decompressor.init(gpa, opts);
            defer d.deinit();
            if (c.ok) {
                const n = try d.decompress(&out, f.items);
                try std.testing.expectEqualSlices(u8, content[0..8], out[4..n]);
            } else try std.testing.expectError(error.CorruptionDetected, d.decompress(&out, f.items));
        }
        var s = try zstd.DecompressStream.init(gpa, .{ .ddict = &dd });
        defer s.deinit();
        if (c.ok) {
            try std.testing.expectEqualSlices(u8, content[0..8], (try byteByByte(&s, f.items, &out))[4..]);
        } else try std.testing.expectError(error.CorruptionDetected, byteByByte(&s, f.items, &out));
    }
}

test "stable input held back must come again, in the same place, for the frame to start" {
    const src: [3000]u8 = @splat('s');
    var other = src;
    var dst: [4096]u8 = undefined;
    const Next = struct { in: zstd.InBuffer, ok: bool };
    for ([_]Next{
        .{ .in = .{ .src = src[0..2000], .pos = 1000 }, .ok = true },
        .{ .in = .{ .src = other[0..2000], .pos = 1000 }, .ok = false }, // another buffer
        .{ .in = .{ .src = src[0..2000], .pos = 1500 }, .ok = false }, // a gap
    }) |next| for ([_]zstd.EndDirective{ .@"continue", .flush, .end }) |end| {
        var s = try zstd.Stream.init(gpa, .{ .level = 3, .advanced = .{ .stable_in_buffer = true } });
        defer s.deinit();
        var o: zstd.OutBuffer = .{ .dst = &dst };
        var in: zstd.InBuffer = .{ .src = src[0..1000] };
        _ = try s.compressStream2(&o, &in, .@"continue");
        in = next.in;
        if (next.ok) {
            _ = try s.compressStream2(&o, &in, end);
        } else try std.testing.expectError(error.StabilityConditionNotRespected, s.compressStream2(&o, &in, end));
    };
    other[0] = 0;
}

test "workers: a frame of nothing, flushed, ended or given up at any time" {
    // its first job is empty: done only once a worker has run it
    var dst: [512]u8 = undefined;
    var out: [16]u8 = undefined;
    for (0..200) |i| {
        var s = try zstd.Stream.init(gpa, .{ .level = 1, .checksum = true, .advanced = .{ .nb_workers = 2 } });
        defer s.deinit();
        var o: zstd.OutBuffer = .{ .dst = dst[0 .. 1 + i % 40] };
        var in: zstd.InBuffer = .{ .src = "" };
        _ = try s.compressStream2(&o, &in, if (i & 1 == 0) .flush else .end);
        if (i % 3 == 0) continue; // deinit with the job under way
        if (i % 3 == 1) try s.reset(.{ .level = 1, .checksum = true, .advanced = .{ .nb_workers = 2 } });
        const start = if (i % 3 == 1) 0 else o.pos;
        o = .{ .dst = &dst, .pos = start };
        while (try s.compressStream2(&o, &in, .end) != 0) {}
        try std.testing.expectEqual(@as(usize, 0), try zstd.decompress(gpa, &out, dst[0..o.pos]));
    }
}

test "workers: a first job with a prefix, long after the round buffer was filled again" {
    const prefix = try gpa.alloc(u8, 100_000);
    defer gpa.free(prefix);
    const src = try gpa.alloc(u8, 12 << 20);
    defer gpa.free(src);
    var prng: std.Random.DefaultPrng = .init(4);
    const rnd = prng.random();
    for (prefix) |*c| c.* = 'a' + rnd.uintLessThan(u8, 9);
    var i: usize = 0;
    while (i < src.len) {
        const n = @min(src.len - i, 1 + rnd.uintLessThan(usize, 60));
        const from = rnd.uintLessThan(usize, prefix.len - n);
        @memcpy(src[i..][0..n], prefix[from..][0..n]);
        src[i] = rnd.int(u8);
        i += n;
    }
    const z = try gpa.alloc(u8, zstd.compressBound(src.len) * 2);
    defer gpa.free(z);
    var s = try zstd.Stream.init(gpa, .{
        .level = 3,
        .advanced = .{ .nb_workers = 4, .job_size = 512 << 10, .window_log = 17 },
        .dictionary = .{ .prefix = .{ .bytes = prefix } },
    });
    defer s.deinit();
    var o: zstd.OutBuffer = .{ .dst = z };
    var in: zstd.InBuffer = .{ .src = src };
    while (try s.compressStream2(&o, &in, .end) != 0) {}
    var d = try zstd.DecompressStream.init(gpa, .{ .prefix = prefix });
    defer d.deinit();
    const back = try gpa.alloc(u8, src.len);
    defer gpa.free(back);
    var bo: zstd.OutBuffer = .{ .dst = back };
    var bi: zstd.InBuffer = .{ .src = z[0..o.pos] };
    while (try d.decompressStream(&bo, &bi) != 0) {}
    try std.testing.expect(std.mem.eql(u8, src, back[0..bo.pos]));
}

test "a dictionary is out of reach once exactly a window is decoded" {
    var dict: [3000]u8 = @splat('d');
    var f: std.ArrayList(u8) = .empty;
    defer f.deinit(gpa);
    // a window of 1 KB, one block of it, then a match 2000 back: in the dictionary
    try f.appendSlice(gpa, &magic ++ [_]u8{ 0, 0 });
    const block: [1024]u8 = @splat('x');
    try f.appendSlice(gpa, &blockHeader(.raw, block.len, false));
    try f.appendSlice(gpa, &block);
    try matchBlock(&f, "abcd", 2000);
    var s = try zstd.DecompressStream.init(gpa, .{ .dictionary = &dict });
    defer s.deinit();
    var out: [2048]u8 = undefined;
    try std.testing.expectError(error.CorruptionDetected, byteByByte(&s, f.items, &out));
}

test "workers: input offered after the frame's last job exists stays for the next frame" {
    const src = try gpa.alloc(u8, 600_000);
    defer gpa.free(src);
    for (src, 0..) |*c, i| c.* = @truncate(i *% 7 +% i / 300);
    const z = try gpa.alloc(u8, zstd.compressBound(src.len));
    defer gpa.free(z);
    var s = try zstd.Stream.init(gpa, .{ .level = 1, .pledged_size = src.len, .advanced = .{ .nb_workers = 2 } });
    defer s.deinit();
    // one byte of room: nothing gets out while the jobs are made
    var o: zstd.OutBuffer = .{ .dst = z[0..1] };
    var in: zstd.InBuffer = .{ .src = src };
    for (0..1000) |_| {
        _ = try s.compressStream2(&o, &in, .end);
        if (s.mt.?.frame_ended) break;
    }
    try std.testing.expect(s.mt.?.frame_ended);
    var more: zstd.InBuffer = .{ .src = "tail" };
    o.dst = z;
    var left: usize = 1;
    for (0..100_000) |_| {
        left = try s.compressStream2(&o, &more, .end);
        if (left == 0) break;
    }
    try std.testing.expectEqual(@as(usize, 0), left);
    try std.testing.expectEqual(@as(usize, 0), more.pos);
    const back = try gpa.alloc(u8, src.len);
    defer gpa.free(back);
    try std.testing.expectEqualSlices(u8, src, back[0..try zstd.decompress(gpa, back, z[0..o.pos])]);
}

test "workers: stable input held back counts towards the pledged size" {
    const src = try gpa.alloc(u8, 600_000);
    defer gpa.free(src);
    @memset(src, 's');
    const z = try gpa.alloc(u8, zstd.compressBound(src.len));
    defer gpa.free(z);
    var s = try zstd.Stream.init(gpa, .{ .level = 1, .pledged_size = src.len, .advanced = .{ .nb_workers = 2, .stable_in_buffer = true } });
    defer s.deinit();
    var o: zstd.OutBuffer = .{ .dst = z };
    var in: zstd.InBuffer = .{ .src = src[0..1000] };
    _ = try s.compressStream2(&o, &in, .@"continue");
    in.src = src;
    while (try s.compressStream2(&o, &in, .end) != 0) {}
}

test "workers: a size that cannot match the pledge is refused by the call that shows it" {
    // inputs of several jobs, so that the workers' own count sees the
    // mismatch only calls later
    const src = try gpa.alloc(u8, 1_300_000);
    defer gpa.free(src);
    @memset(src, 's');
    var z: [4096]u8 = undefined;
    var s = try zstd.Stream.init(gpa, .{ .level = 1, .pledged_size = 1_000_000, .advanced = .{ .nb_workers = 2, .job_size = 512 << 10 } });
    defer s.deinit();
    var o: zstd.OutBuffer = .{ .dst = &z };
    var in: zstd.InBuffer = .{ .src = src };
    try std.testing.expectError(error.SrcSizeWrong, s.compressStream2(&o, &in, .@"continue"));
    // before any of it went to a worker
    try std.testing.expectEqual(@as(u32, 0), s.mt.?.next_job_id);
    // and too little, at the end
    var short = try zstd.Stream.init(gpa, .{ .level = 1, .pledged_size = 1_200_000, .advanced = .{ .nb_workers = 2, .job_size = 512 << 10 } });
    defer short.deinit();
    in = .{ .src = src[0..1000] };
    _ = try short.compressStream2(&o, &in, .@"continue");
    in.src = src[0..1_100_000];
    try std.testing.expectError(error.SrcSizeWrong, short.compressStream2(&o, &in, .end));
    try std.testing.expectEqual(@as(u32, 0), short.mt.?.next_job_id);
}

test "an ID the dictionary set does not have is refused, whatever `ddict` holds" {
    var other_bytes: [kats.full_dict.len]u8 = kats.full_dict[0..kats.full_dict.len].*;
    const id = std.mem.readInt(u32, kats.full_dict[4..8], .little);
    std.mem.writeInt(u32, other_bytes[4..8], id +% 1, .little);
    var right = try zstd.DDict.init(gpa, kats.full_dict, .full);
    defer right.deinit(gpa);
    var other = try zstd.DDict.init(gpa, &other_bytes, .full);
    defer other.deinit(gpa);
    // a frame that names `right`, with a window of 128 KB
    var f: std.ArrayList(u8) = .empty;
    defer f.deinit(gpa);
    var id_le: [4]u8 = undefined;
    std.mem.writeInt(u32, &id_le, id, .little);
    try f.appendSlice(gpa, &magic ++ [_]u8{ 3, 0x38 });
    try f.appendSlice(gpa, &id_le);
    try f.appendSlice(gpa, &blockHeader(.raw, 1, true));
    try f.append(gpa, 'x');
    var out: [8]u8 = undefined;
    for ([_]bool{ true, false }) |listed| {
        const set: []const *const zstd.DDict = if (listed) &.{ &other, &right } else &.{&other};
        var d = try zstd.Decompressor.init(gpa, .{ .ddicts = set, .ddict = &right });
        defer d.deinit();
        if (listed) {
            try std.testing.expectEqual(@as(usize, 1), try d.decompress(&out, f.items));
        } else try std.testing.expectError(error.DictionaryWrong, d.decompress(&out, f.items));
    }
}

test "workers: a frame flushed to the end and then ended with nothing more" {
    // the last job is then an end marker no worker runs
    const src = try gpa.alloc(u8, 600_000);
    defer gpa.free(src);
    @memset(src, 'e');
    const z = try gpa.alloc(u8, zstd.compressBound(src.len));
    defer gpa.free(z);
    var s = try zstd.Stream.init(gpa, .{ .level = 1, .advanced = .{ .nb_workers = 2 } });
    defer s.deinit();
    var o: zstd.OutBuffer = .{ .dst = z };
    var in: zstd.InBuffer = .{ .src = src };
    while (try s.compressStream2(&o, &in, .flush) != 0) {}
    while (try s.compressStream2(&o, &in, .end) != 0) {}
    const back = try gpa.alloc(u8, src.len);
    defer gpa.free(back);
    try std.testing.expectEqualSlices(u8, src, back[0..try zstd.decompress(gpa, back, z[0..o.pos])]);
}
