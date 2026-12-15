// SPDX-License-Identifier: MIT

//! The RISC-V filter, preset dictionaries and sync-flush, judged against what
//! `tools/interop.zig --capture` froze from liblzma 5.8.1 (`testdata/features.zig`):
//! SHA-256 and length of liblzma's output for each case of `features.zig`, the
//! bare converter's output in both directions, the output length after every
//! flush, and the short streams themselves. The expected values are liblzma's,
//! not ours; the rest of this file checks that the refusals are typed and that
//! nothing the decoder is given can make it panic.

const std = @import("std");
const testing = std.testing;
const lzma = @import("root.zig");
const spec = @import("spec.zig");
const ft = @import("features.zig");
const filters = @import("filters.zig");
const td = @import("testdata/features.zig");

const gpa = testing.allocator;

fn hex(bytes: []const u8) [64]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &h, .{});
    return std.fmt.bytesToHex(h, .lower);
}

fn expectHex(want: []const u8, got: []const u8, what: []const u8, name: []const u8) !void {
    const h = hex(got);
    testing.expectEqualStrings(want, &h) catch |e| {
        std.debug.print("{s} {s}\n", .{ what, name });
        return e;
    };
}

/// The converter alone, fed `piece` bytes at a time.
fn convert(data: []const u8, start: u32, encode: bool, piece: usize) ![]u8 {
    const ch = try gpa.create(filters.Chain);
    defer gpa.destroy(ch);
    ch.init(&.{.{ .riscv = .{ .start_offset = start } }}, encode);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var at: usize = 0;
    while (at < data.len) {
        const m = @min(data.len - at, @min(piece, filters.chunk));
        @memcpy(ch.input()[0..m], data[at..][0..m]);
        at += m;
        try out.appendSlice(gpa, ch.feed(m, false));
    }
    try out.appendSlice(gpa, ch.feed(0, true));
    return out.toOwnedSlice(gpa);
}

// ── RISC-V ──────────────────────────────────────────────────────────────

test "riscv: every case has a golden, and the bare converter is liblzma's in both directions" {
    try testing.expectEqual(ft.riscv_cases.len, td.riscv.len);
    for (ft.riscv_cases, td.riscv) |cs, g| {
        try testing.expectEqualStrings(cs.name, g.name);
        const plain = try ft.riscvInput(gpa, cs);
        defer gpa.free(plain);
        for ([_]usize{ 1 << 20, 1, 5, 4093 }) |piece| {
            // One piece, byte by byte, and odd sizes: the output does not depend on the cut.
            if (piece < plain.len and plain.len > 20_000 and piece < 100) continue; // bytewise over 100 KB adds nothing
            const e = try convert(plain, cs.start, true, piece);
            defer gpa.free(e);
            try testing.expectEqual(plain.len, e.len);
            try expectHex(g.enc_sha256, e, "encode", cs.name);
            const d = try convert(plain, cs.start, false, piece);
            defer gpa.free(d);
            try expectHex(g.dec_sha256, d, "decode", cs.name);
            // The filter is a bijection: decoding the encoding restores the input.
            const back = try convert(e, cs.start, false, piece);
            defer gpa.free(back);
            try testing.expectEqualSlices(u8, plain, back);
        }
    }
}

test "riscv: .xz streams are liblzma's bytes, and liblzma's streams decode" {
    for (ft.riscv_cases, td.riscv) |cs, g| {
        const plain = try ft.riscvInput(gpa, cs);
        defer gpa.free(plain);
        const z = try lzma.compress(gpa, plain, .xz, .{
            .lzma = try spec.parse(cs.spec),
            .filters = &.{.{ .riscv = .{ .start_offset = cs.start } }},
        });
        defer gpa.free(z);
        try testing.expectEqual(g.len, z.len);
        try expectHex(g.sha256, z, "stream", cs.name);
        const back = try lzma.decompress(gpa, z, .xz, .{});
        defer gpa.free(back);
        try testing.expectEqualSlices(u8, plain, back);
        if (g.stream) |ref| {
            const b2 = try lzma.decompress(gpa, ref, .xz, .{});
            defer gpa.free(b2);
            try testing.expectEqualSlices(u8, plain, b2);
            try testing.expectEqualSlices(u8, ref, z);
        }
    }
}

test "riscv: the stream announces filter 0x0B with the start offset as its property" {
    const plain = "auipc and jalr";
    const z = try lzma.compress(gpa, plain, .xz, .{ .filters = &.{.{ .riscv = .{ .start_offset = 0x1000 } }} });
    defer gpa.free(z);
    // stream header (12), block header: size byte, flags, filter 0x0B, 4 property bytes, then LZMA2.
    try testing.expectEqualSlices(u8, &.{ 0x0B, 4, 0x00, 0x10, 0x00, 0x00, 0x21, 1 }, z[14..22]);
    const plain0 = try lzma.compress(gpa, plain, .xz, .{ .filters = &.{.{ .riscv = .{} }} });
    defer gpa.free(plain0);
    // Offset 0 is the default and is not stored.
    try testing.expectEqualSlices(u8, &.{ 0x0B, 0, 0x21, 1 }, plain0[14..18]);
}

test "riscv: odd start offsets and wrong property sizes are refused with a typed error" {
    try testing.expectError(error.InvalidOptions, lzma.compress(gpa, "x", .xz, .{ .filters = &.{.{ .riscv = .{ .start_offset = 1 } }} }));
    try testing.expectError(error.InvalidOptions, lzma.compress(gpa, "x", .lzma2, .{ .filters = &.{.{ .riscv = .{ .start_offset = 3 } }} }));
    try testing.expect(filters.Filter.fromProps(0x0B, &.{}) != null);
    try testing.expect(filters.Filter.fromProps(0x0B, &.{ 2, 0, 0, 0 }) != null);
    try testing.expect(filters.Filter.fromProps(0x0B, &.{ 1, 0, 0, 0 }) == null);
    try testing.expect(filters.Filter.fromProps(0x0B, &.{ 2, 0 }) == null);
    try testing.expect(filters.Filter.fromProps(0x0B, &.{ 2, 0, 0, 0, 0 }) == null);
}

test "riscv: truncated and corrupted streams give typed errors, never a panic" {
    const cs = ft.riscv_cases[4];
    const plain = try ft.riscvInput(gpa, cs);
    defer gpa.free(plain);
    const z = try lzma.compress(gpa, plain, .xz, .{ .lzma = lzma.preset(1, false), .filters = &.{.{ .riscv = .{ .start_offset = 6 } }} });
    defer gpa.free(z);
    var cut: usize = 0;
    while (cut < z.len) : (cut += 1) {
        if (lzma.decompress(gpa, z[0..cut], .xz, .{})) |out| {
            gpa.free(out);
            return error.AcceptedATruncatedStream;
        } else |_| {}
    }
    var prng = std.Random.DefaultPrng.init(11);
    const r = prng.random();
    for (0..300) |_| {
        const m = try gpa.dupe(u8, z);
        defer gpa.free(m);
        m[r.uintLessThan(usize, m.len)] ^= @as(u8, 1) << r.int(u3);
        if (lzma.decompress(gpa, m, .xz, .{})) |out| gpa.free(out) else |_| {}
    }
}

// ── preset dictionaries ─────────────────────────────────────────────────

test "preset dictionary: our bytes are liblzma's and liblzma's streams decode, for every case" {
    try testing.expectEqual(ft.preset_cases.len, td.preset.len);
    for (ft.preset_cases, td.preset) |cs, g| {
        try testing.expectEqualStrings(cs.name, g.name);
        const pd = try ft.presetInput(gpa, cs);
        defer pd.deinit(gpa);
        const en = ft.presetEncode(cs);
        var o = try spec.parse(cs.spec);
        o.preset_dict = pd.dict;
        const z = try lzma.compress(gpa, pd.data, en.format, .{ .lzma = o, .end_marker = en.end_marker });
        defer gpa.free(z);
        try testing.expectEqual(g.len, z.len);
        try expectHex(g.sha256, z, "preset stream", cs.name);
        const f = ft.presetDecode(cs, o);
        const back = try lzma.decompress(gpa, z, f, .{ .preset_dict = pd.dict });
        defer gpa.free(back);
        try testing.expectEqualSlices(u8, pd.data, back);
        // Through the pull reader in small pieces (the dictionary's ring wraps and refills).
        var in: std.Io.Reader = .fixed(z);
        var buf: [3]u8 = undefined;
        var rd = try lzma.DecompressReader.init(gpa, &in, &buf, f, .{ .preset_dict = pd.dict });
        defer rd.deinit();
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(gpa);
        var tmp: [1000]u8 = undefined;
        while (true) {
            const n = rd.reader.readSliceShort(&tmp) catch return error.ReadFailed;
            try got.appendSlice(gpa, tmp[0..n]);
            if (n < tmp.len) break;
        }
        try testing.expectEqualSlices(u8, pd.data, got.items);
        if (g.stream) |ref| {
            try testing.expectEqualSlices(u8, ref, z);
            const b2 = try lzma.decompress(gpa, ref, f, .{ .preset_dict = pd.dict });
            defer gpa.free(b2);
            try testing.expectEqualSlices(u8, pd.data, b2);
        }
        // With the exact output size as the cap, the ring is only as large as the output needs.
        const tight = try lzma.decompress(gpa, z, f, .{ .preset_dict = pd.dict, .max_output = pd.data.len });
        defer gpa.free(tight);
        try testing.expectEqualSlices(u8, pd.data, tight);
        if (pd.data.len != 0) try testing.expectError(error.OutputTooLarge, lzma.decompress(gpa, z, f, .{ .preset_dict = pd.dict, .max_output = pd.data.len - 1 }));
    }
}

test "end marker: left out only on raw LZMA1, and the decoder then needs the size" {
    for ([_]lzma.EncodeFormat{ .xz, .lzma_alone, .lzma2 }) |f|
        try testing.expectError(error.InvalidOptions, lzma.compress(gpa, "abc", f, .{ .end_marker = false }));
    const data = "no marker here, no marker here";
    const with = try lzma.compress(gpa, data, .lzma1, .{});
    defer gpa.free(with);
    const without = try lzma.compress(gpa, data, .lzma1, .{ .end_marker = false });
    defer gpa.free(without);
    try testing.expect(without.len < with.len);
    const o = lzma.preset(6, false);
    const props: lzma.Lzma1Props = .{ .lc = @intCast(o.lc), .lp = @intCast(o.lp), .pb = @intCast(o.pb), .dict_size = o.dict_size };
    const back = try lzma.decompress(gpa, without, .{ .lzma1 = .{ .props = props, .uncompressed_size = data.len, .allow_eopm = false } }, .{});
    defer gpa.free(back);
    try testing.expectEqualStrings(data, back);
    // Without a size the decoder looks for the marker and runs out of input.
    if (lzma.decompress(gpa, without, .{ .lzma1 = .{ .props = props } }, .{})) |out| {
        gpa.free(out);
        return error.AcceptedAStreamWithoutAnEnd;
    } else |_| {}
}

test "preset dictionary: the dictionary matters, a wrong one never panics" {
    for (ft.preset_cases, td.preset) |cs, g| {
        const pd = try ft.presetInput(gpa, cs);
        defer pd.deinit(gpa);
        if (pd.dict.len == 0 or pd.data.len < 1000 or std.mem.eql(u8, cs.dict_shape, "random-70k") or std.mem.eql(u8, cs.dict_shape, "zeros-2m")) continue;
        const en = ft.presetEncode(cs);
        var o = try spec.parse(cs.spec);
        o.preset_dict = pd.dict;
        const z = try lzma.compress(gpa, pd.data, en.format, .{ .lzma = o, .end_marker = en.end_marker });
        defer gpa.free(z);
        _ = g;
        const f = ft.presetDecode(cs, o);
        // Without it the stream is either refused or decodes to something else.
        if (lzma.decompress(gpa, z, f, .{})) |out| {
            defer gpa.free(out);
            try testing.expect(!std.mem.eql(u8, out, pd.data));
        } else |_| {}
        for ([_][]const u8{ pd.dict[1..], pd.dict[0 .. pd.dict.len / 2], "x" }) |wrong| {
            if (lzma.decompress(gpa, z, f, .{ .preset_dict = wrong })) |out| gpa.free(out) else |_| {}
        }
    }
}

test "preset dictionary: a raw LZMA2 stream that starts with a dictionary reset ignores it, as liblzma's decoder does" {
    const data = "the quick brown fox jumps over the lazy dog, the quick brown fox";
    const z = try lzma.compress(gpa, data, .lzma2, .{});
    defer gpa.free(z);
    try testing.expect(z[0] == 0xE0 or z[0] == 1);
    const back = try lzma.decompress(gpa, z, .{ .lzma2 = .{ .dict_size = 1 << 20 } }, .{ .preset_dict = "unrelated history" });
    defer gpa.free(back);
    try testing.expectEqualSlices(u8, data, back);
    // And a stream made with a preset does not start with one: it needs the preset.
    var o = lzma.preset(6, false);
    o.preset_dict = "the quick brown fox jumps over the lazy dog";
    const zp = try lzma.compress(gpa, data, .lzma2, .{ .lzma = o });
    defer gpa.free(zp);
    try testing.expect(zp[0] != 0xE0 and zp[0] != 1);
    try testing.expectError(error.CorruptData, lzma.decompress(gpa, zp, .{ .lzma2 = .{ .dict_size = o.dict_size } }, .{}));
}

test "preset dictionary: .xz and .lzma refuse it, encoding and decoding, with a typed error" {
    var o = lzma.preset(1, false);
    o.preset_dict = "history";
    try testing.expectError(error.PresetDictUnsupported, lzma.compress(gpa, "abc", .xz, .{ .lzma = o }));
    try testing.expectError(error.PresetDictUnsupported, lzma.compress(gpa, "abc", .lzma_alone, .{ .lzma = o }));
    try testing.expectError(error.PresetDictUnsupported, lzma.compress(gpa, "abc", .xz, .{ .lzma = o, .threads = 2, .block_size = 100 }));
    const xz = try lzma.compress(gpa, "abc", .xz, .{});
    defer gpa.free(xz);
    const al = try lzma.compress(gpa, "abc", .lzma_alone, .{});
    defer gpa.free(al);
    try testing.expectError(error.PresetDictUnsupported, lzma.decompress(gpa, xz, .xz, .{ .preset_dict = "history" }));
    try testing.expectError(error.PresetDictUnsupported, lzma.decompress(gpa, al, .lzma_alone, .{ .preset_dict = "history" }));
    // An empty preset is no preset.
    o.preset_dict = "";
    const same = try lzma.compress(gpa, "abc", .xz, .{ .lzma = o });
    defer gpa.free(same);
    const plain = try lzma.compress(gpa, "abc", .xz, .{ .lzma = lzma.preset(1, false) });
    defer gpa.free(plain);
    try testing.expectEqualSlices(u8, plain, same);
}

// ── sync-flush ──────────────────────────────────────────────────────────

fn partial(z: []const u8, f: lzma.Format, out: *std.Io.Writer.Allocating) ?anyerror {
    var in: std.Io.Reader = .fixed(z);
    _ = lzma.decompressStream(gpa, &in, &out.writer, f, .{}) catch |e| return e;
    return null;
}

test "sync-flush: the output after every flush and the whole stream are liblzma's, for every case" {
    try testing.expectEqual(ft.flush_cases.len, td.flush.len);
    for (ft.flush_cases, td.flush) |cs, g| {
        try testing.expectEqualStrings(cs.name, g.name);
        const data = try ft.flushInput(gpa, cs);
        defer gpa.free(data);
        const run = try ft.runFlushCase(gpa, cs, data);
        defer run.deinit(gpa);
        try testing.expectEqual(g.refused, run.refused);
        try testing.expectEqual(!cs.ok, run.refused);
        if (run.refused) continue;
        try testing.expectEqual(g.marks.len, run.marks.len);
        for (g.marks, run.marks) |a, b| {
            testing.expectEqual(a.cut, b.cut) catch |e| {
                std.debug.print("{s}\n", .{cs.name});
                return e;
            };
            testing.expectEqual(a.out_len, b.out_len) catch |e| {
                std.debug.print("{s} cut {d}\n", .{ cs.name, a.cut });
                return e;
            };
        }
        try testing.expectEqual(g.len, run.stream.len);
        try expectHex(g.sha256, run.stream, "flush stream", cs.name);
        if (g.stream) |ref| try testing.expectEqualSlices(u8, ref, run.stream);

        // What was written before each flush decodes from the output so far, and then the decoder wants more.
        const o = try spec.parse(cs.spec);
        const is_xz = std.mem.eql(u8, cs.format, "xz");
        const f: lzma.Format = if (is_xz) .xz else .{ .lzma2 = .{ .dict_size = o.dict_size } };
        if (!is_xz and !std.mem.eql(u8, cs.filters, "-")) continue; // the raw decoder has no filters
        for (run.marks) |m| {
            var out: std.Io.Writer.Allocating = .init(gpa);
            defer out.deinit();
            const err = partial(run.stream[0..m.out_len], f, &out);
            try testing.expectEqualSlices(u8, data[0..m.cut], out.written());
            try testing.expectEqual(@as(?anyerror, error.TruncatedInput), err);
        }
        const whole = try lzma.decompress(gpa, run.stream, f, .{});
        defer gpa.free(whole);
        try testing.expectEqualSlices(u8, data, whole);
    }
}

test "sync-flush: a stream with flushes decodes the same through any reader buffer size" {
    const cs = ft.flush_cases[2];
    const data = try ft.flushInput(gpa, cs);
    defer gpa.free(data);
    const run = try ft.runFlushCase(gpa, cs, data);
    defer run.deinit(gpa);
    for ([_]usize{ 1, 2, 7, 4096 }) |bs| {
        var in: std.Io.Reader = .fixed(run.stream);
        const buf = try gpa.alloc(u8, bs);
        defer gpa.free(buf);
        var rd = try lzma.DecompressReader.init(gpa, &in, buf, .{ .lzma2 = .{ .dict_size = (try spec.parse(cs.spec)).dict_size } }, .{});
        defer rd.deinit();
        var all: [3000]u8 = undefined;
        try rd.reader.readSliceAll(&all);
        try testing.expectEqualSlices(u8, data, &all);
    }
}

test "sync-flush: the flush does not change what the bytes mean, only where chunks end" {
    // Without any flush the stream is the plain encoder's; with them the
    // decoded data is the same.
    const data = try ft.flushInput(gpa, ft.flush_cases[13]);
    defer gpa.free(data);
    const plain = try lzma.compress(gpa, data, .lzma2, .{});
    defer gpa.free(plain);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var e = try lzma.Encoder.init(gpa, &out.writer, .lzma2, .{});
    defer e.deinit();
    try e.write(data[0..777]);
    try e.syncFlush();
    try e.syncFlush(); // nothing new: nothing written
    const after_second = out.written().len;
    try e.syncFlush();
    try testing.expectEqual(after_second, out.written().len);
    try e.write(data[777..]);
    try e.finish();
    try testing.expect(!std.mem.eql(u8, plain, out.written()));
    const back = try lzma.decompress(gpa, out.written(), .{ .lzma2 = .{ .dict_size = lzma.preset(6, false).dict_size } }, .{});
    defer gpa.free(back);
    try testing.expectEqualSlices(u8, data, back);
}

test "sync-flush: LZMA1, .lzma and a branch converter in front refuse with a typed error, and the encoder goes on" {
    const data = "some text, some text, some text, some text";
    for ([_]struct { f: lzma.EncodeFormat, filters: []const lzma.Filter }{
        .{ .f = .lzma1, .filters = &.{} },
        .{ .f = .lzma_alone, .filters = &.{} },
        .{ .f = .xz, .filters = &.{.{ .x86 = .{} }} },
        .{ .f = .lzma2, .filters = &.{.{ .riscv = .{} }} },
        .{ .f = .lzma2, .filters = &.{ .{ .delta = 2 }, .{ .arm64 = .{} } } },
    }) |cs| {
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        var e = try lzma.Encoder.init(gpa, &out.writer, cs.f, .{ .filters = cs.filters });
        defer e.deinit();
        try e.write(data);
        try testing.expectError(error.FlushUnsupported, e.syncFlush());
        try e.write(data);
        try e.finish();
    }
    // Delta alone is fine.
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var e = try lzma.Encoder.init(gpa, &out.writer, .xz, .{ .filters = &.{.{ .delta = 2 }} });
    defer e.deinit();
    try e.write(data);
    try e.syncFlush();
    try e.finish();
    // Before the first byte of an .xz block there is nothing to refuse, whatever the filter.
    var out2: std.Io.Writer.Allocating = .init(gpa);
    defer out2.deinit();
    var e2 = try lzma.Encoder.init(gpa, &out2.writer, .xz, .{ .filters = &.{.{ .x86 = .{} }} });
    defer e2.deinit();
    try e2.syncFlush();
    try testing.expectEqual(@as(usize, 12), out2.written().len);
    // After finish: the same error as write.
    try e2.finish();
    try testing.expectError(error.AlreadyFinished, e2.syncFlush());
}

test "sync-flush: through the StreamWriter, what is buffered goes out first" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var buf: [64]u8 = undefined;
    var sw = try lzma.StreamWriter.init(gpa, &out.writer, &buf, .xz, .{});
    defer sw.deinit();
    try sw.writer.writeAll("buffered, not yet in the encoder");
    try sw.syncFlush();
    var got: std.Io.Writer.Allocating = .init(gpa);
    defer got.deinit();
    const err = partial(out.written(), .xz, &got);
    try testing.expectEqualStrings("buffered, not yet in the encoder", got.written());
    try testing.expectEqual(@as(?anyerror, error.TruncatedInput), err);
    // And a refusal comes back as WriteFailed with the cause in `err`.
    var out2: std.Io.Writer.Allocating = .init(gpa);
    defer out2.deinit();
    var sw2 = try lzma.StreamWriter.init(gpa, &out2.writer, &buf, .lzma_alone, .{});
    defer sw2.deinit();
    try sw2.writer.writeAll("x");
    try testing.expectError(error.WriteFailed, sw2.syncFlush());
    try testing.expectEqual(@as(?@TypeOf(sw2.err.?), error.FlushUnsupported), sw2.err);
}

// ── survivor triage 2026-12-15 (mutation run over the three features) ───

test "survivor triage: a preset longer than the window keeps its last dict_size bytes, and a match at the full window reaches the oldest of them" {
    var prng: std.Random.DefaultPrng = .init(77);
    const preset = try gpa.alloc(u8, 5000);
    defer gpa.free(preset);
    prng.random().bytes(preset);
    // The window is 4096 bytes: the data's first byte is 4096 back from preset[904],
    // so copying preset[904..] is one match at distance 4096, the largest allowed.
    const data = preset[904..][0..400];
    var o = lzma.preset(1, false);
    o.dict_size = 4096;
    o.preset_dict = preset;
    {
        const z = try lzma.compress(gpa, data, .lzma2, .{ .lzma = o });
        defer gpa.free(z);
        // 400 random bytes cannot be stored in fewer than 400, so the stream holds a match.
        try testing.expect(z.len < 100);
        const f: lzma.Format = .{ .lzma2 = .{ .dict_size = 4096 } };
        // The whole preset, and only the window's worth of it: the same history.
        for ([_][]const u8{ preset, preset[904..] }) |p| {
            const back = try lzma.decompress(gpa, z, f, .{ .preset_dict = p });
            defer gpa.free(back);
            try testing.expectEqualSlices(u8, data, back);
        }
    }
    {
        const z = try lzma.compress(gpa, data, .lzma1, .{ .lzma = o });
        defer gpa.free(z);
        try testing.expect(z.len < 100);
        const f: lzma.Format = .{ .lzma1 = .{
            .props = .{ .lc = @intCast(o.lc), .lp = @intCast(o.lp), .pb = @intCast(o.pb), .dict_size = 4096 },
            .uncompressed_size = null,
            .allow_eopm = true,
        } };
        for ([_][]const u8{ preset, preset[904..] }) |p| {
            const back = try lzma.decompress(gpa, z, f, .{ .preset_dict = p });
            defer gpa.free(back);
            try testing.expectEqualSlices(u8, data, back);
        }
    }
}

test "survivor triage: the encoder (no panic) uses the tail of a preset that is longer than its own window buffer" {
    // 1.5 MB is more than the match finder's buffer holds (about 620 KB for a 4 KiB
    // dictionary): only the tail goes in, and the data copied from the last 4000 bytes
    // of it is found there (a match, not 300 random bytes of literals).
    var prng: std.Random.DefaultPrng = .init(78);
    const preset = try gpa.alloc(u8, 1_500_000);
    defer gpa.free(preset);
    prng.random().bytes(preset);
    const data = preset[preset.len - 4000 ..][0..300];
    var o = lzma.preset(1, false);
    o.dict_size = 4096;
    o.preset_dict = preset;
    const z = try lzma.compress(gpa, data, .lzma2, .{ .lzma = o });
    defer gpa.free(z);
    try testing.expect(z.len < 100);
    // Without the preset the 300 random bytes cannot be shortened below their own length.
    var plain = o;
    plain.preset_dict = &.{};
    const z0 = try lzma.compress(gpa, data, .lzma2, .{ .lzma = plain });
    defer gpa.free(z0);
    try testing.expect(z0.len > data.len);
    try testing.expect(z.len < z0.len);
    const back = try lzma.decompress(gpa, z, .{ .lzma2 = .{ .dict_size = 4096 } }, .{ .preset_dict = preset });
    defer gpa.free(back);
    try testing.expectEqualSlices(u8, data, back);
}

test "survivor triage: max_dict and a tight max_output with a preset: the window is the dictionary, not the dictionary plus the preset" {
    var prng: std.Random.DefaultPrng = .init(79);
    const preset = try gpa.alloc(u8, 4096);
    defer gpa.free(preset);
    prng.random().bytes(preset);
    const data = preset[100..][0..100];
    var o = lzma.preset(1, false);
    o.dict_size = 4096;
    o.preset_dict = preset;
    const z = try lzma.compress(gpa, data, .lzma2, .{ .lzma = o });
    defer gpa.free(z);
    // A stream whose dictionary is 4096 is allowed with max_dict = 4096, however short its output.
    const back = try lzma.decompress(gpa, z, .{ .lzma2 = .{ .dict_size = 4096 } }, .{ .preset_dict = preset, .max_dict = 4096, .max_output = data.len });
    defer gpa.free(back);
    try testing.expectEqualSlices(u8, data, back);
}

test "survivor triage: after StreamWriter.syncFlush the buffer is empty, what is written next is not sent twice" {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var buf: [64]u8 = undefined;
    var sw = try lzma.StreamWriter.init(gpa, &out.writer, &buf, .lzma2, .{});
    defer sw.deinit();
    try sw.writer.writeAll("first part, ");
    try sw.syncFlush();
    try sw.writer.writeAll("second part");
    try sw.finish();
    const back = try lzma.decompress(gpa, out.written(), .{ .lzma2 = .{ .dict_size = lzma.preset(6, false).dict_size } }, .{});
    defer gpa.free(back);
    try testing.expectEqualStrings("first part, second part", back);
}

test "survivor triage: StreamWriter.syncFlush on a full output reports the writer's WriteFailed, with no cause recorded" {
    var small: [4]u8 = undefined;
    var out: std.Io.Writer = .fixed(&small);
    var buf: [64]u8 = undefined;
    var sw = try lzma.StreamWriter.init(gpa, &out, &buf, .lzma2, .{});
    defer sw.deinit();
    try sw.writer.writeAll("more bytes than four of output can hold");
    try testing.expectError(error.WriteFailed, sw.syncFlush());
    try testing.expect(sw.err == null);
}
