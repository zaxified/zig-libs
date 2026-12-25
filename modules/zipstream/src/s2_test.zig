// SPDX-License-Identifier: MIT
//! The 2026-10-20 reader and writer features: any `Source` (memory, file),
//! independent entry cursors (concurrent reads), streamed writes with a
//! data descriptor, zip64 writing, comments, raw extra fields, directory and
//! symlink entries, the Info-ZIP Unicode Path field.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const zs = @import("root.zig");

fn readAll(a: std.mem.Allocator, archive: *zs.Archive, e: *const zs.Entry) ![]u8 {
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var er: zs.EntryReader = undefined;
    try er.init(archive, e, &window);
    defer er.deinit();
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    _ = try er.reader().streamRemaining(&out.writer);
    return out.toOwnedSlice();
}

fn pattern(a: std.mem.Allocator, n: usize, seed: u64) ![]u8 {
    const buf = try a.alloc(u8, n);
    var prng = std.Random.DefaultPrng.init(seed);
    const words = [_][]const u8{ "<row>", "<c r=\"A1\">", "42", "</c>", "text ", "Příliš ", "\n" };
    var i: usize = 0;
    while (i < n) {
        const w = words[prng.random().uintLessThan(usize, words.len)];
        const k = @min(w.len, n - i);
        @memcpy(buf[i..][0..k], w[0..k]);
        i += k;
    }
    return buf;
}

test "streamed entries (store and deflate, any write sizes) read back byte-exact" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    const sizes = [_]usize{ 0, 1, 100, 4095, 4096, 70_000, 300_000 };
    var datas: [sizes.len * 2][]u8 = undefined;
    defer for (datas) |d| a.free(d);
    for (sizes, 0..) |n, i| {
        for ([_]zs.WriteMethod{ .store, .deflate }, 0..) |m, k| {
            const d = try pattern(a, n, i * 2 + k);
            datas[i * 2 + k] = d;
            var name_buf: [32]u8 = undefined;
            const name = try std.fmt.bufPrint(&name_buf, "f{d}-{t}.xml", .{ n, m });
            const w = try zw.beginEntry(name, .{ .method = m, .mtime = 1_700_000_000 });
            // Uneven chunks.
            var off: usize = 0;
            var step: usize = 1;
            while (off < d.len) : (step = (step * 3 + 1) % 100_003) {
                const c = @min(step % 9000 + 1, d.len - off);
                try w.writeAll(d[off..][0..c]);
                off += c;
            }
            try zw.endEntry();
        }
    }
    try zw.finish();

    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{});
    defer archive.deinit();
    try testing.expectEqual(datas.len, archive.entries.items.len);
    for (archive.entries.items, 0..) |*e, i| {
        try testing.expect(e.flags & (1 << 3) != 0); // data descriptor
        const got = try readAll(a, &archive, e);
        defer a.free(got);
        try testing.expectEqualSlices(u8, datas[i], got);
        try testing.expectEqual(@as(?i64, 1_700_000_000), e.mtime);
    }
}

test "forced zip64 entries (addEntry and beginEntry) read back, sizes from the zip64 extra" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    const d = try pattern(a, 50_000, 9);
    defer a.free(d);
    try zw.addEntry("buffered.xml", d, .{ .force_zip64 = true });
    const w = try zw.beginEntry("streamed.xml", .{ .force_zip64 = true, .method = .store });
    try w.writeAll(d);
    try zw.endEntry();
    try zw.addEntry("plain.txt", "plain", .{ .method = .store });
    try zw.finish();
    const bytes = aw.written();

    var ms: zs.MemorySource = .{ .bytes = bytes };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{});
    defer archive.deinit();
    try testing.expectEqual(@as(usize, 3), archive.entries.items.len);
    for (archive.entries.items[0..2]) |*e| {
        try testing.expectEqual(@as(u64, d.len), e.uncompressed_size);
        const got = try readAll(a, &archive, e);
        defer a.free(got);
        try testing.expectEqualSlices(u8, d, got);
    }

    // std.zip's iterator (an independent central-directory reader) sees the
    // same sizes and CRCs.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "z.zip", .data = bytes });
    var f = try tmp.dir.openFile(testing.io, "z.zip", .{});
    defer f.close(testing.io);
    var buf: [4096]u8 = undefined;
    var fr = f.reader(testing.io, &buf);
    var iter = try std.zip.Iterator.init(&fr);
    var n: usize = 0;
    while (try iter.next()) |e| : (n += 1) {
        const want = archive.entries.items[n];
        try testing.expectEqual(want.uncompressed_size, e.uncompressed_size);
        try testing.expectEqual(want.compressed_size, e.compressed_size);
        try testing.expectEqual(want.crc32, e.crc32);
    }
    try testing.expectEqual(@as(usize, 3), n);
}

test "comments, caller extra, directories, symlinks round-trip" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    // A caller extra record: id 0xCAFE, 3 bytes.
    const extra = "\xfe\xca\x03\x00abc";
    try zw.addDirectory("docs", .{ .mtime = 1_600_000_000 });
    try zw.addEntry("docs/a.txt", "A", .{ .comment = "entry comment", .extra = extra, .mode = 0o640 });
    try zw.addSymlink("docs/link", "a.txt", .{});
    zw.comment = "archive comment";
    try zw.finish();

    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var plain: zs.Archive = undefined;
    try plain.initSource(a, ms.source(), .{});
    defer plain.deinit();
    try testing.expectEqual(@as(usize, 2), plain.entries.items.len); // directory skipped by default
    try testing.expectEqualStrings("archive comment", plain.comment);

    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{ .list_directories = true });
    defer archive.deinit();
    const es = archive.entries.items;
    try testing.expectEqual(@as(usize, 3), es.len);
    try testing.expectEqualStrings("docs/", es[0].name);
    try testing.expect(es[0].is_directory and !es[0].isSymlink());
    try testing.expectEqual(@as(?u16, 0o755), es[0].mode);
    try testing.expectEqualStrings("entry comment", es[1].comment);
    try testing.expect(std.mem.indexOf(u8, es[1].extra, extra) != null);
    try testing.expectEqual(@as(?u16, 0o640), es[1].mode);
    try testing.expect(es[2].isSymlink());
    const target = try readAll(a, &archive, &es[2]);
    defer a.free(target);
    try testing.expectEqualStrings("a.txt", target);
}

test "Info-ZIP Unicode Path (0x7075) supplies a UTF-8 name while its CRC matches" {
    const a = testing.allocator;
    // A CP437 name ("\x9f" ...) with a 0x7075 record naming it "č.txt".
    const raw = "\x87.txt";
    const utf8 = "č.txt";
    var up: [4 + 5 + utf8.len]u8 = undefined;
    std.mem.writeInt(u16, up[0..2], 0x7075, .little);
    std.mem.writeInt(u16, up[2..4], 5 + utf8.len, .little);
    up[4] = 1;
    std.mem.writeInt(u32, up[5..9], std.hash.Crc32.hash(raw), .little);
    @memcpy(up[9..], utf8);
    var stale = up;
    std.mem.writeInt(u32, stale[5..9], 0, .little);

    for ([_]struct { []const u8, []const u8, bool }{ .{ &up, utf8, true }, .{ &stale, raw, false } }) |c| {
        var aw: std.Io.Writer.Allocating = .init(a);
        defer aw.deinit();
        var zw = zs.ArchiveWriter.init(a, &aw.writer);
        defer zw.deinit();
        try zw.addEntry(raw, "x", .{ .extra = c[0], .method = .store });
        try zw.finish();
        var ms: zs.MemorySource = .{ .bytes = aw.written() };
        var archive: zs.Archive = undefined;
        try archive.initSource(a, ms.source(), .{});
        defer archive.deinit();
        try testing.expectEqualStrings(c[1], archive.entries.items[0].name);
        try testing.expectEqual(c[2], archive.entries.items[0].name_is_utf8);
    }
}

test "several entries read at once from one Archive, from several threads" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    var datas: [4][]u8 = undefined;
    defer for (datas) |d| a.free(d);
    for (&datas, 0..) |*d, i| {
        d.* = try pattern(a, 200_000 + i * 1000, 100 + i);
        var nb: [8]u8 = undefined;
        try zw.addEntry(try std.fmt.bufPrint(&nb, "p{d}", .{i}), d.*, .{});
    }
    try zw.finish();

    // Interleaved on one thread: two readers alive at once.
    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{});
    defer archive.deinit();
    var w0: [std.compress.flate.max_window_len]u8 = undefined;
    var w1: [std.compress.flate.max_window_len]u8 = undefined;
    var r0: zs.EntryReader = undefined;
    var r1: zs.EntryReader = undefined;
    try r0.init(&archive, &archive.entries.items[0], &w0);
    try r1.init(&archive, &archive.entries.items[1], &w1);
    var got0: std.ArrayList(u8) = .empty;
    defer got0.deinit(a);
    var got1: std.ArrayList(u8) = .empty;
    defer got1.deinit(a);
    var chunk: [777]u8 = undefined;
    while (true) {
        const n0 = try r0.reader().readSliceShort(&chunk);
        try got0.appendSlice(a, chunk[0..n0]);
        const n1 = try r1.reader().readSliceShort(&chunk);
        try got1.appendSlice(a, chunk[0..n1]);
        if (n0 == 0 and n1 == 0) break;
    }
    try testing.expectEqualSlices(u8, datas[0], got0.items);
    try testing.expectEqualSlices(u8, datas[1], got1.items);

    // Threads over a file source: every entry, each in its own thread.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "t.zip", .data = aw.written() });
    var f = try tmp.dir.openFile(testing.io, "t.zip", .{});
    defer f.close(testing.io);
    var fa: zs.Archive = undefined;
    try fa.init(testing.io, a, f);
    defer fa.deinit();
    const Worker = struct {
        fn run(ar: *zs.Archive, e: *const zs.Entry, want: []const u8, ok: *bool) void {
            const got = readAll(std.heap.page_allocator, ar, e) catch return;
            defer std.heap.page_allocator.free(got);
            ok.* = std.mem.eql(u8, got, want);
        }
    };
    var oks: [4]bool = @splat(false);
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Worker.run, .{ &fa, &fa.entries.items[i], datas[i], &oks[i] });
    for (threads) |t| t.join();
    for (oks) |ok| try testing.expect(ok);
}

test "Zstandard entries (method 93), buffered and streamed, round-trip; a custom codec plugs in" {
    if (!zs.builtin_decoders_enabled) return error.SkipZigTest;
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    const d = try pattern(a, 150_000, 77);
    defer a.free(d);
    try zw.addEntry("z.xml", d, .{ .method = .zstd });
    const w = try zw.beginEntry("zs.xml", .{ .method = .zstd, .codec_level = 9 });
    try w.writeAll(d);
    try zw.endEntry();
    // A toy codec, method 99: XOR 0x5A, stored otherwise.
    const Xor = struct {
        const S = struct { inner: *std.Io.Reader, iface: std.Io.Reader, buf: [64]u8 };
        fn open(_: ?*anyopaque, gpa: std.mem.Allocator, input: *std.Io.Reader, _: zs.CodecEntry) anyerror!zs.CodecReader {
            const s = try gpa.create(S);
            s.inner = input;
            s.iface = .{ .vtable = &.{ .stream = stream }, .buffer = &s.buf, .seek = 0, .end = 0 };
            return .{ .reader = &s.iface, .state = s, .close = close };
        }
        fn stream(r: *std.Io.Reader, wr: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const s: *S = @alignCast(@fieldParentPtr("iface", r));
            const dest = limit.slice(try wr.writableSliceGreedy(1));
            const n = try s.inner.readSliceShort(dest);
            if (n == 0) return error.EndOfStream;
            for (dest[0..n]) |*b| b.* ^= 0x5A;
            wr.advance(n);
            return n;
        }
        fn close(state: *anyopaque, gpa: std.mem.Allocator) void {
            gpa.destroy(@as(*S, @ptrCast(@alignCast(state))));
        }
    };
    var xored: [5]u8 = "hello".*;
    for (&xored) |*b| b.* ^= 0x5A;
    try zw.addEntry("x.bin", &xored, .{ .method = .store }); // written as stored bytes …
    try zw.finish();
    // … then relabelled method 99 in both headers, as a foreign writer would emit it.
    const bytes = try a.dupe(u8, aw.written());
    defer a.free(bytes);
    var i: usize = 0;
    while (std.mem.findPos(u8, bytes, i, "x.bin")) |at| : (i = at + 1) {
        // the method field sits 18 (local) or 20 (central) bytes before the name … find by header kind
        const lh = at - 30;
        if (std.mem.eql(u8, bytes[lh..][0..4], &std.zip.local_file_header_sig)) std.mem.writeInt(u16, bytes[lh + 8 ..][0..2], 99, .little);
        const ch = at - 46;
        if (at >= 46 and std.mem.eql(u8, bytes[ch..][0..4], &std.zip.central_file_header_sig)) std.mem.writeInt(u16, bytes[ch + 10 ..][0..2], 99, .little);
    }
    // The CRC was of the XORed bytes; the decoded entry is "hello", so fix the CRC too.
    const good_crc = std.hash.Crc32.hash("hello");
    var j: usize = 0;
    while (std.mem.findPos(u8, bytes, j, "x.bin")) |at| : (j = at + 1) {
        const lh = at - 30;
        if (std.mem.eql(u8, bytes[lh..][0..4], &std.zip.local_file_header_sig)) std.mem.writeInt(u32, bytes[lh + 14 ..][0..4], good_crc, .little);
        if (at >= 46 and std.mem.eql(u8, bytes[at - 46 ..][0..4], &std.zip.central_file_header_sig)) std.mem.writeInt(u32, bytes[at - 46 + 16 ..][0..4], good_crc, .little);
    }

    var ms: zs.MemorySource = .{ .bytes = bytes };
    var plain: zs.Archive = undefined;
    try plain.initSource(a, ms.source(), .{});
    defer plain.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var er: zs.EntryReader = undefined;
    try testing.expectError(error.UnsupportedCompressionMethod, er.init(&plain, plain.find("x.bin").?, &window));

    const codecs = [_]zs.Codec{.{ .method = 99, .open_reader = Xor.open }};
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{ .codecs = &codecs });
    defer archive.deinit();
    for ([_][]const u8{ "z.xml", "zs.xml" }) |n| {
        const e = archive.find(n).?;
        try testing.expectEqual(@as(u16, 93), @backingInt(e.compression));
        try testing.expect(e.compressed_size < e.uncompressed_size / 3);
        var r: zs.EntryReader = undefined;
        try r.init(&archive, e, &window);
        defer r.deinit();
        var out: std.Io.Writer.Allocating = .init(a);
        defer out.deinit();
        _ = try r.reader().streamRemaining(&out.writer);
        try testing.expectEqualSlices(u8, d, out.written());
    }
    var xr: zs.EntryReader = undefined;
    try xr.init(&archive, archive.find("x.bin").?, &window);
    defer xr.deinit();
    var out: std.Io.Writer.Allocating = .init(a);
    defer out.deinit();
    _ = try xr.reader().streamRemaining(&out.writer);
    try testing.expectEqualStrings("hello", out.written());
}

test "legacy CP437 names decode with legacy_names = .cp437 and stay raw by default" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    try zw.addEntry("\x9fapek.txt", "x", .{ .method = .store }); // 0x9F = ƒ in CP437
    try zw.finish();
    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var raw: zs.Archive = undefined;
    try raw.initSource(a, ms.source(), .{});
    defer raw.deinit();
    try testing.expectEqualStrings("\x9fapek.txt", raw.entries.items[0].name);
    try testing.expect(!raw.entries.items[0].name_is_utf8);
    var dec: zs.Archive = undefined;
    try dec.initSource(a, ms.source(), .{ .legacy_names = .cp437 });
    defer dec.deinit();
    try testing.expectEqualStrings("ƒapek.txt", dec.entries.items[0].name);
    try testing.expect(dec.entries.items[0].name_is_utf8);
}

test "extractAll: files, directories, mode and mtime; zip slip and symlink policy" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    try zw.addDirectory("d", .{});
    try zw.addEntry("d/f.txt", "content", .{ .mode = 0o640, .mtime = 1_600_000_000 });
    try zw.addEntry("g/h/deep.txt", "deep", .{});
    try zw.addSymlink("d/ln", "f.txt", .{});
    try zw.finish();
    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{ .list_directories = true });
    defer archive.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try zs.extractAll(&archive, testing.io, tmp.dir, .{ .symlinks = .create });
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("content", try tmp.dir.readFile(testing.io, "d/f.txt", &buf));
    try testing.expectEqualStrings("deep", try tmp.dir.readFile(testing.io, "g/h/deep.txt", &buf));
    try testing.expectEqualStrings("content", try tmp.dir.readFile(testing.io, "d/ln", &buf));
    const st = try tmp.dir.statFile(testing.io, "d/f.txt", .{});
    try testing.expectEqual(@as(i96, 1_600_000_000), @divFloor(st.mtime.nanoseconds, std.time.ns_per_s));
    // A second run refuses to overwrite.
    try testing.expectError(error.PathAlreadyExists, zs.extractAll(&archive, testing.io, tmp.dir, .{}));
    // Symlink refusal; and an escaping symlink target is refused even with .create.
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    try testing.expectError(error.ZipUnsafeSymlink, zs.extractAll(&archive, testing.io, tmp2.dir, .{ .symlinks = .refuse }));
    var bw: std.Io.Writer.Allocating = .init(a);
    defer bw.deinit();
    var bz = zs.ArchiveWriter.init(a, &bw.writer);
    defer bz.deinit();
    try bz.addSymlink("evil", "../../etc/passwd", .{});
    try bz.finish();
    var ms2: zs.MemorySource = .{ .bytes = bw.written() };
    var evil: zs.Archive = undefined;
    try evil.initSource(a, ms2.source(), .{});
    defer evil.deinit();
    var tmp3 = testing.tmpDir(.{});
    defer tmp3.cleanup();
    try testing.expectError(error.ZipUnsafeSymlink, zs.extractAll(&evil, testing.io, tmp3.dir, .{ .symlinks = .create }));
    // The total-size cap.
    var tmp4 = testing.tmpDir(.{});
    defer tmp4.cleanup();
    try testing.expectError(error.ZipExtractTooLarge, zs.extractAll(&archive, testing.io, tmp4.dir, .{ .max_total = 8 }));
}

test "bzip2 (method 12): Python zipfile's archive reads; ours round-trips, buffered and streamed" {
    if (!zs.builtin_decoders_enabled) return error.SkipZigTest;
    const a = testing.allocator;
    var ms: zs.MemorySource = .{ .bytes = @embedFile("testdata/py_bzip2.zip") };
    var py: zs.Archive = undefined;
    try py.initSource(a, ms.source(), .{});
    defer py.deinit();
    var big: std.Io.Writer.Allocating = .init(a);
    defer big.deinit();
    for (0..300) |i| try big.writer.print("line {d}: Příliš žluťoučký kůň úpěl ďábelské ódy\n", .{i});
    for ([_]struct { []const u8, []const u8 }{ .{ "big.txt", big.written() }, .{ "tiny.txt", "tiny\n" } }) |c| {
        const e = py.find(c[0]).?;
        try testing.expectEqual(@as(u16, 12), @backingInt(e.compression));
        const got = try readAll(a, &py, e);
        defer a.free(got);
        try testing.expectEqualSlices(u8, c[1], got);
    }

    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    const d = try pattern(a, 300_000, 5);
    defer a.free(d);
    try zw.addEntry("b.xml", d, .{ .method = .bzip2, .codec_level = 1 });
    const w = try zw.beginEntry("bs.xml", .{ .method = .bzip2 });
    try w.writeAll(d);
    try zw.endEntry();
    try zw.finish();
    var ms2: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms2.source(), .{});
    defer archive.deinit();
    for (archive.entries.items) |*e| {
        try testing.expect(e.compressed_size < e.uncompressed_size / 2);
        const got = try readAll(a, &archive, e);
        defer a.free(got);
        try testing.expectEqualSlices(u8, d, got);
    }
}

test "LZMA (14) from Python zipfile reads; LZMA and XZ (95) round-trip, buffered and streamed" {
    if (!zs.builtin_decoders_enabled) return error.SkipZigTest;
    const a = testing.allocator;
    var ms: zs.MemorySource = .{ .bytes = @embedFile("testdata/py_lzma.zip") };
    var py: zs.Archive = undefined;
    try py.initSource(a, ms.source(), .{});
    defer py.deinit();
    var big: std.Io.Writer.Allocating = .init(a);
    defer big.deinit();
    for (0..300) |i| try big.writer.print("line {d}: Příliš žluťoučký kůň úpěl ďábelské ódy\n", .{i});
    for ([_]struct { []const u8, []const u8 }{ .{ "big.txt", big.written() }, .{ "tiny.txt", "tiny\n" } }) |c| {
        const e = py.find(c[0]).?;
        try testing.expectEqual(@as(u16, 14), @backingInt(e.compression));
        try testing.expect(e.flags & (1 << 1) != 0); // Python writes the end marker
        const got = try readAll(a, &py, e);
        defer a.free(got);
        try testing.expectEqualSlices(u8, c[1], got);
    }

    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    const d = try pattern(a, 200_000, 9);
    defer a.free(d);
    try zw.addEntry("l.xml", d, .{ .method = .lzma, .codec_level = 1 });
    try zw.addEntry("x.xml", d, .{ .method = .xz, .codec_level = 1 });
    const w = try zw.beginEntry("ls.xml", .{ .method = .lzma, .codec_level = 1 });
    try w.writeAll(d);
    try zw.endEntry();
    try zw.finish();
    var ms2: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms2.source(), .{});
    defer archive.deinit();
    for (archive.entries.items) |*e| {
        try testing.expect(e.compressed_size < e.uncompressed_size / 2);
        const got = try readAll(a, &archive, e);
        defer a.free(got);
        try testing.expectEqualSlices(u8, d, got);
    }
    try testing.expect(archive.find("l.xml").?.flags & (1 << 1) != 0);
}

test "extractAll: windows_names refuses a device name or stream entry before writing anything" {
    if (builtin.os.tag == .windows) return error.SkipZigTest; // the writer itself refuses these names there
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    try zw.addEntry("ok.txt", "x", .{});
    try zw.addEntry("dir/NUL.txt", "y", .{});
    try zw.addEntry("tt:1.log", "z", .{});
    try zw.finish();
    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{});
    defer archive.deinit();

    // POSIX default: ordinary names, extracted.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try zs.extractAll(&archive, testing.io, tmp.dir, .{});
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("y", try tmp.dir.readFile(testing.io, "dir/NUL.txt", &buf));
    try testing.expectEqualStrings("z", try tmp.dir.readFile(testing.io, "tt:1.log", &buf));

    // Opt in: the second entry is refused; the first (listed before it) was written, nothing after.
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    try testing.expectError(error.ZipUnsafeEntryName, zs.extractAll(&archive, testing.io, tmp2.dir, .{ .windows_names = true }));
    try testing.expectEqualStrings("x", try tmp2.dir.readFile(testing.io, "ok.txt", &buf));
    try testing.expectError(error.FileNotFound, tmp2.dir.readFile(testing.io, "tt:1.log", &buf));
}

test "extractAll: windows_names applies to a symlink target too" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    try zw.addSymlink("ln", "con.txt", .{});
    try zw.finish();
    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{});
    defer archive.deinit();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try testing.expectError(error.ZipUnsafeSymlink, zs.extractAll(&archive, testing.io, tmp.dir, .{ .symlinks = .create, .windows_names = true }));
    var tmp2 = testing.tmpDir(.{});
    defer tmp2.cleanup();
    try zs.extractAll(&archive, testing.io, tmp2.dir, .{ .symlinks = .create, .windows_names = false });
}

// ── stored-data alignment (AddEntryOptions.align_stored) ────────────────────

/// The archive offset where entry `e`'s data starts: its local header, name and extra field.
fn dataStart(bytes: []const u8, e: *const zs.Entry) u64 {
    const h = bytes[@intCast(e.file_offset)..][0..30];
    return e.file_offset + 30 + std.mem.readInt(u16, h[26..28], .little) + std.mem.readInt(u16, h[28..30], .little);
}

test "align_stored: stored data starts on the requested boundary, other entries are untouched" {
    const a = testing.allocator;
    for ([_]u16{ 2, 4, 7, 64, 4096 }) |al| {
        var aw: std.Io.Writer.Allocating = .init(a);
        defer aw.deinit();
        var zw = zs.ArchiveWriter.init(a, &aw.writer);
        defer zw.deinit();
        const names = [_][]const u8{ "a", "bb", "ccc", "dddd", "eeeee", "ffffff", "g/ggggggg", "h/hhhhhhhh.so" };
        for (names, 0..) |n, i| {
            var data: [40]u8 = undefined;
            @memset(&data, @intCast('a' + i));
            try zw.addEntry(n, data[0 .. 3 + i * 5], .{ .method = .store, .align_stored = al, .mtime = if (i % 2 == 0) 1_700_000_000 else null });
        }
        const w = try zw.beginEntry("streamed.bin", .{ .method = .store, .align_stored = al });
        try w.writeAll("streamed payload");
        try zw.endEntry();
        try zw.addEntry("deflated.txt", "deflated payload deflated payload", .{ .align_stored = al }); // not stored: no padding
        try zw.addEntry("big.bin", "forced zip64", .{ .method = .store, .align_stored = al, .force_zip64 = true });
        try zw.finish();

        var ms: zs.MemorySource = .{ .bytes = aw.written() };
        var archive: zs.Archive = undefined;
        try archive.initSource(a, ms.source(), .{});
        defer archive.deinit();
        try testing.expectEqual(names.len + 3, archive.entries.items.len);
        for (archive.entries.items) |*e| {
            const start = dataStart(aw.written(), e);
            if (std.mem.eql(u8, e.name, "deflated.txt")) {
                const h = aw.written()[@intCast(e.file_offset)..][0..30];
                try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, h[28..30], .little)); // no extra field at all
            } else {
                testing.expectEqual(@as(u64, 0), start % al) catch |err| {
                    std.debug.print("align {d}: {s} starts at {d}\n", .{ al, e.name, start });
                    return err;
                };
            }
            try testing.expect(std.mem.indexOf(u8, e.extra, &.{ 0x35, 0xD9 }) == null); // the central directory has no padding
            const got = try readAll(a, &archive, e);
            defer a.free(got);
            try testing.expectEqual(@as(u64, got.len), e.uncompressed_size);
        }
        const sp = try readAll(a, &archive, archive.find("streamed.bin").?);
        defer a.free(sp);
        try testing.expectEqualStrings("streamed payload", sp);
    }
}

test "align_stored: the padding record is 0xD935 + the alignment + zeros, and no padding when already aligned" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    // First entry: header 30 + name 1 = 31, so 1 byte short of 32: under 6, so one more multiple: 33 bytes.
    try zw.addEntry("a", "x", .{ .method = .store, .align_stored = 32 });
    const first_end = aw.written().len;
    // Offset is now 31 + 33 + 1 = 65; a name of 29 bytes makes 30 + 29 = 59 -> start 124, pad 4 -> 36.
    try zw.addEntry("bbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "y", .{ .method = .store, .align_stored = 32 });
    try zw.finish();
    const bytes = aw.written();
    try testing.expectEqual(@as(usize, 31 + 33 + 1), first_end);
    const extra = bytes[31..][0..33];
    try testing.expectEqual(@as(u16, 0xD935), std.mem.readInt(u16, extra[0..2], .little));
    try testing.expectEqual(@as(u16, 29), std.mem.readInt(u16, extra[2..4], .little));
    try testing.expectEqual(@as(u16, 32), std.mem.readInt(u16, extra[4..6], .little));
    for (extra[6..]) |b| try testing.expectEqual(@as(u8, 0), b);
    try testing.expectEqual(@as(u8, 'x'), bytes[64]);
    // Already aligned: an entry whose data would start on the boundary gets no record.
    var aw2: std.Io.Writer.Allocating = .init(a);
    defer aw2.deinit();
    var zw2 = zs.ArchiveWriter.init(a, &aw2.writer);
    defer zw2.deinit();
    try zw2.addEntry("nn", "z", .{ .method = .store, .align_stored = 32 }); // 30 + 2 = 32
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, aw2.written()[28..30], .little));
    // Off by default, and for 0 / 1.
    for ([_]u16{ 0, 1 }) |off| {
        var aw3: std.Io.Writer.Allocating = .init(a);
        defer aw3.deinit();
        var zw3 = zs.ArchiveWriter.init(a, &aw3.writer);
        defer zw3.deinit();
        try zw3.addEntry("abc", "z", .{ .method = .store, .align_stored = off });
        try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, aw3.written()[28..30], .little));
    }
}

test "align_stored: padding that would overflow the extra field is refused before anything is written" {
    const a = testing.allocator;
    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    // Data would start at 30 + 1 + 59_970 = 60_001, one past the boundary: 59_999 bytes of padding.
    const extra = try a.alloc(u8, 59_970);
    defer a.free(extra);
    @memset(extra, 0);
    for (0..extra.len / 4) |i| std.mem.writeInt(u16, extra[i * 4 ..][0..2], 0x7777, .little); // records with id 0x7777, length 0
    try testing.expectError(error.ZipWriteTooLarge, zw.addEntry("a", "x", .{ .method = .store, .align_stored = 60_000, .extra = extra }));
    try testing.expectEqual(@as(usize, 0), aw.written().len);
}

// ── addTree ─────────────────────────────────────────────────────────────────

fn namesOf(a: std.mem.Allocator, archive: *const zs.Archive) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    for (archive.entries.items) |e| try out.writer.print("{s}\n", .{e.name});
    return out.toOwnedSlice();
}

test "addTree: a directory tree in name order, with contents, modes and times" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testing.io, "a/c");
    try tmp.dir.createDirPath(testing.io, "e");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a/b.txt", .data = "bee" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a/c/d.txt", .data = "dee" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a.txt", .data = "dot" });
    var big: [100_000]u8 = undefined;
    for (&big, 0..) |*b, i| b.* = @intCast('a' + i % 7);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "z", .data = &big });

    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    try zw.addTree(testing.io, tmp.dir, .{ .prefix = "pkg/" });
    try zw.finish();

    var ms: zs.MemorySource = .{ .bytes = aw.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{ .list_directories = true });
    defer archive.deinit();
    const names = try namesOf(a, &archive);
    defer a.free(names);
    try testing.expectEqualStrings("pkg/a/\npkg/a/b.txt\npkg/a/c/\npkg/a/c/d.txt\npkg/a.txt\npkg/e/\npkg/z\n", names);
    const z = archive.find("pkg/z").?;
    const got = try readAll(a, &archive, z);
    defer a.free(got);
    try testing.expectEqualSlices(u8, &big, got);
    const d = try readAll(a, &archive, archive.find("pkg/a/c/d.txt").?);
    defer a.free(d);
    try testing.expectEqualStrings("dee", d);
    try testing.expect(archive.find("pkg/e/").?.is_directory);
    try testing.expect(z.mtime != null and z.mtime.? > 1_000_000_000); // the file's own time, not 1980
    try testing.expect(z.mode == null or z.mode.? & 0o600 == 0o600);
}

test "addTree: preserve_metadata off writes the fixed date, equal trees give equal bytes" {
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testing.io, "d");
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "d/f", .data = "same" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "g", .data = "also" });
    var outs: [2][]u8 = undefined;
    for (&outs) |*o| {
        var aw: std.Io.Writer.Allocating = .init(a);
        defer aw.deinit();
        var zw = zs.ArchiveWriter.init(a, &aw.writer);
        defer zw.deinit();
        try zw.addTree(testing.io, tmp.dir, .{ .preserve_metadata = false, .entry = .{ .method = .store } });
        try zw.finish();
        o.* = try a.dupe(u8, aw.written());
    }
    defer for (outs) |o| a.free(o);
    try testing.expectEqualSlices(u8, outs[0], outs[1]);
    var ms: zs.MemorySource = .{ .bytes = outs[0] };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{});
    defer archive.deinit();
    try testing.expectEqual(@as(?i64, 315532800), archive.find("g").?.mtime); // 1980-01-01 00:00:00 UTC
    try testing.expectEqual(@as(?u16, null), archive.find("g").?.mode);
}

test "addTree: a symlink is refused by default, stored or skipped on request" {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return error.SkipZigTest;
    const a = testing.allocator;
    var tmp = testing.tmpDir(.{ .iterate = true });
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "file" });
    try tmp.dir.symLink(testing.io, "f", "ln", .{});

    var aw: std.Io.Writer.Allocating = .init(a);
    defer aw.deinit();
    var zw = zs.ArchiveWriter.init(a, &aw.writer);
    defer zw.deinit();
    try testing.expectError(error.ZipIrregularFile, zw.addTree(testing.io, tmp.dir, .{}));

    var aw2: std.Io.Writer.Allocating = .init(a);
    defer aw2.deinit();
    var zw2 = zs.ArchiveWriter.init(a, &aw2.writer);
    defer zw2.deinit();
    try zw2.addTree(testing.io, tmp.dir, .{ .symlinks = .store });
    try zw2.finish();
    var ms: zs.MemorySource = .{ .bytes = aw2.written() };
    var archive: zs.Archive = undefined;
    try archive.initSource(a, ms.source(), .{});
    defer archive.deinit();
    try testing.expect(archive.find("ln").?.isSymlink());
    const target = try readAll(a, &archive, archive.find("ln").?);
    defer a.free(target);
    try testing.expectEqualStrings("f", target);

    var aw3: std.Io.Writer.Allocating = .init(a);
    defer aw3.deinit();
    var zw3 = zs.ArchiveWriter.init(a, &aw3.writer);
    defer zw3.deinit();
    try zw3.addTree(testing.io, tmp.dir, .{ .symlinks = .skip });
    try zw3.finish();
    var ms3: zs.MemorySource = .{ .bytes = aw3.written() };
    var archive3: zs.Archive = undefined;
    try archive3.initSource(a, ms3.source(), .{});
    defer archive3.deinit();
    try testing.expectEqual(@as(usize, 1), archive3.entries.items.len);
    try testing.expect(archive3.find("ln") == null);
}

// ── Links found in the destination ──────────────────────────────────────────

fn oneZip(a: std.mem.Allocator, names: []const []const u8) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    var zw = zs.ArchiveWriter.init(a, &out.writer);
    defer zw.deinit();
    for (names) |name| {
        if (std.mem.endsWith(u8, name, "/")) {
            try zw.addDirectory(name, .{});
        } else {
            try zw.addEntry(name, "payload", .{ .method = .store });
        }
    }
    try zw.finish();
    return out.toOwnedSlice();
}

fn extractNames(names: []const []const u8, dest: std.Io.Dir, opts: zs.ExtractOptions) !void {
    const bytes = try oneZip(testing.allocator, names);
    defer testing.allocator.free(bytes);
    var ms: zs.MemorySource = .{ .bytes = bytes };
    var archive: zs.Archive = undefined;
    try archive.initSource(testing.allocator, ms.source(), .{ .list_directories = true });
    defer archive.deinit();
    try zs.extractAll(&archive, testing.io, dest, opts);
}

/// `dest/` and `outside/` side by side, `dest/sub` a link to `target`.
fn linkedDest(tmp: *testing.TmpDir, link: []const u8, target: []const u8) !std.Io.Dir {
    const io = testing.io;
    try tmp.dir.createDirPath(io, "outside");
    try tmp.dir.createDirPath(io, "dest/real");
    try tmp.dir.createDirPath(io, "dest/a/b");
    var dest = try tmp.dir.openDir(io, "dest", .{ .iterate = true });
    errdefer dest.close(io);
    dest.symLink(io, target, link, .{ .is_directory = true }) catch |err| switch (err) {
        error.AccessDenied, error.PermissionDenied => return error.SkipZigTest,
        else => return err,
    };
    return dest;
}

fn expectAbsent(dir: std.Io.Dir, path: []const u8) !void {
    try testing.expectError(error.FileNotFound, dir.statFile(testing.io, path, .{}));
}

test "extractAll refuses a linked directory below the destination, inside it or out" {
    if (builtin.os.tag == .windows) return error.SkipZigTest; // symlinks need a privilege there
    const io = testing.io;
    const cases = [_]struct { link: []const u8, target: []const u8, entry: []const u8, landed: []const u8 }{
        .{ .link = "a/b/sub", .target = "../../../outside", .entry = "a/b/sub/c/x", .landed = "outside/c" },
        .{ .link = "sub", .target = "../outside", .entry = "sub/x", .landed = "outside/x" },
        .{ .link = "sub", .target = "real", .entry = "sub/x", .landed = "dest/real/x" },
        .{ .link = "sub", .target = "../outside", .entry = "sub/", .landed = "outside/x" },
        .{ .link = "sub", .target = "../outside", .entry = "sub/d/", .landed = "outside/d" },
        .{ .link = "sub", .target = "../outside", .entry = "./sub/x", .landed = "outside/x" },
    };
    for (cases) |c| {
        var tmp = testing.tmpDir(.{});
        defer tmp.cleanup();
        var dest = try linkedDest(&tmp, c.link, c.target);
        defer dest.close(io);
        try testing.expectError(error.ZipUnsafeSymlink, extractNames(&.{ "first", c.entry }, dest, .{ .overwrite = true }));
        try expectAbsent(tmp.dir, c.landed);
        // What came before the refused entry stays.
        _ = try dest.statFile(io, "first", .{});
    }
}

test "extractAll follow_parent_symlinks writes through a linked directory" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dest = try linkedDest(&tmp, "sub", "../outside");
    defer dest.close(io);
    try extractNames(&.{ "sub/x", "sub/d/" }, dest, .{ .follow_parent_symlinks = true });
    _ = try tmp.dir.statFile(io, "outside/x", .{});
    _ = try tmp.dir.statFile(io, "outside/d", .{});
}

test "extractAll never writes through a link at the entry's own name" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    for ([_]bool{ false, true }) |follow| {
        for ([_][]const u8{ "f", "a/f" }) |name| {
            var tmp = testing.tmpDir(.{});
            defer tmp.cleanup();
            try tmp.dir.writeFile(io, .{ .sub_path = "victim", .data = "keep" });
            try tmp.dir.createDirPath(io, "dest/a");
            var dest = try tmp.dir.openDir(io, "dest", .{});
            defer dest.close(io);
            try dest.symLink(io, if (name.len == 1) "../victim" else "../../victim", name, .{});
            const opts: zs.ExtractOptions = .{ .follow_parent_symlinks = follow };
            try testing.expectError(error.PathAlreadyExists, extractNames(&.{name}, dest, opts));
            var replace = opts;
            replace.overwrite = true;
            try extractNames(&.{name}, dest, replace);
            var buf: [16]u8 = undefined;
            try testing.expectEqualStrings("keep", try tmp.dir.readFile(io, "victim", &buf));
            try testing.expectEqualStrings("payload", try dest.readFile(io, name, &buf));
            try testing.expectEqual(std.Io.File.Kind.file, (try dest.statFile(io, name, .{ .follow_symlinks = false })).kind);
        }
    }
}

test "extractAll: a linked destination is the caller's choice; a file in the way is NotDir" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "real/dest");
    try tmp.dir.symLink(io, "real", "link", .{ .is_directory = true });
    var dest = try tmp.dir.openDir(io, "link/dest", .{});
    defer dest.close(io);
    try extractNames(&.{ "a/b/c", "a/b/d", "e/", "./g", "h//i" }, dest, .{});
    for ([_][]const u8{ "real/dest/a/b/c", "real/dest/a/b/d", "real/dest/e", "real/dest/g", "real/dest/h/i" }) |p|
        _ = try tmp.dir.statFile(io, p, .{});

    try testing.expectError(error.NotDir, extractNames(&.{"g/x"}, dest, .{}));
}
