// SPDX-License-Identifier: MIT
//! Checksum-file parse/verify tests, the cross-implementation goldens
//! (Python hashlib / GNU coreutils through the public API; recipe in
//! `tools/gen_golden.py`) and the SHAKE / BLAKE3 modes.
const std = @import("std");
const testing = std.testing;
const cancel = @import("testkit").cancel;
const hd = @import("root.zig");
const ck = hd.checksum;

fn msg(buf: []u8, n: usize) []u8 {
    for (buf[0..n], 0..) |*b, i| b.* = @truncate(i *% 31 +% 7);
    return buf[0..n];
}

fn algoNamed(s: []const u8) ?hd.Algorithm {
    return std.meta.stringToEnum(hd.Algorithm, s);
}

test "golden: every digest equals Python hashlib (OpenSSL) on generated messages" {
    const rows = @embedFile("testdata/golden.tsv");
    var lines = std.mem.splitScalar(u8, rows, '\n');
    var checked: usize = 0;
    var data: [4096]u8 = undefined;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const name = f.next().?;
        const len = try std.fmt.parseInt(usize, f.next().?, 10);
        const want = f.next().?;
        const m = msg(&data, len);
        if (algoNamed(name)) |a| {
            var out: [hd.max_hex_len]u8 = undefined;
            try testing.expectEqualStrings(want, try hd.hex(a, m, &out));
            // incremental, in uneven pieces, agrees too
            var h = hd.MultiHasher.init(a);
            var pos: usize = 0;
            var step: usize = 1;
            while (pos < m.len) : (step = step * 3 % 97 + 1) {
                const n = @min(step, m.len - pos);
                h.update(m[pos..][0..n]);
                pos += n;
            }
            try testing.expectEqualStrings(want, try h.finalHex(&out));
        } else {
            const kind: hd.Xof = if (std.mem.eql(u8, name, "shake128")) .shake128 else .shake256;
            var raw: [100]u8 = undefined;
            hd.xof(kind, m, &raw);
            const got = std.fmt.bytesToHex(raw, .lower);
            try testing.expectEqualStrings(want, &got);
        }
        checked += 1;
    }
    try testing.expectEqual(@as(usize, 252), checked);
}

test "xof: prefix property, empty and long output; BLAKE3 empty-input vector" {
    var a: [300]u8 = undefined;
    var b: [17]u8 = undefined;
    for ([_]hd.Xof{ .shake128, .shake256, .blake3 }) |k| {
        hd.xof(k, "abc", &a);
        hd.xof(k, "abc", &b);
        try testing.expectEqualSlices(u8, a[0..b.len], &b);
        hd.xof(k, "abc", a[0..0]); // zero-length output is defined
    }
    var o: [32]u8 = undefined;
    hd.xof(.blake3, "", &o);
    const hx = std.fmt.bytesToHex(o, .lower);
    try testing.expectEqualStrings("af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", &hx);
}

test "blake3 keyed and derive-key: separated from plain, from each other, deterministic" {
    const key: [32]u8 = @splat(7);
    var plain: [32]u8 = undefined;
    var keyed: [32]u8 = undefined;
    var keyed2: [32]u8 = undefined;
    hd.xof(.blake3, "data", &plain);
    hd.blake3Keyed(&key, "data", &keyed);
    hd.blake3Keyed(&key, "data", &keyed2);
    try testing.expect(!std.mem.eql(u8, &plain, &keyed));
    try testing.expectEqualSlices(u8, &keyed, &keyed2);
    var other: [32]u8 = undefined;
    const key8: [32]u8 = @splat(8);
    hd.blake3Keyed(&key8, "data", &other);
    try testing.expect(!std.mem.eql(u8, &keyed, &other));
    var d1: [48]u8 = undefined;
    var d2: [48]u8 = undefined;
    hd.blake3DeriveKey("ctx one", "material", &d1);
    hd.blake3DeriveKey("ctx two", "material", &d2);
    try testing.expect(!std.mem.eql(u8, &d1, &d2));
    var d3: [16]u8 = undefined;
    hd.blake3DeriveKey("ctx one", "material", &d3);
    try testing.expectEqualSlices(u8, d1[0..16], &d3);
}

test "parse: GNU text and binary lines, BSD tag, comments, blanks, CRLF, escapes" {
    const text =
        "# comment\n\n" ++
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  abc.txt\n" ++
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD *bin file\r\n" ++
        "SHA256 (tagged name) = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n" ++
        "\\ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a\\nb\\\\c\n";
    var it = ck.Iterator.init(text);
    const e1 = (try it.next()).?;
    try testing.expectEqualStrings("abc.txt", e1.name);
    try testing.expect(e1.algo == null and !e1.binary and !e1.escaped and e1.line == 3);
    const e2 = (try it.next()).?;
    try testing.expectEqualStrings("bin file", e2.name);
    try testing.expect(e2.binary);
    const e3 = (try it.next()).?;
    try testing.expectEqualStrings("tagged name", e3.name);
    try testing.expect(e3.algo.? == .sha256);
    const e4 = (try it.next()).?;
    var nb: [16]u8 = undefined;
    try testing.expectEqualStrings("a\nb\\c", try e4.unescapeName(&nb));
    try testing.expectError(error.ShortBuffer, e4.unescapeName(nb[0..3]));
    try testing.expect((try it.next()) == null);
}

test "parse: malformed lines are errors, the iterator moves on" {
    const text = "zz  x\n" ++ "abcd x\n" ++ "abcd  \n" ++ "abcd\n" ++ "NOPE (x) = abcd\n" ++ "SHA256 (x) = xyz\n" ++
        "\\abcd  bad\\q\n" ++ "abcd  ok\n";
    var it = ck.Iterator.init(text);
    var bad: usize = 0;
    var unk: usize = 0;
    var good: usize = 0;
    var bad_escape: usize = 0;
    while (true) {
        const e = it.next() catch |err| {
            if (err == error.UnknownTag) unk += 1 else bad += 1;
            continue;
        };
        const v = e orelse break;
        if (v.escaped) {
            var nb: [16]u8 = undefined;
            try testing.expectError(error.BadLine, v.unescapeName(&nb));
            bad_escape += 1;
        } else good += 1;
    }
    try testing.expectEqual(@as(usize, 1), unk);
    try testing.expectEqual(@as(usize, 5), bad);
    try testing.expectEqual(@as(usize, 1), good);
    try testing.expectEqual(@as(usize, 1), bad_escape);
}

test "tagOf names every algorithm, and a tag line parses back to it" {
    for (std.enums.values(hd.Algorithm)) |a| {
        var buf: [200]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "{s} (f) = {s}", .{ ck.tagOf(a), "00" });
        const e = try ck.parseLine(line, 1);
        try testing.expect(e.algo.? == a);
    }
}

test "each tag names its own algorithm (the table written out, not read back through itself)" {
    const rows = [_]struct { []const u8, hd.Algorithm }{
        .{ "SHA224", .sha224 },          .{ "SHA256", .sha256 },         .{ "SHA384", .sha384 },
        .{ "SHA512", .sha512 },          .{ "SHA512/256", .sha512_256 }, .{ "SHA512/224", .sha512_224 },
        .{ "SHA3-256", .sha3_256 },      .{ "SHA3-512", .sha3_512 },     .{ "BLAKE2b-256", .blake2b256 },
        .{ "BLAKE2s-256", .blake2s256 }, .{ "BLAKE3", .blake3 },         .{ "KECCAK-256", .keccak256 },
        .{ "KECCAK-512", .keccak512 },
    };
    try testing.expectEqual(std.enums.values(hd.Algorithm).len, rows.len);
    for (rows) |r| {
        var buf: [64]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "{s} (f) = 00", .{r[0]});
        try testing.expect((try ck.parseLine(line, 1)).algo.? == r[1]);
        try testing.expectEqualStrings(r[0], ck.tagOf(r[1]));
    }
}

/// Write the files the goldens name into `dir`; the name ends in the message length.
fn writeFixtures(dir: std.Io.Dir) !void {
    const names = [_][]const u8{ "f0", "f1", "f200", "a b100", "back\\slash64", "new\nline33", "carriage\rret11", "star*65", "tab\there129", "(paren) = x7" };
    var data: [256]u8 = undefined;
    for (names) |nm| {
        var start = nm.len;
        while (start > 0 and std.ascii.isDigit(nm[start - 1])) start -= 1;
        const n = try std.fmt.parseInt(usize, nm[start..], 10);
        try dir.writeFile(testing.io, .{ .sub_path = nm, .data = msg(&data, n) });
    }
}

test "sums.txt from GNU coreutils 9.7 and uutils 0.10 (sha256sum, sha512sum, b2sum; plain, --binary, --tag) verifies entirely" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeFixtures(tmp.dir);
    const text = @embedFile("testdata/sums.txt");
    var blocks = std.mem.splitSequence(u8, text, "# algo=");
    _ = blocks.next();
    var total: usize = 0;
    while (blocks.next()) |blk| {
        const sp = std.mem.findScalar(u8, blk, ' ').?;
        const algo = algoNamed(blk[0..sp]).?;
        const body = blk[std.mem.findScalar(u8, blk, '\n').? + 1 ..]; // past the rest of the "# algo=" line
        const s = ck.verifyAll(testing.io, tmp.dir, algo, body, .{});
        try testing.expectEqual(@as(usize, 10), s.ok);
        try testing.expect(s.allOk());
        total += s.ok;
    }
    try testing.expectEqual(@as(usize, 140), total);
}

test "verify: tampered file is a mismatch, missing is unreadable, wrong digest length and bad escape are malformed" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a", .data = "abc" });
    const good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    var buf: [512]u8 = undefined;
    const ok_line = try std.fmt.bufPrint(&buf, "{s}  a\n", .{good});
    try testing.expectEqual(@as(usize, 1), ck.verifyAll(testing.io, tmp.dir, .sha256, ok_line, .{}).ok);

    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a", .data = "abd" });
    try testing.expectEqual(@as(usize, 1), ck.verifyAll(testing.io, tmp.dir, .sha256, ok_line, .{}).mismatch);

    const missing = try std.fmt.bufPrint(&buf, "{s}  nope\n", .{good});
    try testing.expectEqual(@as(usize, 1), ck.verifyAll(testing.io, tmp.dir, .sha256, missing, .{}).unreadable);

    const s = ck.verifyAll(testing.io, tmp.dir, .sha256, "abcd  a\n\\" ++ good ++ "  a\\q\ngarbage\n", .{});
    try testing.expectEqual(@as(usize, 3), s.malformed);
    try testing.expect(!s.allOk());
}

test "verify: a name past max_name_len is NameTooLong, not a panic" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const name = try testing.allocator.alloc(u8, ck.max_name_len + 1);
    defer testing.allocator.free(name);
    @memset(name, 'n');
    const e = ck.Entry{ .algo = .sha256, .digest = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", .name = name, .escaped = false, .binary = false, .line = 1 };
    try testing.expectError(error.NameTooLong, ck.verifyEntry(testing.io, tmp.dir, .sha256, e, .{}));
}

test "BLAKE3 official vectors (all 35 lengths; hash, keyed_hash, derive_key; 131 output bytes) through the public API; wrong-order variants differ, XOF prefixes agree" {
    const rows = @embedFile("testdata/blake3_vectors.tsv");
    const key = "whats the Elvish word for friend";
    const ctx = "BLAKE3 2019-12-27 16:29:52 test vectors context";
    var data: [102400]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @intCast(i % 251);
    var lines = std.mem.splitScalar(u8, rows, '\n');
    var n_rows: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const kind = f.next().?;
        const len = try std.fmt.parseInt(usize, f.next().?, 10);
        const want = f.next().?;
        const m = data[0..len];
        var got: [131]u8 = undefined;
        var wrong: [131]u8 = undefined;
        if (std.mem.eql(u8, kind, "hash")) {
            hd.xof(.blake3, m, &got);
            hd.blake3Keyed(key, m, &wrong); // keyed in place of plain
        } else if (std.mem.eql(u8, kind, "keyed_hash")) {
            hd.blake3Keyed(key, m, &got);
            hd.blake3DeriveKey(key, m, &wrong); // derive in place of keyed
        } else {
            hd.blake3DeriveKey(ctx, m, &got);
            hd.blake3DeriveKey(m, ctx, &wrong); // context and material swapped
        }
        const hx = std.fmt.bytesToHex(got, .lower);
        try testing.expectEqualStrings(want, &hx);
        const wx = std.fmt.bytesToHex(wrong, .lower);
        try testing.expect(!std.mem.eql(u8, want, &wx));
        // The output is extendable: a shorter or longer one starts with the 131 bytes.
        if (std.mem.eql(u8, kind, "hash")) {
            var short: [32]u8 = undefined;
            hd.xof(.blake3, m, &short);
            try testing.expectEqualSlices(u8, got[0..32], &short);
            var long: [300]u8 = undefined;
            hd.xof(.blake3, m, &long);
            try testing.expectEqualSlices(u8, &got, long[0..131]);
        } else if (std.mem.eql(u8, kind, "keyed_hash")) {
            var short: [64]u8 = undefined;
            hd.blake3Keyed(key, m, &short);
            try testing.expectEqualSlices(u8, got[0..64], &short);
        }
        n_rows += 1;
    }
    // All 35 input lengths of the official file, three modes each.
    try testing.expectEqual(@as(usize, 105), n_rows);
}

test "hashFileIn: relative to the given directory, ShortBuffer checked" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "x", .data = "abc" });
    var out: [hd.max_hex_len]u8 = undefined;
    try testing.expectEqual(@as(?u64, 3), try hd.hashFileIn(.sha256, testing.io, tmp.dir, "x", &out));
    try testing.expect((try hd.hashFileIn(.sha256, testing.io, tmp.dir, "y", &out)) == null);
    try testing.expectError(error.ShortBuffer, hd.hashFileIn(.sha256, testing.io, tmp.dir, "x", out[0..10]));
}

test "escapes: \\r, \\n and \\\\ in names; the BLAKE2b-512 tag is unknown" {
    const e = try ck.parseLine("\\ab  a\\rb\\nc\\\\d", 1);
    var nb: [16]u8 = undefined;
    try testing.expectEqualStrings("a\rb\nc\\d", try e.unescapeName(&nb));
    try testing.expectError(error.UnknownTag, ck.parseLine("BLAKE2b (f) = ab", 1));
}

test "allOk needs at least one verified entry: empty, comment-only and blank files fail" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    for ([_][]const u8{ "", "\n\n", "# only a comment\n", "# a\n# b" }) |t| {
        const s = ck.verifyAll(testing.io, tmp.dir, .sha256, t, .{});
        try testing.expect(!s.allOk());
        try testing.expectEqual(@as(usize, 0), s.ok);
    }
}

test "verify refuses absolute and .. names by default, counted apart; the option lifts it; symlinks are followed" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a", .data = "abc" });
    try tmp.dir.createDirPath(testing.io, "sub");
    const good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    var buf: [512]u8 = undefined;
    const up = try std.fmt.bufPrint(&buf, "{s}  sub/../a\n", .{good});
    var s = ck.verifyAll(testing.io, tmp.dir, .sha256, up, .{});
    try testing.expectEqual(@as(usize, 1), s.unsafe_name);
    try testing.expect(!s.allOk());
    s = ck.verifyAll(testing.io, tmp.dir, .sha256, up, .{ .allow_unsafe_names = true });
    try testing.expect(s.allOk());
    var abs: [600]u8 = undefined;
    const real = try tmp.dir.realPathFileAlloc(testing.io, "a", testing.allocator);
    defer testing.allocator.free(real);
    const abs_line = try std.fmt.bufPrint(&abs, "{s}  {s}\n", .{ good, real });
    try testing.expectEqual(@as(usize, 1), ck.verifyAll(testing.io, tmp.dir, .sha256, abs_line, .{}).unsafe_name);
    try testing.expect(ck.verifyAll(testing.io, tmp.dir, .sha256, abs_line, .{ .allow_unsafe_names = true }).allOk());
    // ".." only as a substring of a component is a normal name
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a..b", .data = "abc" });
    const dots = try std.fmt.bufPrint(&buf, "{s}  a..b\n", .{good});
    try testing.expect(ck.verifyAll(testing.io, tmp.dir, .sha256, dots, .{}).allOk());
    // symlinks are followed
    try tmp.dir.symLink(testing.io, "a", "link", .{});
    const ln = try std.fmt.bufPrint(&buf, "{s}  link\n", .{good});
    try testing.expect(ck.verifyAll(testing.io, tmp.dir, .sha256, ln, .{}).allOk());
}

test "verify hashes regular files only: a FIFO, a directory and /dev/zero are unreadable and never hang" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(testing.io, "d");
    const rc = std.os.linux.mknodat(tmp.dir.handle, "fifo", std.os.linux.S.IFIFO | 0o600, 0);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    var buf: [512]u8 = undefined;
    const t = try std.fmt.bufPrint(&buf, "{s}  fifo\n{s}  d\n{s}  /dev/zero\n", .{ good, good, good });
    const s = ck.verifyAll(testing.io, tmp.dir, .sha256, t, .{ .allow_unsafe_names = true });
    try testing.expectEqual(@as(usize, 3), s.unreadable);
}

test "verify: Options.max_file_bytes makes a longer file too_large; the default is unlimited" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a", .data = "abc" });
    const good = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    var buf: [512]u8 = undefined;
    const line = try std.fmt.bufPrint(&buf, "{s}  a\n", .{good});
    const lim3 = ck.verifyAll(testing.io, tmp.dir, .sha256, line, .{ .max_file_bytes = 3 });
    try testing.expectEqual(@as(usize, 1), lim3.ok);
    try testing.expect(lim3.allOk());
    const lim2 = ck.verifyAll(testing.io, tmp.dir, .sha256, line, .{ .max_file_bytes = 2 });
    try testing.expectEqual(@as(usize, 1), lim2.too_large);
    try testing.expectEqual(@as(usize, 0), lim2.ok + lim2.mismatch + lim2.unreadable);
    try testing.expect(!lim2.allOk());
    try testing.expect(ck.verifyAll(testing.io, tmp.dir, .sha256, line, .{}).allOk());
    var it = ck.Iterator.init(line);
    const e = (try it.next()).?;
    try testing.expectEqual(ck.Status.too_large, try ck.verifyEntry(testing.io, tmp.dir, .sha256, e, .{ .max_file_bytes = 0 }));
}

test "verify: one ok file and one too_large file is not allOk" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "a", .data = "abc" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "b", .data = "abcde" });
    const text =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a\n" ++
        "36bbe50ed96841d10443bcb670d6554f0a34b761be67ec9c4a8ad2c0c44ca42c  b\n";
    const s = ck.verifyAll(testing.io, tmp.dir, .sha256, text, .{ .max_file_bytes = 3 });
    try testing.expectEqual(@as(usize, 1), s.ok);
    try testing.expectEqual(@as(usize, 1), s.too_large);
    try testing.expect(!s.allOk());
    try testing.expect(ck.verifyAll(testing.io, tmp.dir, .sha256, text, .{ .max_file_bytes = 5 }).allOk());
}

// ── whole-module mutation: survivors of the first run ────────────

const abc256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

test "parseLine: an empty line, an empty BSD name, an empty or malformed GNU digest, separator or mode are BadLine" {
    try testing.expectError(error.BadLine, ck.parseLine("", 1));
    try testing.expectError(error.BadLine, ck.parseLine("SHA256 () = " ++ abc256, 1));
    try testing.expectError(error.BadLine, ck.parseLine("  name", 1)); // no digest
    try testing.expectError(error.BadLine, ck.parseLine("abcdg name", 1)); // 'g' is not the separator
    try testing.expectError(error.BadLine, ck.parseLine("abcd xname", 1)); // mode is ' ' or '*'
    try testing.expectError(error.BadLine, ck.parseLine("abcd  ", 1)); // no name
    const gnu = try ck.parseLine("abcd *name", 3);
    try testing.expect(gnu.binary);
    const text = try ck.parseLine("abcd  name", 3);
    try testing.expect(!text.binary);
    const bsd = try ck.parseLine("SHA256 (f) = " ++ abc256, 4);
    try testing.expect(bsd.binary); // BSD lines are binary
    try testing.expectEqual(hd.Algorithm.sha256, bsd.algo.?);
}

test "unescapeName: an unescaped name keeps its backslashes and fits an exact buffer; isUnsafeName on odd names" {
    const e = try ck.parseLine("abcd  a\\nb", 1); // no leading backslash: the name is literally a, backslash, n, b
    var buf: [4]u8 = undefined; // exactly the name's length
    try testing.expectEqualStrings("a\\nb", try e.unescapeName(&buf));
    var small: [3]u8 = undefined;
    try testing.expectError(error.ShortBuffer, e.unescapeName(&small));
    try testing.expect(!ck.isUnsafeName(""));
    try testing.expect(!ck.isUnsafeName("..hidden"));
    try testing.expect(!ck.isUnsafeName("a/..x/b"));
    try testing.expect(!ck.isUnsafeName("a...b"));
    try testing.expect(ck.isUnsafeName("a/../b"));
    try testing.expect(ck.isUnsafeName("/abs"));
}

test "Summary.allOk: every failure counter alone makes it false" {
    try testing.expect((ck.Summary{ .ok = 1 }).allOk());
    try testing.expect(!(ck.Summary{ .ok = 1, .mismatch = 1 }).allOk());
    try testing.expect(!(ck.Summary{ .ok = 1, .unreadable = 1 }).allOk());
    try testing.expect(!(ck.Summary{ .ok = 1, .unsafe_name = 1 }).allOk());
    try testing.expect(!(ck.Summary{ .ok = 1, .too_large = 1 }).allOk());
    try testing.expect(!(ck.Summary{ .ok = 1, .malformed = 1 }).allOk());
    try testing.expect(!(ck.Summary{}).allOk());
}

test "verify: a BSD tag overrides the default algorithm, digest case is ignored, a bad escape is BadLine, an unreadable file is unreadable" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "abc" });
    const hex512 = hd.hexOf(.sha512, "abc");
    var buf: [512]u8 = undefined;
    const bsd = try std.fmt.bufPrint(&buf, "SHA512 (f) = {s}\n", .{&hex512});
    try testing.expectEqual(@as(usize, 1), ck.verifyAll(testing.io, tmp.dir, .sha256, bsd, .{}).ok);

    var upper: [abc256.len]u8 = undefined;
    _ = std.ascii.upperString(&upper, abc256);
    const up_line = try std.fmt.bufPrint(&buf, "{s}  f\n", .{&upper});
    try testing.expectEqual(@as(usize, 1), ck.verifyAll(testing.io, tmp.dir, .sha256, up_line, .{}).ok);

    const bad = try ck.parseLine("\\" ++ abc256 ++ "  a\\q", 1);
    try testing.expectError(error.BadLine, ck.verifyEntry(testing.io, tmp.dir, .sha256, bad, .{}));

    // A regular file the process may not read: hashed as `unreadable`, not as a mismatch.
    if (std.os.linux.geteuid() != 0) {
        try tmp.dir.setFilePermissions(testing.io, "f", .fromMode(0), .{});
        defer tmp.dir.setFilePermissions(testing.io, "f", .fromMode(0o600), .{}) catch {};
        const line = try std.fmt.bufPrint(&buf, "{s}  f\n", .{abc256});
        try testing.expectEqual(@as(usize, 1), ck.verifyAll(testing.io, tmp.dir, .sha256, line, .{}).unreadable);
    }
}

test "hashFileIn: an output buffer one byte short of the hex length is ShortBuffer" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "abc" });
    var out: [hd.hex_len]u8 = undefined;
    try testing.expectError(error.ShortBuffer, hd.hashFileIn(.sha256, testing.io, tmp.dir, "f", out[0 .. hd.hex_len - 1]));
    try testing.expectEqual(@as(?u64, 3), try hd.hashFileIn(.sha256, testing.io, tmp.dir, "f", &out));
}

const HashTwice = struct {
    fn one(io: std.Io, dir: std.Io.Dir) !void {
        var out: [hd.max_hex_len]u8 = undefined;
        try testing.expectEqual(@as(?u64, null), try hd.hashFileInMax(.sha256, io, dir, "a", &out, null));
    }
    fn path(io: std.Io, p: []const u8) !void {
        var out: [hd.hex_len]u8 = undefined;
        try testing.expectEqual(@as(?u64, null), hd.sha256File(io, p, &out));
    }
    fn all(io: std.Io, dir: std.Io.Dir) !void {
        const line = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb  a\n";
        const s = ck.verifyAll(io, dir, .sha256, line, .{});
        try testing.expectEqual(@as(usize, 1), s.unreadable);
    }
};

test "a cancel that stops the hashing of a file stays pending" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "a", .data = "a" });
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const path = path_buf[0..try tmp.dir.realPathFile(io, "a", &path_buf)];

    const Open = cancel.At("dirOpenFile");
    const Read = cancel.At("operate");
    const Stat = cancel.At("dirStatFile");
    try Open.arrivesAt(0, false, HashTwice.one, .{ Open.io(), tmp.dir });
    try Read.arrivesAt(0, false, HashTwice.one, .{ Read.io(), tmp.dir });
    try Open.arrivesAt(0, false, HashTwice.path, .{ Open.io(), path });
    try Read.arrivesAt(0, false, HashTwice.path, .{ Read.io(), path });
    try Stat.arrivesAt(0, false, HashTwice.all, .{ Stat.io(), tmp.dir });
}
