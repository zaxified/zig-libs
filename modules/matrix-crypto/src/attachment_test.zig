// SPDX-License-Identifier: MIT

//! Encrypted files against matrix-sdk-crypto, and everything a file of an event
//! can get wrong.

const std = @import("std");
const attachment = @import("attachment.zig");
const harness = @import("harness.zig");
const json = @import("json.zig");

const File = attachment.File;
const Value = std.json.Value;
const testing = std.testing;
const url = "mxc://example.org/abc";

/// The file and its key of the SDK's own tests (`attachments.rs`, `EXAMPLE_DATA`).
const example_data = [_]u8{ 179, 154, 118, 127, 186, 127, 110, 33, 203, 33, 33, 134, 67, 100, 173, 46, 235, 27, 215, 172, 36, 26, 75, 47, 33, 160 };
const example =
    \\{"v":"v2","key":{"kty":"oct","alg":"A256CTR","ext":true,"k":"Voq2nkPme_x8no5-Tjq_laDAdxE6iDbxnlQXxwFPgE4","key_ops":["decrypt","encrypt"]},
    \\"iv":"i0DovxYdJEcAAAAAAAAAAA","hashes":{"sha256":"ANdt819a8bZl4jKy3Z+jcqtiNICa2y0AW4BBJ/iQRAU"},"url":"mxc://example.org/abc"}
;

fn bytes(a: std.mem.Allocator, v: Value) ![]u8 {
    const decoder = std.base64.standard_no_pad.Decoder;
    const out = try a.alloc(u8, try decoder.calcSizeForSlice(v.string));
    try decoder.decode(out, v.string);
    return out;
}

/// Lengths around the blocks and the widest batch of the cipher.
const lengths = [_]usize{ 0, 1, 15, 16, 17, 127, 128, 129, 255, 256, 257, 5000 };

fn plain(a: std.mem.Allocator, n: usize) ![]u8 {
    const out = try a.alloc(u8, n);
    for (out, 0..) |*b, i| b.* = @truncate(i *% 7 +% i / 251);
    return out;
}

test "the example file of matrix-sdk-crypto" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var file: File = undefined;
    defer file.wipe();
    try file.parse(try harness.parse(a, example));
    var data = example_data;
    try attachment.decrypt(&file, &data);
    try testing.expectEqualStrings("It's a secret to everybody", &data);
    try harness.expectJson(a, try std.mem.replaceOwned(u8, a, example, "[\"decrypt\",\"encrypt\"]", "[\"encrypt\",\"decrypt\"]"), try file.content(a, url));
}

test "files go to matrix-sdk-crypto and come from it" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var fixed: harness.FixedIo = .init(9);
    var peer: harness.Peer = try .init(a, "file", @embedFile("testdata/file.jsonl"));
    for (lengths) |n| {
        const want = try plain(a, n);
        const data = try a.dupe(u8, want);
        var file: File = undefined;
        try attachment.encrypt(&file, fixed.io(), data);
        const ours = try file.content(a, url);
        const read = try peer.call(.{ .op = "file_decrypt", .data = try json.base64Slice(a, data), .file = ours });
        try testing.expectEqualSlices(u8, want, try bytes(a, read));

        const theirs = try peer.call(.{ .op = "file_encrypt", .data = try json.base64Slice(a, want) });
        try file.parse(json.get(theirs, "file").?);
        const back = try bytes(a, json.get(theirs, "data").?);
        try testing.expect(n < 16 or !std.mem.eql(u8, want, back));
        try attachment.decrypt(&file, back);
        try testing.expectEqualSlices(u8, want, back);
    }
    // Both refuse a file that was changed.
    var data = [_]u8{ 1, 2, 3 };
    var file: File = undefined;
    try attachment.encrypt(&file, fixed.io(), &data);
    data[1] ^= 1;
    try testing.expectError(error.Refused, peer.call(.{ .op = "file_decrypt", .data = try json.base64Slice(a, &data), .file = try file.content(a, url) }));
    try testing.expectError(error.WrongHash, attachment.decrypt(&file, &data));
    try peer.finish();
}

test "a file in pieces is the same file" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const want = try plain(a, 1000);
    for ([_][]const usize{ &.{1000}, &.{ 1, 999 }, &.{ 16, 984 }, &.{ 5, 11, 984 }, &.{ 5, 12, 983 }, &.{ 0, 3, 0, 4, 2, 991 }, &.{ 300, 300, 400 }, &(@as([1000]usize, @splat(1))) }) |pieces| {
        var fixed: harness.FixedIo = .init(9);
        const whole = try a.dupe(u8, want);
        var whole_file: File = undefined;
        try attachment.encrypt(&whole_file, fixed.io(), whole);

        fixed = .init(9);
        var e: attachment.Encryptor = undefined;
        try e.init(fixed.io());
        const sealed = try a.alloc(u8, want.len);
        var pos: usize = 0;
        for (pieces) |n| {
            e.update(sealed[pos..][0..n], want[pos..][0..n]);
            pos += n;
        }
        var file: File = undefined;
        e.finish(&file);
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&e), 0));
        try testing.expectEqualSlices(u8, whole, sealed);
        try testing.expectEqual(whole_file, file);

        for ([_]bool{ false, true }) |damaged| {
            if (damaged) sealed[999] ^= 0x80;
            var d: attachment.Decryptor = undefined;
            d.init(&file);
            const out = try a.alloc(u8, want.len);
            pos = 0;
            for (pieces) |n| {
                d.update(out[pos..][0..n], sealed[pos..][0..n]);
                pos += n;
            }
            try testing.expectEqualSlices(u8, want[0..999], out[0..999]);
            if (damaged) try testing.expectError(error.WrongHash, d.finish()) else {
                try d.finish();
                try testing.expectEqualSlices(u8, want, out);
            }
            try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&d), 0));
        }
        // Not the whole file.
        sealed[999] ^= 0x80;
        var d: attachment.Decryptor = undefined;
        d.init(&file);
        var some: [999]u8 = undefined;
        d.update(&some, sealed[0..999]);
        try testing.expectError(error.WrongHash, d.finish());
    }
}

test "each file has a key and a counter block of its own, the counter from zero" {
    var fixed: harness.FixedIo = .init(1);
    var files: [2]File = undefined;
    var data: [2][32]u8 = @splat(@splat(0));
    for (&files, &data) |*f, *d| try attachment.encrypt(f, fixed.io(), d);
    try testing.expect(!std.mem.eql(u8, &files[0].key, &files[1].key));
    try testing.expect(!std.mem.eql(u8, files[0].iv[0..8], files[1].iv[0..8]));
    for (&files) |*f| try testing.expect(std.mem.allEqual(u8, f.iv[8..], 0) and !std.mem.allEqual(u8, f.iv[0..8], 0));
    try testing.expect(!std.mem.eql(u8, &data[0], &data[1]));
    // Without entropy there is no file.
    fixed.secure_draws = 0;
    var untouched = [_]u8{ 1, 2, 3 };
    try testing.expectError(error.EntropyUnavailable, attachment.encrypt(&files[0], fixed.io(), &untouched));
    try testing.expectEqual([_]u8{ 1, 2, 3 }, untouched);
}

test "a file that was changed is left as it is" {
    var fixed: harness.FixedIo = .init(1);
    var data: [40]u8 = @splat('x');
    var file: File = undefined;
    try attachment.encrypt(&file, fixed.io(), &data);
    const sealed = data;
    for (0..data.len) |i| {
        data[i] ^= 1;
        const damaged = data;
        try testing.expectError(error.WrongHash, attachment.decrypt(&file, &data));
        try testing.expectEqual(damaged, data);
        data[i] ^= 1;
    }
    try testing.expectError(error.WrongHash, attachment.decrypt(&file, data[0..39]));
    try testing.expectError(error.WrongHash, attachment.decrypt(&file, &.{}));
    try testing.expectEqual(sealed, data);
    try attachment.decrypt(&file, &data);
    try testing.expectEqual(@as([40]u8, @splat('x')), data);
}

test "what the event says about a file" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const Case = struct { []const u8, []const u8, ?File.ParseError };
    const k = "Voq2nkPme_x8no5-Tjq_laDAdxE6iDbxnlQXxwFPgE4";
    const malformed = error.MalformedFile;
    const unsupported = error.UnsupportedFile;
    for ([_]Case{
        .{ "\"v2\"", "\"v1\"", unsupported },
        .{ "\"v\":\"v2\",", "", malformed },
        .{ "\"oct\"", "\"RSA\"", malformed },
        .{ "\"kty\":\"oct\",", "", malformed },
        .{ "A256CTR", "A256GCM", malformed },
        .{ "\"alg\":\"A256CTR\",", "", malformed },
        .{ "\"ext\":true", "\"ext\":false", malformed },
        .{ "\"ext\":true", "\"ext\":\"true\"", malformed },
        .{ "\"ext\":true,", "", malformed },
        .{ "\"decrypt\",", "", malformed },
        .{ ",\"encrypt\"", "", malformed },
        .{ ",\"encrypt\"", ",\"encrypt\",\"wrapKey\"", null },
        .{ "sha256", "sha1", unsupported },
        .{ "\"ANdt819a8bZl4jKy3Z+jcqtiNICa2y0AW4BBJ/iQRAU\"", "1", malformed },
        .{ "QRAU\"", "QRAU=\"", null },
        .{ "QRAU\"", "QRA\"", malformed },
        .{ "\"iv\"", "\"IV\"", malformed },
        .{ "AAAAAAAAAAA\"", "AAAAAAAAAAA==\"", null },
        .{ "AAAAAAAAAAA\"", "AAAAAAAAA\"", malformed },
        .{ k, k ++ "=", null },
        .{ k, k[0..42], malformed },
        .{ k, k ++ "A", malformed },
        .{ k, k ++ "AA", malformed },
        .{ k, "Voq2nkPme/x8no5+Tjq/laDAdxE6iDbxnlQXxwFPgE4", malformed }, // the other alphabet
        .{ k, "Voq2nkPme_x8no5-Tjq_laDAdxE6iDbxnlQXxwFP", malformed }, // 30 bytes
        .{ k, k[0..42] ++ "5", malformed }, // unused bits
        .{ "\"k\"", "\"K\"", malformed },
        .{ "\"key\"", "\"KEY\"", malformed },
        .{ "\"hashes\"", "\"HASHES\"", malformed },
    }) |case| {
        const from, const to, const want = case;
        try testing.expect(std.mem.find(u8, example, from) != null);
        const v = try harness.parse(a, try std.mem.replaceOwned(u8, a, example, from, to));
        var file: File = undefined;
        errdefer std.debug.print("{s} -> {s}\n", .{ from, to });
        if (want) |e| {
            try testing.expectError(e, file.parse(v));
            continue;
        }
        try file.parse(v);
        var data = example_data;
        try attachment.decrypt(&file, &data);
        try testing.expectEqualStrings("It's a secret to everybody", &data);
    }
    var file: File = undefined;
    try testing.expectError(malformed, file.parse(.null));
}
