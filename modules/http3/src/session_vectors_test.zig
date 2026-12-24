// SPDX-License-Identifier: MIT

//! The session against octets another implementation wrote: quic-go's HTTP/3 client and server.
//! `testdata/quicgo_vectors.txt` is made by `tools/go_vectors`.

const std = @import("std");
const testing = std.testing;
const harness = @import("session_harness.zig");
const Harness = harness.Harness;
const both = harness.both;
const gpa = testing.allocator;

const vectors = @embedFile("testdata/quicgo_vectors.txt");

fn vector(comptime name: []const u8) []const u8 {
    const hex = comptime blk: {
        @setEvalBranchQuota(100_000);
        var lines = std.mem.tokenizeScalar(u8, vectors, '\n');
        while (lines.next()) |line| {
            if (std.mem.startsWith(u8, line, name ++ " ")) break :blk line[name.len + 1 ..];
        }
        @compileError("no vector " ++ name);
    };
    const bytes = comptime blk: {
        @setEvalBranchQuota(100_000);
        var out: [hex.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, hex) catch @compileError("not hex: " ++ name);
        break :blk out;
    };
    return &bytes;
}

fn expectLines(fields: []const u8, lines: []const []const u8) !void {
    for (lines) |line| {
        if (std.mem.find(u8, fields, line) != null) continue;
        std.debug.print("no \"{s}\" in:\n{s}", .{ line, fields });
        return error.FieldMissing;
    }
}

test "a request as quic-go's client writes it" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null });
        defer h.deinit();
        _ = try h.uni(.client, vector("client-control"));
        const id = try h.open(.client, .bidi);
        try h.write(.client, id, vector("client-request"));
        h.finish(.client, id);
        try h.run();
        const seen = h.seen(.server, id);
        try testing.expectEqual(null, h.end(.server).code);
        try testing.expectEqual(@as(u62, 10 << 20), h.end(.server).settings.?.max_field_section_size);
        try expectLines(seen.fields.items, &.{
            ":method: POST\n",
            ":scheme: https\n",
            ":authority: 127.0.0.1:",
            ":path: /upload?q=1\n",
            "user-agent: vectors\n",
            "x-repeated: a value that is worth an entry\n",
        });
        try testing.expectEqualStrings("a request body from quic-go", seen.body.items);
        try testing.expect(seen.ended);
        try h.blameless();
    }
}

test "an answer as quic-go's server writes it: interim, head, two DATA frames, trailers" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .server = null });
        defer h.deinit();
        _ = try h.uni(.server, vector("server-control"));
        const id = try h.ses(.client).request(h.t(.client), &harness.post, true, h.now);
        try h.run();
        try h.write(.server, id, vector("server-response"));
        h.finish(.server, id);
        try h.run();
        const seen = h.seen(.client, id);
        try testing.expectEqual(null, h.end(.client).code);
        try testing.expectEqual(@as(u32, 2), seen.heads);
        try expectLines(seen.fields.items, &.{
            ":status: 103\n",
            "link: </style.css>; rel=preload\n",
            ":status: 200\n",
            "content-type: text/plain\n",
            "date: Wed, 23 Dec 2026 00:00:00 GMT\n",
            "x-checksum: 0123456789\n",
        });
        try testing.expectEqualStrings("an answer from quic-go, in two DATA frames", seen.body.items);
        try testing.expect(seen.trailers and seen.ended);
        try h.blameless();
    }
}
