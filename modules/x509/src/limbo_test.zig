// SPDX-License-Identifier: MIT
//! C2SP x509-limbo, the part small enough to commit (`data/limbo/corpus.bin`,
//! written by `zig build interop-x509 -- --limbo PATH --write`; which cases:
//! `frozen` in `tools/limbo.zig`). Each case must come out as the suite
//! expects, except those in `data/limbo/deviations.tsv`, which must NOT, so
//! that the table cannot go stale. The whole suite runs through the tool.

const std = @import("std");
const chain = @import("chain.zig");

const corpus = @embedFile("data/limbo/corpus.bin");
const deviations = @embedFile("data/limbo/deviations.tsv");

fn deviates(id: []const u8) bool {
    var lines = std.mem.tokenizeScalar(u8, deviations, '\n');
    while (lines.next()) |l| {
        if (std.mem.eql(u8, l[0..std.mem.findScalar(u8, l, '\t').?], id)) return true;
    }
    return false;
}

const Reader = struct {
    b: []const u8,
    i: usize = 0,

    fn bytes(r: *Reader, n: usize) []const u8 {
        defer r.i += n;
        return r.b[r.i..][0..n];
    }
    fn int(r: *Reader, comptime T: type) T {
        return std.mem.readInt(T, r.bytes(@sizeOf(T))[0..@sizeOf(T)], .little);
    }
    fn ders(r: *Reader, buf: *[64][]const u8) []const []const u8 {
        const n = r.int(u8);
        for (buf[0..n]) |*d| d.* = r.bytes(r.int(u32));
        return buf[0..n];
    }
};

test "x509-limbo: every committed case comes out as the suite expects, or is a listed deviation" {
    var r: Reader = .{ .b = corpus };
    try std.testing.expectEqualStrings("X509LMB\x01", r.bytes(8));
    const count = r.int(u32);
    try std.testing.expect(count > 200);
    var wrong: usize = 0;
    for (0..count) |_| {
        const id = r.bytes(r.int(u8));
        const accept = r.int(u8) == 1;
        const client = r.int(u8) == 1;
        const time = r.int(i64);
        const host = r.bytes(r.int(u8));
        const depth = r.int(u16);
        var roots_buf: [64][]const u8 = undefined;
        var chain_buf: [64][]const u8 = undefined;
        var crls_buf: [64][]const u8 = undefined;
        const roots = r.ders(&roots_buf);
        const presented = r.ders(&chain_buf);
        const crls = r.ders(&crls_buf);
        var opts: chain.Options = .{
            .now_sec = time,
            .expected_host = if (host.len == 0) null else host,
            .usages_any_of = if (client) &.{.client_auth} else &.{.server_auth},
        };
        if (depth != 0xffff) opts.max_intermediates = depth;
        if (crls.len != 0) opts.revocation = .{ .crls = crls, .scope = .leaf_only };
        const err: ?anyerror = if (chain.verifyChain(std.testing.allocator, presented, roots, opts)) |_| null else |e| e;
        if ((err == null) != (accept != deviates(id))) {
            wrong += 1;
            std.debug.print("{s}: suite {s}, ours {s}, listed as a deviation: {}\n", .{ id, if (accept) "accepts" else "rejects", if (err) |e| @errorName(e) else "accepts", deviates(id) });
        }
    }
    try std.testing.expectEqual(corpus.len, r.i);
    try std.testing.expectEqual(0, wrong);
}
