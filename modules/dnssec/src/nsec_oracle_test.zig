// SPDX-License-Identifier: MIT

//! `nsec.proveDenial` replayed against answers of a foreign validator. `testdata/nsec_ldns.txt` was taken by
//! `tools/nsec_denial.zig` (`zig build interop-dnssec`): a zone signed by `ldns-signzone` (plain NSEC) and served to
//! libunbound, which validated 21 queries (`(secure)`, or BOGUS for the one response that lacks a cover) and said what
//! each answer is (exists / NODATA / NXDOMAIN / wildcard). The file holds the NSEC chain ldns produced (`C` lines) and,
//! per query (`Q qname qtype want unbound-kind`), the NSEC RRs of the very response libunbound validated (`N` lines).
//! The verdicts below are the ones libunbound gave; this test needs no foreign tool.
//!
//! The RRSIGs are not replayed: `proveDenial` judges the logic of a proof over records whose signatures were checked
//! elsewhere (`root.validate`), and libunbound has checked them.

const std = @import("std");
const testing = std.testing;
const rdata = @import("rdata.zig");
const wire = @import("wire.zig");
const nsec = @import("nsec.zig");

const data = @embedFile("testdata/nsec_ldns.txt");

/// `owner next t1,t2,...` into a record (types below 256).
fn record(a: std.mem.Allocator, it: *std.mem.TokenIterator(u8, .any)) !nsec.NsecRecord {
    const owner = it.next().?;
    const next = it.next().?;
    var bits: [32]u8 = @splat(0);
    var top: usize = 0;
    var types = std.mem.splitScalar(u8, it.next().?, ',');
    while (types.next()) |t| {
        const n = try std.fmt.parseInt(u8, t, 10);
        bits[n / 8] |= @as(u8, 0x80) >> @intCast(n % 8);
        top = @max(top, n / 8 + 1);
    }
    var nb: [wire.max_canonical_wire_len]u8 = undefined;
    const raw = try std.mem.concat(a, u8, &.{ try wire.encodeCanonicalName(next, &nb), &.{ 0, @as(u8, @intCast(top)) }, bits[0..top] });
    return .{ .owner = owner, .rdata = try rdata.parseNsec(a, raw) };
}

fn wantDenial(want: []const u8) nsec.DenialResult {
    const map = [_]struct { []const u8, nsec.DenialResult }{
        .{ "exact", .bogus },
        .{ "incomplete", .bogus },
        .{ "wildcard", .wildcard_answer },
        .{ "nodata", .no_data },
        .{ "nxdomain", .name_error },
        .{ "ds_insecure", .insecure },
    };
    for (map) |m| if (std.mem.eql(u8, m[0], want)) return m[1];
    unreachable;
}

test "nsec oracle: proveDenial agrees with libunbound on 21 queries of an ldns-signed zone" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var chain: std.ArrayList(nsec.NsecRecord) = .empty;
    var resp: std.ArrayList(nsec.NsecRecord) = .empty;
    var queries: usize = 0;
    var cur: ?struct { qname: []const u8, qtype: u16, want: []const u8, unbound: []const u8 } = null;

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (true) {
        const line = lines.next();
        const starts_query = if (line) |l| l.len != 0 and l[0] == 'Q' else true;
        // A query block ends at the next `Q` line or at the end of the file.
        if (starts_query) {
            if (cur) |q| {
                const got = nsec.proveDenial(q.qname, q.qtype, .{ .records = resp.items });
                try testing.expectEqual(wantDenial(q.want), got);
                // What libunbound said about the same answer.
                const kind = if (std.mem.eql(u8, q.want, "exact") or std.mem.eql(u8, q.want, "wildcard")) "positive" else if (std.mem.eql(u8, q.want, "nxdomain")) "nxdomain" else if (std.mem.eql(u8, q.want, "incomplete")) "bogus" else "nodata";
                try testing.expectEqualStrings(kind, q.unbound);
                // On the whole chain every denial is complete.
                const whole = nsec.proveDenial(q.qname, q.qtype, .{ .records = chain.items });
                const want_whole: nsec.DenialResult = if (std.mem.eql(u8, q.want, "incomplete")) .name_error else wantDenial(q.want);
                try testing.expectEqual(want_whole, whole);
                queries += 1;
            }
            resp.clearRetainingCapacity();
            cur = null;
        }
        const l = line orelse break;
        if (l.len == 0) continue;
        var it = std.mem.tokenizeAny(u8, l[2..], " ");
        switch (l[0]) {
            'C' => try chain.append(a, try record(a, &it)),
            'N' => try resp.append(a, try record(a, &it)),
            'Q' => cur = .{ .qname = it.next().?, .qtype = try std.fmt.parseInt(u16, it.next().?, 10), .want = it.next().?, .unbound = it.next().? },
            else => return error.BadTestdata,
        }
    }
    try testing.expectEqual(@as(usize, 21), queries);
    try testing.expectEqual(@as(usize, 7), chain.items.len);
}
