// SPDX-License-Identifier: MIT

//! Every case of the openspf test suite for RFC 7208 (`testdata/spf_suite.json`, NOTICE).

const std = @import("std");
const testing = std.testing;
const netaddr = @import("netaddr");
const mailauth = @import("root.zig");

const Row = struct { type: []const u8, strings: []const []const u8 };
const Name = struct { name: []const u8, records: []const Row, timeout: bool };
const Case = struct {
    name: []const u8,
    helo: []const u8,
    host: []const u8,
    mailfrom: []const u8,
    result: []const []const u8,
    explanation: ?[]const u8,
};
const Scenario = struct { description: []const u8, tests: []const Case, zone: []const Name };

const Zone = struct {
    names: []const Name,
    questions: usize = 0,

    fn lookup(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const z: *Zone = @ptrCast(@alignCast(context.?));
        z.questions += 1;
        return z.find(name, kind, out, 0);
    }

    fn find(z: *Zone, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records, hops: usize) mailauth.Answer {
        if (hops > 8) return .temporary_failure; // a CNAME loop
        const wanted = std.mem.trimEnd(u8, name, ".");
        const entry = for (z.names) |*n| {
            if (std.ascii.eqlIgnoreCase(n.name, wanted)) break n;
        } else return .no_such_name;
        var found = false;
        for (entry.records) |r| {
            if (std.mem.eql(u8, r.type, "cname")) return z.find(r.strings[0], kind, out, hops + 1);
            if (!std.mem.eql(u8, r.type, @tagName(kind))) continue;
            found = true;
            switch (kind) {
                .txt => out.txt(r.strings),
                .a => out.ip4(netaddr.parseIp4(r.strings[0]).?),
                .aaaa => out.ip6(netaddr.parseIp6(r.strings[0]).?),
                .mx => out.mx(0, r.strings[0]),
                .ptr => out.ptr(r.strings[0]),
            }
        }
        if (found) return .records;
        return if (entry.timeout) .temporary_failure else .no_data;
    }
};

test "openspf suite, RFC 7208" {
    const gpa = testing.allocator;
    const parsed = try std.json.parseFromSlice([]const Scenario, gpa, @embedFile("testdata/spf_suite.json"), .{});
    defer parsed.deinit();
    var cases: usize = 0;
    var failed: usize = 0;
    for (parsed.value) |s| for (s.tests) |t| {
        cases += 1;
        var zone: Zone = .{ .names = s.zone };
        var r = try mailauth.spf.check(gpa, .{ .context = &zone, .lookupFn = Zone.lookup }, .{
            .ip = netaddr.parseIp(t.host).?,
            .helo = t.helo,
            .mail_from = t.mailfrom,
        }, 1_800_000_000, .{});
        defer r.deinit();
        try testing.expect(zone.questions <= mailauth.spf.max_queries);
        const status_ok = for (t.result) |want| {
            if (std.mem.eql(u8, want, @tagName(r.status))) break true;
        } else false;
        // "DEFAULT" stands for "the domain says nothing"
        const text_ok = if (t.explanation) |want| std.mem.eql(u8, want, r.explanation orelse "DEFAULT") else true;
        if (status_ok and text_ok) continue;
        failed += 1;
        std.debug.print("{s} / {s}: {t} ({t}, {s}), wanted {s}; \"{s}\", wanted \"{s}\"\n", .{
            s.description,                t.name, r.status, r.reason, r.term, t.result[0], r.explanation orelse "",
            t.explanation orelse "(any)",
        });
    };
    try testing.expectEqual(@as(usize, 0), failed);
    try testing.expectEqual(@as(usize, 203), cases);
}
