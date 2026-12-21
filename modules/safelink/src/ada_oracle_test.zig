// SPDX-License-Identifier: MIT

//! **External anchor: ada (the WHATWG URL parser) as a black box.**
//!
//! `testdata/ada_verdicts.tsv` was taken by `tools/interop.zig` (`zig build
//! interop-safelink -- --wpt <urltestdata.json>`, recipe in `tools/README.md`):
//! this module's own test inputs, the `input` and `href` fields of the WPT
//! `urltestdata.json`, and generated cases (IDNA, IPv4 and IPv6 forms, ports,
//! percent escapes, odd schemes, a seeded mix of the fuzz harness's pieces),
//! each run as `web`, `email` and `phone`; every URL `target` wrote went to ada.
//! `testdata/ada_ipv6.tsv`: IPv6 literals, valid and not, with ada's verdict.
//! Here, with no ada:
//!
//! - `target` still writes exactly the recorded URL for each input;
//! - ada parsed it, with the same scheme and (for `web`) the same host and
//!   port: an IPv6 host by address, since this module keeps the literal as
//!   typed (lower-cased) and ada writes the canonical form of the same address;
//! - `target` takes an IPv6 literal exactly when ada does.

const std = @import("std");
const testing = std.testing;
const safelink = @import("root.zig");

const table = @embedFile("testdata/ada_verdicts.tsv");
const table6 = @embedFile("testdata/ada_ipv6.tsv");

fn unescape(a: std.mem.Allocator, s: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '\\') {
            if (s[i + 1] == '\\') {
                try out.append(a, '\\');
                i += 1;
            } else {
                try out.append(a, try std.fmt.parseInt(u8, s[i + 2 ..][0..2], 16));
                i += 3;
            }
        } else try out.append(a, s[i]);
    }
    return out.toOwnedSlice(a);
}

fn sameHost(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    if (a.len < 2 or b.len < 2 or a[0] != '[' or b[0] != '[') return false;
    const x = std.Io.net.Ip6Address.parse(a[1 .. a.len - 1], 0) catch return false;
    const y = std.Io.net.Ip6Address.parse(b[1 .. b.len - 1], 0) catch return false;
    return std.mem.eql(u8, &x.bytes, &y.bytes);
}

test "ada parses everything target writes, with the same scheme, host and port" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var counts = [_]usize{ 0, 0, 0 };
    var rows: usize = 0;
    var lines = std.mem.splitScalar(u8, table, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const kind = std.meta.stringToEnum(safelink.Kind, f.next().?).?;
        const input = try unescape(arena, f.next().?);
        const output = f.next().?;
        const ok = std.mem.eql(u8, f.next().?, "1");
        const protocol = f.next().?;
        const host = f.next().?;
        const port = f.next().?;
        rows += 1;
        counts[@backingInt(kind)] += 1;

        const now = (try safelink.target(testing.allocator, kind, input)) orelse return error.NowRefused;
        defer testing.allocator.free(now);
        try testing.expectEqualStrings(output, now);
        try testing.expectEqual(kind, safelink.isTarget(output).?);

        try testing.expect(ok);
        const want_scheme = switch (kind) {
            .email => "mailto:",
            .phone => "tel:",
            .web => if (std.mem.startsWith(u8, output, "https:")) "https:" else "http:",
        };
        try testing.expectEqualStrings(want_scheme, protocol);
        if (kind != .web) continue;
        const rest = output[std.mem.find(u8, output, "//").? + 2 ..];
        const auth = rest[0 .. std.mem.findAny(u8, rest, "/?#") orelse rest.len];
        const colon = std.mem.findScalarLast(u8, auth, ':');
        const closing = std.mem.findScalarLast(u8, auth, ']');
        const has_port = colon != null and (closing == null or colon.? > closing.?);
        const our_host = if (has_port) auth[0..colon.?] else auth;
        const our_port = if (has_port) auth[colon.? + 1 ..] else "";
        const default = if (std.mem.eql(u8, protocol, "https:")) "443" else "80";
        if (!sameHost(our_host, host)) {
            std.debug.print("host differs: {s} -> {s}, ada says {s}\n", .{ input, output, host });
            return error.HostDiffers;
        }
        try testing.expectEqualStrings(if (std.mem.eql(u8, our_port, default)) "" else our_port, port);
    }
    try testing.expect(rows >= 2800);
    try testing.expect(counts[0] >= 2500 and counts[1] >= 100 and counts[2] >= 80);
}

test "an IPv6 literal is taken exactly when ada takes it" {
    var valid: usize = 0;
    var total: usize = 0;
    var lines = std.mem.splitScalar(u8, table6, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const lit = f.next().?;
        const ada_ok = std.mem.eql(u8, f.next().?, "1");
        const text = try std.fmt.allocPrint(testing.allocator, "http://[{s}]/", .{lit});
        defer testing.allocator.free(text);
        const got = try safelink.target(testing.allocator, .web, text);
        defer if (got) |g| testing.allocator.free(g);
        if ((got != null) != ada_ok) {
            std.debug.print("IPv6 literal [{s}]: ada {}, safelink {}\n", .{ lit, ada_ok, got != null });
            return error.Ipv6VerdictDiffers;
        }
        total += 1;
        valid += @intFromBool(ada_ok);
    }
    try testing.expect(total >= 6000 and valid >= 70 and total - valid >= 5000);
}
