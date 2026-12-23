// SPDX-License-Identifier: MIT

//! RFC 9204 Appendix B, octet for octet, both directions.

const std = @import("std");
const testing = std.testing;
const qpack = @import("root.zig");
const Encoder = qpack.Encoder;
const Decoder = qpack.Decoder;
const Field = qpack.Field;

pub fn hex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

pub fn expectFields(want: []const [2][]const u8, got: qpack.HeaderList) !void {
    try testing.expectEqual(want.len, got.fields.len);
    for (want, got.fields) |w, g| {
        try testing.expectEqualStrings(w[0], g.name);
        try testing.expectEqualStrings(w[1], g.value);
    }
}

const b2_insert = hex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468");
const b2_section = hex("03811011");
const b3_insert = hex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565");
const b4_dup = hex("02");
const b4_section = hex("050080c181");
const b5_insert = hex("810d637573746f6d2d76616c756532");

fn decoderOutput(gpa: std.mem.Allocator, d: *Decoder, want: []const u8) !void {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
    try testing.expectEqualSlices(u8, want, out.items);
}

test "B.1: a literal with a static name reference" {
    const gpa = testing.allocator;
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    var r = (try d.decodeSection(0, &hex("0000510b2f696e6465782e68746d6c"))).fields;
    defer r.deinit(gpa);
    try expectFields(&.{.{ ":path", "/index.html" }}, r);
    try decoderOutput(gpa, &d, &.{}); // no dynamic references: nothing to say

    var e: Encoder = .init(gpa, .{ .huffman = .never });
    defer e.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try e.encodeSection(0, &.{.{ .name = ":path", .value = "/index.html" }}, &section, &ins);
    try testing.expectEqualSlices(u8, &hex("0000510b2f696e6465782e68746d6c"), section.items);
    try testing.expectEqual(@as(usize, 0), ins.items.len);
}

test "B.2 to B.5: the decoder follows the whole exchange" {
    const gpa = testing.allocator;
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 220, .max_blocked_streams = 4 });
    defer d.deinit();

    // B.2: the section overtakes the encoder stream and blocks.
    const first = try d.decodeSection(4, &b2_section);
    try testing.expectEqual(@as(u64, 2), first.blocked);
    try testing.expectEqual(@as(usize, 1), d.blockedCount());
    try testing.expectEqual(@as(?Decoder.Unblocked, null), try d.nextUnblocked());
    try d.feedEncoderStream(&b2_insert);
    const u = (try d.nextUnblocked()).?;
    try testing.expectEqual(@as(u62, 4), u.stream_id);
    var list = try u.result;
    defer list.deinit(gpa);
    try expectFields(&.{ .{ ":authority", "www.example.com" }, .{ ":path", "/sample/path" } }, list);
    try testing.expectEqual(@as(usize, 106), d.table.size);
    try decoderOutput(gpa, &d, &hex("84"));

    // B.3: a speculative insert is acknowledged by an Insert Count Increment.
    try d.feedEncoderStream(&b3_insert);
    try testing.expectEqual(@as(usize, 160), d.table.size);
    try decoderOutput(gpa, &d, &hex("01"));

    // B.4: the Duplicate is late; the decoder gives the stream up.
    const second = try d.decodeSection(8, &b4_section);
    try testing.expectEqual(@as(u64, 4), second.blocked);
    try d.cancelStream(8);
    try testing.expectEqual(@as(usize, 0), d.blockedCount());
    try decoderOutput(gpa, &d, &hex("48"));
    try d.feedEncoderStream(&b4_dup);
    try testing.expectEqual(@as(usize, 217), d.table.size);
    try decoderOutput(gpa, &d, &hex("01"));

    // B.4's section decodes once the entries are there.
    var dup = (try d.decodeSection(8, &b4_section)).fields;
    defer dup.deinit(gpa);
    try expectFields(&.{ .{ ":authority", "www.example.com" }, .{ ":path", "/" }, .{ "custom-key", "custom-value" } }, dup);

    // B.5: the insert evicts the oldest entry.
    try d.feedEncoderStream(&b5_insert);
    try testing.expectEqual(@as(usize, 215), d.table.size);
    try testing.expectEqual(@as(u64, 1), d.table.dropped);
    try testing.expectEqual(@as(u64, 5), d.insertCount());
    try testing.expectEqualStrings("custom-value2", d.table.get(4).?.value());
    try testing.expectEqualStrings("/sample/path", d.table.get(1).?.value());
}

test "B.2 to B.5: the encoder writes the same octets" {
    const gpa = testing.allocator;
    var e: Encoder = .init(gpa, .{ .huffman = .never, .max_table_capacity = 220 });
    defer e.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);

    try e.setPeerSettings(.{ .max_table_capacity = 220, .max_blocked_streams = 100 }, &ins);
    try e.encodeSection(4, &.{
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = ":path", .value = "/sample/path" },
    }, &section, &ins);
    try testing.expectEqualSlices(u8, &b2_insert, ins.items);
    try testing.expectEqualSlices(u8, &b2_section, section.items);
    try e.feedDecoderStream(&hex("84"));
    try testing.expectEqual(@as(u64, 2), e.known_received);

    ins.clearRetainingCapacity();
    try testing.expect(try e.insert(.{ .name = "custom-key", .value = "custom-value" }, &ins));
    try testing.expectEqualSlices(u8, &b3_insert, ins.items);
    try e.feedDecoderStream(&hex("01"));

    ins.clearRetainingCapacity();
    section.clearRetainingCapacity();
    try testing.expect(try e.duplicate(2, &ins));
    try testing.expectEqualSlices(u8, &b4_dup, ins.items);
    ins.clearRetainingCapacity();
    try e.encodeSection(8, &.{
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "custom-key", .value = "custom-value" },
    }, &section, &ins);
    try testing.expectEqualSlices(u8, &b4_section, section.items);
    try testing.expectEqual(@as(usize, 0), ins.items.len);
    try e.feedDecoderStream(&hex("48"));
    try testing.expectEqual(@as(usize, 0), e.sections.items.len);

    try testing.expect(try e.insert(.{ .name = "custom-key", .value = "custom-value2" }, &ins));
    try testing.expectEqualSlices(u8, &b5_insert, ins.items);
    try testing.expectEqual(@as(usize, 215), e.table.size);
}

test "static table: the first and last entries and the two :status runs" {
    try testing.expectEqualStrings(":authority", qpack.static_table[0].name);
    try testing.expectEqualStrings("sameorigin", qpack.static_table[98].value);
    try testing.expectEqualStrings("103", qpack.static_table[24].value);
    try testing.expectEqualStrings("100", qpack.static_table[63].value);
    try testing.expectEqualStrings("script-src 'none'; object-src 'none'; base-uri 'none'", qpack.static_table[85].value);
    var total: usize = 0;
    for (qpack.static_table) |e| total += e.name.len + e.value.len;
    try testing.expectEqual(@as(usize, 2026), total);
}

test "static table: every entry goes out as its index and comes back" {
    const gpa = testing.allocator;
    var e: Encoder = .init(gpa, .{ .default_sensitive = false });
    defer e.deinit();
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    for (qpack.static_table, 0..) |entry, i| {
        section.clearRetainingCapacity();
        try e.encodeSection(0, &.{.{ .name = entry.name, .value = entry.value }}, &section, &ins);
        var want: [4]u8 = .{ 0, 0, 0xc0 | @as(u8, @intCast(@min(i, 63))), 0 };
        var len: usize = 3;
        if (i >= 63) {
            want[3] = @intCast(i - 63);
            len = 4;
        }
        try testing.expectEqualSlices(u8, want[0..len], section.items);
        var got = (try d.decodeSection(0, section.items)).fields;
        defer got.deinit(gpa);
        try expectFields(&.{.{ entry.name, entry.value }}, got);
    }
}
