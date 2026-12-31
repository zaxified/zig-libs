// SPDX-License-Identifier: MIT

//! Refusals, limits, chunking, blocking and reference tracking.

const std = @import("std");
const testing = std.testing;
const qpack = @import("root.zig");
const hex = @import("rfc_test.zig").hex;
const expectFields = @import("rfc_test.zig").expectFields;
const wire = @import("wire.zig");
const huffman = @import("huffman.zig");
const Encoder = qpack.Encoder;
const Decoder = qpack.Decoder;
const gpa = testing.allocator;

/// A decoder with a 220 octet table holding the two entries of RFC B.2.
fn filled(options: Decoder.Options) !Decoder {
    var o = options;
    o.max_table_capacity = 220;
    var d: Decoder = .init(gpa, o);
    errdefer d.deinit();
    try d.feedEncoderStream(&hex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468"));
    return d;
}

fn expectFailed(d: *Decoder, section: []const u8) !void {
    try testing.expectError(error.DecompressionFailed, d.decodeSection(1, section));
}

test "section prefix: truncation, wrap and base refusals" {
    var d = try filled(.{});
    defer d.deinit();
    try expectFailed(&d, "");
    try expectFailed(&d, &.{0x00}); // no Delta Base
    try expectFailed(&d, &.{ 0xff, 0xff, 0xff }); // integer cut
    try expectFailed(&d, &.{ 0x0d, 0x00 }); // above 2 * MaxEntries = 12
    try expectFailed(&d, &.{ 0x03, 0x82 }); // sign set, delta 2 >= RIC 2
}

test "field references that do not exist are refused" {
    var d = try filled(.{});
    defer d.deinit();
    try expectFailed(&d, &.{ 0x00, 0x00, 0xff, 0x24 }); // static index 99
    try expectFailed(&d, &.{ 0x00, 0x00, 0x80 }); // dynamic with Base 0
    try expectFailed(&d, &.{ 0x00, 0x00, 0x10 }); // post-base with RIC 0
    try expectFailed(&d, &.{ 0x03, 0x00, 0x82 }); // relative 2 with Base 2
    try expectFailed(&d, &.{ 0x02, 0x00, 0x10 }); // RIC 1, post-base index at 1: not below RIC
    try expectFailed(&d, &.{ 0x03, 0x00, 0x00, 0x01, 'a' }); // post-base name past the table
    try expectFailed(&d, &.{ 0x00, 0x00, 0x20 }); // literal name without its value
    try expectFailed(&d, &.{ 0x00, 0x00, 0x51, 0x05, 'a' }); // value shorter than its length
    try expectFailed(&d, &.{ 0x00, 0x00, 0x51, 0x81, 0x00 }); // bad Huffman padding
    try expectFailed(&d, &.{ 0x00, 0x00, 0x2f, 0x01 }); // name cut
}

test "a reference to an evicted entry is refused, both in a section and on the encoder stream" {
    var d = try filled(.{});
    defer d.deinit();
    // Capacity 60 keeps only the newest entry (:path, 49).
    try d.feedEncoderStream(&hex("3f1d"));
    try testing.expectEqual(@as(u64, 1), d.table.dropped);
    try expectFailed(&d, &.{ 0x03, 0x00, 0x81 }); // relative 1 of Base 2: entry 0
    var ok = (try d.decodeSection(3, &.{ 0x03, 0x00, 0x80 })).fields;
    defer ok.deinit(gpa);
    try expectFields(&.{.{ ":path", "/sample/path" }}, ok);
    // Duplicate of relative 1.
    try testing.expectError(error.EncoderStreamError, d.feedEncoderStream(&.{0x01}));
}

test "encoder stream refusals" {
    const bad = [_][]const u8{
        &.{ 0x3f, 0xbe, 0x01 }, // capacity 221 over the advertised 220
        &.{ 0xc0, 0x01, 'a' }, // insert into a table of capacity 0
        &.{ 0xff, 0x24, 0x00 }, // static name 99
        &.{ 0x80, 0x00 }, // dynamic name of an empty table
        &.{0x00}, // duplicate of an empty table
    };
    for (bad) |b| {
        var d: Decoder = .init(gpa, .{ .max_table_capacity = 220 });
        defer d.deinit();
        try testing.expectError(error.EncoderStreamError, d.feedEncoderStream(b));
    }
    // With capacity 64: an entry over it, a string over it and a long integer.
    const bad64 = [_][]const u8{
        &([_]u8{ 0x41, 'a', 0x20 } ++ @as([32]u8, @splat('x'))), // 1 + 32 + 32 > 64
        &.{ 0x41, 'a', 0x7f, 0x00 }, // value length 127 > capacity
        &.{ 0x3f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 },
        &.{ 0x41, 'a', 0x81, 0x00 }, // Huffman padding
    };
    for (bad64) |b| {
        var d: Decoder = .init(gpa, .{ .max_table_capacity = 220 });
        defer d.deinit();
        try d.feedEncoderStream(&.{ 0x3f, 0x21 }); // capacity 64
        try testing.expectError(error.EncoderStreamError, d.feedEncoderStream(b));
    }
}

test "an entry that fills the table exactly is taken" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 64 });
    defer d.deinit();
    try d.feedEncoderStream(&.{ 0x3f, 0x21 });
    try d.feedEncoderStream(&([_]u8{ 0x41, 'a', 0x1f } ++ @as([31]u8, @splat('x'))));
    try testing.expectEqual(@as(usize, 64), d.table.size);
}

test "the encoder stream takes any chunking" {
    const stream = hex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468" ++
        "4a637573746f6d2d6b65790c637573746f6d2d76616c756502810d637573746f6d2d76616c756532");
    for (1..stream.len) |step| {
        var d: Decoder = .init(gpa, .{ .max_table_capacity = 220 });
        defer d.deinit();
        var at: usize = 0;
        while (at < stream.len) : (at += step) try d.feedEncoderStream(stream[at..@min(at + step, stream.len)]);
        try testing.expectEqual(@as(u64, 5), d.insertCount());
        try testing.expectEqual(@as(usize, 215), d.table.size);
        try testing.expectEqualStrings("custom-value2", d.table.get(4).?.value());
    }
    // Every split in two.
    for (1..stream.len) |cut| {
        var d: Decoder = .init(gpa, .{ .max_table_capacity = 220 });
        defer d.deinit();
        try d.feedEncoderStream(stream[0..cut]);
        try d.feedEncoderStream(stream[cut..]);
        try testing.expectEqual(@as(usize, 215), d.table.size);
    }
}

test "Huffman coded strings on the encoder stream" {
    var e: Encoder = .init(gpa, .{});
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 1 }, &ins);
    try testing.expect(try e.insert(.{ .name = "custom-name-here", .value = "custom-value" }, &ins));
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    for (ins.items) |b| try d.feedEncoderStream(&.{b});
    try testing.expectEqualStrings("custom-name-here", d.table.get(0).?.name());
    try testing.expectEqualStrings("custom-value", d.table.get(0).?.value());
}

test "Required Insert Count wraps (RFC 9204 4.5.1.1 example)" {
    // Capacity 100: MaxEntries 3, so encoded values go modulo 6. After 10
    // inserts an encoded 4 means 9.
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 100 });
    defer d.deinit();
    try d.feedEncoderStream(&.{ 0x3f, 0x45 }); // capacity 100
    for (0..10) |_| try d.feedEncoderStream(&.{ 0x41, 'a', 0x01, 'b' });
    try testing.expectEqual(@as(u64, 10), d.insertCount());
    var out = (try d.decodeSection(1, &.{ 0x04, 0x00, 0x80 })).fields;
    defer out.deinit(gpa);
    try expectFields(&.{.{ "a", "b" }}, out);
    try testing.expectEqual(@as(u64, 9), d.known_received);
    // Encoded 1 is 12, two inserts ahead.
    try testing.expectEqual(@as(u64, 12), (try d.decodeSection(2, &.{ 0x01, 0x00 })).blocked);
}

test "Required Insert Count: encoded 0 is 0, wraps to nothing are refused" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 100 });
    defer d.deinit();
    // Nothing inserted: MaxValue 3, so encoded 5 (4) exceeds it and cannot wrap.
    try expectFailed(&d, &.{ 0x05, 0x00 });
    // Encoded 1 means 0 before any insert: refused.
    try expectFailed(&d, &.{ 0x01, 0x00 });
    // Encoded 4 is 3: blocked.
    try testing.expectEqual(@as(u64, 3), (try d.decodeSection(1, &.{ 0x04, 0x00 })).blocked);
    var zero: Decoder = .init(gpa, .{ .max_table_capacity = 0 });
    defer zero.deinit();
    try expectFailed(&zero, &.{ 0x01, 0x00 });
}

test "blocked streams: the limit, a second section, order and bytes" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 220, .max_blocked_streams = 2, .max_blocked_bytes = 3 });
    defer d.deinit();
    // Encoded 3 = Required Insert Count 2, Base 2, relative 0 / 1.
    try testing.expectEqual(@as(u64, 2), (try d.decodeSection(7, &.{ 0x03, 0x00, 0x80 })).blocked);
    try testing.expectError(error.StreamBlocked, d.decodeSection(7, &.{ 0x00, 0x00 }));
    try testing.expectError(error.BlockedBytesExceeded, d.decodeSection(8, &.{ 0x03, 0x00, 0x80, 0x80, 0x80 }));
    try testing.expectEqual(@as(u64, 1), (try d.decodeSection(8, &.{ 0x02, 0x00, 0x80 })).blocked);
    try testing.expectError(error.TooManyBlockedStreams, d.decodeSection(9, &.{ 0x02, 0x00, 0x80 }));
    try testing.expectEqual(@as(usize, 2), d.blockedCount());
    // One insert unblocks only the lower one.
    try d.feedEncoderStream(&.{ 0x3f, 0xbd, 0x01, 0x41, 'a', 0x01, 'b' });
    const u = (try d.nextUnblocked()).?;
    try testing.expectEqual(@as(u62, 8), u.stream_id);
    var l = try u.result;
    defer l.deinit(gpa);
    try expectFields(&.{.{ "a", "b" }}, l);
    try testing.expectEqual(@as(?Decoder.Unblocked, null), try d.nextUnblocked());
    try d.feedEncoderStream(&.{ 0x41, 'c', 0x01, 'd' });
    const v = (try d.nextUnblocked()).?;
    try testing.expectEqual(@as(u62, 7), v.stream_id);
    var m = try v.result;
    defer m.deinit(gpa);
    try expectFields(&.{.{ "c", "d" }}, m);
    try testing.expectEqual(@as(usize, 0), d.blocked_bytes);
}

test "max_blocked_streams 0 refuses any blocking" {
    var d: Decoder = .init(gpa, .{ .max_blocked_streams = 0 });
    defer d.deinit();
    try testing.expectError(error.TooManyBlockedStreams, d.decodeSection(1, &.{ 0x02, 0x00 }));
}

test "field section size is name + value + 32 per field, and a bomb stops early" {
    var d = try filled(.{ .max_field_section_size = 100 });
    defer d.deinit();
    // :authority www.example.com = 10 + 15 + 32 = 57; twice is over 100.
    var one = (try d.decodeSection(1, &.{ 0x03, 0x00, 0x81 })).fields;
    defer one.deinit(gpa);
    try testing.expectError(error.FieldSectionTooLarge, d.decodeSection(2, &.{ 0x03, 0x00, 0x81, 0x81 }));
    var bomb: [4096]u8 = @splat(0x81);
    bomb[0] = 0x03;
    bomb[1] = 0x00;
    try testing.expectError(error.FieldSectionTooLarge, d.decodeSection(3, &bomb));
    // The decoder stays usable; a refused section was not acknowledged.
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
    try testing.expectEqualSlices(u8, &.{0x81}, out.items[0..1]);
    try testing.expectEqual(@as(usize, 1), out.items.len);
}

test "field section limit: exact fit and one over, literals too" {
    const section = [_]u8{ 0x00, 0x00, 0x23, 'a', 'b', 'c', 0x03, 'd', 'e', 'f' }; // 38
    for ([_]usize{ 0, 31, 34, 37 }) |limit| {
        var d: Decoder = .init(gpa, .{ .max_field_section_size = limit });
        defer d.deinit();
        try testing.expectError(error.FieldSectionTooLarge, d.decodeSection(1, &section));
    }
    var d: Decoder = .init(gpa, .{ .max_field_section_size = 38 });
    defer d.deinit();
    var l = (try d.decodeSection(1, &section)).fields;
    defer l.deinit(gpa);
    try expectFields(&.{.{ "abc", "def" }}, l);
    // The same field Huffman coded name "www.example.com" over the limit.
    var h: Decoder = .init(gpa, .{ .max_field_section_size = 40 });
    defer h.deinit();
    try testing.expectError(error.FieldSectionTooLarge, h.decodeSection(1, &([_]u8{ 0x00, 0x00, 0x2f, 0x05 } ++ hex("f1e3c2e5f23a6ba0ab90f4ff") ++ [_]u8{0x00})));
}

test "decoder stream backlog is bounded" {
    var d = try filled(.{ .max_decoder_stream_bytes = 10 });
    defer d.deinit();
    var a = (try d.decodeSection(1, &.{ 0x03, 0x00, 0x80 })).fields;
    defer a.deinit(gpa);
    try testing.expectError(error.DecoderStreamBacklog, d.decodeSection(2, &.{ 0x03, 0x00, 0x80 }));
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
    var b = (try d.decodeSection(2, &.{ 0x03, 0x00, 0x80 })).fields;
    defer b.deinit(gpa);
}

test "a zero-capacity decoder sends no Stream Cancellation" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 0 });
    defer d.deinit();
    try d.cancelStream(5);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
    try testing.expectEqual(@as(usize, 0), out.items.len);
}

test "decoder settings are clamped" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 1 << 30, .max_blocked_streams = 100_000 });
    defer d.deinit();
    try testing.expectEqual(@as(usize, 1 << 20), d.options.max_table_capacity);
    try testing.expectEqual(@as(u32, 4096), d.options.max_blocked_streams);
}

const Pair = struct {
    e: Encoder,
    section: std.ArrayList(u8) = .empty,
    ins: std.ArrayList(u8) = .empty,

    fn init(options: Encoder.Options, settings: Encoder.PeerSettings) !Pair {
        var p: Pair = .{ .e = .init(gpa, options) };
        errdefer p.deinit();
        try p.e.setPeerSettings(settings, &p.ins);
        p.ins.clearRetainingCapacity();
        return p;
    }

    fn deinit(p: *Pair) void {
        p.e.deinit();
        p.section.deinit(gpa);
        p.ins.deinit(gpa);
    }

    fn send(p: *Pair, stream: u62, name: []const u8, value: []const u8) !void {
        p.section.clearRetainingCapacity();
        p.ins.clearRetainingCapacity();
        try p.e.encodeSection(stream, &.{.{ .name = name, .value = value }}, &p.section, &p.ins);
    }

    fn feed(p: *Pair, bytes: []const u8) !void {
        try p.e.feedDecoderStream(bytes);
    }

    /// Whether the section references the dynamic table.
    fn dynamic(p: *const Pair) bool {
        return p.section.items[0] != 0;
    }
};

test "static_only never touches the dynamic table" {
    var p = try Pair.init(.{ .policy = .static_only }, .{ .max_table_capacity = 4096, .max_blocked_streams = 10 });
    defer p.deinit();
    try p.send(0, "x-a", "1");
    try testing.expectEqual(@as(usize, 0), p.ins.items.len);
    try testing.expect(!p.dynamic());
    try testing.expectError(error.NotEnabled, p.e.insert(.{ .name = "a", .value = "b" }, &p.ins));
    try testing.expectError(error.NotEnabled, p.e.duplicate(0, &p.ins));
    try testing.expectError(error.NotEnabled, p.e.setTableCapacity(10, &p.ins));
}

test "no blocking policy inserts but refers only after the acknowledgment" {
    var p = try Pair.init(.{ .policy = .dynamic_no_blocking }, .{ .max_table_capacity = 4096, .max_blocked_streams = 10 });
    defer p.deinit();
    try p.send(0, "x-a", "1");
    try testing.expect(p.ins.items.len != 0);
    try testing.expect(!p.dynamic());
    try p.send(4, "x-a", "1");
    try testing.expectEqual(@as(usize, 0), p.ins.items.len); // already in the table
    try testing.expect(!p.dynamic());
    try p.feed(&.{0x01}); // Insert Count Increment 1
    try p.send(8, "x-a", "1");
    try testing.expect(p.dynamic());
}

test "blocking is limited to the peer's number of streams" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 4096, .max_blocked_streams = 1 });
    defer p.deinit();
    try p.send(0, "x-a", "1");
    try testing.expect(p.dynamic());
    try p.send(4, "x-b", "2"); // a second stream may not be at risk
    try testing.expect(!p.dynamic());
    try p.send(0, "x-c", "3"); // the stream already at risk may
    try testing.expect(p.dynamic());
    try p.feed(&.{ 0x80, 0x80 }); // acknowledge both sections of stream 0
    try p.send(4, "x-b", "2");
    try testing.expect(p.dynamic());
    var zero = try Pair.init(.{}, .{ .max_table_capacity = 4096 });
    defer zero.deinit();
    try zero.send(0, "x-a", "1");
    try testing.expect(!zero.dynamic());
}

test "a referenced or unacknowledged entry is not evicted" {
    // Room for one entry of 36 + 2.
    var p = try Pair.init(.{}, .{ .max_table_capacity = 64, .max_blocked_streams = 100 });
    defer p.deinit();
    try p.send(0, "a", "1");
    try testing.expectEqual(@as(u64, 1), p.e.table.insertCount());
    try p.send(4, "b", "2"); // first sighting while the table is full
    try p.send(4, "b", "2"); // would evict the unacknowledged entry
    try testing.expectEqual(@as(u64, 1), p.e.table.insertCount());
    try p.feed(&.{0x01}); // acknowledged, still referenced by stream 0
    try p.send(8, "b", "2");
    try testing.expectEqual(@as(u64, 1), p.e.table.insertCount());
    try testing.expectError(error.CapacityBlocked, p.e.setTableCapacity(0, &p.ins));
    try p.feed(&.{0x80});
    try p.send(12, "b", "2");
    try testing.expectEqual(@as(u64, 2), p.e.table.insertCount());
    try testing.expectEqual(@as(u64, 1), p.e.table.dropped);
}

test "stream cancellation releases every section of the stream only" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 4096, .max_blocked_streams = 100 });
    defer p.deinit();
    try p.send(0, "a", "1");
    try p.send(4, "b", "2");
    try p.send(0, "c", "3");
    try testing.expectEqual(@as(usize, 3), p.e.sections.items.len);
    try p.feed(&.{0x40}); // cancel stream 0
    try testing.expectEqual(@as(usize, 1), p.e.sections.items.len);
    try testing.expectEqual(@as(u62, 4), p.e.sections.items[0].stream_id);
    try p.feed(&.{0x40}); // again: nothing to do
    try testing.expectEqual(@as(usize, 1), p.e.sections.items.len);
    try p.feed(&.{0x84});
    try testing.expectEqual(@as(usize, 0), p.e.streams.count());
    // Nothing of stream 4 is left to acknowledge. The last use of this encoder.
    try testing.expectError(error.DecoderStreamError, p.feed(&.{0x84}));
}

test "an acknowledgment takes the oldest section of its stream and the counts add up" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 4096, .max_blocked_streams = 100 });
    defer p.deinit();
    try p.send(0, "a", "1");
    try p.send(0, "b", "2");
    try testing.expectEqual(@as(u64, 0), p.e.known_received);
    try p.feed(&.{0x80});
    try testing.expectEqual(@as(u64, 1), p.e.known_received);
    try testing.expectEqual(@as(u64, 2), p.e.sections.items[0].required);
    try p.feed(&.{0x80});
    try testing.expectEqual(@as(u64, 2), p.e.known_received);
}

test "decoder stream refusals and chunking" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 4096, .max_blocked_streams = 100 });
    defer p.deinit();
    try p.send(1000, "a", "1");
    try testing.expectError(error.DecoderStreamError, p.feed(&.{0x00})); // zero increment
    try testing.expectError(error.DecoderStreamError, p.feed(&.{0x02})); // more than inserted
    // Acknowledgment of stream 1000, one octet at a time.
    var ack: [wire.max_int_len]u8 = undefined;
    const n = wire.encodeInt(&ack, 0x80, 7, 1000);
    for (ack[0..n]) |b| try p.feed(&.{b});
    try testing.expectEqual(@as(usize, 0), p.e.sections.items.len);
    try testing.expectError(error.DecoderStreamError, p.feed(&([_]u8{0xff} ++ @as([10]u8, @splat(0x80)))));
}

test "settings: once, the capacity is the smaller one, and the RIC wraps by the peer's maximum" {
    var e: Encoder = .init(gpa, .{ .max_table_capacity = 100 });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 1 }, &ins);
    try testing.expectEqualSlices(u8, &.{ 0x3f, 0x45 }, ins.items);
    try testing.expectEqual(@as(u64, 128), e.max_entries);
    try testing.expectError(error.DecoderStreamError, e.setPeerSettings(.{}, &ins));
    try testing.expectError(error.CapacityTooLarge, e.setTableCapacity(101, &ins));
}

test "sensitive fields are literals with the N bit and stay out of the table" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 4096, .max_blocked_streams = 10 });
    defer p.deinit();
    try p.send(0, "authorization", "secret");
    try testing.expectEqual(@as(usize, 0), p.ins.items.len);
    // 01 1 1 static index 84: 0x7f then 69.
    try testing.expectEqualSlices(u8, &(.{ 0x00, 0x00, 0x7f, 69, 0x06 } ++ "secret".*), p.section.items);
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    var l = (try d.decodeSection(0, p.section.items)).fields;
    defer l.deinit(gpa);
    try testing.expect(l.fields[0].sensitive);
    try testing.expect(!(try p.e.insert(.{ .name = "cookie", .value = "a" }, &p.ins)));
    // Marked by the caller: no insert either.
    p.ins.clearRetainingCapacity();
    p.section.clearRetainingCapacity();
    try p.e.encodeSection(4, &.{.{ .name = "x-token", .value = "v", .sensitive = true }}, &p.section, &p.ins);
    try testing.expectEqual(@as(usize, 0), p.ins.items.len);
}

test "the section limit per encoder stops dynamic references, not encoding" {
    var p = try Pair.init(.{ .max_unacked_sections = 1 }, .{ .max_table_capacity = 4096, .max_blocked_streams = 100 });
    defer p.deinit();
    try p.send(0, "a", "1");
    try testing.expect(p.dynamic());
    try p.send(4, "a", "1");
    try testing.expect(!p.dynamic());
    try testing.expectEqual(@as(usize, 1), p.e.sections.items.len);
}

test "a draining entry is duplicated" {
    // 4 entries of 36 fill 144 of 150; the first is the oldest.
    var p = try Pair.init(.{}, .{ .max_table_capacity = 150, .max_blocked_streams = 100 });
    defer p.deinit();
    for ([_][]const u8{ "a", "b", "c", "d" }) |n| try p.send(0, n, "xx");
    try p.feed(&.{ 0x80, 0x80, 0x80, 0x80 });
    try testing.expectEqual(@as(u64, 4), p.e.table.insertCount());
    try p.send(4, "a", "xx");
    try testing.expectEqualSlices(u8, &.{0x03}, p.ins.items); // Duplicate, relative 3
    try testing.expectEqual(@as(u64, 5), p.e.table.insertCount());
    try testing.expectEqual(@as(u64, 1), p.e.table.dropped);
}

test "the working buffers of a big section are not kept, a small one's are reused" {
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    var e: Encoder = .init(gpa, .{ .policy = .static_only });
    defer e.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    var instructions: std.ArrayList(u8) = .empty;
    defer instructions.deinit(gpa);

    var long: [6000]u8 = @splat('q');
    var many: [200]qpack.Field = undefined;
    for (&many) |*f| f.* = .{ .name = "x-a", .value = "b" };
    const big = [_]qpack.Field{.{ .name = "x-long", .value = &long }};
    const small = [_]qpack.Field{.{ .name = "x-small", .value = "v" }};

    for ([_][]const qpack.Field{ &big, &many, &small, &small }, 0..) |fields, i| {
        section.clearRetainingCapacity();
        try e.encodeSection(1, fields, &section, &instructions);
        var list = (try d.decodeSection(1, section.items)).fields;
        defer list.deinit(gpa);
        try testing.expectEqual(fields.len, list.fields.len);
        for (fields, list.fields) |want, got| {
            try testing.expectEqualStrings(want.name, got.name);
            try testing.expectEqualStrings(want.value, got.value);
        }
        try testing.expect(d.field_storage.capacity <= 4096);
        try testing.expect(d.spans.capacity <= 128);
        try testing.expectEqual(@as(usize, 0), d.field_storage.items.len);
        try testing.expectEqual(@as(usize, 0), d.spans.items.len);
        // What stays is wiped.
        for (d.field_storage.allocatedSlice()) |byte| try testing.expect(byte != 'q' and byte != 'v');
        if (i == 3) try testing.expect(d.field_storage.capacity != 0);
    }
}

fn exchangeUnderAllocationFailure(a: std.mem.Allocator) !void {
    var d: Decoder = .init(a, .{ .max_table_capacity = 220, .max_blocked_streams = 2 });
    defer d.deinit();
    var e: Encoder = .init(a, .{ .max_table_capacity = 220 });
    defer e.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(a);
    var instructions: std.ArrayList(u8) = .empty;
    defer instructions.deinit(a);
    var back: std.ArrayList(u8) = .empty;
    defer back.deinit(a);

    try e.setPeerSettings(.{ .max_table_capacity = 220, .max_blocked_streams = 2 }, &instructions);
    // Two sections that block, then enough further fields to evict and
    // duplicate.
    const first = [_]qpack.Field{ .{ .name = "x-first", .value = "a value that is long enough to matter" }, .{ .name = ":path", .value = "/sample/path" } };
    try e.encodeSection(0, &first, &section, &instructions);
    const cut = instructions.items.len;
    var second: std.ArrayList(u8) = .empty;
    defer second.deinit(a);
    try e.encodeSection(4, &first, &second, &instructions);
    for ([_][]const u8{ section.items, second.items }, [_]u62{ 0, 4 }) |bytes, id| {
        var r = try d.decodeSection(id, bytes);
        if (r == .fields) r.fields.deinit(a);
    }
    // Cut inside an instruction, so that the decoder has to keep a part.
    try d.feedEncoderStream(instructions.items[0 .. cut - 3]);
    try d.feedEncoderStream(instructions.items[cut - 3 ..]);
    while (try d.nextUnblocked()) |u| {
        var list = try u.result;
        list.deinit(a);
    }
    try d.writeDecoderStream(&back);
    try e.feedDecoderStream(back.items);
    try d.cancelStream(12);

    var value: [40]u8 = @splat('z');
    for (0..12) |i| {
        value[0] = 'A' + @as(u8, @intCast(i % 3));
        const more = [_]qpack.Field{ .{ .name = "x-more", .value = &value }, .{ .name = "x-first", .value = "other" } };
        instructions.clearRetainingCapacity();
        section.clearRetainingCapacity();
        try e.encodeSection(8, &more, &section, &instructions);
        _ = try e.insert(.{ .name = "x-inserted", .value = &value }, &instructions);
        _ = try e.duplicate(0, &instructions);
        try d.feedEncoderStream(instructions.items);
        var r = try d.decodeSection(8, section.items);
        if (r == .fields) r.fields.deinit(a);
        back.clearRetainingCapacity();
        try d.writeDecoderStream(&back);
        try e.feedDecoderStream(back.items);
    }
}

test "every allocation failure leaves both ends freeable, without a leak" {
    try testing.checkAllAllocationFailures(gpa, exchangeUnderAllocationFailure, .{});
}

// ── boundaries ──────────────────────────────────────────────────────────────

/// An encoder and a decoder with the same settings and nothing in flight: every
/// instruction and acknowledgment arrives at once.
const Loop = struct {
    p: Pair,
    d: Decoder,
    back: std.ArrayList(u8) = .empty,

    fn init(options: Encoder.Options, capacity: u32, blocked: u32) !Loop {
        var p = try Pair.init(options, .{ .max_table_capacity = capacity, .max_blocked_streams = blocked });
        errdefer p.deinit();
        var d: Decoder = .init(gpa, .{ .max_table_capacity = capacity, .max_blocked_streams = blocked });
        errdefer d.deinit();
        // The Set Dynamic Table Capacity `Pair.init` dropped.
        var set: std.ArrayList(u8) = .empty;
        defer set.deinit(gpa);
        if (capacity != 0) try wire.appendInt(gpa, &set, 0x20, 5, p.e.table.capacity);
        try d.feedEncoderStream(set.items);
        return .{ .p = p, .d = d };
    }

    fn deinit(l: *Loop) void {
        l.p.deinit();
        l.d.deinit();
        l.back.deinit(gpa);
    }

    fn round(l: *Loop, stream: u62, fields: []const qpack.Field) !void {
        l.p.section.clearRetainingCapacity();
        l.p.ins.clearRetainingCapacity();
        try l.p.e.encodeSection(stream, fields, &l.p.section, &l.p.ins);
        try l.d.feedEncoderStream(l.p.ins.items);
        var list = (try l.d.decodeSection(stream, l.p.section.items)).fields;
        defer list.deinit(gpa);
        try testing.expectEqual(fields.len, list.fields.len);
        for (fields, list.fields) |want, got| {
            try testing.expectEqualStrings(want.name, got.name);
            try testing.expectEqualStrings(want.value, got.value);
        }
        l.back.clearRetainingCapacity();
        try l.d.writeDecoderStream(&l.back);
        try l.p.e.feedDecoderStream(l.back.items);
    }
};

test "Required Insert Count wraps many times over a small table" {
    var l = try Loop.init(.{}, 220, 4);
    defer l.deinit();
    var value: [8]u8 = undefined;
    for (0..100) |i| {
        const v = try std.mem.print(&value, "v{d}", .{i});
        // The second sighting inserts once the table is full.
        const f = [_]qpack.Field{.{ .name = "x-a", .value = v }};
        try l.round(0, &f);
        try l.round(4, &f);
    }
    try testing.expect(l.d.insertCount() > 2 * 2 * (220 / 32));
}

test "a section keeps the entries it refers to while it inserts" {
    var l = try Loop.init(.{}, 200, 4);
    defer l.deinit();
    for ([_][]const u8{ "val-0", "val-1", "val-2", "val-3", "val-4" }) |v| {
        l.p.ins.clearRetainingCapacity();
        try testing.expect(try l.p.e.insert(.{ .name = "x-a", .value = v }, &l.p.ins));
        try l.d.feedEncoderStream(l.p.ins.items);
    }
    l.back.clearRetainingCapacity();
    try l.d.writeDecoderStream(&l.back);
    try l.p.e.feedDecoderStream(l.back.items);
    // 80 octets as an entry: seen once, so that the next sighting would insert.
    const big: qpack.Field = .{ .name = "x-b", .value = "0123456789012345678901234567890123456789012" };
    try l.round(0, &.{big});
    try testing.expectEqual(@as(u64, 5), l.d.insertCount());
    try l.round(4, &.{ .{ .name = "x-a", .value = "val-1" }, big });
    try testing.expectEqual(@as(u64, 0), l.p.e.table.dropped);
}

test "a duplicate the decoder has not acknowledged is not referred to without blocking" {
    var p = try Pair.init(.{ .policy = .dynamic_no_blocking }, .{ .max_table_capacity = 70 });
    defer p.deinit();
    try testing.expect(try p.e.insert(.{ .name = "a", .value = "1" }, &p.ins));
    try testing.expect(try p.e.insert(.{ .name = "b", .value = "2" }, &p.ins));
    try p.feed(&.{0x02});
    // "a" is at the old end of a nearly full table (68 of 70): it is
    // duplicated, and the section still refers to nothing unacknowledged.
    try p.send(0, "b", "2");
    try p.send(4, "a", "1");
    try testing.expectEqual(@as(u64, 3), p.e.table.insertCount());
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    try d.feedEncoderStream(&.{ 0x3f, 0x27, 0x41, 'a', 0x01, '1', 0x41, 'b', 0x01, '2' });
    var r = try d.decodeSection(4, p.section.items);
    try testing.expect(r == .fields);
    r.fields.deinit(gpa);
}

test "which fields are inserted: size, room and second sighting" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 128, .max_blocked_streams = 100 });
    defer p.deinit();
    // Above three quarters of the capacity: a literal.
    const long: [70]u8 = @splat('l');
    try p.send(0, "x", &long);
    try testing.expectEqual(@as(u64, 0), p.e.table.insertCount());
    // While there is room, on first sight.
    try p.send(0, "a", "1");
    try p.send(0, "b", "2");
    try p.send(0, "c", "3");
    try testing.expectEqual(@as(u64, 3), p.e.table.insertCount());
    try p.feed(&.{ 0x80, 0x80, 0x80 });
    // Full: not on first sight, on the second.
    try p.send(4, "d", "4444444444");
    try testing.expectEqual(@as(u64, 3), p.e.table.insertCount());
    try p.send(4, "d", "4444444444");
    try testing.expectEqual(@as(u64, 4), p.e.table.insertCount());
}

test "an entry that fits by evicting exactly what may go is inserted" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 68, .max_blocked_streams = 100 });
    defer p.deinit();
    try testing.expect(try p.e.insert(.{ .name = "a", .value = "1" }, &p.ins));
    try testing.expect(try p.e.insert(.{ .name = "b", .value = "2" }, &p.ins));
    // Unacknowledged entries do not go.
    try testing.expect(!(try p.e.insert(.{ .name = "c", .value = "3" }, &p.ins)));
    try p.feed(&.{0x01});
    try testing.expect(try p.e.insert(.{ .name = "c", .value = "3" }, &p.ins));
    try testing.expectEqual(@as(u64, 1), p.e.table.dropped);
}

test "the encoder's index keeps the newest entry of a name and forgets evicted ones" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 100, .max_blocked_streams = 100 });
    defer p.deinit();
    var value: [8]u8 = undefined;
    for (0..50) |i| {
        var name: [8]u8 = undefined;
        const n = try std.mem.print(&name, "n{d}", .{i / 2});
        const v = try std.mem.print(&value, "v{d}", .{i});
        try testing.expect(try p.e.insert(.{ .name = n, .value = v }, &p.ins));
        try p.feed(&.{0x01});
        // Two entries of this size stay; the older of one name goes first.
        // The maps hold exactly the names and pairs that are in the table.
        const same_name = i % 2 == 1;
        try testing.expectEqual(@as(usize, if (i == 0 or same_name) 1 else 2), p.e.name_index.count());
        try testing.expectEqual(@as(u32, @intCast(p.e.table.entries.len)), p.e.pair_index.count());
    }
}

test "insert and duplicate refuse what is not there" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 100, .max_blocked_streams = 100 });
    defer p.deinit();
    try testing.expect(!(try p.e.insert(.{ .name = "x", .value = "y", .sensitive = true }, &p.ins)));
    try testing.expect(!(try p.e.duplicate(0, &p.ins)));
    try testing.expect(try p.e.insert(.{ .name = "a", .value = "1" }, &p.ins));
    try testing.expect(!(try p.e.duplicate(1, &p.ins)));
    try testing.expectEqual(@as(u64, 1), p.e.table.insertCount());
    try testing.expectError(error.CapacityBlocked, p.e.setTableCapacity(0, &p.ins));
    try p.feed(&.{0x01});
    try p.e.setTableCapacity(0, &p.ins);
    try testing.expectError(error.NotEnabled, p.e.insert(.{ .name = "a", .value = "1" }, &p.ins));
}

test "an Insert Count Increment past what was sent is refused after an acknowledgment too" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 4096, .max_blocked_streams = 100 });
    defer p.deinit();
    try p.send(0, "a", "1");
    try p.send(4, "b", "2");
    try p.feed(&.{0x80});
    try testing.expectError(error.DecoderStreamError, p.feed(&.{0x02}));
}

test "a stream stops counting against the blocking limit once its entries are acknowledged" {
    var p = try Pair.init(.{}, .{ .max_table_capacity = 4096, .max_blocked_streams = 1 });
    defer p.deinit();
    try p.send(0, "a", "1");
    try p.send(4, "b", "2");
    try testing.expect(!p.dynamic());
    // Stream 0's section stays unacknowledged, but nothing of it is unseen.
    try p.feed(&.{0x02});
    try p.send(8, "c", "3");
    try testing.expect(p.dynamic());
}

test "a sensitive value under a name inserted by the same section" {
    var l = try Loop.init(.{}, 4096, 4);
    defer l.deinit();
    const fields = [_]qpack.Field{
        .{ .name = "x-k", .value = "public" },
        .{ .name = "x-k", .value = "secret", .sensitive = true },
    };
    try l.round(0, &fields);
    // Post-base name reference, N set: 0000 1 000, then the plain value.
    try testing.expect(std.mem.endsWith(u8, l.p.section.items, &(.{ 0x08, 0x06 } ++ "secret".*)));
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    try d.feedEncoderStream(&.{ 0x3f, 0xe1, 0x1f });
    try d.feedEncoderStream(l.p.ins.items);
    var list = (try d.decodeSection(0, l.p.section.items)).fields;
    defer list.deinit(gpa);
    try testing.expect(!list.fields[0].sensitive);
    try testing.expect(list.fields[1].sensitive);
}

test "encoder options and settings at their edges" {
    var e: Encoder = .init(gpa, .{ .max_table_capacity = 1 << 30, .max_unacked_sections = 1 << 30 });
    defer e.deinit();
    try testing.expectEqual(qpack.max_table_capacity_limit, e.options.max_table_capacity);
    try testing.expectEqual(qpack.max_unacked_sections_limit, e.options.max_unacked_sections);
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    // A peer without a table is told nothing.
    try e.setPeerSettings(.{}, &ins);
    try testing.expectEqual(@as(usize, 0), ins.items.len);
    var s: Encoder = .init(gpa, .{ .policy = .static_only });
    defer s.deinit();
    try s.setPeerSettings(.{ .max_table_capacity = 4096 }, &ins);
    try testing.expectEqual(@as(usize, 0), ins.items.len);
}

test "decoder limits, exactly at and one past them" {
    // Blocked bytes: a section of exactly the budget is held; cancelling it
    // gives the budget back.
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 220, .max_blocked_streams = 4, .max_blocked_bytes = 1 });
    defer d.deinit();
    const blocked = [_]u8{ 0x02, 0x00, 0x80 };
    try testing.expect((try d.decodeSection(1, &blocked)) == .blocked);
    try testing.expectError(error.BlockedBytesExceeded, d.decodeSection(5, &blocked));
    try d.cancelStream(1);
    try testing.expect((try d.decodeSection(5, &blocked)) == .blocked);

    // Decoder stream backlog.
    var q: Decoder = .init(gpa, .{ .max_decoder_stream_bytes = 1 });
    defer q.deinit();
    try q.cancelStream(1);
    try testing.expectError(error.DecoderStreamBacklog, q.cancelStream(2));

    // A field with nothing in it is 32 octets.
    var f: Decoder = .init(gpa, .{ .max_field_section_size = 32 });
    defer f.deinit();
    var list = (try f.decodeSection(1, &.{ 0x00, 0x00, 0x20, 0x00 })).fields;
    try testing.expectEqual(@as(usize, 1), list.fields.len);
    list.deinit(gpa);

    // The largest encoded Required Insert Count (2 * MaxEntries) is a count.
    var w: Decoder = .init(gpa, .{ .max_table_capacity = 220, .max_blocked_streams = 1 });
    defer w.deinit();
    try w.feedEncoderStream(&.{ 0x3f, 0xbd, 0x01, 0x41, 'a', 0x00 });
    for (0..10) |_| try w.feedEncoderStream(&.{0x00});
    try testing.expectEqual(@as(u64, 11), w.insertCount());
    var last = (try w.decodeSection(1, &.{ 0x0c, 0x00, 0x80 })).fields;
    last.deinit(gpa);
}

test "never-indexed post-base name reference" {
    var d = try filled(.{});
    defer d.deinit();
    // Required Insert Count 2, Base 0, name of entry 0 (:authority), N set.
    var list = (try d.decodeSection(1, &.{ 0x03, 0x81, 0x08, 0x01, 'v' })).fields;
    defer list.deinit(gpa);
    try testing.expectEqualStrings(":authority", list.fields[0].name);
    try testing.expect(list.fields[0].sensitive);
}

test "encoder stream strings up to what an entry can hold, however they are coded" {
    // Capacity 64: a value of 32 line feeds is 120 coded octets (30 bits each)
    // and still a 32-octet value.
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 4096 });
    defer d.deinit();
    const lf: [32]u8 = @splat('\n');
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try wire.appendInt(gpa, &ins, 0x20, 5, 64);
    try wire.appendString(gpa, &ins, 0x40, 5, "", .never);
    try wire.appendInt(gpa, &ins, 0x80, 7, 120);
    try ins.ensureUnusedCapacity(gpa, 120);
    ins.items.len += huffman.encode(ins.unusedCapacitySlice()[0..120], &lf).?;
    try d.feedEncoderStream(ins.items);
    try testing.expectEqual(@as(u64, 1), d.insertCount());

    // The Huffman buffer grows with the capacity.
    ins.clearRetainingCapacity();
    try wire.appendInt(gpa, &ins, 0x20, 5, 4096);
    const long: [200]u8 = @splat('a');
    try wire.appendString(gpa, &ins, 0x40, 5, "n", .never);
    try wire.appendString(gpa, &ins, 0x00, 7, &long, .auto);
    try d.feedEncoderStream(ins.items);
    try testing.expectEqual(@as(u64, 2), d.insertCount());
    try testing.expectEqualStrings(&long, d.table.get(1).?.value());
}

test "a cut instruction leaves nothing behind once it is complete" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 4096 });
    defer d.deinit();
    const ins = [_]u8{ 0x3f, 0x45, 0x41, 'n', 0x08 } ++ "topsecrt".*;
    try d.feedEncoderStream(ins[0..7]);
    try d.feedEncoderStream(ins[7..]);
    for (d.partial.allocatedSlice()) |b| try testing.expect(b != 't' and b != 'o' and b != 'p');
}

test "Huffman is used when it is not longer" {
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try wire.appendString(gpa, &out, 0x00, 7, "www.example.com", .auto);
    try testing.expectEqual(@as(u8, 0x80 | 12), out.items[0]);
    out.clearRetainingCapacity();
    // 8 bits for one octet: as long, so coded.
    try wire.appendString(gpa, &out, 0x00, 7, "X", .auto);
    try testing.expectEqualSlices(u8, &.{ 0x81, 0xfc }, out.items);
    out.clearRetainingCapacity();
    // 13 bits: longer, so plain.
    try wire.appendString(gpa, &out, 0x00, 7, &.{0x00}, .auto);
    try testing.expectEqualSlices(u8, &.{ 0x01, 0x00 }, out.items);
}

test "fields that are sensitive without being told" {
    try testing.expect(qpack.isDefaultSensitive(.{ .name = "authorization", .value = "a" }));
    try testing.expect(qpack.isDefaultSensitive(.{ .name = "proxy-authorization", .value = "a" }));
    try testing.expect(qpack.isDefaultSensitive(.{ .name = "cookie", .value = "0123456789012345678" }));
    try testing.expect(!qpack.isDefaultSensitive(.{ .name = "cookie", .value = "01234567890123456789" }));
    try testing.expect(!qpack.isDefaultSensitive(.{ .name = "set-cookie", .value = "a" }));
}

test "out of memory anywhere leaves no half instruction, and the same pair goes on" {
    var long: [60]u8 = @splat('v');
    var k: usize = 0;
    while (true) : (k += 1) {
        var failing: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = std.math.maxInt(usize) });
        const a = failing.allocator();
        var e: Encoder = .init(a, .{});
        defer e.deinit();
        var d: Decoder = .init(gpa, .{ .max_table_capacity = 300 });
        defer d.deinit();
        var section: std.ArrayList(u8) = .empty;
        defer section.deinit(a);
        var ins: std.ArrayList(u8) = .empty;
        defer ins.deinit(a);
        try e.setPeerSettings(d.settings(), &ins);
        try d.feedEncoderStream(ins.items);
        ins.clearAndFree(a);
        const fields = [_]qpack.Field{
            .{ .name = "x-one", .value = &long },
            .{ .name = "x-two", .value = &long },
            .{ .name = ":path", .value = &long },
            .{ .name = "x-one", .value = "short" },
        };
        failing.fail_index = failing.alloc_index + k;
        failing.resize_fail_index = failing.resize_index;
        var failed = false;
        e.encodeSection(0, &fields, &section, &ins) catch {
            failed = true;
            try testing.expectEqual(@as(usize, 0), section.items.len);
        };
        failing.fail_index = std.math.maxInt(usize);
        failing.resize_fail_index = std.math.maxInt(usize);
        // Whatever was written is whole, and both tables hold the same.
        try d.feedEncoderStream(ins.items);
        try testing.expectEqual(e.table.insertCount(), d.insertCount());
        ins.clearRetainingCapacity();
        section.clearRetainingCapacity();
        const later = [_]qpack.Field{ fields[0], fields[3], .{ .name = "x-three", .value = "3" } };
        try e.encodeSection(4, &later, &section, &ins);
        try d.feedEncoderStream(ins.items);
        var list = (try d.decodeSection(4, section.items)).fields;
        defer list.deinit(gpa);
        for (later, list.fields) |want, got| {
            try testing.expectEqualStrings(want.name, got.name);
            try testing.expectEqualStrings(want.value, got.value);
        }
        if (!failed) break;
    }
    try testing.expect(k > 5);
}

test "a backlog or an allocation failure keeps the unblocked section" {
    var failing: std.testing.FailingAllocator = .init(gpa, .{});
    const a = failing.allocator();
    var d: Decoder = .init(a, .{ .max_table_capacity = 220, .max_blocked_streams = 4, .max_decoder_stream_bytes = 10 });
    defer d.deinit();
    const blocked = [_]u8{ 0x02, 0x00, 0x80 };
    try testing.expect((try d.decodeSection(1, &blocked)) == .blocked);
    try testing.expect((try d.decodeSection(5, &blocked)) == .blocked);
    try d.feedEncoderStream(&.{ 0x3f, 0xbd, 0x01, 0x41, 'a', 0x01, 'b' });
    var first = try (try d.nextUnblocked()).?.result;
    first.deinit(a);
    // No room for the second acknowledgment.
    try testing.expectError(error.DecoderStreamBacklog, d.nextUnblocked());
    try testing.expectEqual(@as(usize, 1), d.blockedCount());
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    try d.writeDecoderStream(&out);
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try testing.expectError(error.OutOfMemory, d.nextUnblocked());
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    var second = try (try d.nextUnblocked()).?.result;
    defer second.deinit(a);
    try testing.expectEqualStrings("b", second.fields[0].value);
    try testing.expectEqual(@as(usize, 0), d.blockedCount());
}

test "settings() is what both ends may rely on" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 1 << 30, .max_blocked_streams = 100_000 });
    defer d.deinit();
    const s = d.settings();
    try testing.expectEqual(@as(u64, 1 << 20), s.max_table_capacity);
    try testing.expectEqual(@as(u64, 4096), s.max_blocked_streams);
}

/// Sums the octets asked for, and looks into what is given back.
const Meter = struct {
    child: std.mem.Allocator,
    total: usize = 0,
    /// Set when a block is freed that still holds these octets.
    secret: []const u8 = "",
    seen: bool = false,

    fn allocator(m: *Meter) std.mem.Allocator {
        return .{ .ptr = m, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const m: *Meter = @ptrCast(@alignCast(ctx));
        m.total += len;
        return m.child.rawAlloc(len, al, ra);
    }
    fn resize(ctx: *anyopaque, buf: []u8, al: std.mem.Alignment, len: usize, ra: usize) bool {
        const m: *Meter = @ptrCast(@alignCast(ctx));
        m.total += len -| buf.len;
        return m.child.rawResize(buf, al, len, ra);
    }
    fn remap(ctx: *anyopaque, buf: []u8, al: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const m: *Meter = @ptrCast(@alignCast(ctx));
        m.total += len -| buf.len;
        return m.child.rawRemap(buf, al, len, ra);
    }
    fn free(ctx: *anyopaque, buf: []u8, al: std.mem.Alignment, ra: usize) void {
        const m: *Meter = @ptrCast(@alignCast(ctx));
        if (m.secret.len != 0 and std.mem.find(u8, buf, m.secret) != null) m.seen = true;
        m.child.rawFree(buf, al, ra);
    }
};

test "an encoder stream octet costs a bounded number of allocated octets, whatever it refers to" {
    var meter: Meter = .{ .child = gpa };
    var d: Decoder = .init(meter.allocator(), .{ .max_table_capacity = 4096 });
    defer d.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    const big: [3000]u8 = @splat('b');
    // A long name with a short value, then a long value: either is what a
    // short instruction refers to.
    for ([_][2][]const u8{ .{ &big, "v" }, .{ "n", &big } }) |entry| {
        ins.clearRetainingCapacity();
        try wire.appendInt(gpa, &ins, 0x20, 5, 4096);
        try wire.appendString(gpa, &ins, 0x40, 5, entry[0], .never);
        try wire.appendString(gpa, &ins, 0x00, 7, entry[1], .never);
        try d.feedEncoderStream(ins.items);

        // 1200 Duplicates of the newest entry.
        const duplicates: [1200]u8 = @splat(0x00);
        var before = meter.total;
        try d.feedEncoderStream(&duplicates);
        try testing.expect(meter.total - before <= duplicates.len);

        // Inserts that take its name, each with a value of one octet: the
        // value and its 16-octet head, not the name, and no buffer again for
        // an instruction cut in two. The first 400 also grow the table's
        // list, which the capacity bounds.
        for (0..400) |_| {
            try d.feedEncoderStream(&.{ 0x80, 0x01 });
            try d.feedEncoderStream("w");
        }
        before = meter.total;
        for (0..400) |_| {
            try d.feedEncoderStream(&.{ 0x80, 0x01 });
            try d.feedEncoderStream("w");
        }
        try testing.expect(meter.total - before <= 400 * 17);
        // An empty value takes no block at all.
        before = meter.total;
        try d.feedEncoderStream(&.{ 0x80, 0x00 });
        try testing.expectEqual(before, meter.total);
    }
    try testing.expectEqualStrings("n", d.table.get(d.insertCount() - 1).?.name());
}

test "a long instruction does not leave its buffers behind" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 1 << 16 });
    defer d.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    const long: [20_000]u8 = @splat('a');
    try wire.appendInt(gpa, &ins, 0x20, 5, 1 << 16);
    try wire.appendString(gpa, &ins, 0x40, 5, "n", .never);
    try wire.appendString(gpa, &ins, 0x00, 7, &long, .auto);
    try d.feedEncoderStream(ins.items[0 .. ins.items.len - 1]);
    try d.feedEncoderStream(ins.items[ins.items.len - 1 ..]);
    try testing.expectEqualStrings(&long, d.table.get(0).?.value());
    try testing.expectEqual(@as(usize, 0), d.partial.capacity);
    try testing.expectEqual(@as(usize, 0), d.scratch.capacity);
}

test "settings remembered for 0-RTT, then the real ones" {
    var e: Encoder = .init(gpa, .{});
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try e.setPeerSettings(.{ .max_blocked_streams = 2 }, &ins);
    try testing.expectEqual(@as(usize, 0), ins.items.len);
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 3 }, &ins);
    try testing.expectEqualSlices(u8, &.{ 0x3f, 0xe1, 0x1f }, ins.items);
    try testing.expectEqual(@as(u64, 128), e.max_entries);
    ins.clearRetainingCapacity();
    try e.setTableCapacity(100, &ins);
    ins.clearRetainingCapacity();
    // The same again: nothing to send, and the lowered capacity stays.
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 3 }, &ins);
    try testing.expectEqual(@as(usize, 0), ins.items.len);
    try testing.expectEqual(@as(usize, 100), e.table.capacity);
    try testing.expectError(error.DecoderStreamError, e.setPeerSettings(.{ .max_table_capacity = 8192, .max_blocked_streams = 3 }, &ins));
    try testing.expectError(error.DecoderStreamError, e.setPeerSettings(.{ .max_blocked_streams = 3 }, &ins));
    try testing.expectError(error.SettingsReduced, e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 2 }, &ins));
    try testing.expectEqual(@as(u64, 3), e.peer.?.max_blocked_streams);
}

test "no instruction at all without a table" {
    var e: Encoder = .init(gpa, .{});
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try testing.expectError(error.NotEnabled, e.setTableCapacity(0, &ins));
    try e.setPeerSettings(.{}, &ins);
    try testing.expectError(error.NotEnabled, e.setTableCapacity(0, &ins));
    try testing.expectEqual(@as(usize, 0), ins.items.len);
}

test "cancellation drops the blocked section even when it cannot be queued" {
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 220, .max_blocked_streams = 4, .max_decoder_stream_bytes = 1 });
    defer d.deinit();
    try testing.expect((try d.decodeSection(1, &.{ 0x02, 0x00, 0x80 })) == .blocked);
    try d.cancelStream(9);
    try testing.expectError(error.DecoderStreamBacklog, d.cancelStream(1));
    try testing.expectEqual(@as(usize, 0), d.blockedCount());
}

test "a short instruction under a big capacity allocates for itself only" {
    var meter: Meter = .{ .child = gpa };
    var d: Decoder = .init(meter.allocator(), .{ .max_table_capacity = 1 << 20 });
    defer d.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try wire.appendInt(gpa, &ins, 0x20, 5, 1 << 20);
    try d.feedEncoderStream(ins.items);
    // Huffman coded, so that the working buffer is used.
    ins.clearRetainingCapacity();
    try wire.appendString(gpa, &ins, 0x40, 5, "aaaaaaaa", .auto);
    try wire.appendString(gpa, &ins, 0x00, 7, "aaaaaaaa", .auto);
    const before = meter.total;
    try d.feedEncoderStream(ins.items);
    try testing.expect(meter.total - before < 1024);
    // Once more: two blocks of 16 + 8 octets, and no working buffer again.
    const again = meter.total;
    try d.feedEncoderStream(ins.items);
    try testing.expectEqual(again + 48, meter.total);
}

test "a name and a value are wiped when the last entry goes" {
    var meter: Meter = .{ .child = gpa, .secret = "secretsecret" };
    {
        var d: Decoder = .init(meter.allocator(), .{ .max_table_capacity = 220 });
        defer d.deinit();
        var ins: std.ArrayList(u8) = .empty;
        defer ins.deinit(gpa);
        try wire.appendInt(gpa, &ins, 0x20, 5, 220);
        try wire.appendString(gpa, &ins, 0x40, 5, "secretsecret-name", .never);
        try wire.appendString(gpa, &ins, 0x00, 7, "secretsecret-value", .never);
        try ins.append(gpa, 0x00);
        try d.feedEncoderStream(ins.items);
    }
    try testing.expect(!meter.seen);
}

test "a duplicate that cannot be written takes no reference" {
    var k: usize = 0;
    while (true) : (k += 1) {
        var failing: std.testing.FailingAllocator = .init(gpa, .{});
        const a = failing.allocator();
        var e: Encoder = .init(a, .{});
        defer e.deinit();
        var ins: std.ArrayList(u8) = .empty;
        defer ins.deinit(a);
        try e.setPeerSettings(.{ .max_table_capacity = 4096 }, &ins);
        try testing.expect(try e.insert(.{ .name = "name", .value = "value" }, &ins));
        ins.clearAndFree(a);
        failing.fail_index = failing.alloc_index + k;
        failing.resize_fail_index = failing.resize_index;
        const done = if (e.duplicate(0, &ins)) |_| true else |_| false;
        if (done) break;
        try testing.expectEqual(@as(usize, 0), ins.items.len);
    }
    try testing.expect(k > 0);
}

test "the index forgets every entry an insert evicts" {
    var e: Encoder = .init(gpa, .{});
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 300 }, &ins);
    var name: [100]u8 = @splat('n');
    for (0..50) |i| {
        name[0] = @intCast('0' + i);
        try testing.expect(try e.insert(.{ .name = &name, .value = "v" }, &ins));
        try e.feedDecoderStream(&.{0x01});
    }
    try testing.expect(e.name_index.count() <= e.table.entries.len);
    try testing.expect(e.pair_index.count() <= e.table.entries.len);
}

test "a peer that acknowledges nothing makes no walk over the tracked sections" {
    var e: Encoder = .init(gpa, .{ .max_unacked_sections = 4096 });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 2 }, &ins);
    for (0..2000) |i| {
        section.clearRetainingCapacity();
        try e.encodeSection(@intCast(i), &.{.{ .name = "x-a", .value = "custom-value" }}, &section, &ins);
    }
    try testing.expectEqual(@as(usize, 0), e.scanned);
    try testing.expectEqual(@as(u32, 2), e.risk_streams);
    try testing.expectEqual(@as(usize, 2), e.sections.items.len);
    // A stream already at risk may take more; the two acknowledgments clear it.
    section.clearRetainingCapacity();
    try e.encodeSection(0, &.{.{ .name = "x-a", .value = "custom-value" }}, &section, &ins);
    try testing.expectEqual(@as(usize, 3), e.sections.items.len);
    try e.feedDecoderStream(&.{0x80});
    try testing.expectEqual(@as(u32, 0), e.risk_streams);
}

test "a field marked no_index is never inserted, referenced only where it already is" {
    var e: Encoder = .init(gpa, .{ .huffman = .auto });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 4 }, &ins);
    const skip: qpack.Field = .{ .name = "x-request-id", .value = "0123456789abcdef" };
    const marked: Encoder.SectionOptions = .{ .no_index = &.{true} };
    // Twice over: it never becomes worth inserting, and `insert` refuses it.
    for (0..3) |i| {
        section.clearRetainingCapacity();
        ins.clearRetainingCapacity();
        try e.encodeSectionWith(@intCast(i), &.{skip}, &section, &ins, marked);
        try testing.expectEqual(@as(usize, 0), ins.items.len);
    }
    try testing.expectEqual(@as(u64, 0), e.table.insertCount());
    try testing.expectEqual(@as(usize, 0), e.history_at); // nor remembered as seen
    // A literal without the N bit: 001 0 for a literal name, value Huffman coded.
    try testing.expectEqual(@as(u8, 0x20), section.items[2] & 0xf0);
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    var got = (try d.decodeSection(0, section.items)).fields;
    defer got.deinit(gpa);
    try testing.expect(!got.fields[0].sensitive);
    // Once the table holds it (put there by an unmarked field), it is referenced.
    section.clearRetainingCapacity();
    ins.clearRetainingCapacity();
    try e.encodeSection(9, &.{skip}, &section, &ins);
    try testing.expectEqual(@as(u64, 1), e.table.insertCount());
    section.clearRetainingCapacity();
    ins.clearRetainingCapacity();
    try e.encodeSectionWith(10, &.{skip}, &section, &ins, marked);
    try testing.expectEqual(@as(usize, 0), ins.items.len);
    try testing.expectEqual(@as(usize, 3), section.items.len);
}

test "encoder stream credit: instructions fit it whole, 0 writes none, the section decodes" {
    const fields = [_]qpack.Field{
        .{ .name = ":authority", .value = "www.example.com" },
        .{ .name = "x-custom", .value = "custom-value-that-is-long-enough" },
        .{ .name = "cache-control", .value = "no-cache" },
    };
    // What one section needs without a limit.
    var full: usize = 0;
    {
        var e: Encoder = .init(gpa, .{});
        defer e.deinit();
        var ins: std.ArrayList(u8) = .empty;
        defer ins.deinit(gpa);
        var section: std.ArrayList(u8) = .empty;
        defer section.deinit(gpa);
        try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 4 }, &ins);
        const head = ins.items.len;
        try e.encodeSection(0, &fields, &section, &ins);
        full = ins.items.len - head;
    }
    for (0..full + 2) |credit| {
        var e: Encoder = .init(gpa, .{});
        defer e.deinit();
        var d: Decoder = .init(gpa, .{});
        defer d.deinit();
        var ins: std.ArrayList(u8) = .empty;
        defer ins.deinit(gpa);
        var section: std.ArrayList(u8) = .empty;
        defer section.deinit(gpa);
        try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 4 }, &ins);
        const head = ins.items.len;
        try e.encodeSectionWith(0, &fields, &section, &ins, .{ .max_instruction_octets = credit });
        try testing.expect(ins.items.len - head <= credit);
        if (credit == 0) try testing.expectEqual(@as(u64, 0), e.table.insertCount());
        if (credit >= full) try testing.expectEqual(full, ins.items.len - head);
        try d.feedEncoderStream(ins.items);
        try testing.expectEqual(e.table.insertCount(), d.insertCount());
        var got = (try d.decodeSection(0, section.items)).fields;
        defer got.deinit(gpa);
        for (fields, got.fields) |w, g| {
            try testing.expectEqualStrings(w.name, g.name);
            try testing.expectEqualStrings(w.value, g.value);
        }
    }
}

test "encoder stream credit: a refresh by Duplicate needs credit too" {
    var e: Encoder = .init(gpa, .{ .huffman = .never });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    // Room for two entries of 49, so the older one is draining at once.
    try e.setPeerSettings(.{ .max_table_capacity = 100, .max_blocked_streams = 4 }, &ins);
    _ = try e.insert(.{ .name = "x-a", .value = "12345678901234" }, &ins);
    _ = try e.insert(.{ .name = "x-b", .value = "12345678901234" }, &ins);
    ins.clearRetainingCapacity();
    try e.feedDecoderStream(&.{0x02}); // both acknowledged, so the older may go
    try e.encodeSectionWith(0, &.{.{ .name = "x-a", .value = "12345678901234" }}, &section, &ins, .{ .max_instruction_octets = 0 });
    try testing.expectEqual(@as(usize, 0), ins.items.len);
    try testing.expectEqual(@as(u64, 2), e.table.insertCount());
    section.clearRetainingCapacity();
    try e.feedDecoderStream(&.{0x80}); // stream 0 no longer holds the entry
    try e.encodeSectionWith(4, &.{.{ .name = "x-a", .value = "12345678901234" }}, &section, &ins, .{ .max_instruction_octets = 1 });
    try testing.expectEqual(@as(usize, 1), ins.items.len);
    try testing.expectEqual(@as(u64, 3), e.table.insertCount());
}

/// Slots a lookup of an absent `key` walks: std's maps probe linearly until a
/// free slot, and a removed entry leaves a slot that is not free.
fn missProbes(comptime K: type, map: anytype, key: K) usize {
    const cap = map.capacity();
    const hash = (std.hash_map.AutoContext(K){}).hash(key);
    var i: usize = @intCast(hash & (cap - 1));
    var n: usize = 0;
    while (n < cap and !map.metadata.?[i].isFree()) : (n += 1) i = (i + 1) & (cap - 1);
    return n;
}

fn maxMissProbes(comptime K: type, map: anytype) usize {
    var most: usize = 0;
    for (0..2000) |i| most = @max(most, missProbes(K, map, @intCast(1_000_000 + i * 7919)));
    return most;
}

test "a long churn leaves the encoder's maps short to probe" {
    var e: Encoder = .init(gpa, .{ .max_table_capacity = 4096 });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 4 }, &ins);
    var value: [16]u8 = undefined;
    for (0..30_000) |i| {
        const v = try std.fmt.bufPrint(&value, "{d}", .{i});
        ins.clearRetainingCapacity();
        try testing.expect(try e.insert(.{ .name = "x-churn", .value = v }, &ins));
        try e.feedDecoderStream(&.{0x01});
        // A stream of its own each time, acknowledged at once.
        section.clearRetainingCapacity();
        const id: u62 = @intCast(i * 4);
        try e.encodeSection(id, &.{.{ .name = "x-churn", .value = v }}, &section, &ins);
        var ack: [wire.max_int_len]u8 = undefined;
        try e.feedDecoderStream(ack[0..wire.encodeInt(&ack, 0x80, 7, id)]);
    }
    // Under 130 entries live; without a rehash the walks near the capacity.
    try testing.expect(maxMissProbes(u64, &e.pair_index) < 64);
    try testing.expect(maxMissProbes(u64, &e.name_index) < 64);
    if (e.streams.capacity() != 0) try testing.expect(maxMissProbes(u62, &e.streams) <= e.streams.capacity() / 2);
}

test "a field that fills the section limit exactly is accepted" {
    const section = [_]u8{ 0x00, 0x00, 0xd1 }; // static ":method: GET", 7 + 3 + 32
    var d: Decoder = .init(gpa, .{ .max_field_section_size = 42 });
    defer d.deinit();
    var l = (try d.decodeSection(1, &section)).fields;
    l.deinit(gpa);
    var less: Decoder = .init(gpa, .{ .max_field_section_size = 41 });
    defer less.deinit();
    try testing.expectError(error.FieldSectionTooLarge, less.decodeSection(1, &section));
}

test "a Huffman value of the longest codes is read to its end" {
    // 100 line feeds are 30 bits each: 375 coded octets, over three times the
    // decoded length.
    var coded: [375]u8 = undefined;
    const value: [100]u8 = @splat('\n');
    try testing.expectEqual(@as(?usize, coded.len), @import("huffman.zig").encode(&coded, &value));
    const section = [_]u8{ 0x00, 0x00, 0x21, 'a', 0xff, 0xf8, 0x01 } ++ coded;
    var d: Decoder = .init(gpa, .{ .max_field_section_size = 1 + 100 + 32 });
    defer d.deinit();
    var l = (try d.decodeSection(1, &section)).fields;
    defer l.deinit(gpa);
    try testing.expectEqualStrings(&value, l.fields[0].value);
}

test "a working buffer of the retained size is kept for the next section" {
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    try d.field_storage.ensureTotalCapacityPrecise(gpa, 4096);
    var l = (try d.decodeSection(1, &.{ 0x00, 0x00, 0xd1 })).fields;
    l.deinit(gpa);
    try testing.expectEqual(@as(usize, 4096), d.field_storage.capacity);
}

test "a field of three quarters of the table is inserted, a larger one is not" {
    const value: [62]u8 = @splat('v');
    for ([_]usize{ 61, 62 }) |len| {
        var e: Encoder = .init(gpa, .{ .max_table_capacity = 128 });
        defer e.deinit();
        var ins: std.ArrayList(u8) = .empty;
        defer ins.deinit(gpa);
        var section: std.ArrayList(u8) = .empty;
        defer section.deinit(gpa);
        try e.setPeerSettings(.{ .max_table_capacity = 128, .max_blocked_streams = 4 }, &ins);
        try e.encodeSection(0, &.{.{ .name = "x-a", .value = value[0..len] }}, &section, &ins);
        // 3 + 61 + 32 = 96 = 3/4 of 128.
        try testing.expectEqual(@as(u64, @intFromBool(len == 61)), e.table.insertCount());
    }
}

test "a section past the 254th insert carries a longer prefix that decodes" {
    var e: Encoder = .init(gpa, .{ .max_table_capacity = 16384 });
    defer e.deinit();
    var d: Decoder = .init(gpa, .{ .max_table_capacity = 16384 });
    defer d.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 16384, .max_blocked_streams = 4 }, &ins);
    var value: [8]u8 = undefined;
    for (0..300) |i| {
        const v = try std.fmt.bufPrint(&value, "{d}", .{i});
        try testing.expect(try e.insert(.{ .name = "x-n", .value = v }, &ins));
    }
    try e.encodeSection(0, &.{.{ .name = "x-n", .value = "299" }}, &section, &ins);
    try d.feedEncoderStream(ins.items);
    var l = (try d.decodeSection(0, section.items)).fields;
    defer l.deinit(gpa);
    try testing.expectEqualStrings("299", l.fields[0].value);
}

test "churn of names and of streams in flight rehashes the encoder's maps" {
    // Streams all acknowledged, then all cancelled: both ends of a stream.
    for ([_]bool{ false, true }) |cancelled| try churnInFlight(cancelled);
}

fn churnInFlight(cancelled: bool) !void {
    var e: Encoder = .init(gpa, .{ .max_table_capacity = 4096 });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = 4096, .max_blocked_streams = 4 }, &ins);
    var name: [16]u8 = undefined;
    const in_flight = 40;
    for (0..20_000) |i| {
        const n = try std.fmt.bufPrint(&name, "x-{d}", .{i});
        ins.clearRetainingCapacity();
        try testing.expect(try e.insert(.{ .name = n, .value = "v" }, &ins));
        try e.feedDecoderStream(&.{0x01});
        section.clearRetainingCapacity();
        try e.encodeSection(@intCast(i * 4), &.{.{ .name = n, .value = "v" }}, &section, &ins);
        if (i >= in_flight) {
            var ack: [wire.max_int_len]u8 = undefined;
            const old: u62 = @intCast((i - in_flight) * 4);
            const n_ack = if (cancelled)
                wire.encodeInt(&ack, 0x40, 6, old)
            else
                wire.encodeInt(&ack, 0x80, 7, old);
            try e.feedDecoderStream(ack[0..n_ack]);
        }
    }
    // What was removed since the last rehash stays within an eighth of a map.
    try testing.expect(e.removed.name <= e.name_index.capacity() / 8);
    try testing.expect(e.removed.pair <= e.pair_index.capacity() / 8);
    try testing.expect(e.removed.streams <= e.streams.capacity() / 8);
    try testing.expect(maxMissProbes(u64, &e.name_index) < e.name_index.capacity() * 3 / 4);
    try testing.expect(maxMissProbes(u62, &e.streams) < e.streams.capacity() * 3 / 4);
}

test "decoder: a new decoder takes its working buffers at once, four allocations for a request" {
    // What an embedder without a dynamic table may do for each HEADERS frame: a decoder for that section alone.
    var e: Encoder = .init(gpa, .{ .policy = .static_only });
    defer e.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    const fields = [_]qpack.Field{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost:18443" },
        .{ .name = ":path", .value = "/small" },
        .{ .name = "accept", .value = "*/*" },
        .{ .name = "accept-encoding", .value = "gzip, compress, deflate, br" },
        .{ .name = "user-agent", .value = "a-client/1.2.3" },
    };
    try e.encodeSection(0, &fields, &section, &ins);

    var counting = testing.FailingAllocator.init(gpa, .{});
    const a = counting.allocator();
    var d: Decoder = .init(a, .{});
    defer d.deinit();
    var first = try d.decodeSection(0, section.items);
    try expectSame(&fields, first.fields);
    first.fields.deinit(a);
    // The strings, the list of fields, and the two blocks of the result: seven before, the first two growing step by step.
    try testing.expectEqual(4, counting.allocations);
    // The next section finds both kept.
    var second = try d.decodeSection(4, section.items);
    second.fields.deinit(a);
    try testing.expectEqual(6, counting.allocations);

    // A section of many fields still grows its list, and one of long strings its storage.
    var many: [200]qpack.Field = @splat(.{ .name = "x-a", .value = "0123456789abcdef0123456789abcdef" });
    many[0] = .{ .name = ":method", .value = "GET" };
    section.clearRetainingCapacity();
    try e.encodeSection(8, &many, &section, &ins);
    var big: Decoder = .init(a, .{});
    defer big.deinit();
    var third = try big.decodeSection(8, section.items);
    defer third.fields.deinit(a);
    try expectSame(&many, third.fields);
}

test "decoder: storage that outgrows its first size ends at a size the decoder keeps" {
    // One long value and 30 references of one octet to the longest entry of the static table: the section
    // decodes to a little more than four times its length, which is what the storage begins with. What it
    // doubles to has to be a size that stays with the decoder (up to 4096), or a decoder that lives on would
    // take, copy and free two blocks for every such section.
    var e: Encoder = .init(gpa, .{ .policy = .static_only });
    defer e.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var fields: [31]qpack.Field = @splat(.{ .name = "strict-transport-security", .value = "max-age=31536000; includesubdomains; preload" });
    const long: [600]u8 = @splat('x');
    fields[0] = .{ .name = "x-a", .value = &long };
    try e.encodeSection(0, &fields, &section, &ins);
    var decoded: usize = 0;
    for (fields) |f| decoded += f.name.len + f.value.len;
    // The case this test is about: more than the first size, which is no step of the doubling that ends at 4096.
    const body = section.items.len - 2;
    try testing.expect(body > 512 and body < 1024);
    try testing.expect(decoded > 4 * body and decoded <= 4096);

    var counting = testing.FailingAllocator.init(gpa, .{});
    const a = counting.allocator();
    var d: Decoder = .init(a, .{});
    defer d.deinit();
    var first = try d.decodeSection(0, section.items);
    try expectSame(&fields, first.fields);
    first.fields.deinit(a);
    try testing.expectEqual(@as(usize, 4096), d.field_storage.capacity);
    const before = counting.allocations;
    // The same again finds storage and list as they were left: only the two blocks of the result are new.
    var second = try d.decodeSection(4, section.items);
    try expectSame(&fields, second.fields);
    second.fields.deinit(a);
    try testing.expectEqual(before + 2, counting.allocations);
}

test "decoder: a new decoder's first blocks are of a size it keeps, however long the section" {
    // One value of 2000 octets: four times the section is more than the storage the decoder keeps, and an eighth
    // of it more than the fields it keeps a list for. Both begin at what is kept, since the content fits there.
    var e: Encoder = .init(gpa, .{ .policy = .static_only });
    defer e.deinit();
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    const long: [2000]u8 = @splat('x');
    const fields = [_]qpack.Field{.{ .name = "x-a", .value = &long }};
    try e.encodeSection(0, &fields, &section, &ins);
    const body = section.items.len - 2;
    try testing.expect(body * 4 > 4096 and body / 8 + 8 > 128);

    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    var got = try d.decodeSection(0, section.items);
    try expectSame(&fields, got.fields);
    got.fields.deinit(gpa);
    try testing.expectEqual(@as(usize, 4096), d.field_storage.capacity);
    try testing.expectEqual(@as(usize, 128), d.spans.capacity);
}

test "decoder: a new decoder's storage begins at 256 octets for the shortest section" {
    // Four times a section of one octet would be a block that the second field of a request outgrows.
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    var l = (try d.decodeSection(1, &.{ 0x00, 0x00, 0xd1 })).fields;
    l.deinit(gpa);
    try testing.expectEqual(@as(usize, 256), d.field_storage.capacity);
}

fn expectSame(want: []const qpack.Field, got: qpack.HeaderList) !void {
    try testing.expectEqual(want.len, got.fields.len);
    for (want, got.fields) |w, g| {
        try testing.expectEqualStrings(w.name, g.name);
        try testing.expectEqualStrings(w.value, g.value);
    }
}
