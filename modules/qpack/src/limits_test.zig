// SPDX-License-Identifier: MIT

//! Refusals, limits, chunking, blocking and reference tracking.

const std = @import("std");
const testing = std.testing;
const qpack = @import("root.zig");
const hex = @import("rfc_test.zig").hex;
const expectFields = @import("rfc_test.zig").expectFields;
const wire = @import("wire.zig");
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
    const u = d.nextUnblocked().?;
    try testing.expectEqual(@as(u62, 8), u.stream_id);
    var l = try u.result;
    defer l.deinit(gpa);
    try expectFields(&.{.{ "a", "b" }}, l);
    try testing.expectEqual(@as(?Decoder.Unblocked, null), d.nextUnblocked());
    try d.feedEncoderStream(&.{ 0x41, 'c', 0x01, 'd' });
    const v = d.nextUnblocked().?;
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
    try testing.expectError(error.DecoderStreamError, p.feed(&.{0x80}));
    try p.feed(&.{0x84});
    try testing.expectEqual(@as(usize, 0), p.e.streams.count());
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
    try testing.expectError(error.SettingsAlreadySet, e.setPeerSettings(.{}, &ins));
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
    while (d.nextUnblocked()) |u| {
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
