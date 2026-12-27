// SPDX-License-Identifier: MIT

//! `Decoder.sectionReader` against `Decoder.decodeSection`: at every cut of a
//! section, the same fields or the same error, and the same decoder stream.

const std = @import("std");
const testing = std.testing;
const qpack = @import("root.zig");
const hex = @import("rfc_test.zig").hex;
const Encoder = qpack.Encoder;
const Decoder = qpack.Decoder;
const gpa = testing.allocator;

const vectors = @embedFile("testdata/coder_vectors.txt");

/// The encoder stream of RFC 9204 B.2: two entries, capacity 220.
const b2 = hex("3fbd01c00f7777772e6578616d706c652e636f6dc10c2f73616d706c652f70617468");

/// A result reduced to what both ways of decoding must agree on.
const Outcome = union(enum) {
    fields: qpack.HeaderList,
    blocked: u64,
    failed: anyerror,

    fn of(r: Decoder.ReadError!Decoder.Result) Outcome {
        const result = r catch |e| return .{ .failed = e };
        return switch (result) {
            .fields => |f| .{ .fields = f },
            .blocked => |required| .{ .blocked = required },
        };
    }

    fn deinit(o: *Outcome) void {
        if (o.* == .fields) o.fields.deinit(gpa);
    }

    fn expect(want: Outcome, got: Outcome) !void {
        try testing.expectEqual(std.meta.activeTag(want), std.meta.activeTag(got));
        switch (want) {
            .failed => |e| try testing.expectEqual(e, got.failed),
            .blocked => |r| try testing.expectEqual(r, got.blocked),
            .fields => |f| {
                try testing.expectEqual(f.fields.len, got.fields.fields.len);
                for (f.fields, got.fields.fields) |a, b| {
                    try testing.expectEqualStrings(a.name, b.name);
                    try testing.expectEqualStrings(a.value, b.value);
                    try testing.expectEqual(a.sensitive, b.sensitive);
                }
            },
        }
    }
};

/// Feed `section` in the pieces `cuts` asks for and finish.
fn incremental(d: *Decoder, stream_id: u62, section: []const u8, step: usize, first: usize) Outcome {
    var r = d.sectionReader(stream_id, section.len) catch |e| return .{ .failed = e };
    defer r.deinit();
    var at: usize = 0;
    var n = first;
    while (at < section.len) {
        const piece = section[at..@min(section.len, at + @max(n, 1))];
        const taken = r.feed(piece) catch |e| return .{ .failed = e };
        std.debug.assert(taken == piece.len);
        at += taken;
        n = step;
    }
    return .of(r.finish());
}

fn make(options: Decoder.Options, encoder_stream: []const u8) !Decoder {
    var d: Decoder = .init(gpa, options);
    errdefer d.deinit();
    try d.feedEncoderStream(encoder_stream);
    return d;
}

/// Every cut in two, octet by octet, and pieces of 3 and 7.
fn everyCut(options: Decoder.Options, encoder_stream: []const u8, section: []const u8) !void {
    var whole = try make(options, encoder_stream);
    defer whole.deinit();
    var want: Outcome = .of(whole.decodeSection(1, section));
    defer want.deinit();
    var want_out: std.ArrayList(u8) = .empty;
    defer want_out.deinit(gpa);
    try whole.writeDecoderStream(&want_out);

    var i: usize = 0;
    while (i < section.len + 3) : (i += 1) {
        // i < len: cut after i octets; then steps of 1, 3 and 7.
        const first: usize, const step: usize = if (i < section.len)
            .{ i, section.len }
        else blk: {
            const s: usize = ([_]usize{ 1, 3, 7 })[i - section.len];
            break :blk .{ s, s };
        };
        var d = try make(options, encoder_stream);
        defer d.deinit();
        var got = incremental(&d, 1, section, step, first);
        defer got.deinit();
        Outcome.expect(want, got) catch |err| {
            std.debug.print("section {x}, first {d}, step {d}\n", .{ section, first, step });
            return err;
        };
        try testing.expectEqual(whole.blocked_bytes, d.blocked_bytes);
        try testing.expectEqual(whole.blockedCount(), d.blockedCount());
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(gpa);
        try d.writeDecoderStream(&out);
        try testing.expectEqualSlices(u8, want_out.items, out.items);
    }
}

test "incremental: the sections of RFC 9204 Appendix B and what is wrong with them, at every cut" {
    const sections = [_][]const u8{
        &hex("0000510b2f696e6465782e68746d6c"), // B.1
        &hex("03811011"), // B.2
        &hex("050080c181"), // B.4: blocked here
        "",
        &.{0x00},
        &.{ 0xff, 0xff, 0xff },
        &.{ 0x0d, 0x00 },
        &.{ 0x03, 0x82 },
        &.{ 0x00, 0x00 },
        &.{ 0x00, 0x00, 0xff, 0x24 },
        &.{ 0x00, 0x00, 0x80 },
        &.{ 0x00, 0x00, 0x10 },
        &.{ 0x03, 0x00, 0x82 },
        &.{ 0x02, 0x00, 0x10 },
        &.{ 0x00, 0x00, 0x20 },
        &.{ 0x00, 0x00, 0x51, 0x05, 'a' },
        &.{ 0x00, 0x00, 0x51, 0x81, 0x00 },
        &.{ 0x00, 0x00, 0x2f, 0x01 },
        &.{ 0x03, 0x00, 0x00, 0x01, 'a' },
    };
    for (sections) |s| {
        try everyCut(.{ .max_table_capacity = 220 }, &b2, s);
        try everyCut(.{ .max_table_capacity = 220, .max_field_section_size = 80 }, &b2, s);
    }
}

test "incremental: a field literal of every Huffman vector, at every cut and under tight limits" {
    var lines = std.mem.tokenizeScalar(u8, vectors, '\n');
    var seen: usize = 0;
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    while (lines.next()) |line| {
        var it = std.mem.splitScalar(u8, line, ' ');
        const kind = it.next().?;
        const a = it.next().?;
        const b = it.next();
        const coded_hex = switch (kind[0]) {
            'H' => b.?,
            'D', 'X' => a,
            else => continue,
        };
        var coded: [256]u8 = undefined;
        const raw = try std.fmt.hexToBytes(&coded, coded_hex);
        // Every third vector keeps the run short; all kinds are among them.
        seen += 1;
        if (seen % 3 != 0) continue;
        section.clearRetainingCapacity();
        // Prefix, a literal-name line with the value Huffman coded.
        try section.appendSlice(gpa, &.{ 0x00, 0x00, 0x21, 'a' });
        const wire = @import("wire.zig");
        var head: [wire.max_int_len]u8 = undefined;
        const n = wire.encodeInt(&head, 0x80, 7, raw.len);
        try section.appendSlice(gpa, head[0..n]);
        try section.appendSlice(gpa, raw);
        try everyCut(.{}, "", section.items);
        try everyCut(.{ .max_field_section_size = 33 + raw.len / 2 }, "", section.items);
    }
    try testing.expectEqual(@as(usize, 312 + 136 + 285), seen);
}

test "incremental: blocked sections and their limits, at every cut" {
    const blocked = hex("050080c181");
    try everyCut(.{ .max_table_capacity = 220 }, &b2, &blocked);
    try everyCut(.{ .max_table_capacity = 220, .max_blocked_streams = 0 }, &b2, &blocked);
    try everyCut(.{ .max_table_capacity = 220, .max_blocked_bytes = 2 }, &b2, &blocked);
    try everyCut(.{ .max_table_capacity = 220, .max_blocked_bytes = 3 }, &b2, &blocked);
    // Over both limits: the count of streams comes first, as with a whole one.
    try everyCut(.{ .max_table_capacity = 220, .max_blocked_bytes = 0, .max_blocked_streams = 0 }, &b2, &blocked);
}

test "incremental: a section that unblocks while it is read, and one that stays blocked" {
    const section = hex("050080c181");
    const rest = hex("4a637573746f6d2d6b65790c637573746f6d2d76616c756502");
    var d = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d.deinit();
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(section[0..3]);
    try testing.expectEqual(@as(usize, 1), d.blocked_bytes);
    try d.feedEncoderStream(&rest);
    _ = try r.feed(section[3..]);
    var got = (try r.finish()).fields;
    defer got.deinit(gpa);
    try testing.expectEqual(@as(usize, 3), got.fields.len);
    try testing.expectEqual(@as(usize, 0), d.blocked_bytes);

    var d2 = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d2.deinit();
    var r2 = try d2.sectionReader(4, section.len);
    defer r2.deinit();
    for (section) |b| _ = try r2.feed(&.{b});
    try testing.expectEqual(@as(u64, 4), (try r2.finish()).blocked);
    try testing.expectEqual(@as(usize, 1), d2.blockedCount());
    try testing.expectError(error.StreamBlocked, d2.sectionReader(4, 3));
    try d2.feedEncoderStream(&rest);
    const u = (try d2.nextUnblocked()).?;
    var fields = try u.result;
    defer fields.deinit(gpa);
    try testing.expectEqual(@as(usize, 3), fields.fields.len);
    try testing.expectEqual(@as(usize, 0), d2.blocked_bytes);
}

test "incremental: what a section declares is not reserved, only what arrives" {
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    // A megabyte value in a section of two megabytes, refused at its head.
    var r = try d.sectionReader(1, 2 << 20);
    defer r.deinit();
    try testing.expectError(error.FieldSectionTooLarge, r.feed(&.{ 0x00, 0x00, 0x21, 'a', 0x7f, 0x81, 0xff, 0x3f }));
    try testing.expectError(error.FieldSectionTooLarge, r.finish());
    // Within the limit: buffers follow the octets that came.
    var r2 = try d.sectionReader(2, 2 << 20);
    defer r2.deinit();
    _ = try r2.feed(&.{ 0x00, 0x00, 0x21, 'a', 0x7f, 0x81, 0x7f });
    _ = try r2.feed(&.{ 'x', 'x', 'x' });
    try testing.expect(r2.partial.capacity <= 128);
    try testing.expect(r2.s.storage.capacity <= 128);
    // A section cut short is not all there.
    try testing.expectError(error.DecompressionFailed, r2.finish());
}

test "incremental: octets past the section are left to the caller" {
    var d: Decoder = .init(gpa, .{});
    defer d.deinit();
    const section = hex("0000d1");
    var r = try d.sectionReader(1, section.len);
    defer r.deinit();
    try testing.expectEqual(section.len, try r.feed(&(section ++ [_]u8{ 0xde, 0xad })));
    try testing.expect(r.done());
    var got = (try r.finish()).fields;
    got.deinit(gpa);
}

test "incremental: a full decoder stream keeps the section, and every allocation failure frees" {
    var d = try make(.{ .max_table_capacity = 220, .max_decoder_stream_bytes = 10 }, &b2);
    defer d.deinit();
    const section = hex("03811011");
    var got = (try d.decodeSection(0, &section)).fields; // queues an acknowledgment
    got.deinit(gpa);
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(&section);
    try testing.expectError(error.DecoderStreamBacklog, r.finish());
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
    var again = (try r.finish()).fields;
    again.deinit(gpa);

    const Fail = struct {
        fn run(a: std.mem.Allocator) !void {
            for ([_][]const u8{ &hex("03811011"), &hex("050080c181"), &hex("0000510b2f696e6465782e68746d6c") }) |s| {
                var dd: Decoder = .init(a, .{ .max_table_capacity = 220 });
                defer dd.deinit();
                try dd.feedEncoderStream(&b2);
                var rr = try dd.sectionReader(1, s.len);
                defer rr.deinit();
                for (s) |b| _ = try rr.feed(&.{b});
                switch (try rr.finish()) {
                    .fields => |f| {
                        var l = f;
                        l.deinit(a);
                    },
                    .blocked => {},
                }
            }
        }
    };
    try testing.checkAllAllocationFailures(gpa, Fail.run, .{});
}

test "a no_index field the table holds is not inserted again by Duplicate" {
    var e: Encoder = .init(gpa, .{ .huffman = .never });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    // Room for two entries of 49, so the older one is draining.
    try e.setPeerSettings(.{ .max_table_capacity = 100, .max_blocked_streams = 4 }, &ins);
    _ = try e.insert(.{ .name = "x-a", .value = "12345678901234" }, &ins);
    _ = try e.insert(.{ .name = "x-b", .value = "12345678901234" }, &ins);
    try e.feedDecoderStream(&.{0x02});
    ins.clearRetainingCapacity();
    try e.encodeSectionWith(0, &.{.{ .name = "x-a", .value = "12345678901234" }}, &section, &ins, .{ .no_index = &.{true} });
    try testing.expectEqual(@as(u64, 2), e.table.insertCount());
    try testing.expectEqual(@as(usize, 0), ins.items.len);
}

test "incremental: a reader that started blocked stops counting once its entries are there" {
    const section = hex("050080c181");
    const rest = hex("4a637573746f6d2d6b65790c637573746f6d2d76616c756502");
    var d = try make(.{ .max_table_capacity = 220, .max_blocked_bytes = 2 }, &b2);
    defer d.deinit();
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(section[0..2]); // the prefix: would block here
    try d.feedEncoderStream(&rest); // the entries are all there now
    // decodeSection at the time the last octet is fed gives the fields.
    var whole = try make(.{ .max_table_capacity = 220, .max_blocked_bytes = 2 }, &b2);
    defer whole.deinit();
    try whole.feedEncoderStream(&rest);
    var w = (try whole.decodeSection(4, &section)).fields;
    w.deinit(gpa);
    _ = try r.feed(section[2..]);
    var got = (try r.finish()).fields;
    got.deinit(gpa);
}

test "incremental: streams blocked in open readers count against max_blocked_streams" {
    const section = hex("050080c181");
    var d = try make(.{ .max_table_capacity = 220, .max_blocked_streams = 1 }, &b2);
    defer d.deinit();
    var r1 = try d.sectionReader(4, section.len);
    defer r1.deinit();
    var r2 = try d.sectionReader(8, section.len);
    defer r2.deinit();
    _ = try r1.feed(section[0..4]);
    // whole sections: the second blocked stream is refused.
    try testing.expectError(error.TooManyBlockedStreams, r2.feed(section[0..4]));
}

test "incremental: a cancelled stream is not acknowledged by its reader" {
    var d = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d.deinit();
    const section = hex("03811011");
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(&section);
    try d.cancelStream(4);
    try testing.expectError(error.StreamCancelled, r.finish());
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
    // The cancellation and the Insert Count Increment, no acknowledgment (84).
    try testing.expectEqualSlices(u8, &.{ 0x44, 0x02 }, out.items);
}

test "incremental: every split, the inserts coming between any two pieces" {
    // Three lines of RFC B.4 and a literal with a static name.
    const section = hex("050080c181510361626300");
    const rest = hex("4a637573746f6d2d6b65790c637573746f6d2d76616c756502");
    const lines = section[0 .. section.len - 1];
    for (0..lines.len + 1) |i| for (i..lines.len + 1) |j| for (0..4) |when| {
        const pieces = [_][]const u8{ lines[0..i], lines[i..j], lines[j..] };
        var d = try make(.{ .max_table_capacity = 220 }, &b2);
        defer d.deinit();
        var r = try d.sectionReader(4, lines.len);
        defer r.deinit();
        for (pieces, 0..) |piece, k| {
            if (k == when) try d.feedEncoderStream(&rest);
            _ = try r.feed(piece);
            // Nothing stays counted once the entries are there and read.
            if (when <= k and piece.len != 0) try testing.expectEqual(@as(usize, 0), d.blocked_bytes);
        }
        if (when == 3) try d.feedEncoderStream(&rest);
        var got: Outcome = .of(r.finish());
        defer got.deinit();

        var whole = try make(.{ .max_table_capacity = 220 }, &b2);
        defer whole.deinit();
        try whole.feedEncoderStream(&rest);
        var want: Outcome = .of(whole.decodeSection(4, lines));
        defer want.deinit();
        try testing.expect(want == .fields);
        try Outcome.expect(want, got);
        try testing.expectEqual(@as(usize, 0), d.blocked_bytes);
        try testing.expectEqual(@as(usize, 0), d.blockedCount());
        var a: std.ArrayList(u8) = .empty;
        defer a.deinit(gpa);
        var b: std.ArrayList(u8) = .empty;
        defer b.deinit(gpa);
        try d.writeDecoderStream(&a);
        try whole.writeDecoderStream(&b);
        try testing.expectEqualSlices(u8, b.items, a.items);
    };
}

test "incremental: every end of a reader gives its blocked place back" {
    const section = hex("050080c181");
    var d = try make(.{ .max_table_capacity = 220, .max_blocked_streams = 1 }, &b2);
    defer d.deinit();
    for (0..4) |end| {
        var r = try d.sectionReader(4, section.len);
        _ = try r.feed(section[0..4]);
        try testing.expectEqual(@as(usize, 1), d.blockedCount());
        try testing.expectError(error.TooManyBlockedStreams, d.decodeSection(8, &section));
        try testing.expectError(error.StreamBlocked, d.sectionReader(4, 3));
        switch (end) {
            0 => {}, // freed unfinished
            1 => try testing.expectError(error.DecompressionFailed, r.finish()),
            2 => {
                try d.cancelStream(4);
                try testing.expectError(error.StreamCancelled, r.feed(section[4..]));
            },
            else => {
                _ = try r.feed(section[4..]);
                try testing.expectEqual(@as(u64, 4), (try r.finish()).blocked);
                try testing.expectEqual(@as(usize, 1), d.blockedCount());
                try d.cancelStream(4);
            },
        }
        r.deinit();
        try testing.expectEqual(@as(usize, 0), d.blockedCount());
        try testing.expectEqual(@as(usize, 0), d.blocked_bytes);
    }
}

test "incremental: a reader that failed keeps its error and gives its place back" {
    const bad = hex("0000ff24"); // static index 99
    var d = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d.deinit();
    var r = try d.sectionReader(4, bad.len);
    defer r.deinit();
    try testing.expectError(error.DecompressionFailed, r.feed(&bad));
    try testing.expectError(error.DecompressionFailed, r.feed(&bad));
    var other = try d.sectionReader(4, bad.len);
    other.deinit();
}

test "incremental: a finished reader takes no more octets" {
    var d = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d.deinit();
    const section = hex("03811011");
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(&section);
    var got = (try r.finish()).fields;
    got.deinit(gpa);
    try testing.expectEqual(@as(usize, 0), try r.feed(&section));
}

test "incremental: a cancelled reader does not take the place of a later one on its stream" {
    var d = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d.deinit();
    const section = hex("03811011");
    var old = try d.sectionReader(4, section.len);
    try d.cancelStream(4);
    var new = try d.sectionReader(4, section.len);
    defer new.deinit();
    try testing.expectError(error.StreamCancelled, old.feed(&section));
    old.deinit();
    _ = try new.feed(&section);
    var got = (try new.finish()).fields;
    got.deinit(gpa);
}

test "incremental: what a cut or consumed line left behind is wiped" {
    var d = try make(.{}, "");
    defer d.deinit();
    const section = hex("0000" ++ "23717171" ++ "03646566"); // "qqq": "def"
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    // The name is decoded, the value is not all there: the line is undone.
    _ = try r.feed(section[0 .. section.len - 1]);
    try testing.expectEqual(@as(usize, 0), r.s.storage.items.len);
    for (r.s.storage.allocatedSlice()) |byte| try testing.expect(byte != 'q');
    _ = try r.feed(section[section.len - 1 ..]);
    // The octets held while the line was cut are gone once it is read.
    try testing.expectEqual(@as(usize, 0), r.partial.items.len);
    for (r.partial.allocatedSlice()) |byte| try testing.expect(byte != 'q');
    var got = (try r.finish()).fields;
    got.deinit(gpa);
}

test "incremental: a reader whose stream blocked through decodeSection is refused" {
    var d = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d.deinit();
    const section = hex("03811011");
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(&section);
    _ = (try d.decodeSection(4, &hex("050080c181"))).blocked;
    try testing.expectError(error.StreamBlocked, r.finish());
}

test "incremental: a full decoder stream keeps a section that was held" {
    const rest = hex("4a637573746f6d2d6b65790c637573746f6d2d76616c756502");
    var d = try make(.{ .max_table_capacity = 220, .max_decoder_stream_bytes = 10 }, &b2);
    defer d.deinit();
    var first = (try d.decodeSection(0, &hex("03811011"))).fields; // queues an acknowledgment
    first.deinit(gpa);
    const section = hex("050080c181");
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(&section);
    try d.feedEncoderStream(&rest);
    try testing.expectError(error.DecoderStreamBacklog, r.finish());
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
    var got = (try r.finish()).fields;
    got.deinit(gpa);
}

test "sections waiting for the same count are unblocked in the order they came" {
    const rest = hex("4a637573746f6d2d6b65790c637573746f6d2d76616c756502");
    var d = try make(.{ .max_table_capacity = 220, .max_blocked_streams = 3 }, &b2);
    defer d.deinit();
    const section = hex("050080c181");
    for ([_]u62{ 8, 4, 12 }) |id| _ = (try d.decodeSection(id, &section)).blocked;
    try d.feedEncoderStream(&rest);
    for ([_]u62{ 8, 4, 12 }) |id| {
        const u = (try d.nextUnblocked()).?;
        try testing.expectEqual(id, u.stream_id);
        var list = try u.result;
        list.deinit(gpa);
    }
}

test "incremental: a second finish after a result is StreamCancelled" {
    var d = try make(.{ .max_table_capacity = 220 }, &b2);
    defer d.deinit();
    const section = hex("03811011");
    var r = try d.sectionReader(4, section.len);
    defer r.deinit();
    _ = try r.feed(&section);
    var got = (try r.finish()).fields;
    got.deinit(gpa);
    try testing.expectError(error.StreamCancelled, r.finish());
    try testing.expectEqual(@as(usize, 0), try r.feed(&section));
    try testing.expectError(error.StreamCancelled, r.finish());

    // The same after `blocked`: the decoder holds the section, not the reader.
    var waits: Decoder = .init(gpa, .{ .max_table_capacity = 220 });
    defer waits.deinit();
    var b = try waits.sectionReader(4, section.len);
    defer b.deinit();
    _ = try b.feed(&section);
    try testing.expectEqual(@as(u64, 2), (try b.finish()).blocked);
    try testing.expectError(error.StreamCancelled, b.finish());
    try testing.expectEqual(@as(usize, 0), try b.feed(&section));
    try testing.expectEqual(@as(usize, 1), waits.blockedCount());
    try testing.expectEqual(section.len - 2, waits.blocked_bytes);
}
