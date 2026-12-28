// SPDX-License-Identifier: MIT

//! Fuzz harnesses: the encoder stream, field sections, the decoder stream and
//! the model (encoder and decoder joined by three delayed queues).
//!
//! Driver: `QPACK_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_ONLY`,
//! `_MS`, `_SEEDFILE`, `_INPUT` as documented there). Each harness is generic
//! over its source of choices, so `std.testing.fuzz` runs the same body from a
//! script.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const driver = testkit.fuzz.driver;
const ScriptSource = testkit.fuzz.ScriptSource;
const qpack = @import("root.zig");
const Encoder = qpack.Encoder;
const Decoder = qpack.Decoder;
const Field = qpack.Field;
const wire = @import("wire.zig");

const names = [_][]const u8{
    ":authority",    ":path",      ":method", ":status",  "cache-control",
    "content-type",  "user-agent", "cookie",  "x-custom", "x-a",
    "authorization", "set-cookie", "a",       "",         "x-very-long-header-name-that-does-not-fit-a-small-table",
};
const values = [_][]const u8{
    "",              "1",                  "GET",          "200",             "/",
    "text/html",     "no-cache",           "max-age=0",    "www.example.com", "Mon, 21 Oct 2013 20:13:21 GMT",
    "a=b; c=d; e=f", "\x00\xff\x80binary", "custom-value",
};

/// One field from the pools, or with a random value.
fn drawField(comptime S: type, src: *S, random: *[64]u8) Field {
    const name = names[src.index(names.len)];
    var value = values[src.index(values.len)];
    if (src.valueRangeAtMost(u8, 0, 7) == 0) {
        const n = src.valueRangeAtMost(u8, 0, 64);
        src.bytes(random[0..n]);
        value = random[0..n];
    }
    return .{ .name = name, .value = value, .sensitive = src.valueRangeAtMost(u8, 0, 15) == 0 };
}

fn drawPolicy(comptime S: type, src: *S) Encoder.Policy {
    return ([_]Encoder.Policy{ .static_only, .dynamic_no_blocking, .dynamic_blocking, .dynamic_blocking })[src.index(4)];
}

const capacities = [_]u64{ 0, 1, 64, 150, 220, 512, 4096 };

/// Damage `buf` in place: up to 3 octets overwritten, maybe truncated, maybe
/// extended with random octets. Returns the new length.
fn damage(comptime S: type, src: *S, buf: []u8, len: usize) usize {
    var n = len;
    const hits = src.valueRangeAtMost(u8, 0, 3);
    for (0..hits) |_| {
        if (n == 0) break;
        const at = src.index(n);
        switch (src.valueRangeAtMost(u8, 0, 2)) {
            0 => buf[at] = src.value(u8),
            1 => buf[at] ^= @as(u8, 1) << src.value(u3),
            else => buf[at] = 0xff,
        }
    }
    if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
    if (src.valueRangeAtMost(u8, 0, 7) == 0) {
        const extra = @min(buf.len - n, src.valueRangeAtMost(u8, 1, 16));
        src.bytes(buf[n..][0..extra]);
        n += extra;
    }
    return n;
}

/// An encoder's instruction stream and sections over a few streams.
const Recording = struct {
    instructions: std.ArrayList(u8) = .empty,
    sections: [4]std.ArrayList(u8) = @splat(.empty),

    fn make(comptime S: type, src: *S, gpa: std.mem.Allocator, capacity: u64) !Recording {
        var r: Recording = .{};
        errdefer r.deinit(gpa);
        var e: Encoder = .init(gpa, .{ .policy = drawPolicy(S, src), .max_table_capacity = 4096 });
        defer e.deinit();
        try e.setPeerSettings(.{ .max_table_capacity = capacity, .max_blocked_streams = 4 }, &r.instructions);
        for (&r.sections) |*section| {
            var random: [6][64]u8 = undefined;
            var fields: [6]Field = undefined;
            const n = src.valueRangeAtMost(u8, 0, 6);
            for (fields[0..n], 0..) |*f, i| f.* = drawField(S, src, &random[i]);
            try e.encodeSection(src.valueRangeAtMost(u8, 0, 3), fields[0..n], section, &r.instructions);
            if (src.value(bool)) {
                var ack: [1]u8 = .{0x80 | src.valueRangeAtMost(u8, 0, 3)};
                e.feedDecoderStream(&ack) catch {};
            }
        }
        return r;
    }

    fn deinit(r: *Recording, gpa: std.mem.Allocator) void {
        r.instructions.deinit(gpa);
        for (&r.sections) |*s| s.deinit(gpa);
    }
};

// ── encoder stream ──────────────────────────────────────────────────────────

fn feedChunked(comptime S: type, src: *S, d: *Decoder, bytes: []const u8) Decoder.EncoderStreamError!void {
    var at: usize = 0;
    while (at < bytes.len) {
        const n = @min(bytes.len - at, src.valueRangeAtMost(u8, 1, 40));
        try d.feedEncoderStream(bytes[at..][0..n]);
        at += n;
    }
}

/// `section` through a `sectionReader` in random pieces, at once finished.
fn readInPieces(comptime S: type, src: *S, d: *Decoder, stream_id: u62, section: []const u8) Decoder.ReadError!Decoder.Result {
    var r = try d.sectionReader(stream_id, section.len);
    defer r.deinit();
    var at: usize = 0;
    while (at < section.len) {
        const n = @min(section.len - at, src.valueRangeAtMost(u8, 1, 24));
        at += try r.feed(section[at..][0..n]);
    }
    return r.finish();
}

/// Damaged instruction streams: the same verdict and the same table however
/// the octets are cut.
fn encoderStreamHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const capacity = capacities[src.index(capacities.len)];
    var buf: [1024]u8 = undefined;
    var len: usize = 0;
    if (src.value(bool)) {
        var r = try Recording.make(S, src, gpa, capacity);
        defer r.deinit(gpa);
        len = @min(buf.len, r.instructions.items.len);
        @memcpy(buf[0..len], r.instructions.items[0..len]);
        len = damage(S, src, &buf, len);
    } else {
        len = src.slice(buf[0..src.valueRangeAtMost(u16, 0, 200)]);
    }
    const options: Decoder.Options = .{ .max_table_capacity = @intCast(capacity) };
    var whole: Decoder = .init(gpa, options);
    defer whole.deinit();
    var cut: Decoder = .init(gpa, options);
    defer cut.deinit();
    const a = whole.feedEncoderStream(buf[0..len]);
    const b = feedChunked(S, src, &cut, buf[0..len]);
    if (a) |_| {
        try b;
        driver.hit("stream-accepted");
        if (whole.insertCount() != 0) driver.hit("stream-inserted");
    } else |err| {
        try testing.expectError(err, b);
        driver.hit("stream-refused");
    }
    try testing.expectEqual(whole.insertCount(), cut.insertCount());
    try testing.expectEqual(whole.table.size, cut.table.size);
    try testing.expectEqual(whole.table.dropped, cut.table.dropped);
    try testing.expect(whole.table.size <= whole.table.capacity);
    var abs = whole.table.dropped;
    while (abs < whole.insertCount()) : (abs += 1) {
        try testing.expectEqualStrings(whole.table.get(abs).?.name(), cut.table.get(abs).?.name());
        try testing.expectEqualStrings(whole.table.get(abs).?.value(), cut.table.get(abs).?.value());
    }
}

// ── field sections ──────────────────────────────────────────────────────────

fn sectionHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const capacity = capacities[src.index(capacities.len)];
    var r = try Recording.make(S, src, gpa, capacity);
    defer r.deinit(gpa);
    const limit: usize = if (src.value(bool)) 64 * 1024 else src.valueRangeAtMost(u16, 0, 300);
    const options: Decoder.Options = .{
        .max_table_capacity = @intCast(capacity),
        .max_blocked_streams = src.valueRangeAtMost(u8, 0, 3),
        .max_field_section_size = limit,
        .max_blocked_bytes = src.valueRangeAtMost(u16, 0, 200),
        .max_decoder_stream_bytes = src.valueRangeAtMost(u8, 0, 40),
    };
    var d: Decoder = .init(gpa, options);
    defer d.deinit();
    // A twin that reads every section in pieces must say the same.
    var twin: Decoder = .init(gpa, options);
    defer twin.deinit();
    // Some of the instructions, so that sections may block.
    const have = src.index(r.instructions.items.len + 1);
    d.feedEncoderStream(r.instructions.items[0..have]) catch {};
    twin.feedEncoderStream(r.instructions.items[0..have]) catch {};
    var buf: [512]u8 = undefined;
    for (0..6) |stream| {
        var len: usize = 0;
        if (src.value(bool)) {
            const s = r.sections[src.index(r.sections.len)].items;
            len = @min(buf.len, s.len);
            @memcpy(buf[0..len], s[0..len]);
            len = damage(S, src, &buf, len);
        } else len = src.slice(buf[0..src.valueRangeAtMost(u8, 0, 40)]);
        const again = readInPieces(S, src, &twin, @intCast(stream), buf[0..len]);
        const result = d.decodeSection(@intCast(stream), buf[0..len]) catch |err| {
            // A whole decode looks for room in the decoder stream before it
            // reads a line; the reader after it.
            if (err != error.DecoderStreamBacklog) try testing.expectError(err, again) else if (again) |ok| {
                var o = ok;
                if (o == .fields) o.fields.deinit(gpa);
                return error.TestUnexpectedResult;
            } else |_| {}
            switch (err) {
                error.OutOfMemory => return err,
                error.FieldSectionTooLarge => driver.hit("section-too-large"),
                else => driver.hit("section-refused"),
            }
            continue;
        };
        var other = try again;
        defer if (other == .fields) other.fields.deinit(gpa);
        switch (result) {
            .fields => |list| {
                var l = list;
                defer l.deinit(gpa);
                try testing.expectEqual(l.fields.len, other.fields.fields.len);
                for (l.fields, other.fields.fields) |x, y| {
                    try testing.expectEqualStrings(x.name, y.name);
                    try testing.expectEqualStrings(x.value, y.value);
                }
                driver.hit("section-decoded");
                var size: usize = 0;
                for (l.fields) |f| size += f.name.len + f.value.len + 32;
                try testing.expect(size <= limit);
            },
            .blocked => |required| {
                try testing.expectEqual(required, other.blocked);
                driver.hit("section-blocked");
            },
        }
        if (src.valueRangeAtMost(u8, 0, 4) == 0) {
            const id: u62 = @intCast(src.index(8));
            d.cancelStream(id) catch {};
            twin.cancelStream(id) catch {};
        }
        try testing.expectEqual(d.blocked_bytes, twin.blocked_bytes);
        try testing.expectEqual(d.blockedCount(), twin.blockedCount());
    }
    d.feedEncoderStream(r.instructions.items[have..]) catch {};
    // A backlog keeps the section: drain below and leave it there.
    while (d.nextUnblocked() catch null) |u| {
        var l = u.result catch continue;
        l.deinit(gpa);
        driver.hit("section-unblocked");
    }
    try testing.expect(d.blocked_bytes <= d.options.max_blocked_bytes);
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try d.writeDecoderStream(&out);
}

// ── decoder stream ──────────────────────────────────────────────────────────

/// Any decoder stream against an encoder with sections outstanding: every
/// referenced entry stays in the table.
fn decoderStreamHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var e: Encoder = .init(gpa, .{ .max_unacked_sections = src.valueRangeAtMost(u8, 0, 8) });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(gpa);
    try e.setPeerSettings(.{ .max_table_capacity = capacities[src.index(capacities.len)], .max_blocked_streams = src.valueRangeAtMost(u8, 0, 4) }, &ins);
    var random: [64]u8 = undefined;
    for (0..src.valueRangeAtMost(u8, 1, 24)) |_| {
        switch (src.valueRangeAtMost(u8, 0, 3)) {
            0, 1 => {
                const f = drawField(S, src, &random);
                section.clearRetainingCapacity();
                try e.encodeSection(src.valueRangeAtMost(u8, 0, 5), &.{ f, drawField(S, src, &random) }, &section, &ins);
            },
            else => {
                var buf: [12]u8 = undefined;
                var len: usize = 0;
                if (src.value(bool)) {
                    const flags: u8, const prefix: u4 = ([_]struct { u8, u4 }{ .{ 0x80, 7 }, .{ 0x40, 6 }, .{ 0x00, 6 } })[src.index(3)];
                    var tmp: [wire.max_int_len]u8 = undefined;
                    len = wire.encodeInt(&tmp, flags, prefix, src.valueRangeAtMost(u8, 0, 8));
                    @memcpy(buf[0..len], tmp[0..len]);
                    len = damage(S, src, &buf, len);
                } else len = src.slice(&buf);
                e.feedDecoderStream(buf[0..len]) catch {
                    driver.hit("decoder-stream-refused");
                    return;
                };
                driver.hit("decoder-stream-accepted");
            },
        }
        try checkEncoder(&e);
    }
}

fn checkEncoder(e: *const Encoder) !void {
    try testing.expect(e.known_received <= e.table.insertCount());
    try testing.expect(e.table.size <= e.table.capacity);
    for (e.sections.items) |s| {
        driver.hit("section-tracked");
        try testing.expect(s.min_ref >= e.table.dropped);
        try testing.expect(s.required <= e.table.insertCount());
        try testing.expect(s.min_ref < s.required);
    }
    var total: usize = 0;
    var at_risk: u32 = 0;
    var it = e.streams.iterator();
    while (it.next()) |kv| {
        total += kv.value_ptr.sections;
        var max: u64 = 0;
        for (e.sections.items) |s| if (s.stream_id == kv.key_ptr.*) {
            max = @max(max, s.required);
        };
        // The stored maximum may be of an acknowledged section; then no
        // section left is above the Known Received Count either.
        if (kv.value_ptr.max_required > e.known_received) {
            try testing.expectEqual(max, kv.value_ptr.max_required);
            at_risk += 1;
        } else try testing.expect(max <= e.known_received);
    }
    try testing.expectEqual(e.sections.items.len, total);
    try testing.expectEqual(at_risk, e.risk_streams);
    var sum: u32 = 0;
    for (0..e.risk.len) |i| sum += e.risk.at(i);
    try testing.expectEqual(sum, e.risk_streams);
    if (!e.min_ref_stale) {
        var min: u64 = std.math.maxInt(u64);
        for (e.sections.items) |s| min = @min(min, s.min_ref);
        try testing.expectEqual(min, e.min_ref_cache);
    }
    if (e.risk_streams != 0) driver.hit("stream-at-risk");
}

// ── no panic: hostile values, any order, a failing allocator ────────────────

fn drawBound(comptime T: type, comptime S: type, src: *S) T {
    const v = [_]T{ 0, 1, 31, 32, 33, 64, 200, 4096, std.math.maxInt(T) };
    return v[src.index(v.len)];
}

/// Mostly a usable value, so that the calls get somewhere.
fn drawOption(comptime T: type, comptime S: type, src: *S, usual: T) T {
    return if (src.valueRangeAtMost(u8, 0, 3) == 0) drawBound(T, S, src) else usual;
}

/// One `SectionReader` and the octets it is fed, against a claimed length that
/// may be untrue.
const Open = struct {
    reader: qpack.SectionReader,
    buf: [256]u8,
    n: usize,
    at: usize = 0,
};

/// Every `Decoder` and `SectionReader` call with any option, any claimed
/// length and in any order. Errors are answers; a panic is the finding.
fn hostileDecoderHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const capacity = capacities[src.index(capacities.len)];
    var r = try Recording.make(S, src, gpa, capacity);
    defer r.deinit(gpa);
    var failing: std.testing.FailingAllocator = .init(gpa, .{
        .fail_index = if (src.valueRangeAtMost(u8, 0, 3) != 0) std.math.maxInt(usize) else src.valueRangeAtMost(u8, 0, 60),
    });
    const a = failing.allocator();
    var d: Decoder = .init(a, .{
        .max_table_capacity = drawOption(usize, S, src, @intCast(capacity)),
        .max_blocked_streams = drawOption(u32, S, src, 4),
        .max_field_section_size = drawOption(usize, S, src, 64 * 1024),
        .max_blocked_bytes = drawOption(usize, S, src, 64 * 1024),
        .max_decoder_stream_bytes = drawOption(usize, S, src, 16 * 1024),
    });
    defer d.deinit();
    var open: [4]?Open = @splat(null);
    defer for (&open) |*o| if (o.*) |*x| x.reader.deinit();
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(a);
    var fed: usize = 0;
    const ids = [_]u62{ 0, 1, 2, std.math.maxInt(u62) };
    for (0..src.valueRangeAtMost(u8, 1, 48)) |_| {
        const slot = &open[src.index(open.len)];
        const id = ids[src.index(ids.len)];
        var section: [256]u8 = undefined;
        var n: usize = 0;
        if (src.valueRangeAtMost(u8, 0, 4) != 0) {
            const made = r.sections[src.index(r.sections.len)].items;
            n = @min(section.len, made.len);
            @memcpy(section[0..n], made[0..n]);
            if (src.valueRangeAtMost(u8, 0, 3) == 0) n = damage(S, src, &section, n);
        } else n = src.slice(section[0..src.valueRangeAtMost(u8, 0, 40)]);
        switch (src.valueRangeAtMost(u8, 0, 8)) {
            0 => {
                if (slot.*) |*x| x.reader.deinit();
                slot.* = null;
                const len: u64 = switch (src.valueRangeAtMost(u8, 0, 15)) {
                    0 => 0,
                    1 => n + 1,
                    2 => n -| 1,
                    3 => std.math.maxInt(u64),
                    4 => src.value(u64),
                    else => n,
                };
                const reader = d.sectionReader(id, len) catch continue;
                slot.* = .{ .reader = reader, .buf = section, .n = n };
                driver.hit("hostile-reader");
            },
            1, 2 => if (slot.*) |*x| {
                const k = if (src.value(bool)) x.n - x.at else @min(x.n - x.at, src.valueRangeAtMost(u16, 0, 16));
                const took = x.reader.feed(x.buf[x.at..][0..k]) catch continue;
                try testing.expect(took <= k);
                x.at += took;
                _ = x.reader.done();
            },
            3 => if (slot.*) |*x| {
                // Half of the time with everything fed first.
                if (src.value(bool)) x.at += x.reader.feed(x.buf[x.at..x.n]) catch 0;
                var result = x.reader.finish() catch continue;
                driver.hit("hostile-finished");
                if (result == .fields) result.fields.deinit(a);
            },
            4 => {
                var result = d.decodeSection(id, section[0..n]) catch continue;
                if (result == .fields) result.fields.deinit(a);
            },
            5 => d.cancelStream(id) catch {},
            6 => {
                const k = @min(r.instructions.items.len - fed, src.valueRangeAtMost(u16, 0, 200));
                d.feedEncoderStream(r.instructions.items[fed..][0..k]) catch continue;
                fed += k;
            },
            7 => while (d.nextUnblocked() catch null) |u| {
                var list = u.result catch continue;
                list.deinit(a);
                driver.hit("hostile-unblocked");
            },
            else => {
                d.writeDecoderStream(&out) catch {};
                out.clearRetainingCapacity();
            },
        }
        try testing.expect(d.blocked_bytes <= d.options.max_blocked_bytes);
        _ = d.blockedCount();
        _ = d.settings();
    }
}

/// Every `Encoder` call with any option, setting and field, in any order, and
/// on again after a failed allocation.
fn hostileEncoderHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var failing: std.testing.FailingAllocator = .init(gpa, .{
        .fail_index = if (src.value(bool)) std.math.maxInt(usize) else src.valueRangeAtMost(u8, 0, 60),
    });
    const a = failing.allocator();
    var e: Encoder = .init(a, .{
        .policy = drawPolicy(S, src),
        .max_table_capacity = if (src.value(bool)) 4096 else drawBound(usize, S, src),
        .max_unacked_sections = drawBound(u32, S, src),
        .default_sensitive = src.value(bool),
    });
    defer e.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(a);
    var section: std.ArrayList(u8) = .empty;
    defer section.deinit(a);
    const ids = [_]u62{ 0, 1, 2, 3, std.math.maxInt(u62) };
    var big: [600]u8 = @splat('v');
    var random: [6][64]u8 = undefined;
    var fields: [6]Field = undefined;
    var no_index: [8]bool = undefined;
    for (0..src.valueRangeAtMost(u8, 1, 40)) |_| {
        // Memory comes back, and the encoder is used on.
        if (src.valueRangeAtMost(u8, 0, 3) == 0) failing.fail_index = std.math.maxInt(usize);
        const n = src.valueRangeAtMost(u8, 0, fields.len);
        for (fields[0..n], 0..) |*f, i| {
            f.* = drawField(S, src, &random[i]);
            if (src.valueRangeAtMost(u8, 0, 9) == 0) f.value = big[0..src.valueRangeAtMost(u16, 0, big.len)];
        }
        switch (src.valueRangeAtMost(u8, 0, 8)) {
            0 => e.setPeerSettings(.{
                .max_table_capacity = if (src.value(bool)) 4096 else drawBound(u64, S, src),
                .max_blocked_streams = drawBound(u64, S, src),
            }, &ins) catch {},
            1 => e.setTableCapacity(drawBound(usize, S, src), &ins) catch {},
            2 => _ = e.insert(drawField(S, src, &random[0]), &ins) catch {},
            3 => _ = e.duplicate(if (src.value(bool)) src.valueRangeAtMost(u8, 0, 4) else std.math.maxInt(u64), &ins) catch {},
            4, 5 => e.encodeSection(ids[src.index(ids.len)], fields[0..n], &section, &ins) catch {},
            6 => {
                for (&no_index) |*x| x.* = src.value(bool);
                e.encodeSectionWith(ids[src.index(ids.len)], fields[0..n], &section, &ins, .{
                    .max_instruction_octets = drawBound(usize, S, src),
                    .no_index = no_index[0..src.valueRangeAtMost(u8, 0, no_index.len)],
                }) catch {};
                driver.hit("hostile-section-with");
            },
            else => {
                var bytes: [16]u8 = undefined;
                var len: usize = 0;
                if (src.value(bool)) {
                    const flags: u8, const prefix: u4 = ([_]struct { u8, u4 }{ .{ 0x80, 7 }, .{ 0x40, 6 }, .{ 0x00, 6 } })[src.index(3)];
                    var tmp: [wire.max_int_len]u8 = undefined;
                    len = wire.encodeInt(&tmp, flags, prefix, if (src.value(bool)) src.valueRangeAtMost(u8, 0, 4) else wire.max_int);
                    @memcpy(bytes[0..len], tmp[0..len]);
                } else len = src.slice(&bytes);
                // A decoder stream error closes the connection.
                e.feedDecoderStream(bytes[0..len]) catch return;
            },
        }
        section.clearRetainingCapacity();
    }
}

// ── the model ───────────────────────────────────────────────────────────────

const streams = 6;
const max_fields = 4;

/// What one section carried; names come from the pool (or are static text),
/// values are copied.
const Sent = struct {
    names: [max_fields][]const u8,
    values: [max_fields][64]u8,
    lens: [max_fields]usize,
    sensitive: [max_fields]bool,
    no_index: [max_fields]bool,
    n: usize,
};

/// One direction of each of the four flows: sections per stream (in order
/// within a stream, any order between streams), the encoder stream and the
/// decoder stream (octet queues, delivered in random chunks).
const Model = struct {
    gpa: std.mem.Allocator,
    e: Encoder,
    d: Decoder,
    enc_wire: std.ArrayList(u8) = .empty,
    dec_wire: std.ArrayList(u8) = .empty,
    sections: [streams]std.ArrayList(std.ArrayList(u8)) = @splat(.empty),
    expected: [streams]std.ArrayList(Sent) = @splat(.empty),
    ids: [streams]u62 = .{ 0, 4, 8, 12, 16, 20 },
    /// The first section of a stream while it is read in pieces.
    readers: [streams]?qpack.SectionReader = @splat(null),
    offsets: [streams]usize = @splat(0),
    next_id: u62 = 24,

    fn deinit(m: *Model) void {
        for (&m.readers) |*r| if (r.*) |*reader| reader.deinit();
        m.e.deinit();
        m.d.deinit();
        m.enc_wire.deinit(m.gpa);
        m.dec_wire.deinit(m.gpa);
        for (&m.sections) |*list| {
            for (list.items) |*s| s.deinit(m.gpa);
            list.deinit(m.gpa);
        }
        for (&m.expected) |*l| l.deinit(m.gpa);
    }

    fn encode(m: *Model, comptime S: type, src: *S) !void {
        const i = src.index(streams);
        // A stream carries at most a few sections (headers, trailers).
        if (m.sections[i].items.len >= 3) return;
        var sent: Sent = undefined;
        sent.n = src.valueRangeAtMost(u8, 0, max_fields);
        var fields: [max_fields]Field = undefined;
        for (0..sent.n) |k| {
            var random: [64]u8 = undefined;
            const f = drawField(S, src, &random);
            sent.names[k] = f.name;
            sent.lens[k] = f.value.len;
            @memcpy(sent.values[k][0..f.value.len], f.value);
            sent.sensitive[k] = f.sensitive;
            sent.no_index[k] = src.valueRangeAtMost(u8, 0, 7) == 0;
        }
        for (0..sent.n) |k| fields[k] = .{ .name = sent.names[k], .value = sent.values[k][0..sent.lens[k]], .sensitive = sent.sensitive[k] };
        var section: std.ArrayList(u8) = .empty;
        errdefer section.deinit(m.gpa);
        // Often with little credit for the encoder stream.
        const credit: usize = if (src.value(bool)) std.math.maxInt(usize) else src.valueRangeAtMost(u16, 0, 90);
        const before = m.enc_wire.items.len;
        try m.e.encodeSectionWith(m.ids[i], fields[0..sent.n], &section, &m.enc_wire, .{
            .max_instruction_octets = credit,
            .no_index = sent.no_index[0..sent.n],
        });
        try testing.expect(m.enc_wire.items.len - before <= credit);
        if (m.enc_wire.items.len != before and credit != std.math.maxInt(usize)) driver.hit("model-credit-used");
        try m.expected[i].append(m.gpa, sent);
        try m.sections[i].append(m.gpa, section);
    }

    fn check(m: *Model, i: usize, list: qpack.HeaderList) !void {
        var l = list;
        defer l.deinit(m.gpa);
        const sent = m.expected[i].orderedRemove(0);
        try testing.expectEqual(sent.n, l.fields.len);
        for (l.fields, 0..) |f, k| {
            try testing.expectEqualStrings(sent.names[k], f.name);
            try testing.expectEqualSlices(u8, sent.values[k][0..sent.lens[k]], f.value);
            // The N bit is set for sensitive fields, and only for those.
            const want = sent.sensitive[k] or qpack.isDefaultSensitive(f);
            try testing.expectEqual(want, f.sensitive);
        }
        driver.hit("model-section");
    }

    /// The stream's next section goes to the decoder unless it is blocked:
    /// whole, or a piece at a time between the other deliveries.
    fn deliverSection(m: *Model, comptime S: type, src: *S, i: usize) !bool {
        if (m.sections[i].items.len == 0) return false;
        for (m.d.blocked.items) |b| if (b.stream_id == m.ids[i]) return false;
        const section = m.sections[i].items[0].items;
        if (m.readers[i] == null) {
            if (src.value(bool)) {
                const result = try m.d.decodeSection(m.ids[i], section);
                return m.arrived(i, result);
            }
            m.readers[i] = try m.d.sectionReader(m.ids[i], section.len);
            m.offsets[i] = 0;
        }
        const r = &m.readers[i].?;
        const at = m.offsets[i];
        const n = @min(section.len - at, src.valueRangeAtMost(u8, 1, 8));
        m.offsets[i] = at + try r.feed(section[at..][0..n]);
        if (!r.done()) return true;
        const result = try r.finish();
        r.deinit();
        m.readers[i] = null;
        driver.hit("model-incremental");
        return m.arrived(i, result);
    }

    fn arrived(m: *Model, i: usize, result: Decoder.Result) !bool {
        var s = m.sections[i].orderedRemove(0);
        defer s.deinit(m.gpa);
        switch (result) {
            .fields => |l| try m.check(i, l),
            .blocked => driver.hit("model-blocked"),
        }
        return true;
    }

    fn deliverEncoder(m: *Model, comptime S: type, src: *S) !bool {
        if (m.enc_wire.items.len == 0) return false;
        const n = @min(m.enc_wire.items.len, src.valueRangeAtMost(u8, 1, 30));
        try m.d.feedEncoderStream(m.enc_wire.items[0..n]);
        m.enc_wire.replaceRangeAssumeCapacity(0, n, &.{});
        while (try m.d.nextUnblocked()) |u| {
            const i = std.mem.findScalar(u62, &m.ids, u.stream_id).?;
            try m.check(i, try u.result);
            driver.hit("model-unblocked");
        }
        return true;
    }

    fn deliverDecoder(m: *Model, comptime S: type, src: *S) !bool {
        try m.d.writeDecoderStream(&m.dec_wire);
        if (m.dec_wire.items.len == 0) return false;
        const n = @min(m.dec_wire.items.len, src.valueRangeAtMost(u8, 1, 12));
        try m.e.feedDecoderStream(m.dec_wire.items[0..n]);
        m.dec_wire.replaceRangeAssumeCapacity(0, n, &.{});
        return true;
    }

    /// Reset stream `i`: its sections are lost, the decoder says so, and the
    /// stream id is never used again.
    fn cancel(m: *Model, i: usize) !void {
        var open = m.readers[i];
        m.readers[i] = null;
        defer if (open) |*r| r.deinit();
        if (open) |*r| {
            // The stream goes while its reader is open.
            try m.d.cancelStream(m.ids[i]);
            driver.hit("model-cancel-open");
            if (r.done())
                try testing.expectError(error.StreamCancelled, r.finish())
            else
                try testing.expectError(error.StreamCancelled, r.feed("x"));
        }
        for (m.sections[i].items) |*s| s.deinit(m.gpa);
        m.sections[i].clearRetainingCapacity();
        m.expected[i].clearRetainingCapacity();
        if (open == null) try m.d.cancelStream(m.ids[i]);
        m.ids[i] = m.next_id;
        m.next_id += 4;
        driver.hit("model-cancel");
    }
};

fn modelHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const capacity = capacities[src.index(capacities.len)];
    const blocked = src.valueRangeAtMost(u8, 0, 3);
    const own_capacity = src.valueRangeAtMost(u16, 0, 512);
    var m: Model = .{
        .gpa = gpa,
        .e = .init(gpa, .{
            .policy = drawPolicy(S, src),
            .max_table_capacity = own_capacity,
            .max_unacked_sections = src.valueRangeAtMost(u8, 1, 16),
        }),
        .d = .init(gpa, .{ .max_table_capacity = @intCast(capacity), .max_blocked_streams = blocked }),
    };
    defer m.deinit();
    try m.e.setPeerSettings(.{ .max_table_capacity = capacity, .max_blocked_streams = blocked }, &m.enc_wire);
    for (0..src.valueRangeAtMost(u16, 8, 160)) |_| {
        switch (src.valueRangeAtMost(u8, 0, 9)) {
            0, 1, 2 => try m.encode(S, src),
            3, 4 => _ = try m.deliverSection(S, src, src.index(streams)),
            5, 6 => _ = try m.deliverEncoder(S, src),
            7, 8 => _ = try m.deliverDecoder(S, src),
            else => if (src.valueRangeAtMost(u8, 0, 4) == 0) try m.cancel(src.index(streams)),
        }
        try checkEncoder(&m.e);
    }
    // Drain: everything must arrive; nothing may stay blocked or unacked.
    while (true) {
        var moved = false;
        for (0..streams) |i| moved = (try m.deliverSection(S, src, i)) or moved;
        moved = (try m.deliverEncoder(S, src)) or moved;
        moved = (try m.deliverDecoder(S, src)) or moved;
        if (!moved) break;
    }
    for (0..streams) |i| {
        try testing.expectEqual(@as(usize, 0), m.sections[i].items.len);
        try testing.expectEqual(@as(usize, 0), m.expected[i].items.len);
    }
    try testing.expectEqual(@as(usize, 0), m.d.blockedCount());
    try testing.expectEqual(@as(usize, 0), m.d.blocked_bytes);
    try testing.expectEqual(@as(usize, 0), m.d.readers.items.len);
    try testing.expectEqual(@as(usize, 0), m.e.sections.items.len);
    try testing.expectEqual(m.e.table.insertCount(), m.d.insertCount());
    try testing.expectEqual(m.e.table.insertCount(), m.e.known_received);
    try testing.expectEqual(m.e.table.size, m.d.table.size);
    try testing.expectEqual(m.e.table.dropped, m.d.table.dropped);
    var abs = m.d.table.dropped;
    while (abs < m.d.insertCount()) : (abs += 1) {
        try testing.expectEqualStrings(m.e.table.get(abs).?.name(), m.d.table.get(abs).?.name());
        try testing.expectEqualStrings(m.e.table.get(abs).?.value(), m.d.table.get(abs).?.value());
    }
    if (m.e.table.dropped != 0) driver.hit("model-evicted");
}

// ── drivers ─────────────────────────────────────────────────────────────────

fn encoderStreamSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try encoderStreamHarness(ScriptSource, &src, testing.allocator);
}

fn sectionSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try sectionHarness(ScriptSource, &src, testing.allocator);
}

fn decoderStreamSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try decoderStreamHarness(ScriptSource, &src, testing.allocator);
}

fn modelSmith(_: void, smith: *std.testing.Smith) anyerror!void {
    var script: [1024]u8 = undefined;
    const len = smith.slice(&script);
    var src: ScriptSource = .init(script[0..len]);
    try modelHarness(ScriptSource, &src, testing.allocator);
}

fn seeded(comptime harness: anytype, seeds: usize) !void {
    for (0..seeds) |seed| {
        // A panic has to name its seed too.
        errdefer std.debug.print("seed {d}\n", .{seed});
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        harness(driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
}

test "fuzz: encoder stream" {
    try testing.fuzz({}, encoderStreamSmith, .{});
}
test "fuzz: field sections" {
    try testing.fuzz({}, sectionSmith, .{});
}
test "fuzz: decoder stream" {
    try testing.fuzz({}, decoderStreamSmith, .{});
}
test "fuzz: model" {
    try testing.fuzz({}, modelSmith, .{});
}

test "fuzz driver: QPACK_FUZZ" {
    try driver.runAll(.{
        .{ encoderStreamHarness, driver.Options{ .prefix = "QPACK_FUZZ", .name = "encoder-stream" } },
        .{ sectionHarness, driver.Options{ .prefix = "QPACK_FUZZ", .name = "sections" } },
        .{ decoderStreamHarness, driver.Options{ .prefix = "QPACK_FUZZ", .name = "decoder-stream" } },
        .{ modelHarness, driver.Options{ .prefix = "QPACK_FUZZ", .name = "model", .scale = 4 } },
        .{ hostileDecoderHarness, driver.Options{ .prefix = "QPACK_FUZZ", .name = "hostile-decoder" } },
        .{ hostileEncoderHarness, driver.Options{ .prefix = "QPACK_FUZZ", .name = "hostile-encoder" } },
    });
}

test "fuzz harnesses over 300 seeds each" {
    try seeded(encoderStreamHarness, 300);
    try seeded(sectionHarness, 300);
    try seeded(decoderStreamHarness, 300);
    try seeded(modelHarness, 100);
    try seeded(hostileDecoderHarness, 600);
    try seeded(hostileEncoderHarness, 600);
}
