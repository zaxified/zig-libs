// SPDX-License-Identifier: MIT

//! The header section of a message given in pieces: collected up to the empty line, then cut
//! into fields.

const std = @import("std");
const canon = @import("canon.zig");

pub const Field = struct {
    /// The field as in the message without its final CRLF: `name:value`, folds included.
    raw: []const u8,
    /// The name without white space before the colon (obsolete syntax, RFC 5322 §4.5).
    name: []const u8,
    /// Offset of the colon in `raw`.
    colon: usize,

    pub fn value(f: Field) []const u8 {
        return f.raw[f.colon + 1 ..];
    }

    pub fn is(f: Field, name: []const u8) bool {
        return std.ascii.eqlIgnoreCase(f.name, name);
    }
};

pub const Limits = struct {
    max_bytes: usize,
    max_fields: usize,
};

pub const Error = error{
    HeaderTooLarge,
    TooManyHeaderFields,
    /// A CR or LF that is not part of a CRLF. Messages are read in their network form.
    BareLineBreak,
    /// A line that is neither `name:value` nor a continuation of one.
    MalformedHeader,
};

/// A name a header field may have (RFC 5322 §2.2 ftext).
pub fn isFieldName(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (c < 0x21 or c > 0x7e or c == ':') return false;
    return true;
}

pub const Head = struct {
    buf: std.ArrayList(u8) = .empty,
    fields: std.ArrayList(Field) = .empty,
    done: bool = false,

    pub fn deinit(h: *Head, gpa: std.mem.Allocator) void {
        h.buf.deinit(gpa);
        h.fields.deinit(gpa);
    }

    /// Takes the next piece of the message. Null while the header section goes on; once it
    /// ends, the number of bytes of `bytes` that belonged to it (the empty line included),
    /// with `fields` filled. `limits.max_bytes` counts the fields with their CRLFs, not the
    /// empty line.
    pub fn feed(h: *Head, gpa: std.mem.Allocator, limits: Limits, bytes: []const u8) (Error || std.mem.Allocator.Error)!?usize {
        std.debug.assert(!h.done);
        const before = h.buf.items.len;
        const room = (limits.max_bytes +| 2) -| before;
        const take = bytes[0..@min(bytes.len, room)];
        try h.buf.appendSlice(gpa, take);
        const all = h.buf.items;
        var end_at: ?usize = null; // where the empty line starts
        if (std.mem.startsWith(u8, all, "\r\n")) {
            end_at = 0;
        } else if (std.mem.findPos(u8, all, before -| 3, "\r\n\r\n")) |p| {
            end_at = p + 2;
        }
        if (end_at) |e| {
            const consumed = e + 2 - before;
            h.buf.shrinkRetainingCapacity(e);
            try h.split(gpa, limits);
            return consumed;
        }
        if (take.len < bytes.len or h.buf.items.len >= limits.max_bytes +| 2) return error.HeaderTooLarge;
        return null;
    }

    /// The message ended without an empty line: everything is header, the body is empty.
    pub fn end(h: *Head, gpa: std.mem.Allocator, limits: Limits) (Error || std.mem.Allocator.Error)!void {
        std.debug.assert(!h.done);
        try h.split(gpa, limits);
    }

    fn split(h: *Head, gpa: std.mem.Allocator, limits: Limits) (Error || std.mem.Allocator.Error)!void {
        const all = h.buf.items;
        if (all.len > limits.max_bytes) return error.HeaderTooLarge;
        var i: usize = 0;
        while (i < all.len) {
            const start = i;
            var stop: usize = undefined;
            while (true) {
                const p = std.mem.findAnyPos(u8, all, i, "\r\n") orelse {
                    stop = all.len;
                    i = all.len;
                    break;
                };
                if (all[p] != '\r' or p + 1 >= all.len or all[p + 1] != '\n') return error.BareLineBreak;
                i = p + 2;
                if (i < all.len and (all[i] == ' ' or all[i] == '\t')) continue; // folded
                stop = p;
                break;
            }
            const raw = all[start..stop];
            const colon = std.mem.findScalar(u8, raw, ':') orelse return error.MalformedHeader;
            const name = std.mem.trimEnd(u8, raw[0..colon], " \t");
            if (!isFieldName(name)) return error.MalformedHeader;
            if (h.fields.items.len >= limits.max_fields) return error.TooManyHeaderFields;
            try h.fields.append(gpa, .{ .raw = raw, .name = name, .colon = colon });
        }
        h.done = true;
    }
};

/// Appends the canonical form of the header fields `names` selects, the data `h=` signs
/// (RFC 6376 §3.7, §5.4.2): each name takes the lowest field of that name not yet taken, a
/// name with none left adds nothing. `used` has one entry per field; `skip` is the signature
/// field being verified.
pub fn appendSigned(
    out: *std.ArrayList(u8),
    gpa: std.mem.Allocator,
    how: canon.Canonicalization,
    fields: []const Field,
    names: []const []const u8,
    used: []bool,
    skip: ?usize,
) std.mem.Allocator.Error!void {
    for (names) |name| {
        var i = fields.len;
        while (i > 0) {
            i -= 1;
            if (used[i] or (skip != null and skip.? == i) or !fields[i].is(name)) continue;
            used[i] = true;
            try canon.appendHeader(out, gpa, how, fields[i].raw);
            break;
        }
    }
}

const testing = std.testing;
const roomy: Limits = .{ .max_bytes = 1024, .max_fields = 16 };

test "header section in pieces of every size" {
    const msg = "From : a@b\r\nSubject: x\r\n\ty\r\n\r\nbody\r\n";
    var split: usize = 0;
    while (split <= msg.len) : (split += 1) {
        var h: Head = .{};
        defer h.deinit(testing.allocator);
        var at = split;
        if (try h.feed(testing.allocator, roomy, msg[0..split])) |u| {
            at = u;
        } else {
            at = split + (try h.feed(testing.allocator, roomy, msg[split..])).?;
        }
        try testing.expectEqualStrings("body\r\n", msg[at..]);
        try testing.expectEqual(@as(usize, 2), h.fields.items.len);
        try testing.expectEqualStrings("From", h.fields.items[0].name);
        try testing.expectEqualStrings("Subject: x\r\n\ty", h.fields.items[1].raw);
    }
}

test "header section: ends, refusals and limits" {
    const gpa = testing.allocator;
    {
        var h: Head = .{};
        defer h.deinit(gpa);
        try testing.expectEqual(@as(?usize, 2), try h.feed(gpa, roomy, "\r\nbody"));
        try testing.expectEqual(@as(usize, 0), h.fields.items.len);
    }
    {
        var h: Head = .{};
        defer h.deinit(gpa);
        try testing.expectEqual(@as(?usize, null), try h.feed(gpa, roomy, "A: 1\r\nB: 2"));
        try h.end(gpa, roomy);
        try testing.expectEqualStrings("B: 2", h.fields.items[1].raw);
    }
    const Case = struct { in: []const u8, want: Error };
    for ([_]Case{
        .{ .in = "A: 1\nB: 2\r\n\r\n", .want = error.BareLineBreak },
        .{ .in = "A: 1\rB\r\n\r\n", .want = error.BareLineBreak },
        .{ .in = " A: 1\r\n\r\n", .want = error.MalformedHeader },
        .{ .in = "A 1\r\n\r\n", .want = error.MalformedHeader },
        .{ .in = ": 1\r\n\r\n", .want = error.MalformedHeader },
        .{ .in = "A B: 1\r\n\r\n", .want = error.MalformedHeader },
    }) |c| {
        var h: Head = .{};
        defer h.deinit(gpa);
        try testing.expectError(c.want, h.feed(gpa, roomy, c.in));
    }
    // exactly at the limit passes, one over does not
    const two = "A: 1\r\nB: 2\r\n\r\n";
    for ([_]usize{ 12, 11 }) |max| {
        var h: Head = .{};
        defer h.deinit(gpa);
        const got = h.feed(gpa, .{ .max_bytes = max, .max_fields = 16 }, two);
        if (max == 12) try testing.expectEqual(@as(?usize, 14), try got) else try testing.expectError(error.HeaderTooLarge, got);
    }
    var h: Head = .{};
    defer h.deinit(gpa);
    try testing.expectError(error.TooManyHeaderFields, h.feed(gpa, .{ .max_bytes = 64, .max_fields = 1 }, two));
}
