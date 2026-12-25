// SPDX-License-Identifier: MIT

//! The `simple` and `relaxed` canonicalizations (RFC 6376 §3.4).

const std = @import("std");

pub const Canonicalization = enum { simple, relaxed };

/// Appends the canonical form of one header field, CRLF included. `field` is the field as it
/// is in the message without its final CRLF: `name:value`, folds included.
pub fn appendHeader(out: *std.ArrayList(u8), gpa: std.mem.Allocator, how: Canonicalization, field: []const u8) std.mem.Allocator.Error!void {
    try out.ensureUnusedCapacity(gpa, field.len + 3);
    switch (how) {
        .simple => out.appendSliceAssumeCapacity(field),
        .relaxed => {
            const colon = std.mem.findScalar(u8, field, ':') orelse field.len;
            for (std.mem.trim(u8, field[0..colon], " \t\r\n")) |c| out.appendAssumeCapacity(std.ascii.toLower(c));
            out.appendAssumeCapacity(':');
            var wsp = false;
            var any = false;
            for (field[@min(colon + 1, field.len)..]) |c| switch (c) {
                '\r', '\n' => {}, // unfold
                ' ', '\t' => wsp = true,
                else => {
                    if (wsp and any) out.appendAssumeCapacity(' ');
                    out.appendAssumeCapacity(c);
                    wsp = false;
                    any = true;
                },
            };
        },
    }
    out.appendSliceAssumeCapacity("\r\n");
}

/// The body canonicalization of a body given in pieces of any size. `sink` is any value with
/// `fn write(self, bytes: []const u8) void`.
pub const Body = struct {
    how: Canonicalization,
    /// Line ends seen and not yet written: trailing empty lines are never written.
    crlfs: u64 = 0,
    /// A CR ended the last piece; whether it starts a CRLF is not known yet.
    cr: bool = false,
    /// relaxed: white space seen and not yet written.
    wsp: bool = false,
    /// relaxed: the body holds something besides white space and line ends.
    any: bool = false,

    pub fn update(b: *Body, bytes: []const u8, sink: anytype) void {
        var i: usize = 0;
        while (i < bytes.len) {
            const c = bytes[i];
            if (b.cr) {
                b.cr = false;
                if (c == '\n') {
                    b.crlfs += 1;
                    b.wsp = false;
                    i += 1;
                } else {
                    b.data("\r", sink); // a CR without LF is an ordinary byte
                }
                continue;
            }
            if (c == '\r') {
                b.cr = true;
                i += 1;
                continue;
            }
            if (b.how == .relaxed and (c == ' ' or c == '\t')) {
                b.wsp = true;
                i += 1;
                continue;
            }
            const stop: []const u8 = if (b.how == .relaxed) " \t\r" else "\r";
            const end = std.mem.findAnyPos(u8, bytes, i, stop) orelse bytes.len;
            b.data(bytes[i..end], sink);
            i = end;
        }
    }

    /// Writes what ends the canonical body. Call once, after the last `update`.
    pub fn finish(b: *Body, sink: anytype) void {
        if (b.cr) {
            b.cr = false;
            b.data("\r", sink);
        }
        // simple: exactly one CRLF ends the body, an empty body included (§3.4.3).
        // relaxed: an empty body stays empty (§3.4.4).
        if (b.how == .simple or b.any) sink.write("\r\n");
    }

    fn data(b: *Body, run: []const u8, sink: anytype) void {
        while (b.crlfs > 0) : (b.crlfs -= 1) sink.write("\r\n");
        if (b.wsp) sink.write(" ");
        b.wsp = false;
        b.any = true;
        sink.write(run);
    }
};

const testing = std.testing;

const Collect = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,
    fn write(c: *Collect, bytes: []const u8) void {
        @memcpy(c.buf[c.len..][0..bytes.len], bytes);
        c.len += bytes.len;
    }
};

fn expectBody(how: Canonicalization, in: []const u8, want: []const u8) !void {
    // whole, byte by byte, and in two pieces at every position
    var split: usize = 0;
    while (split <= in.len + 1) : (split += 1) {
        var out: Collect = .{};
        var b: Body = .{ .how = how };
        if (split <= in.len) {
            b.update(in[0..split], &out);
            b.update(in[split..], &out);
        } else {
            for (0..in.len) |i| b.update(in[i..][0..1], &out);
        }
        b.finish(&out);
        try testing.expectEqualStrings(want, out.buf[0..out.len]);
    }
}

test "body canonicalization, RFC 6376 3.4.5 and the edge cases" {
    const msg = " C \r\nD \t E\r\n\r\n\r\n";
    try expectBody(.relaxed, msg, " C\r\nD E\r\n");
    try expectBody(.simple, msg, " C \r\nD \t E\r\n");

    try expectBody(.simple, "", "\r\n");
    try expectBody(.relaxed, "", "");
    try expectBody(.simple, "\r\n\r\n", "\r\n");
    try expectBody(.relaxed, "\r\n \t\r\n\r\n", "");
    try expectBody(.relaxed, "   ", "");
    try expectBody(.simple, "a", "a\r\n");
    try expectBody(.relaxed, "a ", "a\r\n");
    try expectBody(.relaxed, "\r\n\r\n  x\r\n", "\r\n\r\n x\r\n");
    // bare CR and LF are data, not line ends
    try expectBody(.simple, "a\rb\nc\r", "a\rb\nc\r\r\n");
    try expectBody(.simple, "a\r\r\n\r\n", "a\r\r\n");
    try expectBody(.relaxed, "a \r\r\n", "a \r\r\n");
    try expectBody(.relaxed, "a\n \n", "a\n \n\r\n");
}

test "header canonicalization, RFC 6376 3.4.5" {
    const gpa = testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try appendHeader(&out, gpa, .relaxed, "A: X ");
    try appendHeader(&out, gpa, .relaxed, "B : Y\t\r\n\tZ  ");
    try testing.expectEqualStrings("a:X\r\nb:Y Z\r\n", out.items);
    out.clearRetainingCapacity();
    try appendHeader(&out, gpa, .simple, "B : Y\t\r\n\tZ  ");
    try testing.expectEqualStrings("B : Y\t\r\n\tZ  \r\n", out.items);
}
