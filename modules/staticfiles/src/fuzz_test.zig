// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver over staticfiles' `sanitizePath` traversal-safety
//! harness. The body is generic over its source of choices
//! (`fn(comptime S, *S, gpa)`). The first draw is one `slice` of bytes (the
//! request path, as `std.testing.fuzz` seeds it), then `allow_dotfiles`; a
//! ranged draw picks a SHAPE: 0 = the bytes as the path (random octets nearly
//! always hit a NUL or a backslash and are refused), 1 = a path assembled from
//! the bytes out of segment atoms (names, `..`, `.`, encoded dots/slashes/NUL/
//! backslash, dotfiles, empty), so the accepted side of the contract and the
//! attack shapes that CAN be accepted are reachable. Past the end of a corpus
//! seed the ranged draw answers 0, so a seed stays a raw path.
//!
//! Driver: `STATICFILES_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver;
//! `_MS`, `_SEEDFILE`, `_INPUT`, `_ONLY` as documented there).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const sf = @import("root.zig");

pub const Label = enum { refused, accepted_root, accepted_path, dotfiles_allowed, range_single, range_multi, range_whole, range_416, range_head };
var reach: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

/// `testing.fuzz`'s source: the path bytes come FIRST, in one `slice` draw; the
/// `allow_dotfiles` word and the shape are drawn by the wrapper right after and
/// stored here.
pub const ScriptSource = struct {
    cur: testkit.fuzz.Cursor,
    dotfiles: bool,
    shape: u8,

    pub fn valueRangeAtMost(self: *ScriptSource, comptime T: type, at_least: T, at_most: T) T {
        return @intCast(@min(@max(self.shape, at_least), at_most));
    }
    pub fn value(self: *ScriptSource, comptime T: type) T {
        comptime std.debug.assert(T == bool);
        return self.dotfiles;
    }
    pub fn slice(self: *ScriptSource, buf: []u8) u32 {
        const left = self.cur.bytes.len -| self.cur.at;
        const n = @min(buf.len, left);
        @memcpy(buf[0..n], self.cur.bytes[self.cur.at..][0..n]);
        self.cur.at += n;
        return @intCast(n);
    }
};

const atoms = [_][]const u8{
    "a",     "b.txt",  "..",   ".",    "%2e%2e", "%2E", "%2f", "%5c",
    "x%00",  "\\",     ".env", "....", "dir",    "%ZZ", "",    "%2",
    "é",
    "a%20b", "%c0%af", "~",    "..;",  "file.",  " ",   "CON",
};

pub fn sanitizePathHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw_buf: [4096]u8 = undefined;
    var raw_len: usize = src.slice(&raw_buf);
    const allow_dotfiles = src.value(bool);
    const shape = src.valueRangeAtMost(u8, 0, 1);
    if (shape == 1) {
        // The bytes are a script over `atoms`.
        var script: [4096]u8 = undefined;
        @memcpy(script[0..raw_len], raw_buf[0..raw_len]);
        var c: testkit.fuzz.Cursor = .{ .bytes = script[0..raw_len] };
        var w: std.Io.Writer = .fixed(&raw_buf);
        if (c.byte() & 1 == 0) w.writeByte('/') catch unreachable;
        const nseg = c.ranged(0, 6);
        for (0..nseg) |i| {
            if (i > 0) w.writeByte('/') catch unreachable;
            w.writeAll(atoms[c.ranged(0, atoms.len - 1)]) catch unreachable;
        }
        raw_len = w.buffered().len;
    }
    const raw = raw_buf[0..raw_len];

    var out: [sf.max_path_bytes]u8 = undefined;
    const clean = sf.sanitizePath(raw, &out, .{ .allow_dotfiles = allow_dotfiles }) catch {
        mark(.refused);
        return;
    };
    if (allow_dotfiles) mark(.dotfiles_allowed);

    // An empty result is a valid outcome (the request targets the root itself).
    if (clean.len == 0) {
        mark(.accepted_root);
        return;
    }
    mark(.accepted_path);
    try testing.expect(clean[0] != '/');
    try testing.expect(clean[clean.len - 1] != '/');
    var it = std.mem.splitScalar(u8, clean, '/');
    while (it.next()) |seg| {
        try testing.expect(seg.len != 0);
        try testing.expect(!std.mem.eql(u8, seg, "."));
        try testing.expect(!std.mem.eql(u8, seg, ".."));
        if (!allow_dotfiles) try testing.expect(seg[0] != '.');
        for (seg) |c| try testing.expect(c != 0 and c != '\\');
    }
}

test "fuzz driver: STATICFILES_FUZZ (sanitizePath)" {
    try fuzz_driver.run(sanitizePathHarness, .{ .prefix = "STATICFILES_FUZZ", .name = "staticfiles-sanitizePath" });
}

test "fuzz harness: 400 seeds in every test run, and they get everywhere" {
    reach = @splat(0);
    for (0..400) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        sanitizePathHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("staticfiles seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (reach[0..4], 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 400 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

// ── Range requests ──────────────────────────────────────────────────────────
//
// A random `Range` header (1..20 specs: `a-b`, `a-`, `-n`, junk; numbers a
// little past the file's end) against a 300-byte file, GET or HEAD. Whatever
// the answer, it must be one of the three RFC 9110 §14 shapes and carry exactly
// the bytes it names: 200 = the whole file; 416 = `bytes */300`; 206 single =
// the one slice; 206 multipart = parts that each match their Content-Range,
// sum to no more than the file (the amplification rule), and a Content-Length
// equal to the body.

const http = @import("http");
const range_file_len = 300;

fn rangeFileByte(i: usize) u8 {
    return @truncate(i *% 31 +% (i >> 3));
}

fn parseCr(v: []const u8) ?struct { s: usize, e: usize } {
    const prefix = "bytes ";
    if (!std.mem.startsWith(u8, v, prefix)) return null;
    const dash = std.mem.findScalar(u8, v, '-') orelse return null;
    const slash = std.mem.findScalar(u8, v, '/') orelse return null;
    if (!std.mem.eql(u8, v[slash + 1 ..], "300")) return null;
    const s = std.fmt.parseInt(usize, v[prefix.len..dash], 10) catch return null;
    const e = std.fmt.parseInt(usize, v[dash + 1 .. slash], 10) catch return null;
    if (s > e or e >= range_file_len) return null;
    return .{ .s = s, .e = e };
}

fn respHeader(resp: []const u8, name: []const u8) ?[]const u8 {
    const end = std.mem.find(u8, resp, "\r\n\r\n") orelse return null;
    var lines = std.mem.splitSequence(u8, resp[0..end], "\r\n");
    _ = lines.next();
    while (lines.next()) |line| {
        const colon = std.mem.findScalar(u8, line, ':') orelse continue;
        if (std.ascii.eqlIgnoreCase(line[0..colon], name)) return std.mem.trim(u8, line[colon + 1 ..], " ");
    }
    return null;
}

pub fn rangeServeHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const io = testing.io;
    var file: [range_file_len]u8 = undefined;
    for (&file, 0..) |*c, i| c.* = rangeFileByte(i);

    var wire_buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&wire_buf);
    const head = src.valueRangeAtMost(u8, 0, 3) == 0;
    try w.print("{s} /f.bin HTTP/1.1\r\nHost: t\r\nRange: bytes=", .{if (head) "HEAD" else "GET"});
    const nspecs = src.valueRangeAtMost(u8, 1, 20);
    for (0..nspecs) |i| {
        if (i > 0) try w.writeByte(',');
        const a = src.valueRangeAtMost(u16, 0, 330);
        const b = src.valueRangeAtMost(u16, 0, 330);
        switch (src.valueRangeAtMost(u8, 0, 5)) {
            0, 1 => try w.print("{d}-{d}", .{ @min(a, b), @max(a, b) }),
            2 => try w.print("{d}-", .{a}),
            3 => try w.print("-{d}", .{a}),
            4 => try w.print("{d}-{d}", .{ a, b }), // may be inverted: invalid
            else => try w.writeAll("x-"),
        }
    }
    try w.writeAll("\r\nConnection: close\r\n\r\n");

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "f.bin", .data = &file });
    var h = sf.Handler.init(io, tmp.dir, .{});
    var in: std.Io.Reader = .fixed(w.buffered());
    var out_buf: [16384]u8 = undefined;
    var out: std.Io.Writer = .fixed(&out_buf);
    var head_buf: [4096]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [512]u8 = undefined;
    http.Server.serveStream(.{ .handler = sf.httpHandler, .context = &h, .server_name = "fuzz" }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    const resp = out.buffered();
    const body_at = (std.mem.find(u8, resp, "\r\n\r\n") orelse return error.NoHead) + 4;
    const body = resp[body_at..];
    const status = try std.fmt.parseInt(u16, resp[9..12], 10);
    if (head) {
        mark(.range_head);
        try testing.expectEqual(@as(usize, 0), body.len);
    }
    switch (status) {
        200 => {
            mark(.range_whole);
            try testing.expect(respHeader(resp, "Content-Range") == null);
            if (!head) try testing.expectEqualSlices(u8, &file, body);
        },
        416 => {
            mark(.range_416);
            try testing.expectEqualStrings("bytes */300", respHeader(resp, "Content-Range").?);
        },
        206 => {
            if (respHeader(resp, "Content-Range")) |cr| {
                mark(.range_single);
                const r = parseCr(cr) orelse return error.BadContentRange;
                if (!head) try testing.expectEqualSlices(u8, file[r.s .. r.e + 1], body);
                return;
            }
            mark(.range_multi);
            const ct = respHeader(resp, "Content-Type").?;
            const prefix = "multipart/byteranges; boundary=";
            try testing.expect(std.mem.startsWith(u8, ct, prefix));
            const boundary = ct[prefix.len..];
            const cl = try std.fmt.parseInt(usize, respHeader(resp, "Content-Length").?, 10);
            if (head) return;
            try testing.expectEqual(body.len, cl);
            var pos: usize = 0;
            var parts: usize = 0;
            var sum: usize = 0;
            while (true) {
                try testing.expect(std.mem.startsWith(u8, body[pos..], "--"));
                try testing.expect(std.mem.startsWith(u8, body[pos + 2 ..], boundary));
                pos += 2 + boundary.len;
                if (std.mem.eql(u8, body[pos..], "--\r\n")) break;
                try testing.expect(std.mem.startsWith(u8, body[pos..], "\r\n"));
                pos += 2;
                const hend = std.mem.findPos(u8, body, pos, "\r\n\r\n") orelse return error.BadPart;
                const cr = respHeader(body[pos - 2 .. hend + 4], "Content-Range") orelse return error.BadPart;
                const r = parseCr(cr) orelse return error.BadContentRange;
                const dstart = hend + 4;
                const dend = dstart + (r.e - r.s + 1);
                try testing.expect(dend + 2 <= body.len);
                try testing.expectEqualSlices(u8, file[r.s .. r.e + 1], body[dstart..dend]);
                try testing.expectEqualStrings("\r\n", body[dend..][0..2]);
                pos = dend + 2;
                parts += 1;
                sum += r.e - r.s + 1;
            }
            try testing.expect(parts >= 2 and parts <= 16);
            try testing.expect(sum <= range_file_len);
        },
        else => return error.UnexpectedStatus,
    }
}

test "fuzz driver: STATICFILES_FUZZ (Range requests)" {
    try fuzz_driver.run(rangeServeHarness, .{ .prefix = "STATICFILES_RANGE_FUZZ", .name = "staticfiles-range" });
}

test "fuzz harness: Range requests, 500 seeds in every test run, and they get everywhere" {
    reach = @splat(0);
    for (0..500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        rangeServeHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("staticfiles range seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for ([_]Label{ .range_single, .range_multi, .range_whole, .range_416, .range_head }) |l| {
        if (reach[@backingInt(l)] == 0) {
            std.debug.print("reach: label {t} never hit in 500 seeds\n", .{l});
            return error.HarnessDoesNotReach;
        }
    }
}
