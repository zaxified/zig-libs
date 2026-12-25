// SPDX-License-Identifier: MIT
//! Deterministic-PRNG harness for the text format. Four kinds of input:
//!
//!   - a random message (the generator of `json_fuzz_test.zig`), written with
//!     random options and read back: the same message, bit for bit;
//!   - its text, damaged with aim at its structure: refused, or accepted and
//!     then a fixed point;
//!   - a row of random pieces of the grammar: the same;
//!   - random bytes in an `Unknown` sink, written by number: refused as junk, or
//!     text that `ignore_unknown` reads.
//!
//! In all four: no crash, no hang, no leak, and what `encode` writes `decode`
//! with the same limits reads.
//!
//! Driver: `PROTOBUF_TEXT_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver).
//! 300 seeds also run in every ordinary test run.

const std = @import("std");
const pb = @import("root.zig");
const text = pb.text;
const wkt = pb.wkt;
const jt = @import("json_test.zig");
const gen = @import("json_fuzz_test.zig").gen;
const fuzz_driver = @import("testkit").fuzz.driver;
const hit = fuzz_driver.hit;

const Allocator = std.mem.Allocator;

const any_types = [_]text.AnyType{ .of("t.Leaf", jt.Leaf), .of("t.Tree", jt.Tree) } ++ text.wkt_any_types;

const Old = struct {
    unknown: pb.Unknown = .empty,
    pub const pb_fields = .{};
};

const Options = struct { encode: text.EncodeOptions, decode: text.DecodeOptions };

fn genOptions(comptime S: type, src: *S) Options {
    const max_depth: u8 = ([_]u8{ 2, 5, 64, 64 })[src.index(4)];
    return .{
        .encode = .{
            .indent = if (src.value(bool)) "  " else "",
            .use_enum_numbers = src.value(bool),
            .ascii = src.value(bool),
            .max_depth = max_depth,
            .any_types = &any_types,
        },
        .decode = .{
            .ignore_unknown = src.value(bool),
            .copy_strings = src.value(bool),
            .max_depth = max_depth,
            .any_types = &any_types,
        },
    };
}

/// `v` through the text format and back. `false`: it cannot be written.
fn checkValue(comptime T: type, gpa: Allocator, v: T, o: Options, exact: bool) !bool {
    const out = text.encodeAlloc(gpa, v, o.encode) catch |err| {
        if (err == error.DepthExceeded) {
            hit("text-depth");
            return true;
        }
        return false;
    };
    defer gpa.free(out);
    var back = text.decode(T, gpa, out, o.decode) catch |err| {
        std.debug.print("{t}: {s}\n", .{ err, out });
        return error.OwnOutputRefused;
    };
    defer back.deinit();
    const again = try text.encodeAlloc(gpa, back.value, o.encode);
    defer gpa.free(again);
    if (!std.mem.eql(u8, out, again)) {
        std.debug.print("{s}\n{s}\n", .{ out, again });
        return error.NotAFixedPoint;
    }
    if (exact) {
        const want = try pb.encodeAlloc(gpa, v, .{ .max_depth = 255 });
        defer gpa.free(want);
        const got = try pb.encodeAlloc(gpa, back.value, .{ .max_depth = 255 });
        defer gpa.free(got);
        if (!std.mem.eql(u8, want, got)) {
            std.debug.print("{s}\n", .{out});
            return error.MessageChanged;
        }
        hit("text-exact");
    }
    return true;
}

/// Any input: refused with a usable offset, or accepted and then a fixed point.
fn checkText(comptime T: type, gpa: Allocator, input: []const u8, o: Options) !void {
    var diag: text.Diagnostics = .{};
    var options = o.decode;
    options.diagnostics = &diag;
    var d = text.decode(T, gpa, input, options) catch |err| {
        if (diag.offset > input.len) return error.OffsetOutside;
        switch (err) {
            error.InvalidSyntax => hit("text-syntax"),
            error.DuplicateField, error.OneofConflict => hit("text-duplicate"),
            error.DepthExceeded => hit("text-read-depth"),
            else => hit("text-refused"),
        }
        return;
    };
    defer d.deinit();
    hit("text-accepted");
    // An expanded Any can be written one level deeper than the raw form it was
    // read from, so only a generous limit must hold.
    var wide = o;
    wide.encode.max_depth = 255;
    wide.decode.max_depth = 255;
    if (!try checkValue(T, gpa, d.value, wide, false)) return error.AcceptedButUnwritable;
}

fn damage(comptime S: type, src: *S, buf: []u8, start_len: usize) []const u8 {
    var len = start_len;
    const structural = "{}<>[]:;,\"'\\#-.e f0x\n/%";
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        if (len == 0) break;
        const at = src.index(len);
        switch (src.valueRangeAtMost(u8, 0, 5)) {
            0 => buf[at] = structural[src.index(structural.len)],
            1 => buf[at] ^= src.valueRangeAtMost(u8, 1, 255),
            2 => len = at,
            3 => { // a piece dropped
                const n = @min(src.valueRangeAtMost(u8, 1, 8), len - at);
                std.mem.copyForwards(u8, buf[at .. len - n], buf[at + n .. len]);
                len -= n;
            },
            4 => { // a piece doubled
                const n = @min(src.valueRangeAtMost(u8, 1, 24), len - at);
                if (len + n > buf.len) continue;
                std.mem.copyBackwards(u8, buf[at + n .. len + n], buf[at..len]);
                len += n;
                hit("text-doubled");
            },
            else => { // one byte more
                if (len == buf.len) continue;
                std.mem.copyBackwards(u8, buf[at + 1 .. len + 1], buf[at..len]);
                buf[at] = structural[src.index(structural.len)];
                len += 1;
            },
        }
    }
    return buf[0..len];
}

const pieces = [_][]const u8{
    "name",   "maybe", "left",     "leaf", "numbers", "words", "colors",  "leaves", "by_name", "by_id",    "number_member",
    "key",    "value", "n",        "any",  "nope",    ":",     "{",       "}",      "<",       ">",        "[",
    "]",      ",",     ";",        " ",    "#c\n",    "-",     "1",       "0x1f",   "017",     "1.5e3f",   ".5",
    "inf",    "nan",   "true",     "red",  "'a'",     "\"\\",  "\\u00e9", "\"",     "'\\x41'", "x/t.Leaf", "[x/t.Leaf]",
    "t.Leaf", "9",     "type_url", "%41",  "/",       ".",     "\x00",    "\xc3",
};

fn one(comptime T: type, comptime S: type, src: *S, gpa: Allocator, a: Allocator) !void {
    const o = genOptions(S, src);
    switch (src.valueRangeAtMost(u8, 0, 2)) {
        0 => {
            const v = try gen(T, S, src, a, 0);
            if (!try checkValue(T, gpa, v, o, true)) return error.ValidMessageRefused;
        },
        1 => {
            const v = try gen(T, S, src, a, 0);
            const out = text.encodeAlloc(a, v, o.encode) catch return;
            const buf = try a.alloc(u8, out.len + 256);
            @memcpy(buf[0..out.len], out);
            try checkText(T, gpa, damage(S, src, buf, out.len), o);
        },
        else => {
            var input: std.ArrayList(u8) = .empty;
            for (0..src.valueRangeAtMost(u8, 1, 24)) |_| {
                try input.appendSlice(a, pieces[src.index(pieces.len)]);
                if (src.value(bool)) try input.append(a, ' ');
            }
            try checkText(T, gpa, input.items, o);
        },
    }
}

fn unknownOne(comptime S: type, src: *S, gpa: Allocator, a: Allocator) !void {
    var o = genOptions(S, src);
    o.encode.print_unknown_fields = true;
    o.decode.ignore_unknown = true;
    // Bytes near the grammar, or the wire form of a message (which nests), at
    // times with one byte changed.
    const raw = if (src.value(bool)) blk: {
        const b = try a.alloc(u8, src.valueRangeAtMost(u8, 0, 40));
        for (b) |*x| x.* = if (src.value(bool)) src.value(u8) else ([_]u8{ 0x08, 0x12, 0x0d, 0x09, 0x02, 0x00, 0x04, 0x01 })[src.index(8)];
        break :blk b;
    } else blk: {
        const b = try pb.encodeAlloc(a, try gen(jt.Tree, S, src, a, 0), .{});
        if (b.len > 0 and src.value(bool)) b[src.index(b.len)] ^= src.valueRangeAtMost(u8, 1, 255);
        break :blk b;
    };
    const out = text.encodeAlloc(gpa, Old{ .unknown = .{ .raw = raw } }, o.encode) catch |err| switch (err) {
        error.InvalidUnknown => return hit("text-junk"),
        else => return err,
    };
    defer gpa.free(out);
    var d = text.decode(Old, gpa, out, o.decode) catch |err| {
        std.debug.print("{t}: {s}\n", .{ err, out });
        return error.OwnOutputRefused;
    };
    d.deinit();
    if (std.mem.findScalar(u8, out, '{') != null) hit("text-unknown-nested") else hit("text-unknown-flat");
}

fn harness(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => try one(jt.Scalars, S, src, gpa, arena.allocator()),
        1 => try one(jt.Tree, S, src, gpa, arena.allocator()),
        2 => try one(jt.Known, S, src, gpa, arena.allocator()),
        3 => try one(wkt.Value, S, src, gpa, arena.allocator()),
        4 => try one(wkt.Any, S, src, gpa, arena.allocator()),
        else => try unknownOne(S, src, gpa, arena.allocator()),
    }
}

test "fuzz driver: PROTOBUF_TEXT_FUZZ" {
    try fuzz_driver.run(harness, .{ .prefix = "PROTOBUF_TEXT_FUZZ", .name = "protobuf-text" });
}

test "text fuzz harness: 300 seeds in every test run" {
    for (0..300) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        harness(fuzz_driver.Rng, &rng, std.testing.allocator) catch |e| {
            std.debug.print("seed {d}: {t}\n", .{ seed, e });
            return e;
        };
    }
}
