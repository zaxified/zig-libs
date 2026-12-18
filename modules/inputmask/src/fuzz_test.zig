// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`INPUTMASK_FUZZ=<runs>[,<seed>]`, testkit's
//! driver; harness name `inputmask-field`).
//!
//! The mask is raw bytes, bytes mapped onto the mask characters, or built
//! from pieces that make a valid mask; the stored value and the typing are
//! raw bytes or bytes mapped onto characters masks take. Properties, from
//! the SPEC:
//!   - a mask is refused with an `Error` or has 1..64 items, one of them a
//!     position; one built from valid pieces is accepted;
//!   - after every operation the caret is on a position or past the end, and
//!     every filled position holds a character it accepts;
//!   - `display` shows one code point per item, the literals in place;
//!   - `value` is empty exactly when nothing is filled, incomplete exactly
//!     when a required position is empty, else the characters in order, with
//!     the literals when the mask stores them, and that form reads back;
//!   - any stored bytes load without a crash, and not UTF-8 loads nothing.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const im = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { raw_mask, mapped_mask, built_mask, refused, accepted, literals_stored, typed_taken, typed_refused, loaded, not_utf8, empty, incomplete, text, read_back };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const mask_chars = "0099##LL??AAaa&&CC<>!()- .,/:\\\";01_x";
const text_chars = "0123456789aZxQ ()-+./:_";

/// A mask that follows every rule.
fn buildMask(src: anytype, out: []u8) []const u8 {
    const pieces = [_][]const u8{ "0", "9", "#", "L", "?", "A", "a", "&", "C", "<", ">", "!", "(", ") ", "-", "\\0", "\\;", "\"a;b\"", ".", "\u{10D}" };
    var w: std.Io.Writer = .fixed(out);
    w.writeAll("0") catch unreachable; // at least one position
    for (0..src.index(14)) |_| w.writeAll(pieces[src.index(pieces.len)]) catch unreachable;
    const tails = [_][]const u8{ "", ";", ";0", ";1", ";0;_", ";;\" \"", ";0;\u{2022}" };
    w.writeAll(tails[src.index(tails.len)]) catch unreachable;
    return w.buffered();
}

fn check(f: *const im.Field) !void {
    const items = f.mask.slice();
    if (f.caret != items.len and (f.caret > items.len or items[f.caret] != .slot)) return error.CaretNotOnAPosition;
    var filled = false;
    var missing = false;
    for (items, 0..) |it, i| switch (it) {
        .slot => |s| if (f.chars[i]) |c| {
            filled = true;
            if (!s.kind.accepts(c)) return error.PositionHoldsWhatItRefuses;
        } else if (s.kind.required()) {
            missing = true;
        },
        .literal => {},
    };
    // what is shown
    var buf: [im.max_bytes]u8 = undefined;
    var shown = (try std.unicode.Utf8View.init(try f.display(&buf))).iterator();
    for (items, 0..) |it, i| {
        const want = switch (it) {
            .literal => |l| l,
            .slot => f.chars[i] orelse f.mask.placeholder,
        };
        if (shown.nextCodepoint() != want) return error.DisplayDiffers;
    }
    if (shown.nextCodepoint() != null) return error.DisplayTooLong;
    // what is stored
    switch (try f.value(&buf)) {
        .empty => if (filled) return error.FilledFieldEmpty else mark(.empty),
        .incomplete => if (!filled or !missing) return error.CompleteFieldIncomplete else mark(.incomplete),
        .text => |t| {
            mark(.text);
            if (!filled or missing) return error.IncompleteFieldStored;
            if (f.mask.store_literals) {
                var g: im.Field = .init(f.mask);
                g.load(t);
                var again: [im.max_bytes]u8 = undefined;
                const back = try g.value(&again);
                if (back != .text or !std.mem.eql(u8, back.text, t)) return error.ValueDoesNotReadBack;
                mark(.read_back);
            } else {
                var it = (try std.unicode.Utf8View.init(t)).iterator();
                for (f.chars[0..items.len]) |c| if (c) |cp| {
                    if (it.nextCodepoint() != cp) return error.TypedValueDiffers;
                };
                if (it.nextCodepoint() != null) return error.TypedValueTooLong;
            }
        },
    }
}

/// Raw bytes, or (half the time) the same bytes as characters masks take.
fn text(src: anytype, buf: []u8) []const u8 {
    const t = buf[0..src.slice(buf)];
    if (src.value(bool)) for (t) |*c| {
        c.* = text_chars[c.* % text_chars.len];
    };
    return t;
}

pub fn fuzzField(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // First draw: raw bytes, so a corpus entry is the mask.
    var raw: [80]u8 = undefined;
    const n = src.slice(&raw);
    var built_buf: [160]u8 = undefined;
    var mask_text: []const u8 = raw[0..n];
    var built = false;
    switch (src.index(4)) {
        0 => mark(.raw_mask),
        1 => {
            for (raw[0..n]) |*c| c.* = mask_chars[c.* % mask_chars.len];
            mark(.mapped_mask);
        },
        else => {
            mask_text = buildMask(src, &built_buf);
            built = true;
            mark(.built_mask);
        },
    }
    const mask = im.Mask.parse(mask_text, .{}) catch |e| {
        mark(.refused);
        return if (built) e else {};
    };
    mark(.accepted);
    if (mask.len < 1 or mask.len > im.max_items or mask.positions() < 1) return error.BadMask;
    if (mask.store_literals) mark(.literals_stored);

    var f: im.Field = .init(&mask);
    try check(&f);
    var buf: [96]u8 = undefined;
    for (0..1 + src.index(12)) |_| {
        switch (src.index(10)) {
            0 => f.backspace(),
            1 => f.delete(),
            2 => f.left(),
            3 => f.right(),
            4 => f.home(),
            5 => f.end(),
            6 => f.moveTo(src.index(100)),
            7 => {
                const t = text(src, &buf);
                f.load(t);
                if (std.unicode.utf8ValidateSlice(t)) mark(.loaded) else {
                    mark(.not_utf8);
                    if (!f.isEmpty()) return error.LoadedNotUtf8;
                }
            },
            else => {
                const t = text(src, &buf);
                const taken = f.typeText(t);
                if (taken > t.len) return error.TookMoreThanTyped;
                if (taken > 0) mark(.typed_taken);
                if (taken < t.len) mark(.typed_refused);
            },
        }
        try check(&f);
    }
    f.clear();
    if (!f.isEmpty()) return error.NotCleared;
}

fn fuzzFieldSmith(_: void, smith: *testing.Smith) !void {
    try fuzzField(testing.Smith, smith, testing.allocator);
}

test "fuzz: any mask, any typing, any stored value" {
    try testing.fuzz({}, fuzzFieldSmith, .{});
}

test "fuzz driver: INPUTMASK_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzField, .{ .prefix = "INPUTMASK_FUZZ", .name = "inputmask-field" } }});
}

test "fuzz harness: 500 seeds reach every label" {
    counts = @splat(0);
    for (0..500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        try fuzzField(fuzz_driver.Rng, &rng, testing.allocator);
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 500 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
