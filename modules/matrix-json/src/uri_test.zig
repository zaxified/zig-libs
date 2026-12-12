// SPDX-License-Identifier: MIT

//! Differential test of `uri.zig` against ruma 0.21 (`tools/ruma/`, `gen_uri_cases.py`):
//! every line of `testdata/matrix_uri.jsonl` is `["kind","input",null | [shape, id,
//! event id, [via…], action, what ruma writes back]]`. Both sides must agree on acceptance,
//! on the parts and on the written form, except in the documented departures
//! (SPEC, "Departures from ruma"): each is recognised by our error and by what ruma made of the
//! input, and each must occur at least once in the file.

const std = @import("std");
const uri = @import("uri.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;

const Kind = enum { muri, mto };

/// A query item whose name is neither `via` nor (in a `matrix:` URI) `action`.
fn hasCustomItem(input: []const u8, kind: Kind) bool {
    const end = if (kind == .muri) std.mem.findScalar(u8, input, '#') orelse input.len else input.len;
    const q = std.mem.findScalar(u8, input[0..end], '?') orelse return false;
    var items = std.mem.splitScalar(u8, input[q + 1 .. end], '&');
    while (items.next()) |item| {
        const name = item[0 .. std.mem.findScalar(u8, item, '=') orelse item.len];
        if (item.len == 0 or std.mem.eql(u8, name, "via") or (kind == .muri and std.mem.eql(u8, name, "action"))) continue;
        return true;
    }
    return false;
}

fn hasSpaceOrControl(text: []const u8) bool {
    for (text) |c| if (c <= ' ' or c == 0x7f) return true;
    return false;
}

fn is(err: ?anyerror, want: anyerror) bool {
    return if (err) |e| e == want else false;
}

const Departure = enum {
    /// ruma leaves a `%` that is no escape as it is; we refuse it.
    bad_escape,
    /// ruma reads a `matrix:` URI with a space or control character; we refuse it.
    raw_space,
    /// ruma takes `e/…` before the room; the specification puts the room first.
    event_first,
    /// ruma accepts an identifier with nothing after the sigil (`!`, `$`).
    empty_id,
    /// ruma refuses a custom query item (`?foo=bar`); the specification allows them.
    custom_item,
    /// Same parts; ruma writes `%` and an unknown `action` unencoded, so its own link does not read back.
    write_encoding,
};

fn describe(a: Allocator, link: uri.Link) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    switch (link.entity) {
        .user => |id| try w.print("user|{s}|", .{id.raw}),
        .room => |id| try w.print("room|{s}|", .{id.raw}),
        .alias => |id| try w.print("alias|{s}|", .{id.raw}),
        .event => |ev| try w.print("event|{s}|{s}", .{ switch (ev.room) {
            .id => |id| id.raw,
            .alias => |id| id.raw,
        }, ev.event.raw }),
    }
    for (link.via) |s| try w.print("|{s}", .{s.raw});
    try w.print("|{s}", .{if (link.action) |act| @tagName(act) else "-"});
    return out.written();
}

fn theirsDescribe(a: Allocator, r: []const std.json.Value) ![]const u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    const w = &out.writer;
    try w.print("{s}|{s}|{s}", .{ r[0].string, r[1].string, r[2].string });
    for (r[3].array.items) |s| try w.print("|{s}", .{s.string});
    try w.print("|{s}", .{if (r[4] == .string) r[4].string else "-"});
    return out.written();
}

/// Our written link with the two encodings ruma leaves out undone: `%25` is `%`, and the
/// value of `action=` is plain.
fn inRumaStyle(a: Allocator, ours: []const u8) ![]const u8 {
    var action_at: usize = ours.len;
    if (std.mem.lastIndexOf(u8, ours, "action=")) |i| action_at = i + "action=".len;
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < ours.len) {
        if (i >= action_at and ours[i] == '%') {
            try out.append(a, try std.fmt.parseInt(u8, ours[i + 1 ..][0..2], 16));
            i += 3;
        } else if (i < action_at and std.mem.startsWith(u8, ours[i..], "%25")) {
            try out.append(a, '%');
            i += 3;
        } else {
            try out.append(a, ours[i]);
            i += 1;
        }
    }
    return out.items;
}

test "ruma agrees on every case, except in the documented departures" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var seen: std.EnumArray(Kind, usize) = .initFill(0);
    var departed: std.EnumArray(Departure, usize) = .initFill(0);
    var accepted: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/matrix_uri.jsonl"), '\n');
    var bad: usize = 0;
    while (lines.next()) |line| {
        defer _ = arena.reset(.retain_capacity);
        const case = (try std.json.parseFromSliceLeaky(std.json.Value, a, line, .{})).array.items;
        const kind = std.meta.stringToEnum(Kind, case[0].string) orelse return error.UnknownKind;
        const input = case[1].string;
        const theirs: ?[]const std.json.Value = if (case[2] == .array) case[2].array.items else null;
        seen.getPtr(kind).* += 1;

        const parsed = if (kind == .muri) uri.parseUri(a, input) else uri.parseMatrixTo(a, input);
        const link: ?uri.Link = parsed catch null;
        const err: ?anyerror = if (parsed) |_| null else |e| e;
        if (err) |e| if (e == error.OutOfMemory) return e;

        var written: []const u8 = "";
        var parts: []const u8 = "";
        if (link) |l| {
            accepted += 1;
            parts = try describe(a, l);
            var w: std.Io.Writer.Allocating = .init(a);
            if (kind == .muri) try uri.writeUri(&w.writer, l) else try uri.writeMatrixTo(&w.writer, l);
            written = w.written();
            // What was written reads back as the same thing.
            const again = if (kind == .muri) try uri.parseUri(a, written) else try uri.parseMatrixTo(a, written);
            try testing.expectEqualStrings(parts, try describe(a, again));
        }

        var departure: ?Departure = null;
        if (theirs == null and link != null and hasCustomItem(input, kind)) departure = .custom_item;
        const agree = if (theirs) |t| blk: {
            if (link == null) {
                departure = if (is(err, error.InvalidEscape)) .bad_escape else if ((is(err, error.InvalidUrl) or is(err, error.WrongScheme)) and kind == .muri and hasSpaceOrControl(input)) .raw_space else if (is(err, error.UnknownIdentifierPair) and std.mem.eql(u8, t[0].string, "event")) .event_first else if (is(err, error.Empty)) .empty_id else null;
                break :blk departure != null;
            }
            if (!std.mem.eql(u8, try theirsDescribe(a, t), parts)) break :blk false;
            if (std.mem.eql(u8, t[5].string, written)) break :blk true;
            departure = .write_encoding;
            break :blk std.mem.eql(u8, t[5].string, try inRumaStyle(a, written));
        } else link == null or departure == .custom_item;
        if (departure) |d| departed.getPtr(d).* += 1;
        if (!agree) {
            std.debug.print("{t}\n input  {s}\n ruma   {s}\n ours   {?} {s} {s}\n", .{ kind, input, line[std.mem.lastIndexOf(u8, line, ",[").?..], err, parts, written });
            bad += 1;
        }
    }
    if (bad != 0) return error.DisagreesWithRuma;
    for (std.enums.values(Kind)) |kind| try testing.expect(seen.get(kind) > 100);
    for (std.enums.values(Departure)) |d| try testing.expect(departed.get(d) != 0);
    try testing.expect(accepted > 300);
}
