// SPDX-License-Identifier: MIT

//! The byte form of everything in the store: a version byte, then the fields of
//! a struct in order. Integers little-endian, strings and lists behind a u32
//! length, optionals behind a byte. The store is the caller's, so decoding
//! trusts nothing: anything that does not fit is `error.CorruptStore`.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const DecodeError = error{ CorruptStore, OutOfMemory };

/// `value.version` (a declaration of its type) first; one allocation of the
/// exact size, so no copy of a secret is left behind by growing.
pub fn encode(gpa: Allocator, value: anytype) Allocator.Error![]u8 {
    const T = @TypeOf(value);
    const out = try gpa.alloc(u8, 1 + size(value));
    out[0] = T.version;
    var pos: usize = 1;
    put(out, &pos, value);
    std.debug.assert(pos == out.len);
    return out;
}

/// Strings of the result point into `bytes`; lists are allocated from `arena`.
pub fn decode(comptime T: type, arena: Allocator, bytes: []const u8) DecodeError!T {
    if (bytes.len == 0 or bytes[0] != T.version) return error.CorruptStore;
    var r: Reader = .{ .rest = bytes[1..] };
    const value = try r.take(T, arena);
    if (r.rest.len != 0) return error.CorruptStore;
    return value;
}

fn Uint(comptime T: type) type {
    return @Int(.unsigned, @bitSizeOf(T));
}

fn size(x: anytype) usize {
    const T = @TypeOf(x);
    switch (@typeInfo(T)) {
        .bool => return 1,
        .int, .@"enum" => return @sizeOf(T),
        .optional => return 1 + if (x) |y| size(y) else 0,
        .array => return x.len,
        .pointer => |p| {
            if (p.child == u8) return 4 + x.len;
            var n: usize = 4;
            for (x) |e| n += size(e);
            return n;
        },
        .@"struct" => |s| {
            var n: usize = 0;
            inline for (s.field_names) |name| n += size(@field(x, name));
            return n;
        },
        else => @compileError("no record form for " ++ @typeName(T)),
    }
}

fn put(out: []u8, pos: *usize, x: anytype) void {
    const T = @TypeOf(x);
    switch (@typeInfo(T)) {
        .bool => putInt(out, pos, u8, @intFromBool(x)),
        .int => putInt(out, pos, Uint(T), @bitCast(x)),
        .@"enum" => putInt(out, pos, @typeInfo(T).@"enum".tag_type, @backingInt(x)),
        .optional => {
            putInt(out, pos, u8, @intFromBool(x != null));
            if (x) |y| put(out, pos, y);
        },
        .array => {
            @memcpy(out[pos.*..][0..x.len], &x);
            pos.* += x.len;
        },
        .pointer => |p| {
            putInt(out, pos, u32, @intCast(x.len));
            if (p.child == u8) {
                @memcpy(out[pos.*..][0..x.len], x);
                pos.* += x.len;
            } else for (x) |e| put(out, pos, e);
        },
        .@"struct" => |s| inline for (s.field_names) |name| put(out, pos, @field(x, name)),
        else => comptime unreachable,
    }
}

fn putInt(out: []u8, pos: *usize, comptime T: type, x: T) void {
    std.mem.writeInt(T, out[pos.*..][0..@sizeOf(T)], x, .little);
    pos.* += @sizeOf(T);
}

const Reader = struct {
    rest: []const u8,

    fn bytes(r: *Reader, n: usize) error{CorruptStore}![]const u8 {
        if (n > r.rest.len) return error.CorruptStore;
        defer r.rest = r.rest[n..];
        return r.rest[0..n];
    }

    fn int(r: *Reader, comptime T: type) error{CorruptStore}!T {
        return std.mem.readInt(T, (try r.bytes(@sizeOf(T)))[0..@sizeOf(T)], .little);
    }

    fn flag(r: *Reader) error{CorruptStore}!bool {
        return switch (try r.int(u8)) {
            0 => false,
            1 => true,
            else => error.CorruptStore,
        };
    }

    fn take(r: *Reader, comptime T: type, arena: Allocator) DecodeError!T {
        switch (@typeInfo(T)) {
            .bool => return r.flag(),
            .int => return @bitCast(try r.int(Uint(T))),
            .@"enum" => |e| return std.enums.fromInt(T, try r.int(e.tag_type)) orelse error.CorruptStore,
            .optional => |o| return if (try r.flag()) try r.take(o.child, arena) else null,
            .array => |a| return (try r.bytes(a.len))[0..a.len].*,
            .pointer => |p| {
                const n = try r.int(u32);
                if (p.child == u8) return r.bytes(n);
                // Every element takes at least a byte: no allocation beyond the record's size.
                if (n > r.rest.len) return error.CorruptStore;
                const list = try arena.alloc(p.child, n);
                for (list) |*e| e.* = try r.take(p.child, arena);
                return list;
            },
            .@"struct" => |s| {
                var out: T = undefined;
                inline for (s.field_names, s.field_types) |name, F| @field(out, name) = try r.take(F, arena);
                return out;
            },
            else => comptime unreachable,
        }
    }
};

const testing = std.testing;

const Sample = struct {
    pub const version = 7;
    const Kind = enum(u8) { a, b = 4 };
    const Item = struct { n: i64, kind: Kind };
    name: []const u8,
    key: [4]u8,
    maybe: ?u32,
    items: []const Item,
    flag: bool,
};

test "a record survives the trip; every shorter, longer or changed-version text is refused" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const want: Sample = .{ .name = "x\x00y", .key = "abcd".*, .maybe = 9, .items = &.{ .{ .n = -5, .kind = .b }, .{ .n = 1 << 40, .kind = .a } }, .flag = true };
    const bytes = try encode(a, want);
    try testing.expectEqualDeep(want, try decode(Sample, a, bytes));
    // version, "x\0y", key, present 9, two items, flag
    try testing.expectEqualSlices(u8, "\x07\x03\x00\x00\x00x\x00yabcd\x01\x09\x00\x00\x00\x02\x00\x00\x00" ++
        "\xfb\xff\xff\xff\xff\xff\xff\xff\x04" ++ "\x00\x00\x00\x00\x00\x01\x00\x00\x00" ++ "\x01", bytes);
    for (0..bytes.len) |n| try testing.expectError(error.CorruptStore, decode(Sample, a, bytes[0..n]));
    try testing.expectError(error.CorruptStore, decode(Sample, a, try std.mem.concat(a, u8, &.{ bytes, "\x00" })));
    const changed = try a.dupe(u8, bytes);
    changed[0] = 6;
    try testing.expectError(error.CorruptStore, decode(Sample, a, changed));
    // an enum value that does not exist, a flag that is neither 0 nor 1, a list longer than the record
    for ([_]struct { usize, u8 }{ .{ bytes.len - 2 - 9, 3 }, .{ bytes.len - 1, 2 }, .{ 20, 0xff } }) |c| {
        const bad = try a.dupe(u8, bytes);
        bad[c[0]] = c[1];
        try testing.expectError(error.CorruptStore, decode(Sample, a, bad));
    }
    // A list at the end, of the smallest elements there are, and an empty one.
    const Last = struct {
        pub const version = 1;
        list: []const bool,
    };
    for ([_][]const bool{ &.{}, &.{ true, false, true } }) |list|
        try testing.expectEqualSlices(bool, list, (try decode(Last, a, try encode(a, Last{ .list = list }))).list);
}
