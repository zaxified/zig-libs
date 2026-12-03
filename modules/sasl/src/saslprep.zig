// SPDX-License-Identifier: MIT

//! Preparing a user name or password for SASL (RFC 4013, SASLprep), with the
//! profile the protocol needs:
//!
//! - `.stored` — RFC 4013 as RFC 5802's Normalize() asks for a password:
//!   map, NFKC, then refuse prohibited output, the bidi rule and unassigned
//!   code points (a "stored string");
//! - `.query` — the same with unassigned code points allowed (RFC 5802 §5.1
//!   for a user name);
//! - `.postgresql` — PostgreSQL's pg_saslprep, which its server and libpq
//!   apply to a SCRAM password: map, then the checks on the MAPPED string,
//!   then NFKC; where anything fails (not UTF-8, nothing left after the
//!   mapping, a check refuses) the input as given, never an error. The field
//!   splits here: pgx and node-postgres copy PostgreSQL, the general SASL
//!   libraries refuse;
//! - `.none` — the input as given (a protocol that does not prepare).
//!
//! Printable ASCII (0x20–0x7E) is its own SASLprep under every profile, and
//! an all-ASCII input is judged without a branch per byte (the password is
//! secret; ctgrind `sasl/saslprep`). Anything else runs `unitext`'s tables,
//! which branch on the characters: a non-ASCII password's characters are not
//! hidden from a timing observer on the same machine.
//!
//! The result is a new string, owned by the caller and secret: wipe it
//! before freeing (`free`). Every intermediate copy is wiped here.

const std = @import("std");
const unitext = @import("unitext");
const wipealloc = @import("wipealloc");
const Allocator = std.mem.Allocator;

pub const Profile = enum { stored, query, postgresql, none };

pub const Error = Allocator.Error || error{
    /// Not well-formed UTF-8.
    InvalidUtf8,
    /// A character SASLprep prohibits in its output (RFC 4013 §2.3), or the
    /// bidi rule of RFC 3454 §6 broken (RFC 4013 §2.4).
    Prohibited,
    /// A code point unassigned in Unicode 3.2 (`.stored` only).
    Unassigned,
    /// The prepared string would be over 1 MiB.
    TooLarge,
};

/// `s` prepared under `profile`. `.postgresql` and `.none` never fail but for
/// memory.
pub fn prepare(gpa: Allocator, s: []const u8, profile: Profile) Error![]u8 {
    if (profile == .none) return gpa.dupe(u8, s);
    switch (asciiClass(s)) {
        .printable => return gpa.dupe(u8, s),
        .control => return switch (profile) {
            // A control character is prohibited output (C.2.1).
            .stored, .query => error.Prohibited,
            .postgresql => gpa.dupe(u8, s),
            .none => unreachable,
        },
        .non_ascii => {},
    }
    return switch (profile) {
        .stored => rfc4013(gpa, s, .prohibit),
        .query => rfc4013(gpa, s, .allow),
        .postgresql => postgresql(gpa, s),
        .none => unreachable,
    };
}

/// Wipes and frees a prepared string.
pub fn free(gpa: Allocator, prepared: []u8) void {
    std.crypto.secureZero(u8, prepared);
    gpa.free(prepared);
}

const AsciiClass = enum { printable, control, non_ascii };

/// One verdict per call, no branch per byte.
fn asciiClass(s: []const u8) AsciiClass {
    var high: u8 = 0;
    var ctl: u8 = 0;
    for (s) |c| {
        high |= c >> 7;
        // c < 0x20: the borrow of c - 0x20 in 16 bits; c == 0x7f by xor.
        const lt: u16 = (@as(u16, c) -% 0x20) >> 15;
        const del: u16 = (@as(u16, c ^ 0x7f) -% 1) >> 15;
        ctl |= @as(u8, @intCast(lt | del));
    }
    var class: AsciiClass = if (high != 0) .non_ascii else if (ctl != 0) .control else .printable;
    // The class is the call's public path choice.
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&class));
    return class;
}

fn rfc4013(gpa: Allocator, s: []const u8, unassigned: @FieldType(unitext.stringprep.Options, "unassigned")) Error![]u8 {
    const sp = unitext.stringprep;
    // unitext's own intermediate buffers hold the password too: every block
    // it frees is wiped (its results are still `gpa`'s blocks).
    var wiper = wipealloc.WipingAllocator.init(gpa);
    const wa = wiper.allocator();
    const mapped = sp.map(wa, s) catch |e| return mapError(e);
    defer free(gpa, mapped);
    const out = unitext.normalize(wa, mapped, .nfkc, .{ .max_output = 1 << 20 }) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.TooLarge => error.TooLarge,
        error.InvalidUtf8 => unreachable, // the mapping's output is well formed
    };
    errdefer free(gpa, out);
    sp.check(out, .{ .unassigned = unassigned }) catch |e| return mapError(e);
    return out;
}

fn postgresql(gpa: Allocator, s: []const u8) Allocator.Error![]u8 {
    const sp = unitext.stringprep;
    var wiper = wipealloc.WipingAllocator.init(gpa);
    const wa = wiper.allocator();
    const mapped = sp.map(wa, s) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return gpa.dupe(u8, s),
    };
    defer free(gpa, mapped);
    if (mapped.len == 0) return gpa.dupe(u8, s);
    sp.check(mapped, .{}) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return gpa.dupe(u8, s),
    };
    return unitext.normalize(wa, mapped, .nfkc, .{}) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        // Well-formed (mapped), and no password nears the 1 GiB cap.
        error.InvalidUtf8, error.TooLarge => gpa.dupe(u8, s),
    };
}

fn mapError(e: unitext.stringprep.Error) Error {
    return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidUtf8 => error.InvalidUtf8,
        error.Prohibited => error.Prohibited,
        error.Unassigned => error.Unassigned,
        error.TooLarge => error.TooLarge,
    };
}

const testing = std.testing;

test "RFC 4013 §3's examples under the stored profile" {
    const a = testing.allocator;
    const ok = [_][2][]const u8{
        .{ "I\u{00AD}X", "IX" }, // SOFT HYPHEN mapped to nothing
        .{ "user", "user" },
        .{ "USER", "USER" }, // case kept
        .{ "\u{00AA}", "a" }, // NFKC
        .{ "\u{2168}", "IX" }, // NFKC
    };
    for (ok) |c| {
        const got = try prepare(a, c[0], .stored);
        defer free(a, got);
        try testing.expectEqualStrings(c[1], got);
    }
    try testing.expectError(error.Prohibited, prepare(a, "\u{0007}", .stored)); // BELL
    try testing.expectError(error.Prohibited, prepare(a, "\u{0627}\u{0031}", .stored)); // bidi
}

test "printable ASCII is itself; ASCII controls are prohibited, except for PostgreSQL" {
    const a = testing.allocator;
    var all: [0x7f - 0x20]u8 = undefined;
    for (&all, 0x20..) |*c, i| c.* = @intCast(i);
    inline for ([_]Profile{ .stored, .query, .postgresql, .none }) |p| {
        const got = try prepare(a, &all, p);
        defer free(a, got);
        try testing.expectEqualSlices(u8, &all, got);
    }
    for ([_][]const u8{ "a\x00b", "\x1f", "x\x7f", "\t" }) |s| {
        try testing.expectError(error.Prohibited, prepare(a, s, .stored));
        try testing.expectError(error.Prohibited, prepare(a, s, .query));
        const pg = try prepare(a, s, .postgresql);
        defer free(a, pg);
        try testing.expectEqualStrings(s, pg);
    }
    const empty = try prepare(a, "", .stored);
    defer free(a, empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
}

test "unassigned code points: refused in a stored string, kept in a query" {
    const a = testing.allocator;
    // U+0221 was unassigned in Unicode 3.2 (table A.1).
    try testing.expectError(error.Unassigned, prepare(a, "x\u{0221}", .stored));
    const q = try prepare(a, "x\u{0221}", .query);
    defer free(a, q);
    try testing.expectEqualStrings("x\u{0221}", q);
    try testing.expectError(error.InvalidUtf8, prepare(a, "a\xffb", .query));
}

test "the postgresql profile: PostgreSQL's SASLprep, the input as given where it fails" {
    const a = testing.allocator;
    const cases = [_][2][]const u8{
        .{ "pencil", "pencil" },
        // Mapped: SOFT HYPHEN to nothing, NO-BREAK SPACE and ZERO WIDTH SPACE to SPACE.
        .{ "I\u{00AD}X", "IX" },
        .{ "a\u{00A0}b\u{200B}c", "a b c" },
        // NFKC.
        .{ "\u{2168}", "IX" },
        .{ "\u{00AA}bc\u{FB01}", "abcfi" },
        // Allowed bidi: unchanged.
        .{ "\u{05D0}1\u{05D1}", "\u{05D0}1\u{05D1}" },
        // Refused, so as given: a control character, the bidi rule, an
        // unassigned code point, nothing left after the mapping, not UTF-8.
        .{ "\x07bell", "\x07bell" },
        .{ "\u{0627}1", "\u{0627}1" },
        .{ "x\u{0221}", "x\u{0221}" },
        .{ "\u{00AD}", "\u{00AD}" },
        .{ "a\xffb", "a\xffb" },
        // A Hebrew presentation form (U+FB1D, RandALCat) decomposes under NFKC.
        .{ "\u{FB1D}\u{05D0}", "\u{05D9}\u{05B4}\u{05D0}" },
        // The checks run on the mapped string, and a refusal gives the
        // password as given, not the mapped or normalized text.
        .{ "\u{00AD}\x07\u{2168}", "\u{00AD}\x07\u{2168}" },
        .{ "\u{00AD}\u{0627}1\u{2168}", "\u{00AD}\u{0627}1\u{2168}" },
        .{ "\u{00AD}x\u{0221}\u{2168}", "\u{00AD}x\u{0221}\u{2168}" },
    };
    for (cases) |c| {
        const got = try prepare(a, c[0], .postgresql);
        defer free(a, got);
        try testing.expectEqualStrings(c[1], got);
    }
    var fa: std.testing.FailingAllocator = .init(a, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, prepare(fa.allocator(), "\u{2168}", .postgresql));
}

test "every allocation failure is reported, never a partial string, under every profile" {
    inline for ([_]Profile{ .stored, .query, .postgresql, .none }) |p| {
        for (0..8) |i| {
            var fa: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
            if (prepare(fa.allocator(), "I\u{00AD}X\u{2168}", p)) |got| {
                free(fa.allocator(), got);
            } else |e| try testing.expectEqual(error.OutOfMemory, e);
        }
    }
}

test "the prepared string is at most 1 MiB: exactly 1 MiB is taken, one more character is TooLarge" {
    const a = testing.allocator;
    const n = (1 << 20) / 2;
    const s = try a.alloc(u8, 2 * (n + 1));
    defer a.free(s);
    for (0..n + 1) |i| @memcpy(s[2 * i ..][0..2], "\u{00e9}");
    const ok = try prepare(a, s[0 .. 2 * n], .stored);
    defer free(a, ok);
    try testing.expectEqual(@as(usize, 1 << 20), ok.len);
    try testing.expectError(error.TooLarge, prepare(a, s, .stored));
}

/// An allocator that, at every free, looks for `needle` in the bytes being
/// freed: a copy of the password left there is a copy not wiped.
const NeedleCheck = struct {
    inner: Allocator,
    needle: []const u8,
    found: usize = 0,

    fn allocator(n: *NeedleCheck) Allocator {
        return .{ .ptr = n, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = freeFn } };
    }
    fn alloc(ctx: *anyopaque, len: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const n: *NeedleCheck = @ptrCast(@alignCast(ctx));
        return n.inner.rawAlloc(len, al, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const n: *NeedleCheck = @ptrCast(@alignCast(ctx));
        return n.inner.rawResize(m, al, new_len, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const n: *NeedleCheck = @ptrCast(@alignCast(ctx));
        return n.inner.rawRemap(m, al, new_len, ra);
    }
    fn freeFn(ctx: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        const n: *NeedleCheck = @ptrCast(@alignCast(ctx));
        if (std.mem.indexOf(u8, m, n.needle) != null) n.found += 1;
        n.inner.rawFree(m, al, ra);
    }
};

test "no copy of the password is freed unwiped: the result, the mapped string, a refused result" {
    const needle = "SECRET-9z";
    for ([_]struct { s: []const u8, profile: Profile, ok: bool }{
        .{ .s = "\u{00dc}n\u{00ef}code-SECRET-9z", .profile = .stored, .ok = true },
        .{ .s = "\u{00dc}n\u{00ef}code-SECRET-9z", .profile = .query, .ok = true },
        .{ .s = "\u{00dc}n\u{00ef}code-SECRET-9z", .profile = .postgresql, .ok = true },
        // Refused after normalization (a control character): `out` is freed.
        .{ .s = "\u{00dc}n\u{00ef}code-SECRET-9z\x07", .profile = .stored, .ok = false },
    }) |case| {
        var nc: NeedleCheck = .{ .inner = testing.allocator, .needle = needle };
        const a = nc.allocator();
        if (prepare(a, case.s, case.profile)) |got| {
            try testing.expect(case.ok);
            try testing.expect(std.mem.indexOf(u8, got, needle) != null);
            free(a, got);
        } else |e| {
            try testing.expect(!case.ok);
            try testing.expectEqual(error.Prohibited, e);
        }
        try testing.expectEqual(@as(usize, 0), nc.found);
    }
}
