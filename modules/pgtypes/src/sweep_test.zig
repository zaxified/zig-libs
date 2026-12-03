// SPDX-License-Identifier: MIT
//! No-panic sweep, class 2 (CONVENTIONS §8; P3.h4): `encodeBinary` /
//! `formatText` of a hand-built value breaking what decode guarantees end in
//! a checked panic with a message, in every build, never an unchecked index
//! or cast. Each case runs in a forked child whose stderr is read back.
const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const testing = std.testing;
const pgtypes = @import("root.zig");
const Value = pgtypes.Value;
const oid = pgtypes.oid;

/// Run `body` in a forked child with its stderr captured into `buf`; returns
/// the captured length and whether the child died from a signal (a panic
/// aborts). A child past five seconds counts as hung.
const Child = struct { died: bool, len: usize };

fn runChild(comptime body: fn () void, buf: []u8) !Child {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{})) != .SUCCESS) return error.SkipZigTest;
    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    if (rc == 0) {
        _ = linux.dup2(fds[1], 2);
        _ = linux.close(fds[0]);
        _ = linux.close(fds[1]);
        body();
        linux.exit_group(0);
    }
    _ = linux.close(fds[1]);
    defer _ = linux.close(fds[0]);
    const pid: linux.pid_t = @intCast(rc);
    var status: u32 = 0;
    var waited_ms: usize = 0;
    while (true) {
        const r = linux.waitpid(pid, @ptrCast(&status), linux.W.NOHANG);
        if (linux.errno(r) != .SUCCESS) return error.WaitFailed;
        if (r == @as(usize, @intCast(pid))) break;
        if (waited_ms >= 5000) {
            _ = linux.kill(pid, .KILL);
            _ = linux.waitpid(pid, @ptrCast(&status), 0);
            return error.ChildHung;
        }
        const ts: linux.timespec = .{ .sec = 0, .nsec = 10 * std.time.ns_per_ms };
        _ = linux.nanosleep(&ts, null);
        waited_ms += 10;
    }
    const n = linux.read(fds[0], buf.ptr, buf.len);
    return .{ .died = linux.W.IFSIGNALED(status), .len = if (linux.errno(n) == .SUCCESS) n else 0 };
}

pub fn expectPanicMessage(comptime body: fn () void, needle: []const u8) !void {
    var buf: [8192]u8 = undefined;
    const c = try runChild(body, &buf);
    try testing.expect(c.died);
    try testing.expect(std.mem.find(u8, buf[0..c.len], needle) != null);
}

/// The child ends normally: no panic, no signal.
pub fn expectNoPanic(comptime body: fn () void) !void {
    var buf: [8192]u8 = undefined;
    const c = try runChild(body, &buf);
    try testing.expect(!c.died);
}

/// `v` in binary or in text, into a writer that keeps nothing.
fn encode(v: Value, binary: bool) void {
    var sink: [64]u8 = undefined;
    var d: std.Io.Writer.Discarding = .init(&sink);
    (if (binary) pgtypes.encodeBinary(&d.writer, v) else pgtypes.formatText(&d.writer, v)) catch {};
}

// Needles live in consts, never inline in the expectPanicMessage call: the
// child's stack trace prints that source line, and a needle written there
// would match any panic at all.
const not_filled = "pgtypes: an array whose items do not fill its dimensions";
const too_many_dims = "pgtypes: an array of more than 6 dimensions";
const big_digit = "pgtypes: a numeric digit past 9999";
const odd_raw = "pgtypes: Numeric.raw of an odd length";
const short_bits = "pgtypes: Bits.bytes shorter than ceil(len/8)";
const bad_time = "pgtypes: a time outside 00:00..24:00";
const bad_timetz = "pgtypes: a timetz outside 00:00..24:00";
const bad_zone = "pgtypes: a timetz zone past +-15:59";

const short_items = [_]?Value{ .{ .int4 = 1 }, .{ .int4 = 2 } };
const short_array: Value = .{ .array = .{ .elem = oid.int4, .dims = &.{.{ .len = 3, .lower = 1 }}, .items = &short_items } };
const dims7: [7]pgtypes.container.Dim = @splat(.{ .len = 1, .lower = 1 });

fn arrayShortText() void {
    encode(short_array, false);
}
fn arrayShortBinary() void {
    encode(short_array, true);
}
fn arrayItemsNoDims() void {
    encode(.{ .array = .{ .elem = oid.int4, .dims = &.{}, .items = &short_items } }, false);
}
fn arraySevenDims() void {
    encode(.{ .array = .{ .elem = oid.int4, .dims = &dims7, .items = short_items[0..1] } }, true);
}
fn numericBigDigitText() void {
    encode(.{ .numeric = .{ .sign = .pos, .weight = -1, .dscale = 4, .raw = &.{ 0x27, 0x10 } } }, false);
}
fn numericBigDigitBinary() void {
    encode(.{ .numeric = .{ .sign = .pos, .weight = 0, .dscale = 0, .raw = &.{ 0xff, 0xff } } }, true);
}
fn numericOddRaw() void {
    encode(.{ .numeric = .{ .sign = .pos, .weight = 0, .dscale = 0, .raw = &.{ 0, 1, 2 } } }, true);
}
fn bitsShortText() void {
    encode(.{ .bits = .{ .len = 16, .bytes = &.{0xff} } }, false);
}
fn bitsShortBinary() void {
    encode(.{ .bits = .{ .len = 9, .bytes = &.{0xff} } }, true);
}
fn timeNegative() void {
    encode(.{ .time = -1 }, false);
}
fn timetzNegative() void {
    encode(.{ .timetz = .{ .micros = -1, .zone = 0 } }, false);
}
fn timetzMinZone() void {
    encode(.{ .timetz = .{ .micros = 0, .zone = std.math.minInt(i32) } }, false);
}

test "sweep: an array whose items do not fill its dimensions" {
    try expectPanicMessage(arrayShortText, not_filled);
    try expectPanicMessage(arrayShortBinary, not_filled);
    try expectPanicMessage(arrayItemsNoDims, not_filled);
    try expectPanicMessage(arraySevenDims, too_many_dims);
}

test "sweep: numeric digits past 9999, an odd raw length" {
    try expectPanicMessage(numericBigDigitText, big_digit);
    try expectPanicMessage(numericBigDigitBinary, big_digit);
    try expectPanicMessage(numericOddRaw, odd_raw);
}

test "sweep: bit strings shorter than their length" {
    try expectPanicMessage(bitsShortText, short_bits);
    try expectPanicMessage(bitsShortBinary, short_bits);
}

test "sweep: time and timetz outside a day, a zone past the server's" {
    try expectPanicMessage(timeNegative, bad_time);
    try expectPanicMessage(timetzNegative, bad_timetz);
    try expectPanicMessage(timetzMinZone, bad_zone);
}

test "sweep: values at the edge of what decode gives are written, no panic" {
    var aw: std.Io.Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try pgtypes.formatText(&aw.writer, .{ .time = 86_400_000_000 });
    try testing.expectEqualStrings("24:00:00", aw.written());
    aw.clearRetainingCapacity();
    try pgtypes.formatText(&aw.writer, .{ .numeric = .{ .sign = .pos, .weight = 0, .dscale = 4, .raw = &.{ 0x27, 0x0f, 0x27, 0x0f } } });
    try testing.expectEqualStrings("9999.9999", aw.written());
    aw.clearRetainingCapacity();
    // No dimension, no item: the empty array.
    try pgtypes.formatText(&aw.writer, .{ .array = .{ .elem = oid.int4, .dims = &.{}, .items = &.{} } });
    try testing.expectEqualStrings("{}", aw.written());
    // A timestamp past i64 once moved to the Unix epoch: null, not an overflow.
    try testing.expectEqual(@as(?i64, null), pgtypes.time.toUnixMicros(std.math.maxInt(i64) - 1));
}

test "sweep: bind of an integer of any width as numeric" {
    var b = try pgtypes.bind(testing.allocator, .{ @as(u256, std.math.maxInt(u256)), @as(i512, std.math.minInt(i512)) });
    defer b.deinit(testing.allocator);
    try testing.expectEqualSlices(u32, &.{ oid.numeric, oid.numeric }, b.types);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const v = try pgtypes.decode(arena.allocator(), oid.numeric, .binary, b.values[0].?);
    var aw: std.Io.Writer.Allocating = .init(arena.allocator());
    try pgtypes.formatText(&aw.writer, v);
    try testing.expectEqualStrings("115792089237316195423570985008687907853269984665640564039457584007913129639935", aw.written());
}
