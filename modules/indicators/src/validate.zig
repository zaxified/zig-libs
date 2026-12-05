// SPDX-License-Identifier: MIT
//! The optional strict layer over the indicator functions.
//!
//! **The policy of the functions themselves** (SPEC § "NaN and validation policy"): they validate their
//! PARAMETERS (`error.BadParam`) and the slice LENGTHS, never the DATA. A NaN or an infinity in the input
//! is arithmetic like any other number: it flows through the formula (a windowed function answers NaN
//! while the bad bar is in the window, a recursive one carries it until a re-seed, and `nan = .skip`
//! on the recursive functions drops the bar instead). No function returns an error for a
//! non-finite price; none reads outside its slices; none panics.
//!
//! A caller who wants bad data refused instead of propagated wraps the call here:
//!
//!   - `checkFinite(T, xs)` / `checkBars(...)` are the checks on their own;
//!   - `call(T, f, lead, inputs, rest)` runs `f(T, lead..., inputs..., rest...)` after every slice in
//!     `inputs` passed `checkFinite` (`lead` is `.{}` or `.{ gpa }` for the functions that take an allocator
//!     first; `rest` is the output slices and the parameters), the result being `f`'s own error union
//!     widened by `InputError`;
//!   - `update(stream_ptr, in)` is the streaming form: it checks `in` (a number or a struct of numbers)
//!     BEFORE the stream sees it, so a refused bar leaves the stream's state untouched.
//!
//! ```zig
//! const n = try ind.validate.call(f64, ind.ema, .{}, .{&closes}, .{ &out, ind.EmaParams{ .period = 12 } });
//! ```

const std = @import("std");

pub const InputError = error{
    /// A NaN or infinite value in an input slice or bar.
    NonFinite,
    /// An OHLC bar that cannot exist: `low > high`, or an open / close outside `[low, high]`.
    BadBar,
    /// The slices of one call do not have one length.
    LengthMismatch,
};

/// Index of the first NaN or infinity of `xs`, if any.
pub fn firstNonFinite(comptime T: type, xs: []const T) ?usize {
    for (xs, 0..) |x, i| if (!std.math.isFinite(x)) return i;
    return null;
}

/// `error.NonFinite` when `xs` holds a NaN or an infinity.
pub fn checkFinite(comptime T: type, xs: []const T) InputError!void {
    if (firstNonFinite(T, xs) != null) return error.NonFinite;
}

/// The bars of one call: equal lengths, every price finite, `low <= close <= high` and (when `open` is given)
/// `low <= open <= high`.
pub fn checkBars(comptime T: type, open: ?[]const T, high: []const T, low: []const T, close: []const T) InputError!void {
    if (high.len != low.len or high.len != close.len) return error.LengthMismatch;
    if (open) |o| if (o.len != high.len) return error.LengthMismatch;
    try checkFinite(T, high);
    try checkFinite(T, low);
    try checkFinite(T, close);
    if (open) |o| try checkFinite(T, o);
    for (high, low, close, 0..) |h, l, c, i| {
        if (l > h or c < l or c > h) return error.BadBar;
        if (open) |o| if (o[i] < l or o[i] > h) return error.BadBar;
    }
}

fn Result(comptime T: type, comptime f: anytype, comptime Tail: type) type {
    const R = @TypeOf(@call(.auto, f, .{T} ++ @as(Tail, undefined)));
    const ei = @typeInfo(R).error_union;
    return (ei.error_set || InputError)!ei.payload;
}

/// Runs `f(T, lead..., inputs..., rest...)` after `checkFinite` of every slice of `inputs`; see the file comment.
pub fn call(comptime T: type, comptime f: anytype, lead: anytype, inputs: anytype, rest: anytype) Result(T, f, @TypeOf(lead ++ inputs ++ rest)) {
    inline for (inputs) |xs| try checkFinite(T, xs);
    return @call(.auto, f, .{T} ++ lead ++ inputs ++ rest);
}

fn allFinite(in: anytype) bool {
    const I = @TypeOf(in);
    switch (@typeInfo(I)) {
        .float => return std.math.isFinite(in),
        .comptime_float => return true,
        .@"struct" => |s| {
            inline for (s.field_names) |nm| if (!allFinite(@field(in, nm))) return false;
            return true;
        },
        else => return true,
    }
}

fn UpdateResult(comptime P: type) type {
    const S = @typeInfo(P).pointer.child;
    return InputError!@typeInfo(@TypeOf(S.update)).@"fn".return_type.?;
}

/// `stream.update(in)` for a stream whose `update` takes one argument (a number, or the struct of a multi-input
/// stream), after rejecting a non-finite `in`; a refused bar does not reach the stream.
pub fn update(stream: anytype, in: anytype) UpdateResult(@TypeOf(stream)) {
    if (!allFinite(in)) return error.NonFinite;
    return stream.update(in);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const smooth = @import("smooth.zig");
const vol = @import("volume.zig");

test "checkFinite and firstNonFinite" {
    try checkFinite(f64, &[_]f64{ 1, 2, 3 });
    try testing.expectError(error.NonFinite, checkFinite(f64, &[_]f64{ 1, std.math.nan(f64), 3 }));
    try testing.expectError(error.NonFinite, checkFinite(f32, &[_]f32{ 1, std.math.inf(f32) }));
    try testing.expectEqual(@as(?usize, 2), firstNonFinite(f64, &[_]f64{ 1, 2, -std.math.inf(f64) }));
    try testing.expectEqual(@as(?usize, null), firstNonFinite(f64, &.{}));
}

test "checkBars: lengths, finite, low <= close <= high, open inside" {
    const h = [_]f64{ 10, 11 };
    const l = [_]f64{ 8, 9 };
    const c = [_]f64{ 9, 10 };
    const o = [_]f64{ 9, 10 };
    try checkBars(f64, &o, &h, &l, &c);
    try checkBars(f64, null, &h, &l, &c);
    try testing.expectError(error.LengthMismatch, checkBars(f64, null, &h, l[0..1], &c));
    try testing.expectError(error.BadBar, checkBars(f64, null, &l, &h, &c)); // low above high
    try testing.expectError(error.BadBar, checkBars(f64, &[_]f64{ 12, 10 }, &h, &l, &c)); // open above high
    try testing.expectError(error.NonFinite, checkBars(f64, null, &h, &l, &[_]f64{ 9, std.math.nan(f64) }));
}

test "call: finite input passes through, NaN is refused, the function's own errors stay" {
    var closes = [_]f64{ 1, 2, 3, 4, 5 };
    var out: [5]f64 = undefined;
    const lb = try call(f64, smooth.sma, .{}, .{&closes}, .{ &out, smooth.SmaParams{ .period = 3 } });
    try testing.expectEqual(@as(usize, 2), lb);
    try testing.expectEqual(@as(f64, 3.0), out[3]); // (2 + 3 + 4) / 3
    closes[1] = std.math.nan(f64);
    try testing.expectError(error.NonFinite, call(f64, smooth.sma, .{}, .{&closes}, .{ &out, smooth.SmaParams{ .period = 3 } }));
    // the plain function takes the same data and answers NaN where the bad bar is in the window
    _ = try smooth.sma(f64, &closes, &out, .{ .period = 3 });
    try testing.expect(std.math.isNan(out[2]));
    closes[1] = 2;
    try testing.expectError(error.BadParam, call(f64, smooth.sma, .{}, .{&closes}, .{ &out, smooth.SmaParams{ .period = 0 } }));
}

test "call: several inputs, and an allocator first" {
    const range = @import("range.zig");
    const statistic = @import("statistic.zig");
    const h = [_]f64{ 10, 11, 15, 13 };
    const l = [_]f64{ 8, 9, 11, 12 };
    var c = [_]f64{ 9, 10, 14, 12.5 };
    var out: [4]f64 = undefined;
    try testing.expectEqual(@as(usize, 2), try call(f64, range.atr, .{}, .{ &h, &l, &c }, .{ &out, range.AtrParams{ .period = 2 } }));
    try testing.expectEqual(@as(f64, 3.5), out[2]);
    c[3] = std.math.inf(f64);
    try testing.expectError(error.NonFinite, call(f64, range.atr, .{}, .{ &h, &l, &c }, .{ &out, range.AtrParams{ .period = 2 } }));
    // MEDIAN takes an allocator first
    const xs = [_]f64{ 3, 1, 2, 5 };
    try testing.expectEqual(@as(usize, 2), try call(f64, statistic.median, .{testing.allocator}, .{&xs}, .{ &out, statistic.MedianParams{ .period = 3 } }));
    try testing.expectEqual(@as(f64, 2.0), out[2]);
}

test "update: a refused bar leaves the stream untouched" {
    var buf: [3]f64 = undefined;
    var s = try smooth.SmaStream(f64).init(.{ .period = 3 }, &buf);
    try testing.expectEqual(@as(?f64, null), try update(&s, @as(f64, 1)));
    try testing.expectError(error.NonFinite, update(&s, std.math.nan(f64)));
    try testing.expectEqual(@as(?f64, null), try update(&s, @as(f64, 2)));
    try testing.expectEqual(@as(?f64, 2.0), try update(&s, @as(f64, 3)));
    // a struct input
    var ad = try vol.AdStream(f64).init(.{});
    const In = @TypeOf(ad).Input;
    try testing.expect(try update(&ad, In{ .high = 2.0, .low = 1.0, .close = 1.5, .volume = 10.0 }) != null);
    try testing.expectError(error.NonFinite, update(&ad, In{ .high = 2.0, .low = std.math.inf(f64), .close = 1.5, .volume = 10.0 }));
}

test "checkBars: each slice's length is compared, a NaN open is refused, and the boundaries low == high, close and open on an edge pass" {
    const h = [_]f64{ 10, 11 };
    const l = [_]f64{ 8, 9 };
    const c = [_]f64{ 9, 10 };
    // the close and the open are each compared with the high's length
    try testing.expectError(error.LengthMismatch, checkBars(f64, null, &h, &l, c[0..1]));
    try testing.expectError(error.LengthMismatch, checkBars(f64, &[_]f64{9}, &h, &l, &c));
    // a NaN open is not caught by the low/high comparisons (they are false for NaN): only checkFinite refuses it
    try testing.expectError(error.NonFinite, checkBars(f64, &[_]f64{ 9, std.math.nan(f64) }, &h, &l, &c));
    // flat bar (low == high == close == open), close on the low edge, close on the high edge, open on either edge
    try checkBars(f64, &[_]f64{ 5, 8, 11 }, &[_]f64{ 5, 10, 11 }, &[_]f64{ 5, 8, 9 }, &[_]f64{ 5, 8, 11 });
    try checkBars(f64, &[_]f64{ 10, 9 }, &[_]f64{ 10, 11 }, &[_]f64{ 8, 9 }, &[_]f64{ 9, 11 });
    // one step past each edge is refused
    try testing.expectError(error.BadBar, checkBars(f64, null, &[_]f64{10}, &[_]f64{8}, &[_]f64{7.5}));
    try testing.expectError(error.BadBar, checkBars(f64, null, &[_]f64{10}, &[_]f64{8}, &[_]f64{10.5}));
    try testing.expectError(error.BadBar, checkBars(f64, &[_]f64{7.5}, &[_]f64{10}, &[_]f64{8}, &[_]f64{9}));
    try testing.expectError(error.BadBar, checkBars(f64, &[_]f64{10.5}, &[_]f64{10}, &[_]f64{8}, &[_]f64{9}));
    try testing.expectError(error.BadBar, checkBars(f64, null, &[_]f64{ 8, 10 }, &[_]f64{ 8, 10.5 }, &[_]f64{ 8, 10 }));
}
