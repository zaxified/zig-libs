// SPDX-License-Identifier: MIT
//! A small generator for the tuple cores of the functions added beyond TA-Lib
//! (`extra_*.zig`). It builds a `vs_kit` core (the shape `K.batch` and `K.Stream`
//! drive) from an `Impl`: the formula of one function without the plumbing.
//!
//! An `Impl` declares
//!
//!   - `Params` (a struct with defaults), `State` (a struct with defaults, the
//!     recursion's memory; `struct {}` when the function reads only its history),
//!   - `windowed` (true when `ringLen(p) > 0`), `validate(p)`, `ringLen(p)`, `lookback(p)`,
//!   - `init(p) Error!State` (`init(p, scratch) Error!State` for `CoreScratch`),
//!   - `step(*State, p, src, n, in) ?Out`, where `n` is the index of the bar being
//!     fed (0 at the first), `src.at(i)` the input tuple of bar `i` (valid for the last
//!     `ringLen(p)` bars including the current one) and a null answers "still in the lead",
//!   - optionally `Outs(T)`: the struct of several output slices (`T` fields); without it
//!     the single output is a plain `T`.
//!
//! Every function of this kind recomputes its window from the history it is
//! handed (no running sums), so batch and stream run the same arithmetic and
//! agree to the bit, `peek` is the step of a copy, and no state outlives a `reset`.

const std = @import("std");
const core = @import("core.zig");
const Error = core.Error;

fn OutsOf(comptime Impl: type, comptime T: type) type {
    return if (@hasDecl(Impl, "Outs")) Impl.Outs(T) else T;
}

/// The core of an `Impl` that needs no scratch.
pub fn Core(comptime InFn: fn (comptime type) type, comptime Impl: type) type {
    return struct {
        const Self = @This();
        pub const In = InFn(f64);
        pub const Out = OutsOf(Impl, f64);
        pub const Params = Impl.Params;
        pub const windowed = Impl.windowed;
        pub fn Inputs(comptime T: type) type {
            return InFn(T);
        }
        pub fn Outputs(comptime T: type) type {
            return OutsOf(Impl, T);
        }
        n: usize = 0,
        p: Params,
        s: Impl.State,

        pub fn validate(p: Params) Error!void {
            return Impl.validate(p);
        }
        pub fn ringLen(p: Params) usize {
            return Impl.ringLen(p);
        }
        pub fn lookback(p: Params) usize {
            return Impl.lookback(p);
        }
        pub fn init(p: Params) Error!Self {
            try Impl.validate(p);
            return .{ .p = p, .s = try Impl.init(p) };
        }
        pub fn step(self: *Self, src: anytype, b: In) ?Out {
            const n = self.n;
            self.n += 1;
            return Impl.step(&self.s, self.p, src, n, b);
        }
    };
}

/// The core of an `Impl` that keeps `scratchLen(p)` f64 of temporary space in the
/// caller's buffer (batch: allocated by the caller of `batchScratch`). The scratch
/// is rewritten before every read inside one `step`; nothing lives in it between bars.
pub fn CoreScratch(comptime InFn: fn (comptime type) type, comptime Impl: type) type {
    return struct {
        const Self = @This();
        pub const In = InFn(f64);
        pub const Out = OutsOf(Impl, f64);
        pub const Params = Impl.Params;
        pub const windowed = true;
        pub fn Inputs(comptime T: type) type {
            return InFn(T);
        }
        pub fn Outputs(comptime T: type) type {
            return OutsOf(Impl, T);
        }
        n: usize = 0,
        p: Params,
        s: Impl.State,

        pub fn validate(p: Params) Error!void {
            return Impl.validate(p);
        }
        pub fn ringLen(p: Params) usize {
            return Impl.ringLen(p);
        }
        pub fn scratchLen(p: Params) usize {
            return Impl.scratchLen(p);
        }
        pub fn lookback(p: Params) usize {
            return Impl.lookback(p);
        }
        pub fn init(p: Params, scratch: []f64) Error!Self {
            try Impl.validate(p);
            if (scratch.len < Impl.scratchLen(p)) return error.BadParam;
            return .{ .p = p, .s = try Impl.init(p, scratch[0..Impl.scratchLen(p)]) };
        }
        pub fn step(self: *Self, src: anytype, b: In) ?Out {
            const n = self.n;
            self.n += 1;
            return Impl.step(&self.s, self.p, src, n, b);
        }
    };
}

/// The median of an ascending slice (the mean of the two central values when even).
pub fn medianSorted(s: []const f64) f64 {
    const h = s.len / 2;
    if (s.len % 2 == 1) return s[h];
    return (s[h - 1] + s[h]) / 2.0;
}

pub fn sortAsc(s: []f64) void {
    std.mem.sortUnstable(f64, s, {}, std.sort.asc(f64));
}
