// SPDX-License-Identifier: MIT

//! Dead-stack probe for `Fr.randomInto` (`testkit.stackprobe`): residue below
//! its burn, and the drawn scalar as a needle in any frame. ReleaseFast and
//! ReleaseSmall only (`skipUnlessOptimized`, a runtime skip, so the body is
//! type-checked in every mode).

const std = @import("std");
const Fr = @import("scalar.zig").Fr;
const sp = @import("testkit").stackprobe;

const P = sp.Probe(.{ .window = 64 * 1024 });

var out: Fr = undefined;

test "STACKPROBE: no residue of a drawn scalar after Fr.randomInto" {
    try sp.skipUnlessOptimized();
    _ = try P.run("Fr.randomInto", Fr.randomInto, .{ &out, std.testing.io }, &.{std.mem.asBytes(&out)}, .{});
}
