// SPDX-License-Identifier: MIT

//! Dead-stack residue probe — the shared engine.
//!
//! 55 modules carried a hand-written probe each (27.8k lines),
//! every one a copy of the same engine plus per-algorithm "needles": the
//! bytes of every intermediate secret (an ECDSA nonce recovered from `(r,s)`,
//! a WOTS+ chain value, an HKDF pad), re-derived by hand. Deriving those was
//! most of the cost of a dead-stack wave. This engine needs none of them:
//!
//!   * **Residue** (needle-free). Every public entry point that touches a
//!     secret ends with a burn: a run of zeros below its frame as deep as
//!     the burn. A byte that is neither the paint nor zero, DEEPER than the
//!     top of the longest zero run, is a frame the burn did not reach — the
//!     body outgrew its burn, or a call after the burn left a frame. That
//!     covers every intermediate secret without naming one.
//!   * **Needles** only for what the caller can hand over without math: the
//!     secret INPUTS and the OUTPUT buffers (`out` params), read after the
//!     call so an output is a needle the moment it exists. These are what
//!     sits ABOVE the burn — a by-value copy in a wrapper's frame — where
//!     the residue rule cannot look.
//!
//! What it cannot see: an intermediate secret in an UNBURNED wrapper's frame
//! above the burn (not an input, not an output). `scripts/checks/
//! check-secret-api.py` closes most of that statically (no by-value secret
//! parameters or results on the public surface).
//!
//! Method (as the earlier direct-region probes): the region is
//! addressed directly, `pad` bytes under the probe's own stack position; the
//! call runs under a `pad`-deep frame (`shim`) so its frames start inside the
//! region, and `paint`/`snapshot` run at the probe's depth with frames far
//! smaller than `pad`. ReleaseFast/ReleaseSmall only: Debug and ReleaseSafe
//! fill `undefined` with 0xaa, so a dead frame cannot be read there. The
//! skip is RUNTIME (`enabled`), so a probe body is type-checked in every
//! mode — a comptime skip left probes compiled only by the ReleaseFast run,
//! and half of all dead-stack builds over two days failed on errors a
//! Debug `zig build check` would have shown in seconds.
//!
//! Every `run` re-measures three controls in the same binary first: a
//! NEGATIVE needle control (public work, must find no needle), a POSITIVE
//! one (parks a needle in a local, must find it) and a RESIDUE control (a
//! deliberately short burn under a deep body, must report residue). A zero
//! from the probe is only readable next to those.

const std = @import("std");
const builtin = @import("builtin");
const burnoff = @import("burnoff.zig");
const native_endian = builtin.cpu.arch.endian();

/// Runtime-known, so the code after `skipUnlessOptimized` is analysed in
/// every optimize mode (see the module doc).
///
/// With the clearings off (`clearing_off`) ReleaseSafe is measured too: the
/// depth is the lowest octet that is not paint, and the 0xaa that mode writes
/// into `undefined` is a write like any other and not the paint.
pub var enabled: bool = builtin.mode == .fast or builtin.mode == .small or (clearing_off and builtin.mode == .safe);

pub fn skipUnlessOptimized() error{SkipZigTest}!void {
    if (!@as(*volatile bool, &enabled).*) return error.SkipZigTest;
}

// ── the depth report of a build with the clearings off ──────────────────────

/// `true` only in the copy of this file that `zig build stackprobe-<m>
/// -Dburn=off` makes (`burnoff.zig` turns this one line over). In that build
/// no stack clearing clears: each leaves a mark where it would have ended,
/// and `run`, `runWorker`, `residueOf` and `residueOfCall` print how deep the
/// call dirtied the stack instead of judging it (`snapshotDepth`). The answer
/// of a probe in that build is the printed line, never its pass or failure.
pub const clearing_off = false;

/// The count of clearings that ran, kept by the module build.zig gives every
/// copy (`burnoff.calls_module`). No ordinary build has that module or
/// analyses this import.
const clearing_calls: ?*usize = if (clearing_off) &@import("zl_burnoff").calls else null;

/// The octet a build with safety checks (Debug, ReleaseSafe) writes over an
/// `undefined` variable.
const undefined_fill = 0xaa;

/// A run of zeros this long in a snapshot of a build with the clearings off
/// is said on the depth line: a clearing of some form the copy did not switch
/// off would show as one (the smallest clearing of the collection is 1 KiB;
/// buffers a call zeroes itself are mostly shorter).
const zero_run_min = 1024;

/// One stack clearing that did not run: where it would have ended and how
/// much it would have cleared. Depths are octets below the region top.
pub const Mark = struct {
    /// Depth of the lowest octet the clearing would have zeroed.
    reach: usize,
    /// Its size in octets, as the source gives it.
    size: usize,

    /// Depth at which the clearing would have begun; 0 for one that would
    /// have begun above the region top (`begin` tells them apart).
    pub fn top(m: Mark) usize {
        return m.reach -| m.size;
    }

    /// `top` with its sign: negative for a clearing that would have begun
    /// above the region top, as that of a worker's task does.
    pub fn begin(m: Mark) i64 {
        return @as(i64, @intCast(m.reach)) - @as(i64, @intCast(m.size));
    }

    /// Octets this clearing has to cover when the lowest dirtied octet lies
    /// `depth` below the region top: from where it would have begun down to
    /// that octet. This is the depth a module's comments give for a body.
    /// 0 when nothing was dirtied below its beginning.
    pub fn need(m: Mark, depth: usize) usize {
        return (depth + m.size) -| m.reach;
    }
};

/// What a snapshot of a build with the clearings off says.
pub const Depth = struct {
    /// Depth of the lowest dirtied octet, the marks' own octets left out;
    /// 0 when nothing but marks was written.
    depth: usize = 0,
    /// Intact marks found. More than one: the call clears more than once (its
    /// own clearing and those of what it calls, or two of its own); `list`
    /// has the first `list.len` of them, deepest first.
    marks: usize = 0,
    /// Marks whose second half is no size (0, or more than the snapshot is
    /// long): a later frame wrote over a part of them.
    damaged: usize = 0,
    /// Clearings that ran during the call, where the probe could count them
    /// (`run`, `runWorker`); null for a snapshot another probe handed over.
    /// More than `marks + damaged`: a mark was written over as a whole by a
    /// later frame, or lies outside the snapshot.
    calls: ?usize = null,
    /// The outermost clearing: of the intact marks the one that would have
    /// begun highest, and of two such the larger. It is the clearing of the
    /// probed entry point, the last to run. Null without an intact mark.
    outer: ?Mark = null,
    /// The longest run of zeros of at least `zero_run_min` octets and the
    /// depth of its top; 0 without one. No clearing wrote it in this build
    /// unless one was left on.
    zeros: usize = 0,
    zeros_top: usize = 0,
    /// With several clearings: depth of the lowest dirtied octet that no
    /// clearing but the outermost would have covered. The outermost has to
    /// cover at least down to here, and down to `depth` is enough; between
    /// the two a snapshot cannot tell (a frame written after an inner
    /// clearing ran, inside what that clearing covers, is the outer one's to
    /// clear), and the probe with the clearings on is the judge. Null with
    /// one mark or none, and with more marks than `list` keeps.
    own: ?usize = null,
    /// Depth of the lowest dirtied octet that is not `undefined_fill` either,
    /// the marks left out; 0 when there is none. A build with safety checks
    /// writes that octet over every `undefined` variable, so there a large
    /// buffer the call declared and barely used counts into `depth` down to
    /// its end and not into this. What the call wrote lies between the two:
    /// at least down to here, at most down to `depth`. Null for a `Depth`
    /// not made by `snapshotDepth`.
    data: ?usize = null,
    list: [8]Mark = undefined,

    /// Clearings known to have run whose mark is not in the snapshot.
    pub fn lost(d: *const Depth) usize {
        return if (d.calls) |c| c -| (d.marks + d.damaged) else 0;
    }

    /// Whether one line would hide something: several clearings, a damaged
    /// mark or a lost one.
    pub fn several(d: *const Depth) bool {
        return d.marks > 1 or d.damaged != 0 or d.lost() != 0;
    }
};

/// Reads a snapshot taken in a build with the clearings off: `snapshot[0]` is
/// the deepest octet of the region and the last its top, painted with `paint`
/// before the call. The 16 octets of a mark are not depth: a clearing that is
/// large enough leaves its mark deeper than anything the call dirtied.
///
/// What it cannot see is what the call wrote where a mark now stands. A call
/// whose lowest write lies in the last 16 octets of its clearing reads as
/// shallow as its next write above them. The size it has is then enough as it
/// is; a smaller one chosen from the figure is not, and the same run with
/// that size shows it, because the mark moves with the size.
pub fn snapshotDepth(snapshot: []const u8, paint: u8) Depth {
    var d: Depth = .{};
    const len = snapshot.len;
    var i: usize = 0;
    while (i < len) {
        if (len - i >= burnoff.mark_len and std.mem.readInt(u64, snapshot[i..][0..8], native_endian) == burnoff.mark_magic) {
            const size = std.mem.readInt(u64, snapshot[i + 8 ..][0..8], native_endian);
            if (size == 0 or size > len) {
                d.damaged += 1;
            } else {
                const m: Mark = .{ .reach = len - i, .size = @intCast(size) };
                if (d.marks < d.list.len) d.list[d.marks] = m;
                d.marks += 1;
                // By `begin`, not `top`: two that would have begun above the region top both have top 0.
                if (d.outer == null or m.begin() < d.outer.?.begin() or (m.begin() == d.outer.?.begin() and m.size > d.outer.?.size)) d.outer = m;
            }
            i += burnoff.mark_len;
            continue;
        }
        if (snapshot[i] != paint) {
            if (d.depth == 0) d.depth = len - i;
            if (snapshot[i] != undefined_fill and d.data == null) d.data = len - i;
        }
        i += 1;
    }
    if (d.data == null) d.data = 0;
    const zero_run = residueRule(snapshot, paint, zero_run_min);
    d.zeros = zero_run.burn_len;
    d.zeros_top = zero_run.burn_top;
    if (d.marks > 1 and d.marks <= d.list.len) {
        const outer = d.outer.?;
        d.own = 0;
        var k: usize = 0;
        scan: while (k < len) {
            if (len - k >= burnoff.mark_len and std.mem.readInt(u64, snapshot[k..][0..8], native_endian) == burnoff.mark_magic) {
                k += burnoff.mark_len;
                continue;
            }
            const at = len - k;
            k += 1;
            if (snapshot[k - 1] == paint) continue;
            for (d.list[0..d.marks]) |m| {
                if (m.reach == outer.reach and m.size == outer.size) continue;
                if (at <= m.reach and at > m.top()) continue :scan;
            }
            d.own = at;
            break;
        }
    }
    return d;
}

/// The lines of the depth report for one probed call, without the newline of
/// the last: `STACKDEPTH`, the module, the probe, the depth (what the
/// outermost clearing has to cover: from where it would have begun down to
/// the lowest dirtied octet, `Mark.need`; without a mark, from the region
/// top), the size of that clearing, the margin (the size over that depth),
/// then `top=` (where it would have begun below the region top), `marks=`, where
/// they apply `calls=` (clearings counted), `damaged=`, `lost=` (counted but
/// without a mark in the snapshot) and `zeros=<length>@<top>` (a long run of
/// zeros), and the build mode, separated by tabs. `-` stands for a size and a
/// margin that do not exist (no mark, nothing dirtied) and for a probe without
/// a name. A call with more than one mark, a damaged or a lost one gets a
/// `STACKMARK` line for each mark kept, so that several clearings never look
/// like one.
pub fn formatDepth(buf: []u8, module: []const u8, label: []const u8, d: *const Depth) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    writeDepth(&w, module, label, d) catch {
        // The report did not fit: say so in its last octets, so that a figure cut short is not read as a smaller one.
        const n = w.buffered().len;
        const note = "\tCUT SHORT";
        if (n >= note.len) @memcpy(buf[n - note.len .. n], note);
        return buf[0..n];
    };
    return w.buffered();
}

fn writeDepth(w: *std.Io.Writer, module: []const u8, label: []const u8, d: *const Depth) !void {
    try w.print("STACKDEPTH\t{s}\t{s}\t", .{ module, label });
    if (d.outer) |m| {
        const need = m.need(d.depth);
        try w.print("{d}\t{d}\t", .{ need, m.size });
        if (need == 0) {
            try w.writeAll("-");
        } else {
            const hundredths = m.size * 100 / need;
            try w.print("{d}.{d:0>2}", .{ hundredths / 100, hundredths % 100 });
        }
        try w.print("\ttop={d}", .{m.begin()});
    } else {
        try w.print("{d}\t-\t-\ttop=-", .{d.depth});
    }
    try w.print("\tmarks={d}", .{d.marks});
    if (d.calls) |c| try w.print("\tcalls={d}", .{c});
    if (d.damaged != 0) try w.print("\tdamaged={d}", .{d.damaged});
    if (d.lost() != 0) try w.print("\tlost={d}", .{d.lost()});
    if (d.own) |o| try w.print("\town={d}", .{d.outer.?.need(o)});
    if (d.zeros != 0) try w.print("\tzeros={d}@{d}", .{ d.zeros, d.zeros_top });
    // Said only where it differs: below it the call left nothing but the fill of `undefined`.
    if (d.data) |data| if (data != d.depth) {
        try w.print("\tdata={d}", .{if (d.outer) |m| m.need(data) else data});
    };
    try w.print("\t{t}", .{builtin.mode});
    if (d.several()) {
        for (d.list[0..@min(d.marks, d.list.len)]) |m| {
            try w.print("\nSTACKMARK\t{s}\t{s}\ttop={d}\tsize={d}\treach={d}", .{ module, label, m.begin(), m.size, m.reach });
        }
    }
}

/// The name of the running program, which for a module's test program is the
/// module's name; `?` where it cannot be asked.
fn programName(buf: *[512]u8) []const u8 {
    if (builtin.os.tag != .linux) return "?";
    const n = std.os.linux.readlink("/proc/self/exe", buf, buf.len);
    if (n == 0 or n > buf.len) return "?";
    return std.fs.path.basename(buf[0..n]);
}

fn sayDepth(label: []const u8, d: *const Depth) void {
    var name: [512]u8 = undefined;
    var line: [2048]u8 = undefined;
    std.debug.print("{s}\n", .{formatDepth(&line, programName(&name), label, d)});
}

test "snapshotDepth: the depth leaves the marks out; the outermost clearing begins highest" {
    // index 0 = deepest; 4096 octets, paint 0xC7.
    var snap: [4096]u8 = @splat(0xC7);
    const put = struct {
        fn mark(s: []u8, reach: usize, size: u64) void {
            std.mem.writeInt(u64, s[s.len - reach ..][0..8], burnoff.mark_magic, native_endian);
            std.mem.writeInt(u64, s[s.len - reach + 8 ..][0..8], size, native_endian);
        }
    };
    // Nothing but paint.
    var d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 0), d.depth);
    try std.testing.expectEqual(@as(usize, 0), d.marks);
    try std.testing.expect(d.outer == null);
    // The usual case: the body dirtied 1000 octets, the clearing of 2048 from
    // 96 would have reached 2144. The mark lies deeper and is not depth.
    snap[4096 - 1000] = 0x11;
    snap[4096 - 40] = 0x22;
    put.mark(&snap, 2144, 2048);
    d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 1000), d.depth);
    try std.testing.expectEqual(@as(usize, 1), d.marks);
    try std.testing.expectEqual(@as(usize, 2048), d.outer.?.size);
    try std.testing.expectEqual(@as(usize, 2144), d.outer.?.reach);
    try std.testing.expectEqual(@as(usize, 96), d.outer.?.top());
    // A mark alone is no depth either.
    var only: [4096]u8 = @splat(0xC7);
    put.mark(&only, 2144, 2048);
    try std.testing.expectEqual(@as(usize, 0), snapshotDepth(&only, 0xC7).depth);
    // A second, inner clearing that would have reached deeper (512 octets
    // from 3000): two marks, deepest first, and the outer one is still the
    // one that begins highest.
    put.mark(&snap, 3512, 512);
    d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 1000), d.depth);
    try std.testing.expectEqual(@as(usize, 2), d.marks);
    try std.testing.expectEqual(@as(usize, 3512), d.list[0].reach);
    try std.testing.expectEqual(@as(usize, 2144), d.list[1].reach);
    try std.testing.expectEqual(@as(usize, 2048), d.outer.?.size);
    // A body deeper than the clearing: the depth is the body's.
    snap[4096 - 2500] = 0x33;
    try std.testing.expectEqual(@as(usize, 2500), snapshotDepth(&snap, 0xC7).depth);
    // A mark whose size was overwritten is counted as damaged, not as a clearing.
    put.mark(&snap, 3512, 0);
    d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 1), d.marks);
    try std.testing.expectEqual(@as(usize, 1), d.damaged);
    put.mark(&snap, 3512, 4097);
    try std.testing.expectEqual(@as(usize, 1), snapshotDepth(&snap, 0xC7).damaged);
    // A mark in the last 16 octets of the region, and one cut off by its end.
    var edge: [64]u8 = @splat(0xC7);
    put.mark(&edge, 16, 32);
    d = snapshotDepth(&edge, 0xC7);
    try std.testing.expectEqual(@as(usize, 1), d.marks);
    try std.testing.expectEqual(@as(usize, 0), d.depth);
    std.mem.writeInt(u64, edge[56..64], burnoff.mark_magic, native_endian);
    @memset(edge[48..56], 0xC7);
    d = snapshotDepth(&edge, 0xC7);
    try std.testing.expectEqual(@as(usize, 0), d.marks);
    try std.testing.expectEqual(@as(usize, 8), d.depth);
}

test "snapshotDepth: the outermost of more marks than the list keeps; a clearing left on shows as zeros" {
    var snap: [8192]u8 = @splat(0xC7);
    const put = struct {
        fn mark(s: []u8, reach: usize, size: u64) void {
            std.mem.writeInt(u64, s[s.len - reach ..][0..8], burnoff.mark_magic, native_endian);
            std.mem.writeInt(u64, s[s.len - reach + 8 ..][0..8], size, native_endian);
        }
    };
    // Ten inner clearings of 64 octets, each deeper than the last, and the
    // entry point's own of 1024 from 32: the list keeps the eight deepest,
    // the outermost is found all the same.
    for (0..10) |k| put.mark(&snap, 2000 + 200 * k, 64);
    put.mark(&snap, 1056, 1024);
    snap[8192 - 900] = 0x11;
    var d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 11), d.marks);
    try std.testing.expectEqual(@as(usize, 900), d.depth);
    try std.testing.expectEqual(@as(usize, 1024), d.outer.?.size);
    try std.testing.expectEqual(@as(usize, 32), d.outer.?.top());
    try std.testing.expectEqual(@as(usize, 3800), d.list[0].reach);
    try std.testing.expect(d.several());
    try std.testing.expectEqual(@as(usize, 0), d.zeros);
    // Counted clearings without a mark in the snapshot are lost ones.
    try std.testing.expectEqual(@as(usize, 0), d.lost());
    d.calls = 11;
    try std.testing.expectEqual(@as(usize, 0), d.lost());
    d.calls = 13;
    try std.testing.expectEqual(@as(usize, 2), d.lost());
    // One mark, counted once, nothing else: one line says it all.
    var one: [4096]u8 = @splat(0xC7);
    put.mark(&one, 2048, 1024);
    one[4096 - 100] = 0x22;
    d = snapshotDepth(&one, 0xC7);
    d.calls = 1;
    try std.testing.expect(!d.several());
    d.calls = 2;
    try std.testing.expect(d.several());
    // A run of zeros of the least length is said with where it begins; one
    // octet shorter is not.
    @memset(one[4096 - 2000 ..][0 .. zero_run_min - 1], 0);
    try std.testing.expectEqual(@as(usize, 0), snapshotDepth(&one, 0xC7).zeros);
    @memset(one[4096 - 2000 ..][0..zero_run_min], 0);
    d = snapshotDepth(&one, 0xC7);
    try std.testing.expectEqual(@as(usize, zero_run_min), d.zeros);
    try std.testing.expectEqual(@as(usize, 2000 - zero_run_min), d.zeros_top);
    try std.testing.expectEqual(@as(usize, 2000), d.depth);
}

test "snapshotDepth: with an inner clearing, what only the outermost would have covered" {
    var snap: [8192]u8 = @splat(0xC7);
    const put = struct {
        fn mark(s: []u8, reach: usize, size: u64) void {
            std.mem.writeInt(u64, s[s.len - reach ..][0..8], burnoff.mark_magic, native_endian);
            std.mem.writeInt(u64, s[s.len - reach + 8 ..][0..8], size, native_endian);
        }
    };
    // The entry point's clearing: 2048 from 96. A callee's: 2000 from 4000.
    put.mark(&snap, 2144, 2048);
    snap[8192 - 1500] = 0x22;
    // One clearing: nothing to tell apart.
    try std.testing.expect(snapshotDepth(&snap, 0xC7).own == null);
    put.mark(&snap, 6000, 2000);
    // The callee's frames, inside what its own clearing would have covered,
    // its last octet included and the octet above its beginning not.
    snap[8192 - 5000] = 0x11;
    snap[8192 - 6000 + 16] = 0x11;
    var d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 2), d.marks);
    try std.testing.expectEqual(@as(usize, 5984), d.depth);
    try std.testing.expectEqual(@as(?usize, 1500), d.own);
    try std.testing.expectEqual(@as(usize, 2048), d.outer.?.size);
    snap[8192 - 4001] = 0x44;
    try std.testing.expectEqual(@as(?usize, 1500), snapshotDepth(&snap, 0xC7).own);
    snap[8192 - 4000] = 0x44;
    try std.testing.expectEqual(@as(?usize, 4000), snapshotDepth(&snap, 0xC7).own);
    // Deeper than the callee's clearing would have reached: the outer one's.
    snap[8192 - 7000] = 0x33;
    d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 7000), d.depth);
    try std.testing.expectEqual(@as(?usize, 7000), d.own);
    // Only marks and what the callee covers: nothing is the outer one's own.
    var inner_only: [8192]u8 = @splat(0xC7);
    put.mark(&inner_only, 2144, 2048);
    put.mark(&inner_only, 6000, 2000);
    inner_only[8192 - 5000] = 0x11;
    d = snapshotDepth(&inner_only, 0xC7);
    try std.testing.expectEqual(@as(?usize, 0), d.own);
    var buf: [512]u8 = undefined;
    var want: [512]u8 = undefined;
    try std.testing.expectEqualStrings(
        try std.mem.print(&want, "STACKDEPTH\tm\tx\t4904\t2048\t0.41\ttop=96\tmarks=2\town=0\t{s}\n" ++
            "STACKMARK\tm\tx\ttop=4000\tsize=2000\treach=6000\n" ++
            "STACKMARK\tm\tx\ttop=96\tsize=2048\treach=2144", .{@tagName(builtin.mode)}),
        formatDepth(&buf, "m", "x", &d),
    );
    inner_only[8192 - 1500] = 0x22;
    d = snapshotDepth(&inner_only, 0xC7);
    try std.testing.expect(std.mem.find(u8, formatDepth(&buf, "m", "x", &d), "\tmarks=2\town=1404\t") != null);
}

test "Mark: what a clearing has to cover is counted from where it would have begun" {
    // 2048 octets from 96 below the region top, the body down to 1000.
    const m: Mark = .{ .reach = 2144, .size = 2048 };
    try std.testing.expectEqual(@as(usize, 96), m.top());
    try std.testing.expectEqual(@as(i64, 96), m.begin());
    try std.testing.expectEqual(@as(usize, 904), m.need(1000));
    try std.testing.expectEqual(@as(usize, 1), m.need(97));
    // Nothing dirtied below its beginning.
    try std.testing.expectEqual(@as(usize, 0), m.need(96));
    try std.testing.expectEqual(@as(usize, 0), m.need(0));
    // A worker's task: the clearing would have begun 273 octets above the
    // region top, and has those to cover as well.
    const w: Mark = .{ .reach = 3823, .size = 4096 };
    try std.testing.expectEqual(@as(usize, 0), w.top());
    try std.testing.expectEqual(@as(i64, -273), w.begin());
    try std.testing.expectEqual(@as(usize, 1104), w.need(831));
}

test "snapshotDepth: of two clearings that would have begun above the region top, the outermost is the one that begins higher" {
    var snap: [16384]u8 = @splat(0xC7);
    const put = struct {
        fn mark(s: []u8, reach: usize, size: u64) void {
            std.mem.writeInt(u64, s[s.len - reach ..][0..8], burnoff.mark_magic, native_endian);
            std.mem.writeInt(u64, s[s.len - reach + 8 ..][0..8], size, native_endian);
        }
    };
    // The one of 4096 would have begun 273 octets above the region top, the one of 8192 ten: both tops are 0.
    put.mark(&snap, 3823, 4096);
    put.mark(&snap, 8182, 8192);
    snap[snap.len - 831] = 0x22;
    const d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 2), d.marks);
    try std.testing.expectEqual(@as(usize, 831), d.depth);
    try std.testing.expectEqual(@as(usize, 4096), d.outer.?.size);
    try std.testing.expectEqual(@as(usize, 1104), d.outer.?.need(d.depth));
}

test "snapshotDepth: the fill of undefined counts into the depth and not into data" {
    var snap: [4096]u8 = @splat(0xC7);
    // A buffer as a build with safety checks leaves it, from 3000 up to 1001, and one write of the call above it.
    @memset(snap[4096 - 3000 .. 4096 - 1000], 0xaa);
    snap[4096 - 900] = 0x5a;
    var d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(usize, 3000), d.depth);
    try std.testing.expectEqual(@as(?usize, 900), d.data);
    var buf: [256]u8 = undefined;
    try std.testing.expect(std.mem.find(u8, formatDepth(&buf, "m", "x", &d), "\tdata=900\t") != null);
    // One octet written at the buffer's lowest place: the two agree, and the line does not say it twice.
    snap[4096 - 3000] = 0x5a;
    d = snapshotDepth(&snap, 0xC7);
    try std.testing.expectEqual(@as(?usize, 3000), d.data);
    try std.testing.expect(std.mem.find(u8, formatDepth(&buf, "m", "x", &d), "data=") == null);
    // Nothing but the fill: there is no data, and that is said.
    var only: [4096]u8 = @splat(0xC7);
    @memset(only[4096 - 200 ..], 0xaa);
    d = snapshotDepth(&only, 0xC7);
    try std.testing.expectEqual(@as(usize, 200), d.depth);
    try std.testing.expectEqual(@as(?usize, 0), d.data);
    try std.testing.expect(std.mem.find(u8, formatDepth(&buf, "m", "x", &d), "\tdata=0\t") != null);
    // Counted from where the outermost clearing would have begun, as the depth is.
    std.mem.writeInt(u64, snap[4096 - 3500 ..][0..8], burnoff.mark_magic, native_endian);
    std.mem.writeInt(u64, snap[4096 - 3500 + 8 ..][0..8], 3400, native_endian);
    snap[4096 - 3000] = 0xaa;
    d = snapshotDepth(&snap, 0xC7);
    try std.testing.expect(std.mem.find(u8, formatDepth(&buf, "m", "x", &d), "\t2900\t3400\t1.17\ttop=100\tmarks=1\tdata=800\t") != null);
}

test "formatDepth: a report that does not fit its buffer says so at its end" {
    var d: Depth = .{ .depth = 1000, .marks = 2, .outer = .{ .reach = 2144, .size = 2048 } };
    d.list[0] = .{ .reach = 3512, .size = 512 };
    d.list[1] = d.outer.?;
    var short: [96]u8 = undefined;
    try std.testing.expect(std.mem.endsWith(u8, formatDepth(&short, "jwt", "x", &d), "\tCUT SHORT"));
    var whole: [1024]u8 = undefined;
    try std.testing.expect(std.mem.find(u8, formatDepth(&whole, "jwt", "x", &d), "CUT SHORT") == null);
}

test "formatDepth: one line for one clearing, a line per mark for several, dashes for none" {
    var buf: [1024]u8 = undefined;
    var d: Depth = .{ .depth = 1000, .marks = 1, .outer = .{ .reach = 2144, .size = 2048 } };
    d.list[0] = d.outer.?;
    const mode = @tagName(builtin.mode);
    var want: [1024]u8 = undefined;
    try std.testing.expectEqualStrings(
        try std.mem.print(&want, "STACKDEPTH\tjwt\tsign ES256\t904\t2048\t2.26\ttop=96\tmarks=1\t{s}", .{mode}),
        formatDepth(&buf, "jwt", "sign ES256", &d),
    );
    // Too small: the margin is under one, with its hundredths kept.
    d.depth = 2200;
    try std.testing.expect(std.mem.find(u8, formatDepth(&buf, "jwt", "x", &d), "\t2104\t2048\t0.97\t") != null);
    // Several clearings are said, each with where it lies.
    d.marks = 2;
    d.list[0] = .{ .reach = 3512, .size = 512 };
    d.list[1] = .{ .reach = 2144, .size = 2048 };
    try std.testing.expectEqualStrings(
        try std.mem.print(&want, "STACKDEPTH\tjwt\tx\t2104\t2048\t0.97\ttop=96\tmarks=2\t{s}\n" ++
            "STACKMARK\tjwt\tx\ttop=3000\tsize=512\treach=3512\n" ++
            "STACKMARK\tjwt\tx\ttop=96\tsize=2048\treach=2144", .{mode}),
        formatDepth(&buf, "jwt", "x", &d),
    );
    // No clearing at all, and a damaged mark.
    const none: Depth = .{ .depth = 77, .damaged = 1 };
    try std.testing.expectEqualStrings(
        try std.mem.print(&want, "STACKDEPTH\tm\t-\t77\t-\t-\ttop=-\tmarks=0\tdamaged=1\t{s}", .{mode}),
        formatDepth(&buf, "m", "-", &none),
    );
    // Nothing dirtied: no division by the depth, with a mark or without.
    const clean: Depth = .{};
    try std.testing.expect(std.mem.startsWith(u8, formatDepth(&buf, "m", "-", &clean), "STACKDEPTH\tm\t-\t0\t-\t-\t"));
    const mark_only: Depth = .{ .marks = 1, .outer = .{ .reach = 2144, .size = 2048 } };
    try std.testing.expect(std.mem.startsWith(u8, formatDepth(&buf, "m", "-", &mark_only), "STACKDEPTH\tm\t-\t0\t2048\t-\ttop=96\tmarks=1\t"));
    // Counted clearings: as many as marks is one line; one more is a lost
    // mark and the line of the mark that is there. A run of zeros is said.
    var counted: Depth = .{ .depth = 1000, .marks = 1, .calls = 1, .outer = .{ .reach = 2144, .size = 2048 } };
    counted.list[0] = counted.outer.?;
    try std.testing.expectEqualStrings(
        try std.mem.print(&want, "STACKDEPTH\tjwt\tx\t904\t2048\t2.26\ttop=96\tmarks=1\tcalls=1\t{s}", .{mode}),
        formatDepth(&buf, "jwt", "x", &counted),
    );
    counted.calls = 2;
    counted.zeros = 4096;
    counted.zeros_top = 64;
    try std.testing.expectEqualStrings(
        try std.mem.print(&want, "STACKDEPTH\tjwt\tx\t904\t2048\t2.26\ttop=96\tmarks=1\tcalls=2\tlost=1\tzeros=4096@64\t{s}\n" ++
            "STACKMARK\tjwt\tx\ttop=96\tsize=2048\treach=2144", .{mode}),
        formatDepth(&buf, "jwt", "x", &counted),
    );
    // A worker's task: the clearing would have begun above the region top.
    const worker: Depth = .{ .depth = 831, .marks = 1, .calls = 1, .outer = .{ .reach = 3823, .size = 4096 } };
    try std.testing.expectEqualStrings(
        try std.mem.print(&want, "STACKDEPTH\tm\tx (worker)\t1104\t4096\t3.71\ttop=-273\tmarks=1\tcalls=1\t{s}", .{mode}),
        formatDepth(&buf, "m", "x (worker)", &worker),
    );
}

test "programName: a test program is named after its module" {
    var buf: [512]u8 = undefined;
    const name = programName(&buf);
    try std.testing.expect(name.len != 0);
    try std.testing.expect(std.mem.findScalar(u8, name, '/') == null);
}

pub const Config = struct {
    /// Bytes of stack measured below the call's entry. Must exceed the
    /// deepest burn the probed entry points carry.
    window: usize = 256 * 1024,
    /// Distance between the probe's own frame and the region top.
    pad: usize = 2048,
    /// Needle window: any `w` consecutive bytes of a secret, 1..16. 16 by
    /// default; 8 serves a secret that is itself 8 bytes (a DES block, a
    /// 64-bit tag). A window is stored as an unsigned integer of `8 * w`
    /// bits. Chance of a false hit: a random `w`-byte window equals one of
    /// the needles at any given position with probability `n / 256^w`; a
    /// 256 KiB region has 2^18 positions, so for `w = 8` and a handful of
    /// needles that is about 2^18 * 2^3 / 2^64 = 2^-43 per run (for
    /// `w = 16` 2^-107). Below `w = 6` a hit is no longer evidence of a
    /// leak (2^21 / 2^48 per needle, and structured data is common), so it
    /// is refused at compile time.
    w: usize = 16,
    /// A window needs this many distinct bytes to be a needle (limb padding
    /// and zero runs are on every dead stack). Capped at `w`. At `w = 8` the
    /// default of 8 asks for 8 different bytes, which holds for 90% of random
    /// blocks (the rest are reported by `unprobed_secrets`); `.min_distinct =
    /// 6` admits 99.9% of them and still rejects zero runs, limb padding and
    /// counters (at most 4 or 5 distinct values in 8 bytes).
    min_distinct: usize = 8,
    max_windows: usize = 1 << 16,
    /// The shortest zero run taken for a burn (a zeroed local is not one;
    /// the smallest burn in the collection is 1 KiB).
    min_burn: usize = 512,
    /// Calls per measurement: residue that depends on timing or entropy
    /// shows up in some runs only.
    repeats: usize = 3,
    /// Print every call's numbers (sizes a burn), not only failures.
    verbose: bool = false,
};

pub const Report = struct {
    /// `Config.w`-byte needle windows found (one per run of overlapping windows).
    needle_hits: usize = 0,
    needle_shallowest: usize = 0,
    needle_deepest: usize = 0,
    /// Non-zero, non-paint bytes deeper than the burn's top.
    residue_bytes: usize = 0,
    residue_deepest: usize = 0,
    /// Depth of the longest zero run's top (the burn), 0 = no burn seen.
    burn_top: usize = 0,
    burn_len: usize = 0,
    /// How deep the call reached at all (first non-paint byte from below).
    dirty_depth: usize = 0,
    /// Non-empty secrets that gave no needle window: shorter than the window,
    /// or no window with enough distinct bytes. The needle check is blind to
    /// them; only the residue check still covers them.
    unprobed_secrets: usize = 0,

    fn add(self: *Report, o: Report) void {
        self.needle_hits += o.needle_hits;
        if (o.needle_hits != 0) {
            if (self.needle_shallowest == 0 or o.needle_shallowest < self.needle_shallowest) self.needle_shallowest = o.needle_shallowest;
            self.needle_deepest = @max(self.needle_deepest, o.needle_deepest);
        }
        self.residue_bytes += o.residue_bytes;
        self.residue_deepest = @max(self.residue_deepest, o.residue_deepest);
        self.dirty_depth = @max(self.dirty_depth, o.dirty_depth);
        if (o.burn_len > self.burn_len) {
            self.burn_len = o.burn_len;
            self.burn_top = o.burn_top;
        }
    }
};

pub const Expect = struct {
    /// The entry point burns (a zero run must exist). `false` for a call
    /// that needs no burn and is probed for needles only.
    burn: bool = true,
    /// Residue fails the probe. `false` for a call whose frames below its
    /// burns may hold only public data by design — a server's handshake
    /// that verified a peer's certificate chain and signature in unburned
    /// steps — so only the needles (the secrets) are checked.
    residue: bool = true,
    /// No report on stderr when the probe fails: for a positive control that
    /// is expected to fail (a lane treats stderr from a passing test as a
    /// failure).
    quiet: bool = false,
    /// Do not say that a secret gave no needle window: for a probe called
    /// many times whose secrets are zeros until they are there.
    blind_ok: bool = false,
};

/// Where in `secrets` the octets at `at` come from, and how many of them
/// agree; null when fewer than `w` do.
fn originOf(snapshot: []const u8, at: usize, secrets: []const []const u8, w: usize) ?struct { secret: usize, from: usize, len: usize } {
    if (snapshot.len - at < w) return null;
    for (secrets, 0..) |s, k| {
        const from = std.mem.find(u8, s, snapshot[at..][0..w]) orelse continue;
        var n = w;
        while (from + n < s.len and at + n < snapshot.len and s[from + n] == snapshot[at + n]) n += 1;
        return .{ .secret = k, .from = from, .len = n };
    }
    return null;
}

test "originOf: the secret, its octets and their number" {
    const secrets = [_][]const u8{ "0123456789abcdef", "ghijklmnopqrstuvwxyz" };
    const snapshot = "....klmnopqr....";
    const h = originOf(snapshot, 4, &secrets, 4).?;
    try std.testing.expectEqual(@as(usize, 1), h.secret);
    try std.testing.expectEqual(@as(usize, 4), h.from);
    try std.testing.expectEqual(@as(usize, 8), h.len);
    try std.testing.expect(originOf(snapshot, 3, &secrets, 4) == null);
    try std.testing.expect(originOf(snapshot, 9, &secrets, 4) == null); // three octets are too few
    try std.testing.expect(originOf(snapshot, 13, &secrets, 4) == null); // the end of the snapshot
}

/// The residue rule alone, over a snapshot another probe took: `snapshot[0]`
/// is the DEEPEST byte of the measured region and the last byte its top, the
/// region was painted with `paint` before the call. Finds the longest zero
/// run of at least `min_burn` bytes (the burn) and counts the bytes deeper
/// than its top that are neither zero nor paint — frames the burn did not
/// reach. Of two runs of the same length the deeper one is the burn (the
/// less strict reading: a zeroed local above a burn is not taken for it).
/// No run that long: no burn, nothing judged (`burn_len == 0`).
/// Depths are bytes below the region top. For the hand-written probes that
/// keep their own region and needle model (2026-11-23): they hand their
/// snapshot here instead of re-running a call, so stateful calls (a
/// protocol round that cannot run twice) are covered too.
///
/// In a build with the clearings off (`clearing_off`) nothing is judged: the
/// depth line is printed, under the probe name `-` because this function is
/// not told one (`residueOfCall` is), and the report holds the depth alone,
/// so a caller that asks for a clearing says "none" under its own label right
/// after the line.
pub fn residueOf(snapshot: []const u8, paint: u8, min_burn: usize) Report {
    return residueOfCall("-", snapshot, paint, min_burn);
}

/// `residueOf` for a probe that can name the call its snapshot is of: the
/// same report, and in a build with the clearings off the depth line carries
/// `label`. The clearings are not counted here (no `calls=`): the probe that
/// took the snapshot ran its set-up between two of these calls.
pub fn residueOfCall(label: []const u8, snapshot: []const u8, paint: u8, min_burn: usize) Report {
    if (clearing_off) {
        const d = snapshotDepth(snapshot, paint);
        sayDepth(label, &d);
        return .{ .dirty_depth = d.depth };
    }
    return residueRule(snapshot, paint, min_burn);
}

/// `residueOf` in every build: the engine's own controls clear with routines
/// of their own, which no build switches off, and are judged by this.
fn residueRule(snapshot: []const u8, paint: u8, min_burn: usize) Report {
    var r: Report = .{};
    const len = snapshot.len;
    var lo: usize = 0;
    while (lo < len and snapshot[lo] == paint) : (lo += 1) {}
    r.dirty_depth = len - lo;
    var best_start: usize = len;
    var best_len: usize = 0;
    var i: usize = lo;
    while (i < len) {
        if (snapshot[i] != 0) {
            i += 1;
            continue;
        }
        const s = i;
        while (i < len and snapshot[i] == 0) : (i += 1) {}
        if (i - s > best_len) {
            best_len = i - s;
            best_start = s;
        }
    }
    if (best_len >= min_burn) {
        r.burn_len = best_len;
        r.burn_top = len - (best_start + best_len);
        const top = best_start + best_len;
        for (snapshot[lo..top], lo..) |b, j| {
            if (b != 0 and b != paint) {
                r.residue_bytes += 1;
                r.residue_deepest = @max(r.residue_deepest, len - j);
            }
        }
    }
    return r;
}

test "residueOf: residue below the burn counts, above it does not, no burn judges nothing" {
    // index 0 = deepest. paint 0xC7.
    var snap: [64]u8 = @splat(0xC7);
    // a frame deep below the burn, the burn, a frame above it
    snap[8] = 0x11;
    @memset(snap[16..40], 0);
    snap[50] = 0x22;
    const r = residueOf(&snap, 0xC7, 16);
    try std.testing.expectEqual(@as(usize, 24), r.burn_len);
    try std.testing.expectEqual(@as(usize, 24), r.burn_top);
    try std.testing.expectEqual(@as(usize, 1), r.residue_bytes);
    try std.testing.expectEqual(@as(usize, 56), r.residue_deepest);
    try std.testing.expectEqual(@as(usize, 56), r.dirty_depth);
    const none = residueOf(&snap, 0xC7, 32);
    try std.testing.expectEqual(@as(usize, 0), none.burn_len);
    try std.testing.expectEqual(@as(usize, 0), none.residue_bytes);
}

test "residueOf: a run of exactly min_burn is a burn; the longest run wins, the deeper on a tie" {
    // Mutation 2026-11-28 (delta): `>=` to `>` on min_burn, and the run
    // choice (`>` to `>=`, any later run) passed the test above, which has
    // a single zero run.
    var snap: [64]u8 = @splat(0xC7);
    snap[2] = 0x11; // residue under both runs
    @memset(snap[8..24], 0); // deeper run, 16 bytes
    snap[30] = 0x22; // between the runs
    @memset(snap[40..48], 0); // shallower run, 8 bytes
    const exact = residueOf(&snap, 0xC7, 16);
    try std.testing.expectEqual(@as(usize, 16), exact.burn_len);
    try std.testing.expectEqual(@as(usize, 40), exact.burn_top);
    try std.testing.expectEqual(@as(usize, 1), exact.residue_bytes);
    // a shorter run above does not displace the longer one below it
    const longest = residueOf(&snap, 0xC7, 4);
    try std.testing.expectEqual(@as(usize, 16), longest.burn_len);
    try std.testing.expectEqual(@as(usize, 1), longest.residue_bytes);
    // two runs of 16: the deeper one is the burn, the byte between them is
    // not residue
    @memset(snap[40..56], 0);
    const tie = residueOf(&snap, 0xC7, 16);
    try std.testing.expectEqual(@as(usize, 40), tie.burn_top);
    try std.testing.expectEqual(@as(usize, 1), tie.residue_bytes);
}

pub fn Probe(comptime cfg: Config) type {
    return struct {
        const Self = @This();
        const WINDOW = cfg.window;
        const PAD = cfg.pad;
        const W = cfg.w;
        comptime {
            if (W < 6 or W > 16) @compileError("stackprobe: Config.w must be 6..16");
        }
        /// One needle window as an integer (`u128` for the default w = 16).
        const Win = @Int(.unsigned, 8 * W);
        const MIN_DISTINCT = @min(cfg.min_distinct, W);
        const PAINT: u8 = 0xC7;

        var region_lo: usize = 0;
        var snap: [WINDOW]u8 = undefined;

        // ── needles ───────────────────────────────────────────────────────

        var win: [cfg.max_windows]Win = undefined;
        var n_win: usize = 0;
        var overflow: bool = false;

        fn resetNeedles() void {
            n_win = 0;
            overflow = false;
        }

        fn addImage(image: []const u8) void {
            var i: usize = 0;
            while (i + W <= image.len) : (i += 1) {
                const s = image[i..][0..W];
                if (distinct(s) < MIN_DISTINCT) continue;
                if (n_win == cfg.max_windows) {
                    overflow = true;
                    return;
                }
                win[n_win] = std.mem.readInt(Win, s, .little);
                n_win += 1;
            }
        }

        fn distinct(s: *const [W]u8) usize {
            var seen: [256]bool = @splat(false);
            var c: usize = 0;
            for (s) |b| {
                if (!seen[b]) c += 1;
                seen[b] = true;
            }
            return c;
        }

        fn sortNeedles() void {
            std.mem.sort(Win, win[0..n_win], {}, std.sort.asc(Win));
        }

        fn isNeedle(v: Win) bool {
            var lo: usize = 0;
            var hi: usize = n_win;
            while (lo < hi) {
                const mid = (lo + hi) / 2;
                if (win[mid] < v) lo = mid + 1 else hi = mid;
            }
            return lo < n_win and win[lo] == v;
        }

        // ── the region ────────────────────────────────────────────────────

        noinline fn stackHere() usize {
            var x: u8 = 0;
            std.mem.doNotOptimizeAway(&x);
            return @intFromPtr(&x);
        }

        noinline fn paint() void {
            const p: [*]volatile u8 = @ptrFromInt(region_lo);
            for (0..WINDOW) |i| p[i] = PAINT;
        }

        noinline fn shim(call: *const fn () void) void {
            var pad: [PAD]u8 = undefined;
            std.mem.doNotOptimizeAway(&pad);
            call();
            std.mem.doNotOptimizeAway(&pad);
        }

        noinline fn snapshot() void {
            const p: [*]const volatile u8 = @ptrFromInt(region_lo);
            for (&snap, 0..) |*d, i| d.* = p[i];
        }

        /// The callee-saved registers still hold the TEST's values (needles it
        /// just computed); the call's prologue spills them into its frame.
        inline fn scrubCalleeSaved() void {
            if (builtin.cpu.arch == .x86_64) asm volatile (
                \\xorl %%ebx, %%ebx
                \\xorl %%r12d, %%r12d
                \\xorl %%r13d, %%r13d
                \\xorl %%r14d, %%r14d
                \\xorl %%r15d, %%r15d
                ::: .{ .rbx = true, .r12 = true, .r13 = true, .r14 = true, .r15 = true });
        }

        /// `inline`: as a frame of its own it ran the call deeper than the
        /// region top `run` computed.
        inline fn measureOnce(call: *const fn () void) void {
            scrubCalleeSaved();
            paint();
            shim(call);
            snapshot();
        }

        /// Depth below the region top of snapshot index `i`.
        inline fn depthOf(i: usize) usize {
            return WINDOW - i;
        }

        fn analyse() Report {
            var r: Report = .{};
            // dirty depth: lowest index that is not paint
            var lo: usize = 0;
            while (lo < WINDOW and snap[lo] == PAINT) : (lo += 1) {}
            r.dirty_depth = WINDOW - lo;

            const res = residueRule(&snap, PAINT, cfg.min_burn);
            r.burn_len = res.burn_len;
            r.burn_top = res.burn_top;
            r.residue_bytes = res.residue_bytes;
            r.residue_deepest = res.residue_deepest;

            // needles
            var skip_until: usize = 0;
            var k: usize = 0;
            while (k + W <= WINDOW) : (k += 1) {
                if (k < skip_until) continue;
                if (isNeedle(std.mem.readInt(Win, snap[k..][0..W], .little))) {
                    r.needle_hits += 1;
                    const d = depthOf(k);
                    if (r.needle_shallowest == 0 or d < r.needle_shallowest) r.needle_shallowest = d;
                    r.needle_deepest = @max(r.needle_deepest, d);
                    skip_until = k + W;
                }
            }
            return r;
        }

        /// Which octets of which secret the snapshot holds and how deep, so
        /// that a red run says it, also where nobody can repeat it. The
        /// first 8 of them.
        fn sayNeedles(label: []const u8, secrets: []const []const u8) void {
            var said: usize = 0;
            var i: usize = 0;
            while (i + W <= WINDOW and said < 8) {
                // The table first: `originOf` searches every secret, and asked
                // at each octet of a large window with a secret of some KiB it
                // took minutes (tls13's hybrid key exchange, 2026-12-29).
                const h = if (isNeedle(std.mem.readInt(Win, snap[i..][0..W], .little))) originOf(&snap, i, secrets, W) else null;
                if (h == null) {
                    i += 1;
                    continue;
                }
                std.debug.print("    STACKPROBE {s}: {d} B deep: octets {d}..{d} of secret {d} ({d} B)\n", .{ label, depthOf(i), h.?.from, h.?.from + h.?.len, h.?.secret, secrets[h.?.secret].len });
                said += 1;
                i += h.?.len;
            }
        }

        // ── controls ──────────────────────────────────────────────────────

        var leak_src: [64]u8 = undefined;

        noinline fn callInnocent() void {
            var out: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash("public", &out, .{});
            std.mem.doNotOptimizeAway(&out);
        }

        noinline fn callLeaky() void {
            var local: [512]u8 = undefined;
            @memset(&local, 0);
            local[100..][0..leak_src.len].* = leak_src;
            std.mem.doNotOptimizeAway(&local);
        }

        noinline fn deepBody() void {
            var local: [4096]u8 = undefined;
            for (&local, 0..) |*b, j| b.* = @truncate(j *% 131 +% 7);
            std.mem.doNotOptimizeAway(&local);
        }

        noinline fn shortBurn() void {
            var buf: [1024]u8 = undefined;
            const p: [*]volatile u8 = &buf;
            for (0..buf.len) |j| p[j] = 0;
        }

        noinline fn longBurn() void {
            var buf: [8192]u8 = undefined;
            const p: [*]volatile u8 = &buf;
            for (0..buf.len) |j| p[j] = 0;
        }

        /// A 4 KiB body under a 1 KiB burn: must report residue.
        noinline fn callUnderBurned() void {
            deepBody();
            shortBurn();
        }

        /// The same body under an 8 KiB burn: must report none.
        noinline fn callBurned() void {
            deepBody();
            longBurn();
        }

        fn controls() !void {
            var seed: [8]u8 = undefined;
            std.mem.writeInt(u64, &seed, @intCast(stackHere()), .little);
            std.crypto.hash.sha2.Sha512.hash(&seed, &leak_src, .{});
            resetNeedles();
            addImage(&leak_src);
            sortNeedles();
            measureOnce(callInnocent);
            const neg = analyse();
            measureOnce(callLeaky);
            const pos = analyse();
            measureOnce(callUnderBurned);
            const under = analyse();
            measureOnce(callBurned);
            const burned = analyse();
            if (neg.needle_hits != 0 or pos.needle_hits == 0 or under.residue_bytes == 0 or
                burned.residue_bytes != 0 or burned.burn_top == 0)
            {
                std.debug.print(
                    "\n=== STACKPROBE controls FAILED ({t}): neg hits {d} (want 0), pos hits {d} (want >0), " ++
                        "short-burn residue {d} (want >0), long-burn residue {d} (want 0, burn top {d})\n",
                    .{ builtin.mode, neg.needle_hits, pos.needle_hits, under.residue_bytes, burned.residue_bytes, burned.burn_top },
                );
                return error.ProbeControlFailed;
            }
        }

        // ── the probe ─────────────────────────────────────────────────────

        /// Measure `f(args...)` and fail on residue or a needle.
        ///
        /// `secrets`: the secret inputs and the `out` buffers that receive a
        /// secret, as byte slices. Read AFTER the call (an output exists only
        /// then), so pass slices of storage the call writes into.
        /// `args` are stored in static memory and the call reads them from
        /// there: pass secrets by pointer, as the API takes them.
        pub fn run(
            comptime label: []const u8,
            comptime f: anytype,
            args: std.meta.ArgsTuple(@TypeOf(f)),
            secrets: []const []const u8,
            expect: Expect,
        ) !Report {
            const Args = @TypeOf(args);
            const Call = struct {
                var a: Args = undefined;
                noinline fn call() void {
                    const r = @call(.never_inline, f, a);
                    switch (@typeInfo(@TypeOf(r))) {
                        .error_union => if (r) |v| std.mem.doNotOptimizeAway(&v) else |_| {},
                        else => std.mem.doNotOptimizeAway(&r),
                    }
                }
            };
            Call.a = args;

            const region_hi = stackHere() - PAD;
            region_lo = region_hi - WINDOW;
            // ReleaseSafe is reached only with the clearings off, for the
            // depth: the controls say what they find there and stop nothing.
            controls() catch |err| if (!(clearing_off and builtin.mode == .safe)) return err;

            var total: Report = .{};
            var off: Depth = .{};
            for (0..cfg.repeats) |_| {
                if (clearing_calls) |c| c.* = 0;
                measureOnce(Call.call);
                if (clearing_off) {
                    var d = snapshotDepth(&snap, PAINT);
                    d.calls = clearing_calls.?.*;
                    if (d.depth >= off.depth) off = d;
                }
                resetNeedles();
                var unprobed: usize = 0;
                for (secrets) |s| {
                    const before = n_win;
                    addImage(s);
                    if (s.len != 0 and n_win == before and !overflow) unprobed += 1;
                }
                sortNeedles();
                const r = analyse();
                if (r.needle_hits != 0 and !expect.quiet and !clearing_off) sayNeedles(label, secrets);
                total.add(r);
                total.unprobed_secrets = unprobed;
            }
            // The clearings are off: every secret is still there and no
            // clearing is, by construction. The depth is the answer.
            if (clearing_off) {
                sayDepth(label, &off);
                return total;
            }
            // Not an error (yet): 287 files call `run`, and which of them pass
            // a short or low-entropy secret is unmeasured. A silent pass of
            // the needle check is the defect; saying so is the first step.
            if (total.unprobed_secrets != 0 and !expect.quiet and !expect.blind_ok)
                std.debug.print("STACKPROBE {s}: {d} secret(s) too short or too uniform for a {d}-byte needle window; the needle check cannot see them\n", .{ label, total.unprobed_secrets, W });
            if (overflow) {
                if (!expect.quiet) std.debug.print("\n=== STACKPROBE {s}: more than {d} needle windows — raise max_windows\n", .{ label, cfg.max_windows });
                return error.TooManyNeedles;
            }
            const no_burn = expect.burn and total.burn_top == 0;
            const bad = total.needle_hits != 0 or (expect.residue and total.residue_bytes != 0) or no_burn;
            if (cfg.verbose or (bad and !expect.quiet)) {
                std.debug.print(
                    "\n=== STACKPROBE {s} ({t}): needles {d} ({d} windows, {d}..{d} B deep), residue {d} B (to {d} B), " ++
                        "burn {d} B from {d} B, dirty {d} B ===\n",
                    .{ label, builtin.mode, total.needle_hits, n_win, total.needle_shallowest, total.needle_deepest, total.residue_bytes, total.residue_deepest, total.burn_len, total.burn_top, total.dirty_depth },
                );
                if (no_burn) std.debug.print("    no zero run: the entry point does not burn\n", .{});
                if (total.residue_bytes != 0) std.debug.print("    the body reached {d} B below the region top; the burn ends at {d} B\n", .{ total.residue_deepest, total.burn_top + total.burn_len });
            }
            if (bad) return error.DeadStackResidue;
            return total;
        }

        // ── a worker thread's stack ───────────────────────────────────────

        /// Wait until `threaded`'s worker has returned from its last task:
        /// it drops `busy_count` only after the task's future/group has been
        /// signalled, so an `await` can return while the worker still counts
        /// as busy, and a `concurrent` call in that gap fails with
        /// `ConcurrencyUnavailable` under a limit of 1. Reads a field of
        /// `std.Io.Threaded` (stable since 0.16; a rename breaks the build,
        /// not the probe's verdict).
        fn settle(threaded: *std.Io.Threaded) void {
            while (@atomicLoad(usize, &threaded.busy_count, .acquire) != 0) std.Thread.yield() catch {};
        }

        /// Run `task` as a `concurrent` task of `io` (on the single worker)
        /// and wait for it.
        fn onWorker(threaded: *std.Io.Threaded, comptime task: fn () void) !void {
            settle(threaded);
            const io = threaded.io();
            var group: std.Io.Group = .init;
            group.concurrent(io, task, .{}) catch return error.WorkerUnavailable;
            group.await(io) catch {};
            settle(threaded);
        }

        var worker_id: std.Thread.Id = 0;
        var worker_failed: bool = false;

        /// The entry point's task starts at the depth of our tasks, not
        /// `PAD` below them (no `shim` here: the call is not ours to run), so
        /// a `PAD`-deep gap would hide the top of its frames and of its burn.
        /// `WORKER_PAD` only clears `paint`'s and `snapshot`'s own frames,
        /// which sit at `stackHere`'s depth (all three are callees of a task
        /// of ours) and are a few dozen bytes each.
        const WORKER_PAD = 256;
        fn workerRegion() void {
            worker_id = std.Thread.getCurrentId();
            const region_hi = stackHere() - WORKER_PAD;
            region_lo = region_hi - WINDOW;
        }
        fn workerPaint() void {
            if (std.Thread.getCurrentId() != worker_id) worker_failed = true;
            paint();
        }
        fn workerSnapshot() void {
            if (std.Thread.getCurrentId() != worker_id) worker_failed = true;
            snapshot();
        }

        var ctl: enum { innocent, leaky, under, burned } = .innocent;
        fn workerControl() void {
            if (std.Thread.getCurrentId() != worker_id) worker_failed = true;
            measureOnce(switch (ctl) {
                .innocent => callInnocent,
                .leaky => callLeaky,
                .under => callUnderBurned,
                .burned => callBurned,
            });
        }

        fn workerControls(threaded: *std.Io.Threaded) !void {
            var seed: [8]u8 = undefined;
            std.mem.writeInt(u64, &seed, @intCast(region_lo), .little);
            std.crypto.hash.sha2.Sha512.hash(&seed, &leak_src, .{});
            resetNeedles();
            addImage(&leak_src);
            sortNeedles();
            var res: [4]Report = undefined;
            for (&res, [_]@TypeOf(ctl){ .innocent, .leaky, .under, .burned }) |*r, c| {
                ctl = c;
                try onWorker(threaded, workerControl);
                r.* = analyse();
            }
            const neg, const pos, const under, const burned = res;
            if (neg.needle_hits != 0 or pos.needle_hits == 0 or under.residue_bytes == 0 or
                burned.residue_bytes != 0 or burned.burn_top == 0)
            {
                std.debug.print(
                    "\n=== STACKPROBE worker controls FAILED ({t}): neg hits {d} (want 0), pos hits {d} (want >0), " ++
                        "short-burn residue {d} (want >0), long-burn residue {d} (want 0, burn top {d})\n",
                    .{ builtin.mode, neg.needle_hits, pos.needle_hits, under.residue_bytes, burned.residue_bytes, burned.burn_top },
                );
                return error.ProbeControlFailed;
            }
        }

        /// `run` for the frames a call leaves on a WORKER thread's stack: the
        /// tasks an entry point starts with `io.concurrent` /
        /// `Group.concurrent` and that wipe their own stack (`run` sees only
        /// the calling thread's). `threaded` must be an `std.Io.Threaded`
        /// initialised with `.concurrent_limit = .limited(1)`: it then never
        /// has more than one worker thread, so the region painted from a task
        /// of ours is the stack the entry point's task runs on, at the same
        /// depth (both start from the worker loop). `f(args...)` runs on the
        /// calling thread and must hand its concurrent work to `threaded.io()`.
        ///
        /// Fails with `error.WorkerDidNotRun` when the region stays painted:
        /// the call did not reach the worker (it fell back to the caller, or
        /// its task found no work), so nothing was measured. Make the call's
        /// work large enough that the worker always takes a share.
        pub fn runWorker(
            comptime label: []const u8,
            threaded: *std.Io.Threaded,
            comptime f: anytype,
            args: std.meta.ArgsTuple(@TypeOf(f)),
            secrets: []const []const u8,
            expect: Expect,
        ) !Report {
            std.debug.assert(threaded.concurrent_limit == Io.Limit.limited(1));
            const Args = @TypeOf(args);
            const Call = struct {
                var a: Args = undefined;
                noinline fn call() void {
                    const r = @call(.never_inline, f, a);
                    switch (@typeInfo(@TypeOf(r))) {
                        .error_union => if (r) |v| std.mem.doNotOptimizeAway(&v) else |_| {},
                        else => std.mem.doNotOptimizeAway(&r),
                    }
                }
            };
            Call.a = args;
            worker_failed = false;

            try onWorker(threaded, workerRegion);
            try workerControls(threaded);

            // The worker's own loop dirties the top of the region between two
            // tasks (it waits in `condWait` at the depth our tasks run at):
            // the depth an idle gap reaches is the floor a call must go below.
            try onWorker(threaded, workerPaint);
            try onWorker(threaded, workerSnapshot);
            const idle_depth = blk: {
                var lo: usize = 0;
                while (lo < WINDOW and snap[lo] == PAINT) : (lo += 1) {}
                break :blk WINDOW - lo;
            };

            var total: Report = .{};
            var off: Depth = .{};
            for (0..cfg.repeats) |_| {
                try onWorker(threaded, workerPaint);
                settle(threaded);
                if (clearing_calls) |c| c.* = 0;
                Call.call();
                settle(threaded);
                try onWorker(threaded, workerSnapshot);
                if (clearing_off) {
                    var d = snapshotDepth(&snap, PAINT);
                    d.calls = clearing_calls.?.*;
                    if (d.depth >= off.depth) off = d;
                }
                resetNeedles();
                for (secrets) |s| addImage(s);
                sortNeedles();
                const r = analyse();
                if (r.dirty_depth <= idle_depth) {
                    if (!expect.quiet) std.debug.print("\n=== STACKPROBE {s} ({t}): the worker's stack was dirtied only as deep as an idle gap ({d} B): the call ran nothing on the worker ===\n", .{ label, builtin.mode, idle_depth });
                    return error.WorkerDidNotRun;
                }
                if (r.needle_hits != 0 and !expect.quiet and !clearing_off) sayNeedles(label, secrets);
                total.add(r);
            }
            if (worker_failed) return error.WorkerChanged;
            if (clearing_off) {
                sayDepth(label ++ " (worker)", &off);
                return total;
            }
            if (overflow) {
                if (!expect.quiet) std.debug.print("\n=== STACKPROBE {s}: more than {d} needle windows — raise max_windows\n", .{ label, cfg.max_windows });
                return error.TooManyNeedles;
            }
            // `burn_len`, not `run`'s `burn_top`: with no `shim` gap the
            // task's burn may start right at the region top (`burn_top` 0),
            // as `burn.run` wrappers do. Where the worker loop re-dirties
            // the top after the task (x86_64: `idle_depth` bytes, before
            // `workerSnapshot` runs) `burn_top` is never 0 and the two tests
            // agree; a burn is then seen only below that depth.
            const no_burn = expect.burn and total.burn_len == 0;
            const bad = total.needle_hits != 0 or (expect.residue and total.residue_bytes != 0) or no_burn;
            if (cfg.verbose or (bad and !expect.quiet)) {
                std.debug.print(
                    "\n=== STACKPROBE {s} (worker, {t}): needles {d} ({d} windows, {d}..{d} B deep), residue {d} B (to {d} B), " ++
                        "burn {d} B from {d} B, dirty {d} B ===\n",
                    .{ label, builtin.mode, total.needle_hits, n_win, total.needle_shallowest, total.needle_deepest, total.residue_bytes, total.residue_deepest, total.burn_len, total.burn_top, total.dirty_depth },
                );
                if (no_burn) std.debug.print("    no zero run: the worker's task does not burn\n", .{});
                if (total.residue_bytes != 0) std.debug.print("    the task reached {d} B below the region top; the burn ends at {d} B\n", .{ total.residue_deepest, total.burn_top + total.burn_len });
            }
            if (bad) return error.DeadStackResidue;
            return total;
        }
    };
}

const Io = std.Io;

// ── self-test: the engine against hand-made entry points ─────────────────

const T = Probe(.{ .window = 64 * 1024 });

var t_secret: [48]u8 = undefined;
var t_out: [32]u8 = undefined;

fn burnStack(comptime n: usize) void {
    const S = struct {
        noinline fn stack() void {
            const V = @Vector(2, u64);
            var buf: [n / @sizeOf(V)]V align(16) = undefined;
            const p: [*]align(16) volatile V = &buf;
            for (0..buf.len) |i| p[i] = @splat(0);
        }
    };
    S.stack();
}

noinline fn derive(secret: *const [48]u8, out: *[32]u8) void {
    var tmp: [512]u8 = undefined;
    for (&tmp, 0..) |*b, i| b.* = secret[i % 48] ^ @as(u8, @truncate(i));
    std.crypto.hash.sha2.Sha256.hash(&tmp, out, .{});
    std.mem.doNotOptimizeAway(&tmp);
}

fn goodEntry(secret: *const [48]u8, out: *[32]u8) void {
    @call(.never_inline, derive, .{ secret, out });
    burnStack(4096);
}

fn unburnedEntry(secret: *const [48]u8, out: *[32]u8) void {
    @call(.never_inline, derive, .{ secret, out });
}

test "stackprobe: a secret too short for a needle window is counted, not silently passed" {
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe short", &t_secret, .{});
    const r = try T.run("short secret", goodEntry, .{ &t_secret, &t_out }, &.{ t_secret[0..8], &t_out }, .{ .quiet = true });
    try std.testing.expectEqual(@as(usize, 1), r.unprobed_secrets);
    const full = try T.run("full secret", goodEntry, .{ &t_secret, &t_out }, &.{ &t_secret, &t_out }, .{ .quiet = true });
    try std.testing.expectEqual(@as(usize, 0), full.unprobed_secrets);
}

test "stackprobe: a burned entry is clean, an unburned one is caught" {
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe", &t_secret, .{});
    _ = try T.run("good", goodEntry, .{ &t_secret, &t_out }, &.{ &t_secret, &t_out }, .{});
    try std.testing.expectError(error.DeadStackResidue, T.run("unburned (expected to fail)", unburnedEntry, .{ &t_secret, &t_out }, &.{ &t_secret, &t_out }, .{ .quiet = true }));
}

noinline fn publicDeepBody() void {
    var local: [4096]u8 = undefined;
    for (&local, 0..) |*b, j| b.* = @truncate(j *% 151 +% 3);
    std.mem.doNotOptimizeAway(&local);
}

fn shortBurnedEntry(secret: *const [48]u8, out: *[32]u8) void {
    _ = secret;
    _ = out;
    publicDeepBody();
    burnStack(512);
}

test "stackprobe: residue under a too-short burn fails on its own (no needle, a burn present)" {
    // Mutation: dropping the residue term from the verdict passed
    // every other test — the unburned entry above fails on "no burn" anyway.
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe residue", &t_secret, .{});
    try std.testing.expectError(error.DeadStackResidue, T.run("short burn (expected to fail)", shortBurnedEntry, .{ &t_secret, &t_out }, &.{&t_secret}, .{ .quiet = true }));
}

noinline fn leakSecret(secret: *const [48]u8) void {
    var local: [512]u8 = @splat(0);
    local[64..][0..48].* = secret.*;
    std.mem.doNotOptimizeAway(&local);
}

/// Public octets written only at the deep end of a frame below the burn,
/// so the burn's zero run above them stays whole.
noinline fn publicDeepTail() void {
    var local: [6144]u8 = undefined;
    for (local[0..256], 0..) |*b, j| b.* = @truncate(j *% 151 +% 3);
    std.mem.doNotOptimizeAway(&local);
}

fn publicResidueEntry(secret: *const [48]u8, out: *[32]u8) void {
    goodEntry(secret, out);
    publicDeepTail(); // public frames after the burn
}

fn leakAfterBurnEntry(secret: *const [48]u8, out: *[32]u8) void {
    goodEntry(secret, out);
    leakSecret(secret);
}

test "stackprobe: `residue = false` lets public residue pass, never a needle" {
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe public", &t_secret, .{});
    try std.testing.expectError(error.DeadStackResidue, T.run("public residue (expected to fail)", publicResidueEntry, .{ &t_secret, &t_out }, &.{ &t_secret, &t_out }, .{ .quiet = true }));
    _ = try T.run("public residue allowed", publicResidueEntry, .{ &t_secret, &t_out }, &.{ &t_secret, &t_out }, .{ .residue = false });
    try std.testing.expectError(error.DeadStackResidue, T.run("secret after the burn (expected to fail)", leakAfterBurnEntry, .{ &t_secret, &t_out }, &.{ &t_secret, &t_out }, .{ .residue = false, .quiet = true }));
}

fn taskGood() void {
    goodEntry(&t_secret, &t_out);
}
fn taskUnburned() void {
    unburnedEntry(&t_secret, &t_out);
}
fn spawnAndAwait(io: std.Io, comptime task: fn () void) void {
    var g: std.Io.Group = .init;
    g.concurrent(io, task, .{}) catch return;
    g.await(io) catch {};
}
fn entrySpawnsGood(io: std.Io) void {
    spawnAndAwait(io, taskGood);
}
fn entrySpawnsUnburned(io: std.Io) void {
    spawnAndAwait(io, taskUnburned);
}
fn entryStaysHome(io: std.Io) void {
    _ = io;
    goodEntry(&t_secret, &t_out);
}

test "stackprobe: runWorker measures the stack of the task an entry point starts" {
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe worker", &t_secret, .{});
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    const io = threaded.io();
    const r = try T.runWorker("worker task burns", &threaded, entrySpawnsGood, .{io}, &.{ &t_secret, &t_out }, .{});
    // The task's 4 KiB burn is seen inside the region, under its callers' frames
    // (measured: 3368 B of zeros from 455 B deep), not cut off at the region top.
    try std.testing.expect(r.burn_top != 0 and r.burn_len >= 2048);
    try std.testing.expectError(error.DeadStackResidue, T.runWorker("worker task unburned (expected to fail)", &threaded, entrySpawnsUnburned, .{io}, &.{ &t_secret, &t_out }, .{ .quiet = true }));
    // Work done on the calling thread only: nothing measured is not a pass.
    try std.testing.expectError(error.WorkerDidNotRun, T.runWorker("no task (expected to fail)", &threaded, entryStaysHome, .{io}, &.{ &t_secret, &t_out }, .{ .quiet = true }));
}

/// A 4 KiB public body under a 2 KiB burn: a burn present, residue under
/// it. Not 1 KiB: the worker loop re-dirties the region's top few hundred
/// bytes after the task (`idle_depth`, 439 B measured on x86_64), and what
/// is left of a 1 KiB zero run is shorter than `min_burn`.
fn taskShortBurned() void {
    publicDeepBody();
    burnStack(2048);
}
fn taskLeakAfterBurn() void {
    leakAfterBurnEntry(&t_secret, &t_out);
}
fn taskPublic() void {
    publicDeepBody();
}
/// A burn that starts at the task's own frame, as a `burn.run` wrapper's
/// does: its zero run reaches the region top (`burn_top` 0).
fn taskBurnFromTop() void {
    burnStack(8192);
}
fn entrySpawnsShortBurned(io: std.Io) void {
    spawnAndAwait(io, taskShortBurned);
}
fn entrySpawnsLeakAfterBurn(io: std.Io) void {
    spawnAndAwait(io, taskLeakAfterBurn);
}
fn entrySpawnsPublic(io: std.Io) void {
    spawnAndAwait(io, taskPublic);
}
fn entrySpawnsBurnFromTop(io: std.Io) void {
    spawnAndAwait(io, taskBurnFromTop);
}

test "stackprobe: runWorker judges needles, residue and the burn like run" {
    // Mutation 2026-11-28 (delta): dropping the needle images, the needle
    // term, the residue term or `expect.burn`, and judging the burn by
    // `burn_top` as `run` does, each passed the test above (its unburned
    // task fails on "no burn" whatever else is broken).
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe worker 2", &t_secret, .{});
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    const io = threaded.io();
    const args: std.meta.ArgsTuple(@TypeOf(entrySpawnsGood)) = .{io};
    const secrets: []const []const u8 = &.{ &t_secret, &t_out };
    try std.testing.expectError(error.DeadStackResidue, T.runWorker("worker short burn (expected to fail)", &threaded, entrySpawnsShortBurned, args, secrets, .{ .quiet = true }));
    try std.testing.expectError(error.DeadStackResidue, T.runWorker("worker secret after the burn (expected to fail)", &threaded, entrySpawnsLeakAfterBurn, args, secrets, .{ .residue = false, .quiet = true }));
    _ = try T.runWorker("worker public task, no burn expected", &threaded, entrySpawnsPublic, args, secrets, .{ .burn = false });
    const top = try T.runWorker("worker burn from the task's frame", &threaded, entrySpawnsBurnFromTop, args, secrets, .{});
    try std.testing.expect(top.burn_len >= 4096);
}

var t_calls: usize = 0;
/// Reaches the worker on its first call only.
fn entryWorkerOnce(io: std.Io) void {
    t_calls += 1;
    if (t_calls == 1) spawnAndAwait(io, taskGood) else goodEntry(&t_secret, &t_out);
}

test "stackprobe: runWorker repaints the region for every repeat" {
    // Mutation 2026-11-28 (delta): skipping the paint before each repeat
    // passed every other test — a repeat that runs nothing on the worker
    // then reads the previous repeat's frames as its own.
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe worker once", &t_secret, .{});
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    t_calls = 0;
    try std.testing.expectError(error.WorkerDidNotRun, T.runWorker("worker on the first repeat only (expected to fail)", &threaded, entryWorkerOnce, .{threaded.io()}, &.{ &t_secret, &t_out }, .{ .quiet = true }));
    try std.testing.expectEqual(@as(usize, 2), t_calls);
}

test "stackprobe: runWorker reports too many needle windows" {
    // Mutation 2026-11-28 (delta): dropping the overflow check passed every
    // other test (a 48-byte secret gives 33 windows, the limit here is 4).
    try skipUnlessOptimized();
    const P = Probe(.{ .window = 64 * 1024, .max_windows = 4 });
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe worker overflow", &t_secret, .{});
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    try std.testing.expectError(error.TooManyNeedles, P.runWorker("overflow (expected to fail)", &threaded, entrySpawnsGood, .{threaded.io()}, &.{&t_secret}, .{ .quiet = true }));
}

/// A probe of an 8-byte secret (a DES-block-sized intermediate) that the
/// 16-byte window cannot see: `w = 8`.
const T8 = Probe(.{ .window = 64 * 1024, .w = 8, .min_distinct = 6 });
var t8_block: [8]u8 = undefined;

noinline fn leakBlock(block: *const [8]u8) void {
    var local: [512]u8 = @splat(0);
    local[64..][0..8].* = block.*;
    std.mem.doNotOptimizeAway(&local);
}

fn leakBlockEntry(block: *const [8]u8) void {
    burnStack(4096);
    @call(.never_inline, leakBlock, .{block}); // after the burn, as `leakAfterBurnEntry`
}

/// The same frame, but only 7 of the block's 8 bytes reach the stack.
noinline fn leakFragment(block: *const [8]u8) void {
    var local: [512]u8 = @splat(0);
    local[64..][0..7].* = block[0..7].*;
    std.mem.doNotOptimizeAway(&local);
}

fn leakFragmentEntry(block: *const [8]u8) void {
    burnStack(4096);
    @call(.never_inline, leakFragment, .{block}); // after the burn, as `leakAfterBurnEntry`
}

test "stackprobe w = 8: a planted 8-byte needle is found, a 7-byte fragment is not" {
    try skipUnlessOptimized();
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("testkit stackprobe w8", &h, .{});
    t8_block = h[0..8].*;
    // placed in a local that outlives nothing: the dead frame holds the 8 bytes
    try std.testing.expectError(error.DeadStackResidue, T8.run("w8 needle (expected to fail)", leakBlockEntry, .{&t8_block}, &.{&t8_block}, .{ .residue = false, .quiet = true }));
    const r = try T8.run("w8 fragment", leakFragmentEntry, .{&t8_block}, &.{&t8_block}, .{ .residue = false });
    try std.testing.expectEqual(@as(usize, 0), r.needle_hits);
}

test "stackprobe w = 8: min_distinct selects the needle windows" {
    // 8-byte window, `analyse`-free: addImage alone.
    const strict = Probe(.{ .window = 4096, .w = 8, .min_distinct = 8 });
    const loose = Probe(.{ .window = 4096, .w = 8, .min_distinct = 6 });
    const six = [8]u8{ 1, 2, 3, 4, 5, 6, 6, 6 }; // 6 distinct
    const eight = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    strict.resetNeedles();
    strict.addImage(&six);
    try std.testing.expectEqual(@as(usize, 0), strict.n_win);
    strict.addImage(&eight);
    try std.testing.expectEqual(@as(usize, 1), strict.n_win);
    loose.resetNeedles();
    loose.addImage(&six);
    try std.testing.expectEqual(@as(usize, 1), loose.n_win);
    // 7 bytes: shorter than the window, no window at all
    loose.resetNeedles();
    loose.addImage(eight[0..7]);
    try std.testing.expectEqual(@as(usize, 0), loose.n_win);
    // a cap above `w` is capped at `w`
    const capped = Probe(.{ .window = 4096, .w = 8, .min_distinct = 16 });
    capped.resetNeedles();
    capped.addImage(&eight);
    try std.testing.expectEqual(@as(usize, 1), capped.n_win);
}

test "analyse: residue counts bytes that are neither zero nor paint, below the burn" {
    // Mutation: counting leftover PAINT as residue passed every
    // other test. Synthetic snapshot: paint, then 3 dirty bytes and 2 paint
    // bytes, then a zero run long enough to be the burn, then dirty above it.
    const P = Probe(.{ .window = 4096, .min_burn = 64 });
    @memset(&P.snap, P.PAINT);
    const base = 1000;
    P.snap[base] = 0x11;
    P.snap[base + 1] = 0x22;
    P.snap[base + 3] = 0x33;
    // base+2 and base+4 stay PAINT: not residue
    @memset(P.snap[base + 5 .. base + 5 + 128], 0);
    P.snap[base + 200] = 0x44; // above the burn: not residue
    P.resetNeedles();
    P.sortNeedles();
    const r = P.analyse();
    try std.testing.expectEqual(@as(usize, 128), r.burn_len);
    try std.testing.expectEqual(@as(usize, 3), r.residue_bytes);
    // Depths are bytes below the region top (4096): the deepest dirty byte is
    // at index 1000, the burn (indices 1005..1132) ends at 1133.
    try std.testing.expectEqual(@as(usize, 4096 - 1000), r.dirty_depth);
    try std.testing.expectEqual(@as(usize, 4096 - 1000), r.residue_deepest);
    try std.testing.expectEqual(@as(usize, 4096 - 1133), r.burn_top);
}

test "analyse: hits, depths, overlapping windows, adjacent needles and the last window of the region" {
    const P = Probe(.{ .window = 4096, .w = 8, .min_distinct = 6, .min_burn = 64 });
    const a = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 8 };
    const b = [8]u8{ 101, 102, 103, 104, 105, 106, 107, 108 };
    const run = [12]u8{ 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 }; // 5 windows of 8
    P.resetNeedles();
    P.addImage(&a);
    P.addImage(&b);
    P.addImage(&run);
    P.sortNeedles();
    try std.testing.expectEqual(@as(usize, 7), P.n_win);
    try std.testing.expect(!P.overflow);
    for ([_][]const u8{ &a, &b, run[0..8], run[4..12] }) |n| try std.testing.expect(P.isNeedle(std.mem.readInt(P.Win, n[0..8], .little)));
    // A stale entry just past the last needle (resetNeedles does not clear) is not one.
    const stale = [8]u8{ 1, 2, 3, 4, 5, 6, 7, 255 }; // larger than every needle
    P.win[P.n_win] = std.mem.readInt(P.Win, &stale, .little);
    try std.testing.expect(!P.isNeedle(P.win[P.n_win]));

    @memset(&P.snap, P.PAINT);
    @memcpy(P.snap[100..][0..8], &a); // index 100: depth 4096 - 100
    @memcpy(P.snap[2000..][0..12], &run); // five needle windows overlap here: one hit
    @memcpy(P.snap[3000..][0..8], &b); // directly followed by another needle
    @memcpy(P.snap[3008..][0..8], &a);
    @memcpy(P.snap[4088..][0..8], &b); // the last window of the region
    const r = P.analyse();
    try std.testing.expectEqual(@as(usize, 5), r.needle_hits);
    try std.testing.expectEqual(@as(usize, 4096 - 4088), r.needle_shallowest);
    try std.testing.expectEqual(@as(usize, 4096 - 100), r.needle_deepest);
}

test "addImage: exactly max_windows windows fit, one more sets overflow" {
    const Q = Probe(.{ .window = 4096, .w = 8, .min_distinct = 6, .max_windows = 4 });
    const bytes = [_]u8{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    Q.resetNeedles();
    Q.addImage(bytes[0..11]); // 11 - 8 + 1 = 4 windows
    try std.testing.expectEqual(@as(usize, 4), Q.n_win);
    try std.testing.expect(!Q.overflow);
    Q.resetNeedles();
    Q.addImage(&bytes); // 5 windows
    try std.testing.expectEqual(@as(usize, 4), Q.n_win);
    try std.testing.expect(Q.overflow);
}

test "originOf: a match that ends with the secret, with the snapshot, and the last window" {
    const secrets = [_][]const u8{"0123456789abcdef"};
    const snapshot = "....89abcdef";
    const whole = originOf(snapshot, 4, &secrets, 4).?;
    try std.testing.expectEqual(@as(usize, 8), whole.from);
    try std.testing.expectEqual(@as(usize, 8), whole.len);
    const last = originOf(snapshot, 8, &secrets, 4).?;
    try std.testing.expectEqual(@as(usize, 4), last.len);
}

/// An entry that burns and then leaves one 16-octet window of the secret.
fn LeakWindow(comptime from: usize) type {
    return struct {
        noinline fn leak(secret: *const [48]u8) void {
            var local: [512]u8 = @splat(0);
            local[64..][0..16].* = secret[from..][0..16].*;
            std.mem.doNotOptimizeAway(&local);
        }
        fn entry(secret: *const [48]u8, out: *[32]u8) void {
            goodEntry(secret, out);
            leak(secret);
        }
        fn task() void {
            entry(&t_secret, &t_out);
        }
        fn spawned(io: std.Io) void {
            spawnAndAwait(io, task);
        }
    };
}

test "stackprobe: any one window of a secret is found, by run and by runWorker" {
    // Several windows: a needle table left unsorted still finds some by luck.
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe one window", &t_secret, .{});
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    inline for (.{ 0, 5, 12, 20, 27, 32 }) |from| {
        const E = LeakWindow(from);
        try std.testing.expectError(error.DeadStackResidue, T.run("one window (expected to fail)", E.entry, .{ &t_secret, &t_out }, &.{&t_secret}, .{ .residue = false, .quiet = true }));
        try std.testing.expectError(error.DeadStackResidue, T.runWorker("worker one window (expected to fail)", &threaded, E.spawned, .{threaded.io()}, &.{&t_secret}, .{ .residue = false, .quiet = true }));
    }
}

test "stackprobe: the needle table holds this call's secrets only" {
    // The controls fill 49 windows and the secret 33: 64 hold either, not both.
    try skipUnlessOptimized();
    const P = Probe(.{ .window = 64 * 1024, .max_windows = 64 });
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe table", &t_secret, .{});
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    _ = try P.run("table", goodEntry, .{ &t_secret, &t_out }, &.{&t_secret}, .{});
    _ = try P.runWorker("worker table", &threaded, entrySpawnsGood, .{threaded.io()}, &.{&t_secret}, .{});
}

test "stackprobe: run reports too many needle windows; an empty secret is not a short one" {
    try skipUnlessOptimized();
    const P = Probe(.{ .window = 64 * 1024, .max_windows = 4 });
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe run overflow", &t_secret, .{});
    try std.testing.expectError(error.TooManyNeedles, P.run("overflow (expected to fail)", goodEntry, .{ &t_secret, &t_out }, &.{&t_secret}, .{ .quiet = true }));
    const r = try T.run("empty secret", goodEntry, .{ &t_secret, &t_out }, &.{ t_secret[0..0], &t_secret }, .{ .quiet = true });
    try std.testing.expectEqual(@as(usize, 0), r.unprobed_secrets);
}

fn taskPublicResidue() void {
    publicResidueEntry(&t_secret, &t_out);
}
fn entrySpawnsPublicResidue(io: std.Io) void {
    spawnAndAwait(io, taskPublicResidue);
}

test "stackprobe: runWorker allows public residue with `residue = false`, and forgets an earlier worker change" {
    try skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("testkit stackprobe worker public", &t_secret, .{});
    var threaded = std.Io.Threaded.init(std.testing.allocator, .{ .concurrent_limit = .limited(1) });
    defer threaded.deinit();
    const args: std.meta.ArgsTuple(@TypeOf(entrySpawnsGood)) = .{threaded.io()};
    try std.testing.expectError(error.DeadStackResidue, T.runWorker("worker public residue (expected to fail)", &threaded, entrySpawnsPublicResidue, args, &.{&t_secret}, .{ .quiet = true }));
    T.worker_failed = true;
    _ = try T.runWorker("worker public residue allowed", &threaded, entrySpawnsPublicResidue, args, &.{&t_secret}, .{ .residue = false });
}
