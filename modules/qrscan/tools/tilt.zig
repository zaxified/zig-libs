// SPDX-License-Identifier: MIT
//! Measurement harness for qrscan, public API only (`tools/README.md`, "Tilt, rings, false positives, cost").
//!
//!   tilt <mode> <px per module> [dump dir]    modes: sweep (tilt 45-75), fine (56-72), ring (broken rings),
//!                                             dmg, dmg2 (damaged symbols), neg (frames with no symbol),
//!                                             multi (two to five symbols in one frame)
//!   tilt sheet <px per module> [dump dir]    labels on a sheet: 2x2 to 5x5 symbols, some of them wrecked (finders whole, data gone)
//!   tilt noise <px per module> [dump dir]    tilted symbols, 3x3 blur, two contrasts, uniform noise of 0 to 90 on every pixel
//!   tilt noise2 <px per module> [dump dir]   noise on harder scenes: wide margin, shadow, shot noise, a room, black bars, Gaussian
//!   tilt noisemulti <px per module>          the `multi` frames under noise of 6 to 60
//!   tilt cost <kind> <entry> <rounds>         work for `cachegrind` (entry: scan, any, all)
//! One TSV row per frame: name, scan verdict, modules wrong against the painted grid, `scanAll` entries/right/wrong.
const std = @import("std");
const qrscan = @import("qrscan");
const qr = @import("qr");

const gpa = std.heap.page_allocator;

const Frame = struct {
    name: []const u8,
    w: u32,
    h: u32,
    px: []u8,
    expect: ?[]const u8 = null,
    painted: ?qr.Matrix = null,
};

fn img(f: Frame) qrscan.Image {
    return .{ .luma = f.px, .width = f.w, .height = f.h, .stride = f.w };
}

// ── rendering ───────────────────────────────────────────────────────────────

fn renderTilt(m: *const qr.Matrix, scale: u32, deg: f32, vertical_axis: bool, rot_deg: f32, name: []const u8, brk: bool) !Frame {
    const q = qr.quiet_zone;
    const src_side = (m.size + 2 * q) * scale;
    const side: u32 = @intFromFloat(@as(f32, @floatFromInt(src_side)) * 1.5);
    const buf = try gpa.alloc(u8, @as(usize, side) * side);
    @memset(buf, 255);
    const rad = deg * std.math.pi / 180.0;
    const cs = @cos(rad);
    const sn = @sin(rad);
    const d: f32 = @as(f32, @floatFromInt(src_side)) * 3.0;
    const f = d;
    const cd: f32 = @floatFromInt(side / 2);
    const half_src: f32 = @as(f32, @floatFromInt(src_side)) / 2.0;
    const rr = rot_deg * std.math.pi / 180.0;
    const rc = @cos(rr);
    const rs = @sin(rr);
    for (0..side) |dy| {
        for (0..side) |dx| {
            var x = @as(f32, @floatFromInt(dx)) - cd;
            var y = @as(f32, @floatFromInt(dy)) - cd;
            if (!vertical_axis) std.mem.swap(f32, &x, &y);
            const den = f * cs + x * sn;
            if (@abs(den) < 1e-6) continue;
            const u = x * d / den;
            const depth = d - u * sn;
            if (depth <= 1e-6) continue;
            const v = y * depth / f;
            var pu = u;
            var pv = v;
            if (!vertical_axis) std.mem.swap(f32, &pu, &pv);
            // in-plane rotation of the symbol about its centre
            const ru = pu * rc - pv * rs;
            const rv = pu * rs + pv * rc;
            const sx = ru + half_src;
            const sy = rv + half_src;
            if (sx < 0 or sy < 0) continue;
            if (brk and inDisc(m.size, scale, sx, sy)) continue;
            const ix: u32 = @intFromFloat(sx);
            const iy: u32 = @intFromFloat(sy);
            if (ix >= src_side or iy >= src_side) continue;
            const mx = ix / scale;
            const my = iy / scale;
            if (mx < q or my < q or mx >= m.size + q or my >= m.size + q) continue;
            if (m.isDark(@intCast(mx - q), @intCast(my - q))) buf[dy * side + dx] = 0;
        }
    }
    return .{ .name = name, .w = side, .h = side, .px = buf };
}

/// Light discs on every finder's outer band (two on the top side, two on the bottom): the ring breaks, the centre row still reads 1:1:3:1:1.
fn inDisc(size: u32, scale: u32, sx: f32, sy: f32) bool {
    const sc: f32 = @floatFromInt(scale);
    const q: f32 = @floatFromInt(qr.quiet_zone);
    const n: f32 = @floatFromInt(size);
    const cs = [3][2]f32{ .{ q + 3.5, q + 3.5 }, .{ q + n - 3.5, q + 3.5 }, .{ q + 3.5, q + n - 3.5 } };
    for (cs) |c| for ([_][2]f32{ .{ -1.75, -3 }, .{ 1.75, -3 }, .{ -1.75, 3 }, .{ 1.75, 3 } }) |d| {
        const dx = sx - (c[0] + d[0]) * sc;
        const dy = sy - (c[1] + d[1]) * sc;
        if (dx * dx + dy * dy < (0.5 * sc) * (0.5 * sc)) return true;
    };
    return false;
}

fn blank(w: u32, h: u32, v: u8, name: []const u8) !Frame {
    const buf = try gpa.alloc(u8, @as(usize, w) * h);
    @memset(buf, v);
    return .{ .name = name, .w = w, .h = h, .px = buf };
}

fn fillRect(f: Frame, x0: i32, y0: i32, x1: i32, y1: i32, v: u8) void {
    var y = @max(y0, 0);
    while (y < @min(y1, @as(i32, @intCast(f.h)))) : (y += 1) {
        var x = @max(x0, 0);
        while (x < @min(x1, @as(i32, @intCast(f.w)))) : (x += 1) f.px[@as(usize, @intCast(y)) * f.w + @as(usize, @intCast(x))] = v;
    }
}

/// A finder pattern (7x7 modules, 1:1:3:1:1) centred at (cx, cy), module `mod` px.
fn paintFinder(f: Frame, cx: i32, cy: i32, mod: i32) void {
    const h7 = (7 * mod) >> 1;
    const h5 = (5 * mod) >> 1;
    const h3 = (3 * mod) >> 1;
    fillRect(f, cx - h7, cy - h7, cx + h7 + 1, cy + h7 + 1, 0);
    fillRect(f, cx - h5, cy - h5, cx + h5 + 1, cy + h5 + 1, 255);
    fillRect(f, cx - h3, cy - h3, cx + h3 + 1, cy + h3 + 1, 0);
}

fn noiseFrame(seed: u64, w: u32, h: u32, binary: bool, name: []const u8) !Frame {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const f = try blank(w, h, 0, name);
    for (f.px) |*p| p.* = if (binary) (if (r.boolean()) 255 else 0) else r.int(u8);
    return f;
}

fn stripesFrame(seed: u64, name: []const u8) !Frame {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const f = try blank(640, 480, 255, name);
    var y: i32 = 12;
    while (y < 460) {
        const lh = r.intRangeAtMost(i32, 7, 16);
        var x: i32 = 16;
        while (x < 620) {
            const gw = r.intRangeAtMost(i32, 2, 9);
            if (r.intRangeAtMost(u8, 0, 6) != 0) {
                // a glyph: a few dark strokes
                for (0..r.intRangeAtMost(u8, 1, 3)) |_| {
                    const sx = x + r.intRangeAtMost(i32, 0, gw - 1);
                    fillRect(f, sx, y + r.intRangeAtMost(i32, 0, 2), sx + r.intRangeAtMost(i32, 1, 3), y + lh - r.intRangeAtMost(i32, 0, 2), 0);
                }
            }
            x += gw + 2;
        }
        y += lh + r.intRangeAtMost(i32, 4, 10);
    }
    return f;
}

fn barcodeFrame(seed: u64, name: []const u8) !Frame {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const f = try blank(640, 480, 255, name);
    var x: i32 = 40;
    while (x < 600) {
        const bw = r.intRangeAtMost(i32, 1, 6);
        fillRect(f, x, 60, x + bw, 400, 0);
        x += bw + r.intRangeAtMost(i32, 1, 6);
    }
    return f;
}

fn gradientFrame(seed: u64, name: []const u8) !Frame {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const f = try blank(640, 480, 0, name);
    const a = r.float(f32) * 0.3;
    const b = r.float(f32) * 0.3;
    const fx = 0.01 + r.float(f32) * 0.03;
    const fy = 0.01 + r.float(f32) * 0.03;
    for (0..480) |y| for (0..640) |x| {
        const xf: f32 = @floatFromInt(x);
        const yf: f32 = @floatFromInt(y);
        const v = 128 + 60 * @sin(xf * fx) * @cos(yf * fy) + a * xf - b * yf + @as(f32, @floatFromInt(r.intRangeAtMost(i32, -8, 8)));
        f.px[y * 640 + x] = @intFromFloat(std.math.clamp(v, 0, 255));
    };
    return f;
}

fn blocksFrame(seed: u64, bs: u32, name: []const u8) !Frame {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const f = try blank(480, 480, 255, name);
    var by: u32 = 0;
    while (by < 480) : (by += bs) {
        var bx: u32 = 0;
        while (bx < 480) : (bx += bs) {
            if (r.boolean()) fillRect(f, @intCast(bx), @intCast(by), @intCast(bx + bs), @intCast(by + bs), 0);
        }
    }
    return f;
}

fn decoyGrid(g: u32, spacing: i32, mod: i32, name: []const u8) !Frame {
    const f = try blank(640, 640, 255, name);
    for (0..g) |j| for (0..g) |i| {
        paintFinder(f, 120 + @as(i32, @intCast(i)) * spacing, 120 + @as(i32, @intCast(j)) * spacing, mod);
    };
    return f;
}

/// Finder-like decoys at random places and sizes.
fn decoyRandom(seed: u64, k: u32, name: []const u8) !Frame {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const f = try blank(640, 640, 255, name);
    for (0..k) |_| paintFinder(f, r.intRangeAtMost(i32, 60, 580), r.intRangeAtMost(i32, 60, 580), r.intRangeAtMost(i32, 3, 6));
    return f;
}

/// A big data-like region: random modules over the area of a version `ver` symbol, no finders at all.
fn dataOnly(seed: u64, ver: u32, scale: u32, name: []const u8) !Frame {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    const n = (17 + 4 * ver) * scale;
    const w = n + 80;
    const f = try blank(w, w, 255, name);
    var y: u32 = 0;
    while (y < n) : (y += scale) {
        var x: u32 = 0;
        while (x < n) : (x += scale) {
            if (r.boolean()) fillRect(f, @intCast(40 + x), @intCast(40 + y), @intCast(40 + x + scale), @intCast(40 + y + scale), 0);
        }
    }
    return f;
}

// ── evaluation ──────────────────────────────────────────────────────────────

fn gridDiff(a: *const qr.Matrix, b: *const qr.Matrix) i32 {
    if (a.size != b.size) return -1;
    var wrong: i32 = 0;
    for (0..a.size) |y| for (0..a.size) |x| {
        if (a.isDark(@intCast(x), @intCast(y)) != b.isDark(@intCast(x), @intCast(y))) wrong += 1;
    };
    return wrong;
}

const Verdict = enum { not_found, unreadable, right, wrong };

fn classify(m: *const qr.Matrix, expect: ?[]const u8) Verdict {
    var copy = m.*;
    var buf: [512]u8 = undefined;
    const text = qr.decode(&copy, &buf) catch return .unreadable;
    if (expect) |e| if (std.mem.eql(u8, text, e)) return .right;
    return .wrong;
}

const Row = struct { scan: Verdict, diff: i32, n: usize, right: usize, wrong: usize };

fn evalFrame(f: Frame, scratch: []u8) !Row {
    var row: Row = .{ .scan = .not_found, .diff = -2, .n = 0, .right = 0, .wrong = 0 };
    if (qrscan.scan(img(f), scratch)) |found| {
        row.scan = classify(&found.matrix, f.expect);
        if (f.painted) |p| row.diff = gridDiff(&p, &found.matrix);
    } else |_| {}
    var out: [16]qrscan.Found = undefined;
    if (qrscan.scanAll(img(f), scratch, &out, .{})) |got| {
        row.n = got.found.len;
        for (got.found) |fd| switch (classify(&fd.matrix, f.expect)) {
            .right => row.right += 1,
            else => row.wrong += 1,
        };
    } else |_| {}
    return row;
}

var tune_scale: u32 = 4;

fn emit(io: std.Io, f: Frame, row: Row) !void {
    var buf: [512]u8 = undefined;
    var w = std.Io.File.stdout().writerStreaming(io, &buf);
    try w.interface.print("{s}\t{s}\t{d}\t{d}\t{d}\t{d}\n", .{ f.name, @tagName(row.scan), row.diff, row.n, row.right, row.wrong });
    try w.interface.flush();
}

fn dump(io: std.Io, dir: []const u8, f: Frame) !void {
    var pbuf: [256]u8 = undefined;
    const path = try std.fmt.bufPrint(&pbuf, "{s}/{s}.pgm", .{ dir, f.name });
    var file = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer file.close(io);
    var wbuf: [256]u8 = undefined;
    var fw = file.writer(io, &wbuf);
    try fw.interface.print("P5\n{d} {d}\n255\n", .{ f.w, f.h });
    try fw.interface.writeAll(f.px);
    try fw.interface.flush();
}

const Ctx = struct {
    io: std.Io,
    dump_dir: ?[]const u8,
    scratch: []u8 = &.{},

    fn run(c: *Ctx, f: Frame) !void {
        const need = qrscan.scratchSize(f.w, f.h);
        if (c.scratch.len < need) {
            if (c.scratch.len > 0) gpa.free(c.scratch);
            c.scratch = try gpa.alloc(u8, need);
        }
        if (c.dump_dir) |d| try dump(c.io, d, f);
        const row = try evalFrame(f, c.scratch);
        try emit(c.io, f, row);
        gpa.free(f.px);
    }
};

const versions = [_]u6{ 1, 3, 6, 13, 25, 40 };

fn tiltedFrame(ver: u6, deg: u32, vertical: bool, rot: u32, scale: u32, brk: bool) !Frame {
    var m: qr.Matrix = undefined;
    var tbuf: [32]u8 = undefined;
    const text = try std.fmt.bufPrint(&tbuf, "TILT{d}", .{ver});
    try qr.encode(&m, text, .{ .ecc = .low, .version = ver });
    const nm = try std.fmt.allocPrint(gpa, "{s}_v{d}_a{d}_{s}_r{d}_s{d}", .{ if (brk) "ring" else "tilt", ver, deg, if (vertical) "V" else "H", rot, scale });
    var f = try renderTilt(&m, scale, @floatFromInt(deg), vertical, @floatFromInt(rot), nm, brk);
    f.expect = try gpa.dupe(u8, text);
    f.painted = m;
    return f;
}

fn runSweep(c: *Ctx) !void {
    for (versions) |ver| {
        var deg: u32 = 45;
        while (deg <= 75) : (deg += 5) {
            for ([_]bool{ true, false }) |vert| for ([_]u32{ 0, 30 }) |rot| {
                try c.run(try tiltedFrame(ver, deg, vert, rot, tune_scale, false));
            };
        }
    }
}

/// What a sensor does to a clean render: a 3x3 box blur, the paint at `dark` and `light`, then uniform noise of +-`amp`
/// on every pixel, clamped.
fn degrade(f: Frame, dark: i32, light: i32, amp: i32, seed: u64) !void {
    const src = try gpa.dupe(u8, f.px);
    defer gpa.free(src);
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    for (0..f.h) |y| for (0..f.w) |x| {
        var sum: i32 = 0;
        for (0..3) |dy| for (0..3) |dx| {
            const sy = @min(@max(y + dy, 1) - 1, f.h - 1);
            const sx = @min(@max(x + dx, 1) - 1, f.w - 1);
            sum += src[sy * f.w + sx];
        };
        const v = dark + @divTrunc(sum * (light - dark), 9 * 255) + r.intRangeAtMost(i32, -amp, amp);
        f.px[y * f.w + x] = @intCast(std.math.clamp(v, 0, 255));
    };
}

/// The same without the blur.
fn addNoise(f: Frame, dark: i32, light: i32, amp: i32, seed: u64) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    for (f.px) |*p| p.* = @intCast(std.math.clamp(dark + @divTrunc(@as(i32, p.*) * (light - dark), 255) + r.intRangeAtMost(i32, -amp, amp), 0, 255));
}

fn runNoise(c: *Ctx) !void {
    const paints = [_][2]i32{ .{ 0, 255 }, .{ 60, 190 } };
    for (paints) |paint| for ([_]i32{ 0, 30, 60, 90 }) |amp| for ([_]u6{ 1, 3, 6, 13 }) |ver| for ([_]u32{ 0, 20, 30, 40 }) |deg| {
        for ([_]bool{ true, false }) |vert| for ([_]u32{ 0, 30 }) |rot| {
            var f = try tiltedFrame(ver, deg, vert, rot, tune_scale, false);
            const seed = @as(u64, ver) * 1000003 + deg * 1009 + rot * 31 + tune_scale * 7 + @as(u64, @intCast(amp)) + @intFromBool(vert);
            try degrade(f, paint[0], paint[1], amp, seed);
            f.name = try std.fmt.allocPrint(gpa, "noise_c{d}_n{d}_{s}", .{ paint[1] - paint[0], amp, f.name });
            try c.run(f);
        };
    };
}

/// Noise where a threshold taken from the whole frame fails: `pad`, a symbol that is a tenth of the frame; `shade`, light
/// falling to a third across the frame; `shot`, noise that grows with the brightness; `room`, a stronger edge elsewhere in
/// the frame and a symbol of low contrast; `bars`, black bars without noise above and below; `gauss`, normal noise with a
/// deviation of a third of the amplitude.
fn runNoise2(c: *Ctx) !void {
    const Kind = enum { pad, shade, shot, room, bars, gauss };
    for ([_]Kind{ .pad, .shade, .shot, .room, .bars, .gauss }) |kind| for ([_]i32{ 0, 15, 30, 45, 60 }) |amp| for ([_]u6{ 1, 3, 6, 13 }) |ver| {
        for ([_]u32{ 0, 30 }) |deg| for ([_]u32{ 0, 30 }) |rot| {
            const sym = try tiltedFrame(ver, deg, true, rot, tune_scale, false);
            const seed = @as(u64, ver) * 7919 + deg * 101 + rot * 13 + tune_scale + @as(u64, @intCast(amp)) * 3 + @backingInt(kind);
            var f = sym;
            if (kind != .shade and kind != .shot) {
                f = try blank(sym.w * 5 / 2, sym.h * 5 / 2, 255, "");
                for (0..sym.h) |y| @memcpy(f.px[(y + sym.h) * f.w + sym.w / 2 ..][0..sym.w], sym.px[y * sym.w ..][0..sym.w]);
                gpa.free(sym.px);
                f.expect = sym.expect;
                f.painted = sym.painted;
            }
            try degrade(f, 60, 190, if (kind == .shot or kind == .shade or kind == .gauss) 0 else amp, seed);
            var prng = std.Random.DefaultPrng.init(seed +% 99);
            const r = prng.random();
            switch (kind) {
                .pad => {},
                .bars => {
                    fillRect(f, 0, 0, @intCast(f.w), @intCast(f.h / 6), 0);
                    fillRect(f, 0, @intCast(f.h - f.h / 6), @intCast(f.w), @intCast(f.h), 0);
                },
                .gauss => for (f.px) |*d| {
                    const v = @as(f32, @floatFromInt(d.*)) + r.floatNorm(f32) * @as(f32, @floatFromInt(amp)) / 3;
                    d.* = @intFromFloat(std.math.clamp(v, 0, 255));
                },
                .shade => for (0..f.h) |y| for (0..f.w) |x| {
                    const d = &f.px[y * f.w + x];
                    const lit = 130 - @divTrunc(87 * @as(i32, @intCast(x)), @as(i32, @intCast(f.w))); // 1.3 to 0.43
                    d.* = @intCast(std.math.clamp(@divTrunc(@as(i32, d.*) * lit, 100) + r.intRangeAtMost(i32, -amp, amp), 0, 255));
                },
                .shot => for (f.px) |*d| {
                    const a = @divTrunc(amp * @as(i32, d.*), 125);
                    d.* = @intCast(std.math.clamp(@as(i32, d.*) + r.intRangeAtMost(i32, -a, a), 0, 255));
                },
                .room => {
                    // a black frame border on white: full contrast, far from the symbol
                    fillRect(f, 0, 0, @intCast(f.w), @intCast(f.h / 10), 255);
                    fillRect(f, 0, 8, @intCast(f.w), @intCast(f.h / 20), 0);
                },
            }
            f.name = try std.fmt.allocPrint(gpa, "noise_{s}_n{d}_{s}", .{ @tagName(kind), amp, sym.name });
            try c.run(f);
        };
    };
}

fn runFine(c: *Ctx) !void {
    for ([_]u6{ 1, 6, 13 }) |ver| {
        var deg: u32 = 56;
        while (deg <= 72) : (deg += 2) {
            for ([_]bool{ true, false }) |vert| for ([_]u32{ 0, 30 }) |rot| try c.run(try tiltedFrame(ver, deg, vert, rot, tune_scale, false));
        }
    }
}

fn runRing(c: *Ctx) !void {
    for ([_]u6{ 1, 3, 6, 13 }) |ver| for ([_]u32{ 20, 30, 40, 45, 50 }) |deg| {
        for ([_]bool{ true, false }) |vert| for ([_]u32{ 0, 30 }) |rot| try c.run(try tiltedFrame(ver, deg, vert, rot, 6, true));
    };
}

/// Milder damage than `dmg`: one to three small patches.
fn runDmg2(c: *Ctx) !void {
    for ([_]u6{ 3, 6, 13 }) |ver| for ([_]u32{ 30, 40, 50, 60 }) |deg| for ([_]bool{ true, false }) |vert| {
        for (0..6) |seed| {
            var f = try tiltedFrame(ver, deg, vert, if (seed % 2 == 0) 0 else 30, 5, false);
            var prng = std.Random.DefaultPrng.init(@as(u64, ver) * 7919 + deg * 31 + seed);
            const r = prng.random();
            const side: i32 = @intCast(f.w);
            for (0..1 + seed % 3) |_| {
                const rw = r.intRangeAtMost(i32, @divTrunc(side, 24), @divTrunc(side, 10));
                const rh = r.intRangeAtMost(i32, @divTrunc(side, 24), @divTrunc(side, 10));
                const x0 = r.intRangeAtMost(i32, @divTrunc(side, 6), side - @divTrunc(side, 6) - rw);
                const y0 = r.intRangeAtMost(i32, @divTrunc(side, 6), side - @divTrunc(side, 6) - rh);
                fillRect(f, x0, y0, x0 + rw, y0 + rh, if (r.boolean()) 0 else 255);
            }
            f.name = try std.fmt.allocPrint(gpa, "dm2_v{d}_a{d}_{s}_k{d}", .{ ver, deg, if (vert) "V" else "H", seed });
            try c.run(f);
        }
    };
}

/// Two to five symbols of different versions and tilts in one frame; one row of the texts `scanAll` returned
/// (sorted), then the texts that were painted.
fn multiCanvas(seed: usize, k_out: *usize) !Frame {
    const vers = [_]u6{ 1, 3, 6, 10, 13 };
    const tilts = [_]u32{ 0, 20, 35, 50, 60 };
    const k = 2 + seed % 4;
    k_out.* = k;
    const cell: u32 = 360;
    const w = cell * 3;
    const h = cell * 2;
    const canvas = try blank(w, h, 255, try std.fmt.allocPrint(gpa, "multi_{d}", .{seed}));
    var want: [16]u8 = undefined;
    for (0..k) |i| {
        const ver = vers[(seed + i * 2) % vers.len];
        const tilt = tilts[(seed * 3 + i) % tilts.len];
        var m: qr.Matrix = undefined;
        const text = try std.fmt.bufPrint(&want, "M{d}_{d}", .{ seed, i });
        try qr.encode(&m, text, .{ .ecc = .low, .version = ver });
        const sym = try renderTilt(&m, 3, @floatFromInt(tilt), (seed + i) % 2 == 0, @floatFromInt(((seed + i) % 3) * 25), "sym", false);
        const ox = (i % 3) * cell;
        const oy = (i / 3) * cell;
        for (0..@min(sym.h, cell)) |y| for (0..@min(sym.w, cell)) |x| {
            const d = &canvas.px[(oy + y) * w + ox + x];
            d.* = @min(d.*, sym.px[y * sym.w + x]);
        };
        gpa.free(sym.px);
    }
    return canvas;
}

fn runMulti(c: *Ctx, noise: []const i32) !void {
    for (noise) |amp| for (0..30) |seed| {
        var k: usize = 0;
        var canvas = try multiCanvas(seed, &k);
        if (amp != 0) {
            // Alternately sharp and blurred: `degrade` blurs, plain noise does not.
            if (seed % 2 == 0) try degrade(canvas, 0, 255, amp, seed) else try addNoise(canvas, 20, 235, amp, seed);
            canvas.name = try std.fmt.allocPrint(gpa, "{s}_n{d}", .{ canvas.name, amp });
        }
        const w = canvas.w;
        const h = canvas.h;
        const need = qrscan.scratchSize(w, h);
        if (c.scratch.len < need) c.scratch = try gpa.alloc(u8, need);
        if (c.dump_dir) |d| try dump(c.io, d, canvas);
        var out: [16]qrscan.Found = undefined;
        var texts: [16][]const u8 = undefined;
        var nt: usize = 0;
        if (qrscan.scanAll(img(canvas), c.scratch, &out, .{})) |got| {
            for (got.found) |fd| {
                var copy = fd.matrix;
                const buf = try gpa.alloc(u8, 64);
                texts[nt] = qr.decode(&copy, buf) catch "?";
                nt += 1;
            }
        } else |_| {}
        std.mem.sort([]const u8, texts[0..nt], {}, struct {
            fn lt(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.lessThan(u8, a, b);
            }
        }.lt);
        var line: std.Io.Writer.Allocating = .init(gpa);
        try line.writer.print("{s}\tpainted={d}\tfound={d}\t", .{ canvas.name, k, nt });
        for (texts[0..nt]) |t| try line.writer.print("{s}|", .{t});
        try line.writer.writeAll("\n");
        var buf: [512]u8 = undefined;
        var w2 = std.Io.File.stdout().writerStreaming(c.io, &buf);
        try w2.interface.writeAll(line.written());
        try w2.interface.flush();
        gpa.free(canvas.px);
    };
}

/// A sheet of g x g labels, `wrecked` of them with the lower right quadrant inverted (whole finders, no readable data),
/// upright or turned, of one version or of mixed ones. One row: name, how many readable symbols were painted, how many
/// `scanAll` returned, and its texts (sorted). The readable ones are named `L<seed>_<slot>`.
fn sheetFrame(g: u32, rot: u32, wrecked: u32, mixed: bool, seed: u64, scale: u32, painted: *u32) !Frame {
    var prng = std.Random.DefaultPrng.init(seed *% 0x9e3779b97f4a7c15 +% g * 131 +% rot * 7 +% wrecked);
    const r = prng.random();
    const n = g * g;
    var vers: [25]u6 = undefined;
    var vmax: u6 = 1;
    for (0..n) |i| {
        vers[i] = if (mixed) ([_]u6{ 1, 2, 3, 4, 6, 10 })[r.uintLessThan(usize, 6)] else 3;
        vmax = @max(vmax, vers[i]);
    }
    var bad: [25]bool = @splat(false);
    var left = wrecked;
    while (left > 0) {
        const i = r.uintLessThan(usize, n);
        if (!bad[i]) {
            bad[i] = true;
            left -= 1;
        }
    }
    const src_max: u32 = (17 + 4 * @as(u32, vmax) + 2 * qr.quiet_zone) * scale;
    const cell: u32 = if (rot == 0) src_max else (src_max * 142 + 99) / 100;
    const w = cell * g;
    const canvas = try blank(w, w, 255, try std.fmt.allocPrint(gpa, "sheet_g{d}_r{d}_w{d}_{s}_s{d}", .{ g, rot, wrecked, if (mixed) "mix" else "eq", seed }));
    painted.* = 0;
    for (0..n) |i| {
        var m: qr.Matrix = undefined;
        var tbuf: [24]u8 = undefined;
        const text = try std.fmt.bufPrint(&tbuf, "L{d}_{d}-{d}", .{ seed, i, r.uintLessThan(u32, 1000) });
        try qr.encode(&m, text, .{ .ecc = .low, .version = vers[i] });
        if (bad[i]) {
            var y: u16 = m.size / 2;
            while (y < m.size) : (y += 1) {
                var x: u16 = m.size / 2;
                while (x < m.size) : (x += 1) m.setDark(x, y, !m.isDark(x, y));
            }
        } else painted.* += 1;
        const sym = try renderTilt(&m, scale, 0, true, @floatFromInt(rot), "sym", false);
        const ox = (i % g) * cell;
        const oy = (i / g) * cell;
        for (0..cell) |cy| for (0..cell) |cx| {
            // the cell's centre on the symbol's centre
            const sx = @as(i64, @intCast(sym.w / 2)) - @as(i64, cell / 2) + @as(i64, @intCast(cx));
            const sy = @as(i64, @intCast(sym.h / 2)) - @as(i64, cell / 2) + @as(i64, @intCast(cy));
            if (sx < 0 or sy < 0 or sx >= sym.w or sy >= sym.h) continue;
            const d = &canvas.px[(oy + cy) * w + ox + cx];
            d.* = @min(d.*, sym.px[@as(usize, @intCast(sy)) * sym.w + @as(usize, @intCast(sx))]);
        };
        gpa.free(sym.px);
    }
    return canvas;
}

fn runSheet(c: *Ctx) !void {
    for ([_]u32{ 2, 3, 4, 5 }) |g| for ([_]u32{ 0, 30 }) |rot| for ([_]bool{ false, true }) |mixed| {
        const n = g * g;
        for ([_]u32{ 1, @max(1, n / 4), n / 2 }) |wrecked| {
            if (wrecked >= n) continue;
            for (0..6) |seed| {
                var painted: u32 = 0;
                const canvas = try sheetFrame(g, rot, wrecked, mixed, seed, tune_scale, &painted);
                const need = qrscan.scratchSize(canvas.w, canvas.h);
                if (c.scratch.len < need) {
                    if (c.scratch.len > 0) gpa.free(c.scratch);
                    c.scratch = try gpa.alloc(u8, need);
                }
                if (c.dump_dir) |d| try dump(c.io, d, canvas);
                var out: [16]qrscan.Found = undefined;
                var texts: [16][]const u8 = undefined;
                var nt: usize = 0;
                if (qrscan.scanAll(img(canvas), c.scratch, &out, .{})) |got| {
                    for (got.found) |fd| {
                        var copy = fd.matrix;
                        const buf = try gpa.alloc(u8, 64);
                        texts[nt] = qr.decode(&copy, buf) catch "?";
                        nt += 1;
                    }
                } else |_| {}
                std.mem.sort([]const u8, texts[0..nt], {}, struct {
                    fn lt(_: void, a: []const u8, b: []const u8) bool {
                        return std.mem.lessThan(u8, a, b);
                    }
                }.lt);
                var line: std.Io.Writer.Allocating = .init(gpa);
                try line.writer.print("{s}\t{d}\t{d}\t", .{ canvas.name, painted, nt });
                for (texts[0..nt]) |t| try line.writer.print("{s}|", .{t});
                try line.writer.writeAll("\n");
                var buf: [512]u8 = undefined;
                var w2 = std.Io.File.stdout().writerStreaming(c.io, &buf);
                try w2.interface.writeAll(line.written());
                try w2.interface.flush();
                gpa.free(canvas.px);
            }
        }
    };
}

/// Large symbols (the false triples of a big data region are what makes `scanAll` try many).
fn runBig(c: *Ctx) !void {
    for ([_]u6{ 20, 25, 30, 40 }) |ver| for ([_]u32{ 0, 17, 30, 45 }) |rot| for ([_]u32{ 3, 4 }) |sc| {
        var f = try tiltedFrame(ver, 0, true, rot, sc, false);
        f.name = try std.fmt.allocPrint(gpa, "big_v{d}_r{d}_s{d}", .{ ver, rot, sc });
        try c.run(f);
    };
}

fn runNeg(c: *Ctx) !void {
    var i: u64 = 0;
    while (i < 12) : (i += 1) {
        try c.run(try noiseFrame(i + 1, 400, 400, false, try std.fmt.allocPrint(gpa, "neg_noise_{d}", .{i})));
        try c.run(try noiseFrame(i + 100, 400, 400, true, try std.fmt.allocPrint(gpa, "neg_bnoise_{d}", .{i})));
        try c.run(try stripesFrame(i + 200, try std.fmt.allocPrint(gpa, "neg_text_{d}", .{i})));
        try c.run(try barcodeFrame(i + 300, try std.fmt.allocPrint(gpa, "neg_bars_{d}", .{i})));
        try c.run(try gradientFrame(i + 400, try std.fmt.allocPrint(gpa, "neg_grad_{d}", .{i})));
        try c.run(try blocksFrame(i + 500, 4 + @as(u32, @intCast(i % 4)) * 2, try std.fmt.allocPrint(gpa, "neg_blocks_{d}", .{i})));
        try c.run(try decoyRandom(i + 600, 3 + @as(u32, @intCast(i % 6)), try std.fmt.allocPrint(gpa, "neg_decoyr_{d}", .{i})));
    }
    for ([_]u32{ 3, 4, 5 }) |g| for ([_]i32{ 80, 110, 140 }) |sp| {
        try c.run(try decoyGrid(g, sp, 4, try std.fmt.allocPrint(gpa, "neg_decoygrid_{d}_{d}", .{ g, sp })));
    };
    for ([_]u32{ 6, 13, 25, 40 }) |ver| for ([_]u32{ 3, 4 }) |sc| {
        try c.run(try dataOnly(ver * 7 + sc, ver, sc, try std.fmt.allocPrint(gpa, "neg_data_v{d}_s{d}", .{ ver, sc })));
    };
}

fn runDamaged(c: *Ctx) !void {
    const vs = [_]u6{ 3, 6, 13 };
    const degs = [_]u32{ 40, 50, 60, 65 };
    for (vs) |ver| for (degs) |deg| for ([_]bool{ true, false }) |vert| {
        for (0..4) |seed| {
            var f = try tiltedFrame(ver, deg, vert, if (seed % 2 == 0) 0 else 30, 5, false);
            var prng = std.Random.DefaultPrng.init(@as(u64, ver) * 1000 + deg * 10 + seed);
            const r = prng.random();
            const nrect = 2 + seed;
            const side: i32 = @intCast(f.w);
            for (0..nrect) |_| {
                const rw = r.intRangeAtMost(i32, @divTrunc(side, 14), @divTrunc(side, 6));
                const rh = r.intRangeAtMost(i32, @divTrunc(side, 14), @divTrunc(side, 6));
                const x0 = r.intRangeAtMost(i32, @divTrunc(side, 6), side - @divTrunc(side, 6) - rw);
                const y0 = r.intRangeAtMost(i32, @divTrunc(side, 6), side - @divTrunc(side, 6) - rh);
                fillRect(f, x0, y0, x0 + rw, y0 + rh, if (r.boolean()) 0 else 255);
            }
            f.name = try std.fmt.allocPrint(gpa, "dmg_v{d}_a{d}_{s}_k{d}", .{ ver, deg, if (vert) "V" else "H", seed });
            try c.run(f);
        }
    };
}

/// Frames for the cost table: kinds are fixed, deterministic.
fn costFrame(kind: []const u8) !Frame {
    if (std.mem.eql(u8, kind, "empty")) return blank(640, 480, 255, "empty");
    if (std.mem.eql(u8, kind, "noise")) return noiseFrame(7, 640, 480, false, "noise");
    if (std.mem.eql(u8, kind, "bnoise")) return noiseFrame(8, 640, 480, true, "bnoise");
    if (std.mem.eql(u8, kind, "text")) return stripesFrame(9, "text");
    if (std.mem.eql(u8, kind, "bars")) return barcodeFrame(10, "bars");
    if (std.mem.eql(u8, kind, "grad")) return gradientFrame(11, "grad");
    if (std.mem.eql(u8, kind, "decoy3")) return decoyGrid(2, 120, 4, "decoy3"); // 4 finders, 2x2
    if (std.mem.eql(u8, kind, "decoy9")) return decoyGrid(3, 110, 4, "decoy9");
    if (std.mem.eql(u8, kind, "decoy16")) return decoyGrid(4, 120, 4, "decoy16");
    if (std.mem.eql(u8, kind, "decoy25")) return decoyGrid(5, 100, 4, "decoy25");
    if (std.mem.eql(u8, kind, "data6")) return dataOnly(1, 6, 4, "data6");
    if (std.mem.eql(u8, kind, "data25")) return dataOnly(2, 25, 3, "data25");
    if (std.mem.eql(u8, kind, "data40")) return dataOnly(3, 40, 3, "data40");
    if (std.mem.eql(u8, kind, "multi")) {
        var k: usize = 0;
        return multiCanvas(11, &k);
    }
    var painted: u32 = 0;
    if (std.mem.eql(u8, kind, "sheet3")) return sheetFrame(3, 30, 2, false, 0, 3, &painted); // 9 equal labels turned, 2 wrecked
    if (std.mem.eql(u8, kind, "sheet5")) return sheetFrame(5, 0, 6, true, 0, 3, &painted); // 25 mixed labels, 6 wrecked
    if (std.mem.eql(u8, kind, "sheet5w")) return sheetFrame(5, 0, 12, false, 0, 3, &painted); // 25 equal labels, 12 wrecked
    if (std.mem.eql(u8, kind, "paper")) { // a camera on a blank sheet: nothing but mild noise
        const f = try blank(640, 480, 255, "paper");
        try degrade(f, 60, 190, 20, 1);
        return f;
    }
    if (std.mem.startsWith(u8, kind, "nsym")) { // `nsym`, `nsymrot`: a noisy version 6, upright and turned
        const f = try tiltedFrame(6, 0, true, if (kind.len > 4) 30 else 0, 6, false);
        try degrade(f, 60, 190, 30, 1);
        return f;
    }
    if (std.mem.eql(u8, kind, "sym")) return tiltedFrame(6, 0, true, 0, 4, false);
    if (std.mem.eql(u8, kind, "sym45")) return tiltedFrame(6, 45, true, 0, 5, false);
    return error.UnknownKind;
}

fn runCost(c: *Ctx, kind: []const u8, entry: []const u8, rounds: u32) !void {
    const f = try costFrame(kind);
    const scratch = try gpa.alloc(u8, qrscan.scratchSize(f.w, f.h));
    var out: [16]qrscan.Found = undefined;
    var sink: usize = 0;
    for (0..rounds) |_| {
        if (std.mem.eql(u8, entry, "scan")) {
            if (qrscan.scan(img(f), scratch)) |_| sink += 1 else |_| {}
        } else if (std.mem.eql(u8, entry, "any")) {
            if (qrscan.scanAny(img(f), scratch, .{})) |_| sink += 1 else |_| {}
        } else {
            if (qrscan.scanAll(img(f), scratch, &out, .{})) |g| sink += g.found.len else |_| {}
        }
    }
    var buf: [128]u8 = undefined;
    var w = std.Io.File.stdout().writerStreaming(c.io, &buf);
    try w.interface.print("{s} {s} rounds={d} found={d}\n", .{ kind, entry, rounds, sink });
    try w.interface.flush();
}

pub fn main(init: std.process.Init.Minimal) !void {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var args = init.args.iterate();
    _ = args.next();
    const mode = args.next() orelse return error.Usage;
    const scale = args.next() orelse "4";
    const extra = args.next();
    const extra2 = args.next();
    var c: Ctx = .{ .io = io, .dump_dir = null };
    if (std.mem.eql(u8, mode, "cost")) {
        return runCost(&c, scale, extra.?, try std.fmt.parseInt(u32, extra2.?, 10));
    }
    tune_scale = try std.fmt.parseInt(u32, scale, 10);
    c.dump_dir = extra;
    if (std.mem.eql(u8, mode, "sweep")) try runSweep(&c);
    if (std.mem.eql(u8, mode, "noise")) try runNoise(&c);
    if (std.mem.eql(u8, mode, "noise2")) try runNoise2(&c);
    if (std.mem.eql(u8, mode, "neg")) try runNeg(&c);
    if (std.mem.eql(u8, mode, "dmg")) try runDamaged(&c);
    if (std.mem.eql(u8, mode, "dmg2")) try runDmg2(&c);
    if (std.mem.eql(u8, mode, "fine")) try runFine(&c);
    if (std.mem.eql(u8, mode, "ring")) try runRing(&c);
    if (std.mem.eql(u8, mode, "multi")) try runMulti(&c, &.{0});
    if (std.mem.eql(u8, mode, "noisemulti")) try runMulti(&c, &.{ 6, 9, 12, 16, 24, 40, 60 });
    if (std.mem.eql(u8, mode, "big")) try runBig(&c);
    if (std.mem.eql(u8, mode, "sheet")) try runSheet(&c);
}
