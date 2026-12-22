// SPDX-License-Identifier: MIT
//! qrscan — find QR symbols in a grayscale image and sample them into a
//! `qr.Matrix`, which `qr.decode` then turns into text.
//!
//! **The seam is a luminance buffer, not a file format.** The two sources that
//! actually exist give different things and neither is a PNG: a V4L2 camera
//! hands over NV12/YUV420 whose **Y plane is already 8-bit grayscale**, and a
//! browser canvas hands over RGBA from `getImageData`. So this takes luma with
//! an explicit `stride` — camera buffers pad their rows and an API without
//! stride is unusable on a device — and `lumaFromRgba` converts the other one.
//! Decoding PNG or JPEG belongs to the caller or to a module that is about
//! images; putting it here would drag a pixel-format zoo and a `platform` tag
//! into something that is otherwise pure arithmetic.
//!
//! **Any rotation.** The finder pattern's 1:1:3:1:1 ratio holds along a line
//! through its centre at any angle, so a row scan locates finders on a symbol
//! held sideways as readily as an upright one. The length that comes with the
//! ratio does not hold — see `orient`, where the tilt is taken back out of it,
//! because that single factor is the difference between a symbol that reads and
//! one whose every intermediate step looks correct.
//!
//! **Allocation-free.** The caller passes a scratch buffer sized by
//! `scratchSize`, which is where the binarised bitmap lives. That keeps this
//! usable at 30 fps on a device with no allocator, and in wasm32 where the
//! whole point is a small static footprint.

const std = @import("std");
const qr = @import("qr");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Locate a QR symbol in a grayscale image (luma + stride, camera or canvas) at any rotation and moderate tilt, and sample it into a `qr.Matrix`; block-adaptive binarisation, connected-component finder location, allocation-free.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{ .linux64, .wasm32 },
    .platform = .any,
    .role = .codec, // pure arithmetic over a caller-owned buffer
    .concurrency = .reentrant,
    .model_after = "ISO/IEC 18004 symbol location; the ZXing family's block-adaptive binarisation is the documented approach this follows, from its description rather than its source",
    .deps = .{"qr"},
};

pub const Image = struct {
    /// 8-bit luminance, row-major. `luma[y * stride + x]`.
    luma: []const u8,
    width: u32,
    height: u32,
    /// Bytes per row. Equals `width` for a tight buffer; a camera plane is
    /// usually padded and this is the field that makes such a buffer work.
    stride: u32,

    /// Pixel offset of (x, y) into `luma`. On its own so the arithmetic
    /// itself — the part the auditor found wrong — is callable, and testable,
    /// without needing a real backing buffer the size of the index it produces.
    ///
    /// Widened deliberately, matching `Bitmap.get`/`set` below: computed as
    /// plain `u32` (as this was before), `y * stride` alone can already exceed
    /// `u32`'s range for a real multi-gigabyte buffer, and Zig traps that as an
    /// integer-overflow panic in Debug/ReleaseSafe (or wraps to an
    /// in-bounds-looking wrong index under `ReleaseFast`) regardless of how
    /// wide the host's own `usize` is — the ceiling belonged to the
    /// computation's *type*, not to the target. Casting `y` up before
    /// multiplying moves the arithmetic into `usize`, matching the target's
    /// real width. That still has a ceiling — `stride * height` can exceed even
    /// a 64-bit `usize` for a large enough (if implausible) buffer, and a
    /// 32-bit `usize` target sooner still — but nothing here claims `stride` is
    /// bounded: `max_dimension` bounds `width`/`height`, not `stride`, which is
    /// not otherwise validated. This widening fixes the *type* of the defect
    /// the auditor found — computing in `u32` where `Bitmap.get`/`set`
    /// deliberately widen — not every buffer size that could theoretically
    /// still overflow a real `usize`.
    fn index(self: Image, x: u32, y: u32) usize {
        return @as(usize, y) * self.stride + x;
    }
};

pub const Error = error{
    /// The scratch buffer is smaller than `scratchSize` says.
    ScratchTooSmall,
    /// `luma` is shorter than `stride * height`, or the dimensions are absurd
    /// — below 21 (no legal QR symbol is smaller), or above `max_dimension`.
    BadImage,
    /// No symbol was located. Not the same as one that was found and failed to
    /// decode — that is `qr.decode`'s answer to give.
    NotFound,
};

/// Ceiling `scan` enforces on `width` and `height`. The image is untrusted
/// input (SPEC's threat model) and, before this existed, had no upper bound at
/// all — only the `< 21` lower bound below. `width * height` at 100,000 x
/// 100,000 is 10,000,000,000: on a 32-bit `usize` target (this module's own
/// declared `.wasm32`, `meta.targets` above) that wraps to 1,410,065,408
/// before `bitmapBytes` even divides by 8, and the resulting scratch requirement
/// silently shrinks to about a seventh of what the image actually needs.
///
/// 8192 (8K) is chosen deliberately rather than pushed to the edge of what the
/// arithmetic can survive: it is comfortably past the highest resolution either
/// of this module's actual sources produces today (a V4L2 camera plane or a
/// browser canvas — 7680x4320 / 8K UHD is the current practical ceiling for
/// both), while keeping `width * height` at most 67,108,864 — 64 times below
/// the 2^32 wrap point, not merely under it — and keeping `scratchSize` at that
/// ceiling to about 9.5 MB, a buffer a caller can actually allocate. Raising it
/// is a deliberate act of editing this constant and re-checking the arithmetic
/// below at the new ceiling, not something to do implicitly.
pub const max_dimension: u32 = 8192;

/// Bytes of scratch `scan` needs for an image of this size.
///
/// Three regions, all sized from the image rather than fixed: the binarised
/// bitmap, one byte of block mean per 8x8 block, and two rows of runs for the
/// component labeller. Everything here used to be a fixed stack array with a
/// ceiling, and a ceiling on a working buffer is a ceiling on the picture —
/// beyond 1024 pixels the bitmap was simply never written, so a symbol in the
/// bottom-right of a 1080p frame did not exist. Deriving the sizes from the
/// image is what makes that unrepresentable rather than merely fixed.
///
/// Computed in `u64` throughout, not `usize`: `usize` is 32 bits on this
/// module's declared `.wasm32` target, and `width * height` alone overflows a
/// 32-bit product well within the range `u32` dimensions can express (any pair
/// whose product reaches 2^32 — 65536x65536 is one, but so is 100,000x100,000,
/// which is what the auditor's worked case used). `u32 * u32` can never
/// overflow `u64` — the largest possible product is under 2^64 — so every term
/// below is exact regardless of target. Only the final sum is narrowed back to
/// `usize`, and narrowed by *saturating* rather than wrapping: a caller (or
/// `scan`, before `max_dimension` existed) asking for a size that does not fit
/// gets `maxInt(usize)` back — a request no real buffer or allocator satisfies
/// — rather than a small number indistinguishable from a legitimate one. `scan`
/// additionally refuses such an image outright via `max_dimension` before this
/// function is ever reached from inside it, so this saturation is what protects
/// a caller who calls `scratchSize` directly, ahead of `scan`, with a size it
/// has not yet validated.
pub fn scratchSize(width: u32, height: u32) usize {
    const total: u64 = bitmapBytesU64(width, height) +
        blockCountU64(width) * blockCountU64(height) +
        // Slack so the run array can be aligned inside a `[]u8` the caller
        // declared with no alignment of its own.
        runBytesU64(width) + (@alignOf(Run) - 1);
    return saturateUsize(total);
}

fn saturateUsize(v: u64) usize {
    return std.math.cast(usize, v) orelse std.math.maxInt(usize);
}

fn bitmapBytesU64(width: u32, height: u32) u64 {
    return (@as(u64, width) * @as(u64, height) + 7) / 8;
}

fn bitmapBytes(width: u32, height: u32) usize {
    return saturateUsize(bitmapBytesU64(width, height));
}

fn blockCountU64(n: u32) u64 {
    return (@as(u64, n) + 7) >> block_shift;
}

fn blockCount(n: u32) usize {
    return saturateUsize(blockCountU64(n));
}

/// Two rows of runs. A row of `w` pixels cannot hold more than `w / 2 + 1`
/// maximal same-colour runs, so this cannot overflow whatever the picture is
/// — in the `u64` this is now computed in; see `scratchSize`'s doc comment for
/// why `usize` itself is not wide enough to make that claim on every target.
fn runBytesU64(width: u32) u64 {
    return 2 * (@as(u64, width) / 2 + 1) * @sizeOf(Run);
}

fn runBytes(width: u32) usize {
    return saturateUsize(runBytesU64(width));
}

/// The caller's scratch, divided up. One place decides the layout, so the tests
/// that drive the stages separately cannot drift from what `scan` does.
const Workspace = struct {
    bits: Bitmap,
    means: []u8,
    runs: []Run,

    fn carve(img: Image, scratch: []u8) Workspace {
        var off: usize = 0;
        const bitmap_mem = scratch[off..][0..bitmapBytes(img.width, img.height)];
        off += bitmap_mem.len;
        const means = scratch[off..][0 .. blockCount(img.width) * blockCount(img.height)];
        off += means.len;
        return .{
            .bits = .{ .bits = bitmap_mem, .width = img.width, .height = img.height },
            .means = means,
            .runs = carveRuns(scratch[off..], (@as(usize, img.width) / 2 + 1) * 2),
        };
    }
};

/// Carve `count` `Run`s out of the front of `buf`, skipping however many bytes
/// it takes to reach the alignment `Run` needs. The caller's scratch is a plain
/// `[]u8` and may start anywhere; the padding is proven at runtime rather than
/// assumed, which is what makes the `@alignCast` sound.
fn carveRuns(buf: []u8, count: usize) []Run {
    const addr = @intFromPtr(buf.ptr);
    const pad = std.mem.alignForward(usize, addr, @alignOf(Run)) - addr;
    const bytes = buf[pad..][0 .. count * @sizeOf(Run)];
    return @as([*]Run, @ptrCast(@alignCast(bytes.ptr)))[0..count];
}

/// Convert packed RGBA (4 bytes per pixel, the shape `getImageData` returns)
/// into luminance. BT.601 coefficients in fixed point — the same weights every
/// scanner uses, and integer so the result is identical on every target.
pub fn lumaFromRgba(rgba: []const u8, out: []u8) void {
    const n = @min(out.len, rgba.len / 4);
    for (0..n) |i| {
        const r: u32 = rgba[i * 4];
        const g: u32 = rgba[i * 4 + 1];
        const b: u32 = rgba[i * 4 + 2];
        out[i] = @intCast((77 * r + 150 * g + 29 * b) >> 8);
    }
}

pub const Found = struct {
    matrix: qr.Matrix,
    /// Estimated module size in pixels — useful to a caller deciding whether the
    /// camera is close enough.
    module_px: f32,
};

fn validate(img: Image, scratch: []u8) Error!void {
    if (img.width < 21 or img.height < 21) return Error.BadImage;
    // Checked before anything below does size arithmetic on `img.width` /
    // `img.height`: this is the one gate standing between an untrusted
    // dimension and `scratchSize`'s internals, and it must reject the image
    // before, not after, `bitmapBytes`/`blockCount`/`runBytes` run. See
    // `max_dimension`'s doc comment for why 8192 and not something else.
    if (img.width > max_dimension or img.height > max_dimension) return Error.BadImage;
    // ⚠ `stride` must be at least `width`, and nothing used to say so.
    //
    // The length check below asks for `stride * height` bytes, but the largest
    // index this module ever forms is `(height - 1) * stride + (width - 1)`
    // (`Image.index`). Those are equal only when `stride >= width`; for any
    // narrower stride the check passes and the read runs off the end — by up to
    // `width - 1` bytes, i.e. 8191 at `max_dimension`. `stride == 0` is the
    // degenerate case and the worst: the check becomes `len < 0`, so a
    // ZERO-LENGTH `luma` is accepted.
    //
    // Measured, same source and input, `width=100 height=100 stride=1` with the
    // exactly-100-byte buffer the old check demands: Debug and ReleaseSafe
    // abort; **ReleaseFast returns `error.NotFound` and exits 0**, having
    // binarised 98 bytes of adjacent heap and scanned them as picture. Report
    // the class — an out-of-bounds read whose data reaches the returned matrix —
    // not any one of those three symptoms.
    //
    // `Image.index`'s own doc comment reasons at length about `stride` being
    // unbounded from ABOVE, and a previous fix widened its arithmetic to
    // `usize` for exactly that. Neither noticed it was unbounded from BELOW.
    if (img.stride < img.width) return Error.BadImage;
    // In `u64`, not `usize`: `.wasm32` is a declared target (`meta.targets`),
    // where `usize` is 32 bits and `stride` has no ceiling of its own — so
    // `stride * height` can wrap there and admit any buffer at all. The
    // `max_dimension` ceiling above bounds `width` and `height`, never `stride`.
    if (@as(u64, img.luma.len) < @as(u64, img.stride) * @as(u64, img.height)) return Error.BadImage;
    if (scratch.len < scratchSize(img.width, img.height)) return Error.ScratchTooSmall;
}

/// Locate one symbol and sample it. Returns the grid; hand it to `qr.decode`.
///
/// Reads dark-on-light symbols only; `scanAny` also tries light-on-dark and
/// mirrored ones, after this plain attempt has failed.
pub fn scan(img: Image, scratch: []u8) Error!Found {
    try validate(img, scratch);
    var ws = Workspace.carve(img, scratch);
    var views: Views = .{ .img = img };
    var best: ?Found = null;
    while (views.next(&ws)) {
        const r = scanBits(&ws);
        if (r.readable) return r.found.?;
        best = r.found orelse best;
    }
    return best orelse Error.NotFound;
}

/// Which retry of `scanAny` produced the result.
pub const Transform = enum {
    /// The image as given: dark modules on a light ground. What `scan` reads.
    none,
    /// Light modules on a dark ground (a dark-mode screen, an engraved plate).
    inverted,
    /// Mirror image (a reflection, a code seen from behind a transparency).
    mirrored,
    /// Both at once.
    inverted_mirrored,
};

/// Which retries `scanAny` may make after the plain attempt. Both default to on:
/// this is a new entry point, so nothing that calls `scan` changes, and a caller
/// who knows its source (a camera never shows mirrored codes) can switch one off
/// to skip the extra passes on a frame with no symbol.
pub const ScanOptions = struct {
    /// Retry with the polarity flipped (light-on-dark).
    try_inverted: bool = true,
    /// Retry with the image mirrored left-right. With `try_inverted` it also
    /// covers a mirrored light-on-dark symbol.
    try_mirrored: bool = true,
};

pub const ScannedAny = struct {
    found: Found,
    /// The transform under which the symbol was found; `found.matrix` is already
    /// in the symbol's own (un-mirrored, dark-module) orientation.
    transform: Transform,
};

/// `scan`, then — only if that finds no readable symbol — the inverted image,
/// the mirrored one, and both, in that order (the ZXing-style retries), each
/// gated by `opts`. The retries flip or mirror the binarised bitmap in the
/// caller's scratch, so a first-attempt success costs exactly what `scan` costs.
/// A noisy frame has two bitmaps (`Views`) and all of them are tried on each. If
/// no attempt yields a *readable* grid but a plain one yielded a best-effort
/// grid, that grid is returned with `.transform = .none`, as `scan` would have.
pub fn scanAny(img: Image, scratch: []u8, opts: ScanOptions) Error!ScannedAny {
    try validate(img, scratch);
    var ws = Workspace.carve(img, scratch);
    var views: Views = .{ .img = img };
    var best: ?Found = null;
    while (views.next(&ws)) {
        if (scanTransforms(&ws, opts, &best)) |got| return got;
    }
    if (best) |f| return .{ .found = f, .transform = .none };
    return Error.NotFound;
}

/// The four attempts of `scanAny` on one bitmap: the readable one, or null. The plain attempt's
/// unreadable grid, if it has one, goes to `best`. Leaves the bitmap flipped or mirrored.
fn scanTransforms(ws: *Workspace, opts: ScanOptions, best: *?Found) ?ScannedAny {
    const first = scanBits(ws);
    if (first.readable) return .{ .found = first.found.?, .transform = .none };
    best.* = first.found orelse best.*;

    // Bitmap state walks: plain -> inverted -> mirrored -> inverted+mirrored,
    // so each retry is one cheap in-place pass over the bitmap.
    if (opts.try_inverted) {
        ws.bits.invert();
        const r = scanBits(ws);
        if (r.found) |f| if (r.readable) return .{ .found = f, .transform = .inverted };
        if (opts.try_mirrored) {
            ws.bits.invert();
            ws.bits.mirror();
            const r2 = scanBits(ws);
            if (r2.found) |f| if (r2.readable) return .{ .found = f, .transform = .mirrored };
            ws.bits.invert();
            const r3 = scanBits(ws);
            if (r3.found) |f| if (r3.readable) return .{ .found = f, .transform = .inverted_mirrored };
        }
    } else if (opts.try_mirrored) {
        ws.bits.mirror();
        const r = scanBits(ws);
        if (r.found) |f| if (r.readable) return .{ .found = f, .transform = .mirrored };
    }
    return null;
}

/// How many symbols `scanAll` looks for at most: `out` beyond this is unused.
pub const max_symbols = 16;

pub const ScannedAll = struct {
    /// The readable symbols, in the order they were found (best-scoring finder
    /// triple first; on a noisy frame, the smoothed bitmap's before the plain
    /// one's), a prefix of the caller's `out`.
    found: []Found,
    /// The transform under which they were found (all of them share it).
    transform: Transform,
};

/// Every symbol in the frame that `qr.decode` can read, up to `out.len` (and at
/// most `max_symbols`): quirc, rqrr and ZXing's multi-reader return all codes
/// found, and a screen that shows two at once needs that. Same binarisation,
/// retries and `ScanOptions` as `scanAny`; the first transform that yields at
/// least one readable symbol is the one reported. Unlike `scan`, a grid `qr`
/// cannot read is not returned (there is no "best effort" among several).
/// `error.NotFound` when there is none or `out` is empty. Scratch is `scratchSize`
/// as for `scan`; nothing else is allocated (the candidate lists are on the
/// stack, `max_candidates` each).
pub fn scanAll(img: Image, scratch: []u8, out: []Found, opts: ScanOptions) Error!ScannedAll {
    try validate(img, scratch);
    const cap = out[0..@min(out.len, max_symbols)];
    if (cap.len == 0) return Error.NotFound;
    var ws = Workspace.carve(img, scratch);
    var set: FoundSet = .{ .out = cap };
    var transform: ?Transform = null;
    var views: Views = .{ .img = img };
    while (views.next(&ws)) {
        // The second bitmap of a noisy frame adds what the first one missed: a small symbol that
        // the smoothing welded shut may stand beside a large one that needed it.
        if (transform) |t| {
            ws.bits.apply(t);
            scanBitsMany(&ws, &set);
        } else transform = scanManyTransforms(&ws, &set, opts);
    }
    return .{ .found = cap[0..set.n], .transform = transform orelse return Error.NotFound };
}

/// The four attempts of `scanAll` on one bitmap: the first that has a readable symbol, or null.
fn scanManyTransforms(ws: *Workspace, set: *FoundSet, opts: ScanOptions) ?Transform {
    scanBitsMany(ws, set);
    if (set.n != 0) return .none;
    if (opts.try_inverted) {
        ws.bits.invert();
        scanBitsMany(ws, set);
        if (set.n != 0) return .inverted;
        if (opts.try_mirrored) {
            ws.bits.invert();
            ws.bits.mirror();
            scanBitsMany(ws, set);
            if (set.n != 0) return .mirrored;
            ws.bits.invert();
            scanBitsMany(ws, set);
            if (set.n != 0) return .inverted_mirrored;
        }
    } else if (opts.try_mirrored) {
        ws.bits.mirror();
        scanBitsMany(ws, set);
        if (set.n != 0) return .mirrored;
    }
    return null;
}

/// The area one found symbol covers, in its own axes (along tl->tr and tl->bl,
/// pixels from the top-left finder centre), so finders that belong to it -- its
/// data region's false positives, mostly -- are not offered to the next triple.
const Region = struct {
    tl: Finder,
    ux: f32,
    uy: f32,
    vx: f32,
    vy: f32,
    /// Extent along each axis from `tl`, and the outward margin (finders sit
    /// 3.5 modules in from the edge; one module more than that is slack that
    /// stays clear of a neighbour behind a 4-module quiet zone).
    along: f32,
    down: f32,
    margin: f32,

    fn of(c: Corners) Region {
        const lu = @sqrt(dist2(c.tl, c.tr));
        const lv = @sqrt(dist2(c.tl, c.bl));
        return .{
            .tl = c.tl,
            .ux = (c.tr.x - c.tl.x) / lu,
            .uy = (c.tr.y - c.tl.y) / lu,
            .vx = (c.bl.x - c.tl.x) / lv,
            .vy = (c.bl.y - c.tl.y) / lv,
            .along = lu,
            .down = lv,
            .margin = 4.5 * c.module,
        };
    }

    fn contains(r: Region, f: Finder) bool {
        const dx = f.x - r.tl.x;
        const dy = f.y - r.tl.y;
        const s = dx * r.ux + dy * r.uy;
        const t = dx * r.vx + dy * r.vy;
        return s >= -r.margin and s <= r.along + r.margin and t >= -r.margin and t <= r.down + r.margin;
    }
};

/// The symbols found so far and the area each covers.
const FoundSet = struct {
    out: []Found,
    regions: [max_symbols]Region = undefined,
    n: usize = 0,
};

/// All readable symbols of the bitmap in `ws` that lie outside the ones `set` has already, added to it.
fn scanBitsMany(ws: *Workspace, set: *FoundSet) void {
    const bits = &ws.bits;
    const out = set.out;
    const regions = &set.regions;
    var n: usize = set.n;
    defer set.n = n;
    var located: [max_candidates]Finder = undefined;
    // Strict pass first, then the relaxed one for what the strict pass missed
    // (a small symbol whose ring broke); finders inside a symbol already found
    // are dropped from the relaxed pass, so it cannot find that symbol twice.
    for ([_]bool{ true, false }) |strict| {
        const found = locateFinders(bits, &located, strict, ws.runs);
        var live: [max_candidates]Finder = undefined;
        var m: usize = 0;
        for (found) |f| {
            const taken = for (regions[0..n]) |r| {
                if (r.contains(f)) break true;
            } else false;
            if (!taken) {
                live[m] = f;
                m += 1;
            }
        }
        // The triples in the order they are tried (best first, at most `max_candidates` of them), from
        // one pass; the list is ranked again whenever a symbol is taken, because the finders it owns
        // leave `live` and the indices move.
        var ranked: [max_triple_tries]Ranked = undefined;
        var nr = rankTriples(bits, live[0..m], max_triple_score, &ranked);
        var next: usize = 0;
        while (n < out.len) {
            var corners: Corners = undefined;
            if (next < nr) {
                corners = ranked[next].corners;
                next += 1;
                const got = sampleBestDimension(bits, corners) catch continue;
                if (!readable(&got.found.matrix)) continue;
                out[n] = got.found;
            } else {
                // Nothing more from the finder centres; what is left may be tilted, and in the
                // relaxed pass its rings may be broken.
                out[n] = scanByEdges(bits, live[0..m], &corners) orelse break;
            }
            regions[n] = Region.of(corners);
            // The finders it owns are spent; the triples tried so far refer to
            // indices that have moved, so the list restarts.
            var k: usize = 0;
            for (live[0..m]) |f| {
                if (!regions[n].contains(f)) {
                    live[k] = f;
                    k += 1;
                }
            }
            m = k;
            n += 1;
            nr = rankTriples(bits, live[0..m], max_triple_score, &ranked);
            next = 0;
        }
    }
}

const Attempt = struct { found: ?Found, readable: bool };

/// One locate-and-sample pass over the already binarised bitmap in `ws`.
fn scanBits(ws: *Workspace) Attempt {
    const bits = &ws.bits;
    var finders: [max_candidates]Finder = undefined;

    // Two passes, strict first. The strict pass demands the ring: the outer
    // bands either side of the centre must be one connected region. That is
    // what a finder is, and requiring it throws away almost every coincidence
    // the data region produces — which is what makes a large symbol readable at
    // all, since its own data otherwise fills the candidate list.
    //
    // It also fails on a *small* symbol, where the light band between ring and
    // centre is three pixels wide and binarisation can weld them together or
    // break the ring. So when the strict pass does not yield a symbol, the scan
    // is repeated without the ring requirement. The order matters: relaxed
    // first would let a version 37's data outvote its own finders.
    var best: ?Found = null;
    var best_score: f32 = -1;
    var ringed: [max_candidates]Finder = undefined;
    var n_ringed: usize = 0;
    var n_loose: usize = 0;
    for ([_]bool{ true, false }) |strict| {
        const found = locateFinders(bits, &finders, strict, ws.runs);
        if (strict) {
            @memcpy(ringed[0..found.len], found);
            n_ringed = found.len;
        } else n_loose = found.len;
        if (found.len < 3) continue;
        const corners = orient(found) orelse continue;
        const got = sampleBestDimension(bits, corners) catch continue;
        // The timing patterns can tell a grid that is one version out from one
        // that is not; at version 1 they are five modules long and can barely
        // tell anything. So the pass that wins is the one whose grid actually
        // decodes, and the timing score only breaks the tie when neither does.
        //
        // This does not make the scanner a decoder — the caller still gets the
        // grid and still has to decode it, and a symbol that scans but cannot
        // be read is still `qr.decode`'s verdict to give, not this module's.
        // What it does is choose between two grids of our own making.
        if (readable(&got.found.matrix)) return .{ .found = got.found, .readable = true };
        if (got.score > best_score) {
            best_score = got.score;
            best = got.found;
        }
    }
    // Last, so that whatever the passes above read stays exactly as it was: the perspective
    // taken from the finders' own edges, first for the ringed finders (few, so the cheap case),
    // then for every finder the relaxed pass saw, which a tilted symbol with broken rings needs.
    // `finders` still holds the relaxed pass's list. A frame that has no symbol pays at most
    // `max_edge_triples` more triple searches and edge fits for each list.
    var corners: Corners = undefined;
    if (scanByEdges(bits, ringed[0..n_ringed], &corners)) |found| return .{ .found = found, .readable = true };
    if (n_loose > n_ringed) {
        if (scanByEdges(bits, finders[0..n_loose], &corners)) |found| return .{ .found = found, .readable = true };
    }
    return .{ .found = best, .readable = false };
}

/// The first symbol that reads with its grid taken from the finders' own edges
/// (`sampleByEdges`), and the triple it belongs to. Up to `max_edge_triples` triples, the
/// squarest first, among them those too lopsided for `orient`: at about 40 degrees of
/// tilt one leg of the square is a quarter shorter than the other and the near finder a
/// fifth larger than the far ones. A wrong triple costs little, because the edges have to
/// be there and have to give a readable symbol.
fn scanByEdges(b: *const Bitmap, finders: []Finder, corners: *Corners) ?Found {
    var ranked: [max_edge_triples]Ranked = undefined;
    const n = rankTriples(null, finders, max_edge_score, &ranked);
    for (ranked[0..n]) |rk| {
        corners.* = rk.corners;
        if (sampleByEdges(b, corners.*)) |found| return found;
    }
    return null;
}

/// Whether `qr` can read this grid. `BufferTooSmall` counts as yes: the format
/// information and every Reed-Solomon block had to be sound for the segment
/// parser to run at all, and the message being longer than a scratch buffer
/// says nothing about the grid.
fn readable(m: *const qr.Matrix) bool {
    var buf: [256]u8 = undefined;
    var copy = m.*;
    if (qr.decode(&copy, &buf)) |_| {
        return true;
    } else |e| return switch (e) {
        error.BufferTooSmall, error.StructuredAppend => true,
        else => false,
    };
}

// ── binarisation ────────────────────────────────────────────────────────────
// Block-adaptive, because a global threshold cannot survive the thing every
// real capture has: a gradient across the frame, or a shadow over part of the
// symbol. The block size is 8x8 and each block's threshold is smoothed over its
// neighbours, so a block that happens to be entirely dark (inside a finder)
// inherits a sane threshold instead of inventing one from its own flat contents.
//
// "Flat" is a fixed contrast, and that is what pixel noise breaks: +-15 of it gives
// every block of plain paper a range over `min_contrast`, the paper then gets a
// threshold of its own in the middle of its noise and turns into specks, and the
// specks near the symbol pull its thresholds as well. So a noisy frame is
// binarised a second way (`binarizeSmoothed`): every pixel is the mean of its 3x3
// neighbourhood, and what counts as flat is measured on the frame.

const block_shift = 3; // 8x8
const min_contrast = 24; // below this a block is treated as flat

/// A frame is noisy when its blocks have at least this range where nothing is drawn.
const noisy_range = 16;

/// In a smoothed frame a block has an edge when its range is this many times (in tenths) that of
/// the quiet blocks. The reads hardly change between 20 and 34 (SPEC, "Pixel noise").
const edge_over_noise = 25;

/// How many blocks have each range (highest pixel minus lowest).
const Ranges = [256]u32;

/// The bitmaps a frame is searched in, one after another, in the caller's scratch: for a clean
/// frame the plain one; for a noisy one the smoothed one and then, for what the smoothing welded
/// together, the plain one.
const Views = struct {
    img: Image,
    state: enum { start, plain_left, done } = .start,

    fn next(v: *Views, ws: *Workspace) bool {
        switch (v.state) {
            .start => {
                var ranges: Ranges = undefined;
                const global = measure(v.img, ws.means, &ranges);
                if (isNoisy(&ranges)) {
                    binarizeSmoothed(v.img, &ws.bits, ws.means);
                    v.state = .plain_left;
                } else {
                    threshold(v.img, &ws.bits, ws.means, global, .plain);
                    v.state = .done;
                }
                return true;
            },
            .plain_left => {
                binarize(v.img, &ws.bits, ws.means);
                v.state = .done;
                return true;
            },
            .done => return false,
        }
    }
};

/// Whether blocks with nothing drawn in them have a range of their own. Two signs, because each
/// has a blind spot: the quietest tenth of the blocks is not quiet (blind to a frame with a
/// saturated sky or black bars), or most blocks that have any range have less than half the
/// strongest one (blind to noise as strong as that).
fn isNoisy(ranges: *const Ranges) bool {
    var total: u32 = 0;
    for (ranges) |c| total += c;
    if (quantile(ranges, 0, total / 10) >= noisy_range) return true;

    const strongest = highest(ranges);
    var live: u32 = 0;
    var weak: u32 = 0;
    for (ranges[noisy_range..], noisy_range..) |c, range| {
        live += c;
        if (range * 2 < strongest) weak += c;
    }
    return weak * 2 > live;
}

/// The range that `rank` of the blocks counted from `from` up lie below.
fn quantile(ranges: *const Ranges, from: usize, rank: u32) u32 {
    var below: u32 = 0;
    for (ranges[from..], from..) |c, range| {
        below += c;
        if (below > rank) return @intCast(range);
    }
    return 0;
}

/// The largest range any block has.
fn highest(ranges: *const Ranges) u32 {
    var top: u32 = ranges.len - 1;
    while (top > 0 and ranges[top] == 0) top -= 1;
    return top;
}

/// Test-only tally of `Bitmap.get` calls, for the tests that bound work rather than a result.
var bit_reads: usize = 0;

/// Test-only tally of the runs of the row above that `labelRow` looked at.
var label_probes: usize = 0;

const Bitmap = struct {
    bits: []u8,
    width: u32,
    height: u32,

    fn get(self: *const Bitmap, x: u32, y: u32) bool {
        if (@import("builtin").is_test) bit_reads += 1;
        const i = @as(usize, y) * self.width + x;
        return (self.bits[i >> 3] >> @intCast(i & 7)) & 1 != 0;
    }

    /// Flip every pixel's polarity (the padding bits past the last pixel are
    /// never read).
    fn invert(self: *Bitmap) void {
        for (self.bits) |*b| b.* = ~b.*;
    }

    /// What `scanAny` and `scanAll` did to a bitmap before they read it as `t`.
    fn apply(self: *Bitmap, t: Transform) void {
        if (t == .inverted or t == .inverted_mirrored) self.invert();
        if (t == .mirrored or t == .inverted_mirrored) self.mirror();
    }

    /// Mirror every row left-right, in place.
    fn mirror(self: *Bitmap) void {
        var y: u32 = 0;
        while (y < self.height) : (y += 1) {
            var x: u32 = 0;
            while (x < self.width / 2) : (x += 1) {
                const x2 = self.width - 1 - x;
                const a = self.get(x, y);
                const b = self.get(x2, y);
                if (a != b) {
                    self.set(x, y, b);
                    self.set(x2, y, a);
                }
            }
        }
    }

    fn set(self: *Bitmap, x: u32, y: u32, dark: bool) void {
        const i = @as(usize, y) * self.width + x;
        const m = @as(u8, 1) << @intCast(i & 7);
        if (dark) self.bits[i >> 3] |= m else self.bits[i >> 3] &= ~m;
    }
};

/// `means` is one byte per 8x8 block, from the caller's scratch. It used to be a
/// fixed `[128 * 128]u8` on the stack with the loops clamped to it, which meant
/// only the first 1024x1024 pixels of any image were binarised at all: the rest
/// of `out` was never written and was then scanned as whatever the caller's
/// buffer happened to contain. The same symbol read at (100, 100) of a 1200x1200
/// frame and was NotFound at (1000, 1000), and the module's own README opened
/// with a 1920x1080 example.
fn binarize(img: Image, out: *Bitmap, means: []u8) void {
    var ranges: Ranges = undefined;
    const global = measure(img, means, &ranges);
    threshold(img, out, means, global, .plain);
}

/// How a pixel is looked at: as it is, or as the mean of the 3x3 pixels around it.
const Look = enum { plain, smooth };

/// The pixels `x0 .. x0 + n` (a block's, so at most 8) of row `y` under `look`; `buf` is the room
/// for computed ones.
fn blockRow(img: Image, x0: u32, n: u32, y: u32, comptime look: Look, buf: *[8]u8) []const u8 {
    const row = img.luma[img.index(0, y)..][0..img.width];
    if (look == .plain) return row[x0..][0..n];

    // Each column of three, one column more on either side. At the border the edge pixels count again.
    const above = img.luma[img.index(0, y -| 1)..][0..img.width];
    const below = img.luma[img.index(0, @min(y + 1, img.height - 1))..][0..img.width];
    var columns: [10]u16 = undefined;
    if (x0 > 0 and n == 8 and x0 + 8 < img.width) {
        const a: @Vector(10, u8) = above[x0 - 1 ..][0..10].*;
        const b: @Vector(10, u8) = row[x0 - 1 ..][0..10].*;
        const c: @Vector(10, u8) = below[x0 - 1 ..][0..10].*;
        columns = @as(@Vector(10, u16), a) + @as(@Vector(10, u16), b) + @as(@Vector(10, u16), c);
    } else for (columns[0 .. n + 2], 0..) |*column, i| {
        const x = @min(x0 + @as(u32, @intCast(i)) -| 1, img.width - 1);
        column.* = @as(u16, above[x]) + row[x] + below[x];
    }
    for (buf[0..n], columns[0..n], columns[1..][0..n], columns[2..][0..n]) |*out, l, m, r| {
        out.* = @intCast((l + m + r) / 9);
    }
    return buf[0..n];
}

/// What one block holds.
const Block = struct { lo: u8, hi: u8, mean: u8 };

fn blockOf(img: Image, bx: usize, by: usize, comptime look: Look) Block {
    const x0: u32 = @intCast(bx << block_shift);
    const y0: u32 = @intCast(by << block_shift);
    const x1 = @min(x0 + 8, img.width);
    const y1 = @min(y0 + 8, img.height);
    var sum: u32 = 0;
    var lo: u8 = 255;
    var hi: u8 = 0;
    var buf: [8]u8 = undefined;
    var y = y0;
    while (y < y1) : (y += 1) {
        for (blockRow(img, x0, x1 - x0, y, look, &buf)) |v| {
            sum += v;
            lo = @min(lo, v);
            hi = @max(hi, v);
        }
    }
    return .{ .lo = lo, .hi = hi, .mean = @intCast(sum / ((x1 - x0) * (y1 - y0))) };
}

/// The mean of every block that has an edge into `means` (0 for a flat one) and how many blocks
/// have each range into `ranges`. Returns the threshold for a place with no edge near it.
fn measure(img: Image, means: []u8, ranges: *Ranges) u8 {
    const bw = blockCount(img.width);
    const bh = blockCount(img.height);
    ranges.* = @splat(0);
    var global_sum: u64 = 0;
    var global_n: u64 = 0;
    for (0..bh) |by| {
        for (0..bw) |bx| {
            const b = blockOf(img, bx, by, .plain);
            ranges[b.hi - b.lo] += 1;
            // A flat block carries no edge; marking it as such lets the smoothing
            // pass in `threshold` give it a neighbour's threshold rather than
            // splitting noise into modules.
            const edge = b.hi - b.lo >= min_contrast;
            means[by * bw + bx] = if (edge) b.mean else 0;
            if (edge) {
                global_sum += b.mean;
                global_n += 1;
            }
        }
    }
    return if (global_n > 0) @intCast(global_sum / global_n) else 128;
}

/// `binarize` for a noisy frame. Each pixel is its 3x3 mean, which takes two thirds of the noise
/// away; an edge is a range well over that of the blocks where nothing is drawn, instead of a
/// fixed one; and a block's threshold is the middle of its range, not its mean, which leans to
/// whichever colour has more of the block.
fn binarizeSmoothed(img: Image, out: *Bitmap, means: []u8) void {
    const blocks = blockCount(img.width) * blockCount(img.height);
    const bw = blockCount(img.width);
    // The ranges are needed once more when the limit is known. The bitmap is not written yet and
    // has room for them: 8 pixels a byte against 64 a block, and `validate` refuses the sizes
    // (under 21) where a partial block could matter.
    const range_of = out.bits[0..blocks];
    var ranges: Ranges = @splat(0);
    for (means[0..blocks], range_of, 0..) |*middle, *range, i| {
        const b = blockOf(img, i % bw, i / bw, .smooth);
        middle.* = @intCast((@as(u32, b.lo) + b.hi) / 2);
        range.* = b.hi - b.lo;
        ranges[range.*] += 1;
    }
    const limit = edgeLimit(&ranges);

    var global_sum: u64 = 0;
    var global_n: u64 = 0;
    for (means[0..blocks], range_of) |*middle, range| {
        if (range >= limit) {
            global_sum += middle.*;
            global_n += 1;
        } else middle.* = 0;
    }
    // With no edge in the frame there is nothing to see, and 0 makes every pixel light: a threshold
    // anywhere near the paper would cut its noise into specks for the finder search to go through.
    threshold(img, out, means, if (global_n > 0) @intCast(global_sum / global_n) else 0, .smooth);
}

/// The range from which a block of a smoothed noisy frame has an edge. The noise is the quietest
/// tenth of the blocks that have any range at all (a saturated area has none and says nothing
/// about it). In a frame of paper and noise no block reaches it, and the bitmap stays one colour.
fn edgeLimit(ranges: *const Ranges) u32 {
    const still = 4;
    var live: u32 = 0;
    for (ranges[still..]) |c| live += c;
    const noise = quantile(ranges, still, live / 10);
    return @max(min_contrast, noise * edge_over_noise / 10);
}

/// Write the bitmap: a pixel is dark when it is below the average of the blocks with an edge in
/// the 5x5 around its own, or below `global` when there is none.
fn threshold(img: Image, out: *Bitmap, means: []const u8, global: u8, comptime look: Look) void {
    const bw = blockCount(img.width);
    const bh = blockCount(img.height);
    for (0..bh) |by| {
        for (0..bw) |bx| {
            var sum: u32 = 0;
            var n: u32 = 0;
            var dy: i32 = -2;
            while (dy <= 2) : (dy += 1) {
                var dx: i32 = -2;
                while (dx <= 2) : (dx += 1) {
                    const nx = @as(i32, @intCast(bx)) + dx;
                    const ny = @as(i32, @intCast(by)) + dy;
                    if (nx < 0 or ny < 0 or nx >= bw or ny >= bh) continue;
                    const v = means[@as(usize, @intCast(ny)) * bw + @as(usize, @intCast(nx))];
                    if (v == 0) continue;
                    sum += v;
                    n += 1;
                }
            }
            const limit: u8 = if (n > 0) @intCast(sum / n) else global;

            const x0: u32 = @intCast(bx << block_shift);
            const y0: u32 = @intCast(by << block_shift);
            const x1 = @min(x0 + 8, img.width);
            const y1 = @min(y0 + 8, img.height);
            var buf: [8]u8 = undefined;
            var y = y0;
            while (y < y1) : (y += 1) {
                for (blockRow(img, x0, x1 - x0, y, look, &buf), x0..) |v, x| out.set(@intCast(x), y, v < limit);
            }
        }
    }
}

// ── finder location ─────────────────────────────────────────────────────────
// The 1:1:3:1:1 dark:light:dark:light:dark run is what makes a QR symbol
// findable from any angle, and it is scanned for on rows first, then confirmed
// on the column through each candidate. Confirming is what rejects the ordinary
// run of five bands that any picture of a fence produces.

const Finder = struct {
    x: f32,
    y: f32,
    /// Mean of the scan-line unit over every row that hit this pattern. Stable,
    /// and what the triple search compares between candidates.
    module: f32,
    /// Largest unit any single row measured. That row is the one through the
    /// centre, which is the only chord whose length is a fixed function of the
    /// tilt; see `orient`.
    peak: f32,
    hits: u32 = 1,
};

/// How many candidates are kept. The 1:1:3:1:1 run occurs inside the data
/// region too, and more often the larger the symbol is — a list of sixteen
/// fills with false positives before the third real finder is reached, and the
/// symbol is then missed for want of a slot rather than for anything to do with
/// the picture. The ring test in `locateFinders` removes most of them, but the
/// relaxed pass has no such filter and is exactly the pass small, marginal
/// symbols depend on. Sixty-four holds every case measured; the cost of the
/// ceiling is the triple search below, which is cubic.
const max_candidates = 64;

fn ratioOk(runs: [5]u32) ?f32 {
    var total: u32 = 0;
    for (runs) |r| {
        if (r == 0) return null;
        total += r;
    }
    if (total < 7) return null;
    // Each unit is total/7; allow half a unit of slack per band, which is what
    // survives a symbol photographed small without accepting everything.
    const unit = @as(f32, @floatFromInt(total)) / 7.0;
    const slack = unit / 2.0;
    const want = [5]f32{ 1, 1, 3, 1, 1 };
    for (runs, want) |got, w| {
        const diff = @abs(@as(f32, @floatFromInt(got)) - w * unit);
        if (diff > w * slack) return null;
    }
    return unit;
}

/// Walk the column through a row candidate, collecting the same five bands.
/// Returns the unit size AND the true centre of the middle band — the row that
/// happened to trigger the candidate is somewhere inside the finder, not at its
/// middle, so taking `y` as the centre biases every symbol downward by half a
/// finder. That error is under a module and still moves every sampling point.
///
/// `row_unit` is the unit the row measured. `consider` refuses a column unit over twice that, and
/// `ratioOk` a band over one and a half times its share, so no band of an accepted column is over
/// 9 row units (the centre) or 3 (the others). The walk stops there: without that bound an image of
/// bars as tall as itself was walked from end to end for every row and every candidate on it.
fn confirmVertical(b: *const Bitmap, cx: u32, cy: u32, row_unit: f32) ?struct { unit: f32, centre: f32 } {
    if (!b.get(cx, cy)) return null;
    // `row_unit` comes from a row of at most `max_dimension` pixels, so these fit.
    const outer: u32 = @intFromFloat(@ceil(row_unit * 3) + 1);
    const middle: u32 = @intFromFloat(@ceil(row_unit * 9) + 1);
    var runs = @as([5]u32, @splat(0));

    // Up from the candidate: the rest of the centre band, then light, then dark.
    var y: i32 = @intCast(cy);
    while (y >= 0 and runs[2] <= middle and b.get(cx, @intCast(y))) : (y -= 1) runs[2] += 1;
    if (runs[2] > middle) return null;
    const top_of_centre = y + 1; // first dark row of the centre band
    while (y >= 0 and runs[1] <= outer and !b.get(cx, @intCast(y))) : (y -= 1) runs[1] += 1;
    if (runs[1] > outer) return null;
    while (y >= 0 and runs[0] <= outer and b.get(cx, @intCast(y))) : (y -= 1) runs[0] += 1;
    if (runs[0] > outer) return null;

    // Down from just below it.
    const h: i32 = @intCast(b.height);
    y = @as(i32, @intCast(cy)) + 1;
    while (y < h and runs[2] <= middle and b.get(cx, @intCast(y))) : (y += 1) runs[2] += 1;
    if (runs[2] > middle) return null;
    const bottom_of_centre = y - 1; // last dark row of the centre band
    while (y < h and runs[3] <= outer and !b.get(cx, @intCast(y))) : (y += 1) runs[3] += 1;
    if (runs[3] > outer) return null;
    while (y < h and runs[4] <= outer and b.get(cx, @intCast(y))) : (y += 1) runs[4] += 1;
    if (runs[4] > outer) return null;

    const unit = ratioOk(runs) orelse return null;
    const centre = (@as(f32, @floatFromInt(top_of_centre)) + @as(f32, @floatFromInt(bottom_of_centre))) / 2;
    return .{ .unit = unit, .centre = centre };
}

// ── connected components ────────────────────────────────────────────────────
// A finder is a dark ring with a dark square inside it, and "inside" is a
// statement about connectivity: the outer band left of the centre and the outer
// band right of it are THE SAME dark region, joined above and below where the
// scan line cannot see. A fence, a barcode, a line of text — everything else
// that produces a 1:1:3:1:1 run — has three separate regions instead.
//
// That test needs component labels, and labels normally need an integer per
// pixel, which is 16x this module's whole scratch buffer. They do not have to:
// labelling by RUNS rather than pixels needs one row of runs plus a union-find
// over the labels themselves, and the row scan already produces the runs. The
// candidate test then reads the labels of the three dark runs it is looking at,
// in the same pass, with nothing stored per pixel at all.

const max_labels = 4096;

const Run = struct {
    x0: u32,
    x1: u32, // inclusive
    label: u16, // 0 = none available; the test then falls back
};

/// Union-find over run labels. Label 0 means "no label was available", which
/// happens when a picture has more dark regions than the table holds.
///
/// ⚠ This used to say the candidate test "treats it as 'cannot tell' and falls
/// back, rather than as a rejection, because an unlabelled finder is still a
/// finder". **The strict pass rejects it outright**: the ring test requires
/// `labels.find(d0.label) != 0`, and an unlabelled candidate therefore fails
/// `ring`, which the strict pass turns into a rejection. What actually rescues
/// such a picture is the RELAXED pass, which runs afterwards and does not
/// require the ring at all — a different mechanism from the one the sentence
/// named. Measured: with the table deliberately exhausted (13,184 isolated
/// specks, 1238x1238) the symbol is still read, in 16 ms — so the outcome the
/// sentence promised does hold, by another route. The claim about HOW was the
/// false part, which is the harder kind to notice.
const Labels = struct {
    parent: [max_labels]u16 = undefined,
    n: u16 = 1,

    fn create(self: *Labels) u16 {
        if (self.n >= max_labels) return 0;
        const l = self.n;
        self.parent[l] = l;
        self.n += 1;
        return l;
    }

    fn find(self: *Labels, a: u16) u16 {
        if (a == 0) return 0;
        var r = a;
        while (self.parent[r] != r) r = self.parent[r];
        // Path compression, so a long chain of merges stays cheap on the next
        // row rather than being walked again for every run in it.
        var walk = a;
        while (self.parent[walk] != r) {
            const next = self.parent[walk];
            self.parent[walk] = r;
            walk = next;
        }
        return r;
    }

    fn merge(self: *Labels, a: u16, b: u16) u16 {
        if (a == 0 or b == 0) return if (a == 0) b else a;
        const ra = self.find(a);
        const rb = self.find(b);
        if (ra == rb) return ra;
        // Lower label wins, which keeps the parent chains pointing backwards in
        // creation order and so keeps `find` shallow.
        const lo = @min(ra, rb);
        const hi = @max(ra, rb);
        self.parent[hi] = lo;
        return lo;
    }
};

/// Dark runs of one row, labelled by overlap with the row above.
fn scanRow(b: *const Bitmap, y: u32, out: []Run) []Run {
    var n: usize = 0;
    var x: u32 = 0;
    while (x < b.width) {
        if (!b.get(x, y)) {
            x += 1;
            continue;
        }
        const start = x;
        while (x < b.width and b.get(x, y)) x += 1;
        out[n] = .{ .x0 = start, .x1 = x - 1, .label = 0 };
        n += 1;
    }
    return out[0..n];
}

fn labelRow(labels: *Labels, prev: []const Run, cur: []Run) void {
    // Both rows are in order of x, so a run of the row above that ends left of one run ends left
    // of every later one: `first` only moves on. Comparing every pair cost the square of the
    // width per row on an image of thin bars.
    var first: usize = 0;
    for (cur) |*r| {
        var mine: u16 = 0;
        while (first < prev.len and prev[first].x1 + 1 < r.x0) first += 1;
        for (prev[first..]) |p| {
            if (@import("builtin").is_test) label_probes += 1;
            // 8-connectivity: a rotated pattern's rows step sideways by less
            // than a pixel per row at shallow angles but by a whole one at
            // steep angles, and 4-connectivity splits the ring in two there.
            if (r.x1 + 1 < p.x0) break;
            mine = if (mine == 0) labels.find(p.label) else labels.merge(mine, p.label);
        }
        r.label = if (mine == 0) labels.create() else mine;
    }
}

/// `runs` is two rows' worth, from the caller's scratch: `scanRow` fills one
/// while the other still holds the row above, which is what the labels are
/// assigned by. Sized from the image width rather than capped, because a cap
/// here is a cap on how much of a row is looked at.
fn locateFinders(b: *const Bitmap, out: *[max_candidates]Finder, strict: bool, runs: []Run) []Finder {
    var n: usize = 0;

    var labels: Labels = .{};
    const half = runs.len / 2;
    var prev: []Run = runs[0..0];
    var cur_buf = runs[0..half];
    var prev_buf = runs[half..][0..half];

    var y: u32 = 0;
    while (y < b.height) : (y += 1) {
        const cur = scanRow(b, y, cur_buf);
        labelRow(&labels, prev, cur);

        // Every three consecutive dark runs are a candidate: the two gaps
        // between them are the light bands, so the five counts fall out without
        // a state machine, and a run can open one candidate while closing
        // another — which is how two finders one module apart are both seen.
        if (cur.len >= 3) {
            for (0..cur.len - 2) |i| {
                const d0 = cur[i];
                const d1 = cur[i + 1];
                const d2 = cur[i + 2];
                const counts = [5]u32{
                    d0.x1 - d0.x0 + 1,
                    d1.x0 - d0.x1 - 1,
                    d1.x1 - d1.x0 + 1,
                    d2.x0 - d1.x1 - 1,
                    d2.x1 - d2.x0 + 1,
                };
                const ring = labels.find(d0.label) == labels.find(d2.label) and
                    labels.find(d0.label) != labels.find(d1.label) and
                    labels.find(d0.label) != 0;
                n = consider(b, out, n, counts, (d1.x0 + d1.x1) / 2, @as(f32, @floatFromInt(d1.x0 + d1.x1 + 1)) / 2.0, y, ring or !strict);
            }
        }

        prev = cur;
        const t = prev_buf;
        prev_buf = cur_buf;
        cur_buf = t;
    }
    return out[0..n];
}

/// Check one five-band window and merge it into the candidate list. `cx` is the
/// middle of the centre band; `ring` says the outer bands were found to be one
/// connected region and the centre band another.
fn consider(b: *const Bitmap, out: *[max_candidates]Finder, n_in: usize, count: [5]u32, cx: u32, xc: f32, y: u32, ring: bool) usize {
    var n = n_in;
    const unit = ratioOk(count) orelse return n;
    if (cx >= b.width) return n;

    // A row of five bands in the right ratio is common — a fence, a keyboard,
    // text. Two independent things reject it, and either will do.
    //
    // `ring` is the stronger and is what makes this rotation- and
    // damage-tolerant: it is a fact about the shape, needing no second scan
    // line to be intact. The vertical confirmation is the fallback for when the
    // label table ran out, and it is the weaker test — it requires the column
    // through the candidate to carry the ratio too, which a scratched finder
    // may not.
    if (!ring) return n;
    const v = confirmVertical(b, cx, y, unit) orelse return n;
    if (@abs(unit - v.unit) > unit) return n;
    // Pixel EDGE coordinates, like `Grid.at` and `alignmentRun`: pixel i spans
    // [i, i + 1), so the middle of the run [x0, x1] is (x0 + x1 + 1) / 2 and the
    // middle of the rows [top, bottom] is (top + bottom + 1) / 2. The centre used to
    // be taken in pixel INDEX coordinates (and the horizontal one floored on top),
    // a bias of up to three quarters of a pixel that is invisible at six pixels per
    // module and a quarter of a module at three.
    const fy: f32 = v.centre + 0.5;

    const fx: f32 = xc;
    // The size the triple search compares between finders is the LARGER of
    // the row's and the column's unit, not the row's alone. A plane tilted
    // about the vertical axis shortens horizontal runs twice over — by the
    // tilt itself and by the depth, which differs between the near and the far
    // finder — while the column through the same finder sees the depth only.
    // Rows alone put the near and far finders of a version 6 at 30 degrees
    // 29 % apart against 13 % for the same tilt about the horizontal axis, and
    // that difference alone is what pushed the true triple past `orient`'s
    // threshold. The larger chord is the less foreshortened one, whichever
    // axis it lies on (the same reasoning as `peak`).
    const size = @max(unit, v.unit);
    for (out[0..n]) |*f| {
        if (@abs(f.x - fx) < unit * 2 and @abs(f.y - fy) < unit * 3) {
            // A counted mean, not a running halving: the same finder is hit on
            // every row it spans, and `(old + new) / 2` weights the last row
            // most, which drags the centre toward the bottom of the pattern.
            const k: f32 = @floatFromInt(f.hits);
            f.x = (f.x * k + fx) / (k + 1);
            f.y = (f.y * k + fy) / (k + 1);
            f.module = (f.module * k + size) / (k + 1);
            f.peak = @max(f.peak, unit);
            f.hits += 1;
            return n;
        }
    }
    if (n < out.len) {
        out[n] = .{ .x = fx, .y = fy, .module = size, .peak = unit, .hits = 1 };
        n += 1;
    }
    return n;
}

// ── orientation and sampling ────────────────────────────────────────────────

const Corners = struct {
    tl: Finder,
    tr: Finder,
    bl: Finder,
    dimension: u32,
    /// Module size in pixels, corrected for the symbol's tilt — not the average
    /// of the three finders' estimates, which is what the scan lines measured.
    module: f32,
};

/// Of three finder centres, the top-left one is the corner of the right angle:
/// it is the vertex opposite the longest side. Which of the other two is the
/// top-right then follows from the sign of the cross product, which is what
/// makes this work at any rotation.
fn orient(f: []Finder) ?Corners {
    var picked: [3]u8 = undefined;
    return orientSkipping(f, &.{}, max_triple_score, &picked);
}

/// The worst `tripleScore` still taken for a symbol.
const max_triple_score = 0.4;
/// The same for `scanByEdges`. A tilt of 45 degrees scores 0.63 upright and over 0.7 when
/// the symbol is turned as well. Measured against 1.0, 1.5 and 3.0 (see SPEC, "Past 45 degrees, and rings broken by a tilt"):
/// 1.0 refuses symbols that read at 65 to 70 degrees, 1.5 gets most of them, 2.0 the last one,
/// 3.0 nothing more; no value gave a wrong payload or an extra symbol on frames without one.
const max_edge_score = 2.0;
/// How many triples `scanAll` samples, the best first, before a list of finders is given up: each
/// that does not read costs a grid fit and an alignment search, and a frame without a symbol has up
/// to `max_candidates` finder-like candidates, which is thousands of triples. Of 119 symbols read
/// in the measured frames (see SPEC) 114 were the best triple and 5 the second; a grid of six
/// symbols with one wrecked (a test) needs more than 8, because triples across neighbouring symbols
/// also form squares.
const max_triple_tries = 16;
/// How many triples `scanByEdges` looks at, the best first.
const max_edge_triples = 8;

/// `orient` that leaves out the triples in `skip` (indices into `f`, each in
/// ascending order), those that score worse than `limit` and those that measure no symbol (`cornersOf`), and says which triple it
/// took in `picked`. At most 255 candidates (`max_candidates` is 64).
fn orientSkipping(f: []Finder, skip: []const [3]u8, limit: f32, picked: *[3]u8) ?Corners {
    if (f.len < 3) return null;

    // More than three candidates is the normal case, not the exception: the
    // 1:1:3:1:1 run occurs inside the data region too, and the vertical
    // confirmation does not always reject it. So pick the triple that actually
    // looks like three corners of a square symbol rather than the first three
    // found — taking f[0..3] means one false positive inside the data ruins an
    // otherwise perfect read.
    var best_score: f32 = std.math.floatMax(f32);
    var best: Corners = undefined;
    for (0..f.len) |i| {
        for (i + 1..f.len) |j| {
            for (j + 1..f.len) |k| {
                const idx = [3]u8{ @intCast(i), @intCast(j), @intCast(k) };
                const skipped = for (skip) |sk| {
                    if (std.mem.eql(u8, &sk, &idx)) break true;
                } else false;
                if (skipped) continue;
                const t = [3]Finder{ f[i], f[j], f[k] };
                const sc = tripleScore(t) orelse continue;
                if (!(sc <= limit) or !(sc < best_score)) continue;
                // A triple that scores well but measures no symbol (three finders of different
                // symbols, far apart, can be a perfect square) is passed over, not taken for the end.
                best = cornersOf(t, limit) orelse continue;
                best_score = sc;
                picked.* = idx;
            }
        }
    }
    return if (best_score <= limit) best else null;
}

/// One triple of a finder list (indices), how well it forms three corners of a square, the symbol it
/// measures, and whether the bitmap has a timing pattern between its finders (`timingEvidence`).
const Ranked = struct { idx: [3]u8, score: f32, corners: Corners, plausible: bool };

/// The share of timing pairs that must alternate for `rankTriples` to put a triple ahead of those
/// that do not. In the measured sheets a label's own triple has 1.0 and the squares across labels are
/// mostly under 0.4; a symbol turned 60 degrees read at 0.6 (it then stands behind the plausible
/// triples, which costs it a try, not the read). Nothing is dropped below it.
const min_timing_evidence = 0.7;

/// The best `out.len` triples of `f` that score at most `limit` and measure a symbol (`cornersOf`
/// is not null), best first, in ONE pass over the triples; equal scores keep the order of the indices.
/// Taking them one after another is what `orientSkipping` with a growing skip list does, one full
/// pass for each. (The list is cubic in `f.len`, and a frame without a symbol has tens of
/// finder-like candidates: sixty-four passes each of the four transforms `scanAll` tries made a
/// noise frame cost 16 times what `scan` does.)
///
/// With a bitmap, the triples that have a timing pattern between their finders come first, each
/// group by score. A sheet of labels of one size has hundreds of triples of finders from DIFFERENT
/// labels that are perfect squares and score as well as the real ones (the same noise on every
/// label, longer legs); none of them has anything between its finders, and without this they fill
/// the list before a label's own triple. Nothing is dropped: a symbol whose timing pattern is
/// damaged still stands in the list, behind the plausible ones.
fn rankTriples(b: ?*const Bitmap, f: []const Finder, limit: f32, out: []Ranked) usize {
    var n: usize = 0;
    for (0..f.len) |i| {
        for (i + 1..f.len) |j| {
            for (j + 1..f.len) |k| {
                const sc = tripleScore(.{ f[i], f[j], f[k] }) orelse continue;
                if (!(sc <= limit)) continue;
                // A triple that scores worse than the last one in a full list can still beat it
                // when the last one is not plausible and it is: that takes the measurement below.
                if (n == out.len and !(sc < out[n - 1].score) and (b == null or out[n - 1].plausible)) continue;
                // Not before the lines above: only a triple that could make the list is measured.
                const c = cornersOf(.{ f[i], f[j], f[k] }, limit) orelse continue;
                const plausible = if (b) |bm| timingEvidence(bm, c) >= min_timing_evidence else false;
                if (n == out.len) {
                    const last = out[n - 1];
                    if (!ahead(plausible, sc, last.plausible, last.score)) continue;
                } else n += 1;
                var pos = n - 1;
                while (pos > 0 and ahead(plausible, sc, out[pos - 1].plausible, out[pos - 1].score)) : (pos -= 1) out[pos] = out[pos - 1];
                out[pos] = .{ .idx = .{ @intCast(i), @intCast(j), @intCast(k) }, .score = sc, .corners = c, .plausible = plausible };
            }
        }
    }
    return n;
}

/// Whether a triple (plausible, score) is listed before another: plausible ones first, then by score;
/// equal in both, the earlier stays ahead.
fn ahead(plausible: bool, score: f32, other_plausible: bool, other_score: f32) bool {
    if (plausible != other_plausible) return plausible;
    return score < other_score;
}

/// The corners, module size and symbol size that a triple of finders stands for, or null when
/// it measures nothing a symbol can be (`limit` as in `orientSkipping`).
fn cornersOf(best: [3]Finder, limit: f32) ?Corners {
    const a = best[0];
    const b = best[1];
    const c = best[2];

    const dab = dist2(a, b);
    const dbc = dist2(b, c);
    const dac = dist2(a, c);

    var tl: Finder = undefined;
    var p: Finder = undefined;
    var q: Finder = undefined;
    if (dab >= dbc and dab >= dac) {
        tl = c;
        p = a;
        q = b;
    } else if (dbc >= dab and dbc >= dac) {
        tl = a;
        p = b;
        q = c;
    } else {
        tl = b;
        p = a;
        q = c;
    }

    // Cross product of (p - tl) x (q - tl). Image coordinates put y downwards,
    // so the system is left-handed and the sign reads the opposite way round
    // from the usual convention: POSITIVE means p is the top-right. Getting this
    // backwards transposes the symbol, which still samples cleanly and still
    // produces a plausible grid — it just decodes to nothing.
    const cross = (p.x - tl.x) * (q.y - tl.y) - (p.y - tl.y) * (q.x - tl.x);
    const tr = if (cross > 0) p else q;
    const bl = if (cross > 0) q else p;

    // The module estimates arrive from horizontal and vertical scan lines, and
    // those chords are longer than a module whenever the symbol is rotated: a
    // line through the centre of a square whose sides sit at angle t to the
    // axes crosses it in s / cos(t), for every one of the concentric rings
    // alike. So the 1:1:3:1:1 ratio survives any rotation — which is why the
    // finders are still located — while the SIZE that comes with it is
    // inflated by 1 / cos(t), and it is the size that sets the version.
    //
    // t is the angle of the top edge, which is the direction tl -> tr. A square
    // is unchanged by a quarter turn, so wrap into [-45, 45]: past that the
    // scan line is crossing what is now the other pair of sides.
    const quarter: f32 = std.math.pi / 2.0;
    const raw = std.math.atan2(tr.y - tl.y, tr.x - tl.x);
    const tilt = @mod(raw + quarter / 2.0, quarter) - quarter / 2.0;

    const module = (tl.peak + tr.peak + bl.peak) / 3 * @cos(tilt);
    if (module <= 0.5) return null;

    // Centre-to-centre spans (dimension - 7) modules.
    const span = @sqrt(dist2(tl, tr));
    const dim_f = span / module + 7.0;
    // Snap to the NEAREST legal symbol size (17 + 4 * version); a fraction of a
    // module of error otherwise lands between two versions. (Rounded down, a
    // measurement of 40.2 modules became 37 although 41 is the nearer size: a
    // tilt about the horizontal axis foreshortens the span a little and the
    // symbol then read one version too small.)
    // A leg foreshortened enough makes a version 1 measure 18 modules. `sampleByEdges`
    // finds the size on its own, so past `max_triple_score` the nearest one will do.
    const largest: f32 = @floatFromInt(qr.max_size);
    const measured = if (limit > max_triple_score) std.math.clamp(dim_f, 21.0, largest) else dim_f;
    if (!(measured >= 19.0 and measured <= largest + 2.0)) return null;
    const version_steps = @round((measured - 17.0) / 4.0);
    const dimension: u32 = 17 + 4 * @as(u32, @intFromFloat(@max(version_steps, 1.0)));
    if (dimension < 21 or dimension > qr.max_size) return null;

    return .{ .tl = tl, .tr = tr, .bl = bl, .dimension = dimension, .module = module };
}

/// How much a triple deviates from three corners of a square: the two legs
/// should be equal, the hypotenuse sqrt(2) times a leg, and the three module
/// estimates should agree. Lower is better; null means degenerate.
fn tripleScore(t: [3]Finder) ?f32 {
    var d = [3]f32{ @sqrt(dist2(t[0], t[1])), @sqrt(dist2(t[1], t[2])), @sqrt(dist2(t[0], t[2])) };
    std.mem.sort(f32, &d, {}, std.sort.asc(f32));
    if (d[0] < 1.0) return null; // two candidates on top of each other

    const leg = (d[0] + d[1]) / 2;
    const leg_err = @abs(d[1] - d[0]) / leg;
    const hyp_err = @abs(d[2] - leg * @sqrt(2.0)) / d[2];

    var mmin = t[0].module;
    var mmax = t[0].module;
    for (t[1..]) |f| {
        mmin = @min(mmin, f.module);
        mmax = @max(mmax, f.module);
    }
    if (mmin <= 0) return null;
    const mod_err = (mmax - mmin) / mmin;

    return leg_err + hyp_err + mod_err;
}

fn dist2(a: Finder, b: Finder) f32 {
    const dx = a.x - b.x;
    const dy = a.y - b.y;
    return dx * dx + dy * dy;
}

/// Module coordinates to image coordinates:
///
///     x' = (ax*x + bx*y + cx) / w,   y' = (ay*x + by*y + cy) / w,
///     w  = gx*x + gy*y + 1
///
/// With `gx = gy = 0` that is an affine map, which is what three finder centres
/// can determine and what this was until the tilt was measured. The two extra
/// terms are what a plane seen off-axis needs: they are the reason the far edge
/// of a tilted symbol is narrower than the near one, and no amount of fitting an
/// affine map to good landmarks can express it.
const Grid = struct {
    ax: f32,
    bx: f32,
    cx: f32,
    ay: f32,
    by: f32,
    cy: f32,
    gx: f32 = 0,
    gy: f32 = 0,

    /// Image position of the centre of module (col, row).
    fn at(self: Grid, col: f32, row: f32) [2]f32 {
        const x = col + 0.5;
        const y = row + 0.5;
        const w = self.gx * x + self.gy * y + 1;
        // A vanishing denominator is a point on the horizon: it has no image,
        // and returning something enormous lets the bounds check in `sample`
        // reject it instead of producing a plausible wrong pixel.
        if (@abs(w) < 1e-6) return .{ 1e30, 1e30 };
        return .{
            (self.ax * x + self.bx * y + self.cx) / w,
            (self.ay * x + self.by * y + self.cy) / w,
        };
    }
};

/// The grid the three finder centres imply. Each sits 3.5 modules in from its
/// corner, which is what fixes the mapping from three points.
fn gridFromCorners(c: Corners) Grid {
    const df: f32 = @floatFromInt(c.dimension);
    const ux = (c.tr.x - c.tl.x) / (df - 7.0);
    const uy = (c.tr.y - c.tl.y) / (df - 7.0);
    const vx = (c.bl.x - c.tl.x) / (df - 7.0);
    const vy = (c.bl.y - c.tl.y) / (df - 7.0);
    return .{
        .ax = ux,
        .bx = vx,
        .cx = c.tl.x - 3.5 * ux - 3.5 * vx,
        .ay = uy,
        .by = vy,
        .cy = c.tl.y - 3.5 * uy - 3.5 * vy,
    };
}

fn sample(b: *const Bitmap, c: Corners, grid: Grid) Error!Found {
    const dim = c.dimension;
    var m: qr.Matrix = .{};
    m.size = @intCast(dim);

    for (0..dim) |row| {
        for (0..dim) |col| {
            const p = grid.at(@floatFromInt(col), @floatFromInt(row));
            if (!insideImage(b, p)) return Error.NotFound;
            const ix: u32 = @intFromFloat(p[0]);
            const iy: u32 = @intFromFloat(p[1]);
            m.setDark(@intCast(col), @intCast(row), b.get(ix, iy));
        }
    }

    return .{ .matrix = m, .module_px = c.module };
}

// ── grid refinement ─────────────────────────────────────────────────────────
// Three points fix an affine map exactly, which sounds sufficient and is not:
// "exactly" means every measurement error in those three points lands undiluted
// in the map, and the map is then extrapolated across the whole symbol. At
// version 37 the far corner is 158 modules from the origin, so half a pixel of
// error in a finder centre is half a module of error where it matters, and the
// sampler reads the neighbouring module. Measured: a rotated version 37 at 3
// pixels per module read about 40 % of the time.
//
// The alignment patterns are the fix, and they are the reason they exist. They
// are landmarks with known module coordinates spread over the whole symbol, so
// fitting the map to all of them by least squares both anchors the far corner
// and averages the noise down instead of extrapolating it up.
//
// Still affine, not projective. A photograph taken off-axis needs a projective
// map and this is not one; what this does is stop an *affine* symbol from
// drifting, which is the failure that was measured. See SPEC.

/// Least-squares fit of a `Grid` to correspondences (module centre -> image
/// point). Accumulated in f64: at version 40 the normal equations carry sums of
/// squares of coordinates up to 170, over up to 49 points, and f32 loses the
/// small corrections that are the entire point of doing this.
const Fit = struct {
    n: f64 = 0,
    sx: f64 = 0,
    sy: f64 = 0,
    sxx: f64 = 0,
    sxy: f64 = 0,
    syy: f64 = 0,
    tx: f64 = 0,
    ty: f64 = 0,
    txx: f64 = 0,
    txy: f64 = 0,
    tyx: f64 = 0,
    tyy: f64 = 0,

    /// `mx`, `my` are module indices; the +0.5 is what makes them module
    /// *centres*, which is the convention `Grid.at` samples on. Fitting on the
    /// index and sampling on the centre differ by half a module in both axes —
    /// a grid that is uniformly wrong, which decodes exactly never and looks
    /// like a detection problem.
    fn add(self: *Fit, mx: f32, my: f32, ix: f32, iy: f32) void {
        const x: f64 = mx + 0.5;
        const y: f64 = my + 0.5;
        const u: f64 = ix;
        const v: f64 = iy;
        self.n += 1;
        self.sx += x;
        self.sy += y;
        self.sxx += x * x;
        self.sxy += x * y;
        self.syy += y * y;
        self.tx += u;
        self.ty += v;
        self.txx += x * u;
        self.txy += y * u;
        self.tyx += x * v;
        self.tyy += y * v;
    }

    /// Solve both 3x3 normal-equation systems. They share a matrix, so it is
    /// inverted once by cofactors; null when the points are collinear, which
    /// makes the determinant vanish and any "solution" arbitrary.
    fn solve(self: Fit) ?Grid {
        const m = [3][3]f64{
            .{ self.sxx, self.sxy, self.sx },
            .{ self.sxy, self.syy, self.sy },
            .{ self.sx, self.sy, self.n },
        };
        const c00 = m[1][1] * m[2][2] - m[1][2] * m[2][1];
        const c01 = m[1][2] * m[2][0] - m[1][0] * m[2][2];
        const c02 = m[1][0] * m[2][1] - m[1][1] * m[2][0];
        const det = m[0][0] * c00 + m[0][1] * c01 + m[0][2] * c02;
        if (@abs(det) < 1e-9) return null;

        const c10 = m[0][2] * m[2][1] - m[0][1] * m[2][2];
        const c11 = m[0][0] * m[2][2] - m[0][2] * m[2][0];
        const c12 = m[0][1] * m[2][0] - m[0][0] * m[2][1];
        const c20 = m[0][1] * m[1][2] - m[0][2] * m[1][1];
        const c21 = m[0][2] * m[1][0] - m[0][0] * m[1][2];
        const c22 = m[0][0] * m[1][1] - m[0][1] * m[1][0];

        const inv = [3][3]f64{
            .{ c00 / det, c10 / det, c20 / det },
            .{ c01 / det, c11 / det, c21 / det },
            .{ c02 / det, c12 / det, c22 / det },
        };
        const rx = [3]f64{ self.txx, self.txy, self.tx };
        const ry = [3]f64{ self.tyx, self.tyy, self.ty };

        // A whole-struct literal, and the perspective terms spelled out rather
        // than left to `Grid`'s declared defaults. This used to be
        // `var g: Grid = undefined;` followed by six field assignments, which
        // silently skipped `gx` and `gy`: `= undefined` does not apply default
        // field values, so an affine fit returned a grid whose perspective terms
        // were whatever the stack held. `Grid.at` divides by
        // `gx*x + gy*y + 1`, so every sampled module moved by an amount that
        // depended on the caller's stack, and the large symbols — where the
        // module coordinates are biggest and so the error is multiplied most —
        // failed to decode. Debug and ReleaseSafe fill `undefined` with 0xaa,
        // which reads back as a float near zero and hid it; ReleaseFast does
        // not. Being affine is a *result* of this fit, so it is written down.
        return .{
            .ax = @floatCast(inv[0][0] * rx[0] + inv[0][1] * rx[1] + inv[0][2] * rx[2]),
            .bx = @floatCast(inv[1][0] * rx[0] + inv[1][1] * rx[1] + inv[1][2] * rx[2]),
            .cx = @floatCast(inv[2][0] * rx[0] + inv[2][1] * rx[1] + inv[2][2] * rx[2]),
            .ay = @floatCast(inv[0][0] * ry[0] + inv[0][1] * ry[1] + inv[0][2] * ry[2]),
            .by = @floatCast(inv[1][0] * ry[0] + inv[1][1] * ry[1] + inv[1][2] * ry[2]),
            .cy = @floatCast(inv[2][0] * ry[0] + inv[2][1] * ry[1] + inv[2][2] * ry[2]),
            .gx = 0,
            .gy = 0,
        };
    }
};

/// One measured correspondence: where a module is, and where its centre was
/// found in the image.
const Landmark = struct { mx: f32, my: f32, ix: f32, iy: f32 };

/// Three finder centres and every alignment pattern: 3 + 7*7 - 3 at the largest
/// version.
const max_landmarks = 52;

/// The two grids a set of landmarks supports. Both are offered rather than one
/// chosen, because which is better is a question about the picture — a
/// projective fit to landmarks that are all slightly wrong is worse than an
/// affine one — and the module already has a referee for exactly that kind of
/// question in `sampleBestDimension`.
const Grids = struct {
    affine: Grid,
    projective: ?Grid,
};

/// Collect landmarks and fit. Returns the finder-only grid when there is nothing
/// better: version 1 has no alignment patterns at all, and a symbol whose
/// patterns are unreadable is better served by the corners than by a fit to two
/// points.
fn refine(b: *const Bitmap, c: Corners, grid: Grid) Grids {
    const version: u6 = @intCast((c.dimension - 17) / 4);
    var centres_buf: [7]u16 = undefined;
    const centres = qr.alignmentCentres(version, &centres_buf);
    if (centres.len == 0) return .{ .affine = grid, .projective = null };

    var marks: [max_landmarks]Landmark = undefined;
    var n: usize = 0;

    // The finder centres are measurements too, and good ones — they anchor the
    // three corners no alignment pattern reaches.
    const dim_f: f32 = @floatFromInt(c.dimension);
    marks[0] = .{ .mx = 3.0, .my = 3.0, .ix = c.tl.x, .iy = c.tl.y };
    marks[1] = .{ .mx = dim_f - 4.0, .my = 3.0, .ix = c.tr.x, .iy = c.tr.y };
    marks[2] = .{ .mx = 3.0, .my = dim_f - 4.0, .ix = c.bl.x, .iy = c.bl.y };
    n = 3;

    // Search, refit, search again. `findAlignment` looks within about 1.5
    // modules of where the current grid predicts, and under perspective a grid
    // fitted to the near landmarks mispredicts the far ones by more than that.
    // Each pass therefore reaches patterns the last one could not, and stops
    // when a pass finds nothing new. Two passes is usually enough; the third is
    // for the steep cases.
    // Every intersection of the centre lines carries a pattern except the three
    // that would sit under a finder.
    const expected = centres.len * centres.len - 3;

    var current = grid;
    for (0..4) |pass| {
        const before = n;
        // The window widens as the passes go on. A first pass looking five
        // modules out would find dark specks in the data; a first pass looking
        // 1.5 modules out cannot reach where a 20-degree tilt puts the far
        // pattern. So look close while the grid is only a guess, and further
        // once the guess has been corrected by whatever the close look found.
        const reach_modules = 1.5 + 4.0 * @as(f32, @floatFromInt(pass));
        for (centres) |ay| {
            for (centres) |ax| {
                // The three corners carry finders, not alignment patterns.
                const first = centres[0];
                const last = centres[centres.len - 1];
                if ((ax == first and ay == first) or
                    (ax == last and ay == first) or
                    (ax == first and ay == last)) continue;

                const mx: f32 = @floatFromInt(ax);
                const my: f32 = @floatFromInt(ay);
                if (alreadyFound(marks[0..n], mx, my)) continue;
                const hit = findAlignment(b, current.at(mx, my), c.module, reach_modules, current, mx, my) orelse continue;
                if (n < marks.len) {
                    marks[n] = .{ .mx = mx, .my = my, .ix = hit[0], .iy = hit[1] };
                    n += 1;
                }
            }
        }
        if (n != before) {
            // Drop what the fit cannot account for before refitting, not after
            // the loop: a false landmark from a wide window would otherwise
            // steer the very prediction the next pass searches around.
            n = dropOutliers(&marks, n, c.module);
            // Refit with everything found so far, projectively once there is
            // enough to support it — the next pass predicts through this grid,
            // and under tilt an affine prediction is exactly what put the far
            // patterns out of reach in the first place.
            const affine = fitAffine(marks[0..n]) orelse current;
            current = fitProjective(marks[0..n]) orelse affine;
        }
        // Stop when there is nothing left to look for — NOT when a pass found
        // nothing new. Those are different: a pass that finds nothing is the
        // normal way a narrow window fails, and stopping there is what kept the
        // widening from ever happening. A version 2-6 symbol's one alignment
        // pattern sits more than 1.5 modules from where an affine grid predicts
        // it past about 15 degrees of tilt, and was found at 3 modules by a
        // pass this loop used to return before reaching.
        if (n - 3 == expected) break;
    }

    // Four landmarks is what a projective map needs and no fewer: three finder
    // centres plus the one alignment pattern a version 2-6 symbol carries. That
    // case is exactly determined rather than fitted, which is fine — it is the
    // classic four-corner arrangement — and it is also the commonest symbol
    // size there is, so refusing it would leave the fix for large symbols only.
    if (n < 4) return .{ .affine = current, .projective = null };

    n = dropOutliers(&marks, n, c.module);
    if (n < 4) return .{ .affine = fitAffine(marks[0..n]) orelse current, .projective = null };

    const affine = fitAffine(marks[0..n]) orelse current;

    // Only offer a projective grid when there is something for it to explain.
    // Two extra degrees of freedom always fit the landmarks at least as well,
    // and the timing patterns — the referee downstream — run along two lines
    // near the edges, so a grid bent to satisfy them can be wrong in the middle
    // where nothing is watching. Measured: a version 7 at 135 degrees, flat,
    // read with the affine grid and failed with the projective one that scored
    // higher on timing.
    //
    // The test is physical rather than statistical: if the flat model already
    // places every landmark to within a quarter of a module, the symbol is flat.
    const rms = @sqrt(residual(affine, marks[0..n]) / @as(f32, @floatFromInt(n)));
    if (rms < 0.25 * c.module) return .{ .affine = affine, .projective = null };

    return .{ .affine = affine, .projective = fitProjective(marks[0..n]) };
}

/// Drop landmarks an affine fit cannot account for, and repeat. The search
/// window widens with each pass, and a wide window over a data region can return
/// a dark module that crosses like an alignment pattern; one such landmark drags
/// a least-squares fit by rather more than nothing. A module of error is far
/// more than a real pattern shows and far less than a false one does.
///
/// Affine deliberately, even though the map may be projective: the question here
/// is "is this landmark like the others", and a model with two spare degrees of
/// freedom is exactly the one that can bend to accommodate the odd one out.
///
/// The three finder centres are never dropped — they are what the orientation
/// was built on, and a fit that excludes them is a fit to a different symbol.
fn dropOutliers(marks: *[max_landmarks]Landmark, n_in: usize, module: f32) usize {
    var n = n_in;
    for (0..2) |_| {
        if (n < 5) break;
        const fitted = fitAffine(marks[0..n]) orelse break;
        var kept: usize = 3;
        for (marks[3..n]) |k| {
            const p = fitted.at(k.mx, k.my);
            const dx = p[0] - k.ix;
            const dy = p[1] - k.iy;
            if (dx * dx + dy * dy > module * module) continue;
            marks[kept] = k;
            kept += 1;
        }
        if (kept == n) break;
        n = kept;
    }
    return n;
}

fn alreadyFound(marks: []const Landmark, mx: f32, my: f32) bool {
    for (marks) |k| {
        if (k.mx == mx and k.my == my) return true;
    }
    return false;
}

fn fitAffine(marks: []const Landmark) ?Grid {
    var fit: Fit = .{};
    for (marks) |k| fit.add(k.mx, k.my, k.ix, k.iy);
    return fit.solve();
}

/// Fit the full projective map, perspective terms and all.
///
/// The direct linear transform: each correspondence gives two equations that are
/// linear in the eight unknowns once the map is written as
/// `u * (gx*x + gy*y + 1) = ax*x + bx*y + cx`, so eight unknowns come out of a
/// normal-equation solve over however many landmarks there are.
///
/// **Both point sets are normalised first**, and that is not a nicety. Module
/// coordinates run to 177 and image coordinates to a couple of thousand, so the
/// design matrix carries entries from 1 to `x*u`, around 1e5, and squaring that
/// into normal equations costs more digits than the answer has. Translating each
/// set to its centroid and scaling it to a mean radius of sqrt(2) — Hartley's
/// normalisation — brings every entry to order 1, and the map is transformed
/// back afterwards.
///
/// An alternating scheme was tried first, holding the perspective terms while
/// refitting the affine part and vice versa, because it reuses the 3x3 solver
/// already here. It minimises the right objective and it converges, at a rate
/// that made it useless: on exact synthetic data, forty rounds still had it a
/// fifth of the way to the answer.
fn fitProjective(marks: []const Landmark) ?Grid {
    if (marks.len < 4) return null;

    // ── normalisation ───────────────────────────────────────────────────────
    var mx_mean: f64 = 0;
    var my_mean: f64 = 0;
    var ix_mean: f64 = 0;
    var iy_mean: f64 = 0;
    for (marks) |k| {
        mx_mean += k.mx + 0.5;
        my_mean += k.my + 0.5;
        ix_mean += k.ix;
        iy_mean += k.iy;
    }
    const count: f64 = @floatFromInt(marks.len);
    mx_mean /= count;
    my_mean /= count;
    ix_mean /= count;
    iy_mean /= count;

    var m_rad: f64 = 0;
    var i_rad: f64 = 0;
    for (marks) |k| {
        m_rad += @sqrt(sq(k.mx + 0.5 - mx_mean) + sq(k.my + 0.5 - my_mean));
        i_rad += @sqrt(sq(@as(f64, k.ix) - ix_mean) + sq(@as(f64, k.iy) - iy_mean));
    }
    m_rad /= count;
    i_rad /= count;
    if (m_rad < 1e-9 or i_rad < 1e-9) return null; // every landmark in one place
    const sm = @sqrt(2.0) / m_rad;
    const si = @sqrt(2.0) / i_rad;

    // ── normal equations ────────────────────────────────────────────────────
    var ata: [8][8]f64 = @splat(@splat(0));
    var atb: [8]f64 = @splat(0);
    for (marks) |k| {
        const x = (k.mx + 0.5 - mx_mean) * sm;
        const y = (k.my + 0.5 - my_mean) * sm;
        const u = (@as(f64, k.ix) - ix_mean) * si;
        const v = (@as(f64, k.iy) - iy_mean) * si;

        const rows = [2][9]f64{
            .{ x, y, 1, 0, 0, 0, -x * u, -y * u, u },
            .{ 0, 0, 0, x, y, 1, -x * v, -y * v, v },
        };
        for (rows) |row| {
            for (0..8) |a| {
                for (0..8) |bb| ata[a][bb] += row[a] * row[bb];
                atb[a] += row[a] * row[8];
            }
        }
    }
    const h = solve8(&ata, &atb) orelse return null;

    // ── back out of the normalised frame ────────────────────────────────────
    // H = inv(Ti) * Hn * Tm, with both T a translation followed by a scale.
    const hn = [3][3]f64{
        .{ h[0], h[1], h[2] },
        .{ h[3], h[4], h[5] },
        .{ h[6], h[7], 1 },
    };
    const tm = [3][3]f64{
        .{ sm, 0, -sm * mx_mean },
        .{ 0, sm, -sm * my_mean },
        .{ 0, 0, 1 },
    };
    const ti_inv = [3][3]f64{
        .{ 1 / si, 0, ix_mean },
        .{ 0, 1 / si, iy_mean },
        .{ 0, 0, 1 },
    };
    const full = mul3(ti_inv, mul3(hn, tm));
    if (@abs(full[2][2]) < 1e-12) return null;
    const w = full[2][2];

    return .{
        .ax = @floatCast(full[0][0] / w),
        .bx = @floatCast(full[0][1] / w),
        .cx = @floatCast(full[0][2] / w),
        .ay = @floatCast(full[1][0] / w),
        .by = @floatCast(full[1][1] / w),
        .cy = @floatCast(full[1][2] / w),
        .gx = @floatCast(full[2][0] / w),
        .gy = @floatCast(full[2][1] / w),
    };
}

fn sq(x: f64) f64 {
    return x * x;
}

fn mul3(a: [3][3]f64, b: [3][3]f64) [3][3]f64 {
    var out: [3][3]f64 = @splat(@splat(0));
    for (0..3) |i| {
        for (0..3) |j| {
            for (0..3) |k| out[i][j] += a[i][k] * b[k][j];
        }
    }
    return out;
}

/// Gaussian elimination with partial pivoting. Eight unknowns is small enough
/// that nothing cleverer earns its place, and pivoting is what keeps it honest
/// when a column happens to be nearly empty — which is the degenerate landmark
/// set, and the case that must return null rather than a number.
fn solve8(a: *[8][8]f64, b: *[8]f64) ?[8]f64 {
    for (0..8) |col| {
        var pivot = col;
        for (col + 1..8) |r| {
            if (@abs(a[r][col]) > @abs(a[pivot][col])) pivot = r;
        }
        if (@abs(a[pivot][col]) < 1e-12) return null;
        if (pivot != col) {
            std.mem.swap([8]f64, &a[pivot], &a[col]);
            std.mem.swap(f64, &b[pivot], &b[col]);
        }
        for (col + 1..8) |r| {
            const f = a[r][col] / a[col][col];
            if (f == 0) continue;
            for (col..8) |cc| a[r][cc] -= f * a[col][cc];
            b[r] -= f * b[col];
        }
    }
    var out: [8]f64 = @splat(0);
    var i: usize = 8;
    while (i > 0) {
        i -= 1;
        var acc = b[i];
        for (i + 1..8) |j| acc -= a[i][j] * out[j];
        out[i] = acc / a[i][i];
    }
    return out;
}

/// Sum of squared distances between where the landmarks are and where a grid
/// says they should be. Used to reject a projective fit that went somewhere
/// silly rather than to choose between grids — that is the referee's job.
fn residual(g: Grid, marks: []const Landmark) f32 {
    var total: f32 = 0;
    for (marks) |k| {
        const p = g.at(k.mx, k.my);
        const dx = p[0] - k.ix;
        const dy = p[1] - k.iy;
        total += dx * dx + dy * dy;
    }
    return total;
}

/// Whether a predicted point can be turned into a pixel index at all.
///
/// A projective grid can send a module to the horizon, where the denominator
/// vanishes: `Grid.at` returns a deliberately enormous coordinate there, and a
/// badly conditioned fit can overflow f32 into an infinity on its own. Either
/// way `@intFromFloat` **panics** rather than producing a large integer that a
/// range check would then catch, so the check has to come first. This is the
/// difference between a grid that is rejected and a process that dies.
fn insideImage(b: *const Bitmap, p: [2]f32) bool {
    if (!std.math.isFinite(p[0]) or !std.math.isFinite(p[1])) return false;
    if (p[0] < 0 or p[1] < 0) return false;
    return p[0] < @as(f32, @floatFromInt(b.width)) and p[1] < @as(f32, @floatFromInt(b.height));
}

/// Locate one alignment pattern near where the grid says it should be.
///
/// The pattern is 5x5: a dark ring, a light ring, one dark module in the middle.
/// What is looked for is that middle module — a dark run about one module wide
/// with light either side — because it is the only feature whose centre is a
/// point rather than an edge, and because finding it re-uses no assumption about
/// the ring the sampler is about to rely on.
fn findAlignment(b: *const Bitmap, predicted: [2]f32, module: f32, reach_modules: f32, grid: Grid, gmx: f32, gmy: f32) ?[2]f32 {
    if (!insideImage(b, predicted)) return null;
    const px: i32 = @intFromFloat(predicted[0]);
    const py: i32 = @intFromFloat(predicted[1]);

    const reach: i32 = @max(2, @as(i32, @intFromFloat(module * reach_modules)));
    const w: i32 = @intCast(b.width);
    const h: i32 = @intCast(b.height);

    const chord = axisChords(grid, gmx, gmy) orelse .{ module, module };

    var best: ?[2]f32 = null;
    var best_d2: f32 = std.math.floatMax(f32);

    // The window is clipped to the image rather than iterated whole with a
    // `continue` for the outside part. `reach` is sized from the module and is
    // never clipped by anything above, so on a large image with a large module
    // the loop used to walk `(2*reach+1)^2` positions to reject most of them one
    // at a time — the second of the two drivers behind the 29 s measured on a
    // two-megapixel image, and the one that survives bounding the run walk.
    const y0 = @max(-reach, -py);
    const y1 = @min(reach, h - 1 - py);
    const x0 = @max(-reach, -px);
    const x1 = @min(reach, w - 1 - px);

    var dy: i32 = y0;
    while (dy <= y1) : (dy += 1) {
        var dx: i32 = x0;
        while (dx <= x1) : (dx += 1) {
            const x = px + dx;
            const y = py + dy;
            if (!b.get(@intCast(x), @intCast(y))) continue;

            const hx = alignmentRun(b, x, y, .horizontal, chord[0]) orelse continue;
            const hy = alignmentRun(b, x, y, .vertical, chord[1]) orelse continue;
            const cand = [2]f32{ hx, hy };
            if (!patternMatches(b, cand, grid, gmx, gmy)) continue;
            const ddx = cand[0] - predicted[0];
            const ddy = cand[1] - predicted[1];
            const d2 = ddx * ddx + ddy * ddy;
            if (d2 < best_d2) {
                best_d2 = d2;
                best = cand;
            }
        }
    }
    return best;
}

/// How long one module is along an image row and along an image column at
/// module (`mx`, `my`), by the grid's local axes: a line along direction `e`
/// through a cell with edges `u` and `v` crosses it in
/// `|u x v| / max(|e x u|, |e x v|)`. Null when the grid is degenerate there.
///
/// `alignmentRun` measures along rows and columns, and the module size `orient`
/// hands down is one number from the finders' ROW chords. Under a tilt about the
/// vertical axis those are shortened by the tilt and the column is not: at 36
/// degrees a version 6's alignment centre measured 5 pixels across and 7 down
/// against a single 4.6, and the 7 failed the 1.5-module bound, so the pattern
/// was never found and no perspective fit could be built. Each axis is now
/// measured against its own chord, which for an upright cell is the module and
/// for one rotated 45 degrees is the sqrt(2) the old bound only just admitted.
fn axisChords(grid: Grid, mx: f32, my: f32) ?[2]f32 {
    const p0 = grid.at(mx, my);
    const pu = grid.at(mx + 1, my);
    const pv = grid.at(mx, my + 1);
    const ux = pu[0] - p0[0];
    const uy = pu[1] - p0[1];
    const vx = pv[0] - p0[0];
    const vy = pv[1] - p0[1];
    const area = @abs(ux * vy - uy * vx);
    const h = area / @max(@abs(uy), @abs(vy));
    const v = area / @max(@abs(ux), @abs(vx));
    if (!std.math.isFinite(h) or !std.math.isFinite(v) or !(h > 0) or !(v > 0)) return null;
    return .{ h, v };
}

/// Whether the 5x5 alignment pattern (dark ring, light ring, dark centre) is
/// really there around `centre`, judged along the local axes the grid predicts
/// for module (`mx`, `my`). Two crossing runs of the right width also occur
/// inside the data region; the whole 5x5 does not, and a stray match there
/// drags the least-squares fit instead of anchoring it.
fn patternMatches(b: *const Bitmap, centre: [2]f32, grid: Grid, mx: f32, my: f32) bool {
    const p0 = grid.at(mx, my);
    const pu = grid.at(mx + 1, my);
    const pv = grid.at(mx, my + 1);
    const ux = pu[0] - p0[0];
    const uy = pu[1] - p0[1];
    const vx = pv[0] - p0[0];
    const vy = pv[1] - p0[1];
    if (!std.math.isFinite(ux + uy + vx + vy)) return false;
    var ok: u32 = 0;
    var j: i32 = -2;
    while (j <= 2) : (j += 1) {
        var i: i32 = -2;
        while (i <= 2) : (i += 1) {
            const fi: f32 = @floatFromInt(i);
            const fj: f32 = @floatFromInt(j);
            const q = [2]f32{ centre[0] + fi * ux + fj * vx, centre[1] + fi * uy + fj * vy };
            if (!insideImage(b, q)) continue;
            const want = @max(@abs(i), @abs(j)) != 1;
            if (b.get(@intFromFloat(q[0]), @intFromFloat(q[1])) == want) ok += 1;
        }
    }
    return ok >= pattern_min_match;
}

var pattern_min_match: u32 = 22;

const Axis = enum { horizontal, vertical };

/// Centre of the alignment pattern's middle module, if the line through (x, y)
/// crosses a whole one.
///
/// A one-module dark run is not evidence of anything — the data region is full
/// of them, and the search window reaches into it. What is checked is the whole
/// dark-light-dark-light-dark crossing, five runs of one module each, which is
/// what an alignment pattern is and what a data module is not. Getting this
/// wrong is not a missed pattern but a *wrong* one: a stray data module fed to
/// the least-squares fit drags the grid instead of anchoring it.
fn alignmentRun(b: *const Bitmap, x: i32, y: i32, axis: Axis, module: f32) ?f32 {
    const limit: i32 = @intCast(if (axis == .horizontal) b.width else b.height);
    const start: i32 = if (axis == .horizontal) x else y;

    // ⚠ Both walks are BOUNDED, and that bound is not an optimisation.
    //
    // The centre run is rejected below the moment it exceeds `module * 1.5`, so
    // every step past that point produces a value that is thrown away — but the
    // walks used to run to the end of the dark region first and test afterwards.
    // Over a field where every run is region-length that is O(width) per
    // starting pixel, under four passes x five dimension candidates x two
    // strict/relaxed passes. SPEC's threat model says "work is linear in pixels
    // except the triple search"; this was the exception nobody had named.
    //
    // Measured before this bound, ReleaseFast, three genuine finders at the
    // corners with the interior painted solid black: a 1400x1400 image — two
    // megapixels, a phone photo — took **29.1 s**, and 8192x8192 took 590 s.
    // Peak RSS was 33.6 MB throughout, exactly what the image costs: the
    // `max_dimension` memory cap was doing its job and bounds a different
    // quantity from the one that grew.
    //
    // Truncating cannot create a false accept: a run stopped here is already
    // longer than `module * 1.5`, so the check below still rejects it. A run
    // short enough to be legal is never truncated.
    const max_centre: i32 = if (std.math.isFinite(module) and module > 0 and module < 1e6)
        @intFromFloat(@ceil(module * 1.5))
    else
        limit;

    // The centre run first, then one light and one dark run either side.
    var lo = start;
    while (lo - 1 >= 0 and start - lo < max_centre and isDarkAt(b, x, y, axis, lo - 1)) lo -= 1;
    var hi = start;
    while (hi + 1 < limit and hi - start < max_centre and isDarkAt(b, x, y, axis, hi + 1)) hi += 1;
    if (lo == 0 or hi == limit - 1) return null;
    if (hi - lo + 1 > max_centre) return null;

    var runs: [5]f32 = undefined;
    runs[2] = @floatFromInt(hi - lo + 1);

    // A light run past `max_centre` is refused below, and a dark one that long has passed its
    // lower bound: neither is walked further.
    var p = lo - 1;
    var light: i32 = 0;
    while (p >= 0 and light <= max_centre and !isDarkAt(b, x, y, axis, p)) : (p -= 1) light += 1;
    if (light > max_centre) return null;
    runs[1] = @floatFromInt(light);
    var dark: i32 = 0;
    while (p >= 0 and dark < max_centre and isDarkAt(b, x, y, axis, p)) : (p -= 1) dark += 1;
    runs[0] = @floatFromInt(dark);

    p = hi + 1;
    light = 0;
    while (p < limit and light <= max_centre and !isDarkAt(b, x, y, axis, p)) : (p += 1) light += 1;
    if (light > max_centre) return null;
    runs[3] = @floatFromInt(light);
    dark = 0;
    while (p < limit and dark < max_centre and isDarkAt(b, x, y, axis, p)) : (p += 1) dark += 1;
    runs[4] = @floatFromInt(dark);

    // The middle three runs are the pattern and are measured against a module
    // each. The outer two are NOT: an alignment pattern's outer ring touches the
    // data region, so a dark module next to it merges into that run and it
    // reads as two or three modules wide — through no fault of the pattern.
    // Bounding them above is what stopped the single alignment pattern of a
    // version 2-6 symbol from ever being found, which in turn is why the
    // projective fit had nothing to fit.
    for (runs[1..4]) |r| {
        if (r < module * 0.5 or r > module * 1.5) return null;
    }
    if (runs[0] < module * 0.5 or runs[4] < module * 0.5) return null;
    return (@as(f32, @floatFromInt(lo)) + @as(f32, @floatFromInt(hi)) + 1) / 2;
}

/// Test-only tally of `isDarkAt` calls.
///
/// The bounds on `alignmentRun`'s walks and on `findAlignment`'s window change
/// only how much WORK is done, never any returned value — so no value test can
/// see them, and a wall-clock test would be flaky and machine-dependent. What
/// is asserted instead is the work itself. (Same class as `falcon`'s
/// constant-time emulation: a property no value test can observe needs a gate
/// of a different kind.)
var dark_probe_calls: usize = 0;

fn isDarkAt(b: *const Bitmap, x: i32, y: i32, axis: Axis, at: i32) bool {
    if (@import("builtin").is_test) dark_probe_calls += 1;
    return switch (axis) {
        .horizontal => b.get(@intCast(at), @intCast(y)),
        .vertical => b.get(@intCast(x), @intCast(at)),
    };
}

/// The dimension out of `orient` is a measurement rounded to the nearest legal
/// symbol size, and a measurement that lands one version out still samples
/// cleanly: every module gets a value, the grid looks like a QR code, and
/// `qr.decode` reports a format error that reads like a problem with the
/// picture. So sample the neighbouring legal sizes as well and keep the one the
/// symbol agrees with.
///
/// The timing patterns are the referee. They are the one part of a symbol whose
/// content is fixed by the standard rather than by the message — row 6 and
/// column 6 alternate, dark on even coordinates — so they say whether the grid
/// was laid over the modules or across them, and they say it before any
/// error correction gets a chance to hide the answer.
fn sampleBestDimension(b: *const Bitmap, c: Corners) Error!struct { found: Found, score: f32 } {
    var best: ?Found = null;
    var best_score: f32 = -1;
    var best_fmt: u5 = 31;

    // Nearest first, so an exact tie keeps the measured dimension.
    for ([_]i32{ 0, -4, 4, -8, 8 }) |delta| {
        const dim = @as(i32, @intCast(c.dimension)) + delta;
        if (dim < 21 or dim > qr.max_size) continue;

        var candidate = c;
        candidate.dimension = @intCast(dim);
        const coarse = gridFromCorners(candidate);
        // Refine against the alignment patterns before scoring: a wrong
        // dimension predicts alignment patterns where there are none, so the
        // refinement quietly declines to make a wrong grid look better.
        const grids = refine(b, candidate, coarse);

        // Both grids are tried and the timing patterns decide. A projective fit
        // is the right model for a tilted plane and the wrong one for landmarks
        // that are each a little off — it has two more degrees of freedom to
        // spend on the noise. Rather than guess which case this is, sample both
        // and let the part of the symbol whose content the standard fixes say
        // which grid laid over the modules and which laid across them.
        // Affine first, so that a tie goes to it. Two more degrees of freedom
        // will never score worse on the landmarks they were fitted to, and the
        // timing patterns are a coarse referee — 40-odd modules at version 7.
        // When the evidence does not distinguish the two models, the simpler
        // one is the answer.
        //
        // A tie on the timing patterns is broken by the format information,
        // the other field whose content the standard fixes (one of 32 BCH
        // codewords): the grid whose sample lies nearer a valid codeword wins.
        // Measured 2026-12-11: a version 14 tilted 8 degrees samples perfect
        // timing rows under BOTH grids — the rows run along the edges, where
        // the affine error is smallest — while the affine grid misreads 171
        // modules, ten of them format bits, and the projective grid none. The
        // timing tie handed it to the affine grid and the read failed with a
        // format error; at 9 degrees the affine timing dropped to 0.94 and the
        // projective grid won on timing alone.
        for ([_]?Grid{ grids.affine, grids.projective }) |maybe_grid| {
            const g = maybe_grid orelse continue;
            const got = sample(b, candidate, g) catch continue;
            const score = timingScore(&got.matrix);
            const fmt_dist = qr.formatDistance(&got.matrix);
            if (betterSample(score, fmt_dist, best_score, best_fmt)) {
                best_score = score;
                best_fmt = fmt_dist;
                best = got;
            }
        }
        if (best_score == 1.0) break;
    }

    // Deliberately no minimum score. A real symbol with a damaged timing pattern
    // still decodes — the data is protected and the timing is not — so a
    // threshold here would reject reads that currently succeed. The score picks
    // between candidates; it does not get a veto.
    return .{ .found = best orelse return Error.NotFound, .score = best_score };
}

// ── the finders' own edges ──────────────────────────────────────────────────
// Three finder centres fix an affine map and no more, so everything a tilt needs
// used to come from the alignment patterns. That fails twice. Version 1 has none.
// And from version 7 up the patterns are looked for where an affine grid puts them
// and judged by how well an affine map explains them (`dropOutliers`), which at 30
// degrees is off by several modules.
//
// A finder is more than its centre: its outer border is a square of 7 x 7 modules
// with a light separator or the quiet zone all round, so its four corners are as
// good as landmarks get. Twelve corners in three places of the symbol determine the
// projective map, perspective included, with redundancy to spare, and that map
// also says which symbol size fits, since each finder carries the scale it is
// measured with.

/// The image corners of one finder in module order (0,0), (7,0), (7,7), (0,7).
const Quad = [4][2]f32;

/// A line `nx*x + ny*y = d` with a unit normal.
const Line = struct { nx: f64, ny: f64, d: f64 };

/// The line nearest to `pts` (least squares of the perpendicular distance), after one
/// round that drops the points more than `slack` from it. Null with fewer than three
/// points or when they do not spread along a line.
fn fitLine(pts: [][2]f32, slack: f32) ?Line {
    var n = pts.len;
    var line: Line = undefined;
    for (0..2) |round| {
        if (n < 3) return null;
        var mx: f64 = 0;
        var my: f64 = 0;
        for (pts[0..n]) |p| {
            mx += p[0];
            my += p[1];
        }
        mx /= @floatFromInt(n);
        my /= @floatFromInt(n);
        var sxx: f64 = 0;
        var sxy: f64 = 0;
        var syy: f64 = 0;
        for (pts[0..n]) |p| {
            const dx = p[0] - mx;
            const dy = p[1] - my;
            sxx += dx * dx;
            sxy += dx * dy;
            syy += dy * dy;
        }
        if (!(sxx + syy > 1e-6)) return null;
        // the direction of the line is the main axis of the scatter
        const angle = 0.5 * std.math.atan2(2 * sxy, sxx - syy);
        line = .{ .nx = -@sin(angle), .ny = @cos(angle), .d = 0 };
        line.d = line.nx * mx + line.ny * my;
        if (round == 1) break;
        var kept: usize = 0;
        for (pts[0..n]) |p| {
            if (@abs(line.nx * p[0] + line.ny * p[1] - line.d) > slack) continue;
            pts[kept] = p;
            kept += 1;
        }
        if (kept == n) break;
        n = kept;
    }
    return line;
}

fn intersect(a: Line, b: Line) ?[2]f32 {
    const det = a.nx * b.ny - a.ny * b.nx;
    if (@abs(det) < 0.2) return null; // adjacent sides of a finder are nowhere near parallel
    return .{ @floatCast((a.d * b.ny - b.d * a.ny) / det), @floatCast((a.nx * b.d - b.nx * a.d) / det) };
}

/// Walk from `from` along `dir` (one module long) while the pixels are `dark`; how many
/// modules that took, or null when it leaves the image or exceeds `limit` modules.
fn walkRun(b: *const Bitmap, from: [2]f32, dir: [2]f32, dark: bool, limit: f32) ?f32 {
    const len = @sqrt(dir[0] * dir[0] + dir[1] * dir[1]);
    // A quarter of a pixel at a time, and at most 32 steps a module however large it is.
    const step = @max(0.25 / len, 1.0 / 32.0);
    var t: f32 = 0;
    while (t <= limit) : (t += step) {
        const p = [2]f32{ from[0] + t * dir[0], from[1] + t * dir[1] };
        if (!insideImage(b, p)) return null;
        if (b.get(@intFromFloat(p[0]), @intFromFloat(p[1])) != dark) return @max(0, t - step / 2);
    }
    return null;
}

/// The corners of the finder around `centre`, whose modules run roughly along `u` (a
/// column step) and `v` (a row step): a line through the outer edge on each side, met
/// with its neighbours. The walk follows the colours and not the lengths, so a step that
/// is half a module off does no harm.
fn finderQuad(b: *const Bitmap, centre: [2]f32, u: [2]f32, v: [2]f32) ?Quad {
    const module = @min(@sqrt(u[0] * u[0] + u[1] * u[1]), @sqrt(v[0] * v[0] + v[1] * v[1]));
    var sides: [4]Line = undefined; // top, right, bottom, left
    for (&sides, 0..) |*side, k| {
        const out: [2]f32 = switch (k) {
            0 => .{ -v[0], -v[1] },
            1 => u,
            2 => v,
            else => .{ -u[0], -u[1] },
        };
        const along: [2]f32 = if (k % 2 == 0) u else v;
        // from the centre outwards: dark 1.5, light 1, dark 1
        const core = walkRun(b, centre, out, true, 2.5) orelse return null;
        const gap = walkRun(b, offset(centre, out, core + 0.1, along, 0), out, false, 2.0) orelse return null;
        const border = walkRun(b, offset(centre, out, core + gap + 0.2, along, 0), out, true, 2.0) orelse return null;
        const ring = core + gap + 0.2 + border / 2; // the middle of the dark border
        var pts: [11][2]f32 = undefined;
        var n: usize = 0;
        for (0..pts.len) |i| {
            const across = (@as(f32, @floatFromInt(i)) - 5) / 2; // 2.5 modules either way
            const edge = walkRun(b, offset(centre, out, ring, along, across), out, true, 1.5) orelse continue;
            if (edge <= 0) continue; // a light speck on the border, not its edge
            pts[n] = offset(centre, out, ring + edge, along, across);
            n += 1;
        }
        side.* = fitLine(pts[0..n], @max(1.0, module / 4)) orelse return null;
    }
    return .{
        intersect(sides[3], sides[0]) orelse return null,
        intersect(sides[0], sides[1]) orelse return null,
        intersect(sides[1], sides[2]) orelse return null,
        intersect(sides[2], sides[3]) orelse return null,
    };
}

fn offset(c: [2]f32, e: [2]f32, along: f32, f: [2]f32, across: f32) [2]f32 {
    return .{ c[0] + along * e[0] + across * f[0], c[1] + along * e[1] + across * f[1] };
}

/// Twelve finder corners and every alignment pattern.
const max_edge_landmarks = 12 + 46;

/// The landmarks of the three finders' corners in a symbol of `dim` modules.
fn cornerLandmarks(quads: *const [3]Quad, dim: u32, out: *[max_edge_landmarks]Landmark) void {
    const far: f32 = @floatFromInt(dim - 7);
    const origin = [3][2]f32{ .{ 0, 0 }, .{ far, 0 }, .{ 0, far } }; // tl, tr, bl
    const corner = [4][2]f32{ .{ 0, 0 }, .{ 7, 0 }, .{ 7, 7 }, .{ 0, 7 } };
    for (quads, origin, 0..) |*q, o, i| for (q, corner, 0..) |p, k, j| {
        // `Landmark` counts module indices, whose centres lie half a module further on
        out[4 * i + j] = .{ .mx = o[0] + k[0] - 0.5, .my = o[1] + k[1] - 0.5, .ix = p[0], .iy = p[1] };
    };
}

/// A readable grid of the symbol, its perspective taken from the twelve finder corners:
/// for the symbol sizes that fit those corners best, the map they give, refined with the
/// alignment patterns found where it puts them.
fn sampleByEdges(b: *const Bitmap, c: Corners) ?Found {
    const span: f32 = @floatFromInt(c.dimension - 7);
    const u = [2]f32{ (c.tr.x - c.tl.x) / span, (c.tr.y - c.tl.y) / span };
    const v = [2]f32{ (c.bl.x - c.tl.x) / span, (c.bl.y - c.tl.y) / span };
    var quads: [3]Quad = undefined;
    for (&quads, [_]Finder{ c.tl, c.tr, c.bl }) |*q, f| q.* = finderQuad(b, .{ f.x, f.y }, u, v) orelse return null;

    var marks: [max_edge_landmarks]Landmark = undefined;
    var tried: [2]u32 = undefined;
    for (0..tried.len) |k| {
        // the size whose map leaves the least of the corners unexplained, then the next
        var dim: u32 = 0;
        var least: f32 = std.math.floatMax(f32);
        var map: Grid = undefined;
        var d: u32 = 21;
        while (d <= qr.max_size) : (d += 4) {
            if (std.mem.indexOfScalar(u32, tried[0..k], d) != null) continue;
            cornerLandmarks(&quads, d, &marks);
            const g = fitProjective(marks[0..12]) orelse continue;
            const r = residual(g, marks[0..12]);
            if (r < least) {
                least = r;
                dim = d;
                map = g;
            }
        }
        if (dim == 0) return null;
        tried[k] = dim;
        var candidate = c;
        candidate.dimension = dim;
        cornerLandmarks(&quads, dim, &marks);
        const got = sample(b, candidate, refineProjective(b, candidate, map, &marks)) catch continue;
        if (readable(&got.matrix)) return got;
    }
    return null;
}

/// `map` refitted with the alignment patterns found within a module and a half of where
/// it puts them. `marks` holds the twelve finder corners; patterns are added behind them.
fn refineProjective(b: *const Bitmap, c: Corners, map: Grid, marks: *[max_edge_landmarks]Landmark) Grid {
    var centres_buf: [7]u16 = undefined;
    const centres = qr.alignmentCentres(@intCast((c.dimension - 17) / 4), &centres_buf);
    var n: usize = 12;
    for (centres, 0..) |ay, j| for (centres, 0..) |ax, i| {
        const last = centres.len - 1;
        if ((i == 0 and j == 0) or (i == last and j == 0) or (i == 0 and j == last)) continue; // finders
        const mx: f32 = @floatFromInt(ax);
        const my: f32 = @floatFromInt(ay);
        const hit = findAlignment(b, map.at(mx, my), c.module, 1.5, map, mx, my) orelse continue;
        marks[n] = .{ .mx = mx, .my = my, .ix = hit[0], .iy = hit[1] };
        n += 1;
    };
    return if (n == 12) map else fitProjective(marks[0..n]) orelse map;
}

/// How much the modules along the two timing patterns of a symbol with these `corners` alternate, read
/// straight from the bitmap through the affine grid of its finder centres: no refinement, no matrix,
/// about `2 * dimension` pixels. Of every two neighbouring modules in row 6 and column 6 between the
/// finders (their separators excluded), the share that differ. A real symbol has all of them different
/// and a slow drift of the grid costs it one pair where it slips by a module (the parity of the
/// modules, `timingScore`, is what a drift ruins); three finders of different symbols have the right
/// geometry and little but background between them. Pairs with a point outside the image are not
/// counted; 0 when none is.
fn timingEvidence(b: *const Bitmap, c: Corners) f32 {
    const g = gridFromCorners(c);
    var diff: u32 = 0;
    var pairs: u32 = 0;
    var prev: [2]?bool = .{ null, null };
    var i: u32 = 8;
    while (i + 9 <= c.dimension) : (i += 1) {
        const fi: f32 = @floatFromInt(i);
        for ([2][2]f32{ .{ fi, 6 }, .{ 6, fi } }, 0..) |cell, leg| {
            const p = g.at(cell[0], cell[1]);
            if (!insideImage(b, p)) {
                prev[leg] = null;
                continue;
            }
            const v = b.get(@intFromFloat(p[0]), @intFromFloat(p[1]));
            if (prev[leg]) |q| {
                pairs += 1;
                if (q != v) diff += 1;
            }
            prev[leg] = v;
        }
    }
    if (pairs == 0) return 0;
    return @as(f32, @floatFromInt(diff)) / @as(f32, @floatFromInt(pairs));
}

/// Whether a sample beats the best so far: by timing score first, and on an exact tie by
/// the nearer format codeword. A tie in both keeps the earlier sample (the nearer
/// dimension, the affine grid), and a worse timing score never wins on its format.
fn betterSample(score: f32, fmt: u5, best_score: f32, best_fmt: u5) bool {
    return score > best_score or (score == best_score and fmt < best_fmt);
}

/// How much of the two timing patterns alternates the way the standard says.
fn timingScore(m: *const qr.Matrix) f32 {
    const dim = m.size;
    var ok: u32 = 0;
    var total: u32 = 0;
    var i: u16 = 8;
    while (i + 9 <= dim) : (i += 1) {
        const want = i % 2 == 0;
        if (m.isDark(i, 6) == want) ok += 1;
        if (m.isDark(6, i) == want) ok += 1;
        total += 2;
    }
    if (total == 0) return 0;
    return @as(f32, @floatFromInt(ok)) / @as(f32, @floatFromInt(total));
}

// ── tests ───────────────────────────────────────────────────────────────────

/// Render a matrix into a luma buffer at `scale` pixels per module with a quiet
/// zone, so the tests can start from a symbol whose correct answer is known.
fn render(m: *const qr.Matrix, scale: u32, buf: []u8) Image {
    const q = qr.quiet_zone;
    const side = (m.size + 2 * q) * scale;
    @memset(buf[0 .. @as(usize, side) * side], 255);
    for (0..m.size) |y| {
        for (0..m.size) |x| {
            if (!m.isDark(@intCast(x), @intCast(y))) continue;
            for (0..scale) |dy| {
                for (0..scale) |dx| {
                    const px = (@as(usize, x) + q) * scale + dx;
                    const py = (@as(usize, y) + q) * scale + dy;
                    buf[py * side + px] = 0;
                }
            }
        }
    }
    return .{ .luma = buf, .width = side, .height = side, .stride = side };
}

test "scan finds and samples a rendered symbol, and decode reads it back" {
    const t = std.testing;
    const texts = [_][]const u8{ "HELLO WORLD", "https://example.com/x", "0123456789" };
    var m: qr.Matrix = undefined;
    var pixels: [512 * 512]u8 = undefined;
    var scratch: [scratchSize(512, 512)]u8 = undefined;
    var out: [256]u8 = undefined;

    for (texts) |text| {
        for ([_]u32{ 3, 5, 8 }) |scale| {
            try qr.encode(&m, text, .{ .ecc = .quartile });
            const img = render(&m, scale, &pixels);
            const found = try scan(img, &scratch);
            try t.expectEqual(m.size, found.matrix.size);
            // The sampled grid must be the one that was drawn, module for module.
            for (0..m.size) |y| {
                for (0..m.size) |x| {
                    try t.expectEqual(
                        m.isDark(@intCast(x), @intCast(y)),
                        found.matrix.isDark(@intCast(x), @intCast(y)),
                    );
                }
            }
            var fm = found.matrix;
            try t.expectEqualStrings(text, try qr.decode(&fm, &out));
        }
    }
}

fn invertLuma(buf: []u8, img: Image) void {
    for (buf[0 .. @as(usize, img.stride) * img.height]) |*v| v.* = 255 - v.*;
}

fn mirrorLuma(buf: []u8, img: Image) void {
    for (0..img.height) |y| {
        std.mem.reverse(u8, buf[y * img.stride ..][0..img.width]);
    }
}

fn expectGrid(m: *const qr.Matrix, got: *const qr.Matrix) !void {
    try std.testing.expectEqual(m.size, got.size);
    for (0..m.size) |y| {
        for (0..m.size) |x| {
            try std.testing.expectEqual(m.isDark(@intCast(x), @intCast(y)), got.isDark(@intCast(x), @intCast(y)));
        }
    }
}

test "scanAny: plain, inverted, mirrored and both are found and report the transform" {
    const t = std.testing;
    const cases = [_]struct { inv: bool, mir: bool, want: Transform }{
        .{ .inv = false, .mir = false, .want = .none },
        .{ .inv = true, .mir = false, .want = .inverted },
        .{ .inv = false, .mir = true, .want = .mirrored },
        .{ .inv = true, .mir = true, .want = .inverted_mirrored },
    };
    const texts = [_][]const u8{ "HELLO WORLD", "https://example.com/x" };
    var m: qr.Matrix = undefined;
    var pixels: [512 * 512]u8 = undefined;
    var scratch: [scratchSize(512, 512)]u8 = undefined;
    var out: [256]u8 = undefined;

    for (texts) |text| {
        for ([_]u32{ 4, 7 }) |scale| {
            for (cases) |c| {
                try qr.encode(&m, text, .{ .ecc = .quartile });
                const img = render(&m, scale, &pixels);
                if (c.inv) invertLuma(&pixels, img);
                if (c.mir) mirrorLuma(&pixels, img);
                const r = try scanAny(img, &scratch, .{});
                try t.expectEqual(c.want, r.transform);
                try expectGrid(&m, &r.found.matrix);
                var fm = r.found.matrix;
                try t.expectEqualStrings(text, try qr.decode(&fm, &out));
            }
        }
    }
}

test "scanAny: a plain symbol agrees with scan, module for module" {
    var m: qr.Matrix = undefined;
    var pixels: [256 * 256]u8 = undefined;
    var scratch: [scratchSize(256, 256)]u8 = undefined;
    try qr.encode(&m, "PLAIN PATH", .{ .ecc = .quartile });
    const img = render(&m, 5, &pixels);
    const a = try scan(img, &scratch);
    const b = try scanAny(img, &scratch, .{});
    try std.testing.expectEqual(Transform.none, b.transform);
    try expectGrid(&a.matrix, &b.found.matrix);
    try std.testing.expectEqual(a.module_px, b.found.module_px);
}

/// The result is either `NotFound` or a best-effort grid that `qr.decode` rejects
/// (`scan` documents returning one; it is never reported as a successful read).
fn expectNotRead(r: anytype) !void {
    var out: [256]u8 = undefined;
    if (r) |v| {
        var fm = if (@hasField(@TypeOf(v), "found")) v.found.matrix else v.matrix;
        try std.testing.expect(std.meta.isError(qr.decode(&fm, &out)));
    } else |e| try std.testing.expectEqual(Error.NotFound, e);
}

test "scanAny: the options switch the retries off, and scan itself never retries" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    var pixels: [256 * 256]u8 = undefined;
    var scratch: [scratchSize(256, 256)]u8 = undefined;
    try qr.encode(&m, "OPTIONS", .{ .ecc = .quartile });

    // Inverted: needs try_inverted.
    var img = render(&m, 5, &pixels);
    invertLuma(&pixels, img);
    try expectNotRead(scanAny(img, &scratch, .{ .try_inverted = false, .try_mirrored = false }));
    try expectNotRead(scanAny(img, &scratch, .{ .try_inverted = false }));
    try t.expectEqual(Transform.inverted, (try scanAny(img, &scratch, .{ .try_mirrored = false })).transform);
    // `scan` reads dark-on-light only: an inverted image never yields a readable grid.
    try expectNotRead(scan(img, &scratch));

    // Mirrored: needs try_mirrored.
    img = render(&m, 5, &pixels);
    mirrorLuma(&pixels, img);
    try expectNotRead(scanAny(img, &scratch, .{ .try_mirrored = false }));
    try t.expectEqual(Transform.mirrored, (try scanAny(img, &scratch, .{ .try_inverted = false })).transform);

    // Both: needs both switches.
    img = render(&m, 5, &pixels);
    invertLuma(&pixels, img);
    mirrorLuma(&pixels, img);
    try expectNotRead(scanAny(img, &scratch, .{ .try_mirrored = false }));
    try expectNotRead(scanAny(img, &scratch, .{ .try_inverted = false }));
    try t.expectEqual(Transform.inverted_mirrored, (try scanAny(img, &scratch, .{})).transform);
}

test "scanAny: errors match scan, and a blank image is NotFound under every transform" {
    const t = std.testing;
    var pixels: [64 * 64]u8 = undefined;
    var scratch: [scratchSize(64, 64)]u8 = undefined;
    @memset(&pixels, 200);
    const img: Image = .{ .luma = &pixels, .width = 64, .height = 64, .stride = 64 };
    try t.expectError(Error.NotFound, scanAny(img, &scratch, .{}));
    try t.expectError(Error.BadImage, scanAny(.{ .luma = &pixels, .width = 10, .height = 64, .stride = 64 }, &scratch, .{}));
    try t.expectError(Error.BadImage, scanAny(.{ .luma = &pixels, .width = 64, .height = 64, .stride = 8 }, &scratch, .{}));
    try t.expectError(Error.ScratchTooSmall, scanAny(img, scratch[0..10], .{}));
}

/// A symbol whose finders and format information are intact but whose data area
/// is wrecked past what the error correction can repair: it is located, sampled
/// and still unreadable.
fn wreck(m: *qr.Matrix) void {
    var y: u16 = m.size / 2;
    while (y < m.size) : (y += 1) {
        var x: u16 = m.size / 2;
        while (x < m.size) : (x += 1) m.setDark(x, y, !m.isDark(x, y));
    }
}

/// Paint `img` (a rendered symbol) into the frame `dst` at (x0, y0).
fn blit(dst: []u8, dst_stride: usize, img: Image, x0: usize, y0: usize) void {
    for (0..img.height) |y| {
        @memcpy(dst[(y0 + y) * dst_stride + x0 ..][0..img.width], img.luma[y * img.stride ..][0..img.width]);
    }
}

fn expectText(f: *const Found, want: []const u8) !void {
    var fm = f.matrix;
    var out: [256]u8 = undefined;
    try std.testing.expectEqualStrings(want, try qr.decode(&fm, &out));
}

test "scanAll: every readable symbol of a frame, in any order, and the limits" {
    const t = std.testing;
    const w = 480;
    const h = 220;
    var frame: [w * h]u8 = undefined;
    var scratch: [scratchSize(w, h)]u8 = undefined;
    @memset(&frame, 255);
    var ma: qr.Matrix = undefined;
    var mb: qr.Matrix = undefined;
    var mc: qr.Matrix = undefined;
    try qr.encode(&ma, "FIRST CODE", .{ .ecc = .quartile });
    try qr.encode(&mb, "second code, a longer one with a few more characters in it", .{ .ecc = .medium });
    try qr.encode(&mc, "THIRD", .{ .ecc = .quartile });
    var pa: [128 * 128]u8 = undefined;
    var pb: [160 * 160]u8 = undefined;
    var pc: [128 * 128]u8 = undefined;
    const ia = render(&ma, 4, &pa);
    const ib = render(&mb, 3, &pb);
    const ic = render(&mc, 4, &pc);
    blit(&frame, w, ia, 10, 10);
    blit(&frame, w, ib, 170, 30);
    blit(&frame, w, ic, 350, 100);
    const img: Image = .{ .luma = &frame, .width = w, .height = h, .stride = w };

    var out: [4]Found = undefined;
    const all = try scanAll(img, &scratch, &out, .{});
    try t.expectEqual(Transform.none, all.transform);
    try t.expectEqual(@as(usize, 3), all.found.len);
    var seen = [3]bool{ false, false, false };
    for (all.found) |*f| {
        var fm = f.matrix;
        var buf: [256]u8 = undefined;
        const text = try qr.decode(&fm, &buf);
        if (std.mem.eql(u8, text, "FIRST CODE")) seen[0] = true;
        if (std.mem.startsWith(u8, text, "second code")) seen[1] = true;
        if (std.mem.eql(u8, text, "THIRD")) seen[2] = true;
    }
    try t.expect(seen[0] and seen[1] and seen[2]);

    // The caller's `out` bounds the answer.
    const two = try scanAll(img, &scratch, out[0..2], .{});
    try t.expectEqual(@as(usize, 2), two.found.len);
    try t.expectError(Error.NotFound, scanAll(img, &scratch, out[0..0], .{}));

    // One symbol: the one `scan` reads.
    var single: [128 * 128]u8 = undefined;
    @memset(&single, 255);
    var sc: [scratchSize(128, 128)]u8 = undefined;
    blit(&single, 128, ia, 0, 0);
    const one = try scanAll(.{ .luma = &single, .width = 128, .height = 128, .stride = 128 }, &sc, &out, .{});
    try t.expectEqual(@as(usize, 1), one.found.len);
    try expectText(&one.found[0], "FIRST CODE");

    // A blank frame.
    @memset(&single, 255);
    try t.expectError(Error.NotFound, scanAll(.{ .luma = &single, .width = 128, .height = 128, .stride = 128 }, &sc, &out, .{}));
}

test "scanAll: inverted symbols side by side report the transform; an unreadable one is left out" {
    const t = std.testing;
    const w = 340;
    const h = 150;
    var frame: [w * h]u8 = undefined;
    var scratch: [scratchSize(w, h)]u8 = undefined;
    @memset(&frame, 255);
    var ma: qr.Matrix = undefined;
    var mb: qr.Matrix = undefined;
    try qr.encode(&ma, "LEFT", .{ .ecc = .quartile });
    try qr.encode(&mb, "RIGHT", .{ .ecc = .quartile });
    var pa: [128 * 128]u8 = undefined;
    var pb: [128 * 128]u8 = undefined;
    const ia = render(&ma, 4, &pa);
    wreck(&mb);
    const ib = render(&mb, 4, &pb);
    blit(&frame, w, ia, 10, 10);
    blit(&frame, w, ib, 180, 10);
    const img: Image = .{ .luma = &frame, .width = w, .height = h, .stride = w };
    var out: [4]Found = undefined;
    // The wrecked one is located and sampled, never reported.
    const got = try scanAll(img, &scratch, &out, .{});
    try t.expectEqual(@as(usize, 1), got.found.len);
    try expectText(&got.found[0], "LEFT");
    // Inverted frame.
    invertLuma(&frame, img);
    const inv = try scanAll(img, &scratch, &out, .{});
    try t.expectEqual(Transform.inverted, inv.transform);
    try t.expectEqual(@as(usize, 1), inv.found.len);
    try t.expectError(Error.NotFound, scanAll(img, &scratch, &out, .{ .try_inverted = false, .try_mirrored = false }));
}

test "scanAny: an unreadable symbol comes back as the plain attempt's grid, never as a retry's" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    var pixels: [256 * 256]u8 = undefined;
    var scratch: [scratchSize(256, 256)]u8 = undefined;
    var out: [256]u8 = undefined;
    try qr.encode(&m, "HELLO WORLD", .{ .ecc = .quartile });
    wreck(&m);

    const forms = [_]struct { inv: bool, mir: bool }{
        .{ .inv = false, .mir = false },
        .{ .inv = false, .mir = true },
        .{ .inv = true, .mir = true },
    };
    const opts = [_]ScanOptions{
        .{},
        .{ .try_inverted = false },
        .{ .try_mirrored = false },
        .{ .try_inverted = false, .try_mirrored = false },
    };
    var plain_found: usize = 0;
    for (forms) |f| {
        for (opts) |o| {
            const img = render(&m, 5, &pixels);
            if (f.inv) invertLuma(&pixels, img);
            if (f.mir) mirrorLuma(&pixels, img);
            const plain = scan(img, &scratch);
            const any = scanAny(img, &scratch, o);
            if (plain) |a| {
                plain_found += 1;
                // The plain attempt's best-effort grid is what scanAny falls back to.
                const r = try any;
                try t.expectEqual(Transform.none, r.transform);
                try expectGrid(&a.matrix, &r.found.matrix);
                var fm = r.found.matrix;
                try t.expect(std.meta.isError(qr.decode(&fm, &out)));
            } else |_| {
                if (any) |r| {
                    try t.expectEqual(Transform.none, r.transform);
                } else |e| try t.expectEqual(Error.NotFound, e);
            }
        }
    }
    // The plain, unmirrored, wrecked symbol is located (precondition of the above).
    try t.expect(plain_found > 0);
}

test "scanAny: with both retries off a mirrored or inverted symbol is not read" {
    var m: qr.Matrix = undefined;
    var pixels: [256 * 256]u8 = undefined;
    var scratch: [scratchSize(256, 256)]u8 = undefined;
    try qr.encode(&m, "NO RETRIES", .{ .ecc = .quartile });
    const off: ScanOptions = .{ .try_inverted = false, .try_mirrored = false };
    var img = render(&m, 5, &pixels);
    mirrorLuma(&pixels, img);
    try expectNotRead(scanAny(img, &scratch, off));
    img = render(&m, 5, &pixels);
    invertLuma(&pixels, img);
    try expectNotRead(scanAny(img, &scratch, off));
    img = render(&m, 5, &pixels);
    invertLuma(&pixels, img);
    mirrorLuma(&pixels, img);
    try expectNotRead(scanAny(img, &scratch, off));
}

test "Bitmap.invert and mirror: involutions that move the right pixels" {
    const t = std.testing;
    var mem: [(23 * 5 + 7) / 8]u8 = undefined;
    @memset(&mem, 0);
    var b: Bitmap = .{ .bits = &mem, .width = 23, .height = 5 };
    b.set(0, 2, true);
    b.set(5, 4, true);
    b.mirror();
    try t.expect(b.get(22, 2) and b.get(17, 4) and !b.get(0, 2) and !b.get(5, 4));
    try t.expect(!b.get(11, 2)); // the odd width's centre column stays put
    b.mirror();
    try t.expect(b.get(0, 2) and b.get(5, 4));
    b.invert();
    try t.expect(!b.get(0, 2) and b.get(1, 2));
    b.invert();
    try t.expect(b.get(0, 2) and !b.get(1, 2));
}

test "Bitmap.mirror: an even width swaps the two centre columns once" {
    const t = std.testing;
    var mem: [(24 * 4 + 7) / 8]u8 = undefined;
    @memset(&mem, 0);
    var b: Bitmap = .{ .bits = &mem, .width = 24, .height = 4 };
    b.set(0, 1, true);
    b.set(11, 3, true);
    b.mirror();
    try t.expect(b.get(23, 1) and b.get(12, 3));
    try t.expect(!b.get(0, 1) and !b.get(11, 3));
}

/// Render rotated by `deg` about the image centre, by inverse-mapping each
/// destination pixel — which is how a photograph of a symbol held at an angle
/// actually arrives, rather than an axis-aligned crop.
fn renderRotated(m: *const qr.Matrix, scale: u32, deg: f32, buf: []u8, side_out: *u32) Image {
    const q = qr.quiet_zone;
    const src_side = (m.size + 2 * q) * scale;
    const side: u32 = @intFromFloat(@as(f32, @floatFromInt(src_side)) * 1.5);
    side_out.* = side;
    @memset(buf[0 .. @as(usize, side) * side], 255);

    const rad = deg * std.math.pi / 180.0;
    const cs = @cos(rad);
    const sn = @sin(rad);
    const cd: f32 = @floatFromInt(side / 2);
    const cs_src: f32 = @floatFromInt(src_side / 2);

    for (0..side) |dy| {
        for (0..side) |dx| {
            const rx = @as(f32, @floatFromInt(dx)) - cd;
            const ry = @as(f32, @floatFromInt(dy)) - cd;
            const sx = rx * cs + ry * sn + cs_src;
            const sy = -rx * sn + ry * cs + cs_src;
            if (sx < 0 or sy < 0) continue;
            const ix: u32 = @intFromFloat(sx);
            const iy: u32 = @intFromFloat(sy);
            if (ix >= src_side or iy >= src_side) continue;
            const mx = ix / scale;
            const my = iy / scale;
            if (mx < q or my < q or mx >= m.size + q or my >= m.size + q) continue;
            if (m.isDark(@intCast(mx - q), @intCast(my - q))) buf[dy * side + dx] = 0;
        }
    }
    return .{ .luma = buf, .width = side, .height = side, .stride = side };
}

/// Render the symbol on a plane tilted `deg` out of the image plane and seen
/// through a pinhole — a photograph taken from the side rather than square on.
///
/// Inverse-mapped like `renderRotated`, and the inverse is closed form. With the
/// plane rotated about the vertical axis by `t`, a surface point `u` across maps
/// to `X = f*u*cos(t) / (d - u*sin(t))`, which rearranges to
/// `u = X*d / (f*cos(t) + X*sin(t))`; the other axis then follows from the depth
/// that `u` implies. `f = d` makes `deg = 0` the identity, so the renderer is
/// checked against `render` rather than trusted.
fn renderProjective(m: *const qr.Matrix, scale: u32, deg: f32, vertical_axis: bool, buf: []u8, side_out: *u32) Image {
    const q = qr.quiet_zone;
    const src_side = (m.size + 2 * q) * scale;
    const side: u32 = @intFromFloat(@as(f32, @floatFromInt(src_side)) * 1.5);
    side_out.* = side;
    @memset(buf[0 .. @as(usize, side) * side], 255);

    const rad = deg * std.math.pi / 180.0;
    const cs = @cos(rad);
    const sn = @sin(rad);
    // Three symbol widths away: close enough that the far edge is visibly
    // smaller, far enough to be a photograph rather than a fisheye.
    const d: f32 = @as(f32, @floatFromInt(src_side)) * 3.0;
    const f = d;

    const cd: f32 = @floatFromInt(side / 2);
    const half_src: f32 = @as(f32, @floatFromInt(src_side)) / 2.0;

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

            var sx = u + half_src;
            var sy = v + half_src;
            if (!vertical_axis) std.mem.swap(f32, &sx, &sy);
            if (sx < 0 or sy < 0) continue;
            const ix: u32 = @intFromFloat(sx);
            const iy: u32 = @intFromFloat(sy);
            if (ix >= src_side or iy >= src_side) continue;
            const mx = ix / scale;
            const my = iy / scale;
            if (mx < q or my < q or mx >= m.size + q or my >= m.size + q) continue;
            if (m.isDark(@intCast(mx - q), @intCast(my - q))) buf[dy * side + dx] = 0;
        }
    }
    return .{ .luma = buf, .width = side, .height = side, .stride = side };
}

/// Render the symbol wrapped round a cylinder of `radius_modules` seen head-on —
/// a label on a bottle or a can.
///
/// `X` depends only on the angle round the cylinder and not on the height, so
/// the inverse is one bisection per destination COLUMN rather than per pixel.
/// It has no closed form, which is the whole reason curvature is a different
/// problem from perspective rather than a harder case of it.
fn renderCylindrical(m: *const qr.Matrix, scale: u32, radius_modules: f32, buf: []u8, side_out: *u32) Image {
    const q = qr.quiet_zone;
    const src_side = (m.size + 2 * q) * scale;
    const side: u32 = @intFromFloat(@as(f32, @floatFromInt(src_side)) * 1.5);
    side_out.* = side;
    @memset(buf[0 .. @as(usize, side) * side], 255);

    const r = radius_modules * @as(f32, @floatFromInt(scale));
    const d: f32 = @as(f32, @floatFromInt(src_side)) * 3.0;
    const f = d;
    const cd: f32 = @floatFromInt(side / 2);
    const half_src: f32 = @as(f32, @floatFromInt(src_side)) / 2.0;

    for (0..side) |dx| {
        const x = @as(f32, @floatFromInt(dx)) - cd;

        // X(phi) = f*R*sin(phi) / (d + R*(1 - cos(phi))) is monotonic over the
        // visible half, so bisection converges and cannot pick the wrong branch.
        var lo: f32 = -1.3;
        var hi: f32 = 1.3;
        var phi: f32 = 0;
        for (0..40) |_| {
            phi = (lo + hi) / 2;
            const depth = d + r * (1 - @cos(phi));
            const proj = f * r * @sin(phi) / depth;
            if (proj < x) lo = phi else hi = phi;
        }
        const depth = d + r * (1 - @cos(phi));
        const u = r * phi;
        const sx = u + half_src;
        if (sx < 0) continue;
        const ix: u32 = @intFromFloat(sx);
        if (ix >= src_side) continue;
        const mx = ix / scale;
        if (mx < q or mx >= m.size + q) continue;

        for (0..side) |dy| {
            const y = @as(f32, @floatFromInt(dy)) - cd;
            const v = y * depth / f;
            const sy = v + half_src;
            if (sy < 0) continue;
            const iy: u32 = @intFromFloat(sy);
            if (iy >= src_side) continue;
            const my = iy / scale;
            if (my < q or my >= m.size + q) continue;
            if (m.isDark(@intCast(mx - q), @intCast(my - q))) buf[dy * side + dx] = 0;
        }
    }
    return .{ .luma = buf, .width = side, .height = side, .stride = side };
}

test "the warp renderers degenerate to the flat one, so they can be trusted" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "WARP HARNESS", .{ .ecc = .quartile });

    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var out: [64]u8 = undefined;

    // Zero tilt, and a cylinder the size of a planet. If either renderer were
    // wrong at its own identity, every number measured with it would be a
    // statement about the renderer instead of about the scanner.
    var side: u32 = 0;
    for ([_]Image{
        renderProjective(&m, 5, 0, true, &pixels, &side),
        renderProjective(&m, 5, 0, false, &pixels, &side),
        renderCylindrical(&m, 5, 100000, &pixels, &side),
    }) |img| {
        const found = try scan(img, &scratch);
        try t.expectEqual(m.size, found.matrix.size);
        var fm = found.matrix;
        try t.expectEqualStrings("WARP HARNESS", try qr.decode(&fm, &out));
    }
}

test "rotation: a symbol reads at any angle" {
    const t = std.testing;
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var out: [512]u8 = undefined;
    var m: qr.Matrix = undefined;

    // Two sizes, because the two things that break under rotation break at
    // different scales: the module estimate is wrong at every size, and the
    // candidate list overflows only once the data region is large enough to
    // hold false positives of its own.
    const texts = [_][]const u8{
        "ROTATED SYMBOL",
        "https://example.com/a-longer-url-that-needs-a-considerably-bigger-symbol/12345",
    };
    for (texts) |text| {
        try qr.encode(&m, text, .{ .ecc = .quartile });
        var deg: f32 = 0;
        while (deg < 360) : (deg += 15) {
            var side: u32 = 0;
            const img = renderRotated(&m, 4, deg, &pixels, &side);
            const found = scan(img, &scratch) catch |e| {
                std.debug.print("scan failed at {d} degrees, version {d}: {s}\n", .{ deg, m.version, @errorName(e) });
                return e;
            };
            var fm = found.matrix;
            const got = qr.decode(&fm, &out) catch |e| {
                std.debug.print("decode failed at {d} degrees, version {d}: {s}\n", .{ deg, m.version, @errorName(e) });
                return e;
            };
            try t.expectEqualStrings(text, got);
        }
    }
}

test "the module size a scan line measures is inflated by the tilt" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "TILT", .{ .ecc = .quartile });

    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;

    // 45 degrees is the worst case: a horizontal line through the centre of a
    // square tilted that far crosses it in side / cos(45) = 1.41 sides, and the
    // same factor applies to every concentric ring, which is exactly why the
    // 1:1:3:1:1 ratio still holds and the finder is still found. Uncorrected,
    // the version comes out four sizes small and the symbol is unreadable while
    // every intermediate step looks fine.
    var side: u32 = 0;
    const img = renderRotated(&m, 6, 45, &pixels, &side);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const bits = &ws.bits;

    var finders: [max_candidates]Finder = undefined;
    const found = locateFinders(bits, &finders, true, ws.runs);
    try t.expect(found.len >= 3);

    const c = orient(found) orelse return error.NoCorners;
    try t.expectEqual(@as(u32, m.size), c.dimension);
    // The corrected module is the rendered one, not the 1.41x the scan measured.
    // Corrected, the estimate is the module that was rendered; raw, it is that
    // module times 1 / cos(45) = 1.41, which is where the four versions went.
    try t.expect(@abs(c.module - 6.0) < 0.5);
    try t.expect((c.tl.peak + c.tr.peak + c.bl.peak) / 3 > 7.5);
}

test "a dimension one version out is rejected by the timing pattern" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "https://example.com/dimension-check", .{ .ecc = .quartile });

    var pixels: [512 * 512]u8 = undefined;
    var scratch: [scratchSize(512, 512)]u8 = undefined;
    const img = render(&m, 4, &pixels);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const bits = &ws.bits;

    var finders: [max_candidates]Finder = undefined;
    const found = locateFinders(bits, &finders, true, ws.runs);
    var c = orient(found) orelse return error.NoCorners;
    try t.expectEqual(@as(u32, m.size), c.dimension);

    // Hand the sampler a dimension one version too large, the way a module
    // estimate half a percent off would. The wrong grid samples perfectly well
    // — this is the failure mode that looks like a picture problem — so the
    // timing pattern has to be what rejects it.
    const off_by_one: Corners = .{ .tl = c.tl, .tr = c.tr, .bl = c.bl, .module = c.module, .dimension = c.dimension + 4 };
    const wrong = sample(bits, off_by_one, gridFromCorners(off_by_one)) catch
        return error.WrongDimensionDidNotEvenSample;
    try t.expect(timingScore(&wrong.matrix) < 0.9);

    c.dimension += 4;
    const best = (try sampleBestDimension(bits, c)).found;
    try t.expectEqual(m.size, best.matrix.size);

    var fm = best.matrix;
    var out: [128]u8 = undefined;
    try t.expectEqualStrings("https://example.com/dimension-check", try qr.decode(&fm, &out));
}

test "the ring test is what keeps a large symbol's own data from crowding it out" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, strRepeat("N", 300), .{ .ecc = .quartile });

    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var side: u32 = 0;
    const img = renderRotated(&m, 4, 20, &pixels, &side);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const bits = &ws.bits;

    var finders: [max_candidates]Finder = undefined;
    const relaxed = locateFinders(bits, &finders, false, ws.runs).len;
    const strict = locateFinders(bits, &finders, true, ws.runs).len;

    // The numbers are incidental (3 against 15 as measured); the relationship
    // is not. Without the ring requirement this symbol's own data region
    // produces several times as many candidates as there are finders, and every
    // one of them is something the triple search has to be talked out of.
    try t.expect(strict >= 3);
    try t.expect(relaxed >= strict * 3);
    try t.expect(orient(locateFinders(bits, &finders, true, ws.runs)) != null);
}

test "the least-squares fit reproduces the grid it was sampled from" {
    const t = std.testing;
    // A grid with rotation, scale and translation in it, so a fit that is right
    // only for the axis-aligned case cannot pass.
    const truth: Grid = .{ .ax = 4.1, .bx = -1.7, .cx = 31.5, .ay = 1.6, .by = 4.3, .cy = -12.25 };

    var fit: Fit = .{};
    for ([_][2]f32{ .{ 3, 3 }, .{ 60, 3 }, .{ 3, 60 }, .{ 30, 30 }, .{ 58, 46 }, .{ 12, 51 } }) |mp| {
        const p = truth.at(mp[0], mp[1]);
        fit.add(mp[0], mp[1], p[0], p[1]);
    }
    const got = fit.solve() orelse return error.Singular;

    // The half-module offset is the trap: `Fit.add` takes module indices and
    // `Grid.at` samples module centres, so a fit built on one convention and
    // sampled on the other is out by half a module everywhere — uniformly, so
    // every intermediate value still looks reasonable.
    for ([_][2]f32{ .{ 0, 0 }, .{ 40, 7 }, .{ 64, 64 } }) |mp| {
        const want = truth.at(mp[0], mp[1]);
        const have = got.at(mp[0], mp[1]);
        try t.expect(@abs(want[0] - have[0]) < 0.01);
        try t.expect(@abs(want[1] - have[1]) < 0.01);
    }
}

test "an affine fit says so: its perspective terms are zero, not left over" {
    const t = std.testing;
    // `Fit` solves the affine normal equations only — it has no term that could
    // express perspective — so `gx` and `gy` are part of its answer and must be
    // exactly zero. They were once left unwritten behind a `var g: Grid =
    // undefined`, which does not apply `Grid`'s declared defaults, and
    // `Grid.at` then divided every sampled point by `gx*x + gy*y + 1` built
    // from stack garbage. Asserted on the terms rather than on a sampled point
    // because the Debug fill pattern reads back as roughly -3e-13: near enough
    // to zero that every position check downstream still passed, and far enough
    // from it to lose the largest symbols in ReleaseFast.
    const truth: Grid = .{ .ax = 4.1, .bx = -1.7, .cx = 31.5, .ay = 1.6, .by = 4.3, .cy = -12.25 };
    var fit: Fit = .{};
    for ([_][2]f32{ .{ 3, 3 }, .{ 60, 3 }, .{ 3, 60 }, .{ 30, 30 }, .{ 58, 46 }, .{ 12, 51 } }) |mp| {
        const p = truth.at(mp[0], mp[1]);
        fit.add(mp[0], mp[1], p[0], p[1]);
    }
    const got = fit.solve() orelse return error.Singular;
    try t.expectEqual(@as(f32, 0), got.gx);
    try t.expectEqual(@as(f32, 0), got.gy);
}

test "a broken ring has the finder ratio in both axes and is still not a finder" {
    const t = std.testing;
    // A finder pattern with the four corners of its outer ring erased. Every
    // run-length test a scanner can apply still passes — the middle row is
    // 1:1:3:1:1 and so is the middle column — and it is not a finder, because
    // the outer band is four separate bars rather than one ring. This is the
    // shape that separates the two tests; a fence cannot, since a fence fails
    // the vertical check anyway.
    const s = 6;
    var pixels: [200 * 200]u8 = undefined;
    @memset(&pixels, 255);
    for (0..7) |my| {
        for (0..7) |mx| {
            const ring = mx == 0 or mx == 6 or my == 0 or my == 6;
            // Erase the corner of the ring far enough that the bars do not
            // touch even diagonally — the labelling is 8-connected, so a single
            // erased module leaves them joined at the corner and the ring
            // intact.
            const corner = @min(mx, 6 - mx) + @min(my, 6 - my) <= 1;
            const centre = mx >= 2 and mx <= 4 and my >= 2 and my <= 4;
            if (!((ring and !corner) or centre)) continue;
            for (0..s) |dy| {
                for (0..s) |dx| {
                    pixels[(40 + my * s + dy) * 200 + (40 + mx * s + dx)] = 0;
                }
            }
        }
    }
    const img: Image = .{ .luma = &pixels, .width = 200, .height = 200, .stride = 200 };
    var scratch: [scratchSize(200, 200)]u8 = undefined;
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const bits = &ws.bits;

    var finders: [max_candidates]Finder = undefined;
    try t.expect(locateFinders(bits, &finders, false, ws.runs).len > 0);
    try t.expectEqual(@as(usize, 0), locateFinders(bits, &finders, true, ws.runs).len);
}

test "a large symbol needs the alignment patterns, not just its corners" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, strRepeat("N", 2000), .{ .ecc = .quartile });
    try t.expect(m.size >= 145); // version 33 or larger

    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var side: u32 = 0;
    const img = renderRotated(&m, 3, 20, &pixels, &side);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const bits = &ws.bits;

    // What the scanner settles on, so the comparison below is about the grid
    // and not about the dimension search.
    const found = try scan(img, &scratch);
    try t.expectEqual(@as(u16, m.size), found.matrix.size);

    var finders: [max_candidates]Finder = undefined;
    var c = orient(locateFinders(bits, &finders, true, ws.runs)) orelse return error.NoCorners;
    c.dimension = m.size;
    // The finder centres are now measured to a fraction of a pixel, so on this
    // clean picture the three-point grid is already nearly exact and there would
    // be nothing for the refinement to correct. Put back the sort of error a
    // noisy or blurred capture leaves in them (a pixel or so), which is the case
    // the alignment patterns exist for.
    c.tl.x -= 0.75;
    c.tr.y += 0.75;
    c.bl.x += 0.75;

    const coarse = gridFromCorners(c);
    const refined = refine(bits, c, coarse).affine;

    // The refinement moved the far corner by enough to change which module it
    // samples, which is the whole point: three corner points fix an affine map
    // exactly and then extrapolate every measurement error across the symbol.
    const far_coarse = coarse.at(@floatFromInt(m.size - 1), @floatFromInt(m.size - 1));
    const far_refined = refined.at(@floatFromInt(m.size - 1), @floatFromInt(m.size - 1));
    const moved = @abs(far_coarse[0] - far_refined[0]) + @abs(far_coarse[1] - far_refined[1]);
    try t.expect(moved > 0.5);

    // And it moved it the right way.
    const with = try sample(bits, c, refined);
    var fm = with.matrix;
    var out: [3000]u8 = undefined;
    try t.expectEqualStrings(strRepeat("N", 2000), try qr.decode(&fm, &out));
}

test "rotation holds at the largest versions, where the grid has furthest to drift" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, strRepeat("N", 2000), .{ .ecc = .quartile });

    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var out: [3000]u8 = undefined;

    var ok: u32 = 0;
    var total: u32 = 0;
    var deg: f32 = 0;
    while (deg < 360) : (deg += 15) {
        var side: u32 = 0;
        const img = renderRotated(&m, 3, deg, &pixels, &side);
        total += 1;
        const found = scan(img, &scratch) catch continue;
        var fm = found.matrix;
        const got = qr.decode(&fm, &out) catch continue;
        if (std.mem.eql(u8, got, strRepeat("N", 2000))) ok += 1;
    }

    // Three pixels per module across 165 of them is the bottom of what this
    // samples, so it is asserted as a floor rather than as a rate — improving
    // it must not fail the test. Before the grid was fitted to the alignment
    // patterns and the ring test cleared the candidate list, it was 9 in 72.
    try t.expect(ok * 4 >= total * 3);
}

test "a symbol is found wherever in the frame it happens to be" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "ANY CORNER", .{ .ecc = .quartile });

    // Larger than 1024 in both axes, which is where the block-mean table used
    // to stop: past it the bitmap was never written and the scan read whatever
    // the caller's buffer already held. A single position cannot catch that —
    // the defect is "one region of the frame is not processed" — so the symbol
    // is placed in each corner in turn.
    const w = 1200;
    const h = 1200;
    const scale = 6;
    const span = @as(usize, m.size) * scale;
    const pixels = try t.allocator.alloc(u8, w * h);
    defer t.allocator.free(pixels);
    const scratch = try t.allocator.alloc(u8, scratchSize(w, h));
    defer t.allocator.free(scratch);

    const margin = 20;
    for ([_][2]usize{
        .{ margin, margin },
        .{ w - span - margin, margin },
        .{ margin, h - span - margin },
        .{ w - span - margin, h - span - margin },
    }) |origin| {
        // Both fills, because "reads uninitialised scratch" and "reads the
        // wrong thing" are the same symptom from the outside: the answer has to
        // be the same whatever was in the buffer before.
        for ([_]u8{ 0x00, 0xFF }) |fill| {
            @memset(pixels, 255);
            @memset(scratch, fill);
            for (0..m.size) |my| {
                for (0..m.size) |mx| {
                    if (!m.isDark(@intCast(mx), @intCast(my))) continue;
                    for (0..scale) |dy| {
                        for (0..scale) |dx| {
                            pixels[(origin[1] + my * scale + dy) * w + origin[0] + mx * scale + dx] = 0;
                        }
                    }
                }
            }
            const img: Image = .{ .luma = pixels, .width = w, .height = h, .stride = w };
            const found = scan(img, scratch) catch |e| {
                std.debug.print("corner ({d}, {d}) fill 0x{X:0>2}: {s}\n", .{ origin[0], origin[1], fill, @errorName(e) });
                return e;
            };
            var fm = found.matrix;
            var out: [64]u8 = undefined;
            try t.expectEqualStrings("ANY CORNER", try qr.decode(&fm, &out));
        }
    }
}

test "the projective fitter recovers a map it was sampled from, exactly" {
    const t = std.testing;
    // Perspective terms of a few thousandths: about what a 20-degree tilt puts
    // there, and enough that an affine fit cannot come close.
    const truth: Grid = .{
        .ax = 4.1,
        .bx = -1.7,
        .cx = 231.5,
        .ay = 1.6,
        .by = 4.3,
        .cy = 112.25,
        .gx = 0.004,
        .gy = -0.002,
    };

    var marks: [9]Landmark = undefined;
    var i: usize = 0;
    for ([_]f32{ 3, 34, 65 }) |my| {
        for ([_]f32{ 3, 34, 65 }) |mx| {
            const p = truth.at(mx, my);
            marks[i] = .{ .mx = mx, .my = my, .ix = p[0], .iy = p[1] };
            i += 1;
        }
    }

    const affine = fitAffine(&marks) orelse return error.Singular;
    const proj = fitProjective(&marks) orelse return error.NoProjectiveFit;

    // The affine fit cannot express these landmarks at all; the projective one
    // reproduces them. That gap is the whole reason the second fit exists, and
    // it is also what a normalised solve buys — an alternating scheme that
    // minimises the same objective was a fifth of the way there after forty
    // rounds.
    try t.expect(residual(affine, &marks) > 100.0);
    try t.expect(residual(proj, &marks) < 0.01);
    try t.expect(@abs(proj.gx - truth.gx) < 1e-5);
    try t.expect(@abs(proj.gy - truth.gy) < 1e-5);
}

test "a symbol photographed off-axis reads" {
    const t = std.testing;
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var out: [512]u8 = undefined;
    var m: qr.Matrix = undefined;

    // Both axes, to 40 degrees — the angle ZXing-class readers reach. Measured at
    // one-degree steps both axes read every angle from 0 to 40 (2026-12-10; at 4
    // pixels per module too). Before there was a projective grid to fit, this
    // symbol read to 5 degrees and stopped. The horizontal axis used to stop at
    // 17: the refinement's first, narrow search accepted a stray crossing in the
    // data region as the alignment pattern (see `patternMatches`). It then
    // stopped at 26/30 for three reasons, each pinned by its own test below:
    // the lone alignment pattern was dropped as an outlier (`dropOutliers`), the
    // finders' row-only size split the triple past `orient`'s threshold
    // (`consider`), and the alignment runs were judged against one row-measured
    // module on both axes (`axisChords`).
    const text = "https://example.com/a-longer-url-that-needs-a-bigger-symbol/12345";
    try qr.encode(&m, text, .{ .ecc = .quartile });
    for ([_]bool{ true, false }) |vertical_axis| {
        for ([_]f32{ 10, 15, 20, 25, 30, 35, 40 }) |deg| {
            var side: u32 = 0;
            const img = renderProjective(&m, 6, deg, vertical_axis, &pixels, &side);
            const found = scan(img, &scratch) catch |e| {
                std.debug.print("tilt {d} deg, vertical={}: scan {s}\n", .{ deg, vertical_axis, @errorName(e) });
                return e;
            };
            var fm = found.matrix;
            const got = qr.decode(&fm, &out) catch |e| {
                std.debug.print("tilt {d} deg, vertical={}: decode {s}\n", .{ deg, vertical_axis, @errorName(e) });
                return e;
            };
            try t.expectEqualStrings(text, got);
        }
    }
}

test "one landmark in the wrong place is dropped, not averaged in" {
    const t = std.testing;
    const truth: Grid = .{ .ax = 5, .bx = 0, .cx = 40, .ay = 0, .by = 5, .cy = 40 };
    var marks: [max_landmarks]Landmark = undefined;
    var n: usize = 0;
    for ([_][2]f32{ .{ 3, 3 }, .{ 65, 3 }, .{ 3, 65 }, .{ 34, 34 }, .{ 34, 6 }, .{ 6, 34 } }) |mp| {
        const p = truth.at(mp[0], mp[1]);
        marks[n] = .{ .mx = mp[0], .my = mp[1], .ix = p[0], .iy = p[1] };
        n += 1;
    }
    // A dark module three modules from where the pattern should be — what a
    // widened search window finds in a data region.
    marks[n] = .{ .mx = 65, .my = 65, .ix = truth.at(65, 65)[0] + 15, .iy = truth.at(65, 65)[1] + 15 };
    n += 1;

    const kept = dropOutliers(&marks, n, 5.0);
    try t.expectEqual(@as(usize, 6), kept);
    const fitted = fitAffine(marks[0..kept]) orelse return error.Singular;
    try t.expect(residual(fitted, marks[0..kept]) < 0.01);
}

test "a lone alignment pattern is kept: with one, the affine residual is the perspective itself" {
    const t = std.testing;
    // A version 2-6 symbol has three finders and one alignment pattern. An
    // affine fit through those four points cannot tell a false landmark from a
    // true one under perspective — whatever it leaves over IS the perspective —
    // so with one pattern nothing is judged and the whole 5x5 match in
    // `patternMatches` is the guard. Measured: a version 6 tilted 27 degrees
    // about the vertical axis had its pattern found exactly, 5.3 pixels off the
    // affine fit at 5.2 pixels a module, and dropped.
    const truth: Grid = .{ .ax = 5, .bx = 0, .cx = 40, .ay = 0, .by = 5, .cy = 40 };
    var marks: [max_landmarks]Landmark = undefined;
    for ([_][2]f32{ .{ 3, 3 }, .{ 37, 3 }, .{ 3, 37 } }, 0..) |mp, i| {
        const p = truth.at(mp[0], mp[1]);
        marks[i] = .{ .mx = mp[0], .my = mp[1], .ix = p[0], .iy = p[1] };
    }
    const far = truth.at(34, 34);
    marks[3] = .{ .mx = 34, .my = 34, .ix = far[0] + 20, .iy = far[1] + 20 };
    try t.expectEqual(@as(usize, 4), dropOutliers(&marks, 4, 5.0));

    // A second pattern is something to compare against: the odd one out goes
    // (the least-squares fit spreads its 28 pixels over all five points, so it
    // keeps 8.5 of them, past the 5-pixel module; the good one keeps 0.25).
    const mid = truth.at(20, 3);
    marks[4] = .{ .mx = 20, .my = 3, .ix = mid[0], .iy = mid[1] };
    try t.expectEqual(@as(usize, 4), dropOutliers(&marks, 5, 5.0));
    try t.expectEqual(@as(f32, 20), marks[3].mx);
}

test "a finder's size is its less foreshortened chord, so a tilt about either axis keeps the triple" {
    const t = std.testing;
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "https://example.com/a-longer-url-that-needs-a-bigger-symbol/12345", .{ .ecc = .quartile });
    // Rows alone put the near and far finders 29 % apart at 30 degrees about
    // the vertical axis and 13 % about the horizontal one; the row chord of a
    // finder is shortened by the tilt and by the depth, the column chord by the
    // depth only. With the larger of the two both axes measure the same.
    for ([_]bool{ true, false }) |vertical_axis| {
        for ([_]f32{ 30, 40 }) |deg| {
            var side: u32 = 0;
            const img = renderProjective(&m, 6, deg, vertical_axis, &pixels, &side);
            var ws = Workspace.carve(img, &scratch);
            binarize(img, &ws.bits, ws.means);
            var finders: [max_candidates]Finder = undefined;
            const found = locateFinders(&ws.bits, &finders, true, ws.runs);
            try t.expectEqual(@as(usize, 3), found.len);
            var lo = found[0].module;
            var hi = found[0].module;
            for (found[1..]) |f| {
                lo = @min(lo, f.module);
                hi = @max(hi, f.module);
            }
            try t.expect((hi - lo) / lo < 0.2);
            try t.expect(orient(found) != null);
        }
    }
}

test "axisChords: a module's length along a row and a column, from the grid's local axes" {
    const t = std.testing;
    const upright: Grid = .{ .ax = 5, .bx = 0, .cx = 0, .ay = 0, .by = 5, .cy = 0 };
    const c0 = axisChords(upright, 10, 10).?;
    try t.expectApproxEqAbs(@as(f32, 5), c0[0], 1e-4);
    try t.expectApproxEqAbs(@as(f32, 5), c0[1], 1e-4);

    // Foreshortened along x only: each axis keeps its own length.
    const squashed: Grid = .{ .ax = 3, .bx = 0, .cx = 0, .ay = 0, .by = 6, .cy = 0 };
    const c1 = axisChords(squashed, 10, 10).?;
    try t.expectApproxEqAbs(@as(f32, 3), c1[0], 1e-4);
    try t.expectApproxEqAbs(@as(f32, 6), c1[1], 1e-4);

    // A quarter of a quarter turn: both chords run corner to corner.
    const a: f32 = 4.0 / @sqrt(2.0);
    const diamond: Grid = .{ .ax = a, .bx = -a, .cx = 100, .ay = a, .by = a, .cy = 0 };
    const c2 = axisChords(diamond, 10, 10).?;
    try t.expectApproxEqAbs(@as(f32, 4 * @sqrt(2.0)), c2[0], 1e-3);
    try t.expectApproxEqAbs(@as(f32, 4 * @sqrt(2.0)), c2[1], 1e-3);

    // A sheared, rotated cell: compared against the crossing computed directly.
    const sheared: Grid = .{ .ax = 4, .bx = 1, .cx = 0, .ay = 1, .by = 5, .cy = 0 };
    const c3 = axisChords(sheared, 2, 2).?;
    // |u x v| = 4*5 - 1*1 = 19; row: 19 / max(|uy|, |vy|) = 19/5; column: 19 / max(|ux|, |vx|) = 19/4.
    try t.expectApproxEqAbs(@as(f32, 19.0 / 5.0), c3[0], 1e-4);
    try t.expectApproxEqAbs(@as(f32, 19.0 / 4.0), c3[1], 1e-4);

    // Degenerate: both axes along one line, no cell at all.
    const flat: Grid = .{ .ax = 3, .bx = 6, .cx = 0, .ay = 1, .by = 2, .cy = 0 };
    try t.expectEqual(@as(?[2]f32, null), axisChords(flat, 1, 1));
}

test "locateFinders: a finder is sized by its longer chord, and its peak stays the row's" {
    const t = std.testing;
    const side = 120;
    var pixels: [side * side]u8 = undefined;
    var scratch: [scratchSize(side, side)]u8 = undefined;
    var finders: [max_candidates]Finder = undefined;
    const img: Image = .{ .luma = &pixels, .width = side, .height = side, .stride = side };
    @memset(&pixels, 255);
    // 4 px wide, 6 px tall: what a tilt about the vertical axis makes of a square finder.
    paintFinder(&pixels, side, 30, 20, 4, 6);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const got = locateFinders(&ws.bits, &finders, true, ws.runs);
    try t.expectEqual(@as(usize, 1), got.len);
    // Every row that hits it carries the column's 6, the first row included.
    try t.expectApproxEqAbs(@as(f32, 6.0), got[0].module, 0.01);
    // The peak stays the row chord: `orient` corrects that one for the rotation, and only it.
    try t.expectApproxEqAbs(@as(f32, 4.0), got[0].peak, 0.01);
}

test "locateFinders: one candidate per finder at every rotation" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "HELLO", .{ .ecc = .quartile });
    var pixels: [270 * 270]u8 = undefined;
    var scratch: [scratchSize(270, 270)]u8 = undefined;
    var finders: [max_candidates]Finder = undefined;
    // The rows through one finder have their centre-band midpoints spread along
    // a line through its centre when it is rotated; the merge window has to hold
    // all of them, or the finder splits into two candidates.
    var deg: f32 = 0;
    while (deg < 90) : (deg += 3) {
        var side: u32 = 0;
        const img = renderRotated(&m, 6, deg, &pixels, &side);
        var ws = Workspace.carve(img, &scratch);
        binarize(img, &ws.bits, ws.means);
        const got = locateFinders(&ws.bits, &finders, true, ws.runs);
        t.expectEqual(@as(usize, 3), got.len) catch |e| {
            std.debug.print("rotation {d}: {d} candidates\n", .{ deg, got.len });
            return e;
        };
    }
}

test "orient: a version 6 tilted 30 degrees about either axis is sized from the row peaks" {
    const t = std.testing;
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "https://example.com/a-longer-url-that-needs-a-bigger-symbol/12345", .{ .ecc = .quartile });
    for ([_]bool{ true, false }) |vertical_axis| {
        var side: u32 = 0;
        const img = renderProjective(&m, 6, 30, vertical_axis, &pixels, &side);
        var ws = Workspace.carve(img, &scratch);
        binarize(img, &ws.bits, ws.means);
        var finders: [max_candidates]Finder = undefined;
        const found = locateFinders(&ws.bits, &finders, true, ws.runs);
        // The column chord is the longer one here; were it the peak, the module
        // would read 5.9 instead of 5.0 and the span 37 modules instead of 41.
        try t.expectEqual(@as(u32, 41), orient(found).?.dimension);
    }
}

test "dropOutliers: a second pass drops what the first outlier was hiding" {
    const t = std.testing;
    const truth: Grid = .{ .ax = 5, .bx = 0, .cx = 40, .ay = 0, .by = 5, .cy = 40 };
    var marks: [max_landmarks]Landmark = undefined;
    var n: usize = 0;
    for ([_][2]f32{ .{ 3, 3 }, .{ 57, 3 }, .{ 3, 57 } }) |mp| {
        const p = truth.at(mp[0], mp[1]);
        marks[n] = .{ .mx = mp[0], .my = mp[1], .ix = p[0], .iy = p[1] };
        n += 1;
    }
    for ([_]f32{ 6, 22, 38, 54 }) |x| {
        for ([_]f32{ 6, 22, 38, 54 }) |y| {
            if ((x == 6 and y == 6) or (x == 54 and y == 6) or (x == 6 and y == 54)) continue;
            var p = truth.at(x, y);
            // (6, 22) is 4 modules out and drags the first fit toward (6, 38),
            // which is 1.7 modules out and sits 0.5 of a module from that fit;
            // only once the first is gone does the second stand out (1.35).
            if (x == 6 and y == 22) p = .{ p[0] + 20, p[1] + 20 };
            if (x == 6 and y == 38) p = .{ p[0] + 6, p[1] + 6 };
            marks[n] = .{ .mx = x, .my = y, .ix = p[0], .iy = p[1] };
            n += 1;
        }
    }
    try t.expectEqual(@as(usize, 16), n);
    const kept = dropOutliers(&marks, n, 5.0);
    try t.expectEqual(@as(usize, 14), kept);
    for (marks[0..kept]) |k| try t.expect(!(k.mx == 6 and (k.my == 22 or k.my == 38)));
}

test "findAlignment: found from a prediction on any side, and the nearest of two wins" {
    const t = std.testing;
    const grid: Grid = .{ .ax = 4, .bx = 0, .cx = 0, .ay = 0, .by = 4, .cy = 0 };
    {
        var store: [64 * 64 / 8]u8 = undefined;
        var b: Bitmap = .{ .bits = &store, .width = 64, .height = 64 };
        @memset(&store, 0);
        paintAlignment(&b, 20, 20, 4, &.{});
        // Three modules off in each direction, searched 5.5 modules out.
        for ([_][2]f32{ .{ 30, 18 }, .{ 30, 42 }, .{ 18, 30 }, .{ 42, 30 } }) |pred| {
            const hit = findAlignment(&b, pred, 4, 5.5, grid, 10, 10) orelse return error.NotFound;
            try t.expectApproxEqAbs(@as(f32, 30.0), hit[0], 0.01);
            try t.expectApproxEqAbs(@as(f32, 30.0), hit[1], 0.01);
        }
    }
    {
        var store: [64 * 96 / 8]u8 = undefined;
        var b: Bitmap = .{ .bits = &store, .width = 64, .height = 96 };
        @memset(&store, 0);
        paintAlignment(&b, 20, 20, 4, &.{});
        paintAlignment(&b, 20, 60, 4, &.{});
        // Both inside the window; the lower one is nearer and is scanned last.
        const hit = findAlignment(&b, .{ 30, 64 }, 4, 12, grid, 10, 10) orelse return error.NotFound;
        try t.expectApproxEqAbs(@as(f32, 30.0), hit[0], 0.01);
        try t.expectApproxEqAbs(@as(f32, 70.0), hit[1], 0.01);
    }
}

test "axisChords: a grid whose cell overflows f32 has no chord" {
    const t = std.testing;
    // 1e20 pixels a module: the cell's area, 1e40, is past f32 and both chords
    // come out infinite rather than NaN, so only the finiteness check refuses them.
    const huge: Grid = .{ .ax = 1e20, .bx = 0, .cx = 0, .ay = 0, .by = 1e20, .cy = 0 };
    try t.expectEqual(@as(?[2]f32, null), axisChords(huge, 1, 1));
}

test "a grid that points at the horizon is refused, not indexed with" {
    const t = std.testing;
    var pixels: [64 * 64]u8 = undefined;
    @memset(&pixels, 255);
    var scratch: [scratchSize(64, 64)]u8 = undefined;
    var bits: Bitmap = .{ .bits = scratch[0..bitmapBytes(64, 64)], .width = 64, .height = 64 };
    @memset(bits.bits, 0);

    // A projective map whose denominator crosses zero inside the symbol. The
    // coordinates it produces are infinite or NaN, and `@intFromFloat` panics on
    // those rather than producing a large integer a range check would catch — so
    // the check has to happen first.
    const horizon: Grid = .{ .ax = 3, .bx = 0, .cx = 5, .ay = 0, .by = 3, .cy = 5, .gx = -0.1, .gy = 0 };
    const c: Corners = .{
        .tl = .{ .x = 5, .y = 5, .module = 3, .peak = 3 },
        .tr = .{ .x = 50, .y = 5, .module = 3, .peak = 3 },
        .bl = .{ .x = 5, .y = 50, .module = 3, .peak = 3 },
        .dimension = 21,
        .module = 3,
    };
    try t.expectError(Error.NotFound, sample(&bits, c, horizon));
}

// ── fuzz: the image is entirely attacker-chosen ─────────────────────────────

/// Floor for the dimensions `fuzzScan` draws. Named, not written out twice, so
/// a test can assert against the value the harness actually uses.
const fuzz_min_dim: u32 = 21;

/// `testkit.fuzz.seed`/`Cursor`. Both harnesses below draw a SHAPE, not a byte
/// string — an image is dimensions, a stride and 20 480 pixels, and there is
/// no frame to be faithful to. `Cursor` reads every choice out of ONE
/// byte-first `smith.slice`, which makes the draw honest and makes a seed a
/// readable script; a short script CYCLES rather than running out, so a
/// four-octet seed is a repeating pixel pattern instead of an all-zero image.
/// Under `--fuzz` the fuzzer still drives every choice, because it drives the
/// slice.
const kit = @import("testkit").fuzz;

/// Scripts for `fuzzScan`: dimensions, stride, then pixels, in that order.
const scan_scripts = [_][]const u8{
    // ⛔ The empty script reproduces the collapsed harness EXACTLY: every read
    //    is 0, so w = h = 21, stride = 1, and every pixel is 0 — a 21x21
    //    all-black image with a 1-octet stride, which is what this target ran
    //    on every `zig build test-qrscan` for its whole life.
    kit.seed(""),
    kit.seed("\x00\x00\x00\xff"), // the minimum geometry with WHITE pixels instead of black
    kit.seed("\x6b\x6b\x6b\x00\xff"), // a mid-size square, a stride near the width, alternating pixels
    kit.seed("\xff\xff\xff\x00\x00\xff\xff"), // the largest dimensions and the largest stride
    kit.seed("\x00\xff\x01\x80"), // ⭐ a stride of 2 under a width of 21: the narrow-stride heap over-read the harness's own comment says it could not previously represent
    kit.seed("\xff\x00\xff\x00\x00\x00\xff\xff\xff\x00"), // a wide, short image
    kit.seed("\x00\xff\x00\x11\x22\x33\x44\x55\x66\x77"), // a tall, narrow image with a stride below its width
    kit.seed("\x40\x40\x40" ++ "\x00\x00\x00\x00\xff\xff\xff\xff"), // eight-pixel bars, which is what a finder pattern's run lengths look like
};

const fz = @import("fuzz_test.zig");
const testkit = @import("testkit");

test {
    _ = fz;
}
const ScanMark = fz.Marker(enum { found, refused, light_pixels });
const DamagedMark = fz.Marker(enum { pristine, damaged, found, refused, decoded });
const RoundtripMark = fz.Marker(enum { scanned_and_decoded, scale_small, scale_large, long_text });

test "fuzz: scan never panics on an arbitrary image" {
    try std.testing.fuzz({}, fuzzScanSmith, .{ .corpus = &scan_scripts });
}

test "fuzz driver: QRSCAN_FUZZ (scan)" {
    try fz.fuzz_driver.run(fuzzScan, .{ .prefix = "QRSCAN_FUZZ", .name = "qrscan-scan", .scale = 8 });
}
test "fuzz driver: QRSCAN_FUZZ (damaged)" {
    try fz.fuzz_driver.run(fuzzDamaged, .{ .prefix = "QRSCAN_FUZZ", .name = "qrscan-damaged", .scale = 8 });
}
test "fuzz driver: QRSCAN_FUZZ (roundtrip)" {
    try fz.fuzz_driver.run(fuzzScanRoundtrip, .{ .prefix = "QRSCAN_FUZZ", .name = "qrscan-roundtrip", .scale = 8 });
}
test "fuzz driver: QRSCAN_FUZZ (tilted)" {
    try fz.fuzz_driver.run(fuzzTilted, .{ .prefix = "QRSCAN_FUZZ", .name = "qrscan-tilted", .scale = 40 });
}

test "fuzz harness: tilted, 40 seeds, reaches every outcome" {
    try TiltedMark.reach(fuzzTilted, "qrscan-tilted", 40);
}

test "fuzz harness: scan, damaged and roundtrip, 100 seeds, reach every outcome" {
    try ScanMark.reach(fuzzScan, "qrscan-scan", 100);
    try DamagedMark.reach(fuzzDamaged, "qrscan-damaged", 100);
    try RoundtripMark.reach(fuzzScanRoundtrip, "qrscan-roundtrip", 100);
}

fn fuzzScanSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzScan(std.testing.Smith, smith, std.testing.allocator);
}
fn fuzzDamagedSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDamaged(std.testing.Smith, smith, std.testing.allocator);
}
fn fuzzScanRoundtripSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzScanRoundtrip(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}
fn fuzzTiltedSmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzTilted(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}
test "fuzz: tilted, exploration" {
    try std.testing.fuzz({}, fuzzTiltedSmith, .{});
}

const TiltedMark = fz.Marker(enum { intact, damaged, read, not_read, edges_found, edges_refused });

/// The path the other harnesses do not reach: a symbol tilted by 10 to 45 degrees, where
/// the perspective comes from the finders' edges. Intact, it must read at any version up to
/// 10. With dark or light rectangles over it, a read must still give the text. And
/// `sampleByEdges` gets triples nobody located: shifted, swapped, of any size.
fn fuzzTilted(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const version: u6 = @intCast(1 + src.index(10));
    const scale: u32 = src.valueRangeAtMost(u8, 4, 5);
    const deg: f32 = @floatFromInt(src.valueRangeAtMost(u8, 10, 45));
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "TILTED", .{ .ecc = .quartile, .version = version });
    var pixels: [500 * 500]u8 = undefined; // version 10 at 5 pixels is 488 wide
    var side: u32 = 0;
    const img = renderProjective(&m, scale, deg, src.value(bool), &pixels, &side);

    const patches = if (src.value(bool)) src.valueRangeAtMost(u8, 1, 6) else 0;
    for (0..patches) |_| {
        const x0 = src.index(side);
        const y0 = src.index(side);
        const w = 1 + src.index(side / 6);
        const h = 1 + src.index(side / 6);
        const ink: u8 = if (src.value(bool)) 0 else 255;
        for (y0..@min(y0 + h, side)) |y| @memset(pixels[y * side + x0 ..][0..@min(w, side - x0)], ink);
    }
    if (patches == 0) TiltedMark.mark(.intact) else TiltedMark.mark(.damaged);

    var scratch: [scratchSize(500, 500)]u8 = undefined;
    var out: [64]u8 = undefined;
    const text: ?[]const u8 = if (scan(img, &scratch)) |found| blk: {
        var fm = found.matrix;
        break :blk qr.decode(&fm, &out) catch null;
    } else |_| null;
    if (text) |got| {
        if (!std.mem.eql(u8, got, "TILTED")) return error.TiltedSymbolDecodedToOtherText;
        TiltedMark.mark(.read);
    } else {
        if (patches == 0) return error.IntactSymbolNotRead;
        TiltedMark.mark(.not_read);
    }

    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    var finders: [max_candidates]Finder = undefined;
    const located = locateFinders(&ws.bits, &finders, false, ws.runs);
    var picked: [3]u8 = undefined;
    const true_triple = if (src.value(bool)) orientSkipping(located, &.{}, max_edge_score, &picked) else null;
    var triple: [3]Finder = undefined;
    if (true_triple) |c| triple = .{ c.tl, c.tr, c.bl };
    for (&triple) |*f| {
        if (true_triple == null) f.* = if (located.len != 0 and src.value(bool)) located[src.index(located.len)] else .{
            .x = @floatFromInt(src.index(2 * side)),
            .y = @floatFromInt(src.index(2 * side)),
            .module = 4,
            .peak = 4,
        };
        f.x += @as(f32, @floatFromInt(src.index(5))) - 2;
        f.y += @as(f32, @floatFromInt(src.index(5))) - 2;
    }
    const c: Corners = .{
        .tl = triple[0],
        .tr = triple[1],
        .bl = triple[2],
        .dimension = 17 + 4 * (1 + @as(u32, @intCast(src.index(40)))),
        .module = @floatFromInt(src.valueRangeAtMost(u8, 1, 9)),
    };
    if (sampleByEdges(&ws.bits, c)) |found| {
        if (!readable(&found.matrix) or found.matrix.size < 21 or found.matrix.size % 4 != 1) return error.EdgesReturnedAnUnreadableGrid;
        TiltedMark.mark(.edges_found);
    } else TiltedMark.mark(.edges_refused);
}

test "fuzz: roundtrip, exploration" {
    try std.testing.fuzz({}, fuzzScanRoundtripSmith, .{});
}

/// The oracle the scan harnesses cannot be: a pristine rendering of a symbol
/// this repo's encoder issued, at any module scale and error-correction level,
/// is FOUND, sampled module for module, and decoded to the text that went in.
fn fuzzScanRoundtrip(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var text: [48]u8 = undefined;
    const n = 1 + src.index(text.len);
    for (text[0..n]) |*c| c.* = "ABCXYZ 0189$%*+-./:abcxyz~"[src.index(26)];
    if (n > 24) RoundtripMark.mark(.long_text);
    const ecc: qr.Ecc = @fromBackingInt(@intCast(src.valueRangeAtMost(u8, 0, 3)));
    const scale: u32 = src.valueRangeAtMost(u8, 3, 8);
    if (scale <= 4) RoundtripMark.mark(.scale_small) else RoundtripMark.mark(.scale_large);

    var m: qr.Matrix = undefined;
    try qr.encode(&m, text[0..n], .{ .ecc = ecc });
    var pixels: [512 * 512]u8 = undefined;
    const img = render(&m, scale, &pixels);
    var scratch: [scratchSize(512, 512)]u8 = undefined;
    const found = scan(img, &scratch) catch return error.GenuineSymbolNotFound;
    if (found.matrix.size != m.size) return error.SizeMismatch;
    for (0..m.size) |y| for (0..m.size) |x| {
        if (m.isDark(@intCast(x), @intCast(y)) != found.matrix.isDark(@intCast(x), @intCast(y))) return error.SampledModuleMismatch;
    };
    var fm = found.matrix;
    var out: [128]u8 = undefined;
    const got = qr.decode(&fm, &out) catch return error.GenuineSymbolNotDecoded;
    if (!std.mem.eql(u8, got, text[0..n])) return error.DecodedTextMismatch;
    RoundtripMark.mark(.scanned_and_decoded);
}

test "corpus: every scan script produces a distinct image, and the light pixels are pinned" {
    // ⭐ The measurement, executable. `light` is the second number and it is
    // the load-bearing one: the collapsed harness's image was ALL ZERO, so it
    // could not produce a single light pixel — and `scan` refuses a 21x21
    // all-black image at its first line, which means "it did not panic" was
    // true throughout and said nothing.
    var nonempty: usize = 0;
    var shapes: usize = 0;
    var octets: usize = 0;
    var light: usize = 0;
    for (scan_scripts) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [64]u8 = undefined;
        const n: usize = smith.slice(&script);
        if (n != 0) nonempty += 1;
        var c = kit.Cursor{ .bytes = script[0..n] };
        const w = c.ranged(fuzz_min_dim, 128);
        const h = c.ranged(fuzz_min_dim, 128);
        const stride = c.ranged(1, 160);
        var pixels: [128 * 160]u8 = undefined;
        for (&pixels) |*p| p.* = c.byte();
        if (@as(usize, stride) * h > pixels.len) continue;
        shapes += 1;
        const used = @as(usize, stride) * h;
        octets += used;
        for (pixels[0..used]) |p| {
            if (p >= 128) light += 1;
        }
        _ = w;
    }
    // Measured. Before: 1 round, w = h = 21, stride = 1, 21 octets,
    // 0 light pixels.
    try std.testing.expectEqual(scan_scripts.len - 1, nonempty); // the deliberate empty script
    try std.testing.expectEqual(@as(usize, 8), shapes); // every script's stride*h fits
    try std.testing.expectEqual(@as(usize, 27347), octets);
    try std.testing.expectEqual(@as(usize, 9967), light); // 0 before: the collapsed image was entirely black
}

fn fuzzScan(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // Dimensions, stride and every pixel come from outside. The interesting
    // failures are not crashes in binarisation but in sampling: a finder triple
    // can be geometrically valid and still project sampling points outside the
    // image, which must be a bounds check rather than a read past the buffer.
    // ⚠ GEOMETRY FIRST, PIXELS AFTER — and that order is the whole harness.
    //
    // `Smith` consumes eight bytes per draw and, once the input is exhausted,
    // returns each range's LOWER bound. Written the other way round this drew
    // 16,384 pixels before it drew `w`, so on the single input an ordinary
    // `zig build test-qrscan` runs (an empty corpus is exactly one input) every
    // dimension came out at its floor: a **1x1 all-zero image**, which `scan`
    // refuses at its first line. The `catch return` then fired and BOTH
    // assertions below — the ones this harness exists for — never executed.
    // Measured on an instrumented copy: `w=1 h=1 stride=1 px[0]=0`.
    //
    // It also made coverage-guided runs crawl, at 2.3 runs/s, because
    // 16,384 of every input's decisions went into pixels.
    //
    // ⛔ AND THAT FIX BOUGHT NOTHING, because it corrected the ORDER while
    // leaving every draw a collapsing one. Geometry first still means
    // `valueRangeAtMost(u32, 21, 128)` first, and a ranged `Smith` draw
    // returns the range MINIMUM when fewer than eight octets remain — which,
    // with no corpus, is every time. The harness went from a 1x1 all-zero
    // image to a 21x21 all-zero image with a 1-octet stride: `scan` still
    // refuses it, the `catch return` still fires, and both assertions below
    // still never execute. Re-measured: `w=21 h=21 stride=1`,
    // 21 octets handed to `scan`, 0 light pixels, 0 assertions reached.
    //
    // The fix for the DRAW is `testkit.fuzz.Cursor`: one byte-first
    // `smith.slice`, then every choice read out of it. A short script cycles,
    // so a four-octet seed is a repeating pixel pattern rather than 20 480
    // zeroes, and the corpus above is a set of readable geometry scripts.
    var script: [64]u8 = undefined;
    const script_len: usize = fz.drawInput(S, smith, &script, &scan_scripts);
    var c = kit.Cursor{ .bytes = script[0..script_len] };

    const w = c.ranged(fuzz_min_dim, 128);
    const h = c.ranged(fuzz_min_dim, 128);
    // Strides BELOW the width are drawn too. The old form was `w + extra`,
    // which made a narrow stride unrepresentable — and a narrow stride was a
    // heap over-read that this harness therefore could not have found.
    const stride = c.ranged(1, 160);

    var pixels: [128 * 160]u8 = undefined;
    for (&pixels) |*p| p.* = c.byte();
    if (@as(usize, stride) * h > pixels.len) return;
    scanLightMark(pixels[0 .. @as(usize, stride) * h]);

    var scratch: [scratchSize(128, 128)]u8 = undefined;
    const img: Image = .{ .luma = pixels[0 .. @as(usize, stride) * h], .width = w, .height = h, .stride = stride };
    const found = scan(img, &scratch) catch {
        ScanMark.mark(.refused);
        return;
    };
    ScanMark.mark(.found);
    // A returned grid must be a legal symbol size, or the caller is handed
    // something `qr.decode` will index against the wrong geometry.
    try std.testing.expect(found.matrix.size >= 21 and found.matrix.size <= qr.max_size);
    try std.testing.expectEqual(@as(u16, 0), (found.matrix.size - 17) % 4);
}

fn scanLightMark(pixels: []const u8) void {
    for (pixels) |p| if (p >= 128) {
        ScanMark.mark(.light_pixels);
        return;
    };
}

/// Scripts for `fuzzDamaged`: a blob count, then (x, y, value) triples. The
/// coordinates are drawn as fractions of the image, so a script does not have
/// to know the rendered side length.
const damage_scripts = [_][]const u8{
    // ⛔ The empty script reproduces the collapsed harness exactly: `blobs`
    //    reads 0, so the PRISTINE symbol was scanned on every run and not one
    //    octet of damage was ever applied.
    kit.seed(""),
    kit.seed("\x01\x80\x80\xff"), // one blob, dead centre, white
    kit.seed("\x08\x10\x10\x00\x20\x20\xff\x30\x30\x00\x40\x40\xff"), // eight blobs across the top-left finder
    kit.seed("\x3c" ++ strRepeat("\x11\x22\x00", 4)), // the maximum 60 blobs, cycling through four positions
    kit.seed("\x0a\x00\x00\xff\x00\x08\xff\x08\x00\xff"), // ten blobs whitening the top-left finder's corner
    kit.seed("\x14\xf0\xf0\x00\xf8\xf8\x00"), // twenty blobs in the bottom-right, where no finder is
    kit.seed("\x20\x80\x10\x7f\x10\x80\x7f"), // mid-grey blobs, which sit right on the binarisation threshold
};

test "fuzz: a real symbol with the image damaged around it" {
    try std.testing.fuzz({}, fuzzDamagedSmith, .{ .corpus = &damage_scripts });
}

fn fuzzDamaged(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // Noise on top of a genuine symbol reaches the parts random pixels never do:
    // candidate merging, the triple search, and sampling with slightly wrong
    // finder centres.
    //
    // ⚠ Except that it did not, because `blobs` was the harness's FIRST draw
    // and a ranged `Smith` draw returns the range MINIMUM when fewer than
    // eight octets remain. With no corpus this target ran one empty input, so
    // `blobs` was 0 and the PRISTINE symbol was scanned on every run — the
    // "noise on top of a genuine symbol" never existed. Measured:
    // 1 round, 0 blobs, 0 pixels damaged. One byte-first `smith.slice` plus a
    // `Cursor` fixes it, and the scripts above are readable damage patterns.
    var m: qr.Matrix = undefined;
    qr.encode(&m, "FUZZ", .{}) catch return;

    var pixels: [400 * 400]u8 = undefined;
    const img = render(&m, 4, &pixels);

    var script: [64]u8 = undefined;
    const script_len: usize = fz.drawInput(S, smith, &script, &damage_scripts);
    var c = kit.Cursor{ .bytes = script[0..script_len] };
    const written = damage(&c, pixels[0 .. @as(usize, img.width) * img.height], img.width);
    if (written == 0) DamagedMark.mark(.pristine) else DamagedMark.mark(.damaged);

    var scratch: [scratchSize(400, 400)]u8 = undefined;
    const found = scan(img, &scratch) catch {
        // The pristine symbol has nothing to hide behind.
        if (written == 0) return error.PristineSymbolNotFound;
        DamagedMark.mark(.refused);
        return;
    };
    DamagedMark.mark(.found);
    // Whatever the damage, a decode that CLAIMS success must return the text
    // that was encoded: confident nonsense is worse than a refusal.
    var fm = found.matrix;
    var out: [64]u8 = undefined;
    if (qr.decode(&fm, &out)) |got| {
        if (!std.mem.eql(u8, got, "FUZZ")) return error.DamagedSymbolDecodedToOtherText;
        DamagedMark.mark(.decoded);
    } else |_| {
        if (written == 0) return error.PristineSymbolNotDecoded;
    }
}

/// Apply the script's damage to `pixels` and return how many octets it wrote.
/// Lifted out of the harness so the corpus guard measures the SAME damage the
/// harness applies — a guard measuring a different generator is not a guard.
fn damage(c: *kit.Cursor, pixels: []u8, width: u32) usize {
    const blobs = c.ranged(0, 60);
    var written: usize = 0;
    for (0..blobs) |_| {
        // Fractions of the image, so a script need not know the side length.
        const x = @as(usize, c.byte()) * (width - 1) / 255;
        const y = @as(usize, c.byte()) * (width - 1) / 255;
        pixels[y * width + x] = c.byte();
        written += 1;
    }
    return written;
}

test "corpus: every damage script writes the blobs it says, and the scans that still find a symbol are pinned" {
    // ⭐ The measurement, executable. `blobs` is the second number and it is
    // the load-bearing one: the pristine symbol scans SUCCESSFULLY, which is
    // exactly what the collapsed harness did on every run, so a guard counting
    // successful scans would have read 1 of 1 while no damage was ever
    // applied. Octets written cannot be produced by an empty script.
    var nonempty: usize = 0;
    var blobs: usize = 0;
    var found: usize = 0;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "FUZZ", .{});
    for (damage_scripts) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [64]u8 = undefined;
        const n: usize = smith.slice(&script);
        if (n != 0) nonempty += 1;
        var c = kit.Cursor{ .bytes = script[0..n] };

        var pixels: [400 * 400]u8 = undefined;
        const img = render(&m, 4, &pixels);
        blobs += damage(&c, pixels[0 .. @as(usize, img.width) * img.height], img.width);

        var scratch: [scratchSize(400, 400)]u8 = undefined;
        if (scan(img, &scratch)) |_| found += 1 else |_| {}
    }
    // Measured. Before: 1 round, 0 blobs, 1 scan of a pristine
    // symbol.
    try std.testing.expectEqual(damage_scripts.len - 1, nonempty); // the deliberate empty script
    try std.testing.expectEqual(@as(usize, 131), blobs);
    try std.testing.expectEqual(@as(usize, 7), found); // the damage is sparse enough that every script still scans — `blobs` above is the number that moves
}

test "lumaFromRgba uses the standard weights" {
    const t = std.testing;
    var out: [3]u8 = undefined;
    // white, black, pure green — green carries most of the luminance.
    lumaFromRgba(&[_]u8{ 255, 255, 255, 255, 0, 0, 0, 255, 0, 255, 0, 255 }, &out);
    try t.expectEqual(@as(u8, 255), out[0]);
    try t.expectEqual(@as(u8, 0), out[1]);
    try t.expectEqual(@as(u8, 149), out[2]); // (150*255)>>8
}

test "a picture with no symbol in it is reported, not guessed at" {
    const t = std.testing;
    var pixels: [128 * 128]u8 = undefined;
    var scratch: [scratchSize(128, 128)]u8 = undefined;
    // A gradient: plenty of contrast, no finder patterns anywhere.
    for (0..128) |y| {
        for (0..128) |x| pixels[y * 128 + x] = @intCast((x * 2) % 256);
    }
    const img: Image = .{ .luma = &pixels, .width = 128, .height = 128, .stride = 128 };
    try t.expectError(Error.NotFound, scan(img, &scratch));
}

test "stride is honoured, because a camera plane is padded" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "STRIDE", .{});

    var tight: [512 * 512]u8 = undefined;
    const img = render(&m, 4, &tight);

    // Re-lay the same picture into a wider buffer and declare the padding.
    const pad: u32 = 37;
    var padded: [512 * 549]u8 = undefined;
    @memset(&padded, 128); // junk in the padding; must never be sampled
    for (0..img.height) |y| {
        @memcpy(
            padded[y * (img.width + pad) ..][0..img.width],
            img.luma[y * img.stride ..][0..img.width],
        );
    }
    const padded_img: Image = .{
        .luma = &padded,
        .width = img.width,
        .height = img.height,
        .stride = img.width + pad,
    };

    var scratch: [scratchSize(512, 512)]u8 = undefined;
    const found = try scan(padded_img, &scratch);
    var fm = found.matrix;
    var out: [64]u8 = undefined;
    try t.expectEqualStrings("STRIDE", try qr.decode(&fm, &out));
}

// ── dimension bound and wide arithmetic ─────────────────────────────────────
// Neither defect below could be seen from a native test before: `usize` is
// 64-bit on `linux64`, so a `u32 * u32` product this module already computes
// (`bitmapBytes`) or an index it builds from two `u32`s (`Image.index`) never
// actually wraps here, regardless of whether the arithmetic was written to be
// safe against it or not. These tests are written to be meaningful anyway --
// see each one's comment for how.

test "an image over max_dimension is refused with a concrete error, on any target" {
    const t = std.testing;
    // No real oversized buffer is needed: `scan` checks width/height against
    // `max_dimension` before it reads `luma` or touches `scratchSize`, so an
    // empty slice is enough to prove the rejection happens where it should.
    // Unlike the two tests below, this one does not depend on `usize` being
    // wide -- it is the same comparison, `> max_dimension`, on every target
    // `meta.targets` declares, `.wasm32` included.
    var no_scratch: [0]u8 = undefined;

    const too_wide: Image = .{ .luma = &[_]u8{}, .width = max_dimension + 1, .height = 21, .stride = max_dimension + 1 };
    try t.expectError(Error.BadImage, scan(too_wide, &no_scratch));

    const too_tall: Image = .{ .luma = &[_]u8{}, .width = 21, .height = max_dimension + 1, .stride = 21 };
    try t.expectError(Error.BadImage, scan(too_tall, &no_scratch));

    // max_dimension itself is accepted by this check -- the bound is
    // "> max_dimension", not "> max_dimension - 1". `luma` has to actually be
    // `stride * height` long here (172,032 bytes at this width) or the very
    // next check in `scan` rejects it as BadImage too, for an unrelated
    // reason, and the assertion below would pass for the wrong cause; an
    // empty `scratch` then forces ScratchTooSmall, not BadImage, proving the
    // dimension check itself let this one through.
    var at_edge_luma: [max_dimension * 21]u8 = undefined;
    @memset(&at_edge_luma, 128);
    const at_the_edge: Image = .{ .luma = &at_edge_luma, .width = max_dimension, .height = 21, .stride = max_dimension };
    try t.expectError(Error.ScratchTooSmall, scan(at_the_edge, &no_scratch));
}

test "scratchSize matches an independently computed byte count, including one that would have wrapped a 32-bit usize" {
    const t = std.testing;
    // The auditor's worked case: width = height = 100_000. True bitmapBytes is
    // 1_250_000_000; wrapped through a 32-bit `usize` multiply-then-divide it
    // becomes 176_258_176 -- a buffer about a seventh of the size actually
    // needed. This is meaningful on this 64-bit host precisely because
    // `usize` here does NOT wrap at that width: the assertion below is a
    // literal byte count, computed independently (in `u64`, mirroring what
    // `scratchSize` itself now does) rather than derived from `scratchSize`'s
    // own arithmetic, so a regression back to plain `usize` math would still
    // be caught -- native `usize` is 64-bit, so the *symptom* here would not
    // be a wrong number close to the right one, it would be exactly the wrong
    // number the auditor measured, which this test pins.
    const width: u32 = 100_000;
    const height: u32 = 100_000;

    const bitmap_bytes: u64 = (@as(u64, width) * @as(u64, height) + 7) / 8;
    try t.expectEqual(@as(u64, 1_250_000_000), bitmap_bytes);

    const bw: u64 = (@as(u64, width) + 7) >> block_shift;
    const bh: u64 = (@as(u64, height) + 7) >> block_shift;
    const block_bytes: u64 = bw * bh;

    const run_bytes: u64 = 2 * (@as(u64, width) / 2 + 1) * @sizeOf(Run);

    const expected: u64 = bitmap_bytes + block_bytes + run_bytes + (@alignOf(Run) - 1);
    try t.expectEqual(@as(usize, @intCast(expected)), scratchSize(width, height));

    // The value a 32-bit `usize` implementation would have wrapped
    // `bitmapBytes` alone to, per the auditor's own arithmetic -- documented
    // here as a fact about the historical defect, not exercised (this host's
    // `usize` is 64-bit, so the module's own arithmetic cannot reproduce a
    // 32-bit wrap), so a reader can check the claim in `max_dimension`'s doc
    // comment against a real number. Faithful to where the wrap actually
    // happened: in the multiplication, before the `+7`/`/8` that follow it —
    // truncating the already-correct 64-bit *result* instead would not
    // reproduce it (1_250_000_000 fits in a u32 with no wrap at all).
    const mult_wrapped_32bit: u32 = @truncate(@as(u64, width) * @as(u64, height));
    const wrapped_32bit_bitmap_bytes: u32 = (mult_wrapped_32bit + 7) / 8;
    try t.expectEqual(@as(u32, 176_258_176), wrapped_32bit_bitmap_bytes);
}

test "Image.index widens before multiplying, so it cannot wrap where Bitmap.get/set do not" {
    const t = std.testing;
    // A real repro of this needs the multi-gigabyte buffer the auditor's own
    // description names -- `luma` is never read here, only `index`'s
    // arithmetic, so no such buffer has to exist for the test to mean
    // something. `stride` sits at the top of `u32`'s range (nothing bounds
    // `stride` the way `max_dimension` bounds `width`/`height` -- see
    // `Image.index`'s doc comment), and `y = 1` is enough to push
    // `y * stride + x` past what `u32` alone can hold.
    const img: Image = .{ .luma = &[_]u8{}, .width = 1, .height = 1, .stride = std.math.maxInt(u32) };
    const idx = img.index(10, 1);

    // Compared by widening `idx` UP to `u64`, deliberately, rather than
    // narrowing `want` down to `usize`: `want` does not fit a 32-bit `usize`
    // at all (see the `.wasm32` note below), and `@intCast`-ing a
    // comptime-known value that provably cannot fit its destination is a
    // *compile* error in Zig, not a runtime one -- it would fail
    // `check-portable`'s wasm32 compile step, which this test must not do
    // even though it never runs there.
    const want: u64 = @as(u64, std.math.maxInt(u32)) + 10;
    try t.expectEqual(want, @as(u64, idx));
    // The old, unwidened computation (`y * self.stride + x` entirely in
    // `u32`) would have overflowed `u32` right here -- `4294967295 + 10`
    // wraps to `9` modulo 2^32 -- which is what this guards against: not a
    // value close to `want`, but a small one nowhere near it.
    try t.expect(idx > std.math.maxInt(u32));

    // Meaningful on this 64-bit host, where `usize` has room for `want`. It
    // is not meaningful on `.wasm32`: `want` itself does not fit a 32-bit
    // `usize` (wasm32's entire linear address space is capped at 4 GiB), so
    // this specific input is a statement about `linux64`, and `wasm32` stays
    // a compile-only claim for this test the way it does for the module as a
    // whole -- see the verification notes in CHANGELOG.md.
}

test "TEETH: a stride narrower than the width is refused, not indexed with" {
    // The length check asks for `stride * height`; the largest index formed is
    // `(height - 1) * stride + (width - 1)`. Equal only when `stride >= width`.
    // Nothing said so, and the fuzz harness could not express it — it builds
    // `stride = w + extra`, so a narrow stride is unrepresentable there. The
    // one stride test in the suite only ever pads.
    //
    // Measured before the fix with exactly the buffer the old check demanded:
    // Debug and ReleaseSafe aborted; ReleaseFast returned `NotFound` and exit 0
    // after binarising 98 bytes of adjacent heap.
    const w: u32 = 100;
    const h: u32 = 100;
    var scratch: [scratchSize(100, 100)]u8 = undefined;

    for ([_]u32{ 0, 1, 50, 99 }) |stride| {
        // Exactly what the old length check demanded, and no more.
        const luma = try std.testing.allocator.alloc(u8, @as(usize, stride) * h);
        defer std.testing.allocator.free(luma);
        @memset(luma, 0);
        try std.testing.expectError(Error.BadImage, scan(.{
            .luma = luma,
            .width = w,
            .height = h,
            .stride = stride,
        }, &scratch));
    }

    // `stride == width` is the tight case and must still be accepted for
    // processing, so the bound is not off by one in the other direction.
    const ok = try std.testing.allocator.alloc(u8, @as(usize, w) * h);
    defer std.testing.allocator.free(ok);
    @memset(ok, 0);
    try std.testing.expectError(Error.NotFound, scan(.{
        .luma = ok,
        .width = w,
        .height = h,
        .stride = w,
    }, &scratch));
}

test "TEETH: the luma length check is computed in u64, because wasm32 is a declared target" {
    // `meta.targets` declares `.wasm32`, where `usize` is 32 bits. `stride` has
    // no ceiling of its own — `max_dimension` bounds `width` and `height` only,
    // and `Image.index`'s doc comment says so explicitly. So `stride * height`
    // in `usize` can wrap there and admit any buffer at all:
    const stride: u64 = 0x0020_0000;
    const height: u64 = 2048;
    try std.testing.expectEqual(@as(u64, 1) << 32, stride * height);
    try std.testing.expectEqual(@as(u32, 0), @as(u32, @truncate(stride * height)));
    // ^ what a 32-bit `usize` would have computed: zero. Any `luma` passes.
    //
    // ⚠ This host is 64-bit, so NO behavioural test here can catch a regression
    // to `usize` — verified: reverting the check to the `usize` form leaves the
    // whole suite green. The gate therefore has to read the source, which is
    // the same shape used in `saml` for a claim no value test could observe.
    // ⚠ The needle is ASSEMBLED, never written out whole. `@embedFile` embeds
    // this file including this test, so a literal needle would match ITSELF and
    // the test could never fail — which is exactly what happened when it was
    // first written: two separate mutations of the real check left it green.
    // A source-reading test must not contain its own needle.
    const src = @embedFile("root.zig");
    const needle = "if (@as(u64, img.luma.len)" ++ " < " ++ "@as(u64, img.stride)" ++ " * " ++ "@as(u64, img.height))";
    if (std.mem.find(u8, src, needle) == null) {
        std.debug.print(
            "scan's luma length check is no longer computed in u64; on wasm32 it can wrap\n",
            .{},
        );
        return error.LengthCheckNotWidened;
    }
}

test "TEETH: the alignment run walk stops at 1.5 modules, not at the end of the region" {
    // SPEC's threat model says "work is linear in pixels except the triple
    // search". It was not: `alignmentRun` walked a dark run to its end and only
    // then tested it against `module * 1.5`, so over a solid dark field the walk
    // was O(width) per starting pixel. Measured before the bound, ReleaseFast,
    // three genuine finders around a solid-black interior: a 1400x1400 image —
    // two megapixels — took **29.1 s**, and 8192x8192 took 590 s. After: 1.9 s
    // on the same input, with every symbol still found at the same size.
    //
    // Asserted as WORK, not wall clock: the bound changes no returned value, so
    // no value test can see it, and a timing assertion would be flaky.
    const side: u32 = 512;
    var bits: Bitmap = undefined;
    const words = try std.testing.allocator.alloc(u8, bitmapBytes(side, side));
    defer std.testing.allocator.free(words);
    @memset(words, 0xFF); // every pixel dark: one run the width of the image
    bits = .{ .bits = words, .width = side, .height = side };

    // One module wide; a legal centre run is therefore at most 6 px.
    const module: f32 = 4;
    dark_probe_calls = 0;
    const r = alignmentRun(&bits, side / 2, side / 2, .horizontal, module);
    const calls = dark_probe_calls;

    // The run is the whole row, so it must be refused either way — the value
    // is not what changed.
    try std.testing.expectEqual(@as(?f32, null), r);

    // Unbounded, this walks to both edges: ~512 probes. Bounded at
    // ceil(1.5 * 4) = 6 per direction, it is a small constant. 64 is slack
    // enough not to be brittle and far below the unbounded cost.
    if (calls > 64) {
        std.debug.print("alignmentRun probed {d} pixels for a run it must refuse\n", .{calls});
        return error.AlignmentRunWalkUnbounded;
    }
}

test "TEETH: fuzzScan's single smoke run produces a scannable image, not a 1x1 floor" {
    // Outside `--fuzz`, `std.testing.fuzz` with an empty corpus runs exactly one
    // input, and `Smith` returns each range's LOWER bound once its input is
    // exhausted. With the pixel loop drawn first, that one input was a 1x1
    // all-zero image — refused at `scan`'s first line, so the harness's two
    // assertions never ran, while `check-fuzz` reported the module covered.
    //
    // This reads the same draws the harness makes, through a `Smith` in exactly
    // that exhausted state.
    var empty: [0]u8 = .{};
    var smith: std.testing.Smith = .{ .in = &empty };
    const w = smith.valueRangeAtMost(u32, fuzz_min_dim, 128);
    const h = smith.valueRangeAtMost(u32, fuzz_min_dim, 128);
    // The floor must itself be a legal image, because the floor is what the
    // smoke run gets.
    try std.testing.expect(w >= 21);
    try std.testing.expect(h >= 21);
}

// ── mutation-run tests ─────────────────────────────────────────

test "the dimension gate is exact at both ends, with a real buffer behind each refusal" {
    // Each image has a `luma` of the full `stride * height`, so the luma check
    // cannot be the reason it is refused; an empty scratch then says which gate
    // let it through (ScratchTooSmall) and which did not (BadImage).
    const t = std.testing;
    var no_scratch: [0]u8 = undefined;
    const buf = try t.allocator.alloc(u8, @as(usize, max_dimension + 1) * 21);
    defer t.allocator.free(buf);
    @memset(buf, 128);

    try t.expectError(Error.BadImage, scan(.{ .luma = buf, .width = 20, .height = 21, .stride = 20 }, &no_scratch));
    try t.expectError(Error.BadImage, scan(.{ .luma = buf, .width = 21, .height = 20, .stride = 21 }, &no_scratch));
    try t.expectError(Error.ScratchTooSmall, scan(.{ .luma = buf, .width = 21, .height = 21, .stride = 21 }, &no_scratch));
    try t.expectError(Error.BadImage, scan(.{ .luma = buf, .width = max_dimension + 1, .height = 21, .stride = max_dimension + 1 }, &no_scratch));
    try t.expectError(Error.BadImage, scan(.{ .luma = buf, .width = 21, .height = max_dimension + 1, .stride = 21 }, &no_scratch));
}

test "a scratch buffer one byte short is refused" {
    const t = std.testing;
    var pixels: [64 * 64]u8 = undefined;
    @memset(&pixels, 255);
    const img: Image = .{ .luma = &pixels, .width = 64, .height = 64, .stride = 64 };
    var scratch: [scratchSize(64, 64)]u8 = undefined;
    try t.expectError(Error.ScratchTooSmall, scan(img, scratch[0 .. scratch.len - 1]));
}

test "binarize: a block at exactly min_contrast has edges, and a pixel at the threshold is light" {
    const t = std.testing;
    // One 8x8 block, half 100 and half 124: contrast 24 == min_contrast, mean
    // 112. Two pixels are moved to 112 in a pair that keeps the mean.
    var pixels: [64]u8 = undefined;
    for (&pixels, 0..) |*p, i| p.* = if (i % 2 == 0) 100 else 124;
    pixels[10] = 112;
    pixels[11] = 112;
    const img: Image = .{ .luma = &pixels, .width = 8, .height = 8, .stride = 8 };
    var bitbuf: [8]u8 = undefined;
    var bits: Bitmap = .{ .bits = &bitbuf, .width = 8, .height = 8 };
    var means: [1]u8 = undefined;
    binarize(img, &bits, &means);
    try t.expectEqual(@as(u8, 112), means[0]);
    try t.expect(bits.get(0, 0)); // 100 < 112: dark
    try t.expect(!bits.get(1, 0)); // 124: light
    try t.expect(!bits.get(2, 1)); // pixel 10 == 112: not below the threshold
    try t.expect(!bits.get(3, 1)); // pixel 11 == 112
}

/// Paint a finder pattern with separate horizontal and vertical module sizes.
fn paintFinder(pixels: []u8, side: usize, x0: usize, y0: usize, mw: usize, mh: usize) void {
    for (0..7) |my| {
        for (0..7) |mx| {
            const ring = mx == 0 or mx == 6 or my == 0 or my == 6;
            const centre = mx >= 2 and mx <= 4 and my >= 2 and my <= 4;
            if (!(ring or centre)) continue;
            for (0..mh) |dy| {
                for (0..mw) |dx| pixels[(y0 + my * mh + dy) * side + (x0 + mx * mw + dx)] = 0;
            }
        }
    }
}

test "a finder whose vertical module disagrees with its horizontal one is not a finder" {
    const t = std.testing;
    const side = 120;
    var pixels: [side * side]u8 = undefined;
    var scratch: [scratchSize(side, side)]u8 = undefined;
    var finders: [max_candidates]Finder = undefined;
    const img: Image = .{ .luma = &pixels, .width = side, .height = side, .stride = side };

    // Control: square modules are found.
    @memset(&pixels, 255);
    paintFinder(&pixels, side, 30, 30, 4, 4);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    try t.expect(locateFinders(&ws.bits, &finders, true, ws.runs).len > 0);

    // 2 px wide, 5 px tall: both axes are 1:1:3:1:1 and the ring is whole,
    // but the two units differ by more than one unit.
    @memset(&pixels, 255);
    paintFinder(&pixels, side, 30, 20, 2, 5);
    ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    try t.expectEqual(@as(usize, 0), locateFinders(&ws.bits, &finders, true, ws.runs).len);
}

test "orient refuses three centres that are not the corners of a square" {
    const t = std.testing;
    // Legs 100 and 200: a right angle, but nothing like a QR symbol.
    var f = [_]Finder{
        .{ .x = 50, .y = 50, .module = 2, .peak = 2 },
        .{ .x = 150, .y = 50, .module = 2, .peak = 2 },
        .{ .x = 50, .y = 250, .module = 2, .peak = 2 },
    };
    try t.expect(orient(&f) == null);
    // Control: with equal legs the same kind of triple is accepted.
    f[2].y = 150;
    try t.expect(orient(&f) != null);
}

test "insideImage: x == width and y == height are outside" {
    const t = std.testing;
    var bitbuf: [2]u8 = undefined;
    const b: Bitmap = .{ .bits = &bitbuf, .width = 4, .height = 4 };
    try t.expect(insideImage(&b, .{ 3.9, 3.9 }));
    try t.expect(!insideImage(&b, .{ 4.0, 0 }));
    try t.expect(!insideImage(&b, .{ 0, 4.0 }));
}

test "alignmentRun refuses a light band wider than a module and a half" {
    const t = std.testing;
    // One row, module 4: light 4, dark 4, light 9, dark 4, light 9, dark 4, light 4.
    const Band = struct { dark: bool, len: u32 };
    const bands = [_]Band{
        .{ .dark = false, .len = 4 }, .{ .dark = true, .len = 4 },
        .{ .dark = false, .len = 9 }, .{ .dark = true, .len = 4 },
        .{ .dark = false, .len = 9 }, .{ .dark = true, .len = 4 },
        .{ .dark = false, .len = 4 },
    };
    var bitbuf: [8]u8 = @splat(0);
    var b: Bitmap = .{ .bits = &bitbuf, .width = 38, .height = 1 };
    var x: u32 = 0;
    for (bands) |band| {
        for (0..band.len) |_| {
            b.set(x, 0, band.dark);
            x += 1;
        }
    }
    try t.expectEqual(@as(?f32, null), alignmentRun(&b, 19, 0, .horizontal, 4));
    // Control: at module 6 the same bands are within tolerance (9 <= 9).
    try t.expect(alignmentRun(&b, 19, 0, .horizontal, 6) != null);
}

test "the label table hands out its last label and then reports exhaustion" {
    const t = std.testing;
    var labels: Labels = .{};
    var last: u16 = 0;
    while (labels.n < max_labels) last = labels.create();
    try t.expectEqual(@as(u16, max_labels - 1), last);
    try t.expectEqual(@as(u16, 0), labels.create());
}

test "solve8 pivots: a system with a zero leading coefficient is solved, not refused" {
    const t = std.testing;
    // A cyclic permutation: row r reads x[(r + 1) % 8] = r + 1. The leading
    // coefficient of row 0 is zero, where elimination without pivoting divides.
    var a: [8][8]f64 = @splat(@splat(0));
    var b: [8]f64 = undefined;
    for (0..8) |r| {
        a[r][(r + 1) % 8] = 1;
        b[r] = @floatFromInt(r + 1);
    }
    const x = solve8(&a, &b) orelse return error.TestUnexpectedResult;
    for (0..8) |r| try t.expectApproxEqAbs(@as(f64, @floatFromInt(r + 1)), x[(r + 1) % 8], 1e-9);
}

test "readable: a grid whose message is longer than the probe buffer still counts as readable" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    const long = strRepeat("A", 300); // longer than readable's 256-byte buffer
    try qr.encode(&m, long, .{ .ecc = .low });
    try t.expect(readable(&m));
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "orient snaps the measured size to the nearest symbol size, not the next one down" {
    // A tilt about the horizontal axis foreshortens the span between finder
    // centres a little: 40.2 modules measured for a 41-module symbol. Rounded
    // down to a size it became 37.
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "https://example.com/a-longer-url-that-needs-a-bigger-symbol/12345", .{ .ecc = .quartile });
    try std.testing.expectEqual(@as(u16, 41), m.size);
    for ([_]bool{ true, false }) |vertical_axis| {
        for ([_]f32{ 10, 13, 16 }) |deg| {
            var side: u32 = 0;
            const img = renderProjective(&m, 6, deg, vertical_axis, &pixels, &side);
            var ws = Workspace.carve(img, &scratch);
            binarize(img, &ws.bits, ws.means);
            var finders: [max_candidates]Finder = undefined;
            const c = orient(locateFinders(&ws.bits, &finders, true, ws.runs)).?;
            try std.testing.expectEqual(@as(u32, 41), c.dimension);
        }
    }
}

/// `renderRotated` with every pixel the mean of 4x4 sub-samples: what a camera
/// does (a pixel is an AREA, not a point), which is the case where a finder
/// centre taken in the wrong pixel convention shows.
fn renderRotatedAA(m: *const qr.Matrix, scale: u32, deg: f32, buf: []u8, side_out: *u32) Image {
    const q = qr.quiet_zone;
    const src_side = (m.size + 2 * q) * scale;
    const side: u32 = @intFromFloat(@as(f32, @floatFromInt(src_side)) * 1.5);
    side_out.* = side;
    const rad = deg * std.math.pi / 180.0;
    const cs = @cos(rad);
    const sn = @sin(rad);
    const cd: f32 = @as(f32, @floatFromInt(side)) / 2.0;
    const cs_src: f32 = @as(f32, @floatFromInt(src_side)) / 2.0;
    for (0..side) |dy| {
        for (0..side) |dx| {
            var hit: u32 = 0;
            for (0..4) |a| {
                for (0..4) |c| {
                    const rx = @as(f32, @floatFromInt(dx)) + (@as(f32, @floatFromInt(a)) + 0.5) / 4.0 - cd;
                    const ry = @as(f32, @floatFromInt(dy)) + (@as(f32, @floatFromInt(c)) + 0.5) / 4.0 - cd;
                    const sx = rx * cs + ry * sn + cs_src;
                    const sy = -rx * sn + ry * cs + cs_src;
                    if (sx < 0 or sy < 0) continue;
                    const ix: u32 = @intFromFloat(sx);
                    const iy: u32 = @intFromFloat(sy);
                    if (ix >= src_side or iy >= src_side) continue;
                    const mx = ix / scale;
                    const my = iy / scale;
                    if (mx < q or my < q or mx >= m.size + q or my >= m.size + q) continue;
                    if (m.isDark(@intCast(mx - q), @intCast(my - q))) hit += 1;
                }
            }
            buf[dy * side + dx] = @intCast(255 - hit * 255 / 16);
        }
    }
    return .{ .luma = buf, .width = side, .height = side, .stride = side };
}

test "a version 1 symbol at three pixels per module reads at every angle" {
    const t = std.testing;
    var pixels: [400 * 400]u8 = undefined;
    var scratch: [scratchSize(400, 400)]u8 = undefined;
    var out: [64]u8 = undefined;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "HELLO", .{ .ecc = .quartile });
    try t.expectEqual(@as(u8, 1), m.version);

    // Measured before the finder centre was taken in pixel-edge coordinates:
    // 27 of these 30 angles read (24, 27 and 45 degrees did not) with the
    // point-sampled renderer. Version 1 has no alignment pattern, so the grid is
    // three finder centres and nothing corrects them.
    for ([_]bool{ false, true }) |area| {
        var deg: f32 = 0;
        while (deg < 90) : (deg += 3) {
            var side: u32 = 0;
            const img = if (area) renderRotatedAA(&m, 3, deg, &pixels, &side) else renderRotated(&m, 3, deg, &pixels, &side);
            const found = scan(img, &scratch) catch |e| {
                std.debug.print("area={} {d} degrees: scan {s}\n", .{ area, deg, @errorName(e) });
                return e;
            };
            var fm = found.matrix;
            const got = qr.decode(&fm, &out) catch |e| {
                std.debug.print("area={} {d} degrees: decode {s}\n", .{ area, deg, @errorName(e) });
                return e;
            };
            try t.expectEqualStrings("HELLO", got);
        }
    }
}

/// Every text `qr.decode` reads out of `found`, as a bitmask over `texts` (a symbol whose
/// text is not listed sets bit 63).
fn textMask(found: []const Found, texts: []const []const u8) !u64 {
    var mask: u64 = 0;
    for (found) |*f| {
        var fm = f.matrix;
        var buf: [256]u8 = undefined;
        const got = try qr.decode(&fm, &buf);
        var hit = false;
        for (texts, 0..) |want, i| {
            if (std.mem.eql(u8, got, want)) {
                mask |= @as(u64, 1) << @intCast(i);
                hit = true;
            }
        }
        if (!hit) mask |= @as(u64, 1) << 63;
    }
    return mask;
}

test "scanAll: mirrored and inverted-mirrored frames, and each retry switched off on its own" {
    const t = std.testing;
    const w = 250;
    const h = 130;
    var frame: [w * h]u8 = undefined;
    var scratch: [scratchSize(w, h)]u8 = undefined;
    var ma: qr.Matrix = undefined;
    var mb: qr.Matrix = undefined;
    try qr.encode(&ma, "LEFT", .{ .ecc = .quartile });
    try qr.encode(&mb, "RIGHT", .{ .ecc = .quartile });
    var pa: [128 * 128]u8 = undefined;
    var pb: [128 * 128]u8 = undefined;
    const ia = render(&ma, 4, &pa);
    const ib = render(&mb, 4, &pb);
    const img: Image = .{ .luma = &frame, .width = w, .height = h, .stride = w };
    const texts = [_][]const u8{ "LEFT", "RIGHT" };
    const Case = struct { inv: bool, mir: bool, opts: ScanOptions, want: ?Transform };
    const cases = [_]Case{
        .{ .inv = false, .mir = true, .opts = .{}, .want = .mirrored },
        .{ .inv = true, .mir = true, .opts = .{}, .want = .inverted_mirrored },
        .{ .inv = false, .mir = true, .opts = .{ .try_inverted = false }, .want = .mirrored },
        .{ .inv = true, .mir = true, .opts = .{ .try_inverted = false }, .want = null },
        .{ .inv = false, .mir = true, .opts = .{ .try_mirrored = false }, .want = null },
        .{ .inv = true, .mir = false, .opts = .{ .try_mirrored = false }, .want = .inverted },
        .{ .inv = true, .mir = false, .opts = .{ .try_inverted = false }, .want = null },
        .{ .inv = false, .mir = true, .opts = .{ .try_inverted = false, .try_mirrored = false }, .want = null },
    };
    var out: [4]Found = undefined;
    for (cases) |c| {
        @memset(&frame, 255);
        blit(&frame, w, ia, 4, 4);
        blit(&frame, w, ib, 128, 4);
        if (c.inv) invertLuma(&frame, img);
        if (c.mir) mirrorLuma(&frame, img);
        if (c.want) |want| {
            const got = try scanAll(img, &scratch, &out, c.opts);
            try t.expectEqual(want, got.transform);
            try t.expectEqual(@as(usize, 2), got.found.len);
            try t.expectEqual(@as(u64, 3), try textMask(got.found, &texts));
        } else {
            try t.expectError(Error.NotFound, scanAll(img, &scratch, &out, c.opts));
        }
    }
}

test "Region.contains: the extent along each axis, the margin, and the sign of both axes (rotated frame)" {
    const t = std.testing;
    const th: f32 = 30.0 * std.math.pi / 180.0;
    const ux = @cos(th);
    const uy = @sin(th);
    const vx = -@sin(th);
    const vy = @cos(th);
    const tl: Finder = .{ .x = 200, .y = 200, .module = 3, .peak = 3 };
    const tr: Finder = .{ .x = 200 + 60 * ux, .y = 200 + 60 * uy, .module = 3, .peak = 3 };
    const bl: Finder = .{ .x = 200 + 40 * vx, .y = 200 + 40 * vy, .module = 3, .peak = 3 };
    const r = Region.of(.{ .tl = tl, .tr = tr, .bl = bl, .dimension = 21, .module = 3 });
    // margin = 4.5 * 3 = 13.5 modules' worth of pixels on every side.
    const pts = [_][3]f32{
        .{ 30, 20, 1 },
        .{ -12, 20, 1 },
        .{ -15, 20, 0 },
        .{ 72, 20, 1 },
        .{ 75, 20, 0 },
        .{ 30, -12, 1 },
        .{ 30, -15, 0 },
        .{ 30, 52, 1 },
        .{ 30, 55, 0 },
        .{ 72, 52, 1 },
        .{ -12, -12, 1 },
    };
    for (pts) |p| {
        const f: Finder = .{ .x = 200 + p[0] * ux + p[1] * vx, .y = 200 + p[0] * uy + p[1] * vy, .module = 3, .peak = 3 };
        try t.expectEqual(p[2] == 1, r.contains(f));
    }
}

test "locateFinders: the finder centre is in pixel-edge coordinates, upright and rotated" {
    const t = std.testing;
    // Upright: a finder of 4-pixel modules at pixel (30, 30) spans [30, 58), centre 44.0 exactly.
    {
        const side = 120;
        var pixels: [side * side]u8 = undefined;
        var scratch: [scratchSize(side, side)]u8 = undefined;
        var finders: [max_candidates]Finder = undefined;
        const img: Image = .{ .luma = &pixels, .width = side, .height = side, .stride = side };
        @memset(&pixels, 255);
        paintFinder(&pixels, side, 30, 30, 4, 4);
        var ws = Workspace.carve(img, &scratch);
        binarize(img, &ws.bits, ws.means);
        const got = locateFinders(&ws.bits, &finders, true, ws.runs);
        try t.expectEqual(@as(usize, 1), got.len);
        try t.expectApproxEqAbs(@as(f32, 44.0), got[0].x, 0.05);
        try t.expectApproxEqAbs(@as(f32, 44.0), got[0].y, 0.05);
    }
    // Rotated 35 degrees: a counted mean over the rows that hit the finder lands on the geometric
    // centre; a running halving of old and new drags it toward the last row by several pixels.
    {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "HELLO", .{ .ecc = .quartile });
        var pixels: [270 * 270]u8 = undefined;
        var scratch: [scratchSize(270, 270)]u8 = undefined;
        var side: u32 = 0;
        const scale = 6;
        const deg = 35.0;
        const img = renderRotated(&m, scale, deg, &pixels, &side);
        var ws = Workspace.carve(img, &scratch);
        binarize(img, &ws.bits, ws.means);
        var finders: [max_candidates]Finder = undefined;
        const got = locateFinders(&ws.bits, &finders, true, ws.runs);
        try t.expect(got.len >= 3);
        const rad: f32 = deg * std.math.pi / 180.0;
        const cs = @cos(rad);
        const sn = @sin(rad);
        const q: f32 = qr.quiet_zone;
        const src_side: f32 = (@as(f32, @floatFromInt(m.size)) + 2 * q) * scale;
        const cs_src: f32 = @floatFromInt(@as(u32, @intFromFloat(src_side)) / 2);
        const cd: f32 = @floatFromInt(side / 2);
        const sz: f32 = @floatFromInt(m.size);
        for ([_][2]f32{ .{ 3.5, 3.5 }, .{ sz - 3.5, 3.5 }, .{ 3.5, sz - 3.5 } }) |mc| {
            const sx = (q + mc[0]) * scale - cs_src;
            const sy = (q + mc[1]) * scale - cs_src;
            const ex = sx * cs - sy * sn + cd + 0.5;
            const ey = sx * sn + sy * cs + cd + 0.5;
            var best: f32 = 1e9;
            var bx: f32 = 0;
            var by: f32 = 0;
            for (got) |f| {
                const e = @max(@abs(f.x - ex), @abs(f.y - ey));
                if (e < best) {
                    best = e;
                    bx = @abs(f.x - ex);
                    by = @abs(f.y - ey);
                }
            }
            try t.expect(bx < 0.6 and by < 0.6);
        }
    }
}

test "orient: the size window is exact at both ends and a sub-pixel module is no module" {
    const t = std.testing;
    const Tri = struct {
        f: [3]Finder,
        fn make(span: f32, peak: f32) @This() {
            return .{ .f = .{
                .{ .x = 1000, .y = 1000, .module = peak, .peak = peak },
                .{ .x = 1000 + span, .y = 1000, .module = peak, .peak = peak },
                .{ .x = 1000, .y = 1000 + span, .module = peak, .peak = peak },
            } };
        }
    };
    // dim_f = span / module + 7. Below 19: no symbol (it would otherwise be taken for version 1).
    var tri = Tri.make(8 * 4, 4);
    try t.expect(orient(&tri.f) == null);
    // 21 is the smallest legal size.
    tri = Tri.make(14 * 4, 4);
    try t.expectEqual(@as(u32, 21), orient(&tri.f).?.dimension);
    // 177 is the largest; 179 would snap to 181 and is refused.
    tri = Tri.make(170 * 4, 4);
    try t.expectEqual(@as(u32, 177), orient(&tri.f).?.dimension);
    tri = Tri.make(172 * 4, 4);
    try t.expect(orient(&tri.f) == null);
    // Absurdly far apart: refused, not converted to an integer.
    tri = Tri.make(1e11, 4);
    try t.expect(orient(&tri.f) == null);
    // A module under half a pixel cannot be a measurement, whatever the span says.
    tri = Tri.make(20, 0.4);
    try t.expect(orient(&tri.f) == null);
    tri = Tri.make(20, 1);
    try t.expectEqual(@as(u32, 29), orient(&tri.f).?.dimension);
}

fn paintAlignment(b: *Bitmap, x0: i32, y0: i32, s: i32, flips: []const [2]i32) void {
    var j: i32 = -2;
    while (j <= 2) : (j += 1) {
        var i: i32 = -2;
        while (i <= 2) : (i += 1) {
            var dark = @max(@abs(i), @abs(j)) != 1;
            for (flips) |fl| {
                if (fl[0] == i and fl[1] == j) dark = !dark;
            }
            var dy: i32 = 0;
            while (dy < s) : (dy += 1) {
                var dx: i32 = 0;
                while (dx < s) : (dx += 1) {
                    const px = x0 + (i + 2) * s + dx;
                    const py = y0 + (j + 2) * s + dy;
                    if (px < 0 or py < 0 or px >= b.width or py >= b.height) continue;
                    b.set(@intCast(px), @intCast(py), dark);
                }
            }
        }
    }
}

test "patternMatches: 22 of 25 cells pass, 21 do not, and cells outside the image are skipped" {
    const t = std.testing;
    var store: [64 * 64 / 8]u8 = undefined;
    var b: Bitmap = .{ .bits = &store, .width = 64, .height = 64 };
    const grid: Grid = .{ .ax = 4, .bx = 0, .cx = 0, .ay = 0, .by = 4, .cy = 0 };
    const corners = [_][2]i32{ .{ -2, -2 }, .{ 2, -2 }, .{ -2, 2 }, .{ 2, 2 } };
    // The pattern at pixel (20, 20), 4 pixels a module: the middle module is [28, 32), centre 30.
    for (0..5) |k| {
        @memset(&store, 0);
        paintAlignment(&b, 20, 20, 4, corners[0..k]);
        const want = k <= 3;
        try t.expectEqual(want, patternMatches(&b, .{ 30, 30 }, grid, 10, 10));
    }
    // Half the pattern is off the left edge: the cells that are outside do not count, and the
    // rest are too few. (Reading them would index outside the bitmap.)
    @memset(&store, 0);
    paintAlignment(&b, -8, 20, 4, &.{});
    try t.expect(!patternMatches(&b, .{ 2, 30 }, grid, 10, 10));
    // And off the right and bottom edges.
    @memset(&store, 0);
    paintAlignment(&b, 52, 52, 4, &.{});
    try t.expect(!patternMatches(&b, .{ 62, 62 }, grid, 10, 10));
}

test "findAlignment: a clean pattern is found exactly, a point far outside the image is refused, a finder is no pattern" {
    const t = std.testing;
    var store: [64 * 64 / 8]u8 = undefined;
    var b: Bitmap = .{ .bits = &store, .width = 64, .height = 64 };
    const grid: Grid = .{ .ax = 4, .bx = 0, .cx = 0, .ay = 0, .by = 4, .cy = 0 };
    @memset(&store, 0);
    paintAlignment(&b, 20, 20, 4, &.{});
    const hit = findAlignment(&b, .{ 31.3, 28.9 }, 4, 3.0, grid, 10, 10).?;
    try t.expectApproxEqAbs(@as(f32, 30.0), hit[0], 0.01);
    try t.expectApproxEqAbs(@as(f32, 30.0), hit[1], 0.01);
    try t.expect(findAlignment(&b, .{ 1e12, 30 }, 4, 3.0, grid, 10, 10) == null);
    try t.expect(findAlignment(&b, .{ -1e12, -1e12 }, 4, 3.0, grid, 10, 10) == null);
    // A lone finder pattern (7x7 modules of 4 px) holds no alignment pattern at any search reach.
    @memset(&store, 0);
    var y: u32 = 0;
    while (y < 28) : (y += 1) {
        var x: u32 = 0;
        while (x < 28) : (x += 1) {
            const mx = x / 4;
            const my = y / 4;
            const ring = mx == 0 or mx == 6 or my == 0 or my == 6;
            const core = mx >= 2 and mx <= 4 and my >= 2 and my <= 4;
            b.set(x + 18, y + 18, ring or core);
        }
    }
    for ([_]f32{ 1.5, 5.5, 9.5 }) |reach| {
        try t.expect(findAlignment(&b, .{ 32, 32 }, 4, reach, grid, 10, 10) == null);
    }
}

test "scanAll: a symbol whose finder rings are broken is read by the relaxed pass" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "HELLO", .{ .ecc = .quartile });
    const sz = m.size;
    for ([_][2]u16{ .{ 0, 0 }, .{ sz - 7, 0 }, .{ 0, sz - 7 } }) |o| {
        for (0..7) |my| {
            for (0..7) |mx| {
                const ring = mx == 0 or mx == 6 or my == 0 or my == 6;
                const corner = @min(mx, 6 - mx) + @min(my, 6 - my) <= 1;
                if (ring and corner) m.setDark(o[0] + @as(u16, @intCast(mx)), o[1] + @as(u16, @intCast(my)), false);
            }
        }
    }
    var pixels: [200 * 200]u8 = undefined;
    const img = render(&m, 6, &pixels);
    var scratch: [scratchSize(200, 200)]u8 = undefined;
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    var finders: [max_candidates]Finder = undefined;
    try t.expect(locateFinders(&ws.bits, &finders, true, ws.runs).len < 3); // the strict pass sees no symbol
    var out: [2]Found = undefined;
    const got = try scanAll(img, &scratch, &out, .{});
    try t.expectEqual(@as(usize, 1), got.found.len);
    try expectText(&got.found[0], "HELLO");
}

test "scanAll: an unreadable symbol that scores best does not hide the readable ones" {
    const t = std.testing;
    const w = 400;
    const h = 130;
    var frame: [w * h]u8 = undefined;
    var scratch: [scratchSize(w, h)]u8 = undefined;
    var mw: qr.Matrix = undefined;
    var m1: qr.Matrix = undefined;
    var m2: qr.Matrix = undefined;
    try qr.encode(&mw, "WRECKED", .{ .ecc = .quartile });
    wreck(&mw);
    try qr.encode(&m1, "ONE", .{ .ecc = .quartile });
    try qr.encode(&m2, "TWO", .{ .ecc = .quartile });
    var pw: [128 * 128]u8 = undefined;
    var p1: [128 * 128]u8 = undefined;
    var p2: [128 * 128]u8 = undefined;
    // Every order of the three, and two scales for the wrecked one, so that in some of them its
    // finder triple is the first one tried.
    const scales = [_]u32{ 4, 3 };
    const orders = [_][3]u8{ .{ 0, 1, 2 }, .{ 1, 0, 2 }, .{ 1, 2, 0 } };
    for (scales) |sw| {
        const iw = render(&mw, sw, &pw);
        const ia1 = render(&m1, 4, &p1);
        const ia2 = render(&m2, 4, &p2);
        const imgs = [3]Image{ iw, ia1, ia2 };
        for (orders) |ord| {
            @memset(&frame, 255);
            for (ord, 0..) |which, slot| blit(&frame, w, imgs[which], 4 + slot * 130, 4);
            const img: Image = .{ .luma = &frame, .width = w, .height = h, .stride = w };
            var out: [4]Found = undefined;
            const got = try scanAll(img, &scratch, &out, .{});
            try t.expectEqual(@as(usize, 2), got.found.len);
            try t.expectEqual(@as(u64, 3), try textMask(got.found, &[_][]const u8{ "ONE", "TWO" }));
        }
    }
}

test "scanAll: a frame of many symbols stops at max_symbols, and one of many unreadable ones gives up cleanly" {
    const t = std.testing;
    // 25 readable symbols, 75 finders: more candidates than the list holds, more symbols than `out`.
    {
        const w = 435;
        var frame: [w * w]u8 = undefined;
        var scratch: [scratchSize(w, w)]u8 = undefined;
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "TILE", .{ .ecc = .quartile });
        var p: [128 * 128]u8 = undefined;
        const tile = render(&m, 3, &p);
        @memset(&frame, 255);
        for (0..5) |r| {
            for (0..5) |c| blit(&frame, w, tile, c * 87, r * 87);
        }
        const img: Image = .{ .luma = &frame, .width = w, .height = w, .stride = w };
        var out: [20]Found = undefined;
        const got = try scanAll(img, &scratch, &out, .{});
        try t.expectEqual(@as(usize, max_symbols), got.found.len);
    }
    // 16 unreadable symbols: 48 finders, hundreds of plausible triples, none readable; the search
    // stops after `tried.len` attempts.
    {
        const w = 348;
        var frame: [w * w]u8 = undefined;
        var scratch: [scratchSize(w, w)]u8 = undefined;
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "TILE", .{ .ecc = .quartile });
        wreck(&m);
        var p: [128 * 128]u8 = undefined;
        const tile = render(&m, 3, &p);
        @memset(&frame, 255);
        for (0..4) |r| {
            for (0..4) |c| blit(&frame, w, tile, c * 87, r * 87);
        }
        const img: Image = .{ .luma = &frame, .width = w, .height = w, .stride = w };
        var out: [4]Found = undefined;
        try t.expectError(Error.NotFound, scanAll(img, &scratch, &out, .{}));
    }
}

test "scanAll: one unreadable symbol, in any slot of a grid, does not hide the five readable ones" {
    const t = std.testing;
    const w = 360;
    const h = 240;
    var frame: [w * h]u8 = undefined;
    var scratch: [scratchSize(w, h)]u8 = undefined;
    var mats: [6]qr.Matrix = undefined;
    var pix: [6][128 * 128]u8 = undefined;
    var imgs: [6]Image = undefined;
    const names = [_][]const u8{ "S0", "S1", "S2", "S3", "S4", "S5" };
    for (&mats, 0..) |*m, i| try qr.encode(m, names[i], .{ .ecc = .quartile });
    var wr: qr.Matrix = undefined;
    try qr.encode(&wr, "WRECKED", .{ .ecc = .quartile });
    wreck(&wr);
    var pw: [128 * 128]u8 = undefined;
    const iw = render(&wr, 4, &pw);
    for (&imgs, 0..) |*im, i| im.* = render(&mats[i], 4, &pix[i]);
    for (0..6) |bad| {
        @memset(&frame, 255);
        var next: usize = 0;
        for (0..6) |slot| {
            const im = if (slot == bad) iw else blk: {
                next += 1;
                break :blk imgs[next - 1];
            };
            blit(&frame, w, im, (slot % 3) * 120 + 2, (slot / 3) * 120 + 2);
        }
        const img: Image = .{ .luma = &frame, .width = w, .height = h, .stride = w };
        var out: [8]Found = undefined;
        const got = try scanAll(img, &scratch, &out, .{});
        try t.expectEqual(@as(usize, 5), got.found.len);
        try t.expectEqual(@as(u64, 0x1f), try textMask(got.found, &names));
    }
}

test "a symbol tilted about the horizontal axis reads well past 25 degrees" {
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var out: [512]u8 = undefined;
    var m: qr.Matrix = undefined;
    const text = "https://example.com/a-longer-url-that-needs-a-bigger-symbol/12345";
    try qr.encode(&m, text, .{ .ecc = .quartile });
    for ([_]f32{ 27, 29 }) |deg| {
        var side: u32 = 0;
        const img = renderProjective(&m, 6, deg, false, &pixels, &side);
        const found = try scan(img, &scratch);
        var fm = found.matrix;
        try std.testing.expectEqualStrings(text, try qr.decode(&fm, &out));
    }
}

test "a version 14 tilted 8 degrees: both grids tie on timing, and the format field picks the projective one" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "probe", .{ .ecc = .quartile, .version = 14 });
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var side: u32 = 0;
    const img = renderProjective(&m, 5, 8, true, &pixels, &side);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const bits = &ws.bits;
    var finders: [max_candidates]Finder = undefined;
    var c = orient(locateFinders(bits, &finders, true, ws.runs)) orelse return error.NoCorners;
    c.dimension = m.size;
    const grids = refine(bits, c, gridFromCorners(c));
    const affine = try sample(bits, c, grids.affine);
    const proj = try sample(bits, c, grids.projective orelse return error.NoProjectiveGrid);
    // The timing rows run along the edges, where the affine error is smallest: no verdict there.
    try t.expectEqual(@as(f32, 1.0), timingScore(&affine.matrix));
    try t.expectEqual(@as(f32, 1.0), timingScore(&proj.matrix));
    // The format field is: the affine sample is beyond what BCH(15,5) corrects, the projective one exact.
    try t.expect(qr.formatDistance(&affine.matrix) > 3);
    try t.expectEqual(@as(u5, 0), qr.formatDistance(&proj.matrix));
    // And the scan takes the projective grid: every module right.
    const found = try scan(img, &scratch);
    try t.expectEqual(m.size, found.matrix.size);
    var wrong: u32 = 0;
    for (0..m.size) |y| for (0..m.size) |x| {
        if (m.isDark(@intCast(x), @intCast(y)) != found.matrix.isDark(@intCast(x), @intCast(y))) wrong += 1;
    };
    try t.expectEqual(@as(u32, 0), wrong);
}

test "a version 14 at 5 pixels a module reads at every degree from 0 to 20 about both axes" {
    const t = std.testing;
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    var out: [512]u8 = undefined;
    var m: qr.Matrix = undefined;
    const text = "version fourteen, the first size with a 3x3 lattice of alignment patterns";
    try qr.encode(&m, text, .{ .ecc = .quartile, .version = 14 });
    for ([_]bool{ true, false }) |vertical_axis| {
        var deg: f32 = 0;
        while (deg <= 20) : (deg += 1) {
            var side: u32 = 0;
            const img = renderProjective(&m, 5, deg, vertical_axis, &pixels, &side);
            const found = scan(img, &scratch) catch |e| {
                std.debug.print("v14 tilt {d} deg, vertical={}: scan {s}\n", .{ deg, vertical_axis, @errorName(e) });
                return e;
            };
            var fm = found.matrix;
            const got = qr.decode(&fm, &out) catch |e| {
                std.debug.print("v14 tilt {d} deg, vertical={}: decode {s}\n", .{ deg, vertical_axis, @errorName(e) });
                return e;
            };
            try t.expectEqualStrings(text, got);
        }
    }
}

test "delta mutation 2026-12-11: a tie on timing and on format keeps the affine grid (documented: the simpler model wins)" {
    const t = std.testing;
    var pixels: [900 * 900]u8 = undefined;
    var scratch: [scratchSize(900, 900)]u8 = undefined;
    // (version, degrees): both grids sample perfect timing rows and an exact format field,
    // yet differ in tens of data modules (the projective one is the better, the affine
    // one the documented pick on a tie; error correction absorbs the difference).
    for ([_]struct { u6, f32 }{ .{ 7, 10.0 }, .{ 10, 7.5 }, .{ 14, 6.0 } }) |case| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "probe", .{ .ecc = .quartile, .version = case[0] });
        var side: u32 = 0;
        const img = renderProjective(&m, 5, case[1], true, &pixels, &side);
        var ws = Workspace.carve(img, &scratch);
        binarize(img, &ws.bits, ws.means);
        const bits = &ws.bits;
        var finders: [max_candidates]Finder = undefined;
        var c = orient(locateFinders(bits, &finders, true, ws.runs)) orelse return error.NoCorners;
        c.dimension = m.size;
        const grids = refine(bits, c, gridFromCorners(c));
        const affine = try sample(bits, c, grids.affine);
        const proj = try sample(bits, c, grids.projective orelse return error.NoProjectiveGrid);
        try t.expectEqual(timingScore(&affine.matrix), timingScore(&proj.matrix));
        try t.expectEqual(qr.formatDistance(&affine.matrix), qr.formatDistance(&proj.matrix));
        const found = try scan(img, &scratch);
        try t.expectEqual(m.size, found.matrix.size);
        var from_affine: u32 = 0;
        var from_proj: u32 = 0;
        for (0..m.size) |y| for (0..m.size) |x| {
            const got = found.matrix.isDark(@intCast(x), @intCast(y));
            if (got != affine.matrix.isDark(@intCast(x), @intCast(y))) from_affine += 1;
            if (got != proj.matrix.isDark(@intCast(x), @intCast(y))) from_proj += 1;
        };
        try t.expectEqual(@as(u32, 0), from_affine);
        try t.expect(from_proj > 0); // the scenario really separates the two grids
    }
}

test "delta mutation 2026-12-11: betterSample ranks by timing, then format, and keeps the earlier on a full tie" {
    const t = std.testing;
    try t.expect(betterSample(0.9, 15, 0.8, 0)); // better timing wins whatever the format
    try t.expect(!betterSample(0.8, 0, 0.9, 15)); // worse timing never wins on its format
    try t.expect(betterSample(0.9, 1, 0.9, 2)); // a timing tie goes to the nearer codeword
    try t.expect(!betterSample(0.9, 2, 0.9, 1));
    try t.expect(!betterSample(0.9, 2, 0.9, 2)); // a full tie keeps the earlier
    try t.expect(betterSample(0.0, 31, -1, 31)); // anything beats "nothing yet"
}

// ── the finders' own edges (2026-12-13) ─────────────────────────────────────

test "a tilt of 30 and of 45 degrees about either axis reads, from version 1 to 25" {
    const t = std.testing;
    const S = struct {
        var pixels: [1300 * 1300]u8 = undefined;
        var scratch: [scratchSize(1300, 1300)]u8 = undefined;
    };
    var out: [512]u8 = undefined;
    const text = "TILT 2026";
    // Version 1 has no alignment pattern; at versions 9, 13, 15 and 25 they lie where an
    // affine grid does not predict them.
    for ([_]u6{ 1, 9, 13, 15, 25 }) |v| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, text, .{ .ecc = .quartile, .version = v });
        for ([_]bool{ true, false }) |vertical_axis| for ([_]f32{ 30, 45 }) |deg| {
            var side: u32 = 0;
            const img = renderProjective(&m, 5, deg, vertical_axis, &S.pixels, &side);
            errdefer std.debug.print("version {d} at {d} degrees, vertical={}\n", .{ v, deg, vertical_axis });
            const found = try scan(img, &S.scratch);
            try t.expectEqual(m.size, found.matrix.size);
            var fm = found.matrix;
            try t.expectEqualStrings(text, try qr.decode(&fm, &out));
        };
    }
}

test "scanAll reads a symbol tilted past what orient takes for a square" {
    const t = std.testing;
    var pixels: [700 * 700]u8 = undefined;
    var scratch: [scratchSize(700, 700)]u8 = undefined;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "STEEP", .{ .ecc = .quartile, .version = 6 });
    var side: u32 = 0;
    const img = renderProjective(&m, 5, 45, true, &pixels, &side);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    var finders: [max_candidates]Finder = undefined;
    const located = locateFinders(&ws.bits, &finders, true, ws.runs);
    try t.expect(orient(located) == null); // the premise: past max_triple_score
    var corners: Corners = undefined;
    const steep = scanByEdges(&ws.bits, located, &corners) orelse return error.NotRead;
    try t.expectEqual(m.size, steep.matrix.size);

    var found: [4]Found = undefined;
    const got = try scanAll(img, &scratch, &found, .{});
    try t.expectEqual(@as(usize, 1), got.found.len);
    try t.expectEqual(m.size, got.found[0].matrix.size);
}

test "orientSkipping: the limit is on the triple score, and it is inclusive" {
    const t = std.testing;
    // legs 100 and 70, equal modules: the score is leg_err + hyp_err
    var f = [3]Finder{
        .{ .x = 50, .y = 50, .module = 5, .peak = 5, .hits = 5 },
        .{ .x = 150, .y = 50, .module = 5, .peak = 5, .hits = 5 },
        .{ .x = 50, .y = 120, .module = 5, .peak = 5, .hits = 5 },
    };
    const score = tripleScore(f).?;
    // 30/85 + |hyp - 85 sqrt 2| / hyp, hyp = sqrt(100^2 + 70^2)
    try t.expectApproxEqAbs(@as(f32, 0.3529 + 0.0152), score, 1e-3);
    var picked: [3]u8 = undefined;
    try t.expect(orientSkipping(&f, &.{}, score, &picked) != null);
    try t.expectEqual([3]u8{ 0, 1, 2 }, picked);
    try t.expect(orientSkipping(&f, &.{}, score - 1e-4, &picked) == null);
    try t.expect(orientSkipping(&f, &.{.{ 0, 1, 2 }}, score, &picked) == null);
    // The size window: 100 pixels of 10-pixel modules are 17 modules with the finders' own
    // 7, no symbol. Past `max_triple_score` the nearest size is taken instead of a refusal.
    for (&f) |*x| {
        x.module = 10;
        x.peak = 10;
    }
    try t.expect(orientSkipping(&f, &.{}, max_triple_score, &picked) == null);
    try t.expectEqual(@as(u32, 21), orientSkipping(&f, &.{}, max_edge_score, &picked).?.dimension);
    for (&f) |*x| x.peak = 0.55;
    try t.expect(orientSkipping(&f, &.{}, max_triple_score, &picked) == null);
    try t.expectEqual(@as(u32, 177), orientSkipping(&f, &.{}, max_edge_score, &picked).?.dimension);
}

test "fitLine: any direction and a point that is off the line; too little to go on is null" {
    const t = std.testing;
    for (0..24) |k| {
        const a = @as(f32, @floatFromInt(k)) * std.math.pi / 12.0;
        var pts: [9][2]f32 = undefined;
        for (&pts, 0..) |*p, i| {
            const s = @as(f32, @floatFromInt(i)) * 3 - 12;
            p.* = .{ 100 + s * @cos(a), 60 + s * @sin(a) };
        }
        // one of them six pixels to the side: dropped, not averaged in
        pts[2][0] -= 6 * @sin(a);
        pts[2][1] += 6 * @cos(a);
        const line = fitLine(&pts, 2) orelse return error.NoLine;
        try t.expectApproxEqAbs(@as(f64, 1), line.nx * line.nx + line.ny * line.ny, 1e-9);
        for ([_]f32{ -12, 0, 12 }) |s| {
            const d = line.nx * (100 + s * @cos(a)) + line.ny * (60 + s * @sin(a)) - line.d;
            try t.expectApproxEqAbs(@as(f64, 0), d, 1e-3);
        }
    }
    var two = [_][2]f32{ .{ 0, 0 }, .{ 5, 5 } };
    try t.expect(fitLine(&two, 1) == null);
    var same: [5][2]f32 = @splat(.{ 7, 7 });
    try t.expect(fitLine(&same, 1) == null);
}

test "intersect: where two lines cross; nearly parallel ones do not" {
    const t = std.testing;
    const vertical: Line = .{ .nx = 1, .ny = 0, .d = 4 }; // x = 4
    const diagonal: Line = .{ .nx = -0.6, .ny = 0.8, .d = 2 }; // 0.8 y = 2 + 0.6 x
    const p = intersect(vertical, diagonal).?;
    try t.expectApproxEqAbs(@as(f32, 4), p[0], 1e-5);
    try t.expectApproxEqAbs(@as(f32, 5.5), p[1], 1e-5);
    try t.expect(intersect(vertical, vertical) == null);
    try t.expect(intersect(vertical, .{ .nx = 0.99, .ny = 0.141, .d = 4 }) == null);
}

test "finderQuad: the four corners of a finder, from a rough centre and rough axes" {
    const t = std.testing;
    const side = 160;
    var pixels: [side * side]u8 = undefined;
    var scratch: [scratchSize(side, side)]u8 = undefined;
    @memset(&pixels, 255);
    paintFinder(&pixels, side, 40, 50, 9, 6); // 63 x 42 pixels
    const img: Image = .{ .luma = &pixels, .width = side, .height = side, .stride = side };
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    const want: Quad = .{ .{ 40, 50 }, .{ 103, 50 }, .{ 103, 92 }, .{ 40, 92 } };
    // the true centre is (71.5, 71), the true steps (9, 0) and (0, 6)
    for ([_][2]f32{ .{ 71.5, 71 }, .{ 74, 69 }, .{ 68, 73 } }) |centre| {
        const q = finderQuad(&ws.bits, centre, .{ 8, 0.5 }, .{ -0.4, 6.8 }) orelse return error.NoQuad;
        for (q, want) |got, w| for (0..2) |a| try t.expectApproxEqAbs(w[a], got[a], 0.6);
    }
    // Not a finder: the light outside it, steps of no length, steps that are no number.
    try t.expect(finderQuad(&ws.bits, .{ 10, 10 }, .{ 9, 0 }, .{ 0, 6 }) == null);
    try t.expect(finderQuad(&ws.bits, .{ 71.5, 71 }, .{ 0, 0 }, .{ 0, 6 }) == null);
    try t.expect(finderQuad(&ws.bits, .{ 71.5, 71 }, .{ std.math.nan(f32), 0 }, .{ 0, 6 }) == null);
    try t.expect(finderQuad(&ws.bits, .{ 71.5, 71 }, .{ std.math.inf(f32), 0 }, .{ 0, 6 }) == null);
    try t.expect(finderQuad(&ws.bits, .{ 1e30, -1e30 }, .{ 9, 0 }, .{ 0, 6 }) == null);
}

test "finderQuad: light specks on the border are not taken for its edge" {
    const t = std.testing;
    const side = 140;
    var pixels: [side * side]u8 = undefined;
    @memset(&pixels, 255);
    paintFinder(&pixels, side, 30, 30, 12, 12);
    var mem: [(side * side + 7) / 8]u8 = undefined;
    @memset(&mem, 0);
    var b: Bitmap = .{ .bits = &mem, .width = side, .height = side };
    for (0..side) |y| for (0..side) |x| b.set(@intCast(x), @intCast(y), pixels[y * side + x] == 0);
    // On the top border, where four of the eleven walks to the edge begin.
    for ([_]u32{ 42, 48, 54, 60 }) |x| for (33..39) |y| for (0..3) |dx| b.set(x - 1 + @as(u32, @intCast(dx)), @intCast(y), false);
    const q = finderQuad(&b, .{ 72, 72 }, .{ 12, 0 }, .{ 0, 12 }) orelse return error.NoQuad;
    for (q, Quad{ .{ 30, 30 }, .{ 114, 30 }, .{ 114, 114 }, .{ 30, 114 } }) |got, w| {
        for (0..2) |a| try t.expectApproxEqAbs(w[a], got[a], 0.3);
    }
}

test "the symbol size that fits the corners best can be the wrong one; the next is tried" {
    // Version 25 at 3 pixels a module: the corners alone name 113 or 121 modules, not 117.
    const t = std.testing;
    const S = struct {
        var pixels: [600 * 600]u8 = undefined;
        var scratch: [scratchSize(600, 600)]u8 = undefined;
    };
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "TILT 2026", .{ .ecc = .quartile, .version = 25 });
    for ([_]struct { f32, bool }{ .{ 22, true }, .{ 36, false }, .{ 40, false } }) |case| {
        var side: u32 = 0;
        const found = try scan(renderProjective(&m, 3, case[0], case[1], &S.pixels, &side), &S.scratch);
        try t.expectEqual(m.size, found.matrix.size);
        try t.expect(readable(&found.matrix));
    }
}

test "finderQuad: a dark square without rings, and a finder cut by the edge of the image, are refused" {
    const t = std.testing;
    const side = 120;
    var mem: [side * side / 8]u8 = undefined;
    @memset(&mem, 0);
    var b: Bitmap = .{ .bits = &mem, .width = side, .height = side };
    for (30..72) |y| for (30..72) |x| b.set(@intCast(x), @intCast(y), true);
    try t.expect(finderQuad(&b, .{ 51, 51 }, .{ 6, 0 }, .{ 0, 6 }) == null);

    // the same place with the rings of a finder, then with the image ending at its ring
    for (0..7) |my| for (0..7) |mx| {
        const ring = mx == 0 or mx == 6 or my == 0 or my == 6;
        const core = mx >= 2 and mx <= 4 and my >= 2 and my <= 4;
        for (0..6) |dy| for (0..6) |dx| b.set(@intCast(30 + mx * 6 + dx), @intCast(30 + my * 6 + dy), ring or core);
    };
    try t.expect(finderQuad(&b, .{ 51, 51 }, .{ 6, 0 }, .{ 0, 6 }) != null);
    b.height = 72; // the bottom edge of the ring is the edge of the image
    try t.expect(finderQuad(&b, .{ 51, 51 }, .{ 6, 0 }, .{ 0, 6 }) == null);
}

test "sampleByEdges finds the symbol size itself, however wrong the estimate" {
    const t = std.testing;
    var pixels: [700 * 700]u8 = undefined;
    var scratch: [scratchSize(700, 700)]u8 = undefined;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "SIZE", .{ .ecc = .quartile, .version = 9 });
    var side: u32 = 0;
    const img = renderProjective(&m, 5, 30, true, &pixels, &side);
    var ws = Workspace.carve(img, &scratch);
    binarize(img, &ws.bits, ws.means);
    var finders: [max_candidates]Finder = undefined;
    var c = orient(locateFinders(&ws.bits, &finders, true, ws.runs)) orelse return error.NoCorners;
    for ([_]u32{ 45, 49, 53, 57, 61 }) |estimate| {
        c.dimension = estimate;
        const found = sampleByEdges(&ws.bits, c) orelse return error.NotRead;
        try t.expectEqual(m.size, found.matrix.size);
        var wrong: u32 = 0;
        for (0..m.size) |y| for (0..m.size) |x| {
            if (m.isDark(@intCast(x), @intCast(y)) != found.matrix.isDark(@intCast(x), @intCast(y))) wrong += 1;
        };
        try t.expectEqual(@as(u32, 0), wrong);
    }
}

test "a tilted symbol that cannot be read is still reported with the grid of the centres" {
    const t = std.testing;
    var pixels: [500 * 500]u8 = undefined;
    var scratch: [scratchSize(500, 500)]u8 = undefined;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "BROKEN", .{ .ecc = .low, .version = 3 });
    // invert a block of the data region: past what level L repairs
    for (10..19) |y| for (10..27) |x| m.setDark(@intCast(x), @intCast(y), !m.isDark(@intCast(x), @intCast(y)));
    var side: u32 = 0;
    const img = renderProjective(&m, 6, 25, true, &pixels, &side);
    const found = try scan(img, &scratch);
    try t.expectEqual(m.size, found.matrix.size);
    try t.expect(!readable(&found.matrix));
}

// ── delta mutation 2026-12-13: the finders' own edges ───────────────────────

const EdgeScene = struct {
    var pixels: [1200 * 1200]u8 = undefined;
    var scratch: [scratchSize(1200, 1200)]u8 = undefined;
};

/// How many modules of `b` differ from `a` (same size).
fn gridDiff(a: *const qr.Matrix, b: *const qr.Matrix) u32 {
    var wrong: u32 = 0;
    for (0..a.size) |y| for (0..a.size) |x| {
        if (a.isDark(@intCast(x), @intCast(y)) != b.isDark(@intCast(x), @intCast(y))) wrong += 1;
    };
    return wrong;
}

/// The three finder quads that `sampleByEdges` takes for `c`.
fn edgeQuads(b: *const Bitmap, c: Corners) ?[3]Quad {
    const span: f32 = @floatFromInt(c.dimension - 7);
    const u = [2]f32{ (c.tr.x - c.tl.x) / span, (c.tr.y - c.tl.y) / span };
    const v = [2]f32{ (c.bl.x - c.tl.x) / span, (c.bl.y - c.tl.y) / span };
    var quads: [3]Quad = undefined;
    for (&quads, [_]Finder{ c.tl, c.tr, c.bl }) |*q, f| q.* = finderQuad(b, .{ f.x, f.y }, u, v) orelse return null;
    return quads;
}

/// Concentric squares round (`cx`, `cy`): dark to half-width `r3`, light inside `r2`, dark inside `r1` (pixels).
fn paintRings(b: *Bitmap, cx: f32, cy: f32, r1: f32, r2: f32, r3: f32) void {
    for (0..b.height) |y| for (0..b.width) |x| {
        const d = @max(@abs(@as(f32, @floatFromInt(x)) + 0.5 - cx), @abs(@as(f32, @floatFromInt(y)) + 0.5 - cy));
        b.set(@intCast(x), @intCast(y), (d < r3 and d >= r2) or d < r1);
    };
}

test "delta mutation 2026-12-13: scanAll gives the painted grid of a 45 degree symbol, module for module" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "STEEP", .{ .ecc = .quartile, .version = 6 });
    var side: u32 = 0;
    const img = renderProjective(&m, 5, 45, true, &EdgeScene.pixels, &side);
    var found: [4]Found = undefined;
    const got = try scanAll(img, &EdgeScene.scratch, &found, .{});
    try t.expectEqual(@as(usize, 1), got.found.len);
    try t.expectEqual(m.size, got.found[0].matrix.size);
    try t.expectEqual(@as(u32, 0), gridDiff(&m, &got.found[0].matrix));
}

test "delta mutation 2026-12-13: scanAny keeps a tilted symbol read through its edges over an inverted one beside it" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "TILTED ONE", .{ .ecc = .quartile, .version = 6 });
    var side: u32 = 0;
    const tilted = renderProjective(&m, 5, 45, true, &EdgeScene.pixels, &side);
    var other: qr.Matrix = undefined;
    try qr.encode(&other, "INVERTED", .{ .ecc = .quartile, .version = 3 });
    var small: [160 * 160]u8 = undefined;
    const up = render(&other, 4, &small);
    const w = side + up.width;
    var comb: [520 * 370]u8 = undefined;
    @memset(comb[0 .. w * side], 255);
    for (0..side) |y| @memcpy(comb[y * w ..][0..side], EdgeScene.pixels[y * side ..][0..side]);
    for (0..up.height) |y| for (0..up.width) |x| {
        comb[y * w + side + x] = 255 - small[y * up.width + x];
    };
    var scratch: [scratchSize(520, 370)]u8 = undefined;
    const img: Image = .{ .luma = comb[0 .. w * side], .width = w, .height = side, .stride = w };
    _ = tilted;
    const got = try scanAny(img, &scratch, .{});
    try t.expect(got.transform == .none);
    try t.expectEqual(m.size, got.found.matrix.size);
    var out: [64]u8 = undefined;
    var gm = got.found.matrix;
    try t.expectEqualStrings("TILTED ONE", try qr.decode(&gm, &out));
}

test "delta mutation 2026-12-13: scanByEdges looks at the eight squarest triples and not at a ninth" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "RANKED", .{ .ecc = .quartile, .version = 6 });
    var side: u32 = 0;
    const img = renderProjective(&m, 5, 45, true, &EdgeScene.pixels, &side);
    var ws = Workspace.carve(img, &EdgeScene.scratch);
    binarize(img, &ws.bits, ws.means);
    var finders: [max_candidates]Finder = undefined;
    const located = locateFinders(&ws.bits, &finders, true, ws.runs);
    try t.expectEqual(@as(usize, 3), located.len);
    const real = [3]Finder{ located[0], located[1], located[2] };
    const ref = tripleScore(real).?;

    // Decoys: the fourth corner that would make a perfect square with each pair of finders.
    var cand: [12]Finder = undefined;
    var nc: usize = 0;
    for ([_][2]usize{ .{ 0, 1 }, .{ 0, 2 }, .{ 1, 2 } }) |pair| for ([_][2]usize{ pair, .{ pair[1], pair[0] } }) |ab| {
        const a = real[ab[0]];
        const b = real[ab[1]];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        for ([_]f32{ 1, -1 }) |sgn| {
            cand[nc] = a;
            cand[nc].x = a.x - sgn * dy;
            cand[nc].y = a.y + sgn * dx;
            nc += 1;
        }
    };
    const ranked = struct {
        fn better(list: []const Finder, ref_score: f32) usize {
            var n: usize = 0;
            for (0..list.len) |i| for (i + 1..list.len) |j| for (j + 1..list.len) |k| {
                const s = tripleScore(.{ list[i], list[j], list[k] }) orelse continue;
                if (s < ref_score) n += 1;
            };
            return n;
        }
    };
    for ([_]usize{ 7, 8 }) |target| {
        var list: [max_candidates]Finder = undefined;
        @memcpy(list[0..3], &real);
        var n: usize = 3;
        for (cand[0..nc]) |d| {
            list[n] = d;
            if (ranked.better(list[0 .. n + 1], ref) <= target) n += 1;
        }
        // the premise: exactly `target` triples are squarer than the real one
        try t.expectEqual(target, ranked.better(list[0..n], ref));
        var corners: Corners = undefined;
        const got = scanByEdges(&ws.bits, list[0..n], &corners);
        if (target == max_edge_triples - 1) {
            try t.expectEqual(m.size, (got orelse return error.EighthTripleNotTried).matrix.size);
        } else {
            try t.expect(got == null); // the real one is the ninth
        }
    }
}

test "delta mutation 2026-12-13: fitLine needs three points and keeps working with exactly three" {
    const t = std.testing;
    var three = [_][2]f32{ .{ 0, 1 }, .{ 4, 1 }, .{ 9, 1 } };
    const l3 = fitLine(&three, 1) orelse return error.NoLine;
    try t.expectApproxEqAbs(@as(f64, 1), @abs(l3.ny), 1e-9);
    try t.expectApproxEqAbs(@as(f64, 1), @abs(l3.d), 1e-9);
    // two points 4 off the line either side at the mean x leave the line where it is; both are dropped, three remain
    const c = 13.0 / 3.0;
    var five = [_][2]f32{ .{ 0, 1 }, .{ 4, 1 }, .{ 9, 1 }, .{ c, 5 }, .{ c, -3 } };
    const l5 = fitLine(&five, 1) orelse return error.NoLine;
    try t.expectApproxEqAbs(@as(f64, 1), @abs(l5.ny), 1e-6);
    try t.expectApproxEqAbs(@as(f64, 1), @abs(l5.d), 1e-6);
}

test "delta mutation 2026-12-13: intersect on the edge of its parallel guard, and for sides that both lean" {
    const t = std.testing;
    const vertical: Line = .{ .nx = 1, .ny = 0, .d = 4 };
    // sin of the angle between the normals is exactly 0.2: still a corner; below it, none
    const at_limit = intersect(vertical, .{ .nx = 0, .ny = 0.2, .d = 0.6 }) orelse return error.NoCorner;
    try t.expectApproxEqAbs(@as(f32, 4), at_limit[0], 1e-5);
    try t.expectApproxEqAbs(@as(f32, 3), at_limit[1], 1e-5);
    try t.expect(intersect(vertical, .{ .nx = 0, .ny = 0.1999, .d = 0.6 }) == null);
    try t.expect(intersect(vertical, .{ .nx = 0, .ny = 0.3, .d = 0.9 }) != null);
    // 0.6x + 0.8y = 5 and -0.8x + 0.6y = 1 cross at (2.2, 4.6)
    const p = intersect(.{ .nx = 0.6, .ny = 0.8, .d = 5 }, .{ .nx = -0.8, .ny = 0.6, .d = 1 }) orelse return error.NoCorner;
    try t.expectApproxEqAbs(@as(f32, 2.2), p[0], 1e-5);
    try t.expectApproxEqAbs(@as(f32, 4.6), p[1], 1e-5);
}

test "delta mutation 2026-12-13: walkRun counts modules to the first pixel of the other colour, and the limit is inclusive" {
    const t = std.testing;
    var mem: [24 * 12 / 8 + 1]u8 = undefined;
    @memset(&mem, 0);
    var b: Bitmap = .{ .bits = &mem, .width = 24, .height = 12 };
    for (0..8) |x| b.set(@intCast(x), 5, true); // dark for x = 0..7, light from x = 8
    // a module is 4 px: the step is a sixteenth of one, the run 8 px = 2 modules, the light pixel met exactly at t = 2
    const run = walkRun(&b, .{ 0, 5.5 }, .{ 4, 0 }, true, 2.0) orelse return error.NoRun;
    try t.expectApproxEqAbs(@as(f32, 2.0 - 1.0 / 32.0), run, 1e-6);
    try t.expect(walkRun(&b, .{ 0, 5.5 }, .{ 4, 0 }, true, 1.9) == null); // still dark at the limit
    // starting on the other colour is a run of nothing, not of a negative length
    try t.expectEqual(@as(?f32, 0), walkRun(&b, .{ 10.5, 5.5 }, .{ 4, 0 }, true, 2.0));
}

test "delta mutation 2026-12-13: finderQuad takes dark 1.5, light 1, dark 1 and nothing else" {
    const t = std.testing;
    const side = 200;
    var mem: [side * side / 8]u8 = undefined;
    var b: Bitmap = .{ .bits = &mem, .width = side, .height = side };
    const u = [2]f32{ 10, 0 };
    const v = [2]f32{ 0, 10 };
    // the pattern itself, 10 px a module: corners at 100 -+ 35
    paintRings(&b, 100, 100, 15, 25, 35);
    const q = finderQuad(&b, .{ 100, 100 }, u, v) orelse return error.NoQuad;
    for (q, Quad{ .{ 65, 65 }, .{ 135, 65 }, .{ 135, 135 }, .{ 65, 135 } }) |got, w| for (0..2) |a| try t.expectApproxEqAbs(w[a], got[a], 0.6);
    // a centre block three modules wide, a light gap three modules wide, a border 2.6 modules thick
    paintRings(&b, 100, 100, 30, 40, 50);
    try t.expect(finderQuad(&b, .{ 100, 100 }, u, v) == null);
    paintRings(&b, 100, 100, 15, 45, 55);
    try t.expect(finderQuad(&b, .{ 100, 100 }, u, v) == null);
    paintRings(&b, 100, 100, 15, 25, 51);
    try t.expect(finderQuad(&b, .{ 100, 100 }, u, v) == null);
}

test "delta mutation 2026-12-13: finderQuad does not follow dark that runs on past the border beside the walks" {
    const t = std.testing;
    const side = 200;
    var mem: [side * side / 8]u8 = undefined;
    var b: Bitmap = .{ .bits = &mem, .width = side, .height = side };
    paintRings(&b, 100, 100, 15, 25, 35);
    // a dark block on top of the border, one and a half modules high, over the walks right of the centre column
    for (50..65) |y| for (105..130) |x| b.set(@intCast(x), @intCast(y), true);
    const q = finderQuad(&b, .{ 100, 100 }, .{ 10, 0 }, .{ 0, 10 }) orelse return error.NoQuad;
    for (q, Quad{ .{ 65, 65 }, .{ 135, 65 }, .{ 135, 135 }, .{ 65, 135 } }) |got, w| for (0..2) |a| try t.expectApproxEqAbs(w[a], got[a], 0.6);
}

test "delta mutation 2026-12-13: a finder whose right border is lost at nine of eleven walks is refused" {
    const t = std.testing;
    const side = 200;
    var mem: [side * side / 8]u8 = undefined;
    var b: Bitmap = .{ .bits = &mem, .width = side, .height = side };
    paintRings(&b, 100, 100, 15, 25, 35);
    // the walks to the right start at x = 130 and 5 px apart in y; light specks on nine of them
    for ([_]usize{ 75, 80, 85, 90, 95, 110, 115, 120, 125 }) |y| for (y - 3..y + 3) |yy| for (126..134) |x| b.set(@intCast(x), @intCast(yy), false);
    try t.expect(finderQuad(&b, .{ 100, 100 }, .{ 10, 0 }, .{ 0, 10 }) == null);
}

test "delta mutation 2026-12-13: refineProjective uses patterns within a module and a half of the map, and only those" {
    const t = std.testing;
    for ([_]u6{ 3, 13 }) |version| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "REFINE", .{ .ecc = .quartile, .version = version });
        var side: u32 = 0;
        const img = renderProjective(&m, 5, 30, true, &EdgeScene.pixels, &side);
        var ws = Workspace.carve(img, &EdgeScene.scratch);
        binarize(img, &ws.bits, ws.means);
        var finders: [max_candidates]Finder = undefined;
        var c = orient(locateFinders(&ws.bits, &finders, true, ws.runs)) orelse return error.NoCorners;
        c.dimension = m.size;
        const quads = edgeQuads(&ws.bits, c) orelse return error.NoQuads;
        var marks: [max_edge_landmarks]Landmark = undefined;
        cornerLandmarks(&quads, c.dimension, &marks);
        for ([_]f32{ 1.0, 3.0 }) |shift| {
            // version 13 has patterns enough that a stray one can match three modules off
            if (shift == 3.0 and version != 3) continue;
            // a map that is wrong by `shift` modules along x
            var wrong = marks;
            for (wrong[0..12]) |*l| l.mx += shift;
            const bad = fitProjective(wrong[0..12]) orelse return error.NoFit;
            var buf = marks;
            const got = refineProjective(&ws.bits, c, bad, &buf);
            if (shift == 1.0) {
                const s = try sample(&ws.bits, c, got);
                try t.expectEqual(@as(u32, 0), gridDiff(&m, &s.matrix));
            } else {
                // out of reach: no pattern is taken, the map comes back as it was
                for ([_][2]f32{ .{ 3, 3 }, .{ 20, 9 } }) |at| {
                    const a = bad.at(at[0], at[1]);
                    const g = got.at(at[0], at[1]);
                    try t.expectEqual(a[0], g[0]);
                    try t.expectEqual(a[1], g[1]);
                }
            }
        }
    }
}

test "delta mutation 2026-12-13: a missing alignment pattern is left out of the fit, not entered at the origin" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "BLANK", .{ .ecc = .quartile, .version = 13 });
    var side: u32 = 0;
    const img = renderProjective(&m, 5, 30, true, &EdgeScene.pixels, &side);
    var ws = Workspace.carve(img, &EdgeScene.scratch);
    binarize(img, &ws.bits, ws.means);
    var finders: [max_candidates]Finder = undefined;
    var c = orient(locateFinders(&ws.bits, &finders, true, ws.runs)) orelse return error.NoCorners;
    c.dimension = m.size;
    const quads = edgeQuads(&ws.bits, c) orelse return error.NoQuads;
    var marks: [max_edge_landmarks]Landmark = undefined;
    cornerLandmarks(&quads, c.dimension, &marks);
    const map = fitProjective(marks[0..12]) orelse return error.NoFit;
    // white out the pattern centred on module (34, 34), and a little round it
    const at = map.at(34, 34);
    for (0..ws.bits.height) |y| for (0..ws.bits.width) |x| {
        if (@abs(@as(f32, @floatFromInt(x)) - at[0]) < 16 and @abs(@as(f32, @floatFromInt(y)) - at[1]) < 16) ws.bits.set(@intCast(x), @intCast(y), false);
    };
    const got = refineProjective(&ws.bits, c, map, &marks);
    const s = try sample(&ws.bits, c, got);
    try t.expect(readable(&s.matrix));
}

test "delta mutation 2026-12-13: a version 40 symbol tilted 45 degrees reads, its size being the largest one tried" {
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "BIGGEST", .{ .ecc = .low, .version = 40 });
    var side: u32 = 0;
    const img = renderProjective(&m, 4, 45, false, &EdgeScene.pixels, &side);
    const found = try scan(img, &EdgeScene.scratch);
    try t.expectEqual(m.size, found.matrix.size);
    try t.expect(readable(&found.matrix));
}

test "delta mutation 2026-12-13: scanAll reads the painted grid past 45 degrees, not an affine one from lopsided finders" {
    const t = std.testing;
    // 45 to 55 degrees: the three finder centres no longer make a square; the grid sampled from them
    // alone reads (error correction hides its mistakes) but is not the symbol that was painted.
    for ([_]struct { u6, f32, bool }{ .{ 9, 55, false }, .{ 25, 55, false }, .{ 29, 45, true } }) |case| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "SWEEP", .{ .ecc = .low, .version = case[0] });
        var side: u32 = 0;
        const img = renderProjective(&m, 4, case[1], case[2], &EdgeScene.pixels, &side);
        errdefer std.debug.print("version {d} at {d} degrees, vertical={}\n", .{ case[0], case[1], case[2] });
        var found: [4]Found = undefined;
        const got = try scanAll(img, &EdgeScene.scratch, &found, .{});
        try t.expectEqual(@as(usize, 1), got.found.len);
        try t.expectEqual(m.size, got.found[0].matrix.size);
        try t.expectEqual(@as(u32, 0), gridDiff(&m, &got.found[0].matrix));
    }
}

test "the edge path is offered the relaxed finders too: a 45 degree symbol with broken rings reads through its edges" {
    // Light discs on every finder's ring (two on the top side, two on the bottom) break its ring, so the
    // strict pass locates fewer than three finders; the relaxed pass still sees all three, and the edge
    // path takes them.
    const t = std.testing;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "NOTCH", .{ .ecc = .quartile, .version = 6 });
    var side: u32 = 0;
    const img = renderProjective(&m, 6, 45, true, &EdgeScene.pixels, &side);
    var ws = Workspace.carve(img, &EdgeScene.scratch);
    binarize(img, &ws.bits, ws.means);
    var finders: [max_candidates]Finder = undefined;
    const located = locateFinders(&ws.bits, &finders, true, ws.runs);
    try t.expectEqual(@as(usize, 3), located.len);
    var corners: Corners = undefined;
    _ = scanByEdges(&ws.bits, located, &corners) orelse return error.NotRead; // the premise: intact, it reads
    const span: f32 = @floatFromInt(m.size - 7);
    const u = [2]f32{ (corners.tr.x - corners.tl.x) / span, (corners.tr.y - corners.tl.y) / span };
    const v = [2]f32{ (corners.bl.x - corners.tl.x) / span, (corners.bl.y - corners.tl.y) / span };
    for ([_]Finder{ corners.tl, corners.tr, corners.bl }) |f| for ([_][2]f32{ .{ -1.75, -3 }, .{ 1.75, -3 }, .{ -1.75, 3 }, .{ 1.75, 3 } }) |d| {
        const px = f.x + d[0] * u[0] + d[1] * v[0];
        const py = f.y + d[0] * u[1] + d[1] * v[1];
        for (0..side) |y| for (0..side) |x| {
            const dx = @as(f32, @floatFromInt(x)) + 0.5 - px;
            const dy = @as(f32, @floatFromInt(y)) + 0.5 - py;
            if (dx * dx + dy * dy < 9) EdgeScene.pixels[y * side + x] = 255;
        };
    };
    ws = Workspace.carve(img, &EdgeScene.scratch);
    binarize(img, &ws.bits, ws.means);
    var strict: [max_candidates]Finder = undefined;
    try t.expect(locateFinders(&ws.bits, &strict, true, ws.runs).len < 3); // the premise: the rings are broken
    // The painted symbol with the same discs: the grid differs from `m` only where a disc covers a
    // ring module of a finder, and error correction reads it back to the text.
    var out: [64]u8 = undefined;
    var all: [4]Found = undefined;
    const got = try scanAll(img, &EdgeScene.scratch, &all, .{});
    try t.expectEqual(@as(usize, 1), got.found.len);
    try t.expectEqual(m.size, got.found[0].matrix.size);
    var gm = got.found[0].matrix;
    try t.expectEqualStrings("NOTCH", try qr.decode(&gm, &out));
    const one = try scan(img, &EdgeScene.scratch);
    try t.expectEqual(m.size, one.matrix.size);
    var om = one.matrix;
    try t.expectEqualStrings("NOTCH", try qr.decode(&om, &out));
}

test "max_edge_score 2.0: symbols tilted 65 to 75 degrees read with the painted grid, module for module" {
    // Rendered about the horizontal axis at 6 pixels a module. With the limit at 1.0 each of these
    // is `NotFound`; 1.5 reads all but the last, 2.0 the last (13 at 75 degrees) as well.
    const t = std.testing;
    for ([_]struct { u6, f32 }{ .{ 1, 65 }, .{ 6, 65 }, .{ 6, 70 }, .{ 13, 70 }, .{ 13, 75 } }) |case| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "TILT", .{ .ecc = .low, .version = case[0] });
        var side: u32 = 0;
        const img = renderProjective(&m, 6, case[1], false, &EdgeScene.pixels, &side);
        errdefer std.debug.print("version {d} at {d} degrees\n", .{ case[0], case[1] });
        const found = try scan(img, &EdgeScene.scratch);
        try t.expectEqual(m.size, found.matrix.size);
        try t.expectEqual(@as(u32, 0), gridDiff(&m, &found.matrix));
    }
}

test "a grid of whole finder patterns without a symbol is not read, whatever the edge limit takes" {
    // 25 decoys (4 px a module, 110 px apart) make many right-angled triples that score far under
    // `max_edge_score`; the edge fits are tried on them, and none may become a symbol.
    const t = std.testing;
    const side: u32 = 600;
    const px = EdgeScene.pixels[0 .. side * side];
    @memset(px, 255);
    for (0..5) |j| for (0..5) |i| {
        const cx: i32 = @intCast(70 + 110 * i);
        const cy: i32 = @intCast(70 + 110 * j);
        var y: i32 = cy - 14;
        while (y <= cy + 14) : (y += 1) {
            var x: i32 = cx - 14;
            while (x <= cx + 14) : (x += 1) {
                const d = @max(@abs(x - cx), @abs(y - cy));
                if (d <= 14 and (d > 10 or d <= 6)) px[@as(usize, @intCast(y)) * side + @as(usize, @intCast(x))] = 0;
            }
        }
    };
    const img: Image = .{ .luma = px, .width = side, .height = side, .stride = side };
    // `scan` may return its best-effort grid (documented); it must not be one that reads.
    if (scan(img, &EdgeScene.scratch)) |found| try t.expect(!readable(&found.matrix)) else |e| try t.expectEqual(Error.NotFound, e);
    var all: [4]Found = undefined;
    try t.expectError(Error.NotFound, scanAll(img, &EdgeScene.scratch, &all, .{}));
}

test "rankTriples gives the triples in the order orientSkipping takes them one by one, ties included" {
    // The old way: take the best untried triple, add it to the skip list, again. A 4x4 lattice has
    // hundreds of equal scores (the ties), a jittered list has none; both orders must be the same.
    const t = std.testing;
    var prng = std.Random.DefaultPrng.init(0x7a11);
    const r = prng.random();
    for ([_]bool{ false, true }) |jitter| {
        var f: [16]Finder = undefined;
        for (&f, 0..) |*p, i| {
            const j: f32 = if (jitter) r.float(f32) * 6 else 0;
            p.* = .{ .x = @as(f32, @floatFromInt(i % 4)) * 60 + j, .y = @as(f32, @floatFromInt(i / 4)) * 60 + j * 0.7, .module = 5 + j * 0.1, .peak = 5 };
        }
        var ranked: [40]Ranked = undefined;
        const n = rankTriples(null, &f, max_triple_score, &ranked);
        try t.expectEqual(@as(usize, 40), n);
        var skip: [40][3]u8 = undefined;
        for (0..n) |k| {
            var picked: [3]u8 = undefined;
            // (its corners may come out null on a synthetic list; the triple it picked is what is compared)
            _ = orientSkipping(&f, skip[0..k], max_triple_score, &picked);
            try t.expectEqual(picked, ranked[k].idx);
            skip[k] = picked;
        }
    }
    // fewer qualifying triples than room: all of them, then none; and nothing past the limit
    var two: [2]Finder = .{ .{ .x = 0, .y = 0, .module = 5, .peak = 5 }, .{ .x = 50, .y = 0, .module = 5, .peak = 5 } };
    var one: [4]Ranked = undefined;
    try t.expectEqual(@as(usize, 0), rankTriples(null, &two, 1.0, &one));
    // (legs of 25 modules at 2 px: a symbol of 33; at 5 px they would measure 17 and be no symbol)
    const three = [3]Finder{ .{ .x = 0, .y = 0, .module = 2, .peak = 2 }, .{ .x = 50, .y = 0, .module = 2, .peak = 2 }, .{ .x = 0, .y = 50, .module = 2, .peak = 2 } };
    try t.expectEqual(@as(usize, 1), rankTriples(null, &three, 0.4, &one));
    try t.expectEqual(@as(usize, 0), rankTriples(null, &three, -1.0, &one));
}

test "scanAll on a field of random modules with no finders does bounded work" {
    // A version 25 sized area of random modules at 3 px: tens of finder-like candidates and thousands
    // of triples among them, in each of the four transforms `scanAll` tries. Each triple sampled and
    // refused costs an alignment search, so the number of probes is the measure of the retries.
    const t = std.testing;
    var prng = std.Random.DefaultPrng.init(25);
    const r = prng.random();
    const n = 117 * 3;
    const side: u32 = n + 80;
    const px = EdgeScene.pixels[0 .. side * side];
    @memset(px, 255);
    var y: u32 = 0;
    while (y < n) : (y += 3) {
        var x: u32 = 0;
        while (x < n) : (x += 3) {
            if (r.boolean()) for (0..3) |dy| for (0..3) |dx| {
                px[(40 + y + dy) * side + 40 + x + dx] = 0;
            };
        }
    }
    const img: Image = .{ .luma = px, .width = side, .height = side, .stride = side };
    var all: [4]Found = undefined;
    dark_probe_calls = 0;
    try t.expectError(Error.NotFound, scanAll(img, &EdgeScene.scratch, &all, .{}));
    // Measured: 126 million probes with 8 tries per list, 253 million with 16, 581 million with the 64 it had before.
    if (dark_probe_calls > 400_000_000) {
        std.debug.print("scanAll probed {d} pixels on a frame without a symbol\n", .{dark_probe_calls});
        return error.ScanAllRetriesUnbounded;
    }
}

test "orientSkipping and rankTriples pass over a triple that measures no symbol, and take the next one" {
    // Three finders 400 px apart in a perfect square (score 0) with a 2 px module: 200 modules between
    // two of them, more than any symbol has. Beside them a triple of real size and a little off square.
    // The perfect one used to be taken for "nothing more" and the real one never looked at.
    const t = std.testing;
    var far = [3]Finder{
        .{ .x = 0, .y = 0, .module = 2, .peak = 2 },
        .{ .x = 400, .y = 0, .module = 2, .peak = 2 },
        .{ .x = 0, .y = 400, .module = 2, .peak = 2 },
    };
    const near = [3]Finder{
        .{ .x = 1000, .y = 1000, .module = 2, .peak = 2 },
        .{ .x = 1030, .y = 1000, .module = 2, .peak = 2 },
        .{ .x = 1000, .y = 1031, .module = 2, .peak = 2 },
    };
    var all: [6]Finder = far ++ near;
    var ranked: [4]Ranked = undefined;
    try t.expectEqual(@as(usize, 0), rankTriples(null, &far, max_triple_score, &ranked));
    try t.expectEqual(@as(usize, 1), rankTriples(null, &all, max_triple_score, &ranked));
    try t.expectEqual([3]u8{ 3, 4, 5 }, ranked[0].idx);
    try t.expectEqual(@as(u32, 21), ranked[0].corners.dimension);
    var picked: [3]u8 = undefined;
    try t.expect(orientSkipping(&far, &.{}, max_triple_score, &picked) == null);
    const c = orientSkipping(&all, &.{}, max_triple_score, &picked).?;
    try t.expectEqual([3]u8{ 3, 4, 5 }, picked);
    try t.expectEqual(@as(u32, 21), c.dimension);
    try t.expectEqual(@as(u32, 21), orient(&all).?.dimension);
    // the same with the edge limit, which snaps the size instead of refusing it: what it still refuses
    // is a module under half a pixel
    var thin = all;
    for (thin[0..3]) |*f| {
        f.module = 0.4;
        f.peak = 0.4;
    }
    try t.expectEqual(@as(usize, 1), rankTriples(null, &thin, max_edge_score, &ranked));
    try t.expectEqual([3]u8{ 3, 4, 5 }, ranked[0].idx);
    try t.expectEqual(@as(usize, 0), rankTriples(null, thin[0..3], max_edge_score, &ranked));
}

/// A rendered symbol turned by `deg`, its centre on the centre of the cell at (`cx`, `cy`) of `frame`, painted
/// by darkest pixel so that a neighbour's corner is not wiped.
fn blitCentred(frame: []u8, stride: usize, im: Image, cx: usize, cy: usize, cell: usize) void {
    for (0..cell) |y| for (0..cell) |x| {
        const sx = @as(i64, @intCast(im.width / 2)) - @as(i64, @intCast(cell / 2)) + @as(i64, @intCast(x));
        const sy = @as(i64, @intCast(im.height / 2)) - @as(i64, @intCast(cell / 2)) + @as(i64, @intCast(y));
        if (sx < 0 or sy < 0 or sx >= im.width or sy >= im.height) continue;
        const d = &frame[(cy + y) * stride + cx + x];
        d.* = @min(d.*, im.luma[@as(usize, @intCast(sy)) * im.stride + @as(usize, @intCast(sx))]);
    };
}

test "scanAll and scan: finders of different symbols that form a square too large for a symbol hide none" {
    // Four version 1 symbols at 2 px a module, turned, about 400 px apart: the finders of three different
    // symbols are a perfect square of 200 modules. Measured before the fix: `scanAll` NotFound at 17 and
    // 31 degrees, `scan` NotFound at 17.
    const t = std.testing;
    const side = 560;
    const px = EdgeScene.pixels[0 .. side * side];
    const names = [_][]const u8{ "A1", "B2", "C3", "D4" };
    for ([_]f32{ 17, 31 }) |deg| {
        @memset(px, 255);
        var pix: [200 * 200]u8 = undefined;
        for (names, 0..) |name, i| {
            var m: qr.Matrix = undefined;
            try qr.encode(&m, name, .{ .ecc = .quartile, .version = 1 });
            var sd: u32 = 0;
            const im = renderRotated(&m, 2, deg, &pix, &sd);
            blitCentred(px, side, im, 4 + (i % 2) * (400 + i), 4 + (i / 2) * (400 + i), 90);
        }
        const img: Image = .{ .luma = px, .width = side, .height = side, .stride = side };
        var out: [8]Found = undefined;
        const got = try scanAll(img, &EdgeScene.scratch, &out, .{});
        try t.expectEqual(@as(usize, 4), got.found.len);
        try t.expectEqual(@as(u64, 0xf), try textMask(got.found, &names));
        if (deg == 17) { // `scan` takes the best triple of each pass, which at 31 degrees is a square across symbols
            const one = try scan(img, &EdgeScene.scratch);
            try t.expect(readable(&one.matrix));
        }
    }
}

/// A sheet of `g` x `g` labels of one version, each in a cell of its own, the ones in `wrecked` with the lower
/// right quadrant inverted: whole finders and timing patterns, no readable data.
fn labelSheet(g: usize, version: u6, scale: u32, deg: f32, wrecked: []const usize, names: []const []const u8) !Image {
    var pix: [260 * 260]u8 = undefined;
    var probe: qr.Matrix = undefined;
    try qr.encode(&probe, "X", .{ .ecc = .low, .version = version });
    const src: usize = (probe.size + 2 * qr.quiet_zone) * scale;
    const cell: usize = if (deg == 0) src else src * 142 / 100 + 1;
    const side = cell * g;
    const px = EdgeScene.pixels[0 .. side * side];
    @memset(px, 255);
    for (0..g * g) |i| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, names[i], .{ .ecc = .low, .version = version });
        for (wrecked) |w| if (w == i) wreck(&m);
        var sd: u32 = 0;
        const im = if (deg == 0) render(&m, scale, &pix) else renderRotated(&m, scale, deg, &pix, &sd);
        blitCentred(px, side, im, (i % g) * cell, (i / g) * cell, cell);
    }
    return .{ .luma = px, .width = @intCast(side), .height = @intCast(side), .stride = @intCast(side) };
}

test "scanAll: a sheet of labels of one size, some wrecked, gives every readable one" {
    // Labels of one size in a lattice: the finders of the same corner of three labels are a perfect
    // square, as good as a label's own triple and with the same noise. Measured with the triples ranked
    // by score alone: 3 x 3 turned 30 degrees, 0 of 7 read (with 64 tries as with 16); 4 x 4 upright,
    // 6 of 12 (16 tries), 11 of 12 (64). The timing pattern between the finders puts a label's own first.
    const t = std.testing;
    const names = [_][]const u8{ "L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8", "L9", "L10", "L11", "L12", "L13", "L14", "L15" };
    const Case = struct { g: usize, deg: f32, wrecked: []const usize };
    for ([_]Case{
        .{ .g = 3, .deg = 30, .wrecked = &.{ 1, 5 } },
        .{ .g = 3, .deg = 0, .wrecked = &.{4} },
        .{ .g = 4, .deg = 0, .wrecked = &.{ 0, 5, 10, 15 } },
    }) |case| {
        const img = try labelSheet(case.g, 3, 3, case.deg, case.wrecked, &names);
        var out: [16]Found = undefined;
        const got = try scanAll(img, &EdgeScene.scratch, &out, .{});
        var want: u64 = (@as(u64, 1) << @intCast(case.g * case.g)) - 1;
        for (case.wrecked) |w| want &= ~(@as(u64, 1) << @intCast(w));
        try t.expectEqual(want, try textMask(got.found, &names));
    }
}

// ── pixel noise (2026-12-14) ────────────────────────────────────────────────

/// A clean render (0 and 255) as a sensor gives it: the paint at `dark` and `light`, uniform noise
/// of +-`amp` on every pixel.
fn addNoise(img: Image, pixels: []u8, dark: i32, light: i32, amp: i32, seed: u64) void {
    var prng = std.Random.DefaultPrng.init(seed);
    const r = prng.random();
    for (0..img.height) |y| for (pixels[y * img.stride ..][0..img.width]) |*p| {
        const v = dark + @divTrunc(@as(i32, p.*) * (light - dark), 255) + r.intRangeAtMost(i32, -amp, amp);
        p.* = @intCast(std.math.clamp(v, 0, 255));
    };
}

test "noisy symbols read with the painted grid: tilted, turned, at two contrasts" {
    const t = std.testing;
    for ([_]struct { u6, u32, f32, i32, i32, i32 }{
        // version, scale, tilt, dark, light, noise. Before, none of these read but the last.
        .{ 1, 8, 0, 60, 190, 60 },
        .{ 6, 8, 30, 60, 190, 45 },
        .{ 6, 8, 40, 0, 255, 90 },
        .{ 10, 6, 20, 60, 190, 30 },
        .{ 3, 6, 0, 0, 255, 0 },
    }, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var m: qr.Matrix = undefined;
        try qr.encode(&m, "NOISE", .{ .ecc = .quartile, .version = case[0] });
        var side: u32 = 0;
        const img = renderProjective(&m, case[1], case[2], true, &EdgeScene.pixels, &side);
        addNoise(img, &EdgeScene.pixels, case[3], case[4], case[5], i + 1);
        const found = try scan(img, &EdgeScene.scratch);
        try t.expectEqual(m.size, found.matrix.size);
        // At most the few modules Reed-Solomon repairs; a wrong threshold flips hundreds.
        try t.expect(gridDiff(&m, &found.matrix) <= 2);
    }
}

/// A frame of 600x500 with symbols at given places, light ground.
fn noisyScene(symbols: []const struct { text: []const u8, x: usize, y: usize }, amp: i32, seed: u64) !Image {
    const w = 600;
    const h = 500;
    @memset(EdgeScene.pixels[0 .. w * h], 255);
    for (symbols) |s| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, s.text, .{ .ecc = .quartile, .version = 2 });
        var tile: [200 * 200]u8 = undefined;
        const one = render(&m, 5, &tile);
        blit(&EdgeScene.pixels, w, one, s.x, s.y);
    }
    const img: Image = .{ .luma = EdgeScene.pixels[0 .. w * h], .width = w, .height = h, .stride = w };
    addNoise(img, &EdgeScene.pixels, 60, 190, amp, seed);
    return img;
}

test "a small symbol in a large noisy frame reads: mild noise makes no threshold of its own on plain paper" {
    // +-15 on a contrast of 130: an ordinary indoor frame. The paper's blocks have a range of 30,
    // over `min_contrast`.
    const t = std.testing;
    for ([_]i32{ 15, 30, 60 }) |amp| {
        errdefer std.debug.print("noise {d}\n", .{amp});
        const img = try noisyScene(&.{.{ .text = "SMALL", .x = 330, .y = 250 }}, amp, 7);
        var found = try scan(img, &EdgeScene.scratch);
        var buf: [32]u8 = undefined;
        try t.expectEqualStrings("SMALL", try qr.decode(&found.matrix, &buf));
    }
}

test "scanAll and scanAny on noisy frames: both symbols, and the light-on-dark and mirrored ones" {
    const t = std.testing;
    const img = try noisyScene(&.{ .{ .text = "LEFT", .x = 20, .y = 30 }, .{ .text = "RIGHT", .x = 340, .y = 260 } }, 40, 3);
    var out: [4]Found = undefined;
    const all = try scanAll(img, &EdgeScene.scratch, &out, .{});
    try t.expectEqual(Transform.none, all.transform);
    try t.expectEqual(@as(usize, 2), all.found.len);

    const one = try noisyScene(&.{.{ .text = "FLIPPED", .x = 200, .y = 150 }}, 40, 4);
    for ([_]Transform{ .inverted, .inverted_mirrored, .mirrored }) |want| {
        // In place, one step further each time: inverted, then mirrored too, then inverted back.
        if (want == .inverted_mirrored) {
            for (0..one.height) |y| std.mem.reverse(u8, EdgeScene.pixels[y * one.stride ..][0..one.width]);
        } else for (EdgeScene.pixels[0..one.luma.len]) |*p| {
            p.* = 255 - p.*;
        }
        var got = try scanAny(one, &EdgeScene.scratch, .{});
        try t.expectEqual(want, got.transform);
        var buf: [32]u8 = undefined;
        try t.expectEqualStrings("FLIPPED", try qr.decode(&got.found.matrix, &buf));
        const many = try scanAll(one, &EdgeScene.scratch, &out, .{});
        try t.expectEqual(want, many.transform);
        try t.expectEqual(@as(usize, 1), many.found.len);
    }
}

test "a noisy frame with black bars, or a saturated sky, is still taken for noisy" {
    // The bars are a quarter of the frame and have no noise, so the quietest tenth of the blocks is
    // quiet and only the share of weak blocks shows the noise.
    const t = std.testing;
    const img = try noisyScene(&.{.{ .text = "BARS", .x = 200, .y = 160 }}, 20, 5);
    @memset(EdgeScene.pixels[0 .. 64 * 600], 0);
    @memset(EdgeScene.pixels[(500 - 60) * 600 .. 500 * 600], 0);
    var ws = Workspace.carve(img, &EdgeScene.scratch);
    var ranges: Ranges = undefined;
    _ = measure(img, ws.means, &ranges);
    try t.expectEqual(@as(u32, 0), quantile(&ranges, 0, 63 * 75 / 10));
    try t.expect(isNoisy(&ranges));
    var views: Views = .{ .img = img };
    try t.expect(views.next(&ws));
    try t.expect(scanBits(&ws).readable);
}

test "isNoisy: the quietest tenth at the limit, and more than half of the live blocks weak" {
    const t = std.testing;
    var r: Ranges = @splat(0);
    // 100 blocks, the quietest tenth is the first 10: what counts is the 11th.
    r[0] = 10;
    r[noisy_range] = 90;
    try t.expect(isNoisy(&r));
    r[0] = 11;
    r[noisy_range] = 0;
    r[200] = 89;
    try t.expect(!isNoisy(&r));
    r = @splat(0);
    r[noisy_range - 1] = 100;
    try t.expect(!isNoisy(&r));

    // Half of the blocks flat, so the first sign says no. Weak is under half the strongest (200).
    r = @splat(0);
    r[0] = 100;
    r[99] = 51;
    r[200] = 49;
    try t.expect(isNoisy(&r));
    r[99] = 50;
    r[200] = 50; // exactly half
    try t.expect(!isNoisy(&r));
    r[99] = 0;
    r[100] = 51; // exactly half the strongest is not weak
    r[200] = 49;
    try t.expect(!isNoisy(&r));
    // Blocks under `noisy_range` are neither live nor weak.
    r[100] = 0;
    r[noisy_range - 1] = 60;
    try t.expect(!isNoisy(&r));
    // A frame that is one colour.
    r = @splat(0);
    r[0] = 10;
    try t.expect(!isNoisy(&r));
}

test "edgeLimit: two and a half times the noise, at least min_contrast" {
    const t = std.testing;
    var r: Ranges = @splat(0);
    r[0] = 500; // saturated: no word about the noise
    r[3] = 500; // rounding, the same
    r[40] = 90;
    r[200] = 10;
    try t.expectEqual(@as(u32, 100), edgeLimit(&r));
    r[40] = 0;
    r[4] = 90; // 2.5 x 4 is under the fixed contrast
    try t.expectEqual(@as(u32, min_contrast), edgeLimit(&r));
    // The noise is the quietest tenth, not the quietest block.
    r = @splat(0);
    r[10] = 11;
    r[60] = 90;
    r[255] = 1;
    try t.expectEqual(@as(u32, 25), edgeLimit(&r)); // 102 blocks: the 11th quietest counts
    r[10] = 10;
    r[60] = 91;
    try t.expectEqual(@as(u32, 150), edgeLimit(&r));
    try t.expectEqual(@as(u32, min_contrast), edgeLimit(&@as(Ranges, @splat(0))));
}

/// Pixel (x, y) smoothed, through the block row that holds it.
fn smoothAt(img: Image, x: u32, y: u32) u8 {
    var buf: [8]u8 = undefined;
    const x0 = x & ~@as(u32, 7);
    return blockRow(img, x0, @min(8, img.width - x0), y, .smooth, &buf)[x - x0];
}

test "blockRow: the 3x3 mean, rounded down, edge pixels counted again at the border, stride respected" {
    const t = std.testing;
    // Widths that end a block short, exactly at its end and one past it; the padding would show.
    var prng = std.Random.DefaultPrng.init(2);
    for ([_]u32{ 3, 8, 9, 16, 17, 23, 24, 25, 26 }) |w| for ([_]u32{ 1, 2, 5 }) |h| {
        const stride = w + 3;
        var luma: [29 * 5]u8 = undefined;
        for (&luma, 0..) |*p, i| p.* = if (i % stride >= w) 255 else prng.random().uintAtMost(u8, 120);
        const img: Image = .{ .luma = luma[0 .. stride * h], .width = w, .height = h, .stride = stride };
        for (0..h) |y| for (0..w) |x| {
            var sum: u32 = 0;
            for ([3]usize{ y -| 1, y, @min(y + 1, h - 1) }) |yy| for ([3]usize{ x -| 1, x, @min(x + 1, w - 1) }) |xx| {
                sum += luma[yy * stride + xx];
            };
            try t.expectEqual(sum / 9, smoothAt(img, @intCast(x), @intCast(y)));
            var buf: [8]u8 = undefined;
            const x0 = x & ~@as(usize, 7);
            const plain = blockRow(img, @intCast(x0), @intCast(@min(8, w - x0)), @intCast(y), .plain, &buf);
            try t.expectEqual(luma[y * stride + x], plain[x - x0]);
        };
    };
    const white: Image = .{ .luma = &@as([30 * 3]u8, @splat(255)), .width = 30, .height = 3, .stride = 30 };
    for (0..30) |x| try t.expectEqual(@as(u8, 255), smoothAt(white, @intCast(x), 1));
}

test "binarizeSmoothed: the middle of a block's range is its threshold, and a frame of noise alone is one colour" {
    const t = std.testing;
    const side = 64;
    var pixels: [side * side]u8 = undefined;
    const img: Image = .{ .luma = &pixels, .width = side, .height = side, .stride = side };
    var scratch: [scratchSize(side, side)]u8 = undefined;
    var ws = Workspace.carve(img, &scratch);

    // A dark line two pixels wide on light ground through the blocks on the left: the mean of a block leans to
    // the light side (about 168), the middle does not (smoothed, the line is 93 at its darkest
    // pixels: (200 + 93) / 2 = 146). A grey between the two is light by the one and dark by the other.
    // On the right the paper only, with faint stripes for noise: what an edge is measured against.
    for (&pixels, 0..) |*p, i| p.* = if (i % side >= 40) @as(u8, if (i % 8 < 4) 200 else 212) else if (i % 8 == 3 or i % 8 == 4) 40 else 200;
    for (40..43) |y| for (16..19) |x| {
        pixels[y * side + x] = 160;
    };
    binarizeSmoothed(img, &ws.bits, ws.means);
    try t.expectEqual(@as(u8, 146), ws.means[0]);
    try t.expect(ws.bits.get(3, 10) and ws.bits.get(4, 10));
    try t.expect(!ws.bits.get(0, 10) and !ws.bits.get(7, 10));
    try t.expectEqual(@as(u8, 160), smoothAt(img, 17, 41));
    try t.expect(!ws.bits.get(17, 41));

    // Paper and noise, bright and in the dark: no block is an edge, and every pixel is light.
    var prng = std.Random.DefaultPrng.init(1);
    for ([_]u8{ 180, 0, 98 }) |ground| {
        for (&pixels) |*p| p.* = ground + prng.random().uintAtMost(u8, 60);
        binarizeSmoothed(img, &ws.bits, ws.means);
        for (ws.means) |v| try t.expectEqual(@as(u8, 0), v);
        for (0..side) |y| for (0..side) |x| try t.expect(!ws.bits.get(@intCast(x), @intCast(y)));
    }
}

test "Views: a clean frame has the plain bitmap only, a noisy one the smoothed and then the plain" {
    const t = std.testing;
    const n = comptime bitmapBytes(600, 500);
    var want: [n]u8 = undefined;
    for ([_]i32{ 0, 20 }) |amp| {
        const img = try noisyScene(&.{.{ .text = "VIEWS", .x = 100, .y = 100 }}, amp, 6);
        var ws = Workspace.carve(img, &EdgeScene.scratch);
        var views: Views = .{ .img = img };
        if (amp != 0) {
            binarizeSmoothed(img, &ws.bits, ws.means);
            @memcpy(&want, ws.bits.bits);
            try t.expect(views.next(&ws));
            try t.expectEqualSlices(u8, &want, ws.bits.bits);
            ws.bits.invert(); // what `scanAny` leaves behind
        }
        var views_plain: Views = views;
        binarize(img, &ws.bits, ws.means);
        @memcpy(&want, ws.bits.bits);
        @memset(ws.bits.bits, 0xaa);
        try t.expect(views_plain.next(&ws));
        try t.expectEqualSlices(u8, &want, ws.bits.bits);
        try t.expect(!views_plain.next(&ws));
    }
}

test "fuzz driver: QRSCAN_FUZZ (noisy)" {
    try fz.fuzz_driver.run(fuzzNoisy, .{ .prefix = "QRSCAN_FUZZ", .name = "qrscan-noisy", .scale = 40 });
}

test "fuzz harness: noisy, 60 seeds, reaches every outcome" {
    try NoisyMark.reach(fuzzNoisy, "qrscan-noisy", 60);
}

fn fuzzNoisySmith(_: void, smith: *std.testing.Smith) !void {
    var script: [1024]u8 = undefined;
    var src: testkit.fuzz.ScriptSource = .init(script[0..smith.slice(&script)]);
    try fuzzNoisy(testkit.fuzz.ScriptSource, &src, std.testing.allocator);
}
test "fuzz: noisy, exploration" {
    try std.testing.fuzz({}, fuzzNoisySmith, .{});
}

const NoisyMark = fz.Marker(enum { smoothed, plain, read, not_read, upside });

/// A turned symbol under noise of any strength, at any contrast, in a frame with or without a flat
/// area. Whatever is read is the text. With the noise at most a third of the contrast it must read.
fn fuzzNoisy(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "NOISY", .{ .ecc = .quartile, .version = @intCast(1 + src.index(6)) });
    var pixels: [530 * 530]u8 = undefined; // version 6 at 7 pixels is 514 wide
    var side: u32 = 0;
    const strong = src.value(bool);
    const scale: u32 = src.valueRangeAtMost(u8, if (strong) 3 else 5, 7);
    const img = renderRotated(&m, scale, @floatFromInt(src.valueRangeAtMost(u8, 0, 90)), &pixels, &side);
    const contrast: i32 = src.valueRangeAtMost(u8, 60, 255);
    const dark: i32 = @intCast(src.index(@intCast(256 - contrast)));
    const amp: i32 = if (strong) src.valueRangeAtMost(u8, 0, 200) else @intCast(src.index(@intCast(@divTrunc(contrast, 3) + 1)));
    const inverted = src.value(bool);
    if (inverted) NoisyMark.mark(.upside);
    addNoise(img, &pixels, if (inverted) dark + contrast else dark, if (inverted) dark else dark + contrast, amp, src.value(u32));

    var scratch: [scratchSize(530, 530)]u8 = undefined;
    const ws = Workspace.carve(img, &scratch);
    var ranges: Ranges = undefined;
    _ = measure(img, ws.means, &ranges);
    if (isNoisy(&ranges)) NoisyMark.mark(.smoothed) else NoisyMark.mark(.plain);

    var out: [64]u8 = undefined;
    const text: ?[]const u8 = if (scanAny(img, &scratch, .{})) |got| blk: {
        var fm = got.found.matrix;
        break :blk qr.decode(&fm, &out) catch null;
    } else |_| null;
    if (text) |got| {
        if (!std.mem.eql(u8, got, "NOISY")) return error.NoisySymbolDecodedToOtherText;
        NoisyMark.mark(.read);
    } else {
        if (!strong) return error.ReadableSymbolNotRead;
        NoisyMark.mark(.not_read);
    }
}

// ── pixel noise: guards pinned by the 2026-12-14 delta mutation run ─────────

/// A version 2 symbol at 5 pixels a module beside a version 5 one at 2, under noise of +-`amp`.
fn bigAndTinyScene(amp: i32, seed: u64) !Image {
    const w = 600;
    const h = 500;
    @memset(EdgeScene.pixels[0 .. w * h], 255);
    for ([_]struct { []const u8, u6, u32, usize, usize }{ .{ "BIG", 2, 5, 20, 30 }, .{ "TINY", 5, 2, 360, 280 } }) |s| {
        var m: qr.Matrix = undefined;
        try qr.encode(&m, s[0], .{ .ecc = .quartile, .version = s[1] });
        var tile: [200 * 200]u8 = undefined;
        blit(&EdgeScene.pixels, w, render(&m, s[2], &tile), s[3], s[4]);
    }
    const img: Image = .{ .luma = EdgeScene.pixels[0 .. w * h], .width = w, .height = h, .stride = w };
    addNoise(img, &EdgeScene.pixels, 60, 190, amp, seed);
    return img;
}

test "scanAll on a noisy frame adds what only the second bitmap reads, under the first one's transform" {
    const t = std.testing;
    const img = try bigAndTinyScene(10, 1);
    var out: [4]Found = undefined;
    for ([_]Transform{ .none, .inverted, .inverted_mirrored, .mirrored }) |want| {
        errdefer std.debug.print("{t}\n", .{want});
        // In place, one step further each time.
        switch (want) {
            .none => {},
            .inverted_mirrored => for (0..img.height) |y| std.mem.reverse(u8, EdgeScene.pixels[y * img.stride ..][0..img.width]),
            .inverted, .mirrored => for (EdgeScene.pixels[0..img.luma.len]) |*p| {
                p.* = 255 - p.*;
            },
        }
        // The smoothed bitmap alone gives BIG: TINY's modules are welded together there.
        var ws = Workspace.carve(img, &EdgeScene.scratch);
        var views: Views = .{ .img = img };
        try t.expect(views.next(&ws));
        ws.bits.apply(want);
        var alone: FoundSet = .{ .out = &out };
        scanBitsMany(&ws, &alone);
        try t.expectEqual(@as(usize, 1), alone.n);

        const all = try scanAll(img, &EdgeScene.scratch, &out, .{});
        try t.expectEqual(want, all.transform);
        try t.expectEqual(@as(usize, 2), all.found.len); // and BIG is not there twice
        var buf: [32]u8 = undefined;
        try t.expectEqualStrings("BIG", try qr.decode(&all.found[0].matrix, &buf));
        try t.expectEqualStrings("TINY", try qr.decode(&all.found[1].matrix, &buf));

        // Room for one: the first.
        const first = try scanAll(img, &EdgeScene.scratch, out[0..1], .{});
        try t.expectEqual(@as(usize, 1), first.found.len);
        try t.expectEqualStrings("BIG", try qr.decode(&first.found[0].matrix, &buf));
    }
}

/// A version `ver` symbol of "PROBE" at `scale` pixels a module in a light 600x500 frame,
/// painted 60 / 190 with +-`amp` uniform noise.
fn smallNoisyScene(ver: u6, scale: u32, amp: i32, seed: u64) !Image {
    const w = 600;
    const h = 500;
    @memset(EdgeScene.pixels[0 .. w * h], 255);
    var m: qr.Matrix = undefined;
    try qr.encode(&m, "PROBE", .{ .ecc = .quartile, .version = ver });
    var tile: [200 * 200]u8 = undefined;
    const one = render(&m, scale, &tile);
    blit(&EdgeScene.pixels, w, one, 200, 150);
    const img: Image = .{ .luma = EdgeScene.pixels[0 .. w * h], .width = w, .height = h, .stride = w };
    addNoise(img, &EdgeScene.pixels, 60, 190, amp, seed);
    return img;
}

/// What each of the two bitmaps of a noisy frame gives, looked at one at a time.
fn bothViews(img: Image) !struct { first: Attempt, second: Attempt } {
    var ws = Workspace.carve(img, &EdgeScene.scratch);
    var ranges: Ranges = undefined;
    _ = measure(img, ws.means, &ranges);
    try std.testing.expect(isNoisy(&ranges));
    var views: Views = .{ .img = img };
    try std.testing.expect(views.next(&ws));
    const first = scanBits(&ws);
    try std.testing.expect(views.next(&ws));
    return .{ .first = first, .second = scanBits(&ws) };
}

test "noisy path: the second bitmap is tried when the smoothed one has no symbol, or one that cannot be read" {
    // Modules of 2 pixels are welded together by the 3x3 mean; the plain bitmap still reads them.
    const t = std.testing;
    var buf: [32]u8 = undefined;
    var out: [4]Found = undefined;

    // The smoothed bitmap has no symbol at all.
    const none = try smallNoisyScene(5, 2, 30, 4);
    const v = try bothViews(none);
    try t.expect(v.first.found == null and v.second.readable);
    var any = try scanAny(none, &EdgeScene.scratch, .{});
    try t.expectEqual(Transform.none, any.transform);
    try t.expectEqualStrings("PROBE", try qr.decode(&any.found.matrix, &buf));
    const all = try scanAll(none, &EdgeScene.scratch, &out, .{});
    try t.expectEqual(@as(usize, 1), all.found.len);
    try t.expectEqualStrings("PROBE", try qr.decode(&all.found[0].matrix, &buf));
    var one = try scan(none, &EdgeScene.scratch);
    try t.expectEqualStrings("PROBE", try qr.decode(&one.matrix, &buf));

    // The smoothed bitmap has a grid that does not decode: it must not stop the search.
    const bad = try smallNoisyScene(5, 2, 22, 1);
    const w = try bothViews(bad);
    try t.expect(w.first.found != null and !w.first.readable and w.second.readable);
    any = try scanAny(bad, &EdgeScene.scratch, .{});
    try t.expectEqualStrings("PROBE", try qr.decode(&any.found.matrix, &buf));
    one = try scan(bad, &EdgeScene.scratch);
    try t.expectEqualStrings("PROBE", try qr.decode(&one.matrix, &buf));
}

test "noisy path: when neither bitmap reads, the grid of the last one is what is returned" {
    // Version 1 at 2 pixels a module under noise: both bitmaps give a grid, and the grids differ.
    const t = std.testing;
    const img = try smallNoisyScene(1, 2, 38, 1);
    const v = try bothViews(img);
    try t.expect(v.first.found != null and v.second.found != null);
    try t.expect(!v.first.readable and !v.second.readable);
    try t.expect(gridDiff(&v.first.found.?.matrix, &v.second.found.?.matrix) > 100);
    const one = try scan(img, &EdgeScene.scratch);
    try t.expectEqual(@as(u32, 0), gridDiff(&one.matrix, &v.second.found.?.matrix));
    const any = try scanAny(img, &EdgeScene.scratch, .{ .try_inverted = false, .try_mirrored = false });
    try t.expectEqual(Transform.none, any.transform);
    try t.expectEqual(@as(u32, 0), gridDiff(&any.found.matrix, &v.second.found.?.matrix));
    const any_all = try scanAny(img, &EdgeScene.scratch, .{});
    try t.expectEqual(@as(u32, 0), gridDiff(&any_all.found.matrix, &v.second.found.?.matrix));
}

test "noisy path: highest is the last non-empty range, 0 for an empty list" {
    const t = std.testing;
    var r: Ranges = @splat(0);
    try t.expectEqual(@as(u32, 0), highest(&r));
    r[0] = 3; // a block with no range is not "1"
    try t.expectEqual(@as(u32, 0), highest(&r));
    r[1] = 1;
    try t.expectEqual(@as(u32, 1), highest(&r));
    r[254] = 2;
    try t.expectEqual(@as(u32, 254), highest(&r));
    r[255] = 1; // the whole scale is searched
    try t.expectEqual(@as(u32, 255), highest(&r));
}

test "noisy path: isNoisy and the edge scale at the literal numbers" {
    const t = std.testing;
    var r: Ranges = @splat(0);
    r[15] = 100;
    try t.expect(!isNoisy(&r)); // a range of 15 is not noise
    r[15] = 0;
    r[16] = 100;
    try t.expect(isNoisy(&r)); // 16 is
    // 90 blocks at range 40 and 10 at 200: the quietest tenth is at 40, so the limit is 2.5 x 40 = 100.
    r = @splat(0);
    r[40] = 90;
    r[200] = 10;
    try t.expectEqual(@as(u32, 100), edgeLimit(&r));
    // The rank counts every block from `still` up, and only those: 105 live blocks, rank 10.
    r = @splat(0);
    r[4] = 10;
    r[40] = 95;
    try t.expectEqual(@as(u32, 100), edgeLimit(&r));
    // Blocks at range 4 are the noise when they are the quietest tenth, and the search starts at them.
    r = @splat(0);
    r[4] = 50;
    r[40] = 50;
    try t.expectEqual(@as(u32, min_contrast), edgeLimit(&r));
}

test "noisy path: blockOf sees all 8 rows and columns, the true extremes, and divides by the real area" {
    const t = std.testing;
    var a: [16 * 16]u8 = @splat(200);
    a[7 * 16 + 3] = 0; // the last row of block (0, 0)
    const ia: Image = .{ .luma = &a, .width = 16, .height = 16, .stride = 16 };
    const b0 = blockOf(ia, 0, 0, .plain);
    try t.expectEqual(@as(u8, 0), b0.lo);
    try t.expectEqual(@as(u8, 200), b0.hi);
    try t.expectEqual(@as(u8, 196), b0.mean); // 63 * 200 / 64
    const b1 = blockOf(ia, 1, 1, .plain);
    try t.expectEqual(Block{ .lo = 200, .hi = 200, .mean = 200 }, b1);

    const white: [16 * 16]u8 = @splat(255);
    try t.expectEqual(Block{ .lo = 255, .hi = 255, .mean = 255 }, blockOf(.{ .luma = &white, .width = 16, .height = 16, .stride = 16 }, 0, 0, .plain));
    const black: [16 * 16]u8 = @splat(0);
    try t.expectEqual(Block{ .lo = 0, .hi = 0, .mean = 0 }, blockOf(.{ .luma = &black, .width = 16, .height = 16, .stride = 16 }, 1, 1, .plain));

    // The block at the corner of a 21x21 frame is 5x5.
    const grey: [21 * 21]u8 = @splat(100);
    try t.expectEqual(Block{ .lo = 100, .hi = 100, .mean = 100 }, blockOf(.{ .luma = &grey, .width = 21, .height = 21, .stride = 21 }, 2, 2, .plain));
}

test "noisy path: measure keeps the mean of the blocks with an edge only, and the global one is their average" {
    const t = std.testing;
    var px: [24 * 24]u8 = @splat(90);
    // Left half of the block at (bx, by) at `l`, right half at `r`.
    const paint = struct {
        fn f(p: *[24 * 24]u8, bx: usize, by: usize, l: u8, r: u8) void {
            for (0..8) |y| for (0..8) |x| {
                p[(by * 8 + y) * 24 + bx * 8 + x] = if (x < 4) l else r;
            };
        }
    }.f;
    paint(&px, 0, 0, 50, 150); // range 100, mean 100
    paint(&px, 1, 0, 80, 104); // range 24 = min_contrast, mean 92
    paint(&px, 2, 2, 30, 70); // range 40, mean 50
    const img: Image = .{ .luma = &px, .width = 24, .height = 24, .stride = 24 };
    var means: [9]u8 = undefined;
    var ranges: Ranges = @splat(77); // not cleared by the caller
    const global = measure(img, &means, &ranges);
    try t.expectEqualSlices(u8, &.{ 100, 92, 0, 0, 0, 0, 0, 0, 50 }, &means);
    try t.expectEqual(@as(u8, 80), global); // (100 + 92 + 50) / 3
    try t.expectEqual(@as(u32, 6), ranges[0]);
    try t.expectEqual(@as(u32, 1), ranges[100]);
    try t.expectEqual(@as(u32, 1), ranges[24]);
    try t.expectEqual(@as(u32, 1), ranges[40]);

    // One edge: it is the average. None: 128.
    paint(&px, 1, 0, 90, 90);
    paint(&px, 2, 2, 90, 90);
    try t.expectEqual(@as(u8, 100), measure(img, &means, &ranges));
    paint(&px, 0, 0, 90, 90);
    try t.expectEqual(@as(u8, 128), measure(img, &means, &ranges));
}

test "noisy path: threshold looks two blocks out in every direction and averages what it finds" {
    const t = std.testing;
    const side = 40; // 5x5 blocks
    var px: [side * side]u8 = @splat(90);
    const img: Image = .{ .luma = &px, .width = side, .height = side, .stride = side };
    var bits: [bitmapBytes(side, side)]u8 = undefined;
    var bm: Bitmap = .{ .bits = &bits, .width = side, .height = side };
    var means: [25]u8 = undefined;
    // The pixel at (20, 20), in block (2, 2), is 90; the global limit is 50, so it is light unless
    // an edge block within 2 gives it the limit 100.
    for ([_][2]usize{ .{ 4, 2 }, .{ 0, 2 }, .{ 2, 4 }, .{ 2, 0 }, .{ 3, 3 }, .{ 0, 0 }, .{ 4, 4 } }) |at| {
        @memset(&means, 0);
        means[at[1] * 5 + at[0]] = 100;
        threshold(img, &bm, &means, 50, .plain);
        try t.expect(bm.get(20, 20));
    }
    // A single edge block makes the limit; no edge block leaves the global one.
    @memset(&means, 0);
    threshold(img, &bm, &means, 50, .plain);
    try t.expect(!bm.get(20, 20));
    // Two of them: the limit is their average, 80; the pixel is under it at 79 and not at 80.
    means[2 * 5 + 1] = 60;
    means[2 * 5 + 3] = 100;
    px[20 * side + 20] = 79;
    threshold(img, &bm, &means, 50, .plain);
    try t.expect(bm.get(20, 20));
    px[20 * side + 20] = 80;
    threshold(img, &bm, &means, 50, .plain);
    try t.expect(!bm.get(20, 20));
}

test "noisy path: binarizeSmoothed per block: its own middle, the edge at exactly the limit, the global limit, smoothed pixels" {
    const t = std.testing;
    const side = 64;
    var px: [side * side]u8 = undefined;
    // Five blocks of line across the left, each line a different grey (the last one so that its range
    // is exactly the limit, 30); on the right paper that is neither dark nor light, with noise.
    for (0..side) |y| for (0..side) |x| {
        const c = x / 8;
        const v: u8 = if (c == 4) 155 else @intCast(40 + 10 * c);
        px[y * side + x] = if (x >= 40)
            (if (x % 8 < 4) 140 else 152)
        else if (x % 8 == 3 or x % 8 == 4) v else 200;
    };
    px[20 * side + 14] = 0; // a speck on paper, in the block with a line: the mean of its 3x3 is 177
    const img: Image = .{ .luma = &px, .width = side, .height = side, .stride = side };
    var scratch: [scratchSize(side, side)]u8 = undefined;
    var ws = Workspace.carve(img, &scratch);
    binarizeSmoothed(img, &ws.bits, ws.means);
    // The middle of the range of each: (lowest smoothed line + 200) / 2, the lowest being
    // (200 + 2 v) / 3 of the line pixels' own 3x3.
    const middles = [_]u8{ 146, 150, 153, 156, 185, 0, 0, 0 };
    for (0..8) |by| for (0..8) |bx| try t.expectEqual(middles[bx], ws.means[by * 8 + bx]);
    // The paper on the right has no edge within two blocks of the last column: its limit is the
    // average of the middles, (146 + 150 + 153 + 156 + 185) / 5 = 158, over its 140..152.
    try t.expect(ws.bits.get(60, 30) and ws.bits.get(57, 30));
    // The speck is light by its smoothed 177 (the block's limit is about 151), and would be dark by its own 0.
    try t.expect(!ws.bits.get(14, 20));
    try t.expect(ws.bits.get(11, 10) and ws.bits.get(12, 10) and !ws.bits.get(14, 10));
}

test "sweep: labelling a row does not compare every run with every run of the row above" {
    const n = 1000;
    var prev: [n]Run = undefined;
    var cur: [n]Run = undefined;
    for (&prev, &cur, 0..) |*p, *c, i| {
        const x: u32 = @intCast(4 * i);
        p.* = .{ .x0 = x, .x1 = x + 1, .label = 0 };
        c.* = p.*;
    }
    var labels: Labels = .{};
    labelRow(&labels, &.{}, &prev);
    label_probes = 0;
    labelRow(&labels, &prev, &cur);
    for (prev, cur) |p, c| try std.testing.expectEqual(p.label, c.label);
    try std.testing.expect(label_probes <= 4 * n);
}

test "sweep: the column walk of a finder candidate stops where the candidate is already refused" {
    const height = 4096;
    var mem: [height / 8]u8 = @splat(0xff);
    const bits: Bitmap = .{ .bits = &mem, .width = 1, .height = height };
    var out: [max_candidates]Finder = undefined;
    bit_reads = 0;
    const n = consider(&bits, &out, 0, .{ 2, 2, 6, 2, 2 }, 0, 0.5, height / 2, true);
    try std.testing.expectEqual(@as(usize, 0), n);
    try std.testing.expect(bit_reads <= 100);
}

test "sweep: an alignment candidate's outer runs are not walked to the edge of the image" {
    const width = 4096;
    var mem: [width / 8]u8 = @splat(0);
    var bits: Bitmap = .{ .bits = &mem, .width = width, .height = 1 };
    // A lone dark run in a long light row: refused by the light run beside it.
    for (2000..2004) |x| bits.set(@intCast(x), 0, true);
    bit_reads = 0;
    try std.testing.expectEqual(@as(?f32, null), alignmentRun(&bits, 2001, 0, .horizontal, 4));
    try std.testing.expect(bit_reads <= 100);
    // A whole pattern whose outer dark runs reach both edges: still found, without walking them.
    for (0..width) |x| bits.set(@intCast(x), 0, true);
    for (1996..2000) |x| bits.set(@intCast(x), 0, false);
    for (2004..2008) |x| bits.set(@intCast(x), 0, false);
    bit_reads = 0;
    try std.testing.expectEqual(@as(?f32, 2002), alignmentRun(&bits, 2001, 0, .horizontal, 4));
    try std.testing.expect(bit_reads <= 100);
}

test "sweep: each of the six column walks stops at its bound, and a column at the bound still reads" {
    const height = 4096;
    const column = struct {
        // Light and dark runs in turn downwards from `top`, the first one dark; light elsewhere.
        fn paint(mem: *[height / 8]u8, top: usize, runs: []const u32) Bitmap {
            var bits: Bitmap = .{ .bits = mem, .width = 1, .height = height };
            @memset(mem, 0);
            var y = top;
            for (runs, 0..) |len, i| {
                for (y..y + len) |at| bits.set(0, @intCast(at), i % 2 == 0);
                y += len;
            }
            return bits;
        }
    };
    var mem: [height / 8]u8 = undefined;
    const cy = 2000;
    // One run of 1500 pixels at a time, seen from row `cy`: the centre upwards and downwards, then
    // the light and the dark run above and below.
    const long = [_]struct { usize, [5]u32 }{
        .{ cy - 1500, .{ 2, 2, 1501, 2, 2 } },
        .{ cy - 4, .{ 2, 2, 1500, 2, 2 } },
        .{ cy - 1502, .{ 2, 1500, 4, 2, 2 } },
        .{ cy - 1504, .{ 1500, 2, 4, 2, 2 } },
        .{ cy - 5, .{ 2, 2, 4, 1500, 2 } },
        .{ cy - 5, .{ 2, 2, 4, 2, 1500 } },
    };
    for (long, 0..) |case, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const bits = column.paint(&mem, case[0], &case[1]);
        bit_reads = 0;
        _ = confirmVertical(&bits, 0, cy, 2);
        try std.testing.expect(bit_reads <= 100);
    }
    // A row unit of 2 and a column unit of 4: one outer band of 6 = 3 row units, or a centre of
    // 18 = 9 row units, is the most `consider` takes.
    for ([_][5]u32{ .{ 6, 4, 12, 4, 2 }, .{ 4, 6, 12, 2, 4 }, .{ 4, 2, 12, 6, 4 }, .{ 2, 4, 12, 4, 6 }, .{ 2, 2, 18, 4, 2 }, .{ 2, 4, 18, 2, 2 } }) |runs| {
        const top = cy - runs[0] - runs[1] - 1;
        const bits = column.paint(&mem, top, &runs);
        const got = confirmVertical(&bits, 0, cy, 2) orelse return error.TestExpectedEqual;
        try std.testing.expectEqual(@as(f32, 4), got.unit);
    }
}

test "sweep: the light run after a good side is bounded too" {
    const width = 4096;
    var mem: [width / 8]u8 = @splat(0);
    var bits: Bitmap = .{ .bits = &mem, .width = width, .height = 1 };
    for (1992..1996) |x| bits.set(@intCast(x), 0, true);
    for (2000..2004) |x| bits.set(@intCast(x), 0, true);
    bit_reads = 0;
    try std.testing.expectEqual(@as(?f32, null), alignmentRun(&bits, 2001, 0, .horizontal, 4));
    try std.testing.expect(bit_reads <= 100);
}

test "sweep: runs that touch only at a corner keep one label, either way round" {
    var labels: Labels = .{};
    var prev = [_]Run{ .{ .x0 = 0, .x1 = 1, .label = 0 }, .{ .x0 = 10, .x1 = 11, .label = 0 } };
    var cur = [_]Run{ .{ .x0 = 2, .x1 = 3, .label = 0 }, .{ .x0 = 8, .x1 = 9, .label = 0 } };
    labelRow(&labels, &.{}, &prev);
    labelRow(&labels, &prev, &cur);
    try std.testing.expectEqual(prev[0].label, cur[0].label);
    try std.testing.expectEqual(prev[1].label, cur[1].label);
}
