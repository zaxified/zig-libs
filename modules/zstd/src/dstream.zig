// SPDX-License-Identifier: BSD-3-Clause AND MIT (port of libzstd 1.6.0 -- see ../NOTICE)
//! Streaming decompression: `ZSTD_decompressStream` over buffered input and
//! output, and a `std.Io.Reader` on top of it.
//!
//! Port of the streaming half of lib/decompress/zstd_decompress.c
//! (v1.6.0). Input is taken in whatever pieces the caller has; a frame
//! header or block that arrives split is gathered in an input buffer of one
//! block. Output goes through a window-sized ring (`ZSTD_decodingBufferSize`:
//! the window plus two blocks) unless the caller promises a stable output
//! buffer, in which case blocks are decoded straight into it. A frame
//! whose whole compressed form is already in the input and whose content
//! fits the output is decoded in one go (libzstd's single-pass shortcut).
//! The window a frame may ask for is capped (`window_log_max`, default 27:
//! 128 MB), as libzstd's is.

const std = @import("std");
const dec = @import("decompress.zig");
const stream = @import("stream.zig");
const dbits = @import("dbits.zig");
const ddict_mod = @import("ddict.zig");

pub const InBuffer = stream.InBuffer;
pub const OutBuffer = stream.OutBuffer;

pub const Error = dec.Error || error{
    OutOfMemory,
    /// Sixteen calls in a row that consumed no input and produced no output.
    NoForwardProgressDestFull,
    NoForwardProgressInputEmpty,
    /// `stable_output` was promised, but the output buffer changed.
    DstBufferWrong,
};

/// `ZSTD_WINDOWLOG_LIMIT_DEFAULT`.
pub const window_log_limit_default = 27;
const workspace_too_large_factor = 3;
const workspace_too_large_max_duration = 128;
const no_forward_progress_max = 16;

pub const Options = struct {
    /// Do not verify content checksums (`ZSTD_d_forceIgnoreChecksum`).
    ignore_checksum: bool = false,
    /// Refuse frames whose window exceeds 2^window_log_max bytes
    /// (`ZSTD_d_windowLogMax`; below 10 counts as 10); null is libzstd's
    /// default, 2^27 + 1 bytes (exactly 2^27 allowed).
    window_log_max: ?u5 = null,
    /// Refuse frames whose window exceeds this many bytes
    /// (`ZSTD_DCtx_setMaxWindowSize`), for a limit that is not a power of
    /// two, as the `zstd` command's `--memory=#`. Wins over
    /// `window_log_max`; below 1 KiB counts as 1 KiB (libzstd refuses it).
    max_window_size: ?u64 = null,
    /// The caller keeps the same output buffer between calls and only lets
    /// `pos` grow (`ZSTD_d_stableOutBuffer`): blocks are decoded straight
    /// into it and no output ring is allocated. A frame whose content size
    /// is known must then fit it whole.
    stable_output: bool = false,
    /// `ZSTD_d_format`, as `DecompressOptions.format`.
    format: dec.Format = .zstd1,
    /// `ZSTD_DCtx_loadDictionary`: raw bytes, digested internally (an
    /// owned copy, content type auto-detected) and applied to every
    /// frame. At most one of `dictionary`, `ddict` should be set.
    dictionary: ?[]const u8 = null,
    /// `ZSTD_DCtx_refDDict`: a caller-owned digested dictionary, applied
    /// to every frame (unless `ddicts` selects a better match). Must
    /// outlive the `DecompressStream`.
    ddict: ?*const ddict_mod.DDict = null,
    /// `ZSTD_DCtx_refPrefix`: raw content, referenced (not copied, so it
    /// must outlive the first frame), forced content type (no
    /// zstd-format auto-detection: never parsed for entropy tables, even
    /// if it happens to start with the dictionary magic number), applied
    /// to the first frame decoded by this stream only.
    prefix: ?[]const u8 = null,
    /// `ZSTD_d_refMultipleDDicts`: pick the dictionary by each frame's
    /// dictionary ID from this set, as `DecompressOptions.ddicts`: an ID it
    /// does not have is `error.DictionaryWrong`. Must outlive the `DecompressStream`.
    ddicts: []const *const ddict_mod.DDict = &.{},
    /// `ZSTD_d_maxBlockSize`, as `DecompressOptions.max_block_size`: a
    /// frame with a larger block is refused, and the input buffer and the
    /// output ring are sized for blocks of at most this many bytes.
    max_block_size: ?u32 = null,

    /// The largest window a frame may ask for (`dctx->maxWindowSize`).
    fn maxWindowSize(o: Options) u64 {
        return if (o.max_window_size) |m|
            @max(m, @as(u64, 1) << dec.window_log_absolute_min)
        else if (o.window_log_max) |l|
            @as(u64, 1) << @max(l, dec.window_log_absolute_min)
        else
            (@as(u64, 1) << window_log_limit_default) + 1;
    }
};

/// The input buffer and output ring a frame needs, from its header as the
/// stream sees it (window raised to 1 KB, block maximum lowered to
/// `max_block_size`): `ZSTD_decompressStream`'s "Adapt buffer sizes".
const BufferSizes = struct {
    in: usize,
    out: usize,

    fn of(window_size: u64, content_size: ?u64, block_size_max: usize, stable_output: bool) Error!BufferSizes {
        return .{
            .in = @max(block_size_max, 4),
            .out = if (stable_output) 0 else try decodingBufferSize(window_size, content_size, block_size_max),
        };
    }
};

/// `ZSTD_decodingBufferSize_internal`.
fn decodingBufferSize(window_size: u64, content_size: ?u64, block_size_max: usize) Error!usize {
    const block_size: u64 = @min(@min(window_size, dec.block_size_max), block_size_max);
    // Saturating: a single-segment frame's window is its content size, up to
    // 2^64 - 1, which `max_window_size` (a u64) may let through; libzstd's
    // sum wraps there, a plain `+` here was an overflow panic (audit O2-2).
    const needed_rb = window_size +| (block_size * 2 + 32 * 2);
    const needed = @min(content_size orelse std.math.maxInt(u64), needed_rb);
    // The input buffer (one block) and the decoder's tables are added to it
    // (`estimateSize`, the stream's allocation): all of it must fit a usize.
    const rest = dec.block_size_max + dec.estimateDCtxSize();
    if (needed > std.math.maxInt(usize) - rest) return error.FrameParameterWindowTooLarge;
    return @intCast(needed);
}

/// `ZSTD_estimateDStreamSize`: the memory a `DecompressStream` with
/// `options` takes besides its handle -- the decoder's tables
/// (`dec.estimateDCtxSize`), an input buffer of one block and an output
/// ring of one window plus two blocks -- for any frame whose window is at
/// most `window_size` bytes, whatever its content size (a frame that
/// declares a smaller content size needs less). Exact: it is what the
/// stream allocates for such a frame of unknown size, and the smallest
/// workspace `DecompressStream.initStatic` decodes it in. Used are
/// `max_block_size` and `stable_output` (no ring); the window limit is
/// not -- set `max_window_size` to `window_size` to have a larger frame
/// refused rather than fail for memory. A window under 1 KB counts as
/// 1 KB, as the stream counts it. A dictionary loaded from raw bytes
/// (`Options.dictionary`) is extra (`DDict.estimateSize`), as in libzstd.
pub fn estimateSize(window_size: u64, options: Options) error{ FrameParameterWindowTooLarge, ParameterOutOfBound }!usize {
    try (dec.Options{ .max_block_size = options.max_block_size }).check();
    const w = @max(window_size, @as(u64, 1) << dec.window_log_absolute_min);
    const bsm: usize = @intCast(@min(w, options.max_block_size orelse dec.block_size_max, dec.block_size_max));
    const b = BufferSizes.of(w, null, bsm, options.stable_output) catch return error.FrameParameterWindowTooLarge;
    return dec.estimateDCtxSize() + b.in + b.out;
}

/// `ZSTD_estimateDStreamSize_fromFrame`: the memory a `DecompressStream`
/// with `options` takes for the frame whose header starts `src` (at least
/// the header: `error.SrcSizeWrong` otherwise) -- exactly what it
/// allocates for that frame (content size and all), and the smallest
/// workspace `DecompressStream.initStatic` decodes it in. A frame the
/// stream refuses for its window is refused here too
/// (`error.FrameParameterWindowTooLarge`; libzstd checks against
/// 2^`window_log_max`, not the stream's limit). A skippable frame needs
/// buffers too, as in libzstd.
pub fn estimateSizeFromFrame(src: []const u8, options: Options) Error!usize {
    try (dec.Options{ .max_block_size = options.max_block_size }).check();
    const h = switch (try dec.getFrameHeaderAdvanced(src, options.format)) {
        .need => return error.SrcSizeWrong,
        .header => |h| h,
    };
    const w = @max(h.window_size, @as(u64, 1) << dec.window_log_absolute_min);
    if (w > options.maxWindowSize()) return error.FrameParameterWindowTooLarge;
    const bsm: usize = if (options.max_block_size) |m| @min(h.block_size_max, m) else h.block_size_max;
    const b = try BufferSizes.of(w, h.content_size, bsm, options.stable_output);
    return dec.estimateDCtxSize() + b.in + b.out;
}

const StreamStage = enum { init, load_header, read, load, flush };

/// `ZSTD_DStream`.
pub const DecompressStream = struct {
    d: dec.Decompressor,
    max_window_size: u64,
    stable_output: bool,
    stage: StreamStage = .init,
    /// One allocation: the input buffer, then the output ring.
    buf: []u8 = &.{},
    in_buff_size: usize = 0,
    out_buff_size: usize = 0,
    in_pos: usize = 0,
    out_start: usize = 0,
    out_end: usize = 0,
    lh_size: usize = 0,
    hostage_byte: bool = false,
    no_forward_progress: u32 = 0,
    oversized_duration: usize = 0,
    expected_out: struct { ptr: usize = 0, len: usize = 0, pos: usize = 0 } = .{},
    /// An internally-digested dictionary, when `Options.dictionary` was
    /// raw bytes (`ZSTD_DCtx_loadDictionary`): heap-allocated (not held
    /// by value) so the `*const DDict` this struct's own `d.options.ddict`
    /// points at survives `DecompressStream` itself being moved after
    /// `init` returns.
    owned_ddict: ?*ddict_mod.DDict = null,
    /// A static stream's room for its buffers: the workspace past the
    /// decoder's tables (`initStatic`).
    static_room: []u8 = &.{},

    pub fn init(gpa: std.mem.Allocator, options: Options) (error{OutOfMemory} || ddict_mod.Error)!DecompressStream {
        var owned: ?*ddict_mod.DDict = null;
        if (options.dictionary) |raw| {
            const dd = try gpa.create(ddict_mod.DDict);
            errdefer gpa.destroy(dd);
            dd.* = try ddict_mod.DDict.init(gpa, raw, .auto);
            owned = dd;
        }
        errdefer if (owned) |dd| {
            dd.deinit(gpa);
            gpa.destroy(dd);
        };
        return fromDecompressor(try dec.Decompressor.init(gpa, decoderOptions(options, owned)), options, owned);
    }

    /// A stream in the caller's `workspace` (`ZSTD_initStaticDStream`),
    /// which it never frees or outgrows: the decoder's tables take its
    /// first `dec.estimateDCtxSize()` bytes (less is `error.OutOfMemory`),
    /// the input buffer and output ring the rest, laid out anew for each
    /// frame; a frame needing more (`estimateSize`) fails with
    /// `error.OutOfMemory`. Nothing is allocated, ever, so a dictionary in
    /// raw bytes (`Options.dictionary`, which would be digested into an
    /// allocated `DDict`) is `error.OutOfMemory` too, as libzstd cannot
    /// either: digest it into a `DDict` (`DDict.initStatic`) and pass
    /// `ddict`.
    pub fn initStatic(workspace: dec.Workspace, options: Options) error{OutOfMemory}!DecompressStream {
        if (options.dictionary != null) return error.OutOfMemory;
        var s = fromDecompressor(try dec.Decompressor.initStatic(workspace, decoderOptions(options, null)), options, null);
        s.static_room = workspace[dec.estimateDCtxSize()..];
        return s;
    }

    fn decoderOptions(options: Options, owned: ?*ddict_mod.DDict) dec.Options {
        return .{
            .ignore_checksum = options.ignore_checksum,
            .format = options.format,
            .ddict = if (owned) |dd| dd else options.ddict,
            .ddicts = options.ddicts,
            .prefix_once = options.prefix,
            .max_block_size = options.max_block_size,
        };
    }

    fn fromDecompressor(d: dec.Decompressor, options: Options, owned: ?*ddict_mod.DDict) DecompressStream {
        return .{
            .d = d,
            .max_window_size = options.maxWindowSize(),
            .stable_output = options.stable_output,
            .owned_ddict = owned,
        };
    }

    pub fn deinit(s: *DecompressStream) void {
        if (s.d.gpa) |gpa| {
            gpa.free(s.buf);
            if (s.owned_ddict) |dd| {
                dd.deinit(gpa);
                gpa.destroy(dd);
            }
        }
        s.d.deinit();
        s.* = undefined;
    }

    /// The bytes the decoder's tables and the stream's buffers take now
    /// (`ZSTD_sizeof_DStream` less the handle and a dictionary loaded from
    /// raw bytes); after a frame, what `estimateSizeFromFrame` gives for it
    /// (until a smaller frame keeps the larger buffers). For a stream in a
    /// workspace, the part of it in use.
    pub fn workspaceSize(s: *const DecompressStream) usize {
        return dec.estimateDCtxSize() + s.in_buff_size + s.out_buff_size;
    }

    /// `ZSTD_DCtx_reset(ZSTD_reset_session_only)`: abandon the frame in
    /// progress; the next call starts a new one. Buffers are kept. A
    /// `prefix` serves one frame: if that frame was started, whatever became
    /// of it, the prefix goes with it (the caller may free it); if no input
    /// was taken yet, it stays for the first frame.
    pub fn reset(s: *DecompressStream) void {
        if (s.stage != .init) s.d.options.prefix_once = null;
        s.stage = .init;
        s.no_forward_progress = 0;
    }

    fn inBuff(s: *DecompressStream) []u8 {
        return s.buf[0..s.in_buff_size];
    }
    fn outBuff(s: *DecompressStream) []u8 {
        return s.buf[s.in_buff_size..][0..s.out_buff_size];
    }

    /// `ZSTD_decompressContinueStream`.
    fn continueStream(s: *DecompressStream, out: *OutBuffer, op: *usize, src: []const u8) Error!void {
        const skip = s.d.stage == .skip_frame;
        if (!s.stable_output) {
            const dst_size = if (skip) 0 else s.out_buff_size - s.out_start;
            const decoded = try s.d.decompressContinue(s.outBuff()[s.out_start..][0..dst_size], src);
            if (decoded == 0 and !skip) {
                s.stage = .read;
            } else {
                s.out_end = s.out_start + decoded;
                s.stage = .flush;
            }
        } else {
            const dst_size = if (skip) 0 else out.dst.len - op.*;
            const decoded = try s.d.decompressContinue(out.dst[op.*..][0..dst_size], src);
            op.* += decoded;
            s.stage = .read;
        }
    }

    /// `ZSTD_decompressStream`: consumes what it can of `in`, writes what
    /// it can to `out`. Returns 0 when a frame is completely decoded and
    /// flushed, else a hint of how many more input bytes the frame needs.
    /// Concatenated and skippable frames are read one after another.
    pub fn decompressStream(s: *DecompressStream, out: *OutBuffer, in: *InBuffer) Error!usize {
        const d = &s.d;
        const istart = in.pos;
        const iend = in.src.len;
        var ip = istart;
        const ostart = out.pos;
        const oend = out.dst.len;
        var op = ostart;
        try d.options.check();
        if (in.pos > in.src.len) return error.SrcSizeWrong;
        if (out.pos > out.dst.len) return error.DstSizeTooSmall;
        if (s.stable_output and s.stage != .init) {
            // ZSTD_checkOutBuffer
            if (!(s.expected_out.ptr == @intFromPtr(out.dst.ptr) and s.expected_out.len == out.dst.len and s.expected_out.pos == out.pos))
                return error.DstBufferWrong;
        }

        var more = true;
        while (more) {
            switch (s.stage) {
                .init, .load_header => {
                    if (s.stage == .init) {
                        s.stage = .load_header;
                        s.lh_size = 0;
                        s.in_pos = 0;
                        s.out_start = 0;
                        s.out_end = 0;
                        s.hostage_byte = false;
                        s.expected_out = .{ .ptr = @intFromPtr(out.dst.ptr), .len = out.dst.len, .pos = out.pos };
                    }
                    const format = d.options.format;
                    switch (try dec.getFrameHeaderAdvanced(d.header_buffer[0..s.lh_size], format)) {
                        .need => |h_size| {
                            const to_load = h_size - s.lh_size;
                            const remaining = iend - ip;
                            if (to_load > remaining) {
                                if (remaining > 0) {
                                    @memcpy(d.header_buffer[s.lh_size..][0..remaining], in.src[ip..iend]);
                                    s.lh_size += remaining;
                                }
                                in.pos = in.src.len;
                                // the first few bytes may already show it is no frame
                                _ = try dec.getFrameHeaderAdvanced(d.header_buffer[0..s.lh_size], format);
                                return (@max(dec.headerSizeMin(format), h_size) - s.lh_size) + dec.block_header_size;
                            }
                            @memcpy(d.header_buffer[s.lh_size..][0..to_load], in.src[ip..][0..to_load]);
                            s.lh_size = h_size;
                            ip += to_load;
                            continue;
                        },
                        .header => |h| d.fparams = h,
                    }

                    // single-pass shortcut: the whole frame is here and fits
                    // (not when a part of the header came with an earlier
                    // call: this input then starts inside the frame)
                    const header_from_this_call = ip - istart == s.lh_size;
                    if (d.fparams.content_size) |fcs| if (header_from_this_call and d.fparams.frame_type != .skippable and oend - op >= fcs) {
                        if (dec.findFrameCompressedSizeAdvanced(in.src[istart..iend], format)) |c_size| {
                            const n = try d.decompress(out.dst[op..oend], in.src[istart..][0..c_size]);
                            d.options.prefix_once = null; // consumed by that one frame, see above
                            ip = istart + c_size;
                            op += n;
                            d.expected = 0;
                            s.stage = .init;
                            more = false;
                            continue;
                        } else |_| {}
                    };

                    if (s.stable_output and d.fparams.frame_type != .skippable) {
                        if (d.fparams.content_size) |fcs| if (oend - op < fcs) return error.DstSizeTooSmall;
                    }

                    // consume the header
                    d.begin();
                    if (format == .zstd1 and dec.isSkippableFrame(d.header_buffer[0..s.lh_size])) {
                        // `ZSTD_DCtx_refPrefix`/`ZSTD_getDDict`: the "used
                        // once" flip happens before libzstd even checks
                        // whether the frame is skippable, so a skippable
                        // frame DOES consume it here, same as libzstd,
                        // even though it never gets applied to anything.
                        d.options.prefix_once = null;
                        d.expected = dbits.readLE32(&d.header_buffer, 4);
                        d.stage = .skip_frame;
                    } else {
                        try d.decodeFrameHeader(d.header_buffer[0..s.lh_size]);
                        // `ZSTD_DCtx_refPrefix`: used for exactly one frame.
                        d.options.prefix_once = null;
                        d.expected = dec.block_header_size;
                        d.stage = .decode_block_header;
                    }

                    // control memory usage
                    d.fparams.window_size = @max(d.fparams.window_size, @as(u64, 1) << dec.window_log_absolute_min);
                    if (d.fparams.window_size > s.max_window_size) return error.FrameParameterWindowTooLarge;
                    d.applyMaxBlockSize();
                    {
                        const needed = try BufferSizes.of(d.fparams.window_size, d.fparams.content_size, d.fparams.block_size_max, s.stable_output);
                        const needed_in = needed.in;
                        const needed_out = needed.out;
                        // ZSTD_DCtx_updateOversizedDuration
                        if (s.in_buff_size + s.out_buff_size >= (needed_in + needed_out) *| workspace_too_large_factor)
                            s.oversized_duration += 1
                        else
                            s.oversized_duration = 0;
                        const too_small = s.in_buff_size < needed_in or s.out_buff_size < needed_out;
                        const too_large = s.oversized_duration >= workspace_too_large_max_duration;
                        if (too_small or too_large) {
                            if (d.gpa) |gpa| {
                                gpa.free(s.buf);
                                s.buf = &.{};
                                s.in_buff_size = 0;
                                s.out_buff_size = 0;
                                s.buf = try gpa.alloc(u8, needed_in + needed_out);
                            } else {
                                // a static stream lays its buffers out anew
                                if (needed_in + needed_out > s.static_room.len) return error.OutOfMemory;
                                s.buf = s.static_room[0 .. needed_in + needed_out];
                            }
                            s.in_buff_size = needed_in;
                            s.out_buff_size = needed_out;
                        }
                    }
                    s.stage = .read;
                    continue;
                },
                .read => {
                    const needed = d.nextSrcSizeWithInputSize(iend - ip);
                    if (needed == 0) { // end of frame
                        s.stage = .init;
                        more = false;
                        continue;
                    }
                    if (iend - ip >= needed) { // decode directly from the input
                        try s.continueStream(out, &op, in.src[ip..][0..needed]);
                        ip += needed;
                        continue;
                    }
                    if (ip == iend) { // no more input
                        more = false;
                        continue;
                    }
                    s.stage = .load;
                    continue;
                },
                .load => {
                    const needed = d.nextSrcSizeToDecompress();
                    const to_load = needed - s.in_pos;
                    var loaded: usize = undefined;
                    if (d.stage == .skip_frame) {
                        loaded = @min(to_load, iend - ip);
                    } else {
                        if (to_load > s.in_buff_size - s.in_pos) return error.CorruptionDetected; // should never happen
                        loaded = @min(to_load, iend - ip);
                        @memcpy(s.inBuff()[s.in_pos..][0..loaded], in.src[ip..][0..loaded]);
                    }
                    ip += loaded;
                    s.in_pos += loaded;
                    if (loaded < to_load) { // not enough input, wait for more
                        more = false;
                        continue;
                    }
                    // decode the loaded input
                    s.in_pos = 0;
                    if (d.stage == .skip_frame) {
                        // The skipped bytes were never copied, and the input
                        // buffer can be shorter than them (4 bytes when a
                        // skippable frame comes first): libzstd hands
                        // `ZSTD_decompressContinue` its buffer pointer, which
                        // the skip stage does not read. Its effect, without
                        // a slice past the buffer: the frame is over, nothing
                        // was decoded.
                        std.debug.assert(needed == d.expected);
                        d.expected = 0;
                        d.stage = .get_frame_header_size;
                        if (s.stable_output) {
                            s.stage = .read;
                        } else {
                            s.out_end = s.out_start;
                            s.stage = .flush;
                        }
                        continue;
                    }
                    try s.continueStream(out, &op, s.inBuff()[0..needed]);
                    continue;
                },
                .flush => {
                    const to_flush = s.out_end - s.out_start;
                    const flushed = @min(oend - op, to_flush);
                    @memcpy(out.dst[op..][0..flushed], s.outBuff()[s.out_start..][0..flushed]);
                    op += flushed;
                    s.out_start += flushed;
                    if (flushed == to_flush) { // flush completed
                        s.stage = .read;
                        if (s.out_buff_size < (d.fparams.content_size orelse std.math.maxInt(u64)) and
                            s.out_start + d.fparams.block_size_max > s.out_buff_size)
                        {
                            s.out_start = 0;
                            s.out_end = 0;
                        }
                        continue;
                    }
                    more = false; // cannot complete the flush
                    continue;
                },
            }
        }

        in.pos = ip;
        out.pos = op;
        s.expected_out = .{ .ptr = @intFromPtr(out.dst.ptr), .len = out.dst.len, .pos = out.pos };
        if (ip == istart and op == ostart) {
            s.no_forward_progress += 1;
            if (s.no_forward_progress >= no_forward_progress_max) {
                if (op == oend) return error.NoForwardProgressDestFull;
                if (ip == iend) return error.NoForwardProgressInputEmpty;
            }
        } else {
            s.no_forward_progress = 0;
        }

        var hint = d.nextSrcSizeToDecompress();
        if (hint == 0) { // frame fully decoded
            if (s.out_end == s.out_start) { // output fully flushed
                if (s.hostage_byte) {
                    if (in.pos >= in.src.len) {
                        // cannot release the hostage byte yet
                        s.stage = .read;
                        return 1;
                    }
                    in.pos += 1; // release the hostage byte
                }
                return 0;
            }
            // output not fully flushed: keep one input byte hostage so that
            // the caller does not see all input consumed
            if (!s.hostage_byte and in.pos > 0) {
                in.pos -= 1;
                s.hostage_byte = true;
            }
            return 1;
        }
        if (d.stage == .decompress_block) hint += dec.block_header_size; // the next block header comes with it
        hint -= s.in_pos;
        return hint;
    }
};

/// A `std.Io.Reader` of the decompressed content of every frame read from
/// `input` (concatenated and skippable frames included), through a
/// `DecompressStream`. Memory: one window plus two blocks of output ring
/// (at most `window_log_max`), one block of input buffer, and the
/// decoder's ~160 KB of tables.
pub const Reader = struct {
    s: DecompressStream,
    input: *std.Io.Reader,
    interface: std.Io.Reader,
    /// Why the last read failed with `error.ReadFailed` when `input` did
    /// not fail: a decoding error, or `error.SrcSizeWrong` when the input
    /// ended inside a frame.
    err: ?Error = null,
    /// The last call left a frame unfinished.
    in_frame: bool = false,

    /// `buffer` may be empty; reads then go straight into the caller's
    /// writer.
    pub fn init(gpa: std.mem.Allocator, input: *std.Io.Reader, buffer: []u8, options: Options) (error{OutOfMemory} || ddict_mod.Error)!Reader {
        var o = options;
        o.stable_output = false;
        return .{
            .s = try DecompressStream.init(gpa, o),
            .input = input,
            .interface = .{ .vtable = &vtable, .buffer = buffer, .seek = 0, .end = 0 },
        };
    }

    pub fn deinit(r: *Reader) void {
        r.s.deinit();
        r.* = undefined;
    }

    const vtable: std.Io.Reader.VTable = .{ .stream = streamFn, .readVec = refillReadVec };

    fn streamFn(io_r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const r: *Reader = @alignCast(@fieldParentPtr("interface", io_r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        if (dest.len == 0) return 0;
        while (true) {
            // between frames with nothing buffered: the input's end is the
            // stream's end, not a truncated frame
            if (!r.in_frame and r.input.buffered().len == 0) {
                r.input.fillMore() catch |e| switch (e) {
                    error.EndOfStream => return error.EndOfStream,
                    error.ReadFailed => return error.ReadFailed,
                };
            }
            var in: InBuffer = .{ .src = r.input.buffered() };
            var out: OutBuffer = .{ .dst = dest };
            const hint = r.s.decompressStream(&out, &in) catch |e| {
                r.err = e;
                return error.ReadFailed;
            };
            r.input.toss(in.pos);
            r.in_frame = hint != 0;
            if (out.pos > 0) {
                w.advance(out.pos);
                return out.pos;
            }
            if (in.pos > 0) continue; // consumed input without output yet
            r.input.fillMore() catch |e| switch (e) {
                error.EndOfStream => {
                    if (r.in_frame) {
                        r.err = error.SrcSizeWrong;
                        return error.ReadFailed;
                    }
                    return error.EndOfStream;
                },
                error.ReadFailed => return error.ReadFailed,
            };
        }
    }
};

/// `readVec` for a reader with only `stream` behind it. Zig 0.17's
/// `defaultReadVec` streams straight into the caller's slice whenever that
/// slice is at least the buffer's free tail, and nothing moves the unread
/// octets back to the front: once the buffer had been filled to its end,
/// every small `readSlice*` became its own `stream` call. Rebasing first
/// leaves the whole buffer free, so a small read refills it.
fn refillReadVec(r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
    const live = r.end - r.seek;
    @memmove(r.buffer[0..live], r.buffer[r.seek..r.end]);
    r.seek = 0;
    r.end = live;
    return std.Io.Reader.defaultReadVec(r, data);
}

// Guards the std 0.17 `defaultReadVec` direct read: a reader without `.readVec = refillReadVec` fails this.
test "Reader: small reads after the buffer filled are served from a refilled buffer" {
    const gpa = std.testing.allocator;
    var plain: [6000]u8 = undefined;
    for (&plain, 0..) |*b, i| b.* = @truncate(i *% 7 +% i / 13);
    const z = try @import("root.zig").compressAlloc(gpa, &plain, .{});
    defer gpa.free(z);
    var in: std.Io.Reader = .fixed(z);
    var buf: [64]u8 = undefined;
    var d = try Reader.init(gpa, &in, &buf, .{});
    defer d.deinit();
    var got: [8]u8 = undefined;
    var off: usize = 0;
    var reads: usize = 0;
    var buffered: usize = 0;
    while (off < plain.len) : (off += got.len) {
        try d.interface.readSliceAll(&got);
        try std.testing.expectEqualSlices(u8, plain[off..][0..got.len], &got);
        reads += 1;
        if (d.interface.bufferedLen() > 0) buffered += 1;
    }
    try std.testing.expect(buffered * 2 >= reads);
}
