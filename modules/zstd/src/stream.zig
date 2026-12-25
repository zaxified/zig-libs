// SPDX-License-Identifier: BSD-3-Clause AND MIT (port of libzstd 1.6.0 -- see ../NOTICE)
//! Streaming compression (port of `ZSTD_compressStream2` and
//! `ZSTD_compressStream_generic`, lib/compress/zstd_compress.c, v1.6.0, with
//! buffered input and output — libzstd's default buffer modes — or the
//! caller's own, `Advanced.stable_in_buffer` / `stable_out_buffer`).
//!
//! The bytes a stream produces depend on how its input arrives: libzstd
//! copies input into a buffer of one window plus one block and compresses a
//! chunk each time a block's worth is buffered, at each flush, and at the
//! end; the pre-splitter then only ever sees one chunk. When the buffer
//! wraps, the window becomes two segments (the old one is the "extDict"),
//! and every match finder runs its extDict variant from then on. Mirroring
//! the buffer and those decisions exactly is what makes the output
//! byte-identical to libzstd for the same sequence of calls.

const std = @import("std");
const frame = @import("frame.zig");
const params = @import("params.zig");
const cdict_mod = @import("cdict.zig");
const zstdmt = @import("zstdmt.zig");

/// `ZSTD_frameProgression`: how far the current frame (or, between frames,
/// the last one) has got. Without workers `flushed` is `produced` and the
/// last two are 0, as in libzstd.
pub const FrameProgression = struct {
    /// Input read and buffered.
    ingested: u64,
    /// Input actually compressed.
    consumed: u64,
    /// Compressed bytes made (the stream may still hold some of them).
    produced: u64,
    /// Compressed bytes written out (workers only; else `produced`).
    flushed: u64,
    /// Workers: the latest job started.
    current_job_id: u32,
    /// Workers: jobs compressing when asked.
    nb_active_workers: u32,
};

pub const EndDirective = enum {
    /// Buffer the input; compress only full blocks (`ZSTD_e_continue`).
    @"continue",
    /// Compress what is buffered and emit it, ending the current block
    /// (`ZSTD_e_flush`).
    flush,
    /// Compress everything and end the frame (`ZSTD_e_end`).
    end,
};

/// `ZSTD_inBuffer`: `pos` advances over what was consumed.
pub const InBuffer = struct {
    src: []const u8,
    pos: usize = 0,
};

/// `ZSTD_outBuffer`: `pos` advances over what was written.
pub const OutBuffer = struct {
    dst: []u8,
    pos: usize = 0,
};

pub const Options = struct {
    /// Up to `max_level`; 0 for the default, or negative.
    level: i32 = params.default_level,
    checksum: bool = false,
    /// `ZSTD_CCtx_setPledgedSrcSize`: the exact number of bytes the frame
    /// will hold, which goes into the header and sizes the parameters as a
    /// one-shot compression would. Null is unknown — unless the first call
    /// already ends the frame, in which case its input is the size, as in
    /// libzstd.
    pledged_size: ?u64 = null,
    /// `ZSTD_c_srcSizeHint`, 1..2^31-1: when the size is unknown, choose
    /// and shrink the parameters as for an input of about this many bytes
    /// (the header still records no size).
    src_size_hint: ?u32 = null,
    advanced: params.Advanced = .{},
    /// The dictionary (`ZSTD_CCtx_loadDictionary_advanced`, `ZSTD_CCtx_refCDict`,
    /// `ZSTD_CCtx_refPrefix_advanced`): `.raw` and `.cdict` serve every
    /// frame until `reset`; a `.prefix` only the next frame, as in libzstd.
    /// The bytes (and a `CDict`) must outlive their use. `.raw` needs an
    /// allocator: the stream digests it into a `CDict` of its own at the
    /// first frame (a static stream fails with `error.OutOfMemory`).
    dictionary: frame.Dict = .none,
    /// `ZSTD_registerSequenceProducer`: see `zstd.SequenceProducer`.
    sequence_producer: ?frame.SequenceProducer = null,
    /// `ZSTD_CCtx_refThreadPool`: see `zstd.Options.thread_pool`. Taken at
    /// each frame's start.
    thread_pool: ?*zstdmt.ThreadPool = null,
};

/// The highest level a stream accepts: every level, as one-shot.
pub const max_level = params.max_level;

pub const Error = error{
    /// Level above `max_level`.
    LevelUnsupported,
    /// See `frame.Error`.
    DictAttachUnsupported,
    DictionaryCorrupted,
    DictionaryWrong,
    /// An advanced parameter or `src_size_hint` outside libzstd's bounds.
    ParameterOutOfBound,
    OutOfMemory,
    /// More input than pledged, or, at the end, less (`srcSize_wrong`).
    SrcSizeWrong,
    /// `pos` beyond the end of a buffer.
    InvalidBuffer,
    /// With workers: `continue` while a frame is being ended (`stage_wrong`).
    StageWrong,
    /// `Advanced.stable_in_buffer`: another `src` or `pos` than the last
    /// call left; `stable_out_buffer`: another room left in `dst`
    /// (`stabilityCondition_notRespected`).
    StabilityConditionNotRespected,
} || frame.BlockError; // with a sequence producer, or `stable_out_buffer`

/// A compression context in streaming mode (`ZSTD_CCtx` driven by
/// `ZSTD_compressStream2`). Once a frame has ended, the next call starts
/// another on the same context, with the same options but an unknown size
/// (as libzstd); `reset` changes the options or abandons a frame. The
/// context's workspace is reused from frame to frame (see
/// `frame.Compressor`); the bytes are those of a fresh context.
pub const Stream = struct {
    opts: Options,
    /// This frame's pledged size: `opts.pledged_size` for the first frame
    /// after `init` or `reset`, unknown for the frames after it.
    pledged: ?u64,
    /// `.mt`: the frame is compressed by `mt`'s workers.
    stage: enum { init, load, flush, mt } = .init,
    comp: frame.Compressor,
    in_buff_pos: usize = 0,
    in_buff_target: usize = 0,
    in_to_compress: usize = 0,
    out_content: usize = 0,
    out_flushed: usize = 0,
    frame_ended: bool = false,
    /// `stable_in_buffer`: input reported consumed but not yet compressed
    /// (`stableIn_notConsumed`), at the end of the caller's buffer.
    stable_in_not_consumed: usize = 0,
    /// `ZSTD_setBufferExpectations`: the input buffer (`src` and `pos`)
    /// and the room left in the output buffer the next call must bring.
    expected_in: struct { ptr: [*]const u8 = undefined, len: usize = 0, pos: usize = 0 } = .{},
    expected_out_room: usize = 0,
    /// The stream's own `CDict` for a `.raw` dictionary (`localDict`).
    local_cdict: frame.LocalCDict = .{ .cdict = undefined, .made = false },
    /// Test seam, set before the first call: index overflow corrected as
    /// libzstd's fuzzing build does it (`frame.Options.
    /// overflow_correct_frequently`), which reaches the correction of a
    /// two-segment window within kilobytes.
    overflow_correct_frequently: bool = false,
    /// The multithreaded context (`cctx->mtctx`), made at the first frame
    /// with `Advanced.nb_workers` and kept for the next.
    mt: ?*zstdmt.MtCtx = null,
    /// Test seam, set before the first call: the workers' jobs run on the
    /// calling thread (`zstdmt.MtCtx.run_inline`); the bytes are the same.
    mt_run_inline: bool = false,
    /// The current or last frame went to the workers
    /// (`appliedParams.nbWorkers > 0`: not when its input was too small).
    applied_mt: bool = false,
    /// `cParamsChanged`: `setLevel` during a frame, not yet handed to the
    /// workers. Only a call compressing on workers clears it -- not the end
    /// of a frame, not `reset` -- as in libzstd.
    params_changed: bool = false,

    /// Nothing is allocated until the first `compressStream2`, which knows
    /// whether that call ends the frame (and so the size).
    pub fn init(gpa: std.mem.Allocator, opts: Options) Error!Stream {
        try checkOptions(opts);
        return .{ .opts = opts, .pledged = opts.pledged_size, .comp = .initEmpty(gpa) };
    }

    /// A stream in the caller's workspace (`ZSTD_initStaticCCtx`), which is
    /// never resized: a frame needing more than `workspace.len` bytes
    /// (`estimateStreamSize`) fails with `error.OutOfMemory`.
    pub fn initStatic(workspace: frame.Workspace, opts: Options) Error!Stream {
        try checkOptions(opts);
        return .{ .opts = opts, .pledged = opts.pledged_size, .comp = .initStatic(workspace) };
    }

    fn checkOptions(opts: Options) Error!void {
        if (opts.level > max_level) return error.LevelUnsupported;
        try opts.advanced.check();
        if (opts.src_size_hint) |h| if (h == 0 or h > std.math.maxInt(i32)) return error.ParameterOutOfBound;
    }

    pub fn deinit(s: *Stream) void {
        if (s.mt) |m| m.destroy();
        s.local_cdict.deinit();
        s.comp.deinit();
        s.* = undefined;
    }

    /// `ZSTD_CCtx_reset(ZSTD_reset_session_and_parameters)` with `opts` set
    /// anew: the current frame, if any, is abandoned (its output so far is
    /// not a complete frame), and the next call starts one with `opts`,
    /// `opts.pledged_size` included. The workspace stays.
    pub fn reset(s: *Stream, opts: Options) Error!void {
        try checkOptions(opts);
        if (s.mt) |m| m.abandon();
        // ZSTD_clearAllDicts
        s.local_cdict.deinit();
        s.opts = opts;
        s.pledged = opts.pledged_size;
        s.stage = .init;
        // (libzstd keeps it, and would take it off the next frame's input)
        s.stable_in_not_consumed = 0;
    }

    /// `ZSTD_CCtx_setParameter(ZSTD_c_compressionLevel)`, allowed at any
    /// time: the level of the frames to come and, in a frame compressed by
    /// workers, of the jobs it starts from the next call on
    /// (`ZSTDMT_updateCParams_whileCompressing`): the level's parameters
    /// for an unknown size (or `src_size_hint`) under the explicit ones of
    /// `advanced`, with the frame's window, and the frame's resolved
    /// switches (row match finder, block splitter). A single-threaded frame
    /// keeps its parameters. As in libzstd, a change made during a frame
    /// that did not go to the workers waits for the next call on workers,
    /// in whichever later frame that is, and redoes that frame's
    /// parameters for an unknown size. What `zstd --adapt` drives.
    pub fn setLevel(s: *Stream, level: i32) Error!void {
        if (level > max_level) return error.LevelUnsupported;
        if (s.stage != .init) s.params_changed = true;
        s.opts.level = level;
    }

    /// The bytes the stream's workspace holds (`ZSTD_sizeof_CCtx` less the
    /// context itself).
    pub fn workspaceSize(s: *const Stream) usize {
        return s.comp.ws.len;
    }

    /// `ZSTD_compressStream2`. Consumes input and writes output as far as
    /// the buffers allow; returns how many compressed bytes are still held
    /// back for lack of output room (for `flush` and `end`, call again
    /// until it is 0 — for `end`, the frame is then complete).
    pub fn compressStream2(s: *Stream, output: *OutBuffer, input: *InBuffer, end_op: EndDirective) Error!usize {
        if (output.pos > output.dst.len or input.pos > input.src.len) return error.InvalidBuffer;
        // transparent initialization stage
        if (s.stage == .init) {
            const input_size = input.src.len - input.pos;
            // input held back by an earlier call is taken back below (`pos -=`):
            // a `pos` under it breaks the stable-input contract
            if (s.opts.advanced.stable_in_buffer and input.pos < s.stable_in_not_consumed) return error.StabilityConditionNotRespected;
            // ... and so does another buffer or position, whether this call
            // holds its input back too or starts the frame
            if (s.stable_in_not_consumed != 0) {
                if (!s.opts.advanced.stable_in_buffer) return error.StabilityConditionNotRespected;
                if (input.src.ptr != s.expected_in.ptr) return error.StabilityConditionNotRespected;
                if (input.pos != s.expected_in.len) return error.StabilityConditionNotRespected;
            }
            const total_input_size = input_size + s.stable_in_not_consumed;
            // input presumed stable across calls, no flush requested, not
            // even one block yet: wait for more, for better parameters
            if (s.opts.advanced.stable_in_buffer and end_op == .@"continue" and total_input_size < params.block_size_max_abs) {
                // pretend the input was consumed, and keep track of where
                // compression resumes
                input.pos = input.src.len;
                s.expected_in = .{ .ptr = input.src.ptr, .len = input.src.len, .pos = input.pos };
                s.stable_in_not_consumed += input_size;
                return if (s.opts.advanced.format == .zstd1) 6 else 2; // ZSTD_FRAMEHEADERSIZE_MIN
            }
            try s.begin(end_op, total_input_size);
            s.setBufferExpectations(output, input);
        }
        try s.checkBufferStability(output, input);
        if (s.stage == .mt) {
            // The input's size is checked before the workers get it: the
            // output of a posted job can no longer be withheld.
            if (!s.mt.?.frame_ended) if (s.pledged) |p| {
                const if_all_consumed = s.mt.?.ingested + s.stable_in_not_consumed + (input.src.len - input.pos);
                if (if_all_consumed > p or (end_op == .end and if_all_consumed != p)) return error.SrcSizeWrong;
            };
            if (s.params_changed) {
                s.mt.?.updateLevel(s.opts.level, s.opts.src_size_hint, s.opts.advanced);
                s.params_changed = false;
            }
            if (s.stable_in_not_consumed != 0) {
                // some early data was skipped: make it available
                input.pos -= s.stable_in_not_consumed;
                s.stable_in_not_consumed = 0;
            }
            const flush_min = s.mt.?.compressStream2(output, input, end_op) catch |e| {
                s.endFrame();
                return e;
            };
            // compression completed
            if (end_op == .end and flush_min == 0) s.endFrame();
            s.setBufferExpectations(output, input);
            return flush_min;
        }
        try s.generic(output, input, end_op);
        s.setBufferExpectations(output, input);
        return s.out_content - s.out_flushed; // remaining to flush
    }

    /// `ZSTD_getFrameProgression`: may be asked at any time, from the
    /// thread that drives the stream. With workers the numbers are a
    /// snapshot of jobs still running.
    pub fn frameProgression(s: *const Stream) FrameProgression {
        if (s.applied_mt) if (s.mt) |m| return m.frameProgression();
        const buffered = s.in_buff_pos - s.in_to_compress;
        return .{
            .ingested = s.comp.consumed + buffered,
            .consumed = s.comp.consumed,
            .produced = s.comp.produced,
            // simplified; some data might still be left within the
            // streaming output buffer
            .flushed = s.comp.produced,
            .current_job_id = 0,
            .nb_active_workers = 0,
        };
    }

    /// `ZSTD_toFlushNow`: with workers, the compressed bytes of the oldest
    /// job not yet written out that could be written now; 0 without.
    pub fn toFlushNow(s: *const Stream) usize {
        if (s.applied_mt) if (s.mt) |m| return m.toFlushNow();
        return 0;
    }

    /// `ZSTD_setBufferExpectations`.
    fn setBufferExpectations(s: *Stream, output: *const OutBuffer, input: *const InBuffer) void {
        if (s.opts.advanced.stable_in_buffer) s.expected_in = .{ .ptr = input.src.ptr, .len = input.src.len, .pos = input.pos };
        if (s.opts.advanced.stable_out_buffer) s.expected_out_room = output.dst.len - output.pos;
    }

    /// `ZSTD_checkBufferStability`.
    fn checkBufferStability(s: *const Stream, output: *const OutBuffer, input: *const InBuffer) Error!void {
        if (s.opts.advanced.stable_in_buffer) {
            if (s.expected_in.ptr != input.src.ptr or s.expected_in.pos != input.pos) return error.StabilityConditionNotRespected;
        }
        if (s.opts.advanced.stable_out_buffer) {
            if (s.expected_out_room != output.dst.len - output.pos) return error.StabilityConditionNotRespected;
        }
    }

    /// `ZSTD_CCtx_init_compressStream2`: parameters from the pledged size
    /// (the whole input when the first call ends the frame), then
    /// `ZSTD_compressBegin_internal` with buffers of one window plus one
    /// block in and one compressed block out.
    fn begin(s: *Stream, end_op: EndDirective, in_size: usize) Error!void {
        const pledged: ?u64 = if (end_op == .end) in_size else s.pledged;
        // do not invoke multi-threading when src size is too small
        if (s.opts.advanced.nb_workers > 0 and (pledged orelse params.unknown_size) > zstdmt.job_size_min) {
            const setup = try s.comp.setupStream2(s.frameOptions(), pledged, s.opts.src_size_hint, &s.local_cdict);
            if (s.mt == null) {
                const gpa = s.comp.gpa orelse return error.OutOfMemory; // a static context
                s.mt = try zstdmt.MtCtx.create(gpa, s.opts.advanced.nb_workers, s.mt_run_inline, s.opts.thread_pool);
            }
            try s.mt.?.initFrame(setup, pledged, s.opts.thread_pool);
            if (s.opts.dictionary == .prefix) s.opts.dictionary = .none;
            s.stage = .mt;
            s.applied_mt = true;
            return;
        }
        try s.comp.initStream2(s.frameOptions(), pledged, s.opts.src_size_hint, true, &s.local_cdict);
        s.applied_mt = false;
        // a prefix is single usage
        if (s.opts.dictionary == .prefix) s.opts.dictionary = .none;
        const block_size = s.comp.block_size_max;
        s.in_to_compress = 0;
        s.in_buff_pos = 0;
        // for small input: avoid automatic flush on reaching end of block,
        // since it would require to add a 3-bytes null block to end frame
        s.in_buff_target = block_size + @intFromBool(pledged != null and block_size == pledged.?);
        s.out_content = 0;
        s.out_flushed = 0;
        s.stage = .load;
        s.frame_ended = false;
    }

    fn frameOptions(s: *const Stream) frame.Options {
        return .{
            .level = s.opts.level,
            .checksum = s.opts.checksum,
            .advanced = s.opts.advanced,
            .overflow_correct_frequently = s.overflow_correct_frequently,
            .dict = s.opts.dictionary,
            .sequence_producer = s.opts.sequence_producer,
        };
    }

    /// `ZSTD_CCtx_reset(ZSTD_reset_session_only)` at the end of a frame:
    /// the next call starts another, of unknown size.
    fn endFrame(s: *Stream) void {
        s.stage = .init;
        s.pledged = null;
    }

    /// `ZSTD_compressEnd_public`: the last chunk, the epilogue, and the
    /// pledged-size check.
    fn compressEnd(s: *Stream, dst: []u8, chunk: []const u8) Error!usize {
        const n = try s.comp.compressContinue(dst, chunk, true);
        const m = try s.comp.writeEpilogue(dst[n..]);
        if (s.comp.pledged) |p| if (p != s.comp.consumed) return error.SrcSizeWrong;
        return n + m;
    }

    /// After a block: written straight into the output (done when it ended
    /// the frame), or held for the flush stage. True when the call is done.
    fn afterBlock(s: *Stream, direct: bool, c_size: usize, op: *usize) bool {
        if (direct) { // no need to flush
            op.* += c_size;
            if (s.frame_ended) {
                s.endFrame();
                return true;
            }
            return false;
        }
        s.out_content = c_size;
        s.out_flushed = 0;
        s.stage = .flush; // pass-through to flush stage
        return false;
    }

    /// `ZSTD_compressStream_generic`.
    fn generic(s: *Stream, output: *OutBuffer, input: *InBuffer, end_op: EndDirective) Error!void {
        const in_buff = s.comp.in_buff;
        const out_buff = s.comp.out_buff;
        const stable_in = s.opts.advanced.stable_in_buffer;
        const stable_out = s.opts.advanced.stable_out_buffer;
        const iend = input.src.len;
        if (stable_in) {
            input.pos -= s.stable_in_not_consumed;
            s.stable_in_not_consumed = 0;
        }
        var ip = input.pos;
        const oend = output.dst.len;
        var op = output.pos;
        defer {
            input.pos = ip;
            output.pos = op;
        }

        while (true) switch (s.stage) {
            .init, .mt => unreachable,
            .load => {
                // (or, with a stable output, allowed to fail with
                // dstSize_tooSmall)
                if (end_op == .end and (oend - op >= frame.compressBound(iend - ip) or stable_out) and s.in_buff_pos == 0) {
                    // shortcut to compression pass directly into output buffer
                    const c_size = try s.compressEnd(output.dst[op..], input.src[ip..iend]);
                    ip = iend;
                    op += c_size;
                    s.frame_ended = true;
                    s.endFrame();
                    return;
                }
                if (!stable_in) {
                    // complete loading into inBuffer
                    const to_load = s.in_buff_target - s.in_buff_pos;
                    const loaded = @min(to_load, iend - ip);
                    @memcpy(in_buff[s.in_buff_pos..][0..loaded], input.src[ip..][0..loaded]);
                    s.in_buff_pos += loaded;
                    ip += loaded;
                    // not enough input to fill full block: stop here
                    if (end_op == .@"continue" and s.in_buff_pos < s.in_buff_target) return;
                    // empty
                    if (end_op == .flush and s.in_buff_pos == s.in_to_compress) return;
                } else {
                    // can't compress a full block: stop here, pretending
                    // to have consumed the input
                    if (end_op == .@"continue" and iend - ip < s.comp.block_size_max) {
                        s.stable_in_not_consumed = iend - ip;
                        ip = iend;
                        return;
                    }
                    // empty
                    if (end_op == .flush and ip == iend) return;
                }

                // compress current block (this stage cannot be stopped in
                // the middle)
                const i_size = if (stable_in) @min(iend - ip, s.comp.block_size_max) else s.in_buff_pos - s.in_to_compress;
                const direct = oend - op >= frame.compressBound(i_size) or stable_out;
                const c_dst = if (direct) output.dst[op..] else out_buff;
                if (!stable_in) {
                    const chunk = in_buff[s.in_to_compress..s.in_buff_pos];
                    const last_block = end_op == .end and ip == iend;
                    const c_size = if (last_block)
                        try s.compressEnd(c_dst, chunk)
                    else
                        try s.comp.compressContinue(c_dst, chunk, false);
                    s.frame_ended = last_block;
                    // prepare next block
                    s.in_buff_target = s.in_buff_pos + s.comp.block_size_max;
                    if (s.in_buff_target > in_buff.len) {
                        s.in_buff_pos = 0;
                        s.in_buff_target = s.comp.block_size_max;
                    }
                    s.in_to_compress = s.in_buff_pos;
                    if (s.afterBlock(direct, c_size, &op)) return;
                    continue;
                }
                const chunk = input.src[ip..][0..i_size];
                const last_block = end_op == .end and ip + i_size == iend;
                // consume the input before the error check, as libzstd does
                // (mirroring the buffered mode)
                ip += i_size;
                const c_size = if (last_block)
                    try s.compressEnd(c_dst, chunk)
                else
                    try s.comp.compressContinue(c_dst, chunk, false);
                s.frame_ended = last_block;
                if (s.afterBlock(direct, c_size, &op)) return;
            },
            .flush => {
                const to_flush = s.out_content - s.out_flushed;
                const flushed = @min(to_flush, oend - op);
                @memcpy(output.dst[op..][0..flushed], out_buff[s.out_flushed..][0..flushed]);
                op += flushed;
                s.out_flushed += flushed;
                // flush not fully completed, presumably because dst is too small
                if (to_flush != flushed) return;
                s.out_content = 0;
                s.out_flushed = 0;
                if (s.frame_ended) {
                    s.endFrame();
                    return;
                }
                s.stage = .load;
            },
        };
    }
};

/// The parameters of a stream's frame: sized for its pledged size, else
/// for the size hint (`ZSTD_getCParamsFromCCtxParams`), else unknown.
fn frameParams(opts: Options, pledged: ?u64) params.CParams {
    const size_hint: u64 = pledged orelse if (opts.src_size_hint) |h| h else params.unknown_size;
    return params.getOverridden(opts.level, size_hint, opts.advanced);
}

/// The workspace a stream with `opts` needs for its first frame when
/// `opts.pledged_size` or `opts.src_size_hint` is set; with neither, the
/// most any of its frames can need, whatever the input and however it
/// arrives. Without the dictionary: a copied `CDict` brings its own table
/// sizes. With `Advanced.nb_workers`, a frame over `zstdmt.job_size_min`
/// goes to the workers (`zstdmt.estimateSize`, the most they hold); with
/// no pledged size both kinds of frame may come, and the stream keeps both.
pub fn estimateSize(opts: Options) Error!usize {
    try Stream.checkOptions(opts);
    const fo: frame.Options = .{ .level = opts.level, .checksum = opts.checksum, .advanced = opts.advanced, .sequence_producer = opts.sequence_producer };
    const shared = opts.thread_pool != null;
    if (opts.advanced.nb_workers > 0) {
        if (opts.pledged_size) |p| {
            if (p > zstdmt.job_size_min) return zstdmt.estimateSize(fo, p, opts.src_size_hint, shared);
        } else return estimateSingle(opts, fo) + zstdmt.estimateSize(fo, null, opts.src_size_hint, shared);
    }
    return estimateSingle(opts, fo);
}

/// `estimateSize` for the calling thread's own context.
fn estimateSingle(opts: Options, fo: frame.Options) usize {
    if (opts.pledged_size != null or opts.src_size_hint != null)
        return frame.workspaceSize(frameParams(opts, opts.pledged_size), opts.pledged_size, fo, true);
    // Unknown, or known at the first call (which ends the frame): the need
    // grows with the size within each of the level's size classes, and a
    // size past the last class needs what an unknown one does.
    var most = frame.workspaceSize(frameParams(opts, null), null, fo, true);
    for (params.size_class_bounds) |size|
        most = @max(most, frame.workspaceSize(frameParams(opts, size), size, fo, true));
    return most;
}
