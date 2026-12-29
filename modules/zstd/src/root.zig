// SPDX-License-Identifier: MIT
//! zstd — Zstandard (RFC 8878) compressor for every level, 1-22 and the
//! negative ("fast") levels, byte-identical to libzstd 1.6.0, and a decoder
//! ported from libzstd's, one-shot and streaming.
//!
//! The compressor is a port of every libzstd strategy — `fast`, `dfast`,
//! `greedy`, `lazy`, `lazy2` (hash-chain and row match finders), `btlazy2`,
//! and the optimal parsers `btopt`, `btultra`, `btultra2` — with the frame
//! and block driver, the block pre- and post-splitters, long-distance
//! matching (which libzstd switches on at level 22 for inputs over 64 MB,
//! and at any level as the option `Advanced.long_distance_matching`),
//! and the Huffman and FSE encoders. For the same input and level it emits exactly the bytes
//! `ZSTD_compress2()` from libzstd v1.6.0 does (one-shot, content size in the
//! header, checksum optional) — that equality is what the tests pin, not
//! merely round-trips.
//!
//! `Stream` is libzstd's streaming compression (`ZSTD_compressStream2`):
//! the same bytes for the same sequence of calls. `Advanced` holds libzstd's
//! advanced parameters (`ZSTD_CCtx_setParameter`), with the same effect.
//! `Compressor` and `Stream` are reusable contexts in one workspace, which
//! `estimateCompressorSize` / `estimateStreamSize` size exactly and a
//! caller may provide (`initStatic`).
//!
//! Compression with a dictionary (`Options.dictionary`, `CDict`,
//! `Compressor.compressUsingDict` / `compressUsingCDict`) gives libzstd's
//! bytes for the dictionary set the same way -- loaded, a `CDict` copied or
//! reloaded, a prefix, or a `CDict` attached (small or unknown input sizes)
//! -- and `dict_builder` trains dictionaries as libzstd's `zdict.h` does.
//!
//! The sequence-level API (`Compressor.compressSequences`,
//! `compressSequencesAndLiterals`, `generateSequences`, a
//! `SequenceProducer` in place of the match finder) gives libzstd's bytes
//! and errors for the same sequences.
//!
//! Level 22 on an input over 64 MB uses a 128 MB window: about 820 MB of
//! match tables, as in libzstd.
//!
//! `Decompressor` / `decompress` / `decompressAlloc` decode whole frames
//! one-shot (`ZSTD_decompress`), with content checksums, concatenated and
//! skippable frames, and the frame queries (`getFrameContentSize`,
//! `decompressBound`, ...); `DecompressStream` (`ZSTD_decompressStream`)
//! and `DecompressReader` (a `std.Io.Reader`) decode in any pieces. Errors
//! carry libzstd's names. See SPEC.md.

const std = @import("std");
const frame = @import("frame.zig");
const params = @import("params.zig");
const frame_writer = @import("frame_writer.zig");
const stream = @import("stream.zig");
const dec = @import("decompress.zig");
const dstream = @import("dstream.zig");
const cdict_mod = @import("cdict.zig");
const ddict_mod = @import("ddict.zig");
const zstdmt = @import("zstdmt.zig");
const seqapi = @import("seqapi.zig");

/// Dictionary training: libzstd's cover and fastCover trainers, their
/// optimizers, `ZDICT_trainFromBuffer` and finalization, giving the same
/// finished dictionaries; see dict_builder.zig.
pub const dict_builder = @import("dict_builder.zig");
/// The seekable format (libzstd's `contrib/seekable_format`): independent
/// frames plus a seek table in a skippable frame, for reading any byte
/// range without decoding the rest. `SeekableStream` writes it (the same
/// bytes as `ZSTD_seekable_CStream`), `Seekable` reads it.
pub const seekable = @import("seekable.zig");

pub const meta = .{
    .doc = "Zstandard (RFC 8878) compressor, levels 1-22 and negative levels — byte-identical to libzstd 1.6.0 `ZSTD_compress2` and `ZSTD_compressStream2`, with libzstd's advanced parameters (magicless frames, explicit window/strategy, splitters, block size, long-distance matching as `--long`, targetCBlockSize superblocks), the sequence-level API (compressSequences, generateSequences, a block-level sequence producer) and reusable contexts in one workspace of exactly estimated size, caller-provided if wanted — and a decoder ported from libzstd's, one-shot and streaming (`ZSTD_decompressStream`, a `std.Io.Reader`), checksums, concatenated and skippable frames, frame queries",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "libzstd 1.6.0 (facebook/zstd), every strategy fast..btultra2; output checked byte-for-byte against it",
    .deps = .{},
};

pub const Options = struct {
    /// 1..22, 0 for the default (3), or negative for the faster "fast" levels
    /// (down to -131072; lower values are clamped, as libzstd does).
    level: i32 = params.default_level,
    /// Append the XXH64-based content checksum (frame header flag + 4 bytes).
    checksum: bool = false,
    /// libzstd's advanced parameters (window, hash, strategy, frame flags,
    /// ...); each left to the level by default. Same bytes as libzstd with
    /// the same parameters set.
    advanced: Advanced = .{},
    /// A dictionary, as libzstd has one set on the context
    /// (`ZSTD_CCtx_loadDictionary_advanced`, `ZSTD_CCtx_refCDict`,
    /// `ZSTD_CCtx_refPrefix_advanced`) before `ZSTD_compress2`. `.raw` is
    /// digested into a `CDict` for the call (make a `CDict` to digest it
    /// once for many frames). A decoder needs the same dictionary.
    dictionary: Dictionary = .none,
    /// `ZSTD_registerSequenceProducer`: a block-level sequence producer that
    /// replaces the level's match finder (see `SequenceProducer`); with
    /// `advanced.enable_seq_producer_fallback`, the match finder still runs
    /// for the blocks it fails on.
    sequence_producer: ?SequenceProducer = null,
    /// `ZSTD_CCtx_refThreadPool`: with `advanced.nb_workers`, the jobs run
    /// on this shared pool instead of a pool of the context's own; null
    /// (`ZSTD_CCtx_refThreadPool(cctx, NULL)`) is the context's own. The
    /// bytes are the same. The pool must outlive the context.
    thread_pool: ?*ThreadPool = null,
};

/// `ZSTD_threadPool`: worker threads, each with a compression context,
/// that any number of compressors and streams with `Advanced.nb_workers`
/// share (`Options.thread_pool`, `StreamOptions.thread_pool`) --
/// `ZSTD_createThreadPool` is `ThreadPool.create`, `ZSTD_freeThreadPool`
/// `destroy`. A context with `nb_workers` above the pool's thread count
/// runs as many jobs at once as there are threads free. Built on a
/// caller's `std.Io` when given one (its concurrency and futex), else on
/// `std.Thread`s. See SPEC.md, *Multithreading*.
pub const ThreadPool = zstdmt.ThreadPool;

/// `ZSTD_Sequence`: a match and the literals before it, as the
/// sequence-level API (`Compressor.compressSequences`,
/// `Compressor.generateSequences`) takes and gives them; offset and match
/// length 0 is a block delimiter. C-compatible layout.
pub const Sequence = seqapi.Sequence;
/// `ZSTD_SequenceFormat_e` (`Advanced.block_delimiters`).
pub const BlockDelimiters = params.BlockDelimiters;
/// A block-level sequence producer (`ZSTD_sequenceProducer_F` with its
/// state): a function pointer and a context.
pub const SequenceProducer = seqapi.SequenceProducer;
/// `ZSTD_sequenceBound`: room for every sequence and delimiter
/// `generateSequences` can give for `src_size` bytes.
pub const sequenceBound = seqapi.sequenceBound;
/// `ZSTD_mergeBlockDelimiters`: turn `generateSequences`' output into the
/// no-delimiter form; returns the new length.
pub const mergeBlockDelimiters = seqapi.mergeBlockDelimiters;
/// What the sequence-level API can fail with (libzstd's error names).
pub const SequenceError = frame.Compressor.SequenceError || error{LevelUnsupported};

/// A compression dictionary: see `Options.dictionary`.
pub const Dictionary = frame.Dict;
pub const RawDictionary = frame.RawDict;
/// A prefix (`Dictionary.prefix`, `ZSTD_CCtx_refPrefix`): raw content
/// unless told otherwise.
pub const Prefix = frame.Prefix;
/// `ZSTD_dictContentType_e`: raw content, a full zstd dictionary (magic
/// number, ID, entropy tables, repcodes, content), or either by its first
/// four bytes.
pub const DictContentType = cdict_mod.ContentType;
/// `ZSTD_CDict`: a dictionary digested once -- its match tables filled,
/// its entropy tables read -- for any number of frames and contexts.
pub const CDict = cdict_mod.CDict;
/// `ZSTD_dictAttachPref_e` (`Advanced.force_attach_dict`).
pub const DictAttachPref = params.DictAttachPref;
/// The frame parameters of `Compressor.compressUsingCDict`.
pub const FrameParams = frame.FrameParams;
/// `ZSTD_MAGIC_DICTIONARY`: the first four bytes of a full dictionary.
pub const magic_dictionary = cdict_mod.magic_dictionary;

/// libzstd's advanced compression parameters (`ZSTD_CCtx_setParameter`),
/// with its bounds.
pub const Advanced = params.Advanced;
/// `ZSTD_strategy`.
pub const Strategy = params.Strategy;
/// `ZSTD_ParamSwitch_e`: auto / enable / disable.
pub const Switch = params.Switch;
/// `ZSTD_format_e`: with or without the magic number, for both directions.
pub const Format = params.Format;

pub const Error = frame.Error || error{
    /// Level above `max_level` (22). libzstd clamps it to 22; this module
    /// refuses rather than silently compress at another level.
    LevelUnsupported,
};

/// `-Dzstd-all-strategies` (SPEC, *Build options*): false when this build
/// compresses only with `fast` and `dfast`, so that a level resolving to
/// another strategy is `error.LevelUnsupported`.
pub const all_strategies = params.all_strategies;

pub const max_level = params.max_level;
pub const min_level = params.min_level;
pub const default_level = params.default_level;

/// libzstd's parameter bounds (`ZSTD_WINDOWLOG_MAX` and friends in
/// `zstd.h`, for a 64-bit `usize` unless noted): what `Advanced` accepts.
pub const limits = struct {
    pub const window_log_min = params.window_log_min;
    /// 31, or 30 on a 32-bit `usize`.
    pub const window_log_max = params.window_log_max;
    pub const chain_log_min = params.chain_log_min;
    pub const chain_log_max = params.chain_log_max;
    pub const hash_log_min = params.hash_log_min;
    pub const hash_log_max = params.hash_log_max;
    pub const search_log_min = params.search_log_min;
    pub const search_log_max = params.search_log_max;
    pub const min_match_min = params.min_match_min;
    pub const min_match_max = params.min_match_max;
    pub const target_length_max = params.target_length_max;
    pub const overlap_log_max = params.overlap_log_max;
    /// `ZSTDMT_NBWORKERS_MAX`, `ZSTDMT_JOBSIZE_MAX` (64-bit).
    pub const nb_workers_max = params.nb_workers_max;
    pub const job_size_max = params.job_size_max;
    /// `ZSTD_LDM_HASHLOG_MAX` = `ZSTD_HASHLOG_MAX`.
    pub const ldm_hash_log_max = params.hash_log_max;
    pub const ldm_min_match_min = params.ldm_min_match_min;
    pub const ldm_min_match_max = params.ldm_min_match_max;
    pub const ldm_bucket_size_log_min = params.ldm_bucket_size_log_min;
    pub const ldm_bucket_size_log_max = params.ldm_bucket_size_log_max;
    pub const ldm_hash_rate_log_max = params.ldm_hash_rate_log_max;
};

/// `ZSTD_compressionParameters`: window, table and search sizes and the
/// strategy that a level resolves to.
pub const CParams = params.CParams;

/// `ZSTD_getCParams`: the parameters `level` uses for an input of
/// `src_size` bytes with a dictionary of `dict_size` bytes (0: none),
/// already shrunk to them. `src_size` null or 0 means unknown, as in
/// libzstd. A level above `max_level` gives `max_level`'s parameters, one
/// below `min_level` gives `min_level`'s, and 0 the default level's. What
/// a compressor finally uses can differ: advanced parameters, long-distance
/// matching and the way a dictionary is used take part there.
pub fn getCParams(level: i32, src_size: ?u64, dict_size: u64) CParams {
    const size = src_size orelse params.unknown_size;
    return params.getInternal(@min(level, max_level), if (size == 0) params.unknown_size else size, dict_size, .unknown);
}

/// `ZSTD_adjustCParams`: `cp` clamped into libzstd's bounds (`limits`;
/// as libzstd, a field above `maxInt(i32)` counts as negative and takes the
/// lower bound), then shrunk for an input of `src_size` bytes with a
/// dictionary of `dict_size` bytes (0: none) -- the window to the input and
/// the dictionary, the hash and chain tables to the window -- as
/// `getCParams` shrinks a level's. `src_size` null or 0 means unknown.
/// Nothing is shrunk for an unknown size and no dictionary; with the row
/// match finder assumed, `greedy`..`lazy2` keep `hash_log` within its 32
/// hashed bits.
pub fn adjustCParams(cp: CParams, src_size: ?u64, dict_size: u64) CParams {
    const size = src_size orelse params.unknown_size;
    return params.adjustInternal(params.clampCParams(cp), if (size == 0) params.unknown_size else size, dict_size, .unknown, .auto);
}

/// `ZSTD_VERSION_NUMBER` / `ZSTD_versionNumber()`: the libzstd release whose
/// output this module reproduces, as major * 100 * 100 + minor * 100 +
/// release.
pub const version_number: u32 = 10600;
/// `ZSTD_VERSION_STRING` / `ZSTD_versionString()`.
pub const version_string = "1.6.0";

/// Worst-case compressed size of `src_size` bytes (`ZSTD_compressBound`).
pub fn compressBound(src_size: usize) usize {
    return frame.compressBound(src_size);
}

/// Compress `src` into one frame in `dst` (`ZSTD_compress2`). Returns the
/// frame length. `dst` may have any length, as in libzstd:
/// `compressBound(src.len)` always suffices; with less, the frame is
/// libzstd's for that room (a block whose compressed form does not fit in
/// what is left is stored raw) or, where libzstd's is
/// `dstSize_tooSmall`, `error.DstSizeTooSmall` -- a frame needs a few bytes
/// more than its length while it is written (18 for the header, 6 before
/// each block). `gpa` is used for the match tables and block buffers only,
/// all freed before returning; a `Compressor` keeps them for the next
/// frame.
pub fn compress(gpa: std.mem.Allocator, dst: []u8, src: []const u8, opts: Options) Error!usize {
    var c: Compressor = .init(gpa);
    defer c.deinit();
    return c.compress(dst, src, opts);
}

/// A compression context (libzstd's `ZSTD_CCtx` with `ZSTD_compress2`),
/// reusable from frame to frame: its workspace -- match tables, block
/// states, buffers, in one allocation -- is kept while it is big enough
/// and not long three times too big, and the tables are not cleared
/// between frames (indexing goes on past the last frame, as in libzstd).
/// Every frame is the one a fresh context gives.
pub const Compressor = struct {
    ctx: frame.Compressor,
    /// The multithreaded context, made at the first frame with
    /// `Advanced.nb_workers` over 512 KB and kept for the next.
    mt: ?*zstdmt.MtCtx = null,
    /// Test seam: the workers' jobs run on the calling thread
    /// (`zstdmt.MtCtx.run_inline`); the bytes are the same.
    mt_run_inline: bool = false,

    /// Allocates nothing until the first frame.
    pub fn init(gpa: std.mem.Allocator) Compressor {
        return .{ .ctx = .initEmpty(gpa) };
    }

    /// A context in the caller's `workspace` (`ZSTD_initStaticCCtx`), which
    /// it never frees or resizes: a frame needing more than
    /// `workspace.len` bytes (`estimateCompressorSize`) fails with
    /// `error.OutOfMemory`.
    pub fn initStatic(workspace: Workspace) Compressor {
        return .{ .ctx = .initStatic(workspace) };
    }

    pub fn deinit(c: *Compressor) void {
        if (c.mt) |m| m.destroy();
        c.ctx.deinit();
        c.* = undefined;
    }

    /// See `zstd.compress`.
    pub fn compress(c: *Compressor, dst: []u8, src: []const u8, opts: Options) Error!usize {
        if (opts.level > max_level) return error.LevelUnsupported;
        const fo = frameOptions(opts);
        // ZSTD_compress2 goes through ZSTD_compressStream2, which leaves an
        // input of up to ZSTDMT_JOBSIZE_MIN to the calling thread
        if (opts.advanced.nb_workers > 0 and src.len > zstdmt.job_size_min) return c.compressMt(dst, src, fo, opts.thread_pool);
        return c.ctx.compressFrame(dst, src, fo);
    }

    /// `ZSTD_compress2` with workers: one `ZSTD_e_end` call over the whole
    /// input. The jobs compress into buffers of their own, so the room in
    /// `dst` decides only whether the frame fits: exactly its length does.
    fn compressMt(c: *Compressor, dst: []u8, src: []const u8, fo: frame.Options, pool: ?*ThreadPool) Error!usize {
        try fo.advanced.check();
        var local: frame.LocalCDict = .{ .cdict = undefined, .made = false };
        defer local.deinit();
        const setup = try c.ctx.setupStream2(fo, src.len, null, &local);
        if (c.mt == null) {
            const gpa = c.ctx.gpa orelse return error.OutOfMemory; // a static context
            c.mt = try zstdmt.MtCtx.create(gpa, fo.advanced.nb_workers, c.mt_run_inline, pool);
        }
        const mt = c.mt.?;
        try mt.initFrame(setup, src.len, pool);
        var in: stream.InBuffer = .{ .src = src };
        var out: stream.OutBuffer = .{ .dst = dst };
        const left = mt.compressStream2(&out, &in, .end) catch |e| switch (e) {
            // the input is the pledged size, and `end` follows no `continue`
            error.SrcSizeWrong, error.StageWrong => unreachable,
            else => |x| return x,
        };
        // ZSTD_compress2: "compression not completed, due to lack of output
        // space"
        if (left != 0) {
            mt.abandon();
            return error.DstSizeTooSmall;
        }
        return out.pos;
    }

    /// libzstd hands a frame of more than `ZSTDMT_JOBSIZE_MIN` with
    /// workers to its multithreaded context, which the sequence API then
    /// bypasses (its single-threaded state was never set up: it crashes or
    /// reads garbage); refused here. Smaller frames run single-threaded,
    /// as in libzstd.
    fn refuseMt(opts: Options, size: usize) error{ParameterUnsupported}!void {
        if (opts.advanced.nb_workers > 0 and size > zstdmt.job_size_min) return error.ParameterUnsupported;
    }

    fn frameOptions(opts: Options) frame.Options {
        return .{ .level = opts.level, .checksum = opts.checksum, .advanced = opts.advanced, .dict = opts.dictionary, .sequence_producer = opts.sequence_producer };
    }

    /// `ZSTD_compressSequences`: one frame of `src` from the caller's
    /// `seqs` instead of a match finder -- with a delimiter ending each
    /// block when `opts.advanced.block_delimiters` is `.explicit`, else cut
    /// into blocks here -- entropy-coded as `opts` (level, parameters,
    /// dictionary) says. Byte-identical to libzstd. Without
    /// `advanced.validate_sequences` the sequences are trusted: invalid
    /// ones give the frame libzstd gives (not a decodable one); with it,
    /// they fail with `error.ExternalSequencesInvalid`. `dst` may have any
    /// length; `compressBound(src.len)` plus 4 bytes per block delimiter
    /// is always enough.
    pub fn compressSequences(c: *Compressor, dst: []u8, seqs: []const Sequence, src: []const u8, opts: Options) SequenceError!usize {
        if (opts.level > max_level) return error.LevelUnsupported;
        try refuseMt(opts, src.len);
        return c.ctx.compressSequences(dst, seqs, src, frameOptions(opts));
    }

    /// `ZSTD_compressSequencesAndLiterals`: as `compressSequences`, from
    /// the sequences (explicit block delimiters required) and all their
    /// literals in `lits`, without the input; `content_size` is its
    /// length. No validation, no checksum, and a block that does not
    /// compress fails (`error.CannotProduceUncompressedBlock`).
    pub fn compressSequencesAndLiterals(c: *Compressor, dst: []u8, seqs: []const Sequence, lits: []const u8, content_size: usize, opts: Options) SequenceError!usize {
        if (opts.level > max_level) return error.LevelUnsupported;
        try refuseMt(opts, content_size);
        return c.ctx.compressSequencesAndLiterals(dst, seqs, lits, content_size, frameOptions(opts));
    }

    /// `ZSTD_generateSequences` (deprecated in libzstd, "for debugging"):
    /// the sequences `compress` would encode for `src` with `opts`, each
    /// block's closed by a delimiter with its last literals, into `out`;
    /// returns how many. An input whose last block is under 7 bytes fails
    /// (`error.SequenceProducerFailed`), as in libzstd.
    pub fn generateSequences(c: *Compressor, out: []Sequence, src: []const u8, opts: Options) SequenceError!usize {
        if (opts.level > max_level) return error.LevelUnsupported;
        return c.ctx.generateSequences(out, src, frameOptions(opts));
    }

    /// `ZSTD_compress_usingDict`: one frame of `src` with `dict` (a full
    /// dictionary by its magic number, else raw content) loaded into the
    /// context, at `level` with every other parameter at its default and
    /// the parameters sized for the input and the dictionary together.
    /// With an empty `dict` it is `ZSTD_compressCCtx`. `dst` as in
    /// `zstd.compress`.
    pub fn compressUsingDict(c: *Compressor, dst: []u8, src: []const u8, dict: []const u8, level: i32) Error!usize {
        if (level > max_level) return error.LevelUnsupported;
        return c.ctx.compressUsingDict(dst, src, dict, level);
    }

    /// `ZSTD_compress_usingCDict_advanced` (`ZSTD_compress_usingCDict` with
    /// the default `fp`): one frame of `src` with `cdict` and its
    /// parameters, every other parameter at its default. `dst` as in
    /// `zstd.compress`.
    pub fn compressUsingCDict(c: *Compressor, dst: []u8, src: []const u8, cdict: *const CDict, fp: FrameParams) Error!usize {
        return c.ctx.compressUsingCDict(dst, src, cdict, fp);
    }

    // ---- Buffer-less compression (deprecated in libzstd in favour of the
    // streaming API; kept here as part of its API, and because
    // `ZSTD_copyCCtx` copies a context prepared by it) ----

    /// Set the context up for one frame, fed afterwards by
    /// `compressContinue` and ended by `compressEnd` (libzstd's
    /// `ZSTD_compressBegin*`). No thread of its own: `nb_workers` does not
    /// apply. A dictionary is used by reference: its bytes (or the `CDict`)
    /// must stay until the frame ends -- and while a copy
    /// (`copyFrom`) of this context compresses.
    pub fn begin(c: *Compressor, how: Begin) Error!void {
        switch (how) {
            .level => |b| {
                if (b.level > max_level) return error.LevelUnsupported;
                try c.ctx.beginUsingDict(b.dict, b.level);
            },
            .advanced => |b| try c.ctx.beginAdvanced(b.dict, b.cparams, b.frame, b.pledged_size),
            .cdict => |b| _ = try c.ctx.beginUsingCDictAdvanced(b.cdict, b.frame, b.pledged_size),
        }
    }

    /// `ZSTD_compressContinue`: the frame header on the first call, then
    /// `src` as blocks, none of them the last. The input so far must stay
    /// where it was, unmodified, within the window: it is the history the
    /// next calls match against (input that does not follow the previous
    /// call's in memory starts a new segment, the old one kept as the
    /// extDict; input overwriting it cuts it short). `dst` may have any
    /// size: too little room is `error.DstSizeTooSmall`, and the frame
    /// cannot go on (as in libzstd). `compressBound(src.len)` plus 18 bytes
    /// for the header is always enough.
    pub fn compressContinue(c: *Compressor, dst: []u8, src: []const u8) BufferlessError!usize {
        if (c.ctx.stage == .created) return error.StageWrong; // missing init (ZSTD_compressBegin)
        return c.ctx.compressContinue(dst, src, false);
    }

    /// `ZSTD_compressEnd`: `src` as the last blocks (an empty one when
    /// needed), then the checksum; a pledged size must be met exactly
    /// (`error.SrcSizeWrong`). The context then needs another `begin`.
    pub fn compressEnd(c: *Compressor, dst: []u8, src: []const u8) BufferlessError!usize {
        if (c.ctx.stage == .created) return error.StageWrong; // missing init (ZSTD_compressBegin)
        const n = try c.ctx.compressContinue(dst, src, true);
        const m = try c.ctx.writeEpilogue(dst[n..]);
        if (c.ctx.pledged) |p| if (p != c.ctx.consumed) return error.SrcSizeWrong;
        return n + m;
    }

    /// `ZSTD_copyCCtx`: this context set up as a copy of `prepared`, which
    /// must have been through `begin` and nothing since
    /// (`error.StageWrong`), for a frame of `pledged_size` bytes -- null, or
    /// 0 as in libzstd, is an unknown size, which leaves the size out of
    /// the header. What it saves is `begin`'s work, loading a dictionary
    /// above all. Frames from the copy are libzstd's frames from its copy,
    /// which are not always those `prepared` would give: the copy keeps the
    /// table parameters, tables, window, dictionary ID and entropy tables,
    /// but not the row match finder's tags (`greedy`..`lazy2`, levels 5..12
    /// by default: this context keeps its own, so its earlier frames can
    /// show), an attached `CDict` (a `.cdict` begun for a small or unknown
    /// size), long-distance matching's table, nor any other parameter:
    /// frame parameters are the content size (when known), no checksum and
    /// the dictionary ID, and the rest are the defaults (a new libzstd
    /// context's). What `prepared` references (a dictionary's bytes, a
    /// `CDict`) must outlive the copy's frame. Allocates only when this
    /// context's workspace is too small; a static one fails with
    /// `error.OutOfMemory`.
    pub fn copyFrom(c: *Compressor, prepared: *const Compressor, pledged_size: ?u64) BufferlessError!void {
        const pledged: ?u64 = if (pledged_size) |n| (if (n == 0) null else n) else null;
        try c.ctx.copyFrom(&prepared.ctx, pledged);
    }

    /// The bytes the workspace holds now (`ZSTD_sizeof_CCtx` less the
    /// context itself).
    pub fn workspaceSize(c: *const Compressor) usize {
        return c.ctx.ws.len;
    }
};

/// How `Compressor.begin` sets a context up (the `ZSTD_compressBegin*`
/// family). A dictionary is a full one by its magic number, else raw
/// content.
pub const Begin = union(enum) {
    /// `ZSTD_compressBegin_usingDict` (`ZSTD_compressBegin` without a
    /// dictionary): `level`'s parameters for an unknown size and a
    /// dictionary of `dict.len` bytes; no content size in the header, no
    /// checksum.
    level: struct { level: i32 = default_level, dict: []const u8 = &.{} },
    /// `ZSTD_compressBegin_advanced`: explicit parameters (see
    /// `getCParams`; out of libzstd's bounds is
    /// `error.ParameterOutOfBound`), frame parameters, and the frame's size
    /// (null: unknown); every other parameter at its default.
    advanced: struct { cparams: CParams, frame: FrameParams = .{}, dict: []const u8 = &.{}, pledged_size: ?u64 = null },
    /// `ZSTD_compressBegin_usingCDict_advanced`
    /// (`ZSTD_compressBegin_usingCDict`: `.{ .content_size = false }` and
    /// an unknown size): the CDict's parameters, as
    /// `compressUsingCDict` takes them for the size.
    cdict: struct { cdict: *const CDict, frame: FrameParams = .{ .content_size = false }, pledged_size: ?u64 = null },
};

/// What the buffer-less calls can fail with besides `Error`.
pub const BufferlessError = Error || error{
    /// `stage_wrong`: `compressContinue`/`compressEnd` without a `begin`;
    /// `copyFrom` of a context not just begun.
    StageWrong,
    /// `srcSize_wrong`: more input than pledged, or less at the end.
    SrcSizeWrong,
};

/// A caller's workspace for `Compressor.initStatic` / `Stream.initStatic`.
pub const Workspace = frame.Workspace;
pub const workspace_alignment = frame.workspace_alignment;

/// The exact workspace a `Compressor` allocates to compress `src_size`
/// bytes with `opts` (`ZSTD_estimateCCtxSize_usingCCtxParams`, for this
/// port's layout, not libzstd's number); null for the most that any input
/// size needs (`ZSTD_estimateCCtxSize`). With `Advanced.nb_workers`, an
/// input over `zstdmt.job_size_min` goes to the workers: the most they hold
/// (`zstdmt.estimateSize`; libzstd refuses to estimate with workers) -- with
/// `opts.thread_pool`, less the workers' workspaces, which are the pool's;
/// null counts both kinds of input, which one context keeps side by side.
pub fn estimateCompressorSize(src_size: ?u64, opts: Options) Error!usize {
    if (opts.level > max_level) return error.LevelUnsupported;
    try opts.advanced.check();
    const fo: frame.Options = .{ .level = opts.level, .checksum = opts.checksum, .advanced = opts.advanced, .sequence_producer = opts.sequence_producer };
    const shared = opts.thread_pool != null;
    if (opts.advanced.nb_workers > 0) {
        if (src_size) |n| {
            if (n > zstdmt.job_size_min) return zstdmt.estimateSize(fo, n, null, shared);
        } else return estimateCompressorSingle(null, fo) + zstdmt.estimateSize(fo, null, null, shared);
    }
    return estimateCompressorSingle(src_size, fo);
}

/// `estimateCompressorSize` for the calling thread's own context.
fn estimateCompressorSingle(src_size: ?u64, fo: frame.Options) usize {
    if (src_size) |n| return frame.workspaceSize(params.getOverridden(fo.level, n, fo.advanced), n, fo, false);
    // The need grows with the size within each size class; past the last
    // class it stops growing once the window no longer shrinks to the
    // input, which the largest size stands for.
    const largest = params.unknown_size - 1;
    var most = frame.workspaceSize(params.getOverridden(fo.level, largest, fo.advanced), largest, fo, false);
    for (params.size_class_bounds) |n|
        most = @max(most, frame.workspaceSize(params.getOverridden(fo.level, n, fo.advanced), n, fo, false));
    return most;
}

/// The exact workspace a `Stream` with `opts` allocates for its first
/// frame when `opts.pledged_size` or `opts.src_size_hint` is set (with a
/// hint, for every frame); with neither, the most any of its frames can
/// need (`ZSTD_estimateCStreamSize`).
pub fn estimateStreamSize(opts: StreamOptions) StreamError!usize {
    return stream.estimateSize(opts);
}

/// `ZSTD_SKIPPABLEHEADERSIZE`.
pub const skippable_header_size = dec.skippable_header_size;

pub const SkippableError = error{
    /// `dst` holds fewer than `src.len + skippable_header_size` bytes.
    NoSpaceLeft,
    /// `src` is 4 GiB or more (`srcSize_wrong`).
    SrcSizeWrong,
    /// `magic_variant` above 15 (`parameter_outOfBound`).
    ParameterOutOfBound,
};

/// `ZSTD_writeSkippableFrame`: a skippable frame holding `src`, with magic
/// number 0x184D2A50 + `magic_variant` (0..15). Decoders pass over it;
/// `readSkippableFrame` gives `src` back. Returns the bytes written.
pub fn writeSkippableFrame(dst: []u8, src: []const u8, magic_variant: u32) SkippableError!usize {
    if (dst.len < src.len + skippable_header_size) return error.NoSpaceLeft;
    if (src.len > std.math.maxInt(u32)) return error.SrcSizeWrong;
    if (magic_variant > 15) return error.ParameterOutOfBound;
    std.mem.writeInt(u32, dst[0..4], dec.magic_skippable_start + magic_variant, .little);
    std.mem.writeInt(u32, dst[4..8], @intCast(src.len), .little);
    @memcpy(dst[skippable_header_size..][0..src.len], src);
    return src.len + skippable_header_size;
}

/// A `std.Io.Writer` that emits one frame per buffer fill and per flush
/// (see frame_writer.zig): independent frames, not libzstd's streaming
/// bytes -- `StreamWriter` gives those.
pub const FrameWriter = frame_writer.FrameWriter;
pub const FrameWriterOptions = frame_writer.Options;

/// A `std.Io.Writer` over `Stream`: one frame, libzstd's
/// `ZSTD_compressStream2` bytes for writes as `continue`, `flush` as flush
/// and `finish` as end (see stream_writer.zig).
pub const StreamWriter = @import("stream_writer.zig").StreamWriter;

/// Streaming compression, byte-identical to libzstd's `ZSTD_compressStream2`
/// for the same sequence of calls (see stream.zig), frame after frame on
/// one context.
pub const Stream = stream.Stream;
pub const StreamOptions = stream.Options;
pub const StreamError = stream.Error;
pub const EndDirective = stream.EndDirective;
pub const FrameProgression = stream.FrameProgression;
pub const InBuffer = stream.InBuffer;
pub const OutBuffer = stream.OutBuffer;
pub const stream_max_level = stream.max_level;

/// Decoding context (libzstd's `ZSTD_DCtx`): reuse it across calls to
/// avoid reallocating its ~160 KB of tables, or place them in a caller's
/// `Workspace` (`initStatic`, `ZSTD_initStaticDCtx`).
pub const Decompressor = dec.Decompressor;
/// `ZSTD_estimateDCtxSize`: the memory a `Decompressor` holds besides its
/// handle, exactly (this port's, not libzstd's number), and the smallest
/// workspace `Decompressor.initStatic` takes.
pub const estimateDecompressorSize = dec.estimateDCtxSize;
pub const DecompressOptions = dec.Options;
/// Errors named after libzstd's error codes (`ZSTD_error_*`).
pub const DecompressError = dec.Error;
pub const FrameHeader = dec.FrameHeader;
pub const FrameType = dec.FrameType;
pub const HeaderResult = dec.HeaderResult;
pub const SkippableFrame = dec.SkippableFrame;
pub const getFrameHeader = dec.getFrameHeader;
pub const getFrameHeaderAdvanced = dec.getFrameHeaderAdvanced;
pub const frameHeaderSize = dec.frameHeaderSize;
pub const getFrameContentSize = dec.getFrameContentSize;
pub const findFrameCompressedSize = dec.findFrameCompressedSize;
pub const findDecompressedSize = dec.findDecompressedSize;
pub const decompressBound = dec.decompressBound;
pub const decompressionMargin = dec.decompressionMargin;
pub const readSkippableFrame = dec.readSkippableFrame;
pub const getDictIdFromFrame = dec.getDictIdFromFrame;
pub const isFrame = dec.isFrame;
pub const isSkippableFrame = dec.isSkippableFrame;

/// A digested dictionary for decompression (`ZSTD_DDict`): entropy
/// tables read once from a zstd-format dictionary and reused across
/// frames. See `Decompressor`'s and `DecompressStream`'s `ddict` /
/// `ddicts` options, and ddict.zig for the history/entropy semantics.
pub const DDict = ddict_mod.DDict;
/// `ZSTD_getDictID_fromDict`: 0 when `dict` is not a conformant
/// zstd-format dictionary (it can still be loaded, as a content-only
/// dictionary).
pub const getDictId = ddict_mod.getDictId;
/// `ZSTD_getDictID_fromFrame`: the dictionary ID the frame at the start
/// of `src` requires to decode (0 = none, or the header could not be
/// read). Same as `getDictIdFromFrame`, libzstd's exact name.
pub const getFrameDictId = dec.getDictIdFromFrame;

/// Streaming decompression (`ZSTD_decompressStream`): input and output in
/// any pieces, through a window-sized output ring (or straight into a
/// stable output buffer); frames asking for more than 2^27 bytes of window
/// are refused unless `window_log_max` allows them.
pub const DecompressStream = dstream.DecompressStream;
pub const DecompressStreamOptions = dstream.Options;
pub const DecompressStreamError = dstream.Error;
/// A `std.Io.Reader` of the decompressed content of another reader.
pub const DecompressReader = dstream.Reader;
/// `ZSTD_estimateDStreamSize`: the memory a `DecompressStream` with these
/// options holds besides its handle for a frame of window `window_size`
/// and unknown content size -- exactly, and an upper bound for any frame
/// with a smaller window; the smallest workspace
/// `DecompressStream.initStatic` decodes such frames in. See
/// dstream.zig.
pub const estimateDecompressStreamSize = dstream.estimateSize;
/// `ZSTD_estimateDStreamSize_fromFrame`: as `estimateDecompressStreamSize`,
/// exactly for the frame whose header starts `src`.
pub const estimateDecompressStreamSizeFromFrame = dstream.estimateSizeFromFrame;

/// Decode every frame in `src` into `dst` (`ZSTD_decompress`): returns
/// the number of bytes written. Concatenated and skippable frames are
/// allowed; content checksums are verified.
pub fn decompress(gpa: std.mem.Allocator, dst: []u8, src: []const u8) (DecompressError || error{OutOfMemory})!usize {
    var d = try Decompressor.init(gpa, .{});
    defer d.deinit();
    return d.decompress(dst, src);
}

/// Decode `src` into a newly allocated buffer owned by the caller. The
/// buffer is sized from the frame headers (`findDecompressedSize`), or
/// from `decompressBound` when a frame does not record its size; either
/// way at most `max_size` bytes, beyond which the call fails with
/// `error.DstSizeTooSmall`.
pub fn decompressAlloc(gpa: std.mem.Allocator, src: []const u8, max_size: usize) (DecompressError || error{OutOfMemory})![]u8 {
    const size: usize = if (try findDecompressedSize(src)) |n| blk: {
        if (n > max_size) return error.DstSizeTooSmall;
        break :blk @intCast(n);
    } else @intCast(@min(try decompressBound(src), max_size));
    const buf = try gpa.alloc(u8, size);
    errdefer gpa.free(buf);
    const n = try decompress(gpa, buf, src);
    return gpa.realloc(buf, n) catch buf[0..n];
}

/// Compress `src` into a newly allocated frame owned by the caller.
pub fn compressAlloc(gpa: std.mem.Allocator, src: []const u8, opts: Options) Error![]u8 {
    const buf = try gpa.alloc(u8, compressBound(src.len));
    errdefer gpa.free(buf);
    const n = try compress(gpa, buf, src, opts);
    return gpa.realloc(buf, n) catch buf[0..n];
}

test {
    _ = @import("bitstream.zig");
    _ = @import("fill.zig");
    _ = @import("hist.zig");
    _ = @import("fse.zig");
    _ = @import("huf.zig");
    _ = @import("sequences.zig");
    _ = @import("literals.zig");
    _ = @import("params.zig");
    _ = @import("match.zig");
    _ = @import("lazy.zig");
    _ = @import("opt.zig");
    _ = @import("ldm.zig");
    _ = @import("superblock.zig");
    _ = @import("presplit.zig");
    _ = @import("frame.zig");
    _ = @import("seqapi.zig");
    _ = @import("seq_test.zig");
    _ = @import("testdata/seqgen.zig");
    _ = @import("cdict.zig");
    _ = @import("dict_test.zig");
    _ = @import("cdict_open_test.zig");
    _ = @import("frame_open_test.zig");
    _ = @import("codec_open_test.zig");
    _ = @import("open8_test.zig");
    _ = @import("chunk_test.zig");
    _ = @import("opt_open_test.zig");
    _ = @import("open12_test.zig");
    _ = @import("open13_test.zig");
    _ = @import("frame_writer.zig");
    _ = @import("stream_writer.zig");
    _ = @import("stream.zig");
    _ = @import("stream_test.zig");
    _ = @import("zstdmt.zig");
    _ = @import("mt_test.zig");
    _ = @import("room_test.zig");
    _ = @import("room_sweep_test.zig");
    _ = @import("dbits.zig");
    _ = @import("huf_dec.zig");
    _ = @import("dblock.zig");
    _ = @import("ddict.zig");
    _ = @import("decompress.zig");
    _ = @import("dstream.zig");
    _ = @import("dstream_test.zig");
    _ = @import("sweep_dec_test.zig");
    _ = @import("seekable_test.zig");
    _ = @import("decoder_test.zig");
    _ = @import("inplace_test.zig");
    _ = @import("dmut_test.zig");
    _ = @import("dopen_test.zig");
    _ = @import("dopen2_test.zig");
    _ = @import("emut_test.zig");
    _ = @import("entropy_kat_test.zig");
    _ = @import("emut2_test.zig");
    _ = @import("decoder_dict_test.zig");
    _ = @import("golden_test.zig");
    _ = @import("param_test.zig");
    _ = @import("context_test.zig");
    _ = @import("dctx_test.zig");
    _ = @import("copy_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("block_asm_test.zig");
    _ = @import("dict_builder.zig");
    _ = @import("zdict.zig");
    _ = @import("dict_golden_test.zig");
    _ = @import("test_long.zig");
    _ = @import("sweep_enc_test.zig");
    _ = @import("upstream160_test.zig");
}

/// Decode with std. std's own checksum verification is a TODO panic in the
/// streaming path (0.16), so a checksummed frame is checked here instead.
fn stdDecompress(gpa: std.mem.Allocator, compressed: []const u8, has_checksum: bool) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var in: std.Io.Reader = .fixed(compressed);
    var d: std.compress.zstd.Decompress = .init(&in, &.{}, .{ .verify_checksum = false });
    _ = try d.reader.streamRemaining(&out.writer);
    const plain = try out.toOwnedSlice();
    errdefer gpa.free(plain);
    try std.testing.expectEqual(has_checksum, compressed[4] & 4 != 0);
    if (has_checksum) {
        const want: u32 = @truncate(std.hash.XxHash64.hash(0, plain));
        try std.testing.expectEqual(want, std.mem.readInt(u32, compressed[compressed.len - 4 ..][0..4], .little));
    }
    return plain;
}

test "empty input is the 9-byte frame libzstd emits" {
    const gpa = std.testing.allocator;
    const z = try compressAlloc(gpa, "", .{});
    defer gpa.free(z);
    try std.testing.expectEqualSlices(u8, &.{ 0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00 }, z);
}

test "round trip through std's decoder and this one at every implemented level" {
    if (!@import("params.zig").all_strategies) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var src: [40000]u8 = undefined;
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const words = [_][]const u8{ "alpha ", "beta ", "gamma ", "delta,", "42;", "\n", "zstd " };
    var i: usize = 0;
    while (i < src.len) {
        const w = words[prng.random().uintLessThan(usize, words.len)];
        const n = @min(w.len, src.len - i);
        @memcpy(src[i..][0..n], w[0..n]);
        i += n;
    }
    for ([_]i32{ -5, -1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 16, 19, 21, 22 }) |level| {
        for ([_]bool{ false, true }) |ck| {
            const z = try compressAlloc(gpa, &src, .{ .level = level, .checksum = ck });
            defer gpa.free(z);
            try std.testing.expect(z.len < src.len / 2);
            const back = try stdDecompress(gpa, z, ck);
            defer gpa.free(back);
            try std.testing.expectEqualSlices(u8, &src, back);
            const ours = try decompressAlloc(gpa, z, src.len);
            defer gpa.free(ours);
            try std.testing.expectEqualSlices(u8, &src, ours);
        }
    }
}

test "levels above 22 are refused, not clamped" {
    var buf: [64]u8 = undefined;
    try std.testing.expectError(error.LevelUnsupported, compress(std.testing.allocator, &buf, "x", .{ .level = 23 }));
}

test "a level whose strategy this build leaves out is refused, the others compress (zstd-all-strategies)" {
    // levels 1 and 3 resolve to fast and dfast, level 19 to btultra2, at any size
    var buf: [256]u8 = undefined;
    const src = "refusal refusal refusal refusal refusal refusal";
    for ([_]i32{ 1, 3, 19 }) |level| {
        const want_ok = params.all_strategies or level < 5;
        if (want_ok) {
            const n = try compress(std.testing.allocator, &buf, src, .{ .level = level });
            var back: [src.len]u8 = undefined;
            try std.testing.expectEqual(src.len, try decompress(std.testing.allocator, &back, buf[0..n]));
        } else {
            try std.testing.expectError(error.LevelUnsupported, compress(std.testing.allocator, &buf, src, .{ .level = level }));
        }
    }
}

test "a skippable frame is written as libzstd writes it and read back" {
    var buf: [16]u8 = undefined;
    const n = try writeSkippableFrame(&buf, "hey", 5);
    try std.testing.expectEqualSlices(u8, &.{ 0x55, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 'h', 'e', 'y' }, buf[0..n]);
    var back: [3]u8 = undefined;
    const r = try readSkippableFrame(&back, buf[0..n]);
    try std.testing.expectEqual(@as(u32, 5), r.magic_variant);
    try std.testing.expectEqualSlices(u8, "hey", &back);
    try std.testing.expectError(error.ParameterOutOfBound, writeSkippableFrame(&buf, "hey", 16));
    try std.testing.expectError(error.NoSpaceLeft, writeSkippableFrame(buf[0..10], "hey", 0));
    // decoders pass over it
    const z = try compressAlloc(std.testing.allocator, "abc", .{});
    defer std.testing.allocator.free(z);
    var both: [64]u8 = undefined;
    @memcpy(both[0..n], buf[0..n]);
    @memcpy(both[n..][0..z.len], z);
    var out: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 3), try decompress(std.testing.allocator, &out, both[0 .. n + z.len]));
}

test "a destination below the bound: libzstd's frame, or DstSizeTooSmall where libzstd fails" {
    // zref: a 14-byte frame, which libzstd writes into 18 bytes of room (the
    // header asks for ZSTD_FRAMEHEADERSIZE_MAX) and not into 17
    const want = [_]u8{ 0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x05, 0x29, 0x00, 0x00, 'h', 'e', 'l', 'l', 'o' };
    var buf: [18]u8 = undefined;
    const gpa = std.testing.allocator;
    try std.testing.expectEqualSlices(u8, &want, buf[0..try compress(gpa, &buf, "hello", .{})]);
    try std.testing.expectError(error.DstSizeTooSmall, compress(gpa, buf[0..17], "hello", .{}));
    try std.testing.expectError(error.DstSizeTooSmall, compress(gpa, buf[0..0], "hello", .{}));
    var c: Compressor = .init(gpa);
    defer c.deinit();
    try std.testing.expectEqualSlices(u8, &want, buf[0..try c.compressUsingDict(&buf, "hello", "", 3)]);
    try std.testing.expectError(error.DstSizeTooSmall, c.compressUsingDict(buf[0..17], "hello", "", 3));
}

test "version: libzstd 1.6.0" {
    try std.testing.expectEqual(@as(u32, 10600), version_number);
    try std.testing.expectEqualStrings("1.6.0", version_string);
}
