// SPDX-License-Identifier: BSD-3-Clause AND MIT (port of libzstd 1.5.7 -- see ../NOTICE)
//! Match finders for the `fast` and `dfast` strategies, and the match state
//! every strategy shares (the lazy and binary-tree ones live in `lazy.zig`,
//! the optimal parser in `opt.zig`).
//!
//! Port of the no-dictionary paths of libzstd lib/compress/zstd_fast.c and
//! lib/compress/zstd_double_fast.c, with the window helpers and hashes of
//! lib/compress/zstd_compress_internal.h (v1.5.7).
//!
//! Positions are libzstd *indices*: the whole input is one contiguous prefix
//! and index `i` names `src[i - window_start]`. libzstd starts indexing at 2 so
//! that a zero in a hash table always means "empty"; keeping the same numbers
//! keeps every table comparison and every repeat-offset bound identical.

const std = @import("std");
const params = @import("params.zig");
const sequences = @import("sequences.zig");
const lazy = @import("lazy.zig");
const opt = @import("opt.zig");
const ldm = @import("ldm.zig");
const block_asm = @import("block_asm.zig");
const builtin = @import("builtin");
const SeqStore = sequences.SeqStore;

/// `ZSTD_WINDOW_START_INDEX`.
pub const window_start = 2;
/// `HASH_READ_SIZE`.
pub const hash_read_size = 8;
/// `kSearchStrength`.
pub const search_strength = 8;
/// `ZSTD_ROW_HASH_CACHE_SIZE`.
pub const row_hash_cache_size = 8;

pub const MatchState = struct {
    src: []const u8,
    cp: params.CParams,
    hash_table: []u32,
    /// dfast: the short-hash table; greedy..lazy2 without the row match
    /// finder: the hash chains; btlazy2: the binary tree, two entries per
    /// position (`chainTable` in libzstd). Empty otherwise.
    chain_table: []u32,
    /// Row match finder only: one tag byte per `hash_table` slot; the first
    /// byte of each row holds the row's head (`tagTable`).
    tag_table: []u8 = &.{},
    /// `src[0]` is index `src_base`: the prefix segment, libzstd's
    /// `window.base + src_base` up to `window.nextSrc`.
    src_base: u32 = window_start,
    /// The extDict segment (`window.dictBase`): `dict[0]` is index
    /// `dict_base`; only `low_limit`..`dict_limit` of it is valid. Empty
    /// until a stream's input stops being contiguous (see `windowUpdate`).
    dict: []const u8 = &.{},
    dict_base: u32 = window_start,
    /// A stream's input buffer. An extDict inside it stays readable up to
    /// the buffer's end: libzstd's 8-byte reads near the segment's end
    /// (dfast) run a byte past it, into whatever the buffer holds there.
    buffer: []const u8 = &.{},
    /// `window.lowLimit` / `window.dictLimit`: indices below `dict_limit`
    /// are in `dict`, and none below `low_limit` is valid.
    low_limit: u32 = window_start,
    dict_limit: u32 = window_start,
    /// `window.nbOverflowCorrections`.
    n_overflow_corrections: u32 = 0,
    /// Blocks the extDict variant of a match finder searched (not those it
    /// handed to the plain variant because the window had left the extDict
    /// behind). Not libzstd's; tests read it here.
    n_ext_dict_blocks: u32 = 0,
    /// First index the lazy match finders have not inserted yet.
    next_to_update: u32 = window_start,
    /// `greedy`/`lazy`/`lazy2` search the row match finder rather than the
    /// hash chain (`ZSTD_resolveRowMatchFinderMode`).
    use_row: bool = false,
    /// Row match finder: `rowHashLog` (hash_log - rowLog) and hash salt.
    row_hash_log: u32 = 0,
    hash_salt: u64 = 0,
    hash_salt_entropy: u32 = 0,
    hash_cache: [row_hash_cache_size]u32 = @splat(0),
    lazy_skipping: bool = false,
    /// `minMatch` 3 with the optimal parser: newest index per 3-byte hash
    /// (`hashTable3`, `hashLog3`).
    hash_table3: []u32 = &.{},
    hash_log3: u32 = 0,
    /// btopt and up: the parser's statistics and scratch tables.
    opt: ?*opt.State = null,
    /// The block's long-distance matches while the optimal parser runs on
    /// it (`ms->ldmSeqStore`); the parser reads a copy.
    ldm_seq_store: ?*const ldm.RawSeqStore = null,
    /// `loadedDictEnd`: the index just past a dictionary loaded into (or
    /// copied into) this window, while it is valid; 0 without one. While
    /// it is set, the whole window counts as reachable (a dictionary is
    /// valid as long as one byte of it is in the window), and it is reset
    /// once the input has gone a window past it.
    loaded_dict_end: u32 = 0,
    /// `dictMatchState`: an attached `CDict`'s match state, searched beside
    /// this window (its indices sit just below the window's). Only the
    /// match finders' `dictMatchState` variants read it; see SPEC.md,
    /// *Dictionaries*, for how to add one.
    dict_match_state: ?*const MatchState = null,
    /// `dedicatedDictSearch`: a `CDict`'s match state whose hash table is
    /// laid out in buckets for the dedicated dictionary search
    /// (`lazy.ddsLoadDictionary`). Never set on a context's own.
    dedicated_dict_search: bool = false,
    /// `forceNonContiguous`: the next chunk starts a new segment even if it
    /// follows the window in memory (`Advanced.deterministic_ref_prefix`
    /// after a dictionary was loaded).
    force_non_contiguous: bool = false,
    /// `prefetchCDictTables`: the `dictMatchState` blocks of `fast` and
    /// `dfast` prefetch the attached CDict's tables first.
    prefetch_cdict_tables: bool = false,

    pub inline fn at(ms: *const MatchState, idx: usize) u8 {
        return ms.src[idx - ms.src_base];
    }
    pub inline fn read32(ms: *const MatchState, idx: usize) u32 {
        return std.mem.readInt(u32, ms.src[idx - ms.src_base ..][0..4], .little);
    }
    pub inline fn read64(ms: *const MatchState, idx: usize) u64 {
        return std.mem.readInt(u64, ms.src[idx - ms.src_base ..][0..8], .little);
    }
    /// The prefix bytes at indices `from`..`to`.
    pub inline fn bytes(ms: *const MatchState, from: usize, to: usize) []const u8 {
        return ms.src[from - ms.src_base .. to - ms.src_base];
    }

    /// The byte at `idx` of whichever segment holds it: libzstd's
    /// `(idx < prefixStart ? dictBase : base) + idx`.
    pub inline fn atSeg(ms: *const MatchState, idx: usize, prefix_start: usize) u8 {
        return if (idx < prefix_start) ms.dict[idx - ms.dict_base] else ms.src[idx - ms.src_base];
    }
    pub inline fn read32Seg(ms: *const MatchState, idx: usize, prefix_start: usize) u32 {
        const s = if (idx < prefix_start) ms.dict[idx - ms.dict_base ..] else ms.src[idx - ms.src_base ..];
        return std.mem.readInt(u32, s[0..4], .little);
    }
    pub inline fn read64Seg(ms: *const MatchState, idx: usize, prefix_start: usize) u64 {
        const s = if (idx < prefix_start) ms.dict[idx - ms.dict_base ..] else ms.src[idx - ms.src_base ..];
        return std.mem.readInt(u64, s[0..8], .little);
    }

    /// `ZSTD_window_hasExtDict`.
    pub inline fn hasExtDict(ms: *const MatchState) bool {
        return ms.low_limit < ms.dict_limit;
    }

    /// `ZSTD_window_update` (see `updateWindow`).
    pub fn windowUpdate(ms: *MatchState, chunk: []const u8, force_non_contiguous: bool) bool {
        return updateWindow(ms, chunk, force_non_contiguous);
    }

    /// `ZSTD_getLowestMatchIndex`: the lowest index a match may start at,
    /// in the extDict or the prefix. With a dictionary loaded it is the
    /// whole window: the dictionary is invalidated (`loaded_dict_end` reset)
    /// as soon as it is not valid for a whole block.
    pub fn lowestMatchIndex(ms: *const MatchState, curr: u32) u32 {
        const max_distance: u32 = @as(u32, 1) << @intCast(ms.cp.window_log);
        const lowest_valid = ms.low_limit;
        const within_window = if (curr - lowest_valid > max_distance) curr - max_distance else lowest_valid;
        const is_dictionary = ms.loaded_dict_end != 0;
        return if (is_dictionary) lowest_valid else within_window;
    }

    /// `ZSTD_count_2segments` over indices: a match in the extDict
    /// (`m_end` is the extDict's end, the prefix start) may run into
    /// `m_end`, where libzstd goes on counting against `i_start` (the
    /// prefix's first byte). With `m_end == i_end` the match is in the
    /// prefix, which it cannot outrun, so it is a plain `count`.
    pub fn count2Segments(ms: *const MatchState, p_in: usize, p_match: usize, i_end: usize, m_end: usize, i_start: usize) usize {
        if (m_end == i_end) return ms.count(p_in, p_match, i_end);
        const v_end = if (p_match > m_end) p_in else @min(p_in + (m_end - p_match), i_end);
        const match_length = ms.countDict(p_in, p_match, v_end);
        if (p_match + match_length != m_end) return match_length;
        return match_length + ms.count(p_in + match_length, i_start, i_end);
    }

    /// `ZSTD_count` with both sides in the extDict (`binary tree insertion
    /// of a position that is itself in the extDict).
    pub fn countInDict(ms: *const MatchState, p_in: usize, p_match: usize, p_limit: usize) usize {
        if (p_limit <= p_in) return 0;
        const n = p_limit - p_in;
        return countRuns(ms.dict[p_in - ms.dict_base ..][0..n], ms.dict[p_match - ms.dict_base ..][0..n]);
    }

    /// `ZSTD_count` with the match side in the extDict.
    fn countDict(ms: *const MatchState, p_in: usize, p_match: usize, p_limit: usize) usize {
        if (p_limit <= p_in) return 0;
        const n = p_limit - p_in;
        return countRuns(ms.src[p_in - ms.src_base ..][0..n], ms.dict[p_match - ms.dict_base ..][0..n]);
    }

    /// `ZSTD_count`: length of the common run at `p_in` and `p_match`,
    /// not reading at or past `p_limit` on the `p_in` side.
    pub fn count(ms: *const MatchState, p_in: usize, p_match: usize, p_limit: usize) usize {
        const s = ms.src;
        var i = p_in - ms.src_base;
        var m = p_match - ms.src_base;
        const lim = p_limit - ms.src_base;
        const start = i;
        while (i + 8 <= lim) {
            const d = std.mem.readInt(u64, s[i..][0..8], .little) ^ std.mem.readInt(u64, s[m..][0..8], .little);
            if (d != 0) return i - start + (@ctz(d) >> 3);
            i += 8;
            m += 8;
        }
        while (i < lim and s[i] == s[m]) {
            i += 1;
            m += 1;
        }
        return i - start;
    }

    /// `ZSTD_hashPtr` for `mls` in 4..8.
    pub inline fn hash(ms: *const MatchState, idx: usize, h_bits: u32, mls: u32) usize {
        return ms.hashSalted(idx, h_bits, mls, 0);
    }

    /// `ZSTD_hashPtrSalted`: `h_bits` up to 32.
    pub inline fn hashSalted(ms: *const MatchState, idx: usize, h_bits: u32, mls: u32, salt: u64) usize {
        const sh: u6 = @intCast(64 - h_bits);
        return switch (mls) {
            5 => @intCast((((ms.read64(idx) << 24) *% prime5) ^ salt) >> sh),
            6 => @intCast((((ms.read64(idx) << 16) *% prime6) ^ salt) >> sh),
            7 => @intCast((((ms.read64(idx) << 8) *% prime7) ^ salt) >> sh),
            8 => @intCast(((ms.read64(idx) *% prime8) ^ salt) >> sh),
            else => @intCast(((ms.read32(idx) *% prime4) ^ @as(u32, @truncate(salt))) >> @intCast(32 - h_bits)),
        };
    }

    /// `ZSTD_window_enforceMaxDist(window, blockEnd, maxDist,
    /// &loadedDictEnd, &dictMatchState)` (the frame driver passes the
    /// block's start): raise the low limit to a window below `block_end_idx`
    /// once that is past a loaded dictionary, which is then invalid.
    pub fn enforceMaxDist(ms: *MatchState, block_end_idx: u32) void {
        const max_dist: u32 = @as(u32, 1) << @intCast(ms.cp.window_log);
        if (block_end_idx > max_dist +% ms.loaded_dict_end) {
            const new_low = block_end_idx - max_dist;
            if (ms.low_limit < new_low) ms.low_limit = new_low;
            if (ms.dict_limit < ms.low_limit) ms.dict_limit = ms.low_limit;
            // On reaching window size, dictionaries are invalidated
            ms.loaded_dict_end = 0;
            ms.dict_match_state = null;
        }
    }

    /// `ZSTD_checkDictValidity`: a dictionary that is not valid for the
    /// whole block ending at `block_end_idx` -- it lies more than a window
    /// back, or the window went on in another segment -- is dropped.
    pub fn checkDictValidity(ms: *MatchState, block_end_idx: u32) void {
        const max_dist: u32 = @as(u32, 1) << @intCast(ms.cp.window_log);
        const loaded_dict_end = ms.loaded_dict_end;
        std.debug.assert(block_end_idx >= loaded_dict_end);
        if (block_end_idx > loaded_dict_end +% max_dist or loaded_dict_end != ms.dict_limit) {
            ms.loaded_dict_end = 0;
            ms.dict_match_state = null;
        }
    }

    /// `ZSTD_overflowCorrectIfNeeded` for the block at indices
    /// `ip`..`iend`. Returns the correction made (0 for none): every index
    /// drops by it, and `src` loses that many bytes at the front, which is
    /// libzstd's `window.base += correction`.
    pub fn overflowCorrectIfNeeded(ms: *MatchState, frequently: bool, ip: usize, iend: usize) u32 {
        const cycle_log = params.cycleLog(ms.cp);
        const max_dist: u32 = @as(u32, 1) << @intCast(ms.cp.window_log);
        if (!needOverflowCorrection(frequently, ms.n_overflow_corrections, cycle_log, max_dist, ms.loaded_dict_end, ip, iend)) return 0;
        const correction = correctOverflow(&ms.low_limit, &ms.dict_limit, &ms.n_overflow_corrections, frequently, cycle_log, max_dist, @intCast(ip));
        // `window.base` and `window.dictBase` move up by the correction: a
        // segment whose first index would drop below `window_start` loses
        // those bytes at the front (they are outside the window).
        shiftSegment(&ms.src, &ms.src_base, correction);
        shiftSegment(&ms.dict, &ms.dict_base, correction);
        // ZSTD_reduceIndex
        reduceTable(ms.hash_table, correction, false);
        reduceTable(ms.chain_table, correction, ms.cp.strategy == .btlazy2);
        reduceTable(ms.hash_table3, correction, false);
        ms.next_to_update = if (ms.next_to_update < correction) 0 else ms.next_to_update - correction;
        // invalidate dictionaries on overflow correction
        ms.loaded_dict_end = 0;
        ms.dict_match_state = null;
        return correction;
    }

    /// `ZSTD_getLowestPrefixIndex`: the lowest index a match in the prefix
    /// may start at (all of the prefix while a dictionary is loaded: it may
    /// lie in the prefix, when the input follows it in memory).
    pub fn lowestPrefixIndex(ms: *const MatchState, curr: u32) u32 {
        const max_distance: u32 = @as(u32, 1) << @intCast(ms.cp.window_log);
        const lowest_valid = ms.dict_limit;
        const within_window = if (curr - lowest_valid > max_distance) curr - max_distance else lowest_valid;
        const is_dictionary = ms.loaded_dict_end != 0;
        return if (is_dictionary) lowest_valid else within_window;
    }
};

/// `ZSTD_window_update` of a match state or the LDM state (anything with
/// the window fields `src`, `src_base`, `dict`, `dict_base`, `buffer`,
/// `low_limit`, `dict_limit`): `chunk` is the next input to compress. Where
/// it does not follow the prefix in memory (a stream's input buffer
/// wrapped, or a new buffer), the prefix becomes the extDict and the
/// chunk starts a new prefix at the next index. Input that overwrites
/// the extDict's memory raises `low_limit` past it. `force_non_contiguous`
/// takes that path even for a contiguous chunk. Returns whether the chunk
/// was contiguous.
pub fn updateWindow(ms: anytype, chunk: []const u8, force_non_contiguous: bool) bool {
    if (chunk.len == 0) return true;
    var contiguous = true;
    // A fresh window's `nextSrc` points at nothing, so the first chunk
    // takes this path too (and changes nothing but the base).
    if (ms.src.len == 0 or @intFromPtr(chunk.ptr) != @intFromPtr(ms.src.ptr) + ms.src.len or force_non_contiguous) {
        const distance_from_base: u32 = @intCast(ms.src_base + ms.src.len);
        ms.low_limit = ms.dict_limit;
        ms.dict_limit = distance_from_base;
        ms.dict = ms.src;
        ms.dict_base = ms.src_base;
        const buf = @intFromPtr(ms.buffer.ptr);
        const old = @intFromPtr(ms.src.ptr);
        if (ms.src.len != 0 and old >= buf and old + ms.src.len <= buf + ms.buffer.len)
            ms.dict = ms.src.ptr[0 .. buf + ms.buffer.len - old];
        ms.src = chunk[0..0];
        ms.src_base = distance_from_base;
        // too small extDict
        if (ms.dict_limit - ms.low_limit < hash_read_size) ms.low_limit = ms.dict_limit;
        contiguous = false;
    }
    ms.src = ms.src.ptr[0 .. ms.src.len + chunk.len];
    // if input and dictionary overlap: reduce dictionary (area presumed
    // modified by input)
    if (ms.low_limit < ms.dict_limit) {
        const dict_origin: i128 = @as(i128, @intFromPtr(ms.dict.ptr)) - ms.dict_base; // dictBase
        const ip: i128 = @intFromPtr(chunk.ptr);
        const iend: i128 = ip + chunk.len;
        if (iend > dict_origin + ms.low_limit and ip < dict_origin + ms.dict_limit) {
            const high_input_idx = iend - dict_origin;
            ms.low_limit = if (high_input_idx > ms.dict_limit) ms.dict_limit else @intCast(high_input_idx);
        }
    }
    return contiguous;
}

/// Indices of `seg` (whose first byte is index `base.*`) drop by
/// `correction`.
pub fn shiftSegment(seg: *[]const u8, base: *u32, correction: u32) void {
    if (base.* >= correction + window_start) {
        base.* -= correction;
    } else {
        seg.* = seg.*[@min(seg.len, correction + window_start - base.*)..];
        base.* = window_start;
    }
}

/// `ZSTD_CURRENT_MAX`: past this index the indices are rescaled. 3500 MiB
/// on a 64-bit `usize` target, 2000 MiB on a 32-bit one — libzstd picks by
/// `sizeof(size_t)` (`MEM_64bits()`, `zstd_compress_internal.h`), since a
/// 32-bit build has less address space to keep a stale window mapped in
/// while it waits to rescale.
pub const current_max: u32 = if (@sizeOf(usize) == 4) 2000 << 20 else 3500 << 20;

/// `ZSTD_window_canOverflowCorrect`.
fn canOverflowCorrect(n_corrections: u32, cycle_log: u32, max_dist: u32, loaded_dict_end: u32, curr: u32) bool {
    const cycle_size = @as(u32, 1) << @intCast(cycle_log);
    const min_index_to_overflow_correct = cycle_size +% @max(max_dist, cycle_size) +% window_start;
    // Back off the correction frequency; if the product overflows it only
    // has to stay at least the minimum.
    const adjustment = n_corrections +% 1;
    const adjusted_index = @max(min_index_to_overflow_correct *% adjustment, min_index_to_overflow_correct);
    const index_large_enough = curr > adjusted_index;
    // Only overflow correct early if the dictionary is invalidated already,
    // so we don't hurt compression ratio.
    const dictionary_invalidated = curr > max_dist +% loaded_dict_end;
    return index_large_enough and dictionary_invalidated;
}

/// `ZSTD_window_needOverflowCorrection` for the chunk at indices
/// `ip`..`iend`. `frequently` is `ZSTD_WINDOW_OVERFLOW_CORRECT_FREQUENTLY`,
/// libzstd's fuzzing switch: correct whenever it is safe, not only past
/// `current_max`, which is how the tests reach this code on small inputs.
pub fn needOverflowCorrection(frequently: bool, n_corrections: u32, cycle_log: u32, max_dist: u32, loaded_dict_end: u32, ip: usize, iend: usize) bool {
    if (frequently and canOverflowCorrect(n_corrections, cycle_log, max_dist, loaded_dict_end, @intCast(ip))) return true;
    return iend > current_max;
}

/// `ZSTD_window_correctOverflow`: the correction that brings index `curr`
/// down to just above `max_dist` while keeping its low `cycle_log` bits
/// (the chains and trees index by them). Updates the window limits; the
/// caller moves its base and reduces its tables.
pub fn correctOverflow(low_limit: *u32, dict_limit: *u32, n_corrections: *u32, frequently: bool, cycle_log: u32, max_dist: u32, curr: u32) u32 {
    const cycle_size = @as(u32, 1) << @intCast(cycle_log);
    const cycle_mask = cycle_size - 1;
    const current_cycle = curr & cycle_mask;
    // Ensure newCurrent - maxDist >= ZSTD_WINDOW_START_INDEX.
    const current_cycle_correction: u32 = if (current_cycle < window_start) @max(cycle_size, window_start) else 0;
    const new_current = current_cycle + current_cycle_correction + @max(max_dist, cycle_size);
    const correction = curr - new_current;
    std.debug.assert(max_dist & (max_dist - 1) == 0);
    std.debug.assert(curr & cycle_mask == new_current & cycle_mask);
    std.debug.assert(curr > new_current);
    if (!frequently) std.debug.assert(correction > 1 << 28);

    low_limit.* = if (low_limit.* < correction + window_start) window_start else low_limit.* - correction;
    dict_limit.* = if (dict_limit.* < correction + window_start) window_start else dict_limit.* - correction;
    std.debug.assert(new_current >= max_dist and new_current - max_dist >= window_start);
    std.debug.assert(low_limit.* <= new_current and dict_limit.* <= new_current);
    n_corrections.* +%= 1;
    return correction;
}

/// `ZSTD_reduceTable` / `ZSTD_reduceTable_btlazy2`: indices drop by
/// `reducer`; those that would fall below `window_start` become 0 (empty).
/// `preserve_mark` keeps btlazy2's unsorted mark, which is below
/// `window_start` itself.
pub fn reduceTable(table: []u32, reducer: u32, preserve_mark: bool) void {
    const threshold = reducer + window_start;
    for (table) |*v| {
        if (preserve_mark and v.* == lazy.dubt_unsorted_mark) continue;
        v.* = if (v.* < threshold) 0 else v.* - reducer;
    }
}

/// `ZSTD_count` over two runs of equal length that lie in different
/// segments (the prefix against the extDict or an attached `CDict`, as
/// `ZSTD_count_2segments` counts to `vEnd`): how many leading bytes agree,
/// compared 8 at a time as `ZSTD_count` does, then byte by byte. Neither
/// run is read past its end -- the 8-byte reads stop where `ZSTD_count`'s
/// stop, at `pInLoopLimit`.
pub inline fn countRuns(in: []const u8, m: []const u8) usize {
    std.debug.assert(in.len == m.len);
    const n = in.len;
    var i: usize = 0;
    while (i + 8 <= n) : (i += 8) {
        const d = std.mem.readInt(u64, in[i..][0..8], .little) ^ std.mem.readInt(u64, m[i..][0..8], .little);
        if (d != 0) return i + (@ctz(d) >> 3);
    }
    while (i < n and in[i] == m[i]) i += 1;
    return i;
}

/// libzstd's `window.base` for the prefix: index `i` is the byte at
/// `addr + i`. The match finders' inner loops read through it rather than
/// through `MatchState.src`, whose fields the compiler must reload after
/// every table store (a store through a `u32` slice may alias them). The
/// safe build modes still check each read against the prefix.
pub const Base = struct {
    addr: usize,
    lo: usize,
    hi: usize,
    /// The extDict segment, libzstd's `window.dictBase`.
    dict_addr: usize,
    dict_lo: usize,
    dict_hi: usize,

    pub inline fn of(ms: *const MatchState) Base {
        return .{
            .addr = @intFromPtr(ms.src.ptr) -% ms.src_base,
            .lo = ms.src_base,
            .hi = ms.src_base + ms.src.len,
            .dict_addr = @intFromPtr(ms.dict.ptr) -% ms.dict_base,
            .dict_lo = ms.dict_base,
            .dict_hi = ms.dict_base + ms.dict.len,
        };
    }
    inline fn ptr(b: Base, idx: usize, n: usize) [*]const u8 {
        if (std.debug.runtime_safety) std.debug.assert(idx >= b.lo and idx + n <= b.hi);
        return @ptrFromInt(b.addr +% idx);
    }
    inline fn dictPtr(b: Base, idx: usize, n: usize) [*]const u8 {
        if (std.debug.runtime_safety) std.debug.assert(idx >= b.dict_lo and idx + n <= b.dict_hi);
        return @ptrFromInt(b.dict_addr +% idx);
    }
    /// The segment holding `idx`: libzstd's
    /// `(idx < prefixStart ? dictBase : base) + idx`.
    inline fn segPtr(b: Base, idx: usize, prefix_start: usize, n: usize) [*]const u8 {
        return if (idx < prefix_start) b.dictPtr(idx, n) else b.ptr(idx, n);
    }
    pub inline fn atSeg(b: Base, idx: usize, prefix_start: usize) u8 {
        return b.segPtr(idx, prefix_start, 1)[0];
    }
    pub inline fn read32Seg(b: Base, idx: usize, prefix_start: usize) u32 {
        return std.mem.readInt(u32, b.segPtr(idx, prefix_start, 4)[0..4], .little);
    }
    pub inline fn read64Seg(b: Base, idx: usize, prefix_start: usize) u64 {
        return std.mem.readInt(u64, b.segPtr(idx, prefix_start, 8)[0..8], .little);
    }
    /// `MatchState.count2Segments`.
    pub inline fn count2Segments(b: Base, p_in: usize, p_match: usize, i_end: usize, m_end: usize, i_start: usize) usize {
        if (m_end == i_end) return b.count(p_in, p_match, i_end);
        const v_end = if (p_match > m_end) p_in else @min(p_in + (m_end - p_match), i_end);
        var n: usize = 0;
        if (v_end > p_in) {
            const len = v_end - p_in;
            n = countRuns(b.ptr(p_in, len)[0..len], b.dictPtr(p_match, len)[0..len]);
        }
        if (p_match + n != m_end) return n;
        return n + b.count(p_in + n, i_start, i_end);
    }
    pub inline fn at(b: Base, idx: usize) u8 {
        return b.ptr(idx, 1)[0];
    }
    pub inline fn read32(b: Base, idx: usize) u32 {
        return std.mem.readInt(u32, b.ptr(idx, 4)[0..4], .little);
    }
    pub inline fn read64(b: Base, idx: usize) u64 {
        return std.mem.readInt(u64, b.ptr(idx, 8)[0..8], .little);
    }
    /// The prefix bytes at indices `from`..`to`.
    pub inline fn bytes(b: Base, from: usize, to: usize) []const u8 {
        return b.ptr(from, to - from)[0 .. to - from];
    }
    /// `SeqStore.store` of the prefix bytes `from`..`to` as the sequence's
    /// literals, through the 16-byte copy where the prefix has room past `to`.
    pub inline fn storeSeq(b: Base, ss: *sequences.SeqStore, from: usize, to: usize, off_base: u32, match_length: usize) void {
        ss.storeWild(b.bytes(from, to), b.hi - from, off_base, match_length);
    }
    /// `ZSTD_hashPtrSalted` (see `MatchState.hashSalted`).
    pub inline fn hashSalted(b: Base, idx: usize, h_bits: u32, comptime mls: u32, salt: u64) usize {
        const sh: u6 = @intCast(64 - h_bits);
        return switch (mls) {
            5 => @intCast((((b.read64(idx) << 24) *% prime5) ^ salt) >> sh),
            6 => @intCast((((b.read64(idx) << 16) *% prime6) ^ salt) >> sh),
            7 => @intCast((((b.read64(idx) << 8) *% prime7) ^ salt) >> sh),
            8 => @intCast(((b.read64(idx) *% prime8) ^ salt) >> sh),
            else => @intCast(((b.read32(idx) *% prime4) ^ @as(u32, @truncate(salt))) >> @intCast(32 - h_bits)),
        };
    }
    /// `MatchState.countInDict`.
    pub inline fn countInDict(b: Base, p_in: usize, p_match: usize, p_limit: usize) usize {
        if (p_limit <= p_in) return 0;
        const n = p_limit - p_in;
        return countRuns(b.dictPtr(p_in, n)[0..n], b.dictPtr(p_match, n)[0..n]);
    }
    /// `ZSTD_hashPtr` for `mls` in 4..8.
    pub inline fn hash(b: Base, idx: usize, h_bits: u32, comptime mls: u32) usize {
        const sh: u6 = @intCast(64 - h_bits);
        return switch (mls) {
            5 => @intCast(((b.read64(idx) << 24) *% prime5) >> sh),
            6 => @intCast(((b.read64(idx) << 16) *% prime6) >> sh),
            7 => @intCast(((b.read64(idx) << 8) *% prime7) >> sh),
            8 => @intCast((b.read64(idx) *% prime8) >> sh),
            else => @intCast((b.read32(idx) *% prime4) >> @intCast(32 - h_bits)),
        };
    }
    /// `PREFETCH_L1(base + idx)`: may point past the input, which a
    /// prefetch never faults on.
    pub inline fn prefetch(b: Base, idx: usize) void {
        @prefetch(@as([*]const u8, @ptrFromInt(b.addr +% idx)), .{});
    }
    /// `ZSTD_count` (see `MatchState.count`).
    pub inline fn count(b: Base, p_in: usize, p_match: usize, p_limit: usize) usize {
        var i = p_in;
        var m = p_match;
        while (i + 8 <= p_limit) {
            const d = b.read64(i) ^ b.read64(m);
            if (d != 0) return i - p_in + (@ctz(d) >> 3);
            i += 8;
            m += 8;
        }
        while (i < p_limit and b.at(i) == b.at(m)) {
            i += 1;
            m += 1;
        }
        return i - p_in;
    }
};

const prime4: u32 = 2654435761;
const prime5: u64 = 889523592379;
const prime6: u64 = 227718039650203;
const prime7: u64 = 58295818150454627;
const prime8: u64 = 0xCF1BBCDCB7A56463;

// saturated_limit: long-distance matching (`ldm.blockCompress`) runs the
// match finders over the literals between its matches, which can be a few
// bytes at the window's first indices. libzstd's `iend - HASH_READ_SIZE`
// then points below `istart`; saturating at 0 keeps it below every index
// (they start at 2), so each comparison comes out the same.

/// `ZSTD_dictTableLoadMethod_e`: `fast` inserts every third position,
/// `full` also the two between them where their slot is still empty.
pub const TableLoad = enum { fast, full };

/// `ZSTD_tableFillPurpose_e`: a `CDict`'s `fast`/`dfast` tables are tagged
/// (`ZSTD_SHORT_CACHE_TAG_BITS` of hash in the low bits of each entry).
pub const FillPurpose = enum { for_cctx, for_cdict };

const tag_bits = params.short_cache_tag_bits;
const tag_mask = (1 << tag_bits) - 1;

/// `ZSTD_writeTaggedIndex`: `hash_and_tag` is a hash `tag_bits` wider than
/// the table's; its low bits go into the entry beside the index.
inline fn writeTaggedIndex(table: []u32, hash_and_tag: usize, index: u32) void {
    const h = hash_and_tag >> tag_bits;
    const tag: u32 = @intCast(hash_and_tag & tag_mask);
    std.debug.assert(index >> (32 - tag_bits) == 0);
    table[h] = (index << tag_bits) | tag;
}

/// `ZSTD_comparePackedTags`: whether two tagged values' low `tag_bits`
/// agree -- a candidate from a `CDict`'s tagged table (`writeTaggedIndex`)
/// is worth the (likely cold) read of its content only when they do.
inline fn comparePackedTags(a: usize, b: usize) bool {
    return (a & tag_mask) == (b & tag_mask);
}

/// `ZSTD_fillHashTable`: every third position from `next_to_update` up to
/// `end` into the `fast` hash table (with `.full`, the others too where
/// their slot is empty); tagged for a `CDict`. Long-distance matching calls
/// it (`.fast`, `.for_cctx`) before it runs `fast` on a stretch of
/// literals; a dictionary's content is loaded with it. Specialised on
/// `min_match`, `dtlm` and `tfp` (libzstd's `ZSTD_fillHashTableForCDict`
/// and `ZSTD_fillHashTableForCCtx`, whose `ZSTD_hashPtr` switch the C
/// compiler hoists out of the loop).
pub fn fillHashTableFor(ms: *MatchState, end: usize, dtlm: TableLoad, tfp: FillPurpose) void {
    switch (dtlm) {
        inline else => |d| switch (tfp) {
            inline else => |t| switch (ms.cp.min_match) {
                inline 5, 6, 7, 8 => |m| fillHashTableT(ms, end, d, t, m),
                else => fillHashTableT(ms, end, d, t, 4),
            },
        },
    }
}

fn fillHashTableT(ms: *MatchState, end: usize, comptime dtlm: TableLoad, comptime tfp: FillPurpose, comptime mls: u32) void {
    const tagged = tfp == .for_cdict;
    // the input through a local base: a store into `hash_table` may alias
    // `ms.src` (see `Base`)
    const b: Base = .of(ms);
    const hash_table = ms.hash_table;
    const h_bits = ms.cp.hash_log + if (tagged) @as(u32, tag_bits) else 0;
    const fill_step = 3;
    var ip: usize = ms.next_to_update;
    // `ip + fastHashFillStep < iend + 2`, iend = end - HASH_READ_SIZE
    while (ip + fill_step + hash_read_size < end + 2) : (ip += fill_step) {
        const curr: u32 = @intCast(ip);
        const h0 = b.hash(ip, h_bits, mls);
        if (tagged) writeTaggedIndex(hash_table, h0, curr) else hash_table[h0] = curr;
        if (dtlm == .fast) continue;
        // Only load extra positions for ZSTD_dtlm_full
        inline for (1..fill_step) |p| {
            const h = b.hash(ip + p, h_bits, mls);
            if (tagged) {
                if (hash_table[h >> tag_bits] == 0) writeTaggedIndex(hash_table, h, curr + @as(u32, p)); // not yet filled
            } else if (hash_table[h] == 0) hash_table[h] = curr + @as(u32, p);
        }
    }
}

/// `ZSTD_fillHashTableForCCtx` (`ZSTD_dtlm_fast`).
pub fn fillHashTable(ms: *MatchState, end: usize) void {
    fillHashTableFor(ms, end, .fast, .for_cctx);
}

/// `ZSTD_fillDoubleHashTable`: every third position from `next_to_update`
/// up to `end` into both of `dfast`'s tables (with `.full`, the two after
/// it into the long table where their slot is empty); tagged for a
/// `CDict`. Specialised as `fillHashTableFor` is
/// (`ZSTD_fillDoubleHashTableForCDict`, `ZSTD_fillDoubleHashTableForCCtx`).
pub fn fillDoubleHashTableFor(ms: *MatchState, end: usize, dtlm: TableLoad, tfp: FillPurpose) void {
    switch (dtlm) {
        inline else => |d| switch (tfp) {
            inline else => |t| switch (ms.cp.min_match) {
                inline 5, 6, 7, 8 => |m| fillDoubleHashTableT(ms, end, d, t, m),
                else => fillDoubleHashTableT(ms, end, d, t, 4),
            },
        },
    }
}

fn fillDoubleHashTableT(ms: *MatchState, end: usize, comptime dtlm: TableLoad, comptime tfp: FillPurpose, comptime mls: u32) void {
    const tagged = tfp == .for_cdict;
    const b: Base = .of(ms);
    const hash_large = ms.hash_table;
    const h_bits_l = ms.cp.hash_log + if (tagged) @as(u32, tag_bits) else 0;
    const hash_small = ms.chain_table;
    const h_bits_s = ms.cp.chain_log + if (tagged) @as(u32, tag_bits) else 0;
    const fill_step = 3;
    var ip: usize = ms.next_to_update;
    // `ip + fastHashFillStep - 1 <= iend`, iend = end - HASH_READ_SIZE
    while (ip + fill_step - 1 + hash_read_size <= end) : (ip += fill_step) {
        const curr: u32 = @intCast(ip);
        // only load extra positions for ZSTD_dtlm_full
        inline for (0..if (dtlm == .fast) 1 else fill_step) |i| {
            const sm = b.hash(ip + i, h_bits_s, mls);
            const lg = b.hash(ip + i, h_bits_l, 8);
            if (tagged) {
                if (i == 0) writeTaggedIndex(hash_small, sm, curr);
                if (i == 0 or hash_large[lg >> tag_bits] == 0) writeTaggedIndex(hash_large, lg, curr + @as(u32, i));
            } else {
                if (i == 0) hash_small[sm] = curr;
                if (i == 0 or hash_large[lg] == 0) hash_large[lg] = curr + @as(u32, i);
            }
        }
    }
}

/// `ZSTD_fillDoubleHashTableForCCtx` (`ZSTD_dtlm_fast`).
pub fn fillDoubleHashTable(ms: *MatchState, end: usize) void {
    fillDoubleHashTableFor(ms, end, .fast, .for_cctx);
}

/// Whether `strategy`'s match finders have their `dictMatchState`
/// variant, which searches an attached `CDict` (`MatchState.
/// dict_match_state`) beside the window. A context refuses to attach a
/// CDict of any other strategy (`error.DictAttachUnsupported`). Each port
/// of a variant sets its strategies here (SPEC.md, *Dictionaries*).
pub fn hasDictMatchStateVariant(strategy: params.Strategy) bool {
    return switch (strategy) {
        .fast, .dfast => true, // zstd_fast.c, zstd_double_fast.c
        .greedy, .lazy, .lazy2, .btlazy2 => true, // zstd_lazy.c (lazy.zig)
        .btopt, .btultra, .btultra2 => true, // zstd_opt.c
    };
}

/// Compress one block with the strategy in `ms.cp`. Stores sequences into
/// `ss`, updates `rep`, and returns the number of trailing literals.
pub fn compressBlock(ms: *MatchState, ss: *SeqStore, rep: *[3]u32, istart: u32, src_size: u32) usize {
    const mls = ms.cp.min_match;
    // `ZSTD_matchState_dictMode`: extDict, else dictMatchState, else noDict.
    // An attached CDict (`dict_match_state`) needs the strategy's
    // dictMatchState variant; attaching is refused before any block for a
    // strategy without one (frame.zig, `resetByAttachingCDict`), so only
    // those with one get here with it (`hasDictMatchStateVariant`).
    // fast/dfast dispatch here (D1); the lazy family chooses its variant in
    // `lazy.compressBlock` (D2), the optimal parsers theirs themselves (D3)
    // -- both in the final switch below.
    if (!ms.hasExtDict() and ms.dict_match_state != null and !hasDictMatchStateVariant(ms.cp.strategy)) unreachable;
    if (!ms.hasExtDict() and ms.dict_match_state != null) switch (ms.cp.strategy) {
        .fast => return switch (mls) {
            5 => fastDictMatchStateBlock(ms, ss, rep, istart, src_size, 5),
            6 => fastDictMatchStateBlock(ms, ss, rep, istart, src_size, 6),
            7 => fastDictMatchStateBlock(ms, ss, rep, istart, src_size, 7),
            else => fastDictMatchStateBlock(ms, ss, rep, istart, src_size, 4),
        },
        .dfast => return switch (mls) {
            5 => dfastDictMatchStateBlock(ms, ss, rep, istart, src_size, 5),
            6 => dfastDictMatchStateBlock(ms, ss, rep, istart, src_size, 6),
            7 => dfastDictMatchStateBlock(ms, ss, rep, istart, src_size, 7),
            else => dfastDictMatchStateBlock(ms, ss, rep, istart, src_size, 4),
        },
        // the lazy family (D2) and the optimal parsers (D3) fall through
        // to the bottom switch's lazy.compressBlock / opt.compressBlock --
        // each picks its own .dict_match_state mode internally.
        else => {},
    };
    if (ms.hasExtDict()) switch (ms.cp.strategy) {
        .fast => return switch (mls) {
            5 => fastExtDictBlock(ms, ss, rep, istart, src_size, 5),
            6 => fastExtDictBlock(ms, ss, rep, istart, src_size, 6),
            7 => fastExtDictBlock(ms, ss, rep, istart, src_size, 7),
            else => fastExtDictBlock(ms, ss, rep, istart, src_size, 4),
        },
        .dfast => return switch (mls) {
            5 => dfastExtDictBlock(ms, ss, rep, istart, src_size, 5),
            6 => dfastExtDictBlock(ms, ss, rep, istart, src_size, 6),
            7 => dfastExtDictBlock(ms, ss, rep, istart, src_size, 7),
            else => dfastExtDictBlock(ms, ss, rep, istart, src_size, 4),
        },
        .greedy, .lazy, .lazy2, .btlazy2 => if (comptime !params.all_strategies) unreachable else return lazy.compressBlock(ms, ss, rep, istart, src_size),
        // the optimal parsers pick their extDict variant themselves
        else => {},
    };
    return switch (ms.cp.strategy) {
        .fast => switch (mls) {
            5 => fastBlock(ms, ss, rep, istart, src_size, 5),
            6 => fastBlock(ms, ss, rep, istart, src_size, 6),
            7 => fastBlock(ms, ss, rep, istart, src_size, 7),
            else => fastBlock(ms, ss, rep, istart, src_size, 4),
        },
        .dfast => switch (mls) {
            5 => dfastBlock(ms, ss, rep, istart, src_size, 5),
            6 => dfastBlock(ms, ss, rep, istart, src_size, 6),
            7 => dfastBlock(ms, ss, rep, istart, src_size, 7),
            else => dfastBlock(ms, ss, rep, istart, src_size, 4),
        },
        // unreachable when the build has only fast and dfast: `begin` refuses
        // any other strategy (`params.all_strategies`)
        .greedy, .lazy, .lazy2, .btlazy2 => if (comptime !params.all_strategies) unreachable else lazy.compressBlock(ms, ss, rep, istart, src_size),
        .btopt => if (comptime !params.all_strategies) unreachable else opt.compressBlock(ms, ss, rep, istart, src_size, 0),
        .btultra => if (comptime !params.all_strategies) unreachable else opt.compressBlock(ms, ss, rep, istart, src_size, 2),
        .btultra2 => if (comptime !params.all_strategies) unreachable else opt.compressBlockUltra2(ms, ss, rep, istart, src_size),
    };
}

/// `ZSTD_compressBlock_fast_noDict_generic`. The cmov and branch variants of
/// libzstd's `matchFound` accept exactly the same candidates, so one serves.
fn fastBlock(ms: *MatchState, ss: *SeqStore, rep: *[3]u32, istart: u32, src_size: u32, comptime mls: u32) usize {
    const w: Base = .of(ms);
    const hash_table = ms.hash_table;
    const hlog = ms.cp.hash_log;
    const step_size: usize = ms.cp.target_length + @intFromBool(ms.cp.target_length == 0) + 1;
    const end_index: u32 = istart + src_size;
    const prefix_start_index = ms.lowestPrefixIndex(end_index);
    const prefix_start: usize = prefix_start_index;
    const iend: usize = end_index;
    const ilimit: usize = iend -| hash_read_size; // see `saturated_limit`

    var anchor: usize = istart;
    var ip0: usize = istart;
    var ip1: usize = undefined;
    var ip2: usize = undefined;
    var ip3: usize = undefined;
    var current0: u32 = undefined;

    var rep_offset1: u32 = rep[0];
    var rep_offset2: u32 = rep[1];
    var offset_saved1: u32 = 0;
    var offset_saved2: u32 = 0;

    var hash0: usize = undefined;
    var hash1: usize = undefined;
    var match_idx: u32 = undefined;
    var offcode: u32 = undefined;
    var match0: usize = undefined;
    var m_length: usize = undefined;
    var step: usize = undefined;
    var next_step: usize = undefined;
    const step_incr: usize = 1 << (search_strength - 1);

    ip0 += @intFromBool(ip0 == prefix_start);
    {
        const curr: u32 = @intCast(ip0);
        const window_low = ms.lowestPrefixIndex(curr);
        const max_rep = curr - window_low;
        if (rep_offset2 > max_rep) {
            offset_saved2 = rep_offset2;
            rep_offset2 = 0;
        }
        if (rep_offset1 > max_rep) {
            offset_saved1 = rep_offset1;
            rep_offset1 = 0;
        }
    }

    // The whole loop in assembly where it is built (`block_asm`): it needs
    // a valid first repcode, so a block that invalidated it takes the Zig
    // loop below, which computes the same sequences.
    const use_asm = block_asm.supported and asm_toggle.on and rep_offset1 != 0;
    if (use_asm) {
        const seq0 = @intFromPtr(ss.seqs.ptr);
        var c: block_asm.FastCtx = .{
            .prime = switch (mls) {
                5 => prime5 << 24,
                6 => prime6 << 16,
                7 => prime7 << 8,
                8 => prime8,
                else => @as(u64, prime4) << 32,
            },
            .step_size = step_size,
            .step = undefined,
            .lim = undefined,
            .next_step = undefined,
            .anchor = w.addr +% anchor,
            .iend = w.addr +% iend,
            .ilimit = w.addr +% ilimit,
            .prefix_start = w.addr +% prefix_start,
            .lit_limit_w = w.addr +% (iend -| sequences.lit_slack),
            .lit = @intFromPtr(ss.lits.ptr) + ss.n_lit,
            .seq = seq0 + ss.n_seq * @sizeOf(sequences.SeqDef),
            .rep1 = rep_offset1,
            .rep2 = rep_offset2,
            .llt = @backingInt(ss.long_length_type),
            .llpos = seq0 + @as(usize, ss.long_length_pos) * @sizeOf(sequences.SeqDef),
            .ip0 = w.addr +% ip0,
            .hash_table = @intFromPtr(hash_table.ptr),
            .base = w.addr,
            .prefix_start_index = prefix_start_index,
            .shift = 64 - hlog,
            .dummy = block_asm.dummyAddr(),
            .cur0 = undefined,
        };
        block_asm.fastBlock(&c);
        anchor = c.anchor -% w.addr;
        rep_offset1 = @intCast(c.rep1);
        rep_offset2 = @intCast(c.rep2);
        ss.n_lit = c.lit - @intFromPtr(ss.lits.ptr);
        ss.n_seq = (c.seq - seq0) / @sizeOf(sequences.SeqDef);
        ss.long_length_type = @fromBackingInt(@intCast(c.llt));
        ss.long_length_pos = @intCast((c.llpos - seq0) / @sizeOf(sequences.SeqDef));
    }

    outer: while (!use_asm) {
        // _start
        step = step_size;
        next_step = ip0 + step_incr;
        ip1 = ip0 + 1;
        ip2 = ip0 + step;
        ip3 = ip2 + 1;
        if (ip3 >= ilimit) break :outer;

        hash0 = w.hash(ip0, hlog, mls);
        hash1 = w.hash(ip1, hlog, mls);
        match_idx = hash_table[hash0];

        const found: enum { rep, offset } = search: while (true) {
            // check repcode at ip[2]
            const rval = w.read32(ip2 - rep_offset1);
            current0 = @intCast(ip0);
            hash_table[hash0] = current0;
            if (w.read32(ip2) == rval and rep_offset1 > 0) {
                ip0 = ip2;
                match0 = ip0 - rep_offset1;
                m_length = @intFromBool(w.at(ip0 - 1) == w.at(match0 - 1));
                ip0 -= m_length;
                match0 -= m_length;
                offcode = 1; // REPCODE1_TO_OFFBASE
                m_length += 4;
                // Write next hash table entry: it's already calculated.
                hash_table[hash1] = @intCast(ip1);
                break :search .rep;
            }
            if (match_idx >= prefix_start_index and w.read32(ip0) == w.read32(match_idx)) {
                hash_table[hash1] = @intCast(ip1);
                break :search .offset;
            }

            // lookup ip[1]
            match_idx = hash_table[hash1];
            hash0 = hash1;
            hash1 = w.hash(ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip3;

            current0 = @intCast(ip0);
            hash_table[hash0] = current0;
            if (match_idx >= prefix_start_index and w.read32(ip0) == w.read32(match_idx)) {
                if (step <= 4) hash_table[hash1] = @intCast(ip1);
                break :search .offset;
            }

            // lookup ip[2]
            match_idx = hash_table[hash1];
            hash0 = hash1;
            hash1 = w.hash(ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip0 + step;
            ip3 = ip1 + step;
            if (ip2 >= next_step) {
                step += 1;
                w.prefetch(ip1 + 64);
                w.prefetch(ip1 + 128);
                next_step += step_incr;
            }
            if (!(ip3 < ilimit)) break :outer;
        };

        if (found == .offset) {
            match0 = match_idx;
            rep_offset2 = rep_offset1;
            rep_offset1 = @intCast(ip0 - match0);
            offcode = rep_offset1 + sequences.rep_num;
            m_length = 4;
            // Count the backwards match length.
            while (ip0 > anchor and match0 > prefix_start and w.at(ip0 - 1) == w.at(match0 - 1)) {
                ip0 -= 1;
                match0 -= 1;
                m_length += 1;
            }
        }

        // _match: count the forward length
        m_length += w.count(ip0 + m_length, match0 + m_length, iend);
        w.storeSeq(ss, anchor, ip0, offcode, m_length);
        ip0 += m_length;
        anchor = ip0;

        // Fill table and check for immediate repcode.
        if (ip0 <= ilimit) {
            hash_table[w.hash(current0 + 2, hlog, mls)] = current0 + 2;
            hash_table[w.hash(ip0 - 2, hlog, mls)] = @intCast(ip0 - 2);
            if (rep_offset2 > 0) {
                while (ip0 <= ilimit and w.read32(ip0) == w.read32(ip0 - rep_offset2)) {
                    const r_length = w.count(ip0 + 4, ip0 + 4 - rep_offset2, iend) + 4;
                    const tmp = rep_offset1;
                    rep_offset1 = rep_offset2;
                    rep_offset2 = tmp;
                    hash_table[w.hash(ip0, hlog, mls)] = @intCast(ip0);
                    ip0 += r_length;
                    ss.store(&.{}, 1, r_length);
                    anchor = ip0;
                }
            }
        }
    }

    // _cleanup: save reps for next block
    offset_saved2 = if (offset_saved1 != 0 and rep_offset1 != 0) offset_saved1 else offset_saved2;
    rep[0] = if (rep_offset1 != 0) rep_offset1 else offset_saved1;
    rep[1] = if (rep_offset2 != 0) rep_offset2 else offset_saved2;
    return iend - anchor;
}

/// Tests switch `block_asm` off to compare it with the Zig loops.
const asm_toggle = if (builtin.is_test) struct {
    var on: bool = true;
} else struct {
    const on: bool = true;
};
/// Void outside tests (a `@compileError` body would trip the gates that
/// reference every public declaration).
pub const setBlockAsmForTest = if (builtin.is_test) setBlockAsm else {};
fn setBlockAsm(on: bool) void {
    asm_toggle.on = on;
}
pub const block_asm_supported = block_asm.supported;
pub const blockAsmEntriesForTest = if (builtin.is_test) blockAsmEntries else {};
fn blockAsmEntries() [2]usize {
    return .{ block_asm.entries.fast, block_asm.entries.dfast };
}

/// `ZSTD_compressBlock_doubleFast_noDict_generic`.
fn dfastBlock(ms: *MatchState, ss: *SeqStore, rep: *[3]u32, istart: u32, src_size: u32, comptime mls: u32) usize {
    const w: Base = .of(ms);
    const hash_long = ms.hash_table;
    const h_bits_l = ms.cp.hash_log;
    const hash_small = ms.chain_table;
    const h_bits_s = ms.cp.chain_log;
    var anchor: usize = istart;
    const end_index: u32 = istart + src_size;
    const prefix_lowest_index = ms.lowestPrefixIndex(end_index);
    const prefix_lowest: usize = prefix_lowest_index;
    const iend: usize = end_index;
    const ilimit: usize = iend -| hash_read_size; // see `saturated_limit`
    var offset_1: u32 = rep[0];
    var offset_2: u32 = rep[1];
    var offset_saved1: u32 = 0;
    var offset_saved2: u32 = 0;

    var m_length: usize = undefined;
    var offset: u32 = undefined;
    var curr: u32 = undefined;
    const step_incr: usize = 1 << search_strength;
    var next_step: usize = undefined;
    var step: usize = undefined;
    var hl0: usize = undefined;
    var hl1: usize = undefined;
    var idxl0: u32 = undefined;
    var idxl1: u32 = undefined;
    var matchl0: usize = undefined;
    var matchs0: usize = undefined;
    var matchl1: usize = undefined;

    var ip: usize = istart;
    var ip1: usize = undefined;

    // init
    ip += @intFromBool(ip == prefix_lowest);
    {
        const current: u32 = @intCast(ip);
        const window_low = ms.lowestPrefixIndex(current);
        const max_rep = current - window_low;
        if (offset_2 > max_rep) {
            offset_saved2 = offset_2;
            offset_2 = 0;
        }
        if (offset_1 > max_rep) {
            offset_saved1 = offset_1;
            offset_1 = 0;
        }
    }

    // The whole loop in assembly where it is built, as in `fastBlock`.
    const use_asm = block_asm.supported and asm_toggle.on and offset_1 != 0;
    if (use_asm) {
        const seq0 = @intFromPtr(ss.seqs.ptr);
        var c: block_asm.DfastCtx = .{
            .prime_s = switch (mls) {
                5 => prime5 << 24,
                6 => prime6 << 16,
                7 => prime7 << 8,
                8 => prime8,
                else => @as(u64, prime4) << 32,
            },
            .prime_l = prime8,
            .shift_s = 64 - h_bits_s,
            .shift_l = 64 - h_bits_l,
            .low = prefix_lowest_index,
            .rep_disp = 1 -% @as(usize, offset_1),
            .step = undefined,
            .lim = undefined,
            .next_step = undefined,
            .anchor = w.addr +% anchor,
            .iend = w.addr +% iend,
            .ilimit = w.addr +% ilimit,
            .prefix_lowest = w.addr +% prefix_lowest,
            .lit_limit_w = w.addr +% (iend -| sequences.lit_slack),
            .lit = @intFromPtr(ss.lits.ptr) + ss.n_lit,
            .seq = seq0 + ss.n_seq * @sizeOf(sequences.SeqDef),
            .off1 = offset_1,
            .off2 = offset_2,
            .llt = @backingInt(ss.long_length_type),
            .llpos = seq0 + @as(usize, ss.long_length_pos) * @sizeOf(sequences.SeqDef),
            .curr_pos = undefined,
            .ip = w.addr +% ip,
            .hash_long = @intFromPtr(hash_long.ptr),
            .hash_small = @intFromPtr(hash_small.ptr),
            .base = w.addr,
        };
        block_asm.dfastBlock(&c);
        anchor = c.anchor -% w.addr;
        offset_1 = @intCast(c.off1);
        offset_2 = @intCast(c.off2);
        ss.n_lit = c.lit - @intFromPtr(ss.lits.ptr);
        ss.n_seq = (c.seq - seq0) / @sizeOf(sequences.SeqDef);
        ss.long_length_type = @fromBackingInt(@intCast(c.llt));
        ss.long_length_pos = @intCast((c.llpos - seq0) / @sizeOf(sequences.SeqDef));
    }

    outer: while (!use_asm) {
        step = 1;
        next_step = ip + step_incr;
        ip1 = ip + step;
        if (ip1 > ilimit) break :outer;

        hl0 = w.hash(ip, h_bits_l, 8);
        idxl0 = hash_long[hl0];
        matchl0 = idxl0;

        const found: enum { stored, found, next_long } = search: while (true) {
            const hs0 = w.hash(ip, h_bits_s, mls);
            const idxs0 = hash_small[hs0];
            curr = @intCast(ip);
            matchs0 = idxs0;

            hash_long[hl0] = curr;
            hash_small[hs0] = curr; // update hash tables

            // check noDict repcode
            if (offset_1 > 0 and w.read32(ip + 1 - offset_1) == w.read32(ip + 1)) {
                m_length = w.count(ip + 1 + 4, ip + 1 + 4 - offset_1, iend) + 4;
                ip += 1;
                w.storeSeq(ss, anchor, ip, 1, m_length);
                break :search .stored;
            }

            hl1 = w.hash(ip1, h_bits_l, 8);

            // idxl0 > 0 && idxl0 >= prefixLowestIndex. libzstd selects the
            // address with a cmov (ZSTD_selectAddr) to keep the window test off
            // the predictor; here that cost 1-7 % on 3 of 4 files, so both checks stay branches.
            if (idxl0 >= prefix_lowest_index and w.read64(matchl0) == w.read64(ip)) {
                m_length = w.count(ip + 8, matchl0 + 8, iend) + 8;
                offset = @intCast(ip - matchl0);
                while (ip > anchor and matchl0 > prefix_lowest and w.at(ip - 1) == w.at(matchl0 - 1)) {
                    ip -= 1;
                    matchl0 -= 1;
                    m_length += 1;
                }
                break :search .found;
            }

            idxl1 = hash_long[hl1];
            matchl1 = idxl1;

            // Is there a short match at ip?
            if (idxs0 >= prefix_lowest_index and w.read32(matchs0) == w.read32(ip)) {
                break :search .next_long;
            }

            if (ip1 >= next_step) {
                w.prefetch(ip1 + 64);
                w.prefetch(ip1 + 128);
                step += 1;
                next_step += step_incr;
            }
            ip = ip1;
            ip1 += step;

            hl0 = hl1;
            idxl0 = idxl1;
            matchl0 = matchl1;
            if (!(ip1 <= ilimit)) break :outer;
        };

        if (found == .next_long) {
            // check prefix long +1 match
            m_length = w.count(ip + 4, matchs0 + 4, iend) + 4;
            offset = @intCast(ip - matchs0);
            if (idxl1 > prefix_lowest_index and w.read64(matchl1) == w.read64(ip1)) {
                const l1len = w.count(ip1 + 8, matchl1 + 8, iend) + 8;
                if (l1len > m_length) {
                    // use the long match found
                    ip = ip1;
                    m_length = l1len;
                    offset = @intCast(ip - matchl1);
                    matchs0 = matchl1;
                }
            }
            while (ip > anchor and matchs0 > prefix_lowest and w.at(ip - 1) == w.at(matchs0 - 1)) {
                ip -= 1;
                matchs0 -= 1;
                m_length += 1;
            }
        }

        if (found != .stored) {
            // _match_found
            offset_2 = offset_1;
            offset_1 = offset;
            if (step < 4) {
                // Write next hash table entry: it's already calculated.
                hash_long[hl1] = @intCast(ip1);
            }
            w.storeSeq(ss, anchor, ip, offset + sequences.rep_num, m_length);
        }

        // _match_stored
        ip += m_length;
        anchor = ip;

        if (ip <= ilimit) {
            // Complementary insertion
            const index_to_insert = curr + 2;
            hash_long[w.hash(index_to_insert, h_bits_l, 8)] = index_to_insert;
            hash_long[w.hash(ip - 2, h_bits_l, 8)] = @intCast(ip - 2);
            hash_small[w.hash(index_to_insert, h_bits_s, mls)] = index_to_insert;
            hash_small[w.hash(ip - 1, h_bits_s, mls)] = @intCast(ip - 1);

            // check immediate repcode
            while (ip <= ilimit and offset_2 > 0 and w.read32(ip) == w.read32(ip - offset_2)) {
                const r_length = w.count(ip + 4, ip + 4 - offset_2, iend) + 4;
                const tmp = offset_1;
                offset_1 = offset_2;
                offset_2 = tmp;
                hash_small[w.hash(ip, h_bits_s, mls)] = @intCast(ip);
                hash_long[w.hash(ip, h_bits_l, 8)] = @intCast(ip);
                ss.store(&.{}, 1, r_length);
                ip += r_length;
                anchor = ip;
            }
        }
    }

    // _cleanup
    offset_saved2 = if (offset_saved1 != 0 and offset_1 != 0) offset_saved1 else offset_saved2;
    rep[0] = if (offset_1 != 0) offset_1 else offset_saved1;
    rep[1] = if (offset_2 != 0) offset_2 else offset_saved2;
    return iend - anchor;
}

/// `ZSTD_index_overlap_check`: the four bytes at `rep_index` do not straddle
/// the extDict's end.
pub inline fn indexOverlapCheck(prefix_lowest_index: u32, rep_index: u32) bool {
    return (prefix_lowest_index -% 1) -% rep_index >= 3;
}

/// `ZSTD_compressBlock_fast_extDict_generic`: the window is two segments,
/// the extDict (indices `low_limit`..`dict_limit`) and the prefix.
fn fastExtDictBlock(ms: *MatchState, ss: *SeqStore, rep: *[3]u32, istart: u32, src_size: u32, comptime mls: u32) usize {
    const w: Base = .of(ms);
    const hash_table = ms.hash_table;
    const hlog = ms.cp.hash_log;
    const step_size: usize = ms.cp.target_length + @intFromBool(ms.cp.target_length == 0) + 1;
    const end_index: u32 = istart + src_size;
    const low_limit = ms.lowestMatchIndex(end_index);
    const dict_start_index = low_limit;
    const dict_limit = ms.dict_limit;
    const prefix_start_index: u32 = if (dict_limit < low_limit) low_limit else dict_limit;
    const prefix_start: usize = prefix_start_index;
    const dict_start: usize = dict_start_index;
    const dict_end: usize = prefix_start_index; // the extDict's end, as an index
    const iend: usize = end_index;
    const ilimit: usize = iend -| 8; // see `saturated_limit`
    var offset_1: u32 = rep[0];
    var offset_2: u32 = rep[1];
    var offset_saved1: u32 = 0;
    var offset_saved2: u32 = 0;

    var anchor: usize = istart;
    var ip0: usize = istart;
    var ip1: usize = undefined;
    var ip2: usize = undefined;
    var ip3: usize = undefined;
    var current0: u32 = undefined;

    var hash0: usize = undefined;
    var hash1: usize = undefined;
    var idx: u32 = undefined;

    var offcode: u32 = undefined;
    var match0: usize = undefined;
    var m_length: usize = undefined;
    var match_end: usize = undefined;

    var step: usize = undefined;
    var next_step: usize = undefined;
    const step_incr: usize = 1 << (search_strength - 1);

    // switch to "regular" variant if extDict is invalidated due to maxDistance
    if (prefix_start_index == dict_start_index) return fastBlock(ms, ss, rep, istart, src_size, mls);
    ms.n_ext_dict_blocks += 1;

    {
        const curr: u32 = @intCast(ip0);
        const max_rep = curr - dict_start_index;
        if (offset_2 >= max_rep) {
            offset_saved2 = offset_2;
            offset_2 = 0;
        }
        if (offset_1 >= max_rep) {
            offset_saved1 = offset_1;
            offset_1 = 0;
        }
    }

    outer: while (true) {
        // _start
        step = step_size;
        next_step = ip0 + step_incr;
        ip1 = ip0 + 1;
        ip2 = ip0 + step;
        ip3 = ip2 + 1;
        if (ip3 >= ilimit) break :outer;

        hash0 = w.hash(ip0, hlog, mls);
        hash1 = w.hash(ip1, hlog, mls);
        idx = hash_table[hash0];

        const found: enum { rep, offset } = search: while (true) {
            {
                // load repcode match for ip[2]
                const current2: u32 = @intCast(ip2);
                const rep_index = current2 -% offset_1;
                const in_dict = rep_index < prefix_start_index;
                const rval: u32 = if (prefix_start_index -% rep_index >= 4 and offset_1 > 0)
                    w.read32Seg(rep_index, prefix_start)
                else
                    w.read32(ip2) ^ 1; // guaranteed to not match
                // write back hash table entry
                current0 = @intCast(ip0);
                hash_table[hash0] = current0;
                // check repcode at ip[2]
                if (w.read32(ip2) == rval) {
                    ip0 = ip2;
                    match0 = rep_index;
                    match_end = if (in_dict) dict_end else iend;
                    m_length = @intFromBool(w.at(ip0 - 1) == w.atSeg(match0 - 1, prefix_start));
                    ip0 -= m_length;
                    match0 -= m_length;
                    offcode = 1; // REPCODE1_TO_OFFBASE
                    m_length += 4;
                    break :search .rep;
                }
            }
            {
                // load match for ip[0]
                const mval: u32 = if (idx >= dict_start_index) w.read32Seg(idx, prefix_start) else w.read32(ip0) ^ 1;
                if (w.read32(ip0) == mval) break :search .offset;
            }

            // lookup ip[1]
            idx = hash_table[hash1];
            hash0 = hash1;
            hash1 = w.hash(ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip3;

            current0 = @intCast(ip0);
            hash_table[hash0] = current0;
            {
                const mval: u32 = if (idx >= dict_start_index) w.read32Seg(idx, prefix_start) else w.read32(ip0) ^ 1;
                if (w.read32(ip0) == mval) break :search .offset;
            }

            // lookup ip[1]
            idx = hash_table[hash1];
            hash0 = hash1;
            hash1 = w.hash(ip2, hlog, mls);
            ip0 = ip1;
            ip1 = ip2;
            ip2 = ip0 + step;
            ip3 = ip1 + step;
            if (ip2 >= next_step) {
                step += 1;
                w.prefetch(ip1 + 64);
                w.prefetch(ip1 + 128);
                next_step += step_incr;
            }
            if (!(ip3 < ilimit)) break :outer;
        };

        if (found == .offset) {
            const offset = current0 - idx;
            const low_match: usize = if (idx < prefix_start_index) dict_start else prefix_start;
            match_end = if (idx < prefix_start_index) dict_end else iend;
            match0 = idx;
            offset_2 = offset_1;
            offset_1 = offset;
            offcode = offset + sequences.rep_num;
            m_length = 4;
            // Count the backwards match length.
            while (ip0 > anchor and match0 > low_match and w.at(ip0 - 1) == w.atSeg(match0 - 1, prefix_start)) {
                ip0 -= 1;
                match0 -= 1;
                m_length += 1;
            }
        }

        // _match: count the forward length
        m_length += w.count2Segments(ip0 + m_length, match0 + m_length, iend, match_end, prefix_start);
        w.storeSeq(ss, anchor, ip0, offcode, m_length);
        ip0 += m_length;
        anchor = ip0;

        // write next hash table entry
        if (ip1 < ip0) hash_table[hash1] = @intCast(ip1);

        // Fill table and check for immediate repcode.
        if (ip0 <= ilimit) {
            hash_table[w.hash(current0 + 2, hlog, mls)] = current0 + 2;
            hash_table[w.hash(ip0 - 2, hlog, mls)] = @intCast(ip0 - 2);
            while (ip0 <= ilimit) {
                const rep_index2: u32 = @as(u32, @intCast(ip0)) -% offset_2;
                if (indexOverlapCheck(prefix_start_index, rep_index2) and offset_2 > 0 and
                    w.read32Seg(rep_index2, prefix_start) == w.read32(ip0))
                {
                    const rep_end2: usize = if (rep_index2 < prefix_start_index) dict_end else iend;
                    const rep_length2 = w.count2Segments(ip0 + 4, @as(usize, rep_index2) + 4, iend, rep_end2, prefix_start) + 4;
                    const tmp = offset_1;
                    offset_1 = offset_2;
                    offset_2 = tmp;
                    ss.store(&.{}, 1, rep_length2);
                    hash_table[w.hash(ip0, hlog, mls)] = @intCast(ip0);
                    ip0 += rep_length2;
                    anchor = ip0;
                    continue;
                }
                break;
            }
        }
    }

    // _cleanup
    offset_saved2 = if (offset_saved1 != 0 and offset_1 != 0) offset_saved1 else offset_saved2;
    rep[0] = if (offset_1 != 0) offset_1 else offset_saved1;
    rep[1] = if (offset_2 != 0) offset_2 else offset_saved2;
    return iend - anchor;
}

/// `ZSTD_compressBlock_doubleFast_extDict_generic`.
fn dfastExtDictBlock(ms: *MatchState, ss: *SeqStore, rep: *[3]u32, istart: u32, src_size: u32, comptime mls: u32) usize {
    const w: Base = .of(ms);
    const hash_long = ms.hash_table;
    const h_bits_l = ms.cp.hash_log;
    const hash_small = ms.chain_table;
    const h_bits_s = ms.cp.chain_log;
    var ip: usize = istart;
    var anchor: usize = istart;
    const iend: usize = @as(usize, istart) + src_size;
    const ilimit: usize = iend -| 8; // see `saturated_limit`
    const end_index: u32 = istart + src_size;
    const low_limit = ms.lowestMatchIndex(end_index);
    const dict_start_index = low_limit;
    const dict_limit = ms.dict_limit;
    const prefix_start_index: u32 = if (dict_limit > low_limit) dict_limit else low_limit;
    const prefix_start: usize = prefix_start_index;
    const dict_start: usize = dict_start_index;
    const dict_end: usize = prefix_start_index;
    var offset_1: u32 = rep[0];
    var offset_2: u32 = rep[1];

    // if extDict is invalidated due to maxDistance, switch to "regular" variant
    if (prefix_start_index == dict_start_index) return dfastBlock(ms, ss, rep, istart, src_size, mls);
    ms.n_ext_dict_blocks += 1;

    // Search Loop
    while (ip < ilimit) { // < instead of <=, because (ip+1)
        const h_small = w.hash(ip, h_bits_s, mls);
        const match_index = hash_small[h_small];
        const h_long = w.hash(ip, h_bits_l, 8);
        const match_long_index = hash_long[h_long];

        const curr: u32 = @intCast(ip);
        const rep_index = curr +% 1 -% offset_1; // offset_1 expected <= curr +1
        var m_length: usize = undefined;
        hash_small[h_small] = curr;
        hash_long[h_long] = curr; // update hash table

        if (indexOverlapCheck(prefix_start_index, rep_index) and offset_1 <= curr + 1 - dict_start_index and
            w.read32Seg(rep_index, prefix_start) == w.read32(ip + 1))
        {
            const rep_match_end: usize = if (rep_index < prefix_start_index) dict_end else iend;
            m_length = w.count2Segments(ip + 1 + 4, @as(usize, rep_index) + 4, iend, rep_match_end, prefix_start) + 4;
            ip += 1;
            w.storeSeq(ss, anchor, ip, 1, m_length);
        } else {
            if (match_long_index > dict_start_index and w.read64Seg(match_long_index, prefix_start) == w.read64(ip)) {
                const match_end: usize = if (match_long_index < prefix_start_index) dict_end else iend;
                const low_match: usize = if (match_long_index < prefix_start_index) dict_start else prefix_start;
                var match_long: usize = match_long_index;
                m_length = w.count2Segments(ip + 8, match_long + 8, iend, match_end, prefix_start) + 8;
                const offset = curr - match_long_index;
                while (ip > anchor and match_long > low_match and w.at(ip - 1) == w.atSeg(match_long - 1, prefix_start)) { // catch up
                    ip -= 1;
                    match_long -= 1;
                    m_length += 1;
                }
                offset_2 = offset_1;
                offset_1 = offset;
                w.storeSeq(ss, anchor, ip, offset + sequences.rep_num, m_length);
            } else if (match_index > dict_start_index and w.read32Seg(match_index, prefix_start) == w.read32(ip)) {
                const h3 = w.hash(ip + 1, h_bits_l, 8);
                const match_index3 = hash_long[h3];
                var offset: u32 = undefined;
                hash_long[h3] = curr + 1;
                if (match_index3 > dict_start_index and w.read64Seg(match_index3, prefix_start) == w.read64(ip + 1)) {
                    const match_end: usize = if (match_index3 < prefix_start_index) dict_end else iend;
                    const low_match: usize = if (match_index3 < prefix_start_index) dict_start else prefix_start;
                    var match3: usize = match_index3;
                    m_length = w.count2Segments(ip + 9, match3 + 8, iend, match_end, prefix_start) + 8;
                    ip += 1;
                    offset = curr + 1 - match_index3;
                    while (ip > anchor and match3 > low_match and w.at(ip - 1) == w.atSeg(match3 - 1, prefix_start)) { // catch up
                        ip -= 1;
                        match3 -= 1;
                        m_length += 1;
                    }
                } else {
                    const match_end: usize = if (match_index < prefix_start_index) dict_end else iend;
                    const low_match: usize = if (match_index < prefix_start_index) dict_start else prefix_start;
                    var match: usize = match_index;
                    m_length = w.count2Segments(ip + 4, match + 4, iend, match_end, prefix_start) + 4;
                    offset = curr - match_index;
                    while (ip > anchor and match > low_match and w.at(ip - 1) == w.atSeg(match - 1, prefix_start)) { // catch up
                        ip -= 1;
                        match -= 1;
                        m_length += 1;
                    }
                }
                offset_2 = offset_1;
                offset_1 = offset;
                w.storeSeq(ss, anchor, ip, offset + sequences.rep_num, m_length);
            } else {
                ip += ((ip - anchor) >> search_strength) + 1;
                continue;
            }
        }

        // move to next sequence start
        ip += m_length;
        anchor = ip;

        if (ip <= ilimit) {
            // Complementary insertion
            const index_to_insert = curr + 2;
            hash_long[w.hash(index_to_insert, h_bits_l, 8)] = index_to_insert;
            hash_long[w.hash(ip - 2, h_bits_l, 8)] = @intCast(ip - 2);
            hash_small[w.hash(index_to_insert, h_bits_s, mls)] = index_to_insert;
            hash_small[w.hash(ip - 1, h_bits_s, mls)] = @intCast(ip - 1);

            // check immediate repcode
            while (ip <= ilimit) {
                const current2: u32 = @intCast(ip);
                const rep_index2 = current2 -% offset_2;
                if (indexOverlapCheck(prefix_start_index, rep_index2) and offset_2 <= current2 - dict_start_index and
                    w.read32Seg(rep_index2, prefix_start) == w.read32(ip))
                {
                    const rep_end2: usize = if (rep_index2 < prefix_start_index) dict_end else iend;
                    const rep_length2 = w.count2Segments(ip + 4, @as(usize, rep_index2) + 4, iend, rep_end2, prefix_start) + 4;
                    const tmp = offset_1;
                    offset_1 = offset_2;
                    offset_2 = tmp;
                    ss.store(&.{}, 1, rep_length2);
                    hash_small[w.hash(ip, h_bits_s, mls)] = current2;
                    hash_long[w.hash(ip, h_bits_l, 8)] = current2;
                    ip += rep_length2;
                    anchor = ip;
                    continue;
                }
                break;
            }
        }
    }

    // save reps for next block
    rep[0] = offset_1;
    rep[1] = offset_2;
    return iend - anchor;
}

/// `ZSTD_count_2segments` where the match lies in an attached CDict's own
/// `MatchState` (`dms`) rather than in `ms.dict`: `p_match` is one of
/// *its* indices (not translated by `dictIndexDelta`, which only maps
/// distances into the context's index space for `offset`/`offcode`). If
/// the match reaches the CDict's end (`m_end`, `dms`'s own end index) it
/// continues at `i_start` in the context's own prefix, as
/// `MatchState.count2Segments` continues an extDict match at the prefix's
/// start within one window.
fn countAcrossDict(w: Base, dms: *const MatchState, p_in: usize, p_match: usize, i_end: usize, m_end: usize, i_start: usize) usize {
    // `p_match > m_end` cannot happen (a dict match's index is always
    // within the dict); guarded only so the subtraction below never
    // underflows. Note `p_match == m_end` (zero runway left in the dict)
    // is a real, reachable case -- as in `Base.count2Segments`, it must
    // still fall through to the continuation below, not return early: a
    // match that ends exactly at the dict's edge continues counting from
    // `i_start`, which an early "return 0" here would silently drop.
    const v_end = if (p_match > m_end) p_in else @min(p_in + (m_end - p_match), i_end);
    var n: usize = 0;
    if (v_end > p_in) {
        const len = v_end - p_in;
        n = countRuns(w.bytes(p_in, v_end), dms.bytes(p_match, p_match + len));
    }
    if (p_match + n != m_end) return n;
    return n + w.count(p_in + n, i_start, i_end);
}

/// `PREFETCH_AREA`: every cache line of `area` towards L2
/// (`PREFETCH_L2`, locality 2).
fn prefetchArea(area: []const u8) void {
    var pos: usize = 0;
    while (pos < area.len) : (pos += 64) @prefetch(area.ptr + pos, .{ .locality = 2 });
}

/// `ZSTD_compressBlock_fast_dictMatchState_generic`: as `fastBlock`, but
/// beside the window's own hash table also searches the attached CDict's
/// tagged one (`ms.dict_match_state`, `dms`). `dms`'s own indices (below
/// the window's) translate into the window's index space -- for the
/// offset/offcode of a dict match, never for addressing `dms`'s own bytes
/// -- by `dict_index_delta` (`ZSTD_resetCCtx_byAttachingCDict`'s
/// `dictIndexDelta`, the context's `prefix_start_index` less `dms`'s own
/// end index). Deliberately ports libzstd's repcode checks as written: they
/// do not guard against a zero (invalidated) `rep_offset1`/`rep_offset2` the
/// way `fastBlock`/`fastExtDictBlock` do (the comment in zstd_fast.c notes
/// this), relying instead on the offsets always starting valid for an
/// attached dictionary's small inputs.
fn fastDictMatchStateBlock(ms: *MatchState, ss: *SeqStore, rep: *[3]u32, istart: u32, src_size: u32, comptime mls: u32) usize {
    const w: Base = .of(ms);
    const hash_table = ms.hash_table;
    const hlog = ms.cp.hash_log;
    const step_size: usize = ms.cp.target_length + @intFromBool(ms.cp.target_length == 0);
    const prefix_start_index: u32 = ms.dict_limit;
    const prefix_start: usize = prefix_start_index;
    const end_index: u32 = istart + src_size;
    const iend: usize = end_index;
    const ilimit: usize = iend -| hash_read_size;
    var rep_offset1: u32 = rep[0];
    var rep_offset2: u32 = rep[1];

    const dms = ms.dict_match_state.?;
    const dict_hash_table = dms.hash_table;
    if (ms.prefetch_cdict_tables) prefetchArea(std.mem.sliceAsBytes(dict_hash_table));
    const dict_start_index: u32 = dms.dict_limit;
    const dict_end_index: u32 = dms.src_base + @as(u32, @intCast(dms.src.len));
    const dict_index_delta: u32 = prefix_start_index -% dict_end_index;
    const dict_h_bits: u32 = dms.cp.hash_log + tag_bits;
    const dict_and_prefix_length: u32 = (istart -% prefix_start_index) +% (dict_end_index -% dict_start_index);

    var anchor: usize = istart;
    var ip0: usize = istart;
    var ip1: usize = ip0 + step_size; // before the dict_and_prefix_length==0 bump, as libzstd has it
    ip0 += @intFromBool(dict_and_prefix_length == 0);
    const step_incr: usize = 1 << search_strength;

    outer: while (ip1 <= ilimit) {
        var hash0 = w.hash(ip0, hlog, mls);
        const dict_hash_and_tag0 = w.hash(ip0, dict_h_bits, mls);
        var dict_match_idx_tag = dict_hash_table[dict_hash_and_tag0 >> tag_bits];
        var dict_tags_match = comparePackedTags(dict_match_idx_tag, dict_hash_and_tag0);
        var match_idx = hash_table[hash0];
        var curr: u32 = @intCast(ip0);
        var step: usize = step_size;
        var next_step: usize = ip0 + step_incr;

        var m_length: usize = undefined;
        var offcode: u32 = undefined;

        const Found = enum { rep, dict, prefix };
        const found: Found = search: while (true) {
            const rep_index = curr +% 1 -% rep_offset1;
            const hash1 = w.hash(ip1, hlog, mls);
            const dict_hash_and_tag1 = w.hash(ip1, dict_h_bits, mls);
            hash_table[hash0] = curr;

            if (indexOverlapCheck(prefix_start_index, rep_index)) {
                const rep_val: u32 = if (rep_index < prefix_start_index)
                    dms.read32(rep_index -% dict_index_delta)
                else
                    w.read32(rep_index);
                if (rep_val == w.read32(ip0 + 1)) {
                    const rep_match_end: usize = if (rep_index < prefix_start_index) dict_end_index else iend;
                    m_length = if (rep_index < prefix_start_index)
                        countAcrossDict(w, dms, ip0 + 1 + 4, @as(usize, rep_index -% dict_index_delta) + 4, iend, rep_match_end, prefix_start) + 4
                    else
                        w.count(ip0 + 1 + 4, rep_index + 4, iend) + 4;
                    ip0 += 1;
                    w.storeSeq(ss, anchor, ip0, 1, m_length);
                    offcode = 1;
                    break :search .rep;
                }
            }

            if (dict_tags_match) {
                const dict_match_idx = dict_match_idx_tag >> tag_bits;
                if (dict_match_idx > dict_start_index and dms.read32(dict_match_idx) == w.read32(ip0) and match_idx <= prefix_start_index) {
                    break :search .dict;
                }
            }

            if (match_idx >= prefix_start_index and w.read32(ip0) == w.read32(match_idx)) {
                break :search .prefix;
            }

            // Prepare for next iteration
            dict_match_idx_tag = dict_hash_table[dict_hash_and_tag1 >> tag_bits];
            dict_tags_match = comparePackedTags(dict_match_idx_tag, dict_hash_and_tag1);
            match_idx = hash_table[hash1];

            if (ip1 >= next_step) {
                step += 1;
                next_step += step_incr;
            }
            ip0 = ip1;
            ip1 = ip1 + step;
            if (ip1 > ilimit) break :outer;

            curr = @intCast(ip0);
            hash0 = hash1;
        };

        switch (found) {
            .rep => {},
            .dict => {
                var dm: usize = dict_match_idx_tag >> tag_bits;
                const offset = curr -% @as(u32, @intCast(dm)) -% dict_index_delta;
                m_length = countAcrossDict(w, dms, ip0 + 4, dm + 4, iend, dict_end_index, prefix_start) + 4;
                while (ip0 > anchor and dm > dict_start_index and w.at(ip0 - 1) == dms.at(dm - 1)) {
                    ip0 -= 1;
                    dm -= 1;
                    m_length += 1;
                }
                rep_offset2 = rep_offset1;
                rep_offset1 = offset;
                offcode = offset + sequences.rep_num;
                w.storeSeq(ss, anchor, ip0, offcode, m_length);
            },
            .prefix => {
                var match0: usize = match_idx;
                const offset = curr -% @as(u32, @intCast(match0));
                m_length = w.count(ip0 + 4, match0 + 4, iend) + 4;
                while (ip0 > anchor and match0 > prefix_start_index and w.at(ip0 - 1) == w.at(match0 - 1)) {
                    ip0 -= 1;
                    match0 -= 1;
                    m_length += 1;
                }
                rep_offset2 = rep_offset1;
                rep_offset1 = offset;
                offcode = offset + sequences.rep_num;
                w.storeSeq(ss, anchor, ip0, offcode, m_length);
            },
        }

        ip0 += m_length;
        anchor = ip0;

        if (ip0 <= ilimit) {
            hash_table[w.hash(curr + 2, hlog, mls)] = curr + 2;
            hash_table[w.hash(ip0 - 2, hlog, mls)] = @intCast(ip0 - 2);
            while (ip0 <= ilimit) {
                const current2: u32 = @intCast(ip0);
                const rep_index2 = current2 -% rep_offset2;
                if (indexOverlapCheck(prefix_start_index, rep_index2)) {
                    const rep_val2: u32 = if (rep_index2 < prefix_start_index)
                        dms.read32(rep_index2 -% dict_index_delta)
                    else
                        w.read32(rep_index2);
                    if (rep_val2 == w.read32(ip0)) {
                        const rep_end2: usize = if (rep_index2 < prefix_start_index) dict_end_index else iend;
                        const rep_length2 = if (rep_index2 < prefix_start_index)
                            countAcrossDict(w, dms, ip0 + 4, @as(usize, rep_index2 -% dict_index_delta) + 4, iend, rep_end2, prefix_start) + 4
                        else
                            w.count(ip0 + 4, rep_index2 + 4, iend) + 4;
                        const tmp = rep_offset1;
                        rep_offset1 = rep_offset2;
                        rep_offset2 = tmp;
                        ss.store(&.{}, 1, rep_length2);
                        hash_table[w.hash(ip0, hlog, mls)] = @intCast(ip0);
                        ip0 += rep_length2;
                        anchor = ip0;
                        continue;
                    }
                }
                break;
            }
        }

        ip1 = ip0 + step_size;
    }

    // save reps for next block
    rep[0] = rep_offset1;
    rep[1] = rep_offset2;
    return iend - anchor;
}

/// `ZSTD_compressBlock_doubleFast_dictMatchState_generic`: as `dfastBlock`,
/// but beside the window's own two tables also searches the attached
/// CDict's tagged ones, the same way `fastDictMatchStateBlock` does for
/// `fast` (see its doc comment for the index-space convention).
fn dfastDictMatchStateBlock(ms: *MatchState, ss: *SeqStore, rep: *[3]u32, istart: u32, src_size: u32, comptime mls: u32) usize {
    const w: Base = .of(ms);
    const hash_long = ms.hash_table;
    const h_bits_l = ms.cp.hash_log;
    const hash_small = ms.chain_table;
    const h_bits_s = ms.cp.chain_log;
    var ip: usize = istart;
    var anchor: usize = istart;
    const end_index: u32 = istart + src_size;
    const iend: usize = @as(usize, istart) + src_size;
    const ilimit: usize = iend -| hash_read_size;
    const prefix_lowest_index = ms.lowestPrefixIndex(end_index);
    const prefix_lowest: usize = prefix_lowest_index;
    var offset_1: u32 = rep[0];
    var offset_2: u32 = rep[1];

    const dms = ms.dict_match_state.?;
    const dict_hash_long = dms.hash_table;
    const dict_hash_small = dms.chain_table;
    if (ms.prefetch_cdict_tables) {
        prefetchArea(std.mem.sliceAsBytes(dict_hash_long));
        prefetchArea(std.mem.sliceAsBytes(dict_hash_small));
    }
    const dict_start_index: u32 = dms.dict_limit;
    const dict_end_index: u32 = dms.src_base + @as(u32, @intCast(dms.src.len));
    const dict_index_delta: u32 = prefix_lowest_index -% dict_end_index;
    const dict_h_bits_l: u32 = dms.cp.hash_log + tag_bits;
    const dict_h_bits_s: u32 = dms.cp.chain_log + tag_bits;
    const dict_and_prefix_length: u32 = (istart -% prefix_lowest_index) +% (dict_end_index -% dict_start_index);

    ip += @intFromBool(dict_and_prefix_length == 0);

    while (ip < ilimit) { // < instead of <=, because repcode check at (ip+1)
        const h2 = w.hash(ip, h_bits_l, 8);
        const h = w.hash(ip, h_bits_s, mls);
        const dict_hash_and_tag_l = w.hash(ip, dict_h_bits_l, 8);
        const dict_hash_and_tag_s = w.hash(ip, dict_h_bits_s, mls);
        const dict_match_idx_tag_l = dict_hash_long[dict_hash_and_tag_l >> tag_bits];
        const dict_match_idx_tag_s = dict_hash_small[dict_hash_and_tag_s >> tag_bits];
        const dict_tags_match_l = comparePackedTags(dict_match_idx_tag_l, dict_hash_and_tag_l);
        const dict_tags_match_s = comparePackedTags(dict_match_idx_tag_s, dict_hash_and_tag_s);
        const curr: u32 = @intCast(ip);
        const match_idx_l: u32 = hash_long[h2];
        var match_idx_s: u32 = hash_small[h];
        const rep_index = curr +% 1 -% offset_1;
        hash_long[h2] = curr;
        hash_small[h] = curr;

        var m_length: usize = undefined;
        var offset: u32 = undefined;
        var stored = false;

        rep_check: {
            if (!indexOverlapCheck(prefix_lowest_index, rep_index)) break :rep_check;
            const rep_val: u32 = if (rep_index < prefix_lowest_index)
                dms.read32(rep_index -% dict_index_delta)
            else
                w.read32(rep_index);
            if (rep_val != w.read32(ip + 1)) break :rep_check;
            const rep_match_end: usize = if (rep_index < prefix_lowest_index) dict_end_index else iend;
            m_length = if (rep_index < prefix_lowest_index)
                countAcrossDict(w, dms, ip + 1 + 4, @as(usize, rep_index -% dict_index_delta) + 4, iend, rep_match_end, prefix_lowest) + 4
            else
                w.count(ip + 1 + 4, rep_index + 4, iend) + 4;
            ip += 1;
            w.storeSeq(ss, anchor, ip, 1, m_length);
            stored = true;
        }

        if (!stored) found: {
            if (match_idx_l >= prefix_lowest_index and w.read64(ip) == w.read64(match_idx_l)) {
                m_length = w.count(ip + 8, match_idx_l + 8, iend) + 8;
                offset = curr -% match_idx_l;
                var m0: usize = match_idx_l;
                while (ip > anchor and m0 > prefix_lowest and w.at(ip - 1) == w.at(m0 - 1)) {
                    ip -= 1;
                    m0 -= 1;
                    m_length += 1;
                }
                break :found;
            }
            if (dict_tags_match_l) {
                const dict_match_idx_l = dict_match_idx_tag_l >> tag_bits;
                if (dict_match_idx_l > dict_start_index and dms.read64(dict_match_idx_l) == w.read64(ip)) {
                    m_length = countAcrossDict(w, dms, ip + 8, dict_match_idx_l + 8, iend, dict_end_index, prefix_lowest) + 8;
                    offset = curr -% dict_match_idx_l -% dict_index_delta;
                    var dm: usize = dict_match_idx_l;
                    while (ip > anchor and dm > dict_start_index and w.at(ip - 1) == dms.at(dm - 1)) {
                        ip -= 1;
                        dm -= 1;
                        m_length += 1;
                    }
                    break :found;
                }
            }

            var short_in_dict = false;
            var short_dict_local: u32 = undefined;
            var short_found = false;
            if (match_idx_s > prefix_lowest_index) {
                if (w.read32(ip) == w.read32(match_idx_s)) short_found = true;
            } else if (dict_tags_match_s) {
                const dict_match_idx_s = dict_match_idx_tag_s >> tag_bits;
                if (dict_match_idx_s > dict_start_index and dms.read32(dict_match_idx_s) == w.read32(ip)) {
                    short_found = true;
                    short_in_dict = true;
                    short_dict_local = dict_match_idx_s;
                    match_idx_s = dict_match_idx_s +% dict_index_delta;
                }
            }

            if (!short_found) {
                ip += ((ip - anchor) >> search_strength) + 1;
                continue;
            }

            // _search_next_long
            const hl3 = w.hash(ip + 1, h_bits_l, 8);
            const dict_hash_and_tag_l3 = w.hash(ip + 1, dict_h_bits_l, 8);
            const match_idx_l3: u32 = hash_long[hl3];
            const dict_match_idx_tag_l3 = dict_hash_long[dict_hash_and_tag_l3 >> tag_bits];
            const dict_tags_match_l3 = comparePackedTags(dict_match_idx_tag_l3, dict_hash_and_tag_l3);
            hash_long[hl3] = curr + 1;

            var long1_found = false;
            if (match_idx_l3 >= prefix_lowest_index and w.read64(ip + 1) == w.read64(match_idx_l3)) {
                m_length = w.count(ip + 9, match_idx_l3 + 8, iend) + 8;
                ip += 1;
                offset = @as(u32, @intCast(ip)) -% match_idx_l3;
                var m3: usize = match_idx_l3;
                while (ip > anchor and m3 > prefix_lowest and w.at(ip - 1) == w.at(m3 - 1)) {
                    ip -= 1;
                    m3 -= 1;
                    m_length += 1;
                }
                long1_found = true;
            } else if (dict_tags_match_l3) {
                const dict_match_idx_l3 = dict_match_idx_tag_l3 >> tag_bits;
                if (dict_match_idx_l3 > dict_start_index and dms.read64(dict_match_idx_l3) == w.read64(ip + 1)) {
                    m_length = countAcrossDict(w, dms, ip + 1 + 8, dict_match_idx_l3 + 8, iend, dict_end_index, prefix_lowest) + 8;
                    ip += 1;
                    offset = curr +% 1 -% dict_match_idx_l3 -% dict_index_delta;
                    var dm3: usize = dict_match_idx_l3;
                    while (ip > anchor and dm3 > dict_start_index and w.at(ip - 1) == dms.at(dm3 - 1)) {
                        ip -= 1;
                        dm3 -= 1;
                        m_length += 1;
                    }
                    long1_found = true;
                }
            }

            if (!long1_found) {
                if (short_in_dict) {
                    m_length = countAcrossDict(w, dms, ip + 4, short_dict_local + 4, iend, dict_end_index, prefix_lowest) + 4;
                    offset = curr -% match_idx_s;
                    var dm: usize = short_dict_local;
                    while (ip > anchor and dm > dict_start_index and w.at(ip - 1) == dms.at(dm - 1)) {
                        ip -= 1;
                        dm -= 1;
                        m_length += 1;
                    }
                } else {
                    m_length = w.count(ip + 4, match_idx_s + 4, iend) + 4;
                    offset = curr -% match_idx_s;
                    var m0: usize = match_idx_s;
                    while (ip > anchor and m0 > prefix_lowest and w.at(ip - 1) == w.at(m0 - 1)) {
                        ip -= 1;
                        m0 -= 1;
                        m_length += 1;
                    }
                }
            }
        }

        if (!stored) {
            offset_2 = offset_1;
            offset_1 = offset;
            w.storeSeq(ss, anchor, ip, offset + sequences.rep_num, m_length);
        }

        // _match_stored
        ip += m_length;
        anchor = ip;

        if (ip <= ilimit) {
            const index_to_insert = curr + 2;
            hash_long[w.hash(index_to_insert, h_bits_l, 8)] = index_to_insert;
            hash_long[w.hash(ip - 2, h_bits_l, 8)] = @intCast(ip - 2);
            hash_small[w.hash(index_to_insert, h_bits_s, mls)] = index_to_insert;
            hash_small[w.hash(ip - 1, h_bits_s, mls)] = @intCast(ip - 1);

            while (ip <= ilimit) {
                const current2: u32 = @intCast(ip);
                const rep_index2 = current2 -% offset_2;
                if (!indexOverlapCheck(prefix_lowest_index, rep_index2)) break;
                const rep_val2: u32 = if (rep_index2 < prefix_lowest_index)
                    dms.read32(rep_index2 -% dict_index_delta)
                else
                    w.read32(rep_index2);
                if (rep_val2 != w.read32(ip)) break;
                const rep_end2: usize = if (rep_index2 < prefix_lowest_index) dict_end_index else iend;
                const rep_length2 = if (rep_index2 < prefix_lowest_index)
                    countAcrossDict(w, dms, ip + 4, @as(usize, rep_index2 -% dict_index_delta) + 4, iend, rep_end2, prefix_lowest) + 4
                else
                    w.count(ip + 4, rep_index2 + 4, iend) + 4;
                const tmp = offset_1;
                offset_1 = offset_2;
                offset_2 = tmp;
                ss.store(&.{}, 1, rep_length2);
                hash_small[w.hash(ip, h_bits_s, mls)] = current2;
                hash_long[w.hash(ip, h_bits_l, 8)] = current2;
                ip += rep_length2;
                anchor = ip;
            }
        }
    }

    // save reps for next block
    rep[0] = offset_1;
    rep[1] = offset_2;
    return iend - anchor;
}

test "reduceTable squashes indices below the threshold and keeps btlazy2's mark" {
    var t = [_]u32{ 0, 1, 2, 1000, 1001, 1002, 1003, 5000 };
    var u = t;
    reduceTable(&t, 1000, false);
    try std.testing.expectEqualSlices(u32, &.{ 0, 0, 0, 0, 0, 2, 3, 4000 }, &t);
    reduceTable(&u, 1000, true);
    try std.testing.expectEqualSlices(u32, &.{ 0, lazy.dubt_unsorted_mark, 0, 0, 0, 2, 3, 4000 }, &u);
}

test "past current_max the correction keeps the low cycle bits and the whole window" {
    // 3500 MiB is a multiple of 2^16, so the index's cycle position is 5.
    try std.testing.expect(!needOverflowCorrection(false, 0, 16, 1 << 19, 0, current_max - 100, current_max));
    try std.testing.expect(needOverflowCorrection(false, 0, 16, 1 << 19, 0, current_max - 100, current_max + 1));
    var low: u32 = current_max + 5 - (1 << 19);
    var dict: u32 = low;
    var n: u32 = 0;
    const corr = correctOverflow(&low, &dict, &n, false, 16, 1 << 19, current_max + 5);
    try std.testing.expectEqual(current_max + 5 - (5 + (1 << 19)), corr);
    try std.testing.expectEqual(@as(u32, 5), low);
    try std.testing.expectEqual(@as(u32, 5), dict);
    try std.testing.expectEqual(@as(u32, 1), n);
    // At cycle position 1 (below window_start) one more cycle is kept.
    low = 2;
    dict = 2;
    const corr1 = correctOverflow(&low, &dict, &n, false, 16, 1 << 19, current_max + 1);
    try std.testing.expectEqual(current_max + 1 - (1 + (1 << 16) + (1 << 19)), corr1);
    try std.testing.expectEqual(@as(u32, window_start), low);
    try std.testing.expectEqual(@as(u32, 2), n);
}

test "frequent correction backs off with each correction made" {
    // min index = 2^12 + 2^14 + 2 = 20482
    try std.testing.expect(!needOverflowCorrection(true, 0, 12, 1 << 14, 0, 20482, 20483));
    try std.testing.expect(needOverflowCorrection(true, 0, 12, 1 << 14, 0, 20483, 20484));
    try std.testing.expect(!needOverflowCorrection(true, 2, 12, 1 << 14, 0, 3 * 20482, 3 * 20482 + 1));
    try std.testing.expect(needOverflowCorrection(true, 2, 12, 1 << 14, 0, 3 * 20482 + 1, 3 * 20482 + 2));
}

test "current_max matches libzstd's ZSTD_CURRENT_MAX for this target's usize width" {
    // SPEC.md Z12: 3500 MiB on 64-bit (`sizeof(size_t) == 8`), 2000 MiB on
    // 32-bit -- `zstd_compress_internal.h`'s `ZSTD_CURRENT_MAX`. Written as
    // the literal libzstd picks, not by re-deriving `current_max`'s own
    // formula, so a change to one side cannot silently agree with itself.
    const want: u32 = if (@sizeOf(usize) == 4) 2000 << 20 else 3500 << 20;
    try std.testing.expectEqual(want, current_max);
}

test "countRuns counts the common head of two runs, at every length and every first difference" {
    // runs of 0..40 bytes (the word loop, its tail, and both), differing
    // at each position or nowhere; the answer is the byte loop's
    var a: [40]u8 = undefined;
    for (&a, 0..) |*x, i| x.* = @truncate(i *% 37 +% 11);
    var b = a;
    for (0..a.len + 1) |n| {
        try std.testing.expectEqual(n, countRuns(a[0..n], b[0..n]));
        for (0..n) |d| {
            b[d] ^= 0x80;
            try std.testing.expectEqual(d, countRuns(a[0..n], b[0..n]));
            b[d] = a[d] ^ @as(u8, 1) << @as(u3, @intCast(d % 8)); // a one-bit difference
            try std.testing.expectEqual(d, countRuns(a[0..n], b[0..n]));
            b[d] = a[d];
        }
    }
}
