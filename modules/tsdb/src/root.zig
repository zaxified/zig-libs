// SPDX-License-Identifier: MIT

//! tsdb — a time-series persistence layer over `kvtree`: append a sample,
//! stream an ordered `[from, to)` range back, pack older samples into
//! compressed blocks (`compact`), and expire old data with a chunked,
//! resumable retention sweep.
//!
//! **Why `kvtree` and not `kv`.** A time series is nothing but ordered range
//! scans over time. `kv` is a Bitcask-style append-only log with an unordered
//! in-memory keydir — `put`/`get`/`delete`/`compact`, no cursor, no ordering,
//! no range query — so a time-series layer cannot be built on it at all.
//! `kvtree` is the copy-on-write B-tree sibling: ordered `seek`/`next` cursors,
//! MVCC snapshots, multi-key ACID transactions. Every capability this module
//! needs (a range scan that streams, a retention sweep that is one atomic
//! bounded transaction per chunk) is one of those.
//!
//! **The one invariant everything rests on** lives in `codec.zig`:
//! byte-lexicographic order over an encoded key equals logical
//! `(series, timestamp)` order. Fixed-width big-endian fields, and the
//! timestamp's sign bit flipped so pre-epoch samples sort below the epoch. If
//! that identity breaks, `seek(series, from)` + `next()` silently returns the
//! wrong window rather than failing — which is why it is asserted as a property
//! over random pairs, not spot-checked with examples.
//!
//! **Compression** (SPEC.md §5b): writes stay one key per sample; `compact`
//! packs samples below a horizon into Gorilla blocks (`chunk.zig`), and reads
//! merge the two. **Deliberate non-goals** (see SPEC.md): downsampling/rollups,
//! a query language, aggregation functions. `metrics` (registry + Prometheus
//! exposition), `latency-stats` and `finstats` cover live counters, latency
//! summaries and portfolio statistics respectively; none of them persists
//! anything, and this is the persistence layer they lack.

const std = @import("std");
const keyedhash = @import("keyedhash");
const kvtree = @import("kvtree");
const regex = @import("regex");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Time-series persistence over `kvtree` — ordered (series, timestamp) key codec, streaming range scans, Gorilla-compressed blocks, crash-safe retention by age or size budget.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // all I/O via kvtree → kv's Storage seam
    .role = .util, // a layer over a store the caller owns
    // Every `Db` entry point (and `Range` / `SeriesIterator` use) takes the
    // `Db`'s lock, which serialises access to the single-owner `kvtree.Db`
    // underneath. A tree shared with other users is the caller's to guard.
    .concurrency = .threadsafe,
    // The composite `(series id, big-endian timestamp)` row key is the
    // documented, publicly described shape shared by Prometheus's TSDB,
    // OpenTSDB's HBase rowkeys and InfluxDB's TSM; the read path is LMDB-style
    // ordered range scans (kvtree's own lineage). No third-party
    // implementation was studied — see SPEC.md §Provenance.
    .model_after = "Prometheus TSDB / OpenTSDB composite (series, timestamp) row keys; LMDB-style ordered scans",
    .deps = .{ "kvtree", "regex", "keyedhash" },
};

pub const codec = @import("codec.zig");
/// The compressed block codec (Gorilla delta-of-delta timestamps + XOR'd
/// values) that `Db.compact` packs samples into.
pub const chunk = @import("chunk.zig");

pub const Timestamp = codec.Timestamp;
pub const SeriesId = codec.SeriesId;
pub const Label = codec.Label;
pub const Descriptor = codec.Descriptor;

/// Re-export the storage seam so a consumer wires a backend without importing
/// `kvtree`/`kv` directly.
pub const Storage = kvtree.Storage;
pub const FsStorage = kvtree.FsStorage;
pub const SimStorage = kvtree.SimStorage;

const Allocator = std.mem.Allocator;

pub const Error = codec.CanonError ||
    kvtree.GetError ||
    kvtree.CommitError ||
    Allocator.Error ||
    error{
        /// A series-index entry exists but is not an 8-byte id — the tree was
        /// written by something else, or corrupted below kvtree's checks.
        CorruptIndex,
        /// A point entry's value is not an 8-byte sample, or a block entry's
        /// value does not decode (`chunk.Reader` refused it, or its samples
        /// disagree with the block key).
        CorruptPoint,
        /// A retention chunk neither deleted anything nor advanced its resume
        /// position while claiming more work remains. Unreachable by
        /// construction; surfaced as an error so a regression stops instead of
        /// spinning forever.
        SweepStalled,
        /// `aggregate`: non-positive step, or `out` shorter than `bucketCount`.
        InvalidAggregate,
        /// `Options.max_series` series are already registered and the name +
        /// labels asked for are not one of them (`seriesId` only).
        TooManySeries,
        /// A `Matcher` with op `re`/`nre` carries a pattern the regex module
        /// rejects.
        InvalidRegex,
    };

/// One sample of one series.
pub const Sample = struct { ts: Timestamp, value: f64 };

/// One series' points for `Db.appendBatch` — same shape as `appendMany`'s
/// `(series, points)` pair, batched across several series into one call.
pub const SeriesBatch = struct { series: SeriesId, points: []const Sample };

// ── Db ───────────────────────────────────────────────────────────────────────

/// A time-series view over a `kvtree.Db` the CALLER owns and keeps alive.
///
/// The tree is borrowed, not owned: `kvtree.Cursor` holds a `*Pager` into it,
/// so the `kvtree.Db` must not move for as long as any `Db`/`Range` refers to
/// it. Open it, take its address, and keep it pinned:
///
/// ```zig
/// var tree = try kvtree.Db.open(gpa, store, "series.kvt", .{});
/// defer tree.close();
/// var db = tsdb.Db.init(gpa, &tree);
/// ```
///
/// Sharing the tree with other data is fine — this module confines itself to
/// keys whose first byte is one of `codec.tag_*`.
pub const Db = struct {
    gpa: Allocator,
    tree: *kvtree.Db,
    /// In-memory `(name, labels) -> SeriesId` cache, keyed by the same
    /// canonical `idx_key` bytes `seriesId`/`lookupSeries` build anyway
    /// (owned copies). A consumer that resolves per sample — the natural
    /// naive usage, and the only one the API suggests for a metric name held
    /// as a string — hits this before paying a tree descent, though the
    /// canonicalization itself (needed to make label order irrelevant) still
    /// runs on every call. Call `deinit` to free it.
    series_cache: keyedhash.StringMap(SeriesId) = .empty,
    /// Retained scratch buffer for `sweepChunk`'s per-chunk delete list —
    /// `clearRetainingCapacity`'d and reused across chunks of one `sweep`
    /// call (and across calls) instead of a fresh `alloc`/`free` every
    /// chunk of a long retention sweep.
    sweep_scratch: std.ArrayList([codec.point_key_len]u8) = .empty,
    /// `range`'s block-cursor shortcut (the terminal-UI consumer repin A/B): the
    /// kvtree version (`Snapshot.txn_id`) at which the store was seen to hold
    /// NO compacted block at all. A snapshot at that same version skips the
    /// second cursor and its root-to-leaf seek; any commit, by this `Db` or
    /// another over the same tree, moves the version and so re-checks — the
    /// fact cannot go stale, unlike a flag set once at `init`.
    no_blocks_at: ?u64 = null,
    /// Blocks were seen once: stop re-checking (a store that compacts keeps
    /// blocks; if a sweep removed them all, `range` only pays the seek).
    blocks_seen: bool = false,
    opts: Options = .{},
    /// Serialises every public entry point (and `Range` / `SeriesIterator` use),
    /// so one `Db` may be shared by threads. `kvtree.Db` underneath stays
    /// single-owner; this lock is its caller's serializer. The `Db` must not be
    /// moved once shared or while an iterator is live.
    lock: kvtree.Lock,
    /// Registered-series count for `Options.max_series`, valid only while the
    /// tree is still at kvtree version `series_count_at` (another `Db` over
    /// the same tree committing moves the version and forces a recount).
    series_count: usize = 0,
    series_count_at: ?u64 = null,
    /// Reverse-index rescans `countSeries` has done (diagnostic; a witness
    /// that an own commit does not force one, sweep D12).
    series_recounts: usize = 0,

    pub const Options = struct {
        /// Cardinality limit: `seriesId` returns `error.TooManySeries` when it
        /// would register series number `max_series + 1`. Series that exist
        /// still resolve. Null = unlimited.
        max_series: ?usize = null,
        /// Bound on the in-memory name+labels -> id cache (entries). Once
        /// full, further series are simply not cached (they resolve through
        /// the tree); nothing is evicted. Worst-case memory is about
        /// `max_cached_series` x (canonical key length + ~40 bytes).
        max_cached_series: usize = 65536,
    };

    pub fn init(gpa: Allocator, tree: *kvtree.Db) Db {
        return .{ .gpa = gpa, .tree = tree, .lock = .{ .io = tree.io() } };
    }

    pub fn initOptions(gpa: Allocator, tree: *kvtree.Db, opts: Options) Db {
        return .{ .gpa = gpa, .tree = tree, .opts = opts, .lock = .{ .io = tree.io() } };
    }

    /// Frees the in-memory series-id cache and sweep scratch. Does not touch
    /// `tree` (borrowed).
    pub fn deinit(self: *Db) void {
        var it = self.series_cache.keyIterator();
        while (it.next()) |k| self.gpa.free(k.*);
        self.series_cache.deinit(self.gpa);
        self.sweep_scratch.deinit(self.gpa);
        self.* = undefined;
    }

    /// Cache `id` under `idx_key`'s canonical bytes. Best-effort: a failed
    /// dupe/insert just means the next call re-resolves through the tree —
    /// this is a performance cache, not a durability path, so OOM here is
    /// silently absorbed by design (unlike a durable-write path, where the
    /// campaign's writebehind F3 finding is why that distinction matters).
    fn cacheSeriesId(self: *Db, idx_key: []const u8, id: SeriesId) void {
        if (self.series_cache.contains(idx_key)) return;
        if (self.series_cache.count() >= self.opts.max_cached_series) return;
        const key_copy = self.gpa.dupe(u8, idx_key) catch return;
        self.series_cache.put(self.gpa, key_copy, id) catch self.gpa.free(key_copy);
    }

    // ── series identity ──────────────────────────────────────────────────────

    // Body of `seriesId` (contract on the public wrapper below).
    fn seriesIdLocked(self: *Db, name: []const u8, labels: []const Label) Error!SeriesId {
        var idx_key: std.ArrayList(u8) = .empty;
        defer idx_key.deinit(self.gpa);
        try self.indexKey(&idx_key, name, labels);

        if (self.series_cache.get(idx_key.items)) |cached| return cached;

        if (try self.tree.get(self.gpa, idx_key.items)) |v| {
            defer self.gpa.free(v);
            if (v.len != 8) return error.CorruptIndex;
            const id = std.mem.readInt(u64, v[0..8], .big);
            self.cacheSeriesId(idx_key.items, id);
            return id;
        }

        if (self.opts.max_series) |limit| {
            if (try self.countSeries() >= limit) return error.TooManySeries;
        }
        const id = try self.nextSeriesId();
        var id_bytes: [8]u8 = undefined;
        std.mem.writeInt(u64, &id_bytes, id, .big);
        var counter: [8]u8 = undefined;
        // `id` comes from the persisted counter: a rotted one at maxInt must
        // not wrap (sweep TS-1).
        std.mem.writeInt(u64, &counter, std.math.add(u64, id, 1) catch return error.CorruptIndex, .big);

        const rev_key = reverseKey(id);
        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            try txn.put(idx_key.items, &id_bytes);
            try txn.put(&rev_key, idx_key.items[1..]); // canonical form, tag stripped
            try txn.put(&codec.meta_key_next_series, &counter);
        }
        try txn.commit(); // consumes the txn on both outcomes
        self.noteOwnCommit(1);
        self.cacheSeriesId(idx_key.items, id);
        return id;
    }

    /// One series to resolve in `seriesIds`.
    pub const SeriesSpec = struct { name: []const u8, labels: []const Label };

    // Body of `seriesIds` (contract on the public wrapper below).
    fn seriesIdsLocked(self: *Db, specs: []const SeriesSpec, out: []SeriesId) Error!void {
        if (out.len < specs.len) @panic("tsdb: seriesIds: out is shorter than specs");
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();

        // Index key of every spec, and which ones are new (deduplicated).
        const keys = try arena.alloc([]u8, specs.len);
        // Which specs are new in this batch. A flag, not `out[i] == 0`: an id
        // read back from the tree can itself be 0 (rotted counter), and the
        // sentinel then sent a stored series into `new_ids.get(..).?` (sweep TS-2).
        const fresh = try arena.alloc(bool, specs.len);
        @memset(fresh, false);
        var new_ids: keyedhash.StringMap(SeriesId) = .empty;
        var new_order: std.ArrayList([]const u8) = .empty;
        for (specs, 0..) |s, i| {
            var k: std.ArrayList(u8) = .empty;
            try self.indexKey(&k, s.name, s.labels);
            // `indexKey` grows with self.gpa; move it onto the arena.
            keys[i] = try arena.dupe(u8, k.items);
            k.deinit(self.gpa);
            if (self.series_cache.get(keys[i])) |id| {
                out[i] = id;
                continue;
            }
            if (try self.tree.get(self.gpa, keys[i])) |v| {
                defer self.gpa.free(v);
                if (v.len != 8) return error.CorruptIndex;
                out[i] = std.mem.readInt(u64, v[0..8], .big);
                self.cacheSeriesId(keys[i], out[i]);
                continue;
            }
            const gop = try new_ids.getOrPut(arena, keys[i]);
            if (!gop.found_existing) {
                gop.value_ptr.* = 0;
                try new_order.append(arena, keys[i]);
            }
            out[i] = 0; // filled below
            fresh[i] = true;
        }
        if (new_order.items.len == 0) return;

        if (self.opts.max_series) |limit| {
            if (try self.countSeries() + new_order.items.len > limit) return error.TooManySeries;
        }
        const first = try self.nextSeriesId();
        var counter: [8]u8 = undefined;
        // `first` comes from the persisted counter; see seriesId (sweep TS-1).
        const after_last = std.math.add(u64, first, new_order.items.len) catch return error.CorruptIndex;
        std.mem.writeInt(u64, &counter, after_last, .big);
        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            for (new_order.items, 0..) |k, n| {
                const id = first + n;
                new_ids.getPtr(k).?.* = id;
                var id_bytes: [8]u8 = undefined;
                std.mem.writeInt(u64, &id_bytes, id, .big);
                const rev_key = reverseKey(id);
                try txn.put(k, &id_bytes);
                try txn.put(&rev_key, k[1..]); // canonical form, tag stripped
            }
            try txn.put(&codec.meta_key_next_series, &counter);
        }
        try txn.commit(); // consumes the txn on both outcomes
        self.noteOwnCommit(@intCast(new_order.items.len));
        for (specs, 0..) |_, i| {
            if (fresh[i]) out[i] = new_ids.get(keys[i]).?; // every fresh key is in new_ids
        }
        for (new_order.items) |k| self.cacheSeriesId(k, new_ids.get(k).?);
    }

    /// Number of registered series: a reverse-index scan, redone only when
    /// the tree's version is not the one the count was last known at.
    fn countSeries(self: *Db) Error!usize {
        var snap = try self.tree.snapshot();
        defer snap.release();
        if (self.series_count_at) |v| if (v == snap.txn_id) return self.series_count;
        var cur = try snap.cursor();
        defer cur.deinit();
        try cur.seek(&[_]u8{codec.tag_series_rev});
        self.series_recounts += 1;
        var n: usize = 0;
        while (try cur.next()) |e| {
            if (e.key.len != 9 or e.key[0] != codec.tag_series_rev) break;
            n += 1;
        }
        self.series_count = n;
        self.series_count_at = snap.txn_id;
        return n;
    }

    /// Called right after this `Db` committed ONE transaction that changed the
    /// number of registered series by `delta` (0 for appends, sweeps, compaction
    /// ...): if the count was valid just before the commit it stays valid,
    /// adjusted and re-stamped. A commit by another handle moves the version
    /// by more than one and falls back to the recount (sweep D12).
    fn noteOwnCommit(self: *Db, delta: isize) void {
        const prev = self.series_count_at orelse return;
        var snap = self.tree.snapshot() catch {
            self.series_count_at = null;
            return;
        };
        defer snap.release();
        // single writer: our commit is exactly the one after `prev`
        if (snap.txn_id == prev + 1) {
            self.series_count = if (delta >= 0)
                self.series_count +| @as(usize, @intCast(delta))
            else
                self.series_count -| @as(usize, @intCast(-delta));
            self.series_count_at = snap.txn_id;
        } else self.series_count_at = null;
    }

    // Body of `lookupSeries` (contract on the public wrapper below).
    fn lookupSeriesLocked(self: *Db, name: []const u8, labels: []const Label) Error!?SeriesId {
        var idx_key: std.ArrayList(u8) = .empty;
        defer idx_key.deinit(self.gpa);
        try self.indexKey(&idx_key, name, labels);

        if (self.series_cache.get(idx_key.items)) |cached| return cached;

        const v = (try self.tree.get(self.gpa, idx_key.items)) orelse return null;
        defer self.gpa.free(v);
        if (v.len != 8) return error.CorruptIndex;
        const id = std.mem.readInt(u64, v[0..8], .big);
        self.cacheSeriesId(idx_key.items, id);
        return id;
    }

    // Body of `seriesCanonical` (contract on the public wrapper below).
    fn seriesCanonicalLocked(self: *Db, gpa: Allocator, id: SeriesId) Error!?[]u8 {
        const rev_key = reverseKey(id);
        return self.tree.get(gpa, &rev_key);
    }

    // Body of `seriesIterator` (contract on the public wrapper below).
    fn seriesIteratorLocked(self: *Db) Error!SeriesIterator {
        var snap = try self.tree.snapshot();
        errdefer snap.release();
        var cur = try snap.cursor();
        errdefer cur.deinit();
        try cur.seek(&[_]u8{codec.tag_series_rev});
        return .{ .snap = snap, .cur = cur, .mode = .all };
    }

    // Body of `findSeries` (contract on the public wrapper below).
    fn findSeriesLocked(self: *Db, name: []const u8, filter: []const Label) Error!SeriesIterator {
        if (name.len > codec.max_component_len) return error.ComponentTooLong;
        var snap = try self.tree.snapshot();
        errdefer snap.release();
        var cur = try snap.cursor();
        errdefer cur.deinit();
        var prefix: [1 + 2 + codec.max_component_len]u8 = undefined;
        prefix[0] = codec.tag_series_index;
        std.mem.writeInt(u16, prefix[1..3], @intCast(name.len), .big);
        @memcpy(prefix[3..][0..name.len], name);
        const prefix_len = 3 + name.len;
        try cur.seek(prefix[0..prefix_len]);
        return .{ .snap = snap, .cur = cur, .mode = .{ .by_name = .{
            .prefix = prefix,
            .prefix_len = prefix_len,
            .filter = filter,
        } } };
    }

    fn indexKey(
        self: *Db,
        out: *std.ArrayList(u8),
        name: []const u8,
        labels: []const Label,
    ) Error!void {
        try out.append(self.gpa, codec.tag_series_index);
        var canon: std.ArrayList(u8) = .empty;
        defer canon.deinit(self.gpa);
        try codec.canonicalize(self.gpa, &canon, name, labels);
        try out.appendSlice(self.gpa, canon.items);
    }

    fn reverseKey(id: SeriesId) [9]u8 {
        var k: [9]u8 = undefined;
        k[0] = codec.tag_series_rev;
        std.mem.writeInt(u64, k[1..9], id, .big);
        return k;
    }

    fn nextSeriesId(self: *Db) Error!SeriesId {
        const v = (try self.tree.get(self.gpa, &codec.meta_key_next_series)) orelse return 1;
        defer self.gpa.free(v);
        if (v.len != 8) return error.CorruptIndex;
        return std.mem.readInt(u64, v[0..8], .big);
    }

    // ── writes ───────────────────────────────────────────────────────────────

    // Body of `append` (contract on the public wrapper below).
    fn appendLocked(self: *Db, series: SeriesId, ts: Timestamp, value: f64) Error!void {
        const key = codec.pointKey(series, ts);
        const val = codec.encodeValue(value);
        try self.tree.put(&key, &val);
        self.noteOwnCommit(0);
    }

    // Body of `appendMany` (contract on the public wrapper below).
    fn appendManyLocked(self: *Db, series: SeriesId, points: []const Sample) Error!void {
        if (points.len == 0) return;
        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            for (points) |p| {
                const key = codec.pointKey(series, p.ts);
                const val = codec.encodeValue(p.value);
                try txn.put(&key, &val);
            }
        }
        try txn.commit();
        self.noteOwnCommit(0);
    }

    // Body of `appendBatch` (contract on the public wrapper below).
    fn appendBatchLocked(self: *Db, batches: []const SeriesBatch) Error!void {
        var any = false;
        for (batches) |b| {
            if (b.points.len != 0) {
                any = true;
                break;
            }
        }
        if (!any) return;

        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            for (batches) |b| {
                for (b.points) |p| {
                    const key = codec.pointKey(b.series, p.ts);
                    const val = codec.encodeValue(p.value);
                    try txn.put(&key, &val);
                }
            }
        }
        try txn.commit();
        self.noteOwnCommit(0);
    }

    /// A chunk-size option of 0 means "the default" everywhere (sweep D10).
    fn orDefault(v: usize, d: usize) usize {
        return if (v == 0) d else v;
    }

    // ── series deletion ──────────────────────────────────────────────────────

    pub const DeleteSeriesOptions = struct {
        /// Entries (raw points or blocks) deleted per transaction.
        /// 0 means "the default" (4096), not 1 and not "all".
        chunk_deletes: usize = 4096,
    };

    pub const DeleteSeriesResult = struct {
        /// Samples deleted (a block counts its samples).
        deleted: usize = 0,
        /// Transactions committed.
        chunks: usize = 0,
        /// False when `id` was not registered (nothing to delete).
        existed: bool = false,
    };

    // Body of `deleteSeries` (contract on the public wrapper below).
    fn deleteSeriesLocked(self: *Db, id: SeriesId, opts: DeleteSeriesOptions) Error!DeleteSeriesResult {
        const chunk_deletes = orDefault(opts.chunk_deletes, (DeleteSeriesOptions{}).chunk_deletes); // 0 = default (sweep D10)
        const rev_key = reverseKey(id);
        const canon = (try self.tree.get(self.gpa, &rev_key)) orelse return .{};
        defer self.gpa.free(canon);
        var res: DeleteSeriesResult = .{ .existed = true };
        var keys: std.ArrayList([codec.point_key_len]u8) = .empty;
        defer keys.deinit(self.gpa);
        while (true) {
            keys.clearRetainingCapacity();
            var more = false;
            {
                var cur = try self.tree.cursor();
                defer cur.deinit();
                for ([_]bool{ false, true }) |block| {
                    try cur.seek(if (block) &codec.seriesBlockStartKey(id) else &codec.seriesStartKey(id));
                    while (try cur.next()) |e| {
                        const ref = (if (block) codec.decodeBlockKey(e.key) else codec.decodePointKey(e.key)) orelse break;
                        if (ref.series != id) break;
                        if (keys.items.len >= chunk_deletes) {
                            more = true;
                            break;
                        }
                        try keys.append(self.gpa, e.key[0..codec.point_key_len].*);
                        // A block whose header does not decode is deleted all the same (it
                        // is the remedy for a rotten series) but cannot be counted (sweep D13).
                        res.deleted += if (block) (blockCount(e.val) catch 0) else 1;
                    }
                    if (more) break;
                }
            }
            var txn = try self.tree.begin();
            {
                errdefer txn.rollback();
                for (keys.items) |*k| try txn.del(k);
                if (!more) {
                    var idx_key: std.ArrayList(u8) = .empty;
                    defer idx_key.deinit(self.gpa);
                    try idx_key.append(self.gpa, codec.tag_series_index);
                    try idx_key.appendSlice(self.gpa, canon);
                    try txn.del(idx_key.items);
                    try txn.del(&rev_key);
                    if (self.series_cache.fetchRemove(idx_key.items)) |kv| self.gpa.free(kv.key);
                }
            }
            try txn.commit();
            self.noteOwnCommit(if (more) 0 else -1);
            res.chunks += 1;
            if (!more) return res;
        }
    }

    // ── compaction ───────────────────────────────────────────────────────────
    //
    // Writes land as one key per sample (`tag_point`) — cheap to append, to
    // overwrite and to write out of order. `compact` later packs the samples
    // below a horizon into Gorilla blocks (`tag_block`, `chunk.zig`), one key
    // per block. Reads merge the two partitions; a raw sample shadows a block
    // sample with the same timestamp, because a raw key inside a block's span
    // can only come from a write AFTER that block was made (compaction deletes
    // every raw key it absorbs, in the same transaction). See SPEC.md §5b.

    /// A block with fewer samples than this is "small": `compact` merges a new
    /// run into it instead of cutting another small block beside it.
    pub const coalesce_below: u32 = 64;

    pub const CompactOptions = struct {
        /// A run of raw samples AFTER a series' last block (the ordinary
        /// "new data" case) is left raw until at least this many of them are
        /// below `before` — so a caller compacting every minute does not cut
        /// one tiny block per minute. Samples that fall inside or between
        /// existing blocks (late writes, overwrites) are always merged.
        min_run: usize = 64,
        /// Raw samples absorbed per transaction (bounds the transaction and
        /// the chunk's memory, ~16 bytes each plus the blocks it rewrites).
        /// 0 means "the default" (4096).
        chunk_points: usize = 4096,
        /// Raw keys read per chunk — bounds a chunk that finds nothing to
        /// pack (every series' raw tail shorter than `min_run`).
        /// 0 means "the default" (16384).
        chunk_examines: usize = 16384,
        /// Chunks this call may run before returning `done = false`. 0 = all.
        max_chunks: usize = 0,
    };

    pub const CompactResult = struct {
        /// Raw samples packed into blocks (their raw keys deleted).
        compacted: usize = 0,
        /// Block entries written (new or rewritten).
        blocks_written: usize = 0,
        /// Raw keys read.
        examined: usize = 0,
        /// Chunks (= transactions) run.
        chunks: usize = 0,
        /// True when the whole raw partition was scanned.
        done: bool = false,
    };

    // Body of `compact` (contract on the public wrapper below).
    fn compactLocked(self: *Db, before: Timestamp, opts_in: CompactOptions) Error!CompactResult {
        // A zero chunk size reads as the default (sweep D10; TS-4 progress).
        var opts = opts_in;
        opts.chunk_points = orDefault(opts.chunk_points, (CompactOptions{}).chunk_points);
        opts.chunk_examines = orDefault(opts.chunk_examines, (CompactOptions{}).chunk_examines);
        var pos: ScanPos = .{};
        pos.set(&[_]u8{codec.tag_point});
        var res: CompactResult = .{};
        while (true) {
            const c = try self.compactChunk(before, opts, &pos);
            res.compacted += c.compacted;
            res.blocks_written += c.blocks;
            res.examined += c.examined;
            res.chunks += 1;
            if (c.done) {
                res.done = true;
                break;
            }
            if (opts.max_chunks != 0 and res.chunks >= opts.max_chunks) break;
        }
        return res;
    }

    const CompactChunk = struct { compacted: usize, blocks: usize, examined: usize, done: bool };

    fn compactChunk(self: *Db, before: Timestamp, opts: CompactOptions, pos: *ScanPos) Error!CompactChunk {
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();

        // 1. Collect raw runs below `before`, in key order: (series, samples).
        const Run = struct { series: SeriesId, start: usize, end: usize };
        var samples: std.ArrayList(Sample) = .empty;
        var runs: std.ArrayList(Run) = .empty;
        var examined: usize = 0;
        var done = false;
        {
            var cur = try self.tree.cursor();
            defer cur.deinit();
            try cur.seek(pos.slice());
            while (true) {
                const e = (try cur.next()) orelse {
                    done = true;
                    break;
                };
                const p = codec.decodePointKey(e.key) orelse {
                    done = true;
                    break;
                };
                examined += 1;
                var reseek = false;
                if (p.ts < before) {
                    const v = codec.decodeValue(e.val) orelse return error.CorruptPoint;
                    if (runs.items.len == 0 or runs.items[runs.items.len - 1].series != p.series)
                        try runs.append(a, .{ .series = p.series, .start = samples.items.len, .end = samples.items.len });
                    try samples.append(a, .{ .ts = p.ts, .value = v });
                    runs.items[runs.items.len - 1].end = samples.items.len;
                    pos.set(&codec.pointKeySuccessor(e.key[0..codec.point_key_len].*));
                } else {
                    // At or above the horizon: the rest of this series is too.
                    if (p.series == std.math.maxInt(SeriesId)) {
                        done = true;
                        break;
                    }
                    pos.set(&codec.seriesStartKey(p.series + 1));
                    reseek = true;
                }
                if (samples.items.len >= opts.chunk_points) break;
                if (examined >= opts.chunk_examines) break;
                if (reseek) try cur.seek(pos.slice());
            }
        }
        if (runs.items.len == 0) return .{ .compacted = 0, .blocks = 0, .examined = examined, .done = done };

        // 2. Place each run against the series' blocks and write, in ONE txn.
        var compacted: usize = 0;
        var blocks: usize = 0;
        // Per-placement scratch (a block copy, a merge): reset every
        // iteration, so a chunk that rewrites many blocks holds one at a
        // time — `txn.put` has already copied what it keeps.
        var scratch = std.heap.ArenaAllocator.init(self.gpa);
        defer scratch.deinit();
        const sa = scratch.allocator();
        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            var bcur = try self.tree.cursor();
            defer bcur.deinit();
            for (runs.items) |run| {
                const r = samples.items[run.start..run.end];
                var i: usize = 0;
                // Whether this run already wrote a block in the open transaction:
                // the cursor still reads the tree as of the last commit, so the
                // last block it shows may be stale then.
                var wrote = false;
                while (i < r.len) {
                    _ = scratch.reset(.retain_capacity);
                    // The first block that can hold r[i]: the lowest whose last
                    // timestamp is >= r[i].ts (blocks never overlap).
                    try bcur.seek(&codec.blockKey(run.series, r[i].ts));
                    var blk: ?BlockRef = null;
                    if (try bcur.next()) |e| if (codec.decodeBlockKey(e.key)) |bk| if (bk.series == run.series) {
                        blk = .{
                            .key = e.key[0..codec.block_key_len].*,
                            .last = bk.ts,
                            .first = chunk.firstTs(e.val) catch return error.CorruptPoint,
                            .val = try sa.dupe(u8, e.val),
                        };
                    };
                    var j = i;
                    if (blk) |b| if (b.first <= r[i].ts) {
                        // Inside a block's span: merge every raw sample up to
                        // its last timestamp into it (raw wins on a tie).
                        while (j < r.len and r[j].ts <= b.last) j += 1;
                        const merged = try mergeIntoBlock(sa, b, r[i..j]);
                        try txn.del(&b.key); // the last piece re-puts this key
                        blocks += try putBlocks(&txn, run.series, merged);
                        for (r[i..j]) |sm| try txn.del(&codec.pointKey(run.series, sm.ts));
                        compacted += j - i;
                        i = j;
                        wrote = true;
                        continue;
                    };
                    // In the gap before `blk`, or past the last block.
                    const limit: ?Timestamp = if (blk) |b| b.first else null;
                    while (j < r.len and (limit == null or r[j].ts < limit.?)) j += 1;
                    if (limit == null and j - i < opts.min_run) break; // short tail: stays raw
                    // Coalesce: a small block next to the new run absorbs it
                    // instead of a second small block being cut (the one after
                    // a gap run, the last one for a run past the end).
                    var near: ?BlockRef = blk;
                    if (limit == null) {
                        near = null;
                        if (!wrote) {
                            try bcur.seekAfter(&codec.blockKey(run.series, std.math.maxInt(Timestamp)));
                            if (try bcur.prev()) |pe| if (codec.decodeBlockKey(pe.key)) |pk| if (pk.series == run.series) {
                                near = .{
                                    .key = pe.key[0..codec.block_key_len].*,
                                    .last = pk.ts,
                                    .first = chunk.firstTs(pe.val) catch return error.CorruptPoint,
                                    .val = try sa.dupe(u8, pe.val),
                                };
                            };
                        }
                    }
                    if (near) |nb| {
                        const have = try blockCount(nb.val);
                        // After the gap run, the samples inside `nb`'s span go in the
                        // same step: the tree still holds the old `nb` until the commit.
                        var j2 = j;
                        if (limit != null) {
                            while (j2 < r.len and r[j2].ts <= nb.last) j2 += 1;
                        }
                        if (have < coalesce_below and have + (j2 - i) <= chunk.max_block_samples) {
                            const merged = try mergeIntoBlock(sa, nb, r[i..j2]);
                            try txn.del(&nb.key); // the last piece re-puts this key when the span ends there
                            blocks += try putBlocks(&txn, run.series, merged);
                            for (r[i..j2]) |sm| try txn.del(&codec.pointKey(run.series, sm.ts));
                            compacted += j2 - i;
                            i = j2;
                            wrote = true;
                            continue;
                        }
                    }
                    blocks += try putBlocks(&txn, run.series, r[i..j]);
                    for (r[i..j]) |sm| try txn.del(&codec.pointKey(run.series, sm.ts));
                    compacted += j - i;
                    i = j;
                    wrote = true;
                }
            }
        }
        try txn.commit();
        self.noteOwnCommit(0);
        return .{ .compacted = compacted, .blocks = blocks, .examined = examined, .done = done };
    }

    // ── reads ────────────────────────────────────────────────────────────────

    // Body of `range` (contract on the public wrapper below).
    fn rangeLocked(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp) Error!Range {
        var snap = try self.tree.snapshot();
        errdefer snap.release();
        var cur = try snap.cursor();
        errdefer cur.deinit();
        try cur.seek(&codec.pointKey(series, from));
        // Blocks are keyed by their LAST timestamp, so this lands on the
        // first block that can hold a sample at or after `from`. A store with
        // no block at all (never compacted) skips the cursor: `mayHaveBlocks`.
        var bcur: ?kvtree.Cursor = null;
        errdefer if (bcur) |*c| c.deinit();
        if (try self.mayHaveBlocks(&snap)) {
            bcur = try snap.cursor();
            try bcur.?.seek(&codec.blockKey(series, from));
        }
        return .{ .snap = snap, .cur = cur, .bcur = bcur, .blk_done = bcur == null, .series = series, .from = from, .to = to };
    }

    /// Whether `snap`'s version may hold a compacted block. False only when
    /// this exact version was checked and had none (`no_blocks_at`); the check
    /// is one seek to the start of the block keyspace, paid once per version.
    fn mayHaveBlocks(self: *Db, snap: *kvtree.Snapshot) Error!bool {
        if (self.blocks_seen) return true;
        if (self.no_blocks_at) |v| if (v == snap.txn_id) return false;
        var c = try snap.cursor();
        defer c.deinit();
        try c.seek(&[_]u8{codec.tag_block});
        const any = if (try c.next()) |e| e.key.len > 0 and e.key[0] == codec.tag_block else false;
        if (any) self.blocks_seen = true else self.no_blocks_at = snap.txn_id;
        return any;
    }

    // ── retention ────────────────────────────────────────────────────────────

    pub const SweepOptions = struct {
        /// Upper bound on deletions batched into ONE transaction. Caps both the
        /// transaction's size and the memory the sweep holds: one 17-byte key
        /// per deletion, and 16 bytes per sample of a straddling block's
        /// surviving suffix -- a chunk ends once those reach this count too,
        /// so it holds at most this many plus one block's worth
        /// (`chunk.max_block_samples`). 0 means "the default" (4096), not 1.
        chunk_deletes: usize = 4096,
        /// Upper bound on point keys EXAMINED in one chunk. Needed
        /// independently of `chunk_deletes`: a chunk that finds nothing to
        /// delete must still be bounded, or a store full of live data turns one
        /// "chunk" into a full-keyspace scan. 0 means "the default" (16384).
        chunk_examines: usize = 16384,
        /// Chunks this call may run before returning with `done = false`.
        /// 0 = run to completion.
        max_chunks: usize = 0,
    };

    pub const SweepResult = struct {
        /// Points deleted by this call.
        deleted: usize = 0,
        /// Point keys read by this call. Exposed because it is the *linearity*
        /// witness: a sweep that fails to persist its resume position re-reads
        /// keys it already handled, and only this counter shows it.
        examined: usize = 0,
        /// Chunks (= transactions) this call committed.
        chunks: usize = 0,
        /// True when the whole keyspace has been swept for `cutoff` and the
        /// resume record has been cleared.
        done: bool = false,
    };

    // Body of `sweep` (contract on the public wrapper below).
    fn sweepLocked(self: *Db, cutoff: Timestamp, opts_in: SweepOptions) Error!SweepResult {
        var opts = opts_in;
        // 0 = the default: a literal 0 would commit once per key (sweep D10).
        opts.chunk_deletes = orDefault(opts.chunk_deletes, (SweepOptions{}).chunk_deletes);
        opts.chunk_examines = orDefault(opts.chunk_examines, (SweepOptions{}).chunk_examines);
        var pos = try self.resumePosition(cutoff);
        var res: SweepResult = .{};
        while (true) {
            const before = pos;
            const ch = try self.sweepChunk(cutoff, opts, &pos);
            res.deleted += ch.deleted;
            res.examined += ch.examined;
            res.chunks += 1;
            if (ch.done) {
                res.done = true;
                break;
            }
            if (ch.deleted == 0 and std.mem.order(u8, pos.slice(), before.slice()) != .gt)
                return error.SweepStalled;
            if (opts.max_chunks != 0 and res.chunks >= opts.max_chunks) break;
        }
        return res;
    }

    const ChunkResult = struct { deleted: usize, examined: usize, done: bool };

    /// One bounded chunk: scan forward from `pos`, then commit the deletions
    /// together with the new `pos` in a single transaction. The scan covers
    /// the raw partition, then the block partition: a block wholly below the
    /// cutoff is deleted, a block straddling it is rewritten with its suffix.
    fn sweepChunk(self: *Db, cutoff: Timestamp, opts: SweepOptions, pos: *ScanPos) Error!ChunkResult {
        // Retained across chunks/calls (F5) — was a fresh `alloc`/`free` of
        // up to `chunk_deletes * point_key_len` bytes (68 KiB at the
        // defaults) every single chunk of a long retention sweep.
        self.sweep_scratch.clearRetainingCapacity();
        const deletes = &self.sweep_scratch;
        // Straddling blocks' surviving suffixes (rare: at most one per series).
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const Rewrite = struct { series: SeriesId, samples: []const Sample };
        var rewrites: std.ArrayList(Rewrite) = .empty;

        var examined: usize = 0;
        var deleted: usize = 0; // samples
        // Samples held in `rewrites` (16 bytes each in the arena).
        var kept_samples: usize = 0;
        var done = false;

        {
            var cur = try self.tree.cursor();
            defer cur.deinit();
            try cur.seek(pos.slice());
            while (true) {
                const e = (try cur.next()) orelse {
                    done = true;
                    break;
                };
                var reseek = false;
                if (codec.decodePointKey(e.key)) |p| {
                    examined += 1;
                    if (p.ts < cutoff) {
                        const key = e.key[0..codec.point_key_len].*;
                        try deletes.append(self.gpa, key);
                        deleted += 1;
                        const succ = codec.pointKeySuccessor(key);
                        pos.set(&succ);
                    } else {
                        // Within a series, points at or above the cutoff are a
                        // suffix — nothing further in THIS series can expire, so
                        // jump straight to the next one.
                        if (p.series == std.math.maxInt(SeriesId)) {
                            pos.set(&[_]u8{codec.tag_block}); // on to the blocks
                        } else {
                            const next_series = codec.seriesStartKey(p.series + 1);
                            pos.set(&next_series);
                        }
                        reseek = true;
                    }
                } else if (codec.decodeBlockKey(e.key)) |bk| {
                    examined += 1;
                    const key = e.key[0..codec.block_key_len].*;
                    if (bk.ts < cutoff) {
                        // The block's LAST sample is expired: all of it is.
                        try deletes.append(self.gpa, key);
                        deleted += try blockCount(e.val);
                        pos.set(&codec.pointKeySuccessor(key));
                    } else {
                        const first = chunk.firstTs(e.val) catch return error.CorruptPoint;
                        if (first < cutoff) {
                            // Straddles the cutoff: keep the suffix. Later
                            // blocks of this series start after this one ends.
                            var keep: std.ArrayList(Sample) = .empty;
                            var rd = chunk.Reader.init(e.val) catch return error.CorruptPoint;
                            while (rd.next() catch return error.CorruptPoint) |bs| {
                                if (bs.ts < cutoff) {
                                    deleted += 1;
                                } else {
                                    try keep.append(a, .{ .ts = bs.ts, .value = bs.value });
                                }
                            }
                            try deletes.append(self.gpa, key);
                            try rewrites.append(a, .{ .series = bk.series, .samples = keep.items });
                            kept_samples += keep.items.len;
                        }
                        // Either way nothing later in this series can expire.
                        if (bk.series == std.math.maxInt(SeriesId)) {
                            done = true;
                            break;
                        }
                        pos.set(&codec.seriesBlockStartKey(bk.series + 1));
                        reseek = true;
                    }
                } else if (e.key.len != 0 and e.key[0] < codec.tag_block) {
                    // Left the raw partition (the series indexes sort between
                    // it and the blocks): continue at the first block key.
                    pos.set(&[_]u8{codec.tag_block});
                    reseek = true;
                } else {
                    // Past the block partition (or a malformed key there):
                    // every later key sorts above every key this sweeps.
                    done = true;
                    break;
                }

                if (deletes.items.len >= opts.chunk_deletes) break;
                // The surviving suffixes are the chunk's memory: stop once they
                // reach the same budget, so it is `chunk_deletes` plus at most
                // one block (the check runs after a block is handled, so a chunk
                // always completes one rewrite and the position advances) --
                // not `chunk_examines` x a block (sweep TS-6).
                if (kept_samples >= opts.chunk_deletes) break;
                if (examined >= opts.chunk_examines) break;
                if (reseek) try cur.seek(pos.slice());
            }
        }

        // The atomic pairing: deletions + resume advance, one transaction.
        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            for (deletes.items) |*k| try txn.del(k);
            // A rewritten suffix keeps the block's last timestamp, so its last
            // piece re-puts the key deleted just above.
            for (rewrites.items) |rw| _ = try putBlocks(&txn, rw.series, rw.samples);
            if (done) {
                try txn.del(&codec.meta_key_retention);
            } else {
                var rec: [1 + 8 + codec.max_scan_key_len]u8 = undefined;
                const n = encodeResume(&rec, cutoff, pos.slice());
                try txn.put(&codec.meta_key_retention, rec[0..n]);
            }
        }
        try txn.commit();
        self.noteOwnCommit(0);

        return .{ .deleted = deleted, .examined = examined, .done = done };
    }

    /// Where the next chunk starts: the persisted position when it belongs to
    /// this same cutoff, otherwise the very beginning of the point partition.
    fn resumePosition(self: *Db, cutoff: Timestamp) Error!ScanPos {
        var pos: ScanPos = .{};
        pos.set(&[_]u8{codec.tag_point}); // sorts below every point key
        const st = (try self.retentionStateLocked()) orelse return pos;
        if (st.cutoff != cutoff) return pos;
        pos.set(st.pos());
        return pos;
    }

    // Body of `retentionState` (contract on the public wrapper below).
    fn retentionStateLocked(self: *Db) Error!?RetentionState {
        const v = (try self.tree.get(self.gpa, &codec.meta_key_retention)) orelse return null;
        defer self.gpa.free(v);
        if (v.len < 1 + 8 or v[0] != 1) return error.CorruptIndex;
        const key = v[9..];
        if (key.len == 0 or key.len > codec.max_scan_key_len) return error.CorruptIndex;
        var st = RetentionState{
            .cutoff = @bitCast(std.mem.readInt(u64, v[1..9], .big)),
            .buf = undefined,
            .len = @intCast(key.len),
        };
        @memcpy(st.buf[0..key.len], key);
        return st;
    }

    // ── size budget ──────────────────────────────────────────────────────────
    //
    // `sweep`/`sweepChunk` above retire data by AGE: a caller picks a cutoff
    // and everything older goes. That is a policy decision this module cannot
    // make on the caller's behalf — but a caller that instead wants "keep the
    // disk usage under N bytes" needs the module to answer "how big is the
    // LIVE data" and "delete the globally oldest points until it fits", which
    // `sweep` alone does not give: a per-series cutoff sweep does not know
    // what counts as "oldest" ACROSS series.
    //
    // kvtree never shrinks the underlying file — freed pages are recycled
    // (COW page reuse) but the file's high-water mark only ever grows, and
    // kvtree exposes no compaction/vacuum operation that would repack it
    // smaller (checked: no such method exists on `kvtree.Db`; SPEC.md §6
    // already documents "merge-less deletes" and a non-shrinking file as
    // inherited kvtree caveats). So `liveSize`/`sweepToBudget` are
    // deliberately about LIVE data — the point entries retention can still
    // reclaim — not `stat().size`, which a caller reads for itself (the terminal-UI consumer's
    // own `fileSize()`, `src/diskhist.zig`) and which these two functions
    // cannot promise to shrink.

    // Body of `liveSize` (contract on the public wrapper below).
    fn liveSizeLocked(self: *Db) Error!u64 {
        var cur = try self.tree.cursor();
        defer cur.deinit();
        try cur.seek(&[_]u8{codec.tag_point});
        var count: u64 = 0;
        while (try cur.next()) |e| {
            _ = codec.decodePointKey(e.key) orelse break; // left the point partition
            count += 1;
        }
        var bytes = count * codec.point_entry_bytes;
        try cur.seek(&[_]u8{codec.tag_block});
        while (try cur.next()) |e| {
            _ = codec.decodeBlockKey(e.key) orelse break;
            bytes += e.key.len + e.val.len;
        }
        return bytes;
    }

    pub const SweepToBudgetOptions = struct {
        /// Entries deleted per committed transaction. Bounds one transaction's
        /// size and the keys the call holds in memory (17 bytes each), same role
        /// as `SweepOptions.chunk_deletes` — but see the doc comment on
        /// `sweepToBudget` for why chunking here does NOT give the same
        /// resumability `sweep` has. 0 means "the default" (4096).
        chunk_deletes: usize = 4096,
        /// Upper bound on SAMPLES this call deletes, checked before each
        /// entry — so a block (up to `chunk.max_block_samples` samples) can
        /// carry the total past it by less than one block. Memory does not grow
        /// with it: the picked entries are committed every `chunk_deletes`.
        max_deletes: usize = 65536,
    };

    pub const SweepToBudgetResult = struct {
        /// `liveSize()` before this call.
        before: u64,
        /// `liveSize()` after: exactly `before` minus the bytes of the entries
        /// deleted (each entry's size is known when it is picked).
        after: u64,
        /// Samples deleted by this call.
        deleted: usize = 0,
        /// True iff `after <= max_bytes`. False means `max_deletes` was hit
        /// before the budget was met — call again to continue.
        done: bool = false,
    };

    // Body of `sweepToBudget` (contract on the public wrapper below).
    fn sweepToBudgetLocked(self: *Db, max_bytes: u64, opts: SweepToBudgetOptions) Error!SweepToBudgetResult {
        const before = try self.liveSizeLocked();
        if (before <= max_bytes) return .{ .before = before, .after = before, .done = true };
        const excess = before - max_bytes;

        const less = struct {
            fn f(_: void, x: Unit, y: Unit) std.math.Order {
                if (x.oldest != y.oldest) return std.math.order(x.oldest, y.oldest);
                if (x.series != y.series) return std.math.order(x.series, y.series);
                // Block before raw: a raw point can shadow a block sample with
                // its own timestamp (B3), and if the raw one went first the
                // older value it replaced would read again. Any raw point that
                // shadows a block sample has `ts >= block.first`, so with this
                // order the block is always deleted no later than its shadow.
                return std.math.order(@intFromBool(y.block), @intFromBool(x.block));
            }
        }.f;

        var heap: std.PriorityQueue(Unit, void, less) = .empty;
        defer heap.deinit(self.gpa);
        {
            var it = try self.seriesIteratorLocked();
            defer it.deinit();
            while (try it.next(self.gpa)) |entry_val| {
                var entry_mut = entry_val;
                const entry = &entry_mut;
                defer entry.deinit(self.gpa);
                if (try self.unitAt(&codec.seriesStartKey(entry.id), entry.id, false)) |u| try heap.push(self.gpa, u);
                if (try self.unitAt(&codec.seriesBlockStartKey(entry.id), entry.id, true)) |u| try heap.push(self.gpa, u);
            }
        }

        // The picked entries are committed every `per_txn` of them, inside the
        // pop loop, so the call holds at most one chunk of keys (17 bytes
        // each) whatever `max_deletes` is. `unitAt` re-probes by the SUCCESSOR
        // of the popped key, so an already committed delete cannot be seen again.
        // 0 = the default (sweep D10; TS-3: never an empty-commit loop).
        const per_txn = orDefault(opts.chunk_deletes, (SweepToBudgetOptions{}).chunk_deletes);
        var deletes: std.ArrayList([codec.point_key_len]u8) = .empty;
        defer deletes.deinit(self.gpa);
        var freed: u64 = 0;
        var deleted: usize = 0;
        while (freed < excess and deleted < opts.max_deletes) {
            const u = heap.pop() orelse break; // no live data anywhere
            try deletes.append(self.gpa, u.key);
            freed += u.bytes;
            deleted += u.samples;
            if (try self.unitAt(&codec.pointKeySuccessor(u.key), u.series, u.block)) |n| try heap.push(self.gpa, n);
            if (deletes.items.len >= per_txn) {
                try self.commitDeletes(deletes.items);
                deletes.clearRetainingCapacity();
            }
        }
        if (deletes.items.len != 0) try self.commitDeletes(deletes.items);

        const after = before - freed;
        return .{ .before = before, .after = after, .deleted = deleted, .done = after <= max_bytes };
    }

    /// Delete `keys` in one transaction.
    fn commitDeletes(self: *Db, keys: []const [codec.point_key_len]u8) Error!void {
        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            for (keys) |*k| try txn.del(k);
        }
        try txn.commit();
        self.noteOwnCommit(0);
    }

    // ── maintenance ──────────────────────────────────────────────────────────

    /// What `maintain` does; every step is optional.
    pub const Policy = struct {
        /// Pack samples older than `now - compact_after` into blocks
        /// (`compact`). In the same unit as the timestamps. Null = no
        /// compaction.
        compact_after: ?Timestamp = null,
        /// Keep samples newer than `now - retention`; older ones are swept.
        /// Null = keep forever.
        retention: ?Timestamp = null,
        /// Keep live data within this many bytes (`sweepToBudget`). Null = no
        /// budget.
        max_bytes: ?u64 = null,
        compact_options: CompactOptions = .{},
        sweep_options: SweepOptions = .{},
        budget_options: SweepToBudgetOptions = .{},
    };

    pub const MaintainResult = struct {
        sweep: ?SweepResult = null,
        compact: ?CompactResult = null,
        budget: ?SweepToBudgetResult = null,
    };

    // Body of `maintain` (contract on the public wrapper below).
    fn maintainLocked(self: *Db, now: Timestamp, policy: Policy) Error!MaintainResult {
        var res: MaintainResult = .{};
        if (policy.retention) |keep| res.sweep = try self.sweepLocked(now -| keep, policy.sweep_options);
        if (policy.compact_after) |age| res.compact = try self.compactLocked(now -| age, policy.compact_options);
        if (policy.max_bytes) |cap| res.budget = try self.sweepToBudgetLocked(cap, policy.budget_options);
        return res;
    }

    // ── label names / values ─────────────────────────────────────────────────

    // Body of `metricNames` (contract on the public wrapper below).
    fn metricNamesLocked(self: *Db, arena: Allocator) Error![][]const u8 {
        return self.collectStrings(arena, .metric, "");
    }

    // Body of `labelNames` (contract on the public wrapper below).
    fn labelNamesLocked(self: *Db, arena: Allocator) Error![][]const u8 {
        return self.collectStrings(arena, .label_names, "");
    }

    // Body of `labelValues` (contract on the public wrapper below).
    fn labelValuesLocked(self: *Db, arena: Allocator, name: []const u8) Error![][]const u8 {
        return self.collectStrings(arena, .label_values, name);
    }

    fn collectStrings(self: *Db, arena: Allocator, what: enum { metric, label_names, label_values }, want: []const u8) Error![][]const u8 {
        var seen: keyedhash.StringMap(void) = .empty;
        defer seen.deinit(self.gpa);
        var out: std.ArrayList([]const u8) = .empty;
        var it = try self.seriesIteratorLocked();
        defer it.deinit();
        while (try it.next(self.gpa)) |e_val| {
            var e = e_val;
            defer e.deinit(self.gpa);
            switch (what) {
                .metric => try noteString(self.gpa, arena, &seen, &out, e.descriptor.name),
                .label_names => for (e.descriptor.labels) |l| try noteString(self.gpa, arena, &seen, &out, l.name),
                .label_values => for (e.descriptor.labels) |l| {
                    if (std.mem.eql(u8, l.name, want)) try noteString(self.gpa, arena, &seen, &out, l.value);
                },
            }
        }
        std.mem.sort([]const u8, out.items, {}, struct {
            fn lt(_: void, a: []const u8, b: []const u8) bool {
                return std.mem.lessThan(u8, a, b);
            }
        }.lt);
        return out.items;
    }

    // ── matchers ─────────────────────────────────────────────────────────────

    // Body of `findSeriesMatching` (contract on the public wrapper below).
    fn findSeriesMatchingLocked(self: *Db, name: []const u8, matchers: []const Matcher) Error!SeriesIterator {
        const res = try self.compileMatchers(matchers);
        errdefer freeMatchers(self.gpa, res);
        var it = try self.findSeriesLocked(name, &.{});
        it.mode.by_name.matchers = matchers;
        it.regexes = res;
        it.regex_gpa = self.gpa;
        return it;
    }

    // Body of `findSeriesAcrossNames` (contract on the public wrapper below).
    fn findSeriesAcrossNamesLocked(self: *Db, matchers: []const Matcher) Error!SeriesIterator {
        const res = try self.compileMatchers(matchers);
        errdefer freeMatchers(self.gpa, res);
        var it = try self.seriesIteratorLocked();
        it.across = matchers;
        it.regexes = res;
        it.regex_gpa = self.gpa;
        return it;
    }

    /// The label name that stands for the metric name in `findSeriesAcrossNames`.
    pub const name_label = "__name__";

    fn compileMatchers(self: *Db, matchers: []const Matcher) Error![]?regex.Regex {
        const res = try self.gpa.alloc(?regex.Regex, matchers.len);
        @memset(res, null);
        errdefer freeMatchers(self.gpa, res);
        for (matchers, res) |m, *r| {
            if (m.op != .re and m.op != .nre) continue;
            r.* = regex.Regex.compile(self.gpa, m.value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => return error.InvalidRegex,
            };
        }
        return res;
    }

    fn freeMatchers(gpa: Allocator, res: []?regex.Regex) void {
        for (res) |*r| if (r.*) |*x| x.deinit(gpa);
        gpa.free(res);
    }

    // ── range deletion ───────────────────────────────────────────────────────

    // Body of `deleteRange` (contract on the public wrapper below).
    fn deleteRangeLocked(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp) Error!usize {
        if (from >= to) return 0;
        var arena = std.heap.ArenaAllocator.init(self.gpa);
        defer arena.deinit();
        const w = try self.collectRange(arena.allocator(), series, from, to, std.math.maxInt(usize));
        if (w.removed == 0) return 0;
        try self.commitRange(series, w);
        return w.removed;
    }

    pub const DeleteRangeOptions = struct {
        /// Samples removed per committed transaction (raw samples, or the
        /// samples dropped from the blocks of one chunk; a chunk always takes
        /// at least one whole block, so it can exceed this by less than one
        /// block, `chunk.max_block_samples`). 0 means "the default" (4096).
        chunk_points: usize = 4096,
    };

    pub const DeleteRangeResult = struct {
        /// Samples removed, counted as `deleteRange` counts them.
        removed: usize = 0,
        /// Transactions committed.
        chunks: usize = 0,
    };

    // Body of `deleteRangeChunked` (contract on the public wrapper below).
    fn deleteRangeChunkedLocked(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp, opts: DeleteRangeOptions) Error!DeleteRangeResult {
        var res: DeleteRangeResult = .{};
        const cap = orDefault(opts.chunk_points, (DeleteRangeOptions{}).chunk_points);
        var pos = from;
        while (pos < to) {
            var arena = std.heap.ArenaAllocator.init(self.gpa);
            defer arena.deinit();
            const w = try self.collectRange(arena.allocator(), series, pos, to, cap);
            if (w.removed != 0) {
                try self.commitRange(series, w);
                res.removed += w.removed;
                res.chunks += 1;
            }
            if (w.end >= to) break;
            pos = w.end;
        }
        return res;
    }

    const RangeWork = struct {
        keys: []const [codec.point_key_len]u8,
        rewrites: []const []const Sample,
        removed: usize,
        /// The window actually covered: `[from, end)`. Below `to` only when
        /// the cap stopped the scan; everything in the window below `end` is
        /// in `keys` / `rewrites`.
        end: Timestamp,
    };

    /// Scan `[from, to)` of `series` and collect what a delete of it must do,
    /// stopping early (and lowering `end`) once about `cap` samples are
    /// gathered. Reads only; allocates on `a`.
    fn collectRange(self: *Db, a: Allocator, series: SeriesId, from: Timestamp, to: Timestamp, cap: usize) Error!RangeWork {
        var raw: std.ArrayList([codec.point_key_len]u8) = .empty;
        var block_keys: std.ArrayList([codec.point_key_len]u8) = .empty;
        var rewrites: std.ArrayList([]const Sample) = .empty;
        var end = to;
        var removed: usize = 0;
        var cur = try self.tree.cursor();
        defer cur.deinit();
        try cur.seek(&codec.pointKey(series, from));
        while (try cur.next()) |e| {
            const p = codec.decodePointKey(e.key) orelse break;
            if (p.series != series or p.ts >= to) break;
            if (raw.items.len >= cap) {
                end = p.ts; // the next raw sample starts the next chunk
                break;
            }
            try raw.append(a, e.key[0..codec.point_key_len].*);
            removed += 1;
        }
        try cur.seek(&codec.blockKey(series, from));
        var block_removed: usize = 0;
        while (try cur.next()) |e| {
            const bk = codec.decodeBlockKey(e.key) orelse break;
            if (bk.series != series) break;
            const first = chunk.firstTs(e.val) catch return error.CorruptPoint;
            if (first >= end) break;
            if (block_removed >= cap) {
                end = first; // blocks never overlap (B1): nothing of this one is below `end`
                break;
            }
            var keep: std.ArrayList(Sample) = .empty;
            var dropped: usize = 0;
            var rd = chunk.Reader.init(e.val) catch return error.CorruptPoint;
            while (rd.next() catch return error.CorruptPoint) |bs| {
                if (bs.ts >= from and bs.ts < end) {
                    dropped += 1;
                } else try keep.append(a, .{ .ts = bs.ts, .value = bs.value });
            }
            if (dropped == 0) continue;
            try block_keys.append(a, e.key[0..codec.point_key_len].*);
            if (keep.items.len != 0) try rewrites.append(a, keep.items);
            block_removed += dropped;
            removed += dropped;
        }
        // A block cap may have lowered `end` below raw samples already taken.
        while (raw.items.len != 0) {
            const last = codec.decodePointKey(&raw.items[raw.items.len - 1]) orelse break;
            if (last.ts < end) break;
            _ = raw.pop();
            removed -= 1;
        }
        try raw.appendSlice(a, block_keys.items);
        return .{ .keys = raw.items, .rewrites = rewrites.items, .removed = removed, .end = end };
    }

    fn commitRange(self: *Db, series: SeriesId, w: RangeWork) Error!void {
        var txn = try self.tree.begin();
        {
            errdefer txn.rollback();
            for (w.keys) |*k| try txn.del(k);
            // Deleted first: a rewrite whose last piece keeps the old key re-puts it.
            for (w.rewrites) |rw| _ = try putBlocks(&txn, series, rw);
        }
        try txn.commit();
        self.noteOwnCommit(0);
    }

    // ── per-bucket aggregation ───────────────────────────────────────────────

    pub const AggFn = enum { min, max, sum, count, last, avg };

    /// Number of buckets `aggregate` fills for `[from, to)` at `step`.
    pub fn bucketCount(from: Timestamp, to: Timestamp, step: Timestamp) usize {
        if (step <= 0 or from >= to) return 0;
        const span: i128 = @as(i128, to) - @as(i128, from);
        const n = @divTrunc(span + step - 1, @as(i128, step));
        return std.math.cast(usize, n) orelse std.math.maxInt(usize);
    }

    // Body of `aggregate` (contract on the public wrapper below).
    fn aggregateLocked(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp, step: Timestamp, func: AggFn, out: []?f64) Error!usize {
        if (step <= 0) return error.InvalidAggregate;
        const n = bucketCount(from, to, step);
        if (out.len < n) return error.InvalidAggregate;
        @memset(out[0..n], null);
        if (n == 0) return 0;
        var r = try self.rangeLocked(series, from, to);
        defer r.deinit();
        var cur_idx: usize = 0;
        var acc: f64 = 0;
        var cnt: usize = 0;
        while (try r.next()) |s| {
            const idx: usize = @intCast(@divTrunc(@as(i128, s.ts) - @as(i128, from), @as(i128, step)));
            if (cnt != 0 and idx != cur_idx) {
                out[cur_idx] = finishAgg(func, acc, cnt);
                cnt = 0;
            }
            cur_idx = idx;
            if (cnt == 0) {
                acc = if (func == .count) 1 else s.value;
            } else switch (func) {
                .min => acc = @min(acc, s.value),
                .max => acc = @max(acc, s.value),
                .sum, .avg => acc += s.value,
                .count => acc += 1,
                .last => acc = s.value,
            }
            cnt += 1;
        }
        if (cnt != 0) out[cur_idx] = finishAgg(func, acc, cnt);
        return n;
    }

    /// One deletable entry for `sweepToBudget`: a raw point or a whole block.
    const Unit = struct {
        key: [codec.point_key_len]u8,
        series: SeriesId,
        /// Its oldest timestamp (a block's first sample).
        oldest: Timestamp,
        /// Its bytes as `liveSize` counts them.
        bytes: u64,
        samples: u32,
        block: bool,
    };

    /// The first entry at or after `seek_key` in `series`' raw (or block)
    /// partition, or null when that partition of the series is exhausted.
    fn unitAt(self: *Db, seek_key: []const u8, series: SeriesId, block: bool) Error!?Unit {
        var cur = try self.tree.cursor();
        defer cur.deinit();
        try cur.seek(seek_key);
        const e = (try cur.next()) orelse return null;
        if (block) {
            const bk = codec.decodeBlockKey(e.key) orelse return null;
            if (bk.series != series) return null;
            return .{
                .key = e.key[0..codec.block_key_len].*,
                .series = series,
                .oldest = chunk.firstTs(e.val) catch return error.CorruptPoint,
                .bytes = e.key.len + e.val.len,
                .samples = try blockCount(e.val),
                .block = true,
            };
        }
        const p = codec.decodePointKey(e.key) orelse return null;
        if (p.series != series) return null; // this series has no (more) points
        return .{
            .key = e.key[0..codec.point_key_len].*,
            .series = series,
            .oldest = p.ts,
            .bytes = codec.point_entry_bytes,
            .samples = 1,
            .block = false,
        };
    }

    // ── locking wrappers ────────────────────────────────────────────────────
    // Every public entry point takes `lock`, so a `Db` may be shared by threads;
    // the `...Locked` functions are the bodies (documented above) and call each
    // other without re-locking. Iterators and `Range` take the same lock in
    // `next` and `deinit`.
    /// Resolve (metric name, labels) to its stable id, creating it if new.
    ///
    /// The id survives restart because both directions of the mapping and the
    /// allocation counter live in the same tree, written in ONE transaction —
    /// so a crash can never leave an id handed out but unrecorded, or a
    /// forward index without its reverse.
    ///
    /// Label ORDER is irrelevant: `{a=1,b=2}` and `{b=2,a=1}` canonicalize
    /// identically and therefore resolve to the same id.
    pub fn seriesId(self: *Db, name: []const u8, labels: []const Label) Error!SeriesId {
        self.lock.acquire();
        defer self.lock.release();
        return self.seriesIdLocked(name, labels);
    }

    /// `seriesId` for many series at once: existing ones are looked up, the
    /// missing ones are registered together in ONE transaction (one commit,
    /// not one per series — a first scrape of 1000 new series was 1000 commits
    /// with two fsyncs each). `out[i]` is the id of `specs[i]`; the same series
    /// twice in `specs` gets the same id. All or nothing: on an error no new
    /// series exists. `max_series` counts the whole batch. Precondition:
    /// `out.len >= specs.len` (a shorter `out` panics).
    pub fn seriesIds(self: *Db, specs: []const SeriesSpec, out: []SeriesId) Error!void {
        self.lock.acquire();
        defer self.lock.release();
        return self.seriesIdsLocked(specs, out);
    }

    /// Resolve without creating. Null when the series has never been written.
    pub fn lookupSeries(self: *Db, name: []const u8, labels: []const Label) Error!?SeriesId {
        self.lock.acquire();
        defer self.lock.release();
        return self.lookupSeriesLocked(name, labels);
    }

    /// The canonical bytes registered for `id` (caller frees), or null. Decode
    /// with `codec.parseCanonical` for the name + sorted labels.
    pub fn seriesCanonical(self: *Db, gpa: Allocator, id: SeriesId) Error!?[]u8 {
        self.lock.acquire();
        defer self.lock.release();
        return self.seriesCanonicalLocked(gpa, id);
    }

    /// Every registered series, id + parsed descriptor, in ascending id
    /// order. Replaces walking ids `1, 2, 3, …` until one is missing (which
    /// only ever worked because ids happen to be dense today — this reads
    /// the reverse index directly, so it stays correct if that ever
    /// changes). Holds an MVCC snapshot like `range` — `defer it.deinit()`.
    pub fn seriesIterator(self: *Db) Error!SeriesIterator {
        self.lock.acquire();
        defer self.lock.release();
        var it = try self.seriesIteratorLocked();
        it.lock = &self.lock;
        return it;
    }

    /// Every series registered under exactly `name`, filtered to those whose
    /// labels are a SUPERSET of `filter` — every `(name, value)` pair in
    /// `filter` must be present with an equal value; the series may carry
    /// further labels `filter` says nothing about. For a reader that knows
    /// the metric name but not every label value up front (the terminal-UI consumer's own
    /// `key`/`field` disambiguation: today it walks and decodes every series
    /// in the store to find the ones for one source, `src/diskhist.zig`,
    /// marked `zig-libs request: tsdb — list series`).
    ///
    /// `filter` is borrowed — it must outlive the returned iterator, same
    /// convention as `labels` in `seriesId`. Scans only the series registered
    /// under `name` (a name-prefix range over the forward index), never the
    /// whole series catalog, so a store with many metric names costs this
    /// call nothing proportional to the ones that don't match.
    pub fn findSeries(self: *Db, name: []const u8, filter: []const Label) Error!SeriesIterator {
        self.lock.acquire();
        defer self.lock.release();
        var it = try self.findSeriesLocked(name, filter);
        it.lock = &self.lock;
        return it;
    }

    /// Append (or overwrite) one sample. Same `(series, ts)` twice = last write
    /// wins; the key IS the identity, so there is no duplicate-point state.
    pub fn append(self: *Db, series: SeriesId, ts: Timestamp, value: f64) Error!void {
        self.lock.acquire();
        defer self.lock.release();
        return self.appendLocked(series, ts, value);
    }

    /// Append a batch atomically — one transaction, so a crash leaves either
    /// all of `points` or none of it.
    pub fn appendMany(self: *Db, series: SeriesId, points: []const Sample) Error!void {
        self.lock.acquire();
        defer self.lock.release();
        return self.appendManyLocked(series, points);
    }

    /// Append points for MULTIPLE series in ONE transaction — a crash or an
    /// error partway through leaves every series untouched, never some
    /// committed and others not. A flush across N series via `appendMany`
    /// (one call per series) is N transactions and therefore N commits of
    /// kvtree's own COW protocol (two `fsync`s each: one for the written
    /// pages, one for the meta swap that makes the commit durable — see
    /// `kvtree/src/core.zig`'s `commit`) — `appendBatch` is a CONSTANT number
    /// of commits (one) regardless of how many series are in `batches`, not
    /// one per series. Replaces the terminal-UI consumer's own per-series-transaction flush
    /// loop (`src/diskhist.zig`, marked `zig-libs request: tsdb — append
    /// points of many series in one transaction`).
    pub fn appendBatch(self: *Db, batches: []const SeriesBatch) Error!void {
        self.lock.acquire();
        defer self.lock.release();
        return self.appendBatchLocked(batches);
    }

    /// Drop series `id`: every sample (raw and compacted) and its index
    /// entries. The data goes in bounded chunks; the LAST transaction removes
    /// the forward and reverse index together, so the series disappears from
    /// `lookupSeries`/`seriesIterator` only once its data is gone. A crash
    /// part-way leaves a registered series with fewer samples — call again;
    /// the operation is idempotent. The id is never handed out again (the
    /// counter only grows), so a name registered afterwards gets a fresh id
    /// and no stale sample can resurface under it.
    ///
    /// The id is dead afterwards: do not `append` through a `SeriesId` held
    /// from before the delete — those samples would have no index entry (no
    /// listing or budget sweep reaches them, though `liveSize` counts them).
    /// Re-resolve with `seriesId`.
    ///
    /// A block whose header does not decode is deleted anyway but contributes
    /// nothing to `DeleteSeriesResult.deleted` (so the count is a lower bound
    /// on a rotted series; `sweep` still reports such a block as `CorruptPoint`).
    pub fn deleteSeries(self: *Db, id: SeriesId, opts: DeleteSeriesOptions) Error!DeleteSeriesResult {
        self.lock.acquire();
        defer self.lock.release();
        return self.deleteSeriesLocked(id, opts);
    }

    /// Pack every raw sample with `ts < before` into compressed blocks.
    ///
    /// Each chunk is ONE transaction that writes the blocks and deletes the
    /// raw keys they absorbed, so a crash or an error leaves every sample
    /// exactly once — raw or in a block, never both lost, never torn. There is
    /// no resume record: compaction is idempotent ("pack what is still raw"),
    /// and a re-run reads only what is still raw, which after a completed run
    /// is the short tail per series plus everything at or above `before`.
    /// Choose `before` so recent data — still being written, perhaps out of
    /// order — stays raw (e.g. `now - 1h`).
    pub fn compact(self: *Db, before: Timestamp, opts_in: CompactOptions) Error!CompactResult {
        self.lock.acquire();
        defer self.lock.release();
        return self.compactLocked(before, opts_in);
    }

    /// Stream `[from, to)` of one series in ascending time order.
    ///
    /// The upper bound is EXCLUSIVE — half-open windows are what makes
    /// consecutive queries tile without double-counting the boundary sample.
    ///
    /// The scan streams: it holds an MVCC snapshot and a `kvtree.Cursor` (a
    /// root-to-leaf page stack), so iterating a month of points costs tree
    /// depth, not the size of the window. This layer buffers nothing.
    pub fn range(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp) Error!Range {
        self.lock.acquire();
        defer self.lock.release();
        var it = try self.rangeLocked(series, from, to);
        it.lock = &self.lock;
        return it;
    }

    /// Delete every point with `ts < cutoff`, in bounded chunks.
    ///
    /// Each chunk is ONE transaction that deletes at most `chunk_deletes`
    /// points AND advances (or clears) the persisted resume position. That
    /// pairing is the whole guarantee — see SPEC.md §Retention:
    ///
    /// - **Consistent under interruption.** A crash or an early return leaves
    ///   the tree on a chunk boundary: kvtree commits atomically, so the
    ///   deletions and the resume position are both there or both absent. No
    ///   chunk is ever half-applied.
    /// - **Resumable.** A later call with the SAME cutoff continues from the
    ///   persisted position instead of rescanning. A call with a DIFFERENT
    ///   cutoff restarts from the beginning — a larger cutoff expires data the
    ///   old position has already scanned past, and resuming would strand it
    ///   forever.
    /// - **Idempotent.** Re-running after an interruption converges on exactly
    ///   the end state an uninterrupted sweep produces: the operation is
    ///   "delete the keys below a bound", deletes of absent keys are no-ops,
    ///   and the position is only ever an optimization on top.
    pub fn sweep(self: *Db, cutoff: Timestamp, opts_in: SweepOptions) Error!SweepResult {
        self.lock.acquire();
        defer self.lock.release();
        return self.sweepLocked(cutoff, opts_in);
    }

    /// The persisted retention resume record, if a sweep is mid-flight.
    /// Exposed for operators and for the tests that assert resumability.
    pub fn retentionState(self: *Db) Error!?RetentionState {
        self.lock.acquire();
        defer self.lock.release();
        return self.retentionStateLocked();
    }

    /// Live sample-data size, in bytes: every raw point entry
    /// (`codec.point_entry_bytes` each) plus every block entry's key and
    /// value bytes as stored. EXACT, not an estimate — it sums the entries'
    /// own lengths. Excludes the series index/reverse-index entries (small —
    /// one per series, never touched by retention) and kvtree's own on-disk
    /// page/freelist overhead (the file itself never shrinks — see this
    /// section's doc comment above). Costs one forward scan of both
    /// partitions: O(raw points + blocks).
    pub fn liveSize(self: *Db) Error!u64 {
        self.lock.acquire();
        defer self.lock.release();
        return self.liveSizeLocked();
    }

    /// Delete the globally OLDEST data — across every series, by timestamp,
    /// not by key order — until live data is at most `max_bytes`, or until
    /// `opts.max_deletes` is spent (call again to continue). A no-op,
    /// `.done = true`, if the budget is already met.
    ///
    /// **Unit of deletion.** A raw point, or a WHOLE compacted block, ordered
    /// by its oldest timestamp (a block's first sample). Splitting a block to
    /// free a few bytes would cost a rewrite and gain little; a block holds a
    /// bounded window, so the newest sample dropped this way is at most one
    /// block span younger than a per-sample policy would have dropped.
    ///
    /// **Why not `sweep` with a computed cutoff.** A key sorts `(series,
    /// timestamp)` — series-MAJOR — so "the earliest keys in the tree" is NOT
    /// "the oldest data in the store": series 9 can hold data from a decade
    /// ago while series 0 was created five minutes ago. Age retention
    /// (`sweep`) applies ONE cutoff independently to every series; a size
    /// BUDGET is a comparison across series, and only timestamps answer it.
    ///
    /// **The algorithm**: a k-way merge over per-series, per-partition "oldest
    /// surviving entry" candidates, seeded once via `seriesIterator` (two tree
    /// probes per series) and kept in a min-heap ordered by timestamp (ties
    /// broken by series id, then BLOCK before raw — see `less`). Popping
    /// the minimum and re-probing that one stream costs O(log(series count))
    /// per entry — no rescan of the store, no bisection over candidate
    /// cutoffs.
    ///
    /// **Crash-safety — narrower than `sweep`'s.** Each chunk of
    /// `opts.chunk_deletes` deletions commits atomically (kvtree's COW
    /// commit), so a crash mid-call leaves a CONSISTENT tree — never a torn
    /// chunk. But there is no persisted resume record: a crash (or hitting
    /// `max_deletes`) leaves the merge's in-memory progress on the floor; the
    /// next call recomputes `liveSize` and reseeds from scratch, reaching the
    /// same end state (deleting the globally oldest entries is idempotent).
    pub fn sweepToBudget(self: *Db, max_bytes: u64, opts: SweepToBudgetOptions) Error!SweepToBudgetResult {
        self.lock.acquire();
        defer self.lock.release();
        return self.sweepToBudgetLocked(max_bytes, opts);
    }

    /// One call that does the periodic housekeeping: age retention, then
    /// compaction, then the size budget. Run it from a timer (e.g. every few
    /// minutes); nothing in this module runs by itself, and a store that is
    /// never maintained keeps 25 bytes per sample and grows without bound.
    ///
    /// The order is deliberate: expired data is dropped before it is packed,
    /// and the budget sees the compacted size. Each step keeps its own
    /// guarantees (chunked transactions, resumable sweep); a step that hits
    /// its `max_chunks` / `max_deletes` limit reports `done = false` and the
    /// next call continues. `now` and the durations share the timestamps' unit;
    /// subtraction saturates.
    pub fn maintain(self: *Db, now: Timestamp, policy: Policy) Error!MaintainResult {
        self.lock.acquire();
        defer self.lock.release();
        return self.maintainLocked(now, policy);
    }

    /// Every metric name that has a registered series, sorted, unique. The
    /// slice and the strings are allocated on `arena`.
    pub fn metricNames(self: *Db, arena: Allocator) Error![][]const u8 {
        self.lock.acquire();
        defer self.lock.release();
        return self.metricNamesLocked(arena);
    }

    /// Every label name used by any series, sorted, unique (the metric name
    /// is not a label). Allocated on `arena`. One reverse-index scan.
    pub fn labelNames(self: *Db, arena: Allocator) Error![][]const u8 {
        self.lock.acquire();
        defer self.lock.release();
        return self.labelNamesLocked(arena);
    }

    /// Every value `name` takes across all series, sorted, unique. Allocated
    /// on `arena`.
    pub fn labelValues(self: *Db, arena: Allocator, name: []const u8) Error![][]const u8 {
        self.lock.acquire();
        defer self.lock.release();
        return self.labelValuesLocked(arena, name);
    }

    /// Series of metric `name` whose labels satisfy EVERY matcher (see
    /// `Matcher`). Scans only the series registered under `name` (the same
    /// name-prefix range as `findSeries`); no index of its own. `matchers` is
    /// borrowed and must outlive the iterator. `re`/`nre` patterns are
    /// compiled once here (fully anchored, as in Prometheus: the whole value
    /// must match) and freed by the iterator's `deinit`; a bad pattern is
    /// `error.InvalidRegex`.
    pub fn findSeriesMatching(self: *Db, name: []const u8, matchers: []const Matcher) Error!SeriesIterator {
        self.lock.acquire();
        defer self.lock.release();
        var it = try self.findSeriesMatchingLocked(name, matchers);
        it.lock = &self.lock;
        return it;
    }

    /// Series of ANY metric name whose labels satisfy every matcher, in id
    /// order (Prometheus' `Select`: "every series with `host=web-1`"). The
    /// metric name is matched by a matcher named `__name__`
    /// (`name_label`), as in Prometheus; it reads as a label of every series,
    /// so a series' own label of that name is shadowed. Semantics otherwise as
    /// `findSeriesMatching`: a label the series lacks reads as the empty string,
    /// `re`/`nre` are fully anchored, a bad pattern is `error.InvalidRegex`.
    /// No matchers at all yields every series. One scan of the reverse index
    /// (O(series)): there is no inverted index, and a lookup that knows the
    /// metric name should use `findSeriesMatching`, which scans only that
    /// name's range. `matchers` is borrowed and must outlive the iterator.
    pub fn findSeriesAcrossNames(self: *Db, matchers: []const Matcher) Error!SeriesIterator {
        self.lock.acquire();
        defer self.lock.release();
        var it = try self.findSeriesAcrossNamesLocked(matchers);
        it.lock = &self.lock;
        return it;
    }

    /// Delete the samples of `series` with `from <= ts < to`, raw and
    /// compacted, in ONE transaction (all or nothing across a crash). A block
    /// that straddles the window is decoded, stripped of the window's samples
    /// and re-encoded. Returns the number of samples removed (a timestamp
    /// held both raw and in a block counts twice). The transaction holds the
    /// affected keys and straddling blocks in memory: for a very large window
    /// use `deleteRangeChunked`.
    pub fn deleteRange(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp) Error!usize {
        self.lock.acquire();
        defer self.lock.release();
        return self.deleteRangeLocked(series, from, to);
    }

    /// `deleteRange` in bounded steps, for a window too large to hold in one
    /// transaction: each step removes the window's samples below some bound
    /// (about `opts.chunk_points` of them) in its own transaction and the next
    /// step continues above it, so memory is one chunk, not the window.
    /// **Not atomic as a whole**: a crash or an error leaves a consistent
    /// store from which a prefix of the window (in time order) is gone;
    /// calling it again with the same window finishes the job (idempotent,
    /// like `deleteSeries`). Every step is atomic, and a reader sees each
    /// step's result as a whole.
    pub fn deleteRangeChunked(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp, opts: DeleteRangeOptions) Error!DeleteRangeResult {
        self.lock.acquire();
        defer self.lock.release();
        return self.deleteRangeChunkedLocked(series, from, to, opts);
    }

    /// Reduce `[from, to)` of one series into fixed `step`-wide buckets with
    /// `func`, streaming over `range` (nothing buffered). Bucket `i` covers
    /// `[from + i*step, from + (i+1)*step)` clipped to `to`. `out` must hold
    /// `bucketCount(from, to, step)` entries (else `error.InvalidAggregate`);
    /// an empty bucket is null for every function (also `count`). NaN samples
    /// are ignored by `min`/`max` unless a bucket holds only NaNs, and
    /// propagate through `sum`/`avg`. Returns the number of buckets written.
    pub fn aggregate(self: *Db, series: SeriesId, from: Timestamp, to: Timestamp, step: Timestamp, func: AggFn, out: []?f64) Error!usize {
        self.lock.acquire();
        defer self.lock.release();
        return self.aggregateLocked(series, from, to, step, func, out);
    }
};

/// Add `str` to `out` (copied onto `arena`) unless `seen` has it.
fn noteString(gpa: Allocator, arena: Allocator, seen: *keyedhash.StringMap(void), out: *std.ArrayList([]const u8), str: []const u8) Error!void {
    if (seen.contains(str)) return;
    const copy = try arena.dupe(u8, str);
    try seen.put(gpa, copy, {});
    try out.append(arena, copy);
}

fn finishAgg(func: Db.AggFn, acc: f64, cnt: usize) f64 {
    return switch (func) {
        .avg => acc / @as(f64, @floatFromInt(cnt)),
        else => acc,
    };
}

/// A label matcher for `Db.findSeriesMatching`, Prometheus semantics: a label
/// the series does not have reads as the empty string, so `{name="x", op=.neq,
/// value="y"}` matches a series without `x`, and `.eq` with value "" matches
/// one too.
pub const Matcher = struct {
    name: []const u8,
    value: []const u8,
    op: Op = .eq,

    pub const Op = enum { eq, neq, re, nre };
};

/// True iff `have` satisfies every matcher; `res[i]` is the compiled pattern
/// of matcher `i` for re/nre. With `name` set, a matcher named
/// `Db.name_label` reads that name instead of a label.
fn matchersMatch(name: ?[]const u8, have: []const Label, matchers: []const Matcher, res: []const ?regex.Regex) bool {
    for (matchers, 0..) |m, i| {
        var v: []const u8 = "";
        if (name != null and std.mem.eql(u8, m.name, Db.name_label)) {
            v = name.?;
        } else for (have) |h| if (std.mem.eql(u8, h.name, m.name)) {
            v = h.value;
            break;
        };
        switch (m.op) {
            .eq => if (!std.mem.eql(u8, v, m.value)) return false,
            .neq => if (std.mem.eql(u8, v, m.value)) return false,
            .re => if (!res[i].?.fullMatch(v)) return false,
            .nre => if (res[i].?.fullMatch(v)) return false,
        }
    }
    return true;
}

// ── blocks ───────────────────────────────────────────────────────────────────

/// One block entry read for a rewrite: its key, its span, and a copy of its
/// bytes (the cursor's value is invalidated by the next cursor call).
const BlockRef = struct {
    key: [codec.block_key_len]u8,
    first: Timestamp,
    last: Timestamp,
    val: []const u8,
};

/// Decode `b`, check it against its own key (a block's span IS its key),
/// and merge `raw` into it: ascending, and a raw sample replaces a block
/// sample with the same timestamp. Allocates the result on `a`.
fn mergeIntoBlock(a: Allocator, b: BlockRef, raw: []const Sample) Error![]Sample {
    var rd = chunk.Reader.init(b.val) catch return error.CorruptPoint;
    var out: std.ArrayList(Sample) = .empty;
    try out.ensureTotalCapacity(a, raw.len + rd.count());
    var i: usize = 0;
    var prev: ?Timestamp = null;
    while (rd.next() catch return error.CorruptPoint) |bs| {
        if (prev == null and bs.ts != b.first) return error.CorruptPoint;
        prev = bs.ts;
        while (i < raw.len and raw[i].ts < bs.ts) : (i += 1) out.appendAssumeCapacity(raw[i]);
        if (i < raw.len and raw[i].ts == bs.ts) {
            out.appendAssumeCapacity(raw[i]); // the later write wins
            i += 1;
        } else {
            out.appendAssumeCapacity(.{ .ts = bs.ts, .value = bs.value });
        }
    }
    if (prev == null or prev.? != b.last) return error.CorruptPoint;
    while (i < raw.len) : (i += 1) out.appendAssumeCapacity(raw[i]);
    return out.items;
}

/// Encode strictly ascending `samples` into as many blocks as the caps need,
/// each keyed by its own last timestamp, into `txn`. Returns the block count.
fn putBlocks(txn: *kvtree.Txn, series: SeriesId, samples: []const Sample) Error!usize {
    var w = chunk.Writer.init();
    var n: usize = 0;
    for (samples) |sm| {
        const cs: chunk.Sample = .{ .ts = sm.ts, .value = sm.value };
        w.append(cs) catch |err| switch (err) {
            error.BlockFull => {
                try txn.put(&codec.blockKey(series, w.lastTs()), w.bytes());
                n += 1;
                w = chunk.Writer.init();
                // One sample always fits an empty block.
                w.append(cs) catch return error.CorruptPoint;
            },
            // Callers pass raw keys (unique, ascending) or a merge of them.
            error.OutOfOrder => return error.CorruptPoint,
        };
    }
    if (w.count() != 0) {
        try txn.put(&codec.blockKey(series, w.lastTs()), w.bytes());
        n += 1;
    }
    return n;
}

/// The sample count stored in a block's header, or `CorruptPoint`.
fn blockCount(val: []const u8) Error!u32 {
    const rd = chunk.Reader.init(val) catch return error.CorruptPoint;
    return rd.count();
}

/// `version(1) | cutoff (raw i64 BE, equality only) | resume key bytes`.
fn encodeResume(out: *[1 + 8 + codec.max_scan_key_len]u8, cutoff: Timestamp, pos: []const u8) usize {
    out[0] = 1;
    std.mem.writeInt(u64, out[1..9], @bitCast(cutoff), .big);
    @memcpy(out[9..][0..pos.len], pos);
    return 9 + pos.len;
}

pub const RetentionState = struct {
    cutoff: Timestamp,
    buf: [codec.max_scan_key_len]u8,
    len: u8,

    pub fn pos(self: *const RetentionState) []const u8 {
        return self.buf[0..self.len];
    }
};

/// A scan position: a point key, a point key + 0x00 (resume strictly after it),
/// or the bare tag byte (the start of the point partition).
const ScanPos = struct {
    buf: [codec.max_scan_key_len]u8 = @as([codec.max_scan_key_len]u8, @splat(0)),
    len: u8 = 0,

    fn set(self: *ScanPos, bytes: []const u8) void {
        @memcpy(self.buf[0..bytes.len], bytes);
        self.len = @intCast(bytes.len);
    }

    fn slice(self: *const ScanPos) []const u8 {
        return self.buf[0..self.len];
    }
};

// ── series listing ──────────────────────────────────────────────────────────

/// One series from `Db.seriesIterator`/`Db.findSeries`: its id and its
/// parsed (name, labels) descriptor. Fully owned — `descriptor`'s slices
/// point into `canon`, not into any iterator-internal buffer, so an entry
/// stays valid past the iterator's next `next()` call or even its `deinit`.
/// `deinit` frees both.
pub const SeriesEntry = struct {
    id: SeriesId,
    /// Owned canonical bytes; `descriptor.name`/`.labels[].name`/`.value`
    /// are subslices of this, per `codec.parseCanonical`.
    canon: []u8,
    descriptor: Descriptor,

    pub fn deinit(self: *SeriesEntry, gpa: Allocator) void {
        self.descriptor.deinit(gpa);
        gpa.free(self.canon);
        self.* = undefined;
    }
};

/// A streaming series-listing iterator (`Db.seriesIterator` / `Db.findSeries`).
/// Holds an MVCC snapshot, same contract as `Range`: concurrent commits do
/// not disturb it, and a leaked one pins kvtree's page reclaim — always
/// `defer it.deinit()`.
pub const SeriesIterator = struct {
    snap: kvtree.Snapshot,
    cur: kvtree.Cursor,
    mode: Mode,
    /// `findSeriesAcrossNames`: the matchers applied to the `.all` scan.
    across: ?[]const Matcher = null,
    /// Compiled `Matcher` patterns (`findSeriesMatching`), owned.
    regexes: []?regex.Regex = &.{},
    regex_gpa: ?Allocator = null,
    /// The owning `Db`'s lock, taken by `next` and `deinit` (set by the `Db` finders).
    lock: ?*kvtree.Lock = null,

    const Mode = union(enum) {
        /// `Db.seriesIterator`: the whole reverse index, in id order.
        all,
        /// `Db.findSeries`: the forward index, bounded to one name's
        /// contiguous key range (see `Db.findSeries`), filtered by labels.
        by_name: struct {
            prefix: [1 + 2 + codec.max_component_len]u8,
            prefix_len: usize,
            filter: []const Label,
            /// Set by `findSeriesMatching`; empty otherwise.
            matchers: []const Matcher = &.{},
        },
    };

    /// The next matching series, or null once the scan is exhausted (the
    /// reverse index ends / the name-prefix range ends). Allocates the
    /// returned entry's `canon` buffer and `descriptor.labels` on `gpa` —
    /// the caller's to free via `SeriesEntry.deinit`.
    pub fn next(self: *SeriesIterator, gpa: Allocator) Error!?SeriesEntry {
        if (self.lock) |l| l.acquire();
        defer if (self.lock) |l| l.release();
        return self.nextUnlocked(gpa);
    }

    fn nextUnlocked(self: *SeriesIterator, gpa: Allocator) Error!?SeriesEntry {
        while (true) {
            const e = (try self.cur.next()) orelse return null;
            switch (self.mode) {
                .all => {
                    if (e.key.len != 9 or e.key[0] != codec.tag_series_rev) return null;
                    const id = std.mem.readInt(u64, e.key[1..9], .big);
                    const entry = try self.decodeEntry(gpa, id, e.val);
                    if (self.across) |ms| if (!matchersMatch(entry.descriptor.name, entry.descriptor.labels, ms, self.regexes)) {
                        var mut = entry;
                        mut.deinit(gpa);
                        continue;
                    };
                    return entry;
                },
                .by_name => |m| {
                    const prefix = m.prefix[0..m.prefix_len];
                    if (e.key.len < prefix.len or !std.mem.eql(u8, e.key[0..prefix.len], prefix))
                        return null; // left this name's contiguous key range
                    if (e.val.len != 8) return error.CorruptIndex;
                    const id = std.mem.readInt(u64, e.val[0..8], .big);
                    const entry = try self.decodeEntry(gpa, id, e.key[1..]);
                    if (!labelsMatch(entry.descriptor.labels, m.filter) or
                        !matchersMatch(null, entry.descriptor.labels, m.matchers, self.regexes))
                    {
                        var mut = entry;
                        mut.deinit(gpa);
                        continue; // keep scanning within this name's range
                    }
                    return entry;
                },
            }
        }
    }

    /// Dupe `canon_bytes` onto `gpa` and parse it — see `SeriesEntry`'s doc
    /// comment for why this is a fresh copy rather than a slice borrowed
    /// from the cursor's own (next-call-invalidated) leaf buffer.
    fn decodeEntry(self: *SeriesIterator, gpa: Allocator, id: SeriesId, canon_bytes: []const u8) Error!SeriesEntry {
        _ = self;
        const canon = try gpa.dupe(u8, canon_bytes);
        errdefer gpa.free(canon);
        const descriptor = codec.parseCanonical(gpa, canon) catch |err| switch (err) {
            error.Malformed => return error.CorruptIndex,
            error.OutOfMemory => return error.OutOfMemory,
        };
        return .{ .id = id, .canon = canon, .descriptor = descriptor };
    }

    pub fn deinit(self: *SeriesIterator) void {
        const lock = self.lock;
        if (lock) |l| l.acquire();
        defer if (lock) |l| l.release();
        if (self.regex_gpa) |g| {
            for (self.regexes) |*r| if (r.*) |*x| x.deinit(g);
            g.free(self.regexes);
        }
        self.cur.deinit();
        self.snap.release();
        self.* = undefined;
    }
};

/// True iff every `(name, value)` pair in `filter` is present in `have`
/// (label-name equality, case-sensitive, exact value match). `have` may
/// carry further labels `filter` says nothing about.
fn labelsMatch(have: []const Label, filter: []const Label) bool {
    for (filter) |f| {
        var found = false;
        for (have) |h| {
            if (std.mem.eql(u8, h.name, f.name) and std.mem.eql(u8, h.value, f.value)) {
                found = true;
                break;
            }
        }
        if (!found) return false;
    }
    return true;
}

// ── Range ────────────────────────────────────────────────────────────────────

/// A streaming `[from, to)` iterator. Holds an MVCC snapshot, so concurrent
/// commits do not disturb it; `deinit` releases both cursors and the
/// snapshot (leaking a snapshot pins kvtree's page reclaim, so always `defer`).
///
/// It merges two ordered streams — raw samples and the samples of compacted
/// blocks — and on a timestamp present in both returns the raw one (the
/// later write; see `Db.compact`). The one block being decoded is copied into
/// a fixed buffer inside the `Range`, so memory stays bounded by one block,
/// never by the window.
pub const Range = struct {
    snap: kvtree.Snapshot,
    cur: kvtree.Cursor,
    /// Null when the store held no block at this version (`Db.mayHaveBlocks`).
    bcur: ?kvtree.Cursor,
    series: SeriesId,
    from: Timestamp,
    to: Timestamp,
    raw_done: bool = false,
    raw_peek: ?Sample = null,
    blk_done: bool = false,
    blk_peek: ?Sample = null,
    /// The current block's bytes; `reader` decodes from here. Re-pointed on
    /// every use, so a `Range` stays valid if it is moved between calls.
    blk_buf: [chunk.max_block_bytes]u8 = undefined,
    blk_len: usize = 0,
    reader: ?chunk.Reader = null,
    /// The owning `Db`'s lock, taken by `next` and `deinit` (set by `Db.range`).
    lock: ?*kvtree.Lock = null,

    pub fn next(self: *Range) Error!?Sample {
        if (self.lock) |l| l.acquire();
        defer if (self.lock) |l| l.release();
        return self.nextUnlocked();
    }

    fn nextUnlocked(self: *Range) Error!?Sample {
        try self.fillRaw();
        try self.fillBlock();
        const r = self.raw_peek;
        const b = self.blk_peek;
        if (r) |rs| {
            if (b) |bs| {
                if (bs.ts < rs.ts) {
                    self.blk_peek = null;
                    return bs;
                }
                if (bs.ts == rs.ts) self.blk_peek = null; // shadowed by the raw write
            }
            self.raw_peek = null;
            return rs;
        }
        if (b) |bs| {
            self.blk_peek = null;
            return bs;
        }
        return null;
    }

    fn fillRaw(self: *Range) Error!void {
        if (self.raw_peek != null or self.raw_done) return;
        const e = (try self.cur.next()) orelse {
            self.raw_done = true;
            return;
        };
        const p = codec.decodePointKey(e.key) orelse {
            self.raw_done = true;
            return;
        };
        // Ordering is the whole contract: once the key leaves this series or
        // reaches the exclusive upper bound, nothing later can qualify.
        if (p.series != self.series or p.ts >= self.to) {
            self.raw_done = true;
            return;
        }
        const v = codec.decodeValue(e.val) orelse return error.CorruptPoint;
        self.raw_peek = .{ .ts = p.ts, .value = v };
    }

    fn fillBlock(self: *Range) Error!void {
        while (self.blk_peek == null and !self.blk_done) {
            if (self.reader) |*rd| {
                rd.rebind(self.blk_buf[0..self.blk_len]);
                const s = (rd.next() catch return error.CorruptPoint) orelse {
                    self.reader = null;
                    continue;
                };
                if (s.ts < self.from) continue;
                if (s.ts >= self.to) {
                    self.blk_done = true; // blocks are ordered: nothing later qualifies
                    return;
                }
                self.blk_peek = .{ .ts = s.ts, .value = s.value };
                return;
            }
            const e = (try self.bcur.?.next()) orelse {
                self.blk_done = true;
                return;
            };
            const bk = codec.decodeBlockKey(e.key) orelse {
                self.blk_done = true;
                return;
            };
            if (bk.series != self.series) {
                self.blk_done = true;
                return;
            }
            if (e.val.len > self.blk_buf.len) return error.CorruptPoint;
            @memcpy(self.blk_buf[0..e.val.len], e.val);
            self.blk_len = e.val.len;
            self.reader = chunk.Reader.init(self.blk_buf[0..self.blk_len]) catch return error.CorruptPoint;
        }
    }

    pub fn deinit(self: *Range) void {
        const lock = self.lock;
        if (lock) |l| l.acquire();
        defer if (lock) |l| l.release();
        if (self.bcur) |*c| c.deinit();
        self.cur.deinit();
        self.snap.release();
        self.* = undefined;
    }
};

// ── dark-tests aggregator (CONVENTIONS.md §6 step 3) ─────────────────────────

test {
    std.testing.refAllDecls(@This());
    _ = @import("codec.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("sweep_test.zig");
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A `SimStorage`-backed store plus its tsdb view, for tests.
const Fixture = struct {
    sim: *kvtree.SimStorage,
    tree: *kvtree.Db,
    db: Db,
    gpa: Allocator,

    fn init(gpa: Allocator) !Fixture {
        const sim = try gpa.create(kvtree.SimStorage);
        sim.* = kvtree.SimStorage.init(gpa);
        sim.allow_overwrite = true; // COW page store: meta slots + page reuse
        const tree = try gpa.create(kvtree.Db);
        tree.* = try kvtree.Db.open(gpa, sim.storage(), "series.kvt", .{});
        return .{ .sim = sim, .tree = tree, .db = Db.init(gpa, tree), .gpa = gpa };
    }

    /// Close and reopen the tree from the same simulated media — the
    /// restart-survival check.
    fn reopen(self: *Fixture) !void {
        self.db.deinit(); // free the old Db's series-id cache before replacing it
        self.tree.close();
        self.tree.* = try kvtree.Db.open(self.gpa, self.sim.storage(), "series.kvt", .{});
        self.db = Db.init(self.gpa, self.tree);
    }

    fn deinit(self: *Fixture) void {
        self.db.deinit();
        self.tree.close();
        self.gpa.destroy(self.tree);
        self.sim.deinit();
        self.gpa.destroy(self.sim);
    }
};

fn collect(gpa: Allocator, db: *Db, series: SeriesId, from: Timestamp, to: Timestamp) ![]Sample {
    var out: std.ArrayList(Sample) = .empty;
    errdefer out.deinit(gpa);
    var r = try db.range(series, from, to);
    defer r.deinit();
    while (try r.next()) |s| try out.append(gpa, s);
    return out.toOwnedSlice(gpa);
}

test "smoke: append and read back one series in time order" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();

    const s = try fx.db.seriesId("cpu", &.{.{ .name = "host", .value = "a" }});
    try fx.db.appendMany(s, &.{
        .{ .ts = 30, .value = 3 },
        .{ .ts = 10, .value = 1 }, // out of order on the way in…
        .{ .ts = 20, .value = 2 },
    });

    const got = try collect(testing.allocator, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer testing.allocator.free(got);
    // …ordered on the way out, because the key IS the order.
    try testing.expectEqual(@as(usize, 3), got.len);
    try testing.expectEqual(@as(Timestamp, 10), got[0].ts);
    try testing.expectEqual(@as(Timestamp, 20), got[1].ts);
    try testing.expectEqual(@as(Timestamp, 30), got[2].ts);
    try testing.expectEqual(@as(f64, 2), got[1].value);
}

test "series identity: label order irrelevant, ids stable across reopen" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();

    const a = try fx.db.seriesId("http", &.{
        .{ .name = "code", .value = "200" },
        .{ .name = "path", .value = "/" },
    });
    const b = try fx.db.seriesId("http", &.{
        .{ .name = "path", .value = "/" },
        .{ .name = "code", .value = "200" },
    });
    try testing.expectEqual(a, b);

    const c = try fx.db.seriesId("http", &.{
        .{ .name = "code", .value = "500" },
        .{ .name = "path", .value = "/" },
    });
    try testing.expect(a != c);

    const no_labels = try fx.db.seriesId("http", &.{});
    try testing.expect(no_labels != a and no_labels != c);

    try fx.reopen();
    const a2 = try fx.db.seriesId("http", &.{
        .{ .name = "path", .value = "/" },
        .{ .name = "code", .value = "200" },
    });
    try testing.expectEqual(a, a2);
    // …and a brand-new series still gets a fresh id (the counter is durable).
    const d = try fx.db.seriesId("http", &.{.{ .name = "code", .value = "404" }});
    try testing.expect(d != a and d != c and d != no_labels);

    // Reverse index round-trips.
    const canon = (try fx.db.seriesCanonical(testing.allocator, a)).?;
    defer testing.allocator.free(canon);
    var desc = try codec.parseCanonical(testing.allocator, canon);
    defer desc.deinit(testing.allocator);
    try testing.expectEqualStrings("http", desc.name);
    try testing.expectEqualStrings("code", desc.labels[0].name);
    try testing.expectEqualStrings("200", desc.labels[0].value);
}

test "lookupSeries does not create; unknown series reads empty" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();

    try testing.expect((try fx.db.lookupSeries("nope", &.{})) == null);
    const got = try collect(testing.allocator, &fx.db, 12345, 0, 100);
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(usize, 0), got.len);

    const s = try fx.db.seriesId("nope", &.{});
    try testing.expectEqual(s, (try fx.db.lookupSeries("nope", &.{})).?);
}

// ── series listing ──────────────────────────────────────────────────────────

test "seriesIterator: empty store yields nothing" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    var it = try fx.db.seriesIterator();
    defer it.deinit();
    try testing.expect((try it.next(testing.allocator)) == null);
}

test "seriesIterator: every created series comes back, in id order, with its descriptor" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const a = try fx.db.seriesId("cpu", &.{.{ .name = "host", .value = "a" }});
    const b = try fx.db.seriesId("mem", &.{});
    const c = try fx.db.seriesId("cpu", &.{ .{ .name = "host", .value = "b" }, .{ .name = "core", .value = "0" } });

    var it = try fx.db.seriesIterator();
    defer it.deinit();

    var seen: std.ArrayList(SeriesId) = .empty;
    defer seen.deinit(gpa);
    var last_id: SeriesId = 0;
    while (try it.next(gpa)) |entry_val| {
        var entry_mut = entry_val;
        const entry = &entry_mut;
        defer entry.deinit(gpa);
        try testing.expect(entry.id > last_id); // ascending id order
        last_id = entry.id;
        try seen.append(gpa, entry.id);
        if (entry.id == a) {
            try testing.expectEqualStrings("cpu", entry.descriptor.name);
            try testing.expectEqual(@as(usize, 1), entry.descriptor.labels.len);
        } else if (entry.id == c) {
            try testing.expectEqualStrings("cpu", entry.descriptor.name);
            try testing.expectEqual(@as(usize, 2), entry.descriptor.labels.len);
        } else if (entry.id == b) {
            try testing.expectEqualStrings("mem", entry.descriptor.name);
            try testing.expectEqual(@as(usize, 0), entry.descriptor.labels.len);
        } else {
            return error.TestUnexpectedResult;
        }
    }
    try testing.expectEqual(@as(usize, 3), seen.items.len);
}

test "findSeries: filters by name and by a label subset, leaving unrelated series out" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const cpu_a = try fx.db.seriesId("cpu", &.{ .{ .name = "host", .value = "a" }, .{ .name = "core", .value = "0" } });
    const cpu_a1 = try fx.db.seriesId("cpu", &.{ .{ .name = "host", .value = "a" }, .{ .name = "core", .value = "1" } });
    const cpu_b = try fx.db.seriesId("cpu", &.{ .{ .name = "host", .value = "b" }, .{ .name = "core", .value = "0" } });
    _ = try fx.db.seriesId("mem", &.{.{ .name = "host", .value = "a" }}); // different name: must never match

    // Name only: every "cpu" series, regardless of labels.
    {
        var it = try fx.db.findSeries("cpu", &.{});
        defer it.deinit();
        var count: usize = 0;
        while (try it.next(gpa)) |e_val| {
            var e_mut = e_val;
            const e = &e_mut;
            defer e.deinit(gpa);
            try testing.expectEqualStrings("cpu", e.descriptor.name);
            count += 1;
        }
        try testing.expectEqual(@as(usize, 3), count);
    }

    // Name + a label subset: only host=a, both cores.
    {
        var it = try fx.db.findSeries("cpu", &.{.{ .name = "host", .value = "a" }});
        defer it.deinit();
        var got: std.ArrayList(SeriesId) = .empty;
        defer got.deinit(gpa);
        while (try it.next(gpa)) |e_val| {
            var e_mut = e_val;
            const e = &e_mut;
            defer e.deinit(gpa);
            try got.append(gpa, e.id);
        }
        try testing.expectEqual(@as(usize, 2), got.items.len);
        try testing.expect(std.mem.findScalar(SeriesId, got.items, cpu_a) != null);
        try testing.expect(std.mem.findScalar(SeriesId, got.items, cpu_a1) != null);
        try testing.expect(std.mem.findScalar(SeriesId, got.items, cpu_b) == null);
    }

    // Name + a fully specific label set: exactly one match.
    {
        var it = try fx.db.findSeries("cpu", &.{ .{ .name = "host", .value = "b" }, .{ .name = "core", .value = "0" } });
        defer it.deinit();
        var only = (try it.next(gpa)).?;
        defer only.deinit(gpa);
        try testing.expectEqual(cpu_b, only.id);
        try testing.expect((try it.next(gpa)) == null);
    }

    // A name that was never registered: no matches, not an error.
    {
        var it = try fx.db.findSeries("disk", &.{});
        defer it.deinit();
        try testing.expect((try it.next(gpa)) == null);
    }
}

test "range: half-open [from, to) and never bleeds into a neighbouring series" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();

    const a = try fx.db.seriesId("m", &.{.{ .name = "i", .value = "a" }});
    const b = try fx.db.seriesId("m", &.{.{ .name = "i", .value = "b" }});
    for (0..10) |i| {
        try fx.db.append(a, @intCast(i), @floatFromInt(i));
        try fx.db.append(b, @intCast(i), @floatFromInt(100 + i));
    }

    const got = try collect(testing.allocator, &fx.db, a, 3, 7);
    defer testing.allocator.free(got);
    // Lower bound INCLUSIVE, upper bound EXCLUSIVE: 3,4,5,6 — not 7.
    try testing.expectEqual(@as(usize, 4), got.len);
    try testing.expectEqual(@as(Timestamp, 3), got[0].ts);
    try testing.expectEqual(@as(Timestamp, 6), got[got.len - 1].ts);
    for (got) |s| try testing.expect(s.value < 100); // series b never appears

    // The last series in the tree must still terminate at its own end.
    const tail = try collect(testing.allocator, &fx.db, b, 8, std.math.maxInt(i64));
    defer testing.allocator.free(tail);
    try testing.expectEqual(@as(usize, 2), tail.len);

    // Empty windows.
    const empty = try collect(testing.allocator, &fx.db, a, 7, 7);
    defer testing.allocator.free(empty);
    try testing.expectEqual(@as(usize, 0), empty.len);
}

test "range: negative (pre-epoch) timestamps sort below the epoch" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();

    const s = try fx.db.seriesId("hist", &.{});
    const ts = [_]Timestamp{ std.math.minInt(i64), -1_000_000, -1, 0, 1, 1_000_000, std.math.maxInt(i64) };
    for (ts, 0..) |t, i| try fx.db.append(s, t, @floatFromInt(i));

    const all = try collect(testing.allocator, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer testing.allocator.free(all);
    // maxInt is excluded by the half-open bound; everything else, in order.
    try testing.expectEqual(ts.len - 1, all.len);
    for (all, 0..) |sample, i| try testing.expectEqual(ts[i], sample.ts);

    // A window that straddles the epoch.
    const straddle = try collect(testing.allocator, &fx.db, s, -1, 2);
    defer testing.allocator.free(straddle);
    try testing.expectEqual(@as(usize, 3), straddle.len);
    try testing.expectEqual(@as(Timestamp, -1), straddle[0].ts);
}

test "range streams: iterating thousands of points allocates nothing at this layer" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();

    const n = 3000;
    const s = try fx.db.seriesId("stream", &.{});
    var batch: std.ArrayList(Sample) = .empty;
    defer batch.deinit(testing.allocator);
    for (0..n) |i| try batch.append(testing.allocator, .{ .ts = @intCast(i), .value = @floatFromInt(i) });
    // Several transactions so the tree is genuinely multi-level.
    var off: usize = 0;
    while (off < n) : (off += 500) try fx.db.appendMany(s, batch.items[off..@min(off + 500, n)]);

    // Swap this layer's allocator for a tiny fixed buffer. Buffering the whole
    // range would need n * 16 bytes = ~48 KB; streaming needs zero.
    var tiny: [256]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&tiny);
    fx.db.gpa = fba.allocator();

    var r = try fx.db.range(s, 0, n);
    defer r.deinit();
    var count: usize = 0;
    var last: Timestamp = -1;
    while (try r.next()) |sample| {
        try testing.expect(sample.ts > last);
        last = sample.ts;
        count += 1;
    }
    try testing.expectEqual(@as(usize, n), count);

    fx.db.gpa = testing.allocator;
}

// ── appendBatch ──────────────────────────────────────────────────────────────

test "appendBatch: commits points for multiple series at once" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const a = try fx.db.seriesId("a", &.{});
    const b = try fx.db.seriesId("b", &.{});
    try fx.db.appendBatch(&.{
        .{ .series = a, .points = &.{ .{ .ts = 1, .value = 10 }, .{ .ts = 2, .value = 20 } } },
        .{ .series = b, .points = &.{.{ .ts = 5, .value = 50 }} },
    });

    const ga = try collect(gpa, &fx.db, a, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(ga);
    try testing.expectEqual(@as(usize, 2), ga.len);
    const gb = try collect(gpa, &fx.db, b, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(gb);
    try testing.expectEqual(@as(usize, 1), gb.len);
    try testing.expectEqual(@as(f64, 50), gb[0].value);
}

test "appendBatch: an empty call and a call whose series all have zero points are no-ops" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const a = try fx.db.seriesId("a", &.{});

    try fx.db.appendBatch(&.{});
    try fx.db.appendBatch(&.{.{ .series = a, .points = &.{} }});
    try testing.expectEqual(@as(usize, 0), try totalPoints(gpa, &fx.db, &.{a}));
}

test "appendBatch: an allocation failure partway through leaves NOTHING committed — all series or none" {
    // Same guarantee `appendMany` already gives for one series, extended
    // across a whole batch: `appendBatch` wraps every series' puts in ONE
    // kvtree transaction, so a failure partway through (here: the
    // underlying tree's allocator running out) must roll back everything,
    // not just the series it happened to fail inside.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const a = try fx.db.seriesId("a", &.{});
    const b = try fx.db.seriesId("b", &.{});

    // Swap the underlying kvtree's allocator (what `Txn.put`'s key/val
    // dupes come from — see `kvtree.Txn.put`) for one that fails a few
    // allocations in, well before either series' points are fully buffered.
    var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 2 });
    fx.tree.gpa = fa.allocator();
    const batches = [_]SeriesBatch{
        .{ .series = a, .points = &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } } },
        .{ .series = b, .points = &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } } },
    };
    try testing.expectError(error.OutOfMemory, fx.db.appendBatch(&batches));
    fx.tree.gpa = gpa; // restore before any further use of the tree

    try testing.expectEqual(@as(usize, 0), try totalPoints(gpa, &fx.db, &.{ a, b }));
}

test "appendBatch: a crash mid-batch loses everything or nothing, never a partial series set" {
    const gpa = testing.allocator;
    const CrashMode = @FieldType(kvtree.SimStorage, "crash_mode");
    const modes = [_]CrashMode{ .lose_unsynced, .torn_tail, .reorder_unsynced, .keep_unsynced };
    for (modes) |mode| {
        var crash_at: usize = 0;
        var survived_without_crashing = false;
        while (!survived_without_crashing) : (crash_at += 1) {
            try testing.expect(crash_at < 200);

            var fx = try Fixture.init(gpa);
            defer fx.deinit();
            const a = try fx.db.seriesId("a", &.{});
            const b = try fx.db.seriesId("b", &.{});
            const c = try fx.db.seriesId("c", &.{});

            fx.sim.crash_mode = mode;
            fx.sim.reorder_seed = 0xba7 +% @as(u64, crash_at) *% 0x9e3779b97f4a7c15;
            fx.sim.ops_until_crash = crash_at;
            const batches = [_]SeriesBatch{
                .{ .series = a, .points = &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } } },
                .{ .series = b, .points = &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } } },
                .{ .series = c, .points = &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } } },
            };
            if (fx.db.appendBatch(&batches)) |_| {
                survived_without_crashing = true;
            } else |_| {}
            fx.sim.reboot();
            try fx.reopen();

            const na = try totalPoints(gpa, &fx.db, &.{a});
            const nb = try totalPoints(gpa, &fx.db, &.{b});
            const nc = try totalPoints(gpa, &fx.db, &.{c});
            // Every series has the SAME count (0 or 2) -- the batch is one
            // transaction, so a crash can never leave one series filled and
            // another empty.
            try testing.expectEqual(na, nb);
            try testing.expectEqual(nb, nc);
            try testing.expect(na == 0 or na == 2);
        }
    }
}

test "appendBatch commits ALL series in one transaction: sync count is constant, not per series" {
    const gpa = testing.allocator;
    var sim = kvtree.SimStorage.init(gpa);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var counting = CountingStorage{ .inner = sim.storage() };
    var tree = try kvtree.Db.open(gpa, counting.storage(), "series.kvt", .{});
    defer tree.close();
    var db = Db.init(gpa, &tree);
    defer db.deinit();

    const a = try db.seriesId("a", &.{});
    const b = try db.seriesId("b", &.{});
    const c = try db.seriesId("c", &.{});

    // One series' worth of points, for the single-transaction baseline.
    const before_single = counting.sync_count;
    try db.appendMany(a, &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } });
    const per_single_txn = counting.sync_count - before_single;
    try testing.expect(per_single_txn > 0); // a real commit must sync at least once

    // Three series' worth of points in ONE appendBatch call.
    const before_batch = counting.sync_count;
    try db.appendBatch(&.{
        .{ .series = a, .points = &.{ .{ .ts = 3, .value = 3 }, .{ .ts = 4, .value = 4 } } },
        .{ .series = b, .points = &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } } },
        .{ .series = c, .points = &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } } },
    });
    const per_batch_txn = counting.sync_count - before_batch;

    // Same sync cost as ONE `appendMany` call, whatever it is (kvtree's own
    // commit protocol) -- NOT three times as much, which is what three
    // separate `appendMany` calls (one per series) would have cost.
    try testing.expectEqual(per_single_txn, per_batch_txn);
}

// ── retention ────────────────────────────────────────────────────────────────

/// Seed `series_count` series with `per_series` points each at ts 0..per_series.
fn seedGrid(fx: *Fixture, series_count: usize, per_series: usize) ![]SeriesId {
    const ids = try fx.gpa.alloc(SeriesId, series_count);
    errdefer fx.gpa.free(ids);
    var name_buf: [16]u8 = undefined;
    var batch: std.ArrayList(Sample) = .empty;
    defer batch.deinit(fx.gpa);
    for (ids, 0..) |*id, i| {
        const nm = try std.mem.print(&name_buf, "s{d}", .{i});
        id.* = try fx.db.seriesId(nm, &.{});
        batch.clearRetainingCapacity();
        for (0..per_series) |t|
            try batch.append(fx.gpa, .{ .ts = @intCast(t), .value = @floatFromInt(t) });
        try fx.db.appendMany(id.*, batch.items);
    }
    return ids;
}

fn totalPoints(gpa: Allocator, db: *Db, ids: []const SeriesId) !usize {
    var n: usize = 0;
    for (ids) |id| {
        const got = try collect(gpa, db, id, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(got);
        n += got.len;
    }
    return n;
}

fn oldestPoint(gpa: Allocator, db: *Db, ids: []const SeriesId) !?Timestamp {
    var oldest: ?Timestamp = null;
    for (ids) |id| {
        const got = try collect(gpa, db, id, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(got);
        if (got.len == 0) continue;
        if (oldest == null or got[0].ts < oldest.?) oldest = got[0].ts;
    }
    return oldest;
}

test "retention: deletes strictly below the cutoff, keeps the rest, is idempotent" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const ids = try seedGrid(&fx, 4, 50);
    defer gpa.free(ids);

    const res = try fx.db.sweep(20, .{});
    try testing.expect(res.done);
    try testing.expectEqual(@as(usize, 4 * 20), res.deleted);
    try testing.expectEqual(@as(usize, 4 * 30), try totalPoints(gpa, &fx.db, ids));
    try testing.expectEqual(@as(?Timestamp, 20), try oldestPoint(gpa, &fx.db, ids));

    // Re-running is a no-op, and clears no live data.
    const again = try fx.db.sweep(20, .{});
    try testing.expect(again.done);
    try testing.expectEqual(@as(usize, 0), again.deleted);
    try testing.expectEqual(@as(usize, 4 * 30), try totalPoints(gpa, &fx.db, ids));

    // The resume record is gone once a sweep completes.
    try testing.expect((try fx.db.retentionState()) == null);

    // The series index survives retention even when a series loses every point.
    const wiped = try fx.db.sweep(std.math.maxInt(i64), .{});
    try testing.expect(wiped.done);
    try testing.expectEqual(@as(usize, 0), try totalPoints(gpa, &fx.db, ids));
    try testing.expectEqual(ids[0], (try fx.db.lookupSeries("s0", &.{})).?);
}

test "retention: chunked sweep converges on the same end state as one shot" {
    const gpa = testing.allocator;

    var one_shot: Fixture = try .init(gpa);
    defer one_shot.deinit();
    const ids_a = try seedGrid(&one_shot, 5, 40);
    defer gpa.free(ids_a);
    _ = try one_shot.db.sweep(25, .{});

    var chunked: Fixture = try .init(gpa);
    defer chunked.deinit();
    const ids_b = try seedGrid(&chunked, 5, 40);
    defer gpa.free(ids_b);

    var calls: usize = 0;
    var deleted: usize = 0;
    var examined: usize = 0;
    while (true) {
        calls += 1;
        try testing.expect(calls < 200); // termination is part of the contract
        const r = try chunked.db.sweep(25, .{ .chunk_deletes = 7, .chunk_examines = 9, .max_chunks = 1 });
        deleted += r.deleted;
        examined += r.examined;
        if (r.done) break;
        // Mid-sweep the resume record exists and belongs to this cutoff.
        const st = try chunked.db.retentionState();
        try testing.expect(st != null);
        try testing.expectEqual(@as(Timestamp, 25), st.?.cutoff);
    }

    try testing.expectEqual(@as(usize, 5 * 25), deleted);
    try testing.expectEqual(
        try totalPoints(gpa, &one_shot.db, ids_a),
        try totalPoints(gpa, &chunked.db, ids_b),
    );
    for (ids_a, ids_b) |a, b| {
        const ga = try collect(gpa, &one_shot.db, a, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(ga);
        const gb = try collect(gpa, &chunked.db, b, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(gb);
        try testing.expectEqualSlices(Sample, ga, gb);
    }

    // LINEARITY — the resume position's reason to exist, and the only thing
    // that can see a position which is persisted but stale. Every key a correct
    // sweep examines is either (a) deleted, (b) the one live probe that retires
    // a series — at most `series_count` over the WHOLE sweep, because a correct
    // sweep never returns to a retired series — or (c) the key a chunk stopped
    // on, at most one per chunk. So `examined <= deleted + series + chunks`.
    // A sweep that restarts from the beginning every chunk re-probes every
    // retired series and blows the bound (measured: 175 vs. 130 here).
    try testing.expect(examined <= deleted + 5 + calls);
}

test "retention: resumes across a full close/reopen of the store" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const ids = try seedGrid(&fx, 3, 30);
    defer gpa.free(ids);

    const first = try fx.db.sweep(15, .{ .chunk_deletes = 5, .max_chunks = 1 });
    try testing.expect(!first.done);
    const st = (try fx.db.retentionState()).?;

    try fx.reopen(); // the resume record must be durable, not in-memory state

    const after = (try fx.db.retentionState()).?;
    try testing.expectEqual(st.cutoff, after.cutoff);
    try testing.expectEqualSlices(u8, st.pos(), after.pos());

    const rest = try fx.db.sweep(15, .{ .chunk_deletes = 5 });
    try testing.expect(rest.done);
    try testing.expectEqual(@as(usize, 3 * 15), first.deleted + rest.deleted);
    try testing.expectEqual(@as(?Timestamp, 15), try oldestPoint(gpa, &fx.db, ids));
}

test "retention: a larger cutoff restarts instead of resuming past unexpired data" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const ids = try seedGrid(&fx, 4, 40);
    defer gpa.free(ids);

    // Stop the sweep after it has FINISHED the first series and jumped past
    // that series' still-live tail — 5 deletions (ts 0..4) plus the one probe
    // that says "the rest of series 1 is live", i.e. 6 examines. The resume
    // position now sits at series 2, with series 1's ts 5..39 behind it.
    const partial = try fx.db.sweep(5, .{ .chunk_examines = 6, .max_chunks = 1 });
    try testing.expect(!partial.done);
    try testing.expectEqual(@as(usize, 5), partial.deleted);
    const st = try fx.db.retentionState();
    try testing.expect(st != null);
    const series2_start = codec.seriesStartKey(ids[1]);
    try testing.expectEqualSlices(u8, &series2_start, st.?.pos());

    // Now sweep with a LATER cutoff. Series 1's ts 5..29 lie BEHIND the stored
    // position and are newly expired; honouring that position would strand them
    // for good, because a completed sweep clears the record.
    const wider = try fx.db.sweep(30, .{});
    try testing.expect(wider.done);
    try testing.expectEqual(@as(?Timestamp, 30), try oldestPoint(gpa, &fx.db, ids));
    try testing.expectEqual(@as(usize, 4 * 10), try totalPoints(gpa, &fx.db, ids));
}

test "series ids are allocated atomically — a crash never strands a half-registered series" {
    const gpa = testing.allocator;

    // The claim: the forward index, the reverse index and the id counter are
    // written in ONE transaction, so no crash can expose an id whose reverse
    // entry is missing, or hand out an id the counter has not moved past.
    const CrashMode = @FieldType(kvtree.SimStorage, "crash_mode");
    const modes = [_]CrashMode{ .lose_unsynced, .torn_tail, .reorder_unsynced, .keep_unsynced };
    for (modes) |mode| {
        var crash_at: usize = 0;
        var survived_without_crashing = false;
        while (!survived_without_crashing) : (crash_at += 1) {
            try testing.expect(crash_at < 200);

            var fx = try Fixture.init(gpa);
            defer fx.deinit();
            fx.sim.crash_mode = mode;
            // `reorder_seed` is `u64` and its splitmix64-style mixing constant
            // is genuinely a 64-bit magic number — mix in `u64`, not in
            // `crash_at`'s native `usize` (which the constant doesn't fit on
            // a 32-bit target).
            fx.sim.reorder_seed = 0x51d +% @as(u64, crash_at) *% 0x9e3779b97f4a7c15;

            const first = try fx.db.seriesId("base", &.{});
            fx.sim.ops_until_crash = crash_at;
            if (fx.db.seriesId("victim", &.{.{ .name = "k", .value = "v" }})) |_| {
                survived_without_crashing = true;
            } else |_| {}
            fx.sim.reboot();
            try fx.reopen();

            // The pre-existing series is untouched, whatever happened.
            try testing.expectEqual(first, (try fx.db.lookupSeries("base", &.{})).?);

            // The new one is either absent, or COMPLETE in all three places.
            if (try fx.db.lookupSeries("victim", &.{.{ .name = "k", .value = "v" }})) |id| {
                const canon = try fx.db.seriesCanonical(gpa, id);
                try testing.expect(canon != null);
                defer gpa.free(canon.?);
                var d = try codec.parseCanonical(gpa, canon.?);
                defer d.deinit(gpa);
                try testing.expectEqualStrings("victim", d.name);
                // The counter moved past it, so no later series can reuse the id.
                try testing.expect((try fx.db.nextSeriesId()) > id);
            }

            // Either way the store keeps working: a fresh series gets a fresh id.
            const fresh = try fx.db.seriesId("after", &.{});
            try testing.expect(fresh != first);
            const victim_now = try fx.db.lookupSeries("victim", &.{.{ .name = "k", .value = "v" }});
            if (victim_now) |id| try testing.expect(fresh != id);
        }
    }
}

test "retention: a crash mid-sweep leaves a consistent tree; re-running finishes it" {
    const gpa = testing.allocator;

    // Reference: the same workload swept without interruption.
    var ref: Fixture = try .init(gpa);
    defer ref.deinit();
    const ref_ids = try seedGrid(&ref, 3, 24);
    defer gpa.free(ref_ids);
    _ = try ref.db.sweep(12, .{ .chunk_deletes = 4 });

    // Sweep the crash point across the storage side effects a chunked sweep
    // performs, in every crash mode kv's simulator offers.
    const CrashMode = @FieldType(kvtree.SimStorage, "crash_mode");
    const modes = [_]CrashMode{ .lose_unsynced, .torn_tail, .reorder_unsynced, .keep_unsynced };
    for (modes) |mode| {
        var crash_at: usize = 0;
        var survived_without_crashing = false;
        while (!survived_without_crashing) : (crash_at += 1) {
            try testing.expect(crash_at < 400); // the sweep must outrun the sweep

            var fx = try Fixture.init(gpa);
            defer fx.deinit();
            fx.sim.crash_mode = mode;
            // Same target-relative mixing fix as the sibling test above.
            fx.sim.reorder_seed = 0x7d5b +% @as(u64, crash_at) *% 0x9e3779b97f4a7c15;

            const ids = try seedGrid(&fx, 3, 24);
            defer gpa.free(ids);

            fx.sim.ops_until_crash = crash_at;
            if (fx.db.sweep(12, .{ .chunk_deletes = 4 })) |_| {
                survived_without_crashing = true;
            } else |_| {}
            fx.sim.reboot();

            // Reopen: kvtree's recovery must yield a committed version, and the
            // tsdb layer on top of it must be readable — never a half-chunk.
            try fx.reopen();

            // Whatever survived, no point below the cutoff may coexist with a
            // *later* chunk's deletions in a way that breaks re-running: a
            // second sweep must finish and land exactly on the reference state.
            const finish = try fx.db.sweep(12, .{ .chunk_deletes = 4 });
            try testing.expect(finish.done);
            try testing.expect((try fx.db.retentionState()) == null);

            for (ref_ids, ids) |a, b| {
                const ga = try collect(gpa, &ref.db, a, std.math.minInt(i64), std.math.maxInt(i64));
                defer gpa.free(ga);
                const gb = try collect(gpa, &fx.db, b, std.math.minInt(i64), std.math.maxInt(i64));
                defer gpa.free(gb);
                try testing.expectEqualSlices(Sample, ga, gb);
            }
        }
    }
}

test "retention: chunk_examines bounds work even when nothing expires" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const ids = try seedGrid(&fx, 2, 100);
    defer gpa.free(ids);

    // Cutoff below everything: no deletions at all, and the sweep still
    // terminates in one pass because each live series is skipped wholesale.
    const r = try fx.db.sweep(-1, .{ .chunk_examines = 4 });
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 0), r.deleted);
    try testing.expectEqual(@as(usize, 2 * 100), try totalPoints(gpa, &fx.db, ids));
    // Two series → two probes, not 200.
    try testing.expectEqual(@as(usize, 2), r.examined);
}

test "retention on an empty store completes immediately" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    const r = try fx.db.sweep(1000, .{});
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 0), r.deleted);
    try testing.expectEqual(@as(usize, 0), r.examined);
}

test "retention leaves other tenants of the tree untouched" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();

    // A key outside every tsdb tag — this module must confine itself.
    try fx.tree.put("\xf0user-data", "keep me");
    const ids = try seedGrid(&fx, 2, 10);
    defer testing.allocator.free(ids);

    _ = try fx.db.sweep(std.math.maxInt(i64), .{});
    const v = (try fx.tree.get(testing.allocator, "\xf0user-data")).?;
    defer testing.allocator.free(v);
    try testing.expectEqualStrings("keep me", v);
}

// ── size budget ──────────────────────────────────────────────────────────────

test "liveSize: empty store is zero; grows and shrinks exactly with point count" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    try testing.expectEqual(@as(u64, 0), try fx.db.liveSize());

    const s = try fx.db.seriesId("m", &.{});
    try fx.db.appendMany(s, &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 }, .{ .ts = 3, .value = 3 } });
    try testing.expectEqual(@as(u64, 3 * codec.point_entry_bytes), try fx.db.liveSize());

    _ = try fx.db.sweep(2, .{}); // deletes ts 1 only (strict <)
    try testing.expectEqual(@as(u64, 2 * codec.point_entry_bytes), try fx.db.liveSize());
}

test "sweepToBudget: a no-op when the budget is already met" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    try fx.db.appendMany(s, &.{ .{ .ts = 1, .value = 1 }, .{ .ts = 2, .value = 2 } });
    const size = try fx.db.liveSize();

    const r = try fx.db.sweepToBudget(size, .{}); // exactly at budget
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 0), r.deleted);
    try testing.expectEqual(size, r.before);
    try testing.expectEqual(size, r.after);
    try testing.expectEqual(@as(usize, 2), try totalPoints(gpa, &fx.db, &.{s}));

    const r2 = try fx.db.sweepToBudget(size + 1000, .{}); // budget well above size
    try testing.expect(r2.done);
    try testing.expectEqual(@as(usize, 0), r2.deleted);
}

test "sweepToBudget: drops the globally OLDEST points across series first, not key order" {
    // series A gets the LOWER id (sorts first in key order) but the NEWER
    // timestamps; series B gets the HIGHER id but the OLDER timestamps. A
    // budget sweep that (wrongly) walked key order would delete from A
    // first; the correct, timestamp-driven merge must delete from B.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();

    const a = try fx.db.seriesId("a", &.{}); // id 1 — created first
    const b = try fx.db.seriesId("b", &.{}); // id 2 — created second
    var pts_a: std.ArrayList(Sample) = .empty;
    defer pts_a.deinit(gpa);
    for (0..10) |i| try pts_a.append(gpa, .{ .ts = @intCast(1000 + i), .value = @floatFromInt(i) }); // NEWER
    var pts_b: std.ArrayList(Sample) = .empty;
    defer pts_b.deinit(gpa);
    for (0..10) |i| try pts_b.append(gpa, .{ .ts = @intCast(i), .value = @floatFromInt(i) }); // OLDER
    try fx.db.appendMany(a, pts_a.items);
    try fx.db.appendMany(b, pts_b.items);

    const before = try fx.db.liveSize(); // 20 points
    try testing.expectEqual(@as(u64, 20 * codec.point_entry_bytes), before);

    // Ask to drop exactly 5 points' worth.
    const budget = before - 5 * codec.point_entry_bytes;
    const r = try fx.db.sweepToBudget(budget, .{});
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 5), r.deleted);
    try testing.expectEqual(before, r.before);
    try testing.expectEqual(budget, r.after);

    // Series A (the NEWER data) is untouched...
    try testing.expectEqual(@as(usize, 10), try totalPoints(gpa, &fx.db, &.{a}));
    // ...series B lost exactly its 5 oldest points (ts 0..4), keeping 5..9.
    const gb = try collect(gpa, &fx.db, b, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(gb);
    try testing.expectEqual(@as(usize, 5), gb.len);
    try testing.expectEqual(@as(Timestamp, 5), gb[0].ts);
    try testing.expectEqual(@as(Timestamp, 9), gb[gb.len - 1].ts);
}

test "sweepToBudget: max_deletes bounds one call; a second call finishes the job" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    var pts: std.ArrayList(Sample) = .empty;
    defer pts.deinit(gpa);
    for (0..10) |i| try pts.append(gpa, .{ .ts = @intCast(i), .value = @floatFromInt(i) });
    try fx.db.appendMany(s, pts.items);

    const before = try fx.db.liveSize();
    const budget = before - 8 * codec.point_entry_bytes; // needs 8 deletions

    const r1 = try fx.db.sweepToBudget(budget, .{ .max_deletes = 3 });
    try testing.expect(!r1.done);
    try testing.expectEqual(@as(usize, 3), r1.deleted);

    const r2 = try fx.db.sweepToBudget(budget, .{ .max_deletes = 3 });
    try testing.expect(!r2.done);
    try testing.expectEqual(@as(usize, 3), r2.deleted);

    const r3 = try fx.db.sweepToBudget(budget, .{ .max_deletes = 3 });
    try testing.expect(r3.done);
    try testing.expectEqual(@as(usize, 2), r3.deleted); // 8 - 3 - 3 = 2 left

    try testing.expectEqual(budget, try fx.db.liveSize());
    const got = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 2), got.len);
    try testing.expectEqual(@as(Timestamp, 8), got[0].ts); // the two newest survive
    try testing.expectEqual(@as(Timestamp, 9), got[1].ts);
}

test "persistence: samples survive a real filesystem round trip" {
    const gpa = testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    var fs = kvtree.FsStorage.init(testing.io, tmp.dir);
    {
        var tree = try kvtree.Db.open(gpa, fs.storage(), "ts.kvt", .{});
        defer tree.close();
        var db = Db.init(gpa, &tree);
        defer db.deinit();
        const s = try db.seriesId("disk", &.{.{ .name = "dev", .value = "sda" }});
        for (0..64) |i| try db.append(s, @intCast(i * 10), @floatFromInt(i));
        _ = try db.sweep(200, .{ .chunk_deletes = 3 });
    }

    var tree2 = try kvtree.Db.open(gpa, fs.storage(), "ts.kvt", .{});
    defer tree2.close();
    var db2 = Db.init(gpa, &tree2);
    defer db2.deinit();
    const s2 = (try db2.lookupSeries("disk", &.{.{ .name = "dev", .value = "sda" }})).?;
    const got = try collect(gpa, &db2, s2, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 44), got.len); // 64 points, ts 0..630, cutoff 200
    try testing.expectEqual(@as(Timestamp, 200), got[0].ts);
}

/// A `Storage` wrapper that counts `pread` calls reaching the inner backend
/// — used to prove F4's cache actually skips the tree descent, independent
/// of any allocator-count subtlety.
const CountingStorage = struct {
    inner: kvtree.Storage,
    pread_count: usize = 0,
    /// Counts `sync` calls reaching the inner backend — used to prove
    /// `appendBatch` commits every series in ONE transaction (a constant
    /// number of syncs per call, kvtree's own COW commit protocol,
    /// independent of how many series/points are in the batch) rather than
    /// one transaction per series.
    sync_count: usize = 0,

    fn cast(ctx: *anyopaque) *CountingStorage {
        return @ptrCast(@alignCast(ctx));
    }
    fn vOpen(ctx: *anyopaque, path: []const u8, mode: kvtree.Storage.OpenMode) kvtree.Storage.Error!kvtree.Storage.Handle {
        return cast(ctx).inner.open(path, mode);
    }
    fn vSize(ctx: *anyopaque, h: kvtree.Storage.Handle) kvtree.Storage.Error!u64 {
        return cast(ctx).inner.size(h);
    }
    fn vPread(ctx: *anyopaque, h: kvtree.Storage.Handle, buf: []u8, off: u64) kvtree.Storage.Error!usize {
        const self = cast(ctx);
        self.pread_count += 1;
        return self.inner.pread(h, buf, off);
    }
    fn vWriteAll(ctx: *anyopaque, h: kvtree.Storage.Handle, bytes: []const u8, off: u64) kvtree.Storage.Error!void {
        return cast(ctx).inner.writeAll(h, bytes, off);
    }
    fn vSync(ctx: *anyopaque, h: kvtree.Storage.Handle) kvtree.Storage.Error!void {
        const self = cast(ctx);
        self.sync_count += 1;
        return self.inner.sync(h);
    }
    fn vTruncate(ctx: *anyopaque, h: kvtree.Storage.Handle, len: u64) kvtree.Storage.Error!void {
        return cast(ctx).inner.truncate(h, len);
    }
    fn vClose(ctx: *anyopaque, h: kvtree.Storage.Handle) void {
        cast(ctx).inner.close(h);
    }
    fn vRename(ctx: *anyopaque, old_path: []const u8, new_path: []const u8) kvtree.Storage.Error!void {
        return cast(ctx).inner.rename(old_path, new_path);
    }
    fn vDelete(ctx: *anyopaque, path: []const u8) kvtree.Storage.Error!void {
        return cast(ctx).inner.delete(path);
    }
    fn vSyncDir(ctx: *anyopaque) kvtree.Storage.Error!void {
        return cast(ctx).inner.syncDir();
    }
    fn vTryLockExclusive(ctx: *anyopaque, h: kvtree.Storage.Handle) kvtree.Storage.Error!bool {
        return cast(ctx).inner.tryLockExclusive(h);
    }

    const vtable = kvtree.Storage.VTable{
        .open = vOpen,
        .size = vSize,
        .pread = vPread,
        .writeAll = vWriteAll,
        .sync = vSync,
        .truncate = vTruncate,
        .close = vClose,
        .rename = vRename,
        .delete = vDelete,
        .syncDir = vSyncDir,
        .tryLockExclusive = vTryLockExclusive,
    };

    fn storage(self: *CountingStorage) kvtree.Storage {
        return .{ .ctx = self, .vtable = &vtable };
    }
};

test "F4: a resolved series id is served from the in-memory cache, not a repeat tree descent" {
    const gpa = testing.allocator;
    var sim = kvtree.SimStorage.init(gpa);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var counting = CountingStorage{ .inner = sim.storage() };
    var tree = try kvtree.Db.open(gpa, counting.storage(), "series.kvt", .{});
    defer tree.close();
    var db = Db.init(gpa, &tree);
    defer db.deinit();

    const labels = [_]Label{ .{ .name = "region", .value = "eu" }, .{ .name = "host", .value = "a1" } };
    const id1 = try db.seriesId("cpu", &labels);

    const before = counting.pread_count;
    const id2 = (try db.lookupSeries("cpu", &labels)).?;
    try testing.expectEqual(id1, id2);

    // The cache answered without a single further `pread` reaching the
    // backend — no tree descent happened at all for the repeat lookup.
    try testing.expectEqual(before, counting.pread_count);
}

test "F5: sweepChunk's delete scratch is retained across chunks, not alloc/free per chunk" {
    const gpa = testing.allocator;
    var sim = kvtree.SimStorage.init(gpa);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var tree = try kvtree.Db.open(gpa, sim.storage(), "series.kvt", .{});
    defer tree.close();

    // A separate FailingAllocator (never fails; just counts) as the tsdb
    // layer's OWN allocator, isolated from `tree`'s internal allocator
    // (`kvtree.Db.cursor`/`begin` use the gpa `tree` was opened with, not
    // `Db.gpa`) — so every counted allocation is attributable to this
    // layer: `sweepChunk`'s scratch and the handful of fixed per-sweep
    // calls (`resumePosition`'s one `tree.get`), not tree internals.
    var fa = std.testing.FailingAllocator.init(gpa, .{});
    var db = Db.init(fa.allocator(), &tree);
    defer db.deinit();

    // Seed enough points that a small `chunk_deletes` forces several
    // chunks per series, all pure-delete chunks (well below any cutoff).
    var name_buf: [16]u8 = undefined;
    var batch: std.ArrayList(Sample) = .empty;
    defer batch.deinit(gpa);
    for (0..3) |i| {
        const nm = try std.mem.print(&name_buf, "s{d}", .{i});
        const id = try db.seriesId(nm, &.{});
        batch.clearRetainingCapacity();
        for (0..30) |t| try batch.append(gpa, .{ .ts = @intCast(t), .value = @floatFromInt(t) });
        try db.appendMany(id, batch.items);
    }

    var pos = try db.resumePosition(1000);
    const opts = Db.SweepOptions{ .chunk_deletes = 10, .chunk_examines = 10 };

    // First chunk: the scratch buffer grows from empty to `chunk_deletes`
    // capacity — the one place an allocation is expected.
    const before1 = fa.allocations;
    const c1 = try db.sweepChunk(1000, opts, &pos);
    const delta1 = fa.allocations - before1;
    try testing.expectEqual(@as(usize, 10), c1.deleted);

    // Second chunk: same shape of work (10 deletes), but the scratch
    // buffer already has the capacity from chunk 1 — `clearRetainingCapacity`
    // reuses it, so this chunk must allocate strictly less than chunk 1.
    const before2 = fa.allocations;
    const c2 = try db.sweepChunk(1000, opts, &pos);
    const delta2 = fa.allocations - before2;
    try testing.expectEqual(@as(usize, 10), c2.deleted);

    try testing.expect(delta2 < delta1);
}

test "F1: CorruptIndex/CorruptPoint reject paths actually fire on a malformed value written directly through the tree" {
    // Every corruption reject path (CorruptIndex, CorruptPoint) is
    // declared and documented in SPEC.md as the module's fail-closed
    // story, but nothing ever constructed the malformed bytes that would
    // exercise them — the reject branches were dead code as far as the
    // suite could tell. Write directly through the underlying kvtree at
    // the module's own known key shapes (bypassing tsdb's own API, which
    // never itself produces malformed values) and confirm each guard
    // actually returns its documented typed error.
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    const gpa = testing.allocator;

    // ── CorruptIndex via lookupSeries: index value must be exactly 8 bytes ──
    {
        var idx_key: std.ArrayList(u8) = .empty;
        defer idx_key.deinit(gpa);
        try fx.db.indexKey(&idx_key, "bad-index", &.{});
        try fx.tree.put(idx_key.items, "\x01\x02\x03"); // 3 bytes, not 8
        try testing.expectError(error.CorruptIndex, fx.db.lookupSeries("bad-index", &.{}));
    }

    // ── CorruptIndex via retentionState: header too short ──────────────────
    {
        try fx.tree.put(&codec.meta_key_retention, "\x01\x00\x00\x00"); // < 1+8 bytes
        try testing.expectError(error.CorruptIndex, fx.db.retentionState());
    }

    // ── CorruptIndex via retentionState: wrong version byte ────────────────
    {
        var v: [1 + 8 + 3]u8 = undefined;
        v[0] = 0x99; // not version 1
        @memset(v[1..9], 0);
        @memset(v[9..12], 0xAA); // any nonempty resume-key filler
        try fx.tree.put(&codec.meta_key_retention, &v);
        try testing.expectError(error.CorruptIndex, fx.db.retentionState());
    }

    // ── CorruptIndex via retentionState: empty resume key ──────────────────
    {
        var v: [1 + 8]u8 = undefined;
        v[0] = 1;
        @memset(v[1..9], 0);
        try fx.tree.put(&codec.meta_key_retention, &v);
        try testing.expectError(error.CorruptIndex, fx.db.retentionState());
    }
    try fx.tree.del(&codec.meta_key_retention); // clean up for the next section

    // ── CorruptPoint via Range.next: point value must be exactly 8 bytes ───
    {
        const s = try fx.db.seriesId("bad-point", &.{});
        const key = codec.pointKey(s, 42);
        try fx.tree.put(&key, "\x01\x02\x03\x04"); // 4 bytes, not 8
        var r = try fx.db.range(s, 0, 1000);
        defer r.deinit();
        try testing.expectError(error.CorruptPoint, r.next());
    }
}

test "retention bounds the file: appending and sweeping at the same rate reaches a steady size" {
    // The measurement, as a test: 1000 points in and 1000 swept
    // per round grew the file ~60 KiB a round, linearly, because kvtree kept
    // the leaves the sweep emptied and a series never writes below its
    // cutoff again. kvtree now drops emptied leaves, so their pages recycle.
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    const s = try fx.db.seriesId("cpu", &.{});

    const per_round = 1000;
    const live_rounds = 4;
    var points: [per_round]Sample = undefined;
    var hw: [2]u64 = undefined;
    var round: i64 = 0;
    while (round < 80) : (round += 1) {
        for (&points, 0..) |*p, i| p.* = .{ .ts = round * per_round + @as(i64, @intCast(i)), .value = @floatFromInt(i) };
        try fx.db.appendBatch(&.{.{ .series = s, .points = &points }});
        _ = try fx.db.sweep((round - live_rounds + 1) * per_round, .{});
        if (round == 39) hw[0] = fx.tree.meta_rec.high_water;
        if (round == 79) hw[1] = fx.tree.meta_rec.high_water;
    }
    try testing.expectEqual(hw[0], hw[1]);
    const got = try collect(testing.allocator, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer testing.allocator.free(got);
    try testing.expectEqual(@as(usize, live_rounds * per_round), got.len);
    try testing.expectEqual(@as(i64, (80 - live_rounds) * per_round), got[0].ts);
}

// ── compaction (§5b) ─────────────────────────────────────────────────────────

/// Every block of every series, checked: key = its last sample, header first
/// = its first sample, strictly ascending inside, and blocks of one series
/// never overlap (each starts after the previous one ends). Returns the count.
fn checkBlockInvariants(db: *Db) !usize {
    var cur = try db.tree.cursor();
    defer cur.deinit();
    try cur.seek(&[_]u8{codec.tag_block});
    var n: usize = 0;
    var prev_series: ?SeriesId = null;
    var prev_last: Timestamp = 0;
    while (try cur.next()) |e| {
        const bk = codec.decodeBlockKey(e.key) orelse break;
        var rd = try chunk.Reader.init(e.val);
        var first: ?Timestamp = null;
        var last: Timestamp = 0;
        var count: u32 = 0;
        while (try rd.next()) |s| {
            if (first == null) first = s.ts else try testing.expect(s.ts > last);
            last = s.ts;
            count += 1;
        }
        try testing.expectEqual(@as(u32, rd.count()), count);
        try testing.expectEqual(bk.ts, last);
        try testing.expectEqual(first.?, try chunk.firstTs(e.val));
        if (prev_series != null and prev_series.? == bk.series) try testing.expect(first.? > prev_last);
        prev_series = bk.series;
        prev_last = last;
        n += 1;
    }
    return n;
}

fn rawCount(db: *Db) !usize {
    var cur = try db.tree.cursor();
    defer cur.deinit();
    try cur.seek(&[_]u8{codec.tag_point});
    var n: usize = 0;
    while (try cur.next()) |e| {
        _ = codec.decodePointKey(e.key) orelse break;
        n += 1;
    }
    return n;
}

test "compact: a regular series packs into blocks, reads back bit-exact, and live size drops below a tenth" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("cpu", &.{.{ .name = "host", .value = "a" }});
    var pts: std.ArrayList(Sample) = .empty;
    defer pts.deinit(gpa);
    // A 15 s scrape of a slowly moving gauge, plus one NaN and a -0.0.
    for (0..3000) |i| try pts.append(gpa, .{
        .ts = 1_700_000_000_000 + @as(i64, @intCast(i)) * 15_000,
        .value = if (i == 7) std.math.nan(f64) else if (i == 8) -0.0 else 40.0 + @as(f64, @floatFromInt(i % 17)) * 0.25,
    });
    try fx.db.appendMany(s, pts.items);
    const raw_size = try fx.db.liveSize();
    try testing.expectEqual(@as(u64, 3000) * codec.point_entry_bytes, raw_size);

    const res = try fx.db.compact(std.math.maxInt(i64), .{});
    try testing.expect(res.done);
    try testing.expectEqual(@as(usize, 3000), res.compacted);
    try testing.expectEqual(@as(usize, 0), try rawCount(&fx.db));
    try testing.expect(try checkBlockInvariants(&fx.db) >= 3); // ≤ 1024 samples per block

    const got = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    try testing.expectEqual(pts.items.len, got.len);
    for (pts.items, got) |want, have| {
        try testing.expectEqual(want.ts, have.ts);
        try testing.expectEqual(@as(u64, @bitCast(want.value)), @as(u64, @bitCast(have.value)));
    }
    const packed_size = try fx.db.liveSize();
    try testing.expect(packed_size * 10 < raw_size);

    // A window in the middle, cut inside a block, is still exact and half-open.
    const mid = try collect(gpa, &fx.db, s, pts.items[1500].ts, pts.items[1510].ts);
    defer gpa.free(mid);
    try testing.expectEqual(@as(usize, 10), mid.len);
    try testing.expectEqual(pts.items[1500].ts, mid[0].ts);

    // Persisted: a reopen reads the same.
    try fx.reopen();
    const again = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(again);
    try testing.expectEqual(got.len, again.len);
}

test "range: no block cursor while the store has no block; a compact through another Db is seen at once" {
    // the terminal-UI consumer repin A/B: every `range` used to seek a second
    // cursor into the block keyspace, 1.37x task-clock on small scans of a
    // store never compacted. The shortcut is keyed on the kvtree version, so a
    // second `Db` over the same tree compacting must not make the first miss
    // blocks.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..100) |i| try fx.db.append(s, @intCast(i), @floatFromInt(i));

    var r1 = try fx.db.range(s, 0, 1000);
    try testing.expect(r1.bcur == null);
    r1.deinit();
    const v = fx.db.no_blocks_at.?;
    var r2 = try fx.db.range(s, 0, 1000); // same version: no re-check either
    try testing.expect(r2.bcur == null);
    try testing.expectEqual(v, fx.db.no_blocks_at.?);
    var n: usize = 0;
    while (try r2.next()) |_| n += 1;
    r2.deinit();
    try testing.expectEqual(@as(usize, 100), n);

    // Another Db over the same tree compacts; ours still holds `no_blocks_at`.
    var other = Db.init(gpa, fx.tree);
    defer other.deinit();
    const res = try other.compact(64, .{ .min_run = 64 });
    try testing.expectEqual(@as(usize, 64), res.compacted);
    try testing.expect(fx.db.no_blocks_at != null and !fx.db.blocks_seen);

    var r3 = try fx.db.range(s, 0, 1000);
    defer r3.deinit();
    try testing.expect(r3.bcur != null);
    n = 0;
    var want: Timestamp = 0;
    while (try r3.next()) |p| : (n += 1) {
        try testing.expectEqual(want, p.ts);
        want += 1;
    }
    try testing.expectEqual(@as(usize, 100), n); // 64 from the block, 36 raw
    try testing.expect(fx.db.blocks_seen);
}

test "compact: a short tail after the last block stays raw until min_run samples are below the horizon" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..30) |i| try fx.db.append(s, @intCast(i), 1);
    var res = try fx.db.compact(1000, .{ .min_run = 64 });
    try testing.expectEqual(@as(usize, 0), res.compacted);
    try testing.expectEqual(@as(usize, 30), try rawCount(&fx.db));
    for (30..100) |i| try fx.db.append(s, @intCast(i), 1);
    // The horizon still splits it: only samples below 64 count.
    res = try fx.db.compact(63, .{ .min_run = 64 });
    try testing.expectEqual(@as(usize, 0), res.compacted);
    res = try fx.db.compact(64, .{ .min_run = 64 });
    try testing.expectEqual(@as(usize, 64), res.compacted);
    try testing.expectEqual(@as(usize, 36), try rawCount(&fx.db)); // 64..99 stay raw
    try testing.expectEqual(@as(usize, 1), try checkBlockInvariants(&fx.db));
}

test "compact: an overwrite after compaction wins on read, and the next compaction merges it into the block" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..200) |i| try fx.db.append(s, @as(i64, @intCast(i)) * 10, @floatFromInt(i));
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try testing.expectEqual(@as(usize, 0), try rawCount(&fx.db));

    try fx.db.append(s, 500, -1); // overwrite a compacted sample
    try fx.db.append(s, 505, -2); // a late sample inside the block's span
    var got = try collect(gpa, &fx.db, s, 490, 520);
    try testing.expectEqualSlices(Sample, &.{
        .{ .ts = 490, .value = 49 }, .{ .ts = 500, .value = -1 }, .{ .ts = 505, .value = -2 }, .{ .ts = 510, .value = 51 },
    }, got);
    gpa.free(got);

    const res = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try testing.expectEqual(@as(usize, 2), res.compacted);
    try testing.expectEqual(@as(usize, 0), try rawCount(&fx.db));
    _ = try checkBlockInvariants(&fx.db);
    got = try collect(gpa, &fx.db, s, 490, 520);
    defer gpa.free(got);
    try testing.expectEqualSlices(Sample, &.{
        .{ .ts = 490, .value = 49 }, .{ .ts = 500, .value = -1 }, .{ .ts = 505, .value = -2 }, .{ .ts = 510, .value = 51 },
    }, got);
}

test "compact: samples between two blocks become their own block without overlapping either" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..100) |i| try fx.db.append(s, @intCast(i), 1);
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    for (1000..1100) |i| try fx.db.append(s, @intCast(i), 2);
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    // Late data in the gap, and one sample older than every block.
    for (500..510) |i| try fx.db.append(s, @intCast(i), 3);
    try fx.db.append(s, -5, 4);
    // The gap run is placed even though it is shorter than min_run.
    const res = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 64 });
    try testing.expectEqual(@as(usize, 11), res.compacted);
    try testing.expectEqual(@as(usize, 4), try checkBlockInvariants(&fx.db));
    const got = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 211), got.len);
    try testing.expectEqual(@as(i64, -5), got[0].ts);
}

test "compact + retention: whole expired blocks go, a straddling block keeps its suffix, chunked equals one-shot" {
    const gpa = testing.allocator;
    var one: Fixture = try .init(gpa);
    defer one.deinit();
    var chunked: Fixture = try .init(gpa);
    defer chunked.deinit();
    for ([_]*Fixture{ &one, &chunked }) |fx| {
        for (0..3) |k| {
            const s = try fx.db.seriesId("m", &.{.{ .name = "k", .value = &.{@as(u8, '0') + @as(u8, @intCast(k))} }});
            for (0..2500) |i| try fx.db.append(s, @intCast(i), @floatFromInt(i * (k + 1)));
            _ = try fx.db.compact(2400, .{ .min_run = 1 }); // 2400..2499 stay raw
        }
    }
    const r1 = try one.db.sweep(1500, .{});
    try testing.expect(r1.done);
    try testing.expectEqual(@as(usize, 3 * 1500), r1.deleted);
    var rc: Db.SweepResult = .{};
    while (!rc.done) rc = try chunked.db.sweep(1500, .{ .chunk_deletes = 1, .max_chunks = 1 });
    for (1..4) |id| {
        const a = try collect(gpa, &one.db, id, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(a);
        const b = try collect(gpa, &chunked.db, id, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(b);
        try testing.expectEqual(@as(usize, 1000), a.len);
        try testing.expectEqual(@as(i64, 1500), a[0].ts);
        try testing.expectEqualSlices(Sample, a, b);
    }
    _ = try checkBlockInvariants(&one.db);
    _ = try checkBlockInvariants(&chunked.db);
    try testing.expectEqual(try one.db.liveSize(), try chunked.db.liveSize());
}

test "compact + sweepToBudget: whole blocks go oldest-first across series, and the accounting is exact" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const old = try fx.db.seriesId("old", &.{});
    const new = try fx.db.seriesId("new", &.{});
    for (0..2000) |i| try fx.db.append(old, @intCast(i), 1); // older data, lower id
    for (0..2000) |i| try fx.db.append(new, @as(i64, @intCast(i)) + 10_000, 2);
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    const before = try fx.db.liveSize();
    const r = try fx.db.sweepToBudget(before / 2, .{});
    try testing.expect(r.done);
    try testing.expectEqual(try fx.db.liveSize(), r.after);
    // Everything of `old` goes before anything of `new`.
    const left_old = try collect(gpa, &fx.db, old, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(left_old);
    const left_new = try collect(gpa, &fx.db, new, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(left_new);
    try testing.expect(left_old.len == 0 or left_new.len == 2000);
    try testing.expectEqual(@as(usize, 4000) - r.deleted, left_old.len + left_new.len);
}

test "compact: model check — random appends, overwrites, compactions, sweeps and windows agree with a map" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(0x75db_c0de);
    const rnd = prng.random();
    var round: usize = 0;
    while (round < 12) : (round += 1) {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        var ids: [3]SeriesId = undefined;
        var model: [3]std.AutoArrayHashMapUnmanaged(Timestamp, u64) = @splat(.empty);
        defer for (&model) |*m| m.deinit(gpa);
        for (&ids, 0..) |*id, k| id.* = try fx.db.seriesId("m", &.{.{ .name = "k", .value = &.{@as(u8, '0') + @as(u8, @intCast(k))} }});
        var horizon: Timestamp = 0;
        var step: usize = 0;
        while (step < 120) : (step += 1) {
            const k = rnd.uintLessThan(usize, 3);
            switch (rnd.uintLessThan(u8, 10)) {
                0...4 => { // a batch of appends around a moving front, some late, some overwrites
                    var batch: [40]Sample = undefined;
                    const n = rnd.uintLessThan(usize, batch.len) + 1;
                    for (batch[0..n]) |*b| {
                        const late = rnd.uintLessThan(u8, 5) == 0;
                        // An overwrite of a timestamp the series already has —
                        // often a block's first sample, the tie review H1 is about.
                        const over = model[k].count() != 0 and rnd.uintLessThan(u8, 4) == 0;
                        const ts: Timestamp = if (over)
                            model[k].keys()[rnd.uintLessThan(usize, model[k].count())]
                        else if (late) rnd.intRangeLessThan(i64, -50, horizon + 1) else horizon + rnd.intRangeLessThan(i64, 0, 30);
                        b.* = .{ .ts = ts, .value = @bitCast(rnd.int(u64) & 0xfff0_0000_0000_ffff) };
                    }
                    // appendMany keeps the LAST write of a duplicated ts in a batch.
                    try fx.db.appendMany(ids[k], batch[0..n]);
                    for (batch[0..n]) |b| try model[k].put(gpa, b.ts, @bitCast(b.value));
                    horizon += rnd.intRangeLessThan(i64, 0, 25);
                },
                5, 6 => _ = try fx.db.compact(horizon - rnd.intRangeLessThan(i64, 0, 40), .{
                    .min_run = rnd.uintLessThan(usize, 80) + 1,
                    .chunk_points = rnd.uintLessThan(usize, 300) + 1,
                }),
                7 => {
                    const cutoff = horizon - rnd.intRangeLessThan(i64, 50, 400);
                    var rr: Db.SweepResult = .{};
                    while (!rr.done) rr = try fx.db.sweep(cutoff, .{ .chunk_deletes = rnd.uintLessThan(usize, 50) + 1, .max_chunks = 1 });
                    for (&model) |*m| {
                        var i: usize = 0;
                        while (i < m.count()) {
                            if (m.keys()[i] < cutoff) m.swapRemoveAt(i) else i += 1;
                        }
                    }
                },
                8 => {
                    // A budget drops whole entries oldest-first; which ones is
                    // the store's choice, so the check is one-sided: nothing
                    // it still returns may differ from the model (no
                    // overwritten value may come back — review H1); then the
                    // model adopts what is left.
                    const live = try fx.db.liveSize();
                    _ = try fx.db.sweepToBudget(live * rnd.uintLessThan(u64, 100) / 100, .{
                        .chunk_deletes = rnd.uintLessThan(usize, 5) + 1,
                    });
                    for (ids, 0..) |id, m| {
                        const all = try collect(gpa, &fx.db, id, std.math.minInt(i64), std.math.maxInt(i64));
                        defer gpa.free(all);
                        for (all) |g| {
                            const want = model[m].get(g.ts) orelse return error.TestUnexpectedResult;
                            try testing.expectEqual(want, @as(u64, @bitCast(g.value)));
                        }
                        model[m].clearRetainingCapacity();
                        for (all) |g| try model[m].put(gpa, g.ts, @bitCast(g.value));
                    }
                },
                else => {}, // a read-only step
            }
            // Every series, any window: the store equals the model.
            _ = try checkBlockInvariants(&fx.db);
            for (ids, 0..) |id, m| {
                const lo = rnd.intRangeLessThan(i64, -60, horizon + 10);
                const hi = lo + rnd.intRangeLessThan(i64, 0, 400);
                var want: std.ArrayList(Sample) = .empty;
                defer want.deinit(gpa);
                for (model[m].keys(), model[m].values()) |ts, v| if (ts >= lo and ts < hi) try want.append(gpa, .{ .ts = ts, .value = @bitCast(v) });
                std.mem.sort(Sample, want.items, {}, struct {
                    fn lt(_: void, x: Sample, y: Sample) bool {
                        return x.ts < y.ts;
                    }
                }.lt);
                const got = try collect(gpa, &fx.db, id, lo, hi);
                defer gpa.free(got);
                try testing.expectEqual(want.items.len, got.len);
                for (want.items, got) |w, g| {
                    try testing.expectEqual(w.ts, g.ts);
                    try testing.expectEqual(@as(u64, @bitCast(w.value)), @as(u64, @bitCast(g.value)));
                }
            }
        }
    }
}

test "compact: a crash at any storage effect leaves every sample exactly once; re-running finishes it" {
    const gpa = testing.allocator;
    var ref: Fixture = try .init(gpa);
    defer ref.deinit();
    const ref_ids = try seedGrid(&ref, 3, 300);
    defer gpa.free(ref_ids);
    const ref_before = try collectAll(gpa, &ref.db, ref_ids);
    defer freeAll(gpa, ref_before);
    _ = try ref.db.compact(std.math.maxInt(i64), .{ .min_run = 1, .chunk_points = 200 });

    const CrashMode = @FieldType(kvtree.SimStorage, "crash_mode");
    const modes = [_]CrashMode{ .lose_unsynced, .torn_tail, .reorder_unsynced, .keep_unsynced };
    for (modes) |mode| {
        var crash_at: usize = 0;
        var survived_without_crashing = false;
        while (!survived_without_crashing) : (crash_at += 1) {
            try testing.expect(crash_at < 400);
            var fx = try Fixture.init(gpa);
            defer fx.deinit();
            fx.sim.crash_mode = mode;
            fx.sim.reorder_seed = 0x6c1f +% @as(u64, crash_at) *% 0x9e3779b97f4a7c15;
            const ids = try seedGrid(&fx, 3, 300);
            defer gpa.free(ids);

            fx.sim.ops_until_crash = crash_at;
            if (fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1, .chunk_points = 200 })) |_| {
                survived_without_crashing = true;
            } else |_| {}
            fx.sim.reboot();
            try fx.reopen();

            // Whatever committed, every sample is there exactly once.
            const mid = try collectAll(gpa, &fx.db, ids);
            defer freeAll(gpa, mid);
            for (ref_before, mid) |a, b| try testing.expectEqualSlices(Sample, a, b);
            _ = try checkBlockInvariants(&fx.db);

            const fin = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1, .chunk_points = 200 });
            try testing.expect(fin.done);
            try testing.expectEqual(@as(usize, 0), try rawCount(&fx.db));
            const after = try collectAll(gpa, &fx.db, ids);
            defer freeAll(gpa, after);
            for (ref_before, after) |a, b| try testing.expectEqualSlices(Sample, a, b);
        }
    }
}

fn collectAll(gpa: Allocator, db: *Db, ids: []const SeriesId) ![][]Sample {
    const out = try gpa.alloc([]Sample, ids.len);
    for (ids, out) |id, *o| o.* = try collect(gpa, db, id, std.math.minInt(i64), std.math.maxInt(i64));
    return out;
}

fn freeAll(gpa: Allocator, all: [][]Sample) void {
    for (all) |a| gpa.free(a);
    gpa.free(all);
}

test "deleteSeries: raw and compacted samples and both index entries go; the id is not reused; other series untouched" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const keep = try fx.db.seriesId("keep", &.{});
    const gone = try fx.db.seriesId("gone", &.{.{ .name = "a", .value = "1" }});
    for (0..3000) |i| {
        try fx.db.append(keep, @intCast(i), 1);
        try fx.db.append(gone, @intCast(i), 2);
    }
    _ = try fx.db.compact(2000, .{ .min_run = 1 }); // both partitions populated
    const before_keep = try fx.db.liveSize();

    // Small chunks: several transactions, the index removed only by the last.
    const r = try fx.db.deleteSeries(gone, .{ .chunk_deletes = 3 });
    try testing.expect(r.existed);
    try testing.expectEqual(@as(usize, 3000), r.deleted);
    try testing.expect(r.chunks > 1);
    try testing.expect((try fx.db.lookupSeries("gone", &.{.{ .name = "a", .value = "1" }})) == null);
    try testing.expect((try fx.db.seriesCanonical(gpa, gone)) == null);
    const none = try collect(gpa, &fx.db, gone, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(none);
    try testing.expectEqual(@as(usize, 0), none.len);
    const kept = try collect(gpa, &fx.db, keep, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(kept);
    try testing.expectEqual(@as(usize, 3000), kept.len);
    try testing.expect(try fx.db.liveSize() < before_keep);

    var it = try fx.db.seriesIterator();
    defer it.deinit();
    var n: usize = 0;
    while (try it.next(gpa)) |e_val| {
        var e = e_val;
        defer e.deinit(gpa);
        try testing.expectEqual(keep, e.id);
        n += 1;
    }
    try testing.expectEqual(@as(usize, 1), n);

    // Re-registering the name gets a fresh id with no stale samples, also
    // through the in-memory cache that had the old id.
    const again = try fx.db.seriesId("gone", &.{.{ .name = "a", .value = "1" }});
    try testing.expect(again != gone);
    const fresh = try collect(gpa, &fx.db, again, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(fresh);
    try testing.expectEqual(@as(usize, 0), fresh.len);
    // Deleting an unknown or already deleted id is a no-op.
    try testing.expect(!(try fx.db.deleteSeries(gone, .{})).existed);
}

// ── mutation-audit additions ────────────────────────────────────

fn blockBytesInTree(db: *Db) !u64 {
    var cur = try db.tree.cursor();
    defer cur.deinit();
    try cur.seek(&[_]u8{codec.tag_block});
    var bytes: u64 = 0;
    while (try cur.next()) |e| {
        _ = codec.decodeBlockKey(e.key) orelse break;
        bytes += e.val.len + e.key.len;
    }
    return bytes;
}

test "compact: chunk_points, chunk_examines and max_chunks bound a call exactly; the raw tail above the horizon is skipped by one seek" {
    // Kills: `>=` -> `>` on the two chunk caps and on max_chunks, and a
    // dropped reseek after the horizon (the tail would be read and counted).
    const gpa = testing.allocator;
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (0..10) |i| try fx.db.append(s, @intCast(i), 1);
        for (100..105) |i| try fx.db.append(s, @intCast(i), 1);
        const res = try fx.db.compact(50, .{ .min_run = 1, .chunk_points = 3 });
        try testing.expect(res.done);
        try testing.expectEqual(@as(usize, 10), res.compacted);
        try testing.expectEqual(@as(usize, 4), res.chunks); // 3 + 3 + 3 + 1
        try testing.expectEqual(@as(usize, 4), res.blocks_written);
        // 10 below the horizon, then ONE tail key read before the skip.
        try testing.expectEqual(@as(usize, 11), res.examined);
        try testing.expectEqual(@as(usize, 5), try rawCount(&fx.db));
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (0..10) |i| try fx.db.append(s, @intCast(i), 1);
        for (100..105) |i| try fx.db.append(s, @intCast(i), 1);
        const res = try fx.db.compact(50, .{ .min_run = 1, .chunk_examines = 4 });
        try testing.expect(res.done);
        try testing.expectEqual(@as(usize, 10), res.compacted);
        try testing.expectEqual(@as(usize, 3), res.blocks_written); // 4 + 4 + 2
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (0..10) |i| try fx.db.append(s, @intCast(i), 1);
        var res = try fx.db.compact(50, .{ .min_run = 1, .chunk_points = 3, .max_chunks = 2 });
        try testing.expect(!res.done);
        try testing.expectEqual(@as(usize, 2), res.chunks);
        try testing.expectEqual(@as(usize, 6), res.compacted);
        res = try fx.db.compact(50, .{ .min_run = 1, .chunk_points = 3 });
        try testing.expect(res.done);
        try testing.expectEqual(@as(usize, 4), res.compacted);
    }
}

test "compact: merging late samples into a full block splits it, counts every piece, and sizes the merge buffer by the raw count" {
    // Kills: merge `blocks_written` drift, an uncounted BlockFull split, and a
    // merge buffer that ignores raw.len (2024 samples > any growth slack).
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..1024) |i| try fx.db.append(s, @as(i64, @intCast(i)) * 10, 1);
    var res = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try testing.expectEqual(@as(usize, 1), res.blocks_written); // exactly max_block_samples
    for (0..1000) |k| try fx.db.append(s, @as(i64, @intCast(k)) * 10 + 5, 1); // inside the span
    res = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try testing.expectEqual(@as(usize, 1000), res.compacted);
    try testing.expectEqual(@as(usize, 2), res.blocks_written); // 1024 + 1000
    try testing.expectEqual(@as(usize, 2), try checkBlockInvariants(&fx.db));
    try testing.expectEqual(@as(usize, 0), try rawCount(&fx.db));
    const got = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 2024), got.len);
}

test "compact: a block whose last sample disagrees with its key is CorruptPoint, not silently merged" {
    // Kills: the last-vs-key check in mergeIntoBlock dropped.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    var w = chunk.Writer.init();
    for ([_]Timestamp{ 10, 20, 30 }) |t| try w.append(.{ .ts = t, .value = 1 });
    try fx.tree.put(&codec.blockKey(s, 35), w.bytes()); // key says 35, last sample is 30
    try fx.db.append(s, 15, 2);
    try testing.expectError(error.CorruptPoint, fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 }));
    try testing.expectEqual(@as(usize, 1), try rawCount(&fx.db)); // rolled back
}

test "Range: a Range moved to new memory mid-block keeps decoding (the reader is rebound every use)" {
    // Kills: `rd.rebind` removed from fillBlock.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..100) |i| try fx.db.append(s, @intCast(i), @floatFromInt(i));
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    var rng = try fx.db.range(s, std.math.minInt(i64), std.math.maxInt(i64));
    for (0..5) |i| try testing.expectEqual(@as(Timestamp, @intCast(i)), (try rng.next()).?.ts);
    const moved = try gpa.create(Range);
    defer gpa.destroy(moved);
    moved.* = rng;
    @memset(std.mem.asBytes(&rng), 0xAA); // the old copy's block buffer is garbage now
    defer moved.deinit();
    var i: usize = 5;
    while (try moved.next()) |smp| : (i += 1) {
        try testing.expectEqual(@as(Timestamp, @intCast(i)), smp.ts);
        try testing.expectEqual(@as(f64, @floatFromInt(i)), smp.value);
    }
    try testing.expectEqual(@as(usize, 100), i);
}

test "series id maxInt: compact, sweep and reads survive the next-series overflow edge in both partitions" {
    // Kills: the maxInt-series guards in sweepChunk (raw and block branch)
    // dropped -- `series + 1` would overflow and panic.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const top: SeriesId = std.math.maxInt(SeriesId);
    for (0..10) |i| try fx.db.append(top, @intCast(i), @floatFromInt(i));
    const c = try fx.db.compact(5, .{ .min_run = 1 });
    try testing.expect(c.done);
    try testing.expectEqual(@as(usize, 5), c.compacted);
    const r = try fx.db.sweep(3, .{});
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 3), r.deleted); // 0, 1, 2 of the block
    const got = try collect(gpa, &fx.db, top, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 7), got.len);
    try testing.expectEqual(@as(Timestamp, 3), got[0].ts);
    try testing.expectEqual(@as(Timestamp, 9), got[6].ts);
}

test "sweep: a malformed key in the block tag range ends the scan instead of looping" {
    // Kills: `<` -> `<=` on the leave-the-raw-partition test (it would re-seek
    // to the first block forever).
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..10) |i| try fx.db.append(s, @intCast(i), 1);
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try fx.tree.put(&[_]u8{ codec.tag_block, 0xff }, "x");
    const r = try fx.db.sweep(5, .{});
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 5), r.deleted);
    const got = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 5), got.len);
}

test "sweep: chunk_deletes bounds the deletes of one chunk exactly" {
    // Kills: `>=` -> `>` on the sweepChunk delete cap.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..10) |i| try fx.db.append(s, @intCast(i), 1);
    const r = try fx.db.sweep(5, .{ .chunk_deletes = 2 });
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 5), r.deleted);
    try testing.expectEqual(@as(usize, 3), r.chunks); // 2 + 2 + 1
}

test "liveSize: a block entry counts its key and value bytes exactly, next to the raw points" {
    // Kills: the block scan seeking the wrong tag, and a dropped key length.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..300) |i| try fx.db.append(s, @intCast(i), @floatFromInt(i % 7));
    _ = try fx.db.compact(200, .{ .min_run = 1 });
    const packed_bytes = try blockBytesInTree(&fx.db);
    try testing.expect(packed_bytes > 0);
    try testing.expectEqual(@as(usize, 100), try rawCount(&fx.db));
    try testing.expectEqual(100 * codec.point_entry_bytes + packed_bytes, try fx.db.liveSize());
}

test "sweepToBudget: equal timestamps go lowest series id first" {
    // Kills: the series tie-break reversed.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const a = try fx.db.seriesId("a", &.{});
    const b = try fx.db.seriesId("b", &.{});
    for ([_]SeriesId{ a, b }) |id| {
        try fx.db.append(id, 100, 1);
        try fx.db.append(id, 200, 2);
    }
    const before = try fx.db.liveSize();
    const r = try fx.db.sweepToBudget(before - codec.point_entry_bytes, .{});
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 1), r.deleted);
    const got_a = try collect(gpa, &fx.db, a, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got_a);
    try testing.expectEqual(@as(usize, 1), got_a.len);
    try testing.expectEqual(@as(Timestamp, 200), got_a[0].ts);
    const got_b = try collect(gpa, &fx.db, b, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got_b);
    try testing.expectEqual(@as(usize, 2), got_b.len);
}

test "sweepToBudget: on a timestamp tie the block goes before the raw point that shadows it (review H1)" {
    // Kills: the tie-break reversed to raw-first — which deleted the newer
    // raw value and let the overwritten block sample read again.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (100..150) |i| try fx.db.append(s, @intCast(i), @floatFromInt(i));
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try fx.db.append(s, 100, -1); // overwrite of the block's first sample
    try fx.db.append(s, 1000, 5);
    const before = try fx.db.liveSize();
    const r = try fx.db.sweepToBudget(before - codec.point_entry_bytes, .{});
    try testing.expectEqual(@as(usize, 50), r.deleted); // the whole block
    const got = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got);
    // Never the stale 100: the newer -1 survives, or nothing at ts 100 does.
    for (got) |g| if (g.ts == 100) try testing.expectEqual(@as(f64, -1), g.value);
    try testing.expectEqual(@as(usize, 2), got.len);
}

test "sweepToBudget: a block is ordered by its FIRST sample, not its key (last sample)" {
    // Kills: unitAt's block `oldest` taken from the key.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const a = try fx.db.seriesId("a", &.{});
    const b = try fx.db.seriesId("b", &.{});
    for (0..101) |i| try fx.db.append(a, @intCast(i), 1);
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try fx.db.append(b, 50, 2); // between the block's first (0) and last (100)
    const before = try fx.db.liveSize();
    const r = try fx.db.sweepToBudget(before - codec.point_entry_bytes, .{});
    try testing.expect(r.done);
    const got_a = try collect(gpa, &fx.db, a, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got_a);
    try testing.expectEqual(@as(usize, 0), got_a.len);
    const got_b = try collect(gpa, &fx.db, b, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(got_b);
    try testing.expectEqual(@as(usize, 1), got_b.len);
}

test "sweepToBudget: a series without raw points or without blocks is never credited with its neighbour's entries" {
    // Kills: the series checks in unitAt dropped (a probe would land on the
    // next series' entry and the accounting would count it twice).
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s1 = try fx.db.seriesId("s1", &.{});
    const s2 = try fx.db.seriesId("s2", &.{});
    const s3 = try fx.db.seriesId("s3", &.{});
    for (0..100) |i| {
        try fx.db.append(s1, @intCast(i), 1);
        try fx.db.append(s3, @intCast(i), 1);
    }
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 }); // s1, s3: blocks only
    for (0..10) |i| try fx.db.append(s2, @intCast(i), 1); // s2: raw only
    const r = try fx.db.sweepToBudget(0, .{});
    try testing.expect(r.done);
    try testing.expectEqual(@as(usize, 210), r.deleted);
    try testing.expectEqual(@as(u64, 0), r.after);
    try testing.expectEqual(@as(u64, 0), try fx.db.liveSize());
}

test "sweepToBudget: chunk_deletes bounds the entries per commit" {
    // Kills: the delete chunk widened by one (half the commits at chunk 1).
    const gpa = testing.allocator;
    var sim = kvtree.SimStorage.init(gpa);
    defer sim.deinit();
    sim.allow_overwrite = true;
    var counting = CountingStorage{ .inner = sim.storage() };
    var tree = try kvtree.Db.open(gpa, counting.storage(), "series.kvt", .{});
    defer tree.close();
    var db = Db.init(gpa, &tree);
    defer db.deinit();
    const s = try db.seriesId("m", &.{});
    for (0..12) |i| try db.append(s, @intCast(i), 1);

    var t0 = counting.sync_count;
    var before = try db.liveSize();
    var r = try db.sweepToBudget(before - 4 * codec.point_entry_bytes, .{ .chunk_deletes = 100 });
    try testing.expectEqual(@as(usize, 4), r.deleted);
    const per_commit = counting.sync_count - t0;
    try testing.expect(per_commit > 0);

    t0 = counting.sync_count;
    before = try db.liveSize();
    r = try db.sweepToBudget(before - 4 * codec.point_entry_bytes, .{ .chunk_deletes = 1 });
    try testing.expectEqual(@as(usize, 4), r.deleted);
    try testing.expectEqual(4 * per_commit, counting.sync_count - t0);
}

test "sweepToBudget: memory does not grow with max_deletes (a 4 KB allocator deletes 3000 points)" {
    // Kills: collecting every picked key before the first commit (3000 x 17 B
    // does not fit the buffer).
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    var batch: std.ArrayList(Sample) = .empty;
    defer batch.deinit(gpa);
    for (0..3000) |i| try batch.append(gpa, .{ .ts = @intCast(i), .value = 1 });
    var off: usize = 0;
    while (off < batch.items.len) : (off += 500) try fx.db.appendMany(s, batch.items[off..@min(off + 500, batch.items.len)]);

    var tiny: [4096]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&tiny);
    fx.db.gpa = fba.allocator();
    defer fx.db.gpa = gpa;
    const r = try fx.db.sweepToBudget(0, .{ .chunk_deletes = 16, .max_deletes = std.math.maxInt(usize) });
    try testing.expectEqual(@as(usize, 3000), r.deleted);
    try testing.expect(r.done);
    try testing.expectEqual(@as(u64, 0), try fx.db.liveSize());
}

test "deleteSeries: deleting a LOWER id never touches a higher series, and chunking is exact" {
    // Kills: the series-boundary break dropped in either pass, and
    // `>=` -> `>` on chunk_deletes.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const a = try fx.db.seriesId("a", &.{});
    const b = try fx.db.seriesId("b", &.{});
    for (0..100) |i| {
        try fx.db.append(a, @intCast(i), 1);
        try fx.db.append(b, @intCast(i), 2);
    }
    _ = try fx.db.compact(50, .{ .min_run = 1 }); // 50 raw + 1 block each
    const r = try fx.db.deleteSeries(a, .{ .chunk_deletes = 10 });
    try testing.expect(r.existed);
    try testing.expectEqual(@as(usize, 100), r.deleted);
    try testing.expectEqual(@as(usize, 6), r.chunks); // 5 x 10 raw keys, then the block
    const kept = try collect(gpa, &fx.db, b, std.math.minInt(i64), std.math.maxInt(i64));
    defer gpa.free(kept);
    try testing.expectEqual(@as(usize, 100), kept.len);
    try testing.expectEqual(@as(usize, 50), try rawCount(&fx.db));
    try testing.expectEqual(@as(usize, 1), try checkBlockInvariants(&fx.db));
}

// ── S2 additions: maintain, max_series, label listing, matchers,
// deleteRange, aggregate ─────────────────────────────────────────────────────

const all_lo = std.math.minInt(i64);
const all_hi = std.math.maxInt(i64);

fn expectSeries(gpa: Allocator, db: *Db, id: SeriesId, from: Timestamp, to: Timestamp, expect: []const Sample) !void {
    const got = try collect(gpa, db, id, from, to);
    defer gpa.free(got);
    try testing.expectEqualSlices(Sample, expect, got);
}

test "maintain: retention, compaction and the size budget in one call; unset steps are skipped" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..3000) |i| try fx.db.append(s, @intCast(i), @floatFromInt(i));

    const none = try fx.db.maintain(3000, .{});
    try testing.expect(none.sweep == null and none.compact == null and none.budget == null);
    try testing.expectEqual(@as(usize, 3000), try rawCount(&fx.db));

    // keep the last 1000 (cutoff 2000); pack everything older than 100 back.
    const r = try fx.db.maintain(3000, .{ .retention = 1000, .compact_after = 100, .compact_options = .{ .min_run = 1 } });
    try testing.expect(r.sweep.?.done and r.sweep.?.deleted == 2000);
    try testing.expect(r.compact.?.done and r.compact.?.compacted == 900);
    try testing.expect(r.budget == null);
    try testing.expectEqual(@as(usize, 100), try rawCount(&fx.db));
    const got = try collect(gpa, &fx.db, s, all_lo, all_hi);
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 1000), got.len);
    try testing.expectEqual(@as(Timestamp, 2000), got[0].ts);
    _ = try checkBlockInvariants(&fx.db);

    // budget: shrink to well below the current size.
    const live = try fx.db.liveSize();
    const b = try fx.db.maintain(3000, .{ .max_bytes = live / 2 });
    try testing.expect(b.budget.?.done and b.budget.?.after <= live / 2);
    try testing.expect(b.sweep == null and b.compact == null);
    // saturating subtraction: a huge duration does not overflow
    _ = try fx.db.maintain(all_lo + 5, .{ .retention = all_hi, .compact_after = all_hi });
}

test "seriesIds: existing looked up, new ones registered in one commit, duplicates share an id" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const a = try fx.db.seriesId("a", &.{});
    const lbl = [_]Label{.{ .name = "host", .value = "h1" }};
    const specs = [_]Db.SeriesSpec{
        .{ .name = "b", .labels = &lbl },
        .{ .name = "a", .labels = &.{} },
        .{ .name = "c", .labels = &.{} },
        .{ .name = "b", .labels = &lbl },
    };
    var ids: [4]SeriesId = undefined;
    var before = try fx.tree.snapshot();
    const txn_before = before.txn_id;
    before.release();
    try fx.db.seriesIds(&specs, &ids);
    var after = try fx.tree.snapshot();
    try testing.expectEqual(txn_before + 1, after.txn_id); // one commit for b and c
    after.release();
    try testing.expectEqual(a, ids[1]);
    try testing.expectEqual(ids[0], ids[3]);
    try testing.expect(ids[0] != ids[2] and ids[0] != a and ids[2] != a);
    // The same ids by the one-at-a-time path, also after a reopen.
    try fx.reopen();
    try testing.expectEqual(ids[0], try fx.db.seriesId("b", &lbl));
    try testing.expectEqual(ids[2], try fx.db.seriesId("c", &.{}));
    // All or nothing under max_series.
    fx.db.opts.max_series = 4;
    const more = [_]Db.SeriesSpec{ .{ .name = "d", .labels = &.{} }, .{ .name = "e", .labels = &.{} } };
    var ids2: [2]SeriesId = undefined;
    try testing.expectError(error.TooManySeries, fx.db.seriesIds(&more, &ids2));
    try testing.expect((try fx.db.lookupSeries("d", &.{})) == null);
}

test "max_series: series N+1 is refused, existing ones resolve, count survives reopen, delete frees a slot" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    fx.db.opts.max_series = 2;
    const a = try fx.db.seriesId("a", &.{});
    const b = try fx.db.seriesId("b", &.{});
    try testing.expectError(error.TooManySeries, fx.db.seriesId("c", &.{}));
    try testing.expectEqual(a, try fx.db.seriesId("a", &.{}));
    try testing.expectEqual(b, try fx.db.seriesId("b", &.{}));
    try testing.expect((try fx.db.lookupSeries("c", &.{})) == null);

    // a fresh Db (empty cache, unknown count) over the same tree
    try fx.reopen();
    fx.db.opts.max_series = 2;
    try testing.expectEqual(a, try fx.db.seriesId("a", &.{}));
    try testing.expectError(error.TooManySeries, fx.db.seriesId("c", &.{}));

    // another Db over the same tree registering a series is noticed
    var other = Db.init(gpa, fx.tree);
    defer other.deinit();
    _ = try fx.db.deleteSeries(b, .{});
    _ = try other.seriesId("x", &.{});
    try testing.expectError(error.TooManySeries, fx.db.seriesId("c", &.{}));

    // deleting frees a slot
    _ = try fx.db.deleteSeries(a, .{});
    _ = try fx.db.seriesId("c", &.{});
    try testing.expectError(error.TooManySeries, fx.db.seriesId("d", &.{}));
}

test "max_cached_series bounds the cache; uncached series still resolve" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    fx.db.opts.max_cached_series = 2;
    var ids: [5]SeriesId = undefined;
    const names = [_][]const u8{ "a", "b", "c", "d", "e" };
    for (names, &ids) |n, *id| id.* = try fx.db.seriesId(n, &.{});
    try testing.expectEqual(@as(u32, 2), fx.db.series_cache.count());
    for (names, ids) |n, id| try testing.expectEqual(id, try fx.db.seriesId(n, &.{}));
    try testing.expectEqual(@as(u32, 2), fx.db.series_cache.count());
}

fn expectStrings(expect: []const []const u8, got: []const []const u8) !void {
    try testing.expectEqual(expect.len, got.len);
    for (expect, got) |e, g| try testing.expectEqualStrings(e, g);
}

test "metricNames / labelNames / labelValues: sorted, unique, across all series" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try expectStrings(&.{}, try fx.db.labelNames(arena.allocator()));

    _ = try fx.db.seriesId("cpu", &.{ .{ .name = "host", .value = "b" }, .{ .name = "core", .value = "0" } });
    _ = try fx.db.seriesId("cpu", &.{ .{ .name = "host", .value = "a" }, .{ .name = "core", .value = "0" } });
    _ = try fx.db.seriesId("mem", &.{.{ .name = "host", .value = "a" }});
    _ = try fx.db.seriesId("mem", &.{ .{ .name = "host", .value = "c" }, .{ .name = "zone", .value = "z" } });

    const al = arena.allocator();
    try expectStrings(&.{ "cpu", "mem" }, try fx.db.metricNames(al));
    try expectStrings(&.{ "core", "host", "zone" }, try fx.db.labelNames(al));
    try expectStrings(&.{ "a", "b", "c" }, try fx.db.labelValues(al, "host"));
    try expectStrings(&.{"0"}, try fx.db.labelValues(al, "core"));
    try expectStrings(&.{}, try fx.db.labelValues(al, "nope"));
}

fn matchIds(gpa: Allocator, db: *Db, name: []const u8, ms: []const Matcher) ![]SeriesId {
    var it = try db.findSeriesMatching(name, ms);
    defer it.deinit();
    var out: std.ArrayList(SeriesId) = .empty;
    errdefer out.deinit(gpa);
    while (try it.next(gpa)) |e_val| {
        var e = e_val;
        defer e.deinit(gpa);
        try out.append(gpa, e.id);
    }
    std.mem.sort(SeriesId, out.items, {}, std.sort.asc(SeriesId)); // iteration is in key order
    return out.toOwnedSlice(gpa);
}

test "findSeriesMatching: eq, neq (absent label reads as empty), re and nre are anchored, name-scoped" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const a = try fx.db.seriesId("up", &.{ .{ .name = "job", .value = "web" }, .{ .name = "env", .value = "prod" } });
    const b = try fx.db.seriesId("up", &.{ .{ .name = "job", .value = "web2" }, .{ .name = "env", .value = "dev" } });
    const c = try fx.db.seriesId("up", &.{.{ .name = "job", .value = "db" }});
    const other = try fx.db.seriesId("down", &.{.{ .name = "job", .value = "web" }});
    _ = other;

    const t = struct {
        fn run(g: Allocator, db: *Db, ms: []const Matcher, expect: []const SeriesId) !void {
            const got = try matchIds(g, db, "up", ms);
            defer g.free(got);
            try testing.expectEqualSlices(SeriesId, expect, got);
        }
    }.run;
    try t(gpa, &fx.db, &.{}, &.{ a, b, c });
    try t(gpa, &fx.db, &.{.{ .name = "job", .value = "web" }}, &.{a});
    try t(gpa, &fx.db, &.{.{ .name = "job", .value = "web", .op = .neq }}, &.{ b, c });
    try t(gpa, &fx.db, &.{.{ .name = "env", .value = "prod", .op = .neq }}, &.{ b, c }); // c has no env
    try t(gpa, &fx.db, &.{.{ .name = "env", .value = "" }}, &.{c});
    try t(gpa, &fx.db, &.{.{ .name = "env", .value = "", .op = .neq }}, &.{ a, b });
    try t(gpa, &fx.db, &.{.{ .name = "job", .value = "web.*", .op = .re }}, &.{ a, b });
    try t(gpa, &fx.db, &.{.{ .name = "job", .value = "web", .op = .re }}, &.{a}); // anchored
    try t(gpa, &fx.db, &.{.{ .name = "job", .value = "web|db", .op = .re }}, &.{ a, c });
    try t(gpa, &fx.db, &.{.{ .name = "job", .value = "web.*", .op = .nre }}, &.{c});
    try t(gpa, &fx.db, &.{ .{ .name = "job", .value = "web.*", .op = .re }, .{ .name = "env", .value = "dev" } }, &.{b});
    try t(gpa, &fx.db, &.{.{ .name = "env", .value = "pr.d|", .op = .re }}, &.{ a, c }); // empty alt matches absent
    try testing.expectError(error.InvalidRegex, fx.db.findSeriesMatching("up", &.{.{ .name = "job", .value = "(", .op = .re }}));
    const none = try matchIds(gpa, &fx.db, "never", &.{});
    defer gpa.free(none);
    try testing.expectEqual(@as(usize, 0), none.len);
}

test "findSeriesAcrossNames: label lookup across metric names, __name__ matcher, same semantics as findSeriesMatching" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const a = try fx.db.seriesId("cpu", &.{ .{ .name = "host", .value = "web-1" }, .{ .name = "core", .value = "0" } });
    const b = try fx.db.seriesId("mem", &.{.{ .name = "host", .value = "web-1" }});
    const c = try fx.db.seriesId("mem", &.{.{ .name = "host", .value = "web-2" }});
    const d = try fx.db.seriesId("up", &.{});
    const e = try fx.db.seriesId("disk", &.{ .{ .name = "host", .value = "web-1" }, .{ .name = "dev", .value = "sda" } });

    const t = struct {
        fn run(g: Allocator, db: *Db, ms: []const Matcher, expect: []const SeriesId) !void {
            var it = try db.findSeriesAcrossNames(ms);
            defer it.deinit();
            var out: std.ArrayList(SeriesId) = .empty;
            defer out.deinit(g);
            while (try it.next(g)) |ev| {
                var en = ev;
                defer en.deinit(g);
                try out.append(g, en.id);
            }
            try testing.expectEqualSlices(SeriesId, expect, out.items); // id order
        }
    }.run;
    try t(gpa, &fx.db, &.{}, &.{ a, b, c, d, e });
    try t(gpa, &fx.db, &.{.{ .name = "host", .value = "web-1" }}, &.{ a, b, e });
    try t(gpa, &fx.db, &.{.{ .name = "host", .value = "web-1", .op = .neq }}, &.{ c, d }); // d has no host: reads as ""
    try t(gpa, &fx.db, &.{ .{ .name = "host", .value = "web-1" }, .{ .name = "__name__", .value = "mem" } }, &.{b});
    try t(gpa, &fx.db, &.{.{ .name = "__name__", .value = "cpu|disk", .op = .re }}, &.{ a, e });
    try t(gpa, &fx.db, &.{.{ .name = "__name__", .value = "mem", .op = .neq }}, &.{ a, d, e });
    try t(gpa, &fx.db, &.{.{ .name = "host", .value = "web-.", .op = .re }}, &.{ a, b, c, e });
    try t(gpa, &fx.db, &.{.{ .name = "host", .value = "", .op = .eq }}, &.{d}); // lacking the label
    try t(gpa, &fx.db, &.{.{ .name = "host", .value = "nowhere" }}, &.{});
    try testing.expectError(error.InvalidRegex, fx.db.findSeriesAcrossNames(&.{.{ .name = "host", .value = "(", .op = .re }}));
    // `findSeriesMatching` keeps reading `__name__` as an ordinary label.
    const lbl = try fx.db.seriesId("x", &.{.{ .name = "__name__", .value = "y" }});
    const got = try matchIds(gpa, &fx.db, "x", &.{.{ .name = "__name__", .value = "y" }});
    defer gpa.free(got);
    try testing.expectEqualSlices(SeriesId, &.{lbl}, got);
}

test "findSeriesMatching: no leak when the pattern list fails to compile midway" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    _ = try fx.db.seriesId("up", &.{});
    try testing.expectError(error.InvalidRegex, fx.db.findSeriesMatching("up", &.{
        .{ .name = "a", .value = "x+", .op = .re },
        .{ .name = "b", .value = "[", .op = .nre },
    }));
}

test "deleteRange: raw samples, whole blocks and straddling blocks; neighbours untouched" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("s", &.{});
    const o = try fx.db.seriesId("o", &.{});
    for (0..3000) |i| {
        try fx.db.append(s, @intCast(i), @floatFromInt(i));
        try fx.db.append(o, @intCast(i), 7);
    }
    _ = try fx.db.compact(2000, .{ .min_run = 1 }); // blocks below 2000, raw above
    const before_o = try collect(gpa, &fx.db, o, all_lo, all_hi);
    defer gpa.free(before_o);

    try testing.expectEqual(@as(usize, 0), try fx.db.deleteRange(s, 10, 10));
    try testing.expectEqual(@as(usize, 0), try fx.db.deleteRange(s, 5000, 6000));
    // [500, 2500): straddles blocks on the left, spans whole blocks, and eats raw
    try testing.expectEqual(@as(usize, 2000), try fx.db.deleteRange(s, 500, 2500));
    var want: std.ArrayList(Sample) = .empty;
    defer want.deinit(gpa);
    for (0..3000) |i| if (i < 500 or i >= 2500) try want.append(gpa, .{ .ts = @intCast(i), .value = @floatFromInt(i) });
    try expectSeries(gpa, &fx.db, s, all_lo, all_hi, want.items);
    _ = try checkBlockInvariants(&fx.db);
    const after_o = try collect(gpa, &fx.db, o, all_lo, all_hi);
    defer gpa.free(after_o);
    try testing.expectEqualSlices(Sample, before_o, after_o);

    // a window strictly inside one block splits it into the two outer pieces
    try testing.expectEqual(@as(usize, 3), try fx.db.deleteRange(s, 100, 103));
    try expectSeries(gpa, &fx.db, s, 95, 110, &.{
        .{ .ts = 95, .value = 95 },   .{ .ts = 96, .value = 96 },   .{ .ts = 97, .value = 97 },
        .{ .ts = 98, .value = 98 },   .{ .ts = 99, .value = 99 },   .{ .ts = 103, .value = 103 },
        .{ .ts = 104, .value = 104 }, .{ .ts = 105, .value = 105 }, .{ .ts = 106, .value = 106 },
        .{ .ts = 107, .value = 107 }, .{ .ts = 108, .value = 108 }, .{ .ts = 109, .value = 109 },
    });
    _ = try checkBlockInvariants(&fx.db);
    // idempotent: the window is already empty
    try testing.expectEqual(@as(usize, 0), try fx.db.deleteRange(s, 100, 103));
}

test "deleteRange: raw overwrite shadowing a block sample goes too; a window between two blocks removes nothing" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("s", &.{});
    for ([_]Timestamp{ 10, 11, 12, 100, 101, 102 }) |t| try fx.db.append(s, t, 1);
    _ = try fx.db.compact(all_hi, .{ .min_run = 1 });
    try fx.db.append(s, 11, 99); // raw shadow of a block sample
    // blocks: a single one [10..102]; delete [11,12): raw + block copy
    try testing.expectEqual(@as(usize, 2), try fx.db.deleteRange(s, 11, 12));
    try expectSeries(gpa, &fx.db, s, all_lo, all_hi, &.{
        .{ .ts = 10, .value = 1 }, .{ .ts = 12, .value = 1 }, .{ .ts = 100, .value = 1 }, .{ .ts = 101, .value = 1 }, .{ .ts = 102, .value = 1 },
    });
    // the gap 20..90 holds nothing
    try testing.expectEqual(@as(usize, 0), try fx.db.deleteRange(s, 20, 90));
    // whole remaining block
    try testing.expectEqual(@as(usize, 5), try fx.db.deleteRange(s, all_lo, all_hi));
    try expectSeries(gpa, &fx.db, s, all_lo, all_hi, &.{});
    try testing.expectEqual(@as(u64, 0), try fx.db.liveSize());
}

test "deleteRange: model check against a map, random windows over a partly compacted series" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("s", &.{});
    var prng = std.Random.DefaultPrng.init(0xd31e7e);
    const rnd = prng.random();
    var model = std.AutoHashMap(Timestamp, f64).init(gpa);
    defer model.deinit();
    for (0..60) |round| {
        for (0..40) |_| {
            const ts = rnd.intRangeAtMost(Timestamp, -200, 800);
            const v: f64 = @floatFromInt(rnd.int(u16));
            try fx.db.append(s, ts, v);
            try model.put(ts, v);
        }
        if (round % 5 == 0) _ = try fx.db.compact(rnd.intRangeAtMost(Timestamp, 0, 800), .{ .min_run = 1 + rnd.uintLessThan(usize, 8) });
        const a = rnd.intRangeAtMost(Timestamp, -250, 850);
        const b = a + rnd.intRangeAtMost(Timestamp, 0, 150);
        var expected: usize = 0;
        var it = model.iterator();
        var drop: std.ArrayList(Timestamp) = .empty;
        defer drop.deinit(gpa);
        while (it.next()) |kv| if (kv.key_ptr.* >= a and kv.key_ptr.* < b) {
            expected += 1;
            try drop.append(gpa, kv.key_ptr.*);
        };
        const got_n = try fx.db.deleteRange(s, a, b);
        try testing.expect(got_n >= expected); // double counts shadowed block samples
        for (drop.items) |k| _ = model.remove(k);

        var klist: std.ArrayList(Timestamp) = .empty;
        defer klist.deinit(gpa);
        var kit = model.keyIterator();
        while (kit.next()) |k| try klist.append(gpa, k.*);
        const keys = klist.items;
        std.mem.sort(Timestamp, keys, {}, std.sort.asc(Timestamp));
        const got = try collect(gpa, &fx.db, s, all_lo, all_hi);
        defer gpa.free(got);
        try testing.expectEqual(keys.len, got.len);
        for (keys, got) |k, g| {
            try testing.expectEqual(k, g.ts);
            try testing.expectEqual(model.get(k).?, g.value);
        }
        _ = try checkBlockInvariants(&fx.db);
    }
}

test "threads: concurrent appends, reads, series lookups, compaction and listing on one Db lose nothing" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const writers = 4;
    const per = 250;
    const Ctx = struct {
        db: *Db,
        failed: std.atomic.Value(bool) = .init(false),

        fn write(c: *@This(), w: usize) void {
            c.writeImpl(w) catch c.failed.store(true, .release);
        }
        fn writeImpl(c: *@This(), w: usize) !void {
            var nm: [8]u8 = undefined;
            const name = try std.fmt.bufPrint(&nm, "m{d}", .{w});
            const id = try c.db.seriesId(name, &.{.{ .name = "w", .value = "x" }});
            for (0..per) |i| try c.db.append(id, @intCast(i), @floatFromInt(i));
        }
        fn read(c: *@This()) void {
            c.readImpl() catch c.failed.store(true, .release);
        }
        fn readImpl(c: *@This()) !void {
            for (0..40) |_| {
                var it = try c.db.findSeriesAcrossNames(&.{.{ .name = "w", .value = "x" }});
                defer it.deinit();
                while (try it.next(testing.allocator)) |ev| {
                    var e = ev;
                    defer e.deinit(testing.allocator);
                    var r = try c.db.range(e.id, 0, per);
                    defer r.deinit();
                    var last: Timestamp = -1;
                    while (try r.next()) |sm| {
                        if (sm.ts <= last) return error.OutOfOrder;
                        last = sm.ts;
                    }
                }
                _ = try c.db.liveSize();
            }
        }
        fn maintain(c: *@This()) void {
            c.maintainImpl() catch c.failed.store(true, .release);
        }
        fn maintainImpl(c: *@This()) !void {
            for (0..10) |_| _ = try c.db.compact(per, .{ .min_run = 1 });
        }
    };
    var ctx: Ctx = .{ .db = &fx.db };
    var threads: [writers + 3]std.Thread = undefined;
    for (threads[0..writers], 0..) |*t, w| t.* = try std.Thread.spawn(.{}, Ctx.write, .{ &ctx, w });
    threads[writers] = try std.Thread.spawn(.{}, Ctx.read, .{&ctx});
    threads[writers + 1] = try std.Thread.spawn(.{}, Ctx.read, .{&ctx});
    threads[writers + 2] = try std.Thread.spawn(.{}, Ctx.maintain, .{&ctx});
    for (threads) |t| t.join();
    try testing.expect(!ctx.failed.load(.acquire));
    for (0..writers) |w| {
        var nm: [8]u8 = undefined;
        const name = try std.fmt.bufPrint(&nm, "m{d}", .{w});
        const id = (try fx.db.lookupSeries(name, &.{.{ .name = "w", .value = "x" }})).?;
        const got = try collect(gpa, &fx.db, id, all_lo, all_hi);
        defer gpa.free(got);
        try testing.expectEqual(@as(usize, per), got.len);
        for (got, 0..) |sm, i| {
            try testing.expectEqual(@as(Timestamp, @intCast(i)), sm.ts);
            try testing.expectEqual(@as(f64, @floatFromInt(i)), sm.value);
        }
    }
    _ = try checkBlockInvariants(&fx.db);
}

test "compact: a sparse series compacted after every sample grows one small block instead of cutting a block per sample" {
    // Kills: the tail coalescing dropped (200 one-sample blocks), and a stale read of the last block.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("sparse", &.{});
    for (0..200) |i| {
        try fx.db.append(s, @as(Timestamp, @intCast(i)) * 60, @floatFromInt(i));
        _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    }
    // 64, 64, 64 and the 8 that remained: a block is closed once it holds `coalesce_below` samples.
    try testing.expectEqual(@as(usize, 4), try checkBlockInvariants(&fx.db));
    try testing.expectEqual(@as(usize, 0), try rawCount(&fx.db));
    const got = try collect(gpa, &fx.db, s, all_lo, all_hi);
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 200), got.len);
    for (got, 0..) |sm, i| {
        try testing.expectEqual(@as(Timestamp, @intCast(i)) * 60, sm.ts);
        try testing.expectEqual(@as(f64, @floatFromInt(i)), sm.value);
    }
    try testing.expect(try fx.db.liveSize() < 200 * codec.point_entry_bytes); // raw would be 5000 bytes
}

test "compact: a gap run next to a small block joins it, and samples inside its span go in the same step" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("g", &.{});
    for (100..110) |i| try fx.db.append(s, @intCast(i), 1);
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 }); // one small block [100, 109]
    for (0..5) |i| try fx.db.append(s, @intCast(i), 2); // a gap run before it
    for ([_]Timestamp{ 103, 107 }) |ts| try fx.db.append(s, ts, 3); // overwrites inside it
    _ = try fx.db.compact(std.math.maxInt(i64), .{ .min_run = 1 });
    try testing.expectEqual(@as(usize, 1), try checkBlockInvariants(&fx.db));
    try testing.expectEqual(@as(usize, 0), try rawCount(&fx.db));
    const got = try collect(gpa, &fx.db, s, all_lo, all_hi);
    defer gpa.free(got);
    try testing.expectEqual(@as(usize, 15), got.len);
    try testing.expectEqual(@as(f64, 3), got[8].value); // ts 103
    try testing.expectEqual(@as(Timestamp, 107), got[12].ts);
    try testing.expectEqual(@as(f64, 3), got[12].value);
}

test "deleteRangeChunked: model check against a map, random windows and chunk sizes over a partly compacted series" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("s", &.{});
    var prng = std.Random.DefaultPrng.init(0xc4a2);
    const rnd = prng.random();
    var model = std.AutoHashMap(Timestamp, f64).init(gpa);
    defer model.deinit();
    var multi_chunk: usize = 0;
    for (0..60) |round| {
        for (0..40) |_| {
            const ts = rnd.intRangeAtMost(Timestamp, -200, 800);
            const v: f64 = @floatFromInt(rnd.int(u16));
            try fx.db.append(s, ts, v);
            try model.put(ts, v);
        }
        if (round % 5 == 0) _ = try fx.db.compact(rnd.intRangeAtMost(Timestamp, 0, 800), .{ .min_run = 1 + rnd.uintLessThan(usize, 8) });
        const a = rnd.intRangeAtMost(Timestamp, -250, 850);
        const b = a + rnd.intRangeAtMost(Timestamp, 0, 300);
        var expected: usize = 0;
        var drop: std.ArrayList(Timestamp) = .empty;
        defer drop.deinit(gpa);
        var it = model.iterator();
        while (it.next()) |kv| if (kv.key_ptr.* >= a and kv.key_ptr.* < b) {
            expected += 1;
            try drop.append(gpa, kv.key_ptr.*);
        };
        const res = try fx.db.deleteRangeChunked(s, a, b, .{ .chunk_points = 1 + rnd.uintLessThan(usize, 12) });
        try testing.expect(res.removed >= expected); // double counts shadowed block samples
        if (res.chunks > 1) multi_chunk += 1;
        for (drop.items) |k| _ = model.remove(k);

        var klist: std.ArrayList(Timestamp) = .empty;
        defer klist.deinit(gpa);
        var kit = model.keyIterator();
        while (kit.next()) |k| try klist.append(gpa, k.*);
        std.mem.sort(Timestamp, klist.items, {}, std.sort.asc(Timestamp));
        const got = try collect(gpa, &fx.db, s, all_lo, all_hi);
        defer gpa.free(got);
        try testing.expectEqual(klist.items.len, got.len);
        for (klist.items, got) |k, g| {
            try testing.expectEqual(k, g.ts);
            try testing.expectEqual(model.get(k).?, g.value);
        }
        _ = try checkBlockInvariants(&fx.db);
    }
    try testing.expect(multi_chunk > 10); // the test really chunks
}

test "deleteRangeChunked: a window of 3000 samples fits an allocator that deleteRange cannot use" {
    // Kills: collecting the whole window before the first commit.
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    var batch: std.ArrayList(Sample) = .empty;
    defer batch.deinit(gpa);
    for (0..3000) |i| try batch.append(gpa, .{ .ts = @intCast(i), .value = 1 });
    var off: usize = 0;
    while (off < batch.items.len) : (off += 500) try fx.db.appendMany(s, batch.items[off..@min(off + 500, batch.items.len)]);

    var buf: [8192]u8 = undefined;
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    fx.db.gpa = fba.allocator();
    defer fx.db.gpa = gpa;
    try testing.expectError(error.OutOfMemory, fx.db.deleteRange(s, 0, 3000));
    fba.reset();
    const r = try fx.db.deleteRangeChunked(s, 0, 3000, .{ .chunk_points = 16 });
    try testing.expectEqual(@as(usize, 3000), r.removed);
    try testing.expectEqual(@as(usize, 188), r.chunks); // ceil(3000 / 16)
    try testing.expectEqual(@as(u64, 0), try fx.db.liveSize());
}

test "deleteRangeChunked: a crash at any storage effect leaves a consistent store and a prefix of the window gone" {
    const gpa = testing.allocator;
    const CrashMode = @FieldType(kvtree.SimStorage, "crash_mode");
    const modes = [_]CrashMode{ .lose_unsynced, .torn_tail, .reorder_unsynced, .keep_unsynced };
    for (modes) |mode| {
        var crash_at: usize = 0;
        var survived = false;
        while (!survived) : (crash_at += 1) {
            try testing.expect(crash_at < 800);
            var fx = try Fixture.init(gpa);
            defer fx.deinit();
            fx.sim.crash_mode = mode;
            fx.sim.reorder_seed = 0x7a11 +% @as(u64, crash_at) *% 0x9e3779b97f4a7c15;
            const ids = try seedGrid(&fx, 2, 300);
            defer gpa.free(ids);
            _ = try fx.db.compact(200, .{ .min_run = 1 });
            const full = try collectAll(gpa, &fx.db, ids);
            defer freeAll(gpa, full);

            fx.sim.ops_until_crash = crash_at;
            if (fx.db.deleteRangeChunked(ids[0], 50, 250, .{ .chunk_points = 40 })) |_| survived = true else |_| {}
            fx.sim.reboot();
            try fx.reopen();

            const now = try collectAll(gpa, &fx.db, ids);
            defer freeAll(gpa, now);
            try testing.expectEqualSlices(Sample, full[1], now[1]); // neighbour untouched
            // Outside the window nothing moved; inside it what remains is a suffix of what was there.
            var in_full: usize = 0;
            var in_now: usize = 0;
            for (full[0]) |sm| if (sm.ts >= 50 and sm.ts < 250) {
                in_full += 1;
            };
            for (now[0]) |sm| if (sm.ts >= 50 and sm.ts < 250) {
                in_now += 1;
            };
            try testing.expectEqual(full[0].len - in_full, now[0].len - in_now);
            var seen_in_window: usize = 0;
            var first_kept: ?Timestamp = null;
            for (now[0]) |sm| if (sm.ts >= 50 and sm.ts < 250) {
                if (first_kept == null) first_kept = sm.ts;
                seen_in_window += 1;
            };
            if (first_kept) |fk| {
                // a suffix: every sample of the original at or above `fk` in the window is still there
                var expect_n: usize = 0;
                for (full[0]) |sm| if (sm.ts >= fk and sm.ts < 250) {
                    expect_n += 1;
                };
                try testing.expectEqual(expect_n, seen_in_window);
            }
            _ = try checkBlockInvariants(&fx.db);
            // Finishing the job from whatever state the crash left.
            _ = try fx.db.deleteRangeChunked(ids[0], 50, 250, .{ .chunk_points = 40 });
            const fin = try collectAll(gpa, &fx.db, ids);
            defer freeAll(gpa, fin);
            for (fin[0]) |sm| try testing.expect(sm.ts < 50 or sm.ts >= 250);
            try testing.expectEqualSlices(Sample, full[1], fin[1]);
            if (survived) try testing.expectEqual(now[0].len, fin[0].len);
        }
    }
}

test "deleteRange: a crash at any storage effect leaves the window fully deleted or fully intact" {
    const gpa = testing.allocator;
    const CrashMode = @FieldType(kvtree.SimStorage, "crash_mode");
    const modes = [_]CrashMode{ .lose_unsynced, .torn_tail, .reorder_unsynced, .keep_unsynced };
    for (modes) |mode| {
        var crash_at: usize = 0;
        var survived = false;
        while (!survived) : (crash_at += 1) {
            try testing.expect(crash_at < 400);
            var fx = try Fixture.init(gpa);
            defer fx.deinit();
            fx.sim.crash_mode = mode;
            fx.sim.reorder_seed = 0x51ce +% @as(u64, crash_at) *% 0x9e3779b97f4a7c15;
            const ids = try seedGrid(&fx, 2, 300);
            defer gpa.free(ids);
            _ = try fx.db.compact(200, .{ .min_run = 1 });
            const full = try collectAll(gpa, &fx.db, ids);
            defer freeAll(gpa, full);

            fx.sim.ops_until_crash = crash_at;
            if (fx.db.deleteRange(ids[0], 50, 250)) |_| survived = true else |_| {}
            fx.sim.reboot();
            try fx.reopen();

            const now = try collectAll(gpa, &fx.db, ids);
            defer freeAll(gpa, now);
            try testing.expectEqualSlices(Sample, full[1], now[1]); // neighbour untouched
            if (now[0].len == full[0].len) {
                try testing.expectEqualSlices(Sample, full[0], now[0]);
            } else {
                for (now[0]) |sm| try testing.expect(sm.ts < 50 or sm.ts >= 250);
            }
            _ = try checkBlockInvariants(&fx.db);
            if (survived) for (now[0]) |sm| try testing.expect(sm.ts < 50 or sm.ts >= 250);
        }
    }
}

test "aggregate: min, max, sum, count, last, avg per bucket; empty buckets are null; edge buckets are clipped" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const s = try fx.db.seriesId("s", &.{});
    // buckets of 10 over [0, 35): 0-9, 10-19, 20-29, 30-34
    try fx.db.appendMany(s, &.{
        .{ .ts = 1, .value = 4 },  .{ .ts = 5, .value = -2 }, .{ .ts = 9, .value = 10 },
        .{ .ts = 30, .value = 8 }, .{ .ts = 34, .value = 2 }, .{ .ts = 35, .value = 1000 },
    });
    try testing.expectEqual(@as(usize, 4), Db.bucketCount(0, 35, 10));
    var out: [4]?f64 = undefined;
    const Case = struct { f: Db.AggFn, e: [4]?f64 };
    const cases = [_]Case{
        .{ .f = .min, .e = .{ -2, null, null, 2 } },
        .{ .f = .max, .e = .{ 10, null, null, 8 } },
        .{ .f = .sum, .e = .{ 12, null, null, 10 } },
        .{ .f = .count, .e = .{ 3, null, null, 2 } },
        .{ .f = .last, .e = .{ 10, null, null, 2 } },
        .{ .f = .avg, .e = .{ 4, null, null, 5 } },
    };
    for ([_]bool{ false, true }) |compacted| {
        if (compacted) _ = try fx.db.compact(all_hi, .{ .min_run = 1 });
        for (cases) |c| {
            try testing.expectEqual(@as(usize, 4), try fx.db.aggregate(s, 0, 35, 10, c.f, &out));
            for (c.e, out) |e, g| try testing.expectEqual(e, g);
        }
    }
    try testing.expectError(error.InvalidAggregate, fx.db.aggregate(s, 0, 35, 0, .sum, &out));
    try testing.expectError(error.InvalidAggregate, fx.db.aggregate(s, 0, 35, 10, .sum, out[0..3]));
    try testing.expectEqual(@as(usize, 0), try fx.db.aggregate(s, 5, 5, 10, .sum, &out));
    // negative `from` and a window not aligned to the data
    var o2: [2]?f64 = undefined;
    _ = try fx.db.aggregate(s, -5, 15, 10, .count, &o2);
    try testing.expectEqual(@as(?f64, 1), o2[0]); // [-5, 5)
    try testing.expectEqual(@as(?f64, 2), o2[1]); // [5, 15)
    // extreme window must not overflow the bucket arithmetic
    try testing.expectEqual(@as(usize, 3), Db.bucketCount(all_lo, all_hi, all_hi));
}

// ── mutation audit 2026-12-15: tests for the survivors of the whole-module run ──

fn txnId(fx: *Fixture) !u64 {
    var snap = try fx.tree.snapshot();
    defer snap.release();
    return snap.txn_id;
}

test "audit: a stored index value, counter or point value longer than 8 bytes is rejected, a retention record of 8 bytes is too short" {
    const gpa = testing.allocator;
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        var idx: std.ArrayList(u8) = .empty;
        defer idx.deinit(gpa);
        try fx.db.indexKey(&idx, "nine", &.{});
        try fx.tree.put(idx.items, "123456789"); // 9 bytes, not 8
        try testing.expectError(error.CorruptIndex, fx.db.seriesId("nine", &.{}));
        try testing.expectError(error.CorruptIndex, fx.db.lookupSeries("nine", &.{}));
        var out: [1]SeriesId = undefined;
        try testing.expectError(error.CorruptIndex, fx.db.seriesIds(&.{.{ .name = "nine", .labels = &.{} }}, &out));
        var it = try fx.db.findSeries("nine", &.{});
        defer it.deinit();
        try testing.expectError(error.CorruptIndex, it.next(gpa));
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        try fx.tree.put(&codec.meta_key_next_series, "123456789"); // the id counter, 9 bytes
        try testing.expectError(error.CorruptIndex, fx.db.seriesId("fresh", &.{}));
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        try fx.tree.put(&codec.meta_key_retention, "\x01" ++ "2345678"); // 8 bytes with a valid version byte: the version and cutoff need 9
        try testing.expectError(error.CorruptIndex, fx.db.retentionState());
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("p", &.{});
        try fx.tree.put(&codec.pointKey(s, 42), "123456789"); // a sample value is exactly 8 bytes
        var r = try fx.db.range(s, 0, 100);
        defer r.deinit();
        try testing.expectError(error.CorruptPoint, r.next());
    }
}

test "audit: seriesIds may fill max_series exactly in one batch" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    fx.db.opts.max_series = 3;
    var ids: [3]SeriesId = undefined;
    try fx.db.seriesIds(&.{
        .{ .name = "a", .labels = &.{} },
        .{ .name = "b", .labels = &.{} },
        .{ .name = "c", .labels = &.{} },
    }, &ids);
    var one: [1]SeriesId = undefined;
    try testing.expectError(error.TooManySeries, fx.db.seriesIds(&.{.{ .name = "d", .labels = &.{} }}, &one));
}

test "audit: keys of a foreign tenant or a malformed key beside the reverse index are not series" {
    const gpa = testing.allocator;
    {
        // a foreign key of 9 bytes whose tag sorts after the series tags
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        fx.db.opts.max_series = 2;
        _ = try fx.db.seriesId("a", &.{});
        try fx.tree.put(&[_]u8{ 0x10, 0, 0, 0, 0, 0, 0, 0, 1 }, "x");
        _ = try fx.db.seriesId("b", &.{}); // one series registered, limit 2: fits
        var it = try fx.db.seriesIterator();
        defer it.deinit();
        var n: usize = 0;
        while (try it.next(gpa)) |e_val| {
            var e = e_val;
            e.deinit(gpa);
            n += 1;
        }
        try testing.expectEqual(@as(usize, 2), n);
    }
    {
        // a key in the reverse-index tag that is not 9 bytes long ends the listing and is not counted
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        fx.db.opts.max_series = 2;
        _ = try fx.db.seriesId("a", &.{});
        try fx.tree.put(&[_]u8{ codec.tag_series_rev, 0xFF, 0xFF, 0xFF }, "x");
        _ = try fx.db.seriesId("b", &.{});
        try testing.expectError(error.TooManySeries, fx.db.seriesId("c", &.{}));
        var it = try fx.db.seriesIterator();
        defer it.deinit();
        var n: usize = 0;
        while (try it.next(gpa)) |e_val| {
            var e = e_val;
            e.deinit(gpa);
            n += 1;
        }
        try testing.expectEqual(@as(usize, 2), n);
    }
}

test "audit: findSeries accepts a name of max_component_len and matches the whole name, not a prefix of it" {
    const gpa = testing.allocator;
    var fx = try Fixture.init(gpa);
    defer fx.deinit();
    const long: [codec.max_component_len]u8 = @splat('x');
    _ = try fx.db.seriesId(&long, &.{});
    var it = try fx.db.findSeries(&long, &.{});
    {
        defer it.deinit();
        var e = (try it.next(gpa)).?;
        defer e.deinit(gpa);
        try testing.expectEqualStrings(&long, e.descriptor.name);
        try testing.expect((try it.next(gpa)) == null);
    }
    const too_long: [codec.max_component_len + 1]u8 = @splat('x');
    try testing.expectError(error.ComponentTooLong, fx.db.findSeries(&too_long, &.{}));

    // two names of one length differing in the last byte
    _ = try fx.db.seriesId("aa", &.{});
    _ = try fx.db.seriesId("ab", &.{});
    var it2 = try fx.db.findSeries("aa", &.{});
    defer it2.deinit();
    var e2 = (try it2.next(gpa)).?;
    defer e2.deinit(gpa);
    try testing.expectEqualStrings("aa", e2.descriptor.name);
    try testing.expect((try it2.next(gpa)) == null);
}

test "audit: writes and housekeeping that change nothing commit nothing" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..5) |i| try fx.db.append(s, @intCast(100 + i), 1);
    const v0 = try txnId(&fx);
    try fx.db.appendMany(s, &.{});
    try fx.db.appendBatch(&.{});
    try fx.db.appendBatch(&.{.{ .series = s, .points = &.{} }});
    const res = try fx.db.compact(50, .{ .min_run = 1 }); // every sample is above the horizon
    try testing.expectEqual(@as(usize, 0), res.compacted);
    try testing.expectEqual(@as(usize, 0), try fx.db.deleteRange(s, 10, 20)); // a window without samples
    try testing.expectEqual(v0, try txnId(&fx));
}

test "audit: appendMany and appendBatch leave the registered-series count unchanged" {
    for ([_]bool{ false, true }) |batch| {
        var fx = try Fixture.init(testing.allocator);
        defer fx.deinit();
        fx.db.opts.max_series = 2;
        const a = try fx.db.seriesId("a", &.{}); // the count is now known and valid
        if (batch) {
            try fx.db.appendBatch(&.{.{ .series = a, .points = &.{.{ .ts = 1, .value = 1 }} }});
        } else {
            try fx.db.appendMany(a, &.{.{ .ts = 1, .value = 1 }});
        }
        _ = try fx.db.seriesId("b", &.{}); // the second series still fits
        try testing.expectError(error.TooManySeries, fx.db.seriesId("c", &.{}));
    }
}

test "audit: compact coalesces into a block only while it is smaller than coalesce_below and the result fits max_block_samples" {
    const gpa = testing.allocator;
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (0..Db.coalesce_below) |i| try fx.db.append(s, @intCast(i), 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1 });
        try testing.expectEqual(@as(usize, 1), try checkBlockInvariants(&fx.db));
        for (100..110) |i| try fx.db.append(s, @intCast(i), 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1 });
        // a block of exactly coalesce_below samples is not small: the new run gets a block of its own
        try testing.expectEqual(@as(usize, 2), try checkBlockInvariants(&fx.db));
    }
    {
        // SPEC §5b: a run past the end does not join the last block when the same run already wrote a block in the open transaction
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (100..164) |i| try fx.db.append(s, @intCast(i), 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1 }); // B1: 64 samples
        for (200..205) |i| try fx.db.append(s, @intCast(i), 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1 }); // B2: 5 samples, next to a block that is not small
        try testing.expectEqual(@as(usize, 2), try checkBlockInvariants(&fx.db));
        for (1..6) |i| try fx.db.append(s, @intCast(i), 1); // a gap run before B1
        for (300..310) |i| try fx.db.append(s, @intCast(i), 1); // a run past B2
        _ = try fx.db.compact(1000, .{ .min_run = 1 });
        // the gap run is written first; the run past the end then gets its own block instead of joining B2
        try testing.expectEqual(@as(usize, 4), try checkBlockInvariants(&fx.db));
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        try fx.db.append(s, 0, 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1 });
        for (0..chunk.max_block_samples - 1) |i| try fx.db.append(s, @intCast(100 + i), 1);
        _ = try fx.db.compact(10_000, .{ .min_run = 1 });
        // 1 + 1023 samples fill exactly one block
        try testing.expectEqual(@as(usize, 1), try checkBlockInvariants(&fx.db));
        const all_pts = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(all_pts);
        try testing.expectEqual(@as(usize, chunk.max_block_samples), all_pts.len);
    }
}

test "audit: a sweep keeps the sample AT the cutoff when it ends a block, and does not walk the later blocks of a series" {
    const gpa = testing.allocator;
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (0..10) |i| try fx.db.append(s, @intCast(i), 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1 });
        const res = try fx.db.sweep(9, .{}); // the block's last sample is exactly the cutoff
        try testing.expectEqual(@as(usize, 9), res.deleted);
        const left = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(left);
        try testing.expectEqual(@as(usize, 1), left.len);
        try testing.expectEqual(@as(Timestamp, 9), left[0].ts);
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (0..6 * 64) |i| try fx.db.append(s, @intCast(i), 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1, .chunk_points = 64 });
        try testing.expectEqual(@as(usize, 6), try checkBlockInvariants(&fx.db));
        const res = try fx.db.sweep(1, .{});
        try testing.expectEqual(@as(usize, 1), res.deleted);
        // SPEC: examined <= deleted + series_count + chunks — the five blocks after the straddling one are skipped by one seek
        try testing.expect(res.examined <= res.deleted + 1 + res.chunks);
    }
}

test "audit: deleteRange windows are half-open; deleteRangeChunked commits and counts chunks that removed something and caps whole blocks" {
    const gpa = testing.allocator;
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (1..4) |i| try fx.db.append(s, @intCast(i), 1);
        try testing.expectEqual(@as(usize, 2), try fx.db.deleteRange(s, 1, 3)); // 1 and 2, not 3
        const left = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(left);
        try testing.expectEqual(@as(usize, 1), left.len);
        try testing.expectEqual(@as(Timestamp, 3), left[0].ts);
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        try fx.db.append(s, 100, 1);
        try fx.db.append(s, 101, 1);
        const res = try fx.db.deleteRangeChunked(s, 0, 50, .{});
        try testing.expectEqual(@as(usize, 0), res.removed);
        try testing.expectEqual(@as(usize, 0), res.chunks);
    }
    {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const s = try fx.db.seriesId("m", &.{});
        for (0..256) |i| try fx.db.append(s, @intCast(i), 1);
        _ = try fx.db.compact(1000, .{ .min_run = 1, .chunk_points = 64 });
        try testing.expectEqual(@as(usize, 4), try checkBlockInvariants(&fx.db)); // four blocks of 64
        for (1000..1005) |i| try fx.db.append(s, @intCast(i), 2); // late raw samples after the last block
        const res = try fx.db.deleteRangeChunked(s, 0, 2000, .{ .chunk_points = 64 });
        // a chunk takes whole blocks until it holds chunk_points samples: one 64-sample block each
        try testing.expectEqual(@as(usize, 4), res.chunks);
        try testing.expectEqual(@as(usize, 256 + 5), res.removed);
        const left = try collect(gpa, &fx.db, s, std.math.minInt(i64), std.math.maxInt(i64));
        defer gpa.free(left);
        try testing.expectEqual(@as(usize, 0), left.len);
    }
}

test "audit: deleteSeries reaches blocks whose timestamps all lie before the epoch" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    for (0..10) |i| try fx.db.append(s, @as(Timestamp, @intCast(i)) - 10, 1); // -10 .. -1
    _ = try fx.db.compact(0, .{ .min_run = 1 });
    try testing.expectEqual(@as(usize, 1), try checkBlockInvariants(&fx.db));
    const res = try fx.db.deleteSeries(s, .{});
    try testing.expect(res.existed);
    try testing.expectEqual(@as(usize, 10), res.deleted);
    try testing.expectEqual(@as(usize, 0), try checkBlockInvariants(&fx.db));
    try testing.expectEqual(@as(u64, 0), try fx.db.liveSize());
}

test "audit: Range opens no block cursor when only a foreign key follows the block tag" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    try fx.db.append(s, 1, 1);
    try fx.tree.put(&[_]u8{ 0x09, 1, 2, 3 }, "foreign tenant"); // sorts after every tsdb tag
    var r = try fx.db.range(s, 0, 10);
    defer r.deinit();
    try testing.expect(r.bcur == null);
}

test "audit: aggregate leaves empty buckets null whatever the output held, and writes a last bucket of one sample" {
    var fx = try Fixture.init(testing.allocator);
    defer fx.deinit();
    const s = try fx.db.seriesId("m", &.{});
    try fx.db.append(s, 25, 5); // only the third bucket of [0, 30) step 10 has a sample, and only one
    var out: [3]?f64 = .{ 99, 99, 99 };
    try testing.expectEqual(@as(usize, 3), try fx.db.aggregate(s, 0, 30, 10, .sum, &out));
    try testing.expectEqual(@as(?f64, null), out[0]);
    try testing.expectEqual(@as(?f64, null), out[1]);
    try testing.expectEqual(@as(?f64, 5), out[2]);
    // the bucket count of a degenerate step is 0, never a division by zero
    try testing.expectEqual(@as(usize, 0), Db.bucketCount(0, 10, 0));
    try testing.expectEqual(@as(usize, 0), Db.bucketCount(0, 10, -5));
}

test "hash flooding: series chosen to collide in the id cache stay cheap" {
    const gpa = testing.allocator;
    for ([_]usize{ 1000, 2000 }) |n| {
        var fx = try Fixture.init(gpa);
        defer fx.deinit();
        const specs = try gpa.alloc(Db.SeriesSpec, n);
        defer gpa.free(specs);
        const ids = try gpa.alloc(SeriesId, n);
        defer gpa.free(ids);
        var arena = std.heap.ArenaAllocator.init(gpa);
        defer arena.deinit();
        var index_key: std.ArrayList(u8) = .empty;
        defer index_key.deinit(gpa);
        try fx.db.indexKey(&index_key, "m00000000", &.{});
        const at = std.mem.find(u8, index_key.items, "m00000000").? + 1;
        var have: usize = 0;
        var i: u64 = 0;
        while (have < n) : (i += 1) {
            var digits: [8]u8 = undefined;
            _ = try std.mem.print(&digits, "{d:0>8}", .{i});
            index_key.items[at..][0..8].* = digits;
            // One probe chain under the unseeded Wyhash the cache used.
            if (std.hash.Wyhash.hash(0, index_key.items) & 0xfff != 0) continue;
            specs[have] = .{ .name = try arena.allocator().print("m{s}", .{digits}), .labels = &.{} };
            have += 1;
        }
        keyedhash.test_compares = 0;
        try fx.db.seriesIds(specs, ids);
        for (specs, ids) |s, id| try testing.expectEqual(id, try fx.db.seriesId(s.name, s.labels));
        try testing.expect(keyedhash.test_compares < 6 * n);
    }
}
