// SPDX-License-Identifier: MIT
//! Streaming layer: read a file (or any positional `std.Io.File`) in bounded
//! memory, yielding CSV records with their ABSOLUTE file byte offsets.
//!
//! `ChunkReader` slices a file into record-aligned chunks (each ending on the
//! last '\n' in its window) so peak memory is bounded by
//! `max_record_len + chunk_size` (`ChunkReader.capacityBound()`), not the
//! file size. `StreamReader` composes `ChunkReader` with an in-memory
//! `LineIterator` per chunk so a caller pulls one record at a time and every
//! record carries `chunk_start_in_file + record_start_in_chunk` — the exact
//! source byte offset, so a consumer can seek back to the original bytes.
//!
//! Provenance: original work of the zig-libs authors (MIT).

const std = @import("std");
const line = @import("line.zig");
const Header = @import("header.zig").Header;

pub const LineSlice = line.LineSlice;
pub const LineIterator = line.LineIterator;

/// Default target chunk size (10 MiB), used when the caller asks for 0. It is
/// NOT a floor for anything: the 10 MiB floor this used to place under
/// `max_record_len` was removed as F5 (see `ChunkReader.initMax`), so a caller
/// asking for small chunks gets a small record cap too. The buffer may grow
/// above the target for a long record, but never past `max_record_len` (see
/// `ChunkReader.max_record_len`): a newline-free input is rejected with
/// `error.RecordTooLong` rather than buffering the whole file.
pub const default_chunk_size: usize = 10 * 1024 * 1024;

/// Size of the read that probes for EOF once the stat size has been consumed.
const eof_probe_size: usize = 64 * 1024;

/// Returns the index of the LAST '\n' in `bytes`, or null if there is none.
/// Every '\n' is a record boundary (no multi-line quoted fields — see
/// `LineIterator`), so this is just the last newline. This is what bounds chunk
/// memory: an unbalanced quote can no longer hide every newline and force the
/// buffer to grow without limit.
fn findLastBoundary(bytes: []const u8) ?usize {
    return std.mem.findScalarLast(u8, bytes, '\n');
}

/// Streaming file reader that yields chunks ending on record boundaries. Owns a
/// backing `buffer` that holds residual bytes between calls. The slice returned
/// by `nextChunk` is valid only until the next call.
pub const ChunkReader = struct {
    io: std.Io,
    file: std.Io.File,
    buffer: std.array_list.Managed(u8),
    /// Target chunk size; the read window per rotation. Configurable so tests
    /// (and memory-constrained callers) can force many small chunks.
    chunk_size: usize,
    /// Number of bytes returned by the previous nextChunk() call. Those bytes
    /// are discarded from the front of `buffer` at the start of the next call
    /// so only residual remains.
    last_emit_len: usize,
    /// Total file size (from stat at init); used to right-size the buffer so
    /// files smaller than `chunk_size` do not pay for a full allocation.
    total_size: u64,
    bytes_read: u64,
    eof: bool,
    /// File byte offset of `buffer.items[0]`. Incremented by `last_emit_len`
    /// whenever a previously returned chunk is dropped (at the start of
    /// `nextChunk`). Callers compute the absolute file offset of any returned
    /// byte as `byte_index_in_chunk + chunk_start_in_file`.
    chunk_start_in_file: u64,
    /// Hard cap on a single record (bytes accumulated with no '\n'). A
    /// newline-free input would otherwise grow `buffer` to the whole file size
    /// (memory DoS); once the buffer reaches this without a record boundary, a
    /// non-EOF read errors with `error.RecordTooLong`. Resolves to the target
    /// chunk size when the caller passes 0 — there is NO 10 MiB floor under it
    /// any more; that floor was F5 and `initMax` below says why it went.
    max_record_len: usize,
    /// `.span` mode (set with `setSpan`): chunks are cut after the last
    /// complete record as `line.SpanScanner` reads it, not at the last `\n`.
    /// Holds the scanner state as of the start of the unread residual.
    span: ?line.SpanScanner = null,
    /// Diagnostic: bytes the cut search has looked at, summed over every
    /// refill (a witness that a record growing over many refills is not
    /// rescanned quadratically, sweep CS-4).
    scanned: u64 = 0,
    /// Lazy mode only: `buffer.items[0..clean]` is known to hold no `\n`, so a
    /// refill searches the new bytes alone instead of the whole residual. True
    /// for the residual after a cut (the cut is the LAST `\n`) and for every
    /// buffer a search found no `\n` in. Unused in `.span` mode, whose scanner
    /// restarts at the residual's first byte (quote state is not resumable).
    clean: usize = 0,

    pub fn init(io: std.Io, alloc: std.mem.Allocator, file: std.Io.File, chunk_size: usize) !ChunkReader {
        return initMax(io, alloc, file, chunk_size, 0);
    }

    /// `max_record_len` of 0 means "the resolved chunk size". The README and
    /// SPEC used to call the chunk size the peak; the buffer also carries the
    /// previous chunk's partial record, so the peak is `capacityBound()`,
    /// twice the chunk size by default. It used to be `@max(resolved_chunk, default_chunk_size)`, a
    /// **10 MiB floor the caller could not lower**: asking for 1 KiB chunks
    /// still permitted a 1 MiB allocation with no error, and
    /// `StreamReader.Options` exposed no knob at all
    /// (W2 re-audit 2026-09-02, `csvstream` F5).
    pub fn initMax(
        io: std.Io,
        alloc: std.mem.Allocator,
        file: std.Io.File,
        chunk_size: usize,
        max_record_len: usize,
    ) !ChunkReader {
        const stat = try file.stat(io);
        const resolved_chunk = if (chunk_size == 0) default_chunk_size else chunk_size;
        return .{
            .io = io,
            .file = file,
            .buffer = std.array_list.Managed(u8).init(alloc),
            .chunk_size = resolved_chunk,
            .last_emit_len = 0,
            .total_size = stat.size,
            .bytes_read = 0,
            .eof = false,
            .chunk_start_in_file = 0,
            .max_record_len = if (max_record_len == 0) resolved_chunk else max_record_len,
        };
    }

    /// The most the internal buffer ever holds: a residual shorter than
    /// `max_record_len` plus one read of at most `chunk_size`. This, not the
    /// chunk size alone, is the reader's memory bound -- `max_record_len`
    /// defaults to the chunk size, so by default it is twice the chunk size.
    pub fn capacityBound(self: *const ChunkReader) usize {
        return self.max_record_len +| self.chunk_size;
    }

    pub fn deinit(self: *ChunkReader) void {
        self.buffer.deinit();
    }

    /// Switch to `.span` mode before the first `nextChunk`. The scanner's
    /// `max_record_len` is forced to this reader's, so a spanned record hits
    /// the fallback before the buffer reaches its bound, never
    /// `error.RecordTooLong`.
    pub fn setSpan(self: *ChunkReader, quote: u8, cfg: line.SpanConfig) void {
        var c = cfg;
        c.max_record_len = self.max_record_len;
        self.span = line.SpanScanner.init(quote, c);
    }

    /// Repositions the reader so the next chunk starts at file offset
    /// `byte_offset`, which the caller must know to be the start of a record
    /// (a `LineSlice.byte_offset` it saw earlier, or 0). The residual and the
    /// EOF state are dropped; no I/O happens here, the next `nextChunk` reads
    /// from the new offset. An offset at or past the end of the file simply
    /// yields no more chunks.
    pub fn seekTo(self: *ChunkReader, byte_offset: u64) void {
        self.buffer.items.len = 0;
        self.last_emit_len = 0;
        self.chunk_start_in_file = byte_offset;
        self.bytes_read = byte_offset;
        self.eof = false;
        self.clean = 0;
    }

    /// Where the chunk ends: one past the last record boundary in the buffer,
    /// or null when the buffer holds no complete record yet. Lazy mode: the
    /// last `\n`. Span mode: scan records forward from the residual's start
    /// with the scanner, committing its state only for the records emitted.
    fn findCut(self: *ChunkReader) ?usize {
        var scanner = self.span orelse {
            const bytes = self.buffer.items;
            const b = findLastBoundary(bytes[@min(self.clean, bytes.len)..]) orelse {
                self.clean = bytes.len;
                return null;
            };
            return self.clean + b + 1;
        };
        const bytes = self.buffer.items;
        // `StreamReader` strips a leading BOM before splitting the first
        // chunk; the cut must be computed on the same bytes, or a quote right
        // after the BOM opens a field for one and not the other.
        var pos: usize = if (self.chunk_start_in_file == 0 and std.mem.startsWith(u8, bytes, line.utf8_bom)) line.utf8_bom.len else 0;
        var cut: ?usize = null;
        var committed = scanner;
        while (pos < bytes.len) {
            switch (scanner.scan(bytes, pos, false)) {
                .incomplete => break,
                .record => |r| {
                    pos = r.next;
                    cut = r.next;
                    committed = scanner;
                },
            }
        }
        if (cut != null) self.span = committed;
        return cut;
    }

    /// Returns the next chunk of bytes ending at a record boundary (the last
    /// '\n' in the window). At EOF, returns the remaining bytes verbatim.
    /// Returns null when nothing is left.
    pub fn nextChunk(self: *ChunkReader) !?[]const u8 {
        // Drop bytes returned by the previous call so only residual remains.
        if (self.last_emit_len > 0) {
            const tail_len = self.buffer.items.len - self.last_emit_len;
            if (tail_len > 0) {
                std.mem.copyForwards(
                    u8,
                    self.buffer.items[0..tail_len],
                    self.buffer.items[self.last_emit_len..],
                );
            }
            self.buffer.items.len = tail_len;
            // The bytes that used to sit at buffer.items[0..last_emit_len] are
            // gone; the residual that shifted forward starts at the file offset
            // previously occupied by the dropped prefix.
            self.chunk_start_in_file += self.last_emit_len;
            self.last_emit_len = 0;
            // The residual follows the last `\n` (lazy mode), so it has none.
            self.clean = tail_len;
        }
        // Read-size multiplier for refills that found no cut (see below).
        var grow: usize = 1;
        while (true) {
            self.scanned +|= self.buffer.items.len - if (self.span == null) @min(self.clean, self.buffer.items.len) else 0;
            if (self.findCut()) |cut| {
                self.last_emit_len = cut;
                return self.buffer.items[0..self.last_emit_len];
            }
            if (self.eof) {
                if (self.buffer.items.len == 0) return null;
                self.last_emit_len = self.buffer.items.len;
                return self.buffer.items;
            }
            // Right-size the next read from the size seen at `init` — but
            // only as a HINT. Deciding EOF from it made two silent failures:
            // any readable file whose `stat.size` is 0 (every `/proc` file)
            // yielded zero records and was indistinguishable from an empty
            // one, and bytes appended after `init` were dropped with the last
            // partial record emitted as if it were complete. EOF now comes
            // from a read returning 0, which is the only thing that means it
            // (W2 re-audit 2026-09-02, `csvstream` F6).
            // Past the stat size the hint is only an EOF probe: it need not be
            // a whole chunk (a huge `chunk_size` meaning "read it all" then
            // failed to allocate at EOF, sweep CS-1).
            const hint: u64 = if (self.bytes_read >= self.total_size)
                @min(self.chunk_size, eof_probe_size)
            else
                self.total_size - self.bytes_read;
            // Bound memory on a newline-free input: if we have already buffered a
            // whole record's worth (max_record_len) with no boundary and there is
            // still more file to read, the record is pathological — fail closed
            // instead of growing the buffer to the entire file size.
            if (self.buffer.items.len >= self.max_record_len) return error.RecordTooLong;
            const base_cap: usize = @intCast(@min(@as(u64, self.chunk_size), hint));
            // Every refill that finds no cut rescans the whole residual, so a
            // record growing over many small reads cost O(M^2 / chunk). From the
            // second read of one call on, double the read (bounded by what the
            // record cap still allows, never below the plain read): O(M log M)
            // total. Records within one chunk take the first, unchanged read
            // (sweep CS-4).
            const room = @max(base_cap, self.max_record_len - self.buffer.items.len);
            const file_room: usize = if (self.bytes_read < self.total_size) @max(base_cap, @as(usize, @intCast(@min(hint, std.math.maxInt(usize))))) else std.math.maxInt(usize);
            const want_cap: usize = @min(@min(base_cap *| grow, room), file_room);
            grow *|= 2;
            // Grow geometrically, but never past `capacity_bound`: the buffer
            // holds at most a residual (< max_record_len, or the check above
            // fired) plus one read (<= chunk_size). `ensureUnusedCapacity`
            // grew ~1.5x past what the reads needed, so the documented
            // memory bound was exceeded by the allocator's growth factor
            // (measured 2026-09-17: 15,728,768 B of capacity under a
            // 10,485,760 B cap). The READ sizes are unchanged, so the chunks
            // this returns are byte-for-byte what they were.
            // Saturating: with `chunk_size` near maxInt the hint after the last
            // byte is `chunk_size` and the sum wrapped (sweep CS-1); the
            // allocation below then fails with OutOfMemory instead.
            const need = self.buffer.items.len +| want_cap;
            if (need > self.buffer.capacity) {
                const grown = @max(need, self.buffer.capacity +| self.buffer.capacity / 2);
                try self.buffer.ensureTotalCapacityPrecise(@min(grown, self.capacityBound()));
            }
            const dest = self.buffer.unusedCapacitySlice();
            const want = @min(dest.len, want_cap);
            // Positional read at the running file offset (`bytes_read`). Zig
            // 0.16 has no stateful `File.read`; positional reads also mean a
            // fresh ChunkReader starts at offset 0 with no seek.
            const n = try self.file.readPositionalAll(self.io, dest[0..want], self.bytes_read);
            self.buffer.items.len += n;
            self.bytes_read += n;
            if (n == 0) self.eof = true;
        }
    }
};

fn isNewline(b: u8) bool {
    return b == '\n' or b == '\r';
}

fn validateDialect(opts: StreamReader.Options) error{InvalidDialect}!void {
    if (isNewline(opts.delimiter)) return error.InvalidDialect;
    if (opts.quote != 0 and (isNewline(opts.quote) or opts.quote == opts.delimiter)) return error.InvalidDialect;
    if (opts.escape != 0 and (isNewline(opts.escape) or opts.escape == opts.delimiter)) return error.InvalidDialect;
    if (opts.comment != 0 and (isNewline(opts.comment) or opts.comment == opts.delimiter)) return error.InvalidDialect;
}

/// Unified streaming CSV reader: composes `ChunkReader` (file → record-aligned
/// chunks) with a per-chunk `LineIterator` (chunk → records). `next()` returns
/// one `LineSlice` at a time with an ABSOLUTE file byte offset, in bounded
/// memory regardless of file size.
///
/// Because chunks always end on a record boundary, no record ever spans a chunk
/// boundary, so each chunk's iterator drains cleanly before the next chunk
/// loads. In `.span` mode (`Options.quoted_newlines`) that boundary is the end
/// of the last complete record as `line.SpanScanner` reads it — the same
/// function then splits the chunk, so the two agree.
///
/// Borrow contract: the `bytes` of a returned `LineSlice` point into the
/// reader's internal buffer and stay valid only until the next `next()` call
/// that advances into a new chunk. Copy out anything you must retain.
pub const StreamReader = struct {
    chunks: ChunkReader,
    quote: u8,
    /// Field delimiter, threaded through to `nextFields`'s `splitFields` call.
    /// `next()` itself is delimiter-agnostic (it only returns whole-record
    /// bytes), so storing this here is purely for `nextFields` convenience —
    /// callers who split fields themselves may still pass any delimiter they
    /// like to `splitFields` directly.
    delimiter: u8,
    lines: LineIterator,
    /// Set once the first chunk has been inspected for a leading UTF-8 BOM
    /// (only the very first bytes of the whole stream can carry one).
    checked_bom: bool = false,
    /// Dialect and policy for `nextFields` (see `Options`).
    split: line.SplitOptions,
    fields_per_record: line.FieldCheck,
    /// The field count every `nextFields` row must have, once known.
    expected_fields: ?usize = null,
    /// The record `next()` returned last — after an error from `nextFields`
    /// (`FieldCountMismatch`, a `strict` quote error) it is the offending
    /// one, with its `line_number`, `record_index` and `byte_offset`. Its
    /// `bytes` follow `next()`'s borrow contract (valid until a new chunk).
    last: LineSlice = .{ .bytes = "", .byte_offset = 0 },

    pub const Options = struct {
        /// Quoting char (0 disables quoting; '"' = RFC 4180).
        quote: u8 = '"',
        /// Field delimiter, used by `nextFields` (see field doc).
        delimiter: u8 = ',',
        /// Target chunk size in bytes (0 = `default_chunk_size`).
        chunk_size: usize = default_chunk_size,
        /// Longest single record this reader will buffer before returning
        /// `error.RecordTooLong`. 0 = the resolved chunk size, which makes the
        /// reader's peak twice the chunk size (`ChunkReader.capacityBound()`).
        /// In `.span` mode it is also the byte cap on one spanned record.
        max_record_len: usize = 0,
        /// `.end_record` (default): every `\n` ends a record. `.span`: a
        /// quoted field may contain newlines, bounded — see `line.SpanConfig`.
        quoted_newlines: line.QuotedNewlines = .end_record,
        /// `.span` mode: newlines one quoted field may contain before its
        /// opening quote is declared stray. The look-ahead per stray quote
        /// costs up to `min(max_quoted_lines lines, max_record_len)` bytes: a
        /// huge value with a huge `max_record_len` lets hostile input make every
        /// line rescan up to the cap.
        max_quoted_lines: usize = line.default_max_quoted_lines,
        /// `.span` mode: the field count a spanned record must have to keep
        /// its span. `.first_record` = the header's.
        field_check: line.FieldCheck = .none,
        /// Dialect, as `line.SplitOptions` documents each: an escape byte
        /// inside quotes, `""` as an escape, whitespace trimming. Applied to
        /// the record scan (`.span`) and to `nextFields` alike.
        escape: u8 = 0,
        double_quote: bool = true,
        trim: line.Trim = .none,
        /// A record starting with this byte is a comment line and skipped
        /// (Go `Comment`, rust-csv `comment`). 0 = none.
        comment: u8 = 0,
        /// Empty lines: skipped (default) or returned as records with empty
        /// `bytes` (`line.BlankLines`). Applies to both quoted-newline modes.
        blank_lines: line.BlankLines = .skip,
        /// `nextFields` refuses malformed quoting (`line.SplitOptions.strict`).
        strict: bool = false,
        /// `nextFields` refuses a row whose field count differs with
        /// `error.FieldCountMismatch` — Go `FieldsPerRecord` (`.first_record`
        /// = 0, `.count` = n, `.none` = -1), rust-csv `flexible(false)`.
        /// `last` names the row. Rows read with `next()` are not checked.
        /// The count is the first row's as split, so under `.truncate` or
        /// `trailing_empty_field = false` it is that reading's count (the
        /// `.span` scanner's `field_check` always counts the default way).
        fields_per_record: line.FieldCheck = .none,
    };

    /// Refuses a dialect that cannot be read consistently (`error.InvalidDialect`):
    /// a newline byte (`\n`, `\r`) as delimiter, quote, escape or comment, the
    /// delimiter equal to the quote, the escape or the comment (Go's
    /// `Reader.Comma` validation; Python's `csv` refuses a newline delimiter
    /// too). A `0` quote, escape or comment means "none" and is never compared.
    /// `escape == quote` stays valid: it is the doubling convention.
    pub fn init(io: std.Io, alloc: std.mem.Allocator, file: std.Io.File, opts: Options) !StreamReader {
        try validateDialect(opts);
        var chunks = try ChunkReader.initMax(io, alloc, file, opts.chunk_size, opts.max_record_len);
        var lines = LineIterator.initOpts("", 0, .{ .quote = opts.quote, .escape = opts.escape, .comment = opts.comment, .blank_lines = opts.blank_lines });
        if (opts.quoted_newlines == .span) {
            chunks.setSpan(opts.quote, .{
                .delimiter = opts.delimiter,
                .max_quoted_lines = opts.max_quoted_lines,
                .field_check = opts.field_check,
                .escape = opts.escape,
                .double_quote = opts.double_quote,
                .trim = opts.trim,
                .comment = opts.comment,
                .blank_lines = opts.blank_lines,
            });
            lines = LineIterator.initSpanScanner("", 0, chunks.span.?);
        }
        return .{
            .chunks = chunks,
            .quote = opts.quote,
            .delimiter = opts.delimiter,
            .lines = lines,
            .split = .{
                .escape = opts.escape,
                .double_quote = opts.double_quote,
                .trim = opts.trim,
                .strict = opts.strict,
            },
            .fields_per_record = opts.fields_per_record,
            .expected_fields = switch (opts.fields_per_record) {
                .count => |n| n,
                else => null,
            },
        };
    }

    pub fn deinit(self: *StreamReader) void {
        self.chunks.deinit();
    }

    /// Seek to the record that starts at file offset `byte_offset` (rust-csv
    /// `Reader::seek`; offsets are the absolute `LineSlice.byte_offset` values
    /// `next` returned, or 0 for the start of the file). The next `next` reads
    /// from there, in either direction. The offset must be a record start, as
    /// the reader cannot tell: seeking into the middle of a record yields a
    /// partial first record, and inside a `.span` record the quote state is
    /// not recovered. A seek to 0 re-strips a leading BOM. `line_number` and
    /// `record_index` restart from 1 and 0 at the seek point (not recoverable
    /// from a byte offset, exact only after a seek to 0; a caller that saved
    /// them with the offset may set `lines.line` / `lines.record` after the
    /// seek). `fields_per_record` / `field_check` keep the count already
    /// learned. Offsets at or past the end of the file make `next` return null.
    pub fn seekTo(self: *StreamReader, byte_offset: u64) void {
        self.chunks.seekTo(byte_offset);
        self.checked_bom = byte_offset != 0;
        self.lines = if (self.chunks.span) |scanner|
            LineIterator.initSpanScanner("", 0, scanner)
        else
            LineIterator.initOpts("", 0, .{ .quote = self.quote, .escape = self.lines.escape, .comment = self.lines.comment, .blank_lines = self.lines.blank_lines });
    }

    /// Returns the next CSV record with its absolute file byte offset, or null
    /// at EOF. A leading UTF-8 BOM on the very first chunk is detected and
    /// stripped before records are split out of it; the byte offset of the
    /// first record therefore starts right after the BOM, not at 0.
    pub fn next(self: *StreamReader) !?LineSlice {
        while (true) {
            if (self.lines.next()) |rec| {
                self.last = rec;
                return rec;
            }
            const chunk = (try self.chunks.nextChunk()) orelse return null;
            var bytes = chunk;
            var base_offset = self.chunks.chunk_start_in_file;
            if (!self.checked_bom) {
                self.checked_bom = true;
                if (base_offset == 0) {
                    const without_bom = line.stripBom(chunk);
                    if (without_bom.len != chunk.len) {
                        bytes = without_bom;
                        base_offset += chunk.len - without_bom.len;
                    }
                }
            }
            // Span mode: the drained iterator's scanner is exactly the state
            // at this chunk's start (it has read every record before it).
            // The line and record counters continue across chunks.
            var lines = if (self.lines.span) |scanner|
                LineIterator.initSpanScanner(bytes, base_offset, scanner)
            else
                LineIterator.initOpts(bytes, base_offset, .{ .quote = self.quote, .escape = self.lines.escape, .comment = self.lines.comment, .blank_lines = self.lines.blank_lines });
            lines.line = self.lines.line;
            lines.record = self.lines.record;
            self.lines = lines;
        }
    }

    /// Convenience: `next()` followed by `splitFields` using the reader's
    /// configured `delimiter`/`quote`. Returns null at EOF. See `splitFields`
    /// for the `buf`/allocator contract (fields borrow the record's bytes
    /// except for escaped-quote fields, which are allocated from `alloc`) —
    /// the same borrow contract as `next()`'s `LineSlice.bytes` therefore
    /// applies transitively to the returned field slices. The escaped-quote
    /// copies are the caller's: pass an arena reset per record, or call
    /// `next()` and `splitFields` yourself so you hold the record bytes that
    /// `freeFields` needs.
    pub fn nextFields(self: *StreamReader, buf: [][]const u8, alloc: std.mem.Allocator) !?[][]const u8 {
        return self.nextFieldsOpts(buf, alloc, .{});
    }

    /// `nextFields` with the caller's per-call policy. Of `opts`, only
    /// `on_overflow`, `trailing_empty_field` and `diag` are taken, and
    /// `strict = true` turns strictness on for this call; the dialect
    /// (`escape`, `double_quote`, `trim`) is the reader's, set at `init` —
    /// it has to be, because the record scan already read the file by it.
    /// The overflow choice is the same one
    /// `splitFieldsOpts` offers, one layer up, so a `StreamReader` caller is
    /// not forced back down to the in-memory API to express it. Per call, not
    /// per reader: a caller splitting a header and its rows with one reader
    /// generally wants to hear about an over-wide header and not about
    /// over-wide rows. See `line.OverflowPolicy` before choosing `.truncate`.
    pub fn nextFieldsOpts(
        self: *StreamReader,
        buf: [][]const u8,
        alloc: std.mem.Allocator,
        opts: line.SplitOptions,
    ) !?[][]const u8 {
        const rec = (try self.next()) orelse return null;
        // The dialect is the reader's (set at `init`); the caller's options
        // add the per-call policy: overflow, trailing field, diagnostics.
        var o = self.split;
        o.on_overflow = opts.on_overflow;
        o.trailing_empty_field = opts.trailing_empty_field;
        o.diag = opts.diag;
        o.strict = o.strict or opts.strict;
        const fields = try line.splitFieldsOpts(rec.bytes, buf, self.delimiter, self.quote, alloc, o);
        if (self.fields_per_record != .none) {
            if (self.expected_fields) |want| {
                if (fields.len != want) {
                    line.freeFields(rec.bytes, fields, alloc);
                    return error.FieldCountMismatch;
                }
            } else self.expected_fields = fields.len;
        }
        return fields;
    }

    /// Reads the next record as the header row (rust-csv `has_headers`,
    /// Python `DictReader`): its fields become a `Header` owned by the
    /// caller. Null at EOF. `buf` must hold the header's fields. Under
    /// `fields_per_record = .first_record` the header sets the count.
    pub fn readHeader(self: *StreamReader, buf: [][]const u8, alloc: std.mem.Allocator) !?Header {
        var arena: std.heap.ArenaAllocator = .init(alloc);
        defer arena.deinit();
        const fields = (try self.nextFieldsOpts(buf, arena.allocator(), .{})) orelse return null;
        return try Header.initKeyed(alloc, fields, .random(self.chunks.io));
    }
};

// ============================================================
// Tests
// ============================================================

const t = std.testing;

test "ChunkReader: residual + chunk_start_in_file bookkeeping" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "a,1\nb,2\nc,3\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var cr = try ChunkReader.init(t.io, t.allocator, f, default_chunk_size);
    defer cr.deinit();
    // File is far below chunk_size, so the whole body comes back as one chunk
    // ending on its final '\n'; offset starts at 0.
    const c0 = (try cr.nextChunk()) orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings(body, c0);
    try t.expectEqual(@as(u64, 0), cr.chunk_start_in_file);
    // Nothing left after the trailing newline.
    try t.expect((try cr.nextChunk()) == null);
}

test "ChunkReader: chunk_size 0 falls back to default_chunk_size, not a zero-length read" {
    // init's ternary (chunk_size == 0 -> default_chunk_size) was never
    // exercised — every existing test passes a nonzero chunk_size or the
    // named default constant directly. A dropped fallback silently reads
    // zero bytes per iteration and yields no records at all.
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "a,1\nb,2\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var cr = try ChunkReader.init(t.io, t.allocator, f, 0);
    defer cr.deinit();
    try t.expectEqual(default_chunk_size, cr.chunk_size);
    const c0 = (try cr.nextChunk()) orelse return error.TestUnexpectedResult;
    try t.expectEqualStrings(body, c0);
}

test "ChunkReader: max_record_len follows a configured chunk_size larger than the default" {
    // Pins the ABOVE-default direction: a caller asking for more than 10 MiB
    // of chunk gets that as its record cap, not the default. The below-default
    // direction (F5: a small chunk_size must yield a small cap, no 10 MiB
    // floor) is pinned by the `initMax` test further down.
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = "x\n" });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    const big: usize = default_chunk_size + 1024;
    var cr = try ChunkReader.init(t.io, t.allocator, f, big);
    defer cr.deinit();
    try t.expectEqual(big, cr.max_record_len);
}

test "ChunkReader: a newline-free record past max_record_len is rejected, not buffered unbounded (audit MED)" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    // 32 bytes with no '\n': the old ChunkReader grew its buffer to the whole
    // file size (memory DoS). It must now fail closed once past max_record_len.
    const body = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var cr = try ChunkReader.init(t.io, t.allocator, f, 4);
    defer cr.deinit();
    cr.max_record_len = 8; // shrink the cap for a cheap test
    try t.expectError(error.RecordTooLong, cr.nextChunk());
}

test "ChunkReader: the buffer never outgrows capacityBound, on a pathological or an ordinary input" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();

    // Newline-free: reads 4 KiB at a time until the cap refuses. The cap is
    // set one byte past three reads, so the fourth read is the one that
    // brings the buffer to just under the bound -- where the allocator's own
    // ~1.5x growth factor used to carry capacity past it (16 384 bytes
    // needed against a bound of 16 385; checked by restoring the old
    // `ensureUnusedCapacity`, which fails this test).
    const flat = try t.allocator.alloc(u8, 64 * 1024);
    defer t.allocator.free(flat);
    @memset(flat, 'a');
    try tmp.dir.writeFile(t.io, .{ .sub_path = "flat.csv", .data = flat });
    var f = try tmp.dir.openFile(t.io, "flat.csv", .{});
    defer f.close(t.io);
    var cr = try ChunkReader.initMax(t.io, t.allocator, f, 4096, 3 * 4096 + 1);
    defer cr.deinit();
    try t.expectError(error.RecordTooLong, cr.nextChunk());
    try t.expect(cr.buffer.capacity <= cr.capacityBound());

    // Ordinary records, each chunk leaving a residual: every chunk still
    // arrives, and capacity stays under the bound throughout.
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(t.allocator);
    for (0..2000) |i| try body.print(t.allocator, "row{d},{d}\n", .{ i, i * 7 });
    try tmp.dir.writeFile(t.io, .{ .sub_path = "rows.csv", .data = body.items });
    var g = try tmp.dir.openFile(t.io, "rows.csv", .{});
    defer g.close(t.io);
    var cr2 = try ChunkReader.init(t.io, t.allocator, g, 1000);
    defer cr2.deinit();
    var total: usize = 0;
    while (try cr2.nextChunk()) |c| {
        total += c.len;
        try t.expect(cr2.buffer.capacity <= cr2.capacityBound());
    }
    try t.expectEqual(body.items.len, total);
}

test "ChunkReader: tiny chunk_size splits on record boundaries across many chunks" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "aa,1\nbb,2\ncc,3\ndd,4\n"; // 4 records, 5 bytes each = 20 bytes
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    // chunk_size 6 → each window holds at most one 5-byte record boundary.
    var cr = try ChunkReader.init(t.io, t.allocator, f, 6);
    defer cr.deinit();
    var seen: usize = 0;
    var chunks: usize = 0;
    while (try cr.nextChunk()) |chunk| {
        // Every emitted chunk must end on a newline (or be the EOF remainder;
        // here the body ends in '\n' so all chunks end on it).
        try t.expectEqual(@as(u8, '\n'), chunk[chunk.len - 1]);
        // The chunk's bytes must equal the source at chunk_start_in_file.
        // `chunk_start_in_file` is `u64` deliberately (a real file offset can
        // exceed a 32-bit `usize`); this test slices a 20-byte in-memory
        // `body`, so the live value is always tiny and the narrowing cast is
        // safe here without changing the field's production type.
        try t.expectEqualStrings(body[@as(usize, @intCast(cr.chunk_start_in_file))..][0..chunk.len], chunk);
        seen += chunk.len;
        chunks += 1;
    }
    try t.expectEqual(body.len, seen);
    try t.expect(chunks >= 2); // proves multi-chunk streaming actually happened
}

test "StreamReader: records carry absolute file offsets across chunk boundaries" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "aa,1\nbb,2\ncc,3\ndd,4\nee,5\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    // Force many small chunks so records come from different chunks.
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .quote = '"', .chunk_size = 7 });
    defer sr.deinit();

    const expect = [_]struct { bytes: []const u8, off: u64 }{
        .{ .bytes = "aa,1", .off = 0 },
        .{ .bytes = "bb,2", .off = 5 },
        .{ .bytes = "cc,3", .off = 10 },
        .{ .bytes = "dd,4", .off = 15 },
        .{ .bytes = "ee,5", .off = 20 },
    };
    var crossed_chunk = false;
    for (expect) |e| {
        const rec = (try sr.next()) orelse return error.TestUnexpectedResult;
        try t.expectEqualStrings(e.bytes, rec.bytes);
        try t.expectEqual(e.off, rec.byte_offset);
        // THE POINT: the reported offset indexes the exact source bytes.
        // `byte_offset` is `u64` deliberately (a real file offset can exceed a
        // 32-bit `usize`), same as `chunk_start_in_file` above; this test
        // slices a 25-byte in-memory `body`, so the live value is always tiny
        // and the narrowing cast is safe without changing the field's
        // production type.
        try t.expectEqualStrings(body[@as(usize, @intCast(rec.byte_offset))..][0..rec.bytes.len], rec.bytes);
        if (rec.byte_offset >= 7) crossed_chunk = true;
    }
    try t.expect((try sr.next()) == null);
    try t.expect(crossed_chunk); // at least one record came from a later chunk

    // Prove seek-back works: re-open the file and positionally read the bytes
    // for record #3 ("cc,3") at its reported offset.
    var g = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer g.close(t.io);
    var back: [4]u8 = undefined;
    const n = try g.readPositionalAll(t.io, &back, 10);
    try t.expectEqual(@as(usize, 4), n);
    try t.expectEqualStrings("cc,3", &back);
}

test "StreamReader: CRLF + quoted embedded delimiter over small chunks" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    // Second record has a quoted field with an embedded comma; CRLF endings.
    const body = "a,b\r\n\"x,y\",z\r\nc,d\r\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = 8 });
    defer sr.deinit();

    const r1 = (try sr.next()).?;
    try t.expectEqualStrings("a,b", r1.bytes); // CR stripped
    const r2 = (try sr.next()).?;
    try t.expectEqualStrings("\"x,y\",z", r2.bytes); // one record, comma protected
    try t.expect(!r2.unbalanced_quote);

    // Split the streamed record into fields with the in-memory splitter — do it
    // NOW, before advancing: the borrow contract says r2.bytes is only valid
    // until the next `next()` that crosses into a new chunk.
    var fbuf: [8][]const u8 = undefined;
    const fields = try line.splitFields(r2.bytes, &fbuf, ',', '"', t.allocator);
    try t.expectEqual(@as(usize, 2), fields.len);
    try t.expectEqualStrings("x,y", fields[0]);
    try t.expectEqualStrings("z", fields[1]);

    const r3 = (try sr.next()).?;
    try t.expectEqualStrings("c,d", r3.bytes);
    try t.expect((try sr.next()) == null);
}

test "StreamReader: empty file yields no records" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "empty.csv", .data = "" });
    var f = try tmp.dir.openFile(t.io, "empty.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{});
    defer sr.deinit();
    try t.expect((try sr.next()) == null);
}

test "StreamReader: blank_lines = .as_record across chunk boundaries, both quoted-newline modes" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "a,1\n\n\nb,2\r\n\r\nc,3\n\n"; // 3 blank lines between, one after the last record
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    const want = [_][]const u8{ "a,1", "", "", "b,2", "", "c,3", "" };
    for ([_]line.QuotedNewlines{ .end_record, .span }) |mode| {
        for ([_]usize{ 5, 6, 64 }) |chunk| {
            var f = try tmp.dir.openFile(t.io, "in.csv", .{});
            defer f.close(t.io);
            var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = chunk, .quoted_newlines = mode, .blank_lines = .as_record });
            defer sr.deinit();
            for (want, 0..) |w, i| {
                const r = (try sr.next()) orelse return error.TestUnexpectedResult;
                try t.expectEqualStrings(w, r.bytes);
                try t.expectEqual(@as(u64, i), r.record_index);
            }
            try t.expect((try sr.next()) == null);
            // seekTo keeps the option: offset 5 is the second blank line.
            sr.seekTo(5);
            try t.expectEqualStrings("", (try sr.next()).?.bytes);
            try t.expectEqualStrings("b,2", (try sr.next()).?.bytes);
        }
    }
}

test "StreamReader: blank lines are skipped by default" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = "a\n\n\r\nb\n\n" });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = 2 });
    defer sr.deinit();
    try t.expectEqualStrings("a", (try sr.next()).?.bytes);
    try t.expectEqualStrings("b", (try sr.next()).?.bytes);
    try t.expect((try sr.next()) == null);
}

test "StreamReader: last record without trailing newline is still emitted" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "a,1\nb,2\nc,3"; // no final '\n'
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = 5 });
    defer sr.deinit();
    _ = (try sr.next()).?;
    _ = (try sr.next()).?;
    const r3 = (try sr.next()).?;
    try t.expectEqualStrings("c,3", r3.bytes);
    try t.expectEqual(@as(u64, 8), r3.byte_offset);
    try t.expect((try sr.next()) == null);
}

test "StreamReader: leading UTF-8 BOM is detected and stripped, offsets shift past it" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "\xEF\xBB\xBFname,age\nalice,30\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "bom.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "bom.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{});
    defer sr.deinit();

    const r1 = (try sr.next()).?;
    try t.expectEqualStrings("name,age", r1.bytes); // no BOM bytes leaked in
    try t.expectEqual(@as(u64, 3), r1.byte_offset); // offset starts right after the 3-byte BOM
    const r2 = (try sr.next()).?;
    try t.expectEqualStrings("alice,30", r2.bytes);
    try t.expect((try sr.next()) == null);
}

test "StreamReader: no BOM present leaves the first record and offset untouched" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "a,1\nb,2\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{});
    defer sr.deinit();
    const r1 = (try sr.next()).?;
    try t.expectEqualStrings("a,1", r1.bytes);
    try t.expectEqual(@as(u64, 0), r1.byte_offset);
}

test "StreamReader.nextFields: configured delimiter splits fields without the caller repeating it" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "name;age\nalice;30\nbob;25\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "semi.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "semi.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .delimiter = ';' });
    defer sr.deinit();

    var buf: [8][]const u8 = undefined;
    const r1 = (try sr.nextFields(&buf, t.allocator)).?;
    try t.expectEqual(@as(usize, 2), r1.len);
    try t.expectEqualStrings("name", r1[0]);
    try t.expectEqualStrings("age", r1[1]);
    const r2 = (try sr.nextFields(&buf, t.allocator)).?;
    try t.expectEqualStrings("alice", r2[0]);
    try t.expectEqualStrings("30", r2[1]);
    const r3 = (try sr.nextFields(&buf, t.allocator)).?;
    try t.expectEqualStrings("bob", r3[0]);
    try t.expectEqualStrings("25", r3[1]);
    try t.expect((try sr.nextFields(&buf, t.allocator)) == null);
}

test "StreamReader.nextFieldsOpts: the policy is per CALL, so one reader can be strict on the header and lenient on the rows" {
    // The shape the option exists for: a converter whose contract is
    // template-strict, data-lenient. The header is split with one slot MORE
    // than the rows and the refusing policy, so an over-wide header is
    // detectable; the rows truncate to the addressable width and keep going.
    // A reader-level or build-level switch could not express both in one
    // binary -- hence per call.
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "c1,c2,c3\na,b,c\nd,e,f\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "wide.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "wide.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{});
    defer sr.deinit();

    // Header: 2 addressable columns, so a 3-slot buffer lets the surplus show
    // up as a length the caller can warn about instead of an error.
    var hbuf: [3][]const u8 = undefined;
    const hdr = (try sr.nextFieldsOpts(&hbuf, t.allocator, .{})).?;
    try t.expectEqual(@as(usize, 3), hdr.len);

    // Rows: capped at the 2 columns anything downstream can name.
    var rbuf: [2][]const u8 = undefined;
    const r1 = (try sr.nextFieldsOpts(&rbuf, t.allocator, .{ .on_overflow = .truncate })).?;
    try t.expectEqual(@as(usize, 2), r1.len);
    try t.expectEqualStrings("a", r1[0]);
    try t.expectEqualStrings("b", r1[1]);

    // ⭐ And the SAME reader refuses on the very next record when the caller
    // asks it to -- proving the choice rides the call, not the reader.
    try t.expectError(error.FieldBufferTooSmall, sr.nextFieldsOpts(&rbuf, t.allocator, .{}));
}

test "StreamReader.nextFields: default delimiter still splits on comma (non-breaking default)" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "a,b,c\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{});
    defer sr.deinit();
    var buf: [8][]const u8 = undefined;
    const fields = (try sr.nextFields(&buf, t.allocator)).?;
    try t.expectEqual(@as(usize, 3), fields.len);
    try t.expectEqualStrings("a", fields[0]);
    try t.expectEqualStrings("b", fields[1]);
    try t.expectEqualStrings("c", fields[2]);
}

test "a readable file whose stat says 0 bytes still yields its records" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Every `/proc` file reports `stat.size == 0` and is perfectly readable.
    // EOF used to be decided from that cached size, so this returned zero
    // records — indistinguishable from a genuinely empty file, which the
    // suite does test (W2 re-audit 2026-09-02, `csvstream` F6).
    const f = std.Io.Dir.cwd().openFile(io, "/proc/self/status", .{}) catch
        return error.SkipZigTest;
    defer f.close(io);
    const st = try f.stat(io);
    if (st.size != 0) return error.SkipZigTest; // not the shape we mean to pin

    var sr = try StreamReader.init(io, gpa, f, .{ .chunk_size = 4096 });
    defer sr.deinit();
    var n: usize = 0;
    while (try sr.next()) |_| n += 1;
    try std.testing.expect(n > 0);
}

test "max_record_len is the caller's, and defaults to the chunk size" {
    const gpa = std.testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // One record with no newline, longer than a small chunk.
    const big = try gpa.alloc(u8, 8192);
    defer gpa.free(big);
    @memset(big, 'x');
    try tmp.dir.writeFile(io, .{ .sub_path = "wide.csv", .data = big });
    const f = try tmp.dir.openFile(io, "wide.csv", .{});
    defer f.close(io);

    // A caller asking for 1 KiB chunks used to get a 10 MiB ceiling it could
    // not lower, and `Options` had no knob at all (F5).
    var sr = try StreamReader.init(io, gpa, f, .{ .chunk_size = 1024 });
    defer sr.deinit();
    try std.testing.expectEqual(@as(usize, 1024), sr.chunks.max_record_len);
    try std.testing.expectError(error.RecordTooLong, sr.next());

    const f2 = try tmp.dir.openFile(io, "wide.csv", .{});
    defer f2.close(io);
    var sr2 = try StreamReader.init(io, gpa, f2, .{ .chunk_size = 1024, .max_record_len = 16384 });
    defer sr2.deinit();
    try std.testing.expectEqual(@as(usize, 16384), sr2.chunks.max_record_len);
    try std.testing.expect((try sr2.next()) != null);
}

// ── `.span` mode across chunks ──────────────────────────────────────────────

test "StreamReader .span: every chunk size yields exactly the in-memory records" {
    // The consistency claim of `SpanScanner.scan`: chunk cuts computed with
    // `at_eof = false` and splits computed with `at_eof = true` agree. Checked
    // against the whole-buffer reading for every chunk size from 1 byte up,
    // so an embedded newline, a `""`, a CRLF and a fallback each land exactly
    // on a chunk edge somewhere in the sweep.
    const body = line.utf8_bom ++
        "\"h1\",h2,h3\r\n" ++
        "1,\"multi\r\nline\",x\n" ++
        "2,\"a \"\"q\"\"\nb\",y\n" ++
        "3,\"stray\n" ++ // stray opener: the line cap (2) is exceeded below
        "4,p,q\n5,r,s\n6,t,u\n" ++
        "7,\"x\ny\ny\",z\n" ++ // 2 newlines: at the cap, spans
        "8,\"u\nv\",w,EXTRA\n" ++ // spans, but 4 fields under a 3-field header
        "9,last,\"open at eof";
    var arena_state = std.heap.ArenaAllocator.init(t.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cfg: line.SpanConfig = .{ .max_quoted_lines = 2, .field_check = .first_record };

    var want: std.ArrayList(LineSlice) = .empty;
    var it = LineIterator.initSpan(body[line.utf8_bom.len..], '"', line.utf8_bom.len, cfg);
    while (it.next()) |r| try want.append(arena, r);
    try t.expect(want.items.len > 10);

    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "span.csv", .data = body });
    for (1..body.len + 2) |chunk_size| {
        var f = try tmp.dir.openFile(t.io, "span.csv", .{});
        defer f.close(t.io);
        var sr = try StreamReader.init(t.io, t.allocator, f, .{
            .chunk_size = chunk_size,
            .max_record_len = 4096,
            .quoted_newlines = .span,
            .max_quoted_lines = cfg.max_quoted_lines,
            .field_check = cfg.field_check,
        });
        defer sr.deinit();
        for (want.items) |w| {
            const g = (try sr.next()) orelse {
                std.debug.print("chunk_size {d}: ended early before offset {d}\n", .{ chunk_size, w.byte_offset });
                return error.TestUnexpectedResult;
            };
            t.expectEqualStrings(w.bytes, g.bytes) catch |e| {
                std.debug.print("chunk_size {d}, offset {d}\n", .{ chunk_size, w.byte_offset });
                return e;
            };
            try t.expectEqual(w.byte_offset, g.byte_offset);
            try t.expectEqual(w.spanned, g.spanned);
            try t.expectEqual(w.unbalanced_quote, g.unbalanced_quote);
        }
        try t.expect((try sr.next()) == null);
    }

    // And the in-memory reading is the intended one.
    try t.expectEqualStrings("\"h1\",h2,h3", want.items[0].bytes);
    try t.expect(want.items[1].spanned and want.items[2].spanned);
    try t.expect(want.items[3].unbalanced_quote); // `3,"stray`
    try t.expect(want.items[7].spanned); // row 7
    try t.expect(want.items[8].unbalanced_quote); // row 8: wrong width
}

test "StreamReader .span: a spanned record past max_record_len falls back instead of RecordTooLong" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var body: [300]u8 = undefined;
    @memset(&body, 'a');
    body[0] = '"';
    // The opener's quoted field would run past 64 bytes; every line itself
    // stays under it.
    for ([_]usize{ 20, 60, 100, 140, 180, 220, 260, 299 }) |i| body[i] = '\n';
    try tmp.dir.writeFile(t.io, .{ .sub_path = "long.csv", .data = &body });
    var f = try tmp.dir.openFile(t.io, "long.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{
        .chunk_size = 32,
        .max_record_len = 64,
        .quoted_newlines = .span,
        .max_quoted_lines = 1000,
    });
    defer sr.deinit();
    const first = (try sr.next()).?;
    try t.expect(first.unbalanced_quote);
    try t.expectEqual(@as(usize, 20), first.bytes.len);
    var n: usize = 1;
    while (try sr.next()) |_| n += 1;
    try t.expectEqual(@as(usize, 8), n);
}

test "StreamReader .span: a newline-free record is still RecordTooLong" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    var body: [200]u8 = undefined;
    @memset(&body, 'a');
    try tmp.dir.writeFile(t.io, .{ .sub_path = "nonl.csv", .data = &body });
    var f = try tmp.dir.openFile(t.io, "nonl.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = 32, .max_record_len = 64, .quoted_newlines = .span });
    defer sr.deinit();
    try t.expectError(error.RecordTooLong, sr.next());
}

// ── mutation run 2026-10-04 ─────────────────────────────────────────────────

test "ChunkReader: bytes appended after init are read; EOF comes only from a read of 0" {
    // The F6 comment in `nextChunk`: the size seen at `init` is a HINT, and
    // "EOF now comes from a read returning 0, which is the only thing that
    // means it". The stat-0 test above skips on hosts without the shape it
    // needs, so nothing pinned this. Mutation 2026-10-04: deciding EOF from
    // the stat size survived -- the appended records were dropped.
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "grow.csv", .data = "a\nb\n" });
    var f = try tmp.dir.openFile(t.io, "grow.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = 4 });
    defer sr.deinit();
    // The file grows after `init` took its size.
    try tmp.dir.writeFile(t.io, .{ .sub_path = "grow.csv", .data = "a\nb\nc\nd\n" });
    var got: usize = 0;
    while (try sr.next()) |_| got += 1;
    try t.expectEqual(@as(usize, 4), got);
}

test "StreamReader .span: a quote right after a leading BOM opens a field, in the chunk cut too" {
    // `findCut`'s comment: `StreamReader` strips a leading BOM before
    // splitting, so the cut must skip it as well, or the quote after it
    // opens a field for the split and not for the cut. With 8-byte reads the
    // first cut decides where the spanned record may end. Mutation
    // 2026-10-04: dropping the BOM skip from the cut survived.
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "bom.csv", .data = line.utf8_bom ++ "\"a\nb\",c\nd,e\n" });
    var f = try tmp.dir.openFile(t.io, "bom.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = 8, .max_record_len = 64, .quoted_newlines = .span });
    defer sr.deinit();
    const r0 = (try sr.next()).?;
    try t.expectEqualStrings("\"a\nb\",c", r0.bytes);
    try t.expect(r0.spanned and !r0.unbalanced_quote);
    try t.expectEqual(@as(u64, 3), r0.byte_offset);
    try t.expectEqualStrings("d,e", (try sr.next()).?.bytes);
    try t.expect((try sr.next()) == null);
}

test "StreamReader.seekTo: every record offset re-reads the same tail, forward and back, any chunk size" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "aa,1\nbb,\"x,y\"\ncc,3\ndd,4\nee,5\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    const starts = [_]u64{ 0, 5, 14, 19, 24 };
    const texts = [_][]const u8{ "aa,1", "bb,\"x,y\"", "cc,3", "dd,4", "ee,5" };
    for ([_]usize{ 1, 3, 7, 64 }) |chunk| {
        var sr = try StreamReader.init(t.io, t.allocator, f, .{ .chunk_size = chunk, .max_record_len = 64 });
        defer sr.deinit();
        // Read everything (EOF state reached), then seek to each start, in a
        // scrambled order, and read the rest of the file from there.
        while (try sr.next()) |_| {}
        for ([_]usize{ 3, 0, 4, 2, 1 }) |k| {
            sr.seekTo(starts[k]);
            for (k..texts.len) |j| {
                const rec = (try sr.next()) orelse return error.TestUnexpectedResult;
                try t.expectEqualStrings(texts[j], rec.bytes);
                try t.expectEqual(starts[j], rec.byte_offset);
            }
            try t.expect((try sr.next()) == null);
        }
        // At and past the end: no records, no error.
        sr.seekTo(body.len);
        try t.expect((try sr.next()) == null);
        sr.seekTo(body.len + 100);
        try t.expect((try sr.next()) == null);
    }
}

test "StreamReader.seekTo: a seek to 0 strips the BOM again, a seek elsewhere keeps counters from the seek point" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "\xEF\xBB\xBFa,1\nb,2\nc,3\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{});
    defer sr.deinit();
    const first = (try sr.next()).?;
    try t.expectEqualStrings("a,1", first.bytes);
    try t.expectEqual(@as(u64, 3), first.byte_offset);
    _ = (try sr.next()).?;
    sr.seekTo(0);
    const again = (try sr.next()).?;
    try t.expectEqualStrings("a,1", again.bytes);
    try t.expectEqual(@as(u64, 3), again.byte_offset);
    try t.expectEqual(@as(u64, 1), again.line_number);
    try t.expectEqual(@as(u64, 0), again.record_index);
    sr.seekTo(11);
    const c = (try sr.next()).?;
    try t.expectEqualStrings("c,3", c.bytes);
    try t.expectEqual(@as(u64, 11), c.byte_offset);
    try t.expectEqual(@as(u64, 1), c.line_number);
}

test "StreamReader.seekTo: .span mode re-reads a multi-line record and keeps the learned field count" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    const body = "h1,h2\n1,\"p\nq\"\n2,r\n";
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = body });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    var sr = try StreamReader.init(t.io, t.allocator, f, .{ .quoted_newlines = .span, .field_check = .first_record, .chunk_size = 4, .max_record_len = 64 });
    defer sr.deinit();
    while (try sr.next()) |_| {}
    sr.seekTo(6);
    const r1 = (try sr.next()).?;
    try t.expectEqualStrings("1,\"p\nq\"", r1.bytes);
    try t.expect(r1.spanned);
    try t.expectEqual(@as(u64, 6), r1.byte_offset);
    const r2 = (try sr.next()).?;
    try t.expectEqualStrings("2,r", r2.bytes);
    try t.expect((try sr.next()) == null);
}

test "StreamReader.init: a nonsensical dialect is refused, escape == quote and zeros are fine" {
    var tmp = t.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(t.io, .{ .sub_path = "in.csv", .data = "a,b\n" });
    var f = try tmp.dir.openFile(t.io, "in.csv", .{});
    defer f.close(t.io);
    const bad = [_]StreamReader.Options{
        .{ .delimiter = '"' }, // delimiter == quote
        .{ .delimiter = '\n' },
        .{ .delimiter = '\r' },
        .{ .quote = '\n' },
        .{ .quote = '\r' },
        .{ .escape = ',' }, // escape == delimiter
        .{ .escape = '\n' },
        .{ .comment = ',' }, // comment == delimiter
        .{ .comment = '\r' },
        .{ .delimiter = '\'', .quote = '\'' },
    };
    for (bad) |o| try t.expectError(error.InvalidDialect, StreamReader.init(t.io, t.allocator, f, o));
    const good = [_]StreamReader.Options{
        .{},
        .{ .quote = 0 }, // quote 0 = none; a delimiter of 0 is not compared with it
        .{ .escape = '"' }, // doubling convention
        .{ .escape = '\\', .comment = '#' },
        .{ .delimiter = '\t', .quote = 0, .escape = 0 },
        .{ .delimiter = ';', .quote = '\'' },
    };
    for (good) |o| {
        var sr = try StreamReader.init(t.io, t.allocator, f, o);
        sr.deinit();
    }
}
