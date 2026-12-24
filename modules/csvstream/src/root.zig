// SPDX-License-Identifier: MIT
//! csvstream — streaming RFC 4180 CSV reader that preserves byte offsets
//! (chunk + record start) so a consumer can seek back to the exact source span.
//!
//! Two layers, one coherent API:
//!   • In-memory (standalone): `LineIterator` walks a caller-owned byte slice
//!     record-by-record; `splitFields` splits one record into fields. Use these
//!     directly when you already hold the bytes.
//!   • Streaming: `StreamReader` reads a file in bounded memory (via the
//!     record-aligned `ChunkReader`) and yields the same `LineSlice` records —
//!     now with ABSOLUTE file byte offsets. It composes the in-memory layer,
//!     so both share one record model.
//!
//! Quoting is RFC 4180 (doubled `""` escape) with a deliberate "lazy quotes"
//! twist: a '\n' ALWAYS ends a record, so an unbalanced quote is a one-line
//! problem (flagged via `LineSlice.unbalanced_quote`) instead of swallowing the
//! rest of the file — which is also what makes every '\n' a safe chunk boundary.
//! RFC 4180's multi-line quoted fields are an opt-in: `QuotedNewlines.span`
//! (`LineIterator.initSpan`, `StreamReader.Options.quoted_newlines`), bounded
//! so a stray quote still costs one record, never the file (`SpanConfig`).

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Streaming RFC 4180 CSV reader that preserves byte offsets, with bounded memory regardless of file size.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "RFC 4180 + byte-offset-preserving streaming",
    .deps = .{"keyedhash"},
};

const line = @import("line.zig");
const stream = @import("stream.zig");
const writer = @import("writer.zig");
const header = @import("header.zig");
const coerce = @import("coerce.zig");

// ── In-memory layer (usable standalone) ──────────────────────────────────────

/// One record: bytes (borrowed) + absolute byte offset + unbalanced-quote flag.
pub const LineSlice = line.LineSlice;

/// Quote-aware record iterator over an in-memory byte slice.
pub const LineIterator = line.LineIterator;

/// Split one record's bytes into fields (RFC 4180 quoting; `quote == 0`
/// disables quoting). Field slices borrow `line`, except escaped-quote fields
/// which are allocated from the passed allocator — free those with
/// `freeFields`, or split with an arena.
pub const splitFields = line.splitFields;

/// Frees the fields a split allocated (the escaped-quote copies) and leaves
/// the borrowed ones alone.
pub const freeFields = line.freeFields;

/// `splitFields` with the caller's overflow policy (refuse, the default, or
/// truncate). See `OverflowPolicy` before choosing `.truncate`.
pub const splitFieldsOpts = line.splitFieldsOpts;

/// What `splitFieldsOpts` does with a record wider than the field buffer.
pub const OverflowPolicy = line.OverflowPolicy;

/// Caller policy for `splitFieldsOpts`: overflow, trailing field, and the
/// dialect (escape byte, `double_quote`, trim, `strict`).
pub const SplitOptions = line.SplitOptions;

/// Whitespace trimming around fields (`none`, `leading`, `all`).
pub const Trim = line.Trim;

/// Where a `strict` split refused (byte column).
pub const SplitDiag = line.SplitDiag;

/// What a `strict` split refuses: `BareQuote`, `ExtraneousQuote`, `UnterminatedQuote`.
pub const QuoteError = line.QuoteError;

/// How a newline inside a quoted field is read: `.end_record` (default, every
/// `\n` ends a record) or `.span` (RFC 4180 multi-line fields, bounded).
pub const QuotedNewlines = line.QuotedNewlines;
pub const BlankLines = line.BlankLines;

/// `.span` mode's bound: max newlines per quoted field, max record bytes, and
/// an optional field-count check; past it an opening quote is declared stray.
pub const SpanConfig = line.SpanConfig;

/// `.span` mode's field-count check (`none`, `first_record`, `count`).
pub const FieldCheck = line.FieldCheck;

/// The `.span` record scanner `ChunkReader` and `LineIterator` share.
pub const SpanScanner = line.SpanScanner;

/// Default `SpanConfig.max_quoted_lines` (64).
pub const default_max_quoted_lines = line.default_max_quoted_lines;

/// The true field count of one record, independent of any buffer.
pub const countFields = line.countFields;

/// `countFields` under a split's `SplitOptions` (escape, trim, trailing field).
pub const countFieldsOpts = line.countFieldsOpts;

// ── Streaming layer (file → records with absolute offsets) ────────────────────

/// Reads a file in record-aligned chunks with bounded memory; yields absolute
/// file byte offsets. The unified reader most callers want.
pub const StreamReader = stream.StreamReader;

/// Lower-level building block under `StreamReader`: file → record-aligned byte
/// chunks. Exposed for callers who want the raw chunks (e.g. to hand each block
/// to a parallel worker).
pub const ChunkReader = stream.ChunkReader;

/// Default target chunk size (10 MiB) for `StreamReader`/`ChunkReader`.
pub const default_chunk_size = stream.default_chunk_size;

/// Leading UTF-8 BOM (3 bytes) some tools prepend to a CSV file.
pub const utf8_bom = line.utf8_bom;

/// Strips a leading UTF-8 BOM from `bytes`, if present. `StreamReader.next`
/// applies this automatically to the first chunk of a file; this standalone
/// form is for in-memory callers driving `LineIterator` directly.
pub const stripBom = line.stripBom;

// ── Writing (RFC 4180 quoting-on-output) ─────────────────────────────────────

/// Record terminator for `writeRecord` (`.crlf` = RFC 4180 default, `.lf` for
/// Unix-style output).
pub const LineTerminator = writer.LineTerminator;

/// Options for `writeField`/`writeRecord`.
pub const WriteOptions = writer.WriteOptions;

/// Which fields the writer quotes (`necessary`, `always`, `never`).
pub const QuoteStyle = writer.QuoteStyle;

/// Writes one field, RFC 4180-quoting it (doubling any embedded quote char)
/// only if it contains the delimiter, the quote char, a CR, or a LF.
pub const writeField = writer.writeField;

/// `writeField` that quotes the one field even when `necessary` would not
/// (an empty text kept distinct from a null); honours `.never` and `quote == 0`.
pub const writeFieldQuoted = writer.writeFieldQuoted;

/// Writes one full record: fields joined by the delimiter, each quoted per
/// `writeField`, terminated per `opts.line_terminator`.
pub const writeRecord = writer.writeRecord;

// ── Header-row handling (opt-in) ──────────────────────────────────────────────

/// Captures a record's fields as column names and builds a name→index map.
/// `StreamReader.readHeader` reads one from the next record on request;
/// whether a file has a header row stays the caller's call.
pub const Header = header.Header;

/// Field-count/arity check against an explicit expected count (see also
/// `Header.validateArity` for checking against a captured header).
pub const validateArity = header.validateArity;

// ── Typed field coercion (opt-in) ─────────────────────────────────────────────

/// Parses a field as a base-10 integer. No trimming — see coerce.zig doc.
pub const parseInt = coerce.parseInt;

/// Parses a field as a float.
pub const parseFloat = coerce.parseFloat;

/// Parses a field as a bool (`true`/`false`/`1`/`0`, case-insensitive).
pub const parseBool = coerce.parseBool;

// ── Struct mapping (opt-in) ───────────────────────────────────────────────────

/// Record ↔ struct mapping by comptime reflection (rust-csv serde, Go `csvutil`): `record.deserialize`
/// (by header name or position), `record.nextRecord` (from a `StreamReader`), `record.serialize` and
/// `record.writeHeader`. Integers, floats, bools, enums, `[]const u8` and optionals of those.
pub const record = @import("record.zig");

// ── Dialect sniffing (opt-in) ─────────────────────────────────────────────────

/// Python `csv.Sniffer`: `sniff.sniff(sample, .{})` (delimiter, quote, `skipinitialspace` as `trim`) and
/// `sniff.hasHeader` (does the first row look like a header). Heuristics over a sample; null when unsure.
pub const sniff = @import("sniff.zig");

// Dark-tests aggregator: a bare `pub const` re-export does NOT pull a
// submodule's tests into the test binary — this reference does.
test {
    _ = line;
    _ = stream;
    _ = writer;
    _ = header;
    _ = coerce;
    _ = record;
    _ = sniff;
    _ = @import("fuzz_test.zig");
    _ = @import("sweep_test.zig");
    _ = @import("mutation_test.zig");
}

// ── external anchor: maxogden/csv-spectrum corpus ───────────────────────────
// See csv_spectrum_test.zig / csv_spectrum_vectors.zig / NOTICE.
test {
    _ = @import("csv_spectrum_vectors.zig");
    _ = @import("csv_spectrum_test.zig");
    _ = @import("oracle_test.zig");
    _ = @import("dialect_test.zig");
    _ = @import("oracle_dialect_test.zig");
}
