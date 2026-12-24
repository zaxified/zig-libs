// SPDX-License-Identifier: MIT
//! yaml — a YAML **1.2** reader: scanner + parser + composer, from source bytes
//! to native `Value` trees, with core-schema tag resolution.
//!
//! ## Pipeline
//!
//! ```text
//! bytes ─► scanner.zig ─► parser.zig ─► Event ─► compose.zig ─► Value
//!          tokens         state machine          + core schema
//!                                       └──────► events.zig (test-suite text)
//! ```
//!
//! The staging is the one every production YAML implementation converged on,
//! and it is load-bearing rather than decorative: indentation and the "is this
//! scalar a mapping key?" lookahead are *scanner* problems (the scanner
//! synthesizes `BlockMappingStart`/`BlockEnd` tokens that have no textual form
//! and splices `Key` tokens in retroactively), node shape and implicit empty
//! scalars are *parser* problems, and anchors, aliases and tag resolution are
//! *composer* problems. Fusing any two produces the classic YAML parser that
//! cannot decide where a block ends.
//!
//! ## Two entry points
//!
//! Most callers want `composeAll` / `compose` — native `Value` trees with the
//! YAML 1.2 core schema applied. Reach for `Parser` directly when the event
//! stream itself is the point: streaming over a document too large to hold, or
//! preserving distinctions the value layer deliberately drops (scalar style,
//! which nodes were aliases, tag text on unknown tags).
//!
//! ```zig
//! // values
//! const doc = try yaml.compose(gpa, "port: 8080\nhosts: [a, b]\n", .{});
//! defer doc.deinit();
//! const port = doc.root.get("port").?.int; // 8080, an int — not "8080"
//!
//! // events
//! var p = yaml.Parser.init(gpa, source);
//! defer p.deinit();
//! while (try p.next()) |ev| switch (ev) {
//!     .scalar => |s| std.debug.print("scalar {s}\n", .{s.value}),
//!     else => {},
//! };
//! ```
//!
//! ## Lifetime
//!
//! Both layers are arena-backed. `Parser` owns an arena and every slice
//! reachable from an `Event` lives in it until `deinit()`. `Composed`/`Single`
//! own one too — necessarily, because aliases *share* nodes rather than copying
//! them, and a shared DAG cannot be freed node by node. Pass your own arena to
//! `composeAllLeaky` if you would rather own the lifetime. In every case the
//! source slice is borrowed only for the duration of the call.
//!
//! ## Verification
//!
//! The oracle is the **yaml-test-suite** (`github.com/yaml/yaml-test-suite`,
//! `data` branch), both layers: 402 byte-exact event dumps (94 of them inputs
//! that must be *rejected*) and 279 `in.json` value oracles.
//! `src/suite_test.zig` runs every case and asserts a committed ledger
//! (`src/testdata/ledger.txt`) exactly — in both directions, so a case that
//! starts passing without the ledger being updated fails the build just as
//! loudly as a regression. See SPEC.md.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "YAML 1.2 reader and emitter (not 1.1) — scanner → parser → composer over the core schema (no `yes`/`no` booleans), typed struct mapping, opt-in `<<` merge keys; cyclic aliases rejected.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "YAML 1.2 spec (yaml.org/spec/1.2.2) + libyaml's scanner/parser staging",
    .deps = .{"keyedhash"}, // std only
};

pub const scanner = @import("scanner.zig");
pub const parser = @import("parser.zig");
pub const events = @import("events.zig");
pub const compose_mod = @import("compose.zig");

pub const Parser = parser.Parser;
pub const Event = parser.Event;
pub const ScalarStyle = parser.ScalarStyle;
pub const CollectionStyle = parser.CollectionStyle;
pub const Mark = parser.Mark;
/// Where a malformed stream went wrong, for a caret diagnostic: filled by
/// `ComposeOptions.diagnostic`, or built from a `Parser` after an error.
pub const Diagnostic = @import("diagnostic.zig").Diagnostic;

/// `error.InvalidYaml` for every malformed input; `Parser.problem` /
/// `Parser.problem_mark` carry the human-readable detail.
pub const Error = parser.Error;

pub const Value = compose_mod.Value;
pub const Pair = compose_mod.Pair;
pub const Composed = compose_mod.Composed;
pub const Single = compose_mod.Single;
pub const ComposeOptions = compose_mod.Options;
pub const Schema = compose_mod.Schema;
pub const ComposeError = compose_mod.Error;

/// Compose every document in `source` into native `Value` trees (Part 2).
pub const composeAll = compose_mod.composeAll;
/// Fields of a YAML 1.1 `!!timestamp`, and the parser behind that tag.
pub const Timestamp = compose_mod.Timestamp;
pub const parseTimestamp = compose_mod.parseTimestamp;
/// The bytes of a YAML 1.1 `!!binary` scalar's base64 text.
pub const decodeBinary = compose_mod.decodeBinary;
/// Naive structural equality (no depth bound, no memo — for trusted trees).
pub const valueEql = compose_mod.valueEql;

/// The emitter: `Value` → YAML text that composes back to the same `Value`.
pub const emit = @import("emit.zig");
pub const EmitError = emit.Error;
pub const stringify = emit.stringify;
pub const writeValue = emit.writeValue;
pub const writeAll = emit.writeAll;

/// Typed mapping between YAML and Zig types.
pub const typed = @import("typed.zig");
/// As `composeAll`, allocating from a caller-owned arena and freeing nothing.
pub const composeAllLeaky = compose_mod.composeAllLeaky;
/// Compose a stream that must hold exactly one document.
pub const compose = compose_mod.compose;

pub const Token = scanner.Token;
pub const TokenKind = scanner.TokenKind;

/// Parse `source` and render the whole event stream in yaml-test-suite
/// `test.event` form. Caller owns the returned bytes.
///
/// On a malformed input this returns the parse error, having already written
/// nothing — use `Parser` directly if the events emitted before the error are
/// wanted (the test-suite `error` cases keep a truncated prefix that way).
pub fn dumpEvents(gpa: std.mem.Allocator, source: []const u8) ![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    defer aw.deinit();
    var p = Parser.init(gpa, source);
    defer p.deinit();
    while (try p.next()) |ev| {
        events.writeEvent(&aw.writer, ev) catch return error.OutOfMemory;
    }
    return gpa.dupe(u8, aw.written());
}

// Multi-file module: the aggregator below is what pulls each submodule's
// tests into the test binary (CONVENTIONS.md §6.3 — a bare `pub const`
// re-export does not).
test {
    _ = scanner;
    _ = parser;
    _ = events;
    _ = compose_mod;
    _ = @import("diagnostic.zig");
    _ = @import("encoding.zig");
    _ = @import("suite_test.zig");
    _ = emit;
    _ = typed;
    _ = @import("core_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("sweep_test.zig");
    _ = @import("mutation_test.zig");
}

// ── unit tests ──────────────────────────────────────────────────────────────

const testing = std.testing;

fn expectEvents(source: []const u8, want: []const u8) !void {
    const got = try dumpEvents(testing.allocator, source);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(want, got);
}

fn expectReject(source: []const u8) !void {
    const got = dumpEvents(testing.allocator, source) catch return;
    testing.allocator.free(got);
    return error.TestExpectedRejection;
}

test "invalid UTF-8 and control bytes that libyaml refuses are refused (A1 F11)" {
    // Inputs from the libyaml differential (`tools/volume.py`), each of which
    // this module used to compose.
    try expectReject("%TAG !e! tag:example.com,2000:app/\n---\n!e!foo \"\x80bar\"\n");
    try expectReject("  [1\t,\r 2,\xff3]  \n  ");
    try expectReject("YAML 1.2 foo\nH--\x00");
    try expectReject("&a: key: &a valuYe\nfoo:\n \x80 *a\r\n");
    const ok = try dumpEvents(testing.allocator, "k: \"\xC3\xA9\"\n");
    testing.allocator.free(ok);
}

test "an escaped UTF-16 surrogate pair is one astral character; a surrogate alone is still refused (A1 F7)" {
    const pair = try dumpEvents(testing.allocator, "k: \"\\uD83D\\uDE00\"\n");
    defer testing.allocator.free(pair);
    try testing.expect(std.mem.find(u8, pair, "=VAL \"\u{1F600}\n") != null);
    // Positive control: the 32-bit spelling of the same character agrees.
    const wide = try dumpEvents(testing.allocator, "k: \"\\U0001F600\"\n");
    defer testing.allocator.free(wide);
    try testing.expectEqualStrings(wide, pair);

    try expectReject("k: \"\\uD83D\"\n"); // lone high
    try expectReject("k: \"\\uDE00\"\n"); // lone low
    try expectReject("k: \"\\uDE00\\uD83D\"\n"); // reversed
    try expectReject("k: \"\\uD83D\\u0041\"\n"); // high + non-surrogate
    try expectReject("k: \"\\uD83Dx\"\n"); // high + plain character
    try expectReject("k: \"\\uD83D\\U0000DE00\"\n"); // a pair is two \u escapes, as in JSON
}

test "block mapping" {
    try expectEvents("a: 1\nb: 2\n",
        \\+STR
        \\+DOC
        \\+MAP
        \\=VAL :a
        \\=VAL :1
        \\=VAL :b
        \\=VAL :2
        \\-MAP
        \\-DOC
        \\-STR
        \\
    );
}

test "block sequence with nested mapping" {
    try expectEvents("- x: 1\n- y\n",
        \\+STR
        \\+DOC
        \\+SEQ
        \\+MAP
        \\=VAL :x
        \\=VAL :1
        \\-MAP
        \\=VAL :y
        \\-SEQ
        \\-DOC
        \\-STR
        \\
    );
}

test "flow collections carry the flow marker" {
    try expectEvents("[a, {b: c}]\n",
        \\+STR
        \\+DOC
        \\+SEQ []
        \\=VAL :a
        \\+MAP {}
        \\=VAL :b
        \\=VAL :c
        \\-MAP
        \\-SEQ
        \\-DOC
        \\-STR
        \\
    );
}

test "literal and folded block scalars" {
    try expectEvents("l: |\n  a\n  b\nf: >\n  a\n  b\n",
        \\+STR
        \\+DOC
        \\+MAP
        \\=VAL :l
        \\=VAL |a\nb\n
        \\=VAL :f
        \\=VAL >a b\n
        \\-MAP
        \\-DOC
        \\-STR
        \\
    );
}

test "chomping indicators" {
    try expectEvents("s: |-\n  a\n\nk: |+\n  a\n\n",
        \\+STR
        \\+DOC
        \\+MAP
        \\=VAL :s
        \\=VAL |a
        \\=VAL :k
        \\=VAL |a\n\n
        \\-MAP
        \\-DOC
        \\-STR
        \\
    );
}

test "double-quoted escapes and folding" {
    try expectEvents("\"a\\tb\\nc\"\n",
        \\+STR
        \\+DOC
        \\=VAL "a\tb\nc
        \\-DOC
        \\-STR
        \\
    );
}

test "anchors, aliases and tag shorthands" {
    try expectEvents("- &a !!str x\n- *a\n",
        \\+STR
        \\+DOC
        \\+SEQ
        \\=VAL &a <tag:yaml.org,2002:str> :x
        \\=ALI *a
        \\-SEQ
        \\-DOC
        \\-STR
        \\
    );
}

test "explicit document markers and directives" {
    try expectEvents("%YAML 1.2\n---\nx\n...\n",
        \\+STR
        \\+DOC ---
        \\=VAL :x
        \\-DOC ...
        \\-STR
        \\
    );
}

test "custom %TAG handle" {
    try expectEvents("%TAG !e! tag:example.com,2000:app/\n---\n!e!foo bar\n",
        \\+STR
        \\+DOC ---
        \\=VAL <tag:example.com,2000:app/foo> :bar
        \\-DOC
        \\-STR
        \\
    );
}

test "explicit key syntax" {
    try expectEvents("? a\n: b\n",
        \\+STR
        \\+DOC
        \\+MAP
        \\=VAL :a
        \\=VAL :b
        \\-MAP
        \\-DOC
        \\-STR
        \\
    );
}

test "rejects an undefined tag handle" {
    try expectReject("!e!foo bar\n");
}

test "rejects a value indicator with no key context" {
    try expectReject("- a\n- b: c\n  d: e\n  - f\n");
}

test "arbitrary input never panics" {
    // A parser that touches bytes it did not produce is held to a never-panic
    // threat model (CONVENTIONS.md §7.1). Short adversarial strings over the
    // full indicator alphabet, all outcomes acceptable except a crash.
    //
    // The alphabet used to be pure ASCII indicators/letters -- structurally
    // rich but blind to an entire class this module actually has (F4,
    // A1 audit): a single invalid-UTF-8 lead byte or a raw control
    // character changes `charWidth`'s/the scanner's behavior in ways no
    // ASCII byte can trigger. `compose.zig`'s two `testing.fuzz` harnesses
    // stopped being alphabet-restricted already (`97583a0a`, an unrelated
    // "Smith vacuity" fix that switched them to raw `smith.slice` reads as a
    // side effect) -- this manual stand-in (not gated behind `--fuzz`, so it
    // always runs) was the one place still leaving that byte space
    // unreachable. Added: one byte from each invalid-UTF-8-lead-byte class
    // F4 named (0x80 stray continuation, 0xC0/0xC1 always-overlong, 0xC3 a
    // valid 2-byte lead, 0xE2 a valid 3-byte lead, 0xF0/0xF4 valid 4-byte
    // leads, 0xF5/0xF8/0xFE/0xFF never valid) plus the three C0 controls
    // F4's `c-printable` check named (NUL, DEL, ESC).
    const alphabet = "-?:,[]{}#&*!|>'\"%@` \tabc\n" ++
        "\x80\xC0\xC1\xC3\xE2\xF0\xF4\xF5\xF8\xFE\xFF\x00\x7F\x1B";
    var seed: u64 = 0x9E3779B97F4A7C15;
    var buf: [24]u8 = undefined;
    for (0..4000) |_| {
        seed = seed *% 6364136223846793005 +% 1442695040888963407;
        var s = seed;
        // `s % buf.len` is always `< buf.len` (24) regardless of `s`'s width,
        // so the cast can never truncate a value that reaches it — this is
        // a fuzz byte-count bound, not a quantity that needed `u64`.
        const n: usize = 1 + @as(usize, @intCast(s % buf.len));
        for (buf[0..n]) |*b| {
            s = s *% 6364136223846793005 +% 1442695040888963407;
            // Same always-in-range modulo as `n` above.
            b.* = alphabet[@as(usize, @intCast((s >> 33) % alphabet.len))];
        }
        const out = dumpEvents(testing.allocator, buf[0..n]) catch continue;
        testing.allocator.free(out);
    }
}
