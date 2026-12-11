// SPDX-License-Identifier: MIT
//! Tests of the no-panic sweep (2026-11-25): every finding `YS-n` of
//! the sweep has the test that kills its mutant, named "(sweep YS-n)".
//! Hostile-input costs are pinned on deterministic counters or on outcomes a
//! quadratic implementation cannot reach, with one coarse wall-clock bound
//! where neither exists (the bound is >20x above the measured time).

const std = @import("std");
const yaml = @import("root.zig");
const scanner = @import("scanner.zig");
const testing = std.testing;

fn nowNs() i96 {
    return std.Io.Clock.awake.now(testing.io).nanoseconds;
}

fn elapsedMs(t0: i96) i96 {
    return @divTrunc(nowNs() - t0, 1_000_000);
}

test "many distinct %TAG handles: lookup and duplicate check are not O(directives) (sweep YS-1)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    const n = 12_000;
    for (0..n) |i| try src.print(gpa, "%TAG !h{d}! t:{d}/\n", .{ i, i });
    try src.appendSlice(gpa, "---\n");
    for (0..n) |i| try src.print(gpa, "- !h{d}!x v\n", .{i});
    const t0 = nowNs();
    const d = try yaml.compose(gpa, src.items, .{});
    defer d.deinit();
    try testing.expectEqual(@as(usize, n), d.root.sequence.len);
    // Measured 80 ms fixed (Debug); the list took ~10 s.
    try testing.expect(elapsedMs(t0) < 3000);
}

test "a tab-only line under a deep indent is scanned in linear time (sweep YS-3)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    const n = 100_000;
    try src.appendNTimes(gpa, ' ', n);
    try src.appendSlice(gpa, "k: v\n");
    try src.appendNTimes(gpa, '\t', n);
    try src.appendSlice(gpa, "\n");
    try src.appendNTimes(gpa, ' ', n);
    try src.appendSlice(gpa, "j: w\n");
    const t0 = nowNs();
    const d = try yaml.compose(gpa, src.items, .{});
    defer d.deinit();
    try testing.expectEqual(@as(usize, 2), d.root.mapping.len);
    try testing.expect(elapsedMs(t0) < 3000);
}

test "thousands of sequence keys in one mapping compose within the default budget (sweep YS-4)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    for (0..3000) |i| try src.print(gpa, "? [{d}]\n: 1\n", .{i});
    const d = try yaml.compose(gpa, src.items, .{});
    defer d.deinit();
    try testing.expectEqual(@as(usize, 3000), d.root.mapping.len);
}

test "collection keys that are equal are still duplicates, including 0.0 and -0.0 (sweep YS-4)" {
    const gpa = testing.allocator;
    try testing.expectError(error.DuplicateKey, yaml.compose(gpa, "? [1, {a: [x]}]\n: 1\n? [1, {a: [x]}]\n: 2\n", .{}));
    try testing.expectError(error.DuplicateKey, yaml.compose(gpa, "? [0.0]\n: 1\n? [-0.0]\n: 2\n", .{}));
    try testing.expectError(error.DuplicateKey, yaml.compose(gpa, "? {a: 1}\n: 1\n? {a: 1}\n: 2\n", .{}));
    // Same shape, different content: not duplicates (int vs float, order, length).
    const d = try yaml.compose(gpa, "? [1]\n: a\n? [1.0]\n: b\n? [1, 2]\n: c\n? [2, 1]\n: d\n? {a: 1}\n: e\n? {a: 2}\n: f\n", .{});
    defer d.deinit();
    try testing.expectEqual(@as(usize, 6), d.root.mapping.len);
}

test "a deeply nested flow collection costs O(possible keys) per token, not O(depth) (sweep YS-5)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendNTimes(gpa, '[', 1000);
    for (0..50_000) |_| try src.appendSlice(gpa, "a,");
    try src.appendNTimes(gpa, ']', 1000);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var s = scanner.Scanner.init(arena.allocator(), src.items);
    while ((try s.next()).kind != .stream_end) {}
    // 1000 openings see up to 1000 fresh keys (~5e5 probes in all); the rest is
    // O(1) per token. Walking every level would be ~1000 * 100 000 = 1e8.
    try testing.expect(s.key_probes < 2_000_000);
}

test "typed: an int too large for a narrow float type is Overflow, not a trap (sweep clean-check)" {
    const typed = yaml.typed;
    try testing.expectError(error.Overflow, typed.fromValue(f16, testing.allocator, .{ .int = 1_000_000_000_000_000_000 }, .{}));
    try testing.expectError(error.Overflow, typed.fromValue(f32, testing.allocator, .{ .float = 1e300 }, .{}));
    try testing.expectEqual(@as(f16, 1024), try typed.fromValue(f16, testing.allocator, .{ .int = 1024 }, .{}));
}

test "a long %TAG prefix cannot be amplified through a bare Parser (sweep YS-8)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "%TAG !e! ");
    try src.appendNTimes(gpa, 'p', 100_000);
    try src.appendSlice(gpa, "\n---\n");
    for (0..2000) |_| try src.appendSlice(gpa, "- !e!a x\n");
    var p = yaml.Parser.init(gpa, src.items);
    defer p.deinit();
    var tag_bytes: usize = 0;
    const err = while (true) {
        const ev = p.next() catch |e| break e;
        const e = ev orelse return error.TestUnexpectedResult;
        switch (e) {
            .scalar => |s| tag_bytes += if (s.tag) |t| t.len else 0,
            else => {},
        }
    };
    try testing.expectEqual(error.InvalidYaml, err);
    try testing.expectEqualStrings("tag expansion over budget", p.problem);
    try testing.expect(tag_bytes < 16 * src.items.len);

    // An ordinary document with a custom handle used many times still parses.
    var ok: std.ArrayList(u8) = .empty;
    defer ok.deinit(gpa);
    try ok.appendSlice(gpa, "%TAG !e! tag:example.com,2000:app/\n---\n");
    for (0..2000) |_| try ok.appendSlice(gpa, "- !e!foo bar\n");
    const d = try yaml.compose(gpa, ok.items, .{});
    defer d.deinit();
    try testing.expectEqual(@as(usize, 2000), d.root.sequence.len);
}

fn probesOf(src: []const u8) !usize {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var s = scanner.Scanner.init(arena.allocator(), src);
    while ((try s.next()).kind != .stream_end) {}
    return s.key_probes;
}

test "1000 live keys on one line cost O(1) probes per token, not O(live keys) (O12)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    // Each `[` inside a flow sequence is a possible key of its level: 1000 of
    // them alive for the next 1024 characters, which walked every one per token.
    try src.appendNTimes(gpa, '[', 1000);
    for (0..400) |_| try src.appendSlice(gpa, "a,");
    try src.appendNTimes(gpa, ']', 1000);
    // Measured 2026-12-11: 1 502 111 probes before (every live key per token),
    // 5 599 after (the first live key, plus the cap prefix once per key).
    try testing.expect(try probesOf(src.items) < 20_000);
}

test "a flow mapping over many lines walks its live keys once per line (O12, recorded bound)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendNTimes(gpa, '{', 500);
    for (0..400) |_| try src.appendSlice(gpa, "a\n,");
    try src.appendNTimes(gpa, '}', 500);
    // Flow-mapping keys may span lines, so a new line walks every live key once:
    // 132 398 probes measured 2026-12-11 (509 809 before); O(lines x live keys),
    // the class the SPEC backlog records.
    try testing.expect(try probesOf(src.items) < 300_000);
}

// ── delta mutation audit of the O12 simple-key bookkeeping (2026-12-11) ─────
//
// Each test below kills mutants of `needMoreTokens`, `staleSimpleKeys`,
// `clearTopKey`, `saveSimpleKey` or the flow-level pair that no earlier test
// told apart. A premature release of a token ahead of a live key shows as an
// integer underflow in `fetchValue` (`token_number - tokens_parsed`), which
// the safe-mode test binary turns into a failure.

const Kind = scanner.TokenKind;

const Scan = struct {
    kinds: []const Kind,
    failed: bool,
    problem: []const u8,
    problem_line: usize,
};

fn scanKinds(arena: std.mem.Allocator, src: []const u8) !Scan {
    var s = scanner.Scanner.init(arena, src);
    var kinds: std.ArrayList(Kind) = .empty;
    var failed = false;
    while (true) {
        const t = s.next() catch |e| {
            if (e != error.InvalidYaml) return e;
            failed = true;
            break;
        };
        try kinds.append(arena, t.kind);
        if (t.kind == .stream_end) break;
    }
    return .{ .kinds = kinds.items, .failed = failed, .problem = s.problem, .problem_line = @intCast(s.problem_mark.line) };
}

fn blanks(arena: std.mem.Allocator, n: usize) ![]u8 {
    const b = try arena.alloc(u8, n);
    @memset(b, ' ');
    return b;
}

test "a key past the 1024-character cap is neither resolved nor kept when the cap prefix is stale (O12 delta)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // The cap stales `[a`'s keys before the `:`: the value has no key.
    {
        const src = try std.mem.concat(arena, u8, &.{ "[a", try blanks(arena, 1100), ": x]" });
        const r = try scanKinds(arena, src);
        try testing.expect(!r.failed);
        try testing.expectEqualSlices(Kind, &.{ .stream_start, .flow_sequence_start, .scalar, .value, .scalar, .flow_sequence_end, .stream_end }, r.kinds);
    }
    // Every stale key is marked, not only the innermost one: the outer `[`
    // must not become a key of the `:` after the `]`.
    {
        const src = try std.mem.concat(arena, u8, &.{ "[a", try blanks(arena, 1100), "]: x" });
        const r = try scanKinds(arena, src);
        try testing.expect(r.failed);
        try testing.expectEqualStrings("mapping values are not allowed in this context", r.problem);
    }
    // A required key that outgrows the cap says so (the message, not just
    // that the scan fails somewhere later).
    {
        const src = try std.mem.concat(arena, u8, &.{ "a: 1\n", try xs(arena, 1025), ": 2\n" });
        const r = try scanKinds(arena, src);
        try testing.expect(r.failed);
        try testing.expectEqualStrings("could not find expected ':'", r.problem);
    }
}

fn xs(arena: std.mem.Allocator, n: usize) ![]u8 {
    const b = try arena.alloc(u8, n);
    @memset(b, 'x');
    return b;
}

test "a live key behind a cap-staled prefix still holds back its token (O12 delta)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // `[`#0 is stale at the `]` (1026 > 1024), `[`#1 (column 5) is not: its
    // token must wait for the `:` and get the KEY in front of it.
    {
        const src = try std.mem.concat(arena, u8, &.{ "[", try blanks(arena, 4), "[", try blanks(arena, 1020), "]: v ]" });
        const r = try scanKinds(arena, src);
        try testing.expect(!r.failed);
        try testing.expectEqualSlices(Kind, &.{ .stream_start, .flow_sequence_start, .key, .flow_sequence_start, .flow_sequence_end, .value, .scalar, .flow_sequence_end, .stream_end }, r.kinds);
    }
    // The same in a flow mapping across a line break: the full walk that
    // follows the fast path must carry the surviving key to the list's head.
    {
        const src = try std.mem.concat(arena, u8, &.{ "{", try blanks(arena, 4), "{", try blanks(arena, 1019), "a\n}: v }" });
        const r = try scanKinds(arena, src);
        try testing.expect(!r.failed);
        try testing.expectEqualSlices(Kind, &.{ .stream_start, .flow_mapping_start, .key, .flow_mapping_start, .scalar, .flow_mapping_end, .value, .scalar, .flow_mapping_end, .stream_end }, r.kinds);
    }
}

test "the cap of a key that spans lines is exactly 1024 characters in the full walk (O12 delta)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // `:` at index 1025 is 1024 characters after the key `a` (index 1): a key.
    {
        const src = try std.mem.concat(arena, u8, &.{ "{a\n", try blanks(arena, 1022), ": v}" });
        const r = try scanKinds(arena, src);
        try testing.expect(!r.failed);
        try testing.expectEqualSlices(Kind, &.{ .stream_start, .flow_mapping_start, .key, .scalar, .value, .scalar, .flow_mapping_end, .stream_end }, r.kinds);
    }
    // One character further, it is not.
    {
        const src = try std.mem.concat(arena, u8, &.{ "{a\n", try blanks(arena, 1023), ": v}" });
        const r = try scanKinds(arena, src);
        try testing.expect(!r.failed);
        try testing.expectEqualSlices(Kind, &.{ .stream_start, .flow_mapping_start, .scalar, .value, .scalar, .flow_mapping_end, .stream_end }, r.kinds);
    }
}

test "a token behind a key that is not at the queue head is released at once (O12 delta)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // `d e` is a possible (required) key one token behind the BLOCK-END that
    // `unrollIndent` queued; the BLOCK-END is handed out before the scan
    // goes on to the line break that rejects the key.
    const r = try scanKinds(arena, "a:\n  b: c\nd e\n");
    try testing.expect(r.failed);
    try testing.expectEqualStrings("could not find expected ':'", r.problem);
    try testing.expectEqualSlices(Kind, &.{
        .stream_start,        .block_mapping_start, .key,    .scalar, .value,
        .block_mapping_start, .key,                 .scalar, .value,  .scalar,
        .block_end,
    }, r.kinds);
}

test "the first key of a flow collection is not line-broken inside the collection, but at its end (O12 delta)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // `[` at the block indent is a required key. Lines inside the collection
    // do not break it; the line after `]` does, and only then is it refused.
    const r = try scanKinds(arena, "a: 1\n[b,\n c]\n");
    try testing.expect(r.failed);
    try testing.expectEqualStrings("could not find expected ':'", r.problem);
    try testing.expectEqual(@as(usize, 3), r.problem_line);
}

test "a full walk that drops outer keys keeps the surviving ones in the list (O12 delta)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Line 1 breaks the key of `{` (inside a sequence) and keeps the key of
    // the inner `[` (inside a mapping): the list loses its first entry and
    // the `[` moves to the head, where it holds its token back until the `:`.
    {
        const r = try scanKinds(arena, "k: [ {[\n  x]: v}\n  ]\n");
        try testing.expect(!r.failed);
        try testing.expectEqualSlices(Kind, &.{
            .stream_start,        .block_mapping_start, .key,                .scalar,
            .value,               .flow_sequence_start, .flow_mapping_start, .key,
            .flow_sequence_start, .scalar,              .flow_sequence_end,  .value,
            .scalar,              .flow_mapping_end,    .flow_sequence_end,  .block_end,
            .stream_end,
        }, r.kinds);
    }
    // Two broken keys below one survivor: the list is cut to the survivors,
    // so the entry of the closed level is gone with its level.
    {
        const r = try scanKinds(arena, "k: [ [ {a\n  }\n  ]\n  ]\n");
        try testing.expect(!r.failed);
        try testing.expectEqualSlices(Kind, &.{
            .stream_start, .block_mapping_start, .key,                 .scalar,
            .value,        .flow_sequence_start, .flow_sequence_start, .flow_mapping_start,
            .scalar,       .flow_mapping_end,    .flow_sequence_end,   .flow_sequence_end,
            .block_end,    .stream_end,
        }, r.kinds);
    }
}

test "a closed flow mapping does not leave its kind behind for the next collection of that level (O12 delta)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // The inner `[c` is a sequence at level 2 where `{a: b}` was a mapping:
    // its key does not span the line break, so `c` gets no KEY.
    const r = try scanKinds(arena, "[{a: b}, [c\n: d]]");
    try testing.expect(!r.failed);
    try testing.expectEqualSlices(Kind, &.{
        .stream_start, .flow_sequence_start, .flow_mapping_start, .key,
        .scalar,       .value,               .scalar,             .flow_mapping_end,
        .flow_entry,   .flow_sequence_start, .scalar,             .value,
        .scalar,       .flow_sequence_end,   .flow_sequence_end,  .stream_end,
    }, r.kinds);
}

test "the probe counter counts every examined key: an exact pin on the 1000-bracket document (O12 delta)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendNTimes(gpa, '[', 1000);
    for (0..400) |_| try src.appendSlice(gpa, "a,");
    try src.appendNTimes(gpa, ']', 1000);
    // The three counting sites (the head check, the cap prefix, the full
    // walk) each contribute to this number; measured 2026-12-11.
    try testing.expectEqual(@as(usize, 5599), try probesOf(src.items));
}
