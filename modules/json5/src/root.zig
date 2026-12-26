// SPDX-License-Identifier: MIT
//! json5 — single-pass JSON5→JSON preprocessor (comments, unquoted keys,
//! trailing commas, single-quote strings, hex/`.5`/`5.`/`+1` numbers, string line
//! continuations, JSON5 whitespace; `Infinity`/`NaN` per `Options.non_finite`)
//! + a source-location annotated variant.

const std = @import("std");
const jsontext = @import("jsontext");

/// JSON5 writer (the other direction): `stringify.writeValue(w, value, opts)`
/// for a `std.json.Value`, `stringify.write(w, anytype, opts)` for a Zig value.
pub const stringify = @import("stringify.zig");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Single-pass JSON5→JSON preprocessor (comments, unquoted keys, trailing commas, single-quoted strings, JSON5 numbers, line continuations).",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any,
    .role = .codec,
    .concurrency = .reentrant,
    .model_after = "JSON5 spec (json5.org) preprocessor to std.json",
    .deps = .{"jsontext"},
};

/// What to do with the JSON5 non-finite numbers `Infinity`, `-Infinity`,
/// `+Infinity` and `NaN` (JSON has no such numbers).
pub const NonFinite = enum {
    /// The default. `preprocess` fails with `error.NonFiniteNumber` (and fills
    /// `Options.diagnostic`); `preprocessAnnotated` passes the token through
    /// unchanged so `std.json` rejects it, like every other deferred construct.
    reject,
    /// Rewrite them to the JSON STRINGS `"Infinity"`, `"-Infinity"`, `"NaN"`
    /// (`+Infinity` and `-NaN`/`+NaN` lose their sign). `std.json` decodes a
    /// string into an `f64` field through `std.fmt.parseFloat`, which reads
    /// exactly those, so a typed struct gets the `inf`/`nan` the reference
    /// json5 (JS) produces. Never `null`: that would silently lose the value.
    /// Into a `std.json.Value` or an untyped field they are plain strings.
    quoted,
};

/// Where and why a document was refused. `preprocess` fills it on an error
/// the module itself raises (`NonFiniteNumber`, `HexLiteralTooLarge`);
/// `parseFromSlice` also on every `std.json` error, mapped to the source.
pub const Diagnostic = struct {
    /// 1-based source line of the offending literal. Lines end as JSON5 says:
    /// LF, CR (CRLF counts once), U+2028 and U+2029.
    line: usize = 0,
    /// 1-based column of the literal's first byte, counted in BYTES from the
    /// start of its line (a multi-byte UTF-8 character before it counts as
    /// several columns; a caret printer working on the raw line lines up).
    col: usize = 0,
    /// Byte offset of the literal in the input, sign included.
    offset: usize = 0,
    /// Byte length of the literal, sign included.
    len: usize = 0,
    /// A static message for whoever wrote the JSON5; empty until an error sets it.
    message: []const u8 = "",
    /// A static note for the integrator (which `Options` would accept the
    /// input); empty when there is none. Not meant for the end user.
    hint: []const u8 = "",
};

pub const Options = struct {
    non_finite: NonFinite = .reject,
    /// Optional out-parameter for the error's line and message. Not used by
    /// `preprocessAnnotated`, which never fails on the input.
    diagnostic: ?*Diagnostic = null,
    /// Optional out-parameter: filled with where each stretch of the output
    /// came from, so an offset `std.json` reports in the output can be turned
    /// back into a source position (`SourceMap.sourceOffset`). `parseFromSlice`
    /// does this for you.
    source_map: ?*SourceMap = null,
    /// `preprocessWithOptions` only (`preprocessAnnotated` never fails on the
    /// input and ignores it): the deepest container nesting accepted; an
    /// opening bracket that would be level `max_depth + 1` fails with
    /// `error.NestingTooDeep` (and fills `diagnostic`). `null`: no limit.
    /// `parseFromSlice` sets it from `ParseOptions.max_depth`.
    max_depth: ?usize = null,
};

/// Output offset → source offset, recorded by `preprocessWithOptions` at the
/// start of every token it emits (one point per change of the output length,
/// so a run of skipped comments and whitespace costs one point). Owned by the
/// caller: `deinit` with the allocator given to `preprocessWithOptions`.
pub const SourceMap = struct {
    points: std.ArrayList(Point) = .empty,

    pub const Point = struct { out: usize, src: usize };

    pub fn deinit(self: *SourceMap, alloc: std.mem.Allocator) void {
        self.points.deinit(alloc);
    }

    fn record(self: *SourceMap, alloc: std.mem.Allocator, out: usize, src: usize) !void {
        while (self.points.items.len != 0) {
            const last = &self.points.items[self.points.items.len - 1];
            if (last.out < out) break;
            // Nothing emitted since: the token about to emit at `out` is the
            // one an error there belongs to.
            if (last.out == out) {
                last.src = src;
                return;
            }
            // Output past `out` was taken back (a trailing comma and the
            // space after it, removed before `}`/`]`): its points go too.
            // They used to stay, and the binary search in `sourceOffset`,
            // which needs points sorted by `out`, mapped the bytes after the
            // closer into the removed gap (review).
            _ = self.points.pop();
        }
        try self.points.append(alloc, .{ .out = out, .src = src });
    }

    /// The source offset of output byte `out`: the token that emitted it, plus
    /// how far into that token's output `out` lies — exact inside text copied
    /// verbatim (most tokens), the token's start where the preprocessor
    /// rewrote it (a quoted key, a converted number), never past the next
    /// token's start. Inside a string whose escapes changed length (`\x41`,
    /// `\v`, a line continuation) a position after them can be off by the
    /// difference. A map is filled by one call; pass an empty one.
    pub fn sourceOffset(self: *const SourceMap, out: usize) usize {
        const pts = self.points.items;
        if (pts.len == 0) return out;
        // The last point at or before `out` (the first one when none is).
        const S = struct {
            fn atOrBefore(o: usize, pt: Point) bool {
                return pt.out <= o;
            }
        };
        const lo = @max(std.sort.partitionPoint(Point, pts, out, S.atOrBefore), 1) - 1;
        const p = pts[lo];
        if (out < p.out) return p.src;
        const guess = p.src + (out - p.out);
        if (lo + 1 < pts.len) return @min(guess, pts[lo + 1].src -| 1);
        return guess;
    }
};

/// How `parseFromSlice` reads the document: the JSON5 options (non-finite
/// numbers) and the `std.json` ones (duplicate keys, unknown fields, the
/// longest string or number via `max_value_len`), plus where to put a
/// failure's position.
///
/// Depth: into a `std.json.Value` the parse is iterative (std's and this
/// module's alike), so depth costs heap, not stack, and `max_depth` does not
/// apply. Into any other `T` std's typed parser recurses once or twice per
/// level, so a self-referential `T` (`struct { children: []@This() }`) fed
/// nesting tens of thousands deep overflows the stack (measured:
/// SIGSEGV between 10 000 and 20 000 levels in ReleaseFast with the 8 MiB main
/// stack, earlier in Debug); `max_depth` refuses such input first.
pub const ParseOptions = struct {
    /// `json5.diagnostic` is used when `diagnostic` below is null;
    /// `json5.source_map` is filled when neither is set (with one,
    /// `parseFromSlice` keeps its own map).
    json5: Options = .{},
    json: std.json.ParseOptions = .{},
    /// Filled on any failure but running out of memory — the preprocessor's
    /// own and `std.json`'s: line, col and offset in the JSON5 SOURCE, the
    /// error's name as `message`. Setting it (or `json5.source_map`) also
    /// turns off the single-pass `std.json.Value` reader: positions come
    /// from the two-stage path.
    diagnostic: ?*Diagnostic = null,
    /// Deepest container nesting accepted when `T` is not `std.json.Value`;
    /// one level deeper is `error.NestingTooDeep`, before std recurses. The
    /// default 128 is serde_json's recursion limit (the json5 crate sits on
    /// serde); `null` lifts it, for a `T` whose own depth you bound. Ignored
    /// for a `std.json.Value` target, which has no limit.
    max_depth: ?usize = 128,
    /// Most members of any one object, and with it a budget on the sum of
    /// members² over the document (`jsontext.probeWorkBudget` of the input's
    /// length: it grows with the input and is never below the cap squared, so
    /// raising the cap lets one object of that size through); over
    /// either it is `error.TooManyMembers`. `std.json`'s object map has a fixed
    /// hash seed, so keys chosen to collide cost the square of the count. `null`
    /// removes both bounds: only for a document the caller trusts.
    /// Objects nested deeper than 1024 levels are counted as one by the
    /// two-stage path (a typed `T`, or a diagnostic), so a very deep document
    /// with many members in total is refused there.
    /// `preprocess` alone checks nothing: who parses its output with `std.json`
    /// runs `jsontext.checkLimits` on it first.
    max_object_members: ?usize = jsontext.default_max_members,
};

/// JSON5 text → `T` in one call: `preprocessWithOptions` then
/// `std.json.parseFromTokenSource`, the preprocessed text freed before
/// returning (the result never points into it: strings are always copied).
/// On a `std.json` error, `opts.diagnostic` gets the position in the JSON5
/// source — not in the intermediate JSON, which is what `std.json` alone
/// would report.
pub fn parseFromSlice(comptime T: type, alloc: std.mem.Allocator, input: []const u8, opts: ParseOptions) !std.json.Parsed(T) {
    // Into a `std.json.Value`, a single pass reads the documents it is sure of
    // straight from the source; anything else -- every error among them --
    // takes the two-stage path below, so what is refused, and how, is
    // decided there alone (see `ValueReader`).
    // Either place for the diagnostic counts; `opts.diagnostic` wins. Only
    // `opts.diagnostic` used to, and one set in `opts.json5` was silently
    // dropped (review).
    const diagnostic = opts.diagnostic orelse opts.json5.diagnostic;
    if (T == std.json.Value and diagnostic == null and opts.json5.source_map == null) {
        if (try parseValueDirect(alloc, input, opts)) |parsed| return parsed;
    }
    var map: SourceMap = .{};
    defer map.deinit(alloc);
    var o5 = opts.json5;
    o5.diagnostic = diagnostic;
    if (T != std.json.Value) o5.max_depth = opts.max_depth;
    if (diagnostic != null) o5.source_map = &map;
    const text = try preprocessWithOptions(alloc, input, o5);
    defer alloc.free(text);

    if (opts.max_object_members) |m| {
        // Budgeted by the input's length, not the preprocessed text's, as in
        // the single-pass reader: the two must agree.
        if (jsontext.findViolation(text, .{ .max_members = m, .max_probe_work = jsontext.probeWorkBudget(input.len, m) })) |v| {
            if (diagnostic) |d| {
                const off = @min(map.sourceOffset(@intCast(v.offset)), input.len);
                const lc = lineCol(input, off);
                d.* = .{ .line = lc.line, .col = lc.col, .offset = off, .len = 0, .message = "TooManyMembers" };
            }
            return error.TooManyMembers;
        }
    }

    var scanner = std.json.Scanner.initCompleteInput(alloc, text);
    defer scanner.deinit();
    var diag: std.json.Diagnostics = .{};
    scanner.enableDiagnostics(&diag);
    var jo = opts.json;
    jo.allocate = .alloc_always;
    return std.json.parseFromTokenSource(T, alloc, &scanner, jo) catch |e| {
        // Running out of memory has no position in the document.
        if (e == error.OutOfMemory) return e;
        if (diagnostic) |d| {
            const off = @min(map.sourceOffset(@intCast(diag.getByteOffset())), input.len);
            const lc = lineCol(input, off);
            d.* = .{ .line = lc.line, .col = lc.col, .offset = off, .len = 0, .message = @errorName(e) };
        }
        return e;
    };
}

/// `parseFromSlice(std.json.Value, ...)` in one pass, or null: then the
/// caller runs the two-stage path, which gives the same value or the error.
fn parseValueDirect(alloc: std.mem.Allocator, input: []const u8, opts: ParseOptions) !?std.json.Parsed(std.json.Value) {
    const arena = try alloc.create(std.heap.ArenaAllocator);
    errdefer alloc.destroy(arena);
    arena.* = .init(alloc);
    errdefer arena.deinit();
    var o5 = opts.json5;
    o5.diagnostic = null;
    o5.source_map = null;
    var r: ValueReader = .{ .in = input, .arena = arena.allocator(), .o5 = o5, .jo = opts.json, .max_members = opts.max_object_members, .max_work = jsontext.probeWorkBudget(input.len, opts.max_object_members orelse 0) };
    if (try r.document()) |v| {
        if (@import("builtin").is_test) _ = direct_taken.fetchAdd(1, .monotonic);
        return .{ .arena = arena, .value = v };
    }
    arena.deinit();
    alloc.destroy(arena);
    return null;
}

/// Test builds only: how many documents `parseValueDirect` has taken, so the
/// differential harness can tell its two paths apart. Always 0 otherwise.
/// Atomic: a consumer's test binary may parse from several threads. Private
/// behind `directTaken`: a `pub var` is not a comptime-known declaration, and
/// `check-testonly`'s probe walks every public one (red).
var direct_taken: std.atomic.Value(usize) = .init(0);

/// See `direct_taken`.
pub fn directTaken() usize {
    return direct_taken.load(.monotonic);
}

/// The single-pass reader behind `parseValueDirect`: JSON5 source straight
/// into a `std.json.Value`, built exactly as `preprocessWithOptions` followed
/// by `std.json`'s `Value.jsonParse` would build it (same number rules via
/// `Value.parseFromNumberSlice` over the JSON text `emitNumber` writes, same
/// `getOrPut` duplicate-key handling, strings always copied, the same escape
/// decoding). It never decides a refusal: on anything it does not take --
/// a syntax error, `Infinity`/`NaN`, a surrogate escape, invalid UTF-8, the
/// preprocessor's key recovery, a value over `max_value_len` -- it answers
/// null and the two-stage path decides. The differential fuzz harness
/// (`fuzz_test.zig`, `directHarness`) holds it to that.
const ValueReader = struct {
    in: []const u8,
    i: usize = 0,
    arena: std.mem.Allocator,
    o5: Options,
    jo: std.json.ParseOptions,
    /// `ParseOptions.max_object_members`; over it (or over the work budget) the
    /// two-stage path takes over and refuses.
    max_members: ?usize,
    /// Meaningful only with `max_members`.
    max_work: u64,
    /// Members read so far in each open object, duplicates included (the count
    /// `jsontext` makes), and the sum of their squares.
    members: std.ArrayList(usize) = .empty,
    work: u64 = 0,
    /// Decoded string / normalized number text, reused.
    scratch: std.ArrayList(u8) = .empty,

    const Value = std.json.Value;
    /// Not a decision: the two-stage path takes over.
    const Fallback = error{Fallback};
    const Error = Fallback || std.mem.Allocator.Error;

    fn document(r: *ValueReader) std.mem.Allocator.Error!?Value {
        return r.run() catch |e| switch (e) {
            error.Fallback => null,
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    fn run(r: *ValueReader) Error!Value {
        // Same stack grammar as `Value.jsonParse`: (.array | .object .string)*.
        var stack = std.json.Array.init(r.arena);
        try r.skip();
        outer: while (true) {
            var v: Value = switch (try r.peek()) {
                '{' => blk: {
                    r.i += 1;
                    try r.skip();
                    if (try r.peek() == '}') {
                        r.i += 1;
                        break :blk .{ .object = .empty };
                    }
                    try stack.append(.{ .object = .empty });
                    try r.members.append(r.arena, 0);
                    try stack.append(.{ .string = try r.key() });
                    continue :outer;
                },
                '[' => blk: {
                    r.i += 1;
                    try r.skip();
                    if (try r.peek() == ']') {
                        r.i += 1;
                        break :blk .{ .array = std.json.Array.init(r.arena) };
                    }
                    try stack.append(.{ .array = std.json.Array.init(r.arena) });
                    continue :outer;
                },
                '"', '\'' => .{ .string = try r.string() },
                '0'...'9', '-', '+', '.' => try r.number(),
                't' => try r.literal("true", .{ .bool = true }),
                'f' => try r.literal("false", .{ .bool = false }),
                'n' => try r.literal("null", .null),
                else => return error.Fallback,
            };
            // A complete value: attach it, closing every container it completes.
            while (true) {
                try r.skip();
                if (stack.items.len == 0) {
                    if (r.i != r.in.len) return error.Fallback;
                    return v;
                }
                switch (stack.items[stack.items.len - 1]) {
                    .array => |*a| {
                        try a.append(v);
                        if (!try r.separator(']')) continue :outer;
                        v = stack.pop().?;
                    },
                    .string => |k| {
                        _ = stack.pop();
                        const obj = &stack.items[stack.items.len - 1].object;
                        if (r.max_members) |m| {
                            const n = &r.members.items[r.members.items.len - 1];
                            if (n.* >= m) return error.Fallback;
                            r.work +|= 2 * @as(u64, n.*) + 1;
                            if (r.work > r.max_work) return error.Fallback;
                            n.* += 1;
                        }
                        const gop = try obj.getOrPut(r.arena, k);
                        if (!gop.found_existing) {
                            gop.value_ptr.* = v;
                        } else switch (r.jo.duplicate_field_behavior) {
                            .use_first => {},
                            .@"error" => return error.Fallback,
                            .use_last => gop.value_ptr.* = v,
                        }
                        if (!try r.separator('}')) {
                            try stack.append(.{ .string = try r.key() });
                            continue :outer;
                        }
                        _ = r.members.pop();
                        v = stack.pop().?;
                    },
                    else => unreachable,
                }
            }
        }
    }

    fn peek(r: *ValueReader) Fallback!u8 {
        if (r.i >= r.in.len) return error.Fallback;
        return r.in[r.i];
    }

    /// After a member: `close` (consumed, true), or `,` and then either a
    /// trailing comma's `close` (true) or the next member's start (false).
    fn separator(r: *ValueReader, close: u8) Error!bool {
        const c = try r.peek();
        r.i += 1;
        if (c == close) return true;
        if (c != ',') return error.Fallback;
        try r.skip();
        if (try r.peek() == close) {
            r.i += 1;
            return true;
        }
        return false;
    }

    /// Past whitespace -- JSON's and JSON5's -- and comments. An unterminated
    /// `/*` is the two-stage path's to refuse.
    fn skip(r: *ValueReader) Fallback!void {
        const in = r.in;
        var i = r.i;
        while (i < in.len) {
            const c = in[i];
            if (isWs(c)) {
                i += 1;
            } else if (c == '/' and i + 1 < in.len and in[i + 1] == '/') {
                i += 2;
                while (i < in.len and in[i] != '\n' and in[i] != '\r' and !isLsPs(in, i)) i += 1;
            } else if (c == '/' and i + 1 < in.len and in[i + 1] == '*') {
                const end = std.mem.findPos(u8, in, i + 2, "*/") orelse return error.Fallback;
                i = end + 2;
            } else {
                const w = json5WsLen(in, i);
                if (w == 0) break;
                i += w;
            }
        }
        r.i = i;
    }

    fn literal(r: *ValueReader, comptime word: []const u8, v: Value) Fallback!Value {
        if (!std.mem.startsWith(u8, r.in[r.i..], word)) return error.Fallback;
        r.i += word.len;
        return v;
    }

    /// The number at `r.i` as `emitNumber` rewrites it, then as `std.json`
    /// reads that text -- if it is a JSON number at all.
    fn number(r: *ValueReader) Error!Value {
        r.scratch.clearRetainingCapacity();
        var lines: LineCounter = .{};
        r.i = emitNumber(r.arena, &r.scratch, r.in, r.i, r.o5, true, &lines) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.Fallback,
        };
        const text = r.scratch.items;
        if (!isJsonNumber(text)) return error.Fallback;
        if (r.jo.max_value_len) |max| if (text.len > max) return error.Fallback;
        if (r.jo.parse_numbers) switch (Value.parseFromNumberSlice(text)) {
            .number_string => {},
            else => |v| return v,
        };
        return .{ .number_string = try r.arena.dupe(u8, text) };
    }

    /// A quoted string (either quote) at `r.i`, decoded into a fresh copy.
    fn string(r: *ValueReader) Error![]const u8 {
        const in = r.in;
        const q = in[r.i];
        var i = r.i + 1;
        const out = &r.scratch;
        out.clearRetainingCapacity();
        while (true) {
            const run_len = if (q == '"') plainRunLen(in[i..], '"') else plainRunLen(in[i..], '\'');
            try out.appendSlice(r.arena, in[i..][0..run_len]);
            i += run_len;
            if (i >= in.len) return error.Fallback;
            const b = in[i];
            if (b == q) {
                i += 1;
                break;
            }
            if (b == '"') { // in a single-quoted string: content
                try out.append(r.arena, b);
                i += 1;
                continue;
            }
            if (b < 0x20) { // raw LF/CR: unterminated; any other control is content
                if (b == '\n' or b == '\r') return error.Fallback;
                try out.append(r.arena, b);
                i += 1;
                continue;
            }
            // `\`
            if (i + 1 >= in.len) return error.Fallback;
            const lt = lineTerminatorLen(in, i + 1);
            if (lt > 0) { // line continuation
                i += 1 + lt;
                continue;
            }
            const e = in[i + 1];
            i += 2;
            switch (e) {
                'b' => try out.append(r.arena, 0x08),
                'f' => try out.append(r.arena, 0x0C),
                'n' => try out.append(r.arena, '\n'),
                'r' => try out.append(r.arena, '\r'),
                't' => try out.append(r.arena, '\t'),
                'v' => try out.append(r.arena, 0x0B),
                '0' => {
                    if (i < in.len and std.ascii.isDigit(in[i])) return error.Fallback;
                    try out.append(r.arena, 0);
                },
                '1'...'9' => return error.Fallback,
                'x' => {
                    const cp = hexValue(in, i, 2) orelse return error.Fallback;
                    i += 2;
                    try appendCodepoint(out, r.arena, cp);
                },
                'u' => {
                    const cp = hexValue(in, i, 4) orelse return error.Fallback;
                    i += 4;
                    // Surrogates (paired or not) are `std.json`'s to judge.
                    if (cp >= 0xD800 and cp <= 0xDFFF) return error.Fallback;
                    try appendCodepoint(out, r.arena, cp);
                },
                // `"` `'` `\` `/` and every NonEscapeCharacter: itself (the
                // rest of a multi-byte character follows as plain bytes).
                else => try out.append(r.arena, e),
            }
        }
        if (!std.unicode.utf8ValidateSlice(out.items)) return error.Fallback;
        if (r.jo.max_value_len) |max| if (out.items.len > max) return error.Fallback;
        r.i = i;
        return r.arena.dupe(u8, out.items);
    }

    /// An object key at `r.i`, then its `:` (consumed), whitespace skipped
    /// on both sides. A key the preprocessor would route into `$err_trace`
    /// recovery is not taken.
    fn key(r: *ValueReader) Error![]const u8 {
        const in = r.in;
        const k = switch (try r.peek()) {
            '"', '\'' => try r.string(),
            else => blk: {
                const start = r.i;
                if (identUnitLen(in, start, true) == 0) return error.Fallback;
                var i = start;
                while (i < in.len) {
                    if (i != start and isIdentByte(in[i])) {
                        i += 1;
                        continue;
                    }
                    const n = identUnitLen(in, i, i == start);
                    if (n == 0) break;
                    i += n;
                }
                const out = &r.scratch;
                out.clearRetainingCapacity();
                var j = start;
                while (j < i) {
                    if (in[j] == '\\') { // `\uXXXX`, a non-surrogate (identUnitLen)
                        const cp = hexValue(in, j + 2, 4) orelse return error.Fallback;
                        try appendCodepoint(out, r.arena, cp);
                        j += 6;
                    } else {
                        try out.append(r.arena, in[j]);
                        j += 1;
                    }
                }
                if (!std.unicode.utf8ValidateSlice(out.items)) return error.Fallback;
                if (r.jo.max_value_len) |max| if (out.items.len > max) return error.Fallback;
                r.i = i;
                break :blk try r.arena.dupe(u8, out.items);
            },
        };
        try r.skip();
        if (try r.peek() != ':') return error.Fallback;
        r.i += 1;
        try r.skip();
        return k;
    }
};

/// `n` hex digits at `in[at..]` (strict: no sign), or null.
fn hexValue(in: []const u8, at: usize, comptime n: usize) ?u21 {
    if (at + n > in.len) return null;
    var v: u21 = 0;
    for (in[at..][0..n]) |h| v = v * 16 + (std.fmt.charToDigit(h, 16) catch return null);
    return v;
}

fn appendCodepoint(out: *std.ArrayList(u8), alloc: std.mem.Allocator, cp: u21) !void {
    var buf: [4]u8 = undefined;
    const n = std.unicode.utf8Encode(cp, &buf) catch unreachable; // callers exclude surrogates
    try out.appendSlice(alloc, buf[0..n]);
}

/// RFC 8259 §6 `number`, the whole of `s`: what `std.json`'s scanner takes
/// as one number token.
fn isJsonNumber(s: []const u8) bool {
    var i: usize = 0;
    if (i < s.len and s[i] == '-') i += 1;
    if (i >= s.len) return false;
    if (s[i] == '0') {
        i += 1;
    } else if (s[i] >= '1' and s[i] <= '9') {
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
    } else return false;
    if (i < s.len and s[i] == '.') {
        i += 1;
        const f = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == f) return false;
    }
    if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
        i += 1;
        if (i < s.len and (s[i] == '+' or s[i] == '-')) i += 1;
        const f = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == f) return false;
    }
    return i == s.len;
}

fn lineCol(input: []const u8, off: usize) struct { line: usize, col: usize } {
    var line: usize = 1;
    var start: usize = 0;
    for (0..off) |k| if (endsLine(input, k)) {
        line += 1;
        start = k + 1;
    };
    return .{ .line = line, .col = off - start + 1 };
}

/// Whether a line ends with the byte at `i`: LF, a CR with no LF behind it, or
/// the last byte of U+2028 / U+2029.
fn endsLine(input: []const u8, i: usize) bool {
    return switch (input[i]) {
        '\n' => true,
        '\r' => i + 1 >= input.len or input[i + 1] != '\n',
        0xA8, 0xA9 => i >= 2 and isLsPs(input, i - 2),
        else => false,
    };
}

/// Preprocess JSON5 source and return a new slice owned by alloc.
/// Besides `error.OutOfMemory` it fails with `error.NonFiniteNumber`
/// (`Infinity`/`NaN` under the default `.reject`) and `error.HexLiteralTooLarge`
/// (a hex literal with more than `hex_digits_max` significant digits), and,
/// when `Options.max_depth` is set, `error.NestingTooDeep`.
pub fn preprocess(alloc: std.mem.Allocator, input: []const u8) ![]u8 {
    return preprocessWithOptions(alloc, input, .{});
}

/// `preprocess` with `Options`.
pub fn preprocessWithOptions(alloc: std.mem.Allocator, input: []const u8, options: Options) ![]u8 {
    // Needed only once recovery emits an entry: computing it scans the whole
    // input, which a document without errors should not pay for.
    var prefix: ?[]u8 = null;
    defer if (prefix) |p| alloc.free(p);
    var lines: LineCounter = .{};
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    // The output is the input give or take a few bytes per token (quoted keys,
    // `.5` -> `0.5`); reserving it up front keeps the per-byte appends below
    // off the growth path (a capacity check per byte was 16 % of a 1 MB parse).
    try out.ensureTotalCapacity(alloc, input.len + input.len / 16 + 64);
    // nest tracks the current container context ("{" or "[") per depth level.
    // This is needed to set key_pos correctly after a comma: inside an object
    // the next token is a key; inside an array it's a value.
    var nest: std.ArrayList(u8) = .empty; // '{' or '[' per nesting level
    defer nest.deinit(alloc);
    var key_pos = false; // true when next identifier is an object key
    var err_counter: usize = 0;
    var i: usize = 0;

    while (i < input.len) {
        const c = input[i];
        if (options.source_map) |sm| try sm.record(alloc, out.items.len, i);

        // ── JSON whitespace — copied through, a run at a time ───────────────
        // Every branch below would copy it unchanged one byte per iteration
        // (the key-position recovery skips it, `isWs`); one source-map point
        // per run maps each of its bytes exactly as one per byte did.
        if (isWs(c)) {
            var e = i + 1;
            while (e < input.len and isWs(input[e])) e += 1;
            try pushSlice(&out, alloc, input[i..e]);
            i = e;
            continue;
        }

        // ── double-quoted string — copy verbatim ────────────────────────────
        if (c == '"') {
            key_pos = false;
            try push(&out, alloc, c);
            i += 1;
            while (i < input.len) {
                // Bytes that need no decision come over as one slice.
                const run = plainRunLen(input[i..], '"');
                if (run > 0) {
                    try pushSlice(&out, alloc, input[i..][0..run]);
                    i += run;
                    if (i >= input.len) break;
                }
                const sc = input[i];
                if (sc == '\\' and i + 1 < input.len) {
                    // JSON5 line continuation: backslash + line terminator
                    // contributes nothing to the string value. JSON has no such
                    // escape, so drop both — and never look at the next byte
                    // as an ordinary escape (`\` + CR + LF is ONE terminator).
                    const lt = lineTerminatorLen(input, i + 1);
                    if (lt > 0) {
                        i += 1 + lt;
                        continue;
                    }
                    i += 1 + try appendEscape(&out, alloc, input, i + 1);
                    continue;
                }
                try appendStringByte(&out, alloc, sc);
                i += 1;
                if (sc == '"') break;
            }
            continue;
        }

        // ── single-quoted string — convert to double-quoted ─────────────────
        if (c == '\'') {
            key_pos = false;
            try push(&out, alloc, '"');
            i += 1;
            while (i < input.len) {
                const run = plainRunLen(input[i..], '\'');
                if (run > 0) {
                    try pushSlice(&out, alloc, input[i..][0..run]);
                    i += run;
                    if (i >= input.len) break;
                }
                const sc = input[i];
                i += 1;
                if (sc == '\\' and i < input.len) {
                    const lt = lineTerminatorLen(input, i);
                    if (lt > 0) { // line continuation, see the double-quoted branch
                        i += lt;
                        continue;
                    }
                    i += try appendEscape(&out, alloc, input, i); // \' → ' among them
                } else if (sc == '"') {
                    try out.appendSlice(alloc, "\\\""); // escape " inside
                } else if (sc == '\'') {
                    try push(&out, alloc, '"'); // the closing quote, only when the input has one
                    break;
                } else {
                    try appendStringByte(&out, alloc, sc);
                }
            }
            // ⛔ The closing `"` used to be appended UNCONDITIONALLY here, so a
            // single-quoted string the input never closed came out CLOSED:
            // `'unterminated` became the valid document `"unterminated"`. A
            // must-reject input turned silently into an accepted one — the same
            // failure the W2 F2 fix removed from `preprocessAnnotated`'s newline
            // branch, in the entry point that fix used as its reference for being
            // correct. The double-quoted branch above never closed an unterminated
            // string, so the two string kinds also disagreed with each other
            // (found, by the first corpus that ever reached this
            // module's fuzz harnesses).
            continue;
        }

        // ── comments ────────────────────────────────────────────────────────
        if (c == '/' and i + 1 < input.len) {
            if (input[i + 1] == '/') { // single-line
                i += 2;
                // Line terminator is '\n' OR bare '\r' (old Mac-style line
                // endings, no LF at all) -- stopping at '\n' only meant a
                // bare-CR file had no line terminator anywhere for this loop
                // to find, so it silently consumed the rest of the input
                // (including any closing braces) as "comment". Found by the
                // json5-tests corpus: new-lines/comment-cr.json5. U+2028/U+2029
                // end it too (JSON5 line terminators).
                while (i < input.len and input[i] != '\n' and input[i] != '\r' and !isLsPs(input, i)) i += 1;
                continue;
            }
            if (input[i + 1] == '*') { // multi-line
                const comment_start = i;
                i += 2;
                var closed = false;
                while (i + 1 < input.len) {
                    if (input[i] == '*' and input[i + 1] == '/') {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if (!closed) {
                    // Ran off the end of input without finding the closing
                    // `*/`. Silently stripping to EOF here would make an
                    // unterminated block comment vanish -- turning
                    // otherwise-invalid input into something that
                    // (accidentally) parses. Instead, copy the unterminated
                    // comment's bytes through verbatim so std.json sees the
                    // stray `/*` and rejects downstream, matching the
                    // json5-tests corpus: comments/unterminated-block-comment.txt
                    // is a must-reject case the old silent-swallow accepted.
                    try out.appendSlice(alloc, input[comment_start..input.len]);
                    i = input.len;
                    continue;
                }
                // See the annotated entry point: a comment separates tokens.
                // `[1/*c*/2]` became `[12]`, turning a must-reject input into
                // a valid document with a fabricated value
                // (W2 re-audit, `json5` F6).
                try push(&out, alloc, ' ');
                continue;
            }
        }

        // ── JSON5-only whitespace → one plain space ─────────────────────────
        // Before the key/recovery branches: in key position an unrecognised
        // byte would otherwise be routed into error recovery.
        if (c == 0x0B or c == 0x0C or c >= 0x80) {
            const wl = json5WsLen(input, i);
            if (wl > 0) {
                try push(&out, alloc, ' ');
                i += wl;
                continue;
            }
        }

        // ── numeric literal (hex, .5, 5., +1, Infinity, NaN) ────────────────
        // Value position only: `Infinity` as an object KEY is an identifier,
        // and a key never starts with a digit.
        if (!key_pos and (std.ascii.isDigit(c) or c == '+' or c == '-' or c == '.' or c == 'I' or c == 'N')) {
            i = try emitNumber(alloc, &out, input, i, options, true, &lines);
            continue;
        }

        // ── structural tokens ────────────────────────────────────────────────
        switch (c) {
            '{' => {
                if (options.max_depth) |m| if (nest.items.len >= m) return tooDeep(options.diagnostic, input, i, &lines);
                try nest.append(alloc, '{');
                key_pos = true;
                try push(&out, alloc, c);
                i += 1;
            },
            '}' => {
                _ = nest.pop();
                key_pos = false;
                removeTrailingComma(&out);
                try push(&out, alloc, c);
                i += 1;
            },
            '[' => {
                if (options.max_depth) |m| if (nest.items.len >= m) return tooDeep(options.diagnostic, input, i, &lines);
                try nest.append(alloc, '[');
                key_pos = false;
                try push(&out, alloc, c);
                i += 1;
            },
            ']' => {
                _ = nest.pop();
                key_pos = false;
                removeTrailingComma(&out);
                try push(&out, alloc, c);
                i += 1;
            },
            ':' => {
                key_pos = false;
                try push(&out, alloc, c);
                i += 1;
            },
            ',' => {
                // after a comma inside an object, the next token is a key
                key_pos = nest.items.len > 0 and nest.items[nest.items.len - 1] == '{';
                try push(&out, alloc, c);
                i += 1;
            },
            // ── unquoted identifier in key position ─────────────────────────
            else => {
                if (key_pos and identUnitLen(input, i, true) > 0) {
                    const key_start = i;
                    while (i < input.len) {
                        // ASCII letters, digits, `_`, `$` after the first
                        // unit: what `identUnitLen` answers 1 for, without
                        // the call.
                        if (i != key_start and isIdentByte(input[i])) {
                            i += 1;
                            continue;
                        }
                        const n = identUnitLen(input, i, i == key_start);
                        if (n == 0) break;
                        i += n;
                    }
                    // Peek ahead past whitespace to find ':'. ALL JSON5
                    // whitespace, line terminators included (JSON5 §6:
                    // WhiteSpace and LineTerminator may separate any two
                    // tokens), as the annotated entry point does. This used to
                    // skip horizontal space only, so the valid `{a\n: 1}`
                    // went into error recovery (audit).
                    const j = skipJson5WsAndComments(input, i);
                    if (j >= input.len or input[j] == ':' or atUnterminatedComment(input, j)) {
                        // Normal path: output quoted key
                        try push(&out, alloc, '"');
                        try pushSlice(&out, alloc, input[key_start..i]);
                        try push(&out, alloc, '"');
                        key_pos = false;
                    } else {
                        // Error recovery: junk before ':' (e.g. space inside unquoted key).
                        // We scan forward to find the colon, grab the raw value that follows,
                        // and emit a synthetic $err_trace_N entry so the GUI can surface the
                        // problem without crashing the JSON parser. The key+value pair is
                        // consumed entirely so parsing continues from the next comma or '}'.
                        // Was `while (input[colon] != ':') colon += 1` — unbounded
                        // to EOF. Two consequences: a tail with no `:` scanned the
                        // whole remaining input for every malformed key (a second
                        // O(n²) on top of the one in `lineOf`), and a `:` further
                        // on absorbed everything up to it, commas and later keys
                        // included — `{a b: "x'y", c: 2}` swallowed `c` and lost
                        // the closing brace. The annotated entry point already had
                        // the bounded, string-aware scan; this one never got it
                        // (W2 re-audit, `json5` F4).
                        const colon = findKeyColon(input, j);
                        const err_line = lines.at(input, key_start);
                        err_counter += 1;
                        if (prefix == null) prefix = try diagnosticPrefix(alloc, input, "$err_trace_");
                        const head = try alloc.print("\"{s}{d}\": ", .{ prefix.?, err_counter });
                        defer alloc.free(head);
                        try out.appendSlice(alloc, head);
                        if (colon >= input.len or input[colon] != ':') {
                            // Malformed: unquoted key with no ':' before the end
                            // of this entry — end of input, or the next `,`/`}`/`]`
                            // (e.g. "{a b"). Consume to the next delimiter so we never
                            // slice past the buffer; mirrors preprocessAnnotated's has_colon guard.
                            const skip_end = skipValue(input, j);
                            const after = trimForMessage(input[key_start..skip_end]);
                            const msg = try alloc.print("{s} --> missing colon after key at line {d}", .{
                                after, err_line,
                            });
                            defer alloc.free(msg);
                            try appendJsonStr(&out, alloc, msg);
                            i = skip_end;
                        } else {
                            const raw_key = trimForMessage(input[key_start..colon]);
                            var vs = colon + 1;
                            while (vs < input.len and (input[vs] == ' ' or input[vs] == '\t')) : (vs += 1) {}
                            const val_end = skipValue(input, vs);
                            // The value was already capped; the KEY and the
                            // no-colon tail were not, so a 200 KB key made a
                            // 200 KB "compact" message (F10). All three now go
                            // through `trimForMessage`.
                            const raw_val = trimForMessage(input[vs..val_end]);
                            const msg = try alloc.print("{s}: '{s}' --> malformed key at line {d}", .{
                                raw_key, raw_val, err_line,
                            });
                            defer alloc.free(msg);
                            try appendJsonStr(&out, alloc, msg);
                            i = val_end;
                        }
                        key_pos = false;
                    }
                } else {
                    // See the annotated entry point: a byte that cannot start
                    // a key, copied out with `key_pos` still true, lands ahead
                    // of the `"$err_trace_…":` that follows it and breaks the
                    // document (W2 re-audit, `json5` F7).
                    if (key_pos and c != '}' and c != ']' and !isWs(c)) {
                        const bad_start = i;
                        const colon = findKeyColon(input, i);
                        const has_colon = colon < input.len and input[colon] == ':';
                        const line = lines.at(input, bad_start);
                        const skip_from = if (has_colon) colon + 1 else bad_start;
                        const val_end = skipValue(input, skip_from);
                        const raw = trimForMessage(input[bad_start..val_end]);
                        err_counter += 1;
                        if (prefix == null) prefix = try diagnosticPrefix(alloc, input, "$err_trace_");
                        const head = try alloc.print("\"{s}{d}\": ", .{ prefix.?, err_counter });
                        defer alloc.free(head);
                        try out.appendSlice(alloc, head);
                        const msg = try alloc.print("'{s}' --> key is not an identifier this module accepts, at line {d}", .{ raw, line });
                        defer alloc.free(msg);
                        try appendJsonStr(&out, alloc, msg);
                        i = val_end;
                        key_pos = false;
                        continue;
                    }
                    try push(&out, alloc, c);
                    i += 1;
                }
            },
        }
    }

    // EOF recovery: auto-close containers the input left open, exactly as
    // `preprocessAnnotated` has always done at its own end.
    //
    // ⛔ This entry point did NOT, and the asymmetry made the two disagree on
    // whether the result parses — the one thing `fuzzPreprocessAnnotated`'s
    // oracle exists to rule out. `preprocess("{a b")` emitted
    // `{"$err_trace_1": "a b --> missing colon after key at line 1"` with no
    // closing brace, so the recovery entry it had just gone to the trouble of
    // building was stranded in a document `std.json` cannot read, while
    // `preprocessAnnotated` on the same input produced valid JSON. `{a b` is
    // this module's OWN audit-F1 crash reproducer, quoted from the test below,
    // and the test only checked that `$err_trace` appears in the output — never
    // that the output parses. The oracle that would have caught it was written
    // during the W2 re-audit (`json5` F2) and had never executed on a single
    // input, because the harness's length draw collapsed to 0.
    //
    // ⛔ ...but ONLY when this run already recovered from something. Closing
    // whatever was open regardless turned a merely TRUNCATED document into a
    // complete one with no trace: `{"servers": [{"host": "a"}` came back as
    // the valid `{"servers": [{"host": "a"}]}`, a config cut off mid-write
    // read as one with fewer entries. The reference JSON5 refuses it, and so
    // does `std.json` now that it is left open.
    // `preprocessAnnotated` applies the same rule, so the two
    // still agree on whether the result parses.
    // End of input is a position too: `std.json`'s UnexpectedEndOfInput
    // points at the output's end, which must not map into a trailing comma
    // the last closer removed (review).
    if (options.source_map) |sm| try sm.record(alloc, out.items.len, input.len);
    if (err_counter > 0) while (nest.items.len > 0) {
        removeTrailingComma(&out);
        try push(&out, alloc, if (nest.items[nest.items.len - 1] == '{') @as(u8, '}') else @as(u8, ']'));
        _ = nest.pop();
    };

    return out.toOwnedSlice(alloc);
}

/// Scan backwards in `out` and remove the last comma if it is only followed
/// by whitespace.  Called just before writing } or ].
///
/// Shrinking items.len directly (without a realloc) is intentional: the
/// capacity stays allocated and will be reused for the closing bracket that
/// follows immediately. The backing memory is not poisoned so this is safe
/// with any allocator.
fn removeTrailingComma(out: *std.ArrayList(u8)) void {
    var j = out.items.len;
    while (j > 0) {
        j -= 1;
        switch (out.items[j]) {
            ' ', '\t', '\n', '\r' => {},
            ',' => {
                // A comma preceded (skipping whitespace) by nothing but an
                // opening bracket or another comma is a LONE or LEADING
                // comma ("[,]", "{,}", "[1,,]"), not a legitimate trailing
                // comma after a real element. Leave it in place so the
                // surrounding structure stays invalid JSON and std.json
                // rejects it downstream, instead of silently eliding it into
                // a valid (and wrong) empty/short container. Found by the
                // json5-tests corpus: arrays/lone-trailing-comma-array.js and
                // objects/lone-trailing-comma-object.txt are must-reject
                // cases the old unconditional strip accepted as `[]`/`{}`.
                var k = j;
                const has_value_before = while (k > 0) {
                    k -= 1;
                    switch (out.items[k]) {
                        ' ', '\t', '\n', '\r' => continue,
                        '{', '[', ',' => break false,
                        else => break true,
                    }
                } else false;
                if (!has_value_before) return;
                out.items.len = j;
                return;
            },
            else => return,
        }
    }
}

/// The most significant hex digits a `0x…` literal may have (leading zeros do
/// not count): 256 digits = 1024 bits, which is already beyond the largest
/// finite `f64` (2^1024 - 1 needs exactly 256). Bigger is refused rather than
/// converted, so the conversion stays a fixed-size stack computation and a
/// hostile 1 MB literal costs nothing.
pub const hex_digits_max = 256;

/// 16^256 = 2^1024 < 10^309, i.e. 35 limbs of nine decimal digits; one spare.
const hex_limbs_max = 36;

/// Byte length of one IdentifierName unit of an unquoted key at `i` (JSON5
/// §3, ECMAScript 5.1 §7.6), or 0: an ASCII letter, `_` or `$` (a digit too
/// when not `start`), a `\uXXXX` escape (kept as is -- it is a JSON escape
/// too), or one non-ASCII code point that is not JSON5 whitespace or a line
/// terminator. Copied into the quoted key unchanged, all three are valid JSON
/// string content.
///
/// Non-ASCII is NOT checked against Unicode ID_Start/ID_Continue (no tables
/// in this module): a superset -- the reference refuses an emoji key, this
/// module quotes it (SPEC Backlog). Until only ASCII was taken,
/// so `{é: 1}`, `{π: 1}`, `{a\u0062: 1}` and keys with ZWNJ/ZWJ or combining
/// marks went into `$err_trace` recovery (the reference JSON5 oracle).
fn identUnitLen(input: []const u8, i: usize, start: bool) usize {
    const c = input[i];
    if (std.ascii.isAlphabetic(c) or c == '_' or c == '$') return 1;
    if (std.ascii.isDigit(c)) return if (start) 0 else 1;
    if (c == '\\') {
        if (i + 6 > input.len or input[i + 1] != 'u') return 0;
        // Strict hex: `parseInt` also took a sign, so `\u+041` passed as an
        // identifier unit (review).
        const cp = hexValue(input, i + 2, 4) orelse return 0;
        if (cp < 0x80) {
            const b: u8 = @intCast(cp);
            const ok = std.ascii.isAlphabetic(b) or b == '_' or b == '$' or (!start and std.ascii.isDigit(b));
            return if (ok) 6 else 0;
        }
        // A surrogate half has no character of its own; JSON5 whitespace
        // and line terminators are never identifier parts.
        if (cp >= 0xD800 and cp <= 0xDFFF) return 0;
        if (cp == 0xA0 or cp == 0xFEFF or cp == 0x1680 or (cp >= 0x2000 and cp <= 0x200A) or
            cp == 0x2028 or cp == 0x2029 or cp == 0x202F or cp == 0x205F or cp == 0x3000) return 0;
        return 6;
    }
    if (c < 0x80) return 0;
    if (json5WsLen(input, i) > 0) return 0;
    const n = std.unicode.utf8ByteSequenceLength(c) catch return 0;
    if (i + n > input.len) return 0;
    _ = std.unicode.utf8Decode(input[i..][0..n]) catch return 0;
    return n;
}

fn isIdentByte(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or c == '_' or c == '$';
}

/// True iff a numeric token that ended at `end` runs on into something that
/// cannot follow a number (`1.2.3`, `0x1.5`, `1abc`). JSON5 forbids an
/// identifier start or digit right after a numeric literal; rewriting the
/// prefix and letting the tail become a SECOND token would join two tokens into
/// a fabricated valid one (`0x1.5` -> `1` + `.5` -> `10.5`), the same failure
/// as a deleted comment gluing `[1/*c*/2]` into `[12]`.
fn numberContinues(input: []const u8, end: usize) bool {
    return end < input.len and (isIdentByte(input[end]) or input[end] == '.');
}

/// Copy a malformed numeric token through verbatim — for `std.json` to reject
/// — extended over the whole junk run after `from`, so no fragment of it is
/// re-scanned as a number of its own. Returns the end index (> `start`).
fn copyMalformedNumber(alloc: std.mem.Allocator, out: *std.ArrayList(u8), input: []const u8, start: usize, from: usize) !usize {
    var e = from;
    while (e < input.len and (isIdentByte(input[e]) or input[e] == '.')) : (e += 1) {}
    try out.appendSlice(alloc, input[start..e]);
    return e;
}

/// `word` (`Infinity` / `NaN`) at `i`, not glued to a longer identifier.
fn wordAt(input: []const u8, i: usize, comptime word: []const u8) bool {
    if (!std.mem.startsWith(u8, input[@min(i, input.len)..], word)) return false;
    return i + word.len >= input.len or !isIdentByte(input[i + word.len]);
}

/// Append `digits` (hex digits, no leading zeros, at most `hex_digits_max`) as
/// an exact decimal integer. Little-endian limbs in base 10^9 on the stack:
/// multiply by 16, add the digit, carry — no allocation, no float rounding.
fn appendHexAsDecimal(alloc: std.mem.Allocator, out: *std.ArrayList(u8), digits: []const u8) !void {
    if (digits.len == 0) return out.append(alloc, '0');
    const base: u64 = 1_000_000_000;
    var limbs: [hex_limbs_max]u32 = undefined;
    limbs[0] = 0;
    var n: usize = 1;
    for (digits) |h| {
        var carry: u64 = std.fmt.charToDigit(h, 16) catch unreachable; // caller scanned isHex
        for (limbs[0..n]) |*l| {
            const v = @as(u64, l.*) * 16 + carry;
            l.* = @intCast(v % base);
            carry = v / base;
        }
        if (carry > 0) {
            limbs[n] = @intCast(carry);
            n += 1;
        }
    }
    var buf: [9]u8 = undefined;
    try out.appendSlice(alloc, std.mem.print(&buf, "{d}", .{limbs[n - 1]}) catch unreachable);
    var k = n - 1;
    while (k > 0) {
        k -= 1;
        try out.appendSlice(alloc, std.mem.print(&buf, "{d:0>9}", .{limbs[k]}) catch unreachable);
    }
}

/// One JSON5 numeric literal starting at `start` (an optional sign, then a
/// digit, `.`, or `Infinity`/`NaN`), rewritten into JSON and appended to
/// `out`. Returns the end index just past the consumed source. Always
/// consumes at least one byte.
///
/// - `+1` -> `1`; `.5` -> `0.5`; `5.` -> `5`; `5.e2` -> `5e2`; `-.5e3` -> `-0.5e3`
///   (the exponent is copied verbatim, so every already-valid number comes out
///   byte-identical).
/// - `0x1A` / `-0xff` / `0X1a` -> the exact decimal integer, any length up to
///   `hex_digits_max` digits (`std.json` reads a big integer as a number
///   string or a float). More than that is `error.HexLiteralTooLarge` when
///   `strict`, else passed through verbatim.
/// - `Infinity` / `NaN` with an optional sign: per `options.non_finite`.
///   `strict` (`preprocess`) makes `.reject` an error; the annotated entry point
///   is not strict and copies the token through.
/// - Anything else that merely looks numeric (`01`, `1.2.3`, `0x`, `1e`) is
///   copied verbatim, whole, for `std.json` to reject; a leading zero is NOT
///   stripped, so `01` stays invalid exactly as in JSON5.
///
/// Called in value position only, and never from inside a string or comment,
/// so `.5` there is untouched by construction.
fn emitNumber(
    alloc: std.mem.Allocator,
    out: *std.ArrayList(u8),
    input: []const u8,
    start: usize,
    options: Options,
    strict: bool,
    lines: *LineCounter,
) !usize {
    var i = start;
    var negative = false;
    if (i < input.len and (input[i] == '+' or input[i] == '-')) {
        negative = input[i] == '-';
        // The `+` is dropped, but it was the only thing between this token
        // and the one before: `1+2` came out `12` and `1.+3` `13` -- two
        // values joined into one, the `[1/*c*/2]` failure again (the
        // reference JSON5 oracle). A space keeps them two, and
        // `std.json` refuses them as the reference does.
        if (input[i] == '+' and out.items.len > 0 and isIdentByte(out.items[out.items.len - 1]) and
            i + 1 < input.len and (std.ascii.isDigit(input[i + 1]) or input[i + 1] == '.'))
            try out.append(alloc, ' ');
        i += 1;
    }

    inline for (.{ "Infinity", "NaN" }) |word| {
        if (wordAt(input, i, word)) {
            const end = i + word.len;
            switch (options.non_finite) {
                .quoted => {
                    try out.append(alloc, '"');
                    if (negative and word[0] == 'I') try out.append(alloc, '-');
                    try out.appendSlice(alloc, word);
                    try out.append(alloc, '"');
                },
                .reject => {
                    if (strict) {
                        if (options.diagnostic) |d| d.* = literalDiagnostic(
                            input,
                            lines,
                            start,
                            end,
                            "non-finite number (Infinity/NaN) is not allowed here",
                            "pass Options{ .non_finite = .quoted } to accept it as a string",
                        );
                        return error.NonFiniteNumber;
                    }
                    try out.appendSlice(alloc, input[start..end]);
                },
            }
            return end;
        }
    }

    // A lone sign, or a stray `I`/`N` that is no non-finite word: one byte
    // through, so the caller always makes progress and what follows is
    // scanned as itself (`-foo` keeps its bare-identifier handling).
    if (i >= input.len or !(std.ascii.isDigit(input[i]) or input[i] == '.')) {
        try out.append(alloc, input[start]);
        return start + 1;
    }

    if (i + 1 < input.len and input[i] == '0' and (input[i + 1] == 'x' or input[i + 1] == 'X')) {
        var j = i + 2;
        while (j < input.len and std.ascii.isHex(input[j])) : (j += 1) {}
        if (j == i + 2 or numberContinues(input, j)) return copyMalformedNumber(alloc, out, input, start, j);
        var z = i + 2;
        while (z < j and input[z] == '0') : (z += 1) {}
        const digits = input[z..j];
        if (digits.len > hex_digits_max) {
            if (!strict) {
                try out.appendSlice(alloc, input[start..j]);
                return j;
            }
            if (options.diagnostic) |d| d.* = literalDiagnostic(
                input,
                lines,
                start,
                j,
                "hexadecimal literal has more than 256 significant digits (beyond any finite f64)",
                "",
            );
            return error.HexLiteralTooLarge;
        }
        if (negative) try out.append(alloc, '-');
        try appendHexAsDecimal(alloc, out, digits);
        return j;
    }

    var j = i;
    while (j < input.len and std.ascii.isDigit(input[j])) : (j += 1) {}
    const int = input[i..j];
    var frac: []const u8 = "";
    if (j < input.len and input[j] == '.') {
        j += 1;
        const f0 = j;
        while (j < input.len and std.ascii.isDigit(input[j])) : (j += 1) {}
        frac = input[f0..j];
    }
    var exp: []const u8 = "";
    if (j < input.len and (input[j] == 'e' or input[j] == 'E')) {
        var k = j + 1;
        if (k < input.len and (input[k] == '+' or input[k] == '-')) k += 1;
        // Only an exponent with at least one digit is part of the number; a
        // bare `e` is a bare identifier and must stay one.
        if (k < input.len and std.ascii.isDigit(input[k])) {
            while (k < input.len and std.ascii.isDigit(input[k])) : (k += 1) {}
            exp = input[j..k];
            j = k;
        }
    }
    // `.` alone, `.e5`: no digit anywhere in the mantissa.
    if ((int.len == 0 and frac.len == 0) or numberContinues(input, j)) {
        return copyMalformedNumber(alloc, out, input, start, j);
    }
    if (negative) try out.append(alloc, '-');
    if (int.len == 0) try out.append(alloc, '0') else try out.appendSlice(alloc, int);
    if (frac.len > 0) {
        try out.append(alloc, '.');
        try out.appendSlice(alloc, frac);
    }
    try out.appendSlice(alloc, exp);
    return j;
}

/// Byte length of the JSON5 whitespace character at `i` that is NOT JSON
/// whitespace, or 0: form feed, vertical tab, NBSP U+00A0, U+1680,
/// U+2000..U+200A, U+2028/U+2029 (also line terminators), U+202F, U+205F,
/// U+3000 (the Unicode Zs spaces) and the BOM U+FEFF. Plain space, tab, CR and
/// LF are not here — `std.json` already accepts them.
fn json5WsLen(input: []const u8, i: usize) usize {
    const c = input[i];
    if (c == 0x0B or c == 0x0C) return 1;
    if (c < 0x80) return 0;
    if (c == 0xC2) return if (i + 1 < input.len and input[i + 1] == 0xA0) 2 else 0;
    if (i + 2 >= input.len) return 0;
    const b1 = input[i + 1];
    const b2 = input[i + 2];
    const hit = switch (c) {
        0xE1 => b1 == 0x9A and b2 == 0x80, // U+1680
        0xE2 => (b1 == 0x80 and ((b2 >= 0x80 and b2 <= 0x8A) or b2 == 0xA8 or b2 == 0xA9 or b2 == 0xAF)) or
            (b1 == 0x81 and b2 == 0x9F), // U+2000..200A, 2028, 2029, 202F, 205F
        0xE3 => b1 == 0x80 and b2 == 0x80, // U+3000
        0xEF => b1 == 0xBB and b2 == 0xBF, // U+FEFF
        else => false,
    };
    return if (hit) 3 else 0;
}

/// U+2028 (LINE SEPARATOR) or U+2029 (PARAGRAPH SEPARATOR) at `i`.
fn isLsPs(input: []const u8, i: usize) bool {
    return i + 2 < input.len and input[i] == 0xE2 and input[i + 1] == 0x80 and (input[i + 2] == 0xA8 or input[i + 2] == 0xA9);
}

/// Byte length of the JSON5 line terminator at `i` (LF, CR, CRLF, U+2028,
/// U+2029), or 0. CRLF is ONE terminator.
fn lineTerminatorLen(input: []const u8, i: usize) usize {
    if (i >= input.len) return 0;
    return switch (input[i]) {
        '\n' => 1,
        '\r' => if (i + 1 < input.len and input[i + 1] == '\n') 2 else 1,
        0xE2 => if (isLsPs(input, i)) 3 else 0,
        else => 0,
    };
}

/// First index at or after `from` that is not JSON5 whitespace: space, tab,
/// CR, LF, and the JSON5-only kinds (U+2028/U+2029 among them).
/// `skipJson5Ws`, also past whole `//` and `/* */` comments: JSON5 §6 lets
/// a comment stand wherever whitespace may, so `{a /* c */: 1}` has its colon
/// after the comment. An unterminated `/*` stops the skip at its start
/// (`atUnterminatedComment`); the key is then emitted as is and the main
/// loop refuses the comment, as it does after a value (`{a: 1} /* x`).
/// Until the key peek stopped at the comment and sent a valid key
/// into `$err_trace` recovery (the reference JSON5 oracle); previously
/// an unterminated comment after a key went there too, recovered instead of
/// refused.
fn skipJson5WsAndComments(input: []const u8, from: usize) usize {
    var j = skipJson5Ws(input, from);
    while (j + 1 < input.len and input[j] == '/') {
        if (input[j + 1] == '/') {
            j += 2;
            while (j < input.len and lineTerminatorLen(input, j) == 0) j += 1;
        } else if (input[j + 1] == '*') {
            const end = std.mem.findPos(u8, input, j + 2, "*/") orelse return j;
            j = end + 2;
        } else break;
        j = skipJson5Ws(input, j);
    }
    return j;
}

/// `skipJson5WsAndComments` stopped at `j` on a `/*`: it stops there only
/// when the comment has no `*/`.
fn atUnterminatedComment(input: []const u8, j: usize) bool {
    return j + 1 < input.len and input[j] == '/' and input[j + 1] == '*';
}

fn skipJson5Ws(input: []const u8, from: usize) usize {
    var j = from;
    while (j < input.len) {
        const c = input[j];
        if (c == ' ' or c == '\t' or c == '\n' or c == '\r') {
            j += 1;
            continue;
        }
        const w = json5WsLen(input, j);
        if (w == 0) break;
        j += w;
    }
    return j;
}

/// Append one content byte of a JSON5 string to the JSON output. A JSON5
/// string may hold any source character except its own quote, `\` and a line
/// terminator (JSON5 §5 Strings: `JSON5DoubleStringCharacter` /
/// `JSON5SingleStringCharacter`), so a raw TAB or U+0001 is valid content;
/// JSON requires every U+0000..U+001F to be escaped (RFC 8259 §7) and
/// `std.json` refuses them raw. LF and CR pass through raw: inside a string
/// they are not content but an unterminated string, which must stay a
/// rejection (the callers' line-continuation and recovery logic handles them).
fn appendStringByte(out: *std.ArrayList(u8), alloc: std.mem.Allocator, b: u8) !void {
    if (b >= 0x20 or b == '\n' or b == '\r') return push(out, alloc, b);
    switch (b) {
        '\t' => try out.appendSlice(alloc, "\\t"),
        0x08 => try out.appendSlice(alloc, "\\b"),
        0x0C => try out.appendSlice(alloc, "\\f"),
        else => {
            var buf: [6]u8 = undefined;
            try out.appendSlice(alloc, std.mem.print(&buf, "\\u{x:0>4}", .{b}) catch unreachable);
        },
    }
}

/// Append the JSON form of the JSON5 escape whose character is `input[at]`
/// (the byte after `\`; never a line terminator: the callers remove those as
/// line continuations first) and return how many bytes of `input` it used.
/// JSON5 §5 takes ECMAScript 5.1's escapes (§7.8.4), a superset of JSON's:
///  - `\b \f \n \r \t \" \\ \/` and `\uXXXX` are JSON already;
///  - `\v` is U+000B, `\0` (no digit after it) U+0000, `\xHH` U+00HH -- written
///    as `\u` escapes; `\'` is `'`;
///  - any other character after `\` is a NonEscapeCharacter: the character
///    itself (`\q` is `q`, `\é` is `é`, `\` + TAB a TAB, written as
///    `appendStringByte` writes it);
///  - `\1`..`\9`, `\0` before a digit and a `\x` without two hex digits are
///    not escapes in JSON5: they are copied as they were, and `std.json`
///    refuses them, as the reference does.
/// Until everything but a control character was copied as the two
/// bytes it was, so `\v`, `\0`, `\x41`, `\q`, `\é` and, in a double-quoted
/// string, `\'` made `std.json` refuse a valid document (the reference JSON5
/// oracle, `ref_oracle_test.zig`).
fn appendEscape(out: *std.ArrayList(u8), alloc: std.mem.Allocator, input: []const u8, at: usize) !usize {
    const esc = input[at];
    switch (esc) {
        'b', 'f', 'n', 'r', 't', '"', '\\', '/', 'u', '1'...'9' => {
            try out.append(alloc, '\\');
            try out.append(alloc, esc);
        },
        'v' => try out.appendSlice(alloc, "\\u000b"),
        '\'' => try out.append(alloc, '\''),
        '0' => if (at + 1 < input.len and std.ascii.isDigit(input[at + 1]))
            try out.appendSlice(alloc, "\\0")
        else
            try out.appendSlice(alloc, "\\u0000"),
        'x' => {
            if (at + 2 < input.len and std.ascii.isHex(input[at + 1]) and std.ascii.isHex(input[at + 2])) {
                try out.appendSlice(alloc, "\\u00");
                try out.append(alloc, std.ascii.toLower(input[at + 1]));
                try out.append(alloc, std.ascii.toLower(input[at + 2]));
                return 3;
            }
            try out.appendSlice(alloc, "\\x");
        },
        else => try appendStringByte(out, alloc, esc),
    }
    return 1;
}

/// The `:` that terminates a malformed key, starting the search at `from`.
/// Stops at the next `,` / `}` / `]` rather than running to end of input, and
/// steps over string literals (honouring `\\` escapes) so a colon or a comma
/// inside one cannot be mistaken for structure. Returns an index at which
/// `input[i] == ':'`, or an index that is not a colon when there is none.
/// Trim a raw source fragment for use inside a diagnostic message, and cap
/// it. The value was already capped at 30 characters "so the error message
/// stays compact in the GUI"; the raw key and the no-colon tail were not, so a
/// 200 KB key produced a 200 KB "compact" message
/// (W2 re-audit, `json5` F10).
pub const message_fragment_max = 30;

fn trimForMessage(raw: []const u8) []const u8 {
    const t = std.mem.trim(u8, raw, " \t\r\n");
    if (t.len <= message_fragment_max) return t;
    // Never inside a UTF-8 sequence: half a character in a message is
    // invalid UTF-8, which `std.json` refuses (review).
    var end: usize = message_fragment_max;
    while (end > 0 and t[end] & 0xC0 == 0x80) end -= 1;
    return t[0..end];
}

/// A diagnostic key prefix that provably does not occur in `input`.
///
/// Diagnostics are injected as ordinary object keys with fixed, predictable
/// names and a counter that starts at 1, and the input was never consulted.
/// Under `.use_last` — JS `JSON.parse` semantics, and what this module's own
/// corpus harness uses — a colliding key in the INPUT wins over the injected
/// one, so `{x y: 1, "$err_trace_1": "all fine"}` reported "all fine" and hid
/// the real error; under `std.json`'s default the same input turns any
/// recovered error into `error.DuplicateField`. Either way the caller is
/// misled (W2 re-audit, `json5` F9).
///
/// The guarantee is by construction, not by hope: an injected key is `base`,
/// k underscores, then a decimal counter, so it can only collide with an
/// input that holds `base` + exactly k underscores + a digit. Use the smallest
/// k no such run has. Runs that follow distinct occurrences of `base` (which
/// starts with `$`) are disjoint, so the k values present up to K cost the
/// input at least K²/2 bytes: k ≤ √(2·len), and the prefix copied into every
/// recovered entry stays small whatever the input holds. (It used to be one
/// more than the LONGEST run, so a single 500 KB run of `_` made every
/// diagnostic key 500 KB -- quadratic output; no-panic sweep, J-1.)
/// Absent from the input entirely, the base is used unchanged.
fn diagnosticPrefix(alloc: std.mem.Allocator, input: []const u8, comptime base: []const u8) ![]u8 {
    const bound = std.math.sqrt(2 * input.len) + 2;
    const taken = try alloc.alloc(bool, bound);
    defer alloc.free(taken);
    @memset(taken, false);
    var at: usize = 0;
    while (std.mem.findPos(u8, input, at, base)) |found| : (at = found + 1) {
        var k: usize = found + base.len;
        while (k < input.len and input[k] == '_') : (k += 1) {}
        const run = k - (found + base.len);
        if (run < bound and k < input.len and std.ascii.isDigit(input[k])) taken[run] = true;
    }
    const extra = std.mem.findScalar(bool, taken, false).?; // bound > √(2·len) + 1
    const out = try alloc.alloc(u8, base.len + extra);
    @memcpy(out[0..base.len], base);
    @memset(out[base.len..], '_');
    return out;
}

fn findKeyColon(input: []const u8, from: usize) usize {
    var colon = from;
    while (colon < input.len) : (colon += 1) {
        const ch = input[colon];
        if (ch == ':') break;
        if (ch == ',' or ch == '}' or ch == ']') break;
        if (ch == '"' or ch == '\'') {
            const qc = ch;
            colon += 1;
            while (colon < input.len) : (colon += 1) {
                if (input[colon] == '\\' and colon + 1 < input.len) {
                    colon += 1;
                    continue;
                }
                if (input[colon] == qc) break;
            }
        }
    }
    return colon;
}

/// Test-only: total bytes any line lookup has walked. The complexity claim in
/// `LineCounter`'s doc is asserted against this rather than against a clock —
/// a wall-clock ratio in the Debug lane is drowned by allocator noise, and a
/// timing test that cannot tell the fixed code from the broken code is not a
/// test (W2 re-audit, `json5` F3).
var line_scan_bytes: usize = 0;

fn lineOf(input: []const u8, pos: usize) usize {
    const end = @min(pos, input.len);
    if (@import("builtin").is_test) line_scan_bytes += end;
    var line: usize = 1;
    for (0..end) |k| {
        if (endsLine(input, k)) line += 1;
    }
    return line;
}

/// `error.NestingTooDeep` for the bracket at `input[at]`, with its position.
fn tooDeep(diagnostic: ?*Diagnostic, input: []const u8, at: usize, lines: *LineCounter) error{NestingTooDeep} {
    if (diagnostic) |d| d.* = literalDiagnostic(
        input,
        lines,
        at,
        at + 1,
        "containers are nested deeper than the allowed maximum",
        "raise ParseOptions.max_depth (or Options.max_depth), or null for no limit",
    );
    return error.NestingTooDeep;
}

/// The `Diagnostic` for a refused literal at `input[start..end]`.
fn literalDiagnostic(
    input: []const u8,
    lines: *LineCounter,
    start: usize,
    end: usize,
    message: []const u8,
    hint: []const u8,
) Diagnostic {
    var line_start = start;
    while (line_start > 0 and !endsLine(input, line_start - 1)) line_start -= 1;
    return .{
        .line = lines.at(input, start),
        .col = start - line_start + 1,
        .offset = start,
        .len = end - start,
        .message = message,
        .hint = hint,
    };
}

/// A forward-only line counter for the recovery paths.
///
/// `lineOf` rescans from byte 0, and both entry points call it once per
/// recovered error, so *n* errors cost O(n²): 1 MB of `{a b,a b,…}` took two
/// minutes where a well-formed file of the same size took 11 ms. The call
/// sites are monotonically increasing, so remembering where the last one
/// stopped makes the whole walk linear; a backwards query (there are none
/// today) still gets the right answer, just at the old price
/// (W2 re-audit, `json5` F3).
const LineCounter = struct {
    pos: usize = 0,
    line: usize = 1,

    fn at(self: *LineCounter, input: []const u8, pos: usize) usize {
        const p = @min(pos, input.len);
        if (p < self.pos) return lineOf(input, p);
        if (@import("builtin").is_test) line_scan_bytes += p - self.pos;
        for (self.pos..p) |k| {
            if (endsLine(input, k)) self.line += 1;
        }
        self.pos = p;
        return self.line;
    }
};

/// Skip one JSON5 value starting at `start`. Returns the index of the first
/// delimiter character after the value (`,` `}` `]`) without consuming it.
///
/// Used only during error recovery: when a malformed key is detected we need
/// to skip its associated value so that the remaining sibling keys can still
/// be parsed. The function is intentionally lenient — it doesn't validate the
/// value, just finds its end boundary. Nested objects/arrays are tracked via
/// `depth` so that a comma inside `{a: {b: 1, c: 2}}` doesn't stop too early.
fn skipValue(input: []const u8, start: usize) usize {
    var i = start;
    var depth: usize = 0;
    // The quote that OPENED the current string, not merely "in a string".
    // Treating `'` and `"` as interchangeable meant an apostrophe inside a
    // double-quoted value closed it and the next `"` re-opened one, so the
    // scan ran past every delimiter to EOF: `{a b: "don't", c: 2, d: 3}` lost
    // the keys `c` and `d` into a diagnostic string. An apostrophe in English
    // prose is the trigger (W2 re-audit, `json5` F5).
    var quote: ?u8 = null;
    while (i < input.len) : (i += 1) {
        const ch = input[i];
        if (quote) |q| {
            if (ch == '\\') {
                i += 1;
                continue;
            }
            if (ch == q) quote = null;
        } else switch (ch) {
            '"', '\'' => quote = ch,
            '{', '[' => depth += 1,
            '}', ']' => {
                if (depth == 0) return i;
                depth -= 1;
            },
            ',' => if (depth == 0) return i,
            else => {},
        }
    }
    // Clamp: a trailing backslash inside a string advances `i` TWICE -- once
    // here for the escaped byte and once more by the loop's `: (i += 1)`,
    // which `continue` also runs -- so `i` can leave the loop at `len + 1`.
    // Every caller slices `input[..this]`, so returning it read out of bounds
    // (found by the fuzzer on `{a"\`, and the guard's own comment claimed
    // "we never slice past the buffer"). The contract is an index INTO input.
    return @min(i, input.len);
}

test "skipValue never returns an index past the end of the input" {
    // Regression, found by the fuzzer as four separate out-of-bounds panics in
    // `preprocess` and `preprocessAnnotated`, all with the same signature:
    // index == len + 1. A trailing backslash inside a string advanced `i`
    // twice -- once for the escaped byte, once by the loop's `: (i += 1)`,
    // which `continue` also runs -- and every caller slices `input[..this]`.
    //
    // Asserted on the CONTRACT rather than on one caller, because the callers
    // are five separate slice sites and a per-caller clamp would have to be
    // right five times.
    const cases = [_][]const u8{
        "\\",
        "\"\\",
        "{a\"\\",
        "[\'\\",
        "{a: \"x\\",
    };
    for (cases) |c| {
        try std.testing.expect(skipValue(c, 0) <= c.len);
        try std.testing.expect(skipValue(c, c.len) <= c.len);
    }
}

/// Append `s` as a JSON-escaped double-quoted string to `out`. Every control byte is
/// escaped (a raw one made the "recovered" document invalid JSON, review); bytes
/// >= 0x80 are copied as they are (the message is built from the source text).
fn appendJsonStr(out: *std.ArrayList(u8), alloc: std.mem.Allocator, s: []const u8) !void {
    var aw: std.Io.Writer.Allocating = .fromArrayList(alloc, out);
    defer out.* = aw.toArrayList();
    jsontext.writeString(&aw.writer, s, .{ .invalid_utf8 = .verbatim, .short_escapes = .tnr }) catch |e| switch (e) {
        error.WriteFailed => return error.OutOfMemory,
        error.InvalidUtf8 => unreachable, // only `.reject` returns it
    };
}

// ── annotated variant: silently strips comments, injects $err_<N> markers ─

pub const AnnotatedResult = struct {
    out: []u8,
    next_id: usize, // first unused id; the caller continues numbering from here
};

fn isWs(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r';
}

/// `out.append` with the capacity check inlined: `preprocessWithOptions`
/// reserves the output up front, so the call to the growth path is the rare
/// case rather than one per emitted byte.
inline fn push(out: *std.ArrayList(u8), alloc: std.mem.Allocator, c: u8) !void {
    if (out.items.len < out.capacity) return out.appendAssumeCapacity(c);
    return out.append(alloc, c);
}

/// `out.appendSlice`, likewise with the capacity check inlined.
inline fn pushSlice(out: *std.ArrayList(u8), alloc: std.mem.Allocator, b: []const u8) !void {
    if (out.capacity - out.items.len >= b.len) return out.appendSliceAssumeCapacity(b);
    return out.appendSlice(alloc, b);
}

/// Length of the prefix of a string body `s` that `appendStringByte` would
/// copy unchanged and that ends nothing: no `quote`, no `"` (a single-quoted
/// body escapes it), no `\` and no control byte. 32-byte vector compares,
/// scalar tail (csvstream `findAny` idiom).
fn plainRunLen(s: []const u8, comptime quote: u8) usize {
    const lanes = 32;
    const V = @Vector(lanes, u8);
    var i: usize = 0;
    while (i + lanes <= s.len) : (i += lanes) {
        const v: V = s[i..][0..lanes].*;
        var bits: u32 = @bitCast(v < @as(V, @splat(0x20)));
        bits |= @as(u32, @bitCast(v == @as(V, @splat('"'))));
        bits |= @as(u32, @bitCast(v == @as(V, @splat('\\'))));
        if (quote != '"') bits |= @as(u32, @bitCast(v == @as(V, @splat(quote))));
        if (bits != 0) return i + @ctz(bits);
    }
    while (i < s.len) : (i += 1) {
        const b = s[i];
        if (b < 0x20 or b == '"' or b == '\\' or b == quote) return i;
    }
    return i;
}

fn whitespaceKind(slice: []const u8) []const u8 {
    var has_nl = false;
    var has_tab = false;
    for (slice) |ch| {
        if (ch == '\n' or ch == '\r') has_nl = true;
        if (ch == '\t') has_tab = true;
    }
    if (has_nl) return "newline";
    if (has_tab) return "tab";
    return "whitespace";
}

/// True iff the next entry appended to `out` needs a leading comma — i.e.
/// `out` ends with a value rather than with `{`, `[`, `,`, or `:` (after
/// trailing whitespace).
fn needsLeadingComma(out: []const u8) bool {
    var k = out.len;
    while (k > 0) {
        k -= 1;
        const ch = out[k];
        if (ch == ' ' or ch == '\t' or ch == '\n' or ch == '\r') continue;
        if (ch == '{' or ch == '[' or ch == ',' or ch == ':') return false;
        return true;
    }
    return false;
}

/// Errors discovered after a value has already been emitted (unterminated
/// strings, invalid bare-identifier literals). Flushed as `, "$err_<N>": "..."`
/// sibling entries before the next `,` or `}` in the parent object. Only
/// produced when nest top is `{`; elsewhere nothing is recovered (the document stays refused).
fn flushValueErrs(
    out: *std.ArrayList(u8),
    alloc: std.mem.Allocator,
    errs: *std.ArrayList([]u8),
    counter: *usize,
    prefix: []const u8,
) !void {
    // Each message leaves the list as it is freed: freeing them all and
    // clearing only at the end left the freed ones listed when an allocation
    // failed part-way, and the caller's cleanup freed them a second time
    // (review).
    while (errs.items.len > 0) {
        const msg = errs.items[0];
        try out.appendSlice(alloc, ", ");
        counter.* += 1;
        const head = try alloc.print("\"{s}{d}\": ", .{ prefix, counter.* });
        defer alloc.free(head);
        try out.appendSlice(alloc, head);
        try appendJsonStr(out, alloc, msg);
        alloc.free(msg);
        _ = errs.orderedRemove(0);
    }
}

fn dropValueErrs(alloc: std.mem.Allocator, errs: *std.ArrayList([]u8)) void {
    for (errs.items) |m| alloc.free(m);
    errs.clearRetainingCapacity();
}

fn isInObject(nest: []const u8) bool {
    return nest.len > 0 and nest[nest.len - 1] == '{';
}

/// Like preprocess, but emits recovered syntax errors as `$err_<N>` entries.
/// Comments are stripped silently. The result is valid JSON with any
/// recovered-error diagnostics surfaced as sibling `$err_<N>` string entries.
///
/// AUDIT-OK: this is the most intricate state machine in the module — many
/// interacting recovery branches (unterminated string, missing colon, missing
/// comma, invalid literal, EOF auto-close). Not a bug, but a prime regression
/// site: gate any change here behind the existing recovery unit tests, not
/// just the happy path.
pub fn preprocessAnnotated(alloc: std.mem.Allocator, input: []const u8) !AnnotatedResult {
    return preprocessAnnotatedWithOptions(alloc, input, .{});
}

/// `preprocessAnnotated` with `Options`. Only `non_finite` matters here:
/// this entry point never fails on the input, so under `.reject` a non-finite
/// number is passed through verbatim (`std.json` then rejects it — recovery
/// must not change whether the document parses) and `diagnostic` stays untouched.
pub fn preprocessAnnotatedWithOptions(alloc: std.mem.Allocator, input: []const u8, options: Options) !AnnotatedResult {
    const prefix = try diagnosticPrefix(alloc, input, "$err_");
    defer alloc.free(prefix);
    var lines: LineCounter = .{};
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    var nest: std.ArrayList(u8) = .empty;
    defer nest.deinit(alloc);
    // pending_value_errs accumulates error strings discovered while emitting a
    // value (unterminated strings, invalid bare literals). They cannot be
    // flushed immediately because they must appear as sibling entries *after*
    // the value they describe — the JSON key has already been emitted. They are
    // flushed at the next ',' or '}' boundary. Inside an array there is no
    // sibling key for one, so nothing is recovered there and nothing queued.
    var pending_value_errs: std.ArrayList([]u8) = .empty;
    defer {
        for (pending_value_errs.items) |m| alloc.free(m);
        pending_value_errs.deinit(alloc);
    }
    // counter is the shared $err_<N> sequence. It is returned as next_id so
    // the caller can continue numbering without collisions.
    var counter: usize = 0;
    var key_pos = false;
    var i: usize = 0;

    while (i < input.len) {
        const c = input[i];

        // ── double-quoted string ─────────────────────────────────────────
        if (c == '"') {
            key_pos = false;
            const str_start = i;
            try out.append(alloc, c);
            i += 1;
            var closed = false;
            while (i < input.len) {
                const sc = input[i];
                if (sc == '\n' or sc == '\r') {
                    // Recovery needs somewhere to put its diagnostic, and a
                    // `$err_<N>` can only be a sibling key inside an object.
                    // Outside one this branch closed the string, dropped the
                    // rest, and reported NOTHING: the must-reject fixture
                    // `"foo\nbar"` became the document `"foo"`, valid and
                    // silently truncated, while `preprocess` rejected it.
                    // With nowhere to report, the honest move is not to
                    // recover (W2 re-audit, `json5` F2).
                    if (!isInObject(nest.items)) {
                        try out.append(alloc, sc);
                        i += 1;
                        continue;
                    }
                    try out.append(alloc, '"');
                    closed = true;
                    const msg = try alloc.print("unterminated string at line {d}", .{lines.at(input, str_start)});
                    pending_value_errs.append(alloc, msg) catch |e| {
                        alloc.free(msg); // not queued: nobody else frees it
                        return e;
                    };
                    i = skipValue(input, i);
                    break;
                }
                if (sc == '\\' and i + 1 < input.len) {
                    const lt = lineTerminatorLen(input, i + 1);
                    if (lt > 0) { // line continuation: see `preprocessWithOptions`
                        i += 1 + lt;
                        continue;
                    }
                }
                i += 1;
                if (sc == '\\' and i < input.len) {
                    i += try appendEscape(&out, alloc, input, i);
                } else {
                    try appendStringByte(&out, alloc, sc);
                }
                if (sc == '"') {
                    closed = true;
                    break;
                }
            }
            if (!closed) {
                // ⛔ The closing quote used to be appended UNCONDITIONALLY, and
                // the `isInObject` guard only covered the diagnostic. Outside an
                // object that turned a must-reject document into a valid one
                // with nothing recorded: `"unterminated` came out as
                // `"unterminated"`, which `std.json` accepts, while `preprocess`
                // on the same input rejects — the two entry points disagreeing
                // on whether the document parses, which is the one thing
                // `fuzzPreprocessAnnotated`'s oracle exists to rule out.
                //
                // This is the identical shape as the newline branch above, and
                // the identical reasoning: with nowhere to put the diagnostic,
                // the honest move is not to recover (W2 re-audit,
                // `json5` F2 — applied there and missed here; found
                // by the first corpus that ever reached this harness).
                if (!isInObject(nest.items)) continue;
                try out.append(alloc, '"');
                const msg = try alloc.print("unterminated string at end of input (line {d})", .{lines.at(input, str_start)});
                pending_value_errs.append(alloc, msg) catch |e| {
                    alloc.free(msg); // not queued: nobody else frees it
                    return e;
                };
            }
            continue;
        }

        // ── single-quoted string ─────────────────────────────────────────
        if (c == '\'') {
            key_pos = false;
            const str_start = i;
            try out.append(alloc, '"');
            i += 1;
            var closed = false;
            while (i < input.len) {
                const sc = input[i];
                if (sc == '\n' or sc == '\r') {
                    // Not recovered outside an object, as in the double-quoted
                    // branch above. ⛔ This branch closed the string anyway and
                    // only guarded the diagnostic, so `'a\nb'` at the top level
                    // or in an array came out VALID with nothing reported --
                    // the reference json5 refuses it (`ref_oracle_test.zig`,
                    // annotated half).
                    if (!isInObject(nest.items)) {
                        try out.append(alloc, sc);
                        i += 1;
                        continue;
                    }
                    try out.append(alloc, '"');
                    closed = true;
                    const msg = try alloc.print("unterminated string at line {d}", .{lines.at(input, str_start)});
                    pending_value_errs.append(alloc, msg) catch |e| {
                        alloc.free(msg); // not queued: nobody else frees it
                        return e;
                    };
                    i = skipValue(input, i);
                    break;
                }
                i += 1;
                if (sc == '\\' and i < input.len) {
                    const lt = lineTerminatorLen(input, i);
                    if (lt > 0) { // line continuation: see `preprocessWithOptions`
                        i += lt;
                        continue;
                    }
                    i += try appendEscape(&out, alloc, input, i);
                } else if (sc == '"') {
                    try out.appendSlice(alloc, "\\\"");
                } else if (sc == '\'') {
                    closed = true;
                    try out.append(alloc, '"');
                    break;
                } else {
                    try appendStringByte(&out, alloc, sc);
                }
            }
            if (!closed) {
                // ⛔ The closing quote used to be appended UNCONDITIONALLY, and
                // the `isInObject` guard only covered the diagnostic. Outside an
                // object that turned a must-reject document into a valid one
                // with nothing recorded: `"unterminated` came out as
                // `"unterminated"`, which `std.json` accepts, while `preprocess`
                // on the same input rejects — the two entry points disagreeing
                // on whether the document parses, which is the one thing
                // `fuzzPreprocessAnnotated`'s oracle exists to rule out.
                //
                // This is the identical shape as the newline branch above, and
                // the identical reasoning: with nowhere to put the diagnostic,
                // the honest move is not to recover (W2 re-audit,
                // `json5` F2 — applied there and missed here; found
                // by the first corpus that ever reached this harness).
                if (!isInObject(nest.items)) continue;
                try out.append(alloc, '"');
                const msg = try alloc.print("unterminated string at end of input (line {d})", .{lines.at(input, str_start)});
                pending_value_errs.append(alloc, msg) catch |e| {
                    alloc.free(msg); // not queued: nobody else frees it
                    return e;
                };
            }
            continue;
        }

        // ── comments → strip silently ─────────────────────────────────────
        if (c == '/' and i + 1 < input.len) {
            if (input[i + 1] == '/') {
                i += 2;
                // See preprocess()'s identical fix: bare '\r' is also a line
                // terminator (old Mac-style line endings), not just '\n'.
                while (i < input.len and input[i] != '\n' and input[i] != '\r' and !isLsPs(input, i)) i += 1;
                continue;
            }
            if (input[i + 1] == '*') {
                const comment_start = i;
                var closed = false;
                i += 2;
                while (i + 1 < input.len) {
                    if (input[i] == '*' and input[i + 1] == '/') {
                        i += 2;
                        closed = true;
                        break;
                    }
                    i += 1;
                }
                if (!closed) {
                    // `preprocess` got this fix from the corpus; this entry
                    // point never did, and it had a second bug on top: the
                    // inner loop exits at `input.len - 1`, so the comment's
                    // LAST BYTE was reprocessed as ordinary input —
                    // `{a: 1 /*cZ` came out as `{"a": 1 "Z", "$err_1": …}`,
                    // and `[1,2/* junk]` had the `]` inside the comment close
                    // the array and parse clean. Copy the unterminated
                    // comment through so `std.json` rejects it, the way the
                    // must-reject fixture expects
                    // (W2 re-audit, `json5` F8).
                    try out.appendSlice(alloc, input[comment_start..input.len]);
                    i = input.len;
                    continue;
                }
                // A comment is a token SEPARATOR, not nothing: deleting its
                // bytes made the tokens on either side adjacent, so
                // `[1/*c*/2]` became `[12]` — a must-reject input turned into
                // a valid document with a fabricated value, which is worse
                // than a rejection (W2 re-audit, `json5` F6).
                try out.append(alloc, ' ');
                continue;
            }
        }

        // ── JSON5-only whitespace → one plain space (see `preprocessWithOptions`)
        if (c == 0x0B or c == 0x0C or c >= 0x80) {
            const wl = json5WsLen(input, i);
            if (wl > 0) {
                try out.append(alloc, ' ');
                i += wl;
                continue;
            }
        }

        // ── structural tokens ────────────────────────────────────────────
        switch (c) {
            '{' => {
                try nest.append(alloc, '{');
                key_pos = true;
                try out.append(alloc, c);
                i += 1;
            },
            '}' => {
                try flushValueErrs(&out, alloc, &pending_value_errs, &counter, prefix);
                _ = nest.pop();
                key_pos = false;
                removeTrailingComma(&out);
                try out.append(alloc, c);
                i += 1;
            },
            '[' => {
                try nest.append(alloc, '[');
                key_pos = false;
                try out.append(alloc, c);
                i += 1;
            },
            ']' => {
                dropValueErrs(alloc, &pending_value_errs);
                _ = nest.pop();
                key_pos = false;
                removeTrailingComma(&out);
                try out.append(alloc, c);
                i += 1;
            },
            ':' => {
                key_pos = false;
                try out.append(alloc, c);
                i += 1;
            },
            ',' => {
                try flushValueErrs(&out, alloc, &pending_value_errs, &counter, prefix);
                key_pos = nest.items.len > 0 and nest.items[nest.items.len - 1] == '{';
                try out.append(alloc, c);
                i += 1;
            },
            else => {
                if (key_pos and identUnitLen(input, i, true) > 0) {
                    const key_start = i;
                    while (i < input.len) {
                        // ASCII letters, digits, `_`, `$` after the first
                        // unit: what `identUnitLen` answers 1 for, without
                        // the call.
                        if (i != key_start and isIdentByte(input[i])) {
                            i += 1;
                            continue;
                        }
                        const n = identUnitLen(input, i, i == key_start);
                        if (n == 0) break;
                        i += n;
                    }
                    // Peek past ALL whitespace incl. \n/\r — catches keys
                    // split by a newline (`file_type_o\n  ut: ...`).
                    const j = skipJson5WsAndComments(input, i);
                    if (j >= input.len or input[j] == ':' or atUnterminatedComment(input, j)) {
                        try out.append(alloc, '"');
                        try out.appendSlice(alloc, input[key_start..i]);
                        try out.append(alloc, '"');
                        key_pos = false;
                    } else {
                        const colon = findKeyColon(input, j);
                        const has_colon = colon < input.len and input[colon] == ':';
                        const err_line = lines.at(input, key_start);
                        counter += 1;
                        const head = try alloc.print("\"{s}{d}\": ", .{ prefix, counter });
                        defer alloc.free(head);
                        try out.appendSlice(alloc, head);
                        if (!has_colon) {
                            // Missing colon: skip up to next ',' or '}' so we
                            // don't lose subsequent keys in this object.
                            const skip_end = skipValue(input, j);
                            const after_full = std.mem.trim(u8, input[j..skip_end], " \t\r\n");
                            const after = trimForMessage(after_full);
                            const msg = try alloc.print("{s} {s} --> missing colon after key at line {d}", .{
                                trimForMessage(input[key_start..i]), after, err_line,
                            });
                            defer alloc.free(msg);
                            try appendJsonStr(&out, alloc, msg);
                            i = skip_end;
                        } else {
                            const raw_key = trimForMessage(input[key_start..colon]);
                            var vs = colon + 1;
                            while (vs < input.len and (input[vs] == ' ' or input[vs] == '\t')) : (vs += 1) {}
                            const val_end = skipValue(input, vs);
                            const raw_val = trimForMessage(input[vs..val_end]);
                            const ws_kind = whitespaceKind(input[i..colon]);
                            const msg = try alloc.print("{s}: '{s}' --> malformed key ({s} in key) at line {d}", .{
                                raw_key, raw_val, ws_kind, err_line,
                            });
                            defer alloc.free(msg);
                            try appendJsonStr(&out, alloc, msg);
                            i = val_end;
                        }
                        key_pos = false;
                    }
                } else if (!key_pos and (std.ascii.isDigit(c) or c == '+' or c == '-' or c == '.')) {
                    // A NUMERIC LITERAL is one token. Without this branch the
                    // scanner copied the digits through byte by byte and then
                    // met the `e` of an exponent in value position, where the
                    // bare-identifier branch below claimed it: `{"a": 1e10}`
                    // — plain RFC 8259 JSON, not even a JSON5 extension —
                    // came out as `{"a": 1"e10", "$err_1": …}`, which is not
                    // valid JSON at all. Eight must-parse fixtures already
                    // vendored in this repo exercise it, and none of them ran
                    // against this entry point
                    // (W2 re-audit, `json5` F1).
                    //
                    // The literal is also REWRITTEN here (hex, `.5`, `5.`, `+1`,
                    // signed non-finite) by the same helper `preprocess` uses, so
                    // the two entry points cannot disagree on a number.
                    i = try emitNumber(alloc, &out, input, i, options, false, &lines);
                } else if (!key_pos and std.ascii.isAlphabetic(c)) {
                    // Bare identifier in value position. Two cases:
                    //   (a) Followed by ':' inside an object → the comma between the
                    //       previous entry and this one was omitted. Recovery: emit a
                    //       synthetic $err_<N> describing the problem, then emit the
                    //       identifier as the next key name so parsing continues.
                    //   (b) Otherwise → invalid literal (not true/false/null). Wrap it
                    //       as a string so the JSON stays valid, and queue a pending
                    //       value error that will be emitted as a sibling $err_<N> at
                    //       the next comma or closing brace. true/false/null are valid
                    //       JSON keywords and pass through without an error.
                    const start = i;
                    var jp: usize = i;
                    while (jp < input.len) {
                        const kc = input[jp];
                        if (!std.ascii.isAlphanumeric(kc) and kc != '_') break;
                        jp += 1;
                    }
                    const ident = input[start..jp];

                    var p = jp;
                    while (p < input.len and isWs(input[p])) : (p += 1) {}
                    const looks_like_key = p < input.len and input[p] == ':' and isInObject(nest.items);

                    if (looks_like_key) {
                        // Case (a): flush any pending errors first so they are
                        // associated with the previous value, then inject the separator.
                        try flushValueErrs(&out, alloc, &pending_value_errs, &counter, prefix);
                        if (needsLeadingComma(out.items)) try out.appendSlice(alloc, ", ");
                        const err_line = lines.at(input, start);
                        const msg = try alloc.print("missing comma before '{s}' at line {d}", .{ ident, err_line });
                        defer alloc.free(msg);
                        counter += 1;
                        const head = try alloc.print("\"{s}{d}\": ", .{ prefix, counter });
                        defer alloc.free(head);
                        try out.appendSlice(alloc, head);
                        try appendJsonStr(&out, alloc, msg);
                        try out.appendSlice(alloc, ", \"");
                        try out.appendSlice(alloc, ident);
                        try out.append(alloc, '"');
                        i = jp;
                        key_pos = false;
                    } else {
                        // Case (b): pass JSON keywords through; wrap anything else.
                        i = jp;
                        if (options.non_finite == .quoted and
                            (std.mem.eql(u8, ident, "Infinity") or std.mem.eql(u8, ident, "NaN")))
                        {
                            try out.append(alloc, '"');
                            try out.appendSlice(alloc, ident);
                            try out.append(alloc, '"');
                        } else if (std.mem.eql(u8, ident, "true") or
                            std.mem.eql(u8, ident, "false") or
                            std.mem.eql(u8, ident, "null") or
                            // `Infinity`/`NaN` are JSON5 NUMBERS. Under the
                            // default `.reject` they are passed through for
                            // `std.json` to refuse. Wrapping them in quotes
                            // there fabricated the string "Infinity" where a
                            // number belonged, and made a document parse that
                            // `preprocess` rejects (W2 re-audit,
                            // `json5` F2). Under the explicit opt-in
                            // `.quoted` (above) the string IS the contract.
                            std.mem.eql(u8, ident, "Infinity") or
                            std.mem.eql(u8, ident, "NaN"))
                        {
                            try out.appendSlice(alloc, ident);
                        } else if (!isInObject(nest.items)) {
                            // Nowhere to report it, so not recovered: the word
                            // goes out bare and `std.json` refuses it. ⛔ It was
                            // wrapped as a string here too, so `nul` became the
                            // valid document `"nul"` and `[tru]` the array
                            // `["tru"]`, with no `$err` anywhere -- the reference
                            // json5 refuses both (`ref_oracle_test.zig`, annotated
                            // half).
                            try out.appendSlice(alloc, ident);
                        } else {
                            // Wrap the bare word as a string so the output is valid JSON,
                            // then queue an error to be emitted as a sibling entry.
                            try out.append(alloc, '"');
                            try out.appendSlice(alloc, ident);
                            try out.append(alloc, '"');
                            const err_line = lines.at(input, start);
                            const msg = try alloc.print("'{s}' --> invalid literal in value position at line {d}", .{
                                trimForMessage(ident), err_line,
                            });
                            pending_value_errs.append(alloc, msg) catch |e| {
                                alloc.free(msg); // not queued: nobody else frees it
                                return e;
                            };
                        }
                    }
                } else {
                    // A byte this module cannot start a key with, in key
                    // position. Copying it out here — with `key_pos` still
                    // true — put it in the document AHEAD of the `"$err_…":`
                    // the recovery path was about to emit, so `{été: 1}` came
                    // out as `{é"$err_1": …}`: not JSON, and the siblings
                    // after it were lost too. Route it into recovery instead,
                    // which is what every other unspellable key does
                    // (W2 re-audit, `json5` F7).
                    if (key_pos and c != '}' and c != ']' and !isWs(c)) {
                        const bad_start = i;
                        const colon = findKeyColon(input, i);
                        const has_colon = colon < input.len and input[colon] == ':';
                        const line = lines.at(input, bad_start);
                        const skip_from = if (has_colon) colon + 1 else bad_start;
                        const val_end = skipValue(input, skip_from);
                        const raw = trimForMessage(input[bad_start..val_end]);
                        counter += 1;
                        const head = try alloc.print("\"{s}{d}\": ", .{ prefix, counter });
                        defer alloc.free(head);
                        try out.appendSlice(alloc, head);
                        const msg = try alloc.print("'{s}' --> key is not an identifier this module accepts, at line {d}", .{ raw, line });
                        defer alloc.free(msg);
                        try appendJsonStr(&out, alloc, msg);
                        i = val_end;
                        key_pos = false;
                        continue;
                    }
                    try out.append(alloc, c);
                    i += 1;
                }
            },
        }
    }

    // EOF recovery: flush any pending $err_<N> entries, then auto-close
    // remaining containers. Without this, an input that ends mid-string
    // or mid-object leaves the queued diagnostic stranded and emits
    // syntactically invalid JSON, losing the per-error context. Errs flush
    // only when the immediate parent is `{` (array siblings would corrupt
    // structure); array contexts drop their queued errs silently, mirroring
    // the in-stream `]` handler.
    if (isInObject(nest.items)) {
        try flushValueErrs(&out, alloc, &pending_value_errs, &counter, prefix);
    } else {
        dropValueErrs(alloc, &pending_value_errs);
    }
    // Only after a recovery, as in `preprocessWithOptions`: a document that
    // is merely truncated stays open and does not parse.
    if (counter > 0) while (nest.items.len > 0) {
        const top = nest.items[nest.items.len - 1];
        removeTrailingComma(&out);
        try out.append(alloc, if (top == '{') @as(u8, '}') else @as(u8, ']'));
        _ = nest.pop();
    };

    return .{ .out = try out.toOwnedSlice(alloc), .next_id = counter + 1 };
}

// ── tests ────────────────────────────────────────────────────────────────────

test "single-line comment" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{ // comment\n\"a\": 1 }");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{ \n\"a\": 1 }", out);
}

test "multi-line comment" {
    const alloc = std.testing.allocator;
    // A comment leaves a SPACE behind, not nothing: two tokens separated only
    // by a comment must not become adjacent (`[1/*c*/2]` -> `[12]`).
    const out = try preprocess(alloc, "{/* hi */\"a\":1}");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{ \"a\":1}", out);
}

test "a block comment separates tokens instead of joining them" {
    const alloc = std.testing.allocator;
    // `[1/*c*/2]` used to come out `[12]` — a must-reject input turned into a
    // valid document with a value that is in neither the input nor the spec,
    // which is strictly worse than a rejection
    // (W2 re-audit, `json5` F6).
    inline for (.{ "[1/*c*/2]", "{a:1/*c*/2}", "{a:1,b:2/*x*/3}" }) |src| {
        inline for (.{ true, false }) |annotated| {
            const out = if (annotated) blk: {
                const r = try preprocessAnnotated(alloc, src);
                break :blk r.out;
            } else try preprocess(alloc, src);
            defer alloc.free(out);
            if (std.json.parseFromSlice(std.json.Value, alloc, out, .{})) |p| {
                p.deinit();
                std.debug.print("\n{s} -> {s} parsed, but the input is not JSON5\n", .{ src, out });
                return error.CommentJoinedTwoTokens;
            } else |_| {}
        }
    }
}

test "unquoted key" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{foo: 1}");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"foo\": 1}", out);
}

test "multiple unquoted keys" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{a: 1, b: 2, c: 3}");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"a\": 1, \"b\": 2, \"c\": 3}", out);
}

test "nested unquoted keys" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{a: {b: {c: 1}}}");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"a\": {\"b\": {\"c\": 1}}}", out);
}

test "trailing comma in object" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{\"a\": 1,}");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"a\": 1}", out);
}

test "trailing comma in array" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "[1, 2, 3,]");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("[1, 2, 3]", out);
}

test "single-quoted string" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{'hello'}");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"hello\"}", out);
}

test "comment inside string not stripped" {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{\"a\": \"val // not a comment\"}");
    defer alloc.free(out);
    try std.testing.expectEqualStrings("{\"a\": \"val // not a comment\"}", out);
}

test "combined: comment + unquoted keys + trailing comma" {
    const alloc = std.testing.allocator;
    const src =
        \\{
        \\  // top comment
        \\  outer: {
        \\    inner: "val", // inline comment
        \\  },
        \\}
    ;
    const out = try preprocess(alloc, src);
    defer alloc.free(out);
    // outer trailing comma removed, inner trailing comma removed
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value == .object);
}

test "error recovery: space inside unquoted key" {
    const alloc = std.testing.allocator;
    const src =
        \\{file_type_o ut: "csv", other: 1}
    ;
    const out = try preprocess(alloc, src);
    defer alloc.free(out);
    // Output must be valid JSON
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    defer parsed.deinit();
    // Bad key replaced with $err_trace
    try std.testing.expect(parsed.value.object.get("$err_trace_1") != null);
    // Keys after the bad one still present
    try std.testing.expect(parsed.value.object.get("other") != null);
}

// ── annotated variant tests ──────────────────────────────────────────────

test "annotated: comments are silently stripped" {
    const alloc = std.testing.allocator;
    const r = try preprocessAnnotated(alloc, "// hi\n{a:1, /* inline */ b: 2\n// tail\n}");
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("a") != null);
    try std.testing.expect(parsed.value.object.get("b") != null);
    var it = parsed.value.object.iterator();
    while (it.next()) |kv| {
        try std.testing.expect(!std.mem.startsWith(u8, kv.key_ptr.*, "$comm_"));
        try std.testing.expect(!std.mem.startsWith(u8, kv.key_ptr.*, "$meta_"));
    }
}

test "annotated: stripped comment + space-in-key produces $err_1" {
    const alloc = std.testing.allocator;
    const src =
        \\{
        \\  // c
        \\  bad key: "v"
        \\}
    ;
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("$err_1") != null);
    try std.testing.expect(r.next_id == 2);
}

test "annotated: newline inside unquoted key" {
    const alloc = std.testing.allocator;
    const src = "{file_type_o\n  ut: \"csv\"}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    const err = parsed.value.object.get("$err_1") orelse return error.Missing;
    try std.testing.expect(std.mem.find(u8, err.string, "newline in key") != null);
}

test "annotated: error message reports the correct line number (mutation guard)" {
    // Regression: lineOf's line count is never checked against a specific
    // number anywhere else in this file -- every other test only greps for
    // a substring like "missing colon" or "invalid literal", so a wrong line
    // number (e.g. lineOf counting '\n' twice) would sail through unnoticed.
    const alloc = std.testing.allocator;
    const src = "{\n  a: 1,\n  bad key: 2\n}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    const err = parsed.value.object.get("$err_1") orelse return error.Missing;
    try std.testing.expect(std.mem.find(u8, err.string, "at line 3") != null);
}

test "annotated: tab inside a malformed key is labeled 'tab', not 'newline' (mutation guard)" {
    // whitespaceKind() has three return paths ("newline", "tab", "whitespace")
    // but no existing test supplies an actual tab byte between a key and its
    // colon, so the "tab" branch was reachable only by inspection, never by
    // an assertion on its output.
    const alloc = std.testing.allocator;
    const src = "{a: 1, bad\tkey: 2}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    const err = parsed.value.object.get("$err_1") orelse return error.Missing;
    try std.testing.expect(std.mem.find(u8, err.string, "tab in key") != null);
}

test "annotated: missing colon after key" {
    const alloc = std.testing.allocator;
    const src = "{foo \"bar\", b: 1}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    const err = parsed.value.object.get("$err_1") orelse return error.Missing;
    try std.testing.expect(std.mem.find(u8, err.string, "missing colon") != null);
    // Subsequent key still parsed — recovery resumes at next ',' / '}'.
    try std.testing.expect(parsed.value.object.get("b") != null);
}

test "annotated: unterminated string with newline" {
    const alloc = std.testing.allocator;
    const src = "{a: \"csv\nb: 1}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    // 'a' value is the closed-at-newline string; an $err_<N> sibling describes
    // the unterminated string. The salvaged tail ('b: 1') is reinterpreted —
    // 'b' becomes an invalid literal, also recorded as $err_<N>.
    try std.testing.expect(parsed.value.object.get("a") != null);
    var found_unterm = false;
    var it = parsed.value.object.iterator();
    while (it.next()) |kv| {
        if (std.mem.startsWith(u8, kv.key_ptr.*, "$err_")) {
            if (std.mem.find(u8, kv.value_ptr.string, "unterminated string") != null) {
                found_unterm = true;
            }
        }
    }
    try std.testing.expect(found_unterm);
}

test "annotated: unterminated string at EOF" {
    const alloc = std.testing.allocator;
    const src = "{a: \"no closing";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    // EOF recovery: the queued unterminated-string diagnostic flushes as a
    // sibling and the open `{` auto-closes, so the result parses as valid
    // JSON with the $err_<N> preserved.
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    var found = false;
    var it = parsed.value.object.iterator();
    while (it.next()) |kv| {
        if (std.mem.startsWith(u8, kv.key_ptr.*, "$err_")) {
            if (std.mem.find(u8, kv.value_ptr.string, "unterminated string") != null) {
                found = true;
                break;
            }
        }
    }
    try std.testing.expect(found);
}

test "annotated: invalid literal in value position" {
    const alloc = std.testing.allocator;
    const src = "{a: foo, b: 1}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    // 'foo' wrapped as string value
    const a = parsed.value.object.get("a") orelse return error.Missing;
    try std.testing.expectEqualStrings("foo", a.string);
    // Sibling $err_<N> describes the invalid literal
    var found = false;
    var it = parsed.value.object.iterator();
    while (it.next()) |kv| {
        if (std.mem.startsWith(u8, kv.key_ptr.*, "$err_")) {
            if (std.mem.find(u8, kv.value_ptr.string, "invalid literal") != null) {
                found = true;
            }
        }
    }
    try std.testing.expect(found);
    try std.testing.expect(parsed.value.object.get("b") != null);
}

test "annotated: missing comma between object entries" {
    const alloc = std.testing.allocator;
    const src = "{a: 1\nb: 2}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("a") != null);
    try std.testing.expect(parsed.value.object.get("b") != null);
    var found = false;
    var it = parsed.value.object.iterator();
    while (it.next()) |kv| {
        if (std.mem.startsWith(u8, kv.key_ptr.*, "$err_")) {
            if (std.mem.find(u8, kv.value_ptr.string, "missing comma") != null) {
                found = true;
            }
        }
    }
    try std.testing.expect(found);
}

test "annotated: true/false/null preserved as keywords" {
    const alloc = std.testing.allocator;
    const src = "{a: true, b: false, c: null}";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, r.out, .{});
    defer parsed.deinit();
    try std.testing.expect(parsed.value.object.get("a").?.bool == true);
    try std.testing.expect(parsed.value.object.get("b").?.bool == false);
    try std.testing.expect(parsed.value.object.get("c").? == .null);
    // No error keys produced.
    var it = parsed.value.object.iterator();
    while (it.next()) |kv| {
        try std.testing.expect(!std.mem.startsWith(u8, kv.key_ptr.*, "$err_"));
    }
}

test "preprocess: unquoted key with no colon before EOF does not slice OOB (audit F1 CRIT)" {
    const alloc = std.testing.allocator;
    // Batch-10 audit CRIT: preprocess("{a b") scanned for ':' to input.len, set
    // vs = colon + 1 = input.len + 1, then sliced input[vs..] past the buffer ->
    // index-out-of-bounds panic. The has_colon guard now consumes the malformed key
    // safely (emitting an $err_trace entry) instead of crashing.
    const out = try preprocess(alloc, "{a b");
    defer alloc.free(out);
    try std.testing.expect(std.mem.find(u8, out, "$err_trace") != null);
    // ⭐ And the output has to PARSE. This assertion is the one the test was
    // missing: the recovery entry above was being emitted into a document with
    // no closing brace, so `std.json` could not read it and the diagnostic the
    // recovery had just built was stranded. Checking only that `$err_trace`
    // appears in the output is checking that a string is present, not that the
    // recovery worked.
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    parsed.deinit();
}

test "both entry points reject an unterminated string OUTSIDE an object" {
    // ⭐ `preprocessAnnotated` used to close the string unconditionally at EOF,
    // so `"unterminated` became the valid document `"unterminated"` — a
    // must-reject input turned silently into an accepted one, with no
    // diagnostic anywhere, because outside an object there is no sibling key to
    // put one in. That is exactly the failure the W2 F2 fix eliminated for the
    // NEWLINE branch; the EOF branch kept it. `preprocess` rejected the same
    // input all along, so the two disagreed.
    const alloc = std.testing.allocator;
    for ([_][]const u8{ "\"unterminated", "'unterminated" }) |src| {
        const plain = try preprocess(alloc, src);
        defer alloc.free(plain);
        const r = try preprocessAnnotated(alloc, src);
        defer alloc.free(r.out);
        try std.testing.expect(!jsonParses(alloc, plain));
        try std.testing.expect(!jsonParses(alloc, r.out));
    }
    // Inside an object the diagnostic HAS somewhere to go, so recovery is still
    // the right move and both sides still agree — the guard is about where the
    // error can be reported, not about EOF.
    const src = "{a: \"no closing";
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    try std.testing.expect(jsonParses(alloc, r.out));
}

// ── fuzz: both preprocessors are the untrusted-input decode surface ─────────
// (arbitrary UTF-8/bytes, not necessarily well-formed JSON5) — must never
// panic or read/write out of bounds, only return a slice or a typed error.

//
// ⚠ Both opened with `smith.bytes(&buf)` followed by
// `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain — so `len` was 0 on every
// input a corpus can carry and both preprocessors were handed an empty
// document. Neither had a corpus, so outside `--fuzz` each ran that one empty
// input for ever. In `fuzzPreprocessAnnotated` that is worse than it looks: its
// whole point is the differential oracle below, and on the empty input both
// entry points trivially agree, so the oracle could never have disagreed.

/// `fuzzSeedLocal`, aliased so the corpus reads as the JSON5 it is. A
/// corpus entry is not the document: `Smith.slice` reads a little-endian `u32`
/// length first, so raw source would arrive minus its own first four octets.
const seed = fuzzSeedLocal;

/// JSON5 documents, in the format the length draw reads. Shared by both
/// harnesses, because the differential oracle only means something if both
/// entry points see the same input. Every construct the value tests pin, the
/// audit's own crash reproducer, and the two shapes that make the diagnostic
/// key collide with real input.
const preprocess_seeds = [_][]const u8{
    seed("{ // comment\n\"a\": 1 }"), // a line comment
    seed("{/* hi */\"a\":1}"), // a block comment
    seed("{foo: 1}"), // an unquoted key
    seed("{a: 1, b: 2, c: 3}"), // several unquoted keys
    seed("{a: {b: {c: 1}}}"), // nested objects, all unquoted
    seed("{\"a\": 1,}"), // a trailing comma in an object
    seed("[1, 2, 3,]"), // a trailing comma in an array
    seed("{'hello'}"), // single-quoted string
    seed("{\"a\": \"val // not a comment\"}"), // a comment marker inside a string
    seed("{a: true, b: false, c: null}"), // the three keywords must stay keywords
    seed("{a: 1.2e3, b: 2e-23}"), // exponents: part of the number, not bare identifiers
    seed("[0e0, -0E+0, 1e+2]"), // the exponent sign and zero edges
    seed("{a b"), // the audit F1 CRIT reproducer: unquoted key, no colon, EOF
    seed("{a /*c*/: 1, b: 2}"), // a comment between the key and its colon
    seed("{a\n: 1, b: 2}"), // a newline between the key and its colon
    seed("{x y: 1, \"$err_trace_1\": \"all fine\"}"), // input choosing a diagnostic key name
    seed("{x y: 1, \"$err_1\": \"a\", \"$err__1\": \"b\", \"$err___1\": \"c\"}"), // …and the shadowing escalation
    seed("// hi\n{a:1, /* inline */ b: 2\n// tail\n}"), // comments in every position
    seed("{"), // truncated at the opening brace
    seed("\"unterminated"), // an unterminated double-quoted string
    seed("'unterminated"), // …and the single-quoted one, which is a different branch
    seed("\xff\xfe not utf-8"), // bytes that are not text at all
};

test "fuzz: preprocess never panics on arbitrary bytes" {
    try std.testing.fuzz({}, fuzzPreprocess, .{ .corpus = &preprocess_seeds });
}

fn fuzzPreprocess(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = buf[0..len] } };
    try fz.preprocessHarness(fz.ScriptSource, &src, std.testing.allocator);
}

test "corpus: every seed reaches both entry points, and the rewriting they do is pinned" {
    // ⭐ Octets emitted is the second number, and acceptance would have been a
    // bad one: `preprocess("")` succeeds and returns an empty string, so an
    // "accepted > 0" guard reads 100% on a harness that sees nothing. Octets
    // out, and the count of documents the rewrite actually CHANGED, cannot be
    // produced by the empty input at all.
    //
    // The last number is the one the annotated harness exists for: how many
    // seeds carry a `$err` diagnostic. On the empty input that is zero, so the
    // differential oracle in `fuzzPreprocessAnnotated` had never once compared
    // two outputs that could differ.
    const alloc = std.testing.allocator;
    var nonempty: usize = 0;
    var octets: usize = 0;
    var rewritten: usize = 0;
    var with_diagnostic: usize = 0;
    for (preprocess_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        const plain = preprocess(alloc, buf[0..len]) catch continue;
        defer alloc.free(plain);
        octets += plain.len;
        if (!std.mem.eql(u8, plain, buf[0..len])) rewritten += 1;
        const r = preprocessAnnotated(alloc, buf[0..len]) catch continue;
        defer alloc.free(r.out);
        if (std.mem.find(u8, r.out, "$err") != null) with_diagnostic += 1;
        // The harness's own oracle, run over the corpus: the two entry points
        // must agree on whether the result is parseable JSON.
        try std.testing.expectEqual(jsonParses(alloc, plain), jsonParses(alloc, r.out));
    }
    try std.testing.expectEqual(preprocess_seeds.len, nonempty);
    // Measured: with the collapsing draw every seed arrived empty —
    // 0 octets out, 0 documents rewritten, 0 diagnostics. After: 22 seeds,
    // 646 octets, 18 rewritten, 4 carrying a diagnostic.: 601 --
    // `preprocess` now reads the seed `{a\n: 1, b: 2}` as the valid JSON5 it
    // is, `{"a"\n: 1, "b": 2}` (18 octets), where it used to emit the 63-octet
    // `{"$err_trace_1": "a: '1' --> malformed key at line 1", "b": 2}`.
    // 551 -- the seed `{a /*c*/: 1, b: 2}` is valid JSON5 too (a
    // comment may stand where whitespace may), now `{"a" : 1, "b": 2}`
    // instead of a recovery entry 50 octets longer (the reference JSON5 oracle), so
    // it no longer carries a diagnostic either: 4 -> 3. 550 -- the truncated
    // seed `{` stays `{` (refused) instead of being closed into `{}` -- and
    // so is no longer rewritten at all: 18 -> 17.
    try std.testing.expectEqual(@as(usize, 550), octets);
    try std.testing.expectEqual(@as(usize, 17), rewritten);
    try std.testing.expectEqual(@as(usize, 3), with_diagnostic);
}

test "fuzz: preprocessAnnotated never panics on arbitrary bytes" {
    try std.testing.fuzz({}, fuzzPreprocessAnnotated, .{ .corpus = &preprocess_seeds });
}

fn fuzzPreprocessAnnotated(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = buf[0..len] } };
    try fz.annotatedHarness(fz.ScriptSource, &src, std.testing.allocator);
}

test "fuzz: the single-pass Value reader agrees with the two-stage path" {
    try std.testing.fuzz({}, fuzzDirect, .{});
}

fn fuzzDirect(_: void, smith: *std.testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var src: fz.ScriptSource = .{ .cur = .{ .bytes = buf[0..len] } };
    try fz.directHarness(fz.ScriptSource, &src, std.testing.allocator);
}

// The harness bodies (generic over their source) and the driver tests live in
// `fuzz_test.zig`.
const fz = @import("fuzz_test.zig");
const jsonParses = fz.jsonParses;

// ── external anchor: json5/json5-tests corpus ───────────────────────────────
// See json5_tests_test.zig / json5_tests_vectors.zig / NOTICE.
test "parseFromSlice: a std.json error is reported at its JSON5 source position (S2 R1/R2)" {
    const gpa = std.testing.allocator;
    const Config = struct { name: []const u8, port: u16 };
    const src =
        \\{
        \\  // the service
        \\  name: 'web', /* inline */
        \\  port: "eighty",
        \\}
    ;
    var d: Diagnostic = .{};
    try std.testing.expectError(error.InvalidCharacter, parseFromSlice(Config, gpa, src, .{ .diagnostic = &d }));
    try std.testing.expectEqual(@as(usize, 4), d.line);
    // At the value `"eighty"` (cols 9-16): std.json reports the offset just
    // past the token it could not convert, here col 17.
    try std.testing.expect(d.col >= 9 and d.col <= 17);
    try std.testing.expectEqualStrings("InvalidCharacter", d.message);

    // A missing comma is std.json's syntax error, at the second key's line.
    var d2: Diagnostic = .{};
    const bad =
        \\{
        \\  a: 1,
        \\  // two
        \\  b: 2
        \\  c: 3,
        \\}
    ;
    try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, gpa, bad, .{ .diagnostic = &d2 }));
    try std.testing.expectEqual(@as(usize, 5), d2.line);
    try std.testing.expectEqual(@as(usize, 3), d2.col);

    // Success: the strings are copied, so they outlive the preprocessed text.
    const ok = try parseFromSlice(Config, gpa, "{name: 'api', port: 0x50,}", .{});
    defer ok.deinit();
    try std.testing.expectEqualStrings("api", ok.value.name);
    try std.testing.expectEqual(@as(u16, 80), ok.value.port);

    // The preprocessor's own errors keep their diagnostic.
    var d3: Diagnostic = .{};
    try std.testing.expectError(error.NonFiniteNumber, parseFromSlice(f64, gpa, "\n  NaN", .{ .diagnostic = &d3 }));
    try std.testing.expectEqual(@as(usize, 2), d3.line);
    try std.testing.expectEqual(@as(usize, 3), d3.col);
}

test "SourceMap: verbatim stretches map exactly, rewritten ones to the token start" {
    const gpa = std.testing.allocator;
    var map: SourceMap = .{};
    defer map.deinit(gpa);
    const src = "{ /*c*/ key: 'v', \"long\": 12345 }";
    const out = try preprocessWithOptions(gpa, src, .{ .source_map = &map });
    defer gpa.free(out);
    // Every output byte of `12345` maps onto the same byte of the source.
    const o = std.mem.find(u8, out, "12345").?;
    const s = std.mem.find(u8, src, "12345").?;
    for (0..5) |k| try std.testing.expectEqual(s + k, map.sourceOffset(o + k));
    // The quoted key the preprocessor wrote maps into the bare key.
    const ok = std.mem.find(u8, out, "\"key\"").?;
    const sk = std.mem.find(u8, src, "key").?;
    try std.testing.expect(map.sourceOffset(ok) >= sk and map.sourceOffset(ok) < sk + 3);
}

test "SourceMap: a removed trailing comma takes its points with it" {
    // Review: the comma and the spaces after it were recorded,
    // then removed before `]`; the points stayed, unsorted, and every output
    // byte in the next few after the closer mapped into the removed gap.
    const gpa = std.testing.allocator;
    var map: SourceMap = .{};
    defer map.deinit(gpa);
    const src = "[[1,   ], x]";
    const out = try preprocessWithOptions(gpa, src, .{ .source_map = &map });
    defer gpa.free(out);
    try std.testing.expectEqualStrings("[[1], x]", out);
    for (map.points.items[1..], map.points.items[0 .. map.points.items.len - 1]) |p, prev|
        try std.testing.expect(p.out > prev.out);
    // The inner `]` keeps the point of the comma it replaced -- right after
    // the last element, where std.json's "just past the value" offsets land
    // (the S2 R1 test); everything after it is its own source byte.
    try std.testing.expectEqual(@as(usize, 3), map.sourceOffset(3));
    try std.testing.expectEqual(@as(usize, 8), map.sourceOffset(4));
    try std.testing.expectEqual(@as(usize, 9), map.sourceOffset(5));
    try std.testing.expectEqual(@as(usize, 10), map.sourceOffset(6));

    // The same through `parseFromSlice`: a bad token after a pretty-printed
    // trailing comma is reported on its own line.
    var d: Diagnostic = .{};
    try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, gpa, "[\n  [1,\n  ],\n  x]", .{ .diagnostic = &d }));
    try std.testing.expectEqual(@as(usize, 4), d.line);
}

test "SourceMap: end of input maps to the end, past a removed trailing comma" {
    const gpa = std.testing.allocator;
    var d: Diagnostic = .{};
    const src = "[[1,   ]";
    try std.testing.expectError(error.UnexpectedEndOfInput, parseFromSlice(std.json.Value, gpa, src, .{ .diagnostic = &d }));
    try std.testing.expectEqual(src.len, d.offset);
}

test "parseFromSlice: a source map given in json5 options is filled" {
    const gpa = std.testing.allocator;
    var map: SourceMap = .{};
    defer map.deinit(gpa);
    const p = try parseFromSlice(std.json.Value, gpa, "{a: 1}", .{ .json5 = .{ .source_map = &map } });
    defer p.deinit();
    try std.testing.expect(map.points.items.len > 0);
}

test "parseFromSlice: a diagnostic given in json5 options counts; out of memory fills none" {
    const gpa = std.testing.allocator;
    var d: Diagnostic = .{};
    try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, gpa, "{a: 1\n b}", .{ .json5 = .{ .diagnostic = &d } }));
    try std.testing.expectEqual(@as(usize, 2), d.line);

    // Every allocation failing in turn -- the preprocessor's and std.json's.
    var n: usize = 0;
    while (true) : (n += 1) {
        var fa: std.testing.FailingAllocator = .init(gpa, .{ .fail_index = n });
        var d2: Diagnostic = .{};
        const p = parseFromSlice(std.json.Value, fa.allocator(), "{a: [1, 2, 3], b: 'a long string value'}", .{ .diagnostic = &d2 }) catch |e| {
            try std.testing.expectEqual(error.OutOfMemory, e);
            try std.testing.expectEqual(@as(usize, 0), d2.line);
            try std.testing.expectEqualStrings("", d2.message);
            continue;
        };
        p.deinit();
        if (!fa.has_induced_failure) break;
    }
}

fn annotatedAndFree(alloc: std.mem.Allocator, input: []const u8) !void {
    const r = try preprocessAnnotated(alloc, input);
    alloc.free(r.out);
}

fn preprocessAndFree(alloc: std.mem.Allocator, input: []const u8) !void {
    const r = preprocess(alloc, input) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return,
    };
    alloc.free(r);
}

fn parseValueAndFree(alloc: std.mem.Allocator, input: []const u8) !void {
    const r = parseFromSlice(std.json.Value, alloc, input, .{}) catch |e| switch (e) {
        error.OutOfMemory => return e,
        else => return,
    };
    r.deinit();
}

test "annotated: queued value errors are not freed twice when an allocation fails" {
    // Review: `flushValueErrs` freed each message but cleared the
    // list only after the loop; an allocation failing part-way left freed
    // messages listed for the caller's cleanup to free again.
    const inputs = [_][]const u8{
        "{a: foo bar baz}",
        "{a: 'x\n, b: \"y\n, c: 1}",
        "{a: \"unterminated",
        "{a b: 1, c d: 2, 'k': [1, 2,], e: 0x10, f: .5}",
    };
    for (inputs) |in| {
        try failEveryAllocation(annotatedAndFree, in);
        try failEveryAllocation(preprocessAndFree, in);
        try failEveryAllocation(parseValueAndFree, in);
    }
    // The single-pass reader's own allocations (it takes this one).
    try failEveryAllocation(parseValueAndFree, "{a: [1, 'two', {b: null}], c: 0x1F, 'd\\x41': -.5,}");
}

/// `f` with its n-th allocation failing, for every n: out of memory or
/// success, never a leak (`testing.allocator`) or a crash. Not
/// `checkAllAllocationFailures`, which wants the same allocation count on
/// every run: an `ArenaAllocator` retries a failed node allocation at the
/// minimum size, and `Allocator.print` grows by `remap`, which succeeds in
/// place or not depending on what earlier tests left on the heap.
fn failEveryAllocation(comptime f: fn (std.mem.Allocator, []const u8) anyerror!void, input: []const u8) !void {
    var n: usize = 0;
    while (true) : (n += 1) {
        var fa: std.testing.FailingAllocator = .init(std.testing.allocator, .{ .fail_index = n });
        f(fa.allocator(), input) catch |e| {
            try std.testing.expectEqual(error.OutOfMemory, e);
            continue;
        };
        if (!fa.has_induced_failure) return;
    }
}

test "recovery messages stay valid JSON: control bytes escaped, never half a character" {
    // Review: a form feed or U+0001 copied from the source into a
    // `$err_trace` / `$err_` message went out raw, and a 30-byte cut could
    // split a UTF-8 sequence; either made the recovered document invalid.
    const gpa = std.testing.allocator;
    const e20: [40]u8 = @bitCast(@as([20][2]u8, @splat("é".*)));
    const inputs = [_][]const u8{
        "{a b: 1\x0c}",
        "{a b: \x01}",
        "{a b: '" ++ e20 ++ "'}",
        "{" ++ e20 ++ " x: 1}",
    };
    for (inputs) |in| {
        const plain = try preprocess(gpa, in);
        defer gpa.free(plain);
        try std.testing.expect(fz.jsonParses(gpa, plain));
        const ann = try preprocessAnnotated(gpa, in);
        defer gpa.free(ann.out);
        try std.testing.expect(fz.jsonParses(gpa, ann.out));
    }
}

test "mutation 2026-11-25: recovery messages escape \\b and \\f as \\u00xx, \\t as \\t, and copy a stray 0xff byte verbatim" {
    // appendJsonStr goes through jsontext with `.tnr` short escapes and
    // `.verbatim` invalid UTF-8: `.all` would write \b, `.none` \u0009, and
    // `.replace` would swap the byte for U+FFFD.
    const gpa = std.testing.allocator;
    const out = try preprocess(gpa, "{a b\x08\x0c\t\xff}");
    defer gpa.free(out);
    try std.testing.expect(std.mem.indexOf(u8, out, "a b\\u0008\\u000c\\t\xff --> missing colon") != null);
}

test "annotated: a missing-colon message caps the key too" {
    // Review: the plain entry point capped it, the annotated one
    // printed a 200 KB key into its "compact" message.
    const gpa = std.testing.allocator;
    const ks: [5000]u8 = @splat('k');
    const in = "{" ++ ks ++ " \"x\"}";
    const r = try preprocessAnnotated(gpa, in);
    defer gpa.free(r.out);
    try std.testing.expect(r.out.len < 300);
}

test "an unquoted key's \\u escape takes four hex digits, no sign" {
    // Review: `parseInt` accepted `\u+041` as an identifier unit.
    const gpa = std.testing.allocator;
    try std.testing.expectEqual(@as(usize, 0), identUnitLen("\\u+041", 0, true));
    try std.testing.expectEqual(@as(usize, 6), identUnitLen("\\u0041", 0, true));
    const r = try preprocess(gpa, "{\\u+041: 1}");
    defer gpa.free(r);
    try std.testing.expect(std.mem.find(u8, r, "$err_trace_") != null);
}

test "single-pass reader: takes the common JSON5 shapes, and nothing with a diagnostic" {
    // Agreement alone cannot tell a reader that declines everything from one
    // that works: the two-stage path answers either way. These must be TAKEN.
    const gpa = std.testing.allocator;
    const docs = [_][]const u8{
        "{a: 1, 'b': [true, false, null], \"c\": {},}",
        "[1, -2, 3.5, .5, 5., +1, 0x1F, -0xff, 1e3, 9223372036854775808, 1e400]",
        "// c\n/* d */{\x0b\x0c\xc2\xa0\xef\xbb\xbf\xe2\x80\xa8a\t:\r\n1}",
        "'\\n\\t\\v\\0\\x41\\xe9\\u00e9\\q\\'\\\"\\/\\\\'",
        "\"line \\\ncontinued \\\r\\nand \\\xe2\x80\xa8done\"",
        "{\\u0061b\xc3\xa9: 1, $_x: 2, ab\xe2\x80\x8c: 3}",
        "['tab\there', 'ctl\x01', 'dq \" in sq', \"sq ' in dq\", '\xe2\x80\xa8']",
        "[[[], {}], [{a: [{}]}]]",
    };
    for (docs) |doc| {
        const before = directTaken();
        try fz.checkDirect(gpa, doc, .{});
        try std.testing.expect(directTaken() == before + 1);
    }
    var d: Diagnostic = .{};
    const before = directTaken();
    const p = try parseFromSlice(std.json.Value, gpa, docs[0], .{ .diagnostic = &d });
    p.deinit();
    try std.testing.expectEqual(before, directTaken());
}

test "single-pass reader: max_value_len, parse_numbers and duplicate keys as std.json has them" {
    const gpa = std.testing.allocator;
    const docs = [_][]const u8{
        "{a: 'abcd', b: 12345, c: 'ab'}",
        "{a: 1, a: 2, b: {c: 3, c: 4}}",
        "[0x10, 1.5, -0, 1e400, 12345678901234567890]",
        "{abcdef: 1}",
        "['abcd', 'ab']",
    };
    for (docs) |doc| {
        for ([_]?usize{ null, 2, 4, 5 }) |max| {
            for ([_]bool{ true, false }) |pn| {
                for ([_]@FieldType(std.json.ParseOptions, "duplicate_field_behavior"){ .use_first, .use_last, .@"error" }) |dup| {
                    var o: ParseOptions = .{};
                    o.json.max_value_len = max;
                    o.json.parse_numbers = pn;
                    o.json.duplicate_field_behavior = dup;
                    try fz.checkDirect(gpa, doc, o);
                }
            }
        }
    }
    // And the values themselves, not only agreement.
    var o: ParseOptions = .{};
    o.json.duplicate_field_behavior = .use_first;
    o.json.parse_numbers = false;
    const p = try parseFromSlice(std.json.Value, gpa, "{a: 1, a: 0x10}", o);
    defer p.deinit();
    try std.testing.expectEqualStrings("1", p.value.object.get("a").?.number_string);
}

test "strings past one 32-byte vector: every byte that needs a decision is found" {
    // `plainRunLen` compares 32 bytes at a time and finishes the tail byte by
    // byte; put each special byte beyond the first vector, in both paths.
    const gpa = std.testing.allocator;
    const pad: [40]u8 = @splat('p');
    const cases = [_]struct { src: []const u8, want: []const u8 }{
        .{ .src = "'" ++ pad ++ "\t" ++ pad ++ "'", .want = pad ++ "\t" ++ pad },
        .{ .src = "'" ++ pad ++ "\\x41" ++ pad ++ "'", .want = pad ++ "A" ++ pad },
        .{ .src = "'" ++ pad ++ "\"" ++ pad ++ "'", .want = pad ++ "\"" ++ pad },
        .{ .src = "\"" ++ pad ++ "'" ++ pad ++ "\"", .want = pad ++ "'" ++ pad },
        .{ .src = "\"" ++ pad ++ "\x01" ++ pad ++ "\"", .want = pad ++ "\x01" ++ pad },
        .{ .src = "'" ++ pad ++ "\x1f'", .want = pad ++ "\x1f" },
        .{ .src = "'" ++ pad ++ "\\\\'", .want = pad ++ "\\" },
    };
    for (cases) |c| {
        const p = try parseFromSlice(std.json.Value, gpa, c.src, .{});
        defer p.deinit();
        try std.testing.expectEqualStrings(c.want, p.value.string);
        var d: Diagnostic = .{};
        const q = try parseFromSlice(std.json.Value, gpa, c.src, .{ .diagnostic = &d });
        defer q.deinit();
        try std.testing.expectEqualStrings(c.want, q.value.string);
    }
    // An unterminated one stays refused through the vector loop.
    try std.testing.expectError(error.UnexpectedEndOfInput, parseFromSlice(std.json.Value, gpa, "'" ++ pad ++ pad, .{}));
}

test "push and pushSlice grow exactly at the end of the capacity" {
    const gpa = std.testing.allocator;
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try out.ensureTotalCapacityPrecise(gpa, 4);
    try pushSlice(&out, gpa, "abc");
    try pushSlice(&out, gpa, "de"); // 1 byte left, 2 needed
    try push(&out, gpa, 'f');
    out.shrinkAndFree(gpa, out.items.len);
    try push(&out, gpa, 'g'); // none left
    try std.testing.expectEqualStrings("abcdefg", out.items);
}

test "preprocess: output well past the reserved size" {
    // The reservation is input + 1/16; one-letter keys grow by 2 bytes in 6.
    const gpa = std.testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(gpa);
    try src.append(gpa, '{');
    try want.append(gpa, '{');
    for (0..2000) |k| {
        // The run of spaces goes out through `pushSlice` while the quotes go
        // through `push`, so some run lands on the end of the capacity.
        const sep = if (k == 0) "" else ",         ";
        try src.print(gpa, "{s}k{d}:1", .{ sep, k % 10 });
        try want.print(gpa, "{s}\"k{d}\":1", .{ sep, k % 10 });
    }
    try src.append(gpa, '}');
    try want.append(gpa, '}');
    const out = try preprocess(gpa, src.items);
    defer gpa.free(out);
    try std.testing.expectEqualStrings(want.items, out);
}

// ── leads over the field (the card's `**Ahead:**` line) ─────────────────────
// Probed by `tools/rs_field/src/bin/lead.rs` against the json5
// crate 1.3.1 (the fastest JSON5 reader measured, `zig build bench-json5`) and
// json-five 0.3.1; json5/json5 2.2.3 (the reference) agrees with every
// expectation below.

test "lead: a truncated block comment is refused (the json5 crate 1.3.1 accepts it)" {
    // The crate's comment skipper stops at end of input without an error, so
    // a config cut off inside a comment reads as complete.
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, gpa, "{a: 1} /* unterminated", .{}));
    try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, gpa, "[1, 2] /*", .{}));
}

test "lead: `\\8` and `\\9` are no escapes (the json5 crate 1.3.1 reads `\\9` as `9`)" {
    // ES5.1 §7.8.4: a DecimalDigit is not a NonEscapeCharacter. The crate's
    // `'1'..'9'` range excludes `9`.
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, gpa, "'\\9'", .{}));
    try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, gpa, "'\\8'", .{}));
}

test "lead: an integer past 128 bits is a number (both Rust crates refuse it)" {
    // JSON5 numbers are IEEE 754 doubles; the json5 crate and json-five say
    // "number too large" / "Invalid integer literal".
    const gpa = std.testing.allocator;
    const big = "123456789012345678901234567890123456789012";
    const v = try parseFromSlice(std.json.Value, gpa, big, .{});
    defer v.deinit();
    try std.testing.expectEqualStrings(big, v.value.number_string);
    const f = try parseFromSlice(f64, gpa, big, .{});
    defer f.deinit();
    try std.testing.expectEqual(@as(f64, 1.2345678901234568e41), f.value);
}

test {
    _ = stringify;
    _ = @import("fuzz_test.zig");
    _ = @import("json5_tests_vectors.zig");
    _ = @import("json5_tests_test.zig");
    _ = @import("ref_oracle_test.zig");
}

test "annotated: an exponent is part of the number, not a bare identifier" {
    const gpa = std.testing.allocator;
    // `1e10` is plain RFC 8259 JSON, not even a JSON5 extension. The
    // bare-identifier branch fired on the `e` because it is alphabetic and
    // the scanner had no idea it was inside a numeric literal, so the number
    // was split, quoted, and a bogus diagnostic queued — and the result was
    // not valid JSON at all (W2 re-audit, `json5` F1).
    const cases = [_][]const u8{
        "{\"a\": 1e10}",
        "{a: 1.5e-3}",
        "{a: 2E7}",
        "[1e10]",
        "{a: 1.2e3, b: 2e-23}",
        "[0e0, -0E+0, 1e+2]",
    };
    for (cases) |src| {
        const r = try preprocessAnnotated(gpa, src);
        defer gpa.free(r.out);
        const parsed = std.json.parseFromSlice(std.json.Value, gpa, r.out, .{
            .duplicate_field_behavior = .use_last,
        }) catch |e| {
            std.debug.print("\nannotated({s}) -> {s} : {s}\n", .{ src, r.out, @errorName(e) });
            return error.AnnotatedEmittedInvalidJson;
        };
        parsed.deinit();
        if (std.mem.find(u8, r.out, "$err") != null) {
            std.debug.print("\nannotated({s}) -> {s}\n", .{ src, r.out });
            return error.DiagnosedAValidNumber;
        }
    }
}

test "a malformed file costs work proportional to its size, not to its square" {
    const gpa = std.testing.allocator;
    // `lineOf` rescanned from byte 0 for every recovered error, and
    // `preprocess`'s colon scan ran to EOF for every malformed key: 1 MB of
    // `{a b,a b,…}` took 123 s through `preprocess` and 61 s through
    // `preprocessAnnotated`, against 11 ms for a well-formed file of the same
    // size — a 10 700x ratio on input a GUI accepts from a user
    // (W2 re-audit, `json5` F3/F4).
    //
    // Asserted on WORK, not on a clock: `line_scan_bytes` counts every byte
    // any line lookup walks, so "linear" is a statement about this input and
    // not about this machine. A wall-clock ratio in the Debug lane could not
    // tell the fixed code from the broken code at any size a test may spend —
    // measured, 64 KB of this input gave 5x for 4x the input either way.
    const n = 2000;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.append(gpa, '{');
    for (0..n) |_| try src.appendSlice(gpa, "a b,");
    try src.append(gpa, '}');

    inline for (.{ true, false }) |annotated| {
        line_scan_bytes = 0;
        const out = if (annotated) blk: {
            const r = try preprocessAnnotated(gpa, src.items);
            break :blk r.out;
        } else try preprocess(gpa, src.items);
        gpa.free(out);
        // One forward pass over the input, and nothing more. Quadratic would
        // be about n/2 * len ~= 8 million bytes here; the cap is 2x the input.
        if (line_scan_bytes > src.items.len * 2) {
            std.debug.print(
                "\n{s}: {d} bytes of input, {d} bytes walked counting lines\n",
                .{ if (annotated) "preprocessAnnotated" else "preprocess", src.items.len, line_scan_bytes },
            );
            return error.QuadraticInInputSize;
        }
    }
}

test "a key this module cannot spell does not corrupt the document around it" {
    const gpa = std.testing.allocator;
    // JSON5 unquoted keys are ECMAScript IdentifierName — Unicode letters,
    // `$`, `_`, `\uXXXX`. This module accepts ASCII alphanumerics, `_` and
    // `$` only, which is a documented limitation; what is not acceptable is
    // what happened next. A non-identifier byte in key position fell through
    // to the plain byte-copy path with `key_pos` still true, so it landed in
    // the output BEFORE the recovery machinery emitted its `"$err_…":` — and
    // `{été: 1, b: 2}` came out as `{é"$err_1": "…", "b": 2}`, which is not
    // JSON at all, so the sibling `b` was lost along with it
    // (W2 re-audit, `json5` F7).
    const cases = [_][]const u8{
        "{\u{e9}t\u{e9}: 1, b: 2}",
        "{a /*c*/: 1, b: 2}",
        "{a\n: 1, b: 2}",
        "{\u{4e2d}\u{6587}: 1}",
    };
    for (cases) |src| {
        inline for (.{ true, false }) |annotated| {
            const out = if (annotated) blk: {
                const r = try preprocessAnnotated(gpa, src);
                break :blk r.out;
            } else try preprocess(gpa, src);
            defer gpa.free(out);
            const parsed = std.json.parseFromSlice(std.json.Value, gpa, out, .{
                .duplicate_field_behavior = .use_last,
            }) catch |e| {
                std.debug.print("\n{s}({s}) -> {s} : {s}\n", .{
                    if (annotated) "annotated" else "preprocess", src, out, @errorName(e),
                });
                return error.EmittedInvalidJson;
            };
            parsed.deinit();
        }
    }
}

test "a diagnostic key cannot be shadowed by one the input chose" {
    const gpa = std.testing.allocator;
    // The `$err` namespace was not reserved against the input: a colliding
    // key with a predictable name and a counter starting at 1 was enough to
    // hide the real diagnostic under `.use_last` (JS `JSON.parse` semantics,
    // and what this module's own corpus harness uses), or to turn any
    // recovered error into `error.DuplicateField` under `std.json`'s default
    // (W2 re-audit, `json5` F9).
    {
        const src = "{x y: 1, \"$err_trace_1\": \"all fine\"}";
        const out = try preprocess(gpa, src);
        defer gpa.free(out);
        // The default duplicate behaviour is the sharper oracle: a collision
        // is a hard parse failure there, so this parsing at all is the claim.
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out, .{});
        defer parsed.deinit();
        try std.testing.expect(parsed.value.object.get("$err_trace_1") != null);
        try std.testing.expectEqualStrings("all fine", parsed.value.object.get("$err_trace_1").?.string);
        // …and the real diagnostic is still there, under a name the input
        // could not have chosen.
        var found_real = false;
        var it = parsed.value.object.iterator();
        while (it.next()) |e| {
            if (std.mem.startsWith(u8, e.key_ptr.*, "$err_trace_") and
                !std.mem.eql(u8, e.key_ptr.*, "$err_trace_1")) found_real = true;
        }
        try std.testing.expect(found_real);
    }
    {
        // Escalation is by construction, not by hope: an input that already
        // uses the escaped name gets one more underscore again.
        const src = "{x y: 1, \"$err_1\": \"a\", \"$err__1\": \"b\", \"$err___1\": \"c\"}";
        const r = try preprocessAnnotated(gpa, src);
        defer gpa.free(r.out);
        const parsed = try std.json.parseFromSlice(std.json.Value, gpa, r.out, .{});
        defer parsed.deinit();
        try std.testing.expect(parsed.value.object.get("$err____1") != null);
    }
}

/// ⛔ A LOCAL COPY of `testkit.fuzz.seed`, and it has to be one. Enrolling this
/// module in `test_deps` puts it into `zig build check-testonly`, whose probe
/// imports the PUBLISHED module and references every declaration three levels
/// deep — and this module deliberately guards a test-only function with a
/// `@compileError` that fires outside a test build. The two gates contradict
/// each other: `check-testonly` proves the test dep is not needed by the
/// published module by touching decls that refuse to be touched.
///
/// So the nine lines below stay here rather than the module joining `test_deps`.
/// The anchor test underneath is what stops this copy drifting from
/// `modules/testkit/src/fuzz.zig`: it drives the real `std.testing.Smith` over
/// what this produces, exactly as testkit's own tests do.
fn fuzzSeedLocal(comptime frame: []const u8) []const u8 {
    return &struct {
        const bytes = std.mem.toBytes(@as(u32, @intCast(frame.len))) ++ frame[0..frame.len].*;
    }.bytes;
}

test "the local seed helper produces what Smith.slice reads back" {
    const s = fuzzSeedLocal("abcdef");
    var smith: std.testing.Smith = .{ .in = s };
    var buf: [32]u8 = undefined;
    const n = smith.slice(&buf);
    try std.testing.expectEqualStrings("abcdef", buf[0..n]);
}

// ── JSON5 numeric literals, line continuations, JSON5 whitespace ────────────

/// Both entry points, same options, same bytes out. The two share `emitNumber`
/// on purpose; asserting both keeps them from drifting apart.
fn expectRewriteOpts(src: []const u8, options: Options, want: []const u8) !void {
    const alloc = std.testing.allocator;
    const plain = try preprocessWithOptions(alloc, src, options);
    defer alloc.free(plain);
    try std.testing.expectEqualStrings(want, plain);
    const r = try preprocessAnnotatedWithOptions(alloc, src, options);
    defer alloc.free(r.out);
    try std.testing.expectEqualStrings(want, r.out);
}

fn expectRewrite(src: []const u8, want: []const u8) !void {
    return expectRewriteOpts(src, .{}, want);
}

test "strings: raw control characters are valid JSON5 content and come out escaped" {
    // JSON5 §5 Strings: a string character is any SourceCharacter except the
    // quote, `\` and a LineTerminator, so TAB, U+0001, BS, FF and VT may sit
    // in a string raw; JSON (RFC 8259 §7) requires all of U+0000..U+001F to
    // be escaped. A `\` before such a character is a NonEscapeCharacter, the
    // character itself (ECMAScript 5.1 §7.8.4). Before they were
    // copied raw and `std.json` refused the document. Both entry points.
    try expectRewrite("[\"a\tb\"]", "[\"a\\tb\"]");
    try expectRewrite("['a\x01b']", "[\"a\\u0001b\"]");
    try expectRewrite("[\"\x08\x0c\x0b\x1f\"]", "[\"\\b\\f\\u000b\\u001f\"]");
    try expectRewrite("['a\\\tb']", "[\"a\\tb\"]");
    try expectRewrite("{k: \"x\ty\"}", "{\"k\": \"x\\ty\"}");
    // And the value is the character: what JSON5 means is what std.json reads.
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "['a\tb', \"\x01\"]");
    defer alloc.free(out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("a\tb", parsed.value.array.items[0].string);
    try std.testing.expectEqualStrings("\x01", parsed.value.array.items[1].string);
    // A raw LF/CR is NOT content (it is a LineTerminator): still refused.
    const lf = try preprocess(alloc, "[\"a\nb\"]");
    defer alloc.free(lf);
    try std.testing.expect(!jsonParses(alloc, lf));
}

test "unquoted key: a line terminator before ':' is whitespace" {
    // JSON5 §6 (White Space): WhiteSpace and LineTerminator may appear
    // between any two tokens, so `{a\n: 1}` is valid and means `{"a": 1}`.
    // `preprocess` used to skip only horizontal space there and sent the key
    // into $err_trace recovery; `preprocessAnnotated` already accepted it.
    // LF, CRLF, U+2028 and U+2029, on both entry points.
    const alloc = std.testing.allocator;
    for ([_][]const u8{ "{a\n: 1}", "{a\r\n: 1}", "{a\u{2028}: 1}", "{a \u{2029} : 1}" }) |src| {
        const plain = try preprocess(alloc, src);
        defer alloc.free(plain);
        const ann = try preprocessAnnotated(alloc, src);
        defer alloc.free(ann.out);
        for ([_][]const u8{ plain, ann.out }) |out| {
            const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
            defer parsed.deinit();
            try std.testing.expectEqual(@as(usize, 1), parsed.value.object.count());
            try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("a").?.integer);
        }
    }
}

// ── mutation run: one test per mutant the suite let through ─────

test "single-quoted string: an inner double quote is escaped" {
    // JSON5 'a"b' is the three characters a, ", b; in JSON the quote needs
    // `\"` (RFC 8259 §7). Mutation: emitting it raw survived.
    try expectRewrite("['a\"b']", "[\"a\\\"b\"]");
}

test "hex literal: a limb below 10^8 keeps its leading zeros" {
    // 0x3B9ACA00 = 1_000_000_000 = 10^9: two base-10^9 limbs, the low one 0,
    // which must print as nine zeros. 0x3B9ACA01 likewise ends in ...000000001.
    // Mutation: dropping the `{d:0>9}` padding survived.
    try expectRewrite("[0x3B9ACA00]", "[1000000000]");
    try expectRewrite("[0x3B9ACA01]", "[1000000001]");
}

/// Both entry points on `src`: the output must parse, and the top-level
/// object must still hold every `want` key with its integer value -- error
/// recovery may replace the malformed member, never its siblings.
fn expectSiblingsSurvive(src: []const u8, want: []const struct { []const u8, i64 }) !void {
    const alloc = std.testing.allocator;
    const plain = try preprocess(alloc, src);
    defer alloc.free(plain);
    const ann = try preprocessAnnotated(alloc, src);
    defer alloc.free(ann.out);
    for ([_][]const u8{ plain, ann.out }) |out| {
        const parsed = std.json.parseFromSlice(std.json.Value, alloc, out, .{}) catch |err| {
            std.debug.print("src: {s}\nout: {s}\n", .{ src, out });
            return err;
        };
        defer parsed.deinit();
        for (want) |kv| {
            const v = parsed.value.object.get(kv[0]) orelse {
                std.debug.print("src: {s}\nout: {s}\nmissing key {s}\n", .{ src, out, kv[0] });
                return error.TestUnexpectedResult;
            };
            try std.testing.expectEqual(kv[1], v.integer);
        }
    }
}

test "error recovery: the value scan respects strings, escapes and nesting, so siblings survive" {
    // `findKeyColon` doc: it "steps over string literals (honouring `\\`
    // escapes)" and stops at `,`/`}`/`]`; `skipValue` doc: it tracks the
    // quote that OPENED a string and the nesting depth, returning at the
    // first delimiter of the enclosing level. Each case breaks one of those
    // and would lose `c`. Mutation: four such mutants survived
    // (the F5 apostrophe case among them -- its fix had no test that looked
    // at the keys after it).
    try expectSiblingsSurvive("{a b \"x\\\"y:z\", c: 1}", &.{.{ "c", 1 }});
    try expectSiblingsSurvive("{a b: \"don't\", c: 2, d: 3}", &.{ .{ "c", 2 }, .{ "d", 3 } });
    try expectSiblingsSurvive("{a b: {p: 1, q: 2}, c: 3}", &.{.{ "c", 3 }});
    try expectSiblingsSurvive("{x: {a b: 1}, c: 4}", &.{.{ "c", 4 }});
}

test "error recovery: a huge malformed key yields a capped message" {
    // `message_fragment_max` (30) caps every raw fragment quoted in a
    // diagnostic (W2 F10). Mutation: an uncapped `trimForMessage`
    // survived. 200 `k`s in, at most 30 of them in the message.
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{" ++ strRepeat("k", 200) ++ " x: 1}");
    defer alloc.free(out);
    try std.testing.expect(std.mem.find(u8, out, strRepeat("k", message_fragment_max + 1)) == null);
    try std.testing.expect(std.mem.find(u8, out, strRepeat("k", message_fragment_max)) != null);
}

test "numeric literals: every JSON5 form becomes a plain JSON number" {
    const cases = [_][2][]const u8{
        .{ "[0x1A]", "[26]" },
        .{ "[-0xff]", "[-255]" },
        .{ "[0X1a]", "[26]" }, // upper-case X
        .{ "[+0x1]", "[1]" },
        .{ "[0x0]", "[0]" },
        .{ "[-0x0]", "[-0]" },
        .{ "[0x000ff]", "[255]" }, // leading zeros after the prefix carry no value
        .{ "[0xDEADbeef]", "[3735928559]" },
        .{ "[0xc8e4]", "[51428]" }, // `e` is a hex digit here, not an exponent
        .{ "[.5]", "[0.5]" },
        .{ "[5.]", "[5]" },
        .{ "[-.5]", "[-0.5]" },
        .{ "[+.5]", "[0.5]" },
        .{ "[+1]", "[1]" },
        .{ "[+0.0]", "[0.0]" },
        .{ "[.5e3]", "[0.5e3]" },
        .{ "[5.e2]", "[5e2]" }, // the JSON5 grammar allows `5.` before an exponent
        .{ "[-5.E-2]", "[-5E-2]" },
        .{ "[+1.5e+2]", "[1.5e+2]" },
        // already-valid numbers come out byte-identical
        .{ "[1, 2.5, -3, 0, -0, 1e10, 2E-3, 0.5]", "[1, 2.5, -3, 0, -0, 1e10, 2E-3, 0.5]" },
        .{ "5.", "5" }, // top level
        .{ "{a: .5, b: 0x10, c: +1}", "{\"a\": 0.5, \"b\": 16, \"c\": 1}" },
        .{ "{\"a\": [.5, {b: -.5}]}", "{\"a\": [0.5, {\"b\": -0.5}]}" },
    };
    for (cases) |c| try expectRewrite(c[0], c[1]);
}

test "numeric literals: a hex value of any length becomes its exact decimal integer" {
    const alloc = std.testing.allocator;
    // 2^64 - 1, 2^64 and 2^128 - 1 — past u64, still exact (not a rounded float).
    try expectRewrite("[0xFFFFFFFFFFFFFFFF]", "[18446744073709551615]");
    try expectRewrite("[0x10000000000000000]", "[18446744073709551616]");
    var buf: [64]u8 = undefined;
    const max128 = try std.mem.print(&buf, "[{d}]", .{std.math.maxInt(u128)});
    try expectRewrite("[0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF]", max128);

    // The largest accepted literal — 256 significant digits, 2^1024 - 1 — is
    // checked against an independent bignum rather than a typed-in constant.
    const digits = strRepeat("F", hex_digits_max);
    const out = try preprocess(alloc, "[0x" ++ digits ++ "]");
    defer alloc.free(out);
    try std.testing.expectEqual(@as(u8, '['), out[0]);
    try std.testing.expectEqual(@as(u8, ']'), out[out.len - 1]);
    var got = try std.math.big.int.Managed.init(alloc);
    defer got.deinit();
    try got.setString(10, out[1 .. out.len - 1]);
    var want = try std.math.big.int.Managed.init(alloc);
    defer want.deinit();
    try want.setString(16, digits);
    try std.testing.expect(got.eql(want));
    // …and the same value with leading zeros in front of it.
    const padded = try preprocess(alloc, "[0x00000" ++ digits ++ "]");
    defer alloc.free(padded);
    try std.testing.expectEqualStrings(out, padded);
}

test "numeric literals: a hex value beyond 256 significant digits is an error, not a rounding" {
    const alloc = std.testing.allocator;
    const src = "[0x1" ++ strRepeat("0", hex_digits_max) ++ "]"; // 257 digits
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.HexLiteralTooLarge, preprocessWithOptions(alloc, src, .{ .diagnostic = &diag }));
    try std.testing.expectEqual(@as(usize, 1), diag.line);
    try std.testing.expectEqual(@as(usize, 2), diag.col);
    try std.testing.expectEqual(@as(usize, 1), diag.offset);
    try std.testing.expectEqual(src.len - 2, diag.len); // `0x1000…`, no brackets
    try std.testing.expect(diag.message.len > 0);
    try std.testing.expectEqualStrings("", diag.hint);
    // The annotated entry never fails: verbatim, and `std.json` refuses it.
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    try std.testing.expectEqualStrings(src, r.out);
    try std.testing.expect(!jsonParses(alloc, r.out));
}

test "numeric literals: a hostile megabyte-class hex literal is refused cheaply, output stays bounded" {
    const alloc = std.testing.allocator;
    const big = try alloc.alloc(u8, 200_000);
    defer alloc.free(big);
    @memset(big, 'F');
    const src = try std.mem.concat(alloc, u8, &.{ "[0x", big, "]" });
    defer alloc.free(src);
    try std.testing.expectError(error.HexLiteralTooLarge, preprocess(alloc, src));
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    try std.testing.expectEqual(src.len, r.out.len);
}

test "numeric literals: malformed ones pass through whole, for std.json to reject" {
    // Not a single fragment may be re-scanned as a number of its own:
    // `0x1.5` must not become `1` + `.5` -> `10.5`.
    const alloc = std.testing.allocator;
    const cases = [_][]const u8{
        "[01]", // JSON5 forbids a leading zero, and so must the output
        "[-01]",
        "[0x]",
        "[0xG]",
        "[0x1.5]",
        "[1.2.3]",
        "[.]",
        "[1e]",
        "[1e+]",
        "[+]",
        "[-.e5]",
        "[1abc]",
        "[..5]",
        "[00.5]",
    };
    for (cases) |src| {
        try expectRewrite(src, src);
        try std.testing.expect(!jsonParses(alloc, src));
    }
}

test "numeric literals: a stray sign or word keeps its old handling" {
    // `-foo` is not a number: the `-` goes through alone and `foo` is a bare
    // identifier again (the annotated entry wraps and reports it).
    const alloc = std.testing.allocator;
    const plain = try preprocess(alloc, "[-foo]");
    defer alloc.free(plain);
    try std.testing.expectEqualStrings("[-foo]", plain);
    const r = try preprocessAnnotated(alloc, "{a: -foo}");
    defer alloc.free(r.out);
    try std.testing.expect(std.mem.find(u8, r.out, "$err_1") != null);
}

test "non-finite numbers: an error by default, with a line and a message" {
    const alloc = std.testing.allocator;
    const cases = [_][]const u8{ "[Infinity]", "[-Infinity]", "[+Infinity]", "[NaN]", "[-NaN]", "[+NaN]", "NaN", "{a: Infinity}" };
    for (cases) |src| {
        var diag: Diagnostic = .{};
        try std.testing.expectError(error.NonFiniteNumber, preprocessWithOptions(alloc, src, .{ .diagnostic = &diag }));
        try std.testing.expectEqual(@as(usize, 1), diag.line);
        // The literal, sign included, is exactly what offset/len cover.
        const lit = src[diag.offset..][0..diag.len];
        try std.testing.expect(std.mem.endsWith(u8, lit, "Infinity") or std.mem.endsWith(u8, lit, "NaN"));
        try std.testing.expect(lit.len <= "+Infinity".len);
        try std.testing.expectEqual(diag.offset + 1, diag.col); // single line: col = offset + 1
        // The integrator's advice lives in `hint`, the end user's text in `message`.
        try std.testing.expect(std.mem.find(u8, diag.message, ".quoted") == null);
        try std.testing.expect(std.mem.find(u8, diag.hint, ".quoted") != null);
        try std.testing.expectError(error.NonFiniteNumber, preprocess(alloc, src)); // no diagnostic asked for
    }
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.NonFiniteNumber, preprocessWithOptions(alloc, "{\n  a: 1,\n  b: NaN,\n}", .{ .diagnostic = &diag }));
    try std.testing.expectEqual(@as(usize, 3), diag.line);
    try std.testing.expectEqual(@as(usize, 6), diag.col);
    try std.testing.expectEqual(@as(usize, 3), diag.len);
    // The column counts bytes: `é` (2 bytes) before the literal moves it by two.
    const multibyte = "{\n  'é': -Infinity}";
    try std.testing.expectError(error.NonFiniteNumber, preprocessWithOptions(alloc, multibyte, .{ .diagnostic = &diag }));
    try std.testing.expectEqual(@as(usize, 2), diag.line);
    try std.testing.expectEqual(@as(usize, 9), diag.col);
    try std.testing.expectEqualStrings("-Infinity", multibyte[diag.offset..][0..diag.len]);
}

test "non-finite numbers: the annotated entry passes them through, so recovery never changes the verdict" {
    const alloc = std.testing.allocator;
    const cases = [_][]const u8{ "[NaN]", "[-Infinity]", "[+Infinity]", "{a: Infinity}", "{a: -NaN}" };
    for (cases) |src| {
        const r = try preprocessAnnotated(alloc, src);
        defer alloc.free(r.out);
        try std.testing.expect(std.mem.find(u8, r.out, "$err") == null);
        try std.testing.expect(!jsonParses(alloc, r.out));
    }
    try std.testing.expectEqual(@as(usize, 1), (try annotatedNextId(alloc, "[NaN]")));
}

fn annotatedNextId(alloc: std.mem.Allocator, src: []const u8) !usize {
    const r = try preprocessAnnotated(alloc, src);
    defer alloc.free(r.out);
    return r.next_id;
}

test "non_finite = .quoted: rewritten to the strings Infinity, -Infinity, NaN" {
    const q: Options = .{ .non_finite = .quoted };
    try expectRewriteOpts(
        "[Infinity, -Infinity, +Infinity, NaN, -NaN, +NaN]",
        q,
        "[\"Infinity\", \"-Infinity\", \"Infinity\", \"NaN\", \"NaN\", \"NaN\"]",
    );
    try expectRewriteOpts("{a: NaN, b: -Infinity}", q, "{\"a\": \"NaN\", \"b\": \"-Infinity\"}");
    try expectRewriteOpts("NaN", q, "\"NaN\"");
    // keys are identifiers, not numbers
    try expectRewriteOpts("{Infinity: 1, NaN: 2}", q, "{\"Infinity\": 1, \"NaN\": 2}");
    // glued to a longer identifier it is no non-finite word: left alone, still invalid
    const alloc = std.testing.allocator;
    const glued = try preprocessWithOptions(alloc, "[Infinityx]", q);
    defer alloc.free(glued);
    try std.testing.expectEqualStrings("[Infinityx]", glued);
    try std.testing.expect(!jsonParses(alloc, glued));
    // the other numeric rewrites are independent of the option
    try expectRewriteOpts("[.5, 0x10, +1]", q, "[0.5, 16, 1]");
}

test "the same bytes inside strings, comments and keys are never rewritten" {
    const alloc = std.testing.allocator;
    const src =
        "{\"a\": \".5 0x1A +1 5. Infinity -NaN\", 'b': '.5 0x1A +1 5. NaN',\n" ++
        "  // .5 0x1A +1 Infinity NaN\n" ++
        "  c: 1, /* .5 0x1A +1 Infinity NaN */ d: 2,\n" ++
        "  \"0x1A\": 3, '.5': 4, 'NaN': 5, e: [ 'Infinity', \".5\" ] }";
    inline for (.{ NonFinite.reject, NonFinite.quoted }) |mode| {
        inline for (.{ false, true }) |annotated| {
            const options: Options = .{ .non_finite = mode };
            const out = if (annotated) blk: {
                const r = try preprocessAnnotatedWithOptions(alloc, src, options);
                break :blk r.out;
            } else try preprocessWithOptions(alloc, src, options);
            defer alloc.free(out);
            const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
            defer parsed.deinit();
            const o = parsed.value.object;
            try std.testing.expectEqual(@as(usize, 8), o.count());
            try std.testing.expectEqualStrings(".5 0x1A +1 5. Infinity -NaN", o.get("a").?.string);
            try std.testing.expectEqualStrings(".5 0x1A +1 5. NaN", o.get("b").?.string);
            try std.testing.expectEqual(@as(i64, 1), o.get("c").?.integer);
            try std.testing.expectEqual(@as(i64, 2), o.get("d").?.integer);
            try std.testing.expectEqual(@as(i64, 3), o.get("0x1A").?.integer);
            try std.testing.expectEqual(@as(i64, 4), o.get(".5").?.integer);
            try std.testing.expectEqual(@as(i64, 5), o.get("NaN").?.integer);
            try std.testing.expectEqualStrings("Infinity", o.get("e").?.array.items[0].string);
            try std.testing.expectEqualStrings(".5", o.get("e").?.array.items[1].string);
        }
    }
}

const line_terminators = [_][]const u8{ "\n", "\r\n", "\r", "\u{2028}", "\u{2029}" };

test "line continuation: backslash + any line terminator disappears from a string" {
    const alloc = std.testing.allocator;
    inline for (line_terminators) |lt| {
        try expectRewrite("[\"ab\\" ++ lt ++ "cd\"]", "[\"abcd\"]");
        try expectRewrite("['ab\\" ++ lt ++ "cd']", "[\"abcd\"]");
        // two in a row, and one at the very start and end of the string
        try expectRewrite("[\"\\" ++ lt ++ "a\\" ++ lt ++ "\\" ++ lt ++ "b\\" ++ lt ++ "\"]", "[\"ab\"]");
        // as the value of a key, in the annotated entry's object branch too
        try expectRewrite("{k: 'x\\" ++ lt ++ "y'}", "{\"k\": \"xy\"}");
    }
    // CRLF is ONE terminator: nothing of it may survive as an escape or a raw byte.
    const out = try preprocess(alloc, "[\"a\\\r\nb\"]");
    defer alloc.free(out);
    const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    defer parsed.deinit();
    try std.testing.expectEqualStrings("ab", parsed.value.array.items[0].string);
}

test "line continuation: only a REAL backslash starts one, and only inside a string" {
    // `\\` is an escaped backslash, so the newline after it is a raw one:
    // untouched (and std.json rejects the raw control byte).
    const alloc = std.testing.allocator;
    const raw = "[\"a\\\\\nb\"]";
    const out = try preprocess(alloc, raw);
    defer alloc.free(out);
    try std.testing.expectEqualStrings(raw, out);
    try std.testing.expect(!jsonParses(alloc, out));
    // an ordinary escape stays an escape
    try expectRewrite("[\"a\\nb\"]", "[\"a\\nb\"]");
    // a comment has no continuation: the backslash-newline ends it like any newline
    inline for (line_terminators) |lt| {
        const o2 = try preprocess(alloc, "[1, // c \\" ++ lt ++ "2]");
        defer alloc.free(o2);
        const p = try std.json.parseFromSlice(std.json.Value, alloc, o2, .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(usize, 2), p.value.array.items.len);
    }
    // a truncated backslash-terminator at end of input must not read out of bounds
    _ = try annotatedNextId(alloc, "\"ab\\\xE2\x80");
    const t = try preprocess(alloc, "['ab\\\xE2");
    alloc.free(t);
    const t2 = try preprocess(alloc, "\"ab\\");
    alloc.free(t2);
}

const ws_kinds = [_][]const u8{
    "\x0B", // vertical tab
    "\x0C", // form feed
    "\u{00A0}", // NBSP
    "\u{FEFF}", // BOM / ZWNBSP
    "\u{2028}", // LINE SEPARATOR
    "\u{2029}", // PARAGRAPH SEPARATOR
    "\u{1680}", // Ogham space mark (Zs)
    "\u{2000}", // en quad (Zs)
    "\u{2003}", // em space (Zs)
    "\u{200A}", // hair space (Zs)
    "\u{202F}", // narrow NBSP (Zs)
    "\u{205F}", // medium mathematical space (Zs)
    "\u{3000}", // ideographic space (Zs)
};

test "JSON5 whitespace between tokens becomes a plain space" {
    const alloc = std.testing.allocator;
    inline for (ws_kinds) |ws| {
        try expectRewrite("[1," ++ ws ++ "2]", "[1, 2]");
        try expectRewrite("[" ++ ws ++ "1" ++ ws ++ "]", "[ 1 ]");
        try expectRewrite("{" ++ ws ++ "a: 1}", "{ \"a\": 1}");
        // between an unquoted key and its colon the key must still be a key.
        // (U+2028/U+2029 are line terminators, and `preprocess` deliberately
        // ends an unquoted key at a newline — see its key peek.)
        if (comptime !(std.mem.eql(u8, ws, "\u{2028}") or std.mem.eql(u8, ws, "\u{2029}"))) {
            try expectRewrite("{a" ++ ws ++ ": 1}", "{\"a\" : 1}");
        }
        try expectRewrite("{\"a\":" ++ ws ++ "1," ++ ws ++ "}", "{\"a\": 1}");
        // and the result is a document std.json reads
        const out = try preprocess(alloc, ws ++ "{" ++ ws ++ "a:" ++ ws ++ "[" ++ ws ++ "1" ++ ws ++ "]" ++ ws ++ "}" ++ ws);
        defer alloc.free(out);
        const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(@as(i64, 1), parsed.value.object.get("a").?.array.items[0].integer);
    }
}

test "JSON5 whitespace is left alone inside strings, and lookalikes are not whitespace" {
    const alloc = std.testing.allocator;
    const inside = "[\"a\u{00A0}b\u{FEFF}c\u{2028}d\u{3000}e\"]";
    try expectRewrite(inside, inside);
    try expectRewrite("['a\u{00A0}b']", "[\"a\u{00A0}b\"]");
    // U+200B (zero width space) and U+00A1 are NOT Zs: rewriting them would
    // accept a document JSON5 rejects.
    inline for (.{ "\u{200B}", "\u{00A1}", "\u{2027}", "\u{180E}", "\u{3001}" }) |odd| {
        try expectRewrite("[" ++ odd ++ "1]", "[" ++ odd ++ "1]");
        try std.testing.expect(!jsonParses(alloc, "[" ++ odd ++ "1]"));
    }
    // U+2028/U+2029 end a `//` comment (they are JSON5 line terminators)
    inline for (.{ "\u{2028}", "\u{2029}" }) |lt| {
        const out = try preprocess(alloc, "[1, // c" ++ lt ++ "2]");
        defer alloc.free(out);
        const parsed = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
        defer parsed.deinit();
        try std.testing.expectEqual(@as(usize, 2), parsed.value.array.items.len);
    }
    // truncated multi-byte sequences at end of input: no panic, no rewrite
    inline for (ws_kinds) |ws| {
        inline for (0..ws.len) |k| {
            const src = "[1," ++ ws[0..k];
            const out = try preprocess(alloc, src);
            alloc.free(out);
            const r = try preprocessAnnotated(alloc, src);
            alloc.free(r.out);
        }
    }
}

test "std.json reads the rewritten output of a combined document into a typed struct" {
    const alloc = std.testing.allocator;
    const Cfg = struct {
        timeout: f64,
        retries: i32,
        mask: u64,
        neg: i64,
        half: f64,
        ratio: f64,
        big: f64,
        inf: f64,
        ninf: f64,
        pinf: f64,
        nan: f64,
        name: []const u8,
        tags: []const []const u8,
    };
    const src =
        "\u{FEFF}{ // a JSON5 config\n" ++
        "  timeout:\u{00A0}.5,\n" ++
        "  retries: +3,\x0C\n" ++
        "  mask: 0xDEADbeef,\n" ++
        "  neg: -0x10,\n" ++
        "  half: 5.,\n" ++
        "  ratio: -.25e1,\n" ++
        "  big: 0xFFFFFFFFFFFFFFFFFF, /* 2^72 - 1 */\n" ++
        "  inf: Infinity,\n" ++
        "  ninf: -Infinity,\n" ++
        "  pinf: +Infinity,\n" ++
        "  nan: NaN,\n" ++
        "  name: 'multi\\\r\nline',\u{2028}\n" ++
        "  tags: ['a', \"b\", 'c\\\u{2029}d',],\n" ++
        "}";
    // the default refuses, with the reason
    var diag: Diagnostic = .{};
    try std.testing.expectError(error.NonFiniteNumber, preprocessWithOptions(alloc, src, .{ .diagnostic = &diag }));
    try std.testing.expectEqual(@as(usize, 9), diag.line);
    try std.testing.expectEqual(@as(usize, 8), diag.col);
    try std.testing.expectEqualStrings("Infinity", src[diag.offset..][0..diag.len]);

    inline for (.{ false, true }) |annotated| {
        const options: Options = .{ .non_finite = .quoted };
        const out = if (annotated) blk: {
            const r = try preprocessAnnotatedWithOptions(alloc, src, options);
            break :blk r.out;
        } else try preprocessWithOptions(alloc, src, options);
        defer alloc.free(out);
        const parsed = try std.json.parseFromSlice(Cfg, alloc, out, .{});
        defer parsed.deinit();
        const v = parsed.value;
        try std.testing.expectEqual(@as(f64, 0.5), v.timeout);
        try std.testing.expectEqual(@as(i32, 3), v.retries);
        try std.testing.expectEqual(@as(u64, 0xDEADBEEF), v.mask);
        try std.testing.expectEqual(@as(i64, -16), v.neg);
        try std.testing.expectEqual(@as(f64, 5.0), v.half);
        try std.testing.expectEqual(@as(f64, -2.5), v.ratio);
        try std.testing.expectEqual(@as(f64, 0x1p72), v.big);
        try std.testing.expect(std.math.isInf(v.inf) and v.inf > 0);
        try std.testing.expect(std.math.isInf(v.ninf) and v.ninf < 0);
        try std.testing.expect(std.math.isInf(v.pinf) and v.pinf > 0);
        try std.testing.expect(std.math.isNan(v.nan));
        try std.testing.expectEqualStrings("multiline", v.name);
        try std.testing.expectEqual(@as(usize, 3), v.tags.len);
        try std.testing.expectEqualStrings("cd", v.tags[2]);
    }
}

test "the two entry points agree on whether the new forms parse" {
    const alloc = std.testing.allocator;
    const inputs = [_][]const u8{
        "[.5, 0x1A, +1, 5.]",   "[0x1.5]",     "[1.2.3]",    "[NaN]",
        "{a: Infinity, b: .5}", "['a\\\nb']",  "[1,\x0C2]",  "{a b: .5}",
        "[0x]",                 "[-Infinity]", "{a: -foo}",  "[+]",
        "{\"a\": 0xFF, }",      "[1/*c*/.5]",  "[.5/*c*/2]", "\u{FEFF}[1]",
    };
    inline for (.{ NonFinite.reject, NonFinite.quoted }) |mode| {
        for (inputs) |src| {
            const options: Options = .{ .non_finite = mode };
            const plain_ok = if (preprocessWithOptions(alloc, src, options)) |o| blk: {
                defer alloc.free(o);
                break :blk jsonParses(alloc, o);
            } else |_| false;
            const r = try preprocessAnnotatedWithOptions(alloc, src, options);
            defer alloc.free(r.out);
            try std.testing.expectEqual(plain_ok, jsonParses(alloc, r.out));
        }
    }
}

// ── found by the reference JSON5 oracle (ref_oracle_test.zig), ───

fn expectValue(input: []const u8, want_json: []const u8) !void {
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, input);
    defer alloc.free(out);
    const got = try std.json.parseFromSlice(std.json.Value, alloc, out, .{});
    defer got.deinit();
    const want = try std.json.parseFromSlice(std.json.Value, alloc, want_json, .{});
    defer want.deinit();
    var a: std.Io.Writer.Allocating = .init(alloc);
    defer a.deinit();
    var b: std.Io.Writer.Allocating = .init(alloc);
    defer b.deinit();
    try std.json.Stringify.value(got.value, .{}, &a.writer);
    try std.json.Stringify.value(want.value, .{}, &b.writer);
    try std.testing.expectEqualStrings(b.written(), a.written());
}

fn expectRefusedByBoth(input: []const u8) !void {
    const alloc = std.testing.allocator;
    const plain = try preprocess(alloc, input);
    defer alloc.free(plain);
    try std.testing.expect(!jsonParses(alloc, plain));
    const r = try preprocessAnnotated(alloc, input);
    defer alloc.free(r.out);
    try std.testing.expect(!jsonParses(alloc, r.out));
}

test "strings: the JSON5 escapes JSON lacks become their characters" {
    // \v \0 \xHH were copied as the two bytes they were, and std.json refused
    // the valid document; so did \q (a NonEscapeCharacter, the character
    // itself), \é, and \' inside a double-quoted string.
    try expectValue("['\\v', '\\0', '\\x41\\xe9', '\\q\\é', \"\\'\", '\\/']", "[\"\\u000b\", \"\\u0000\", \"A\\u00e9\", \"q\\u00e9\", \"'\", \"/\"]");
    // Not escapes in JSON5, still refused: \1..\9, \0 before a digit, a short \x.
    try expectRefusedByBoth("['\\1']");
    try expectRefusedByBoth("['\\01']");
    try expectRefusedByBoth("['\\x4']");
}

test "unquoted keys: non-ASCII identifier characters and \\u escapes" {
    // Only ASCII was taken; these went into $err_trace recovery.
    try expectValue("{é: 1, π: 2, a\\u0062: 3, a\u{200C}: 4, Z\u{0300}: 5}", "{\"é\": 1, \"π\": 2, \"ab\": 3, \"a\u{200C}\": 4, \"Z\u{0300}\": 5}");
    // An escape that spells a non-identifier character is not an identifier.
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{\\u0020: 1}");
    defer alloc.free(out);
    try std.testing.expect(std.mem.find(u8, out, "$err_trace_") != null);
}

test "unquoted keys: a comment between the key and its colon" {
    try expectValue("{a /* c */: 1, b // c\n: 2}", "{\"a\": 1, \"b\": 2}");
    const alloc = std.testing.allocator;
    const r = try preprocessAnnotated(alloc, "{a /* c */: 1}");
    defer alloc.free(r.out);
    try std.testing.expect(std.mem.find(u8, r.out, "$err") == null);
}

test "a truncated document is refused, not completed" {
    // EOF auto-close closed whatever was open, so a config cut off mid-write
    // read as a complete one with fewer entries.
    try expectRefusedByBoth("{\"servers\": [{\"host\": \"a\"}");
    try expectRefusedByBoth("[1, 2");
    try expectRefusedByBoth("{");
    // ...while recovery that already happened still closes what it opened.
    const alloc = std.testing.allocator;
    const out = try preprocess(alloc, "{a b");
    defer alloc.free(out);
    try std.testing.expect(jsonParses(alloc, out));
}

test "numbers: a dropped + never joins two numbers into one" {
    // `1+2` came out `12`, `1.+3` `13`.
    try expectRefusedByBoth("[1+2]");
    try expectRefusedByBoth("1.+3");
    try expectValue("[+1, +.5]", "[1, 0.5]");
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

test "diagnostic prefix stays short whatever runs of '_' the input holds (no-panic sweep J-1)" {
    const gpa = std.testing.allocator;
    // A 64 KiB run of '_' after the base, then 64 malformed keys: the prefix
    // used to be one longer than that run and was copied into every entry.
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "{\"$err_trace_");
    try src.appendNTimes(gpa, '_', 64 * 1024);
    try src.appendSlice(gpa, "1\": 0, \"$err_");
    try src.appendNTimes(gpa, '_', 64 * 1024);
    try src.appendSlice(gpa, "1\": 0, \"$err_trace_x\": 0");
    for (0..64) |_| try src.appendSlice(gpa, ", a b: 1");
    try src.appendSlice(gpa, "}");
    const out = try preprocess(gpa, src.items);
    defer gpa.free(out);
    try std.testing.expect(out.len < 2 * src.items.len);
    try std.testing.expect(jsonParses(gpa, out));
    // No run is a colliding one (the long ones are far past √(2·len), the
    // `$err_trace_x` one is not followed by a digit), so the bare base is used.
    try std.testing.expect(std.mem.find(u8, out, "\"$err_trace_1\": ") != null);
    const r = try preprocessAnnotated(gpa, src.items);
    defer gpa.free(r.out);
    try std.testing.expect(r.out.len < 2 * src.items.len);
    // Still collision-free: the input's own keys keep their values.
    const parsed = try std.json.parseFromSlice(std.json.Value, gpa, out, .{});
    defer parsed.deinit();
    try std.testing.expectEqual(@as(usize, 3 + 64), parsed.value.object.count());
}

// ── survivors of the whole-module mutation run ──────────────────────
// Each test below pins a guard no earlier test looked at; the comment names it.

fn msHas(out: []const u8, needle: []const u8) !void {
    std.testing.expect(std.mem.find(u8, out, needle) != null) catch |e| {
        std.debug.print("out: {s}\nwant a substring: {s}\n", .{ out, needle });
        return e;
    };
}

fn msPlain(src: []const u8, needle: []const u8) !void {
    const gpa = std.testing.allocator;
    const out = try preprocess(gpa, src);
    defer gpa.free(out);
    try msHas(out, needle);
}

fn msAnn(src: []const u8, needle: []const u8) !void {
    const gpa = std.testing.allocator;
    const r = try preprocessAnnotated(gpa, src);
    defer gpa.free(r.out);
    try msHas(r.out, needle);
}

/// The document is taken by the single-pass reader (and read the same).
fn msTaken(src: []const u8, opts: ParseOptions) !void {
    const gpa = std.testing.allocator;
    const before = directTaken();
    const p = try parseFromSlice(std.json.Value, gpa, src, opts);
    p.deinit();
    try std.testing.expectEqual(before + 1, directTaken());
}

fn msRefusedValue(src: []const u8) !void {
    const gpa = std.testing.allocator;
    if (parseFromSlice(std.json.Value, gpa, src, .{})) |p| {
        p.deinit();
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "SourceMap.record and sourceOffset: every branch of the point list" {
    const gpa = std.testing.allocator;
    var m: SourceMap = .{};
    defer m.deinit(gpa);
    try m.record(gpa, 0, 0);
    try m.record(gpa, 0, 5); // nothing emitted since: the later token owns offset 0
    try std.testing.expectEqual(@as(usize, 1), m.points.items.len);
    try std.testing.expectEqual(@as(usize, 5), m.points.items[0].src);
    try m.record(gpa, 2, 10);
    try m.record(gpa, 5, 15);
    try m.record(gpa, 3, 20); // output past 3 was taken back: (5, 15) goes, (2, 10) stays
    try std.testing.expectEqual(@as(usize, 3), m.points.items.len);
    try std.testing.expectEqual(@as(usize, 2), m.points.items[1].out);
    try std.testing.expectEqual(@as(usize, 10), m.points.items[1].src);
    try std.testing.expectEqual(@as(usize, 3), m.points.items[2].out);
    try std.testing.expectEqual(@as(usize, 20), m.points.items[2].src);
    try std.testing.expectEqual(@as(usize, 10), m.sourceOffset(2));
    try std.testing.expectEqual(@as(usize, 22), m.sourceOffset(5)); // past the last point: verbatim

    // An empty map is the identity.
    var e: SourceMap = .{};
    try std.testing.expectEqual(@as(usize, 7), e.sourceOffset(7));

    // Before the first point: that point's source.
    var f: SourceMap = .{};
    defer f.deinit(gpa);
    try f.points.append(gpa, .{ .out = 5, .src = 100 });
    try std.testing.expectEqual(@as(usize, 100), f.sourceOffset(2));

    // A rewritten token's output may be longer than its source: never past
    // the next token's start minus one.
    var g: SourceMap = .{};
    defer g.deinit(gpa);
    try g.points.append(gpa, .{ .out = 0, .src = 0 });
    try g.points.append(gpa, .{ .out = 5, .src = 3 });
    try std.testing.expectEqual(@as(usize, 2), g.sourceOffset(4));
    try std.testing.expectEqual(@as(usize, 3), g.sourceOffset(5));
}

test "source map: a run of whitespace costs one point, not one per byte" {
    const gpa = std.testing.allocator;
    var m: SourceMap = .{};
    defer m.deinit(gpa);
    const out = try preprocessWithOptions(gpa, "[" ++ strRepeat(" ", 200) ++ "1]", .{ .source_map = &m });
    defer gpa.free(out);
    try std.testing.expect(m.points.items.len < 10);
}

test "parseFromSlice: opts.diagnostic wins over the one in json5 options, and a std.json error has no length" {
    const gpa = std.testing.allocator;
    var d1: Diagnostic = .{};
    var d2: Diagnostic = .{};
    if (parseFromSlice(std.json.Value, gpa, "[1,,]", .{ .diagnostic = &d1, .json5 = .{ .diagnostic = &d2 } })) |p| {
        p.deinit();
        return error.TestUnexpectedResult;
    } else |_| {}
    try std.testing.expect(d1.message.len > 0);
    try std.testing.expectEqual(@as(usize, 0), d1.len);
    try std.testing.expectEqual(@as(usize, 0), d2.message.len);
}

test "single-pass reader: takes whitespace after an opener, and a value of exactly max_value_len" {
    try msTaken("[ ]", .{});
    try msTaken("{ }", .{});
    var o: ParseOptions = .{};
    o.json.max_value_len = 5;
    try msTaken("[12345]", o);
    try msTaken("['abcde']", o);
    try msTaken("{abcde: 1}", o);
}

test "single-pass reader: what it must not accept" {
    // A raw CR is no string content (the reader had LF only in view).
    try msRefusedValue("\"a\rb\"");
    try msRefusedValue("'a\rb'");
    // A backslash at the very end, `\0` at the very end.
    try msRefusedValue("\"abc\\");
    try msRefusedValue("'abc\\");
    try msRefusedValue("\"\\0");
    // Every lone surrogate, at the edges of the range.
    try msRefusedValue("\"\\uD800\"");
    try msRefusedValue("\"\\uDBFF\"");
    try msRefusedValue("\"\\uDC00\"");
    try msRefusedValue("\"\\uDFFF\"");
    // ... and the code points next to it are ordinary.
    const gpa = std.testing.allocator;
    const p = try parseFromSlice(std.json.Value, gpa, "\"\\uD7FF\\uE000\"", .{});
    defer p.deinit();
    try std.testing.expectEqualStrings("\u{D7FF}\u{E000}", p.value.string);
}

test "isJsonNumber is RFC 8259's number, whatever emitNumber hands it" {
    const ok = [_][]const u8{ "0", "-0", "7", "10", "-12", "1.5", "0.25", "1e5", "1E5", "1e+5", "1e-5", "-1.5E-5", "12e0" };
    for (ok) |s| try std.testing.expect(isJsonNumber(s));
    const bad = [_][]const u8{ "", "-", "+1", ".5", "1.", "01", "1e", "1e+", "1.e5", "1e5.", "0x10", "Infinity", "1.5.5", "--1", "1 ", " 1" };
    for (bad) |s| {
        std.testing.expect(!isJsonNumber(s)) catch |e| {
            std.debug.print("isJsonNumber accepted {s}\n", .{s});
            return e;
        };
    }
}

test "diagnostic lines end at LF, CR, CRLF, U+2028 and U+2029" {
    const a = std.testing.allocator;
    const ends = [_][]const u8{ "\n", "\r", "\r\n", "\u{2028}", "\u{2029}" };
    for (ends) |nl| {
        // Two terminators, then the literal at column 3 of line 3.
        const src = try std.mem.concat(a, u8, &.{ "[", nl, "1,", nl, "  NaN]" });
        defer a.free(src);
        var d: Diagnostic = .{};
        try std.testing.expectError(error.NonFiniteNumber, preprocessWithOptions(a, src, .{ .diagnostic = &d }));
        try std.testing.expectEqual(@as(usize, 3), d.line);
        try std.testing.expectEqual(@as(usize, 3), d.col);

        const bad = try std.mem.concat(a, u8, &.{ "[", nl, "1,", nl, "  @]" });
        defer a.free(bad);
        var p: Diagnostic = .{};
        try std.testing.expectError(error.SyntaxError, parseFromSlice(std.json.Value, a, bad, .{ .diagnostic = &p }));
        try std.testing.expectEqual(@as(usize, 3), p.line);
        try std.testing.expectEqual(@as(usize, 3), p.col);

        var lines: LineCounter = .{};
        try std.testing.expectEqual(@as(usize, 2), lines.at(src, 1 + nl.len));
        try std.testing.expectEqual(@as(usize, 3), lines.at(src, src.len));
        try std.testing.expectEqual(@as(usize, 3), lineOf(src, src.len));
    }
    // A position between the CR and the LF of a pair is still on the first line.
    try std.testing.expectEqual(@as(usize, 1), lineOf("a\r\nb", 2));
}

test "LineCounter and lineOf: forward, backward, and past the end" {
    const s = "a\nb\nc\n";
    var lc: LineCounter = .{};
    try std.testing.expectEqual(@as(usize, 1), lc.at(s, 0));
    try std.testing.expectEqual(@as(usize, 2), lc.at(s, 2));
    try std.testing.expectEqual(@as(usize, 3), lc.at(s, 4));
    try std.testing.expectEqual(@as(usize, 4), lc.at(s, 99)); // clamped to the end
    try std.testing.expectEqual(@as(usize, 2), lc.at(s, 3)); // backwards: rescanned from byte 0
    try std.testing.expectEqual(@as(usize, 1), lineOf(s, 0));
    try std.testing.expectEqual(@as(usize, 3), lineOf(s, 5));
    try std.testing.expectEqual(@as(usize, 4), lineOf(s, 99));
}

test "lineTerminatorLen and skipJson5WsAndComments never read past the end" {
    try std.testing.expectEqual(@as(usize, 0), lineTerminatorLen("ab", 2));
    try std.testing.expectEqual(@as(usize, 1), lineTerminatorLen("a\r", 1));
    try std.testing.expectEqual(@as(usize, 2), lineTerminatorLen("a\r\nb", 1));
    try std.testing.expectEqual(@as(usize, 3), lineTerminatorLen("\u{2028}", 0));
    try std.testing.expectEqual(@as(usize, 0), skipJson5WsAndComments("/", 0));
    try std.testing.expectEqual(@as(usize, 0), skipJson5WsAndComments("/x", 0));
}

test "skipJson5WsAndComments and atUnterminatedComment: an unterminated /* stops the skip at its start" {
    // The documented contract: the skip stops AT the `/*`, it does not run to the end.
    try std.testing.expectEqual(@as(usize, 0), skipJson5WsAndComments("/* x", 0));
    try std.testing.expectEqual(@as(usize, 1), skipJson5WsAndComments(" /*", 0));
    try std.testing.expectEqual(@as(usize, 6), skipJson5WsAndComments("/* */ /* x", 0));
    try std.testing.expect(atUnterminatedComment("/*", 0));
    try std.testing.expect(atUnterminatedComment("a /* x", 2));
    try std.testing.expect(!atUnterminatedComment("/", 0)); // no byte after it: no read past the end
    try std.testing.expect(!atUnterminatedComment("/x", 0));
    try std.testing.expect(!atUnterminatedComment("b*", 0)); // `*` after a non-slash
    try std.testing.expect(!atUnterminatedComment("", 0));
}

test "an unquoted key followed by a lone slash or a stray star is recovered, a bare /* is refused" {
    try expectRefusedByBoth("{a /*");
    try msPlain("{a /", "$err_trace_1");
    try msAnn("{a /", "$err_1");
    try msPlain("{a / b: 1}", "$err_trace_1");
    try msAnn("{a / b: 1}", "$err_1");
    try msPlain("{a b*: 1}", "$err_trace_1");
    try msAnn("{a b*: 1}", "$err_1");
}

test "needsLeadingComma: after a value yes, after an opener, a comma or a colon no" {
    const cases = [_]struct { []const u8, bool }{
        .{ "", false },
        .{ "  ", false },
        .{ "{", false },
        .{ "{ ", false },
        .{ "[\t", false },
        .{ "a,\n", false },
        .{ "a:\r", false },
        .{ "a: ", false },
        .{ "1", true },
        .{ "\"x\" ", true },
        .{ "}\n\t", true },
    };
    for (cases) |c| try std.testing.expectEqual(c[1], needsLeadingComma(c[0]));
}

test "diagnosticPrefix: a run as long as the bound, a run at the end of the input, collisions" {
    const gpa = std.testing.allocator;
    // len 13: the bound is √26 + 2 = 7, and the run of 7 is not recorded.
    const a = try diagnosticPrefix(gpa, "$err_" ++ "_______" ++ "1", "$err_");
    defer gpa.free(a);
    try std.testing.expectEqualStrings("$err_", a);
    // The run ends with the input: no digit follows, nothing to read.
    const b = try diagnosticPrefix(gpa, "x$err__", "$err_");
    defer gpa.free(b);
    try std.testing.expectEqualStrings("$err_", b);
    // Runs 0 and 1 are taken by the input's own keys: two underscores more.
    const c = try diagnosticPrefix(gpa, "$err_1 $err__2", "$err_");
    defer gpa.free(c);
    try std.testing.expectEqualStrings("$err___", c);
}

test "identUnitLen: which escapes and which bytes are identifier parts" {
    const eq = std.testing.expectEqual;
    // Escapes that spell JSON5 whitespace, a line terminator or a surrogate half.
    const refused = [_][]const u8{
        "\\u00a0", "\\ufeff", "\\u1680", "\\u2000", "\\u200a", "\\u2028", "\\u2029",
        "\\u202f", "\\u205f", "\\u3000", "\\ud800", "\\udbff", "\\udc00", "\\udfff",
    };
    for (refused) |s| try eq(@as(usize, 0), identUnitLen(s, 0, true));
    // The code points next to every edge of those ranges.
    const taken = [_][]const u8{
        "\\u0080", "\\u00a1", "\\u167f", "\\u1fff", "\\u200b", "\\u2027", "\\u202e",
        "\\u2030", "\\u205e", "\\u3001", "\\ud7ff", "\\ue000", "\\ufefe",
    };
    for (taken) |s| try eq(@as(usize, 6), identUnitLen(s, 0, true));
    // ASCII spelled as an escape follows the ASCII rules.
    try eq(@as(usize, 6), identUnitLen("\\u005f", 0, true));
    try eq(@as(usize, 6), identUnitLen("\\u0024", 0, true));
    try eq(@as(usize, 0), identUnitLen("\\u0031", 0, true));
    try eq(@as(usize, 6), identUnitLen("\\u0031", 0, false));
    // Only `\u` is an escape.
    try eq(@as(usize, 0), identUnitLen("\\U0041", 0, true));
    // A multi-byte character that ends the input, a lead byte, a bad sequence.
    try eq(@as(usize, 2), identUnitLen("é", 0, true));
    try eq(@as(usize, 0), identUnitLen("\xff", 0, true));
    try eq(@as(usize, 0), identUnitLen("\xc3\x28", 0, true));
    try std.testing.expect(isIdentByte('_') and isIdentByte('$') and isIdentByte('7') and isIdentByte('Z'));
    try std.testing.expect(!isIdentByte('-') and !isIdentByte('.') and !isIdentByte(' '));
}

test "a key position left behind by a closer, a colon or a string does not turn later bytes into keys" {
    // After `}`, `[`, `]`, `:` the next token is not a key.
    try expectRewrite("{} x", "{} x");
    try expectRewrite("{[x]: 1}", "{[x]: 1}");
    try expectRewrite("{]x}", "{]x}");
    try expectRewrite("{: 1}", "{: 1}");
    // After a quoted key the next token is a colon; `b` is not another key.
    const gpa = std.testing.allocator;
    const dq = try preprocess(gpa, "{\"a\" b: 1}");
    defer gpa.free(dq);
    try std.testing.expectEqualStrings("{\"a\" b: 1}", dq);
    const sq = try preprocess(gpa, "{'a' b: 1}");
    defer gpa.free(sq);
    try std.testing.expectEqualStrings("{\"a\" b: 1}", sq);
    try msAnn("{\"a\" b: 1}", "missing comma before 'b'");
    try msAnn("{'a' b: 1}", "missing comma before 'b'");
}

test "lone and doubled commas stay where they are" {
    try expectRewrite(",]", ",]");
    try expectRewrite("[1,,]", "[1,,]");
    try expectRefusedByBoth("[\t,]");
    try expectRefusedByBoth("[\r,]");
}

test "a recovered document keeps its trailing comma out" {
    // `{a b: 1,` is cut off inside an object that recovery already opened.
    const gpa = std.testing.allocator;
    const plain = try preprocess(gpa, "{a b: 1,");
    defer gpa.free(plain);
    try std.testing.expect(jsonParses(gpa, plain));
    const ann = try preprocessAnnotated(gpa, "{a b: 1,");
    defer gpa.free(ann.out);
    try std.testing.expect(jsonParses(gpa, ann.out));
}

test "recovery messages: line, trimmed fragments and the counter, plain entry point" {
    try msPlain("{\n\n a b: 1 }", "a b: '1' --> malformed key at line 3");
    try msPlain("{\n a b }", "a b --> missing colon after key at line 2");
    // The value is trimmed of every kind of whitespace.
    try msPlain("{a b: 1 }", "a b: '1' --> malformed key at line 1");
    try msPlain("{a b: 1\t}", "a b: '1' --> malformed key at line 1");
    try msPlain("{a b: 1\r}", "a b: '1' --> malformed key at line 1");
    try msPlain("{a b: 1\n}", "a b: '1' --> malformed key at line 1");
    // A key the module cannot spell.
    try msPlain("{@a: 1, b: 2}", "\"$err_trace_1\": \"'@a: 1' --> key is not an identifier this module accepts, at line 1\"");
    try msPlain("{@a}", "'@a' --> key is not an identifier");
    // The colon after a comment is looked for after the comment.
    try msPlain("{a /* : */ b: 1}", "a /* : */ b: '1' --> malformed key at line 1");
    try msPlain("{a /* , */ b}", "a /* , */ b --> missing colon after key");
}

test "recovery messages: the same through the annotated entry point" {
    try msAnn("{a b: 1 }", "a b: '1' --> malformed key (whitespace in key) at line 1");
    try msAnn("{a\rb: 1}", "(newline in key)");
    try msAnn("{@a: 1, b: 2}", "\"$err_1\": \"'@a: 1' --> key is not an identifier this module accepts, at line 1\"");
    try msAnn("{@a}", "'@a' --> key is not an identifier");
    try msAnn("{a /* : */ b: 1}", "a /* : */ b: '1' --> malformed key");
    try msAnn("{a /* , */ b}", "a b --> missing colon after key at line 1");
    // A long tail is capped like a long key.
    try msAnn("{a " ++ strRepeat("b", 40) ++ "}", "a " ++ strRepeat("b", 30) ++ " --> missing colon after key at line 1");
    try msAnn("{a: " ++ strRepeat("x", 40) ++ "}", "'" ++ strRepeat("x", 30) ++ "' --> invalid literal");
    // An identifier is letters, digits and `_`, then optional whitespace before `:`.
    try msAnn("{a: foo_bar}", "'foo_bar' --> invalid literal");
    try msAnn("{a: foo1}", "'foo1' --> invalid literal");
    try msAnn("{a: 1 b : 2}", "missing comma before 'b'");
    try msAnn("{a: 1,\n b: 2\n c: 3}", "\"$err_1\": \"missing comma before 'c' at line 3\"");
}

test "findKeyColon stops at `}` and `]`, and steps over both kinds of string" {
    for ([_][]const u8{ "{a b} : 1", "{a b] : 1}" }) |src| {
        try msPlain(src, "missing colon after key");
        try msAnn(src, "missing colon after key");
    }
    try msPlain("{a b 'x:y' c: 1}", "'x:y' c: '1'");
    try msAnn("{a b 'x:y' c: 1}", "'x:y' c: '1'");
    try msPlain("{a b \"x:y\" c: 1}", "malformed key");
    try msAnn("{a b \"x:y\" c: 1}", "malformed key");
}

test "error recovery: a comma or a bracket inside the skipped value" {
    try expectSiblingsSurvive("{a b: \"x,y\", c: 1}", &.{.{ "c", 1 }});
    try expectSiblingsSurvive("{a b: 'x,y', c: 1}", &.{.{ "c", 1 }});
    try expectSiblingsSurvive("{a b: [1, 2], c: 3}", &.{.{ "c", 3 }});
    // The siblings survive a value cut in the middle too (the rest is recovered
    // as junk), so the message is what shows the value was skipped whole.
    try msPlain("{a b: \"x,y\", c: 1}", "a b: '\\\"x,y\\\"' --> malformed key at line 1");
    try msPlain("{a b: 'x,y', c: 1}", "a b: ''x,y'' --> malformed key at line 1");
    try msAnn("{a b: \"x,y\", c: 1}", "a b: '\\\"x,y\\\"' --> malformed key (whitespace in key) at line 1");
    try msAnn("{a b: [1, 2], c: 3}", "a b: '[1, 2]' --> malformed key (whitespace in key) at line 1");
    // The key is trimmed of the whitespace before its colon.
    try msPlain("{a b : 1}", "a b: '1' --> malformed key");
    try msAnn("{a b : 1}", "a b: '1' --> malformed key");
}

test "recovery messages never carry a raw control byte" {
    const gpa = std.testing.allocator;
    const inputs = [_][]const u8{
        "{a b: 1\r2}", "{a b: \x00}", "{a b: \x08}", "{a b: \x0b}", "{a b: \x0e}", "{a b: \x1f}",
    };
    for (inputs) |in| {
        const plain = try preprocess(gpa, in);
        defer gpa.free(plain);
        try std.testing.expect(jsonParses(gpa, plain));
        const ann = try preprocessAnnotated(gpa, in);
        defer gpa.free(ann.out);
        try std.testing.expect(jsonParses(gpa, ann.out));
    }
}

test "annotated: an unterminated string in an object is recovered, wherever it ends" {
    const gpa = std.testing.allocator;
    // The line of the message is the line the string STARTED on, even across
    // a line continuation (the string below spans two lines).
    const cases = [_]struct { src: []const u8, want: []const u8 }{
        .{ .src = "{a: \"x\\\ny\nz, b: 1}", .want = "unterminated string at line 1" },
        .{ .src = "{a: 'x\\\ny\nz, b: 1}", .want = "unterminated string at line 1" },
        .{ .src = "{a: \"x\\\ny", .want = "unterminated string at end of input (line 1)" },
        .{ .src = "{a: 'x\\\ny", .want = "unterminated string at end of input (line 1)" },
        // CR and LF each end it, in both kinds of string; the rest of the value is skipped.
        .{ .src = "{a: \"x\ry, b: 1}", .want = "unterminated string at line 1" },
        .{ .src = "{a: 'x\ny, b: 1}", .want = "unterminated string at line 1" },
        .{ .src = "{a: 'x\ry, b: 1}", .want = "unterminated string at line 1" },
        .{ .src = "{a: 'x", .want = "unterminated string at end of input (line 1)" },
    };
    for (cases) |c| {
        const r = try preprocessAnnotated(gpa, c.src);
        defer gpa.free(r.out);
        try std.testing.expect(jsonParses(gpa, r.out));
        try msHas(r.out, c.want);
    }
    // The skipped value does not take the next member with it.
    for ([_][]const u8{ "{a: \"x\ny, b: 1}", "{a: 'x\ny, b: 1}" }) |src| {
        const r = try preprocessAnnotated(gpa, src);
        defer gpa.free(r.out);
        const p = try std.json.parseFromSlice(std.json.Value, gpa, r.out, .{});
        defer p.deinit();
        try std.testing.expectEqual(@as(i64, 1), p.value.object.get("b").?.integer);
    }
    // Outside an object nothing is recovered: refused, as in `preprocess`.
    try expectRefusedByBoth("'a\nb'");
    try expectRefusedByBoth("'a\rb'");
    try expectRefusedByBoth("\"a\rb\"");
    try expectRefusedByBoth("\"x\\");
    try expectRefusedByBoth("'x\\");
}

test "annotated: queued value errors are flushed at the comma, before a missing comma, and dropped by a closing bracket" {
    const gpa = std.testing.allocator;
    const r = try preprocessAnnotated(gpa, "{a: foo, b: 1}");
    defer gpa.free(r.out);
    const p = try std.json.parseFromSlice(std.json.Value, gpa, r.out, .{});
    defer p.deinit();
    const keys = p.value.object.keys();
    try std.testing.expectEqual(@as(usize, 3), keys.len);
    try std.testing.expectEqualStrings("a", keys[0]);
    try std.testing.expectEqualStrings("$err_1", keys[1]);
    try std.testing.expectEqualStrings("b", keys[2]);
    // The error of `foo` comes out before the one for the missing comma.
    const q = try preprocessAnnotated(gpa, "{a: foo b: 1}");
    defer gpa.free(q.out);
    const pq = try std.json.parseFromSlice(std.json.Value, gpa, q.out, .{});
    defer pq.deinit();
    try msHas(pq.value.object.get("$err_1").?.string, "invalid literal");
    try msHas(pq.value.object.get("$err_2").?.string, "missing comma");
    // A `]` throws away what was queued before the array opened.
    const s = try preprocessAnnotated(gpa, "{a: foo [1], b: 2}");
    defer gpa.free(s.out);
    try std.testing.expect(std.mem.find(u8, s.out, "invalid literal") == null);
    // `NaN` is a keyword like `Infinity` (passed through, std.json refuses it).
    const n = try preprocessAnnotated(gpa, "{a: NaN}");
    defer gpa.free(n.out);
    try std.testing.expectEqualStrings("{\"a\": NaN}", n.out);
    // A missing comma outside an object is not recovered.
    const t = try preprocessAnnotated(gpa, "[1 b: 2]");
    defer gpa.free(t.out);
    try std.testing.expect(std.mem.find(u8, t.out, "$err") == null);
}

test "annotated: allocation failure at the first queued error of each kind of string" {
    for ([_][]const u8{ "{a: \"y\n, c: 1}", "{a: 'x" }) |in| {
        try failEveryAllocation(annotatedAndFree, in);
    }
}

test "an unterminated block comment comes out as it went in, last byte once" {
    try expectRewrite("{a: 1 /*cZ", "{\"a\": 1 /*cZ");
}

test "numbers glued to identifier characters stay whole, and a dropped + still separates" {
    try expectRewrite("[1_.5]", "[1_.5]");
    try expectRewrite("[1$.5]", "[1$.5]");
    try expectRewrite("[1a.5]", "[1a.5]");
    try expectRewrite("[0x1g.5]", "[0x1g.5]");
    try expectRewrite("[Infinity_]", "[Infinity_]");
    try expectRewrite("[Infinity$]", "[Infinity$]");
    try expectRefusedByBoth("[1+.5]");
    // An exponent without digits is not one; what follows is its own number.
    try expectRewrite("[1e+.5]", "[1e 0.5]");
}

test "unquoted key: a comment with `*/` right after `/*`, and an unterminated one" {
    try expectValue("{a /*/ x */ : 1}", "{\"a\": 1}");
    try msAnn("{a /*/ x */ : 1}", "\"a\"");
    const gpa = std.testing.allocator;
    const r = try preprocessAnnotated(gpa, "{a /*/ x */ : 1}");
    defer gpa.free(r.out);
    try std.testing.expect(std.mem.find(u8, r.out, "$err") == null);
    // `{a /* x` is refused, as an unterminated comment after a value is:
    // it is not junk before a colon to recover from.
    try expectRefusedByBoth("{a /* x");
    try expectRefusedByBoth("{a /* x\n: 1}");
    try expectRefusedByBoth("{a: 1} /* x");
    // A terminated comment and a `//` one still reach the colon.
    try expectValue("{a /* x */ : 1}", "{\"a\": 1}");
    try expectValue("{a // x\n: 1}", "{\"a\": 1}");
}

test "a key may not hold a character that ends the input half-way" {
    // `{é` ends in a complete character: the key is read, the document refused.
    try expectRefusedByBoth("{é");
}

test "strings: escapes whose text is pinned, in both entry points" {
    try expectRewrite("'\\/'", "\"\\/\"");
    try expectRewrite("'\\0", "\"\\u0000");
    try expectRewrite("'\\x4", "\"\\x4");
    try expectRewrite("'\\xG1'", "\"\\xG1\"");
    try expectRewrite("'\\x1G'", "\"\\x1G\"");
    try expectRewrite("'\\x4A\\xE9'", "\"\\u004a\\u00e9\"");
    // A space in a string is a space (the annotated entry point sends each byte through appendStringByte).
    try expectRewrite("['a b']", "[\"a b\"]");
}

test "strings past one vector: a control byte inside the first vector" {
    const gpa = std.testing.allocator;
    const pad: [40]u8 = @splat('p');
    const out = try preprocess(gpa, "'\x1f" ++ pad ++ "'");
    defer gpa.free(out);
    try std.testing.expectEqualStrings("\"\\u001f" ++ pad ++ "\"", out);
}

// ── nesting limit ─────────────────────────────────────────────────────

const DeepNode = struct { children: []const DeepNode = &.{} };

/// `n` objects, each holding one array (the next object inside it), closed again: `2 * n` containers deep.
fn deepDoc(gpa: std.mem.Allocator, n: usize) ![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    for (0..n) |_| try buf.appendSlice(gpa, "{children:[");
    for (0..n) |_| try buf.appendSlice(gpa, "]}");
    return buf.toOwnedSlice(gpa);
}

test "max_depth: preprocess accepts exactly the limit, one more is NestingTooDeep" {
    const gpa = std.testing.allocator;
    var d: Diagnostic = .{};
    // Arrays and objects each count one level.
    const ok_arr = try preprocessWithOptions(gpa, "[[]]", .{ .max_depth = 2 });
    gpa.free(ok_arr);
    const ok_obj = try preprocessWithOptions(gpa, "{a:{}}", .{ .max_depth = 2 });
    gpa.free(ok_obj);
    try std.testing.expectError(error.NestingTooDeep, preprocessWithOptions(gpa, "[[[]]]", .{ .max_depth = 2 }));
    try std.testing.expectError(error.NestingTooDeep, preprocessWithOptions(gpa, "{a:{b:{}}}", .{ .max_depth = 2 }));
    try std.testing.expectError(error.NestingTooDeep, preprocessWithOptions(gpa, "{a:[{}]}", .{ .max_depth = 2 }));
    // Siblings and closed containers do not accumulate.
    const sib = try preprocessWithOptions(gpa, "[[],[],[[]]]", .{ .max_depth = 3 });
    gpa.free(sib);
    const seq = try preprocessWithOptions(gpa, "{a:[],b:{},c:[]}", .{ .max_depth = 2 });
    gpa.free(seq);
    // 0 refuses every container but takes a scalar; null is no limit.
    try std.testing.expectError(error.NestingTooDeep, preprocessWithOptions(gpa, "[]", .{ .max_depth = 0 }));
    try std.testing.expectError(error.NestingTooDeep, preprocessWithOptions(gpa, "{}", .{ .max_depth = 0 }));
    const scalar = try preprocessWithOptions(gpa, "1", .{ .max_depth = 0 });
    gpa.free(scalar);
    const none = try preprocessWithOptions(gpa, "[[[[[[]]]]]]", .{});
    gpa.free(none);
    // The position is the first bracket over the limit.
    try std.testing.expectError(error.NestingTooDeep, preprocessWithOptions(gpa, "[\n  [\n    [1]]]", .{ .max_depth = 2, .diagnostic = &d }));
    try std.testing.expectEqual(@as(usize, 3), d.line);
    try std.testing.expectEqual(@as(usize, 5), d.col);
    try std.testing.expectEqual(@as(usize, 10), d.offset);
    try std.testing.expectEqual(@as(usize, 1), d.len);
    try std.testing.expect(d.message.len != 0);
    try std.testing.expect(d.hint.len != 0);
}

test "max_depth: recovery does not slip a container past the limit" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.NestingTooDeep, preprocessWithOptions(gpa, "{a b: 1, c: [[1]]}", .{ .max_depth = 2 }));
}

test "max_depth: a typed parse stops at 128 levels by default, before std recurses" {
    const gpa = std.testing.allocator;
    // The default counts every container: n objects each holding one array.
    const ok = try deepDoc(gpa, 64); // 128 containers
    defer gpa.free(ok);
    const p = try parseFromSlice(DeepNode, gpa, ok, .{});
    p.deinit();
    const over = try deepDoc(gpa, 65); // 130 containers; 129 is the first refused
    defer gpa.free(over);
    var d: Diagnostic = .{};
    try std.testing.expectError(error.NestingTooDeep, parseFromSlice(DeepNode, gpa, over, .{ .diagnostic = &d }));
    // Without a diagnostic too, and the offset is the 129th container, the 65th object (11 bytes per object+array pair).
    try std.testing.expectError(error.NestingTooDeep, parseFromSlice(DeepNode, gpa, over, .{}));
    try std.testing.expectEqual(@as(usize, 64 * 11), d.offset);
    try std.testing.expectEqual(@as(usize, 1), d.line);
    // `std.json`'s own errors keep their mapping.
    try std.testing.expectError(error.SyntaxError, parseFromSlice(DeepNode, gpa, "{children:[}", .{}));
}

test "max_depth: hostile depth is refused fast, typed; a raised limit and null are honoured" {
    const gpa = std.testing.allocator;
    // 1e5 levels of a self-referential T used to overflow the stack (SIGSEGV).
    const huge = try deepDoc(gpa, 100_000);
    defer gpa.free(huge);
    try std.testing.expectError(error.NestingTooDeep, parseFromSlice(DeepNode, gpa, huge, .{}));
    // The limit is the caller's to raise...
    const mid = try deepDoc(gpa, 200); // 400 containers
    defer gpa.free(mid);
    try std.testing.expectError(error.NestingTooDeep, parseFromSlice(DeepNode, gpa, mid, .{}));
    const p = try parseFromSlice(DeepNode, gpa, mid, .{ .max_depth = 400 });
    p.deinit();
    try std.testing.expectError(error.NestingTooDeep, parseFromSlice(DeepNode, gpa, mid, .{ .max_depth = 399 }));
    // ...or to lift.
    const q = try parseFromSlice(DeepNode, gpa, mid, .{ .max_depth = null });
    q.deinit();
}

test "max_depth: a std.json.Value target has no limit (iterative, heap only)" {
    const gpa = std.testing.allocator;
    const huge = try deepDoc(gpa, 20_000);
    defer gpa.free(huge);
    // Past 1024 levels `jsontext` counts the members of all deeper objects
    // together, so a document like this one is read without the member bound.
    const lifted: ParseOptions = .{ .max_object_members = null };
    const v = try parseFromSlice(std.json.Value, gpa, huge, lifted);
    v.deinit();
    // Both Value paths: the single-pass reader above, and the two-stage path a diagnostic selects.
    var d: Diagnostic = .{};
    const w = try parseFromSlice(std.json.Value, gpa, huge, .{ .diagnostic = &d, .max_object_members = null });
    w.deinit();
}

test "recovery expansion is linear: about 15 output bytes per input byte at most" {
    // Measured over 10 000 malformed members of several shapes:
    // 9.8 to 14.4 output bytes per input byte (one ~58-byte `$err_N` entry per
    // ~4-byte member). There is no recovered-error cap: no reference bounds
    // recovery (it is this module's own feature), the growth is linear, and a
    // caller that cares limits the input length.
    const gpa = std.testing.allocator;
    const shapes = [_][]const u8{ "a b,", "a b:1,", "a b,c d,", "x y z,", "\xc3\xa9 b," };
    for (shapes) |shape| {
        var in: std.ArrayList(u8) = .empty;
        defer in.deinit(gpa);
        try in.append(gpa, '{');
        for (0..2000) |_| try in.appendSlice(gpa, shape);
        try in.append(gpa, '}');
        const r = try preprocessAnnotated(gpa, in.items);
        defer gpa.free(r.out);
        try std.testing.expect(r.out.len <= 16 * in.items.len);
        try std.testing.expect(r.out.len > in.items.len);
    }
}

test "parseFromSlice: an object over max_object_members, or a document over the work budget, is TooManyMembers" {
    const gpa = std.testing.allocator;
    var one: std.ArrayList(u8) = .empty;
    defer one.deinit(gpa);
    try one.append(gpa, '{');
    for (0..1001) |i| try one.print(gpa, "k{d}:0,", .{i});
    try one.append(gpa, '}');
    // The single-pass `Value` reader and the two-stage path agree.
    var d: Diagnostic = .{};
    try std.testing.expectError(error.TooManyMembers, parseFromSlice(std.json.Value, gpa, one.items, .{}));
    try std.testing.expectError(error.TooManyMembers, parseFromSlice(std.json.Value, gpa, one.items, .{ .diagnostic = &d }));
    try std.testing.expectEqual(@as(u32, 1), d.line);
    try std.testing.expect(d.offset > 0 and d.offset < one.items.len);
    for ([_]?usize{ 1001, null }) |cap| {
        const p = try parseFromSlice(std.json.Value, gpa, one.items, .{ .max_object_members = cap });
        p.deinit();
    }
    // Duplicates are members, as `jsontext` counts them.
    try std.testing.expectError(error.TooManyMembers, parseFromSlice(std.json.Value, gpa, "{a:1,a:2,a:3}", .{ .max_object_members = 2, .json = .{ .duplicate_field_behavior = .use_last } }));
    (try parseFromSlice(std.json.Value, gpa, "[{a:1,b:2},{a:1,b:2}]", .{ .max_object_members = 2 })).deinit();
    // 401 objects of 1000 members: each within the cap, together over the budget.
    var many: std.ArrayList(u8) = .empty;
    defer many.deinit(gpa);
    try many.append(gpa, '[');
    for (0..401) |_| {
        try many.append(gpa, '{');
        for (0..1000) |i| try many.print(gpa, "k{d}:0,", .{i});
        try many.appendSlice(gpa, "},");
    }
    try many.append(gpa, ']');
    try std.testing.expectError(error.TooManyMembers, parseFromSlice(std.json.Value, gpa, many.items, .{}));
    // The budget to the unit: 400 full objects are exactly on it, one more member is over.
    many.shrinkRetainingCapacity(many.items.len - (many.items.len - 1) / 401 - 1);
    try many.appendSlice(gpa, "{a:0}]");
    try std.testing.expectError(error.TooManyMembers, parseFromSlice(std.json.Value, gpa, many.items, .{}));
    // Over the floor of the budget: raising the cap alone lets one object in,
    // on both paths.
    var huge: std.ArrayList(u8) = .empty;
    defer huge.deinit(gpa);
    try huge.append(gpa, '{');
    for (0..20_001) |i| try huge.print(gpa, "k{d}:0,", .{i});
    try huge.append(gpa, '}');
    var hd: Diagnostic = .{};
    (try parseFromSlice(std.json.Value, gpa, huge.items, .{ .max_object_members = 20_001 })).deinit();
    (try parseFromSlice(std.json.Value, gpa, huge.items, .{ .max_object_members = 20_001, .diagnostic = &hd })).deinit();
    // After a nested object closes, the outer one goes on from its own count.
    try std.testing.expectError(error.TooManyMembers, parseFromSlice(std.json.Value, gpa, "{a:1,b:2,c:{z:1},d:4}", .{ .max_object_members = 3 }));
}

test "lines: a CR as the last byte and U+2028 as the first one end a line" {
    try std.testing.expectEqual(@as(usize, 2), lineOf("a\r", 2));
    try std.testing.expectEqual(@as(usize, 2), lineOf("\u{2028}x", 4));
}
