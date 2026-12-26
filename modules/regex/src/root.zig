// SPDX-License-Identifier: MIT

//! regex — RE2-syntax regular expressions in linear time, at parity with
//! Go's `regexp`.
//!
//! The grammar of Go's `regexp/syntax` (RE2): literals, `.`, classes
//! (`[a-z]`, `[^…]`, `\d\s\w`, `[[:alpha:]]`, Unicode `\pL`/`\p{Greek}`),
//! groups (capturing, named `(?P<n>…)`/`(?<n>…)`, non-capturing `(?:…)`),
//! alternation, greedy and lazy repetition up to `{1000}`, the flags
//! `i m s U`, and the empty-width assertions `^ $ \A \z \b \B`; or its POSIX
//! ERE grammar (`compilePosix`). Matching is a Pike VM over a Thompson NFA,
//! and for short texts a bit-state backtracker: each visits a (position,
//! instruction) at most once, so time is linear in pattern × input and no
//! pattern can make it explode (no backreferences or lookaround — RE2 leaves
//! them out for that reason). Leftmost-first semantics, as Go's `regexp` and
//! Perl, or leftmost-longest (`Regex.longest`, POSIX).
//!
//! Compiling needs no allocator: `comptimeCompile` builds the program at
//! compile time (a bad pattern is a compile error), `compile` at run time.
//! `isMatch` and `fullMatch` run in fixed stack scratch, with no allocator;
//! submatch positions (`Matcher`) take scratch sized by the program, once.
//! On top of a search: replace (`$1`, `${name}`), split, quote, literal
//! prefix, and matching from a `std.Io.Reader` in constant memory.
//!
//! Input is UTF-8 and matched per code point; an invalid byte reads as
//! U+FFFD, one byte wide (as Go). `(?i)` folds by Unicode's simple case
//! folding (`(?i)é` matches `É`).

const std = @import("std");
const syntax = @import("syntax.zig");
const replace = @import("replace.zig");
const teddy = @import("teddy.zig");

pub const meta = .{
    .doc = "RE2-syntax regular expressions at parity with Go regexp — linear time, comptime compile, alloc-free match",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .util,
    // A compiled Regex is immutable; matching uses caller/stack scratch.
    .concurrency = .reentrant,
    .model_after = "Go regexp / RE2 (syntax and leftmost-first semantics)",
    .deps = .{"unitext"}, // unitext: the generated UCD tables (ucd_ranges, ucd_orbits); nothing else of it is built in
};

pub const Error = syntax.Error;
pub const Syntax = syntax.Syntax;

/// How `compileOptions` reads a pattern and which match it reports.
pub const Options = struct {
    syntax: Syntax = .perl,
    /// Leftmost-longest instead of leftmost-first (Go's `Longest()`): among
    /// the matches that start leftmost, the longest; among those, the one
    /// leftmost-first would find first. Null: what the syntax implies — off
    /// for `.perl`, on for `.posix` (Go's `CompilePOSIX`).
    longest: ?bool = null,
    /// Rust grammar only: false reads the haystack as bytes that need not be
    /// UTF-8, as Rust's `regex::bytes::Regex` — `(?-u)` classes, `(?-u).`
    /// and `(?-u:\xNN)` match raw bytes, a Unicode class never matches an
    /// invalid byte, and an empty match may fall inside a code point. Such a
    /// `Regex` runs on the VMs only, and not through the `Reader` functions.
    utf8: bool = true,
    /// Allow a program past `4 * max_insts` instructions (up to 65,534, the
    /// `u16` limit of a program counter; Go and Rust have no such stack
    /// bound). Off: such a pattern is `error.PatternTooLarge`, as ever. On:
    /// it compiles, and what the stack cannot hold takes heap scratch from the
    /// caller's allocator — `Matcher.init`, `isMatchAlloc`, `fullMatchAlloc`,
    /// `shortestMatchAlloc`, `isMatchReaderAlloc` and the `Regex` functions that
    /// take a `gpa` — failing with `error.OutOfMemory`, never a panic. The
    /// allocation-free `isMatch`, `fullMatch`, `shortestMatch` and
    /// `isMatchReader` have no allocator to ask: on such a `Regex`
    /// (`isLarge`) they panic with a message that names the `*Alloc` form.
    /// Bytes mode keeps its `max_insts` bound; a `RegexSet` keeps its joined
    /// `4 * max_insts` bound.
    large_programs: bool = false,

    fn isLongest(o: Options) bool {
        return o.longest orelse (o.syntax == .posix);
    }
};
pub const max_insts = syntax.max_insts;
pub const max_groups = syntax.max_groups;
pub const max_repeat = syntax.max_repeat;
pub const max_depth = syntax.max_depth;

const Inst = syntax.Inst;
const Range = syntax.Range;
const Assert = syntax.Assert;

/// Test hook: counts of internal events that do
/// not change a result — a lazy DFA's slow steps and table resets, a
/// prefilter's skips, which engine answered — so that tests can pin the
/// caches, limits and give-up heuristics no answer shows. File-private;
/// `probe` compiles to nothing outside test builds.
const Probe = enum {
    dfa_skip,
    dfa_step,
    dfa_slow_ok,
    dfa_reset,
    rev_step,
    rev_reset,
    rev_reach,
    set_step,
    set_start,
    bytes_step,
    back_wide_hit,
    back_step,
    back_flush,
    back_reach,
    fwd_skip,
    fwd_scan,
    fwd_wide_hit,
    fwd_step,
    span_tracked,
    span_back,
    fwd_eoi,
    fwd_flush,
    op_run,
    op_fast,
    op_wide,
    fl_block64,
    fl_block32,
    lit_try,
    dfa_made,
    pike_bytes_step,
    bt_rebase,
    bt_at,
    pike_step,
    reader_ascii,
    dec_ascii,
    dec_two,
    before_two,
    rune_wide,
    byte_dfa_skip,
    pike_bytes_skip,
    bytes_find_step,
    bytes_find_skip,
    bytes_find_flush,
    bytes_find_vm,
    need_scan,
};
threadlocal var probe_counts: std.EnumArray(Probe, usize) = .initFill(0);

inline fn probe(comptime e: Probe) void {
    if (@import("builtin").is_test) probe_counts.getPtr(e).* += 1;
}

/// The reader front end's error: the reader failed before the answer was
/// settled.
pub const ReaderError = error{ReadFailed};

/// A match: `input[start..end]`.
pub const Span = struct {
    start: usize,
    end: usize,

    /// The matched text — of the `input` the span was found in.
    pub fn slice(s: Span, input: []const u8) []const u8 {
        return input[s.start..s.end];
    }
};

/// A compiled pattern. Immutable; safe to share across threads. Its fields
/// are `compile`'s to set and the caller's to read: only `longest` may be
/// changed (before the `Regex` is shared). A `Regex` with other fields
/// written by hand is outside the module's no-panic guarantee.
pub const Regex = struct {
    insts: []const Inst,
    ranges: []const Range,
    /// Group names; [0] is the whole match, `""` an unnamed group.
    names: []const []const u8,
    /// Set by `compile`: the slices above are owned (free with `deinit`).
    owned: bool = false,
    /// What the search may skip, from `analyze` (the defaults skip nothing).
    prefilter: Prefilter = .{},
    /// Leftmost-longest matching (Go's `Longest()`; see `Options.longest`).
    /// May be set after compiling, before the `Regex` is shared.
    longest: bool = false,
    /// The pattern it was compiled from (Go's `String()`); owned like the tables.
    source: []const u8 = "",
    /// The program has an assertion: the DFAs tell positions apart by the
    /// code point before (`Dfa.Ctx`) only then. Not a prefilter: it changes
    /// what a state is, not what the search may skip.
    asserts: bool = true,
    /// The code-point DFAs and the one-pass engine step aside (bytes mode, a
    /// `Set`'s program). Bytes mode has engines of its own: `isMatch`'s byte
    /// DFA and `Matcher.find`'s `BytesFindDfa`, which read `bytes`.
    vm_only: bool = false,
    /// The program has an assertion only the Rust grammar writes (CRLF lines,
    /// Unicode or start/end word boundaries; not in bytes mode). The DFAs
    /// and the one-pass engine run it.
    rust_asserts: bool = false,
    /// The program has a Unicode word assertion: the DFAs, whose contexts
    /// know ASCII only, give up at the first code point past ASCII (before
    /// or at a position) and the VMs answer the search, as Rust's lazy DFA
    /// quits on a non-ASCII byte under a Unicode `\b`. The one-pass engine
    /// reads the code points themselves and needs no give-up.
    ascii_dfa: bool = false,
    /// Compiled with `Options.utf8 = false` (bytes mode).
    bytes: bool = false,

    /// Compile at run time. The result owns its tables; `deinit` frees them.
    /// A pattern that fits `small_capacity` compiles in ~9 KiB of stack
    /// scratch; a larger one in a full `Builder` from `gpa`.
    pub fn compile(gpa: std.mem.Allocator, pattern: []const u8) (Error || std.mem.Allocator.Error)!Regex {
        return compileOptions(gpa, pattern, .{});
    }

    /// `compile` in POSIX ERE syntax with leftmost-longest matching (Go's
    /// `CompilePOSIX`).
    pub fn compilePosix(gpa: std.mem.Allocator, pattern: []const u8) (Error || std.mem.Allocator.Error)!Regex {
        return compileOptions(gpa, pattern, .{ .syntax = .posix });
    }

    /// `compile` with a choice of syntax and match semantics.
    pub fn compileOptions(gpa: std.mem.Allocator, pattern: []const u8, opts: Options) (Error || std.mem.Allocator.Error)!Regex {
        var small: syntax.BuilderOf(small_capacity) = undefined;
        if (compileWith(gpa, &small, pattern, opts)) |re| return re else |e| if (e != error.PatternTooLarge) return e;
        {
            const b = try gpa.create(syntax.Builder);
            defer gpa.destroy(b);
            if (compileWith(gpa, b, pattern, opts)) |re| return re else |e| if (e != error.PatternTooLarge) return e;
        }
        // Past `max_insts` (or the other documented tables): a program of up
        // to `4 * max_insts` instructions (bytes mode: `max_insts`), compiled
        // in ~2 MiB of heap scratch — what `isMatch` and its kin still run on
        // the stack. Past that `error.PatternTooLarge`: a pattern that
        // compiles can be matched by every entry point, never a panic or an
        // unbounded `Matcher` later. The DFAs and the prefilter step aside.
        {
            const big = try gpa.create(syntax.BuilderOf(syntax.large_capacity));
            defer gpa.destroy(big);
            if (compileWith(gpa, big, pattern, opts)) |re| return re else |e| if (e != error.PatternTooLarge or !opts.large_programs or !opts.utf8) return e;
        }
        // Opt-in (`Options.large_programs`): up to the `u16` limit of a program
        // counter, ~5 MiB of heap scratch, freed.
        const huge = try gpa.create(syntax.BuilderOf(syntax.huge_capacity));
        defer gpa.destroy(huge);
        return compileWith(gpa, huge, pattern, opts);
    }

    /// The program is past `4 * max_insts` instructions (compiled with
    /// `Options.large_programs`): its scans need heap scratch, so
    /// `isMatch`, `fullMatch`, `shortestMatch` and `isMatchReader` panic
    /// on it; use their `*Alloc` forms (or a `Matcher`).
    pub fn isLarge(re: *const Regex) bool {
        return re.insts.len > 4 * max_insts;
    }

    /// `compile` with the caller's `Builder` (~80 KiB of compile scratch, any
    /// lifetime) — for compiling many patterns, or into an arena that should
    /// not hold the scratch.
    pub fn compileUsing(gpa: std.mem.Allocator, b: *Builder, pattern: []const u8) (Error || std.mem.Allocator.Error)!Regex {
        return compileWith(gpa, b, pattern, .{});
    }

    /// `compileUsing` with a choice of syntax and match semantics.
    pub fn compileUsingOptions(gpa: std.mem.Allocator, b: *Builder, pattern: []const u8, opts: Options) (Error || std.mem.Allocator.Error)!Regex {
        return compileWith(gpa, b, pattern, opts);
    }

    fn compileWith(gpa: std.mem.Allocator, b: anytype, pattern: []const u8, opts: Options) (Error || std.mem.Allocator.Error)!Regex {
        try b.compileSyntaxBytes(pattern, opts.syntax, !opts.utf8);
        const bytes = b.bytes;
        // Bytes mode's set VM keeps a sequence position per thread: its stack
        // scratch holds `max_insts`.
        if (bytes and b.ninsts > max_insts) return error.PatternTooLarge;
        const insts = try gpa.dupe(Inst, b.insts[0..b.ninsts]);
        errdefer gpa.free(insts);
        const ranges = try gpa.dupe(Range, b.ranges[0..b.nranges]);
        errdefer gpa.free(ranges);
        const names = try gpa.alloc([]const u8, b.ngroups);
        var done: usize = 0;
        errdefer {
            for (names[0..done]) |n| gpa.free(n);
            gpa.free(names);
        }
        for (names, b.names[0..b.ngroups]) |*slot, n| {
            slot.* = try gpa.dupe(u8, n);
            done += 1;
        }
        const source = try gpa.dupe(u8, pattern);
        errdefer gpa.free(source);
        // A program past `max_insts`: no prefilter (the analysis's scratch
        // is sized for that). Bytes mode: first bytes and the literal prefix
        // over raw bytes (`analyze`), no Teddy and no end analysis.
        const plain = insts.len <= max_insts;
        var pf: Prefilter = if (plain) analyze(insts, ranges, bytes) else .{};
        if (plain and !bytes) if (buildTeddy(&pf, insts, ranges)) |t| {
            const tp = try gpa.create(teddy.Teddy);
            tp.* = t;
            pf.teddy = tp;
        };
        return .{ .insts = insts, .ranges = ranges, .names = names, .owned = true, .prefilter = pf, .longest = opts.isLongest(), .source = source, .asserts = hasAsserts(insts), .vm_only = bytes, .rust_asserts = !bytes and hasRustAsserts(insts), .ascii_dfa = hasUnicodeAsserts(insts), .bytes = bytes };
    }

    pub fn deinit(re: *Regex, gpa: std.mem.Allocator) void {
        if (re.owned) {
            gpa.free(re.insts);
            gpa.free(re.ranges);
            for (re.names) |n| gpa.free(n);
            gpa.free(re.names);
            gpa.free(re.source);
            if (re.prefilter.teddy) |t| gpa.destroy(@constCast(t));
        }
        re.* = undefined;
    }

    /// Number of capture groups (group 0, the whole match, not counted).
    pub fn groupCount(re: *const Regex) usize {
        return re.names.len - 1;
    }

    /// Index of the first group named `name`, or null (Go lets two groups
    /// share a name).
    pub fn groupIndex(re: *const Regex, name: []const u8) ?usize {
        for (re.names[1..], 1..) |n, i| if (n.len != 0 and std.mem.eql(u8, n, name)) return i;
        return null;
    }

    /// Does the pattern match anywhere in `input`? (Go's `MatchString`.)
    /// No allocator; scratch on the stack: ~6 KiB for a program of up to
    /// `max_insts` instructions, ~33 KiB up to `4 * max_insts` (the largest
    /// `compile` makes).
    pub fn isMatch(re: *const Regex, input: []const u8) bool {
        return re.runSet(input, false);
    }

    /// Does the pattern match all of `input`? (Go: `^(?:re)$` without `(?m)`.)
    /// Any way through the pattern counts, not only the leftmost-first one.
    /// Scratch as `isMatch`.
    pub fn fullMatch(re: *const Regex, input: []const u8) bool {
        return re.runSet(input, true);
    }

    /// Where the first match to be found ends — the earliest end of any
    /// match, not the leftmost-first one's (Rust's `shortest_match`); null
    /// when nothing matches. Cheaper than a search with positions: no start
    /// is worked out. Runs on the set VM; scratch as `isMatch`.
    pub fn shortestMatch(re: *const Regex, input: []const u8) ?usize {
        if (re.prefilter.lacks(input, 0)) return null;
        if (re.bytes) return re.runSetBytesEnd(input, false);
        var t: SliceText = .{ .input = input };
        return re.runSetEnd(&t, false);
    }

    /// Go's `Expand`: `template` with `$1`, `${name}`, `$$` replaced from a
    /// match's `groups` (as `Matcher.captures` fills them) in `input`.
    pub fn expand(re: *const Regex, w: *std.Io.Writer, template: []const u8, input: []const u8, groups: []const ?Span) std.Io.Writer.Error!void {
        return replace.expand(re, w, template, input, groups);
    }

    /// Go's `LiteralPrefix`: writes the literal text every match begins with;
    /// true when that text is the whole pattern.
    pub fn literalPrefix(re: *const Regex, w: *std.Io.Writer) std.Io.Writer.Error!bool {
        // Bytes mode: its byte classes are no text. The empty prefix holds.
        // A program past the stack's reach (`isLarge`): no prefix is worked out
        // (the empty one holds).
        if (re.bytes or re.isLarge()) return false;
        return replace.literalPrefix(re, w);
    }

    /// Go's `ReplaceAllString`, into a new allocation (see
    /// `Matcher.replaceAll`). Allocates the VM scratch for this one call.
    pub fn replaceAll(re: *const Regex, gpa: std.mem.Allocator, input: []const u8, template: []const u8) std.mem.Allocator.Error![]u8 {
        var m = try Matcher.init(gpa, re);
        defer m.deinit();
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        m.replaceAll(&out.writer, input, template) catch return error.OutOfMemory;
        return out.toOwnedSlice();
    }

    /// Go's `ReplaceAllLiteralString`, into a new allocation.
    pub fn replaceAllLiteral(re: *const Regex, gpa: std.mem.Allocator, input: []const u8, replacement: []const u8) std.mem.Allocator.Error![]u8 {
        var m = try Matcher.init(gpa, re);
        defer m.deinit();
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        m.replaceAllLiteral(&out.writer, input, replacement) catch return error.OutOfMemory;
        return out.toOwnedSlice();
    }

    /// Rust's `replace` (Java's `replaceFirst`): only the first match
    /// replaced by `template` expanded for it, into a new allocation
    /// (`replaceN` with limit 1). Not named `replace`: that is the
    /// `replace.zig` namespace here.
    pub fn replaceFirst(re: *const Regex, gpa: std.mem.Allocator, input: []const u8, template: []const u8) std.mem.Allocator.Error![]u8 {
        return re.replaceN(gpa, input, template, 1);
    }

    /// Rust's `replacen`: the first `limit` matches replaced (null: all,
    /// 0: none -- `split`'s convention, where Rust spells "all" as 0), into
    /// a new allocation (see `Matcher.replaceN`).
    pub fn replaceN(re: *const Regex, gpa: std.mem.Allocator, input: []const u8, template: []const u8, limit: ?usize) std.mem.Allocator.Error![]u8 {
        var m = try Matcher.init(gpa, re);
        defer m.deinit();
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        m.replaceN(&out.writer, input, template, limit) catch return error.OutOfMemory;
        return out.toOwnedSlice();
    }

    /// `replaceN` with `replacement` written as it is, no `$` expansion.
    pub fn replaceNLiteral(re: *const Regex, gpa: std.mem.Allocator, input: []const u8, replacement: []const u8, limit: ?usize) std.mem.Allocator.Error![]u8 {
        var m = try Matcher.init(gpa, re);
        defer m.deinit();
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        m.replaceNLiteral(&out.writer, input, replacement, limit) catch return error.OutOfMemory;
        return out.toOwnedSlice();
    }

    /// Go's `Split`: the pieces between matches, as slices of `input` in a new
    /// allocation (see `SplitIterator` for `limit`).
    pub fn split(re: *const Regex, gpa: std.mem.Allocator, input: []const u8, limit: ?usize) std.mem.Allocator.Error![][]const u8 {
        var m = try Matcher.init(gpa, re);
        defer m.deinit();
        var pieces: std.ArrayList([]const u8) = .empty;
        errdefer pieces.deinit(gpa);
        var it = m.split(input, limit);
        while (it.next()) |p| try pieces.append(gpa, p);
        return pieces.toOwnedSlice(gpa);
    }

    /// Leftmost-first match, or null. Allocates the VM scratch for this one
    /// call; repeated matching should keep a `Matcher`.
    pub fn find(re: *const Regex, gpa: std.mem.Allocator, input: []const u8) std.mem.Allocator.Error!?Span {
        var m = try Matcher.init(gpa, re);
        defer m.deinit();
        return m.find(input, 0);
    }

    /// Go's `MatchReader`: does the pattern match anywhere in what `r`
    /// yields? Reads code point by code point, no further than it must (at
    /// most three code points past the end of a match); no allocator,
    /// constant memory, any buffer size. A bytes-mode `Regex` reads byte by
    /// byte through a window of the last and next four bytes.
    pub fn isMatchReader(re: *const Regex, r: *std.Io.Reader) ReaderError!bool {
        if (re.bytes) {
            var bt: BytesReader = .init(r);
            var storage: ByteSet.Fixed = undefined;
            var sets = storage.sets();
            var stack: [2 * max_insts]u16 = undefined;
            const found = re.bytesLoop(&bt, false, &sets[0], &sets[1], &stack) != null;
            if (bt.failed and !found) return error.ReadFailed;
            return found;
        }
        var t: ReaderText = .init(r);
        const found = re.runSetOn(&t, false);
        // A failure after the answer was settled does not change it.
        if (t.failed and !found) return error.ReadFailed;
        return found;
    }

    fn runSet(re: *const Regex, input: []const u8, full: bool) bool {
        if (re.bytes) {
            if (!full and re.prefilter.lacks(input, 0)) return false;
            return re.runSetBytes(input, full);
        }
        if (re.vm_only) {
            var t: SliceText = .{ .input = input };
            return re.runSetOn(&t, full);
        }
        if (!full and re.prefilter.end_anchored) {
            if (re.prefilter.last) |set| {
                if (input.len == 0) return false;
                const c = input[input.len - 1];
                if (set[c >> 6] & (@as(u64, 1) << @truncate(c)) == 0) return false;
            }
            const pf = &re.prefilter;
            if (input.len < pf.tail_len) return false;
            for (pf.tail[0..pf.tail_len], 1..) |pair, i| {
                const c = input[input.len - i];
                if (c != pair[0] and c != pair[1]) return false;
            }
            if (re.runRevDfa(input, RevDfa.max_states)) |found| return found;
        }
        if (!full and re.prefilter.lacks(input, 0)) return false;
        if (re.runDfa(input, full)) |found| return found;
        var t: SliceText = .{ .input = input };
        return re.runSetOn(&t, full);
    }

    /// `runSet` as a lazy DFA (`Dfa`) — null for a program too large for it.
    /// Each state is the set of instructions to follow from a position, and
    /// what the code point before it was, as far as an assertion can tell;
    /// a transition on an ASCII byte is worked out once and then looked up.
    /// `noinline`: its stack scratch is never live with `runSetOn`'s.
    noinline fn runDfa(re: *const Regex, input: []const u8, full: bool) ?bool {
        if (re.insts.len > Dfa.max_insts) return null;
        var d: Dfa = undefined;
        d.n = 0;
        const pf = &re.prefilter;
        // A thread may start at every position, not only the first.
        const restart = !full and !pf.anchored;
        const skip = restart and pf.first != null;
        const start: Dfa.Set = .{ 1, 0 };
        var s = d.intern(start, .ofIf(re.asserts, null), restart);
        var pos: usize = 0;
        while (true) {
            if (skip and d.idle[s]) {
                // No thread alive: jump to where a match can start.
                probe(.dfa_skip);
                pos = pf.next(input, pos) orelse return false;
                const before = runeBefore(input, pos);
                if (re.ascii_dfa and before != null and before.? >= 0x80) return null;
                s = d.intern(start, .ofIf(re.asserts, before), restart);
            }
            if (pos == input.len) return re.dfaAccepts(d.keys[s], d.ctxs[s]);
            const c = input[pos];
            if (c < 0x80) {
                const t = d.trans[s][c];
                if (t >= 2) {
                    s = t - 2;
                    pos += 1;
                    continue;
                }
                if (t == 1) return true;
            }
            const here = decode(input, pos);
            // A Unicode word assertion past ASCII: the contexts cannot say.
            if (re.ascii_dfa and here.cp.? >= 0x80) return null;
            probe(.dfa_step);
            const next = re.dfaStep(d.keys[s], d.ctxs[s], here.cp.?, restart, full) orelse {
                if (c < 0x80) d.trans[s][c] = 1;
                return true;
            };
            if (next[0] == 0 and next[1] == 0) return false; // no thread left
            probe(.dfa_slow_ok);
            const ctx: Dfa.Ctx = .ofIf(re.asserts, here.cp);
            var cache = c < 0x80;
            const ns = d.find(next, ctx) orelse blk: {
                if (d.n == Dfa.max_states) {
                    probe(.dfa_reset);
                    // Full: start over; the current state is not needed again.
                    d.n = 0;
                    cache = false;
                }
                break :blk d.add(next, ctx, restart);
            };
            if (cache) d.trans[s][c] = ns + 2;
            pos += here.w;
            s = ns;
        }
    }

    /// `isMatch` for a pattern every match of which ends at the end of the
    /// text (`Prefilter.end_anchored`): a lazy DFA run backwards from the end,
    /// so a text whose tail cannot end a match is rejected without reading
    /// the rest (RE2's and Rust's reverse anchored search). A state is the
    /// set of consuming instructions from which the text after the position
    /// can be read to the match, and what the code point after the position
    /// is, as far as an assertion can tell. The search succeeds at the first
    /// position (going back) where the start reaches a member of that set.
    /// Null for a program too large for the DFA. `limit`: the states kept
    /// before the table is emptied (`RevDfa.max_states`; tests: fewer).
    noinline fn runRevDfa(re: *const Regex, input: []const u8, comptime limit: u8) ?bool {
        comptime std.debug.assert(limit >= 1 and limit <= RevDfa.max_states);
        if (re.insts.len > Dfa.max_insts) return null;
        var d: RevDfa = undefined;
        d.n = 0;
        var end: Dfa.Set = .{ 0, 0 };
        for (re.insts, 0..) |inst, pc| if (inst == .match) {
            end[pc >> 6] |= @as(u64, 1) << @truncate(pc);
        };
        const asserts = re.asserts;
        var s = d.add(end, .ofIf(asserts, null));
        var pos = input.len;
        while (true) {
            const before: ?u21 = if (asserts) runeBefore(input, pos) else ' ';
            // A Unicode word assertion past ASCII: the contexts cannot say.
            if (re.ascii_dfa and before != null and before.? >= 0x80) return null;
            if (re.revAccepts(&d, s, before)) return true;
            if (pos == 0) return false;
            const here = decodeBefore(input, pos);
            const c = input[pos - 1];
            const ascii = here.w == 1 and c < 0x80;
            if (ascii) {
                const t = d.trans[s][c];
                if (t != 0) {
                    if (t == 1) return false; // no set member left
                    s = t - 2;
                    pos -= 1;
                    continue;
                }
            }
            probe(.rev_step);
            const prev = re.revStep(d.keys[s], d.ctxs[s], here.cp.?);
            var cache = ascii;
            if (prev[0] == 0 and prev[1] == 0) {
                if (cache) d.trans[s][c] = 1;
                return false;
            }
            const ctx: Dfa.Ctx = .ofIf(asserts, here.cp);
            const ps = d.find(prev, ctx) orelse blk: {
                if (d.n == limit) {
                    probe(.rev_reset);
                    // Full: start over; the current state is not needed again.
                    d.n = 0;
                    cache = false;
                }
                break :blk d.add(prev, ctx);
            };
            if (cache) d.trans[s][c] = ps + 2;
            pos -= here.w;
            s = ps;
        }
    }

    /// One backward step from set `k` (`ctx`: the code point after the
    /// position) over `cp`, the code point before it: the consuming
    /// instructions that take `cp` to a state reaching a member of `k`.
    fn revStep(re: *const Regex, k: Dfa.Set, ctx: Dfa.Ctx, cp: u21) Dfa.Set {
        var out: Dfa.Set = .{ 0, 0 };
        for (re.insts, 0..) |_, i| {
            const pc: u16 = @intCast(i);
            if (!re.consumes(pc, cp)) continue;
            var one: Dfa.Set = .{ 0, 0 };
            one[(pc + 1) >> 6] |= @as(u64, 1) << @truncate(pc + 1);
            var matched: bool = undefined;
            const cl = re.dfaClosure(one, cp, ctx.rep(), &matched);
            if (cl[0] & k[0] != 0 or cl[1] & k[1] != 0) out[pc >> 6] |= @as(u64, 1) << @truncate(pc);
        }
        return out;
    }

    /// Does the start, at a position after `prev`, reach a member of state
    /// `s`'s set? Cached per state and class of `prev`.
    fn revAccepts(re: *const Regex, d: *RevDfa, s: u8, prev: ?u21) bool {
        const pc = Dfa.Ctx.of(prev);
        const slot = &d.accepts[s][@backingInt(pc)];
        if (slot.* == .unknown) probe(.rev_reach);
        if (slot.* == .unknown) slot.* = if (re.revReaches(d.keys[s], d.ctxs[s], pc)) .yes else .no;
        return slot.* == .yes;
    }

    /// Does the start, at a position after a code point of class `prev`,
    /// reach a member of set `k` (`ctx`: the class of the code point after)?
    fn revReaches(re: *const Regex, k: Dfa.Set, ctx: Dfa.Ctx, prev: Dfa.Ctx) bool {
        var matched: bool = undefined;
        const cl = re.dfaClosure(.{ 1, 0 }, prev.rep(), ctx.rep(), &matched);
        return cl[0] & k[0] != 0 or cl[1] & k[1] != 0;
    }

    /// `noinline`: its ~6 KiB of stack scratch is paid only while it runs,
    /// never by a caller's frame that inlined it.
    inline fn runSetOn(re: *const Regex, text: anytype, full: bool) bool {
        return re.runSetEnd(text, full) != null;
    }

    /// `runSetOn`, giving where the first match to be seen ends (the
    /// earliest end of any match), or null.
    noinline fn runSetEnd(re: *const Regex, text: anytype, full: bool) ?usize {
        if (re.insts.len > max_insts) return re.runSetEndWide(text, full);
        // `undefined`, not `.{}`: a default-initialised StateSet is written
        // whole (~2 KiB each) on every call — measured as 85 % of `isMatch`.
        var lists: [2]StateSet = undefined;
        var stack: [2 * max_insts]u16 = undefined;
        return re.setLoop(text, full, &lists[0], &lists[1], &stack);
    }

    /// `runSetEnd` for a program past `max_insts`: up to `4 * max_insts`
    /// (the largest `compile` makes), on the stack.
    noinline fn runSetEndWide(re: *const Regex, text: anytype, full: bool) ?usize {
        if (re.isLarge()) @panic("regex: a program past 4 * max_insts has no stack scan; use isMatchAlloc / fullMatchAlloc / shortestMatchAlloc / isMatchReaderAlloc");
        var lists: [2]StateSetOf(4 * max_insts) = undefined;
        var stack: [8 * max_insts]u16 = undefined;
        return re.setLoop(text, full, &lists[0], &lists[1], &stack);
    }

    /// `runSetEnd` with heap scratch from `gpa` (any program size): the two
    /// state sets and the closure stack in one allocation.
    noinline fn runSetEndHeap(re: *const Regex, gpa: std.mem.Allocator, text: anytype, full: bool) std.mem.Allocator.Error!?usize {
        const n = re.insts.len;
        const words = (n + 63) / 64;
        const stack_len = 2 * n + 2;
        const block = try gpa.alloc(u64, 2 * words + (2 * n + stack_len + 3) / 4);
        defer gpa.free(block);
        const tail: [*]u16 = @ptrCast(block[2 * words ..].ptr);
        var lists: [2]HeapSet = .{
            .{ .pcs = tail[0..n], .seen = .{ .masks = block[0..words] } },
            .{ .pcs = tail[n..][0..n], .seen = .{ .masks = block[words..][0..words] } },
        };
        const stack = tail[2 * n ..][0..stack_len];
        return re.setLoop(text, full, &lists[0], &lists[1], stack);
    }

    /// `isMatch` for a program of any size, its scratch from `gpa` when the
    /// stack cannot hold it (`isLarge`); allocation-free otherwise.
    pub fn isMatchAlloc(re: *const Regex, gpa: std.mem.Allocator, input: []const u8) std.mem.Allocator.Error!bool {
        if (!re.isLarge()) return re.isMatch(input);
        return try re.shortestMatchAlloc(gpa, input) != null;
    }

    /// `fullMatch` for a program of any size (see `isMatchAlloc`).
    pub fn fullMatchAlloc(re: *const Regex, gpa: std.mem.Allocator, input: []const u8) std.mem.Allocator.Error!bool {
        if (!re.isLarge()) return re.fullMatch(input);
        var t: SliceText = .{ .input = input };
        return try re.runSetEndHeap(gpa, &t, true) != null;
    }

    /// `shortestMatch` for a program of any size (see `isMatchAlloc`).
    pub fn shortestMatchAlloc(re: *const Regex, gpa: std.mem.Allocator, input: []const u8) std.mem.Allocator.Error!?usize {
        if (!re.isLarge()) return re.shortestMatch(input);
        var t: SliceText = .{ .input = input };
        return re.runSetEndHeap(gpa, &t, false);
    }

    /// `isMatchReader` for a program of any size (see `isMatchAlloc`).
    pub fn isMatchReaderAlloc(re: *const Regex, gpa: std.mem.Allocator, r: *std.Io.Reader) (ReaderError || std.mem.Allocator.Error)!bool {
        if (!re.isLarge()) return re.isMatchReader(r);
        var t: ReaderText = .init(r);
        const found = try re.runSetEndHeap(gpa, &t, false) != null;
        if (t.failed and !found) return error.ReadFailed;
        return found;
    }

    /// The set VM's loop over sets `cur0`/`nxt0` (fixed or heap).
    inline fn setLoop(re: *const Regex, text: anytype, full: bool, cur0: anytype, nxt0: @TypeOf(cur0), stack: []u16) ?usize {
        const words = (re.insts.len + 63) / 64;
        var cur = cur0;
        var nxt = nxt0;
        var pos: usize = 0;
        var prev: ?u21 = null;
        cur.clear(words);
        const pf = &re.prefilter;
        while (true) {
            if (!full and cur.n == 0) {
                // No thread alive: a match can only start where the prefilter allows.
                if (pf.anchored and pos != 0) return null;
                if (@TypeOf(text.*).can_skip and pf.first != null) {
                    pos = text.skip(pf, pos) orelse return null;
                    prev = text.before(pos);
                    // `seen` still holds the closure walked where the threads
                    // died (an assertion that failed there, say): stale here.
                    cur.clear(words);
                }
            }
            probe(.set_step);
            const here = text.at(pos);
            if ((!full and (!pf.anchored or pos == 0)) or pos == 0) {
                probe(.set_start);
                re.closureSet(cur, 0, prev, here.cp, stack);
            }
            // No thread left: anchored, nothing can start later; unanchored,
            // the next position starts a new one.
            if (cur.n == 0 and (full or here.cp == null)) return null;
            nxt.clear(words);
            const after = if (here.cp != null) text.at(pos + here.w) else here;
            for (cur.pcs[0..cur.n]) |pc| {
                switch (re.insts[pc]) {
                    .match => if (!full or here.cp == null) return pos,
                    else => if (here.cp) |cp| if (re.consumes(pc, cp))
                        re.closureSet(nxt, pc + 1, cp, after.cp, stack),
                }
            }
            if (here.cp == null) return null;
            pos += here.w;
            prev = here.cp;
            std.mem.swap(@TypeOf(cur), &cur, &nxt);
        }
    }

    /// The instructions a DFA state's set reaches without consuming input,
    /// at a position between `prev` and `next`: the consuming ones and the
    /// match. `matched`: the match is among them.
    fn dfaClosure(re: *const Regex, k: Dfa.Set, prev: ?u21, next: ?u21, matched: *bool) Dfa.Set {
        var seen: Dfa.Set = .{ 0, 0 };
        var out: Dfa.Set = .{ 0, 0 };
        var stack: [3 * Dfa.max_insts]u16 = undefined;
        var sp: usize = 0;
        for (k, 0..) |word, wi| {
            var w = word;
            while (w != 0) : (w &= w - 1) {
                stack[sp] = @intCast(wi * 64 + @ctz(w));
                sp += 1;
            }
        }
        matched.* = false;
        while (sp != 0) {
            sp -= 1;
            const pc = stack[sp];
            const bit = @as(u64, 1) << @truncate(pc);
            if (seen[pc >> 6] & bit != 0) continue;
            seen[pc >> 6] |= bit;
            switch (re.insts[pc]) {
                .jmp => |t| {
                    stack[sp] = t;
                    sp += 1;
                },
                .split => |sx| {
                    stack[sp] = sx.y;
                    stack[sp + 1] = sx.x;
                    sp += 2;
                },
                .save => {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .assert => |a| if (assertHolds(a, prev, next)) {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .match => {
                    matched.* = true;
                    out[pc >> 6] |= bit;
                },
                .rune, .any, .any_not_nl => out[pc >> 6] |= bit,
            }
        }
        return out;
    }

    /// One DFA step from set `k` after `ctx`, over code point `cp`: the set
    /// for the position after it, or null when a match ends before `cp`
    /// (never in a full match, which must end at the end of the text).
    fn dfaStep(re: *const Regex, k: Dfa.Set, ctx: Dfa.Ctx, cp: u21, restart: bool, full: bool) ?Dfa.Set {
        var matched: bool = undefined;
        const cl = re.dfaClosure(k, ctx.rep(), cp, &matched);
        if (matched and !full) return null;
        var nk: Dfa.Set = .{ @intFromBool(restart), 0 };
        for (cl, 0..) |word, wi| {
            var w = word;
            while (w != 0) : (w &= w - 1) {
                const pc: u16 = @intCast(wi * 64 + @ctz(w));
                if (re.consumes(pc, cp)) {
                    // A consuming instruction is never last (the program ends in `match`).
                    std.debug.assert(pc + 1 < re.insts.len);
                    nk[(pc + 1) >> 6] |= @as(u64, 1) << @truncate(pc + 1);
                }
            }
        }
        return nk;
    }

    /// Does set `k` after `ctx` reach the match at the end of the text?
    fn dfaAccepts(re: *const Regex, k: Dfa.Set, ctx: Dfa.Ctx) bool {
        var matched: bool = undefined;
        _ = re.dfaClosure(k, ctx.rep(), null, &matched);
        return matched;
    }

    /// Add `pc0` and every state reachable from it without consuming input,
    /// at a position between `prev` and `next`.
    fn closureSet(re: *const Regex, set: anytype, pc0: u16, prev: ?u21, next: ?u21, stack: []u16) void {
        var sp: usize = 0;
        stack[sp] = pc0;
        sp += 1;
        while (sp != 0) {
            sp -= 1;
            const pc = stack[sp];
            if (set.seen.isSet(pc)) continue;
            set.seen.set(pc);
            switch (re.insts[pc]) {
                .jmp => |t| {
                    stack[sp] = t;
                    sp += 1;
                },
                .split => |s| {
                    stack[sp] = s.y;
                    stack[sp + 1] = s.x;
                    sp += 2;
                },
                .save => {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .assert => |a| if (assertHolds(a, prev, next)) {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .rune, .any, .any_not_nl, .match => {
                    set.pcs[set.n] = pc;
                    if (@hasField(@TypeOf(set.*), "rem")) set.rem[set.n] = 0;
                    set.n += 1;
                },
            }
        }
    }

    /// Bytes mode: how many bytes instruction `pc` takes at `pos`, or null.
    /// A byte class (one with a range past `byte_base`) takes one raw byte;
    /// anything else one valid UTF-8 sequence (never an invalid byte).
    fn consumeBytes(re: *const Regex, pc: u16, input: []const u8, pos: usize) ?usize {
        if (pos >= input.len) return null;
        const c = input[pos];
        if (re.insts[pc] == .rune) {
            const r = re.insts[pc].rune;
            const rs = re.ranges[r.start..][0..r.len];
            if (rs.len != 0 and rs[rs.len - 1].hi >= syntax.byte_base) {
                const key: u21 = if (c < 0x80) c else syntax.byte_base + @as(u21, c);
                return if (inRanges(rs, key)) 1 else null;
            }
        }
        const d = decode(input, pos);
        if (d.w == 1 and c >= 0x80) return null; // invalid UTF-8
        return if (re.consumes(pc, d.cp.?)) d.w else null;
    }

    /// `runSet` in bytes mode: one step per byte; a thread that took a
    /// sequence of `w` bytes waits `w - 1` steps (`rem`) before its closure,
    /// as the states inside a UTF-8 automaton would.
    fn runSetBytes(re: *const Regex, input: []const u8, full: bool) bool {
        if (re.insts.len <= Dfa.max_insts) if (re.runByteDfa(input, full)) |found| return found;
        return re.runSetBytesEnd(input, full) != null;
    }

    /// `runSetBytes` as a lazy DFA (`ByteDfa`), one step per byte: a state
    /// is `bytesLoop`'s threads before their closure — at the position, and
    /// the ones inside a UTF-8 sequence by how many bytes they wait — plus
    /// what the byte before the position was, as far as an assertion can
    /// tell. Null (the set VM answers) under a Unicode word assertion at the
    /// first byte past ASCII, whose code point the contexts cannot class.
    /// `noinline`: its stack scratch is never live with `bytesLoop`'s.
    noinline fn runByteDfa(re: *const Regex, input: []const u8, full: bool) ?bool {
        std.debug.assert(re.insts.len <= Dfa.max_insts);
        var d: ByteDfa = undefined;
        d.n = 0;
        // A thread may start at every position, not only the first.
        const restart = !full;
        var first: ByteDfa.Key = @splat(.{ 0, 0 });
        first[0][0] = 1;
        var s = d.add(first, .ofIf(re.asserts, null));
        var pos: usize = 0;
        // Unanchored with a first-byte set: while no thread is alive, jump
        // to the next byte that can start a match (none can be empty).
        const skip = restart and re.prefilter.first != null and !re.prefilter.anchored;
        while (true) {
            if (skip and isEmptyKey(d.keys[s]) and pos < input.len) {
                const p = re.prefilter.next(input, pos) orelse return false;
                if (p != pos) {
                    // The byte before the landing classes the position: past
                    // ASCII under a Unicode word assertion, the set VM answers.
                    if (re.ascii_dfa and input[p - 1] >= 0x80) return null;
                    probe(.byte_dfa_skip);
                    pos = p;
                    const ctx: Dfa.Ctx = .ofIf(re.asserts, if (input[p - 1] < 0x80) input[p - 1] else 0xfffd);
                    const empty: ByteDfa.Key = @splat(.{ 0, 0 });
                    s = d.find(empty, ctx) orelse blk: {
                        if (d.n == ByteDfa.max_states) d.n = 0;
                        break :blk d.add(empty, ctx);
                    };
                }
            }
            if (pos == input.len) return re.byteDfaAccepts(d.keys[s][0], d.ctxs[s], restart);
            const c = input[pos];
            if (re.ascii_dfa and c >= 0x80) return null;
            const t = d.trans[s][c];
            if (t >= 2) {
                s = t - 2;
                pos += 1;
                continue;
            }
            if (t == 1) return true;
            probe(.dfa_step);
            // A valid lead byte: whether the sequence it starts is taken
            // depends on the bytes after it — never cached.
            var cache = c < 0xc2 or c > 0xf4;
            const next = re.byteDfaStep(d.keys[s], d.ctxs[s], input, pos, restart, full) orelse {
                if (cache) d.trans[s][c] = 1;
                return true;
            };
            if (!restart and isEmptyKey(next)) return false; // no thread left
            const ctx: Dfa.Ctx = .ofIf(re.asserts, if (c < 0x80) c else 0xfffd);
            const ns = d.find(next, ctx) orelse blk: {
                if (d.n == ByteDfa.max_states) {
                    probe(.dfa_reset);
                    // Full: start over; the current state is not needed again.
                    d.n = 0;
                    cache = false;
                }
                break :blk d.add(next, ctx);
            };
            if (cache) d.trans[s][c] = ns + 2;
            pos += 1;
            s = ns;
        }
    }

    fn isEmptyKey(k: ByteDfa.Key) bool {
        for (k) |set| if (set[0] != 0 or set[1] != 0) return false;
        return true;
    }

    /// One `ByteDfa` step from `k` after `ctx` over the byte at `pos`: the
    /// key for the position after it, or null when a match ends before the
    /// byte (never in a full match). A thread that takes a sequence of `w`
    /// bytes (`consumeBytes`) waits in `[w - 1]`; the waiting ones move up.
    fn byteDfaStep(re: *const Regex, k: ByteDfa.Key, ctx: Dfa.Ctx, input: []const u8, pos: usize, restart: bool, full: bool) ?ByteDfa.Key {
        var here = k[0];
        if (restart) here[0] |= 1;
        const c = input[pos];
        // The ASCII assertions see any byte past ASCII as no word, no line
        // end (`bytesAt`); the Unicode ones never get here past ASCII.
        var matched: bool = undefined;
        const cl = re.dfaClosure(here, ctx.rep(), if (c < 0x80) c else 0xfffd, &matched);
        if (matched and !full) return null;
        var nk: ByteDfa.Key = .{ k[1], k[2], k[3], .{ 0, 0 } };
        for (cl, 0..) |word, wi| {
            var w = word;
            while (w != 0) : (w &= w - 1) {
                const pc: u16 = @intCast(wi * 64 + @ctz(w));
                if (re.insts[pc] == .match) continue;
                const took = re.consumeBytes(pc, input, pos) orelse continue;
                // A consuming instruction is never last (the program ends in `match`).
                std.debug.assert(pc + 1 < re.insts.len);
                nk[took - 1][(pc + 1) >> 6] |= @as(u64, 1) << @truncate(pc + 1);
            }
        }
        return nk;
    }

    /// Does `ByteDfa` set `k` (the threads at the position) after `ctx` reach
    /// the match at the end of the text?
    fn byteDfaAccepts(re: *const Regex, k: Dfa.Set, ctx: Dfa.Ctx, restart: bool) bool {
        var here = k;
        if (restart) here[0] |= 1;
        var matched: bool = undefined;
        _ = re.dfaClosure(here, ctx.rep(), null, &matched);
        return matched;
    }

    noinline fn runSetBytesEnd(re: *const Regex, input: []const u8, full: bool) ?usize {
        std.debug.assert(re.insts.len <= max_insts); // what `compile` makes in bytes mode
        var storage: ByteSet.Fixed = undefined;
        var sets = storage.sets();
        var stack: [2 * max_insts]u16 = undefined;
        var text: BytesSlice = .{ .input = input };
        return re.bytesLoop(&text, full, &sets[0], &sets[1], &stack);
    }

    /// The bytes-mode set loop over `text` (a `BytesSlice` or `BytesReader`).
    fn bytesLoop(re: *const Regex, text: anytype, full: bool, cur0: *ByteSet, nxt0: *ByteSet, stack: []u16) ?usize {
        var cur = cur0;
        var nxt = nxt0;
        cur.clear();
        var pos: usize = 0;
        while (true) {
            probe(.bytes_step);
            const at_end = text.atEnd(pos);
            if (!full or pos == 0) re.closureSet(cur, 0, text.before(pos), text.at(pos), stack);
            if (cur.n == 0 and (full or at_end)) return null;
            nxt.clear();
            const q = pos + 1;
            for (cur.pcs[0..cur.n], cur.rem[0..cur.n]) |pc, rem| {
                if (rem != 0) {
                    if (rem == 1) re.closureSet(nxt, pc, text.before(q), text.at(q), stack) else nxt.pending(pc, rem - 1);
                    continue;
                }
                if (re.insts[pc] == .match) {
                    if (!full or at_end) return pos;
                    continue;
                }
                const w = text.consume(re, pc, pos) orelse continue;
                if (w == 1) re.closureSet(nxt, pc + 1, text.before(q), text.at(q), stack) else nxt.pending(pc + 1, @intCast(w - 1));
            }
            if (at_end) return null;
            pos = q;
            std.mem.swap(*ByteSet, &cur, &nxt);
        }
    }

    fn consumes(re: *const Regex, pc: u16, cp: u21) bool {
        return switch (re.insts[pc]) {
            .any => true,
            .any_not_nl => cp != '\n',
            .rune => |r| inRanges(re.ranges[r.start..][0..r.len], cp),
            else => false,
        };
    }
};

/// A `Regex` as a **byte-stepping automaton** over whole keys — the shape
/// `trie.search` takes (`State`, `start`, `accept(state, byte)`, `isMatch`,
/// `canMatch`, `willAlwaysMatch`), as Rust's `regex-automata` DFA plugs into
/// `fst`. A key is accepted when the pattern matches **all of it** (as
/// `Regex.fullMatch`); UTF-8 is decoded across `accept` calls, and an
/// invalid byte reads as U+FFFD, one byte wide, as everywhere else here.
///
/// The state is a value: the set of program counters still alive (a program
/// of at most `max_insts` instructions) and up to three bytes of a code
/// point under way. Only `^` and `$` without `(?m)` (`\A`, `\z`) are
/// supported as assertions: the others look at the next code point, which a
/// byte stepper has not read (`init` returns `error.UnsupportedAssertion`).
pub const ByteAutomaton = struct {
    re: *const Regex,

    /// The longest program the state's bit set holds.
    pub const max_program = 128;

    pub const InitError = error{
        /// A bytes-mode `Regex` (`Options.utf8 = false`): matches bytes, not code points.
        BytesMode,
        /// More than `max_program` instructions.
        TooManyInstructions,
        /// An assertion other than `^` / `$` without `(?m)`.
        UnsupportedAssertion,
    };

    pub const State = struct {
        /// One bit per instruction: the consuming instructions, `match` and
        /// `$` assertions the stepper is waiting at.
        set: [2]u64 = .{ 0, 0 },
        /// The bytes of a code point read so far.
        pend: [3]u8 = .{ 0, 0, 0 },
        pend_n: u8 = 0,
        /// This is the state before any byte (where `^` holds).
        first: bool = false,
    };

    pub fn init(re: *const Regex) InitError!ByteAutomaton {
        if (re.bytes) return error.BytesMode;
        if (re.insts.len > max_program) return error.TooManyInstructions;
        for (re.insts) |inst| switch (inst) {
            .assert => |a| if (a != .begin_text and a != .end_text) return error.UnsupportedAssertion,
            else => {},
        };
        return .{ .re = re };
    }

    pub fn start(a: *const ByteAutomaton) State {
        var st: State = .{ .first = true };
        a.closure(&st.set, 0, true, false, null);
        return st;
    }

    /// Whether the bytes fed so far are a whole match.
    pub fn isMatch(a: *const ByteAutomaton, s: State) bool {
        var set = s.set;
        // A code point cut short at the end reads as one U+FFFD per byte.
        for (s.pend[0..s.pend_n]) |_| set = a.step(set, 0xfffd);
        var found = false;
        a.closure(&set, 0, s.first, true, &found);
        return found;
    }

    /// False when no continuation of `s` can match: the search prunes there.
    pub fn canMatch(a: *const ByteAutomaton, s: State) bool {
        _ = a;
        return s.set[0] != 0 or s.set[1] != 0;
    }

    /// Always false (never claims more than it knows): a search just keeps
    /// feeding bytes.
    pub fn willAlwaysMatch(a: *const ByteAutomaton, s: State) bool {
        _ = a;
        _ = s;
        return false;
    }

    pub fn accept(a: *const ByteAutomaton, s: State, byte: u8) State {
        var buf: [4]u8 = undefined;
        var n: usize = 0;
        for (s.pend[0..s.pend_n]) |c| {
            buf[n] = c;
            n += 1;
        }
        buf[n] = byte;
        n += 1;
        var set = s.set;
        var i: usize = 0;
        scan: while (i < n) {
            const c = buf[i];
            if (c < 0x80) {
                set = a.step(set, c);
                i += 1;
                continue;
            }
            const len = std.unicode.utf8ByteSequenceLength(c) catch {
                set = a.step(set, 0xfffd);
                i += 1;
                continue;
            };
            const have = @min(n - i, len);
            var k: usize = 1;
            while (k < have) : (k += 1) {
                if (buf[i + k] & 0xc0 != 0x80) {
                    set = a.step(set, 0xfffd);
                    i += 1;
                    continue :scan;
                }
            }
            if (n - i < len) break; // the rest of the sequence is still to come
            const cp = std.unicode.utf8Decode(buf[i..][0..len]) catch {
                set = a.step(set, 0xfffd);
                i += 1;
                continue;
            };
            set = a.step(set, @intCast(cp));
            i += len;
        }
        var out: State = .{ .set = set };
        for (buf[i..n]) |c| {
            out.pend[out.pend_n] = c;
            out.pend_n += 1;
        }
        return out;
    }

    /// Every thread of `set` that consumes `cp`, one step on.
    fn step(a: *const ByteAutomaton, set: [2]u64, cp: u21) [2]u64 {
        var next: [2]u64 = .{ 0, 0 };
        for (0..2) |w| {
            var bits = set[w];
            while (bits != 0) {
                const pc: u16 = @intCast(w * 64 + @ctz(bits));
                bits &= bits - 1;
                switch (a.re.insts[pc]) {
                    .rune, .any, .any_not_nl => if (a.re.consumes(pc, cp)) a.closure(&next, pc + 1, false, false, null),
                    else => {},
                }
            }
        }
        return next;
    }

    /// Add what is reachable from `pc0` to `set`: the consuming instructions,
    /// `match` and — unless `at_end` — the `$` assertions waiting for the
    /// end. With `at_end`, `$` holds and `found` says whether a `match` was
    /// reached. `at_start` is whether `^` holds.
    fn closure(a: *const ByteAutomaton, set: *[2]u64, pc0: u16, at_start: bool, at_end: bool, found: ?*bool) void {
        var stack: [max_program]u16 = undefined;
        var seen: [2]u64 = .{ 0, 0 };
        var sp: usize = 0;
        if (at_end) {
            // Start from every thread already in `set` too.
            for (0..2) |w| {
                var bits = set[w];
                while (bits != 0) {
                    const pc: u16 = @intCast(w * 64 + @ctz(bits));
                    bits &= bits - 1;
                    stack[sp] = pc;
                    sp += 1;
                }
            }
        } else {
            stack[sp] = pc0;
            sp += 1;
        }
        while (sp != 0) {
            sp -= 1;
            const pc = stack[sp];
            const bit = @as(u64, 1) << @truncate(pc);
            if (seen[pc >> 6] & bit != 0) continue;
            seen[pc >> 6] |= bit;
            switch (a.re.insts[pc]) {
                .jmp => |t| {
                    stack[sp] = t;
                    sp += 1;
                },
                .split => |sp_| {
                    stack[sp] = sp_.y;
                    stack[sp + 1] = sp_.x;
                    sp += 2;
                },
                .save => {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .assert => |as| switch (as) {
                    .begin_text => if (at_start) {
                        stack[sp] = pc + 1;
                        sp += 1;
                    },
                    .end_text => if (at_end) {
                        stack[sp] = pc + 1;
                        sp += 1;
                    } else {
                        set[pc >> 6] |= bit;
                    },
                    else => unreachable, // `init` refused them
                },
                .match => {
                    if (found) |f| f.* = true;
                    set[pc >> 6] |= bit;
                },
                .rune, .any, .any_not_nl => set[pc >> 6] |= bit,
            }
        }
    }
};

/// Many patterns, one pass over the text: which of them match, each on its
/// own and anywhere (Rust's `RegexSet`, RE2's `RE2::Set`). The patterns are
/// compiled one by one and joined into one program — a chain of splits, one
/// branch per pattern, each keeping its own `match` — which a set of threads
/// runs once over the text, unanchored. No positions: ask a `Regex` for
/// those. The joined program is bounded by `4 * max_program` (bytes mode:
/// `max_program`): its scratch is on the stack.
pub const RegexSet = struct {
    insts: []const Inst,
    ranges: []const Range,
    /// The `match` instruction of each pattern, ascending.
    ends: []const u16,
    /// Compiled with `Options.utf8 = false`.
    bytes: bool,

    /// Every pattern takes at least one instruction of the joined program,
    /// which `compile` bounds by `4 * max_insts`.
    pub const max_patterns = 4 * max_insts;

    /// Compile `patterns` with `opts` (one bad pattern fails the set, with
    /// its error). The set owns its tables; `deinit` frees them.
    pub fn compile(gpa: std.mem.Allocator, patterns: []const []const u8, opts: Options) (Error || std.mem.Allocator.Error)!RegexSet {
        const res = try gpa.alloc(Regex, patterns.len);
        defer gpa.free(res);
        var done: usize = 0;
        defer for (res[0..done]) |*re| re.deinit(gpa);
        var n_insts: usize = patterns.len -| 1; // the splits
        var n_ranges: usize = 0;
        // Its runs keep their scratch on the stack (as `Regex.isMatch`):
        // refused as soon as the patterns so far are past it, not after
        // compiling every one.
        const bytes = !opts.utf8 and opts.syntax == .rust;
        const cap: usize = if (bytes) max_insts else 4 * max_insts;
        for (patterns, res) |pat, *re| {
            re.* = try Regex.compileOptions(gpa, pat, opts);
            done += 1;
            n_insts += re.insts.len;
            n_ranges += re.ranges.len;
            if (n_insts > cap) return error.PatternTooLarge;
        }
        // A `rune` instruction indexes the joined range table with a u16:
        // a hundred `\pL` patterns are past it.
        if (n_ranges > std.math.maxInt(u16)) return error.PatternTooLarge;
        const insts = try gpa.alloc(Inst, n_insts);
        errdefer gpa.free(insts);
        const ranges = try gpa.alloc(Range, n_ranges);
        errdefer gpa.free(ranges);
        const ends = try gpa.alloc(u16, patterns.len);
        errdefer gpa.free(ends);
        var at: u16 = @intCast(patterns.len -| 1);
        var rat: u16 = 0;
        for (res, 0..) |*re, i| {
            if (i + 1 < res.len) {
                // Split i: pattern i, else the next split (or the last pattern).
                const next: u16 = if (i + 2 < res.len) @intCast(i + 1) else at + @as(u16, @intCast(re.insts.len));
                insts[i] = .{ .split = .{ .x = at, .y = next } };
            }
            for (re.insts, 0..) |inst, pc| {
                insts[at + pc] = switch (inst) {
                    .jmp => |t| .{ .jmp = t + at },
                    .split => |sp| .{ .split = .{ .x = sp.x + at, .y = sp.y + at } },
                    .rune => |r| .{ .rune = .{ .start = r.start + rat, .len = r.len } },
                    .match => blk: {
                        ends[i] = at + @as(u16, @intCast(pc));
                        break :blk .match;
                    },
                    else => inst,
                };
            }
            @memcpy(ranges[rat..][0..re.ranges.len], re.ranges);
            at += @intCast(re.insts.len);
            rat += @intCast(re.ranges.len);
        }
        return .{ .insts = insts, .ranges = ranges, .ends = ends, .bytes = bytes };
    }

    pub fn deinit(set: *RegexSet, gpa: std.mem.Allocator) void {
        gpa.free(set.insts);
        gpa.free(set.ranges);
        gpa.free(set.ends);
        set.* = undefined;
    }

    /// Does any pattern match `input`?
    pub fn isMatch(set: *const RegexSet, input: []const u8) bool {
        return set.run(input, null);
    }

    /// Which patterns match `input`: `out[i]` for pattern `i`, for as many
    /// patterns as `out` holds (an entry past the pattern count is false).
    /// Whether any pattern did, reported in `out` or not.
    pub fn matches(set: *const RegexSet, input: []const u8, out: []bool) bool {
        @memset(out, false);
        // Fewer slots than patterns: the run reports into its own table.
        var all: [max_patterns]bool = undefined;
        const n = set.ends.len;
        if (out.len >= n) return set.run(input, out[0..n]);
        @memset(all[0..n], false);
        const any = set.run(input, all[0..n]);
        @memcpy(out, all[0..out.len]);
        return any;
    }

    /// The joined program as a `Regex`, for its thread machinery.
    fn view(set: *const RegexSet) Regex {
        return .{ .insts = set.insts, .ranges = set.ranges, .names = &.{}, .bytes = set.bytes, .vm_only = true };
    }

    /// Which pattern `pc` (a `match`) ends.
    fn patternOf(set: *const RegexSet, pc: u16) usize {
        return std.sort.lowerBound(u16, set.ends, pc, struct {
            fn order(a: u16, b: u16) std.math.Order {
                return std.math.order(a, b);
            }
        }.order);
    }

    /// Mark the pattern that `pc` ends; true when the run can stop (any
    /// match will do, or every pattern has matched).
    fn hit(set: *const RegexSet, out: ?[]bool, found: *usize, pc: u16) bool {
        const o = out orelse return true;
        const p = set.patternOf(pc);
        if (!o[p]) {
            o[p] = true;
            found.* += 1;
        }
        return found.* == o.len;
    }

    fn run(set: *const RegexSet, input: []const u8, out: ?[]bool) bool {
        if (set.ends.len == 0) return false;
        const re = set.view();
        var found: usize = 0;
        if (set.bytes) return set.runBytes(&re, input, out, &found) or found != 0;
        if (re.insts.len > max_insts) {
            var wide: [2]StateSetOf(4 * max_insts) = undefined;
            var stack: [8 * max_insts]u16 = undefined;
            return set.runLoop(&re, input, out, &found, &wide[0], &wide[1], &stack);
        }
        var lists: [2]StateSet = undefined;
        var stack: [2 * max_insts]u16 = undefined;
        return set.runLoop(&re, input, out, &found, &lists[0], &lists[1], &stack);
    }

    inline fn runLoop(set: *const RegexSet, re: *const Regex, input: []const u8, out: ?[]bool, found: *usize, cur0: anytype, nxt0: @TypeOf(cur0), stack: []u16) bool {
        const words = (re.insts.len + 63) / 64;
        var cur = cur0;
        var nxt = nxt0;
        cur.clear(words);
        var pos: usize = 0;
        var prev: ?u21 = null;
        while (true) {
            const here = decode(input, pos);
            re.closureSet(cur, 0, prev, here.cp, stack);
            nxt.clear(words);
            const after = if (here.cp != null) decode(input, pos + here.w) else here;
            for (cur.pcs[0..cur.n]) |pc| {
                switch (re.insts[pc]) {
                    .match => if (set.hit(out, found, pc)) return true,
                    else => if (here.cp) |cp| if (re.consumes(pc, cp))
                        re.closureSet(nxt, pc + 1, cp, after.cp, stack),
                }
            }
            if (here.cp == null) return found.* != 0;
            pos += here.w;
            prev = here.cp;
            std.mem.swap(@TypeOf(cur), &cur, &nxt);
        }
    }

    /// `run` in bytes mode, as `Regex.runSetBytes`.
    noinline fn runBytes(set: *const RegexSet, re: *const Regex, input: []const u8, out: ?[]bool, found: *usize) bool {
        var storage: ByteSet.Fixed = undefined;
        var lists = storage.sets();
        var stack: [2 * max_insts]u16 = undefined;
        var cur: *ByteSet = &lists[0];
        var nxt: *ByteSet = &lists[1];
        cur.clear();
        var pos: usize = 0;
        while (true) {
            const at_end = pos >= input.len;
            re.closureSet(cur, 0, bytesBefore(input, pos), bytesAt(input, pos), &stack);
            nxt.clear();
            const q = pos + 1;
            for (cur.pcs[0..cur.n], cur.rem[0..cur.n]) |pc, rem| {
                if (rem != 0) {
                    if (rem == 1) re.closureSet(nxt, pc, bytesBefore(input, q), bytesAt(input, q), &stack) else nxt.pending(pc, rem - 1);
                    continue;
                }
                if (re.insts[pc] == .match) {
                    if (set.hit(out, found, pc)) return true;
                    continue;
                }
                const w = re.consumeBytes(pc, input, pos) orelse continue;
                if (w == 1) re.closureSet(nxt, pc + 1, bytesBefore(input, q), bytesAt(input, q), &stack) else nxt.pending(pc + 1, @intCast(w - 1));
            }
            if (at_end) return false;
            pos = q;
            std.mem.swap(*ByteSet, &cur, &nxt);
        }
    }
};

/// Compile `pattern` at compile time; a bad pattern is a compile error.
pub fn comptimeCompile(comptime pattern: []const u8) Regex {
    return comptimeCompileOptions(pattern, .{});
}

/// `comptimeCompile` with a choice of syntax and match semantics.
pub fn comptimeCompileOptions(comptime pattern: []const u8, comptime opts: Options) Regex {
    comptime {
        @setEvalBranchQuota(2_000_000);
        var b: syntax.Builder = .{};
        b.compileSyntaxBytes(pattern, opts.syntax, !opts.utf8) catch |e| @compileError("regex: \"" ++ pattern ++ "\": " ++ @errorName(e));
        const bytes = b.bytes;
        const insts = b.insts[0..b.ninsts].*;
        const ranges = b.ranges[0..b.nranges].*;
        var names: [b.ngroups][]const u8 = undefined;
        for (&names, b.names[0..b.ngroups]) |*slot, n| slot.* = n;
        const final_names = names;
        var pf: Prefilter = analyze(&insts, &ranges, bytes);
        if (!bytes) if (buildTeddy(&pf, &insts, &ranges)) |t| {
            const final_teddy = t;
            pf.teddy = &final_teddy;
        };
        const final_pf = pf;
        return .{ .insts = &insts, .ranges = &ranges, .names = &final_names, .prefilter = final_pf, .longest = opts.isLongest(), .source = pattern, .asserts = hasAsserts(&insts), .vm_only = bytes, .rust_asserts = !bytes and hasRustAsserts(&insts), .ascii_dfa = hasUnicodeAsserts(&insts), .bytes = bytes };
    }
}

/// Check `pattern` without keeping a program (what `router` does at `add`).
pub fn validate(pattern: []const u8, scratch: *syntax.Builder) Error!void {
    return scratch.compile(pattern);
}

/// Check `pattern` in the given syntax without keeping a program.
pub fn validateSyntax(pattern: []const u8, syntax_: Syntax, scratch: *syntax.Builder) Error!void {
    return scratch.compileSyntax(pattern, syntax_);
}

pub const Builder = syntax.Builder;
pub const SplitIterator = replace.SplitIterator;

/// Go's `QuoteMeta`: `text` with `\.+*?()|[]{}^$` escaped — a pattern
/// matching exactly `text`.
pub const quoteMeta = replace.quoteMeta;

/// `quoteMeta` into a new allocation.
pub fn quoteMetaAlloc(gpa: std.mem.Allocator, text: []const u8) std.mem.Allocator.Error![]u8 {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    replace.quoteMeta(&out.writer, text) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

/// Go's `MatchString`: compile `pattern` and look for it in `input` once.
pub fn matches(gpa: std.mem.Allocator, pattern: []const u8, input: []const u8) (Error || std.mem.Allocator.Error)!bool {
    var re = try Regex.compile(gpa, pattern);
    defer re.deinit(gpa);
    return re.isMatch(input);
}

/// A bit set over a slice of words.
const SliceBits = struct {
    masks: []u64,

    fn isSet(b: SliceBits, i: usize) bool {
        return b.masks[i >> 6] & (@as(u64, 1) << @truncate(i)) != 0;
    }

    fn set(b: SliceBits, i: usize) void {
        b.masks[i >> 6] |= @as(u64, 1) << @truncate(i);
    }
};

/// The set VM's threads in bytes mode: also those inside a UTF-8 sequence,
/// `rem` bytes from its end (1..3), each (instruction, rem) once, over
/// `Fixed` (a program of up to `max_insts`, on the stack).
const ByteSet = struct {
    pcs: []u16,
    rem: []u8,
    n: u32 = 0,
    seen: SliceBits,
    /// Instructions per `rem` row of `seen`.
    stride: usize,

    const Fixed = struct {
        pcs: [2][4 * max_insts]u16,
        rem: [2][4 * max_insts]u8,
        masks: [2][4 * max_insts / 64]u64,

        fn sets(f: *Fixed) [2]ByteSet {
            var out: [2]ByteSet = undefined;
            for (&out, 0..) |*b, i| b.* = .{ .pcs = &f.pcs[i], .rem = &f.rem[i], .seen = .{ .masks = &f.masks[i] }, .stride = max_insts };
            return out;
        }
    };

    fn clear(s: *ByteSet) void {
        s.n = 0;
        @memset(s.seen.masks, 0);
    }

    fn pending(s: *ByteSet, pc: u16, rem: u8) void {
        const key = @as(usize, rem) * s.stride + pc;
        if (s.seen.isSet(key)) return;
        s.seen.set(key);
        s.pcs[s.n] = pc;
        s.rem[s.n] = rem;
        s.n += 1;
    }
};

const StateSet = StateSetOf(max_insts);

/// `StateSetOf` over slices of a heap block (a program past the stack's
/// reach, `Regex.runSetEndHeap`).
const HeapSet = struct {
    pcs: []u16,
    n: u16 = 0,
    seen: SliceBits,

    fn clear(s: *HeapSet, words: usize) void {
        s.n = 0;
        @memset(s.seen.masks[0..words], 0);
    }
};

fn StateSetOf(comptime cap: usize) type {
    return struct {
        pcs: [cap]u16,
        n: u16,
        seen: std.StaticBitSet(cap),

        /// Empty the set; only the first `words` of `seen` (the program's
        /// length) are ever looked at.
        fn clear(s: *@This(), words: usize) void {
            s.n = 0;
            @memset(s.seen.masks[0..words], 0);
        }
    };
}

/// `Regex.runDfa`'s scratch, on the stack (~4.7 KiB): up to `max_states`
/// states of a program of up to `max_insts` instructions, and their
/// transitions on ASCII bytes. A full table is emptied and refilled.
const Dfa = struct {
    const max_insts = 128;
    const max_states = 32;
    /// One bit per instruction.
    const Set = [2]u64;

    /// What an assertion can tell of the code point before a position.
    const Ctx = enum(u8) {
        start,
        newline,
        word,
        other,
        /// `\r`, for the CRLF line assertions (otherwise as `other`).
        cr,

        const count = std.enums.values(Ctx).len;

        fn of(cp: ?u21) Ctx {
            const c = cp orelse return .start;
            if (c == '\n') return .newline;
            if (c == '\r') return .cr;
            return if (isWord(c)) .word else .other;
        }

        /// `of`, for a program with assertions; without, every position is
        /// one context (one state where there would be four).
        fn ofIf(asserts: bool, cp: ?u21) Ctx {
            return if (asserts) .of(cp) else .other;
        }

        /// A code point of this class, as `assertHolds` sees it.
        fn rep(ctx: Ctx) ?u21 {
            return switch (ctx) {
                .start => null,
                .newline => '\n',
                .word => 'a',
                .other => ' ',
                .cr => '\r',
            };
        }
    };

    keys: [max_states]Set,
    ctxs: [max_states]Ctx,
    /// The state's set is the start alone: no thread is alive.
    idle: [max_states]bool,
    n: u8,
    /// `trans[s][c]`: 0 not worked out yet, 1 a match ends before `c`,
    /// otherwise the next state + 2.
    trans: [max_states][128]u8,

    fn find(d: *const Dfa, k: Set, ctx: Ctx) ?u8 {
        for (d.keys[0..d.n], d.ctxs[0..d.n], 0..) |key, c, i| {
            if (key[0] == k[0] and key[1] == k[1] and c == ctx) return @intCast(i);
        }
        return null;
    }

    /// Add a state (the table has room).
    fn add(d: *Dfa, k: Set, ctx: Ctx, restart: bool) u8 {
        const i = d.n;
        d.keys[i] = k;
        d.ctxs[i] = ctx;
        d.idle[i] = restart and k[0] == 1 and k[1] == 0;
        @memset(&d.trans[i], 0);
        d.n += 1;
        return i;
    }

    fn intern(d: *Dfa, k: Set, ctx: Ctx, restart: bool) u8 {
        if (d.find(k, ctx)) |i| return i;
        if (d.n == max_states) d.n = 0;
        return d.add(k, ctx, restart);
    }
};

/// `Regex.runByteDfa`'s scratch, on the stack (~10.4 KiB): `Dfa`'s table
/// for bytes mode, the transitions over every byte (`trans[s][c]` as
/// `Dfa.trans`; a valid lead byte, C2..F4, is never cached).
const ByteDfa = struct {
    const max_states = Dfa.max_states;
    /// `[r]`: the instructions whose closure is taken `r` bytes on — at the
    /// position for `r` = 0, the threads inside a UTF-8 sequence after.
    const Key = [4]Dfa.Set;

    keys: [max_states]Key,
    ctxs: [max_states]Dfa.Ctx,
    n: u8,
    trans: [max_states][256]u8,

    fn find(d: *const ByteDfa, k: Key, ctx: Dfa.Ctx) ?u8 {
        for (d.keys[0..d.n], d.ctxs[0..d.n], 0..) |key, c, i| {
            if (c == ctx and keyEql(key, k)) return @intCast(i);
        }
        return null;
    }

    fn keyEql(a: Key, b: Key) bool {
        for (a, b) |x, y| if (x[0] != y[0] or x[1] != y[1]) return false;
        return true;
    }

    /// Add a state (the table has room).
    fn add(d: *ByteDfa, k: Key, ctx: Dfa.Ctx) u8 {
        const i = d.n;
        d.keys[i] = k;
        d.ctxs[i] = ctx;
        @memset(&d.trans[i], 0);
        d.n += 1;
        return i;
    }
};

/// `Regex.runRevDfa`'s scratch, on the stack (~4.7 KiB): `Dfa`'s table, a
/// state's context being the code point AFTER its position, plus whether the
/// start reaches the state's set, per class of the code point before.
const RevDfa = struct {
    const max_states = Dfa.max_states;
    const Accept = enum(u8) { unknown, no, yes };

    keys: [max_states]Dfa.Set,
    ctxs: [max_states]Dfa.Ctx,
    accepts: [max_states][Dfa.Ctx.count]Accept,
    n: u8,
    /// `trans[s][c]`: 0 not worked out yet, 1 the set is empty, otherwise
    /// the state before `c` + 2.
    trans: [max_states][128]u8,

    fn find(d: *const RevDfa, k: Dfa.Set, ctx: Dfa.Ctx) ?u8 {
        for (d.keys[0..d.n], d.ctxs[0..d.n], 0..) |key, c, i| {
            if (key[0] == k[0] and key[1] == k[1] and c == ctx) return @intCast(i);
        }
        return null;
    }

    /// Add a state (the table has room).
    fn add(d: *RevDfa, k: Dfa.Set, ctx: Dfa.Ctx) u8 {
        const i = d.n;
        d.keys[i] = k;
        d.ctxs[i] = ctx;
        d.accepts[i] = @splat(.unknown);
        @memset(&d.trans[i], 0);
        d.n += 1;
        return i;
    }
};

/// `Matcher.find`'s lazy DFAs: the end of the leftmost-first match, without
/// captures, then (unless the program is anchored) its start by `rev`, run
/// backwards from the end (Rust's `regex` and RE2 search the same way). A
/// forward state is the
/// ordered list of instructions to follow from a position (threads in
/// priority order, as the Pike VM keeps them), what the code point before it
/// was as far as an assertion can tell, and whether a thread may still start
/// there. A step follows the empty transitions in the Pike VM's order, and a
/// match among them cuts every later thread: the leftmost-first cut. Kept in
/// the `Matcher` across calls, so a transition on an ASCII byte is worked out
/// once per `Matcher`; a full table is emptied and refilled.
/// `Matcher.find`'s lazy DFA in bytes mode, one step per byte (programs of
/// up to `Dfa.max_insts` instructions, leftmost-first). A state is the
/// bytes-mode Pike VM's list at a position before its closures — in priority
/// order, each thread a `(pc, rem)` entry: `rem` bytes still to wait inside
/// a UTF-8 sequence it took (`runOnBytesText`'s `List.rem`), 0 when its
/// closure is taken here — plus the class of the byte before and whether a
/// thread may still start (not after a match). A step closes the entries in
/// order (the start's closure last), cuts everything after a match, and
/// takes what `consumeBytes` gives, so its order is the VM's. Transitions
/// over every byte but a valid lead byte (C2..F4, whose sequence depends on
/// the bytes after it) are cached. The start comes from the forward pass as
/// `FindDfa.Track` does it: the position where a thread began from an empty
/// list, while no thread that began later joined; otherwise the VMs search
/// from that position (no thread was alive before it). Under a Unicode word
/// assertion it gives up at the first byte past ASCII (`error.GiveUp`).
const BytesFindDfa = struct {
    const max_states = 256;
    /// `trans` flags; the next state + 1 is above them.
    const f_matched: u16 = 1;
    const f_began: u16 = 2;
    const f_joined: u16 = 4;
    const shift = 3;

    const State = struct { off: u32, len: u16, ctx: Dfa.Ctx, restart: bool, hash: u32 };
    /// The outcome of a search: the match's end, and where its leftmost
    /// thread began (`clean`: the start; otherwise where the VMs search from).
    const Found = struct { start: usize, end: usize, clean: bool };

    gpa: std.mem.Allocator,
    /// How many times the table was emptied (a row cached across one would
    /// belong to another state).
    flushes: u32 = 0,
    states: std.ArrayList(State) = .empty,
    trans: std.ArrayList([256]u16) = .empty,
    /// The states' entries, one after another: `pc | rem << 8`.
    ents: std.ArrayList(u16) = .empty,

    fn deinit(d: *BytesFindDfa) void {
        d.states.deinit(d.gpa);
        d.trans.deinit(d.gpa);
        d.ents.deinit(d.gpa);
    }

    fn ctxOf(re: *const Regex, b: ?u8) Dfa.Ctx {
        const cp: ?u21 = if (b) |c| (if (c < 0x80) c else 0xfffd) else null;
        return .ofIf(re.asserts, cp);
    }

    fn intern(d: *BytesFindDfa, list: []const u16, ctx: Dfa.Ctx, restart: bool) std.mem.Allocator.Error!u16 {
        var h: u32 = 0x811c9dc5 ^ (@as(u32, @backingInt(ctx)) << 1 | @intFromBool(restart));
        for (list) |e| h = (h ^ e) *% 0x01000193;
        for (d.states.items, 0..) |st, i| {
            if (st.hash == h and st.ctx == ctx and st.restart == restart and
                std.mem.eql(u16, d.ents.items[st.off..][0..st.len], list)) return @intCast(i);
        }
        if (d.states.items.len == max_states) {
            probe(.bytes_find_flush);
            d.states.clearRetainingCapacity();
            d.trans.clearRetainingCapacity();
            d.ents.clearRetainingCapacity();
            d.flushes += 1;
        }
        try d.ents.ensureUnusedCapacity(d.gpa, list.len);
        try d.trans.ensureUnusedCapacity(d.gpa, 1);
        try d.states.ensureUnusedCapacity(d.gpa, 1);
        const off: u32 = @intCast(d.ents.items.len);
        d.ents.appendSliceAssumeCapacity(list);
        d.trans.appendAssumeCapacity(@splat(0));
        d.states.appendAssumeCapacity(.{ .off = off, .len = @intCast(list.len), .ctx = ctx, .restart = restart, .hash = h });
        return @intCast(d.states.items.len - 1);
    }

    /// One step from state `s` over the byte at `pos` (`pos == input.len`:
    /// the end of the text, where only the match is looked for). Writes the
    /// next state's entries to `out`.
    fn step(re: *const Regex, st: State, list: []const u16, input: []const u8, pos: usize, out: *[4 * Dfa.max_insts]u16, n: *usize) u16 {
        var seen: Dfa.Set = .{ 0, 0 };
        var have: [8]u64 = @splat(0); // (pc, rem) already in `out`
        const next: ?u21 = if (pos < input.len) (if (input[pos] < 0x80) input[pos] else 0xfffd) else null;
        var flags: u16 = 0;
        for (0..list.len + @intFromBool(st.restart)) |i| {
            const e: u16 = if (i < list.len) list[i] else 0; // a thread starting here comes last
            const before = n.*;
            var hit = false;
            if (e >> 8 != 0) {
                // Waiting inside a sequence: keeps its place.
                if (next != null) put(out, n, &have, e - (1 << 8));
            } else hit = closure(re, &seen, e, st.ctx.rep(), next, input, pos, out, n, &have);
            if (i == list.len and (n.* > before or hit)) flags |= if (list.len == 0) f_began else f_joined;
            if (hit) return flags | f_matched;
        }
        return flags;
    }

    fn put(out: *[4 * Dfa.max_insts]u16, n: *usize, have: *[8]u64, e: u16) void {
        const k = (e >> 8) * Dfa.max_insts + (e & 0xff);
        const bit = @as(u64, 1) << @truncate(k);
        if (have[k >> 6] & bit != 0) return;
        have[k >> 6] |= bit;
        out[n.*] = e;
        n.* += 1;
    }

    /// `FindDfa.closure` in bytes mode: a consuming instruction appends the
    /// one after it with the bytes it still waits (`consumeBytes`).
    fn closure(re: *const Regex, seen: *Dfa.Set, pc0: u16, prev: ?u21, next: ?u21, input: []const u8, pos: usize, out: *[4 * Dfa.max_insts]u16, n: *usize, have: *[8]u64) bool {
        var stack: [2 * Dfa.max_insts + 1]u16 = undefined;
        stack[0] = pc0;
        var sp: usize = 1;
        while (sp != 0) {
            sp -= 1;
            const pc = stack[sp];
            const bit = @as(u64, 1) << @truncate(pc);
            if (seen[pc >> 6] & bit != 0) continue;
            seen[pc >> 6] |= bit;
            switch (re.insts[pc]) {
                .jmp => |t| {
                    stack[sp] = t;
                    sp += 1;
                },
                .split => |sx| {
                    stack[sp] = sx.y;
                    stack[sp + 1] = sx.x;
                    sp += 2;
                },
                .save => {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .assert => |a| if (assertHolds(a, prev, next)) {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .match => return true,
                .rune, .any, .any_not_nl => if (next != null) {
                    if (re.consumeBytes(pc, input, pos)) |w| put(out, n, have, (pc + 1) | @as(u16, @intCast(w - 1)) << 8);
                },
            }
        }
        return false;
    }

    /// The leftmost-first match at or after `from`, or null.
    fn search(d: *BytesFindDfa, re: *const Regex, input: []const u8, from: usize) (std.mem.Allocator.Error || error{GiveUp})!?Found {
        const pf = &re.prefilter;
        const anchored = pf.anchored;
        const skip = !anchored and pf.first != null;
        var out: [4 * Dfa.max_insts]u16 = undefined;
        // Under a Unicode word assertion the byte before a position the
        // search starts from must be ASCII to be classed.
        if (re.ascii_dfa and from > 0 and input[from - 1] >= 0x80) return error.GiveUp;
        var s = try d.intern(&.{}, ctxOf(re, if (from == 0) null else input[from - 1]), true);
        var pos = from;
        var found: ?Found = null;
        var origin = from;
        var clean = true;
        while (true) {
            const st = d.states.items[s];
            if (st.len == 0) {
                if (!st.restart) break; // no thread, none can start
                if (skip and pos < input.len) {
                    const p = pf.next(input, pos) orelse break;
                    if (p != pos) {
                        if (re.ascii_dfa and input[p - 1] >= 0x80) return error.GiveUp;
                        probe(.bytes_find_skip);
                        pos = p;
                        s = try d.intern(&.{}, ctxOf(re, input[p - 1]), true);
                    }
                }
            }
            if (pos == input.len) {
                var n: usize = 0;
                const cur = d.states.items[s];
                const f = step(re, cur, d.ents.items[cur.off..][0..cur.len], input, pos, &out, &n);
                if (f & f_began != 0) {
                    origin = pos;
                    clean = true;
                }
                if (f & f_joined != 0) clean = false;
                if (f & f_matched != 0) found = .{ .start = origin, .end = pos, .clean = clean };
                break;
            }
            const c = input[pos];
            if (re.ascii_dfa and c >= 0x80) return error.GiveUp;
            var t = d.trans.items[s][c];
            if (t == 0) {
                probe(.bytes_find_step);
                var n: usize = 0;
                const cur = d.states.items[s];
                const f = step(re, cur, d.ents.items[cur.off..][0..cur.len], input, pos, &out, &n);
                const restart = !anchored and cur.restart and f & f_matched == 0;
                const gen = d.flushes;
                const ns = try d.intern(out[0..n], ctxOf(re, c), restart);
                t = (ns + 1) << shift | f;
                // A valid lead byte: what its sequence is depends on the
                // bytes after it — never cached. (`intern` may have emptied
                // the table: `s` is then gone, and so is its row.)
                if ((c < 0xc2 or c > 0xf4) and gen == d.flushes) d.trans.items[s][c] = t;
            }
            if (t & f_began != 0) {
                origin = pos;
                clean = true;
            }
            if (t & f_joined != 0) clean = false;
            if (t & f_matched != 0) found = .{ .start = origin, .end = pos, .clean = clean };
            s = (t >> shift) - 1;
            pos += 1;
        }
        return found;
    }
};

const FindDfa = struct {
    /// Rows are premultiplied by 256 in a `u16` (`trans`).
    const max_states = 255;
    /// The low byte of a `trans` (and `Back.trans`) entry: bit 0 a match
    /// (forwards: a match ends before the byte; backwards: the start reaches
    /// the state's set), and the rare ones, tested together.
    const stop: u16 = 2;
    /// No thread left and none can start (forwards: the search is over);
    /// backwards, no way left. Always with `stop`.
    const dead_bit: u16 = 4;
    const dead: u16 = dead_bit | stop;
    const unknown: u16 = 8;
    /// Forwards (`Track`): a thread begins at the byte (`begin`), at the
    /// byte before it (`begin_in_seq`, out of a mid-sequence state: the code
    /// point began at its lead byte), or a thread that began here joins
    /// older ones (`join`).
    const begin: u16 = 16;
    const begin_in_seq: u16 = 32;
    const join: u16 = 64;
    const rare: u16 = stop | unknown | begin | begin_in_seq | join;
    const scan_give_up = 32;
    const Accept = enum(u8) { unknown, no, yes };
    /// `mid`: 0, or (for a state inside a two-byte UTF-8 sequence, see
    /// `midAfter`) the state before its lead byte + 1.
    const State = struct { off: u32, len: u16, ctx: Dfa.Ctx, restart: bool, eoi: Accept = .unknown, mid: u16 = 0 };
    /// The outcome of one step: the next state's list and whether a match
    /// ends before the code point.
    const Step = struct {
        n: usize,
        matched: bool,
        /// From a state with no thread, one begins at the code point.
        began: bool = false,
        /// From a state with threads, the start adds one (or matches).
        joined: bool = false,
    };

    /// Where the match `run` found began, read off its forward pass: the
    /// position of the last `begin`, as long as no thread that began later
    /// joined (`clean`). Every live thread then descends from that one start,
    /// so the leftmost-first match starts there — no backward pass (`start`).
    const Track = struct { origin: usize = no_end, clean: bool = true };
    const wide_slots_log2 = 10;
    const wide_slots = 1 << wide_slots_log2;
    /// As `trans`, direct-mapped by state and code point (a collision only
    /// costs the step again); `rev` as `rev.trans` encodes them.
    const WideCaches = struct {
        fwd: [wide_slots]Wide = @splat(.empty),
        rev: [wide_slots]Wide = @splat(.empty),
    };
    /// `key`: (state + 1) << 21 | code point, 0 empty.
    const Wide = struct {
        key: u32,
        val: u16,
        const empty: Wide = .{ .key = 0, .val = 0 };

        fn keyOf(s: u16, cp: u21) u32 {
            return (@as(u32, s) + 1) << 21 | cp;
        }

        fn slot(key: u32) usize {
            return (key *% 0x9e3779b1) >> (32 - wide_slots_log2);
        }
    };

    gpa: std.mem.Allocator,
    /// The program has assertions: without, every context is one state.
    asserts: bool,
    /// `Regex.ascii_dfa`: a code point past ASCII next to a position the
    /// search must class gives the search up (`error.GiveUp`), to the VMs.
    ascii_only: bool,
    /// With no thread alive, jump ahead with the prefilter: only when it is
    /// a fast scan (a literal, one byte, Teddy). A byte set is scanned byte
    /// by byte, slower than the DFA's own cached transitions over the gap
    /// (measured: 12 % of `\b\w+\b` over Czech text).
    skip_idle: bool,
    states: std.ArrayList(State) = .empty,
    /// `trans[s + 1][c]` (row 0 unused): 0 not worked out yet, otherwise
    /// (next state + 1) << 8 — the offset of its row, so the next lookup
    /// needs no multiply (Rust's premultiplied ids) — bit 1 set when that
    /// state has no thread, bit 2 when no thread can start there either
    /// (the search is over), bit 0 when a match ends before `c`. Over every
    /// byte: a two-byte UTF-8 sequence (Latin, Greek, Cyrillic) is two
    /// lookups through a mid-sequence state (`midAfter`), never a decode.
    trans: std.ArrayList([256]u16) = .empty,
    /// The states' lists, one after another.
    pcs: std.ArrayList(u16) = .empty,
    /// Open addressing (a power of two, over twice `max_states`): state + 1, 0 empty.
    table: [512]u16 = @splat(0),
    /// `idleAt`'s states per context, + 1 (0 not made yet).
    idle: [Dfa.Ctx.count]u16 = @splat(0),
    /// `anchoredAt`'s, the same way.
    anchored: [Dfa.Ctx.count]u16 = @splat(0),
    /// Transitions on code points of three and four bytes and on invalid
    /// bytes (`Wide`), made on the first such code point: a `Matcher` for
    /// one ASCII search does not pay for them (measured: 3× a short
    /// compile-and-match).
    wide: ?*WideCaches = null,
    /// `rev`'s first state (the match) per context after the end, + 1.
    rev_start: [Dfa.Ctx.count]u16 = @splat(0),
    /// Times the table was emptied (tests).
    flushes: usize = 0,
    /// Scans past an idle code point beyond ASCII that moved a block or
    /// more, minus those that did not; at `-scan_give_up` they stop.
    scan_score: i32 = 0,
    /// `span` reads the start off the forward pass (`Track`), and the
    /// transitions carry the bits for it; `joins` and `tracked` count
    /// against each other (`note`).
    track: bool = true,
    joins: usize = 0,
    tracked: usize = 0,
    flush_pending: bool = false,
    /// The backward DFA for the start (`start`), kept across calls too.
    rev: Back = .{},
    /// The states kept before the table is emptied (tests: fewer), and
    /// `rev`'s.
    limit: u16 = max_states,
    rev_limit: u16 = Back.max_states,
    /// The match instructions: `rev`'s first set.
    match_set: Dfa.Set,

    /// `start`'s backward DFA: `RevDfa`'s states (the set of consuming
    /// instructions from which the text after the position reads to the
    /// match), with `trans` rows over every byte as the forward one has,
    /// and mid-sequence states the same way — reading backwards, the one
    /// after a continuation byte (`midAfter`).
    const Back = struct {
        const max_states = 255;
        keys: std.ArrayList(Dfa.Set) = .empty,
        ctxs: std.ArrayList(Dfa.Ctx) = .empty,
        accepts: std.ArrayList([Dfa.Ctx.count]Accept) = .empty,
        /// As `State.mid`.
        mids: std.ArrayList(u16) = .empty,
        /// `trans[s + 1][c]` (row 0 unused), `c` the byte before the
        /// position: 0 not worked out yet, otherwise (state before `c` + 1)
        /// << 8, bit 1 set when no way is left (no state), bit 0 when the
        /// start reaches this state's set at the position.
        trans: std.ArrayList([256]u16) = .empty,

        fn len(r: *const Back) usize {
            return r.keys.items.len;
        }

        fn find(r: *const Back, k: Dfa.Set, ctx: Dfa.Ctx) ?u16 {
            for (r.keys.items, r.ctxs.items, r.mids.items, 0..) |key, c, mid, i| {
                if (mid == 0 and key[0] == k[0] and key[1] == k[1] and c == ctx) return @intCast(i);
            }
            return null;
        }

        /// Add a state (the caller checked the room).
        fn add(r: *Back, gpa: std.mem.Allocator, k: Dfa.Set, ctx: Dfa.Ctx, mid: u16) std.mem.Allocator.Error!u16 {
            try r.keys.ensureUnusedCapacity(gpa, 1);
            try r.ctxs.ensureUnusedCapacity(gpa, 1);
            try r.accepts.ensureUnusedCapacity(gpa, 1);
            try r.mids.ensureUnusedCapacity(gpa, 1);
            try r.trans.ensureUnusedCapacity(gpa, 2);
            const id: u16 = @intCast(r.keys.items.len);
            r.keys.appendAssumeCapacity(k);
            r.ctxs.appendAssumeCapacity(ctx);
            r.accepts.appendAssumeCapacity(@splat(.unknown));
            r.mids.appendAssumeCapacity(mid);
            if (r.trans.items.len == 0) r.trans.appendAssumeCapacity(@splat(unknown)); // row 0
            r.trans.appendAssumeCapacity(@splat(unknown));
            return id;
        }

        fn clear(r: *Back) void {
            r.keys.clearRetainingCapacity();
            r.ctxs.clearRetainingCapacity();
            r.accepts.clearRetainingCapacity();
            r.mids.clearRetainingCapacity();
            r.trans.clearRetainingCapacity();
        }

        fn deinit(r: *Back, gpa: std.mem.Allocator) void {
            r.keys.deinit(gpa);
            r.ctxs.deinit(gpa);
            r.accepts.deinit(gpa);
            r.mids.deinit(gpa);
            r.trans.deinit(gpa);
        }
    };

    fn init(gpa: std.mem.Allocator, re: *const Regex) FindDfa {
        var match_set: Dfa.Set = .{ 0, 0 };
        for (re.insts, 0..) |inst, pc| if (inst == .match) {
            match_set[pc >> 6] |= @as(u64, 1) << @truncate(pc);
        };
        const pf = &re.prefilter;
        const skip_idle = pf.first != null and (pf.lit_len >= 2 or pf.teddy != null or pf.single != null);
        return .{ .gpa = gpa, .asserts = re.asserts, .ascii_only = re.ascii_dfa, .skip_idle = skip_idle, .match_set = match_set };
    }

    /// What a search can fail with: no memory, or (`ascii_only`) a code
    /// point past ASCII its contexts cannot class. Either way the caller
    /// hands the search to the VMs.
    const SearchError = std.mem.Allocator.Error || error{GiveUp};

    /// The start of the leftmost-first match from `from` that ends at
    /// `end`: the leftmost position from which some way through the program
    /// reads exactly to `end` (no match begins further left, so that is the
    /// one). Read backwards from `end` until no way is left.
    fn start(d: *FindDfa, re: *const Regex, input: []const u8, from: usize, end: usize) SearchError!usize {
        const r = &d.rev;
        if (d.ascii_only and end < input.len and input[end] >= 0x80) return error.GiveUp;
        // The class of the code point after `end` from its first byte, no
        // decode: past ASCII every one is U+FFFD's (`byte_ctx`).
        const end_ctx: Dfa.Ctx = if (!d.asserts) .other else if (end == input.len) .start else byte_ctx[input[end]];
        const first = &d.rev_start[@backingInt(end_ctx)];
        if (first.* == 0) {
            if (r.len() == d.rev_limit) d.revFlush();
            first.* = try r.add(d.gpa, d.match_set, end_ctx, 0) + 1;
        }
        var s = first.* - 1;
        var pos = end;
        var best = end;
        while (true) {
            // Cached transitions over the byte before `pos` until one is not.
            const flat: [*]const u16 = @ptrCast(r.trans.items.ptr);
            var row = (@as(usize, s) + 1) << 8;
            while (pos > from) {
                const t = flat[row + input[pos - 1]];
                // One test for the rare entries (Rust's tagged ids): fewer
                // branches in the loop, so less padding where the Intel JCC
                // erratum is mitigated.
                if (t & (dead | unknown) != 0) {
                    if (t & unknown != 0) break;
                    if (t & 1 != 0) best = pos;
                    return best; // no way left
                }
                if (t & 1 != 0) best = pos;
                row = t & ~@as(u16, 0xff);
                pos -= 1;
            }
            s = @intCast((row >> 8) - 1);
            const mid = r.mids.items[s];
            if (mid != 0) {
                // Read a continuation byte, and the one before it is no lead
                // worked out yet: back to the code point's end.
                s = mid - 1;
                pos += 1;
            }
            if (pos == from) {
                if (d.revAccepts(re, s, try d.ctxBeforeChecked(input, pos))) best = pos;
                return best;
            }
            // The code point before `pos`: what the start would see before
            // it, and what the step reads.
            const c = input[pos - 1];
            // Never cached past ASCII, so every such byte comes here.
            if (d.ascii_only and c >= 0x80) return error.GiveUp;
            const here: Decoded = if (c < 0x80) .{ .cp = c, .w = 1 } else decodeBefore(input, pos);
            const key = Wide.keyOf(s, here.cp.?);
            const wide = c >= 0x80 and here.w != 2;
            if (wide) wide: {
                const caches = d.wideCaches() catch break :wide;
                const w = caches.rev[Wide.slot(key)];
                if (w.key == key) {
                    if (w.val & 1 != 0) best = pos;
                    probe(.back_wide_hit);
                    if (w.val & dead != 0) return best;
                    s = (w.val >> 8) - 1;
                    pos -= here.w;
                    continue;
                }
            }
            const ctx = d.ctxOf(here.cp);
            const acc = d.revAccepts(re, s, ctx);
            if (acc) best = pos;
            const acc_bit: u16 = @intFromBool(acc);
            probe(.back_step);
            const prev = re.revStep(r.keys.items[s], r.ctxs.items[s], here.cp.?);
            if (prev[0] == 0 and prev[1] == 0) {
                try d.revCache(s, input, pos, here, key, dead | acc_bit);
                return best;
            }
            var cache = true;
            const ps = r.find(prev, ctx) orelse blk: {
                if (r.len() == d.rev_limit) {
                    d.revFlush();
                    cache = false;
                }
                break :blk try r.add(d.gpa, prev, ctx, 0);
            };
            if (cache) try d.revCache(s, input, pos, here, key, (ps + 1) << 8 | acc_bit);
            pos -= here.w;
            s = ps;
        }
    }

    /// Remember `rev`'s transition `t` from `s` over `here`, the code point
    /// before `pos` (`key`: its `Wide` key): one entry for ASCII, two for a
    /// two-byte sequence (into the mid-sequence state, which takes the
    /// accept bit, then out of it over the lead byte), `Wide` otherwise.
    fn revCache(d: *FindDfa, s: u16, input: []const u8, pos: usize, here: Decoded, key: u32, t: u16) std.mem.Allocator.Error!void {
        const r = &d.rev;
        const c = input[pos - 1];
        if (c < 0x80) {
            r.trans.items[s + 1][c] = t;
        } else if (here.w == 2) {
            var into = r.trans.items[s + 1][c];
            if (into & unknown != 0) {
                if (r.len() == d.rev_limit) return; // no room: not cached
                const mid = try r.add(d.gpa, .{ 0, 0 }, .other, s + 1);
                into = (mid + 1) << 8 | (t & 1);
                r.trans.items[s + 1][c] = into;
            }
            r.trans.items[into >> 8][input[pos - 2]] = t & ~@as(u16, 1);
        } else if (d.wide) |w| w.rev[Wide.slot(key)] = .{ .key = key, .val = t };
    }

    /// `rev` is full: empty it, and what remembers its states.
    fn revFlush(d: *FindDfa) void {
        probe(.back_flush);
        d.rev.clear();
        if (d.wide) |w| w.rev = @splat(.empty);
        d.rev_start = @splat(0);
    }

    /// `Regex.revReaches` for `rev`'s state `s`, cached, and the class of the
    /// code point before the position already worked out.
    inline fn revAccepts(d: *FindDfa, re: *const Regex, s: u16, ctx: Dfa.Ctx) bool {
        const a = &d.rev.accepts.items[s][@backingInt(ctx)];
        if (a.* == .unknown) probe(.back_reach);
        if (a.* == .unknown) a.* = if (re.revReaches(d.rev.keys.items[s], d.rev.ctxs.items[s], ctx)) .yes else .no;
        return a.* == .yes;
    }

    fn deinit(d: *FindDfa) void {
        if (d.wide) |w| d.gpa.destroy(w);
        d.rev.deinit(d.gpa);
        d.states.deinit(d.gpa);
        d.trans.deinit(d.gpa);
        d.pcs.deinit(d.gpa);
    }

    /// The end of the leftmost-first match from `from`, which is 0 for an
    /// anchored program (`anchored`: no thread starts later).
    /// `reach`: where the search stopped reading.
    const no_end = std.math.maxInt(usize);

    fn run(d: *FindDfa, re: *const Regex, input: []const u8, from: usize, anchored: bool, reach: *usize, track: *Track) SearchError!?usize {
        if (d.flush_pending) {
            d.flush();
            d.flush_pending = false;
        }
        // The first state, remembered per context: the idle one, or a
        // thread at the start alone.
        var s = if (anchored) try d.anchoredAt(input, from) else try d.idleAt(input, from);
        // `no_end` for none: an optional costs a flag register and a
        // second cmov per byte in the loop.
        var end: usize = no_end;
        var pos = from;
        defer reach.* = pos;
        const pf = &re.prefilter;
        while (true) {
            const st = d.states.items[s];
            if (st.len == 0) {
                if (!st.restart) return if (end == no_end) null else end; // no thread left
                if (d.skip_idle) {
                    // No thread alive, none matched yet: jump to where one can start.
                    probe(.fwd_skip);
                    pos = pf.next(input, pos) orelse return null;
                    s = try d.idleAt(input, pos);
                }
            }
            // Cached transitions until one leads to a state the loop above
            // must see (bit 1: no thread left, or idle with `skip_idle`).
            const flat: [*]const u16 = @ptrCast(d.trans.items.ptr);
            var row = (@as(usize, s) + 1) << 8;
            const stopped = while (pos < input.len) {
                const t = flat[row + input[pos]];
                if (t & 1 != 0) end = pos;
                // One test for the rare entries, as in `start`.
                if (t & rare != 0) {
                    if (t & unknown != 0) break false;
                    if (t & (begin | begin_in_seq | join) != 0) d.note(track, t, pos);
                    row = t & ~@as(u16, 0xff);
                    pos += 1;
                    if (t & stop == 0) continue;
                    if (t & dead_bit != 0) return if (end == no_end) null else end; // no thread left
                    break true;
                }
                row = t & ~@as(u16, 0xff);
                pos += 1;
            } else blk: {
                const last: u16 = @intCast((row >> 8) - 1);
                if (d.states.items[last].mid == 0) {
                    if (d.accepts(re, last)) {
                        end = pos;
                        track.clean = false; // the start's empty match, maybe
                    }
                    return if (end == no_end) null else end;
                }
                break :blk false; // a lead byte last: U+FFFD, below
            };
            s = @intCast((row >> 8) - 1);
            if (stopped) continue;
            const mid = d.states.items[s].mid;
            if (mid != 0) {
                // Read a lead byte, and the byte after it is not worked out
                // yet (or ends no sequence): back to the code point's start.
                s = mid - 1;
                pos -= 1;
            }
            const c = input[pos];
            // Never cached past ASCII, so every such byte comes here.
            if (d.ascii_only and c >= 0x80) return error.GiveUp;
            const idle = d.states.items[s].len == 0 and d.states.items[s].restart;
            const no_start = if (pf.first) |set| set[c >> 6] & (@as(u64, 1) << @truncate(c)) == 0 else false;
            if (c >= 0x80 and idle and no_start and d.scan_score > -scan_give_up) {
                // Idle at a code point past ASCII that cannot start a match:
                // the scan for a first byte moves past `pos`, over long gaps
                // faster than the cached steps (Czech text between `[0-9]+`
                // matches: 0.8 against 1.6 ms). Over short ones the call is
                // the cost (`\b\w+\b`, where each accented letter ends a
                // match): once most scans moved less than a block, the
                // steps over the bytes are cached instead (`midAfter`).
                probe(.fwd_scan);
                const to = pf.next(input, pos) orelse return null;
                d.scan_score += if (to - pos >= 32) 1 else -1;
                pos = to;
                s = try d.idleAt(input, pos);
                continue;
            }
            const here = decode(input, pos);
            const key = Wide.keyOf(s, here.cp.?);
            if (c >= 0x80 and here.w != 2) {
                const w = (try d.wideCaches()).fwd[Wide.slot(key)];
                if (w.key == key) {
                    if (w.val & 1 != 0) end = pos;
                    probe(.fwd_wide_hit);
                    if (w.val & (begin | join) != 0) d.note(track, w.val, pos);
                    s = (w.val >> 8) - 1;
                    pos += here.w;
                    continue;
                }
            }
            const restart = d.states.items[s].restart;
            var next: [Dfa.max_insts]u16 = undefined;
            probe(.fwd_step);
            const r = d.step(re, s, here.cp.?, &next);
            if (r.matched) end = pos;
            const tracked: u16 = if (!d.track) 0 else if (r.began) begin else if (r.joined) join else 0;
            if (tracked != 0) d.note(track, tracked, pos);
            const ns_restart = restart and !r.matched;
            const ns = try d.intern(next[0..r.n], d.ctxOf(here.cp), ns_restart);
            if (!ns.flushed) {
                // Bit `stop`: no thread left, and none starts here either
                // (`dead`) or `skip_idle` jumps ahead.
                const flags: u16 = if (r.n != 0) 0 else if (!ns_restart) dead else if (d.skip_idle) stop else 0;
                const t = (@as(u16, ns.id) + 1) << 8 | flags | tracked | @intFromBool(r.matched);
                if (c < 0x80) {
                    d.trans.items[s + 1][c] = t;
                } else if (here.w == 2) {
                    // The match bit on the lead byte: whether a match ends
                    // before a code point past ASCII does not depend on which
                    // (the assertions see each as U+FFFD, `runeBefore`); a
                    // begin read out of the mid-sequence state is a byte late.
                    const out = (t & ~(@as(u16, 1) | begin)) | (if (t & begin != 0) begin_in_seq else 0);
                    if (try d.midAfter(s, c, r.matched)) |m| d.trans.items[m + 1][input[pos + 1]] = out;
                } else d.wide.?.fwd[Wide.slot(key)] = .{ .key = key, .val = t };
            }
            s = ns.id;
            pos += here.w;
        }
    }

    /// The mid-sequence state that `s` reaches over the lead byte `c` of a
    /// two-byte sequence, made if new; null when the table has no room (it
    /// is emptied only by `intern`, which would lose `s`). Its row holds
    /// the transitions over the continuation bytes, worked out as they come;
    /// any other byte, or the end of the text, finds 0 there and `run` reads
    /// the code point again from `s` (an invalid sequence: U+FFFD).
    fn midAfter(d: *FindDfa, s: u16, c: u8, matched: bool) std.mem.Allocator.Error!?u16 {
        const into = d.trans.items[s + 1][c];
        if (into & unknown == 0) return (into >> 8) - 1;
        if (d.states.items.len == d.limit) return null;
        try d.states.ensureUnusedCapacity(d.gpa, 1);
        try d.trans.ensureUnusedCapacity(d.gpa, 1);
        const id: u16 = @intCast(d.states.items.len);
        d.states.appendAssumeCapacity(.{ .off = 0, .len = 0, .ctx = .other, .restart = false, .mid = s + 1 });
        d.trans.appendAssumeCapacity(@splat(unknown));
        d.trans.items[s + 1][c] = (id + 1) << 8 | @intFromBool(matched);
        return id;
    }

    /// The leftmost-first match from `from` of an unanchored program: `run`
    /// and `start` in one frame (a find-all over short matches pays their
    /// calls once per match).
    noinline fn span(d: *FindDfa, re: *const Regex, input: []const u8, from: usize) SearchError!?Span {
        var reach: usize = undefined;
        var track: Track = .{};
        const end = (try @call(.always_inline, run, .{ d, re, input, from, false, &reach, &track })) orelse return null;
        if (d.track and track.clean and track.origin != no_end) {
            std.debug.assert(track.origin <= end);
            probe(.span_tracked);
            d.tracked += 1;
            return .{ .start = track.origin, .end = end };
        }
        probe(.span_back);
        return .{ .start = try @call(.always_inline, start, .{ d, re, input, from, end }), .end = end };
    }

    /// `run` read a transition with `begin`, `begin_in_seq` or `join` at
    /// `pos`. Joins that outnumber the matches tracked (and 32 of them) end
    /// the tracking: their transitions leave the loop every time, so the
    /// table is emptied and made again without the bits.
    fn note(d: *FindDfa, track: *Track, t: u16, pos: usize) void {
        if (t & (begin | begin_in_seq) != 0) {
            // From a state with no thread: every older one is dead.
            track.origin = if (t & begin != 0) pos else pos - 1;
            track.clean = true;
        }
        if (t & join != 0) {
            track.clean = false;
            d.joins += 1;
            if (d.track and d.joins > 32 and d.joins > d.tracked) {
                // Emptied at the next `run`: here the loop still reads it.
                d.track = false;
                d.flush_pending = true;
            }
        }
    }

    /// The state with no thread and a start pending at `pos`, one per
    /// context, remembered (the prefilter lands there once per match).
    fn idleAt(d: *FindDfa, input: []const u8, pos: usize) SearchError!u16 {
        const ctx = try d.ctxBeforeChecked(input, pos);
        const slot = &d.idle[@backingInt(ctx)];
        if (slot.* == 0) slot.* = (try d.intern(&.{}, ctx, true)).id + 1;
        return slot.* - 1;
    }

    fn wideCaches(d: *FindDfa) std.mem.Allocator.Error!*WideCaches {
        if (d.wide) |w| return w;
        const w = try d.gpa.create(WideCaches);
        w.* = .{};
        d.wide = w;
        return w;
    }

    /// The state with a thread at the start alone at `pos`, per context.
    fn anchoredAt(d: *FindDfa, input: []const u8, pos: usize) SearchError!u16 {
        const ctx = try d.ctxBeforeChecked(input, pos);
        const slot = &d.anchored[@backingInt(ctx)];
        if (slot.* == 0) slot.* = (try d.intern(&.{0}, ctx, false)).id + 1;
        return slot.* - 1;
    }

    /// `ctxOf` the code point before `pos`, decoded only when it matters.
    fn ctxBefore(d: *const FindDfa, input: []const u8, pos: usize) Dfa.Ctx {
        if (!d.asserts) return .other;
        return if (pos == 0) .start else byte_ctx[input[pos - 1]];
    }

    /// `ctxBefore`, or `error.GiveUp` when `ascii_only` and that code point
    /// is past ASCII.
    fn ctxBeforeChecked(d: *const FindDfa, input: []const u8, pos: usize) error{GiveUp}!Dfa.Ctx {
        if (d.ascii_only and pos != 0 and input[pos - 1] >= 0x80) return error.GiveUp;
        return d.ctxBefore(input, pos);
    }

    /// `Dfa.Ctx.of` the code point a byte ends (past ASCII: not a word
    /// character, as `runeBefore` reads it), without branches.
    const byte_ctx: [256]Dfa.Ctx = blk: {
        var t: [256]Dfa.Ctx = undefined;
        for (&t, 0..) |*x, c| x.* = .of(if (c < 0x80) c else 0xfffd);
        break :blk t;
    };

    fn ctxOf(d: *const FindDfa, cp: ?u21) Dfa.Ctx {
        return if (d.asserts) .of(cp) else .other;
    }

    /// One step from state `s` over `cp` (see the type's comment); the next
    /// list goes to `out`.
    fn step(d: *const FindDfa, re: *const Regex, s: u16, cp: u21, out: *[Dfa.max_insts]u16) Step {
        const st = d.states.items[s];
        var seen: Dfa.Set = .{ 0, 0 };
        var n: usize = 0;
        const list = d.pcs.items[st.off..][0..st.len];
        for (0..list.len + @intFromBool(st.restart)) |i| {
            const pc0: u16 = if (i < list.len) list[i] else 0; // a thread starting here comes last
            const before = n;
            const hit = closure(re, &seen, pc0, st.ctx.rep(), cp, cp, out, &n);
            // The start's own threads, the ones not merged into older ones;
            // an empty match from no thread counts as a join (its start is
            // the position, not a `begin`).
            const joined = i == list.len and (n > before or hit);
            if (hit) return .{ .n = n, .matched = true, .joined = joined };
            if (joined) return .{ .n = n, .matched = false, .began = list.len == 0, .joined = list.len != 0 };
        }
        return .{ .n = n, .matched = false };
    }

    /// Does state `s` reach the match at the end of the text?
    fn accepts(d: *FindDfa, re: *const Regex, s: u16) bool {
        const st = &d.states.items[s];
        if (st.eoi == .unknown) {
            probe(.fwd_eoi);
            var seen: Dfa.Set = .{ 0, 0 };
            var n: usize = 0;
            var out: [Dfa.max_insts]u16 = undefined;
            var found = false;
            const list = d.pcs.items[st.off..][0..st.len];
            for (0..list.len + @intFromBool(st.restart)) |i| {
                const pc0: u16 = if (i < list.len) list[i] else 0;
                if (closure(re, &seen, pc0, st.ctx.rep(), null, 0, &out, &n)) {
                    found = true;
                    break;
                }
            }
            st.eoi = if (found) .yes else .no;
        }
        return st.eoi == .yes;
    }

    /// Follow the empty transitions from `pc0` at a position between `prev`
    /// and `next`, in `Matcher.addThread`'s order, skipping what `seen`
    /// holds: a consuming instruction that takes `cp` (none when `next` is
    /// null) appends the one after it to `out`; true at the match.
    fn closure(re: *const Regex, seen: *Dfa.Set, pc0: u16, prev: ?u21, next: ?u21, cp: u21, out: *[Dfa.max_insts]u16, n: *usize) bool {
        var stack: [2 * Dfa.max_insts + 1]u16 = undefined;
        stack[0] = pc0;
        var sp: usize = 1;
        while (sp != 0) {
            sp -= 1;
            const pc = stack[sp];
            const bit = @as(u64, 1) << @truncate(pc);
            if (seen[pc >> 6] & bit != 0) continue;
            seen[pc >> 6] |= bit;
            switch (re.insts[pc]) {
                .jmp => |t| {
                    stack[sp] = t;
                    sp += 1;
                },
                .split => |sx| {
                    stack[sp] = sx.y;
                    stack[sp + 1] = sx.x;
                    sp += 2;
                },
                .save => {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .assert => |a| if (assertHolds(a, prev, next)) {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .match => return true,
                .rune, .any, .any_not_nl => if (next != null and re.consumes(pc, cp)) {
                    out[n.*] = pc + 1;
                    n.* += 1;
                },
            }
        }
        return false;
    }

    fn hash(list: []const u16, ctx: Dfa.Ctx, restart: bool) u32 {
        var h: u32 = 0x811c9dc5 ^ (@as(u32, @backingInt(ctx)) << 1 | @intFromBool(restart));
        for (list) |pc| h = (h ^ pc) *% 0x01000193;
        return h ^ (h >> 15);
    }

    /// Empty the forward table and what remembers its states.
    fn flush(d: *FindDfa) void {
        d.states.clearRetainingCapacity();
        d.trans.clearRetainingCapacity();
        d.pcs.clearRetainingCapacity();
        d.table = @splat(0);
        d.idle = @splat(0);
        d.anchored = @splat(0);
        if (d.wide) |w| w.fwd = @splat(.empty);
        probe(.fwd_flush);
        d.flushes += 1;
    }

    /// The state for (`list`, `ctx`, `restart`), added if new; `flushed`:
    /// the table was full and emptied first, every earlier id is gone.
    fn intern(d: *FindDfa, list: []const u16, ctx: Dfa.Ctx, restart: bool) std.mem.Allocator.Error!struct { id: u16, flushed: bool } {
        const mask = d.table.len - 1;
        var i = hash(list, ctx, restart) & mask;
        while (d.table[i] != 0) : (i = (i + 1) & mask) {
            const id = d.table[i] - 1;
            const st = d.states.items[id];
            if (st.ctx == ctx and st.restart == restart and std.mem.eql(u16, d.pcs.items[st.off..][0..st.len], list)) return .{ .id = id, .flushed = false };
        }
        var flushed = false;
        if (d.states.items.len == d.limit) {
            d.flush();
            flushed = true;
            i = hash(list, ctx, restart) & mask;
        }
        const id: u16 = @intCast(d.states.items.len);
        comptime std.debug.assert(max_states << 8 <= std.math.maxInt(u16));
        comptime std.debug.assert(std.math.isPowerOfTwo(d.table.len) and d.table.len > 2 * max_states);
        try d.states.ensureUnusedCapacity(d.gpa, 1);
        try d.trans.ensureUnusedCapacity(d.gpa, 2);
        try d.pcs.appendSlice(d.gpa, list);
        d.states.appendAssumeCapacity(.{ .off = @intCast(d.pcs.items.len - list.len), .len = @intCast(list.len), .ctx = ctx, .restart = restart });
        if (d.trans.items.len == 0) d.trans.appendAssumeCapacity(@splat(unknown)); // row 0
        d.trans.appendAssumeCapacity(@splat(unknown));
        d.table[i] = id + 1;
        return .{ .id = id, .flushed = flushed };
    }
};

/// `captures` for a one-pass program (RE2's and Rust's one-pass engine):
/// one where, read anchored, the next code point always picks at most one
/// way on. Then the search is one thread whose captures are written in
/// place — no per-thread copies (Pike VM), no visited bits or pending
/// branches (backtracker). A root is where the thread stands before reading
/// (instruction 0, or just after a consuming one); its closure, in priority
/// order, gives the ways out (`Edge`: the consuming instruction, the slots
/// set and the assertions passed on the way) and the match, if one is on the
/// way. One-pass: the ways out of each root consume disjoint sets. A way
/// below the match is cut (leftmost-first); a match below a way is pending —
/// the thread goes on, and the last match passed is the answer when it dies.
const OnePass = struct {
    /// Slots the engine carries (16 groups): a step's fit one word.
    const max_slots = 32;
    const match_bit = 56;
    /// A way out, as `step` packs it: the root it leads to as the offset of
    /// its `trans` row (bits 0–15, root × 128: the next lookup takes no
    /// shift or multiply, the loop's dependency chain is the load alone;
    /// never 0, no edge leads back to the start), the slots set on the way
    /// (16–47), the assertions passed (48–55, one bit per kind in `kinds`),
    /// and bit `match_bit` when a match is on the way from that root (the
    /// loop reads the root only then). 0: none.
    const Edge = struct { slots: u32, next: u16, pc: u16, asserts: u8, step: u64 = 0 };
    const Root = struct {
        /// Its edges: `edges[first..][0..len]`.
        first: u16,
        len: u16,
        /// A match is on the way: the slots and assertions on the way to it.
        has_match: bool,
        match_asserts: u8,
        match_slots: u32,
    };
    const Match = struct { slots: u32, asserts: u8 };
    /// The assertion kinds a program passes, bit `i` of an `asserts` mask
    /// being `list[i]`: eight fit the step's byte, of the 18 kinds (the
    /// Rust grammar's included); a program with more is not taken.
    const Kinds = struct {
        list: [8]Assert = undefined,
        n: u8 = 0,

        fn bit(ks: *Kinds, a: Assert) NotOnePass!u8 {
            for (ks.list[0..ks.n], 0..) |x, i| if (x == a) return @as(u8, 1) << @intCast(i);
            if (ks.n == ks.list.len) return error.NotOnePass;
            ks.list[ks.n] = a;
            ks.n += 1;
            return @as(u8, 1) << @intCast(ks.n - 1);
        }
    };

    gpa: std.mem.Allocator,
    kinds: Kinds,
    roots: std.ArrayList(Root),
    /// Per root, per ASCII byte: the step that reads it (one load per byte:
    /// the step is the whole transition, as Rust's one-pass table).
    trans: std.ArrayList([128]u64),
    edges: std.ArrayList(Edge),

    /// The engine for `re`, or null: not one-pass, or no memory.
    fn make(gpa: std.mem.Allocator, re: *const Regex) ?*OnePass {
        const n = re.insts.len;
        const k = re.names.len * 2;
        if (n > Dfa.max_insts or k > max_slots) return null;
        var roots: std.ArrayList(Root) = .empty;
        var edges: std.ArrayList(Edge) = .empty;
        var trans: std.ArrayList([128]u64) = .empty;
        var root_pcs: [Dfa.max_insts + 1]u16 = undefined;
        // pc → its root + 1 (0: none yet).
        var root_of: [Dfa.max_insts + 1]u16 = @splat(0);
        var kinds: Kinds = .{};
        const ok = blk: {
            root_pcs[0] = 0;
            root_of[0] = 1;
            var nroots: usize = 1;
            var r: usize = 0;
            while (r < nroots) : (r += 1) {
                const first = edges.items.len;
                const match = closure(re, root_pcs[r], k, gpa, &edges, &kinds) catch break :blk false;
                const out = edges.items[first..];
                for (out, 0..) |*e, i| {
                    for (out[0..i]) |o| if (overlap(re, o.pc, e.pc)) break :blk false;
                    const next = e.pc + 1;
                    if (root_of[next] == 0) {
                        root_pcs[nroots] = next;
                        nroots += 1;
                        root_of[next] = @intCast(nroots);
                    }
                    e.next = root_of[next] - 1;
                }
                const mt: Match = match orelse .{ .slots = 0, .asserts = 0 };
                roots.append(gpa, .{
                    .first = @intCast(first),
                    .len = @intCast(out.len),
                    .has_match = match != null,
                    .match_asserts = mt.asserts,
                    .match_slots = mt.slots,
                }) catch break :blk false;
            }
            // The steps, once every root's match is known.
            for (edges.items) |*e| {
                const m: u64 = @intFromBool(roots.items[e.next].has_match);
                e.step = m << match_bit | @as(u64, e.asserts) << 48 | @as(u64, e.slots) << 16 | @as(u64, e.next) << 7;
            }
            trans.ensureTotalCapacityPrecise(gpa, roots.items.len) catch break :blk false;
            for (roots.items) |root| {
                const row = trans.addOneAssumeCapacity();
                row.* = @splat(0);
                for (row, 0..) |*slot, c| for (edges.items[root.first..][0..root.len]) |e| {
                    if (re.consumes(e.pc, @intCast(c))) slot.* = e.step;
                };
            }
            break :blk true;
        };
        const op: ?*OnePass = if (ok) gpa.create(OnePass) catch null else null;
        const p = op orelse {
            roots.deinit(gpa);
            edges.deinit(gpa);
            trans.deinit(gpa);
            return null;
        };
        p.* = .{ .gpa = gpa, .kinds = kinds, .roots = roots, .trans = trans, .edges = edges };
        return p;
    }

    const NotOnePass = error{NotOnePass} || std.mem.Allocator.Error;

    /// Append the edges out of `pc0` to `edges`, in priority order (the Pike
    /// VM's `addThread` walk); return the match, when one is on the way. A
    /// state first reached past an assertion, then again, is not one-pass:
    /// whether the first way gets there depends on the text, and when it
    /// does not, the second way does. So is a way below a match past an
    /// assertion: whether the match cuts it depends on the text.
    fn closure(re: *const Regex, pc0: u16, k: usize, gpa: std.mem.Allocator, edges: *std.ArrayList(Edge), kinds: *Kinds) NotOnePass!?Match {
        const Item = struct { pc: u16, slots: u32, asserts: u8 };
        // 0 unseen, 1 seen, 2 seen past an assertion.
        var seen: [Dfa.max_insts]u8 = @splat(0);
        var stack: [2 * Dfa.max_insts]Item = undefined;
        var sp: usize = 1;
        stack[0] = .{ .pc = pc0, .slots = 0, .asserts = 0 };
        var match: ?Match = null;
        while (sp != 0) {
            sp -= 1;
            var it = stack[sp];
            if (seen[it.pc] != 0) {
                if (seen[it.pc] == 2) return error.NotOnePass;
                continue;
            }
            seen[it.pc] = if (it.asserts != 0) 2 else 1;
            switch (re.insts[it.pc]) {
                .jmp => |t| {
                    it.pc = t;
                    stack[sp] = it;
                    sp += 1;
                },
                .split => |s| {
                    stack[sp] = .{ .pc = s.y, .slots = it.slots, .asserts = it.asserts };
                    stack[sp + 1] = .{ .pc = s.x, .slots = it.slots, .asserts = it.asserts };
                    sp += 2;
                },
                .save => |slot| {
                    if (slot < k) it.slots |= @as(u32, 1) << @intCast(slot);
                    it.pc += 1;
                    stack[sp] = it;
                    sp += 1;
                },
                .assert => |a| {
                    it.asserts |= try kinds.bit(a);
                    it.pc += 1;
                    stack[sp] = it;
                    sp += 1;
                },
                .match => match = .{ .slots = it.slots, .asserts = it.asserts },
                .rune, .any, .any_not_nl => if (match) |mt| {
                    if (mt.asserts != 0) return error.NotOnePass;
                } else {
                    try edges.append(gpa, .{ .slots = it.slots, .next = undefined, .pc = it.pc, .asserts = it.asserts });
                },
            }
        }
        return match;
    }

    /// Whether some code point is read by both `a` and `b`.
    fn overlap(re: *const Regex, a: u16, b: u16) bool {
        const ra = re.insts[a];
        const rb = re.insts[b];
        if (ra == .any or rb == .any) return true;
        if (ra == .any_not_nl and rb == .any_not_nl) return true;
        if (ra == .any_not_nl) return !onlyNewline(re, rb.rune);
        if (rb == .any_not_nl) return !onlyNewline(re, ra.rune);
        const x = re.ranges[ra.rune.start..][0..ra.rune.len];
        const y = re.ranges[rb.rune.start..][0..rb.rune.len];
        var i: usize = 0;
        var j: usize = 0;
        while (i < x.len and j < y.len) {
            if (x[i].hi < y[j].lo) {
                i += 1;
            } else if (y[j].hi < x[i].lo) {
                j += 1;
            } else return true;
        }
        return false;
    }

    fn onlyNewline(re: *const Regex, r: @FieldType(Inst, "rune")) bool {
        const rs = re.ranges[r.start..][0..r.len];
        return rs.len == 1 and rs[0].lo == '\n' and rs[0].hi == '\n';
    }

    fn deinit(op: *OnePass) void {
        op.roots.deinit(op.gpa);
        op.trans.deinit(op.gpa);
        op.edges.deinit(op.gpa);
    }

    /// The leftmost-first match starting at `at`, its slots into `best`
    /// (`caps` scratch); `reach` set to where the reading stopped.
    noinline fn run(op: *const OnePass, re: *const Regex, input: []const u8, at: usize, caps: []usize, best: []usize, reach: *usize) bool {
        probe(.op_run);
        // The slots written in `caps`, and in `best` by the last match: no
        // clearing and copying of the whole slices (with a length known only
        // at run time, each a `compiler_rt` call).
        var set: u32 = 0;
        var best_set: u32 = 0;
        const roots = op.roots.items;
        const trans: [*]const u64 = @ptrCast(op.trans.items.ptr);
        // The root's `trans` row offset (root × 128).
        var r: usize = 0;
        var pos = at;
        var matched = false;
        var has_match = roots[0].has_match;
        // Few values live across the loop (measured: with the code point
        // before kept in one, the loop spilled to the stack): what an
        // assertion needs is read from the text when one is passed.
        while (true) {
            if (has_match) {
                const root = roots[r >> 7];
                if (root.match_asserts == 0 or holdAt(&op.kinds, root.match_asserts, input, pos)) {
                    var cs = set;
                    while (cs != 0) : (cs &= cs - 1) best[@ctz(cs)] = caps[@ctz(cs)];
                    setSlots(best, root.match_slots, pos);
                    best_set = set | root.match_slots;
                    matched = true;
                    if (root.len == 0) break;
                }
            }
            // Steps that only move to the next root (no slot, assertion or
            // match: nothing above 16 bits), in a loop of few live values;
            // the step that ends it is read again below.
            while (pos < input.len) {
                const c = input[pos];
                if (c >= 0x80) break;
                const step = trans[r + c];
                if (step == 0 or step >> 16 != 0) break;
                r = @as(u16, @truncate(step));
                probe(.op_fast);
                pos += 1;
            }
            if (pos >= input.len) break;
            const c = input[pos];
            var w: usize = 1;
            var step: u64 = undefined;
            if (c < 0x80) {
                step = trans[r + c];
                if (step == 0) break;
            } else {
                const ws = op.wideStep(re, input, pos, r);
                if (ws.step == 0) break;
                step = ws.step;
                w = ws.w;
            }
            const asserts: u8 = @truncate(step >> 48);
            if (asserts != 0 and !holdAt(&op.kinds, asserts, input, pos)) break;
            const slots: u32 = @truncate(step >> 16);
            setSlots(caps, slots, pos);
            set |= slots;
            pos += w;
            r = @as(u16, @truncate(step));
            has_match = step >> match_bit != 0;
        }
        reach.* = pos;
        if (matched) {
            var unset = ~best_set & ((@as(u64, 1) << @intCast(best.len)) - 1);
            while (unset != 0) : (unset &= unset - 1) best[@ctz(unset)] = nil;
        }
        return matched;
    }

    inline fn setSlots(caps: []usize, slots: u32, pos: usize) void {
        var s = slots;
        while (s != 0) : (s &= s - 1) caps[@ctz(s)] = pos;
    }

    /// The step from root row `r` over the code point past ASCII at `pos`
    /// (0: none takes it) and its width. Out of line, as `holdAt`: inlined,
    /// the decode and the edge walk kept the loop's pointers on the stack
    /// (measured: 40 instructions per ASCII byte).
    noinline fn wideStep(op: *const OnePass, re: *const Regex, input: []const u8, pos: usize, r: usize) struct { step: u64, w: usize } {
        probe(.op_wide);
        const d = decode(input, pos);
        const root = op.roots.items[r >> 7];
        for (op.edges.items[root.first..][0..root.len]) |edge| {
            if (re.consumes(edge.pc, d.cp.?)) return .{ .step = edge.step, .w = d.w };
        }
        return .{ .step = 0, .w = d.w };
    }

    /// Do `asserts` hold at `pos`?
    noinline fn holdAt(kinds: *const Kinds, asserts: u8, input: []const u8, pos: usize) bool {
        return holdAll(kinds, asserts, runeBefore(input, pos), decode(input, pos).cp);
    }

    fn holdAll(kinds: *const Kinds, asserts: u8, prev: ?u21, next: ?u21) bool {
        var s = asserts;
        while (s != 0) : (s &= s - 1) {
            if (!assertHolds(kinds.list[@ctz(s)], prev, next)) return false;
        }
        return true;
    }
};

fn hasRustAsserts(insts: []const Inst) bool {
    for (insts) |inst| {
        if (inst == .assert and @backingInt(inst.assert) > @backingInt(Assert.not_word_boundary)) return true;
    }
    return false;
}

/// A Unicode word assertion (the Rust grammar's `\b`, `\B`, `\<`, `\>` and
/// half boundaries under Unicode): the code point's class past ASCII is not
/// one of `Dfa.Ctx`'s.
fn hasUnicodeAsserts(insts: []const Inst) bool {
    for (insts) |inst| {
        if (inst != .assert) continue;
        switch (inst.assert) {
            .word_boundary_unicode, .not_word_boundary_unicode, .word_start_unicode, .word_end_unicode, .word_start_half_unicode, .word_end_half_unicode => return true,
            else => {},
        }
    }
    return false;
}

fn hasAsserts(insts: []const Inst) bool {
    for (insts) |inst| {
        if (inst == .assert) return true;
    }
    return false;
}

/// Table capacities `Regex.compile` tries first, on the stack: every pattern
/// short of a large counted repetition or a big case-folded class fits.
const small_capacity: syntax.Capacity = .{ .insts = 256, .ranges = 256, .nodes = 256 };

/// Where a match can start, worked out from the program once at compile time
/// so the search skips positions where no thread could begin. Only consulted
/// while no thread is alive, so it never changes which match is found.
pub const Prefilter = struct {
    /// Every match starts at the start of the text (each path passes `\A`).
    anchored: bool = false,
    /// Every match ends at the end of the text (each path to the match
    /// passes `\z`), and not every one starts at its start: `isMatch` reads
    /// the text backwards from its end (`Regex.runRevDfa`).
    end_anchored: bool = false,
    /// With `end_anchored`: the last byte of every match is in this set (as
    /// `first`); null when a match can be empty, or end with any byte.
    last: ?[4]u64 = null,
    /// With `end_anchored`: every match ends with `tail_len` ASCII code
    /// points, the i-th from the end one of the two bytes `tail[i]` (the same
    /// byte twice for a literal; `(?i)` gives the two cases).
    tail: [16][2]u8 = undefined,
    tail_len: u8 = 0,
    /// The first byte of every match is in this set (bit b of word b/64);
    /// null when a match can be empty, or start with any byte.
    first: ?[4]u64 = null,
    /// The set's only member, when it has one.
    single: ?u8 = null,
    /// The first bytes of the literal text every match begins with
    /// (`Regex.literalPrefix`), up to 16; used from two bytes on.
    lit: [16]u8 = undefined,
    lit_len: u8 = 0,
    /// Without such a literal: the literal prefixes every match begins with
    /// (two bytes or more, at most `teddy.max_pats`), searched for together.
    /// Out of line (~400 B, most patterns have none): owned like the tables.
    teddy: ?*const teddy.Teddy = null,
    /// `first` as a SIMD scan, when it fits one (`teddy.ByteSet`).
    bytes: ?teddy.ByteSet = null,
    /// Bytes every match contains somewhere (`requiredLiteral`), `need_len`
    /// of them: a text without them has no match. None (0) where a literal
    /// prefix is searched for as fast, or the search is over at once.
    need: [16]u8 = undefined,
    need_len: u8 = 0,

    /// Shorter texts are left to the engines, which need no longer.
    const need_from = 64;

    /// No match starts at or after `pos`, because the text lacks `need` there.
    /// Every match holds one, so a search that finds one reads it no further
    /// than the match's end: a caller's loop over all matches stays linear.
    fn lacks(pf: *const Prefilter, input: []const u8, pos: usize) bool {
        if (pf.need_len == 0 or input.len - pos < need_from) return false;
        probe(.need_scan);
        const at = if (pf.need_len == 1)
            std.mem.findScalarPos(u8, input, pos, pf.need[0])
        else
            findLiteral(input, pos, pf.need[0..pf.need_len]);
        return at == null;
    }

    /// The first position at or after `pos` whose byte may start a match.
    fn next(pf: *const Prefilter, input: []const u8, pos: usize) ?usize {
        if (pf.lit_len >= 2) return findLiteral(input, pos, pf.lit[0..pf.lit_len]);
        if (pf.teddy) |t| return t.find(input, pos);
        if (pf.single) |c| return std.mem.findScalarPos(u8, input, pos, c);
        if (pf.bytes) |*b| return b.find(input, pos);
        const set = pf.first.?;
        var i = pos;
        while (i < input.len) : (i += 1) {
            const c = input[i];
            if (set[c >> 6] & (@as(u64, 1) << @truncate(c)) != 0) return i;
        }
        return null;
    }
};

/// The first occurrence of `lit` (two bytes or more) at or after `pos`:
/// 32 positions at a time, those whose first AND last byte match are checked
/// in full ("packed pair"; `std.mem.findPos` compares byte by byte for a
/// short needle).
fn findLiteral(input: []const u8, pos: usize, lit: []const u8) ?usize {
    const V = @Vector(32, u8);
    const last = lit.len - 1;
    const first_v: V = @splat(lit[0]);
    const last_v: V = @splat(lit[last]);
    var i = pos;
    // Two blocks per test: a candidate is rare, the loop is the cost.
    while (i + last + 64 <= input.len) : (i += 64) {
        probe(.fl_block64);
        const a0: V = input[i..][0..32].*;
        const b0: V = input[i + last ..][0..32].*;
        const a1: V = input[i + 32 ..][0..32].*;
        const b1: V = input[i + 32 + last ..][0..32].*;
        const m0 = @as(u32, @bitCast(a0 == first_v)) & @as(u32, @bitCast(b0 == last_v));
        const m1 = @as(u32, @bitCast(a1 == first_v)) & @as(u32, @bitCast(b1 == last_v));
        var mask = @as(u64, m1) << 32 | m0;
        while (mask != 0) : (mask &= mask - 1) {
            const at = i + @ctz(mask);
            if (std.mem.eql(u8, input[at + 1 ..][0 .. last - 1], lit[1..last])) return at;
        }
    }
    while (i + last + 32 <= input.len) : (i += 32) {
        probe(.fl_block32);
        const a: V = input[i..][0..32].*;
        const b: V = input[i + last ..][0..32].*;
        const m1: u32 = @bitCast(a == first_v);
        const m2: u32 = @bitCast(b == last_v);
        var mask = m1 & m2;
        while (mask != 0) : (mask &= mask - 1) {
            const at = i + @ctz(mask);
            if (std.mem.eql(u8, input[at + 1 ..][0 .. last - 1], lit[1..last])) return at;
        }
    }
    while (i + lit.len <= input.len) : (i += 1) {
        if (input[i] == lit[0] and std.mem.eql(u8, input[i..][0..lit.len], lit)) return i;
    }
    return null;
}

/// Work out `Prefilter` from a program: follow the empty transitions from the
/// start. `anchored` when a `\A` stands before every consuming state and the
/// match; `first` from the UTF-8 lead bytes of every class reachable there.
/// Byte positions the set skips are never the start of a code point the VM
/// would decode differently: a lead or ASCII byte always starts one, and a set
/// that could need a continuation byte (U+FFFD, what an invalid byte reads
/// as) is given up.
///
/// Bytes mode (`bytes`): every byte position may start a match, a byte class
/// takes its raw bytes (`syntax.byte_base`) and a Unicode class only a valid
/// sequence, so `first` is the raw bytes plus the lead bytes, U+FFFD needs no
/// care (an invalid byte never matches it), and the literal prefix is raw
/// bytes. No end analysis: `isMatch` in bytes mode has its own engine.
fn analyze(insts: []const Inst, ranges: []const Range, bytes: bool) Prefilter {
    var pf: Prefilter = .{};
    var seen: std.StaticBitSet(max_insts) = .empty;
    var stack: [2 * max_insts]u16 = undefined;
    var set: [4]u64 = .{ 0, 0, 0, 0 };
    var any_first = false; // a `.`, an empty match, or U+FFFD: no byte set
    var unanchored = false; // a consuming state or the match before any `\A`
    // Two walks: with `\A` as a wall (anchoring), and through it (first bytes).
    for ([_]bool{ true, false }) |wall| {
        seen = .empty;
        var sp: usize = 1;
        stack[0] = 0;
        while (sp != 0) {
            sp -= 1;
            const pc = stack[sp];
            if (seen.isSet(pc)) continue;
            seen.set(pc);
            switch (insts[pc]) {
                .jmp => |t| {
                    stack[sp] = t;
                    sp += 1;
                },
                .split => |sx| {
                    stack[sp] = sx.y;
                    stack[sp + 1] = sx.x;
                    sp += 2;
                },
                .save => {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .assert => |a| if (!(wall and a == .begin_text)) {
                    stack[sp] = pc + 1;
                    sp += 1;
                },
                .match, .any, .any_not_nl => if (wall) {
                    unanchored = true;
                } else {
                    any_first = true;
                },
                .rune => |r| if (wall) {
                    unanchored = true;
                } else for (ranges[r.start..][0..r.len]) |rg| {
                    if (bytes) {
                        if (rg.lo >= syntax.byte_base) {
                            // Raw bytes past ASCII.
                            var c: u32 = rg.lo - syntax.byte_base;
                            while (c <= rg.hi - syntax.byte_base) : (c += 1) set[c >> 6] |= @as(u64, 1) << @truncate(c);
                        } else addLeadBytes(&set, rg);
                        continue;
                    }
                    if (rg.lo <= 0xfffd and 0xfffd <= rg.hi) any_first = true;
                    addLeadBytes(&set, rg);
                },
            }
        }
    }
    pf.anchored = !unanchored;
    pf.end_anchored = !bytes and !pf.anchored and endAnchored(insts);
    if (pf.end_anchored) {
        pf.last = lastBytes(insts, ranges);
        if (pf.last != null) pf.tail_len = tailBytes(insts, ranges, &pf.tail);
    }
    pf.lit_len = @intCast(replace.prefixInto(insts, ranges, &pf.lit));
    if (!pf.anchored and pf.lit_len < 2) pf.need_len = requiredLiteral(insts, ranges, bytes, &pf.need);
    if (!any_first) {
        pf.first = set;
        pf.bytes = teddy.ByteSet.build(set);
        var count: usize = 0;
        for (set) |w| count += @popCount(w);
        if (count == 1) {
            for (set, 0..) |w, i| if (w != 0) {
                pf.single = @intCast(i * 64 + @ctz(w));
            };
            // The search for the start looks for this very byte.
            if (pf.need_len == 1 and pf.single == pf.need[0]) pf.need_len = 0;
        }
    }
    return pf;
}

/// The longest literal text every match contains, up to `out.len` bytes; the
/// first of equal ones. 0 when there is none.
///
/// A program runs from instruction 0 to its `match`, the last one. An
/// instruction no jump or split leads past is therefore on every way through:
/// one pass keeps the furthest target seen. Neighbours that consume one code
/// point each, with nothing but `save`s and assertions between them, are read
/// one after the other, so their text stands together in the match.
fn requiredLiteral(insts: []const Inst, ranges: []const Range, bytes: bool, out: *[16]u8) u8 {
    var best: u8 = 0;
    var cur: [16]u8 = undefined;
    var n: u8 = 0;
    var past: usize = 0; // an earlier instruction leads here
    for (insts, 0..) |inst, pc| {
        var utf8: [4]u8 = undefined;
        const text: []const u8 = switch (inst) {
            .save, .assert => continue,
            .match => return if (pc + 1 == insts.len) best else 0,
            .jmp => |t| blk: {
                past = @max(past, t);
                break :blk "";
            },
            .split => |sx| blk: {
                past = @max(past, sx.x, sx.y);
                break :blk "";
            },
            .any, .any_not_nl => "",
            .rune => |r| blk: {
                if (past > pc or r.len != 1) break :blk "";
                const cp = ranges[r.start].lo;
                if (cp != ranges[r.start].hi) break :blk "";
                if (bytes and cp >= syntax.byte_base) {
                    utf8[0] = @intCast(cp - syntax.byte_base);
                    break :blk utf8[0..1];
                }
                // U+FFFD is also what an invalid byte reads as.
                if (cp == 0xfffd) break :blk "";
                break :blk utf8[0 .. std.unicode.utf8Encode(cp, &utf8) catch 0];
            },
        };
        if (text.len == 0) {
            n = 0;
            continue;
        }
        if (n + text.len > cur.len) {
            n = cur.len; // what follows would not be next to what is held
            continue;
        }
        @memcpy(cur[n..][0..text.len], text);
        n += @intCast(text.len);
        if (n > best) {
            best = n;
            @memcpy(out[0..n], cur[0..n]);
        }
    }
    return 0;
}

/// The `Prefilter.teddy` for a program `analyze` gave `pf`, or null: only
/// where a match can start anywhere and no literal prefix is searched for.
fn buildTeddy(pf: *const Prefilter, insts: []const Inst, ranges: []const Range) ?teddy.Teddy {
    if (pf.anchored or pf.first == null or pf.lit_len >= 2) return null;
    return .build(insts, ranges);
}

/// Does every path to the match pass a `\z`? Follows the empty transitions
/// from the start and from after every consuming instruction, with `\z` as a
/// wall and every other assertion passable.
fn endAnchored(insts: []const Inst) bool {
    // Without a `\z` nothing can wall off the match.
    const has_end = for (insts) |inst| {
        if (inst == .assert and inst.assert == .end_text) break true;
    } else false;
    if (!has_end) return false;
    var seen: std.StaticBitSet(max_insts) = .empty;
    // The start and every consuming instruction, then two per instruction walked.
    var stack: [3 * max_insts + 1]u16 = undefined;
    var sp: usize = 1;
    stack[0] = 0;
    for (insts, 0..) |inst, pc| switch (inst) {
        .rune, .any, .any_not_nl => {
            stack[sp] = @intCast(pc + 1);
            sp += 1;
        },
        else => {},
    };
    while (sp != 0) {
        sp -= 1;
        const pc = stack[sp];
        if (seen.isSet(pc)) continue;
        seen.set(pc);
        switch (insts[pc]) {
            .jmp => |t| {
                stack[sp] = t;
                sp += 1;
            },
            .split => |sx| {
                stack[sp] = sx.y;
                stack[sp + 1] = sx.x;
                sp += 2;
            },
            .save => {
                stack[sp] = pc + 1;
                sp += 1;
            },
            .assert => |a| if (a != .end_text) {
                stack[sp] = pc + 1;
                sp += 1;
            },
            .match => return false,
            .rune, .any, .any_not_nl => {},
        }
    }
    return true;
}

/// Does the match follow `pc0` without consuming input (every assertion
/// passable)?
fn reachesMatch(insts: []const Inst, pc0: u16) bool {
    var seen: std.StaticBitSet(max_insts) = .empty;
    var stack: [2 * max_insts]u16 = undefined;
    var sp: usize = 1;
    stack[0] = pc0;
    while (sp != 0) {
        sp -= 1;
        const pc = stack[sp];
        if (seen.isSet(pc)) continue;
        seen.set(pc);
        switch (insts[pc]) {
            .jmp => |t| {
                stack[sp] = t;
                sp += 1;
            },
            .split => |sx| {
                stack[sp] = sx.y;
                stack[sp + 1] = sx.x;
                sp += 2;
            },
            .save, .assert => {
                stack[sp] = pc + 1;
                sp += 1;
            },
            .match => return true,
            .rune, .any, .any_not_nl => {},
        }
    }
    return false;
}

/// The bytes a match can end with: the last byte of the UTF-8 encoding of
/// every code point a consuming instruction followed by the match takes —
/// a continuation byte for any past ASCII, and any byte from 0x80 when
/// U+FFFD is among them (an invalid byte reads as it). Null when a match can
/// be empty or end with any byte.
fn lastBytes(insts: []const Inst, ranges: []const Range) ?[4]u64 {
    if (reachesMatch(insts, 0)) return null;
    var set: [4]u64 = .{ 0, 0, 0, 0 };
    for (insts, 0..) |inst, pc| {
        switch (inst) {
            .rune, .any, .any_not_nl => {},
            else => continue,
        }
        if (!reachesMatch(insts, @intCast(pc + 1))) continue;
        switch (inst) {
            .rune => |r| for (ranges[r.start..][0..r.len]) |rg| {
                if (rg.lo <= 0x7f) setByteRange(&set, rg.lo, @min(rg.hi, 0x7f));
                if (rg.hi >= 0x80) set[2] = ~@as(u64, 0); // 0x80..0xbf
                if (rg.lo <= 0xfffd and 0xfffd <= rg.hi) set[3] = ~@as(u64, 0);
            },
            else => return null,
        }
    }
    return set;
}

/// Fill `tail` (see `Prefilter.tail`) and return its length, for a program
/// with no empty match whose matches all end at the end of the text. Level k
/// holds the consuming instructions that can take the k-th code point from
/// the end of a match: level 1 those followed by the match, level k+1 those
/// followed by a member of level k (every assertion passable). It stops at
/// a level with a non-ASCII member or more than two bytes, and after a level
/// the start reaches (a match may be that short).
fn tailBytes(insts: []const Inst, ranges: []const Range, tail: *[16][2]u8) u8 {
    if (insts.len > Dfa.max_insts) return 0;
    // What follows each consuming instruction without consuming input: the
    // consuming instructions and the match (pc 0's own entry: the start).
    var follow: [Dfa.max_insts]Dfa.Set = undefined;
    for (insts, 0..) |inst, pc| {
        follow[pc] = switch (inst) {
            .rune, .any, .any_not_nl => closureOf(insts, @intCast(pc + 1)),
            else => .{ 0, 0 },
        };
    }
    const start = closureOf(insts, 0);
    var level: Dfa.Set = .{ 0, 0 };
    for (insts, 0..) |inst, pc| if (inst == .match) {
        level[pc >> 6] |= @as(u64, 1) << @truncate(pc);
    };
    var n: u8 = 0;
    while (n < tail.len) {
        var next: Dfa.Set = .{ 0, 0 };
        for (insts, 0..) |_, pc| {
            if (follow[pc][0] & level[0] != 0 or follow[pc][1] & level[1] != 0) next[pc >> 6] |= @as(u64, 1) << @truncate(pc);
        }
        level = next;
        var bytes: [2]u8 = undefined;
        var nb: usize = 0;
        for (insts, 0..) |inst, pc| {
            if (level[pc >> 6] & (@as(u64, 1) << @truncate(pc)) == 0) continue;
            const r = switch (inst) {
                .rune => |r| r,
                else => return n,
            };
            for (ranges[r.start..][0..r.len]) |rg| {
                if (rg.hi >= 0x80) return n;
                var c: u32 = rg.lo;
                while (c <= rg.hi) : (c += 1) {
                    const b: u8 = @intCast(c);
                    if (std.mem.findScalar(u8, bytes[0..nb], b) != null) continue;
                    if (nb == 2) return n;
                    bytes[nb] = b;
                    nb += 1;
                }
            }
        }
        if (nb == 0) return n;
        tail[n] = .{ bytes[0], bytes[nb - 1] };
        n += 1;
        if (start[0] & level[0] != 0 or start[1] & level[1] != 0) return n;
    }
    return n;
}

/// The consuming instructions and the match that follow `pc0` without
/// consuming input (every assertion passable), as a `Dfa.Set`.
fn closureOf(insts: []const Inst, pc0: u16) Dfa.Set {
    var seen: Dfa.Set = .{ 0, 0 };
    var out: Dfa.Set = .{ 0, 0 };
    var stack: [2 * Dfa.max_insts + 1]u16 = undefined;
    var sp: usize = 1;
    stack[0] = pc0;
    while (sp != 0) {
        sp -= 1;
        const pc = stack[sp];
        const bit = @as(u64, 1) << @truncate(pc);
        if (seen[pc >> 6] & bit != 0) continue;
        seen[pc >> 6] |= bit;
        switch (insts[pc]) {
            .jmp => |t| {
                stack[sp] = t;
                sp += 1;
            },
            .split => |sx| {
                stack[sp] = sx.y;
                stack[sp + 1] = sx.x;
                sp += 2;
            },
            .save, .assert => {
                stack[sp] = pc + 1;
                sp += 1;
            },
            .match, .rune, .any, .any_not_nl => out[pc >> 6] |= bit,
        }
    }
    return out;
}

/// Add the first bytes of the UTF-8 encodings of `r` to `set`.
fn addLeadBytes(set: *[4]u64, r: Range) void {
    const Band = struct { lo: u21, hi: u21, shift: u5, tag: u8 };
    const bands = [_]Band{
        .{ .lo = 0, .hi = 0x7f, .shift = 0, .tag = 0 },
        .{ .lo = 0x80, .hi = 0x7ff, .shift = 6, .tag = 0xc0 },
        .{ .lo = 0x800, .hi = 0xffff, .shift = 12, .tag = 0xe0 },
        .{ .lo = 0x10000, .hi = 0x10ffff, .shift = 18, .tag = 0xf0 },
    };
    for (bands) |band| {
        const lo: u32 = @max(r.lo, band.lo);
        const hi: u32 = @min(r.hi, band.hi);
        if (lo > hi) continue;
        setByteRange(set, band.tag | (lo >> band.shift), band.tag | (hi >> band.shift));
    }
}

/// Add the bytes `lo..=hi` (both below 256) to `set`, a word at a time.
fn setByteRange(set: *[4]u64, lo: u32, hi: u32) void {
    var w = lo >> 6;
    while (w <= hi >> 6) : (w += 1) {
        const from: u6 = if (w == lo >> 6) @truncate(lo) else 0;
        const to: u6 = if (w == hi >> 6) @truncate(hi) else 63;
        set[w] |= (~@as(u64, 0) << from) & (~@as(u64, 0) >> (63 - to));
    }
}

// ── submatches ──────────────────────────────────────────────────────────────

const nil = std.math.maxInt(usize);

/// VM scratch for one `Regex`, sized once by its program: leftmost-first
/// `find`, `captures`, and a non-overlapping iterator. Not thread-safe — one
/// per thread; the `Regex` itself is shared.
pub const Matcher = struct {
    gpa: std.mem.Allocator,
    re: *const Regex,
    /// Capture slots per thread: two per group.
    k: usize,
    /// The one allocation the slices below live in.
    block: []usize,
    lists: [2]List,
    stack: []Entry,
    tmp: []usize,
    best: []usize,
    /// The backtracker's scratch, grown on first use: one bit per
    /// (position, instruction) visited, all zero between searches; and its
    /// stack of pending branches and capture restores.
    bt_visited: std.ArrayList(u64) = .empty,
    bt_jobs: std.ArrayList(Job) = .empty,
    /// Positions the backtracker's bit budget covers for this program
    /// (worked out once: the division was 4 % of a short search).
    bt_width: usize,
    /// `find`'s DFA, made once `vm_read` reaches `dfa_after`.
    dfa: ?*FindDfa = null,
    /// Bytes mode: `find`'s DFA (`BytesFindDfa`), made the same way.
    bdfa: ?*BytesFindDfa = null,
    /// Bytes of text `find` handed to the VMs before the DFA was made.
    vm_read: usize = 0,
    /// Tests only: always the Pike VM, to compare the two engines.
    pike_only: bool = false,
    /// Tests only: the DFA from the first `find`, however short the text.
    dfa_eager: bool = false,
    /// Tests only: the DFA's tables a few states large, so they fill.
    dfa_small: bool = false,
    /// `captures`' one-pass engine, made with the DFA (when the program is
    /// one-pass); `onepass_tried` once that was worked out.
    onepass: ?*OnePass = null,
    onepass_tried: bool = false,
    /// Tests only: `captures` never by the one-pass engine (to test the
    /// backtracker on long texts).
    onepass_off: bool = false,
    /// Set for the call by `findAnchored`/`capturesAnchored`: a match must
    /// start at `from`.
    anchor: bool = false,

    /// Explore `pc` at `pos`, or (`restore`) put `pos` back into capture
    /// slot `pc`. A plain struct, not a tagged union: a union built on the
    /// stack wrote its tag as a byte and copied it out as a word, a failed
    /// store forward on every push (measured: 19 % of a short search).
    const Job = struct { pos: usize, pc: u16, restore: bool };

    /// The backtracker runs when (positions × instructions) fits this many
    /// bits (Go's limit too): a short text, where it beats the Pike VM's
    /// per-thread capture copies.
    const max_backtrack_bits = 256 * 1024;
    /// Pending branches and restores the backtracker may hold (~400 KiB);
    /// past it the search is handed to the Pike VM.
    const max_backtrack_jobs = 16 * 1024;

    const List = struct {
        pcs: []u16,
        caps: []usize,
        seen: []u32,
        /// Bytes mode: bytes left of the sequence the thread is inside (0: at
        /// a boundary); 1..3 entries are keyed in `seen` past the first `n`.
        rem: []u8,
        gen: u32 = 0,
        n: usize = 0,

        fn clear(l: *List) void {
            l.n = 0;
            l.gen +%= 1;
            if (l.gen == 0) {
                @memset(l.seen, 0);
                l.gen = 1;
            }
        }
    };

    const Entry = union(enum) { explore: u16, restore: struct { slot: u16, val: usize } };

    /// One allocation, carved into the tables below (measured: five
    /// separate ones were most of a short pattern's per-call `Matcher` cost).
    pub fn init(gpa: std.mem.Allocator, re: *const Regex) std.mem.Allocator.Error!Matcher {
        const n = re.insts.len;
        const k = re.names.len * 2;
        // Bytes mode: also the threads inside a sequence, (pc, 1..3).
        const cap = if (re.bytes) 4 * n else n;
        const words = 2 * (wordsFor(usize, cap * k) + wordsFor(u16, cap) + wordsFor(u32, cap) + wordsFor(u8, cap)) +
            wordsFor(Entry, 3 * n) + 2 * wordsFor(usize, k);
        const block = try gpa.alloc(usize, words);
        var rest = block;
        var m: Matcher = .{ .gpa = gpa, .re = re, .k = k, .block = block, .lists = undefined, .stack = undefined, .tmp = undefined, .best = undefined, .bt_width = max_backtrack_bits / n };
        for (&m.lists) |*l| {
            l.* = .{ .caps = take(usize, &rest, cap * k), .pcs = take(u16, &rest, cap), .seen = take(u32, &rest, cap), .rem = take(u8, &rest, cap) };
            @memset(l.seen, 0);
        }
        m.stack = take(Entry, &rest, 3 * n);
        m.tmp = take(usize, &rest, k);
        m.best = take(usize, &rest, k);
        return m;
    }

    fn wordsFor(comptime T: type, count: usize) usize {
        return (count * @sizeOf(T) + @sizeOf(usize) - 1) / @sizeOf(usize);
    }

    /// The next `count` items of type `T` from the block (every `T` here is
    /// aligned no stricter than `usize`).
    fn take(comptime T: type, rest: *[]usize, count: usize) []T {
        comptime std.debug.assert(@alignOf(T) <= @alignOf(usize));
        const out: [*]T = @ptrCast(rest.*.ptr);
        rest.* = rest.*[wordsFor(T, count)..];
        return out[0..count];
    }

    pub fn deinit(m: *Matcher) void {
        if (m.dfa) |d| {
            d.deinit();
            m.gpa.destroy(d);
        }
        if (m.bdfa) |d| {
            d.deinit();
            m.gpa.destroy(d);
        }
        if (m.onepass) |op| {
            op.deinit();
            m.gpa.destroy(op);
        }
        m.bt_visited.deinit(m.gpa);
        m.bt_jobs.deinit(m.gpa);
        m.gpa.free(m.block);
        m.* = undefined;
    }

    /// Leftmost-first match starting the search at `from` (the text before
    /// `from` still counts for `^`/`\b`), or null.
    pub fn find(m: *Matcher, input: []const u8, from: usize) ?Span {
        if (from > input.len or m.lacks(input, from)) return null;
        if (m.findDfa(input, from)) |found| {
            const span = found orelse return null;
            m.best[0] = span.start;
            m.best[1] = span.end;
            return span;
        }
        if (!m.run(input, from, false)) return null;
        return .{ .start = m.best[0], .end = m.best[1] };
    }

    /// `Prefilter.lacks`, but for an anchored search: it is over where no
    /// thread is left, and a caller may make one at every position.
    fn lacks(m: *const Matcher, input: []const u8, from: usize) bool {
        return !m.anchor and !m.pike_only and m.re.prefilter.lacks(input, from);
    }

    const dfa_after = 1024;

    /// `find` by the DFAs (`FindDfa`): the match, none, or null when the
    /// DFA does not apply or cannot get its memory.
    fn findDfa(m: *Matcher, input: []const u8, from: usize) ??Span {
        const re = m.re;
        if (re.bytes) return m.findBytes(input, from);
        if (m.pike_only or m.anchor or re.vm_only or re.longest or re.insts.len > Dfa.max_insts) return null;
        const anchored = re.prefilter.anchored;
        if (anchored and from != 0) return @as(?Span, null); // `\A` holds at 0 only
        // Inside a UTF-8 sequence the VMs read from `from` on, byte by byte;
        // `start`, reading backwards, would read the whole sequence.
        if (!anchored and from < input.len and input[from] & 0xc0 == 0x80) return null;
        const d = m.dfa orelse blk: {
            // A fresh DFA works out every transition it takes; over a short
            // text that costs more than the backtracker (measured: a
            // compile-and-find of 37 bytes 1.0 → 1.8 µs). Made once the
            // `Matcher` has been handed enough text for it to pay off.
            if (!m.warm(input, from)) return null;
            break :blk m.makeDfa() orelse return null;
        };
        var reach: usize = undefined;
        var untracked: FindDfa.Track = .{};
        if (!anchored and d.skip_idle) {
            // Every match starts where the (fast) prefilter points: the
            // first such place with a match, read forwards from there, is
            // the leftmost-first match, and no backward pass is needed
            // (RE2's search from a literal prefix). The failed tries may
            // read no more than twice the text they moved past, with slack
            // (`A[^Z]*Z` over `AAAA…` would be quadratic); past that, one
            // unanchored pass.
            var pos = from;
            var spent: usize = 0;
            while (spent <= 2 * (pos - from) + 256) {
                const p = re.prefilter.next(input, pos) orelse return @as(?Span, null);
                probe(.lit_try);
                if (d.run(re, input, p, true, &reach, &untracked) catch return null) |e| return .{ .start = p, .end = e };
                spent += reach - p;
                pos = p + 1;
            }
        }
        if (anchored) {
            const end = (d.run(re, input, from, true, &reach, &untracked) catch return null) orelse return @as(?Span, null);
            return .{ .start = from, .end = end };
        }
        return d.span(re, input, from) catch return null;
    }

    /// `find` in bytes mode by `BytesFindDfa`: the match, none, or null when
    /// it does not apply or gives up (the VMs answer).
    fn findBytes(m: *Matcher, input: []const u8, from: usize) ??Span {
        const re = m.re;
        if (m.pike_only or m.anchor or re.longest or re.insts.len > Dfa.max_insts) return null;
        if (re.prefilter.anchored and from != 0) return @as(?Span, null); // `\A` holds at 0 only
        const d = m.bdfa orelse blk: {
            if (!m.warm(input, from)) return null;
            const p = m.gpa.create(BytesFindDfa) catch return null;
            p.* = .{ .gpa = m.gpa };
            probe(.dfa_made);
            m.bdfa = p;
            break :blk p;
        };
        const f = (d.search(re, input, from) catch return null) orelse return @as(?Span, null);
        if (f.clean) return .{ .start = f.start, .end = f.end };
        // Threads of several starts met: the VMs, from where the first of
        // them began (no thread was alive before it).
        probe(.bytes_find_vm);
        if (!m.run(input, f.start, false)) return null;
        return .{ .start = m.best[0], .end = m.best[1] };
    }

    /// `captures` in bytes mode: the span by `findBytes`, then the VMs
    /// anchored at its start (the leftmost start: the leftmost-first match
    /// from there is the match). Null when `findBytes` does not apply.
    fn capturesBytes(m: *Matcher, input: []const u8, from: usize) ?bool {
        if (!m.re.bytes) return null;
        const found = m.findBytes(input, from) orelse return null;
        const span = found orelse return false;
        m.anchor = true;
        defer m.anchor = false;
        return m.run(input, span.start, false);
    }

    /// Whether the `Matcher` has been handed enough text for the DFA (and
    /// the one-pass engine) to pay off, counting this search's.
    fn warm(m: *Matcher, input: []const u8, from: usize) bool {
        m.vm_read +|= input.len - from;
        return m.vm_read >= dfa_after or m.dfa_eager;
    }

    fn makeDfa(m: *Matcher) ?*FindDfa {
        const d = m.gpa.create(FindDfa) catch return null;
        d.* = .init(m.gpa, m.re);
        if (m.dfa_small) {
            d.limit = 12;
            d.rev_limit = 6;
        }
        probe(.dfa_made);
        m.dfa = d;
        return d;
    }

    /// `find` for a match that starts at `from` exactly, or null — RE2's
    /// `ANCHOR_START`, regex-automata's `Input::anchored` (a search, unlike
    /// `^`, that leaves the pattern alone and the text before `from` in
    /// view of the assertions). Among the matches starting there, the one
    /// `find` would report.
    pub fn findAnchored(m: *Matcher, input: []const u8, from: usize) ?Span {
        m.anchor = true;
        defer m.anchor = false;
        return m.find(input, from);
    }

    /// `captures` for a match that starts at `from` exactly (see
    /// `findAnchored`).
    pub fn capturesAnchored(m: *Matcher, input: []const u8, from: usize, out: []?Span) bool {
        m.anchor = true;
        defer m.anchor = false;
        return m.captures(input, from, out);
    }

    /// Like `find`, filling `out[i]` with group i's span (null: the group
    /// took no part); `out` may be shorter or longer than the group count.
    pub fn captures(m: *Matcher, input: []const u8, from: usize, out: []?Span) bool {
        if (from > input.len or m.lacks(input, from)) return false;
        const found = m.capturesOnePass(input, from) orelse m.capturesBytes(input, from) orelse m.run(input, from, false);
        if (!found) return false;
        m.fillCaptures(out);
        return true;
    }

    /// `captures` by the one-pass engine (`OnePass`), the match's slots in
    /// `best`: whether there is one, or null when the engine does not apply.
    /// The start comes as `findDfa` finds it: from each candidate of a fast
    /// prefilter, read anchored (the engine does it in the same pass as the
    /// captures); otherwise by the DFAs, then the engine from that start.
    fn capturesOnePass(m: *Matcher, input: []const u8, from: usize) ?bool {
        const re = m.re;
        if (m.pike_only or m.onepass_off or re.vm_only or re.longest or re.insts.len > Dfa.max_insts) return null;
        const anchored = re.prefilter.anchored;
        if (anchored and from != 0) return false;
        // As in `findDfa`: `start` would read a whole UTF-8 sequence backwards.
        if (!anchored and from < input.len and input[from] & 0xc0 == 0x80) return null;
        const op = m.onepass orelse blk: {
            if (m.onepass_tried) return null;
            if (m.dfa == null and !m.warm(input, from)) return null;
            m.onepass_tried = true;
            m.onepass = OnePass.make(m.gpa, re);
            break :blk m.onepass orelse return null;
        };
        var reach: usize = undefined;
        var track: FindDfa.Track = .{};
        if (anchored) return op.run(re, input, 0, m.tmp, m.best, &reach);
        if (m.anchor) return op.run(re, input, from, m.tmp, m.best, &reach);
        const d = m.dfa orelse m.makeDfa() orelse return null;
        if (d.skip_idle) {
            // `findDfa`'s search from each candidate, with its budget.
            var pos = from;
            var spent: usize = 0;
            while (spent <= 2 * (pos - from) + 256) {
                const p = re.prefilter.next(input, pos) orelse return false;
                if (op.run(re, input, p, m.tmp, m.best, &reach)) return true;
                spent += reach - p;
                pos = p + 1;
            }
        }
        const end = (d.run(re, input, from, false, &reach, &track) catch return null) orelse return false;
        const tracked = d.track and track.clean and track.origin != FindDfa.no_end;
        if (tracked) d.tracked += 1; // weighed against the joins, as in `span`
        const start = if (tracked) track.origin else d.start(re, input, from, end) catch return null;
        const found = op.run(re, input, start, m.tmp, m.best, &reach);
        std.debug.assert(found and m.best[1] == end);
        return true;
    }

    fn fillCaptures(m: *const Matcher, out: []?Span) void {
        for (out, 0..) |*slot, i| {
            slot.* = if (2 * i + 1 < m.k and m.best[2 * i] != nil and m.best[2 * i + 1] != nil)
                .{ .start = m.best[2 * i], .end = m.best[2 * i + 1] }
            else
                null;
        }
    }

    /// Successive non-overlapping matches (Go's `FindAll`: an empty match
    /// right where the previous match ended is skipped).
    pub fn iterator(m: *Matcher, input: []const u8) Iterator {
        return .{ .m = m, .input = input };
    }

    /// Go's `ReplaceAllString`: `input` with every match replaced by
    /// `template` expanded for it (`Regex.expand`), written to `w`.
    pub const replaceAll = replace.replaceAll;
    /// Go's `ReplaceAllLiteralString`: every match replaced by `replacement`
    /// as it is.
    pub const replaceAllLiteral = replace.replaceAllLiteral;
    /// Rust's `replacen`: the first `limit` matches replaced by `template`
    /// expanded (null: all, 0: none, 1: Rust's `replace`).
    pub const replaceN = replace.replaceN;
    /// `replaceN` with `replacement` as it is.
    pub const replaceNLiteral = replace.replaceNLiteral;
    /// Go's `ReplaceAllStringFunc`: every match replaced by what
    /// `f(context, w, match)` writes.
    pub const replaceAllFunc = replace.replaceAllFunc;

    /// Go's `Split`: the pieces of `input` between matches; at most `limit`
    /// of them, the last the unsplit rest (null: all; 0: none).
    pub fn split(m: *Matcher, input: []const u8, limit: ?usize) SplitIterator {
        return .init(m, input, limit);
    }

    pub const Iterator = struct {
        m: *Matcher,
        input: []const u8,
        pos: usize = 0,
        prev_end: ?usize = null,

        pub fn next(it: *Iterator) ?Span {
            return it.advance(null);
        }

        /// `next` that also fills `out` as `Matcher.captures` does (Go's
        /// `FindAllSubmatchIndex`).
        pub fn nextCaptures(it: *Iterator, out: []?Span) ?Span {
            return it.advance(out);
        }

        fn advance(it: *Iterator, out: ?[]?Span) ?Span {
            while (it.pos <= it.input.len) {
                const found = if (out) |o| it.m.captures(it.input, it.pos, o) else it.m.find(it.input, it.pos) != null;
                if (!found) {
                    it.pos = it.input.len + 1;
                    return null;
                }
                const s: Span = .{ .start = it.m.best[0], .end = it.m.best[1] };
                var accept = true;
                if (s.start == s.end) {
                    if (it.prev_end != null and s.start == it.prev_end.?) accept = false;
                    const w = if (it.m.re.bytes) 1 else decode(it.input, s.end).w;
                    it.pos = if (s.end < it.input.len) s.end + w else it.input.len + 1;
                } else it.pos = s.end;
                it.prev_end = s.end;
                if (accept) return s;
            }
            return null;
        }
    };

    /// The Pike VM. Threads in a list are in priority order, those that
    /// started earlier first. Leftmost-first: a match cuts every
    /// lower-priority thread of the same step. Leftmost-longest: a match cuts
    /// nothing; later threads of the same start may still find a longer one,
    /// and threads that started later are dropped.
    fn run(m: *Matcher, input: []const u8, from: usize, full: bool) bool {
        // Every match starts where `\A` holds, at 0 only: an iterator's call
        // after the first match is settled here, not by a search.
        if (m.re.prefilter.anchored and from != 0) return false;
        var start = from;
        if (!full and !m.pike_only and !m.re.longest) switch (m.backtrack(input, from)) {
            .found => return true,
            .none => return false,
            .pike => |at| start = at,
        };
        if (m.re.bytes) return m.runOnBytes(input, start, full);
        var t: SliceText = .{ .input = input };
        return m.runOn(&t, start, full);
    }

    /// `runOn` in bytes mode: one step per byte; a thread that took a
    /// sequence of `w` bytes keeps its place in the list for `w - 1` steps
    /// (`List.rem`) before its closure — the states inside a UTF-8
    /// automaton, so priorities stay as Rust's byte NFA has them.
    fn runOnBytes(m: *Matcher, input: []const u8, from: usize, full: bool) bool {
        var text: BytesSlice = .{ .input = input };
        return m.runOnBytesText(&text, from, full);
    }

    /// `runOnBytes` over `text` (a `BytesSlice` or `BytesReader`).
    fn runOnBytesText(m: *Matcher, text: anytype, from: usize, full: bool) bool {
        const re = m.re;
        var cur = &m.lists[0];
        var nxt = &m.lists[1];
        cur.clear();
        var matched = false;
        var pos = from;
        const pf = &re.prefilter;
        while (true) {
            if (cur.n == 0 and !matched and !full and !m.anchor and pf.first != null and @hasField(@TypeOf(text.*), "input")) {
                // No thread alive: a match can only start where the prefilter
                // allows (it cannot be empty, or `first` would be null).
                const p = pf.next(text.input, pos) orelse return false;
                if (p != pos) probe(.pike_bytes_skip);
                pos = p;
                // As in `runOn`: `seen` is from where the threads died.
                cur.clear();
            }
            probe(.pike_bytes_step);
            const at_end = text.atEnd(pos);
            if (!matched and ((!full and !m.anchor) or pos == from)) {
                @memset(m.tmp, nil);
                m.addThread(cur, 0, pos, text.before(pos), text.at(pos));
            }
            if (cur.n == 0 and (matched or at_end or full or m.anchor)) break;
            nxt.clear();
            const q = pos + 1;
            var i: usize = 0;
            while (i < cur.n) : (i += 1) {
                const pc = cur.pcs[i];
                const rem = cur.rem[i];
                const caps = cur.caps[i * m.k ..][0..m.k];
                if (re.longest and matched and caps[0] > m.best[0]) continue; // started later
                if (rem != 0) {
                    @memcpy(m.tmp, caps);
                    if (rem == 1) m.addThread(nxt, pc, q, text.before(q), text.at(q)) else m.addPending(nxt, pc, rem - 1);
                    continue;
                }
                if (re.insts[pc] == .match) {
                    if (full and !at_end) continue;
                    @memcpy(m.best, caps);
                    m.best[1] = pos;
                    matched = true;
                    if (re.longest) continue;
                    break; // cut the lower-priority threads
                }
                const w = text.consume(re, pc, pos) orelse continue;
                @memcpy(m.tmp, caps);
                if (w == 1) m.addThread(nxt, pc + 1, q, text.before(q), text.at(q)) else m.addPending(nxt, pc + 1, @intCast(w - 1));
            }
            if (at_end) break;
            pos = q;
            std.mem.swap(*List, &cur, &nxt);
        }
        return matched;
    }

    /// A thread `rem` bytes before the end of a sequence, with `m.tmp`'s captures.
    fn addPending(m: *Matcher, list: *List, pc: u16, rem: u8) void {
        const key = @as(usize, rem) * m.re.insts.len + pc;
        if (list.seen[key] == list.gen) return;
        list.seen[key] = list.gen;
        list.pcs[list.n] = pc;
        list.rem[list.n] = rem;
        @memcpy(list.caps[list.n * m.k ..][0..m.k], m.tmp);
        list.n += 1;
    }

    /// What `backtrack` settled: a match, none, or no answer — the Pike VM
    /// takes over from `start` (no match begins before it).
    const Backtracked = union(enum) { found, none, pike: usize };

    /// Leftmost-first search by backtracking with a visited bit per
    /// (position, instruction) — each state is explored once, so the time is
    /// linear in their number, as the Pike VM's. A depth-first walk taking
    /// the preferred branch first finds the leftmost-first match first, and
    /// carries one set of captures instead of one per thread. A state that
    /// failed once fails again from any start, so the bits are kept across
    /// start positions. The bits cover a window of positions from `base`
    /// (the bit budget's worth), not the whole text: a search whose match is
    /// short backtracks however long the text is. Once a start lies past
    /// every position visited, the window moves there (no later start
    /// revisits an earlier position). When the exploration runs off the
    /// window's end, or the scratch cannot grow, the Pike VM takes over.
    fn backtrack(m: *Matcher, input: []const u8, from: usize) Backtracked {
        const re = m.re;
        const n = re.insts.len;
        const width = @min(input.len - from + 1, m.bt_width);
        if (width < 2) return .{ .pike = from };
        const words = (width * n + 63) / 64;
        if (m.bt_visited.items.len < words) {
            const old = m.bt_visited.items.len;
            m.bt_visited.resize(m.gpa, words) catch return .{ .pike = from };
            @memset(m.bt_visited.items[old..], 0);
        }
        var win: Window = .{ .base = from, .width = width, .hi = from };
        defer {
            win.clear(m.bt_visited.items, n);
            m.bt_jobs.clearRetainingCapacity();
        }
        const pf = &re.prefilter;
        var start = from;
        const anchor = pf.anchored or m.anchor;
        while (true) {
            if (anchor and start != from) return .none;
            if (pf.first != null) start = pf.next(input, start) orelse return .none;
            if (m.anchor and start != from) return .none;
            if (start > win.hi) {
                probe(.bt_rebase);
                win.clear(m.bt_visited.items, n);
                win = .{ .base = start, .width = width, .hi = start };
            }
            switch (m.backtrackAt(input, start, &win)) {
                .found => return .found,
                .pike => return .{ .pike = start },
                .none => {},
            }
            if (start >= input.len) return .none;
            start += if (re.bytes) 1 else decode(input, start).w;
        }
    }

    /// The positions `backtrack`'s bits stand for: `base` up to, not
    /// including, `base + width`; `hi` the furthest one visited.
    const Window = struct {
        base: usize,
        width: usize,
        hi: usize,

        /// Zero the bits that were used, leaving the scratch all zero.
        fn clear(w: *const Window, visited: []u64, n: usize) void {
            @memset(visited[0 .. ((w.hi - w.base + 1) * n + 63) / 64], 0);
        }
    };

    fn backtrackAt(m: *Matcher, input: []const u8, start: usize, win: *Window) enum { found, none, pike } {
        probe(.bt_at);
        const re = m.re;
        const n = re.insts.len;
        const visited = m.bt_visited.items;
        @memset(m.tmp, nil);
        m.pushJob(0, start, false) catch return .pike;
        const limit = max_backtrack_jobs;
        while (m.bt_jobs.pop()) |job| {
            if (job.restore) {
                m.tmp[job.pc] = job.pos;
                continue;
            }
            var pc = job.pc;
            var pos = job.pos;
            while (true) {
                if (pos - win.base >= win.width) return .pike;
                const bit = (pos - win.base) * n + pc;
                const mask = @as(u64, 1) << @truncate(bit);
                if (visited[bit >> 6] & mask != 0) break;
                visited[bit >> 6] |= mask;
                win.hi = @max(win.hi, pos);
                switch (re.insts[pc]) {
                    .match => {
                        @memcpy(m.best, m.tmp);
                        m.best[1] = pos;
                        return .found;
                    },
                    .rune, .any, .any_not_nl => {
                        if (re.bytes) {
                            pos += re.consumeBytes(pc, input, pos) orelse break;
                        } else {
                            const d = decode(input, pos);
                            const cp = d.cp orelse break;
                            if (!re.consumes(pc, cp)) break;
                            pos += d.w;
                        }
                        pc += 1;
                    },
                    .split => |sp| {
                        if (m.bt_jobs.items.len >= limit) return .pike;
                        m.pushJob(sp.y, pos, false) catch return .pike;
                        pc = sp.x;
                    },
                    .jmp => |t| pc = t,
                    .save => |slot| {
                        if (slot < m.k) {
                            if (m.bt_jobs.items.len >= limit) return .pike;
                            m.pushJob(slot, m.tmp[slot], true) catch return .pike;
                            m.tmp[slot] = pos;
                        }
                        pc += 1;
                    },
                    .assert => |a| {
                        const holds = if (re.bytes) assertHolds(a, bytesBefore(input, pos), bytesAt(input, pos)) else assertHolds(a, runeBefore(input, pos), decode(input, pos).cp);
                        if (!holds) break;
                        pc += 1;
                    },
                }
            }
        }
        return .none;
    }

    /// `bt_jobs.append` with the common case inline: the job fits the
    /// capacity already there (measured: the out-of-line `append` was 28 % of
    /// a short anchored search).
    inline fn pushJob(m: *Matcher, pc: u16, pos: usize, restore: bool) std.mem.Allocator.Error!void {
        if (m.bt_jobs.items.len == m.bt_jobs.capacity) try m.growJobs();
        const j = m.bt_jobs.addOneAssumeCapacity();
        j.pos = pos;
        j.pc = pc;
        j.restore = restore;
    }

    noinline fn growJobs(m: *Matcher) std.mem.Allocator.Error!void {
        try m.bt_jobs.ensureUnusedCapacity(m.gpa, 1);
    }

    /// Go's `FindReaderIndex`: the leftmost match in what `r` yields, as byte
    /// offsets from where `r` stood. Reads no further than it must (at most
    /// three code points past the match's end); constant memory, any buffer
    /// size. A bytes-mode `Regex` reads byte by byte, as `isMatchReader`.
    pub fn findReader(m: *Matcher, r: *std.Io.Reader) ReaderError!?Span {
        if (m.re.bytes) {
            var bt: BytesReader = .init(r);
            const found = m.runOnBytesText(&bt, 0, false);
            if (bt.failed and !found) return error.ReadFailed;
            if (!found) return null;
            return .{ .start = m.best[0], .end = m.best[1] };
        }
        var t: ReaderText = .init(r);
        const found = m.runOn(&t, 0, false);
        if (t.failed and !found) return error.ReadFailed;
        if (!found) return null;
        return .{ .start = m.best[0], .end = m.best[1] };
    }

    /// Go's `FindReaderSubmatchIndex`: `findReader` that also fills `out` as
    /// `captures` does.
    pub fn capturesReader(m: *Matcher, r: *std.Io.Reader, out: []?Span) ReaderError!bool {
        if (m.re.bytes) {
            var bt: BytesReader = .init(r);
            const found = m.runOnBytesText(&bt, 0, false);
            if (bt.failed and !found) return error.ReadFailed;
            if (!found) return false;
            m.fillCaptures(out);
            return true;
        }
        var t: ReaderText = .init(r);
        const found = m.runOn(&t, 0, false);
        if (t.failed and !found) return error.ReadFailed;
        if (!found) return false;
        m.fillCaptures(out);
        return true;
    }

    fn runOn(m: *Matcher, text: anytype, from: usize, full: bool) bool {
        const re = m.re;
        var cur = &m.lists[0];
        var nxt = &m.lists[1];
        cur.clear();
        var matched = false;
        var pos = from;
        var prev = text.before(from);
        // Started inside a UTF-8 sequence: its tail is read byte by byte
        // (U+FFFD each), but an assertion after one of those bytes sees the
        // text before it — as the backtracker and bytes mode do — up to the
        // sequence's end, where the two first differ (`\b` after `é`).
        const sync = if (@TypeOf(text.*).can_skip) seqEnd(text.input, from) else from;
        const pf = &re.prefilter;
        while (true) {
            probe(.pike_step);
            if (!matched and cur.n == 0 and !full) {
                // No thread alive: a match can only start where the prefilter allows.
                if ((pf.anchored or m.anchor) and pos != from) break;
                if (@TypeOf(text.*).can_skip and pf.first != null) {
                    pos = text.skip(pf, pos) orelse break;
                    prev = text.before(pos);
                    // As in `runSetOn`: `seen` is from where the threads died.
                    cur.clear();
                }
            }
            const here = text.at(pos);
            if (!matched and (!(pf.anchored or m.anchor) or pos == from)) {
                @memset(m.tmp, nil);
                m.addThread(cur, 0, pos, prev, here.cp);
            }
            if (cur.n == 0 and (matched or here.cp == null)) break;
            nxt.clear();
            const after = if (here.cp != null) text.at(pos + here.w) else here;
            const next_prev = if (pos + here.w <= sync) text.before(pos + here.w) else here.cp;
            var i: usize = 0;
            while (i < cur.n) : (i += 1) {
                const pc = cur.pcs[i];
                const caps = cur.caps[i * m.k ..][0..m.k];
                if (re.longest and matched and caps[0] > m.best[0]) continue; // started later
                switch (re.insts[pc]) {
                    .match => {
                        if (full and here.cp != null) continue;
                        if (re.longest) {
                            // The match state is one thread per step, so this is
                            // the leftmost-first among the matches ending here; a
                            // later step's is longer.
                            @memcpy(m.best, caps);
                            m.best[1] = pos;
                            matched = true;
                            continue;
                        }
                        @memcpy(m.best, caps);
                        m.best[1] = pos;
                        matched = true;
                        break; // cut the lower-priority threads
                    },
                    else => if (here.cp) |cp| if (re.consumes(pc, cp)) {
                        @memcpy(m.tmp, caps);
                        m.addThread(nxt, pc + 1, pos + here.w, next_prev, after.cp);
                    },
                }
            }
            if (here.cp == null) break;
            pos += here.w;
            prev = next_prev;
            std.mem.swap(*List, &cur, &nxt);
        }
        return matched;
    }

    /// Follow every empty transition from `pc0` at `pos`, in priority
    /// order, adding each consuming or matching state with the captures of
    /// the path that reached it first. `m.tmp` holds the thread's captures
    /// and is restored on the way back out.
    fn addThread(m: *Matcher, list: *List, pc0: u16, pos: usize, prev: ?u21, next: ?u21) void {
        const re = m.re;
        var sp: usize = 0;
        m.stack[sp] = .{ .explore = pc0 };
        sp += 1;
        while (sp != 0) {
            sp -= 1;
            switch (m.stack[sp]) {
                .restore => |r| m.tmp[r.slot] = r.val,
                .explore => |pc| {
                    if (list.seen[pc] == list.gen) continue;
                    list.seen[pc] = list.gen;
                    switch (re.insts[pc]) {
                        .jmp => |t| {
                            m.stack[sp] = .{ .explore = t };
                            sp += 1;
                        },
                        .split => |s| {
                            m.stack[sp] = .{ .explore = s.y };
                            m.stack[sp + 1] = .{ .explore = s.x };
                            sp += 2;
                        },
                        .save => |slot| {
                            if (slot < m.k) {
                                m.stack[sp] = .{ .restore = .{ .slot = slot, .val = m.tmp[slot] } };
                                sp += 1;
                                m.tmp[slot] = pos;
                            }
                            m.stack[sp] = .{ .explore = pc + 1 };
                            sp += 1;
                        },
                        .assert => |a| if (assertHolds(a, prev, next)) {
                            m.stack[sp] = .{ .explore = pc + 1 };
                            sp += 1;
                        },
                        .rune, .any, .any_not_nl, .match => {
                            list.pcs[list.n] = pc;
                            list.rem[list.n] = 0;
                            @memcpy(list.caps[list.n * m.k ..][0..m.k], m.tmp);
                            list.n += 1;
                        },
                    }
                },
            }
        }
    }
};

// ── text ────────────────────────────────────────────────────────────────────

/// The VMs read text through one of these. `at(pos)` is the code point at
/// `pos`; the VMs only ever ask for the current position and the one after it.
const SliceText = struct {
    input: []const u8,

    const can_skip = true;

    fn at(t: *const SliceText, pos: usize) Decoded {
        return decode(t.input, pos);
    }

    fn before(t: *const SliceText, pos: usize) ?u21 {
        return runeBefore(t.input, pos);
    }

    fn skip(t: *const SliceText, pf: *const Prefilter, pos: usize) ?usize {
        return pf.next(t.input, pos);
    }
};

/// A `std.Io.Reader` decoded as `decode` reads a slice, in a window of two
/// code points: `win[0]` at byte offset `base`, `win[1]` right after it. Asking
/// for a later position slides the window; nothing before it is kept.
const ReaderText = struct {
    r: *std.Io.Reader,
    base: usize = 0,
    win: [2]Decoded = undefined,
    /// The reader failed; the VM saw the end of the text there.
    failed: bool = false,
    /// Bytes taken from `r` but not yet read (the tail of an invalid
    /// sequence): kept here, not peeked, so `r`'s buffer may be any size.
    held: [3]u8 = undefined,
    held_n: u8 = 0,

    /// No skipping ahead: the bytes between would have to be read anyway.
    const can_skip = false;

    fn init(r: *std.Io.Reader) ReaderText {
        var t: ReaderText = .{ .r = r };
        t.win[0] = t.read();
        t.win[1] = if (t.win[0].cp != null) t.read() else t.win[0];
        return t;
    }

    fn at(t: *ReaderText, pos: usize) Decoded {
        while (pos > t.base and t.win[0].cp != null) {
            t.base += t.win[0].w;
            t.win[0] = t.win[1];
            t.win[1] = if (t.win[0].cp != null) t.read() else t.win[0];
        }
        std.debug.assert(pos == t.base);
        return t.win[0];
    }

    fn before(_: *const ReaderText, pos: usize) ?u21 {
        std.debug.assert(pos == 0);
        return null;
    }

    fn skip(_: *const ReaderText, _: *const Prefilter, pos: usize) ?usize {
        return pos;
    }

    /// The next code point; an invalid sequence is U+FFFD, one byte, and the
    /// bytes after its first stay unread.
    fn read(t: *ReaderText) Decoded {
        const bad: Decoded = .{ .cp = 0xfffd, .w = 1 };
        const c = t.byte() orelse return .{ .cp = null, .w = 0 };
        if (c < 0x80) {
            probe(.reader_ascii);
            return .{ .cp = c, .w = 1 };
        }
        const len = std.unicode.utf8ByteSequenceLength(c) catch return bad;
        var buf: [4]u8 = undefined;
        buf[0] = c;
        if (t.held_n == 0 and t.r.buffer.len >= 4) {
            // The rest peeked: an invalid sequence leaves it in `r` unread.
            const rest = t.r.peek(len - 1) catch |e| {
                if (e == error.ReadFailed) t.failed = true;
                return bad;
            };
            @memcpy(buf[1..len], rest);
            const v = std.unicode.utf8Decode(buf[0..len]) catch return bad;
            t.r.toss(len - 1);
            return .{ .cp = v, .w = len };
        }
        // A buffer too small to peek a sequence: taken byte by byte.
        var got: usize = 1;
        while (got < len) : (got += 1) buf[got] = t.byte() orelse break;
        const cp = if (got == len) std.unicode.utf8Decode(buf[0..len]) catch null else null;
        if (cp == null) {
            // Only the first byte is read: the rest go back, ahead of any
            // still held.
            const back = buf[1..got];
            std.mem.copyBackwards(u8, t.held[back.len..][0..t.held_n], t.held[0..t.held_n]);
            @memcpy(t.held[0..back.len], back);
            t.held_n += @intCast(back.len);
            return bad;
        }
        return .{ .cp = cp.?, .w = len };
    }

    /// The next byte: a held one first, then `r`'s; null at its end (or on a
    /// failure, which `failed` records).
    fn byte(t: *ReaderText) ?u8 {
        if (t.held_n != 0) {
            const c = t.held[0];
            t.held_n -= 1;
            std.mem.copyForwards(u8, t.held[0..t.held_n], t.held[1..][0..t.held_n]);
            return c;
        }
        if (t.r.buffer.len == 0) {
            // An unbuffered reader: `takeByte` would assert on its buffer;
            // `stream` is the one operation every reader has.
            var one: [1]u8 = undefined;
            var w: std.Io.Writer = .fixed(&one);
            t.r.streamExact(&w, 1) catch |e| {
                if (e == error.ReadFailed) t.failed = true;
                return null;
            };
            return one[0];
        }
        return t.r.takeByte() catch |e| {
            if (e == error.ReadFailed) t.failed = true;
            return null;
        };
    }
};

const Decoded = struct { cp: ?u21, w: usize };

/// The code point at `i` (null at the end); an invalid sequence is U+FFFD,
/// one byte wide.
fn decode(input: []const u8, i: usize) Decoded {
    if (i >= input.len) return .{ .cp = null, .w = 0 };
    const c = input[i];
    if (c < 0x80) {
        probe(.dec_ascii);
        return .{ .cp = c, .w = 1 };
    }
    // Two bytes (Latin, Greek, Cyrillic, …) inline: `utf8Decode` is a call,
    // a quarter of a find-all over Czech text. C2..DF: no overlong form.
    if (c >= 0xc2 and c <= 0xdf and i + 1 < input.len and input[i + 1] & 0xc0 == 0x80) {
        probe(.dec_two);
        return .{ .cp = @as(u21, c & 0x1f) << 6 | (input[i + 1] & 0x3f), .w = 2 };
    }
    const len = std.unicode.utf8ByteSequenceLength(c) catch return .{ .cp = 0xfffd, .w = 1 };
    if (i + len > input.len) return .{ .cp = 0xfffd, .w = 1 };
    const cp = std.unicode.utf8Decode(input[i..][0..len]) catch return .{ .cp = 0xfffd, .w = 1 };
    return .{ .cp = cp, .w = len };
}

/// The code point that ends at `i` (`i > 0`), as `decode` reads the text
/// from the start: a valid sequence is one code point wherever it stands (a
/// lead byte is never inside another), anything else is U+FFFD, one byte.
fn decodeBefore(input: []const u8, i: usize) Decoded {
    const c = input[i - 1];
    if (c < 0x80) return .{ .cp = c, .w = 1 };
    // Two bytes inline, as `decode`.
    if (c & 0xc0 == 0x80 and i >= 2 and input[i - 2] >= 0xc2 and input[i - 2] <= 0xdf) {
        probe(.before_two);
        return .{ .cp = @as(u21, input[i - 2] & 0x1f) << 6 | (c & 0x3f), .w = 2 };
    }
    var back: usize = 2;
    while (back <= @min(4, i)) : (back += 1) {
        const d = decode(input[0..i], i - back);
        if (d.w == back) return d;
    }
    return .{ .cp = 0xfffd, .w = 1 };
}

/// What the assertions need of the text just before `i`: null at the start,
/// else the code point that ends there (U+FFFD for an invalid sequence).
/// The Go grammar's assertions look at ASCII only; the Rust grammar's
/// Unicode word boundaries need the whole code point.
/// Past the continuation bytes at `i` (at most three): where the UTF-8
/// sequence `i` lies inside ends; `i` itself on a boundary.
fn seqEnd(input: []const u8, i: usize) usize {
    var e = i;
    while (e < input.len and e < i + 3 and input[e] & 0xc0 == 0x80) e += 1;
    return e;
}

fn runeBefore(input: []const u8, i: usize) ?u21 {
    if (i == 0) return null;
    const c = input[i - 1];
    if (c < 0x80) return c;
    return runeBeforeWide(input, i);
}

noinline fn runeBeforeWide(input: []const u8, i: usize) u21 {
    probe(.rune_wide);
    return decodeBefore(input, i).cp.?;
}

fn isWord(cp: ?u21) bool {
    const c = cp orelse return false;
    return c < 0x80 and (std.ascii.isAlphanumeric(@intCast(c)) or c == '_');
}

/// Bytes mode: what the assertions see before `i`, as regex-automata's
/// `utf8::decode_last`: back over at most three continuation bytes, then
/// decode from there — a code point that ends before `i` counts
/// (`"σ\x80"` reads σ, a word character, before its end). `invalid` when
/// that decode fails.
fn bytesBefore(input: []const u8, i: usize) ?u21 {
    if (i == 0) return null;
    var start = i - 1;
    const limit = i -| 4;
    while (start > limit and input[start] & 0xc0 == 0x80) start -= 1;
    const d = decode(input[0..i], start);
    if (d.w == 1 and input[start] >= 0x80) return invalid;
    // The ASCII assertions read the byte at `i - 1` itself: past ASCII, no
    // word byte — though `decode_last` may have read an ASCII one before it.
    const cp = d.cp.?;
    if (cp < 0x80 and input[i - 1] >= 0x80) return ascii_shadow + cp;
    return cp;
}

/// `ascii_shadow + c`: the Unicode assertions see ASCII `c`, the ASCII ones
/// a byte past ASCII (bytes mode, `bytesBefore`).
const ascii_shadow: u21 = syntax.byte_base + 0x100;

/// Bytes mode: the code point at `i` for the assertions (`invalid` for an
/// invalid byte), null at the end.
fn bytesAt(input: []const u8, i: usize) ?u21 {
    const d = decode(input, i);
    const cp = d.cp orelse return null;
    return if (d.w == 1 and input[i] >= 0x80) invalid else cp;
}

/// A slice as the text of the bytes-mode engine.
const BytesSlice = struct {
    input: []const u8,

    fn atEnd(t: *const BytesSlice, pos: usize) bool {
        return pos >= t.input.len;
    }

    fn before(t: *const BytesSlice, pos: usize) ?u21 {
        return bytesBefore(t.input, pos);
    }

    fn at(t: *const BytesSlice, pos: usize) ?u21 {
        return bytesAt(t.input, pos);
    }

    fn consume(t: *const BytesSlice, re: *const Regex, pc: u16, pos: usize) ?usize {
        return re.consumeBytes(pc, t.input, pos);
    }
};

/// A reader as the text of the bytes-mode engine: a window of the last
/// `back` and the next `ahead` bytes — what `bytesBefore` and the sequence
/// decoder look at — so memory is constant and any buffer size works.
const BytesReader = struct {
    r: *std.Io.Reader,
    win: [back + ahead]u8 = undefined,
    /// The position of `win[0]`, and how many bytes of `win` are valid.
    lo: usize = 0,
    n: usize = 0,
    eof: bool = false,
    /// The reader failed; the engine saw the end of the text there.
    failed: bool = false,

    const back = 4;
    const ahead = 4;

    fn init(r: *std.Io.Reader) BytesReader {
        return .{ .r = r };
    }

    /// Make `pos - back` through `pos + ahead` available (as far as the
    /// reader has them), dropping what is older.
    fn ensure(t: *BytesReader, pos: usize) void {
        if (pos > t.lo + back) {
            const drop = @min(pos - back - t.lo, t.n);
            std.mem.copyForwards(u8, t.win[0 .. t.n - drop], t.win[drop..t.n]);
            t.lo += drop;
            t.n -= drop;
        }
        while (!t.eof and t.lo + t.n < pos + ahead) {
            const c = t.next() orelse {
                t.eof = true;
                break;
            };
            t.win[t.n] = c;
            t.n += 1;
        }
    }

    fn next(t: *BytesReader) ?u8 {
        if (t.r.buffer.len == 0) {
            // An unbuffered reader: `stream` is the one operation every reader has.
            var one: [1]u8 = undefined;
            var w: std.Io.Writer = .fixed(&one);
            t.r.streamExact(&w, 1) catch |e| {
                if (e == error.ReadFailed) t.failed = true;
                return null;
            };
            return one[0];
        }
        return t.r.takeByte() catch |e| {
            if (e == error.ReadFailed) t.failed = true;
            return null;
        };
    }

    fn atEnd(t: *BytesReader, pos: usize) bool {
        t.ensure(pos);
        return t.lo + t.n <= pos;
    }

    fn before(t: *BytesReader, pos: usize) ?u21 {
        t.ensure(pos);
        return bytesBefore(t.win[0..t.n], pos - t.lo);
    }

    fn at(t: *BytesReader, pos: usize) ?u21 {
        t.ensure(pos);
        return bytesAt(t.win[0..t.n], pos - t.lo);
    }

    fn consume(t: *BytesReader, re: *const Regex, pc: u16, pos: usize) ?usize {
        t.ensure(pos);
        return re.consumeBytes(pc, t.win[0..t.n], pos - t.lo);
    }
};

/// An invalid byte next to a position (bytes mode): no word character, and
/// Rust's `\B` and half boundaries do not hold beside it.
const invalid: u21 = syntax.byte_base;

fn isUnicodeWord(cp: ?u21) bool {
    const c = cp orelse return false;
    if (c < 0x80) return isWord(c);
    if (c >= ascii_shadow and c < ascii_shadow + 0x80) return isWord(c - ascii_shadow);
    return syntax.isPerlWord(c);
}

fn assertHolds(a: Assert, prev: ?u21, next: ?u21) bool {
    return switch (a) {
        .begin_text => prev == null,
        .end_text => next == null,
        .begin_line => prev == null or prev.? == '\n',
        .end_line => next == null or next.? == '\n',
        .word_boundary => isWord(prev) != isWord(next),
        .not_word_boundary => isWord(prev) == isWord(next),
        .begin_line_crlf => prev == null or prev.? == '\n' or (prev.? == '\r' and next != '\n'),
        .end_line_crlf => next == null or next.? == '\r' or (next.? == '\n' and prev != '\r'),
        .word_boundary_unicode => isUnicodeWord(prev) != isUnicodeWord(next),
        .not_word_boundary_unicode => prev != invalid and next != invalid and isUnicodeWord(prev) == isUnicodeWord(next),
        .word_start => !isWord(prev) and isWord(next),
        .word_end => isWord(prev) and !isWord(next),
        .word_start_half => !isWord(prev),
        .word_end_half => !isWord(next),
        .word_start_unicode => !isUnicodeWord(prev) and isUnicodeWord(next),
        .word_end_unicode => isUnicodeWord(prev) and !isUnicodeWord(next),
        .word_start_half_unicode => prev != invalid and !isUnicodeWord(prev),
        .word_end_half_unicode => next != invalid and !isUnicodeWord(next),
    };
}

fn inRanges(ranges: []const Range, cp: u21) bool {
    var lo: usize = 0;
    var hi: usize = ranges.len;
    while (lo < hi) {
        const mid = (lo + hi) / 2;
        if (cp < ranges[mid].lo) hi = mid else if (cp > ranges[mid].hi) lo = mid + 1 else return true;
    }
    return false;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn expectFind(pattern: []const u8, input: []const u8, want: ?[]const u8) !void {
    var re = try Regex.compile(testing.allocator, pattern);
    defer re.deinit(testing.allocator);
    const got = try re.find(testing.allocator, input);
    errdefer std.debug.print("/{s}/ on \"{s}\": got {?any}\n", .{ pattern, input, got });
    if (want) |w| {
        try testing.expect(got != null);
        try testing.expectEqualStrings(w, got.?.slice(input));
    } else try testing.expectEqual(@as(?Span, null), got);
    try testing.expectEqual(want != null, re.isMatch(input));
}

test "Teddy takes up to 64 prefixes at the full cut (40 words with distinct first two bytes)" {
    var pat: std.ArrayList(u8) = .empty;
    defer pat.deinit(testing.allocator);
    for ("abcdefgh") |a| for ("abcde") |b| {
        if (pat.items.len != 0) try pat.append(testing.allocator, '|');
        try pat.appendSlice(testing.allocator, &.{ a, b, 'q', 'z', 'x', 'v' });
    };
    var re = try Regex.compile(testing.allocator, pat.items);
    defer re.deinit(testing.allocator);
    const t = re.prefilter.teddy orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(u8, 40), t.n);
    try testing.expectEqual(@as(u8, 6), t.lens[0]);
    const text = "the quick brown fox hbqzxv jumps over the lazy dog hexqzx";
    try testing.expectEqual(@as(?usize, 20), t.find(text, 0));
    const m = (try re.find(testing.allocator, text)).?;
    try testing.expectEqual(@as(usize, 20), m.start);
    try testing.expect(!re.isMatch("abqzx abqzv bqzxv hexqzx"));
}

test "setByteRange sets exactly lo..=hi, across word edges" {
    for ([_]u32{ 0, 1, 62, 63, 64, 65, 127, 128, 200, 254, 255 }) |lo| {
        for ([_]u32{ 0, 1, 62, 63, 64, 65, 127, 128, 200, 254, 255 }) |hi| {
            if (hi < lo) continue;
            var got: [4]u64 = .{ 0, 0, 0, 0 };
            setByteRange(&got, lo, hi);
            var want: [4]u64 = .{ 0, 0, 0, 0 };
            var c = lo;
            while (c <= hi) : (c += 1) want[c >> 6] |= @as(u64, 1) << @truncate(c);
            try testing.expectEqualSlices(u64, &want, &got);
        }
    }
}

test "endAnchored: only a program with a `\\z` can be end-anchored" {
    var re = try Regex.compile(testing.allocator, "[a-z]+x$");
    defer re.deinit(testing.allocator);
    try testing.expect(re.prefilter.end_anchored);
    var re2 = try Regex.compile(testing.allocator, "[a-z]+x");
    defer re2.deinit(testing.allocator);
    try testing.expect(!re2.prefilter.end_anchored);
}

test "literals, classes, dot, anchors" {
    try expectFind("abc", "xxabcxx", "abc");
    try expectFind("a.c", "abc", "abc");
    try expectFind("a.c", "a\nc", null);
    try expectFind("(?s)a.c", "a\nc", "a\nc");
    try expectFind("[a-c]+", "xxbcay", "bca");
    try expectFind("[^a-c]+", "abxyc", "xy");
    try expectFind("\\d+", "ab123c", "123");
    try expectFind("\\w+", "  foo_1 ", "foo_1");
    try expectFind("[[:alpha:]]+", "12ab3", "ab");
    try expectFind("^ab", "ab", "ab");
    try expectFind("^ab", "cab", null);
    try expectFind("b$", "ab", "b");
    try expectFind("b$", "ab\n", null); // RE2: $ is end of text without (?m)
    try expectFind("(?m)b$", "ab\nc", "b");
    try expectFind("\\bfoo\\b", "a foo b", "foo");
    try expectFind("\\bfoo\\b", "afoob", null);
    try expectFind("é+", "aééb", "éé");
    try expectFind("(?i)HeLLo", "say hello", "hello");
    try expectFind("(?i)k", "\u{212a}", "\u{212a}");
    try expectFind("\\Qa.b\\E+", "a.bbb", "a.bbb");
    try expectFind("\\x41\\x{263a}", "A\u{263a}", "A\u{263a}");
}

test "(?i) folds by Unicode simple case folding" {
    try expectFind("(?i)é", "xÉy", "É");
    try expectFind("(?i)[á-ž]+", "xčÉŠx", "čÉŠ");
    try expectFind("(?i)ǅ", "ǆ", "ǆ"); // an orbit of three: Ǆ ǅ ǆ
    try expectFind("(?i)θ", "ϴ", "ϴ"); // an orbit of four: θ ϑ Θ ϴ
    try expectFind("(?i)ß", "ẞ", "ẞ");
    try expectFind("(?i)𐐀", "𐐨", "𐐨");
    try expectFind("(?i)[^é]", "É", null); // folded before negated
    try expectFind("é", "É", null);
    // A class over all of Unicode folds run by run, also at comptime.
    const all = comptime comptimeCompile("(?i)[^\\x{0}-\\x{40}]+");
    try testing.expect(all.fullMatch("aÁ𐐀"));
    const cz = comptime comptimeCompile("(?i)příliš žluťoučký");
    try testing.expect(cz.fullMatch("PŘÍLIŠ ŽLUŤOUČKÝ"));
}

test "Unicode classes: categories, scripts, aliases, loose names, negation, folding" {
    try expectFind("\\pL+", "12žluť3", "žluť");
    try expectFind("\\p{Lu}\\p{Ll}+", "x Ωmega", "Ωmega");
    try expectFind("\\p{Greek}+", "abc αβγ", "αβγ");
    try expectFind("\\p{Han}+", "x中文y", "中文");
    try expectFind("\\PL+", "ab12cd", "12");
    try expectFind("\\p{^L}+", "ab12cd", "12");
    try expectFind("\\P{^N}+", "ab٣3cd", "٣3"); // double negation
    try expectFind("[\\p{Greek}\\d]+", "xα1β", "α1β");
    try expectFind("[^\\p{L}\\s]+", "ab, cd", ",");
    try expectFind("\\p{lowercase letter}+", "ABcdE", "cd"); // loose: case, space, _ and - ignored
    try expectFind("\\p{old_persian}", "\u{103a0}", "\u{103a0}"); // Go 1.26 refuses it (GO_DEFECT)
    try expectFind("\\p{ASCII}+", "é\x00abc\x7fé", "\x00abc\x7f");
    try expectFind("\\p{Assigned}", "\u{378}a", "a");
    try expectFind("\\p{Any}", "\u{378}", "\u{378}");
    try expectFind("(?i)\\p{Lu}+", "abcD1", "abcD"); // folded like any class
    try expectFind("(?i)\\P{Lu}", "aB1", "1"); // folded, then negated
    // The tables also compile at comptime; a class named twice is stored once.
    const ident = comptime comptimeCompile("\\p{L}[\\p{L}\\p{N}_]*");
    try testing.expect(ident.fullMatch("π_2ž"));
    try testing.expect(!ident.fullMatch("2π"));
    var many = try Regex.compile(testing.allocator, strRepeat("\\p{L}", 12));
    defer many.deinit(testing.allocator);
    try testing.expect(many.ranges.len < 2 * 1000);
}

test "leftmost-first, greedy and lazy" {
    try expectFind("a|ab", "ab", "a");
    try expectFind("ab|a", "ab", "ab");
    try expectFind("a+", "baaa", "aaa");
    try expectFind("a+?", "baaa", "a");
    try expectFind("a{2,3}", "aaaa", "aaa");
    try expectFind("a{2,3}?", "aaaa", "aa");
    try expectFind("(?U)a+", "aaa", "a");
    try expectFind("x*", "aaa", "");
    try expectFind("(a*)*b", "aaab", "aaab");
}

test "leftmost-longest (Go's Longest) and POSIX ERE syntax (Go's CompilePOSIX)" {
    var re = try Regex.compile(testing.allocator, "a|ab|abc");
    defer re.deinit(testing.allocator);
    try testing.expectEqualStrings("a", (try re.find(testing.allocator, "abcd")).?.slice("abcd"));
    re.longest = true;
    try testing.expectEqualStrings("abc", (try re.find(testing.allocator, "abcd")).?.slice("abcd"));
    // Among the longest, the one leftmost-first finds first: (a)(bcd), not (ab)(cd).
    var ll = try Regex.compileOptions(testing.allocator, "(a|ab)(c|bcd)(d*)", .{ .longest = true });
    defer ll.deinit(testing.allocator);
    var m = try Matcher.init(testing.allocator, &ll);
    defer m.deinit();
    var out: [4]?Span = undefined;
    try testing.expect(m.captures("abcd", 0, &out));
    try testing.expectEqual(Span{ .start = 0, .end = 4 }, out[0].?);
    try testing.expectEqual(Span{ .start = 0, .end = 1 }, out[1].?);
    // POSIX: no Perl escapes or (?…); ^/$ at line breaks; a negated class
    // skips newlines; `a*?` is (a*)?; leftmost-longest by default.
    try testing.expectError(error.InvalidEscape, Regex.compilePosix(testing.allocator, "\\d"));
    try testing.expectError(error.MissingRepeatArgument, Regex.compilePosix(testing.allocator, "(?i)a"));
    try testing.expectError(error.InvalidCharRange, Regex.compilePosix(testing.allocator, "[a-c-e]"));
    var px = try Regex.compilePosix(testing.allocator, "^b[^a]*$");
    defer px.deinit(testing.allocator);
    try testing.expect(px.longest);
    try testing.expectEqualStrings("bc", (try px.find(testing.allocator, "a\nbc\nd")).?.slice("a\nbc\nd"));
    const cpx = comptime comptimeCompileOptions("a**|b{2}{2}", .{ .syntax = .posix });
    try testing.expect(cpx.fullMatch("bbbb"));
}

test "replaceN: empty matches next to a match are skipped (Rust replacen), limits, allocation failure" {
    const gpa = testing.allocator;
    var star = try Regex.compile(gpa, "a*");
    defer star.deinit(gpa);
    // Matches of `a*` over "baaac": "" at 0, "aaa" at 1..4, (the empty one at
    // 4 touches the previous match and is skipped), "" at 5 -- Rust and Go
    // agree: "-b-c-".
    const want = [_][]const u8{ "baaac", "-baaac", "-b-c", "-b-c-", "-b-c-", "-b-c-" };
    for ([_]?usize{ 0, 1, 2, 3, 4, null }, want) |lim, w| {
        const got = try star.replaceN(gpa, "baaac", "-", lim);
        defer gpa.free(got);
        try testing.expectEqualStrings(w, got);
    }
    const huge = try star.replaceN(gpa, "baaac", "-", std.math.maxInt(usize));
    defer gpa.free(huge);
    try testing.expectEqualStrings("-b-c-", huge);
    const lit = try star.replaceNLiteral(gpa, "baaac", "$0", 2);
    defer gpa.free(lit);
    try testing.expectEqualStrings("$0b$0c", lit);
    // No limit (null) and `replaceAllLiteral` take every match, literally.
    const lit_all = try star.replaceNLiteral(gpa, "baaac", "$0", null);
    defer gpa.free(lit_all);
    try testing.expectEqualStrings("$0b$0c$0", lit_all);
    const lit_all2 = try star.replaceAllLiteral(gpa, "baaac", "$0");
    defer gpa.free(lit_all2);
    try testing.expectEqualStrings("$0b$0c$0", lit_all2);
    const empty = try star.replaceN(gpa, "", "<$0>", 3);
    defer gpa.free(empty);
    try testing.expectEqualStrings("<>", empty);
    const first = try star.replaceFirst(gpa, "baaac", "[$0]");
    defer gpa.free(first);
    try testing.expectEqualStrings("[]baaac", first);

    // Allocation failure at every point: an error and no leak (the testing
    // allocator checks the leak).
    var k: usize = 0;
    while (k < 64) : (k += 1) {
        var fa = std.testing.FailingAllocator.init(gpa, .{ .fail_index = k });
        if (star.replaceN(fa.allocator(), "baaac", "<$0>", null)) |ok| {
            fa.allocator().free(ok);
            break;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
    try testing.expect(k > 0 and k < 64);
}

test "replace, expand, split, quoteMeta, literalPrefix, source (Go's API on top of a search)" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "(?P<y>\\d{4})-(\\d{2})");
    defer re.deinit(gpa);
    try testing.expectEqualStrings("(?P<y>\\d{4})-(\\d{2})", re.source);
    const swapped = try re.replaceAll(gpa, "from 2026-10 to 2027-01.", "$2/${y} ($$)");
    defer gpa.free(swapped);
    try testing.expectEqualStrings("from 10/2026 ($) to 01/2027 ($).", swapped);
    // `$2x` names group "2x" (none): nothing; `$01` is not a group number.
    const odd = try re.replaceAll(gpa, "2026-10", "[$2x|${2}x|$01|$]");
    defer gpa.free(odd);
    try testing.expectEqualStrings("[|10x||$]", odd);
    const lit = try re.replaceAllLiteral(gpa, "2026-10!", "$1");
    defer gpa.free(lit);
    try testing.expectEqualStrings("$1!", lit);

    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try m.replaceAllFunc(&out.writer, "a 2026-10 b", @as(usize, 7), struct {
        fn f(n: usize, w: *std.Io.Writer, match: []const u8) std.Io.Writer.Error!void {
            try w.print("<{d}:{d}>", .{ n, match.len });
        }
    }.f);
    try testing.expectEqualStrings("a <7:7> b", out.written());

    // Rust's `replace` / `replacen`: first match only, or the first n.
    var notbin = try Regex.compile(gpa, "[^01]+");
    defer notbin.deinit(gpa);
    const first = try notbin.replaceFirst(gpa, "1078910", "");
    defer gpa.free(first);
    try testing.expectEqualStrings("1010", first); // Rust's doc example
    const two = try re.replaceN(gpa, "2026-10 2027-01 2028-02", "${2}/$y", 2);
    defer gpa.free(two);
    try testing.expectEqualStrings("10/2026 01/2027 2028-02", two);
    const all = try re.replaceN(gpa, "2026-10 2027-01 2028-02", "x", null);
    defer gpa.free(all);
    try testing.expectEqualStrings("x x x", all);
    const zero = try re.replaceN(gpa, "2026-10 2027-01", "x", 0);
    defer gpa.free(zero);
    try testing.expectEqualStrings("2026-10 2027-01", zero);
    const more = try re.replaceNLiteral(gpa, "2026-10 2027-01", "$1", 5);
    defer gpa.free(more);
    try testing.expectEqualStrings("$1 $1", more);
    const nolim = try re.replaceNLiteral(gpa, "a 2026-10 b", "-", 1);
    defer gpa.free(nolim);
    try testing.expectEqualStrings("a - b", nolim);
    // Empty matches count as matches, as in Rust: `a*` over "bab" matches
    // "" at 0, "a" at 1, "" at 3.
    var star = try Regex.compile(gpa, "a*");
    defer star.deinit(gpa);
    const em = try star.replaceN(gpa, "bab", "-", 2);
    defer gpa.free(em);
    try testing.expectEqualStrings("-b-b", em);
    const pieces = try star.split(gpa, "abaabaccadaaae", 5);
    defer gpa.free(pieces);
    const want = [_][]const u8{ "", "b", "b", "c", "cadaaae" }; // Go's doc example
    try testing.expectEqual(want.len, pieces.len);
    for (want, pieces) |w, p| try testing.expectEqualStrings(w, p);
    const none = try star.split(gpa, "abc", 0);
    defer gpa.free(none);
    try testing.expectEqual(@as(usize, 0), none.len);

    const q = try quoteMetaAlloc(gpa, "1.5*[x]");
    defer gpa.free(q);
    try testing.expectEqualStrings("1\\.5\\*\\[x\\]", q);
    try testing.expect(try matches(gpa, q, "is 1.5*[x]"));

    out.clearRetainingCapacity();
    try testing.expect(!try re.literalPrefix(&out.writer));
    try testing.expectEqualStrings("", out.written());
    var lp = try Regex.compile(gpa, "foo(bar)");
    defer lp.deinit(gpa);
    out.clearRetainingCapacity();
    try testing.expect(try lp.literalPrefix(&out.writer));
    try testing.expectEqualStrings("foobar", out.written());

    // All matches with their groups (Go's FindAllSubmatchIndex).
    var it = m.iterator("2026-10 2027-01");
    var groups: [3]?Span = undefined;
    var years: usize = 0;
    while (it.nextCaptures(&groups)) |_| years += 1;
    try testing.expectEqual(@as(usize, 2), years);
    try testing.expectEqual(Span{ .start = 8, .end = 12 }, groups[1].?);
}

test "reader front end (Go's MatchReader, FindReaderIndex): constant memory, reads no further than it must" {
    var re = try Regex.compile(testing.allocator, "(\\p{L}+)=(\\d+)");
    defer re.deinit(testing.allocator);
    var m = try Matcher.init(testing.allocator, &re);
    defer m.deinit();
    const text = "-- žluť=42; rest of a long stream";
    var buf: [4]u8 = undefined;
    var tr: std.testing.Reader = .init(&buf, &.{.{ .buffer = text }});
    tr.artificial_limit = .limited(1);
    var out: [3]?Span = undefined;
    try testing.expect(try m.capturesReader(&tr.interface, &out));
    try testing.expectEqualStrings("žluť=42", out[0].?.slice(text));
    try testing.expectEqualStrings("42", out[2].?.slice(text));
    // The match ends at the `;`: the reader stopped within three bytes of it.
    var left: usize = 0;
    while (tr.interface.takeByte()) |_| left += 1 else |_| {}
    errdefer std.debug.print("left {d} of {d} after the match\n", .{ left, text.len - out[0].?.end });
    try testing.expect(left + 3 >= text.len - out[0].?.end);

    var fixed: std.Io.Reader = .fixed("no match here");
    try testing.expectEqual(@as(?Span, null), try m.findReader(&fixed));
    var any: std.Io.Reader = .fixed("x=1");
    try testing.expect(try re.isMatchReader(&any));

    // A failing reader is an error, not a silent "no match".
    const Failing = struct {
        fn stream(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
            return error.ReadFailed;
        }
    };
    var fbuf: [8]u8 = undefined;
    var failing: std.Io.Reader = .{ .vtable = &.{ .stream = Failing.stream }, .buffer = &fbuf, .seek = 0, .end = 0 };
    try testing.expectError(error.ReadFailed, re.isMatchReader(&failing));
}

test "find's DFA (anchored programs) agrees with the Pike VM, across calls and past a full table" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x6466);
    const rng = prng.random();
    const patterns = [_][]const u8{
        "^[a-z]+",         "^(a|ab)(c|bcd)(d*)", "^a*?b",  "^(?:ab|a)(?:c|bcd)?", "\\Aab|\\Ab\\b",
        "^\\w+\\b",
        "^é+[^a]",
        "^$",              "^x*",                "^.*\\z", "^(a|b)*a(a|b){8}",    "^(?s).+?d",
        "^[^\\n]*\\n",     "^a{2,5}?b?",
        "^(?i)ÉA+",
        "^(?:a\\B|b\\b)+",
    };
    var buf: [600]u8 = undefined;
    for (patterns) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        try testing.expect(re.prefilter.anchored);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        // Short texts and long ones; every prefix of the short ones. One
        // Matcher throughout: the cached transitions carry over.
        for (0..300) |round| {
            const len = if (round % 10 == 0) 200 + rng.uintLessThan(usize, 400) else rng.uintLessThan(usize, 12);
            var n: usize = 0;
            while (n < len) {
                const piece = ([_][]const u8{ "a", "b", "c", "d", " ", "\n", "é", "É", "_" })[rng.uintLessThan(usize, 9)];
                if (n + piece.len > len) break;
                @memcpy(buf[n..][0..piece.len], piece);
                n += piece.len;
            }
            const text = buf[0..n];
            var cut = if (n > 12) n else 0;
            while (cut <= n) : (cut += 1) {
                const t = text[0..cut];
                errdefer std.debug.print("/{s}/ on \"{f}\"\n", .{ p, std.zig.fmtString(t) });
                try testing.expectEqual(pm.find(t, 0), m.find(t, 0));
                if (t.len != 0) try testing.expectEqual(pm.find(t, 1), m.find(t, 1));
            }
        }
        try testing.expect(m.dfa != null);
        // 2^9 subsets of the last nine letters: more states than the table holds.
        if (std.mem.eql(u8, p, "^(a|b)*a(a|b){8}")) {
            var long: [4000]u8 = undefined;
            for (&long) |*c| c.* = "ab"[rng.uintLessThan(usize, 2)];
            try testing.expectEqual(pm.find(&long, 0), m.find(&long, 0));
            try testing.expect(m.dfa.?.flushes > 0);
        }
    }
}

test "find makes its DFA only once the Matcher was handed enough text" {
    var re = try Regex.compile(testing.allocator, "[a-z]+");
    defer re.deinit(testing.allocator);
    var m = try Matcher.init(testing.allocator, &re);
    defer m.deinit();
    try testing.expectEqual(Span{ .start = 4, .end = 7 }, m.find("12, abc", 0).?);
    try testing.expect(m.dfa == null); // a short one-shot search stays on the VMs
    const long = strRepeat("1 ", 600) ++ "xyz";
    try testing.expectEqual(Span{ .start = 1200, .end = 1203 }, m.find(long, 0).?);
    try testing.expect(m.dfa != null);
    try testing.expectEqual(Span{ .start = 4, .end = 7 }, m.find("12, abc", 0).?);
}

test "captures by the one-pass engine agree with the Pike VM" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x6f70);
    const rng = prng.random();
    // The pattern, and whether it is one-pass (null: either).
    const cases = [_]struct { []const u8, ?bool }{
        .{ "INV-([0-9]{4}-[0-9]{4})", true },
        .{ "(a+)(b*)c", true },
        .{ "(\\w+)@(\\w+)\\.com", true },
        .{ "\\b(\\w+)\\b", true },
        .{ "^(\\d+)-(\\d+)$", true },
        .{ "(?m)^(\\w+)$", true },
        .{ "x*", true },
        .{ "(é+)(ž|a)", true },
        .{ "(?i)(žluť)ou", true },
        .{ "(a)|b", true },
        .{ "(?s)(.)(.)", true },
        .{ "([^ ]+) (.*)", true },
        .{ "(\\d+)?x", true },
        // A way below the match is cut: over "b", the empty match.
        .{ "(a?)|(b)", true },
        // The match past `$` holds only at the end: "1-2x" has none.
        .{ "(\\d+)-(\\d+)$", true },
        // From each candidate of the prefilter: `\b` decides, not the DFA.
        .{ "\\bab(c)", true },
        .{ "(a|ab)(c|bcd)", false },
        .{ "a*a", false },
        .{ "a|(ab)", false },
        .{ "(a?)(a)", false },
        .{ "a$|ab", false },
        // `a` is reached past `\b`, then again: where `\b` fails, the second way.
        .{ "(\\b|)(a)", false },
        // Whether the match past `$` cuts `b` depends on the text.
        .{ "(a)(?:$|b)", false },
        .{ "(a*)*b", null },
        .{ "a\\B(b)", null },
        .{ "(?:(a)|b)*?c", null },
        .{ "(\\b|x)(a)", null },
    };
    const pieces = [_][]const u8{ "a", "b", "c", "d", " ", "\n", "é", "ž", "Ž", "_", "x", "-", "1", "2", "@", ".com", "INV-", "ou", "\xff", "\xc3" };
    // Texts each case meets for sure, besides the random ones.
    const fixed = [_][]const u8{ "1-2", "1-2x", "12-345\n", "ab", "b", "a b", "_a", "xa", " a", "INV-1234-5678", "x@y.com", "žluťou", "ééž", "xabc abc" };
    var text: [3000]u8 = undefined;
    var ga: [8]?Span = undefined;
    var gb: [8]?Span = undefined;
    for (cases) |cs| {
        const p = cs[0];
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        const ng = re.names.len;
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        for (0..60 + fixed.len) |round| {
            var n: usize = 0;
            if (round >= 60) {
                const f = fixed[round - 60];
                @memcpy(text[0..f.len], f);
                n = f.len;
            } else {
                const len = if (round % 6 == 0) text.len - 8 else rng.uintLessThan(usize, 30);
                while (n < len) {
                    const piece = pieces[rng.uintLessThan(usize, pieces.len)];
                    @memcpy(text[n..][0..piece.len], piece);
                    n += piece.len;
                }
            }
            const t = text[0..n];
            errdefer std.debug.print("/{s}/ on \"{f}\"\n", .{ p, std.zig.fmtString(t) });
            var it = m.iterator(t);
            var pit = pm.iterator(t);
            while (true) {
                const s1 = it.nextCaptures(ga[0..ng]);
                try testing.expectEqual(pit.nextCaptures(gb[0..ng]), s1);
                if (s1 == null) break;
                try testing.expectEqualSlices(?Span, gb[0..ng], ga[0..ng]);
            }
            var from: usize = 0;
            while (from <= t.len) : (from += if (t.len > 64) 7 else 1) {
                errdefer std.debug.print("from {d}\n", .{from});
                const f1 = m.captures(t, from, ga[0..ng]);
                try testing.expectEqual(pm.captures(t, from, gb[0..ng]), f1);
                if (f1) try testing.expectEqualSlices(?Span, gb[0..ng], ga[0..ng]);
            }
        }
        errdefer std.debug.print("/{s}/ one-pass: {}\n", .{ p, m.onepass != null });
        try testing.expect(m.onepass_tried);
        if (cs[1]) |want| try testing.expectEqual(want, m.onepass != null);
    }
}

test "find's DFAs (unanchored: forward for the end, backward for the start) agree with the Pike VM" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x7266);
    const rng = prng.random();
    const patterns = [_][]const u8{
        "[a-z]+",            "\\p{L}+",   "\\b\\w+\\b",
        "(?i)éa\\w*",
        "a(b|bc)d?",         "c|ab|b",    "(a|b)*a(a|b){6}",
        "[ab]{2,9}?c",
        "\\B.é",
        "(?m)^\\w+$",        "x*",        ".",
        "é+|a+",
        "(?:ab|a)(?:c|bcd)", "[^ \\n]+ ", "d\\z",
        "(?s).{3}\\n",
        "a(?s:.)*Ω\\z",
    };
    const text = try gpa.alloc(u8, 3000);
    defer gpa.free(text);
    for (patterns) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        try testing.expect(!re.prefilter.anchored);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        for (0..20) |round| {
            var n: usize = 0;
            const len = if (round % 4 == 0) text.len - 4 else rng.uintLessThan(usize, 40);
            while (n < len) {
                const piece = ([_][]const u8{ "a", "b", "c", "d", " ", "\n", "é", "É", "_", "Ω" })[rng.uintLessThan(usize, 10)];
                @memcpy(text[n..][0..piece.len], piece);
                n += piece.len;
            }
            const t = text[0..n];
            errdefer std.debug.print("/{s}/ on \"{f}\"\n", .{ p, std.zig.fmtString(t) });
            var it = m.iterator(t);
            var pit = pm.iterator(t);
            while (true) {
                const a = it.next();
                try testing.expectEqual(pit.next(), a);
                if (a == null) break;
            }
            var from: usize = 0;
            while (from <= t.len) : (from += if (t.len > 64) 7 else 1) {
                try testing.expectEqual(pm.find(t, from), m.find(t, from));
            }
        }
        try testing.expect(m.dfa != null);
    }
}

test "the DFAs past the backward table, many contexts and the candidate budget; Teddy and one-pass edge cases" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x7276);
    const rng = prng.random();
    // Backward sets (an `a` at each offset up to six back) past
    // `RevDfa.max_states`, over ASCII and past it: `start` and `runRevDfa`
    // empty their table while reading.
    const patterns = [_][]const u8{
        "[a-dé]{6}a[a-dé]*",
        // `start` must begin each read at the match's own set: a stale
        // first state from before a flush need not read the `_`.
        "[a-dé]{6}a[a-dé]*_",
        "_[a-dé]{6}a[a-dé]*\\z",
        "\\b[a-d]{1,3}\\b(?:[ _][a-d]{1,3}\\b){1,5}",
    };
    const pieces = [_][]const u8{ "a", "b", "c", "d", "é", "a", "b", "c", "d", "é", " ", "_", "z" };
    const text = try gpa.alloc(u8, 4000);
    defer gpa.free(text);
    for (patterns) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        for (0..30) |round| {
            var n: usize = 0;
            const len = if (round % 3 == 0) text.len - 4 else rng.uintLessThan(usize, 200);
            // Separators rarely in odd rounds: long runs for the backward reads.
            const np: usize = if (round % 2 == 1) pieces.len - 3 else pieces.len;
            const sep_odds: usize = if (round % 2 == 1) 400 else 40;
            while (n < len) {
                const piece = pieces[if (rng.uintLessThan(usize, sep_odds) == 0) pieces.len - 1 - rng.uintLessThan(usize, 3) else rng.uintLessThan(usize, np)];
                @memcpy(text[n..][0..piece.len], piece);
                n += piece.len;
            }
            const t = text[0..n];
            errdefer std.debug.print("/{s}/ on \"{f}\"\n", .{ p, std.zig.fmtString(t) });
            try testing.expectEqual(pm.find(t, 0) != null, re.isMatch(t));
            var it = m.iterator(t);
            var pit = pm.iterator(t);
            while (true) {
                const a = it.next();
                try testing.expectEqual(pit.next(), a);
                if (a == null) break;
            }
            var from: usize = 0;
            while (from <= t.len) : (from += 13) {
                try testing.expectEqual(pm.find(t, from), m.find(t, from));
            }
        }
    }

    // Each case through the DFAs and the one-pass engine (`dfa_eager`),
    // and the Pike VM: the same match and groups.
    const Case = struct { []const u8, []const u8, ?Span };
    var long: [400]u8 = undefined;
    // The first candidate reads 300 bytes and fails: past the candidate
    // budget, one unanchored pass, whose skip to "AB" lands after `x` —
    // `\b` must see the `x`, not the `!` the threads died at.
    const lead_len = 2 + 300 + 1;
    @memset(long[0..lead_len], 'c');
    long[0..2].* = "AB".*;
    long[lead_len - 1] = '!';
    long[lead_len..][0..6].* = "xABccZ".*;
    const cases = [_]Case{
        .{ "\\bAB[^Z!]*Z", long[0 .. lead_len + 6], null },
        // Candidate "xy" at 0 reads to 3 and fails; candidate "9x" at 2,
        // before where that read stopped, matches.
        .{ "xy([0-9]+)c|(9x)yd", "xy9xyd", .{ .start = 2, .end = 6 } },
        // A branch starts with a class too large for Teddy: no Teddy at all.
        .{ "[c-z]x|ab", "zx", .{ .start = 0, .end = 2 } },
        .{ "[c-z]x|ab", "-ab", .{ .start = 1, .end = 3 } },
    };
    var ga: [4]?Span = undefined;
    var gb: [4]?Span = undefined;
    for (cases) |cs| {
        const p, const t, const want = cs;
        errdefer std.debug.print("/{s}/ on \"{f}\"\n", .{ p, std.zig.fmtString(t) });
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        const ng = re.names.len;
        try testing.expectEqual(want != null, re.isMatch(t));
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        try testing.expectEqual(want, m.find(t, 0));
        try testing.expectEqual(want, pm.find(t, 0));
        try testing.expectEqual(want != null, m.captures(t, 0, ga[0..ng]));
        try testing.expectEqual(want != null, pm.captures(t, 0, gb[0..ng]));
        if (want != null) try testing.expectEqualSlices(?Span, gb[0..ng], ga[0..ng]);
    }
}

test "FindDfa over bytes: two-byte sequences through mid-sequence states, the rest and invalid UTF-8 as before" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x7574_6638);
    const rng = prng.random();
    // A lone lead, a lone continuation byte, a cut three-byte sequence and
    // a lead before ASCII make U+FFFD, one byte wide; a two-byte sequence
    // whose lead the forward table knows meets an unknown continuation, and
    // the backward one a continuation byte after a non-lead (`€`, `😀`).
    const pieces = [_][]const u8{ "a", "b", "c", "7", " ", "_", "é", "É", "ž", "ť", "\xc3", "\xa9", "\xe2\x82", "€", "😀", "\xdf" };
    const patterns = [_][]const u8{
        "\\p{L}+",
        "\\b\\w+\\b",
        "[0-9]+",
        "(?i)žluť\\w*",
        ".",
        "[^a]+",
        "é+",
        "\\PL+",
        "(?i)é[a-c]*",
        "[é€]+",
        "\\x{FFFD}+",
        "a\\b",
        "[a-cé]{3}a[a-cé]*",
        "\\Bé|b\\b",
        "[\\x{80}-\\x{7ff}]+$",
        // The forward pass's start (`FindDfa.Track`): a later start that
        // joins live threads, or matches empty beside them, while they die.
        " ab|\\b",
        "é[ab]c|\\B",
        "a[bc]*a|b",
        "(?:ab|b)c",
        "ab|ba|a",
        "_?a|_b",
    };
    const text = try gpa.alloc(u8, 3000);
    defer gpa.free(text);
    var fills: usize = 0;
    for (patterns) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        // Full-size tables, and tables that fill and empty while reading.
        for ([_]bool{ false, true }) |small| {
            var m = try Matcher.init(gpa, &re);
            defer m.deinit();
            m.dfa_eager = true;
            m.dfa_small = small;
            for (0..24) |round| {
                const len = if (round % 4 == 0) text.len - 4 else rng.uintLessThan(usize, 120);
                // Odd rounds: mostly two-byte letters, rarely the rest.
                const np: usize = if (round % 2 == 1) 10 else pieces.len;
                var n: usize = 0;
                while (n < len) {
                    const piece = pieces[if (round % 2 == 1 and rng.uintLessThan(usize, 50) == 0) rng.uintLessThan(usize, pieces.len) else rng.uintLessThan(usize, np)];
                    @memcpy(text[n..][0..piece.len], piece);
                    n += piece.len;
                }
                const t = text[0..n];
                errdefer std.debug.print("/{s}/ small={} on \"{f}\"\n", .{ p, small, std.zig.fmtString(t) });
                var it = m.iterator(t);
                var pit = pm.iterator(t);
                while (true) {
                    const a = it.next();
                    try testing.expectEqual(pit.next(), a);
                    if (a == null) break;
                }
                var from: usize = 0;
                while (from <= t.len) : (from += 7) try testing.expectEqual(pm.find(t, from), m.find(t, from));
            }
            if (small) {
                const d = m.dfa.?;
                fills += @intFromBool(d.flushes > 0 or d.states.items.len == d.limit);
            }
        }
    }
    try testing.expect(fills >= 8);
    // `\b\w+\b` over accented words: each accented letter ends a match and
    // the scan past it moves a byte or two — it gives up, and the steps over
    // the two-byte letters are cached instead.
    var re = try Regex.compile(gpa, "\\b\\w+\\b");
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.dfa_eager = true;
    var n: usize = 0;
    while (n + 8 <= text.len) : (n += 8) text[n..][0..8].* = "ab\xc3\xa9cd\xc5\xbe".*;
    var it = m.iterator(text[0..n]);
    var count: usize = 0;
    while (it.next()) |_| count += 1;
    try testing.expectEqual(2 * n / 8, count);
    try testing.expect(m.dfa.?.scan_score <= -FindDfa.scan_give_up);
    for (m.dfa.?.states.items) |st| {
        if (st.mid != 0) break;
    } else return error.TestExpectedMidState;
}

test "FindDfa: the start read off the forward pass, and where it must not be" {
    const gpa = testing.allocator;
    const Case = struct { []const u8, []const u8, ?Span };
    const cases = [_]Case{
        // The empty match at the boundary is the only one: the thread that
        // began at 0 dies at `c`.
        .{ " ab|\\b", " ac", .{ .start = 1, .end = 1 } },
        // A later start joins (`b` at 1) while `ab` lives, and wins.
        .{ "abd|bc", "abc", .{ .start = 1, .end = 3 } },
        // Begun in a two-byte sequence: the start is its lead byte.
        .{ "é+", "xxéé", .{ .start = 2, .end = 6 } },
        .{ "[éa]b", "ééb", .{ .start = 2, .end = 5 } },
    };
    for (cases) |c| {
        var re = try Regex.compile(gpa, c[0]);
        defer re.deinit(gpa);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        errdefer std.debug.print("/{s}/ on \"{s}\"\n", .{ c[0], c[1] });
        try testing.expectEqual(c[2], m.find(c[1], 0));
        try testing.expect(m.dfa != null);
    }
}

test "FindDfa.intern: one state per (list, context, restart), wherever their probes meet" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "\\ba");
    defer re.deinit(gpa);
    var d: FindDfa = .init(gpa, &re);
    defer d.deinit();
    // 60 lists × 4 contexts = 240 states in a 512-slot table: probes of
    // states that differ in their context alone cross for sure.
    const ctxs = [_]Dfa.Ctx{ .start, .newline, .word, .other };
    var ids: [60][4]u16 = undefined;
    for (0..60) |i| {
        const list = [_]u16{ @intCast(i), @intCast(i * 7 % 13) };
        for (ctxs, 0..) |ctx, j| {
            const r = try d.intern(&list, ctx, false);
            try testing.expect(!r.flushed);
            ids[i][j] = r.id;
        }
    }
    try testing.expectEqual(@as(usize, 240), d.states.items.len);
    for (0..60) |i| {
        const list = [_]u16{ @intCast(i), @intCast(i * 7 % 13) };
        for (ctxs, 0..) |ctx, j| try testing.expectEqual(ids[i][j], (try d.intern(&list, ctx, false)).id);
    }
}

test "the backtracker and the Pike VM agree on long texts, past the bit budget and the job cap" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x6274);
    const rng = prng.random();
    const text = try gpa.alloc(u8, 40_000);
    defer gpa.free(text);
    for (text) |*c| c.* = "abcAB -1\n"[rng.uintLessThan(usize, 9)];
    const patterns = [_][]const u8{ "(a+)(b*)c", "AB-1", "(?:a|b)*?c(A)", "((a)|b)+?B", "x*", "[ab]{3,}(c|\\n)", "(a*)*(b*)*c?$", "AB-1(a|b)\\n", "1\\n([ab]{2}) c", "(?:b|[ab]{40})A{2}" };
    var ga: [8]?Span = undefined;
    var gb: [8]?Span = undefined;
    for (patterns) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.onepass_off = true;
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        const ng = re.names.len;
        // Every match over the whole text: for the larger programs the
        // backtracker's window (budget / instructions) is shorter than the
        // text, so it moves from one sparse match to the next, or runs off
        // its end into the Pike VM.
        var it = m.iterator(text);
        var pit = pm.iterator(text);
        while (true) {
            const s1 = it.nextCaptures(ga[0..ng]);
            const s2 = pit.nextCaptures(gb[0..ng]);
            errdefer std.debug.print("/{s}/ find-all at {any}\n", .{ p, s2 });
            try testing.expectEqual(s2, s1);
            if (s1 == null) break;
            try testing.expectEqualSlices(?Span, gb[0..ng], ga[0..ng]);
        }
        // Starts from far (Pike) to near the end (backtracker), each window length.
        for ([_]usize{ 0, 100, 20_000, 39_000, 39_900, 39_990, 40_000 }) |from| {
            for ([_]usize{ 40, 300, 5_000, 40_000 }) |len| {
                const in = text[0..@min(from + len, text.len)];
                if (from > in.len) continue;
                const f1 = m.captures(in, from, ga[0..ng]);
                const f2 = pm.captures(in, from, gb[0..ng]);
                errdefer std.debug.print("/{s}/ from {d} len {d}\n", .{ p, from, in.len });
                try testing.expectEqual(f2, f1);
                if (f1) try testing.expectEqualSlices(?Span, gb[0..ng], ga[0..ng]);
            }
        }
    }
    // A program that needs more pending branches than the cap: the search is
    // handed to the Pike VM and still answers.
    var deep = try Regex.compile(gpa, "((?:a|b))*c");
    defer deep.deinit(gpa);
    const long = strRepeat("a", 20_000) ++ "c";
    try testing.expect(deep.insts.len * long.len < Matcher.max_backtrack_bits); // the bits fit,
    var dm = try Matcher.init(gpa, &deep);
    defer dm.deinit();
    dm.onepass_off = true;
    var dg: [2]?Span = undefined;
    try testing.expect(dm.captures(long, 0, &dg));
    try testing.expect(dm.bt_jobs.capacity >= Matcher.max_backtrack_jobs); // the jobs did not
    try testing.expectEqual(Span{ .start = 0, .end = long.len }, dg[0].?);
    try testing.expectEqual(Span{ .start = long.len - 2, .end = long.len - 1 }, dg[1].?);
}

test "isMatch past the DFA's size: a prefilter skip starts with a fresh closure" {
    // the build-tool consumer (differential driver vs Go): 129 instructions, so `runSetOn`
    // answers. The threads die after `a` with `\b` visited (it fails between
    // `a` and `1`); the skip to ` ` reused that `seen` and never walked `\b`
    // again, where it holds. Go: MatchString true, FindIndex [2 3].
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "a?\\b+(  *((xxxxa+)xx|()+){2}){1,3}");
    defer re.deinit(gpa);
    try testing.expect(re.insts.len > Dfa.max_insts);
    try testing.expect(re.prefilter.first != null);
    try testing.expect(re.isMatch("a1 "));
    const s = (try re.find(gpa, "a1 ")).?;
    try testing.expectEqual(@as(usize, 2), s.start);
    try testing.expectEqual(@as(usize, 3), s.end);
}

test "Pike VM: a prefilter skip starts with a fresh closure" {
    // The same stale `seen` in `runOn` (found by the fuzz harness once it drew
    // `a?^`-shaped starts): the threads die after the ` ` before `a`, with `^`
    // visited and failing there; after the skip to `a` past the newline it
    // was never walked again. Go (CompilePOSIX, ^ = line start): [4 6].
    const gpa = testing.allocator;
    const in = " a \nabÉ";
    var re = try Regex.compilePosix(gpa, "(a?^[a-][^a])");
    defer re.deinit(gpa);
    const s = (try re.find(gpa, in)).?;
    try testing.expectEqual(@as(usize, 4), s.start);
    try testing.expectEqual(@as(usize, 6), s.end);
    // Leftmost-first reaches `runOn` when the backtracker hands over.
    var re2 = try Regex.compile(gpa, "(?m)(a?^[a-][^a])");
    defer re2.deinit(gpa);
    var pm = try Matcher.init(gpa, &re2);
    defer pm.deinit();
    pm.pike_only = true;
    const s2 = pm.find(in, 0).?;
    try testing.expectEqual(@as(usize, 4), s2.start);
    try testing.expectEqual(@as(usize, 6), s2.end);
}

test "end-anchored patterns: which ones, and the backward DFA agrees with the NFA" {
    const gpa = testing.allocator;
    // Which programs read backwards: every path to the match through `\z`,
    // and not anchored at the start too.
    for ([_]struct { []const u8, bool }{
        .{ "a$", true },     .{ "a\\z", true },     .{ "(?:a|bc)+$", true }, .{ "(a$)", true },
        .{ "a$|b$", true },  .{ "a*$", true },      .{ "a$b", false },       .{ "a$|b", false },
        .{ "^a$", false },   .{ "\\Aa$|b$", true }, .{ "(?m)a$", false },    .{ "a", false },
        .{ "a\\zb", false }, .{ "(?:a$)?", false }, .{ "\\bx\\b$", true },
    }) |case| {
        var re = try Regex.compile(gpa, case[0]);
        defer re.deinit(gpa);
        errdefer std.debug.print("/{s}/\n", .{case[0]});
        try testing.expectEqual(case[1], re.prefilter.end_anchored);
    }
    // The last-byte set: none when a match can be empty or end anywhere.
    for ([_]struct { []const u8, ?[4]u64 }{
        .{ "ab$", .{ 0, @as(u64, 1) << ('b' - 64), 0, 0 } },
        .{ "(?i)z$", .{ 0, (@as(u64, 1) << ('z' - 64)) | (@as(u64, 1) << ('Z' - 64)), 0, 0 } },
        .{ "č$", .{ 0, 0, ~@as(u64, 0), 0 } },
        .{ "[^a]$", .{ ~@as(u64, 0), ~(@as(u64, 1) << ('a' - 64)), ~@as(u64, 0), ~@as(u64, 0) } },
        .{ "a*$", null },
        .{ "a.$", null },
        .{ "\\x{FFFD}$", .{ 0, 0, ~@as(u64, 0), ~@as(u64, 0) } },
    }) |case| {
        var re = try Regex.compile(gpa, case[0]);
        defer re.deinit(gpa);
        errdefer std.debug.print("/{s}/\n", .{case[0]});
        try testing.expectEqual(case[1], re.prefilter.last);
    }
    // The tail: each level from the end, its one or two bytes.
    for ([_]struct { []const u8, []const u8 }{
        .{ "ABCZ$", "ZZCCBBAA" },     .{ "(?i)ab$", "BbAa" },    .{ "x[ab]$", "abxx" },
        .{ "[abc]$", "" },            .{ "a+$", "aa" },
        .{ "č$", "" },
        .{ "\\d{3}$", "" },           .{ "(?:ab|cb)$", "bbac" }, .{ "a\\bb$", "bbaa" },
        .{ "Q[ -~]*XYZ$", "ZZYYXX" },
    }) |case| {
        var re = try Regex.compile(gpa, case[0]);
        defer re.deinit(gpa);
        errdefer std.debug.print("/{s}/\n", .{case[0]});
        const pf = &re.prefilter;
        try testing.expectEqualSlices(u8, case[1], std.mem.sliceAsBytes(pf.tail[0..pf.tail_len]));
    }

    var prng: std.Random.DefaultPrng = .init(0x726576);
    const rng = prng.random();
    // `[ab]{5}a(a|b)*$` needs 2^6 states backwards, twice the table. The
    // pieces include a truncated `€`, a lone continuation and a lone lead
    // byte: the backward decoder must cut the text as the forward one does.
    const patterns = [_][]const u8{
        "[ab]{5}a(?:a|b)*$", "ab$",             "(?:a|b)*$",    "\\ba[ab]*\\b$",
        "\\B[ab]č$",
        "(?i)[áa]b$",
        "[^ab\\n]a{2}$",
        "(?:a|€|č)+$",
        "\\pL$",             "(?:\\n|^)b$",     "(?m)^a[ab]*$", ".$",
        "(?s).{3}$",         "a$|b$",           "\\Aab|ba$",    "\\x{FFFD}$",
        "[^a]$",             "(?:ab|a)(?:b)?$", "a$b",          "\\b$",
    };
    const pieces = [_][]const u8{ "a", "a", "b", "b", "\n", "č", "€", "\xe2\x82", "\x82", "\xc3", " ", "Á", "\xff" };
    for (patterns) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        try testing.expect(re.insts.len <= Dfa.max_insts);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        for (0..400) |round| {
            var text: [600]u8 = undefined;
            var len: usize = 0;
            const n = rng.uintLessThan(usize, if (round < 200) 16 else 400);
            while (len < n) {
                const piece = pieces[rng.uintLessThan(usize, pieces.len)];
                @memcpy(text[len..][0..piece.len], piece);
                len += piece.len;
            }
            const in = text[0..len];
            var r: std.Io.Reader = .fixed(in);
            const nfa = try re.isMatchReader(&r);
            errdefer std.debug.print("/{s}/ on \"{f}\"\n", .{ p, std.zig.fmtString(in) });
            try testing.expectEqual(nfa, m.find(in, 0) != null);
            try testing.expectEqual(nfa, re.isMatch(in));
            if (re.prefilter.end_anchored) {
                try testing.expectEqual(nfa, re.runRevDfa(in, RevDfa.max_states).?);
                // A table of two: emptied at nearly every step, in either state.
                try testing.expectEqual(nfa, re.runRevDfa(in, 2).?);
            }
        }
    }
    // Long reads back that only a `_` ends: with a table of two, the flush
    // also comes in state 0, whose row it refills first.
    {
        var re = try Regex.compile(gpa, "_[ab]{3}a[ab]*$");
        defer re.deinit(gpa);
        for (0..2000) |_| {
            var text: [60]u8 = undefined;
            const n = 1 + rng.uintLessThan(usize, text.len);
            text[0] = '_';
            for (text[1..n]) |*c| c.* = "ab_"[rng.uintLessThan(usize, if (rng.uintLessThan(u8, 8) == 0) 3 else 2)];
            const in = text[0..n];
            var r: std.Io.Reader = .fixed(in);
            const nfa = try re.isMatchReader(&r);
            errdefer std.debug.print("\"{s}\"\n", .{in});
            try testing.expectEqual(nfa, re.runRevDfa(in, 2).?);
            try testing.expectEqual(nfa, re.isMatch(in));
        }
    }
    // The backward decoder cuts every text as the forward one does.
    for (0..2000) |_| {
        var text: [40]u8 = undefined;
        for (&text) |*c| c.* = ([_]u8{ 'a', 0x82, 0xac, 0xe2, 0xc3, 0xa1, 0xf0, 0x9f, 0x98, 0x80, 0xff, 0xed, 0xa0 })[rng.uintLessThan(u8, 13)];
        var cuts: [41]usize = undefined;
        var nc: usize = 0;
        var i: usize = 0;
        while (i < text.len) : (i += decode(&text, i).w) {
            cuts[nc] = i;
            nc += 1;
        }
        var e: usize = text.len;
        while (e > 0) {
            const d = decodeBefore(&text, e);
            e -= d.w;
            nc -= 1;
            try testing.expectEqual(cuts[nc], e);
            try testing.expectEqual(decode(&text, e).cp, d.cp);
        }
        try testing.expectEqual(0, nc);
    }
}

test "the lazy DFA agrees with the NFA: more states than its table, assertions, non-ASCII" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(0x646661);
    const rng = prng.random();
    // `(a|b)*a(a|b){6}` needs 2^7 states, four times the table: it is
    // emptied and refilled many times over one text.
    const patterns = [_][]const u8{
        "(a|b)*a(a|b){6}$",   "(a|b)*a(a|b){6}c", "\\ba[ab]{5}\\b", "(?m)^b[ab]*a$",
        "(?m)^(?:ab|ba)+\\n",
        "\\B[ab]{3}č",
        "(?i)[áa]{2}[bB]{2}",
        "[^ab\\n]a{3}",
        "(?:a|b|č)*ač{2}",
        "\\Aa(?:b|a)*\\z",    "a{0,3}$",
    };
    for (patterns) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        try testing.expect(re.insts.len <= Dfa.max_insts);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        for (0..300) |round| {
            var text: [600]u8 = undefined;
            var len: usize = 0;
            const n = rng.uintLessThan(usize, if (round < 100) 24 else 400);
            while (len < n) {
                const piece: []const u8 = switch (rng.uintLessThan(u8, 12)) {
                    0...4 => "a",
                    5...8 => "b",
                    9 => "\n",
                    10 => "č",
                    else => " ",
                };
                @memcpy(text[len..][0..piece.len], piece);
                len += piece.len;
            }
            const in = text[0..len];
            // The NFA: through a reader (`runSetOn`), and the Matcher's find.
            var r: std.Io.Reader = .fixed(in);
            const nfa = try re.isMatchReader(&r);
            errdefer std.debug.print("/{s}/ on \"{f}\"\n", .{ p, std.zig.fmtString(in) });
            try testing.expectEqual(nfa, re.isMatch(in));
            try testing.expectEqual(m.find(in, 0) != null, re.isMatch(in));
            var t: SliceText = .{ .input = in };
            try testing.expectEqual(re.runSetOn(&t, true), re.fullMatch(in));
        }
    }
    // Long texts: the tables are emptied hundreds of times per text, some of
    // them while the DFA stands in the state about to be renumbered 0. The
    // anchored pattern's states carry the parity of the position, so one
    // wrong transition shows in the answer however far from the end it was.
    var long: [20_000]u8 = undefined;
    for ([_][]const u8{ "(a|b)*a(a|b){6}c", "(?:a|b)*b(?:a|b){5}(?:\\b|a)c", "\\A(?:[ab][ab])*a[ab]{12}c" }) |p| {
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        for (0..24) |_| {
            for (&long) |*c| c.* = "ab"[rng.uintLessThan(u8, 2)];
            long[long.len - 1] = 'c';
            var r: std.Io.Reader = .fixed(&long);
            errdefer std.debug.print("/{s}/ on a long text\n", .{p});
            try testing.expectEqual(try re.isMatchReader(&r), re.isMatch(&long));
            for ([_]usize{ 200, 3_000, 19_999 }) |cut| {
                var r2: std.Io.Reader = .fixed(long[0..cut]);
                try testing.expectEqual(try re.isMatchReader(&r2), re.isMatch(long[0..cut]));
            }
        }
    }
}

test "the backtracker's window: an exploration that reaches its very end is handed over" {
    // A program whose window (budget / instructions) is a whole number of
    // 64-bit words, on a text longer than the window that `[ab]*` runs
    // through to the end: the walk reaches the first position past the window.
    const gpa = testing.allocator;
    var src: [80]u8 = undefined;
    var found = false;
    for (1..60) |k| {
        const p = try std.mem.print(&src, "a[ab]*{s}", .{(strRepeat("c", 60))[0..k]});
        var re = try Regex.compile(gpa, p);
        defer re.deinit(gpa);
        const n = re.insts.len;
        const width = Matcher.max_backtrack_bits / n;
        if (width * n % 64 != 0) continue;
        found = true;
        const text = try gpa.alloc(u8, width + 50);
        defer gpa.free(text);
        for (text, 0..) |*c, i| c.* = "ab"[i % 2];
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        try testing.expectEqual(@as(?Span, null), m.find(text, 0));
        // Followed by a match: found, by the Pike VM, from where the walk stopped.
        @memcpy(text[text.len - k ..], (strRepeat("c", 60))[0..k]);
        try testing.expectEqual(@as(?Span, .{ .start = 0, .end = text.len }), m.find(text, 0));
    }
    try testing.expect(found);
}

test "surrogates compile and match nothing; Expand takes the first group of a name that took part" {
    const gpa = testing.allocator;
    var s = try Regex.compile(gpa, "a\\x{D800}");
    defer s.deinit(gpa);
    try testing.expect(!s.isMatch("a\xed\xa0\x80"));
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try testing.expect(try s.literalPrefix(&out.writer)); // Go: "a\u{fffd}", complete
    try testing.expectEqualStrings("a\u{fffd}", out.written());
    const cs = comptime comptimeCompile("[\\x{D800}]");
    try testing.expect(!cs.isMatch("\u{fffd}"));

    var d = try Regex.compile(gpa, "(?P<n>a)|(?P<n>b)");
    defer d.deinit(gpa);
    const r = try d.replaceAll(gpa, "xaby", "[$n|${n}|${a b}|${1 }]");
    defer gpa.free(r);
    try testing.expectEqualStrings("x[a|a|${a b}|${1 }][b|b|${a b}|${1 }]y", r);
}

test "a reader that fails after the answer is settled does not turn it into an error" {
    const Half = struct {
        r: std.Io.Reader,
        left: []const u8,
        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("r", r);
            if (self.left.len == 0) return error.ReadFailed;
            const n = limit.minInt(self.left.len);
            try w.writeAll(self.left[0..n]);
            self.left = self.left[n..];
            return n;
        }
    };
    var re = try Regex.compile(testing.allocator, "ab");
    defer re.deinit(testing.allocator);
    var buf: [8]u8 = undefined;
    var h: Half = .{ .r = .{ .vtable = &.{ .stream = Half.stream }, .buffer = &buf, .seek = 0, .end = 0 }, .left = "xab" };
    try testing.expect(try re.isMatchReader(&h.r)); // fails right after "ab"
    var buf2: [8]u8 = undefined;
    var h2: Half = .{ .r = .{ .vtable = &.{ .stream = Half.stream }, .buffer = &buf2, .seek = 0, .end = 0 }, .left = "xa" };
    try testing.expectError(error.ReadFailed, re.isMatchReader(&h2.r));
}

test "captures and names" {
    var re = try Regex.compile(testing.allocator, "(?P<y>\\d{4})-(\\d{2})(?:-(?<d>\\d{2}))?");
    defer re.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 3), re.groupCount());
    try testing.expectEqual(@as(?usize, 1), re.groupIndex("y"));
    try testing.expectEqual(@as(?usize, 3), re.groupIndex("d"));
    var m = try Matcher.init(testing.allocator, &re);
    defer m.deinit();
    var out: [4]?Span = undefined;
    const input = "on 2026-10 and";
    try testing.expect(m.captures(input, 0, &out));
    try testing.expectEqualStrings("2026-10", out[0].?.slice(input));
    try testing.expectEqualStrings("2026", out[1].?.slice(input));
    try testing.expectEqualStrings("10", out[2].?.slice(input));
    try testing.expectEqual(@as(?Span, null), out[3]);
}

test "iterator: non-overlapping, an empty match next to the previous is skipped" {
    var re = try Regex.compile(testing.allocator, "a*");
    defer re.deinit(testing.allocator);
    var m = try Matcher.init(testing.allocator, &re);
    defer m.deinit();
    var it = m.iterator("baaac");
    var got: [8]Span = undefined;
    var n: usize = 0;
    while (it.next()) |s| : (n += 1) got[n] = s;
    // Go: FindAllStringIndex("a*", "baaac") = [[0 0] [1 4] [5 5]]
    try testing.expectEqualSlices(Span, &.{ .{ .start = 0, .end = 0 }, .{ .start = 1, .end = 4 }, .{ .start = 5, .end = 5 } }, got[0..n]);
}

test "fullMatch takes any way through, comptimeCompile matches compile" {
    const re = comptime comptimeCompile("[0-9]+|[0-9]+x");
    try testing.expect(re.fullMatch("123x"));
    try testing.expect(re.fullMatch("123"));
    try testing.expect(!re.fullMatch("123y"));
    try testing.expect(!re.fullMatch(""));
    var rt = try Regex.compile(testing.allocator, "[0-9]+|[0-9]+x");
    defer rt.deinit(testing.allocator);
    try testing.expectEqualSlices(Inst, rt.insts, re.insts);
    try testing.expectEqualSlices(Range, rt.ranges, re.ranges);
}

test "syntax errors" {
    const bad = .{
        .{ "a**", error.InvalidNestedRepeat },
        .{ "*a", error.MissingRepeatArgument },
        .{ "a{1001}", error.InvalidRepeatSize },
        .{ "a{3,2}", error.InvalidRepeatSize },
        .{ "(a", error.MissingParen },
        .{ "a)", error.UnexpectedParen },
        .{ "[a", error.MissingBracket },
        .{ "[z-a]", error.InvalidCharRange },
        .{ "[[:foo:]]", error.InvalidCharClass },
        .{ "a\\", error.TrailingBackslash },
        .{ "\\1", error.InvalidEscape },
        .{ "\\y", error.InvalidEscape },
        .{ "(?P<>a)", error.InvalidNamedCapture },
        .{ "(?z)", error.InvalidPerlOp },
        .{ "\\p{Klingon}", error.InvalidUnicodeClass },
        .{ "\xff", error.InvalidUtf8 },
    };
    inline for (bad) |c| {
        errdefer std.debug.print("pattern {s}\n", .{c[0]});
        try testing.expectError(c[1], Regex.compile(testing.allocator, c[0]));
    }
    // A `{` that is not a repetition is a literal.
    try expectFind("a{,2}", "a{,2}", "a{,2}");
    try expectFind("a{", "a{", "a{");
}

test "linear time: the classic exponential backtracking case is instant" {
    var re = try Regex.compile(testing.allocator, "(a+)+$");
    defer re.deinit(testing.allocator);
    const input = strRepeat("a", 5000) ++ "b";
    try testing.expect(!re.isMatch(input));
    try testing.expect((try re.find(testing.allocator, input)) == null);
}

test "invalid UTF-8 in the input reads as U+FFFD, one byte" {
    try expectFind("a.b", "a\xffb", "a\xffb");
    try expectFind("\\x{fffd}", "x\xfey", "\xfe");
}

test {
    _ = syntax;
    _ = teddy;
    _ = @import("go_oracle_test.zig");
    _ = @import("rust_oracle_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("mutation_test.zig");
    _ = @import("required_test.zig");
    _ = @import("mutation_parse_test.zig");
    _ = @import("mutation_engine_test.zig");
    _ = @import("mutation_delta_test.zig");
}

test "robustness: random patterns and inputs compile or refuse, and match, without a trap" {
    // A deterministic driver (seeded PRNG): metacharacter-dense byte strings,
    // invalid UTF-8 included. Every outcome is fine but a safety trap.
    const alphabet = "ab()[]{}|*+?.^$\\-,:<>=!PQEdDwWsSbBAzx0179iUms_\xc3\xa9\xff";
    var prng: std.Random.DefaultPrng = .init(0x7265676578);
    const rng = prng.random();
    var pat: [24]u8 = undefined;
    var input: [16]u8 = undefined;
    var compiled: usize = 0;
    for (0..20_000) |_| {
        const pl = rng.uintLessThan(usize, pat.len);
        for (pat[0..pl]) |*c| c.* = alphabet[rng.uintLessThan(usize, alphabet.len)];
        var re = Regex.compile(testing.allocator, pat[0..pl]) catch continue;
        defer re.deinit(testing.allocator);
        compiled += 1;
        var m = try Matcher.init(testing.allocator, &re);
        defer m.deinit();
        for (0..4) |_| {
            const il = rng.uintLessThan(usize, input.len);
            for (input[0..il]) |*c| c.* = "ab\n é\xff1_"[rng.uintLessThan(usize, 9)];
            const in = input[0..il];
            const any = re.isMatch(in);
            const s = m.find(in, 0);
            // The three entry points agree with one another.
            try testing.expectEqual(any, s != null);
            if (re.fullMatch(in)) try testing.expect(any);
            var it = m.iterator(in);
            var n: usize = 0;
            while (it.next()) |_| n += 1;
            try testing.expect(n <= in.len + 1);
            // The prefilter only skips: the same program without it agrees.
            var bare = re;
            bare.prefilter = .{};
            var bm = try Matcher.init(testing.allocator, &bare);
            defer bm.deinit();
            try testing.expectEqual(any, bare.isMatch(in));
            try testing.expectEqual(s, bm.find(in, 0));
            for (0..in.len + 1) |from| try testing.expectEqual(bm.find(in, from), m.find(in, from));
            // The backtracker and the Pike VM find the same match and groups.
            var pm = try Matcher.init(testing.allocator, &re);
            defer pm.deinit();
            pm.pike_only = true;
            var g1: [max_groups]?Span = undefined;
            var g2: [max_groups]?Span = undefined;
            const ng = re.names.len;
            for (0..in.len + 1) |from| {
                const f1 = m.captures(in, from, g1[0..ng]);
                const f2 = pm.captures(in, from, g2[0..ng]);
                try testing.expectEqual(f2, f1);
                if (f1) try testing.expectEqualSlices(?Span, g2[0..ng], g1[0..ng]);
            }
        }
    }
    try testing.expect(compiled > 2_000); // the driver reaches the matcher
}

test "prefilter: anchoring and first bytes worked out from the program" {
    const Case = struct { p: []const u8, anchored: bool, single: ?u8, first: bool };
    const cases = [_]Case{
        .{ .p = "^abc", .anchored = true, .single = 'a', .first = true },
        .{ .p = "\\Aa|\\Ab", .anchored = true, .single = null, .first = true },
        .{ .p = "^a|b", .anchored = false, .single = null, .first = true },
        .{ .p = "(?m)^a", .anchored = false, .single = 'a', .first = true },
        .{ .p = "#([0-9]+)", .anchored = false, .single = '#', .first = true },
        .{ .p = "\\bfoo", .anchored = false, .single = 'f', .first = true },
        .{ .p = "é", .anchored = false, .single = 0xc3, .first = true },
        .{ .p = "a*", .anchored = false, .single = null, .first = false }, // can be empty
        .{ .p = ".b", .anchored = false, .single = null, .first = false },
        .{ .p = "[^a]", .anchored = false, .single = null, .first = false }, // holds U+FFFD
    };
    // The literal prefix, from two bytes on, is searched for whole.
    const Lit = struct { p: []const u8, lit: []const u8 };
    for ([_]Lit{
        .{ .p = "id=([0-9]+)", .lit = "id=" },
        .{ .p = "INV-\\d|INV-x", .lit = "INV-" },
        .{ .p = "(?i)abc", .lit = "" },
        .{ .p = "a\\x{fffd}b", .lit = "a" }, // U+FFFD also matches an invalid byte
        .{ .p = strRepeat("x", 40), .lit = strRepeat("x", 16) },
    }) |c| {
        var re = try Regex.compile(testing.allocator, c.p);
        defer re.deinit(testing.allocator);
        try testing.expectEqualStrings(c.lit, re.prefilter.lit[0..re.prefilter.lit_len]);
    }
    try expectFind("a\\x{fffd}b", "xa\xffb", "a\xffb");
    try expectFind("id=([0-9]+)", "i id id=7", "id=7");
    for (cases) |c| {
        errdefer std.debug.print("/{s}/\n", .{c.p});
        var re = try Regex.compile(testing.allocator, c.p);
        defer re.deinit(testing.allocator);
        try testing.expectEqual(c.anchored, re.prefilter.anchored);
        try testing.expectEqual(c.single, re.prefilter.single);
        try testing.expectEqual(c.first, re.prefilter.first != null);
    }
    // An invalid byte before the candidate is skipped without desynchronising.
    try expectFind("é", "\xc3\xc3\xa9", "é");
    try expectFind("#([0-9]+)", "a#b#12", "#12");
    try expectFind("^a", "ba", null);
}

test "prefilter: the literal prefixes of every match, searched for together (Teddy)" {
    const Case = struct { p: []const u8, n: ?u8, masks: u8 = 0 };
    for ([_]Case{
        .{ .p = "ABCD|CDEF|EFGH|GHIJ|IJKL|KLMN|MNOP|OPQR|QRST|STUV|UVWX|WXYZ", .n = 12, .masks = 3 },
        .{ .p = "(?i)abc", .n = 8, .masks = 3 },
        .{ .p = "(?i)abcdefghij", .n = 16, .masks = 3 }, // 2^8 at eight bytes: cut to four
        .{ .p = "[ab][cd][ef][gh][ij][kl]", .n = 64, .masks = 3 }, // 2^6 at six bytes: all 64 kept
        .{ .p = "foo\\d|bar\\d", .n = 2, .masks = 3 },
        .{ .p = "é|ü", .n = 2, .masks = 2 },
        .{ .p = "ab|abcd|cd", .n = 2, .masks = 2 }, // `abcd` is covered by `ab`
        .{ .p = "(ab|cd)(?m:^)x|\\bef", .n = 3, .masks = 2 }, // assertions passed
        .{ .p = "a|bc", .n = null }, // one byte
        .{ .p = "ab|c\\d", .n = null }, // `c`, then a class of ten
        .{ .p = "x*y|zz", .n = null }, // `y`
        .{ .p = "ab|.c", .n = null },
        .{ .p = "ab|cd|", .n = null }, // can be empty
        .{ .p = "ab|c\\x{fffd}", .n = null }, // U+FFFD also reads an invalid byte
        .{ .p = "abc|abd", .n = null }, // the literal `ab` instead
        .{ .p = "^ab|^cd", .n = null }, // anchored
    }) |c| {
        errdefer std.debug.print("/{s}/\n", .{c.p});
        var re = try Regex.compile(testing.allocator, c.p);
        defer re.deinit(testing.allocator);
        if (c.n) |n| {
            const t = re.prefilter.teddy orelse return error.NoTeddy;
            try testing.expectEqual(n, t.n);
            try testing.expectEqual(c.masks, t.masks);
        } else try testing.expect(re.prefilter.teddy == null);
    }
    // A surrogate is never read, an invalid sequence reads as U+FFFD.
    try expectFind("[\\x{D7FF}\\x{D800}]x|yz", "\xed\xa0\x80x", null);
    try expectFind("[\\x{D7FF}\\x{D800}]x|yz", "a\u{d7ff}x", "\u{d7ff}x");
    // A walk past its budget at eight bytes fits when cut shorter.
    {
        var re = try Regex.compile(testing.allocator, "(?i)[ab][cd][ef][gh][ij][kl][mn][op]|zz");
        defer re.deinit(testing.allocator);
        try testing.expect(re.prefilter.teddy != null);
    }
    // Also at compile time.
    const ct = comptime comptimeCompile("ABCD|CDEF|EFGH");
    try testing.expectEqual(@as(u8, 3), ct.prefilter.teddy.?.n);
}

test "Teddy.find agrees with a scan for the first prefix, over and past the 32-byte lanes" {
    var prng: std.Random.DefaultPrng = .init(0x7465_6464_79);
    const rng = prng.random();
    const alpha = "abcdAB\xc3\xa9";
    var pat_buf: [256]u8 = undefined;
    var hay: [200]u8 = undefined;
    var built: usize = 0;
    for (0..3000) |_| {
        // An alternation of literals over a small alphabet, `(?i)` now and then.
        var w: std.Io.Writer = .fixed(&pat_buf);
        if (rng.uintLessThan(u8, 4) == 0) try w.writeAll("(?i)");
        const alts = rng.intRangeAtMost(usize, 1, 14);
        for (0..alts) |k| {
            if (k != 0) try w.writeByte('|');
            for (0..rng.intRangeAtMost(usize, 2, 5)) |_| try w.writeByte("abcdAB"[rng.uintLessThan(usize, 6)]);
        }
        var re = try Regex.compile(testing.allocator, w.buffered());
        defer re.deinit(testing.allocator);
        const t = re.prefilter.teddy orelse continue;
        built += 1;
        const hl = rng.uintLessThan(usize, hay.len + 1);
        for (hay[0..hl]) |*b| b.* = alpha[rng.uintLessThan(usize, alpha.len)];
        const in = hay[0..hl];
        const from = rng.uintLessThan(usize, hl + 1);
        const want: ?usize = for (from..in.len) |i| {
            const hit = for (t.pats[0..t.n], t.lens[0..t.n]) |*p, l| {
                if (std.mem.startsWith(u8, in[i..], p[0..l])) break true;
            } else false;
            if (hit) break i;
        } else null;
        errdefer std.debug.print("/{s}/ from {d} in \"{f}\"\n", .{ w.buffered(), from, std.zig.fmtString(in) });
        try testing.expectEqual(want, t.find(in, from));
        // The prefilter only skips: the same program without it agrees.
        var bare = re;
        bare.prefilter = .{};
        try testing.expectEqual(bare.isMatch(in), re.isMatch(in));
        var m = try Matcher.init(testing.allocator, &re);
        defer m.deinit();
        var bm = try Matcher.init(testing.allocator, &bare);
        defer bm.deinit();
        try testing.expectEqual(bm.find(in, from), m.find(in, from));
        var it = m.iterator(in);
        var bit = bm.iterator(in);
        while (bit.next()) |s| try testing.expectEqual(s, it.next().?);
        try testing.expect(it.next() == null);
    }
    try testing.expect(built > 2000); // one alternative or a common literal: no Teddy
}

test "findLiteral agrees with std.mem.findPos" {
    var prng: std.Random.DefaultPrng = .init(0x6c6974);
    const rng = prng.random();
    var hay: [300]u8 = undefined;
    var needle: [6]u8 = undefined;
    for (0..5000) |_| {
        const hl = rng.uintLessThan(usize, hay.len);
        for (hay[0..hl]) |*c| c.* = "abAB"[rng.uintLessThan(usize, 4)];
        const nl = 2 + rng.uintLessThan(usize, needle.len - 1);
        for (needle[0..nl]) |*c| c.* = "abAB"[rng.uintLessThan(usize, 4)];
        const pos = rng.uintLessThan(usize, hl + 1);
        try testing.expectEqual(std.mem.findPos(u8, hay[0..hl], pos, needle[0..nl]), findLiteral(hay[0..hl], pos, needle[0..nl]));
    }
}

test "compile: a pattern past the stack builder's capacity takes the full one" {
    var re = try Regex.compile(testing.allocator, "a{600}");
    defer re.deinit(testing.allocator);
    try testing.expect(re.insts.len > small_capacity.insts);
    try testing.expect(re.fullMatch(strRepeat("a", 600)));
}

test "compile: past max_insts on the heap, past 4 * max_insts refused — never a panic later" {
    var re = try Regex.compile(testing.allocator, "a{1000}b{1000}");
    defer re.deinit(testing.allocator);
    try testing.expect(re.insts.len > max_insts);
    const text = strRepeat("a", 1000) ++ strRepeat("b", 1000);
    try testing.expect(re.fullMatch(text));
    try testing.expect(!re.isMatch(text[1..]));
    try testing.expectEqual(@as(?usize, 2001), re.shortestMatch("x" ++ text));
    var m = try Matcher.init(testing.allocator, &re);
    defer m.deinit();
    try testing.expectEqual(@as(?Span, .{ .start = 1, .end = 2001 }), m.find("x" ++ text, 0));
    // Past what `isMatch` runs on the stack: refused at compile time (it
    // compiled and then panicked in `isMatch`).
    const huge = "a{1000}b{1000}c{1000}d{1000}e{1000}";
    try testing.expectError(error.PatternTooLarge, Regex.compile(testing.allocator, huge));
    try testing.expectError(error.PatternTooLarge, matches(testing.allocator, huge, "x"));
    try testing.expectError(error.PatternTooLarge, Regex.compileOptions(testing.allocator, "\\w{100000}", .{ .syntax = .rust }));
    // Empty bodies repeated: the compile's work is budgeted.
    const empties = "(?:" ++ strRepeat("(?:)", 30000) ++ "){100000}";
    try testing.expectError(error.PatternTooLarge, Regex.compileOptions(testing.allocator, empties, .{ .syntax = .rust }));
    // Bytes mode: its set VM holds `max_insts`.
    try testing.expectError(error.PatternTooLarge, Regex.compileOptions(testing.allocator, "a{1000}b{100}", .{ .syntax = .rust, .utf8 = false }));
}

test "large_programs: off by default (past 4 * max_insts is PatternTooLarge); on, the program compiles and every Alloc entry point answers as the Matcher does" {
    const gpa = testing.allocator;
    const pat = "a{1000}b{1000}c{1000}d{1000}e{1000}";
    try testing.expectError(error.PatternTooLarge, Regex.compileOptions(gpa, pat, .{}));
    try testing.expectError(error.PatternTooLarge, Regex.compileOptions(gpa, pat, .{ .large_programs = false }));
    var re = try Regex.compileOptions(gpa, pat, .{ .large_programs = true });
    defer re.deinit(gpa);
    try testing.expect(re.isLarge());
    try testing.expect(re.insts.len > 4 * max_insts);
    const text = strRepeat("a", 1000) ++ strRepeat("b", 1000) ++ strRepeat("c", 1000) ++ strRepeat("d", 1000) ++ strRepeat("e", 1000);
    const inputs = [_][]const u8{ text, "x" ++ text ++ "y", text[1..], text[0 .. text.len - 1], "", strRepeat("a", 1000) ++ text };
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    for (inputs) |in| {
        const found = m.find(in, 0);
        try testing.expectEqual(found != null, try re.isMatchAlloc(gpa, in));
        try testing.expectEqual(if (found) |f| f.end else null, try re.shortestMatchAlloc(gpa, in));
        try testing.expectEqual(found != null and found.?.start == 0 and found.?.end == in.len, try re.fullMatchAlloc(gpa, in));
        var r: std.Io.Reader = .fixed(in);
        try testing.expectEqual(found != null, try re.isMatchReaderAlloc(gpa, &r));
    }
    try testing.expectEqual(@as(?Span, .{ .start = 1, .end = 5001 }), m.find("x" ++ text ++ "y", 0));
    try testing.expect(try re.fullMatchAlloc(gpa, text));
    // The other gpa entry points ride on the Matcher.
    const replaced = try re.replaceAll(gpa, "x" ++ text ++ "y", "<>");
    defer gpa.free(replaced);
    try testing.expectEqualStrings("x<>y", replaced);
    try testing.expectEqual(@as(?Span, .{ .start = 1, .end = 5001 }), try re.find(gpa, "x" ++ text ++ "y"));
    var w: std.Io.Writer.Allocating = .init(gpa);
    defer w.deinit();
    try testing.expect(!(try re.literalPrefix(&w.writer))); // none is worked out past the stack's reach
    try testing.expectEqual(@as(usize, 0), w.written().len);
}

test "large_programs: a program that fits the stack gives the same answers through the Alloc forms and allocates nothing; bytes mode and sets keep their bounds" {
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var re = try Regex.compileOptions(testing.allocator, "a{1000}b{1000}", .{ .large_programs = true });
    defer re.deinit(testing.allocator);
    try testing.expect(!re.isLarge());
    const text = strRepeat("a", 1000) ++ strRepeat("b", 1000);
    try testing.expect(try re.isMatchAlloc(failing.allocator(), text));
    try testing.expect(try re.fullMatchAlloc(failing.allocator(), text));
    try testing.expectEqual(@as(?usize, 2000), try re.shortestMatchAlloc(failing.allocator(), text));
    var r: std.Io.Reader = .fixed(text);
    try testing.expect(try re.isMatchReaderAlloc(failing.allocator(), &r));
    // Bytes mode: its bound is `max_insts`, option or not.
    try testing.expectError(error.PatternTooLarge, Regex.compileOptions(testing.allocator, "a{1000}b{100}", .{ .syntax = .rust, .utf8 = false, .large_programs = true }));
    // A set joins up to `4 * max_insts`: a large member is refused.
    try testing.expectError(error.PatternTooLarge, RegexSet.compile(testing.allocator, &.{"a{1000}b{1000}c{1000}d{1000}e{1000}"}, .{ .large_programs = true }));
    // The `u16` limit of a program counter is still a limit.
    try testing.expectError(error.PatternTooLarge, Regex.compileOptions(testing.allocator, "\\w{100000}", .{ .syntax = .rust, .large_programs = true }));
}

test "large_programs: an allocation that fails is error.OutOfMemory at compile, scan and Matcher, never a panic" {
    const pat = "a{1000}b{1000}c{1000}d{1000}e{1000}";
    const text = strRepeat("a", 1000) ++ strRepeat("b", 1000) ++ strRepeat("c", 1000) ++ strRepeat("d", 1000) ++ strRepeat("e", 1000);
    var compile_failed: usize = 0;
    var index: usize = 0;
    while (true) : (index += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = index });
        var re = Regex.compileOptions(fa.allocator(), pat, .{ .large_programs = true }) catch |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            compile_failed += 1;
            continue;
        };
        re.deinit(fa.allocator());
        break;
    }
    try testing.expect(compile_failed > 0);
    var re = try Regex.compileOptions(testing.allocator, pat, .{ .large_programs = true });
    defer re.deinit(testing.allocator);
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.OutOfMemory, re.isMatchAlloc(fa.allocator(), text));
    try testing.expectError(error.OutOfMemory, re.fullMatchAlloc(fa.allocator(), text));
    try testing.expectError(error.OutOfMemory, re.shortestMatchAlloc(fa.allocator(), text));
    var r: std.Io.Reader = .fixed(text);
    try testing.expectError(error.OutOfMemory, re.isMatchReaderAlloc(fa.allocator(), &r));
    try testing.expectError(error.OutOfMemory, Matcher.init(fa.allocator(), &re));
    try testing.expectError(error.OutOfMemory, re.find(fa.allocator(), text));
    try testing.expectError(error.OutOfMemory, re.replaceAll(fa.allocator(), text, "x"));
}

test "bytes mode through a reader: same spans and groups as the slice, for every buffer size" {
    const gpa = testing.allocator;
    const patterns = [_][]const u8{
        "a",           "\\bfoo\\b",     "(?-u:\\xff)+",  "\u{00e9}+",
        "(?-u:.)",     "\\B",           "\\w+\\s",       "x$",
        "^abc",        "(a|ab)(c|bcd)", "[^a]b",         "(?-u:[\\x80-\\xff])\\w",
        "\\b{start}f", "o\\b{end}",     "(\\w+) (\\w+)", "",
    };
    const inputs = [_][]const u8{
        "xxfoo yy", "\xff\xff", "\u{00e9} \u{00e9}",                "abcd",
        "a\x80b",   "ab\xc3",   "\u{65e5}\u{672c}\u{8a9e} foo bar", "x",
        "",         "abcbcd",   "foo\xffbar",                       "\xf0\x9f\x98\x80 smile x",
    };
    for (patterns) |pat| {
        var re = Regex.compileOptions(gpa, pat, .{ .syntax = .rust, .utf8 = false }) catch continue;
        defer re.deinit(gpa);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        var want: [4]?Span = undefined;
        var got: [4]?Span = undefined;
        const ng = @min(want.len, re.groupCount() + 1);
        for (inputs) |input| {
            @memset(&want, null);
            const found = m.captures(input, 0, want[0..ng]);
            for ([_]usize{ 0, 1, 2, 3, 4, 9 }) |bl| {
                var rbuf: [9]u8 = undefined;
                var tr: std.testing.Reader = .init(rbuf[0..bl], &.{.{ .buffer = input }});
                tr.artificial_limit = .limited(1);
                try testing.expectEqual(found, try re.isMatchReader(&tr.interface));
                var tr2: std.testing.Reader = .init(rbuf[0..bl], &.{.{ .buffer = input }});
                tr2.artificial_limit = .limited(1);
                const span = try m.findReader(&tr2.interface);
                try testing.expectEqual(found, span != null);
                if (span) |sp| {
                    try testing.expectEqual(want[0].?.start, sp.start);
                    try testing.expectEqual(want[0].?.end, sp.end);
                }
                var tr3: std.testing.Reader = .init(rbuf[0..bl], &.{.{ .buffer = input }});
                tr3.artificial_limit = .limited(1);
                @memset(&got, null);
                try testing.expectEqual(found, try m.capturesReader(&tr3.interface, got[0..ng]));
                if (found) for (want[0..ng], got[0..ng]) |w, g| {
                    try testing.expectEqual(w == null, g == null);
                    if (w) |ws| {
                        try testing.expectEqual(ws.start, g.?.start);
                        try testing.expectEqual(ws.end, g.?.end);
                    }
                };
            }
        }
    }
}

test "ByteAutomaton accepts exactly the keys fullMatch does, byte by byte" {
    const gpa = testing.allocator;
    const patterns = [_][]const u8{
        "abc",         "a+b",    "(a|ab)(c|bcd)", "[a-c]*x",  "\\d+",   "^a.c$",
        "(?i)straße",
        "\\x{e9}+",    ".",
        "é+",
        "a{2,3}",      "(?s).",  "\\pL+\\d?",     "",         "^$",     "(ab)*c?",
        "[^a]b",       "\\z",    "\\A\\w+\\z",    "x(?:y|)z", "(?i)k+",
        "日本語",
        "\\p{Greek}+", "a|b|cd",
    };
    const keys = [_][]const u8{
        "",         "a",                "abc",        "abbcd", "abcd", "aabx", "x",       "12",
        "5a",       "a\nc",
        "é",
        "éé",
        "\xffa",    "\xe9",             "e\xcc\x81",
        "日本語",
        "日本",
        "日",
        "aaa",      "aa",               "ababc",      "ab",    "bb",   "KKk",  "STRASSE",
        "straße",
        "Straße",
        "αβγ",
        "Σ9",
        "\xe6\x97", "\xf0\x9f\x98\x80", "xz",         "xyz",   "c",    "cd",   "b",       "\xc3",
        "\xc3\xa9", "\xc3\xa9\xc3",     "a\xc3\xa9c",
    };
    for (patterns) |pat| {
        var re = Regex.compile(gpa, pat) catch continue;
        defer re.deinit(gpa);
        const au = ByteAutomaton.init(&re) catch continue;
        for (keys) |key| {
            var s = au.start();
            var alive = true;
            for (key) |b| {
                s = au.accept(s, b);
                if (!au.canMatch(s)) alive = false;
                // canMatch false means no continuation can match: so the key cannot.
                if (!alive) try testing.expect(!re.fullMatch(key));
            }
            try testing.expectEqual(re.fullMatch(key), au.isMatch(s));
        }
    }
}

test "ByteAutomaton refuses what a byte stepper cannot decide" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "\\bfoo");
    defer re.deinit(gpa);
    try testing.expectError(error.UnsupportedAssertion, ByteAutomaton.init(&re));
    var rm = try Regex.compile(gpa, "(?m)^a$");
    defer rm.deinit(gpa);
    try testing.expectError(error.UnsupportedAssertion, ByteAutomaton.init(&rm));
    var rb = try Regex.compileOptions(gpa, "a", .{ .syntax = .rust, .utf8 = false });
    defer rb.deinit(gpa);
    try testing.expectError(error.BytesMode, ByteAutomaton.init(&rb));
    var big = try Regex.compile(gpa, "a{70}b{70}");
    defer big.deinit(gpa);
    try testing.expectError(error.TooManyInstructions, ByteAutomaton.init(&big));
    // A dead state stays dead, and the start is always the same value.
    var ok = try Regex.compile(gpa, "ab");
    defer ok.deinit(gpa);
    const au = try ByteAutomaton.init(&ok);
    var d = au.accept(au.accept(au.start(), 'x'), 'a');
    try testing.expect(!au.canMatch(d));
    d = au.accept(d, 'b');
    try testing.expect(!au.isMatch(d));
    try testing.expectEqual(au.start(), au.start());
    try testing.expect(!au.willAlwaysMatch(au.start()));
}

test "bytes mode through a reader: a failing reader after the answer is settled does not matter" {
    const gpa = testing.allocator;
    var re = try Regex.compileOptions(gpa, "ab", .{ .syntax = .rust, .utf8 = false });
    defer re.deinit(gpa);
    var failing: std.Io.Reader = .failing;
    try testing.expectError(error.ReadFailed, re.isMatchReader(&failing));
}

test "no misuse panics: a short or long RegexSet out, a 1-byte reader buffer" {
    const gpa = testing.allocator;
    var buf: [8]u8 = undefined;

    var set = try RegexSet.compile(gpa, &.{ "a", "b", "c" }, .{});
    defer set.deinit(gpa);
    var short: [1]bool = undefined;
    try testing.expect(set.matches("xc", &short)); // pattern 2 matched, not reported
    try testing.expect(!short[0]);
    var long: [5]bool = @splat(true);
    try testing.expect(set.matches("ab", &long));
    try testing.expectEqualSlices(bool, &.{ true, true, false, false, false }, &long);
    var none: [0]bool = .{};
    try testing.expect(!set.matches("x", &none));

    // An unbuffered reader (no buffer at all).
    const Unbuffered = struct {
        src: []const u8,
        interface: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
        fn stream(io_r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("interface", io_r);
            if (self.src.len == 0) return error.EndOfStream;
            if (limit.toInt()) |l| if (l == 0) return 0;
            const n = try w.write(self.src[0..1]);
            self.src = self.src[n..];
            return n;
        }
    };
    var ure = try Regex.compile(gpa, "ž\\x{fffd}b");
    defer ure.deinit(gpa);
    var ur: Unbuffered = .{ .src = "xž\xc3b" };
    try testing.expect(try ure.isMatchReader(&ur.interface));
    var ur2: Unbuffered = .{ .src = "xž\xc3" };
    try testing.expect(!try ure.isMatchReader(&ur2.interface));

    // A reader buffer of one byte, multi-byte and invalid sequences.
    var re = try Regex.compile(gpa, "é\\x{fffd}b|ž");
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    for ([_]struct { []const u8, ?Span }{
        .{ "xé\xc3b", .{ .start = 1, .end = 5 } },
        .{ "\xe2\x82ž", .{ .start = 2, .end = 4 } },
        .{ "é\xc3", null },
    }) |c| {
        var tr: std.testing.Reader = .init(buf[0..1], &.{.{ .buffer = c[0] }});
        try testing.expectEqual(c[1], try m.findReader(&tr.interface));
        var tr2: std.testing.Reader = .init(buf[0..1], &.{.{ .buffer = c[0] }});
        try testing.expectEqual(c[1] != null, try re.isMatchReader(&tr2.interface));
    }
}

test "RegexSet: a joined range table past a u16 is refused, not wrapped" {
    // Fuzz: 160 × `\pL` summed the range offsets in a u16 — a
    // panic in safe builds, rune instructions reading the wrong ranges in
    // ReleaseFast.
    const pats: [160][]const u8 = @splat("\\pL");
    try testing.expectError(error.PatternTooLarge, RegexSet.compile(testing.allocator, &pats, .{}));
    var set = try RegexSet.compile(testing.allocator, pats[0..60], .{});
    defer set.deinit(testing.allocator);
    var out: [60]bool = undefined;
    try testing.expect(set.matches("1é", &out));
    try testing.expect(!set.isMatch("1 2"));
}

test "findAnchored / capturesAnchored: a match that starts at from, in every engine" {
    const gpa = testing.allocator;
    const Case = struct { []const u8, Options, []const u8, usize, ?Span };
    for ([_]Case{
        .{ "b+", .{}, "abbb", 0, null },
        .{ "b+", .{}, "abbb", 1, .{ .start = 1, .end = 4 } },
        .{ "b+", .{}, "abbb", 2, .{ .start = 2, .end = 4 } },
        .{ "b+|a", .{}, "xab", 0, null }, // `find` would report 1..2
        // The text before `from` stays in view: no word boundary inside "bb".
        .{ "\\bb", .{}, "abb", 2, null },
        .{ "\\bb", .{}, "a b", 2, .{ .start = 2, .end = 3 } },
        .{ "(?i)ab|a", .{ .longest = true }, "xAB", 1, .{ .start = 1, .end = 3 } },
        .{ "\\b{start}\\w+", .{ .syntax = .rust }, "é žluť", 3, .{ .start = 3, .end = 9 } },
        .{ "(?-u:\\xff)a", .{ .syntax = .rust, .utf8 = false }, "a\xffa\xffa", 1, .{ .start = 1, .end = 3 } },
        .{ "(?-u:\\xff)a", .{ .syntax = .rust, .utf8 = false }, "a\xffa\xffa", 2, null },
        .{ "a{1000}b{1000}|x", .{}, "yx", 1, .{ .start = 1, .end = 2 } }, // compiled on the heap
    }) |c| {
        var re = try Regex.compileOptions(gpa, c[0], c[1]);
        defer re.deinit(gpa);
        for ([_]bool{ false, true }) |pike| {
            var m = try Matcher.init(gpa, &re);
            defer m.deinit();
            m.pike_only = pike;
            m.dfa_eager = true;
            errdefer std.debug.print("/{s}/ from {d} pike {}\n", .{ c[0], c[3], pike });
            try testing.expectEqual(c[4], m.findAnchored(c[2], c[3]));
            var out: [2]?Span = undefined;
            try testing.expectEqual(c[4] != null, m.capturesAnchored(c[2], c[3], &out));
            if (c[4]) |want| try testing.expectEqual(want, out[0].?);
            // The anchor is for the call only.
            try testing.expectEqual(re.isMatch(c[2]), m.find(c[2], 0) != null);
        }
    }
    // A one-pass program: `capturesAnchored` runs the one-pass engine at `from`.
    var op = try Regex.compile(gpa, "([a-z]+)-([0-9]+)");
    defer op.deinit(gpa);
    var m = try Matcher.init(gpa, &op);
    defer m.deinit();
    m.dfa_eager = true;
    var g: [3]?Span = undefined;
    try testing.expect(m.capturesAnchored("ab-12 cd-34", 1, &g));
    try testing.expectEqual(Span{ .start = 1, .end = 5 }, g[0].?);
    try testing.expect(m.capturesAnchored("ab-12 cd-34", 6, &g));
    try testing.expectEqual(Span{ .start = 9, .end = 11 }, g[2].?);
    try testing.expect(!m.capturesAnchored("ab-12 cd-34", 5, &g));
}

test "Rust nest height counts a concatenation; bytes-mode classes reach raw bytes" {
    // Mutation: both survived the oracle replays.
    const gpa = testing.allocator;
    const open = strRepeat("(?:", 250);
    const close = strRepeat(")", 250);
    var one = try Regex.compileOptions(gpa, open ++ "a" ++ close, .{ .syntax = .rust });
    one.deinit(gpa);
    try testing.expectError(error.NestingDepth, Regex.compileOptions(gpa, open ++ "ab" ++ close, .{ .syntax = .rust }));

    var hi = try Regex.compileOptions(gpa, "(?-u)[\\x80-\\xff]{2}", .{ .syntax = .rust, .utf8 = false });
    defer hi.deinit(gpa);
    try testing.expect(hi.fullMatch("\xff\x80"));
    try testing.expect(hi.fullMatch("é")); // its two bytes, not the code point
    try testing.expect(!hi.fullMatch("\xffa"));

    // `(?-u)`: CRLF mode keeps `\r` out of a byte `.`; `(?i)` folds ASCII
    // letters only (no Kelvin sign for `k`).
    var dot = try Regex.compileOptions(gpa, "(?R-u:.)", .{ .syntax = .rust, .utf8 = false });
    defer dot.deinit(gpa);
    try testing.expect(dot.fullMatch("\xff"));
    try testing.expect(!dot.fullMatch("\r"));
    var k = try Regex.compileOptions(gpa, "(?i-u)k", .{ .syntax = .rust });
    defer k.deinit(gpa);
    try testing.expect(k.fullMatch("K"));
    try testing.expect(!k.fullMatch("\u{212a}"));
}

test "Rust class set operations under (?i) fold both sides first" {
    // Fuzz: the folded left side was left unsorted, and the
    // symmetric difference came out as the union.
    const Case = struct { []const u8, []const u8, []const u8 };
    for ([_]Case{
        .{ "(?i)[a-c~~b-d]", "aAdD", "bBcC" },
        .{ "(?i)[a-c&&b-d]", "bBcC", "aAdD" },
        .{ "(?i)[a-c--b]", "aAcC", "bBdD" },
        .{ "(?i)[[:alpha:]--[a-c]]", "dDzZ\u{212a}", "aAcC1" },
    }) |c| {
        var re = try Regex.compileOptions(testing.allocator, c[0], .{ .syntax = .rust });
        defer re.deinit(testing.allocator);
        var it = std.unicode.Utf8View.initUnchecked(c[1]).iterator();
        while (it.nextCodepointSlice()) |s| try testing.expect(re.fullMatch(s));
        it = std.unicode.Utf8View.initUnchecked(c[2]).iterator();
        while (it.nextCodepointSlice()) |s| try testing.expect(!re.fullMatch(s));
    }
}

test "find from inside a code point: a Unicode assertion sees the text, in every engine" {
    // Fuzz: the Pike VM took the U+FFFD it read for the byte at
    // 1 as the code point before 2; the backtracker reads `é` there.
    var re = try Regex.compileOptions(testing.allocator, "a|.\\b", .{ .syntax = .rust });
    defer re.deinit(testing.allocator);
    for ([_]bool{ false, true }) |pike| {
        var m = try Matcher.init(testing.allocator, &re);
        defer m.deinit();
        m.pike_only = pike;
        try testing.expectEqual(@as(?Span, .{ .start = 2, .end = 4 }), m.find("éé", 1));
        try testing.expectEqual(@as(?Span, .{ .start = 3, .end = 4 }), m.find("éé", 3));
        try testing.expectEqual(@as(?Span, .{ .start = 4, .end = 6 }), m.find("ééé", 1));
    }
}

test "deep nesting compiles (or is refused) on a 512 KiB thread stack" {
    const Run = struct {
        fn go(out: *[2]?anyerror) void {
            const deep = strRepeat("(?:", max_depth - 1) ++ "a*" ++ strRepeat(")", max_depth - 1);
            const deeper = strRepeat("(?:", max_depth + 1) ++ "a" ++ strRepeat(")", max_depth + 1);
            var b = std.heap.page_allocator.create(Builder) catch unreachable;
            defer std.heap.page_allocator.destroy(b);
            out[0] = if (b.compile(deep)) |_| null else |e| e;
            out[1] = if (b.compile(deeper)) |_| null else |e| e;
        }
    };
    var out: [2]?anyerror = .{ null, null };
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const t = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, Run.go, .{&out});
    t.join();
    try testing.expectEqual(@as(?anyerror, null), out[0]);
    try testing.expectEqual(@as(?anyerror, error.NestingDepth), out[1]);
}

test "POSIX stacked repetitions (a{1}{1}…, a**…, a??…) compile or are refused on a 512 KiB thread stack" {
    // POSIX lets a repetition repeat a repetition, and such a chain adds no
    // group depth: the tree is as deep as the node table allows, and the
    // recursive compiler follows it.
    const Run = struct {
        fn go(out: *[3]?anyerror) void {
            const counted = "a" ++ strRepeat("{1}", 2000);
            const star = "a" ++ strRepeat("*", 2000);
            const quest = "a" ++ strRepeat("?", 2000);
            var b = std.heap.page_allocator.create(Builder) catch unreachable;
            defer std.heap.page_allocator.destroy(b);
            out[0] = if (b.compileSyntax(counted, .posix)) |_| null else |e| e;
            out[1] = if (b.compileSyntax(star, .posix)) |_| null else |e| e;
            out[2] = if (b.compileSyntax(quest, .posix)) |_| null else |e| e;
        }
    };
    var out: [3]?anyerror = .{ null, null, null };
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const t = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, Run.go, .{&out});
    t.join();
    for (out) |e| try testing.expectEqual(@as(?anyerror, error.NestingDepth), e);
    // A few stacked repetitions stay valid.
    var ok = try Regex.compilePosix(testing.allocator, "a" ++ strRepeat("{1}", 60));
    ok.deinit(testing.allocator);
}

test "nested counted repetitions multiply, as Go limits them — no compile-time blow-up" {
    try testing.expectError(error.InvalidRepeatSize, Regex.compile(testing.allocator, "(?:(?:(?:a{0}){1000}){1000}){1000}"));
    try testing.expectError(error.InvalidRepeatSize, Regex.compile(testing.allocator, "(?:a{2}|b{600}){2}"));
    var ok = try Regex.compile(testing.allocator, "(?:(?:a{0}){100}){10}");
    ok.deinit(testing.allocator);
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

// ── tests: mutation audit (private paths and the probe hook) ──

test "mutation audit A: decode reads DEL as itself, refuses the overlong C1 lead, takes C2..DF pairs" {
    try testing.expectEqual(Decoded{ .cp = 0x7f, .w = 1 }, decode("\x7f", 0));
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, decode("\xc1\x81", 0));
    try testing.expectEqual(Decoded{ .cp = 0x80, .w = 2 }, decode("\xc2\x80", 0));
    try testing.expectEqual(Decoded{ .cp = 0x7ff, .w = 2 }, decode("\xdf\xbf", 0));
    try testing.expectEqual(Decoded{ .cp = 0xe9, .w = 2 }, decode("a\xc3\xa9", 1));
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, decode("\xc2", 0));
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, decode("\xc2a", 0));
    try testing.expectEqual(Decoded{ .cp = null, .w = 0 }, decode("a", 1));
}

test "mutation audit A: decodeBefore refuses what decode refuses, DEL is itself" {
    try testing.expectEqual(Decoded{ .cp = 0x7f, .w = 1 }, decodeBefore("a\x7f", 2));
    // A lead that is no lead of a pair: C0 after C3, the overlong C1 81, E0 A0 cut short.
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, decodeBefore("\xc3\xc0", 2));
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, decodeBefore("\xc1\x81", 2));
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, decodeBefore("\xe0\xa0", 2));
    // Valid sequences of every width end where they should.
    try testing.expectEqual(Decoded{ .cp = 0xe9, .w = 2 }, decodeBefore("\xc3\xa9", 2));
    try testing.expectEqual(Decoded{ .cp = 0x80, .w = 2 }, decodeBefore("\xc2\x80", 2));
    try testing.expectEqual(Decoded{ .cp = 0x7ff, .w = 2 }, decodeBefore("\xdf\xbf", 2));
    try testing.expectEqual(Decoded{ .cp = 0x20ac, .w = 3 }, decodeBefore("\xe2\x82\xac", 3));
    try testing.expectEqual(Decoded{ .cp = 0x1f600, .w = 4 }, decodeBefore("x\xf0\x9f\x98\x80", 5));
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, decodeBefore("\x80", 1));
}

test "mutation audit A: seqEnd goes over at most three continuation bytes" {
    try testing.expectEqual(@as(usize, 4), seqEnd("a\x80\x80\x80\x80\x80", 1));
    try testing.expectEqual(@as(usize, 2), seqEnd("a\x80b", 1));
    try testing.expectEqual(@as(usize, 0), seqEnd("a\x80", 0));
    try testing.expectEqual(@as(usize, 2), seqEnd("a\x80", 1));
    try testing.expectEqual(@as(usize, 1), seqEnd("a", 1));
}

test "mutation audit A: runeBefore: a lone continuation byte is U+FFFD, DEL and ASCII are themselves" {
    try testing.expectEqual(@as(?u21, null), runeBefore("", 0));
    try testing.expectEqual(@as(?u21, 0xfffd), runeBefore("\x80", 1));
    try testing.expectEqual(@as(?u21, 0x7f), runeBefore("\x7f", 1));
    try testing.expectEqual(@as(?u21, 'a'), runeBefore("xa", 2));
    try testing.expectEqual(@as(?u21, 0xe9), runeBefore("\xc3\xa9", 2));
}

test "mutation audit A: bytesBefore: at most three continuation bytes back, ASCII shadow only for a byte past ASCII" {
    try testing.expectEqual(@as(?u21, null), bytesBefore("", 0));
    try testing.expectEqual(@as(?u21, 'a'), bytesBefore("a", 1));
    // Four continuation bytes after a valid four-byte sequence: the walk stops
    // three back, on a continuation byte (an invalid byte), not on the lead.
    try testing.expectEqual(@as(?u21, invalid), bytesBefore("\xf0\x90\x80\x80\x80", 5));
    // U+0080 (a code point below 0x81, ending in a byte >= 0x80) is itself.
    try testing.expectEqual(@as(?u21, 0x80), bytesBefore("\xc2\x80", 2));
    // DEL before a continuation byte: ASCII seen as shadow; DEL alone: DEL.
    try testing.expectEqual(@as(?u21, ascii_shadow + 0x7f), bytesBefore("\x7f\x80", 2));
    try testing.expectEqual(@as(?u21, 0x7f), bytesBefore("\x7f", 1));
    // `σ\x80` reads σ; a lone continuation byte is invalid.
    try testing.expectEqual(@as(?u21, 0x3c3), bytesBefore("\xcf\x83\x80", 3));
    try testing.expectEqual(@as(?u21, invalid), bytesBefore("\x80", 1));
}

test "mutation audit A: isUnicodeWord over ASCII, the ASCII shadow and the table" {
    try testing.expect(!isUnicodeWord(null));
    var c: u21 = 0;
    while (c < 0x300) : (c += 1) {
        const want = if (c < 0x80) isWord(c) else syntax.isPerlWord(c);
        try testing.expectEqual(want, isUnicodeWord(c));
    }
    try testing.expect(isUnicodeWord(ascii_shadow + 'a'));
    try testing.expect(isUnicodeWord(ascii_shadow + '_'));
    try testing.expect(!isUnicodeWord(ascii_shadow + '-'));
    try testing.expect(!isUnicodeWord(ascii_shadow));
    try testing.expect(!isUnicodeWord(ascii_shadow + 0x7f));
    try testing.expect(!isUnicodeWord(ascii_shadow + 0x80));
    try testing.expect(!isUnicodeWord(invalid));
    try testing.expect(isUnicodeWord(0x3c3));
}

test "mutation audit A: ReaderText.read: DEL, a lone continuation byte, end" {
    var r: std.Io.Reader = .fixed("\x7f\x80");
    var t: ReaderText = .{ .r = &r };
    try testing.expectEqual(Decoded{ .cp = 0x7f, .w = 1 }, t.read());
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, t.read());
    try testing.expectEqual(Decoded{ .cp = null, .w = 0 }, t.read());
}

test "mutation audit A: ReaderText.read peeks an invalid tail from a buffer of 4, takes it byte by byte below" {
    const text = "\xe2\x82A";
    // Buffer of 4: peeked; the tail stays in the reader, nothing is held.
    var buf4: [4]u8 = undefined;
    var tr4: std.testing.Reader = .init(&buf4, &.{.{ .buffer = text }});
    var t4: ReaderText = .{ .r = &tr4.interface };
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, t4.read());
    try testing.expectEqual(@as(u8, 0), t4.held_n);
    try testing.expectEqual(@as(u8, 0x82), try tr4.interface.takeByte());
    // Buffer of 3: taken, then the tail goes back into `held`.
    var buf3: [3]u8 = undefined;
    var tr3: std.testing.Reader = .init(&buf3, &.{.{ .buffer = text }});
    var t3: ReaderText = .{ .r = &tr3.interface };
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, t3.read());
    try testing.expectEqual(@as(u8, 2), t3.held_n);
    try testing.expectEqualSlices(u8, "\x82A", t3.held[0..2]);
    // The held bytes read next: 0x82 (invalid), then `A`.
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, t3.read());
    try testing.expectEqual(Decoded{ .cp = 'A', .w = 1 }, t3.read());
    // A valid sequence is the same either way.
    var buf4b: [4]u8 = undefined;
    var tv: std.testing.Reader = .init(&buf4b, &.{.{ .buffer = "\xe2\x82\xac" }});
    var t5: ReaderText = .{ .r = &tv.interface };
    try testing.expectEqual(Decoded{ .cp = 0x20ac, .w = 3 }, t5.read());
}

test "mutation audit A: ReaderText records a failure of the reader (peeked tail, unbuffered)" {
    // A reader that yields its bytes, then fails.
    const Half = struct {
        r: std.Io.Reader,
        left: []const u8,
        fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const self: *@This() = @fieldParentPtr("r", r);
            if (self.left.len == 0) return error.ReadFailed;
            const n = limit.minInt(self.left.len);
            try w.writeAll(self.left[0..n]);
            self.left = self.left[n..];
            return n;
        }
    };
    // `\xe2` then a failure while its tail is peeked.
    var buf: [8]u8 = undefined;
    var h: Half = .{ .r = .{ .vtable = &.{ .stream = Half.stream }, .buffer = &buf, .seek = 0, .end = 0 }, .left = "\xe2" };
    var t: ReaderText = .{ .r = &h.r };
    try testing.expectEqual(Decoded{ .cp = 0xfffd, .w = 1 }, t.read());
    try testing.expect(t.failed);

    // An unbuffered reader that fails at once.
    const Fail = struct {
        interface: std.Io.Reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
        fn stream(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
            return error.ReadFailed;
        }
    };
    var f: Fail = .{};
    var tu: ReaderText = .{ .r = &f.interface };
    try testing.expectEqual(Decoded{ .cp = null, .w = 0 }, tu.read());
    try testing.expect(tu.failed);
}

test "mutation audit A (hook): decode's ASCII and two-byte fast paths are taken" {
    probe_counts = .initFill(0);
    _ = decode("abc", 1);
    try testing.expectEqual(@as(usize, 1), probe_counts.get(.dec_ascii));
    // C2 80 (lead C2, even continuation), DF BF (lead DF, odd continuation),
    // each ending exactly at the end of the input, and one with text after.
    probe_counts = .initFill(0);
    _ = decode("\xc2\x80", 0);
    _ = decode("\xdf\xbf", 0);
    _ = decode("\xc3\xa9z", 0);
    try testing.expectEqual(@as(usize, 3), probe_counts.get(.dec_two));
    // Not on the fast path: C1 (overlong), a lone lead, a lead before a non-continuation.
    probe_counts = .initFill(0);
    _ = decode("\xc1\x81", 0);
    _ = decode("\xc2", 0);
    _ = decode("\xc2a", 0);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.dec_two));
}

test "mutation audit A (hook): decodeBefore's two-byte fast path is taken for C2..DF leads" {
    probe_counts = .initFill(0);
    _ = decodeBefore("\xc2\x80", 2); // i == 2, lead C2, continuation 80
    _ = decodeBefore("\xdf\xbf", 2); // lead DF, continuation BF (odd, 0xbf mask)
    _ = decodeBefore("x\xc3\xa9", 3);
    try testing.expectEqual(@as(usize, 3), probe_counts.get(.before_two));
    probe_counts = .initFill(0);
    _ = decodeBefore("\xc1\x81", 2);
    _ = decodeBefore("\xe0\xa0", 2);
    _ = decodeBefore("\xc3\xc0", 2);
    _ = decodeBefore("a", 1);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.before_two));
}

test "mutation audit A (hook): runeBefore answers ASCII (DEL included) without the wide path" {
    probe_counts = .initFill(0);
    _ = runeBefore("a", 1);
    _ = runeBefore("\x7f", 1);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.rune_wide));
    _ = runeBefore("\x80", 1);
    _ = runeBefore("\xc3\xa9", 2);
    try testing.expectEqual(@as(usize, 2), probe_counts.get(.rune_wide));
}

test "mutation audit A (hook): ReaderText.read answers ASCII without the decode path" {
    var r: std.Io.Reader = .fixed("ab\x7f");
    var t: ReaderText = .{ .r = &r };
    probe_counts = .initFill(0);
    _ = t.read();
    _ = t.read();
    _ = t.read();
    try testing.expectEqual(@as(usize, 3), probe_counts.get(.reader_ascii));
}

fn dirtyOf(comptime T: type) T {
    var t: T = undefined;
    @memset(std.mem.asBytes(&t), 0xff);
    return t;
}

test "mutation B: dfaClosure says whether the match is among the instructions it reaches" {
    var re = try Regex.compile(testing.allocator, "ab");
    defer re.deinit(testing.allocator);
    var matched: bool = true;
    _ = re.dfaClosure(.{ 1, 0 }, null, null, &matched);
    try testing.expect(!matched);
    var e = try Regex.compile(testing.allocator, "a*");
    defer e.deinit(testing.allocator);
    matched = false;
    _ = e.dfaClosure(.{ 1, 0 }, null, null, &matched);
    try testing.expect(matched);
}

test "mutation B: setLoop and RegexSet.runLoop clear every word of the scratch they use (a dirty one)" {
    const gpa = testing.allocator;
    var k: usize = 1;
    while (k <= 140) : (k += 1) {
        const pat = try gpa.alloc(u8, k);
        defer gpa.free(pat);
        @memset(pat, 'a');
        var re = try Regex.compile(gpa, pat);
        defer re.deinit(gpa);
        var stack: [2 * max_insts]u16 = undefined;

        var a = dirtyOf(StateSet);
        var b = dirtyOf(StateSet);
        var t: SliceText = .{ .input = pat };
        try testing.expectEqual(@as(?usize, k), re.setLoop(&t, false, &a, &b, &stack));

        var set = try RegexSet.compile(gpa, &[_][]const u8{pat}, .{});
        defer set.deinit(gpa);
        var view = set.view();
        var found: usize = 0;
        var c = dirtyOf(StateSet);
        var d = dirtyOf(StateSet);
        try testing.expect(set.runLoop(&view, pat, null, &found, &c, &d, &stack));
    }
}

test "mutation B: Prefilter.next searches a two-byte literal as a literal, and falls back to the first-byte set" {
    var re = try Regex.compile(testing.allocator, "ab");
    defer re.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 2), re.prefilter.lit_len);
    // The literal is at 1; the one-byte set {a} would stop at 0.
    try testing.expectEqual(@as(?usize, 1), re.prefilter.next("aab", 0));

    var set: [4]u64 = .{ 0, 0, 0, 0 };
    const b: u8 = 'b';
    set[b >> 6] |= @as(u64, 1) << @truncate(b);
    const pf: Prefilter = .{ .first = set };
    try testing.expectEqual(@as(?usize, 2), pf.next("aab", 0));
    try testing.expectEqual(@as(?usize, null), pf.next("aab", 3));
    try testing.expectEqual(@as(?usize, null), pf.next("aaa", 0));
}

test "mutation B: findLiteral takes a 64-byte block while a whole one remains, and a 32-byte block likewise" {
    var buf: [193]u8 = undefined;
    @memset(&buf, 'x');
    // last = 1: the 64-byte loop runs while i + 65 <= 193: i = 0, 64, 128.
    probe_counts = .initFill(0);
    try testing.expectEqual(@as(?usize, null), findLiteral(&buf, 0, "ab"));
    try testing.expectEqual(@as(usize, 3), probe_counts.get(.fl_block64));
    // 33 bytes: no 64-byte block, one 32-byte block (0 + 1 + 32 <= 33).
    probe_counts = .initFill(0);
    try testing.expectEqual(@as(?usize, null), findLiteral(buf[0..33], 0, "ab"));
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.fl_block64));
    try testing.expectEqual(@as(usize, 1), probe_counts.get(.fl_block32));
    // And the answers are right at every offset of a text of 130 bytes.
    var text: [130]u8 = undefined;
    for (0..text.len - 1) |at| {
        @memset(&text, 'x');
        text[at] = 'a';
        text[at + 1] = 'b';
        try testing.expectEqual(@as(?usize, at), findLiteral(&text, 0, "ab"));
        try testing.expectEqual(@as(?usize, null), findLiteral(&text, at + 1, "ab"));
    }
}

test "mutation B: OnePass.run reports where the reading stopped" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "(a)(b)");
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.dfa_eager = true;
    var out: [3]?Span = undefined;
    try testing.expect(m.captures("ab", 0, &out));
    const op = m.onepass.?;
    var reach: usize = 12345;
    try testing.expect(op.run(&re, "abz", 0, m.tmp, m.best, &reach));
    try testing.expectEqual(@as(usize, 2), reach);
    reach = 777;
    try testing.expect(!op.run(&re, "ax", 0, m.tmp, m.best, &reach));
    try testing.expectEqual(@as(usize, 1), reach);
}

test "mutation B: a start not read off the forward pass is not counted as tracked, and is found by the backward DFA" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "[a-f][0-9](x)");
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.dfa_eager = true;
    _ = m.makeDfa();
    m.dfa.?.track = false;
    var out: [2]?Span = undefined;
    try testing.expect(m.captures("!!c5xZ", 0, &out));
    try testing.expectEqual(Span{ .start = 2, .end = 5 }, out[0].?);
    try testing.expectEqual(Span{ .start = 4, .end = 5 }, out[1].?);
    try testing.expectEqual(@as(usize, 0), m.dfa.?.tracked);
    try testing.expect(m.dfa.?.rev.keys.items.len > 0);
}

test "mutation B: the set VM skips where no match can start, stops where no thread can, starts threads only where it may" {
    const gpa = testing.allocator;
    // Unanchored: the prefilter jumps over a text without a candidate.
    var re = try Regex.compile(gpa, "[ab]x");
    defer re.deinit(gpa);
    const z = try gpa.alloc(u8, 1000);
    defer gpa.free(z);
    @memset(z, 'z');
    probe_counts = .initFill(0);
    try testing.expectEqual(@as(?usize, null), re.shortestMatch(z));
    try testing.expect(probe_counts.get(.set_step) <= 2);

    // Anchored: when the thread died past the start, nothing more is read,
    // and no thread is started past it.
    var an = try Regex.compile(gpa, "^[ab]x");
    defer an.deinit(gpa);
    const t = try gpa.alloc(u8, 1002);
    defer gpa.free(t);
    @memset(t, 'b');
    t[0] = 'a';
    t[1] = 'z';
    probe_counts = .initFill(0);
    try testing.expectEqual(@as(?usize, null), an.shortestMatch(t));
    try testing.expect(probe_counts.get(.set_step) <= 3);
    try testing.expectEqual(@as(usize, 1), probe_counts.get(.set_start));

    // Full match: no thread left ends the run (a program past the DFA).
    const long = try gpa.alloc(u8, 150);
    defer gpa.free(long);
    @memset(long, 'a');
    var lr = try Regex.compile(gpa, long);
    defer lr.deinit(gpa);
    try testing.expect(lr.insts.len > Dfa.max_insts);
    const text = try gpa.alloc(u8, 1001);
    defer gpa.free(text);
    @memset(text, 'x');
    text[0] = 'b';
    probe_counts = .initFill(0);
    try testing.expect(!lr.fullMatch(text));
    try testing.expect(probe_counts.get(.set_step) <= 3);
}

test "mutation B: the byte-mode set VM stops a full match when no thread is left" {
    const gpa = testing.allocator;
    var rb = try Regex.compileOptions(gpa, "abc", .{ .syntax = .rust, .utf8 = false });
    defer rb.deinit(gpa);
    const text = try gpa.alloc(u8, 1001);
    defer gpa.free(text);
    @memset(text, 'y');
    text[0] = 'x';
    probe_counts = .initFill(0);
    try testing.expect(rb.runSetBytesEnd(text, true) == null); // the set VM itself
    try testing.expect(probe_counts.get(.bytes_step) <= 3);
    // And the byte DFA `fullMatch` runs.
    probe_counts = .initFill(0);
    try testing.expect(!rb.fullMatch(text));
    try testing.expect(probe_counts.get(.dfa_step) <= 3);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.bytes_step));
}

/// `(A)(x*)Z` read from `from`: a first candidate of `spent` bytes that fails
/// (A, spent - 1 x, Y), then a match. With the candidate loop's budget
/// (twice the text moved past, plus 256) kept, the second candidate is
/// tried and the forward DFA never runs; exceeded, the DFA finds the match
/// (`want_dfa`). `OnePass.run` runs twice either way.
fn budgetCase(spent: usize, from: usize, want_dfa: bool) !void {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "(A)(x*)Z");
    defer re.deinit(gpa);
    const text = try gpa.alloc(u8, from + spent + 4);
    defer gpa.free(text);
    @memset(text[0..from], 'q');
    text[from] = 'A';
    @memset(text[from + 1 ..][0 .. spent - 1], 'x');
    text[from + spent] = 'Y';
    @memcpy(text[from + spent + 1 ..], "AxZ");
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.dfa_eager = true;
    var out: [3]?Span = undefined;
    probe_counts = .initFill(0);
    try testing.expect(m.captures(text, from, &out));
    try testing.expectEqual(Span{ .start = from + spent + 1, .end = text.len }, out[0].?);
    try testing.expectEqual(Span{ .start = from + spent + 2, .end = from + spent + 3 }, out[2].?);
    try testing.expectEqual(@as(usize, 2), probe_counts.get(.op_run));
    try testing.expectEqual(want_dfa, probe_counts.get(.fwd_step) != 0);
}

test "mutation B: the one-pass engine's candidate loop spends at most 2 * (text moved past) + 256" {
    try budgetCase(258, 0, false); // 258 <= 2 * 1 + 256: another candidate
    try budgetCase(259, 0, true); // 259 >  258: the DFA
    try budgetCase(259, 10, true); // the budget counts from `from`, not past it
    try budgetCase(258, 10, false); // and the spent bytes are reach - p, not reach + p
}

test "mutation B: the one-pass loop takes plain steps in its fast loop and ASCII steps from the table" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "\\x7f*(y)");
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.dfa_eager = true;
    var text: [51]u8 = undefined;
    @memset(text[0..50], 0x7f);
    text[50] = 'y';
    var out: [2]?Span = undefined;
    probe_counts = .initFill(0);
    try testing.expect(m.capturesAnchored(&text, 0, &out));
    try testing.expectEqual(Span{ .start = 0, .end = 51 }, out[0].?);
    try testing.expectEqual(Span{ .start = 50, .end = 51 }, out[1].?);
    try testing.expect(probe_counts.get(.op_fast) >= 40);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.op_wide));
}

test "mutation B: the backtracker's start loop stops for an anchored program, moves its window past a skip, keeps it otherwise" {
    const gpa = testing.allocator;
    // An anchored program: one try, not one per candidate.
    var an = try Regex.compile(gpa, "^[ab]x");
    defer an.deinit(gpa);
    const az = try gpa.alloc(u8, 1000);
    defer gpa.free(az);
    for (az, 0..) |*c, i| c.* = if (i % 2 == 0) 'a' else 'z';
    var m = try Matcher.init(gpa, &an);
    defer m.deinit();
    probe_counts = .initFill(0);
    try testing.expect(m.find(az, 0) == null);
    try testing.expect(probe_counts.get(.bt_at) <= 2);

    // A skip past everything visited moves the window.
    var ab = try Regex.compile(gpa, "ab");
    defer ab.deinit(gpa);
    var m2 = try Matcher.init(gpa, &ab);
    defer m2.deinit();
    probe_counts = .initFill(0);
    const hit = m2.find("xxxxab", 0);
    try testing.expectEqual(Span{ .start = 4, .end = 6 }, hit.?);
    try testing.expect(probe_counts.get(.bt_rebase) >= 1);

    // Consecutive starts move it once: the first start past the window's
    // furthest position (a start at it keeps the window).
    var bc = try Regex.compile(gpa, "[ab]c");
    defer bc.deinit(gpa);
    var m3 = try Matcher.init(gpa, &bc);
    defer m3.deinit();
    probe_counts = .initFill(0);
    const hit3 = m3.find("aaaaaaac", 0);
    try testing.expectEqual(Span{ .start = 6, .end = 8 }, hit3.?);
    try testing.expectEqual(@as(usize, 1), probe_counts.get(.bt_rebase));
}

test "mutation B: a match far past the backtracker's window is found by moving the window, not by the Pike VM" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "(a)b");
    defer re.deinit(gpa);
    const text = try gpa.alloc(u8, 300_000);
    defer gpa.free(text);
    @memset(text, 'x');
    text[299_990] = 'a';
    text[299_991] = 'b';
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.onepass_off = true;
    var out: [2]?Span = undefined;
    probe_counts = .initFill(0);
    try testing.expect(m.captures(text, 0, &out));
    try testing.expectEqual(Span{ .start = 299_990, .end = 299_992 }, out[0].?);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.pike_step));
}

test "mutation B: the Pike VMs stop reading where no thread can start or be alive" {
    const gpa = testing.allocator;
    // Bytes mode: a match found, the rest not read; an anchored search over
    // a text that does not start with the match.
    var rb = try Regex.compileOptions(gpa, "a", .{ .syntax = .rust, .utf8 = false });
    defer rb.deinit(gpa);
    var mb = try Matcher.init(gpa, &rb);
    defer mb.deinit();
    mb.pike_only = true;
    const az = try gpa.alloc(u8, 1001);
    defer gpa.free(az);
    @memset(az, 'z');
    az[0] = 'a';
    probe_counts = .initFill(0);
    try testing.expectEqual(Span{ .start = 0, .end = 1 }, mb.find(az, 0).?);
    try testing.expect(probe_counts.get(.pike_bytes_step) <= 5);
    az[0] = 'z';
    probe_counts = .initFill(0);
    try testing.expect(mb.findAnchored(az, 0) == null);
    try testing.expect(probe_counts.get(.pike_bytes_step) <= 3);

    // Text mode: an anchored search, and an anchored program, over a text of
    // candidates ("xa" ...) that the prefilter would keep jumping to.
    const xa = try gpa.alloc(u8, 1000);
    defer gpa.free(xa);
    for (xa, 0..) |*c, i| c.* = if (i % 2 == 0) 'x' else 'a';
    var rt = try Regex.compile(gpa, "a");
    defer rt.deinit(gpa);
    var mt = try Matcher.init(gpa, &rt);
    defer mt.deinit();
    mt.pike_only = true;
    probe_counts = .initFill(0);
    try testing.expect(mt.findAnchored(xa, 0) == null);
    try testing.expect(probe_counts.get(.pike_step) <= 4);
    var ra = try Regex.compile(gpa, "^a");
    defer ra.deinit(gpa);
    var ma = try Matcher.init(gpa, &ra);
    defer ma.deinit();
    ma.pike_only = true;
    probe_counts = .initFill(0);
    try testing.expect(ma.find(xa, 0) == null);
    try testing.expect(probe_counts.get(.pike_step) <= 4);
}

test "delta 2026-12-26: the required literal is looked for only where it saves work" {
    const gpa = testing.allocator;
    const q: []const u8 = &@as([200]u8, @splat('q'));
    var re = try Regex.compile(gpa, "[a-q]{3}x");
    defer re.deinit(gpa);
    // Shorter than `need_from`: left to the engines.
    probe_counts = .initFill(0);
    try testing.expect(!re.isMatch(q[0..63]));
    try testing.expectEqual(0, probe_counts.get(.need_scan));
    try testing.expect(!re.isMatch(q[0..64]));
    try testing.expectEqual(1, probe_counts.get(.need_scan));

    var rb = try Regex.compileOptions(gpa, "[a-q]{3}x", .{ .syntax = .rust, .utf8 = false });
    defer rb.deinit(gpa);
    probe_counts = .initFill(0);
    try testing.expect(!rb.isMatch(q));
    try testing.expectEqual(1, probe_counts.get(.need_scan));

    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    var groups: [1]?Span = undefined;
    probe_counts = .initFill(0);
    try testing.expect(!m.captures(q, 0, &groups));
    try testing.expectEqual(1, probe_counts.get(.need_scan));
    // An anchored search is over where its threads are: no scan of the text.
    probe_counts = .initFill(0);
    try testing.expectEqual(null, m.findAnchored(q, 0));
    try testing.expectEqual(0, probe_counts.get(.need_scan));
    // The Pike VM alone stays the reference the prefilters are compared with.
    m.pike_only = true;
    probe_counts = .initFill(0);
    try testing.expectEqual(null, m.find(q, 0));
    try testing.expectEqual(0, probe_counts.get(.need_scan));
}

test "delta 2026-12-26: the bytes Pike VM jumps to the next start, and only where one may start" {
    const gpa = testing.allocator;
    var re = try Regex.compileOptions(gpa, "a", .{ .syntax = .rust, .utf8 = false });
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.pike_only = true;
    var za: [1001]u8 = @splat('z');
    za[1000] = 'a';
    probe_counts = .initFill(0);
    try testing.expectEqual(Span{ .start = 1000, .end = 1001 }, m.find(&za, 0).?);
    try testing.expect(probe_counts.get(.pike_bytes_step) <= 5);
    // Anchored, and a match of the whole text: a later start is of no use.
    probe_counts = .initFill(0);
    try testing.expectEqual(null, m.findAnchored(&za, 0));
    try testing.expectEqual(0, probe_counts.get(.pike_bytes_skip));
    try testing.expect(probe_counts.get(.pike_bytes_step) <= 3);
    probe_counts = .initFill(0);
    try testing.expect(!m.runOnBytes(&za, 0, true));
    try testing.expectEqual(0, probe_counts.get(.pike_bytes_skip));
    try testing.expect(probe_counts.get(.pike_bytes_step) <= 3);
}

test "mutation B: the Pike VMs' full-match mode takes a match only at the end of the text" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "a+");
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    var t1: SliceText = .{ .input = "aaa" };
    try testing.expect(m.runOn(&t1, 0, true));
    var t2: SliceText = .{ .input = "aab" };
    try testing.expect(!m.runOn(&t2, 0, true));

    var rb = try Regex.compileOptions(gpa, "a+", .{ .syntax = .rust, .utf8 = false });
    defer rb.deinit(gpa);
    var mb = try Matcher.init(gpa, &rb);
    defer mb.deinit();
    try testing.expect(mb.runOnBytes("aaa", 0, true));
    try testing.expect(!mb.runOnBytes("aab", 0, true));
}

// The golden work table. The lazy DFAs' caches,
// table limits, give-up heuristics and prefilter skips never change an
// answer, so the answers alone cannot pin them: each row is a case's answers
// (digest) and every `Probe` count, over `isMatch`, `fullMatch`,
// `shortestMatch`, `isMatchReader` and a find-all on three `Matcher`s
// (default, `dfa_eager`, `dfa_eager` with `dfa_small`). A deliberate change
// to the engines' work changes rows: set `golden_print`, run the module's
// tests, and paste the printed table after checking the answers held
// (the other tests).
const golden_print = false;

const GoldenCase = struct { p: []const u8, t: u8, o: Options = .{} };

const golden_cases = [_]GoldenCase{
    .{ .p = "\\w+", .t = 0 },                                                     .{ .p = "\\w+", .t = 1 },
    .{ .p = "\\w+", .t = 2 },                                                     .{ .p = "[0-9]+", .t = 0 },
    .{ .p = "[0-9]+", .t = 1 },                                                   .{ .p = "[0-9]+", .t = 4 },
    .{ .p = "hello|world|foo|bar|baz", .t = 0 },                                  .{ .p = "hello|world|foo|bar|baz", .t = 2 },
    .{ .p = "quick\\w*", .t = 0 },                                                .{ .p = "z\\d*", .t = 0 },
    .{ .p = "z\\d*", .t = 1 },                                                    .{ .p = "\\bfo\\w*\\b", .t = 0 },
    .{ .p = "\\b\\w\\w\\b", .t = 1 },                                             .{ .p = "(?m)^\\w+ \\w+$", .t = 0 },
    .{ .p = "[ab]*a[ab]{6}", .t = 3 },                                            .{ .p = "(a|b)*a(a|b){6}$", .t = 3 },
    .{ .p = "[a-z]+\\n$", .t = 0 },                                               .{ .p = "o[gx] \\d+\\n$", .t = 0 },
    .{ .p = "zzz$", .t = 0 },                                                     .{ .p = "^the", .t = 0 },
    .{ .p = "\\Aquick", .t = 0 },
    .{ .p = "\\p{Han}+|😀", .t = 2 },
    .{ .p = "[^a]+", .t = 2 },
    .{ .p = "(?i)PŘÍLIŠ|ódy", .t = 1 },
    .{ .p = ".", .t = 2 },                                                        .{ .p = "a*", .t = 3 },
    .{ .p = "[a-f][0-9]", .t = 0 },                                               .{ .p = "\\w+\\s\\w+", .t = 1 },
    .{ .p = ".*fox", .t = 0 },                                                    .{ .p = "(?:ab|a)+b", .t = 3 },
    .{ .p = "ž+", .t = 4 },
    .{ .p = "\\d+ž", .t = 4 },
    .{ .p = "(?-u:\\xff)+|b", .t = 2, .o = .{ .syntax = .rust, .utf8 = false } }, .{ .p = "\\b{start}\\w", .t = 0, .o = .{ .syntax = .rust } },
    .{ .p = "[ab]{3}$", .t = 3 },                                                 .{ .p = "\\x{10FFFD}|y", .t = 2 },
    .{ .p = "[a-z]+$", .t = 0 },                                                  .{ .p = "x[ab]*$", .t = 3 },
    .{ .p = "q[^q]*$", .t = 2 },
};

fn goldenText(buf: []u8, which: u8) []const u8 {
    var n: usize = 0;
    const unit: []const u8 = switch (which) {
        0 => "the quick brown fox 123 jumps over the lazy dog 4567 foo bar baz a1 b22 f3\n",
        1 => "Příliš žluťoučký kůň úpěl ďábelské ódy 42 a čeština 7, žžž ěé\n",
        2 => "日本語 text 😀 x\u{10FFFD}y \x7f\xff\x80 ab12 hello 中文 \xe2\x82 baz \xf0\x9f\x98 end ",
        4 => "1žžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžžž22é3é4žžž5 ",
        else => "",
    };
    if (which == 3) {
        var prng: std.Random.DefaultPrng = .init(0x676f6c64);
        const rng = prng.random();
        while (n < 1500) : (n += 1) buf[n] = "aab"[rng.uintLessThan(usize, 3)];
        return buf[0..n];
    }
    while (n + unit.len <= 1200) : (n += unit.len) @memcpy(buf[n..][0..unit.len], unit);
    return buf[0..n];
}

fn goldenFindAll(m: *Matcher, input: []const u8, h: *std.hash.Wyhash) void {
    var from: usize = 0;
    while (from <= input.len) {
        const sp = m.find(input, from) orelse break;
        h.update(std.mem.asBytes(&[2]u64{ sp.start, sp.end }));
        from = if (sp.end > sp.start) sp.end else sp.end + 1;
    }
    h.update("|");
    if (m.dfa) |d| {
        const fields = [_]u64{ d.flushes, d.states.items.len, d.rev.len(), d.tracked, d.joins, @bitCast(@as(i64, d.scan_score)), @intFromBool(d.track) };
        h.update(std.mem.asBytes(&fields));
    }
}

fn goldenRow(gpa: std.mem.Allocator, case: GoldenCase) ![1 + std.EnumArray(Probe, usize).len]u64 {
    var buf: [1600]u8 = undefined;
    const input = goldenText(&buf, case.t);
    var re = try Regex.compileOptions(gpa, case.p, case.o);
    defer re.deinit(gpa);
    probe_counts = .initFill(0);
    var h: std.hash.Wyhash = .init(0);
    const flags = [_]bool{ re.isMatch(input), re.fullMatch(input), re.isMatch(input[0 .. input.len / 2]) };
    h.update(std.mem.asBytes(&flags));
    const short: u64 = re.shortestMatch(input) orelse std.math.maxInt(u64);
    h.update(std.mem.asBytes(&short));
    if (!re.bytes) {
        var r: std.Io.Reader = .fixed(input);
        const found = try re.isMatchReader(&r);
        h.update(std.mem.asBytes(&found));
    }
    for (0..3) |config| {
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = config != 0;
        m.dfa_small = config == 2;
        goldenFindAll(&m, input, &h);
        // Again on the same `Matcher`: the second pass reads the caches.
        goldenFindAll(&m, input, &h);
    }
    var row: [1 + std.EnumArray(Probe, usize).len]u64 = undefined;
    row[0] = h.final();
    for (probe_counts.values, row[1..]) |v, *x| x.* = v;
    return row;
}

const golden_want = [_][1 + std.EnumArray(Probe, usize).len]u64{
    .{ 15164632721457695747, 2, 8, 5, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 132, 1632, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 4, 144, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 10048191757018527131, 2, 6, 3, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 96, 0, 404, 1260, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 2, 88, 326, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 16040365197490733272, 2, 5, 2, 0, 0, 0, 0, 8, 8, 0, 0, 0, 0, 0, 0, 96, 1371, 96, 756, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 5, 77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 12384312014502880017, 2, 5, 2, 0, 0, 0, 0, 24, 24, 0, 0, 0, 0, 0, 0, 0, 0, 120, 480, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 24, 129, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 15115527827644834550, 2, 5, 2, 0, 0, 0, 0, 43, 43, 0, 0, 0, 0, 0, 0, 174, 0, 27, 168, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 28, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 8638340579144201148, 2, 6, 3, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 192, 0, 39, 360, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1, 28, 21, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 17510967732706982897, 2, 9, 6, 0, 0, 0, 0, 61, 61, 0, 0, 0, 0, 0, 0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 288, 3, 0, 0, 0, 0, 59, 47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 1697275548591039429, 2, 13, 10, 0, 0, 0, 0, 36, 36, 0, 0, 0, 0, 0, 0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 216, 3, 0, 0, 0, 0, 23, 53, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 6803076195450018575, 2, 13, 10, 0, 0, 0, 0, 16, 16, 0, 0, 0, 0, 0, 0, 0, 0, 18, 0, 0, 0, 0, 0, 0, 0, 189, 6, 96, 3, 0, 0, 0, 0, 12, 43, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 7308186787397403972, 2, 5, 2, 0, 0, 0, 0, 45, 45, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 3, 0, 0, 0, 0, 45, 18, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 12216273954606837675, 2, 1, 0, 0, 0, 0, 0, 869, 869, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 560, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 16661322863164733733, 2, 9, 6, 0, 0, 0, 0, 24, 24, 0, 0, 0, 0, 0, 0, 0, 0, 15, 0, 0, 0, 0, 0, 0, 0, 189, 0, 192, 3, 0, 0, 0, 0, 22, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 189 },
    .{ 8957657828776279370, 4, 12, 9, 0, 0, 0, 0, 11, 11, 0, 0, 0, 0, 0, 0, 96, 0, 557, 420, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 4, 99, 480, 3, 3, 0, 0, 0, 0, 0, 0, 0 },
    .{ 3698356145194735362, 1226, 96, 95, 0, 0, 0, 0, 2161, 2161, 0, 0, 0, 0, 0, 0, 0, 0, 135, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1200, 2151, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 },
    .{ 10115942991274251655, 2, 1264, 1262, 34, 0, 0, 0, 16, 16, 0, 0, 0, 0, 0, 0, 0, 0, 3222, 0, 0, 4, 217, 0, 0, 0, 0, 0, 6, 3, 0, 0, 0, 0, 10, 4502, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 },
    .{ 15643903801131319530, 0, 1248, 1248, 34, 0, 0, 0, 3002, 3002, 0, 0, 0, 0, 0, 6, 0, 0, 7690, 0, 0, 12, 439, 0, 0, 0, 0, 0, 6, 3, 0, 0, 0, 0, 1500, 11937, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 },
    .{ 16512095191518823459, 0, 4, 3, 0, 4, 0, 4, 2193, 2193, 0, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1200, 2117, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7 },
    .{ 16692255664732926537, 0, 1, 0, 0, 6, 0, 6, 1441, 1441, 0, 0, 0, 0, 0, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 3, 0, 0, 0, 0, 1200, 517, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 12216273954606837675, 0, 1, 0, 0, 0, 0, 0, 1201, 1201, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 126, 7, 0, 3, 0, 0, 0, 0, 1200, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 9928401522073452516, 0, 12, 9, 0, 0, 0, 0, 8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 3, 0, 0, 0, 0, 6, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 8817487514071533497, 0, 3, 0, 0, 0, 0, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 3, 0, 0, 0, 0, 3, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 255220893118731787, 2, 8, 5, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 96, 1296, 78, 324, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1, 55, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 9535395973114509801, 0, 18, 15, 0, 0, 0, 0, 4, 4, 0, 15, 24, 0, 6, 0, 0, 1482, 87, 216, 6, 6, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1, 100, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 7977390198355055948, 2, 21, 18, 0, 0, 0, 0, 14, 14, 0, 0, 0, 0, 0, 0, 0, 0, 330, 0, 0, 0, 33, 0, 0, 0, 0, 0, 168, 3, 0, 0, 0, 0, 5, 229, 136, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 6979640180260109447, 0, 6, 3, 0, 0, 0, 0, 4, 4, 0, 0, 3, 0, 6, 0, 0, 2430, 144, 4746, 6, 6, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 432, 0, 1, 96, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 9195713229761359493, 0, 5, 2, 0, 0, 0, 0, 2, 2, 0, 0, 6, 0, 6, 0, 0, 0, 24, 0, 4944, 3, 3, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 3, 31, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 18108727944704394641, 24, 29, 26, 0, 0, 0, 0, 95, 95, 0, 0, 0, 0, 0, 0, 0, 0, 132, 288, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 70, 215, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 5569908290217341108, 20, 54, 51, 0, 0, 0, 0, 72, 72, 0, 0, 36, 0, 12, 0, 96, 0, 349, 0, 168, 6, 4, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 28, 271, 194, 30, 24, 0, 0, 0, 0, 0, 0, 0 },
    .{ 1304118577475789381, 0, 76, 73, 0, 0, 0, 0, 40, 40, 0, 0, 0, 0, 0, 0, 0, 0, 216, 96, 0, 3, 0, 0, 0, 0, 189, 0, 0, 3, 0, 0, 0, 0, 22, 332, 0, 0, 0, 0, 0, 0, 0, 0, 0, 99 },
    .{ 2510107502798244048, 2, 14, 11, 0, 0, 0, 0, 14, 14, 0, 0, 0, 0, 0, 0, 0, 0, 21, 0, 0, 3, 0, 0, 0, 0, 0, 0, 678, 3, 0, 0, 0, 0, 9, 49, 0, 0, 0, 0, 0, 0, 0, 0, 0, 633 },
    .{ 12771596290932658175, 2, 5, 2, 0, 0, 0, 0, 5, 5, 0, 0, 0, 0, 0, 0, 0, 0, 12, 0, 0, 0, 0, 0, 0, 0, 141, 0, 144, 3, 0, 0, 0, 0, 1, 7, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 12524798475987748091, 2, 9, 6, 0, 0, 0, 0, 6, 6, 0, 0, 0, 0, 0, 0, 144, 0, 30, 144, 0, 3, 0, 0, 0, 0, 147, 0, 0, 3, 0, 0, 0, 0, 1, 25, 20, 0, 0, 0, 0, 0, 0, 0, 0, 147 },
    .{ 16695608249434358507, 0, 7, 0, 0, 0, 0, 0, 0, 0, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 36, 0, 0, 0, 2, 0, 15, 324, 0, 0, 0 },
    .{ 7222689674609703483, 2, 6, 3, 0, 0, 0, 0, 4, 4, 0, 0, 0, 0, 0, 0, 0, 0, 150, 1632, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 4, 160, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 16025140877391608600, 0, 4, 3, 0, 6, 0, 8, 3002, 3002, 0, 0, 12, 0, 12, 6, 0, 0, 84, 0, 6, 6, 3, 0, 0, 0, 0, 0, 774, 3, 0, 0, 0, 0, 1500, 3087, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 17791598714729744375, 2, 5, 2, 0, 0, 0, 0, 16, 16, 0, 0, 0, 0, 0, 0, 114, 105, 18, 216, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 11, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 16512095191518823459, 0, 4, 3, 0, 0, 0, 0, 2193, 2193, 0, 0, 0, 0, 0, 0, 0, 0, 129, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1200, 2117, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 12216273954606837675, 0, 1, 0, 0, 6, 0, 6, 1501, 1501, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 1500, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 },
    .{ 12216273954606837675, 0, 1, 0, 0, 418, 0, 12, 865, 865, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 612, 702, 0, 0, 378, 0, 0, 0, 0, 0, 0, 0 },
};

test "golden work table: the engines' caches, limits and skips do the work they did" {
    const gpa = testing.allocator;
    const print = golden_print or golden_want.len != golden_cases.len;
    var h: std.hash.Wyhash = .init(0);
    if (print) std.debug.print("GOLDEN-BEGIN\n", .{});
    for (golden_cases, 0..) |case, i| {
        const row = try goldenRow(gpa, case);
        h.update(std.mem.asBytes(&row));
        if (print) {
            std.debug.print("    .{any},\n", .{row});
            continue;
        }
        const want = golden_want[i];
        if (!std.mem.eql(u64, &row, &want)) {
            std.debug.print("golden row {d} (/{s}/, text {d}):\n", .{ i, case.p, case.t });
            for (row, want, 0..) |got, w, j| if (got != w) {
                const what = if (j == 0) "answers" else @tagName(@as(Probe, @fromBackingInt(@intCast(j - 1))));
                std.debug.print("  {s}: {d}, want {d}\n", .{ what, got, w });
            };
            return error.TestUnexpectedResult;
        }
    }
    // golden-check
    if (print) std.debug.print("GOLDEN-END {x}\n", .{h.final()});
}

test "mutation M: a pattern error comes back before any heap scratch, and from the full Builder before the large one" {
    // Fits the stack Builder: no allocation at all before the error.
    var none = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    try testing.expectError(error.MissingParen, Regex.compile(none.allocator(), "(a"));
    // Past the stack Builder's nodes, an error at the end: the heap
    // `Builder` reports it; the large one is never made.
    var buf: [301]u8 = undefined;
    @memset(buf[0..300], 'a');
    buf[300] = '(';
    var one = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 1 });
    try testing.expectError(error.MissingParen, Regex.compile(one.allocator(), &buf));
}

fn mutationCompileNamed(gpa: std.mem.Allocator) !void {
    var re = try Regex.compile(gpa, "(?P<first>a)(?P<second>b)(c)");
    re.deinit(gpa);
}

test "mutation M: compile frees every table on any allocation failure" {
    try std.testing.checkAllAllocationFailures(testing.allocator, mutationCompileNamed, .{});
}

test "mutation M: deinit of a comptime Regex frees nothing" {
    var re = comptime comptimeCompile("a+b");
    try testing.expect(!re.owned);
    re.deinit(testing.allocator);
}

/// A pattern `prefix ++ "a{500}b{n}"` compiled with `opts` whose program is
/// exactly `want` instructions long, or null.
fn mutationExactProgram(gpa: std.mem.Allocator, buf: []u8, prefix: []const u8, suffix: []const u8, want: usize, opts: Options) !?Regex {
    for (0..700) |n| {
        const pat = try std.fmt.bufPrint(buf, "{s}a{{500}}b{{{d}}}{s}", .{ prefix, n, suffix });
        var re = Regex.compileOptions(gpa, pat, opts) catch |e| switch (e) {
            error.PatternTooLarge => continue,
            else => return e,
        };
        if (re.insts.len == want) return re;
        re.deinit(gpa);
    }
    return null;
}

test "mutation M: a program of exactly max_insts compiles in bytes mode and keeps its prefilter" {
    const gpa = testing.allocator;
    var buf: [64]u8 = undefined;
    var bytes = (try mutationExactProgram(gpa, &buf, "", "", max_insts, .{ .syntax = .rust, .utf8 = false })) orelse
        return error.TestUnexpectedResult;
    bytes.deinit(gpa);
    var plain = (try mutationExactProgram(gpa, &buf, "zq", "", max_insts, .{})) orelse return error.TestUnexpectedResult;
    defer plain.deinit(gpa);
    try testing.expect(plain.prefilter.first != null);
}

test "mutation M: Teddy is built for a plain program only" {
    const gpa = testing.allocator;
    var small = try Regex.compile(gpa, "foo\\w|bar\\w|baz\\w");
    defer small.deinit(gpa);
    try testing.expect(small.prefilter.teddy != null);
    var big = try Regex.compile(gpa, "foo\\w{600}|bar\\w{600}|baz\\w{600}");
    defer big.deinit(gpa);
    try testing.expect(big.insts.len > max_insts);
    try testing.expect(big.prefilter.teddy == null);
    var bytes = try Regex.compileOptions(gpa, "foo\\w|bar\\w|baz\\w", .{ .syntax = .rust, .utf8 = false });
    defer bytes.deinit(gpa);
    try testing.expect(bytes.prefilter.teddy == null);
}

test "mutation M: the lazy DFAs take a program of exactly Dfa.max_insts" {
    const gpa = testing.allocator;
    var found_fwd = false;
    var found_rev = false;
    var buf: [32]u8 = undefined;
    for (100..140) |n| {
        for ([_][]const u8{ "", "$" }) |suffix| {
            const pat = try std.fmt.bufPrint(&buf, "xa{{{d}}}{s}", .{ n, suffix });
            var re = try Regex.compile(gpa, pat);
            defer re.deinit(gpa);
            if (re.insts.len != Dfa.max_insts) continue;
            // Long enough for the tail check of `$`: the reverse DFA reads it.
            const text: [200]u8 = @splat('a');
            probe_counts = .initFill(0);
            // Forwards: a full match (no prefilter skip); backwards: `isMatch`.
            if (suffix.len == 0) try testing.expect(!re.fullMatch("xaaa")) else try testing.expect(!re.isMatch(&text));
            if (suffix.len == 0) {
                try testing.expect(probe_counts.get(.dfa_step) > 0);
                found_fwd = true;
            } else {
                try testing.expect(probe_counts.get(.rev_step) > 0);
                found_rev = true;
            }
        }
    }
    try testing.expect(found_fwd and found_rev);
}

// Every error site of the three grammars: which
// error a bad pattern reports, under each syntax, is part of the API (the
// error names are public). The table pins it for a spread of bad and
// borderline patterns; set `errtab_print` to regenerate after a deliberate
// change.
const errtab_print = false;

const errtab_patterns = [_][]const u8{
    "(",
    ")",
    "[",
    "[a",
    "[z-a]",
    "a**",
    "*",
    "+a",
    "a{2,1}",
    "a{1001}",
    "a{100001}",
    "\\",
    "a\\",
    "\\p",
    "\\p{",
    "\\p{Foo}",
    "\\pX",
    "\\p{L",
    "\\P{^L}",
    "[[:foo:]]",
    "[[:alpha:]",
    "[[:alpha",
    "[[:^alpha:]]",
    "(?P<",
    "(?P<>a)",
    "(?P<a>x)(?P<a>y)",
    "(?P<a",
    "(?P<a>",
    "(?P<1a>a)",
    "(?P<n\xc3\xa9>a)",
    "(?<a>x)",
    "(?<",
    "(?<a",
    "(?'a'x)",
    "(?i",
    "(?z)",
    "(?i-)",
    "(?-)",
    "(?i-i)",
    "(?--i)",
    "(?ii)",
    "(?:",
    "(?:a",
    "a|*",
    "(*)",
    "()",
    "(|)",
    "\\8",
    "\\0",
    "\\x",
    "\\x{",
    "\\x{}",
    "\\x{110000}",
    "\\x{D800}",
    "\\xZ",
    "\\xA",
    "\\u12",
    "\\u12345",
    "\\U0011FFFF",
    "\\U0010FFFF",
    "\\x{FFFFFFFFF}",
    "\\b{foo}",
    "\\b{start",
    "\\b{start}",
    "\\b{end-half}",
    "\\b{verylongnameoverbuf}",
    "\\b{",
    "[\\d-z]",
    "[a-\\d]",
    "[a&&]",
    "[a&&b]",
    "[a--b]",
    "[a~~b]",
    "[a-&&b]",
    "[]",
    "[]a]",
    "[^]",
    "[^]a]",
    "x{2}{3}",
    "x**",
    "x*?*",
    "(?x) a #c",
    "\\Q..\\E",
    "\\Z",
    "\\C",
    "\\z",
    "\\A",
    "\\<",
    "\\>",
    "\\e",
    "\\a\\f\\t\\n\\r\\v",
    "\\y",
    "\\_",
    "\\-",
    "\\ ",
    "[\\p{L}--\\pN]",
    "[[a]",
    "[a[b]]",
    "[a-]",
    "[-a]",
    "[a-b-c]",
    "\\d{2,}",
    "\xff",
    "a\xc3",
    "[\xff]",
    "[\xc3]",
    "{",
    "a{",
    "a{1",
    "a{1,",
    "a{,2}",
    "a{ 1 }",
    "a{1,2",
    "(?s-u:.)",
    "(?-u:\\xff)",
    "(?-u)\\xff",
    "(?-u)[\\xff]",
    "(?u)\\w",
    "(?R)",
    "(?U)a+",
    "(?m)^$",
    "\\pL\\p{Greek}\\p{^Greek}",
    "\\p{Script=Greek}",
    "\\p{sc:greek}",
    "\\p{gc=Lu}",
    "\\p{Is Greek}",
    "\\p{ Lu }",
    "[[:word:]]",
    "[\\w&&\\d]",
    "[a-z--aeiou]",
    "[[:^digit:]&&\\x00-\\x7f]",
    "(?i)\\x{17F}",
    "x{0}",
    "x{1000}",
    "((((((((((a))))))))))",
    "a{2}{2}{2}",
    "(?flags)",
    "(?<=a)",
    "(?=a)",
    "(?!a)",
    "(?#c)",
    "\\k<a>",
    "\\g1",
    "\\N{SPACE}",
    "[\\b]",
    "[\\B]",
    "\\B{x}",
    "\\Pl",
    "\\p{Lu",
    "\\p{}",
};

fn errtabName(gpa: std.mem.Allocator, pattern: []const u8, syn: Syntax) []const u8 {
    var re = Regex.compileOptions(gpa, pattern, .{ .syntax = syn }) catch |e| return @errorName(e);
    re.deinit(gpa);
    return "ok";
}

const errtab_want = [_][3][]const u8{
    .{ "MissingParen", "MissingParen", "MissingParen" },
    .{ "UnexpectedParen", "UnexpectedParen", "UnexpectedParen" },
    .{ "MissingBracket", "MissingBracket", "MissingBracket" },
    .{ "MissingBracket", "MissingBracket", "MissingBracket" },
    .{ "InvalidCharRange", "InvalidCharRange", "InvalidCharRange" },
    .{ "InvalidNestedRepeat", "ok", "ok" },
    .{ "MissingRepeatArgument", "MissingRepeatArgument", "MissingRepeatArgument" },
    .{ "MissingRepeatArgument", "MissingRepeatArgument", "MissingRepeatArgument" },
    .{ "InvalidRepeatSize", "InvalidRepeatSize", "InvalidRepeatSize" },
    .{ "InvalidRepeatSize", "InvalidRepeatSize", "ok" },
    .{ "InvalidRepeatSize", "InvalidRepeatSize", "InvalidRepeatSize" },
    .{ "TrailingBackslash", "TrailingBackslash", "TrailingBackslash" },
    .{ "TrailingBackslash", "TrailingBackslash", "TrailingBackslash" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "ok", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "InvalidCharClass", "InvalidCharClass", "ok" },
    .{ "MissingBracket", "MissingBracket", "MissingBracket" },
    .{ "MissingBracket", "MissingBracket", "MissingBracket" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidNamedCapture", "MissingRepeatArgument", "InvalidNamedCapture" },
    .{ "InvalidNamedCapture", "MissingRepeatArgument", "InvalidNamedCapture" },
    .{ "ok", "MissingRepeatArgument", "InvalidNamedCapture" },
    .{ "InvalidNamedCapture", "MissingRepeatArgument", "InvalidNamedCapture" },
    .{ "MissingParen", "MissingRepeatArgument", "MissingParen" },
    .{ "ok", "MissingRepeatArgument", "InvalidNamedCapture" },
    .{ "InvalidNamedCapture", "MissingRepeatArgument", "ok" },
    .{ "ok", "MissingRepeatArgument", "ok" },
    .{ "InvalidNamedCapture", "MissingRepeatArgument", "InvalidNamedCapture" },
    .{ "InvalidNamedCapture", "MissingRepeatArgument", "InvalidNamedCapture" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "MissingParen", "MissingRepeatArgument", "MissingParen" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "ok", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "ok", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "MissingParen", "MissingRepeatArgument", "MissingParen" },
    .{ "MissingParen", "MissingRepeatArgument", "MissingParen" },
    .{ "MissingRepeatArgument", "MissingRepeatArgument", "MissingRepeatArgument" },
    .{ "MissingRepeatArgument", "MissingRepeatArgument", "MissingRepeatArgument" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "ok", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "ok", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "ok" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "ok" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "ok", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "InvalidEscape", "InvalidCharRange" },
    .{ "InvalidCharRange", "InvalidEscape", "InvalidCharRange" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidCharRange", "InvalidCharRange", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidCharRange", "InvalidCharRange", "InvalidCharRange" },
    .{ "MissingBracket", "MissingBracket", "MissingBracket" },
    .{ "ok", "ok", "ok" },
    .{ "MissingBracket", "MissingBracket", "MissingBracket" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidNestedRepeat", "ok", "ok" },
    .{ "InvalidNestedRepeat", "ok", "ok" },
    .{ "InvalidNestedRepeat", "ok", "ok" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "ok" },
    .{ "ok", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidCharRange", "InvalidEscape", "ok" },
    .{ "ok", "ok", "MissingBracket" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "InvalidCharRange", "ok" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "InvalidUtf8", "InvalidUtf8", "InvalidUtf8" },
    .{ "InvalidUtf8", "InvalidUtf8", "InvalidUtf8" },
    .{ "InvalidUtf8", "InvalidUtf8", "InvalidUtf8" },
    .{ "InvalidUtf8", "InvalidUtf8", "InvalidUtf8" },
    .{ "ok", "ok", "MissingRepeatArgument" },
    .{ "ok", "ok", "InvalidRepeatSize" },
    .{ "ok", "ok", "InvalidRepeatSize" },
    .{ "ok", "ok", "InvalidRepeatSize" },
    .{ "ok", "ok", "InvalidRepeatSize" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "InvalidRepeatSize" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidUtf8" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidUtf8" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidUtf8" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidUtf8" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "ok" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "ok" },
    .{ "ok", "MissingRepeatArgument", "ok" },
    .{ "ok", "MissingRepeatArgument", "ok" },
    .{ "ok", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "ok" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "ok" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "ok" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "ok" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "ok", "InvalidCharRange", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "MissingRepeatArgument", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "ok", "ok", "ok" },
    .{ "InvalidNestedRepeat", "ok", "ok" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidNamedCapture", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidPerlOp", "MissingRepeatArgument", "InvalidPerlOp" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "InvalidEscape", "InvalidEscape", "InvalidEscape" },
    .{ "ok", "InvalidEscape", "InvalidRepeatSize" },
    .{ "ok", "InvalidEscape", "ok" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "InvalidUnicodeClass" },
    .{ "InvalidUnicodeClass", "InvalidEscape", "InvalidUnicodeClass" },
};

/// Whether this is a `-Dregex-unicode=go` build (what `-Dprofile=small` selects).
const go_unicode = @import("zl_options").regex_unicode == .go;

/// A `-Dregex-unicode=go` build (also `-Dprofile=small`) has no table for a Rust-only property and cannot tell
/// one from an unknown name: the Rust grammar's `\p{...}` then fails with `UnicodeTableNotBuilt`, where the
/// full build compiles it (a real property) or says `InvalidUnicodeClass` (an unknown one).
fn goBuildRefusal(got: []const u8, want: []const u8, syn: Syntax) bool {
    if (!go_unicode or syn != .rust or !std.mem.eql(u8, got, "UnicodeTableNotBuilt")) return false;
    return std.mem.eql(u8, want, "ok") or std.mem.eql(u8, want, "InvalidUnicodeClass");
}

test "error table: each bad pattern reports the error it did, under each syntax" {
    const gpa = testing.allocator;
    const syns = [_]Syntax{ .perl, .posix, .rust };
    var h: std.hash.Wyhash = .init(0);
    if (errtab_print or errtab_want.len != errtab_patterns.len) std.debug.print("ERRTAB-BEGIN\n", .{});
    for (errtab_patterns, 0..) |p, i| {
        var got: [3][]const u8 = undefined;
        for (syns, &got) |s, *g| {
            g.* = errtabName(gpa, p, s);
            h.update(g.*);
            h.update("|");
        }
        if (errtab_print or errtab_want.len != errtab_patterns.len) {
            std.debug.print("    .{{ \"{s}\", \"{s}\", \"{s}\" }},\n", .{ got[0], got[1], got[2] });
            continue;
        }
        for (got, errtab_want[i], syns) |g, w, s| if (!std.mem.eql(u8, g, w) and !goBuildRefusal(g, w, s)) {
            std.debug.print("/{f}/ ({t}): {s}, want {s}\n", .{ std.zig.fmtString(p), s, g, w });
            return error.TestUnexpectedResult;
        };
    }
    // errtab-check
    if (errtab_print or errtab_want.len != errtab_patterns.len) std.debug.print("ERRTAB-END {x}\n", .{h.final()});
}

test "mutation M: runDfa caches a step on DEL and never indexes its ASCII table with 0x80" {
    var re = try Regex.compile(testing.allocator, "[^a]+");
    defer re.deinit(testing.allocator);
    const del: [8]u8 = @splat(0x7f);
    probe_counts = .initFill(0);
    try testing.expect(re.fullMatch(&del));
    try testing.expect(probe_counts.get(.dfa_step) <= 2);
    // A match found while stepping over an invalid byte 0x80.
    var ab = try Regex.compile(testing.allocator, "[ab]");
    defer ab.deinit(testing.allocator);
    try testing.expect(ab.isMatch("b\x80"));
    try testing.expect(ab.isMatch("\x80b\x80"));
}

test "mutation M: each Rust flag has its own bit (no false duplicate)" {
    const gpa = testing.allocator;
    for ([_][]const u8{ "(?Uu)a", "(?Rx)a", "(?imsUuRx)a", "(?i-mU)a", "(?u-R)a" }) |p| {
        var re = try Regex.compileOptions(gpa, p, .{ .syntax = .rust });
        re.deinit(gpa);
    }
    try testing.expectError(error.InvalidPerlOp, Regex.compileOptions(gpa, "(?UU)a", .{ .syntax = .rust }));
}

/// What a `\p{name=value}` the build has no table for answers (see `goBuildRefusal`).
const unknown_property: anyerror = if (go_unicode) error.UnicodeTableNotBuilt else error.InvalidUnicodeClass;

test "mutation M: error sites of the Go and Rust escapes, groups, classes and properties" {
    const gpa = testing.allocator;
    const cases = [_]struct { p: []const u8, s: Syntax, e: anyerror }{
        .{ .p = "\\x{1g}", .s = .perl, .e = error.InvalidEscape },
        .{ .p = "\\xg1", .s = .perl, .e = error.InvalidEscape },
        .{ .p = "\\x1g", .s = .perl, .e = error.InvalidEscape },
        .{ .p = "[\\Q]", .s = .perl, .e = error.InvalidEscape },
        .{ .p = "a{1,x}", .s = .rust, .e = error.InvalidRepeatSize },
        .{ .p = "(?", .s = .rust, .e = error.MissingParen },
        .{ .p = "(?)", .s = .rust, .e = error.MissingRepeatArgument },
        .{ .p = "\\\xc3\xa9", .s = .rust, .e = error.InvalidEscape },
        .{ .p = "\\x{1g}", .s = .rust, .e = error.InvalidEscape },
        .{ .p = "\\p\\", .s = .rust, .e = error.InvalidUnicodeClass },
        .{ .p = "(?-u)\\pL", .s = .rust, .e = error.InvalidUnicodeClass },
        .{ .p = "\\p{Foo=Bar}", .s = .rust, .e = unknown_property },
        .{ .p = "\\p{Script=Foo}", .s = .rust, .e = unknown_property },
        .{ .p = "[^", .s = .rust, .e = error.MissingBracket },
        .{ .p = "[-", .s = .rust, .e = error.MissingBracket },
        .{ .p = "(?-u)[^a]", .s = .rust, .e = error.InvalidUtf8 },
        .{ .p = "[a-", .s = .rust, .e = error.MissingBracket },
    };
    for (cases) |c| {
        errdefer std.debug.print("/{f}/ ({t})\n", .{ std.zig.fmtString(c.p), c.s });
        try testing.expectError(c.e, Regex.compileOptions(gpa, c.p, .{ .syntax = c.s }));
    }
}

test "mutation M: case folding walks a four-member orbit to its end" {
    // θ Θ ϑ ϴ: three rounds of fold images.
    for ([_][]const u8{ "(?i)θ", "(?i)ϴ" }) |p| {
        var re = try Regex.compile(testing.allocator, p);
        defer re.deinit(testing.allocator);
        for ([_][]const u8{ "θ", "Θ", "ϑ", "ϴ" }) |t| try testing.expect(re.fullMatch(t));
    }
    // The same through a class (`foldFrom` there, not the literal's fold),
    // in both grammars.
    for ([_]Syntax{ .perl, .rust }) |s| {
        for ([_][]const u8{ "(?i)[θ]", "(?i)[ϴ]", "(?i)[Θ]", "(?i)[ϑ]" }) |p| {
            var re = try Regex.compileOptions(testing.allocator, p, .{ .syntax = s });
            defer re.deinit(testing.allocator);
            for ([_][]const u8{ "θ", "Θ", "ϑ", "ϴ" }) |t| try testing.expect(re.fullMatch(t));
        }
    }
}

test "mutation M: \\v is U+000B in both grammars" {
    for ([_]Syntax{ .perl, .rust }) |s| {
        var re = try Regex.compileOptions(testing.allocator, "\\v", .{ .syntax = s });
        defer re.deinit(testing.allocator);
        try testing.expect(re.fullMatch("\x0b"));
        try testing.expect(!re.fullMatch("\x0c"));
    }
}

test "mutation M: Matcher.find past the end finds nothing" {
    const gpa = testing.allocator;
    var e = try Regex.compile(gpa, "");
    defer e.deinit(gpa);
    var m = try Matcher.init(gpa, &e);
    defer m.deinit();
    try testing.expect(m.find("abc", 4) == null);
    try testing.expect(m.find("abc", 9) == null);
}

test "mutation M: the VM lists' generation counter wraps without losing threads" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "(a|ab)(c|bcd)(d*)");
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.pike_only = true;
    for (&m.lists) |*l| l.gen = std.math.maxInt(u32);
    try testing.expectEqual(Span{ .start = 0, .end = 4 }, m.find("abcd", 0).?);
}

test "mutation M: expand after $$, a bad name byte, a cut sequence, a short groups slice and two-digit groups" {
    const gpa = testing.allocator;
    var re = try Regex.compile(gpa, "(?P<x>a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)");
    defer re.deinit(gpa);
    const input = "abcdefghijk";
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    var groups: [12]?Span = undefined;
    try testing.expect(m.captures(input, 0, &groups));
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try re.expand(&out.writer, "$$-$1-$$x$2|$9|$10|$11", input, &groups);
    try testing.expectEqualStrings("$-a-$xb|i|j|k", out.written());
    out.clearRetainingCapacity();
    try re.expand(&out.writer, "<$x\xff>", input, &groups);
    try testing.expectEqualStrings("<a\xff>", out.written());
    out.clearRetainingCapacity();
    try re.expand(&out.writer, "<$x\xc3", input, &groups);
    try testing.expectEqualStrings("<a\xc3", out.written());
    out.clearRetainingCapacity();
    // Fewer groups than names: a named group past the slice is unset.
    try re.expand(&out.writer, "[${x}]", input, groups[0..1]);
    try testing.expectEqualStrings("[]", out.written());
    out.clearRetainingCapacity();
    // A `$` that starts no variable is written as it is, and the template
    // goes on: a later variable is still expanded.
    try re.expand(&out.writer, "a$ $1|$-${x}", input, &groups);
    try testing.expectEqualStrings("a$ a|$-a", out.written());
    out.clearRetainingCapacity();
    // A lead byte whose sequence does not decode (a surrogate, an overlong
    // two-byte form) ends the name, and the bytes are copied as they are.
    try re.expand(&out.writer, "$x\xed\xa0\x80|$1\xc0\x80", input, &groups);
    try testing.expectEqualStrings("a\xed\xa0\x80|a\xc0\x80", out.written());
}

test "literalPrefix of literals at each size of the prefix walk's work stack" {
    const gpa = testing.allocator;
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    for ([_]usize{ 1, 60, 62, 63, 64, 120, 254, 255, 256, 600, 1020, 1022, 1023, 1030, 2000 }) |n| {
        const lit = try gpa.alloc(u8, n);
        defer gpa.free(lit);
        @memset(lit, 'q');
        var re = try Regex.compile(gpa, lit);
        defer re.deinit(gpa);
        out.clearRetainingCapacity();
        try testing.expect(try re.literalPrefix(&out.writer));
        try testing.expectEqualSlices(u8, lit, out.written());
        // A class at the end ends the prefix there and makes it incomplete.
        const alt = try std.fmt.allocPrint(gpa, "{s}[ab]", .{lit});
        defer gpa.free(alt);
        var re2 = try Regex.compile(gpa, alt);
        defer re2.deinit(gpa);
        out.clearRetainingCapacity();
        try testing.expect(!try re2.literalPrefix(&out.writer));
        try testing.expectEqualSlices(u8, lit, out.written());
    }
}

test "mutation M: literalPrefix of a long literal and around the surrogates" {
    const gpa = testing.allocator;
    var long: [3500]u8 = @splat('q');
    var re = try Regex.compile(gpa, &long);
    defer re.deinit(gpa);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try testing.expect(try re.literalPrefix(&out.writer));
    try testing.expectEqual(@as(usize, 3500), out.written().len);
    const cases = [_]struct { p: []const u8, w: []const u8 }{
        .{ .p = "\\x{D7FF}", .w = "\u{D7FF}" },
        .{ .p = "\\x{DFFF}", .w = "\u{FFFD}" },
        .{ .p = "\\x{E000}", .w = "\u{E000}" },
    };
    for (cases) |c| {
        var r = try Regex.compile(gpa, c.p);
        defer r.deinit(gpa);
        out.clearRetainingCapacity();
        _ = try r.literalPrefix(&out.writer);
        try testing.expectEqualStrings(c.w, out.written());
    }
}

test "mutation M: the wide-code-point caches start empty, whatever the allocator hands out" {
    // `wideCaches` creates the tables from the allocator's memory and must
    // clear them: a stale non-zero key is a cache hit for a transition that
    // was never worked out. A fixed buffer filled with 0xFF stands in for a
    // recycled heap block (the testing allocator's own 0xAA fill is one such
    // pattern; this one does not depend on it).
    var re = try Regex.compile(testing.allocator, "\\w+");
    defer re.deinit(testing.allocator);
    var buf: [@sizeOf(FindDfa.WideCaches) + 64]u8 align(64) = undefined;
    @memset(&buf, 0xFF);
    var fba = std.heap.FixedBufferAllocator.init(&buf);
    var d: FindDfa = .init(fba.allocator(), &re);
    defer d.deinit();
    const w = try d.wideCaches();
    try testing.expect(d.wide == w);
    for (w.fwd) |e| try testing.expectEqual(FindDfa.Wide.empty, e);
    for (w.rev) |e| try testing.expectEqual(FindDfa.Wide.empty, e);
    // Asked again, the same tables, not a second block.
    try testing.expect((try d.wideCaches()) == w);
}

test "mutation M: bytes mode finds a four-byte code point on the Pike VM" {
    // A thread inside a four-byte sequence waits `rem` = 3, 2, 1 bytes keyed
    // `rem * n + pc` in the list's `seen`: the tables are 4n entries, one
    // more than a 3n sizing would give (an out-of-bounds key in safe builds).
    var re = try Regex.compileOptions(testing.allocator, "(.)(.)", .{ .syntax = .rust, .utf8 = false });
    defer re.deinit(testing.allocator);
    var m = try Matcher.init(testing.allocator, &re);
    defer m.deinit();
    const text = "\xF0\x9F\x98\x80\xF0\x9F\x98\x81";
    for ([_]bool{ false, true }) |pike| {
        m.pike_only = pike;
        try testing.expectEqual(Span{ .start = 0, .end = 8 }, m.find(text, 0).?);
        var caps: [3]?Span = undefined;
        try testing.expect(m.captures(text, 0, &caps));
        try testing.expectEqual(Span{ .start = 0, .end = 4 }, caps[1].?);
        try testing.expectEqual(Span{ .start = 4, .end = 8 }, caps[2].?);
    }
}

test "bytes mode: isMatch/fullMatch's byte DFA gives the set VM's answers" {
    const gpa = testing.allocator;
    const patterns = [_][]const u8{
        "(?-u:\\xff)+|b",    "(?-u)[\\x80-\\xff]{2}",
        "é+",
        "(?-u:.)a",          "(?s-u:.)+$",
        ".é",
        "(?-u:\\b)ab",       "\\bab\\b",
        "(?Rm)^ab$",         "(?m)^\\w+$",
        "a(?-u:\\xc3)\\xa9", "[^a]b",
        "(?-u:[^a])b",
        "😀|(?-u:\\xf0)",
        "\\Aé\\z",
        "(?-u:\\B)x",        "",
        "\\w+(?-u:\\x80)",
    };
    const texts = [_][]const u8{
        "",                 "ab",           "b",
        "é",
        "éé ab",
        "\xff\xffb",        "a\xc3",        "\xc3\xa9a",
        "\xc3a",            "ab\r\nab\r\n", "x ab\nab",
        "\xf0\x9f\x98\x80", "\xf0\x9f\x98", "\x80b",
        "aé\x80",
        "\xe2\x82\xac x",   "ab\xff ab",
    };
    for (patterns) |pat| {
        var re = try Regex.compileOptions(gpa, pat, .{ .syntax = .rust, .utf8 = false });
        defer re.deinit(gpa);
        try testing.expect(re.bytes);
        for (texts) |t| {
            errdefer std.debug.print("/{s}/ on \"{s}\"\n", .{ pat, t });
            try testing.expectEqual(re.runSetBytesEnd(t, false) != null, re.isMatch(t));
            try testing.expectEqual(re.runSetBytesEnd(t, true) != null, re.fullMatch(t));
            for (0..t.len + 1) |n| try testing.expectEqual(re.runSetBytesEnd(t[0..n], false) != null, re.isMatch(t[0..n]));
        }
    }
    // ASCII and continuation bytes are cached; a valid lead byte is
    // stepped each time (C3 can start a match here, so the prefilter lands
    // on every one); a Unicode word assertion gives up past ASCII.
    var re = try Regex.compileOptions(gpa, "(?-u:[\\xc3\\xff])z", .{ .syntax = .rust, .utf8 = false });
    defer re.deinit(gpa);
    probe_counts = .initFill(0);
    try testing.expect(!re.isMatch("abababababababababab\x80\x80\x80\x80"));
    try testing.expect(probe_counts.get(.dfa_step) <= 4);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.bytes_step));
    probe_counts = .initFill(0);
    try testing.expect(!re.isMatch("éééééé"));
    try testing.expect(probe_counts.get(.dfa_step) >= 6);
    var ub = try Regex.compileOptions(gpa, "\\bab", .{ .syntax = .rust, .utf8 = false });
    defer ub.deinit(gpa);
    try testing.expect(ub.ascii_dfa);
    probe_counts = .initFill(0);
    try testing.expect(ub.isMatch("é ab"));
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.dfa_step));
    try testing.expect(probe_counts.get(.bytes_step) > 0);
}

test "Rust-grammar assertions run Matcher's find DFAs and the one-pass engine: same answers as the Pike VM" {
    const gpa = testing.allocator;
    const patterns = [_][]const u8{
        "\\b\\w+\\b",   "\\bfoo\\b",             "\\Bo\\B",               "\\<ab",           "ab\\>",                   "\\b{start}x",
        "x\\b{end}",    "\\b{start-half}a",      "a\\b{end-half}",        "(?-u:\\<)ab",     "(?Rm)^ab$",               "(?Rm)a$",
        "(?Rm)^b",
        "\\bé\\b",
        "[a-z]+\\b$",   "^\\b\\w",               "\\b(\\w+)\\b",          "(?Rm)^([a-z]+)$", "(?-u:\\b)(\\w+)\\b{end}", "(\\w+)\\b{end}",
        "(?Rm:^)(a|b)", "(?-u:\\b{start})(\\w)", "\\b{start-half}(\\w+)", "x*\\b{end-half}",
    };
    const texts = [_][]const u8{
        "",                    "foo",          " foo ", "afoo", "foo_", "ab", "xab", "ab x", "a\r\nb", "ab\r\n", "a\rb", "\r\nab\r\n",
        "héllo wörld",
        "é",
        " é ",
        "fooé",
        "éfoo",
        "ab\xff",              "\xffab",
        "x ab é ab\rab\nab x",
        "foo bar_baz x9 \r\n", "a\u{4e2d}b c",
    };
    for (patterns) |pat| {
        var re = try Regex.compileOptions(gpa, pat, .{ .syntax = .rust });
        defer re.deinit(gpa);
        try testing.expect(!re.vm_only);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var pike = try Matcher.init(gpa, &re);
        defer pike.deinit();
        pike.pike_only = true;
        for (texts) |t| {
            var from: usize = 0;
            while (from <= t.len) : (from += 1) {
                errdefer std.debug.print("/{s}/ on \"{s}\" from {d}\n", .{ pat, t, from });
                try testing.expectEqual(pike.find(t, from), m.find(t, from));
                try testing.expectEqual(pike.findAnchored(t, from), m.findAnchored(t, from));
                var want: [3]?Span = undefined;
                var got: [3]?Span = undefined;
                const w = pike.captures(t, from, &want);
                try testing.expectEqual(w, m.captures(t, from, &got));
                if (w) for (want, got) |a, b| try testing.expectEqual(a, b);
            }
        }
    }
    // An ASCII text: the find DFA and the one-pass engine run; past ASCII
    // under a Unicode `\b` the DFA gives up and the VMs answer.
    var re = try Regex.compileOptions(gpa, "\\b(\\w+)\\b", .{ .syntax = .rust });
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.dfa_eager = true;
    probe_counts = .initFill(0);
    try testing.expectEqual(Span{ .start = 2, .end = 7 }, m.find("  hello  ", 0).?);
    try testing.expect(probe_counts.get(.fwd_step) > 0);
    var caps: [2]?Span = undefined;
    probe_counts = .initFill(0);
    try testing.expect(m.captures("  hello  ", 0, &caps));
    try testing.expect(m.onepass != null);
    try testing.expect(probe_counts.get(.op_run) > 0);
    try testing.expectEqual(Span{ .start = 2, .end = 7 }, caps[1].?);
    probe_counts = .initFill(0);
    try testing.expectEqual(Span{ .start = 0, .end = 6 }, m.find("héllo wörld", 0).?);
    try testing.expect(probe_counts.get(.pike_step) + probe_counts.get(.bt_at) > 0);
    // ASCII-only word assertions do not give up past ASCII.
    var half = try Regex.compileOptions(gpa, "(?-u:\\<)ab", .{ .syntax = .rust });
    defer half.deinit(gpa);
    var hm = try Matcher.init(gpa, &half);
    defer hm.deinit();
    hm.dfa_eager = true;
    hm.onepass_off = true;
    probe_counts = .initFill(0);
    try testing.expectEqual(Span{ .start = 3, .end = 5 }, hm.find("é ab", 0).?);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.pike_step) + probe_counts.get(.bt_at));
}

test "the one-pass engine takes a program of up to eight assertion kinds" {
    const gpa = testing.allocator;
    const eight = "\\A(?m:^)(?Rm:^)\\b{start}(?-u:\\b{start})\\b{start-half}(?-u:\\b{start-half})(?-u:\\b)(a)";
    const nine = "\\A(?m:^)(?Rm:^)\\b{start}(?-u:\\b{start})\\b{start-half}(?-u:\\b{start-half})(?-u:\\b)\\b(a)";
    for ([_][]const u8{ eight, nine }, [_]bool{ true, false }) |pat, one_pass| {
        var re = try Regex.compileOptions(gpa, pat, .{ .syntax = .rust });
        defer re.deinit(gpa);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var caps: [2]?Span = undefined;
        try testing.expect(m.captures("ab", 0, &caps));
        try testing.expectEqual(Span{ .start = 0, .end = 1 }, caps[1].?);
        try testing.expect(!m.captures(" ab", 0, &caps));
        try testing.expectEqual(one_pass, m.onepass != null);
    }
}

test "Rust-grammar assertions run isMatch's lazy DFAs: same answers as the VM, on ASCII the DFA steps, past ASCII it gives up" {
    const gpa = testing.allocator;
    const patterns = [_][]const u8{
        "\\b\\w+\\b",       "\\bfoo\\b",      "\\Bo\\B",              "\\<ab",       "ab\\>",     "\\b{start}x", "x\\b{end}",
        "\\b{start-half}a", "a\\b{end-half}", "(?-u:\\b)ab(?-u:\\b)", "(?-u:\\<)ab", "(?Rm)^ab$", "(?Rm)a$",     "(?Rm)^b",
        "\\bé\\b",
        "[a-z]+\\b$",       "^\\b\\w",
    };
    const texts = [_][]const u8{
        "",       "foo",    " foo ",                                                                      "afoo", "foo_", "ab", "xab", "ab x", "a\r\nb", "ab\r\n", "a\rb", "\r\nab\r\n",
        "héllo wörld",
        "é",
        " é ",
        "fooé",
        "éfoo",
        "ab\xff", "\xffab", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa foo",
    };
    for (patterns) |pat| {
        var re = try Regex.compileOptions(gpa, pat, .{ .syntax = .rust });
        defer re.deinit(gpa);
        // The same program with the DFAs off: the VM's answers. (`(?-u:\b)`
        // is the Perl assertion: the control.)
        var vm = re;
        vm.vm_only = true;
        for (texts) |t| {
            errdefer std.debug.print("/{s}/ on \"{s}\"\n", .{ pat, t });
            try testing.expectEqual(vm.isMatch(t), re.isMatch(t));
            try testing.expectEqual(vm.fullMatch(t), re.fullMatch(t));
        }
    }
    var rust: usize = 0;
    for (patterns) |pat| {
        var r = try Regex.compileOptions(gpa, pat, .{ .syntax = .rust });
        defer r.deinit(gpa);
        if (r.rust_asserts) rust += 1;
    }
    try testing.expect(rust >= patterns.len - 1);
    // An ASCII text: the DFA's steps; past ASCII under a Unicode `\b`: none
    // (given up at once), then the VM.
    var re = try Regex.compileOptions(gpa, "\\b\\w+\\b", .{ .syntax = .rust });
    defer re.deinit(gpa);
    try testing.expect(re.ascii_dfa);
    probe_counts = .initFill(0);
    try testing.expect(re.isMatch("  hello  "));
    try testing.expect(probe_counts.get(.dfa_step) > 0);
    probe_counts = .initFill(0);
    try testing.expect(re.isMatch("é hello"));
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.dfa_step));
    // ASCII-only word assertions do not give up past ASCII.
    var half = try Regex.compileOptions(gpa, "(?-u:\\<)ab", .{ .syntax = .rust });
    defer half.deinit(gpa);
    try testing.expect(half.rust_asserts and !half.ascii_dfa);
    probe_counts = .initFill(0);
    try testing.expect(half.isMatch("é ab"));
    try testing.expect(probe_counts.get(.dfa_step) > 0);
}

test "bytes mode: the prefilter (raw first bytes, raw literal prefix) skips only what cannot start a match" {
    const gpa = testing.allocator;
    const patterns = [_][]const u8{
        "abc",                    "(?-u:\\xff)ab",      "(?-u:[\\x80-\\x9f])+x", "\u{00e9}+",
        "[a-c]+\\d",              "(?-u:\\xc3)\\x{a9}", "\\bfoo\\b",             "x$",
        "\\Aab",                  "(a|ab)(c|bcd)",      "(?i)k",                 "(?-u:\\xe2\\x82)",
        "(?-u:[\\xf0-\\xff])\\w", "\\d+(?-u:\\xff)?",   "[\u{4e00}-\u{9fff}]+",  "a*",
    };
    const inputs = [_][]const u8{
        "xxfoo yy abc",  "\xff\xffab \xffab",             "\x80\x85\x9fx \x9fx",   "\u{00e9} \u{00e9}\xc3",
        "zzb7 cc9",      "\xc3\xa9 \xc3",                 "\xe2\x82\xac \xe2\x82", "x\xff\xf0a\xf0\xff",
        "ab abc abcbcd", "\u{65e5}\u{672c} k K \u{212a}", "",                      "foo\xffbar 12\xff",
    };
    var skipped: usize = 0;
    for (patterns) |pat| {
        var re = try Regex.compileOptions(gpa, pat, .{ .syntax = .rust, .utf8 = false });
        defer re.deinit(gpa);
        // The same program with no prefilter at all: what bytes mode ran before.
        var bare = re;
        bare.prefilter = .{};
        bare.owned = false;
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        var bm = try Matcher.init(gpa, &bare);
        defer bm.deinit();
        bm.pike_only = true;
        var want: [3]?Span = undefined;
        var got: [3]?Span = undefined;
        const ng = @min(want.len, re.groupCount() + 1);
        for (inputs) |input| {
            probe_counts = .initFill(0);
            try testing.expectEqual(bare.isMatch(input), re.isMatch(input));
            try testing.expectEqual(bare.fullMatch(input), re.fullMatch(input));
            for (0..input.len + 1) |from| {
                @memset(&want, null);
                const found = bm.captures(input, from, want[0..ng]);
                for ([_]*Matcher{ &m, &pm }) |mm| {
                    @memset(&got, null);
                    try testing.expectEqual(found, mm.captures(input, from, got[0..ng]));
                    if (found) for (want[0..ng], got[0..ng]) |w, g| try testing.expectEqual(w, g);
                    const sp = mm.find(input, from);
                    try testing.expectEqual(found, sp != null);
                    if (sp) |x| try testing.expectEqual(want[0].?, x);
                }
            }
            skipped += probe_counts.get(.byte_dfa_skip) + probe_counts.get(.pike_bytes_skip);
        }
    }
    try testing.expect(skipped > 50);

    // What the analysis gives over raw bytes.
    var a = try Regex.compileOptions(gpa, "(?-u:\\xff)ab", .{ .syntax = .rust, .utf8 = false });
    defer a.deinit(gpa);
    try testing.expectEqualStrings("\xffab", a.prefilter.lit[0..a.prefilter.lit_len]);
    try testing.expectEqual(@as(?u8, 0xff), a.prefilter.single);
    var b = try Regex.compileOptions(gpa, "(?-u:[\\x80-\\x9f])|\u{00e9}|z", .{ .syntax = .rust, .utf8 = false });
    defer b.deinit(gpa);
    const set = b.prefilter.first.?;
    for (0..256) |c| {
        const in = set[c >> 6] & (@as(u64, 1) << @intCast(c & 63)) != 0;
        try testing.expectEqual((c >= 0x80 and c <= 0x9f) or c == 0xc3 or c == 'z', in);
    }
    var e = try Regex.compileOptions(gpa, "\\Aab", .{ .syntax = .rust, .utf8 = false });
    defer e.deinit(gpa);
    try testing.expect(e.prefilter.anchored and !e.prefilter.end_anchored);
    // A match that may be empty: no first-byte set.
    var f = try Regex.compileOptions(gpa, "a*", .{ .syntax = .rust, .utf8 = false });
    defer f.deinit(gpa);
    try testing.expectEqual(@as(?[4]u64, null), f.prefilter.first);
}

test "bytes mode: the Pike VM's prefilter skip forgets the closure walked where the threads died" {
    const gpa = testing.allocator;
    // The thread that reads `a` at 1 dies at 2 on the `\b`, so the closure
    // walked there has seen it; the scan then lands at 4, whose thread needs
    // the same instruction.
    const Case = struct { pattern: []const u8, input: []const u8, want: [2]?Span };
    for ([_]Case{
        .{ .pattern = "((?:\\Ba.|)\\b\\x00)", .input = "zabb\x00", .want = .{ .{ .start = 4, .end = 5 }, .{ .start = 4, .end = 5 } } },
        .{ .pattern = "(?:\\Ba.|)\\b(\\x00)", .input = "zabb\x00\x00", .want = .{ .{ .start = 4, .end = 5 }, .{ .start = 4, .end = 5 } } },
    }) |c| for ([_]bool{ true, false }) |longest| {
        var re = try Regex.compileOptions(gpa, c.pattern, .{ .syntax = .rust, .utf8 = false, .longest = longest });
        defer re.deinit(gpa);
        try testing.expect(re.isMatch(c.input));
        for ([_]bool{ true, false }) |pike_only| {
            var m = try Matcher.init(gpa, &re);
            defer m.deinit();
            m.pike_only = pike_only;
            try testing.expectEqual(c.want[0], m.find(c.input, 0));
            var got: [2]?Span = @splat(null);
            try testing.expect(m.captures(c.input, 0, &got));
            try testing.expectEqual(c.want, got);
        }
    };
}

test "bytes mode: Matcher.find/captures by the byte-stepping find DFA give the Pike VM's answers" {
    const gpa = testing.allocator;
    const patterns = [_][]const u8{
        "abc",                    "(?-u:\\xff)ab",        "(?-u:[\\x80-\\x9f])+x", "\u{00e9}+",
        "[a-c]+\\d",              "(?-u:\\xc3)\\x{a9}",   "\\bfoo\\b",             "x$",
        "\\Aab",                  "(a|ab)(c|bcd)",        "(?i)k",                 "(?-u:\\xe2\\x82)",
        "(?-u:[\\xf0-\\xff])\\w", "\\d+(?-u:\\xff)?",     "[\u{4e00}-\u{9fff}]+",  "a*",
        "(?-u:.)+?b",             "\u{00e9}|(?-u:\\xc3)", "(?-u:\\w+)\\s",         "(a+|b)+c",
        "(?-u:\\B)x",             "\\w+\\b",              "(?m)^\\w+$",            "(?-u:[^a])(?-u:[^b])",
        "x*y|(?-u:\\xff)*",       "[^\\x00-\\x7f]+",      "(?s-u:.){2}\u{00e9}",   "(?-u:\\x80)|\\x{80}",
    };
    const inputs = [_][]const u8{
        "xxfoo yy abc",             "\xff\xffab \xffab",             "\x80\x85\x9fx \x9fx",                   "\u{00e9} \u{00e9}\xc3",
        "zzb7 cc9 aab aabcbcd c",   "\xc3\xa9 \xc3 \xc2\x80\x80",    "\xe2\x82\xac \xe2\x82",                 "x\xff\xf0a\xf0\xff",
        "ab abc abcbcd ababc",      "\u{65e5}\u{672c} k K \u{212a}", "",                                      "foo\xffbar 12\xff\nxy\n",
        "aaab\xffbbc y xy\xff\xff", "\xf0\x9f\x98\x80 \xf0\x9f x",   "\u{00e9}foo \u{00e9}ab foo\u{00e9} ab", "\u{65e5}x\u{00e9}ab\xffab\xc3ab",
    };
    var made: usize = 0;
    for (patterns) |pat| {
        var re = try Regex.compileOptions(gpa, pat, .{ .syntax = .rust, .utf8 = false });
        defer re.deinit(gpa);
        var m = try Matcher.init(gpa, &re);
        defer m.deinit();
        m.dfa_eager = true;
        var pm = try Matcher.init(gpa, &re);
        defer pm.deinit();
        pm.pike_only = true;
        var want: [3]?Span = undefined;
        var got: [3]?Span = undefined;
        const ng = @min(want.len, re.groupCount() + 1);
        for (inputs) |input| {
            errdefer std.debug.print("/{s}/ on \"{s}\"\n", .{ pat, input });
            for (0..input.len + 1) |from| {
                errdefer std.debug.print("  from {d}\n", .{from});
                @memset(&want, null);
                const found = pm.captures(input, from, want[0..ng]);
                const sp = m.find(input, from);
                try testing.expectEqual(found, sp != null);
                if (sp) |x| try testing.expectEqual(want[0].?, x);
                @memset(&got, null);
                try testing.expectEqual(found, m.captures(input, from, got[0..ng]));
                if (found) for (want[0..ng], got[0..ng]) |w, g| try testing.expectEqual(w, g);
            }
            // And the iterator, which `find`s from each end on.
            var it = m.iterator(input);
            var it2 = pm.iterator(input);
            while (it2.next()) |w| try testing.expectEqual(w, it.next().?);
            try testing.expectEqual(@as(?Span, null), it.next());
        }
        made += @intFromBool(m.bdfa != null);
    }
    try testing.expect(made >= patterns.len - 1); // all but a program past the DFA's size

    // Probes: the DFA answers on its own, the prefilter skips, the VMs take
    // over where starts meet, a Unicode word assertion gives up past ASCII.
    var a = try Regex.compileOptions(gpa, "[a-c]+\\d", .{ .syntax = .rust, .utf8 = false });
    defer a.deinit(gpa);
    var am = try Matcher.init(gpa, &a);
    defer am.deinit();
    am.dfa_eager = true;
    probe_counts = .initFill(0);
    try testing.expectEqual(Span{ .start = 10, .end = 13 }, am.find("zz \xff\xfe xxx ab7", 0).?);
    try testing.expect(probe_counts.get(.bytes_find_step) > 0);
    try testing.expect(probe_counts.get(.bytes_find_skip) > 0);
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.bytes_find_vm));
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.pike_bytes_step));
    probe_counts = .initFill(0);
    // `b` starts a thread while the one from `a` waits: they meet.
    var j = try Regex.compileOptions(gpa, "(a+|b)+c", .{ .syntax = .rust, .utf8 = false });
    defer j.deinit(gpa);
    var jm = try Matcher.init(gpa, &j);
    defer jm.deinit();
    jm.dfa_eager = true;
    try testing.expectEqual(Span{ .start = 0, .end = 4 }, jm.find("abac", 0).?);
    var u = try Regex.compileOptions(gpa, "\\bab", .{ .syntax = .rust, .utf8 = false });
    defer u.deinit(gpa);
    var um = try Matcher.init(gpa, &u);
    defer um.deinit();
    um.dfa_eager = true;
    // Landing after a byte past ASCII: not a boundary after `é`, the VMs say.
    probe_counts = .initFill(0);
    try testing.expectEqual(Span{ .start = 8, .end = 10 }, um.find("\u{00e9}ab \u{00e9} ab", 0).?);
    try testing.expect(probe_counts.get(.pike_bytes_step) + probe_counts.get(.bt_at) > 0);
}

// ── delta mutation run 2026-11-27: tests that need the probe hook ──

test "mutation 2026-11-27: the bytes-mode find DFA empties its table at 256 states and goes on answering as the Pike VM" {
    const gpa = testing.allocator;
    // `[ab].{9}c` with rare c's and half the other bytes x: a state is the
    // set of the last ten a/b positions, so far more than 256 of them turn up.
    var re = try Regex.compileOptions(gpa, "[ab].{9}c", .{ .syntax = .rust, .utf8 = false });
    defer re.deinit(gpa);
    var m = try Matcher.init(gpa, &re);
    defer m.deinit();
    m.dfa_eager = true;
    var pike = try Matcher.init(gpa, &re);
    defer pike.deinit();
    pike.pike_only = true;
    var prng = std.Random.DefaultPrng.init(0xf1a5);
    const rnd = prng.random();
    const text = try gpa.alloc(u8, 6000);
    defer gpa.free(text);
    for (text) |*c| {
        const r = rnd.uintLessThan(u8, 40);
        c.* = if (r == 0) 'c' else if (r < 20) 'x' else "ab"[rnd.uintLessThan(u8, 2)];
    }
    probe_counts = .initFill(0);
    var it = m.iterator(text);
    var it2 = pike.iterator(text);
    var n: usize = 0;
    while (it2.next()) |want| : (n += 1) try testing.expectEqual(@as(?Span, want), it.next());
    try testing.expectEqual(@as(?Span, null), it.next());
    try testing.expect(n > 20);
    try testing.expect(probe_counts.get(.bytes_find_flush) > 0);
    try testing.expect(probe_counts.get(.bytes_find_step) > 256);
    // The table is bounded, and one row and one entry list per state, no more.
    const d = m.bdfa.?;
    try testing.expect(d.states.items.len <= BytesFindDfa.max_states);
    try testing.expectEqual(d.states.items.len, d.trans.items.len);
    var listed: usize = 0;
    for (d.states.items) |st| listed += st.len;
    try testing.expectEqual(listed, d.ents.items.len);
    // And the same text from every tenth start, one match each.
    var from: usize = 0;
    while (from < text.len) : (from += 10) try testing.expectEqual(pike.find(text, from), m.find(text, from));
}

test "mutation 2026-11-27: the bytes-mode DFAs — pike_only builds none, a leftmost-longest Regex leaves find to the VM, Dfa.max_insts is the exact bound" {
    const gpa = testing.allocator;
    const opts: Options = .{ .syntax = .rust, .utf8 = false };
    var re = try Regex.compileOptions(gpa, "ab+c", opts);
    defer re.deinit(gpa);
    var pm = try Matcher.init(gpa, &re);
    defer pm.deinit();
    pm.pike_only = true;
    pm.dfa_eager = true;
    probe_counts = .initFill(0);
    try testing.expectEqual(@as(?Span, .{ .start = 2, .end = 6 }), pm.find("xxabbc", 0));
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.dfa_made));
    try testing.expectEqual(@as(usize, 0), probe_counts.get(.bytes_find_step));
    var dm = try Matcher.init(gpa, &re);
    defer dm.deinit();
    dm.dfa_eager = true;
    probe_counts = .initFill(0);
    try testing.expectEqual(@as(?Span, .{ .start = 2, .end = 6 }), dm.find("xxabbc", 0));
    try testing.expect(probe_counts.get(.bytes_find_step) > 0);

    // Leftmost-longest: the DFA is leftmost-first, so the VM answers.
    var lre = try Regex.compileOptions(gpa, "a|ab", .{ .syntax = .rust, .utf8 = false, .longest = true });
    defer lre.deinit(gpa);
    var lm = try Matcher.init(gpa, &lre);
    defer lm.deinit();
    lm.dfa_eager = true;
    try testing.expectEqual(@as(?Span, .{ .start = 1, .end = 3 }), lm.find("xab", 0));
    var fre = try Regex.compileOptions(gpa, "a|ab", opts);
    defer fre.deinit(gpa);
    var fm = try Matcher.init(gpa, &fre);
    defer fm.deinit();
    fm.dfa_eager = true;
    try testing.expectEqual(@as(?Span, .{ .start = 1, .end = 2 }), fm.find("xab", 0));

    // The bound: a program of up to Dfa.max_insts instructions runs the byte
    // DFAs, one instruction more does not.
    var saw_edge = false;
    var n: usize = 118;
    while (n <= 136) : (n += 1) {
        var pat: [16]u8 = undefined;
        const p = try std.fmt.bufPrint(&pat, "a{{{d}}}", .{n});
        var bre = try Regex.compileOptions(gpa, p, opts);
        defer bre.deinit(gpa);
        if (bre.insts.len == Dfa.max_insts) saw_edge = true;
        const text = try gpa.alloc(u8, n);
        defer gpa.free(text);
        @memset(text, 'a');
        probe_counts = .initFill(0);
        try testing.expect(bre.isMatch(text));
        try testing.expectEqual(bre.insts.len <= Dfa.max_insts, probe_counts.get(.dfa_step) > 0);
        var bm = try Matcher.init(gpa, &bre);
        defer bm.deinit();
        bm.dfa_eager = true;
        probe_counts = .initFill(0);
        try testing.expectEqual(@as(?Span, .{ .start = 0, .end = n }), bm.find(text, 0));
        try testing.expectEqual(bre.insts.len <= Dfa.max_insts, probe_counts.get(.bytes_find_step) > 0);
    }
    try testing.expect(saw_edge);
}
