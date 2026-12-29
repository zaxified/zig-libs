// SPDX-License-Identifier: MIT
//! Stage 3: the **composer** — the event stream of `parser.zig` turned into a
//! native `Value` tree, with YAML 1.2 **core schema** tag resolution (§10.2).
//!
//! This is where anchors and aliases stop being syntax and become structure,
//! and where an untagged plain `123` stops being the three bytes `123` and
//! becomes an integer.
//!
//! ## What an alias produces
//!
//! An alias **shares** the anchored node; it does not copy it. `Value` is a
//! small by-value union whose collection variants are slices into the arena, so
//! two aliases of one anchor carry the same slice pointer and the children are
//! genuinely shared. The result is a DAG, not a tree.
//!
//! Sharing is also the defence against the "billion laughs" expansion bomb
//! (`&a [x,x]`, `&b [*a,*a]`, `&c [*b,*b]`, …): each alias costs one 24-byte
//! union copy rather than a deep copy, so an input that would expand to 2^n
//! nodes composes into n. A consumer that walks the DAG *as if* it were a tree
//! still sees 2^n paths — that is inherent to the format, and it is why
//! `Options.max_nodes` exists as well.
//!
//! ## Cycles are rejected — see SPEC.md §7 for the full reasoning
//!
//! YAML 1.2 §3.2.1 permits a cyclic representation graph (an alias may name an
//! ancestor). This composer rejects that with `error.AliasCycle`. The detection
//! is structural rather than a post-hoc graph search: a collection registers its
//! anchor *before* composing its children, marked in-progress, and an alias that
//! resolves to an in-progress anchor is by definition an ancestor reference. A
//! cycle is therefore never constructed, which is what lets `Value` stay a
//! by-value union that any consumer can walk without a visited-set.

const std = @import("std");
const keyedhash = @import("keyedhash");
const parser = @import("parser.zig");
const Diagnostic = @import("diagnostic.zig").Diagnostic;

const Event = parser.Event;

/// A composed YAML node.
///
/// Owns nothing: every slice — `string`, `sequence`, `mapping` — is allocated
/// from whatever allocator produced the tree (an arena, in practice, because
/// aliases share nodes and a shared DAG cannot be freed node-by-node).
pub const Value = union(enum) {
    null,
    bool: bool,
    /// `tag:yaml.org,2002:int`. Values outside `i64` stay `.string`; see
    /// `resolvePlain`.
    int: i64,
    float: f64,
    string: []const u8,
    sequence: []const Value,
    /// An **ordered** list of pairs, not a hash map: YAML mapping keys may be
    /// any node (a sequence, a mapping, an empty scalar), and the format does
    /// not require them to be unique. Both facts are preserved here rather than
    /// flattened into something that cannot express them.
    mapping: []const Pair,

    /// The value for the first pair whose key is exactly the string `key`.
    /// Only string keys are considered — a non-string key can never equal one.
    pub fn get(self: Value, key: []const u8) ?Value {
        const pairs = switch (self) {
            .mapping => |m| m,
            else => return null,
        };
        for (pairs) |p| switch (p.key) {
            .string => |k| if (std.mem.eql(u8, k, key)) return p.value,
            else => {},
        };
        return null;
    }

    /// The `i`-th element of a sequence, or null for a non-sequence / out of
    /// range.
    pub fn at(self: Value, i: usize) ?Value {
        const items = switch (self) {
            .sequence => |s| s,
            else => return null,
        };
        return if (i < items.len) items[i] else null;
    }

    pub fn isNull(self: Value) bool {
        return self == .null;
    }
};

pub const Pair = struct {
    key: Value,
    value: Value,
};

/// A hashable, order-preserving key for a *scalar* `Value` (never sequence or
/// mapping). Carries its own variant tag so `.int = 5` and `.float = 5.0`
/// hash into different buckets, matching `valueEql`'s refusal to equate them.
const ScalarKey = union(enum) {
    null_v,
    bool_v: bool,
    int_v: i64,
    /// `f64` bit pattern (`@bitCast`), not the float itself — see
    /// `F1_F2_F3-duplicate-key-detection.md` §NaN for why this is a
    /// deliberate, documented behaviour change from `valueEql`'s `==`.
    float_bits: u64,
    string_v: []const u8,

    fn from(v: Value) ScalarKey {
        return switch (v) {
            .null => .null_v,
            .bool => |x| .{ .bool_v = x },
            .int => |x| .{ .int_v = x },
            .float => |x| .{ .float_bits = @bitCast(x) },
            .string => |x| .{ .string_v = x },
            .sequence, .mapping => unreachable, // caller only routes scalars here
        };
    }
};

const ScalarKeyContext = struct {
    hash_key: keyedhash.Key,

    pub fn hash(self: @This(), key: ScalarKey) u64 {
        const tag: u64 = @backingInt(key);
        return switch (key) {
            .null_v => self.hash_key.hashTagged(tag, ""),
            .bool_v => |x| self.hash_key.hashTagged(tag, &[_]u8{@intFromBool(x)}),
            .int_v => |x| self.hash_key.hashTagged(tag, std.mem.asBytes(&x)),
            .float_bits => |x| self.hash_key.hashTagged(tag, std.mem.asBytes(&x)),
            .string_v => |x| self.hash_key.hashTagged(tag, x),
        };
    }
    pub fn eql(_: @This(), a: ScalarKey, b: ScalarKey) bool {
        keyedhash.countCompare();
        if (@backingInt(a) != @backingInt(b)) return false;
        return switch (a) {
            .null_v => true,
            .bool_v => |x| x == b.bool_v,
            .int_v => |x| x == b.int_v,
            .float_bits => |x| x == b.float_bits,
            .string_v => |x| std.mem.eql(u8, x, b.string_v),
        };
    }
};

/// Identifies one `dupEql` recursive sub-comparison by the address of the two
/// slices being compared (`.sequence`/`.mapping` payload pointers), so the
/// memo table below can recognise "already compared this exact pair" without
/// caring what the values mean.
const PtrPair = struct { a: usize, b: usize };

/// Depth-bounded, memoized structural equality — used **only** by the
/// duplicate-key check in `composeNode`'s `.mapping_start` arm, which is the
/// one caller that sees attacker-controlled trees. Two properties `valueEql`
/// (below, kept for the small in-repo equality test) does not have:
///
///  1. **Depth bound.** Recursion is capped at `max_depth` (the same knob
///     `account()` already enforces on composition) and returns
///     `error.TooDeep` past it, so a document whose *value* depth is huge
///     because of alias chaining — syntactically shallow, semantically deep,
///     see A1 audit F3 — cannot exhaust the Zig call stack the way plain
///     recursion did (measured: SIGSEGV at n≈20 000 in Debug).
///  2. **Memoization.** Two sub-trees are compared **at most once** per
///     distinct pointer pair, cached in `memo`. Without this, comparing two
///     nearly-identical alias-compressed trees (each `O(n)` nodes, `O(2^n)`
///     unraveled paths) reruns the same sub-comparison exponentially often —
///     measured: 666 B / 30 anchor levels → 13.4 s. With memoization the
///     total number of sub-comparisons is bounded by (nodes in `a`) ×
///     (nodes in `b`), which `Options.max_nodes` already bounds.
///
/// The pointer-identity fast path (`av.ptr == b.ptr`) is what makes the
/// *common* billion-laughs shape (two aliases of the *same* anchor) resolve
/// in O(1) without even touching the memo table.
fn dupEql(
    a: Value,
    b: Value,
    memo: *std.AutoHashMapUnmanaged(PtrPair, bool),
    alloc: std.mem.Allocator,
    depth: usize,
    max_depth: usize,
    steps: *usize,
) Error!bool {
    if (depth > max_depth) return error.TooDeep;
    steps.* += 1;
    return switch (a) {
        .null => b == .null,
        .bool => |av| b == .bool and av == b.bool,
        .int => |av| b == .int and av == b.int,
        .float => |av| b == .float and av == b.float,
        .string => |av| b == .string and std.mem.eql(u8, av, b.string),
        .sequence => |av| blk: {
            if (b != .sequence or av.len != b.sequence.len) break :blk false;
            if (av.len == 0 or av.ptr == b.sequence.ptr) break :blk true;
            const key: PtrPair = .{ .a = @intFromPtr(av.ptr), .b = @intFromPtr(b.sequence.ptr) };
            if (memo.get(key)) |cached| break :blk cached;
            var eq = true;
            for (av, b.sequence) |x, y| {
                if (!(try dupEql(x, y, memo, alloc, depth + 1, max_depth, steps))) {
                    eq = false;
                    break;
                }
            }
            try memo.put(alloc, key, eq);
            break :blk eq;
        },
        .mapping => |av| blk: {
            if (b != .mapping or av.len != b.mapping.len) break :blk false;
            if (av.len == 0 or av.ptr == b.mapping.ptr) break :blk true;
            const key: PtrPair = .{ .a = @intFromPtr(av.ptr), .b = @intFromPtr(b.mapping.ptr) };
            if (memo.get(key)) |cached| break :blk cached;
            var eq = true;
            for (av, b.mapping) |x, y| {
                if (!(try dupEql(x.key, y.key, memo, alloc, depth + 1, max_depth, steps)) or
                    !(try dupEql(x.value, y.value, memo, alloc, depth + 1, max_depth, steps)))
                {
                    eq = false;
                    break;
                }
            }
            try memo.put(alloc, key, eq);
            break :blk eq;
        },
    };
}

const HashMemo = std.AutoHashMapUnmanaged(usize, u64);

/// A structural hash of `v` that is equal for any two values `dupEql` calls
/// equal (so `-0.0` and `0.0` hash alike; a NaN never equals anything, any
/// hash will do). Collections are memoized by slice address, so a node shared
/// by aliases is hashed once however often it is reached, and the recursion is
/// depth-bounded like `dupEql`'s (`error.TooDeep`).
fn valueHash(v: Value, key: *const keyedhash.Key, memo: *HashMemo, alloc: std.mem.Allocator, depth: usize, max_depth: usize, steps: *usize) Error!u64 {
    if (depth > max_depth) return error.TooDeep;
    steps.* += 1;
    var h = key.hasher();
    switch (v) {
        .null => h.update("n"),
        .bool => |x| h.update(&[_]u8{ 'b', @intFromBool(x) }),
        .int => |x| {
            h.update("i");
            h.update(std.mem.asBytes(&x));
        },
        .float => |x| {
            const bits: u64 = if (x == 0) 0 else @bitCast(x);
            h.update("f");
            h.update(std.mem.asBytes(&bits));
        },
        .string => |x| {
            h.update("s");
            h.update(x);
        },
        .sequence => |s| {
            h.update("q");
            if (s.len != 0) {
                if (memo.get(@intFromPtr(s.ptr))) |c| return c;
                for (s) |x| {
                    const c = try valueHash(x, key, memo, alloc, depth + 1, max_depth, steps);
                    h.update(std.mem.asBytes(&c));
                }
                const r = h.finalInt();
                try memo.put(alloc, @intFromPtr(s.ptr), r);
                return r;
            }
        },
        .mapping => |m| {
            h.update("m");
            if (m.len != 0) {
                if (memo.get(@intFromPtr(m.ptr))) |c| return c;
                for (m) |p| {
                    const ck = try valueHash(p.key, key, memo, alloc, depth + 1, max_depth, steps);
                    const cv = try valueHash(p.value, key, memo, alloc, depth + 1, max_depth, steps);
                    h.update(std.mem.asBytes(&ck));
                    h.update(std.mem.asBytes(&cv));
                }
                const r = h.finalInt();
                try memo.put(alloc, @intFromPtr(m.ptr), r);
                return r;
            }
        },
    }
    return h.finalInt();
}

/// Per-mapping duplicate-key tracker. Scalar keys (the overwhelming majority
/// in real documents) are deduplicated in O(1) amortized via `scalars`, a
/// hash set — closing the O(k²) linear-scan cost that F2 measured at 352× on
/// a 64 000-key ordinary mapping. Sequence/mapping-typed keys are rare enough
/// in practice that they stay on a linear scan against `collections`, but
/// that scan now calls `dupEql` (bounded, memoized) instead of the old
/// unbounded `valueEql` — so it can no longer blow up exponentially (F1) or
/// stack-overflow (F3), only cost O(m) per key for m prior non-scalar keys.
const DupTracker = struct {
    scalars: std.HashMapUnmanaged(ScalarKey, void, ScalarKeyContext, std.hash_map.default_max_load_percentage) = .empty,
    /// Sequence/mapping keys, bucketed by `valueHash`: only keys of one bucket
    /// are compared with `dupEql`. A flat list made m collection keys cost
    /// O(m^2) comparisons, each leaving a memo entry (sweep YS-4).
    collections: std.AutoHashMapUnmanaged(u64, std.ArrayList(Value)) = .empty,
    memo: std.AutoHashMapUnmanaged(PtrPair, bool) = .empty,
    /// The composer's hash memo (pointer of a collection's slice -> its hash),
    /// shared by every tracker of the document.
    hashes: *HashMemo,
    /// SipHash key of `scalars` and of `valueHash`: the document chooses the keys.
    hash_key: keyedhash.Key,

    fn deinit(self: *DupTracker, alloc: std.mem.Allocator) void {
        self.scalars.deinit(alloc);
        var it = self.collections.valueIterator();
        while (it.next()) |b| b.deinit(alloc);
        self.collections.deinit(alloc);
        self.memo.deinit(alloc);
    }

    /// Returns `true` if `k` duplicates a key already seen in this mapping;
    /// otherwise records it and returns `false`. `steps` accumulates one
    /// count per `dupEql` call (scalar keys count as a single O(1) hash
    /// probe) — a regression test asserts a bound on it instead of on the
    /// wall clock, the same style `anchor_probes` already uses below.
    fn checkAndInsert(self: *DupTracker, alloc: std.mem.Allocator, k: Value, max_depth: usize, steps: *usize) Error!bool {
        switch (k) {
            .null, .bool, .int, .float, .string => {
                steps.* += 1;
                const gop = try self.scalars.getOrPutContext(alloc, ScalarKey.from(k), .{ .hash_key = self.hash_key });
                return gop.found_existing;
            },
            .sequence, .mapping => {
                var hash_steps: usize = 0; // memoized, so linear; not part of the `dupEql` bound
                const h = try valueHash(k, &self.hash_key, self.hashes, alloc, 0, max_depth, &hash_steps);
                const gop = try self.collections.getOrPut(alloc, h);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                for (gop.value_ptr.items) |prev| {
                    if (try dupEql(prev, k, &self.memo, alloc, 0, max_depth, steps)) return true;
                }
                try gop.value_ptr.append(alloc, k);
                return false;
            },
        }
    }
};

/// Structural equality between two composed `Value`s — kept for the small,
/// trusted-input `defined == via_alias` regression test below.
///
/// Trusted trees only; exponential on alias-heavy DAGs without the identity fast
/// path. Caller contract: do not call it on a tree built from untrusted input. It
/// walks the alias DAG as a tree (two *different* shared nodes that are equal
/// cost 2^n for an n-level alias chain) and recurses once per nesting level
/// with no bound beyond the stack: a hand-built tree nested past 4096 levels
/// may overflow it (a composed tree is capped at 1024, so composed input never
/// gets there). Comparing the same shared node with itself is O(1). ⚠ Not used
/// on untrusted input: it has neither the depth bound nor the memoization
/// `dupEql` (above) has, and the duplicate-key check in `composeNode` does
/// NOT call this function precisely because untrusted input is what it must
/// survive. See `dupEql`'s doc comment for the two measured failure modes.
pub fn valueEql(a: Value, b: Value) bool {
    return switch (a) {
        .null => b == .null,
        .bool => |av| b == .bool and av == b.bool,
        .int => |av| b == .int and av == b.int,
        .float => |av| b == .float and av == b.float,
        .string => |av| b == .string and std.mem.eql(u8, av, b.string),
        .sequence => |av| blk: {
            if (b != .sequence or av.len != b.sequence.len) break :blk false;
            if (av.ptr == b.sequence.ptr) break :blk true; // the same shared node
            for (av, b.sequence) |x, y| if (!valueEql(x, y)) break :blk false;
            break :blk true;
        },
        .mapping => |av| blk: {
            if (b != .mapping or av.len != b.mapping.len) break :blk false;
            if (av.ptr == b.mapping.ptr) break :blk true; // the same shared node
            for (av, b.mapping) |x, y| {
                if (!valueEql(x.key, y.key) or !valueEql(x.value, y.value)) break :blk false;
            }
            break :blk true;
        },
    };
}

pub const Error = parser.Error || error{
    /// An alias named an anchor that is still being composed — i.e. one of its
    /// own ancestors. See the module doc-comment and SPEC.md §7.
    AliasCycle,
    /// An alias named an anchor that has not been defined.
    UnknownAlias,
    /// An explicit core-schema tag whose content does not match it, e.g.
    /// `!!int nope`.
    BadTaggedScalar,
    /// `Options.max_nodes` or `Options.max_depth` exceeded.
    TooManyNodes,
    TooDeep,
    /// `Options.reject_duplicate_keys` is set and a mapping repeated a key.
    DuplicateKey,
    /// Composing needed more than `Options.max_heap_bytes`.
    HeapBudgetExceeded,
    /// `Options.merge_keys`: a `<<` whose value is neither a mapping nor a
    /// sequence of mappings.
    InvalidMerge,
};

pub const Schema = enum { core, json, failsafe };

pub const Options = struct {
    /// Total composed nodes across the stream. Aliases share rather than copy,
    /// so this bounds real memory rather than expanded size.
    max_nodes: usize = 10_000_000,
    /// Nesting depth. The parser already refuses to nest past
    /// `scanner.max_depth` (4096), but the scanner and parser are iterative —
    /// they walk a flat event stream, never recursing per nesting level — so
    /// 4096 there is a sanity ceiling on documents, not a stack-safety bound.
    /// `composeNode` is this module's only stack-recursive stage (one Zig
    /// call frame per nesting level), so its bound is deliberately the
    /// stricter of the two, chosen independently for stack safety rather than
    /// matched to the scanner's number: a document nested between 1024 and
    /// 4096 levels deep tokenizes and parses cleanly, then is refused here.
    max_depth: usize = 1024,
    /// Reject a mapping that repeats a key instead of composing it.
    ///
    /// YAML 1.2.2 §3.2.1.1 restricts a mapping node's keys to be unique
    /// (fetched and read, https://yaml.org/spec/1.2.2/#3211-nodes:
    /// "The content of a mapping node is an unordered set of key/value node
    /// pairs, with the restriction that each of the keys is unique"), and the
    /// de-facto reference implementation for Go agrees in practice, not just
    /// on paper: `go-yaml/yaml` branch `v3`'s `decode.go` declares a
    /// `uniqueKeys bool` field that `newDecoder()` sets to `true`, and a
    /// repeated key makes the decoder append the type error `"line %d:
    /// mapping key %#v already defined at line %d"` — rejected by default,
    /// with permissiveness as the opt-out. (`yaml.v2` had it backwards —
    /// lenient unless the caller opted into `UnmarshalStrict` — so v2 is
    /// not the precedent; v3 is.) This composer follows v3's default:
    /// **`true`**, reject-by-default. Silent first/last-wins over a
    /// duplicate key is a classic shape for a bug or a smuggled-in
    /// disagreement between two consumers of the same document about which
    /// value won, so failing closed is the safer default.
    ///
    /// Set this `false` to opt into the permissive behaviour instead: every
    /// pair is preserved in wire order (see the `duplicate keys are
    /// preserved, not collapsed` test and `Value.mapping`'s doc comment),
    /// which is what lets `Value.get`'s first-wins convention be documented
    /// rather than silently disagreeing with, say, PyYAML's last-wins with
    /// no way for a caller to even notice. This exists for a caller that
    /// already owns the ambiguity itself — one that would rather see every
    /// duplicate pair (to resolve them its own way, or just to interoperate
    /// with a producer that emits them on purpose) than have the parse fail
    /// out from under it.
    reject_duplicate_keys: bool = true,
    /// Filled when the stream is malformed (`error.InvalidYaml`) or another
    /// error ends the composing: what went wrong and where, for
    /// `Diagnostic.write`. Left untouched on success.
    diagnostic: ?*Diagnostic = null,
    /// Resolve YAML 1.1 merge keys (yaml.org/type/merge.html): a plain,
    /// untagged `<<` (or one tagged `!!merge`) whose value is a mapping, or a
    /// sequence of mappings, contributes their pairs to the enclosing
    /// mapping, in place of the `<<` pair — except keys the mapping already
    /// has explicitly (they win, wherever they stand), and, across a
    /// sequence, keys an earlier mapping already gave. Not part of YAML 1.2,
    /// hence off by default: `<<` is then an ordinary string key. Merged keys
    /// are never duplicates; explicit ones are checked as before.
    merge_keys: bool = false,
    /// How an untagged plain scalar is resolved (YAML 1.2 §10): `.core` (default, §10.3),
    /// `.json` (§10.2: `null`, `true`/`false`, JSON-shaped numbers; any other plain scalar, the empty
    /// one included, stays a string where the spec says "error"), or `.failsafe` (§10.1: every plain
    /// scalar is a string). An explicit tag and a quoted scalar are resolved the same under all three.
    schema: Schema = .core,
    /// Most bytes the parse and the composed tree may request from the
    /// allocator; `error.HeapBudgetExceeded` past it. `null` means no budget.
    ///
    /// A1 F9: `max_nodes` bounds nodes, but the risk is bytes — a 500 890-byte
    /// sequence peaked at 59.6 MB live (119×), and the default `max_nodes`
    /// let roughly half a gigabyte build before firing. 64 MiB by default
    /// (safe default, `null` as the opt-out): a document within it at the
    /// worst measured amplification is still over half a megabyte of YAML.
    max_heap_bytes: ?usize = 64 * 1024 * 1024,
};

/// Counts the bytes requested through it and refuses past `limit`, so
/// `composeAllLeaky` can bound what a document costs in memory rather than
/// in nodes (`Options.max_heap_bytes`, A1 F9).
const Budget = struct {
    child: std.mem.Allocator,
    limit: usize,
    used: usize = 0,
    exceeded: bool = false,

    fn allocator(self: *Budget) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn reserve(self: *Budget, n: usize) bool {
        if (n > self.limit -| self.used) {
            self.exceeded = true;
            return false;
        }
        self.used += n;
        return true;
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        if (!self.reserve(len)) return null;
        return self.child.rawAlloc(len, a, ra) orelse {
            self.used -= len;
            return null;
        };
    }

    fn resize(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        const grow = new_len -| buf.len;
        if (grow > 0 and !self.reserve(grow)) return false;
        if (!self.child.rawResize(buf, a, new_len, ra)) {
            self.used -= grow;
            return false;
        }
        self.used -= buf.len -| new_len;
        return true;
    }

    fn remap(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        const grow = new_len -| buf.len;
        if (grow > 0 and !self.reserve(grow)) return null;
        const p = self.child.rawRemap(buf, a, new_len, ra) orelse {
            self.used -= grow;
            return null;
        };
        self.used -= buf.len -| new_len;
        return p;
    }

    fn free(ctx: *anyopaque, buf: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *Budget = @ptrCast(@alignCast(ctx));
        self.used -|= buf.len;
        self.child.rawFree(buf, a, ra);
    }
};

/// Hard ceiling this module enforces on `Options.max_depth`, regardless of
/// what a caller configures.
///
/// A1 audit F10: `composeNode` recurses one native call frame per nesting
/// level, and `account()` only ever compares `depth` against whatever the
/// caller put in `Options.max_depth` -- nothing stopped a caller from
/// raising it past `scanner.max_depth` (4096). That field looks like a
/// second, independent safety net, but it is not one: the scanner and
/// parser are iterative (a flat event stream, no per-level recursion), so
/// 4096 there is a sanity ceiling on documents, not a stack-safety bound.
/// Reaching that same depth in `composeNode`'s own recursion overflows
/// Debug's native stack -- SIGSEGV, not a catchable error -- well before
/// the scanner's cap would ever refuse the input. `dupEql` (used by the
/// duplicate-key check) has the identical shape: it also takes
/// `Options.max_depth` as its own recursion ceiling.
///
/// `1024`, the shipped default, is the one depth this module has actually
/// proven Debug-stack-safe: see `"composer depth boundary at the real
/// default (1024), not a toy override"` below, which composes exactly that
/// many levels without crashing. Clamping every caller-supplied
/// `max_depth` to this ceiling is therefore strictly safer than trusting
/// the field outright, and a no-op for every caller using the default or
/// anything smaller than it.
pub const max_safe_depth: usize = 1024;

/// A composed stream that owns its own arena. Mirrors `std.json.Parsed`: the
/// arena lives behind a pointer so the struct is freely movable.
pub const Composed = struct {
    arena: *std.heap.ArenaAllocator,
    /// One entry per document in the stream. A stream may legitimately have
    /// none (`...` alone), and an empty document's root is `.null`.
    documents: []const Value,

    pub fn deinit(self: Composed) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
    }
};

/// Compose every document in `source`. The returned `Composed` owns an arena;
/// call `deinit`. `source` is borrowed only for the duration of the call —
/// every byte reachable from a `Value` is copied into the arena.
pub fn composeAll(gpa: std.mem.Allocator, source: []const u8, options: Options) Error!Composed {
    const arena = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena);
    arena.* = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();

    const docs = try composeAllLeaky(arena.allocator(), source, options);
    return .{ .arena = arena, .documents = docs };
}

/// As `composeAll`, but allocating everything from `alloc` and freeing nothing.
/// Pass an arena you already own. Mirrors `std.json.parseFromSliceLeaky`.
pub fn composeAllLeaky(alloc: std.mem.Allocator, source: []const u8, options: Options) Error![]const Value {
    var budget: Budget = .{ .child = alloc, .limit = options.max_heap_bytes orelse 0 };
    const a = if (options.max_heap_bytes != null) budget.allocator() else alloc;

    var p = parser.Parser.init(a, source);
    defer p.deinit();

    var c: Composer = .{ .alloc = a, .p = &p, .options = options };
    return c.run() catch |e| {
        if (options.diagnostic) |d| d.* = Diagnostic.fromParser(&p, e);
        // An allocation the budget refused surfaces as whatever the failing
        // layer made of it; name the real cause.
        if (budget.exceeded) return error.HeapBudgetExceeded;
        return e;
    };
}

/// Compose a stream that must hold exactly one document, and return its root.
/// `error.ExpectedSingleDocument` for zero or several.
pub fn compose(gpa: std.mem.Allocator, source: []const u8, options: Options) (Error || error{ExpectedSingleDocument})!Single {
    const all = try composeAll(gpa, source, options);
    errdefer all.deinit();
    if (all.documents.len != 1) return error.ExpectedSingleDocument;
    return .{ .arena = all.arena, .root = all.documents[0] };
}

pub const Single = struct {
    arena: *std.heap.ArenaAllocator,
    root: Value,

    pub fn deinit(self: Single) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
    }
};

// ── the composer ────────────────────────────────────────────────────────────

/// An anchor's binding. `in_progress` is the cycle detector: it is true from
/// the moment a collection's anchor is registered until that collection is
/// closed, which is exactly the window in which an alias to it would be an
/// ancestor reference.
const Anchor = struct {
    name: []const u8,
    value: Value,
    in_progress: bool,
};

const Composer = struct {
    alloc: std.mem.Allocator,
    p: *parser.Parser,
    options: Options,
    anchors: std.ArrayList(Anchor) = .empty,
    /// Anchor name → index into `anchors`. Without it, both defining an anchor
    /// and resolving an alias scan the whole table, so a document is O(a²) in
    /// the number of anchors it declares — and nothing caps that number:
    /// `max_nodes` bounds nodes, and the cost here is comparisons. Measured
    /// before this index (ReleaseFast, best of 5): 8.7 / 35.5 / 142.5 ms at
    /// 2000 / 4000 / 8000 anchors = 4.0× per doubling, against 1.11 / 2.16 /
    /// 4.74 ms = 1.95× for the same document with the anchors removed. With
    /// it: 1.26 / 2.47 / 5.28 ms = 2.0×, i.e. 1.2× the anchor-free control
    /// instead of 30×. The array stays as the storage so slot indices (and
    /// `finishAnchor`) are unaffected.
    anchor_index: keyedhash.StringHashMap(usize) = .empty,
    /// SipHash key of the tables the document fills; drawn by `run`.
    hash_key: keyedhash.Key = .{ .bytes = @splat(0) },
    /// Anchor-table entries examined: one per lookup for the hash index, one
    /// per entry walked for a linear scan. Lets a regression test pin the
    /// complexity class with a deterministic number rather than a stopwatch.
    anchor_probes: usize = 0,
    /// `DupTracker`/`dupEql` steps across the whole document — see
    /// `DupTracker.checkAndInsert`'s doc comment. Same purpose as
    /// `anchor_probes`: a regression test pins the complexity class of the
    /// duplicate-key check (F1/F2/F3 in the A1 audit) on a deterministic
    /// number instead of a stopwatch.
    dup_probes: usize = 0,
    /// See `valueHash`; one memo for the whole composition.
    hash_memo: HashMemo = .empty,
    nodes: usize = 0,
    /// One-event pushback, so a collection can test for its end marker.
    peeked: ?Event = null,

    fn next(self: *Composer) Error!?Event {
        if (self.peeked) |e| {
            self.peeked = null;
            return e;
        }
        return self.p.next();
    }

    fn peek(self: *Composer) Error!?Event {
        if (self.peeked == null) self.peeked = try self.p.next();
        return self.peeked;
    }

    fn run(self: *Composer) Error![]const Value {
        self.hash_key = keyedhash.Key.local();
        var docs: std.ArrayList(Value) = .empty;

        const first = try self.next();
        if (first == null or first.? != .stream_start) return error.InvalidYaml;

        while (true) {
            const ev = (try self.next()) orelse break;
            switch (ev) {
                .stream_end => break,
                .document_start => {
                    // Anchors do not cross document boundaries (YAML 1.2 §3.2.2).
                    self.anchors.clearRetainingCapacity();
                    // `HashMap.clearRetainingCapacity` is O(capacity): after one
                    // document with many anchors it would be paid again for every
                    // later document, however small (sweep YS-2).
                    if (self.anchor_index.capacity() > 64) {
                        self.anchor_index = .empty;
                    } else {
                        self.anchor_index.clearRetainingCapacity();
                    }
                    const root = try self.composeNode(0);
                    const end = (try self.next()) orelse return error.InvalidYaml;
                    if (end != .document_end) return error.InvalidYaml;
                    try docs.append(self.alloc, root);
                },
                else => return error.InvalidYaml,
            }
        }
        return docs.items;
    }

    /// The recursion ceiling actually enforced: the caller's `max_depth`,
    /// clamped so it can never exceed `max_safe_depth` (A1 audit F10).
    /// `@min` only ever tightens a caller's setting, never loosens it.
    fn effectiveMaxDepth(self: *const Composer) usize {
        return @min(self.options.max_depth, max_safe_depth);
    }

    fn account(self: *Composer, depth: usize) Error!void {
        self.nodes += 1;
        if (self.nodes > self.options.max_nodes) return error.TooManyNodes;
        if (depth > self.effectiveMaxDepth()) return error.TooDeep;
    }

    /// Registers `name` before the node exists, so an alias inside the node
    /// sees `in_progress`. Returns the slot index for `finishAnchor`.
    fn beginAnchor(self: *Composer, name: ?[]const u8) Error!?usize {
        const n = name orelse return null;
        // A repeated anchor name rebinds it; later aliases see the newer node
        // (YAML 1.2 §3.2.2 — anchors are not required to be unique). A name
        // therefore occupies exactly one slot, which is what lets the index be
        // a plain name → slot map with no chaining.
        self.anchor_probes += 1;
        const gop = try self.anchor_index.getOrPutContext(self.alloc, n, .{ .key = self.hash_key });
        if (gop.found_existing) {
            const i = gop.value_ptr.*;
            self.anchors.items[i] = .{ .name = self.anchors.items[i].name, .value = .null, .in_progress = true };
            return i;
        }
        try self.anchors.append(self.alloc, .{ .name = n, .value = .null, .in_progress = true });
        gop.value_ptr.* = self.anchors.items.len - 1;
        return self.anchors.items.len - 1;
    }

    fn finishAnchor(self: *Composer, slot: ?usize, v: Value) void {
        const i = slot orelse return;
        self.anchors.items[i].value = v;
        self.anchors.items[i].in_progress = false;
    }

    fn composeNode(self: *Composer, depth: usize) Error!Value {
        try self.account(depth);
        const ev = (try self.next()) orelse return error.InvalidYaml;
        switch (ev) {
            .alias => |a| {
                self.anchor_probes += 1;
                const slot = self.anchor_index.getContext(a.anchor, .{ .key = self.hash_key }) orelse return error.UnknownAlias;
                const anc = self.anchors.items[slot];
                if (anc.in_progress) return error.AliasCycle;
                return anc.value;
            },
            .scalar => |s| {
                const slot = try self.beginAnchor(s.anchor);
                const v = try self.resolveScalar(s.value, s.style, s.tag);
                self.finishAnchor(slot, v);
                return v;
            },
            .sequence_start => |c| {
                const slot = try self.beginAnchor(c.anchor);
                var items: std.ArrayList(Value) = .empty;
                while (true) {
                    const nxt = (try self.peek()) orelse return error.InvalidYaml;
                    if (nxt == .sequence_end) {
                        _ = try self.next();
                        break;
                    }
                    try items.append(self.alloc, try self.composeNode(depth + 1));
                }
                if (c.tag) |t| {
                    if (std.mem.eql(u8, t, yaml11_set)) return error.BadTaggedScalar; // a set is a mapping
                    if (std.mem.eql(u8, t, yaml11_omap)) try self.checkOmap(items.items);
                }
                const v: Value = .{ .sequence = items.items };
                self.finishAnchor(slot, v);
                return v;
            },
            .mapping_start => |c| {
                const slot = try self.beginAnchor(c.anchor);
                var pairs: std.ArrayList(Pair) = .empty;
                var dup: DupTracker = .{ .hashes = &self.hash_memo, .hash_key = self.hash_key };
                defer dup.deinit(self.alloc);
                // Index in `pairs` of each `<<` pair (merge_keys only).
                var merges: std.ArrayList(usize) = .empty;
                while (true) {
                    const nxt = (try self.peek()) orelse return error.InvalidYaml;
                    if (nxt == .mapping_end) {
                        _ = try self.next();
                        break;
                    }
                    if (self.options.merge_keys and isMergeKey(nxt)) try merges.append(self.alloc, pairs.items.len);
                    const k = try self.composeNode(depth + 1);
                    const val = try self.composeNode(depth + 1);
                    if (self.options.reject_duplicate_keys) {
                        if (try dup.checkAndInsert(self.alloc, k, self.effectiveMaxDepth(), &self.dup_probes)) return error.DuplicateKey;
                    }
                    try pairs.append(self.alloc, .{ .key = k, .value = val });
                }
                if (c.tag) |t| {
                    if (std.mem.eql(u8, t, yaml11_omap)) return error.BadTaggedScalar; // an omap is a sequence
                    if (std.mem.eql(u8, t, yaml11_set)) try checkSet(pairs.items);
                }
                const v: Value = .{ .mapping = if (merges.items.len == 0) pairs.items else try self.applyMerges(pairs.items, merges.items) };
                self.finishAnchor(slot, v);
                return v;
            },
            else => return error.InvalidYaml,
        }
    }

    /// The pairs of a mapping with every `<<` pair (at `merges`) replaced by
    /// the pairs it merges in. Keys are compared by data-model equality
    /// through a `DupTracker`: every explicit key first, then each candidate
    /// in merge order — one hash probe per scalar key, so merging a large
    /// shared anchor into many mappings costs time linear in what is added
    /// (and what is added is charged to `max_heap_bytes`).
    fn applyMerges(self: *Composer, pairs: []const Pair, merges: []const usize) Error![]const Pair {
        var seen: DupTracker = .{ .hashes = &self.hash_memo, .hash_key = self.hash_key };
        defer seen.deinit(self.alloc);
        var m: usize = 0;
        for (pairs, 0..) |p, i| {
            if (m < merges.len and merges[m] == i) {
                m += 1;
                continue;
            }
            _ = try seen.checkAndInsert(self.alloc, p.key, self.effectiveMaxDepth(), &self.dup_probes);
        }
        var out: std.ArrayList(Pair) = .empty;
        m = 0;
        for (pairs, 0..) |p, i| {
            if (!(m < merges.len and merges[m] == i)) {
                try out.append(self.alloc, p);
                continue;
            }
            m += 1;
            const sources: []const Value = switch (p.value) {
                .mapping => (&p.value)[0..1],
                .sequence => |items| items,
                else => return error.InvalidMerge,
            };
            for (sources) |src| {
                const src_pairs = switch (src) {
                    .mapping => |sp| sp,
                    else => return error.InvalidMerge,
                };
                for (src_pairs) |sp| {
                    if (!try seen.checkAndInsert(self.alloc, sp.key, self.effectiveMaxDepth(), &self.dup_probes))
                        try out.append(self.alloc, sp);
                }
            }
        }
        return out.items;
    }

    /// `!!omap` (YAML 1.1 type spec): a sequence of single-pair mappings with
    /// no repeated key across the whole sequence. The value stays a sequence.
    fn checkOmap(self: *Composer, items: []const Value) Error!void {
        var seen: DupTracker = .{ .hashes = &self.hash_memo, .hash_key = self.hash_key };
        defer seen.deinit(self.alloc);
        for (items) |it| {
            const pairs = switch (it) {
                .mapping => |m| m,
                else => return error.BadTaggedScalar,
            };
            if (pairs.len != 1) return error.BadTaggedScalar;
            if (try seen.checkAndInsert(self.alloc, pairs[0].key, self.effectiveMaxDepth(), &self.dup_probes))
                return error.BadTaggedScalar;
        }
    }

    fn resolveScalar(self: *Composer, text: []const u8, style: parser.ScalarStyle, tag: ?[]const u8) Error!Value {
        const owned = try self.alloc.dupe(u8, text);
        if (tag) |t| return resolveTagged(self.alloc, owned, t);
        // Only *plain* scalars are resolved by the schema. A quoted, literal or
        // folded scalar is a string however it reads — `"true"` is not a bool
        // (YAML 1.2 §10.2.2).
        if (style != .plain) return .{ .string = owned };
        return switch (self.options.schema) {
            .core => resolvePlain(owned),
            .json => resolveJson(owned),
            .failsafe => .{ .string = owned },
        };
    }
};

/// A merge key: the plain scalar `<<` with no tag, or any scalar tagged
/// `tag:yaml.org,2002:merge`. A quoted `"<<"` is an ordinary string.
fn isMergeKey(ev: Event) bool {
    return switch (ev) {
        .scalar => |s| if (s.tag) |t|
            std.mem.eql(u8, t, "tag:yaml.org,2002:merge")
        else
            s.style == .plain and std.mem.eql(u8, s.value, "<<"),
        else => false,
    };
}

// ── core schema resolution (YAML 1.2 §10.2.2) ───────────────────────────────

const core_null = "tag:yaml.org,2002:null";
const core_bool = "tag:yaml.org,2002:bool";
const core_int = "tag:yaml.org,2002:int";
const core_float = "tag:yaml.org,2002:float";
const core_str = "tag:yaml.org,2002:str";

/// An explicit tag overrides schema resolution. A tag this schema does not know
/// — `!foo`, `!<!bar>`, `tag:example.com,2000:app/light` — leaves the scalar as
/// its literal text: only the application that defined the tag can say what it
/// means, and guessing would be worse than handing over the bytes. The suite
/// agrees (`5TYM`, `CC74`, `6WLZ`, `7FWL` all expect the raw string).
fn resolveTagged(alloc: std.mem.Allocator, text: []const u8, tag: []const u8) Error!Value {
    if (std.mem.eql(u8, tag, core_str)) return .{ .string = text };
    if (std.mem.eql(u8, tag, core_null)) return .null;
    if (std.mem.eql(u8, tag, core_bool)) {
        return parseBool(text) orelse error.BadTaggedScalar;
    }
    if (std.mem.eql(u8, tag, core_int)) {
        if (!isIntShape(text)) return error.BadTaggedScalar;
        // Same rule as untagged: an int too large for `i64` keeps its text
        // rather than being reinterpreted.
        return parseInt(text) orelse .{ .string = text };
    }
    if (std.mem.eql(u8, tag, core_float)) {
        // `parseFloat` already accepts an integer-shaped body, so `!!float 1`
        // is the float 1.0 without a separate integer path.
        return parseFloat(text) orelse error.BadTaggedScalar;
    }
    if (std.mem.eql(u8, tag, yaml11_binary)) {
        // Validated, then kept as its base64 text, as the suite expects
        // (565N's in.json); `decodeBinary` gives the bytes. Keeping the text
        // also keeps `.string` printable for `emit`.
        const bytes = try decodeBinary(alloc, text);
        alloc.free(bytes);
        return .{ .string = text };
    }
    if (std.mem.eql(u8, tag, yaml11_timestamp)) {
        // Validated, then kept as its text (the `Value` model has no
        // timestamp variant); `parseTimestamp` gives the fields.
        _ = parseTimestamp(text) orelse return error.BadTaggedScalar;
        return .{ .string = text };
    }
    // A scalar can be neither a set (mapping) nor an omap (sequence).
    if (std.mem.eql(u8, tag, yaml11_set) or std.mem.eql(u8, tag, yaml11_omap)) return error.BadTaggedScalar;
    return .{ .string = text };
}

// ── YAML 1.1 `!!binary` and `!!timestamp` (explicit tags only) ──────────────
// (`!!set` / `!!omap` below are collection tags: validated in `composeNode`.)

const yaml11_set = "tag:yaml.org,2002:set";
const yaml11_omap = "tag:yaml.org,2002:omap";

/// `!!set` (YAML 1.1 type spec): a mapping whose values are all null. Key
/// uniqueness is the ordinary mapping rule (`reject_duplicate_keys`). The value
/// stays a mapping.
fn checkSet(pairs: []const Pair) Error!void {
    for (pairs) |p| if (!p.value.isNull()) return error.BadTaggedScalar;
}

const yaml11_binary = "tag:yaml.org,2002:binary";
const yaml11_timestamp = "tag:yaml.org,2002:timestamp";

/// `!!binary`: standard base64 (padding required) with ASCII whitespace
/// (space, tab, CR, LF) ignored anywhere, per the YAML 1.1 type spec. Returns
/// the decoded bytes, owned by the caller (`alloc`); bad base64 is
/// `BadTaggedScalar`. A `!!binary` scalar's `.string` is its text, checked by
/// this on load.
pub fn decodeBinary(alloc: std.mem.Allocator, text: []const u8) Error![]const u8 {
    const clean = try alloc.alloc(u8, text.len);
    defer alloc.free(clean);
    var n: usize = 0;
    for (text) |c| switch (c) {
        ' ', '\t', '\r', '\n' => {},
        else => {
            clean[n] = c;
            n += 1;
        },
    };
    const dec = std.base64.standard.Decoder;
    const size = dec.calcSizeForSlice(clean[0..n]) catch return error.BadTaggedScalar;
    const out = try alloc.alloc(u8, size);
    errdefer alloc.free(out);
    dec.decode(out, clean[0..n]) catch return error.BadTaggedScalar;
    return out;
}

/// The fields of a YAML 1.1 `!!timestamp`.
pub const Timestamp = struct {
    year: u16,
    month: u8,
    day: u8,
    hour: u8 = 0,
    minute: u8 = 0,
    second: u8 = 0,
    /// Fraction of a second in nanoseconds (digits past the 9th are dropped).
    nanosecond: u32 = 0,
    /// Offset from UTC in minutes (`Z` is 0); null when the text has no zone
    /// (YAML 1.1: UTC) and for a date-only value.
    utc_offset_minutes: ?i32 = null,
};

fn digits(s: []const u8, i: *usize, min: usize, max: usize) ?u32 {
    var n: usize = 0;
    var v: u32 = 0;
    while (i.* + n < s.len and n < max and s[i.* + n] >= '0' and s[i.* + n] <= '9') : (n += 1)
        v = v * 10 + (s[i.* + n] - '0');
    if (n < min) return null;
    i.* += n;
    return v;
}

fn skipBlank(s: []const u8, i: *usize) usize {
    const st = i.*;
    while (i.* < s.len and (s[i.*] == ' ' or s[i.*] == '\t')) i.* += 1;
    return i.* - st;
}

/// Parse the YAML 1.1 timestamp grammar: `YYYY-MM-DD`, or
/// `YYYY-M(M)-D(D)` + (`T`/`t`/blanks) + `H(H):MM:SS` + optional `.fraction`
/// + optional zone after optional blanks (`Z`, or `±H(H)` / `±H(H):MM`).
/// Calendar ranges are checked (month, day of month incl. leap years, hour
/// < 24, minute and second < 60, zone hours < 24); null on any mismatch.
pub fn parseTimestamp(text: []const u8) ?Timestamp {
    var i: usize = 0;
    const y = digits(text, &i, 4, 4) orelse return null;
    if (i >= text.len or text[i] != '-') return null;
    i += 1;
    const date_only_len = i + 5; // "MM-DD"
    const mo = digits(text, &i, 1, 2) orelse return null;
    if (i >= text.len or text[i] != '-') return null;
    i += 1;
    const d = digits(text, &i, 1, 2) orelse return null;
    var t: Timestamp = .{ .year = @intCast(y), .month = @intCast(mo), .day = @intCast(d) };
    if (mo < 1 or mo > 12 or d < 1) return null;
    const leap = (y % 4 == 0 and y % 100 != 0) or y % 400 == 0;
    const dim = [_]u8{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (d > dim[mo - 1]) return null;
    if (i == text.len) {
        // The date-only form is the strict `NN-NN`.
        return if (i == date_only_len) t else null;
    }
    if (text[i] == 'T' or text[i] == 't') {
        i += 1;
    } else if (skipBlank(text, &i) == 0) return null;
    const h = digits(text, &i, 1, 2) orelse return null;
    if (i >= text.len or text[i] != ':') return null;
    i += 1;
    const mi = digits(text, &i, 2, 2) orelse return null;
    if (i >= text.len or text[i] != ':') return null;
    i += 1;
    const se = digits(text, &i, 2, 2) orelse return null;
    if (h > 23 or mi > 59 or se > 59) return null;
    t.hour = @intCast(h);
    t.minute = @intCast(mi);
    t.second = @intCast(se);
    if (i < text.len and text[i] == '.') {
        i += 1;
        var scale: u32 = 100_000_000;
        while (i < text.len and text[i] >= '0' and text[i] <= '9') : (i += 1) {
            t.nanosecond += (text[i] - '0') * scale;
            scale /= 10; // reaches 0 after 9 digits; the rest are dropped
        }
    }
    if (i == text.len) return t;
    _ = skipBlank(text, &i);
    if (i < text.len and text[i] == 'Z') {
        i += 1;
        t.utc_offset_minutes = 0;
    } else if (i < text.len and (text[i] == '+' or text[i] == '-')) {
        const neg = text[i] == '-';
        i += 1;
        const zh = digits(text, &i, 1, 2) orelse return null;
        var zm: u32 = 0;
        if (i < text.len and text[i] == ':') {
            i += 1;
            zm = digits(text, &i, 2, 2) orelse return null;
        }
        if (zh > 23 or zm > 59) return null;
        const off: i32 = @intCast(zh * 60 + zm);
        t.utc_offset_minutes = if (neg) -off else off;
    } else return null;
    return if (i == text.len) t else null;
}

/// The core schema's resolution order for an untagged plain scalar:
/// null, then bool, then int, then float, then str (§10.2.2).
///
/// This is the **1.2 core** schema, not 1.1: no `yes`/`no`/`on`/`off` booleans,
/// no sexagesimals, no bare-leading-zero octal (`0777` is decimal 777), and
/// octal is spelled `0o`.
fn resolvePlain(text: []const u8) Value {
    if (parseNull(text)) return .null;
    if (parseBool(text)) |b| return b;
    // Int is tested by *shape* first, and a shape match never falls through to
    // float. It would otherwise: `parseFloat` accepts bare digits, so an
    // integer too large for `i64` would silently become
    // `1.2345678901234568e29` — a lossy reinterpretation of a value the schema
    // says is an integer. Keeping the exact text is the honest answer.
    if (isIntShape(text)) return parseInt(text) orelse .{ .string = text };
    if (parseFloat(text)) |f| return f;
    return .{ .string = text };
}

/// The JSON schema (§10.2.2): `null`, `true`, `false`, `-?(0|[1-9][0-9]*)` and
/// `-?(0|[1-9][0-9]*)(\.[0-9]*)?([eE][-+]?[0-9]+)?`; everything else is kept as a string.
fn resolveJson(text: []const u8) Value {
    if (std.mem.eql(u8, text, "null")) return .null;
    if (std.mem.eql(u8, text, "true")) return .{ .bool = true };
    if (std.mem.eql(u8, text, "false")) return .{ .bool = false };
    var i: usize = if (text.len > 0 and text[0] == '-') 1 else 0;
    const int_start = i;
    while (i < text.len and std.ascii.isDigit(text[i])) i += 1;
    const n_digits = i - int_start;
    if (n_digits == 0 or (n_digits > 1 and text[int_start] == '0')) return .{ .string = text };
    if (i == text.len) return parseInt(text) orelse .{ .string = text }; // too big for i64: the text, as in core
    if (text[i] == '.') {
        i += 1;
        while (i < text.len and std.ascii.isDigit(text[i])) i += 1;
    }
    if (i < text.len and (text[i] == 'e' or text[i] == 'E')) {
        i += 1;
        if (i < text.len and (text[i] == '-' or text[i] == '+')) i += 1;
        const exp_start = i;
        while (i < text.len and std.ascii.isDigit(text[i])) i += 1;
        if (i == exp_start) return .{ .string = text };
    }
    if (i != text.len) return .{ .string = text };
    return parseFloat(text) orelse .{ .string = text };
}

fn parseNull(t: []const u8) bool {
    return t.len == 0 or
        std.mem.eql(u8, t, "~") or
        std.mem.eql(u8, t, "null") or
        std.mem.eql(u8, t, "Null") or
        std.mem.eql(u8, t, "NULL");
}

fn parseBool(t: []const u8) ?Value {
    if (std.mem.eql(u8, t, "true") or std.mem.eql(u8, t, "True") or std.mem.eql(u8, t, "TRUE"))
        return .{ .bool = true };
    if (std.mem.eql(u8, t, "false") or std.mem.eql(u8, t, "False") or std.mem.eql(u8, t, "FALSE"))
        return .{ .bool = false };
    return null;
}

/// `[-+]? [0-9]+` | `0o [0-7]+` | `0x [0-9a-fA-F]+`
///
/// A value that matches but does not fit an `i64` stays a **string** holding
/// the original text — see SPEC.md §9. No suite case exercises it; the unit
/// test below pins the behaviour so it cannot change by accident.
fn isIntShape(t: []const u8) bool {
    if (t.len == 0) return false;
    if (std.mem.startsWith(u8, t, "0o")) {
        if (t.len == 2) return false;
        for (t[2..]) |c| if (c < '0' or c > '7') return false;
        return true;
    }
    if (std.mem.startsWith(u8, t, "0x")) {
        if (t.len == 2) return false;
        for (t[2..]) |c| if (!std.ascii.isHex(c)) return false;
        return true;
    }
    var i: usize = 0;
    if (t[0] == '-' or t[0] == '+') i = 1;
    if (i >= t.len) return false;
    for (t[i..]) |c| if (!std.ascii.isDigit(c)) return false;
    return true;
}

/// Null both for "not an integer" and for "an integer that does not fit
/// `i64`"; callers distinguish with `isIntShape`.
fn parseInt(t: []const u8) ?Value {
    if (!isIntShape(t)) return null;
    const v = if (std.mem.startsWith(u8, t, "0o"))
        std.fmt.parseInt(i64, t[2..], 8) catch return null
    else if (std.mem.startsWith(u8, t, "0x"))
        std.fmt.parseInt(i64, t[2..], 16) catch return null
    else
        std.fmt.parseInt(i64, t, 10) catch return null;
    return .{ .int = v };
}

/// `[-+]? ( \.[0-9]+ | [0-9]+ ( \.[0-9]* )? ) ( [eE] [-+]? [0-9]+ )?`
/// | `[-+]? ( \.inf | \.Inf | \.INF )` | `\.nan | \.NaN | \.NAN`
///
/// The shape is validated here rather than delegated to `std.fmt.parseFloat`,
/// which is far more permissive: it would accept bare `inf`, `nan` and hex
/// floats, none of which the core schema resolves as numbers.
fn parseFloat(t: []const u8) ?Value {
    if (std.mem.eql(u8, t, ".nan") or std.mem.eql(u8, t, ".NaN") or std.mem.eql(u8, t, ".NAN"))
        return .{ .float = std.math.nan(f64) };

    var s = t;
    var neg = false;
    if (s.len > 0 and (s[0] == '-' or s[0] == '+')) {
        neg = s[0] == '-';
        s = s[1..];
    }
    if (std.mem.eql(u8, s, ".inf") or std.mem.eql(u8, s, ".Inf") or std.mem.eql(u8, s, ".INF"))
        return .{ .float = if (neg) -std.math.inf(f64) else std.math.inf(f64) };

    // mantissa
    var i: usize = 0;
    var saw_digit = false;
    if (i < s.len and s[i] == '.') {
        i += 1;
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == start) return null; // `.` alone, or `.e5`
        saw_digit = true;
    } else {
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == start) return null;
        saw_digit = true;
        if (i < s.len and s[i] == '.') {
            i += 1;
            while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        }
    }
    if (!saw_digit) return null;
    // exponent
    if (i < s.len and (s[i] == 'e' or s[i] == 'E')) {
        i += 1;
        if (i < s.len and (s[i] == '-' or s[i] == '+')) i += 1;
        const start = i;
        while (i < s.len and std.ascii.isDigit(s[i])) i += 1;
        if (i == start) return null;
    }
    if (i != s.len) return null;

    const f = std.fmt.parseFloat(f64, t) catch return null;
    return .{ .float = f };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn single(src: []const u8) !Single {
    return compose(testing.allocator, src, .{});
}

test "core schema resolves the five kinds" {
    const r = try single("a: null\nb: true\nc: 42\nd: 0.5\ne: hello\n");
    defer r.deinit();
    try testing.expect(r.root.get("a").?.isNull());
    try testing.expectEqual(true, r.root.get("b").?.bool);
    try testing.expectEqual(@as(i64, 42), r.root.get("c").?.int);
    try testing.expectEqual(@as(f64, 0.5), r.root.get("d").?.float);
    try testing.expectEqualStrings("hello", r.root.get("e").?.string);
}

test "every core-schema spelling, including the ones no oracle reaches" {
    // ⭐ Nothing else pins these. The suite has no case where a bare `~` or a
    // capitalised `NULL`/`True` is a resolved scalar with a JSON oracle beside
    // it, and JSON cannot express infinity or NaN at all — so for half of these
    // an external vector does not merely happen to be missing, it cannot exist.
    //
    // Not a hypothetical gap: making `~` resolve to a string instead of null
    // left all 39 test blocks AND all 402 suite cases green.
    const r = try single(
        \\a: ~
        \\b: Null
        \\c: NULL
        \\d: True
        \\e: TRUE
        \\f: False
        \\g: FALSE
        \\h: .Inf
        \\i: .INF
        \\j: -.Inf
        \\k: .NaN
        \\l: .NAN
        \\
    );
    defer r.deinit();
    try testing.expect(r.root.get("a").?.isNull());
    try testing.expect(r.root.get("b").?.isNull());
    try testing.expect(r.root.get("c").?.isNull());
    try testing.expectEqual(true, r.root.get("d").?.bool);
    try testing.expectEqual(true, r.root.get("e").?.bool);
    try testing.expectEqual(false, r.root.get("f").?.bool);
    try testing.expectEqual(false, r.root.get("g").?.bool);
    try testing.expect(std.math.isPositiveInf(r.root.get("h").?.float));
    try testing.expect(std.math.isPositiveInf(r.root.get("i").?.float));
    try testing.expect(std.math.isNegativeInf(r.root.get("j").?.float));
    try testing.expect(std.math.isNan(r.root.get("k").?.float));
    try testing.expect(std.math.isNan(r.root.get("l").?.float));
}

test "core schema is 1.2, not 1.1" {
    const r = try single("a: yes\nb: no\nc: on\nd: off\ne: 0777\nf: 1:30\n");
    defer r.deinit();
    // 1.1 would make these booleans; the core schema does not.
    try testing.expectEqualStrings("yes", r.root.get("a").?.string);
    try testing.expectEqualStrings("no", r.root.get("b").?.string);
    try testing.expectEqualStrings("on", r.root.get("c").?.string);
    try testing.expectEqualStrings("off", r.root.get("d").?.string);
    // 1.1 would read this as octal 511; core schema says decimal.
    try testing.expectEqual(@as(i64, 777), r.root.get("e").?.int);
    // 1.1 sexagesimal; core schema says string.
    try testing.expectEqualStrings("1:30", r.root.get("f").?.string);
}

test "only plain scalars are resolved" {
    const r = try single("a: \"true\"\nb: '42'\nc: |\n  null\n");
    defer r.deinit();
    try testing.expectEqualStrings("true", r.root.get("a").?.string);
    try testing.expectEqualStrings("42", r.root.get("b").?.string);
    try testing.expectEqualStrings("null\n", r.root.get("c").?.string);
}

test "int forms and float forms" {
    const r = try single("a: 0x1F\nb: 0o17\nc: -7\nd: +7\ne: 1e3\nf: .5\ng: 1998.\nh: .inf\ni: -.inf\n");
    defer r.deinit();
    try testing.expectEqual(@as(i64, 31), r.root.get("a").?.int);
    try testing.expectEqual(@as(i64, 15), r.root.get("b").?.int);
    try testing.expectEqual(@as(i64, -7), r.root.get("c").?.int);
    try testing.expectEqual(@as(i64, 7), r.root.get("d").?.int);
    try testing.expectEqual(@as(f64, 1000), r.root.get("e").?.float);
    try testing.expectEqual(@as(f64, 0.5), r.root.get("f").?.float);
    try testing.expectEqual(@as(f64, 1998), r.root.get("g").?.float);
    try testing.expect(std.math.isPositiveInf(r.root.get("h").?.float));
    try testing.expect(std.math.isNegativeInf(r.root.get("i").?.float));
}

test ".nan resolves to a float NaN" {
    // No suite case covers `.inf`/`.nan` at all — the JSON oracle cannot
    // express them — so these are pinned here or nowhere.
    const r = try single("x: .nan\n");
    defer r.deinit();
    try testing.expect(std.math.isNan(r.root.get("x").?.float));
}

test "near-miss numbers stay strings" {
    const r = try single("a: 1e\nb: .\nc: 0x\nd: 0o9\ne: inf\nf: nan\ng: 1_000\nh: +-3\n");
    defer r.deinit();
    for ([_][]const u8{ "a", "b", "c", "d", "e", "f", "g", "h" }) |k| {
        try testing.expect(r.root.get(k).? == .string);
    }
}

test "an integer too large for i64 stays a string holding its text" {
    // Documented limitation (SPEC.md §9): no suite case exercises it, so this
    // test is the only thing keeping the behaviour deliberate.
    const r = try single("x: 123456789012345678901234567890\n");
    defer r.deinit();
    try testing.expectEqualStrings("123456789012345678901234567890", r.root.get("x").?.string);
}

test "explicit tags override resolution" {
    const r = try single("a: !!str 42\nb: !!int 7\nc: !!float 1\nd: !!bool true\ne: !!null x\n");
    defer r.deinit();
    try testing.expectEqualStrings("42", r.root.get("a").?.string);
    try testing.expectEqual(@as(i64, 7), r.root.get("b").?.int);
    try testing.expectEqual(@as(f64, 1), r.root.get("c").?.float);
    try testing.expectEqual(true, r.root.get("d").?.bool);
    try testing.expect(r.root.get("e").?.isNull());
}

test "an unknown tag leaves the literal text" {
    const r = try single("x: !mytag 42\n");
    defer r.deinit();
    try testing.expectEqualStrings("42", r.root.get("x").?.string);
}

test "a core tag whose body does not match is rejected" {
    try testing.expectError(error.BadTaggedScalar, single("x: !!int nope\n"));
    try testing.expectError(error.BadTaggedScalar, single("x: !!bool maybe\n"));
}

test "!!binary keeps its text; decodeBinary gives the bytes, ignoring whitespace" {
    const r = try single("a: !!binary |\n  R0lG\n  ODlh\nb: !!binary \"aGVs bG8=\"\nc: !!binary \"\"\n");
    defer r.deinit();
    try testing.expectEqualStrings("R0lG\nODlh\n", r.root.get("a").?.string);
    try testing.expectEqualStrings("aGVs bG8=", r.root.get("b").?.string);
    const a = try decodeBinary(testing.allocator, r.root.get("a").?.string);
    defer testing.allocator.free(a);
    try testing.expectEqualStrings("GIF89a", a);
    const b = try decodeBinary(testing.allocator, r.root.get("b").?.string);
    defer testing.allocator.free(b);
    try testing.expectEqualStrings("hello", b);
    try testing.expectEqualStrings("", r.root.get("c").?.string);
}

test "!!binary refuses malformed base64" {
    try testing.expectError(error.BadTaggedScalar, single("x: !!binary 'aGVsbG8'\n")); // no padding
    try testing.expectError(error.BadTaggedScalar, single("x: !!binary 'a*b='\n"));
    try testing.expectError(error.BadTaggedScalar, single("x: !!binary 'a'\n"));
}

test "!!timestamp: YAML 1.1 type-spec examples compose" {
    const r = try single("a: !!timestamp 2001-12-15T02:59:43.1Z\nb: !!timestamp 2001-12-14t21:59:43.10-05:00\n" ++
        "c: !!timestamp 2001-12-14 21:59:43.10 -5\nd: !!timestamp 2001-12-15 2:59:43.10\ne: !!timestamp 2002-12-14\n");
    defer r.deinit();
    try testing.expectEqualStrings("2001-12-15T02:59:43.1Z", r.root.get("a").?.string);
    try testing.expect(r.root.get("e") != null);
}

test "parseTimestamp fields" {
    const a = parseTimestamp("2001-12-15T02:59:43.1Z").?;
    try testing.expectEqual(@as(u16, 2001), a.year);
    try testing.expectEqual(@as(u8, 12), a.month);
    try testing.expectEqual(@as(u8, 15), a.day);
    try testing.expectEqual(@as(u8, 2), a.hour);
    try testing.expectEqual(@as(u8, 59), a.minute);
    try testing.expectEqual(@as(u8, 43), a.second);
    try testing.expectEqual(@as(u32, 100_000_000), a.nanosecond);
    try testing.expectEqual(@as(?i32, 0), a.utc_offset_minutes);
    const b = parseTimestamp("2001-12-14t21:59:43.10-05:00").?;
    try testing.expectEqual(@as(?i32, -300), b.utc_offset_minutes);
    try testing.expectEqual(@as(u32, 100_000_000), b.nanosecond);
    const c = parseTimestamp("2001-12-14 21:59:43.10 -5").?; // blank before the zone, as in the type spec
    try testing.expectEqual(@as(?i32, -300), c.utc_offset_minutes);
    const c2 = parseTimestamp("2001-12-14 21:59:43.10-5").?;
    try testing.expectEqual(@as(?i32, -300), c2.utc_offset_minutes);
    const z = parseTimestamp("2001-12-14 21:59:43 \tZ").?;
    try testing.expectEqual(@as(?i32, 0), z.utc_offset_minutes);
    const d = parseTimestamp("2001-12-15 2:59:43.10").?;
    try testing.expectEqual(@as(u8, 2), d.hour);
    try testing.expectEqual(@as(?i32, null), d.utc_offset_minutes);
    const e = parseTimestamp("2002-12-14").?;
    try testing.expectEqual(@as(u8, 14), e.day);
    try testing.expectEqual(@as(u32, 123456789), parseTimestamp("2001-01-01T00:00:00.1234567891Z").?.nanosecond);
    try testing.expect(parseTimestamp("2024-02-29") != null);
}

test "parseTimestamp refuses malformed values" {
    const bad = [_][]const u8{
        "",                          "2001",                "2001-12",             "2001-1-5",            "2001-13-01",          "2001-00-10",        "2001-12-32",            "2023-02-29",
        "1900-02-29",                "2001-12-15T",         "2001-12-15T25:00:00", "2001-12-15T02:60:00", "2001-12-15T02:00:60", "2001-12-15T2:5:00", "2001-12-15T02:59:43Zx", "2001-12-15T02:59:43+24",
        "2001-12-15T02:59:43+05:60", "2001-12-15x02:59:43", "01-12-15",            "2001-12-15 ",
    };
    for (bad) |b| try testing.expect(parseTimestamp(b) == null);
    try testing.expectError(error.BadTaggedScalar, single("x: !!timestamp yesterday\n"));
    try testing.expectError(error.BadTaggedScalar, single("x: !!timestamp 2001-13-01\n"));
}

test "!!set is a mapping of null values" {
    const r = try single("a: !!set {x, y: , ? z}\nb: !!set\n  ? p\n  ? q\nc: !!set {}\n");
    defer r.deinit();
    const a = r.root.get("a").?.mapping;
    try testing.expectEqual(@as(usize, 3), a.len);
    for (a) |p| try testing.expect(p.value.isNull());
    try testing.expectEqual(@as(usize, 2), r.root.get("b").?.mapping.len);
    try testing.expectEqual(@as(usize, 0), r.root.get("c").?.mapping.len);
    try testing.expectError(error.BadTaggedScalar, single("a: !!set {x: 1}\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!set [x, y]\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!set {x, y: z}\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!set scalar\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!omap scalar\n"));
}

test "!!omap is a sequence of single-pair mappings with unique keys" {
    const r = try single("a: !!omap\n  - x: 1\n  - y: 2\nb: !!omap []\nc: !!omap [{k: v}]\n");
    defer r.deinit();
    const a = r.root.get("a").?.sequence;
    try testing.expectEqual(@as(usize, 2), a.len);
    try testing.expectEqual(@as(i64, 2), a[1].get("y").?.int);
    try testing.expectEqual(@as(usize, 0), r.root.get("b").?.sequence.len);
    try testing.expectError(error.BadTaggedScalar, single("a: !!omap {x: 1}\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!omap [x, y]\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!omap [{x: 1, y: 2}]\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!omap [{}]\n"));
    try testing.expectError(error.BadTaggedScalar, single("a: !!omap [{x: 1}, {x: 2}]\n"));
}

test "aliases share the anchored node" {
    const r = try single("a: &x [1, 2]\nb: *x\n");
    defer r.deinit();
    const a = r.root.get("a").?.sequence;
    const b = r.root.get("b").?.sequence;
    // Same slice, not a copy — this is the billion-laughs defence.
    try testing.expectEqual(a.ptr, b.ptr);
}

test "an alias to an ancestor is a cycle and is rejected" {
    try testing.expectError(error.AliasCycle, single("&a [ *a ]\n"));
    try testing.expectError(error.AliasCycle, single("&m { self: *m }\n"));
    // Nested a few levels down is still an ancestor.
    try testing.expectError(error.AliasCycle, single("&a [ [ [ *a ] ] ]\n"));
}

test "a sibling alias is not a cycle" {
    const r = try single("- &a [1]\n- [ *a ]\n");
    defer r.deinit();
    try testing.expectEqual(@as(usize, 2), r.root.sequence.len);
}

test "an undefined alias is rejected" {
    try testing.expectError(error.UnknownAlias, single("x: *nope\n"));
}

test "anchors do not cross documents" {
    try testing.expectError(error.UnknownAlias, single("--- &a 1\n--- *a\n"));
}

test "mapping keys may be non-strings and are kept in order" {
    const r = try single("? [a, b]\n: v\n1: one\n");
    defer r.deinit();
    const m = r.root.mapping;
    try testing.expectEqual(@as(usize, 2), m.len);
    try testing.expect(m[0].key == .sequence);
    try testing.expectEqual(@as(i64, 1), m[1].key.int);
    try testing.expectEqualStrings("one", m[1].value.string);
}

test "a repeated mapping key is rejected by default" {
    // `single()` passes `.{}` — the *default* Options, no opt-out named.
    // This is the reject-by-default contract itself: see the citation on
    // `Options.reject_duplicate_keys` (go-yaml/yaml v3's `uniqueKeys: true`).
    try testing.expectError(error.DuplicateKey, single("admin: false\nother: 1\nadmin: true\n"));
    // A document with no repeated key still composes under the default.
    const r = try single("admin: false\nother: 1\n");
    defer r.deinit();
    try testing.expectEqual(@as(usize, 2), r.root.mapping.len);
}

test "F1 (A1/yaml.md): the duplicate-key check does not walk the alias DAG as a tree" {
    // `a{i}` aliases `a{i-1}` TWICE (`[*a{i-1}, *a{i-1}]`) -- the classic
    // billion-laughs shape. Two explicit keys both alias `a{n-1}`, so the
    // duplicate-key check must compare them. Before the fix this was
    // `valueEql`'s unmemoized recursion, which re-walked the shared subtree
    // once per alias occurrence: 2^n comparisons for n levels (measured:
    // 13.4 s at n=30, 666 bytes). `dupEql`'s pointer-identity fast path
    // resolves this specific shape in O(1) -- both keys resolve to the exact
    // same anchor slot, so `av.ptr == b.ptr` fires before any recursion.
    const gpa = testing.allocator;
    const n = 20;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "a0: &a0 [x, x]\n");
    for (1..n) |i| try src.print(gpa, "a{d}: &a{d} [*a{d}, *a{d}]\n", .{ i, i, i - 1, i - 1 });
    try src.print(gpa, "? *a{d}\n: 1\n? *a{d}\n: 2\n", .{ n - 1, n - 1 });

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var p = parser.Parser.init(arena.allocator(), src.items);
    defer p.deinit();
    var c: Composer = .{ .alloc = arena.allocator(), .p = &p, .options = .{} };
    try testing.expectError(error.DuplicateKey, c.run());
    // A scan-based walk of the unraveled DAG would cost on the order of 2^n
    // (2^20 ~ 1e6) `dupEql` calls just for this one pair; measured (see
    // dispozice) at n instead: the shared bottom leaf is what the identity
    // fast path actually catches, not the top-level pair (both `*a{n-1}`
    // reads resolve the SAME anchor slot, but nothing stops the recursion
    // from walking into the two structurally-tied-together children first —
    // see the fix's dispozice for the measured number this asserts).
    try testing.expect(c.dup_probes <= 3 * n);
}

test "F1 (A1/yaml.md): two DISTINCT alias chains that agree everywhere but the base do not blow up either" {
    // Same shape, but `a{n-1}` and `b{n-1}` are different anchors that only
    // diverge at the very bottom -- no pointer-identity shortcut applies at
    // any level, so this is the case the MEMO table (not the identity fast
    // path) has to bound. Before the fix: composeAll still returned OK (not
    // a duplicate), but only after ~2^n redundant re-comparisons of the same
    // (a{i}, b{i}) pair (measured: 3.75 s at n=28, 1218 bytes, via
    // 's `succeed` mode).
    const gpa = testing.allocator;
    const n = 20;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "a0: &a0 [x]\nb0: &b0 [y]\n");
    for (1..n) |i| {
        try src.print(gpa, "a{d}: &a{d} [*a{d}]\n", .{ i, i, i - 1 });
        try src.print(gpa, "b{d}: &b{d} [*b{d}]\n", .{ i, i, i - 1 });
    }
    try src.print(gpa, "? *a{d}\n: 1\n? *b{d}\n: 2\n", .{ n - 1, n - 1 });

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var p = parser.Parser.init(arena.allocator(), src.items);
    defer p.deinit();
    var c: Composer = .{ .alloc = arena.allocator(), .p = &p, .options = .{} };
    const docs = try c.run();
    try testing.expectEqual(@as(usize, 1), docs.len);
    // Memoized: at most one dupEql call per (node in a-chain, node in
    // b-chain) pair, i.e. O(n), not O(2^n) (2^20 ~ 1e6).
    try testing.expect(c.dup_probes <= 10 * n);
}

test "F2 (A1/yaml.md): duplicate-key check on scalar keys is not O(k^2)" {
    // No aliases at all -- k distinct string keys. Before the fix this was a
    // linear scan of `pairs.items` per new key (measured: 17.6 s at
    // k=64 000, 352x its own `reject_duplicate_keys=false` control). The
    // hash-set path in `DupTracker` does exactly one probe per key.
    const gpa = testing.allocator;
    const k = 3000;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    for (0..k) |i| try src.print(gpa, "key{d}: v\n", .{i});

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var p = parser.Parser.init(arena.allocator(), src.items);
    defer p.deinit();
    var c: Composer = .{ .alloc = arena.allocator(), .p = &p, .options = .{} };
    const docs = try c.run();
    try testing.expectEqual(@as(usize, k), docs[0].mapping.len);
    // A scan-based check would cost ~k^2/2 (4.5M at k=3000); one hash probe
    // per key is exactly k.
    try testing.expectEqual(@as(usize, k), c.dup_probes);
}

test "F3 (A1/yaml.md): the duplicate-key check does not stack-overflow on a syntactically-shallow, semantically-deep value" {
    // Two distinct n-deep alias chains again (no identity shortcut), this
    // time with n well past `max_depth` (1024) -- large enough that the OLD
    // unbounded `valueEql` recursion crashed (measured: SIGABRT/SIGSEGV,
    // stack overflow inside `valueEql`, at n=200 000 in this environment;
    // A1 audit reports the same signature at n=20 000 on the audit
    // machine). `dupEql`'s depth bound turns that crash into a clean,
    // ordinary error instead.
    const gpa = testing.allocator;
    const n = 1100;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "- &a0 [x]\n- &b0 [y]\n");
    for (1..n) |i| {
        try src.print(gpa, "- &a{d} [*a{d}]\n", .{ i, i - 1 });
        try src.print(gpa, "- &b{d} [*b{d}]\n", .{ i, i - 1 });
    }
    try src.print(gpa, "-\n  ? *a{d}\n  : 1\n  ? *b{d}\n  : 2\n", .{ n - 1, n - 1 });

    try testing.expectError(error.TooDeep, compose(gpa, src.items, .{}));
}

test "F4/F11 (A1/yaml.md): an invalid UTF-8 lead byte (0xF5-0xFF) fails the stream instead of reshaping it" {
    // `scanner.charWidth` used to treat every byte >= 0xF0 as a 4-byte UTF-8
    // lead, including 0xF5-0xFF, which can never start a valid sequence
    // (RFC 3629 §3 caps valid 4-byte leads at 0xF4). One such byte before a
    // `:` silently ate the colon, the following space, and the value's first
    // byte, collapsing `k\xff: v\n` into a single scalar instead of a
    // one-pair mapping (F4). The F4 fix stopped the swallowing but still let
    // the byte through into the key; since F11 the scanner refuses any
    // stream that is not UTF-8 before its first token.
    try testing.expectError(error.InvalidYaml, compose(testing.allocator, "k\xff: v\n", .{}));
    // Control: the same shape with a valid character composes.
    const r = try compose(testing.allocator, "k\xc3\xa9: v\n", .{});
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.root.mapping.len);
    try testing.expectEqualStrings("v", r.root.mapping[0].value.string);
}

test "UTF-16 and UTF-32 streams (YAML 1.2 §5.2) read as the UTF-8 they spell; a broken one is refused" {
    // F6 (A1 audit): these used to fold into one NUL-riddled scalar, then were
    // refused; the encoding is now converted up front. With a byte order mark,
    // and (spec table) without one.
    const docs = [_][]const u8{
        "\xff\xfea\x00:\x00 \x001\x00\n\x00", // UTF-16LE, mark
        "\xfe\xff\x00a\x00:\x00 \x001\x00\n", // UTF-16BE, mark
        "\x00\x00\xfe\xff\x00\x00\x00a\x00\x00\x00:\x00\x00\x00 \x00\x00\x001\x00\x00\x00\n", // UTF-32BE, mark
        "\xff\xfe\x00\x00a\x00\x00\x00:\x00\x00\x00 \x00\x00\x001\x00\x00\x00\n\x00\x00\x00", // UTF-32LE, mark
        "a\x00:\x00 \x001\x00\n\x00", // UTF-16LE, no mark
        "\x00a\x00:\x00 \x001\x00\n", // UTF-16BE, no mark
    };
    for (docs) |d| {
        const r = try compose(testing.allocator, d, .{});
        defer r.deinit();
        try testing.expectEqual(@as(i64, 1), r.root.get("a").?.int);
    }
    // A non-ASCII key and an astral character survive the conversion.
    const r2 = try compose(testing.allocator, "\xff\xfe\xe9\x00:\x00 \x00\x3d\xd8\x00\xde\n\x00", .{});
    defer r2.deinit();
    try testing.expectEqualStrings("\xf0\x9f\x98\x80", r2.root.get("\xc3\xa9").?.string);
    // A lone surrogate, and a cut code unit, are InvalidYaml with a reason.
    var d: Diagnostic = .{};
    try testing.expectError(error.InvalidYaml, compose(testing.allocator, "\xff\xfea\x00\x3d\xd8", .{ .diagnostic = &d }));
    try testing.expect(std.mem.indexOf(u8, d.problem, "surrogate") != null);
    try testing.expectError(error.InvalidYaml, compose(testing.allocator, "\xff\xfea\x00:", .{}));
    // Control: the UTF-8 BOM this module has always handled still works.
    const r = try compose(testing.allocator, "\xef\xbb\xbfa: 1\n", .{});
    defer r.deinit();
    try testing.expectEqual(@as(i64, 1), r.root.get("a").?.int);
}

test "duplicate keys are preserved, not collapsed, under the explicit opt-out" {
    // `reject_duplicate_keys` defaults to `true` (see its doc comment), so
    // this needs the explicit `false` to reach the permissive path at all.
    // The option exists for a caller that already owns the ambiguity — one
    // that would rather see every duplicate pair, in wire order, than have
    // the parse fail out from under it (e.g. interop with a producer that
    // emits duplicates on purpose, or a consumer implementing its own
    // last-wins/first-wins policy). This test is what keeps that path
    // covered instead of silently rotting now that it is no longer the
    // default.
    const r = try compose(testing.allocator, "a: 1\na: 2\n", .{ .reject_duplicate_keys = false });
    defer r.deinit();
    try testing.expectEqual(@as(usize, 2), r.root.mapping.len);
}

test "multi-document streams and empty documents" {
    const all = try composeAll(testing.allocator, "---\n---\n", .{});
    defer all.deinit();
    try testing.expectEqual(@as(usize, 2), all.documents.len);
    try testing.expect(all.documents[0].isNull());
    try testing.expect(all.documents[1].isNull());

    // `...` alone is a footer, not a document.
    const none = try composeAll(testing.allocator, "...\n", .{});
    defer none.deinit();
    try testing.expectEqual(@as(usize, 0), none.documents.len);
}

test "compose rejects a stream that is not exactly one document" {
    try testing.expectError(error.ExpectedSingleDocument, single("--- 1\n--- 2\n"));
    try testing.expectError(error.ExpectedSingleDocument, single("...\n"));
}

test "the node budget bounds a hostile input" {
    try testing.expectError(error.TooManyNodes, compose(testing.allocator, "[1,2,3,4,5,6]\n", .{ .max_nodes = 3 }));
    try testing.expectError(error.TooDeep, compose(testing.allocator, "[[[[[1]]]]]\n", .{ .max_depth = 2 }));
}

test "composer depth boundary at the real default (1024), not a toy override" {
    // The only prior depth test used `max_depth = 2` against 5 levels of
    // nesting — nowhere near the shipped default. `composeNode` recurses one
    // Zig call frame per level and checks `depth > options.max_depth`, so the
    // boundary is exactly at `max_depth` levels of nesting (accepted) vs
    // `max_depth + 1` (refused); this exercises both sides at the real
    // default with no `Options` override.
    const gpa = testing.allocator;
    const n = (Options{}).max_depth; // 1024
    try testing.expectEqual(@as(usize, 1024), n);

    var at_bound: std.ArrayList(u8) = .empty;
    defer at_bound.deinit(gpa);
    for (0..n) |_| try at_bound.append(gpa, '[');
    try at_bound.append(gpa, '1');
    for (0..n) |_| try at_bound.append(gpa, ']');
    try at_bound.append(gpa, '\n');

    const ok = try compose(gpa, at_bound.items, .{});
    ok.deinit();

    var one_too_deep: std.ArrayList(u8) = .empty;
    defer one_too_deep.deinit(gpa);
    for (0..n + 1) |_| try one_too_deep.append(gpa, '[');
    try one_too_deep.append(gpa, '1');
    for (0..n + 1) |_| try one_too_deep.append(gpa, ']');
    try one_too_deep.append(gpa, '\n');

    try testing.expectError(error.TooDeep, compose(gpa, one_too_deep.items, .{}));
}

test "F10 (A1/yaml.md): a caller-raised Options.max_depth cannot push composeNode past the safe ceiling" {
    // Before this fix, `account()` and `checkAndInsert` trusted
    // `Options.max_depth` outright -- a caller could set it past
    // `scanner.max_depth` (4096) and `composeNode`'s own recursion would
    // then run deep enough to overflow Debug's native stack (SIGSEGV,
    // measured by hand at depth 4096 while building this fix -- not
    // reproduced here on purpose, see the reasoning below).
    //
    // This test proves the clamp fires WITHOUT going anywhere near that
    // crash: it reuses `max_safe_depth + 1` levels of nesting -- the exact
    // depth the test right above this one already recurses to (and back)
    // safely in Debug every time the suite runs -- so recursing this far is
    // independently known not to crash. The only thing under test is
    // whether an inflated `Options.max_depth` lets composeNode go PAST that
    // depth uncaught.
    const gpa = testing.allocator;
    const n = max_safe_depth + 1; // 1025, same depth as the test above

    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(gpa);
    for (0..n) |_| try doc.append(gpa, '[');
    try doc.append(gpa, '1');
    for (0..n) |_| try doc.append(gpa, ']');
    try doc.append(gpa, '\n');

    // Without the clamp, `max_depth = 100_000_000` would let composeNode
    // recurse straight through depth 1025 and succeed. With the clamp,
    // `effectiveMaxDepth()` still reports `max_safe_depth` (1024), so the
    // 1025th level is refused exactly as it is with the default `Options{}`.
    try testing.expectError(error.TooDeep, compose(gpa, doc.items, .{ .max_depth = 100_000_000 }));

    // Positive control: a caller who sets `max_depth` BELOW the ceiling
    // keeps their own, stricter limit -- the clamp only ever tightens.
    try testing.expectError(error.TooDeep, compose(gpa, doc.items, .{ .max_depth = 3 }));
}

test "a malformed document still fails as a parse error" {
    try testing.expectError(error.InvalidYaml, single("[\n"));
}

// F5 (A1 audit): the suite had zero tests on any of the module's DoS
// bounds other than the ones F1-F3 just fixed (`reject_duplicate_keys`,
// `Options.max_depth`, `Options.max_nodes`). The alias table's exact-match
// lookup was another: a mutation that added a "try one character shorter"
// fallback would have resolved `*ab` to an anchor literally named `a` and
// nothing would have noticed. (`scanner.zig`'s own `max_depth = 4096` flow/
// block-nesting cap is covered by a scanner-level test in `scanner.zig`
// instead of here -- composing a 4096-deep tree to reach it recurses
// `composeNode` one Zig call frame per level and overflows Debug's stack
// well before 4096, which is a real but SEPARATE, already-known class of
// issue (see F3's `deepseq` note); a bare scanner loop has no such
// recursion at all.)

test "an alias name that is a superstring of a real anchor is still undefined (exact match, no prefix fallback)" {
    // `&a` is a real anchor; `*ab` must NOT resolve to it. The anchor table
    // is a `StringHashMapUnmanaged` keyed on the exact text, so this is
    // already correct -- this test exists so a future change that adds any
    // kind of fallback/prefix lookup (however well-intentioned) breaks
    // loudly instead of silently resolving the wrong anchor.
    try testing.expectError(error.UnknownAlias, single("- &a [1]\n- [ *ab ]\n"));
}

test "'---' as a mapping value, not at column 0, is plain content — not a document marker" {
    // YAML 1.2 §9.1.3: `c-directives-end`/document markers are recognized
    // only at the start of a line. Neither the yaml-test-suite ledger above
    // nor any other local test happens to put "---" as an unquoted scalar
    // *value* (as opposed to at the very start of a line/document), so a
    // scanner that dropped the `self.column == 0` guard would still pass
    // everything else and only misparse exactly this shape — splitting one
    // document into two instead of reading a three-character string.
    const r = try single("a: ---\nb: 1\n");
    defer r.deinit();
    try testing.expectEqualStrings("---", r.root.get("a").?.string);
    try testing.expectEqual(@as(i64, 1), r.root.get("b").?.int);
}

test "the anchor table is indexed, so a document full of anchors is linear, not quadratic" {
    // Nothing caps how many anchors a document may declare — `max_nodes`
    // bounds nodes, and a linear anchor table's cost is *comparisons*, one
    // scan per definition and one per alias. Measured before the index:
    // 8.7/35.5/142.5 ms at 2000/4000/8000 anchors = 4.0× per doubling,
    // against 1.95× for the identical anchor-free document — a 128 KB input
    // costing 30× the linear control, and the ratio grows with n.
    //
    // Assert the complexity, not the clock: `anchor_probes` counts table
    // entries examined, so this is deterministic on any machine.
    const gpa = testing.allocator;
    const n = 2000;

    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    for (0..n) |i| try src.print(gpa, "- &a{d} x\n", .{i});
    for (0..n) |i| try src.print(gpa, "- *a{d}\n", .{i});

    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var p = parser.Parser.init(arena.allocator(), src.items);
    defer p.deinit();
    var c: Composer = .{ .alloc = arena.allocator(), .p = &p, .options = .{} };
    const docs = try c.run();

    try testing.expectEqual(@as(usize, 1), docs.len);
    try testing.expectEqual(@as(usize, 2 * n), docs[0].sequence.len);
    try testing.expectEqualStrings("x", docs[0].sequence[2 * n - 1].string);
    // 2n lookups; a scan-based table would spend ~n²/2 = 2 000 000 here.
    try testing.expect(c.anchor_probes <= 4 * n);
}

test "indexing the anchor table did not change what anchors mean" {
    // The index must answer exactly as the scan did: last definition wins,
    // a dangling alias is `UnknownAlias`, an ancestor reference is
    // `AliasCycle`, a sibling alias is fine, and nothing survives `---`.
    {
        const r = try single("a: &x 1\nb: &x 2\nc: *x\n");
        defer r.deinit();
        try testing.expectEqual(@as(i64, 2), r.root.get("c").?.int);
    }
    try testing.expectError(error.UnknownAlias, compose(testing.allocator, "[*nope]\n", .{}));
    try testing.expectError(error.AliasCycle, compose(testing.allocator, "&r [*r]\n", .{}));
    {
        const r = try single("[&s x, *s]\n");
        defer r.deinit();
        try testing.expectEqualStrings("x", r.root.sequence[1].string);
    }
    try testing.expectError(error.UnknownAlias, compose(testing.allocator, "&x 1\n---\n*x\n", .{}));
}

// ── fuzz: the composer, not just the scanner/parser beneath it ─────────────
//
// W2 A3 (F3): CLASS A, zero `testing.fuzz(` harnesses in this module.
// `root.zig`'s "arbitrary input never panics" test already drives ~4000
// hand-rolled random strings at `dumpEvents` -- but `dumpEvents` calls
// `Parser.next` directly and never reaches this file at all. Every anchor/
// alias/tag-resolution/duplicate-key line in this file (`composeNode`,
// `beginAnchor`, `resolveScalar`, the core-schema resolvers below) has
// therefore never once seen a byte it did not choose itself. That matters
// because this file is exactly where F1 (the quadratic anchor-table
// finding, fixed elsewhere) and F2 (duplicate-key handling) both live.
//
// Two harnesses, because a bare byte-soup generator and a structural one
// catch different things (the K1 campaign's own lesson: a generator that
// never produces the interesting shape leaves the interesting code
// unreached even while the harness runs clean).

// (1) Byte-soup, same alphabet as `root.zig`'s scanner-level stand-in
// (proven, by that test, to reach real parse success often enough to be
// worth reusing) but driven through `composeAll` instead of `dumpEvents`,
// so anchors/aliases/tags/duplicate keys in THIS file are what is under
// test, with `Options` fuzzed too (small `max_nodes`/`max_depth` so the
// budget errors get exercised, not just the happy path).
//
// Oracle: never panics, and `composeAll`'s arena is always freed on every
// path (`testing.allocator` backs the arena, so a leaked page fails the
// test on its own).
/// `testkit.fuzz` — see that module for why a corpus entry is not the frame.
const tkfuzz = @import("testkit").fuzz;
const seed = tkfuzz.seed;

/// Documents in the format `Smith.slice` reads (see `testkit.fuzz`), lifted
/// from the value tests above. Every one of them exercises a line in THIS
/// file — an anchor, an alias, a cycle, a tag, a duplicate key, a budget —
/// which is precisely what the byte-soup generator reached only by accident.
const compose_seeds = [_][]const u8{
    seed("a: &x [1, 2]\nb: *x\n"), // an alias sharing the anchored node
    seed("- &a [1]\n- [ *a ]\n"), // a sibling alias, not a cycle
    seed("&a [ *a ]\n"), // AliasCycle
    seed("&m { self: *m }\n"), // AliasCycle through a mapping
    seed("&a [ [ [ *a ] ] ]\n"), // AliasCycle a few levels down
    seed("x: *nope\n"), // UnknownAlias
    seed("--- &a 1\n--- *a\n"), // anchors do not cross documents
    seed("admin: false\nother: 1\nadmin: true\n"), // DuplicateKey (the default)
    seed("admin: false\nother: 1\n"), // the same document without the repeat
    seed("? [a, b]\n: v\n1: one\n"), // non-string mapping keys, kept in order
    seed("x: !!int nope\n"), // BadTaggedScalar
    seed("x: !!str 42\n"), // an explicit tag overriding resolution
    seed("x: !unknown 42\n"), // an unknown tag leaves the literal text
    seed("- 42\n- -7\n- true\n- null\n- 0x1F\n- .inf\n- .nan\n"), // the core schema's kinds
    seed("---\n---\n"), // a multi-document stream of empty documents
    seed("...\n"), // a stream with no document at all
    seed("[" ++ strRepeat("&a0 1,", 40) ++ "*a0]\n"), // forty anchors: the indexed anchor table
    seed(strRepeat("[", 80) ++ strRepeat("]", 80) ++ "\n"), // deep nesting, for the depth budget
    seed("-?:,[]{}#&*!|>'\"%@` \tabc0129\n"), // one line of the old byte-soup alphabet
    seed(""), // the empty document
};

test "fuzz: composeAll never panics or leaks, on the same adversarial alphabet as the scanner-level stand-in" {
    try testing.fuzz({}, fuzzComposeNeverPanics, .{ .corpus = &compose_seeds });
}

/// Derive the composer options from the document's own bytes.
///
/// ⚠ Not drawn from `smith` after the byte draw: `Smith` discards the rest of
/// its input on the first short read, so `max_nodes`/`max_depth` were both
/// their range minimum of **1** and `reject_duplicate_keys` was **false** on
/// every replay — i.e. a budget of one node, which rejects almost every
/// document before the anchor and duplicate-key code this file is about.
fn composeOptionsFrom(source: []const u8) Options {
    var knobs: tkfuzz.Cursor = .{ .bytes = source };
    return .{
        .max_nodes = @intCast(knobs.ranged(1, 500)),
        .max_depth = @intCast(knobs.ranged(1, 64)),
        .reject_duplicate_keys = knobs.byte() & 1 == 1,
    };
}

fn fuzzComposeNeverPanics(_: void, smith: *testing.Smith) !void {
    var buf: [512]u8 = undefined;
    // ⚠ The document comes out of ONE `smith.slice` call, and it is the FIRST
    // draw. It used to be `n = smith.valueRangeAtMost(u16, 1, 512)` followed by
    // `buf[i] = alphabet[smith.index(alphabet.len)]` per byte — a ranged draw
    // reads eight octets as a little-endian u64 and returns the range MINIMUM
    // when fewer remain, so `n` was 1 and `smith.index` was 0 for that one
    // byte: the composer saw the single character `'-'`, and nothing else,
    // ever. Drawing the bytes directly also stops the generator burning eight
    // input octets per output character. Measured over the corpus
    // above: **1 document composed before, from the single character `-`,
    // under the one budget (1, 1, false); 19 of 20 seeds non-empty, 12
    // composed, 3 AliasCycles and 13 distinct budgets after.**
    const n: usize = smith.slice(&buf);
    const source = buf[0..n];
    var result = composeAll(testing.allocator, source, composeOptionsFrom(source)) catch return;
    defer result.deinit();
}

test "Options.max_heap_bytes bounds what a small document costs in bytes, not just in nodes (A1 F9)" {
    const gpa = testing.allocator;
    // The finding was about the DEFAULT letting ~half a gigabyte build.
    try testing.expectEqual(@as(?usize, 64 * 1024 * 1024), (Options{}).max_heap_bytes);
    // The audit's worst shape: a block sequence of tiny items (~119x on the wire).
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    for (0..20_000) |_| try src.appendSlice(gpa, "- a\n");

    // 20 000 nodes is nothing to `max_nodes`; 1 MiB of heap is not enough.
    try testing.expectError(error.HeapBudgetExceeded, composeAll(gpa, src.items, .{ .max_heap_bytes = 1 << 20 }));

    // The same document under a generous budget, and with the budget switched off.
    const ok = try composeAll(gpa, src.items, .{ .max_heap_bytes = 256 << 20 });
    defer ok.deinit();
    try testing.expectEqual(@as(usize, 20_000), ok.documents[0].sequence.len);
    const off = try composeAll(gpa, src.items, .{ .max_heap_bytes = null });
    defer off.deinit();
    try testing.expectEqual(@as(usize, 20_000), off.documents[0].sequence.len);

    // And the leaky entry point is bounded too.
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    try testing.expectError(error.HeapBudgetExceeded, composeAllLeaky(arena.allocator(), src.items, .{ .max_heap_bytes = 1 << 20 }));
}

test "corpus: every document reaches composeAll, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment. A seed
    // longer than the harness's buffer reads back EMPTY (`Smith.slice` falls
    // back to the range minimum) and nothing else would notice.
    //
    // ⚠ `composed > 0` would be a weak guard: `composeAll("")` SUCCEEDS here —
    // an empty stream is a legal stream of zero documents. `nodes` is the
    // number the empty input cannot move, and `budgets` is the second: how
    // many distinct `(max_nodes, max_depth, reject_duplicate_keys)` triples
    // the corpus produces. With the options drawn after the byte draw it was
    // exactly one, `(1, 1, false)`, for every input.
    var nonempty: usize = 0;
    var composed: usize = 0;
    var nodes: usize = 0;
    var cycles: usize = 0;
    var budgets: usize = 0;
    var seen: [compose_seeds.len]Options = undefined;
    for (compose_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const n: usize = smith.slice(&buf);
        if (n != 0) nonempty += 1;
        const source = buf[0..n];
        const options = composeOptionsFrom(source);

        var already = false;
        for (seen[0..budgets]) |o| {
            if (o.max_nodes == options.max_nodes and o.max_depth == options.max_depth and
                o.reject_duplicate_keys == options.reject_duplicate_keys) already = true;
        }
        if (!already) {
            seen[budgets] = options;
            budgets += 1;
        }

        if (composeAll(testing.allocator, source, options)) |r| {
            var result = r;
            defer result.deinit();
            composed += 1;
            nodes += result.documents.len;
        } else |err| {
            if (err == error.AliasCycle) cycles += 1;
        }
    }
    // One seed IS the empty document, a legal member of the corpus.
    try testing.expectEqual(compose_seeds.len - 1, nonempty);
    // Measured: with the collapsing draws, the composer saw the
    // single character `-` twenty times, under one budget, (1, 1, false).
    try testing.expectEqual(@as(usize, 12), composed);
    try testing.expectEqual(@as(usize, 11), nodes);
    try testing.expectEqual(@as(usize, 3), cycles);
    try testing.expectEqual(@as(usize, 13), budgets);
}

// (2) A structural generator that GUARANTEES anchors, aliases, and
// sometimes a cycle, because random bytes essentially never spell
// `&name value ... *name` by chance (the exact obstacle `43c99ad`
// documents for other modules' generators). Builds a flow sequence of
// `&aI <scalar>` definitions, each optionally followed by a `*aI` alias
// reference or, sometimes, made to reference itself (a guaranteed cycle).
//
// Oracle: an alias must resolve to a value STRUCTURALLY EQUAL to its
// anchor's — checked with this file's own `valueEql`, independent of the
// composer's internal `Anchor` bookkeeping — and a self-referential entry
// must be rejected with exactly `error.AliasCycle`, never silently
// accepted or misreported as a different error. (A pure round trip would
// not prove this: `valueEql` is not "the composer agrees with itself", it
// is "the alias's resolved content is exactly the text that was written
// under that anchor", generated independently of the composer's alias
// lookup.)
/// Scripts for the anchor/alias generator, in the format `Smith.slice` reads.
///
/// ⛔ This target builds a document rather than decoding one, so what has to
/// come out of the byte draw is the SCRIPT, read with a `testkit.fuzz.Cursor`:
///
///     NN            entry count MINUS ONE (the draw is `ranged(1, 12)`)
///     (SS CC AA)*   per entry: scalar index, cyclic flag, alias flag
///
/// Every choice used to be drawn from `smith` directly, which is why this
/// generator produced the SAME one-entry document on every replay — see
/// `fuzzAnchorAlias`'s comment for the measurement.
const anchor_alias_seeds = [_][]const u8{
    seed(&.{ 0, 0, 0, 0 }), // one entry, scalar "42", no alias, no cycle
    seed(&.{ 0, 0, 0, 1 }), // one entry, aliased
    seed(&.{ 0, 0, 1, 0 }), // one entry, SELF-REFERENTIAL → AliasCycle
    seed(&.{ 2, 0, 0, 1, 1, 0, 1, 2, 0, 0 }), // three entries, two aliased
    seed(&.{ 3, 4, 0, 1, 5, 0, 1, 6, 0, 1, 8, 0, 1 }), // null/hello/0x1F/"" all aliased
    seed(&.{ 1, 3, 0, 0, 7, 1, 0 }), // a clean entry followed by a cycle
    seed(&.{ 11, 0, 0, 1, 1, 0, 1, 2, 0, 1, 3, 0, 1, 4, 0, 1, 5, 0, 1, 6, 0, 1, 7, 0, 1, 8, 0, 1, 0, 0, 1, 1, 0, 1, 2, 0, 1 }), // twelve entries, every one aliased
    seed(""), // the collapsed script: one entry, scalar "42", no alias, no cycle
};

test "fuzz: an alias always resolves to exactly its anchor's value, and a self-reference is always AliasCycle" {
    try testing.fuzz({}, fuzzAnchorAlias, .{ .corpus = &anchor_alias_seeds });
}

fn fuzzAnchorAlias(_: void, smith: *testing.Smith) !void {
    const scalars = [_][]const u8{ "42", "-7", "true", "false", "null", "hello", "0x1F", ".inf", "" };

    var script: [64]u8 = undefined;
    // ⚠ The script comes out of ONE `smith.slice` call, and it is the FIRST
    // draw. Every choice used to come from `smith` directly — `count` from
    // `valueRangeAtMost(u8, 1, 12)`, the scalar from `smith.index`, `cyclic`
    // from `boolWeighted(20, 1)` and `aliased` from `smith.value(bool)`. All
    // four collapse outside `--fuzz`: a ranged draw returns the range MINIMUM
    // when fewer than eight octets remain, and `Smith` discards the rest of its
    // input after the first short read. So this generator emitted `[&a0 42]`,
    // one entry, no alias, no cycle, on every single run — and its whole
    // stated purpose is to GUARANTEE anchors, aliases and sometimes a cycle,
    // because random bytes never spell them. It guaranteed an anchor and
    // nothing else. Measured over the corpus above: **1 distinct
    // document, 0 aliases and 0 cycles before; 7 distinct documents, 19
    // aliases and 2 cycles after.**
    const n: usize = smith.slice(&script);
    var cur: tkfuzz.Cursor = .{ .bytes = script[0..n] };

    var src: std.ArrayList(u8) = .empty;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    defer src.deinit(std.testing.allocator);

    const count: u8 = @intCast(cur.ranged(1, 12));
    var aliased: [12]bool = undefined;
    var cyclic: [12]bool = undefined;

    try src.append(std.testing.allocator, '[');
    var i: u8 = 0;
    while (i < count) : (i += 1) {
        if (i != 0) try src.append(std.testing.allocator, ',');
        const text = scalars[cur.ranged(0, scalars.len - 1)];
        cyclic[i] = cur.byte() != 0; // self-reference
        // ⚠ Read unconditionally: `!cyclic[i] and cur.byte() != 0` would
        // short-circuit and leave the script misaligned for the next entry.
        const alias_flag = cur.byte() != 0;
        aliased[i] = !cyclic[i] and alias_flag;
        if (cyclic[i]) {
            try src.print(std.testing.allocator, "&a{d} [*a{d}]", .{ i, i });
        } else {
            try src.print(std.testing.allocator, "&a{d} {s}", .{ i, text });
        }
        if (aliased[i]) try src.print(std.testing.allocator, ", *a{d}", .{i});
    }
    try src.append(std.testing.allocator, ']');

    const result = composeAllLeaky(scratch, src.items, .{}) catch |err| {
        // A cyclic entry (if any were generated) MUST be the reason a
        // document with otherwise-legal scalars was rejected.
        var any_cyclic = false;
        for (cyclic[0..count]) |c| {
            if (c) any_cyclic = true;
        }
        try testing.expect(any_cyclic);
        try testing.expectEqual(error.AliasCycle, err);
        return;
    };
    // No cyclic entry may have been generated for compose to have succeeded.
    for (cyclic[0..count]) |c| try testing.expect(!c);

    try testing.expectEqual(@as(usize, 1), result.len);
    const seq = result[0].sequence;
    // Each definition contributes 1 element, plus 1 more for each alias.
    var want_len: usize = 0;
    for (aliased[0..count]) |a| want_len += if (a) @as(usize, 2) else 1;
    try testing.expectEqual(want_len, seq.len);

    var idx: usize = 0;
    for (0..count) |k| {
        const defined = seq[idx];
        idx += 1;
        if (aliased[k]) {
            const via_alias = seq[idx];
            idx += 1;
            try testing.expect(valueEql(defined, via_alias));
        }
    }
}

test "corpus: the anchor/alias generator actually varies, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment. This
    // generator's stated job is to GUARANTEE anchors, aliases and sometimes a
    // cycle — so the numbers that matter are how many aliases and cycles it
    // emitted across the corpus, and how many DISTINCT documents it built.
    // With every choice drawn from `smith` after the first collapsing draw,
    // all three were 0, 0 and 1.
    const scalars = [_][]const u8{ "42", "-7", "true", "false", "null", "hello", "0x1F", ".inf", "" };
    var distinct: usize = 0;
    var aliases: usize = 0;
    var cycles: usize = 0;
    var entries: usize = 0;
    var seen: [anchor_alias_seeds.len][]const u8 = undefined;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const scratch = arena.allocator();
    for (anchor_alias_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [64]u8 = undefined;
        const n: usize = smith.slice(&script);
        var cur: tkfuzz.Cursor = .{ .bytes = script[0..n] };

        var src: std.ArrayList(u8) = .empty;
        const count: u8 = @intCast(cur.ranged(1, 12));
        entries += count;
        try src.append(scratch, '[');
        var i: u8 = 0;
        while (i < count) : (i += 1) {
            if (i != 0) try src.append(scratch, ',');
            const text = scalars[cur.ranged(0, scalars.len - 1)];
            const is_cyclic = cur.byte() != 0;
            const alias_flag = cur.byte() != 0;
            const is_aliased = !is_cyclic and alias_flag;
            if (is_cyclic) {
                cycles += 1;
                try src.print(scratch, "&a{d} [*a{d}]", .{ i, i });
            } else {
                try src.print(scratch, "&a{d} {s}", .{ i, text });
            }
            if (is_aliased) {
                aliases += 1;
                try src.print(scratch, ", *a{d}", .{i});
            }
        }
        try src.append(scratch, ']');

        var already = false;
        for (seen[0..distinct]) |s| {
            if (std.mem.eql(u8, s, src.items)) already = true;
        }
        if (!already) {
            seen[distinct] = src.items;
            distinct += 1;
        }
    }
    // Measured: with the choices drawn from `smith`, the generator
    // emitted `[&a0 42]` — one entry, no alias, no cycle — for every input.
    try testing.expectEqual(@as(usize, 7), distinct);
    try testing.expectEqual(@as(usize, 19), aliases);
    try testing.expectEqual(@as(usize, 2), cycles);
    try testing.expectEqual(@as(usize, 25), entries);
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

test "anchors of one document do not make every later document pay for them (sweep YS-2)" {
    const gpa = testing.allocator;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "[");
    for (0..5000) |i| try src.print(gpa, "&a{d} x,", .{i});
    try src.appendSlice(gpa, "]\n");
    for (0..10) |_| try src.appendSlice(gpa, "---\n");
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    var p = parser.Parser.init(arena.allocator(), src.items);
    defer p.deinit();
    var c: Composer = .{ .alloc = arena.allocator(), .p = &p, .options = .{} };
    const docs = try c.run();
    try testing.expectEqual(@as(usize, 11), docs.len);
    // The index table is dropped, not cleared in O(capacity) per document.
    try testing.expect(c.anchor_index.capacity() <= 64);
}

test "valueEql: a shared node equals itself in O(1) even in a billion-laughs chain (sweep YS-7)" {
    const gpa = testing.allocator;
    const n = 40;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    try src.appendSlice(gpa, "- &a0 [x, x]\n");
    for (1..n) |i| try src.print(gpa, "- &a{d} [*a{d}, *a{d}]\n", .{ i, i - 1, i - 1 });
    try src.print(gpa, "- *a{d}\n", .{n - 1});
    const d = try compose(gpa, src.items, .{});
    defer d.deinit();
    const items = d.root.sequence;
    // items[n-1] and items[n] are the same shared node: 2^40 tree paths.
    try testing.expect(valueEql(items[n - 1], items[n]));
}

test "mutation 2026-11-27: Budget gives back what an in-place shrink (resize and remap) returns" {
    var heap: [256]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&heap);
    var budget: Budget = .{ .child = fba.allocator(), .limit = 100 };
    const a = budget.allocator();
    // resize: a fixed-buffer child shrinks its last allocation in place.
    const buf = try a.alloc(u8, 100);
    try std.testing.expectEqual(@as(usize, 100), budget.used);
    try std.testing.expect(a.resize(buf, 40));
    try std.testing.expectEqual(@as(usize, 40), budget.used);
    // The 60 bytes given back are spendable again, to the byte.
    const more = try a.alloc(u8, 60);
    try std.testing.expectEqual(@as(usize, 100), budget.used);
    // remap: the same accounting on the remap path.
    const shrunk = a.remap(more, 10) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 50), budget.used);
    try std.testing.expect(!budget.exceeded);
    a.free(shrunk);
    a.free(buf[0..40]);
}

/// `count` distinct names that all fall into one probe chain of a table of up
/// to 4096 slots hashed with `std.hash.Wyhash` and seed 0 (low 12 bits equal),
/// which is what these tables did. `prefix` is what that hash saw before the
/// name.
fn collidingNames(gpa: std.mem.Allocator, prefix: []const u8, count: usize) ![][8]u8 {
    const names = try gpa.alloc([8]u8, count);
    var have: usize = 0;
    var i: u64 = 0;
    while (have < count) : (i += 1) {
        var name: [8]u8 = undefined;
        var x = i;
        for (&name) |*c| {
            c.* = 'a' + @as(u8, @intCast(x % 26));
            x /= 26;
        }
        var h = std.hash.Wyhash.init(0);
        h.update(prefix);
        h.update(&name);
        if (h.final() & 0xfff != 0) continue;
        names[have] = name;
        have += 1;
    }
    return names;
}

fn floodCompares(source: []const u8) !usize {
    keyedhash.test_compares = 0;
    var d = try composeAll(testing.allocator, source, .{});
    d.deinit();
    return keyedhash.test_compares;
}

test "hash flooding: mapping keys, anchors and %TAG handles chosen to collide stay cheap" {
    const gpa = testing.allocator;
    const n = 2000;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);

    // Mapping keys: the old hash saw the variant tag byte first.
    const keys = try collidingNames(gpa, &.{@backingInt(@as(std.meta.Tag(ScalarKey), .string_v))}, n);
    defer gpa.free(keys);
    for (keys) |k| try src.print(gpa, "{s}: 1\n", .{k});
    try testing.expect(try floodCompares(src.items) < n / 4);

    const names = try collidingNames(gpa, "", n);
    defer gpa.free(names);
    src.clearRetainingCapacity();
    for (names) |k| try src.print(gpa, "- &{s} 1\n", .{k});
    try testing.expect(try floodCompares(src.items) < n / 4);

    // A handle is `!name!`, so the old hash saw the marks too.
    src.clearRetainingCapacity();
    var have: usize = 0;
    var i: u64 = 0;
    while (have < n) : (i += 1) {
        var handle: [10]u8 = "!aaaaaaaa!".*;
        var x = i;
        for (handle[1..9]) |*c| {
            c.* = 'a' + @as(u8, @intCast(x % 26));
            x /= 26;
        }
        if (std.hash.Wyhash.hash(0, &handle) & 0xfff != 0) continue;
        try src.print(gpa, "%TAG {s} tag:x,2000:\n", .{handle});
        have += 1;
    }
    try src.appendSlice(gpa, "--- 1\n");
    try testing.expect(try floodCompares(src.items) < n / 4);
}

test "mapping keys that are integers or floats are spread by their value" {
    const gpa = testing.allocator;
    const n = 2000;
    var src: std.ArrayList(u8) = .empty;
    defer src.deinit(gpa);
    // A hash that left the number out would file all of them in one chain: about n * n / 2 compares.
    for (0..n) |i| try src.print(gpa, "{d}: 1\n", .{i});
    try testing.expect(try floodCompares(src.items) < n / 4);
    src.clearRetainingCapacity();
    for (0..n) |i| try src.print(gpa, "{d}.5: 1\n", .{i});
    try testing.expect(try floodCompares(src.items) < n / 4);
}

test "hash flooding: collection keys are hashed under the composer's key" {
    const gpa = testing.allocator;
    var steps: usize = 0;
    var seen: [2]u64 = undefined;
    for (&seen, 0..) |*h, i| {
        var memo: HashMemo = .empty;
        defer memo.deinit(gpa);
        const key: keyedhash.Key = .{ .bytes = @splat(@intCast(i)) };
        const items = [_]Value{.{ .string = "a" }};
        h.* = try valueHash(.{ .sequence = &items }, &key, &memo, gpa, 0, 8, &steps);
    }
    try testing.expect(seen[0] != seen[1]);
}
