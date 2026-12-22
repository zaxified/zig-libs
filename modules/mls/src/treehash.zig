// SPDX-License-Identifier: MIT
//! mls.treehash — RFC 9420 §7.8's tree hash: a recursive summary of the
//! subtree below each node, computed leaf-up, root-down through
//! `treemath.zig`'s `left`/`right`. Deliberately IMPLEMENTED here, not
//! stubbed — the task brief explicitly asks for this judgment call, and
//! tree hashing is mechanical recursive hashing over already-real
//! encodings (`tree.zig`'s `LeafNode`/`ParentNode`), NOT the
//! resolution/parent-hash-chain/path-secret ALGORITHMS `treekem.zig`
//! stubs (§4.1/§7.9/§7.4-§7.6) — no adversarial-tree-state judgment call
//! is needed to hash a tree correctly, only to VALIDATE one, which is
//! `treekem.zig`'s job. `tree-validation.json`'s `tree_hashes` KAT field
//! (`kat_treekem_test.zig`) proves this byte-exact against the official
//! RFC 9420 interop vectors, ungated.
//!
//! No caching — `treeHash(t, i)` recomputes the whole subtree under `i`
//! from scratch every call (`O(subtree size)`), matching RFC 9420's own
//! "computed recursively from the leaves up to the root" framing rather
//! than a caller-maintained cache; the KAT's largest tree (34 leaves, 67
//! nodes) makes this a non-issue. A later part maintaining a live group
//! over many epochs would want a cache (the RFC's own "efficiency of
//! recomputation can be improved by caching intermediate tree hashes"
//! note, §7.9) — out of scope for this scaffold.
//!
//! Model: RFC 9420 §7.8 (`NodeType`/`TreeHashInput`/`LeafNodeHashInput`/
//! `ParentNodeHashInput`).

const std = @import("std");
const codec = @import("codec.zig");
const treemath = @import("treemath.zig");
const tree = @import("tree.zig");
const wire = @import("wire_lists.zig");

pub const Error = tree.Error;

/// RFC 9420 §7.8: the tree hash of node `index` in `t` — `Hash
/// (TreeHashInput)` where `TreeHashInput = { NodeType node_type; select {
/// leaf: LeafNodeHashInput { uint32 leaf_index; optional<LeafNode>
/// leaf_node; }; parent: ParentNodeHashInput { optional<ParentNode>
/// parent_node; opaque left_hash<V>; opaque right_hash<V>; }; }; }`.
/// `S.Hash.digest_length`-sized output, `S.hash(...)` (`suite.zig`) is the
/// hash primitive. `error.Malformed` for a node outside `t`, which includes
/// the root of a tree of zero nodes: `ratchet_tree<V>` arrives from a
/// `Welcome` or a `GroupInfo` and is hashed before anything is authenticated.
pub fn treeHash(comptime S: type, allocator: std.mem.Allocator, t: *const tree.RatchetTree, index: usize) Error![S.Hash.digest_length]u8 {
    return treeHashExcluding(S, allocator, t, index, &.{});
}

/// `treeHash` of `t` as it would be without the leaves in `exclude`: each of
/// them blank, and absent from every `unmerged_leaves` list (RFC 9420 §7.9's
/// "original" tree hash). `exclude` holds LEAF indices in ascending order.
/// Reads only the subtree under `index` and copies no nodes.
pub fn treeHashExcluding(
    comptime S: type,
    allocator: std.mem.Allocator,
    t: *const tree.RatchetTree,
    index: usize,
    exclude: []const u32,
) Error![S.Hash.digest_length]u8 {
    if (index >= t.nodes.len) return error.Malformed;
    if (treemath.is_leaf(index)) {
        const leaf_index = std.math.cast(u32, index / 2) orelse return error.Malformed;
        const maybe_leaf: ?tree.LeafNode = if (contains(exclude, leaf_index)) null else if (t.nodes[index]) |n| switch (n) {
            .leaf => |l| l,
            .parent => return error.Malformed, // a leaf-position slot must be a Node.leaf if present
        } else null;

        var body_len: usize = 1 + 4 + 1;
        if (maybe_leaf) |l| body_len += l.encodedLen();
        const buf = try allocator.alloc(u8, body_len);
        defer allocator.free(buf);
        var w = codec.Writer.init(buf);
        try w.writeEnum(tree.NodeType, .leaf);
        try w.writeU32(leaf_index);
        try w.writePresence(maybe_leaf != null);
        if (maybe_leaf) |l| try l.encode(&w);
        return S.hash(w.finish());
    } else {
        const left_idx = treemath.left(index) orelse return error.Malformed;
        const right_idx = treemath.right(index) orelse return error.Malformed;
        const left_hash = try treeHashExcluding(S, allocator, t, left_idx, exclude);
        const right_hash = try treeHashExcluding(S, allocator, t, right_idx, exclude);

        var maybe_parent: ?tree.ParentNode = if (t.nodes[index]) |n| switch (n) {
            .parent => |p| p,
            .leaf => return error.Malformed, // an internal-position slot must be a Node.parent if present
        } else null;
        var kept: ?[]u32 = null;
        defer if (kept) |k| allocator.free(k);
        if (exclude.len != 0) if (maybe_parent) |*p| {
            const k = try allocator.alloc(u32, p.unmerged_leaves.len);
            kept = k;
            var n: usize = 0;
            for (p.unmerged_leaves) |li| {
                if (contains(exclude, li)) continue;
                k[n] = li;
                n += 1;
            }
            p.unmerged_leaves = k[0..n];
        };

        var body_len: usize = 1 + 1;
        if (maybe_parent) |p| body_len += p.encodedLen();
        body_len += wire.varintLen(left_hash.len) + left_hash.len;
        body_len += wire.varintLen(right_hash.len) + right_hash.len;
        const buf = try allocator.alloc(u8, body_len);
        defer allocator.free(buf);
        var w = codec.Writer.init(buf);
        try w.writeEnum(tree.NodeType, .parent);
        try w.writePresence(maybe_parent != null);
        if (maybe_parent) |p| try p.encode(&w);
        try w.writeVector(&left_hash);
        try w.writeVector(&right_hash);
        return S.hash(w.finish());
    }
}

fn contains(sorted: []const u32, leaf_index: u32) bool {
    return std.sort.binarySearch(u32, sorted, leaf_index, struct {
        fn order(want: u32, have: u32) std.math.Order {
            return std.math.order(want, have);
        }
    }.order) != null;
}

/// The tree hash of the whole tree — the root's tree hash, RFC 9420 §7.8:
/// "The tree hash of an entire tree corresponds to the tree hash of the
/// root node."
pub fn rootHash(comptime S: type, allocator: std.mem.Allocator, t: *const tree.RatchetTree) Error![S.Hash.digest_length]u8 {
    return treeHash(S, allocator, t, treemath.root(t.nLeaves()));
}

// ── tests ─────────────────────────────────────────────────────────────

const testing = std.testing;
const TestSuite = @import("suite.zig").default;

fn testLeaf(name: []const u8) tree.LeafNode {
    return .{
        .encryption_key = name,
        .signature_key = name,
        .credential = .{ .basic = name },
        .capabilities = .{ .versions = &.{1}, .cipher_suites = &.{1}, .extensions = &.{}, .proposals = &.{}, .credentials = &.{1} },
        .leaf_node_source = .key_package,
        .lifetime = .{ .not_before = 0, .not_after = 1 },
        .extensions = &.{},
        .signature = &.{},
    };
}

test "no-panic sweep: the hash of a node outside the tree, or of a tree of zero nodes, is Malformed" {
    const gpa = testing.allocator;
    const empty: tree.RatchetTree = .{ .allocator = gpa, .nodes = &.{} };
    try testing.expectError(error.Malformed, rootHash(TestSuite, gpa, &empty));

    var nodes = [_]?tree.Node{ .{ .leaf = testLeaf("a") }, null, .{ .leaf = testLeaf("b") } };
    const t: tree.RatchetTree = .{ .allocator = gpa, .nodes = &nodes };
    _ = try rootHash(TestSuite, gpa, &t);
    for ([_]usize{ 3, 4, std.math.maxInt(usize) - 1, std.math.maxInt(usize) }) |i| {
        try testing.expectError(error.Malformed, treeHash(TestSuite, gpa, &t, i));
    }
    // Two slots: the root's right child is missing.
    const cut: tree.RatchetTree = .{ .allocator = gpa, .nodes = nodes[0..2] };
    try testing.expectError(error.Malformed, treeHash(TestSuite, gpa, &cut, 1));
}

test "treeHashExcluding equals the hash of a tree with those leaves really taken out" {
    const gpa = testing.allocator;
    const P = struct {
        fn node(unmerged: []const u32) tree.Node {
            return .{ .parent = .{ .encryption_key = "p", .parent_hash = "h", .unmerged_leaves = unmerged } };
        }
    };
    var full = [_]?tree.Node{
        .{ .leaf = testLeaf("0") }, P.node(&.{1}),      .{ .leaf = testLeaf("1") }, P.node(&.{ 1, 2, 3 }),
        .{ .leaf = testLeaf("2") }, P.node(&.{ 2, 3 }), .{ .leaf = testLeaf("3") },
    };
    var out = [_]?tree.Node{
        .{ .leaf = testLeaf("0") }, P.node(&.{}),  null, P.node(&.{2}),
        .{ .leaf = testLeaf("2") }, P.node(&.{2}), null,
    };
    const a: tree.RatchetTree = .{ .allocator = gpa, .nodes = &full };
    const b: tree.RatchetTree = .{ .allocator = gpa, .nodes = &out };
    for (0..7) |i| {
        const want = try treeHash(TestSuite, gpa, &b, i);
        const got = try treeHashExcluding(TestSuite, gpa, &a, i, &.{ 1, 3 });
        try testing.expectEqualSlices(u8, &want, &got);
    }
    const plain = try rootHash(TestSuite, gpa, &a);
    const taken = try rootHash(TestSuite, gpa, &b);
    try testing.expect(!std.mem.eql(u8, &plain, &taken));
}
