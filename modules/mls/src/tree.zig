// SPDX-License-Identifier: MIT
//! mls.tree — **Part 2** of this module's arc (see `SPEC.md`'s "Arc
//! breakdown"): the ratchet tree's DATA — `LeafNode`/`ParentNode`/`Node`
//! (RFC 9420 §7.1/§7.2), their wire encoding, `LeafNode` signature
//! verification, and `RatchetTree` (the array-based container Appendix C's
//! `treemath.zig`, Part 1, already indexes into) — plus the mechanical
//! (non-Fable) tree-EDITING operations §7.7/§12.1.1-§12.1.3 describe
//! (`addLeaf`/`updateLeaf`/`removeLeaf`). The genuinely hard TreeKEM
//! algorithms — `resolution`, `parentHash`+chain validation, and the
//! path-secret-derivation/`UpdatePath` machinery — are `treekem.zig`'s
//! `@panic` stubs, deliberately NOT here (see that file's module doc
//! comment and `gate.zig`).
//!
//! **Allocator-owned, unlike Part 1.** `codec.zig`'s `Writer`/`Reader` are
//! zero-allocation by design (Part 1's primitives are all fixed-size or
//! caller-bounded). A `RatchetTree` is inherently a DYNAMIC collection —
//! member count varies at runtime, `Capabilities`/`extensions` lists vary
//! per `LeafNode` — so this file (like the sibling `ssh` module's
//! `messages.readString`/`readNameList(gpa, r)`) takes an allocator for
//! every `decode`, and every decoded value OWNS the sub-slices it
//! allocated (`deinit(allocator)` frees them; slices that merely ALIAS the
//! input buffer — a `readVector()` result with no further parsing, e.g.
//! `LeafNode.encryption_key`/`signature`/`ParentNode.parent_hash` — are
//! NOT owned and must outlive the tree, matching `codec.Reader`'s own
//! no-copy convention one level down).
//!
//! **Wire encoding is byte-exact against the RFC's own struct order** —
//! every `encode`/`decode`/`encodedLen` triple below is a direct
//! transcription of RFC 9420 §7.1 (`ParentNode`)/§7.2 (`Capabilities`/
//! `Lifetime`/`Extension`/`LeafNode`/`LeafNodeTBS`)/§5.3 (`Credential`)/
//! §12.4.3.3 (`Node`, `optional<Node> ratchet_tree<V>` — the padded/
//! trimmed array-of-nodes wire shape `RatchetTree.decode`/`encode` use).
//! `encodedLen` exists ONLY so `encode` (and `RatchetTree.encode`, which
//! needs the TOTAL tree's byte length up front to size one allocation) can
//! size a destination without a scratch buffer or a growable writer — pure
//! arithmetic over already-in-memory fields, see `wire_lists.zig`'s module
//! doc comment.
//!
//! Model: RFC 9420 §4.1.1 (node/resolution concepts), §5.3 (`Credential`),
//! §7.1/§7.2 (`ParentNode`/`LeafNode`/`LeafNodeTBS`), §7.7 (add/remove leaf
//! tree-shape edits), §12.1.1-§12.1.3 (Add/Update/Remove proposal
//! APPLICATION semantics — not the proposal MESSAGE framing itself, which
//! is Part 5's job per `SPEC.md`), §12.4.3.3 (`Node`/`ratchet_tree<V>` wire
//! shape and its padding/trimming rule).

const std = @import("std");
const codec = @import("codec.zig");
const crypto = @import("crypto.zig");
const treemath = @import("treemath.zig");
const wire = @import("wire_lists.zig");

const varintLen = wire.varintLen;

pub const Error = error{
    /// A structurally-invalid but bounds-safe decode: a list byte length
    /// isn't a multiple of its fixed element width, an enum tag that
    /// should never appear on the wire in context did (e.g. a `Node` whose
    /// `node_type` decoded to `reserved`/an unrecognized tag), or a
    /// `select`-guarded field (`Lifetime`/`parent_hash`) is missing for
    /// the `leaf_node_source` that requires it.
    Malformed,
    /// `LeafNode.signature`/`signature_key` had the wrong length for the
    /// suite's signature scheme (this module currently only wires suite
    /// `0x0001`/Ed25519 — 64-byte signature, 32-byte public key, `suite
    /// .zig`'s `Nx`/§5.1.1).
    WrongKeyLength,
    /// `RatchetTree.addLeaf`/`updateLeaf`/`removeLeaf`: the leaf index
    /// named doesn't exist in the tree at all (`>= n_leaves`).
    InvalidLeafIndex,
} || codec.Error || crypto.Error || std.mem.Allocator.Error;

// ── §12.4.3.3: NodeType (also reused by treehash.zig's TreeHashInput) ────

pub const NodeType = enum(u8) { reserved = 0, leaf = 1, parent = 2, _ };

// ── §7.2: LeafNodeSource ──────────────────────────────────────────────────

pub const LeafNodeSource = enum(u8) { reserved = 0, key_package = 1, update = 2, commit = 3, _ };

// ── §5.3: CredentialType / Credential ────────────────────────────────────

pub const CredentialType = enum(u16) { reserved = 0, basic = 1, x509 = 2, _ };

/// RFC 9420 §5.3 `Credential`. `basic` is a bare opaque identity (the
/// application defines its encoding); `x509` is an ordered DER certificate
/// chain, `x509_certs[0]` the end-entity cert (`certificates[0]` in the
/// RFC's `Certificate certificates<V>`, each entry itself a `Certificate
/// { opaque cert_data<V>; }` — flattened here to `[][]const u8` of raw
/// `cert_data` since `Certificate` has no other field).
pub const Credential = union(enum) {
    basic: []const u8,
    x509: [][]const u8,

    pub fn credentialType(self: Credential) CredentialType {
        return switch (self) {
            .basic => .basic,
            .x509 => .x509,
        };
    }

    pub fn encodedLen(self: Credential) usize {
        return 2 + switch (self) {
            .basic => |id| varintLen(id.len) + id.len,
            .x509 => |certs| blk: {
                var body: usize = 0;
                for (certs) |c| body += varintLen(c.len) + c.len;
                break :blk varintLen(body) + body;
            },
        };
    }

    pub fn encode(self: Credential, w: *codec.Writer) codec.Error!void {
        try w.writeEnum(CredentialType, self.credentialType());
        switch (self) {
            .basic => |id| try w.writeVector(id),
            .x509 => |certs| {
                var body: usize = 0;
                for (certs) |c| body += varintLen(c.len) + c.len;
                try w.writeVarint(body);
                for (certs) |c| try w.writeVector(c);
            },
        }
    }

    /// Allocator-owning: `x509`'s `[][]const u8` slice is a fresh
    /// allocation (its individual `cert_data` entries alias the input
    /// buffer); `basic`'s payload aliases the input buffer directly.
    pub fn decode(allocator: std.mem.Allocator, r: *codec.Reader) !Credential {
        const t = try r.readEnum(CredentialType);
        return switch (t) {
            .basic => .{ .basic = try r.readVector() },
            .x509 => blk: {
                const bytes = try r.readVector();
                var sub = codec.Reader.init(bytes);
                var list: std.ArrayList([]const u8) = .empty;
                errdefer list.deinit(allocator);
                while (!sub.atEnd()) try list.append(allocator, try sub.readVector());
                break :blk .{ .x509 = try list.toOwnedSlice(allocator) };
            },
            else => error.Malformed,
        };
    }

    pub fn deinit(self: Credential, allocator: std.mem.Allocator) void {
        switch (self) {
            .basic => {},
            .x509 => |certs| allocator.free(certs),
        }
    }
};

// ── §7.2: Lifetime / Extension / Capabilities ────────────────────────────

pub const Lifetime = struct {
    not_before: u64,
    not_after: u64,

    pub fn encodedLen(_: Lifetime) usize {
        return 16;
    }
    pub fn encode(self: Lifetime, w: *codec.Writer) codec.Error!void {
        try w.writeU64(self.not_before);
        try w.writeU64(self.not_after);
    }
    pub fn decode(r: *codec.Reader) codec.Error!Lifetime {
        return .{ .not_before = try r.readU64(), .not_after = try r.readU64() };
    }
};

pub const Extension = struct {
    extension_type: u16,
    extension_data: []const u8,

    pub fn encodedLen(self: Extension) usize {
        return 2 + varintLen(self.extension_data.len) + self.extension_data.len;
    }
    pub fn encode(self: Extension, w: *codec.Writer) codec.Error!void {
        try w.writeU16(self.extension_type);
        try w.writeVector(self.extension_data);
    }
    /// Aliases the input buffer — no allocation (matches `codec.Reader`'s
    /// own no-copy convention; only the LIST of `Extension` needs an
    /// allocation, see `decodeExtensionList`).
    pub fn decode(r: *codec.Reader) codec.Error!Extension {
        const t = try r.readU16();
        const data = try r.readVector();
        return .{ .extension_type = t, .extension_data = data };
    }
};

fn extensionListLen(list: []const Extension) usize {
    return wire.varVecLen(Extension, list);
}
fn encodeExtensionList(w: *codec.Writer, list: []const Extension) codec.Error!void {
    try wire.encodeVarVec(Extension, w, list);
}
/// Made `pub` so callers outside this file can decode an
/// `Extension extensions<V>` vector, which several RFC 9420 structs carry
/// with the identical wire shape: `keypackage.KeyPackage.extensions` and
/// `content.ReInit`/`content.Proposal.group_context_extensions` (Part 5).
pub fn decodeExtensionList(allocator: std.mem.Allocator, r: *codec.Reader) ![]Extension {
    return wire.decodeVarVec(Extension, false, allocator, r, Extension.decode);
}

/// RFC 9420 §7.2. The five lists are all `uint16 foo<V>` vectors —
/// `ProtocolVersion`/`CipherSuite`/`ExtensionType`/`ProposalType`/
/// `CredentialType` are all `uint16`-tagged (`suite.CipherSuiteId`,
/// `NodeType`... etc. — none of those enum TYPES are reused directly here,
/// this struct stores the raw `u16` tag values, matching how a
/// capabilities list legitimately contains GREASE/unknown values a typed
/// enum would reject, RFC 9420 §13).
pub const Capabilities = struct {
    versions: []const u16,
    cipher_suites: []const u16,
    extensions: []const u16,
    proposals: []const u16,
    credentials: []const u16,

    pub fn encodedLen(self: Capabilities) usize {
        return wire.fixedVecLen(self.versions.len, 2) +
            wire.fixedVecLen(self.cipher_suites.len, 2) +
            wire.fixedVecLen(self.extensions.len, 2) +
            wire.fixedVecLen(self.proposals.len, 2) +
            wire.fixedVecLen(self.credentials.len, 2);
    }
    pub fn encode(self: Capabilities, w: *codec.Writer) codec.Error!void {
        try wire.encodeU16Vec(w, self.versions);
        try wire.encodeU16Vec(w, self.cipher_suites);
        try wire.encodeU16Vec(w, self.extensions);
        try wire.encodeU16Vec(w, self.proposals);
        try wire.encodeU16Vec(w, self.credentials);
    }
    pub fn decode(allocator: std.mem.Allocator, r: *codec.Reader) !Capabilities {
        const versions = try wire.decodeU16Vec(allocator, r);
        errdefer allocator.free(versions);
        const cipher_suites = try wire.decodeU16Vec(allocator, r);
        errdefer allocator.free(cipher_suites);
        const extensions = try wire.decodeU16Vec(allocator, r);
        errdefer allocator.free(extensions);
        const proposals = try wire.decodeU16Vec(allocator, r);
        errdefer allocator.free(proposals);
        const credentials = try wire.decodeU16Vec(allocator, r);
        return .{
            .versions = versions,
            .cipher_suites = cipher_suites,
            .extensions = extensions,
            .proposals = proposals,
            .credentials = credentials,
        };
    }
    pub fn deinit(self: Capabilities, allocator: std.mem.Allocator) void {
        allocator.free(self.versions);
        allocator.free(self.cipher_suites);
        allocator.free(self.extensions);
        allocator.free(self.proposals);
        allocator.free(self.credentials);
    }
};

// ── §7.2: LeafNode / LeafNodeTBS ──────────────────────────────────────────

/// RFC 9420 §7.2's `LeafNode`. The `select (LeafNode.leaf_node_source)`
/// field is `lifetime` (source `key_package`), absent (source `update`),
/// or `parent_hash` (source `commit`) — modeled as two `?`-optional Zig
/// fields rather than a tagged union so `leaf_node_source` (the RFC's own
/// discriminant) stays the single source of truth for which is active;
/// `encode`/`decode`/`verifySignature` all switch on it, never on
/// `lifetime != null`/`parent_hash != null` alone.
pub const LeafNode = struct {
    encryption_key: []const u8,
    signature_key: []const u8,
    credential: Credential,
    capabilities: Capabilities,
    leaf_node_source: LeafNodeSource,
    lifetime: ?Lifetime = null,
    parent_hash: ?[]const u8 = null,
    extensions: []const Extension,
    signature: []const u8,

    fn selectFieldLen(self: LeafNode) usize {
        return switch (self.leaf_node_source) {
            .key_package => 16, // Lifetime
            .update => 0,
            .commit => blk: {
                const ph = self.parent_hash orelse break :blk 0; // malformed; encode() will surface it
                break :blk varintLen(ph.len) + ph.len;
            },
            else => 0,
        };
    }
    fn encodeSelectField(self: LeafNode, w: *codec.Writer) Error!void {
        switch (self.leaf_node_source) {
            .key_package => try (self.lifetime orelse return error.Malformed).encode(w),
            .update => {},
            .commit => try w.writeVector(self.parent_hash orelse return error.Malformed),
            else => {},
        }
    }

    pub fn encodedLen(self: LeafNode) usize {
        return varintLen(self.encryption_key.len) + self.encryption_key.len +
            varintLen(self.signature_key.len) + self.signature_key.len +
            self.credential.encodedLen() +
            self.capabilities.encodedLen() +
            1 + // leaf_node_source
            self.selectFieldLen() +
            extensionListLen(self.extensions) +
            varintLen(self.signature.len) + self.signature.len;
    }

    pub fn encode(self: LeafNode, w: *codec.Writer) Error!void {
        try w.writeVector(self.encryption_key);
        try w.writeVector(self.signature_key);
        try self.credential.encode(w);
        try self.capabilities.encode(w);
        try w.writeEnum(LeafNodeSource, self.leaf_node_source);
        try self.encodeSelectField(w);
        try encodeExtensionList(w, self.extensions);
        try w.writeVector(self.signature);
    }

    pub fn decode(allocator: std.mem.Allocator, r: *codec.Reader) !LeafNode {
        const encryption_key = try r.readVector();
        const signature_key = try r.readVector();
        const credential = try Credential.decode(allocator, r);
        errdefer credential.deinit(allocator);
        const capabilities = try Capabilities.decode(allocator, r);
        errdefer capabilities.deinit(allocator);
        const source = try r.readEnum(LeafNodeSource);
        var lifetime: ?Lifetime = null;
        var parent_hash: ?[]const u8 = null;
        switch (source) {
            .key_package => lifetime = try Lifetime.decode(r),
            .update => {},
            .commit => parent_hash = try r.readVector(),
            else => return error.Malformed,
        }
        const extensions = try decodeExtensionList(allocator, r);
        errdefer allocator.free(extensions);
        const signature = try r.readVector();
        return .{
            .encryption_key = encryption_key,
            .signature_key = signature_key,
            .credential = credential,
            .capabilities = capabilities,
            .leaf_node_source = source,
            .lifetime = lifetime,
            .parent_hash = parent_hash,
            .extensions = extensions,
            .signature = signature,
        };
    }

    pub fn deinit(self: LeafNode, allocator: std.mem.Allocator) void {
        self.credential.deinit(allocator);
        self.capabilities.deinit(allocator);
        allocator.free(self.extensions);
    }

    /// RFC 9420 §7.2's `LeafNodeTBS` — `LeafNode` minus `signature`, PLUS
    /// (only when `leaf_node_source` is `update`/`commit`) a trailing
    /// `opaque group_id<V>; uint32 leaf_index;` — the group binds the
    /// signature once the leaf is actually IN a group; a `key_package`
    /// LeafNode (not yet in any group) signs neither.
    pub fn tbsEncodedLen(self: LeafNode, group_id_len: usize) usize {
        var total = varintLen(self.encryption_key.len) + self.encryption_key.len +
            varintLen(self.signature_key.len) + self.signature_key.len +
            self.credential.encodedLen() +
            self.capabilities.encodedLen() +
            1 +
            self.selectFieldLen() +
            extensionListLen(self.extensions);
        switch (self.leaf_node_source) {
            .key_package => {},
            .update, .commit => total += varintLen(group_id_len) + group_id_len + 4,
            else => {},
        }
        return total;
    }
    pub fn tbsEncode(self: LeafNode, w: *codec.Writer, group_id: []const u8, leaf_index: u32) Error!void {
        try w.writeVector(self.encryption_key);
        try w.writeVector(self.signature_key);
        try self.credential.encode(w);
        try self.capabilities.encode(w);
        try w.writeEnum(LeafNodeSource, self.leaf_node_source);
        try self.encodeSelectField(w);
        try encodeExtensionList(w, self.extensions);
        switch (self.leaf_node_source) {
            .key_package => {},
            .update, .commit => {
                try w.writeVector(group_id);
                try w.writeU32(leaf_index);
            },
            else => {},
        }
    }

    /// RFC 9420 §7.2/§5.1.2: `VerifyWithLabel(signature_key, "LeafNodeTBS",
    /// LeafNodeTBS, signature)`. `group_id`/`leaf_index` are ignored (and
    /// may be anything, e.g. `""`/`0`) when `leaf_node_source ==
    /// .key_package` — see `tbsEncode`. A `signature_key`/`signature` that
    /// does not parse in suite `S`'s encoding (`S.decodePublicKey`/
    /// `S.decodeSignature`) is `error.WrongKeyLength`, not a crash.
    pub fn verifySignature(self: LeafNode, comptime S: type, allocator: std.mem.Allocator, group_id: []const u8, leaf_index: u32) !void {
        const pk = try S.decodePublicKey(self.signature_key);
        const sig = try S.decodeSignature(self.signature);
        const len = self.tbsEncodedLen(group_id.len);
        const buf = try allocator.alloc(u8, len);
        defer allocator.free(buf);
        var w = codec.Writer.init(buf);
        try self.tbsEncode(&w, group_id, leaf_index);
        const content = w.finish();
        try crypto.VerifyWithLabelAlloc(S, allocator, pk, "LeafNodeTBS", content, sig);
    }

    /// The signing counterpart of `verifySignature`: `SignWithLabel(.,
    /// "LeafNodeTBS", LeafNodeTBS)` over `self` with its `signature` field
    /// ignored. Does not mutate `self` — the caller stores the returned
    /// bytes and assigns them, the same contract `keypackage.KeyPackage
    /// .sign` and `welcome.GroupInfo.sign` have, and for the same reason:
    /// `signature` aliases caller memory and this file owns no allocation
    /// policy for it.
    ///
    /// `group_id`/`leaf_index` are ignored for a `key_package`-sourced leaf
    /// and REQUIRED for an `update`- or `commit`-sourced one (§7.2's
    /// `LeafNodeTBS` binds those two fields only in the latter case) —
    /// exactly the asymmetry `tbsEncode` implements, expressed here by
    /// taking the same two arguments rather than a second entry point.
    pub fn sign(
        self: LeafNode,
        comptime S: type,
        allocator: std.mem.Allocator,
        key_pair: *const S.Sig.KeyPair,
        group_id: []const u8,
        leaf_index: u32,
    ) !S.Sig.Signature {
        const buf = try allocator.alloc(u8, self.tbsEncodedLen(group_id.len));
        defer allocator.free(buf);
        var w = codec.Writer.init(buf);
        try self.tbsEncode(&w, group_id, leaf_index);
        return crypto.SignWithLabelAlloc(S, allocator, key_pair, "LeafNodeTBS", w.finish());
    }
};

// ── §7.1: ParentNode ──────────────────────────────────────────────────────

pub const ParentNode = struct {
    encryption_key: []const u8,
    parent_hash: []const u8,
    /// MUST be sorted increasing (RFC 9420 §7.1) — not enforced by this
    /// struct (a decode-time policy check, not a wire-shape concern; the
    /// KAT harness's tree-validation tests may add an explicit check if a
    /// vector exercises it).
    unmerged_leaves: []const u32,

    pub fn encodedLen(self: ParentNode) usize {
        return varintLen(self.encryption_key.len) + self.encryption_key.len +
            varintLen(self.parent_hash.len) + self.parent_hash.len +
            wire.fixedVecLen(self.unmerged_leaves.len, 4);
    }
    pub fn encode(self: ParentNode, w: *codec.Writer) codec.Error!void {
        try w.writeVector(self.encryption_key);
        try w.writeVector(self.parent_hash);
        try wire.encodeU32Vec(w, self.unmerged_leaves);
    }
    pub fn decode(allocator: std.mem.Allocator, r: *codec.Reader) !ParentNode {
        const encryption_key = try r.readVector();
        const parent_hash = try r.readVector();
        const unmerged_leaves = try wire.decodeU32Vec(allocator, r);
        return .{ .encryption_key = encryption_key, .parent_hash = parent_hash, .unmerged_leaves = unmerged_leaves };
    }
    pub fn deinit(self: ParentNode, allocator: std.mem.Allocator) void {
        allocator.free(self.unmerged_leaves);
    }

    /// Returns a copy of `self` with `unmerged_leaves` replaced by a fresh
    /// allocation containing the old list plus `leaf_index` appended
    /// (caller frees the OLD `unmerged_leaves` — this does not, since the
    /// caller may still hold other references to it, e.g. mid-iteration).
    /// **Inserted in sorted position, not appended.** RFC 9420 §7.1: "The
    /// entries in the unmerged_leaves vector MUST be sorted in increasing
    /// order." Appending happens to be sorted whenever leaves are only ever
    /// added to the right, which is the only case Part 2 could produce —
    /// but an Add that reuses a blank leaf to the LEFT of an existing
    /// unmerged leaf breaks it, and the damage is invisible until a
    /// `resolution` (which reads this list in order) hands a path secret to
    /// the wrong node, or a tree hash diverges.
    pub fn withAppendedUnmerged(self: ParentNode, allocator: std.mem.Allocator, leaf_index: u32) !ParentNode {
        var new_list = try allocator.alloc(u32, self.unmerged_leaves.len + 1);
        var at: usize = self.unmerged_leaves.len;
        for (self.unmerged_leaves, 0..) |existing, i| {
            if (existing > leaf_index) {
                at = i;
                break;
            }
        }
        @memcpy(new_list[0..at], self.unmerged_leaves[0..at]);
        new_list[at] = leaf_index;
        @memcpy(new_list[at + 1 ..], self.unmerged_leaves[at..]);
        return .{ .encryption_key = self.encryption_key, .parent_hash = self.parent_hash, .unmerged_leaves = new_list };
    }
};

// ── §12.4.3.3: Node ────────────────────────────────────────────────────────

pub const Node = union(enum) {
    leaf: LeafNode,
    parent: ParentNode,

    pub fn nodeType(self: Node) NodeType {
        return switch (self) {
            .leaf => .leaf,
            .parent => .parent,
        };
    }
    pub fn encodedLen(self: Node) usize {
        return 1 + switch (self) {
            .leaf => |l| l.encodedLen(),
            .parent => |p| p.encodedLen(),
        };
    }
    pub fn encode(self: Node, w: *codec.Writer) Error!void {
        try w.writeEnum(NodeType, self.nodeType());
        switch (self) {
            .leaf => |l| try l.encode(w),
            .parent => |p| try p.encode(w),
        }
    }
    pub fn decode(allocator: std.mem.Allocator, r: *codec.Reader) !Node {
        const t = try r.readEnum(NodeType);
        return switch (t) {
            .leaf => .{ .leaf = try LeafNode.decode(allocator, r) },
            .parent => .{ .parent = try ParentNode.decode(allocator, r) },
            else => error.Malformed,
        };
    }
    pub fn deinit(self: Node, allocator: std.mem.Allocator) void {
        switch (self) {
            .leaf => |l| l.deinit(allocator),
            .parent => |p| p.deinit(allocator),
        }
    }
};

// ── RatchetTree: the array-based container (Appendix C / `treemath.zig`) ──

/// The next value of the form `2^(d+1) - 1` that is `>= n` (RFC 9420
/// §12.4.3.3's padding rule: a `ratchet_tree<V>` vector with its trailing
/// blanks trimmed MUST be extended back to this width on decode). `0` maps
/// to `0` (the empty tree — never actually produced by any KAT here, but a
/// well-defined identity rather than an infinite loop).
fn paddedWidth(n: usize) usize {
    if (n == 0) return 0;
    var width: usize = 1;
    while (width < n) width = width * 2 + 1;
    return width;
}

/// The array-based ratchet tree (RFC 9420 Appendix C / `treemath.zig`):
/// `nodes[i]` is `null` for a blank node, `Node.leaf`/`Node.parent`
/// otherwise. Owns every non-aliased sub-allocation reachable from
/// `nodes` — `deinit` frees the whole tree.
pub const RatchetTree = struct {
    allocator: std.mem.Allocator,
    nodes: []?Node,

    pub fn nLeaves(self: RatchetTree) usize {
        return (self.nodes.len + 1) / 2;
    }

    /// The `LeafNode` at a LEAF index, or `null` when that leaf is blank or
    /// beyond the tree.
    ///
    /// Appendix C's array layout puts leaf `i` at node index `2 * i`, and
    /// until this existed every caller outside the module did that doubling
    /// itself and unwrapped the `Node` union by hand — `example-apps/mls-chat`
    /// needed it twice, once to find a sender's signature key and once to
    /// print who a leaf is. A tree that exposes `nodes` and `nLeaves()` and
    /// nothing between them makes its own index convention the consumer's
    /// problem, which is how an off-by-one in someone else's code becomes a
    /// signature verified against the wrong member.
    ///
    /// `null` rather than an error: a blank leaf is an ordinary state (every
    /// Remove leaves one behind), not a failure.
    pub fn leafNode(self: RatchetTree, leaf_index: u32) ?LeafNode {
        const node_index: usize = @as(usize, leaf_index) * 2;
        if (node_index >= self.nodes.len) return null;
        const node = self.nodes[node_index] orelse return null;
        return switch (node) {
            .leaf => |l| l,
            // Unreachable for a well-formed tree — an even node index is
            // always a leaf slot — but this type is built from wire data, so
            // "cannot happen" is answered rather than asserted.
            .parent => null,
        };
    }

    pub fn deinit(self: *RatchetTree) void {
        for (self.nodes) |maybe_node| if (maybe_node) |n| n.deinit(self.allocator);
        self.allocator.free(self.nodes);
        self.* = undefined;
    }

    /// RFC 9420 §12.4.3.3: reads the varint-length-prefixed `optional<Node>
    /// ratchet_tree<V>` vector (INCLUDING that outer length prefix — `r`
    /// must be positioned right before it), then pads the result back out
    /// to `paddedWidth` with blanks (the sender trims trailing blanks; the
    /// receiver MUST re-extend).
    ///
    /// The result takes much more memory than its bytes: the one octet of a
    /// blank node becomes a slot of `@sizeOf(?Node)`, a few hundred bytes. It is
    /// linear in the input, and this module sets no limit on a message; bound
    /// the size of what is handed in.
    pub fn decode(allocator: std.mem.Allocator, r: *codec.Reader) !RatchetTree {
        const bytes = try r.readVector();
        var sub = codec.Reader.init(bytes);
        var list: std.ArrayList(?Node) = .empty;
        errdefer {
            for (list.items) |m| if (m) |n| n.deinit(allocator);
            list.deinit(allocator);
        }
        while (!sub.atEnd()) {
            if (try sub.readPresence()) {
                // Room first, so a decoded node always has an owner.
                try list.ensureUnusedCapacity(allocator, 1);
                list.appendAssumeCapacity(try Node.decode(allocator, &sub));
            } else {
                try list.append(allocator, null);
            }
        }
        // §12.4.3.3: "The receiver MUST check that the last node in
        // ratchet_tree is non-blank" — which also refuses the empty vector:
        // no group has a tree of zero nodes.
        if (list.items.len == 0 or list.items[list.items.len - 1] == null) return error.Malformed;
        const target = paddedWidth(list.items.len);
        while (list.items.len < target) try list.append(allocator, null);
        var t: RatchetTree = .{ .allocator = allocator, .nodes = try list.toOwnedSlice(allocator) };
        errdefer t.deinit();
        try t.validateUnmergedLeaves();
        return t;
    }

    /// ⭐ RFC 9420 §7.1: every entry of a `ParentNode.unmerged_leaves` is a
    /// LEAF INDEX in this tree. The wire type is a bare `u32` and
    /// `ParentNode.decode` cannot check it — a node does not know the tree it
    /// will land in — so the check belongs here, at the first moment the tree
    /// exists, and it must run before anything walks the nodes.
    ///
    /// **This is a memory-safety boundary, not a tidiness check.**
    /// `treekem.resolution` turns each entry into the node index `2 * li`
    /// (§4.1.1's doubling) and callers subscript `nodes` with the result:
    /// `validateParentHashes` reads `parentHashField(t, d_idx)` for every
    /// entry of a resolution. An unchecked entry is therefore an attacker-
    /// chosen array subscript, reachable from a `Welcome` before any
    /// credential or leaf signature has been looked at — a remote panic in
    /// safe builds, and in ReleaseFast a wild read whose result decides
    /// whether the tree is accepted.
    ///
    /// §12.4.3.1's two bullets about the entries are checked here too: each
    /// "represents a non-blank leaf node that is a descendant of the parent
    /// node", and "every non-blank intermediate node between the leaf node and
    /// the parent node contains the entry for the leaf node in its own
    /// unmerged_leaves". A blank leaf in a list would sit in every resolution
    /// above it with no key to encrypt to, so every Commit whose path reaches
    /// it would fail.
    pub fn validateUnmergedLeaves(self: RatchetTree) !void {
        const n_leaves = self.nLeaves();
        for (self.nodes) |maybe| {
            const node = maybe orelse continue;
            const p = switch (node) {
                .parent => |pn| pn,
                .leaf => continue,
            };
            var prev: ?u32 = null;
            for (p.unmerged_leaves) |li| {
                if (li >= n_leaves) return error.Malformed;
                // §7.1 also fixes the order ("sorted in increasing order"),
                // and it is load-bearing rather than cosmetic: the §7.9.2
                // link criterion compares this list as a SET against a
                // resolution, so duplicates would let one leaf stand in for
                // several and change which trees are judged valid.
                if (prev) |q| if (li <= q) return error.Malformed;
                prev = li;
            }
        }
        // A second pass: it searches OTHER nodes' lists, all known to be
        // ascending only now.
        for (self.nodes, 0..) |maybe, idx| {
            const node = maybe orelse continue;
            const p = switch (node) {
                .parent => |pn| pn,
                .leaf => continue,
            };
            for (p.unmerged_leaves) |li| {
                var at = 2 * @as(usize, li);
                if (self.nodes[at] == null) return error.Malformed;
                while (true) {
                    // Null at the root: `idx` is not above this leaf.
                    at = treemath.parent(at, n_leaves) orelse return error.Malformed;
                    if (at == idx) break;
                    if (at >= self.nodes.len) continue;
                    switch (self.nodes[at] orelse continue) {
                        .parent => |between| if (!containsAscending(between.unmerged_leaves, li)) return error.Malformed,
                        .leaf => return error.Malformed,
                    }
                }
            }
        }
    }

    fn containsAscending(list: []const u32, li: u32) bool {
        return std.sort.binarySearch(u32, list, li, struct {
            fn order(want: u32, have: u32) std.math.Order {
                return std.math.order(want, have);
            }
        }.order) != null;
    }

    /// `treemath.direct_path` of a leaf inside this tree, in this file's
    /// error names.
    fn directPath(leaf_node: usize, n_leaves: usize, buf: []usize) error{ BufferTooShort, InvalidLeafIndex }![]usize {
        return treemath.direct_path(leaf_node, n_leaves, buf) catch |e| switch (e) {
            error.BufferTooShort => error.BufferTooShort,
            error.InvalidNodeIndex => error.InvalidLeafIndex,
        };
    }

    /// The mirror of `decode`: trims trailing blanks (RFC 9420 §12.4.3.3:
    /// "the sender MUST NOT include blank nodes after the last non-blank
    /// node"), then emits the varint-length-prefixed vector. Returns a
    /// freshly allocated buffer the caller owns.
    pub fn encode(self: RatchetTree, allocator: std.mem.Allocator) ![]u8 {
        var count: usize = 0;
        var i: usize = self.nodes.len;
        while (i > 0) {
            i -= 1;
            if (self.nodes[i] != null) {
                count = i + 1;
                break;
            }
        }
        var body: usize = 0;
        for (self.nodes[0..count]) |m| {
            body += 1;
            if (m) |n| body += n.encodedLen();
        }
        const total = varintLen(body) + body;
        const out = try allocator.alloc(u8, total);
        errdefer allocator.free(out);
        var w = codec.Writer.init(out);
        try w.writeVarint(body);
        for (self.nodes[0..count]) |m| {
            try w.writePresence(m != null);
            if (m) |n| try n.encode(&w);
        }
        return w.finish();
    }

    fn blank(self: *RatchetTree, index: usize) void {
        if (self.nodes[index]) |old| old.deinit(self.allocator);
        self.nodes[index] = null;
    }

    /// RFC 9420 §12.4.1/§12.4.2's external-Commit step: "assign the sender
    /// the leftmost blank leaf node in the new ratchet tree. If there are
    /// no blank leaf nodes in the new ratchet tree, expand the tree to the
    /// right as defined in Section 7.7 and assign the leftmost new blank
    /// leaf to the sender." Returns that leaf index; the slot is left
    /// BLANK.
    ///
    /// **Why this is not `addLeaf`, even though both hunt the leftmost
    /// blank.** `addLeaf` is §12.1.1's Add: it installs a leaf and appends
    /// the new index to `unmerged_leaves` on every non-blank ancestor,
    /// because an Add publishes a leaf that nobody's path secrets cover
    /// yet. An external Commit's sender fills the slot from its own
    /// `UpdatePath` instead (§12.4.3.2: external Commits MUST carry a
    /// path), and §7.5's merge blanks that whole direct path and rebuilds
    /// it with EMPTY `unmerged_leaves` — so doing the Add bookkeeping here
    /// would write state the very next step erases. Reserving the index
    /// without touching anything else is the whole operation.
    ///
    /// Both sides of an external Commit call this and MUST reach the same
    /// index; it is the one step the RFC makes sender and receiver compute
    /// independently rather than transmit.
    pub fn assignBlankLeaf(self: *RatchetTree) !usize {
        const n_leaves = self.nLeaves();
        var i: usize = 0;
        while (i < n_leaves) : (i += 1) {
            if (self.nodes[i * 2] == null) return i;
        }
        // §7.7's expansion: the tree doubles in leaves, so the node array
        // goes from `w` to `2w + 1` (a new root plus a right subtree the
        // size of the old whole tree). Identical arithmetic to `addLeaf`'s
        // extension branch — deliberately, since a group that reaches the
        // same shape by an Add and by an external join must have the same
        // tree.
        const old_width = self.nodes.len;
        const new_width = if (old_width == 0) 1 else old_width * 2 + 1;
        const new_nodes = try self.allocator.realloc(self.nodes, new_width);
        for (new_nodes[old_width..]) |*slot| slot.* = null;
        self.nodes = new_nodes;
        return n_leaves;
    }

    /// RFC 9420 §12.1.1 Add proposal application (tree-shape half only —
    /// NOT the "add L's leaf index to unmerged_leaves" bookkeeping's
    /// interaction with `resolution`, which doesn't apply here: this is
    /// mechanical index bookkeeping, not the Fable-flagged resolution
    /// ALGORITHM itself). Finds the leftmost blank leaf (extending the
    /// tree by one level if none exists), places `leaf` there, and adds
    /// the new leaf's index to `unmerged_leaves` on every non-blank
    /// ancestor. Takes ownership of `leaf`'s allocator-owned sub-slices on
    /// success; on an error the leaf is still the caller's and no node has
    /// changed. Returns the new member's leaf index. The search for a blank
    /// leaf starts at the left every time, so `k` Adds to a group of `n` cost
    /// O(k·n).
    pub fn addLeaf(self: *RatchetTree, leaf: LeafNode) !usize {
        var n_leaves = self.nLeaves();
        var leaf_index: ?usize = null;
        var i: usize = 0;
        while (i < n_leaves) : (i += 1) {
            if (self.nodes[i * 2] == null) {
                leaf_index = i;
                break;
            }
        }
        if (leaf_index == null) {
            const old_width = self.nodes.len;
            const new_width = if (old_width == 0) 1 else old_width * 2 + 1;
            const new_nodes = try self.allocator.realloc(self.nodes, new_width);
            for (new_nodes[old_width..]) |*slot| slot.* = null;
            self.nodes = new_nodes;
            leaf_index = n_leaves;
            n_leaves = self.nLeaves();
        }
        const li = leaf_index.?;

        var path_buf: [treemath.max_path_len]usize = undefined;
        const path = try directPath(li * 2, n_leaves, &path_buf);
        // Every new list first, then the nodes: running out of memory half
        // way must leave the tree as it was.
        var updated: [treemath.max_path_len]?ParentNode = @splat(null);
        errdefer for (updated) |u| if (u) |p| self.allocator.free(p.unmerged_leaves);
        for (path, updated[0..path.len]) |idx, *u| {
            // An internal direct-path node is always a parent slot.
            if (self.nodes[idx]) |node| if (node == .parent) {
                u.* = try node.parent.withAppendedUnmerged(self.allocator, @intCast(li));
            };
        }
        for (path, updated[0..path.len]) |idx, u| if (u) |p| {
            self.allocator.free(self.nodes[idx].?.parent.unmerged_leaves);
            self.nodes[idx] = .{ .parent = p };
        };
        self.nodes[li * 2] = .{ .leaf = leaf };
        return li;
    }

    /// RFC 9420 §12.1.2 Update proposal application: replace the sender's
    /// `LeafNode`, blank the direct path. Takes ownership of `new_leaf`.
    pub fn updateLeaf(self: *RatchetTree, sender_index: usize, new_leaf: LeafNode) !void {
        if (sender_index >= self.nLeaves()) return error.InvalidLeafIndex;
        const li = sender_index * 2;
        self.blank(li);
        self.nodes[li] = .{ .leaf = new_leaf };
        const n_leaves = self.nLeaves();
        var path_buf: [treemath.max_path_len]usize = undefined;
        const path = try directPath(li, n_leaves, &path_buf);
        for (path) |idx| self.blank(idx);
    }

    fn hasNonBlankLeaf(nodes: []const ?Node) bool {
        var i: usize = 0;
        while (i < nodes.len) : (i += 2) if (nodes[i] != null) return true;
        return false;
    }

    /// RFC 9420 §12.1.3 Remove proposal application + §7.7's truncation:
    /// blank the removed leaf and its direct path, then repeatedly drop
    /// the tree's right subtree while it holds no non-blank leaf.
    pub fn removeLeaf(self: *RatchetTree, removed_index: usize) !void {
        if (removed_index >= self.nLeaves()) return error.InvalidLeafIndex;
        const li = removed_index * 2;
        self.blank(li);
        var n_leaves = self.nLeaves();
        var path_buf: [treemath.max_path_len]usize = undefined;
        const path = try directPath(li, n_leaves, &path_buf);
        for (path) |idx| self.blank(idx);

        while (n_leaves > 1) {
            const root_idx = treemath.root(n_leaves);
            const left_idx = treemath.left(root_idx) orelse break;
            // The left subtree occupies indices `[0, 2*left_idx+1)` — NOT
            // `[0, left_idx]`: `left_idx` is the ARRAY INDEX of the left
            // subtree's own ROOT node (the middle of that span), not its
            // boundary. For a perfect tree the left subtree of an
            // `n_leaves`-leaf tree always has exactly `n_leaves/2` leaves,
            // so its width is `2*left_idx + 1` (`node_width(n_leaves/2)`,
            // which for power-of-two `n_leaves` equals `2*left_idx+1`
            // algebraically: `left_idx = n_leaves/2 - 1`). The right subtree
            // starts one slot after the ROOT (`root_idx`, at index
            // `2*left_idx+1`), i.e. at `2*left_idx+2`.
            const right_start = 2 * left_idx + 2;
            if (hasNonBlankLeaf(self.nodes[right_start..])) break;
            // `blank`, not a bare `deinit`: the realloc below can fail, and
            // the caller's `deinit` must then find these slots empty.
            for (right_start..self.nodes.len) |idx| self.blank(idx);
            // ⭐ The current ROOT (index `2*left_idx+1`) is dropped by the
            // realloc too — it sits between the left subtree and
            // the right one, so the loop above steps over it. On the FIRST
            // iteration it is already blank, because the removed leaf's
            // direct path ends at the root; on a LATER one the node being
            // dropped need never have been on that path, and its
            // `unmerged_leaves` allocation went with the realloc. `blank`
            // is null-safe, so covering both costs nothing.
            self.blank(2 * left_idx + 1);
            self.nodes = try self.allocator.realloc(self.nodes, 2 * left_idx + 1);
            n_leaves = self.nLeaves();
        }
    }
};

// ── §7.2: sign is the exact inverse of verifySignature ────────────────────

test "§7.2: LeafNode.sign round-trips through verifySignature, and the group binding is real" {
    const gpa = std.testing.allocator;
    const S = @import("suite.zig").default;

    var seed: [32]u8 = @splat(0x27);
    const kp = try S.Sig.KeyPair.generateDeterministic(seed);
    seed = @splat(0);
    const sig_pub = kp.public_key.toBytes();

    var leaf: LeafNode = .{
        .encryption_key = &@as([32]u8, @splat(0xa0)),
        .signature_key = &sig_pub,
        .credential = .{ .basic = "signer" },
        .capabilities = .{
            .versions = &.{1},
            .cipher_suites = &.{1},
            .extensions = &.{},
            .proposals = &.{},
            .credentials = &.{1},
        },
        .leaf_node_source = .commit,
        .parent_hash = &@as([32]u8, @splat(0xb0)),
        .extensions = &.{},
        .signature = &.{},
    };

    const sig = try leaf.sign(S, gpa, &kp, "the-group", 3);
    const sig_bytes = sig.toBytes();
    leaf.signature = &sig_bytes;
    try leaf.verifySignature(S, gpa, "the-group", 3);

    // §7.2 binds `group_id` and `leaf_index` into a commit-sourced
    // LeafNodeTBS. If it did not, a leaf signed for one position could be
    // replayed into another — so both must break the check.
    try std.testing.expectError(error.SignatureVerificationFailed, leaf.verifySignature(S, gpa, "the-group", 4));
    try std.testing.expectError(error.SignatureVerificationFailed, leaf.verifySignature(S, gpa, "other-group", 3));

    // ... and for a key_package-sourced leaf neither is in the TBS, so
    // signing under one position and verifying under another MUST succeed.
    var kp_leaf = leaf;
    kp_leaf.leaf_node_source = .key_package;
    kp_leaf.parent_hash = null;
    kp_leaf.lifetime = .{ .not_before = 0, .not_after = 1 };
    const kp_sig = try kp_leaf.sign(S, gpa, &kp, "", 0);
    const kp_sig_bytes = kp_sig.toBytes();
    kp_leaf.signature = &kp_sig_bytes;
    try kp_leaf.verifySignature(S, gpa, "anything-at-all", 77);
}

// ── §7.1: unmerged_leaves stays sorted ────────────────────────────────────

// Regression guard for `withAppendedUnmerged`. §7.1 makes the ordering a
// MUST, and it is load-bearing: `resolution` reads this list in order, so
// an out-of-order entry hands a path secret to the wrong node. No KAT
// covers it — the passive-client sessions never happen to add a leaf to
// the LEFT of an existing unmerged one, so a plain append passes all of
// them. Without this test the ordering could be lost silently.
test "leafNode: leaf index is doubled, a blank leaf is null, past the end is null" {
    // Three leaf slots (node width 5), leaf 1 blank — the shape a Remove
    // leaves behind. Built by hand rather than decoded, so the test says what
    // the layout is instead of inheriting it from the decoder it is checking.
    const leaf0: LeafNode = .{
        .encryption_key = &@as([32]u8, @splat(0x00)),
        .signature_key = &@as([32]u8, @splat(0x10)),
        .credential = .{ .basic = "zero" },
        .capabilities = .{ .versions = &.{1}, .cipher_suites = &.{1}, .extensions = &.{}, .proposals = &.{}, .credentials = &.{1} },
        .leaf_node_source = .key_package,
        .lifetime = .{ .not_before = 0, .not_after = 1 },
        .extensions = &.{},
        .signature = &.{},
    };
    var leaf2 = leaf0;
    leaf2.credential = .{ .basic = "two" };

    const parent: ParentNode = .{
        .encryption_key = &@as([32]u8, @splat(0x20)),
        .parent_hash = &.{},
        .unmerged_leaves = &.{},
    };

    var nodes = [_]?Node{
        .{ .leaf = leaf0 }, // node 0 = leaf 0
        .{ .parent = parent }, // node 1 = a parent, NOT a leaf
        null, // node 2 = leaf 1, blank
        .{ .parent = parent }, // node 3
        .{ .leaf = leaf2 }, // node 4 = leaf 2
    };
    const t: RatchetTree = .{ .allocator = std.testing.allocator, .nodes = &nodes };

    try std.testing.expectEqual(@as(usize, 3), t.nLeaves());

    // The doubling is the point: leaf 2 lives at node 4. An implementation
    // that forgot it would hand back node 2 — which here is `null`, and in a
    // full tree would be somebody else's leaf.
    const got2 = t.leafNode(2) orelse return error.TestExpectedLeaf;
    try std.testing.expectEqualStrings("two", got2.credential.basic);
    const got0 = t.leafNode(0) orelse return error.TestExpectedLeaf;
    try std.testing.expectEqualStrings("zero", got0.credential.basic);

    try std.testing.expect(t.leafNode(1) == null); // blank
    try std.testing.expect(t.leafNode(3) == null); // past the end
    try std.testing.expect(t.leafNode(std.math.maxInt(u32)) == null); // no overflow
}

test "§7.1: withAppendedUnmerged inserts in order, not at the end" {
    const gpa = std.testing.allocator;
    const node: ParentNode = .{
        .encryption_key = &.{},
        .parent_hash = &.{},
        .unmerged_leaves = &.{ 2, 5 },
    };

    // A leaf reclaimed to the LEFT of both must land first, not last.
    const left = try node.withAppendedUnmerged(gpa, 1);
    defer gpa.free(left.unmerged_leaves);
    try std.testing.expectEqualSlices(u32, &.{ 1, 2, 5 }, left.unmerged_leaves);

    // ... and one in the middle keeps the run ascending.
    const mid = try node.withAppendedUnmerged(gpa, 3);
    defer gpa.free(mid.unmerged_leaves);
    try std.testing.expectEqualSlices(u32, &.{ 2, 3, 5 }, mid.unmerged_leaves);

    // The append case must still work — this is the one a plain append
    // would also get right, which is why it cannot stand alone.
    const right = try node.withAppendedUnmerged(gpa, 9);
    defer gpa.free(right.unmerged_leaves);
    try std.testing.expectEqualSlices(u32, &.{ 2, 5, 9 }, right.unmerged_leaves);
}

test "§7.1: a peer-supplied unmerged leaf index outside the tree is refused at decode" {
    // ⭐⭐ The array subscript a hostile `Welcome` used to control. Every
    // entry here is doubled into a NODE index by `treekem.resolution`, and
    // `validateParentHashes` — which runs on a stranger's tree before any
    // credential or signature is examined — reads `nodes[that index]`. An
    // out-of-range entry was a remote panic in safe builds and, in
    // ReleaseFast, a wild read whose result decided whether the tree was
    // accepted.
    const gpa = std.testing.allocator;

    // A 2-leaf tree: node 0 = leaf, node 1 = parent, node 2 = leaf. The
    // parent claims leaf 0x7FFFFFFF, i.e. node index 0xFFFFFFFE.
    var buf: [512]u8 = undefined;
    var w = codec.Writer.init(&buf);
    var body: [512]u8 = undefined;
    var bw = codec.Writer.init(&body);
    try bw.writePresence(false); // node 0: blank leaf
    try bw.writePresence(true); // node 1: the hostile parent
    try bw.writeU8(@backingInt(NodeType.parent));
    try bw.writeVector(&.{}); // encryption_key
    try bw.writeVector(&.{}); // parent_hash
    try wire.encodeU32Vec(&bw, &[_]u32{0x7FFF_FFFF}); // unmerged_leaves
    try bw.writePresence(false); // node 2: blank leaf
    try w.writeVector(bw.finish());

    var r = codec.Reader.init(w.finish());
    try std.testing.expectError(error.Malformed, RatchetTree.decode(gpa, &r));

    // §7.1's ordering is enforced with it: an unsorted or duplicated list
    // would let one leaf stand in for several in the §7.9.2 set comparison.
    var body2: [512]u8 = undefined;
    var bw2 = codec.Writer.init(&body2);
    try bw2.writePresence(false);
    try bw2.writePresence(true);
    try bw2.writeU8(@backingInt(NodeType.parent));
    try bw2.writeVector(&.{});
    try bw2.writeVector(&.{});
    try wire.encodeU32Vec(&bw2, &[_]u32{ 1, 1 }); // in range, but duplicated
    try bw2.writePresence(false);
    var buf2: [512]u8 = undefined;
    var w2 = codec.Writer.init(&buf2);
    try w2.writeVector(bw2.finish());
    var r2 = codec.Reader.init(w2.finish());
    try std.testing.expectError(error.Malformed, RatchetTree.decode(gpa, &r2));

    // A well-formed tree with an in-range, ascending list still decodes.
    // (The leaf an entry names is non-blank, §12.4.3.1, and so is the last
    // node of the vector, §12.4.3.3.)
    var body3: [512]u8 = undefined;
    var bw3 = codec.Writer.init(&body3);
    try bw3.writePresence(false);
    try bw3.writePresence(true);
    try bw3.writeU8(@backingInt(NodeType.parent));
    try bw3.writeVector(&.{});
    try bw3.writeVector(&.{});
    try wire.encodeU32Vec(&bw3, &[_]u32{1});
    try bw3.writePresence(true);
    try (Node{ .leaf = fuzzLeaf(.key_package, "one") }).encode(&bw3);
    var buf3: [512]u8 = undefined;
    var w3 = codec.Writer.init(&buf3);
    try w3.writeVector(bw3.finish());
    var r3 = codec.Reader.init(w3.finish());
    var ok = try RatchetTree.decode(gpa, &r3);
    ok.deinit();
}

// ── fuzz: the untrusted-wire tree decoders never panic/OOB ────────────────
//
// ⚠ Both harnesses used to open with
//
//     smith.bytes(&buf);
//     const len: usize = smith.valueRangeAtMost(u16, 0, buf.len);
//
// which reads the input and throws it away: `bytes` consumes
// `@min(buf.len, in.len)` octets and the ranged draw then finds fewer than the
// eight it reads as a little-endian u64, so `len` was the range MINIMUM — 0 —
// for every input. With no corpus either, each target ran exactly one round
// for ever: `LeafNode.decode("")`, which is `error.BufferTooShort` at the
// first field, and `RatchetTree.decode("")`, which is the same at the outer
// vector. The `unmerged_leaves` bound in `validateUnmergedLeaves` — the
// attacker-chosen array subscript that reaches `treekem.resolution` — had
// never been reached from either harness.

const testkit = @import("testkit");
const testing = std.testing;

/// A leaf this module's own encoder produces. Arbitrary bytes do not reach the
/// leaf fields: a `LeafNode` is eight nested length-prefixed structures, two of
/// them enum-discriminated, so the positive half of both corpora below is
/// BUILT rather than quoted.
fn fuzzLeaf(source: LeafNodeSource, identity: []const u8) LeafNode {
    return .{
        .encryption_key = &@as([32]u8, @splat(0xa0)),
        .signature_key = &@as([32]u8, @splat(0xa1)),
        .credential = .{ .basic = identity },
        .capabilities = .{
            .versions = &.{1},
            .cipher_suites = &.{1},
            .extensions = &.{},
            .proposals = &.{},
            .credentials = &.{1},
        },
        .leaf_node_source = source,
        .lifetime = if (source == .key_package) .{ .not_before = 0, .not_after = 1 } else null,
        .parent_hash = if (source == .commit) &@as([32]u8, @splat(0xb0)) else null,
        .extensions = &.{},
        .signature = &@as([64]u8, @splat(0xa2)),
    };
}

/// The `RatchetTree.decode` corpus.
///
/// ⭐ Built at run time from this module's own encoder, and the harness and the
/// guard below both build it from HERE — a guard measuring a different corpus
/// from the one the harness gets is not a guard.
///
/// The FIRST entry is a zero-length `ratchet_tree<V>`: a legal frame, refused
/// since 2026-12-22 because the tree has no last node (§12.4.3.3).
const TreeCorpus = struct {
    stores: [6][4 + 1024]u8 = undefined,
    entries: [6][]const u8 = undefined,

    fn build(self: *TreeCorpus, gpa: std.mem.Allocator) ![]const []const u8 {
        var body: [1024]u8 = undefined;
        var frame: [1024]u8 = undefined;

        // 0. The empty vector: a legal frame, refused as a tree.
        self.entries[0] = testkit.fuzz.seedInto(&self.stores[0], &[_]u8{0x00});

        // 1. A real 3-leaf tree through `RatchetTree.encode`: leaves 0 and 2
        //    present with different credentials, leaf 1 blank (the shape a
        //    Remove leaves behind), both parents present.
        const parent: ParentNode = .{
            .encryption_key = &@as([32]u8, @splat(0x20)),
            .parent_hash = &@as([32]u8, @splat(0x21)),
            .unmerged_leaves = &.{},
        };
        var root_node = parent;
        root_node.unmerged_leaves = &.{2};
        var nodes = [_]?Node{
            .{ .leaf = fuzzLeaf(.key_package, "leaf-zero") },
            .{ .parent = parent },
            null,
            .{ .parent = root_node },
            .{ .leaf = fuzzLeaf(.commit, "leaf-two") },
        };
        const t: RatchetTree = .{ .allocator = gpa, .nodes = &nodes };
        const encoded = try t.encode(gpa);
        defer gpa.free(encoded);
        self.entries[1] = testkit.fuzz.seedInto(&self.stores[1], encoded);

        // 2. The same tree with one octet of `leaf-two`'s encryption key
        //    changed: still a well-formed tree, a DIFFERENT one. This is the
        //    shape that reaches past the outer framing and into the fields.
        var mutated: [1024]u8 = undefined;
        @memcpy(mutated[0..encoded.len], encoded);
        mutated[encoded.len / 2] ^= 0x40;
        self.entries[2] = testkit.fuzz.seedInto(&self.stores[2], mutated[0..encoded.len]);

        // 3. ⭐ The hostile tree from the §7.1 test above: a parent claiming
        //    leaf 0x7FFFFFFF, i.e. node index 0xFFFFFFFE. `validateUnmergedLeaves`
        //    must refuse it — this is the array subscript a `Welcome` used to
        //    control, and no fuzz input had ever reached the check.
        var bw = codec.Writer.init(&body);
        try bw.writePresence(false);
        try bw.writePresence(true);
        try bw.writeU8(@backingInt(NodeType.parent));
        try bw.writeVector(&.{});
        try bw.writeVector(&.{});
        try wire.encodeU32Vec(&bw, &[_]u32{0x7FFF_FFFF});
        try bw.writePresence(false);
        var w = codec.Writer.init(&frame);
        try w.writeVector(bw.finish());
        self.entries[3] = testkit.fuzz.seedInto(&self.stores[3], w.finish());

        // 4. The same shape with an in-range but DUPLICATED entry: §7.1's
        //    ordering MUST, which the §7.9.2 set comparison leans on.
        var bw2 = codec.Writer.init(&body);
        try bw2.writePresence(false);
        try bw2.writePresence(true);
        try bw2.writeU8(@backingInt(NodeType.parent));
        try bw2.writeVector(&.{});
        try bw2.writeVector(&.{});
        try wire.encodeU32Vec(&bw2, &[_]u32{ 1, 1 });
        try bw2.writePresence(false);
        var w2 = codec.Writer.init(&frame);
        try w2.writeVector(bw2.finish());
        self.entries[4] = testkit.fuzz.seedInto(&self.stores[4], w2.finish());

        // 5. The one input this target actually ran, for ever, before the
        //    corpus: the empty slice, refused at the outer vector.
        self.entries[5] = testkit.fuzz.seedInto(&self.stores[5], &.{});
        return &self.entries;
    }
};

test "fuzz: RatchetTree.decode never panics on arbitrary bytes" {
    var corpus: TreeCorpus = .{};
    try std.testing.fuzz({}, fuzzRatchetTreeDecode, .{ .corpus = try corpus.build(std.testing.allocator) });
}

fn fuzzRatchetTreeDecode(_: void, smith: *std.testing.Smith) !void {
    var buf: [1024]u8 = undefined;
    // ⚠ One `smith.slice`, never `bytes` followed by a ranged length.
    const len: usize = smith.slice(&buf);
    var r = codec.Reader.init(buf[0..len]);
    // Recursively exercises Node/LeafNode/ParentNode/Credential/
    // Capabilities/Lifetime/Extension decode — the whole tree wire surface.
    var rt = RatchetTree.decode(std.testing.allocator, &r) catch return;
    rt.deinit();
}

test "corpus: the RatchetTree seeds reach the decoder, and the counts are pinned" {
    // `populated` — non-blank nodes actually decoded — is the number a
    // collapsed corpus cannot hold up. It was 0 before, because the single
    // input this target ever ran was the empty slice.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var populated: usize = 0;
    var corpus: TreeCorpus = .{};
    const entries = try corpus.build(testing.allocator);
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [1024]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var r = codec.Reader.init(buf[0..len]);
        var rt = RatchetTree.decode(testing.allocator, &r) catch continue;
        defer rt.deinit();
        accepted += 1;
        for (rt.nodes) |m| if (m != null) {
            populated += 1;
        };
    }
    try testing.expectEqual(entries.len - 1, nonempty); // all but the empty seed
    try testing.expectEqual(@as(usize, 2), accepted);
    try testing.expectEqual(@as(usize, 8), populated);
}

/// The `LeafNode.decode` corpus: three real leaves — one per `LeafNodeSource`
/// that carries a select field — plus the refusals.
const LeafCorpus = struct {
    stores: [7][4 + 512]u8 = undefined,
    entries: [7][]const u8 = undefined,

    fn build(self: *LeafCorpus) ![]const []const u8 {
        var frame: [512]u8 = undefined;
        const sources = [_]LeafNodeSource{ .key_package, .update, .commit };
        const names = [_][]const u8{ "kp-leaf", "update-leaf", "commit-leaf" };
        // 0..2: one leaf per source, so the `select (leaf_node_source)` field
        // — a Lifetime, nothing, or a parent hash — is decided by the SEED.
        for (sources, names, 0..) |src, name, i| {
            var w = codec.Writer.init(&frame);
            try fuzzLeaf(src, name).encode(&w);
            self.entries[i] = testkit.fuzz.seedInto(&self.stores[i], w.finish());
        }
        // 3. The key_package leaf with its source octet rewritten to `commit`:
        //    the Lifetime octets are then read as a parent-hash vector, which
        //    is the field-confusion shape a source byte can force.
        var w3 = codec.Writer.init(&frame);
        try fuzzLeaf(.key_package, "kp-leaf").encode(&w3);
        const kp = w3.finish();
        var confused: [512]u8 = undefined;
        @memcpy(confused[0..kp.len], kp);
        // The source octet sits after both keys, the credential and the
        // capabilities; found by search rather than by arithmetic so this does
        // not silently move when a field above it grows.
        const src_at = std.mem.find(u8, kp, &[_]u8{@backingInt(LeafNodeSource.key_package)}) orelse
            return error.SourceOctetNotFound;
        confused[src_at] = @backingInt(LeafNodeSource.commit);
        self.entries[3] = testkit.fuzz.seedInto(&self.stores[3], confused[0..kp.len]);
        // 4. A truncated leaf: the header is intact, the tail is cut off.
        self.entries[4] = testkit.fuzz.seedInto(&self.stores[4], kp[0 .. kp.len / 2]);
        // 5. A credential type nobody has registered, at the front.
        self.entries[5] = testkit.fuzz.seedInto(&self.stores[5], &[_]u8{ 0x01, 0xFF, 0x01, 0xFF });
        // 6. The one input this target actually ran, for ever.
        self.entries[6] = testkit.fuzz.seedInto(&self.stores[6], &.{});
        return &self.entries;
    }
};

test "fuzz: LeafNode.decode never panics on arbitrary bytes" {
    var corpus: LeafCorpus = .{};
    try std.testing.fuzz({}, fuzzLeafNodeDecode, .{ .corpus = try corpus.build() });
}

fn fuzzLeafNodeDecode(_: void, smith: *std.testing.Smith) !void {
    var buf: [512]u8 = undefined;
    // ⚠ One `smith.slice`, never `bytes` followed by a ranged length.
    const len: usize = smith.slice(&buf);
    var r = codec.Reader.init(buf[0..len]);
    const leaf = LeafNode.decode(std.testing.allocator, &r) catch return;
    leaf.deinit(std.testing.allocator);
}

test "corpus: the LeafNode seeds reach the decoder, and the counts are pinned" {
    // The second number is `sources`: how many distinct `leaf_node_source`
    // discriminants a seed's own octets produced. It is the one an accepted
    // count cannot fake — a corpus that collapsed to a single frame, or to
    // none, scores 1 or 0 here whatever `accepted` says.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var sources = std.AutoHashMap(LeafNodeSource, void).init(testing.allocator);
    defer sources.deinit();
    var corpus: LeafCorpus = .{};
    const entries = try corpus.build();
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var r = codec.Reader.init(buf[0..len]);
        const leaf = LeafNode.decode(testing.allocator, &r) catch continue;
        defer leaf.deinit(testing.allocator);
        accepted += 1;
        try sources.put(leaf.leaf_node_source, {});
    }
    try testing.expectEqual(entries.len - 1, nonempty); // all but the empty seed
    try testing.expectEqual(@as(usize, 3), accepted);
    try testing.expectEqual(@as(usize, 3), sources.count());
}

/// The tree of `nodes` as its wire vector, WITHOUT `RatchetTree.encode`'s
/// trimming of trailing blanks.
fn testTreeVector(gpa: std.mem.Allocator, nodes: []const ?Node) ![]u8 {
    const body = try gpa.alloc(u8, 8192);
    defer gpa.free(body);
    var bw = codec.Writer.init(body);
    for (nodes) |m| {
        try bw.writePresence(m != null);
        if (m) |n| try n.encode(&bw);
    }
    const out = try gpa.alloc(u8, varintLen(bw.finish().len) + bw.finish().len);
    errdefer gpa.free(out);
    var w = codec.Writer.init(out);
    try w.writeVector(bw.finish());
    return out;
}

fn testParent(unmerged: []const u32) Node {
    return .{ .parent = .{ .encryption_key = "k", .parent_hash = "", .unmerged_leaves = unmerged } };
}

fn expectTreeDecode(nodes: []const ?Node, ok: bool) !void {
    const gpa = testing.allocator;
    const bytes = try testTreeVector(gpa, nodes);
    defer gpa.free(bytes);
    var r = codec.Reader.init(bytes);
    if (RatchetTree.decode(gpa, &r)) |got| {
        var t = got;
        t.deinit();
        try testing.expect(ok);
    } else |e| {
        try testing.expectEqual(error.Malformed, e);
        try testing.expect(!ok);
    }
}

test "addLeaf out of memory leaves the tree and the leaf alone" {
    const gpa = testing.allocator;
    // Four leaves, the first blank: leaf 0's direct path is nodes 1 and 3.
    const l: Node = .{ .leaf = fuzzLeaf(.key_package, "l") };
    const bytes = try testTreeVector(gpa, &.{ null, testParent(&.{1}), l, testParent(&.{ 1, 2 }), l, testParent(&.{2}), l });
    defer gpa.free(bytes);
    for (0..3) |fail_at| {
        var failing = testing.FailingAllocator.init(gpa, .{});
        const a = failing.allocator();
        var r = codec.Reader.init(bytes);
        var t = try RatchetTree.decode(a, &r);
        defer t.deinit();
        var lr = codec.Reader.init(bytes);
        var other = try RatchetTree.decode(gpa, &lr);
        defer other.deinit();
        var leaf = other.nodes[2].?.leaf;
        other.nodes[2] = null; // the caller's now
        leaf.credential = .{ .basic = "new" };

        failing.fail_index = failing.alloc_index + fail_at;
        if (t.addLeaf(leaf)) |li| {
            try testing.expectEqual(@as(usize, 2), fail_at);
            try testing.expectEqual(@as(usize, 0), li);
            try testing.expectEqualSlices(u32, &.{ 0, 1 }, t.nodes[1].?.parent.unmerged_leaves);
            try testing.expectEqualSlices(u32, &.{ 0, 1, 2 }, t.nodes[3].?.parent.unmerged_leaves);
        } else |e| {
            try testing.expectEqual(error.OutOfMemory, e);
            try testing.expect(fail_at < 2);
            try testing.expectEqual(@as(?Node, null), t.nodes[0]);
            try testing.expectEqualSlices(u32, &.{1}, t.nodes[1].?.parent.unmerged_leaves);
            try testing.expectEqualSlices(u32, &.{ 1, 2 }, t.nodes[3].?.parent.unmerged_leaves);
            leaf.deinit(gpa);
        }
    }
}

test "§12.4.3.3: a ratchet_tree whose last node is blank, or with no node at all, is refused" {
    const leaf: Node = .{ .leaf = fuzzLeaf(.key_package, "l") };
    try expectTreeDecode(&.{}, false);
    try expectTreeDecode(&.{null}, false);
    try expectTreeDecode(&.{ leaf, null }, false);
    try expectTreeDecode(&.{ leaf, null, null }, false);
    try expectTreeDecode(&.{leaf}, true);
    try expectTreeDecode(&.{ null, null, leaf }, true);
}

test "§12.4.3.1: every unmerged leaf is a non-blank descendant, listed by each non-blank node in between" {
    const l: Node = .{ .leaf = fuzzLeaf(.key_package, "l") };
    const p = testParent;
    //                 0  1          2  3              4  5          6
    try expectTreeDecode(&.{ l, p(&.{1}), l, p(&.{ 1, 2 }), l, p(&.{2}), l }, true);
    // A blank node in between has no list to be missing from.
    try expectTreeDecode(&.{ l, null, l, p(&.{ 1, 2 }), l, p(&.{2}), l }, true);
    // Leaf 1 is blank.
    try expectTreeDecode(&.{ l, p(&.{1}), null, p(&.{ 1, 2 }), l, p(&.{2}), l }, false);
    // Leaf 2 is not under node 1, leaf 0 not under node 5.
    try expectTreeDecode(&.{ l, p(&.{2}), l, p(&.{2}), l, p(&.{2}), l }, false);
    try expectTreeDecode(&.{ l, p(&.{}), l, p(&.{}), l, p(&.{0}), l }, false);
    // Node 1, node 5 lie in between and do not list the leaf.
    try expectTreeDecode(&.{ l, p(&.{}), l, p(&.{1}), l, p(&.{}), l }, false);
    try expectTreeDecode(&.{ l, p(&.{}), l, p(&.{2}), l, p(&.{3}), l }, false);
    // Three leaves in a hand-built tree of five slots: leaf 2's path runs
    // through node 5, which is past the end.
    var five = [_]?Node{ l, null, l, p(&.{2}), l };
    try (RatchetTree{ .allocator = testing.allocator, .nodes = &five }).validateUnmergedLeaves();
    // A leaf in a parent's slot.
    try expectTreeDecode(&.{ l, l, l, p(&.{1}), l, p(&.{}), l }, false);
}

test "no-panic sweep: a leaf index past the tree is InvalidLeafIndex at every size" {
    const gpa = testing.allocator;
    var t: RatchetTree = .{ .allocator = gpa, .nodes = try gpa.alloc(?Node, 3) };
    @memset(t.nodes, null);
    defer t.deinit();
    for ([_]usize{ 2, 1 << 63, (1 << 63) + 1, std.math.maxInt(usize) }) |i| {
        try testing.expectError(error.InvalidLeafIndex, t.updateLeaf(i, fuzzLeaf(.update, "x")));
        try testing.expectError(error.InvalidLeafIndex, t.removeLeaf(i));
    }
}

/// Refuses every resize and remap, and every allocation once `armed`.
const NoShrink = struct {
    armed: bool = false,

    fn allocator(self: *NoShrink) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *NoShrink = @ptrCast(@alignCast(ctx));
        return if (self.armed) null else testing.allocator.rawAlloc(len, a, ra);
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(_: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(m, a, ra);
    }
};

fn decodeOwned(a: std.mem.Allocator, bytes: []const u8) !void {
    var r = codec.Reader.init(bytes);
    var t = try RatchetTree.decode(a, &r);
    t.deinit();
}

test "RatchetTree.decode: running out of memory frees the nodes already decoded" {
    const l: Node = .{ .leaf = fuzzLeaf(.key_package, "l") };
    const bytes = try testTreeVector(testing.allocator, &.{ l, testParent(&.{1}), l, testParent(&.{ 1, 2 }), l });
    defer testing.allocator.free(bytes);
    try testing.checkAllAllocationFailures(testing.allocator, decodeOwned, .{bytes});
}

test "removeLeaf: an allocation failure in §7.7's truncation leaves a tree that deinit frees once" {
    var ns: NoShrink = .{};
    const a = ns.allocator();
    var t: RatchetTree = .{ .allocator = a, .nodes = try a.alloc(?Node, 7) };
    @memset(t.nodes, null);
    defer t.deinit();
    var store: [512]u8 = undefined;
    var w = codec.Writer.init(&store);
    try fuzzLeaf(.key_package, "zero").encode(&w);
    var r = codec.Reader.init(w.finish());
    t.nodes[0] = .{ .leaf = try LeafNode.decode(a, &r) };
    t.nodes[3] = .{ .parent = .{ .encryption_key = "k", .parent_hash = "", .unmerged_leaves = try a.dupe(u32, &.{0}) } };
    t.nodes[5] = .{ .parent = .{ .encryption_key = "k", .parent_hash = "", .unmerged_leaves = try a.dupe(u32, &.{3}) } };
    ns.armed = true;
    // Removing leaf 1 blanks nodes 2, 1 and 3; the right subtree has no leaf
    // but node 5 still owns a list.
    try testing.expectError(error.OutOfMemory, t.removeLeaf(1));
}
