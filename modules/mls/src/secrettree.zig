// SPDX-License-Identifier: MIT
//! mls.secrettree — RFC 9420 §9, the Secret Tree: the half of the key
//! schedule that turns ONE per-epoch value (`encryption_secret`) into a
//! private, forward-secret key stream for every sender in the group,
//! without any of them ever exchanging another message.
//!
//! **Why a tree and not a per-sender KDF call.** The secret tree has the
//! same shape as the group's ratchet tree, and a member is only ever given
//! the secrets on the path from the root to their OWN leaf. That is what
//! makes the construction interesting: knowing your own leaf's secret tells
//! you nothing about your sibling's subtree, so a member cannot forge
//! another member's message keys even though every key in the epoch derives
//! from a single shared root. `nodeSecret` therefore derives DOWNWARD from
//! the root on demand rather than materializing the whole tree — the same
//! computation a real client does, and the only one that has the deletion
//! properties §9.2 asks for.
//!
//! **Two ratchets per leaf, and why the split matters.** Each leaf seeds a
//! `handshake` and an `application` ratchet (§9's Figure 26). They are
//! separate so that an implementation can retain application keys for
//! out-of-order delivery while advancing handshake keys eagerly — the two
//! traffic classes have genuinely different reordering tolerance, and
//! sharing one ratchet between them would force the stricter policy on
//! both.
//!
//! **The out-of-order window is the part that is easy to get subtly
//! wrong.** A ratchet is forward-only: generation `j+1`'s secret is derived
//! from generation `j`'s and `j`'s is then destroyed (§9.2). But messages
//! arrive out of order, so a receiver that has already ratcheted past
//! generation `j` must have kept `j`'s key/nonce somewhere or it can never
//! decrypt that message. `Window` is that "somewhere": a fixed-size ring of
//! retained, not-yet-used key/nonce pairs, with two hard limits that both
//! exist for security rather than for memory —
//!
//! * a key is **erased the moment it is returned** (`get` consumes), so the
//!   same generation can never be accepted twice; replay of a captured
//!   message fails with `error.GenerationConsumed` rather than decrypting a
//!   second time.
//! * a bounded **forward jump** (`max_forward_jump`), so a forged sender
//!   claiming generation 2^32-1 costs one error return instead of four
//!   billion KDF invocations. Without this an attacker needs a single
//!   4-byte field to hang a receiver.
//!
//! Neither limit is spelled out as a MUST in §9.2 — the RFC says members
//! "MAY keep unconsumed values around for some reasonable amount of time" —
//! so both are this module's policy, exposed as parameters rather than
//! buried.
//!
//! Model: RFC 9420 §9 (Secret Tree) + §9.1 (Encryption Keys, including
//! `DeriveTreeSecret` and §6.3.2's sender-data key/nonce) + §9.2 (Deletion
//! Schedule). Verified byte-exact against the official
//! `mlswg/mls-implementations` `secret-tree.json` vectors — see
//! `kat_secrettree_test.zig` and `NOTICE`.

const std = @import("std");
const suite = @import("suite.zig");
const crypto = @import("crypto.zig");
const burn = @import("burn.zig");
const treemath = @import("treemath.zig");

pub const Error = error{
    /// A node/leaf index that does not exist in a tree of this size.
    NodeIndexOutOfRange,
    /// `Window.get` was asked for a generation the ratchet has already
    /// passed AND whose key/nonce is no longer retained — either it was
    /// already used (replay) or it fell out of the window.
    GenerationConsumed,
    /// `Window.get` was asked for a generation further ahead than
    /// `max_forward_jump`. Ratcheting there would be unbounded work driven
    /// by an unauthenticated field.
    GenerationTooFarAhead,
    /// The ratchet reached generation 2^32-1; the epoch must end (RFC 9420
    /// §9.1: generation is a `uint32`).
    RatchetExhausted,
} || crypto.Error;

// ── §9: labels ────────────────────────────────────────────────────────────

/// RFC 9420 §9's Figure 25/26 and §9.1's Figure 28 labels, named once so
/// the derivation and its KAT cannot disagree about a string literal.
pub const label_tree = "tree";
pub const context_left = "left";
pub const context_right = "right";
pub const label_handshake = "handshake";
pub const label_application = "application";
pub const label_key = "key";
pub const label_nonce = "nonce";
pub const label_secret = "secret";

/// Which of a leaf's two ratchets (§9's Figure 26) — handshake messages
/// (Proposal/Commit) or application messages.
pub const RatchetKind = enum {
    handshake,
    application,

    fn label(self: RatchetKind) []const u8 {
        return switch (self) {
            .handshake => label_handshake,
            .application => label_application,
        };
    }
};

// ── §9: deriving down the tree ────────────────────────────────────────────

/// RFC 9420 §9 Figure 25, one step: a child's secret from its parent's.
/// `out` must not alias `parent_secret`.
pub fn childSecret(comptime S: type, parent_secret: *const [S.Nh]u8, is_left: bool, out: *[S.Nh]u8) Error!void {
    try crypto.ExpandWithLabel(
        S,
        parent_secret,
        label_tree,
        if (is_left) context_left else context_right,
        out,
    );
}

/// The secret at array-based tree index `node_index` in the secret tree
/// rooted at `encryption_secret`, for a tree of `n_leaves` leaves (RFC 9420
/// §9).
///
/// Derives DOWNWARD from the root along the direct path, which is what a
/// real client does — it never holds a sibling subtree's secret even
/// transiently. The tree shape is `treemath`'s, i.e. the same left-balanced
/// (possibly truncated) tree as the group's ratchet tree, so a group whose
/// size is not a power of two derives over the truncated tree rather than a
/// padded one.
pub fn nodeSecret(
    comptime S: type,
    encryption_secret: *const [S.Nh]u8,
    n_leaves: usize,
    node_index: usize,
    out: *[S.Nh]u8,
) Error!void {
    return burn.run(burn.kdf_burn, Error!void, nodeSecretBody, .{ S, encryption_secret, n_leaves, node_index, out });
}

fn nodeSecretBody(
    comptime S: type,
    encryption_secret: *const [S.Nh]u8,
    n_leaves: usize,
    node_index: usize,
    out: *[S.Nh]u8,
) Error!void {
    if (n_leaves == 0 or node_index >= treemath.node_width(n_leaves)) return error.NodeIndexOutOfRange;

    // Path from `node_index` up to (but excluding) the root. `max_path_len`
    // is treemath's own bound on a direct path, so this cannot overflow for
    // any tree treemath will accept.
    var path: [treemath.max_path_len]usize = undefined;
    var depth: usize = 0;
    const r = treemath.root(n_leaves);
    var x = node_index;
    while (x != r) : (depth += 1) {
        path[depth] = x;
        x = treemath.parent(x, n_leaves) orelse return error.NodeIndexOutOfRange;
    }

    out.* = encryption_secret.*;
    var next: [S.Nh]u8 = undefined;
    while (depth > 0) {
        depth -= 1;
        const child = path[depth];
        const p = treemath.parent(child, n_leaves).?;
        try childSecret(S, out, treemath.left(p).? == child, &next);
        out.* = next;
    }
}

/// RFC 9420 §9 Figure 26: the generation-0 secret of one of a leaf's two
/// ratchets. `leaf_index` is a LEAF index (0-based among members), which is
/// node index `2 * leaf_index` in the array-based tree.
pub fn ratchetBaseSecret(
    comptime S: type,
    encryption_secret: *const [S.Nh]u8,
    n_leaves: usize,
    leaf_index: usize,
    kind: RatchetKind,
    out: *[S.Nh]u8,
) Error!void {
    return burn.run(burn.kdf_burn, Error!void, ratchetBaseBody, .{ S, encryption_secret, n_leaves, leaf_index, kind, out });
}

fn ratchetBaseBody(
    comptime S: type,
    encryption_secret: *const [S.Nh]u8,
    n_leaves: usize,
    leaf_index: usize,
    kind: RatchetKind,
    out: *[S.Nh]u8,
) Error!void {
    if (leaf_index >= n_leaves) return error.NodeIndexOutOfRange;
    var leaf_secret: [S.Nh]u8 = undefined;
    try nodeSecretBody(S, encryption_secret, n_leaves, leaf_index *| 2, &leaf_secret);
    try crypto.ExpandWithLabel(S, &leaf_secret, kind.label(), "", out);
}

// ── §9.1: the sender ratchet ──────────────────────────────────────────────

/// One generation's AEAD key and nonce (RFC 9420 §9.1's Figure 28).
pub fn KeyNonce(comptime S: type) type {
    return struct {
        const Self = @This();
        key: [S.Nk]u8,
        nonce: [S.Nn]u8,

        /// RFC 9420 §9.2: erase as soon as the value is consumed.
        pub fn wipe(self: *Self) void {
            std.crypto.secureZero(u8, &self.key);
            std.crypto.secureZero(u8, &self.nonce);
        }
    };
}

/// RFC 9420 §9.1's forward-only sender ratchet: a secret plus the
/// generation it currently sits at. Deriving the key/nonce for a generation
/// does NOT advance it; `advance` does, and destroys the secret it came
/// from.
pub fn Ratchet(comptime S: type) type {
    return struct {
        const Self = @This();

        secret: [S.Nh]u8,
        generation: u32,

        pub fn init(base_secret: *const [S.Nh]u8, out: *Self) void {
            out.* = .{ .secret = base_secret.*, .generation = 0 };
        }

        /// The key/nonce for the CURRENT generation. Pure — call `advance`
        /// to move on.
        pub fn current(self: *const Self, out: *KeyNonce(S)) Error!void {
            try crypto.DeriveTreeSecret(S, &self.secret, label_key, self.generation, &out.key);
            try crypto.DeriveTreeSecret(S, &self.secret, label_nonce, self.generation, &out.nonce);
        }

        /// Steps to the next generation, overwriting the consumed secret in
        /// place (RFC 9420 §9.2 — the ratchet must not be rewindable, so
        /// the old secret cannot merely be dropped).
        pub fn advance(self: *Self) Error!void {
            return burn.run(burn.kdf_burn, Error!void, advanceBody, .{self});
        }

        fn advanceBody(self: *Self) Error!void {
            if (self.generation == std.math.maxInt(u32)) return error.RatchetExhausted;
            var next: [S.Nh]u8 = undefined;
            try crypto.DeriveTreeSecret(S, &self.secret, label_secret, self.generation, &next);
            std.crypto.secureZero(u8, &self.secret);
            self.secret = next;
            self.generation += 1;
        }

        pub fn wipe(self: *Self) void {
            std.crypto.secureZero(u8, &self.secret);
        }
    };
}

/// The default bound on how far ahead of the ratchet's current position a
/// single `Window.get` will ratchet. 1024 is generous for real reordering
/// and still trivially cheap to reject past; see this file's module doc
/// comment for why the bound exists at all.
pub const default_max_forward_jump: u32 = 1024;

/// A generation-indexed view of a `Ratchet` that tolerates out-of-order
/// delivery: it retains up to `capacity` skipped-over key/nonce pairs so a
/// late message can still be decrypted, consumes each one exactly once, and
/// refuses unbounded forward jumps.
///
/// Fixed-size — no allocator, so the retained-key memory is a compile-time
/// constant a caller can reason about rather than an attacker-controlled
/// heap growth.
pub fn Window(comptime S: type, comptime capacity: usize) type {
    return struct {
        const Self = @This();
        const Entry = struct { generation: u32, kn: KeyNonce(S) };

        ratchet: Ratchet(S),
        /// Retained generations, oldest-first ring. `null` = free slot.
        held: [capacity]?Entry = @splat(null),
        next_slot: usize = 0,
        max_forward_jump: u32 = default_max_forward_jump,
        /// The final generation (`maxInt(u32)`) has been served. There is no
        /// generation after it to advance into, so the ratchet cannot mark it
        /// consumed the way it marks every other one — this flag does.
        final_spent: bool = false,

        pub fn init(base_secret: *const [S.Nh]u8, out: *Self) void {
            out.* = .{ .ratchet = undefined };
            Ratchet(S).init(base_secret, &out.ratchet);
        }

        /// The key/nonce for `generation`, CONSUMING it: a second call for
        /// the same generation fails with `error.GenerationConsumed`.
        ///
        /// * `generation` behind the ratchet → served from the retained
        ///   ring, or `error.GenerationConsumed` if it was already used or
        ///   has been evicted.
        /// * `generation` at or ahead of the ratchet → ratchets forward,
        ///   retaining each skipped generation, then consumes the target.
        ///   Refuses jumps beyond `max_forward_jump`.
        pub fn get(self: *Self, generation: u32, out: *KeyNonce(S)) Error!void {
            return burn.run(burn.kdf_burn, Error!void, getBody, .{ self, generation, out });
        }

        fn getBody(self: *Self, generation: u32, out: *KeyNonce(S)) Error!void {
            if (generation < self.ratchet.generation) {
                for (&self.held) |*slot| {
                    if (slot.*) |*e| {
                        if (e.generation == generation) {
                            out.* = e.kn;
                            e.kn.wipe();
                            slot.* = null;
                            return;
                        }
                    }
                }
                return error.GenerationConsumed;
            }

            // ⭐ The one generation the ratchet cannot consume by advancing
            // past it. Without this, `get(maxInt(u32))` returned the SAME
            // key/nonce every time it was called: `advance` answers
            // `RatchetExhausted`, the arm below swallows it, and the
            // generation never moves — so the module's own guarantee ("a key
            // is erased the moment it is returned ... replay of a captured
            // message fails with `error.GenerationConsumed`") failed exactly
            // at the end of the epoch, where an attacker who has already
            // driven the ratchet there can replay one captured message
            // without limit.
            if (self.final_spent and generation == self.ratchet.generation)
                return error.GenerationConsumed;

            if (generation - self.ratchet.generation > self.max_forward_jump) {
                return error.GenerationTooFarAhead;
            }

            while (self.ratchet.generation < generation) {
                try self.retainCurrent();
                try self.ratchet.advance();
            }

            try self.ratchet.current(out);
            // Advancing past the generation we just served is what makes it
            // unrepeatable: it is neither the current generation any more
            // nor retained.
            self.ratchet.advance() catch |err| switch (err) {
                // The last generation of the epoch is usable exactly ONCE.
                // There is nothing to advance into, so the flag is what makes
                // "once" true; the secret is wiped here for the same reason
                // `advance` wipes the one it steps off.
                error.RatchetExhausted => {
                    self.final_spent = true;
                    self.ratchet.wipe();
                },
                else => {
                    out.wipe();
                    return err;
                },
            };
        }

        /// RFC 9420 §9.2: drop everything this window still holds.
        pub fn wipe(self: *Self) void {
            for (&self.held) |*slot| {
                if (slot.*) |*e| e.kn.wipe();
                slot.* = null;
            }
            self.ratchet.wipe();
        }

        /// Retain the ratchet's current generation, derived straight into
        /// its slot (no key/nonce copy on the stack).
        fn retainCurrent(self: *Self) Error!void {
            if (capacity == 0) return;
            if (self.held[self.next_slot]) |*evicted| evicted.kn.wipe();
            self.held[self.next_slot] = .{ .generation = self.ratchet.generation, .kn = undefined };
            self.ratchet.current(&self.held[self.next_slot].?.kn) catch |err| {
                self.held[self.next_slot] = null;
                return err;
            };
            self.next_slot = (self.next_slot + 1) % capacity;
        }
    };
}

// ── §9 + §9.2: one epoch's secret tree, driven ────────────────────────────

/// RFC 9420 §9 for ONE epoch of a group, with §9.2's deletion schedule: the
/// state a member keeps to send and receive `PrivateMessage`s in that epoch.
///
/// `nodeSecret` re-derives a node from `encryption_secret` on every call,
/// which needs the root kept for the whole epoch. This type keeps instead
/// only the node secrets not yet consumed: it starts with the root, and
/// deriving a leaf walks down from the lowest ancestor still held, deriving
/// BOTH children of every node it passes and then deleting that node — §9.2's
/// "a node's secret is consumed once both of its children have been
/// derived". A leaf's secret is consumed into its two ratchets (`Window`s,
/// one per `RatchetKind`), created the first time the leaf is needed.
///
/// Memory: one optional `Nh`-byte slot per node of the full tree over the
/// next power of two leaves and one pointer per leaf,
/// allocated by `init`; a leaf's two windows are allocated on first use.
/// Every secret is wiped on release (`deinit`) or when consumed.
pub fn EpochTree(comptime S: type, comptime window_capacity: usize) type {
    return struct {
        const Self = @This();
        pub const LeafWindow = Window(S, window_capacity);
        pub const LeafRatchets = struct { handshake: LeafWindow, application: LeafWindow };

        allocator: std.mem.Allocator,
        n_leaves: usize,
        /// Node secrets not yet consumed, by node index.
        nodes: []?[S.Nh]u8,
        /// Each leaf's ratchets, once derived.
        leaves: []?*LeafRatchets,
        /// Applied to every window this tree creates.
        max_forward_jump: u32,

        /// The tree for a group of `n_leaves` leaves whose epoch has
        /// `encryption_secret` (the root's secret, §9). The caller may wipe
        /// its own copy of `encryption_secret` afterwards — this tree holds
        /// the only one it needs.
        // secret-api-ok: the secret is copied by pointer straight into a heap node; Self holds only heap pointers and public counts
        pub fn init(
            allocator: std.mem.Allocator,
            encryption_secret: *const [S.Nh]u8,
            n_leaves: usize,
            max_forward_jump: u32,
        ) (Error || std.mem.Allocator.Error)!Self {
            if (n_leaves == 0) return error.NodeIndexOutOfRange;
            // Sized for the FULL tree over the next power of two: in a tree
            // whose leaf count is not one, `treemath.parent` walks through
            // nodes past `node_width(n_leaves)` (as `nodeSecret` does), and
            // their secrets have to live somewhere while they are held.
            const full = std.math.ceilPowerOfTwo(usize, n_leaves) catch return error.NodeIndexOutOfRange;
            const nodes = try allocator.alloc(?[S.Nh]u8, treemath.node_width(full));
            errdefer allocator.free(nodes);
            @memset(nodes, null);
            const leaves = try allocator.alloc(?*LeafRatchets, n_leaves);
            @memset(leaves, null);
            // Straight into the heap node: assigning `encryption_secret.*` to the
            // optional would build the `?[Nh]u8` in a stack temporary first.
            const r = treemath.root(n_leaves);
            nodes[r] = @as([S.Nh]u8, @splat(0));
            @memcpy(&nodes[r].?, encryption_secret);
            return .{
                .allocator = allocator,
                .n_leaves = n_leaves,
                .nodes = nodes,
                .leaves = leaves,
                .max_forward_jump = max_forward_jump,
            };
        }

        pub fn deinit(self: *Self) void {
            std.crypto.secureZero(u8, std.mem.sliceAsBytes(self.nodes));
            self.allocator.free(self.nodes);
            for (self.leaves) |slot| if (slot) |lr| {
                lr.handshake.wipe();
                lr.application.wipe();
                self.allocator.destroy(lr);
            };
            self.allocator.free(self.leaves);
            self.* = undefined;
        }

        /// The `kind` ratchet of `leaf`, derived on first use.
        pub fn ratchet(self: *Self, leaf: u32, kind: RatchetKind) (Error || std.mem.Allocator.Error)!*LeafWindow {
            if (leaf >= self.n_leaves) return error.NodeIndexOutOfRange;
            const lr = self.leaves[leaf] orelse blk: {
                const fresh = try self.allocator.create(LeafRatchets);
                errdefer self.allocator.destroy(fresh);
                try burn.run(burn.kdf_burn, Error!void, deriveLeafBody, .{ self, leaf, fresh });
                self.leaves[leaf] = fresh;
                break :blk fresh;
            };
            return switch (kind) {
                .handshake => &lr.handshake,
                .application => &lr.application,
            };
        }

        fn deriveLeafBody(self: *Self, leaf: u32, out: *LeafRatchets) Error!void {
            const target = @as(usize, leaf) * 2;
            // The path from the leaf up to the root, leaf first.
            var path: [treemath.max_path_len + 1]usize = undefined;
            var len: usize = 0;
            var x = target;
            while (true) {
                path[len] = x;
                len += 1;
                x = treemath.parent(x, self.n_leaves) orelse break;
            }
            // The lowest node on it still holding a secret. One always
            // exists: consuming a node stores both its children, so an
            // underived leaf always has a held ancestor (or is held itself).
            var i: usize = 0;
            while (i < len and self.nodes[path[i]] == null) i += 1;
            if (i == len) return error.NodeIndexOutOfRange;
            while (i > 0) : (i -= 1) {
                const p = path[i];
                const parent_secret = &self.nodes[p].?;
                const l = treemath.left(p).?;
                const r = treemath.right(p).?;
                var tmp: [S.Nh]u8 = undefined;
                defer std.crypto.secureZero(u8, &tmp);
                try childSecret(S, parent_secret, true, &tmp);
                self.nodes[l] = tmp;
                try childSecret(S, parent_secret, false, &tmp);
                self.nodes[r] = tmp;
                std.crypto.secureZero(u8, parent_secret);
                self.nodes[p] = null;
            }
            const leaf_secret = &self.nodes[target].?;
            var base: [S.Nh]u8 = undefined;
            defer std.crypto.secureZero(u8, &base);
            try crypto.ExpandWithLabel(S, leaf_secret, label_handshake, "", &base);
            LeafWindow.init(&base, &out.handshake);
            try crypto.ExpandWithLabel(S, leaf_secret, label_application, "", &base);
            LeafWindow.init(&base, &out.application);
            out.handshake.max_forward_jump = self.max_forward_jump;
            out.application.max_forward_jump = self.max_forward_jump;
            std.crypto.secureZero(u8, leaf_secret);
            self.nodes[target] = null;
        }
    };
}

// ── §6.3.2: sender-data key and nonce ─────────────────────────────────────

/// RFC 9420 §6.3.2's key and nonce for the `SenderData` AEAD.
pub fn SenderDataKeys(comptime S: type) type {
    return KeyNonce(S);
}

/// RFC 9420 §6.3.2:
///
/// ```text
/// ciphertext_sample = ciphertext[0..KDF.Nh-1]
/// sender_data_key   = ExpandWithLabel(sender_data_secret, "key",
///                                     ciphertext_sample, AEAD.Nk)
/// sender_data_nonce = ExpandWithLabel(sender_data_secret, "nonce",
///                                     ciphertext_sample, AEAD.Nn)
/// ```
///
/// The sample is the first `KDF.Nh` bytes of the message ciphertext, or the
/// WHOLE ciphertext if it is shorter — the RFC states the short case in
/// prose ("If the length of the ciphertext is less than KDF.Nh, the whole
/// ciphertext is used"), which its `[0..KDF.Nh-1]` slice notation on its own
/// does not convey.
///
/// This binds the sender-data key to the message it describes, so a
/// sender-data blob cannot be lifted onto a different ciphertext.
pub fn senderDataKeys(
    comptime S: type,
    sender_data_secret: *const [S.Nh]u8,
    ciphertext: []const u8,
    out: *SenderDataKeys(S),
) Error!void {
    const sample = ciphertext[0..@min(ciphertext.len, S.Nh)];
    try crypto.ExpandWithLabel(S, sender_data_secret, label_key, sample, &out.key);
    try crypto.ExpandWithLabel(S, sender_data_secret, label_nonce, sample, &out.nonce);
}

// ── tests ─────────────────────────────────────────────────────────────

const testing = std.testing;
const TestSuite = suite.default;

// Test-only by-value wrappers over the out-pointer API, so the assertions
// below stay readable.
fn tNode(comptime S: type, es: [S.Nh]u8, n: usize, idx: usize) !([S.Nh]u8) {
    var out: [S.Nh]u8 = undefined;
    try nodeSecret(S, &es, n, idx, &out);
    return out;
}

fn tBase(comptime S: type, es: [S.Nh]u8, n: usize, leaf: usize, kind: RatchetKind) !([S.Nh]u8) {
    var out: [S.Nh]u8 = undefined;
    try ratchetBaseSecret(S, &es, n, leaf, kind, &out);
    return out;
}

fn tChild(comptime S: type, parent: [S.Nh]u8, is_left: bool) ![S.Nh]u8 {
    var out: [S.Nh]u8 = undefined;
    try childSecret(S, &parent, is_left, &out);
    return out;
}

fn tRatchet(base: [TestSuite.Nh]u8) Ratchet(TestSuite) {
    var r: Ratchet(TestSuite) = undefined;
    Ratchet(TestSuite).init(&base, &r);
    return r;
}

fn tCurrent(r: *const Ratchet(TestSuite)) !KeyNonce(TestSuite) {
    var out: KeyNonce(TestSuite) = undefined;
    try r.current(&out);
    return out;
}

fn tWindow(comptime c: usize, base: [TestSuite.Nh]u8) Window(TestSuite, c) {
    var w: Window(TestSuite, c) = undefined;
    Window(TestSuite, c).init(&base, &w);
    return w;
}

fn tGet(w: anytype, generation: u32) !KeyNonce(TestSuite) {
    var out: KeyNonce(TestSuite) = undefined;
    try w.get(generation, &out);
    return out;
}

fn tSender(comptime S: type, sds: [S.Nh]u8, ct: []const u8) !SenderDataKeys(S) {
    var out: SenderDataKeys(S) = undefined;
    try senderDataKeys(S, &sds, ct, &out);
    return out;
}

test "nodeSecret: a one-leaf tree's only node IS the root, so its secret is encryption_secret" {
    const es = @as([TestSuite.Nh]u8, @splat(0x42));
    const got = try tNode(TestSuite, es, 1, 0);
    try testing.expectEqualSlices(u8, &es, &got);
}

test "nodeSecret: children differ from each other and from the parent; out-of-range is rejected" {
    const es = @as([TestSuite.Nh]u8, @splat(0x11));
    // n_leaves = 4 -> node_width 7, root 3, children 1 and 5.
    try testing.expectEqual(@as(usize, 7), treemath.node_width(4));
    const root_secret = try tNode(TestSuite, es, 4, 3);
    try testing.expectEqualSlices(u8, &es, &root_secret);

    const l = try tNode(TestSuite, es, 4, 1);
    const r = try tNode(TestSuite, es, 4, 5);
    try testing.expect(!std.mem.eql(u8, &l, &r));
    try testing.expect(!std.mem.eql(u8, &l, &es));

    // Derived stepwise, the "left" child must match the tree walk.
    const l_direct = try tChild(TestSuite, es, true);
    try testing.expectEqualSlices(u8, &l_direct, &l);

    try testing.expectError(error.NodeIndexOutOfRange, tNode(TestSuite, es, 4, 7));
    try testing.expectError(error.NodeIndexOutOfRange, tNode(TestSuite, es, 0, 0));
}

test "ratchetBaseSecret: handshake and application ratchets are independent per leaf" {
    const es = @as([TestSuite.Nh]u8, @splat(0x21));
    const h0 = try tBase(TestSuite, es, 4, 0, .handshake);
    const a0 = try tBase(TestSuite, es, 4, 0, .application);
    const h1 = try tBase(TestSuite, es, 4, 1, .handshake);
    try testing.expect(!std.mem.eql(u8, &h0, &a0));
    try testing.expect(!std.mem.eql(u8, &h0, &h1));
    try testing.expectError(error.NodeIndexOutOfRange, tBase(TestSuite, es, 4, 4, .handshake));
}

test "Ratchet: current() is pure, advance() moves forward and destroys the old secret" {
    const base = @as([TestSuite.Nh]u8, @splat(0x31));
    var r = tRatchet(base);

    const g0a = try tCurrent(&r);
    const g0b = try tCurrent(&r);
    try testing.expectEqualSlices(u8, &g0a.key, &g0b.key);
    try testing.expectEqual(@as(u32, 0), r.generation);

    const before = r.secret;
    try r.advance();
    try testing.expectEqual(@as(u32, 1), r.generation);
    try testing.expect(!std.mem.eql(u8, &before, &r.secret));

    const g1 = try tCurrent(&r);
    try testing.expect(!std.mem.eql(u8, &g0a.key, &g1.key));
    try testing.expect(!std.mem.eql(u8, &g0a.nonce, &g1.nonce));

    r.wipe();
    try testing.expectEqualSlices(u8, &@as([TestSuite.Nh]u8, @splat(0)), &r.secret);
}

test "Window: in-order delivery matches the bare ratchet generation for generation" {
    const base = @as([TestSuite.Nh]u8, @splat(0x41));
    var w = tWindow(8, base);
    var r = tRatchet(base);

    var g: u32 = 0;
    while (g < 5) : (g += 1) {
        const want = try tCurrent(&r);
        try r.advance();
        const got = try tGet(&w, g);
        try testing.expectEqualSlices(u8, &want.key, &got.key);
        try testing.expectEqualSlices(u8, &want.nonce, &got.nonce);
    }
}

test "Window: a skipped generation is retained and later served exactly once" {
    const base = @as([TestSuite.Nh]u8, @splat(0x51));
    var w = tWindow(8, base);
    var r = tRatchet(base);

    // Generation 3 arrives first.
    const g3 = try tGet(&w, 3);
    var i: u32 = 0;
    while (i < 3) : (i += 1) try r.advance();
    const want3 = try tCurrent(&r);
    try testing.expectEqualSlices(u8, &want3.key, &g3.key);

    // The three it jumped over are still available, out of order.
    const g1 = try tGet(&w, 1);
    const g0 = try tGet(&w, 0);
    try testing.expect(!std.mem.eql(u8, &g0.key, &g1.key));
    _ = try tGet(&w, 2);

    // ...but each exactly once, and generation 3 itself is not replayable.
    try testing.expectError(error.GenerationConsumed, tGet(&w, 1));
    try testing.expectError(error.GenerationConsumed, tGet(&w, 3));
}

test "Window: eviction past capacity, and a huge forward jump is refused not computed" {
    const base = @as([TestSuite.Nh]u8, @splat(0x61));
    var w = tWindow(2, base);

    _ = try tGet(&w, 4); // retains generations 0..3 into a 2-slot ring
    // The two oldest fell out; the two newest survive.
    try testing.expectError(error.GenerationConsumed, tGet(&w, 0));
    try testing.expectError(error.GenerationConsumed, tGet(&w, 1));
    _ = try tGet(&w, 2);
    _ = try tGet(&w, 3);

    // An unauthenticated uint32 generation must not buy 4 billion KDF calls.
    var w2 = tWindow(2, base);
    try testing.expectError(error.GenerationTooFarAhead, tGet(&w2, std.math.maxInt(u32)));
    w2.max_forward_jump = 4;
    try testing.expectError(error.GenerationTooFarAhead, tGet(&w2, 5));
    _ = try tGet(&w2, 4);

    w.wipe();
    try testing.expectEqualSlices(u8, &@as([TestSuite.Nh]u8, @splat(0)), &w.ratchet.secret);
}

test "Window: the FINAL generation is consumed too — a replay of it is refused" {
    // ⭐ The end of the epoch is where "consumed" used to stop meaning
    // anything: `get` consumes a generation by advancing past it, and there
    // is nothing past `maxInt(u32)`, so the swallowed `RatchetExhausted` left
    // the ratchet parked and every later call returned the SAME key/nonce.
    // An attacker who has driven a sender's ratchet to the end could then
    // replay one captured message without limit, against a module whose doc
    // promises the opposite.
    const base = @as([TestSuite.Nh]u8, @splat(0x62));
    var w = tWindow(2, base);
    // Park the ratchet on the last generation without paying 2^32 KDF calls.
    w.ratchet.generation = std.math.maxInt(u32);

    const first = try tGet(&w, std.math.maxInt(u32));
    try testing.expectError(error.GenerationConsumed, tGet(&w, std.math.maxInt(u32)));
    try testing.expectError(error.GenerationConsumed, tGet(&w, std.math.maxInt(u32)));
    // The served key is still a real one, and the spent secret is gone.
    try testing.expect(!std.mem.allEqual(u8, &first.key, 0));
    try testing.expectEqualSlices(u8, &@as([TestSuite.Nh]u8, @splat(0)), &w.ratchet.secret);
}

test "senderDataKeys: bound to the ciphertext sample, and a short ciphertext uses all of it" {
    const sds = @as([TestSuite.Nh]u8, @splat(0x71));
    const ct_a = @as([64]u8, @splat(0xaa));
    var ct_b = ct_a;
    ct_b[0] ^= 0x01; // inside the first KDF.Nh bytes

    const a = try tSender(TestSuite, sds, &ct_a);
    const b = try tSender(TestSuite, sds, &ct_b);
    try testing.expect(!std.mem.eql(u8, &a.key, &b.key));
    try testing.expect(!std.mem.eql(u8, &a.nonce, &b.nonce));

    // Beyond the sample the ciphertext does not matter — that is the spec's
    // behaviour, not an oversight: only the first KDF.Nh bytes are sampled.
    var ct_c = ct_a;
    ct_c[TestSuite.Nh] ^= 0xff;
    const c = try tSender(TestSuite, sds, &ct_c);
    try testing.expectEqualSlices(u8, &a.key, &c.key);

    // A ciphertext shorter than KDF.Nh samples the whole thing.
    const short = @as([8]u8, @splat(0xbb));
    const s1 = try tSender(TestSuite, sds, &short);
    const s2 = try tSender(TestSuite, sds, short[0..8]);
    try testing.expectEqualSlices(u8, &s1.key, &s2.key);
    try testing.expect(!std.mem.eql(u8, &s1.key, &a.key));
}

test "EpochTree: every leaf's ratchets equal ratchetBaseSecret's, in any order, and every node secret is consumed" {
    const es = @as([TestSuite.Nh]u8, @splat(0x5a));
    // Powers of two (what RFC 9420's trees are) and 3/5/7, whose parent
    // chains pass through nodes past `node_width(n)`.
    for ([_]usize{ 1, 2, 3, 5, 7, 8 }) |n| {
        var t = try EpochTree(TestSuite, 4).init(testing.allocator, &es, n, 7);
        defer t.deinit();
        // Right to left, then the same leaves again (already derived).
        var i: usize = n;
        while (i > 0) {
            i -= 1;
            for ([_]RatchetKind{ .application, .handshake }) |kind| {
                const w = try t.ratchet(@intCast(i), kind);
                try testing.expectEqual(@as(u32, 7), w.max_forward_jump);
                const want = try tBase(TestSuite, es, n, i, kind);
                try testing.expectEqualSlices(u8, &want, &w.ratchet.secret);
            }
        }
        // Every node of the real tree; past it, a full tree's phantom
        // right-hand nodes may stay held (no leaf ever needs them).
        for (t.nodes[0..treemath.node_width(n)]) |slot| try testing.expect(slot == null);
        try testing.expectError(error.NodeIndexOutOfRange, t.ratchet(@intCast(n), .application));
    }
}

test "EpochTree: deriving one leaf keeps its sibling subtrees and deletes the ancestors" {
    const es = @as([TestSuite.Nh]u8, @splat(0x21));
    var t = try EpochTree(TestSuite, 2).init(testing.allocator, &es, 4, default_max_forward_jump);
    defer t.deinit();
    _ = try t.ratchet(0, .handshake);
    // Root 3 and node 1 consumed, leaf 0 consumed into its ratchets; leaf 2
    // (node 2) and the right subtree (node 5) are held.
    try testing.expect(t.nodes[3] == null);
    try testing.expect(t.nodes[1] == null);
    try testing.expect(t.nodes[0] == null);
    try testing.expectEqualSlices(u8, &(try tNode(TestSuite, es, 4, 2)), &t.nodes[2].?);
    try testing.expectEqualSlices(u8, &(try tNode(TestSuite, es, 4, 5)), &t.nodes[5].?);
    try testing.expectError(error.NodeIndexOutOfRange, EpochTree(TestSuite, 2).init(testing.allocator, &es, 0, 1));
}

test "mutation 2026-11-25: EpochTree wipes every consumed node secret, refuses a tree with no held ancestor, and nulls a fresh slot array itself" {
    const es = @as([TestSuite.Nh]u8, @splat(0x37));
    var t = try EpochTree(TestSuite, 2).init(testing.allocator, &es, 4, default_max_forward_jump);
    defer t.deinit();
    _ = try t.ratchet(0, .handshake);
    // Root (3), its left child (1) and the leaf (0) were consumed: each slot is
    // null, and its payload bytes are zero (at most the tag byte is nonzero).
    for ([_]usize{ 3, 1, 0 }) |i| {
        try testing.expect(t.nodes[i] == null);
        var nonzero: usize = 0;
        for (std.mem.asBytes(&t.nodes[i])) |b| nonzero += @intFromBool(b != 0);
        try testing.expect(nonzero <= 1);
    }

    // No node holds a secret on the leaf's path: refused, not an out-of-bounds walk.
    var u = try EpochTree(TestSuite, 2).init(testing.allocator, &es, 4, default_max_forward_jump);
    defer u.deinit();
    u.nodes[treemath.root(4)] = null;
    try testing.expectError(error.NodeIndexOutOfRange, u.ratchet(0, .application));
}

/// Hands out memory filled with 0xff, so a slot array that is not initialised by
/// its owner reads as non-null (the testing allocator's own 0xaa fill has a clear
/// low bit, which reads as a null optional).
const FfFillAllocator = struct {
    child: std.mem.Allocator,

    fn allocator(self: *FfFillAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *FfFillAllocator = @ptrCast(@alignCast(ctx));
        const p = self.child.rawAlloc(len, a, ra) orelse return null;
        @memset(p[0..len], 0xff);
        return p;
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const self: *FfFillAllocator = @ptrCast(@alignCast(ctx));
        return self.child.rawResize(m, a, n, ra);
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const self: *FfFillAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(m, a, ra);
    }
};

test "mutation 2026-11-25: EpochTree.init does not depend on the allocator's fill (every non-root slot starts null)" {
    const es = @as([TestSuite.Nh]u8, @splat(0x4c));
    var fill: FfFillAllocator = .{ .child = testing.allocator };
    var t = try EpochTree(TestSuite, 2).init(fill.allocator(), &es, 3, 5);
    defer t.deinit();
    const w = try t.ratchet(2, .application);
    const want = try tBase(TestSuite, es, 3, 2, .application);
    try testing.expectEqualSlices(u8, &want, &w.ratchet.secret);
}

test "no-panic sweep: a leaf index whose node index does not fit usize is NodeIndexOutOfRange" {
    const es = @as([TestSuite.Nh]u8, @splat(0x4c));
    const max = std.math.maxInt(usize);
    var out: [TestSuite.Nh]u8 = undefined;
    for ([_]usize{ 1 << 63, (1 << 63) + 1, max - 1 }) |leaf| {
        try testing.expectError(error.NodeIndexOutOfRange, ratchetBaseSecret(TestSuite, &es, max, leaf, .application, &out));
    }
}
