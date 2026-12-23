// SPDX-License-Identifier: MIT
//! Key generation and signing: one LMS tree (`Tree`, `LmsSecretKey`) and the
//! HSS hierarchy over it (`SecretKey`, `SigningKey`).
//!
//! ## What is stored
//!
//! The private key of a tree is `(SEED, I)` plus the index of the next unused
//! leaf; every LM-OTS private value is re-derived on demand with RFC 8554
//! Appendix A (`x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) ||
//! SEED)`), so nothing but the 32-byte SEED is secret. The *public* interior
//! nodes are cached in memory so a signature needs no tree walk:
//!
//!   - every node at height `>= c` is kept, where `c = max(0, h - 15)`, i.e.
//!     at most `2^16 - 1` nodes (2 MiB) whatever `h` is;
//!   - the `c` lowest levels of the authentication path are recomputed for
//!     each signature from the `2^c - 1` sibling leaves (`c = 0` for H5, H10
//!     and H15, 5 for H20, 10 for H25).
//!
//! Key generation always computes all `2^h` LM-OTS public keys once. That is
//! the cost the RFC's Table 3 lists (minutes for H20 with hardware SHA-256 and
//! threads). The default is single-threaded, so H20 takes hours and H25 days;
//! `Parallel` (`Tree.initParallel`, `SecretKey.initParallel`) spreads the
//! independent height-`c` subtrees over the tasks of a caller's `std.Io`, and
//! HSS with a small top tree (`H5`/`H10`/`H15`) avoids the cost, which is what
//! HSS exists for.
//!
//! ## HSS
//!
//! The private key is `(SEED, I_0, levels, position)`. Lower-level trees are
//! not stored in the key: the tree at level `i` for the signature position
//! `(q_0 .. q_{i-1})` is derived deterministically from SEED and that path
//! (`deriveChild`), regenerated on demand when the position leaves it, and
//! signed by the parent at leaf `q_{i-1}`. Because that derivation and every
//! signature are pure functions of the key, re-deriving a child tree after a
//! restart re-signs the *same* message at the *same* leaf, which produces the
//! identical bytes and reveals nothing new. Only the message signature at the
//! bottom leaf consumes state; that is what `position` counts.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const core = @import("core.zig");
const params = @import("params.zig");
const burn = @import("burn.zig");

const n = core.n;
const id_len = core.id_len;
const ParamSet = params.ParamSet;
const OtsParamSet = params.OtsParamSet;
const Level = params.Level;
const max_levels = params.max_levels;
const LmsPublicKey = core.LmsPublicKey;
const HssPublicKey = core.HssPublicKey;

/// Nodes at heights below `cacheHeight` are recomputed per signature; see the
/// module doc.
const max_cached_span = 15;

fn cacheHeight(lms: ParamSet) u5 {
    const h = lms.height();
    return if (h > max_cached_span) h - max_cached_span else 0;
}

pub const SignError = error{
    /// All `2^h` (or, for HSS, all `prod 2^h_i`) one-time keys are spent.
    KeyExhausted,
    /// `out` is shorter than the signature.
    OutputTooSmall,
};

/// `Tree.sign` / `signWithRandomizer`: the stateless building block checks its
/// arguments and returns an error, as cisco/hash-sigs' `lm_ots_generate_signature`
/// and `lms_generate_signature` return `false`.
pub const TreeSignError = error{
    /// `q >= 2^h`: the tree has no such leaf.
    LeafOutOfRange,
    /// `out` is shorter than `lmsSignatureLength`.
    OutputTooSmall,
};

/// `Tree.init` and its variants, `LmsSecretKey.init`.
pub const TreeInitError = Allocator.Error || error{
    /// `lms` and `ots` differ in hash or length (one `H` per key, RFC 9858 §5).
    InvalidLevels,
    /// `initCached` / `initCachedParallel`: the cache height is above the tree's.
    InvalidCacheHeight,
};

/// Opt-in multi-task key generation (cisco/hash-sigs' thread count): the
/// `2^(h-c)` height-`c` subtrees of a `Tree` are independent, so up to `threads`
/// tasks of `io` (the calling thread is one of them) take them from a shared
/// counter. The keys and every signature are byte-identical to the serial
/// build. An `io` that cannot start a concurrent task (single-threaded) just
/// leaves the work to the calling thread. Every worker wipes the stack its
/// hashing dirtied before it ends.
pub const Parallel = struct {
    io: std.Io,
    /// Tasks including the caller; 0 = the CPU count.
    threads: usize = 0,

    fn taskCount(self: Parallel) usize {
        if (self.threads != 0) return self.threads;
        return std.Thread.getCpuCount() catch 1;
    }
};

/// The shared state of one parallel `Tree.build`: workers take subtree
/// numbers from `next` until `count` is reached.
const BuildJob = struct {
    tree: *const Tree,
    nodes: [][n]u8,
    first: usize,
    c: u5,
    count: u32,
    next: std.atomic.Value(u32) = .init(0),

    /// Runs in the calling thread and in the group's tasks; the body runs one
    /// frame down and its stack is wiped (the seed is hashed here).
    fn work(job: *BuildJob) void {
        burn.run(burn.init_burn, void, workBody, .{job});
    }

    fn workBody(job: *BuildJob) void {
        while (true) {
            const j = job.next.fetchAdd(1, .monotonic);
            if (j >= job.count) return;
            job.nodes[job.first + j - 1] = job.tree.subtreeRoot(job.c, j << job.c);
        }
    }
};

/// One LMS tree with the secret seed and a cache of its public nodes. It has
/// **no** signing state: `sign` takes the leaf index and does not remember
/// it. Use `LmsSecretKey` or HSS `SecretKey` for the stateful discipline.
pub const Tree = struct {
    gpa: Allocator,
    lms: ParamSet,
    ots: OtsParamSet,
    id: [id_len]u8,
    /// Secret (RFC 8554 Appendix A `SEED`). Wiped by `deinit`.
    seed: [n]u8,
    /// `c`: nodes at heights below it are not cached.
    cache_h: u5,
    /// `nodes[r - 1]` is `T[r]` for every node number `r < 2^(h - c + 1)`.
    nodes: [][n]u8,

    /// Build the tree into `out`: `2^h` LM-OTS public keys are computed. O(2^h
    /// * p * 2^w) hashes; see the module doc for wall-clock at H15..H25. The
    /// seed goes in by pointer and the tree (which holds a copy) comes out
    /// by pointer, so no frame of ours or the caller's holds the SEED; the
    /// stack the body dirtied is zeroed. On error `out` holds no secret
    /// (`deinit` on it is a no-op).
    ///
    /// `lms` and `ots` must use the same hash and length (`lms.matches(ots)`),
    /// else `error.InvalidLevels`. For a 24-byte set the SEED is `seed[0..24]`.
    pub fn init(out: *Tree, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, seed: *const [n]u8) TreeInitError!void {
        return initCached(out, gpa, lms, ots, id, seed, cacheHeight(lms));
    }

    /// `init` with the subtrees spread over `par.io`'s tasks (see `Parallel`);
    /// the result is byte-identical to `init`.
    pub fn initParallel(out: *Tree, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, seed: *const [n]u8, par: Parallel) TreeInitError!void {
        return initCachedParallel(out, gpa, lms, ots, id, seed, cacheHeight(lms), par);
    }

    /// `init` with an explicit cache height `c <= h` (above it
    /// `error.InvalidCacheHeight`): nodes at heights `>= c` are kept (`2^(h-c+1) - 1` of them), the `c` lowest path levels are
    /// recomputed per signature. Signatures are identical for every `c`.
    pub fn initCached(out: *Tree, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, seed: *const [n]u8, c: u5) TreeInitError!void {
        try checkParams(out, gpa, lms, ots, id, c);
        return initUnchecked(out, gpa, lms, ots, id, seed, c, null);
    }

    /// `initCached` with the subtrees spread over `par.io`'s tasks.
    pub fn initCachedParallel(out: *Tree, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, seed: *const [n]u8, c: u5, par: Parallel) TreeInitError!void {
        try checkParams(out, gpa, lms, ots, id, c);
        return initUnchecked(out, gpa, lms, ots, id, seed, c, par);
    }

    /// The caller's half of `build`'s contract. On error `out` is an empty
    /// tree: no secret, and `deinit` on it is a no-op.
    fn checkParams(out: *Tree, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, c: u5) TreeInitError!void {
        out.* = .{ .gpa = gpa, .lms = lms, .ots = ots, .id = id, .seed = @splat(0), .cache_h = c, .nodes = &.{} };
        if (!lms.matches(ots)) return error.InvalidLevels;
        if (c > lms.height()) return error.InvalidCacheHeight;
    }

    /// `initCached` / `initCachedParallel` for parameters already checked.
    // secret-api-ok: the seed goes by pointer into `build`, which runs under `init_burn`
    fn initUnchecked(out: *Tree, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, seed: *const [n]u8, c: u5, par: ?Parallel) Allocator.Error!void {
        return burn.run(burn.init_burn, Allocator.Error!void, build, .{ out, gpa, lms, ots, id, seed, c, par });
    }

    fn build(out: *Tree, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, seed: *const [n]u8, c: u5, par: ?Parallel) Allocator.Error!void {
        const h = lms.height();
        std.debug.assert(c <= h);
        std.debug.assert(lms.matches(ots)); // one H per key (RFC 9858 §5)
        const count: usize = (@as(usize, 1) << (h - c + 1)) - 1;
        const nodes = gpa.alloc([n]u8, count) catch |e| {
            out.* = .{ .gpa = gpa, .lms = lms, .ots = ots, .id = id, .seed = @splat(0), .cache_h = c, .nodes = &.{} };
            return e;
        };
        out.* = .{ .gpa = gpa, .lms = lms, .ots = ots, .id = id, .seed = seed.*, .cache_h = c, .nodes = nodes };
        // Level c: each node is the root of a 2^c-leaf subtree.
        const first: usize = @as(usize, 1) << (h - c);
        if (par) |p| {
            var job: BuildJob = .{ .tree = out, .nodes = nodes, .first = first, .c = c, .count = @intCast(first) };
            const tasks: usize = @min(p.taskCount(), first);
            var group: std.Io.Group = .init;
            var started: usize = 1; // the calling thread
            while (started < tasks) : (started += 1) {
                group.concurrent(p.io, BuildJob.work, .{&job}) catch break;
            }
            job.work();
            // Every task has run when `await` returns, cancelled or not (they
            // hold no cancellation point); a cancellation request stays armed
            // for the caller's next cancellation point.
            group.await(p.io) catch p.io.recancel();
        } else {
            var j: u32 = 0;
            while (j < first) : (j += 1) {
                nodes[first + j - 1] = out.subtreeRoot(c, j << c);
            }
        }
        // Above it, plain hashing.
        var r: usize = first - 1;
        while (r >= 1) : (r -= 1) {
            nodes[r - 1] = core.intrHash(lms.hashFn(), &out.id, @intCast(r), &nodes[2 * r - 1], &nodes[2 * r]);
        }
    }

    /// Frees the node cache and wipes the seed. The cache holds only public
    /// nodes (hashes of the OTS public keys), so it needs no wipe. The tree is
    /// not usable afterwards, nor after an `init` that failed: `root`,
    /// `publicKey` and `sign` read the cache, and on an empty one they panic in
    /// a safe build and are undefined in ReleaseFast.
    pub fn deinit(self: *Tree) void {
        self.gpa.free(self.nodes);
        std.crypto.secureZero(u8, &self.seed);
        self.nodes = &.{};
    }

    pub fn root(self: *const Tree) [n]u8 {
        return self.nodes[0];
    }

    pub fn publicKey(self: *const Tree) LmsPublicKey {
        return .{ .lms = self.lms, .ots = self.ots, .id = self.id, .root = self.root() };
    }

    fn leafNode(self: *const Tree, idx: u32) [n]u8 {
        const k = core.otsPublicKeyHash(self.ots, &self.id, idx, &self.seed);
        return core.leafHash(self.lms.hashFn(), &self.id, self.lms.leaves() + idx, &k);
    }

    /// Root of the subtree of height `k` whose leftmost leaf is `start`
    /// (Appendix C, with a fixed-size stack of at most 26 nodes).
    fn subtreeRoot(self: *const Tree, k: u5, start: u32) [n]u8 {
        var stack: [26][n]u8 = undefined;
        var levels: [26]u8 = undefined;
        var sp: usize = 0;
        const count: u32 = @as(u32, 1) << k;
        var i: u32 = 0;
        while (i < count) : (i += 1) {
            const idx = start + i;
            var node = self.leafNode(idx);
            var lvl: u8 = 0;
            var num: u32 = self.lms.leaves() + idx;
            while (sp > 0 and levels[sp - 1] == lvl) {
                sp -= 1;
                num >>= 1;
                node = core.intrHash(self.lms.hashFn(), &self.id, num, &stack[sp], &node);
                lvl += 1;
            }
            stack[sp] = node;
            levels[sp] = lvl;
            sp += 1;
        }
        std.debug.assert(sp == 1);
        return stack[0];
    }

    /// Write the LMS signature (§5.4) of `msg` under leaf `q` to `out` and
    /// return `out[0..lmsSignatureLength]`. `q >= 2^h` is
    /// `error.LeafOutOfRange`, a short `out` `error.OutputTooSmall` (nothing
    /// written). Does not touch any state: signing one leaf twice with
    /// different messages breaks the scheme.
    pub fn sign(self: *const Tree, q: u32, msg: []const u8, out: []u8) TreeSignError![]u8 {
        const sig = try self.checkedOut(q, out);
        self.signUnchecked(q, msg, sig);
        return sig;
    }

    fn checkedOut(self: *const Tree, q: u32, out: []u8) TreeSignError![]u8 {
        if (q >= self.lms.leaves()) return error.LeafOutOfRange;
        const len = core.lmsSignatureLength(self.lms, self.ots);
        if (out.len < len) return error.OutputTooSmall;
        return out[0..len];
    }

    /// `sign` for callers that checked `q` and `out.len == lmsSignatureLength`.
    fn signUnchecked(self: *const Tree, q: u32, msg: []const u8, out: []u8) void {
        burn.run(burn.sign_burn, void, signDerived, .{ self, q, msg, out });
    }

    fn signDerived(self: *const Tree, q: u32, msg: []const u8, out: []u8) void {
        const rnd = core.deriveRandomizer(self.ots.hashFn(), &self.id, q, &self.seed);
        self.signBody(q, msg, &rnd, out);
    }

    /// `sign` with a caller-chosen LM-OTS randomizer `C` — for known-answer
    /// tests, where the RFC's `C` is fixed. `C` must be unpredictable to an
    /// attacker (§7.1); prefer `sign`. Same checks and result as `sign`.
    pub fn signWithRandomizer(self: *const Tree, q: u32, msg: []const u8, rnd: *const [n]u8, out: []u8) TreeSignError![]u8 {
        const sig = try self.checkedOut(q, out);
        burn.run(burn.sign_burn, void, signBody, .{ self, q, msg, rnd, sig });
        return sig;
    }

    fn signBody(self: *const Tree, q: u32, msg: []const u8, rnd: *const [n]u8, out: []u8) void {
        std.debug.assert(q < self.lms.leaves());
        std.debug.assert(out.len == core.lmsSignatureLength(self.lms, self.ots));
        const h: u5 = self.lms.height();
        const c = self.cache_h;
        const ots_len = self.ots.sigLen();
        std.mem.writeInt(u32, out[0..4], q, .big);
        _ = core.otsSign(self.ots, &self.id, q, &self.seed, rnd, msg, out[4..][0..ots_len]) catch unreachable; // exactly `sigLen`
        std.mem.writeInt(u32, out[4 + ots_len ..][0..4], self.lms.typecode(), .big);
        const path = out[8 + ots_len ..];
        const m: usize = self.lms.mLen();
        const r: u32 = self.lms.leaves() + q;
        var i: u5 = 0;
        while (i < h) : (i += 1) {
            const sib: u32 = (r >> i) ^ 1; // node number of path[i]
            const dst = path[@as(usize, i) * m ..][0..m];
            if (i >= c) {
                @memcpy(dst, self.nodes[sib - 1][0..m]);
            } else {
                const first_leaf = (sib - (self.lms.leaves() >> i)) << i;
                @memcpy(dst, self.subtreeRoot(i, first_leaf)[0..m]);
            }
        }
    }
};

/// One stateful LMS key: a `Tree` and the next unused leaf `q`.
///
/// `sign` advances `q` **before** it writes the signature and refuses with
/// `error.KeyExhausted` once `q == 2^h` (RFC 8554 §5.4.1). Making the new
/// `q` durable before the signature leaves the process is the caller's job:
/// there is no persistence hook here — for a signer that needs one, use HSS
/// with `L = 1` (`SigningKey`), whose signatures are the LMS ones behind a
/// four-byte prefix. Not thread-safe: two racing `sign` calls can use one
/// leaf for two messages, which breaks the scheme.
pub const LmsSecretKey = struct {
    tree: Tree,
    /// Next unused leaf.
    q: u32,

    /// Builds the key into `out` (see `Tree.init`; the seed goes in by pointer).
    /// It always starts at leaf 0. **After a restart** set `key.q` to the saved
    /// value before the first `sign`: a key rebuilt from the same `(SEED, I)`
    /// without it signs new messages at leaves already used.
    // secret-api-ok: a thin wrapper -- the seed goes by pointer into `Tree.init` (-> `initCached`, burned) and is never copied in this frame
    pub fn init(out: *LmsSecretKey, gpa: Allocator, lms: ParamSet, ots: OtsParamSet, id: [id_len]u8, seed: *const [n]u8) TreeInitError!void {
        out.q = 0;
        return Tree.init(&out.tree, gpa, lms, ots, id, seed);
    }

    pub fn deinit(self: *LmsSecretKey) void {
        self.tree.deinit();
    }

    pub fn publicKey(self: *const LmsSecretKey) LmsPublicKey {
        return self.tree.publicKey();
    }

    pub fn signatureLength(self: *const LmsSecretKey) usize {
        return core.lmsSignatureLength(self.tree.lms, self.tree.ots);
    }

    /// Sign `msg`; returns `out[0..signatureLength()]`.
    // secret-api-ok: delegates to `Tree.sign` (burned, `burn.sign_burn`); this frame holds only the leaf index, `self` is a pointer
    pub fn sign(self: *LmsSecretKey, msg: []const u8, out: []u8) SignError![]u8 {
        const len = self.signatureLength();
        if (self.q >= self.tree.lms.leaves()) return error.KeyExhausted;
        if (out.len < len) return error.OutputTooSmall;
        const q = self.q;
        self.q += 1; // advanced before any signature byte exists
        self.tree.signUnchecked(q, msg, out[0..len]);
        return out[0..len];
    }
};

/// The durable state of an HSS key: which leaf of each level's current tree
/// signs next. `q[L-1]` is the message leaf, `q[i]` the leaf that certified
/// the level `i+1` tree. Persist this (with the secret seed, `I_0` and the
/// level list) before releasing each signature.
///
/// To restart, pass the saved value to `SecretKey.init` as `restore_at`, with
/// the same SEED, `I_0` and level list: another list derives other lower
/// trees, and the parent leaves in `q` would sign those too.
pub const Position = struct {
    q: [max_levels]u32 = @splat(0),
    /// Set once the last leaf of the last tree has been used. `q[0]` is then
    /// the top tree's leaf count, one past its last leaf, so a caller that
    /// saved only `q` gets `error.InvalidPosition` instead of a key at leaf 0.
    exhausted: bool = false,

    /// The position after one more signature (mixed-radix increment). It is
    /// exhausted for an exhausted `self` and for a `levels` no key can have
    /// (`levels.len` outside 1..8).
    pub fn next(self: Position, levels: []const Level) Position {
        var p = self;
        if (p.exhausted) return p;
        if (levels.len >= 1 and levels.len <= max_levels) {
            var i = levels.len;
            while (i > 0) {
                i -= 1;
                p.q[i] +|= 1;
                if (p.q[i] < levels[i].lms.leaves()) return p;
                p.q[i] = 0;
            }
            p.q[0] = levels[0].lms.leaves();
        }
        p.exhausted = true;
        return p;
    }
};

pub const InitError = Allocator.Error || error{
    /// `levels.len` is not in 1..8, or a level pairs an LMS and an LM-OTS
    /// set of different hash or length (one `H` per key, RFC 9858 §5).
    InvalidLevels,
    /// A restored position has a leaf index beyond its tree.
    InvalidPosition,
};

pub const Persist = struct {
    ctx: *anyopaque,
    /// Called with the position that must be on stable storage before the
    /// signature at the *previous* position is released. It must not call
    /// `sign` on the same `SigningKey`: it runs under that key's guard, so the
    /// inner call waits for itself forever.
    write: *const fn (ctx: *anyopaque, next: Position) anyerror!void,
    /// The `std.Io` that `write` blocks in, if any. `SigningKey.sign` holds
    /// its guard across `write`; with an `Io` a second signer parks on an
    /// `std.Io.Mutex` instead of spinning, which is required when the `Io`
    /// runs several tasks on one thread (a spinning signer would starve one
    /// suspended in `write` forever).
    io: ?std.Io = null,
};

pub const HssError = SignError || Allocator.Error || error{
    /// The `Persist.write` hook failed. No leaf was consumed.
    PersistFailed,
};

/// HSS private key (RFC 8554 §6). Bare form: **not thread-safe** (two racing
/// `sign` calls can use one leaf twice, which breaks the scheme), no copy guard, no persistence hook — see `SigningKey` for those.
pub const SecretKey = struct {
    gpa: Allocator,
    /// Secret. Every tree's SEED derives from it.
    seed: [n]u8,
    levels: [max_levels]Level,
    n_levels: u8,
    /// Position of the next signature.
    pos: Position,
    /// Trees of the current path; `trees[0]` is always present.
    trees: [max_levels]?Tree = @splat(null),
    /// `sigs[i]`: LMS signature of `pubs[i + 1]` by `trees[i]`.
    sigs: [max_levels]?[]u8 = @splat(null),
    pubs: [max_levels]LmsPublicKey = undefined,
    /// Number of levels currently built (>= 1) and the path they were built for.
    built: u8 = 0,
    path: [max_levels]u32 = @splat(0),
    /// Set by `initParallel`: builds every tree of this key, the lower ones
    /// on the signing path too, over these tasks.
    par: ?Parallel = null,

    /// Generate the key into `out`: builds only the top tree (RFC 8554 §6.1
    /// says the lower ones may wait for the first signature, and they do).
    /// `seed` is the secret (by pointer, so no frame holds a copy) and `id`
    /// the 16-byte identifier of the top tree, both per Appendix A; the caller
    /// supplies them (no RNG in this module) from a CSPRNG. `restore_at`
    /// restores an existing key (the last persisted `Position`, see there);
    /// null starts at 0, so it is for a new SEED only. On error `out` holds no
    /// secret.
    // secret-api-ok: the seed arrives by pointer, is copied only into the caller's `out`, and the tree build runs under `Tree.initCached`'s burn
    pub fn init(out: *SecretKey, gpa: Allocator, levels: []const Level, seed: *const [n]u8, id: [id_len]u8, restore_at: ?Position) InitError!void {
        return initImpl(out, gpa, levels, seed, id, restore_at, null);
    }

    /// `init` that builds the top tree, and every lower tree the signing path
    /// later needs, over `par.io`'s tasks (see `Parallel`). `par.io` must
    /// outlive the key. The key, its signatures and its public key are
    /// byte-identical to `init`'s.
    // secret-api-ok: same as `init` -- the seed goes by pointer into `initImpl`
    pub fn initParallel(out: *SecretKey, gpa: Allocator, levels: []const Level, seed: *const [n]u8, id: [id_len]u8, restore_at: ?Position, par: Parallel) InitError!void {
        return initImpl(out, gpa, levels, seed, id, restore_at, par);
    }

    // secret-api-ok: the seed arrives by pointer, is copied only into the caller's `out`, and the tree build runs under `Tree.initCached`'s burn
    fn initImpl(out: *SecretKey, gpa: Allocator, levels: []const Level, seed: *const [n]u8, id: [id_len]u8, restore_at: ?Position, par: ?Parallel) InitError!void {
        out.seed = @splat(0); // stays zero on every error return
        if (levels.len < 1 or levels.len > max_levels) return error.InvalidLevels;
        for (levels) |lv| if (!lv.lms.matches(lv.ots)) return error.InvalidLevels;
        const pos = restore_at orelse Position{};
        if (!pos.exhausted) {
            for (levels, 0..) |lv, i| if (pos.q[i] >= lv.lms.leaves()) return error.InvalidPosition;
        }
        out.* = .{
            .gpa = gpa,
            .seed = seed.*,
            .levels = undefined,
            .n_levels = @intCast(levels.len),
            .pos = pos,
            .par = par,
        };
        @memcpy(out.levels[0..levels.len], levels);
        out.trees[0] = @as(Tree, undefined);
        const top = levels[0]; // checked above
        Tree.initUnchecked(&out.trees[0].?, gpa, top.lms, top.ots, id, seed, cacheHeight(top.lms), par) catch |e| {
            out.trees[0] = null;
            std.crypto.secureZero(u8, &out.seed);
            return e;
        };
        out.pubs[0] = out.trees[0].?.publicKey();
        out.built = 1;
    }

    /// Wipes the seeds and frees the caches. The key is not usable afterwards
    /// (see `Tree.deinit`).
    pub fn deinit(self: *SecretKey) void {
        for (&self.trees) |*t| if (t.*) |*tree| {
            tree.deinit();
            t.* = null;
        };
        for (&self.sigs) |*s| if (s.*) |buf| {
            self.gpa.free(buf);
            s.* = null;
        };
        std.crypto.secureZero(u8, &self.seed);
        self.built = 0;
    }

    pub fn publicKey(self: *const SecretKey) HssPublicKey {
        return .{ .levels = self.n_levels, .top = self.pubs[0] };
    }

    pub fn position(self: *const SecretKey) Position {
        return self.pos;
    }

    pub fn levelList(self: *const SecretKey) []const Level {
        return self.levels[0..self.n_levels];
    }

    /// Length of every signature this key produces (§6.2).
    pub fn signatureLength(self: *const SecretKey) usize {
        var len: usize = 4;
        for (self.levelList(), 0..) |lv, i| {
            len += core.lmsSignatureLength(lv.lms, lv.ots);
            if (i + 1 < self.n_levels) len += LmsPublicKey.encodedLenFor(self.levels[i + 1].lms);
        }
        return len;
    }

    /// The SEED and I of the tree at level `level` for the path `path`
    /// (`path.len == level`, the parents' leaf indices), written to the
    /// out-params. Level 0 is the key itself and is not derived.
    fn deriveChild(seed_out: *[n]u8, id_out: *[id_len]u8, master: *const [n]u8, level: u8, path: []const u32) void {
        var out: [2][n]u8 = undefined;
        for (&out, 0..) |*o, tag| {
            var h = Sha256.init(.{});
            h.update("zig-libs lms hss child v1");
            h.update(&[_]u8{ @intCast(tag), level });
            for (path) |d| h.update(&std.mem.toBytes(std.mem.nativeToBig(u32, d)));
            h.update(master);
            o.* = h.finalResult();
        }
        seed_out.* = out[0];
        id_out.* = out[1][0..id_len].*;
        std.crypto.secureZero(u8, std.mem.asBytes(&out));
    }

    fn dropFrom(self: *SecretKey, keep: u8) void {
        var i: u8 = keep;
        while (i < self.built) : (i += 1) {
            if (self.trees[i]) |*t| t.deinit();
            self.trees[i] = null;
            if (self.sigs[i - 1]) |buf| self.gpa.free(buf);
            self.sigs[i - 1] = null;
        }
        self.built = keep;
    }

    /// Make trees `1 .. L-1` match the leaf path `d`. Pure with respect to
    /// the signing state: the certificates it creates are deterministic
    /// functions of the key, so repeating this after a crash is harmless.
    fn ensureTrees(self: *SecretKey, d: [max_levels]u32) Allocator.Error!void {
        // The child seeds live in this body's frame: run it one frame down and
        // zero what it dirtied.
        return burn.run(burn.hss_burn, Allocator.Error!void, ensureTreesBody, .{ self, d });
    }

    fn ensureTreesBody(self: *SecretKey, d: [max_levels]u32) Allocator.Error!void {
        const total = self.n_levels;
        var keep: u8 = 1;
        while (keep < self.built and keep < total and self.path[keep - 1] == d[keep - 1]) keep += 1;
        if (keep < self.built) self.dropFrom(keep);
        var i: u8 = self.built;
        while (i < total) : (i += 1) {
            var child_seed: [n]u8 = undefined;
            var child_id: [id_len]u8 = undefined;
            deriveChild(&child_seed, &child_id, &self.seed, i, d[0..i]);
            defer std.crypto.secureZero(u8, &child_seed);
            const lv = self.levels[i];
            self.trees[i] = @as(Tree, undefined);
            const tree = &self.trees[i].?;
            Tree.initUnchecked(tree, self.gpa, lv.lms, lv.ots, child_id, &child_seed, cacheHeight(lv.lms), self.par) catch |e| {
                self.trees[i] = null;
                return e;
            };
            const parent = self.levels[i - 1];
            const buf = self.gpa.alloc(u8, core.lmsSignatureLength(parent.lms, parent.ots)) catch |e| {
                tree.deinit();
                self.trees[i] = null;
                return e;
            };
            const child_pub = tree.publicKey();
            var enc: [LmsPublicKey.max_encoded_len]u8 = undefined;
            self.trees[i - 1].?.signUnchecked(d[i - 1], child_pub.encode(&enc), buf);
            self.pubs[i] = child_pub;
            self.sigs[i - 1] = buf;
            self.path[i - 1] = d[i - 1];
            self.built = i + 1;
        }
    }

    /// Sign `msg` (§6.2, Algorithm 8); returns `out[0..signatureLength()]`.
    /// The position is advanced before the message signature is produced.
    /// May run `O(2^h)` hashing when the position enters a new lower tree.
    /// An `OutOfMemory` while building a tree burns no leaf.
    pub fn sign(self: *SecretKey, msg: []const u8, out: []u8) HssError![]u8 {
        return self.signPersisting(msg, out, null);
    }

    /// `sign` with a durability hook: `persist.write` receives the next
    /// position after the trees are ready and before the position advances,
    /// so a failure leaves the key untouched.
    pub fn signPersisting(self: *SecretKey, msg: []const u8, out: []u8, persist: ?Persist) HssError![]u8 {
        if (self.pos.exhausted) return error.KeyExhausted;
        const total = self.signatureLength();
        if (out.len < total) return error.OutputTooSmall;
        const d = self.pos.q;
        try self.ensureTrees(d);
        const next = self.pos.next(self.levelList());
        if (persist) |p| p.write(p.ctx, next) catch return error.PersistFailed;
        self.pos = next; // before any bytes of the message signature exist

        const last = self.n_levels - 1;
        std.mem.writeInt(u32, out[0..4], last, .big);
        var off: usize = 4;
        var i: u8 = 0;
        while (i < last) : (i += 1) {
            const s = self.sigs[i].?;
            @memcpy(out[off..][0..s.len], s);
            off += s.len;
            var enc: [LmsPublicKey.max_encoded_len]u8 = undefined;
            const pb = self.pubs[i + 1].encode(&enc);
            @memcpy(out[off..][0..pb.len], pb);
            off += pb.len;
        }
        const bl = core.lmsSignatureLength(self.levels[last].lms, self.levels[last].ots);
        self.trees[last].?.signUnchecked(d[last], msg, out[off..][0..bl]);
        std.debug.assert(off + bl == total);
        return out[0..total];
    }
};

/// The hardened handle, in the style of `xmss.SigningKey`: one lock over the
/// whole exhaustion-check → tree-build → persist → advance → sign sequence,
/// a durable-position hook called before any signature byte is produced, and
/// a copy guard. Written in place (`init` on the final address) because it
/// records that address.
pub const SigningKey = struct {
    sk: SecretKey,
    home: *const SigningKey,
    busy: std.atomic.Value(bool),
    /// The guard when `persist.io` is set (see `Persist.io`).
    io_mu: std.Io.Mutex = .init,
    persist: ?Persist,

    pub const Error = HssError || error{
        /// This handle was copied or moved after `init`.
        KeyHandleCopied,
    };

    /// Takes ownership of `*sk` (moved into `dst`, the source then wiped and
    /// not to be used again); `dst` must already be at its final address.
    pub fn init(dst: *SigningKey, sk: *SecretKey, persist: ?Persist) void {
        dst.* = .{ .sk = sk.*, .home = dst, .busy = .init(false), .persist = persist };
        std.crypto.secureZero(u8, std.mem.asBytes(sk));
    }

    /// `SecretKey.init` straight into the handle: the key is generated (or
    /// restored) in `dst.sk`, so no other copy of it ever exists and there is
    /// no wiped source left over. `dst` must already be at its final address.
    /// On error `dst.sk` holds no secret and nothing is allocated.
    // secret-api-ok: the seed arrives by pointer and goes only into `dst.sk` through `SecretKey.init` (whose tree build is burned)
    pub fn initInPlace(
        dst: *SigningKey,
        gpa: Allocator,
        levels: []const Level,
        seed: *const [n]u8,
        id: [id_len]u8,
        restore_at: ?Position,
        persist: ?Persist,
    ) InitError!void {
        try SecretKey.init(&dst.sk, gpa, levels, seed, id, restore_at);
        dst.home = dst;
        dst.busy = .init(false);
        dst.io_mu = .init;
        dst.persist = persist;
    }

    /// `initInPlace` with the key built over `par.io`'s tasks (see
    /// `SecretKey.initParallel`).
    // secret-api-ok: the seed arrives by pointer and goes only into `dst.sk` through `SecretKey.initParallel`
    pub fn initInPlaceParallel(
        dst: *SigningKey,
        gpa: Allocator,
        levels: []const Level,
        seed: *const [n]u8,
        id: [id_len]u8,
        restore_at: ?Position,
        persist: ?Persist,
        par: Parallel,
    ) InitError!void {
        try SecretKey.initParallel(&dst.sk, gpa, levels, seed, id, restore_at, par);
        dst.home = dst;
        dst.busy = .init(false);
        dst.io_mu = .init;
        dst.persist = persist;
    }

    pub fn deinit(self: *SigningKey) void {
        self.sk.deinit();
    }

    /// Racy progress indicator while another thread signs.
    pub fn position(self: *const SigningKey) Position {
        return self.sk.pos;
    }

    // secret-api-ok: thin guard around `SecretKey.signPersisting`, whose secret-touching steps (`ensureTrees`, `Tree.sign`) are burned; this frame holds pointers and the guard flag only
    pub fn sign(self: *SigningKey, msg: []const u8, out: []u8) Error![]u8 {
        if (self.home != self) return error.KeyHandleCopied;
        if (self.persist) |p| if (p.io) |io| {
            self.io_mu.lockUncancelable(io);
            defer self.io_mu.unlock(io);
            return self.sk.signPersisting(msg, out, self.persist);
        };
        while (self.busy.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
        defer self.busy.store(false, .release);
        return self.sk.signPersisting(msg, out, self.persist);
    }
};

test "cacheHeight: nodes are cached whole up to H15, and capped at 2^16 - 1 above" {
    try std.testing.expectEqual(@as(u5, 0), cacheHeight(.sha256_m32_h5));
    try std.testing.expectEqual(@as(u5, 0), cacheHeight(.sha256_m32_h10));
    try std.testing.expectEqual(@as(u5, 0), cacheHeight(.sha256_m32_h15));
    try std.testing.expectEqual(@as(u5, 5), cacheHeight(.sha256_m32_h20));
    try std.testing.expectEqual(@as(u5, 10), cacheHeight(.sha256_m32_h25));
}
