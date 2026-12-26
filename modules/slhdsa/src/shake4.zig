// SPDX-License-Identifier: MIT
//! shake4 — the FIPS 205 §11.1 (SHAKE) hashing four inputs at a time, and the
//! walks over WOTS+ chains, XMSS and FORS trees arranged so that there are
//! always four independent inputs to hash.
//!
//! A value of n bytes for each of four streams is a `Node`: word w of stream l
//! is lane l of vector w. Chains and tree levels stay in that form; bytes are
//! read and written only at the signature.
//!
//! - **Trees** (`tree`): the four subtrees two levels below the root are walked
//!   in step, one per lane, so leaves and inner nodes both come in fours.
//!   One walk yields the authentication path, the root and, for XMSS, the
//!   WOTS+ signature, which is a value each chain passes on its way to the top.
//! - **Verification** (`wotsPkFromSig`): the chains left to finish differ in
//!   length, so a lane that is done takes the next chain.
//!
//! What selects a lane or a path here (leaf index, FORS indices, WOTS+ digits)
//! is published by the signature; secrets are only ever hashed.

const std = @import("std");
const params = @import("params.zig");
const address = @import("address.zig");

const Address = address.Address;
const V4 = @Vector(4, u64);
const State4 = [25]V4;

/// SHAKE256 rate in 64-bit words.
const rate_words = 17;
/// The high bit of the rate's last byte: the end of FIPS 202 pad10*1.
const pad_end: u64 = 0x80 << 56;
/// SHAKE's domain bits and the first bit of the padding.
const pad_start: u64 = 0x1f;

inline fn splat(x: u64) V4 {
    return @splat(x);
}

// ── Keccak-f[1600] on four states ──────────────────────────────────────────
// The same permutation as `mlkem`'s `keccak4.zig`, kept private in both.

const round_constants = [24]u64{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};
const rho = [24]u6{ 1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
const pi = [24]u5{ 10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };

inline fn rotl(x: V4, comptime by: u6) V4 {
    const S = @Vector(4, u6);
    const l: S = @splat(by);
    const r: S = @splat(@as(u6, @truncate(@as(u7, 64) - by)));
    return (x << l) | (x >> r);
}

/// Two rounds per iteration, not 24 unrolled: see `mlkem`'s measurement.
fn permute(s: *State4) void {
    var a = s.*;
    var r: usize = 0;
    while (r < 24) : (r += 2) {
        round(&a, round_constants[r]);
        round(&a, round_constants[r + 1]);
    }
    s.* = a;
}

inline fn round(a: *State4, rc: u64) void {
    var bc: [5]V4 = undefined;
    inline for (0..5) |i| bc[i] = a[i] ^ a[i + 5] ^ a[i + 10] ^ a[i + 15] ^ a[i + 20];
    inline for (0..5) |i| {
        const t = bc[(i + 4) % 5] ^ rotl(bc[(i + 1) % 5], 1);
        inline for (0..5) |j| a[i + 5 * j] ^= t;
    }
    var t = a[1];
    inline for (0..24) |i| {
        const j = pi[i];
        const keep = a[j];
        a[j] = rotl(t, rho[i]);
        t = keep;
    }
    inline for (0..5) |j| {
        inline for (0..5) |i| bc[i] = a[5 * j + i];
        inline for (0..5) |i| a[5 * j + i] = bc[i] ^ (~bc[(i + 1) % 5] & bc[(i + 2) % 5]);
    }
    a[0] ^= splat(rc);
}

// ── the scheme's walks ─────────────────────────────────────────────────────

/// The four-way walks of one SHAKE parameter set. `init` fixes PK.seed and
/// the ADRS words every call below shares: layer, tree and key pair.
pub fn Batch(comptime P: params.Params) type {
    comptime std.debug.assert(P.hash == .shake);
    return struct {
        const Self = @This();

        const n = P.n;
        const nw = n / 8;
        const wots_len = P.wotsLen();
        const chain_top: u32 = P.w() - 1;

        pub const Node = [nw]V4;

        seed: [nw]u64,
        layer: u64,
        tree_addr: u64,
        key_pair: u32,

        pub fn init(pk_seed: *const [n]u8, adrs: Address) Self {
            return .{
                .seed = load(pk_seed),
                .layer = std.mem.readInt(u64, adrs.bytes[0..8], .little),
                .tree_addr = std.mem.readInt(u64, adrs.bytes[8..16], .little),
                .key_pair = adrs.getKeyPair(),
            };
        }

        fn load(bytes: *const [n]u8) [nw]u64 {
            var out: [nw]u64 = undefined;
            for (&out, 0..) |*o, i| o.* = std.mem.readInt(u64, bytes[8 * i ..][0..8], .little);
            return out;
        }

        fn same(words: [nw]u64) Node {
            var out: Node = undefined;
            for (&out, words) |*o, x| o.* = splat(x);
            return out;
        }

        fn storeLane(node: *const Node, lane: usize, out: *[n]u8) void {
            for (node, 0..) |v, i| {
                const lanes: [4]u64 = v;
                std.mem.writeInt(u64, out[8 * i ..][0..8], lanes[lane], .little);
            }
        }

        /// Two consecutive big-endian ADRS words of each stream, as the state
        /// word they are absorbed in.
        inline fn pair(first: V4, second: V4) V4 {
            return @byteSwap((first << @splat(32)) | second);
        }

        inline fn typed(t: address.Type, key_pair: V4) V4 {
            return pair(splat(@backingInt(t)), key_pair);
        }

        inline fn start(self: *const Self, type_kp: V4, last: V4) State4 {
            var s: State4 = @splat(@splat(0));
            inline for (0..nw) |i| s[i] = splat(self.seed[i]);
            s[nw] = splat(self.layer);
            s[nw + 1] = splat(self.tree_addr);
            s[nw + 2] = type_kp;
            s[nw + 3] = last;
            return s;
        }

        /// F, PRF (one value) and H (two): PK.seed || ADRS || M fits one block
        /// at every n. `last` is ADRS bytes 24..32.
        inline fn hash(self: *const Self, type_kp: V4, last: V4, m: []const V4, comptime parts: usize) Node {
            const len = nw + 4 + parts * nw;
            comptime std.debug.assert(len < rate_words);
            var s = self.start(type_kp, last);
            inline for (0..parts * nw) |i| s[nw + 4 + i] = m[i];
            s[len] ^= splat(pad_start);
            s[rate_words - 1] ^= splat(pad_end);
            permute(&s);
            return s[0..nw].*;
        }

        /// T_len: any number of values.
        fn hashMany(self: *const Self, type_kp: V4, last: V4, m: []const Node) Node {
            var s = self.start(type_kp, last);
            var at: usize = nw + 4;
            for (m) |node| for (node) |v| {
                s[at] ^= v;
                at += 1;
                if (at == rate_words) {
                    permute(&s);
                    at = 0;
                }
            };
            s[at] ^= splat(pad_start);
            s[rate_words - 1] ^= splat(pad_end);
            permute(&s);
            return s[0..nw].*;
        }

        /// The Merkle tree of height `height` whose leaves are numbered from
        /// `base` (a multiple of its width). Returns the root; `auth` gets the
        /// path of leaf `base + target`. `leaves.at` gives four leaves.
        fn tree(
            self: *const Self,
            comptime height: usize,
            leaves: anytype,
            node_type_kp: V4,
            base: u32,
            target: u32,
            auth: ?*[height * n]u8,
        ) [n]u8 {
            comptime std.debug.assert(height >= 2);
            const top = height - 2; // the four subtrees' height
            const width: u32 = 1 << top;
            const first: V4 = splat(base) + V4{ 0, width, 2 * width, 3 * width };
            const lane: usize = target >> top;
            const inside = target & (width - 1);

            // At most one node waits for its right neighbour on each level.
            var waiting: [top + 1]Node = undefined;
            var node: Node = undefined;
            for (0..width) |i| {
                const s: u32 = @intCast(i);
                node = leaves.at(self, first + splat(s));
                var z: u5 = 0;
                while (z < top) {
                    if (auth) |out| if (s >> z == (inside >> z) ^ 1)
                        storeLane(&node, lane, out[@as(usize, z) * n ..][0..n]);
                    if ((s >> z) & 1 == 0) {
                        waiting[z] = node;
                        break;
                    }
                    const m = waiting[z] ++ node;
                    z += 1;
                    const index = (first + splat(s)) >> @splat(z);
                    node = self.hash(node_type_kp, pair(splat(z), index), &m, 2);
                }
            }

            // The four subtree roots are in the four lanes: pair them up.
            var m: [2 * nw]V4 = undefined;
            if (auth) |out| storeLane(&node, lane ^ 1, out[top * n ..][0..n]);
            for (node, 0..) |v, w| {
                m[w] = @shuffle(u64, v, undefined, [4]i32{ 0, 2, 0, 2 });
                m[nw + w] = @shuffle(u64, v, undefined, [4]i32{ 1, 3, 1, 3 });
            }
            const at_top = splat(base >> (top + 1)) + V4{ 0, 1, 0, 1 };
            node = self.hash(node_type_kp, pair(splat(top + 1), at_top), &m, 2);
            if (auth) |out| storeLane(&node, (lane >> 1) ^ 1, out[(top + 1) * n ..][0..n]);
            for (node, 0..) |v, w| {
                m[w] = @shuffle(u64, v, undefined, [4]i32{ 0, 0, 0, 0 });
                m[nw + w] = @shuffle(u64, v, undefined, [4]i32{ 1, 1, 1, 1 });
            }
            node = self.hash(node_type_kp, pair(splat(height), splat(base >> height)), &m, 2);
            var root: [n]u8 = undefined;
            storeLane(&node, 0, &root);
            return root;
        }

        // ── XMSS ──

        /// Where to leave the WOTS+ signature of leaf `leaf` over `digits`.
        const Wanted = struct {
            leaf: u32,
            digits: *const [wots_len]u32,
            out: *[wots_len * n]u8,
        };

        const WotsLeaves = struct {
            sk_seed: [nw]u64,
            want: ?Wanted,

            /// WOTS+ public keys (Algorithm 6) of four key pairs.
            fn at(l: *const WotsLeaves, self: *const Self, key_pairs: V4) Node {
                const prf_kp = typed(.wots_prf, key_pairs);
                const hash_kp = typed(.wots_hash, key_pairs);
                const sk_seed = same(l.sk_seed);
                const want = l.want;
                const lane: ?usize = if (want) |x| laneOf(key_pairs, x.leaf) else null;
                var tops: [wots_len]Node = undefined;
                for (&tops, 0..) |*chain_out, i| {
                    const chain = splat(i);
                    var x = self.hash(prf_kp, pair(chain, splat(0)), &sk_seed, 1);
                    var j: u32 = 0;
                    if (lane) |in| {
                        const until = want.?.digits[i];
                        while (j < until) : (j += 1) x = self.hash(hash_kp, pair(chain, splat(j)), &x, 1);
                        storeLane(&x, in, want.?.out[i * n ..][0..n]);
                    }
                    while (j < chain_top) : (j += 1) x = self.hash(hash_kp, pair(chain, splat(j)), &x, 1);
                    chain_out.* = x;
                }
                return self.hashMany(typed(.wots_pk, key_pairs), splat(0), &tops);
            }
        };

        fn laneOf(indices: V4, wanted: u32) ?usize {
            const lanes: [4]u64 = indices;
            for (lanes, 0..) |x, i| if (x == wanted) return i;
            return null;
        }

        /// PK.root: the root of the XMSS tree (Algorithm 9 at its full height).
        pub fn xmssRoot(self: *const Self, sk_seed: *const [n]u8) [n]u8 {
            const leaves: WotsLeaves = .{ .sk_seed = load(sk_seed), .want = null };
            return self.tree(P.hp, &leaves, typed(.tree, splat(0)), 0, 0, null);
        }

        /// Algorithm 10, and the root that Algorithm 11 would find from it.
        pub fn xmssSign(
            self: *const Self,
            digits: *const [wots_len]u32,
            sk_seed: *const [n]u8,
            leaf: u32,
            out: *[(wots_len + P.hp) * n]u8,
        ) [n]u8 {
            const leaves: WotsLeaves = .{
                .sk_seed = load(sk_seed),
                .want = .{ .leaf = leaf, .digits = digits, .out = out[0 .. wots_len * n] },
            };
            return self.tree(P.hp, &leaves, typed(.tree, splat(0)), 0, leaf, out[wots_len * n ..]);
        }

        /// The chain ends of Algorithm 8, for T_len.
        pub fn wotsTops(
            self: *const Self,
            sig: *const [wots_len * n]u8,
            digits: *const [wots_len]u32,
            out: *[wots_len * n]u8,
        ) void {
            const hash_kp = typed(.wots_hash, splat(self.key_pair));
            var x: Node = @splat(@splat(0));
            var chain: [4]u32 = @splat(0);
            var pos: [4]u32 = @splat(0);
            var busy: [4]bool = @splat(false);
            var next: u32 = 0;
            while (true) {
                var steps: u32 = chain_top;
                for (0..4) |l| {
                    if (busy[l] and pos[l] == chain_top) {
                        storeLane(&x, l, out[chain[l] * n ..][0..n]);
                        busy[l] = false;
                    }
                    while (!busy[l] and next < wots_len) : (next += 1) {
                        const from = sig[next * n ..][0..n];
                        if (digits[next] == chain_top) {
                            out[next * n ..][0..n].* = from.*;
                            continue;
                        }
                        setLane(&x, l, load(from));
                        chain[l] = next;
                        pos[l] = digits[next];
                        busy[l] = true;
                    }
                    if (busy[l]) steps = @min(steps, chain_top - pos[l]);
                }
                if (std.mem.allEqual(bool, &busy, false)) return;
                const chains: V4 = @as(@Vector(4, u32), chain);
                const from: V4 = @as(@Vector(4, u32), pos);
                for (0..steps) |j| x = self.hash(hash_kp, pair(chains, from + splat(j)), &x, 1);
                for (&pos) |*p| p.* += steps;
            }
        }

        fn setLane(node: *Node, lane: usize, words: [nw]u64) void {
            for (node, words) |*v, x| {
                var lanes: [4]u64 = v.*;
                lanes[lane] = x;
                v.* = lanes;
            }
        }

        // ── FORS ──

        const tree_len = (1 + P.a) * n;

        const ForsLeaves = struct {
            sk_seed: [nw]u64,
            wanted: u32,
            secret: *[n]u8,

            fn at(l: *const ForsLeaves, self: *const Self, indices: V4) Node {
                const kp = splat(self.key_pair);
                const last = pair(splat(0), indices);
                const sk_seed = same(l.sk_seed);
                const sk = self.hash(typed(.fors_prf, kp), last, &sk_seed, 1);
                if (laneOf(indices, l.wanted)) |lane| storeLane(&sk, lane, l.secret);
                return self.hash(typed(.fors_tree, kp), last, &sk, 1);
            }
        };

        /// Algorithm 16; `roots` gets what Algorithm 17 would find.
        pub fn forsSign(
            self: *const Self,
            indices: *const [P.k]u32,
            sk_seed: *const [n]u8,
            out: *[P.k * tree_len]u8,
            roots: *[P.k * n]u8,
        ) void {
            const node_kp = typed(.fors_tree, splat(self.key_pair));
            for (indices, 0..) |index, i| {
                const part = out[i * tree_len ..][0..tree_len];
                const base: u32 = @intCast(i << P.a);
                const leaves: ForsLeaves = .{
                    .sk_seed = load(sk_seed),
                    .wanted = base + index,
                    .secret = part[0..n],
                };
                roots[i * n ..][0..n].* = self.tree(P.a, &leaves, node_kp, base, index, part[n..]);
            }
        }

        /// The k roots of Algorithm 17, four trees at a time.
        pub fn forsRoots(
            self: *const Self,
            sig: *const [P.k * tree_len]u8,
            indices: *const [P.k]u32,
            roots: *[P.k * n]u8,
        ) void {
            const kp = typed(.fors_tree, splat(self.key_pair));
            var i: usize = 0;
            while (i < P.k) : (i += 4) {
                // Past the last tree a lane repeats it.
                var at: [4]usize = undefined;
                var leaf: [4]u64 = undefined;
                for (&at, &leaf, 0..) |*t, *x, l| {
                    t.* = @min(i + l, P.k - 1);
                    x.* = (t.* << P.a) + indices[t.*];
                }
                const leaves: V4 = leaf;
                var node: Node = undefined;
                for (at, 0..) |t, l| setLane(&node, l, load(sig[t * tree_len ..][0..n]));
                node = self.hash(kp, pair(splat(0), leaves), &node, 1);
                for (0..P.a) |j| {
                    var auth: Node = undefined;
                    for (at, 0..) |t, l| setLane(&auth, l, load(sig[t * tree_len + (1 + j) * n ..][0..n]));
                    const level: u6 = @intCast(j);
                    const is_right = (leaves >> @splat(level)) & splat(1) == splat(1);
                    var m: [2 * nw]V4 = undefined;
                    for (node, auth, 0..) |x, y, w| {
                        m[w] = @select(u64, is_right, y, x);
                        m[nw + w] = @select(u64, is_right, x, y);
                    }
                    const up = leaves >> @splat(level + 1);
                    node = self.hash(kp, pair(splat(level + 1), up), &m, 2);
                }
                for (at, 0..) |t, l| storeLane(&node, l, roots[t * n ..][0..n]);
            }
        }
    };
}

// ── tests ──────────────────────────────────────────────────────────────────
// The walks are checked against the one-at-a-time ones in `engine.zig`.

test "permute equals std KeccakF(1600) on four random states" {
    const Std = std.crypto.core.keccak.KeccakF(1600);
    var prng = std.Random.DefaultPrng.init(0x4b3c);
    var s: State4 = undefined;
    var ref: [4]Std = undefined;
    for (&ref, 0..) |*r, l| {
        var bytes: [200]u8 = undefined;
        prng.random().bytes(&bytes);
        r.* = Std.init(bytes);
        for (&s, 0..) |*v, w| {
            var lanes: [4]u64 = v.*;
            lanes[l] = std.mem.readInt(u64, bytes[8 * w ..][0..8], .little);
            v.* = lanes;
        }
    }
    for (0..3) |_| {
        permute(&s);
        for (&ref) |*r| r.permute();
    }
    for (&ref, 0..) |*r, l| for (s, 0..) |v, w| {
        const lanes: [4]u64 = v;
        try std.testing.expectEqual(std.mem.readInt(u64, r.asBytes()[8 * w ..][0..8], .little), lanes[l]);
    };
}
