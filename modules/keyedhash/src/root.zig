// SPDX-License-Identifier: MIT

//! keyedhash — SipHash-1-3 contexts for hash tables whose keys an outside party
//! chooses.
//!
//! `std`'s `HashMap` and `ArrayHashMap` hash with `std.hash.Wyhash`, by default
//! with a fixed seed. Anyone can then compute keys that share one probe chain,
//! and a table of n such keys costs n^2/2 comparisons to fill. A secret seed
//! does not repair this: Wyhash has keys whose 64-bit hashes are equal under
//! EVERY seed (16 octets of which 8 are fixed to a constant of the algorithm
//! make a multiply operand zero, so the other 8 and the seed drop out). SipHash
//! is a keyed pseudorandom function: without the key no such set can be built.
//!
//! ```zig
//! const key: keyedhash.Key = .random(io);
//! var map: keyedhash.StringHashMap(u32) = .empty;
//! defer map.deinit(gpa);
//! try map.putContext(gpa, name, 1, .{ .key = key });
//! _ = map.getContext(name, .{ .key = key });
//! ```
//!
//! A table that stores its context (`std.HashMap(K, V, keyedhash.StringContext,
//! 80).initContext(gpa, .{ .key = key })`) takes it once.
//!
//! A table on a hot path may trade SipHash's standing for speed: `key.aes()`
//! is the same key hashing with AES rounds, the construction of the Rust crate
//! `ahash`, where the processor has AES instructions, and with SipHash where it
//! has none. See `Key.aes` for what each of the two promises.

const std = @import("std");
const builtin = @import("builtin");

pub const meta = .{
    .doc = "Keyed-hash contexts for `HashMap`/`ArrayHashMap` whose keys come from outside: SipHash-1-3, or `ahash`'s AES rounds for a table on a hot path — no seed-independent collisions, unlike a seeded Wyhash",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .util,
    .concurrency = .reentrant,
    .model_after = "Rust std `HashMap` (`RandomState` + SipHash-1-3); CPython's `str` hash; the Rust crate `ahash` 0.8 (its AES hash) for `Key.aes`",
    .deps = .{},
};

/// The hash itself.
pub const Sip = std.crypto.auth.siphash.SipHash64(1, 3);

inline fn sipRound(v: *[4]u64) void {
    v[0] +%= v[1];
    v[1] = std.math.rotl(u64, v[1], @as(u64, 13)) ^ v[0];
    v[0] = std.math.rotl(u64, v[0], @as(u64, 32));
    v[2] +%= v[3];
    v[3] = std.math.rotl(u64, v[3], @as(u64, 16)) ^ v[2];
    v[0] +%= v[3];
    v[3] = std.math.rotl(u64, v[3], @as(u64, 21)) ^ v[0];
    v[2] +%= v[1];
    v[1] = std.math.rotl(u64, v[1], @as(u64, 17)) ^ v[2];
    v[2] = std.math.rotl(u64, v[2], @as(u64, 32));
}

/// SipHash-1-3 of a whole message: `Sip.toInt`'s value without the streaming
/// state, which costs a short key (an address, a name) a third of its time.
/// With a `tag`, of the tag's eight octets (little-endian) and then the message.
inline fn sipOneShot(key: *const [16]u8, tag: ?u64, msg: []const u8) u64 {
    const k0 = std.mem.readInt(u64, key[0..8], .little);
    const k1 = std.mem.readInt(u64, key[8..16], .little);
    var v: [4]u64 = .{ k0 ^ 0x736f6d6570736575, k1 ^ 0x646f72616e646f6d, k0 ^ 0x6c7967656e657261, k1 ^ 0x7465646279746573 };
    if (tag) |t| {
        v[3] ^= t;
        sipRound(&v);
        v[0] ^= t;
    }
    var rest = msg;
    while (rest.len >= 8) : (rest = rest[8..]) {
        const m = std.mem.readInt(u64, rest[0..8], .little);
        v[3] ^= m;
        sipRound(&v);
        v[0] ^= m;
    }
    var last: u64 = @as(u64, @truncate(msg.len +% if (tag == null) @as(usize, 0) else 8)) << 56;
    if (rest.len != 0) {
        const n = rest.len;
        if (msg.len >= 8) {
            // The last 8 octets of the message, the ones already taken shifted out.
            last |= std.mem.readInt(u64, msg[msg.len - 8 ..][0..8], .little) >> @intCast(8 * (8 - n));
        } else if (n >= 4) {
            const lo: u64 = std.mem.readInt(u32, rest[0..4], .little);
            const hi: u64 = std.mem.readInt(u32, rest[n - 4 ..][0..4], .little);
            last |= lo | hi << @intCast(8 * (n - 4));
        } else {
            last |= @as(u64, rest[0]) | @as(u64, rest[n / 2]) << @intCast(8 * (n / 2)) | @as(u64, rest[n - 1]) << @intCast(8 * (n - 1));
        }
    }
    v[3] ^= last;
    sipRound(&v);
    v[0] ^= last;
    v[2] ^= 0xff;
    sipRound(&v);
    sipRound(&v);
    sipRound(&v);
    return v[0] ^ v[1] ^ v[2] ^ v[3];
}

/// Whether `Key.aes` hashes with AES rounds on this target: x86-64 with AES and
/// AVX, AArch64 with the AES extension. Elsewhere it stays on SipHash.
pub const has_aes = std.crypto.core.aes.has_hardware_support;

const AesBlock = std.crypto.core.aes.Block;

/// A 128-bit value of the AES hash as two 64-bit lanes, the low one first.
const Lanes = @Vector(2, u64);

/// One AES encryption round of `value` (SubBytes, ShiftRows, MixColumns), then
/// xor with `xor`: x86 `aesenc`.
inline fn aesenc(value: Lanes, xor: Lanes) Lanes {
    return (AesBlock{ .repr = value }).encrypt(.{ .repr = xor }).repr;
}

/// One AES decryption round of `value`, then xor with `xor`: x86 `aesdec`.
inline fn aesdec(value: Lanes, xor: Lanes) Lanes {
    return (AesBlock{ .repr = value }).decrypt(.{ .repr = xor }).repr;
}

/// Sixteen octets as lanes, little-endian.
inline fn lanes(p: *const [16]u8) Lanes {
    return @bitCast(@as(@Vector(16, u8), p.*));
}

/// Octet i of the result is octet `aes_shuffle[i]` of the operand: ahash's
/// `SHUFFLE_MASK`, the x86 one, used here on every target.
const aes_shuffle: @Vector(16, i32) = .{ 4, 11, 9, 6, 8, 13, 15, 5, 14, 3, 1, 12, 0, 7, 10, 2 };

/// `base` with its octets permuted, plus `add`, lane by lane.
inline fn shuffleAdd(base: Lanes, add: Lanes) Lanes {
    const shuffled: Lanes = @bitCast(@shuffle(u8, @as(@Vector(16, u8), @bitCast(base)), undefined, aes_shuffle));
    return shuffled +% add;
}

/// The state of ahash's AES hasher (`AHasher` of `aes_hash.rs`, ahash 0.8.12).
const AesState = struct {
    enc: Lanes,
    sum: Lanes,
    key: Lanes,

    inline fn in(s: *AesState, v: Lanes) void {
        s.enc = aesdec(s.enc, v);
        s.sum = shuffleAdd(s.sum, v);
    }

    inline fn finish(s: *const AesState) u64 {
        const combined = aesenc(s.sum, s.enc);
        return aesdec(aesdec(combined, s.key), combined)[0];
    }

    /// A message of more than 64 octets: its last 64 start four lanes and two
    /// sums, every 64 from the front go into them, and all six into the state.
    fn long(s: *AesState, msg: []const u8) void {
        const tail = msg[msg.len - 64 ..][0..64];
        var current: [4]Lanes = @splat(s.key);
        current[0] = aesenc(current[0], lanes(tail[0..16]));
        current[1] = aesdec(current[1], lanes(tail[16..32]));
        current[2] = aesenc(current[2], lanes(tail[32..48]));
        current[3] = aesdec(current[3], lanes(tail[48..64]));
        var sum: [2]Lanes = .{ s.key, ~s.key };
        sum[0] +%= lanes(tail[0..16]);
        sum[1] +%= lanes(tail[16..32]);
        sum[0] = shuffleAdd(sum[0], lanes(tail[32..48]));
        sum[1] = shuffleAdd(sum[1], lanes(tail[48..64]));
        var rest = msg;
        while (rest.len > 64) : (rest = rest[64..]) {
            const blocks: [4]Lanes = .{ lanes(rest[0..16]), lanes(rest[16..32]), lanes(rest[32..48]), lanes(rest[48..64]) };
            for (&current, blocks) |*c, b| c.* = aesdec(c.*, b);
            sum[0] = shuffleAdd(sum[0], blocks[0]);
            sum[1] = shuffleAdd(sum[1], blocks[1]);
            sum[0] = shuffleAdd(sum[0], blocks[2]);
            sum[1] = shuffleAdd(sum[1], blocks[3]);
        }
        for (current) |c| s.in(c);
        for (sum) |x| s.in(x);
    }
};

/// ahash's AES hash of a whole message under the 32 octets `k1`, `k2`: what its
/// `Hasher::write` and `finish` give for the key words read from them
/// little-endian. With a `tag`, `write_u64(tag)` comes first. The length goes
/// into the state before the octets, so a message and its prefix differ; up to
/// 64 octets the message is read as overlapping words from both ends.
inline fn aesOneShot(k1: *const [16]u8, k2: *const [16]u8, tag: ?u64, msg: []const u8) u64 {
    var s: AesState = .{ .enc = lanes(k1), .sum = lanes(k2), .key = lanes(k1) ^ lanes(k2) };
    if (tag) |t| s.in(.{ t, 0 });
    const n = msg.len;
    s.enc +%= Lanes{ n, 0 };
    if (n <= 8) {
        s.in(if (n >= 4)
            .{ std.mem.readInt(u32, msg[0..4], .little), std.mem.readInt(u32, msg[n - 4 ..][0..4], .little) }
        else if (n >= 2)
            .{ std.mem.readInt(u16, msg[0..2], .little), msg[n - 1] }
        else if (n == 1)
            .{ msg[0], msg[0] }
        else
            .{ 0, 0 });
    } else if (n <= 16) {
        s.in(.{ std.mem.readInt(u64, msg[0..8], .little), std.mem.readInt(u64, msg[n - 8 ..][0..8], .little) });
    } else if (n <= 32) {
        s.in(lanes(msg[0..16]));
        s.in(lanes(msg[n - 16 ..][0..16]));
    } else if (n <= 64) {
        s.in(lanes(msg[0..16]));
        s.in(lanes(msg[16..32]));
        s.in(lanes(msg[n - 32 ..][0..16]));
        s.in(lanes(msg[n - 16 ..][0..16]));
    } else {
        s.long(msg);
    }
    return s.finish();
}

/// Calls of `Key.local` so far.
var local_calls: std.atomic.Value(usize) = .init(0);

/// The two secret words `Key.local` hands out keys from, as sixteen octets in
/// four 32-bit atomics (not every 32-bit target has 64-bit ones), and whether
/// they are there.
var local_words: [4]std.atomic.Value(u32) = @splat(.init(0));
var local_ready: std.atomic.Value(bool) = .init(false);

/// The secret a table is hashed under. One key per table, or per object that
/// owns tables; it need not outlive them and is never written anywhere.
pub const Key = struct {
    /// The SipHash key. Under `.aes`, the first half of the AES hash's key.
    bytes: [Sip.key_length]u8,
    /// Under `.aes`, the second half of the key; unused otherwise.
    more: [16]u8 = @splat(0),
    /// Which hash `hash` and `hashTagged` compute. Set by `aes`, not by hand.
    kind: Kind = .siphash13,

    pub const Kind = enum(u8) {
        /// SipHash-1-3: a pseudorandom function, the hash of Rust's and
        /// CPython's tables. The default.
        siphash13,
        /// AES rounds as the Rust crate `ahash` runs them; see `aes`.
        aes,
    };

    /// A key from `io`. Use this wherever an `Io` is at hand. `io.random`, not
    /// `randomSecure`: the key guards processing time, not data.
    pub fn random(io: std.Io) Key {
        var k: Key = .{ .bytes = undefined };
        io.random(&k.bytes);
        return k;
    }

    /// A key for code without an `Io`. Every call returns a different one. No
    /// system call, no `Io`, no lock.
    ///
    /// The construction of Rust's `RandomState`: two secret words k0 and k1,
    /// derived once per process, and the key (k0 +% n, k1), where n counts the
    /// calls. Rust's std documents that as enough for SipHash as a table hash:
    /// it is there to keep colliding keys from being computed in advance, not
    /// to authenticate anything. So two keys of one process differ in the first
    /// word by a known amount, and a party who learns one key knows the others.
    ///
    /// Linux: the words are SipHash outputs under the 16 random octets the
    /// kernel gives every process (`AT_RANDOM`). The octets are neither
    /// returned nor stored. Holds without ASLR; not against a party who can
    /// read this process's memory (which holds the octets and the words).
    /// `AT_RANDOM` also seeds the C library's stack guard, which is why it is
    /// only ever used as a hash key.
    ///
    /// Elsewhere, and on a Linux that gives no `AT_RANDOM`: the words come from
    /// the address of a stack variable and of a static. Only as unpredictable
    /// as address space layout randomisation makes it: enough against input
    /// prepared in advance, no protection against a party who can learn this
    /// process's addresses, and none at all without ASLR.
    ///
    /// Where an `Io` is at hand, `random` is the first choice.
    pub fn local() Key {
        if (!local_ready.load(.acquire)) seed(kernelRandom());
        var secret: [16]u8 = undefined;
        for (&local_words, 0..) |*w, i| std.mem.writeInt(u32, secret[4 * i ..][0..4], w.load(.monotonic), .little);
        return nth(&secret, local_calls.fetchAdd(1, .monotonic));
    }

    /// Derives the words and publishes them. Threads racing here each store a
    /// derivation: the same one from the kernel's octets; from addresses, where
    /// a thread's stack is its own, any mix of them is as unpredictable.
    fn seed(octets: ?*const [16]u8) void {
        var here: u8 = 0;
        std.mem.doNotOptimizeAway(&here);
        const fallback = addressOctets(@intFromPtr(&here), @intFromPtr(&local_calls));
        const secret = derive(octets orelse &fallback);
        for (&local_words, 0..) |*w, i| w.store(std.mem.readInt(u32, secret[4 * i ..][0..4], .little), .monotonic);
        local_ready.store(true, .release);
    }

    /// The octets `AT_RANDOM` points at, null where there are none to be had.
    fn kernelRandom() ?*const [16]u8 {
        if (builtin.os.tag != .linux) return null;
        // Under libc it is libc's `getauxval` that answers: std's own reads a
        // vector that only Zig's entry point fills, and returns 0 otherwise.
        const at: usize = if (builtin.link_libc)
            @intCast(std.c.getauxval(std.elf.AT.RANDOM))
        else
            std.os.linux.getauxval(std.elf.AT.RANDOM);
        return if (at == 0) null else @ptrFromInt(at);
    }

    /// What stands in for the kernel's octets where there are none.
    fn addressOctets(stack: u64, static: u64) [16]u8 {
        var out: [16]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], stack, .little);
        std.mem.writeInt(u64, out[8..16], static, .little);
        return out;
    }

    /// k0 and k1: SipHash under `octets` of one domain octet, 0 and 1.
    fn derive(octets: *const [16]u8) [16]u8 {
        const under: Key = .{ .bytes = octets.* };
        var out: [16]u8 = undefined;
        std.mem.writeInt(u64, out[0..8], under.hash(&.{0}), .little);
        std.mem.writeInt(u64, out[8..16], under.hash(&.{1}), .little);
        return out;
    }

    /// The key of call `call`: (k0 +% call, k1).
    fn nth(secret: *const [16]u8, call: u64) Key {
        var k: Key = .{ .bytes = secret.* };
        std.mem.writeInt(u64, k.bytes[0..8], std.mem.readInt(u64, secret[0..8], .little) +% call, .little);
        return k;
    }

    /// This key for a table on a hot path: where the processor has AES
    /// instructions (`has_aes`), a key that hashes with AES rounds, under
    /// which a lookup of a short key costs about half of what it does under
    /// SipHash (figures in the README); elsewhere the key itself, so the
    /// table stays on SipHash. A given key always gives the same one.
    ///
    /// The hash is the AES hash of the Rust crate `ahash` (0.8.12, as on
    /// x86-64), checked against the crate. Its 32 key octets are SipHash
    /// outputs under this key (of the octets 2, 3, 4 and 5).
    ///
    /// What is given up: SipHash is a pseudorandom function that has stood
    /// public analysis since 2012. This hash is keyed and its authors design it
    /// against chosen-collision input and promise to repair a flaw found, but
    /// they call it not cryptographically secure, and there is no proof and no
    /// published analysis behind it. Take it where a lookup is the hot path
    /// and a table that degrades costs time, not correctness; stay on the
    /// default where the bound has to hold.
    pub fn aes(key: Key) Key {
        if (!has_aes or key.kind == .aes) return key;
        const under: Key = .{ .bytes = key.bytes };
        var out: Key = .{ .bytes = undefined, .more = undefined, .kind = .aes };
        std.mem.writeInt(u64, out.bytes[0..8], under.hash(&.{2}), .little);
        std.mem.writeInt(u64, out.bytes[8..16], under.hash(&.{3}), .little);
        std.mem.writeInt(u64, out.more[0..8], under.hash(&.{4}), .little);
        std.mem.writeInt(u64, out.more[8..16], under.hash(&.{5}), .little);
        return out;
    }

    /// The hash of `bytes` under this key.
    pub fn hash(key: *const Key, bytes: []const u8) u64 {
        if (has_aes) {
            if (key.kind == .aes) return aesOneShot(&key.bytes, &key.more, null, bytes);
        }
        return sipOneShot(&key.bytes, null, bytes);
    }

    /// The hash of `tag` (eight octets, little-endian) followed by `bytes`, for
    /// a key that is a name inside a numbered group: what `hasher` gives for
    /// the two parts, in one pass. Under an `aes` key: the tag as one word,
    /// then the message.
    pub fn hashTagged(key: *const Key, tag: u64, bytes: []const u8) u64 {
        if (has_aes) {
            if (key.kind == .aes) return aesOneShot(&key.bytes, &key.more, tag, bytes);
        }
        return sipOneShot(&key.bytes, tag, bytes);
    }

    /// A streaming state under this key, for a context over a key of several
    /// parts: `update` each, then `finalInt`. Delimit parts of variable length.
    /// Always SipHash, under the key's first sixteen octets: for an `aes` key
    /// it does not agree with `hash`.
    pub fn hasher(key: *const Key) Sip {
        return Sip.init(&key.bytes);
    }
};

/// Key comparisons made through the contexts of this module on this thread,
/// counted in test builds only (`builtin.is_test`), 0 otherwise. A test of a
/// table's owner bounds it to show that no input makes its probe chains long.
pub threadlocal var test_compares: usize = 0;

/// Adds one to `test_compares`; for a context of the caller's own.
pub inline fn countCompare() void {
    if (builtin.is_test) test_compares += 1;
}

/// Context of `HashMap([]const u8, …)`.
pub const StringContext = struct {
    key: Key,

    pub fn hash(self: StringContext, s: []const u8) u64 {
        return self.key.hash(s);
    }

    pub fn eql(_: StringContext, a: []const u8, b: []const u8) bool {
        countCompare();
        return std.mem.eql(u8, a, b);
    }
};

/// Context of `ArrayHashMap([]const u8, …)`, with `store_hash = true`.
pub const StringArrayContext = struct {
    key: Key,

    pub fn hash(self: StringArrayContext, s: []const u8) u32 {
        return @truncate(self.key.hash(s));
    }

    pub fn eql(_: StringArrayContext, a: []const u8, b: []const u8, _: usize) bool {
        countCompare();
        return std.mem.eql(u8, a, b);
    }
};

fn requireBytes(comptime K: type) void {
    if (!std.meta.hasUniqueRepresentation(K)) {
        @compileError("keyedhash hashes a key's octets, and " ++ @typeName(K) ++
            " has padding or pointers: write a context that feeds its parts to Key.hasher");
    }
}

/// Context of `HashMap(K, …)` for integers, arrays of them and structs without
/// padding.
pub fn AutoContext(comptime K: type) type {
    requireBytes(K);
    return struct {
        key: Key,

        pub fn hash(self: @This(), k: K) u64 {
            return self.key.hash(std.mem.asBytes(&k));
        }

        pub fn eql(_: @This(), a: K, b: K) bool {
            countCompare();
            return std.meta.eql(a, b);
        }
    };
}

/// `AutoContext` for `ArrayHashMap(K, …)`.
pub fn AutoArrayContext(comptime K: type) type {
    requireBytes(K);
    return struct {
        key: Key,

        pub fn hash(self: @This(), k: K) u32 {
            return @truncate(self.key.hash(std.mem.asBytes(&k)));
        }

        pub fn eql(_: @This(), a: K, b: K, _: usize) bool {
            countCompare();
            return std.meta.eql(a, b);
        }
    };
}

/// Unmanaged map over string keys; every call takes the context
/// (`putContext`, `getContext`, `getOrPutContext`, …).
pub fn StringHashMap(comptime V: type) type {
    return std.HashMapUnmanaged([]const u8, V, StringContext, std.hash_map.default_max_load_percentage);
}

/// An unmanaged string map that carries its own key, with the method names of
/// `std.StringHashMapUnmanaged`, so that replacing one changes its declaration
/// only. The key is drawn by `Key.local` at the first
/// insertion, or given with `initKey`; it moves with the map.
pub fn StringMap(comptime V: type) type {
    return KeyedMap([]const u8, V, StringContext);
}

/// `StringMap` for integers and padding-free structs and arrays, with the
/// method names of `std.AutoHashMapUnmanaged`.
pub fn AutoMap(comptime K: type, comptime V: type) type {
    return KeyedMap(K, V, AutoContext(K));
}

fn KeyedMap(comptime K: type, comptime V: type, comptime Context: type) type {
    return struct {
        const Self = @This();
        pub const Map = std.HashMapUnmanaged(K, V, Context, std.hash_map.default_max_load_percentage);

        map: Map = .empty,
        key: Key = .{ .bytes = @splat(0) },
        /// Whether `key` is drawn; until then the map is empty.
        keyed: bool = false,

        pub const empty: Self = .{};

        /// An empty map under `key`.
        pub fn initKey(key: Key) Self {
            return .{ .key = key, .keyed = true };
        }

        fn ctx(self: Self) Context {
            return .{ .key = self.key };
        }

        /// `ctx` for an insertion: draws the key first.
        fn draw(self: *Self) Context {
            if (!self.keyed) {
                self.key = .local();
                self.keyed = true;
            }
            return self.ctx();
        }

        pub fn deinit(self: *Self, gpa: std.mem.Allocator) void {
            self.map.deinit(gpa);
        }

        pub fn count(self: Self) Map.Size {
            return self.map.count();
        }

        pub fn capacity(self: Self) Map.Size {
            return self.map.capacity();
        }

        pub fn get(self: Self, text: K) ?V {
            return self.map.getContext(text, self.ctx());
        }

        pub fn getPtr(self: Self, text: K) ?*V {
            return self.map.getPtrContext(text, self.ctx());
        }

        pub fn getEntry(self: Self, text: K) ?Map.Entry {
            return self.map.getEntryContext(text, self.ctx());
        }

        pub fn contains(self: Self, text: K) bool {
            return self.map.containsContext(text, self.ctx());
        }

        pub fn put(self: *Self, gpa: std.mem.Allocator, text: K, v: V) std.mem.Allocator.Error!void {
            const c = self.draw();
            return self.map.putContext(gpa, text, v, c);
        }

        pub fn getOrPut(self: *Self, gpa: std.mem.Allocator, text: K) std.mem.Allocator.Error!Map.GetOrPutResult {
            const c = self.draw();
            return self.map.getOrPutContext(gpa, text, c);
        }

        pub fn getOrPutValue(self: *Self, gpa: std.mem.Allocator, text: K, v: V) std.mem.Allocator.Error!Map.Entry {
            // std's `getOrPutValueContext` does not compile for a context that
            // holds data.
            const gop = try self.getOrPut(gpa, text);
            if (!gop.found_existing) gop.value_ptr.* = v;
            return .{ .key_ptr = gop.key_ptr, .value_ptr = gop.value_ptr };
        }

        pub fn getOrPutAssumeCapacity(self: *Self, text: K) Map.GetOrPutResult {
            const c = self.draw();
            return self.map.getOrPutAssumeCapacityContext(text, c);
        }

        pub fn putAssumeCapacity(self: *Self, text: K, v: V) void {
            const c = self.draw();
            self.map.putAssumeCapacityContext(text, v, c);
        }

        pub fn ensureTotalCapacity(self: *Self, gpa: std.mem.Allocator, n: Map.Size) std.mem.Allocator.Error!void {
            const c = self.draw();
            return self.map.ensureTotalCapacityContext(gpa, n, c);
        }

        pub fn ensureUnusedCapacity(self: *Self, gpa: std.mem.Allocator, n: Map.Size) std.mem.Allocator.Error!void {
            const c = self.draw();
            return self.map.ensureUnusedCapacityContext(gpa, n, c);
        }

        pub fn remove(self: *Self, text: K) bool {
            return self.map.removeContext(text, self.ctx());
        }

        pub fn fetchRemove(self: *Self, text: K) ?Map.KV {
            return self.map.fetchRemoveContext(text, self.ctx());
        }

        pub fn clearRetainingCapacity(self: *Self) void {
            self.map.clearRetainingCapacity();
        }

        pub fn iterator(self: *const Self) Map.Iterator {
            return self.map.iterator();
        }

        pub fn keyIterator(self: Self) Map.KeyIterator {
            return self.map.keyIterator();
        }

        pub fn valueIterator(self: Self) Map.ValueIterator {
            return self.map.valueIterator();
        }
    };
}

/// `StringMap` for an insertion-ordered map, with the method names of
/// `std.StringArrayHashMapUnmanaged`.
pub fn StringArrayMap(comptime V: type) type {
    return struct {
        const Self = @This();
        pub const Map = StringArrayHashMap(V);

        map: Map = .empty,
        key: Key = .{ .bytes = @splat(0) },
        /// Whether `key` is drawn; until then the map is empty.
        keyed: bool = false,

        pub const empty: Self = .{};

        pub fn initKey(key: Key) Self {
            return .{ .key = key, .keyed = true };
        }

        fn ctx(self: Self) StringArrayContext {
            return .{ .key = self.key };
        }

        fn draw(self: *Self) StringArrayContext {
            if (!self.keyed) {
                self.key = .local();
                self.keyed = true;
            }
            return self.ctx();
        }

        pub fn deinit(self: *Self, gpa: std.mem.Allocator) void {
            self.map.deinit(gpa);
        }

        pub fn count(self: Self) usize {
            return self.map.count();
        }

        /// The keys in insertion order (a removal moves entries as std's does).
        pub fn keys(self: Self) [][]const u8 {
            return self.map.keys();
        }

        pub fn values(self: Self) []V {
            return self.map.values();
        }

        pub fn get(self: Self, text: []const u8) ?V {
            return self.map.getContext(text, self.ctx());
        }

        pub fn getPtr(self: Self, text: []const u8) ?*V {
            return self.map.getPtrContext(text, self.ctx());
        }

        pub fn getIndex(self: Self, text: []const u8) ?usize {
            return self.map.getIndexContext(text, self.ctx());
        }

        pub fn contains(self: Self, text: []const u8) bool {
            return self.map.containsContext(text, self.ctx());
        }

        pub fn put(self: *Self, gpa: std.mem.Allocator, text: []const u8, v: V) std.mem.Allocator.Error!void {
            const c = self.draw();
            return self.map.putContext(gpa, text, v, c);
        }

        pub fn getOrPut(self: *Self, gpa: std.mem.Allocator, text: []const u8) std.mem.Allocator.Error!Map.GetOrPutResult {
            const c = self.draw();
            return self.map.getOrPutContext(gpa, text, c);
        }

        pub fn getOrPutAssumeCapacity(self: *Self, text: []const u8) Map.GetOrPutResult {
            const c = self.draw();
            return self.map.getOrPutAssumeCapacityContext(text, c);
        }

        pub fn putAssumeCapacityNoClobber(self: *Self, text: []const u8, v: V) void {
            const c = self.draw();
            self.map.putAssumeCapacityNoClobberContext(text, v, c);
        }

        pub fn ensureUnusedCapacity(self: *Self, gpa: std.mem.Allocator, n: usize) std.mem.Allocator.Error!void {
            const c = self.draw();
            return self.map.ensureUnusedCapacityContext(gpa, n, c);
        }

        pub fn swapRemoveAt(self: *Self, index: usize) void {
            self.map.swapRemoveAtContext(index, self.ctx());
        }

        pub fn swapRemove(self: *Self, text: []const u8) bool {
            return self.map.swapRemoveContext(text, self.ctx());
        }

        pub fn fetchSwapRemove(self: *Self, text: []const u8) ?Map.KV {
            return self.map.fetchSwapRemoveContext(text, self.ctx());
        }

        pub fn fetchOrderedRemove(self: *Self, text: []const u8) ?Map.KV {
            return self.map.fetchOrderedRemoveContext(text, self.ctx());
        }

        pub fn clearRetainingCapacity(self: *Self) void {
            self.map.clearRetainingCapacity();
        }
    };
}

/// Unmanaged map over integer-like keys.
pub fn AutoHashMap(comptime K: type, comptime V: type) type {
    return std.HashMapUnmanaged(K, V, AutoContext(K), std.hash_map.default_max_load_percentage);
}

/// Unmanaged insertion-ordered map over string keys.
pub fn StringArrayHashMap(comptime V: type) type {
    return std.array_hash_map.Custom([]const u8, V, StringArrayContext, true);
}

/// Unmanaged insertion-ordered map over integer-like keys.
pub fn AutoArrayHashMap(comptime K: type, comptime V: type) type {
    return std.array_hash_map.Custom(K, V, AutoArrayContext(K), true);
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

const Vector = struct { key: [16]u8, len: usize, hash: u64 };

/// SipHash-1-3 of the octets 0, 1, …, len-1, from CPython (tools/gen_kat.py).
const vectors = [_]Vector{
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 1, .hash = 0x68a914128e01e473 },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 7, .hash = 0x2f098ab0c751325a },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 8, .hash = 0xead411e67ebe2eea },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 9, .hash = 0x75927f9d95124362 },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 15, .hash = 0xf30eb725bb91c9ea },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 16, .hash = 0x8972188433a5c5b7 },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 17, .hash = 0x4883c49a2c009c1d },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 31, .hash = 0x169739443111d49b },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 32, .hash = 0x31ef8061c910629b },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 33, .hash = 0x7fb71d24dfa4c9f6 },
    .{ .key = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".*, .len = 64, .hash = 0x75e05fd5bbc870c6 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 1, .hash = 0xce880c366bcf3489 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 7, .hash = 0xce280fabc397fbda },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 8, .hash = 0x60866c3c108c6afb },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 9, .hash = 0x68814005f7469e03 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 15, .hash = 0x94ace24d68c18cf8 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 16, .hash = 0x339176f3ac59ce05 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 17, .hash = 0xed2706b414c296f1 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 31, .hash = 0x06f3af51bda71c61 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 32, .hash = 0x26f2ecd47de50371 },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 33, .hash = 0x0c2f62fe705a39bc },
    .{ .key = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".*, .len = 64, .hash = 0x91639ef7de8d52cb },
};

test "SipHash-1-3 agrees with CPython" {
    var msg: [64]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @intCast(i);
    for (vectors) |v| {
        const key: Key = .{ .bytes = v.key };
        try testing.expectEqual(v.hash, key.hash(msg[0..v.len]));
        var h = key.hasher();
        h.update(msg[0 .. v.len / 2]);
        h.update(msg[v.len / 2 .. v.len]);
        try testing.expectEqual(v.hash, h.finalInt());
    }
}

const ahash_vectors = @import("ahash_vectors.zig");

/// The key the vectors of `ahash_vectors.zig` were made under: octets 0 to 31.
fn ahashVectorKey() Key {
    var key: Key = .{ .bytes = undefined, .more = undefined, .kind = .aes };
    for (&key.bytes, 0..) |*b, i| b.* = @intCast(i);
    for (&key.more, 16..) |*b, i| b.* = @intCast(i);
    return key;
}

test "the AES hash agrees with the crate ahash at every length class, plain and tagged" {
    if (!has_aes) return error.SkipZigTest;
    const key = ahashVectorKey();
    var msg: [300]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @truncate(i * 7 + 3);
    var seen_long: usize = 0;
    for (ahash_vectors.vectors) |v| {
        try testing.expectEqual(v.hash, key.hash(msg[0..v.len]));
        try testing.expectEqual(v.tagged, key.hashTagged(ahash_vectors.tag, msg[0..v.len]));
        if (v.len > 192) seen_long += 1;
    }
    // Every length to 80, and messages that take the 64-octet loop 1 to 5 times.
    try testing.expect(ahash_vectors.vectors.len >= 89 and seen_long >= 3);
}

test "the AES hash: every octet of a message and every octet of the key reaches it" {
    if (!has_aes) return error.SkipZigTest;
    const key = ahashVectorKey();
    var msg: [200]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = @truncate(i * 7 + 3);
    for (0..msg.len + 1) |len| {
        const base = key.hash(msg[0..len]);
        for (0..len) |i| {
            msg[i] ^= 0x10;
            try testing.expect(key.hash(msg[0..len]) != base);
            msg[i] ^= 0x10;
        }
        if (len != 0) try testing.expect(key.hash(msg[0 .. len - 1]) != base);
    }
    for ([_]usize{ 0, 5, 12, 20, 40, 100 }) |len| {
        const base = key.hash(msg[0..len]);
        for (0..32) |i| {
            var other = key;
            (if (i < 16) &other.bytes[i] else &other.more[i - 16]).* ^= 1;
            try testing.expect(other.hash(msg[0..len]) != base);
            try testing.expect(other.hashTagged(7, msg[0..len]) != key.hashTagged(7, msg[0..len]));
        }
        try testing.expect(key.hashTagged(7, msg[0..len]) != key.hashTagged(8, msg[0..len]));
        try testing.expect(key.hashTagged(0, msg[0..len]) != base);
    }
}

test "Key.aes: SipHash of 2 to 5 under the key where there is AES, the key itself where not" {
    const plain: Key = .{ .bytes = "\xaf\x90\xcd\x68\xd3\x4f\x50\xdc\xc1\xe9\x99\xfe\x9f\xbb\x20\xb9".* };
    const fast = plain.aes();
    if (!has_aes) {
        try testing.expectEqual(plain, fast);
        try testing.expectEqual(plain.hash("name"), fast.hash("name"));
        return;
    }
    try testing.expectEqual(Key.Kind.aes, fast.kind);
    // From CPython 3 under PYTHONHASHSEED=42, whose hash secret the key above
    // is: `hash(bytes([b]))` for b = 2, 3, 4, 5.
    const words = [4]u64{ 0x018fddab94c9edc7, 0xa2e9c2254e5dc5e3, 0x0409f8d66596b944, 0x92744a63d4c6fe7e };
    for (words, 0..) |w, i| {
        const half = if (i < 2) &fast.bytes else &fast.more;
        try testing.expectEqual(w, std.mem.readInt(u64, half[8 * (i % 2) ..][0..8], .little));
    }
    try testing.expectEqual(fast, fast.aes());
    try testing.expectEqual(fast, plain.aes());
    try testing.expect(fast.hash("name") != plain.hash("name"));
    try testing.expect(fast.hashTagged(1, "name") != plain.hashTagged(1, "name"));
    // The stream stays SipHash, under the first sixteen octets.
    var h = fast.hasher();
    h.update("name");
    try testing.expectEqual((Key{ .bytes = fast.bytes }).hash("name"), h.finalInt());
    // Two tables of one process: unrelated keys, not ones a known amount apart.
    const a = Key.local().aes();
    const b = Key.local().aes();
    try testing.expect(!std.mem.eql(u8, a.bytes[8..], b.bytes[8..]));
    try testing.expect(!std.mem.eql(u8, &a.more, &b.more));
}

/// 16-octet strings that `std.hash.Wyhash` maps to one value under any seed:
/// octets 0..4 and 8..12 are the halves of the constant that the first round
/// xors them with.
fn wyhashColliding(i: u32) [16]u8 {
    const secret1: u64 = 0xe7037ed1a0b428db;
    var k: [16]u8 = undefined;
    std.mem.writeInt(u32, k[0..4], @intCast(secret1 >> 32), .little);
    std.mem.writeInt(u32, k[8..12], @truncate(secret1), .little);
    std.mem.writeInt(u32, k[4..8], i, .little);
    std.mem.writeInt(u32, k[12..16], i *% 7, .little);
    return k;
}

test "keys a seeded Wyhash cannot tell apart stay apart, and fill a table cheaply" {
    const gpa = testing.allocator;
    const n = 1000;
    const keys = try gpa.alloc([16]u8, n);
    defer gpa.free(keys);
    for (keys, 0..) |*k, i| k.* = wyhashColliding(@intCast(i));
    for ([_]u64{ 0, 1, 0x1234567890abcdef }) |seed| {
        for (keys) |*k| try testing.expectEqual(std.hash.Wyhash.hash(seed, &keys[0]), std.hash.Wyhash.hash(seed, k));
    }

    // Under SipHash, and under the AES hash where the target has it.
    for ([_]Key{ .local(), Key.local().aes() }) |table_key| {
        const ctx: StringContext = .{ .key = table_key };
        var map: StringHashMap(u32) = .empty;
        defer map.deinit(gpa);
        var hashes: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer hashes.deinit(gpa);
        test_compares = 0;
        for (keys, 0..) |*k, i| {
            try map.putContext(gpa, k, @intCast(i), ctx);
            try hashes.put(gpa, ctx.hash(k), {});
        }
        try testing.expectEqual(@as(u32, n), hashes.count());
        for (keys, 0..) |*k, i| try testing.expectEqual(@as(?u32, @intCast(i)), map.getContext(k, ctx));
        // One comparison per successful lookup, and the rare 7-bit fingerprint
        // coincidence; a single chain would need about n^2 / 2.
        try testing.expect(test_compares >= n and test_compares < 2 * n);
    }
}

test "two keys order the same entries differently" {
    const gpa = testing.allocator;
    var order: [2][64]u8 = undefined;
    for (&order, 1..) |*o, seed| {
        const key: Key = .{ .bytes = @splat(@intCast(seed)) };
        var map: AutoHashMap(u8, void) = .empty;
        defer map.deinit(gpa);
        for (0..64) |i| try map.putContext(gpa, @intCast(i), {}, .{ .key = key });
        var it = map.keyIterator();
        var n: usize = 0;
        while (it.next()) |k| : (n += 1) o[n] = k.*;
        try testing.expectEqual(@as(usize, 64), n);
    }
    try testing.expect(!std.mem.eql(u8, &order[0], &order[1]));
}

test "the array-map contexts find what they stored, in insertion order" {
    const gpa = testing.allocator;
    const key: Key = .random(testing.io);
    var strings: StringArrayHashMap(u8) = .empty;
    defer strings.deinit(gpa);
    try strings.putContext(gpa, "b", 1, .{ .key = key });
    try strings.putContext(gpa, "a", 2, .{ .key = key });
    try testing.expectEqual(@as(?usize, 1), strings.getIndexContext("a", .{ .key = key }));
    try testing.expectEqual(@as(?usize, null), strings.getIndexContext("c", .{ .key = key }));

    var ints: AutoArrayHashMap([2]u16, u8) = .empty;
    defer ints.deinit(gpa);
    try ints.putContext(gpa, .{ 1, 2 }, 9, .{ .key = key });
    try testing.expectEqual(@as(?u8, 9), ints.getContext(.{ 1, 2 }, .{ .key = key }));
    try testing.expectEqual(@as(?u8, null), ints.getContext(.{ 2, 1 }, .{ .key = key }));
}

test "Key.random and Key.local differ from call to call" {
    const a: Key = .random(testing.io);
    const b: Key = .random(testing.io);
    try testing.expect(!std.mem.eql(u8, &a.bytes, &b.bytes));
    const c: Key = .local();
    const d: Key = .local();
    try testing.expect(!std.mem.eql(u8, &c.bytes, &d.bytes));
}

test "Key.local: the words are SipHash of 0 and 1 under the octets, checked against CPython" {
    // Octets and words from CPython 3 (`sys.hash_info.algorithm == "siphash13"`):
    // the octets are its hash secret under PYTHONHASHSEED=42, the words are
    // `hash(b"\x00")` and `hash(b"\x01")` under that seed.
    const octets = [16]u8{ 0xaf, 0x90, 0xcd, 0x68, 0xd3, 0x4f, 0x50, 0xdc, 0xc1, 0xe9, 0x99, 0xfe, 0x9f, 0xbb, 0x20, 0xb9 };
    const words = Key.derive(&octets);
    try testing.expectEqual(@as(u64, 0xce880c366bcf3489), std.mem.readInt(u64, words[0..8], .little));
    try testing.expectEqual(@as(u64, 0x89404b342d44cd29), std.mem.readInt(u64, words[8..16], .little));
    try testing.expect(!std.mem.eql(u8, words[0..8], octets[0..8]));
    try testing.expect(!std.mem.eql(u8, words[8..16], octets[8..16]));
}

test "Key.local: a call adds its number to the first word and nothing else" {
    var secret: [16]u8 = @splat(0xff);
    secret[8] = 7;
    const a = Key.nth(&secret, 0);
    try testing.expectEqualSlices(u8, &secret, &a.bytes);
    const b = Key.nth(&secret, 3);
    try testing.expectEqual(@as(u64, 2), std.mem.readInt(u64, b.bytes[0..8], .little)); // wraps
    try testing.expectEqualSlices(u8, secret[8..16], b.bytes[8..16]);
}

fn drawKeys(out: []Key) void {
    for (out) |*k| k.* = .local();
}

test "Key.local: keys differ over calls and threads" {
    var keys: [4][256]Key = undefined;
    if (builtin.single_threaded) {
        for (&keys) |*k| drawKeys(k);
    } else {
        var threads: [4]std.Thread = undefined;
        for (&threads, &keys) |*t, *k| t.* = try std.Thread.spawn(.{}, drawKeys, .{k});
        for (threads) |t| t.join();
    }
    var seen: std.AutoHashMapUnmanaged([16]u8, void) = .empty;
    defer seen.deinit(testing.allocator);
    for (keys) |row| for (row) |k| try seen.put(testing.allocator, k.bytes, {});
    try testing.expectEqual(@as(u32, 4 * 256), seen.count());
}

test "Key.local: the words come from the kernel's octets, or from the addresses where there are none" {
    // Leave the process with what `local` itself would have stored.
    defer Key.seed(Key.kernelRandom());
    const octets: [16]u8 = "0123456789abcdef".*;
    Key.seed(&octets);
    const want = Key.derive(&octets);
    try testing.expectEqualSlices(u8, want[8..16], Key.local().bytes[8..16]);

    Key.seed(null);
    const fallback = Key.local();
    const next = Key.local();
    try testing.expect(!std.mem.eql(u8, &fallback.bytes, &next.bytes));
    try testing.expectEqualSlices(u8, fallback.bytes[8..16], next.bytes[8..16]);
    try testing.expect(!std.mem.eql(u8, fallback.bytes[8..16], want[8..16]));
    // Either address shows in the words.
    const none = Key.derive(&Key.addressOctets(0, 0));
    try testing.expect(!std.mem.eql(u8, &none, &Key.derive(&Key.addressOctets(8, 0))));
    try testing.expect(!std.mem.eql(u8, &none, &Key.derive(&Key.addressOctets(0, 8))));

    // On Linux the octets are found, with libc and without, and are what `local` uses.
    if (builtin.os.tag == .linux) {
        const kernel = Key.kernelRandom().?;
        local_ready.store(false, .release);
        try testing.expectEqualSlices(u8, Key.derive(kernel)[8..16], Key.local().bytes[8..16]);
    }
}

test "StringMap draws a key at the first insertion and keeps it when moved" {
    const gpa = testing.allocator;
    var m: StringMap(u32) = .empty;
    try testing.expectEqual(@as(?u32, null), m.get("a"));
    try testing.expect(!m.contains("a") and m.count() == 0);
    try m.put(gpa, "a", 1);
    try testing.expect(m.keyed);
    var moved = m;
    defer moved.deinit(gpa);
    const gop = try moved.getOrPut(gpa, "a");
    try testing.expect(gop.found_existing and gop.value_ptr.* == 1);
    try testing.expectEqualSlices(u8, &m.key.bytes, &moved.key.bytes);
    try moved.ensureTotalCapacity(gpa, 64);
    moved.putAssumeCapacity("b", 2);
    try testing.expect(moved.getOrPutAssumeCapacity("b").found_existing);
    moved.getPtr("b").?.* = 3;
    try testing.expectEqual(@as(?u32, 3), moved.get("b"));
    try testing.expect(moved.remove("a") and !moved.remove("a"));
    try testing.expectEqual(@as(u32, 3), moved.fetchRemove("b").?.value);
    try testing.expectEqual(@as(u32, 0), moved.count());
    try testing.expectEqual(@as(u32, 4), (try moved.getOrPutValue(gpa, "c", 4)).value_ptr.*);
    try testing.expectEqual(@as(u32, 4), (try moved.getOrPutValue(gpa, "c", 5)).value_ptr.*);

    var given: StringMap(void) = .initKey(.{ .bytes = @splat(7) });
    defer given.deinit(gpa);
    try given.put(gpa, "a", {});
    try testing.expectEqualSlices(u8, &@as([16]u8, @splat(7)), &given.key.bytes);
}

test "StringArrayMap keeps insertion order under a key of its own" {
    const gpa = testing.allocator;
    var m: StringArrayMap(u32) = .empty;
    defer m.deinit(gpa);
    try testing.expectEqual(@as(?u32, null), m.get("a"));
    try m.put(gpa, "c", 1);
    try testing.expect(m.keyed and m.contains("c"));
    try m.ensureUnusedCapacity(gpa, 3);
    m.putAssumeCapacityNoClobber("a", 2);
    try testing.expect(!m.getOrPutAssumeCapacity("b").found_existing);
    m.values()[2] = 3;
    try testing.expect((try m.getOrPut(gpa, "b")).found_existing);
    try testing.expectEqualStrings("a", m.keys()[1]);
    try testing.expectEqual(@as(?usize, 2), m.getIndex("b"));
    try testing.expectEqual(@as(u32, 1), m.fetchOrderedRemove("c").?.value);
    try testing.expectEqualStrings("a", m.keys()[0]);
    m.swapRemoveAt(0);
    m.getPtr("b").?.* = 4;
    try testing.expectEqual(@as(?u32, 4), m.get("b"));
    try testing.expectEqual(@as(usize, 1), m.count());
    try m.put(gpa, "d", 5);
    try m.put(gpa, "e", 6);
    try testing.expect(!m.swapRemove("a"));
    try testing.expect(m.swapRemove("b"));
    try testing.expectEqualStrings("e", m.keys()[0]);
    try testing.expectEqual(@as(?u32, null), if (m.fetchSwapRemove("b")) |kv| kv.value else null);
    try testing.expectEqual(@as(u32, 6), m.fetchSwapRemove("e").?.value);
    try testing.expectEqualStrings("d", m.keys()[0]);
    m.clearRetainingCapacity();
    try testing.expectEqual(@as(usize, 0), m.count());

    var given: StringArrayMap(void) = .initKey(.{ .bytes = @splat(7) });
    defer given.deinit(gpa);
    try given.put(gpa, "a", {});
    try testing.expectEqualSlices(u8, &@as([16]u8, @splat(7)), &given.key.bytes);
}

test "keys: drawn ones differ, the stream agrees with the one-shot" {
    const a: Key = .random(testing.io);
    const b: Key = .random(testing.io);
    try testing.expect(!std.mem.eql(u8, &a.bytes, &b.bytes));
    var h = a.hasher();
    h.update("abc");
    try testing.expectEqual(a.hash("abc"), h.finalInt());
    try testing.expect(a.hash("abc") != b.hash("abc"));
}

test "contexts: hashes follow key and octets, eql compares them" {
    const k: Key = .{ .bytes = @splat(3) };
    const other: Key = .{ .bytes = @splat(4) };
    const s: StringContext = .{ .key = k };
    try testing.expectEqual(k.hash("ab"), s.hash("ab"));
    try testing.expect(s.eql("ab", "ab") and !s.eql("ab", "ac"));
    const sa: StringArrayContext = .{ .key = k };
    try testing.expectEqual(@as(u32, @truncate(k.hash("ab"))), sa.hash("ab"));
    try testing.expect(sa.eql("ab", "ab", 0) and !sa.eql("ab", "ac", 0));
    const au: AutoContext(u64) = .{ .key = k };
    try testing.expect(au.hash(1) != au.hash(2));
    try testing.expect(au.hash(1) != (AutoContext(u64){ .key = other }).hash(1));
    try testing.expect(au.eql(1, 1) and !au.eql(1, 2));
    const ar: AutoArrayContext(u64) = .{ .key = k };
    try testing.expect(ar.hash(1) != ar.hash(2));
    try testing.expect(ar.hash(1) != (AutoArrayContext(u64){ .key = other }).hash(1));
    try testing.expect(ar.eql(1, 1, 0) and !ar.eql(1, 2, 0));
}

test "maps draw a key at the first use that inserts, and keep it" {
    const gpa = testing.allocator;
    const zero: [16]u8 = @splat(0);
    inline for (.{ StringMap(u32), StringArrayMap(u32) }) |M| {
        var m: M = .empty;
        defer m.deinit(gpa);
        try testing.expect(!m.keyed);
        try m.put(gpa, "a", 1);
        try testing.expect(m.keyed and !std.mem.eql(u8, &zero, &m.key.bytes));
        const first = m.key.bytes;
        try m.ensureUnusedCapacity(gpa, 1);
        try testing.expectEqualSlices(u8, &first, &m.key.bytes);
        var given: M = .initKey(.{ .bytes = @splat(9) });
        defer given.deinit(gpa);
        try given.put(gpa, "a", 1);
        try testing.expectEqualSlices(u8, &@as([16]u8, @splat(9)), &given.key.bytes);
    }
}

// Keys and operations from the input: the keyed map answers as std's does.
fn fuzzStringMap(_: void, smith: *testing.Smith) !void {
    var buf: [256]u8 = undefined;
    const input = buf[0..smith.slice(&buf)];
    const gpa = testing.allocator;
    var keyed: StringMap(usize) = .empty;
    defer keyed.deinit(gpa);
    var model: std.StringHashMapUnmanaged(usize) = .empty;
    defer model.deinit(gpa);
    var i: usize = 0;
    while (i < input.len) {
        const op = input[i];
        const len = @min(op & 7, input.len - i - 1);
        const k = input[i + 1 ..][0..len];
        i += 1 + len;
        if (op & 0x80 != 0) {
            try testing.expectEqual(model.remove(k), keyed.remove(k));
        } else {
            try keyed.put(gpa, k, i);
            try model.put(gpa, k, i);
        }
        try testing.expectEqual(model.get(k), keyed.get(k));
        try testing.expectEqual(model.count(), keyed.count());
    }
}

test "fuzz: StringMap agrees with std's map" {
    try testing.fuzz({}, fuzzStringMap, .{ .corpus = &.{
        @import("testkit").fuzz.seed("\x02ab\x02ab\x82ab\x01c\x00\x80"),
    } });
}

test "AutoMap draws a key and answers like a map" {
    const gpa = testing.allocator;
    var m: AutoMap([4]u8, u32) = .empty;
    defer m.deinit(gpa);
    try testing.expectEqual(@as(?u32, null), m.get("abcd".*));
    try m.put(gpa, "abcd".*, 1);
    try testing.expect(m.keyed and m.contains("abcd".*));
    try testing.expect((try m.getOrPut(gpa, "abcd".*)).found_existing);
    try testing.expectEqual(@as(?u32, 1), m.get("abcd".*));
    try testing.expect(m.remove("abcd".*));
    try testing.expectEqual(@as(u32, 0), m.count());
}

test "the tagged one-shot is the hash of the tag's octets and the message, at every length" {
    const key: Key = .{ .bytes = "0123456789abcdef".* };
    var buf: [8 + 300]u8 = undefined;
    for (&buf, 0..) |*b, i| b.* = @truncate(i *% 167 +% 13);
    for ([_]u64{ 0, 1, 0x0102030405060708, std.math.maxInt(u64) }) |tag| {
        std.mem.writeInt(u64, buf[0..8], tag, .little);
        for (0..buf.len - 8 + 1) |len|
            try std.testing.expectEqual(Sip.toInt(buf[0 .. 8 + len], &key.bytes), key.hashTagged(tag, buf[8..][0..len]));
    }
}

test "the one-shot agrees with std's SipHash-1-3 at every length" {
    var prng = std.Random.DefaultPrng.init(0x51b);
    const r = prng.random();
    var buf: [300]u8 = undefined;
    var key: Key = undefined;
    for (0..6000) |i| {
        r.bytes(&key.bytes);
        r.bytes(&buf);
        // Every length up to 299 first, then the short ones over and over.
        const len = if (i < 3000) i % buf.len else r.uintLessThan(usize, 40);
        try std.testing.expectEqual(Sip.toInt(buf[0..len], &key.bytes), key.hash(buf[0..len]));
    }
}
