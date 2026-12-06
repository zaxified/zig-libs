// SPDX-License-Identifier: MIT

//! Presignature persistence: the crate's `dangerous_to_wire` / `dangerous_from_wire`
//! (cggmp24 0.7.0 `signing.rs:1551-1577`, behind its `insecure-possible-presignature-reuse`
//! feature), plus a binding to the key, the signer, the derivation path and a key epoch
//! (this module's addition), plus a store/pool contract (`PresignatureStore`,
//! `PresignaturePool`; carried over from the GG20 layer this module had until 2026-12-07).
//!
//! Why "dangerous": a presignature signs ONE message. Signing two different messages with
//! the same presignature reveals the signer's key share. In memory, `signing.Presignature`
//! is consumed by `issuePartialSignature`; once it is bytes, nothing in the type system
//! stops a second copy. What this file adds against that:
//!
//! - `dangerousToBytes` consumes the in-memory presignature (wiped, marked used): the bytes
//!   become the only copy.
//! - `dangerousFromBytes` checks the record against the caller's expectation (`Binding`:
//!   shared public key, signer position, signer set, derivation path, key epoch) and
//!   against the session's public data (Γ, and `k̃_i·Γ = Δ̃_i`, `χ̃_i·Γ = S̃_i`), so a record
//!   of another key, signer, path or key generation is refused, and so is a damaged one.
//! - `PresignaturePool.take` hands a stored record out at most once: the store removes it
//!   durably BEFORE returning it (`PresignatureStore`'s contract), so a crash after `take`
//!   loses the presignature instead of letting it be used twice.
//!
//! None of this is authenticated encryption: whoever can write the store can write a
//! coherent record. The bytes are SECRET (`k̃_i`, `χ̃_i`): keep them encrypted at rest.
//! Nor is there a tombstone: a taken record leaves no trace, so rolling a durable store
//! back (a backup or snapshot restore) resurrects records that were already consumed and
//! signed with. Never restore a presignature store from a backup — that, and an atomic
//! `take`, are the caller's duties (`PresignatureStore`).
//!
//! Record layout (version 1, big-endian integers):
//!
//! ```text
//! tag 0x50 ‖ version 1 ‖ shared public key (33, SEC1) ‖ key epoch (32) ‖ i (u16) ‖
//! t (u16) ‖ signers (t × u16) ‖ path depth (u8) ‖ path (depth × u32) ‖ Γ (33, SEC1) ‖
//! k̃_i (32) ‖ χ̃_i (32)
//! ```

const std = @import("std");
const signing = @import("signing.zig");
const protocol = @import("protocol.zig");
const common = @import("common.zig");
const burn = @import("burn.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const Presignature = signing.Presignature;
const PresignaturePublicData = signing.PresignaturePublicData;

pub const record_version: u8 = 1;
const record_tag: u8 = 0x50;

/// Deepest derivation path a record holds: BIP-32's depth is one byte.
pub const max_derivation_depth: usize = 255;

/// Size of the largest record (t = 64 signers, a path of depth 255).
pub const max_record_len: usize = fixed_len + 2 * protocol.max_parties + 4 * max_derivation_depth;

const fixed_len: usize = 2 + 33 + 32 + 2 + 2 + 1 + 33 + 32 + 32;

/// Stack burn of the entry points that copy `k̃_i`, `χ̃_i` (scalar work, a record buffer).
const stack_burn = 16 * 1024;

/// What a stored presignature belongs to. Every field is public; the caller states it when
/// storing and again when restoring, and a record whose binding differs is refused.
pub const Binding = struct {
    /// The key share's shared public key (the parent key, also under a derivation path).
    shared_public_key: [33]u8,
    /// This signer's position in `signers` (`signing.Signer`'s `i`).
    i: u16,
    /// The keygen indices of the signers, in the order the presigning ran with.
    signers: []const u16,
    /// The derivation path the presignature was generated with (`SignOptions.derivation_path`);
    /// empty for the key itself. A presignature signs only for that child key.
    derivation_path: []const u32 = &.{},
    /// The caller's identifier of the key shares' generation: anything that changes when
    /// the shares change (a refresh or a reshare keeps the public key but replaces every
    /// share, and a presignature of the old shares must not combine with partial signatures
    /// of the new ones). `keyEpoch(share)` — SHA-256 over the public shares — is one such
    /// value; a counter or a hash of the caller's own key-share record is another.
    key_epoch: [32]u8,

    /// The shared public key a non-identity point, signer count 2..64, `i < t`, distinct
    /// signers below 64, path depth ≤ 255 with every index < 2^31.
    pub fn valid(self: *const Binding) bool {
        const pk = protocol.point(&self.shared_public_key) catch return false;
        if (common.isIdentity(pk)) return false;
        const t = self.signers.len;
        if (t < 2 or t > protocol.max_parties or self.i >= t) return false;
        for (self.signers, 0..) |s, j| {
            if (s >= protocol.max_parties) return false;
            for (self.signers[j + 1 ..]) |s2| if (s == s2) return false;
        }
        if (self.derivation_path.len > max_derivation_depth) return false;
        for (self.derivation_path) |x| if (x >= 0x8000_0000) return false;
        return true;
    }

    fn eql(a: *const Binding, b: *const Binding) bool {
        return std.mem.eql(u8, &a.shared_public_key, &b.shared_public_key) and
            std.mem.eql(u8, &a.key_epoch, &b.key_epoch) and a.i == b.i and
            std.mem.eql(u16, a.signers, b.signers) and
            std.mem.eql(u32, a.derivation_path, b.derivation_path);
    }
};

/// A key epoch from the key share's public part: SHA-256 over a domain label, t, n, the
/// shared public key, every public share and the chain code. It changes when the shares
/// are refreshed or reshared; every signer of one key computes the same value.
pub fn keyEpoch(share: *const protocol.CoreKeyShare) [32]u8 {
    var h = Sha256.init(.{});
    h.update("zig-libs cggmp24 key epoch v1");
    var u: [2]u8 = undefined;
    std.mem.writeInt(u16, &u, share.t, .big);
    h.update(&u);
    // the count as a u64: no narrowing, whatever the (unvalidated) share holds
    var n: [8]u8 = undefined;
    std.mem.writeInt(u64, &n, share.public_shares.len, .big);
    h.update(&n);
    h.update(&share.shared_public_key);
    for (share.public_shares) |*x| h.update(x);
    if (share.chain_code) |*c| {
        h.update(&.{1});
        h.update(c);
    } else h.update(&.{0});
    return h.finalResult();
}

/// The id a store files a presignature under.
pub const PresignatureId = [32]u8;

/// SHA-256 over a domain label, the session's public data (Γ and every `(Δ̃_j, S̃_j)`), the
/// key epoch and the signer's position `binding.i`: one id per signer and session, so the
/// signers of one session can share a store without colliding (`error.DuplicateId`).
pub fn presignatureId(public: *const PresignaturePublicData, binding: *const Binding) PresignatureId {
    var h = Sha256.init(.{});
    h.update("zig-libs cggmp24 presignature id v2");
    h.update(&public.gamma);
    // the count as a u64: no narrowing, whatever the (unvalidated) public data holds
    var n: [8]u8 = undefined;
    std.mem.writeInt(u64, &n, public.commitments.len, .big);
    h.update(&n);
    for (public.commitments) |*c| {
        h.update(&c.tilde_delta);
        h.update(&c.tilde_s);
    }
    h.update(&binding.key_epoch);
    var u: [2]u8 = undefined;
    std.mem.writeInt(u16, &u, binding.i, .big);
    h.update(&u);
    return h.finalResult();
}

/// The record size for `binding`.
pub fn recordLen(binding: *const Binding) usize {
    return fixed_len + 2 * binding.signers.len + 4 * binding.derivation_path.len;
}

pub const EncodeError = error{
    /// The presignature was used (or written out) already.
    PresignatureUsed,
    /// `binding.valid()` is false.
    InvalidBinding,
    /// The presignature itself is not one `dangerousFromBytes` would restore: Γ invalid or
    /// the identity, `k̃_i` or `χ̃_i` non-canonical.
    InvalidPresignature,
    /// `out` is shorter than `recordLen(binding)`.
    BufferTooSmall,
};

pub const DecodeError = error{
    /// Not a version-1 record: wrong tag or version, wrong length, a field out of range
    /// (signer count, position, repeated signer, path depth or index), an invalid point,
    /// a non-canonical scalar.
    InvalidEncoding,
    /// A valid record of another key, epoch, signer, signer set or derivation path.
    BindingMismatch,
    /// The record does not belong to this public data: Γ differs, the signer count differs,
    /// or `k̃_i·Γ ≠ Δ̃_i` / `χ̃_i·Γ ≠ S̃_i` (a damaged or forged secret part).
    PublicDataMismatch,
};

/// `Presignature::dangerous_to_wire`, serialised: writes the record of `presig` bound to
/// `binding` into `out` and returns the written part. CONSUMES `presig`: on success it is
/// wiped and marked used, so the bytes are the only copy (a used one is refused with
/// `error.PresignatureUsed`). Whatever `dangerousFromBytes` would refuse on its own — an
/// invalid binding, an invalid or identity Γ, a non-canonical scalar — is refused here,
/// before anything is written, instead of losing the record at restore time. On error
/// nothing is written and `presig` is unchanged. The
/// bytes are SECRET: the caller wipes them (`std.crypto.secureZero`) once stored, and keeps
/// them encrypted at rest. Restoring the same bytes twice is exactly the reuse this file
/// exists to prevent: go through `PresignaturePool`.
pub fn dangerousToBytes(presig: *Presignature, binding: *const Binding, out: []u8) EncodeError![]u8 {
    const r = toBytesBody(presig, binding, out);
    burn.stack(stack_burn);
    return r;
}

noinline fn toBytesBody(presig: *Presignature, binding: *const Binding, out: []u8) EncodeError![]u8 {
    if (presig.used) return error.PresignatureUsed;
    if (!binding.valid()) return error.InvalidBinding;
    const g = protocol.point(&presig.gamma) catch return error.InvalidPresignature;
    if (common.isIdentity(g)) return error.InvalidPresignature;
    _ = protocol.scalar(&presig.tilde_k) catch return error.InvalidPresignature;
    _ = protocol.scalar(&presig.tilde_chi) catch return error.InvalidPresignature;
    const len = recordLen(binding);
    if (out.len < len) return error.BufferTooSmall;
    var w: Out = .{ .buf = out[0..len] };
    w.byte(record_tag);
    w.byte(record_version);
    w.put(&binding.shared_public_key);
    w.put(&binding.key_epoch);
    w.int(u16, binding.i);
    w.int(u16, @intCast(binding.signers.len));
    for (binding.signers) |s| w.int(u16, s);
    w.byte(@intCast(binding.derivation_path.len));
    for (binding.derivation_path) |x| w.int(u32, x);
    w.put(&presig.gamma);
    w.put(&presig.tilde_k);
    w.put(&presig.tilde_chi);
    std.debug.assert(w.pos == len);
    presig.wipe();
    return out[0..len];
}

/// `Presignature::dangerous_from_wire`, checked: parses a version-1 record, refuses it
/// unless its binding equals `expected` (`error.BindingMismatch`) and it belongs to
/// `public`, the session's public data (`error.PublicDataMismatch`: Γ, the signer count,
/// and `k̃_i·Γ = Δ̃_i`, `χ̃_i·Γ = S̃_i` for this signer's commitment — two constant-time
/// point multiplications), then writes the presignature, unused, to `out`. On error `out`
/// is untouched. `bytes` is the caller's (SECRET: wipe it after). Nothing here stops a
/// second restore of the same bytes: that is `PresignaturePool.take`'s job.
pub fn dangerousFromBytes(bytes: []const u8, public: *const PresignaturePublicData, expected: *const Binding, out: *Presignature) DecodeError!void {
    const r = fromBytesBody(bytes, public, expected, out);
    burn.stack(stack_burn);
    return r;
}

noinline fn fromBytesBody(bytes: []const u8, public: *const PresignaturePublicData, expected: *const Binding, out: *Presignature) DecodeError!void {
    if (bytes.len < fixed_len + 4 or bytes.len > max_record_len) return error.InvalidEncoding;
    var r: In = .{ .buf = bytes };
    if (r.byte() != record_tag or r.byte() != record_version) return error.InvalidEncoding;
    const pk = r.array(33);
    const epoch = r.array(32);
    const i = r.int(u16);
    const t = r.int(u16);
    if (t < 2 or t > protocol.max_parties or i >= t) return error.InvalidEncoding;
    // the path depth sits after the signers: check the length before reading on
    if (bytes.len < fixed_len + 2 * @as(usize, t)) return error.InvalidEncoding;
    var signers: [protocol.max_parties]u16 = undefined;
    for (signers[0..t]) |*s| {
        s.* = r.int(u16);
        if (s.* >= protocol.max_parties) return error.InvalidEncoding;
    }
    for (signers[0..t], 0..) |s, j| {
        for (signers[j + 1 .. t]) |s2| if (s == s2) return error.InvalidEncoding;
    }
    const depth = r.byte();
    if (bytes.len != fixed_len + 2 * @as(usize, t) + 4 * @as(usize, depth)) return error.InvalidEncoding;
    var path: [max_derivation_depth]u32 = undefined;
    for (path[0..depth]) |*x| {
        x.* = r.int(u32);
        if (x.* >= 0x8000_0000) return error.InvalidEncoding;
    }
    const gamma = r.array(33);
    var tilde_k = r.array(32);
    defer std.crypto.secureZero(u8, &tilde_k);
    var tilde_chi = r.array(32);
    defer std.crypto.secureZero(u8, &tilde_chi);
    std.debug.assert(r.pos == bytes.len);

    const g = protocol.point(&gamma) catch return error.InvalidEncoding;
    if (common.isIdentity(g)) return error.InvalidEncoding;
    const pk_point = protocol.point(&pk) catch return error.InvalidEncoding;
    if (common.isIdentity(pk_point)) return error.InvalidEncoding;
    _ = protocol.scalar(&tilde_k) catch return error.InvalidEncoding;
    _ = protocol.scalar(&tilde_chi) catch return error.InvalidEncoding;

    const got: Binding = .{
        .shared_public_key = pk,
        .i = i,
        .signers = signers[0..t],
        .derivation_path = path[0..depth],
        .key_epoch = epoch,
    };
    if (!got.eql(expected)) return error.BindingMismatch;

    try belongsTo(&gamma, g, &tilde_k, &tilde_chi, i, t, public);
    out.* = .{ .gamma = gamma, .tilde_k = tilde_k, .tilde_chi = tilde_chi, .used = false };
}

/// Γ, the signer count, and `k̃_i·Γ = Δ̃_i`, `χ̃_i·Γ = S̃_i` (two constant-time point
/// multiplications): the presignature belongs to `public`.
fn belongsTo(gamma: *const [33]u8, g: common.Secp256k1, tilde_k: *const [32]u8, tilde_chi: *const [32]u8, i: u16, t: usize, public: *const PresignaturePublicData) error{PublicDataMismatch}!void {
    if (public.commitments.len != t or i >= t or !std.mem.eql(u8, &public.gamma, gamma)) return error.PublicDataMismatch;
    const c = &public.commitments[i];
    const td = protocol.point(&c.tilde_delta) catch return error.PublicDataMismatch;
    const ts = protocol.point(&c.tilde_s) catch return error.PublicDataMismatch;
    if (!common.pointEql(common.mulSecret(g, tilde_k), td) or
        !common.pointEql(common.mulSecret(g, tilde_chi), ts)) return error.PublicDataMismatch;
}

// ── store and pool ───────────────────────────────────────────────────────────────────

/// Where a `PresignaturePool` keeps records (SECRET bytes: encrypt at rest). The contract
/// that makes a pool safe is `take`'s: it hands a record out at most once, ever. A store
/// the caller writes must therefore
///
/// - make `take` ATOMIC: two concurrent `take`s of one id (threads, processes, hosts) must
///   not both get the record — one gets it, the other null (a lock, a transaction, a
///   delete-returning statement);
/// - remove the record durably BEFORE returning it, so a crash after `take` loses the
///   presignature instead of letting it be taken again;
/// - never be rolled back: there is no tombstone, so restoring a backup or snapshot
///   resurrects records that were already taken and signed with.
pub const PresignatureStore = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Files `bytes` under `id` (copying them). Refuse an `id` already there.
        put: *const fn (ptr: *anyopaque, id: PresignatureId, bytes: []const u8) anyerror!void,
        /// Removes the record under `id` durably and returns it (owned by `allocator`), or
        /// null when there is none.
        take: *const fn (ptr: *anyopaque, id: PresignatureId, allocator: std.mem.Allocator) anyerror!?[]u8,
    };
};

/// Presignatures in a `PresignatureStore`: `put` moves an in-memory presignature into the
/// store (wiping the original, so the stored record is the only copy) and `take` restores
/// it at most once, checked against the caller's `Binding` and the session's public data.
pub const PresignaturePool = struct {
    store: PresignatureStore,

    /// Encodes `presig` bound to `binding`, files it under `presignatureId(public, binding)`
    /// and returns that id. Before anything reaches the store it checks what `take` would:
    /// `dangerousToBytes`'s checks and that `presig` belongs to `public`
    /// (`error.PublicDataMismatch`), so a record is never lost only at restore time.
    /// `presig` is wiped and marked used on every return, also on failure: a presignature
    /// that may have reached the store must not live on in memory. The record buffer is
    /// wiped before returning. `error.PresignatureUsed`, `error.InvalidBinding`,
    /// `error.InvalidPresignature`, `error.PublicDataMismatch`, or the store's error.
    pub fn put(self: PresignaturePool, presig: *Presignature, public: *const PresignaturePublicData, binding: *const Binding) anyerror!PresignatureId {
        const r = putBody(self, presig, public, binding);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn putBody(self: PresignaturePool, presig: *Presignature, public: *const PresignaturePublicData, binding: *const Binding) anyerror!PresignatureId {
        defer presig.wipe();
        var buf: [max_record_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &buf);
        if (presig.used) return error.PresignatureUsed;
        if (!binding.valid()) return error.InvalidBinding;
        const g = protocol.point(&presig.gamma) catch return error.InvalidPresignature;
        _ = protocol.scalar(&presig.tilde_k) catch return error.InvalidPresignature;
        _ = protocol.scalar(&presig.tilde_chi) catch return error.InvalidPresignature;
        try belongsTo(&presig.gamma, g, &presig.tilde_k, &presig.tilde_chi, binding.i, binding.signers.len, public);
        const id = presignatureId(public, binding);
        const bytes = try dangerousToBytes(presig, binding, &buf);
        try self.store.vtable.put(self.store.ptr, id, bytes);
        return id;
    }

    /// Takes the record filed under `presignatureId(public, expected)` out of the store (removed
    /// before it is read) and restores it into `out` through `dangerousFromBytes` with
    /// `expected`. False (and `out` untouched) when there is none: never stored, or taken
    /// before. A record that fails a check is gone from the store all the same (it can
    /// never be taken again); the error says why. `allocator` holds the record briefly.
    pub fn take(self: PresignaturePool, allocator: std.mem.Allocator, public: *const PresignaturePublicData, expected: *const Binding, out: *Presignature) anyerror!bool {
        const r = takeBody(self, allocator, public, expected, out);
        burn.stack(stack_burn);
        return r;
    }

    noinline fn takeBody(self: PresignaturePool, allocator: std.mem.Allocator, public: *const PresignaturePublicData, expected: *const Binding, out: *Presignature) anyerror!bool {
        const bytes = (try self.store.vtable.take(self.store.ptr, presignatureId(public, expected), allocator)) orelse return false;
        defer {
            std.crypto.secureZero(u8, bytes);
            allocator.free(bytes);
        }
        try dangerousFromBytes(bytes, public, expected, out);
        return true;
    }
};

/// An in-memory `PresignatureStore` (one process, nothing survives a restart): for tests
/// and for a pool that never needs to outlive its process. Wipes what it holds on `deinit`.
/// `put`, `take` and `count` are atomic with respect to each other (a spin lock: the
/// critical sections are a map operation and a copy), so two threads taking one id get
/// the record once; `allocator` must then be thread-safe too. `init`/`deinit` are not
/// synchronised.
pub const MemoryPresignatureStore = struct {
    allocator: std.mem.Allocator,
    map: std.AutoHashMapUnmanaged(PresignatureId, []u8) = .empty,
    /// Held while the map is read or changed (`std.Io.Mutex` would need an `Io` and does
    /// not spin; these sections are short).
    locked: std.atomic.Value(bool) = .init(false),

    fn lock(self: *MemoryPresignatureStore) void {
        while (self.locked.cmpxchgWeak(false, true, .acquire, .monotonic) != null) {
            std.atomic.spinLoopHint();
        }
    }

    fn unlock(self: *MemoryPresignatureStore) void {
        self.locked.store(false, .release);
    }

    pub fn init(allocator: std.mem.Allocator) MemoryPresignatureStore {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *MemoryPresignatureStore) void {
        var it = self.map.valueIterator();
        while (it.next()) |v| {
            std.crypto.secureZero(u8, v.*);
            self.allocator.free(v.*);
        }
        self.map.deinit(self.allocator);
        self.* = undefined;
    }

    /// Records held.
    pub fn count(self: *MemoryPresignatureStore) usize {
        self.lock();
        defer self.unlock();
        return self.map.count();
    }

    pub fn store(self: *MemoryPresignatureStore) PresignatureStore {
        return .{ .ptr = self, .vtable = &.{ .put = putFn, .take = takeFn } };
    }

    fn putFn(ptr: *anyopaque, id: PresignatureId, bytes: []const u8) anyerror!void {
        const self: *MemoryPresignatureStore = @ptrCast(@alignCast(ptr));
        self.lock();
        defer self.unlock();
        if (self.map.contains(id)) return error.DuplicateId;
        const copy = try self.allocator.dupe(u8, bytes);
        errdefer {
            std.crypto.secureZero(u8, copy);
            self.allocator.free(copy);
        }
        try self.map.put(self.allocator, id, copy);
    }

    fn takeFn(ptr: *anyopaque, id: PresignatureId, allocator: std.mem.Allocator) anyerror!?[]u8 {
        const self: *MemoryPresignatureStore = @ptrCast(@alignCast(ptr));
        self.lock();
        defer self.unlock();
        const kv = self.map.fetchRemove(id) orelse return null;
        defer {
            std.crypto.secureZero(u8, kv.value);
            self.allocator.free(kv.value);
        }
        return try allocator.dupe(u8, kv.value);
    }
};

// ── byte cursors (lengths checked by the callers) ────────────────────────────────────

const Out = struct {
    buf: []u8,
    pos: usize = 0,

    fn byte(w: *Out, b: u8) void {
        w.buf[w.pos] = b;
        w.pos += 1;
    }

    fn put(w: *Out, b: []const u8) void {
        @memcpy(w.buf[w.pos..][0..b.len], b);
        w.pos += b.len;
    }

    fn int(w: *Out, comptime T: type, x: T) void {
        std.mem.writeInt(T, w.buf[w.pos..][0..@sizeOf(T)], x, .big);
        w.pos += @sizeOf(T);
    }
};

const In = struct {
    buf: []const u8,
    pos: usize = 0,

    fn byte(r: *In) u8 {
        r.pos += 1;
        return r.buf[r.pos - 1];
    }

    fn array(r: *In, comptime n: usize) [n]u8 {
        r.pos += n;
        return r.buf[r.pos - n ..][0..n].*;
    }

    fn int(r: *In, comptime T: type) T {
        r.pos += @sizeOf(T);
        return std.mem.readInt(T, r.buf[r.pos - @sizeOf(T) ..][0..@sizeOf(T)], .big);
    }
};
