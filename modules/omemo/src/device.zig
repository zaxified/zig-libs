// SPDX-License-Identifier: MIT

//! One OMEMO device's key material (XEP-0384 4.2, 5.3.2): the Ed25519 identity key,
//! the signed prekey (current and, for one more rotation period, the previous one) and
//! the pool of one-time prekeys; and the public `Bundle` that is published under the
//! device id. The device list, the device id itself, PEP and XML are the caller's.
//!
//! * Identity: an Ed25519 seed, the "Ed25519 key pair as internal identity key" option of
//!   XEP-0384 4.2. The public key travels in Ed25519 form (RFC 8032); the Curve25519 scalar
//!   for the DHs is the clamped first half of SHA-512(seed), the public key its birational
//!   image (`x3dh.Protocol(omemo_profile)`). python-omemo/twomemo hold the same.
//! * Signed prekey: signed with plain Ed25519 over its 32 raw bytes; ids are sequential
//!   from 1 and never reused (`1..2^31-1`, the XEP's range). `rotateSignedPreKey` keeps the
//!   old key for a further rotation period (the caller decides when: `now` is a unix
//!   time the caller supplies, nothing here reads a clock) and drops the one before.
//! * One-time prekeys: ids sequential from 1, never reused. `hidePreKey` takes a key out
//!   of the bundle but keeps it for repeated key exchanges (the XEP: "postpone deletion ...
//!   until after the catch-up"), `deletePreKey` / `deleteHiddenPreKeys` end its life.
//!   At most `max_stored_prekeys` are kept.
//!
//! Persistence is this module's own versioned layout (`toBytes`/`fromBytes`), SECRET bytes.

const std = @import("std");
const x3dh = @import("x3dh");
const ct25519 = @import("ct25519");
const entropy = @import("entropy");
const burn = @import("burn.zig");

const Allocator = std.mem.Allocator;
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;

pub const key_length: usize = 32;
pub const signature_length: usize = 64;
/// The XEP: "MUST always contain at least 25", "SHOULD always contain around 100".
pub const min_bundle_prekeys: usize = 25;
pub const recommended_bundle_prekeys: usize = 100;
/// Private one-time prekeys kept at once (visible and hidden).
pub const max_stored_prekeys: usize = 1000;
/// Ids are positive 31-bit integers (XEP-0384 5.3.2).
pub const max_id: u32 = 0x7FFF_FFFF;

pub const Protocol = x3dh.Protocol(x3dh.omemo_profile);

pub const DeviceError = error{
    /// The id counter reached 2^31-1.
    IdsExhausted,
    /// `max_stored_prekeys` would be exceeded.
    TooManyPreKeys,
} || Allocator.Error;

pub const PreKey = struct {
    id: u32,
    key_pair: X25519.KeyPair,
    /// Not part of the bundle any more, still usable for a key exchange that names it.
    hidden: bool,
};

pub const SignedPreKey = struct {
    id: u32,
    key_pair: X25519.KeyPair,
    signature: [signature_length]u8,
    /// The caller's unix time of creation.
    created: i64,
};

pub const PublicPreKey = struct {
    id: u32,
    key: [key_length]u8,
};

/// A peer's bundle with ONE one-time prekey chosen (`Bundle.select` / `pick`): what a session is built from.
pub const PeerBundle = struct {
    /// Ed25519 form.
    identity_key: [key_length]u8,
    signed_prekey_id: u32,
    signed_prekey: [key_length]u8,
    signed_prekey_signature: [signature_length]u8,
    prekey_id: u32,
    prekey: [key_length]u8,
};

/// The public bundle of a device (XEP-0384 5.3.2: `ik`, `spk` + `spks`, `prekeys`).
pub const Bundle = struct {
    /// `ik`, Ed25519 form.
    identity_key: [key_length]u8,
    signed_prekey_id: u32,
    signed_prekey: [key_length]u8,
    /// `spks`.
    signed_prekey_signature: [signature_length]u8,
    /// `prekeys`; heap-owned (`deinit`).
    prekeys: []PublicPreKey,

    pub fn deinit(self: *Bundle, allocator: Allocator) void {
        allocator.free(self.prekeys);
        self.* = undefined;
    }

    /// The signed prekey's signature under the identity key (what a sender checks first).
    // secret-api-ok: Bundle/PeerBundle is Bob's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
    pub fn verify(self: *const Bundle) bool {
        return Protocol.verifyPreKey(self.identity_key, &self.signed_prekey, self.signed_prekey_signature);
    }

    /// Whether the bundle offers the XEP's minimum number of prekeys.
    pub fn hasEnoughPreKeys(self: *const Bundle) bool {
        return self.prekeys.len >= min_bundle_prekeys;
    }

    pub const SelectError = error{ NoPreKey, InvalidBundle };

    /// The `index`-th prekey. Refuses (`InvalidBundle`) a bundle whose signature does not verify.
    // secret-api-ok: Bundle/PeerBundle is Bob's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
    pub fn select(self: *const Bundle, index: usize) SelectError!PeerBundle {
        if (self.prekeys.len == 0 or index >= self.prekeys.len) return error.NoPreKey;
        if (!self.verify()) return error.InvalidBundle;
        const pk = self.prekeys[index];
        return .{
            .identity_key = self.identity_key,
            .signed_prekey_id = self.signed_prekey_id,
            .signed_prekey = self.signed_prekey,
            .signed_prekey_signature = self.signed_prekey_signature,
            .prekey_id = pk.id,
            .prekey = pk.key,
        };
    }

    /// A uniformly random prekey (the XEP: "A random pk entry is selected").
    // secret-api-ok: Bundle/PeerBundle is Bob's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
    pub fn pick(self: *const Bundle, io: std.Io) SelectError!PeerBundle {
        if (self.prekeys.len == 0) return error.NoPreKey;
        return self.select(randomBelow(io, self.prekeys.len));
    }

    pub const max_encoded_length: usize = 32 + 4 + 32 + 64 + 4 + max_stored_prekeys * 36;
    pub const DecodeError = error{InvalidBundle} || Allocator.Error;

    /// `ik(32) || spk_id(4 LE) || spk(32) || spks(64) || count(4 LE) || { id(4 LE) || pk(32) }*`.
    /// A local encoding for caches; XEP-0384's XML (base64 of these fields) is the caller's.
    // secret-api-ok: Bundle/PeerBundle is Bob's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
    pub fn toBytes(self: *const Bundle, allocator: Allocator) Allocator.Error![]u8 {
        const out = try allocator.alloc(u8, 32 + 4 + 32 + 64 + 4 + self.prekeys.len * 36);
        var p: usize = 0;
        out[p..][0..32].* = self.identity_key;
        p += 32;
        std.mem.writeInt(u32, out[p..][0..4], self.signed_prekey_id, .little);
        p += 4;
        out[p..][0..32].* = self.signed_prekey;
        p += 32;
        out[p..][0..64].* = self.signed_prekey_signature;
        p += 64;
        std.mem.writeInt(u32, out[p..][0..4], @intCast(self.prekeys.len), .little);
        p += 4;
        for (self.prekeys) |k| {
            std.mem.writeInt(u32, out[p..][0..4], k.id, .little);
            out[p + 4 ..][0..32].* = k.key;
            p += 36;
        }
        return out;
    }

    /// Strict inverse of `toBytes` (ids in `1..2^31-1`, at most `max_stored_prekeys` prekeys, no
    /// trailing bytes). Does NOT verify the signature: call `verify`.
    // secret-api-ok: Bundle/PeerBundle is Bob's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
    pub fn fromBytes(allocator: Allocator, bytes: []const u8) DecodeError!Bundle {
        if (bytes.len < 136) return error.InvalidBundle;
        const spk_id = std.mem.readInt(u32, bytes[32..36], .little);
        const count = std.mem.readInt(u32, bytes[132..136], .little);
        if (!validId(spk_id) or count > max_stored_prekeys or bytes.len != 136 + @as(usize, count) * 36) return error.InvalidBundle;
        const keys = try allocator.alloc(PublicPreKey, count);
        errdefer allocator.free(keys);
        for (keys, 0..) |*k, i| {
            const q = 136 + i * 36;
            k.id = std.mem.readInt(u32, bytes[q..][0..4], .little);
            if (!validId(k.id)) return error.InvalidBundle;
            k.key = bytes[q + 4 ..][0..32].*;
        }
        return .{
            .identity_key = bytes[0..32].*,
            .signed_prekey_id = spk_id,
            .signed_prekey = bytes[36..68].*,
            .signed_prekey_signature = bytes[68..132].*,
            .prekeys = keys,
        };
    }
};

fn validId(id: u32) bool {
    return id >= 1 and id <= max_id;
}

/// Uniform in `0..n` (rejection sampling over the fail-closed entropy source).
fn randomBelow(io: std.Io, n: usize) usize {
    std.debug.assert(n > 0);
    const limit: u64 = std.math.maxInt(u64) - (std.math.maxInt(u64) % n);
    while (true) {
        var b: [8]u8 = undefined;
        entropy.fill(io, &b);
        const v = std.mem.readInt(u64, &b, .little);
        if (v < limit) return @intCast(v % n);
    }
}

pub const Device = struct {
    identity: Protocol.Identity,
    spk: SignedPreKey,
    old_spk: ?SignedPreKey,
    prekeys: std.ArrayList(PreKey),
    next_spk_id: u32,
    next_prekey_id: u32,

    /// A device with a fresh identity and signed prekey (id 1), and no one-time prekeys:
    /// call `generatePreKeys(allocator, io, recommended_bundle_prekeys)`. `now` is the caller's unix time.
    pub fn init(io: std.Io, now: i64, out: *Device) void {
        burn.run(burn.key_burn, void, initBody, .{ io, now, out });
    }

    fn initBody(io: std.Io, now: i64, out: *Device) void {
        var seed: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        while (true) {
            entropy.fill(io, &seed);
            if (initFromSeedBody(&seed, io, now, out)) return else |_| continue;
        }
    }

    /// A device whose identity is the Ed25519 seed `seed` (a seed that is not a valid Ed25519
    /// seed for the DH conversion is refused).
    pub fn initFromSeed(seed: *const [32]u8, io: std.Io, now: i64, out: *Device) error{InvalidIdentityKey}!void {
        return burn.run(burn.key_burn, error{InvalidIdentityKey}!void, initFromSeedBody, .{ seed, io, now, out });
    }

    fn initFromSeedBody(seed: *const [32]u8, io: std.Io, now: i64, out: *Device) error{InvalidIdentityKey}!void {
        const identity = try Protocol.Identity.fromSeed(seed.*);
        out.* = .{
            .identity = identity,
            .spk = undefined,
            .old_spk = null,
            .prekeys = .empty,
            .next_spk_id = 1,
            .next_prekey_id = 1,
        };
        // id 1 cannot be exhausted, and `fromSeed` just built a consistent Ed25519 key pair (no `KeyMismatch`).
        out.spk = out.newSignedPreKey(io, now) catch unreachable;
    }

    pub fn deinit(self: *Device, allocator: Allocator) void {
        self.identity.deinit();
        std.crypto.secureZero(u8, &self.spk.key_pair.secret_key);
        if (self.old_spk) |*o| std.crypto.secureZero(u8, &o.key_pair.secret_key);
        for (self.prekeys.items) |*k| std.crypto.secureZero(u8, &k.key_pair.secret_key);
        self.prekeys.deinit(allocator);
        self.* = undefined;
    }

    /// The identity public key, Ed25519 form (`ik`, `OMEMOKeyExchange.ik`).
    pub fn identityKey(self: *const Device) [key_length]u8 {
        return self.identity.wire_public;
    }

    /// The fingerprint the XEP asks to show (4.8 "Security Considerations"): the identity public key
    /// in its Curve25519 form.
    pub fn fingerprint(self: *const Device) [key_length]u8 {
        return self.identity.dh.public_key;
    }

    fn newSignedPreKey(self: *Device, io: std.Io, now: i64) error{ IdsExhausted, KeyMismatch }!SignedPreKey {
        if (self.next_spk_id > max_id) return error.IdsExhausted;
        var spk: x3dh.SignedPreKey = undefined;
        try Protocol.generateSignedPreKey(&self.identity, self.next_spk_id, @splat(0), io, &spk);
        self.next_spk_id += 1;
        return .{ .id = spk.id, .key_pair = spk.key_pair, .signature = spk.signature, .created = now };
    }

    /// Rotate the signed prekey: the current one becomes the old one (kept for one more
    /// period, the XEP's SHOULD) and the previous old one is dropped. Republish the bundle.
    pub fn rotateSignedPreKey(self: *Device, io: std.Io, now: i64) error{ IdsExhausted, KeyMismatch }!void {
        return burn.run(burn.key_burn, error{ IdsExhausted, KeyMismatch }!void, rotateBody, .{ self, io, now });
    }

    fn rotateBody(self: *Device, io: std.Io, now: i64) error{ IdsExhausted, KeyMismatch }!void {
        const fresh = try self.newSignedPreKey(io, now);
        if (self.old_spk) |*o| std.crypto.secureZero(u8, &o.key_pair.secret_key);
        self.old_spk = self.spk;
        self.spk = fresh;
    }

    /// Seconds since the current signed prekey was created (the XEP: rotate every week to month).
    /// Saturating: `created` can come from a stored state and `now` is the caller's, any `i64`.
    pub fn signedPreKeyAge(self: *const Device, now: i64) i64 {
        return now -| self.spk.created;
    }

    /// The current or the old signed prekey with this id.
    pub fn signedPreKeyById(self: *const Device, id: u32) ?*const SignedPreKey {
        if (self.spk.id == id) return &self.spk;
        if (self.old_spk) |*o| if (o.id == id) return o;
        return null;
    }

    /// `n` new one-time prekeys (visible). Capacity is reserved first (a failed allocation changes nothing);
    /// growing the list wipes the old buffer (`reserveWiping`).
    pub fn generatePreKeys(self: *Device, allocator: Allocator, io: std.Io, n: usize) DeviceError!void {
        // `n` is the caller's: compare without summing, so a huge count cannot overflow.
        if (n > max_stored_prekeys - self.prekeys.items.len) return error.TooManyPreKeys;
        if (@as(u64, self.next_prekey_id) + n > @as(u64, max_id) + 1) return error.IdsExhausted;
        return burn.run(burn.key_burn, DeviceError!void, generateBody, .{ self, allocator, io, n });
    }

    /// `list.ensureTotalCapacity` that zeroes the replaced buffer: a plain `realloc` may free the old block
    /// (holding private prekeys) unzeroed.
    fn reserveWiping(list: *std.ArrayList(PreKey), allocator: Allocator, total: usize) Allocator.Error!void {
        if (total <= list.capacity) return;
        const new = try allocator.alloc(PreKey, @max(total, list.capacity + list.capacity / 2));
        @memcpy(new[0..list.items.len], list.items);
        const old = list.allocatedSlice();
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(old));
        allocator.free(old);
        list.items = new[0..list.items.len];
        list.capacity = new.len;
    }

    /// Zero the slots past `len` (what `orderedRemove` leaves behind: a duplicate of the old last element).
    fn wipeUnused(list: *std.ArrayList(PreKey)) void {
        std.crypto.secureZero(u8, std.mem.sliceAsBytes(list.allocatedSlice()[list.items.len..]));
    }

    fn generateBody(self: *Device, allocator: Allocator, io: std.Io, n: usize) DeviceError!void {
        try reserveWiping(&self.prekeys, allocator, self.prekeys.items.len + n);
        for (0..n) |_| {
            var kp: X25519.KeyPair = undefined;
            defer std.crypto.secureZero(u8, &kp.secret_key);
            x3dh.x3dh.generateKeyPair(io, &kp);
            self.prekeys.appendAssumeCapacity(.{ .id = self.next_prekey_id, .key_pair = kp, .hidden = false });
            self.next_prekey_id += 1;
        }
    }

    /// Number of prekeys the bundle offers.
    pub fn visiblePreKeyCount(self: *const Device) usize {
        var n: usize = 0;
        for (self.prekeys.items) |k| n += @intFromBool(!k.hidden);
        return n;
    }

    /// Whether the bundle has fallen under the XEP's minimum and should be refilled.
    pub fn needsPreKeys(self: *const Device) bool {
        return self.visiblePreKeyCount() < min_bundle_prekeys;
    }

    /// A one-time prekey by id, visible or hidden.
    pub fn preKeyById(self: *const Device, id: u32) ?*const PreKey {
        for (self.prekeys.items) |*k| if (k.id == id) return k;
        return null;
    }

    /// Take the prekey out of the bundle, keep its private key. Returns whether it was visible.
    pub fn hidePreKey(self: *Device, id: u32) bool {
        for (self.prekeys.items) |*k| if (k.id == id) {
            const was = !k.hidden;
            k.hidden = true;
            return was;
        };
        return false;
    }

    /// Delete a prekey (visible or hidden). Returns whether it existed.
    // secret-api-ok: only wipes the prekey secret and removes the entry; no secret computation.
    pub fn deletePreKey(self: *Device, id: u32) bool {
        for (self.prekeys.items, 0..) |*k, i| if (k.id == id) {
            std.crypto.secureZero(u8, &k.key_pair.secret_key);
            _ = self.prekeys.orderedRemove(i);
            wipeUnused(&self.prekeys);
            return true;
        };
        return false;
    }

    /// Delete every hidden prekey (after a catch-up).
    // secret-api-ok: only wipes the prekey secrets and removes the entries; no secret computation.
    pub fn deleteHiddenPreKeys(self: *Device) void {
        var i: usize = 0;
        while (i < self.prekeys.items.len) {
            if (self.prekeys.items[i].hidden) {
                std.crypto.secureZero(u8, &self.prekeys.items[i].key_pair.secret_key);
                _ = self.prekeys.orderedRemove(i);
            } else i += 1;
        }
        wipeUnused(&self.prekeys);
    }

    /// The public bundle (heap-owned prekeys; `deinit`).
    // secret-api-ok: reads only the public_key fields of the prekeys and spk, and the public wire form of the identity; no secret field is touched. Bundle/PeerBundle is Bob's PUBLISHED bundle (public keys, ids, public signature); the lint reads the field name identity_key as secret.
    pub fn bundle(self: *const Device, allocator: Allocator) Allocator.Error!Bundle {
        const keys = try allocator.alloc(PublicPreKey, self.visiblePreKeyCount());
        var i: usize = 0;
        for (self.prekeys.items) |k| if (!k.hidden) {
            keys[i] = .{ .id = k.id, .key = k.key_pair.public_key };
            i += 1;
        };
        return .{
            .identity_key = self.identity.wire_public,
            .signed_prekey_id = self.spk.id,
            .signed_prekey = self.spk.key_pair.public_key,
            .signed_prekey_signature = self.spk.signature,
            .prekeys = keys,
        };
    }

    /// `labelsig` of the device list (XEP-0384 5.3.1): Ed25519 over the UTF-8 label.
    pub fn signLabel(self: *const Device, label: []const u8) [signature_length]u8 {
        return burn.run(burn.key_burn, [signature_length]u8, signLabelBody, .{ self, label });
    }

    fn signLabelBody(self: *const Device, label: []const u8) [signature_length]u8 {
        return (self.identity.ed25519.sign(label, null) catch unreachable).toBytes();
    }

    /// Check a peer's `labelsig` (XEP-0384 5.3.1): Ed25519 under the device's identity key (Ed25519
    /// form, as published in its bundle) over the UTF-8 bytes of `label`. The XEP: "The label attribute
    /// MUST be ignored if no labelsig attribute is present or the signature does not pass validation" —
    /// show the label only when this returns true. Strict as `Bundle.verify` (canonical key, no
    /// small-order key or `R`, cofactorless; ed25519-dalek's `verify_strict`): every honest
    /// `signLabel` output passes.
    // secret-api-ok: identity_key is the peer's PUBLISHED Ed25519 identity key, label and signature are public wire data.
    pub fn verifyLabel(identity_key: [key_length]u8, label: []const u8, signature: [signature_length]u8) bool {
        const pk = Ed25519.PublicKey.fromBytes(identity_key) catch return false;
        ct25519.verifyEd25519Dalek(signature, label, pk.bytes) catch return false;
        return true;
    }

    // ── persistence ───────────────────────────────────────────────────────

    pub const format_version: u8 = 1;
    pub const DecodeError = error{InvalidDevice} || Allocator.Error;
    const spk_len: usize = 4 + 32 + 64 + 8;

    pub fn encodedLength(self: *const Device) usize {
        return 1 + 32 + 4 + 4 + spk_len + 1 + (if (self.old_spk != null) spk_len else 0) + 4 + self.prekeys.items.len * 37;
    }

    fn putSpk(out: []u8, k: *const SignedPreKey) void {
        std.mem.writeInt(u32, out[0..4], k.id, .little);
        out[4..36].* = k.key_pair.secret_key;
        out[36..100].* = k.signature;
        std.mem.writeInt(i64, out[100..108], k.created, .little);
    }

    /// `version(1) || seed(32) || next_spk_id(4) || next_prekey_id(4) || spk || has_old(1) [|| old] ||
    /// count(4) || { id(4) || secret(32) || hidden(1) }*` (all integers little-endian; an spk is
    /// `id(4) || secret(32) || signature(64) || created(8)`). SECRET bytes: encrypt at rest, zero the buffer.
    pub fn toBytes(self: *const Device, allocator: Allocator) Allocator.Error![]u8 {
        return burn.run(burn.session_burn, Allocator.Error![]u8, toBytesBody, .{ self, allocator });
    }

    fn toBytesBody(self: *const Device, allocator: Allocator) Allocator.Error![]u8 {
        const out = try allocator.alloc(u8, self.encodedLength());
        var p: usize = 0;
        out[p] = format_version;
        p += 1;
        out[p..][0..32].* = self.identity.ed25519.secret_key.seed();
        p += 32;
        std.mem.writeInt(u32, out[p..][0..4], self.next_spk_id, .little);
        std.mem.writeInt(u32, out[p + 4 ..][0..4], self.next_prekey_id, .little);
        p += 8;
        putSpk(out[p..], &self.spk);
        p += spk_len;
        out[p] = @intFromBool(self.old_spk != null);
        p += 1;
        if (self.old_spk) |*o| {
            putSpk(out[p..], o);
            p += spk_len;
        }
        std.mem.writeInt(u32, out[p..][0..4], @intCast(self.prekeys.items.len), .little);
        p += 4;
        for (self.prekeys.items) |k| {
            std.mem.writeInt(u32, out[p..][0..4], k.id, .little);
            out[p + 4 ..][0..32].* = k.key_pair.secret_key;
            out[p + 36] = @intFromBool(k.hidden);
            p += 37;
        }
        std.debug.assert(p == out.len);
        return out;
    }

    fn getSpk(identity: *const Protocol.Identity, b: []const u8) error{InvalidDevice}!SignedPreKey {
        const id = std.mem.readInt(u32, b[0..4], .little);
        if (!validId(id)) return error.InvalidDevice;
        var secret = b[4..36].*;
        defer std.crypto.secureZero(u8, &secret);
        var sig: [64]u8 = b[36..100].*;
        var kp = X25519.KeyPair.generateDeterministic(secret);
        // A stored signature that does not verify means a corrupt or foreign state.
        if (!Protocol.verifyPreKey(identity.wire_public, &kp.public_key, sig)) {
            std.crypto.secureZero(u8, &kp.secret_key);
            sig = undefined;
            return error.InvalidDevice;
        }
        return .{ .id = id, .key_pair = kp, .signature = sig, .created = std.mem.readInt(i64, b[100..108], .little) };
    }

    /// Strict inverse of `toBytes`: ids in range and unique, the signed prekeys' signatures valid under the
    /// identity, counters beyond every id in use, at most `max_stored_prekeys` prekeys, no trailing bytes.
    pub fn fromBytes(allocator: Allocator, bytes: []const u8, out: *Device) DecodeError!void {
        return burn.run(burn.session_burn, DecodeError!void, fromBytesBody, .{ allocator, bytes, out });
    }

    fn fromBytesBody(allocator: Allocator, bytes: []const u8, out: *Device) DecodeError!void {
        const fixed = 1 + 32 + 8 + spk_len + 1 + 4;
        if (bytes.len < fixed or bytes[0] != format_version) return error.InvalidDevice;
        var identity = Protocol.Identity.fromSeed(bytes[1..33].*) catch return error.InvalidDevice;
        errdefer identity.deinit();
        const next_spk = std.mem.readInt(u32, bytes[33..37], .little);
        const next_pk = std.mem.readInt(u32, bytes[37..41], .little);
        if (next_spk < 1 or next_spk > max_id + 1 or next_pk < 1 or next_pk > max_id + 1) return error.InvalidDevice;
        var p: usize = 41;
        var spk = try getSpk(&identity, bytes[p..][0..spk_len]);
        errdefer std.crypto.secureZero(u8, &spk.key_pair.secret_key);
        p += spk_len;
        const has_old = bytes[p];
        p += 1;
        if (has_old > 1) return error.InvalidDevice;
        var old: ?SignedPreKey = null;
        errdefer if (old) |*o| std.crypto.secureZero(u8, &o.key_pair.secret_key);
        if (has_old == 1) {
            if (bytes.len < p + spk_len + 4) return error.InvalidDevice;
            old = try getSpk(&identity, bytes[p..][0..spk_len]);
            p += spk_len;
        }
        if (spk.id >= next_spk or (old != null and (old.?.id >= next_spk or old.?.id == spk.id))) return error.InvalidDevice;
        const count = std.mem.readInt(u32, bytes[p..][0..4], .little);
        p += 4;
        if (count > max_stored_prekeys or bytes.len != p + @as(usize, count) * 37) return error.InvalidDevice;
        var list: std.ArrayList(PreKey) = .empty;
        errdefer {
            for (list.items) |*k| std.crypto.secureZero(u8, &k.key_pair.secret_key);
            list.deinit(allocator);
        }
        try list.ensureTotalCapacity(allocator, count);
        for (0..count) |_| {
            const id = std.mem.readInt(u32, bytes[p..][0..4], .little);
            const hidden = bytes[p + 36];
            if (!validId(id) or id >= next_pk or hidden > 1) return error.InvalidDevice;
            for (list.items) |k| if (k.id == id) return error.InvalidDevice;
            list.appendAssumeCapacity(.{ .id = id, .key_pair = X25519.KeyPair.generateDeterministic(bytes[p + 4 ..][0..32].*), .hidden = hidden == 1 });
            p += 37;
        }
        out.* = .{ .identity = identity, .spk = spk, .old_spk = old, .prekeys = list, .next_spk_id = next_spk, .next_prekey_id = next_pk };
    }
};

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

fn testIo() std.Io.Threaded {
    return std.Io.Threaded.init(testing.allocator, .{});
}

test "Device: bundle signature verifies, prekey bookkeeping, rotation keeps one old key" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 1000, &d);
    defer d.deinit(testing.allocator);
    try d.generatePreKeys(testing.allocator, io, 30);
    try testing.expect(!d.needsPreKeys());
    var b = try d.bundle(testing.allocator);
    defer b.deinit(testing.allocator);
    try testing.expect(b.verify());
    try testing.expect(b.hasEnoughPreKeys());
    try testing.expectEqual(@as(usize, 30), b.prekeys.len);
    try testing.expectEqual(@as(u32, 1), b.prekeys[0].id);
    try testing.expectEqual(@as(u32, 30), b.prekeys[29].id);
    // A tampered signature or key is caught.
    var bad = b;
    bad.signed_prekey[0] ^= 1;
    try testing.expect(!bad.verify());
    try testing.expectError(error.InvalidBundle, bad.select(0));

    try testing.expect(d.hidePreKey(3));
    try testing.expect(!d.hidePreKey(3));
    try testing.expectEqual(@as(usize, 29), d.visiblePreKeyCount());
    try testing.expect(d.preKeyById(3) != null);
    d.deleteHiddenPreKeys();
    try testing.expect(d.preKeyById(3) == null);
    try testing.expect(d.deletePreKey(4));
    try testing.expect(!d.deletePreKey(4));
    try testing.expectEqual(@as(usize, 28), d.visiblePreKeyCount());
    // Ids are never reused.
    try d.generatePreKeys(testing.allocator, io, 1);
    try testing.expectEqual(@as(u32, 31), d.prekeys.items[d.prekeys.items.len - 1].id);

    const first = d.spk.id;
    try d.rotateSignedPreKey(io, 2000);
    try testing.expectEqual(@as(i64, 5), d.signedPreKeyAge(2005));
    try testing.expect(d.signedPreKeyById(first) != null);
    try d.rotateSignedPreKey(io, 3000);
    try testing.expect(d.signedPreKeyById(first) == null);
    try testing.expect(d.signedPreKeyById(d.spk.id) != null);
    try testing.expectEqual(@as(u32, 3), d.spk.id);
}

test "Device: a huge prekey count is TooManyPreKeys, not an overflow; the key age saturates" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(testing.allocator);
    try d.generatePreKeys(testing.allocator, io, 1);
    try testing.expectError(error.TooManyPreKeys, d.generatePreKeys(testing.allocator, io, std.math.maxInt(usize)));
    try testing.expectEqual(@as(usize, 1), d.prekeys.items.len);
    // `created` read from a stored state may be any i64, `now` is the caller's.
    d.spk.created = std.math.minInt(i64);
    try testing.expectEqual(std.math.maxInt(i64), d.signedPreKeyAge(1));
    d.spk.created = std.math.maxInt(i64);
    try testing.expectEqual(std.math.minInt(i64), d.signedPreKeyAge(-1));
}

test "Device: prekey limits" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(testing.allocator);
    try d.generatePreKeys(testing.allocator, io, max_stored_prekeys);
    try testing.expectError(error.TooManyPreKeys, d.generatePreKeys(testing.allocator, io, 1));
}

test "Device: persistence round trip and strict refusals" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 7, &d);
    defer d.deinit(testing.allocator);
    try d.generatePreKeys(testing.allocator, io, 5);
    _ = d.hidePreKey(2);
    try d.rotateSignedPreKey(io, 8);
    const bytes = try d.toBytes(testing.allocator);
    defer {
        std.crypto.secureZero(u8, bytes);
        testing.allocator.free(bytes);
    }
    var back: Device = undefined;
    try Device.fromBytes(testing.allocator, bytes, &back);
    defer back.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, &d.identityKey(), &back.identityKey());
    try testing.expectEqual(d.spk.id, back.spk.id);
    try testing.expectEqual(d.old_spk.?.id, back.old_spk.?.id);
    try testing.expectEqual(@as(usize, 5), back.prekeys.items.len);
    try testing.expect(back.prekeys.items[1].hidden);
    const b2 = try back.toBytes(testing.allocator);
    defer testing.allocator.free(b2);
    try testing.expectEqualSlices(u8, bytes, b2);
    // Truncations, a trailing byte, a bumped version, a corrupted signature.
    for (0..bytes.len) |i| try testing.expectError(error.InvalidDevice, Device.fromBytes(testing.allocator, bytes[0..i], &back));
    var tampered = try testing.allocator.dupe(u8, bytes);
    defer testing.allocator.free(tampered);
    tampered[0] = 2;
    try testing.expectError(error.InvalidDevice, Device.fromBytes(testing.allocator, tampered, &back));
    tampered[0] = 1;
    tampered[41 + 40] ^= 1; // inside the current spk's signature
    try testing.expectError(error.InvalidDevice, Device.fromBytes(testing.allocator, tampered, &back));
}

test "Bundle: byte codec round trip and refusals" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(testing.allocator);
    try d.generatePreKeys(testing.allocator, io, 3);
    var b = try d.bundle(testing.allocator);
    defer b.deinit(testing.allocator);
    const bytes = try b.toBytes(testing.allocator);
    defer testing.allocator.free(bytes);
    var back = try Bundle.fromBytes(testing.allocator, bytes);
    defer back.deinit(testing.allocator);
    try testing.expect(back.verify());
    try testing.expectEqual(@as(usize, 3), back.prekeys.len);
    for (0..bytes.len) |i| try testing.expectError(error.InvalidBundle, Bundle.fromBytes(testing.allocator, bytes[0..i]));
    const pb = try back.pick(io);
    try testing.expect(pb.prekey_id >= 1 and pb.prekey_id <= 3);
    var empty = try (Device.bundle(&d, testing.allocator));
    empty.deinit(testing.allocator);
}

test "Device: deletePreKey / deleteHiddenPreKeys leave no key bytes beyond len" {
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(testing.allocator);
    try d.generatePreKeys(testing.allocator, io, 10);
    try testing.expect(d.deletePreKey(2));
    try testing.expect(d.deletePreKey(10));
    _ = d.hidePreKey(3);
    _ = d.hidePreKey(5);
    _ = d.hidePreKey(9);
    d.deleteHiddenPreKeys();
    try testing.expectEqual(@as(usize, 5), d.prekeys.items.len);
    const tail = std.mem.sliceAsBytes(d.prekeys.allocatedSlice()[d.prekeys.items.len..]);
    try testing.expect(tail.len > 0);
    for (tail) |b| try testing.expectEqual(@as(u8, 0), b);
}

test "Device: generatePreKeys growth keeps every key and leaks nothing" {
    // The wipe of the replaced buffer (`reserveWiping`) cannot be observed from a test: `Allocator.free`
    // poisons the block (0xaa) before any allocator sees it, so a dirty block never reaches a recording
    // allocator. This checks the helper's contract (contents preserved, capacity grows, no leak).
    var threaded = testIo();
    defer threaded.deinit();
    const io = threaded.io();
    var d: Device = undefined;
    Device.init(io, 0, &d);
    defer d.deinit(testing.allocator);
    try d.generatePreKeys(testing.allocator, io, 5);
    const first = d.prekeys.items[0].key_pair.secret_key;
    try d.generatePreKeys(testing.allocator, io, 40);
    try d.generatePreKeys(testing.allocator, io, 200);
    try testing.expectEqual(@as(usize, 245), d.prekeys.items.len);
    try testing.expect(d.prekeys.capacity >= 245);
    try testing.expectEqualSlices(u8, &first, &d.prekeys.items[0].key_pair.secret_key);
    for (d.prekeys.items, 1..) |k, i| try testing.expectEqual(@as(u32, @intCast(i)), k.id);
}
