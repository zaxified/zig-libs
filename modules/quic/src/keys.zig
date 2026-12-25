// SPDX-License-Identifier: MIT

//! Every packet protection key of one connection (RFC 9001 §4 to §6): which exist, taking the
//! protection off and putting it on in place, key updates, the limits of the AEADs, and wiping. It
//! knows packets only as octets with a packet number offset.
//!
//! Secrets come in by pointer (`install`) and never leave. What a level needs is wiped when the
//! level is discarded, all the rest in `deinit`. Of the 1-RTT secrets only those a key update needs
//! next are kept: for reading the one of the epoch to come, for writing the current one.

const std = @import("std");
const Allocator = std.mem.Allocator;
const secureZero = std.crypto.secureZero;
const quic_crypto = @import("quic-crypto");
const burn = @import("burn.zig");
const packet = @import("packet.zig");
const packet_number = @import("packet_number.zig");
const types = @import("types.zig");
const Space = @import("recovery.zig").Space;
const Suite = quic_crypto.Suite;
const PacketKey = quic_crypto.PacketKey;
const Version = quic_crypto.Version;
const Instant = types.Instant;

/// Encryption levels (RFC 9001 §4.1.4), with the values `tlsserver` and `tlsclient` use.
pub const Level = enum(u2) {
    initial = 0,
    early = 1,
    handshake = 2,
    application = 3,

    pub fn space(l: Level) Space {
        return switch (l) {
            .initial => .initial,
            .handshake => .handshake,
            .early, .application => .application,
        };
    }
};

/// `write` protects what we send.
pub const Direction = enum(u1) { read = 0, write = 1 };

/// The longest traffic secret (SHA-384).
pub const max_secret_len = 48;

/// Packets left under a write key when it counts as used up: the CONNECTION_CLOSE that says so has
/// to be protected too.
const closing_reserve = 64;

/// The keys before 1-RTT. On the heap, because a connection needs them for its first moments only.
const Before = struct {
    initial: [2]quic_crypto.Keys,
    handshake: [2]quic_crypto.Keys,
    /// 0-RTT: a client writes, a server reads.
    early: quic_crypto.Keys,
};

pub const Opened = struct {
    pn: u62,
    /// The first octet, protection removed.
    first: u8,
    payload: []u8,
    /// 1-RTT: under which key it opened. `next`: the peer has updated its keys, `follow` is due.
    epoch: enum { current, next, previous } = .current,
};

/// Tells memcheck that what a key was used on is no secret of ours (`ctgrind_harness.zig`). Nothing
/// without `-fvalgrind`.
inline fn declassify(bytes: []const u8) void {
    std.valgrind.memcheck.makeMemDefined(bytes);
}

pub const KeyRing = struct {
    gpa: Allocator,
    version: Version,
    before: ?*Before = null,
    /// By direction, a bit for each level.
    have: [2]u4 = @splat(0),

    suite: Suite = .aes_128_gcm_sha256,
    write: quic_crypto.Keys = undefined,
    write_secret: [max_secret_len]u8 = undefined,
    /// `packet` belongs to key phase 0, `read_odd` to 1; the header key to both.
    read: quic_crypto.Keys = undefined,
    read_odd: PacketKey = undefined,
    /// The secret of the epoch after the current one.
    read_secret: [max_secret_len]u8 = undefined,
    write_phase: u1 = 0,
    read_phase: u1 = 0,
    /// What the read key of the other phase is.
    other: enum { next, previous } = .next,
    /// When a `previous` key goes.
    other_until: Instant = 0,
    /// The lowest number that opened with the current read key.
    read_from: u62 = 0,
    /// The first number sealed with the current write key.
    write_from: ?u62 = null,

    /// Packets protected with the current write key of each level.
    sealed: [4]u64 = @splat(0),
    /// Packets that did not authenticate, all levels together (RFC 9001 §6.6).
    refused: u64 = 0,

    // secret-api-ok: a ring without a key.
    pub fn init(gpa: Allocator, version: Version) KeyRing {
        return .{ .gpa = gpa, .version = version };
    }

    /// Wipes everything.
    pub fn deinit(k: *KeyRing) void {
        for ([_]Level{ .initial, .early, .handshake, .application }) |l| k.discard(l);
    }

    fn bit(level: Level) u4 {
        return @as(u4, 1) << @backingInt(level);
    }

    pub fn has(k: *const KeyRing, dir: Direction, level: Level) bool {
        return k.have[@backingInt(dir)] & bit(level) != 0;
    }

    fn slot(b: *Before, dir: Direction, level: Level) *quic_crypto.Keys {
        return switch (level) {
            .initial => &b.initial[@backingInt(dir)],
            .handshake => &b.handshake[@backingInt(dir)],
            .early => &b.early,
            .application => unreachable, // unreachable: the callers take 1-RTT apart first
        };
    }

    fn block(k: *KeyRing) error{OutOfMemory}!*Before {
        if (k.before) |b| return b;
        const b = try k.gpa.create(Before);
        k.before = b;
        return b;
    }

    /// The Initial keys of `side`, from the Destination Connection ID of the client's first Initial
    /// (RFC 9001 §5.2). Again after a Retry, with the connection ID that brought.
    pub fn installInitial(k: *KeyRing, side: types.Side, dcid: []const u8) error{OutOfMemory}!void {
        const b = try k.block();
        burn.run(burn.secret_burn, void, initialBody, .{ k, b, side, dcid });
        k.have[0] |= bit(.initial);
        k.have[1] |= bit(.initial);
        k.sealed[@backingInt(Level.initial)] = 0;
    }

    fn initialBody(k: *KeyRing, b: *Before, side: types.Side, dcid: []const u8) void {
        var s: quic_crypto.InitialSecrets = undefined;
        defer secureZero(u8, std.mem.asBytes(&s));
        quic_crypto.deriveInitialSecretsFor(k.version, &s, dcid);
        const ours = if (side == .client) &s.client_initial_secret else &s.server_initial_secret;
        const theirs = if (side == .client) &s.server_initial_secret else &s.client_initial_secret;
        // Both are 32 octets, what the suite of every Initial takes.
        b.initial[@backingInt(Direction.write)].initInto(.aes_128_gcm_sha256, k.version, ours) catch unreachable;
        b.initial[@backingInt(Direction.read)].initInto(.aes_128_gcm_sha256, k.version, theirs) catch unreachable;
    }

    /// The keys of one direction of a level, from its traffic secret, which stays the caller's.
    /// `BadSecret`: not as long as the suite's hash.
    pub fn install(k: *KeyRing, dir: Direction, level: Level, suite: Suite, secret: []const u8) error{ OutOfMemory, BadSecret }!void {
        if (secret.len != suite.secretLength()) return error.BadSecret;
        if (level == .application) {
            k.suite = suite;
            burn.run(burn.secret_burn, void, applicationBody, .{ k, dir, suite, secret });
        } else {
            const b = try k.block();
            slot(b, dir, level).initInto(suite, k.version, secret) catch return error.BadSecret;
        }
        k.have[@backingInt(dir)] |= bit(level);
    }

    fn applicationBody(k: *KeyRing, dir: Direction, suite: Suite, secret: []const u8) void {
        const keys, const own = switch (dir) {
            .read => .{ &k.read, &k.read_secret },
            .write => .{ &k.write, &k.write_secret },
        };
        @memcpy(own[0..secret.len], secret);
        // The length was checked.
        keys.initInto(suite, k.version, own[0..secret.len]) catch unreachable;
        if (dir == .read) k.read_odd.initNext(suite, k.version, own[0..secret.len]) catch unreachable;
    }

    /// Wipes both directions of a level (RFC 9001 §4.9).
    // secret-api-ok: it only wipes, in place; no key enters the frame.
    pub fn discard(k: *KeyRing, level: Level) void {
        const had = (k.have[0] | k.have[1]) & bit(level) != 0;
        k.have[0] &= ~bit(level);
        k.have[1] &= ~bit(level);
        if (!had) return;
        if (level == .application) {
            k.write.wipe();
            k.read.wipe();
            k.read_odd.wipe();
            secureZero(u8, &k.write_secret);
            secureZero(u8, &k.read_secret);
            return;
        }
        const b = k.before.?;
        switch (level) {
            .initial => for (&b.initial) |*x| x.wipe(),
            .handshake => for (&b.handshake) |*x| x.wipe(),
            .early => b.early.wipe(),
            .application => {},
        }
        if ((k.have[0] | k.have[1]) & ~bit(.application) == 0) {
            k.gpa.destroy(b);
            k.before = null;
        }
    }

    // ── receiving ───────────────────────────────────────────────────────────

    fn readKey(k: *KeyRing, phase: u1) *PacketKey {
        return if (phase == 0) &k.read.packet else &k.read_odd;
    }

    /// Takes the protection off the packet `bytes` in place. `largest` is the highest number received
    /// in its space. `NoKeys` leaves `bytes` alone; `Refused` is a packet that does not authenticate,
    /// and counts.
    pub fn open(k: *KeyRing, level: Level, bytes: []u8, pn_offset: usize, largest: ?u62) error{ NoKeys, Refused }!Opened {
        if (!k.has(.read, level)) return error.NoKeys;
        // `packet.parse` gives no shorter one.
        if (bytes.len < pn_offset + packet.min_protected_len) return error.Refused;
        const keys = if (level == .application) &k.read else slot(k.before.?, .read, level);
        const form: quic_crypto.HeaderForm = if (level == .application) .short else .long;
        var pn_len = burn.run(burn.mask_burn, usize, unmaskBody, .{ &keys.header, form, bytes, pn_offset });
        // Hidden from the network, not from us: the rest of `open` may depend on it.
        declassify(std.mem.asBytes(&pn_len));
        declassify(bytes[0 .. pn_offset + pn_len]);
        const header_len = pn_offset + pn_len;
        // 1 to 4 octets, by `unmaskBody`.
        const pn = packet_number.decodeBytes(largest, bytes[pn_offset..header_len]) catch unreachable;
        const phase = @intFromBool(packet.keyPhase(bytes[0]));
        const other = phase != k.read_phase;
        const key = if (level == .application) k.readKey(phase) else &keys.packet;
        const n = key.open(pn, bytes[0..header_len], bytes[header_len..], bytes[header_len..]) catch {
            k.refused += 1;
            return error.Refused;
        };
        declassify(bytes[header_len..][0..n]);
        return .{
            .pn = pn,
            .first = bytes[0],
            .payload = bytes[header_len..][0..n],
            .epoch = if (!other) .current else switch (k.other) {
                .next => .next,
                .previous => .previous,
            },
        };
    }

    /// Whether the Initial packet `bytes` opens with the keys of the connection ID it carries, `dcid`: a
    /// client's Initials do until it has heard from its server, and none after that. Spoils `bytes`.
    /// Whoever sees the packet can make these keys (RFC 9001 §5.2), so nothing of them is cleared.
    pub fn opensAlone(version: Version, dcid: []const u8, bytes: []u8, pn_offset: usize) bool {
        if (bytes.len < pn_offset + packet.min_protected_len) return false;
        var s: quic_crypto.InitialSecrets = undefined;
        quic_crypto.deriveInitialSecretsFor(version, &s, dcid);
        var keys: quic_crypto.Keys = undefined;
        // 32 octets, what this suite takes.
        keys.initInto(.aes_128_gcm_sha256, version, &s.client_initial_secret) catch unreachable;
        const header_len = pn_offset + unmaskBody(&keys.header, .long, bytes, pn_offset);
        // 1 to 4 octets, by `unmaskBody`.
        const pn = packet_number.decodeBytes(null, bytes[pn_offset..header_len]) catch unreachable;
        _ = keys.packet.open(pn, bytes[0..header_len], bytes[header_len..], bytes[header_len..]) catch return false;
        return true;
    }

    fn unmaskBody(header: *const quic_crypto.HeaderKey, form: quic_crypto.HeaderForm, bytes: []u8, pn_offset: usize) usize {
        var mask = header.mask(bytes[pn_offset + 4 ..][0..16]);
        defer secureZero(u8, &mask);
        // Long enough: checked by `open`.
        return (quic_crypto.headerprot.remove(bytes, form, pn_offset, mask) catch unreachable).pn_len;
    }

    /// More packets failed to authenticate than the AEAD allows (RFC 9001 §6.6): close.
    pub fn integrityUsedUp(k: *const KeyRing) bool {
        return k.refused > k.suite.integrityLimit();
    }

    pub const Follow = enum { fine, violation };

    /// After every 1-RTT packet that opened: moves to the peer's new keys, and ours after them
    /// (RFC 9001 §6.2). The old read key stays until `until`, for packets that were overtaken.
    /// `violation`: an old key protects a number above one of the new key (§6.4), KEY_UPDATE_ERROR.
    pub fn follow(k: *KeyRing, o: *const Opened, until: Instant) Follow {
        switch (o.epoch) {
            .current => k.read_from = @min(k.read_from, o.pn),
            .previous => return if (o.pn > k.read_from) .violation else .fine,
            .next => {
                k.read_phase ^= 1;
                k.other = .previous;
                k.other_until = until;
                k.read_from = o.pn;
                if (k.write_phase != k.read_phase) k.updateWrite();
            },
        }
        return .fine;
    }

    /// When `tick` has something to do.
    pub fn deadline(k: *const KeyRing) ?Instant {
        return if (k.other == .previous) k.other_until else null;
    }

    /// Replaces the previous read key by the next one when its time has come.
    // secret-api-ok: the key is made in place by `PacketKey.initNext`, which clears behind itself. Probed.
    pub fn tick(k: *KeyRing, now: Instant) void {
        const at = k.deadline() orelse return;
        if (now < at) return;
        // In place of the old key. As long as the suite wants it, since `install`.
        k.readKey(k.read_phase ^ 1).initNext(k.suite, k.version, k.read_secret[0..k.suite.secretLength()]) catch unreachable;
        k.other = .next;
    }

    // ── sending ─────────────────────────────────────────────────────────────

    /// Protects the packet at the start of `buf` in place: header `w` as `packet.writeLong` or
    /// `writeShort` left it, then `payload_len` octets of frames, then room for the tag. Returns the
    /// length of the packet. The caller never uses a number twice in a space.
    pub fn seal(k: *KeyRing, level: Level, buf: []u8, w: packet.Written, payload_len: usize, pn: u62) error{ NoKeys, Unsealed }!usize {
        if (!k.has(.write, level)) return error.NoKeys;
        const keys = if (level == .application) &k.write else slot(k.before.?, .write, level);
        const total = w.len + payload_len + Suite.tag_length;
        if (buf.len < total or total < w.pn_offset + packet.min_protected_len) return error.Unsealed;
        const n = keys.packet.seal(pn, buf[0..w.len], buf[w.len..][0..payload_len], buf[w.len..total]) catch return error.Unsealed;
        std.debug.assert(w.len + n == total);
        const form: quic_crypto.HeaderForm = if (level == .application) .short else .long;
        burn.run(burn.mask_burn, void, maskBody, .{ &keys.header, form, buf[0..total], w });
        k.sealed[@backingInt(level)] += 1;
        if (level == .application and k.write_from == null) k.write_from = pn;
        return total;
    }

    fn maskBody(header: *const quic_crypto.HeaderKey, form: quic_crypto.HeaderForm, bytes: []u8, w: packet.Written) void {
        var mask = header.mask(bytes[w.pn_offset + 4 ..][0..16]);
        defer secureZero(u8, &mask);
        // Long enough: checked by `seal`.
        quic_crypto.headerprot.apply(bytes, form, w.pn_offset, w.len - w.pn_offset, mask) catch unreachable;
    }

    /// The write key of `level` has protected as many packets as it may (RFC 9001 §6.6), but for the
    /// few a close needs.
    pub fn writeUsedUp(k: *const KeyRing, level: Level) bool {
        const suite = if (level == .initial) Suite.aes_128_gcm_sha256 else k.suite;
        const limit = suite.confidentialityLimit() orelse return false;
        return k.sealed[@backingInt(level)] >= limit - closing_reserve;
    }

    /// May we start a key update? The handshake has to be confirmed (the caller knows), a packet of
    /// the current epoch acknowledged, the peer in the same epoch, and the read keys of the one
    /// before gone, which is three PTO after the last update (RFC 9001 §6.1, §6.5).
    pub fn mayUpdate(k: *const KeyRing, largest_acked: ?u62) bool {
        const from = k.write_from orelse return false;
        const acked = largest_acked orelse return false;
        return acked >= from and k.write_phase == k.read_phase and k.other == .next and
            k.has(.read, .application) and k.has(.write, .application);
    }

    /// Moves our write key to the next epoch. To start an update ask `mayUpdate` first.
    // secret-api-ok: the key is made in place by `PacketKey.initNext`, which clears behind itself. Probed.
    pub fn updateWrite(k: *KeyRing) void {
        // In place of the old key. As long as the suite wants it, since `install`.
        k.write.packet.initNext(k.suite, k.version, k.write_secret[0..k.suite.secretLength()]) catch unreachable;
        k.write_phase ^= 1;
        k.write_from = null;
        k.sealed[@backingInt(Level.application)] = 0;
    }
};
