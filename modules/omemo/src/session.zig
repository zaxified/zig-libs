// SPDX-License-Identifier: MIT

//! An OMEMO 2 session with one remote device (XEP-0384 4.2-4.3, 5.4-5.6): X3DH
//! (`x3dh.Protocol(omemo_profile)`) feeding a Double Ratchet (`omemo_suite`).
//! Mirrors python-twomemo 2.1.0 `Twomemo.build_session_active` / `build_session_passive` /
//! `encrypt_key_material` / `decrypt_key_material` (MIT, read for behaviour).
//!
//! * Alice (`initActive`) holds the bundle of one of Bob's devices with one prekey chosen. Her
//!   first `encrypt` is an `OMEMOKeyExchange` (`pk_id`, `spk_id`, her Ed25519 identity key, the X3DH
//!   ephemeral key, and the first `OMEMOAuthenticatedMessage`); the key-exchange header is kept and
//!   wraps EVERY message until one from Bob has been decrypted (`confirmed`, XEP 4.3: "sent until a
//!   response ... confirms").
//! * Bob (`initPassive`) builds his session from an `OMEMOKeyExchange`: he looks up the signed and
//!   one-time prekey by id, runs X3DH, makes the signed prekey his first ratchet key and decrypts
//!   the message inside. The one-time prekey is HIDDEN only after that succeeded (a forged key
//!   exchange cannot burn it); the caller deletes it when it sees fit (`Device.deleteHiddenPreKeys`).
//! * What the ratchet encrypts is the caller's `plaintext`: for OMEMO 2 the 32-byte payload key
//!   plus the 16-byte payload tag (`payload.zig`), or 32 zero bytes for an empty OMEMO message.
//! * Skipped keys: `omemo_suite` is XEP-0384's MAX_SKIP: at most 1000 skipped keys per message and
//!   1000 stored per session, FIFO eviction (python-doubleratchet's behaviour).

const std = @import("std");
const doubleratchet = @import("doubleratchet");
const x3dh = @import("x3dh");
const wire = @import("wire.zig");
const device_mod = @import("device.zig");
const burn = @import("burn.zig");

const Allocator = std.mem.Allocator;
const X25519 = std.crypto.dh.X25519;
const Device = device_mod.Device;
const Protocol = device_mod.Protocol;

pub const key_length: usize = 32;

/// Longest `Session.encrypt` plaintext: `wire.max_message_length` less the CBC padding (16) and the
/// framing of a key exchange (header fields, MAC, key-exchange fields: under 200 bytes) with a margin.
pub const max_plaintext_length: usize = wire.max_message_length - 256 - 16;

/// The doubleratchet suite of OMEMO 2 (see the file comment): `OMEMO Root Chain`,
/// `OMEMO Message Key Material`, a 16-byte MAC over `AD || OMEMOMessage`, 64-byte `AD`.
pub const omemo_suite: doubleratchet.Suite = .{
    .name = "zig-libs/omemo/v1/twomemo",
    .kdf_rk_info = "OMEMO Root Chain",
    .protection = .{ .aes256cbc_hmac_sha256 = .{ .info = "OMEMO Message Key Material", .mac_length = wire.mac_length } },
    .ad_length = 64,
    .receive = .{ .spec = .{ .max_skip = 1000, .max_skip_store = 1000, .evict_oldest = true } },
    .mac_input = wire.macInput,
};

pub const Ratchet = doubleratchet.Session(omemo_suite);

pub const Initiation = enum(u8) { active = 0, passive = 1 };

/// The X3DH header of a session: what an `OMEMOKeyExchange` carries besides the message.
pub const Exchange = struct {
    /// The initiator's identity key, Ed25519 form.
    ik: [key_length]u8,
    /// The initiator's ephemeral key.
    ek: [key_length]u8,
    spk_id: u32,
    pk_id: u32,

    pub fn eql(a: *const Exchange, b: *const Exchange) bool {
        return std.mem.eql(u8, &a.ik, &b.ik) and std.mem.eql(u8, &a.ek, &b.ek) and a.spk_id == b.spk_id and a.pk_id == b.pk_id;
    }
};

pub const InitActiveError = error{
    /// The bundle's signed-prekey signature does not verify under its identity key.
    SignedPreKeyVerificationFailed,
    /// A DH output was a low-order point, or the identity key is not a valid Ed25519 point.
    KeyAgreementFailed,
};

pub const InitPassiveError = error{
    MalformedKeyExchange,
    /// `spk_id` names no signed prekey (current or old) of this device.
    UnknownSignedPreKey,
    /// `pk_id` names no one-time prekey (visible or hidden) of this device.
    UnknownPreKey,
    KeyAgreementFailed,
    /// The identity key in the key exchange is not a valid Ed25519 public key.
    InvalidIdentityKey,
} || doubleratchet.DecryptError;

pub const EncryptError = doubleratchet.ratchet.EncryptError || wire.EncodeError;

pub const DecryptError = error{MalformedMessage} || doubleratchet.DecryptError;

/// What `Session.encrypt` returns: the bytes that go into `<key>`, and whether it is an
/// `OMEMOKeyExchange` (`kex='true'`) rather than an `OMEMOAuthenticatedMessage`.
pub const Encrypted = struct {
    /// Heap-owned (`allocator.free`).
    bytes: []u8,
    key_exchange: bool,
};

pub const Session = struct {
    initiation: Initiation,
    /// Active sessions: a message from the peer was decrypted (key-exchange wrapping stops).
    /// Passive sessions: always true.
    confirmed: bool,
    /// XEP-0384 6: the last decrypted message was the FIRST one received for a new ratchet key and
    /// carried a counter of 53 or more, so this device MUST send a heartbeat (an empty OMEMO message:
    /// `payload.empty_key_material` through `encrypt`). Set by `decrypt`, `decryptKeyExchange` and
    /// `initPassive`; cleared by the next successful `encrypt` (any message sent forwards the ratchet).
    /// Persisted by `toBytes`. Read it with `heartbeatDue`.
    heartbeat_due: bool,
    exchange: Exchange,
    ratchet: Ratchet,

    pub fn deinit(self: *Session, allocator: Allocator) void {
        self.ratchet.deinit(allocator);
        self.* = undefined;
    }

    /// Alice's side: build the session from `peer` (verifies the signed-prekey signature; the
    /// one-time prekey is mandatory by construction). Nothing is sent yet: call `encrypt`.
    pub fn initActive(device: *const Device, peer: *const device_mod.PeerBundle, io: std.Io, out: *Session) InitActiveError!void {
        return burn.run(burn.session_burn, InitActiveError!void, initActiveBody, .{ device, peer, io, out });
    }

    fn initActiveBody(device: *const Device, peer: *const device_mod.PeerBundle, io: std.Io, out: *Session) InitActiveError!void {
        const bundle: x3dh.PreKeyBundle = .{
            .identity_key = peer.identity_key,
            .signed_prekey = peer.signed_prekey,
            .signed_prekey_id = peer.signed_prekey_id,
            .signed_prekey_signature = peer.signed_prekey_signature,
            .one_time_prekey = peer.prekey,
            .one_time_prekey_id = peer.prekey_id,
        };
        var raw: x3dh.RawAgreement = undefined;
        defer std.crypto.secureZero(u8, &raw.agreement.shared_secret);
        Protocol.initiate(&device.identity, bundle, io, &raw) catch |e| switch (e) {
            error.SignedPreKeyVerificationFailed => return error.SignedPreKeyVerificationFailed,
            else => return error.KeyAgreementFailed,
        };
        var r: Ratchet = undefined;
        Ratchet.initAlice(&raw.agreement.shared_secret, raw.agreement.associated_data, peer.signed_prekey, io, &r) catch return error.KeyAgreementFailed;
        out.* = .{
            .initiation = .active,
            .confirmed = false,
            .heartbeat_due = false,
            .exchange = .{ .ik = device.identity.wire_public, .ek = raw.ephemeral_key, .spk_id = peer.signed_prekey_id, .pk_id = peer.prekey_id },
            .ratchet = r,
        };
    }

    /// Bob's side: build the session from the bytes of an `OMEMOKeyExchange` (the content of a
    /// `<key kex='true'>`), decrypt the message in it and return its plaintext (heap-owned). On
    /// success the one-time prekey is hidden in `device`; on any error nothing changed.
    ///
    /// CALLER DUTIES. (1) The session is bound to whatever identity key the key exchange carries
    /// (`out.exchange.ik`); this function does not know whom the message claims to come from. Compare
    /// `out.exchange.ik` with the trusted identity key of that sender device (its published bundle / your
    /// trust store) BEFORE you trust the session or its plaintext, and drop the session when they differ
    /// (olm's `createInbound` enforces `their_identity`; python-omemo leaves it to its manager).
    /// (2) A captured key exchange replayed later builds a fresh session again, as long as its one-time
    /// prekey is still stored (hidden prekeys stay until `Device.deleteHiddenPreKeys`; the references
    /// behave the same). Before replacing a stored session for that sender, check
    /// `matchesKeyExchange` on the stored one and, when it matches, use `decryptKeyExchange` instead;
    /// and call `deleteHiddenPreKeys` after the catch-up, as the XEP asks.
    pub fn initPassive(device: *Device, allocator: Allocator, key_exchange: []const u8, io: std.Io, out: *Session) InitPassiveError![]u8 {
        return burn.run(burn.decrypt_burn, InitPassiveError![]u8, initPassiveBody, .{ device, allocator, key_exchange, io, out });
    }

    fn initPassiveBody(device: *Device, allocator: Allocator, key_exchange: []const u8, io: std.Io, out: *Session) InitPassiveError![]u8 {
        const kx = wire.KeyExchange.decode(key_exchange) catch return error.MalformedKeyExchange;
        const inner = kx.message.inner() catch return error.MalformedKeyExchange;
        const spk = device.signedPreKeyById(kx.spk_id) orelse return error.UnknownSignedPreKey;
        const pk = device.preKeyById(kx.pk_id) orelse return error.UnknownPreKey;
        const x_spk: x3dh.SignedPreKey = .{ .key_pair = spk.key_pair, .signature = spk.signature, .id = spk.id };
        const x_opk: x3dh.OneTimePreKey = .{ .key_pair = pk.key_pair, .id = pk.id };
        var agreement: x3dh.Agreement = undefined;
        defer std.crypto.secureZero(u8, &agreement.shared_secret);
        Protocol.respond(&device.identity, &x_spk, &x_opk, kx.ik, kx.ek, &agreement) catch |e| switch (e) {
            error.InvalidIdentityKey => return error.InvalidIdentityKey,
            else => return error.KeyAgreementFailed,
        };
        var sess: Session = undefined;
        Ratchet.initBob(&agreement.shared_secret, agreement.associated_data, &spk.key_pair, &sess.ratchet);
        errdefer sess.ratchet.deinit(allocator);
        sess.initiation = .passive;
        sess.confirmed = true;
        sess.heartbeat_due = false;
        sess.exchange = .{ .ik = kx.ik, .ek = kx.ek, .spk_id = kx.spk_id, .pk_id = kx.pk_id };
        const plaintext = try sess.decryptInner(allocator, &kx.message, &inner, io);
        // The one-time prekey leaves the bundle only now: a forged key exchange cannot burn it.
        _ = device.hidePreKey(kx.pk_id);
        out.* = sess;
        return plaintext;
    }

    /// Whether `key_exchange` (an `OMEMOKeyExchange`) is the one that built this session:
    /// same identity key, ephemeral key and prekey ids (XEP 5.6: then only its message is processed).
    /// Call it BEFORE `initPassive` replaces a stored session: a replayed key exchange would otherwise
    /// silently reset the conversation (see `initPassive`, caller duties).
    // secret-api-ok: key_exchange is the public OMEMOKeyExchange wire message; only ik/ek/ids are compared.
    pub fn matchesKeyExchange(self: *const Session, key_exchange: []const u8) bool {
        const kx = wire.KeyExchange.decode(key_exchange) catch return false;
        const e: Exchange = .{ .ik = kx.ik, .ek = kx.ek, .spk_id = kx.spk_id, .pk_id = kx.pk_id };
        return self.exchange.eql(&e);
    }

    /// Encrypt `plaintext` (the payload key material, see the file comment). Until the peer answered, an
    /// active session wraps the message in its `OMEMOKeyExchange`.
    ///
    /// Atomic: the length limit is checked BEFORE the ratchet moves (a `plaintext` above
    /// `wire.max_message_length` minus the framing and padding margin is `MessageTooLong`), and when any
    /// later allocation fails the sending chain is put back, so an error never consumes a message key.
    pub fn encrypt(self: *Session, allocator: Allocator, plaintext: []const u8) EncryptError!Encrypted {
        if (plaintext.len > max_plaintext_length) return error.MessageTooLong;
        var saved_cks = self.ratchet.cks;
        defer if (saved_cks) |*c| std.crypto.secureZero(u8, c);
        const saved_ns = self.ratchet.ns;
        const m = try self.ratchet.encrypt(allocator, plaintext);
        defer m.deinit(allocator);
        // The message was never handed out: put the chain back (the key it used is not reused for anything sent).
        errdefer {
            self.ratchet.cks = saved_cks;
            self.ratchet.ns = saved_ns;
        }
        const inner: wire.Message = .{ .n = m.header.n, .pn = m.header.pn, .dh_pub = m.header.dh, .ciphertext = m.ciphertext };
        const inner_bytes = try inner.encode(allocator);
        defer allocator.free(inner_bytes);
        const am: wire.AuthenticatedMessage = .{ .mac = m.mac[0..wire.mac_length].*, .message = inner_bytes };
        const out: Encrypted = if (self.initiation == .active and !self.confirmed) blk: {
            const kx: wire.KeyExchange = .{
                .pk_id = self.exchange.pk_id,
                .spk_id = self.exchange.spk_id,
                .ik = self.exchange.ik,
                .ek = self.exchange.ek,
                .message = am,
            };
            break :blk .{ .bytes = try kx.encode(allocator), .key_exchange = true };
        } else .{ .bytes = try am.encode(allocator), .key_exchange = false };
        self.heartbeat_due = false;
        return out;
    }

    /// Decrypt the bytes of an `OMEMOAuthenticatedMessage` (a `<key>` without `kex`). Heap-owned
    /// plaintext. On any error the session is unchanged; on success it is confirmed.
    pub fn decrypt(self: *Session, allocator: Allocator, authenticated_message: []const u8, io: std.Io) DecryptError![]u8 {
        const am = wire.AuthenticatedMessage.decode(authenticated_message) catch return error.MalformedMessage;
        const inner = am.inner() catch return error.MalformedMessage;
        return self.decryptInner(allocator, &am, &inner, io);
    }

    /// Decrypt an `OMEMOKeyExchange` for which this session already exists
    /// (`matchesKeyExchange`): only the message inside is processed.
    // secret-api-ok: thin wrapper of Ratchet.decrypt, which runs under burn.decrypt_burn (doubleratchet ratchet.zig); the key exchange is wire data.
    pub fn decryptKeyExchange(self: *Session, allocator: Allocator, key_exchange: []const u8, io: std.Io) DecryptError![]u8 {
        const kx = wire.KeyExchange.decode(key_exchange) catch return error.MalformedMessage;
        const inner = kx.message.inner() catch return error.MalformedMessage;
        return self.decryptInner(allocator, &kx.message, &inner, io);
    }

    fn decryptInner(self: *Session, allocator: Allocator, am: *const wire.AuthenticatedMessage, inner: *const wire.Message, io: std.Io) doubleratchet.DecryptError![]u8 {
        const header = inner.header();
        // The first message for a ratchet key is the one that makes the ratchet step: its key is not
        // the current receiving key yet (a skipped message of an older chain never is).
        const new_key = self.ratchet.dhr == null or !std.mem.eql(u8, &header.dh, &self.ratchet.dhr.?);
        const pt = try self.ratchet.decrypt(allocator, header, inner.ciphertext, &am.mac, io);
        self.confirmed = true;
        if (new_key and header.n >= heartbeat_counter) self.heartbeat_due = true;
        return pt;
    }

    /// XEP-0384 6: "When a client receives the first message for a given ratchet key with a counter of
    /// 53 or higher, it MUST send a heartbeat message."
    pub const heartbeat_counter: u32 = 53;

    /// Whether this device MUST now send a heartbeat to the peer (see `heartbeat_due`): encrypt
    /// `payload.empty_key_material` and send it as an empty OMEMO message. Unrelated to the
    /// XEP's SHOULD to answer a fresh key exchange with an empty message, which stays the caller's.
    pub fn heartbeatDue(self: *const Session) bool {
        return self.heartbeat_due;
    }

    /// Messages sent / received in the current chains (XEP 6: "a counter of 53 or higher" on a first
    /// message for a ratchet key means: send a heartbeat, an empty OMEMO message).
    pub fn sendingChainLength(self: *const Session) u32 {
        return self.ratchet.ns;
    }

    pub fn receivingChainLength(self: *const Session) ?u32 {
        return if (self.ratchet.dhr != null and self.ratchet.ckr != null) self.ratchet.nr else null;
    }

    // ── persistence ───────────────────────────────────────────────────────

    pub const format_version: u8 = 1;
    pub const DecodeError = error{InvalidSession} || Allocator.Error;
    pub const EncodeError = error{NoSpaceLeft};
    const head_len: usize = 3 + 2 * key_length + 8;
    pub const max_encoded_length: usize = head_len + Ratchet.max_encoded_length;

    pub fn encodedLength(self: *const Session) usize {
        return head_len + self.ratchet.encodedLength();
    }

    /// `version(1) || initiation(1) || flags(1: bit 0 confirmed, bit 1 heartbeat_due) || ik(32) || ek(32) || spk_id(4 LE) || pk_id(4 LE) ||`
    /// the doubleratchet version-2 state of `omemo_suite`. SECRET bytes: encrypt at rest, zero the buffer.
    pub fn toBytes(self: *const Session, out: []u8) Session.EncodeError![]u8 {
        return burn.run(burn.session_burn, Session.EncodeError![]u8, toBytesBody, .{ self, out });
    }

    fn toBytesBody(self: *const Session, out: []u8) Session.EncodeError![]u8 {
        const total = self.encodedLength();
        if (out.len < total) return error.NoSpaceLeft;
        out[0] = format_version;
        out[1] = @backingInt(self.initiation);
        out[2] = @as(u8, @intFromBool(self.confirmed)) | (@as(u8, @intFromBool(self.heartbeat_due)) << 1);
        out[3..35].* = self.exchange.ik;
        out[35..67].* = self.exchange.ek;
        std.mem.writeInt(u32, out[67..71], self.exchange.spk_id, .little);
        std.mem.writeInt(u32, out[71..75], self.exchange.pk_id, .little);
        const r = self.ratchet.toBytes(out[head_len..]) catch return error.NoSpaceLeft;
        return out[0 .. head_len + r.len];
    }

    /// Strict inverse of `toBytes`.
    pub fn fromBytes(allocator: Allocator, bytes: []const u8, out: *Session) Session.DecodeError!void {
        return burn.run(burn.session_burn, Session.DecodeError!void, fromBytesBody, .{ allocator, bytes, out });
    }

    fn fromBytesBody(allocator: Allocator, bytes: []const u8, out: *Session) Session.DecodeError!void {
        if (bytes.len < head_len or bytes[0] != format_version or bytes[1] > 1 or bytes[2] > 3) return error.InvalidSession;
        var r: Ratchet = undefined;
        Ratchet.fromBytes(allocator, bytes[head_len..], &r) catch |e| switch (e) {
            error.InvalidState => return error.InvalidSession,
            error.OutOfMemory => return error.OutOfMemory,
        };
        out.* = .{
            .initiation = @fromBackingInt(@intCast(bytes[1])),
            .confirmed = bytes[2] & 1 != 0,
            .heartbeat_due = bytes[2] & 2 != 0,
            .exchange = .{
                .ik = bytes[3..35].*,
                .ek = bytes[35..67].*,
                .spk_id = std.mem.readInt(u32, bytes[67..71], .little),
                .pk_id = std.mem.readInt(u32, bytes[71..75], .little),
            },
            .ratchet = r,
        };
    }
};
