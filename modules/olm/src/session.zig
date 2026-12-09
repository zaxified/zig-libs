// SPDX-License-Identifier: MIT

//! An Olm session: the `m.olm.v1.curve25519-aes-sha2` profile on the
//! `doubleratchet` engine. Mirrors vodozemac 0.12.0 `src/olm/{session/mod.rs,
//! shared_secret.rs, session_keys.rs}` and `account/mod.rs` (Apache-2.0, read
//! for behaviour).
//!
//! * 3DH: `S = ECDH(I_A, E_B) ‖ ECDH(E_A, I_B) ‖ ECDH(E_A, E_B)`, `R0 ‖ C0 =
//!   HKDF-SHA256(salt 0, S, "OLM_ROOT", 64)` (shared_secret.rs:`expand`). A DH
//!   output of all zeroes (a low-order point) refuses the session
//!   (`was_contributory`).
//! * Alice (`initOutbound`) owns a fresh ratchet key T0 and the sending chain
//!   C0; Bob (`createInbound`) receives under T0 (the ratchet key of the first
//!   message) and replies with a fresh key (the engine's `initReceiverFromChain`).
//! * `session_id` = SHA-256(identity_key ‖ base_key ‖ one_time_key), base64
//!   without padding (session_keys.rs:`session_id`).
//! * Until a message from the other side was decrypted (`has_received_message`
//!   = at least one receiving chain) every message is a pre-key message
//!   (type 0) carrying the three keys; after that a normal one (type 1).
//!   Bob's session starts with a receiving chain, so he sends type 1.
//! * Protection, limits: `olm_suite` (below): `OLM_RATCHET` / `OLM_KEYS`,
//!   8-byte MAC (SessionConfig version 1), 5 receiving chains, 40 stored keys
//!   per chain, gap 2000 (receiver_chain.rs:`MAX_MESSAGE_GAP`, `MAX_MESSAGE_KEYS`,
//!   session/mod.rs:`MAX_RECEIVING_CHAINS`).
//!
//! Differences from vodozemac, all fail-closed: an inbound session whose
//! sender ratchet key is a low-order point is refused at creation (vodozemac
//! fails at the first reply); a message index must fit `u32`; see wire.zig for
//! the decoder's strictness. vodozemac's `SessionConfig::version_2` (full MAC,
//! behind an experimental feature) is not provided.

const std = @import("std");
const doubleratchet = @import("doubleratchet");
const entropy = @import("entropy");
const b64 = @import("b64ct");
const wire = @import("wire.zig");
const account_mod = @import("account.zig");
const burn = @import("burn.zig");
const pickle = @import("pickle.zig");

const Allocator = std.mem.Allocator;
const X25519 = std.crypto.dh.X25519;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HkdfSha256 = std.crypto.kdf.hkdf.HkdfSha256;
const Account = account_mod.Account;

pub const key_length: usize = 32;

/// The doubleratchet suite of Olm v1 (see the file comment).
pub const olm_suite: doubleratchet.Suite = .{
    .name = "zig-libs/olm/v1/curve25519-aes-sha2",
    .kdf_rk_info = "OLM_RATCHET",
    .protection = .{ .aes256cbc_hmac_sha256 = .{ .info = "OLM_KEYS", .mac_length = wire.mac_length } },
    .ad_length = 0,
    .receive = .{ .chains = .{ .max_chains = 5, .max_keys_per_chain = 40, .max_gap = 2000 } },
    .mac_input = wire.macInput,
};

pub const Ratchet = doubleratchet.Session(olm_suite);

/// The three public keys that identify a session (`SessionKeys`).
pub const SessionKeys = struct {
    /// The initiator's long-term Curve25519 identity key.
    identity_key: [key_length]u8,
    /// The initiator's ephemeral base key.
    base_key: [key_length]u8,
    /// The responder's one-time (or fallback) key the initiator used.
    one_time_key: [key_length]u8,

    pub fn sessionId(self: *const SessionKeys) [Sha256.digest_length]u8 {
        var h = Sha256.init(.{});
        h.update(&self.identity_key);
        h.update(&self.base_key);
        h.update(&self.one_time_key);
        return h.finalResult();
    }

    // secret-api-ok: SessionKeys holds the three PUBLIC keys that identify a session; the lint reads the field names as secret.
    pub fn eql(a: *const SessionKeys, b: *const SessionKeys) bool {
        return std.mem.eql(u8, &a.identity_key, &b.identity_key) and
            std.mem.eql(u8, &a.base_key, &b.base_key) and
            std.mem.eql(u8, &a.one_time_key, &b.one_time_key);
    }
};

/// Length of `Session.sessionIdBase64`'s output.
pub const session_id_base64_length: usize = 43;

pub const OutboundError = error{
    /// A DH output was all zeroes (a low-order public key): the secret would
    /// not depend on our keys.
    NonContributoryKey,
};

pub const InboundError = error{
    /// The pre-key message's identity key is not the one the caller expected.
    MismatchedIdentityKey,
    /// The one-time key it names is unknown or already used up.
    MissingOneTimeKey,
    NonContributoryKey,
} || doubleratchet.DecryptError;

pub const EncryptError = doubleratchet.ratchet.EncryptError || wire.EncodeError;

pub const InboundResult = struct {
    /// Heap-owned (`allocator.free`); secret.
    plaintext: []u8,
};

fn genKeyPair(io: std.Io, out: *X25519.KeyPair) void {
    var seed: [X25519.seed_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &seed);
    entropy.fill(io, &seed);
    out.* = X25519.KeyPair.generateDeterministic(seed);
}

/// `R0 ‖ C0` from the three DH outputs (shared_secret.rs:`expand`).
fn expand(s: *const [96]u8, rk: *[32]u8, ck: *[32]u8) void {
    var prk = HkdfSha256.extract(&[_]u8{0}, s);
    defer std.crypto.secureZero(u8, &prk);
    var okm: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &okm);
    HkdfSha256.expand(&okm, "OLM_ROOT", prk);
    rk.* = okm[0..32].*;
    ck.* = okm[32..64].*;
}

fn dh(secret: *const [32]u8, public: *const [32]u8) error{NonContributoryKey}![32]u8 {
    return X25519.scalarmult(secret.*, public.*) catch error.NonContributoryKey;
}

pub const Session = struct {
    keys: SessionKeys,
    ratchet: Ratchet,

    /// Alice's side (`Account::create_outbound_session`): `their_identity` is
    /// Bob's Curve25519 identity key, `their_one_time_key` one of his one-time
    /// (or his fallback) keys. A fresh base key and ratchet key are drawn.
    pub fn initOutbound(
        account: *const Account,
        their_identity: *const [key_length]u8,
        their_one_time_key: *const [key_length]u8,
        io: std.Io,
        out: *Session,
    ) OutboundError!void {
        return burn.run(burn.session_burn, OutboundError!void, initOutboundBody, .{ account, their_identity, their_one_time_key, io, out });
    }

    fn initOutboundBody(
        account: *const Account,
        their_identity: *const [key_length]u8,
        their_otk: *const [key_length]u8,
        io: std.Io,
        out: *Session,
    ) OutboundError!void {
        var base: X25519.KeyPair = undefined;
        defer std.crypto.secureZero(u8, &base.secret_key);
        genKeyPair(io, &base);
        var s: [96]u8 = undefined;
        defer std.crypto.secureZero(u8, &s);
        s[0..32].* = try dh(&account.identity.secret_key, their_otk);
        s[32..64].* = try dh(&base.secret_key, their_identity);
        s[64..96].* = try dh(&base.secret_key, their_otk);
        var rk: [32]u8 = undefined;
        var ck: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &rk);
        defer std.crypto.secureZero(u8, &ck);
        expand(&s, &rk, &ck);
        var t0: X25519.KeyPair = undefined;
        defer std.crypto.secureZero(u8, &t0.secret_key);
        genKeyPair(io, &t0);
        out.keys = .{ .identity_key = account.identity.public_key, .base_key = base.public_key, .one_time_key = their_otk.* };
        Ratchet.initSenderFromChain(&rk, &ck, .{}, &t0, &out.ratchet);
    }

    /// Frees the ratchet and zeroes the secrets.
    pub fn deinit(self: *Session, allocator: Allocator) void {
        self.ratchet.deinit(allocator);
        self.* = undefined;
    }

    /// Bob's side (`Account::create_inbound_session`), on the account that
    /// owns the one-time key: checks `their_identity` against the message,
    /// builds the session, decrypts the pre-key message's inner message and
    /// only then removes the one-time key (a fallback key stays). On any error
    /// nothing in the account changed. `pre` stays the caller's.
    ///
    /// CALLER DUTY: replaying a captured pre-key message builds a fresh session again whenever the key
    /// it names is still usable: a one-time key is consumed only by the first success, but a FALLBACK key
    /// is never consumed (vodozemac behaves the same). Before replacing a stored session for that peer,
    /// check `matches(pre)` on it and, on a match, decrypt through the stored session
    /// (`decrypt`) instead of calling this; and rotate fallback keys (`generateFallbackKey`,
    /// `forgetFallbackKey`) so a replay window closes.
    pub fn createInbound(
        account: *Account,
        allocator: Allocator,
        their_identity: *const [key_length]u8,
        pre: *const wire.PreKeyMessage,
        io: std.Io,
        out: *Session,
    ) InboundError!InboundResult {
        return burn.run(burn.decrypt_burn, InboundError!InboundResult, createInboundBody, .{ account, allocator, their_identity, pre, io, out });
    }

    fn createInboundBody(
        account: *Account,
        allocator: Allocator,
        their_identity: *const [key_length]u8,
        pre: *const wire.PreKeyMessage,
        io: std.Io,
        out: *Session,
    ) InboundError!InboundResult {
        if (!std.mem.eql(u8, their_identity, &pre.identity_key)) return error.MismatchedIdentityKey;
        const otk_secret = account.findOneTimeSecret(&pre.one_time_key) orelse return error.MissingOneTimeKey;
        var s: [96]u8 = undefined;
        defer std.crypto.secureZero(u8, &s);
        s[0..32].* = try dh(otk_secret, &pre.identity_key);
        s[32..64].* = try dh(&account.identity.secret_key, &pre.base_key);
        s[64..96].* = try dh(otk_secret, &pre.base_key);
        var rk: [32]u8 = undefined;
        var ck: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &rk);
        defer std.crypto.secureZero(u8, &ck);
        expand(&s, &rk, &ck);
        var sess: Session = undefined;
        sess.keys = .{ .identity_key = pre.identity_key, .base_key = pre.base_key, .one_time_key = pre.one_time_key };
        Ratchet.initReceiverFromChain(&rk, &ck, .{}, pre.message.ratchet_key, io, &sess.ratchet) catch return error.NonContributoryKey;
        errdefer sess.ratchet.deinit(allocator);
        const plaintext = try sess.decryptNormal(allocator, &pre.message, io);
        // The key is consumed only now: a forged pre-key message cannot burn it.
        _ = account.removeOneTimeKey(&pre.one_time_key);
        out.* = sess;
        return .{ .plaintext = plaintext };
    }

    /// `session_id`: SHA-256 of the three keys.
    pub fn sessionId(self: *const Session) [Sha256.digest_length]u8 {
        return self.keys.sessionId();
    }

    /// `session_id` as vodozemac prints it (unpadded base64, 43 characters).
    pub fn sessionIdBase64(self: *const Session, out: *[session_id_base64_length]u8) void {
        const id = self.sessionId();
        _ = b64.standard_no_pad.encode(out, &id);
    }

    /// Whether `pre` was made with this session's keys (libolm
    /// `matches_inbound_session`; vodozemac 0.12.0 has no such method, its
    /// callers compare session ids, which is the same test). Call it BEFORE `createInbound` replaces a
    /// stored session: a replayed pre-key message would otherwise reset the conversation.
    // secret-api-ok: compares PUBLIC keys only; the secret fields of self are never read.
    pub fn matches(self: *const Session, pre: *const wire.PreKeyMessage) bool {
        const k: SessionKeys = .{ .identity_key = pre.identity_key, .base_key = pre.base_key, .one_time_key = pre.one_time_key };
        return self.keys.eql(&k);
    }

    /// `has_received_message`: a message from the other side was decrypted
    /// (or, for the responder, the session was created from one).
    pub fn hasReceivedMessage(self: *const Session) bool {
        return self.ratchet.chain_count > 0;
    }

    /// `Session::encrypt`: a pre-key message until the first message from the
    /// other side was decrypted, then a normal one. Heap-owned (`deinit`).
    // secret-api-ok: Ratchet.encrypt runs under burn.ratchet_burn (doubleratchet ratchet.zig); the rest copies public header fields into the wire message, which holds nothing secret.
    pub fn encrypt(self: *Session, allocator: Allocator, plaintext: []const u8) EncryptError!wire.OlmMessage {
        if (plaintext.len > wire.max_message_length - 256) return error.MessageTooLong;
        const m = try self.ratchet.encrypt(allocator, plaintext);
        defer allocator.free(m.mac); // the engine's MAC is copied into the message
        const msg: wire.Message = .{
            .ratchet_key = m.header.dh,
            .index = m.header.n,
            .ciphertext = m.ciphertext,
            .mac = m.mac[0..wire.mac_length].*,
        };
        if (self.hasReceivedMessage()) return .{ .normal = msg };
        return .{ .prekey = .{
            .one_time_key = self.keys.one_time_key,
            .base_key = self.keys.base_key,
            .identity_key = self.keys.identity_key,
            .message = msg,
        } };
    }

    /// `Session::decrypt`: authenticates, then decrypts; a pre-key message is
    /// decrypted through its inner message. Returns heap-owned plaintext. On
    /// any error the session is unchanged.
    // secret-api-ok: thin wrapper of Ratchet.decrypt, which runs under burn.decrypt_burn (doubleratchet ratchet.zig); the message is wire data.
    pub fn decrypt(self: *Session, allocator: Allocator, message: *const wire.OlmMessage, io: std.Io) doubleratchet.DecryptError![]u8 {
        return switch (message.*) {
            .prekey => |*p| self.decryptNormal(allocator, &p.message, io),
            .normal => |*m| self.decryptNormal(allocator, m, io),
        };
    }

    /// Decrypt a normal message (also the inner one of a pre-key message).
    pub fn decryptNormal(self: *Session, allocator: Allocator, m: *const wire.Message, io: std.Io) doubleratchet.DecryptError![]u8 {
        return self.ratchet.decrypt(allocator, .{ .dh = m.ratchet_key, .pn = 0, .n = m.index }, m.ciphertext, &m.mac, io);
    }

    // ── persistence ───────────────────────────────────────────────────────

    pub const format_version: u8 = 1;
    pub const DecodeError = error{InvalidSession} || Allocator.Error;
    pub const EncodeError = error{NoSpaceLeft};
    pub const max_encoded_length: usize = 1 + 3 * key_length + Ratchet.max_encoded_length;

    pub fn encodedLength(self: *const Session) usize {
        return 1 + 3 * key_length + self.ratchet.encodedLength();
    }

    /// `version(1) ‖ identity_key(32) ‖ base_key(32) ‖ one_time_key(32) ‖` the
    /// doubleratchet version-2 state of `olm_suite`. SECRET bytes (root and
    /// chain keys, skipped message keys): encrypt at rest, zero the buffer.
    pub fn toBytes(self: *const Session, out: []u8) Session.EncodeError![]u8 {
        return burn.run(burn.session_burn, Session.EncodeError![]u8, toBytesBody, .{ self, out });
    }

    fn toBytesBody(self: *const Session, out: []u8) Session.EncodeError![]u8 {
        const total = self.encodedLength();
        if (out.len < total) return error.NoSpaceLeft;
        out[0] = format_version;
        out[1..33].* = self.keys.identity_key;
        out[33..65].* = self.keys.base_key;
        out[65..97].* = self.keys.one_time_key;
        const r = self.ratchet.toBytes(out[97..]) catch return error.NoSpaceLeft;
        return out[0 .. 97 + r.len];
    }

    pub const SealedDecodeError = pickle.OpenError || Session.DecodeError;

    /// Exact length of `toSealedBytes`' output.
    pub fn sealedLength(self: *const Session) usize {
        return pickle.overhead + self.encodedLength();
    }

    /// `toBytes` sealed under `key` (ChaCha20-Poly1305, fresh random nonce,
    /// layout in `pickle.zig`), encrypted in place in `out`.
    pub fn toSealedBytes(self: *const Session, io: std.Io, key: *const pickle.PickleKey, out: []u8) Session.EncodeError![]u8 {
        const total = self.sealedLength();
        if (out.len < total) return error.NoSpaceLeft;
        _ = try self.toBytes(out[pickle.body_offset..][0..self.encodedLength()]);
        pickle.sealInPlace(io, key, .session, out[0..total]);
        return out[0..total];
    }

    /// Opens a `toSealedBytes` pickle: frame and tag first, then `fromBytes`.
    /// The plaintext lives in a heap buffer of the input's size, wiped before free.
    pub fn fromSealedBytes(allocator: Allocator, bytes: []const u8, key: *const pickle.PickleKey, out: *Session) Session.SealedDecodeError!void {
        const n = try pickle.plainLength(bytes, .session);
        const plain = try allocator.alloc(u8, n);
        defer {
            std.crypto.secureZero(u8, plain);
            allocator.free(plain);
        }
        try pickle.open(bytes, key, .session, plain);
        return fromBytes(allocator, plain, out);
    }

    /// Strict inverse of `toBytes`.
    pub fn fromBytes(allocator: Allocator, bytes: []const u8, out: *Session) Session.DecodeError!void {
        return burn.run(burn.session_burn, Session.DecodeError!void, fromBytesBody, .{ allocator, bytes, out });
    }

    fn fromBytesBody(allocator: Allocator, bytes: []const u8, out: *Session) Session.DecodeError!void {
        if (bytes.len < 97 or bytes[0] != format_version) return error.InvalidSession;
        var r: Ratchet = undefined;
        Ratchet.fromBytes(allocator, bytes[97..], &r) catch |e| switch (e) {
            error.InvalidState => return error.InvalidSession,
            error.OutOfMemory => return error.OutOfMemory,
        };
        out.* = .{
            .keys = .{ .identity_key = bytes[1..33].*, .base_key = bytes[33..65].*, .one_time_key = bytes[65..97].* },
            .ratchet = r,
        };
    }
};
