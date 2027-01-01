// SPDX-License-Identifier: MIT

//! SSH-2.0 client transport layer (RFC 4253) — part 1 of a larger eventual
//! `ssh` module (userauth/RFC 4252 and channels/RFC 4254 are later parts,
//! stubbed in `root.zig` but not implemented here).
//!
//! Implements: version exchange (§4.2), KEXINIT negotiation (§7.1) including
//! RFC 8308 extension negotiation (`ext-info-c` and SSH_MSG_EXT_INFO's
//! `server-sig-algs`, kept on `Transport.server_sig_algs`),
//! curve25519-sha256 (RFC 8731) key exchange, the RFC 4253 §6 Binary Packet
//! Protocol, RFC 4253 §7.2 key derivation, and the two ciphers
//! `chacha20-poly1305@openssh.com` (OpenSSH `PROTOCOL.chacha20poly1305`) and
//! `aes256-ctr` + `hmac-sha2-256`. Clean-room from the RFCs; crypto from
//! `std.crypto` plus the sibling `rsa` module for `rsa-sha2-*` host keys.
//!
//! Transport-agnostic by design (same shape as the sibling `opcua` module's
//! `Connection`): `Transport.init` takes an already-connected
//! `std.Io.Reader`/`std.Io.Writer` pair — this module never opens a socket
//! itself.

const std = @import("std");
const burn = @import("burn.zig");
const builtin = @import("builtin");
const messages = @import("messages.zig");
const rsa = @import("rsa");
const keys = @import("keys.zig");
const montint = @import("montint");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): the fuzz corpus seed
/// helpers, in the format `std.testing.Smith` actually reads.
const testkit = @import("testkit");
const srv = @import("server.zig");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha512 = std.crypto.hash.sha2.Sha512;
const X25519 = std.crypto.dh.X25519;
const Ed25519 = std.crypto.sign.Ed25519;
const mldsa_ed25519 = @import("mldsa_ed25519.zig");
const mldsa_p384 = @import("mldsa_p384.zig");
const certs = @import("certs.zig");
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Sha384 = std.crypto.hash.sha2.Sha384;
const P256 = @import("p256").P256;
const P384 = @import("p384").P384;
const p521 = @import("p521");
const EcdsaP521 = p521.EcdsaP521Sha512;
const Aes128 = std.crypto.core.aes.Aes128;
const aes192 = @import("aes192");
const Aes192 = aes192.Aes192;
const Aes256 = std.crypto.core.aes.Aes256;
const Aes256Gcm = @import("aesgcm").Aes256Gcm; // zig-libs aesgcm (std AES-GCM is 2.6x slower on Zig 0.17, #36256)
const Aes128Gcm = @import("aesgcm").Aes128Gcm;
const MLKem768 = @import("mlkem").MLKem768;
const MLKem1024 = @import("mlkem").MLKem1024;
const ChaCha = std.crypto.stream.chacha.ChaCha20With64BitNonce;
const Poly1305 = std.crypto.onetimeauth.Poly1305;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;
const HmacSha1 = std.crypto.auth.hmac.HmacSha1;
const Sha1 = std.crypto.hash.Sha1;
const des = @import("des");

/// The sibling `rsa` module's public-key type — referenced here so a
/// `HostKeyVerifier` implementation can parse an `rsa-sha2-*` host key with
/// `rsa.PublicKey.fromBytes` and verify its signature with
/// `rsa.verifyPkcs1v15`, per RFC 8332.
pub const RsaPublicKey = rsa.PublicKey;

pub const TransportError = std.Io.Reader.Error || std.Io.Writer.Error ||
    std.mem.Allocator.Error || error{
    ProtocolError,
    VersionExchangeFailed,
    KexFailed,
    HostKeyVerificationFailed,
    UnsupportedAlgorithm,
    MacVerificationFailed,
    PacketTooLarge,
    StringTooLarge,
    /// This direction has sent or received `max_packets_per_direction`
    /// packets under ONE set of keys. `Transport` re-keys long before that
    /// (`Transport.rekey_limit_packets`); reaching it means the peer would
    /// not re-key, so the connection is refused rather than continued into
    /// nonce reuse. See `max_packets_per_direction`.
    SequenceNumberExhausted,
    /// The peer sent SSH_MSG_DISCONNECT in the middle of a key exchange.
    /// RFC 4253 §7.1 allows it there (it is a transport-generic message);
    /// OpenSSH does it when its session ends while a re-exchange it started
    /// is still pending. Outside an exchange the DISCONNECT packet is
    /// returned to the caller by `Transport.recvPacket` instead.
    PeerDisconnected,
};

/// Hard ceiling on packets per direction under one set of keys.
///
/// `chacha20-poly1305@openssh.com` — this module's FIRST-preference cipher —
/// derives its ChaCha20 nonce from nothing but the 32-bit SSH sequence
/// number (`seqNonce`), and RFC 4253 §6.4 says that number wraps. At wrap the
/// nonce repeats under the same `key_main`, so the Poly1305 one-time key
/// repeats: two packets authenticated under one one-time key give up that
/// key, and the ChaCha20 keystream at counter 1 repeats as well. That is
/// key recovery and forgery, not merely replay.
///
/// The real fix is rekeying (RFC 4253 §9): `Transport` starts a new key
/// exchange once `rekey_limit_packets`/`rekey_limit_bytes` is reached, which
/// replaces `key_main` and with it every nonce. This constant stays as the
/// backstop for a peer that never completes one: the connection is refused
/// at the ceiling instead of quietly crossing into nonce reuse. The count is
/// per key (`under_key`), not the sequence number itself — RFC 4253 §6.4 lets
/// the sequence number wrap, and across a rekey (without strict KEX) it does
/// continue.
///
/// 2^31 is OpenSSH's own rekey threshold for this cipher, i.e. half the
/// distance to the wrap — the same margin, applied as a stop rather than a
/// renegotiation. It also covers the two AES modes, whose nonces are safe at
/// this scale (GCM has a 64-bit invocation counter, CTR a continuous 128-bit
/// block counter) but whose sequence numbers still feed the HMAC.
pub const max_packets_per_direction: u32 = 1 << 31;

/// Advance one direction's sequence number (RFC 4253 §6.4: it wraps),
/// refusing a packet beyond `max_packets_per_direction` under one key.
fn bumpSequence(seq: *u32, under_key: *u32) TransportError!void {
    if (under_key.* >= max_packets_per_direction) return error.SequenceNumberExhausted;
    under_key.* += 1;
    seq.* +%= 1;
}

/// Our identification `softwareversion` (RFC 4253 §4.2).
pub const software_version = "zig_ssh_0.1";

// ── algorithm name-lists (RFC 4253 §7.1 negotiation; RFC 8731 curve25519) ──

/// KEX methods this client offers, most-preferred first.
///
/// `mlkem768x25519-sha256` (OpenSSH `PROTOCOL`, draft-kampanakis-curdle-ssh-
/// pq-ke — the post-quantum X25519+ML-KEM-768 hybrid, OpenSSH's current
/// default) is listed FIRST so it is what we offer by default, matching
/// OpenSSH 10.x. The classical fallbacks follow in OpenSSH 10.7's order
/// (`myproposal.h` 1.89, 2026-12-10): `ecdh-sha2-nistp384` / `-nistp521`
/// (RFC 5656 §4) before the 256-bit curves, `curve25519-sha256` (RFC 8731)
/// and `ecdh-sha2-nistp256`, which NIST's transition schedule of 2026-12-30
/// deprecates; Go still puts curve25519 first. Last the MODP groups,
/// `diffie-hellman-group14-sha256` (RFC 4253 §8.1 + RFC 3526 §3, SHA-256) /
/// `diffie-hellman-group16-sha512` (RFC 3526 §5, SHA-512).
/// `pickFirst`/`negotiate` walk this list in order; every entry has a
/// working KEX implementation (`mlkem768x25519Kex` / `curve25519Kex` /
/// `ecdhNistKex` / `dhGroupKex`).
pub const kex_algorithms = [_][]const u8{
    "mlkem768x25519-sha256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha256",
    "diffie-hellman-group16-sha512",
};

/// Host-key algorithms this client accepts for server authentication, in
/// preference order (RFC 4253 §7.1: the client's order decides when the
/// server holds several host keys): the plain-key half of OpenSSH 10.7's list
/// (`myproposal.h` 1.89, 2026-12-10), without its FIDO names. Both ML-DSA
/// composites, then P-384 and P-521, then the 256-bit curves (Ed25519 ahead
/// of P-256), RSA last with SHA-512 ahead of SHA-256.
///
/// A server that holds several keys shows the first type of this list that it
/// has, which need not be the one a client has on file. A `HostKeyVerifier`
/// with `knownFn` (those of `knownhosts.zig` have it) moves the types it has
/// on file to the front; one without it has to be ready for any type listed.
///
/// Verifying a composite is std's ML-DSA on the stack, about 130 KiB for
/// ML-DSA-44 and 370 KiB for ML-DSA-87 (over 1.5 MiB in Debug), and it is the
/// server that says which key it has: a client on a smaller stack leaves
/// those names out of `Algorithms.host_keys`.
pub const server_host_key_algorithms = [_][]const u8{
    mldsa_ed25519.name,
    mldsa_p384.name,
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "rsa-sha2-512",
    "rsa-sha2-256",
};

/// Symmetric ciphers this client offers (same list both directions).
///
/// `aes256-gcm@openssh.com` / `aes128-gcm@openssh.com` (RFC 5647 + the
/// OpenSSH AES-GCM convention: the 4-byte packet-length field is AAD, not
/// encrypted; a 16-byte GCM tag replaces a separate MAC) are AEAD ciphers,
/// same as `chacha20-poly1305@openssh.com`; all install a real
/// `CipherState` variant with a working `readPacket`/`writePacket` branch.
pub const encryption_algorithms = [_][]const u8{
    "chacha20-poly1305@openssh.com",
    "aes256-ctr",
    "aes256-gcm@openssh.com",
    "aes128-gcm@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
};

/// MAC algorithms this client offers. Not used with
/// `chacha20-poly1305@openssh.com` (which is self-authenticating via
/// Poly1305) — only relevant when `aes256-ctr` (or another non-AEAD cipher)
/// is negotiated.
pub const mac_algorithms = [_][]const u8{
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
};

/// Key exchanges implemented but not offered unless the caller names them in
/// `Algorithms`: the RFC 10042 hybrids of ML-KEM with a NIST curve, for a
/// deployment that may not use X25519. Both roles.
pub const optional_kex_algorithms = [_][]const u8{
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
};

/// Legacy algorithms, implemented but never offered or accepted unless the
/// caller names them in `Algorithms` — the counterpart of Go x/crypto/ssh's
/// `InsecureAlgorithms()` (`insecureKexAlgos`, `insecureCiphers`,
/// `insecureMACs`, `insecureHostKeyAlgos`). They exist to reach old servers
/// and devices; each is weak for a documented reason (SHA-1 collisions, a
/// 1024-bit MODP group, CBC's padding-oracle history, 3DES's 64-bit block).
/// Every list here is part of the matching `supported_*` ceiling and of no
/// default.
///
/// `diffie-hellman-group1-sha1` (RFC 4253 §8.1, the RFC 2409 §6.2 1024-bit
/// Oakley group 2), `diffie-hellman-group14-sha1` (RFC 4253 §8.2) and
/// `diffie-hellman-group-exchange-sha1` (RFC 4419): the exchange hash and the
/// KDF run on SHA-1. Both roles.
pub const insecure_kex_algorithms = [_][]const u8{
    "diffie-hellman-group14-sha1",
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group1-sha1",
};
/// `aes128-cbc` / `aes192-cbc` / `aes256-cbc` (RFC 4253 §6.3, RFC 4344 for
/// the AES names) and `3des-cbc` (RFC 4253 §6.3, three-key EDE via the `des`
/// module), each with one of `mac_algorithms` or `insecure_mac_algorithms`.
/// Both roles.
pub const insecure_encryption_algorithms = [_][]const u8{
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "3des-cbc",
};
/// `hmac-sha1` (RFC 4253 §6.4) and `hmac-sha1-96` (its first 12 bytes; the
/// key stays 20 bytes). Both roles.
pub const insecure_mac_algorithms = [_][]const u8{
    "hmac-sha1",
    "hmac-sha1-96",
};
/// `ssh-rsa` host keys signed with RSA PKCS#1 v1.5 over SHA-1 (RFC 4253
/// §6.6). The client verifies it; a server here never signs with it, and the
/// server's `publickey` check never accepts it (see SPEC § Compared with).
pub const insecure_host_key_algorithms = [_][]const u8{
    "ssh-rsa",
};

/// Compression methods this client offers. Only `none` — this module never
/// implements compression.
pub const compression_algorithms = [_][]const u8{
    "none",
};

// ── runtime-configurable algorithm lists ───────────────────────────────────

/// Every KEX method this module implements — what `Algorithms.kex` may name.
/// The lists above are the DEFAULT offers; these are the ceiling: the
/// defaults plus `optional_kex_algorithms` and the legacy `insecure_*` names,
/// which only an explicit `Algorithms` list turns on.
pub const supported_kex_algorithms = kex_algorithms ++ optional_kex_algorithms ++ insecure_kex_algorithms;
/// Every host-key algorithm a client here can verify (`Algorithms.host_keys`):
/// the plain defaults plus the OpenSSH host CERTIFICATE algorithms
/// (`certs.algorithm_names`). Certificates are an opt-in, not a default: a
/// server that holds one would present it to every client offering the
/// name, and a verifier that knows only plain keys (`knownhosts.KnownHosts`,
/// `FixedHostKey`) would then refuse the connection. A caller that checks
/// certificates (`certs.CertChecker.hostKeyVerifier`) lists them in
/// `Algorithms.host_keys`, usually ahead of the plain names (OpenSSH and Go
/// put them first).
pub const supported_host_key_algorithms = server_host_key_algorithms ++ certs.algorithm_names ++ insecure_host_key_algorithms;
/// Every cipher implemented by `buildCipher` (`Algorithms.ciphers`).
pub const supported_encryption_algorithms = encryption_algorithms ++ insecure_encryption_algorithms;
/// Every MAC implemented for a non-AEAD cipher (`Algorithms.macs`).
pub const supported_mac_algorithms = mac_algorithms ++ insecure_mac_algorithms;

fn supportedHostKeyIndex(name: []const u8) ?usize {
    for (supported_host_key_algorithms, 0..) |s, i| if (std.mem.eql(u8, s, name)) return i;
    return null;
}

/// The caller's algorithm preferences for one connection, most-preferred
/// first — the counterpart of Go x/crypto/ssh `Config.KeyExchanges` /
/// `Ciphers` / `MACs` and `ClientConfig.HostKeyAlgorithms`. Set
/// `Transport.algorithms` before the handshake; every key exchange of the
/// connection (re-exchanges included) offers and negotiates from it.
///
/// Each list must be non-empty, free of duplicates, and name only entries of
/// the matching `supported_*` list; anything else is refused with
/// `error.UnsupportedAlgorithm` before our KEXINIT is sent (Go likewise
/// refuses an unknown name in its config rather than dropping it). The
/// slices are borrowed for the transport's lifetime; the negotiated names
/// recorded in `Transport.negotiated` are always this module's own constants,
/// never slices into them.
///
/// `host_keys` is the client's list of host-key algorithms it accepts, in the
/// order offered but for those the host-key policy has a key on file for,
/// which go first (`HostKeyVerifier.knownFn`), in a list of the caller's own
/// too: name only the types you accept, not the ones you would rather have.
/// A server offers the algorithms of the host keys it holds
/// (`server.ServerConfig.host_keys`) and ignores it.
pub const Algorithms = struct {
    kex: []const []const u8 = &kex_algorithms,
    host_keys: []const []const u8 = &server_host_key_algorithms,
    ciphers: []const []const u8 = &encryption_algorithms,
    macs: []const []const u8 = &mac_algorithms,

    /// `error.UnsupportedAlgorithm` unless every list is non-empty, has no
    /// duplicate, and names only supported algorithms.
    pub fn validate(self: Algorithms) TransportError!void {
        try validateList(self.kex, &supported_kex_algorithms);
        try validateList(self.host_keys, &supported_host_key_algorithms);
        try validateList(self.ciphers, &supported_encryption_algorithms);
        try validateList(self.macs, &supported_mac_algorithms);
    }
};

fn validateList(list: []const []const u8, supported: []const []const u8) TransportError!void {
    if (list.len == 0) return error.UnsupportedAlgorithm;
    for (list, 0..) |name, i| {
        if (canonicalName(supported, name) == null) return error.UnsupportedAlgorithm;
        for (list[0..i]) |prev| {
            if (std.mem.eql(u8, prev, name)) return error.UnsupportedAlgorithm;
        }
    }
}

/// `name`'s entry in `supported` — the module's own constant, which outlives
/// any caller-provided list or decoded KEXINIT — or `null`.
pub fn canonicalName(supported: []const []const u8, name: []const u8) ?[]const u8 {
    for (supported) |s| {
        if (std.mem.eql(u8, s, name)) return s;
    }
    return null;
}

// ── RFC 8308 extension negotiation ─────────────────────────────────────────

/// RFC 8308 §2.1 indicator a CLIENT appends to its KEXINIT `kex_algorithms`
/// to say "I will accept SSH_MSG_EXT_INFO from you".
pub const ext_info_c = "ext-info-c";

/// RFC 8308 §2.1 indicator a SERVER appends to its KEXINIT `kex_algorithms`.
/// The two names differ precisely so that neither can ever be *negotiated* as
/// a key-exchange method (§2.2: if one were, "the parties MUST disconnect").
/// Here that is structural rather than checked: `kex_algorithms` above — the
/// list `negotiate` and its server-side mirror actually match against —
/// contains neither name, and the indicator is appended only while ENCODING
/// our KEXINIT (`offeredKexAlgorithms`). The test "the RFC 8308 indicators are
/// never negotiable" pins that.
pub const ext_info_s = "ext-info-s";

/// The public-key SIGNATURE algorithms this module can verify in an RFC 4252
/// §7 `publickey` request — i.e. exactly what a server here may advertise in
/// RFC 8308 §3.1 `server-sig-algs`.
///
/// Deliberately NOT `server_host_key_algorithms`, which happens to hold the
/// same four names for a different reason (which HOST keys a client will
/// accept during KEX). The single source of truth for "can this be verified"
/// is `keyBlobTypeFor` + `verifySignature`, and the test "server-sig-algs
/// names exactly what the verifier accepts" ties this list to them in both
/// directions, so adding an algorithm to one without the other fails the
/// build's test step rather than putting a name on the wire that the server
/// would then reject.
///
/// Ordered strongest-hash-first for the one key type where the name does not
/// determine the key (`ssh-rsa` blobs are signed either `rsa-sha2-512` or
/// `rsa-sha2-256`): a client picking from this list gets SHA-512. RFC 8308
/// §3.1 attaches no meaning to the order on the wire.
pub const public_key_algorithms = [_][]const u8{
    "ssh-ed25519",
    mldsa_ed25519.name,
    mldsa_p384.name,
    "rsa-sha2-512",
    "rsa-sha2-256",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
};

/// OpenSSH strict key exchange (`PROTOCOL` §1.9, the Terrapin
/// countermeasure, CVE-2023-48795): pseudo-algorithms a client/server appends
/// to the `kex_algorithms` of its FIRST KEXINIT. When both sides sent theirs,
/// (a) the initial key exchange tolerates no message outside it — not even
/// SSH_MSG_IGNORE — and (b) both sequence numbers restart at 0 after every
/// SSH_MSG_NEWKEYS. (b) is what defeats the prefix-truncation attack: an
/// attacker who injects a packet before NEWKEYS shifts the receiver's
/// sequence number, and with the reset that shift no longer survives into the
/// encrypted phase. Like the RFC 8308 indicators, neither name is ever in
/// `kex_algorithms`, so neither can be negotiated as a method.
pub const kex_strict_c = "kex-strict-c-v00@openssh.com";
pub const kex_strict_s = "kex-strict-s-v00@openssh.com";

/// Entries in the `kex_algorithms` name-list we SEND on the first KEXINIT:
/// the real methods plus the RFC 8308 indicator and the strict-KEX one.
pub const offered_kex_len = supported_kex_algorithms.len + 2;

/// Which key exchange of the connection a KEXINIT belongs to. Only the first
/// carries the pseudo-algorithms: RFC 8308 §2.1 and OpenSSH `PROTOCOL` both
/// give them meaning in the initial KEXINIT alone.
pub const KexRound = enum { initial, rekey };

/// Our own KEXINIT `kex_algorithms` name-list: on the initial KEXINIT with
/// the RFC 8308 §2.1 indicator for `role` and the strict-KEX one appended,
/// on a re-exchange just the methods. Written into `out`.
///
/// Sending the RFC 8308 indicator is what makes this side "prepared to accept an
/// SSH_MSG_EXT_INFO message from the peer" (§2.2) — so both `clientHandshake`
/// and `server.serverHandshake` must actually handle one after it, which they
/// do in `Transport.requestService` / `userauth.awaitAuthReply` (client) and
/// by ignoring an unsolicited one (server).
///
/// `methods` is the caller's `Algorithms.kex` (validated: no duplicates, so
/// it fits `out`); a longer list is cut to what fits.
pub fn offeredKexAlgorithms(out: *[offered_kex_len][]const u8, methods: []const []const u8, role: enum { client, server }, round: KexRound) []const []const u8 {
    // `usize`, not inferred: `@min` with a comptime-known bound narrows its
    // result to the smallest type holding it (`u3` for 7 methods), and the
    // `n + 1` below then overflowed the day the list reached 7.
    const n: usize = @min(methods.len, supported_kex_algorithms.len);
    @memcpy(out[0..n], methods[0..n]);
    if (round == .rekey) return out[0..n];
    out[n] = switch (role) {
        .client => ext_info_c,
        .server => ext_info_s,
    };
    out[n + 1] = switch (role) {
        .client => kex_strict_c,
        .server => kex_strict_s,
    };
    return out[0 .. n + 2];
}

/// Did the peer's KEXINIT `kex_algorithms` carry `indicator` (RFC 8308 §2.1)?
///
/// The gate on sending SSH_MSG_EXT_INFO at all: §2.2 permits it only to a peer
/// that advertised the indicator for its own role, and such a peer must see
/// NOTHING otherwise — not an empty EXT_INFO — because to it message 7 is an
/// unknown transport message. Callers pass the indicator for the peer's role,
/// never their own: a server looks for `ext_info_c`.
///
/// Exact name comparison, not a prefix or substring one — `ext-info-c` and
/// `ext-info-s` share eight characters and differ only in the one that decides
/// the role.
pub fn offersExtInfo(peer_kex_algorithms: []const []const u8, indicator: []const u8) bool {
    for (peer_kex_algorithms) |name| {
        if (std.mem.eql(u8, name, indicator)) return true;
    }
    return false;
}

/// RFC 8308 §3.1 `server-sig-algs`, as a client keeps it: the peer's name-list
/// reduced, at parse time, to which of OUR `public_key_algorithms` the server
/// said it accepts.
///
/// Reducing on receipt rather than storing the raw list is what lets this be
/// a plain value on `Transport` with no allocator and no lifetime: OpenSSH's
/// own `server-sig-algs` is ~600 bytes of names (certificate and FIDO key
/// types this module cannot sign with at all), and every one of them that is
/// not in `public_key_algorithms` is information a client here can do nothing
/// with. Nothing is truncated — an unrecognized name is *decided about*, not
/// dropped for lack of room (RFC 8308 §2.5: "MUST ignore unrecognized").
pub const ServerSigAlgs = struct {
    accepted: [public_key_algorithms.len]bool = @splat(false),

    /// Does the server accept `algorithm` for `publickey` authentication?
    /// False for a name this module cannot sign with either way.
    pub fn accepts(self: ServerSigAlgs, algorithm: []const u8) bool {
        for (public_key_algorithms, self.accepted) |name, ok| {
            if (ok and std.mem.eql(u8, name, algorithm)) return true;
        }
        return false;
    }

    /// The first of `candidates` (caller's preference order) the server
    /// accepts, or null if it accepts none of them.
    pub fn pick(self: ServerSigAlgs, candidates: []const []const u8) ?[]const u8 {
        for (candidates) |c| {
            if (self.accepts(c)) return c;
        }
        return null;
    }
};

/// Decode an SSH_MSG_EXT_INFO payload (RFC 8308 §2.3: `byte 7 || uint32
/// nr-extensions || nr-extensions * (string name || string value)`), keeping
/// only `server-sig-algs`. `payload` includes the message-type byte.
///
/// Returns null when the message carried no `server-sig-algs` — a legal
/// EXT_INFO (§2.5 requires ignoring extensions we do not recognize, and there
/// is no minimum count), not an error.
pub fn parseExtInfo(payload: []const u8) TransportError!?ServerSigAlgs {
    // `pub`, so an outside caller may hand this a raw buffer. In-module
    // callers reach it only through a `msgType(pkt)` switch, and `msgType`
    // returns 0 for an empty payload, so the arm is unreachable with
    // `payload.len == 0` — but `payload[1..]` on an empty slice is a panic in
    // safe modes and, in ReleaseFast, a length computed as `0 - 1`: an
    // enormous slice handed to a Cursor that then trusts `b.len`.
    if (payload.len == 0) return error.ProtocolError;
    var c = messages.Cursor{ .b = payload[1..] };
    const count = try c.uint32();
    // No separate bound on `count` is needed: every iteration reads two
    // `Cursor.string`s out of a fixed payload, so a count larger than the
    // message can hold ends the loop with `error.ProtocolError` on the first
    // read past the end — the peer's uint32 sizes nothing.
    var i: u32 = 0;
    while (i < count) : (i += 1) {
        const name = try c.string();
        const value = try c.string();
        if (!std.mem.eql(u8, name, "server-sig-algs")) continue;
        var out: ServerSigAlgs = .{};
        var it = std.mem.splitScalar(u8, value, ',');
        while (it.next()) |algo| {
            for (public_key_algorithms, &out.accepted) |known, *ok| {
                if (std.mem.eql(u8, algo, known)) ok.* = true;
            }
        }
        return out;
    }
    return null;
}

/// Encode an SSH_MSG_EXT_INFO carrying exactly one extension, RFC 8308 §3.1
/// `server-sig-algs` with `algorithms` as its name-list.
pub fn encodeServerSigAlgs(w: *std.Io.Writer, algorithms: []const []const u8) TransportError!void {
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_EXT_INFO));
    var nb: [4]u8 = undefined;
    std.mem.writeInt(u32, &nb, 1, .big);
    try w.writeAll(&nb);
    try messages.writeString(w, "server-sig-algs");
    try messages.writeNameList(w, algorithms);
}

// ── entropy ────────────────────────────────────────────────────────────────

/// Where key material, KEXINIT cookies and packet padding come from. Never a
/// user-space PRNG of this module's own — key material depends on real
/// entropy. Panics (does not silently degrade) if the source is unavailable,
/// matching how the rest of this repo treats a CSPRNG failure.
pub const Entropy = union(enum) {
    /// getrandom(2), directly. The default, so a transport needs no `std.Io`.
    os,
    /// `Io.randomSecure`. A deterministic `Io` (a simulator) then reproduces
    /// a whole session from its seed, key exchange included; with
    /// `std.Io.Threaded` it is the same getrandom(2).
    io: std.Io,

    pub fn fill(self: Entropy, buf: []u8) void {
        switch (self) {
            .os => fillRandom(buf),
            .io => |io| io.randomSecure(buf) catch @panic("entropy unavailable"),
        }
    }
};

fn fillRandom(buf: []u8) void {
    if (builtin.os.tag != .linux)
        @compileError("fillRandom: only the Linux getrandom(2) entropy path is wired up in part 1");
    var off: usize = 0;
    while (off < buf.len) {
        const rc = std.os.linux.getrandom(buf.ptr + off, buf.len - off, 0);
        const signed: isize = @bitCast(rc);
        if (signed < 0) {
            if (signed == -@as(isize, @backingInt(std.os.linux.E.INTR))) continue;
            @panic("getrandom failed");
        }
        off += @intCast(signed);
    }
}

// ── KEXINIT (RFC 4253 §7.1) ─────────────────────────────────────────────────

/// SSH_MSG_KEXINIT payload (RFC 4253 §7.1): the algorithm-negotiation
/// name-lists both sides exchange before key exchange proper.
pub const KexInit = struct {
    /// 16 random bytes (RFC 4253 §7.1 "cookie"), makes replaying an old
    /// KEXINIT distinguishable.
    cookie: [16]u8,
    kex_algorithms: []const []const u8,
    server_host_key_algorithms: []const []const u8,
    encryption_algorithms_client_to_server: []const []const u8,
    encryption_algorithms_server_to_client: []const []const u8,
    mac_algorithms_client_to_server: []const []const u8,
    mac_algorithms_server_to_client: []const []const u8,
    compression_algorithms_client_to_server: []const []const u8,
    compression_algorithms_server_to_client: []const []const u8,
    languages_client_to_server: []const []const u8,
    languages_server_to_client: []const []const u8,
    first_kex_packet_follows: bool,
    reserved: u32,

    /// Encode this KEXINIT as an SSH_MSG_KEXINIT payload (RFC 4253 §7.1).
    pub fn encode(self: KexInit, w: *std.Io.Writer) TransportError!void {
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXINIT));
        try w.writeAll(&self.cookie);
        try messages.writeNameList(w, self.kex_algorithms);
        try messages.writeNameList(w, self.server_host_key_algorithms);
        try messages.writeNameList(w, self.encryption_algorithms_client_to_server);
        try messages.writeNameList(w, self.encryption_algorithms_server_to_client);
        try messages.writeNameList(w, self.mac_algorithms_client_to_server);
        try messages.writeNameList(w, self.mac_algorithms_server_to_client);
        try messages.writeNameList(w, self.compression_algorithms_client_to_server);
        try messages.writeNameList(w, self.compression_algorithms_server_to_client);
        try messages.writeNameList(w, self.languages_client_to_server);
        try messages.writeNameList(w, self.languages_server_to_client);
        try w.writeByte(if (self.first_kex_packet_follows) 1 else 0);
        var rbuf: [4]u8 = undefined;
        std.mem.writeInt(u32, &rbuf, self.reserved, .big);
        try w.writeAll(&rbuf);
    }

    /// Decode a peer's SSH_MSG_KEXINIT payload from `r` (the message-type
    /// byte already consumed by the caller). Every name-list field is owned
    /// by `gpa`; call `deinit(gpa)` on the result.
    pub fn decode(gpa: std.mem.Allocator, r: *std.Io.Reader) TransportError!KexInit {
        var self: KexInit = undefined;
        @memcpy(&self.cookie, try r.takeArray(16));
        self.kex_algorithms = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.kex_algorithms);
        self.server_host_key_algorithms = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.server_host_key_algorithms);
        self.encryption_algorithms_client_to_server = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.encryption_algorithms_client_to_server);
        self.encryption_algorithms_server_to_client = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.encryption_algorithms_server_to_client);
        self.mac_algorithms_client_to_server = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.mac_algorithms_client_to_server);
        self.mac_algorithms_server_to_client = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.mac_algorithms_server_to_client);
        self.compression_algorithms_client_to_server = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.compression_algorithms_client_to_server);
        self.compression_algorithms_server_to_client = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.compression_algorithms_server_to_client);
        self.languages_client_to_server = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.languages_client_to_server);
        self.languages_server_to_client = try readListOwned(gpa, r);
        errdefer freeList(gpa, self.languages_server_to_client);
        self.first_kex_packet_follows = (try r.takeByte()) != 0;
        self.reserved = try r.takeInt(u32, .big);
        return self;
    }

    /// Free every name-list field (only call on a `decode`d value — a value
    /// built from the module's `const` name-lists must NOT be freed).
    pub fn deinit(self: *const KexInit, gpa: std.mem.Allocator) void {
        freeList(gpa, self.kex_algorithms);
        freeList(gpa, self.server_host_key_algorithms);
        freeList(gpa, self.encryption_algorithms_client_to_server);
        freeList(gpa, self.encryption_algorithms_server_to_client);
        freeList(gpa, self.mac_algorithms_client_to_server);
        freeList(gpa, self.mac_algorithms_server_to_client);
        freeList(gpa, self.compression_algorithms_client_to_server);
        freeList(gpa, self.compression_algorithms_server_to_client);
        freeList(gpa, self.languages_client_to_server);
        freeList(gpa, self.languages_server_to_client);
    }
};

fn readListOwned(gpa: std.mem.Allocator, r: *std.Io.Reader) TransportError![]const []const u8 {
    var nl = try messages.readNameList(gpa, r);
    defer nl.deinit();
    var names: std.ArrayList([]const u8) = .empty;
    errdefer {
        for (names.items) |n| gpa.free(n);
        names.deinit(gpa);
    }
    var it = nl.iterator();
    while (it.next()) |name| {
        if (name.len == 0) continue; // empty list -> a single "" token
        try names.append(gpa, try gpa.dupe(u8, name));
    }
    return names.toOwnedSlice(gpa);
}

fn freeList(gpa: std.mem.Allocator, list: []const []const u8) void {
    for (list) |n| gpa.free(n);
    gpa.free(list);
}

// ── version exchange (RFC 4253 §4.2) ────────────────────────────────────────

/// The `SSH-<protoversion>-<softwareversion>[ <comments>]` identification
/// string this client sends (RFC 4253 §4.2).
pub const IdentificationString = struct {
    /// Always "2.0" — this module is an SSH-2.0-only client.
    protoversion: []const u8 = "2.0",
    /// e.g. "zig-ssh_0.1".
    softwareversion: []const u8,
    comments: ?[]const u8 = null,
};

/// Exchange identification strings (RFC 4253 §4.2). Returns the peer's raw
/// `SSH-2.0-...` line (CR LF stripped), allocated via `gpa` — caller frees.
/// Tolerates and discards any non-SSH preamble lines a server sends first.
pub fn exchangeVersions(
    gpa: std.mem.Allocator,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    local: IdentificationString,
) TransportError![]u8 {
    try w.writeAll("SSH-");
    try w.writeAll(local.protoversion);
    try w.writeAll("-");
    try w.writeAll(local.softwareversion);
    if (local.comments) |c| {
        try w.writeAll(" ");
        try w.writeAll(c);
    }
    try w.writeAll("\r\n");
    try w.flush();

    var line: [255]u8 = undefined;
    var attempts: usize = 0;
    while (attempts < 64) : (attempts += 1) {
        var len: usize = 0;
        // RFC 4253 §4.2 caps this line at 255 characters including CR LF.
        // The over-long bytes used to be discarded but still CONSUMED, one
        // `takeByte` at a time, with no budget — so an unauthenticated peer
        // that opens a socket and streams anything other than `\n` holds the
        // connection (and its task) open indefinitely, before KEXINIT, before
        // any cipher, before any credential. Truncating without stopping is
        // fail-open: the truncated string still goes into the exchange hash
        // as V_C/V_S, so the handshake would fail anyway — the read just
        // never got there. A per-read deadline does not cover it either, since
        // one byte per period defeats that; only refusing the line does.
        while (true) {
            const b = try r.takeByte();
            if (b == '\n') break;
            if (len == line.len) return error.VersionExchangeFailed;
            line[len] = b;
            len += 1;
        }
        var l: []const u8 = line[0..len];
        if (l.len > 0 and l[l.len - 1] == '\r') l = l[0 .. l.len - 1];
        if (std.mem.startsWith(u8, l, "SSH-")) return gpa.dupe(u8, l);
        // else: a pre-banner line — skip it (§4.2).
    }
    return error.VersionExchangeFailed;
}

// ── Binary Packet Protocol (RFC 4253 §6) ────────────────────────────────────

/// One SSH binary packet (RFC 4253 §6.1). `payload`/`padding`/`mac` are
/// slices into the caller-supplied scratch buffer passed to `readPacket`.
pub const Packet = struct {
    packet_length: u32,
    padding_length: u8,
    payload: []const u8,
    padding: []const u8,
    mac: []const u8,
};

/// `chacha20-poly1305@openssh.com` per-direction state (OpenSSH
/// `PROTOCOL.chacha20poly1305`). The 64-byte key material splits so the first
/// 32 bytes (`key_main`) key the payload+Poly1305 AEAD and the second 32
/// bytes (`key_header`) encrypt the 4-byte packet-length field; the 8-byte
/// big-endian sequence number is the per-packet ChaCha20 nonce.
pub const Chacha20Poly1305State = struct {
    key_main: [32]u8,
    key_header: [32]u8,
    /// RFC 4253 §6.4: 32-bit, wraps; carried across a rekey, except that
    /// strict KEX (`kex_strict_c`) restarts it at 0 after every NEWKEYS.
    sequence_number: u32,
    /// Packets processed under THIS key (the `max_packets_per_direction`
    /// backstop counts these, not the sequence number).
    under_key: u32 = 0,
};

/// The plaintext phase before the first SSH_MSG_NEWKEYS. Carries only the
/// sequence number, which the packets of the initial key exchange advance
/// like any other (and which seeds the first real cipher, RFC 4253 §6.4).
pub const NoneState = struct {
    sequence_number: u32 = 0,
    under_key: u32 = 0,
};

/// `aes128-ctr` / `aes256-ctr` (RFC 4344 §4) with `hmac-sha2-256` /
/// `hmac-sha2-512` (RFC 6668), either encrypt-and-MAC (RFC 4253 §6.4: the
/// MAC covers `seq || plaintext packet`) or the OpenSSH encrypt-then-MAC
/// variants `hmac-sha2-*-etm@openssh.com` (`PROTOCOL` §1.5: the length field
/// travels in clear and the MAC covers `seq || length || ciphertext`, checked
/// before anything is decrypted). Per-direction state. `enc_iv` is the
/// running 128-bit CTR counter, advanced one block per 16 encrypted bytes and
/// carried across packets (never reset).
///
/// The same state carries the legacy CBC ciphers (`insecure_encryption_algorithms`):
/// with `cbc` set, `enc_iv` is the CBC chaining value (the previous
/// ciphertext block, RFC 4253 §6.3: carried across packets), and `tdes`
/// selects three-key 3DES with its 8-byte block. Framing and MAC are the
/// same as CTR's; only the block size and the mode differ.
pub const AesCtrHmacState = struct {
    /// The first 16 (`aes128`), 24 (`aes192`, `tdes`) or all 32 (`aes256`)
    /// bytes are the key.
    enc_key: [32]u8,
    key_bits: enum { aes128, aes192, aes256, tdes },
    /// The first `blockLen()` bytes are the counter (CTR) or chaining value (CBC).
    enc_iv: [16]u8,
    /// The first `macLen()` bytes are the HMAC key (RFC 6668: key = output size).
    mac_key: [64]u8,
    mac: MacAlgorithm,
    etm: bool,
    /// See `Chacha20Poly1305State.sequence_number`.
    sequence_number: u32,
    under_key: u32 = 0,
    /// CBC instead of CTR (`aes*-cbc`, `3des-cbc`).
    cbc: bool = false,

    pub fn macLen(self: *const AesCtrHmacState) usize {
        return self.mac.len();
    }

    /// The cipher block size: 8 for 3DES, 16 for AES.
    pub fn blockLen(self: *const AesCtrHmacState) usize {
        return if (self.key_bits == .tdes) des.block_length else 16;
    }
};

/// The HMACs a non-AEAD cipher pairs with.
pub const MacAlgorithm = enum {
    hmac_sha2_256,
    hmac_sha2_512,
    /// Legacy (`insecure_mac_algorithms`).
    hmac_sha1,
    /// Legacy: HMAC-SHA1 cut to its first 12 bytes on the wire.
    hmac_sha1_96,

    /// The MAC's length on the wire.
    pub fn len(self: MacAlgorithm) usize {
        return switch (self) {
            .hmac_sha2_256 => HmacSha256.mac_length,
            .hmac_sha2_512 => HmacSha512.mac_length,
            .hmac_sha1 => HmacSha1.mac_length,
            .hmac_sha1_96 => 12,
        };
    }

    /// The HMAC key length: the full output size (RFC 4253 §6.4, RFC 6668
    /// §2), which for `hmac-sha1-96` is longer than what goes on the wire.
    pub fn keyLen(self: MacAlgorithm) usize {
        return switch (self) {
            .hmac_sha1_96 => HmacSha1.mac_length,
            else => self.len(),
        };
    }

    /// `mac_algorithms` name → algorithm and whether it is the `-etm` form.
    pub fn fromName(name: []const u8) ?struct { MacAlgorithm, bool } {
        const table = .{
            .{ "hmac-sha2-256", MacAlgorithm.hmac_sha2_256, false },
            .{ "hmac-sha2-512", MacAlgorithm.hmac_sha2_512, false },
            .{ "hmac-sha2-256-etm@openssh.com", MacAlgorithm.hmac_sha2_256, true },
            .{ "hmac-sha2-512-etm@openssh.com", MacAlgorithm.hmac_sha2_512, true },
            .{ "hmac-sha1", MacAlgorithm.hmac_sha1, false },
            .{ "hmac-sha1-96", MacAlgorithm.hmac_sha1_96, false },
        };
        inline for (table) |e| {
            if (std.mem.eql(u8, name, e[0])) return .{ e[1], e[2] };
        }
        return null;
    }
};

/// HMAC of `seq || parts...` under `st`'s MAC into `out[0..st.macLen()]`;
/// the rest of `out` is zeroed (a truncated MAC compares whole arrays).
fn packetMac(st: *const AesCtrHmacState, seq: u32, parts: []const []const u8, out: *[64]u8) void {
    var seqb: [4]u8 = undefined;
    std.mem.writeInt(u32, &seqb, seq, .big);
    @memset(out, 0);
    switch (st.mac) {
        inline else => |m| {
            const H = switch (m) {
                .hmac_sha2_256 => HmacSha256,
                .hmac_sha2_512 => HmacSha512,
                .hmac_sha1, .hmac_sha1_96 => HmacSha1,
            };
            var hm = H.init(st.mac_key[0..H.mac_length]);
            hm.update(&seqb);
            for (parts) |p| hm.update(p);
            var full: [H.mac_length]u8 = undefined;
            hm.final(&full);
            const n = comptime m.len();
            @memcpy(out[0..n], full[0..n]);
        },
    }
}

/// `st`'s AES-CTR keystream XORed over `data`, advancing `counter` (the
/// reader passes a copy of `st.enc_iv` and commits it once the MAC checks).
fn ctrXor(st: *const AesCtrHmacState, counter: *[16]u8, data: []u8) void {
    switch (st.key_bits) {
        .aes128 => aesCtrXor(Aes128.initEnc(st.enc_key[0..16].*), counter, data),
        .aes192 => aesCtrXor(Aes192.initEnc(st.enc_key[0..24].*), counter, data),
        .aes256 => aesCtrXor(Aes256.initEnc(st.enc_key), counter, data),
        .tdes => unreachable, // `buildCipher` pairs 3DES with CBC only
    }
}

/// Encrypt `data` (a whole number of blocks) in place under `st`'s mode,
/// advancing `iv` (the counter, or the CBC chaining value).
fn bodyEncrypt(st: *const AesCtrHmacState, iv: *[16]u8, data: []u8) void {
    if (!st.cbc) return ctrXor(st, iv, data);
    switch (st.key_bits) {
        .aes128 => cbcRun(true, Aes128.initEnc(st.enc_key[0..16].*), 16, iv, data),
        .aes192 => cbcRun(true, Aes192.initEnc(st.enc_key[0..24].*), 16, iv, data),
        .aes256 => cbcRun(true, Aes256.initEnc(st.enc_key), 16, iv, data),
        .tdes => {
            var c = des.TripleDes.init(st.enc_key[0..24].*);
            defer c.wipe();
            cbcRun(true, &c, 8, iv, data);
        },
    }
}

/// Decrypt `data` (a whole number of blocks) in place; see `bodyEncrypt`.
fn bodyDecrypt(st: *const AesCtrHmacState, iv: *[16]u8, data: []u8) void {
    if (!st.cbc) return ctrXor(st, iv, data);
    switch (st.key_bits) {
        .aes128 => cbcRun(false, Aes128.initDec(st.enc_key[0..16].*), 16, iv, data),
        .aes192 => cbcRun(false, Aes192.initDec(st.enc_key[0..24].*), 16, iv, data),
        .aes256 => cbcRun(false, Aes256.initDec(st.enc_key), 16, iv, data),
        .tdes => {
            var c = des.TripleDes.init(st.enc_key[0..24].*);
            defer c.wipe();
            cbcRun(false, &c, 8, iv, data);
        },
    }
}

/// CBC over `data` in place with block size `bs`, the chaining value in
/// `iv[0..bs]` (left holding the last ciphertext block). `ctx` is an AES
/// context (`encrypt`/`decrypt`) or a `des.TripleDes` (`encryptBlock`/
/// `decryptBlock`).
fn cbcRun(comptime enc: bool, ctx: anytype, comptime bs: usize, iv: *[16]u8, data: []u8) void {
    std.debug.assert(data.len % bs == 0);
    const is_des = comptime bs == 8;
    var i: usize = 0;
    while (i < data.len) : (i += bs) {
        const blk: *[bs]u8 = data[i..][0..bs];
        if (enc) {
            for (blk, iv[0..bs]) |*b, v| b.* ^= v;
            const pt = blk.*;
            if (is_des) ctx.encryptBlock(blk, &pt) else ctx.encrypt(blk, &pt);
            iv[0..bs].* = blk.*;
        } else {
            const ct = blk.*;
            if (is_des) ctx.decryptBlock(blk, &ct) else ctx.decrypt(blk, &ct);
            for (blk, iv[0..bs]) |*b, v| b.* ^= v;
            iv[0..bs].* = ct;
        }
    }
}

/// `aes256-gcm@openssh.com` / `aes128-gcm@openssh.com` (RFC 5647) per-
/// direction state.
///
/// `ctx` is the `aesgcm` context for the direction's key (aes128-gcm or
/// aes256-gcm), built once at NEWKEYS: it caches the AES key schedule and
/// the GHASH key powers, so a packet pays neither (1.2–1.9x the stateless
/// call below 1 KiB, `aesgcm` README). `fixed_iv` is the 4-byte fixed part of the RFC 5647 §7.1
/// 12-byte GCM nonce (`fixed_iv || 8-byte invocation_counter`); the
/// `invocation_counter` increments once per packet, and unlike
/// `chacha20_poly1305`/`aes_ctr_hmac` it is NOT the SSH sequence
/// number (RFC 5647 keeps them as two separate 64-bit/32-bit counters that
/// happen to increment in lockstep).
pub const AesGcmState = struct {
    ctx: union(enum) { aes128: Aes128Gcm.Context, aes256: Aes256Gcm.Context },
    fixed_iv: [4]u8,
    invocation_counter: u64,
    /// See `Chacha20Poly1305State.sequence_number`.
    sequence_number: u32,
    under_key: u32 = 0,
};

/// Active per-direction cipher/MAC state a `readPacket`/`writePacket` call is
/// keyed on. `.none` is what the plaintext KEX phase uses; a real variant is
/// installed once `Transport.clientHandshake` completes NEWKEYS.
pub const CipherState = union(enum) {
    none: NoneState,
    chacha20_poly1305: Chacha20Poly1305State,
    /// `aes128-ctr` / `aes256-ctr` with an HMAC — see `AesCtrHmacState`.
    aes_ctr_hmac: AesCtrHmacState,
    /// `aes256-gcm@openssh.com` / `aes128-gcm@openssh.com` — see `AesGcmState`.
    aes_gcm: AesGcmState,

    /// The state before the first NEWKEYS (sequence number 0).
    pub const plaintext: CipherState = .{ .none = .{} };

    /// The sequence number the NEXT packet in this direction carries.
    pub fn sequenceNumber(self: *const CipherState) u32 {
        return switch (self.*) {
            inline else => |*st| st.sequence_number,
        };
    }
};

/// The read and write cipher a key exchange runs under: the plaintext pair
/// during the initial exchange, the CURRENT keys during a re-exchange
/// (RFC 4253 §9: KEX packets of a rekey are encrypted with the old keys).
pub const CipherPair = struct {
    r: *CipherState,
    w: *CipherState,
    /// A re-exchange may see transport-generic messages (IGNORE, DEBUG,
    /// UNIMPLEMENTED) between its KEX messages. The INITIAL exchange takes
    /// none: under strict KEX (`kex_strict_c`) any of them is fatal, and this
    /// module applies that rule to every initial exchange.
    skip_generic: bool = false,

    /// One state for both directions — the plaintext phase in a test.
    pub fn single(c: *CipherState) CipherPair {
        return .{ .r = c, .w = c };
    }
};

/// Read the next packet of a key exchange (see `CipherPair.skip_generic`).
/// A peer's SSH_MSG_DISCONNECT ends the exchange with
/// `error.PeerDisconnected`, in either kind of exchange.
pub fn readKexPacket(r: *std.Io.Reader, ciphers: CipherPair, buf: []u8) TransportError!Packet {
    while (true) {
        const pkt = try readPacket(r, ciphers.r, buf);
        if (msgType(pkt) == @backingInt(messages.MessageType.SSH_MSG_DISCONNECT)) return error.PeerDisconnected;
        if (ciphers.skip_generic) switch (msgType(pkt)) {
            @backingInt(messages.MessageType.SSH_MSG_IGNORE),
            @backingInt(messages.MessageType.SSH_MSG_DEBUG),
            @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED),
            => continue,
            else => {},
        };
        return pkt;
    }
}

/// Big-endian 8-byte ChaCha20 nonce built from a 32-bit SSH sequence number
/// (the high 4 bytes are always zero — OpenSSH `PROTOCOL.chacha20poly1305`).
fn seqNonce(seq: u32) [8]u8 {
    var n = @as([8]u8, @splat(0));
    std.mem.writeInt(u32, n[4..8], seq, .big);
    return n;
}

/// AES-CTR keystream XOR over `data` in place (`ctx` an AES-128, -192 or -256
/// encryption context), advancing `counter` (big-endian, full 128-bit block) one
/// step per 16-byte block consumed. `aes192.ctrXor` runs the blocks at std's
/// pipeline width (AES-NI keeps several in flight) with a two-`u64` counter;
/// std's `modes.ctr` stores the counter byte by byte on Zig 0.17 (#36256).
fn aesCtrXor(ctx: anytype, counter: *[16]u8, data: []u8) void {
    aes192.ctrXor(@TypeOf(ctx), ctx, data, data, counter);
}

/// Read one binary packet (RFC 4253 §6.1) from `r` under `cipher`'s state,
/// decrypting and MAC-verifying as needed, into `buf`. Advances the sequence
/// number. Returned slices point into `buf`.
pub fn readPacket(r: *std.Io.Reader, cipher: *CipherState, buf: []u8) TransportError!Packet {
    // Decryption's per-packet key material (the cipher's key schedule, the
    // Poly1305 key): one frame down, its stack zeroed after it.
    return burn.run(burn.record_burn, TransportError!Packet, readPacketBody, .{ r, cipher, buf });
}

fn readPacketBody(r: *std.Io.Reader, cipher: *CipherState, buf: []u8) TransportError!Packet {
    switch (cipher.*) {
        .none => |*st| {
            const lenb = try r.takeArray(4);
            const pkt_len = std.mem.readInt(u32, lenb, .big);
            if (pkt_len < 1 or pkt_len > messages.max_wire_string_len) return error.ProtocolError;
            if (pkt_len > buf.len) return error.PacketTooLarge;
            try r.readSliceAll(buf[0..pkt_len]);
            const padlen = buf[0];
            if (padlen < 4 or @as(usize, padlen) + 1 > pkt_len) return error.ProtocolError;
            const payload_len = pkt_len - 1 - padlen;
            try bumpSequence(&st.sequence_number, &st.under_key);
            return .{
                .packet_length = pkt_len,
                .padding_length = padlen,
                .payload = buf[1 .. 1 + payload_len],
                .padding = buf[1 + payload_len .. pkt_len],
                .mac = buf[0..0],
            };
        },
        .chacha20_poly1305 => |*st| {
            const nonce = seqNonce(st.sequence_number);
            const enc_len = try r.takeArray(4);
            @memcpy(buf[0..4], enc_len);
            var declen: [4]u8 = undefined;
            ChaCha.xor(&declen, buf[0..4], 0, st.key_header, nonce);
            const pkt_len = std.mem.readInt(u32, &declen, .big);
            if (pkt_len < 1 or pkt_len > messages.max_wire_string_len) return error.ProtocolError;
            const total = 4 + @as(usize, pkt_len) + 16;
            if (total > buf.len) return error.PacketTooLarge;
            try r.readSliceAll(buf[4 .. 4 + pkt_len]);
            var tag: [16]u8 = undefined;
            try r.readSliceAll(&tag);
            var polykey: [32]u8 = undefined;
            ChaCha.stream(&polykey, 0, st.key_main, nonce);
            var expect: [16]u8 = undefined;
            Poly1305.create(&expect, buf[0 .. 4 + pkt_len], &polykey);
            if (!std.crypto.timing_safe.eql([16]u8, expect, tag)) return error.MacVerificationFailed;
            ChaCha.xor(buf[4 .. 4 + pkt_len], buf[4 .. 4 + pkt_len], 1, st.key_main, nonce);
            const padlen = buf[4];
            if (padlen < 4 or @as(usize, padlen) + 1 > pkt_len) return error.ProtocolError;
            const payload_len = pkt_len - 1 - padlen;
            @memcpy(buf[4 + pkt_len .. 4 + pkt_len + 16], &tag);
            try bumpSequence(&st.sequence_number, &st.under_key);
            return .{
                .packet_length = pkt_len,
                .padding_length = padlen,
                .payload = buf[5 .. 5 + payload_len],
                .padding = buf[5 + payload_len .. 4 + pkt_len],
                .mac = buf[4 + pkt_len .. 4 + pkt_len + 16],
            };
        },
        .aes_ctr_hmac => |*st| {
            const mlen = st.macLen();
            const block = st.blockLen();
            var counter = st.enc_iv;
            var pkt_len: u32 = undefined;
            var total_pt: usize = undefined;
            var mac_recv: [64]u8 = @splat(0);
            var mac: [64]u8 = @splat(0);
            if (st.etm) {
                // PROTOCOL §1.5: length in clear; MAC over seq || length ||
                // ciphertext, verified before decrypting anything. The
                // encrypted part (excluding the length) is block-aligned.
                const lenb = try r.takeArray(4);
                @memcpy(buf[0..4], lenb);
                pkt_len = std.mem.readInt(u32, buf[0..4], .big);
                if (pkt_len < block or pkt_len % block != 0 or pkt_len > messages.max_wire_string_len) return error.ProtocolError;
                total_pt = 4 + @as(usize, pkt_len);
                if (total_pt + mlen > buf.len) return error.PacketTooLarge;
                try r.readSliceAll(buf[4..total_pt]);
                try r.readSliceAll(mac_recv[0..mlen]);
                packetMac(st, st.sequence_number, &.{buf[0..total_pt]}, &mac);
                if (!std.crypto.timing_safe.eql([64]u8, mac, mac_recv)) return error.MacVerificationFailed;
                bodyDecrypt(st, &counter, buf[4..total_pt]);
            } else {
                try r.readSliceAll(buf[0..block]);
                bodyDecrypt(st, &counter, buf[0..block]);
                pkt_len = std.mem.readInt(u32, buf[0..4], .big);
                total_pt = 4 + @as(usize, pkt_len);
                if (pkt_len < 12 or total_pt % block != 0 or pkt_len > messages.max_wire_string_len) return error.ProtocolError;
                if (total_pt + mlen > buf.len) return error.PacketTooLarge;
                if (total_pt > block) {
                    try r.readSliceAll(buf[block..total_pt]);
                    bodyDecrypt(st, &counter, buf[block..total_pt]);
                }
                try r.readSliceAll(mac_recv[0..mlen]);
                packetMac(st, st.sequence_number, &.{buf[0..total_pt]}, &mac);
                if (!std.crypto.timing_safe.eql([64]u8, mac, mac_recv)) return error.MacVerificationFailed;
            }
            st.enc_iv = counter;
            try bumpSequence(&st.sequence_number, &st.under_key);
            const padlen = buf[4];
            if (padlen < 4 or @as(usize, padlen) + 1 > pkt_len) return error.ProtocolError;
            const payload_len = pkt_len - 1 - padlen;
            @memcpy(buf[total_pt .. total_pt + mlen], mac_recv[0..mlen]);
            return .{
                .packet_length = pkt_len,
                .padding_length = padlen,
                .payload = buf[5 .. 5 + payload_len],
                .padding = buf[5 + payload_len .. total_pt],
                .mac = buf[total_pt .. total_pt + mlen],
            };
        },
        .aes_gcm => |*st| {
            // RFC 5647 + OpenSSH AES-GCM framing: the 4-byte packet-length
            // field is authenticated-but-NOT-encrypted (GCM AAD); the rest
            // (padding_length‖payload‖padding = `pkt_len` bytes) is GCM
            // ciphertext, followed by a 16-byte tag. The 12-byte nonce is
            // `fixed_iv || invocation_counter` (the counter increments once
            // per packet, independent of the SSH sequence number).
            const lenb = try r.takeArray(4);
            @memcpy(buf[0..4], lenb);
            const pkt_len = std.mem.readInt(u32, buf[0..4], .big);
            // GCM plaintext (padlen‖payload‖padding) is a whole number of
            // 16-byte blocks; the length field itself is excluded (RFC 5647).
            if (pkt_len == 0 or pkt_len % 16 != 0 or pkt_len > messages.max_wire_string_len)
                return error.ProtocolError;
            const total = 4 + @as(usize, pkt_len) + 16;
            if (total > buf.len) return error.PacketTooLarge;
            try r.readSliceAll(buf[4 .. 4 + pkt_len]);
            var tag: [16]u8 = undefined;
            try r.readSliceAll(&tag);
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..4], &st.fixed_iv);
            std.mem.writeInt(u64, nonce[4..12], st.invocation_counter, .big);
            const ct = buf[4 .. 4 + pkt_len];
            switch (st.ctx) {
                inline else => |*ctx| ctx.decrypt(ct, ct, tag, buf[0..4], nonce) catch
                    return error.MacVerificationFailed,
            }
            st.invocation_counter +%= 1;
            try bumpSequence(&st.sequence_number, &st.under_key);
            const padlen = buf[4];
            if (padlen < 4 or @as(usize, padlen) + 1 > pkt_len) return error.ProtocolError;
            const payload_len = pkt_len - 1 - padlen;
            @memcpy(buf[4 + pkt_len .. 4 + pkt_len + 16], &tag);
            return .{
                .packet_length = pkt_len,
                .padding_length = padlen,
                .payload = buf[5 .. 5 + payload_len],
                .padding = buf[5 + payload_len .. 4 + pkt_len],
                .mac = buf[4 + pkt_len .. 4 + pkt_len + 16],
            };
        },
    }
}

/// The packet buffer of `writePacket` for a payload of up to
/// `max_write_payload`, on the stack: the packet is framed, encrypted and
/// MACed in it.
pub const write_frame_len: usize = 8192;

/// The buffer for a longer one. Only a handshake sends such: a
/// `ssh-mldsa87-p384` key and signature in one packet are 7.5 KiB, a
/// certificate of such a key by such a CA with a signature is 15 KiB.
pub const large_frame_len: usize = 20 * 1024;

/// The largest payload `writePacket` frames in its small buffer under EVERY
/// cipher and MAC this module implements (what channel data is cut to; the
/// largest payload it takes at all is `max_large_payload`): `write_frame_len`
/// less the framing (length 4, padding
/// length 1, 4..19 bytes of padding to the block, a MAC or tag of up to 64
/// bytes). One byte more overflows AES-CTR with hmac-sha2-512-etm.
pub const max_write_payload: usize = write_frame_len - 85;

/// The largest payload `writePacket` frames under every cipher and MAC; a
/// longer one may still fit a cheaper cipher, or is `error.PacketTooLarge`.
pub const max_large_payload: usize = large_frame_len - 85;

/// Write one binary packet (RFC 4253 §6.1) carrying `payload` to `w` under
/// `cipher`'s state (computing padding, encrypting, appending the MAC as
/// needed), then flush. Advances the sequence number.
pub fn writePacket(w: *std.Io.Writer, cipher: *CipherState, entropy: Entropy, payload: []const u8) TransportError!void {
    try writePacketUnflushed(w, cipher, entropy, payload);
    try w.flush();
}

/// `writePacket` without the flush: the packet sits in `w`'s buffer (or has
/// already drained, if the buffer filled) until the caller flushes. For a run
/// of packets the caller sends back to back (channel data): one write
/// syscall per buffer instead of one per packet.
pub fn writePacketUnflushed(w: *std.Io.Writer, cipher: *CipherState, entropy: Entropy, payload: []const u8) TransportError!void {
    // The body's 8 KiB buffer holds the plaintext packet (a password in
    // userauth) and the cipher's per-packet key material: one frame down,
    // its stack zeroed after it.
    if (payload.len <= max_write_payload)
        return burn.run(burn.record_burn, TransportError!void, writeFramed(write_frame_len), .{ w, cipher, entropy, payload });
    return burn.run(burn.record_large_burn, TransportError!void, writeFramed(large_frame_len), .{ w, cipher, entropy, payload });
}

/// `writePacketBody` with a frame buffer of `n` bytes.
fn writeFramed(comptime n: usize) fn (*std.Io.Writer, *CipherState, Entropy, []const u8) TransportError!void {
    return struct {
        fn write(w: *std.Io.Writer, cipher: *CipherState, entropy: Entropy, payload: []const u8) TransportError!void {
            var buf: [n]u8 = undefined;
            return writePacketBody(w, cipher, entropy, payload, &buf);
        }
    }.write;
}

fn writePacketBody(w: *std.Io.Writer, cipher: *CipherState, entropy: Entropy, payload: []const u8, buf: []u8) TransportError!void {
    // Checked before the per-cipher `pkt_len` casts below: a caller's payload
    // of 4 GiB or more would otherwise overflow the `u32` cast (a panic in safe
    // builds, UB in ReleaseFast) before the frame-size check could refuse it.
    if (payload.len > buf.len) return error.PacketTooLarge;
    switch (cipher.*) {
        .none => |*st| {
            const block: usize = 8;
            var padlen: usize = block - ((4 + 1 + payload.len) % block);
            if (padlen < 4) padlen += block;
            const pkt_len: u32 = @intCast(1 + payload.len + padlen);
            const total = 4 + @as(usize, pkt_len);
            if (total > buf.len) return error.PacketTooLarge;
            std.mem.writeInt(u32, buf[0..4], pkt_len, .big);
            buf[4] = @intCast(padlen);
            @memcpy(buf[5 .. 5 + payload.len], payload);
            entropy.fill(buf[5 + payload.len .. total]);
            try w.writeAll(buf[0..total]);
            try bumpSequence(&st.sequence_number, &st.under_key);
        },
        .chacha20_poly1305 => |*st| {
            const block: usize = 8;
            var padlen: usize = block - ((1 + payload.len) % block);
            if (padlen < 4) padlen += block;
            const pkt_len: u32 = @intCast(1 + payload.len + padlen);
            const total = 4 + @as(usize, pkt_len) + 16;
            if (total > buf.len) return error.PacketTooLarge;
            const nonce = seqNonce(st.sequence_number);
            var lenbytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &lenbytes, pkt_len, .big);
            ChaCha.xor(buf[0..4], &lenbytes, 0, st.key_header, nonce);
            buf[4] = @intCast(padlen);
            @memcpy(buf[5 .. 5 + payload.len], payload);
            entropy.fill(buf[5 + payload.len .. 4 + pkt_len]);
            ChaCha.xor(buf[4 .. 4 + pkt_len], buf[4 .. 4 + pkt_len], 1, st.key_main, nonce);
            var polykey: [32]u8 = undefined;
            ChaCha.stream(&polykey, 0, st.key_main, nonce);
            var tag: [16]u8 = undefined;
            Poly1305.create(&tag, buf[0 .. 4 + pkt_len], &polykey);
            @memcpy(buf[4 + pkt_len .. 4 + pkt_len + 16], &tag);
            try w.writeAll(buf[0..total]);
            try bumpSequence(&st.sequence_number, &st.under_key);
        },
        .aes_ctr_hmac => |*st| {
            const block = st.blockLen();
            const mlen = st.macLen();
            // Encrypt-then-MAC aligns what is encrypted; encrypt-and-MAC
            // aligns the whole packet, length field included.
            const aligned = if (st.etm) 1 + payload.len else 4 + 1 + payload.len;
            var padlen: usize = block - (aligned % block);
            if (padlen < 4) padlen += block;
            const pkt_len: u32 = @intCast(1 + payload.len + padlen);
            const total_pt = 4 + @as(usize, pkt_len);
            if (total_pt + mlen > buf.len) return error.PacketTooLarge;
            std.mem.writeInt(u32, buf[0..4], pkt_len, .big);
            buf[4] = @intCast(padlen);
            @memcpy(buf[5 .. 5 + payload.len], payload);
            entropy.fill(buf[5 + payload.len .. total_pt]);
            var mac: [64]u8 = undefined;
            if (st.etm) {
                bodyEncrypt(st, &st.enc_iv, buf[4..total_pt]);
                packetMac(st, st.sequence_number, &.{buf[0..total_pt]}, &mac);
            } else {
                packetMac(st, st.sequence_number, &.{buf[0..total_pt]}, &mac);
                bodyEncrypt(st, &st.enc_iv, buf[0..total_pt]);
            }
            @memcpy(buf[total_pt .. total_pt + mlen], mac[0..mlen]);
            try w.writeAll(buf[0 .. total_pt + mlen]);
            try bumpSequence(&st.sequence_number, &st.under_key);
        },
        .aes_gcm => |*st| {
            // RFC 5647 + OpenSSH AES-GCM framing (see the `readPacket` branch).
            // Block-alignment excludes the (unencrypted) length field: total
            // (padlen‖payload‖padding) is a multiple of 16, padding >= 4.
            const block: usize = 16;
            var padlen: usize = block - ((1 + payload.len) % block);
            if (padlen < 4) padlen += block;
            const pkt_len: u32 = @intCast(1 + payload.len + padlen);
            const total = 4 + @as(usize, pkt_len) + 16;
            if (total > buf.len) return error.PacketTooLarge;
            std.mem.writeInt(u32, buf[0..4], pkt_len, .big); // AAD, cleartext
            buf[4] = @intCast(padlen);
            @memcpy(buf[5 .. 5 + payload.len], payload);
            entropy.fill(buf[5 + payload.len .. 4 + pkt_len]);
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..4], &st.fixed_iv);
            std.mem.writeInt(u64, nonce[4..12], st.invocation_counter, .big);
            var tag: [16]u8 = undefined;
            const pt = buf[4 .. 4 + pkt_len];
            switch (st.ctx) {
                inline else => |*ctx| ctx.encrypt(pt, &tag, pt, buf[0..4], nonce),
            }
            @memcpy(buf[4 + pkt_len .. 4 + pkt_len + 16], &tag);
            try w.writeAll(buf[0..total]);
            st.invocation_counter +%= 1;
            try bumpSequence(&st.sequence_number, &st.under_key);
        },
    }
}

// ── key exchange (RFC 8731 curve25519-sha256) ───────────────────────────────

/// Filler for `ctx` when a policy callback keeps no state of its own. It is a
/// valid, uniquely-addressed pointer (a `*anyopaque` may not be null) that
/// this module never dereferences and never writes — so it costs one unread
/// byte of `.bss` and does not make anything shared, `meta.concurrency =
/// .single_owner` included.
var no_context_storage: u8 = 0;
pub const no_context: *anyopaque = &no_context_storage;

/// What a host-key policy is shown about the key being offered.
///
/// ⚠ **Every slice here is borrowed for the duration of the call only.**
/// `key_blob` in particular points into the handshake's packet scratch buffer,
/// which is reused by the very next packet; `key_type` points into `key_blob`.
/// A verifier that keeps either (to write a `known_hosts` line, to pin a key)
/// must copy it before returning. `host` outlives the call — it is the
/// caller's own string, handed straight back — but relying on that couples the
/// callback to `HostKeyPolicy`'s lifetime, so copy that too if it is kept.
pub const HostKeyInfo = struct {
    /// The host this connection was opened to, exactly as the caller named it
    /// in `HostKeyPolicy.host` — empty if the caller supplied none. With
    /// `port`, this is the lookup key of every `known_hosts`-style database,
    /// which is why the verifier is told it: the module cannot derive it, it
    /// is handed a `std.Io.Reader`/`Writer` and never sees an address.
    host: []const u8,
    /// The TCP port, from `HostKeyPolicy.port`. OpenSSH's `known_hosts` writes
    /// a bare host for 22 and `[host]:port` otherwise; that formatting is the
    /// caller's, so both halves arrive unjoined.
    port: u16,
    /// Host-key type from inside the wire blob, e.g. `"ssh-ed25519"`,
    /// `"ssh-rsa"`, `"ecdsa-sha2-nistp256"` — the second field of a
    /// `known_hosts` line.
    key_type: []const u8,
    /// The raw wire host-key blob `K_S`, type prefix included: exactly what
    /// the base64 field of a `known_hosts` line decodes to, and what
    /// `ssh-keygen -lf` fingerprints.
    key_blob: []const u8,

    /// `key_blob` as a typed key, for its fingerprint, comparison with a
    /// stored key, or a `known_hosts` line. Borrows `key_blob`, so it lives
    /// only as long as the call does.
    pub fn publicKey(self: HostKeyInfo) keys.ParseError!keys.PublicKey {
        return keys.PublicKey.parse(self.key_blob);
    }
};

/// Why a caller's host-key policy refused a key.
///
/// These are the four cases every `known_hosts`-style policy has to tell
/// apart — collapsing them into one `false` was the old seam's defect: the
/// caller got `error.HostKeyVerificationFailed` and no way to know whether it
/// had just met a new host or was being attacked.
pub const HostKeyRejection = enum {
    /// No entry for this host at all, and the policy does not do
    /// trust-on-first-use (or does, and the human said nothing).
    unknown_host,
    /// An entry exists for this host AND this key type, with different key
    /// material. The dangerous one: a rotated key or a machine in the middle,
    /// and the client cannot tell which.
    key_mismatch,
    /// A matching entry is marked revoked (OpenSSH's `@revoked` marker).
    revoked,
    /// The host is unknown and a human was asked and said no. Distinct from
    /// `unknown_host` because nothing is wrong — the user simply declined.
    declined,
    /// Any other caller policy (an expired pin, an unacceptable key type, a
    /// failed lookup). The policy's own richer reason belongs in its `ctx`.
    other,
};

/// A host-key policy's answer.
pub const HostKeyVerdict = union(enum) {
    /// Trust this key; the handshake continues to the signature check.
    accept,
    /// Refuse. The handshake fails with `error.HostKeyVerificationFailed` and
    /// this reason reaches the caller through `HostKeyPolicy.failure`.
    reject: HostKeyRejection,
};

/// Caller-supplied host-key trust policy: shown the offered key (and the host
/// it came from), answers whether to trust it. Whatever known_hosts/TOFU/
/// pinning policy backs this belongs to the caller — this module holds no
/// opinion and touches no filesystem.
///
/// A context pointer rather than a bare `*const fn`, because a bare one forces
/// every caller with more than one connection to keep its policy in a
/// file-scope or per-thread global. Same shape as Go's `HostKeyCallback`
/// closure and russh's `check_server_key` (a method on the caller's own
/// handler), and the same `ctx` + fn-pointer idiom this repo already uses for
/// caller-supplied behaviour elsewhere (e.g. `bacnet`'s `Transport`,
/// `fleetsim`'s `Node`).
///
///     const Policy = struct {
///         known_hosts: []const u8,
///         fn verify(ctx: *anyopaque, key: ssh.transport.HostKeyInfo) ssh.transport.HostKeyVerdict {
///             const self: *Policy = @ptrCast(@alignCast(ctx));
///             ...
///         }
///         fn verifier(self: *Policy) ssh.transport.HostKeyVerifier {
///             return .{ .ctx = self, .verifyFn = verify };
///         }
///     };
pub const HostKeyVerifier = struct {
    /// Opaque caller state, handed back to `verifyFn` untouched. Leave it at
    /// `no_context` for a stateless policy.
    ctx: *anyopaque = no_context,
    verifyFn: *const fn (ctx: *anyopaque, key: HostKeyInfo) HostKeyVerdict,
    /// Which host-key algorithms the policy can vouch for at `host`:`port`:
    /// sets `known[i]` for each `algorithms[i]` it has a key on file for (of
    /// the type `keyBlobTypeFor` names). `known` has the length of
    /// `algorithms` and comes all false. Asked once, before the first KEXINIT;
    /// `clientHandshake` offers those algorithms ahead of the others, each
    /// group in the order of `Algorithms.host_keys`. Without it a server that
    /// holds several keys may show one the policy has never seen although it
    /// also has the one on file, and an honest server is refused. Nothing is
    /// added to the offer or left out. Null: the order stays as it is.
    knownFn: ?*const fn (ctx: *anyopaque, host: []const u8, port: u16, algorithms: []const []const u8, known: []bool) void = null,

    pub fn verify(self: HostKeyVerifier, key: HostKeyInfo) HostKeyVerdict {
        return self.verifyFn(self.ctx, key);
    }
};

/// Why the client half of a key exchange refused the server's host key.
///
/// Written through `HostKeyPolicy.failure` before `clientHandshake`/`connect`
/// returns `error.HostKeyVerificationFailed` or `error.UnsupportedAlgorithm`.
/// The point of the union is that the caller can tell **its own** refusal from
/// **this module's**: the two need completely different messages, and before
/// this existed a caller could only guess by re-checking whether its own
/// verifier had run.
pub const HostKeyFailure = union(enum) {
    /// The caller's `HostKeyVerifier` said no, with the reason it gave.
    policy: HostKeyRejection,
    /// The verifier accepted, but `K_S`'s type or the signature blob's
    /// algorithm name disagrees with the host-key algorithm KEXINIT negotiated
    /// (RFC 8332 §3.1's `rsa-sha2-*`/`ssh-rsa` pairing included). A server
    /// signing with something other than what it agreed to.
    algorithm_mismatch,
    /// The verifier accepted, but the signature over the exchange hash `H`
    /// does not verify under the offered key. The key is not the server's.
    bad_signature,
    /// The negotiated host-key algorithm, or the one named inside the
    /// signature blob, is not one this module can verify.
    unsupported_algorithm,
};

/// The client's whole host-key stance for one handshake: who decides, what
/// host is being dialled, and where to put the reason if the answer is no.
///
/// Replaces the bare `HostKeyVerifier` argument the handshake entry points
/// used to take. `failure` is the same optional-out-pointer idiom this repo
/// uses for `sntp`'s Kiss-o'-Death code and `jinja`'s diagnostic: an error set
/// cannot carry a payload, so a caller that wants more than the error name
/// passes somewhere to put it, and one that does not passes `null` and pays
/// nothing.
pub const HostKeyPolicy = struct {
    /// The caller's trust decision. Required — this module has no default,
    /// deliberately: a defaulted "accept anything" is precisely the mistake
    /// the seam exists to prevent.
    verifier: HostKeyVerifier,
    /// The host this connection was dialled to, passed through to
    /// `HostKeyInfo.host` verbatim. Empty means the caller did not say; a
    /// `known_hosts`-style verifier then cannot look anything up, so supply
    /// it.
    host: []const u8 = "",
    /// The TCP port, passed through to `HostKeyInfo.port`.
    port: u16 = 22,
    /// Optional out-pointer for the refusal reason. Written only when the
    /// handshake refuses the host key; untouched on success and on unrelated
    /// failures (a dead socket, a KEX failure), so a caller must not read it
    /// unless the handshake failed.
    failure: ?*HostKeyFailure = null,
    /// Internal: set by `Transport` on the first exchange when
    /// `keep_session_bind` is on; a caller leaves it `null`.
    record: ?*HostKeyRecord = null,
};

/// What the client's host-key gate keeps of an accepted first exchange for
/// `session-bind@openssh.com` (`Transport.keep_session_bind`): copies of the
/// host-key blob `K_S` and of the server's signature over `H`.
pub const HostKeyRecord = struct {
    gpa: std.mem.Allocator,
    host_key: ?[]u8 = null,
    signature: ?[]u8 = null,

    fn keep(self: *HostKeyRecord, k_s: []const u8, sig: []const u8) std.mem.Allocator.Error!void {
        const hk = try self.gpa.dupe(u8, k_s);
        errdefer self.gpa.free(hk);
        const sg = try self.gpa.dupe(u8, sig);
        self.free();
        self.host_key = hk;
        self.signature = sg;
    }

    fn free(self: *HostKeyRecord) void {
        if (self.host_key) |b| self.gpa.free(b);
        if (self.signature) |b| self.gpa.free(b);
        self.host_key = null;
        self.signature = null;
    }
};

/// The three values OpenSSH's `session-bind@openssh.com` agent extension
/// carries (`PROTOCOL.agent` § 1): the server's host-key blob, the session
/// identifier, and the server's signature over it from the first exchange.
/// Borrowed from the `Transport` (`Transport.sessionBind`).
pub const SessionBind = struct {
    host_key: []const u8,
    session_id: []const u8,
    signature: []const u8,
};

/// Largest `K`-as-hashed encoding: mpint of a 4096-bit (512-byte) DH shared
/// secret is `uint32 len || <=1 sign-pad || 512 bytes` = 517 bytes.
pub const max_k_enc_len = 1032;

/// Result of a completed key exchange (RFC 4253 §8 / RFC 8731 §4): the shared
/// secret `K` and the exchange hash `H`. `H` from the *first* KEX becomes the
/// fixed session id for the connection's lifetime.
///
/// The exchange hash is up to 64 bytes so a SHA-512 KEX
/// (`diffie-hellman-group16-sha512`) fits; `hash_len` says how many bytes are
/// valid (32 for the SHA-256 KEX methods). `k_enc` holds `K` in exactly the
/// wire form fed to the exchange hash and the RFC 4253 §7.2 KDF — an mpint for
/// curve25519 / diffie-hellman, a `string` (uint32 length || hash) for the
/// ML-KEM hybrids. If `k_enc_len == 0`, the legacy curve25519 path
/// mpint-encodes `shared_secret` on demand instead (byte-identical result).
pub const KexResult = struct {
    shared_secret: [32]u8 = @as([32]u8, @splat(0)),
    exchange_hash: [64]u8 = @as([64]u8, @splat(0)),
    hash_len: u8 = 32,
    k_enc: [max_k_enc_len]u8 = undefined,
    k_enc_len: u16 = 0,
    /// SHA-256 of the server's host-key blob `K_S`. A client keeps the first
    /// exchange's value and requires every re-exchange to present the same
    /// key (`Transport.host_key_digest`).
    host_key_digest: [32]u8 = @as([32]u8, @splat(0)),

    /// The valid `hash_len` bytes of the exchange hash `H`.
    pub fn hash(self: *const KexResult) []const u8 {
        return self.exchange_hash[0..self.hash_len];
    }

    /// Zero every secret this result carries (the shared secret and the
    /// encoded `K`). Called via `defer` once keys are derived.
    pub fn zeroize(self: *KexResult) void {
        std.crypto.secureZero(u8, &self.shared_secret);
        std.crypto.secureZero(u8, &self.k_enc);
    }
};

/// The connection's session id — the exchange hash `H` of the *first* KEX,
/// fixed for the connection's lifetime. Up to 64 bytes (a SHA-512 first KEX).
pub const SessionId = struct {
    bytes: [64]u8 = undefined,
    len: u8 = 0,

    pub fn from(h: []const u8) SessionId {
        // A caller contract (an exchange hash is at most SHA-512's 64 bytes),
        // checked in every build mode rather than left to `@intCast`.
        if (h.len > 64) @panic("ssh: SessionId.from: exchange hash longer than 64 bytes");
        var s = SessionId{ .len = @intCast(h.len) };
        @memcpy(s.bytes[0..h.len], h);
        return s;
    }

    pub fn slice(self: *const SessionId) []const u8 {
        return self.bytes[0..self.len];
    }
};

/// A non-allocating cursor over an SSH wire blob (`uint32 len || bytes`).
/// Single definition, shared with `server.zig`/`userauth.zig`/
/// `connection.zig`: `messages.Cursor` (bounds-checked; a peer-controlled
/// length can only ever yield `error.ProtocolError`).
const SliceReader = messages.Cursor;

fn hashString(sh: *Sha256, data: []const u8) void {
    var lb: [4]u8 = undefined;
    std.mem.writeInt(u32, &lb, @intCast(data.len), .big);
    sh.update(&lb);
    sh.update(data);
}

fn stripLeadingZeros(s: []const u8) []const u8 {
    var i: usize = 0;
    while (i < s.len and s[i] == 0) i += 1;
    return s[i..];
}

/// Encode a non-negative big-endian magnitude as an SSH mpint into `out`,
/// returning the written slice. `out` must hold `4 + magnitude.len + 1`.
fn encodeMpint(out: []u8, magnitude: []const u8) []const u8 {
    var w: std.Io.Writer = .fixed(out);
    messages.writeMpint(&w, magnitude) catch unreachable;
    return w.buffered();
}

fn msgType(p: Packet) u8 {
    return if (p.payload.len == 0) 0 else p.payload[0];
}

/// The key-blob type a `publickey`/host-key *algorithm* name implies (RFC
/// 8332 §3: an `rsa-sha2-*` *signature* algorithm still uses an `ssh-rsa`-
/// typed *key* blob; every other supported name's blob type is itself).
///
/// Single source of truth for that mapping — `userauth.zig`'s `publickey`
/// path calls this directly (`transport.keyBlobTypeFor`) rather than keeping
/// a second copy that could silently diverge from this one.
pub fn keyBlobTypeFor(algorithm: []const u8) ?[]const u8 {
    if (std.mem.eql(u8, algorithm, "ssh-ed25519")) return "ssh-ed25519";
    if (std.mem.eql(u8, algorithm, mldsa_ed25519.name)) return mldsa_ed25519.name;
    if (std.mem.eql(u8, algorithm, mldsa_p384.name)) return mldsa_p384.name;
    if (std.mem.eql(u8, algorithm, "rsa-sha2-256")) return "ssh-rsa";
    if (std.mem.eql(u8, algorithm, "rsa-sha2-512")) return "ssh-rsa";
    if (std.mem.eql(u8, algorithm, "ecdsa-sha2-nistp256")) return "ecdsa-sha2-nistp256";
    if (std.mem.eql(u8, algorithm, "ecdsa-sha2-nistp384")) return "ecdsa-sha2-nistp384";
    if (std.mem.eql(u8, algorithm, "ecdsa-sha2-nistp521")) return "ecdsa-sha2-nistp521";
    return null;
}

/// Cross-check the negotiated `server_host_key_algorithms` entry against what
/// the KEX reply actually delivered — mirroring the three-way check
/// `userauth.zig`'s `publickey` path already does for the *userauth*
/// signature (blob-type-vs-algorithm at its top, algorithm-vs-signature-blob
/// just before it calls `verifySignature`), which nothing on the KEX/host-key
/// side previously did (RFC 4253 §7.1 "the server MUST use the negotiated
/// algorithm"; RFC 8332 §3 for the `rsa-sha2-*` split):
///
///   1. `K_S`'s own key-type string must match the blob type the negotiated
///      name implies (`keyBlobTypeFor`) — e.g. negotiating `rsa-sha2-512`
///      still means `K_S` is typed `ssh-rsa`, never `rsa-sha2-512` itself.
///   2. The signature blob's own algorithm string must equal the negotiated
///      name exactly — this is what actually pins the hash: without it, a
///      server could negotiate `rsa-sha2-512` and reply with a valid
///      `rsa-sha2-256` signature (weaker hash) and `verifySignature` would
///      accept it, because it dispatches purely on `key_type` + the
///      signature blob's own algorithm field, never on what was negotiated.
fn checkHostKeyAlgorithmAgreement(
    negotiated_algorithm: []const u8,
    key_type: []const u8,
    sig_blob: []const u8,
) TransportError!void {
    // `ssh-rsa` (SHA-1, `insecure_host_key_algorithms`) is a host-key name
    // only: `keyBlobTypeFor` also gates `publickey` userauth, which never
    // accepts it.
    const expected_blob_type = if (std.mem.eql(u8, negotiated_algorithm, "ssh-rsa"))
        "ssh-rsa"
    else
        keyBlobTypeFor(negotiated_algorithm) orelse return error.UnsupportedAlgorithm;
    if (!std.mem.eql(u8, key_type, expected_blob_type)) return error.HostKeyVerificationFailed;
    var sr = SliceReader{ .b = sig_blob };
    const sig_algo = try sr.string();
    if (!std.mem.eql(u8, sig_algo, negotiated_algorithm)) return error.HostKeyVerificationFailed;
}

/// Verify an SSH public-key signature blob `sig_blob` (`string algorithm ||
/// string raw-signature`) over `h`, dispatched by the key type in the key
/// blob `k_s` and the algorithm string inside `sig_blob`.
///
/// Used twice, with the same wire formats (RFC 4253 §6.6 / RFC 8332 §3 / RFC
/// 5656 §3.1.2) but two different signed messages: the host-key signature
/// over the exchange hash `H` (client side of KEX, below) and the RFC 4252 §7
/// `publickey` userauth signature over the session-id-bound request blob
/// (server side, `userauth.zig`) — hence `pub`, so the userauth layer does
/// not mirror this dispatch.
///
/// This function alone never checks `key_type`/`sig_blob`'s algorithm
/// against what was *negotiated* in KEXINIT — it only checks that they agree
/// with EACH OTHER enough to pick a verification routine. The KEX callers
/// below call `checkHostKeyAlgorithmAgreement` first for that reason; the
/// userauth caller does its own equivalent check (blob-type-vs-`algorithm`,
/// then `algorithm`-vs-signature-blob) before ever reaching this function.
// secret-api-ok: verifies with the PUBLIC host key; `key_type` is the algorithm name string, not a key.
pub fn verifySignature(key_type: []const u8, k_s: []const u8, sig_blob: []const u8, h: []const u8) TransportError!void {
    var sr = SliceReader{ .b = sig_blob };
    const sig_algo = try sr.string();
    const sig_bytes = try sr.string();

    if (std.mem.eql(u8, key_type, "ssh-ed25519")) {
        var ksr = SliceReader{ .b = k_s };
        _ = try ksr.string(); // type
        const pk_bytes = try ksr.string();
        if (pk_bytes.len != 32 or sig_bytes.len != 64) return error.HostKeyVerificationFailed;
        var pub_arr: [32]u8 = undefined;
        @memcpy(&pub_arr, pk_bytes);
        var sig_arr: [64]u8 = undefined;
        @memcpy(&sig_arr, sig_bytes);
        const pk = Ed25519.PublicKey.fromBytes(pub_arr) catch return error.HostKeyVerificationFailed;
        const signature = Ed25519.Signature.fromBytes(sig_arr);
        signature.verify(h, pk) catch return error.HostKeyVerificationFailed;
    } else if (std.mem.eql(u8, key_type, "ssh-rsa")) {
        var ksr = SliceReader{ .b = k_s };
        _ = try ksr.string(); // type
        const e = try ksr.string();
        const n = try ksr.string();
        const pk = rsa.PublicKey.fromBytes(n, e) catch return error.HostKeyVerificationFailed;
        if (std.mem.eql(u8, sig_algo, "rsa-sha2-256")) {
            rsa.verifyPkcs1v15(pk, Sha256, h, sig_bytes) catch return error.HostKeyVerificationFailed;
        } else if (std.mem.eql(u8, sig_algo, "rsa-sha2-512")) {
            rsa.verifyPkcs1v15(pk, Sha512, h, sig_bytes) catch return error.HostKeyVerificationFailed;
        } else if (std.mem.eql(u8, sig_algo, "ssh-rsa")) {
            // Legacy SHA-1 (RFC 4253 §6.6). Reached only from the KEX host-key
            // check when the caller opted into `ssh-rsa`: `publickey` userauth
            // refuses the name before it gets here (`keyBlobTypeFor`).
            rsa.verifyPkcs1v15(pk, Sha1, h, sig_bytes) catch return error.HostKeyVerificationFailed;
        } else return error.UnsupportedAlgorithm;
    } else if (std.mem.eql(u8, key_type, "ecdsa-sha2-nistp256")) {
        try verifyEcdsa(EcdsaP256, "nistp256", k_s, sig_bytes, h);
    } else if (std.mem.eql(u8, key_type, "ecdsa-sha2-nistp384")) {
        try verifyEcdsa(EcdsaP384, "nistp384", k_s, sig_bytes, h);
    } else if (std.mem.eql(u8, key_type, "ecdsa-sha2-nistp521")) {
        try verifyEcdsa(EcdsaP521, "nistp521", k_s, sig_bytes, h);
    } else if (std.mem.eql(u8, key_type, mldsa_ed25519.name)) {
        // `string name || string(mldsa_pk || ed25519_pk)` and
        // `string name || string(mldsa_sig || ed25519_sig)`; both halves
        // must verify (`mldsa_ed25519.verify`).
        var ksr = SliceReader{ .b = k_s };
        _ = try ksr.string(); // type
        const pk_bytes = try ksr.string();
        if (pk_bytes.len != mldsa_ed25519.public_length or sig_bytes.len != mldsa_ed25519.signature_length)
            return error.HostKeyVerificationFailed;
        // Its own frame (`never_inline`): ReleaseSmall inlined std's ML-DSA
        // verify here, a 124 KiB frame every host-key check paid for, whatever
        // the key type, deeper than the curve25519/DH/ECDH client KEX burns
        // (stack probe residue rule, 2026-12-05).
        @call(.never_inline, mldsa_ed25519.verify, .{ pk_bytes[0..mldsa_ed25519.public_length], sig_bytes[0..mldsa_ed25519.signature_length], h }) catch
            return error.HostKeyVerificationFailed;
    } else if (std.mem.eql(u8, key_type, mldsa_p384.name)) {
        // `string name || string(mldsa_pk || string Q)` and
        // `string name || string(mldsa_sig || mpint r || mpint s)`.
        var ksr = SliceReader{ .b = k_s };
        _ = try ksr.string(); // type
        const pk_bytes = try ksr.string();
        if (pk_bytes.len != mldsa_p384.public_length) return error.HostKeyVerificationFailed;
        // Its own frame, as above.
        @call(.never_inline, mldsa_p384.verify, .{ pk_bytes[0..mldsa_p384.public_length], sig_bytes, h }) catch
            return error.HostKeyVerificationFailed;
    } else return error.UnsupportedAlgorithm;
}

/// RFC 5656 §3.1 / §3.1.2: `k_s` is `string type || string curve || string Q`
/// and `sig_bytes` is `mpint r || mpint s`; `E` hashes `h` with the curve's
/// own digest (SHA-256 for nistp256, SHA-384 for nistp384, §6.2.1). The
/// curve name inside the blob must be the one its type names (Go's
/// `parseECDSA` checks the same).
fn verifyEcdsa(comptime E: type, comptime curve: []const u8, k_s: []const u8, sig_bytes: []const u8, h: []const u8) TransportError!void {
    const n = E.Signature.encoded_length / 2;
    var ksr = SliceReader{ .b = k_s };
    _ = try ksr.string(); // type
    if (!std.mem.eql(u8, try ksr.string(), curve)) return error.HostKeyVerificationFailed;
    const q = try ksr.string(); // SEC1 point
    var ssr = SliceReader{ .b = sig_bytes };
    const r_m = stripLeadingZeros(try ssr.string());
    const s_m = stripLeadingZeros(try ssr.string());
    if (r_m.len > n or s_m.len > n) return error.HostKeyVerificationFailed;
    var rs = @as([2 * n]u8, @splat(0));
    @memcpy(rs[n - r_m.len .. n], r_m);
    @memcpy(rs[2 * n - s_m.len .. 2 * n], s_m);
    const pk = E.PublicKey.fromSec1(q) catch return error.HostKeyVerificationFailed;
    const signature = E.Signature.fromBytes(rs);
    signature.verify(h, pk) catch return error.HostKeyVerificationFailed;
}

/// The client-side host-key gate, shared verbatim by all three KEX methods:
/// parse the key type out of `K_S`, put the key to the caller's policy, then
/// run this module's own two checks (negotiated-algorithm agreement, then the
/// signature over `H`).
///
/// Every refusal is recorded in `policy.failure` — when the caller asked for
/// one — *before* the error is returned, which is the whole point: three
/// distinct refusals used to arrive as one indistinguishable
/// `error.HostKeyVerificationFailed`.
fn gateHostKey(
    policy: HostKeyPolicy,
    k_s: []const u8,
    sig: []const u8,
    h: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    var ksr = SliceReader{ .b = k_s };
    const key_type = try ksr.string();

    switch (policy.verifier.verify(.{
        .host = policy.host,
        .port = policy.port,
        .key_type = key_type,
        .key_blob = k_s,
    })) {
        .accept => {},
        .reject => |why| {
            if (policy.failure) |out| out.* = .{ .policy = why };
            return error.HostKeyVerificationFailed;
        },
    }

    // A host CERTIFICATE (`certs`): `K_S` is the certificate, the exchange
    // hash is signed by the certified key under the plain algorithm. Whether
    // the certificate itself is good (CA, validity, principal) was the
    // verifier's question above (`certs.CertChecker`).
    if (certs.algorithmFor(negotiated_host_key_algorithm)) |ca| {
        try verifyCertHostSignature(policy, ca, key_type, k_s, sig, h);
        if (policy.record) |r| try r.keep(k_s, sig);
        return;
    }
    checkHostKeyAlgorithmAgreement(negotiated_host_key_algorithm, key_type, sig) catch |e| {
        if (policy.failure) |out| switch (e) {
            error.HostKeyVerificationFailed => out.* = .algorithm_mismatch,
            error.UnsupportedAlgorithm => out.* = .unsupported_algorithm,
            else => {},
        };
        return e;
    };
    verifySignature(key_type, k_s, sig, h) catch |e| {
        if (policy.failure) |out| switch (e) {
            error.HostKeyVerificationFailed => out.* = .bad_signature,
            error.UnsupportedAlgorithm => out.* = .unsupported_algorithm,
            else => {},
        };
        return e;
    };
    if (policy.record) |r| try r.keep(k_s, sig);
}

/// `gateHostKey` for a negotiated certificate algorithm `ca`: `K_S` must be
/// a certificate of `ca`'s type, the signature blob must name `ca`'s plain
/// algorithm, and it must verify under the certified key.
fn verifyCertHostSignature(
    policy: HostKeyPolicy,
    ca: certs.Algorithm,
    key_type: []const u8,
    k_s: []const u8,
    sig: []const u8,
    h: []const u8,
) TransportError!void {
    var sr = SliceReader{ .b = sig };
    const sig_algo = try sr.string();
    if (!std.mem.eql(u8, key_type, ca.cert_type) or !std.mem.eql(u8, sig_algo, ca.plain)) {
        if (policy.failure) |out| out.* = .algorithm_mismatch;
        return error.HostKeyVerificationFailed;
    }
    var cert: certs.Certificate = undefined;
    cert.parse(k_s) catch {
        if (policy.failure) |out| out.* = .bad_signature;
        return error.HostKeyVerificationFailed;
    };
    const key = cert.key();
    verifySignature(key.kind.name(), key.blob, sig, h) catch |e| {
        if (policy.failure) |out| switch (e) {
            error.HostKeyVerificationFailed => out.* = .bad_signature,
            error.UnsupportedAlgorithm => out.* = .unsupported_algorithm,
            else => {},
        };
        return e;
    };
}

/// curve25519-sha256 client side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it, std's
/// X25519 / ML-KEM / modexp frames included.
pub fn curve25519Kex(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    return burn.run(burn.kex_x25519_burn, TransportError!void, curve25519KexInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm });
}

fn curve25519KexInto(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    out.* = try curve25519KexBody(r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm);
}

/// Run the client side of curve25519-sha256 key exchange (RFC 8731):
/// SSH_MSG_KEX_ECDH_INIT (`Q_C`) → SSH_MSG_KEX_ECDH_REPLY (`K_S`, `Q_S`,
/// signature), compute `K` and `H`, verify the host key via
/// `policy.verifier`, cross-check `negotiated_host_key_algorithm` against
/// `K_S`/the signature blob, then verify the signature over `H`.
fn curve25519KexBody(
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!KexResult {
    var seed: [32]u8 = undefined;
    entropy.fill(&seed);
    defer std.crypto.secureZero(u8, &seed);
    const kp = X25519.KeyPair.generateDeterministic(seed);
    const q_c = kp.public_key;

    // SSH_MSG_KEX_ECDH_INIT: byte || string Q_C.
    var ibuf: [64]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&ibuf);
    iw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) catch return error.KexFailed;
    messages.writeString(&iw, &q_c) catch return error.KexFailed;
    try writePacket(w, ciphers.w, entropy, iw.buffered());

    // SSH_MSG_KEX_ECDH_REPLY.
    var buf: [large_frame_len]u8 = undefined; // the reply: K_S (a certificate) and a signature
    const pkt = try readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY)) return error.KexFailed;

    var cur = SliceReader{ .b = pkt.payload[1..] };
    const k_s = try cur.string();
    const q_s = try cur.string();
    const sig = try cur.string();
    if (q_s.len != 32) return error.KexFailed;

    var q_s_arr: [32]u8 = undefined;
    @memcpy(&q_s_arr, q_s);
    var shared = X25519.scalarmult(kp.secret_key, q_s_arr) catch return error.KexFailed;
    defer std.crypto.secureZero(u8, &shared);

    var kmbuf: [4 + 33]u8 = undefined;
    defer std.crypto.secureZero(u8, &kmbuf);
    const k_mpint = encodeMpint(&kmbuf, &shared);

    // H = SHA256(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K).
    var h: [32]u8 = undefined;
    {
        var sh = Sha256.init(.{});
        hashString(&sh, client_id);
        hashString(&sh, server_id);
        hashString(&sh, client_kexinit_payload);
        hashString(&sh, server_kexinit_payload);
        hashString(&sh, k_s);
        hashString(&sh, &q_c);
        hashString(&sh, q_s);
        sh.update(k_mpint); // K, already mpint-encoded
        sh.final(&h);
    }

    try gateHostKey(policy, k_s, sig, &h, negotiated_host_key_algorithm);

    // Legacy path: `k_enc_len == 0` makes `buildCipher` mpint-encode
    // `shared_secret` on demand (byte-identical to the pre-widening result).
    var res = KexResult{ .shared_secret = shared, .hash_len = 32 };
    @memcpy(res.exchange_hash[0..32], &h);
    Sha256.hash(k_s, &res.host_key_digest, .{});
    return res;
}

/// True for either negotiated curve25519 KEX name (both dispatch to
/// `curve25519Kex` — `@libssh.org` is the pre-standardization alias for the
/// same RFC 8731 algorithm, not a different one).
fn isCurve25519Kex(name: []const u8) bool {
    return std.mem.eql(u8, name, "curve25519-sha256") or
        std.mem.eql(u8, name, "curve25519-sha256@libssh.org");
}

// ── NIST ECDH (RFC 5656 §4: ecdh-sha2-nistp256 / -nistp384) ─────────────────

/// One `ecdh-sha2-nist*` method: the curve (the `p256`, `p384`, `p521`
/// modules' constant-time `mul`; not std's, whose table select an optimizer
/// may turn into branches on the scalar) and
/// the exchange-hash function RFC 5656 §6.2.1 pairs with it. `pub` so the
/// server role (`server.ecdhNistKexServer`) uses the same table.
pub const EcdhNist = enum {
    p256,
    p384,
    p521,

    pub fn forName(name: []const u8) ?EcdhNist {
        if (std.mem.eql(u8, name, "ecdh-sha2-nistp256")) return .p256;
        if (std.mem.eql(u8, name, "ecdh-sha2-nistp384")) return .p384;
        if (std.mem.eql(u8, name, "ecdh-sha2-nistp521")) return .p521;
        return null;
    }

    pub fn Curve(comptime c: EcdhNist) type {
        return switch (c) {
            .p256 => P256,
            .p384 => P384,
            .p521 => p521.P521,
        };
    }

    pub fn Hash(comptime c: EcdhNist) type {
        return switch (c) {
            .p256 => Sha256,
            .p384 => Sha384,
            .p521 => Sha512,
        };
    }

    /// Scalar and field-element byte length.
    pub fn len(comptime c: EcdhNist) usize {
        return switch (c) {
            .p256 => 32,
            .p384 => 48,
            .p521 => 66,
        };
    }

    /// Mask for a candidate scalar's top byte, so a draw has the order's bit
    /// length: P-521's n has 521 bits, one in its top byte; without it 127
    /// of 128 draws would be rejected and 64 tries would fail most of the time.
    pub fn topMask(comptime c: EcdhNist) u8 {
        return switch (c) {
            .p256, .p384 => 0xff,
            .p521 => 0x01,
        };
    }

    /// The SEC1 uncompressed point both sides send (`04 || x || y`). Only
    /// this form is accepted from the peer, as Go does (`elliptic.Unmarshal`)
    /// and as every OpenSSH sends it.
    pub fn pointLen(comptime c: EcdhNist) usize {
        return 1 + 2 * c.len();
    }
};

pub fn isEcdhNistKex(name: []const u8) bool {
    return EcdhNist.forName(name) != null;
}

/// An ephemeral key pair on `c`: a uniformly drawn canonical nonzero scalar
/// (rejection sampling, as dtls's secp256r1 share does) and its public point.
pub fn EcdhNistKeyPair(comptime c: EcdhNist) type {
    return struct {
        secret: [c.len()]u8,
        public: [c.pointLen()]u8,

        pub fn generate(entropy: Entropy) TransportError!@This() {
            for (0..64) |_| {
                var candidate: [c.len()]u8 = undefined;
                defer std.crypto.secureZero(u8, &candidate);
                entropy.fill(&candidate);
                candidate[0] &= c.topMask();
                if (fromScalar(candidate)) |kp| return kp;
            }
            return error.KexFailed;
        }

        /// The pair for `candidate`, or null when it is not a canonical
        /// nonzero scalar (the caller draws again). Only that one bit is
        /// branched on: the zero test ORs every byte, and only its verdict is
        /// declassified for ctgrind (`ctgrind_harness.zig`'s `ecdh`).
        pub fn fromScalar(candidate: [c.len()]u8) ?@This() {
            const C = c.Curve();
            C.scalar.rejectNonCanonical(candidate, .big) catch return null;
            var acc: u8 = 0;
            for (candidate) |b| acc |= b;
            if (declassified(acc == 0)) return null;
            const point = C.basePoint.mul(candidate, .big) catch return null;
            return .{ .secret = candidate, .public = point.toUncompressedSec1() };
        }

        pub fn zeroize(self: *@This()) void {
            std.crypto.secureZero(u8, &self.secret);
        }
    };
}

/// The RFC 5656 §4 shared secret: the x-coordinate of `secret * peer`, with
/// `peer` required to be an uncompressed SEC1 point ON the curve (std's
/// `fromSec1` checks the equation; the identity has no uncompressed encoding)
/// and the product required not to be the identity. Returned as a big-endian
/// field element of the curve's full length.
// secret-api-ok: a KEX step, called only from the ECDH KEX bodies (client and server), which run under the KEX burn; `pub` for stackprobe_test and the ctgrind harness.
pub fn ecdhNistShared(comptime c: EcdhNist, secret: *const [c.len()]u8, peer: []const u8) TransportError![c.len()]u8 {
    const C = c.Curve();
    if (peer.len != c.pointLen() or peer[0] != 0x04) return error.KexFailed;
    const q = C.fromSec1(peer) catch return error.KexFailed;
    const p = q.mul(secret.*, .big) catch return error.KexFailed;
    return p.affineCoordinates().x.toBytes(.big);
}

/// `H = HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)` (RFC 5656
/// §4: `Q_C`/`Q_S` are `string`s, `K` an mpint) into `res`, with `K`'s mpint
/// encoding kept in `res.k_enc` for the KDF. Shared by both roles.
pub fn ecdhNistFinish(
    comptime c: EcdhNist,
    res: *KexResult,
    shared_x: *const [c.len()]u8,
    client_id: []const u8,
    server_id: []const u8,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    k_s: []const u8,
    q_c: []const u8,
    q_s: []const u8,
) TransportError!void {
    const H = c.Hash();
    {
        var kw: std.Io.Writer = .fixed(&res.k_enc);
        messages.writeMpint(&kw, stripLeadingZeros(shared_x)) catch return error.KexFailed;
        res.k_enc_len = @intCast(kw.buffered().len);
    }
    res.hash_len = H.digest_length;
    var sh = H.init(.{});
    hashStringH(H, &sh, client_id);
    hashStringH(H, &sh, server_id);
    hashStringH(H, &sh, client_kexinit_payload);
    hashStringH(H, &sh, server_kexinit_payload);
    hashStringH(H, &sh, k_s);
    hashStringH(H, &sh, q_c);
    hashStringH(H, &sh, q_s);
    sh.update(res.k_enc[0..res.k_enc_len]);
    sh.final(res.exchange_hash[0..H.digest_length]);
}

/// ecdh-sha2-nistp256 / -nistp384 client side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it.
pub fn ecdhNistKex(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    kex_name: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    return burn.run(burn.kex_ecdh_burn, TransportError!void, ecdhNistKexInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, kex_name, negotiated_host_key_algorithm });
}

fn ecdhNistKexInto(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    kex_name: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    switch (EcdhNist.forName(kex_name) orelse return error.UnsupportedAlgorithm) {
        inline else => |c| try ecdhNistKexBody(c, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm),
    }
}

/// Run the client side of RFC 5656 §4 ECDH: SSH_MSG_KEX_ECDH_INIT (`Q_C`) →
/// SSH_MSG_KEX_ECDH_REPLY (`K_S`, `Q_S`, signature), validate `Q_S`, compute
/// `K` and `H`, then the same host-key gate as every other method.
fn ecdhNistKexBody(
    comptime c: EcdhNist,
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    var kp = try EcdhNistKeyPair(c).generate(entropy);
    defer kp.zeroize();

    // SSH_MSG_KEX_ECDH_INIT: byte || string Q_C.
    var ibuf: [8 + c.pointLen()]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&ibuf);
    iw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) catch return error.KexFailed;
    messages.writeString(&iw, &kp.public) catch return error.KexFailed;
    try writePacket(w, ciphers.w, entropy, iw.buffered());

    // SSH_MSG_KEX_ECDH_REPLY: byte || string K_S || string Q_S || string sig.
    var buf: [large_frame_len]u8 = undefined; // the reply: K_S (a certificate) and a signature
    const pkt = try readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY)) return error.KexFailed;
    var cur = SliceReader{ .b = pkt.payload[1..] };
    const k_s = try cur.string();
    const q_s = try cur.string();
    const sig = try cur.string();

    var shared = try ecdhNistShared(c, &kp.secret, q_s);
    defer std.crypto.secureZero(u8, &shared);

    out.* = .{};
    try ecdhNistFinish(c, out, &shared, client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, &kp.public, q_s);
    try gateHostKey(policy, k_s, sig, out.hash(), negotiated_host_key_algorithm);
    Sha256.hash(k_s, &out.host_key_digest, .{});
}

// ── classic MODP Diffie-Hellman (RFC 4253 §8 + RFC 3526) ────────────────────

/// RFC 3526 §3 2048-bit MODP group prime (`diffie-hellman-group14-sha256`),
/// verified byte-for-byte: computed from the RFC closed form
/// `p = 2^2048 - 2^1984 - 1 + 2^64 * (floor(2^1918 * pi) + 124476)` and
/// confirmed prime + equal to the RFC 3526 §3 hex (see the module's
/// prime-bit-length tests). Generator is g = 2.
const group14_prime_hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

/// RFC 3526 §5 4096-bit MODP group prime (`diffie-hellman-group16-sha512`),
/// verified byte-for-byte the same way as `group14_prime_hex`
/// (`p = 2^4096 - 2^4032 - 1 + 2^64 * (floor(2^3966 * pi) + 240904)`).
/// Generator is g = 2.
const group16_prime_hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D788719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA993B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF";

/// RFC 2409 §6.2 1024-bit MODP group ("Oakley group 2",
/// `diffie-hellman-group1-sha1`, RFC 4253 §8.1): `p = 2^1024 - 2^960 - 1 +
/// 2^64 * (floor(2^894 * pi) + 129093)`. It shares its leading digits with
/// the RFC 3526 primes (the test "group1 prime" checks that). Generator 2.
/// Legacy only (`insecure_kex_algorithms`).
const group1_prime_hex =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";

/// Decode a compile-time hex string into a byte array.
fn hexBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    @setEvalBranchQuota(20000);
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

const group1_prime = hexBytes(group1_prime_hex);
const group14_prime = hexBytes(group14_prime_hex);
const group16_prime = hexBytes(group16_prime_hex);

/// Big-endian magnitude minus one, computed at comptime (used to derive
/// `p-1` from each group's prime for the RFC 4253 §8 `1 < e,f < p-1` upper-
/// bound check below — general subtract-with-borrow, not a "decrement the
/// last byte" shortcut, so it stays correct even though these particular
/// primes happen to end in a non-zero byte).
fn decrementBigEndian(comptime n: usize, bytes: [n]u8) [n]u8 {
    var out = bytes;
    var i: usize = n;
    while (i > 0) {
        i -= 1;
        if (out[i] != 0) {
            out[i] -= 1;
            break;
        }
        out[i] = 0xff;
    }
    return out;
}

const group1_prime_minus_1 = decrementBigEndian(group1_prime.len, group1_prime);
const group14_prime_minus_1 = decrementBigEndian(group14_prime.len, group14_prime);
const group16_prime_minus_1 = decrementBigEndian(group16_prime.len, group16_prime);

/// `a >= b`, comparing two non-negative big-endian magnitudes. `b` is
/// always a caller-supplied constant with no leading zero byte (e.g.
/// `DhGroup.prime_minus_1`); `a` is expected to already be
/// `stripLeadingZeros`'d. A longer magnitude (no leading zero) is always
/// numerically larger; equal-length magnitudes compare lexicographically,
/// which is order-preserving for big-endian byte strings.
fn magnitudeGreaterOrEqual(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return a.len > b.len;
    return std.mem.order(u8, a, b) != .lt;
}

/// The RFC 3526 group parameters (prime + which digest the KEX method hashes
/// with) for one `diffie-hellman-group*` name. `pub` so the server-role
/// `dhGroupKexServer` (server.zig) can reuse the same primes + digest choice.
pub const DhGroup = struct {
    prime: []const u8,
    /// `prime - 1`, precomputed, for the RFC 4253 §8 `1 < e,f < p-1` upper-
    /// bound peer-value check (`magnitudeGreaterOrEqual`).
    prime_minus_1: []const u8,
    /// true → SHA-512 (group16), false → SHA-256 (group14) unless `sha1`.
    sha512: bool,
    /// true → SHA-1 (the legacy `-sha1` methods); `sha512` is then false.
    sha1: bool = false,

    pub fn forName(name: []const u8) ?DhGroup {
        if (std.mem.eql(u8, name, "diffie-hellman-group14-sha256"))
            return .{ .prime = &group14_prime, .prime_minus_1 = &group14_prime_minus_1, .sha512 = false };
        if (std.mem.eql(u8, name, "diffie-hellman-group16-sha512"))
            return .{ .prime = &group16_prime, .prime_minus_1 = &group16_prime_minus_1, .sha512 = true };
        if (std.mem.eql(u8, name, "diffie-hellman-group14-sha1"))
            return .{ .prime = &group14_prime, .prime_minus_1 = &group14_prime_minus_1, .sha512 = false, .sha1 = true };
        if (std.mem.eql(u8, name, "diffie-hellman-group1-sha1"))
            return .{ .prime = &group1_prime, .prime_minus_1 = &group1_prime_minus_1, .sha512 = false, .sha1 = true };
        return null;
    }

    /// The exchange-hash digest of this method.
    pub fn digest(self: DhGroup) KexDigest {
        return if (self.sha1) .sha1 else if (self.sha512) .sha512 else .sha256;
    }

    /// RFC 4253 §8: `1 < v < p-1`. Rejects `v == 0`, `v == 1`, `v >= p-1`
    /// (which includes `v == p` and `v == p-1` — the degenerate residues
    /// that force a known `K` on these safe-prime groups) and `v > p`
    /// (oversized). `v` must already be `stripLeadingZeros`'d.
    pub fn rejectsDegeneratePeerValue(self: DhGroup, v: []const u8) bool {
        if (v.len == 0 or (v.len == 1 and v[0] <= 1)) return true;
        if (v.len > self.prime.len) return true;
        if (magnitudeGreaterOrEqual(v, self.prime_minus_1)) return true;
        return false;
    }
};

/// The hash a finite-field DH method (fixed group or GEX) runs its exchange
/// hash and KDF on.
pub const KexDigest = enum {
    sha1,
    sha256,
    sha512,

    fn Hash(comptime d: KexDigest) type {
        return switch (d) {
            .sha1 => Sha1,
            .sha256 => Sha256,
            .sha512 => Sha512,
        };
    }
};

/// RFC 4253 §8 `H = HASH(V_C || V_S || I_C || I_S || K_S || e || f || K)`
/// for a fixed-group method into `res` (`exchange_hash`, `hash_len`); both
/// roles call it. `e`, `f`, `k` are minimal magnitudes, hashed as mpints.
// secret-api-ok: a KEX step, called only from the DH KEX bodies (client dhGroupKexInto, server dhGroupKexServerInto), which run under burn.kex_dh_burn; pub for server.zig and the tests.
pub fn dhGroupExchangeHash(
    res: *KexResult,
    d: KexDigest,
    client_id: []const u8,
    server_id: []const u8,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    k_s: []const u8,
    e: []const u8,
    f: []const u8,
    k: []const u8,
) void {
    switch (d) {
        inline else => |dd| {
            const H = dd.Hash();
            var sh = H.init(.{});
            hashStringH(H, &sh, client_id);
            hashStringH(H, &sh, server_id);
            hashStringH(H, &sh, client_kexinit_payload);
            hashStringH(H, &sh, server_kexinit_payload);
            hashStringH(H, &sh, k_s);
            hashMpint(H, &sh, e);
            hashMpint(H, &sh, f);
            hashMpint(H, &sh, k);
            sh.final(res.exchange_hash[0..H.digest_length]);
            res.hash_len = H.digest_length;
        },
    }
}

/// The largest DH-group prime magnitude byte length (group16, 4096-bit).
pub const dh_max_prime_len = group16_prime.len;

/// Octets of a Diffie-Hellman secret exponent, for the fixed groups and
/// group exchange alike: 512 bits whatever the prime, as OpenSSH and Go.
/// They give 256 bits against Pollard's lambda, more than any group here is
/// worth (RFC 7919 §5.2), and a full-length exponent let an unauthenticated
/// client buy several times the CPU per key exchange.
pub const dh_exponent_len = 64;

/// A fresh secret exponent (never zero, and below every prime accepted).
pub fn dhSecretExponent(entropy: Entropy, x: *[dh_exponent_len]u8) void {
    entropy.fill(x);
    x[x.len - 1] |= 1;
}

pub fn isDhGroupKex(name: []const u8) bool {
    return DhGroup.forName(name) != null;
}

/// `update` a big-endian magnitude as an RFC 4251 §5 mpint (uint32 len ||
/// bytes, with a leading 0x00 sign-pad byte if the top bit is set) into
/// either a SHA-256 or SHA-512 exchange-hash context.
pub fn hashMpint(comptime H: type, sh: *H, magnitude: []const u8) void {
    var mbuf: [max_k_enc_len]u8 = undefined;
    const enc = encodeMpint(&mbuf, magnitude);
    sh.update(enc);
}

pub fn hashStringH(comptime H: type, sh: *H, data: []const u8) void {
    var lb: [4]u8 = undefined;
    std.mem.writeInt(u32, &lb, @intCast(data.len), .big);
    sh.update(&lb);
    sh.update(data);
}

/// `base^exp mod prime` for an RFC 3526 group prime (group14 or group16),
/// constant-time in the secret exponent, returning the minimal big-endian
/// magnitude in `out`. `pub` for `dhGroupKexServer`'s reuse.
///
/// montint's `powMontBits` (fixed 5-bit windows, branchless table gather), with
/// the exponent loaded by a branchless limb loader; its length in octets is
/// public and sets the work. NOT `std.crypto.ff`'s
/// `powWithEncodedExponent`: measured (threshold_ecdsa ctgrind,
/// objdump), LLVM compiles its constant-time window select to a conditional
/// jump in ReleaseFast, so the DH secret's 4-bit windows leaked here.
pub fn dhPowModPrime(prime_be: []const u8, base_be: []const u8, exp_be: []const u8, out: []u8) TransportError![]const u8 {
    return switch (prime_be.len) {
        group1_prime.len => dhPowN(1024, prime_be, base_be, exp_be, out),
        group14_prime.len => dhPowN(2048, prime_be, base_be, exp_be, out),
        group16_prime.len => dhPowN(4096, prime_be, base_be, exp_be, out),
        else => error.KexFailed,
    };
}

fn dhPowN(comptime bits: comptime_int, prime_be: []const u8, base_be: []const u8, exp_be: []const u8, out: []u8) TransportError![]const u8 {
    const M = montint.Modint(bits);
    const L = @typeInfo(M.Elem).array.len;
    if (exp_be.len > M.encoded_bytes) return error.KexFailed;
    const m = M.fromBytesBE(prime_be) catch return error.KexFailed; // public
    const base = m.elementFromBytesBE(base_be) catch return error.KexFailed; // public (g, or the peer's value)
    var e = beToLimbsCt(L, exp_be);
    defer std.crypto.secureZero(u64, &e);
    var r = m.powMontBits(&base, &e, 8 * exp_be.len);
    defer std.crypto.secureZero(u64, &r);
    var full: [M.encoded_bytes]u8 = undefined;
    defer std.crypto.secureZero(u8, &full);
    m.toBytesBE(&r, &full);
    // The magnitude's length follows the value (an mpint drops leading zeros
    // by definition — RFC 4251 §5); for K that is the protocol's, not ours.
    const mag = stripLeadingZeros(&full);
    if (mag.len > out.len) return error.KexFailed;
    @memcpy(out[0..mag.len], mag);
    return out[0..mag.len];
}

/// A big-endian byte string as an `L`-limb little-endian value with no
/// value-dependent branch (the only branch is on the public byte position).
fn beToLimbsCt(comptime L: usize, be: []const u8) [L]u64 {
    var v = @as([L]u64, @splat(0));
    var idx: usize = 0;
    var i: usize = be.len;
    while (i > 0) : (idx += 8) {
        i -= 1;
        const limb = idx >> 6;
        if (limb >= L) break;
        v[limb] |= @as(u64, be[i]) << @intCast(idx & 63);
    }
    return v;
}

/// diffie-hellman-group14/16 client side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it, std's
/// X25519 / ML-KEM / modexp frames included.
pub fn dhGroupKex(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    kex_name: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    return burn.run(burn.kex_dh_burn, TransportError!void, dhGroupKexInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, kex_name, negotiated_host_key_algorithm });
}

fn dhGroupKexInto(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    kex_name: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    out.* = try dhGroupKexBody(r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, kex_name, negotiated_host_key_algorithm);
}

/// Run the client side of classic MODP Diffie-Hellman key exchange (RFC 4253
/// §8.1, RFC 3526 groups): send SSH_MSG_KEXDH_INIT (`e = g^x mod p`), receive
/// SSH_MSG_KEXDH_REPLY (`K_S`, `f = g^y mod p`, signature), compute
/// `K = f^x mod p`, and `H = HASH(V_C‖V_S‖I_C‖I_S‖K_S‖e‖f‖K)` where `e`, `f`,
/// `K` are mpints and HASH is SHA-256 (group14) or SHA-512 (group16). Then
/// verify the host key, cross-check `negotiated_host_key_algorithm` against
/// `K_S`/the signature blob, and verify the signature over `H`.
fn dhGroupKexBody(
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    kex_name: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!KexResult {
    const group = DhGroup.forName(kex_name) orelse return error.UnsupportedAlgorithm;
    const g = [_]u8{2};

    var x: [dh_exponent_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &x);
    dhSecretExponent(entropy, &x);

    // e = g^x mod p.
    var ebuf: [group16_prime.len]u8 = undefined;
    const e = try dhPowModPrime(group.prime, &g, &x, &ebuf);

    // SSH_MSG_KEXDH_INIT: byte || mpint e.
    var ibuf: [8 + group16_prime.len]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&ibuf);
    iw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) catch return error.KexFailed;
    messages.writeMpint(&iw, e) catch return error.KexFailed;
    try writePacket(w, ciphers.w, entropy, iw.buffered());

    // SSH_MSG_KEXDH_REPLY: byte || string K_S || mpint f || string sig.
    var buf: [large_frame_len]u8 = undefined; // the reply: K_S (a certificate) and a signature
    const pkt = try readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY)) return error.KexFailed;
    var cur = SliceReader{ .b = pkt.payload[1..] };
    const k_s = try cur.string();
    const f = try cur.string(); // mpint magnitude (leading sign-pad, if any)
    const sig = try cur.string();

    // 1 < f < p-1 (reject degenerate peer values — RFC 4253 §8. `f == p`
    // or `f == p-1` would force a known K on these safe-prime groups).
    const f_mag = stripLeadingZeros(f);
    if (group.rejectsDegeneratePeerValue(f_mag)) return error.KexFailed;

    // K = f^x mod p.
    var kbuf: [group16_prime.len]u8 = undefined;
    defer std.crypto.secureZero(u8, &kbuf);
    const k_mag = try dhPowModPrime(group.prime, f_mag, &x, &kbuf);

    var res = KexResult{};
    dhGroupExchangeHash(&res, group.digest(), client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, e, f_mag, k_mag);

    // K into the result's KDF-encoding buffer as an mpint.
    {
        var kw: std.Io.Writer = .fixed(&res.k_enc);
        messages.writeMpint(&kw, k_mag) catch return error.KexFailed;
        res.k_enc_len = @intCast(kw.buffered().len);
    }

    try gateHostKey(policy, k_s, sig, res.hash(), negotiated_host_key_algorithm);
    Sha256.hash(k_s, &res.host_key_digest, .{});

    return res;
}

// ── DH group exchange (RFC 4419: diffie-hellman-group-exchange-sha256) ─────

pub const dh_gex_name = "diffie-hellman-group-exchange-sha256";
/// The legacy SHA-1 variant (`insecure_kex_algorithms`): the same exchange,
/// hashed with SHA-1 (RFC 4419 §4.1).
pub const dh_gex_sha1_name = "diffie-hellman-group-exchange-sha1";

pub fn isDhGexKex(name: []const u8) bool {
    return std.mem.eql(u8, name, dh_gex_name) or std.mem.eql(u8, name, dh_gex_sha1_name);
}

/// The exchange-hash digest of a GEX method name (`isDhGexKex`).
pub fn gexDigest(name: []const u8) KexDigest {
    return if (std.mem.eql(u8, name, dh_gex_sha1_name)) .sha1 else .sha256;
}

/// RFC 4419 message numbers. They reuse 31..33 of the fixed-group exchange
/// (the method decides which is meant), so they are not `MessageType` tags.
pub const msg_kex_dh_gex_request: u8 = 34;
pub const msg_kex_dh_gex_group: u8 = 31;
pub const msg_kex_dh_gex_init: u8 = 32;
pub const msg_kex_dh_gex_reply: u8 = 33;

/// What a client asks for (min, n, max), and the range of server primes it
/// accepts. The floor is RFC 8270's 2048 (OpenSSH `DH_GRP_MIN`, Go's
/// `dhGroupExchangeMinimumBits`), and stays there: a server that offers only
/// 2048-bit groups is still accepted. The preferred size is 3072 since
/// 2026-12-04 (was Go's 2048): the group size matched to a 128-bit cipher
/// (RFC 8270 §4 / NIST SP 800-57), what OpenSSH's `dh_estimate` asks for with
/// AES-128 (it asks 7680/8192 for 256-bit keys). A server choosing between
/// 2048 and 4096 now sees a client that wants more than 2048.
pub const gex_min_bits: u32 = 2048;
pub const gex_preferred_bits: u32 = 3072;
/// **Consumer build option** (CONVENTIONS §4.2): `-Dssh-gex-max-bits=N`
/// (4096..8192, a multiple of 1024), or `-Dprofile=small` → 4096. The client
/// then asks for at most N bits and refuses a larger server group with
/// `error.KexFailed` (`gexGroupBitsOk`), and `GexMod` carries no slot above
/// N — the same `DynModint(N)` type as rsa's at the same cap, so the two
/// drop together. Default 8192 (Go's maximum; the graded scope).
pub const gex_max_bits: u32 = zl_options.ssh_gex_max_bits orelse switch (zl_options.profile) {
    .default => 8192,
    .small => 4096,
};
comptime {
    if (gex_max_bits < 4096 or gex_max_bits > 8192 or gex_max_bits % 1024 != 0)
        @compileError("ssh-gex-max-bits must be 4096..8192 and a multiple of 1024");
}
const zl_options = @import("zl_options");

/// Whether a server group of `pbits` bits is in the range the client asked for.
fn gexGroupBitsOk(pbits: usize) bool {
    return pbits >= gex_min_bits and pbits <= gex_max_bits;
}

/// The server-chosen prime runs on montint's run-time modulus (constant-time
/// `pow`); `gex_max_bits` is the largest group a client here accepts.
pub const GexMod = montint.DynModint(gex_max_bits);
pub const gex_max_prime_len = gex_max_bits / 8;

/// Bit length of a big-endian magnitude with no leading zero byte.
fn magnitudeBits(m: []const u8) usize {
    if (m.len == 0) return 0;
    return 8 * (m.len - 1) + (8 - @as(usize, @clz(m[0])));
}

/// `base^exp mod m` on a run-time GEX prime, the minimal magnitude into `out`.
pub fn gexPow(m: *const GexMod, base_be: []const u8, exp_be: []const u8, out: []u8) TransportError![]const u8 {
    const base = m.elemFromBytesBE(base_be) catch return error.KexFailed; // public
    var e = GexMod.loadBE(exp_be) catch return error.KexFailed;
    defer std.crypto.secureZero(u64, &e);
    var r = m.powBits(&base, &e, 8 * exp_be.len);
    defer std.crypto.secureZero(u64, &r);
    var full: [gex_max_prime_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &full);
    const n = m.byteLen();
    m.toBytesBE(&r, full[0..n]);
    const mag = stripLeadingZeros(full[0..n]);
    if (mag.len > out.len) return error.KexFailed;
    @memcpy(out[0..mag.len], mag);
    return out[0..mag.len];
}

/// `1 < v < p - 1` for a peer value `v` (minimal magnitude) and a group
/// prime `p` (RFC 4253 §8, which RFC 4419 §3 inherits; Go checks the same).
pub fn gexRejectsPeerValue(p: []const u8, v: []const u8) bool {
    if (v.len == 0 or (v.len == 1 and v[0] <= 1)) return true;
    var pm1_buf: [gex_max_prime_len]u8 = undefined;
    @memcpy(pm1_buf[0..p.len], p);
    const pm1 = pm1_buf[0..p.len];
    var i: usize = pm1.len;
    while (i > 0) {
        i -= 1;
        if (pm1[i] != 0) {
            pm1[i] -= 1;
            break;
        }
        pm1[i] = 0xff;
    }
    return magnitudeGreaterOrEqual(v, stripLeadingZeros(pm1));
}

/// `H = SHA256(V_C || V_S || I_C || I_S || K_S || min || n || max || p || g
/// || e || f || K)` (RFC 4419 §3), and `K`'s mpint into `res.k_enc`.
// secret-api-ok: the SHA-256 form of `gexFinishDigest`, whose KEX callers (dhGexKexBody, dhGexKexServerBody) run under burn.kex_gex_burn; this entry itself is called only by tests.
pub fn gexFinish(
    res: *KexResult,
    client_id: []const u8,
    server_id: []const u8,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    k_s: []const u8,
    req: [3]u32,
    p: []const u8,
    g: []const u8,
    e: []const u8,
    f: []const u8,
    k_mag: []const u8,
) TransportError!void {
    return gexFinishDigest(.sha256, res, client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, req, p, g, e, f, k_mag);
}

/// `gexFinish` with the method's digest `d` (`gexDigest`): SHA-1 for
/// `diffie-hellman-group-exchange-sha1`.
pub fn gexFinishDigest(
    d: KexDigest,
    res: *KexResult,
    client_id: []const u8,
    server_id: []const u8,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    k_s: []const u8,
    req: [3]u32,
    p: []const u8,
    g: []const u8,
    e: []const u8,
    f: []const u8,
    k_mag: []const u8,
) TransportError!void {
    {
        var kw: std.Io.Writer = .fixed(&res.k_enc);
        messages.writeMpint(&kw, k_mag) catch return error.KexFailed;
        res.k_enc_len = @intCast(kw.buffered().len);
    }
    switch (d) {
        inline else => |dd| {
            const H = dd.Hash();
            res.hash_len = H.digest_length;
            var sh = H.init(.{});
            hashStringH(H, &sh, client_id);
            hashStringH(H, &sh, server_id);
            hashStringH(H, &sh, client_kexinit_payload);
            hashStringH(H, &sh, server_kexinit_payload);
            hashStringH(H, &sh, k_s);
            for (req) |v| {
                var b: [4]u8 = undefined;
                std.mem.writeInt(u32, &b, v, .big);
                sh.update(&b);
            }
            hashMpint(H, &sh, p);
            hashMpint(H, &sh, g);
            hashMpint(H, &sh, e);
            hashMpint(H, &sh, f);
            sh.update(res.k_enc[0..res.k_enc_len]);
            sh.final(res.exchange_hash[0..H.digest_length]);
        },
    }
}

/// diffie-hellman-group-exchange-sha256 client side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it.
pub fn dhGexKex(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    return dhGexKexDigest(.sha256, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm);
}

/// `dhGexKex` for the method digest `d` (`gexDigest` of the negotiated
/// name): `.sha1` runs the legacy `diffie-hellman-group-exchange-sha1`.
pub fn dhGexKexDigest(
    d: KexDigest,
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    return burn.run(burn.kex_gex_burn, TransportError!void, dhGexKexBody, .{ d, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm });
}

/// RFC 4419 §3 client: GEX_REQUEST(min, n, max) → GEX_GROUP(p, g), checked
/// (p's bit length within [min, max], p odd, 1 < g < p-1 — what Go checks; like
/// Go and OpenSSH, p is not tested for primality) → GEX_INIT(e) →
/// GEX_REPLY(K_S, f, sig), then the same host-key gate as every method.
fn dhGexKexBody(
    d: KexDigest,
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    const req = [3]u32{ gex_min_bits, gex_preferred_bits, gex_max_bits };
    {
        var rb: [13]u8 = undefined;
        rb[0] = msg_kex_dh_gex_request;
        for (req, 0..) |v, i| std.mem.writeInt(u32, rb[1 + 4 * i ..][0..4], v, .big);
        try writePacket(w, ciphers.w, entropy, &rb);
    }

    // SSH_MSG_KEX_DH_GEX_GROUP: byte || mpint p || mpint g.
    var gbuf: [4096]u8 = undefined;
    const gpkt = try readKexPacket(r, ciphers, &gbuf);
    if (msgType(gpkt) != msg_kex_dh_gex_group) return error.KexFailed;
    var gcur = SliceReader{ .b = gpkt.payload[1..] };
    const p = stripLeadingZeros(try gcur.string());
    const g = stripLeadingZeros(try gcur.string());
    const pbits = magnitudeBits(p);
    if (!gexGroupBitsOk(pbits)) return error.KexFailed;
    if (p[p.len - 1] & 1 == 0) return error.KexFailed;
    if (gexRejectsPeerValue(p, g)) return error.KexFailed;
    // `p`/`g` stay in `gbuf`, which no later read touches.
    const pc = p;
    const gc = g;
    const m = GexMod.fromBytesBE(pc) catch return error.KexFailed;

    var x: [dh_exponent_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &x);
    dhSecretExponent(entropy, &x);

    var ebuf: [gex_max_prime_len]u8 = undefined;
    const e = try gexPow(&m, gc, &x, &ebuf);

    // SSH_MSG_KEX_DH_GEX_INIT: byte || mpint e.
    var ibuf: [8 + gex_max_prime_len]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&ibuf);
    iw.writeByte(msg_kex_dh_gex_init) catch return error.KexFailed;
    messages.writeMpint(&iw, e) catch return error.KexFailed;
    try writePacket(w, ciphers.w, entropy, iw.buffered());

    // SSH_MSG_KEX_DH_GEX_REPLY: byte || string K_S || mpint f || string sig.
    var buf: [large_frame_len]u8 = undefined; // the reply: K_S (a certificate) and a signature
    const pkt = try readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != msg_kex_dh_gex_reply) return error.KexFailed;
    var cur = SliceReader{ .b = pkt.payload[1..] };
    const k_s = try cur.string();
    const f = stripLeadingZeros(try cur.string());
    const sig = try cur.string();
    if (gexRejectsPeerValue(pc, f)) return error.KexFailed;

    var kbuf: [gex_max_prime_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &kbuf);
    const k_mag = try gexPow(&m, f, &x, &kbuf);

    out.* = .{};
    try gexFinishDigest(d, out, client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, req, pc, gc, e, f, k_mag);
    try gateHostKey(policy, k_s, sig, out.hash(), negotiated_host_key_algorithm);
    Sha256.hash(k_s, &out.host_key_digest, .{});
}

// ── post-quantum hybrid KEX (mlkem768x25519-sha256) ─────────────────────────

/// Byte lengths of the OpenSSH `mlkem768x25519-sha256` wire values (OpenSSH
/// `PROTOCOL`, draft-kampanakis-curdle-ssh-pq-ke): the client init blob is
/// `ML-KEM-768 encapsulation key || X25519 public`, the server reply blob is
/// `ML-KEM-768 ciphertext || X25519 public`.
pub const mlkem_pk_len = MLKem768.PublicKey.encoded_length; // 1184
pub const mlkem_ct_len = MLKem768.ciphertext_length; // 1088
pub const mlkem_x25519_len = 32;
pub const mlkem_cinit_len = mlkem_pk_len + mlkem_x25519_len; // 1216
pub const mlkem_sreply_len = mlkem_ct_len + mlkem_x25519_len; // 1120

pub fn isMlkemKex(name: []const u8) bool {
    return std.mem.eql(u8, name, "mlkem768x25519-sha256");
}

/// Compute the `mlkem768x25519-sha256` hybrid shared secret from the two
/// component secrets, and write it into `res.k_enc` in the exact wire form
/// OpenSSH feeds to the exchange hash and KDF: `K = SHA256(K_MLKEM ‖ K_X25519)`
/// encoded as an SSH `string` (uint32 32 || 32-byte hash) — NOT an mpint.
/// Returns the raw 32-byte `K` (for the exchange-hash string field), which is
/// the same bytes as `res.k_enc[4..]`.
pub fn mlkemSharedK(res: *KexResult, kem_shared: [32]u8, x25519_shared: [32]u8) [32]u8 {
    var k_raw: [32]u8 = undefined;
    var sh = Sha256.init(.{});
    sh.update(&kem_shared); // ML-KEM shared secret first (OpenSSH order)
    sh.update(&x25519_shared);
    sh.final(&k_raw);
    std.mem.writeInt(u32, res.k_enc[0..4], 32, .big);
    @memcpy(res.k_enc[4..36], &k_raw);
    res.k_enc_len = 36;
    return k_raw;
}

/// mlkem768x25519-sha256 client side (see the body below).
///
/// The result goes to `out` (never returned by value: it holds `K`); the body
/// runs one frame down and the stack it dirtied is zeroed after it, std's
/// X25519 / ML-KEM / modexp frames included.
pub fn mlkem768x25519Kex(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    return burn.run(burn.kex_mlkem_burn, TransportError!void, mlkem768x25519KexInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm });
}

fn mlkem768x25519KexInto(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    out.* = try mlkem768x25519KexBody(r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm);
}

/// Run the client side of `mlkem768x25519-sha256` (OpenSSH's post-quantum
/// hybrid, its current default): generate an X25519 ephemeral keypair AND an
/// ML-KEM-768 keypair, send `KEX_ECDH_INIT` with blob
/// `C = ML-KEM_encapsulation_key(1184) ‖ X25519_pub(32)`, receive the reply's
/// blob `S = ML-KEM_ciphertext(1088) ‖ X25519_server_pub(32)`, decapsulate +
/// X25519-scalarmult to the two component secrets, then
/// `K = SHA256(K_MLKEM ‖ K_X25519)` (encoded as a `string`) and
/// `H = SHA256(V_C‖V_S‖I_C‖I_S‖K_S‖C‖S‖string(K))`. Verify the host key,
/// cross-check `negotiated_host_key_algorithm`, then verify the signature.
fn mlkem768x25519KexBody(
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!KexResult {
    // X25519 ephemeral.
    var x_seed: [32]u8 = undefined;
    entropy.fill(&x_seed);
    defer std.crypto.secureZero(u8, &x_seed);
    const x_kp = X25519.KeyPair.generateDeterministic(x_seed);

    // ML-KEM-768 keypair (we are the decapsulator; we send the encaps key).
    var kem_seed: [MLKem768.seed_length]u8 = undefined;
    entropy.fill(&kem_seed);
    defer std.crypto.secureZero(u8, &kem_seed);
    const kem_kp = MLKem768.KeyPair.generateDeterministic(kem_seed);
    const kem_pub = kem_kp.public_key.toBytes();

    // C = ML-KEM_encapsulation_key(1184) || X25519_pub(32).
    var cinit: [mlkem_cinit_len]u8 = undefined;
    @memcpy(cinit[0..mlkem_pk_len], &kem_pub);
    @memcpy(cinit[mlkem_pk_len..mlkem_cinit_len], &x_kp.public_key);

    // SSH_MSG_KEX_ECDH_INIT: byte || string C.
    var ibuf: [16 + mlkem_cinit_len]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&ibuf);
    iw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) catch return error.KexFailed;
    messages.writeString(&iw, &cinit) catch return error.KexFailed;
    try writePacket(w, ciphers.w, entropy, iw.buffered());

    // SSH_MSG_KEX_ECDH_REPLY: byte || string K_S || string S || string sig.
    var buf: [large_frame_len]u8 = undefined; // the reply: K_S (a certificate) and a signature
    const pkt = try readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY)) return error.KexFailed;
    var cur = SliceReader{ .b = pkt.payload[1..] };
    const k_s = try cur.string();
    const s_reply = try cur.string();
    const sig = try cur.string();
    if (s_reply.len != mlkem_sreply_len) return error.KexFailed;

    // Decapsulate ML-KEM, scalarmult X25519.
    var ct: [mlkem_ct_len]u8 = undefined;
    @memcpy(&ct, s_reply[0..mlkem_ct_len]);
    var kem_shared = kem_kp.secret_key.decaps(&ct);
    defer std.crypto.secureZero(u8, &kem_shared);
    var x_srv: [32]u8 = undefined;
    @memcpy(&x_srv, s_reply[mlkem_ct_len..mlkem_sreply_len]);
    var x_shared = X25519.scalarmult(x_kp.secret_key, x_srv) catch return error.KexFailed;
    defer std.crypto.secureZero(u8, &x_shared);

    var res = KexResult{ .hash_len = 32 };
    const k_raw = mlkemSharedK(&res, kem_shared, x_shared);

    // H = SHA256(V_C || V_S || I_C || I_S || K_S || C || S || string(K)).
    {
        var sh = Sha256.init(.{});
        hashString(&sh, client_id);
        hashString(&sh, server_id);
        hashString(&sh, client_kexinit_payload);
        hashString(&sh, server_kexinit_payload);
        hashString(&sh, k_s);
        hashString(&sh, &cinit);
        hashString(&sh, s_reply);
        hashString(&sh, &k_raw); // K as a string: uint32 32 || 32-byte hash
        sh.final(res.exchange_hash[0..32]);
    }

    try gateHostKey(policy, k_s, sig, res.hash(), negotiated_host_key_algorithm);
    Sha256.hash(k_s, &res.host_key_digest, .{});

    return res;
}

// ── ML-KEM with a NIST curve (RFC 10042) ────────────────────────────────────

/// One RFC 10042 §2.3 method that pairs ML-KEM with a NIST curve. The message
/// layout is §2.1: `C_INIT = C_PK2 || C_PK1` (ML-KEM encapsulation key, then
/// the SEC1 point) and `S_REPLY = S_CT2 || S_PK1` (ciphertext, then point),
/// under messages 30 and 31 (§2.2). `pub` so the server role uses the same
/// table.
pub const MlkemNist = enum {
    /// §2.3.1: ML-KEM-768, P-256, SHA-256.
    p256,
    /// §2.3.2: ML-KEM-1024, P-384, SHA-384.
    p384,

    pub fn forName(name: []const u8) ?MlkemNist {
        if (std.mem.eql(u8, name, "mlkem768nistp256-sha256")) return .p256;
        if (std.mem.eql(u8, name, "mlkem1024nistp384-sha384")) return .p384;
        return null;
    }

    pub fn Kem(comptime m: MlkemNist) type {
        return switch (m) {
            .p256 => MLKem768,
            .p384 => MLKem1024,
        };
    }

    pub fn curve(comptime m: MlkemNist) EcdhNist {
        return switch (m) {
            .p256 => .p256,
            .p384 => .p384,
        };
    }

    pub fn Hash(comptime m: MlkemNist) type {
        return m.curve().Hash();
    }

    /// Length of `C_INIT`: §2.1 has the server check it is exactly this.
    pub fn cinitLen(comptime m: MlkemNist) usize {
        return m.Kem().PublicKey.encoded_length + (comptime m.curve()).pointLen();
    }

    /// Length of `S_REPLY`, checked by the client the same way.
    pub fn sreplyLen(comptime m: MlkemNist) usize {
        return m.Kem().ciphertext_length + (comptime m.curve()).pointLen();
    }
};

/// RFC 10042 §2.4: `K = HASH(K_PQ || K_CL)`, both inputs fixed-length byte
/// strings (`K_CL` is the x-coordinate at the field's full width, not an
/// mpint). Written into `res.k_enc` as an SSH `string` (§2.5: that is how `K`
/// enters the exchange hash and the KDF); returns the raw `K`.
pub fn mlkemNistSharedK(comptime m: MlkemNist, res: *KexResult, kem_shared: *const [32]u8, ecdh_shared: *const [m.curve().len()]u8) [m.Hash().digest_length]u8 {
    const H = m.Hash();
    var k_raw: [H.digest_length]u8 = undefined;
    var sh = H.init(.{});
    sh.update(kem_shared); // K_PQ first (§2.4)
    sh.update(ecdh_shared);
    sh.final(&k_raw);
    std.mem.writeInt(u32, res.k_enc[0..4], k_raw.len, .big);
    @memcpy(res.k_enc[4..][0..k_raw.len], &k_raw);
    res.k_enc_len = 4 + k_raw.len;
    return k_raw;
}

/// RFC 10042 §2.5: `H = HASH(V_C || V_S || I_C || I_S || K_S || C_INIT ||
/// S_REPLY || K)`, every field an SSH `string`, with the method's hash.
pub fn mlkemNistExchangeHash(
    comptime m: MlkemNist,
    res: *KexResult,
    client_id: []const u8,
    server_id: []const u8,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    k_s: []const u8,
    c_init: []const u8,
    s_reply: []const u8,
    k_raw: []const u8,
) void {
    const H = m.Hash();
    var sh = H.init(.{});
    for ([_][]const u8{ client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, c_init, s_reply, k_raw }) |field| {
        hashStringH(H, &sh, field);
    }
    res.hash_len = H.digest_length;
    sh.final(res.exchange_hash[0..H.digest_length]);
}

/// Client side of `mlkem768nistp256-sha256` / `mlkem1024nistp384-sha384`
/// (RFC 10042), `kex_name` naming which. Arguments and the result as for
/// `mlkem768x25519Kex`.
pub fn mlkemNistKex(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    kex_name: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    return burn.run(burn.kex_mlkem_burn, TransportError!void, mlkemNistKexInto, .{ out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, kex_name, negotiated_host_key_algorithm });
}

fn mlkemNistKexInto(
    out: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    kex_name: []const u8,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    switch (MlkemNist.forName(kex_name) orelse return error.UnsupportedAlgorithm) {
        inline else => |m| try mlkemNistKexBody(m, out, r, w, ciphers, entropy, client_kexinit_payload, server_kexinit_payload, client_id, server_id, policy, negotiated_host_key_algorithm),
    }
}

fn mlkemNistKexBody(
    comptime m: MlkemNist,
    res: *KexResult,
    r: *std.Io.Reader,
    w: *std.Io.Writer,
    ciphers: CipherPair,
    entropy: Entropy,
    client_kexinit_payload: []const u8,
    server_kexinit_payload: []const u8,
    client_id: []const u8,
    server_id: []const u8,
    policy: HostKeyPolicy,
    negotiated_host_key_algorithm: []const u8,
) TransportError!void {
    const Kem = m.Kem();
    const curve = comptime m.curve();
    const pk_len = Kem.PublicKey.encoded_length;
    const ct_len = Kem.ciphertext_length;

    var ec = try EcdhNistKeyPair(curve).generate(entropy);
    defer ec.zeroize();

    var kem_seed: [Kem.seed_length]u8 = undefined;
    entropy.fill(&kem_seed);
    defer std.crypto.secureZero(u8, &kem_seed);
    const kem_kp = Kem.KeyPair.generateDeterministic(kem_seed);

    // C_INIT = C_PK2 || C_PK1 (§2.1).
    var cinit: [m.cinitLen()]u8 = undefined;
    cinit[0..pk_len].* = kem_kp.public_key.toBytes();
    cinit[pk_len..].* = ec.public;

    var ibuf: [16 + m.cinitLen()]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&ibuf);
    iw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT)) catch return error.KexFailed;
    messages.writeString(&iw, &cinit) catch return error.KexFailed;
    try writePacket(w, ciphers.w, entropy, iw.buffered());

    var buf: [large_frame_len]u8 = undefined; // the reply: K_S (a certificate) and a signature
    const pkt = try readKexPacket(r, ciphers, &buf);
    if (msgType(pkt) != @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY)) return error.KexFailed;
    var cur = SliceReader{ .b = pkt.payload[1..] };
    const k_s = try cur.string();
    const s_reply = try cur.string();
    const sig = try cur.string();
    // §2.1: the length check comes before decapsulation.
    if (s_reply.len != m.sreplyLen()) return error.KexFailed;

    var kem_shared = kem_kp.secret_key.decaps(s_reply[0..ct_len]);
    defer std.crypto.secureZero(u8, &kem_shared);
    // S_PK1 is processed as RFC 5656 §4 says (on the curve, not the identity).
    var ec_shared = try ecdhNistShared(curve, &ec.secret, s_reply[ct_len..]);
    defer std.crypto.secureZero(u8, &ec_shared);

    var k_raw = mlkemNistSharedK(m, res, &kem_shared, &ec_shared);
    defer std.crypto.secureZero(u8, &k_raw);
    mlkemNistExchangeHash(m, res, client_id, server_id, client_kexinit_payload, server_kexinit_payload, k_s, &cinit, s_reply, &k_raw);

    try gateHostKey(policy, k_s, sig, res.hash(), negotiated_host_key_algorithm);
    Sha256.hash(k_s, &res.host_key_digest, .{});
}

// ── key derivation (RFC 4253 §7.2) ──────────────────────────────────────────

/// Derived transport keys (RFC 4253 §7.2), sized for `aes256-ctr` +
/// `hmac-sha2-256` (16-byte IVs, 32-byte cipher keys, 32-byte MAC keys).
pub const DerivedKeys = struct {
    iv_client_to_server: [16]u8,
    iv_server_to_client: [16]u8,
    enc_key_client_to_server: [32]u8,
    enc_key_server_to_client: [32]u8,
    mac_key_client_to_server: [32]u8,
    mac_key_server_to_client: [32]u8,
};

/// RFC 4253 §7.2 KDF for one key letter: `HASH(K || H || X || session_id)`,
/// extended via `HASH(K || H || <all so far>)` to fill `out`. `k_mpint` must
/// be `K` already in mpint wire form.
fn deriveKeyBytes(out: []u8, letter: u8, k_mpint: []const u8, h: *const [32]u8, session_id: *const [32]u8) void {
    var first: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &first);
    var s = Sha256.init(.{});
    s.update(k_mpint);
    s.update(h);
    s.update(&[_]u8{letter});
    s.update(session_id);
    s.final(&first);
    var written: usize = @min(out.len, 32);
    @memcpy(out[0..written], first[0..written]);
    while (written < out.len) {
        var s2 = Sha256.init(.{});
        s2.update(k_mpint);
        s2.update(h);
        s2.update(out[0..written]);
        var block: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &block);
        s2.final(&block);
        const take = @min(@as(usize, 32), out.len - written);
        @memcpy(out[written .. written + take], block[0..take]);
        written += take;
    }
}

/// RFC 4253 §7.2 key-derivation for the `aes256-ctr`/`hmac-sha2-256` key sizes
/// (letters `A`..`F`). `shared_secret` is the raw 32-byte X25519 output.
/// Secrets in by pointer, keys out through `out`; the body runs one frame
/// down and its stack is zeroed after it.
pub fn deriveKeys(out: *DerivedKeys, shared_secret: *const [32]u8, exchange_hash: *const [32]u8, session_id: *const [32]u8) void {
    burn.run(burn.install_burn, void, deriveKeysBody, .{ out, shared_secret, exchange_hash, session_id });
}

fn deriveKeysBody(out: *DerivedKeys, shared_secret: *const [32]u8, exchange_hash: *const [32]u8, session_id: *const [32]u8) void {
    var kmbuf: [4 + 33]u8 = undefined;
    defer std.crypto.secureZero(u8, &kmbuf);
    const k_mpint = encodeMpint(&kmbuf, shared_secret);
    deriveKeyBytes(&out.iv_client_to_server, 'A', k_mpint, exchange_hash, session_id);
    deriveKeyBytes(&out.iv_server_to_client, 'B', k_mpint, exchange_hash, session_id);
    deriveKeyBytes(&out.enc_key_client_to_server, 'C', k_mpint, exchange_hash, session_id);
    deriveKeyBytes(&out.enc_key_server_to_client, 'D', k_mpint, exchange_hash, session_id);
    deriveKeyBytes(&out.mac_key_client_to_server, 'E', k_mpint, exchange_hash, session_id);
    deriveKeyBytes(&out.mac_key_server_to_client, 'F', k_mpint, exchange_hash, session_id);
}

pub const Direction = enum { c2s, s2c };

/// RFC 4253 §7.2 KDF for one key letter, parameterized on the KEX method's
/// hash `H` (SHA-256 for most, SHA-512 for `diffie-hellman-group16-sha512`).
/// `k_enc` is `K` already in its exchange-hash wire form (mpint or string).
fn deriveKeyBytesH(comptime H: type, out: []u8, letter: u8, k_enc: []const u8, h: []const u8, session_id: []const u8) void {
    const dlen = H.digest_length;
    var first: [64]u8 = undefined;
    defer std.crypto.secureZero(u8, &first);
    var s = H.init(.{});
    s.update(k_enc);
    s.update(h);
    s.update(&[_]u8{letter});
    s.update(session_id);
    s.final(first[0..dlen]);
    var written: usize = @min(out.len, dlen);
    @memcpy(out[0..written], first[0..written]);
    while (written < out.len) {
        var s2 = H.init(.{});
        s2.update(k_enc);
        s2.update(h);
        s2.update(out[0..written]);
        var block: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &block);
        s2.final(block[0..dlen]);
        const take = @min(dlen, out.len - written);
        @memcpy(out[written .. written + take], block[0..take]);
        written += take;
    }
}

/// Derive `out` for one key letter, dispatching on the KEX method's hash width
/// (`hash_len` 20 → SHA-1, 32 → SHA-256, 48 → SHA-384, 64 → SHA-512).
fn deriveKey(out: []u8, letter: u8, k_enc: []const u8, h: []const u8, session_id: []const u8, hash_len: u8) void {
    if (hash_len == 20) {
        deriveKeyBytesH(Sha1, out, letter, k_enc, h, session_id);
    } else if (hash_len == 64) {
        deriveKeyBytesH(Sha512, out, letter, k_enc, h, session_id);
    } else if (hash_len == 48) {
        deriveKeyBytesH(Sha384, out, letter, k_enc, h, session_id);
    } else {
        deriveKeyBytesH(Sha256, out, letter, k_enc, h, session_id);
    }
}

/// The non-AEAD block ciphers `AesCtrHmacState` runs: key size and mode.
fn blockCipherFor(name: []const u8) ?struct { kb: @FieldType(AesCtrHmacState, "key_bits"), cbc: bool } {
    const table = .{
        .{ "aes128-ctr", .aes128, false }, .{ "aes192-ctr", .aes192, false },
        .{ "aes256-ctr", .aes256, false }, .{ "aes128-cbc", .aes128, true },
        .{ "aes192-cbc", .aes192, true },  .{ "aes256-cbc", .aes256, true },
        .{ "3des-cbc", .tdes, true },
    };
    inline for (table) |e| {
        if (std.mem.eql(u8, name, e[0])) return .{ .kb = e[1], .cbc = e[2] };
    }
    return null;
}

/// Build the installed `CipherState` for one direction into `out` from a
/// negotiated cipher name (and, for a non-AEAD cipher, MAC name) and the KEX
/// result, deriving exactly the needed key material. Only the chosen arm is
/// written: the caller zeroes `out` first, so the union's bytes past a
/// smaller arm are zero, not whatever the stack held there
/// (`Transport.installCipherBody`).
fn buildCipherInto(out: *CipherState, name: []const u8, mac_name: ?[]const u8, dir: Direction, kr: *const KexResult, sid: []const u8, seq: u32) TransportError!void {
    var kmbuf: [4 + 33]u8 = undefined;
    defer std.crypto.secureZero(u8, &kmbuf);
    // K as fed to the KDF: the KEX's explicit encoding, or (legacy curve25519)
    // the mpint of the raw 32-byte shared secret.
    const k_enc = if (kr.k_enc_len > 0) kr.k_enc[0..kr.k_enc_len] else encodeMpint(&kmbuf, &kr.shared_secret);
    const h = kr.hash();
    const hl = kr.hash_len;
    if (std.mem.eql(u8, name, "chacha20-poly1305@openssh.com")) {
        var km: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &km);
        deriveKey(&km, if (dir == .c2s) 'C' else 'D', k_enc, h, sid, hl);
        out.* = .{ .chacha20_poly1305 = .{
            .key_main = km[0..32].*,
            .key_header = km[32..64].*,
            .sequence_number = seq,
        } };
        return;
    } else if (blockCipherFor(name)) |bc| {
        const m = MacAlgorithm.fromName(mac_name orelse return error.UnsupportedAlgorithm) orelse
            return error.UnsupportedAlgorithm;
        const key_len: usize = switch (bc.kb) {
            .aes128 => 16,
            .aes192, .tdes => 24,
            .aes256 => 32,
        };
        var st: AesCtrHmacState = .{
            .enc_key = @splat(0),
            .key_bits = bc.kb,
            .enc_iv = @splat(0),
            .mac_key = @splat(0),
            .mac = m[0],
            .etm = m[1],
            .sequence_number = seq,
            .cbc = bc.cbc,
        };
        deriveKey(st.enc_iv[0..st.blockLen()], if (dir == .c2s) 'A' else 'B', k_enc, h, sid, hl);
        deriveKey(st.enc_key[0..key_len], if (dir == .c2s) 'C' else 'D', k_enc, h, sid, hl);
        // RFC 6668 §2 / RFC 4253 §6.4: the HMAC key is as long as its output.
        deriveKey(st.mac_key[0..m[0].keyLen()], if (dir == .c2s) 'E' else 'F', k_enc, h, sid, hl);
        out.* = .{ .aes_ctr_hmac = st };
        std.crypto.secureZero(u8, std.mem.asBytes(&st));
        return;
    } else if (std.mem.eql(u8, name, "aes256-gcm@openssh.com") or
        std.mem.eql(u8, name, "aes128-gcm@openssh.com"))
    {
        // RFC 5647: the 12-byte KDF IV (letter A/B) splits into a 4-byte fixed
        // field and an 8-byte initial invocation counter.
        var iv12: [12]u8 = undefined;
        deriveKey(&iv12, if (dir == .c2s) 'A' else 'B', k_enc, h, sid, hl);
        var key: [32]u8 = undefined;
        defer std.crypto.secureZero(u8, &key);
        const is256 = std.mem.eql(u8, name, "aes256-gcm@openssh.com");
        deriveKey(key[0..if (is256) @as(usize, 32) else 16], if (dir == .c2s) 'C' else 'D', k_enc, h, sid, hl);
        out.* = .{ .aes_gcm = .{
            .ctx = if (is256)
                .{ .aes256 = Aes256Gcm.init(key) }
            else
                .{ .aes128 = Aes128Gcm.init(key[0..16].*) },
            .fixed_iv = iv12[0..4].*,
            .invocation_counter = std.mem.readInt(u64, iv12[4..12], .big),
            .sequence_number = seq,
        } };
        return;
    }
    return error.UnsupportedAlgorithm;
}

/// `buildCipherInto` returning the state, for tests (the transport itself
/// installs through `Transport.installCipher`, never through a by-value copy).
fn buildCipher(name: []const u8, mac_name: ?[]const u8, dir: Direction, kr: *const KexResult, sid: []const u8, seq: u32) TransportError!CipherState {
    var cs: CipherState = undefined;
    std.crypto.secureZero(u8, std.mem.asBytes(&cs));
    try buildCipherInto(&cs, name, mac_name, dir, kr, sid, seq);
    return cs;
}

/// First client-offered name that the server also lists (RFC 4253 §7.1).
fn pickFirst(client: []const []const u8, server: []const []const u8) ?[]const u8 {
    for (client) |c| {
        for (server) |s| {
            if (std.mem.eql(u8, c, s)) return c;
        }
    }
    return null;
}

/// The algorithm names actually negotiated during KEXINIT (RFC 4253 §7.1),
/// kept on `Transport` once a handshake completes so a caller can reproduce
/// `ssh -v`'s "kex: ... cipher: ... MAC: ..." negotiation banner — before
/// this existed, the negotiated names were local variables inside the
/// handshake and simply dropped, with no way for a caller to learn what was
/// negotiated at all (both Go's `ssh.ConnMetadata` and russh's
/// `check_server_key` callback arguments expose the equivalent).
///
/// Every field here is either one of this module's own `pub const` name-list
/// entries (`kex_algorithms` / `server_host_key_algorithms` /
/// `encryption_algorithms` / `mac_algorithms`) or, server-side, a
/// `server.HostKey.algorithmName()` literal — NEVER a slice into a peer-
/// parsed `KexInit`'s name-list, which is freed once the handshake that
/// decoded it returns. That is what lets every string here safely outlive
/// the `Transport` with no ownership/freeing of its own: see `pickFirst`
/// (this file) and its server-side mirror for where that is enforced.
pub const NegotiatedAlgorithms = struct {
    kex: []const u8,
    host_key: []const u8,
    cipher_c2s: []const u8,
    cipher_s2c: []const u8,
    /// `null` when the matching direction's cipher is a self-authenticating
    /// AEAD cipher (`isAeadCipher`) — RFC 4253 §7.1 still carries a MAC
    /// name-list then, but nothing is negotiated from it (`ssh -v` prints
    /// "MAC: <implicit>" for the same case).
    mac_c2s: ?[]const u8,
    mac_s2c: ?[]const u8,
    /// Negotiated compression method (RFC 4253 §7.1). Always `"none"` today —
    /// `compression_algorithms` above offers nothing else — but the name is
    /// still resolved through `pickFirst` against the peer's list rather than
    /// assumed, so a peer that (against RFC 4253 §7.1's MUST) offers no
    /// overlap is refused during negotiation instead of silently accepted.
    compression_c2s: []const u8,
    compression_s2c: []const u8,
};

/// True for a self-authenticating AEAD cipher (no separate negotiated MAC):
/// `chacha20-poly1305@openssh.com` and the two AES-GCM ciphers.
pub fn isAeadCipher(name: []const u8) bool {
    return std.mem.eql(u8, name, "chacha20-poly1305@openssh.com") or
        std.mem.eql(u8, name, "aes256-gcm@openssh.com") or
        std.mem.eql(u8, name, "aes128-gcm@openssh.com");
}

/// `pickFirst` from the client's (our, validated) list, returned as the
/// module's own constant for that name (see `NegotiatedAlgorithms`).
fn pickOurs(ours: []const []const u8, supported: []const []const u8, theirs: []const []const u8) TransportError![]const u8 {
    const name = pickFirst(ours, theirs) orelse return error.UnsupportedAlgorithm;
    return canonicalName(supported, name) orelse error.UnsupportedAlgorithm;
}

fn negotiate(algs: Algorithms, server_kex: KexInit) TransportError!NegotiatedAlgorithms {
    const kex = try pickOurs(algs.kex, &supported_kex_algorithms, server_kex.kex_algorithms);
    const host_key = try pickOurs(algs.host_keys, &supported_host_key_algorithms, server_kex.server_host_key_algorithms);
    const c2s = try pickOurs(algs.ciphers, &supported_encryption_algorithms, server_kex.encryption_algorithms_client_to_server);
    const s2c = try pickOurs(algs.ciphers, &supported_encryption_algorithms, server_kex.encryption_algorithms_server_to_client);
    // MAC only matters for a non-AEAD cipher; require one is agreeable then,
    // and keep the name (previously discarded to `_`) for diagnostics.
    const mac_c2s: ?[]const u8 = if (isAeadCipher(c2s))
        null
    else
        try pickOurs(algs.macs, &supported_mac_algorithms, server_kex.mac_algorithms_client_to_server);
    const mac_s2c: ?[]const u8 = if (isAeadCipher(s2c))
        null
    else
        try pickOurs(algs.macs, &supported_mac_algorithms, server_kex.mac_algorithms_server_to_client);
    // RFC 4253 §7.1 negotiates compression the same as every other
    // name-list and requires a disconnect on no overlap — this used to be
    // decoded and never negotiated at all (so a peer offering no "none"
    // entry would sail through KEXINIT undetected).
    const comp_c2s = pickFirst(&compression_algorithms, server_kex.compression_algorithms_client_to_server) orelse return error.UnsupportedAlgorithm;
    const comp_s2c = pickFirst(&compression_algorithms, server_kex.compression_algorithms_server_to_client) orelse return error.UnsupportedAlgorithm;
    return .{
        .kex = kex,
        .host_key = host_key,
        .cipher_c2s = c2s,
        .cipher_s2c = s2c,
        .mac_c2s = mac_c2s,
        .mac_s2c = mac_s2c,
        .compression_c2s = comp_c2s,
        .compression_s2c = comp_s2c,
    };
}

// ── Transport ────────────────────────────────────────────────────────────

/// Which end of the connection a `Transport` is.
pub const Role = enum { client, server };

/// Default re-key threshold in bytes of payload (both directions together).
/// 1 GiB is OpenSSH's own default for 8-byte-block ciphers such as
/// `chacha20-poly1305@openssh.com` (`ssh_config` `RekeyLimit`); it is applied
/// to every cipher here because one limit is simpler to reason about than a
/// per-cipher table and costs one extra exchange per GiB.
pub const default_rekey_limit_bytes: u64 = 1 << 30;

/// Default re-key threshold in packets (both directions together) — far
/// below `max_packets_per_direction`, so the backstop is never what ends a
/// healthy connection.
pub const default_rekey_limit_packets: u32 = 1 << 28;

/// Bound on packets a re-exchange WE started may buffer while waiting for
/// the peer's KEXINIT (RFC 4253 §9 lets the peer keep sending until it has
/// seen ours). A peer that floods instead of answering is refused.
pub const max_pending_bytes: usize = 8 * 1024 * 1024;
/// Scratch a re-exchange WE started reads the peer's packets into (see
/// `Transport.rekey`).
pub const rekey_scratch_len: usize = 256 * 1024;

/// …and on their number (tiny packets cost more than their payload).
pub const max_pending_packets: usize = 4096;

/// An identification string (RFC 4253 §4.2: at most 255 characters
/// including CR LF), kept for the exchange hash of every later re-exchange.
pub const IdString = struct {
    buf: [255]u8 = undefined,
    len: u8 = 0,

    pub fn set(self: *IdString, s: []const u8) TransportError!void {
        if (s.len > self.buf.len) return error.VersionExchangeFailed;
        @memcpy(self.buf[0..s.len], s);
        self.len = @intCast(s.len);
    }

    pub fn slice(self: *const IdString) []const u8 {
        return self.buf[0..self.len];
    }
};

const PendingPacket = struct { payload: []u8, seq: u32 };

/// A caller-driven SSH-2.0 transport over an already-connected byte stream,
/// either role. This module never opens a socket itself.
///
/// After the handshake every packet goes through `sendPacket`/`recvPacket`,
/// which also run the transport-layer duties RFC 4253 puts below the
/// layers above: transport-generic messages are absorbed (IGNORE, DEBUG,
/// UNIMPLEMENTED), an unrecognized message number is answered with
/// SSH_MSG_UNIMPLEMENTED (§11.4), and a key re-exchange (§9) — started by the
/// peer's KEXINIT, by `rekey`, or by the `rekey_limit_*` thresholds — runs to
/// completion inside the call. Userauth and channels never see any of it.
pub const Transport = struct {
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    read_cipher: CipherState = .plaintext,
    write_cipher: CipherState = .plaintext,
    /// Key material, KEXINIT cookies and padding. Set it to `.{ .io = io }`
    /// before the handshake when the connection runs under a deterministic
    /// `std.Io`, so the same seed gives the same session.
    entropy: Entropy = .os,
    /// Fixed for the connection's lifetime once the first KEX completes (the
    /// exchange hash `H`; up to 64 bytes for a SHA-512 first KEX).
    session_id: ?SessionId = null,
    /// The algorithm names KEXINIT actually negotiated (RFC 4253 §7.1) —
    /// `null` until a handshake completes; updated by every re-exchange.
    /// Diagnostics only (e.g. an `ssh -v`-style banner); nothing
    /// in this module reads it back. See `NegotiatedAlgorithms` for why the
    /// strings inside are safe to hold onto with no separate lifetime.
    negotiated: ?NegotiatedAlgorithms = null,
    /// What the server said it accepts for RFC 4252 `publickey`, from its RFC
    /// 8308 §3.1 `server-sig-algs` — `null` until (and unless) a server sends
    /// SSH_MSG_EXT_INFO. `userauth.authenticatePublickey` reads it to choose
    /// the signature algorithm for the caller's key instead of naming one
    /// blind; RFC 8308 §3.1 is explicit that a client "MUST NOT make any
    /// assumptions about the server's public key algorithm support" when it
    /// is absent, so `null` means "fall back to the key's own name", never
    /// "accepts nothing".
    server_sig_algs: ?ServerSigAlgs = null,

    /// Re-key once this many payload bytes (both directions) have passed
    /// under the current keys. `std.math.maxInt(u64)` disables the byte
    /// trigger; the peer can still start a re-exchange at any time.
    rekey_limit_bytes: u64 = default_rekey_limit_bytes,
    /// Re-key once this many packets (both directions) have passed under the
    /// current keys.
    rekey_limit_packets: u32 = default_rekey_limit_packets,
    /// Advertise OpenSSH strict KEX in the initial KEXINIT (set before the
    /// handshake). On by default — it is the Terrapin countermeasure, and
    /// it engages only when the peer advertises it too. Turning it off is
    /// for interoperating with a peer whose strict-KEX support is broken.
    offer_strict_kex: bool = true,
    /// Algorithms offered and accepted, most-preferred first (set before the
    /// handshake; see `Algorithms`). Re-exchanges use it too.
    algorithms: Algorithms = .{},

    /// Set by the handshake.
    role: Role = .client,
    /// Client: what `HostKeyVerifier.knownFn` said before the first KEXINIT,
    /// by position in `supported_host_key_algorithms`.
    known_host_keys: std.StaticBitSet(supported_host_key_algorithms.len) = .empty,
    /// The handshake's allocator, kept for re-exchanges (scratch, the peer's
    /// decoded KEXINIT, the pending queue). `null` before a handshake.
    gpa: ?std.mem.Allocator = null,
    /// OpenSSH strict KEX (`kex_strict_c`/`kex_strict_s`) is in force: both
    /// sides advertised it in the initial KEXINIT, so sequence numbers restart
    /// at 0 after every NEWKEYS.
    strict_kex: bool = false,
    /// Completed key exchanges, the initial one included.
    kex_count: u32 = 0,
    /// Payload bytes / packets under the current keys (`rekey_limit_*`).
    bytes_since_kex: u64 = 0,
    packets_since_kex: u32 = 0,
    /// Sequence number of the packet `recvPacket` last returned — what an
    /// SSH_MSG_UNIMPLEMENTED reply about it must name (`sendUnimplemented`).
    last_recv_seq: u32 = 0,
    /// The sequence number the peer's latest SSH_MSG_UNIMPLEMENTED named, if
    /// it sent one (diagnostics: the peer did not understand that packet).
    peer_unimplemented: ?u32 = null,
    /// Both identification strings, for the exchange hash of re-exchanges.
    v_c: IdString = .{},
    v_s: IdString = .{},
    /// Client: SHA-256 of the server's host-key blob from the first exchange;
    /// a re-exchange presenting another key is refused.
    host_key_digest: ?[32]u8 = null,
    /// Client, set before the handshake: keep the first exchange's host-key
    /// blob and the server's signature over `H` (heap copies, `deinit` frees
    /// them) so `sessionBind` can hand them to an agent
    /// (`agent.Client.sessionBind`, OpenSSH's `session-bind@openssh.com`).
    /// Off by default: a transport that never re-keys then needs no `deinit`.
    /// On, `deinit` is required after any `clientHandshake`, whether it
    /// succeeded or failed (the copies are made once the host key verified).
    keep_session_bind: bool = false,
    /// The first exchange's `K_S` and signature when `keep_session_bind`.
    initial_host_key: ?[]u8 = null,
    initial_signature: ?[]u8 = null,
    /// Server: the host keys a re-exchange signs with (the caller's
    /// `ServerConfig.host_keys`, which must outlive the transport).
    server_host_keys: []const srv.HostKey = &.{},
    /// Server: host certificates offered beside them
    /// (`ServerConfig.host_certificates`, same lifetime rule).
    server_host_certificates: []const srv.HostCertificate = &.{},
    in_kex: bool = false,
    /// Server, set while userauth is running (`serverHandshake`'s service
    /// request and `userauth.serveUserauth` set and clear it): a KEXINIT the
    /// peer starts now is answered SSH_MSG_UNIMPLEMENTED and no exchange
    /// runs, as OpenSSH's `sshd` does before authentication; so is a KEX
    /// message (a guessed first packet) that follows it. A re-exchange this
    /// side starts is not affected.
    refuse_peer_rekey: bool = false,
    /// Client: set once SSH_MSG_USERAUTH_SUCCESS has come in. A server may
    /// refuse a re-exchange only before that (`rekey`).
    userauth_done: bool = false,
    /// A key re-exchange failed with `error.KexFailed`: nothing more is sent
    /// or received under the keys that were to be replaced. `sendPacket`,
    /// `sendPacketUnflushed`, `recvPacket` and `recvSome` (queued packets too), `rekey` and
    /// `sendUnimplemented` return `error.KexFailed` from then on; only
    /// `sendDisconnect` still writes.
    dead: bool = false,
    pending: std.ArrayList(PendingPacket) = .empty,
    /// Index of the next queued packet (popping from the front without
    /// shifting the list each time).
    pending_head: usize = 0,
    pending_bytes: usize = 0,

    /// A `std.Io` cancellation of a blocking read on `reader` reaches this
    /// transport as plain `error.ReadFailed` — `std.Io.Reader.Error` is only
    /// `{ReadFailed, EndOfStream}` and cannot carry `Canceled`. The real cause
    /// survives only in the concrete reader's out-of-band `err` field
    /// (`std.Io.net.Stream.Reader.err` / `std.Io.File.Reader.err`); a caller
    /// that needs to tell a cancel from a dead connection inspects the reader
    /// it built and passed in here, not anything `TransportError` returns.
    // secret-api-ok: returns a fresh Transport with plaintext ciphers; no key or session secret exists before a handshake installs them
    pub fn init(reader: *std.Io.Reader, writer: *std.Io.Writer) Transport {
        return .{ .reader = reader, .writer = writer };
    }

    /// Free what a re-exchange we started may have buffered (packets the peer
    /// sent before answering our KEXINIT and nobody has read yet). Allocates
    /// nothing otherwise, so a transport that never re-keys needs no
    /// `deinit`; calling it is always safe.
    pub fn deinit(t: *Transport) void {
        // The traffic keys and the session id outlive nothing the caller
        // needs (review L7).
        std.crypto.secureZero(u8, std.mem.asBytes(&t.read_cipher));
        std.crypto.secureZero(u8, std.mem.asBytes(&t.write_cipher));
        t.read_cipher = .plaintext;
        t.write_cipher = .plaintext;
        const gpa = t.gpa orelse return;
        if (t.initial_host_key) |b| gpa.free(b);
        if (t.initial_signature) |b| gpa.free(b);
        t.initial_host_key = null;
        t.initial_signature = null;
        for (t.pending.items[t.pending_head..]) |p| gpa.free(p.payload);
        t.pending.deinit(gpa);
        t.pending = .empty;
        t.pending_head = 0;
        t.pending_bytes = 0;
    }

    /// The `session-bind@openssh.com` values of this connection: the first
    /// exchange's host-key blob and signature, and the session id. `null`
    /// unless `keep_session_bind` was set before a completed client handshake.
    /// Borrowed; valid until `deinit`.
    pub fn sessionBind(t: *const Transport) ?SessionBind {
        const hk = t.initial_host_key orelse return null;
        const sig = t.initial_signature orelse return null;
        const sid = if (t.session_id) |*id| id.slice() else return null;
        return .{ .host_key = hk, .session_id = sid, .signature = sig };
    }

    /// Full client handshake, in order: version exchange → KEXINIT exchange →
    /// key exchange → key derivation → SSH_MSG_NEWKEYS both ways →
    /// install `read_cipher`/`write_cipher`. After this returns, the
    /// connection is an encrypted transport ready for userauth (part 2).
    ///
    /// `policy` carries the caller's whole host-key stance: who decides
    /// (`HostKeyPolicy.verifier`), which host is being dialled (so the
    /// verifier can look it up), and optionally where to write the reason if
    /// the key is refused (`HostKeyPolicy.failure`). A later re-exchange does
    /// not consult it again: it requires the very key accepted here.
    pub fn clientHandshake(t: *Transport, gpa: std.mem.Allocator, policy: HostKeyPolicy) TransportError!void {
        t.role = .client;
        t.gpa = gpa;
        try t.algorithms.validate(); // before the version exchange: nothing sent yet
        t.noteKnownHostKeys(policy);
        const local_id = IdentificationString{ .softwareversion = software_version };
        const v_s = try exchangeVersions(gpa, t.reader, t.writer, local_id);
        defer gpa.free(v_s);
        try t.v_s.set(v_s);
        var vcbuf: [255]u8 = undefined;
        try t.v_c.set(std.mem.print(&vcbuf, "SSH-2.0-{s}", .{software_version}) catch return error.VersionExchangeFailed);

        try clientKexRound(t, gpa, .initial, policy, null, null);
        t.finishKex();
    }

    /// Send an already-serialized SSH_MSG_* payload as one binary packet
    /// through `write_cipher` — first re-keying if a `rekey_limit_*` has been
    /// reached.
    pub fn sendPacket(t: *Transport, payload: []const u8) TransportError!void {
        try t.sendPacketUnflushed(payload);
        try t.flush();
    }

    /// `sendPacket` leaving the packet in the writer's buffer: for a burst
    /// of packets, followed by `flush` before the caller waits for the peer.
    /// A re-exchange started here flushes everything before it (its KEXINIT
    /// goes out through `writePacket`), so the order on the wire holds.
    pub fn sendPacketUnflushed(t: *Transport, payload: []const u8) TransportError!void {
        if (t.dead) return error.KexFailed;
        if (t.wantsRekey()) try t.rekey();
        try writePacketUnflushed(t.writer, &t.write_cipher, t.entropy, payload);
        t.noteTraffic(payload.len);
    }

    /// Push out whatever `sendPacketUnflushed` left in the writer.
    pub fn flush(t: *Transport) TransportError!void {
        try t.writer.flush();
    }

    /// Receive the next packet for the layers above through `read_cipher`
    /// into `buf`. Transport-layer traffic is handled here and never returned:
    /// SSH_MSG_IGNORE / _DEBUG / _UNIMPLEMENTED are absorbed, a message number
    /// nothing in this module implements is answered SSH_MSG_UNIMPLEMENTED
    /// (RFC 4253 §11.4) and skipped, and a peer's KEXINIT runs a complete key
    /// re-exchange (§9) before reading on (but see `refuse_peer_rekey`).
    /// SSH_MSG_DISCONNECT is returned:
    /// what it means is the caller's to decide.
    pub fn recvPacket(t: *Transport, buf: []u8) TransportError!Packet {
        while (true) if (try t.recvSome(buf)) |pkt| return pkt;
    }

    /// `recvPacket` that comes back after one packet, whoever it was for: null
    /// when the transport layer has seen to it (a re-exchange included). For a
    /// caller that shares the transport under a lock of its own and must not
    /// hold it while there is nothing to read: with an octet at `reader`, or
    /// `hasPending`, this waits only for the rest of what has begun.
    pub fn recvSome(t: *Transport, buf: []u8) TransportError!?Packet {
        if (t.dead) return error.KexFailed;
        if (t.pending_head < t.pending.items.len) return try t.popPending(buf);
        if (t.wantsRekey()) {
            try t.rekey();
            return null; // the exchange may have queued packets
        }
        const seq = t.read_cipher.sequenceNumber();
        const pkt = try readPacket(t.reader, &t.read_cipher, buf);
        t.noteTraffic(pkt.payload.len);
        t.last_recv_seq = seq;
        switch (msgType(pkt)) {
            @backingInt(messages.MessageType.SSH_MSG_IGNORE),
            @backingInt(messages.MessageType.SSH_MSG_DEBUG),
            => return null,
            @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED) => {
                var c = SliceReader{ .b = pkt.payload[1..] };
                t.peer_unimplemented = c.uint32() catch null;
                return null;
            },
            @backingInt(messages.MessageType.SSH_MSG_KEXINIT) => {
                if (t.refuse_peer_rekey) {
                    try t.sendUnimplemented(seq);
                    return null;
                }
                const gpa = t.gpa orelse return error.ProtocolError;
                const peer = try gpa.dupe(u8, pkt.payload);
                defer gpa.free(peer);
                t.kexRound(peer, null) catch |err| return t.latchFailure(err);
                return null;
            },
            else => |n| {
                if (isKexMessage(n)) {
                    // While a re-exchange is refused, the peer may have
                    // sent its guessed first packet behind the KEXINIT
                    // (§7): refused the same way, as `sshd` does.
                    if (!t.refuse_peer_rekey) return error.ProtocolError; // outside an exchange
                    try t.sendUnimplemented(seq);
                    return null;
                }
                if (!isRecognized(n)) {
                    try t.sendUnimplemented(seq);
                    return null;
                }
                t.noteUserauthSuccess(n);
                return pkt;
            },
        }
    }

    /// Whether packets that came during a re-exchange wait for `recvPacket`.
    pub fn hasPending(t: *const Transport) bool {
        return t.pending_head < t.pending.items.len;
    }

    fn noteUserauthSuccess(t: *Transport, n: u8) void {
        if (t.role == .client and n == @backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS))
            t.userauth_done = true;
    }

    /// SSH_MSG_UNIMPLEMENTED (RFC 4253 §11.4) naming the packet with sequence
    /// number `seq` — for a layer above that meets a message number it does
    /// not handle (`last_recv_seq` is the one `recvPacket` just returned).
    pub fn sendUnimplemented(t: *Transport, seq: u32) TransportError!void {
        if (t.dead) return error.KexFailed;
        var b: [5]u8 = undefined;
        b[0] = @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED);
        std.mem.writeInt(u32, b[1..5], seq, .big);
        try writePacket(t.writer, &t.write_cipher, t.entropy, &b);
        t.noteTraffic(b.len);
    }

    /// Start a key re-exchange now (RFC 4253 §9) and run it to completion:
    /// send our KEXINIT, buffer whatever the peer still sends before its own
    /// KEXINIT (returned later, in order, by `recvPacket`), then exchange keys
    /// under the current ones. The session id does not change.
    ///
    /// A server may answer our KEXINIT with SSH_MSG_UNIMPLEMENTED before
    /// authentication is done: the client then goes on under the current keys,
    /// `kex_count` does not move, and the `rekey_limit_*` counters restart.
    /// Anywhere else (a server's re-exchange, a client after
    /// SSH_MSG_USERAUTH_SUCCESS) no peer has a reason to refuse, and carrying
    /// on would keep the old keys without anybody knowing: `error.KexFailed`.
    ///
    /// A `KexFailed` from here (or from a re-exchange `recvPacket` ran) ends
    /// the transport (`dead`). SSH_MSG_DISCONNECT in place of the peer's
    /// KEXINIT is `error.PeerDisconnected`; what was queued before it can
    /// still be read.
    pub fn rekey(t: *Transport) TransportError!void {
        if (t.dead) return error.KexFailed;
        t.runRekey() catch |err| return t.latchFailure(err);
    }

    fn latchFailure(t: *Transport, err: TransportError) TransportError {
        if (err == error.KexFailed) t.dead = true;
        return err;
    }

    fn runRekey(t: *Transport) TransportError!void {
        const gpa = t.gpa orelse return error.ProtocolError;
        if (t.in_kex) return;
        t.in_kex = true;
        defer t.in_kex = false;

        const ours = try t.buildKexInit(gpa, .rekey);
        defer gpa.free(ours);
        const ours_seq = t.write_cipher.sequenceNumber();
        try writePacket(t.writer, &t.write_cipher, t.entropy, ours);
        t.noteTraffic(ours.len);

        // Channel data may arrive here (to be queued) in packets as large as
        // the caller let the peer send — more than the 64 KiB a key-exchange
        // packet needs (review L1).
        const scratch = try gpa.alloc(u8, rekey_scratch_len);
        defer gpa.free(scratch);
        while (true) {
            const seq = t.read_cipher.sequenceNumber();
            const pkt = try readPacket(t.reader, &t.read_cipher, scratch);
            t.noteTraffic(pkt.payload.len);
            switch (msgType(pkt)) {
                @backingInt(messages.MessageType.SSH_MSG_IGNORE),
                @backingInt(messages.MessageType.SSH_MSG_DEBUG),
                => continue,
                @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED) => {
                    var c = SliceReader{ .b = pkt.payload[1..] };
                    const named = c.uint32() catch continue;
                    t.peer_unimplemented = named;
                    if (named != ours_seq) continue;
                    if (t.role != .client or t.userauth_done) return error.KexFailed;
                    t.bytes_since_kex = 0;
                    t.packets_since_kex = 0;
                    return;
                },
                @backingInt(messages.MessageType.SSH_MSG_KEXINIT) => {
                    const peer = try gpa.dupe(u8, pkt.payload);
                    defer gpa.free(peer);
                    t.in_kex = false; // kexRound sets it again
                    return t.kexRound(peer, ours);
                },
                // Not a packet for the layers above: nothing follows it
                // (RFC 4253 §11.1).
                @backingInt(messages.MessageType.SSH_MSG_DISCONNECT) => return error.PeerDisconnected,
                else => |n| {
                    if (isKexMessage(n)) return error.ProtocolError;
                    if (!isRecognized(n)) {
                        try t.sendUnimplemented(seq);
                        continue;
                    }
                    if (t.pending_bytes + pkt.payload.len > max_pending_bytes or
                        t.pending.items.len - t.pending_head >= max_pending_packets) return error.ProtocolError;
                    t.noteUserauthSuccess(n);
                    const copy = try gpa.dupe(u8, pkt.payload);
                    errdefer gpa.free(copy);
                    try t.pending.append(gpa, .{ .payload = copy, .seq = seq });
                    t.pending_bytes += copy.len;
                },
            }
        }
    }

    fn wantsRekey(t: *const Transport) bool {
        // `packets_since_kex > 0`: a limit of 0 means "after every packet",
        // not "again right after the exchange that just finished" (review
        // L6: that looped for ever).
        return t.kex_count > 0 and !t.in_kex and t.gpa != null and t.packets_since_kex > 0 and
            (t.bytes_since_kex >= t.rekey_limit_bytes or t.packets_since_kex >= t.rekey_limit_packets);
    }

    fn noteTraffic(t: *Transport, payload_len: usize) void {
        t.bytes_since_kex +|= payload_len;
        t.packets_since_kex +|= 1;
    }

    /// Book a completed exchange (internal; `server.serverHandshake` calls it).
    pub fn finishKex(t: *Transport) void {
        t.kex_count += 1;
        t.bytes_since_kex = 0;
        t.packets_since_kex = 0;
    }

    fn popPending(t: *Transport, buf: []u8) TransportError!Packet {
        const gpa = t.gpa.?;
        const p = t.pending.items[t.pending_head];
        t.pending_head += 1;
        if (t.pending_head == t.pending.items.len) {
            t.pending.clearRetainingCapacity();
            t.pending_head = 0;
        }
        defer gpa.free(p.payload);
        t.pending_bytes -= p.payload.len;
        if (p.payload.len > buf.len) return error.PacketTooLarge;
        @memcpy(buf[0..p.payload.len], p.payload);
        t.last_recv_seq = p.seq;
        return .{
            .packet_length = @intCast(p.payload.len),
            .padding_length = 0,
            .payload = buf[0..p.payload.len],
            .padding = buf[0..0],
            .mac = buf[0..0],
        };
    }

    /// One re-exchange in this transport's role, given the peer's KEXINIT
    /// and, when we started it, our own already-sent one.
    fn kexRound(t: *Transport, peer_kexinit: []const u8, ours: ?[]const u8) TransportError!void {
        const gpa = t.gpa orelse return error.ProtocolError;
        t.in_kex = true;
        defer t.in_kex = false;
        switch (t.role) {
            .client => try clientKexRound(t, gpa, .rekey, null, peer_kexinit, ours),
            .server => _ = try srv.serverKexRound(t, gpa, .rekey, peer_kexinit, ours),
        }
        t.finishKex();
    }

    /// Asks the policy which host-key algorithms it has keys for. Kept for
    /// the connection: a re-exchange has to offer the same order, or the
    /// server would answer it with another of its keys, and that is refused.
    fn noteKnownHostKeys(t: *Transport, policy: HostKeyPolicy) void {
        t.known_host_keys = .empty;
        const ask = policy.verifier.knownFn orelse return;
        const algs = t.algorithms.host_keys;
        // `validate` has passed: no duplicate, and each name is in the ceiling.
        var known: [supported_host_key_algorithms.len]bool = @splat(false);
        ask(policy.verifier.ctx, policy.host, policy.port, algs, known[0..algs.len]);
        for (algs, known[0..algs.len]) |name, k| {
            if (k) if (supportedHostKeyIndex(name)) |i| t.known_host_keys.set(i);
        }
    }

    /// `algorithms.host_keys` in the order a client offers it.
    fn hostKeyOffer(t: *const Transport, out: *[supported_host_key_algorithms.len][]const u8) []const []const u8 {
        if (t.known_host_keys.count() == 0) return t.algorithms.host_keys;
        var n: usize = 0;
        for ([_]bool{ true, false }) |want| {
            for (t.algorithms.host_keys) |name| {
                const known = if (supportedHostKeyIndex(name)) |i| t.known_host_keys.isSet(i) else false;
                if (known != want or n == out.len) continue;
                out[n] = name;
                n += 1;
            }
        }
        return out[0..n];
    }

    /// Our KEXINIT payload for `round` (caller frees).
    // secret-api-ok: writes algorithm name-lists and a public random cookie; no key material.
    pub fn buildKexInit(t: *Transport, gpa: std.mem.Allocator, round: KexRound) TransportError![]u8 {
        // Every round of either role builds its KEXINIT here first, so a bad
        // configuration is refused before anything is sent.
        try t.algorithms.validate();
        var cookie: [16]u8 = undefined;
        t.entropy.fill(&cookie);
        const empty: []const []const u8 = &.{};
        var offered_kex: [offered_kex_len][]const u8 = undefined;
        var hk_buf: [supported_host_key_algorithms.len][]const u8 = undefined;
        const host_keys: []const []const u8 = switch (t.role) {
            .client => t.hostKeyOffer(&hk_buf),
            .server => blk: {
                // Certificates first (OpenSSH's order), then the plain keys.
                var n: usize = 0;
                for (t.server_host_certificates) |hc| {
                    if (n == hk_buf.len) break;
                    const ca = certs.algorithmForPlain(hc.key.algorithmName()) orelse continue;
                    hk_buf[n] = ca.name;
                    n += 1;
                }
                for (t.server_host_keys) |*hk| {
                    if (n == hk_buf.len) break;
                    hk_buf[n] = hk.algorithmName();
                    n += 1;
                }
                break :blk hk_buf[0..n];
            },
        };
        var kex_names = offeredKexAlgorithms(&offered_kex, t.algorithms.kex, switch (t.role) {
            .client => .client,
            .server => .server,
        }, round);
        if (round == .initial and !t.offer_strict_kex) kex_names = kex_names[0 .. kex_names.len - 1];
        const kex = KexInit{
            .cookie = cookie,
            .kex_algorithms = kex_names,
            .server_host_key_algorithms = host_keys,
            .encryption_algorithms_client_to_server = t.algorithms.ciphers,
            .encryption_algorithms_server_to_client = t.algorithms.ciphers,
            .mac_algorithms_client_to_server = t.algorithms.macs,
            .mac_algorithms_server_to_client = t.algorithms.macs,
            .compression_algorithms_client_to_server = &compression_algorithms,
            .compression_algorithms_server_to_client = &compression_algorithms,
            .languages_client_to_server = empty,
            .languages_server_to_client = empty,
            .first_kex_packet_follows = false,
            .reserved = 0,
        };
        var kbuf: [2048]u8 = undefined;
        var kw: std.Io.Writer = .fixed(&kbuf);
        try kex.encode(&kw);
        return gpa.dupe(u8, kw.buffered());
    }

    /// Install the keys of a finished exchange for one direction: wipe the
    /// old state and continue (or, under strict KEX, restart) its sequence.
    pub fn installCipher(t: *Transport, which: CipherSlot, name: []const u8, mac_name: ?[]const u8, dir: Direction, kr: *const KexResult) TransportError!void {
        // The new state is built in a local (`buildCipherInto`): body one
        // frame down, its stack zeroed after it.
        return burn.run(burn.install_burn, TransportError!void, installCipherBody, .{ t, which, name, mac_name, dir, kr });
    }

    pub const CipherSlot = enum { read, write };

    fn installCipherBody(t: *Transport, which: CipherSlot, name: []const u8, mac_name: ?[]const u8, dir: Direction, kr: *const KexResult) TransportError!void {
        const state = switch (which) {
            .read => &t.read_cipher,
            .write => &t.write_cipher,
        };
        const seq: u32 = if (t.strict_kex) 0 else state.sequenceNumber();
        // No session id before the first exchange: a caller installing keys
        // by hand ahead of it gets an error, not an unwrap of null.
        const sid = t.session_id orelse return error.KexFailed;
        // Built in a zeroed local, never returned by value: a union literal
        // defines only its arm, and the 72-byte chacha20-poly1305 state left
        // the rest of the 448-byte union as whatever this frame last held
        // (return addresses, pointers, an earlier install's keys), copied into
        // the slot with it (stack probe, handshake server, 2026-12-05).
        var next: CipherState = undefined;
        std.crypto.secureZero(u8, std.mem.asBytes(&next));
        try buildCipherInto(&next, name, mac_name, dir, kr, sid.slice(), seq);
        std.crypto.secureZero(u8, std.mem.asBytes(state));
        state.* = next;
    }

    /// Send SSH_MSG_DISCONNECT (RFC 4253 §11.1): `byte 1 || uint32 reason ||
    /// string description || string language-tag`. The connection is dead
    /// afterwards — the caller closes the underlying stream. Best-effort: a
    /// write failure is the caller's to ignore (the peer is going away
    /// anyway), which is why this returns the write error rather than
    /// swallowing it.
    pub fn sendDisconnect(
        t: *Transport,
        reason: messages.DisconnectReason,
        description: []const u8,
    ) TransportError!void {
        var buf: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_DISCONNECT));
        var rb: [4]u8 = undefined;
        std.mem.writeInt(u32, &rb, @backingInt(reason), .big);
        try w.writeAll(&rb);
        // Truncate rather than fail: the description is diagnostic only.
        const d = if (description.len > 256) description[0..256] else description;
        try messages.writeString(&w, d);
        try messages.writeString(&w, ""); // language tag
        // Never re-key on the way out.
        try writePacket(t.writer, &t.write_cipher, t.entropy, w.buffered());
    }

    /// Send SSH_MSG_SERVICE_REQUEST for `service` and wait for the matching
    /// SSH_MSG_SERVICE_ACCEPT (consuming an RFC 8308 SSH_MSG_EXT_INFO).
    /// Proves the encrypted channel end-to-end.
    ///
    /// This is where the server's *first* RFC 8308 §2.4 opportunity lands: a
    /// server that saw our `ext-info-c` sends SSH_MSG_EXT_INFO as the first
    /// packet after its SSH_MSG_NEWKEYS, so it arrives before (or interleaved
    /// with) SERVICE_ACCEPT. Before this, any EXT_INFO here was
    /// `error.ProtocolError` — harmless only because we never advertised
    /// `ext-info-c` and so were never sent one.
    pub fn requestService(t: *Transport, service: []const u8, buf: []u8) TransportError!void {
        var sbuf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&sbuf);
        try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_SERVICE_REQUEST));
        try messages.writeString(&w, service);
        try t.sendPacket(w.buffered());
        while (true) {
            const pkt = try t.recvPacket(buf);
            switch (@as(messages.MessageType, @fromBackingInt(@intCast(msgType(pkt))))) {
                .SSH_MSG_EXT_INFO => {
                    try t.takeExtInfo(pkt.payload);
                    continue;
                },
                .SSH_MSG_SERVICE_ACCEPT => return,
                else => return error.ProtocolError,
            }
        }
    }

    /// Absorb an SSH_MSG_EXT_INFO payload the peer sent us (RFC 8308 §2.4),
    /// recording `server-sig-algs` on `t`. `pub` because the RFC gives a
    /// server TWO opportunities to send it and the second one — immediately
    /// before SSH_MSG_USERAUTH_SUCCESS — is read by `userauth.zig`, a layer
    /// above this file.
    ///
    /// A message with no `server-sig-algs` leaves `t.server_sig_algs`
    /// untouched rather than clearing it: §2.5 requires ignoring what we do
    /// not recognize, and a second EXT_INFO that carried only, say,
    /// `delay-compression` must not erase what the first one told us.
    pub fn takeExtInfo(t: *Transport, payload: []const u8) TransportError!void {
        if (try parseExtInfo(payload)) |algs| t.server_sig_algs = algs;
    }
};

/// Message numbers of the key-exchange machinery (RFC 4253 §12: 20-49).
/// Outside an exchange any of them is a protocol violation.
fn isKexMessage(n: u8) bool {
    return n >= 20 and n <= 49;
}

/// A message number some layer of this module implements: the named
/// `MessageType` tags plus the RFC 4252 §6 method-specific userauth range
/// (60-79, reused per method). Anything else is answered
/// SSH_MSG_UNIMPLEMENTED by `Transport.recvPacket`.
fn isRecognized(n: u8) bool {
    if (n >= 60 and n <= 79) return true;
    inline for (@typeInfo(messages.MessageType).@"enum".field_values) |f_value| {
        if (n == f_value) return true;
    }
    return false;
}

/// Host-key policy for a client re-exchange: the server must present the
/// key the first exchange accepted (`Transport.host_key_digest`). The
/// caller's own policy decided once; a different key mid-connection is not
/// something to ask it about again.
fn sameHostKey(ctx: *anyopaque, key: HostKeyInfo) HostKeyVerdict {
    const t: *Transport = @ptrCast(@alignCast(ctx));
    const want = t.host_key_digest orelse return .{ .reject = .other };
    var got: [32]u8 = undefined;
    Sha256.hash(key.key_blob, &got, .{});
    return if (std.crypto.timing_safe.eql([32]u8, want, got)) .accept else .{ .reject = .key_mismatch };
}

/// One complete client key exchange: the initial one (with `policy`) or a
/// re-exchange (`peer_kexinit` already received; `ours` set when we sent our
/// KEXINIT first, i.e. `Transport.rekey`).
/// One complete initiator key exchange: KEX, key derivation, NEWKEYS, cipher
/// install. The body runs one frame down and the stack it dirtied — `K`, the
/// derived keys, the `KexResult` and std's frames — is zeroed after it.
fn clientKexRound(
    t: *Transport,
    gpa: std.mem.Allocator,
    round: KexRound,
    initial_policy: ?HostKeyPolicy,
    peer_kexinit: ?[]const u8,
    ours: ?[]const u8,
) TransportError!void {
    return burn.run(burn.round_burn, TransportError!void, clientKexRoundBody, .{ t, gpa, round, initial_policy, peer_kexinit, ours });
}

fn clientKexRoundBody(
    t: *Transport,
    gpa: std.mem.Allocator,
    round: KexRound,
    initial_policy: ?HostKeyPolicy,
    peer_kexinit: ?[]const u8,
    ours: ?[]const u8,
) TransportError!void {
    const scratch = try gpa.alloc(u8, 64 * 1024);
    defer {
        // A re-exchange may queue channel data through it.
        std.crypto.secureZero(u8, scratch);
        gpa.free(scratch);
    }
    const ciphers = CipherPair{ .r = &t.read_cipher, .w = &t.write_cipher, .skip_generic = round == .rekey };

    // I_C: our KEXINIT.
    var i_c_owned: ?[]u8 = null;
    defer if (i_c_owned) |b| gpa.free(b);
    const i_c = ours orelse blk: {
        const b = try t.buildKexInit(gpa, round);
        i_c_owned = b;
        try writePacket(t.writer, ciphers.w, t.entropy, b);
        break :blk b;
    };

    // I_S: the server's KEXINIT.
    var i_s_owned: ?[]u8 = null;
    defer if (i_s_owned) |b| gpa.free(b);
    const i_s = peer_kexinit orelse blk: {
        const spkt = try readKexPacket(t.reader, ciphers, scratch);
        if (msgType(spkt) != @backingInt(messages.MessageType.SSH_MSG_KEXINIT)) return error.ProtocolError;
        const b = try gpa.dupe(u8, spkt.payload);
        i_s_owned = b;
        break :blk b;
    };

    var sreader: std.Io.Reader = .fixed(i_s[1..]);
    var server_kex = try KexInit.decode(gpa, &sreader);
    defer server_kex.deinit(gpa);

    var hk_buf: [supported_host_key_algorithms.len][]const u8 = undefined;
    var algs = t.algorithms;
    algs.host_keys = t.hostKeyOffer(&hk_buf);
    const neg = try negotiate(algs, server_kex);
    t.negotiated = neg;
    if (round == .initial) t.strict_kex = t.offer_strict_kex and offersExtInfo(server_kex.kex_algorithms, kex_strict_s);

    // RFC 4253 §7: if the server optimistically sent a guessed first KEX
    // packet right after its KEXINIT (`first_kex_packet_follows`), and
    // the guess does not match what negotiation actually picked, that
    // packet must be silently discarded before the real KEX proceeds —
    // otherwise it desyncs the stream: the KEX function below would read
    // it back as the server's reply to OUR init and either fail with a
    // wrong-message-type ProtocolError or, worse, misparse it as one.
    // It still advances the read sequence number (it is a packet), which
    // the plaintext `NoneState` now counts — before, the first cipher was
    // seeded with a fixed 3 and a discarded guess desynchronised it.
    if (server_kex.first_kex_packet_follows) {
        const guess_ok = server_kex.kex_algorithms.len > 0 and
            std.mem.eql(u8, server_kex.kex_algorithms[0], neg.kex) and
            server_kex.server_host_key_algorithms.len > 0 and
            std.mem.eql(u8, server_kex.server_host_key_algorithms[0], neg.host_key);
        if (!guess_ok) {
            _ = try readKexPacket(t.reader, ciphers, scratch);
        }
    }

    var policy: HostKeyPolicy = initial_policy orelse .{
        .verifier = .{ .ctx = t, .verifyFn = sameHostKey },
    };
    var record: HostKeyRecord = .{ .gpa = gpa };
    defer record.free();
    policy.record = if (round == .initial and t.keep_session_bind) &record else null;
    var v_c_copy = t.v_c;
    var v_s_copy = t.v_s;
    const v_c = v_c_copy.slice();
    const v_s = v_s_copy.slice();
    var kex_result: KexResult = .{};
    defer kex_result.zeroize();
    if (isMlkemKex(neg.kex))
        try mlkem768x25519Kex(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, policy, neg.host_key)
    else if (MlkemNist.forName(neg.kex) != null)
        try mlkemNistKex(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, policy, neg.kex, neg.host_key)
    else if (isCurve25519Kex(neg.kex))
        try curve25519Kex(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, policy, neg.host_key)
    else if (isEcdhNistKex(neg.kex))
        try ecdhNistKex(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, policy, neg.kex, neg.host_key)
    else if (isDhGexKex(neg.kex))
        try dhGexKexDigest(gexDigest(neg.kex), &kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, policy, neg.host_key)
    else
        try dhGroupKex(&kex_result, t.reader, t.writer, ciphers, t.entropy, i_c, i_s, v_c, v_s, policy, neg.kex, neg.host_key);

    if (t.session_id == null) t.session_id = SessionId.from(kex_result.hash());
    if (round == .initial) t.host_key_digest = kex_result.host_key_digest;
    if (policy.record) |r| {
        if (t.initial_host_key) |b| gpa.free(b);
        if (t.initial_signature) |b| gpa.free(b);
        t.initial_host_key = r.host_key;
        t.initial_signature = r.signature;
        r.host_key = null;
        r.signature = null;
    }

    // NEWKEYS: ours under the old write keys, then switch writing; theirs
    // under the old read keys, then switch reading.
    try writePacket(t.writer, ciphers.w, t.entropy, &[_]u8{@backingInt(messages.MessageType.SSH_MSG_NEWKEYS)});
    try t.installCipher(.write, neg.cipher_c2s, neg.mac_c2s, .c2s, &kex_result);
    const nk = try readKexPacket(t.reader, ciphers, scratch);
    if (msgType(nk) != @backingInt(messages.MessageType.SSH_MSG_NEWKEYS)) return error.ProtocolError;
    try t.installCipher(.read, neg.cipher_s2c, neg.mac_s2c, .s2c, &kex_result);
}

/// Convenience: `Transport.init` followed by `.clientHandshake`.
///
///     var failure: ssh.transport.HostKeyFailure = undefined;
///     var t = ssh.transport.connect(&sr.interface, &sw.interface, gpa, .{
///         .verifier = my_policy.verifier(),
///         .host = host,
///         .port = port,
///         .failure = &failure,
///     }) catch |err| switch (err) {
///         error.HostKeyVerificationFailed => return report(failure),
///         else => return err,
///     };
// secret-api-ok: documented by-value convenience; `connectInto` is the out-param twin (the session keys then never pass through a result temporary)
pub fn connect(
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    gpa: std.mem.Allocator,
    policy: HostKeyPolicy,
) TransportError!Transport {
    var t = Transport.init(reader, writer);
    try t.clientHandshake(gpa, policy);
    return t;
}

/// `connect`, building the transport in `out` instead of returning it by value:
/// the session keys then exist only in the caller's slot. On error `out` is
/// cleaned up (`deinit`: ciphers zeroed, buffered packets freed).
pub fn connectInto(
    out: *Transport,
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    gpa: std.mem.Allocator,
    policy: HostKeyPolicy,
) TransportError!void {
    out.* = Transport.init(reader, writer);
    errdefer out.deinit();
    try out.clientHandshake(gpa, policy);
}

/// A secret-derived verdict that is public by design (a rejected ephemeral
/// candidate is discarded and drawn again), marked defined for memcheck so
/// ctgrind does not count the branch on it. A no-op outside a `-fvalgrind`
/// build. Only the bool is declassified, never the bytes it was computed
/// from: a branch on those (an early-exit zero test, say) stays visible
/// (whole-module mutation audit: before this, such an early exit
/// moved the one counted context instead of adding one, and the `ecdh` row
/// could not tell).
fn declassified(verdict: bool) bool {
    var v = verdict;
    std.valgrind.memcheck.makeMemDefined(std.mem.asBytes(&v));
    return v;
}

// ── tests ──────────────────────────────────────────────────────────────────

test "readKexPacket: a peer DISCONNECT inside an exchange is PeerDisconnected, not a malformed exchange" {
    // OpenSSH sends DISCONNECT ("disconnected by user") when its session ends
    // while a re-exchange it started is pending; RFC 4253 §7.1 allows it
    // there. Before this, the server read it as the client's KEX init
    // (`KexFailed`) or NEWKEYS (`ProtocolError`) and the live 32 KiB rekey
    // test failed whenever the client got there first.
    const t = std.testing;
    for ([_]bool{ false, true }) |skip_generic| {
        var out: [128]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        var wc: CipherState = .plaintext;
        if (skip_generic) try writePacket(&w, &wc, .os, &[_]u8{@backingInt(messages.MessageType.SSH_MSG_IGNORE)});
        const disconnect = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_DISCONNECT), 0, 0, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0 };
        try writePacket(&w, &wc, .os, &disconnect);
        var r: std.Io.Reader = .fixed(w.buffered());
        var rc: CipherState = .plaintext;
        var buf: [128]u8 = undefined;
        try t.expectError(error.PeerDisconnected, readKexPacket(&r, .{ .r = &rc, .w = &wc, .skip_generic = skip_generic }, &buf));
    }
}

test "Algorithms.validate: defaults pass; empty, unknown, duplicate and pseudo-algorithm names are refused" {
    const t = std.testing;
    try (Algorithms{}).validate();
    const empty: []const []const u8 = &.{};
    try t.expectError(error.UnsupportedAlgorithm, (Algorithms{ .macs = empty }).validate());
    const unknown = [_][]const u8{ "chacha20-poly1305@openssh.com", "arcfour" };
    try t.expectError(error.UnsupportedAlgorithm, (Algorithms{ .ciphers = &unknown }).validate());
    const dup = [_][]const u8{ "curve25519-sha256", "curve25519-sha256" };
    try t.expectError(error.UnsupportedAlgorithm, (Algorithms{ .kex = &dup }).validate());
    // The RFC 8308 / strict-KEX indicators are appended by us, never
    // configured: as methods they would be negotiable.
    const pseudo = [_][]const u8{ "curve25519-sha256", ext_info_c };
    try t.expectError(error.UnsupportedAlgorithm, (Algorithms{ .kex = &pseudo }).validate());
    const strict = [_][]const u8{kex_strict_c};
    try t.expectError(error.UnsupportedAlgorithm, (Algorithms{ .kex = &strict }).validate());
    // Case matters on the wire (RFC 4251 §6).
    const upper = [_][]const u8{"SSH-ED25519"};
    try t.expectError(error.UnsupportedAlgorithm, (Algorithms{ .host_keys = &upper }).validate());
}

test "negotiate: our configured order decides; the result is the module's constant" {
    const t = std.testing;
    var server_kex = kexInitFor(&compression_algorithms);
    const ours = [_][]const u8{ "aes256-gcm@openssh.com", "aes256-ctr" };
    const neg = try negotiate(.{ .ciphers = &ours }, server_kex);
    try t.expectEqualStrings("aes256-gcm@openssh.com", neg.cipher_c2s);
    try t.expect(neg.cipher_c2s.ptr == canonicalName(&supported_encryption_algorithms, "aes256-gcm@openssh.com").?.ptr);
    try t.expect(neg.mac_c2s == null); // AEAD
    // The server not offering it falls through to our next choice.
    const server_ciphers = [_][]const u8{ "chacha20-poly1305@openssh.com", "aes256-ctr" };
    server_kex.encryption_algorithms_client_to_server = &server_ciphers;
    const neg2 = try negotiate(.{ .ciphers = &ours }, server_kex);
    try t.expectEqualStrings("aes256-ctr", neg2.cipher_c2s);
    try t.expectEqualStrings(mac_algorithms[0], neg2.mac_c2s.?);
}

test "offeredKexAlgorithms: a configured list is offered as given, indicators appended" {
    const t = std.testing;
    var offered: [offered_kex_len][]const u8 = undefined;
    const mine = [_][]const u8{"diffie-hellman-group16-sha512"};
    const got = offeredKexAlgorithms(&offered, &mine, .client, .initial);
    try t.expectEqual(@as(usize, 3), got.len);
    try t.expectEqualStrings("diffie-hellman-group16-sha512", got[0]);
    try t.expectEqualStrings(ext_info_c, got[1]);
    try t.expectEqualStrings(kex_strict_c, got[2]);
    try t.expectEqual(@as(usize, 1), offeredKexAlgorithms(&offered, &mine, .server, .rekey).len);
}

test "algorithm name-lists are non-empty" {
    const t = std.testing;
    try t.expect(kex_algorithms.len > 0);
    try t.expect(server_host_key_algorithms.len > 0);
    try t.expect(encryption_algorithms.len > 0);
    try t.expect(mac_algorithms.len > 0);
    try t.expect(compression_algorithms.len > 0);
    try t.expect(public_key_algorithms.len > 0);
}

/// A structurally-complete server `KexInit` with every name-list set to this
/// module's own offer, so `negotiate` succeeds end to end — the one field a
/// caller passes in is the compression name-lists, which is exactly what
/// the test below varies.
fn kexInitFor(compression: []const []const u8) KexInit {
    var cookie: [16]u8 = undefined;
    for (&cookie, 0..) |*c, i| c.* = @intCast(i);
    const empty: []const []const u8 = &.{};
    return .{
        .cookie = cookie,
        .kex_algorithms = &kex_algorithms,
        .server_host_key_algorithms = &server_host_key_algorithms,
        .encryption_algorithms_client_to_server = &encryption_algorithms,
        .encryption_algorithms_server_to_client = &encryption_algorithms,
        .mac_algorithms_client_to_server = &mac_algorithms,
        .mac_algorithms_server_to_client = &mac_algorithms,
        .compression_algorithms_client_to_server = compression,
        .compression_algorithms_server_to_client = compression,
        .languages_client_to_server = empty,
        .languages_server_to_client = empty,
        .first_kex_packet_follows = false,
        .reserved = 0,
    };
}

// Regression for the `ssh` A1 audit finding "`negotiate` never negotiates
// the compression algorithm" (RFC 4253 §7.1's MUST-disconnect-on-no-overlap
// was simply not implemented — the name-list was decoded and never looked
// at again). Before the fix, `negotiate` had no compression branch at all,
// so a server offering NO overlap with `compression_algorithms` (`["none"]`)
// sailed straight through KEXINIT undetected; after the fix it is refused
// exactly like every other name-list already was.
test "negotiate refuses a server that offers no overlapping compression algorithm" {
    const server_kex = kexInitFor(&[_][]const u8{"zlib@openssh.com"});
    try std.testing.expectError(error.UnsupportedAlgorithm, negotiate(.{}, server_kex));
}

// Positive control for the same fix, required by the fixer brief: the
// overwhelmingly common case (both sides offer only "none") must still
// negotiate cleanly and record what was picked.
test "negotiate accepts a server offering \"none\" compression, both directions" {
    const server_kex = kexInitFor(&compression_algorithms);
    const neg = try negotiate(.{}, server_kex);
    try std.testing.expectEqualStrings("none", neg.compression_c2s);
    try std.testing.expectEqualStrings("none", neg.compression_s2c);
}

// ── RFC 8308 tests ─────────────────────────────────────────────────────────

test "server-sig-algs names exactly what the verifier accepts" {
    const t = std.testing;
    // Forwards: nothing is advertised that `userauth.servePublickey` would
    // then refuse with `.unsupported_algorithm` — `keyBlobTypeFor` is the
    // first gate every `publickey` request passes.
    for (public_key_algorithms) |name| {
        try t.expect(keyBlobTypeFor(name) != null);
    }
    // Backwards, and this is the half that matters: every algorithm the
    // verifier CAN accept is advertised. A server that verifies
    // `ecdsa-sha2-nistp256` but omits it from `server-sig-algs` sends a
    // client with only that key away for no reason — the exact defect this
    // extension exists to prevent, one algorithm further along. The list is
    // spelled out rather than derived from `keyBlobTypeFor` so that adding a
    // branch there without adding the name here fails HERE.
    const verifiable = [_][]const u8{ "ssh-ed25519", "ssh-mldsa44-ed25519", "ssh-mldsa87-p384", "rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521" };
    try t.expectEqual(verifiable.len, public_key_algorithms.len);
    for (verifiable) |name| {
        try t.expect(pickFirst(&public_key_algorithms, &.{name}) != null);
    }
}

test "the RFC 8308 indicators are never negotiable" {
    const t = std.testing;
    // RFC 8308 §2.2: were an indicator ever selected as the key-exchange
    // method, "the parties MUST disconnect". This module makes that
    // impossible instead of detecting it: `negotiate` (client) and
    // `serverHandshake`'s `pickFirst` (server) both match against
    // `kex_algorithms`, and the indicator is added only when ENCODING. So the
    // invariant to pin is that the negotiation list itself stays clean —
    // appending `ext-info-c` to `kex_algorithms` "to advertise it" is the
    // mistake this catches.
    for (kex_algorithms) |name| {
        try t.expect(!std.mem.eql(u8, name, ext_info_c));
        try t.expect(!std.mem.eql(u8, name, ext_info_s));
    }
    var offered: [offered_kex_len][]const u8 = undefined;
    const as_client = offeredKexAlgorithms(&offered, &kex_algorithms, .client, .initial);
    try t.expectEqual(kex_algorithms.len + 2, as_client.len);
    // The ceiling (legacy opt-ins included) still fits with both indicators.
    var offered_all: [offered_kex_len][]const u8 = undefined;
    try t.expectEqual(offered_kex_len, offeredKexAlgorithms(&offered_all, &supported_kex_algorithms, .client, .initial).len);
    try t.expectEqualStrings(ext_info_c, as_client[as_client.len - 2]);
    try t.expectEqualStrings(kex_strict_c, as_client[as_client.len - 1]);
    try t.expectEqualStrings(kex_algorithms[0], as_client[0]);
    const as_server = offeredKexAlgorithms(&offered, &kex_algorithms, .server, .initial);
    try t.expectEqualStrings(ext_info_s, as_server[as_server.len - 2]);
    try t.expectEqualStrings(kex_strict_s, as_server[as_server.len - 1]);
    // A re-exchange carries the methods only (no indicator is meaningful
    // after the first KEXINIT).
    const rekey = offeredKexAlgorithms(&offered, &kex_algorithms, .client, .rekey);
    try t.expectEqual(kex_algorithms.len, rekey.len);
    for (kex_algorithms) |name| {
        try t.expect(!std.mem.eql(u8, name, kex_strict_c));
        try t.expect(!std.mem.eql(u8, name, kex_strict_s));
    }
    // §2.2: "Implementations MUST NOT send an incorrect indicator name for
    // their role" — the two roles must not produce the same name.
    try t.expect(!std.mem.eql(u8, ext_info_c, ext_info_s));
}

test "offersExtInfo: the gate on sending EXT_INFO at all" {
    const t = std.testing;
    // A real OpenSSH client's list, indicator second from last.
    const openssh_client = [_][]const u8{
        "mlkem768x25519-sha256", "curve25519-sha256",            "diffie-hellman-group14-sha256",
        ext_info_c,              "kex-strict-c-v00@openssh.com",
    };
    try t.expect(offersExtInfo(&openssh_client, ext_info_c));
    // Role discipline: a server looking for the CLIENT's indicator must not
    // be satisfied by its own. Nothing in this list is `ext-info-s`.
    try t.expect(!offersExtInfo(&openssh_client, ext_info_s));

    // A peer that did not advertise gets nothing — RFC 8308 §2.2. This is the
    // branch our own client can never take (it always advertises), so it is
    // only ever exercised here.
    const silent = [_][]const u8{ "curve25519-sha256", "diffie-hellman-group14-sha256" };
    try t.expect(!offersExtInfo(&silent, ext_info_c));
    try t.expect(!offersExtInfo(&.{}, ext_info_c));

    // Exact match, not prefix/substring: these are the near-misses that a
    // `startsWith`/`indexOf` implementation would wrongly accept.
    const near = [_][]const u8{ "ext-info", "ext-info-c-v00@example.com", "xext-info-c" };
    try t.expect(!offersExtInfo(&near, ext_info_c));
}

test "EXT_INFO round-trip: server-sig-algs encodes and parses back" {
    const t = std.testing;
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try encodeServerSigAlgs(&w, &.{ "rsa-sha2-512", "ssh-ed25519" });
    const payload = w.buffered();
    try t.expectEqual(@as(u8, 7), payload[0]);

    const algs = (try parseExtInfo(payload)).?;
    try t.expect(algs.accepts("rsa-sha2-512"));
    try t.expect(algs.accepts("ssh-ed25519"));
    // Not advertised, and not silently assumed: the whole point of the
    // extension is that absence is information.
    try t.expect(!algs.accepts("rsa-sha2-256"));
    try t.expect(!algs.accepts("ecdsa-sha2-nistp256"));
    // Preference order is the CALLER's, not the wire's.
    try t.expectEqualStrings("rsa-sha2-512", algs.pick(&.{ "rsa-sha2-512", "rsa-sha2-256" }).?);
    try t.expect(algs.pick(&.{"rsa-sha2-256"}) == null);
}

test "EXT_INFO: a real OpenSSH server-sig-algs list parses to the four we can sign with" {
    const t = std.testing;
    // Verbatim from OpenSSH 10.2p1's SSH_MSG_EXT_INFO. RFC 8308 §2.5 requires
    // ignoring unrecognized names, and here that is most of the list —
    // certificate and FIDO key types this module has no signer for. Reducing
    // on receipt is what keeps `ServerSigAlgs` a fixed-size value.
    const real = "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com," ++
        "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com," ++
        "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com," ++
        "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-ed25519," ++
        "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ssh-ed25519@openssh.com," ++
        "sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256";
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_EXT_INFO));
    var nb: [4]u8 = undefined;
    std.mem.writeInt(u32, &nb, 1, .big);
    try w.writeAll(&nb);
    try messages.writeString(&w, "server-sig-algs");
    try messages.writeString(&w, real);

    const algs = (try parseExtInfo(w.buffered())).?;
    try t.expect(algs.accepts("ssh-ed25519"));
    try t.expect(algs.accepts("rsa-sha2-512"));
    try t.expect(algs.accepts("rsa-sha2-256"));
    try t.expect(algs.accepts("ecdsa-sha2-nistp256"));
    // `rsa-sha2-512-cert-v01@openssh.com` contains `rsa-sha2-512` as a
    // prefix; a substring match would wrongly claim we can use the cert type.
    try t.expect(!algs.accepts("rsa-sha2-512-cert-v01@openssh.com"));
}

test "EXT_INFO: an extension we do not know is skipped, not mistaken for server-sig-algs" {
    const t = std.testing;
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_EXT_INFO));
    var nb: [4]u8 = undefined;
    std.mem.writeInt(u32, &nb, 2, .big);
    try w.writeAll(&nb);
    // §2.5: "MUST tolerate any sequence of bytes -- including null bytes at
    // any position -- in an unknown extension's extension-value".
    try messages.writeString(&w, "delay-compression");
    try messages.writeString(&w, "\x00\xff\x00zlib@openssh.com\x00");
    try messages.writeString(&w, "server-sig-algs");
    try messages.writeString(&w, "ssh-ed25519");

    const algs = (try parseExtInfo(w.buffered())).?;
    try t.expect(algs.accepts("ssh-ed25519"));
    try t.expect(!algs.accepts("rsa-sha2-256"));

    // An EXT_INFO with no server-sig-algs at all is legal and says nothing.
    var b2: [64]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&b2);
    try w2.writeByte(@backingInt(messages.MessageType.SSH_MSG_EXT_INFO));
    std.mem.writeInt(u32, &nb, 1, .big);
    try w2.writeAll(&nb);
    try messages.writeString(&w2, "no-flow-control");
    try messages.writeString(&w2, "p");
    try t.expect((try parseExtInfo(w2.buffered())) == null);
}

test "EXT_INFO: a truncated or over-counted message is a typed error, not a panic" {
    const t = std.testing;
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.writeByte(@backingInt(messages.MessageType.SSH_MSG_EXT_INFO));
    var nb: [4]u8 = undefined;
    // A count of 4 billion over a payload holding one pair: the loop must end
    // on the Cursor's bounds check, never allocate or spin on the peer's
    // number.
    std.mem.writeInt(u32, &nb, 0xffff_ffff, .big);
    try w.writeAll(&nb);
    try messages.writeString(&w, "server-sig");
    try messages.writeString(&w, "x");
    try t.expectError(error.ProtocolError, parseExtInfo(w.buffered()));
    // Message-type byte only.
    try t.expectError(error.ProtocolError, parseExtInfo(&[_]u8{7}));
}

test "takeExtInfo: a later EXT_INFO without server-sig-algs does not erase the first" {
    const t = std.testing;
    var in_buf: [1]u8 = .{0};
    var out_buf: [1]u8 = undefined;
    var r: std.Io.Reader = .fixed(&in_buf);
    var w: std.Io.Writer = .fixed(&out_buf);
    var tr = Transport.init(&r, &w);
    try t.expect(tr.server_sig_algs == null);

    var b1: [128]u8 = undefined;
    var w1: std.Io.Writer = .fixed(&b1);
    try encodeServerSigAlgs(&w1, &.{"rsa-sha2-512"});
    try tr.takeExtInfo(w1.buffered());
    try t.expect(tr.server_sig_algs.?.accepts("rsa-sha2-512"));

    // RFC 8308 §2.4's second opportunity, carrying something else entirely.
    var b2: [128]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&b2);
    try w2.writeByte(@backingInt(messages.MessageType.SSH_MSG_EXT_INFO));
    var nb: [4]u8 = undefined;
    std.mem.writeInt(u32, &nb, 1, .big);
    try w2.writeAll(&nb);
    try messages.writeString(&w2, "elevation");
    try messages.writeString(&w2, "y");
    try tr.takeExtInfo(w2.buffered());
    try t.expect(tr.server_sig_algs.?.accepts("rsa-sha2-512"));
}

test "CipherState/Packet/Transport are constructible" {
    const t = std.testing;
    var cipher: CipherState = .plaintext;
    try t.expect(cipher == .none);
    try t.expectEqual(@as(u32, 0), cipher.sequenceNumber());
    var in_buf: [1]u8 = .{0};
    var out_buf: [1]u8 = undefined;
    var r: std.Io.Reader = .fixed(&in_buf);
    var w: std.Io.Writer = .fixed(&out_buf);
    var transport_val = Transport.init(&r, &w);
    try t.expect(transport_val.session_id == null);
    _ = &cipher;
    _ = &transport_val;
}

test "KEXINIT encode/decode round-trip" {
    const t = std.testing;
    var cookie: [16]u8 = undefined;
    for (&cookie, 0..) |*c, i| c.* = @intCast(i);
    const empty: []const []const u8 = &.{};
    const src = KexInit{
        .cookie = cookie,
        .kex_algorithms = &kex_algorithms,
        .server_host_key_algorithms = &server_host_key_algorithms,
        .encryption_algorithms_client_to_server = &encryption_algorithms,
        .encryption_algorithms_server_to_client = &encryption_algorithms,
        .mac_algorithms_client_to_server = &mac_algorithms,
        .mac_algorithms_server_to_client = &mac_algorithms,
        .compression_algorithms_client_to_server = &compression_algorithms,
        .compression_algorithms_server_to_client = &compression_algorithms,
        .languages_client_to_server = empty,
        .languages_server_to_client = empty,
        .first_kex_packet_follows = false,
        .reserved = 0,
    };
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try src.encode(&w);
    const payload = w.buffered();
    try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_KEXINIT), payload[0]);

    var r: std.Io.Reader = .fixed(payload[1..]);
    var got = try KexInit.decode(t.allocator, &r);
    defer got.deinit(t.allocator);
    try t.expectEqualSlices(u8, &cookie, &got.cookie);
    try t.expectEqualStrings("mlkem768x25519-sha256", got.kex_algorithms[0]);
    try t.expectEqualStrings("chacha20-poly1305@openssh.com", got.encryption_algorithms_client_to_server[0]);
    try t.expectEqual(@as(usize, 0), got.languages_client_to_server.len);
    try t.expectEqual(false, got.first_kex_packet_follows);
}

// ── fuzz: KexInit.decode off the wire, never panics ─────────────────────────
//
// `KexInit.decode` parses SSH_MSG_KEXINIT — the very first payload exchanged
// (RFC 4253 §7.1), sent and received before any authentication and before
// any cipher is active. It chains eleven length-prefixed name-list reads
// through `readListOwned`; a length-parsing bug here is reachable by any
// unauthenticated peer. Build a structurally valid KEXINIT (16-byte cookie,
// 11 small length-prefixed fields, boolean, uint32 reserved) so the fuzzer
// exercises the full decode chain and its errdefer unwind, not just the
// first length prefix.

/// The KEXINIT bodies `fuzzKexInitDecode` replays.
///
/// ⛔ The harness used to SYNTHESIZE the body: a cookie, then eleven
/// `valueRangeAtMost(u32, 0, 96)` name-list lengths, then a `boolWeighted`
/// flag. Every one of those is the range MINIMUM after the first short read,
/// so the eleven lengths were 0, the flag was false, and with no corpus the
/// target replayed one body for ever: sixteen zero octets, eleven empty
/// name-lists, `false`, four zero octets. `readListOwned`'s errdefer unwind —
/// the reason the comment above says "not just the first length prefix" — had
/// never run, because nothing after the first list ever failed.
///
/// ⭐ The body is now drawn whole with one `smith.slice`, and the positive
/// seeds come out of `KexInit.encode` itself: a KEXINIT is eleven chained
/// length-prefixed name-lists and arbitrary bytes do not make one.
const KexInitCorpus = struct {
    store: [8192]u8 = undefined,
    used: usize = 0,
    entries: [8][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *KexInitCorpus, frame: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = self.store[self.used..][0..sd.len];
        self.used += sd.len;
        self.n += 1;
    }

    /// `KexInit.encode` writes the message-type octet first; `decode` is
    /// called on what follows it, so the body starts at index 1.
    fn encoded(out: []u8, follows: bool) []const u8 {
        const kex = [_][]const u8{ "mlkem768x25519-sha256", "curve25519-sha256" };
        const host = [_][]const u8{ "ssh-ed25519", "rsa-sha2-256" };
        const enc = [_][]const u8{"chacha20-poly1305@openssh.com"};
        const mac = [_][]const u8{"hmac-sha2-256"};
        const comp = [_][]const u8{"none"};
        const empty: []const []const u8 = &.{};
        var cookie: [16]u8 = undefined;
        for (&cookie, 0..) |*b, i| b.* = @truncate(i *% 37 +% 11);
        const src: KexInit = .{
            .cookie = cookie,
            .kex_algorithms = &kex,
            .server_host_key_algorithms = &host,
            .encryption_algorithms_client_to_server = &enc,
            .encryption_algorithms_server_to_client = &enc,
            .mac_algorithms_client_to_server = &mac,
            .mac_algorithms_server_to_client = &mac,
            .compression_algorithms_client_to_server = &comp,
            .compression_algorithms_server_to_client = &comp,
            .languages_client_to_server = empty,
            .languages_server_to_client = empty,
            .first_kex_packet_follows = follows,
            .reserved = 0,
        };
        var w: std.Io.Writer = .fixed(out);
        src.encode(&w) catch unreachable;
        return w.buffered()[1..];
    }

    fn build(self: *KexInitCorpus) []const []const u8 {
        var scratch: [1024]u8 = undefined;
        const body = encoded(&scratch, false);
        self.push(body);
        var scratch2: [1024]u8 = undefined;
        self.push(encoded(&scratch2, true)); // first_kex_packet_follows set
        // ⭐ The SEVENTH name-list's length raised past what remains. This is
        // the seed the old harness's comment claimed to reach and could not:
        // six lists are allocated and owned before the failure, so it is the
        // errdefer unwind, not the happy path, that has to free them.
        var truncated: [1024]u8 = undefined;
        @memcpy(truncated[0..body.len], body);
        const seventh = nthListOffset(body, 6);
        std.mem.writeInt(u32, truncated[seventh..][0..4], 0xffff, .big);
        self.push(truncated[0..body.len]);
        // A name-list announcing more than `max_wire_string_len`.
        var too_big: [1024]u8 = undefined;
        @memcpy(too_big[0..body.len], body);
        std.mem.writeInt(u32, too_big[16..][0..4], messages.max_wire_string_len + 1, .big);
        self.push(too_big[0..body.len]);
        // Cut short inside the first name-list, and cut short in the cookie.
        self.push(body[0..30]);
        self.push(body[0..8]);
        // The body the target used to replay: cookie, eleven empty lists,
        // false, four reserved octets. Kept, rather than merely replaced.
        self.push(&(@as([16]u8, @splat(0)) ++ @as([44]u8, @splat(0)) ++ @as([5]u8, @splat(0))));
        self.push("");
        return self.entries[0..self.n];
    }
};

/// Byte offset of name-list `n` (0-based) in a KEXINIT body: the 16-octet
/// cookie, then `n` length-prefixed lists.
fn nthListOffset(body: []const u8, n: usize) usize {
    var at: usize = 16;
    var i: usize = 0;
    while (i < n) : (i += 1) {
        at += 4 + std.mem.readInt(u32, body[at..][0..4], .big);
    }
    return at;
}

test "fuzz: KexInit.decode never panics on arbitrary bytes" {
    var corpus: KexInitCorpus = .{};
    try std.testing.fuzz({}, fuzzKexInitDecode, .{ .corpus = corpus.build() });
}

fn fuzzKexInitDecode(_: void, smith: *std.testing.Smith) !void {
    // The first draw is taken here, byte-first; the harness reads it back.
    var first: [2048]u8 = undefined;
    const n = smith.slice(&first);
    var src: fuzz_test.Primed(std.testing.Smith) = .{ .inner = smith, .first = first[0..n] };
    return kexInitHarness(@TypeOf(src), &src, std.testing.allocator);
}

const fuzz_test = @import("fuzz_test.zig");
const KexInitLabel = enum { rejected, decoded, named };
const kexinit_reach = fuzz_test.Reach(KexInitLabel);

/// The harness body, generic over its source (`testing.fuzz` hands it a
/// `Smith`, testkit's driver a corpus-replaying PRNG).
fn kexInitHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var wire: [2048]u8 = undefined;
    const n: usize = src.slice(&wire);
    var r: std.Io.Reader = .fixed(wire[0..n]);
    var got = KexInit.decode(gpa, &r) catch {
        kexinit_reach.mark(.rejected);
        return;
    };
    defer got.deinit(gpa);
    // Eleven empty name-lists decode too; `named` is a real algorithm list.
    if (got.kex_algorithms.len > 0) kexinit_reach.mark(.named) else kexinit_reach.mark(.decoded);
}

fn driveKexInit(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: KexInitCorpus = .{};
    return fuzz_test.corpusDrive(S, src, gpa, corpus.build(), kexInitHarness);
}

test "fuzz driver: SSH_FUZZ (ssh-kexinit)" {
    try fuzz_test.fuzz_driver.run(driveKexInit, .{ .prefix = "SSH_FUZZ", .name = "ssh-kexinit" });
}

test "fuzz harness: 500 KexInit seeds in every test run, and they get everywhere" {
    try fuzz_test.reachSeeds(kexinit_reach, "ssh-kexinit", driveKexInit, 500);
}

test "corpus: every KEXINIT seed reaches the decoder, and the counts are pinned" {
    // ⛔ `accepted` is not the reach number here: eleven EMPTY name-lists are a
    // structurally legal KEXINIT, so the one body the collapsed target ever
    // replayed decoded successfully and a "did it accept?" guard would have
    // scored it 1 of 1. `names` — the algorithm names actually recovered — is
    // what only a real encoding can produce.
    var corpus: KexInitCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var names: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var wire: [2048]u8 = undefined;
        const n: usize = smith.slice(&wire);
        if (n != 0) nonempty += 1;
        var r: std.Io.Reader = .fixed(wire[0..n]);
        var got = KexInit.decode(std.testing.allocator, &r) catch continue;
        defer got.deinit(std.testing.allocator);
        accepted += 1;
        names += got.kex_algorithms.len + got.server_host_key_algorithms.len +
            got.encryption_algorithms_client_to_server.len +
            got.mac_algorithms_client_to_server.len +
            got.compression_algorithms_client_to_server.len +
            got.languages_client_to_server.len;
    }
    try std.testing.expectEqual(entries.len - 1, nonempty);
    try std.testing.expectEqual(@as(usize, 3), accepted);
    try std.testing.expectEqual(@as(usize, 14), names);
}

test "negotiation picks first client algorithm the server also lists" {
    const client = [_][]const u8{ "a", "b", "c" };
    const server = [_][]const u8{ "x", "c", "b" };
    try std.testing.expectEqualStrings("b", pickFirst(&client, &server).?);
    const none_server = [_][]const u8{"z"};
    try std.testing.expect(pickFirst(&client, &none_server) == null);
}

test "packet codec round-trip: none" {
    const t = std.testing;
    var out: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    var wc: CipherState = .plaintext;
    const payload = "hello ssh binary packet protocol";
    try writePacket(&w, &wc, .os, payload);

    var r: std.Io.Reader = .fixed(w.buffered());
    var rc: CipherState = .plaintext;
    var rbuf: [512]u8 = undefined;
    const pkt = try readPacket(&r, &rc, &rbuf);
    try t.expectEqualStrings(payload, pkt.payload);
    // §6: block-aligned, padding >= 4.
    try t.expect(pkt.padding_length >= 4);
    try t.expectEqual(@as(usize, 0), (4 + pkt.packet_length) % 8);
}

// ── fuzz: readPacket (unencrypted) off the wire, never panics ──────────────
//
// `readPacket` under `CipherState.none` is what the binary packet protocol
// looks like before KEXINIT/kex has negotiated any cipher — i.e. every
// packet up to and including the peer's own KEXINIT is read through this
// exact branch, from an unauthenticated, potentially hostile peer. Build a
// plausible 4-byte-length-prefixed frame (so the fuzzer reaches the
// padding-length and payload-slicing arithmetic instead of bouncing off
// `PacketTooLarge` on every call), while still occasionally corrupting the
// length field to hit the mismatched-length/truncated-body paths.

/// ⛔ The old harness's first draw was `valueRangeAtMost(u32, 0, 250)` for the
/// body length — the range minimum, i.e. **0** — so the frame it built was the
/// four octets `00 00 00 00` and nothing else, on every round it ever ran. The
/// `boolWeighted(1, 4)` "attacker lies about the length" branch was false at
/// the minimum and never executed once, so the padding-length and
/// payload-slicing arithmetic the comment above is about was never reached.
///
/// ⭐ The frame is now drawn whole and the positive seeds come out of
/// `writePacket`, the module's own framer: a valid binary packet is a length,
/// a padding length and a block-aligned body, and arbitrary bytes are not one.
const PacketCorpus = struct {
    store: [4096]u8 = undefined,
    used: usize = 0,
    entries: [8][]const u8 = undefined,
    n: usize = 0,

    fn push(self: *PacketCorpus, frame: []const u8) void {
        const sd = testkit.fuzz.seedInto(self.store[self.used..], frame);
        self.entries[self.n] = self.store[self.used..][0..sd.len];
        self.used += sd.len;
        self.n += 1;
    }

    fn framed(out: []u8, payload: []const u8) []const u8 {
        var w: std.Io.Writer = .fixed(out);
        var cipher: CipherState = .plaintext;
        writePacket(&w, &cipher, .os, payload) catch unreachable;
        return w.buffered();
    }

    fn build(self: *PacketCorpus) []const []const u8 {
        var scratch: [512]u8 = undefined;
        const one = framed(&scratch, "hello ssh binary packet protocol");
        self.push(one);
        var scratch2: [512]u8 = undefined;
        self.push(framed(&scratch2, "")); // a zero-length payload: all padding
        var scratch3: [512]u8 = undefined;
        self.push(framed(&scratch3, &(@as([200]u8, @splat(0x41))))); // the widest that fits
        // A valid frame whose declared packet_length is one too large: the
        // body then runs out mid-payload.
        var lying: [512]u8 = undefined;
        @memcpy(lying[0..one.len], one);
        std.mem.writeInt(u32, lying[0..4], std.mem.readInt(u32, one[0..4], .big) + 1, .big);
        self.push(lying[0..one.len]);
        // A padding length larger than the packet: the slicing arithmetic's
        // own bound.
        var bad_pad: [512]u8 = undefined;
        @memcpy(bad_pad[0..one.len], one);
        bad_pad[4] = 0xff;
        self.push(bad_pad[0..one.len]);
        // 4 GiB announced — over the frame cap.
        self.push(&[_]u8{ 0xff, 0xff, 0xff, 0xff, 0x04 });
        // The four octets the target used to replay, and the empty input.
        self.push(&[_]u8{ 0, 0, 0, 0 });
        self.push("");
        return self.entries[0..self.n];
    }
};

test "fuzz: readPacket (cipher .none) never panics on arbitrary bytes" {
    var corpus: PacketCorpus = .{};
    try std.testing.fuzz({}, fuzzReadPacketNone, .{ .corpus = corpus.build() });
}

fn fuzzReadPacketNone(_: void, smith: *std.testing.Smith) !void {
    // The first draw is taken here, byte-first; the harness reads it back.
    var first: [300]u8 = undefined;
    const n = smith.slice(&first);
    var src: fuzz_test.Primed(std.testing.Smith) = .{ .inner = smith, .first = first[0..n] };
    return readPacketHarness(@TypeOf(src), &src, std.testing.allocator);
}

const ReadPacketLabel = enum { rejected, parsed, payload };
const readpacket_reach = fuzz_test.Reach(ReadPacketLabel);

fn readPacketHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var wire: [300]u8 = undefined;
    const n: usize = src.slice(&wire);
    var r: std.Io.Reader = .fixed(wire[0..n]);
    var cipher: CipherState = .plaintext;
    var buf: [256]u8 = undefined;
    const pkt = readPacket(&r, &cipher, &buf) catch {
        readpacket_reach.mark(.rejected);
        return;
    };
    if (pkt.payload.len > 0) readpacket_reach.mark(.payload) else readpacket_reach.mark(.parsed);
}

fn driveReadPacket(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var corpus: PacketCorpus = .{};
    return fuzz_test.corpusDrive(S, src, gpa, corpus.build(), readPacketHarness);
}

test "fuzz driver: SSH_FUZZ (ssh-readpacket)" {
    try fuzz_test.fuzz_driver.run(driveReadPacket, .{ .prefix = "SSH_FUZZ", .name = "ssh-readpacket" });
}

test "fuzz harness: 500 readPacket seeds in every test run, and they get everywhere" {
    try fuzz_test.reachSeeds(readpacket_reach, "ssh-readpacket", driveReadPacket, 500);
}

test "corpus: every readPacket seed reaches the framer, and the counts are pinned" {
    // `payload_octets` is the second number: a packet with a zero-length
    // payload is a legal frame, so counting accepts alone would not notice a
    // corpus in which no payload octet ever came back out.
    var corpus: PacketCorpus = .{};
    const entries = corpus.build();
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var payload_octets: usize = 0;
    for (entries) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var wire: [300]u8 = undefined;
        const n: usize = smith.slice(&wire);
        if (n != 0) nonempty += 1;
        var r: std.Io.Reader = .fixed(wire[0..n]);
        var cipher: CipherState = .plaintext;
        var buf: [256]u8 = undefined;
        const pkt = readPacket(&r, &cipher, &buf) catch continue;
        accepted += 1;
        payload_octets += pkt.payload.len;
    }
    try std.testing.expectEqual(entries.len - 1, nonempty);
    try std.testing.expectEqual(@as(usize, 3), accepted);
    try std.testing.expectEqual(@as(usize, 232), payload_octets);
}

test "packet codec round-trip: chacha20-poly1305@openssh (fixed keys)" {
    const t = std.testing;
    var km: [32]u8 = undefined;
    var kh: [32]u8 = undefined;
    for (&km, 0..) |*b, i| b.* = @intCast(i);
    for (&kh, 0..) |*b, i| b.* = @intCast(i + 100);

    var wc: CipherState = .{ .chacha20_poly1305 = .{ .key_main = km, .key_header = kh, .sequence_number = 7 } };
    var rc: CipherState = .{ .chacha20_poly1305 = .{ .key_main = km, .key_header = kh, .sequence_number = 7 } };

    var out: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    const payload = "chacha20-poly1305 packet";
    try writePacket(&w, &wc, .os, payload);
    const wire = w.buffered();
    // The 4-byte length field must be encrypted (not the plaintext length).
    try t.expect(std.mem.readInt(u32, wire[0..4], .big) != @as(u32, payload.len + 1));

    var r: std.Io.Reader = .fixed(wire);
    var rbuf: [512]u8 = undefined;
    const pkt = try readPacket(&r, &rc, &rbuf);
    try t.expectEqualStrings(payload, pkt.payload);
    try t.expectEqual(@as(u32, 8), wc.chacha20_poly1305.sequence_number);
    try t.expectEqual(@as(u32, 8), rc.chacha20_poly1305.sequence_number);
}

test "chacha20-poly1305@openssh detects tampering" {
    const t = std.testing;
    const km = @as([32]u8, @splat(3));
    const kh = @as([32]u8, @splat(9));
    var wc: CipherState = .{ .chacha20_poly1305 = .{ .key_main = km, .key_header = kh, .sequence_number = 0 } };
    var out: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try writePacket(&w, &wc, .os, "authenticated");
    const wire = w.buffered();
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..wire.len], wire);
    tampered[10] ^= 0x01; // flip a ciphertext byte

    var rc: CipherState = .{ .chacha20_poly1305 = .{ .key_main = km, .key_header = kh, .sequence_number = 0 } };
    var r: std.Io.Reader = .fixed(tampered[0..wire.len]);
    var rbuf: [256]u8 = undefined;
    try t.expectError(error.MacVerificationFailed, readPacket(&r, &rc, &rbuf));
}

/// Every AES-CTR + HMAC combination `buildCipher` can install.
const ctr_combos = blk: {
    var out: [12]AesCtrHmacState = undefined;
    var i: usize = 0;
    for ([_]@FieldType(AesCtrHmacState, "key_bits"){ .aes128, .aes192, .aes256 }) |kb| {
        for ([_]MacAlgorithm{ .hmac_sha2_256, .hmac_sha2_512 }) |m| {
            for ([_]bool{ false, true }) |etm| {
                out[i] = .{
                    .enc_key = @as([32]u8, @splat(5)),
                    .key_bits = kb,
                    .enc_iv = @as([16]u8, @splat(1)),
                    .mac_key = @as([64]u8, @splat(7)),
                    .mac = m,
                    .etm = etm,
                    .sequence_number = 3,
                };
                i += 1;
            }
        }
    }
    break :blk out;
};

test "packet codec round-trip: aes128/192/256-ctr × hmac-sha2-256/512 × EtM or not (multi-packet)" {
    const t = std.testing;
    for (ctr_combos) |combo| {
        var wc: CipherState = .{ .aes_ctr_hmac = combo };
        var rc: CipherState = .{ .aes_ctr_hmac = combo };
        var out: [1024]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        // Two packets exercise the running CTR counter across packet boundaries.
        try writePacket(&w, &wc, .os, "first aes packet payload");
        const first_len = w.end;
        try writePacket(&w, &wc, .os, "second aes packet, different length!!");
        const wire = w.buffered();
        // EtM sends the length in clear and block-aligns what follows it;
        // encrypt-and-MAC encrypts the length and aligns the whole packet.
        const len_field = std.mem.readInt(u32, wire[0..4], .big);
        const mlen = combo.mac.len();
        if (combo.etm) {
            try t.expectEqual(@as(usize, 4 + len_field + mlen), first_len);
            try t.expectEqual(@as(u32, 0), len_field % 16);
        } else {
            try t.expect(4 + @as(usize, len_field) + mlen != first_len);
            try t.expectEqual(@as(usize, 0), (first_len - mlen) % 16);
        }

        var r: std.Io.Reader = .fixed(wire);
        var rbuf: [512]u8 = undefined;
        const p1 = try readPacket(&r, &rc, &rbuf);
        try t.expectEqualStrings("first aes packet payload", p1.payload);
        try t.expectEqual(mlen, p1.mac.len);
        var rbuf2: [512]u8 = undefined;
        const p2 = try readPacket(&r, &rc, &rbuf2);
        try t.expectEqualStrings("second aes packet, different length!!", p2.payload);
        try t.expectEqual(wc.aes_ctr_hmac.enc_iv, rc.aes_ctr_hmac.enc_iv);
        try t.expectEqual(@as(u32, 5), rc.aes_ctr_hmac.sequence_number);
    }
}

test "aes-ctr + hmac REJECT: a flipped MAC, ciphertext or length octet fails, in every combination" {
    const t = std.testing;
    for (ctr_combos) |combo| {
        var wc: CipherState = .{ .aes_ctr_hmac = combo };
        var out: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try writePacket(&w, &wc, .os, "aes integrity");
        const wire = w.buffered();
        // Last octet (MAC), a payload octet (ciphertext), and the first
        // octet (the length: clear under EtM, encrypted otherwise).
        for ([_]usize{ wire.len - 1, 9, 0 }) |at| {
            var tampered: [256]u8 = undefined;
            @memcpy(tampered[0..wire.len], wire);
            tampered[at] ^= 0x80;
            var rc: CipherState = .{ .aes_ctr_hmac = combo };
            var r: std.Io.Reader = .fixed(tampered[0..wire.len]);
            var rbuf: [256]u8 = undefined;
            if (readPacket(&r, &rc, &rbuf)) |_| {
                return error.TestUnexpectedResult;
            } else |e| switch (e) {
                // A flipped length is refused by framing or runs out of input.
                error.MacVerificationFailed, error.ProtocolError, error.PacketTooLarge, error.EndOfStream => {},
                else => return e,
            }
            // The reader's state is untouched by a refused packet.
            try t.expectEqual(combo.enc_iv, rc.aes_ctr_hmac.enc_iv);
            try t.expectEqual(combo.sequence_number, rc.aes_ctr_hmac.sequence_number);
        }
    }
}

test "buildCipherInto: the negotiated MAC name selects the HMAC and the EtM framing" {
    const t = std.testing;
    var kr: KexResult = .{};
    kr.hash_len = 32;
    const sid = @as([32]u8, @splat(0x11));
    for ([_][]const u8{ "aes128-ctr", "aes192-ctr", "aes256-ctr" }) |cipher| {
        for (mac_algorithms) |mac| {
            var cs: CipherState = undefined;
            try buildCipherInto(&cs, cipher, mac, .c2s, &kr, &sid, 0);
            const m = MacAlgorithm.fromName(mac).?;
            try t.expectEqual(m[0], cs.aes_ctr_hmac.mac);
            try t.expectEqual(m[1], cs.aes_ctr_hmac.etm);
            // RFC 6668: the HMAC key is as long as its output; the rest stays zero.
            try t.expect(std.mem.allEqual(u8, cs.aes_ctr_hmac.mac_key[m[0].len()..], 0));
        }
        var cs: CipherState = undefined;
        try t.expectError(error.UnsupportedAlgorithm, buildCipherInto(&cs, cipher, null, .c2s, &kr, &sid, 0));
        try t.expectError(error.UnsupportedAlgorithm, buildCipherInto(&cs, cipher, "hmac-md5", .c2s, &kr, &sid, 0));
    }
}

test "RFC 3526 primes: exact bit lengths + canonical RFC bytes" {
    const t = std.testing;
    // group14 = exactly 2048 bits (256 bytes); group16 = exactly 4096 bits
    // (512 bytes). Top bit set (no shorter) + full byte length (no longer).
    try t.expectEqual(@as(usize, 256), group14_prime.len);
    try t.expectEqual(@as(usize, 512), group16_prime.len);
    try t.expect(group14_prime[0] & 0x80 != 0);
    try t.expect(group16_prime[0] & 0x80 != 0);
    // RFC 3526 §3/§5: both primes' top 64 bits and bottom 64 bits are all 1s.
    try t.expectEqualSlices(u8, &@as([8]u8, @splat(0xFF)), group14_prime[0..8]);
    try t.expectEqualSlices(u8, &@as([8]u8, @splat(0xFF)), group14_prime[248..256]);
    try t.expectEqualSlices(u8, &@as([8]u8, @splat(0xFF)), group16_prime[0..8]);
    try t.expectEqualSlices(u8, &@as([8]u8, @splat(0xFF)), group16_prime[504..512]);
    // The RFC 3526 second 64-bit word is C90FDAA2 2168C234 for every group.
    const w2 = [_]u8{ 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34 };
    try t.expectEqualSlices(u8, &w2, group14_prime[8..16]);
    try t.expectEqualSlices(u8, &w2, group16_prime[8..16]);
}

test "DhGroup.rejectsDegeneratePeerValue: RFC 4253 §8 upper bound (F1 regression)" {
    const t = std.testing;
    inline for (.{ "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512" }) |name| {
        const group = DhGroup.forName(name).?;
        // Degenerate: v == p forces K = 0; v == p-1 forces K in {1, p-1}.
        // Both MUST now be rejected — this is exactly the audit's F1 gap
        // ("comment promises 1 < v < p-1 but only the lower bound was
        // enforced").
        try t.expect(group.rejectsDegeneratePeerValue(group.prime));
        try t.expect(group.rejectsDegeneratePeerValue(group.prime_minus_1));
        // Oversized (longer than p) is still rejected (pre-existing check,
        // must not have regressed).
        var oversized: [group16_prime.len + 1]u8 = undefined;
        @memset(&oversized, 0xAB);
        try t.expect(group.rejectsDegeneratePeerValue(oversized[0 .. group.prime.len + 1]));
        // The classic 0/1 lower-bound rejects, unchanged.
        try t.expect(group.rejectsDegeneratePeerValue(&.{}));
        try t.expect(group.rejectsDegeneratePeerValue(&.{0}));
        try t.expect(group.rejectsDegeneratePeerValue(&.{1}));
        // A genuine, well-inside-the-range value (p-2) must still be
        // ACCEPTED — the fix must not have overreached into rejecting
        // legitimate peer values.
        var p_minus_2_buf: [group16_prime.len]u8 = undefined;
        const pm1_len = group.prime_minus_1.len;
        @memcpy(p_minus_2_buf[0..pm1_len], group.prime_minus_1);
        p_minus_2_buf[pm1_len - 1] -= 1;
        try t.expect(!group.rejectsDegeneratePeerValue(p_minus_2_buf[0..pm1_len]));
        // And a small, unambiguously-legitimate value (g = 2) is accepted.
        try t.expect(!group.rejectsDegeneratePeerValue(&.{2}));
    }
}

/// A `HostKeyPolicy` never actually reached by the KEX-level replay tests
/// below (the degenerate-`f` check fails before host-key verification is
/// ever consulted) — present only to satisfy `dhGroupKex`'s signature.
const unreachable_policy: HostKeyPolicy = .{ .verifier = .{ .verifyFn = struct {
    fn f(_: *anyopaque, _: HostKeyInfo) HostKeyVerdict {
        unreachable;
    }
}.f } };

/// Builds a raw (unencrypted, `.none` cipher) `SSH_MSG_KEXDH_REPLY` packet
/// carrying `f_mag` as the peer's DH public value, written into `out`.
/// `K_S`/`sig` are throwaway bytes — `dhGroupKex` must reject `f_mag`
/// before it ever parses them as a real host key or signature.
fn fakeKexdhReply(f_mag: []const u8, out: []u8) ![]const u8 {
    var payload_buf: [group16_prime.len + 64]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&pw, "not-a-real-host-key-blob");
    try messages.writeMpint(&pw, f_mag);
    try messages.writeString(&pw, "not-a-real-signature");

    var none: CipherState = .plaintext;
    var w: std.Io.Writer = .fixed(out);
    try writePacket(&w, &none, .os, pw.buffered());
    return w.buffered();
}

/// Builds a raw (unencrypted, `.none` cipher) `SSH_MSG_KEXDH_REPLY` packet
/// carrying `q_s` as the peer's curve25519 public value, written into `out`.
/// `K_S`/`sig` are throwaway bytes — `curve25519Kex` must reject a
/// degenerate `q_s` before it ever parses them as a real host key or
/// signature (mirrors `fakeKexdhReply` for the classic-DH KEX above).
fn fakeKexEcdhReply(q_s: []const u8, out: []u8) ![]const u8 {
    var payload_buf: [256]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&pw, "not-a-real-host-key-blob");
    try messages.writeString(&pw, q_s);
    try messages.writeString(&pw, "not-a-real-signature");

    var none: CipherState = .plaintext;
    var w: std.Io.Writer = .fixed(out);
    try writePacket(&w, &none, .os, pw.buffered());
    return w.buffered();
}

test "curve25519Kex (client): rejects a KEX_ECDH_REPLY carrying the identity point as Q_S" {
    // RFC 7748's own recommendation, echoed by `std.crypto.dh.X25519`'s
    // `scalarmult`: a low-order/identity peer value forces a known (often
    // all-zero) shared secret regardless of this side's private scalar —
    // exactly the class of degenerate input this audit's mandate calls out
    // by name. `curve25519Kex` never adds its own check on top of std's; this
    // proves std's rejection is actually reached and actually propagated as
    // `error.KexFailed`, not silently producing a shared secret an attacker
    // predicted in advance.
    const q_s_identity = @as([32]u8, @splat(0));
    var reply_buf: [1024]u8 = undefined;
    const reply = try fakeKexEcdhReply(&q_s_identity, &reply_buf);

    var r: std.Io.Reader = .fixed(reply);
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};

    try std.testing.expectError(
        error.KexFailed,
        curve25519Kex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
    );
}

/// An `Io` whose secure random source is a constant: what this module draws
/// from it is then recognisable on the wire.
fn constantEntropyIo(vt: *std.Io.VTable) std.Io {
    vt.* = std.Io.failing.vtable.*;
    vt.randomSecure = struct {
        fn f(_: ?*anyopaque, buf: []u8) std.Io.RandomSecureError!void {
            @memset(buf, 0x5a);
        }
    }.f;
    return .{ .userdata = null, .vtable = vt };
}

test "Entropy.io: the KEXINIT cookie, the padding and the ephemeral key come from the Io" {
    // simio pilot finding: these were drawn from getrandom(2) behind
    // `std.Io`'s back, so a deterministic `Io` could not replay a session.
    var vt: std.Io.VTable = undefined;
    const entropy: Entropy = .{ .io = constantEntropyIo(&vt) };

    // KEXINIT: our version line, then the packet; the peer then goes away.
    var r: std.Io.Reader = .fixed("SSH-2.0-peer\r\n");
    var out: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    var tr = Transport.init(&r, &w);
    tr.entropy = entropy;
    if (tr.clientHandshake(std.testing.allocator, unreachable_policy)) |_| return error.TestUnexpectedResult else |_| {}
    const written = w.buffered();
    const pkt = written[std.mem.find(u8, written, "\r\n").? + 2 ..];
    const pkt_len = std.mem.readInt(u32, pkt[0..4], .big);
    const padlen = pkt[4];
    const payload = pkt[5 .. 4 + pkt_len - padlen];
    try std.testing.expectEqual(@backingInt(messages.MessageType.SSH_MSG_KEXINIT), payload[0]);
    try std.testing.expectEqualSlices(u8, &@as([16]u8, @splat(0x5a)), payload[1..17]);
    for (pkt[4 + pkt_len - padlen .. 4 + pkt_len]) |b| try std.testing.expectEqual(@as(u8, 0x5a), b);

    // ECDH_INIT carries the public half of a key seeded from the same source.
    var empty: std.Io.Reader = .fixed("");
    w = .fixed(&out);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    if (curve25519Kex(&kr, &empty, &w, .single(&none), entropy, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519")) |_|
        return error.TestUnexpectedResult
    else |_| {}
    const kp = X25519.KeyPair.generateDeterministic(@splat(0x5a));
    try std.testing.expect(std.mem.find(u8, w.buffered(), &kp.public_key) != null);
}

/// A policy that refuses everything, and records what it was shown so the
/// test below can assert the seam handed it the host it was dialling.
const RecordingReject = struct {
    seen_host: []const u8 = "",
    seen_port: u16 = 0,
    seen_key_type: []const u8 = "",
    /// `HostKeyInfo` slices are borrowed for the call only (`key_type` points
    /// into the KEX body's packet buffer, which the dead-stack burn zeroes on
    /// return) — kept by copy, as its doc comment tells every verifier to.
    key_type_buf: [64]u8 = undefined,
    calls: usize = 0,
    reason: HostKeyRejection = .key_mismatch,

    fn verify(ctx: *anyopaque, key: HostKeyInfo) HostKeyVerdict {
        const self: *RecordingReject = @ptrCast(@alignCast(ctx));
        self.calls += 1;
        self.seen_host = key.host;
        self.seen_port = key.port;
        const n = @min(key.key_type.len, self.key_type_buf.len);
        @memcpy(self.key_type_buf[0..n], key.key_type[0..n]);
        self.seen_key_type = self.key_type_buf[0..n];
        return .{ .reject = self.reason };
    }

    fn policy(self: *RecordingReject, host: []const u8, port: u16, failure: ?*HostKeyFailure) HostKeyPolicy {
        return .{
            .verifier = .{ .ctx = self, .verifyFn = verify },
            .host = host,
            .port = port,
            .failure = failure,
        };
    }
};

/// Build a KEXDH_REPLY whose `K_S` names `key_type` and whose signature blob
/// names `sig_algo`. Both are well-formed on the wire and neither is
/// verifiable, which is the point: the tests below drive the host-key gate
/// and must never reach `verifySignature` for real.
fn fakeUnverifiableReply(
    key_type: []const u8,
    sig_algo: []const u8,
    k_s_buf: []u8,
    reply_buf: []u8,
) ![]const u8 {
    var ksw: std.Io.Writer = .fixed(k_s_buf);
    try messages.writeString(&ksw, key_type);
    try messages.writeString(&ksw, "blob");
    const k_s = ksw.buffered();

    var sig_buf: [128]u8 = undefined;
    var sw: std.Io.Writer = .fixed(&sig_buf);
    try messages.writeString(&sw, sig_algo);
    try messages.writeString(&sw, "not-a-real-signature");

    // A non-degenerate Q_S so the earlier identity check does not short-
    // circuit before the host-key gate is even reached.
    const q_s = X25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x5c))).public_key;

    var payload_buf: [512]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&pw, k_s);
    try messages.writeString(&pw, &q_s);
    try messages.writeString(&pw, sw.buffered());
    var none_w: CipherState = .plaintext;
    var w0: std.Io.Writer = .fixed(reply_buf);
    try writePacket(&w0, &none_w, .os, pw.buffered());
    return w0.buffered();
}

/// `curve25519Kex` over one canned reply, with `policy` and one bit of
/// scratch per call — every host-key test below is this plus assertions.
fn kexWith(key_type: []const u8, sig_algo: []const u8, negotiated: []const u8, policy: HostKeyPolicy) !void {
    var k_s_buf: [64]u8 = undefined;
    var reply_buf: [16384]u8 = undefined;
    const reply = try fakeUnverifiableReply(key_type, sig_algo, &k_s_buf, &reply_buf);
    var r: std.Io.Reader = .fixed(reply);
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    defer kr.zeroize();
    try curve25519Kex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", policy, negotiated);
}

/// The reply/negotiation pair used by the rejection tests. Both name an
/// algorithm `keyBlobTypeFor` does not know, so a mutation that skipped the
/// caller's verdict altogether would fail with `error.UnsupportedAlgorithm`
/// — a different, loudly wrong error — instead of coincidentally
/// reproducing the `error.HostKeyVerificationFailed` the gate itself
/// produces.
const unknown_algo = "not-a-supported-algorithm";

test "curve25519Kex (client): a caller `HostKeyVerifier` that rejects actually aborts the handshake" {
    // The caller's host-key TRUST decision (known_hosts pinning / TOFU).
    // Reading the source, this looks obviously right, which is exactly why
    // it had no test for so long: nothing here has ever needed the callback
    // to say no. A regression that ignored the verdict would silently turn
    // host-key pinning into decoration — this module would still "work"
    // against any host, including a MITM's.
    var recorder: RecordingReject = .{};
    try std.testing.expectError(
        error.HostKeyVerificationFailed,
        kexWith(unknown_algo, unknown_algo, unknown_algo, recorder.policy("h", 22, null)),
    );
    try std.testing.expectEqual(@as(usize, 1), recorder.calls);
}

test "the host-key seam hands the verifier the host and port it is verifying" {
    // Deficiency #3 of the old seam: the verifier got the key type and the
    // blob and nothing else — but host+port ARE the lookup key of every
    // known_hosts database, so a caller had to smuggle them in through a
    // global. Asserted through the real KEX entry point, not through
    // `gateHostKey` directly, because the plumbing between the two is what
    // used not to exist.
    const t = std.testing;
    var recorder: RecordingReject = .{};
    try t.expectError(
        error.HostKeyVerificationFailed,
        kexWith(unknown_algo, unknown_algo, unknown_algo, recorder.policy("router.example.net", 2222, null)),
    );
    try t.expectEqualStrings("router.example.net", recorder.seen_host);
    try t.expectEqual(@as(u16, 2222), recorder.seen_port);
    // And the key type, parsed out of `K_S` by the seam rather than by the
    // caller — the second field of a known_hosts line.
    try t.expectEqualStrings(unknown_algo, recorder.seen_key_type);
}

test "the host-key seam carries the caller's OWN rejection reason back out" {
    // Deficiency #2: `bool` collapsed unknown-host / mismatch / revoked /
    // declined into one `error.HostKeyVerificationFailed`. Each reason must
    // now arrive verbatim at the caller of the handshake — the callee
    // knowing it is not enough, since it is `gateHostKey` that turns the
    // verdict into an error.
    const t = std.testing;
    for ([_]HostKeyRejection{ .unknown_host, .key_mismatch, .revoked, .declined, .other }) |reason| {
        var recorder: RecordingReject = .{ .reason = reason };
        var failure: HostKeyFailure = .bad_signature; // a wrong value to overwrite
        try t.expectError(
            error.HostKeyVerificationFailed,
            kexWith(unknown_algo, unknown_algo, unknown_algo, recorder.policy("h", 22, &failure)),
        );
        try t.expectEqual(HostKeyFailure{ .policy = reason }, failure);
    }
}

/// A policy that trusts everything — file-scope so the tests below can share
/// it. NOT exported: "accept anything" is precisely the answer this seam
/// exists to stop a caller from reaching for by accident.
const accept_all: HostKeyVerifier = .{ .verifyFn = struct {
    fn f(_: *anyopaque, _: HostKeyInfo) HostKeyVerdict {
        return .accept;
    }
}.f };

test "the host-key seam tells the caller's refusal apart from this module's own" {
    // The other half of deficiency #2, and the one that lets a caller drop
    // its "did my verifier even run?" bookkeeping: a key the CALLER accepted
    // and this module then refused must not look like a policy rejection.
    const t = std.testing;

    // The blob's type does not match what KEXINIT negotiated (RFC 8332
    // §3.1) — a server signing with something other than what it agreed to.
    {
        var failure: HostKeyFailure = .{ .policy = .revoked }; // wrong value to overwrite
        try t.expectError(
            error.HostKeyVerificationFailed,
            kexWith("ssh-rsa", "ssh-ed25519", "ssh-ed25519", .{ .verifier = accept_all, .failure = &failure }),
        );
        try t.expectEqual(HostKeyFailure.algorithm_mismatch, failure);
    }
    // Type and negotiation agree, but the signature blob names a third
    // algorithm — still an agreement failure, still ours and not the
    // caller's.
    {
        var failure: HostKeyFailure = .{ .policy = .revoked };
        try t.expectError(
            error.HostKeyVerificationFailed,
            kexWith("ssh-ed25519", "rsa-sha2-256", "ssh-ed25519", .{ .verifier = accept_all, .failure = &failure }),
        );
        try t.expectEqual(HostKeyFailure.algorithm_mismatch, failure);
    }
    // Everything agrees; the signature itself is what does not verify.
    {
        var failure: HostKeyFailure = .{ .policy = .revoked };
        try t.expectError(
            error.HostKeyVerificationFailed,
            kexWith("ssh-ed25519", "ssh-ed25519", "ssh-ed25519", .{ .verifier = accept_all, .failure = &failure }),
        );
        try t.expectEqual(HostKeyFailure.bad_signature, failure);
    }
    // And an algorithm this module cannot verify at all is its own answer,
    // not a silent `bad_signature`.
    {
        var failure: HostKeyFailure = .{ .policy = .revoked };
        try t.expectError(
            error.UnsupportedAlgorithm,
            kexWith(unknown_algo, unknown_algo, unknown_algo, .{ .verifier = accept_all, .failure = &failure }),
        );
        try t.expectEqual(HostKeyFailure.unsupported_algorithm, failure);
    }
}

test "two policies over two contexts give two different answers, no global in sight" {
    // Deficiency #1: with a bare fn pointer this test cannot be written at
    // all — both connections would consult the same file-scope state. Two
    // verifiers built over two different contexts must answer the same key
    // differently, and the two answers must reach the caller differently.
    const t = std.testing;
    const Pinned = struct {
        want: []const u8,
        fn f(ctx: *anyopaque, key: HostKeyInfo) HostKeyVerdict {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return if (std.mem.eql(u8, self.want, key.key_type)) .accept else .{ .reject = .key_mismatch };
        }
    };
    var pins_ed25519: Pinned = .{ .want = "ssh-ed25519" };
    var pins_the_offered_one: Pinned = .{ .want = unknown_algo };

    // `pins_ed25519` refuses: the offered type is not the one it pinned.
    var failure_a: HostKeyFailure = .bad_signature;
    try t.expectError(error.HostKeyVerificationFailed, kexWith(unknown_algo, unknown_algo, unknown_algo, .{
        .verifier = .{ .ctx = &pins_ed25519, .verifyFn = Pinned.f },
        .failure = &failure_a,
    }));
    try t.expectEqual(HostKeyFailure{ .policy = .key_mismatch }, failure_a);

    // `pins_the_offered_one` accepts the very same key, so the handshake
    // gets past the gate and fails at an algorithm this module cannot
    // verify — a DIFFERENT error, which is what proves the two contexts
    // really diverged rather than both refusing for the same reason.
    var failure_b: HostKeyFailure = .bad_signature;
    try t.expectError(error.UnsupportedAlgorithm, kexWith(unknown_algo, unknown_algo, unknown_algo, .{
        .verifier = .{ .ctx = &pins_the_offered_one, .verifyFn = Pinned.f },
        .failure = &failure_b,
    }));
    try t.expectEqual(HostKeyFailure.unsupported_algorithm, failure_b);
}

test "dhGroupKex (client): rejects a KEXDH_REPLY carrying f == p or f == p-1" {
    const kex_name = "diffie-hellman-group14-sha256";
    const group = DhGroup.forName(kex_name).?;

    for ([_][]const u8{ group.prime, group.prime_minus_1 }) |degenerate_f| {
        var reply_buf: [1024]u8 = undefined;
        const reply = try fakeKexdhReply(degenerate_f, &reply_buf);

        var r: std.Io.Reader = .fixed(reply);
        var out_scratch: [8192]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_scratch);
        var none: CipherState = .plaintext;
        var kr: KexResult = .{};

        try std.testing.expectError(
            error.KexFailed,
            dhGroupKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, kex_name, "ssh-ed25519"),
        );
    }
}

test "packet codec round-trip: aes256-gcm@openssh (counter increments per packet)" {
    const t = std.testing;
    const key = @as([32]u8, @splat(0x11));
    const fixed_iv = [_]u8{ 0x22, 0x33, 0x44, 0x55 };
    var wc: CipherState = .{ .aes_gcm = .{ .ctx = .{ .aes256 = Aes256Gcm.init(key) }, .fixed_iv = fixed_iv, .invocation_counter = 5, .sequence_number = 3 } };
    var rc: CipherState = .{ .aes_gcm = .{ .ctx = .{ .aes256 = Aes256Gcm.init(key) }, .fixed_iv = fixed_iv, .invocation_counter = 5, .sequence_number = 3 } };

    var out: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    // Two packets: the 8-byte invocation counter must advance by 1 each,
    // independent of the SSH sequence number.
    try writePacket(&w, &wc, .os, "first gcm packet");
    try writePacket(&w, &wc, .os, "second gcm packet, different length!!");
    try t.expectEqual(@as(u64, 7), wc.aes_gcm.invocation_counter);
    const wire = w.buffered();
    // The 4-byte length field is AAD, NOT encrypted: it equals pkt_len (a
    // multiple of 16 under the RFC 5647 block-alignment).
    const pkt_len0 = std.mem.readInt(u32, wire[0..4], .big);
    try t.expectEqual(@as(u32, 0), pkt_len0 % 16);

    var r: std.Io.Reader = .fixed(wire);
    var rbuf: [512]u8 = undefined;
    const p1 = try readPacket(&r, &rc, &rbuf);
    try t.expectEqualStrings("first gcm packet", p1.payload);
    var rbuf2: [512]u8 = undefined;
    const p2 = try readPacket(&r, &rc, &rbuf2);
    try t.expectEqualStrings("second gcm packet, different length!!", p2.payload);
    try t.expectEqual(@as(u64, 7), rc.aes_gcm.invocation_counter);
}

test "packet codec round-trip: aes128-gcm@openssh + GCM tag detects tampering" {
    const t = std.testing;
    var key = @as([32]u8, @splat(0));
    for (key[0..16], 0..) |*b, i| b.* = @intCast(i + 1);
    const fixed_iv = [_]u8{ 1, 2, 3, 4 };
    var wc: CipherState = .{ .aes_gcm = .{ .ctx = .{ .aes128 = Aes128Gcm.init(key[0..16].*) }, .fixed_iv = fixed_iv, .invocation_counter = 0, .sequence_number = 0 } };
    var out: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try writePacket(&w, &wc, .os, "aes128-gcm authenticated payload");
    const wire = w.buffered();

    var rc: CipherState = .{ .aes_gcm = .{ .ctx = .{ .aes128 = Aes128Gcm.init(key[0..16].*) }, .fixed_iv = fixed_iv, .invocation_counter = 0, .sequence_number = 0 } };
    var r: std.Io.Reader = .fixed(wire);
    var rbuf: [256]u8 = undefined;
    const p = try readPacket(&r, &rc, &rbuf);
    try t.expectEqualStrings("aes128-gcm authenticated payload", p.payload);

    // Flip a ciphertext byte -> GCM tag must reject.
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..wire.len], wire);
    tampered[8] ^= 0x01;
    var rc2: CipherState = .{ .aes_gcm = .{ .ctx = .{ .aes128 = Aes128Gcm.init(key[0..16].*) }, .fixed_iv = fixed_iv, .invocation_counter = 0, .sequence_number = 0 } };
    var r2: std.Io.Reader = .fixed(tampered[0..wire.len]);
    var rbuf2: [256]u8 = undefined;
    try t.expectError(error.MacVerificationFailed, readPacket(&r2, &rc2, &rbuf2));
}

test "ML-KEM-768 raw encaps/decaps round-trip + wire lengths" {
    const t = std.testing;
    try t.expectEqual(@as(usize, 1184), mlkem_pk_len);
    try t.expectEqual(@as(usize, 1088), mlkem_ct_len);
    var seed: [MLKem768.seed_length]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i);
    const kp = MLKem768.KeyPair.generateDeterministic(seed);
    var es: [MLKem768.encaps_seed_length]u8 = undefined;
    for (&es, 0..) |*b, i| b.* = @intCast(i + 7);
    const enc = kp.public_key.encapsDeterministic(&es);
    const dec = kp.secret_key.decaps(&enc.ciphertext);
    try t.expectEqualSlices(u8, &enc.shared_secret, &dec);
}

test "KDF is deterministic and matches the RFC 4253 §7.2 formula for one block" {
    const t = std.testing;
    const ss = @as([32]u8, @splat(0x42)); // high bit clear -> mpint has no sign pad
    const h = @as([32]u8, @splat(0x11));
    const sid = @as([32]u8, @splat(0x22));

    var a: DerivedKeys = undefined;
    var b: DerivedKeys = undefined;
    deriveKeys(&a, &ss, &h, &sid);
    deriveKeys(&b, &ss, &h, &sid);
    try t.expectEqualSlices(u8, &a.enc_key_client_to_server, &b.enc_key_client_to_server);
    // Different letters must produce different key material.
    try t.expect(!std.mem.eql(u8, &a.enc_key_client_to_server, &a.enc_key_server_to_client));

    // Recompute K1 for letter 'A' by hand: HASH(mpint(K) || H || 'A' || sid).
    var kmbuf: [4 + 33]u8 = undefined;
    const k_mpint = encodeMpint(&kmbuf, &ss);
    var sh = Sha256.init(.{});
    sh.update(k_mpint);
    sh.update(&h);
    sh.update(&[_]u8{'A'});
    sh.update(&sid);
    var expect: [32]u8 = undefined;
    sh.final(&expect);
    try t.expectEqualSlices(u8, expect[0..16], &a.iv_client_to_server);
}

test "host-key parse + signature verify: ed25519 (generated key)" {
    const t = std.testing;
    var seed: [32]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @intCast(i + 1);
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pk_bytes = kp.public_key.toBytes();

    // Build K_S = string "ssh-ed25519" || string pubkey(32).
    var ksbuf: [128]u8 = undefined;
    var ksw: std.Io.Writer = .fixed(&ksbuf);
    try messages.writeString(&ksw, "ssh-ed25519");
    try messages.writeString(&ksw, &pk_bytes);
    const k_s = ksw.buffered();

    const h = @as([32]u8, @splat(0xAB));
    const signature = try kp.sign(&h, null);
    const sig_raw = signature.toBytes();

    // Build sig_blob = string "ssh-ed25519" || string sig(64).
    var sbuf: [128]u8 = undefined;
    var sw: std.Io.Writer = .fixed(&sbuf);
    try messages.writeString(&sw, "ssh-ed25519");
    try messages.writeString(&sw, &sig_raw);
    const sig_blob = sw.buffered();

    try verifySignature("ssh-ed25519", k_s, sig_blob, &h);
    // A different message must fail.
    const h2 = @as([32]u8, @splat(0xCD));
    try t.expectError(error.HostKeyVerificationFailed, verifySignature("ssh-ed25519", k_s, sig_blob, &h2));
}

test "keyBlobTypeFor: rsa-sha2-* signature algorithms use an ssh-rsa key blob" {
    const t = std.testing;
    try t.expectEqualStrings("ssh-rsa", keyBlobTypeFor("rsa-sha2-256").?);
    try t.expectEqualStrings("ssh-rsa", keyBlobTypeFor("rsa-sha2-512").?);
    try t.expectEqualStrings("ssh-ed25519", keyBlobTypeFor("ssh-ed25519").?);
    try t.expectEqualStrings("ecdsa-sha2-nistp256", keyBlobTypeFor("ecdsa-sha2-nistp256").?);
    try t.expectEqual(@as(?[]const u8, null), keyBlobTypeFor("ssh-dss"));
    try t.expectEqual(@as(?[]const u8, null), keyBlobTypeFor("ssh-rsa")); // SHA-1, refused
}

/// Encode a bare `string algorithm || string <placeholder bytes>` signature
/// blob — enough for `checkHostKeyAlgorithmAgreement`, which only reads the
/// blob's own algorithm-name field and never touches the signature bytes.
fn fakeSigBlob(algorithm: []const u8, out: []u8) []const u8 {
    var w: std.Io.Writer = .fixed(out);
    messages.writeString(&w, algorithm) catch unreachable;
    messages.writeString(&w, "placeholder-signature-bytes") catch unreachable;
    return w.buffered();
}

test "checkHostKeyAlgorithmAgreement: positive control for every supported host-key algorithm" {
    // Not just "rejects everything": each of the four names this module
    // negotiates must pass when K_S's type and the signature blob's own
    // algorithm both actually agree with it.
    const cases = [_]struct { negotiated: []const u8, key_type: []const u8 }{
        .{ .negotiated = "ssh-ed25519", .key_type = "ssh-ed25519" },
        .{ .negotiated = "rsa-sha2-256", .key_type = "ssh-rsa" },
        .{ .negotiated = "rsa-sha2-512", .key_type = "ssh-rsa" },
        .{ .negotiated = "ecdsa-sha2-nistp256", .key_type = "ecdsa-sha2-nistp256" },
    };
    for (cases) |c| {
        var buf: [64]u8 = undefined;
        const sig_blob = fakeSigBlob(c.negotiated, &buf);
        try checkHostKeyAlgorithmAgreement(c.negotiated, c.key_type, sig_blob);
    }
}

test "checkHostKeyAlgorithmAgreement: rejects an rsa-sha2-256 signature blob when rsa-sha2-512 was negotiated" {
    // The exact scenario from the audit finding this task fixes: K_S is
    // correctly typed "ssh-rsa" either way (RFC 8332 §3 — the key blob type
    // never encodes the hash choice), so only the algorithm-name cross-check
    // added here catches the downgrade.
    var buf: [64]u8 = undefined;
    const sig_blob = fakeSigBlob("rsa-sha2-256", &buf);
    try std.testing.expectError(
        error.HostKeyVerificationFailed,
        checkHostKeyAlgorithmAgreement("rsa-sha2-512", "ssh-rsa", sig_blob),
    );
    // And the reverse direction (claims the stronger hash, signs the weaker
    // one) must be caught too — this is not a one-directional inequality.
    var buf2: [64]u8 = undefined;
    const sig_blob2 = fakeSigBlob("rsa-sha2-512", &buf2);
    try std.testing.expectError(
        error.HostKeyVerificationFailed,
        checkHostKeyAlgorithmAgreement("rsa-sha2-256", "ssh-rsa", sig_blob2),
    );
}

test "checkHostKeyAlgorithmAgreement: rejects K_S typed differently than the negotiated algorithm implies" {
    var buf: [64]u8 = undefined;
    // Signature blob's own algorithm name agrees with what was negotiated —
    // only K_S's type is wrong. Must still be rejected (RFC 8332 §3: the
    // blob type is a function of the negotiated name, not free-standing).
    const sig_blob = fakeSigBlob("ssh-ed25519", &buf);
    try std.testing.expectError(
        error.HostKeyVerificationFailed,
        checkHostKeyAlgorithmAgreement("ssh-ed25519", "ssh-rsa", sig_blob),
    );
}

test "checkHostKeyAlgorithmAgreement: an unknown negotiated algorithm name is UnsupportedAlgorithm" {
    var buf: [64]u8 = undefined;
    const sig_blob = fakeSigBlob("ssh-dss", &buf);
    try std.testing.expectError(
        error.UnsupportedAlgorithm,
        checkHostKeyAlgorithmAgreement("ssh-dss", "ssh-dss", sig_blob),
    );
}

// ── live interop test against a real OpenSSH sshd (gated) ───────────────────

/// A pinning host-key policy for the live `sshd` tests: it holds the ed25519
/// public key read out of the host-key file `sshd` was started with, and
/// accepts only that. Per-instance state, not file-scope `var`s — one
/// instance per connection is what lets the same test dial the same server
/// twice with two different pins.
const HostKeyCapture = struct {
    expected_ed25519: [32]u8 = undefined,
    matched: bool = false,
    seen_host: []const u8 = "",
    seen_port: u16 = 0,

    fn verify(ctx: *anyopaque, key: HostKeyInfo) HostKeyVerdict {
        const self: *HostKeyCapture = @ptrCast(@alignCast(ctx));
        self.matched = false;
        self.seen_host = key.host;
        self.seen_port = key.port;
        if (!std.mem.eql(u8, key.key_type, "ssh-ed25519")) return .{ .reject = .other };
        var sr = SliceReader{ .b = key.key_blob };
        _ = (sr.string() catch return .{ .reject = .other }); // type
        const pk = sr.string() catch return .{ .reject = .other };
        if (pk.len != 32) return .{ .reject = .other };
        if (!std.mem.eql(u8, pk, &self.expected_ed25519)) return .{ .reject = .key_mismatch };
        self.matched = true;
        return .accept;
    }

    fn policy(self: *HostKeyCapture, host: []const u8, port: u16, failure: ?*HostKeyFailure) HostKeyPolicy {
        return .{
            .verifier = .{ .ctx = self, .verifyFn = verify },
            .host = host,
            .port = port,
            .failure = failure,
        };
    }
};

fn readEd25519PubFromKeyFile(gpa: std.mem.Allocator, io: std.Io, path: []const u8) ![32]u8 {
    // OpenSSH ".pub" line: "ssh-ed25519 <base64 blob> comment".
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(4096));
    defer gpa.free(data);
    var it = std.mem.tokenizeScalar(u8, data, ' ');
    _ = it.next() orelse return error.BadKey; // "ssh-ed25519"
    const b64 = it.next() orelse return error.BadKey;
    var blob: [128]u8 = undefined;
    const dec = std.base64.standard.Decoder;
    const n = try dec.calcSizeForSlice(b64);
    if (n > blob.len) return error.BadKey;
    try dec.decode(blob[0..n], b64);
    var sr = SliceReader{ .b = blob[0..n] };
    _ = try sr.string(); // "ssh-ed25519"
    const pk = try sr.string();
    if (pk.len != 32) return error.BadKey;
    var out: [32]u8 = undefined;
    @memcpy(&out, pk);
    return out;
}

fn liveInterop(kex_name: []const u8, cipher_name: []const u8) !void {
    return liveInteropMac(kex_name, cipher_name, "hmac-sha2-256");
}

/// `liveInterop` with `sshd` forced to `MACs=<mac_name>`.
fn liveInteropMac(kex_name: []const u8, cipher_name: []const u8, mac_name: []const u8) !void {
    const gpa = std.testing.allocator;

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const cwd = std.Io.Dir.cwd();

    // Locate a runnable sshd, else skip.
    const sshd_path = "/usr/sbin/sshd";
    cwd.access(io, sshd_path, .{}) catch return error.SkipZigTest;

    // Throwaway temp dir at a known absolute path (openat ignores the dirfd
    // for absolute sub-paths, so this yields a usable absolute path string).
    var rnd: [8]u8 = undefined;
    fillRandom(&rnd);
    const hex = std.fmt.bytesToHex(&rnd, .lower);
    const dir_path = try gpa.print("/tmp/zig_ssh_test_{s}", .{&hex});
    defer gpa.free(dir_path);
    var work = cwd.createDirPathOpen(io, dir_path, .{}) catch return error.SkipZigTest;
    defer {
        work.close(io);
        cwd.deleteTree(io, dir_path) catch {};
    }

    const hk_path = try gpa.print("{s}/hk", .{dir_path});
    defer gpa.free(hk_path);

    // Generate an ephemeral ed25519 host key.
    {
        var child = std.process.spawn(io, .{
            .argv = &.{ "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", hk_path },
            .stdout = .ignore,
            .stderr = .ignore,
        }) catch return error.SkipZigTest;
        const term = child.wait(io) catch return error.SkipZigTest;
        switch (term) {
            .exited => |c| if (c != 0) return error.SkipZigTest,
            else => return error.SkipZigTest,
        }
    }

    const pub_path = try gpa.print("{s}.pub", .{hk_path});
    defer gpa.free(pub_path);
    var pin: HostKeyCapture = .{};
    pin.expected_ed25519 = readEd25519PubFromKeyFile(gpa, io, pub_path) catch return error.SkipZigTest;

    // Pick a loopback port.
    var portbuf: [2]u8 = undefined;
    fillRandom(&portbuf);
    const port: u16 = 20000 + (std.mem.readInt(u16, &portbuf, .big) % 20000);
    const port_opt = try gpa.print("Port={d}", .{port});
    defer gpa.free(port_opt);
    const ciphers_opt = try gpa.print("Ciphers={s}", .{cipher_name});
    defer gpa.free(ciphers_opt);
    const kex_opt = try gpa.print("KexAlgorithms={s}", .{kex_name});
    defer gpa.free(kex_opt);
    const macs_opt = try gpa.print("MACs={s}", .{mac_name});
    defer gpa.free(macs_opt);

    // Start sshd (foreground master; all config via -o, no config file).
    // setpriv: the test sshd gets SIGKILL when this process dies, even by
    // SIGKILL (a mutation run's timeout), so it is never left orphaned.
    var sshd = std.process.spawn(io, .{
        .argv = &.{
            "/usr/bin/setpriv", "--pdeathsig", "KILL",           "--", sshd_path,      "-D", "-e",                      "-f",
            "/dev/null",        "-h",          hk_path,          "-o", port_opt,       "-o", "ListenAddress=127.0.0.1", "-o",
            "UsePAM=no",        "-o",          "StrictModes=no", "-o", "PidFile=none", "-o", "LogLevel=QUIET",          "-o",
            kex_opt,            "-o",          ciphers_opt,      "-o", macs_opt,
        },
        .stdout = .ignore,
        .stderr = .ignore,
    }) catch return error.SkipZigTest;
    defer sshd.kill(io); // idempotent + reaps; safe even if never connected

    // Connect (retry until sshd is listening, ~15s budget).
    //
    // audit `ssh` F6: this lane was intermittently red in the build. Diagnosed
    // by running the compiled test binary N-way concurrently (`.zig-cache`
    // stays the same binary; a real sshd fork+exec+privsep startup was forced
    // to compete for CPU): under load `sshd` occasionally takes noticeably
    // longer than the old ~3s budget (60 * 50ms) to reach `listen`, and the
    // retry loop gave up and took the (honest, but anchor-erasing)
    // `error.SkipZigTest` path — reproduced twice with a diagnostic print at
    // this exact `return`. 300 * 50ms keeps the same poll cadence (so a fast
    // `sshd` still resolves in one or two ticks) but gives a loaded host 5x
    // the headroom before conceding.
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
    var stream: std.Io.net.Stream = blk: {
        var tries: usize = 0;
        while (tries < 300) : (tries += 1) {
            if (addr.connect(io, .{ .mode = .stream })) |s| break :blk s else |_| {}
            var ts = std.os.linux.timespec{ .sec = 0, .nsec = 50 * std.time.ns_per_ms };
            _ = std.os.linux.nanosleep(&ts, null);
        }
        // sshd never came up (e.g. cannot run as non-root here): skip loudly.
        return error.SkipZigTest;
    };
    defer stream.close(io);

    var rbuf: [32 * 1024]u8 = undefined;
    var wbuf: [32 * 1024]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var sw = stream.writer(io, &wbuf);

    var transport = Transport.init(&sr.interface, &sw.interface);
    try transport.clientHandshake(gpa, pin.policy("127.0.0.1", port, null));
    try std.testing.expect(pin.matched);
    // The seam handed the policy the host and port this connection was
    // dialled to — against a real `sshd`, not a canned reply.
    try std.testing.expectEqualStrings("127.0.0.1", pin.seen_host);
    try std.testing.expectEqual(port, pin.seen_port);

    // The real end-to-end proof: an encrypted SERVICE_REQUEST that decrypts
    // to a SERVICE_ACCEPT under the negotiated cipher + MAC.
    var pbuf: [8192]u8 = undefined;
    try transport.requestService("ssh-userauth", &pbuf);

    // Confirm the cipher we forced is what got installed.
    switch (transport.read_cipher) {
        .chacha20_poly1305 => try std.testing.expect(std.mem.eql(u8, cipher_name, "chacha20-poly1305@openssh.com")),
        .aes_ctr_hmac => try std.testing.expect(std.mem.endsWith(u8, cipher_name, "-ctr")),
        .aes_gcm => |st| switch (st.ctx) {
            .aes256 => try std.testing.expectEqualStrings("aes256-gcm@openssh.com", cipher_name),
            .aes128 => try std.testing.expectEqualStrings("aes128-gcm@openssh.com", cipher_name),
        },
        .none => return error.ProtocolError,
    }

    // `Transport.negotiated` must report exactly what this real `sshd` was
    // forced (via `-o KexAlgorithms=...`/`-o Ciphers=...`) to negotiate —
    // the strongest available proof, since it is checked against a real
    // independent SSH implementation rather than against ourselves.
    const neg = transport.negotiated orelse return error.TestExpectedEqual;
    try std.testing.expectEqualStrings(kex_name, neg.kex);
    try std.testing.expectEqualStrings("ssh-ed25519", neg.host_key); // this test's sshd only holds an ed25519 host key
    try std.testing.expectEqualStrings(cipher_name, neg.cipher_c2s);
    try std.testing.expectEqualStrings(cipher_name, neg.cipher_s2c);
    if (isAeadCipher(cipher_name)) {
        try std.testing.expect(neg.mac_c2s == null);
        try std.testing.expect(neg.mac_s2c == null);
    } else {
        try std.testing.expectEqualStrings(mac_name, neg.mac_c2s.?);
        try std.testing.expectEqualStrings(mac_name, neg.mac_s2c.?);
    }

    // ── the refusal path, against the same real server ────────────────────
    //
    // Dial the SAME `sshd` again with a policy pinned to a different key.
    // This is the case every known_hosts client has to get right, and the
    // one the old `bool` seam could not report: the caller must learn that
    // the host key CHANGED (`.key_mismatch`) rather than merely that
    // "verification failed", because the two demand opposite reactions —
    // one is a first contact to record, the other is a machine in the
    // middle to abort on.
    {
        var wrong_pin: HostKeyCapture = .{ .expected_ed25519 = @as([32]u8, @splat(0xAB)) };
        var stream2 = addr.connect(io, .{ .mode = .stream }) catch return error.SkipZigTest;
        defer stream2.close(io);
        var rbuf2: [32 * 1024]u8 = undefined;
        var wbuf2: [32 * 1024]u8 = undefined;
        var sr2 = stream2.reader(io, &rbuf2);
        var sw2 = stream2.writer(io, &wbuf2);
        var t2 = Transport.init(&sr2.interface, &sw2.interface);

        var failure: HostKeyFailure = .bad_signature; // a wrong value to overwrite
        try std.testing.expectError(
            error.HostKeyVerificationFailed,
            t2.clientHandshake(gpa, wrong_pin.policy("127.0.0.1", port, &failure)),
        );
        try std.testing.expectEqual(HostKeyFailure{ .policy = .key_mismatch }, failure);
        try std.testing.expect(!wrong_pin.matched);
        try std.testing.expectEqualStrings("127.0.0.1", wrong_pin.seen_host);
        try std.testing.expectEqual(port, wrong_pin.seen_port);
    }
}

test "live interop against OpenSSH sshd — aes128-ctr × every MAC (EtM and not)" {
    for (mac_algorithms) |mac| try liveInteropMac("curve25519-sha256", "aes128-ctr", mac);
}

test "live interop against OpenSSH sshd — aes256-ctr + hmac-sha2-512-etm@openssh.com" {
    try liveInteropMac("curve25519-sha256", "aes256-ctr", "hmac-sha2-512-etm@openssh.com");
}

test "live interop against OpenSSH sshd — curve25519 + chacha20-poly1305@openssh.com" {
    try liveInterop("curve25519-sha256", "chacha20-poly1305@openssh.com");
}

test "live interop against OpenSSH sshd — curve25519 + aes256-ctr" {
    try liveInterop("curve25519-sha256", "aes256-ctr");
}

test "live interop against OpenSSH sshd — diffie-hellman-group14-sha256" {
    try liveInterop("diffie-hellman-group14-sha256", "aes256-ctr");
}

test "live interop against OpenSSH sshd — diffie-hellman-group16-sha512" {
    try liveInterop("diffie-hellman-group16-sha512", "aes256-ctr");
}

test "live interop against OpenSSH sshd — diffie-hellman-group-exchange-sha256" {
    try liveInterop("diffie-hellman-group-exchange-sha256", "aes256-ctr");
}

test "gexPow on the run-time modulus agrees with the fixed groups' dhPowModPrime (2048 and 4096)" {
    var prng = std.Random.DefaultPrng.init(0x6765_78);
    const random = prng.random();
    inline for (.{ "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512" }) |name| {
        const p = DhGroup.forName(name).?.prime;
        const m = try GexMod.fromBytesBE(p);
        for (0..3) |_| {
            var x: [512]u8 = undefined;
            random.bytes(x[0 .. p.len - 1]);
            var a: [512]u8 = undefined;
            var b: [512]u8 = undefined;
            const want = try dhPowModPrime(p, &[_]u8{2}, x[0 .. p.len - 1], &a);
            const got = try gexPow(&m, &[_]u8{2}, x[0 .. p.len - 1], &b);
            try std.testing.expectEqualSlices(u8, want, got);
        }
    }
}

test "dhGexKex (client) group checks: bit length, parity, generator range" {
    const t = std.testing;
    try t.expect(gexRejectsPeerValue(&[_]u8{0x0b}, &[_]u8{1}));
    try t.expect(gexRejectsPeerValue(&[_]u8{0x0b}, &[_]u8{10})); // p-1
    try t.expect(!gexRejectsPeerValue(&[_]u8{0x0b}, &[_]u8{2}));
    try t.expect(gexRejectsPeerValue(&[_]u8{ 0x01, 0x00 }, &[_]u8{0xff})); // p-1 across a borrow
    try t.expect(!gexRejectsPeerValue(&[_]u8{ 0x01, 0x00 }, &[_]u8{0xfe}));
    try t.expectEqual(@as(usize, 2048), magnitudeBits(&([_]u8{0x80} ++ @as([255]u8, @splat(0)))));
    try t.expectEqual(@as(usize, 2047), magnitudeBits(&([_]u8{0x7f} ++ @as([255]u8, @splat(0)))));
    // The bit range follows the build's cap (`ssh-gex-max-bits`): a bigger
    // group fails the kex loudly instead of running past `GexMod`'s slots.
    try t.expect(!gexGroupBitsOk(2047));
    try t.expect(gexGroupBitsOk(2048));
    try t.expect(gexGroupBitsOk(gex_max_bits));
    try t.expect(!gexGroupBitsOk(gex_max_bits + 1));
}

test "live interop against OpenSSH sshd — aes192-ctr" {
    try liveInterop("curve25519-sha256", "aes192-ctr");
}

test "live interop against OpenSSH sshd — ecdh-sha2-nistp521" {
    try liveInterop("ecdh-sha2-nistp521", "aes256-ctr");
}

test "live interop against OpenSSH sshd — ecdh-sha2-nistp256" {
    try liveInterop("ecdh-sha2-nistp256", "aes256-ctr");
}

test "live interop against OpenSSH sshd — ecdh-sha2-nistp384" {
    try liveInterop("ecdh-sha2-nistp384", "chacha20-poly1305@openssh.com");
}

test "ecdhNistShared: refuses a point off the curve, a compressed point, a wrong length and the identity encoding" {
    const Kp256 = EcdhNistKeyPair(.p256);
    const Kp384 = EcdhNistKeyPair(.p384);
    var a = try Kp256.generate(.os);
    defer a.zeroize();
    var b = try Kp256.generate(.os);
    defer b.zeroize();
    // The genuine exchange agrees both ways.
    try std.testing.expectEqualSlices(u8, &(try ecdhNistShared(.p256, &a.secret, &b.public)), &(try ecdhNistShared(.p256, &b.secret, &a.public)));
    // y + 1: off the curve.
    var off = b.public;
    off[off.len - 1] +%= 1;
    try std.testing.expectError(error.KexFailed, ecdhNistShared(.p256, &a.secret, &off));
    // The compressed form of a genuine point (Go accepts only uncompressed).
    var comp: [33]u8 = undefined;
    comp[0] = 0x02 | (b.public[64] & 1);
    @memcpy(comp[1..], b.public[1..33]);
    try std.testing.expectError(error.KexFailed, ecdhNistShared(.p256, &a.secret, &comp));
    // Wrong length, empty, and SEC1's identity encoding.
    try std.testing.expectError(error.KexFailed, ecdhNistShared(.p256, &a.secret, b.public[0..64]));
    try std.testing.expectError(error.KexFailed, ecdhNistShared(.p256, &a.secret, ""));
    try std.testing.expectError(error.KexFailed, ecdhNistShared(.p256, &a.secret, &[_]u8{0}));
    // A P-384 point is not a P-256 one, and the other way round.
    var c = try Kp384.generate(.os);
    defer c.zeroize();
    try std.testing.expectError(error.KexFailed, ecdhNistShared(.p256, &a.secret, &c.public));
    try std.testing.expectError(error.KexFailed, ecdhNistShared(.p384, &c.secret, &a.public));
    var d = try Kp384.generate(.os);
    defer d.zeroize();
    try std.testing.expectEqualSlices(u8, &(try ecdhNistShared(.p384, &c.secret, &d.public)), &(try ecdhNistShared(.p384, &d.secret, &c.public)));
}

test "ecdhNistShared: a zero secret gives the identity product and is refused; fromScalar refuses 0" {
    // SP 800-56A: the shared point must not be the identity. 0 * Q is the identity.
    inline for (.{ EcdhNist.p256, EcdhNist.p384 }) |c| {
        const Kp = EcdhNistKeyPair(c);
        var peer = try Kp.generate(.os);
        defer peer.zeroize();
        const zero: [c.len()]u8 = @splat(0);
        try std.testing.expectError(error.KexFailed, ecdhNistShared(c, &zero, &peer.public));
        try std.testing.expect(Kp.fromScalar(zero) == null);
    }
}

test "EcdhNistKeyPair.fromScalar: [1, n - 1] only; 0, n, n + 1 and all-ones are refused" {
    // The group orders, from FIPS 186-4 D.1.2.3 (P-256) and D.1.2.4 (P-384).
    const n256 = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551";
    const n384 = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    inline for (.{ EcdhNist.p256, EcdhNist.p384 }, .{ n256, n384 }) |c, hex| {
        const Kp = EcdhNistKeyPair(c);
        var n: [c.len()]u8 = undefined;
        _ = try std.fmt.hexToBytes(&n, hex);
        var below = n; // n - 1 (n ends in 0x51 / 0x73)
        below[c.len() - 1] -= 1;
        var above = n; // n + 1
        above[c.len() - 1] += 1;
        const ones: [c.len()]u8 = @splat(0xff);
        var one: [c.len()]u8 = @splat(0);
        one[c.len() - 1] = 1;
        try std.testing.expect(Kp.fromScalar(one) != null);
        try std.testing.expect(Kp.fromScalar(below) != null);
        try std.testing.expect(Kp.fromScalar(n) == null);
        try std.testing.expect(Kp.fromScalar(above) == null);
        try std.testing.expect(Kp.fromScalar(ones) == null);
    }
}

test "live interop against OpenSSH sshd — mlkem768x25519-sha256" {
    try liveInterop("mlkem768x25519-sha256", "chacha20-poly1305@openssh.com");
}

test "live interop against OpenSSH sshd — aes256-gcm@openssh.com" {
    try liveInterop("curve25519-sha256", "aes256-gcm@openssh.com");
}

test "live interop against OpenSSH sshd — aes128-gcm@openssh.com" {
    try liveInterop("curve25519-sha256", "aes128-gcm@openssh.com");
}

test "the packet ceiling stops chacha20-poly1305 before its nonce can repeat" {
    // `seqNonce` builds the ChaCha20 nonce from the 32-bit sequence number
    // and nothing else, and RFC 4253 §6.4 says that number wraps. `Transport`
    // re-keys long before (`rekey_limit_packets`); this is the backstop for a
    // peer that never completes a re-exchange: a wrap under ONE key reuses
    // the nonce under the same `key_main`, which surrenders the Poly1305
    // one-time key and the keystream. The connection must refuse to get there.
    const t = std.testing;

    // The ceiling counts packets under the key (`under_key`) and is enforced
    // when the counter is ADVANCED, i.e. after the packet at the ceiling has
    // been processed: `max_packets_per_direction` nonces are all distinct.
    var seq: u32 = 5;
    var under: u32 = max_packets_per_direction - 1;
    try bumpSequence(&seq, &under);
    try t.expectEqual(max_packets_per_direction, under);
    try t.expectEqual(@as(u32, 6), seq);
    try t.expectError(error.SequenceNumberExhausted, bumpSequence(&seq, &under));
    try t.expectEqual(@as(u32, 6), seq); // refused, not advanced

    // The sequence number itself wraps (RFC 4253 §6.4) — across a rekey
    // without strict KEX it continues, so a long connection crosses 2^32.
    var wrap: u32 = std.math.maxInt(u32);
    var fresh: u32 = 0;
    try bumpSequence(&wrap, &fresh);
    try t.expectEqual(@as(u32, 0), wrap);

    // …and the ceiling really is below the wrap, which is the whole point.
    try t.expect(max_packets_per_direction < std.math.maxInt(u32));

    // The real write path reaches it: one packet at the ceiling goes out, the
    // next is refused rather than reusing a nonce.
    var out: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    var wc: CipherState = .{ .chacha20_poly1305 = .{
        .key_main = @splat(7),
        .key_header = @splat(9),
        .sequence_number = 0,
        .under_key = max_packets_per_direction - 1,
    } };
    try writePacket(&w, &wc, .os, "still fine");
    try t.expectEqual(max_packets_per_direction, wc.chacha20_poly1305.under_key);
    try t.expectError(error.SequenceNumberExhausted, writePacket(&w, &wc, .os, "one too many"));
    try t.expectEqual(@as(u32, 1), wc.chacha20_poly1305.sequence_number);
}

test "exchangeVersions refuses an over-long identification line instead of reading forever" {
    // RFC 4253 §4.2 caps the line at 255 characters. The over-long bytes were
    // discarded but still consumed with no budget, so an unauthenticated peer
    // could hold the connection open pre-KEXINIT by streaming anything that
    // is not a newline.
    const t = std.testing;
    var flood: [4096]u8 = undefined;
    @memset(&flood, 'A'); // no '\n' anywhere
    var r: std.Io.Reader = .fixed(&flood);
    var out: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try t.expectError(
        error.VersionExchangeFailed,
        exchangeVersions(t.allocator, &r, &w, .{ .softwareversion = software_version }),
    );
}

test "parseExtInfo rejects an empty payload rather than slicing past it" {
    // It is `pub`: an outside caller can hand it a raw buffer, and
    // `payload[1..]` on an empty slice is a wild slice in ReleaseFast.
    try std.testing.expectError(error.ProtocolError, parseExtInfo(&[_]u8{}));
}

test "readPacket enforces RFC 4253 §6's four-byte padding minimum" {
    // "There MUST be at least four bytes of padding." Only the two AES
    // branches carried any shape check (block multiple / minimum length);
    // `.none` and chacha20-poly1305 accepted any padding that merely fitted,
    // so a peer could frame degenerate 5-byte packets during the plaintext
    // KEX phase. Harmless for memory safety -- an empty payload yields
    // message type 0, which matches no arm -- but an unenforced MUST.
    const t = std.testing;
    var rbuf: [512]u8 = undefined;

    { // packet_length = 1, padding_length = 0: no payload, no padding
        const wire = [_]u8{ 0, 0, 0, 1, 0 };
        var r: std.Io.Reader = .fixed(&wire);
        var rc: CipherState = .plaintext;
        try t.expectError(error.ProtocolError, readPacket(&r, &rc, &rbuf));
    }
    { // three bytes of padding is still one short of the MUST
        var wire = @as([12]u8, @splat(0));
        std.mem.writeInt(u32, wire[0..4], 8, .big);
        wire[4] = 3; // padding_length
        var r: std.Io.Reader = .fixed(&wire);
        var rc: CipherState = .plaintext;
        try t.expectError(error.ProtocolError, readPacket(&r, &rc, &rbuf));
    }
    { // what this module itself writes still round-trips
        var out: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        var wc: CipherState = .plaintext;
        try writePacket(&w, &wc, .os, "payload");
        var r: std.Io.Reader = .fixed(w.buffered());
        var rc: CipherState = .plaintext;
        const pkt = try readPacket(&r, &rc, &rbuf);
        try t.expectEqualStrings("payload", pkt.payload);
        try t.expect(pkt.padding_length >= 4);
    }
}

test "dhPowModPrime (montint, constant-time exponent) equals ff's public pow on group14 and group16" {
    var prng = std.Random.DefaultPrng.init(0x6468_6d6f_6465);
    const random = prng.random();
    inline for (.{ &group14_prime, &group16_prime }) |prime| {
        const Ff = std.crypto.ff.Modulus(prime.len * 8);
        const m = try Ff.fromBytes(prime, .big);
        var x: [prime.len]u8 = undefined;
        var base: [prime.len]u8 = undefined;
        for (0..3) |_| {
            random.bytes(&x);
            x[0] &= 0x7f;
            random.bytes(&base);
            base[0] &= 0x3f;
            for ([_][]const u8{ &[_]u8{2}, &base }) |b| {
                var out: [prime.len]u8 = undefined;
                const got = try dhPowModPrime(prime, b, &x, &out);
                const want_fe = try m.powWithEncodedPublicExponent(try Ff.Fe.fromBytes(m, b, .big), &x, .big);
                var want_full: [prime.len]u8 = undefined;
                try want_fe.toBytes(&want_full, .big);
                try std.testing.expectEqualSlices(u8, stripLeadingZeros(&want_full), got);
            }
        }
    }
    var out: [16]u8 = undefined;
    try std.testing.expectError(error.KexFailed, dhPowModPrime(&[_]u8{ 0xff, 0xfb }, &[_]u8{2}, &[_]u8{3}, &out));
}

// ── Transport.recvPacket: transport-layer duties ───────────────────────────

/// Plaintext-framed `payloads`, as a peer in the `.none` phase sends them.
fn framePlain(out: []u8, payloads: []const []const u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(out);
    var c: CipherState = .plaintext;
    for (payloads) |p| try writePacket(&w, &c, .os, p);
    return w.buffered();
}

test "recvPacket answers an unrecognized message number with SSH_MSG_UNIMPLEMENTED and reads on (RFC 4253 §11.4)" {
    const t = std.testing;
    var wire: [512]u8 = undefined;
    const framed = try framePlain(&wire, &.{
        &[_]u8{ 254, 1, 2, 3 }, // seq 0: nobody implements 254
        &[_]u8{@backingInt(messages.MessageType.SSH_MSG_IGNORE)}, // seq 1: absorbed
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_DEBUG), 0, 0, 0, 0, 0, 0, 0, 0, 0 }, // seq 2
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 9 }, // seq 3: peer's verdict on OUR packet 9
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_EOF), 0, 0, 0, 0 }, // seq 4: for the layer above
    });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [512]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    var buf: [256]u8 = undefined;
    const pkt = try tr.recvPacket(&buf);
    try t.expectEqual(@as(u8, @backingInt(messages.MessageType.SSH_MSG_CHANNEL_EOF)), pkt.payload[0]);
    try t.expectEqual(@as(u32, 4), tr.last_recv_seq);
    try t.expectEqual(@as(?u32, 9), tr.peer_unimplemented);

    // Exactly one reply went out: UNIMPLEMENTED naming sequence number 0.
    var rr: std.Io.Reader = .fixed(sink.buffered());
    var c: CipherState = .plaintext;
    var rbuf: [64]u8 = undefined;
    const reply = try readPacket(&rr, &c, &rbuf);
    try t.expectEqualSlices(u8, &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 0 }, reply.payload);
    try t.expectError(error.EndOfStream, readPacket(&rr, &c, &rbuf));
}

test "recvSome comes back after every packet, also one that is not for the layer above" {
    const t = std.testing;
    const gpa = t.allocator;
    var wire: [512]u8 = undefined;
    const framed = try framePlain(&wire, &.{
        &[_]u8{@backingInt(messages.MessageType.SSH_MSG_IGNORE)},
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_DEBUG), 0, 0, 0, 0, 0, 0, 0, 0, 0 },
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 9 },
        &[_]u8{ 254, 1 }, // answered
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_EOF), 0, 0, 0, 0 },
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_CLOSE), 0, 0, 0, 0 },
    });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [128]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    var buf: [64]u8 = undefined;
    for (0..4) |_| try t.expectEqual(null, try tr.recvSome(&buf));
    try t.expect(sink.buffered().len != 0);
    try t.expectEqual(@as(u8, @backingInt(messages.MessageType.SSH_MSG_CHANNEL_EOF)), (try tr.recvSome(&buf)).?.payload[0]);
    try t.expect(!tr.hasPending());
    const p = try gpa.dupe(u8, &[_]u8{ 94, 0, 0, 0, 0 });
    try tr.pending.append(gpa, .{ .payload = p, .seq = 17 });
    tr.pending_bytes += p.len;
    // Before what is on the wire.
    try t.expect(tr.hasPending());
    try t.expectEqual(@as(u8, 94), (try tr.recvSome(&buf)).?.payload[0]);
    try t.expect(!tr.hasPending());
    try t.expectEqual(@as(u8, @backingInt(messages.MessageType.SSH_MSG_CHANNEL_CLOSE)), (try tr.recvSome(&buf)).?.payload[0]);
    try t.expectError(error.EndOfStream, tr.recvSome(&buf));
}

test "recvSome counts what it reads and runs a due re-exchange before the next read" {
    const t = std.testing;
    const gpa = t.allocator;
    var wire: [256]u8 = undefined;
    // A server that refuses our KEXINIT (the first packet we write), then data.
    const framed = try framePlain(&wire, &.{
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_EOF), 0, 0, 0, 0 },
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 0 },
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_CLOSE), 0, 0, 0, 0 },
    });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    tr.kex_count = 1;
    tr.rekey_limit_packets = 1;
    var buf: [64]u8 = undefined;
    const eof = (try tr.recvSome(&buf)).?;
    try t.expectEqual(@as(u8, @backingInt(messages.MessageType.SSH_MSG_CHANNEL_EOF)), eof.payload[0]);
    try t.expectEqual(@as(u32, 1), tr.packets_since_kex);
    try t.expectEqual(@as(u64, 5), tr.bytes_since_kex);
    try t.expectEqual(@as(usize, 0), sink.end);
    // The limit is reached: this call is the exchange, and nothing after it.
    try t.expectEqual(null, try tr.recvSome(&buf));
    try t.expect(sink.end != 0);
    try t.expectEqual(@as(u32, 0), tr.packets_since_kex);
    try t.expectEqual(@as(u64, 0), tr.bytes_since_kex);
    const close = (try tr.recvSome(&buf)).?;
    try t.expectEqual(@as(u8, @backingInt(messages.MessageType.SSH_MSG_CHANNEL_CLOSE)), close.payload[0]);
}

test "recvSome: a re-exchange the peer started and broke ends the transport" {
    const t = std.testing;
    const gpa = t.allocator;
    var other = Transport.init(undefined, undefined);
    const kexinit = try other.buildKexInit(gpa, .rekey);
    defer gpa.free(kexinit);
    var wire: [4096]u8 = undefined;
    // A KEXDH_INIT where the server's reply belongs.
    const framed = try framePlain(&wire, &.{ kexinit, &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), 0 } });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [8192]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    var buf: [4096]u8 = undefined;
    try t.expectError(error.KexFailed, tr.recvSome(&buf));
    try t.expect(tr.dead);
    try t.expectError(error.KexFailed, tr.recvSome(&buf));
}

test "only a client takes SSH_MSG_USERAUTH_SUCCESS, and only that message, as the end of authentication" {
    const t = std.testing;
    var wire: [128]u8 = undefined;
    const success = [_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)};
    const eof = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_EOF), 0, 0, 0, 0 };
    const framed = try framePlain(&wire, &.{ &eof, &success });
    for ([_]Role{ .client, .server }) |role| {
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [64]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = Transport.init(&r, &sink);
        defer tr.deinit();
        tr.role = role;
        var buf: [64]u8 = undefined;
        _ = try tr.recvPacket(&buf);
        try t.expect(!tr.userauth_done);
        _ = try tr.recvPacket(&buf);
        try t.expectEqual(role == .client, tr.userauth_done);
        // Our own UNIMPLEMENTED is traffic under the current keys too.
        const sent = tr.packets_since_kex;
        try tr.sendUnimplemented(7);
        try t.expectEqual(sent + 1, tr.packets_since_kex);
    }
}

test "RFC 10042 shared secret and exchange hash: K = HASH(K_PQ || K_CL), H over the eight fields in order" {
    const t = std.testing;
    inline for (.{ MlkemNist.p256, MlkemNist.p384 }) |m| {
        const H = switch (m) {
            .p256 => Sha256,
            .p384 => std.crypto.hash.sha2.Sha384,
        };
        const kem: [32]u8 = @splat(0x11);
        const ec: [m.curve().len()]u8 = @splat(0x22);
        var res: KexResult = .{};
        const k_raw = mlkemNistSharedK(m, &res, &kem, &ec);
        var want_k: [H.digest_length]u8 = undefined;
        H.hash(&(kem ++ ec), &want_k, .{});
        try t.expectEqualSlices(u8, &want_k, &k_raw);
        try t.expectEqual(4 + want_k.len, res.k_enc_len);
        try t.expectEqual(@as(u32, H.digest_length), std.mem.readInt(u32, res.k_enc[0..4], .big));
        try t.expectEqualSlices(u8, &want_k, res.k_enc[4..res.k_enc_len]);

        mlkemNistExchangeHash(m, &res, "V_C", "V_S", "I_C", "I_S", "K_S", "C_INIT", "S_REPLY", &k_raw);
        var sh = H.init(.{});
        for ([_][]const u8{ "V_C", "V_S", "I_C", "I_S", "K_S", "C_INIT", "S_REPLY", &want_k }) |field| {
            var len: [4]u8 = undefined;
            std.mem.writeInt(u32, &len, @intCast(field.len), .big);
            sh.update(&len);
            sh.update(field);
        }
        var want_h: [H.digest_length]u8 = undefined;
        sh.final(&want_h);
        try t.expectEqualSlices(u8, &want_h, res.hash());
    }
}

test "recvPacket refuses key-exchange messages outside an exchange" {
    const t = std.testing;
    // NEWKEYS / KEXDH_REPLY with no exchange running, and a KEXINIT on a
    // transport that never ran a handshake (no allocator to re-key with).
    for ([_]u8{
        @backingInt(messages.MessageType.SSH_MSG_NEWKEYS),
        @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY),
        @backingInt(messages.MessageType.SSH_MSG_KEXINIT),
        49,
    }) |mt| {
        var wire: [128]u8 = undefined;
        const framed = try framePlain(&wire, &.{&[_]u8{mt}});
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [64]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = Transport.init(&r, &sink);
        var buf: [64]u8 = undefined;
        try t.expectError(error.ProtocolError, tr.recvPacket(&buf));
        try t.expectEqual(@as(usize, 0), sink.buffered().len); // and no UNIMPLEMENTED
    }
}

test "recvPacket delivers what a re-exchange queued first, in order, with their sequence numbers" {
    const t = std.testing;
    const gpa = t.allocator;
    var wire: [128]u8 = undefined;
    const framed = try framePlain(&wire, &.{&[_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_CLOSE), 0, 0, 0, 0 }});
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [64]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    for ([_]u8{ 94, 93 }, [_]u32{ 17, 18 }) |mt, seq| {
        const p = try gpa.dupe(u8, &[_]u8{ mt, 0, 0, 0, 0 });
        try tr.pending.append(gpa, .{ .payload = p, .seq = seq });
        tr.pending_bytes += p.len;
    }
    var buf: [64]u8 = undefined;
    try t.expectEqual(@as(u8, 94), (try tr.recvPacket(&buf)).payload[0]);
    try t.expectEqual(@as(u32, 17), tr.last_recv_seq);
    try t.expectEqual(@as(u8, 93), (try tr.recvPacket(&buf)).payload[0]);
    try t.expectEqual(@as(u32, 18), tr.last_recv_seq);
    try t.expectEqual(@as(usize, 0), tr.pending_bytes);
    // Then the wire again.
    try t.expectEqual(@as(u8, @backingInt(messages.MessageType.SSH_MSG_CHANNEL_CLOSE)), (try tr.recvPacket(&buf)).payload[0]);
}

test "a client re-exchange refuses a host key other than the one the first exchange accepted" {
    const t = std.testing;
    var tr = Transport.init(undefined, undefined);
    var digest: [32]u8 = undefined;
    Sha256.hash("the original K_S", &digest, .{});
    tr.host_key_digest = digest;
    const same = sameHostKey(&tr, .{ .host = "", .port = 22, .key_type = "ssh-ed25519", .key_blob = "the original K_S" });
    try t.expect(same == .accept);
    const other = sameHostKey(&tr, .{ .host = "", .port = 22, .key_type = "ssh-ed25519", .key_blob = "a different K_S" });
    try t.expectEqual(HostKeyVerdict{ .reject = .key_mismatch }, other);
}

// ── whole-module mutation audit: tests for what survived ─────────

test "exchangeVersions: 63 pre-banner lines then the version is accepted, 64 are refused" {
    // RFC 4253 §4.2 lets a server send other lines first; the loop bounds
    // them at 64 lines in all, the version line included.
    const t = std.testing;
    var in: [64 * 8 + 32]u8 = undefined;
    for (0..2) |case| {
        const junk: usize = 63 + case;
        var iw: std.Io.Writer = .fixed(&in);
        for (0..junk) |_| try iw.writeAll("junk\r\n");
        try iw.writeAll("SSH-2.0-peer\r\n");
        var r: std.Io.Reader = .fixed(iw.buffered());
        var out: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        const got = exchangeVersions(t.allocator, &r, &w, .{ .softwareversion = software_version });
        if (case == 0) {
            const v = try got;
            defer t.allocator.free(v);
            try t.expectEqualStrings("SSH-2.0-peer", v);
        } else {
            try t.expectError(error.VersionExchangeFailed, got);
        }
    }
}

test "exchangeVersions: a version line ended by LF alone keeps its last character" {
    // Only a CR before the LF is dropped (OpenSSH accepts a bare LF too).
    const t = std.testing;
    var r: std.Io.Reader = .fixed("SSH-2.0-peer\n");
    var out: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    const v = try exchangeVersions(t.allocator, &r, &w, .{ .softwareversion = software_version });
    defer t.allocator.free(v);
    try t.expectEqualStrings("SSH-2.0-peer", v);
}

test "KexInit.decode reads the reserved word" {
    const t = std.testing;
    const empty: []const []const u8 = &.{};
    const none: []const []const u8 = &.{"none"};
    const src = KexInit{
        .cookie = @splat(7),
        .kex_algorithms = none,
        .server_host_key_algorithms = none,
        .encryption_algorithms_client_to_server = none,
        .encryption_algorithms_server_to_client = none,
        .mac_algorithms_client_to_server = none,
        .mac_algorithms_server_to_client = none,
        .compression_algorithms_client_to_server = none,
        .compression_algorithms_server_to_client = none,
        .languages_client_to_server = empty,
        .languages_server_to_client = empty,
        .first_kex_packet_follows = true,
        .reserved = 0x01020304,
    };
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try src.encode(&w);
    var r: std.Io.Reader = .fixed(w.buffered()[1..]);
    var got = try KexInit.decode(t.allocator, &r);
    defer got.deinit(t.allocator);
    try t.expectEqual(@as(u32, 0x01020304), got.reserved);
    try t.expect(got.first_kex_packet_follows);
    try t.expectEqual(@as(usize, 0), r.bufferedLen());
}

test "exchangeVersions: an empty pre-banner line is skipped" {
    const t = std.testing;
    var r: std.Io.Reader = .fixed("\n\r\nSSH-2.0-peer\r\n");
    var out: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    const v = try exchangeVersions(t.allocator, &r, &w, .{ .softwareversion = software_version });
    defer t.allocator.free(v);
    try t.expectEqualStrings("SSH-2.0-peer", v);
}

test "aesCtrXor: the 128-bit counter carries through every byte and wraps to zero" {
    const t = std.testing;
    const ctx = std.crypto.core.aes.Aes128.initEnc(@splat(1));
    var counter: [16]u8 = @splat(0xff);
    var data: [16]u8 = @splat(0);
    aesCtrXor(ctx, &counter, &data);
    try t.expectEqualSlices(u8, &@as([16]u8, @splat(0)), &counter);
    counter = @splat(0);
    counter[15] = 0xff;
    counter[14] = 0xff;
    aesCtrXor(ctx, &counter, &data);
    try t.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0 }, &counter);
}

test "aesCtrXor equals std modes.ctr over one counter running across packet-sized calls, all three key sizes" {
    const t = std.testing;
    const aes = std.crypto.core.aes;
    var prng = std.Random.DefaultPrng.init(0x4344);
    const rnd = prng.random();
    inline for (.{ aes.Aes128, Aes192, aes.Aes256 }) |A| {
        var key: [A.key_bits / 8]u8 = undefined;
        rnd.bytes(&key);
        const ctx = A.initEnc(key);
        // The counter starts three blocks short of the full 128-bit wrap.
        var iv: [16]u8 = @splat(0xff);
        iv[15] = 0xfd;
        var stream: [48 + 16 * 40]u8 = undefined;
        rnd.bytes(&stream);
        var want: [stream.len]u8 = undefined;
        std.crypto.core.modes.ctr(@TypeOf(ctx), ctx, &want, &stream, iv, .big);
        // Packets are whole blocks (the transport's contract): the split
        // lengths below are 16, 32, 48, ... and a long one.
        var counter = iv;
        var off: usize = 0;
        var step: usize = 16;
        while (off < stream.len) {
            const n = @min(step, stream.len - off);
            aesCtrXor(ctx, &counter, stream[off..][0..n]);
            off += n;
            step += 16;
        }
        try t.expectEqualSlices(u8, &want, &stream);
        var end = iv;
        const sum = std.mem.readInt(u128, &end, .big) +% stream.len / 16;
        std.mem.writeInt(u128, &end, sum, .big);
        try t.expectEqualSlices(u8, &end, &counter);
    }
}

test "readPacket (none): the length bounds — maximum, exact buffer" {
    const t = std.testing;
    var rbuf: [512]u8 = undefined;
    {
        // A length at the wire maximum is legal but larger than the buffer.
        var r: std.Io.Reader = .fixed(&[_]u8{ 0x00, 0x10, 0x00, 0x00 });
        var rc: CipherState = .plaintext;
        try t.expectError(error.PacketTooLarge, readPacket(&r, &rc, &rbuf));
    }
    {
        // One over it is malformed, whatever the buffer.
        var r: std.Io.Reader = .fixed(&[_]u8{ 0x00, 0x10, 0x00, 0x01 });
        var rc: CipherState = .plaintext;
        try t.expectError(error.ProtocolError, readPacket(&r, &rc, &rbuf));
    }
    {
        // A buffer of exactly the packet's length is enough.
        var out: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        var wc: CipherState = .plaintext;
        try writePacket(&w, &wc, .os, "exact");
        const wire = w.buffered();
        const pkt_len = std.mem.readInt(u32, wire[0..4], .big);
        var r: std.Io.Reader = .fixed(wire);
        var rc: CipherState = .plaintext;
        const pkt = try readPacket(&r, &rc, rbuf[0..pkt_len]);
        try t.expectEqualStrings("exact", pkt.payload);
    }
}

test "readPacket (chacha20-poly1305): the length is judged before the tag, and the bounds are exact" {
    const t = std.testing;
    const km: [32]u8 = @splat(3);
    const kh: [32]u8 = @splat(4);
    const seq: u32 = 5;
    var rbuf: [512]u8 = undefined;
    const cases = [_]struct { len: u32, err: TransportError }{
        .{ .len = 0, .err = error.ProtocolError },
        .{ .len = messages.max_wire_string_len + 1, .err = error.ProtocolError },
        .{ .len = messages.max_wire_string_len, .err = error.PacketTooLarge },
    };
    for (cases) |c| {
        // An encrypted length followed by zeros for the body and the tag: the
        // tag is wrong, so only a length check made BEFORE it can answer.
        var wire: [4 + 64]u8 = @splat(0);
        var plain: [4]u8 = undefined;
        std.mem.writeInt(u32, &plain, c.len, .big);
        ChaCha.xor(wire[0..4], &plain, 0, kh, seqNonce(seq));
        var r: std.Io.Reader = .fixed(&wire);
        var rc: CipherState = .{ .chacha20_poly1305 = .{ .key_main = km, .key_header = kh, .sequence_number = seq } };
        try t.expectError(c.err, readPacket(&r, &rc, &rbuf));
    }
    {
        var wc: CipherState = .{ .chacha20_poly1305 = .{ .key_main = km, .key_header = kh, .sequence_number = seq } };
        var out: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try writePacket(&w, &wc, .os, "exact");
        const wire = w.buffered();
        var r: std.Io.Reader = .fixed(wire);
        var rc: CipherState = .{ .chacha20_poly1305 = .{ .key_main = km, .key_header = kh, .sequence_number = seq } };
        const pkt = try readPacket(&r, &rc, rbuf[0..wire.len]);
        try t.expectEqualStrings("exact", pkt.payload);
    }
}

/// Test-only: seal a raw packet BODY (padding_length ‖ payload ‖ padding,
/// `body.len` = packet_length, nothing checked) under a copy of `cs`, as the
/// peer's `writePacket` would — so a test can hand `readPacket` a packet that
/// authenticates but whose framing is wrong.
fn sealBodyForTest(cs: CipherState, body: []const u8, out: []u8) []const u8 {
    var c = cs;
    const pkt_len: u32 = @intCast(body.len);
    std.mem.writeInt(u32, out[0..4], pkt_len, .big);
    @memcpy(out[4 .. 4 + body.len], body);
    const total = 4 + body.len;
    switch (c) {
        .none => return out[0..total],
        .chacha20_poly1305 => |*st| {
            const nonce = seqNonce(st.sequence_number);
            var lenbytes: [4]u8 = out[0..4].*;
            ChaCha.xor(out[0..4], &lenbytes, 0, st.key_header, nonce);
            ChaCha.xor(out[4..total], out[4..total], 1, st.key_main, nonce);
            var polykey: [32]u8 = undefined;
            ChaCha.stream(&polykey, 0, st.key_main, nonce);
            var tag: [16]u8 = undefined;
            Poly1305.create(&tag, out[0..total], &polykey);
            @memcpy(out[total .. total + 16], &tag);
            return out[0 .. total + 16];
        },
        .aes_ctr_hmac => |*st| {
            var mac: [64]u8 = undefined;
            if (st.etm) {
                ctrXor(st, &st.enc_iv, out[4..total]);
                packetMac(st, st.sequence_number, &.{out[0..total]}, &mac);
            } else {
                packetMac(st, st.sequence_number, &.{out[0..total]}, &mac);
                ctrXor(st, &st.enc_iv, out[0..total]);
            }
            const mlen = st.macLen();
            @memcpy(out[total .. total + mlen], mac[0..mlen]);
            return out[0 .. total + mlen];
        },
        .aes_gcm => |*st| {
            var nonce: [12]u8 = undefined;
            @memcpy(nonce[0..4], &st.fixed_iv);
            std.mem.writeInt(u64, nonce[4..12], st.invocation_counter, .big);
            var tag: [16]u8 = undefined;
            const pt = out[4..total];
            switch (st.ctx) {
                inline else => |*ctx| ctx.encrypt(pt, &tag, pt, out[0..4], nonce),
            }
            @memcpy(out[total .. total + 16], &tag);
            return out[0 .. total + 16];
        },
    }
}

fn readSealedForTest(cs: CipherState, body: []const u8) TransportError![]const u8 {
    const S = struct {
        var wire: [256]u8 = undefined;
        var rbuf: [256]u8 = undefined;
    };
    const w = sealBodyForTest(cs, body, &S.wire);
    var r: std.Io.Reader = .fixed(w);
    var rc = cs;
    const pkt = try readPacket(&r, &rc, &S.rbuf);
    return pkt.payload;
}

fn testCiphers() [5]CipherState {
    return .{
        .plaintext,
        .{ .chacha20_poly1305 = .{ .key_main = @splat(3), .key_header = @splat(4), .sequence_number = 9 } },
        .{ .aes_ctr_hmac = ctr_combos[0] }, // encrypt-and-MAC
        .{ .aes_ctr_hmac = ctr_combos[1] }, // encrypt-then-MAC
        .{ .aes_gcm = .{ .ctx = .{ .aes256 = Aes256Gcm.init(@splat(0x11)) }, .fixed_iv = .{ 1, 2, 3, 4 }, .invocation_counter = 5, .sequence_number = 3 } },
    };
}

test "writePacket: max_write_payload fits the small frame, max_large_payload the large one, under every cipher and MAC; one byte more overflows the costliest" {
    const t = std.testing;
    const S = struct {
        var payload: [max_large_payload + 1]u8 = @splat(0x42);
        var out: [large_frame_len + 64]u8 = undefined;
    };
    // Plaintext, chacha20-poly1305 and AES-GCM, then every AES-CTR key size
    // with every MAC, encrypt-and-MAC and encrypt-then-MAC.
    var all: [5 + ctr_combos.len]CipherState = undefined;
    @memcpy(all[0..5], &testCiphers());
    for (ctr_combos, all[5..]) |c, *d| d.* = .{ .aes_ctr_hmac = c };
    for (all) |cs| {
        var c = cs;
        var w: std.Io.Writer = .fixed(&S.out);
        try writePacket(&w, &c, .os, S.payload[0..max_write_payload]);
        try t.expect(w.buffered().len <= write_frame_len);
        for ([_]usize{ max_write_payload + 1, max_large_payload }) |n| {
            w = .fixed(&S.out);
            try writePacket(&w, &c, .os, S.payload[0..n]);
            try t.expect(w.buffered().len <= large_frame_len);
        }
    }
    // Encrypt-then-MAC with hmac-sha2-512 is the costliest at the edge: one
    // byte over the maximum it needs 19 bytes of padding and overflows.
    for (ctr_combos) |combo| {
        if (!combo.etm or combo.mac != .hmac_sha2_512) continue;
        var c: CipherState = .{ .aes_ctr_hmac = combo };
        var w: std.Io.Writer = .fixed(&S.out);
        try writePacket(&w, &c, .os, S.payload[0..max_write_payload]);
        var w2: std.Io.Writer = .fixed(&S.out);
        try t.expectError(error.PacketTooLarge, writePacket(&w2, &c, .os, S.payload[0 .. max_large_payload + 1]));
    }
    try t.expectEqual(@as(usize, 8107), max_write_payload);
}

test "readPacket: RFC 4253 §6 padding bounds on an authenticated packet, every cipher" {
    // "There MUST be at least four bytes of padding", and the padding cannot
    // be longer than the packet. Each body here authenticates; only the
    // framing inside it is wrong (or right at the edge).
    const t = std.testing;
    for (testCiphers()) |cs| {
        // packet_length 28 keeps encrypt-and-MAC aligned (4 + 28 = 32), 16 the rest.
        const n: usize = if (cs == .aes_ctr_hmac and !cs.aes_ctr_hmac.etm) 28 else 16;
        var body: [28]u8 = @splat(0xab);
        body[0] = 3; // three bytes of padding
        try t.expectError(error.ProtocolError, readSealedForTest(cs, body[0..n]));
        body[0] = 4; // four: the minimum
        try t.expectEqual(n - 5, (try readSealedForTest(cs, body[0..n])).len);
        body[0] = @intCast(n); // padding as long as the packet
        try t.expectError(error.ProtocolError, readSealedForTest(cs, body[0..n]));
        body[0] = @intCast(n - 1); // all padding, empty payload
        try t.expectEqual(@as(usize, 0), (try readSealedForTest(cs, body[0..n])).len);
    }
}

test "readPacket: packet_length bounds are judged before the MAC, and an exact buffer suffices" {
    const t = std.testing;
    const max = messages.max_wire_string_len;
    // Encrypt-then-MAC and GCM send the length in clear: a length and a junk
    // tail. Only a length check made before the MAC answers ProtocolError.
    const clear = [_]CipherState{ testCiphers()[3], testCiphers()[4] };
    for (clear) |cs| {
        for ([_]u32{ 0, 17, max + 16 }) |len| {
            var wire: [4 + 96]u8 = @splat(0x5a);
            std.mem.writeInt(u32, wire[0..4], len, .big);
            var r: std.Io.Reader = .fixed(&wire);
            var rc = cs;
            var rbuf: [256]u8 = undefined;
            try t.expectError(error.ProtocolError, readPacket(&r, &rc, &rbuf));
        }
        {
            // The maximum itself is legal, just larger than this buffer.
            var wire: [4 + 96]u8 = @splat(0x5a);
            std.mem.writeInt(u32, wire[0..4], max, .big);
            var r: std.Io.Reader = .fixed(&wire);
            var rc = cs;
            var rbuf: [256]u8 = undefined;
            try t.expectError(error.PacketTooLarge, readPacket(&r, &rc, &rbuf));
        }
    }
    // Encrypt-and-MAC: the length is inside the first encrypted block.
    {
        const st = ctr_combos[0];
        for ([_]struct { len: u32, err: TransportError }{
            .{ .len = 20, .err = error.ProtocolError }, // 4 + 20 not block-aligned
            .{ .len = max + 12, .err = error.ProtocolError }, // aligned, over the maximum
            .{ .len = 236, .err = error.PacketTooLarge }, // aligned, over this buffer
        }) |c| {
            var wire: [4 + 96]u8 = @splat(0x5a);
            std.mem.writeInt(u32, wire[0..4], c.len, .big);
            var s = st;
            ctrXor(&s, &s.enc_iv, wire[0..16]);
            var r: std.Io.Reader = .fixed(&wire);
            var rc: CipherState = .{ .aes_ctr_hmac = st };
            var rbuf: [128]u8 = undefined;
            try t.expectError(c.err, readPacket(&r, &rc, &rbuf));
        }
    }
    // The smallest aligned lengths are legal: 12 (encrypt-and-MAC), 16 (EtM).
    {
        var body: [16]u8 = @splat(0);
        body[0] = 4;
        try t.expectEqual(@as(usize, 7), (try readSealedForTest(.{ .aes_ctr_hmac = ctr_combos[0] }, body[0..12])).len);
        try t.expectEqual(@as(usize, 11), (try readSealedForTest(.{ .aes_ctr_hmac = ctr_combos[1] }, body[0..16])).len);
    }
    // A buffer of exactly length + MAC (+ length field) is enough; one less is not.
    for (testCiphers()) |cs| {
        var wc = cs;
        var out: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try writePacket(&w, &wc, .os, "exact fit");
        const wire = w.buffered();
        var rbuf: [256]u8 = undefined;
        {
            var r: std.Io.Reader = .fixed(wire);
            var rc = cs;
            const pkt = try readPacket(&r, &rc, rbuf[0..wire.len]);
            try t.expectEqualStrings("exact fit", pkt.payload);
        }
        {
            var r: std.Io.Reader = .fixed(wire);
            var rc = cs;
            // `none` reads only the body into the buffer, the rest the whole wire.
            const need = if (cs == .none) wire.len - 4 else wire.len;
            try t.expectError(error.PacketTooLarge, readPacket(&r, &rc, rbuf[0 .. need - 1]));
        }
    }
}

test "writePacket: a packet fills the large frame exactly, one byte more is PacketTooLarge" {
    // RFC 4253 §6: padding to the cipher's block (8, or 16 for AES), at least
    // four bytes; the frame is length ‖ packet ‖ MAC/tag.
    const t = std.testing;
    const frame = large_frame_len;
    var payload: [frame]u8 = @splat(0x61);
    var out: [frame + 128]u8 = undefined;
    for (testCiphers()) |cs| {
        const block: usize = if (cs == .none or cs == .chacha20_poly1305) 8 else 16;
        const len_aligned = cs == .none or (cs == .aes_ctr_hmac and !cs.aes_ctr_hmac.etm);
        const tail: usize = switch (cs) {
            .none => 0,
            .aes_ctr_hmac => |st| st.macLen(),
            else => 16,
        };
        var exact = false;
        var l: usize = frame - 150;
        while (l <= frame) : (l += 1) {
            const aligned = (if (len_aligned) @as(usize, 4) else 0) + 1 + l;
            var padlen = block - aligned % block;
            if (padlen < 4) padlen += block;
            const want = 4 + 1 + l + padlen + tail;
            var wc = cs;
            var w: std.Io.Writer = .fixed(&out);
            if (writePacket(&w, &wc, .os, payload[0..l])) |_| {
                try t.expectEqual(want, w.buffered().len);
                try t.expect(want <= frame);
                if (want == frame) exact = true;
            } else |e| {
                try t.expectEqual(error.PacketTooLarge, e);
                try t.expect(want > frame);
            }
        }
        // Only the none and encrypt-and-MAC framings can land on 8192 exactly.
        try t.expectEqual(len_aligned, exact);
    }
}

test "stripLeadingZeros: all zeros is empty, a nonzero byte stops it" {
    const t = std.testing;
    try t.expectEqual(@as(usize, 0), stripLeadingZeros(&[_]u8{ 0, 0, 0 }).len);
    try t.expectEqualSlices(u8, &[_]u8{ 1, 0 }, stripLeadingZeros(&[_]u8{ 0, 1, 0 }));
}

test "verifySignature: a raw signature of the wrong size is refused, not copied" {
    const t = std.testing;
    var kb: [256]u8 = undefined;
    var sb: [256]u8 = undefined;
    // ed25519: a 32-byte key with a 63- or 65-byte signature.
    for ([_]usize{ 63, 65 }) |n| {
        var kw: std.Io.Writer = .fixed(&kb);
        try messages.writeString(&kw, "ssh-ed25519");
        try messages.writeString(&kw, &@as([32]u8, @splat(9)));
        var sw: std.Io.Writer = .fixed(&sb);
        try messages.writeString(&sw, "ssh-ed25519");
        var raw: [65]u8 = @splat(1);
        try messages.writeString(&sw, raw[0..n]);
        try t.expectError(error.HostKeyVerificationFailed, verifySignature("ssh-ed25519", kw.buffered(), sw.buffered(), "h"));
    }
    // ecdsa-sha2-nistp256: r or s one byte longer than the curve order.
    for (0..2) |which| {
        var kw: std.Io.Writer = .fixed(&kb);
        try messages.writeString(&kw, "ecdsa-sha2-nistp256");
        try messages.writeString(&kw, "nistp256");
        try messages.writeString(&kw, &@as([65]u8, @splat(4)));
        var inner: [128]u8 = undefined;
        var iw: std.Io.Writer = .fixed(&inner);
        const long: [33]u8 = @splat(0x7f);
        try messages.writeString(&iw, if (which == 0) &long else "\x01");
        try messages.writeString(&iw, if (which == 1) &long else "\x01");
        var sw: std.Io.Writer = .fixed(&sb);
        try messages.writeString(&sw, "ecdsa-sha2-nistp256");
        try messages.writeString(&sw, iw.buffered());
        try t.expectError(error.HostKeyVerificationFailed, verifySignature("ecdsa-sha2-nistp256", kw.buffered(), sw.buffered(), "h"));
    }
}

test "curve25519Kex (client): a reply under another message number is KexFailed, even with a usable Q_S" {
    var q_s: [32]u8 = @splat(0);
    q_s[0] = 9; // the base point: a valid, non-degenerate public value
    var payload_buf: [256]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT));
    try messages.writeString(&pw, "not-a-real-host-key-blob");
    try messages.writeString(&pw, &q_s);
    try messages.writeString(&pw, "not-a-real-signature");
    var none_w: CipherState = .plaintext;
    var reply_buf: [1024]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply_buf);
    try writePacket(&rw, &none_w, .os, pw.buffered());

    var r: std.Io.Reader = .fixed(rw.buffered());
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    try std.testing.expectError(
        error.KexFailed,
        curve25519Kex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
    );
}

test "gexRejectsPeerValue: a shorter value with a larger first byte is still smaller" {
    // p = 0x80000003, p - 1 = 0x80000002: 0xff01 is far below it.
    const p = [_]u8{ 0x80, 0x00, 0x00, 0x03 };
    try std.testing.expect(!gexRejectsPeerValue(&p, &[_]u8{ 0xff, 0x01 }));
    try std.testing.expect(gexRejectsPeerValue(&p, &[_]u8{ 0x80, 0x00, 0x00, 0x02 }));
    try std.testing.expect(!gexRejectsPeerValue(&p, &[_]u8{ 0x80, 0x00, 0x00, 0x01 }));
}

test "beToLimbsCt: bytes above the limb capacity are dropped, not written past it" {
    const v = beToLimbsCt(1, &[_]u8{ 0xaa, 1, 2, 3, 4, 5, 6, 7, 8 });
    try std.testing.expectEqual(@as(u64, 0x0102030405060708), v[0]);
}

test "gexRejectsPeerValue: an empty value is refused; p = 0 does not run the borrow past the front" {
    const t = std.testing;
    try t.expect(gexRejectsPeerValue(&[_]u8{0x0b}, ""));
    try t.expect(!gexRejectsPeerValue(&[_]u8{ 0x00, 0x00 }, &[_]u8{5}));
}

test "gexPow: an output buffer shorter than the result is KexFailed" {
    const p = DhGroup.forName("diffie-hellman-group14-sha256").?.prime;
    const m = try GexMod.fromBytesBE(p);
    var x: [32]u8 = @splat(0x33);
    var small: [16]u8 = undefined;
    try std.testing.expectError(error.KexFailed, gexPow(&m, &[_]u8{2}, &x, &small));
}

test "dhGexKex (client): a group under another message number is KexFailed" {
    const p = DhGroup.forName("diffie-hellman-group14-sha256").?.prime;
    var payload_buf: [600]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(msg_kex_dh_gex_group + 1);
    try messages.writeMpint(&pw, p);
    try messages.writeMpint(&pw, &[_]u8{2});
    var none_w: CipherState = .plaintext;
    var reply_buf: [1024]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply_buf);
    try writePacket(&rw, &none_w, .os, pw.buffered());

    var r: std.Io.Reader = .fixed(rw.buffered());
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    try std.testing.expectError(
        error.KexFailed,
        dhGexKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
    );
}

test "kex_algorithms: the hybrid, then the curves of 384 bits and more, then those of 256 (OpenSSH 10.7, myproposal.h 1.89)" {
    const want = [_][]const u8{
        "mlkem768x25519-sha256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp256",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group16-sha512",
    };
    try std.testing.expectEqual(want.len, kex_algorithms.len);
    for (want, kex_algorithms) |w, got| try std.testing.expectEqualStrings(w, got);
}

test "server_host_key_algorithms: the client's preference is OpenSSH's order for plain keys (10.7, myproposal.h 1.89)" {
    // Spelled out, not derived: the order is the behaviour (RFC 4253 §7.1,
    // the client's order decides among a server's several host keys).
    const want = [_][]const u8{
        "ssh-mldsa44-ed25519",
        "ssh-mldsa87-p384",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "rsa-sha2-512",
        "rsa-sha2-256",
    };
    try std.testing.expectEqual(want.len, server_host_key_algorithms.len);
    for (want, server_host_key_algorithms) |w, got| try std.testing.expectEqualStrings(w, got);
}

test "dhGexKex: the request on the wire is (min 2048, preferred 3072, max gex_max_bits)" {
    // RFC 8270 §4 / OpenSSH `dh_estimate` for a 128-bit cipher: 3072. The
    // expected numbers are literals, not the constants under test.
    var r: std.Io.Reader = .fixed("");
    var out_scratch: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    if (dhGexKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519")) |_| {
        return error.TestUnexpectedResult; // nothing answers: the exchange cannot succeed
    } else |_| {}
    // plaintext packet: uint32 length, byte padding length, payload.
    const pkt = w.buffered();
    try std.testing.expect(pkt.len >= 5 + 13);
    try std.testing.expectEqual(@as(u8, 34), pkt[5]);
    try std.testing.expectEqual(@as(u32, 2048), std.mem.readInt(u32, pkt[6..10], .big));
    try std.testing.expectEqual(@as(u32, 3072), std.mem.readInt(u32, pkt[10..14], .big));
    try std.testing.expectEqual(gex_max_bits, std.mem.readInt(u32, pkt[14..18], .big));
}

fn zeroEntropyIo(vt: *std.Io.VTable) std.Io {
    vt.* = std.Io.failing.vtable.*;
    vt.randomSecure = struct {
        fn f(_: ?*anyopaque, buf: []u8) std.Io.RandomSecureError!void {
            @memset(buf, 0);
        }
    }.f;
    return .{ .userdata = null, .vtable = vt };
}

test "dhGexKex (client): x is never zero, and a server f of 1 is refused" {
    const t = std.testing;
    const p = DhGroup.forName("diffie-hellman-group14-sha256").?.prime;
    var in_buf: [2048]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&in_buf);
    var none_w: CipherState = .plaintext;
    {
        var pb: [600]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(msg_kex_dh_gex_group);
        try messages.writeMpint(&pw, p);
        try messages.writeMpint(&pw, &[_]u8{2});
        try writePacket(&iw, &none_w, .os, pw.buffered());
    }
    {
        var pb: [128]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(msg_kex_dh_gex_reply);
        try messages.writeString(&pw, "not-a-real-host-key-blob");
        try messages.writeMpint(&pw, &[_]u8{1});
        try messages.writeString(&pw, "not-a-real-signature");
        try writePacket(&iw, &none_w, .os, pw.buffered());
    }
    var r: std.Io.Reader = .fixed(iw.buffered());
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    var vt: std.Io.VTable = undefined;
    try t.expectError(
        error.KexFailed,
        dhGexKex(&kr, &r, &w, .single(&none), .{ .io = zeroEntropyIo(&vt) }, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
    );
    // With an all-zero entropy source x is 1, so e = g = 2 (never g^0 = 1).
    var sent: std.Io.Reader = .fixed(w.buffered());
    var rc: CipherState = .plaintext;
    var rbuf: [1024]u8 = undefined;
    _ = try readPacket(&sent, &rc, &rbuf); // GEX_REQUEST
    const init_pkt = try readPacket(&sent, &rc, &rbuf);
    try t.expectEqual(msg_kex_dh_gex_init, init_pkt.payload[0]);
    try t.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 1, 2 }, init_pkt.payload[1..]);
}

test "dhGroupKex (client): the exponent comes from the entropy source and is never zero" {
    const t = std.testing;
    var sent: [3][4 + 1 + group14_prime.len]u8 = undefined;
    var sent_len: [3]usize = undefined;
    var vt: std.Io.VTable = undefined;
    const sources = [_]Entropy{ .{ .io = zeroEntropyIo(&vt) }, .os, .os };
    for (sources, &sent, &sent_len) |entropy, *e, *len| {
        var r: std.Io.Reader = .fixed(""); // no answer: only KEXDH_INIT is looked at
        var out: [1024]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        var none: CipherState = .plaintext;
        var kr: KexResult = .{};
        if (dhGroupKex(&kr, &r, &w, .single(&none), entropy, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "diffie-hellman-group14-sha256", "ssh-ed25519")) |_| {
            return error.TestUnexpectedResult;
        } else |_| {}
        var wire: std.Io.Reader = .fixed(w.buffered());
        var rc: CipherState = .plaintext;
        var rbuf: [1024]u8 = undefined;
        const pkt = try readPacket(&wire, &rc, &rbuf);
        try t.expectEqual(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), pkt.payload[0]);
        len.* = pkt.payload.len - 1;
        @memcpy(e[0..len.*], pkt.payload[1..]);
    }
    // All-zero entropy makes x = 1, so e = g = 2 (never g^0 = 1).
    try t.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 1, 2 }, sent[0][0..sent_len[0]]);
    try t.expect(!std.mem.eql(u8, sent[1][0..sent_len[1]], sent[2][0..sent_len[2]]));
}

test "mlkem768x25519Kex (client): a reply under another message number is KexFailed, even at the right length" {
    var payload_buf: [mlkem_sreply_len + 128]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT));
    try messages.writeString(&pw, "not-a-real-host-key-blob");
    try messages.writeString(&pw, &@as([mlkem_sreply_len]u8, @splat(9)));
    try messages.writeString(&pw, "not-a-real-signature");
    var none_w: CipherState = .plaintext;
    var reply_buf: [mlkem_sreply_len + 256]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply_buf);
    try writePacket(&rw, &none_w, .os, pw.buffered());

    var r: std.Io.Reader = .fixed(rw.buffered());
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    try std.testing.expectError(
        error.KexFailed,
        mlkem768x25519Kex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
    );
}

test "deriveKeyBytes: past one hash block the key is extended by HASH(K || H || K1) (RFC 4253 §7.2)" {
    const t = std.testing;
    const k = "\x00\x00\x00\x01\x05";
    const h: [32]u8 = @splat(0x21);
    const sid: [32]u8 = @splat(0x43);
    var long: [64]u8 = undefined;
    deriveKeyBytes(&long, 'C', k, &h, &sid);
    var k1: [32]u8 = undefined;
    deriveKeyBytes(&k1, 'C', k, &h, &sid);
    try t.expectEqualSlices(u8, &k1, long[0..32]);
    var k2: [32]u8 = undefined;
    var s = Sha256.init(.{});
    s.update(k);
    s.update(&h);
    s.update(&k1);
    s.final(&k2);
    try t.expectEqualSlices(u8, &k2, long[32..64]);
}

test "IdString.set: 255 bytes fit, 256 are refused" {
    var id: IdString = .{};
    const s: [256]u8 = @splat('a');
    try id.set(s[0..255]);
    try std.testing.expectEqual(@as(usize, 255), id.slice().len);
    try std.testing.expectError(error.VersionExchangeFailed, id.set(&s));
}

test "mlkem768x25519Kex (client): an S_REPLY one byte too long is KexFailed" {
    var payload_buf: [mlkem_sreply_len + 128]u8 = undefined;
    var pw: std.Io.Writer = .fixed(&payload_buf);
    try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
    try messages.writeString(&pw, "not-a-real-host-key-blob");
    try messages.writeString(&pw, &@as([mlkem_sreply_len + 1]u8, @splat(9)));
    try messages.writeString(&pw, "not-a-real-signature");
    var none_w: CipherState = .plaintext;
    var reply_buf: [mlkem_sreply_len + 256]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply_buf);
    try writePacket(&rw, &none_w, .os, pw.buffered());

    var r: std.Io.Reader = .fixed(rw.buffered());
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    try std.testing.expectError(
        error.KexFailed,
        mlkem768x25519Kex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
    );
}

test "RFC 10042 client: an S_REPLY of the wrong length or with a point off the curve is KexFailed" {
    for (optional_kex_algorithms) |name| switch (MlkemNist.forName(name).?) {
        inline else => |m| {
            const n = comptime m.sreplyLen();
            // All nines: the right length, and 0x09 is no SEC1 point form.
            for ([_]usize{ n - 1, n + 1, n }) |len| {
                var payload_buf: [n + 128]u8 = undefined;
                var pw: std.Io.Writer = .fixed(&payload_buf);
                try pw.writeByte(@backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY));
                try messages.writeString(&pw, "not-a-real-host-key-blob");
                const reply: [n + 1]u8 = @splat(9);
                try messages.writeString(&pw, reply[0..len]);
                try messages.writeString(&pw, "not-a-real-signature");
                var none_w: CipherState = .plaintext;
                var reply_buf: [n + 256]u8 = undefined;
                var rw: std.Io.Writer = .fixed(&reply_buf);
                try writePacket(&rw, &none_w, .os, pw.buffered());

                var r: std.Io.Reader = .fixed(rw.buffered());
                var out_scratch: [8192]u8 = undefined;
                var w: std.Io.Writer = .fixed(&out_scratch);
                var none: CipherState = .plaintext;
                var kr: KexResult = .{};
                try std.testing.expectError(
                    error.KexFailed,
                    mlkemNistKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, name, "ssh-ed25519"),
                );
            }
        },
    };
}

test "Transport.deinit is safe to call twice, with a half-read re-exchange queue" {
    const gpa = std.testing.allocator;
    var tr = Transport.init(undefined, undefined);
    tr.gpa = gpa;
    for (0..2) |_| {
        const p = try gpa.dupe(u8, &[_]u8{ 94, 0, 0, 0, 0 });
        try tr.pending.append(gpa, .{ .payload = p, .seq = 1 });
        tr.pending_bytes += p.len;
    }
    // As popPending leaves it after the first of two: freed, head advanced.
    gpa.free(tr.pending.items[0].payload);
    tr.pending_bytes -= 5;
    tr.pending_head = 1;
    tr.deinit();
    try std.testing.expectEqual(@as(usize, 0), tr.pending_bytes);
    tr.deinit();
    try std.testing.expectEqual(@as(usize, 0), tr.pending_head);
}

test "finishKex restarts the rekey counters" {
    var tr = Transport.init(undefined, undefined);
    tr.gpa = std.testing.allocator;
    tr.rekey_limit_packets = 3;
    tr.packets_since_kex = 5;
    tr.bytes_since_kex = 5;
    tr.finishKex();
    try std.testing.expectEqual(@as(u32, 0), tr.packets_since_kex);
    try std.testing.expectEqual(@as(u64, 0), tr.bytes_since_kex);
    try std.testing.expect(!tr.wantsRekey());
}

test "rekey answers an unrecognized message with UNIMPLEMENTED instead of queueing it" {
    const t = std.testing;
    const gpa = t.allocator;
    var wire: [128]u8 = undefined;
    const framed = try framePlain(&wire, &.{&[_]u8{ 254, 1, 2, 3 }}); // then end of input
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    try t.expectError(error.EndOfStream, tr.rekey());
    try t.expectEqual(@as(usize, 0), tr.pending.items.len);
    // Our KEXINIT, then UNIMPLEMENTED naming sequence number 0.
    var sr: std.Io.Reader = .fixed(sink.buffered());
    var rc: CipherState = .plaintext;
    var buf: [2048]u8 = undefined;
    try t.expectEqual(@as(u8, @backingInt(messages.MessageType.SSH_MSG_KEXINIT)), (try readPacket(&sr, &rc, &buf)).payload[0]);
    const un = try readPacket(&sr, &rc, &buf);
    try t.expectEqualSlices(u8, &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 0 }, un.payload);
}

test "rekey: a peer answering our KEXINIT with UNIMPLEMENTED keeps the current keys" {
    const t = std.testing;
    const gpa = t.allocator;
    var wire: [128]u8 = undefined;
    // One UNIMPLEMENTED about another packet (skipped), one about ours.
    const framed = try framePlain(&wire, &.{
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 7 },
        &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 0 },
    });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    tr.kex_count = 1;
    tr.packets_since_kex = 9;
    try tr.rekey();
    try t.expectEqual(@as(usize, r.end), r.seek);
    try t.expectEqual(@as(u32, 1), tr.kex_count);
    try t.expectEqual(@as(u32, 0), tr.packets_since_kex);
    try t.expectEqual(@as(?u32, 0), tr.peer_unimplemented);
    try t.expect(!tr.in_kex);
}

test "rekey: UNIMPLEMENTED ends the connection where no peer may refuse a re-exchange" {
    const t = std.testing;
    const gpa = t.allocator;
    const unimplemented = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_UNIMPLEMENTED), 0, 0, 0, 0 };
    const success = [_]u8{@backingInt(messages.MessageType.SSH_MSG_USERAUTH_SUCCESS)};
    const Case = enum { server, success_read, success_queued };
    for ([_]Case{ .server, .success_read, .success_queued }) |case| {
        var wire: [128]u8 = undefined;
        const framed = try framePlain(&wire, switch (case) {
            .server => &.{&unimplemented},
            // The sequence number of our KEXINIT is 0 in both client cases.
            else => &.{ &success, &unimplemented },
        });
        var r: std.Io.Reader = .fixed(framed);
        var sink_buf: [4096]u8 = undefined;
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = Transport.init(&r, &sink);
        tr.gpa = gpa;
        defer tr.deinit();
        tr.kex_count = 1;
        if (case == .server) tr.role = .server;
        if (case == .success_read) {
            var buf: [256]u8 = undefined;
            const pkt = try tr.recvPacket(&buf);
            try t.expectEqualSlices(u8, &success, pkt.payload);
        }
        try t.expectError(error.KexFailed, tr.rekey());
        try t.expectEqual(@as(u32, 1), tr.kex_count);
        // Dead from here on: nothing more goes out or comes in.
        const sent = sink.end;
        var rbuf: [256]u8 = undefined;
        try t.expectError(error.KexFailed, tr.sendPacket(&success));
        try t.expectError(error.KexFailed, tr.sendPacketUnflushed(&success));
        try t.expectError(error.KexFailed, tr.sendUnimplemented(0));
        try t.expectError(error.KexFailed, tr.recvPacket(&rbuf));
        try t.expectError(error.KexFailed, tr.rekey());
        try t.expectEqual(sent, sink.end);
    }
}

test "rekey: DISCONNECT while waiting for the peer's KEXINIT is PeerDisconnected, the queue kept" {
    const t = std.testing;
    const gpa = t.allocator;
    var wire: [128]u8 = undefined;
    const data = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_DATA), 0, 0, 0, 0 };
    const framed = try framePlain(&wire, &.{ &data, &[_]u8{ @backingInt(messages.MessageType.SSH_MSG_DISCONNECT), 0, 0, 0, 11 } });
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    tr.kex_count = 1;
    try t.expectError(error.PeerDisconnected, tr.rekey());
    var buf: [256]u8 = undefined;
    try t.expectEqualSlices(u8, &data, (try tr.recvPacket(&buf)).payload);
}

test "msgType: an empty payload is message 0; magnitudeBits: an empty magnitude has 0 bits" {
    try std.testing.expectEqual(@as(u8, 0), msgType(.{ .packet_length = 5, .padding_length = 4, .payload = "", .padding = "", .mac = "" }));
    try std.testing.expectEqual(@as(usize, 0), magnitudeBits(""));
}

test "verifySignature: an ed25519 key blob of the wrong size is refused, not copied" {
    var kb: [128]u8 = undefined;
    var sb: [128]u8 = undefined;
    for ([_]usize{ 31, 33 }) |n| {
        var kw: std.Io.Writer = .fixed(&kb);
        try messages.writeString(&kw, "ssh-ed25519");
        const key: [33]u8 = @splat(9);
        try messages.writeString(&kw, key[0..n]);
        var sw: std.Io.Writer = .fixed(&sb);
        try messages.writeString(&sw, "ssh-ed25519");
        try messages.writeString(&sw, &@as([64]u8, @splat(1)));
        try std.testing.expectError(error.HostKeyVerificationFailed, verifySignature("ssh-ed25519", kw.buffered(), sw.buffered(), "h"));
    }
}

fn expectKexFailedOn(comptime method: enum { x25519, ecdh_p256, dh14 }, reply_payload: []const u8) !void {
    var none_w: CipherState = .plaintext;
    var reply_buf: [2048]u8 = undefined;
    var rw: std.Io.Writer = .fixed(&reply_buf);
    try writePacket(&rw, &none_w, .os, reply_payload);
    var r: std.Io.Reader = .fixed(rw.buffered());
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    const res = switch (method) {
        .x25519 => curve25519Kex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
        .ecdh_p256 => ecdhNistKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ecdh-sha2-nistp256", "ssh-ed25519"),
        .dh14 => dhGroupKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "diffie-hellman-group14-sha256", "ssh-ed25519"),
    };
    try std.testing.expectError(error.KexFailed, res);
}

test "KEX replies (client): a wrong message number or a wrong-size Q_S is KexFailed before any host-key work" {
    var kp = try EcdhNistKeyPair(.p256).generate(.os);
    defer kp.zeroize();
    var q25519: [33]u8 = @splat(0);
    q25519[0] = 9;
    const cases = .{
        .{ .x25519, @backingInt(messages.MessageType.SSH_MSG_KEXDH_REPLY), q25519[0..31], false },
        .{ .ecdh_p256, @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), kp.public[0..], false },
        .{ .dh14, @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), &[_]u8{2}, true },
    };
    inline for (cases) |c| {
        var pb: [512]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(c[1]);
        try messages.writeString(&pw, "not-a-real-host-key-blob");
        if (c[3]) try messages.writeMpint(&pw, c[2]) else try messages.writeString(&pw, c[2]);
        try messages.writeString(&pw, "not-a-real-signature");
        try expectKexFailedOn(c[0], pw.buffered());
    }
}

test "dhPowModPrime: an exponent longer than the group or an output shorter than the result is KexFailed" {
    const p = DhGroup.forName("diffie-hellman-group14-sha256").?.prime;
    var big: [512]u8 = undefined;
    const x: [257]u8 = @splat(0x11);
    try std.testing.expectError(error.KexFailed, dhPowModPrime(p, &[_]u8{2}, &x, &big));
    var small: [16]u8 = undefined;
    try std.testing.expectError(error.KexFailed, dhPowModPrime(p, &[_]u8{2}, x[0..32], &small));
}

test "dhGexKex (client): a group below the bit range or with g = 1 is KexFailed" {
    const p14 = DhGroup.forName("diffie-hellman-group14-sha256").?.prime;
    var p1024: [128]u8 = p14[0..128].*;
    p1024[127] |= 1;
    for ([_][]const u8{ &p1024, p14 }, [_][]const u8{ &[_]u8{2}, &[_]u8{1} }) |p, g| {
        var pb: [600]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(msg_kex_dh_gex_group);
        try messages.writeMpint(&pw, p);
        try messages.writeMpint(&pw, g);
        var none_w: CipherState = .plaintext;
        var reply_buf: [1024]u8 = undefined;
        var rw: std.Io.Writer = .fixed(&reply_buf);
        try writePacket(&rw, &none_w, .os, pw.buffered());
        var r: std.Io.Reader = .fixed(rw.buffered());
        var out_scratch: [8192]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_scratch);
        var none: CipherState = .plaintext;
        var kr: KexResult = .{};
        try std.testing.expectError(
            error.KexFailed,
            dhGexKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
        );
    }
}

test "dhGexKex (client): a reply under another message number is KexFailed" {
    const p = DhGroup.forName("diffie-hellman-group14-sha256").?.prime;
    var in_buf: [2048]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&in_buf);
    var none_w: CipherState = .plaintext;
    {
        var pb: [600]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(msg_kex_dh_gex_group);
        try messages.writeMpint(&pw, p);
        try messages.writeMpint(&pw, &[_]u8{2});
        try writePacket(&iw, &none_w, .os, pw.buffered());
    }
    {
        var pb: [128]u8 = undefined;
        var pw: std.Io.Writer = .fixed(&pb);
        try pw.writeByte(msg_kex_dh_gex_reply + 1);
        try messages.writeString(&pw, "not-a-real-host-key-blob");
        try messages.writeMpint(&pw, &[_]u8{2});
        try messages.writeString(&pw, "not-a-real-signature");
        try writePacket(&iw, &none_w, .os, pw.buffered());
    }
    var r: std.Io.Reader = .fixed(iw.buffered());
    var out_scratch: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_scratch);
    var none: CipherState = .plaintext;
    var kr: KexResult = .{};
    try std.testing.expectError(
        error.KexFailed,
        dhGexKex(&kr, &r, &w, .single(&none), .os, "I_C", "I_S", "V_C", "V_S", unreachable_policy, "ssh-ed25519"),
    );
}

test "rekey while an exchange runs is a no-op" {
    var sink_buf: [64]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(undefined, &sink);
    tr.gpa = std.testing.allocator;
    tr.in_kex = true;
    try tr.rekey();
    try std.testing.expectEqual(@as(usize, 0), sink.buffered().len);
}

test "popPending: the queue compacts once drained; a payload exactly the buffer's size fits" {
    const t = std.testing;
    const gpa = t.allocator;
    var tr = Transport.init(undefined, undefined);
    tr.gpa = gpa;
    defer tr.deinit();
    for (0..2) |_| {
        const p = try gpa.dupe(u8, &[_]u8{ 94, 0, 0, 0, 0 });
        try tr.pending.append(gpa, .{ .payload = p, .seq = 1 });
        tr.pending_bytes += p.len;
    }
    var buf: [5]u8 = undefined;
    _ = try tr.recvPacket(&buf);
    try t.expectEqual(@as(usize, 2), tr.pending.items.len);
    _ = try tr.recvPacket(&buf);
    try t.expectEqual(@as(usize, 0), tr.pending.items.len);
    try t.expectEqual(@as(usize, 0), tr.pending_head);
}

test "buildKexInit: a re-exchange offers every configured method even without strict KEX" {
    const t = std.testing;
    const gpa = t.allocator;
    var tr = Transport.init(undefined, undefined);
    tr.offer_strict_kex = false;
    const payload = try tr.buildKexInit(gpa, .rekey);
    defer gpa.free(payload);
    var r: std.Io.Reader = .fixed(payload[1..]);
    var ki = try KexInit.decode(gpa, &r);
    defer ki.deinit(gpa);
    try t.expectEqual(tr.algorithms.kex.len, ki.kex_algorithms.len);
}

test "sendDisconnect: a description over 256 bytes is cut to 256" {
    const t = std.testing;
    var sink_buf: [1024]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(undefined, &sink);
    const long: [300]u8 = @splat('d');
    try tr.sendDisconnect(std.enums.values(messages.DisconnectReason)[0], &long);
    var r: std.Io.Reader = .fixed(sink.buffered());
    var rc: CipherState = .plaintext;
    var buf: [1024]u8 = undefined;
    const pkt = try readPacket(&r, &rc, &buf);
    try t.expectEqual(@as(u32, 256), std.mem.readInt(u32, pkt.payload[5..9], .big));
}

test "rekey: a key-exchange message before the peer's KEXINIT is a protocol error, not queued" {
    const t = std.testing;
    const gpa = t.allocator;
    var wire: [128]u8 = undefined;
    const framed = try framePlain(&wire, &.{&[_]u8{ @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT), 0, 0, 0, 0 }});
    var r: std.Io.Reader = .fixed(framed);
    var sink_buf: [4096]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    tr.gpa = gpa;
    defer tr.deinit();
    try t.expectError(error.ProtocolError, tr.rekey());
    try t.expectEqual(@as(usize, 0), tr.pending.items.len);
}

test "popPending: a queued payload larger than the caller's buffer is PacketTooLarge" {
    const gpa = std.testing.allocator;
    var tr = Transport.init(undefined, undefined);
    tr.gpa = gpa;
    defer tr.deinit();
    const p = try gpa.dupe(u8, &[_]u8{ 94, 0, 0, 0, 0 });
    try tr.pending.append(gpa, .{ .payload = p, .seq = 1 });
    tr.pending_bytes += p.len;
    var buf: [4]u8 = undefined;
    try std.testing.expectError(error.PacketTooLarge, tr.recvPacket(&buf));
}

test "buildKexInit refuses a bad configuration itself (a re-exchange never passed clientHandshake's check)" {
    const gpa = std.testing.allocator;
    var tr = Transport.init(undefined, undefined);
    tr.algorithms.kex = &.{};
    if (tr.buildKexInit(gpa, .rekey)) |p| {
        gpa.free(p);
        return error.TestUnexpectedResult;
    } else |_| {}
}

test "clientHandshake: a first packet that is not KEXINIT is a protocol error, even when its body would parse as one" {
    const t = std.testing;
    const gpa = t.allocator;
    var kb: [1024]u8 = undefined;
    var kw: std.Io.Writer = .fixed(&kb);
    const ki = kexInitFor(&compression_algorithms);
    try ki.encode(&kw);
    const body = kw.buffered();
    body[0] = @backingInt(messages.MessageType.SSH_MSG_KEXDH_INIT);
    var in: [2048]u8 = undefined;
    var iw: std.Io.Writer = .fixed(&in);
    try iw.writeAll("SSH-2.0-peer\r\n");
    var none: CipherState = .plaintext;
    try writePacket(&iw, &none, .os, body);
    var r: std.Io.Reader = .fixed(iw.buffered());
    var sink_buf: [8192]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr = Transport.init(&r, &sink);
    defer tr.deinit();
    try t.expectError(error.ProtocolError, tr.clientHandshake(gpa, unreachable_policy));
}

test "isRecognized: the userauth method range is 60..79 inclusive" {
    try std.testing.expect(isRecognized(79));
    try std.testing.expect(!isRecognized(254));
}

test "connectInto: builds the transport in the caller's slot, and cleans it up on failure" {
    const t = std.testing;
    const flood: [300]u8 = @splat('A'); // an identification line over 255 bytes
    var r: std.Io.Reader = .fixed(&flood);
    var sink_buf: [512]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var tr: Transport = undefined;
    try t.expectError(error.VersionExchangeFailed, connectInto(&tr, &r, &sink, t.allocator, unreachable_policy));
    try t.expectEqual(&r, tr.reader);
    try t.expect(tr.read_cipher == .none);
}

test "KexResult.zeroize and EcdhNistKeyPair.zeroize clear every secret byte" {
    var r: KexResult = .{};
    @memset(&r.shared_secret, 0x5a);
    @memset(&r.k_enc, 0x5a);
    r.zeroize();
    try std.testing.expect(std.mem.allEqual(u8, &r.shared_secret, 0));
    try std.testing.expect(std.mem.allEqual(u8, &r.k_enc, 0));

    const Kp = EcdhNistKeyPair(.p256);
    var s: [32]u8 = @splat(0x11);
    var kp = Kp.fromScalar(s) orelse return error.TestUnexpectedNull;
    s = @splat(0);
    kp.zeroize();
    try std.testing.expect(std.mem.allEqual(u8, &kp.secret, 0));
}

test "Transport.deinit leaves no byte of either cipher state behind" {
    var tr = Transport.init(undefined, undefined);
    @memset(std.mem.asBytes(&tr.read_cipher), 0x5a);
    @memset(std.mem.asBytes(&tr.write_cipher), 0x5a);
    tr.deinit();
    try std.testing.expectEqual(@as(?usize, null), std.mem.findScalar(u8, std.mem.asBytes(&tr.read_cipher), 0x5a));
    try std.testing.expectEqual(@as(?usize, null), std.mem.findScalar(u8, std.mem.asBytes(&tr.write_cipher), 0x5a));
}

test "installCipher before the first exchange is KexFailed, the slot untouched (no-panic sweep)" {
    var tr = Transport.init(undefined, undefined);
    var kr: KexResult = .{};
    @memset(&kr.shared_secret, 0x31);
    try std.testing.expectError(error.KexFailed, tr.installCipher(.read, "aes256-ctr", "hmac-sha2-512", .s2c, &kr));
    try std.testing.expect(tr.read_cipher == .none);
}

/// Leave 16 KiB of non-zero bytes below the caller's frame.
noinline fn dirtyStackForTest() void {
    var b: [16 * 1024]u8 = undefined;
    const p: [*]volatile u8 = &b;
    for (0..b.len) |i| p[i] = @truncate(i *% 0x9d + 0x5b);
}

test "installCipher: the union bytes past the installed arm are zero, not stack leftovers" {
    // chacha20-poly1305's arm is far smaller than the union: before the fix
    // the rest of the installed state was whatever the install frame held
    // (return addresses and pointers in the 2026-12-05 stack probe).
    var tr = Transport.init(undefined, undefined);
    var kr: KexResult = .{};
    @memset(&kr.shared_secret, 0x31);
    @memset(kr.exchange_hash[0..32], 0x32);
    tr.session_id = SessionId.from(kr.hash());
    dirtyStackForTest();
    try tr.installCipher(.write, "chacha20-poly1305@openssh.com", null, .s2c, &kr);
    var want: CipherState = undefined;
    @memset(std.mem.asBytes(&want), 0);
    try buildCipherInto(&want, "chacha20-poly1305@openssh.com", null, .s2c, &kr, tr.session_id.?.slice(), 0);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&want), std.mem.asBytes(&tr.write_cipher));
}

test "installCipher: a larger old state leaves no byte in the slot past the new arm" {
    // The slot is overwritten whole: the previous aes-ctr state (a bigger arm
    // than chacha20-poly1305's) must not show through behind the new one.
    var tr = Transport.init(undefined, undefined);
    var kr: KexResult = .{};
    @memset(&kr.shared_secret, 0x31);
    @memset(kr.exchange_hash[0..32], 0x32);
    tr.session_id = SessionId.from(kr.hash());
    var old: CipherState = undefined;
    @memset(std.mem.asBytes(&old), 0xee);
    old = .{ .aes_ctr_hmac = .{
        .enc_key = @splat(0x77),
        .key_bits = .aes256,
        .enc_iv = @splat(0x78),
        .mac_key = @splat(0x79),
        .mac = .hmac_sha2_512,
        .etm = true,
        .sequence_number = 0,
        .cbc = false,
    } };
    tr.write_cipher = old;
    try tr.installCipher(.write, "chacha20-poly1305@openssh.com", null, .s2c, &kr);
    var want: CipherState = undefined;
    @memset(std.mem.asBytes(&want), 0);
    try buildCipherInto(&want, "chacha20-poly1305@openssh.com", null, .s2c, &kr, tr.session_id.?.slice(), 0);
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&want), std.mem.asBytes(&tr.write_cipher));
}

test "installCipher: every arm continues the old sequence number, strict KEX restarts it at 0" {
    // RFC 4253 §6.4 / OpenSSH strict KEX: a rekey keeps the packet counter,
    // the strict initial exchange resets it.
    const names = [_]struct { []const u8, ?[]const u8 }{
        .{ "chacha20-poly1305@openssh.com", null },
        .{ "aes256-gcm@openssh.com", null },
        .{ "aes128-gcm@openssh.com", null },
        .{ "aes256-ctr", "hmac-sha2-256" },
        .{ "aes128-cbc", "hmac-sha2-256" },
    };
    var kr: KexResult = .{};
    @memset(&kr.shared_secret, 0x31);
    @memset(kr.exchange_hash[0..32], 0x32);
    for (names) |n| {
        for ([_]bool{ false, true }) |strict| {
            var tr = Transport.init(undefined, undefined);
            tr.session_id = SessionId.from(kr.hash());
            tr.strict_kex = strict;
            tr.write_cipher = .{ .chacha20_poly1305 = .{ .key_main = @splat(1), .key_header = @splat(2), .sequence_number = 9 } };
            try tr.installCipher(.write, n[0], n[1], .c2s, &kr);
            try std.testing.expectEqual(@as(u32, if (strict) 0 else 9), tr.write_cipher.sequenceNumber());
        }
    }
}

test "installCipher: an unknown cipher name is UnsupportedAlgorithm and the slot is untouched" {
    var tr = Transport.init(undefined, undefined);
    var kr: KexResult = .{};
    @memset(&kr.shared_secret, 0x31);
    @memset(kr.exchange_hash[0..32], 0x32);
    tr.session_id = SessionId.from(kr.hash());
    try std.testing.expectError(error.UnsupportedAlgorithm, tr.installCipher(.read, "aes999-gcm@openssh.com", null, .s2c, &kr));
    try std.testing.expect(tr.read_cipher == .none);
}

test "writePacket: a payload larger than the frame is PacketTooLarge before any length cast (no-panic sweep)" {
    // Larger than `large_frame_len` under every cipher arm: the up-front
    // check refuses it; nothing is written.
    var big: [large_frame_len + 1]u8 = @splat(0);
    var out: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    var c: CipherState = .{ .none = .{} };
    try std.testing.expectError(error.PacketTooLarge, writePacket(&w, &c, .os, &big));
    try std.testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "installCipher: the replaced state's key bytes do not survive in the slot" {
    var tr = Transport.init(undefined, undefined);
    var kr: KexResult = .{};
    @memset(&kr.shared_secret, 0x31);
    @memset(kr.exchange_hash[0..32], 0x32);
    tr.session_id = SessionId.from(kr.hash());
    // The largest state first (AES-256 key, IV and a 64-byte HMAC key),
    // then the smallest: no 16-byte window of the old state may remain.
    try tr.installCipher(.read, "aes256-ctr", "hmac-sha2-512", .s2c, &kr);
    const old = tr.read_cipher;
    const ob = std.mem.asBytes(&old);
    @memset(&kr.shared_secret, 0x41);
    try tr.installCipher(.read, "chacha20-poly1305@openssh.com", null, .s2c, &kr);
    const nb = std.mem.asBytes(&tr.read_cipher);
    var i: usize = 0;
    while (i + 16 <= ob.len) : (i += 1) {
        const w = ob[i..][0..16];
        // Key material only: a window of fewer than 8 distinct bytes is a
        // length, a tag or padding.
        var seen: [256]bool = @splat(false);
        var distinct: usize = 0;
        for (w) |b| {
            if (!seen[b]) distinct += 1;
            seen[b] = true;
        }
        if (distinct < 8) continue;
        if (std.mem.find(u8, nb, w)) |at| {
            std.debug.print("old state bytes {d}.. found at {d}\n", .{ i, at });
            return error.TestUnexpectedResidue;
        }
    }
}

test "rekey: what a re-exchange queues is bounded at max_pending_bytes and max_pending_packets, inclusive" {
    const t = std.testing;
    const gpa = t.allocator;
    const close = [_]u8{ @backingInt(messages.MessageType.SSH_MSG_CHANNEL_CLOSE), 0, 0, 0, 0 };
    var wire: [128]u8 = undefined;
    const framed = try framePlain(&wire, &.{&close}); // then end of input
    var sink_buf: [4096]u8 = undefined;
    // Bytes: exactly max_pending_bytes queued is fine, one more is refused.
    for ([_]usize{ 5, 4 }) |room| {
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = Transport.init(&r, &sink);
        tr.gpa = gpa;
        defer tr.deinit();
        tr.pending_bytes = max_pending_bytes - room;
        if (room == 5) {
            try t.expectError(error.EndOfStream, tr.rekey());
            try t.expectEqual(@as(usize, 1), tr.pending.items.len);
        } else {
            try t.expectError(error.ProtocolError, tr.rekey());
        }
    }
    // Packets: max_pending_packets - 1 waiting, one more is queued; with
    // max_pending_packets waiting it is refused.
    for ([_]usize{ max_pending_packets - 1, max_pending_packets }) |waiting| {
        var r: std.Io.Reader = .fixed(framed);
        var sink: std.Io.Writer = .fixed(&sink_buf);
        var tr = Transport.init(&r, &sink);
        tr.gpa = gpa;
        defer tr.deinit();
        for (0..waiting) |_| try tr.pending.append(gpa, .{ .payload = @constCast(&[_]u8{}), .seq = 0 });
        if (waiting < max_pending_packets) {
            try t.expectError(error.EndOfStream, tr.rekey());
            try t.expectEqual(waiting + 1, tr.pending.items.len);
        } else {
            try t.expectError(error.ProtocolError, tr.rekey());
        }
    }
}

// Dead-stack probes of two transport entry points no key-exchange probe
// reaches with a secret (whole-module mutation audit): the
// handshake sends only plaintext packets (so `writePacket` never encrypts
// under a probe there), and it derives through `buildCipher`, not the public
// `deriveKeys`.
const tp_probe = struct {
    const sp = @import("testkit").stackprobe;
    const P = sp.Probe(.{ .window = 128 * 1024 });
    var cipher: CipherState = .plaintext;
    var out: [4096]u8 = undefined;
    var payload: [256]u8 = undefined;
    var derived: DerivedKeys = undefined;
    var k: [32]u8 = undefined;
    var h: [32]u8 = undefined;
    fn write() TransportError!void {
        var w: std.Io.Writer = .fixed(&out);
        return writePacket(&w, &cipher, .os, &payload);
    }
    fn derive() void {
        deriveKeys(&derived, &k, &h, &h);
    }
};

test "STACKPROBE: writePacket (chacha20-poly1305, aes256-gcm) and deriveKeys leave no key or plaintext residue" {
    try tp_probe.sp.skipUnlessOptimized();
    var kr: KexResult = .{};
    std.crypto.hash.sha2.Sha256.hash("ssh probe K", &kr.shared_secret, .{});
    std.crypto.hash.sha2.Sha256.hash("ssh probe H", kr.exchange_hash[0..32], .{});
    std.crypto.hash.sha2.Sha512.hash("ssh probe payload", tp_probe.payload[0..64], .{});
    for (1..4) |i| @memcpy(tp_probe.payload[i * 64 ..][0..64], tp_probe.payload[0..64]);
    inline for (.{ "chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com" }) |name| {
        tp_probe.cipher = try buildCipher(name, null, .c2s, &kr, kr.hash(), 0);
        _ = try tp_probe.P.run("writePacket " ++ name, tp_probe.write, .{}, &.{ &tp_probe.payload, std.mem.asBytes(&tp_probe.cipher) }, .{});
    }
    tp_probe.k = kr.shared_secret;
    tp_probe.h = kr.exchange_hash[0..32].*;
    _ = try tp_probe.P.run("deriveKeys", tp_probe.derive, .{}, &.{ &tp_probe.k, std.mem.asBytes(&tp_probe.derived) }, .{});
}

test "verifyCertHostSignature: the cert type and the signature name are checked against the negotiated certificate algorithm" {
    const t = std.testing;
    const gpa = t.allocator;
    const ca: srv.HostKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x61)) };
    const hk: srv.HostKey = .{ .ed25519 = try std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x62)) };
    const hb = try hk.publicBlob(gpa);
    defer gpa.free(hb);
    const cert = try certs.sign(gpa, try keys.PublicKey.parse(hb), .{ .nonce = "n", .cert_type = .host, .principals = &.{"p"} }, &ca, null);
    defer gpa.free(cert);
    const h = "exchange hash H";
    const sig = try hk.signWithHash(gpa, h, null);
    defer gpa.free(sig);
    const alg = certs.algorithmFor("ssh-ed25519-cert-v01@openssh.com").?;
    const cert_type = "ssh-ed25519-cert-v01@openssh.com";
    var failure: HostKeyFailure = .bad_signature;
    const pol: HostKeyPolicy = .{ .verifier = undefined, .failure = &failure };
    // The good case.
    try verifyCertHostSignature(pol, alg, cert_type, cert, sig, h);
    // K_S of another type than the negotiated certificate algorithm.
    try t.expectError(error.HostKeyVerificationFailed, verifyCertHostSignature(pol, alg, "ssh-ed25519", cert, sig, h));
    try t.expect(failure == .algorithm_mismatch);
    // A signature blob naming another algorithm than the certified key's.
    failure = .bad_signature;
    var other: [128]u8 = undefined;
    var ow: std.Io.Writer = .fixed(&other);
    try messages.writeString(&ow, "ssh-rsa");
    try messages.writeString(&ow, sig[4 + "ssh-ed25519".len + 4 ..]);
    try t.expectError(error.HostKeyVerificationFailed, verifyCertHostSignature(pol, alg, cert_type, cert, ow.buffered(), h));
    try t.expect(failure == .algorithm_mismatch);
    // A signature by another key under the right name.
    const bad = try ca.signWithHash(gpa, h, null);
    defer gpa.free(bad);
    try t.expectError(error.HostKeyVerificationFailed, verifyCertHostSignature(pol, alg, cert_type, cert, bad, h));
    try t.expect(failure == .bad_signature);
}

// ── legacy opt-ins (insecure_*) ─────────────────────────────────────────────

test "insecure algorithms: in the supported ceiling, in no default list" {
    const t = std.testing;
    const pairs = .{
        .{ &insecure_kex_algorithms, &kex_algorithms, &supported_kex_algorithms },
        .{ &insecure_encryption_algorithms, &encryption_algorithms, &supported_encryption_algorithms },
        .{ &insecure_mac_algorithms, &mac_algorithms, &supported_mac_algorithms },
        .{ &insecure_host_key_algorithms, &server_host_key_algorithms, &supported_host_key_algorithms },
    };
    inline for (pairs) |p| {
        for (p[0]) |name| {
            try t.expect(canonicalName(p[1], name) == null);
            try t.expect(canonicalName(p[2], name) != null);
        }
    }
    // The RFC 10042 hybrids: supported, and no default either.
    for (optional_kex_algorithms) |name| {
        try t.expect(canonicalName(&kex_algorithms, name) == null);
        try t.expect(canonicalName(&supported_kex_algorithms, name) != null);
        try t.expect(MlkemNist.forName(name) != null);
    }
    try (Algorithms{ .kex = &optional_kex_algorithms }).validate();
    // A default `Algorithms` validates and offers none of them; naming them
    // explicitly is accepted.
    try (Algorithms{}).validate();
    try (Algorithms{
        .kex = &insecure_kex_algorithms,
        .ciphers = &insecure_encryption_algorithms,
        .macs = &insecure_mac_algorithms,
        .host_keys = &insecure_host_key_algorithms,
    }).validate();
    // `ssh-rsa` is a host-key name only: `publickey` userauth's gate refuses it.
    try t.expect(keyBlobTypeFor("ssh-rsa") == null);
    try t.expect(canonicalName(&public_key_algorithms, "ssh-rsa") == null);
    // Removed upstream and not implemented here (SPEC § Compared with).
    const absent = [_][]const u8{ "ssh-dss", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "hmac-md5" };
    for (absent) |name| try t.expectError(error.UnsupportedAlgorithm, (Algorithms{ .ciphers = &.{name} }).validate());
}

test "legacy KEX names: SHA-1 digest, the right group, GEX by name" {
    const t = std.testing;
    const g1 = DhGroup.forName("diffie-hellman-group1-sha1").?;
    try t.expectEqual(KexDigest.sha1, g1.digest());
    try t.expectEqual(@as(usize, 128), g1.prime.len);
    const g14s1 = DhGroup.forName("diffie-hellman-group14-sha1").?;
    try t.expectEqual(KexDigest.sha1, g14s1.digest());
    try t.expectEqualSlices(u8, &group14_prime, g14s1.prime);
    try t.expectEqual(KexDigest.sha256, DhGroup.forName("diffie-hellman-group14-sha256").?.digest());
    try t.expectEqual(KexDigest.sha512, DhGroup.forName("diffie-hellman-group16-sha512").?.digest());
    try t.expect(isDhGexKex(dh_gex_sha1_name));
    try t.expect(isDhGexKex(dh_gex_name));
    try t.expect(!isDhGexKex("diffie-hellman-group-exchange-sha512"));
    try t.expectEqual(KexDigest.sha1, gexDigest(dh_gex_sha1_name));
    try t.expectEqual(KexDigest.sha256, gexDigest(dh_gex_name));
    // Every insecure KEX name has an implementation behind it.
    for (insecure_kex_algorithms) |name| try t.expect(isDhGroupKex(name) or isDhGexKex(name));
}

test "group1 prime: the RFC 2409 Oakley group 2 layout" {
    const t = std.testing;
    // 1024 bits, the top and bottom 64 bits all ones (RFC 2409 §6.2), and
    // the same pi-derived digits as the RFC 3526 primes up to where the
    // smaller modulus forces its own +129093 correction.
    try t.expectEqual(@as(usize, 1024), magnitudeBits(&group1_prime));
    for (group1_prime[0..8]) |b| try t.expectEqual(@as(u8, 0xff), b);
    for (group1_prime[120..128]) |b| try t.expectEqual(@as(u8, 0xff), b);
    try t.expectEqualSlices(u8, group14_prime[0..117], group1_prime[0..117]);
    try t.expect(group14_prime[117] != group1_prime[117]);
    try t.expectEqual(@as(u8, 0xfe), group1_prime_minus_1[127]);
}

test "dhGroupExchangeHash: the digest picks the hash and its width" {
    const t = std.testing;
    var want: [20]u8 = undefined;
    var sh = Sha1.init(.{});
    hashStringH(Sha1, &sh, "V_C");
    hashStringH(Sha1, &sh, "V_S");
    hashStringH(Sha1, &sh, "I_C");
    hashStringH(Sha1, &sh, "I_S");
    hashStringH(Sha1, &sh, "K_S");
    hashMpint(Sha1, &sh, &.{0x05});
    hashMpint(Sha1, &sh, &.{0x81});
    hashMpint(Sha1, &sh, &.{0x07});
    sh.final(&want);
    var res = KexResult{};
    dhGroupExchangeHash(&res, .sha1, "V_C", "V_S", "I_C", "I_S", "K_S", &.{0x05}, &.{0x81}, &.{0x07});
    try t.expectEqual(@as(u8, 20), res.hash_len);
    try t.expectEqualSlices(u8, &want, res.hash());
    dhGroupExchangeHash(&res, .sha512, "V_C", "V_S", "I_C", "I_S", "K_S", &.{0x05}, &.{0x81}, &.{0x07});
    try t.expectEqual(@as(u8, 64), res.hash_len);
    dhGroupExchangeHash(&res, .sha256, "V_C", "V_S", "I_C", "I_S", "K_S", &.{0x05}, &.{0x81}, &.{0x07});
    try t.expectEqual(@as(u8, 32), res.hash_len);

    // GEX: SHA-1 over the same fields `gexFinish` hashes with SHA-256.
    var r1 = KexResult{};
    try gexFinishDigest(.sha1, &r1, "V_C", "V_S", "I_C", "I_S", "K_S", .{ 1, 2, 3 }, &.{0x17}, &.{2}, &.{5}, &.{6}, &.{7});
    var r2 = KexResult{};
    try gexFinish(&r2, "V_C", "V_S", "I_C", "I_S", "K_S", .{ 1, 2, 3 }, &.{0x17}, &.{2}, &.{5}, &.{6}, &.{7});
    try t.expectEqual(@as(u8, 20), r1.hash_len);
    try t.expectEqual(@as(u8, 32), r2.hash_len);
    try t.expectEqualSlices(u8, r1.k_enc[0..r1.k_enc_len], r2.k_enc[0..r2.k_enc_len]);
    var h1: [20]u8 = undefined;
    var g = Sha1.init(.{});
    hashStringH(Sha1, &g, "V_C");
    hashStringH(Sha1, &g, "V_S");
    hashStringH(Sha1, &g, "I_C");
    hashStringH(Sha1, &g, "I_S");
    hashStringH(Sha1, &g, "K_S");
    g.update(&.{ 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3 });
    hashMpint(Sha1, &g, &.{0x17});
    hashMpint(Sha1, &g, &.{2});
    hashMpint(Sha1, &g, &.{5});
    hashMpint(Sha1, &g, &.{6});
    g.update(r1.k_enc[0..r1.k_enc_len]);
    g.final(&h1);
    try t.expectEqualSlices(u8, &h1, r1.hash());
}

test "deriveKey: a 20-byte exchange hash runs the KDF on SHA-1" {
    const t = std.testing;
    var out: [24]u8 = undefined;
    deriveKey(&out, 'C', "K", "H", "S", 20);
    var want: [24]u8 = undefined;
    deriveKeyBytesH(Sha1, &want, 'C', "K", "H", "S");
    try t.expectEqualSlices(u8, &want, &out);
    // RFC 4253 §7.2: K1 = HASH(K || H || "C" || session_id), then
    // K2 = HASH(K || H || K1); 24 bytes need two SHA-1 blocks.
    var k1: [20]u8 = undefined;
    var s = Sha1.init(.{});
    s.update("KHCS");
    s.final(&k1);
    try t.expectEqualSlices(u8, &k1, out[0..20]);
    var k2: [20]u8 = undefined;
    s = Sha1.init(.{});
    s.update("KH");
    s.update(&k1);
    s.final(&k2);
    try t.expectEqualSlices(u8, k2[0..4], out[20..24]);
}

test "CBC: AES-128 against NIST SP 800-38A F.2.1/F.2.2, chaining across calls" {
    const t = std.testing;
    var st: AesCtrHmacState = .{
        .enc_key = @splat(0),
        .key_bits = .aes128,
        .enc_iv = undefined,
        .mac_key = @splat(0),
        .mac = .hmac_sha1,
        .etm = false,
        .sequence_number = 0,
        .cbc = true,
    };
    _ = try std.fmt.hexToBytes(st.enc_key[0..16], "2b7e151628aed2a6abf7158809cf4f3c");
    _ = try std.fmt.hexToBytes(&st.enc_iv, "000102030405060708090a0b0c0d0e0f");
    var pt: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&pt, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
    var ct_want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&ct_want, "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2");
    var buf = pt;
    var iv = st.enc_iv;
    // Two calls of one block each = one call of two blocks (the chaining
    // value carries over, as it does across packets).
    bodyEncrypt(&st, &iv, buf[0..16]);
    bodyEncrypt(&st, &iv, buf[16..32]);
    try t.expectEqualSlices(u8, &ct_want, &buf);
    try t.expectEqualSlices(u8, ct_want[16..32], &iv);
    iv = st.enc_iv;
    bodyDecrypt(&st, &iv, &buf);
    try t.expectEqualSlices(u8, &pt, &buf);
    try t.expectEqualSlices(u8, ct_want[16..32], &iv);
}

test "CBC: 3DES encrypts what the des module's own CBC decrypts" {
    const t = std.testing;
    var st: AesCtrHmacState = .{
        .enc_key = @splat(0),
        .key_bits = .tdes,
        .enc_iv = @splat(0),
        .mac_key = @splat(0),
        .mac = .hmac_sha1,
        .etm = false,
        .sequence_number = 0,
        .cbc = true,
    };
    for (st.enc_key[0..24], 0..) |*b, i| b.* = @intCast(i * 7 + 1);
    for (st.enc_iv[0..8], 0..) |*b, i| b.* = @intCast(0xa0 + i);
    try t.expectEqual(@as(usize, 8), st.blockLen());
    const pt = "twenty-four byte message";
    var buf = pt.*;
    var iv = st.enc_iv;
    bodyEncrypt(&st, &iv, &buf);
    try t.expect(!std.mem.eql(u8, pt, &buf));
    try t.expectEqualSlices(u8, buf[16..24], iv[0..8]);
    const c = des.TripleDes.init(st.enc_key[0..24].*);
    try des.decryptCbc(c, st.enc_iv[0..8].*, &buf);
    try t.expectEqualStrings(pt, &buf);
}

test "hmac-sha1 / hmac-sha1-96: full and truncated SHA-1 HMAC, rest zeroed, 20-byte key" {
    const t = std.testing;
    try t.expectEqual(@as(usize, 20), MacAlgorithm.hmac_sha1.len());
    try t.expectEqual(@as(usize, 12), MacAlgorithm.hmac_sha1_96.len());
    try t.expectEqual(@as(usize, 20), MacAlgorithm.hmac_sha1_96.keyLen());
    try t.expectEqual(@as(usize, 20), MacAlgorithm.hmac_sha1.keyLen());
    try t.expectEqual(@as(usize, 64), MacAlgorithm.hmac_sha2_512.keyLen());
    try t.expect(MacAlgorithm.fromName("hmac-sha1").?[0] == .hmac_sha1);
    try t.expect(!MacAlgorithm.fromName("hmac-sha1-96").?[1]);
    var st: AesCtrHmacState = .{
        .enc_key = @splat(0),
        .key_bits = .aes128,
        .enc_iv = @splat(0),
        .mac_key = @splat(0x0b),
        .mac = .hmac_sha1,
        .etm = false,
        .sequence_number = 0,
    };
    var want: [20]u8 = undefined;
    var h = HmacSha1.init(st.mac_key[0..20]);
    h.update(&.{ 0, 0, 0, 9 });
    h.update("abc");
    h.final(&want);
    var out: [64]u8 = @splat(0xee);
    packetMac(&st, 9, &.{"abc"}, &out);
    try t.expectEqualSlices(u8, &want, out[0..20]);
    for (out[20..]) |b| try t.expectEqual(@as(u8, 0), b);
    st.mac = .hmac_sha1_96;
    @memset(&out, 0xee);
    packetMac(&st, 9, &.{"abc"}, &out);
    try t.expectEqualSlices(u8, want[0..12], out[0..12]);
    for (out[12..]) |b| try t.expectEqual(@as(u8, 0), b);
}

const legacy_combos = blk: {
    var out: [15]AesCtrHmacState = undefined;
    var i: usize = 0;
    for ([_]@FieldType(AesCtrHmacState, "key_bits"){ .aes128, .aes192, .aes256, .tdes }) |kb| {
        for ([_]struct { MacAlgorithm, bool }{ .{ .hmac_sha1, false }, .{ .hmac_sha1_96, false }, .{ .hmac_sha2_256, true } }) |m| {
            out[i] = .{
                .enc_key = @as([32]u8, @splat(5)),
                .key_bits = kb,
                .enc_iv = @as([16]u8, @splat(1)),
                .mac_key = @as([64]u8, @splat(7)),
                .mac = m[0],
                .etm = m[1],
                .sequence_number = 3,
                .cbc = true,
            };
            i += 1;
        }
    }
    for ([_]MacAlgorithm{ .hmac_sha1, .hmac_sha1_96, .hmac_sha2_512 }) |m| {
        out[i] = .{
            .enc_key = @as([32]u8, @splat(5)),
            .key_bits = .aes128,
            .enc_iv = @as([16]u8, @splat(1)),
            .mac_key = @as([64]u8, @splat(7)),
            .mac = m,
            .etm = false,
            .sequence_number = 3,
        };
        i += 1;
    }
    break :blk out;
};

test "packet codec round-trip: aes*-cbc / 3des-cbc × hmac-sha1(-96) / EtM, and CTR × SHA-1 (multi-packet)" {
    const t = std.testing;
    for (legacy_combos) |combo| {
        var wc: CipherState = .{ .aes_ctr_hmac = combo };
        var rc: CipherState = .{ .aes_ctr_hmac = combo };
        var out: [1024]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        try writePacket(&w, &wc, .os, "first legacy packet");
        const first_len = w.end;
        try writePacket(&w, &wc, .os, "second legacy packet, another length");
        const wire = w.buffered();
        const bl = combo.blockLen();
        const mlen = combo.mac.len();
        if (combo.etm) {
            const len_field = std.mem.readInt(u32, wire[0..4], .big);
            try t.expectEqual(@as(usize, 4 + len_field + mlen), first_len);
            try t.expectEqual(@as(u32, 0), len_field % @as(u32, @intCast(bl)));
        } else {
            try t.expectEqual(@as(usize, 0), (first_len - mlen) % bl);
        }
        var r: std.Io.Reader = .fixed(wire);
        var rbuf: [512]u8 = undefined;
        const p1 = try readPacket(&r, &rc, &rbuf);
        try t.expectEqualStrings("first legacy packet", p1.payload);
        try t.expectEqual(mlen, p1.mac.len);
        var rbuf2: [512]u8 = undefined;
        const p2 = try readPacket(&r, &rc, &rbuf2);
        try t.expectEqualStrings("second legacy packet, another length", p2.payload);
        try t.expectEqual(wc.aes_ctr_hmac.enc_iv, rc.aes_ctr_hmac.enc_iv);
        try t.expectEqual(@as(u32, 5), rc.aes_ctr_hmac.sequence_number);
        // A flipped MAC or ciphertext octet is refused.
        for ([_]usize{ first_len - 1, 9 }) |at| {
            var tampered: [1024]u8 = undefined;
            @memcpy(tampered[0..wire.len], wire);
            tampered[at] ^= 0x80;
            var rc2: CipherState = .{ .aes_ctr_hmac = combo };
            var r2: std.Io.Reader = .fixed(tampered[0..wire.len]);
            var rbuf3: [512]u8 = undefined;
            if (readPacket(&r2, &rc2, &rbuf3)) |_| return error.TestUnexpectedResult else |e| switch (e) {
                error.MacVerificationFailed, error.ProtocolError, error.PacketTooLarge, error.EndOfStream => {},
                else => return e,
            }
        }
    }
}

test "buildCipher: legacy names install CBC/3DES state with the right key, IV and MAC-key sizes" {
    const t = std.testing;
    var kr = KexResult{ .hash_len = 20 };
    @memset(kr.exchange_hash[0..20], 0x33);
    kr.k_enc[0..5].* = .{ 0, 0, 0, 1, 0x42 };
    kr.k_enc_len = 5;
    const sid = kr.hash();
    const cases = .{
        .{ "aes128-cbc", .aes128, 16, 16 }, .{ "aes192-cbc", .aes192, 24, 16 },
        .{ "aes256-cbc", .aes256, 32, 16 }, .{ "3des-cbc", .tdes, 24, 8 },
    };
    inline for (cases) |c| {
        const cs = try buildCipher(c[0], "hmac-sha1-96", .c2s, &kr, sid, 0);
        const st = cs.aes_ctr_hmac;
        try t.expect(st.cbc);
        try t.expectEqual(@as(@FieldType(AesCtrHmacState, "key_bits"), c[1]), st.key_bits);
        var key: [c[2]]u8 = undefined;
        deriveKey(&key, 'C', kr.k_enc[0..5], sid, sid, 20);
        try t.expectEqualSlices(u8, &key, st.enc_key[0..c[2]]);
        for (st.enc_key[c[2]..]) |b| try t.expectEqual(@as(u8, 0), b);
        var iv: [c[3]]u8 = undefined;
        deriveKey(&iv, 'A', kr.k_enc[0..5], sid, sid, 20);
        try t.expectEqualSlices(u8, &iv, st.enc_iv[0..c[3]]);
        var mk: [20]u8 = undefined;
        deriveKey(&mk, 'E', kr.k_enc[0..5], sid, sid, 20);
        try t.expectEqualSlices(u8, &mk, st.mac_key[0..20]);
        for (st.mac_key[20..]) |b| try t.expectEqual(@as(u8, 0), b);
    }
    const ctr = try buildCipher("aes128-ctr", "hmac-sha1", .s2c, &kr, sid, 0);
    try t.expect(!ctr.aes_ctr_hmac.cbc);
    try t.expectError(error.UnsupportedAlgorithm, buildCipher("3des-cbc", null, .c2s, &kr, sid, 0));
}

test "checkHostKeyAlgorithmAgreement: ssh-rsa pins the SHA-1 signature name both ways" {
    const t = std.testing;
    var sb: [64]u8 = undefined;
    var sw: std.Io.Writer = .fixed(&sb);
    try messages.writeString(&sw, "ssh-rsa");
    try messages.writeString(&sw, "sig");
    const sig_blob = sw.buffered();
    try checkHostKeyAlgorithmAgreement("ssh-rsa", "ssh-rsa", sig_blob);
    // Negotiated rsa-sha2-256 but signed ssh-rsa: the weaker hash is refused.
    try t.expectError(error.HostKeyVerificationFailed, checkHostKeyAlgorithmAgreement("rsa-sha2-256", "ssh-rsa", sig_blob));
    // Negotiated ssh-rsa with a key of another type.
    try t.expectError(error.HostKeyVerificationFailed, checkHostKeyAlgorithmAgreement("ssh-rsa", "ssh-ed25519", sig_blob));
    // Negotiated ssh-rsa, signed rsa-sha2-512: refused too (the name must match exactly).
    var sb2: [64]u8 = undefined;
    var sw2: std.Io.Writer = .fixed(&sb2);
    try messages.writeString(&sw2, "rsa-sha2-512");
    try messages.writeString(&sw2, "sig");
    try t.expectError(error.HostKeyVerificationFailed, checkHostKeyAlgorithmAgreement("ssh-rsa", "ssh-rsa", sw2.buffered()));
}
