// SPDX-License-Identifier: MIT
//! mls.suite — RFC 9420 §5.1/§17.1 Cipher Suites: the named bundle of
//! (KEM, KDF, AEAD, Hash, Signature) algorithms an MLS session picks once
//! and uses for every group-key computation. `CipherSuite(...)` is a
//! comptime type constructor; every suite in `supported` is an
//! instantiation of it, and the rest of the module is generic over the
//! instantiation (`comptime S: type`). Suite choice is therefore a
//! compile-time decision of the caller, the way OpenMLS and mls-rs bind a
//! crypto provider: a `Welcome`/`GroupInfo` naming a different suite than
//! the one the caller instantiated is refused (`error.CipherSuiteMismatch`)
//! exactly as before more suites existed. A registry suite missing from
//! `supported` is not instantiated; the X448/Ed448 pair (`0x0004`/`0x0006`)
//! cannot be until the sibling `hpke` module provides an X448 KEM.
//!
//! `0x0001` = `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`: DHKEM(X25519,
//! HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM (all three supplied by the
//! sibling `hpke` module's `X25519Kem`/`schedule` machinery — MLS's own
//! HPKE usage IS `hpke`, not a reimplementation of it, see
//! `EncryptWithLabel`/`DecryptWithLabel` in `crypto.zig`) + SHA-256 (the
//! MLS transcript/ref-hash algorithm, RFC 9420 §5.1 Table 5's "HASH"
//! column) + Ed25519 (`std.crypto.sign.Ed25519`, RFC 9420 §5.1.1's EdDSA
//! public-key format, RFC 8032).
//!
//! Model: RFC 9420 §5.1 (Cipher Suites) + §17.1 (the suite registry table,
//! `0x0001`'s row).

const std = @import("std");
const hpke = @import("hpke");
const aesgcm = @import("aesgcm");
const burn = @import("burn.zig");
const p256 = @import("p256");
const p384 = @import("p384");
const p521 = @import("p521");
const ed448 = @import("ed448").ed448;

/// RFC 9420 §17.1's registry — every suite name IANA has assigned a
/// `CipherSuite` value to. The ones this module instantiates are listed in
/// `supported`; the others are named here so a `CipherSuiteId` read off
/// the wire prints/compares against its real registry name, matching the
/// non-exhaustive-enum convention this repo's other wire-format id types
/// follow (`hpke.suite.KemId`, `dtls.messages.HandshakeType`).
pub const CipherSuiteId = enum(u16) {
    mls_128_dhkemx25519_aes128gcm_sha256_ed25519 = 0x0001,
    mls_128_dhkemp256_aes128gcm_sha256_p256 = 0x0002,
    mls_128_dhkemx25519_chacha20poly1305_sha256_ed25519 = 0x0003,
    mls_256_dhkemx448_aes256gcm_sha512_ed448 = 0x0004,
    mls_256_dhkemp521_aes256gcm_sha512_p521 = 0x0005,
    mls_256_dhkemx448_chacha20poly1305_sha512_ed448 = 0x0006,
    mls_256_dhkemp384_aes256gcm_sha384_p384 = 0x0007,
    // draft-ietf-mls-pq-ciphersuites-08 §3.1: values REQUESTED from IANA,
    // not yet assigned (OpenMLS 0.10 still uses private ones, its issue
    // #2348). They may move before the RFC.
    mls_128_mlkem768x25519_aes128gcm_sha256_ed25519 = 0x0010,
    mls_128_mlkem768x25519_aes256gcm_sha384_ed25519 = 0x0011,
    mls_128_mlkem768p256_aes128gcm_sha256_p256 = 0x0012,
    mls_128_mlkem768p256_aes256gcm_sha384_p256 = 0x0013,
    mls_192_mlkem1024p384_aes256gcm_sha384_p384 = 0x0014,
    mls_128_mlkem768_aes256gcm_sha384_ed25519 = 0x0015,
    mls_128_mlkem768_aes256gcm_sha384_p256 = 0x0016,
    mls_192_mlkem1024_aes256gcm_sha384_p384 = 0x0017,
    mls_128_mlkem768x25519_chacha20poly1305_sha384_mldsa44 = 0x0020,
    mls_192_mlkem768_aes256gcm_sha384_mldsa65 = 0x0021,
    mls_256_mlkem1024_aes256gcm_sha384_mldsa87 = 0x0022,
    _,
};

/// A fully-wired MLS cipher suite: the KEM (an `hpke`-shaped KEM type —
/// `hpke.X25519Kem`/`hpke.P256Kem` today), the AEAD (a `std.crypto.aead.*`
/// type, matching `hpke`'s own `Context(Aead, Nh)` convention), the KDF
/// (a `std.crypto.kdf.hkdf.Hkdf(Hmac)` instantiation — `Hkdf.expand`/
/// `.extractInit` are called DIRECTLY by `crypto.zig`'s `ExpandWithLabel`/
/// `RefHash`, not through `hpke`'s own `LabeledExtract`/`LabeledExpand`,
/// which fold in HPKE's OWN "HPKE-v1"+suite_id framing — MLS's
/// `KDFLabel`/`RefHashInput` are a separate, MLS-owned wire encoding, see
/// `crypto.zig`'s module doc comment), the Hash (MLS's transcript/ref-hash
/// algorithm — `std.crypto.hash.sha2.Sha256` etc.), and the Signature
/// scheme (a `std.crypto.sign.*`-shaped namespace exposing `KeyPair`/
/// `PublicKey`/`Signature`, with `Signature.encoded_length`).
///
/// Every width constant (`Nh`/`Nk`/`Nn`/`Nx`) is DERIVED from the
/// component types, never independently declared — so a suite is
/// internally consistent by construction, the same discipline `hpke`'s
/// own `Context(Aead, Nh)` follows.
pub fn CipherSuite(
    comptime Kem_: type,
    comptime Aead_: type,
    comptime Hkdf_: type,
    comptime Hash_: type,
    comptime Sig_: type,
    comptime id_: CipherSuiteId,
) type {
    return struct {
        pub const Kem = Kem_;
        pub const Aead = Aead_;
        pub const Hkdf = Hkdf_;
        pub const Hash = Hash_;
        /// The signature scheme's NAMESPACE (e.g. `std.crypto.sign.Ed25519`
        /// itself, not just its `KeyPair`) — exposes `.KeyPair`,
        /// `.PublicKey`, `.Signature` the way `std.crypto.sign.Ed25519`
        /// does.
        pub const Sig = Sig_;
        /// MLS's MAC function — RFC 9420 §17.1's text under Table 7: "All
        /// of the non-GREASE cipher suites use HMAC [RFC2104] as their MAC
        /// function, with different hashes per cipher suite." DERIVED from
        /// `Hash` (never independently declared), so a suite's
        /// `confirmation_tag`/`membership_tag` MAC can't drift from its
        /// transcript hash. Used by `keyschedule.confirmationTag`/
        /// `membershipTag` (RFC 9420 §6.1).
        pub const Mac = std.crypto.auth.hmac.Hmac(Hash_);
        pub const id = id_;

        /// `KDF.Nh` — the KDF's PRK/hash output width in bytes (RFC 9420
        /// §8's `ExpandWithLabel`/`DeriveSecret`; also the module-wide
        /// "secret size" for `init_secret`/epoch secrets/etc. in later
        /// parts).
        pub const Nh = Hkdf.prk_length;
        /// `AEAD.Nk` — the AEAD key width in bytes.
        pub const Nk = Aead.key_length;
        /// `AEAD.Nn` — the AEAD nonce width in bytes.
        pub const Nn = Aead.nonce_length;
        /// `MAC.Nm` — the MAC output width in bytes (RFC 9420 §6.1's
        /// `MAC` type; HMAC's output is its hash's digest length).
        pub const Nm = Mac.mac_length;
        /// Whether `Sig` is an ECDSA scheme (std's / the `p256`/`p384`/
        /// `p521` siblings' `Ecdsa` surface, recognised by its DER codec)
        /// rather than EdDSA. Decides the two wire encodings RFC 9420
        /// §5.1.1/§5.1.2 make scheme-specific: public keys and signatures.
        pub const sig_is_ecdsa = @hasDecl(Sig_.Signature, "toDer");
        /// The signature scheme's MAXIMUM encoded-signature width in bytes
        /// (RFC 9420 §5.1.2 defers to the TLS 1.3 SignatureScheme
        /// encodings: EdDSA signatures are the fixed-width `R || S`, ECDSA
        /// signatures a DER `Ecdsa-Sig-Value`, whose length varies). Not
        /// named by the RFC; derived the way `Nh`/`Nk`/`Nn` are.
        pub const Nx = if (sig_is_ecdsa) Sig.Signature.der_encoded_length_max else Sig.Signature.encoded_length;
        /// The encoded signature PUBLIC key width (RFC 9420 §5.1.1: the
        /// raw RFC 8032 key for EdDSA, the UNCOMPRESSED SEC1 point for
        /// ECDSA).
        pub const Nspk = if (sig_is_ecdsa) Sig.PublicKey.uncompressed_sec1_encoded_length else Sig.PublicKey.encoded_length;
        /// The signature private key width as the interop vectors carry it:
        /// the RFC 8032 seed for EdDSA, the big-endian scalar for ECDSA.
        pub const Nssk = if (sig_is_ecdsa) Sig.SecretKey.encoded_length else Sig.KeyPair.seed_length;
        /// The KEM's encapsulated-key width (`kem_output`): `Npk` for a
        /// DHKEM, the ciphertext (plus the curve point) for ML-KEM and the
        /// hybrids, which is NOT `Npk`.
        pub const Nenc = @typeInfo(Kem_.EncappedKey).array.len;

        /// A KEM key pair from its serialized private key and its public
        /// key (a receiver's own leaf): the two fields of a DHKEM pair; a
        /// KEM whose pair holds more (the ML-KEM expansion, `PqKem`) builds
        /// it from the private key.
        pub fn kemKeyPairFromParts(out: *Kem_.KeyPair, sk: *const [Kem_.Nsk]u8, pk: *const [Kem_.Npk]u8) @TypeOf(kemKeyPairFromPartsBody(out, sk, pk)) {
            return burn.run(burn.kem_burn, @TypeOf(kemKeyPairFromPartsBody(out, sk, pk)), kemKeyPairFromPartsBody, .{ out, sk, pk });
        }

        fn kemKeyPairFromPartsBody(out: *Kem_.KeyPair, sk: *const [Kem_.Nsk]u8, pk: *const [Kem_.Npk]u8) !void {
            if (@hasDecl(Kem_, "fromParts")) return Kem_.fromParts(out, sk, pk);
            out.* = .{ .secret_key = sk.*, .public_key = pk.* };
        }

        /// Zero a KEM key pair (all of it: an ML-KEM pair also holds the
        /// expanded secret key).
        pub fn wipeKemKeyPair(kp: *Kem_.KeyPair) void {
            std.crypto.secureZero(u8, std.mem.asBytes(kp));
        }

        /// Zero a signature key pair (all of it: an ML-DSA pair also holds
        /// the expanded secret key and its NTT caches, ~105 KiB at ML-DSA-87).
        pub fn wipeSignatureKeyPair(kp: *Sig.KeyPair) void {
            std.crypto.secureZero(u8, std.mem.asBytes(kp));
        }

        /// One encoded signature: `Nx` bytes of room, `len` of them used.
        pub const SignatureBytes = struct {
            buf: [Nx]u8,
            len: usize,

            pub fn slice(self: *const SignatureBytes) []const u8 {
                return self.buf[0..self.len];
            }
        };

        /// A signature in its RFC 9420 wire form (EdDSA `R || S`, ECDSA
        /// DER).
        pub fn encodeSignature(sig: Sig.Signature) SignatureBytes {
            var out: SignatureBytes = .{ .buf = undefined, .len = 0 };
            if (sig_is_ecdsa) {
                out.len = sig.toDer(&out.buf).len;
            } else {
                out.buf = sig.toBytes();
                out.len = Nx;
            }
            return out;
        }

        /// The inverse of `encodeSignature`. A signature of the wrong
        /// length (EdDSA) or that is not a DER `Ecdsa-Sig-Value` (ECDSA) is
        /// `error.WrongKeyLength` — the error every verifier in this
        /// module already returns for a signature it cannot even parse.
        pub fn decodeSignature(bytes: []const u8) error{WrongKeyLength}!Sig.Signature {
            if (sig_is_ecdsa) return Sig.Signature.fromDer(bytes) catch error.WrongKeyLength;
            if (bytes.len != Nx) return error.WrongKeyLength;
            return Sig.Signature.fromBytes(bytes[0..Nx].*);
        }

        /// A signature public key in its RFC 9420 §5.1.1 wire form.
        pub fn encodePublicKey(pk: Sig.PublicKey) [Nspk]u8 {
            return if (sig_is_ecdsa) pk.toUncompressedSec1() else pk.toBytes();
        }

        /// The inverse of `encodePublicKey`. A key of any other length is
        /// `error.WrongKeyLength`; for ECDSA that includes the COMPRESSED
        /// SEC1 form, which §5.1.1 does not allow ("the uncompressed
        /// Elliptic-Curve-Point-to-Octet-String conversion"). A
        /// right-length encoding that is not a valid key fails with the
        /// scheme's own error (not on the curve, non-canonical, identity).
        pub fn decodePublicKey(bytes: []const u8) !Sig.PublicKey {
            if (bytes.len != Nspk) return error.WrongKeyLength;
            if (sig_is_ecdsa) {
                if (bytes[0] != 0x04) return error.WrongKeyLength;
                return Sig.PublicKey.fromSec1(bytes);
            }
            return Sig.PublicKey.fromBytes(bytes[0..Nspk].*);
        }

        /// A signing key pair from its private key as the interop vectors
        /// encode it (`Nssk` bytes): the RFC 8032 seed for EdDSA, the
        /// scalar for ECDSA. Key in by pointer, pair out through `out`,
        /// the body under `burn.kem_burn` (the module's secret-API
        /// convention).
        pub fn signatureKeyPair(priv: *const [Nssk]u8, out: *Sig.KeyPair) @TypeOf(signatureKeyPairBody(priv, out)) {
            return burn.run(burn.kem_burn, @TypeOf(signatureKeyPairBody(priv, out)), signatureKeyPairBody, .{ priv, out });
        }

        fn signatureKeyPairBody(priv: *const [Nssk]u8, out: *Sig.KeyPair) !void {
            // A pair too large for a by-value result under `kem_burn` (ML-DSA:
            // up to ~105 KiB) is built in place.
            if (comptime @hasDecl(Sig.KeyPair, "generateDeterministicInto") and !sig_is_ecdsa)
                return Sig.KeyPair.generateDeterministicInto(out, priv);
            out.* = if (sig_is_ecdsa)
                try Sig.KeyPair.fromSecretKey(try Sig.SecretKey.fromBytes(priv.*))
            else
                try Sig.KeyPair.generateDeterministic(priv.*);
        }

        /// MLS's transcript/ref-hash digest, `Hash(data)` — a one-shot
        /// convenience over `std.crypto.hash.*`'s `Hasher.hash`.
        pub fn hash(data: []const u8) [Hash.digest_length]u8 {
            var out: [Hash.digest_length]u8 = undefined;
            Hash.hash(data, &out, .{});
            return out;
        }
    };
}

/// RFC 9420 §16.1's mandatory-to-implement suite. `hpke.X25519Kem` + `aesgcm
/// .Aes128Gcm` + `std.crypto.kdf.hkdf.HkdfSha256` + `std.crypto.hash.sha2
/// .Sha256` + `std.crypto.sign.Ed25519` reproduce `0x0001`'s five
/// algorithms exactly (see this file's module doc comment).
pub const Mls128X25519Aes128GcmSha256Ed25519 = CipherSuite(
    hpke.X25519Kem,
    aesgcm.Aes128Gcm,
    std.crypto.kdf.hkdf.HkdfSha256,
    std.crypto.hash.sha2.Sha256,
    std.crypto.sign.Ed25519,
    .mls_128_dhkemx25519_aes128gcm_sha256_ed25519,
);

/// `0x0003` = `MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`: the
/// mandatory suite with ChaCha20-Poly1305 in place of AES-128-GCM — the
/// choice for hosts without AES instructions. The AEAD is the sibling
/// `chachapoly` module's (re-exported by `hpke` as `hpke.ChaCha20Poly1305`,
/// byte-exact to std's and differentially anchored there), so the HPKE
/// seal/open of §5.1.3 and the content/sender-data AEAD of §6.3 run the
/// same implementation.
pub const Mls128X25519ChaCha20Poly1305Sha256Ed25519 = CipherSuite(
    hpke.X25519Kem,
    hpke.ChaCha20Poly1305,
    std.crypto.kdf.hkdf.HkdfSha256,
    std.crypto.hash.sha2.Sha256,
    std.crypto.sign.Ed25519,
    .mls_128_dhkemx25519_chacha20poly1305_sha256_ed25519,
);

/// `0x0002` = `MLS_128_DHKEMP256_AES128GCM_SHA256_P256`: DHKEM(P-256,
/// HKDF-SHA256) + AES-128-GCM + SHA-256 + ECDSA over P-256 with SHA-256.
/// The KEM is `hpke.P256Kem` and the signature scheme the sibling `p256`
/// module's `EcdsaP256Sha256` (byte-exact to std's, constant-time signing,
/// several times faster). Public keys travel as uncompressed SEC1 points and
/// signatures as DER (RFC 9420 §5.1.1/§5.1.2), see `encodePublicKey`/
/// `encodeSignature`.
pub const Mls128P256Aes128GcmSha256P256 = CipherSuite(
    hpke.P256Kem,
    aesgcm.Aes128Gcm,
    std.crypto.kdf.hkdf.HkdfSha256,
    std.crypto.hash.sha2.Sha256,
    p256.EcdsaP256Sha256,
    .mls_128_dhkemp256_aes128gcm_sha256_p256,
);

/// `0x0005` = `MLS_256_DHKEMP521_AES256GCM_SHA512_P521`: DHKEM(P-521,
/// HKDF-SHA512) + AES-256-GCM + SHA-512 + ECDSA over P-521 with SHA-512, on
/// `hpke.P521Kem` and the sibling `p521` module (std has no P-521).
pub const Mls256P521Aes256GcmSha512P521 = CipherSuite(
    hpke.P521Kem,
    aesgcm.Aes256Gcm,
    std.crypto.kdf.hkdf.HkdfSha512,
    std.crypto.hash.sha2.Sha512,
    p521.EcdsaP521Sha512,
    .mls_256_dhkemp521_aes256gcm_sha512_p521,
);

/// `0x0007` = `MLS_256_DHKEMP384_AES256GCM_SHA384_P384`: DHKEM(P-384,
/// HKDF-SHA384) + AES-256-GCM + SHA-384 + ECDSA over P-384 with SHA-384, on
/// `hpke.P384Kem` and the sibling `p384` module.
pub const Mls256P384Aes256GcmSha384P384 = CipherSuite(
    hpke.P384Kem,
    aesgcm.Aes256Gcm,
    std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384),
    std.crypto.hash.sha2.Sha384,
    p384.EcdsaP384Sha384,
    .mls_256_dhkemp384_aes256gcm_sha384_p384,
);

/// RFC 8032 Ed448 (pure, empty context — RFC 9420 §5.1.2 names "Ed448" from
/// the TLS SignatureScheme registry, i.e. RFC 8032's PureEdDSA) in the
/// `std.crypto.sign.Ed25519` shape `CipherSuite` expects, over the sibling
/// `ed448` module (std has no Ed448). Keys and signatures travel raw
/// (57-byte public key, 114-byte `R || S`), as Ed25519's do.
pub const Ed448 = struct {
    pub const PublicKey = struct {
        bytes: [encoded_length]u8,

        pub const encoded_length = 57;

        /// Refuses an encoding that is not a point of the curve, as
        /// `std.crypto.sign.Ed25519.PublicKey.fromBytes` does.
        pub fn fromBytes(b: [encoded_length]u8) ed448.Point.DecodeError!PublicKey {
            _ = try ed448.Point.fromBytes(b);
            return .{ .bytes = b };
        }

        pub fn toBytes(pk: PublicKey) [encoded_length]u8 {
            return pk.bytes;
        }
    };

    pub const Signature = struct {
        bytes: [encoded_length]u8,

        pub const encoded_length = ed448.Signature.encoded_length; // 114

        /// The split is checked at `verify` (a non-canonical `S` fails
        /// verification there, RFC 8032 §5.2.7 step 1).
        pub fn fromBytes(b: [encoded_length]u8) Signature {
            return .{ .bytes = b };
        }

        pub fn toBytes(sig: Signature) [encoded_length]u8 {
            return sig.bytes;
        }

        pub fn verify(sig: Signature, msg: []const u8, pk: PublicKey) !void {
            const s = ed448.Signature.fromBytes(sig.bytes) catch return error.SignatureVerificationFailed;
            return ed448.verify(s, msg, "", ed448.PublicKey.fromBytes(pk.bytes));
        }
    };

    pub const KeyPair = struct {
        public_key: PublicKey,
        inner: ed448.KeyPair,

        pub const seed_length = 57;

        /// RFC 8032 §5.2.5 from a 57-byte seed. Error union for the
        /// `std.crypto.sign` shape; it never fails.
        pub fn generateDeterministic(seed: [seed_length]u8) error{}!KeyPair {
            var kp: KeyPair = undefined;
            generateDeterministicInto(&kp, &seed);
            return kp;
        }

        /// `generateDeterministic` with the seed by pointer and the key pair
        /// through `out` only (no copy in a caller's frame or result slot);
        /// `ed448.KeyPair.createInto` burns its own stack.
        pub fn generateDeterministicInto(out: *KeyPair, seed: *const [seed_length]u8) void {
            ed448.KeyPair.createInto(&out.inner, seed);
            out.public_key = .{ .bytes = out.inner.public_key.toBytes() };
        }

        /// Ed448 is deterministic; `noise` exists for the shape and is
        /// ignored.
        pub fn sign(kp: *const KeyPair, msg: []const u8, noise: ?[32]u8) ed448.SignError!Signature {
            _ = noise;
            const sig = try ed448.sign(&kp.inner, msg, "");
            return .{ .bytes = sig.toBytes() };
        }
    };
};

/// `0x0004` = `MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448`: DHKEM(X448,
/// HKDF-SHA512) + AES-256-GCM + SHA-512 + Ed448, on `hpke.X448Kem` and the
/// sibling `ed448` module.
pub const Mls256X448Aes256GcmSha512Ed448 = CipherSuite(
    hpke.X448Kem,
    aesgcm.Aes256Gcm,
    std.crypto.kdf.hkdf.HkdfSha512,
    std.crypto.hash.sha2.Sha512,
    Ed448,
    .mls_256_dhkemx448_aes256gcm_sha512_ed448,
);

/// `0x0006` = `MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448`: `0x0004`
/// with ChaCha20-Poly1305.
pub const Mls256X448ChaCha20Poly1305Sha512Ed448 = CipherSuite(
    hpke.X448Kem,
    hpke.ChaCha20Poly1305,
    std.crypto.kdf.hkdf.HkdfSha512,
    std.crypto.hash.sha2.Sha512,
    Ed448,
    .mls_256_dhkemx448_chacha20poly1305_sha512_ed448,
);

/// FIPS 204 ML-DSA (pure, empty context — draft-ietf-mls-pq-ciphersuites-08
/// §3.2) in the `std.crypto.sign.Ed25519` shape `CipherSuite` expects, over
/// std's `std.crypto.sign.mldsa` (owner 2026-12-09: no fork, no vendoring).
/// Public keys travel as `pkEncode` and signatures as `sigEncode` output,
/// raw. The private key the interop shape carries (`seed_length`) is the
/// 32-byte FIPS 204 seed ξ; the draft does not fix a private-key format and
/// the seed is what draft-ietf-lamps-dilithium-certificates and
/// draft-ietf-hpke-pq (for ML-KEM) serialize.
///
/// **Why a wrapper and not std's types directly.** std's ML-DSA is at the
/// FIPS 204 reference level for constant time (valgrind 2026-12-09: every
/// context public or an accepted rejection), but has no wipe and no burn:
/// keygen leaves more than a whole secret key on the dead stack, and every
/// signature leaves the whole rho' (the mask seed; with the public signature
/// it gives s1). So keygen and signing run one frame down and are followed
/// by `burn.stack` deep enough for std's frames (`keygen_burn`,
/// `sign_burn`, measured by `stackprobe_mldsa_test.zig`), and signing goes
/// through `SecretKey.signer()` (by pointer), never `KeyPair.sign` (which
/// copies the whole key pair by value). Verification is public but reaches
/// deeper than the module's `group_burn`; it is burned too (`verify_burn`)
/// so the residue rule of the group-level probes still reads every frame.
///
/// Signing is DETERMINISTIC (FIPS 204's `rnd = {0}^32` variant), as every
/// other suite's signing in this module is (`SignWithLabel` passes no
/// noise). `PublicKey` and `Signature` hold the encodings only: std's
/// `PublicKey` caches the expanded matrix A (up to 57 KiB for ML-DSA-87),
/// which would make every by-value public key in the group code that large.
///
/// Stack: std's keygen touches 336/571/900 KiB (44/65/87), so an ML-DSA
/// suite needs a thread stack of at least ~1.2 MiB.
pub fn MlDsa(comptime M: type, comptime keygen_burn: usize, comptime sign_burn: usize, comptime verify_burn: usize) type {
    return struct {
        pub const Std = M;

        pub const PublicKey = struct {
            bytes: [encoded_length]u8,

            pub const encoded_length = M.PublicKey.encoded_length;

            /// Every byte string of this length is a `pkEncode` output
            /// (FIPS 204 `pkDecode` cannot fail), so this only copies; the
            /// error union is the `std.crypto.sign` shape.
            pub fn fromBytes(b: [encoded_length]u8) error{}!PublicKey {
                return .{ .bytes = b };
            }

            pub fn toBytes(pk: PublicKey) [encoded_length]u8 {
                return pk.bytes;
            }
        };

        pub const Signature = struct {
            bytes: [encoded_length]u8,

            pub const encoded_length = M.Signature.encoded_length;

            /// The encoding is checked at `verify` (a malformed hint fails
            /// verification there, FIPS 204 `sigDecode`).
            pub fn fromBytes(b: [encoded_length]u8) Signature {
                return .{ .bytes = b };
            }

            pub fn toBytes(sig: Signature) [encoded_length]u8 {
                return sig.bytes;
            }

            pub fn verify(sig: Signature, msg: []const u8, pk: PublicKey) error{SignatureVerificationFailed}!void {
                return burn.run(verify_burn, error{SignatureVerificationFailed}!void, verifyBody, .{ &sig.bytes, msg, &pk.bytes });
            }

            fn verifyBody(sig: *const [encoded_length]u8, msg: []const u8, pk: *const [PublicKey.encoded_length]u8) error{SignatureVerificationFailed}!void {
                const s = M.Signature.fromBytes(sig.*) catch return error.SignatureVerificationFailed;
                const k = M.PublicKey.fromBytes(pk.*) catch return error.SignatureVerificationFailed;
                s.verify(msg, k) catch return error.SignatureVerificationFailed;
            }
        };

        pub const KeyPair = struct {
            public_key: PublicKey,
            /// std's expanded secret key (with its NTT caches and A). The
            /// owner wipes it (`std.crypto.secureZero` over the pair).
            secret_key: M.SecretKey,

            pub const seed_length = M.seed_length;

            /// FIPS 204 `ML-DSA.KeyGen_internal(ξ)`. Error union for the
            /// `std.crypto.sign` shape; it never fails. The result is
            /// copied out of this frame: a caller that must not hold a
            /// second copy uses `generateDeterministicInto`.
            pub fn generateDeterministic(seed: [seed_length]u8) error{}!KeyPair {
                var kp: KeyPair = undefined;
                generateDeterministicInto(&kp, &seed);
                return kp;
            }

            /// `generateDeterministic` with the seed by pointer and the pair
            /// through `out` only, std's frames burned.
            pub fn generateDeterministicInto(out: *KeyPair, seed: *const [seed_length]u8) void {
                burn.run(keygen_burn, void, keygenBody, .{ out, seed });
            }

            fn keygenBody(out: *KeyPair, seed: *const [seed_length]u8) void {
                const keys = M.newKeyFromSeed(seed);
                out.secret_key = keys.sk;
                out.public_key = .{ .bytes = keys.pk.toBytes() };
            }

            /// `ML-DSA.Sign` with the empty context, deterministic when
            /// `noise` is null, hedged with it.
            pub fn sign(kp: *const KeyPair, msg: []const u8, noise: ?[M.noise_length]u8) error{}!Signature {
                var out: Signature = undefined;
                burn.run(sign_burn, void, signBody, .{ &out, kp, msg, if (noise) |*n| n else null });
                return out;
            }

            fn signBody(out: *Signature, kp: *const KeyPair, msg: []const u8, noise: ?*const [M.noise_length]u8) void {
                // `signer` fails only on a context over 255 bytes; this one is empty.
                var s = kp.secret_key.signer(if (noise) |n| n.* else null) catch unreachable;
                s.update(msg);
                out.* = .{ .bytes = s.finalize().toBytes() };
            }
        };
    };
}

/// ML-DSA-44/65/87 for the `0x0020`-`0x0022` suites. Burn sizes: the stack
/// std's calls touched (2026-12-09, Zig 0.17.1 ReleaseFast: keygen
/// 336/571/900 KiB, `signer()+finalize` 111/157/251 KiB, `verify`
/// 132/217/372 KiB) rounded up, checked by `stackprobe_mldsa_test.zig`.
pub const MlDsa44 = MlDsa(std.crypto.sign.mldsa.MLDSA44, 384 * 1024, 128 * 1024, 160 * 1024);
pub const MlDsa65 = MlDsa(std.crypto.sign.mldsa.MLDSA65, 640 * 1024, 192 * 1024, 256 * 1024);
pub const MlDsa87 = MlDsa(std.crypto.sign.mldsa.MLDSA87, 1024 * 1024, 288 * 1024, 432 * 1024);

// ── post-quantum KEM suites (draft-ietf-mls-pq-ciphersuites-08) ─────────

/// One of `hpke`'s post-quantum KEMs (draft-ietf-hpke-pq: ML-KEM-768/1024
/// and the hybrids MLKEM768-X25519 = X-Wing, MLKEM768-P256, MLKEM1024-P384)
/// in the KEM shape the rest of this module uses: a `KeyPair` with the
/// serialized private key in `secret_key` (the KEM's seed, which is what
/// draft-ietf-hpke-pq serializes) next to the expanded key `decap` needs,
/// `keyPairFromSecret`, `fromParts`. Everything else is `hpke`'s.
pub fn PqKem(comptime K: type) type {
    return struct {
        pub const Inner = K;
        pub const kem_id = K.kem_id;
        pub const Nsecret = K.Nsecret;
        pub const Npk = K.Npk;
        pub const Nsk = K.Nsk;
        pub const Nenc = K.Nenc;
        pub const PublicKey = K.PublicKey;
        pub const EncappedKey = K.EncappedKey;
        pub const Ephemeral = K.Ephemeral;
        pub const Encapped = K.Encapped;

        pub const KeyPair = struct {
            /// The serialized private key (draft-ietf-hpke-pq: the seed).
            secret_key: [Nsk]u8,
            public_key: PublicKey,
            inner: K.KeyPair,
        };

        fn fill(out: *KeyPair) void {
            out.secret_key = out.inner.seed;
            out.public_key = out.inner.public_key;
        }

        // Every secret-touching entry below runs one frame down under
        // `burn.kem_burn` (the module's secret-API rule); `hpke`/`mlkem`
        // burn their own, deeper frames.

        pub fn generateKeyPair(out: *KeyPair, io: std.Io) void {
            burn.run(burn.kem_burn, void, generateKeyPairBody, .{ out, io });
        }

        fn generateKeyPairBody(out: *KeyPair, io: std.Io) void {
            K.generateKeyPair(&out.inner, io);
            fill(out);
        }

        pub fn deriveKeyPair(out: *KeyPair, ikm: []const u8) void {
            burn.run(burn.kem_burn, void, deriveKeyPairBody, .{ out, ikm });
        }

        fn deriveKeyPairBody(out: *KeyPair, ikm: []const u8) void {
            K.deriveKeyPair(&out.inner, ikm);
            fill(out);
        }

        /// Any `Nsk` bytes are a seed, so this cannot fail (the error union
        /// is the DHKEMs' shape).
        pub fn keyPairFromSecret(out: *KeyPair, sk: *const [Nsk]u8) error{}!void {
            burn.run(burn.kem_burn, void, keyPairFromSecretBody, .{ out, sk });
        }

        fn keyPairFromSecretBody(out: *KeyPair, sk: *const [Nsk]u8) void {
            K.fromSeed(&out.inner, sk);
            fill(out);
        }

        /// The pair of a receiver's private key, checked against the public
        /// key it is supposed to belong to.
        pub fn fromParts(out: *KeyPair, sk: *const [Nsk]u8, pk: *const [Npk]u8) error{PrivateKeyMismatch}!void {
            return burn.run(burn.kem_burn, error{PrivateKeyMismatch}!void, fromPartsBody, .{ out, sk, pk });
        }

        fn fromPartsBody(out: *KeyPair, sk: *const [Nsk]u8, pk: *const [Npk]u8) error{PrivateKeyMismatch}!void {
            K.fromSeed(&out.inner, sk);
            fill(out);
            if (!std.mem.eql(u8, &out.public_key, pk)) {
                std.crypto.secureZero(u8, std.mem.asBytes(out));
                return error.PrivateKeyMismatch;
            }
        }

        /// `hpke`'s admission check (a non-canonical ML-KEM half, an
        /// off-curve or low-order curve half): what `group.zig`'s
        /// `isUnusableHpkeKey` refuses at every admission point.
        pub fn validatePublicKey(pk: *const PublicKey) error{DeserializeError}!void {
            return K.validatePublicKey(pk);
        }

        pub fn generateEphemeral(out: *Ephemeral, io: std.Io) void {
            K.generateEphemeral(out, io);
        }

        pub fn encap(out: *Encapped, pkR: PublicKey, io: std.Io) @TypeOf(K.encap(out, pkR, io)) {
            return K.encap(out, pkR, io);
        }

        pub fn encapDeterministic(out: *Encapped, pkR: PublicKey, eph: *const Ephemeral) @TypeOf(K.encapDeterministic(out, pkR, eph)) {
            return K.encapDeterministic(out, pkR, eph);
        }

        pub fn decap(out: *[Nsecret]u8, enc: EncappedKey, skR: *const KeyPair) @TypeOf(K.decap(out, enc, &skR.inner)) {
            return burn.run(burn.kem_burn, @TypeOf(K.decap(out, enc, &skR.inner)), decapBody, .{ out, enc, skR });
        }

        fn decapBody(out: *[Nsecret]u8, enc: EncappedKey, skR: *const KeyPair) @TypeOf(K.decap(out, enc, &skR.inner)) {
            return K.decap(out, enc, &skR.inner);
        }
    };
}

const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
const Sha384 = std.crypto.hash.sha2.Sha384;

/// `0x0010` = `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`: X-Wing
/// (KEM `0x647a`) + HKDF-SHA256 + AES-128-GCM + SHA-256 + Ed25519.
pub const Mls128XWingAes128GcmSha256Ed25519 = CipherSuite(PqKem(hpke.MlKem768X25519Kem), aesgcm.Aes128Gcm, std.crypto.kdf.hkdf.HkdfSha256, std.crypto.hash.sha2.Sha256, std.crypto.sign.Ed25519, .mls_128_mlkem768x25519_aes128gcm_sha256_ed25519);
/// `0x0011` = `MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519`.
pub const Mls128XWingAes256GcmSha384Ed25519 = CipherSuite(PqKem(hpke.MlKem768X25519Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, std.crypto.sign.Ed25519, .mls_128_mlkem768x25519_aes256gcm_sha384_ed25519);
/// `0x0012` = `MLS_128_MLKEM768P256_AES128GCM_SHA256_P256` (KEM `0x0050`).
pub const Mls128MlKem768P256Aes128GcmSha256P256 = CipherSuite(PqKem(hpke.MlKem768P256Kem), aesgcm.Aes128Gcm, std.crypto.kdf.hkdf.HkdfSha256, std.crypto.hash.sha2.Sha256, p256.EcdsaP256Sha256, .mls_128_mlkem768p256_aes128gcm_sha256_p256);
/// `0x0013` = `MLS_128_MLKEM768P256_AES256GCM_SHA384_P256`.
pub const Mls128MlKem768P256Aes256GcmSha384P256 = CipherSuite(PqKem(hpke.MlKem768P256Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, p256.EcdsaP256Sha256, .mls_128_mlkem768p256_aes256gcm_sha384_p256);
/// `0x0014` = `MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384` (KEM `0x0051`).
pub const Mls192MlKem1024P384Aes256GcmSha384P384 = CipherSuite(PqKem(hpke.MlKem1024P384Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, p384.EcdsaP384Sha384, .mls_192_mlkem1024p384_aes256gcm_sha384_p384);
/// `0x0015` = `MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519` (KEM `0x0041`).
pub const Mls128MlKem768Aes256GcmSha384Ed25519 = CipherSuite(PqKem(hpke.MlKem768Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, std.crypto.sign.Ed25519, .mls_128_mlkem768_aes256gcm_sha384_ed25519);
/// `0x0016` = `MLS_128_MLKEM768_AES256GCM_SHA384_P256`.
pub const Mls128MlKem768Aes256GcmSha384P256 = CipherSuite(PqKem(hpke.MlKem768Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, p256.EcdsaP256Sha256, .mls_128_mlkem768_aes256gcm_sha384_p256);
/// `0x0017` = `MLS_192_MLKEM1024_AES256GCM_SHA384_P384` (KEM `0x0042`).
pub const Mls192MlKem1024Aes256GcmSha384P384 = CipherSuite(PqKem(hpke.MlKem1024Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, p384.EcdsaP384Sha384, .mls_192_mlkem1024_aes256gcm_sha384_p384);

// ── post-quantum signature suites (draft-ietf-mls-pq-ciphersuites-08) ───

/// `0x0020` = `MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44`:
/// X-Wing (KEM `0x647a`) + HKDF-SHA384 + ChaCha20-Poly1305 + SHA-384 +
/// ML-DSA-44.
pub const Mls128XWingChaCha20Poly1305Sha384MlDsa44 = CipherSuite(PqKem(hpke.MlKem768X25519Kem), hpke.ChaCha20Poly1305, HkdfSha384, Sha384, MlDsa44, .mls_128_mlkem768x25519_chacha20poly1305_sha384_mldsa44);
/// `0x0021` = `MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65` (KEM `0x0041`).
pub const Mls192MlKem768Aes256GcmSha384MlDsa65 = CipherSuite(PqKem(hpke.MlKem768Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, MlDsa65, .mls_192_mlkem768_aes256gcm_sha384_mldsa65);
/// `0x0022` = `MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87` (KEM `0x0042`).
pub const Mls256MlKem1024Aes256GcmSha384MlDsa87 = CipherSuite(PqKem(hpke.MlKem1024Kem), aesgcm.Aes256Gcm, HkdfSha384, Sha384, MlDsa87, .mls_256_mlkem1024_aes256gcm_sha384_mldsa87);

/// The post-quantum suites of draft-ietf-mls-pq-ciphersuites-08, all eleven
/// (`0x0010`-`0x0017` with classical signatures, `0x0020`-`0x0022` with
/// ML-DSA). Kept apart from `supported`: RFC 9420's interop vectors cover
/// none of them, and their code points are requested, not assigned.
pub const pq_supported = .{
    Mls128XWingAes128GcmSha256Ed25519,
    Mls128XWingAes256GcmSha384Ed25519,
    Mls128MlKem768P256Aes128GcmSha256P256,
    Mls128MlKem768P256Aes256GcmSha384P256,
    Mls192MlKem1024P384Aes256GcmSha384P384,
    Mls128MlKem768Aes256GcmSha384Ed25519,
    Mls128MlKem768Aes256GcmSha384P256,
    Mls192MlKem1024Aes256GcmSha384P384,
    Mls128XWingChaCha20Poly1305Sha384MlDsa44,
    Mls192MlKem768Aes256GcmSha384MlDsa65,
    Mls256MlKem1024Aes256GcmSha384MlDsa87,
};

/// The suite a caller with no suite-negotiation needs of its own should
/// reach for first — RFC 9420 §16.1's mandatory-to-implement `0x0001`.
pub const default = Mls128X25519Aes128GcmSha256Ed25519;

/// Every suite this module instantiates, in registry order. The official
/// interop vectors are driven once per entry (`kat_*_test.zig`), so adding
/// a suite here is what puts it under every vector file.
pub const supported = .{
    Mls128X25519Aes128GcmSha256Ed25519,
    Mls128P256Aes128GcmSha256P256,
    Mls128X25519ChaCha20Poly1305Sha256Ed25519,
    Mls256X448Aes256GcmSha512Ed448,
    Mls256P521Aes256GcmSha512P521,
    Mls256X448ChaCha20Poly1305Sha512Ed448,
    Mls256P384Aes256GcmSha384P384,
};

// ── tests ─────────────────────────────────────────────────────────────

const testing = std.testing;

test "CipherSuiteId: 0x0001 matches RFC 9420 §17.1's registry value" {
    try testing.expectEqual(@as(u16, 0x0001), @backingInt(CipherSuiteId.mls_128_dhkemx25519_aes128gcm_sha256_ed25519));
}

test "default suite: widths match RFC 9420 §17.1's MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 row" {
    // "128"-level suite: 128-bit AEAD key, 32-byte (256-bit) KDF/hash
    // output (HKDF-SHA256/SHA-256 always produce 32 bytes regardless of
    // the AEAD's own key size — this is normal, not a suite mismatch).
    try testing.expectEqual(@as(usize, 32), default.Nh);
    try testing.expectEqual(@as(usize, 16), default.Nk);
    try testing.expectEqual(@as(usize, 12), default.Nn);
    try testing.expectEqual(@as(usize, 64), default.Nx); // Ed25519: R(32) || S(32)
    try testing.expectEqual(@as(usize, 32), default.Nm); // HMAC-SHA256
    try testing.expectEqual(CipherSuiteId.mls_128_dhkemx25519_aes128gcm_sha256_ed25519, default.id);
}

test "0x0003: widths match RFC 9420 §17.1's MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 row" {
    const S = Mls128X25519ChaCha20Poly1305Sha256Ed25519;
    try testing.expectEqual(@as(u16, 0x0003), @backingInt(S.id));
    try testing.expectEqual(@as(usize, 32), S.Nh);
    try testing.expectEqual(@as(usize, 32), S.Nk); // ChaCha20: 256-bit key
    try testing.expectEqual(@as(usize, 12), S.Nn);
    try testing.expectEqual(@as(usize, 16), S.Aead.tag_length);
    try testing.expectEqual(@as(usize, 32), S.Nm);
}

test "0x0002: widths match RFC 9420 §17.1's MLS_128_DHKEMP256_AES128GCM_SHA256_P256 row" {
    const S = Mls128P256Aes128GcmSha256P256;
    try testing.expectEqual(@as(u16, 0x0002), @backingInt(S.id));
    try testing.expect(S.sig_is_ecdsa);
    try testing.expectEqual(@as(usize, 32), S.Nh);
    try testing.expectEqual(@as(usize, 16), S.Nk);
    try testing.expectEqual(@as(usize, 65), S.Nspk); // uncompressed SEC1
    try testing.expectEqual(@as(usize, 32), S.Nssk);
    try testing.expectEqual(@as(usize, 65), S.Kem.Npk);
}

test "0x0005: widths match RFC 9420 §17.1's MLS_256_DHKEMP521_AES256GCM_SHA512_P521 row" {
    const S5 = Mls256P521Aes256GcmSha512P521;
    try testing.expectEqual(@as(u16, 0x0005), @backingInt(S5.id));
    try testing.expectEqual(@as(usize, 64), S5.Nh);
    try testing.expectEqual(@as(usize, 32), S5.Nk);
    try testing.expectEqual(@as(usize, 64), S5.Nm);
    try testing.expectEqual(@as(usize, 133), S5.Nspk);
    try testing.expectEqual(@as(usize, 66), S5.Nssk);
}

test "0x0007: widths match RFC 9420 §17.1's MLS_256_DHKEMP384_AES256GCM_SHA384_P384 row" {
    const S7 = Mls256P384Aes256GcmSha384P384;
    try testing.expectEqual(@as(u16, 0x0007), @backingInt(S7.id));
    try testing.expectEqual(@as(usize, 48), S7.Nh);
    try testing.expectEqual(@as(usize, 32), S7.Nk);
    try testing.expectEqual(@as(usize, 48), S7.Nm);
    try testing.expectEqual(@as(usize, 97), S7.Nspk);
    try testing.expectEqual(@as(usize, 48), S7.Nssk);
}

test "0x0004/0x0006: widths match RFC 9420 §17.1's X448/Ed448 rows, and Ed448 signs and verifies" {
    inline for (.{ Mls256X448Aes256GcmSha512Ed448, Mls256X448ChaCha20Poly1305Sha512Ed448 }, .{ 0x0004, 0x0006 }) |S, id| {
        try testing.expectEqual(@as(u16, id), @backingInt(S.id));
        try testing.expect(!S.sig_is_ecdsa);
        try testing.expectEqual(@as(usize, 64), S.Nh);
        try testing.expectEqual(@as(usize, 32), S.Nk);
        try testing.expectEqual(@as(usize, 64), S.Nm);
        try testing.expectEqual(@as(usize, 114), S.Nx);
        try testing.expectEqual(@as(usize, 57), S.Nspk);
        try testing.expectEqual(@as(usize, 57), S.Nssk);
        try testing.expectEqual(@as(usize, 56), S.Kem.Npk);
    }
    const S = Mls256X448Aes256GcmSha512Ed448;
    // RFC 8032 §7.4 "-----blank" (Ed448, empty message, empty context).
    var seed: [57]u8 = undefined;
    _ = try std.fmt.hexToBytes(&seed, "6c82a562cb808d10d632be89c8513ebf6c929f34ddfa8c9f63c9960ef6e348a3528c8a3fcc2f044e39a3fc5b94492f8f032e7549a20098f95b");
    var want_pk: [57]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want_pk, "5fd7449b59b461fd2ce787ec616ad46a1da1342485a70e1f8a0ea75d80e96778edf124769b46c7061bd6783df1e50f6cd1fa1abeafe8256180");
    var want_sig: [114]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want_sig, "533a37f6bbe457251f023c0d88f976ae2dfb504a843e34d2074fd823d41a591f2b233f034f628281f2fd7a22ddd47d7828c59bd0a21bfd3980ff0d2028d4b18a9df63e006c5d1c2d345b925d8dc00b4104852db99ac5c7cdda8530a113a0f4dbb61149f05a7363268c71d95808ff2e652600");
    var kp: S.Sig.KeyPair = undefined;
    try S.signatureKeyPair(&seed, &kp);
    try testing.expectEqualSlices(u8, &want_pk, &S.encodePublicKey(kp.public_key));
    const sig = S.encodeSignature(try kp.sign("", null));
    try testing.expectEqualSlices(u8, &want_sig, sig.slice());
    try (try S.decodeSignature(sig.slice())).verify("", try S.decodePublicKey(&want_pk));
    try testing.expectError(error.SignatureVerificationFailed, (try S.decodeSignature(sig.slice())).verify("x", kp.public_key));
    try testing.expectError(error.WrongKeyLength, S.decodeSignature(sig.slice()[0..113]));
}

test "ECDSA encodings: compressed keys and malformed DER are refused, a signature round-trips" {
    const S = Mls128P256Aes128GcmSha256P256;
    const kp = try S.Sig.KeyPair.generateDeterministic(@splat(0x11));
    const pk = S.encodePublicKey(kp.public_key);
    try testing.expectEqual(@as(u8, 0x04), pk[0]);
    _ = try S.decodePublicKey(&pk);
    // RFC 9420 §5.1.1: uncompressed only.
    const compressed = kp.public_key.toCompressedSec1();
    try testing.expectError(error.WrongKeyLength, S.decodePublicKey(&compressed));
    var bad_prefix = pk;
    bad_prefix[0] = 0x06; // hybrid form, same length
    try testing.expectError(error.WrongKeyLength, S.decodePublicKey(&bad_prefix));

    const sig = try kp.sign("msg", null);
    const der = S.encodeSignature(sig);
    try testing.expectEqual(@as(u8, 0x30), der.slice()[0]);
    const back = try S.decodeSignature(der.slice());
    try back.verify("msg", kp.public_key);
    try testing.expectError(error.WrongKeyLength, S.decodeSignature(der.slice()[0 .. der.len - 1]));
    try testing.expectError(error.WrongKeyLength, S.decodeSignature(&sig.toBytes())); // raw r||s is not DER
}

test "EdDSA encodings: a signature or key of the wrong length is WrongKeyLength" {
    const S = default;
    try testing.expect(!S.sig_is_ecdsa);
    const kp = try S.Sig.KeyPair.generateDeterministic(@splat(0x22));
    const pk = S.encodePublicKey(kp.public_key);
    try testing.expectError(error.WrongKeyLength, S.decodePublicKey(pk[0..31]));
    const sig = S.encodeSignature(try kp.sign("m", null));
    try testing.expectEqual(@as(usize, 64), sig.len);
    try testing.expectError(error.WrongKeyLength, S.decodeSignature(sig.slice()[0..63]));
    _ = try S.decodeSignature(sig.slice());
    var seed: [S.Nssk]u8 = @splat(0x22);
    var again: S.Sig.KeyPair = undefined;
    try S.signatureKeyPair(&seed, &again);
    try testing.expectEqualSlices(u8, &pk, &S.encodePublicKey(again.public_key));
}

test "default suite: hash() is plain SHA-256" {
    const got = default.hash("abc");
    // NIST SHA-256 KAT for the 3-byte message "abc".
    const want = [_]u8{
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    try testing.expectEqualSlices(u8, &want, &got);
}

test "mutation 2026-11-25: Ed448 PublicKey.fromBytes refuses a 57-byte string that is not a curve point" {
    const bad: [57]u8 = @splat(0xff);
    if (Ed448.PublicKey.fromBytes(bad)) |_| return error.TestUnexpectedResult else |_| {}
}

test "PQ suites: draft-ietf-mls-pq-ciphersuites-08 Table 2 (KEM, KDF, AEAD, hash per value) and the widths" {
    const rows = .{
        .{ Mls128XWingAes128GcmSha256Ed25519, 0x0010, 0x647a, 32, 16 },
        .{ Mls128XWingAes256GcmSha384Ed25519, 0x0011, 0x647a, 48, 32 },
        .{ Mls128MlKem768P256Aes128GcmSha256P256, 0x0012, 0x0050, 32, 16 },
        .{ Mls128MlKem768P256Aes256GcmSha384P256, 0x0013, 0x0050, 48, 32 },
        .{ Mls192MlKem1024P384Aes256GcmSha384P384, 0x0014, 0x0051, 48, 32 },
        .{ Mls128MlKem768Aes256GcmSha384Ed25519, 0x0015, 0x0041, 48, 32 },
        .{ Mls128MlKem768Aes256GcmSha384P256, 0x0016, 0x0041, 48, 32 },
        .{ Mls192MlKem1024Aes256GcmSha384P384, 0x0017, 0x0042, 48, 32 },
        .{ Mls128XWingChaCha20Poly1305Sha384MlDsa44, 0x0020, 0x647a, 48, 32 },
        .{ Mls192MlKem768Aes256GcmSha384MlDsa65, 0x0021, 0x0041, 48, 32 },
        .{ Mls256MlKem1024Aes256GcmSha384MlDsa87, 0x0022, 0x0042, 48, 32 },
    };
    inline for (rows) |r| {
        const S = r[0];
        try testing.expectEqual(@as(u16, r[1]), @backingInt(S.id));
        try testing.expectEqual(@as(u16, r[2]), S.Kem.kem_id);
        try testing.expectEqual(@as(usize, r[3]), S.Nh);
        try testing.expectEqual(@as(usize, r[4]), S.Nk);
        // The 768 KEMs' encapsulation is not the public key's width (the
        // 1024 ones happen to match: 1568 = 1568, +97 for P-384).
        try testing.expectEqual(r[2] == 0x0051 or r[2] == 0x0042, S.Nenc == S.Kem.Npk);
    }
    // X-Wing: 1216-byte public key, 1120-byte encapsulation, 32-byte seed.
    try testing.expectEqual(@as(usize, 1216), Mls128XWingAes128GcmSha256Ed25519.Kem.Npk);
    try testing.expectEqual(@as(usize, 1120), Mls128XWingAes128GcmSha256Ed25519.Nenc);
    try testing.expectEqual(@as(usize, 32), Mls128XWingAes128GcmSha256Ed25519.Kem.Nsk);
    try testing.expectEqual(@as(usize, 64), Mls128MlKem768Aes256GcmSha384Ed25519.Kem.Nsk);
}

test "PqKem: the seed is the serialized private key; fromParts refuses a key that is not the public key's" {
    const K = PqKem(hpke.MlKem768X25519Kem);
    var a: K.KeyPair = undefined;
    K.deriveKeyPair(&a, "ikm");
    var b: K.KeyPair = undefined;
    try K.keyPairFromSecret(&b, &a.secret_key);
    try testing.expectEqualSlices(u8, &a.public_key, &b.public_key);
    var c: K.KeyPair = undefined;
    try K.fromParts(&c, &a.secret_key, &a.public_key);
    var other = a.public_key;
    other[0] ^= 1;
    try testing.expectError(error.PrivateKeyMismatch, K.fromParts(&c, &a.secret_key, &other));
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&c), 0));
}

test "ML-DSA suites: widths are FIPS 204's, signing is std's deterministic ML-DSA byte for byte, verify refuses what it must" {
    // FIPS 204 Table 2: public key / signature bytes for ML-DSA-44/65/87.
    const rows = .{
        .{ Mls128XWingChaCha20Poly1305Sha384MlDsa44, 1312, 2420 },
        .{ Mls192MlKem768Aes256GcmSha384MlDsa65, 1952, 3309 },
        .{ Mls256MlKem1024Aes256GcmSha384MlDsa87, 2592, 4627 },
    };
    inline for (rows) |r| {
        const S = r[0];
        const M = S.Sig.Std;
        try testing.expect(!S.sig_is_ecdsa);
        try testing.expectEqual(@as(usize, r[1]), S.Nspk);
        try testing.expectEqual(@as(usize, r[2]), S.Nx);
        try testing.expectEqual(@as(usize, 32), S.Nssk);
        try testing.expect(S.Hash == Sha384);

        const seed: [32]u8 = @splat(0x5a);
        const kp = try std.heap.page_allocator.create(S.Sig.KeyPair); // global-alloc-ok: a large test value off the stack
        defer std.heap.page_allocator.destroy(kp); // global-alloc-ok: see above
        try S.signatureKeyPair(&seed, kp);
        const ref = try std.heap.page_allocator.create(M.KeyPair); // global-alloc-ok: see above
        defer std.heap.page_allocator.destroy(ref); // global-alloc-ok: see above
        ref.* = try M.KeyPair.generateDeterministic(seed);
        try testing.expectEqualSlices(u8, &ref.public_key.toBytes(), &S.encodePublicKey(kp.public_key));
        // The by-value path gives the same pair.
        const kp2 = try S.Sig.KeyPair.generateDeterministic(seed);
        try testing.expectEqualSlices(u8, &kp.public_key.bytes, &kp2.public_key.bytes);

        const msg = "MLS 1.0 sign content";
        const sig = try kp.sign(msg, null);
        const want = try ref.sign(msg, null);
        try testing.expectEqualSlices(u8, &want.toBytes(), S.encodeSignature(sig).slice());
        const pk = try S.decodePublicKey(&S.encodePublicKey(kp.public_key));
        const back = try S.decodeSignature(S.encodeSignature(sig).slice());
        try back.verify(msg, pk);
        // Hedged signing differs and still verifies.
        const hedged = try kp.sign(msg, @splat(7));
        try testing.expect(!std.mem.eql(u8, &hedged.bytes, &sig.bytes));
        try hedged.verify(msg, pk);

        try testing.expectError(error.SignatureVerificationFailed, back.verify("MLS 1.0 sign contenu", pk));
        var flipped = sig;
        flipped.bytes[5] ^= 1;
        try testing.expectError(error.SignatureVerificationFailed, flipped.verify(msg, pk));
        const other = try S.Sig.KeyPair.generateDeterministic(@splat(0xa5));
        try testing.expectError(error.SignatureVerificationFailed, sig.verify(msg, other.public_key));
        // A hint field that is not a valid encoding (FIPS 204 sigDecode:
        // the last k bytes are non-decreasing indices) fails, not panics.
        var bad = sig;
        @memset(bad.bytes[bad.bytes.len - 8 ..], 0xff);
        try testing.expectError(error.SignatureVerificationFailed, bad.verify(msg, pk));
        try testing.expectError(error.WrongKeyLength, S.decodeSignature(S.encodeSignature(sig).slice()[0 .. S.Nx - 1]));
        try testing.expectError(error.WrongKeyLength, S.decodePublicKey(S.encodePublicKey(kp.public_key)[1..]));
    }
}
