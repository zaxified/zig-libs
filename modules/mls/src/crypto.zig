// SPDX-License-Identifier: MIT
//! mls.crypto — the labeled-crypto primitives RFC 9420 §5 builds every
//! higher-level MLS derivation on: `RefHash`/`MakeKeyPackageRef`/
//! `MakeProposalRef` (§5.2), `ExpandWithLabel`/`DeriveSecret` (§8),
//! `DeriveTreeSecret` (§9.1), `SignWithLabel`/`VerifyWithLabel` (§5.1.2),
//! and `EncryptWithLabel`/`DecryptWithLabel` (§5.1.3). Every later MLS
//! part (key schedule, TreeKEM, framing) is built ENTIRELY out of these
//! seven functions plus `treemath.zig` — nothing here is provisional.
//!
//! Two of MLS's own label-framing structs (`KDFLabel`, `SignContent`,
//! `EncryptContext` — RFC 9420 §8/§5.1.2/§5.1.3) look superficially like
//! `hpke.suite`'s `LabeledExtract`/`LabeledExpand` but are a SEPARATE wire
//! encoding, not a call into HPKE's own labeling: HPKE's construction
//! prepends `"HPKE-v1" || suite_id`; MLS's prepends nothing but writes its
//! own `KDFLabel`/`SignContent`/`EncryptContext` struct (via
//! `codec.Writer`) and calls `KDF.Expand`/the signature scheme DIRECTLY.
//! The one place this file DOES hand off to `hpke` wholesale is
//! `EncryptWithLabel`/`DecryptWithLabel` (RFC 9420 §5.1.3: "The functions
//! SealBase and OpenBase are defined in Section 6.1 of [RFC9180]") — MLS's
//! own label framing there becomes HPKE's `info` parameter, and HPKE then
//! applies ITS OWN "HPKE-v1"+suite_id labeling around that on top; the two
//! layers compose, they don't collide.
//!
//! Scratch-buffer note: `ExpandWithLabel`/`SignWithLabel`/`VerifyWithLabel`/
//! `EncryptWithLabel`/`DecryptWithLabel` each assemble ONE contiguous
//! label-framing buffer on the stack (`label_scratch_len` bytes) before
//! calling into the KDF/signature/HPKE primitive — the same fixed-buffer-
//! plus-typed-error shape `hpke.suite.labeledExpand` uses for its own
//! "HPKE-v1"+suite_id+label+info assembly, for the identical reason
//! (`Hkdf.expand`/`Ed25519.sign`/HPKE's `info` all need ONE contiguous
//! slice, not a streamed multi-call). `label_scratch_len` (512 bytes,
//! matching `hpke`'s own constant) comfortably covers every label this
//! Part or the KAT vectors use; a LATER part deriving a secret from a
//! multi-kilobyte `GroupContext` (extensions included) may need a larger
//! bound or a caller-supplied scratch slice — tracked in `SPEC.md`'s
//! backlog, not a Part 1 gap for anything exercised here.
//!
//! Model: RFC 9420 §5.1.2 (`SignWithLabel`/`VerifyWithLabel`), §5.1.3
//! (`EncryptWithLabel`/`DecryptWithLabel`), §5.2 (`RefHash`/
//! `MakeKeyPackageRef`/`MakeProposalRef`), §8 (`ExpandWithLabel`/
//! `DeriveSecret`), §9.1 (`DeriveTreeSecret`).

const std = @import("std");
const hpke = @import("hpke");
const ct25519 = @import("ct25519");
const codec = @import("codec.zig");
const suite = @import("suite.zig");
const burn = @import("burn.zig");

/// The `"MLS 1.0 "` prefix RFC 9420 prepends to every `Label` argument of
/// `ExpandWithLabel`/`SignWithLabel`/`EncryptWithLabel` (NOT `RefHash` —
/// see that function's doc comment). Note the trailing space — it's part
/// of the literal per RFC 9420 §5.1.2/§5.1.3/§8 ("label = 'MLS 1.0 ' +
/// Label").
pub const mls10_label_prefix = "MLS 1.0 ";

/// See this file's module doc comment's "Scratch-buffer note".
const label_scratch_len: usize = 512;

pub const Error = error{
    /// The assembled label-framing buffer (`KDFLabel`/`SignContent`/
    /// `EncryptContext`) didn't fit `label_scratch_len` bytes — see the
    /// module doc comment's scratch-buffer note — or more output was asked
    /// for than `KDF.Expand` can give (`255 * KDF.Nh` bytes, RFC 5869 §2.3).
    LabelTooLong,
    /// `RefHash`'s `label`/`value` byte length exceeds
    /// `codec.varint.max_value` (2^30 - 1) and cannot be varint-length-
    /// prefixed at all.
    ValueTooLarge,
} || codec.Error;

// ── §5.2: RefHash / MakeKeyPackageRef / MakeProposalRef ──────────────────

/// RFC 9420 §5.2 `RefHash(label, value) = Hash(RefHashInput)` where
/// `RefHashInput { opaque label<V>; opaque value<V>; }`. Unlike
/// `ExpandWithLabel`/`SignWithLabel`/`EncryptWithLabel`, `label` here is
/// used EXACTLY as passed — NO `"MLS 1.0 "` prefix is added by this
/// function itself (the concrete callers below, `make_keypackage_ref`/
/// `make_proposal_ref`, pass the full `"MLS 1.0 ... Reference"` string
/// literal, matching RFC 9420 §5.2's own `MakeKeyPackageRef`/
/// `MakeProposalRef` definitions verbatim).
///
/// Streams both fields through the hash incrementally (varint length
/// prefix, then the bytes, per field) rather than assembling a
/// contiguous buffer first — `value` is an entire encoded `KeyPackage`/
/// `AuthenticatedContent` in real use and has no fixed upper bound the
/// way `ExpandWithLabel`'s label/context do, so (unlike this file's other
/// label-framing functions) `RefHash` needs no `label_scratch_len` bound
/// at all.
pub fn RefHash(comptime S: type, label: []const u8, value: []const u8) Error![S.Hash.digest_length]u8 {
    var h = S.Hash.init(.{});
    try hashOpaqueVector(S.Hash, &h, label);
    try hashOpaqueVector(S.Hash, &h, value);
    var out: [S.Hash.digest_length]u8 = undefined;
    h.final(&out);
    return out;
}

fn hashOpaqueVector(comptime Hash: type, h: *Hash, bytes: []const u8) Error!void {
    var len_buf: [4]u8 = undefined;
    const len_enc = codec.varint.encode(bytes.len, &len_buf) catch return error.ValueTooLarge;
    h.update(len_enc);
    h.update(bytes);
}

/// RFC 9420 §5.2 `MakeKeyPackageRef(value) = RefHash("MLS 1.0 KeyPackage
/// Reference", value)`. `encoded_key_package` is a fully wire-encoded
/// `KeyPackage` (a later part's `codec`-serialized form) — opaque bytes to
/// this function.
pub fn make_keypackage_ref(comptime S: type, encoded_key_package: []const u8) Error![S.Hash.digest_length]u8 {
    return RefHash(S, "MLS 1.0 KeyPackage Reference", encoded_key_package);
}

/// RFC 9420 §5.2 `MakeProposalRef(value) = RefHash("MLS 1.0 Proposal
/// Reference", value)`. `encoded_authenticated_content` is a fully
/// wire-encoded `AuthenticatedContent` carrying a `Proposal` (a later
/// part's concern) — opaque bytes to this function.
pub fn make_proposal_ref(comptime S: type, encoded_authenticated_content: []const u8) Error![S.Hash.digest_length]u8 {
    return RefHash(S, "MLS 1.0 Proposal Reference", encoded_authenticated_content);
}

// ── §8: ExpandWithLabel / DeriveSecret ────────────────────────────────────

/// Assembles `KDFLabel { uint16 length; opaque label<V>; opaque
/// context<V>; }` (RFC 9420 §8) into `buf`: `length = Length`, `label =
/// "MLS 1.0 " ++ Label`, `context = Context`. Shared by `ExpandWithLabel`
/// (the only caller) — pulled out so the wire-encoding recipe has exactly
/// one implementation.
fn encodeKdfLabel(buf: []u8, length: u16, label: []const u8, context: []const u8) codec.Error![]const u8 {
    var w = codec.Writer.init(buf);
    try w.writeU16(length);
    try w.writeVectorConcat(&.{ mls10_label_prefix, label });
    try w.writeVector(context);
    return w.finish();
}

/// The exact number of bytes `encodeKdfLabel` will write for this
/// (`label`, `context`) pair — i.e. the smallest scratch buffer
/// `ExpandWithLabelScratch` can succeed with. Exposed because the KEY
/// SCHEDULE (RFC 9420 §8) derives `joiner_secret`/`epoch_secret` with a
/// serialized `GroupContext` as `Context`, and a `GroupContext` carrying
/// group extensions has NO fixed upper bound — exactly the case this
/// file's module doc comment flagged as needing more than
/// `label_scratch_len`. Returns `error.VarintTooLarge` if either field is
/// too long to be varint-length-prefixed at all.
pub fn kdfLabelLen(label: []const u8, context: []const u8) Error!usize {
    const full_label_len = mls10_label_prefix.len + label.len;
    return 2 // uint16 length
    + try codec.varint.encodedLen(full_label_len) + full_label_len +
        try codec.varint.encodedLen(context.len) + context.len;
}

/// `ExpandWithLabel` over a CALLER-SUPPLIED scratch buffer, for contexts
/// with no compile-time size bound (a serialized `GroupContext`). Size
/// `scratch` with `kdfLabelLen(label, context)`; anything smaller yields
/// `error.LabelTooLong`.
pub fn ExpandWithLabelScratch(
    comptime S: type,
    secret: *const [S.Nh]u8,
    label: []const u8,
    context: []const u8,
    out: []u8,
    scratch: []u8,
) Error!void {
    return burn.run(burn.kdf_burn, Error!void, expandScratchBody, .{ S, secret, label, context, out, scratch });
}

fn expandScratchBody(
    comptime S: type,
    secret: *const [S.Nh]u8,
    label: []const u8,
    context: []const u8,
    out: []u8,
    scratch: []u8,
) Error!void {
    if (out.len > 255 * S.Nh) return error.LabelTooLong;
    const length = std.math.cast(u16, out.len) orelse return error.LabelTooLong;
    const info = encodeKdfLabel(scratch, length, label, context) catch return error.LabelTooLong;
    S.Hkdf.expand(out, info, secret.*);
}

fn expandBody(comptime S: type, secret: *const [S.Nh]u8, label: []const u8, context: []const u8, out: []u8) Error!void {
    var buf: [label_scratch_len]u8 = undefined;
    return expandScratchBody(S, secret, label, context, out, &buf);
}

/// RFC 9420 §8 `ExpandWithLabel(Secret, Label, Context, Length) =
/// KDF.Expand(Secret, KDFLabel, Length)`. Writes exactly `out.len` bytes
/// (`Length = out.len`). Uses this file's fixed `label_scratch_len` stack
/// buffer — see `ExpandWithLabelScratch` when `context` can be arbitrarily
/// large.
pub fn ExpandWithLabel(comptime S: type, secret: *const [S.Nh]u8, label: []const u8, context: []const u8, out: []u8) Error!void {
    return burn.run(burn.kdf_burn, Error!void, expandBody, .{ S, secret, label, context, out });
}

/// RFC 9420 §8 `DeriveSecret(Secret, Label) = ExpandWithLabel(Secret,
/// Label, "", KDF.Nh)`, into `out` (which may alias `secret`: the KDF reads
/// the whole key before it writes).
pub fn DeriveSecret(comptime S: type, secret: *const [S.Nh]u8, label: []const u8, out: *[S.Nh]u8) Error!void {
    return burn.run(burn.kdf_burn, Error!void, expandBody, .{ S, secret, label, "", out });
}

// ── §9.1: DeriveTreeSecret ────────────────────────────────────────────────

/// RFC 9420 §9.1 `DeriveTreeSecret(Secret, Label, Generation, Length) =
/// ExpandWithLabel(Secret, Label, Generation, Length)`, where `Generation`
/// is encoded as a big-endian `uint32` (this function's `Context`
/// argument to `ExpandWithLabel`). Used by the (later-part) Secret Tree to
/// derive ratchet keys/nonces/next-generation secrets — defined here per
/// the task brief, ahead of the Secret Tree part itself, since it's pure
/// composition of `ExpandWithLabel` plus one `uint32` encode.
pub fn DeriveTreeSecret(comptime S: type, secret: *const [S.Nh]u8, label: []const u8, generation: u32, out: []u8) Error!void {
    var ctx: [4]u8 = undefined;
    std.mem.writeInt(u32, &ctx, generation, .big);
    return burn.run(burn.kdf_burn, Error!void, expandBody, .{ S, secret, label, @as([]const u8, &ctx), out });
}

// ── §5.1.2: SignWithLabel / VerifyWithLabel ───────────────────────────────

/// Assembles `SignContent { opaque label<V>; opaque content<V>; }` (RFC
/// 9420 §5.1.2) into `buf`: `label = "MLS 1.0 " ++ Label`, `content =
/// Content`. Shared by `SignWithLabel`/`VerifyWithLabel`.
fn encodeSignContent(buf: []u8, label: []const u8, content: []const u8) codec.Error![]const u8 {
    var w = codec.Writer.init(buf);
    try w.writeVectorConcat(&.{ mls10_label_prefix, label });
    try w.writeVector(content);
    return w.finish();
}

/// RFC 9420 §5.1.2 `SignWithLabel(SignatureKey, Label, Content) =
/// Signature.Sign(SignatureKey, SignContent)`. Ed25519 signing is
/// DETERMINISTIC (RFC 8032 — no `noise`/hedging is passed to
/// `std.crypto.sign.Ed25519.KeyPair.sign`), so `SignWithLabel` on the same
/// `(key_pair, label, content)` always reproduces the SAME signature
/// bytes — the KAT (`kat_test.zig`) checks this byte-exact against the
/// official vector's `signature` field, not merely a verify-round-trip
/// (which is all a randomized scheme like ECDSA could offer).
/// Error set is INFERRED (like `hpke.sealBase`/`openBase`) — folds in this
/// file's own `Error` (`LabelTooLong`/`ValueTooLarge`/`codec.Error`) plus
/// whatever `S.Sig.KeyPair.sign` itself can fail with (Ed25519:
/// `IdentityElementError`/`NonCanonicalError`/`KeyMismatchError`/
/// `WeakPublicKeyError`) without this file needing to name that set by
/// hand for every possible `S.Sig`.
pub fn SignWithLabel(comptime S: type, key_pair: *const S.Sig.KeyPair, label: []const u8, content: []const u8) SignError(S)!S.Sig.Signature {
    var buf: [label_scratch_len]u8 = undefined;
    const sign_content = encodeSignContent(&buf, label, content) catch return error.LabelTooLong;
    return burn.run(burn.kem_burn, SignError(S)!S.Sig.Signature, signBody, .{ S, key_pair, sign_content });
}

/// `SignWithLabel`'s error set: this file's `LabelTooLong` plus whatever
/// `S.Sig.KeyPair.sign` can return.
pub fn SignError(comptime S: type) type {
    const R = @typeInfo(@TypeOf(S.Sig.KeyPair.sign)).@"fn".return_type.?;
    return error{LabelTooLong} || @typeInfo(R).error_union.error_set;
}

fn signBody(comptime S: type, key_pair: *const S.Sig.KeyPair, sign_content: []const u8) SignError(S)!S.Sig.Signature {
    // Ed25519 suites: `ct25519.signEd25519` is std's `KeyPair.sign` with the
    // same bytes and errors (differentially tested there), `[r]B` on the
    // fixed-base comb — the larger half of a small message's fixed cost
    // (shield 2026-11-25, SPEC § Performance).
    if (comptime S.Sig == std.crypto.sign.Ed25519) return ct25519.signEd25519(key_pair, sign_content, null);
    return key_pair.sign(sign_content, null);
}

/// `Signature.Verify` (RFC 9420 §5.1.2). Ed25519 suites verify the way
/// OpenMLS does (`ed25519-dalek`'s `verify_strict`): canonical `S` and `R`,
/// neither `A` nor `R` the identity, `A` not of small order, and the
/// cofactorless equation `[S]B = R + [k]A` — `ct25519.verifyEd25519Strict`
/// (std's `verifyStrict` verdicts, 4×64 field). Every RFC 8032 signer's
/// output passes; what it refuses beyond std's cofactored `verify` are
/// signatures built with torsion components, which no honest signer makes.
fn verifyBody(comptime S: type, public_key: S.Sig.PublicKey, sign_content: []const u8, signature: S.Sig.Signature) !void {
    if (comptime S.Sig == std.crypto.sign.Ed25519)
        return ct25519.verifyEd25519Strict(signature.toBytes(), sign_content, public_key.toBytes());
    return signature.verify(sign_content, public_key);
}

/// RFC 9420 §5.1.2 `VerifyWithLabel(VerificationKey, Label, Content,
/// SignatureValue) = Signature.Verify(VerificationKey, SignContent,
/// SignatureValue)`. Error set inferred, see `SignWithLabel`'s doc comment.
pub fn VerifyWithLabel(comptime S: type, public_key: S.Sig.PublicKey, label: []const u8, content: []const u8, signature: S.Sig.Signature) !void {
    var buf: [label_scratch_len]u8 = undefined;
    const sign_content = encodeSignContent(&buf, label, content) catch return error.LabelTooLong;
    try verifyBody(S, public_key, sign_content, signature);
}

/// Exactly how many bytes `encodeSignContent(label, content)` needs.
///
/// **RFC 9420's own signed contents are not bounded by
/// `label_scratch_len`.** `GroupInfoTBS` contains a whole `GroupContext`
/// plus the `ratchet_tree` extension (§12.4.3.3), so it is kilobytes for
/// any real group; `FramedContentTBS` for a Commit contains a whole
/// `UpdatePath`, one HPKE ciphertext per resolution entry, so it grows with
/// the group too; `KeyPackageTBS` and `LeafNodeTBS` grow with their
/// extension lists. Every one of those call sites already allocates its
/// TBS buffer, so they use `SignWithLabelAlloc`/`VerifyWithLabelAlloc`
/// below. The fixed-buffer `SignWithLabel`/`VerifyWithLabel` stay for
/// bounded content and still fail closed (`error.LabelTooLong`).
pub fn signContentLen(label: []const u8, content: []const u8) Error!usize {
    const full_label_len = mls10_label_prefix.len + label.len;
    return try codec.varint.encodedLen(full_label_len) + full_label_len +
        try codec.varint.encodedLen(content.len) + content.len;
}

/// `SignWithLabel` over an exactly-sized heap scratch — for content with no
/// compile-time size bound. See `signContentLen`.
pub fn SignWithLabelAlloc(
    comptime S: type,
    allocator: std.mem.Allocator,
    key_pair: *const S.Sig.KeyPair,
    label: []const u8,
    content: []const u8,
) !S.Sig.Signature {
    const buf = try allocator.alloc(u8, try signContentLen(label, content));
    defer allocator.free(buf);
    const sign_content = try encodeSignContent(buf, label, content);
    return burn.run(burn.kem_burn, SignError(S)!S.Sig.Signature, signBody, .{ S, key_pair, sign_content });
}

/// The verifying mirror of `SignWithLabelAlloc`.
pub fn VerifyWithLabelAlloc(
    comptime S: type,
    allocator: std.mem.Allocator,
    public_key: S.Sig.PublicKey,
    label: []const u8,
    content: []const u8,
    signature: S.Sig.Signature,
) !void {
    const buf = try allocator.alloc(u8, try signContentLen(label, content));
    defer allocator.free(buf);
    const sign_content = try encodeSignContent(buf, label, content);
    try verifyBody(S, public_key, sign_content, signature);
}

// ── §5.1.3: EncryptWithLabel / DecryptWithLabel ───────────────────────────

/// Assembles `EncryptContext { opaque label<V>; opaque context<V>; }` (RFC
/// 9420 §5.1.3) into `buf`: `label = "MLS 1.0 " ++ Label`, `context =
/// Context`. This becomes HPKE's OWN `info` parameter to `SealBase`/
/// `OpenBase` — HPKE then applies its own "HPKE-v1"+suite_id labeling
/// around it (see the module doc comment).
fn encodeEncryptContext(buf: []u8, label: []const u8, context: []const u8) codec.Error![]const u8 {
    var w = codec.Writer.init(buf);
    try w.writeVectorConcat(&.{ mls10_label_prefix, label });
    try w.writeVector(context);
    return w.finish();
}

/// Exactly how many bytes `encodeEncryptContext(label, context)` needs —
/// the `EncryptContext` mirror of `kdfLabelLen`, and it exists for the same
/// reason.
///
/// **`EncryptWithLabel`'s `Context` has no fixed upper bound either, and
/// two of RFC 9420's own uses of it exceed `label_scratch_len` in ordinary
/// groups.** §12.4.3.1 seals each member's `GroupSecrets` with the whole
/// `encrypted_group_info` as the context, which grows with the group (it
/// contains the ratchet tree); §7.5 opens each `UpdatePathNode` with the
/// serialized `GroupContext`, which grows with the group's extensions.
/// Callers that can see either MUST use the `*Scratch` forms below —
/// `welcome.zig` and `treekem.zig` do. The fixed-buffer
/// `EncryptWithLabel`/`DecryptWithLabel` remain for callers whose context
/// is genuinely bounded, and they still fail closed (`error.LabelTooLong`)
/// rather than truncating.
pub fn encryptContextLen(label: []const u8, context: []const u8) Error!usize {
    const full_label_len = mls10_label_prefix.len + label.len;
    return try codec.varint.encodedLen(full_label_len) + full_label_len +
        try codec.varint.encodedLen(context.len) + context.len;
}

/// `EncryptWithLabel` over a CALLER-SUPPLIED scratch buffer, for contexts
/// with no compile-time size bound. Size `scratch` with
/// `encryptContextLen(label, context)`; anything smaller yields
/// `error.LabelTooLong`.
pub fn EncryptWithLabelScratch(
    comptime S: type,
    pkR: S.Kem.PublicKey,
    io: std.Io,
    label: []const u8,
    context: []const u8,
    plaintext: []const u8,
    ciphertext_out: []u8,
    scratch: []u8,
) !S.Kem.EncappedKey {
    const info = encodeEncryptContext(scratch, label, context) catch return error.LabelTooLong;
    const sealed = try hpke.sealBase(S.Kem, S.Aead, S.Nh, pkR, io, info, "", plaintext, ciphertext_out);
    return sealed.enc;
}

/// The receiver mirror of `EncryptWithLabelScratch`.
pub fn DecryptWithLabelScratch(
    comptime S: type,
    enc: S.Kem.EncappedKey,
    skR: *const S.Kem.KeyPair,
    label: []const u8,
    context: []const u8,
    ciphertext: []const u8,
    plaintext_out: []u8,
    scratch: []u8,
) !void {
    const info = encodeEncryptContext(scratch, label, context) catch return error.LabelTooLong;
    try hpke.openBase(S.Kem, S.Aead, S.Nh, enc, skR, info, "", ciphertext, plaintext_out);
}

/// RFC 9420 §5.1.3 `EncryptWithLabel(PublicKey, Label, Context,
/// Plaintext) = SealBase(PublicKey, EncryptContext, "", Plaintext)` — HPKE
/// base-mode seal (`hpke.sealBase`) with `aad = ""` and `info =
/// EncryptContext`. Writes `out.len == plaintext.len + S.Aead.tag_length`
/// bytes to `ciphertext_out`, matching `hpke.sealBase`'s own contract, and
/// returns the `enc` (ephemeral KEM public key) the caller must transmit
/// alongside the ciphertext.
pub fn EncryptWithLabel(
    comptime S: type,
    pkR: S.Kem.PublicKey,
    io: std.Io,
    label: []const u8,
    context: []const u8,
    plaintext: []const u8,
    ciphertext_out: []u8,
) !S.Kem.EncappedKey {
    var buf: [label_scratch_len]u8 = undefined;
    const info = encodeEncryptContext(&buf, label, context) catch return error.LabelTooLong;
    const sealed = try hpke.sealBase(S.Kem, S.Aead, S.Nh, pkR, io, info, "", plaintext, ciphertext_out);
    return sealed.enc;
}

/// RFC 9420 §5.1.3 `DecryptWithLabel(PrivateKey, Label, Context,
/// KEMOutput, Ciphertext) = OpenBase(KEMOutput, PrivateKey, EncryptContext,
/// "", Ciphertext)` — the receiver mirror of `EncryptWithLabel`.
pub fn DecryptWithLabel(
    comptime S: type,
    enc: S.Kem.EncappedKey,
    skR: *const S.Kem.KeyPair,
    label: []const u8,
    context: []const u8,
    ciphertext: []const u8,
    plaintext_out: []u8,
) !void {
    var buf: [label_scratch_len]u8 = undefined;
    const info = encodeEncryptContext(&buf, label, context) catch return error.LabelTooLong;
    try hpke.openBase(S.Kem, S.Aead, S.Nh, enc, skR, info, "", ciphertext, plaintext_out);
}

// ── tests ─────────────────────────────────────────────────────────────

const testing = std.testing;
const TestSuite = suite.default;

test "VerifyWithLabel (Ed25519) is strict like OpenMLS: an R carrying a torsion component, which std's cofactored verify accepts, is refused" {
    const S = suite.default;
    const Ed = std.crypto.sign.Ed25519;
    const E = std.crypto.ecc.Edwards25519;
    const Sha512 = std.crypto.hash.sha2.Sha512;
    const kp = try Ed.KeyPair.generateDeterministic(@splat(0x42));
    var az: [64]u8 = undefined;
    Sha512.hash(&kp.secret_key.seed(), &az, .{});
    var a: [32]u8 = az[0..32].*;
    E.scalar.clamp(&a);
    const r = E.scalar.reduce64(@splat(0x17));
    // (sqrt(-1), 0): encoded y = 0, a point of order 4.
    const t = try E.fromBytes(@splat(0));
    const r_point = (try E.basePoint.mul(r)).add(t).toBytes();

    var buf: [label_scratch_len]u8 = undefined;
    const msg = try encodeSignContent(&buf, "test", "content");
    var kh = Sha512.init(.{});
    kh.update(&r_point);
    kh.update(&kp.public_key.toBytes());
    kh.update(msg);
    var k64: [64]u8 = undefined;
    kh.final(&k64);
    const sig: Ed.Signature = .{ .r = r_point, .s = E.scalar.mulAdd(E.scalar.reduce64(k64), a, r) };

    // [8]([S]B − R − [k]A) = [8](−T) = O: the cofactored check passes ...
    try sig.verify(msg, kp.public_key);
    // ... the cofactorless one does not, and neither does `VerifyWithLabel`.
    try testing.expectError(error.SignatureVerificationFailed, sig.verifyStrict(msg, kp.public_key));
    try testing.expectError(error.SignatureVerificationFailed, VerifyWithLabel(S, kp.public_key, "test", "content", sig));
    // An honest signature over the same content still verifies.
    try VerifyWithLabel(S, kp.public_key, "test", "content", try SignWithLabel(S, &kp, "test", "content"));
}

test "RefHash: empty label/value hashes RefHashInput = 0x00 0x00 (two zero-length varints)" {
    const got = try RefHash(TestSuite, "", "");
    const want = TestSuite.hash(&[_]u8{ 0x00, 0x00 });
    try testing.expectEqualSlices(u8, &want, &got);
}

test "make_keypackage_ref / make_proposal_ref: distinct labels produce distinct refs for the same value" {
    const value = "an encoded object";
    const kp_ref = try make_keypackage_ref(TestSuite, value);
    const prop_ref = try make_proposal_ref(TestSuite, value);
    try testing.expect(!std.mem.eql(u8, &kp_ref, &prop_ref));
    // Deterministic: same (label, value) always the same ref.
    const kp_ref2 = try make_keypackage_ref(TestSuite, value);
    try testing.expectEqualSlices(u8, &kp_ref, &kp_ref2);
}

test "DeriveSecret: equals ExpandWithLabel(secret, label, \"\", Nh)" {
    const secret = @as([TestSuite.Nh]u8, @splat(0x11));
    var got: [TestSuite.Nh]u8 = undefined;
    try DeriveSecret(TestSuite, &secret, "test label", &got);
    var want: [TestSuite.Nh]u8 = undefined;
    try ExpandWithLabel(TestSuite, &secret, "test label", "", &want);
    try testing.expectEqualSlices(u8, &want, &got);
}

test "kdfLabelLen: matches what encodeKdfLabel actually writes, and sizes ExpandWithLabelScratch exactly" {
    const secret = @as([TestSuite.Nh]u8, @splat(0x33));
    // A context far larger than `label_scratch_len` — the GroupContext-with-
    // extensions case `ExpandWithLabel`'s fixed buffer cannot serve.
    const big_context = @as([4096]u8, @splat(0xab));
    const label = "epoch";

    const need = try kdfLabelLen(label, &big_context);
    var buf: [4200]u8 = undefined;
    const encoded = try encodeKdfLabel(buf[0..need], 32, label, &big_context);
    try testing.expectEqual(need, encoded.len);

    // The fixed-buffer entry point must REFUSE rather than truncate.
    var out_fixed: [TestSuite.Nh]u8 = undefined;
    try testing.expectError(error.LabelTooLong, ExpandWithLabel(TestSuite, &secret, label, &big_context, &out_fixed));

    // The scratch entry point succeeds at exactly `need` bytes, and fails
    // one byte short.
    var out: [TestSuite.Nh]u8 = undefined;
    try ExpandWithLabelScratch(TestSuite, &secret, label, &big_context, &out, buf[0..need]);
    try testing.expectError(error.LabelTooLong, ExpandWithLabelScratch(TestSuite, &secret, label, &big_context, &out, buf[0 .. need - 1]));
}

test "DeriveTreeSecret: context is the big-endian uint32 generation" {
    const secret = @as([TestSuite.Nh]u8, @splat(0x22));
    var got: [16]u8 = undefined;
    try DeriveTreeSecret(TestSuite, &secret, "key", 0x01020304, &got);
    var want: [16]u8 = undefined;
    try ExpandWithLabel(TestSuite, &secret, "key", &[_]u8{ 0x01, 0x02, 0x03, 0x04 }, &want);
    try testing.expectEqualSlices(u8, &want, &got);
}

test "SignWithLabel/VerifyWithLabel: round trip, and a tampered content is rejected" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const kp = TestSuite.Sig.KeyPair.generate(io);

    const sig = try SignWithLabel(TestSuite, &kp, "test", "hello, mls");
    try VerifyWithLabel(TestSuite, kp.public_key, "test", "hello, mls", sig);
    try testing.expectError(error.SignatureVerificationFailed, VerifyWithLabel(TestSuite, kp.public_key, "test", "TAMPERED", sig));
    try testing.expectError(error.SignatureVerificationFailed, VerifyWithLabel(TestSuite, kp.public_key, "different label", "hello, mls", sig));
}

test "EncryptWithLabel/DecryptWithLabel: round trip, and a mismatched label fails to decrypt" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var kp: TestSuite.Kem.KeyPair = undefined;
    TestSuite.Kem.generateKeyPair(&kp, io);

    const pt = "mls encrypt-with-label round trip";
    var ct: [pt.len + TestSuite.Aead.tag_length]u8 = undefined;
    const enc = try EncryptWithLabel(TestSuite, kp.public_key, io, "test", "some context", pt, &ct);

    var out: [pt.len]u8 = undefined;
    try DecryptWithLabel(TestSuite, enc, &kp, "test", "some context", &ct, &out);
    try testing.expectEqualSlices(u8, pt, &out);

    try testing.expectError(error.DecryptionFailed, DecryptWithLabel(TestSuite, enc, &kp, "WRONG label", "some context", &ct, &out));
}

test "no-panic sweep: an ExpandWithLabel output longer than 255 * Nh is refused, not asserted" {
    const S = TestSuite;
    const secret: [S.Nh]u8 = @splat(7);
    var buf: [255 * S.Nh + 1]u8 = undefined;
    try ExpandWithLabel(S, &secret, "x", "", buf[0 .. 255 * S.Nh]);
    try testing.expectError(error.LabelTooLong, ExpandWithLabel(S, &secret, "x", "", &buf));
    try testing.expectError(error.LabelTooLong, DeriveTreeSecret(S, &secret, "x", 1, &buf));
}
