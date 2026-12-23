// SPDX-License-Identifier: MIT
//! saml — SAML 2.0 Web Browser SSO, **Service-Provider (relying-party) side**.
//!
//! This is layer 3 (the top) of a SAML cluster: `xml` (hardened parser) →
//! `xmldsig` (C14N + XML-Signature *verify*) → `saml` (this module: consume an
//! IdP's `<samlp:Response>`, defend against XML-Signature-Wrapping, validate
//! conditions / subject confirmation, and hand the caller a trusted
//! `AuthnResult`).
//!
//! ## What it does
//! Given the base64 `SAMLResponse` form field from the HTTP-POST binding (or the
//! already-decoded XML), `consumeResponse` performs, in order:
//!   1. base64-decode + hardened parse (`xml`, which is XXE / entity-bomb proof);
//!   2. structural location of the single `<saml:Assertion>` (direct child of
//!      `<samlp:Response>`) — *more than one assertion is rejected*;
//!   3. signature verification via `xmldsig.verify` against the **caller-
//!      configured IdP key** (never `<KeyInfo>`), accepting a signed Assertion
//!      and/or a signed Response;
//!   4. the **XML-Signature-Wrapping defense** (see below);
//!   5. `<Conditions>` (NotBefore / NotOnOrAfter / AudienceRestriction /
//!      OneTimeUse), Bearer `<SubjectConfirmationData>` (Recipient /
//!      NotOnOrAfter / InResponseTo), and Response-level `<Status>` / `<Issuer>`
//!      / `<Destination>` checks, all against a **caller-supplied clock**;
//!   6. extraction of NameID, SessionIndex, AuthnContextClassRef and the
//!      `<AttributeStatement>` into an owned `AuthnResult`.
//!
//! ## XML-Signature-Wrapping (XSW) defense — the headline security property
//! `xmldsig` proves only "signature S cryptographically covers the element whose
//! ID = X". It deliberately does NOT decide which element the SP may trust. That
//! decision lives here. The mechanism (`signedTargetMatches`):
//!   - the verified signature must carry exactly ONE `<Reference>`;
//!   - its `URI` must be a non-empty same-document `#id` (empty / external /
//!     ambiguous references are refused);
//!   - resolving that id (via the SAML `ID` attribute) yields a node **pointer**
//!     that must be *identical* to the assertion the SP is about to consume (or,
//!     for a Response-level signature, to the Response element that directly
//!     contains that assertion).
//! Because `xml` rejects duplicate IDs at parse time and both `xmldsig` and this
//! module resolve the reference through the very same unique-ID index, pointer
//! identity is a sound proof that the signed octets ARE the assertion whose
//! NameID / attributes we read — an injected or wrapped sibling assertion the
//! signature does not cover can never become the consumed one. A signature that
//! is valid but points elsewhere is reported as `error.SignatureWrappingDetected`
//! rather than silently ignored.
//!
//! A Response/Assertion with no signature covering the consumed assertion is
//! rejected (`error.SignatureMissing`) — there is no "optional signature"
//! downgrade.
//!
//! ## Trust model
//! The IdP signing key is configured out-of-band (`Config.idp_key`, plus
//! `Config.additional_idp_keys` for certificate rollover). `<KeyInfo>`
//! is never trusted to supply or select one; the certificate seen there is surfaced
//! (`AuthnResult.x509_cert_der`, UNTRUSTED) only so the caller may pin it.
//!
//! ## `<saml:EncryptedAssertion>` — the eIDAS encrypt profile
//! When the SP configures its RSA decryption key (`Config.sp_decrypt_key`), an
//! `<saml:EncryptedAssertion>` is transparently decrypted via the sibling
//! `xmlenc` module and the recovered `<saml:Assertion>` runs through the SAME
//! signature-verify + XSW + validation path a cleartext assertion does. The
//! order is **decrypt → then signature-verify**: the IdP signs the assertion
//! before encrypting it, so verification happens on the plaintext, and a
//! padding/oracle probe that yields a well-formed-but-wrong plaintext still
//! fails the signature check. With no key configured the old refuse-behavior
//! (`error.EncryptedAssertionUnsupported`) is preserved. The decrypted
//! assertion is the root of its own standalone document; the XSW pointer-pin
//! holds within that inner document (see `verifyCoveringDecrypted`).
//!
//! ## `<saml:EncryptedID>` / `<saml:EncryptedAttribute>` + Holder-of-Key
//! With `Config.sp_decrypt_key` set, an encrypted `<saml:EncryptedID>` in the
//! Subject and any `<saml:EncryptedAttribute>` in the AttributeStatement are
//! decrypted (via `xmlenc.decryptData`) on the ALREADY-signature-verified
//! assertion — the recovered `<NameID>` / `<Attribute>` splice into the normal
//! extraction path, and decryption failures collapse to generic
//! `error.IdDecryptionFailed` / `error.AttributeDecryptionFailed`. Subject
//! confirmation is selected via `Config.subject_confirmation` (`.bearer` |
//! `.holder_of_key` | `.sender_vouches` | `.either`): Holder-of-Key matches the
//! presenter's key structurally — SAME-FORM (X.509-DER byte-equality vs
//! `presented_holder_cert_der`, or a bare `<ds:KeyValue>` RSA modulus+exponent /
//! EC SEC1 point vs `presented_holder_key`) and CROSS-FORM (certificate ↔
//! `<ds:KeyValue>`, via the certificate's `SubjectPublicKeyInfo` extracted with
//! `x509.spkiOf`, a defensive walk that never calls
//! `std.crypto.Certificate.parse`, then compared by key PARAMETERS — RSA
//! modulus+exponent, or the P-256 affine point — never by encoding);
//! sender-vouches trusts the verified signature alone (no key/recipient
//! binding). An optional `Config.required_loa` enforces a minimum eIDAS
//! `<AuthnContextClassRef>`. See SPEC.md for the HoK matching matrix and the
//! sender-vouches trust model.
//!
//! ## Single Logout (SLO) — build/sign/parse/verify, both bindings
//! `buildLogoutRequest` / `buildLogoutResponse` assemble and (optionally)
//! RSA-SHA256-sign an outgoing protocol message; `consumeLogoutRequestXml` /
//! `consumeLogoutResponseXml` parse and verify an incoming one. A
//! `LogoutRequest` is ALWAYS signature-verified before its `NameID` /
//! `SessionIndex` are trusted (an unauthenticated logout is a denial-of-service
//! against the named session) — there is no optional-signature downgrade, same
//! as every other message this module consumes. The Redirect binding signs the
//! QUERY STRING instead of embedding a `<ds:Signature>` (`buildSignedRedirectQuery`
//! / `verifyRedirectSignature`, RSA-SHA256 only); `SignatureSource` makes the
//! caller state which trust path they went through. See SPEC.md for the
//! replay/session-index discipline the CALLER is responsible for.
//!
//! ## Artifact binding — message layer only
//! `Artifact`/`encodeArtifact`/`decodeArtifact` are the `SAMLart` wire format;
//! `buildArtifactResolveSoap` builds the SP's SOAP request and
//! `consumeArtifactResponseSoap` verifies the IdP's SOAP response and extracts
//! the enclosed message. Actually PERFORMING the back-channel HTTP round trip
//! to the IdP is the caller's job (this is a library, not an HTTP client).
//!
//! ## Out of scope (see SPEC.md)
//!   - The IdP side (this module is SP-only, as everywhere else).
//!   - ECDSA-P256 for the SP's OWN outgoing signatures (`SigningKey` is
//!     RSA-SHA256 only); verifying the IdP's signatures is unaffected and
//!     still accepts ECDSA-P256 via `xmldsig.verify`.
//!
//! Never reads the system clock. Never panics on malformed / adversarial input:
//! every failure is a typed error.

const std = @import("std");
/// Test-only (`build.zig`'s `test_deps`, never `deps`): fuzz corpus framing.
const testkit = @import("testkit");
const xml = @import("xml");
const xmldsig = @import("xmldsig");
const p256 = @import("p256");
const xmlenc = @import("xmlenc");
const rsa = @import("rsa");
const x509 = @import("x509");
const datefmt = @import("datefmt");
const burn = @import("burn.zig");

/// P-256 public keys, the one EC form `xmldsig.VerifyKey` (and therefore this
/// module's Holder-of-Key matching) supports.
const P256PublicKey = std.crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "SAML 2.0 SSO **service-provider** — XSW-hardened Response verification against an IdP key, AuthnRequest builder, SP-metadata generator, IdP-metadata parser, multi-key IdP rollover; decrypts `EncryptedAssertion` via `xmlenc`",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .codec, // consumes an untrusted wire document into a trusted result
    .concurrency = .reentrant,
    .model_after = "OASIS SAML 2.0 (SAMLCore / SAMLProf) Web Browser SSO, SP side; XSW-hardened per 'On Breaking SAML'",
    .deps = .{ "xmldsig", "xml", "xmlenc", "rsa", "p256", "x509", "datefmt" }, // p256: ECDSA P-256 for the SP's own signatures; x509: the panic-safe SubjectPublicKeyInfo extractor behind HoK cross-form matching; datefmt: shared xsd:dateTime parsing
};

// ── namespaces ───────────────────────────────────────────────────────────────

pub const samlp_ns = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const saml_ns = "urn:oasis:names:tc:SAML:2.0:assertion";
pub const md_ns = "urn:oasis:names:tc:SAML:2.0:metadata";

const status_success = "urn:oasis:names:tc:SAML:2.0:status:Success";
/// SAMLCore §3.2.2 (`<Response>`) and §2.3.3 (`<Assertion>`): `Version` is a
/// REQUIRED attribute and MUST be `"2.0"`. A1 audit finding: this module built
/// every message it emits with `Version="2.0"` but never read the attribute
/// back on the way in, so a `Version="1.1"` (or missing) Response/Assertion
/// was processed identically to a real SAML 2.0 one.
const saml_version = "2.0";
const cm_bearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
const cm_holder_of_key = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key";
const cm_sender_vouches = "urn:oasis:names:tc:SAML:2.0:cm:sender-vouches";

// The eIDAS Level-of-Assurance class references, in ascending order.
const eidas_loa_low = "http://eidas.europa.eu/LoA/low";
const eidas_loa_substantial = "http://eidas.europa.eu/LoA/substantial";
const eidas_loa_high = "http://eidas.europa.eu/LoA/high";

// The single P-256 (secp256r1 / prime256v1) NamedCurve identifier accepted for
// an `<ECKeyValue>` match. Mirrors `xmldsig.VerifyKey`, which is P-256-only.
const named_curve_p256 = "urn:oid:1.2.840.10045.3.1.7";

// The SOAP 1.1 envelope namespace (Artifact binding back-channel).
const soap_ns = "http://schemas.xmlsoap.org/soap/envelope/";

// The one signing algorithm this module's OWN outgoing signatures use: the algorithm URIs are
// `xmldsig`'s public constants.
const sig_alg_rsa_sha256 = xmldsig.sig_rsa_sha256;
const dig_alg_sha256 = xmldsig.dig_sha256;
const alg_enveloped_sig = xmldsig.alg_enveloped;
// A placeholder swapped for the real base64 digest between the two signing
// passes (see `signProtocolMessage`); distinct from any real base64 output.
const digest_placeholder_slo = "__SLO_DIGEST_PLACEHOLDER__";

const Sha256 = std.crypto.hash.sha2.Sha256;

/// A decompression-bomb cap for the HTTP-Redirect (DEFLATE) binding.
///
/// ⚠ This bounds the inflated OCTETS, and the quantity that grows is the parse
/// tree the very next call builds — those are only loosely related, and the
/// relation is superlinear. Measured in ReleaseFast on `<a/>`-dense,
/// perfectly well-formed XML: 1 MiB of source parses into **163,139,946 bytes**
/// of peak live allocation (155.6x; 64 KiB gives 96.7x, 256 KiB 122.7x). At the
/// old value of `1 << 20` a **1,496-byte** `SAMLRequest` query field — one
/// unauthenticated GET, no session, no credentials — reached ~163 MB, all of it
/// before any signature exists to check, since the redirect binding carries no
/// `<ds:Signature>` in the document at all.
///
/// Two bounds now compose instead of one bounding the wrong thing: this one is
/// 64 KiB, which is ample for a real `LogoutRequest` (a few hundred bytes) and
/// generous for a redirect-bound `AuthnRequest`, and `max_untrusted_elements`
/// below bounds the tree directly.
pub const max_redirect_inflated = 64 << 10;

/// Element budget for any document that arrives from an unauthenticated peer.
///
/// `xml.Options.max_depth` bounds nesting and says nothing about breadth, which
/// is the cheap shape — see `max_redirect_inflated` for the measurement. A real
/// SAML `Response` with a handful of attributes is on the order of a hundred
/// elements; 8192 leaves an order of magnitude of headroom and caps the parse
/// at 9.5 MB (up to 1.2 KB of tree per counted node, measured 2026-12-23)
/// instead of at whatever the source allows. Comments, processing instructions
/// and CDATA sections count too.
pub const max_untrusted_elements = 8192;

/// `xml.Options` for a SAML protocol document from an untrusted peer: this
/// module's ID rule plus the element budget.
///
/// Every parse of attacker-supplied bytes goes through this or
/// `untrustedMetadataXmlOptions`, so the budget cannot be forgotten at one call
/// site — and that sentence is asserted by a test rather than merely written,
/// because a first draft of it was already false: three sites inlined the same
/// options instead of calling the helper, which carries the property but not the
/// guarantee the sentence claims. `utf8_only`: `xml` also reads UTF-16 /
/// ISO-8859-1 / US-ASCII input. A SAML message is UTF-8 in practice, and
/// accepting more encodings here would only widen what a forged message can try
/// against another parser on the path (an encoding-confusion surface), so this
/// module keeps refusing them, as it did before.
fn untrustedXmlOptions() xml.Options {
    return .{ .id_attr_names = &.{"ID"}, .max_elements = max_untrusted_elements, .utf8_only = true };
}

/// As `untrustedXmlOptions`, for IdP METADATA. Metadata is not a SAML protocol
/// message and carries no signed `#id` reference this module resolves, so it
/// deliberately keeps `xml`'s default `id_attr_names` — the one reason it cannot
/// share the helper above.
fn untrustedMetadataXmlOptions() xml.Options {
    return .{ .max_elements = max_untrusted_elements, .utf8_only = true };
}

/// `untrustedMetadataXmlOptions` with the caller's element budget: a
/// federation aggregate is far larger than one entity's metadata, so
/// `parseIdpMetadataFor` takes the bound from `AggregateOptions`.
fn untrustedAggregateXmlOptions(max_elements: usize) xml.Options {
    var o = untrustedMetadataXmlOptions();
    o.max_elements = max_elements;
    return o;
}

// ── configuration ────────────────────────────────────────────────────────────

/// The IdP's signing key, as `Config.idp_key` takes it.
///
/// Re-exported because it is the type of a field on this module's own public
/// config: without it a consumer had to add a direct dependency on `xmldsig`
/// just to *name* the value it passes to `saml`. Found by writing
/// `example/main.zig`, the first code to configure this module from outside.
pub const VerifyKey = xmldsig.VerifyKey;

/// Which element(s) the SP will accept a valid signature on. `.either` (the
/// default) accepts a signed Assertion OR a signed enclosing Response; both are
/// pinned to the consumed assertion by the XSW defense regardless.
pub const SignaturePolicy = enum { assertion, response, either };

/// Which `<saml:SubjectConfirmation>` method(s) the SP will accept.
///   - `.bearer` (the default) — the Web-SSO default; only Bearer confirmations
///     are considered, matching all prior behavior.
///   - `.holder_of_key` — only Holder-of-Key confirmations are considered; the
///     caller MUST supply `presented_holder_cert_der` and/or
///     `presented_holder_key` (the key the presenter authenticated the transport
///     with).
///   - `.sender_vouches` — only sender-vouches confirmations are considered. This
///     method imposes NO key/recipient binding on the subject: trust derives
///     entirely from the already-verified assertion signature. The caller MUST
///     ensure the configured `idp_key` is the trusted attesting authority (see
///     SPEC.md "Sender-vouches").
///   - `.either` — a Bearer, Holder-of-Key OR sender-vouches confirmation may
///     satisfy the subject; HoK still requires the presented key when a HoK
///     confirmation is the one being validated.
pub const SubjectConfirmationPolicy = enum { bearer, holder_of_key, sender_vouches, either };

/// A public key the presenter authenticated the transport with, for matching a
/// bare `<ds:KeyValue>` in a Holder-of-Key `<SubjectConfirmation>` (no
/// certificate). Mirrors `xmldsig.VerifyKey`.
///   - `.rsa` — an `rsa.PublicKey`; matched against an `<RSAKeyValue>`'s
///     `<Modulus>`+`<Exponent>` by big-endian integer equality.
///   - `.ec_sec1` — a SEC1-encoded P-256 point (33-byte compressed or 65-byte
///     uncompressed); matched against an `<ECKeyValue>`'s `<PublicKey>` point by
///     byte equality (the `<NamedCurve>` must identify P-256).
pub const PresentedKey = union(enum) {
    rsa: rsa.PublicKey,
    ec_sec1: []const u8,
};

/// Default for every config's `max_c14n_output_len`: 4 MiB (see the field doc).
pub const default_max_c14n_output_len: usize = 4 << 20;

/// Everything the SP is configured with out-of-band. `now_unix` is supplied by
/// the caller — the module never reads the system clock (testability + no
/// hidden ambient authority).
pub const Config = struct {
    /// Expected `<Issuer>` (IdP entityID). Compared verbatim.
    idp_entity_id: []const u8,
    /// The IdP's configured signing key. Signatures are verified against THIS —
    /// never `<KeyInfo>`.
    idp_key: xmldsig.VerifyKey,
    /// Further trusted IdP signing keys, for certificate ROLLOVER: a signature
    /// is accepted when it verifies under `idp_key` OR any key listed here
    /// (publish the new key here before the IdP switches, drop the old one
    /// after). Every key in the set is equally trusted and out-of-band, exactly
    /// like `idp_key` — `<KeyInfo>` still never selects or supplies one. The
    /// XSW pointer-pin, the one-reference rule and the algorithm allow-list are
    /// applied identically whichever key verified. Which key did is reported in
    /// `AuthnResult.idp_key_index`. Cost: a signature whose digests are correct
    /// but whose value verifies under none of the keys is checked once per key,
    /// so keep this to the rollover pair. See SPEC.md "Trust model".
    additional_idp_keys: []const xmldsig.VerifyKey = &.{},

    /// This SP's entityID; MUST appear in every `<AudienceRestriction>`.
    sp_entity_id: []const u8,
    /// This SP's Assertion Consumer Service URL; MUST equal the Bearer
    /// `<SubjectConfirmationData Recipient>` (and `<Response Destination>` when
    /// that attribute is present).
    acs_url: []const u8,

    /// The caller's current time, seconds since the Unix epoch.
    now_unix: i64,
    /// Allowed clock skew (seconds) applied to every time-window comparison.
    clock_skew_secs: i64 = 60,

    /// The `ID` of the AuthnRequest this SP sent (solicited SSO). A Bearer
    /// `SubjectConfirmationData InResponseTo` MUST equal it. Leave null only
    /// together with `allow_idp_initiated`.
    expected_in_response_to: ?[]const u8 = null,
    /// Permit an unsolicited (IdP-initiated) assertion, i.e. one whose Bearer
    /// confirmation carries no `InResponseTo`. Off by default.
    allow_idp_initiated: bool = false,

    /// Permit the legacy SHA-1 digest / RSA-SHA1 signature algorithms.
    allow_weak_sha1: bool = false,
    /// Upper bound, in bytes, on the canonical form `xmldsig` may build while
    /// verifying a signature (applies to `<SignedInfo>` and to every referenced
    /// subtree). Verification runs on an unauthenticated POST, so the sibling's
    /// 64 MiB default is far too generous here: the parse is already capped at
    /// `max_untrusted_elements` (8192) elements, whose canonical form is about
    /// a megabyte, and the shipped fixtures canonicalize to a few KiB. The
    /// default is `default_max_c14n_output_len` (4 MiB), several times the
    /// largest document the element budget alone admits; raise it only for
    /// responses that carry big inline text (e.g. embedded photos in
    /// attributes). Exceeding it fails the signature (`SignatureInvalid`).
    max_c14n_output_len: usize = default_max_c14n_output_len,
    /// Which element the signature must be on. Default `.either`.
    signature_policy: SignaturePolicy = .either,

    /// Which `<SubjectConfirmation>` method(s) are acceptable. Default `.bearer`
    /// (the Web-SSO default; unchanged for existing callers).
    subject_confirmation: SubjectConfirmationPolicy = .bearer,
    /// For Holder-of-Key confirmation: the DER of the certificate the presenter
    /// authenticated the transport with (e.g. the TLS client certificate). It
    /// matches an `<ds:X509Certificate>` in the HoK `<ds:KeyInfo>` by DER
    /// byte-equality (same form), and a bare `<ds:KeyValue>` by comparing this
    /// certificate's extracted public key with the one the `<ds:KeyValue>`
    /// names (cross-form). Null (the default) ⇒ no certificate is presented;
    /// irrelevant to the Bearer path. A HoK confirmation with NEITHER
    /// `presented_holder_cert_der` NOR `presented_holder_key` configured cannot
    /// be satisfied (`error.PresentedKeyMissing`). See SPEC.md "Holder-of-Key".
    presented_holder_cert_der: ?[]const u8 = null,
    /// For Holder-of-Key confirmation: the public key the presenter
    /// authenticated the transport with. It matches an `<RSAKeyValue>` by
    /// big-endian modulus+exponent equality and an `<ECKeyValue>` by NamedCurve
    /// (P-256) + point-byte equality (same form), and an `<ds:X509Certificate>`
    /// by comparing it with that certificate's extracted public key
    /// (cross-form). May be set together with (or instead of)
    /// `presented_holder_cert_der`; ANY of the four pairings matching confirms
    /// the subject. See SPEC.md "Holder-of-Key".
    presented_holder_key: ?PresentedKey = null,

    /// eIDAS Level-of-Assurance minimum. When set, the returned
    /// `<AuthnContextClassRef>` MUST meet this level or the Response is rejected
    /// (`error.LevelOfAssuranceInsufficient`). For the eIDAS URIs
    /// (`http://eidas.europa.eu/LoA/{low,substantial,high}`) the natural ordering
    /// low < substantial < high is used; for any other (non-eIDAS) class ref an
    /// EXACT string match is required. An absent `<AuthnContextClassRef>` never
    /// meets a requirement. Null (the default) ⇒ no LoA check (unchanged
    /// behavior). See SPEC.md "Level of Assurance".
    required_loa: ?[]const u8 = null,

    /// The unqualified attribute name that carries assertion / response IDs.
    /// SAML uses `ID`.
    ///
    /// What actually makes the XSW pointer-pin sound is worth stating exactly,
    /// because the obvious answer is the wrong one. It is NOT "the parser
    /// guarantees this attribute is unique": the entry points here parse with
    /// `xml.Options.id_attr_names = &.{"ID"}`, so the parser's `DuplicateId`
    /// guard covers this field only while it holds its default. Soundness rests
    /// on two things that hold for ANY value of it:
    ///
    ///  1. **Consistency.** `signedTargetMatches` (below) is the module's ONLY
    ///     id resolution, and it calls `xml.Document.findByAttr("", id_attr, id)`
    ///     — the same function, on the same document, with the same arguments as
    ///     `xmldsig`'s own `resolveReference`. The element the signature was
    ///     checked over and the element pinned here are therefore the same
    ///     pointer, never merely the same id.
    ///  2. **Uniqueness, enforced one layer down.** `xmldsig.resolveReference`
    ///     refuses a reference whose id is carried by more than one element
    ///     (`error.UriNotResolved`), so an ambiguous id fails closed before it
    ///     can reach either side of (1).
    ///
    /// Changing this away from `"ID"` is therefore safe, but do not add a second
    /// way of resolving an id in this module without re-reading (1).
    id_attr: []const u8 = "ID",

    // ── EncryptedAssertion (eIDAS encrypt profile) ───────────────────────────
    // All optional: when `sp_decrypt_key` is null the module behaves exactly as
    // before and refuses any `<saml:EncryptedAssertion>` with
    // `error.EncryptedAssertionUnsupported`.

    /// This SP's RSA private key, used ONLY to decrypt a
    /// `<saml:EncryptedAssertion>` (RSA-OAEP / — gated — RSA-1_5 key transport)
    /// via the `xmlenc` module. Null (the default) ⇒ encrypted assertions are
    /// refused (`error.EncryptedAssertionUnsupported`), i.e. opt-in.
    sp_decrypt_key: ?*const rsa.SecretKey = null,
    /// Permit RSAES-PKCS#1 v1.5 key transport when decrypting (Bleichenbacher /
    /// Jager–Somorovsky). OFF by default; only enable for an IdP that offers
    /// nothing else. Passed straight through to `xmlenc`.
    allow_weak_rsa15: bool = false,
    /// Optional symmetric key-encryption key for `kw-aes128` / `kw-aes256` key
    /// wrap inside the EncryptedKey (16 or 32 bytes). Null ⇒ none available.
    /// Passed straight through to `xmlenc`.
    decrypt_kek: ?[]const u8 = null,
};

// ── result ───────────────────────────────────────────────────────────────────

/// One `<saml:Attribute>` collapsed to name → values. `values` may be empty
/// (an attribute present with no `<AttributeValue>`) or multi-valued.
pub const Attribute = struct {
    name: []const u8,
    friendly_name: ?[]const u8,
    values: []const []const u8,
};

/// The trusted outcome of consuming a Response. All strings are owned by an
/// internal arena — free the whole thing with `deinit`. Nothing here borrows
/// from the input bytes.
pub const AuthnResult = struct {
    arena: std.heap.ArenaAllocator,

    /// The authenticated subject identifier (`<NameID>` text).
    ///
    /// ⚠ **CONVENTIONS §2.1 Z2 — the caller's to destroy.** On the
    /// `<EncryptedID>` / `<EncryptedAssertion>` paths this is recovered
    /// plaintext: a subject identity the IdP encrypted precisely so it would not
    /// travel in the clear. `deinit` tears the arena down without wiping it,
    /// which in ReleaseFast means the bytes go back to the allocator intact —
    /// exactly the mode where the transient wipes this module already does are
    /// load-bearing. `std.crypto.secureZero` it (and `attributes`) before
    /// `deinit` if the identity is sensitive in your deployment.
    ///
    /// The zeroization pass wipes the three transient decrypted buffers (Z1);
    /// this is the longest-lived copy of the same secret (the Z2 obligation).
    /// `xmlenc`, one layer down, carries it.
    name_id: []const u8,
    /// `<NameID Format>` if present.
    name_id_format: ?[]const u8,
    /// `<NameID SPNameQualifier>` if present.
    name_id_sp_qualifier: ?[]const u8,
    /// `<AuthnStatement SessionIndex>` if present (for Single-Logout / session).
    session_index: ?[]const u8,
    /// `<AuthnContextClassRef>` text if present.
    authn_context_class_ref: ?[]const u8,
    /// Attributes in document order.
    ///
    /// ⚠ **CONVENTIONS §2.1 Z2 — the caller's to destroy**, for the same reason
    /// as `name_id`: an `<EncryptedAttribute>` value arrives here as recovered
    /// plaintext.
    attributes: []const Attribute,

    /// The assertion's `<Conditions NotOnOrAfter>` as Unix seconds, if present —
    /// a sensible upper bound for the local session lifetime.
    session_not_on_or_after: ?i64,
    /// `<Conditions><OneTimeUse>` was present — the caller SHOULD enforce
    /// single use (e.g. cache the assertion ID until expiry).
    one_time_use: bool,
    /// The assertion's `ID` (for OneTimeUse replay caches / audit).
    assertion_id: []const u8,

    /// Raw DER of the `<KeyInfo><X509Certificate>` seen on the verifying
    /// signature, if any. **UNTRUSTED** — present only for pinning. Owned.
    x509_cert_der: ?[]const u8,

    /// Which configured key verified the signature: 0 = `Config.idp_key`,
    /// `i + 1` = `Config.additional_idp_keys[i]`. Lets a rollover be watched
    /// (once nothing verifies under the old key any more, drop it).
    idp_key_index: usize = 0,

    pub fn deinit(self: *AuthnResult) void {
        self.arena.deinit();
        self.* = undefined;
    }

    /// Convenience: the values of the first attribute named `name`, or null.
    pub fn attribute(self: *const AuthnResult, name: []const u8) ?[]const []const u8 {
        for (self.attributes) |a| {
            if (std.mem.eql(u8, a.name, name)) return a.values;
        }
        return null;
    }
};

// ── errors ───────────────────────────────────────────────────────────────────

pub const DecodeError = error{
    /// Not valid base64 (POST binding) or the inflate stream was malformed /
    /// exceeded the decompression cap (Redirect binding).
    InvalidEncoding,
} || std.mem.Allocator.Error;

pub const ConsumeError = error{
    /// base64 / inflate decoding of the SAMLResponse field failed.
    InvalidEncoding,
    /// The XML was not well-formed, violated a hardening bound, or was otherwise
    /// unparseable (XXE / entity bombs surface here — nothing was fetched).
    MalformedResponse,
    /// The document root is not `{samlp}Response`.
    NotSamlResponse,
    /// `<Response>` or `<Assertion>` `Version` was missing or was not `"2.0"`
    /// (SAMLCore §3.2.2 / §2.3.3, both REQUIRED). A1 audit — see `saml_version`.
    UnsupportedSamlVersion,
    /// `<samlp:Status>` was not `…:status:Success`.
    StatusNotSuccess,
    /// `<Issuer>` did not equal `Config.idp_entity_id`.
    IssuerMismatch,
    /// The `<Assertion>` carried no `<saml:Issuer>` at all. SAMLCore §2.3.3
    /// makes the element REQUIRED on an assertion, so its absence is a hard
    /// error — never a skipped `idp_entity_id` check.
    IssuerMissing,
    /// `<Response Destination>` was present and did not equal `Config.acs_url`.
    DestinationMismatch,
    /// No `<Assertion>` (and no EncryptedAssertion) — nothing to consume.
    NoAssertion,
    /// More than one `<Assertion>` — refused (XSW hardening: exactly one).
    MultipleAssertions,
    /// A `<saml:EncryptedAssertion>` was present but no `Config.sp_decrypt_key`
    /// was configured — the SP did not opt in to decryption, so it cannot be
    /// consumed. (With a key configured it is decrypted transparently.)
    EncryptedAssertionUnsupported,
    /// A `<saml:EncryptedAssertion>` could not be decrypted: wrong SP key, an
    /// unsupported/disallowed algorithm, malformed ciphertext, or a GCM/CBC/RSA
    /// failure. Deliberately GENERIC (mirrors `xmlenc`'s oracle-safe error
    /// collapse); the safe composition is decrypt-then-signature-verify.
    AssertionDecryptionFailed,
    /// No valid signature covers the consumed assertion.
    SignatureMissing,
    /// A signature was present but did not cryptographically verify against the
    /// configured key (bad signature, bad digest, disallowed algorithm, …).
    SignatureInvalid,
    /// A valid signature was found, but it covers an element OTHER than the
    /// assertion (or Response) being consumed — a signature-wrapping attempt.
    SignatureWrappingDetected,
    /// `now` is at/after the assertion's `Conditions NotOnOrAfter` (+skew).
    AssertionExpired,
    /// `now` is before the assertion's `Conditions NotBefore` (−skew).
    AssertionNotYetValid,
    /// `Config.sp_entity_id` is not in an `<AudienceRestriction>` (or none
    /// present — fail closed).
    AudienceMismatch,
    /// The assertion's `<Conditions>` carried a `<saml:Condition>` extension
    /// element (an xsi:type this implementation does not evaluate). SAMLCore
    /// §2.5.1.1 rule 3, verbatim: "If any sub-element or attribute of the
    /// <Conditions> element cannot be evaluated, or if an element is
    /// encountered that is not understood, then the validity of the
    /// assertion cannot be determined and is considered to be
    /// Indeterminate." Rule 3 continues (§2.5.1.1, unnumbered paragraph
    /// after the four rules): "An assertion that is determined to be
    /// Invalid or Indeterminate MUST be rejected by a relying party" — so
    /// Indeterminate is a hard reject here, not a downgrade to Valid-minus-
    /// one-condition. A1 audit F13, closed (Q1: fail-closed
    /// per the norm, no consumer in this repo to preserve compatibility
    /// for).
    ConditionNotUnderstood,
    /// The assertion has no `<Subject>`/`<NameID>` to authenticate.
    SubjectMissing,
    /// No acceptable `<SubjectConfirmation>` (see the more specific Recipient /
    /// InResponseTo / expiry / HoK errors first).
    SubjectConfirmationFailed,
    /// The only `<SubjectConfirmation>` methods present are not permitted by
    /// `Config.subject_confirmation` (e.g. a Holder-of-Key confirmation under the
    /// default `.bearer` policy, or a Bearer confirmation under `.holder_of_key`).
    SubjectConfirmationMethodNotAllowed,
    /// A Holder-of-Key `<SubjectConfirmation>` is being validated but neither
    /// `Config.presented_holder_cert_der` nor `Config.presented_holder_key` is
    /// configured — the SP cannot prove the presenter holds the key.
    PresentedKeyMissing,
    /// A Holder-of-Key `<SubjectConfirmation>`'s `<ds:KeyInfo>` named key
    /// material that WAS compared — same-form or cross-form — against what the
    /// caller supplied, and none of it was the presenter's key. This is the
    /// real "you do not hold this key" verdict.
    HolderOfKeyMismatch,
    /// A Holder-of-Key `<SubjectConfirmation>` named key material, but NONE of
    /// it could be reduced to a public key to compare at all, so nothing was
    /// proved either way and the confirmation fails closed. Reached when a
    /// cross-form pairing is the only one available and the certificate in
    /// question is malformed DER, or carries a public-key algorithm outside
    /// RSA and EC P-256 (the two forms `PresentedKey` can express). Same-form
    /// pairings never produce this. See SPEC.md.
    HolderOfKeyCrossFormUnsupported,
    /// A `<saml:EncryptedID>` was present in the Subject but no
    /// `Config.sp_decrypt_key` was configured — the SP did not opt in to
    /// decryption. (With a key configured it is decrypted transparently.)
    EncryptedIdUnsupported,
    /// A `<saml:EncryptedAttribute>` was present but no `Config.sp_decrypt_key`
    /// was configured — opt-in decryption is required to consume it.
    EncryptedAttributeUnsupported,
    /// A `<saml:EncryptedID>` could not be decrypted or did not recover a
    /// `<saml:NameID>`. GENERIC (mirrors `AssertionDecryptionFailed`): every
    /// crypto/structure failure collapses here, so no oracle signal leaks. Safe
    /// because the enclosing assertion is already signature-verified.
    IdDecryptionFailed,
    /// A `<saml:EncryptedAttribute>` could not be decrypted or did not recover a
    /// `<saml:Attribute>`. GENERIC, same rationale as `IdDecryptionFailed`.
    AttributeDecryptionFailed,
    /// Bearer `Recipient` did not equal `Config.acs_url`.
    RecipientMismatch,
    /// Bearer `InResponseTo` did not match `Config.expected_in_response_to`
    /// (or was absent while `allow_idp_initiated` is false, or present while no
    /// request was pending).
    InResponseToMismatch,
    /// An xsd:dateTime attribute could not be parsed.
    InvalidDateTime,
    /// `Config.required_loa` was set but the assertion's
    /// `<AuthnContextClassRef>` was absent or below the required Level of
    /// Assurance (eIDAS ordering low < substantial < high; exact match for any
    /// non-eIDAS class ref).
    LevelOfAssuranceInsufficient,
} || std.mem.Allocator.Error;

// ── decoding helpers ─────────────────────────────────────────────────────────

/// Decode a POST-binding `SAMLResponse` field: standard base64 (tolerating the
/// ASCII whitespace HTML forms sometimes inject). Caller owns the result.
pub fn decodePostField(alloc: std.mem.Allocator, field: []const u8) DecodeError![]u8 {
    return decodeBase64(alloc, field) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.InvalidEncoding,
    };
}

/// Decode a Redirect-binding `SAMLResponse` field: base64 then raw DEFLATE
/// (RFC 1951, no zlib header — the SAML DEFLATE encoding). The caller has
/// already performed URL-decoding. Output is capped at `max_redirect_inflated`.
pub fn decodeRedirectField(alloc: std.mem.Allocator, field: []const u8) DecodeError![]u8 {
    const deflated = try decodePostField(alloc, field);
    defer alloc.free(deflated);
    // Not `Reader.fixed`: std 0.16's `flate.Decompress` reaches `unreachable`
    // when its input ends inside a block (`tossBitsShort` adds
    // `consumed_bits` where it must subtract) -- one truncated GET parameter
    // aborted the process. The decoder gets zeros past the end instead and
    // the field is refused if it consumed any (same as websocket's
    // `deflate.ZeroPadded`). The buffer is a copy with room for the
    // decoder's 4-byte peeks even on a 1-byte field; the padding overwrites
    // only bytes the decoder has already taken.
    const buf = try alloc.alloc(u8, deflated.len + 8);
    defer alloc.free(buf);
    @memcpy(buf[0..deflated.len], deflated);
    var in: ZeroPadded = .{ .reader = .{ .vtable = &ZeroPadded.vtable, .buffer = buf, .seek = 0, .end = deflated.len } };
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var dc = std.compress.flate.Decompress.init(&in.reader, .raw, &window);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    dc.reader.appendRemaining(alloc, &out, .limited(max_redirect_inflated)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEncoding,
    };
    // How much of the field the decoder took; more than it holds means the
    // stream ended in the padding, i.e. the field was cut short.
    if (deflated.len + in.padded - (in.reader.end - in.reader.seek) > deflated.len) return error.InvalidEncoding;
    return out.toOwnedSlice(alloc);
}

/// `deflated`, then zero bytes for as long as the decoder asks (see
/// `decodeRedirectField`). Zero bits cannot keep the decoder busy: they end
/// a fixed block at once, open a stored block whose LEN/NLEN (0/0)
/// mismatch, or decode symbols that each write output, which
/// `max_redirect_inflated` bounds.
const ZeroPadded = struct {
    reader: std.Io.Reader,
    /// Zero bytes handed out beyond the input.
    padded: usize = 0,

    const vtable: std.Io.Reader.VTable = .{
        .stream = stream,
        .readVec = readVec,
        .rebase = std.Io.Reader.defaultRebase,
    };

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *ZeroPadded = @fieldParentPtr("reader", r);
        const dest = limit.slice(try w.writableSliceGreedy(1));
        @memset(dest, 0);
        w.advance(dest.len);
        self.padded += dest.len;
        return dest.len;
    }

    fn readVec(r: *std.Io.Reader, data: [][]u8) std.Io.Reader.Error!usize {
        _ = data; // allowed: fill `buffer` instead and return 0
        const self: *ZeroPadded = @fieldParentPtr("reader", r);
        if (r.end == r.buffer.len) {
            // Full: keep the unread bytes at the front, or a fully consumed
            // buffer has no room and the caller loops for ever.
            const unread = r.buffer[r.seek..r.end];
            @memmove(r.buffer[0..unread.len], unread);
            r.seek = 0;
            r.end = unread.len;
        }
        const room = r.buffer[r.end..];
        @memset(room, 0);
        r.end += room.len;
        self.padded += room.len;
        return 0;
    }
};

// ── entry points ─────────────────────────────────────────────────────────────

/// Consume a POST-binding SAMLResponse form field (base64). Decodes, parses and
/// fully validates it, returning the trusted `AuthnResult` or a typed error.
pub fn consumeResponse(alloc: std.mem.Allocator, saml_response_field: []const u8, config: Config) ConsumeError!AuthnResult {
    return burn.run(burn.consume_burn, ConsumeError!AuthnResult, consumeResponseBody, .{ alloc, saml_response_field, config });
}

fn consumeResponseBody(alloc: std.mem.Allocator, saml_response_field: []const u8, config: Config) ConsumeError!AuthnResult {
    const xml_bytes = decodePostField(alloc, saml_response_field) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEncoding,
    };
    defer alloc.free(xml_bytes);
    return consumeResponseXmlBody(alloc, xml_bytes, config);
}

/// Consume an already-base64-decoded `<samlp:Response>` XML document.
pub fn consumeResponseXml(alloc: std.mem.Allocator, xml_bytes: []const u8, config: Config) ConsumeError!AuthnResult {
    return burn.run(burn.consume_burn, ConsumeError!AuthnResult, consumeResponseXmlBody, .{ alloc, xml_bytes, config });
}

fn consumeResponseXmlBody(alloc: std.mem.Allocator, xml_bytes: []const u8, config: Config) ConsumeError!AuthnResult {
    var doc = xml.parse(alloc, xml_bytes, untrustedXmlOptions()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    defer doc.deinit();
    return processResponse(alloc, &doc, config);
}

// ── core processing ──────────────────────────────────────────────────────────

/// `el.attr("", "Version")` must be exactly `saml_version` ("2.0"). Missing
/// counts as a mismatch — the attribute is REQUIRED, not optional-and-checked.
fn checkSamlVersion(el: *const xml.Element) ConsumeError!void {
    const v = el.attr("", "Version") orelse return error.UnsupportedSamlVersion;
    if (!std.mem.eql(u8, v, saml_version)) return error.UnsupportedSamlVersion;
}

fn processResponse(alloc: std.mem.Allocator, doc: *const xml.Document, config: Config) ConsumeError!AuthnResult {
    const root = doc.root;
    if (!isEl(root, samlp_ns, "Response")) return error.NotSamlResponse;
    try checkSamlVersion(root);

    // Status must be Success.
    const status = childEl(root, samlp_ns, "Status") orelse return error.MalformedResponse;
    const status_code = childEl(status, samlp_ns, "StatusCode") orelse return error.MalformedResponse;
    const code = status_code.attr("", "Value") orelse return error.MalformedResponse;
    if (!std.mem.eql(u8, code, status_success)) return error.StatusNotSuccess;

    // Response-level Issuer. This is the ONE consumer where omission is legal,
    // and it is legal because the profile says so, verbatim —
    // SAMLProf §4.1.4.2 <Response> Usage, first bullet: "The <Issuer> element
    // MAY be omitted, but if present it MUST contain the unique identifier of
    // the issuing identity provider". Making it mandatory here would refuse
    // conformant IdPs.
    //
    // That permission used to be the whole of `idp_entity_id` enforcement,
    // which made deleting one element an authentication bypass. It is not any
    // more: the *assertion's* own Issuer is now checked and required in
    // `buildResult`, and SAMLProf §4.1.4.2 fourth bullet guarantees there is
    // always an assertion to check ("It MUST contain at least one
    // <Assertion>. Each assertion's <Issuer> element MUST contain the unique
    // identifier of the issuing identity provider").
    try checkIssuer(ConsumeError, alloc, root, config.idp_entity_id, false);

    // Response Destination (optional attribute; when present it MUST match ACS).
    if (root.attr("", "Destination")) |dest| {
        if (!std.mem.eql(u8, dest, config.acs_url)) return error.DestinationMismatch;
    }

    // Locate the single assertion, cleartext or encrypted, as a DIRECT child of
    // Response (XSW hardening: the exactly-one discipline spans BOTH kinds — a
    // cleartext + an encrypted assertion, or two encrypted ones, are refused).
    var assertion: ?*const xml.Element = null;
    var enc_assertion: ?*const xml.Element = null;
    var count: usize = 0;
    for (root.children) |c| switch (c.content) {
        .element => |el| {
            if (isEl(el, saml_ns, "Assertion")) {
                count += 1;
                assertion = el;
            } else if (isEl(el, saml_ns, "EncryptedAssertion")) {
                count += 1;
                enc_assertion = el;
            }
        },
        else => {},
    };
    if (count == 0) return error.NoAssertion;
    if (count > 1) return error.MultipleAssertions;

    // The encrypted profile: decrypt, then run the recovered assertion through
    // the identical verify + validate path (decrypt-then-verify).
    if (enc_assertion) |enc| return processEncryptedAssertion(alloc, doc, root, enc, config);

    const asrt = assertion.?;
    try checkSamlVersion(asrt);

    // ── signature + XSW defense ──────────────────────────────────────────────
    var cert_der: ?[]u8 = null;
    errdefer if (cert_der) |d| alloc.free(d);
    const key_index = (try verifyCovering(alloc, doc, root, asrt, config, &cert_der)) orelse return error.SignatureMissing;

    // ── the assertion is now trusted: validate + extract ─────────────────────
    var result = try buildResult(alloc, asrt, config, &cert_der);
    result.idp_key_index = key_index;
    return result;
}

/// Try to establish that `asrt` is covered by a signature valid under one of
/// the configured keys, honoring `Config.signature_policy`. On the first valid,
/// correctly-pinned signature this returns the index of the key that verified
/// it (see `AuthnResult.idp_key_index`; null = no signature found) and moves
/// any KeyInfo cert into `cert_out`. A structurally-present-but-invalid signature, or a valid one
/// that points elsewhere, is a hard error (never a silent downgrade to unsigned).
fn verifyCovering(
    alloc: std.mem.Allocator,
    doc: *const xml.Document,
    root: *const xml.Element,
    asrt: *const xml.Element,
    config: Config,
    cert_out: *?[]u8,
) ConsumeError!?usize {
    const keys = trustedKeys(config);

    // 1. A signature that is a direct child of the Assertion (assertion-signed).
    if (config.signature_policy != .response) {
        if (childEl(asrt, xmldsig.ds_ns, "Signature")) |sig| {
            var kr = try verifyUnderTrustedKeys(alloc, doc, sig, keys);
            defer kr.res.deinit(alloc);
            if (!try signedTargetMatches(alloc, doc, &kr.res, asrt, config.id_attr)) return error.SignatureWrappingDetected;
            moveCert(alloc, &kr.res, cert_out);
            return kr.key_index;
        }
    }

    // 2. A signature that is a direct child of the Response (response-signed).
    //    It must cover the Response element that directly contains our assertion.
    if (config.signature_policy != .assertion) {
        if (childEl(root, xmldsig.ds_ns, "Signature")) |sig| {
            var kr = try verifyUnderTrustedKeys(alloc, doc, sig, keys);
            defer kr.res.deinit(alloc);
            if (!try signedTargetMatches(alloc, doc, &kr.res, root, config.id_attr)) return error.SignatureWrappingDetected;
            if (asrt.parent != root) return error.SignatureWrappingDetected;
            moveCert(alloc, &kr.res, cert_out);
            return kr.key_index;
        }
    }

    return null;
}

/// The trusted IdP key set plus the two verify knobs every message type shares.
/// `primary` is index 0; `additional[i]` is index `i + 1`.
const TrustedKeys = struct {
    primary: xmldsig.VerifyKey,
    additional: []const xmldsig.VerifyKey,
    allow_weak_sha1: bool,
    id_attr: []const u8,
    max_c14n_output_len: usize,

    fn count(self: TrustedKeys) usize {
        return 1 + self.additional.len;
    }
    fn at(self: TrustedKeys, i: usize) xmldsig.VerifyKey {
        return if (i == 0) self.primary else self.additional[i - 1];
    }
};

fn trustedKeys(config: Config) TrustedKeys {
    return .{ .primary = config.idp_key, .additional = config.additional_idp_keys, .allow_weak_sha1 = config.allow_weak_sha1, .id_attr = config.id_attr, .max_c14n_output_len = config.max_c14n_output_len };
}

const KeyedResult = struct { res: xmldsig.Result, key_index: usize };

/// Verify `sig` against the whole trusted key set; succeed with the first key
/// it verifies under. This is the ONLY place a multi-key decision is made, and
/// it changes nothing about what is verified — only which configured key the
/// `<SignatureValue>` is checked with:
///
///  - Every key is a configured, out-of-band trust anchor; `<KeyInfo>` is never
///    consulted to pick one. There is no key confusion to exploit: an attacker
///    who chooses `<SignatureMethod>` only chooses which subset of the SP's own
///    trusted keys could possibly match.
///  - `error.KeyAlgorithmMismatch` (an RSA method against an EC key, or the
///    reverse) means "this key cannot have made it" and moves on to the next
///    key. Every other `xmldsig` error — malformed signature, disallowed
///    algorithm, unresolvable/ambiguous reference, too many references — does
///    not depend on the key and fails closed at once (`SignatureInvalid`), as it
///    did with one key.
///  - A structurally valid signature whose reference digests do NOT match can
///    never verify under another key either (digests are unkeyed), so it fails
///    closed after the first attempt instead of being re-canonicalized per key.
///  - Nothing here is secret: the keys, the document and the signature are all
///    public, so stopping at the first verifying key leaks nothing (this module
///    makes no constant-time claim; SPEC.md "Trust model").
///
/// No key verifies ⇒ `SignatureInvalid`, the same verdict as before for a
/// single key. Allocation failure folds into the same error, as the single-key
/// call sites always did.
fn verifyUnderTrustedKeys(
    alloc: std.mem.Allocator,
    doc: *const xml.Document,
    sig: *const xml.Element,
    keys: TrustedKeys,
) error{SignatureInvalid}!KeyedResult {
    var i: usize = 0;
    while (i < keys.count()) : (i += 1) {
        var res = xmldsig.verify(alloc, doc, sig, sigOptsFor(keys.at(i), keys.allow_weak_sha1, keys.id_attr, keys.max_c14n_output_len)) catch |e| switch (e) {
            error.KeyAlgorithmMismatch => continue,
            else => return error.SignatureInvalid,
        };
        if (res.valid) return .{ .res = res, .key_index = i };
        const digests_ok = for (res.references) |r| {
            if (!r.digest_valid) break false;
        } else true;
        res.deinit(alloc);
        if (!digests_ok) return error.SignatureInvalid;
    }
    return error.SignatureInvalid;
}

/// The `xmldsig.Options` triple every message type this module verifies needs
/// (IdP key, weak-SHA1 gate, ID-attribute name). Factored out so the Response,
/// LogoutRequest/LogoutResponse, and ArtifactResponse verifiers — each with
/// their own, differently-shaped `Config` — build it identically.
fn sigOptsFor(key: xmldsig.VerifyKey, allow_weak_sha1: bool, id_attr: []const u8, max_c14n_output_len: usize) xmldsig.Options {
    return .{
        .key = key,
        .allow_weak_sha1 = allow_weak_sha1,
        .id_attr = id_attr,
        .max_c14n_output_len = max_c14n_output_len,
        // `signedTargetMatches` refuses anything but exactly one reference, so
        // references 2..8 were guaranteed-discarded work. `xmldsig` gained this
        // knob in the same window that this module started reaching it from an
        // unauthenticated POST, and its own doc names `saml` as the reason —
        // the neighbour shipped the bound and this side did not collect it.
        // `xmldsig` refuses reference N+1 BEFORE canonicalizing it, so setting
        // it to 1 removes the waste rather than merely capping it. Measured on
        // the same ~800 KB document: eight `URI=""` references cost 244 ms and
        // 114,805,252 peak live bytes against 78 ms and 80,104,334 for one —
        // 3.1x the pre-authentication CPU for an identical verdict.
        .max_references = 1,
    };
}

/// The eIDAS encrypt profile. `enc` is the `<saml:EncryptedAssertion>` (a direct
/// child of `outer_root`, already confirmed the *only* assertion). We decrypt it
/// with the SP's key, re-parse the plaintext into its OWN standalone document,
/// then run the recovered assertion through the same signature-verify + XSW +
/// validation path a cleartext assertion uses. Decrypt happens BEFORE verify:
/// the IdP signs the assertion prior to encryption, so a manipulated ciphertext
/// yields a plaintext that fails the signature check (padding-oracle safe).
fn processEncryptedAssertion(
    alloc: std.mem.Allocator,
    outer_doc: *const xml.Document,
    outer_root: *const xml.Element,
    enc: *const xml.Element,
    config: Config,
) ConsumeError!AuthnResult {
    // No key configured ⇒ the SP did not opt in: preserve the old refusal.
    const sk = config.sp_decrypt_key orelse return error.EncryptedAssertionUnsupported;

    const plaintext = xmlenc.decryptAssertion(alloc, enc, sk, .{
        .allow_weak_rsa15 = config.allow_weak_rsa15,
        .kek = config.decrypt_kek,
    }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        // Everything else (DecryptionError, UnsupportedAlgorithm,
        // MalformedStructure, WeakRsa15NotAllowed, CipherReferenceUnsupported,
        // KekNotProvided, CiphertextTooLarge) collapses to one generic error —
        // and `xmlenc` does the same work either way (it decrypts the content
        // with a decoy CEK when the key unwrap fails), so the collapse is of the
        // work as well as the value. See `xmlenc`'s `Unwrapped`.
        else => return error.AssertionDecryptionFailed,
    };
    // CONVENTIONS §2.1 Z1: the recovered `<saml:Assertion>` — the subject's
    // NameID and every attribute asserted about them — in heap storage this
    // function owns and frees. Wipe before the block goes back to the allocator.
    defer {
        std.crypto.secureZero(u8, plaintext);
        alloc.free(plaintext);
    }

    // Parse the recovered octets with the SAME id-attribute options `saml` uses
    // for the Response, so the XSW pointer-pin (which resolves the signature's
    // #id Reference through the SAML `ID` index) is sound inside the inner doc.
    var inner = xml.parse(alloc, plaintext, untrustedXmlOptions()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    defer inner.deinit();

    const asrt = inner.root;
    if (!isEl(asrt, saml_ns, "Assertion")) return error.NoAssertion;
    try checkSamlVersion(asrt);

    // ── signature + XSW defense on the DECRYPTED assertion ────────────────────
    var cert_der: ?[]u8 = null;
    errdefer if (cert_der) |d| alloc.free(d);
    const key_index = (try verifyCoveringDecrypted(alloc, &inner, outer_doc, outer_root, enc, config, &cert_der)) orelse return error.SignatureMissing;

    // buildResult dupes everything it keeps into its OWN arena (backed by
    // `alloc`), so the returned AuthnResult never borrows from `inner`, which we
    // deinit on return.
    var result = try buildResult(alloc, asrt, config, &cert_der);
    result.idp_key_index = key_index;
    return result;
}

/// Establish that the decrypted assertion is covered by a valid signature,
/// honoring `signature_policy`. The decrypted assertion is the ROOT of its own
/// standalone `inner_doc` (NOT a direct child of the Response), so:
///   - `.assertion` / `.either`: the assertion-level signature lives inside the
///     decrypted assertion; it is pinned by pointer identity to `inner_doc.root`
///     within that inner document — the "assertion must be a direct child of
///     Response" structural rule does not (and cannot) apply here.
///   - `.response`: the enclosing (outer) Response may itself be signed over the
///     `<EncryptedAssertion>` ciphertext; that signature is verified against the
///     OUTER document and pinned to the outer Response, plus `enc` must be a
///     direct child of it. This does NOT weaken the wrapping defense — each
///     branch resolves its single `#id` Reference to a pointer it controls.
fn verifyCoveringDecrypted(
    alloc: std.mem.Allocator,
    inner_doc: *const xml.Document,
    outer_doc: *const xml.Document,
    outer_root: *const xml.Element,
    enc: *const xml.Element,
    config: Config,
    cert_out: *?[]u8,
) ConsumeError!?usize {
    const keys = trustedKeys(config);
    const inner_root = inner_doc.root;

    // 1. Assertion-level signature, INSIDE the decrypted assertion.
    if (config.signature_policy != .response) {
        if (childEl(inner_root, xmldsig.ds_ns, "Signature")) |sig| {
            var kr = try verifyUnderTrustedKeys(alloc, inner_doc, sig, keys);
            defer kr.res.deinit(alloc);
            if (!try signedTargetMatches(alloc, inner_doc, &kr.res, inner_root, config.id_attr)) return error.SignatureWrappingDetected;
            moveCert(alloc, &kr.res, cert_out);
            return kr.key_index;
        }
    }

    // 2. Response-level signature, in the OUTER document, over the Response that
    //    directly contains the EncryptedAssertion ciphertext.
    if (config.signature_policy != .assertion) {
        if (childEl(outer_root, xmldsig.ds_ns, "Signature")) |sig| {
            var kr = try verifyUnderTrustedKeys(alloc, outer_doc, sig, keys);
            defer kr.res.deinit(alloc);
            if (!try signedTargetMatches(alloc, outer_doc, &kr.res, outer_root, config.id_attr)) return error.SignatureWrappingDetected;
            if (enc.parent != outer_root) return error.SignatureWrappingDetected;
            moveCert(alloc, &kr.res, cert_out);
            return kr.key_index;
        }
    }

    return null;
}

fn moveCert(alloc: std.mem.Allocator, res: *xmldsig.Result, cert_out: *?[]u8) void {
    if (res.x509_cert_der) |d| {
        // Take ownership away from res (whose deinit would otherwise free it).
        cert_out.* = d;
        res.x509_cert_der = null;
    }
    _ = alloc;
}

/// A decrypted-and-parsed wrapper element. `xml.parse` BORROWS its element/attr
/// slices from the source octets, so the plaintext buffer must live exactly as
/// long as `doc`; this struct owns both and frees them together.
const Decrypted = struct {
    doc: xml.Document,
    src: []u8,
    fn deinit(self: *Decrypted, alloc: std.mem.Allocator) void {
        self.doc.deinit();
        // CONVENTIONS §2.1 Z1: `src` is the decrypted NameID / Attribute
        // octets. The document is torn down first because its element and
        // attribute slices borrow from `src`.
        std.crypto.secureZero(u8, self.src);
        alloc.free(self.src);
        self.* = undefined;
    }
};

/// Decrypt a `<saml:EncryptedID>` / `<saml:EncryptedAttribute>` wrapper (each
/// carries a single `<xenc:EncryptedData>` exactly like `<EncryptedAssertion>`)
/// and re-parse the recovered octets into their own standalone document (caller
/// `deinit`s the returned `Decrypted`). `sp_decrypt_key` MUST be non-null (the
/// caller checks and raises the wrapper-specific `…Unsupported` error
/// otherwise). Every crypto/structure failure collapses to `fail_err` — a single
/// generic outcome, no oracle signal (`xmlenc`'s own posture). This runs ONLY on
/// the already-signature-verified assertion (or, for Single Logout, the
/// already-signature-verified `LogoutRequest`), so the ciphertext is
/// authenticated by enclosure before the private key ever touches it.
///
/// Generic over the caller's own error-set type `E` (`ConsumeError` for the
/// Response/Assertion path, `LogoutRequestError` for Single Logout) so ONE
/// implementation serves every `Config`-shaped caller without coupling this
/// helper to any single `Config` type — it takes the three relevant fields
/// directly instead.
fn decryptWrappedElement(
    comptime E: type,
    alloc: std.mem.Allocator,
    wrapper: *const xml.Element,
    sp_decrypt_key: ?*const rsa.SecretKey,
    allow_weak_rsa15: bool,
    decrypt_kek: ?[]const u8,
    fail_err: E,
) E!Decrypted {
    const sk = sp_decrypt_key orelse return fail_err; // unreachable in practice: caller checks first
    const ed = childEl(wrapper, xmlenc.xenc_ns, "EncryptedData") orelse return fail_err;
    const plaintext = xmlenc.decryptData(alloc, ed, sk, .{
        .allow_weak_rsa15 = allow_weak_rsa15,
        .kek = decrypt_kek,
    }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return fail_err,
    };
    // CONVENTIONS §2.1 Z1 — the recovered NameID / Attribute value. On the
    // parse-failure path the plaintext is freed here; on success `Decrypted`
    // takes ownership and `Decrypted.deinit` does the same wipe.
    errdefer {
        std.crypto.secureZero(u8, plaintext);
        alloc.free(plaintext);
    }
    const doc = xml.parse(alloc, plaintext, untrustedXmlOptions()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return fail_err,
    };
    return .{ .doc = doc, .src = plaintext };
}

/// The XSW pointer-pin. A verified signature covers `target` iff it has exactly
/// one same-document `#id` Reference whose id resolves (through the SAML ID
/// index) to `target` by pointer identity. Empty / external / multi-reference
/// signatures fail closed.
fn signedTargetMatches(alloc: std.mem.Allocator, doc: *const xml.Document, res: *const xmldsig.Result, target: *const xml.Element, id_attr: []const u8) std.mem.Allocator.Error!bool {
    if (res.references.len != 1) return false;
    const uri = res.references[0].uri;
    if (uri.len == 0 or uri[0] != '#') return false;
    const id = uri[1..];
    if (id.len == 0) return false;
    const resolved = (try doc.findByAttr(alloc, "", id_attr, id)) orelse return false;
    return resolved == target;
}

/// Validate conditions + subject confirmation on the trusted assertion, then
/// extract everything into an owned `AuthnResult`.
fn buildResult(alloc: std.mem.Allocator, asrt: *const xml.Element, config: Config, cert_in: *?[]u8) ConsumeError!AuthnResult {
    const now = config.now_unix;
    const skew = config.clock_skew_secs;

    // ── Assertion Issuer ─────────────────────────────────────────────────────
    // REQUIRED, and this is the check that closes the bypass. SAMLCore §2.3.3
    // "Element <Assertion>" lists, verbatim:
    //
    //     <Issuer> [Required]
    //         The SAML authority that is making the claim(s) in the assertion.
    //         The issuer SHOULD be unambiguous to the intended relying parties.
    //
    // and its schema fragment declares `<element ref="saml:Issuer"/>` with no
    // `minOccurs`, i.e. minOccurs=1. SAMLProf §4.1.4.2 <Response> Usage adds
    // the value requirement: "Each assertion's <Issuer> element MUST contain
    // the unique identifier of the issuing identity provider".
    //
    // (The audit's to-do cited SAMLProf §4.1.4.3 for this. It does not say it:
    // §4.1.4.3 <Response> Message Processing Rules lists signature, Recipient,
    // NotOnOrAfter, InResponseTo and Address, and never mentions <Issuer>.
    // §4.1.4.2 is the section that does.)
    //
    // This runs on the signature-verified assertion, and it runs for BOTH the
    // cleartext and the EncryptedAssertion path, because both reach here.
    try checkIssuer(ConsumeError, alloc, asrt, config.idp_entity_id, true);

    var one_time_use = false;
    var session_noa: ?i64 = null;

    // ── Conditions ───────────────────────────────────────────────────────────
    var audience_ok = false;
    if (childEl(asrt, saml_ns, "Conditions")) |cond| {
        if (cond.attr("", "NotBefore")) |nb| {
            const t = try datefmt.parseXsdDateTime(nb);
            if (now +| skew < t) return error.AssertionNotYetValid;
        }
        if (cond.attr("", "NotOnOrAfter")) |noa| {
            const t = try datefmt.parseXsdDateTime(noa);
            if (now -| skew >= t) return error.AssertionExpired;
            session_noa = t;
        }
        one_time_use = childEl(cond, saml_ns, "OneTimeUse") != null;

        // Multiple <AudienceRestriction> are ANDed; SP must be in EVERY one.
        //
        // A bare `<saml:Condition>` (the extensibility element, SAMLCore
        // §2.5.1.3 — abstract type, a concrete instance identifies its real
        // condition type via xsi:type) used to fall through the `else` arm
        // silently. SAMLCore §2.5.1.1 rule 3 requires the OPPOSITE: an
        // element under <Conditions> that is not understood makes the
        // assertion's condition validity Indeterminate, and Indeterminate
        // "MUST be rejected by a relying party" — fail-OPEN against a
        // restriction the IdP deliberately attached is exactly backwards
        // (A1 audit F13). This module implements no extension condition
        // types, so every `<Condition>` it sees is, by construction, one it
        // does not understand.
        var saw_restriction = false;
        for (cond.children) |c| switch (c.content) {
            .element => |el| if (isEl(el, saml_ns, "AudienceRestriction")) {
                saw_restriction = true;
                if (!audienceContains(el, config.sp_entity_id, alloc)) return error.AudienceMismatch;
            } else if (isEl(el, saml_ns, "Condition")) {
                return error.ConditionNotUnderstood;
            },
            else => {},
        };
        audience_ok = saw_restriction;
    }
    if (!audience_ok) return error.AudienceMismatch; // fail closed: require the SP be named

    // ── Subject + SubjectConfirmation ────────────────────────────────────────
    const subject = childEl(asrt, saml_ns, "Subject") orelse return error.SubjectMissing;

    // The NameID may be cleartext (`<saml:NameID>`) or, in the eIDAS encrypt
    // profile, a `<saml:EncryptedID>` wrapping a `<xenc:EncryptedData>`. Decrypt
    // the latter (opt-in) into its own standalone document, which must outlive
    // extraction below — a function-scoped defer frees it. The enclosing
    // assertion is already signature-verified, so this ciphertext is
    // authenticated by enclosure.
    var enc_id_dec: ?Decrypted = null;
    defer if (enc_id_dec) |*d| d.deinit(alloc);
    const name_id = nid: {
        if (childEl(subject, saml_ns, "NameID")) |nid| break :nid nid;
        if (childEl(subject, saml_ns, "EncryptedID")) |enc_id| {
            if (config.sp_decrypt_key == null) return error.EncryptedIdUnsupported;
            var dec = try decryptWrappedElement(ConsumeError, alloc, enc_id, config.sp_decrypt_key, config.allow_weak_rsa15, config.decrypt_kek, error.IdDecryptionFailed);
            if (!isEl(dec.doc.root, saml_ns, "NameID")) {
                dec.deinit(alloc);
                return error.IdDecryptionFailed;
            }
            enc_id_dec = dec;
            break :nid enc_id_dec.?.doc.root;
        }
        return error.SubjectMissing;
    };

    try validateSubjectConfirmation(alloc, subject, config, now, skew);

    // ── extraction (into the result arena) ───────────────────────────────────
    var arena = std.heap.ArenaAllocator.init(alloc);
    errdefer arena.deinit();
    const a = arena.allocator();

    const nid_text = try dupTrimmedText(a, name_id);
    const nid_format = try dupAttr(a, name_id, "Format");
    const nid_spq = try dupAttr(a, name_id, "SPNameQualifier");
    const asrt_id = if (asrt.attr("", config.id_attr)) |v| try a.dupe(u8, v) else "";

    var session_index: ?[]const u8 = null;
    var acr: ?[]const u8 = null;
    if (childEl(asrt, saml_ns, "AuthnStatement")) |authn| {
        session_index = try dupAttr(a, authn, "SessionIndex");
        if (childEl(authn, saml_ns, "AuthnContext")) |actx| {
            if (childEl(actx, saml_ns, "AuthnContextClassRef")) |cref| {
                acr = try dupTrimmedText(a, cref);
            }
        }
    }

    // eIDAS Level-of-Assurance minimum (opt-in): the returned class ref must meet
    // `required_loa`. Absent LoA never meets a requirement.
    if (config.required_loa) |req| {
        if (!loaMeets(req, acr)) return error.LevelOfAssuranceInsufficient;
    }

    const attrs = try extractAttributes(a, alloc, asrt, config);

    // Move the (owned, caller-alloc) cert DER into the arena and release it.
    var cert_der_owned: ?[]const u8 = null;
    if (cert_in.*) |d| {
        cert_der_owned = try a.dupe(u8, d);
        alloc.free(d);
        cert_in.* = null;
    }

    return .{
        .arena = arena,
        .name_id = nid_text,
        .name_id_format = nid_format,
        .name_id_sp_qualifier = nid_spq,
        .session_index = session_index,
        .authn_context_class_ref = acr,
        .attributes = attrs,
        .session_not_on_or_after = session_noa,
        .one_time_use = one_time_use,
        .assertion_id = asrt_id,
        .x509_cert_der = cert_der_owned,
    };
}

/// Confirm the subject via one acceptable `<SubjectConfirmation>`, honoring
/// `Config.subject_confirmation`. Returns on the FIRST fully-valid confirmation
/// of a permitted method; otherwise the first recorded rejection reason (each
/// method's own validator picks the most specific one). A method disallowed by
/// policy is remembered as `SubjectConfirmationMethodNotAllowed` but never masks
/// a more specific failure of a permitted method.
fn validateSubjectConfirmation(alloc: std.mem.Allocator, subject: *const xml.Element, config: Config, now: i64, skew: i64) ConsumeError!void {
    const policy = config.subject_confirmation;
    var best_err: ?ConsumeError = null;
    for (subject.children) |c| switch (c.content) {
        .element => |sc| {
            if (!isEl(sc, saml_ns, "SubjectConfirmation")) continue;
            const method = sc.attr("", "Method") orelse continue;
            if (std.mem.eql(u8, method, cm_bearer)) {
                if (policy != .bearer and policy != .either) {
                    best_err = best_err orelse error.SubjectConfirmationMethodNotAllowed;
                    continue;
                }
                validateBearerData(sc, config, now, skew) catch |e| {
                    best_err = best_err orelse e;
                    continue;
                };
                return; // a fully-valid Bearer confirmation
            } else if (std.mem.eql(u8, method, cm_holder_of_key)) {
                if (policy != .holder_of_key and policy != .either) {
                    best_err = best_err orelse error.SubjectConfirmationMethodNotAllowed;
                    continue;
                }
                validateHolderOfKeyData(alloc, sc, config, now, skew) catch |e| {
                    best_err = best_err orelse e;
                    continue;
                };
                return; // a fully-valid Holder-of-Key confirmation
            } else if (std.mem.eql(u8, method, cm_sender_vouches)) {
                if (policy != .sender_vouches and policy != .either) {
                    best_err = best_err orelse error.SubjectConfirmationMethodNotAllowed;
                    continue;
                }
                // Sender-vouches imposes NO key/recipient binding on the subject:
                // the assertion's trust derives entirely from its already-verified
                // signature (the attesting authority == the configured `idp_key`)
                // plus the assertion `<Conditions>`. The Bearer
                // Recipient/InResponseTo and the HoK key check are therefore NOT
                // applied. The caller MUST ensure `idp_key` is the trusted
                // attesting authority (see SPEC.md "Sender-vouches").
                //
                // ⚠ But the TIME BOUNDS are honoured, and were not. SAMLCore §2.4.1.2 lists `NotBefore`/`NotOnOrAfter`
                // on `<SubjectConfirmationData>` as "optional attributes that
                // can apply to ANY method"; the Bearer and HoK arms both read
                // them and this one returned without ever fetching the element.
                // `<Conditions>`' own two time attributes are enforced only IF
                // PRESENT, so an assertion whose `<Conditions>` carries just an
                // `<AudienceRestriction>` had NO expiry bound anywhere on this
                // path — measured: accepted 75 years after the `NotOnOrAfter`
                // its own signed `<SubjectConfirmationData>` declared. The IdP
                // wrote a bound and it was discarded.
                try validateConfirmationTimeBounds(sc, now, skew);
                return; // a permitted sender-vouches confirmation
            }
            // Unknown / unsupported method: skip.
        },
        else => {},
    };
    return best_err orelse error.SubjectConfirmationFailed;
}

/// The `<SubjectConfirmationData>` time bounds that SAMLCore §2.4.1.2 says
/// "can apply to any method": `NotBefore` and `NotOnOrAfter`, each optional and
/// each enforced when present. Absent element or absent attribute is not an
/// error here — a method that REQUIRES them (Bearer does) checks that itself.
fn validateConfirmationTimeBounds(sc: *const xml.Element, now: i64, skew: i64) ConsumeError!void {
    const scd = childEl(sc, saml_ns, "SubjectConfirmationData") orelse return;
    if (scd.attr("", "NotBefore")) |nb| {
        const t = try datefmt.parseXsdDateTime(nb);
        if (now +| skew < t) return error.AssertionNotYetValid;
    }
    if (scd.attr("", "NotOnOrAfter")) |noa| {
        const t = try datefmt.parseXsdDateTime(noa);
        if (now -| skew >= t) return error.AssertionExpired;
    }
}

/// Validate a single Bearer `<SubjectConfirmationData>` (Web-SSO default):
/// `Recipient` == ACS, `NotOnOrAfter` present and in the future, `InResponseTo`
/// correlates (or absent only when `allow_idp_initiated`). Returns the most
/// specific rejection; void on success.
fn validateBearerData(sc: *const xml.Element, config: Config, now: i64, skew: i64) ConsumeError!void {
    const scd = childEl(sc, saml_ns, "SubjectConfirmationData") orelse return error.SubjectConfirmationFailed;
    // Recipient must equal the ACS URL.
    const recip = scd.attr("", "Recipient") orelse return error.RecipientMismatch;
    if (!std.mem.eql(u8, recip, config.acs_url)) return error.RecipientMismatch;
    // NotOnOrAfter is required for a Bearer confirmation.
    const noa = scd.attr("", "NotOnOrAfter") orelse return error.SubjectConfirmationFailed;
    const t = try datefmt.parseXsdDateTime(noa);
    if (now -| skew >= t) return error.AssertionExpired;
    // InResponseTo correlation.
    if (scd.attr("", "InResponseTo")) |irt| {
        const expected = config.expected_in_response_to orelse return error.InResponseToMismatch;
        if (!std.mem.eql(u8, irt, expected)) return error.InResponseToMismatch;
    } else if (!config.allow_idp_initiated) {
        return error.InResponseToMismatch;
    }
}

/// Validate a single Holder-of-Key `<SubjectConfirmationData>` (SAML V2.0 HoK
/// Web-SSO profile). The HoK KEY check replaces the Bearer `Recipient` check:
/// the presenter must actually hold the key named in `<ds:KeyInfo>`, which the
/// caller proves by supplying `presented_holder_cert_der` (the transport client
/// certificate). `Recipient` / `InResponseTo` MAY be omitted for HoK; when
/// present they are still honored. `NotBefore` / `NotOnOrAfter`, when present,
/// are enforced.
///
/// SAME-FORM matches (no DER parsing at all):
///   - `<ds:X509Certificate>` DER byte-equality vs `presented_holder_cert_der`;
///   - `<ds:KeyValue><ds:RSAKeyValue>` modulus+exponent integer-equality vs a
///     `presented_holder_key` `.rsa`;
///   - `<ds:KeyValue><ds:ECKeyValue>` NamedCurve(P-256)+point byte-equality vs a
///     `presented_holder_key` `.ec_sec1`.
///
/// CROSS-FORM matches (the confirmation names the key in the other form from
/// the one the caller supplied): the certificate's `SubjectPublicKeyInfo` is
/// extracted with `x509.spkiOf` — a defensive raw-DER walk that never touches
/// `std.crypto.Certificate.parse`, the Zig 0.16 panic hazard — reduced to a
/// canonical public key, and compared with the *other* side's key by
/// PARAMETERS, never by encoding: RSA by big-endian modulus+exponent integers,
/// P-256 by the affine point recovered through `fromSec1` (which also proves
/// the point is on the curve). Two encodings of one key therefore compare
/// equal, and two different keys cannot compare equal regardless of encoding.
///
/// Order: same-form first (cheapest, and unchanged for existing callers), then
/// cross-form. ANY match confirms — the confirmation may legitimately name the
/// same key several ways. Everything that cannot be reduced to a comparable
/// key fails closed. See SPEC.md.
fn validateHolderOfKeyData(alloc: std.mem.Allocator, sc: *const xml.Element, config: Config, now: i64, skew: i64) ConsumeError!void {
    const scd = childEl(sc, saml_ns, "SubjectConfirmationData") orelse return error.SubjectConfirmationFailed;
    // NotBefore / NotOnOrAfter are optional for HoK; enforce them if present.
    if (scd.attr("", "NotBefore")) |nb| {
        const t = try datefmt.parseXsdDateTime(nb);
        if (now +| skew < t) return error.AssertionNotYetValid;
    }
    if (scd.attr("", "NotOnOrAfter")) |noa| {
        const t = try datefmt.parseXsdDateTime(noa);
        if (now -| skew >= t) return error.AssertionExpired;
    }
    // Recipient is optional for HoK; when present it must still match the ACS.
    if (scd.attr("", "Recipient")) |recip| {
        if (!std.mem.eql(u8, recip, config.acs_url)) return error.RecipientMismatch;
    }
    // InResponseTo is optional for HoK; when present and a request is pending it
    // must correlate.
    if (scd.attr("", "InResponseTo")) |irt| {
        if (config.expected_in_response_to) |expected| {
            if (!std.mem.eql(u8, irt, expected)) return error.InResponseToMismatch;
        }
    }
    // The HoK key check: the presenter must hold the confirmation key. The
    // confirmation may name it as an `<X509Certificate>` and/or as a bare
    // `<ds:KeyValue>`; the caller may have supplied either form (or both).
    // All four pairings are tried — see this function's doc comment.
    const have_cert = config.presented_holder_cert_der != null;
    const have_key = config.presented_holder_key != null;
    if (!have_cert and !have_key) return error.PresentedKeyMissing;

    // `decided` = at least one comparison ran all the way to a verdict, so a
    // failure really means "the presenter does not hold this key".
    // `incomparable` = key material was named but could not be reduced to a
    // key at all (malformed DER, an unsupported algorithm/curve) — a rejection
    // either way, but a distinguishable one for the operator.
    var decided = false;
    var incomparable = false;

    // X.509 same-form: presented cert DER vs an `<X509Certificate>`.
    if (config.presented_holder_cert_der) |cert_der| {
        if (anyX509Present(scd)) {
            decided = true;
            if (anyX509Matches(alloc, scd, cert_der)) return; // confirmed
        }
    }
    // KeyValue same-form: presented public key vs an `<RSAKeyValue>`/`<ECKeyValue>`.
    if (config.presented_holder_key) |pk| {
        if (anyKeyValuePresent(scd)) {
            decided = true;
            if (anyKeyValueMatches(alloc, scd, pk)) return; // confirmed
        }
    }
    // Cross-form: an `<X509Certificate>` in the confirmation vs the caller's
    // bare presented key.
    if (config.presented_holder_key) |pk| {
        if (anyX509Present(scd)) switch (anyX509MatchesKey(alloc, scd, pk)) {
            .match => return, // confirmed
            .mismatch => decided = true,
            .incomparable => incomparable = true,
        };
    }
    // Cross-form: a bare `<ds:KeyValue>` in the confirmation vs the caller's
    // presented certificate.
    if (config.presented_holder_cert_der) |cert_der| {
        if (anyKeyValuePresent(scd)) switch (anyKeyValueMatchesCert(alloc, scd, cert_der)) {
            .match => return, // confirmed
            .mismatch => decided = true,
            .incomparable => incomparable = true,
        };
    }

    // A comparison ran and nothing matched: the presenter does not hold the key.
    if (decided) return error.HolderOfKeyMismatch;
    // Nothing could be compared, because nothing could be reduced to a key.
    if (incomparable) return error.HolderOfKeyCrossFormUnsupported;
    // The confirmation carried no recognizable key material at all.
    return error.HolderOfKeyMismatch;
}

// ── Holder-of-Key cross-form matching (certificate ↔ `<ds:KeyValue>`) ────────

/// The verdict of one cross-form comparison. `.incomparable` is NOT a match and
/// NOT a mismatch: the key material was present but could not be reduced to a
/// public key at all, so nothing was actually proved either way. It never
/// confirms a subject.
const CrossMatch = enum { match, mismatch, incomparable };

/// A public key recovered from a certificate's `SubjectPublicKeyInfo`, reduced
/// to a canonical form — the whole point of the cross-form path is to compare
/// key PARAMETERS, so neither variant stores anything encoding-specific.
const CertKey = union(enum) {
    /// Compared by big-endian modulus + exponent integer equality (the same
    /// comparison the same-form `<RSAKeyValue>` path uses).
    rsa: rsa.PublicKey,
    /// The P-256 point in its canonical uncompressed SEC1 form. `fromSec1`
    /// already proved it is a point on the curve, so equality of these 65 bytes
    /// is equality of the affine (x, y) coordinates — key identity, not
    /// encoding identity. A compressed and an uncompressed encoding of one key
    /// both reduce to this, and two distinct keys cannot reduce to the same
    /// value.
    ec_p256: [65]u8,
};

/// Recover the public key named by a certificate, or `null` when it cannot be
/// reduced to one this module can compare (malformed/hostile DER, or an
/// algorithm outside RSA and EC P-256).
///
/// `x509.spkiOf` is a defensive raw-DER walk: it validates the whole TLV
/// structure first and never routes the bytes through
/// `std.crypto.Certificate.parse`, which is not panic-safe on adversarial DER
/// in Zig 0.16. `rsa.PublicKey.fromDer` and `fromSec1` are both total on
/// arbitrary bytes. So this is safe on a certificate lifted straight out of an
/// attacker-supplied assertion.
fn certPublicKey(cert_der: []const u8) ?CertKey {
    const spki = x509.spkiOf(cert_der) catch return null;
    if (spki.algorithmIs(&x509.safe.oid_rsa_encryption)) {
        return .{ .rsa = rsa.PublicKey.fromDer(spki.der) catch return null };
    }
    if (spki.algorithmIs(&x509.safe.oid_ec_public_key)) {
        // RFC 5480 §2.1.1: the parameters must name the curve. An absent /
        // implicit / explicitly-specified curve is not comparable — fail closed
        // rather than assume P-256.
        const curve_oid = spki.namedCurveOid() orelse return null;
        if (!std.mem.eql(u8, curve_oid, &x509.safe.oid_prime256v1)) return null;
        const pk = P256PublicKey.fromSec1(spki.key_bits) catch return null;
        return .{ .ec_p256 = pk.toUncompressedSec1() };
    }
    return null;
}

/// Whether two `rsa.PublicKey`s are the same key: big-endian modulus and
/// exponent integers, leading-zero-insensitive. Never a signature op, and
/// never a comparison of encodings.
fn rsaPublicKeysEqual(a: rsa.PublicKey, b: rsa.PublicKey) bool {
    var a_n: [rsa.max_modulus_len]u8 = undefined;
    var b_n: [rsa.max_modulus_len]u8 = undefined;
    const a_len = (a.n.bits() + 7) / 8;
    const b_len = (b.n.bits() + 7) / 8;
    if (a_len > a_n.len or b_len > b_n.len) return false;
    a.n.toBytes(a_n[0..a_len], .big) catch return false;
    b.n.toBytes(b_n[0..b_len], .big) catch return false;

    var a_e: [rsa.max_modulus_len]u8 = undefined;
    var b_e: [rsa.max_modulus_len]u8 = undefined;
    a.e.toBytes(&a_e, .big) catch return false;
    b.e.toBytes(&b_e, .big) catch return false;

    return std.mem.eql(u8, std.mem.trimStart(u8, a_n[0..a_len], &.{0}), std.mem.trimStart(u8, b_n[0..b_len], &.{0})) and
        std.mem.eql(u8, std.mem.trimStart(u8, &a_e, &.{0}), std.mem.trimStart(u8, &b_e, &.{0}));
}

/// Whether a key recovered from a certificate is the same key the presenter
/// authenticated the transport with. Different algorithms never match (an RSA
/// key is not an EC key, whatever their bytes look like).
fn certKeyMatchesPresented(ck: CertKey, presented: PresentedKey) bool {
    return switch (ck) {
        .rsa => |cert_pk| switch (presented) {
            .rsa => |pres_pk| rsaPublicKeysEqual(cert_pk, pres_pk),
            .ec_sec1 => false,
        },
        .ec_p256 => |cert_point| switch (presented) {
            .rsa => false,
            // The presented point is canonicalized the same way, so a caller
            // holding the compressed form of the certificate's key still matches.
            .ec_sec1 => |sec1| blk: {
                const pres = P256PublicKey.fromSec1(sec1) catch break :blk false;
                break :blk std.mem.eql(u8, &cert_point, &pres.toUncompressedSec1());
            },
        },
    };
}

/// Cross-form, direction 1: an `<ds:X509Certificate>` anywhere under `el` whose
/// public key is the caller's `presented` bare key. Walks the whole subtree,
/// like `anyX509Matches`. A certificate that does not decode to a comparable
/// key contributes `.incomparable`, never a match.
fn anyX509MatchesKey(alloc: std.mem.Allocator, el: *const xml.Element, presented: PresentedKey) CrossMatch {
    var decided = false;
    for (el.children) |c| switch (c.content) {
        .element => |child| {
            const verdict = if (isEl(child, xmldsig.ds_ns, "X509Certificate"))
                x509CertMatchesKey(alloc, child, presented)
            else
                anyX509MatchesKey(alloc, child, presented);
            switch (verdict) {
                .match => return .match,
                .mismatch => decided = true,
                .incomparable => {},
            }
        },
        else => {},
    };
    return if (decided) .mismatch else .incomparable;
}

fn x509CertMatchesKey(alloc: std.mem.Allocator, cert_el: *const xml.Element, presented: PresentedKey) CrossMatch {
    const txt = textAlloc(alloc, cert_el) catch return .incomparable;
    defer alloc.free(txt);
    const cert_der = decodeBase64(alloc, trim(txt)) catch return .incomparable;
    defer alloc.free(cert_der);
    const ck = certPublicKey(cert_der) orelse return .incomparable;
    return if (certKeyMatchesPresented(ck, presented)) .match else .mismatch;
}

/// Cross-form, direction 2: a bare `<RSAKeyValue>`/`<ECKeyValue>` anywhere under
/// `el` that names the public key of the caller's `presented_holder_cert_der`.
/// The certificate is reduced to a key ONCE, up front: if that fails, nothing
/// under `el` is comparable at all.
fn anyKeyValueMatchesCert(alloc: std.mem.Allocator, el: *const xml.Element, cert_der: []const u8) CrossMatch {
    const ck = certPublicKey(cert_der) orelse return .incomparable;
    return anyKeyValueMatchesCertKey(alloc, el, ck);
}

fn anyKeyValueMatchesCertKey(alloc: std.mem.Allocator, el: *const xml.Element, ck: CertKey) CrossMatch {
    var decided = false;
    for (el.children) |c| switch (c.content) {
        .element => |child| {
            if (std.mem.eql(u8, child.local, "RSAKeyValue")) {
                switch (ck) {
                    // Reuses the SAME-FORM comparison verbatim: once the
                    // certificate is reduced to an `rsa.PublicKey`, matching it
                    // against an `<RSAKeyValue>` is exactly the same problem the
                    // same-form path already solves.
                    .rsa => |pk| {
                        decided = true;
                        if (rsaKeyValueMatches(alloc, child, pk)) return .match;
                    },
                    .ec_p256 => {},
                }
            } else if (std.mem.eql(u8, child.local, "ECKeyValue")) {
                switch (ck) {
                    .ec_p256 => |point| {
                        decided = true;
                        if (ecKeyValueMatchesPoint(alloc, child, point)) return .match;
                    },
                    .rsa => {},
                }
            } else switch (anyKeyValueMatchesCertKey(alloc, child, ck)) {
                .match => return .match,
                .mismatch => decided = true,
                .incomparable => {},
            }
        },
        else => {},
    };
    return if (decided) .mismatch else .incomparable;
}

/// Match an `<ECKeyValue>` against a canonical uncompressed P-256 point. Unlike
/// the same-form `ecKeyValueMatches` — which byte-compares an opaque presented
/// blob because the caller supplied no curve context — both sides here are
/// known-good curve points, so they are compared as POINTS: the XML point is
/// put through `fromSec1` (rejecting off-curve and malformed encodings) and its
/// canonical uncompressed form compared. A compressed `<PublicKey>` naming the
/// certificate's key therefore matches, and no non-key byte string can.
fn ecKeyValueMatchesPoint(alloc: std.mem.Allocator, ekv: *const xml.Element, canonical: [65]u8) bool {
    const nc = childByLocal(ekv, "NamedCurve") orelse return false;
    const uri = nc.attr("", "URI") orelse return false;
    if (!std.mem.eql(u8, trim(uri), named_curve_p256)) return false;
    const pk_el = childByLocal(ekv, "PublicKey") orelse return false;
    const pk_txt = textAlloc(alloc, pk_el) catch return false;
    defer alloc.free(pk_txt);
    const point = decodeBase64(alloc, trim(pk_txt)) catch return false;
    defer alloc.free(point);
    const parsed = P256PublicKey.fromSec1(point) catch return false;
    return std.mem.eql(u8, &canonical, &parsed.toUncompressedSec1());
}

/// True iff any `<ds:X509Certificate>` anywhere under `el` decodes to DER that is
/// byte-identical to `presented`. Walks the whole subtree so a `<ds:KeyInfo>`
/// nested under `<SubjectConfirmationData>` (or a chain of certificates) is
/// covered. Never parses the DER (panic-safe on hostile input).
fn anyX509Matches(alloc: std.mem.Allocator, el: *const xml.Element, presented: []const u8) bool {
    for (el.children) |c| switch (c.content) {
        .element => |child| {
            if (isEl(child, xmldsig.ds_ns, "X509Certificate")) {
                if (x509CertMatches(alloc, child, presented)) return true;
            } else if (anyX509Matches(alloc, child, presented)) {
                return true;
            }
        },
        else => {},
    };
    return false;
}

fn x509CertMatches(alloc: std.mem.Allocator, cert_el: *const xml.Element, presented: []const u8) bool {
    const txt = textAlloc(alloc, cert_el) catch return false;
    defer alloc.free(txt);
    const der = decodeBase64(alloc, trim(txt)) catch return false;
    defer alloc.free(der);
    return std.mem.eql(u8, der, presented);
}

/// True iff any `<ds:X509Certificate>` is present anywhere under `el` (a cheap
/// structural probe used to distinguish a same-form mismatch from a cross-form
/// pairing — the match itself is `anyX509Matches`).
fn anyX509Present(el: *const xml.Element) bool {
    for (el.children) |c| switch (c.content) {
        .element => |child| {
            if (isEl(child, xmldsig.ds_ns, "X509Certificate")) return true;
            if (anyX509Present(child)) return true;
        },
        else => {},
    };
    return false;
}

/// True iff any `<RSAKeyValue>` or `<ECKeyValue>` is present anywhere under `el`
/// (local-name match, namespace-lenient: the EC form lives in the `dsig11`
/// namespace, the RSA form in `ds`). Structural probe only.
fn anyKeyValuePresent(el: *const xml.Element) bool {
    for (el.children) |c| switch (c.content) {
        .element => |child| {
            if (std.mem.eql(u8, child.local, "RSAKeyValue") or
                std.mem.eql(u8, child.local, "ECKeyValue")) return true;
            if (anyKeyValuePresent(child)) return true;
        },
        else => {},
    };
    return false;
}

/// True iff any bare `<ds:KeyValue>` public key anywhere under `el` matches the
/// caller-presented key. An `<RSAKeyValue>` matches a `.rsa` key; an
/// `<ECKeyValue>` matches an `.ec_sec1` key. Purely structural (base64 + integer
/// comparison); no signature op and no DER parsing. Namespace-lenient on the
/// KeyValue element local names.
fn anyKeyValueMatches(alloc: std.mem.Allocator, el: *const xml.Element, presented: PresentedKey) bool {
    for (el.children) |c| switch (c.content) {
        .element => |child| {
            if (std.mem.eql(u8, child.local, "RSAKeyValue")) {
                switch (presented) {
                    .rsa => |pk| if (rsaKeyValueMatches(alloc, child, pk)) return true,
                    else => {},
                }
            } else if (std.mem.eql(u8, child.local, "ECKeyValue")) {
                switch (presented) {
                    .ec_sec1 => |sec1| if (ecKeyValueMatches(alloc, child, sec1)) return true,
                    else => {},
                }
            } else if (anyKeyValueMatches(alloc, child, presented)) {
                return true;
            }
        },
        else => {},
    };
    return false;
}

/// Match an `<RSAKeyValue>` (base64 `<Modulus>` + `<Exponent>`, big-endian) to an
/// `rsa.PublicKey` by comparing the (leading-zero-stripped) modulus and exponent
/// integers. Never a signature op.
fn rsaKeyValueMatches(alloc: std.mem.Allocator, rkv: *const xml.Element, pk: rsa.PublicKey) bool {
    const mod_el = childByLocal(rkv, "Modulus") orelse return false;
    const exp_el = childByLocal(rkv, "Exponent") orelse return false;

    const mod_txt = textAlloc(alloc, mod_el) catch return false;
    defer alloc.free(mod_txt);
    const mod_bytes = decodeBase64(alloc, trim(mod_txt)) catch return false;
    defer alloc.free(mod_bytes);
    const exp_txt = textAlloc(alloc, exp_el) catch return false;
    defer alloc.free(exp_txt);
    const exp_bytes = decodeBase64(alloc, trim(exp_txt)) catch return false;
    defer alloc.free(exp_bytes);

    // Serialize the presented key's n and e big-endian.
    var n_buf: [rsa.max_modulus_len]u8 = undefined;
    const n_len = (pk.n.bits() + 7) / 8;
    if (n_len > n_buf.len) return false;
    pk.n.toBytes(n_buf[0..n_len], .big) catch return false;
    var e_buf: [rsa.max_modulus_len]u8 = undefined;
    pk.e.toBytes(&e_buf, .big) catch return false;

    return std.mem.eql(u8, std.mem.trimStart(u8, mod_bytes, &.{0}), std.mem.trimStart(u8, n_buf[0..n_len], &.{0})) and
        std.mem.eql(u8, std.mem.trimStart(u8, exp_bytes, &.{0}), std.mem.trimStart(u8, &e_buf, &.{0}));
}

/// Match an `<ECKeyValue>` (`<NamedCurve URI=…>` + base64 `<PublicKey>` point) to
/// a presented SEC1 point. Requires the NamedCurve to identify P-256 (the only
/// EC curve `xmldsig.VerifyKey` supports) and the point bytes to be identical.
/// Byte-exact (a differently-encoded — compressed vs uncompressed — point will
/// not match, the same trade as the certificate-DER path).
fn ecKeyValueMatches(alloc: std.mem.Allocator, ekv: *const xml.Element, presented_sec1: []const u8) bool {
    const nc = childByLocal(ekv, "NamedCurve") orelse return false;
    const uri = nc.attr("", "URI") orelse return false;
    if (!std.mem.eql(u8, trim(uri), named_curve_p256)) return false;
    const pk_el = childByLocal(ekv, "PublicKey") orelse return false;
    const pk_txt = textAlloc(alloc, pk_el) catch return false;
    defer alloc.free(pk_txt);
    const point = decodeBase64(alloc, trim(pk_txt)) catch return false;
    defer alloc.free(point);
    return std.mem.eql(u8, point, presented_sec1);
}

/// First direct child element with the given local name (any namespace).
fn childByLocal(parent: *const xml.Element, local: []const u8) ?*xml.Element {
    for (parent.children) |c| switch (c.content) {
        .element => |el| if (std.mem.eql(u8, el.local, local)) return el,
        else => {},
    };
    return null;
}

/// The eIDAS-aware Level-of-Assurance comparison. `required` meets when:
///   - both `required` and `presented` are eIDAS URIs and
///     rank(presented) >= rank(required) (low < substantial < high); or
///   - `required` is non-eIDAS and equals `presented` exactly.
/// An absent `presented`, or an eIDAS `required` against a non-eIDAS
/// `presented`, never meets.
fn loaMeets(required: []const u8, presented: ?[]const u8) bool {
    const p = presented orelse return false;
    if (eidasLoaRank(required)) |req_rank| {
        const p_rank = eidasLoaRank(p) orelse return false;
        return p_rank >= req_rank;
    }
    return std.mem.eql(u8, required, p);
}

fn eidasLoaRank(uri: []const u8) ?u8 {
    if (std.mem.eql(u8, uri, eidas_loa_low)) return 1;
    if (std.mem.eql(u8, uri, eidas_loa_substantial)) return 2;
    if (std.mem.eql(u8, uri, eidas_loa_high)) return 3;
    return null;
}

fn audienceContains(restriction: *const xml.Element, sp: []const u8, alloc: std.mem.Allocator) bool {
    for (restriction.children) |c| switch (c.content) {
        .element => |el| if (isEl(el, saml_ns, "Audience")) {
            const t = textAlloc(alloc, el) catch return false;
            defer alloc.free(t);
            if (std.mem.eql(u8, trim(t), sp)) return true;
        },
        else => {},
    };
    return false;
}

/// Extract every `<saml:Attribute>` from the (trusted) assertion's
/// `<AttributeStatement>` into the result arena `a`. A `<saml:EncryptedAttribute>`
/// is decrypted (opt-in, using the caller allocator `alloc` for scratch) to a
/// `<saml:Attribute>` and merged alongside the cleartext ones. Decryption runs on
/// the already-signature-verified assertion, so the ciphertext is authenticated
/// by enclosure.
fn extractAttributes(a: std.mem.Allocator, alloc: std.mem.Allocator, asrt: *const xml.Element, config: Config) ConsumeError![]const Attribute {
    var out: std.ArrayList(Attribute) = .empty;
    const stmt = childEl(asrt, saml_ns, "AttributeStatement") orelse return out.toOwnedSlice(a);
    for (stmt.children) |c| switch (c.content) {
        .element => |attr_el| {
            if (isEl(attr_el, saml_ns, "Attribute")) {
                try appendAttribute(a, &out, attr_el);
            } else if (isEl(attr_el, saml_ns, "EncryptedAttribute")) {
                if (config.sp_decrypt_key == null) return error.EncryptedAttributeUnsupported;
                var dec = try decryptWrappedElement(ConsumeError, alloc, attr_el, config.sp_decrypt_key, config.allow_weak_rsa15, config.decrypt_kek, error.AttributeDecryptionFailed);
                defer dec.deinit(alloc);
                if (!isEl(dec.doc.root, saml_ns, "Attribute")) return error.AttributeDecryptionFailed;
                try appendAttribute(a, &out, dec.doc.root);
            }
        },
        else => {},
    };
    return out.toOwnedSlice(a);
}

/// Append one `<saml:Attribute>` element to `out`, duping into arena `a`. A
/// nameless Attribute is skipped (no append), matching the cleartext behavior.
fn appendAttribute(a: std.mem.Allocator, out: *std.ArrayList(Attribute), attr_el: *const xml.Element) ConsumeError!void {
    const name = if (attr_el.attr("", "Name")) |n| try a.dupe(u8, n) else return;
    const friendly = try dupAttr(a, attr_el, "FriendlyName");
    var vals: std.ArrayList([]const u8) = .empty;
    for (attr_el.children) |vc| switch (vc.content) {
        .element => |ve| if (isEl(ve, saml_ns, "AttributeValue")) {
            try vals.append(a, try dupTrimmedText(a, ve));
        },
        else => {},
    };
    try out.append(a, .{
        .name = name,
        .friendly_name = friendly,
        .values = try vals.toOwnedSlice(a),
    });
}

// ── AuthnRequest generation (SP-initiated SSO) ───────────────────────────────

pub const AuthnRequestOptions = struct {
    /// A caller-generated unique request ID (no RNG in the module). Becomes the
    /// AuthnRequest `ID` and the value you set as `expected_in_response_to` when
    /// the Response comes back.
    id: []const u8,
    /// xsd:dateTime the caller formats (e.g. "2024-06-01T12:00:00Z"). Not
    /// generated here — the module never reads the clock.
    issue_instant: []const u8,
    /// This SP's entityID (becomes `<Issuer>`).
    issuer: []const u8,
    /// This SP's ACS URL (`AssertionConsumerServiceURL`).
    acs_url: []const u8,
    /// The IdP SSO endpoint (`Destination`); optional.
    destination: ?[]const u8 = null,
    /// `<NameIDPolicy Format>`; optional.
    name_id_format: ?[]const u8 = null,
    /// Emit `AllowCreate="true"` on the NameIDPolicy.
    allow_create: bool = true,

    /// `ForceAuthn="true"`: the IdP MUST authenticate the presenter directly
    /// rather than rely on a previous security context (SAMLCore §3.4.1).
    /// Omitted (schema default false) when false.
    force_authn: bool = false,
    /// `IsPassive="true"`: the IdP and user agent MUST NOT visibly take control
    /// of the user interface (SAMLCore §3.4.1); an IdP that cannot answer
    /// passively returns `NoPassive`. Omitted (schema default false) when false.
    is_passive: bool = false,
    /// `ProtocolBinding`: the binding the IdP is asked to deliver the
    /// `<Response>` with. An enum rather than a URI so the binding SAMLProf
    /// §4.1.2 forbids for the Response ("The HTTP Redirect binding MUST NOT be
    /// used") cannot be requested.
    protocol_binding: ResponseBinding = .http_post,
    /// `AttributeConsumingServiceIndex`: which `<md:AttributeConsumingService>`
    /// of this SP's metadata (see `SpMetadataOptions.attribute_consuming_services`)
    /// the IdP should satisfy. Null ⇒ omitted (the metadata's default applies).
    attribute_consuming_service_index: ?u16 = null,
    /// `<samlp:RequestedAuthnContext>`: the authentication context(s) the SP
    /// asks for. Null ⇒ omitted. An IdP may answer with a context other than the
    /// one requested — enforce the outcome on the way back with
    /// `Config.required_loa`, never by trusting the request.
    requested_authn_context: ?RequestedAuthnContext = null,
};

/// The bindings an SP may ask the IdP to deliver a Web-SSO `<Response>` with
/// (`AuthnRequest ProtocolBinding`, and `AssertionConsumerService Binding` in
/// SP metadata). HTTP-Redirect is deliberately absent — SAMLProf §4.1.2.
pub const ResponseBinding = enum {
    http_post,
    http_artifact,

    pub fn uri(self: ResponseBinding) []const u8 {
        return switch (self) {
            .http_post => binding_http_post,
            .http_artifact => binding_http_artifact,
        };
    }
};

/// SAML Bindings §3 binding identifiers.
pub const binding_http_post = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
pub const binding_http_redirect = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
pub const binding_http_artifact = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact";
pub const binding_soap = "urn:oasis:names:tc:SAML:2.0:bindings:SOAP";

/// `RequestedAuthnContext Comparison` (SAMLCore §3.3.2.2.1). `exact` is the
/// schema default; it is always written out explicitly.
pub const AuthnContextComparison = enum {
    exact,
    minimum,
    maximum,
    better,
};

/// `<samlp:RequestedAuthnContext>` by class reference (the form every IdP
/// supports; `AuthnContextDeclRef` is not offered).
pub const RequestedAuthnContext = struct {
    comparison: AuthnContextComparison = .exact,
    /// One `<saml:AuthnContextClassRef>` per entry, in preference order. The
    /// schema requires at least one: an empty list omits the whole element
    /// (nothing was requested) rather than emitting an invalid one.
    class_refs: []const []const u8,
};

/// Build a `<samlp:AuthnRequest>` document (the caller applies the binding —
/// deflate+base64+URL-encode for Redirect, or base64 for POST). Owned by caller.
/// Element order follows SAMLCore §3.4.1's schema: `Issuer`, `NameIDPolicy`,
/// `RequestedAuthnContext`.
pub fn buildAuthnRequest(alloc: std.mem.Allocator, opts: AuthnRequestOptions) std.mem.Allocator.Error![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(alloc);
    try appendAuthnRequestOpen(alloc, &buf, opts);
    try appendAuthnRequestIssuer(alloc, &buf, opts);
    try appendAuthnRequestRest(alloc, &buf, opts);
    try buf.appendSlice(alloc, "</samlp:AuthnRequest>");
    return buf.toOwnedSlice(alloc);
}

/// `buildAuthnRequest` with an enveloped `<ds:Signature>` (RSA-SHA256,
/// exclusive C14N) right after `<Issuer>`, referencing `opts.id` — what an IdP
/// with `AuthnRequestsSigned="true"` expects over the HTTP-POST binding. For
/// the Redirect binding build the unsigned request and sign the query string
/// with `buildSignedRedirectQuery` instead. `opts.id` must be an NCName (the
/// signature's `URI="#id"`), as for the other signed messages.
// secret-api-ok: SigningKey holds BORROWED pointers (plus the caller's public-grade signature noise); the private operation runs in rsa.signPkcs1v15 / p256 KeyPair.sign under their own burns, the rest is XML assembly
pub fn buildSignedAuthnRequest(alloc: std.mem.Allocator, opts: AuthnRequestOptions, key: SigningKey) ProtocolMessageBuildError![]u8 {
    var open: std.ArrayList(u8) = .empty;
    errdefer open.deinit(alloc);
    try appendAuthnRequestOpen(alloc, &open, opts);
    var issuer_buf: std.ArrayList(u8) = .empty;
    errdefer issuer_buf.deinit(alloc);
    try appendAuthnRequestIssuer(alloc, &issuer_buf, opts);
    var rest: std.ArrayList(u8) = .empty;
    errdefer rest.deinit(alloc);
    try appendAuthnRequestRest(alloc, &rest, opts);

    const root_open = try open.toOwnedSlice(alloc);
    defer alloc.free(root_open);
    const issuer_xml = try issuer_buf.toOwnedSlice(alloc);
    defer alloc.free(issuer_xml);
    const rest_xml = try rest.toOwnedSlice(alloc);
    defer alloc.free(rest_xml);
    return signProtocolMessage(alloc, root_open, issuer_xml, rest_xml, "</samlp:AuthnRequest>", opts.id, key);
}

fn appendAuthnRequestOpen(alloc: std.mem.Allocator, w: *std.ArrayList(u8), opts: AuthnRequestOptions) std.mem.Allocator.Error!void {
    try w.appendSlice(alloc, "<samlp:AuthnRequest xmlns:samlp=\"");
    try w.appendSlice(alloc, samlp_ns);
    try w.appendSlice(alloc, "\" xmlns:saml=\"");
    try w.appendSlice(alloc, saml_ns);
    try w.appendSlice(alloc, "\" ID=\"");
    try appendAttrEscaped(alloc, w, opts.id);
    try w.appendSlice(alloc, "\" Version=\"2.0\" IssueInstant=\"");
    try appendAttrEscaped(alloc, w, opts.issue_instant);
    try w.appendSlice(alloc, "\"");
    if (opts.destination) |d| {
        try w.appendSlice(alloc, " Destination=\"");
        try appendAttrEscaped(alloc, w, d);
        try w.appendSlice(alloc, "\"");
    }
    if (opts.force_authn) try w.appendSlice(alloc, " ForceAuthn=\"true\"");
    if (opts.is_passive) try w.appendSlice(alloc, " IsPassive=\"true\"");
    try w.appendSlice(alloc, " AssertionConsumerServiceURL=\"");
    try appendAttrEscaped(alloc, w, opts.acs_url);
    try w.appendSlice(alloc, "\" ProtocolBinding=\"");
    try w.appendSlice(alloc, opts.protocol_binding.uri());
    try w.appendSlice(alloc, "\"");
    if (opts.attribute_consuming_service_index) |idx| {
        var nbuf: [8]u8 = undefined; // u16: at most 5 digits
        const n = nbuf[0..std.fmt.printInt(&nbuf, idx, 10, .lower, .{})];
        try w.appendSlice(alloc, " AttributeConsumingServiceIndex=\"");
        try w.appendSlice(alloc, n);
        try w.appendSlice(alloc, "\"");
    }
    try w.appendSlice(alloc, ">");
}

fn appendAuthnRequestIssuer(alloc: std.mem.Allocator, w: *std.ArrayList(u8), opts: AuthnRequestOptions) std.mem.Allocator.Error!void {
    try w.appendSlice(alloc, "<saml:Issuer>");
    try appendTextEscaped(alloc, w, opts.issuer);
    try w.appendSlice(alloc, "</saml:Issuer>");
}

fn appendAuthnRequestRest(alloc: std.mem.Allocator, w: *std.ArrayList(u8), opts: AuthnRequestOptions) std.mem.Allocator.Error!void {
    if (opts.name_id_format) |f| {
        try w.appendSlice(alloc, "<samlp:NameIDPolicy Format=\"");
        try appendAttrEscaped(alloc, w, f);
        try w.appendSlice(alloc, if (opts.allow_create) "\" AllowCreate=\"true\"/>" else "\"/>");
    } else if (opts.allow_create) {
        try w.appendSlice(alloc, "<samlp:NameIDPolicy AllowCreate=\"true\"/>");
    }
    if (opts.requested_authn_context) |rac| {
        if (rac.class_refs.len > 0) try appendRequestedAuthnContext(alloc, w, rac);
    }
}

fn appendRequestedAuthnContext(alloc: std.mem.Allocator, w: *std.ArrayList(u8), rac: RequestedAuthnContext) std.mem.Allocator.Error!void {
    try w.appendSlice(alloc, "<samlp:RequestedAuthnContext Comparison=\"");
    try w.appendSlice(alloc, @tagName(rac.comparison));
    try w.appendSlice(alloc, "\">");
    for (rac.class_refs) |cr| {
        try w.appendSlice(alloc, "<saml:AuthnContextClassRef>");
        try appendTextEscaped(alloc, w, cr);
        try w.appendSlice(alloc, "</saml:AuthnContextClassRef>");
    }
    try w.appendSlice(alloc, "</samlp:RequestedAuthnContext>");
}

// ── IdP metadata parsing ─────────────────────────────────────────────────────

pub const SsoEndpoint = struct {
    binding: []const u8,
    location: []const u8,
};

/// Parsed `<md:IDPSSODescriptor>` essentials. All slices owned by `arena`.
pub const IdpMetadata = struct {
    arena: std.heap.ArenaAllocator,
    entity_id: []const u8,
    /// `<md:SingleSignOnService>` endpoints.
    sso_endpoints: []const SsoEndpoint,
    /// Raw DER of each `<md:KeyDescriptor use="signing">` certificate (base64
    /// -decoded). **UNTRUSTED bytes** — the caller parses/pins them (we never
    /// feed adversarial DER to std.crypto.Certificate). A descriptor with no
    /// `use` is treated as usable for signing (SAML default = both).
    signing_certs_der: []const []const u8,
    /// `mdui:UIInfo` display data from `<md:IDPSSODescriptor><md:Extensions>`
    /// (empty when the descriptor carries none). **UNTRUSTED text** — it is
    /// what a login page would show, never an input to any trust decision.
    ui_info: UiInfo = .{},
    /// `mdattr:EntityAttributes` from `<md:EntityDescriptor><md:Extensions>` (the entity-category / assurance
    /// labels federations attach, SAML Metadata Extensions for Entity Attributes). **UNTRUSTED** unless the
    /// metadata itself was verified; never an input to any trust decision here.
    entity_attributes: []const EntityAttribute = &.{},
    /// `Algorithm` URI of every `<md:EncryptionMethod>` listed in the IdP's `<md:KeyDescriptor use="encryption">`
    /// (or use-less) descriptors, in document order, deduplicated. What the entity says it can decrypt; the
    /// caller picks from it, this module applies no preference. **UNTRUSTED text.**
    encryption_methods: []const []const u8 = &.{},

    pub fn deinit(self: *IdpMetadata) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// `urn:oasis:names:tc:SAML:metadata:ui` (SAML V2.0 Metadata Extensions for
/// Login and Discovery User Interface, `mdui`).
pub const mdui_ns = "urn:oasis:names:tc:SAML:metadata:ui";

/// At most this many entries are kept per `UiInfo` list (`DisplayName`,
/// `Description`, `Logo`); further ones are ignored.
pub const max_ui_entries = 64;

/// A language-tagged string from `mdui:UIInfo`. `lang` is the `xml:lang` value,
/// `""` when the element has none (mdui requires it; a document that omits it
/// is still read).
pub const UiString = struct {
    lang: []const u8,
    value: []const u8,
};

/// `<mdui:Logo height width xml:lang>URL</mdui:Logo>`. An element whose
/// `width`/`height` is not a non-negative decimal integer is skipped.
pub const UiLogo = struct {
    lang: []const u8,
    width: u32,
    height: u32,
    /// The element text (an https URL or a `data:` URI), whitespace-trimmed.
    /// Never fetched or interpreted here.
    url: []const u8,
};

/// The `mdui:DisplayName` / `mdui:Description` / `mdui:Logo` children of an
/// IdP's `mdui:UIInfo` (`InformationURL`, `PrivacyStatementURL`, `Keywords`
/// are not read).
pub const UiInfo = struct {
    display_names: []const UiString = &.{},
    descriptions: []const UiString = &.{},
    logos: []const UiLogo = &.{},
};

/// `urn:oasis:names:tc:SAML:metadata:attribute` (`mdattr`).
pub const mdattr_ns = "urn:oasis:names:tc:SAML:metadata:attribute";

/// At most this many `EntityAttribute`s, values per attribute and `EncryptionMethod`s are kept.
pub const max_metadata_attributes = 64;

/// One `<saml:Attribute>` of `<mdattr:EntityAttributes>`: its `Name`, `NameFormat` (`""` when absent) and
/// the text of each `<saml:AttributeValue>` child.
pub const EntityAttribute = struct {
    name: []const u8,
    name_format: []const u8,
    values: []const []const u8,
};

pub const MetadataError = error{
    MalformedMetadata,
    NoIdpDescriptor,
} || std.mem.Allocator.Error;

/// Parse a SAML metadata document (`<md:EntityDescriptor>`), extracting the IdP
/// SSO endpoints and signing certificates so the caller can build a `Config`.
/// Certificates are returned as raw DER only — never parsed here.
pub fn parseIdpMetadata(alloc: std.mem.Allocator, metadata_xml: []const u8) MetadataError!IdpMetadata {
    var doc = xml.parse(alloc, metadata_xml, untrustedMetadataXmlOptions()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedMetadata,
    };
    defer doc.deinit();

    if (!isEl(doc.root, md_ns, "EntityDescriptor")) return error.MalformedMetadata;
    return idpFromEntityDescriptor(alloc, doc.root);
}

/// Bounds for `parseIdpMetadataFor`.
pub const AggregateOptions = struct {
    /// Element cap of the XML parse. The default of `xml`'s own limit (2^20)
    /// fits a federation aggregate of ~10k entities; the 8192 used for a single
    /// descriptor would refuse one.
    max_elements: usize = 1 << 20,
    /// Deepest `<md:EntitiesDescriptor>` nesting accepted (the root counts as 1).
    max_nesting: u8 = 8,
    /// Most `<md:EntityDescriptor>`s looked at before giving up.
    max_entities: u32 = 100_000,
};

pub const AggregateError = MetadataError || error{
    /// No `<md:EntityDescriptor>` with that `entityID` in the document.
    EntityNotFound,
    /// Two or more descriptors carry that `entityID` (the aggregate does not
    /// say which to trust, so none is chosen).
    AmbiguousEntity,
};

/// `parseIdpMetadata` for a document that may be an `<md:EntitiesDescriptor>`
/// aggregate (a federation's metadata file): selects the one
/// `<md:EntityDescriptor entityID="entity_id">` — anywhere in the aggregate,
/// through nested `EntitiesDescriptor`s — and returns it exactly as
/// `parseIdpMetadata` would for that descriptor alone. A plain
/// `EntityDescriptor` root is accepted too, if its `entityID` is `entity_id`.
///
/// Bounded by `opts` (nesting, descriptor count, parse elements): exceeding
/// one is `MalformedMetadata`. `EntityNotFound` / `AmbiguousEntity` as above; a
/// selected entity without an `IDPSSODescriptor` is `NoIdpDescriptor`.
///
/// **This does not verify any signature.** Neither does `parseIdpMetadata`: the
/// module has no metadata-signature path, so a `<ds:Signature>` on the
/// aggregate (or `validUntil`) is ignored. Fetch the aggregate over a channel
/// you trust or verify it (with `xmldsig`) before calling this.
pub fn parseIdpMetadataFor(
    alloc: std.mem.Allocator,
    metadata_xml: []const u8,
    entity_id: []const u8,
    opts: AggregateOptions,
) AggregateError!IdpMetadata {
    var doc = xml.parse(alloc, metadata_xml, untrustedAggregateXmlOptions(opts.max_elements)) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedMetadata,
    };
    defer doc.deinit();

    var found: ?*const xml.Element = null;
    var seen: u32 = 0;
    if (isEl(doc.root, md_ns, "EntityDescriptor")) {
        try matchEntity(doc.root, entity_id, &found, &seen, opts);
    } else if (isEl(doc.root, md_ns, "EntitiesDescriptor")) {
        try scanAggregate(doc.root, 1, entity_id, &found, &seen, opts);
    } else return error.MalformedMetadata;

    return idpFromEntityDescriptor(alloc, found orelse return error.EntityNotFound);
}

fn matchEntity(
    ed: *const xml.Element,
    entity_id: []const u8,
    found: *?*const xml.Element,
    seen: *u32,
    opts: AggregateOptions,
) AggregateError!void {
    seen.* += 1;
    if (seen.* > opts.max_entities) return error.MalformedMetadata;
    const id = ed.attr("", "entityID") orelse return;
    if (!std.mem.eql(u8, id, entity_id)) return;
    if (found.* != null) return error.AmbiguousEntity;
    found.* = ed;
}

fn scanAggregate(
    group: *const xml.Element,
    depth: u32,
    entity_id: []const u8,
    found: *?*const xml.Element,
    seen: *u32,
    opts: AggregateOptions,
) AggregateError!void {
    if (depth > opts.max_nesting) return error.MalformedMetadata;
    for (group.children) |c| switch (c.content) {
        .element => |el| {
            if (isEl(el, md_ns, "EntityDescriptor")) {
                try matchEntity(el, entity_id, found, seen, opts);
            } else if (isEl(el, md_ns, "EntitiesDescriptor")) {
                try scanAggregate(el, depth + 1, entity_id, found, seen, opts);
            }
        },
        else => {},
    };
}

/// Read an `<md:EntityDescriptor>` element into an `IdpMetadata`.
fn idpFromEntityDescriptor(alloc: std.mem.Allocator, ed: *const xml.Element) MetadataError!IdpMetadata {
    const entity_id_src = ed.attr("", "entityID") orelse return error.MalformedMetadata;
    const idp = childEl(ed, md_ns, "IDPSSODescriptor") orelse return error.NoIdpDescriptor;

    var arena = std.heap.ArenaAllocator.init(alloc);
    errdefer arena.deinit();
    const a = arena.allocator();

    const entity_id = try a.dupe(u8, entity_id_src);

    var endpoints: std.ArrayList(SsoEndpoint) = .empty;
    var certs: std.ArrayList([]const u8) = .empty;
    var ui: UiAcc = .{};
    var enc_methods: std.ArrayList([]const u8) = .empty;
    for (idp.children) |c| switch (c.content) {
        .element => |el| {
            if (isEl(el, md_ns, "SingleSignOnService")) {
                const binding = el.attr("", "Binding") orelse continue;
                const location = el.attr("", "Location") orelse continue;
                try endpoints.append(a, .{
                    .binding = try a.dupe(u8, binding),
                    .location = try a.dupe(u8, location),
                });
            } else if (isEl(el, md_ns, "KeyDescriptor")) {
                if (el.attr("", "use")) |use| {
                    if (std.mem.eql(u8, use, "encryption")) {
                        try collectEncryptionMethods(a, el, &enc_methods);
                        continue;
                    }
                    if (!std.mem.eql(u8, use, "signing")) continue;
                } else try collectEncryptionMethods(a, el, &enc_methods);
                if (findX509(el)) |cert_el| {
                    const text = textAlloc(a, cert_el) catch continue;
                    const der = decodeBase64(a, text) catch continue;
                    try certs.append(a, der);
                }
            } else if (isEl(el, md_ns, "Extensions")) {
                try collectUiInfo(a, el, &ui);
            }
        },
        else => {},
    };

    var attrs: std.ArrayList(EntityAttribute) = .empty;
    if (childEl(ed, md_ns, "Extensions")) |ext| try collectEntityAttributes(a, ext, &attrs);

    return .{
        .arena = arena,
        .entity_id = entity_id,
        .entity_attributes = try attrs.toOwnedSlice(a),
        .encryption_methods = try enc_methods.toOwnedSlice(a),
        .sso_endpoints = try endpoints.toOwnedSlice(a),
        .signing_certs_der = try certs.toOwnedSlice(a),
        .ui_info = .{
            .display_names = try ui.names.toOwnedSlice(a),
            .descriptions = try ui.descs.toOwnedSlice(a),
            .logos = try ui.logos.toOwnedSlice(a),
        },
    };
}

/// Append the `Algorithm` of each `<md:EncryptionMethod>` child of a `KeyDescriptor`, skipping duplicates.
fn collectEncryptionMethods(a: std.mem.Allocator, key_descriptor: *const xml.Element, out: *std.ArrayList([]const u8)) std.mem.Allocator.Error!void {
    for (key_descriptor.children) |c| switch (c.content) {
        .element => |em| {
            if (!isEl(em, md_ns, "EncryptionMethod")) continue;
            const algo = em.attr("", "Algorithm") orelse continue;
            if (out.items.len >= max_metadata_attributes) return;
            var seen = false;
            for (out.items) |have| seen = seen or std.mem.eql(u8, have, algo);
            if (!seen) try out.append(a, try a.dupe(u8, algo));
        },
        else => {},
    };
}

/// Read every `<saml:Attribute>` of each `<mdattr:EntityAttributes>` under an `<md:Extensions>` element.
fn collectEntityAttributes(a: std.mem.Allocator, extensions: *const xml.Element, out: *std.ArrayList(EntityAttribute)) std.mem.Allocator.Error!void {
    for (extensions.children) |c| switch (c.content) {
        .element => |ea| {
            if (!isEl(ea, mdattr_ns, "EntityAttributes")) continue;
            for (ea.children) |cc| switch (cc.content) {
                .element => |attr| {
                    if (!isEl(attr, saml_ns, "Attribute")) continue;
                    if (out.items.len >= max_metadata_attributes) return;
                    const name = attr.attr("", "Name") orelse continue;
                    var values: std.ArrayList([]const u8) = .empty;
                    for (attr.children) |vc| switch (vc.content) {
                        .element => |v| {
                            if (!isEl(v, saml_ns, "AttributeValue")) continue;
                            if (values.items.len >= max_metadata_attributes) break;
                            try values.append(a, try uiText(a, v));
                        },
                        else => {},
                    };
                    try out.append(a, .{
                        .name = try a.dupe(u8, name),
                        .name_format = try a.dupe(u8, attr.attr("", "NameFormat") orelse ""),
                        .values = try values.toOwnedSlice(a),
                    });
                },
                else => {},
            };
        },
        else => {},
    };
}

const UiAcc = struct {
    names: std.ArrayList(UiString) = .empty,
    descs: std.ArrayList(UiString) = .empty,
    logos: std.ArrayList(UiLogo) = .empty,
};

fn uiText(a: std.mem.Allocator, el: *const xml.Element) std.mem.Allocator.Error![]const u8 {
    const t = try textAlloc(a, el);
    return std.mem.trim(u8, t, " \t\r\n");
}

fn uiLang(a: std.mem.Allocator, el: *const xml.Element) std.mem.Allocator.Error![]const u8 {
    return a.dupe(u8, el.attr(xml.xml_ns, "lang") orelse "");
}

/// Read every `mdui:UIInfo` under an `<md:Extensions>` element.
fn collectUiInfo(a: std.mem.Allocator, extensions: *const xml.Element, acc: *UiAcc) std.mem.Allocator.Error!void {
    for (extensions.children) |c| switch (c.content) {
        .element => |info| {
            if (!isEl(info, mdui_ns, "UIInfo")) continue;
            for (info.children) |cc| switch (cc.content) {
                .element => |el| {
                    if (!std.mem.eql(u8, el.uri, mdui_ns)) continue;
                    if (std.mem.eql(u8, el.local, "DisplayName")) {
                        if (acc.names.items.len < max_ui_entries)
                            try acc.names.append(a, .{ .lang = try uiLang(a, el), .value = try uiText(a, el) });
                    } else if (std.mem.eql(u8, el.local, "Description")) {
                        if (acc.descs.items.len < max_ui_entries)
                            try acc.descs.append(a, .{ .lang = try uiLang(a, el), .value = try uiText(a, el) });
                    } else if (std.mem.eql(u8, el.local, "Logo")) {
                        if (acc.logos.items.len >= max_ui_entries) continue;
                        const w = std.fmt.parseInt(u32, el.attr("", "width") orelse continue, 10) catch continue;
                        const h = std.fmt.parseInt(u32, el.attr("", "height") orelse continue, 10) catch continue;
                        try acc.logos.append(a, .{ .lang = try uiLang(a, el), .width = w, .height = h, .url = try uiText(a, el) });
                    }
                },
                else => {},
            };
        },
        else => {},
    };
}

fn findX509(el: *const xml.Element) ?*xml.Element {
    for (el.children) |c| switch (c.content) {
        .element => |child| {
            if (isEl(child, xmldsig.ds_ns, "X509Certificate")) return child;
            if (findX509(child)) |f| return f;
        },
        else => {},
    };
    return null;
}

// ── SP-side signing (Single Logout, Artifact resolution) ────────────────────
//
// Every capability above this point is PURE VERIFICATION: the SP checks an
// IdP's signature, never produces one — mirroring `xmldsig`'s own stated scope
// ("we are the relying party... never producing one"). Single Logout and the
// Artifact binding both require the SP to sign its OWN outgoing message (a
// `LogoutRequest` sent to the IdP, or the `ArtifactResolve` back-channel call),
// so this module now also contains a small, deliberately narrow signing
// primitive for that.
//
// RSA-SHA256 or ECDSA-P256-SHA256, exclusive C14N. XML-DSig ECDSA needs a per-signature nonce
// and this module draws no randomness (no RNG, no clock), so `EcdsaP256Signer` takes the noise
// from the caller (null: deterministic). Verifying the IdP's OWN signatures is a separate path and
// accepts RSA-SHA256/384/512 and ECDSA-P256 via `xmldsig.verify`.
///
/// The key is held by pointer: an `rsa.SecretKey` is 11.8 KiB of `p`, `q`,
/// `d` and the CRT values, and as a by-value field every options struct that
/// carries a `SigningKey` copied all of it into the caller's frame and every
/// frame it was passed through, where nothing wiped it. The key must outlive the call it is passed to.
pub const SigningKey = union(enum) {
    /// The SP's own RSA private key, used to sign an outgoing protocol message (RSA-SHA256).
    rsa: *const rsa.SecretKey,
    /// The SP's own ECDSA P-256 key pair (ECDSA-SHA256, `<ds:SignatureValue>` / `Signature` as raw `r || s`).
    ecdsa_p256: EcdsaP256Signer,
};

/// An ECDSA P-256 signing key plus the caller-supplied signature noise. This module draws no randomness
/// itself: `noise` null gives a deterministic signature (std's construction, fixed per key and message); 32
/// fresh random bytes per signature from the caller's CSPRNG add the usual hedge against fault attacks.
pub const EcdsaP256Signer = struct {
    key_pair: *const p256.EcdsaP256Sha256.KeyPair,
    noise: ?[32]u8 = null,
};

/// Every typed failure `signProtocolMessage` (and everything built on it) can
/// raise, beyond allocation failure.
pub const ProtocolMessageBuildError = error{
    /// Internal invariant failure: the XML assembled from already-ESCAPED
    /// caller strings (via `appendAttrEscaped`/`appendTextEscaped`) failed to
    /// parse, or the `<ds:Signature>`/`<ds:SignedInfo>` just inserted could not
    /// be found back. This should never happen — every builder in this module
    /// escapes all caller-supplied text/attribute content before it reaches
    /// here — but it is a typed error rather than `unreachable`/a panic, to
    /// keep this module's zero-panic guarantee airtight even for its own
    /// output.
    SigningAssemblyFailed,
    /// The configured `SigningKey` was rejected by the underlying
    /// `rsa.signPkcs1v15` primitive: the modulus is too small to hold a
    /// SHA-256 PKCS1v15 padding, or a computation-integrity fault was detected
    /// during the RSA operation itself. Never returned for a caller-INPUT
    /// reason — only a misconfigured or too-small signing key.
    SigningFailed,
} || std.mem.Allocator.Error;

/// Sign `input` with `key`: RSASSA-PKCS1-v1_5 / SHA-256 (the modulus-length signature) or ECDSA P-256 / SHA-256
/// (raw `r || s`, 64 bytes), the two encodings XML-DSig and the SAML Redirect binding carry.
fn signBytes(key: SigningKey, input: []const u8, buf: *[rsa.max_modulus_len]u8) error{SigningFailed}![]const u8 {
    switch (key) {
        .rsa => |sk| return rsa.signPkcs1v15(sk, Sha256, input, buf) catch |e| switch (e) {
            error.EncodedMessageTooShort, error.BufferTooSmall, error.FaultDetected, error.EntropyFailure => return error.SigningFailed,
        },
        .ecdsa_p256 => |s| {
            const sig = s.key_pair.sign(input, s.noise) catch return error.SigningFailed;
            const raw = sig.toBytes();
            @memcpy(buf[0..raw.len], &raw);
            return buf[0..raw.len];
        },
    }
}

/// Assemble and RSA-SHA256 or ECDSA-SHA256 / exclusive-C14N-sign one protocol message.
/// `root_open` is the already-complete opening tag (carrying `ID="id"` and
/// namespace declarations), `issuer_xml` the serialized `<saml:Issuer>` (or ""
/// if the message carries none), `rest_xml` everything else, `root_close` the
/// matching closing tag. The `<ds:Signature>` is spliced in immediately after
/// `<saml:Issuer>` — the position `RequestAbstractType`/`StatusResponseType`
/// require it in.
///
/// Two-pass, identical recipe to `test_sign.zig`'s minted-fixture signer (this
/// copy is PRODUCTION code the SP runs on its own outgoing messages, not a
/// test fixture): (1) assemble with a placeholder `<ds:DigestValue>`,
/// canonicalize the whole element minus the (still-placeholder) `Signature`
/// (enveloped transform + exclusive C14N), hash, splice the real digest in;
/// (2) canonicalize the now-real `<ds:SignedInfo>` and RSA-sign it, splice the
/// `<ds:SignatureValue>` in.
fn signProtocolMessage(
    alloc: std.mem.Allocator,
    root_open: []const u8,
    issuer_xml: []const u8,
    rest_xml: []const u8,
    root_close: []const u8,
    id: []const u8,
    key: SigningKey,
) ProtocolMessageBuildError![]u8 {
    const sig_alg = switch (key) {
        .rsa => sig_alg_rsa_sha256,
        .ecdsa_p256 => xmldsig.sig_ecdsa_sha256,
    };

    const assembled = try alloc.print("{s}{s}<ds:Signature xmlns:ds=\"{s}\"><ds:SignedInfo>" ++
        "<ds:CanonicalizationMethod Algorithm=\"{s}\"/>" ++
        "<ds:SignatureMethod Algorithm=\"{s}\"/>" ++
        "<ds:Reference URI=\"#{s}\"><ds:Transforms>" ++
        "<ds:Transform Algorithm=\"{s}\"/>" ++
        "<ds:Transform Algorithm=\"{s}\"/>" ++
        "</ds:Transforms><ds:DigestMethod Algorithm=\"{s}\"/>" ++
        "<ds:DigestValue>{s}</ds:DigestValue></ds:Reference>" ++
        "</ds:SignedInfo><ds:SignatureValue></ds:SignatureValue></ds:Signature>{s}{s}", .{
        root_open, issuer_xml, xmldsig.ds_ns,
        xmldsig.exc_c14n_ns, // CanonicalizationMethod
        sig_alg, // SignatureMethod
        id, // Reference URI
        alg_enveloped_sig, // Transform 1 (enveloped)
        xmldsig.exc_c14n_ns, // Transform 2 (exclusive C14N)
        dig_alg_sha256, // DigestMethod
        digest_placeholder_slo, // DigestValue placeholder
        rest_xml,
        root_close,
    });
    defer alloc.free(assembled);

    // Pass 1: reference digest over the element with the Signature omitted.
    var doc1 = xml.parse(alloc, assembled, .{ .id_attr_names = &.{"ID"} }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.SigningAssemblyFailed,
    };
    defer doc1.deinit();
    const sig1 = childEl(doc1.root, xmldsig.ds_ns, "Signature") orelse return error.SigningAssemblyFailed;
    // `c14n` gained a `MaxDepthExceeded` (its `writeElement` recurses on the
    // machine stack; the only bound used to be the parser's `max_depth`, which
    // is a supported knob). Nothing this module signs is anywhere near it, so
    // it folds into the same "we could not assemble this" outcome as the other
    // structural failures above.
    const ref_canon = xmldsig.c14n.canonicalize(alloc, doc1.root, .{ .mode = .exclusive, .omit = sig1 }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MaxDepthExceeded, error.OutputTooLarge => return error.SigningAssemblyFailed,
    };
    defer alloc.free(ref_canon);
    var dgst: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(ref_canon, &dgst, .{});
    const digest_b64 = try base64EncodeAlloc(alloc, &dgst);
    defer alloc.free(digest_b64);

    const with_digest = try std.mem.replaceOwned(u8, alloc, assembled, digest_placeholder_slo, digest_b64);
    defer alloc.free(with_digest);

    // Pass 2: canonicalize SignedInfo in its real tree context and RSA-sign it.
    var doc2 = xml.parse(alloc, with_digest, .{ .id_attr_names = &.{"ID"} }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.SigningAssemblyFailed,
    };
    defer doc2.deinit();
    const sig2 = childEl(doc2.root, xmldsig.ds_ns, "Signature") orelse return error.SigningAssemblyFailed;
    const si2 = childEl(sig2, xmldsig.ds_ns, "SignedInfo") orelse return error.SigningAssemblyFailed;
    const si_canon = xmldsig.c14n.canonicalize(alloc, si2, .{ .mode = .exclusive }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MaxDepthExceeded, error.OutputTooLarge => return error.SigningAssemblyFailed,
    };
    defer alloc.free(si_canon);

    var sig_buf: [rsa.max_modulus_len]u8 = undefined;
    const sig = try signBytes(key, si_canon, &sig_buf);
    const sig_b64 = try base64EncodeAlloc(alloc, sig);
    defer alloc.free(sig_b64);

    const empty_sv = "<ds:SignatureValue></ds:SignatureValue>";
    const filled_sv = try alloc.print("<ds:SignatureValue>{s}</ds:SignatureValue>", .{sig_b64});
    defer alloc.free(filled_sv);
    return std.mem.replaceOwned(u8, alloc, with_digest, empty_sv, filled_sv);
}

// ── SP metadata generation ───────────────────────────────────────────────────
//
// The document an IdP registers this SP from (SAML Metadata §2.3.2 /
// §2.4.4): `<md:EntityDescriptor>` with one `<md:SPSSODescriptor>`. Built from
// caller-supplied values only — no clock (`valid_until`/`cache_duration` are
// strings the caller formats), no RNG (`id` is caller-chosen), and no DER is
// parsed (certificates are base64-encoded as given). Element order follows the
// metadata schema: within the descriptor `KeyDescriptor*`, `SingleLogoutService*`,
// `NameIDFormat*`, `AssertionConsumerService+`, `AttributeConsumingService*`;
// after it, `Organization?`, `ContactPerson*`.
//
// Anchor: the outputs pinned in `test_metadata.zig` validate against the OASIS
// `saml-schema-metadata-2.0.xsd`, and the signed one verifies under xmlsec1,
// both via `tools/saml_oracle.py` (python3-saml 1.16.0's bundled schemas and its
// xmlsec binding). See SPEC.md "SP metadata".

/// `<md:AssertionConsumerService>` — an `IndexedEndpointType`.
pub const AcsEndpoint = struct {
    binding: ResponseBinding = .http_post,
    location: []const u8,
    /// `index` (xs:unsignedShort); unique among this SP's ACS endpoints.
    index: u16,
    /// `isDefault="true"` on at most one endpoint. Null ⇒ attribute omitted.
    is_default: ?bool = null,
};

/// `<md:SingleLogoutService>` — an `EndpointType`. `binding` is a URI
/// (`binding_http_redirect`, `binding_http_post`, `binding_soap`, …).
pub const SloEndpoint = struct {
    binding: []const u8,
    location: []const u8,
    /// `ResponseLocation`, when responses go to a different URL. Null ⇒ omitted.
    response_location: ?[]const u8 = null,
};

/// A string with its `xml:lang`.
pub const LocalizedString = struct {
    value: []const u8,
    lang: []const u8 = "en",
};

/// `<md:RequestedAttribute>`.
pub const RequestedAttribute = struct {
    name: []const u8,
    name_format: ?[]const u8 = null,
    friendly_name: ?[]const u8 = null,
    /// `isRequired="true"`; omitted (schema default false) when false.
    is_required: bool = false,
};

/// `<md:AttributeConsumingService>`, selected by an AuthnRequest's
/// `attribute_consuming_service_index`.
pub const AttributeConsumingService = struct {
    index: u16,
    is_default: ?bool = null,
    /// At least one (`ServiceName+`).
    service_names: []const LocalizedString,
    service_descriptions: []const LocalizedString = &.{},
    /// At least one (`RequestedAttribute+`).
    requested_attributes: []const RequestedAttribute,
};

/// `<md:Organization>`; every list needs at least one entry (schema `+`).
pub const Organization = struct {
    names: []const LocalizedString,
    display_names: []const LocalizedString,
    urls: []const LocalizedString,
};

/// `<md:ContactPerson contactType>`.
pub const ContactType = enum { technical, support, administrative, billing, other };

pub const ContactPerson = struct {
    contact_type: ContactType,
    company: ?[]const u8 = null,
    given_name: ?[]const u8 = null,
    sur_name: ?[]const u8 = null,
    /// `EmailAddress` is xs:anyURI — write `mailto:ops@example.org`.
    email_addresses: []const []const u8 = &.{},
    telephone_numbers: []const []const u8 = &.{},
};

pub const SpMetadataOptions = struct {
    /// `entityID` — this SP's entity identifier (`Config.sp_entity_id`). 1 to
    /// 1024 characters (SAMLCore §8.3.6).
    entity_id: []const u8,
    /// At least one.
    assertion_consumer_services: []const AcsEndpoint,
    /// This SP's Single-Logout endpoints (see `consumeLogoutRequest`). Empty ⇒
    /// none advertised.
    single_logout_services: []const SloEndpoint = &.{},
    /// `<md:NameIDFormat>` URIs, in preference order.
    name_id_formats: []const []const u8 = &.{},
    /// `AuthnRequestsSigned` — this SP signs its AuthnRequests.
    authn_requests_signed: bool = false,
    /// `WantAssertionsSigned`. This module refuses an unsigned assertion
    /// unless the enclosing Response is signed (`Config.signature_policy`); set
    /// this to match the policy you configure.
    want_assertions_signed: bool = true,
    /// DER certificates published as `<md:KeyDescriptor use="signing">`. Two
    /// for SP key rollover (current + next). Never parsed — base64-encoded as
    /// given.
    signing_certs_der: []const []const u8 = &.{},
    /// DER certificates published as `<md:KeyDescriptor use="encryption">` —
    /// the certificate for `Config.sp_decrypt_key`.
    encryption_certs_der: []const []const u8 = &.{},
    attribute_consuming_services: []const AttributeConsumingService = &.{},
    organization: ?Organization = null,
    contacts: []const ContactPerson = &.{},
    /// `validUntil` (xsd:dateTime the caller formats). Null ⇒ omitted.
    valid_until: ?[]const u8 = null,
    /// `cacheDuration` (xsd:duration, e.g. `PT604800S`). Null ⇒ omitted.
    cache_duration: ?[]const u8 = null,
    /// `ID` of the EntityDescriptor — required when `sign_with` is set (the
    /// signature references it). ASCII NCName: `[A-Za-z_][A-Za-z0-9._-]*`.
    id: ?[]const u8 = null,
    /// Sign the metadata (enveloped RSA-SHA256 / exclusive C14N, the first child
    /// of `EntityDescriptor`), with the same signer `buildLogoutRequest` uses.
    sign_with: ?SigningKey = null,
};

pub const SpMetadataError = error{
    /// `entity_id` empty or longer than 1024 characters (SAMLCore §8.3.6).
    InvalidEntityId,
    /// `assertion_consumer_services` was empty (`AssertionConsumerService+`).
    NoAssertionConsumerService,
    /// Two ACS endpoints, or two AttributeConsumingServices, share an `index`.
    DuplicateIndex,
    /// More than one ACS endpoint, or AttributeConsumingService, says
    /// `is_default = true`.
    MultipleDefaults,
    /// A value the schema requires was empty: an endpoint binding/location, a
    /// certificate, a service with no name or no requested attribute, an
    /// organization list, an attribute name.
    MissingRequiredValue,
    /// `sign_with` without `id`, or an `id` that is not an ASCII NCName (it
    /// becomes the signature's `#id` reference).
    InvalidId,
    /// A caller string was not UTF-8, or held a character XML 1.0 cannot carry
    /// (a C0 control other than tab/LF/CR, U+FFFE/U+FFFF). Refused rather than
    /// emitted as ill-formed XML.
    InvalidXmlCharacter,
} || ProtocolMessageBuildError;

/// Build (and, if `opts.sign_with` is set, sign) this SP's metadata. Owned by
/// the caller. Every caller string is checked for XML 1.0 characters and
/// escaped; nothing is emitted for an option left at its default.
pub fn buildSpMetadata(alloc: std.mem.Allocator, opts: SpMetadataOptions) SpMetadataError![]u8 {
    try validateSpMetadataOptions(opts);

    var open: std.ArrayList(u8) = .empty;
    defer open.deinit(alloc);
    try open.appendSlice(alloc, "<md:EntityDescriptor xmlns:md=\"");
    try open.appendSlice(alloc, md_ns);
    try open.appendSlice(alloc, "\"");
    const has_keys = opts.signing_certs_der.len + opts.encryption_certs_der.len > 0;
    if (has_keys) {
        try open.appendSlice(alloc, " xmlns:ds=\"");
        try open.appendSlice(alloc, xmldsig.ds_ns);
        try open.appendSlice(alloc, "\"");
    }
    try mdAttr(alloc, &open, "entityID", opts.entity_id);
    if (opts.id) |id| try mdAttr(alloc, &open, "ID", id);
    if (opts.valid_until) |v| try mdAttr(alloc, &open, "validUntil", v);
    if (opts.cache_duration) |v| try mdAttr(alloc, &open, "cacheDuration", v);
    try open.appendSlice(alloc, ">");

    var rest: std.ArrayList(u8) = .empty;
    defer rest.deinit(alloc);
    const r = &rest;
    try r.appendSlice(alloc, "<md:SPSSODescriptor");
    try r.appendSlice(alloc, if (opts.authn_requests_signed) " AuthnRequestsSigned=\"true\"" else " AuthnRequestsSigned=\"false\"");
    try r.appendSlice(alloc, if (opts.want_assertions_signed) " WantAssertionsSigned=\"true\"" else " WantAssertionsSigned=\"false\"");
    try r.appendSlice(alloc, " protocolSupportEnumeration=\"");
    try r.appendSlice(alloc, samlp_ns);
    try r.appendSlice(alloc, "\">");
    for (opts.signing_certs_der) |der| try mdKeyDescriptor(alloc, r, "signing", der);
    for (opts.encryption_certs_der) |der| try mdKeyDescriptor(alloc, r, "encryption", der);
    for (opts.single_logout_services) |slo| {
        try r.appendSlice(alloc, "<md:SingleLogoutService");
        try mdAttr(alloc, r, "Binding", slo.binding);
        try mdAttr(alloc, r, "Location", slo.location);
        if (slo.response_location) |rl| try mdAttr(alloc, r, "ResponseLocation", rl);
        try r.appendSlice(alloc, "/>");
    }
    for (opts.name_id_formats) |f| try mdTextElement(alloc, r, "md:NameIDFormat", null, f);
    for (opts.assertion_consumer_services) |acs| {
        try r.appendSlice(alloc, "<md:AssertionConsumerService");
        try mdAttr(alloc, r, "Binding", acs.binding.uri());
        try mdAttr(alloc, r, "Location", acs.location);
        try mdIndex(alloc, r, acs.index, acs.is_default);
        try r.appendSlice(alloc, "/>");
    }
    for (opts.attribute_consuming_services) |svc| {
        try r.appendSlice(alloc, "<md:AttributeConsumingService");
        try mdIndex(alloc, r, svc.index, svc.is_default);
        try r.appendSlice(alloc, ">");
        for (svc.service_names) |n| try mdTextElement(alloc, r, "md:ServiceName", n.lang, n.value);
        for (svc.service_descriptions) |d| try mdTextElement(alloc, r, "md:ServiceDescription", d.lang, d.value);
        for (svc.requested_attributes) |ra| {
            try r.appendSlice(alloc, "<md:RequestedAttribute");
            try mdAttr(alloc, r, "Name", ra.name);
            if (ra.name_format) |nf| try mdAttr(alloc, r, "NameFormat", nf);
            if (ra.friendly_name) |fname| try mdAttr(alloc, r, "FriendlyName", fname);
            if (ra.is_required) try r.appendSlice(alloc, " isRequired=\"true\"");
            try r.appendSlice(alloc, "/>");
        }
        try r.appendSlice(alloc, "</md:AttributeConsumingService>");
    }
    try r.appendSlice(alloc, "</md:SPSSODescriptor>");
    if (opts.organization) |org| {
        try r.appendSlice(alloc, "<md:Organization>");
        for (org.names) |n| try mdTextElement(alloc, r, "md:OrganizationName", n.lang, n.value);
        for (org.display_names) |n| try mdTextElement(alloc, r, "md:OrganizationDisplayName", n.lang, n.value);
        for (org.urls) |n| try mdTextElement(alloc, r, "md:OrganizationURL", n.lang, n.value);
        try r.appendSlice(alloc, "</md:Organization>");
    }
    for (opts.contacts) |c| {
        try r.appendSlice(alloc, "<md:ContactPerson contactType=\"");
        try r.appendSlice(alloc, @tagName(c.contact_type));
        try r.appendSlice(alloc, "\">");
        if (c.company) |v| try mdTextElement(alloc, r, "md:Company", null, v);
        if (c.given_name) |v| try mdTextElement(alloc, r, "md:GivenName", null, v);
        if (c.sur_name) |v| try mdTextElement(alloc, r, "md:SurName", null, v);
        for (c.email_addresses) |v| try mdTextElement(alloc, r, "md:EmailAddress", null, v);
        for (c.telephone_numbers) |v| try mdTextElement(alloc, r, "md:TelephoneNumber", null, v);
        try r.appendSlice(alloc, "</md:ContactPerson>");
    }

    const close = "</md:EntityDescriptor>";
    if (opts.sign_with) |key| {
        // `validateSpMetadataOptions` guarantees `id` is set and an NCName,
        // so the raw `#id` the signer writes needs no escaping.
        return signProtocolMessage(alloc, open.items, "", rest.items, close, opts.id.?, key);
    }
    return std.mem.concat(alloc, u8, &.{ open.items, rest.items, close });
}

fn validateSpMetadataOptions(opts: SpMetadataOptions) SpMetadataError!void {
    if (opts.entity_id.len == 0) return error.InvalidEntityId;
    const eid_chars = std.unicode.utf8CountCodepoints(opts.entity_id) catch return error.InvalidXmlCharacter;
    if (eid_chars > 1024) return error.InvalidEntityId;

    if (opts.assertion_consumer_services.len == 0) return error.NoAssertionConsumerService;
    var defaults: usize = 0;
    for (opts.assertion_consumer_services, 0..) |acs, i| {
        if (acs.location.len == 0) return error.MissingRequiredValue;
        for (opts.assertion_consumer_services[0..i]) |prev| {
            if (prev.index == acs.index) return error.DuplicateIndex;
        }
        if (acs.is_default == true) defaults += 1;
    }
    if (defaults > 1) return error.MultipleDefaults;

    for (opts.single_logout_services) |slo| {
        if (slo.binding.len == 0 or slo.location.len == 0) return error.MissingRequiredValue;
    }
    for (opts.signing_certs_der) |d| if (d.len == 0) return error.MissingRequiredValue;
    for (opts.encryption_certs_der) |d| if (d.len == 0) return error.MissingRequiredValue;
    for (opts.name_id_formats) |f| if (f.len == 0) return error.MissingRequiredValue;

    defaults = 0;
    for (opts.attribute_consuming_services, 0..) |svc, i| {
        if (svc.service_names.len == 0 or svc.requested_attributes.len == 0) return error.MissingRequiredValue;
        for (svc.requested_attributes) |ra| if (ra.name.len == 0) return error.MissingRequiredValue;
        for (opts.attribute_consuming_services[0..i]) |prev| {
            if (prev.index == svc.index) return error.DuplicateIndex;
        }
        if (svc.is_default == true) defaults += 1;
    }
    if (defaults > 1) return error.MultipleDefaults;

    if (opts.organization) |org| {
        if (org.names.len == 0 or org.display_names.len == 0 or org.urls.len == 0) return error.MissingRequiredValue;
    }

    if (opts.id) |id| {
        if (!isAsciiNcName(id)) return error.InvalidId;
    } else if (opts.sign_with != null) return error.InvalidId;
}

/// `[A-Za-z_][A-Za-z0-9._-]*` — the ASCII subset of an XML NCName. Narrower
/// than the production on purpose: the value is spliced into a `#id`
/// reference URI unescaped, so only characters that need no escaping in an
/// attribute or a URI fragment are let through.
fn isAsciiNcName(s: []const u8) bool {
    if (s.len == 0) return false;
    if (!(std.ascii.isAlphabetic(s[0]) or s[0] == '_')) return false;
    for (s[1..]) |c| {
        if (!(std.ascii.isAlphanumeric(c) or c == '_' or c == '-' or c == '.')) return false;
    }
    return true;
}

/// Refuse what XML 1.0 §2.2 `Char` cannot carry: invalid UTF-8 (which also
/// covers surrogates), C0 controls other than tab/LF/CR, U+FFFE and U+FFFF.
fn checkXmlChars(s: []const u8) error{InvalidXmlCharacter}!void {
    const view = std.unicode.Utf8View.init(s) catch return error.InvalidXmlCharacter;
    var it = view.iterator();
    while (it.nextCodepoint()) |cp| switch (cp) {
        0x9, 0xA, 0xD, 0x20...0xD7FF, 0xE000...0xFFFD, 0x10000...0x10FFFF => {},
        else => return error.InvalidXmlCharacter,
    };
}

/// ` name="value"`, value checked and escaped. Tab/LF/CR are written as
/// character references so attribute-value normalization cannot fold them
/// into spaces on the way back in.
fn mdAttr(alloc: std.mem.Allocator, w: *std.ArrayList(u8), name: []const u8, value: []const u8) SpMetadataError!void {
    try checkXmlChars(value);
    try w.append(alloc, ' ');
    try w.appendSlice(alloc, name);
    try w.appendSlice(alloc, "=\"");
    for (value) |c| switch (c) {
        '&' => try w.appendSlice(alloc, "&amp;"),
        '<' => try w.appendSlice(alloc, "&lt;"),
        '>' => try w.appendSlice(alloc, "&gt;"),
        '"' => try w.appendSlice(alloc, "&quot;"),
        '\t' => try w.appendSlice(alloc, "&#9;"),
        '\n' => try w.appendSlice(alloc, "&#10;"),
        '\r' => try w.appendSlice(alloc, "&#13;"),
        else => try w.append(alloc, c),
    };
    try w.append(alloc, '"');
}

/// `<tag xml:lang="lang">text</tag>`, text checked and escaped (CR as a
/// character reference so end-of-line normalization keeps it).
fn mdTextElement(alloc: std.mem.Allocator, w: *std.ArrayList(u8), tag: []const u8, lang: ?[]const u8, text: []const u8) SpMetadataError!void {
    try checkXmlChars(text);
    try w.append(alloc, '<');
    try w.appendSlice(alloc, tag);
    if (lang) |l| {
        if (l.len == 0) return error.MissingRequiredValue;
        try mdAttr(alloc, w, "xml:lang", l);
    }
    try w.append(alloc, '>');
    for (text) |c| switch (c) {
        '&' => try w.appendSlice(alloc, "&amp;"),
        '<' => try w.appendSlice(alloc, "&lt;"),
        '>' => try w.appendSlice(alloc, "&gt;"),
        '\r' => try w.appendSlice(alloc, "&#13;"),
        else => try w.append(alloc, c),
    };
    try w.appendSlice(alloc, "</");
    try w.appendSlice(alloc, tag);
    try w.append(alloc, '>');
}

fn mdIndex(alloc: std.mem.Allocator, w: *std.ArrayList(u8), index: u16, is_default: ?bool) std.mem.Allocator.Error!void {
    var nbuf: [8]u8 = undefined; // u16: at most 5 digits
    const n = nbuf[0..std.fmt.printInt(&nbuf, index, 10, .lower, .{})];
    try w.appendSlice(alloc, " index=\"");
    try w.appendSlice(alloc, n);
    try w.append(alloc, '"');
    if (is_default) |d| try w.appendSlice(alloc, if (d) " isDefault=\"true\"" else " isDefault=\"false\"");
}

fn mdKeyDescriptor(alloc: std.mem.Allocator, w: *std.ArrayList(u8), use: []const u8, der: []const u8) std.mem.Allocator.Error!void {
    try w.appendSlice(alloc, "<md:KeyDescriptor use=\"");
    try w.appendSlice(alloc, use);
    try w.appendSlice(alloc, "\"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>");
    const b64 = try base64EncodeAlloc(alloc, der);
    defer alloc.free(b64);
    try w.appendSlice(alloc, b64);
    try w.appendSlice(alloc, "</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>");
}

// ── HTTP-Redirect binding: encode + sign the query string ───────────────────
//
// The Redirect binding (SAML Bindings §3.4) never embeds a `<ds:Signature>` in
// the message XML — instead the `SigAlg`/`Signature` query parameters sign the
// QUERY STRING itself (§3.4.4.1), and the two mechanisms are mutually
// exclusive by design (an embedded signature is for the POST binding).
// `decodeRedirectField` (above) already handles the base64+raw-DEFLATE half
// for INCOMING messages; the functions below are its outbound counterpart
// (`encodeRedirectField`) and the signing/verification of the query string
// itself (`buildSignedRedirectQuery` / `verifyRedirectSignature`), used by
/// LogoutRequest/LogoutResponse over Redirect. RSA-SHA256 only — see `SigningKey`.
pub const RedirectMessageKind = enum { request, response };

/// Deflate (raw RFC 1951, no zlib/gzip header — the SAML DEFLATE encoding)
/// then base64-encode `xml_bytes`: the encoding half of `decodeRedirectField`'s
/// decode. Returns the `SAMLRequest`/`SAMLResponse` FIELD VALUE; URL-encoding
/// it into an actual query string is the caller's job (mirroring
/// `decodeRedirectField`'s "caller does URL-decoding" split), unless you use
/// `buildSignedRedirectQuery`, which does both together.
pub fn encodeRedirectField(alloc: std.mem.Allocator, xml_bytes: []const u8) std.mem.Allocator.Error![]u8 {
    var aw = try std.Io.Writer.Allocating.initCapacity(alloc, 256);
    errdefer aw.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = std.compress.flate.Compress.init(&aw.writer, &window, .raw, .default) catch return error.OutOfMemory;
    comp.writer.writeAll(xml_bytes) catch return error.OutOfMemory;
    comp.finish() catch return error.OutOfMemory;
    const deflated = try aw.toOwnedSlice();
    defer alloc.free(deflated);
    return base64EncodeAlloc(alloc, deflated);
}

/// RFC 3986 percent-encoding: unreserved characters (`A-Za-z0-9-_.~`) pass
/// through; everything else becomes `%XX` (uppercase hex). Deterministic, so
/// re-percent-encoding an already-URL-DECODED value on the verify side
/// reconstructs the exact same bytes the signer produced, regardless of how
/// the original sender happened to encode it.
fn appendPercentEncoded(alloc: std.mem.Allocator, w: *std.ArrayList(u8), s: []const u8) std.mem.Allocator.Error!void {
    const hex = "0123456789ABCDEF";
    for (s) |c| {
        const unreserved = (c >= 'A' and c <= 'Z') or (c >= 'a' and c <= 'z') or
            (c >= '0' and c <= '9') or c == '-' or c == '_' or c == '.' or c == '~';
        if (unreserved) {
            try w.append(alloc, c);
        } else {
            try w.append(alloc, '%');
            try w.append(alloc, hex[c >> 4]);
            try w.append(alloc, hex[c & 0x0F]);
        }
    }
}

/// The exact SigningInput SAML Bindings §3.4.4.1 defines: percent-encoded
/// `SAMLRequest=`/`SAMLResponse=` value, then (if present) `&RelayState=`
/// value, then `&SigAlg=` value — this fixed order, nothing else.
fn appendRedirectSigningInput(
    alloc: std.mem.Allocator,
    w: *std.ArrayList(u8),
    kind: RedirectMessageKind,
    message_field: []const u8,
    relay_state: ?[]const u8,
    sig_alg: []const u8,
) std.mem.Allocator.Error!void {
    try w.appendSlice(alloc, if (kind == .request) "SAMLRequest=" else "SAMLResponse=");
    try appendPercentEncoded(alloc, w, message_field);
    if (relay_state) |rs| {
        try w.appendSlice(alloc, "&RelayState=");
        try appendPercentEncoded(alloc, w, rs);
    }
    try w.appendSlice(alloc, "&SigAlg=");
    try appendPercentEncoded(alloc, w, sig_alg);
}

pub const RedirectSignError = error{SigningFailed} || std.mem.Allocator.Error;

pub const BuildSignedRedirectQueryOptions = struct {
    kind: RedirectMessageKind,
    /// Already `encodeRedirectField`-encoded (base64 of raw-DEFLATE) message.
    message_field: []const u8,
    relay_state: ?[]const u8 = null,
    key: SigningKey,
};

/// Build the full, ALREADY URL-ENCODED HTTP-Redirect query string:
/// `SAMLRequest=...&RelayState=...&SigAlg=...&Signature=...` (`RelayState`
/// omitted when null). Per SAML Bindings §3.4.4.1 the SigningInput is the
/// exact percent-encoded `key=value&...` byte string in this fixed order; the
/// resulting RSA-SHA256 signature is base64'd and appended as a final,
/// also-percent-encoded `Signature` parameter.
pub fn buildSignedRedirectQuery(alloc: std.mem.Allocator, opts: BuildSignedRedirectQueryOptions) RedirectSignError![]u8 {
    var q: std.ArrayList(u8) = .empty;
    errdefer q.deinit(alloc);
    const sig_alg = switch (opts.key) {
        .rsa => sig_alg_rsa_sha256,
        .ecdsa_p256 => xmldsig.sig_ecdsa_sha256,
    };
    try appendRedirectSigningInput(alloc, &q, opts.kind, opts.message_field, opts.relay_state, sig_alg);

    var sig_buf: [rsa.max_modulus_len]u8 = undefined;
    const sig = try signBytes(opts.key, q.items, &sig_buf);
    const sig_b64 = try base64EncodeAlloc(alloc, sig);
    defer alloc.free(sig_b64);

    try q.appendSlice(alloc, "&Signature=");
    try appendPercentEncoded(alloc, &q, sig_b64);
    return q.toOwnedSlice(alloc);
}

pub const RedirectVerifyError = error{
    /// `sig_alg` was not the RSA-SHA256 URI. This module supports NO other
    /// algorithm on the Redirect query-string scheme (see `SigningKey`); an
    /// IdP configured for ECDSA-P256 here is out of scope — the POST binding
    /// (embedded XML signature, via `xmldsig.verify`) is unaffected and
    /// already accepts ECDSA-P256.
    UnsupportedAlgorithm,
    /// `signature_b64` was not valid base64.
    InvalidEncoding,
} || std.mem.Allocator.Error;

pub const VerifyRedirectQueryOptions = struct {
    kind: RedirectMessageKind,
    /// The `SAMLRequest`/`SAMLResponse` field value, already URL-DECODED by
    /// the caller (mirroring `decodeRedirectField`'s split of concerns).
    message_field: []const u8,
    /// The `RelayState` value, already URL-DECODED, or null if absent.
    relay_state: ?[]const u8 = null,
    /// The `SigAlg` value, already URL-DECODED.
    sig_alg: []const u8,
    /// The `Signature` value, already URL-DECODED (still base64 inside).
    signature_b64: []const u8,
    key: rsa.PublicKey,
    /// Further trusted IdP keys for certificate rollover: the signature is
    /// accepted when it verifies under `key` OR any of these.
    additional_keys: []const rsa.PublicKey = &.{},
};

/// Verify an HTTP-Redirect binding query-string signature (SAML Bindings
/// §3.4.4.1). All FOUR field values must already be URL-DECODED by the caller.
/// This reconstructs the canonical percent-encoded SigningInput itself (the
/// encoding is deterministic regardless of how the original sender happened to
/// percent-encode it — see `appendPercentEncoded`) and checks the signature
/// over it. Returns `false` for a structurally-fine signature that simply does
/// not verify (mirrors `xmldsig.Result.valid`); a typed error only for an
/// unsupported algorithm or malformed base64.
pub fn verifyRedirectSignature(alloc: std.mem.Allocator, opts: VerifyRedirectQueryOptions) RedirectVerifyError!bool {
    if (!std.mem.eql(u8, opts.sig_alg, sig_alg_rsa_sha256)) return error.UnsupportedAlgorithm;

    var signing_input: std.ArrayList(u8) = .empty;
    defer signing_input.deinit(alloc);
    try appendRedirectSigningInput(alloc, &signing_input, opts.kind, opts.message_field, opts.relay_state, opts.sig_alg);

    const sig = decodeBase64(alloc, opts.signature_b64) catch return error.InvalidEncoding;
    defer alloc.free(sig);

    rsa.verifyPkcs1v15(opts.key, Sha256, signing_input.items, sig) catch {
        // Certificate rollover: any configured key may have signed it. All of
        // them are out-of-band trust anchors; nothing in the query names one.
        for (opts.additional_keys) |k| {
            rsa.verifyPkcs1v15(k, Sha256, signing_input.items, sig) catch continue;
            return true;
        }
        return false;
    };
    return true;
}

// ── Single Logout (SAML Core §3.7 / Bindings) ────────────────────────────────
//
// `LogoutRequest`/`LogoutResponse`, built+signed (outgoing, SP→IdP or SP→IdP
// response) or parsed+verified (incoming, IdP→SP), over both the POST and
// Redirect bindings.
//
// SECURITY: an incoming `LogoutRequest` is ALWAYS signature-verified before
// its `NameID`/`SessionIndex` are trusted — there is no optional-signature
// downgrade, exactly like every other message this module consumes. This
// matters specifically because an unauthenticated `LogoutRequest` is a
// denial-of-service against the named session: anyone who could forge one
// could log out any user at will.
//
// REPLAY (caller responsibility — this module does no I/O and keeps no
// state): a captured, genuinely-signed `LogoutRequest` replayed later must not
// terminate a session established AFTER it was issued. Two independent
// properties combine to bound this:
//   1. `SessionIndex` scoping: the IdP mints a FRESH `SessionIndex` on every
//      new authentication, so a `LogoutRequest` naming session index X can
//      only ever affect the (single) local session the SP recorded under X —
//      a session re-established after logout gets a NEW index, so a replayed
//      request for the old one is inert against it. The caller MUST key its
//      session store by `SessionIndex` (or `NameID`+`SessionIndex`), never
//      terminate "the current session for this NameID" without checking it.
//   2. `ID`/`IssueInstant` deduplication: nothing stops an attacker replaying
//      the EXACT SAME captured request against the SAME still-live session
///     before it naturally expires. The caller MUST maintain a seen-`ID` cache
//      (keyed by `LogoutRequestResult.id`) for at least the message's validity
//      window (`not_on_or_after`, if present, else a caller-chosen bound based
//      on `issue_instant` + clock skew) and reject a repeat. This module
//      surfaces `id`/`issue_instant`/`not_on_or_after` precisely so the caller
//      can implement this; it cannot do so itself (no shared state, no I/O).

/// States which of the two bindings' trust mechanisms already ran, since they
/// are mutually exclusive by design (SAML Bindings §3.4 vs §3.5):
///   - `.embedded`: the XML itself carries a `<ds:Signature>` (POST binding).
///     `consumeLogoutRequestXml`/`consumeLogoutResponseXml` locate, verify, and
///     pointer-pin it themselves — nothing is trusted before that succeeds.
///   - `.redirect_verified`: the signature was already checked out-of-band
///     over the HTTP-Redirect query string via `verifyRedirectSignature`,
///     which returned `true`. The XML itself carries no `<ds:Signature>` (none
///     is expected or looked for); the caller is ATTESTING that the
///     out-of-band check already passed. Passing this without having actually
///     called `verifyRedirectSignature` defeats every guarantee this module
///     makes — there is no way to enforce that from inside a pure codec with
///     no side channel to the HTTP layer, so the naming and doc comment are
///     the safeguard.
pub const SignatureSource = union(enum) {
    embedded,
    redirect_verified,
};

// ── LogoutRequest: build + sign ──────────────────────────────────────────────

pub const LogoutRequestOptions = struct {
    /// Caller-generated unique request ID (no RNG in this module).
    id: []const u8,
    /// xsd:dateTime the caller formats (not generated here — no clock either).
    issue_instant: []const u8,
    /// This SP's entityID (becomes `<Issuer>`).
    issuer: []const u8,
    /// The IdP's Single-Logout endpoint (`Destination`); optional.
    destination: ?[]const u8 = null,
    /// The principal's `<NameID>` text (as the SP knows it from the original
    /// assertion — this module does not support emitting an `EncryptedID`).
    name_id: []const u8,
    name_id_format: ?[]const u8 = null,
    name_id_sp_qualifier: ?[]const u8 = null,
    /// Zero or more `<samlp:SessionIndex>` — the specific session(s) to end.
    /// Empty means "all sessions for this NameID" per SAML Core §3.7.1.
    session_indexes: []const []const u8 = &.{},
    /// `Reason` attribute (a URI), optional.
    reason: ?[]const u8 = null,
    /// `NotOnOrAfter` attribute (xsd:dateTime), optional.
    not_on_or_after: ?[]const u8 = null,
    /// When set, an enveloped `<ds:Signature>` (RSA-SHA256, exclusive C14N) is
    /// embedded right after `<Issuer>` — required for the POST binding. Leave
    /// null for the Redirect binding, which signs the query string instead
    /// (`buildSignedRedirectQuery`).
    sign_with: ?SigningKey = null,
};

/// Build (and, if `opts.sign_with` is set, RSA-SHA256-sign) a
/// `<samlp:LogoutRequest>` — the SP's outgoing SP-initiated-logout message, or
/// its relay of an IdP-initiated one to other session participants. The
/// caller applies the binding (base64 for POST; `encodeRedirectField` +
/// `buildSignedRedirectQuery` for Redirect, in which case leave `sign_with`
/// null here).
pub fn buildLogoutRequest(alloc: std.mem.Allocator, opts: LogoutRequestOptions) ProtocolMessageBuildError![]u8 {
    var open: std.ArrayList(u8) = .empty;
    errdefer open.deinit(alloc);
    try open.appendSlice(alloc, "<samlp:LogoutRequest xmlns:samlp=\"");
    try open.appendSlice(alloc, samlp_ns);
    try open.appendSlice(alloc, "\" xmlns:saml=\"");
    try open.appendSlice(alloc, saml_ns);
    try open.appendSlice(alloc, "\" ID=\"");
    try appendAttrEscaped(alloc, &open, opts.id);
    try open.appendSlice(alloc, "\" Version=\"2.0\" IssueInstant=\"");
    try appendAttrEscaped(alloc, &open, opts.issue_instant);
    try open.appendSlice(alloc, "\"");
    if (opts.destination) |d| {
        try open.appendSlice(alloc, " Destination=\"");
        try appendAttrEscaped(alloc, &open, d);
        try open.appendSlice(alloc, "\"");
    }
    if (opts.reason) |r| {
        try open.appendSlice(alloc, " Reason=\"");
        try appendAttrEscaped(alloc, &open, r);
        try open.appendSlice(alloc, "\"");
    }
    if (opts.not_on_or_after) |n| {
        try open.appendSlice(alloc, " NotOnOrAfter=\"");
        try appendAttrEscaped(alloc, &open, n);
        try open.appendSlice(alloc, "\"");
    }
    try open.appendSlice(alloc, ">");

    var issuer_buf: std.ArrayList(u8) = .empty;
    errdefer issuer_buf.deinit(alloc);
    try issuer_buf.appendSlice(alloc, "<saml:Issuer>");
    try appendTextEscaped(alloc, &issuer_buf, opts.issuer);
    try issuer_buf.appendSlice(alloc, "</saml:Issuer>");

    var rest: std.ArrayList(u8) = .empty;
    errdefer rest.deinit(alloc);
    try rest.appendSlice(alloc, "<saml:NameID");
    if (opts.name_id_format) |f| {
        try rest.appendSlice(alloc, " Format=\"");
        try appendAttrEscaped(alloc, &rest, f);
        try rest.appendSlice(alloc, "\"");
    }
    if (opts.name_id_sp_qualifier) |q| {
        try rest.appendSlice(alloc, " SPNameQualifier=\"");
        try appendAttrEscaped(alloc, &rest, q);
        try rest.appendSlice(alloc, "\"");
    }
    try rest.appendSlice(alloc, ">");
    try appendTextEscaped(alloc, &rest, opts.name_id);
    try rest.appendSlice(alloc, "</saml:NameID>");
    for (opts.session_indexes) |si| {
        try rest.appendSlice(alloc, "<samlp:SessionIndex>");
        try appendTextEscaped(alloc, &rest, si);
        try rest.appendSlice(alloc, "</samlp:SessionIndex>");
    }

    const root_open = try open.toOwnedSlice(alloc);
    defer alloc.free(root_open);
    const issuer_xml = try issuer_buf.toOwnedSlice(alloc);
    defer alloc.free(issuer_xml);
    const rest_xml = try rest.toOwnedSlice(alloc);
    defer alloc.free(rest_xml);

    if (opts.sign_with) |key| {
        return signProtocolMessage(alloc, root_open, issuer_xml, rest_xml, "</samlp:LogoutRequest>", opts.id, key);
    }
    return alloc.print("{s}{s}{s}</samlp:LogoutRequest>", .{ root_open, issuer_xml, rest_xml });
}

// ── LogoutResponse: build + sign ─────────────────────────────────────────────

pub const LogoutResponseOptions = struct {
    id: []const u8,
    issue_instant: []const u8,
    issuer: []const u8,
    destination: ?[]const u8 = null,
    /// The `ID` of the `LogoutRequest` this responds to.
    in_response_to: ?[]const u8 = null,
    /// Full `<samlp:StatusCode Value="...">` URI. Defaults to Success;
    /// override to report e.g. `urn:oasis:names:tc:SAML:2.0:status:Requester`
    /// back to a peer whose `LogoutRequest` this SP could not honor.
    status_code: []const u8 = status_success,
    status_message: ?[]const u8 = null,
    sign_with: ?SigningKey = null,
};

/// Build (and, if `opts.sign_with` is set, RSA-SHA256-sign) a
/// `<samlp:LogoutResponse>` — the SP's reply to an IdP-initiated
/// `LogoutRequest` it just consumed.
pub fn buildLogoutResponse(alloc: std.mem.Allocator, opts: LogoutResponseOptions) ProtocolMessageBuildError![]u8 {
    var open: std.ArrayList(u8) = .empty;
    errdefer open.deinit(alloc);
    try open.appendSlice(alloc, "<samlp:LogoutResponse xmlns:samlp=\"");
    try open.appendSlice(alloc, samlp_ns);
    try open.appendSlice(alloc, "\" xmlns:saml=\"");
    try open.appendSlice(alloc, saml_ns);
    try open.appendSlice(alloc, "\" ID=\"");
    try appendAttrEscaped(alloc, &open, opts.id);
    try open.appendSlice(alloc, "\" Version=\"2.0\" IssueInstant=\"");
    try appendAttrEscaped(alloc, &open, opts.issue_instant);
    try open.appendSlice(alloc, "\"");
    if (opts.destination) |d| {
        try open.appendSlice(alloc, " Destination=\"");
        try appendAttrEscaped(alloc, &open, d);
        try open.appendSlice(alloc, "\"");
    }
    if (opts.in_response_to) |irt| {
        try open.appendSlice(alloc, " InResponseTo=\"");
        try appendAttrEscaped(alloc, &open, irt);
        try open.appendSlice(alloc, "\"");
    }
    try open.appendSlice(alloc, ">");

    var issuer_buf: std.ArrayList(u8) = .empty;
    errdefer issuer_buf.deinit(alloc);
    try issuer_buf.appendSlice(alloc, "<saml:Issuer>");
    try appendTextEscaped(alloc, &issuer_buf, opts.issuer);
    try issuer_buf.appendSlice(alloc, "</saml:Issuer>");

    var rest: std.ArrayList(u8) = .empty;
    errdefer rest.deinit(alloc);
    try rest.appendSlice(alloc, "<samlp:Status><samlp:StatusCode Value=\"");
    try appendAttrEscaped(alloc, &rest, opts.status_code);
    try rest.appendSlice(alloc, "\"/>");
    if (opts.status_message) |m| {
        try rest.appendSlice(alloc, "<samlp:StatusMessage>");
        try appendTextEscaped(alloc, &rest, m);
        try rest.appendSlice(alloc, "</samlp:StatusMessage>");
    }
    try rest.appendSlice(alloc, "</samlp:Status>");

    const root_open = try open.toOwnedSlice(alloc);
    defer alloc.free(root_open);
    const issuer_xml = try issuer_buf.toOwnedSlice(alloc);
    defer alloc.free(issuer_xml);
    const rest_xml = try rest.toOwnedSlice(alloc);
    defer alloc.free(rest_xml);

    if (opts.sign_with) |key| {
        return signProtocolMessage(alloc, root_open, issuer_xml, rest_xml, "</samlp:LogoutResponse>", opts.id, key);
    }
    return alloc.print("{s}{s}{s}</samlp:LogoutResponse>", .{ root_open, issuer_xml, rest_xml });
}

// ── LogoutRequest: parse + verify (incoming, IdP-initiated) ─────────────────

pub const LogoutRequestConfig = struct {
    idp_entity_id: []const u8,
    idp_key: xmldsig.VerifyKey,
    /// Further trusted IdP keys for certificate rollover — same semantics as
    /// `Config.additional_idp_keys`.
    additional_idp_keys: []const xmldsig.VerifyKey = &.{},
    now_unix: i64,
    clock_skew_secs: i64 = 60,
    allow_weak_sha1: bool = false,
    /// Upper bound, in bytes, on the canonical form `xmldsig` may build while
    /// verifying a signature (applies to `<SignedInfo>` and to every referenced
    /// subtree). Verification runs on an unauthenticated POST, so the sibling's
    /// 64 MiB default is far too generous here: the parse is already capped at
    /// `max_untrusted_elements` (8192) elements, whose canonical form is about
    /// a megabyte, and the shipped fixtures canonicalize to a few KiB. The
    /// default is `default_max_c14n_output_len` (4 MiB), several times the
    /// largest document the element budget alone admits; raise it only for
    /// responses that carry big inline text (e.g. embedded photos in
    /// attributes). Exceeding it fails the signature (`SignatureInvalid`).
    max_c14n_output_len: usize = default_max_c14n_output_len,
    id_attr: []const u8 = "ID",
    /// When set, `<LogoutRequest Destination>` (if present) must equal this —
    /// this SP's Single-Logout endpoint URL.
    expected_destination: ?[]const u8 = null,
    /// This SP's RSA private key, for decrypting a `<saml:EncryptedID>` NameID.
    /// Null (default) ⇒ refused with `error.EncryptedIdUnsupported`, mirroring
    /// the Response/Assertion path's opt-in discipline.
    sp_decrypt_key: ?*const rsa.SecretKey = null,
    allow_weak_rsa15: bool = false,
    decrypt_kek: ?[]const u8 = null,
};

pub const LogoutRequestError = error{
    InvalidEncoding,
    MalformedRequest,
    NotLogoutRequest,
    IssuerMismatch,
    /// No `<saml:Issuer>` on the `<LogoutRequest>`. SAMLProf §4.4.4.1: "The
    /// `<Issuer>` element MUST be present and MUST contain the unique
    /// identifier of the requesting entity."
    IssuerMissing,
    DestinationMismatch,
    /// No `<ds:Signature>` found under `.embedded` — never downgraded to
    /// trusting an unsigned request.
    SignatureMissing,
    SignatureInvalid,
    SignatureWrappingDetected,
    /// Neither `<saml:NameID>` nor `<saml:EncryptedID>` present.
    SubjectMissing,
    EncryptedIdUnsupported,
    IdDecryptionFailed,
    /// `now` is at/after `NotOnOrAfter` (+skew), when present.
    RequestExpired,
    InvalidDateTime,
} || std.mem.Allocator.Error;

pub const LogoutRequestResult = struct {
    arena: std.heap.ArenaAllocator,
    /// The request `ID` — the caller's seen-ID replay cache key (see the
    /// "Single Logout" section doc comment above).
    id: []const u8,
    issue_instant: i64,
    name_id: []const u8,
    name_id_format: ?[]const u8,
    name_id_sp_qualifier: ?[]const u8,
    /// The session(s) to end. Empty means "every session for this NameID" per
    /// SAML Core §3.7.1 — the caller decides how to interpret that.
    session_indexes: []const []const u8,
    reason: ?[]const u8,
    not_on_or_after: ?i64,

    pub fn deinit(self: *LogoutRequestResult) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Consume a POST-binding `SAMLRequest` form field carrying a `LogoutRequest`
/// (base64 of the XML, which itself carries the embedded signature — POST
/// always uses `.embedded`).
pub fn consumeLogoutRequest(alloc: std.mem.Allocator, saml_request_field: []const u8, config: LogoutRequestConfig) LogoutRequestError!LogoutRequestResult {
    return burn.run(burn.consume_burn, LogoutRequestError!LogoutRequestResult, consumeLogoutRequestBody, .{ alloc, saml_request_field, config });
}

fn consumeLogoutRequestBody(alloc: std.mem.Allocator, saml_request_field: []const u8, config: LogoutRequestConfig) LogoutRequestError!LogoutRequestResult {
    const xml_bytes = decodePostField(alloc, saml_request_field) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEncoding,
    };
    defer alloc.free(xml_bytes);
    return consumeLogoutRequestXmlBody(alloc, xml_bytes, .embedded, config);
}

/// Parse + verify an already-decoded `<samlp:LogoutRequest>`. `source` states
/// which binding's trust mechanism already ran — see `SignatureSource`. For
/// the Redirect binding: `decodeRedirectField` the `SAMLRequest` field, call
/// `verifyRedirectSignature` on the (URL-decoded) query parameters yourself,
/// and only on `true` call this with `.redirect_verified`.
pub fn consumeLogoutRequestXml(
    alloc: std.mem.Allocator,
    xml_bytes: []const u8,
    source: SignatureSource,
    config: LogoutRequestConfig,
) LogoutRequestError!LogoutRequestResult {
    return burn.run(burn.consume_burn, LogoutRequestError!LogoutRequestResult, consumeLogoutRequestXmlBody, .{ alloc, xml_bytes, source, config });
}

fn consumeLogoutRequestXmlBody(
    alloc: std.mem.Allocator,
    xml_bytes: []const u8,
    source: SignatureSource,
    config: LogoutRequestConfig,
) LogoutRequestError!LogoutRequestResult {
    var doc = xml.parse(alloc, xml_bytes, untrustedXmlOptions()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedRequest,
    };
    defer doc.deinit();
    const root = doc.root;
    if (!isEl(root, samlp_ns, "LogoutRequest")) return error.NotLogoutRequest;

    // REQUIRED. SAMLProf §4.4.4.1 <LogoutRequest> Usage, verbatim: "The
    // <Issuer> element MUST be present and MUST contain the unique identifier
    // of the requesting entity". (SAMLCore's RequestAbstractType schema has it
    // `minOccurs="0"`, so schema validation alone would not catch omission —
    // the profile is what makes this fail-closed.)
    try checkIssuer(LogoutRequestError, alloc, root, config.idp_entity_id, true);
    if (root.attr("", "Destination")) |dest| {
        if (config.expected_destination) |exp| {
            if (!std.mem.eql(u8, dest, exp)) return error.DestinationMismatch;
        }
    }

    switch (source) {
        .embedded => {
            const sig = childEl(root, xmldsig.ds_ns, "Signature") orelse return error.SignatureMissing;
            var kr = try verifyUnderTrustedKeys(alloc, &doc, sig, .{ .primary = config.idp_key, .additional = config.additional_idp_keys, .allow_weak_sha1 = config.allow_weak_sha1, .id_attr = config.id_attr, .max_c14n_output_len = config.max_c14n_output_len });
            defer kr.res.deinit(alloc);
            if (!try signedTargetMatches(alloc, &doc, &kr.res, root, config.id_attr)) return error.SignatureWrappingDetected;
        },
        .redirect_verified => {},
    }

    const id_val = root.attr("", config.id_attr) orelse return error.MalformedRequest;
    const issue_instant_raw = root.attr("", "IssueInstant") orelse return error.MalformedRequest;
    const issue_instant = try datefmt.parseXsdDateTime(issue_instant_raw);

    var not_on_or_after: ?i64 = null;
    if (root.attr("", "NotOnOrAfter")) |noa| {
        const t = try datefmt.parseXsdDateTime(noa);
        if (config.now_unix -| config.clock_skew_secs >= t) return error.RequestExpired;
        not_on_or_after = t;
    }

    // The NameID may be cleartext or, symmetrically with the Response path, a
    // `<saml:EncryptedID>` — decrypted (opt-in) into its own standalone
    // document, which must outlive extraction below.
    var enc_id_dec: ?Decrypted = null;
    defer if (enc_id_dec) |*d| d.deinit(alloc);
    const name_id_el = nid: {
        if (childEl(root, saml_ns, "NameID")) |nid| break :nid nid;
        if (childEl(root, saml_ns, "EncryptedID")) |enc_id| {
            if (config.sp_decrypt_key == null) return error.EncryptedIdUnsupported;
            var dec = try decryptWrappedElement(LogoutRequestError, alloc, enc_id, config.sp_decrypt_key, config.allow_weak_rsa15, config.decrypt_kek, error.IdDecryptionFailed);
            if (!isEl(dec.doc.root, saml_ns, "NameID")) {
                dec.deinit(alloc);
                return error.IdDecryptionFailed;
            }
            enc_id_dec = dec;
            break :nid enc_id_dec.?.doc.root;
        }
        return error.SubjectMissing;
    };

    var arena = std.heap.ArenaAllocator.init(alloc);
    errdefer arena.deinit();
    const a = arena.allocator();

    var sidx: std.ArrayList([]const u8) = .empty;
    for (root.children) |c| switch (c.content) {
        .element => |el| if (isEl(el, samlp_ns, "SessionIndex")) {
            try sidx.append(a, try dupTrimmedText(a, el));
        },
        else => {},
    };

    // Every arena allocation MUST happen before the struct literal below: the
    // literal copies `arena` BY VALUE into `.arena`, so an allocation made
    // in a LATER field of the same literal (which still runs through `a`,
    // pointing at THIS still-live local `arena`) would land in a buffer the
    // already-copied `.arena` snapshot never learns about — a real leak on
    // the caller's `deinit()`, not merely a style preference.
    const id_owned = try a.dupe(u8, id_val);
    const name_id_owned = try dupTrimmedText(a, name_id_el);
    const name_id_format = try dupAttr(a, name_id_el, "Format");
    const name_id_spq = try dupAttr(a, name_id_el, "SPNameQualifier");
    const session_indexes = try sidx.toOwnedSlice(a);
    const reason = try dupAttr(a, root, "Reason");

    return .{
        .arena = arena,
        .id = id_owned,
        .issue_instant = issue_instant,
        .name_id = name_id_owned,
        .name_id_format = name_id_format,
        .name_id_sp_qualifier = name_id_spq,
        .session_indexes = session_indexes,
        .reason = reason,
        .not_on_or_after = not_on_or_after,
    };
}

// ── LogoutResponse: parse + verify (incoming, reply to an SP-initiated
//    LogoutRequest) ───────────────────────────────────────────────────────────

pub const LogoutResponseConfig = struct {
    idp_entity_id: []const u8,
    idp_key: xmldsig.VerifyKey,
    /// Further trusted IdP keys for certificate rollover — same semantics as
    /// `Config.additional_idp_keys`.
    additional_idp_keys: []const xmldsig.VerifyKey = &.{},
    now_unix: i64,
    clock_skew_secs: i64 = 60,
    allow_weak_sha1: bool = false,
    /// Upper bound, in bytes, on the canonical form `xmldsig` may build while
    /// verifying a signature (applies to `<SignedInfo>` and to every referenced
    /// subtree). Verification runs on an unauthenticated POST, so the sibling's
    /// 64 MiB default is far too generous here: the parse is already capped at
    /// `max_untrusted_elements` (8192) elements, whose canonical form is about
    /// a megabyte, and the shipped fixtures canonicalize to a few KiB. The
    /// default is `default_max_c14n_output_len` (4 MiB), several times the
    /// largest document the element budget alone admits; raise it only for
    /// responses that carry big inline text (e.g. embedded photos in
    /// attributes). Exceeding it fails the signature (`SignatureInvalid`).
    max_c14n_output_len: usize = default_max_c14n_output_len,
    id_attr: []const u8 = "ID",
    expected_destination: ?[]const u8 = null,
    /// The `ID` of the `LogoutRequest` this SP sent; the response's
    /// `InResponseTo` MUST equal it.
    expected_in_response_to: []const u8,
};

pub const LogoutResponseError = error{
    InvalidEncoding,
    MalformedResponse,
    NotLogoutResponse,
    IssuerMismatch,
    /// No `<saml:Issuer>` on the `<LogoutResponse>`. SAMLProf §4.4.4.2: "The
    /// `<Issuer>` element MUST be present and MUST contain the unique
    /// identifier of the responding entity."
    IssuerMissing,
    DestinationMismatch,
    SignatureMissing,
    SignatureInvalid,
    SignatureWrappingDetected,
    InResponseToMismatch,
    /// The top-level `<samlp:StatusCode>` was not
    /// `urn:oasis:names:tc:SAML:2.0:status:Success` — checked explicitly, never
    /// assumed. See `LogoutResponseResult.second_level_status_code` for the
    /// nested code some responders use to signal e.g. `PartialLogout` on an
    /// otherwise-successful top-level status.
    StatusNotSuccess,
    InvalidDateTime,
} || std.mem.Allocator.Error;

pub const LogoutResponseResult = struct {
    arena: std.heap.ArenaAllocator,
    id: []const u8,
    issue_instant: i64,
    in_response_to: ?[]const u8,
    /// The top-level status code — always the Success URI by construction
    /// (anything else is `error.StatusNotSuccess`).
    status_code: []const u8,
    /// A NESTED `<samlp:StatusCode>` inside the top-level one, if present
    /// (e.g. `urn:oasis:names:tc:SAML:2.0:status:PartialLogout`) — the caller
    /// MUST inspect this to detect a partial logout despite an overall Success.
    second_level_status_code: ?[]const u8,
    status_message: ?[]const u8,

    pub fn deinit(self: *LogoutResponseResult) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

/// Consume a POST-binding `SAMLResponse` form field carrying a
/// `LogoutResponse` (`.embedded`).
pub fn consumeLogoutResponse(alloc: std.mem.Allocator, saml_response_field: []const u8, config: LogoutResponseConfig) LogoutResponseError!LogoutResponseResult {
    const xml_bytes = decodePostField(alloc, saml_response_field) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidEncoding,
    };
    defer alloc.free(xml_bytes);
    return consumeLogoutResponseXml(alloc, xml_bytes, .embedded, config);
}

/// Parse + verify an already-decoded `<samlp:LogoutResponse>`. See
/// `consumeLogoutRequestXml`'s doc comment for how `source` relates to the two
/// bindings.
pub fn consumeLogoutResponseXml(
    alloc: std.mem.Allocator,
    xml_bytes: []const u8,
    source: SignatureSource,
    config: LogoutResponseConfig,
) LogoutResponseError!LogoutResponseResult {
    var doc = xml.parse(alloc, xml_bytes, untrustedXmlOptions()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    defer doc.deinit();
    const root = doc.root;
    if (!isEl(root, samlp_ns, "LogoutResponse")) return error.NotLogoutResponse;

    // REQUIRED. SAMLProf §4.4.4.2 <LogoutResponse> Usage, verbatim: "The
    // <Issuer> element MUST be present and MUST contain the unique identifier
    // of the responding entity".
    try checkIssuer(LogoutResponseError, alloc, root, config.idp_entity_id, true);
    if (root.attr("", "Destination")) |dest| {
        if (config.expected_destination) |exp| {
            if (!std.mem.eql(u8, dest, exp)) return error.DestinationMismatch;
        }
    }
    const irt = root.attr("", "InResponseTo") orelse return error.InResponseToMismatch;
    if (!std.mem.eql(u8, irt, config.expected_in_response_to)) return error.InResponseToMismatch;

    switch (source) {
        .embedded => {
            const sig = childEl(root, xmldsig.ds_ns, "Signature") orelse return error.SignatureMissing;
            var kr = try verifyUnderTrustedKeys(alloc, &doc, sig, .{ .primary = config.idp_key, .additional = config.additional_idp_keys, .allow_weak_sha1 = config.allow_weak_sha1, .id_attr = config.id_attr, .max_c14n_output_len = config.max_c14n_output_len });
            defer kr.res.deinit(alloc);
            if (!try signedTargetMatches(alloc, &doc, &kr.res, root, config.id_attr)) return error.SignatureWrappingDetected;
        },
        .redirect_verified => {},
    }

    const status = childEl(root, samlp_ns, "Status") orelse return error.MalformedResponse;
    const status_code_el = childEl(status, samlp_ns, "StatusCode") orelse return error.MalformedResponse;
    const code = status_code_el.attr("", "Value") orelse return error.MalformedResponse;
    if (!std.mem.eql(u8, code, status_success)) return error.StatusNotSuccess;

    const id_val = root.attr("", config.id_attr) orelse return error.MalformedResponse;
    const issue_instant_raw = root.attr("", "IssueInstant") orelse return error.MalformedResponse;
    const issue_instant = try datefmt.parseXsdDateTime(issue_instant_raw);

    var arena = std.heap.ArenaAllocator.init(alloc);
    errdefer arena.deinit();
    const a = arena.allocator();

    var second_level: ?[]const u8 = null;
    if (childEl(status_code_el, samlp_ns, "StatusCode")) |nested| {
        if (nested.attr("", "Value")) |v| second_level = try a.dupe(u8, v);
    }
    var status_message: ?[]const u8 = null;
    if (childEl(status, samlp_ns, "StatusMessage")) |sm| status_message = try dupTrimmedText(a, sm);

    // See the identical comment in `consumeLogoutRequestXml`: every arena
    // allocation must happen BEFORE the struct literal, not inline within it
    // alongside `.arena = arena` (which copies the arena by value at that
    // point in evaluation) — otherwise a later field's allocation lands in a
    // buffer the copied `.arena` snapshot never learns about, leaking it.
    const id_owned = try a.dupe(u8, id_val);
    const in_response_to_owned = try a.dupe(u8, irt);
    const status_code_owned = try a.dupe(u8, code);

    return .{
        .arena = arena,
        .id = id_owned,
        .issue_instant = issue_instant,
        .in_response_to = in_response_to_owned,
        .status_code = status_code_owned,
        .second_level_status_code = second_level,
        .status_message = status_message,
    };
}

// ── Artifact binding (SAML Bindings §3.6) — message layer only ──────────────
//
// The `SAMLart` artifact format (type code, endpoint index, SourceID,
// MessageHandle) and the `ArtifactResolve`/`ArtifactResponse` SOAP payloads.
//
// The boundary: the back-channel resolution step is an HTTP round trip to the
// IdP's ArtifactResolutionService (typically over mutual TLS) — this is a
// LIBRARY, not an HTTP client, so PERFORMING that call is explicitly NOT this
// module's job, the same way `saml` elsewhere hands back DER/endpoints for the
// caller to dereference rather than doing I/O itself. `buildArtifactResolveSoap`
// constructs the request bytes; the caller sends them and gets a response body;
// `consumeArtifactResponseSoap` parses, verifies, and extracts the enclosed
// message from that response body.

const artifact_type_code: u16 = 0x0004; // SAML 2.0's only defined artifact type

pub const Artifact = struct {
    endpoint_index: u16,
    /// Identifies the artifact issuer. Conventionally (not mandatorily) SHA-1
    /// of its entityID — see `sourceIdFromEntityId` — the `SAMLart` FORMAT
    /// itself only mandates the length, not the derivation.
    source_id: [20]u8,
    /// A unique-per-artifact correlation handle. NO RNG here (this module's
    /// standing "no RNG, no clock" rule — see `AuthnRequestOptions`): the
    /// caller generates this securely (CSPRNG, 20 bytes) and is responsible
    /// for its uniqueness.
    message_handle: [20]u8,
};

/// SHA-1 of an entityID — the conventional (not mandatory) derivation of
/// `Artifact.source_id` (SAML Bindings §3.6.2.1).
pub fn sourceIdFromEntityId(entity_id: []const u8) [20]u8 {
    var out: [20]u8 = undefined;
    std.crypto.hash.Sha1.hash(entity_id, &out, .{});
    return out;
}

/// The raw 44-octet `SAMLart` wire format: 2-byte TypeCode (big-endian, always
/// `0x0004`) + 2-byte EndpointIndex (big-endian) + 20-byte SourceID + 20-byte
/// MessageHandle.
pub fn encodeArtifact(a: Artifact) [44]u8 {
    var out: [44]u8 = undefined;
    std.mem.writeInt(u16, out[0..2], artifact_type_code, .big);
    std.mem.writeInt(u16, out[2..4], a.endpoint_index, .big);
    @memcpy(out[4..24], &a.source_id);
    @memcpy(out[24..44], &a.message_handle);
    return out;
}

/// Base64 of `encodeArtifact` — the `SAMLart` query/form FIELD VALUE, and the
/// text content of `<samlp:Artifact>` in an `ArtifactResolve`.
pub fn encodeArtifactBase64(alloc: std.mem.Allocator, a: Artifact) std.mem.Allocator.Error![]u8 {
    const raw = encodeArtifact(a);
    return base64EncodeAlloc(alloc, &raw);
}

pub const ArtifactDecodeError = error{
    /// Not exactly 44 octets (or not valid base64, for the `*Base64` form).
    InvalidArtifact,
    /// Decoded to 44 octets, but the TypeCode was not `0x0004` — the only
    /// artifact type SAML 2.0 defines.
    UnsupportedTypeCode,
};

/// Decode the raw 44-octet `SAMLart` format. See `Artifact`.
pub fn decodeArtifact(raw: []const u8) ArtifactDecodeError!Artifact {
    if (raw.len != 44) return error.InvalidArtifact;
    const type_code = std.mem.readInt(u16, raw[0..2], .big);
    if (type_code != artifact_type_code) return error.UnsupportedTypeCode;
    const endpoint_index = std.mem.readInt(u16, raw[2..4], .big);
    var source_id: [20]u8 = undefined;
    @memcpy(&source_id, raw[4..24]);
    var message_handle: [20]u8 = undefined;
    @memcpy(&message_handle, raw[24..44]);
    return .{ .endpoint_index = endpoint_index, .source_id = source_id, .message_handle = message_handle };
}

/// Base64-decode then `decodeArtifact` — the inverse of `encodeArtifactBase64`.
pub fn decodeArtifactBase64(alloc: std.mem.Allocator, field: []const u8) (ArtifactDecodeError || std.mem.Allocator.Error)!Artifact {
    const raw = decodeBase64(alloc, field) catch return error.InvalidArtifact;
    defer alloc.free(raw);
    return decodeArtifact(raw);
}

pub const ArtifactResolveOptions = struct {
    id: []const u8,
    issue_instant: []const u8,
    issuer: []const u8,
    destination: ?[]const u8 = null,
    /// From `encodeArtifactBase64` — the exact artifact the SP received.
    artifact_b64: []const u8,
    sign_with: ?SigningKey = null,
};

/// Build a SOAP-wrapped `<samlp:ArtifactResolve>` — the SP's back-channel
/// request BODY. Sending it (HTTP POST to the IdP's
/// ArtifactResolutionService) is the caller's job.
pub fn buildArtifactResolveSoap(alloc: std.mem.Allocator, opts: ArtifactResolveOptions) ProtocolMessageBuildError![]u8 {
    var open: std.ArrayList(u8) = .empty;
    errdefer open.deinit(alloc);
    try open.appendSlice(alloc, "<samlp:ArtifactResolve xmlns:samlp=\"");
    try open.appendSlice(alloc, samlp_ns);
    try open.appendSlice(alloc, "\" xmlns:saml=\"");
    try open.appendSlice(alloc, saml_ns);
    try open.appendSlice(alloc, "\" ID=\"");
    try appendAttrEscaped(alloc, &open, opts.id);
    try open.appendSlice(alloc, "\" Version=\"2.0\" IssueInstant=\"");
    try appendAttrEscaped(alloc, &open, opts.issue_instant);
    try open.appendSlice(alloc, "\"");
    if (opts.destination) |d| {
        try open.appendSlice(alloc, " Destination=\"");
        try appendAttrEscaped(alloc, &open, d);
        try open.appendSlice(alloc, "\"");
    }
    try open.appendSlice(alloc, ">");

    var issuer_buf: std.ArrayList(u8) = .empty;
    errdefer issuer_buf.deinit(alloc);
    try issuer_buf.appendSlice(alloc, "<saml:Issuer>");
    try appendTextEscaped(alloc, &issuer_buf, opts.issuer);
    try issuer_buf.appendSlice(alloc, "</saml:Issuer>");

    var rest: std.ArrayList(u8) = .empty;
    errdefer rest.deinit(alloc);
    try rest.appendSlice(alloc, "<samlp:Artifact>");
    try appendTextEscaped(alloc, &rest, opts.artifact_b64);
    try rest.appendSlice(alloc, "</samlp:Artifact>");

    const root_open = try open.toOwnedSlice(alloc);
    defer alloc.free(root_open);
    const issuer_xml = try issuer_buf.toOwnedSlice(alloc);
    defer alloc.free(issuer_xml);
    const rest_xml = try rest.toOwnedSlice(alloc);
    defer alloc.free(rest_xml);

    const inner = if (opts.sign_with) |key|
        try signProtocolMessage(alloc, root_open, issuer_xml, rest_xml, "</samlp:ArtifactResolve>", opts.id, key)
    else
        try alloc.print("{s}{s}{s}</samlp:ArtifactResolve>", .{ root_open, issuer_xml, rest_xml });
    defer alloc.free(inner);

    return alloc.print("<soap:Envelope xmlns:soap=\"{s}\"><soap:Body>{s}</soap:Body></soap:Envelope>", .{ soap_ns, inner });
}

pub const ArtifactResponseConfig = struct {
    idp_entity_id: []const u8,
    idp_key: xmldsig.VerifyKey,
    /// Further trusted IdP keys for certificate rollover — same semantics as
    /// `Config.additional_idp_keys`.
    additional_idp_keys: []const xmldsig.VerifyKey = &.{},
    now_unix: i64,
    clock_skew_secs: i64 = 60,
    allow_weak_sha1: bool = false,
    /// Upper bound, in bytes, on the canonical form `xmldsig` may build while
    /// verifying a signature (applies to `<SignedInfo>` and to every referenced
    /// subtree). Verification runs on an unauthenticated POST, so the sibling's
    /// 64 MiB default is far too generous here: the parse is already capped at
    /// `max_untrusted_elements` (8192) elements, whose canonical form is about
    /// a megabyte, and the shipped fixtures canonicalize to a few KiB. The
    /// default is `default_max_c14n_output_len` (4 MiB), several times the
    /// largest document the element budget alone admits; raise it only for
    /// responses that carry big inline text (e.g. embedded photos in
    /// attributes). Exceeding it fails the signature (`SignatureInvalid`).
    max_c14n_output_len: usize = default_max_c14n_output_len,
    id_attr: []const u8 = "ID",
    expected_destination: ?[]const u8 = null,
    /// The `ID` of the `ArtifactResolve` this SP sent.
    expected_in_response_to: []const u8,
};

pub const ArtifactResponseError = error{
    MalformedSoap,
    NotArtifactResponse,
    IssuerMismatch,
    /// No `<saml:Issuer>` on the `<ArtifactResponse>`. SAMLProf §5.4.2: "The
    /// `<Issuer>` element MUST be present and MUST contain the unique
    /// identifier of the artifact issuer."
    IssuerMissing,
    DestinationMismatch,
    SignatureMissing,
    SignatureInvalid,
    SignatureWrappingDetected,
    InResponseToMismatch,
    StatusNotSuccess,
    /// The `ArtifactResponse` carried no enclosed message element (a
    /// legitimate outcome — e.g. the artifact had already been resolved once,
    /// or was unknown/expired at the IdP — the caller decides how to react).
    NoEnclosedMessage,
} || std.mem.Allocator.Error;

pub const ArtifactResponseResult = struct {
    /// The enclosed protocol message (e.g. `<samlp:Response>` or
    /// `<samlp:LogoutResponse>`), re-serialized via Exclusive C14N into a
    /// self-contained, standalone document — safe to re-parse and hand to
    /// `consumeResponseXml`/`consumeLogoutResponseXml`/etc., which perform
    /// their OWN full signature/condition verification independently.
    ///
    /// ⚠ A1 audit F12: an embedded signature inside the enclosed message
    /// (over ITS OWN content) survives this extraction ONLY IF that inner
    /// signature ALSO used Exclusive C14N for its own digest/SignedInfo
    /// canonicalization — the case every IdP this module has been tested
    /// against uses, and what SAML deployment profiles recommend precisely
    /// to avoid this class of problem. It does NOT survive if the inner
    /// signature used plain (inclusive) C14N: inclusive C14N of a subtree
    /// renders every namespace in scope, including ones declared only on an
    /// ANCESTOR outside the subtree (e.g. `<ArtifactResponse>` or
    /// `<soap:Envelope>`), and extraction removes that ancestor — so the
    /// re-serialized bytes differ and the inner digest no longer matches.
    /// Reproduced directly: `test_artifact.zig`'s "exclusive-C14N extraction
    /// breaks an inner signature that used INCLUSIVE C14N" mints a legitimate
    /// inclusive-C14N inner signature (valid pre-extraction, confirmed) and
    /// shows it fails `xmldsig.verify` after this exact extraction call.
    /// Owned by the caller.
    enclosed_message_xml: []u8,

    pub fn deinit(self: *ArtifactResponseResult, alloc: std.mem.Allocator) void {
        alloc.free(self.enclosed_message_xml);
        self.* = undefined;
    }
};

/// Parse + verify a SOAP-wrapped `<samlp:ArtifactResponse>` (the IdP's
/// back-channel reply to `buildArtifactResolveSoap`) and extract the enclosed
/// message. The `ArtifactResponse`'s OWN `<ds:Signature>` is REQUIRED and
/// pointer-pinned exactly like every other message this module verifies (no
/// optional-signature downgrade) — verifying it authenticates every byte
/// inside via the enveloped transform, including the enclosed message.
pub fn consumeArtifactResponseSoap(alloc: std.mem.Allocator, soap_xml: []const u8, config: ArtifactResponseConfig) ArtifactResponseError!ArtifactResponseResult {
    var doc = xml.parse(alloc, soap_xml, untrustedXmlOptions()) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedSoap,
    };
    defer doc.deinit();

    if (!isEl(doc.root, soap_ns, "Envelope")) return error.MalformedSoap;
    const body = childEl(doc.root, soap_ns, "Body") orelse return error.MalformedSoap;
    const root = firstChildElement(body) orelse return error.MalformedSoap;
    if (!isEl(root, samlp_ns, "ArtifactResponse")) return error.NotArtifactResponse;

    // REQUIRED. SAMLProf §5.4.2 <ArtifactResponse> Usage, verbatim: "The
    // <Issuer> element MUST be present and MUST contain the unique identifier
    // of the artifact issuer".
    try checkIssuer(ArtifactResponseError, alloc, root, config.idp_entity_id, true);
    if (root.attr("", "Destination")) |dest| {
        if (config.expected_destination) |exp| {
            if (!std.mem.eql(u8, dest, exp)) return error.DestinationMismatch;
        }
    }
    const irt = root.attr("", "InResponseTo") orelse return error.InResponseToMismatch;
    if (!std.mem.eql(u8, irt, config.expected_in_response_to)) return error.InResponseToMismatch;

    const sig = childEl(root, xmldsig.ds_ns, "Signature") orelse return error.SignatureMissing;
    var kr = try verifyUnderTrustedKeys(alloc, &doc, sig, .{ .primary = config.idp_key, .additional = config.additional_idp_keys, .allow_weak_sha1 = config.allow_weak_sha1, .id_attr = config.id_attr, .max_c14n_output_len = config.max_c14n_output_len });
    defer kr.res.deinit(alloc);
    if (!try signedTargetMatches(alloc, &doc, &kr.res, root, config.id_attr)) return error.SignatureWrappingDetected;

    const status = childEl(root, samlp_ns, "Status") orelse return error.MalformedSoap;
    const status_code_el = childEl(status, samlp_ns, "StatusCode") orelse return error.MalformedSoap;
    const code = status_code_el.attr("", "Value") orelse return error.MalformedSoap;
    if (!std.mem.eql(u8, code, status_success)) return error.StatusNotSuccess;

    const enclosed = findEnclosedMessage(root) orelse return error.NoEnclosedMessage;
    // Same new error as at the signing site: a document nested past `c14n`'s
    // depth bound is one this module cannot serialize, which for an inbound
    // artifact response is a malformed SOAP envelope as far as the caller is
    // concerned.
    const enclosed_xml = xmldsig.c14n.canonicalize(alloc, enclosed, .{ .mode = .exclusive }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MaxDepthExceeded, error.OutputTooLarge => return error.MalformedSoap,
    };
    return .{ .enclosed_message_xml = enclosed_xml };
}

fn firstChildElement(parent: *const xml.Element) ?*xml.Element {
    for (parent.children) |c| switch (c.content) {
        .element => |el| return el,
        else => {},
    };
    return null;
}

/// The `ArtifactResponse`'s payload: the first child that is none of
/// `Issuer`/`Signature`/`Status`/`Extensions` — whatever protocol message
/// (`Response`, `LogoutResponse`, ...) the IdP resolved the artifact to.
fn findEnclosedMessage(root: *const xml.Element) ?*xml.Element {
    for (root.children) |c| switch (c.content) {
        .element => |el| {
            if (isEl(el, saml_ns, "Issuer")) continue;
            if (isEl(el, xmldsig.ds_ns, "Signature")) continue;
            if (isEl(el, samlp_ns, "Status")) continue;
            if (isEl(el, samlp_ns, "Extensions")) continue;
            return el;
        },
        else => {},
    };
    return null;
}

fn base64EncodeAlloc(alloc: std.mem.Allocator, data: []const u8) std.mem.Allocator.Error![]u8 {
    const enc = std.base64.standard.Encoder;
    const out = try alloc.alloc(u8, enc.calcSize(data.len));
    _ = enc.encode(out, data);
    return out;
}

// ── small helpers ────────────────────────────────────────────────────────────

fn isEl(el: *const xml.Element, uri: []const u8, local: []const u8) bool {
    return std.mem.eql(u8, el.uri, uri) and std.mem.eql(u8, el.local, local);
}

/// First direct child element with the given (uri, local).
fn childEl(parent: *const xml.Element, uri: []const u8, local: []const u8) ?*xml.Element {
    for (parent.children) |c| switch (c.content) {
        .element => |el| if (isEl(el, uri, local)) return el,
        else => {},
    };
    return null;
}

fn textAlloc(alloc: std.mem.Allocator, el: *const xml.Element) std.mem.Allocator.Error![]u8 {
    return el.textContent(alloc);
}

/// Check `<saml:Issuer>` on `el` against the configured IdP entityID.
///
/// **`required = true` is the whole point of this helper.** Every one of these
/// checks used to be spelled `if (childEl(root, saml_ns, "Issuer")) |iss| { … }`,
/// i.e. *opt-out by omission*: deleting the element skipped the
/// `idp_entity_id` comparison entirely instead of failing. Where the profile
/// mandates the element, absence must be `IssuerMissing`, never a pass.
///
/// The `E` parameter carries the caller's error set so each consumer keeps its
/// own typed errors; every one of them contains `IssuerMissing`,
/// `IssuerMismatch` and `OutOfMemory`.
fn checkIssuer(
    comptime E: type,
    alloc: std.mem.Allocator,
    el: *const xml.Element,
    expected: []const u8,
    comptime required: bool,
) E!void {
    const iss = childEl(el, saml_ns, "Issuer") orelse {
        if (required) return error.IssuerMissing;
        return;
    };
    const t = try textAlloc(alloc, iss);
    defer alloc.free(t);
    if (!std.mem.eql(u8, trim(t), expected)) return error.IssuerMismatch;
}

fn trim(s: []const u8) []const u8 {
    return std.mem.trim(u8, s, " \t\r\n");
}

fn dupTrimmedText(a: std.mem.Allocator, el: *const xml.Element) std.mem.Allocator.Error![]const u8 {
    const t = try el.textContent(a);
    defer a.free(t);
    return a.dupe(u8, trim(t));
}

fn dupAttr(a: std.mem.Allocator, el: *const xml.Element, name: []const u8) std.mem.Allocator.Error!?[]const u8 {
    if (el.attr("", name)) |v| return try a.dupe(u8, v);
    return null;
}

/// Decode standard base64, tolerating embedded ASCII whitespace/newlines.
/// Delegates to `xmldsig` (already a dependency) so the two modules cannot
/// drift on what counts as decodable.
fn decodeBase64(alloc: std.mem.Allocator, text: []const u8) ![]u8 {
    return xmldsig.base64DecodeLenient(alloc, text);
}

fn appendAttrEscaped(alloc: std.mem.Allocator, w: *std.ArrayList(u8), s: []const u8) std.mem.Allocator.Error!void {
    for (s) |c| switch (c) {
        '&' => try w.appendSlice(alloc, "&amp;"),
        '<' => try w.appendSlice(alloc, "&lt;"),
        '>' => try w.appendSlice(alloc, "&gt;"),
        '"' => try w.appendSlice(alloc, "&quot;"),
        else => try w.append(alloc, c),
    };
}

fn appendTextEscaped(alloc: std.mem.Allocator, w: *std.ArrayList(u8), s: []const u8) std.mem.Allocator.Error!void {
    for (s) |c| switch (c) {
        '&' => try w.appendSlice(alloc, "&amp;"),
        '<' => try w.appendSlice(alloc, "&lt;"),
        '>' => try w.appendSlice(alloc, "&gt;"),
        else => try w.append(alloc, c),
    };
}

// ── xsd:dateTime → Unix seconds ──────────────────────────────────────────────
//
// `datefmt.parseXsdDateTime` parses the SAML/xsd forms:
// `YYYY-MM-DDThh:mm:ss(.frac)?(Z|±hh:mm)?`. This used to be a hand-duplicated
// copy living in this file; it had already drifted once, accepting days that
// do not exist in their month (`2024-02-31` parsed as `2024-03-02`), silently
// extending a `NotOnOrAfter` validity window by up to three days (fixed
// `eb3edc6`). Sharing the civil-calendar core with `datefmt` (which every
// call site below still gets via `error{InvalidDateTime}` widening into its
// own `ConsumeError`/etc.) is what keeps that class of bug from recurring.

// ── tests ────────────────────────────────────────────────────────────────────

test {
    _ = @import("fuzz_test.zig");
    _ = @import("test_xsw.zig");
    _ = @import("test_fixture.zig");
    _ = @import("test_encrypted.zig");
    _ = @import("test_encrypted_external.zig");
    _ = @import("test_sign.zig");
    _ = @import("test_encrypted_id_attr.zig");
    _ = @import("test_hok.zig");
    _ = @import("test_hok_keyvalue.zig");
    _ = @import("test_hok_crossform.zig");
    _ = @import("test_eidas.zig");
    _ = @import("test_slo.zig");
    _ = @import("test_redirect_binding.zig");
    _ = @import("test_artifact.zig");
    _ = @import("test_issuer.zig");
    _ = @import("test_multins.zig");
    _ = @import("test_response_sig.zig");
    _ = @import("test_multikey.zig");
    _ = @import("test_metadata.zig");
    _ = @import("test_metadata_aggregate.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("stackprobe2_test.zig");
    _ = @import("test_sweep.zig");
    _ = @import("test_mutants.zig");
    _ = @import("test_mutants_proto.zig");
    _ = @import("test_mutants_enc.zig");
}

const testing = std.testing;

test "buildAuthnRequest: well-formed, parses back, carries the fields" {
    const req = try buildAuthnRequest(testing.allocator, .{
        .id = "_req123",
        .issue_instant = "2024-06-01T12:00:00Z",
        .issuer = "https://sp.example.org/metadata",
        .acs_url = "https://sp.example.org/acs",
        .destination = "https://idp.example.org/sso",
        .name_id_format = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
    });
    defer testing.allocator.free(req);

    var doc = try xml.parse(testing.allocator, req, .{});
    defer doc.deinit();
    try testing.expect(isEl(doc.root, samlp_ns, "AuthnRequest"));
    try testing.expectEqualStrings("_req123", doc.root.attr("", "ID").?);
    try testing.expectEqualStrings("https://sp.example.org/acs", doc.root.attr("", "AssertionConsumerServiceURL").?);
    try testing.expectEqualStrings("https://idp.example.org/sso", doc.root.attr("", "Destination").?);
    const issuer = childEl(doc.root, saml_ns, "Issuer").?;
    const it = try issuer.textContent(testing.allocator);
    defer testing.allocator.free(it);
    try testing.expectEqualStrings("https://sp.example.org/metadata", it);
    const nidp = childEl(doc.root, samlp_ns, "NameIDPolicy").?;
    try testing.expectEqualStrings("true", nidp.attr("", "AllowCreate").?);
}

test "decodeRedirectField: raw-DEFLATE + base64 round-trips" {
    const alloc = testing.allocator;
    const msg = "<samlp:AuthnRequest ID=\"_x\"/>";
    // Produce the Redirect encoding: raw DEFLATE then base64.
    var aw = try std.Io.Writer.Allocating.initCapacity(alloc, 256);
    defer aw.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&aw.writer, &window, .raw, .default);
    try comp.writer.writeAll(msg);
    try comp.finish();
    const deflated = aw.writer.buffered();

    const enc = std.base64.standard.Encoder;
    const b64 = try alloc.alloc(u8, enc.calcSize(deflated.len));
    defer alloc.free(b64);
    const field = enc.encode(b64, deflated);

    const decoded = try decodeRedirectField(alloc, field);
    defer alloc.free(decoded);
    try testing.expectEqualStrings(msg, decoded);
}

test "decodeRedirectField: a DEFLATE stream cut short is a typed error, not a std flate panic" {
    // std 0.16 `flate.Decompress` reaches `unreachable` (`tossBitsShort`)
    // when its input ends inside a block; every prefix of a real stream.
    const alloc = testing.allocator;
    var msg: [1200]u8 = undefined;
    for (&msg, 0..) |*b, i| b.* = "<samlp:AuthnRequest ID=\"_"[i % 25] ^ @as(u8, @truncate(i *% 2654435761 >> 13 & 1));
    var aw = try std.Io.Writer.Allocating.initCapacity(alloc, 256);
    defer aw.deinit();
    var window: [std.compress.flate.max_window_len]u8 = undefined;
    var comp = try std.compress.flate.Compress.init(&aw.writer, &window, .raw, .default);
    try comp.writer.writeAll(&msg);
    try comp.finish();
    const deflated = aw.writer.buffered();

    const enc = std.base64.standard.Encoder;
    const b64 = try alloc.alloc(u8, enc.calcSize(deflated.len));
    defer alloc.free(b64);
    for (1..deflated.len) |n| {
        const field = enc.encode(b64, deflated[0..n]);
        if (decodeRedirectField(alloc, field)) |decoded| {
            defer alloc.free(decoded);
            // Only the final block's tail bits lost: the right message.
            try testing.expectEqualStrings(&msg, decoded);
        } else |err| try testing.expectEqual(error.InvalidEncoding, err);
    }
}

test "decodeRedirectField: malformed base64/inflate is a typed error" {
    try testing.expectError(error.InvalidEncoding, decodeRedirectField(testing.allocator, "!!!not-base64!!!"));
}

test "parseIdpMetadata: endpoints + signing cert DER (untrusted)" {
    const md =
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\"" ++
        " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"https://idp.example.org/saml\">" ++
        "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">" ++
        "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data>" ++
        "<ds:X509Certificate>SGVsbG8=</ds:X509Certificate>" ++ // base64("Hello")
        "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" ++
        "<md:KeyDescriptor use=\"encryption\"><ds:KeyInfo><ds:X509Data>" ++
        "<ds:X509Certificate>d29ybGQ=</ds:X509Certificate>" ++ // must be skipped
        "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" ++
        "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.example.org/sso\"/>" ++
        "</md:IDPSSODescriptor></md:EntityDescriptor>";
    var m = try parseIdpMetadata(testing.allocator, md);
    defer m.deinit();
    try testing.expectEqualStrings("https://idp.example.org/saml", m.entity_id);
    try testing.expectEqual(@as(usize, 1), m.sso_endpoints.len);
    try testing.expectEqualStrings("https://idp.example.org/sso", m.sso_endpoints[0].location);
    // Only the signing descriptor's cert is returned, as raw DER bytes.
    try testing.expectEqual(@as(usize, 1), m.signing_certs_der.len);
    try testing.expectEqualStrings("Hello", m.signing_certs_der[0]);
}

// ── fuzz: HTTP-binding field decode + IdP metadata parse, never panics ─────
//
// `decodePostField`/`decodeRedirectField` run on the `SAMLResponse` query/
// form field of an inbound HTTP request — base64 (POST binding) or
// base64+raw-DEFLATE (Redirect binding), both fully attacker-controlled
// before any XML signature has been checked. `parseIdpMetadata` runs on a
// metadata document fetched from (or forwarded by) an IdP, which this
// module's own doc calls out as untrusted (certs come back as raw DER,
// "never parsed here" — this file just has to survive hostile XML shape).

/// A base64 POST-binding field carrying a real `<samlp:Response/>`, plus the
/// refusals. Written at comptime because `decodePostField` accepts nothing a
/// byte draw is likely to produce.
const field_seeds = [_][]const u8{
    testkit.fuzz.seed("PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46b2FzaXM6bmFtZXM6dGM6U0FNTDoyLjA6cHJvdG9jb2wiLz4="),
    // The same, line-wrapped the way an IdP emits it and a browser forwards
    // it — the leniency `base64DecodeLenient` exists for.
    testkit.fuzz.seed("PHNhbWxwOlJlc3BvbnNlIHhtbG5zOnNhbWxwPSJ1cm46b2FzaXM6\r\nbmFtZXM6dGM6U0FNTDoyLjA6cHJvdG9jb2wiLz4=\n"),
    // ⛔ A corpus of refusals only exercises the refusal path, so the Redirect
    // binding gets a real one too: base64(raw-DEFLATE("<samlp:AuthnRequest
    // ID=\"_x\"/>")), the exact encoding the round-trip test above builds.
    // Written after the guard measured `redirect_ok == 0` over the first draft.
    testkit.fuzz.seed("sylOzM0psHIsLcnIC0otLE0tLlHwdLFViq9Q0rcDAA=="),
    testkit.fuzz.seed("!!!not-base64!!!"), // the typed-error case the tests above pin
    testkit.fuzz.seed("PHNhbWxwOlJlc3BvbnNl"), // valid base64, not a complete document
    testkit.fuzz.seed("A"), // one base64 character: an impossible length
    testkit.fuzz.seed("===="), // padding only
    testkit.fuzz.seed(""), // the input these targets used to run for ever
};

const fz = @import("fuzz_test.zig");
const FieldMark = fz.Marker(enum { post_ok, redirect_ok, rejected });
const IdpMark = fz.Marker(enum { rejected, parsed, with_endpoint, with_cert, mangled });

test "fuzz: decodePostField/decodeRedirectField never panic on arbitrary bytes" {
    try testing.fuzz({}, fuzzDecodeFieldsSmith, .{ .corpus = &field_seeds });
}

test "fuzz driver: SAML_FUZZ (fields)" {
    try fz.fuzz_driver.run(fuzzDecodeFields, .{ .prefix = "SAML_FUZZ", .name = "fields" });
}

test "fuzz harness: 400 seeds of the binding-field decoders in every test run, and they get everywhere" {
    try FieldMark.reach(fuzzDecodeFields, "saml-fields", 400);
}

fn fuzzDecodeFieldsSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecodeFields(std.testing.Smith, smith, testing.allocator);
}

fn fuzzDecodeFields(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [256]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length: the
    // latter drew `len == 0` on every input this target ever ran outside
    // `--fuzz` (a ranged draw needs eight octets and `bytes` had eaten them),
    // so both decoders were handed `""` every round.
    const len: usize = fz.drawInput(S, smith, &buf, &field_seeds);
    const field = buf[0..len];

    var ok = false;
    if (decodePostField(gpa, field)) |d| {
        gpa.free(d);
        FieldMark.mark(.post_ok);
        ok = true;
    } else |_| {}
    if (decodeRedirectField(gpa, field)) |d| {
        gpa.free(d);
        FieldMark.mark(.redirect_ok);
        ok = true;
    } else |_| {}
    if (!ok) FieldMark.mark(.rejected);
}

test "corpus: the binding-field seeds reach both decoders, and the counts are pinned" {
    var nonempty: usize = 0;
    var post_ok: usize = 0;
    var redirect_ok: usize = 0;
    // The number an empty replay cannot produce: decoded XML octets.
    var octets: usize = 0;
    for (field_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (decodePostField(testing.allocator, buf[0..len])) |d| {
            defer testing.allocator.free(d);
            post_ok += 1;
            octets += d.len;
        } else |_| {}
        if (decodeRedirectField(testing.allocator, buf[0..len])) |d| {
            testing.allocator.free(d);
            redirect_ok += 1;
        } else |_| {}
    }
    try testing.expectEqual(field_seeds.len - 1, nonempty); // all but the empty field
    try testing.expectEqual(@as(usize, 5), post_ok);
    try testing.expectEqual(@as(usize, 1), redirect_ok);
    try testing.expectEqual(@as(usize, 182), octets);
}

/// ⛔ 512 was too small for the module's OWN reference document: the metadata
/// in `test "parseIdpMetadata: endpoints + signing cert DER (untrusted)"` is
/// **718 octets**. A seed longer than the buffer does not arrive truncated, it
/// reads back EMPTY (`Smith.slice` checks the declared length against
/// `rangeAtMost(0, buf.len)` and falls back to the range minimum), so the only
/// complete IdP metadata this module owns could never have passed through its
/// own harness. Raised to 2048.
const idp_metadata_buf_len = 2048;

const idp_metadata =
    "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\"" ++
    " xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" entityID=\"https://idp.example.org/saml\">" ++
    "<md:IDPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\">" ++
    "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo><ds:X509Data>" ++
    "<ds:X509Certificate>SGVsbG8=</ds:X509Certificate>" ++
    "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" ++
    "<md:KeyDescriptor use=\"encryption\"><ds:KeyInfo><ds:X509Data>" ++
    "<ds:X509Certificate>d29ybGQ=</ds:X509Certificate>" ++
    "</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>" ++
    "<md:SingleSignOnService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://idp.example.org/sso\"/>" ++
    "</md:IDPSSODescriptor></md:EntityDescriptor>";

/// `testkit.fuzz.seed` plus the per-octet words the substitution loop below
/// reads, so that loop actually EXECUTES on a corpus replay. Bit `i` of `mask`
/// (repeating every 64 octets) decides whether octet `i` is substituted;
/// `boolWeighted` accepts only the words 0 and 1, any other value being outside
/// the two weights and falling back to `false`.
fn seedSubst(comptime frame: []const u8, comptime mask: u64) []const u8 {
    return &struct {
        const tail = blk: {
            var t: [8 * frame.len]u8 = @splat(0);
            for (0..frame.len) |i| std.mem.writeInt(u64, t[i * 8 ..][0..8], (mask >> @intCast(i % 64)) & 1, .little);
            break :blk t;
        };
        const bytes = std.mem.toBytes(@as(u32, @intCast(frame.len))) ++ frame[0..frame.len].* ++ tail;
    }.bytes;
}

/// Each seed is the document, then the per-octet `boolWeighted(1, 3)` words the
/// alphabet-substitution loop reads. ⛔ Those words are drawn AFTER the byte
/// draw, so on a corpus replay they are all `false` unless the seed leaves a
/// tail — which is what a real document wants (no substitution at all), and
/// what one seed here deliberately does not.
///
/// ⛔ That last clause was FALSE when it was written: every seed used a bare
/// `testkit.fuzz.seed`, which appends nothing, so the substitution loop had
/// never executed a single substitution on a replay. The `seedSubst` entry
/// below makes the sentence true, and the corpus guard pins the count both
/// ways — 0 substitutions on the five document seeds, so they arrive
/// unmangled, and a measured non-zero count on the one that asks for them.
const idp_seeds = [_][]const u8{
    testkit.fuzz.seed(idp_metadata), // the module's own 718-octet document
    testkit.fuzz.seed(idp_metadata[0..400]), // truncated mid-KeyDescriptor
    testkit.fuzz.seed("<md:EntityDescriptor/>"), // well-formed, nothing in it
    testkit.fuzz.seed("<md:EntityDescriptor><md:IDPSSODescriptor>"), // unclosed
    seedSubst("<<<<>>>>&;!?", 0x0AAA), // the alphabet's own punctuation, and the ONE seed that drives the substitution loop
    testkit.fuzz.seed(""), // the input this target used to run for ever
};

test "fuzz: parseIdpMetadata never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzParseIdpMetadataSmith, .{ .corpus = &idp_seeds });
}

test "fuzz driver: SAML_FUZZ (idp metadata)" {
    try fz.fuzz_driver.run(fuzzParseIdpMetadata, .{ .prefix = "SAML_FUZZ", .name = "idp" });
}

test "fuzz harness: 400 seeds of parseIdpMetadata in every test run, and they get everywhere" {
    try IdpMark.reach(fuzzParseIdpMetadata, "saml-idp", 400);
}

const idp_alphabet = "<>/=\"'&;! ?abcmdsEntityDescriptorIDPSSOKeyInfoX509CertificateSingleSignOnServiceBinding0123\n\t";

fn fuzzParseIdpMetadataSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParseIdpMetadata(std.testing.Smith, smith, testing.allocator);
}

fn fuzzParseIdpMetadata(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [idp_metadata_buf_len]u8 = undefined;
    // ⚠ One `smith.slice` call. See `idp_metadata_buf_len` for the other half
    // of what was wrong here.
    const len: usize = fz.drawInput(S, smith, &buf, &idp_seeds);
    // Smith substitutes octet by octet (weight 1 in 4); the driver decides ONCE
    // per input whether to mangle at all, so most inputs stay a damaged
    // document and the parser gets past its first check.
    const mangle = if (comptime @hasDecl(S, "boolWeighted")) true else smith.valueRangeAtMost(u8, 0, 3) == 0;
    if (mangle) IdpMark.mark(.mangled);
    for (buf[0..len]) |*c| {
        const sub = if (comptime @hasDecl(S, "boolWeighted")) smith.boolWeighted(1, 3) else smith.valueRangeAtMost(u8, 0, 3) == 0;
        if (mangle and sub) c.* = idp_alphabet[c.* % idp_alphabet.len];
    }

    var m = parseIdpMetadata(gpa, buf[0..len]) catch {
        IdpMark.mark(.rejected);
        return;
    };
    defer m.deinit();
    IdpMark.mark(.parsed);
    if (m.sso_endpoints.len != 0) IdpMark.mark(.with_endpoint);
    if (m.signing_certs_der.len != 0) IdpMark.mark(.with_cert);
}

test "corpus: the IdP metadata seeds reach the parser, and the counts are pinned" {
    var nonempty: usize = 0;
    var parsed: usize = 0;
    // ⛔ The numbers an empty replay cannot produce, and that a bare
    // `parsed > 0` could not have held up: `<md:EntityDescriptor/>` parses to
    // an empty `Metadata`, so acceptance says nothing. Endpoints and certs do.
    var endpoints: usize = 0;
    var certs: usize = 0;
    // ⛔ The substitution loop is replayed here, not skipped: a guard that
    // measures a different computation from the harness is not a guard.
    var substituted: usize = 0;
    for (idp_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [idp_metadata_buf_len]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        for (buf[0..len]) |*c| {
            if (smith.boolWeighted(1, 3)) {
                c.* = idp_alphabet[c.* % idp_alphabet.len];
                substituted += 1;
            }
        }
        var m = parseIdpMetadata(testing.allocator, buf[0..len]) catch continue;
        defer m.deinit();
        parsed += 1;
        endpoints += m.sso_endpoints.len;
        certs += m.signing_certs_der.len;
    }
    try testing.expectEqual(idp_seeds.len - 1, nonempty); // all but the empty seed
    try testing.expectEqual(@as(usize, 1), parsed);
    // ⛔ These two are the point. Both are 1 because ONE seed carries the
    // module's own 718-octet reference document — the document that could not
    // fit the old 512-octet buffer and so read back EMPTY. `parsed` alone
    // would not have held that up: `<md:EntityDescriptor/>` would parse to an
    // empty `Metadata` if the parser accepted it.
    try testing.expectEqual(@as(usize, 1), endpoints);
    try testing.expectEqual(@as(usize, 1), certs);
    // Measured: 0 before — the substitution loop had never made a
    // single substitution on a replay, because every seed used a bare
    // `testkit.fuzz.seed`, which appends nothing. 6 now, all of them on the one
    // seed built by `seedSubst`; the five document seeds still arrive verbatim,
    // which is what a corpus of real documents wants. ⛔ Not `> 0`: the count
    // is what notices the five document seeds acquiring a tail and being
    // silently mangled into something the parser refuses.
    try testing.expectEqual(@as(usize, 6), substituted);
}

test "decodePostField: base64 wrapped in whitespace decodes (browsers and IdPs both wrap it)" {
    // A POST binding arrives as an HTML form field, and IdPs commonly emit the
    // base64 line-wrapped while browsers may add their own whitespace. The
    // leniency lives in `xmldsig.base64DecodeLenient`; before this test only
    // xmldsig's own suite covered it, so removing the whitespace filter left
    // saml green while breaking every real POST response with a wrapped field.
    const a = std.testing.allocator;
    const payload = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"/>";

    var enc_buf: [256]u8 = undefined;
    const enc = std.base64.standard.Encoder;
    const flat = enc.encode(enc_buf[0..enc.calcSize(payload.len)], payload);

    // Wrap at 8 chars with CRLF, and pad the ends with spaces and a newline.
    var wrapped: std.ArrayList(u8) = .empty;
    defer wrapped.deinit(a);
    try wrapped.appendSlice(a, " \n");
    for (flat, 0..) |c, i| {
        if (i != 0 and i % 8 == 0) try wrapped.appendSlice(a, "\r\n");
        try wrapped.append(a, c);
    }
    try wrapped.appendSlice(a, "\n ");

    const got = try decodePostField(a, wrapped.items);
    defer a.free(got);
    try std.testing.expectEqualStrings(payload, got);

    // Leniency is whitespace only: a stray non-alphabet byte is still refused,
    // so this does not quietly widen what the binding accepts.
    var bad: std.ArrayList(u8) = .empty;
    defer bad.deinit(a);
    try bad.appendSlice(a, flat);
    try bad.append(a, '!');
    try std.testing.expectError(error.InvalidEncoding, decodePostField(a, bad.items));
}

test "regression (eb3edc6): a day that does not exist in its month is rejected, not rolled over" {
    // The exhaustive grammar/leap-year matrix for this now lives in
    // `datefmt`'s own suite (`parseXsdDateTime`, the function `saml`'s
    // Conditions/SubjectConfirmationData/IssueInstant checks call below).
    // This copy is kept here deliberately, calling the very same import
    // `saml`'s real call sites use, so that `test-saml` — not just
    // `test-datefmt` — fails if the shared civil-calendar core regresses:
    // before this check was added (here, pre-merge), a hand-duplicated copy
    // of this parser normalised the overflow, so "2024-02-31T…" parsed as
    // 2024-03-02 — a `NotOnOrAfter` two days later than the document actually
    // said, i.e. a validity window an attacker could stretch with a
    // typo-shaped timestamp rather than a signature.
    for ([_][]const u8{
        "2024-02-30T00:00:00Z",
        "2024-02-31T00:00:00Z",
        "2023-02-29T00:00:00Z", // 2023 is not a leap year
        "2024-04-31T00:00:00Z",
    }) |bad| {
        std.testing.expectError(error.InvalidDateTime, datefmt.parseXsdDateTime(bad)) catch |e| {
            std.debug.print("accepted impossible date: {s}\n", .{bad});
            return e;
        };
    }
    // The real boundary still parses.
    try std.testing.expectEqual(@as(i64, 1709164800), try datefmt.parseXsdDateTime("2024-02-29T00:00:00Z"));
}

// The two tests below are NOT redundant with `datefmt`'s own suite, even
// though they exercise the exact same assertions `datefmt`'s tests do.
// `parseXsdDateTime` now lives in a module `saml` merely depends on, and
// `datefmt` has no reason to know it is used for SAML `NotBefore` /
// `NotOnOrAfter` / `IssueInstant` — a `datefmt` maintainer with no SAML
// context could loosen either property (they are plausible-looking
// simplifications: "why reject trailing bytes after a complete parse?",
// "why insist on the colon, ISO-8601 doesn't care") and `datefmt`'s own tests
// would simply be updated to match, green the whole way. Without a saml-side
// assertion, `test-saml` would not notice: these two properties would have
// silently reverted to being untested from the caller that actually depends
// on them for security (a shifted `NotOnOrAfter` — the exact consequence
// class as `eb3edc6`). Do not delete these as "duplicate coverage" — the
// duplication IS the point: it is `saml` re-asserting its own requirement on
// a function it does not own.

test "saml requirement: parseXsdDateTime must consume the whole string (no trailing bytes after a complete timestamp)" {
    // `<Conditions NotOnOrAfter="...Zjunk">` must be rejected outright, not
    // parsed as if the trailing bytes were not there.
    try std.testing.expectError(error.InvalidDateTime, datefmt.parseXsdDateTime("2024-01-01T00:00:00Zjunk"));
}

test "saml requirement: parseXsdDateTime must require the colon in a numeric timezone offset" {
    // xsd:dateTime's timezone frag is `('+'|'-') hh ':' mm` — the colon is
    // mandatory. `+0200` (no colon) must be rejected, not silently accepted
    // as if it meant `+02:00`.
    try std.testing.expectError(error.InvalidDateTime, datefmt.parseXsdDateTime("2024-01-01T00:00:00+0200"));
}

test "TEETH: an unauthenticated document is bounded by its ELEMENT count, not only its bytes" {
    // `max_redirect_inflated` was a real, hard-enforced cap — and it bounded the
    // inflated OCTETS while the quantity that grows is the parse tree the very
    // next call builds. The relation is superlinear: measured in ReleaseFast on
    // `<a/>`-dense, perfectly well-formed XML, 64 KiB of source parses into
    // 6,339,414 bytes of peak live allocation (96.7x), 256 KiB into 32,177,512
    // (122.7x) and 1 MiB into 163,139,946 (155.6x). At the old 1 MiB ceiling a
    // 1,496-byte `SAMLRequest` query field — one unauthenticated GET, no
    // session, no credentials — reached ~163 MB, all of it before any signature
    // exists to check, since the redirect binding carries no `<ds:Signature>`
    // inside the document at all. With both bounds in place the same shape is
    // refused at 2,812,884 peak live bytes.
    const gpa = testing.allocator;
    const head = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_r\" Version=\"2.0\"><pad>";
    var bomb: std.ArrayList(u8) = .empty;
    defer bomb.deinit(gpa);
    try bomb.appendSlice(gpa, head);
    for (0..max_untrusted_elements) |_| try bomb.appendSlice(gpa, "<a/>");
    try bomb.appendSlice(gpa, "</pad></samlp:Response>");

    // It is well-formed XML — `xml.parse` with no budget accepts it, so the
    // refusal below is the budget and not a syntax error.
    {
        var ok = try xml.parse(gpa, bomb.items, .{});
        defer ok.deinit();
        try testing.expectEqual(@as(usize, 1), ok.root.children.len);
    }

    // Through the module's own untrusted-input options it is refused.
    try testing.expectError(error.TooManyElements, xml.parse(gpa, bomb.items, untrustedXmlOptions()));

    // And the same document under the budget is accepted, so the bound is where
    // it claims to be rather than refusing everything.
    var under: std.ArrayList(u8) = .empty;
    defer under.deinit(gpa);
    try under.appendSlice(gpa, head);
    for (0..max_untrusted_elements - 3) |_| try under.appendSlice(gpa, "<a/>");
    try under.appendSlice(gpa, "</pad></samlp:Response>");
    var fits = try xml.parse(gpa, under.items, untrustedXmlOptions());
    defer fits.deinit();

    // The octet cap is the second half and still real: 64 KiB, which a genuine
    // LogoutRequest is orders of magnitude under.
    try testing.expectEqual(@as(usize, 64 << 10), max_redirect_inflated);
}

test "TEETH: the signature options really do refuse a second reference" {
    // `signedTargetMatches` requires exactly one `<ds:Reference>`, so
    // `sigOptsFor` asking `xmldsig` for at most one is not a nicety — it is what
    // stops seven guaranteed-discarded canonicalizations happening first, on an
    // unauthenticated POST. Asserted on the options themselves, because the
    // cost is paid inside the sibling and a wall-clock assertion here would read
    // the same with and without the fix (that mistake was made twice in this
    // campaign).
    const opts = sigOptsFor(.{ .rsa = undefined }, false, "ID", default_max_c14n_output_len);
    try testing.expectEqual(@as(usize, 1), opts.max_references);
    // And the module's own rule it exists to match.
    try testing.expectEqual(@as([]const u8, "ID"), opts.id_attr);
}

test "M02 teeth: signedTargetMatches itself refuses zero or multiple references" {
    // `signedTargetMatches`'s own doc comment claims "Empty / external /
    // multi-reference signatures fail closed" -- SPEC.md repeats it -- and the
    // test right above this one shows WHY nothing in this module can hand it
    // more than one reference today: `sigOptsFor` always caps `xmldsig` at
    // `max_references = 1`, so a real two-reference `<ds:Signature>` never
    // gets past `xmldsig.verify` (`error.TooManyReferences`) to reach here at
    // all (2026-09 A1 audit F9/M02 -- the earlier read of this finding as
    // needing a minted two-reference DOCUMENT was itself stale: F11, closed, had already added that cap for an unrelated reason).
    //
    // A claim like "fails closed" has to hold on the function's own terms,
    // not only because of a sibling module's cap it happens to compose with
    // today -- so this calls `signedTargetMatches` directly with synthetic
    // `xmldsig.Result`s, the only way left to reach the `references.len != 1`
    // branch at all. The mutation this catches: `!= 1` weakened to `< 1`
    // would let a fabricated (or, if the sibling cap were ever loosened,
    // real) 2-reference result whose FIRST reference legitimately resolves to
    // the target slip through as `true`.
    const alloc = testing.allocator;
    const fx = @import("fixtures.zig");
    var doc = try xml.parse(alloc, fx.signed_response, untrustedXmlOptions());
    defer doc.deinit();
    const asrt = (try doc.findByAttr(alloc, "", "ID", fx.assertion_id)).?;

    const result_shape = struct {
        fn withRefs(refs: []xmldsig.RefResult) xmldsig.Result {
            return .{
                .valid = true,
                .references = refs,
                .signature_method_uri = "",
                .canonicalization_method_uri = "",
                .x509_cert_der = null,
            };
        }
    };

    // Positive control: exactly one reference, correctly pointed -> true.
    var one = [_]xmldsig.RefResult{.{ .uri = "#" ++ fx.assertion_id, .digest_valid = true }};
    var res1 = result_shape.withRefs(&one);
    try testing.expect(try signedTargetMatches(alloc, &doc, &res1, asrt, "ID"));

    // Zero references -> false (nothing to resolve).
    var zero = [_]xmldsig.RefResult{};
    var res0 = result_shape.withRefs(&zero);
    try testing.expect(!try signedTargetMatches(alloc, &doc, &res0, asrt, "ID"));

    // Two references, BOTH correctly pointed at the real target -- the shape
    // that would slip through if the check only looked at reference [0].
    var two = [_]xmldsig.RefResult{
        .{ .uri = "#" ++ fx.assertion_id, .digest_valid = true },
        .{ .uri = "#" ++ fx.assertion_id, .digest_valid = true },
    };
    var res2 = result_shape.withRefs(&two);
    try testing.expect(!try signedTargetMatches(alloc, &doc, &res2, asrt, "ID"));
}

const FindDeep = struct {
    fn byLocal(el: *const xml.Element, uri: []const u8, local: []const u8) ?*xml.Element {
        for (el.children) |c| switch (c.content) {
            .element => |child| {
                if (isEl(child, uri, local)) return child;
                if (byLocal(child, uri, local)) |f| return f;
            },
            else => {},
        };
        return null;
    }
};

test "M31 teeth: verifyCoveringDecrypted refuses an EncryptedAssertion that is not a direct child of the signed Response" {
    // `verifyCoveringDecrypted`'s doc comment claims the Response-level branch
    // "does NOT weaken the wrapping defense" specifically because of
    // `if (enc.parent != outer_root)`. Nothing exercised that claim (2026-09
    // A1 audit F9/M31).
    //
    // Same shape as the M02 test above: in the module's one caller
    // (`consumeResponseXml` -> `processEncryptedAssertion`), `enc` is found
    // by scanning `root`'s DIRECT children, so `enc.parent == outer_root`
    // holds BY CONSTRUCTION every time that path runs -- the mismatch this
    // check guards against cannot arise through it today (audit
    // triage flagged this exact reachability question for `saml` F9's last
    // five items; this is the answer for M31). Testing the function's own
    // contract directly is what is left, and it is a real defense-in-depth
    // property: a future refactor that resolves `enc` by #id instead of by
    // direct-child position would reintroduce exactly this wrapping shape.
    //
    // `enc`'s content does not matter for this branch (it decrypts nothing --
    // `signature_policy = .response` skips the inner, assertion-level branch
    // entirely), only its tree POSITION, so the ciphertext is a placeholder.
    const alloc = testing.allocator;
    const fx = @import("fixtures.zig");
    const sign = @import("test_sign.zig");

    const enc_placeholder = "<saml:EncryptedAssertion xmlns:saml=\"" ++ saml_ns ++ "\">" ++
        "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\">" ++
        "<xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>" ++
        "</xenc:EncryptedData></saml:EncryptedAssertion>";
    const wrapped = "<wrapper>" ++ enc_placeholder ++ "</wrapper>";

    var signed = try sign.signResponse(alloc, 0xB31, "_m31resp", "2024-06-01T12:00:00Z", fx.acs_url, fx.request_id, fx.idp_entity_id, wrapped);
    defer signed.deinit(alloc);

    var outer_doc = try xml.parse(alloc, signed.xml, untrustedXmlOptions());
    defer outer_doc.deinit();
    const outer_root = outer_doc.root;
    const enc_el = FindDeep.byLocal(outer_root, saml_ns, "EncryptedAssertion").?;
    try testing.expect(enc_el.parent != outer_root); // sanity: genuinely buried, not a direct child

    // The Response-level signature genuinely verifies and genuinely resolves
    // to `outer_root` by id -- this is not a SignatureInvalid/wrapping-by-id
    // case, only a wrapping-by-position one.
    {
        var doc2 = try xml.parse(alloc, signed.xml, untrustedXmlOptions());
        defer doc2.deinit();
        const sig = childEl(doc2.root, xmldsig.ds_ns, "Signature").?;
        var res = try xmldsig.verify(alloc, &doc2, sig, sigOptsFor(signed.key, false, "ID", default_max_c14n_output_len));
        defer res.deinit(alloc);
        try testing.expect(res.valid);
        try testing.expect(try signedTargetMatches(alloc, &doc2, &res, doc2.root, "ID"));
    }

    var inner_placeholder = try xml.parse(alloc, "<x/>", untrustedXmlOptions());
    defer inner_placeholder.deinit();

    const cfg: Config = .{
        .idp_entity_id = fx.idp_entity_id,
        .idp_key = signed.key,
        .sp_entity_id = fx.sp_entity_id,
        .acs_url = fx.acs_url,
        .now_unix = fx.t_valid,
        .expected_in_response_to = fx.request_id,
        .signature_policy = .response,
    };
    var cert_out: ?[]u8 = null;
    try testing.expectError(
        error.SignatureWrappingDetected,
        verifyCoveringDecrypted(alloc, &inner_placeholder, &outer_doc, outer_root, enc_el, cfg, &cert_out),
    );
}

test "TEETH: every untrusted parse in this file goes through an options helper" {
    // The helpers' doc claims the element budget "cannot be forgotten at one
    // call site". That is a STRUCTURAL claim, and a first draft of it was
    // already false — three sites inlined equivalent options instead of calling
    // a helper, which carries the property but not the guarantee. A sentence
    // like that has to be checked or removed, so it is checked: this reads the
    // module's own source and requires every parse taking the caller's
    // allocator — the shape used only for peer-supplied bytes; the module's own
    // assembled documents are named below — to pass one of the two helpers.
    //
    // The needle is assembled from pieces so this comment and this line do not
    // match themselves.
    const src = @embedFile("root.zig");
    const needle = "xml." ++ "parse(alloc, ";
    // The two call sites that parse THIS MODULE'S OWN freshly-assembled output
    // in `signProtocolMessage`, which is not attacker-supplied.
    const self_authored = [_][]const u8{ "xml.parse(alloc, assembled, ", "xml.parse(alloc, with_digest, " };

    var i: usize = 0;
    var checked: usize = 0;
    while (std.mem.findPos(u8, src, i, needle)) |at| {
        i = at + needle.len;
        const tail = src[at..@min(src.len, at + 96)];
        var skip = false;
        for (self_authored) |own| {
            if (std.mem.startsWith(u8, tail, own)) skip = true;
        }
        if (skip) continue;
        checked += 1;
        const ok = std.mem.find(u8, tail, "untrustedXmlOptions()") != null or
            std.mem.find(u8, tail, "untrustedMetadataXmlOptions()") != null or
            std.mem.find(u8, tail, "untrustedAggregateXmlOptions(") != null;
        if (!ok) {
            std.debug.print("an untrusted xml.parse does not use an options helper:\n  {s}\n", .{tail});
            return error.UntrustedParseWithoutBudget;
        }
    }
    // The positive control: if the needle ever stops matching, the loop above
    // passes vacuously and this catches it.
    try testing.expect(checked >= 6);
}

test "untrusted SAML input stays UTF-8 only although xml now reads UTF-16" {
    // `<a/>` as UTF-16LE with a BOM: xml's default reads it, saml's options refuse it.
    const utf16 = "\xff\xfe<\x00a\x00/\x00>\x00";
    var plain = try xml.parse(testing.allocator, utf16, .{});
    plain.deinit();
    try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, utf16, untrustedXmlOptions()));
    try testing.expectError(error.UnsupportedEncoding, xml.parse(testing.allocator, utf16, untrustedMetadataXmlOptions()));
}
