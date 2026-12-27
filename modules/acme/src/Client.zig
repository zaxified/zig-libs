// SPDX-License-Identifier: MIT

//! The ACME v2 (RFC 8555) client: directory discovery, nonce management,
//! account registration, order → authorization → HTTP-01 / TLS-ALPN-01 /
//! DNS-01 challenge →
//! finalize (CSR) → certificate download. Modeled on
//! `golang.org/x/crypto/acme` (design only — clean-room from RFC 8555).
//!
//! All HTTP goes through the sibling `http.Client` (every ACME POST is a JWS
//! under the account key, built by `jws.zig`); the HTTP-01 challenge is served by
//! `Responder`, an intercepting `router.Middleware` for the caller's
//! `http.Server` (a `router.Handler` is a stateless fn pointer, so the
//! token map travels as middleware state — same pattern as
//! `metrics.Endpoint`).
//!
//! **The default directory is the Let's Encrypt STAGING environment** —
//! its certificates are NOT publicly trusted. Production issuance (with
//! its strict rate limits) is a deliberate opt-in:
//! `.directory_url = acme.letsencrypt_production`.
//!
//! Nonce handling per RFC 8555 §6.5: the `Replay-Nonce` header of *every*
//! response (errors included) refills the cache; a `badNonce` problem is
//! retried with the fresh nonce, transparently. Malformed CA responses
//! surface as `error.MalformedResponse` — never a panic.
//!
//! Concurrency: the `Responder` is fully thread-safe (server connection
//! threads read it while the order flow writes). Client state (nonce cache)
//! is internally synchronized, but drive `register`/`obtain` from one
//! thread at a time — they share the account state machine.

const std = @import("std");
const jsontext = @import("jsontext");
const testkit = @import("testkit");
const http = @import("http");
const datefmt = @import("datefmt");
const keycodec = @import("keycodec");
const router = @import("router");
const jws = @import("jws.zig");
const x509 = @import("x509.zig");
const burn = @import("burn.zig");
const pkix = @import("x509"); // the x509 module: reads CA-supplied certificates
const rsa = @import("rsa");
const netaddr = @import("netaddr");

const Allocator = std.mem.Allocator;
const Client = @This();

/// Let's Encrypt staging — fake certs, generous rate limits. The default.
pub const letsencrypt_staging = "https://acme-staging-v02.api.letsencrypt.org/directory";
/// Let's Encrypt production — real certs, strict rate limits. Opt-in only.
pub const letsencrypt_production = "https://acme-v02.api.letsencrypt.org/directory";
/// ZeroSSL production — needs external account binding (`Options.eab`,
/// credentials from the ZeroSSL dashboard or its EAB API). No staging.
pub const zerossl = "https://acme.zerossl.com/v2/DV90";
/// Google Trust Services production — needs EAB (Google Cloud
/// `publicca` external account keys).
pub const google_trust_services = "https://dv.acme-v02.api.pki.goog/directory";
/// Google Trust Services staging — EAB from the staging `publicca` API.
pub const google_trust_services_staging = "https://dv.acme-v02.test-api.pki.goog/directory";

io: std.Io,
gpa: Allocator,
/// Caller-owned transport; all ACME requests go through it.
http_client: *http.Client,
/// The account key (any algorithm of `jws.AnyKeyPair`); replaced by
/// `rolloverKey`.
account_key: jws.AnyKeyPair,
options: Options,
/// Resolved directory endpoints (owned), null until first use.
dir: ?Directory,
/// Account URL from newAccount (the JWS `kid`), owned.
kid: ?[]u8,
/// One cached anti-replay nonce (owned), refilled from every response.
nonce: ?[]u8,
nonce_lock: std.atomic.Mutex,
responder: Responder,
tls_alpn: TlsAlpnResponder,
/// Last ACME problem document, for diagnostics (see `lastProblem`).
problem_buf: [256]u8,
problem_len: usize,
/// `Retry-After` of the last refused request, seconds from then (see `retryAfter`).
problem_retry_after_s: ?u64,
/// The same problem, structured (see `lastProblemInfo`).
problem_info: ProblemStore = .{},

/// Which RFC 8555 challenge the order flow solves for each authorization.
/// `http_01` serves the key authorization over port 80 (via
/// `challengeResponder`); `tls_alpn_01` (RFC 8737) serves a validation
/// certificate over TLS under ALPN `acme-tls/1` (via `tlsAlpnResponder`, whose
/// store the caller's TLS listener must consult); `dns_01` (RFC 8555 §8.4)
/// publishes a TXT record through `Options.dns_publisher` — the only one that
/// needs no port reachable from the CA, and the only one that can validate a
/// wildcard. All share the account, order, notify and poll machinery — only
/// the proof differs.
pub const ChallengeType = enum { http_01, tls_alpn_01, dns_01 };

/// How the order flow publishes a DNS-01 TXT record. Publishing is the one
/// part of DNS-01 that depends on the DNS provider (a provider's API, an RFC
/// 2136 update, a zone file a local server reloads), so it is the caller's;
/// the library computes the name and value and drives the rest.
pub const DnsPublisher = struct {
    ctx: ?*anyopaque = null,
    /// Publish TXT `value` at `name` (`_acme-challenge.<domain>`, no trailing
    /// dot) and return only once the CA's resolvers can see it: waiting out
    /// propagation is part of the job, because the CA is told to validate the
    /// moment this returns. Return false to abort the authorization
    /// (`error.DnsPublishFailed`). **Add** the value, do not replace the
    /// record set: a wildcard and its base domain validate at the same name.
    present: *const fn (ctx: ?*anyopaque, name: []const u8, value: []const u8) bool,
    /// Remove exactly that value again. Called once for every `present` that
    /// returned true, whatever the authorization's outcome.
    cleanup: *const fn (ctx: ?*anyopaque, name: []const u8, value: []const u8) void,
};

/// The DNS-01 record name for `domain`: `_acme-challenge.<domain>` (RFC 8555
/// §8.4). For a wildcard order the authorization's identifier is already the
/// base name, so this is never given a `*.`. A `domain` longer than 253
/// bytes is `InvalidDomain`.
pub fn dns01RecordName(buf: *[dns01_max_name_len]u8, domain: []const u8) error{InvalidDomain}![]const u8 {
    if (domain.len > 253) return error.InvalidDomain;
    return std.mem.print(buf, "{s}{s}", .{ dns01_label, domain }) catch unreachable;
}

pub const dns01_label = "_acme-challenge.";
pub const dns01_max_name_len = dns01_label.len + 253;

/// External account binding credentials (RFC 8555 §7.3.4) a CA such as
/// ZeroSSL or Google Trust Services hands out for a pre-existing customer
/// account. Both slices stay caller-owned and must outlive the `Client`.
pub const ExternalAccountBinding = struct {
    /// The CA's key identifier (the inner JWS's `kid`).
    kid: []const u8,
    /// The raw MAC key. CAs publish it base64url-encoded: decode it with
    /// `jws.base64UrlDecodeAlloc` first, and wipe the result afterwards.
    hmac_key: []const u8,
};

/// RFC 5280 §5.3.1 CRLReason code for `revoke` (RFC 8555 §7.6). The named
/// values are the ones a CA can honour for a certificate that cannot come
/// back; the enum is non-exhaustive so any other code the CA accepts can
/// be sent as `@enumFromInt(n)` (a CA refuses an unwanted one with
/// `badRevocationReason`).
pub const Reason = enum(u8) {
    unspecified = 0,
    key_compromise = 1,
    affiliation_changed = 3,
    superseded = 4,
    cessation_of_operation = 5,
    privilege_withdrawn = 9,
    _,
};

/// Per-call knobs of `obtainWith`.
pub const ObtainOptions = struct {
    /// RFC 9773 §5: the ARI CertID of the certificate this order replaces
    /// (`x509.ariCertId`); sent as the new-order `replaces` member.
    replaces: ?[]const u8 = null,
    /// A certificate profile the CA advertises in its directory
    /// (draft-ietf-acme-profiles; Let's Encrypt: "classic", "tlsserver",
    /// "shortlived"). See `profiles`; `profile_mode` says what happens when
    /// the CA does not offer it.
    profile: ?[]const u8 = null,
    profile_mode: ProfileMode = .required,
    /// Requested validity, epoch seconds (RFC 8555 §7.4 `notBefore` /
    /// `notAfter`). Many CAs, Let's Encrypt among them, refuse orders that
    /// carry them; leave null unless the CA documents support.
    not_before: ?u64 = null,
    not_after: ?u64 = null,
    /// Pick the chain whose topmost certificate was issued by this subject
    /// common name, among the default chain and the CA's alternates
    /// (RFC 8555 §7.4.2 `Link: rel="alternate"`). No match → the default
    /// chain (the certbot and lego behaviour). At most `max_alternate_chains`
    /// (8) alternates are looked at, in the CA's order; the rest are ignored.
    preferred_chain: ?[]const u8 = null,
    /// Extra CSR extensions (`x509.must_staple`, or any other the CA
    /// honours); not with `obtainWithCsr`, whose CSR is the caller's.
    csr_extensions: []const x509.Extension = &.{},
};

/// What `obtainWith` does when `ObtainOptions.profile` is not in the
/// directory: fail with `error.NotSupported`, or order without a profile.
pub const ProfileMode = enum { required, preferred };

/// A certificate profile from the directory's `meta.profiles`.
pub const Profile = struct {
    name: []const u8,
    /// The CA's human-readable description (often a URL).
    description: []const u8,
};

/// The directory's `meta` object (RFC 8555 §9.7.6), each member read on its own: one of a
/// shape this client does not expect (a number for `website`, say) is left out, not an error.
pub const DirectoryMeta = struct {
    terms_of_service: ?[]const u8 = null,
    website: ?[]const u8 = null,
    /// The CA's CAA identities (domain names a CAA `issue` record may name).
    caa_identities: []const []const u8 = &.{},
    /// True when `register` needs an external account binding.
    external_account_required: bool = false,
};

/// `Options.cert_key_alg`: ES256/ES384/ES512, RS256 or ML-DSA-44/65/87.
pub const CertKeyAlg = x509.CertKeyAlg;

pub const Options = struct {
    /// External account binding for `register` (default none).
    eab: ?ExternalAccountBinding = null,
    /// Algorithm of the certificate keys `obtain` mints (default ES384,
    /// P-384). Let's Encrypt recommends that ACME clients default to 384-bit
    /// ECDSA certificate keys (letsencrypt.org/2026/12/03/crypto-algorithms);
    /// set `.es256` for a P-256 key where a peer cannot do P-384.
    ///
    /// `.ml_dsa_44` / `.ml_dsa_65` / `.ml_dsa_87`: an ML-DSA certificate key
    /// (RFC 9881; the CSR is signed with it and `Certificate.key_pem` is a
    /// PKCS#8 `PRIVATE KEY` in the seed form). `.ml_dsa_65` is the documented
    /// choice (NIST category 3, what the CA/B Forum drafts name first); none
    /// is the default. It only helps against a CA that issues ML-DSA leaves
    /// (Let's Encrypt announced Merkle Tree Certificates for February 2027;
    /// today's trust-store chains are ECDSA/RSA-rooted, and a CA that does not
    /// know the algorithm refuses the finalize). The ACCOUNT key (the
    /// JWS) is chosen apart from this, by what `init` is given.
    cert_key_alg: CertKeyAlg = .es384,
    /// Modulus size of the certificate keys `obtain` mints when
    /// `cert_key_alg = .rs256`: 2048, 3072 or 4096 (else
    /// `error.UnsupportedKeySize`). Default 3072, Let's Encrypt's recommended
    /// RSA default (same announcement). Generation takes a while — seconds
    /// for 4096 bits in an optimized build.
    cert_rsa_bits: u16 = 3072,
    /// ACME directory URL. **Defaults to Let's Encrypt STAGING** (untrusted
    /// test certificates!) so accidental runs cannot burn production rate
    /// limits — set `letsencrypt_production` explicitly to go live.
    directory_url: []const u8 = letsencrypt_staging,
    /// Challenge type the order flow uses (default HTTP-01). Selecting
    /// `tls_alpn_01` requires the caller to have wired `tlsAlpnResponder()`
    /// into a TLS listener serving ALPN `acme-tls/1` for the ordered domains;
    /// `dns_01` requires `dns_publisher`.
    challenge_type: ChallengeType = .http_01,
    /// Publishes DNS-01 TXT records. Required for `challenge_type = .dns_01`
    /// unless `solvers` has a DNS-01 one (`obtain` refuses with
    /// `error.DnsPublisherMissing` otherwise).
    dns_publisher: ?DnsPublisher = null,
    /// Caller-supplied challenge solvers (`Solver`); the first of a type
    /// replaces the built-in solver of that type. Caller-owned.
    solvers: []const Solver = &.{},
    /// Optional account contact URLs, e.g. "mailto:admin@example.org".
    contact: []const []const u8 = &.{},
    /// RFC 8555 §7.3: account creation asserts agreement with the CA's
    /// terms of service. Leaving this true is what every ACME client does;
    /// false omits the assertion (CAs with ToS will then refuse).
    terms_of_service_agreed: bool = true,
    /// Delay between authorization/order status polls (a `Retry-After`
    /// header overrides it, capped at 15 s).
    poll_interval_ms: u32 = 1000,
    /// Poll attempts per phase before `error.PollTimeout`.
    max_polls: u32 = 60,
    /// Upper bound for one ACME response body.
    max_response_bytes: usize = 1 << 20,
    /// How long one response body may take to arrive once its head has
    /// (`http.Client`'s `total_timeout_ms` ends with the head); then
    /// `error.Timeout`. 0 = unbounded — a CA that stalls mid-body would park
    /// the caller, and a `Manager`'s issuer with it, for good.
    body_timeout_ms: u32 = 30_000,
    /// Resends of a request the CA answered `503 Service Unavailable`
    /// (back-off 1 s, 2 s, … or its `Retry-After` when that is at most 30 s;
    /// a longer one returns the problem with `retryAfter` set). 0 = never.
    max_unavailable_retries: u8 = 2,
    /// The CA-URL policy (2026-11-18). Every URL the client sends a request to
    /// that the CA supplied — the directory's resources, `Location`, an order's
    /// authorizations / finalize / certificate, a challenge, a `Link`
    /// alternate, and whatever the caller passes back to `fetchOrder` and
    /// friends — must be `https` (or carry the scheme of `directory_url`
    /// itself, which a caller who configured an `http://` test CA chose), must
    /// not carry userinfo, and, by default, must be on an allowed origin
    /// (host compared case-insensitively, plus the effective port): the
    /// origin of `directory_url`, the origin of any resource URL the directory
    /// document lists (the CA's own declaration — ZeroSSL's ARI lives on
    /// another domain), or an `extra_allowed_hosts` entry. Anything else is
    /// `error.UrlNotAllowed`, before a byte is sent, so a hostile or
    /// compromised CA cannot aim signed POSTs at internal hosts. Redirects of
    /// the client's GET/HEAD requests go through the same check. `true` keeps
    /// only the scheme rule.
    allow_cross_host_urls: bool = false,
    /// Further origins a CA-supplied URL may point at: `host` (port 443) or
    /// `host:port` (`[v6]:port` for an IPv6 literal). Caller-owned.
    extra_allowed_hosts: []const []const u8 = &.{},
};

const max_unavailable_wait_ms = 30_000;

pub const Error = error{
    OutOfMemory,
    /// Transport failure (connect/TLS/read/write) from `http.Client`.
    HttpFailed,
    Timeout,
    Canceled,
    /// The CA response was not the expected ACME JSON/headers.
    MalformedResponse,
    /// The CA refused with a problem document — `lastProblem` has details.
    AcmeProblem,
    /// The CA refused with `urn:ietf:params:acme:error:rateLimited`
    /// (RFC 8555 §6.6). `retryAfter` says when to try again, if the CA said.
    RateLimited,
    /// An authorization ended in an error state (or offered no challenge of
    /// the configured type).
    AuthorizationFailed,
    /// `Options.dns_publisher.present` (or a DNS-01 `Solver`) failed.
    DnsPublishFailed,
    /// A `Solver` from `Options.solvers` failed to present its proof.
    SolverFailed,
    /// `challenge_type = .dns_01` without an `Options.dns_publisher`.
    DnsPublisherMissing,
    /// The order ended `invalid`.
    OrderFailed,
    /// A status poll exceeded `Options.max_polls`.
    PollTimeout,
    /// Key generation / JWS / CSR signing failed (astronomically rare).
    SigningFailed,
    /// An ML-DSA key is expanded and signs on a thread of its own, and the
    /// system gave none (`jws.ThreadError`). The request was not sent.
    ThreadUnavailable,
    /// A requested identifier is not a valid LDH hostname, or is a wildcard
    /// (`*.example.org`) while `challenge_type` is not `dns_01` — no other
    /// challenge can validate one (RFC 8555 §7.1.3, and CA policy).
    InvalidDomain,
    /// `Options.cert_rsa_bits` is not 2048, 3072 or 4096.
    UnsupportedKeySize,
    /// `obtainWithCsr`: the CSR does not parse, or its self-signature does
    /// not verify; `obtainWith`: `csr_extensions` repeats an OID or names
    /// the subjectAltName.
    InvalidCsr,
    /// A `kid`-signed request was attempted before registration.
    NotRegistered,
    /// The CA's directory lacks the endpoint the call needs (`keyChange`,
    /// `revokeCert`, `renewalInfo`): this CA does not offer it. For ARI the
    /// caller falls back to `needsRenewal`.
    NotSupported,
    /// A CA-supplied URL (or a redirect of one) failed the CA-URL policy:
    /// not `https`, userinfo, or an origin outside the allowed set (see
    /// `Options.allow_cross_host_urls`). Nothing was sent to it.
    UrlNotAllowed,
};

const Directory = struct {
    new_nonce: []u8,
    new_account: []u8,
    new_order: []u8,
    /// Optional resources (RFC 8555 §7.1.1, RFC 9773 §4), owned.
    key_change: ?[]u8 = null,
    revoke_cert: ?[]u8 = null,
    renewal_info: ?[]u8 = null,
    /// `meta.profiles` (draft-ietf-acme-profiles), owned, directory order.
    profiles: []Profile = &.{},
    /// `meta` (RFC 8555 §9.7.6), owned.
    meta_tos: ?[]u8 = null,
    meta_website: ?[]u8 = null,
    meta_caa: [][]u8 = &.{},
    meta_eab: bool = false,

    fn deinit(d: *Directory, gpa: Allocator) void {
        if (d.meta_tos) |v| gpa.free(v);
        if (d.meta_website) |v| gpa.free(v);
        for (d.meta_caa) |v| gpa.free(v);
        gpa.free(d.meta_caa);
        for (d.profiles) |pr| {
            gpa.free(pr.name);
            gpa.free(pr.description);
        }
        gpa.free(d.profiles);
        gpa.free(d.new_nonce);
        gpa.free(d.new_account);
        gpa.free(d.new_order);
        if (d.key_change) |u| gpa.free(u);
        if (d.revoke_cert) |u| gpa.free(u);
        if (d.renewal_info) |u| gpa.free(u);
    }
};

/// `io` must support net + concurrency operations (e.g. `std.Io.Threaded`);
/// `http_client` stays caller-owned (share it with other subsystems freely).
/// Generate `account_key` once via `jws.generateKeyPair(&key, io)` (ES256; another
/// algorithm, ML-DSA included: `jws.generateAnyKeyPair`) and persist it with
/// `x509.ecPrivateKeyToPem` — the account key IS the account identity.
/// Not `jws.KeyPair.generate(io)`: that seeds from `io.random` (see
/// `jws.generateKeyPair`). `account_key` is taken by pointer (no by-value copy
/// of the private key in the caller's frame) and copied into the client, which
/// wipes its copy in `deinit`; wipe the caller's own pair after this call.
/// An `rsa.KeyPair` (RS256) is the exception: the client keeps a pointer to
/// it, so it must outlive the client and stay unwiped until `deinit`.
///
/// Not movable or copyable once `challengeResponder()` / `tlsAlpnResponder()`
/// was taken and wired into a server: the responders' addresses are stored
/// there (a moved `Client` leaves the server threads with a dangling pointer),
/// and `deinit` must run only after the server stopped.
// secret-api-ok: Client holds the account key by design (zeroed in deinit); init is a field-wise construction into the caller's result slot, which IS the caller's Client variable, and takes the key by pointer; an out-form would only move the same bytes.
pub fn init(
    io: std.Io,
    gpa: Allocator,
    http_client: *http.Client,
    account_key: anytype, // *const jws.KeyPair, *const jws.Es384.KeyPair, *const jws.MlDsa65.KeyPair, … or *const jws.AnyKeyPair
    options: Options,
) Client {
    var key: jws.AnyKeyPair = undefined;
    // In a frame of its own, burned: inlined or not burned, its copies of
    // the scalar stayed on the dead stack (mutation run wave 2, W2-F3).
    @call(.never_inline, jws.copyPairInto, .{ &key, account_key });
    burn.stack(burn.key_burn);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key)); // runs after the result is built
    return .{
        .io = io,
        .gpa = gpa,
        .http_client = http_client,
        .account_key = key,
        .options = options,
        .dir = null,
        .kid = null,
        .nonce = null,
        .nonce_lock = .unlocked,
        .responder = Responder.init(gpa),
        .tls_alpn = TlsAlpnResponder.init(gpa),
        .problem_buf = undefined,
        .problem_len = 0,
        .problem_retry_after_s = null,
    };
}

pub fn deinit(c: *Client) void {
    if (c.dir) |*d| d.deinit(c.gpa);
    if (c.kid) |k| c.gpa.free(k);
    if (c.nonce) |n| c.gpa.free(n);
    c.responder.deinit();
    c.tls_alpn.deinit();
    // `account_key` is the account's private key — it lives on this
    // struct for the whole Client lifetime (every `postJws` call signs with
    // it), so this is its one wipe point. Do this BEFORE `c.* = undefined`
    // below: assigning `undefined` is not a zeroing guarantee (ReleaseFast
    // may elide it entirely as a dead store), so the explicit secureZero
    // must run first.
    std.crypto.secureZero(u8, std.mem.asBytes(&c.account_key));
    c.* = undefined;
}

/// The account URL (JWS `kid`) once registered, or null.
pub fn accountUrl(c: *const Client) ?[]const u8 {
    return c.kid;
}

/// Seconds the CA asked to wait (`Retry-After`) on the last refused request,
/// or null when it did not say. Every request clears it (and `lastProblem`),
/// so it never describes an earlier one; most useful after
/// `error.RateLimited`.
pub fn retryAfter(c: *const Client) ?u64 {
    return c.problem_retry_after_s;
}

/// The most recent ACME problem document ("type: detail", truncated), for
/// diagnostics after `error.AcmeProblem` and friends. Borrowed — valid
/// until the next request through this client.
pub fn lastProblem(c: *const Client) ?[]const u8 {
    if (c.problem_len == 0) return null;
    return c.problem_buf[0..c.problem_len];
}

/// RFC 8555 §6.7's error types (`urn:ietf:params:acme:error:<name>`), plus
/// RFC 9773's `alreadyReplaced`; `other` for any other or non-ACME type.
pub const ProblemType = enum {
    account_does_not_exist,
    already_replaced,
    already_revoked,
    bad_csr,
    bad_nonce,
    bad_public_key,
    bad_revocation_reason,
    bad_signature_algorithm,
    caa,
    compound,
    connection,
    dns,
    external_account_required,
    incorrect_response,
    invalid_contact,
    malformed,
    order_not_ready,
    rate_limited,
    rejected_identifier,
    server_internal,
    tls,
    unauthorized,
    unsupported_contact,
    unsupported_identifier,
    user_action_required,
    other,

    const names = [_]struct { []const u8, ProblemType }{
        .{ "accountDoesNotExist", .account_does_not_exist },        .{ "alreadyReplaced", .already_replaced },
        .{ "alreadyRevoked", .already_revoked },                    .{ "badCSR", .bad_csr },
        .{ "badNonce", .bad_nonce },                                .{ "badPublicKey", .bad_public_key },
        .{ "badRevocationReason", .bad_revocation_reason },         .{ "badSignatureAlgorithm", .bad_signature_algorithm },
        .{ "caa", .caa },                                           .{ "compound", .compound },
        .{ "connection", .connection },                             .{ "dns", .dns },
        .{ "externalAccountRequired", .external_account_required }, .{ "incorrectResponse", .incorrect_response },
        .{ "invalidContact", .invalid_contact },                    .{ "malformed", .malformed },
        .{ "orderNotReady", .order_not_ready },                     .{ "rateLimited", .rate_limited },
        .{ "rejectedIdentifier", .rejected_identifier },            .{ "serverInternal", .server_internal },
        .{ "tls", .tls },                                           .{ "unauthorized", .unauthorized },
        .{ "unsupportedContact", .unsupported_contact },            .{ "unsupportedIdentifier", .unsupported_identifier },
        .{ "userActionRequired", .user_action_required },
    };

    /// The type a problem document's `type` URI names (exact, case-sensitive).
    pub fn fromUri(uri: []const u8) ProblemType {
        const prefix = "urn:ietf:params:acme:error:";
        if (!std.mem.startsWith(u8, uri, prefix)) return .other;
        const name = uri[prefix.len..];
        for (names) |e| if (std.mem.eql(u8, e[0], name)) return e[1];
        return .other;
    }
};

/// Bounds of the structured problem `lastProblemInfo` keeps; a longer field
/// is cut and the cut is flagged (`truncated`), never passed off as whole.
pub const problem_type_max = 128;
pub const problem_detail_max = 256;
pub const max_subproblems = 8;
pub const subproblem_detail_max = 160;
pub const identifier_value_max = 253; // a DNS name (RFC 1035)
pub const max_problem_algorithms = 16;
pub const problem_algorithm_max = 32;

/// One RFC 8555 §6.7.1 subproblem: what went wrong for which identifier.
pub const Subproblem = struct {
    kind: ProblemType,
    type: []const u8,
    detail: []const u8,
    /// `identifier.type` (`dns`, `ip`), "" when absent.
    identifier_type: []const u8,
    identifier_value: []const u8,
};

/// The last problem document, structured (lego's `acme.ProblemDetails`,
/// certmagic's `acme.Problem`). Slices borrow the client: valid until the
/// next request through it, and only for the `Client` that recorded it -- a
/// by-value copy of a `Client` keeps subproblem slices into the original
/// (delta audit D F3; do not move a `Client` that is in use, as for its
/// challenge responders).
pub const ProblemInfo = struct {
    kind: ProblemType,
    /// The `type` URI as sent.
    type: []const u8,
    detail: []const u8,
    /// HTTP status of the refusing response; null for a problem read from
    /// an `invalid` order or authorization (it came with a 200).
    status: ?u16,
    subproblems: []const Subproblem,
    /// The JWS algorithms the CA takes, from its `badSignatureAlgorithm` answer
    /// (RFC 8555 §6.2; empty when it named none). Information for the caller,
    /// who may choose another account key: the client never changes it by
    /// itself, since the list comes from whoever answered (§10.2: a bogus one is a
    /// downgrade).
    algorithms: []const []const u8 = &.{},
    /// A field was cut to its bound, or more than `max_subproblems` or
    /// `max_problem_algorithms` came.
    truncated: bool,
};

const ProblemStore = struct {
    set: bool = false,
    kind: ProblemType = .other,
    status: ?u16 = null,
    truncated: bool = false,
    type_buf: [problem_type_max]u8 = undefined,
    type_len: usize = 0,
    detail_buf: [problem_detail_max]u8 = undefined,
    detail_len: usize = 0,
    sub_n: usize = 0,
    sub_view: [max_subproblems]Subproblem = undefined,
    sub_type: [max_subproblems][problem_type_max]u8 = undefined,
    sub_detail: [max_subproblems][subproblem_detail_max]u8 = undefined,
    sub_id_type: [max_subproblems][16]u8 = undefined,
    sub_id_value: [max_subproblems][identifier_value_max]u8 = undefined,
    alg_n: usize = 0,
    alg_view: [max_problem_algorithms][]const u8 = undefined,
    alg_buf: [max_problem_algorithms][problem_algorithm_max]u8 = undefined,

    fn copy(st: *ProblemStore, dst: []u8, src: []const u8) usize {
        const n = @min(dst.len, src.len);
        if (n < src.len) st.truncated = true;
        @memcpy(dst[0..n], src[0..n]);
        return n;
    }

    fn record(st: *ProblemStore, p: *const Problem, status: ?u16) void {
        st.* = .{ .set = true, .kind = ProblemType.fromUri(p.type.s), .status = status };
        st.type_len = st.copy(&st.type_buf, p.type.s);
        st.detail_len = st.copy(&st.detail_buf, p.detail.s);
        if (p.subproblems.total > p.subproblems.n) st.truncated = true;
        for (p.subproblems.slice(), 0..) |sp, i| {
            const id = sp.identifier;
            const tl = st.copy(&st.sub_type[i], sp.type);
            const dl = st.copy(&st.sub_detail[i], sp.detail);
            const itl = st.copy(&st.sub_id_type[i], id.type);
            const ivl = st.copy(&st.sub_id_value[i], id.value);
            st.sub_view[i] = .{
                .kind = ProblemType.fromUri(sp.type),
                .type = st.sub_type[i][0..tl],
                .detail = st.sub_detail[i][0..dl],
                .identifier_type = st.sub_id_type[i][0..itl],
                .identifier_value = st.sub_id_value[i][0..ivl],
            };
        }
        st.sub_n = p.subproblems.n;
        if (p.algorithms.total > p.algorithms.n) st.truncated = true;
        for (p.algorithms.items[0..p.algorithms.n], 0..) |name, i|
            st.alg_view[i] = st.alg_buf[i][0..st.copy(&st.alg_buf[i], name)];
        st.alg_n = p.algorithms.n;
    }
};

/// The most recent problem document, structured, or null when the last
/// refusal carried none (or the last request was not refused). Branch on
/// `kind` (`.already_revoked`, `.bad_csr`, `.unauthorized`, …) instead of
/// parsing `lastProblem`'s text.
pub fn lastProblemInfo(c: *const Client) ?ProblemInfo {
    const st = &c.problem_info;
    if (!st.set) return null;
    return .{
        .kind = st.kind,
        .type = st.type_buf[0..st.type_len],
        .detail = st.detail_buf[0..st.detail_len],
        .status = st.status,
        .subproblems = st.sub_view[0..st.sub_n],
        .algorithms = st.alg_view[0..st.alg_n],
        .truncated = st.truncated,
    };
}

/// The HTTP-01 challenge responder to wire into the server that answers
/// for the ordered domains on port 80: register
/// `client.challengeResponder().middleware()` on the `router` (before
/// routes). The order flow populates and cleans its token map. The returned
/// pointer is into the `Client`, which must not move or be `deinit`ed while the
/// middleware is in use (see `init`).
pub fn challengeResponder(c: *Client) *Responder {
    return &c.responder;
}

/// The TLS-ALPN-01 validation-cert store (RFC 8737) to wire into the caller's
/// TLS listener: on a ClientHello for one of the ordered domains that offers
/// ALPN `acme-tls/1`, the listener looks up the SNI via
/// `tlsAlpnResponder().getMaterial()` and serves the returned certificate +
/// key, completing the handshake under that ALPN protocol. The order flow
/// (with `Options.challenge_type == .tls_alpn_01`) populates and cleans the
/// store; running the TLS listener itself is app-side (out of scope here).
pub fn tlsAlpnResponder(c: *Client) *TlsAlpnResponder {
    return &c.tls_alpn;
}

// ── account ─────────────────────────────────────────────────────────────────

/// Create (or fetch) the ACME account for the account key — RFC 8555 §7.3.
/// Idempotent: an existing account comes back 200 with the same URL, so
/// re-running with a persisted key is safe. `obtain` calls this
/// automatically; explicit use is for checking credentials early.
pub fn register(c: *Client) Error!void {
    try c.ensureDirectory();
    if (c.kid != null) return;

    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();

    // RFC 8555 §7.3.4: the inner JWS MACs the account JWK with the CA's key
    // and names the newAccount URL, so it is built per request URL.
    var eab_jws: ?[]u8 = null;
    if (c.options.eab) |eab| {
        eab_jws = jws.signEab(a, c.account_key.publicKey(), eab.kid, eab.hmac_key, c.dir.?.new_account) catch
            return error.OutOfMemory;
    }

    var out: std.Io.Writer.Allocating = .init(a);
    var js: std.json.Stringify = .{ .writer = &out.writer, .options = .{} };
    writeRegisterPayload(&js, c.options, eab_jws) catch return error.OutOfMemory;

    const pr = try c.postJws(a, c.dir.?.new_account, out.written(), .jwk);
    if (pr.status != 200 and pr.status != 201) {
        return c.problemError(pr.status, pr.body, pr.retry_after_s);
    }
    const loc = pr.location orelse return error.MalformedResponse;
    c.kid = try c.gpa.dupe(u8, loc);
}

fn writeRegisterPayload(js: *std.json.Stringify, options: Options, eab_jws: ?[]const u8) !void {
    try js.beginObject();
    if (options.terms_of_service_agreed) {
        try js.objectField("termsOfServiceAgreed");
        try js.write(true);
    }
    if (options.contact.len != 0) {
        try js.objectField("contact");
        try js.write(options.contact);
    }
    if (eab_jws) |inner| {
        try js.objectField("externalAccountBinding");
        try js.beginWriteRaw();
        try js.writer.writeAll(inner);
        js.endWriteRaw();
    }
    try js.endObject();
}

// ── account lifecycle (RFC 8555 §7.3.2, §7.3.5, §7.3.6) ─────────────────────

/// Replace the account's contact URLs (`UpdateReg` in x/crypto/acme): POST
/// `{"contact":[…]}` to the account URL. Registers first when needed. Pass an
/// empty slice to clear them.
pub fn updateContact(c: *Client, contacts: []const []const u8) Error!void {
    try c.register();

    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var out: std.Io.Writer.Allocating = .init(a);
    var js: std.json.Stringify = .{ .writer = &out.writer, .options = .{} };
    writeContactPayload(&js, contacts) catch return error.OutOfMemory;
    const pr = try c.postJws(a, c.kid.?, out.written(), .kid);
    if (pr.status != 200) {
        return c.problemError(pr.status, pr.body, pr.retry_after_s);
    }
}

fn writeContactPayload(js: *std.json.Stringify, contacts: []const []const u8) !void {
    try js.beginObject();
    try js.objectField("contact");
    try js.write(contacts);
    try js.endObject();
}

/// Switch the account to `new_key` (`AccountKeyRollover`; RFC 8555 §7.3.5): a
/// pointer to an `Es256.KeyPair`, an `Es384.KeyPair`, an `MlDsa65.KeyPair` (any
/// `jws` pair, of the old key's algorithm or another) or an `AnyKeyPair`. The
/// outer JWS is signed with the current key (kid = account URL), the inner
/// one with the new key (`jwk`, no nonce) over `{account, oldKey}`, both for
/// the directory's `keyChange` URL (`error.NotSupported` without one). On
/// success the client signs with `new_key` from then on and has wiped the old
/// one; persist `new_key` — the old key no longer opens the account. On
/// failure (e.g. 409, the new key already belongs to an account) nothing
/// changes. A transport failure (`HttpFailed`, `Timeout`) leaves it unknown
/// whether the CA applied the change: retry with the same `new_key` — a CA
/// that did answers 409 for it, and a client built with `new_key` then opens
/// the account. An RSA `new_key` is held by pointer, as in `init`.
pub fn rolloverKey(c: *Client, new_key: anytype) Error!void {
    try c.register();
    const key_change = c.dir.?.key_change orelse return error.NotSupported;

    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();

    // Inner payload: {"account": <account URL>, "oldKey": <old JWK>}.
    var old_jwk_buf: [jws.max_canonical_jwk_len]u8 = undefined;
    const old_jwk = jws.canonicalJwk(&old_jwk_buf, c.account_key.publicKey()) catch unreachable; // max-sized buf
    var inner_payload: std.Io.Writer.Allocating = .init(a);
    {
        var js: std.json.Stringify = .{ .writer = &inner_payload.writer, .options = .{} };
        writeRolloverPayload(&js, c.kid.?, old_jwk) catch return error.OutOfMemory;
    }
    const inner = jws.sign(a, new_key, inner_payload.written(), .{
        .nonce = null,
        .url = key_change,
        .kid = null, // embed the NEW key's jwk
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.SigningFailed => return error.SigningFailed,
        error.ThreadUnavailable => return error.ThreadUnavailable,
    };

    const pr = try c.postJws(a, key_change, inner, .kid);
    if (pr.status != 200) {
        return c.problemError(pr.status, pr.body, pr.retry_after_s);
    }
    // The CA now knows only the new key.
    std.crypto.secureZero(u8, std.mem.asBytes(&c.account_key));
    jws.copyPairInto(&c.account_key, new_key);
}

fn writeRolloverPayload(js: *std.json.Stringify, account_url: []const u8, old_jwk: []const u8) !void {
    try js.beginObject();
    try js.objectField("account");
    try js.write(account_url);
    try js.objectField("oldKey");
    try js.beginWriteRaw();
    try js.writer.writeAll(old_jwk);
    js.endWriteRaw();
    try js.endObject();
}

/// Deactivate the account (`DeactivateReg`; RFC 8555 §7.3.6): POST
/// `{"status":"deactivated"}` to the account URL. Irreversible — the CA stops
/// accepting requests for this account and its pending orders end. On success
/// `accountUrl` is null again, and the client must not be used for issuance.
pub fn deactivate(c: *Client) Error!void {
    try c.register();

    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const pr = try c.postJws(a, c.kid.?, "{\"status\":\"deactivated\"}", .kid);
    if (pr.status != 200) {
        return c.problemError(pr.status, pr.body, pr.retry_after_s);
    }
    c.gpa.free(c.kid.?);
    c.kid = null;
}

// ── revocation (RFC 8555 §7.6) ──────────────────────────────────────────────

/// Revoke `cert_der` (DER) as the account that holds it (`kid`-signed). The
/// CA must list `revokeCert` in its directory (`error.NotSupported` else).
/// `reason` null leaves the member out, which the CA reads as `unspecified`.
pub fn revoke(c: *Client, cert_der: []const u8, reason: ?Reason) Error!void {
    try c.register();
    const url = c.dir.?.revoke_cert orelse return error.NotSupported;
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const payload = try revokePayload(a, cert_der, reason);
    const pr = try c.postSigned(a, url, payload, .kid, &c.account_key);
    if (pr.status != 200) {
        return c.problemError(pr.status, pr.body, pr.retry_after_s);
    }
}

/// Revoke `cert_der` signed with the certificate's own key (`RevokeCert` with
/// the certificate key; the `jwk` form of RFC 8555 §7.6) — for a lost or
/// compromised account where the certificate key is still at hand. `cert_key`
/// is a pointer to an `Es256.KeyPair`, an `Es384.KeyPair`, an `AnyKeyPair` or an
/// `x509.MlDsaKeyPair` (what `obtain` made and `x509.mlDsaPrivateKeyFromPem` reads
/// back for an ML-DSA `cert_key_alg`). Needs no registered account.
pub fn revokeWithCertKey(c: *Client, cert_der: []const u8, cert_key: anytype, reason: ?Reason) Error!void {
    try c.ensureDirectory();
    const url = c.dir.?.revoke_cert orelse return error.NotSupported;
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();

    const payload = try revokePayload(a, cert_der, reason);
    const pr = try c.postSigned(a, url, payload, .jwk, cert_key);
    if (pr.status != 200) {
        return c.problemError(pr.status, pr.body, pr.retry_after_s);
    }
}

fn revokePayload(a: Allocator, cert_der: []const u8, reason: ?Reason) Error![]const u8 {
    const cert_b64 = try jws.base64UrlEncodeAlloc(a, cert_der);
    var out: std.Io.Writer.Allocating = .init(a);
    var js: std.json.Stringify = .{ .writer = &out.writer, .options = .{} };
    writeRevokePayload(&js, cert_b64, reason) catch return error.OutOfMemory;
    return out.written();
}

fn writeRevokePayload(js: *std.json.Stringify, cert_b64: []const u8, reason: ?Reason) !void {
    try js.beginObject();
    try js.objectField("certificate");
    try js.write(cert_b64);
    if (reason) |r| {
        try js.objectField("reason");
        try js.write(@backingInt(r));
    }
    try js.endObject();
}

// ── ARI (RFC 9773) ──────────────────────────────────────────────────────────

/// The CA's suggested renewal window for a certificate (RFC 9773 §4.2).
pub const RenewalInfo = struct {
    /// Window start and end, epoch seconds. Renew at a time chosen in
    /// `[window_start, window_end]` (`pickTime`); at or after the end, now.
    window_start: i64,
    window_end: i64,
    /// A page explaining a window that was moved (incident, revocation), gpa-owned.
    explanation_url: ?[]u8,
    /// `Retry-After`, seconds: when to ask again (RFC 9773 §4.3), or null.
    retry_after_s: ?u64,

    pub fn deinit(r: *RenewalInfo, gpa: Allocator) void {
        if (r.explanation_url) |u| gpa.free(u);
        r.* = undefined;
    }

    /// A uniformly random second inside the window (RFC 9773 §4.2 asks
    /// clients to spread over it rather than all renew at the start).
    pub fn pickTime(r: RenewalInfo, random: std.Random) i64 {
        if (r.window_end <= r.window_start) return r.window_start;
        // Total on any i64 window: the difference of two ordered i64 is exact
        // as a wrapping u64 (up to 2^64-1), and start + offset <= end fits i64.
        const span: u64 = @as(u64, @bitCast(r.window_end)) -% @as(u64, @bitCast(r.window_start));
        const off = random.uintAtMost(u64, span);
        return @bitCast(@as(u64, @bitCast(r.window_start)) +% off);
    }
};

/// Ask the CA when `cert_der` should be renewed (RFC 9773 §4.2): an
/// unauthenticated GET of `<renewalInfo>/<CertID>`. `error.NotSupported` when
/// the directory has no `renewalInfo` — fall back to `needsRenewal`. The
/// certificate must carry an authorityKeyIdentifier (`x509.ariCertId`).
pub fn renewalInfo(c: *Client, cert_der: []const u8) Error!RenewalInfo {
    try c.ensureDirectory();
    const base = c.dir.?.renewal_info orelse return error.NotSupported;
    const cert_id = x509.ariCertId(c.gpa, cert_der) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.MalformedCertificate => return error.MalformedResponse,
        error.NoAuthorityKeyIdentifier => {
            c.note("certificate has no authorityKeyIdentifier; no ARI CertID");
            return error.MalformedResponse;
        },
    };
    defer c.gpa.free(cert_id);
    const url = try c.gpa.print("{s}/{s}", .{ std.mem.trimEnd(u8, base, "/"), cert_id });
    defer c.gpa.free(url);

    c.clearProblem();
    var res = c.http_client.request(.get, url, .{ .redirect_filter = c.urlFilter() }) catch |err| return mapHttpError(err);
    defer res.deinit();
    try c.harvestNonce(&res);
    const body = try c.readBody(&res, c.gpa);
    defer c.gpa.free(body);
    if (res.status != 200)
        return c.problemError(res.status, body, c.retryAfterHeader(res.header("retry-after")));
    var info = try parseRenewalInfo(c.gpa, body);
    info.retry_after_s = c.retryAfterHeader(res.header("retry-after"));
    return info;
}

/// The certificate profiles the CA advertises (`meta.profiles`), empty when
/// it has none. Borrowed from the client; valid until `deinit`.
pub fn profiles(c: *Client) Error![]const Profile {
    try c.ensureDirectory();
    return c.dir.?.profiles;
}

/// The directory's `meta` (terms of service, website, CAA identities, whether an external
/// account is required). Borrowed from the client; valid until `deinit`.
pub fn directoryMeta(c: *Client) Error!DirectoryMeta {
    try c.ensureDirectory();
    const d = &c.dir.?;
    return .{
        .terms_of_service = d.meta_tos,
        .website = d.meta_website,
        .caa_identities = d.meta_caa,
        .external_account_required = d.meta_eab,
    };
}

/// `renewalInfo` for the first certificate of a PEM chain (`Certificate.chain_pem`).
pub fn renewalInfoPem(c: *Client, chain_pem: []const u8) Error!RenewalInfo {
    const der_bytes = x509.pemDecode(c.gpa, "CERTIFICATE", chain_pem) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    defer c.gpa.free(der_bytes);
    return c.renewalInfo(der_bytes);
}

fn parseRenewalInfo(gpa: Allocator, body: []const u8) Error!RenewalInfo {
    const Json = struct {
        suggestedWindow: struct { start: []const u8 = "", end: []const u8 = "" } = .{},
        explanationURL: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSlice(Json, gpa, body, .{ .ignore_unknown_fields = true }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    defer parsed.deinit();
    const start = parseRfc3339(parsed.value.suggestedWindow.start) orelse return error.MalformedResponse;
    const end = parseRfc3339(parsed.value.suggestedWindow.end) orelse return error.MalformedResponse;
    // RFC 9773 §4.2: the end MUST be after the start.
    if (end <= start) return error.MalformedResponse;
    const url: ?[]u8 = if (parsed.value.explanationURL) |u| try gpa.dupe(u8, u) else null;
    return .{ .window_start = start, .window_end = end, .explanation_url = url, .retry_after_s = null };
}

/// RFC 3339 `date-time` → epoch seconds: `YYYY-MM-DDThh:mm:ss[.frac](Z|±hh:mm)`
/// (`T` may be `t`, `Z` may be `z`), parsed by `datefmt`. Fractions are
/// dropped; a leap second (`:60`) is refused, as in Go's `time.Parse`. Null on
/// anything else.
fn parseRfc3339(s: []const u8) ?i64 {
    const p = datefmt.parseRfc3339(s) catch return null;
    const off_min = p.off_min orelse return null; // always set: the offset is required
    return datefmt.partsToUnix(p) - @as(i64, off_min) * 60;
}

const rfc3339_len = datefmt.rfc3339_max_len;

/// Epoch seconds → `YYYY-MM-DDThh:mm:ssZ` (UTC; years past 9999 are not
/// representable in four digits and clamp there).
fn formatRfc3339(buf: *[rfc3339_len]u8, epoch: u64) []const u8 {
    const max: u64 = 253402300799; // 9999-12-31T23:59:59Z
    const parts = datefmt.unixToParts(@intCast(@min(epoch, max)));
    // The date is in 0000..9999 and the offset is none, so this cannot fail.
    return datefmt.bufRfc3339(buf, parts, 0) catch unreachable;
}

// ── the order flow ──────────────────────────────────────────────────────────

/// An issued certificate: the PEM chain as the CA delivered it (leaf
/// first) plus the freshly generated leaf key.
pub const Certificate = struct {
    /// `application/pem-certificate-chain` body, gpa-owned.
    chain_pem: []u8,
    /// The leaf private key, gpa-owned: an `EC PRIVATE KEY` PEM (RFC 5915), an
    /// `RSA PRIVATE KEY` PEM (PKCS#1) for `cert_key_alg = .rs256`, or a PKCS#8
    /// `PRIVATE KEY` PEM (seed form, RFC 9881) for an ML-DSA key.
    key_pem: []u8,
    /// Leaf `notAfter`, epoch seconds — feed it to `needsRenewal` later.
    not_after: u64,

    pub fn deinit(cert: *Certificate, gpa: Allocator) void {
        gpa.free(cert.chain_pem);
        std.crypto.secureZero(u8, cert.key_pem);
        gpa.free(cert.key_pem);
        cert.* = undefined;
    }
};

/// Run the whole RFC 8555 issuance for `domains` (dNSName identifiers):
/// newOrder → one authorization per identifier, solved with
/// `Options.challenge_type` → finalize with a fresh P-256 CSR → download the
/// chain. Registers the account on first use. The proof channel must be
/// ready before calling this: the HTTP-01 responder reachable on port 80, the
/// TLS-ALPN-01 store wired into a listener on 443, or the DNS-01 publisher
/// set. A wildcard (`*.example.org`) is accepted with `dns_01` only.
///
/// The same steps one by one, for a caller that needs them apart (an order
/// resumed after a restart, a challenge type per authorization, a manual
/// DNS step): `newOrder`, `solveAuthorization` (or `fetchAuthorization` +
/// `acceptChallenge` + `waitAuthorization`), `waitOrder`, `finalize`,
/// `downloadChain`.
pub fn obtain(c: *Client, domains: []const []const u8) Error!Certificate {
    return c.obtainWith(domains, .{});
}

/// `obtain` with per-call options (`ObtainOptions`): ARI `replaces`, a
/// profile, validity, a preferred chain. The certificate key follows
/// `Options.cert_key_alg`.
pub fn obtainWith(c: *Client, domains: []const []const u8, opts: ObtainOptions) Error!Certificate {
    // Refused before an order is placed (keygen comes after the authorizations).
    if (c.options.cert_key_alg == .rs256) switch (c.options.cert_rsa_bits) {
        2048, 3072, 4096 => {},
        else => {
            c.note("cert_rsa_bits must be 2048, 3072 or 4096");
            return error.UnsupportedKeySize;
        },
    };
    var order = try c.orderReady(domains, opts);
    defer order.deinit();

    // Finalize with a CSR for a fresh certificate key (§7.4; the account
    // key MUST NOT be reused as the certificate key — §11.1). `cert_key`
    // itself is transient scratch: the actual output is `key_pem` below
    // (a separate PEM-encoded copy), so the raw in-memory KeyPair is wiped
    // at scope exit rather than left resident for the rest of the request.
    // Fail-closed draw: this key is what the issued certificate will
    // attest to, and it goes on to terminate TLS for the domain.
    var cert_key: jws.AnyKeyPair = undefined;
    // An RSA pair is tens of KiB: it lives on the heap (wiped, then freed)
    // and the union holds a pointer to it.
    var rsa_pair: ?*rsa.KeyPair = null;
    defer if (rsa_pair) |kp| {
        std.crypto.secureZero(u8, std.mem.asBytes(kp));
        c.gpa.destroy(kp);
    };
    // An ML-DSA key is its 32-byte seed (the pair is derived per use).
    var ml_pair: ?x509.MlDsaKeyPair = null;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ml_pair));
    switch (c.options.cert_key_alg) {
        .rs256 => {
            const kp = try c.gpa.create(rsa.KeyPair);
            rsa_pair = kp;
            jws.generateRsaKeyPairOwnStack(kp, c.options.cert_rsa_bits, c.io) catch |err| switch (err) {
                error.InvalidBits => unreachable, // checked above
                error.OutOfMemory => return error.OutOfMemory,
                error.ThreadUnavailable => return error.ThreadUnavailable,
            };
            cert_key = .{ .rs256 = kp };
        },
        .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |alg| {
            // Not `= undefined` then `.?`: an optional assigned `undefined` is UB to unwrap.
            ml_pair = .{ .set = alg.mlDsa().?, .seed = @splat(0) };
            x509.generateMlDsaKeyPair(&ml_pair.?, alg.mlDsa().?, c.io);
        },
        .es256, .es384, .es512 => |alg| jws.generateAnyKeyPair(&cert_key, alg.jwsAlg().?, c.io) catch unreachable, // EC arms only
    }
    defer std.crypto.secureZero(u8, std.mem.asBytes(&cert_key));
    const csr_result = if (ml_pair) |*mp|
        x509.csrDerWith(c.gpa, mp, domains, opts.csr_extensions)
    else
        x509.csrDerWith(c.gpa, &cert_key, domains, opts.csr_extensions);
    const csr_der = csr_result catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidDomain => return error.InvalidDomain,
        error.DuplicateExtension => return error.InvalidCsr,
        error.SigningFailed, error.ValueTooLarge => return error.SigningFailed,
        error.ThreadUnavailable => return error.ThreadUnavailable,
    };
    defer c.gpa.free(csr_der);

    var chain = try c.finalizeAndDownload(&order, csr_der, opts.preferred_chain);
    errdefer chain.deinit(c.gpa);
    const key_pem = if (ml_pair) |*mp|
        try x509.mlDsaPrivateKeyToPem(c.gpa, mp)
    else if (rsa_pair) |kp|
        try x509.rsaPrivateKeyToPem(c.gpa, kp)
    else
        try x509.ecPrivateKeyToPem(c.gpa, &cert_key);
    return .{ .chain_pem = chain.chain_pem, .key_pem = key_pem, .not_after = chain.not_after };
}

/// A chain issued for a caller's CSR (`obtainWithCsr`): no key — the caller
/// holds it.
pub const IssuedChain = struct {
    /// `application/pem-certificate-chain` body, gpa-owned.
    chain_pem: []u8,
    /// Leaf `notAfter`, epoch seconds.
    not_after: u64,

    pub fn deinit(ch: *IssuedChain, gpa: Allocator) void {
        gpa.free(ch.chain_pem);
        ch.* = undefined;
    }
};

/// Issue a certificate for an existing CSR (DER), whose key never leaves the
/// caller (an HSM, a key reused across renewals, a CSR from another tool;
/// lego `--csr`, certbot `certonly --csr`). The identifiers ordered are the
/// CSR's dNSName SANs, checked like `obtain`'s domains; the self-signature
/// must verify (`x509.parseCsrAny`).
pub fn obtainWithCsr(c: *Client, csr_der: []const u8, opts: ObtainOptions) Error!IssuedChain {
    var csr = x509.parseCsrAnyKey(c.gpa, csr_der) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            c.note("the CSR does not parse or its signature does not verify");
            return error.InvalidCsr;
        },
    };
    defer csr.deinit();

    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();

    // The identifiers: the dNSName SANs, then the iPAddress ones as text.
    const names = try a.alloc([]const u8, csr.sans.len + csr.ip_sans.len);
    @memcpy(names[0..csr.sans.len], csr.sans);
    for (names[csr.sans.len..], csr.ip_sans) |*slot, octets| {
        const ip: netaddr.Ip = if (octets.len == 4) .{ .v4 = octets[0..4].* } else .{ .v6 = octets[0..16].* };
        var buf: [netaddr.max_ip_text_len]u8 = undefined;
        slot.* = try a.dupe(u8, netaddr.formatIp(ip, &buf));
    }
    var order = try c.orderReady(names, opts);
    defer order.deinit();
    return c.finalizeAndDownload(&order, csr_der, opts.preferred_chain);
}

/// Validate the identifiers against the configured challenge, place the
/// order and solve every authorization; returns once the order is `ready`.
fn orderReady(c: *Client, domains: []const []const u8, opts: ObtainOptions) Error!Order {
    if (domains.len == 0) return error.InvalidDomain;
    for (domains) |name| {
        if (try ipIdentifier(name) != null) {
            // RFC 8738 §7: an IP is never validated over DNS.
            if (c.options.challenge_type == .dns_01) return error.InvalidDomain;
            continue;
        }
        if (x509.isValidDomain(name)) continue;
        if (c.options.challenge_type == .dns_01 and x509.isValidWildcardDomain(name)) continue;
        return error.InvalidDomain;
    }
    if (c.solverFor(c.options.challenge_type) == null) return error.DnsPublisherMissing;

    var order = try c.newOrder(domains, .{
        .replaces = opts.replaces,
        .profile = opts.profile,
        .profile_mode = opts.profile_mode,
        .not_before = opts.not_before,
        .not_after = opts.not_after,
    });
    errdefer order.deinit();

    // Authorizations (§7.5) — one round per identifier.
    if (order.authorizations.len == 0) return error.MalformedResponse;
    for (order.authorizations) |authz_url| try c.solveAuthorization(authz_url);

    // All authorizations valid → the order becomes ready (it may have been
    // ready immediately when every authorization was already valid). A
    // pre-finalize `valid` would be a reused order whose certificate
    // belongs to a key we never had — refuse it rather than hand back a
    // chain that cannot match our fresh key.
    try c.waitOrder(&order, .ready);
    if (order.status == .valid) {
        c.note("order already valid before finalize (reused order, no key)");
        return error.OrderFailed;
    }
    return order;
}

fn finalizeAndDownload(c: *Client, order: *Order, csr_der: []const u8, preferred_chain: ?[]const u8) Error!IssuedChain {
    try c.finalize(order, csr_der);
    try c.waitOrder(order, .valid);
    return c.downloadChain(order, preferred_chain);
}

// ── the order flow, step by step (instant-acme / lego-style handles) ────────

/// Per-order knobs of `newOrder` (the order half of `ObtainOptions`).
pub const OrderOptions = struct {
    /// RFC 9773 §5: the ARI CertID of the certificate this order replaces.
    replaces: ?[]const u8 = null,
    /// A profile the CA advertises (`profiles`); see `ObtainOptions.profile`.
    profile: ?[]const u8 = null,
    profile_mode: ProfileMode = .required,
    /// Requested validity, epoch seconds (RFC 8555 §7.4).
    not_before: ?u64 = null,
    not_after: ?u64 = null,
};

/// An order (RFC 8555 §7.1.3) as the CA last described it. Owns its memory;
/// `waitOrder` and `finalize` refresh it in place.
pub const Order = struct {
    arena: std.heap.ArenaAllocator,
    /// The order URL (newOrder's `Location`) — persist it to resume the
    /// order later with `fetchOrder`.
    url: []const u8,
    status: Status,
    /// The identifier values, as the CA lists them.
    identifiers: []const []const u8,
    /// Authorization URLs, one per identifier (`fetchAuthorization`,
    /// `solveAuthorization`).
    authorizations: []const []const u8,
    finalize: []const u8,
    /// Present once the order is `valid` (`downloadChain`).
    certificate: ?[]const u8,
    /// RFC 3339, as the CA sent it.
    expires: ?[]const u8,

    pub fn deinit(o: *Order) void {
        o.arena.deinit();
        o.* = undefined;
    }
};

/// One challenge of an authorization (RFC 8555 §7.1.5).
pub const Challenge = struct {
    /// The CA's type string ("http-01", "dns-account-01", …).
    type: []const u8,
    /// `type` as a challenge this client can solve, else null.
    kind: ?ChallengeType,
    url: []const u8,
    token: []const u8,
    status: Status,
};

/// An authorization (RFC 8555 §7.1.4) as the CA last described it. Owns its
/// memory.
pub const Authorization = struct {
    arena: std.heap.ArenaAllocator,
    url: []const u8,
    status: Status,
    /// The identifier value: a domain (the base name for a wildcard) or an IP
    /// literal (`ip`).
    identifier: []const u8,
    ip: bool,
    /// §7.1.4: the authorization is for `*.<identifier>`.
    wildcard: bool,
    expires: ?[]const u8,
    challenges: []const Challenge,

    /// The first challenge of `kind`, or null when the CA does not offer it.
    pub fn challenge(az: *const Authorization, kind: ChallengeType) ?Challenge {
        for (az.challenges) |ch| if (ch.kind == kind) return ch;
        return null;
    }

    pub fn deinit(az: *Authorization) void {
        az.arena.deinit();
        az.* = undefined;
    }
};

/// Place an order (RFC 8555 §7.4) for `identifiers`: domains, wildcards
/// (`*.example.org`) and IP literals in canonical form (RFC 8738).
/// Registers the account on first use. Which identifiers a challenge can
/// validate is checked by `solveAuthorization`, not here.
pub fn newOrder(c: *Client, identifiers: []const []const u8, opts: OrderOptions) Error!Order {
    if (identifiers.len == 0) return error.InvalidDomain;
    for (identifiers) |name| {
        if (try ipIdentifier(name) != null) continue;
        if (!x509.isValidDomain(name) and !x509.isValidWildcardDomain(name)) return error.InvalidDomain;
    }
    try c.register();

    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var out: std.Io.Writer.Allocating = .init(a);
    var js: std.json.Stringify = .{ .writer = &out.writer, .options = .{} };
    const profile: ?[]const u8 = if (opts.profile) |want| blk: {
        for (c.dir.?.profiles) |offered| {
            if (std.mem.eql(u8, offered.name, want)) break :blk want;
        }
        switch (opts.profile_mode) {
            .required => {
                c.note("the CA does not advertise the requested profile");
                return error.NotSupported;
            },
            .preferred => break :blk null,
        }
    } else null;
    writeOrderPayload(&js, identifiers, .{
        .replaces = opts.replaces,
        .profile = profile,
        .not_before = opts.not_before,
        .not_after = opts.not_after,
    }) catch return error.OutOfMemory;

    const pr = try c.postJws(a, c.dir.?.new_order, out.written(), .kid);
    if (pr.status != 201) return c.problemError(pr.status, pr.body, pr.retry_after_s);
    return loadOrder(c.gpa, pr.location orelse return error.MalformedResponse, pr.body, identifiers.len);
}

/// The order at `url` (POST-as-GET, RFC 8555 §7.4) — resume an order whose
/// URL was persisted.
pub fn fetchOrder(c: *Client, url: []const u8) Error!Order {
    try c.register();
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const pr = try c.postJws(arena.allocator(), url, "", .kid);
    if (pr.status != 200) return c.problemError(pr.status, pr.body, pr.retry_after_s);
    return loadOrder(c.gpa, url, pr.body, max_resumed_identifiers);
}

/// `fetchOrder` does not know how many identifiers the order was placed with:
/// the most it accepts from the CA (Let's Encrypt allows 100 names).
const max_resumed_identifiers = 100;

/// Which state `waitOrder` waits for.
pub const OrderTarget = enum {
    /// Every authorization is valid: finalize next. A CA may skip to
    /// `valid` (an order it had already finalized); `order.status` says.
    ready,
    /// Finalized and issued: `order.certificate` is set.
    valid,
};

/// Poll `order` (pacing from `Retry-After`, else `Options.poll_interval_ms`;
/// `Options.max_polls` tries) until it reaches `target`; refreshes `order`.
/// `invalid` → `error.OrderFailed`.
pub fn waitOrder(c: *Client, order: *Order, target: OrderTarget) Error!void {
    var polls: u32 = 0;
    var wait_ms: ?u64 = null;
    while (polls < c.options.max_polls) : (polls += 1) {
        if (wait_ms) |ms| try c.sleepMs(ms);
        var arena = std.heap.ArenaAllocator.init(c.gpa);
        defer arena.deinit();
        const pr = try c.postJws(arena.allocator(), order.url, "", .kid);
        if (pr.status != 200) return c.problemError(pr.status, pr.body, pr.retry_after_s);
        try replaceOrder(c.gpa, order, pr.body);
        switch (order.status) {
            .valid => return,
            .ready => if (target == .ready) return,
            .invalid => {
                c.noteOrderProblem(pr.body);
                return error.OrderFailed;
            },
            .pending, .processing => {},
            else => return error.MalformedResponse,
        }
        wait_ms = pr.retry_after_ms orelse c.options.poll_interval_ms;
    }
    return error.PollTimeout;
}

/// Finalize a `ready` order with `csr_der` (RFC 8555 §7.4) and refresh
/// `order` from the CA's answer; `waitOrder(.valid)` next.
pub fn finalize(c: *Client, order: *Order, csr_der: []const u8) Error!void {
    // §7.1.3: `finalize` is required; a CA that left it out is malformed,
    // not a transport failure.
    _ = http.Url.parse(order.finalize) catch {
        c.note("the order has no usable finalize URL");
        return error.MalformedResponse;
    };
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const csr_b64 = try jws.base64UrlEncodeAlloc(a, csr_der);
    var fout: std.Io.Writer.Allocating = .init(a);
    var fjs: std.json.Stringify = .{ .writer = &fout.writer, .options = .{} };
    writeFinalizePayload(&fjs, csr_b64) catch return error.OutOfMemory;

    const fpr = try c.postJws(a, order.finalize, fout.written(), .kid);
    if (fpr.status != 200) return c.problemError(fpr.status, fpr.body, fpr.retry_after_s);
    try replaceOrder(c.gpa, order, fpr.body);
}

/// How many `Link rel="alternate"` chains `downloadChain` looks at (certbot
/// and lego look at a handful); a CA's longer list is cut here.
pub const max_alternate_chains = 8;

/// A chain longer than this many certificates is `MalformedResponse` (public
/// chains have 2-4); keeps `verifyChain` and the PEM walk bounded.
pub const max_chain_certs = 10;

/// RFC 8555 §7.4.2's media type for a downloaded chain.
const pem_chain_type = "application/pem-certificate-chain";

/// Download the chain of a `valid` order (RFC 8555 §7.4.2) — or, with
/// `preferred_chain`, the first of the default and alternate chains whose
/// topmost certificate's issuer CN matches (no match: the default).
pub fn downloadChain(c: *Client, order: *const Order, preferred_chain: ?[]const u8) Error!IssuedChain {
    const cert_url = order.certificate orelse {
        c.note("the order has no certificate yet (not valid)");
        return error.MalformedResponse;
    };
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const cpr = try c.postSignedAccept(a, cert_url, "", .kid, &c.account_key, pem_chain_type);
    if (cpr.status != 200) return c.problemError(cpr.status, cpr.body, cpr.retry_after_s);
    var pem: []const u8 = cpr.body;
    if (preferred_chain) |want| {
        if (!try topIssuerIs(a, pem, want)) {
            for (cpr.alternates) |alt_url| {
                // Each alternate lives in its own short-lived arena; only the
                // chosen one is copied into `a`.
                var alt_arena = std.heap.ArenaAllocator.init(c.gpa);
                defer alt_arena.deinit();
                const aa = alt_arena.allocator();
                // An alternate is optional: whatever goes wrong fetching one
                // (but memory) keeps the default chain already in hand.
                const apr = c.postSignedAccept(aa, alt_url, "", .kid, &c.account_key, pem_chain_type) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => continue,
                };
                if (apr.status != 200) continue;
                if (try topIssuerIs(aa, apr.body, want)) {
                    pem = try a.dupe(u8, apr.body);
                    break;
                }
            }
        }
    }
    const chain_pem = try certificateBlocks(c.gpa, pem);
    errdefer c.gpa.free(chain_pem);
    const not_after = x509.certNotAfter(c.gpa, chain_pem) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    return .{ .chain_pem = chain_pem, .not_after = not_after };
}

/// The `CERTIFICATE` blocks of a downloaded chain, each as it was written with
/// its line ending; whatever else the CA put around them is dropped (the chain
/// is stored and served as it is). No certificate, more than
/// `max_chain_certs`, or a block without its END line is `MalformedResponse`.
fn certificateBlocks(gpa: Allocator, text: []const u8) Error![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var count: usize = 0;
    var it: keycodec.pem.Iterator = .init(text);
    while (it.next() catch return error.MalformedResponse) |block| {
        if (!std.mem.eql(u8, block.label, "CERTIFICATE")) continue;
        if (count == max_chain_certs) return error.MalformedResponse;
        count += 1;
        const start = @intFromPtr(block.label.ptr) - @intFromPtr(text.ptr) - "-----BEGIN ".len;
        try out.appendSlice(gpa, text[start..it.pos]);
        const rest = text[it.pos..];
        try out.appendSlice(gpa, if (std.mem.startsWith(u8, rest, "\r\n")) "\r\n" else "\n");
    }
    if (count == 0) return error.MalformedResponse;
    return out.toOwnedSlice(gpa);
}

/// Whether the issuer of the LAST certificate in `chain_pem` has the common
/// name `cn` (the certbot / lego `--preferred-chain` rule). A chain that does
/// not parse is no match.
fn topIssuerIs(a: Allocator, chain_pem: []const u8, cn: []const u8) Error!bool {
    const begin = "-----BEGIN CERTIFICATE-----";
    const last = std.mem.findLast(u8, chain_pem, begin) orelse return false;
    const der_bytes = x509.pemDecode(a, "CERTIFICATE", chain_pem[last..]) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return false,
    };
    const issuer_cn = x509.issuerCommonName(der_bytes) orelse return false;
    return std.mem.eql(u8, issuer_cn, cn);
}

/// The authorization at `url` (POST-as-GET, RFC 8555 §7.5).
pub fn fetchAuthorization(c: *Client, url: []const u8) Error!Authorization {
    try c.register();
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    const pr = try c.postJws(a, url, "", .kid);
    if (pr.status != 200) return c.problemError(pr.status, pr.body, pr.retry_after_s);
    const info = try parseAuthz(a, pr.body);
    // Every allocation before `.arena = arena` copies the arena's state: one
    // made after it would land in a node the copy does not know (a leak).
    const url_copy = try a.dupe(u8, url);
    return .{
        .arena = arena,
        .url = url_copy,
        .status = info.status,
        .identifier = info.identifier,
        .ip = info.ip,
        .wildcard = info.wildcard,
        .expires = info.expires,
        .challenges = info.challenges,
    };
}

/// The RFC 8555 §8.1 key authorization of `token` under the account key —
/// what an HTTP-01 response carries, and what DNS-01 and TLS-ALPN-01 hash.
pub fn keyAuthorization(c: *const Client, buf: *[jws.max_key_authorization_len]u8, token: []const u8) Error![]const u8 {
    return jws.keyAuthorization(buf, token, c.account_key.publicKey()) catch error.MalformedResponse; // a non-token
}

/// Tell the CA the challenge at `url` is ready to be validated (POST `{}`,
/// RFC 8555 §7.5.1). The proof must be in place first.
pub fn acceptChallenge(c: *Client, url: []const u8) Error!void {
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const pr = try c.postJws(arena.allocator(), url, "{}", .kid);
    if (pr.status != 200) return c.problemError(pr.status, pr.body, pr.retry_after_s);
}

/// Poll the authorization at `url` until it is `valid`; `invalid` (or any
/// other final state) → `error.AuthorizationFailed` with the challenge's
/// error in `lastProblem`.
pub fn waitAuthorization(c: *Client, url: []const u8) Error!void {
    var polls: u32 = 0;
    var wait_ms: ?u64 = null; // no wait before the first re-check
    while (polls < c.options.max_polls) : (polls += 1) {
        if (wait_ms) |ms| try c.sleepMs(ms);
        var arena = std.heap.ArenaAllocator.init(c.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const ppr = try c.postJws(a, url, "", .kid);
        if (ppr.status != 200) return c.problemError(ppr.status, ppr.body, ppr.retry_after_s);
        const state = try parseAuthz(a, ppr.body);
        switch (state.status) {
            .valid => return,
            .pending, .processing => wait_ms = ppr.retry_after_ms orelse c.options.poll_interval_ms,
            else => {
                c.noteAuthzProblem(ppr.body);
                return error.AuthorizationFailed;
            },
        }
    }
    return error.PollTimeout;
}

/// Give up an authorization (RFC 8555 §7.5.2: POST `{"status":"deactivated"}`)
/// — e.g. one for a name the caller no longer controls, so it cannot be
/// reused by a later order.
pub fn deactivateAuthorization(c: *Client, url: []const u8) Error!void {
    var arena = std.heap.ArenaAllocator.init(c.gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const pr = try c.postJws(a, url, "{\"status\":\"deactivated\"}", .kid);
    if (pr.status != 200) return c.problemError(pr.status, pr.body, pr.retry_after_s);
    const state = try parseAuthz(a, pr.body);
    if (state.status != .deactivated) return error.MalformedResponse;
}

/// One authorization the way `obtain` does it: fetch it, present the proof
/// for `Options.challenge_type` through its `Solver` (`Options.solvers`, else
/// the built-in one), accept the challenge, wait for `valid`, clean up.
/// An already-valid authorization is accepted as-is.
pub fn solveAuthorization(c: *Client, url: []const u8) Error!void {
    var authz = try c.fetchAuthorization(url);
    defer authz.deinit();
    switch (authz.status) {
        .valid => return,
        .pending => {},
        else => {
            c.note("authorization is neither pending nor valid");
            return error.AuthorizationFailed;
        },
    }
    const kind = c.options.challenge_type;
    const ch = authz.challenge(kind) orelse {
        c.note(switch (kind) {
            .http_01 => "authorization offers no http-01 challenge",
            .tls_alpn_01 => "authorization offers no tls-alpn-01 challenge",
            .dns_01 => "authorization offers no dns-01 challenge",
        });
        return error.AuthorizationFailed;
    };
    switch (kind) {
        // A custom Solver (a webroot writer, say) gets the identifier: the
        // CA's string is checked to be a host name before it gets that far.
        // RFC 8738 §6: for tls-alpn-01 an IP goes under its reverse name.
        .http_01, .tls_alpn_01 => if (!authz.ip and !x509.isValidDomain(authz.identifier)) return error.MalformedResponse,
        // The identifier is the base name even for a wildcard order (§7.1.4:
        // `wildcard: true` rides beside it); an IP never goes over DNS.
        .dns_01 => if (authz.ip or !x509.isValidDomain(authz.identifier)) return error.MalformedResponse,
    }
    if (authz.ip and netaddr.parseIp(authz.identifier) == null) return error.MalformedResponse;
    var ka_buf: [jws.max_key_authorization_len]u8 = undefined;
    const req: ChallengeRequest = .{
        .type = kind,
        .identifier = authz.identifier,
        .ip = authz.ip,
        .wildcard = authz.wildcard,
        .token = ch.token,
        .key_authorization = try c.keyAuthorization(&ka_buf, ch.token),
    };
    const solver = c.solverFor(kind) orelse return error.DnsPublisherMissing;
    solver.present(solver.ctx, &req) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.SolverFailed => {
            c.note(if (kind == .dns_01) "DNS-01 TXT record was not published" else "the challenge solver failed to present the proof");
            return if (kind == .dns_01) error.DnsPublishFailed else error.SolverFailed;
        },
    };
    defer solver.cleanup(solver.ctx, &req);
    try c.acceptChallenge(ch.url);
    try c.waitAuthorization(url);
}

// ── challenge solvers ───────────────────────────────────────────────────────

/// What a `Solver` must put in place for one challenge.
pub const ChallengeRequest = struct {
    type: ChallengeType,
    /// The authorization's identifier: a domain (the base name for a
    /// wildcard) or, when `ip`, an IP literal.
    identifier: []const u8,
    ip: bool,
    wildcard: bool,
    token: []const u8,
    /// RFC 8555 §8.1 `token "." base64url(JWK thumbprint)`. HTTP-01 serves it
    /// verbatim at `/.well-known/acme-challenge/<token>`.
    key_authorization: []const u8,

    /// DNS-01: the TXT record name, `_acme-challenge.<identifier>`.
    pub fn dnsRecordName(r: *const ChallengeRequest, buf: *[dns01_max_name_len]u8) error{InvalidDomain}![]const u8 {
        return dns01RecordName(buf, r.identifier);
    }

    /// DNS-01: the TXT value, base64url(SHA-256(key authorization)).
    pub fn dnsTxtValue(r: *const ChallengeRequest) [jws.dns01_txt_len]u8 {
        return jws.dns01TxtValueFromKeyAuthorization(r.key_authorization);
    }

    /// TLS-ALPN-01: the acmeIdentifier extension value, SHA-256(key
    /// authorization) (RFC 8737 §3).
    pub fn tlsAlpnIdentifier(r: *const ChallengeRequest) [32]u8 {
        return jws.acmeIdentifierFromKeyAuthorization(r.key_authorization);
    }

    /// TLS-ALPN-01: the SNI the CA sends — the domain, or an IP's reverse
    /// name (RFC 8738 §6).
    pub fn tlsAlpnSni(r: *const ChallengeRequest, buf: *[max_reverse_name_len]u8) []const u8 {
        if (r.ip) if (netaddr.parseIp(r.identifier)) |addr| return reverseName(buf, addr);
        return r.identifier;
    }
};

/// `Canceled`: the io cancelled the call while the solver waited (a DNS publisher polling for
/// propagation, say); the client returns it as `error.Canceled`, not as `SolverFailed`.
pub const SolverError = error{ OutOfMemory, SolverFailed, Canceled };

/// A challenge solver (lego's provider, certmagic's `acmez.Solver`): put the
/// proof in place, and take it away again. The three built-ins
/// (`challengeResponder`, `tlsAlpnResponder`, `Options.dns_publisher`) are
/// solvers too; one in `Options.solvers` replaces the built-in of its type.
pub const Solver = struct {
    ctx: ?*anyopaque = null,
    type: ChallengeType,
    /// Make the proof visible to the CA and return once it is (for DNS-01:
    /// after propagation). `error.SolverFailed` aborts the authorization
    /// (`error.SolverFailed`, `error.DnsPublishFailed` for DNS-01).
    present: *const fn (ctx: ?*anyopaque, req: *const ChallengeRequest) SolverError!void,
    /// Called once for every `present` that succeeded, whatever the outcome.
    cleanup: *const fn (ctx: ?*anyopaque, req: *const ChallengeRequest) void,
};

/// The solver `solveAuthorization` uses for `kind`: the caller's from
/// `Options.solvers`, else the built-in (null: DNS-01 without a publisher).
fn solverFor(c: *Client, kind: ChallengeType) ?Solver {
    for (c.options.solvers) |s| if (s.type == kind) return s;
    return switch (kind) {
        .http_01 => .{ .ctx = c, .type = .http_01, .present = presentHttp01, .cleanup = cleanupHttp01 },
        .tls_alpn_01 => .{ .ctx = c, .type = .tls_alpn_01, .present = presentTlsAlpn01, .cleanup = cleanupTlsAlpn01 },
        .dns_01 => if (c.options.dns_publisher == null) null else .{ .ctx = c, .type = .dns_01, .present = presentDns01, .cleanup = cleanupDns01 },
    };
}

fn clientOf(ctx: ?*anyopaque) *Client {
    return @ptrCast(@alignCast(ctx.?));
}

fn presentHttp01(ctx: ?*anyopaque, req: *const ChallengeRequest) SolverError!void {
    try clientOf(ctx).responder.set(req.token, req.key_authorization);
}

fn cleanupHttp01(ctx: ?*anyopaque, req: *const ChallengeRequest) void {
    clientOf(ctx).responder.remove(req.token);
}

fn presentDns01(ctx: ?*anyopaque, req: *const ChallengeRequest) SolverError!void {
    const publisher = clientOf(ctx).options.dns_publisher.?;
    var name_buf: [dns01_max_name_len]u8 = undefined;
    const value = req.dnsTxtValue();
    const name = req.dnsRecordName(&name_buf) catch return error.SolverFailed;
    if (!publisher.present(publisher.ctx, name, &value)) return error.SolverFailed;
}

fn cleanupDns01(ctx: ?*anyopaque, req: *const ChallengeRequest) void {
    const publisher = clientOf(ctx).options.dns_publisher.?;
    var name_buf: [dns01_max_name_len]u8 = undefined;
    const value = req.dnsTxtValue();
    // An over-long identifier failed `presentDns01` the same way: nothing to remove.
    const name = req.dnsRecordName(&name_buf) catch return;
    publisher.cleanup(publisher.ctx, name, &value);
}

/// Build the RFC 8737 validation certificate for the identifier and publish
/// it in the TLS-ALPN store under the SNI the CA sends (the caller's TLS
/// listener serves it under ALPN `acme-tls/1`). The fresh leaf key is
/// transient scratch — only its PEM copy is stored, so the raw KeyPair is
/// wiped at scope exit.
fn presentTlsAlpn01(ctx: ?*anyopaque, req: *const ChallengeRequest) SolverError!void {
    const c = clientOf(ctx);
    var material = try tlsAlpnValidation(c.io, c.gpa, req);
    defer material.deinit(c.gpa);
    var sni_buf: [max_reverse_name_len]u8 = undefined;
    try c.tls_alpn.set(req.tlsAlpnSni(&sni_buf), material.cert_der, material.key_pem);
}

/// The RFC 8737 validation certificate for a TLS-ALPN-01 `req` (a fresh
/// P-256 key, self-signed, the critical `acmeIdentifier` extension), for a
/// solver of the caller's own (`Solver`) that serves it under ALPN
/// `acme-tls/1` for `req.tlsAlpnSni`. Caller frees with `Material.deinit`
/// (which wipes the key).
pub fn tlsAlpnValidation(io: std.Io, gpa: Allocator, req: *const ChallengeRequest) SolverError!TlsAlpnResponder.Material {
    const acme_id = req.tlsAlpnIdentifier();
    // Short-lived and never published, but it still signs a certificate a
    // TLS client is about to accept — same draw as the issuance key.
    var cert_key: jws.KeyPair = undefined;
    jws.generateKeyPair(&cert_key, io);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&cert_key));

    // Deterministic positive, minimal serial derived from the identifier.
    var serial: [16]u8 = acme_id[0..16].*;
    serial[0] = (serial[0] & 0x7f) | 0x01;

    const cert_der = x509.tlsAlpnCertDer(
        gpa,
        &cert_key,
        req.identifier,
        acme_id,
        &serial,
        x509.tls_alpn_not_before,
        x509.tls_alpn_not_after,
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // The identifier was checked before; a signing failure is
        // astronomically rare.
        error.InvalidDomain, error.SigningFailed, error.ValueTooLarge => return error.SolverFailed,
    };
    errdefer gpa.free(cert_der);
    const key_pem = try x509.ecPrivateKeyToPem(gpa, &cert_key);
    return .{ .cert_der = cert_der, .key_pem = key_pem };
}

fn cleanupTlsAlpn01(ctx: ?*anyopaque, req: *const ChallengeRequest) void {
    var sni_buf: [max_reverse_name_len]u8 = undefined;
    clientOf(ctx).tls_alpn.remove(req.tlsAlpnSni(&sni_buf));
}

/// Longest reverse-DNS name: 32 nibble labels of an IPv6 address + "ip6.arpa".
pub const max_reverse_name_len = 32 * 2 + "ip6.arpa".len;

/// The reverse-DNS name of `ip` (RFC 1035 §3.5 `in-addr.arpa`, RFC 3596 §2.5
/// `ip6.arpa`) — the SNI a CA sends for an IP's TLS-ALPN-01 (RFC 8738 §6).
fn reverseName(buf: *[max_reverse_name_len]u8, ip: netaddr.Ip) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    switch (ip) {
        .v4 => |q| w.print("{d}.{d}.{d}.{d}.in-addr.arpa", .{ q[3], q[2], q[1], q[0] }) catch unreachable,
        .v6 => |b| {
            var i: usize = 16;
            while (i > 0) {
                i -= 1;
                w.print("{x}.{x}.", .{ b[i] & 0xf, b[i] >> 4 }) catch unreachable;
            }
            w.writeAll("ip6.arpa") catch unreachable;
        },
    }
    return w.buffered();
}

/// RFC 8738 §3: an IP identifier's value is the canonical textual form
/// (dotted quad; RFC 5952 for IPv6). Null when `name` is not an IP literal;
/// `error.InvalidDomain` when it is one in another spelling.
fn ipIdentifier(name: []const u8) error{InvalidDomain}!?netaddr.Ip {
    const ip = netaddr.parseIp(name) orelse return null;
    var buf: [netaddr.max_ip_text_len]u8 = undefined;
    if (!std.mem.eql(u8, netaddr.formatIp(ip, &buf), name)) return error.InvalidDomain;
    return ip;
}

const OrderExtras = struct {
    replaces: ?[]const u8 = null,
    profile: ?[]const u8 = null,
    not_before: ?u64 = null,
    not_after: ?u64 = null,
};

fn writeOrderPayload(js: *std.json.Stringify, domains: []const []const u8, extras: OrderExtras) !void {
    try js.beginObject();
    try js.objectField("identifiers");
    try js.beginArray();
    for (domains) |name| {
        try js.beginObject();
        try js.objectField("type");
        try js.write(if (netaddr.parseIp(name) != null) "ip" else "dns");
        try js.objectField("value");
        try js.write(name);
        try js.endObject();
    }
    try js.endArray();
    if (extras.replaces) |cert_id| {
        try js.objectField("replaces");
        try js.write(cert_id);
    }
    if (extras.profile) |name| {
        try js.objectField("profile");
        try js.write(name);
    }
    var tbuf: [rfc3339_len]u8 = undefined;
    if (extras.not_before) |t| {
        try js.objectField("notBefore");
        try js.write(formatRfc3339(&tbuf, t));
    }
    if (extras.not_after) |t| {
        try js.objectField("notAfter");
        try js.write(formatRfc3339(&tbuf, t));
    }
    try js.endObject();
}

fn writeFinalizePayload(js: *std.json.Stringify, csr_b64: []const u8) !void {
    try js.beginObject();
    try js.objectField("csr");
    try js.write(csr_b64);
    try js.endObject();
}

/// An `Order` owning a parse of `body`, at `url`.
/// RFC 8555 §7.1.3 gives an order one authorization per identifier, so the
/// CA's `authorizations` (and `identifiers`) lists cannot be longer than the
/// `max_identifiers` we ordered (a wildcard and its base name are two
/// identifiers and two authorizations); more is `MalformedResponse`, before
/// the client signs a request per entry.
fn loadOrder(gpa: Allocator, url: []const u8, body: []const u8, max_identifiers: usize) Error!Order {
    var arena = std.heap.ArenaAllocator.init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();
    // `parseOrder`'s strings may point into the body it parsed: keep a copy.
    const info = try parseOrder(a, try a.dupe(u8, body));
    if (info.authorizations.len > max_identifiers or info.identifiers.len > max_identifiers)
        return error.MalformedResponse;
    // Allocate before the arena is copied into the result (see
    // `fetchAuthorization`).
    const url_copy = try a.dupe(u8, url);
    return .{
        .arena = arena,
        .url = url_copy,
        .status = info.status,
        .identifiers = info.identifiers,
        .authorizations = info.authorizations,
        .finalize = info.finalize,
        .certificate = info.certificate,
        .expires = info.expires,
    };
}

/// Refresh `order` from `body`; on error `order` is unchanged.
fn replaceOrder(gpa: Allocator, order: *Order, body: []const u8) Error!void {
    // The refreshed order cannot grow past what it was created with.
    const fresh = try loadOrder(gpa, order.url, body, @max(order.authorizations.len, order.identifiers.len));
    order.deinit();
    order.* = fresh;
}

// ── ACME JSON vocabulary ────────────────────────────────────────────────────

/// RFC 8555 §7.1.6 resource states (orders, authorizations, challenges).
pub const Status = enum { pending, processing, ready, valid, invalid, deactivated, expired, revoked, unknown };

fn statusFromString(s: []const u8) Status {
    return std.meta.stringToEnum(Status, s) orelse .unknown;
}

const OrderInfo = struct {
    status: Status,
    finalize: []const u8,
    certificate: ?[]const u8,
    authorizations: []const []const u8,
    identifiers: []const []const u8,
    expires: ?[]const u8,
};

fn parseOrder(a: Allocator, body: []const u8) Error!OrderInfo {
    const OrderJson = struct {
        status: []const u8 = "",
        authorizations: []const []const u8 = &.{},
        finalize: []const u8 = "",
        certificate: ?[]const u8 = null,
        identifiers: []const struct { type: []const u8 = "", value: []const u8 = "" } = &.{},
        expires: ?[]const u8 = null,
    };
    const parsed = std.json.parseFromSliceLeaky(OrderJson, a, body, .{
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    return .{
        .status = statusFromString(parsed.status),
        .finalize = parsed.finalize,
        .certificate = parsed.certificate,
        .authorizations = parsed.authorizations,
        .identifiers = ids: {
            const ids = try a.alloc([]const u8, parsed.identifiers.len);
            for (ids, parsed.identifiers) |*d, id| d.* = id.value;
            break :ids ids;
        },
        .expires = parsed.expires,
    };
}

const AuthzInfo = struct {
    status: Status,
    /// The authorization's dNS identifier value (the domain) — the SAN and
    /// SNI key for the TLS-ALPN-01 validation certificate.
    identifier: []const u8,
    /// The identifier's type is "ip" (RFC 8738).
    ip: bool,
    /// §7.1.4: the authorization is for `*.<identifier>`.
    wildcard: bool,
    expires: ?[]const u8,
    /// Every challenge offered, in the CA's order.
    challenges: []const Challenge,
    http01: ?ChallengeInfo,
    tls_alpn01: ?ChallengeInfo,
    dns01: ?ChallengeInfo,
};

const ChallengeInfo = struct {
    url: []const u8,
    token: []const u8,
};

fn parseAuthz(a: Allocator, body: []const u8) Error!AuthzInfo {
    const AuthzJson = struct {
        status: []const u8 = "",
        identifier: IdentifierJson = .{},
        wildcard: bool = false,
        expires: ?[]const u8 = null,
        challenges: []const ChallengeJson = &.{},

        const IdentifierJson = struct {
            type: []const u8 = "",
            value: []const u8 = "",
        };
        const ChallengeJson = struct {
            type: []const u8 = "",
            url: []const u8 = "",
            token: []const u8 = "",
            status: []const u8 = "",
        };
    };
    const parsed = std.json.parseFromSliceLeaky(AuthzJson, a, body, .{
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    var http01: ?ChallengeInfo = null;
    var tls_alpn01: ?ChallengeInfo = null;
    var dns01: ?ChallengeInfo = null;
    const all = try a.alloc(Challenge, parsed.challenges.len);
    for (all, parsed.challenges) |*d, ch| d.* = .{
        .type = ch.type,
        .kind = challengeKind(ch.type),
        .url = ch.url,
        .token = ch.token,
        .status = statusFromString(ch.status),
    };
    for (parsed.challenges) |ch| {
        if (http01 == null and std.mem.eql(u8, ch.type, "http-01")) {
            http01 = .{ .url = ch.url, .token = ch.token };
        } else if (tls_alpn01 == null and std.mem.eql(u8, ch.type, "tls-alpn-01")) {
            tls_alpn01 = .{ .url = ch.url, .token = ch.token };
        } else if (dns01 == null and std.mem.eql(u8, ch.type, "dns-01")) {
            dns01 = .{ .url = ch.url, .token = ch.token };
        }
    }
    return .{
        .status = statusFromString(parsed.status),
        .identifier = parsed.identifier.value,
        .ip = std.mem.eql(u8, parsed.identifier.type, "ip"),
        .wildcard = parsed.wildcard,
        .expires = parsed.expires,
        .challenges = all,
        .http01 = http01,
        .tls_alpn01 = tls_alpn01,
        .dns01 = dns01,
    };
}

fn challengeKind(t: []const u8) ?ChallengeType {
    if (std.mem.eql(u8, t, "http-01")) return .http_01;
    if (std.mem.eql(u8, t, "tls-alpn-01")) return .tls_alpn_01;
    if (std.mem.eql(u8, t, "dns-01")) return .dns_01;
    return null;
}

/// A problem document, read leniently (delta audit 2026-11-05 F1, F2): a
/// member of the wrong JSON type is skipped as absent, never a failed parse,
/// so a CA's malformed `subproblems` cannot hide the `type` that decides
/// `RateLimited` or the badNonce retry. At most `max_subproblems`
/// subproblems are materialised; the rest are skipped without allocating
/// (a 1 MiB `[{},{},...]` allocated 66 MB as a typed slice) and counted.
const Problem = struct {
    type: LenientString = .{},
    detail: LenientString = .{},
    subproblems: Subproblems = .{},
    algorithms: Algorithms = .{},

    const Identifier = struct { type: []const u8 = "", value: []const u8 = "" };
    const Sub = struct {
        type: []const u8 = "",
        detail: []const u8 = "",
        identifier: Identifier = .{},
    };

    /// A JSON string, or "" for any other value.
    const LenientString = struct {
        s: []const u8 = "",

        pub fn jsonParse(gpa: Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!LenientString {
            return .{ .s = try lenientString(gpa, source, options) };
        }
    };

    const Subproblems = struct {
        items: [max_subproblems]Sub = undefined,
        n: usize = 0,
        /// Every array element, kept or not.
        total: usize = 0,

        pub fn slice(sp: *const Subproblems) []const Sub {
            return sp.items[0..sp.n];
        }

        pub fn jsonParse(gpa: Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!Subproblems {
            var out: Subproblems = .{};
            if (try source.peekNextTokenType() != .array_begin) {
                try source.skipValue();
                return out;
            }
            _ = try source.next();
            while (try source.peekNextTokenType() != .array_end) {
                out.total +|= 1;
                if (out.n < max_subproblems and try source.peekNextTokenType() == .object_begin) {
                    out.items[out.n] = try parseSub(gpa, source, options);
                    out.n += 1;
                } else try source.skipValue();
            }
            _ = try source.next();
            return out;
        }
    };

    /// The strings of the `algorithms` array (RFC 8555 §6.2); any other value is
    /// an empty list, an element that is no string is counted and dropped.
    const Algorithms = struct {
        items: [max_problem_algorithms][]const u8 = undefined,
        n: usize = 0,
        /// Every array element, kept or not.
        total: usize = 0,

        pub fn jsonParse(gpa: Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!Algorithms {
            var out: Algorithms = .{};
            if (try source.peekNextTokenType() != .array_begin) {
                try source.skipValue();
                return out;
            }
            _ = try source.next();
            while (try source.peekNextTokenType() != .array_end) {
                out.total +|= 1;
                if (out.n < max_problem_algorithms and try source.peekNextTokenType() == .string) {
                    out.items[out.n] = try lenientString(gpa, source, options);
                    out.n += 1;
                } else try source.skipValue();
            }
            _ = try source.next();
            return out;
        }
    };

    fn parseSub(gpa: Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))!Sub {
        _ = try source.next(); // object_begin
        var sub: Sub = .{};
        while (true) {
            const key = switch (try source.nextAllocMax(gpa, .alloc_if_needed, options.max_value_len.?)) {
                .object_end => return sub,
                .string, .allocated_string => |k| k,
                else => return error.UnexpectedToken,
            };
            if (std.mem.eql(u8, key, "type")) {
                sub.type = try lenientString(gpa, source, options);
            } else if (std.mem.eql(u8, key, "detail")) {
                sub.detail = try lenientString(gpa, source, options);
            } else if (std.mem.eql(u8, key, "identifier") and try source.peekNextTokenType() == .object_begin) {
                _ = try source.next();
                while (true) {
                    const ik = switch (try source.nextAllocMax(gpa, .alloc_if_needed, options.max_value_len.?)) {
                        .object_end => break,
                        .string, .allocated_string => |k| k,
                        else => return error.UnexpectedToken,
                    };
                    if (std.mem.eql(u8, ik, "type")) {
                        sub.identifier.type = try lenientString(gpa, source, options);
                    } else if (std.mem.eql(u8, ik, "value")) {
                        sub.identifier.value = try lenientString(gpa, source, options);
                    } else try source.skipValue();
                }
            } else try source.skipValue();
        }
    }

    fn lenientString(gpa: Allocator, source: anytype, options: std.json.ParseOptions) std.json.ParseError(@TypeOf(source.*))![]const u8 {
        if (try source.peekNextTokenType() != .string) {
            try source.skipValue();
            return "";
        }
        return switch (try source.nextAllocMax(gpa, .alloc_if_needed, options.max_value_len.?)) {
            .string, .allocated_string => |v| v,
            else => error.UnexpectedToken,
        };
    }
};

const bad_nonce_type = "urn:ietf:params:acme:error:badNonce";
const rate_limited_type = "urn:ietf:params:acme:error:rateLimited";

fn isBadNonce(gpa: Allocator, body: []const u8) bool {
    const parsed = std.json.parseFromSlice(Problem, gpa, body, .{
        .ignore_unknown_fields = true,
    }) catch return false;
    defer parsed.deinit();
    return std.mem.eql(u8, parsed.value.type.s, bad_nonce_type);
}

/// Record a problem document (or a raw-body prefix) for `lastProblem` and,
/// when it is one, `lastProblemInfo`.
fn noteProblem(c: *Client, body: []const u8) void {
    c.noteProblemStatus(body, null);
}

fn noteProblemStatus(c: *Client, body: []const u8, status: ?u16) void {
    c.problem_info.set = false;
    if (std.json.parseFromSlice(Problem, c.gpa, body, .{ .ignore_unknown_fields = true })) |parsed| {
        defer parsed.deinit();
        if (parsed.value.type.s.len != 0) {
            c.notedProblem(&parsed.value, status);
            return;
        }
    } else |_| {}
    const n = @min(body.len, c.problem_buf.len);
    @memcpy(c.problem_buf[0..n], body[0..n]);
    c.problem_len = n;
}

/// Record why an authorization failed: the first challenge's `error`
/// problem (RFC 8555 §8, "the error that caused the challenge to fail"),
/// else the body as `noteProblem` takes it.
///
/// ⛔ The authorization body went to `noteProblem` whole. It is not a
/// problem document, so `lastProblem` held the first bytes of the
/// authorization JSON -- `{ "status": "invalid", "identifier": …` -- and
/// never the reason (Pebble, `tools/pebble.sh`, 2026-10-06).
/// Both forms of a parsed problem: the "type: detail" text and the struct.
fn notedProblem(c: *Client, p: *const Problem, status: ?u16) void {
    var w: std.Io.Writer = .fixed(&c.problem_buf);
    w.print("{s}: {s}", .{ p.type.s, p.detail.s }) catch {}; // truncation is fine
    c.problem_len = w.buffered().len;
    c.problem_info.record(p, status);
}

fn noteAuthzProblem(c: *Client, body: []const u8) void {
    const Authz = struct {
        challenges: []const struct { @"error": ?Problem = null } = &.{},
    };
    if (std.json.parseFromSlice(Authz, c.gpa, body, .{ .ignore_unknown_fields = true })) |parsed| {
        defer parsed.deinit();
        for (parsed.value.challenges) |*ch| if (ch.@"error") |*p| if (p.type.s.len != 0) {
            c.notedProblem(p, null);
            return;
        };
    } else |_| {}
    c.noteProblem(body);
}

/// An `invalid` order's reason: its `error` member (RFC 8555 §7.1.3), not
/// the order object itself.
fn noteOrderProblem(c: *Client, body: []const u8) void {
    const OrderErr = struct { @"error": ?Problem = null };
    if (std.json.parseFromSlice(OrderErr, c.gpa, body, .{ .ignore_unknown_fields = true })) |parsed| {
        defer parsed.deinit();
        if (parsed.value.@"error") |*p| if (p.type.s.len != 0) {
            c.notedProblem(p, null);
            return;
        };
    } else |_| {}
    c.noteProblem(body);
}

/// Record the refusal `body` and turn it into the matching error:
/// `RateLimited` for RFC 8555 §6.6's `rateLimited`, else `AcmeProblem`.
fn problemError(c: *Client, status: u16, body: []const u8, retry_after_s: ?u64) Error {
    c.noteProblemStatus(body, status);
    c.problem_retry_after_s = retry_after_s;
    const parsed = std.json.parseFromSlice(Problem, c.gpa, body, .{
        .ignore_unknown_fields = true,
    }) catch return error.AcmeProblem;
    defer parsed.deinit();
    return if (std.mem.eql(u8, parsed.value.type.s, rate_limited_type)) error.RateLimited else error.AcmeProblem;
}

/// `Retry-After` (delay-seconds or an HTTP-date, RFC 9110 §10.2.3) as
/// seconds from now; a date in the past is 0.
fn retryAfterHeader(c: *Client, value: ?[]const u8) ?u64 {
    const v = std.mem.trim(u8, value orelse return null, " \t");
    if (std.fmt.parseInt(u64, v, 10)) |secs| return secs else |_| {}
    const at = http.conditional.parseHttpDate(v) orelse return null;
    const now: i64 = @intCast(@divTrunc(std.Io.Clock.real.now(c.io).nanoseconds, std.time.ns_per_s));
    return if (at <= now) 0 else @intCast(at - now);
}

fn note(c: *Client, msg: []const u8) void {
    c.problem_info.set = false;
    const n = @min(msg.len, c.problem_buf.len);
    @memcpy(c.problem_buf[0..n], msg[0..n]);
    c.problem_len = n;
}

// ── directory + nonces ──────────────────────────────────────────────────────

fn ensureDirectory(c: *Client) Error!void {
    if (c.dir != null) return;
    c.clearProblem();

    var res = c.http_client.request(.get, c.options.directory_url, .{ .redirect_filter = c.urlFilter() }) catch |err|
        return mapHttpError(err);
    defer res.deinit();
    try c.harvestNonce(&res);
    if (res.status != 200) return error.MalformedResponse;
    const body = try c.readBody(&res, c.gpa);
    defer c.gpa.free(body);

    const DirectoryJson = struct {
        newNonce: []const u8 = "",
        newAccount: []const u8 = "",
        newOrder: []const u8 = "",
        keyChange: ?[]const u8 = null,
        revokeCert: ?[]const u8 = null,
        renewalInfo: ?[]const u8 = null,
        // Optional and informational (RFC 8555 §7.1.1): a `null`, or a
        // member of a shape we do not read, must not make the CA unusable.
        meta: ?std.json.Value = null,
    };
    // `meta` is read as a `std.json.Value`, whose object map cannot be seeded:
    // bound the members before a CA's colliding keys are hashed.
    jsontext.checkLimits(body, .{}) catch return error.MalformedResponse;
    const parsed = std.json.parseFromSlice(DirectoryJson, c.gpa, body, .{
        .ignore_unknown_fields = true,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    defer parsed.deinit();
    // Every resource must be a URL whose scheme passes the CA-URL policy; its
    // host may be any (the directory is the CA's declaration of its origins).
    inline for (.{ parsed.value.newNonce, parsed.value.newAccount, parsed.value.newOrder }) |url| {
        try c.checkDirectoryResource(url);
    }
    // The optional resources: absent is fine, present must be a URL.
    inline for (.{ parsed.value.keyChange, parsed.value.revokeCert, parsed.value.renewalInfo }) |opt| {
        if (opt) |url| try c.checkDirectoryResource(url);
    }

    const new_nonce = try c.gpa.dupe(u8, parsed.value.newNonce);
    errdefer c.gpa.free(new_nonce);
    const new_account = try c.gpa.dupe(u8, parsed.value.newAccount);
    errdefer c.gpa.free(new_account);
    const new_order = try c.gpa.dupe(u8, parsed.value.newOrder);
    errdefer c.gpa.free(new_order);
    const key_change = try dupeOpt(c.gpa, parsed.value.keyChange);
    errdefer if (key_change) |u| c.gpa.free(u);
    const revoke_cert = try dupeOpt(c.gpa, parsed.value.revokeCert);
    errdefer if (revoke_cert) |u| c.gpa.free(u);
    const renewal_info = try dupeOpt(c.gpa, parsed.value.renewalInfo);
    errdefer if (renewal_info) |u| c.gpa.free(u);
    // `meta.profiles` (draft-ietf-acme-profiles): name → description; a
    // non-string description is skipped, not fatal.
    var meta_profiles: ?std.json.ArrayHashMap([]const u8) = null;
    if (parsed.value.meta) |meta| if (meta == .object) if (meta.object.get("profiles")) |pv| if (pv == .object) {
        var m: std.json.ArrayHashMap([]const u8) = .{};
        var it = pv.object.iterator();
        while (it.next()) |kv| if (kv.value_ptr.* == .string)
            try m.map.put(parsed.arena.allocator(), kv.key_ptr.*, kv.value_ptr.string);
        meta_profiles = m;
    };
    const offered = try dupeProfiles(c.gpa, meta_profiles);
    errdefer {
        for (offered) |pr| {
            c.gpa.free(pr.name);
            c.gpa.free(pr.description);
        }
        c.gpa.free(offered);
    }
    // The other members, each on its own: a shape that is not the expected one is skipped.
    var meta_tos: ?[]u8 = null;
    errdefer if (meta_tos) |v| c.gpa.free(v);
    var meta_website: ?[]u8 = null;
    errdefer if (meta_website) |v| c.gpa.free(v);
    var caa_list: std.ArrayList([]u8) = .empty;
    errdefer {
        for (caa_list.items) |v| c.gpa.free(v);
        caa_list.deinit(c.gpa);
    }
    var meta_eab = false;
    if (parsed.value.meta) |meta| if (meta == .object) {
        if (meta.object.get("termsOfService")) |v| if (v == .string) {
            meta_tos = try c.gpa.dupe(u8, v.string);
        };
        if (meta.object.get("website")) |v| if (v == .string) {
            meta_website = try c.gpa.dupe(u8, v.string);
        };
        if (meta.object.get("caaIdentities")) |v| if (v == .array) for (v.array.items) |item| if (item == .string) {
            const owned = try c.gpa.dupe(u8, item.string);
            errdefer c.gpa.free(owned);
            try caa_list.append(c.gpa, owned);
        };
        if (meta.object.get("externalAccountRequired")) |v| if (v == .bool) {
            meta_eab = v.bool;
        };
    };
    const meta_caa = try caa_list.toOwnedSlice(c.gpa);
    c.dir = .{
        .meta_tos = meta_tos,
        .meta_website = meta_website,
        .meta_caa = meta_caa,
        .meta_eab = meta_eab,
        .new_nonce = new_nonce,
        .new_account = new_account,
        .new_order = new_order,
        .key_change = key_change,
        .revoke_cert = revoke_cert,
        .renewal_info = renewal_info,
        .profiles = offered,
    };
}

/// A directory resource: a parseable URL (else `MalformedResponse`) whose
/// scheme passes `schemeAllowed` (else `UrlNotAllowed`). Any host.
fn checkDirectoryResource(c: *Client, url: []const u8) Error!void {
    const u = http.Url.parse(url) catch return error.MalformedResponse;
    if (!c.schemeAllowed(u)) {
        c.note("directory resource is not https");
        return error.UrlNotAllowed;
    }
}

/// RFC 8555 §6.1: ACME runs over HTTPS. The scheme of `directory_url` is
/// admitted too: a caller who configured an `http://` CA (a local test CA)
/// made that choice for every URL of it.
fn schemeAllowed(c: *const Client, u: http.Url) bool {
    if (u.scheme == .https) return true;
    const dir_u = http.Url.parse(c.options.directory_url) catch return false;
    return u.scheme == dir_u.scheme;
}

/// The CA-URL policy (see `Options.allow_cross_host_urls`). A URL that does
/// not parse — userinfo included, which `http.Url.parse` refuses — fails.
fn urlAllowed(c: *const Client, url: []const u8) bool {
    const u = http.Url.parse(url) catch return false;
    return c.parsedUrlAllowed(u);
}

fn parsedUrlAllowed(c: *const Client, u: http.Url) bool {
    if (!c.schemeAllowed(u)) return false;
    if (c.options.allow_cross_host_urls) return true;
    if (http.Url.parse(c.options.directory_url)) |dir_u| {
        if (sameOrigin(u, dir_u)) return true;
    } else |_| {}
    if (c.dir) |d| {
        const listed = [_]?[]const u8{ d.new_nonce, d.new_account, d.new_order, d.key_change, d.revoke_cert, d.renewal_info };
        for (listed) |opt| {
            const s = opt orelse continue;
            const du = http.Url.parse(s) catch continue;
            if (sameOrigin(u, du)) return true;
        }
    }
    for (c.options.extra_allowed_hosts) |entry| {
        if (extraHostOrigin(entry)) |eu| if (sameOrigin(u, eu)) return true;
    }
    return false;
}

/// Same host (ASCII case-insensitive) and same effective port.
fn sameOrigin(a: http.Url, b: http.Url) bool {
    return a.port == b.port and std.ascii.eqlIgnoreCase(a.host, b.host);
}

/// An `extra_allowed_hosts` entry (`host`, `host:port`, `[v6]:port`) as an
/// `https` URL; null when it is not one. `http.Url.parse` keeps slices of its
/// input, which here is a stack buffer, so the host is re-pointed into
/// `entry` (caller-owned) and path/query are constants.
fn extraHostOrigin(entry: []const u8) ?http.Url {
    var buf: [max_extra_host_len + "https:///".len]u8 = undefined;
    if (entry.len > max_extra_host_len) return null; // "" fails the parse below (no host)
    if (std.mem.findAny(u8, entry, "/?#@") != null) return null;
    const text = std.mem.print(&buf, "https://{s}/", .{entry}) catch return null;
    var u = http.Url.parse(text) catch return null;
    const off = @intFromPtr(u.host.ptr) - @intFromPtr(text.ptr) - "https://".len;
    u.host = entry[off..][0..u.host.len];
    u.path = "/";
    u.query = "";
    return u;
}

const max_extra_host_len = 260;

/// The `http.Client` destination gate for the client's GET/HEAD requests:
/// every hop (the first dial included) must pass `parsedUrlAllowed`.
fn urlFilter(c: *Client) http.Client.RedirectFilter {
    return .{ .ctx = c, .allow = filterAllow };
}

fn filterAllow(ctx: ?*anyopaque, from: http.Url, to: http.Url) bool {
    _ = from;
    const c: *const Client = @ptrCast(@alignCast(ctx.?));
    return c.parsedUrlAllowed(to);
}

fn dupeProfiles(gpa: Allocator, map: ?std.json.ArrayHashMap([]const u8)) Allocator.Error![]Profile {
    const m = map orelse return &.{};
    const out = try gpa.alloc(Profile, m.map.count());
    var done: usize = 0;
    errdefer {
        for (out[0..done]) |pr| {
            gpa.free(pr.name);
            gpa.free(pr.description);
        }
        gpa.free(out);
    }
    var it = m.map.iterator();
    while (it.next()) |e| {
        const name = try gpa.dupe(u8, e.key_ptr.*);
        errdefer gpa.free(name);
        out[done] = .{ .name = name, .description = try gpa.dupe(u8, e.value_ptr.*) };
        done += 1;
    }
    return out;
}

fn dupeOpt(gpa: Allocator, s: ?[]const u8) Allocator.Error!?[]u8 {
    return if (s) |v| try gpa.dupe(u8, v) else null;
}

/// Stash the `Replay-Nonce` of any response (RFC 8555 §6.5).
fn harvestNonce(c: *Client, res: *http.Client.Response) Error!void {
    const value = res.header("replay-nonce") orelse return;
    const copy = try c.gpa.dupe(u8, value);
    lockSpin(&c.nonce_lock);
    defer c.nonce_lock.unlock();
    if (c.nonce) |old| c.gpa.free(old);
    c.nonce = copy;
}

/// Take the cached nonce, or fetch a fresh one from newNonce (§7.2).
/// Caller owns the returned string.
fn takeNonce(c: *Client) Error![]u8 {
    {
        lockSpin(&c.nonce_lock);
        defer c.nonce_lock.unlock();
        if (c.nonce) |n| {
            c.nonce = null;
            return n;
        }
    }
    const dir = c.dir orelse return error.NotRegistered;
    var res = c.http_client.request(.head, dir.new_nonce, .{ .redirect_filter = c.urlFilter() }) catch |err|
        return mapHttpError(err);
    defer res.deinit();
    const value = res.header("replay-nonce") orelse return error.MalformedResponse;
    return c.gpa.dupe(u8, value);
}

// ── the signed POST ─────────────────────────────────────────────────────────

const KeyMode = enum { jwk, kid };

const PostResult = struct {
    status: u16,
    /// Response body (allocated from the caller's allocator).
    body: []u8,
    /// `Location` header, if any (same allocator).
    location: ?[]u8,
    /// Parsed integer `Retry-After`, capped, in milliseconds (poll pacing).
    retry_after_ms: ?u64,
    /// `Retry-After` in seconds from now, uncapped, either form (`problemError`).
    retry_after_s: ?u64,
    /// `Link: <url>;rel="alternate"` targets (RFC 8555 §7.4.2), same allocator.
    alternates: []const []const u8 = &.{},
};

/// POST `payload` ("" = POST-as-GET, §6.3) to `url` as a JWS signed with the
/// account key.
/// Handles nonce refill and transparently retries `badNonce` rejections
/// (§6.5). A POST-as-GET that the CA may have received but did not answer
/// (`error.RequestLost`: a kept-alive connection closed under it) goes out once
/// more with a new nonce; a request with a payload is not sent again. Returns whatever status the CA answered — callers decide.
/// `a` provides the result's memory (an arena in the flow).
fn postJws(c: *Client, a: Allocator, url: []const u8, payload: []const u8, mode: KeyMode) Error!PostResult {
    return c.postSigned(a, url, payload, mode, &c.account_key);
}

/// `postJws` signing with `key` (a pointer to any supported key pair) instead
/// of the account key — revocation by the certificate key. `.jwk` mode embeds
/// `key`'s public half; `.kid` mode names the account URL.
fn postSigned(c: *Client, a: Allocator, url: []const u8, payload: []const u8, mode: KeyMode, key: anytype) Error!PostResult {
    return c.postSignedAccept(a, url, payload, mode, key, null);
}

/// `postSigned` with an `Accept` header (RFC 8555 §7.4.2 certificate
/// downloads ask for `application/pem-certificate-chain`).
fn postSignedAccept(c: *Client, a: Allocator, url: []const u8, payload: []const u8, mode: KeyMode, key: anytype, accept: ?[]const u8) Error!PostResult {
    // A new request: what an earlier one left in `lastProblem`/`retryAfter`
    // must not be read as this one's (a renewal failing on a dropped
    // connection would otherwise inherit an old rateLimited's day-long wait).
    c.clearProblem();
    if (!c.urlAllowed(url)) {
        c.note("CA-supplied URL refused by the CA-URL policy (Options.allow_cross_host_urls)");
        return error.UrlNotAllowed;
    }
    const kid: ?[]const u8 = switch (mode) {
        .jwk => null,
        .kid => c.kid orelse return error.NotRegistered,
    };
    var attempts_left: u8 = 3;
    var unavailable_left: u8 = c.options.max_unavailable_retries;
    var lost_read_left = true;
    while (true) {
        const nonce = try c.takeNonce();
        defer c.gpa.free(nonce);
        const body_json = jws.sign(c.gpa, key, payload, .{
            .nonce = nonce,
            .url = url,
            .kid = kid,
        }) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.SigningFailed => return error.SigningFailed,
            error.ThreadUnavailable => return error.ThreadUnavailable,
        };
        defer c.gpa.free(body_json);

        const headers = [2]http.Header{
            .{ .name = "Content-Type", .value = "application/jose+json" },
            .{ .name = "Accept", .value = accept orelse "" },
        };
        var res = c.http_client.request(.post, url, .{
            .headers = headers[0 .. @as(usize, 1) + @intFromBool(accept != null)],
            .body = body_json,
            // RFC 8555 §6.2: the JWS `url` must be the request URL, so a
            // redirected POST can only fail — and a 301-303 turned into a GET
            // would burn the nonce unseen, a 307/308 send the signed body to a
            // host of the CA's choosing. The 3xx comes back as a refusal.
            .follow_redirects = false,
        }) catch |err| {
            // An empty payload only reads (§6.3), so a second one does no
            // harm; `http` cannot know that of a POST and leaves it to us.
            if (err == error.RequestLost and payload.len == 0 and lost_read_left) {
                lost_read_left = false;
                continue;
            }
            return mapHttpError(err);
        };
        defer res.deinit();
        try c.harvestNonce(&res);

        const body = try c.readBody(&res, a);
        if (res.status == 400 and attempts_left > 0 and isBadNonce(c.gpa, body)) {
            attempts_left -= 1;
            a.free(body);
            continue; // fresh nonce was already harvested from this response
        }
        // 503 = the CA is overloaded or in maintenance and did not act on the
        // request (RFC 9110 §15.6.4), so a resend cannot double an action.
        // A short `Retry-After` is honoured; a long one is the caller's call.
        if (res.status == 503 and unavailable_left > 0) {
            // Saturating: the header is the CA's, `secs` can be any u64 (a
            // plain `*` panicked in safe builds); the shift is clamped for
            // the same reason (`max_unavailable_retries` is a u8).
            const wait_ms: u64 = if (c.retryAfterHeader(res.header("retry-after"))) |secs|
                secs *| 1000
            else
                @as(u64, 1000) << @intCast(@min(c.options.max_unavailable_retries - unavailable_left, 20));
            if (wait_ms <= max_unavailable_wait_ms) {
                unavailable_left -= 1;
                a.free(body);
                try c.sleepMs(wait_ms);
                continue;
            }
        }
        return .{
            .status = res.status,
            .body = body,
            .location = if (res.header("location")) |l| try a.dupe(u8, l) else null,
            .retry_after_ms = parseRetryAfter(res.header("retry-after")),
            .retry_after_s = c.retryAfterHeader(res.header("retry-after")),
            .alternates = try alternateLinks(a, &res.head),
        };
    }
}

/// Every `Link` target with `rel="alternate"` (RFC 8288; one header may
/// carry several comma-separated links, and the header may repeat).
fn alternateLinks(a: Allocator, head: anytype) Allocator.Error![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var it = head.iterate();
    while (it.next()) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, "link")) continue;
        var rest = h.value;
        while (std.mem.findScalar(u8, rest, '<')) |lt| {
            if (out.items.len >= max_alternate_chains) return out.toOwnedSlice(a);
            const gt = std.mem.findScalarPos(u8, rest, lt, '>') orelse break;
            const target = rest[lt + 1 .. gt];
            const params_end = std.mem.findScalarPos(u8, rest, gt, ',') orelse rest.len;
            if (isAlternateRel(rest[gt + 1 .. params_end])) try out.append(a, try a.dupe(u8, target));
            rest = rest[params_end..];
        }
    }
    return out.toOwnedSlice(a);
}

/// `;rel="alternate"` / `;rel=alternate` among a link's parameters (the
/// relation type is case-insensitive, and `rel` may list several).
fn isAlternateRel(params: []const u8) bool {
    var it = std.mem.tokenizeScalar(u8, params, ';');
    while (it.next()) |raw| {
        const param = std.mem.trim(u8, raw, " \t");
        const eq = std.mem.findScalar(u8, param, '=') orelse continue;
        if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, param[0..eq], " \t"), "rel")) continue;
        const value = std.mem.trim(u8, std.mem.trim(u8, param[eq + 1 ..], " \t"), "\"");
        var rels = std.mem.tokenizeScalar(u8, value, ' ');
        while (rels.next()) |r| if (std.ascii.eqlIgnoreCase(r, "alternate")) return true;
    }
    return false;
}

/// Integer `Retry-After` seconds → capped milliseconds (HTTP-date form is
/// ignored — the default poll interval covers it).
fn parseRetryAfter(value: ?[]const u8) ?u64 {
    const v = value orelse return null;
    // The same trimming and range as `retryAfterHeader`, so both read one
    // header alike; a huge value saturates into the cap.
    const secs = std.fmt.parseInt(u64, std.mem.trim(u8, v, " \t"), 10) catch return null;
    return @min(secs *| 1000, 15_000);
}

/// The whole response body, at most `max_response_bytes`, under
/// `body_timeout_ms` (the http client's own budget ends with the head).
fn readBody(c: *Client, res: *http.Client.Response, a: Allocator) Error![]u8 {
    return res.readAllAllocTimeout(a, c.options.max_response_bytes, c.options.body_timeout_ms) catch |err|
        mapHttpError(err);
}

fn clearProblem(c: *Client) void {
    c.problem_len = 0;
    c.problem_info.set = false;
    c.problem_retry_after_s = null;
}

fn mapHttpError(err: anyerror) Error {
    return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.Canceled => error.Canceled,
        error.Timeout => error.Timeout,
        // `urlFilter` refused a redirect hop (or http's own https -> http rule).
        error.RedirectRefused => error.UrlNotAllowed,
        else => error.HttpFailed,
    };
}

fn sleepMs(c: *Client, ms: u64) Error!void {
    const d: std.Io.Clock.Duration = .{
        .raw = .fromMilliseconds(@intCast(@min(ms, 60_000))),
        .clock = .awake,
    };
    d.sleep(c.io) catch return error.Canceled;
}

fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

// ── the HTTP-01 challenge responder ─────────────────────────────────────────

/// Serves `GET /.well-known/acme-challenge/<token>` → key authorization
/// (RFC 8555 §8.3) from a thread-safe token map that the order flow
/// populates. Use as an intercepting `router.Middleware` (register before
/// routes): requests outside the ACME path pass through untouched; unknown
/// tokens under it answer 404.
pub const Responder = struct {
    gpa: Allocator,
    lock: std.atomic.Mutex = .unlocked,
    map: std.StringHashMapUnmanaged([]const u8) = .empty,
    /// Set by `initStateless`: the account thumbprint every well-formed token
    /// is answered with.
    thumbprint: ?[jws.thumbprint_b64_len]u8 = null,

    pub const path_prefix = "/.well-known/acme-challenge/";

    pub fn init(gpa: Allocator) Responder {
        return .{ .gpa = gpa };
    }

    /// A stateless responder, for a server that does not run the orders:
    /// any well-formed token (RFC 8555 §8.3, base64url) is answered with
    /// `token.thumbprint`, the key authorization of the account whose key has
    /// `account_thumbprint` (`jws.thumbprintBase64`, a public value). Entries
    /// `set` for a token still come first. That account can then validate
    /// every name whose port 80 reaches this server, so whoever holds its key
    /// can get certificates for them.
    pub fn initStateless(gpa: Allocator, account_thumbprint: [jws.thumbprint_b64_len]u8) Responder {
        return .{ .gpa = gpa, .thumbprint = account_thumbprint };
    }

    pub fn deinit(r: *Responder) void {
        var it = r.map.iterator();
        while (it.next()) |e| {
            r.gpa.free(e.key_ptr.*);
            r.gpa.free(e.value_ptr.*);
        }
        r.map.deinit(r.gpa);
        r.* = undefined;
    }

    /// Publish `key_auth` under `token` (both copied); replaces an
    /// existing entry. The order flow calls this — manual use is only for
    /// out-of-band setups.
    // secret-api-ok: the key authorization is public by design — this responder serves it to anyone over plain HTTP (RFC 8555 §8.3).
    pub fn set(r: *Responder, token: []const u8, key_auth: []const u8) error{OutOfMemory}!void {
        const value = try r.gpa.dupe(u8, key_auth);
        errdefer r.gpa.free(value);
        lockSpin(&r.lock);
        defer r.lock.unlock();
        const gop = try r.map.getOrPut(r.gpa, token);
        if (gop.found_existing) {
            r.gpa.free(gop.value_ptr.*);
        } else {
            gop.key_ptr.* = r.gpa.dupe(u8, token) catch |err| {
                _ = r.map.remove(token);
                return err;
            };
        }
        gop.value_ptr.* = value;
    }

    pub fn remove(r: *Responder, token: []const u8) void {
        lockSpin(&r.lock);
        const kv = r.map.fetchRemove(token);
        r.lock.unlock();
        if (kv) |e| {
            r.gpa.free(e.key);
            r.gpa.free(e.value);
        }
    }

    /// Copy the key authorization for `token` into `buf` (entries may be
    /// removed concurrently, so a borrowed slice would race).
    pub fn lookup(r: *Responder, token: []const u8, buf: []u8) ?[]const u8 {
        lockSpin(&r.lock);
        defer r.lock.unlock();
        if (r.map.get(token)) |value| {
            if (value.len > buf.len) return null;
            @memcpy(buf[0..value.len], value);
            return buf[0..value.len];
        }
        const tp = r.thumbprint orelse return null;
        if (!jws.isValidToken(token)) return null;
        const len = token.len + 1 + tp.len;
        if (len > buf.len) return null;
        @memcpy(buf[0..token.len], token);
        buf[token.len] = '.';
        @memcpy(buf[token.len + 1 .. len], &tp);
        return buf[0..len];
    }

    /// Number of tokens currently published.
    pub fn count(r: *Responder) usize {
        lockSpin(&r.lock);
        defer r.lock.unlock();
        return r.map.count();
    }

    /// The intercepting middleware — `router.Handler` is a stateless fn
    /// pointer, so the token map rides along as middleware state (the
    /// `metrics.Endpoint` pattern).
    pub fn middleware(r: *Responder) router.Middleware {
        return .{ .state = r, .run = respond };
    }

    fn respond(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        const r: *Responder = @ptrCast(@alignCast(state.?));
        const path = ctx.req.path;
        if ((ctx.req.method != .get and ctx.req.method != .head) or
            !std.mem.startsWith(u8, path, path_prefix))
            return next.run(ctx);

        const token = path[path_prefix.len..];
        var buf: [jws.max_key_authorization_len]u8 = undefined;
        const key_auth = if (std.mem.findScalar(u8, token, '/') == null)
            r.lookup(token, &buf)
        else
            null; // nested paths are never tokens
        if (key_auth) |ka| {
            ctx.res.setStatus(200);
            // §8.3: application/octet-stream for the key authorization.
            try ctx.res.setHeader("Content-Type", "application/octet-stream");
            try ctx.res.writeAll(ka);
        } else {
            ctx.res.setStatus(404);
            try ctx.res.setHeader("Content-Type", "text/plain");
            try ctx.res.writeAll("unknown ACME challenge token\n");
        }
    }
};

// ── the TLS-ALPN-01 validation-cert store (RFC 8737) ────────────────────────

/// A thread-safe store of TLS-ALPN-01 validation certificates keyed by domain
/// (SNI). The order flow builds an entry per authorization
/// (`SHA-256(keyAuthorization)` → self-signed cert with the critical
/// `id-pe-acmeIdentifier` extension) and removes it when the authorization
/// settles. The caller's TLS listener, on a ClientHello that offers ALPN
/// `acme-tls/1`, looks the SNI up with `getMaterial` and serves the returned
/// certificate + key, completing the handshake under that protocol. Running
/// the TLS listener is app-side (out of scope); this store is the seam.
pub const TlsAlpnResponder = struct {
    gpa: Allocator,
    lock: std.atomic.Mutex = .unlocked,
    map: std.StringHashMapUnmanaged(Entry) = .empty,

    /// The ALPN protocol the validation certificate must be served under.
    pub const alpn_protocol = x509.tls_alpn_protocol; // "acme-tls/1"

    const Entry = struct { cert_der: []u8, key_pem: []u8 };

    /// A caller-owned copy of a validation cert + its leaf key (free with
    /// `deinit`). `key_pem` is an `EC PRIVATE KEY` PEM (RFC 5915).
    pub const Material = struct {
        cert_der: []u8,
        key_pem: []u8,

        pub fn deinit(self: *Material, gpa: Allocator) void {
            gpa.free(self.cert_der);
            std.crypto.secureZero(u8, self.key_pem);
            gpa.free(self.key_pem);
            self.* = undefined;
        }
    };

    pub fn init(gpa: Allocator) TlsAlpnResponder {
        return .{ .gpa = gpa };
    }

    pub fn deinit(r: *TlsAlpnResponder) void {
        var it = r.map.iterator();
        while (it.next()) |e| {
            r.gpa.free(e.key_ptr.*);
            r.gpa.free(e.value_ptr.cert_der);
            std.crypto.secureZero(u8, e.value_ptr.key_pem);
            r.gpa.free(e.value_ptr.key_pem);
        }
        r.map.deinit(r.gpa);
        r.* = undefined;
    }

    /// Publish (`domain` → `cert_der` + `key_pem`); all three are copied,
    /// replacing any existing entry. The order flow calls this.
    // secret-api-ok: `key_pem` is the throwaway TLS-ALPN-01 validation key, copied into the store on purpose so the caller's listener can serve it; the store wipes it on replace/remove/deinit (and on a failed insert), and nothing of it reaches this frame beyond the copy.
    pub fn set(r: *TlsAlpnResponder, domain: []const u8, cert_der: []const u8, key_pem: []const u8) error{OutOfMemory}!void {
        const cert_copy = try r.gpa.dupe(u8, cert_der);
        errdefer r.gpa.free(cert_copy);
        const key_copy = try r.gpa.dupe(u8, key_pem);
        errdefer {
            std.crypto.secureZero(u8, key_copy);
            r.gpa.free(key_copy);
        }
        lockSpin(&r.lock);
        defer r.lock.unlock();
        const gop = try r.map.getOrPut(r.gpa, domain);
        if (gop.found_existing) {
            r.gpa.free(gop.value_ptr.cert_der);
            std.crypto.secureZero(u8, gop.value_ptr.key_pem);
            r.gpa.free(gop.value_ptr.key_pem);
        } else {
            gop.key_ptr.* = r.gpa.dupe(u8, domain) catch |err| {
                _ = r.map.remove(domain);
                return err;
            };
        }
        gop.value_ptr.* = .{ .cert_der = cert_copy, .key_pem = key_copy };
    }

    pub fn remove(r: *TlsAlpnResponder, domain: []const u8) void {
        lockSpin(&r.lock);
        const kv = r.map.fetchRemove(domain);
        r.lock.unlock();
        if (kv) |e| {
            r.gpa.free(e.key);
            r.gpa.free(e.value.cert_der);
            std.crypto.secureZero(u8, e.value.key_pem);
            r.gpa.free(e.value.key_pem);
        }
    }

    /// A caller-owned copy of the validation material for `sni`, or null when
    /// no challenge is in flight for it (entries can be removed concurrently,
    /// so returning a borrowed slice would race). The TLS listener serves the
    /// result and frees it after the handshake.
    pub fn getMaterial(r: *TlsAlpnResponder, gpa: Allocator, sni: []const u8) error{OutOfMemory}!?Material {
        lockSpin(&r.lock);
        defer r.lock.unlock();
        const e = r.map.get(sni) orelse return null;
        const cert_copy = try gpa.dupe(u8, e.cert_der);
        errdefer gpa.free(cert_copy);
        const key_copy = try gpa.dupe(u8, e.key_pem);
        return .{ .cert_der = cert_copy, .key_pem = key_copy };
    }

    /// Number of validation certs currently published.
    pub fn count(r: *TlsAlpnResponder) usize {
        lockSpin(&r.lock);
        defer r.lock.unlock();
        return r.map.count();
    }
};

// ── tests (offline units) ───────────────────────────────────────────────────

const testing = std.testing;

test "defaults: staging directory, ToS agreement on" {
    const options: Options = .{};
    try testing.expectEqualStrings(letsencrypt_staging, options.directory_url);
    try testing.expect(options.terms_of_service_agreed);
    try testing.expect(std.mem.find(u8, letsencrypt_staging, "staging") != null);
    try testing.expect(std.mem.find(u8, letsencrypt_production, "staging") == null);
}

test "status + problem + retry-after parsing" {
    try testing.expectEqual(Status.valid, statusFromString("valid"));
    try testing.expectEqual(Status.unknown, statusFromString("weird"));

    try testing.expect(isBadNonce(
        testing.allocator,
        "{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"stale\"}",
    ));
    try testing.expect(!isBadNonce(
        testing.allocator,
        "{\"type\":\"urn:ietf:params:acme:error:rateLimited\"}",
    ));
    try testing.expect(!isBadNonce(testing.allocator, "not json at all"));

    try testing.expectEqual(@as(?u64, null), parseRetryAfter(null));
    try testing.expectEqual(@as(?u64, 2000), parseRetryAfter("2"));
    try testing.expectEqual(@as(?u64, 15_000), parseRetryAfter("3600")); // capped
    try testing.expectEqual(@as(?u64, null), parseRetryAfter("Wed, 21 Oct 2026 07:28:00 GMT"));
}

test "order/authz JSON parsing tolerates unknown fields, rejects junk" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const order = try parseOrder(a,
        \\{"status":"ready","expires":"2026-01-01T00:00:00Z","identifiers":[],
        \\ "authorizations":["https://ca/authz/1","https://ca/authz/2"],
        \\ "finalize":"https://ca/finalize/9","wildcard":false}
    );
    try testing.expectEqual(Status.ready, order.status);
    try testing.expectEqual(@as(usize, 2), order.authorizations.len);
    try testing.expectEqualStrings("https://ca/finalize/9", order.finalize);
    try testing.expectEqual(@as(?[]const u8, null), order.certificate);

    const authz = try parseAuthz(a,
        \\{"status":"pending","identifier":{"type":"dns","value":"x.example"},
        \\ "challenges":[
        \\   {"type":"dns-01","url":"https://ca/ch/7","token":"ddd"},
        \\   {"type":"http-01","url":"https://ca/ch/8","token":"ttt","status":"pending"}]}
    );
    try testing.expectEqual(Status.pending, authz.status);
    try testing.expectEqualStrings("https://ca/ch/8", authz.http01.?.url);
    try testing.expectEqualStrings("ttt", authz.http01.?.token);

    const no_http = try parseAuthz(a, "{\"status\":\"pending\",\"challenges\":[]}");
    try testing.expect(no_http.http01 == null);

    try testing.expectError(error.MalformedResponse, parseOrder(a, "[1,2"));
    try testing.expectError(error.MalformedResponse, parseAuthz(a, "<html>oops</html>"));
}

// ── fuzz: the CA's two JSON response decoders ──────────────────────
//
// ⚠ Both harnesses used to open with `smith.bytes(&buf)` followed by
// `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies `min(buf.len,
// in.len)` octets and the ranged draw then reads EIGHT more as a little-endian
// u64, returning the range minimum when fewer remain -- so `len` was 0 for
// every input a corpus can carry and both decoders were handed an EMPTY body
// while the response sat unread in `buf`. One `slice` draw reads the corpus
// entry's own length header and hands the bytes over intact.

/// `testkit.fuzz.seed`, aliased so the corpora below read as the CA responses
/// they are. A corpus entry is not the frame: the length draw reads a
/// little-endian `u32` first, so a raw body would arrive minus its own first
/// four octets. `testkit/src/fuzz.zig` carries the other two hazards.
const seed = @import("testkit").fuzz.seed;

/// Order responses (RFC 8555 §7.1.3), in the format the length draw reads.
///
/// ⚠ Every member of `OrderJson` has a default, so `parseOrder("{}")`
/// SUCCEEDS. That is why the guard below cannot use acceptance as its measure
/// of reach, and it is the reason a `{}` seed is in the corpus on purpose.
const order_seeds = [_][]const u8{
    seed("{\"status\":\"pending\",\"authorizations\":[\"https://ca/authz/1\",\"https://ca/authz/2\"],\"finalize\":\"https://ca/finalize/9\"}"), // the ordinary pending order
    seed("{\"status\":\"valid\",\"finalize\":\"https://ca/finalize/9\",\"certificate\":\"https://ca/cert/9\"}"), // the issued order: `certificate` present
    seed("{\"status\":\"ready\",\"authorizations\":[],\"finalize\":\"f\"}"), // ready with nothing left to validate
    seed("{\"status\":\"invalid\",\"finalize\":\"f\"}"), // the state `pollOrder` turns into `error.OrderFailed`
    seed("{\"status\":\"processing\",\"finalize\":\"f\",\"certificate\":null}"), // an explicit null certificate
    seed("{\"status\":\"deactivated\",\"finalize\":\"\"}"), // a status `pollOrder` refuses as MalformedResponse
    seed("{\"status\":\"brand-new-state\",\"finalize\":\"f\"}"), // an unregistered status maps to `.unknown`, not an error
    seed("{\"finalize\":\"f\",\"unknownExtension\":{\"a\":[1,2]}}"), // ignore_unknown_fields, and no `status` at all
    seed("{\"status\":\"pending\",\"authorizations\":[\"" ++ (strRepeat("a", 200)) ++ "\"],\"finalize\":\"f\"}"), // a very long authorization URL
    seed("{}"), // ⚠ a legal order response: every member defaults
    seed("{\"status\":42}"), // a wrong-typed member
    seed("{\"authorizations\":\"not-a-list\"}"), // a wrong-typed list
    seed("[1,2"), // truncated JSON
    seed("<html>oops</html>"), // an HTML error page where JSON was promised
    seed("null"), // valid JSON, wrong top-level type
};

test "fuzz: parseOrder never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzParseOrder, .{ .corpus = &order_seeds });
}

fn fuzzParseOrder(_: void, smith: *std.testing.Smith) !void {
    return orderHarness(std.testing.Smith, smith, testing.allocator);
}

const fuzz_driver = @import("testkit").fuzz.driver;
const JsonLabel = enum { raw_rejected, raw_accepted, genuine_parsed, truncated_rejected, flipped };
var json_reach: [@typeInfo(JsonLabel).@"enum".field_names.len]usize = @splat(0);

fn markJson(comptime l: JsonLabel) void {
    json_reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const alnum = "abcdefghijklmnopqrstuvwxyz0123456789-_";

fn word(rnd: std.Random, out: []u8) []const u8 {
    const n = 1 + rnd.uintAtMost(usize, out.len - 1);
    for (out[0..n]) |*c| c.* = alnum[rnd.uintLessThan(usize, alnum.len)];
    return out[0..n];
}

/// Generic over its source (`Smith` under `--fuzz`, `fuzz_driver.Rng` under the
/// driver). The drawn octets are parsed raw (any outcome, no panic); then they
/// seed a PRNG that writes a genuine order response, which must parse to the
/// very fields it was written from. Every truncation must be refused.
fn orderHarness(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [512]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    if (parseOrder(arena.allocator(), buf[0..len])) |_| markJson(.raw_accepted) else |_| markJson(.raw_rejected);

    var prng = std.Random.DefaultPrng.init(std.hash.Wyhash.hash(0, buf[0..len]));
    const rnd = prng.random();
    const statuses = [_][]const u8{ "pending", "processing", "ready", "valid", "invalid", "deactivated", "expired", "revoked", "brand-new" };
    const st = statuses[rnd.uintLessThan(usize, statuses.len)];
    var json_buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&json_buf);
    var fin_store: [24]u8 = undefined;
    const fin = word(rnd, &fin_store);
    try w.print("{{\"status\":\"{s}\",\"authorizations\":[", .{st});
    var urls: [4][24]u8 = undefined;
    var url_lens: [4]usize = undefined;
    const n_auth = rnd.uintAtMost(usize, 4);
    for (0..n_auth) |i| {
        const u = word(rnd, &urls[i]);
        url_lens[i] = u.len;
        try w.print("{s}\"https://ca/authz/{s}\"", .{ if (i == 0) "" else ",", u });
    }
    var cert_store: [24]u8 = undefined;
    const cert: ?[]const u8 = if (rnd.boolean()) word(rnd, &cert_store) else null;
    try w.print("],\"finalize\":\"{s}\"", .{fin});
    if (cert) |c| try w.print(",\"certificate\":\"{s}\"", .{c});
    try w.writeAll("}");
    const json = w.buffered();

    const order = parseOrder(arena.allocator(), json) catch return error.GenuineResponseRejected;
    if (order.status != statusFromString(st) or !std.mem.eql(u8, order.finalize, fin) or
        order.authorizations.len != n_auth or (order.certificate == null) != (cert == null))
        return error.RoundTripMismatch;
    if (cert) |c| if (!std.mem.eql(u8, order.certificate.?, c)) return error.RoundTripMismatch;
    for (order.authorizations, 0..) |u, i| {
        if (!std.mem.endsWith(u8, u, urls[i][0..url_lens[i]])) return error.RoundTripMismatch;
    }
    markJson(.genuine_parsed);

    const cut = rnd.uintLessThan(usize, json.len);
    if (parseOrder(arena.allocator(), json[0..cut])) |_| return error.TruncatedResponseAccepted else |_| {}
    markJson(.truncated_rejected);

    json_buf[rnd.uintLessThan(usize, json.len)] ^= @as(u8, 1) << rnd.int(u3);
    _ = parseOrder(arena.allocator(), json) catch {};
    markJson(.flipped);
}

test "fuzz driver: ACME_FUZZ (acme-order)" {
    try fuzz_driver.run(orderHarness, .{ .prefix = "ACME_FUZZ", .name = "acme-order" });
}

fn jsonReachCheck(comptime harness: anytype, name: []const u8, seeds: usize) !void {
    json_reach = @splat(0);
    for (0..seeds) |sd| {
        var prng = std.Random.DefaultPrng.init(sd);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("{s} seed {d}: {t}\n", .{ name, sd, err });
            return err;
        };
    }
    for (json_reach, 0..) |n, i| {
        const l: JsonLabel = @fromBackingInt(@intCast(i));
        // Random octets are not JSON of the right shape: `raw_accepted` is
        // reached through the corpus only.
        if (l == .raw_accepted) continue;
        if (n == 0) {
            std.debug.print("reach: {s}: label {t} never hit in {d} seeds\n", .{ name, l, seeds });
            return error.HarnessDoesNotReach;
        }
    }
}

test "fuzz harness: 300 seeds per CA-response harness in every test run, and they get everywhere" {
    try jsonReachCheck(orderHarness, "acme-order", 300);
    try jsonReachCheck(authzHarness, "acme-authz", 300);
}

test "corpus: every order seed reaches parseOrder, and what it extracted is pinned" {
    // ⛔ `accepted > 0` would be a lie here, and it is worth spelling out
    // why: every member of `OrderJson` has a default, so `parseOrder("{}")`
    // succeeds. A corpus of fifteen empty objects would score 15 of 15
    // "accepted" while never once reaching a URL, a status word or the
    // authorization list. The numbers only a real body can produce are the
    // authorizations collected and the finalize octets; those are pinned.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var authorizations: usize = 0;
    var finalize_octets: usize = 0;
    var typed_statuses: usize = 0;
    for (order_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const order = parseOrder(arena.allocator(), buf[0..len]) catch continue;
        accepted += 1;
        authorizations += order.authorizations.len;
        finalize_octets += order.finalize.len;
        if (order.status != .unknown) typed_statuses += 1;
    }
    try testing.expectEqual(order_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 15 seeds non-empty before the draw was fixed,
    // and `parseOrder("")` is `error.MalformedResponse`, so every counter was 0.
    try testing.expectEqual(@as(usize, 10), accepted);
    try testing.expectEqual(@as(usize, 3), authorizations);
    try testing.expectEqual(@as(usize, 48), finalize_octets);
    try testing.expectEqual(@as(usize, 7), typed_statuses);
}

/// Authorization responses (RFC 8555 §7.1.4), in the format the length draw
/// reads. Same warning as the orders: `parseAuthz("{}")` succeeds, so the
/// discriminating numbers are the challenges actually matched.
const authz_seeds = [_][]const u8{
    seed("{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":\"x.example\"},\"challenges\":[{\"type\":\"dns-01\",\"url\":\"u7\",\"token\":\"ddd\"},{\"type\":\"http-01\",\"url\":\"u8\",\"token\":\"ttt\",\"status\":\"pending\"}]}"), // http-01 found past a dns-01 the client ignores
    seed("{\"status\":\"pending\",\"identifier\":{\"type\":\"dns\",\"value\":\"y.example\"},\"challenges\":[{\"type\":\"tls-alpn-01\",\"url\":\"u9\",\"token\":\"aaa\"}]}"), // the TLS-ALPN-01 branch
    seed("{\"status\":\"valid\",\"identifier\":{\"type\":\"dns\",\"value\":\"z.example\"},\"challenges\":[{\"type\":\"http-01\",\"url\":\"u\",\"token\":\"t\"},{\"type\":\"tls-alpn-01\",\"url\":\"v\",\"token\":\"s\"}]}"), // both challenge types offered
    seed("{\"status\":\"pending\",\"challenges\":[{\"type\":\"http-01\",\"url\":\"a\",\"token\":\"1\"},{\"type\":\"http-01\",\"url\":\"b\",\"token\":\"2\"}]}"), // duplicate http-01: the FIRST wins
    seed("{\"status\":\"pending\",\"challenges\":[]}"), // no challenges at all: both stay null
    seed("{\"status\":\"invalid\",\"identifier\":{\"type\":\"dns\",\"value\":\"bad.example\"},\"challenges\":[{\"type\":\"http-01\",\"url\":\"u\",\"token\":\"\"}]}"), // an EMPTY token from the CA
    seed("{\"identifier\":{\"type\":\"ip\",\"value\":\"192.0.2.1\"},\"challenges\":[{\"type\":\"http-01\",\"url\":\"u\",\"token\":\"t\"}]}"), // an identifier type this client does not order
    seed("{\"status\":\"pending\",\"challenges\":[{\"type\":\"HTTP-01\",\"url\":\"u\",\"token\":\"t\"}]}"), // the type match is case-SENSITIVE: no challenge found
    seed("{}"), // ⚠ a legal authorization response: every member defaults
    seed("{\"challenges\":{}}"), // a wrong-typed challenge list
    seed("{\"challenges\":[{\"type\":42}]}"), // a wrong-typed member inside a challenge
    seed("{\"identifier\":\"x.example\"}"), // identifier is a string, not an object
    seed("<html>oops</html>"), // an HTML error page where JSON was promised
    seed("[1,2"), // truncated JSON
};

test "fuzz: parseAuthz never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzParseAuthz, .{ .corpus = &authz_seeds });
}

fn fuzzParseAuthz(_: void, smith: *std.testing.Smith) !void {
    return authzHarness(std.testing.Smith, smith, testing.allocator);
}

test "fuzz driver: ACME_FUZZ (acme-authz)" {
    try fuzz_driver.run(authzHarness, .{ .prefix = "ACME_FUZZ", .name = "acme-authz" });
}

/// Same contract as `orderHarness`, for the authorization response: the genuine
/// one must yield the FIRST challenge of each recognised type.
fn authzHarness(comptime S: type, smith: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [512]u8 = undefined;
    const len: usize = smith.slice(&buf);
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    if (parseAuthz(arena.allocator(), buf[0..len])) |_| markJson(.raw_accepted) else |_| markJson(.raw_rejected);

    var prng = std.Random.DefaultPrng.init(std.hash.Wyhash.hash(0, buf[0..len]));
    const rnd = prng.random();
    const types = [_][]const u8{ "http-01", "dns-01", "tls-alpn-01", "other-01" };
    var json_buf: [1536]u8 = undefined;
    var w: std.Io.Writer = .fixed(&json_buf);
    var dom_store: [24]u8 = undefined;
    const dom = word(rnd, &dom_store);
    const wildcard = rnd.boolean();
    try w.print("{{\"status\":\"pending\",\"identifier\":{{\"type\":\"dns\",\"value\":\"{s}\"}},\"wildcard\":{},\"challenges\":[", .{ dom, wildcard });
    // First (url, token) seen per type, to compare with what the parser picked.
    var first_tok: [4]?[8]u8 = @splat(null);
    const n_ch = rnd.uintAtMost(usize, 6);
    for (0..n_ch) |i| {
        const ti = rnd.uintLessThan(usize, types.len);
        var tok: [8]u8 = undefined;
        for (&tok) |*c| c.* = alnum[rnd.uintLessThan(usize, alnum.len)];
        if (first_tok[ti] == null) first_tok[ti] = tok;
        try w.print("{s}{{\"type\":\"{s}\",\"url\":\"https://ca/chall/{d}\",\"token\":\"{s}\"}}", .{ if (i == 0) "" else ",", types[ti], i, tok });
    }
    try w.writeAll("]}");
    const json = w.buffered();

    const az = parseAuthz(arena.allocator(), json) catch return error.GenuineResponseRejected;
    if (!std.mem.eql(u8, az.identifier, dom) or az.wildcard != wildcard) return error.RoundTripMismatch;
    const got = [_]?ChallengeInfo{ az.http01, az.dns01, az.tls_alpn01 };
    const want_idx = [_]usize{ 0, 1, 2 };
    for (got, want_idx) |g, ti| {
        if ((g == null) != (first_tok[ti] == null)) return error.RoundTripMismatch;
        if (g) |c| if (!std.mem.eql(u8, c.token, &first_tok[ti].?)) return error.RoundTripMismatch;
    }
    markJson(.genuine_parsed);

    const cut = rnd.uintLessThan(usize, json.len);
    if (parseAuthz(arena.allocator(), json[0..cut])) |_| return error.TruncatedResponseAccepted else |_| {}
    markJson(.truncated_rejected);

    json_buf[rnd.uintLessThan(usize, json.len)] ^= @as(u8, 1) << rnd.int(u3);
    _ = parseAuthz(arena.allocator(), json) catch {};
    markJson(.flipped);
}

test "corpus: every authz seed reaches parseAuthz, and the challenges matched are pinned" {
    // Same trap as the orders, same answer: `{}` is a legal authorization, so
    // the pinned numbers are the challenges this client actually recognised and
    // the identifier octets it read out -- neither of which an empty or default
    // body can produce.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var http01_found: usize = 0;
    var tls_alpn01_found: usize = 0;
    var identifier_octets: usize = 0;
    for (authz_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var arena = std.heap.ArenaAllocator.init(testing.allocator);
        defer arena.deinit();
        const authz = parseAuthz(arena.allocator(), buf[0..len]) catch continue;
        accepted += 1;
        if (authz.http01 != null) http01_found += 1;
        if (authz.tls_alpn01 != null) tls_alpn01_found += 1;
        identifier_octets += authz.identifier.len;
    }
    try testing.expectEqual(authz_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 14 seeds non-empty and every counter 0 before
    // the draw was fixed.
    try testing.expectEqual(@as(usize, 9), accepted);
    try testing.expectEqual(@as(usize, 5), http01_found);
    try testing.expectEqual(@as(usize, 2), tls_alpn01_found);
    try testing.expectEqual(@as(usize, 47), identifier_octets);
}

test "Responder: set/lookup/remove semantics under copies" {
    var r = Responder.init(testing.allocator);
    defer r.deinit();

    {
        // Keys and values are copied — caller memory may die.
        var tok_buf: [8]u8 = undefined;
        var ka_buf: [8]u8 = undefined;
        @memcpy(tok_buf[0..5], "tok-1");
        @memcpy(ka_buf[0..4], "ka-1");
        try r.set(tok_buf[0..5], ka_buf[0..4]);
        tok_buf = @splat(0xAA);
        ka_buf = @splat(0xAA);
    }
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("ka-1", r.lookup("tok-1", &buf).?);
    try testing.expectEqual(@as(usize, 1), r.count());

    try r.set("tok-1", "ka-2"); // replace
    try testing.expectEqualStrings("ka-2", r.lookup("tok-1", &buf).?);
    try testing.expectEqual(@as(usize, 1), r.count());

    try testing.expect(r.lookup("other", &buf) == null);
    var tiny: [1]u8 = undefined;
    try testing.expect(r.lookup("tok-1", &tiny) == null); // too small → miss, not a crash

    r.remove("tok-1");
    r.remove("tok-1"); // idempotent
    try testing.expect(r.lookup("tok-1", &buf) == null);
    try testing.expectEqual(@as(usize, 0), r.count());
}

test "Responder: stateless, any well-formed token answers with the account thumbprint" {
    var key = labKey(jws.Es256, 77);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    var r = Responder.initStateless(testing.allocator, jws.thumbprintBase64(key.public_key));
    defer r.deinit();

    var buf: [jws.max_key_authorization_len]u8 = undefined;
    var want_buf: [jws.max_key_authorization_len]u8 = undefined;
    const token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    const want = try jws.keyAuthorization(&want_buf, token, key.public_key);
    try testing.expectEqualStrings(want, r.lookup(token, &buf).?);
    // Only base64url tokens: nothing else is echoed back.
    for ([_][]const u8{ "", "a.b", "a/b", "<script>", "a b", "a=" }) |bad|
        try testing.expect(r.lookup(bad, &buf) == null);
    const long: [jws.max_token_len + 1]u8 = @splat('a');
    try testing.expect(r.lookup(&long, &buf) == null);
    try testing.expectEqual(jws.max_key_authorization_len, r.lookup(long[1..], &buf).?.len);
    var short: [token.len + jws.thumbprint_b64_len]u8 = undefined; // one byte too few
    try testing.expect(r.lookup(token, &short) == null);
    // An entry set for a token comes first.
    try r.set(token, "other-account");
    try testing.expectEqualStrings("other-account", r.lookup(token, &buf).?);

    // Through the middleware, as a server without the order would serve it.
    var app = router.Router.init(testing.allocator);
    defer app.deinit();
    try app.use(r.middleware());
    var out: [1024]u8 = undefined;
    const got = runWire(&app, wire("GET", Responder.path_prefix ++ "tok-9"), &out);
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    const served = try jws.keyAuthorization(&want_buf, "tok-9", key.public_key);
    try testing.expect(std.mem.endsWith(u8, got, served));
}

test "TlsAlpnResponder: set/getMaterial/remove keyed by domain (copies)" {
    var r = TlsAlpnResponder.init(testing.allocator);
    defer r.deinit();

    try testing.expectEqualStrings("acme-tls/1", TlsAlpnResponder.alpn_protocol);
    try testing.expectEqual(@as(usize, 0), r.count());

    {
        // Domain, cert and key are all copied — caller memory may die.
        var dom_buf: [16]u8 = undefined;
        var cert_buf: [8]u8 = undefined;
        var key_buf: [8]u8 = undefined;
        @memcpy(dom_buf[0..11], "example.org");
        @memcpy(cert_buf[0..6], "CERTde");
        @memcpy(key_buf[0..5], "KEYpm");
        try r.set(dom_buf[0..11], cert_buf[0..6], key_buf[0..5]);
        dom_buf = @splat(0xAA);
        cert_buf = @splat(0xAA);
        key_buf = @splat(0xAA);
    }
    try testing.expectEqual(@as(usize, 1), r.count());

    var mat = (try r.getMaterial(testing.allocator, "example.org")).?;
    try testing.expectEqualStrings("CERTde", mat.cert_der);
    try testing.expectEqualStrings("KEYpm", mat.key_pem);
    mat.deinit(testing.allocator);

    try testing.expect((try r.getMaterial(testing.allocator, "other.example")) == null);

    try r.set("example.org", "CERT2", "KEY2"); // replace
    var mat2 = (try r.getMaterial(testing.allocator, "example.org")).?;
    try testing.expectEqualStrings("CERT2", mat2.cert_der);
    mat2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), r.count());

    r.remove("example.org");
    r.remove("example.org"); // idempotent
    try testing.expect((try r.getMaterial(testing.allocator, "example.org")) == null);
    try testing.expectEqual(@as(usize, 0), r.count());
}

test "parseAuthz: selects tls-alpn-01 and captures the identifier" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const authz = try parseAuthz(a,
        \\{"status":"pending","identifier":{"type":"dns","value":"x.example"},
        \\ "challenges":[
        \\   {"type":"http-01","url":"https://ca/ch/8","token":"ttt"},
        \\   {"type":"tls-alpn-01","url":"https://ca/ch/9","token":"aaa","status":"pending"}]}
    );
    try testing.expectEqualStrings("x.example", authz.identifier);
    try testing.expectEqualStrings("https://ca/ch/8", authz.http01.?.url);
    try testing.expectEqualStrings("https://ca/ch/9", authz.tls_alpn01.?.url);
    try testing.expectEqualStrings("aaa", authz.tls_alpn01.?.token);

    const no_alpn = try parseAuthz(a, "{\"status\":\"pending\",\"challenges\":[]}");
    try testing.expect(no_alpn.tls_alpn01 == null);
    try testing.expect(no_alpn.http01 == null);
    try testing.expectEqualStrings("", no_alpn.identifier);
}

/// Drive a router through the socket-free server codec (router's runWire).
fn runWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: std.Io.Reader = .fixed(bytes);
    var out: std.Io.Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = r.handler(),
        .context = r,
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn wire(comptime method: []const u8, comptime target: []const u8) []const u8 {
    return method ++ " " ++ target ++ " HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
}

fn hAppRoot(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll("app");
}

test "Responder middleware: serves tokens, 404s unknowns, passes the rest through" {
    var responder = Responder.init(testing.allocator);
    defer responder.deinit();
    try responder.set("the-token", "the-token.THUMBPRINT");

    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(responder.middleware());
    try r.get("/", hAppRoot);

    var buf: [1024]u8 = undefined;
    // Known token → 200 + octet-stream + exact key authorization.
    const hit = runWire(&r, wire("GET", "/.well-known/acme-challenge/the-token"), &buf);
    try testing.expect(std.mem.startsWith(u8, hit, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.find(u8, hit, "\r\nContent-Type: application/octet-stream\r\n") != null);
    try testing.expect(std.mem.endsWith(u8, hit, "\r\n\r\nthe-token.THUMBPRINT"));

    // HEAD frames like GET, no body.
    const head = runWire(&r, wire("HEAD", "/.well-known/acme-challenge/the-token"), &buf);
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.endsWith(u8, head, "Content-Length: 20\r\n\r\n"));

    // Unknown / nested / non-GET under the prefix → 404 from the responder.
    const miss = runWire(&r, wire("GET", "/.well-known/acme-challenge/unknown"), &buf);
    try testing.expect(std.mem.startsWith(u8, miss, "HTTP/1.1 404"));
    const nested = runWire(&r, wire("GET", "/.well-known/acme-challenge/a/b"), &buf);
    try testing.expect(std.mem.startsWith(u8, nested, "HTTP/1.1 404"));

    // Anything else flows to the app router untouched.
    const app = runWire(&r, wire("GET", "/"), &buf);
    try testing.expect(std.mem.endsWith(u8, app, "\r\n\r\napp"));

    // POST to the prefix is not the responder's business → app 404 (no routes).
    const post = runWire(&r, wire("POST", "/.well-known/acme-challenge/the-token"), &buf);
    try testing.expect(std.mem.startsWith(u8, post, "HTTP/1.1 404"));
    try testing.expect(std.mem.find(u8, post, "unknown ACME challenge token") == null);
}

// ── tests (mock-ACME integration — full RFC 8555 round on loopback) ─────────

const signing_ca = @import("signing_ca_test.zig");

/// A fake ACME CA on `http.Server` + `router`: canned RFC 8555 responses,
/// but real verification — every JWS signature is checked server-side,
/// nonces must be issued-and-unused, the HTTP-01 key authorization is
/// fetched from the client's responder over real HTTP, and the CSR is
/// parsed + signature-verified. One `badNonce` rejection is injected to
/// exercise the client's retry.
const MockCa = struct {
    gpa: Allocator,
    io: std.Io,

    // Absolute URLs (filled after bind, before serving).
    dir_url: []u8 = &.{},
    new_nonce_url: []u8 = &.{},
    new_account_url: []u8 = &.{},
    new_order_url: []u8 = &.{},
    account_url: []u8 = &.{},
    order_url: []u8 = &.{},
    authz_url: []u8 = &.{},
    challenge_url: []u8 = &.{},
    finalize_url: []u8 = &.{},
    cert_url: []u8 = &.{},
    /// Where the client's challenge responder listens.
    challenge_base: []u8 = &.{},

    lock: std.atomic.Mutex = .unlocked,
    nonce_store: [max_nonces][24]u8 = undefined,
    nonces_issued: u32 = 0,
    nonces_consumed: [max_nonces]bool = @splat(false),
    account_key: ?jws.AnyPublicKey = null,
    /// Set: a JWS under a key of any other algorithm is refused with
    /// `badSignatureAlgorithm`, whose body is `bad_alg_body`.
    accept_alg: ?jws.Alg = null,
    bad_alg_body: []const u8 = "",
    bad_algs: u32 = 0,
    bad_alg_pending: bool = false,
    /// Lifecycle extras (EAB, rollover, revocation, ARI): the directory lists
    /// `keyChange`, `revokeCert` and `renewalInfo` when set.
    extras: bool = false,
    /// newAccount must carry an external account binding MAC'd with this
    /// (`eab_kid` / `eab_key`); `eab_seen` records that one verified.
    eab_kid: ?[]const u8 = null,
    eab_key: []const u8 = "",
    eab_seen: bool = false,
    key_change_url: []u8 = &.{},
    revoke_url: []u8 = &.{},
    ari_url: []u8 = &.{},
    rollovers: u32 = 0,
    deactivated: bool = false,
    contact_seen: [2][64]u8 = undefined,
    contact_seen_len: [2]usize = .{ 0, 0 },
    contact_count: usize = 0,
    /// Revocation: how the request was authorized and with what reason.
    revoked_by: enum { none, account, cert_key } = .none,
    revoke_reason: ?u8 = null,
    /// ARI: the last CertID requested, and the `replaces` of the last newOrder.
    ari_id: [96]u8 = undefined,
    ari_id_len: usize = 0,
    replaces_seen: [96]u8 = undefined,
    replaces_len: usize = 0,
    /// Alg a newAccount used (`jwk` header), for the ES384 tests.
    account_alg: ?jws.Alg = null,
    /// The certificate DER the revoke tests expect.
    revoke_expect: []const u8 = "",
    /// Alg of the certificate key in the finalize CSR.
    csr_alg: ?jws.Alg = null,
    /// Parameter set of an ML-DSA certificate key in the finalize CSR.
    csr_ml_dsa: ?x509.MlDsa = null,
    badnonce_left: u8 = 1,
    // W1 (2026-10-16): new-order members seen, injected refusals, alternates.
    profile_seen: [32]u8 = undefined,
    profile_len: usize = 0,
    validity_seen: [64]u8 = undefined,
    validity_len: usize = 0,
    unavailable_left: u8 = 0,
    /// `Retry-After` of the injected 503 (null = no such header).
    unavailable_retry_after: ?[]const u8 = "0",
    rate_limit: bool = false,
    /// newOrder answers 307 to itself; `redirects_served` counts them.
    redirect_new_order: bool = false,
    redirects_served: u32 = 0,
    /// newOrder with `replaces`: refuse it once (409 alreadyReplaced), and count the refusals.
    refuse_replaces: bool = false,
    replaces_refused: u32 = 0,
    /// newAccount: the `contact` member (null = absent) and its first entry.
    register_contact_count: ?usize = null,
    register_contact0: [64]u8 = undefined,
    register_contact0_len: usize = 0,
    /// The account endpoint answers this status (a problem document) to a deactivation.
    deactivate_status: ?u16 = null,
    /// Mutation run 2026-11-06: every POST whose URL ends in this is refused (400, a problem
    /// document) after its body is read, whatever the JWS says.
    refuse_suffix: ?[]const u8 = null,
    /// Mutation run, wave 2 (2026-11-06): the certificate endpoint's status, one extra
    /// header on its answer (any name), and a `Retry-After` on authorization answers.
    cert_status: u16 = 200,
    cert_header_name: []const u8 = "Link",
    cert_header_value: ?[]const u8 = null,
    authz_retry_after: ?[]const u8 = null,
    /// The directory's `renewalInfo` ends in a slash; the endpoint answers `ari_status`.
    ari_trailing_slash: bool = false,
    ari_status: u16 = 200,
    /// CA-URL policy (2026-11-18): the renewalInfo, directory and newNonce
    /// endpoints answer 302 to these URLs.
    ari_redirect: ?[]const u8 = null,
    dir_redirect: ?[]const u8 = null,
    nonce_redirect: ?[]const u8 = null,
    /// Order polls served, and the `Retry-After` they carry (null = none).
    order_polls: u32 = 0,
    poll_retry_after: ?[]const u8 = null,
    alt_chain: bool = false,
    alt_fetches: u32 = 0,
    authz_polls: u32 = 0,
    challenge_ok: bool = false,
    csr_ok: bool = false,
    /// Signing mode (`signing_ca_test.zig`): the certificate endpoint issues a leaf for the finalize CSR's key and
    /// names (valid `leaf_not_before .. leaf_not_after`) instead of the canned chain. `csr_der` is the last CSR.
    signer: ?*signing_ca.SigningCa = null,
    leaf_not_before: i64 = 0,
    leaf_not_after: i64 = 0,
    csr_der: ?[]u8 = null,
    finalized: bool = false,
    served_processing: bool = false,
    /// W3: the client deactivated the authorization (RFC 8555 §7.5.2).
    authz_deactivated: bool = false,
    /// Which challenge the mock offers and validates.
    mode: ChallengeType = .http_01,
    /// The one identifier the order carries (`*.` = a wildcard order).
    order_domain: []const u8 = domain,
    /// DNS-01: the "DNS" the mock resolves — the zone the client's publisher
    /// writes into.
    zone: ?*TestZone = null,
    fail_count: u32 = 0,
    fail_note_buf: [256]u8 = undefined,
    fail_note_len: usize = 0,
    // Mutation follow-up 2026-10-23: knobs that make the CA misbehave in one
    // chosen way (all off by default).
    /// newAccount answers this status (200 = the account already exists).
    new_account_status: u16 = 201,
    /// newAccount / newOrder answer with a `Location` header.
    new_account_location: bool = true,
    new_order_location: bool = true,
    /// newOrder's 201 body, replacing the generated one.
    new_order_body: ?[]const u8 = null,
    /// What the order endpoint serves, one entry per poll (the last repeats).
    order_script: []const []const u8 = &.{},
    /// What the authorization endpoint serves, one entry per request (the
    /// last repeats), a deactivation included.
    authz_script: []const []const u8 = &.{},
    /// The directory answers this status, with this body instead of the generated one.
    dir_status: u16 = 200,
    dir_body: ?[]const u8 = null,
    /// No response carries a `Replay-Nonce`.
    no_nonces: bool = false,
    /// Status of the injected badNonce refusals (`badnonce_left`).
    badnonce_status: u16 = 400,
    /// The alternate chain: its status, and the `Link` target replacing `<cert>/alt`.
    alt_status: u16 = 200,
    alt_link: ?[]const u8 = null,
    /// How many times the `rel="alternate"` link is repeated in the `Link` header.
    alt_link_count: u32 = 1,
    /// The default chain is served this many times over (2 certificates each).
    chain_copies: u32 = 1,
    /// Text a sloppy CA wraps around the certificates of its chain answer.
    chain_head: []const u8 = "",
    chain_tail: []const u8 = "",
    /// The `Accept` header of the last verified POST (`last_accept_seen` = present at all).
    last_accept: [64]u8 = undefined,
    last_accept_len: usize = 0,
    last_accept_seen: bool = false,

    const max_nonces = 64;
    const token = "DGyRejmCefe7v4NfDGDKfA-mock0";
    const domain = "acme-poc.example";

    fn setUrls(m: *MockCa, ca_port: u16, challenge_port: u16) !void {
        const gpa = m.gpa;
        m.dir_url = try gpa.print("http://127.0.0.1:{d}/dir", .{ca_port});
        m.new_nonce_url = try gpa.print("http://127.0.0.1:{d}/new-nonce", .{ca_port});
        m.new_account_url = try gpa.print("http://127.0.0.1:{d}/new-acct", .{ca_port});
        m.new_order_url = try gpa.print("http://127.0.0.1:{d}/new-order", .{ca_port});
        m.account_url = try gpa.print("http://127.0.0.1:{d}/acct/1", .{ca_port});
        m.order_url = try gpa.print("http://127.0.0.1:{d}/order/1", .{ca_port});
        m.authz_url = try gpa.print("http://127.0.0.1:{d}/authz/1", .{ca_port});
        m.challenge_url = try gpa.print("http://127.0.0.1:{d}/chall/1", .{ca_port});
        m.finalize_url = try gpa.print("http://127.0.0.1:{d}/finalize/1", .{ca_port});
        m.cert_url = try gpa.print("http://127.0.0.1:{d}/cert/1", .{ca_port});
        m.challenge_base = try gpa.print("http://127.0.0.1:{d}", .{challenge_port});
        m.key_change_url = try gpa.print("http://127.0.0.1:{d}/key-change", .{ca_port});
        m.revoke_url = try gpa.print("http://127.0.0.1:{d}/revoke", .{ca_port});
        m.ari_url = try gpa.print("http://127.0.0.1:{d}/ari", .{ca_port});
    }

    fn deinitUrls(m: *MockCa) void {
        if (m.csr_der) |c| m.gpa.free(c);
        m.csr_der = null;
        inline for (.{
            m.dir_url,      m.new_nonce_url, m.new_account_url, m.new_order_url,
            m.account_url,  m.order_url,     m.authz_url,       m.challenge_url,
            m.finalize_url, m.cert_url,      m.challenge_base,  m.key_change_url,
            m.revoke_url,   m.ari_url,
        }) |s| m.gpa.free(s);
    }

    /// Forget recorded failures (a test that provokes one on purpose).
    fn resetFails(m: *MockCa) void {
        lockSpin(&m.lock);
        defer m.lock.unlock();
        m.fail_count = 0;
        m.fail_note_len = 0;
    }

    fn fail(m: *MockCa, what: []const u8) void {
        lockSpin(&m.lock);
        defer m.lock.unlock();
        m.fail_count += 1;
        if (m.fail_note_len == 0) {
            const n = @min(what.len, m.fail_note_buf.len);
            @memcpy(m.fail_note_buf[0..n], what[0..n]);
            m.fail_note_len = n;
        }
    }

    fn failNote(m: *const MockCa) []const u8 {
        return m.fail_note_buf[0..m.fail_note_len];
    }

    fn of(ctx: *router.Ctx) *MockCa {
        return @ptrCast(@alignCast(ctx.state.?));
    }

    /// Mint a nonce whose backing bytes live in the MockCa (response
    /// headers must outlive the handler frame).
    fn mintNonce(m: *MockCa) []const u8 {
        lockSpin(&m.lock);
        defer m.lock.unlock();
        const id = m.nonces_issued;
        std.debug.assert(id < max_nonces); // the flow uses ~a dozen
        m.nonces_issued += 1;
        const text = std.mem.print(&m.nonce_store[id], "nonce-{d}", .{id}) catch unreachable;
        return text;
    }

    /// A nonce is good exactly once, and only if we issued it (§6.5).
    fn consumeNonce(m: *MockCa, nonce: []const u8) bool {
        if (!std.mem.startsWith(u8, nonce, "nonce-")) return false;
        const id = std.fmt.parseInt(u32, nonce["nonce-".len..], 10) catch return false;
        lockSpin(&m.lock);
        defer m.lock.unlock();
        if (id >= m.nonces_issued or m.nonces_consumed[id]) return false;
        m.nonces_consumed[id] = true;
        return true;
    }

    fn stampNonce(m: *MockCa, ctx: *router.Ctx) !void {
        if (m.no_nonces) return;
        try ctx.res.setHeader("Replay-Nonce", m.mintNonce());
    }

    /// Remember the `Accept` header of this request.
    fn noteAccept(m: *MockCa, ctx: *router.Ctx) void {
        const v = ctx.req.header("accept");
        lockSpin(&m.lock);
        defer m.lock.unlock();
        m.last_accept_seen = v != null;
        const text = v orelse "";
        const n = @min(text.len, m.last_accept.len);
        @memcpy(m.last_accept[0..n], text[0..n]);
        m.last_accept_len = n;
    }

    /// Read the request body, verify the JWS (signature/nonce/url/key
    /// mode), return the Verified handle. Records failures; errors answer
    /// 400 so the client also notices.
    fn readVerified(m: *MockCa, ctx: *router.Ctx, expected_url: []const u8, mode: JwsMode) !jws.VerifiedAny {
        m.noteAccept(ctx);
        const body = ctx.req.reader().allocRemaining(m.gpa, .limited(64 * 1024)) catch {
            m.fail("request body unreadable");
            return error.MockJwsRejected;
        };
        defer m.gpa.free(body);
        if (m.refuse_suffix) |suffix| if (std.mem.endsWith(u8, expected_url, suffix)) return error.MockJwsRejected;
        return m.checkJws(body, expected_url, mode);
    }

    const JwsMode = enum { jwk, kid };

    /// Verify a JWS body like a CA: signature (by the embedded jwk, or by the
    /// account key for `kid`), url, fresh nonce, header shape.
    fn checkJws(m: *MockCa, body: []const u8, expected_url: []const u8, mode: JwsMode) !jws.VerifiedAny {
        const expected_key: ?jws.AnyPublicKey = switch (mode) {
            .jwk => null,
            .kid => m.account_key orelse {
                m.fail("kid-mode request before newAccount");
                return error.MockJwsRejected;
            },
        };
        var v = jws.verifyFlattenedAny(m.gpa, body, expected_key) catch |err| {
            m.fail(@errorName(err));
            return error.MockJwsRejected;
        };
        errdefer v.deinit();
        if (m.accept_alg) |only| if (v.alg != only) {
            _ = m.consumeNonce(v.nonce);
            m.bad_algs += 1;
            m.bad_alg_pending = true;
            return error.MockJwsRejected;
        };

        if (!std.mem.eql(u8, v.url, expected_url)) {
            m.fail("protected url mismatch");
            return error.MockJwsRejected;
        }
        if (!m.consumeNonce(v.nonce)) {
            m.fail("nonce not issued or already used");
            return error.MockJwsRejected;
        }
        switch (mode) {
            .jwk => if (v.jwk_key == null or v.kid != null) {
                m.fail("expected jwk header");
                return error.MockJwsRejected;
            },
            .kid => {
                const kid = v.kid orelse {
                    m.fail("expected kid header");
                    return error.MockJwsRejected;
                };
                if (!std.mem.eql(u8, kid, m.account_url)) {
                    m.fail("kid is not the account url");
                    return error.MockJwsRejected;
                }
            },
        }
        return v;
    }

    fn respondJson(m: *MockCa, ctx: *router.Ctx, status: u16, body: []const u8) !void {
        try m.stampNonce(ctx);
        ctx.res.setStatus(status);
        try ctx.res.setHeader("Content-Type", "application/json");
        try ctx.res.writeAll(body);
    }

    fn orderBody(m: *MockCa, buf: []u8, status: []const u8, with_cert: bool) []const u8 {
        var w: std.Io.Writer = .fixed(buf);
        w.print(
            \\{{"status":"{s}","identifiers":[{{"type":"dns","value":"{s}"}}],
            \\ "authorizations":["{s}"],"finalize":"{s}"
        , .{ status, m.order_domain, m.authz_url, m.finalize_url }) catch unreachable;
        if (with_cert) w.print(",\"certificate\":\"{s}\"", .{m.cert_url}) catch unreachable;
        w.writeAll("}") catch unreachable;
        return w.buffered();
    }
};

fn mcRejected(ctx: *router.Ctx) !void {
    const m = MockCa.of(ctx);
    ctx.res.setStatus(400);
    try ctx.res.setHeader("Content-Type", "application/problem+json");
    if (m.bad_alg_pending) {
        m.bad_alg_pending = false;
        try m.stampNonce(ctx);
        return ctx.res.writeAll(m.bad_alg_body);
    }
    try ctx.res.writeAll("{\"type\":\"urn:ietf:params:acme:error:malformed\",\"detail\":\"mock rejected\"}");
}

fn mcDirectory(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    if (m.dir_redirect) |to| return mcRedirect(ctx, to);
    if (m.dir_body) |body| return m.respondJson(ctx, m.dir_status, body);
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.print(
        \\{{"newNonce":"{s}","newAccount":"{s}","newOrder":"{s}",
        \\ "meta":{{"termsOfService":"data:text/plain,mock-tos",
        \\  "profiles":{{"classic":"the default","shortlived":"https://ca/docs#shortlived"}}}}
    , .{ m.new_nonce_url, m.new_account_url, m.new_order_url });
    if (m.extras) try w.print(
        \\,"keyChange":"{s}","revokeCert":"{s}","renewalInfo":"{s}{s}"
    , .{ m.key_change_url, m.revoke_url, m.ari_url, if (m.ari_trailing_slash) "/" else "" });
    try w.writeAll("}");
    try m.respondJson(ctx, m.dir_status, w.buffered());
}

fn mcRedirect(ctx: *router.Ctx, to: []const u8) anyerror!void {
    ctx.res.setStatus(302);
    try ctx.res.setHeader("Location", to);
    try ctx.res.writeAll("");
}

fn mcNewNonce(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    if (m.nonce_redirect) |to| return mcRedirect(ctx, to);
    try m.stampNonce(ctx);
    ctx.res.setStatus(200);
}

fn mcNewAccount(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.new_account_url, .jwk) catch return mcRejected(ctx);
    defer v.deinit();

    const Payload = struct {
        termsOfServiceAgreed: bool = false,
        externalAccountBinding: ?std.json.Value = null,
        contact: ?[]const []const u8 = null,
    };
    const payload = std.json.parseFromSlice(Payload, m.gpa, v.payload, .{
        .ignore_unknown_fields = true,
    }) catch {
        m.fail("newAccount payload not JSON");
        return mcRejected(ctx);
    };
    defer payload.deinit();
    if (!payload.value.termsOfServiceAgreed) m.fail("ToS not agreed");
    if (payload.value.contact) |list| {
        lockSpin(&m.lock);
        m.register_contact_count = list.len;
        if (list.len > 0) {
            const n = @min(list[0].len, m.register_contact0.len);
            @memcpy(m.register_contact0[0..n], list[0][0..n]);
            m.register_contact0_len = n;
        }
        m.lock.unlock();
    }

    if (m.eab_kid) |want_kid| {
        // RFC 8555 §7.3.4: the binding is a flattened JWS, HS256, `kid` as
        // issued, `url` the newAccount URL, no nonce, payload = the account JWK.
        const binding = payload.value.externalAccountBinding orelse {
            m.fail("newAccount without externalAccountBinding");
            return mcRejected(ctx);
        };
        const text = std.json.Stringify.valueAlloc(m.gpa, binding, .{}) catch {
            m.fail("binding not serialisable");
            return mcRejected(ctx);
        };
        defer m.gpa.free(text);
        var inner = jws.verifyEab(m.gpa, text, m.eab_key) catch |err| {
            m.fail(@errorName(err));
            return mcRejected(ctx);
        };
        defer inner.deinit();
        var jwk_buf: [jws.max_canonical_jwk_len]u8 = undefined;
        const want_jwk = jws.canonicalJwk(&jwk_buf, v.jwk_key.?) catch unreachable; // max-sized buf
        if (!std.mem.eql(u8, inner.kid, want_kid)) m.fail("binding kid wrong");
        if (!std.mem.eql(u8, inner.url, m.new_account_url)) m.fail("binding url wrong");
        if (inner.has_nonce) m.fail("binding carries a nonce");
        if (!std.mem.eql(u8, inner.payload, want_jwk)) m.fail("binding payload is not the account JWK");
        lockSpin(&m.lock);
        m.eab_seen = true;
        m.lock.unlock();
    } else if (payload.value.externalAccountBinding != null) {
        m.fail("unexpected externalAccountBinding");
    }

    lockSpin(&m.lock);
    m.account_key = v.jwk_key.?;
    m.account_alg = v.alg;
    m.lock.unlock();

    if (m.new_account_location) try ctx.res.setHeader("Location", m.account_url);
    try m.respondJson(ctx, m.new_account_status, "{\"status\":\"valid\"}");
}

fn mcNewOrder(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.new_order_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();

    // Review M3 (2026-10-23): answer 307 back to newOrder itself. A client
    // that follows redirects re-POSTs here until TooManyRedirects.
    if (m.redirect_new_order) {
        lockSpin(&m.lock);
        m.redirects_served += 1;
        m.lock.unlock();
        try m.stampNonce(ctx);
        ctx.res.setStatus(307);
        try ctx.res.setHeader("Location", m.new_order_url);
        try ctx.res.writeAll("");
        return;
    }

    // Inject one badNonce rejection to exercise the client's §6.5 retry
    // (the response still carries a fresh nonce).
    {
        lockSpin(&m.lock);
        const inject = m.badnonce_left > 0;
        if (inject) m.badnonce_left -= 1;
        m.lock.unlock();
        if (inject) {
            try m.stampNonce(ctx);
            ctx.res.setStatus(m.badnonce_status);
            try ctx.res.setHeader("Content-Type", "application/problem+json");
            try ctx.res.writeAll("{\"type\":\"urn:ietf:params:acme:error:badNonce\",\"detail\":\"injected\"}");
            return;
        }
    }

    // W1: a 503 (the client resends) or a rateLimited refusal (it must not).
    {
        lockSpin(&m.lock);
        const unavailable = m.unavailable_left > 0;
        if (unavailable) m.unavailable_left -= 1;
        const limited = m.rate_limit;
        m.lock.unlock();
        if (unavailable or limited) {
            try m.stampNonce(ctx);
            ctx.res.setStatus(if (unavailable) 503 else 429);
            if (!unavailable) {
                try ctx.res.setHeader("Retry-After", "3600");
            } else if (m.unavailable_retry_after) |ra| try ctx.res.setHeader("Retry-After", ra);
            try ctx.res.setHeader("Content-Type", "application/problem+json");
            try ctx.res.writeAll(if (unavailable)
                "{\"type\":\"urn:ietf:params:acme:error:serverInternal\",\"detail\":\"maintenance\"}"
            else
                "{\"type\":\"urn:ietf:params:acme:error:rateLimited\",\"detail\":\"too many orders\"}");
            return;
        }
    }

    const Payload = struct {
        identifiers: []const struct { type: []const u8 = "", value: []const u8 = "" } = &.{},
        replaces: ?[]const u8 = null,
        profile: ?[]const u8 = null,
        notBefore: ?[]const u8 = null,
        notAfter: ?[]const u8 = null,
    };
    const payload = std.json.parseFromSlice(Payload, m.gpa, v.payload, .{
        .ignore_unknown_fields = true,
    }) catch {
        m.fail("newOrder payload not JSON");
        return mcRejected(ctx);
    };
    defer payload.deinit();
    if (payload.value.replaces) |r| {
        lockSpin(&m.lock);
        const n = @min(r.len, m.replaces_seen.len);
        @memcpy(m.replaces_seen[0..n], r[0..n]);
        m.replaces_len = n;
        m.lock.unlock();
    }
    if (payload.value.replaces != null) {
        lockSpin(&m.lock);
        const refuse = m.refuse_replaces;
        if (refuse) {
            m.refuse_replaces = false;
            m.replaces_refused += 1;
        }
        m.lock.unlock();
        if (refuse) {
            try m.stampNonce(ctx);
            ctx.res.setStatus(409);
            try ctx.res.setHeader("Content-Type", "application/problem+json");
            try ctx.res.writeAll("{\"type\":\"urn:ietf:params:acme:error:alreadyReplaced\",\"detail\":\"replaced already\"}");
            return;
        }
    }
    if (payload.value.profile) |pf| {
        lockSpin(&m.lock);
        const n = @min(pf.len, m.profile_seen.len);
        @memcpy(m.profile_seen[0..n], pf[0..n]);
        m.profile_len = n;
        m.lock.unlock();
    }
    if (payload.value.notBefore != null or payload.value.notAfter != null) {
        lockSpin(&m.lock);
        var w: std.Io.Writer = .fixed(&m.validity_seen);
        w.print("{s}/{s}", .{ payload.value.notBefore orelse "-", payload.value.notAfter orelse "-" }) catch {};
        m.validity_len = w.buffered().len;
        m.lock.unlock();
    }
    const want_type: []const u8 = if (netaddr.parseIp(m.order_domain) != null) "ip" else "dns";
    if (payload.value.identifiers.len != 1 or
        !std.mem.eql(u8, payload.value.identifiers[0].type, want_type) or
        !std.mem.eql(u8, payload.value.identifiers[0].value, m.order_domain))
        m.fail("newOrder identifiers wrong");

    // A fresh order: its authorization starts pending again, so a client
    // placing several orders on one mock walks the whole flow each time.
    lockSpin(&m.lock);
    m.challenge_ok = false;
    m.finalized = false;
    m.served_processing = false;
    m.authz_deactivated = false;
    m.lock.unlock();

    var buf: [1024]u8 = undefined;
    if (m.new_order_location) try ctx.res.setHeader("Location", m.order_url);
    try m.respondJson(ctx, 201, m.new_order_body orelse m.orderBody(&buf, "pending", false));
}

fn mcAuthz(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.authz_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();
    // RFC 8555 §7.5.2: the one non-empty payload an authorization takes.
    const deactivating = std.mem.eql(u8, v.payload, "{\"status\":\"deactivated\"}");
    if (v.payload.len != 0 and !deactivating) m.fail("authz fetch must be POST-as-GET");

    lockSpin(&m.lock);
    if (deactivating) m.authz_deactivated = true;
    const gone = m.authz_deactivated;
    const valid = m.challenge_ok;
    const request_index = m.authz_polls;
    m.authz_polls += 1;
    m.lock.unlock();
    if (m.authz_retry_after) |ra| try ctx.res.setHeader("Retry-After", ra);
    if (m.authz_script.len != 0)
        return m.respondJson(ctx, 200, m.authz_script[@min(request_index, m.authz_script.len - 1)]);
    if (gone) {
        var gbuf: [256]u8 = undefined;
        const body = try std.mem.print(&gbuf,
            \\{{"status":"deactivated","identifier":{{"type":"dns","value":"{s}"}},"challenges":[]}}
        , .{m.order_domain});
        return m.respondJson(ctx, 200, body);
    }

    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    if (m.mode == .dns_01) {
        // §7.1.4: a wildcard order's authorization names the base domain and
        // says `wildcard: true`; the CA offers dns-01 only. An http-01 decoy
        // rides along to prove the client picks by type.
        const wildcard = std.mem.startsWith(u8, m.order_domain, "*.");
        const base = if (wildcard) m.order_domain[2..] else m.order_domain;
        try w.print(
            \\{{"status":"{s}","identifier":{{"type":"dns","value":"{s}"}},"wildcard":{},
            \\ "challenges":[
            \\  {{"type":"http-01","url":"{s}-nope","token":"never-this-one"}},
            \\  {{"type":"dns-01","url":"{s}","token":"{s}","status":"{s}"}}]}}
        , .{
            if (valid) "valid" else @as([]const u8, "pending"),
            base,
            wildcard,
            m.challenge_url,
            m.challenge_url,
            MockCa.token,
            if (valid) "valid" else @as([]const u8, "pending"),
        });
        return m.respondJson(ctx, 200, w.buffered());
    }
    // A dns-01 decoy first — the client must pick the http-01 entry.
    try w.print(
        \\{{"status":"{s}","identifier":{{"type":"{s}","value":"{s}"}},
        \\ "challenges":[
        \\  {{"type":"dns-01","url":"{s}-nope","token":"never-this-one"}},
        \\  {{"type":"http-01","url":"{s}","token":"{s}","status":"{s}"}}]}}
    , .{
        if (valid) "valid" else @as([]const u8, "pending"),
        if (netaddr.parseIp(m.order_domain) != null) "ip" else @as([]const u8, "dns"),
        m.order_domain,
        m.challenge_url,
        m.challenge_url,
        MockCa.token,
        if (valid) "valid" else @as([]const u8, "pending"),
    });
    try m.respondJson(ctx, 200, w.buffered());
}

fn mcChallenge(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.challenge_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();
    if (!std.mem.eql(u8, v.payload, "{}")) m.fail("challenge trigger payload must be {}");

    if (m.mode == .dns_01) return mcChallengeDns(m, ctx);

    // Validate like a real CA: fetch the key authorization from the
    // client's responder over HTTP and compare against the account key's
    // thumbprint (§8.3). Also probe that unknown tokens 404.
    var fetcher = http.Client.init(m.io, m.gpa, .{});
    defer fetcher.deinit();

    var url_buf: [128]u8 = undefined;
    const ka_url = std.mem.print(&url_buf, "{s}{s}{s}", .{
        m.challenge_base, Responder.path_prefix, MockCa.token,
    }) catch unreachable;
    const got = fetcher.getAlloc(m.gpa, ka_url, 4096) catch {
        m.fail("key authorization fetch failed");
        return mcRejected(ctx);
    };
    defer m.gpa.free(got);

    var expect_buf: [jws.max_key_authorization_len]u8 = undefined;
    const expected = jws.keyAuthorization(&expect_buf, MockCa.token, m.account_key.?) catch unreachable;
    if (!std.mem.eql(u8, got, expected)) {
        m.fail("key authorization mismatch");
        return mcRejected(ctx);
    }

    const bogus_url = std.mem.print(&url_buf, "{s}{s}not-a-token", .{
        m.challenge_base, Responder.path_prefix,
    }) catch unreachable;
    var bogus = fetcher.request(.get, bogus_url, .{}) catch {
        m.fail("bogus-token probe failed");
        return mcRejected(ctx);
    };
    defer bogus.deinit();
    if (bogus.status != 404) m.fail("unknown token must 404");

    lockSpin(&m.lock);
    m.challenge_ok = true;
    m.lock.unlock();

    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.print("{{\"type\":\"http-01\",\"url\":\"{s}\",\"token\":\"{s}\",\"status\":\"processing\"}}", .{
        m.challenge_url, MockCa.token,
    });
    try m.respondJson(ctx, 200, w.buffered());
}

/// DNS-01 validation, as a CA does it: resolve the TXT record at
/// `_acme-challenge.<base domain>` and compare it with the value the account
/// key implies (RFC 8555 §8.4). The "resolver" is the test zone.
fn mcChallengeDns(m: *MockCa, ctx: *router.Ctx) anyerror!void {
    const zone = m.zone orelse {
        m.fail("dns-01 mock without a zone");
        return mcRejected(ctx);
    };
    const base = if (std.mem.startsWith(u8, m.order_domain, "*.")) m.order_domain[2..] else m.order_domain;
    var name_buf: [dns01_max_name_len]u8 = undefined;
    const want_name = try dns01RecordName(&name_buf, base);
    const want_value = jws.dns01TxtValue(MockCa.token, m.account_key.?) catch unreachable;
    var got_value: [jws.dns01_txt_len]u8 = undefined;
    if (!zone.lookup(want_name, &got_value)) {
        m.fail("no TXT record at the challenge name");
        return mcRejected(ctx);
    }
    if (!std.mem.eql(u8, &got_value, &want_value)) {
        m.fail("TXT record value mismatch");
        return mcRejected(ctx);
    }

    lockSpin(&m.lock);
    m.challenge_ok = true;
    m.lock.unlock();

    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try w.print("{{\"type\":\"dns-01\",\"url\":\"{s}\",\"token\":\"{s}\",\"status\":\"processing\"}}", .{
        m.challenge_url, MockCa.token,
    });
    try m.respondJson(ctx, 200, w.buffered());
}

/// A one-record DNS zone standing in for the caller's DNS provider: the
/// client's `DnsPublisher` writes into it, the mock CA resolves from it.
const TestZone = struct {
    lock: std.atomic.Mutex = .unlocked,
    name_buf: [dns01_max_name_len]u8 = undefined,
    name_len: usize = 0,
    value: [jws.dns01_txt_len]u8 = undefined,
    live: bool = false,
    presents: u32 = 0,
    cleanups: u32 = 0,
    /// Make `present` report failure (the provider refused).
    refuse: bool = false,
    bad_cleanup: bool = false,

    fn publisher(z: *TestZone) DnsPublisher {
        return .{ .ctx = z, .present = present, .cleanup = cleanup };
    }

    fn present(ctx: ?*anyopaque, name: []const u8, value: []const u8) bool {
        const z: *TestZone = @ptrCast(@alignCast(ctx.?));
        lockSpin(&z.lock);
        defer z.lock.unlock();
        z.presents += 1;
        if (z.refuse or value.len != z.value.len or name.len > z.name_buf.len) return false;
        @memcpy(z.name_buf[0..name.len], name);
        z.name_len = name.len;
        @memcpy(&z.value, value);
        z.live = true;
        return true;
    }

    fn cleanup(ctx: ?*anyopaque, name: []const u8, value: []const u8) void {
        const z: *TestZone = @ptrCast(@alignCast(ctx.?));
        lockSpin(&z.lock);
        defer z.lock.unlock();
        z.cleanups += 1;
        // Cleanup must name exactly the record it published.
        if (!z.live or !std.mem.eql(u8, name, z.name_buf[0..z.name_len]) or !std.mem.eql(u8, value, &z.value))
            z.bad_cleanup = true;
        z.live = false;
    }

    fn lookup(z: *TestZone, name: []const u8, out: *[jws.dns01_txt_len]u8) bool {
        lockSpin(&z.lock);
        defer z.lock.unlock();
        if (!z.live or !std.mem.eql(u8, name, z.name_buf[0..z.name_len])) return false;
        out.* = z.value;
        return true;
    }
};

fn mcOrder(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.order_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();
    if (v.payload.len != 0) m.fail("order fetch must be POST-as-GET");

    lockSpin(&m.lock);
    const challenge_ok = m.challenge_ok;
    const finalized = m.finalized;
    // Serve one interim "processing" after finalize to exercise polling.
    const processing = finalized and !m.served_processing;
    if (processing) m.served_processing = true;
    const poll_index = m.order_polls;
    m.order_polls += 1;
    m.lock.unlock();
    if (m.poll_retry_after) |ra| try ctx.res.setHeader("Retry-After", ra);
    if (m.order_script.len != 0)
        return m.respondJson(ctx, 200, m.order_script[@min(poll_index, m.order_script.len - 1)]);

    var buf: [1024]u8 = undefined;
    const body = if (!challenge_ok)
        m.orderBody(&buf, "pending", false)
    else if (!finalized)
        m.orderBody(&buf, "ready", false)
    else if (processing)
        m.orderBody(&buf, "processing", false)
    else
        m.orderBody(&buf, "valid", true);
    try m.respondJson(ctx, 200, body);
}

fn mcFinalize(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.finalize_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();
    if (!m.challenge_ok) m.fail("finalize before authorization was valid");

    const Payload = struct { csr: []const u8 = "" };
    const payload = std.json.parseFromSlice(Payload, m.gpa, v.payload, .{
        .ignore_unknown_fields = true,
    }) catch {
        m.fail("finalize payload not JSON");
        return mcRejected(ctx);
    };
    defer payload.deinit();

    // Full CSR validation: base64url DER, parse, verify signature, check
    // the SAN set matches the order, and the key differs from the account
    // key (§11.1).
    const csr_der = jws.base64UrlDecodeAlloc(m.gpa, payload.value.csr) catch {
        m.fail("csr not base64url");
        return mcRejected(ctx);
    };
    defer m.gpa.free(csr_der);
    var parsed = x509.parseCsrAnyKey(m.gpa, csr_der) catch {
        m.fail("csr does not parse/verify");
        return mcRejected(ctx);
    };
    defer parsed.deinit();
    const sans_ok = if (netaddr.parseIp(m.order_domain)) |ip| switch (ip) {
        // RFC 8738 §3: an IP identifier is an iPAddress SAN, not a dNSName.
        .v4 => |q| parsed.sans.len == 0 and parsed.ip_sans.len == 1 and std.mem.eql(u8, parsed.ip_sans[0], &q),
        .v6 => |b| parsed.sans.len == 0 and parsed.ip_sans.len == 1 and std.mem.eql(u8, parsed.ip_sans[0], &b),
    } else parsed.sans.len == 1 and parsed.ip_sans.len == 0 and std.mem.eql(u8, parsed.sans[0], m.order_domain);
    if (!sans_ok) m.fail("csr SAN set mismatch");
    // An ML-DSA key cannot be the account key (the account is ECDSA/RSA).
    const fresh_key = switch (parsed.key) {
        .classic => |k| !k.eql(m.account_key.?),
        .ml_dsa => true,
    };
    if (!fresh_key) m.fail("certificate key must not be the account key");

    lockSpin(&m.lock);
    m.csr_ok = sans_ok and fresh_key;
    switch (parsed.key) {
        .classic => |k| m.csr_alg = k.alg(),
        .ml_dsa => |k| m.csr_ml_dsa = k.set,
    }
    m.finalized = true;
    if (m.signer != null) {
        if (m.csr_der) |old| m.gpa.free(old);
        m.csr_der = m.gpa.dupe(u8, csr_der) catch null;
    }
    m.lock.unlock();

    var buf: [1024]u8 = undefined;
    try m.respondJson(ctx, 200, m.orderBody(&buf, "processing", false));
}

fn mcCert(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.cert_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();
    if (!m.finalized) m.fail("certificate fetched before finalize");

    try m.stampNonce(ctx);
    ctx.res.setStatus(m.cert_status);
    try ctx.res.setHeader("Content-Type", "application/pem-certificate-chain");
    if (m.cert_header_value) |hv| try ctx.res.setHeader(m.cert_header_name, hv);
    if (m.alt_chain) {
        // An unrelated relation first: only `rel="alternate"` is a chain.
        var buf: [4096]u8 = undefined;
        var target_buf: [128]u8 = undefined;
        const target = m.alt_link orelse try std.mem.print(&target_buf, "{s}/alt", .{m.cert_url});
        var lw: std.Io.Writer = .fixed(&buf);
        try lw.print("<{s}>;rel=\"index\"", .{m.dir_url});
        for (0..m.alt_link_count) |_| try lw.print(", <{s}>;rel=\"alternate\"", .{target});
        try ctx.res.setHeader("Link", lw.buffered());
    }
    if (m.signer) |signer| {
        const csr = m.csr_der orelse {
            m.fail("signing mode without a CSR");
            return;
        };
        const chain = signer.issue(m.gpa, csr, m.leaf_not_before, m.leaf_not_after) catch {
            m.fail("the signing CA could not issue");
            return;
        };
        defer m.gpa.free(chain);
        try ctx.res.writeAll(chain);
        return;
    }
    try ctx.res.writeAll(m.chain_head);
    for (0..m.chain_copies) |_| try ctx.res.writeAll(x509.test_cert_pem ++ x509.test_root_cert_pem);
    try ctx.res.writeAll(m.chain_tail);
}

/// The alternate chain: the leaf alone, so its topmost certificate's issuer
/// is `acme-test-fixture` where the default chain's is `acme-test-root`.
fn mcCertAlt(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var alt_buf: [128]u8 = undefined;
    const alt_url = try std.mem.print(&alt_buf, "{s}/alt", .{m.cert_url});
    var v = m.readVerified(ctx, alt_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();
    lockSpin(&m.lock);
    m.alt_fetches += 1;
    m.lock.unlock();
    try m.stampNonce(ctx);
    ctx.res.setStatus(m.alt_status);
    try ctx.res.setHeader("Content-Type", "application/pem-certificate-chain");
    try ctx.res.writeAll(x509.test_cert_pem);
}

/// POST /acct/1 — contact update (§7.3.2) and deactivation (§7.3.6).
fn mcAccount(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var v = m.readVerified(ctx, m.account_url, .kid) catch return mcRejected(ctx);
    defer v.deinit();
    const Payload = struct { contact: ?[]const []const u8 = null, status: ?[]const u8 = null };
    const payload = std.json.parseFromSlice(Payload, m.gpa, v.payload, .{ .ignore_unknown_fields = true }) catch {
        m.fail("account payload not JSON");
        return mcRejected(ctx);
    };
    defer payload.deinit();
    lockSpin(&m.lock);
    if (payload.value.contact) |list| {
        m.contact_count = list.len;
        for (list, 0..) |item, i| {
            if (i >= m.contact_seen.len) break;
            const n = @min(item.len, m.contact_seen[i].len);
            @memcpy(m.contact_seen[i][0..n], item[0..n]);
            m.contact_seen_len[i] = n;
        }
    }
    if (payload.value.status) |s| {
        if (std.mem.eql(u8, s, "deactivated")) {
            if (m.deactivate_status != null) {
                m.lock.unlock();
                try m.stampNonce(ctx);
                ctx.res.setStatus(m.deactivate_status.?);
                try ctx.res.setHeader("Content-Type", "application/problem+json");
                try ctx.res.writeAll("{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"not now\"}");
                return;
            }
            m.deactivated = true;
        }
    }
    m.lock.unlock();
    try m.respondJson(ctx, 200, if (m.deactivated) "{\"status\":\"deactivated\"}" else "{\"status\":\"valid\"}");
}

/// POST /key-change — RFC 8555 §7.3.5, both JWS layers checked.
fn mcKeyChange(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    var outer = m.readVerified(ctx, m.key_change_url, .kid) catch return mcRejected(ctx);
    defer outer.deinit();
    var inner = jws.verifyFlattenedAny(m.gpa, outer.payload, null) catch |err| {
        m.fail(@errorName(err));
        return mcRejected(ctx);
    };
    defer inner.deinit();
    if (!std.mem.eql(u8, inner.url, m.key_change_url)) m.fail("inner url is not the outer url");
    if (inner.nonce.len != 0) m.fail("inner JWS carries a nonce");
    if (inner.kid != null or inner.jwk_key == null) m.fail("inner JWS must carry the new jwk");

    const Payload = struct {
        account: []const u8 = "",
        oldKey: struct {
            crv: []const u8 = "",
            kty: []const u8 = "",
            x: []const u8 = "",
            y: []const u8 = "",
            alg: []const u8 = "",
            @"pub": []const u8 = "",
        } = .{},
    };
    const payload = std.json.parseFromSlice(Payload, m.gpa, inner.payload, .{ .ignore_unknown_fields = true }) catch {
        m.fail("inner payload not JSON");
        return mcRejected(ctx);
    };
    defer payload.deinit();
    if (!std.mem.eql(u8, payload.value.account, m.account_url)) m.fail("inner account is not the account URL");
    var want_buf: [jws.max_canonical_jwk_len]u8 = undefined;
    const want = jws.canonicalJwk(&want_buf, m.account_key.?) catch unreachable; // max-sized buf
    var got_buf: [jws.max_canonical_jwk_len]u8 = undefined;
    const old = payload.value.oldKey;
    const got = if (std.mem.eql(u8, old.kty, "AKP"))
        std.mem.print(&got_buf, "{{\"alg\":\"{s}\",\"kty\":\"AKP\",\"pub\":\"{s}\"}}", .{ old.alg, old.@"pub" }) catch ""
    else
        std.mem.print(&got_buf, "{{\"crv\":\"{s}\",\"kty\":\"{s}\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ old.crv, old.kty, old.x, old.y }) catch "";
    if (!std.mem.eql(u8, want, got)) m.fail("oldKey is not the current account key");
    const key_in_use = if (inner.jwk_key) |k| k.eql(m.account_key.?) else false;
    if (key_in_use) {
        // §7.3.5: a key that already belongs to an account is 409 Conflict.
        m.fail("new key already in use");
        try m.stampNonce(ctx);
        ctx.res.setStatus(409);
        try ctx.res.setHeader("Content-Type", "application/problem+json");
        try ctx.res.writeAll("{\"type\":\"urn:ietf:params:acme:error:malformed\",\"detail\":\"key in use\"}");
        return;
    }

    lockSpin(&m.lock);
    if (inner.jwk_key) |k| m.account_key = k;
    m.rollovers += 1;
    m.lock.unlock();
    try m.respondJson(ctx, 200, "{\"status\":\"valid\"}");
}

/// POST /revoke — RFC 8555 §7.6, by account (`kid`) or by certificate key (`jwk`).
fn mcRevoke(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    const body = ctx.req.reader().allocRemaining(m.gpa, .limited(64 * 1024)) catch {
        m.fail("request body unreadable");
        return mcRejected(ctx);
    };
    defer m.gpa.free(body);
    if (m.refuse_suffix) |suffix| if (std.mem.endsWith(u8, m.revoke_url, suffix)) return mcRejected(ctx);
    const mode: MockCa.JwsMode = if (jwsHasKid(m.gpa, body)) .kid else .jwk;
    var v = m.checkJws(body, m.revoke_url, mode) catch return mcRejected(ctx);
    defer v.deinit();

    const Payload = struct { certificate: []const u8 = "", reason: ?u8 = null };
    const payload = std.json.parseFromSlice(Payload, m.gpa, v.payload, .{ .ignore_unknown_fields = true }) catch {
        m.fail("revoke payload not JSON");
        return mcRejected(ctx);
    };
    defer payload.deinit();
    const cert = jws.base64UrlDecodeAlloc(m.gpa, payload.value.certificate) catch {
        m.fail("certificate not base64url");
        return mcRejected(ctx);
    };
    defer m.gpa.free(cert);
    if (!std.mem.eql(u8, cert, m.revoke_expect)) m.fail("revoked certificate is not the expected one");
    if (mode == .jwk) {
        // A certificate-key revocation must be signed by the certificate's own key.
        const spki = pkix.spkiOf(cert) catch {
            m.fail("certificate does not parse");
            return mcRejected(ctx);
        };
        var sec1_buf: [jws.AnyPublicKey.max_sec1_len]u8 = undefined;
        const signer = switch (v.jwk_key.?) {
            .es256, .es384, .es512 => v.jwk_key.?.uncompressedSec1(&sec1_buf),
            .rs256 => {
                m.fail("the mock models no certificate-key revocation for RSA keys");
                return mcRejected(ctx);
            },
            inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |*k, tag| blk: {
                if (!spki.algorithmIs(x509.mlDsaOid(@field(x509.MlDsa, @tagName(tag))))) m.fail("signer key is of another parameter set");
                break :blk k.bytes[0..];
            },
        };
        if (!std.mem.eql(u8, spki.key_bits, signer)) m.fail("signer key is not the certificate key");
    }
    lockSpin(&m.lock);
    m.revoked_by = if (mode == .kid) .account else .cert_key;
    m.revoke_reason = payload.value.reason;
    m.lock.unlock();
    try m.respondJson(ctx, 200, "{}");
}

/// Is `kid` in the protected header of this flattened JWS?
fn jwsHasKid(gpa: Allocator, body: []const u8) bool {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const Flat = struct { protected: []const u8 = "" };
    const flat = std.json.parseFromSliceLeaky(Flat, a, body, .{ .ignore_unknown_fields = true }) catch return false;
    const protected = jws.base64UrlDecodeAlloc(a, flat.protected) catch return false;
    const Head = struct { kid: ?[]const u8 = null };
    const head = std.json.parseFromSliceLeaky(Head, a, protected, .{ .ignore_unknown_fields = true }) catch return false;
    return head.kid != null;
}

/// GET /ari/:id — RFC 9773 §4.2, the example response of the RFC.
fn mcRenewalInfo(ctx: *router.Ctx) anyerror!void {
    const m = MockCa.of(ctx);
    const id = ctx.params.get("id") orelse "";
    lockSpin(&m.lock);
    const n = @min(id.len, m.ari_id.len);
    @memcpy(m.ari_id[0..n], id[0..n]);
    m.ari_id_len = n;
    m.lock.unlock();
    if (m.ari_redirect) |to| return mcRedirect(ctx, to);
    if (m.ari_status != 200) {
        ctx.res.setStatus(m.ari_status);
        try ctx.res.setHeader("Content-Type", "application/problem+json");
        try ctx.res.writeAll("{\"type\":\"urn:ietf:params:acme:error:serverInternal\",\"detail\":\"ari down\"}");
        return;
    }
    ctx.res.setStatus(200);
    try ctx.res.setHeader("Content-Type", "application/json");
    try ctx.res.setHeader("Retry-After", "21600");
    try ctx.res.writeAll(
        \\{"suggestedWindow":{"start":"2025-01-02T04:00:00Z","end":"2025-01-03T04:00:00Z"},
        \\ "explanationURL":"https://acme.example.com/docs/ari"}
    );
}

/// The standard mock-CA routes (+ the lifecycle ones when `extras`).
fn mockRoutes(r: *router.Router, extras: bool) !void {
    try r.get("/dir", mcDirectory);
    try r.head("/new-nonce", mcNewNonce);
    try r.get("/new-nonce", mcNewNonce);
    try r.post("/new-acct", mcNewAccount);
    try r.post("/new-order", mcNewOrder);
    try r.post("/authz/1", mcAuthz);
    try r.post("/chall/1", mcChallenge);
    try r.post("/order/1", mcOrder);
    try r.post("/finalize/1", mcFinalize);
    try r.post("/cert/1", mcCert);
    try r.post("/cert/1/alt", mcCertAlt);
    if (extras) {
        try r.post("/acct/1", mcAccount);
        try r.post("/key-change", mcKeyChange);
        try r.post("/revoke", mcRevoke);
        try r.get("/ari/:id", mcRenewalInfo);
    }
}

fn serveWrap(s: *http.Server) void {
    s.serve() catch {};
}

test "integration: full issuance against a mock ACME CA (dogfood, JWS-verified)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var mock: MockCa = .{ .gpa = testing.allocator, .io = io };

    // ── mock CA server ──
    var ca_router = router.Router.init(testing.allocator);
    defer ca_router.deinit();
    ca_router.state = &mock;
    try ca_router.get("/dir", mcDirectory);
    try ca_router.head("/new-nonce", mcNewNonce);
    try ca_router.get("/new-nonce", mcNewNonce);
    try ca_router.post("/new-acct", mcNewAccount);
    try ca_router.post("/new-order", mcNewOrder);
    try ca_router.post("/authz/1", mcAuthz);
    try ca_router.post("/chall/1", mcChallenge);
    try ca_router.post("/order/1", mcOrder);
    try ca_router.post("/finalize/1", mcFinalize);
    try ca_router.post("/cert/1", mcCert);

    var ca_server = http.Server.init(io, testing.allocator, .{
        .handler = ca_router.handler(),
        .context = &ca_router,
    });
    defer ca_server.deinit();
    ca_server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };

    // ── the real ACME client under test ──
    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(11)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));

    var dir_url_buf: [64]u8 = undefined;
    const dir_url = try std.mem.print(&dir_url_buf, "http://127.0.0.1:{d}/dir", .{
        ca_server.boundAddress().getPort(),
    });
    var client = Client.init(io, testing.allocator, &transport, &account_key, .{
        .directory_url = dir_url,
        .contact = &.{"mailto:ops@acme-poc.example"},
        .poll_interval_ms = 10,
        .max_polls = 50,
    });
    defer client.deinit();

    // ── the client's challenge server (the "domain" the CA validates) ──
    var challenge_router = router.Router.init(testing.allocator);
    defer challenge_router.deinit();
    try challenge_router.use(client.challengeResponder().middleware());

    var challenge_server = http.Server.init(io, testing.allocator, .{
        .handler = challenge_router.handler(),
        .context = &challenge_router,
    });
    defer challenge_server.deinit();
    challenge_server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };

    try mock.setUrls(
        ca_server.boundAddress().getPort(),
        challenge_server.boundAddress().getPort(),
    );
    defer mock.deinitUrls();

    const ca_thread = try std.Thread.spawn(.{}, serveWrap, .{&ca_server});
    defer ca_thread.join();
    defer ca_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive
    const ch_thread = try std.Thread.spawn(.{}, serveWrap, .{&challenge_server});
    defer ch_thread.join();
    defer challenge_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive

    // ── the whole flow ──
    var cert = try client.obtain(&.{MockCa.domain});
    defer cert.deinit(testing.allocator);

    // The mock's server-side verdicts: every JWS verified, nonces fresh,
    // key authorization served correctly, CSR well-formed.
    if (mock.fail_count != 0)
        std.debug.print("mock CA recorded failures: {d} — first: {s}\n", .{ mock.fail_count, mock.failNote() });
    try testing.expectEqual(@as(u32, 0), mock.fail_count);
    try testing.expect(mock.challenge_ok);
    try testing.expect(mock.csr_ok);
    try testing.expect(mock.finalized);
    try testing.expect(mock.served_processing); // polling really happened
    try testing.expectEqual(@as(u8, 0), mock.badnonce_left); // retry exercised

    // Client-side results.
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, cert.chain_pem);
    try testing.expectEqual(x509.test_cert_not_after, cert.not_after);
    // The default certificate key is P-384 (Let's Encrypt's 2026-12-03 client default).
    try testing.expectEqual(@as(?jws.Alg, .es384), mock.csr_alg);
    var key: jws.Es384.KeyPair = undefined;
    try x509.ecPrivateKeyFromPem(&key, testing.allocator, cert.key_pem); // parses back — a usable leaf key
    std.crypto.secureZero(u8, std.mem.asBytes(&key));
    try testing.expectEqualStrings(mock.account_url, client.accountUrl().?);
    // Tokens are cleaned up after each authorization.
    try testing.expectEqual(@as(usize, 0), client.challengeResponder().count());

    // register() is idempotent — no second newAccount round.
    const nonces_before = mock.nonces_issued;
    try client.register();
    try testing.expectEqual(nonces_before, mock.nonces_issued);
}

test "integration: a wildcard certificate over DNS-01 against the mock CA" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var zone: TestZone = .{};
    var mock: MockCa = .{
        .gpa = testing.allocator,
        .io = io,
        .mode = .dns_01,
        .order_domain = "*." ++ MockCa.domain,
        .zone = &zone,
        .badnonce_left = 0,
    };

    var ca_router = router.Router.init(testing.allocator);
    defer ca_router.deinit();
    ca_router.state = &mock;
    try ca_router.get("/dir", mcDirectory);
    try ca_router.head("/new-nonce", mcNewNonce);
    try ca_router.get("/new-nonce", mcNewNonce);
    try ca_router.post("/new-acct", mcNewAccount);
    try ca_router.post("/new-order", mcNewOrder);
    try ca_router.post("/authz/1", mcAuthz);
    try ca_router.post("/chall/1", mcChallenge);
    try ca_router.post("/order/1", mcOrder);
    try ca_router.post("/finalize/1", mcFinalize);
    try ca_router.post("/cert/1", mcCert);

    var ca_server = http.Server.init(io, testing.allocator, .{
        .handler = ca_router.handler(),
        .context = &ca_router,
    });
    defer ca_server.deinit();
    ca_server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    const ca_port = ca_server.boundAddress().getPort();
    // DNS-01 needs no challenge server; the URL is unused.
    try mock.setUrls(ca_port, ca_port);
    defer mock.deinitUrls();

    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(12)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));

    var client = Client.init(io, testing.allocator, &transport, &account_key, .{
        .directory_url = mock.dir_url,
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .poll_interval_ms = 10,
        .max_polls = 50,
    });
    defer client.deinit();

    const ca_thread = try std.Thread.spawn(.{}, serveWrap, .{&ca_server});
    defer ca_thread.join();
    defer ca_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive

    var cert = try client.obtain(&.{"*." ++ MockCa.domain});
    defer cert.deinit(testing.allocator);

    if (mock.fail_count != 0)
        std.debug.print("mock CA recorded failures: {d} — first: {s}\n", .{ mock.fail_count, mock.failNote() });
    try testing.expectEqual(@as(u32, 0), mock.fail_count);
    try testing.expect(mock.challenge_ok); // the CA resolved the right TXT value
    try testing.expect(mock.csr_ok); // the CSR's SAN is the wildcard
    // Published once at the base name, removed once, exactly that record.
    try testing.expectEqual(@as(u32, 1), zone.presents);
    try testing.expectEqual(@as(u32, 1), zone.cleanups);
    try testing.expect(!zone.live and !zone.bad_cleanup);
    try testing.expectEqualStrings("_acme-challenge." ++ MockCa.domain, zone.name_buf[0..zone.name_len]);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, cert.chain_pem);
}

test "DNS-01 preconditions: wildcard needs dns_01, dns_01 needs a publisher, a refused publish aborts" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(13)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));

    // Refused before any network I/O: the directory URL is never contacted.
    {
        var c = Client.init(io, testing.allocator, &transport, &account_key, .{ .directory_url = "http://127.0.0.1:1/dir" });
        defer c.deinit();
        try testing.expectError(error.InvalidDomain, c.obtain(&.{"*.example.org"}));
    }
    {
        var c = Client.init(io, testing.allocator, &transport, &account_key, .{
            .directory_url = "http://127.0.0.1:1/dir",
            .challenge_type = .dns_01,
        });
        defer c.deinit();
        try testing.expectError(error.DnsPublisherMissing, c.obtain(&.{"*.example.org"}));
        // Malformed wildcards stay malformed under dns_01 too.
        var zone: TestZone = .{};
        c.options.dns_publisher = zone.publisher();
        try testing.expectError(error.InvalidDomain, c.obtain(&.{"a.*.example.org"}));
        try testing.expectError(error.InvalidDomain, c.obtain(&.{"*"}));
    }

    var buf: [dns01_max_name_len]u8 = undefined;
    try testing.expectEqualStrings("_acme-challenge.example.org", try dns01RecordName(&buf, "example.org"));
    try testing.expectEqualStrings("_acme-challenge." ++ strRepeat("x", 253), try dns01RecordName(&buf, strRepeat("x", 253)));
    try testing.expectError(error.InvalidDomain, dns01RecordName(&buf, strRepeat("x", 254)));
}

test "parseAuthz: selects dns-01 and reads the wildcard flag" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const authz = try parseAuthz(a,
        \\{"status":"pending","identifier":{"type":"dns","value":"example.org"},"wildcard":true,
        \\ "challenges":[{"type":"dns-01","url":"https://ca/ch/9","token":"tok9"}]}
    );
    try testing.expect(authz.wildcard);
    try testing.expectEqualStrings("example.org", authz.identifier);
    try testing.expectEqualStrings("https://ca/ch/9", authz.dns01.?.url);
    try testing.expectEqualStrings("tok9", authz.dns01.?.token);
    try testing.expect(authz.http01 == null);
    const plain = try parseAuthz(a, "{\"status\":\"pending\",\"challenges\":[]}");
    try testing.expect(!plain.wildcard and plain.dns01 == null);
}

// ── audit 2026-10-04: test asked for by a mutation survivor ──────────────────

test "Responder: a path with a '/' after the prefix is never a token, even one that was set" {
    // RFC 8555 §8.3: the token is a single path segment (base64url, §8.1 —
    // no '/'); the responder answers only that shape, so a key authorization
    // stored under a slash-bearing name (only `set` by hand can do it) is
    // never served.
    var responder = Responder.init(testing.allocator);
    defer responder.deinit();
    try responder.set("a/b", "a/b.THUMBPRINT");
    var r = router.Router.init(testing.allocator);
    defer r.deinit();
    try r.use(responder.middleware());
    var buf: [1024]u8 = undefined;
    const nested = runWire(&r, wire("GET", "/.well-known/acme-challenge/a/b"), &buf);
    try testing.expect(std.mem.startsWith(u8, nested, "HTTP/1.1 404"));
}

// ── lifecycle: EAB, rollover, revocation, ARI, ES384 (2026-10-13) ───────────

/// A mock CA on loopback with the lifecycle routes, plus a client against it.
/// Fields are set up by `start`; the caller defers `stop`.
const Lab = struct {
    threaded: std.Io.Threaded,
    mock: MockCa,
    ca_router: router.Router,
    ca_server: http.Server,
    transport: http.Client,
    ca_thread: ?std.Thread = null,

    fn start(lab: *Lab, extras: bool) !void {
        lab.threaded = std.Io.Threaded.init(testing.allocator, .{});
        errdefer lab.threaded.deinit();
        const io = lab.threaded.io();
        lab.mock = .{ .gpa = testing.allocator, .io = io, .extras = extras, .badnonce_left = 0 };
        lab.ca_router = router.Router.init(testing.allocator);
        errdefer lab.ca_router.deinit();
        lab.ca_router.state = &lab.mock;
        try mockRoutes(&lab.ca_router, extras);
        lab.ca_server = http.Server.init(io, testing.allocator, .{
            .handler = lab.ca_router.handler(),
            .context = &lab.ca_router,
        });
        errdefer lab.ca_server.deinit();
        lab.ca_server.bind() catch |err| {
            return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        };
        const port = lab.ca_server.boundAddress().getPort();
        try lab.mock.setUrls(port, port);
        errdefer lab.mock.deinitUrls();
        lab.transport = http.Client.init(io, testing.allocator, .{});
        lab.ca_thread = try std.Thread.spawn(.{}, serveWrap, .{&lab.ca_server});
    }

    fn stop(lab: *Lab) void {
        // The client's keep-alive connections go first: the server drains
        // idle connections on shutdown, and would otherwise take ~10 s per test.
        lab.transport.deinit();
        if (lab.ca_thread) |t| {
            lab.ca_server.shutdown();
            t.join();
        }
        lab.mock.deinitUrls();
        lab.ca_server.deinit();
        lab.ca_router.deinit();
        lab.threaded.deinit();
    }

    fn client(lab: *Lab, account_key: anytype, options: Options) Client {
        var o = options;
        o.directory_url = lab.mock.dir_url;
        o.poll_interval_ms = 10;
        o.max_polls = 50;
        return Client.init(lab.threaded.io(), testing.allocator, &lab.transport, account_key, o);
    }

    fn expectClean(lab: *Lab) !void {
        if (lab.mock.fail_count != 0)
            std.debug.print("mock CA recorded failures: {d} — first: {s}\n", .{ lab.mock.fail_count, lab.mock.failNote() });
        try testing.expectEqual(@as(u32, 0), lab.mock.fail_count);
    }
};

fn labKey(comptime E: type, comptime seed_byte: u8) E.KeyPair {
    var kp: E.KeyPair = undefined;
    E.KeyPair.generateDeterministicInto(&kp, &@as([E.KeyPair.seed_length]u8, @splat(seed_byte))) catch unreachable;
    return kp;
}

test "EAB (RFC 8555 §7.3.4): the inner HS256 JWS is the one std's HMAC computes, and the CA verifies it" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    lab.mock.eab_kid = "kid-1";
    lab.mock.eab_key = "an hmac key the CA issued";

    var account_key = labKey(jws.Es256, 21);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{
        .eab = .{ .kid = "kid-1", .hmac_key = "an hmac key the CA issued" },
    });
    defer c.deinit();
    try c.register();
    try testing.expect(lab.mock.eab_seen);
    try lab.expectClean();

    // Wrong MAC key: the CA refuses the registration, and says why.
    var other = lab.client(&account_key, .{
        .eab = .{ .kid = "kid-1", .hmac_key = "not the key" },
    });
    defer other.deinit();
    lab.mock.eab_seen = false;
    try testing.expectError(error.AcmeProblem, other.register());
    try testing.expect(!lab.mock.eab_seen);
    try testing.expectEqualStrings("BadSignature", lab.mock.failNote());
    lab.mock.resetFails();

    // No binding at all against a CA that wants one.
    var none = lab.client(&account_key, .{});
    defer none.deinit();
    try testing.expectError(error.AcmeProblem, none.register());
    lab.mock.resetFails();
}

test "EAB: the JWS bytes against an independent HMAC-SHA256 (std) over the RFC 8555 §7.3.4 layout" {
    const kp = labKey(jws.Es256, 22);
    const key = "0123456789abcdef0123456789abcdef";
    const url = "https://ca.example/acme/new-account";
    const out = try jws.signEab(testing.allocator, kp.public_key, "10", key, url);
    defer testing.allocator.free(out);

    const Flat = struct { protected: []const u8, payload: []const u8, signature: []const u8 };
    const flat = try std.json.parseFromSlice(Flat, testing.allocator, out, .{});
    defer flat.deinit();
    // protected = {"alg":"HS256","kid":"10","url":...} — no nonce.
    const protected = try jws.base64UrlDecodeAlloc(testing.allocator, flat.value.protected);
    defer testing.allocator.free(protected);
    try testing.expectEqualStrings("{\"alg\":\"HS256\",\"kid\":\"10\",\"url\":\"https://ca.example/acme/new-account\"}", protected);
    // payload = the account's canonical JWK.
    const payload = try jws.base64UrlDecodeAlloc(testing.allocator, flat.value.payload);
    defer testing.allocator.free(payload);
    var jwk_buf: [jws.max_canonical_jwk_len]u8 = undefined;
    try testing.expectEqualStrings(try jws.canonicalJwk(&jwk_buf, kp.public_key), payload);
    // signature = HMAC-SHA256(key, protected_b64 "." payload_b64).
    const input = try std.mem.concat(testing.allocator, u8, &.{ flat.value.protected, ".", flat.value.payload });
    defer testing.allocator.free(input);
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, input, key);
    var want: [43]u8 = undefined;
    try testing.expectEqualStrings(try jws.base64UrlEncode(&want, &mac), flat.value.signature);

    // The verifier agrees, and a wrong key or a flipped byte does not.
    var v = try jws.verifyEab(testing.allocator, out, key);
    v.deinit();
    try testing.expectError(error.BadSignature, jws.verifyEab(testing.allocator, out, "another key entirely"));
    const bent = try testing.allocator.dupe(u8, out);
    defer testing.allocator.free(bent);
    const at = std.mem.find(u8, bent, "\"payload\":\"").? + 11;
    bent[at] = if (bent[at] == 'A') 'B' else 'A';
    try testing.expectError(error.BadSignature, jws.verifyEab(testing.allocator, bent, key));
}

test "account lifecycle: contact update, rollover ES256 -> ES384 (both JWS layers), stale key refused, deactivation" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();

    var old_key = labKey(jws.Es256, 31);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&old_key));
    var c = lab.client(&old_key, .{});
    defer c.deinit();

    try c.updateContact(&.{ "mailto:a@example.org", "mailto:b@example.org" });
    try testing.expectEqual(@as(usize, 2), lab.mock.contact_count);
    try testing.expectEqualStrings("mailto:b@example.org", lab.mock.contact_seen[1][0..lab.mock.contact_seen_len[1]]);

    // Rollover to a P-384 key. The mock checked outer (old key, kid, nonce)
    // and inner (new jwk, no nonce, same url, account + oldKey).
    var new_key = labKey(jws.Es384, 32);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&new_key));
    try c.rolloverKey(&new_key);
    try testing.expectEqual(@as(u32, 1), lab.mock.rollovers);
    try testing.expectEqual(jws.Alg.es384, lab.mock.account_key.?.alg());
    try lab.expectClean();
    try testing.expectEqual(jws.Alg.es384, c.account_key.alg());

    // The client now signs with the new key (the mock verifies with it only).
    try c.updateContact(&.{});
    try testing.expectEqual(@as(usize, 0), lab.mock.contact_count);
    try lab.expectClean();

    // A client still holding the old (P-256) key is refused: the account's key
    // is P-384 now, which an ES256 signature cannot be checked against.
    var stale = lab.client(&old_key, .{});
    defer stale.deinit();
    stale.kid = try testing.allocator.dupe(u8, lab.mock.account_url);
    try testing.expectError(error.AcmeProblem, stale.updateContact(&.{"mailto:c@example.org"}));
    try testing.expectEqual(@as(u32, 1), lab.mock.fail_count);
    try testing.expectEqualStrings("UnsupportedJws", lab.mock.failNote());
    lab.mock.resetFails();

    // A rollover onto the key already in use is a 409; the client keeps its key.
    try testing.expectError(error.AcmeProblem, c.rolloverKey(&new_key));
    try testing.expectEqualStrings("new key already in use", lab.mock.failNote());
    lab.mock.resetFails();
    try testing.expectEqual(jws.Alg.es384, c.account_key.alg()); // unchanged by the failure
    try c.updateContact(&.{}); // and it still works

    // A second rollover, P-384 to P-384: now the previous key is the stale one,
    // refused on its signature alone.
    var third = labKey(jws.Es384, 33);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&third));
    try c.rolloverKey(&third);
    try testing.expectEqual(@as(u32, 2), lab.mock.rollovers);
    var stale2 = lab.client(&new_key, .{});
    defer stale2.deinit();
    stale2.kid = try testing.allocator.dupe(u8, lab.mock.account_url);
    try testing.expectError(error.AcmeProblem, stale2.updateContact(&.{"mailto:d@example.org"}));
    try testing.expectEqualStrings("BadSignature", lab.mock.failNote());
    lab.mock.resetFails();
    try lab.expectClean();

    try c.deactivate();
    try testing.expect(lab.mock.deactivated);
    try testing.expect(c.accountUrl() == null);
}

test "revocation (RFC 8555 §7.6): by account key and by certificate key; reasons; NotSupported without revokeCert" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();

    // A certificate whose key we hold: the TLS-ALPN-01 shape, self-signed.
    var cert_key = labKey(jws.Es384, 41);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&cert_key));
    const id: [32]u8 = @splat(7);
    const cert_der = try x509.tlsAlpnCertDer(testing.allocator, &cert_key, "example.org", id, "\x05", x509.tls_alpn_not_before, x509.tls_alpn_not_after);
    defer testing.allocator.free(cert_der);
    lab.mock.revoke_expect = cert_der;

    var account_key = labKey(jws.Es256, 42);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    try c.revoke(cert_der, .key_compromise);
    try testing.expectEqual(.account, lab.mock.revoked_by);
    try testing.expectEqual(@as(?u8, 1), lab.mock.revoke_reason);
    try lab.expectClean();

    // By the certificate key, no registration needed (a fresh client).
    var anon = lab.client(&account_key, .{});
    defer anon.deinit();
    lab.mock.revoked_by = .none;
    try anon.revokeWithCertKey(cert_der, &cert_key, null);
    try testing.expectEqual(.cert_key, lab.mock.revoked_by);
    try testing.expectEqual(@as(?u8, null), lab.mock.revoke_reason);
    try testing.expect(anon.accountUrl() == null);
    try lab.expectClean();

    // The CA rejects a certificate-key revocation signed by some other key.
    var stranger = labKey(jws.Es384, 43);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&stranger));
    try anon.revokeWithCertKey(cert_der, &stranger, .superseded);
    try testing.expectEqual(@as(?u8, 4), lab.mock.revoke_reason);
    try testing.expectEqualStrings("signer key is not the certificate key", lab.mock.failNote());
    lab.mock.resetFails();

    // `Reason` carries the RFC 5280 codes numerically and stays open.
    try testing.expectEqual(@as(u8, 9), @backingInt(Reason.privilege_withdrawn));
    try testing.expectEqual(@as(u8, 2), @backingInt(@as(Reason, @fromBackingInt(@intCast(2)))));
}

test "NotSupported: a CA without keyChange, revokeCert, renewalInfo" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 44);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    var new_key = labKey(jws.Es256, 45);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&new_key));
    try testing.expectError(error.NotSupported, c.rolloverKey(&new_key));
    try testing.expectError(error.NotSupported, c.revoke("x", null));
    try testing.expectError(error.NotSupported, c.revokeWithCertKey("x", &new_key, null));
    try testing.expectError(error.NotSupported, c.renewalInfo("x"));
    try lab.expectClean();
}

const rfc9773_cert_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBQzCB66ADAgECAgUAh2VDITAKBggqhkjOPQQDAjAVMRMwEQYDVQQDEwpFeGFt
    \\cGxlIENBMCIYDzAwMDEwMTAxMDAwMDAwWhgPMDAwMTAxMDEwMDAwMDBaMBYxFDAS
    \\BgNVBAMTC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEeBZu
    \\7cbpAYNXZLbbh8rNIzuOoqOOtmxA1v7cRm//AwyMwWxyHz4zfwmBhcSrf47NUAFf
    \\qzLQ2PPQxdTXREYEnKMjMCEwHwYDVR0jBBgwFoAUaYhba4dGQEHhs3uEe6CuLN4B
    \\yNQwCgYIKoZIzj0EAwIDRwAwRAIge09+S5TZAlw5tgtiVvuERV6cT4mfutXIlwTb
    \\+FYN/8oCIClDsqBklhB9KAelFiYt9+6FDj3z4KGVelYM5MdsO3pK
    \\-----END CERTIFICATE-----
    \\
;

test "ARI (RFC 9773): the CertID on the wire, the window, Retry-After, explanationURL" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 51);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    var info = try c.renewalInfoPem(rfc9773_cert_pem);
    defer info.deinit(testing.allocator);
    // GET <renewalInfo>/<CertID>, the RFC 9773 §4.1 example value.
    try testing.expectEqualStrings("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", lab.mock.ari_id[0..lab.mock.ari_id_len]);
    try testing.expectEqual(@as(i64, 1735790400), info.window_start); // 2025-01-02T04:00:00Z
    try testing.expectEqual(@as(i64, 1735876800), info.window_end); // 2025-01-03T04:00:00Z
    try testing.expectEqualStrings("https://acme.example.com/docs/ari", info.explanation_url.?);
    try testing.expectEqual(@as(?u64, 21600), info.retry_after_s);
    // No account was needed for it.
    try testing.expect(c.accountUrl() == null);
    try lab.expectClean();

    // pickTime stays inside the window and covers both ends' neighbourhood.
    var prng = std.Random.DefaultPrng.init(1);
    for (0..200) |_| {
        const t = info.pickTime(prng.random());
        try testing.expect(t >= info.window_start and t <= info.window_end);
    }
    const point: RenewalInfo = .{ .window_start = 5, .window_end = 5, .explanation_url = null, .retry_after_s = null };
    try testing.expectEqual(@as(i64, 5), point.pickTime(prng.random()));

    // A certificate without an AKI cannot be asked about (the TLS-ALPN-01
    // validation certificate is one), nor can junk.
    var key = labKey(jws.Es256, 52);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    const id: [32]u8 = @splat(1);
    const no_aki = try x509.tlsAlpnCertDer(testing.allocator, &key, "example.org", id, "\x01", x509.tls_alpn_not_before, x509.tls_alpn_not_after);
    defer testing.allocator.free(no_aki);
    try testing.expectError(error.MalformedResponse, c.renewalInfo(no_aki));
    try testing.expectError(error.MalformedResponse, c.renewalInfo("junk"));
}

test "CA-URL policy: scheme, origin (host case, port), userinfo, directory-listed origins, extras, opt-out" {
    // 2026-11-18 (SSRF decision): checked on a client that never touches the network.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var transport = http.Client.init(threaded.io(), testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(131)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = Client.init(threaded.io(), testing.allocator, &transport, &account_key, .{ .directory_url = "https://acme.ca.example/dir" });
    defer c.deinit();

    // The directory's own origin: host case-insensitive, port 443 explicit or implied.
    try testing.expect(c.urlAllowed("https://acme.ca.example/order/1"));
    try testing.expect(c.urlAllowed("https://ACME.Ca.Example:443/order/1"));
    // RFC 8555 §6.1: an https CA cannot send the client to http, even on its own host.
    try testing.expect(!c.urlAllowed("http://acme.ca.example/order/1"));
    // Another port is another origin; userinfo is refused; junk is refused.
    try testing.expect(!c.urlAllowed("https://acme.ca.example:8443/order/1"));
    try testing.expect(!c.urlAllowed("https://user@acme.ca.example/order/1"));
    try testing.expect(!c.urlAllowed("not a url"));
    // A foreign host, an internal address, a sibling subdomain: refused.
    try testing.expect(!c.urlAllowed("https://ari.other.example/renewalInfo"));
    try testing.expect(!c.urlAllowed("https://127.0.0.1/admin"));
    try testing.expect(!c.urlAllowed("https://ari.ca.example/renewalInfo"));
    // The scheme rule for the directory's resources (any host).
    try c.checkDirectoryResource("https://ari.other.example/renewalInfo");
    try testing.expectError(error.UrlNotAllowed, c.checkDirectoryResource("http://acme.ca.example/new-nonce"));
    try testing.expectError(error.MalformedResponse, c.checkDirectoryResource("::"));

    // Origins the directory lists join the allowed set (ZeroSSL's ARI host).
    c.dir = .{
        .new_nonce = try testing.allocator.dupe(u8, "https://acme.ca.example/new-nonce"),
        .new_account = try testing.allocator.dupe(u8, "https://acme.ca.example/new-account"),
        .new_order = try testing.allocator.dupe(u8, "https://acme.ca.example/new-order"),
        .key_change = try testing.allocator.dupe(u8, "https://keys.ca.example:9443/key-change"),
        .revoke_cert = try testing.allocator.dupe(u8, "https://revoke.ca.example/revoke"),
        .renewal_info = try testing.allocator.dupe(u8, "https://ari.other.example/renewalInfo"),
    };
    try testing.expect(c.urlAllowed("https://ari.other.example/renewalInfo/x.y"));
    try testing.expect(c.urlAllowed("https://keys.ca.example:9443/other"));
    try testing.expect(c.urlAllowed("https://revoke.ca.example/other"));
    try testing.expect(!c.urlAllowed("https://keys.ca.example/other")); // listed with :9443 only
    try testing.expect(!c.urlAllowed("http://ari.other.example/renewalInfo")); // still https only
    try testing.expect(!c.urlAllowed("https://elsewhere.example/x"));

    // extra_allowed_hosts: host (port 443), host:port, [v6]:port; malformed entries match nothing.
    c.options.extra_allowed_hosts = &.{ "cdn.ca.example", "files.ca.example:8443", "[2001:db8::1]:9000", "", "x/y", "u@h" };
    try testing.expect(c.urlAllowed("https://CDN.ca.example/cert/1"));
    try testing.expect(!c.urlAllowed("https://cdn.ca.example:8443/cert/1"));
    try testing.expect(c.urlAllowed("https://files.ca.example:8443/cert/1"));
    try testing.expect(!c.urlAllowed("https://files.ca.example/cert/1"));
    try testing.expect(c.urlAllowed("https://[2001:db8::1]:9000/cert/1"));
    try testing.expect(!c.urlAllowed("https://[2001:db8::1]/cert/1"));
    try testing.expect(!c.urlAllowed("https://h/cert/1"));
    try testing.expect(!c.urlAllowed("https://x/cert/1"));
    try testing.expect(extraHostOrigin(&@as([max_extra_host_len + 1]u8, @splat('a'))) == null);
    try testing.expect(extraHostOrigin(&@as([max_extra_host_len]u8, @splat('a'))) != null);
    try testing.expect(extraHostOrigin("") == null);

    // Opt-out: any origin, but the scheme rule stays.
    c.options.allow_cross_host_urls = true;
    try testing.expect(c.urlAllowed("https://elsewhere.example/x"));
    try testing.expect(!c.urlAllowed("http://elsewhere.example/x"));

    // A directory URL that does not parse admits no http URL, even with the opt-out.
    var junk = Client.init(threaded.io(), testing.allocator, &transport, &account_key, .{ .directory_url = "not a url", .allow_cross_host_urls = true });
    defer junk.deinit();
    try testing.expect(!junk.urlAllowed("http://elsewhere.example/x"));
    try testing.expect(junk.urlAllowed("https://elsewhere.example/x"));

    // An http:// directory (a local test CA) admits http for its URLs.
    var t = Client.init(threaded.io(), testing.allocator, &transport, &account_key, .{ .directory_url = "http://127.0.0.1:14000/dir" });
    defer t.deinit();
    try testing.expect(t.urlAllowed("http://127.0.0.1:14000/order/1"));
    try testing.expect(t.urlAllowed("https://127.0.0.1:14000/order/1"));
    try testing.expect(!t.urlAllowed("http://127.0.0.1:14001/order/1"));
    // The redirect gate applies the same policy to every hop.
    const to = try http.Url.parse("http://127.0.0.1:14001/x");
    const ok = try http.Url.parse("http://127.0.0.1:14000/x");
    try testing.expect(!filterAllow(&t, ok, to));
    try testing.expect(filterAllow(&t, to, ok));
}

/// Neither success nor a policy refusal can be told apart from the transport
/// outcome here; what matters is that the policy let the request out.
fn expectNotRefused(r: anytype) !void {
    if (r) |v| {
        var x = v;
        x.deinit();
    } else |err| try testing.expect(err != error.UrlNotAllowed);
}

test "CA-URL policy against the mock CA: foreign order URLs refused unsent, listed origins pass, GET redirects gated" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 132);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try c.register();
    const port = lab.ca_server.boundAddress().getPort();

    // An order whose authorization lives on another origin (port + 1, and a
    // name for loopback): the flow stops there, nothing reaches that URL.
    var b: [768]u8 = undefined;
    var foreign_buf: [96]u8 = undefined;
    const foreign = try std.mem.print(&foreign_buf, "http://127.0.0.1:{d}/authz/1", .{port +% 1});
    lab.mock.new_order_body = try std.mem.print(
        &b,
        "{{\"status\":\"pending\",\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}],\"authorizations\":[\"{s}\"],\"finalize\":\"{s}\"}}",
        .{ MockCa.domain, foreign, lab.mock.finalize_url },
    );
    const polls_before = lab.mock.authz_polls;
    try testing.expectError(error.UrlNotAllowed, c.obtain(&.{MockCa.domain}));
    try testing.expectEqual(polls_before, lab.mock.authz_polls);
    lab.mock.new_order_body = null;

    var name_buf: [96]u8 = undefined;
    const by_name = try std.mem.print(&name_buf, "http://localhost:{d}/order/1", .{port});
    var cred_buf: [96]u8 = undefined;
    const with_cred = try std.mem.print(&cred_buf, "http://u:p@127.0.0.1:{d}/order/1", .{port});
    try testing.expectError(error.UrlNotAllowed, c.fetchOrder(by_name));
    try testing.expectError(error.UrlNotAllowed, c.fetchOrder(with_cred));
    try testing.expectError(error.UrlNotAllowed, c.fetchAuthorization(foreign));
    try testing.expectError(error.UrlNotAllowed, c.acceptChallenge(foreign));
    // The CA's own origin is fine.
    var own = try c.fetchOrder(lab.mock.order_url);
    own.deinit();

    // A GET redirect off the allowed set is refused (renewalInfo -> 302).
    lab.mock.ari_redirect = foreign;
    try testing.expectError(error.UrlNotAllowed, c.renewalInfoPem(rfc9773_cert_pem));
    lab.mock.ari_redirect = null;
    // So is the newNonce HEAD's (the cached nonce is spent first).
    lab.mock.nonce_redirect = foreign;
    lab.mock.no_nonces = true;
    var spent = try c.fetchOrder(lab.mock.order_url);
    spent.deinit();
    try testing.expectError(error.UrlNotAllowed, c.fetchOrder(lab.mock.order_url));
    lab.mock.nonce_redirect = null;
    lab.mock.no_nonces = false;
    // And the directory GET's, on a client that has not loaded it yet.
    lab.mock.dir_redirect = foreign;
    var fresh = lab.client(&account_key, .{});
    defer fresh.deinit();
    try testing.expectError(error.UrlNotAllowed, fresh.register());
    lab.mock.dir_redirect = null;

    // extra_allowed_hosts and the opt-out let the same URL out.
    var host_buf: [32]u8 = undefined;
    const extra = [_][]const u8{try std.mem.print(&host_buf, "localhost:{d}", .{port})};
    c.options.extra_allowed_hosts = &extra;
    try expectNotRefused(c.fetchOrder(by_name));
    c.options.extra_allowed_hosts = &.{};
    c.options.allow_cross_host_urls = true;
    try expectNotRefused(c.fetchOrder(by_name));
    try testing.expectError(error.UrlNotAllowed, c.fetchOrder(with_cred)); // userinfo never passes
}

test "CA-URL policy: an origin the directory lists (ARI on another host) is allowed" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    const port = lab.ca_server.boundAddress().getPort();
    var dir_buf: [512]u8 = undefined;
    lab.mock.dir_body = try std.mem.print(&dir_buf,
        \\{{"newNonce":"{s}","newAccount":"{s}","newOrder":"{s}","renewalInfo":"http://localhost:{d}/ari"}}
    , .{ lab.mock.new_nonce_url, lab.mock.new_account_url, lab.mock.new_order_url, port });
    var account_key = labKey(jws.Es256, 133);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    // The listed ARI origin passes (success, or a transport outcome if
    // "localhost" does not reach the loopback listener here).
    if (c.renewalInfoPem(rfc9773_cert_pem)) |info| {
        var i = info;
        i.deinit(testing.allocator);
    } else |err| try testing.expect(err != error.UrlNotAllowed);
    var name_buf: [96]u8 = undefined;
    try expectNotRefused(c.fetchOrder(try std.mem.print(&name_buf, "http://localhost:{d}/order/1", .{port})));
}

test "parseRenewalInfo / parseRfc3339: offsets, fractions, leap days, and what is refused" {
    try testing.expectEqual(@as(?i64, 0), parseRfc3339("1970-01-01T00:00:00Z"));
    try testing.expectEqual(@as(?i64, -1), parseRfc3339("1969-12-31T23:59:59Z"));
    try testing.expectEqual(@as(?i64, 1791894896), parseRfc3339("2026-10-13T12:34:56Z"));
    try testing.expectEqual(@as(?i64, 1709251199), parseRfc3339("2024-02-29T23:59:59Z"));
    try testing.expectEqual(@as(?i64, 1791894896), parseRfc3339("2026-10-13T12:34:56.789Z"));
    try testing.expectEqual(@as(?i64, 1791894896), parseRfc3339("2026-10-13t12:34:56z"));
    try testing.expectEqual(@as(?i64, 1791894896), parseRfc3339("2026-10-13T14:34:56+02:00"));
    try testing.expectEqual(@as(?i64, 1791894896), parseRfc3339("2026-10-13T07:04:56-05:30"));
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2016-12-31T23:59:60Z")); // leap second: refused (was read as :59 before datefmt)
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2023-02-29T00:00:00Z")); // not a leap year
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2026-13-01T00:00:00Z"));
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2026-10-13 12:34:56Z"));
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2026-10-13T12:34:56"));
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2026-10-13T12:34:56.Z"));
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2026-10-13T12:34:56Zjunk"));
    try testing.expectEqual(@as(?i64, null), parseRfc3339("2026-10-13T12:34:56+0200"));
    try testing.expectEqual(@as(?i64, null), parseRfc3339(""));

    const ok = try parseRenewalInfo(testing.allocator,
        \\{"suggestedWindow":{"start":"2025-01-02T04:00:00Z","end":"2025-01-03T04:00:00Z"},"extra":1}
    );
    try testing.expectEqual(@as(i64, 1735790400), ok.window_start);
    try testing.expect(ok.explanation_url == null);
    try testing.expectError(error.MalformedResponse, parseRenewalInfo(testing.allocator, "{}"));
    try testing.expectError(error.MalformedResponse, parseRenewalInfo(testing.allocator, "not json"));
    // end before start is not a window.
    try testing.expectError(error.MalformedResponse, parseRenewalInfo(testing.allocator,
        \\{"suggestedWindow":{"start":"2025-01-03T04:00:00Z","end":"2025-01-02T04:00:00Z"}}
    ));
}

test "new-order payload: the optional replaces member (RFC 9773 §5)" {
    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var js: std.json.Stringify = .{ .writer = &out.writer, .options = .{} };
    try writeOrderPayload(&js, &.{"example.org"}, .{ .replaces = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" });
    try testing.expectEqualStrings(
        "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"example.org\"}],\"replaces\":\"aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE\"}",
        out.written(),
    );
    var plain: std.Io.Writer.Allocating = .init(testing.allocator);
    defer plain.deinit();
    var js2: std.json.Stringify = .{ .writer = &plain.writer, .options = .{} };
    try writeOrderPayload(&js2, &.{"example.org"}, .{});
    try testing.expect(std.mem.find(u8, plain.written(), "replaces") == null);
}

test "integration: ES384 account key and ES384 certificate key through the whole flow, with replaces" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var mock: MockCa = .{ .gpa = testing.allocator, .io = io, .badnonce_left = 0 };
    var ca_router = router.Router.init(testing.allocator);
    defer ca_router.deinit();
    ca_router.state = &mock;
    try mockRoutes(&ca_router, false);
    var ca_server = http.Server.init(io, testing.allocator, .{
        .handler = ca_router.handler(),
        .context = &ca_router,
    });
    defer ca_server.deinit();
    ca_server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };

    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key = labKey(jws.Es384, 61);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));

    var dir_url_buf: [64]u8 = undefined;
    const dir_url = try std.mem.print(&dir_url_buf, "http://127.0.0.1:{d}/dir", .{ca_server.boundAddress().getPort()});
    var client = Client.init(io, testing.allocator, &transport, &account_key, .{
        .directory_url = dir_url,
        .cert_key_alg = .es384,
        .poll_interval_ms = 10,
        .max_polls = 50,
    });
    defer client.deinit();

    var challenge_router = router.Router.init(testing.allocator);
    defer challenge_router.deinit();
    try challenge_router.use(client.challengeResponder().middleware());
    var challenge_server = http.Server.init(io, testing.allocator, .{
        .handler = challenge_router.handler(),
        .context = &challenge_router,
    });
    defer challenge_server.deinit();
    challenge_server.bind() catch |err| {
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    };
    try mock.setUrls(ca_server.boundAddress().getPort(), challenge_server.boundAddress().getPort());
    defer mock.deinitUrls();

    const ca_thread = try std.Thread.spawn(.{}, serveWrap, .{&ca_server});
    defer ca_thread.join();
    defer ca_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive
    const ch_thread = try std.Thread.spawn(.{}, serveWrap, .{&challenge_server});
    defer ch_thread.join();
    defer challenge_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive

    var cert = try client.obtainWith(&.{MockCa.domain}, .{ .replaces = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" });
    defer cert.deinit(testing.allocator);

    if (mock.fail_count != 0)
        std.debug.print("mock CA recorded failures: {d} — first: {s}\n", .{ mock.fail_count, mock.failNote() });
    try testing.expectEqual(@as(u32, 0), mock.fail_count);
    try testing.expect(mock.challenge_ok and mock.csr_ok and mock.finalized);
    try testing.expectEqual(@as(?jws.Alg, .es384), mock.account_alg); // newAccount carried alg ES384 + a P-384 jwk
    try testing.expectEqual(@as(?jws.Alg, .es384), mock.csr_alg); // the CSR key is P-384
    try testing.expectEqualStrings("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", mock.replaces_seen[0..mock.replaces_len]);
    // The key-authorization served over HTTP used the P-384 thumbprint (checked by the mock).
    // The certificate key PEM is a P-384 SEC1 key and loads back.
    var back: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
    try x509.privateKeyFromPem(&back, testing.allocator, cert.key_pem);
    try testing.expectEqual(jws.Alg.es384, back.alg());
}

// ── W1 (2026-10-16): profiles, validity, alternate chains, 503, rateLimited, CSR input ──

/// A Lab issuing over DNS-01 (no challenge server needed).
fn w1Client(lab: *Lab, zone: *TestZone, key_seed: u8, account_key: *jws.KeyPair) !Client {
    try jws.Es256.KeyPair.generateDeterministicInto(account_key, &@as([32]u8, @splat(key_seed)));
    lab.mock.mode = .dns_01;
    lab.mock.zone = zone;
    return lab.client(account_key, .{ .challenge_type = .dns_01, .dns_publisher = zone.publisher() });
}

test "W1: profiles from the directory; required vs preferred; notBefore/notAfter on the order" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 71, &account_key);
    defer c.deinit();

    const offered = try c.profiles();
    try testing.expectEqual(@as(usize, 2), offered.len);
    try testing.expectEqualStrings("classic", offered[0].name);
    try testing.expectEqualStrings("shortlived", offered[1].name);
    try testing.expectEqualStrings("https://ca/docs#shortlived", offered[1].description);

    // Not offered + required: refused before any order is placed.
    try testing.expectError(error.NotSupported, c.obtainWith(&.{MockCa.domain}, .{ .profile = "tlsserver" }));
    try testing.expectEqual(@as(usize, 0), lab.mock.profile_len);

    var cert = try c.obtainWith(&.{MockCa.domain}, .{
        .profile = "shortlived",
        .not_before = 1767225600, // 2026-01-01T00:00:00Z
        .not_after = 1767830399, // 2026-01-07T23:59:59Z
    });
    cert.deinit(testing.allocator);
    try testing.expectEqualStrings("shortlived", lab.mock.profile_seen[0..lab.mock.profile_len]);
    try testing.expectEqualStrings("2026-01-01T00:00:00Z/2026-01-07T23:59:59Z", lab.mock.validity_seen[0..lab.mock.validity_len]);

    // Not offered + preferred: the order goes out without a profile.
    lab.mock.profile_len = 0;
    var cert2 = try c.obtainWith(&.{MockCa.domain}, .{ .profile = "tlsserver", .profile_mode = .preferred });
    cert2.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), lab.mock.profile_len);
    try lab.expectClean();
}

test "W1: preferred chain picks the alternate by its topmost issuer CN, else keeps the default" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    lab.mock.alt_chain = true;
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 72, &account_key);
    defer c.deinit();

    // No preference: the default chain, no alternate fetched.
    var plain = try c.obtain(&.{MockCa.domain});
    plain.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 0), lab.mock.alt_fetches);

    // The default already matches: no alternate fetched either.
    var dflt = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-root" });
    defer dflt.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, dflt.chain_pem);
    try testing.expectEqual(@as(u32, 0), lab.mock.alt_fetches);

    var alt = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-fixture" });
    defer alt.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.test_cert_pem, alt.chain_pem);
    try testing.expectEqual(@as(u32, 1), lab.mock.alt_fetches);

    // Nothing matches: the default chain, after looking at the alternate.
    var none = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "Nobody Root X9" });
    defer none.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, none.chain_pem);
    try testing.expectEqual(@as(u32, 2), lab.mock.alt_fetches);
    try lab.expectClean();
}

test "W1: a 503 is resent; rateLimited is error.RateLimited with retryAfter, not resent" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 73, &account_key);
    defer c.deinit();

    lab.mock.unavailable_left = 2; // = max_unavailable_retries
    var cert = try c.obtain(&.{MockCa.domain});
    cert.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), lab.mock.unavailable_left);

    lab.mock.unavailable_left = 3; // one more than the client resends
    try testing.expectError(error.AcmeProblem, c.obtain(&.{MockCa.domain}));
    try testing.expectEqual(@as(u8, 0), lab.mock.unavailable_left);
    try testing.expectEqual(@as(?u64, 0), c.retryAfter());

    lab.mock.rate_limit = true;
    const before = lab.mock.nonces_issued;
    try testing.expectError(error.RateLimited, c.obtain(&.{MockCa.domain}));
    try testing.expectEqual(@as(?u64, 3600), c.retryAfter());
    try testing.expect(std.mem.find(u8, c.lastProblem().?, "rateLimited") != null);
    try testing.expectEqual(before + 1, lab.mock.nonces_issued); // one refusal, no resend

    // Review M1 (2026-10-23): the next request starts clean — a later
    // success, then a transport failure, carry no stale Retry-After/problem.
    lab.mock.rate_limit = false;
    var again = try c.obtain(&.{MockCa.domain});
    again.deinit(testing.allocator);
    try testing.expectEqual(@as(?u64, null), c.retryAfter());
    try testing.expectEqual(@as(?[]const u8, null), c.lastProblem());
    try lab.expectClean();
}

test "review M3: a redirected POST is not followed; it comes back as a refusal" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 75, &account_key);
    defer c.deinit();

    lab.mock.redirect_new_order = true;
    // Followed, it would loop to TooManyRedirects (HttpFailed).
    try testing.expectError(error.AcmeProblem, c.obtain(&.{MockCa.domain}));
    try testing.expectEqual(@as(u32, 1), lab.mock.redirects_served);
    try lab.expectClean();
}

test "W1: Retry-After as delay-seconds and as an HTTP-date" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(74)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = Client.init(io, testing.allocator, &transport, &account_key, .{});
    defer c.deinit();
    try testing.expectEqual(@as(?u64, 120), c.retryAfterHeader(" 120 "));
    try testing.expectEqual(@as(?u64, 0), c.retryAfterHeader("Sun, 06 Nov 1994 08:49:37 GMT")); // past
    const future = c.retryAfterHeader("Fri, 31 Dec 9999 23:59:59 GMT").?;
    try testing.expect(future > 200 * 365 * std.time.s_per_day);
    try testing.expectEqual(@as(?u64, null), c.retryAfterHeader("soon"));
    try testing.expectEqual(@as(?u64, null), c.retryAfterHeader(null));
}

test "W1: Link header parsing keeps only rel=alternate targets" {
    const head: struct {
        block: []const u8,
        fn iterate(h: *const @This()) http.h1.HeaderIterator {
            return .{ .lines = std.mem.splitScalar(u8, h.block, '\n') };
        }
    } = .{ .block = "Link: <https://ca/a1>;rel=\"alternate\", <https://ca/dir>;rel=\"index\"\r\n" ++
        "Content-Type: x\r\nlink: <https://ca/a2> ; REL=\"up Alternate\"\r\nLink: <https://ca/x>\r\n" };
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const got = try alternateLinks(arena.allocator(), &head);
    try testing.expectEqual(@as(usize, 2), got.len);
    try testing.expectEqualStrings("https://ca/a1", got[0]);
    try testing.expectEqualStrings("https://ca/a2", got[1]);
}

test "W1: RFC 3339 formatting of order validity" {
    var buf: [rfc3339_len]u8 = undefined;
    try testing.expectEqualStrings("1970-01-01T00:00:00Z", formatRfc3339(&buf, 0));
    try testing.expectEqualStrings("2024-02-29T12:34:56Z", formatRfc3339(&buf, 1709210096));
    try testing.expectEqual(@as(?i64, 1709210096), parseRfc3339(formatRfc3339(&buf, 1709210096)));
    try testing.expectEqualStrings("9999-12-31T23:59:59Z", formatRfc3339(&buf, std.math.maxInt(u64)));
}

/// `openssl ecparam -name prime256v1 -genkey -noout -out k.pem;
/// openssl req -new -key k.pem -subj "/CN=acme-poc.example/O=Some Org"
///   -addext "subjectAltName=DNS:acme-poc.example"
///   -addext "keyUsage=critical,digitalSignature" -outform DER -out csr.der`
/// (OpenSSL 3.5.5; `openssl req -verify` OK). A subject and a second
/// extension our own `csrDer` never writes.
const openssl_csr_hex = "308201273081ce020100302e3119301706035504030c1061636d652d706f632e6578616d706c653111300f060355040a0c08536f6d65204f72673059301306072a8648ce3d020106082a8648ce3d03010703420004f45aeeb349ed660135e274eacec814bbd7eb0a10ae13397b6a1d1a99fa64ee8b9ddabd6aedf91d8a236927a8c0c97936275d3b418c099475f5b7f74cb71f6145a03e303c06092a864886f70d01090e312f302d301b0603551d1104143012821061636d652d706f632e6578616d706c65300e0603551d0f0101ff040403020780300a06082a8648ce3d04030203480030450220059138aafbecafdea2f5b7e4ad1a0965de0ece3d889f030e16e2d1ed7eb350330221009a67d5861e830daeb12d246451aeb31db28959273aece3bcd18b51d35d5f5dfb";

test "the chain keeps only the certificate blocks of the CA's answer" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 76, &account_key);
    defer c.deinit();
    lab.mock.chain_head = "subject=example.org\n-----BEGIN X509 CRL-----\nAAAA\n-----END X509 CRL-----\n";
    lab.mock.chain_tail = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n<html>bye</html>\n";

    var csr: [openssl_csr_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&csr, openssl_csr_hex);
    var chain = try c.obtainWithCsr(&csr, .{});
    defer chain.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, chain.chain_pem);
}

test "certificateBlocks: line endings, a missing final newline, the count limit" {
    const gpa = testing.allocator;
    const a = "-----BEGIN CERTIFICATE-----\r\nAAAA\r\n-----END CERTIFICATE-----";
    const got = try certificateBlocks(gpa, a ++ "\r\n\r\n" ++ a);
    defer gpa.free(got);
    try testing.expectEqualStrings(a ++ "\r\n" ++ a ++ "\n", got);
    try testing.expectError(error.MalformedResponse, certificateBlocks(gpa, "no certificate here"));
    try testing.expectError(error.MalformedResponse, certificateBlocks(gpa, a ++ "\n-----BEGIN CERTIFICATE-----\nAAAA\n"));
    const one = a ++ "\n";
    const ten = try certificateBlocks(gpa, one ++ one ++ one ++ one ++ one ++ one ++ one ++ one ++ one ++ one);
    gpa.free(ten);
    try testing.expectError(error.MalformedResponse, certificateBlocks(gpa, one ++ one ++ one ++ one ++ one ++ one ++ one ++ one ++ one ++ one ++ one));
}

test "W1: obtainWithCsr issues for a foreign (openssl) CSR; a broken one is InvalidCsr" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 75, &account_key);
    defer c.deinit();

    var csr: [openssl_csr_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&csr, openssl_csr_hex);
    var chain = try c.obtainWithCsr(&csr, .{});
    defer chain.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, chain.chain_pem);
    try testing.expectEqual(x509.test_cert_not_after, chain.not_after);
    try testing.expect(lab.mock.csr_ok);

    const orders_before = lab.mock.nonces_issued;
    csr[csr.len - 1] ^= 1; // the signature no longer verifies
    try testing.expectError(error.InvalidCsr, c.obtainWithCsr(&csr, .{}));
    try testing.expectEqual(orders_before, lab.mock.nonces_issued); // refused before any request
    try lab.expectClean();
}

test "W1: ES512 account key and ES512 certificate key through the whole flow" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    var account_key: jws.Es512.KeyPair = undefined;
    try jws.Es512.KeyPair.generateDeterministicInto(&account_key, &@as([jws.Es512.KeyPair.seed_length]u8, @splat(76)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .cert_key_alg = .es512,
    });
    defer c.deinit();

    var cert = try c.obtain(&.{MockCa.domain});
    defer cert.deinit(testing.allocator);
    try lab.expectClean();
    try testing.expectEqual(@as(?jws.Alg, .es512), lab.mock.account_alg); // newAccount: alg ES512 + a P-521 jwk
    try testing.expectEqual(@as(?jws.Alg, .es512), lab.mock.csr_alg); // the CSR key is P-521
    try testing.expect(lab.mock.csr_ok);
    var back: jws.AnyKeyPair = undefined;
    try x509.privateKeyFromPem(&back, testing.allocator, cert.key_pem);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
    try testing.expectEqual(jws.Alg.es512, back.alg());
}

// ── W2 (2026-10-16): IP identifiers (RFC 8738) ──────────────────────────────

test "W2: reverse names for TLS-ALPN-01 SNI (RFC 8738 §6)" {
    var buf: [max_reverse_name_len]u8 = undefined;
    try testing.expectEqualStrings("1.2.0.192.in-addr.arpa", reverseName(&buf, netaddr.parseIp("192.0.2.1").?));
    // RFC 3596 §2.5's own example, 4321:0:1:2:3:4:567:89ab.
    try testing.expectEqualStrings(
        "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa",
        reverseName(&buf, netaddr.parseIp("4321:0:1:2:3:4:567:89ab").?),
    );
    try testing.expectEqual(max_reverse_name_len, reverseName(&buf, netaddr.parseIp("::").?).len);
}

test "W2: IP identifiers — canonical text only, never over DNS-01, typed ip on the order" {
    try testing.expect((try ipIdentifier("192.0.2.1")) != null);
    try testing.expect((try ipIdentifier("2001:db8::1")) != null);
    try testing.expect((try ipIdentifier("example.org")) == null);
    try testing.expectError(error.InvalidDomain, ipIdentifier("2001:DB8::1")); // RFC 5952: lowercase
    try testing.expectError(error.InvalidDomain, ipIdentifier("2001:db8:0:0:0:0:0:1")); // RFC 5952: compressed

    var out: std.Io.Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    var js: std.json.Stringify = .{ .writer = &out.writer, .options = .{} };
    try writeOrderPayload(&js, &.{ "example.org", "192.0.2.1", "2001:db8::1" }, .{});
    try testing.expectEqualStrings(
        "{\"identifiers\":[{\"type\":\"dns\",\"value\":\"example.org\"},{\"type\":\"ip\",\"value\":\"192.0.2.1\"}," ++
            "{\"type\":\"ip\",\"value\":\"2001:db8::1\"}]}",
        out.written(),
    );

    // Refused before any network I/O.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var transport = http.Client.init(threaded.io(), testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(81)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var zone: TestZone = .{};
    var c = Client.init(threaded.io(), testing.allocator, &transport, &account_key, .{
        .directory_url = "http://127.0.0.1:1/dir",
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
    });
    defer c.deinit();
    try testing.expectError(error.InvalidDomain, c.obtain(&.{"192.0.2.1"}));
    c.options.challenge_type = .http_01;
    try testing.expectError(error.InvalidDomain, c.obtain(&.{"2001:DB8::1"})); // not the RFC 5952 spelling
}

test "W2: RSA account key and RSA certificate key through the whole flow" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    // The account key: openssl's 2048-bit fixture (generation is slow in Debug).
    const account_key = try testing.allocator.create(rsa.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(account_key));
        testing.allocator.destroy(account_key);
    }
    try x509.rsaPrivateKeyFromPem(account_key, x509.test_rsa_pkcs1_pem);
    var c = lab.client(account_key, .{
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .cert_key_alg = .rs256,
    });
    defer c.deinit();

    var cert = try c.obtain(&.{MockCa.domain});
    defer cert.deinit(testing.allocator);
    try lab.expectClean();
    try testing.expectEqual(@as(?jws.Alg, .rs256), lab.mock.account_alg); // newAccount: alg RS256 + an RSA jwk
    try testing.expectEqual(@as(?jws.Alg, .rs256), lab.mock.csr_alg); // the CSR key is RSA
    try testing.expect(lab.mock.csr_ok); // a fresh key, not the account's
    try testing.expect(std.mem.startsWith(u8, cert.key_pem, "-----BEGIN RSA PRIVATE KEY-----"));
    const back = try testing.allocator.create(rsa.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(back));
        testing.allocator.destroy(back);
    }
    try x509.rsaPrivateKeyFromPem(back, cert.key_pem);
    try testing.expectEqual(@as(usize, 3072), back.public_key.bits()); // `cert_rsa_bits` default

    c.options.cert_rsa_bits = 1024;
    try testing.expectError(error.UnsupportedKeySize, c.obtain(&.{MockCa.domain}));
}

test "W2: an IPv6 identifier over HTTP-01 against the mock CA, typed ip with an iPAddress SAN" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    lab.mock.order_domain = "2001:db8::7";
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(82)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    // The CA fetches the key authorization from the client's responder.
    var challenge_router = router.Router.init(testing.allocator);
    defer challenge_router.deinit();
    try challenge_router.use(c.challengeResponder().middleware());
    var challenge_server = http.Server.init(lab.threaded.io(), testing.allocator, .{
        .handler = challenge_router.handler(),
        .context = &challenge_router,
    });
    defer challenge_server.deinit();
    challenge_server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    lab.mock.deinitUrls();
    try lab.mock.setUrls(lab.ca_server.boundAddress().getPort(), challenge_server.boundAddress().getPort());
    c.options.directory_url = lab.mock.dir_url;
    const ch_thread = try std.Thread.spawn(.{}, serveWrap, .{&challenge_server});
    defer ch_thread.join();
    defer challenge_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive

    var cert = try c.obtain(&.{"2001:db8::7"});
    defer cert.deinit(testing.allocator);
    try lab.expectClean();
    try testing.expect(lab.mock.challenge_ok and lab.mock.csr_ok);
}

/// A DNS-01 `Solver` over a `TestZone` (no `dns_publisher`), counting its calls.
const ZoneSolver = struct {
    zone: *TestZone,
    presents: u32 = 0,
    cleanups: u32 = 0,
    fail: bool = false,
    /// Present is cancelled (a solver that waited and was cancelled by the io).
    cancel: bool = false,
    wildcard_seen: bool = false,

    fn solver(z: *ZoneSolver) Solver {
        return .{ .ctx = z, .type = .dns_01, .present = present, .cleanup = cleanup };
    }

    fn present(ctx: ?*anyopaque, req: *const ChallengeRequest) SolverError!void {
        const z: *ZoneSolver = @ptrCast(@alignCast(ctx.?));
        z.presents += 1;
        z.wildcard_seen = req.wildcard;
        if (z.fail) return error.SolverFailed;
        if (z.cancel) return error.Canceled;
        var name_buf: [dns01_max_name_len]u8 = undefined;
        const value = req.dnsTxtValue();
        const name = req.dnsRecordName(&name_buf) catch return error.SolverFailed;
        if (!TestZone.present(z.zone, name, &value)) return error.SolverFailed;
    }

    fn cleanup(ctx: ?*anyopaque, req: *const ChallengeRequest) void {
        const z: *ZoneSolver = @ptrCast(@alignCast(ctx.?));
        z.cleanups += 1;
        var name_buf: [dns01_max_name_len]u8 = undefined;
        const value = req.dnsTxtValue();
        TestZone.cleanup(z.zone, req.dnsRecordName(&name_buf) catch return, &value);
    }
};

test "W3: the order flow step by step — newOrder, fetchOrder by URL, authorization handle, finalize, download" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 81, &account_key);
    defer c.deinit();

    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();
    try testing.expectEqual(Status.pending, order.status);
    try testing.expectEqualStrings(lab.mock.order_url, order.url);
    try testing.expectEqual(@as(usize, 1), order.identifiers.len);
    try testing.expectEqualStrings(MockCa.domain, order.identifiers[0]);
    try testing.expectEqual(@as(?[]const u8, null), order.certificate);

    // The same order again by its URL (a resumed order).
    var again = try c.fetchOrder(order.url);
    defer again.deinit();
    try testing.expectEqualStrings(order.authorizations[0], again.authorizations[0]);
    try testing.expectEqualStrings(order.finalize, again.finalize);

    var authz = try c.fetchAuthorization(order.authorizations[0]);
    defer authz.deinit();
    try testing.expectEqual(Status.pending, authz.status);
    try testing.expectEqualStrings(MockCa.domain, authz.identifier);
    try testing.expect(!authz.ip and !authz.wildcard);
    // The mock offers an http-01 decoy and dns-01; both are listed, by kind.
    try testing.expectEqual(@as(usize, 2), authz.challenges.len);
    try testing.expectEqual(@as(?ChallengeType, .http_01), authz.challenges[0].kind);
    const ch = authz.challenge(.dns_01).?;
    try testing.expectEqualStrings(MockCa.token, ch.token);
    try testing.expectEqual(@as(?Challenge, null), authz.challenge(.tls_alpn_01));

    // The proof by hand: the record the key authorization implies.
    var ka_buf: [jws.max_key_authorization_len]u8 = undefined;
    const ka = try c.keyAuthorization(&ka_buf, ch.token);
    var name_buf: [dns01_max_name_len]u8 = undefined;
    const value = jws.dns01TxtValueFromKeyAuthorization(ka);
    try testing.expectEqualSlices(u8, &(try jws.dns01TxtValue(ch.token, account_key.public_key)), &value);
    try testing.expect(TestZone.present(&zone, try dns01RecordName(&name_buf, authz.identifier), &value));
    try c.acceptChallenge(ch.url);
    try c.waitAuthorization(authz.url);
    TestZone.cleanup(&zone, try dns01RecordName(&name_buf, authz.identifier), &value);

    try c.waitOrder(&order, .ready);
    try testing.expectEqual(Status.ready, order.status);
    // Downloading before the order is valid is refused, not attempted.
    try testing.expectError(error.MalformedResponse, c.downloadChain(&order, null));

    var cert_key: jws.KeyPair = undefined;
    jws.generateKeyPair(&cert_key, lab.threaded.io());
    defer std.crypto.secureZero(u8, std.mem.asBytes(&cert_key));
    const csr = try x509.csrDer(testing.allocator, &cert_key, &.{MockCa.domain});
    defer testing.allocator.free(csr);
    try c.finalize(&order, csr);
    try c.waitOrder(&order, .valid);
    try testing.expectEqual(Status.valid, order.status);
    try testing.expectEqualStrings(lab.mock.cert_url, order.certificate.?);
    var chain = try c.downloadChain(&order, null);
    defer chain.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, chain.chain_pem);
    try testing.expect(chain.not_after > 0);
    try testing.expect(!zone.bad_cleanup);
    try lab.expectClean();
}

test "W5: AcmeIssuer through the mock CA, HTTP-01 answered by the Manager's solver and middleware" {
    const Manager = @import("Manager.zig");
    const storage = @import("storage.zig");
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var mock: MockCa = .{ .gpa = testing.allocator, .io = io, .badnonce_left = 0 };

    var ca_router = router.Router.init(testing.allocator);
    defer ca_router.deinit();
    ca_router.state = &mock;
    try mockRoutes(&ca_router, false);
    var ca_server = http.Server.init(io, testing.allocator, .{ .handler = ca_router.handler(), .context = &ca_router });
    defer ca_server.deinit();
    ca_server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});

    var mem = storage.MemStorage.init(testing.allocator);
    defer mem.deinit();
    var manager = try Manager.init(io, testing.allocator, .{ .storage = mem.storage(), .random_seed = 1 });
    defer manager.deinit();

    // The "domain": port 80 is the manager's middleware, nothing else.
    var challenge_router = router.Router.init(testing.allocator);
    defer challenge_router.deinit();
    try challenge_router.use(manager.httpMiddleware());
    var challenge_server = http.Server.init(io, testing.allocator, .{ .handler = challenge_router.handler(), .context = &challenge_router });
    defer challenge_server.deinit();
    challenge_server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});

    try mock.setUrls(ca_server.boundAddress().getPort(), challenge_server.boundAddress().getPort());
    defer mock.deinitUrls();
    const ca_thread = try std.Thread.spawn(.{}, serveWrap, .{&ca_server});
    defer ca_thread.join();
    defer ca_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive
    const ch_thread = try std.Thread.spawn(.{}, serveWrap, .{&challenge_server});
    defer ch_thread.join();
    defer challenge_server.close(); // not shutdown(): it waits read_timeout_ms (10 s) on the idle keep-alive

    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(91)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var client = Client.init(io, testing.allocator, &transport, &account_key, .{
        .directory_url = mock.dir_url,
        .poll_interval_ms = 10,
        .max_polls = 50,
        .solvers = manager.challengeSolvers(),
    });
    defer client.deinit();

    var acme_issuer: Manager.AcmeIssuer = .{ .client = &client, .name = "mock" };
    const iss = acme_issuer.issuer();

    // The issuer alone: the mock fetched the key authorization from the
    // manager's middleware, and the tokens are gone afterwards.
    var diag: Manager.Diagnostics = .{};
    var issued = try iss.issue(iss.ctx, testing.allocator, &.{ .names = &.{MockCa.domain} }, &diag);
    defer issued.deinit(testing.allocator);
    try testing.expect(mock.challenge_ok);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, issued.chain_pem);
    try testing.expectEqual(@as(usize, 0), manager.http_tokens.count());
    try testing.expectEqual(@as(usize, 0), client.challengeResponder().count()); // the built-in was never used
    // No renewalInfo in this directory: the window hook says so.
    try testing.expectError(error.NotSupported, iss.renewal_window.?(iss.ctx, issued.chain_pem, &diag));

    // Through the manager: the mock CA hands out a fixed test chain, not one
    // for the freshly generated key — the manager refuses to store or serve
    // it (the chain check is the first of `checkPair`'s to trip).
    const Rec = struct {
        failed: u32 = 0,
        installed: u32 = 0,
        problem: [96]u8 = @splat(0),
        fn call(ctx: ?*anyopaque, ev: *const Manager.Event) void {
            const r: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (ev.*) {
                .installed => r.installed += 1,
                .failed => |f| {
                    r.failed += 1;
                    @memcpy(r.problem[0..@min(f.problem.len, 96)], f.problem[0..@min(f.problem.len, 96)]);
                },
                .storage_failed, .ocsp => {},
            }
        }
    };
    var rec: Rec = .{};
    manager.options.on_event = .{ .ctx = &rec, .call = Rec.call };
    try manager.addIssuer(iss);
    try manager.manage(&.{MockCa.domain});
    _ = manager.maintain();
    try testing.expectEqual(@as(u32, 1), rec.failed);
    try testing.expectEqual(@as(u32, 0), rec.installed);
    try testing.expectEqualStrings("issued chain does not verify", std.mem.sliceTo(&rec.problem, 0));
    try testing.expectEqual(@as(usize, 0), mem.count());
    if (mock.fail_count != 0) std.debug.print("mock CA: {s}\n", .{mock.failNote()});
    try testing.expectEqual(@as(u32, 0), mock.fail_count);
}

test "W3: a caller's Solver replaces the built-in (no dns_publisher needed); a failing one aborts, no cleanup" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var zs: ZoneSolver = .{ .zone = &zone };
    const solvers = [_]Solver{zs.solver()};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(82)));
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    lab.mock.order_domain = "*.acme-poc.example";
    var c = lab.client(&account_key, .{ .challenge_type = .dns_01, .solvers = &solvers });
    defer c.deinit();

    var cert = try c.obtain(&.{"*.acme-poc.example"});
    cert.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 1), zs.presents);
    try testing.expectEqual(@as(u32, 1), zs.cleanups);
    try testing.expect(zs.wildcard_seen);
    try testing.expect(!zone.live and !zone.bad_cleanup);
    try lab.expectClean();

    // The solver refuses: DnsPublishFailed for DNS-01, and no cleanup.
    zs.fail = true;
    try testing.expectError(error.DnsPublishFailed, c.obtain(&.{"*.acme-poc.example"}));
    try testing.expectEqual(@as(u32, 2), zs.presents);
    try testing.expectEqual(@as(u32, 1), zs.cleanups);

    // The solver is cancelled while it waits: the client's own `Canceled`, not a failed solver, and no cleanup.
    zs.fail = false;
    zs.cancel = true;
    try testing.expectError(error.Canceled, c.obtain(&.{"*.acme-poc.example"}));
    try testing.expectEqual(@as(u32, 3), zs.presents);
    try testing.expectEqual(@as(u32, 1), zs.cleanups);

    // Without the solver and without a publisher there is nothing to solve with.
    var bare = lab.client(&account_key, .{ .challenge_type = .dns_01 });
    defer bare.deinit();
    try testing.expectError(error.DnsPublisherMissing, bare.obtain(&.{"*.acme-poc.example"}));
}

test "W3: deactivateAuthorization (RFC 8555 §7.5.2); newOrder checks identifier syntax only" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 83, &account_key);
    defer c.deinit();

    try testing.expectError(error.InvalidDomain, c.newOrder(&.{}, .{}));
    try testing.expectError(error.InvalidDomain, c.newOrder(&.{"not a name"}, .{}));
    try testing.expectError(error.InvalidDomain, c.newOrder(&.{"2001:DB8::1"}, .{})); // not RFC 5952 text (upper case)

    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();
    try c.deactivateAuthorization(order.authorizations[0]);
    try testing.expect(lab.mock.authz_deactivated);
    var authz = try c.fetchAuthorization(order.authorizations[0]);
    defer authz.deinit();
    try testing.expectEqual(Status.deactivated, authz.status);
    // A deactivated authorization is not solved again.
    try testing.expectError(error.AuthorizationFailed, c.solveAuthorization(order.authorizations[0]));
    try testing.expectEqual(@as(u32, 0), zone.presents);
    try lab.expectClean();
}

test "W3: ChallengeRequest helpers agree with the token-based ones" {
    var kp: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&kp));
    try jws.Es256.KeyPair.generateDeterministicInto(&kp, &@as([32]u8, @splat(84)));
    const token = "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA";
    var ka_buf: [jws.max_key_authorization_len]u8 = undefined;
    const ka = try jws.keyAuthorization(&ka_buf, token, kp.public_key);
    const req: ChallengeRequest = .{ .type = .tls_alpn_01, .identifier = "2001:db8::1", .ip = true, .wildcard = false, .token = token, .key_authorization = ka };
    try testing.expectEqualSlices(u8, &(try jws.dns01TxtValue(token, kp.public_key)), &req.dnsTxtValue());
    try testing.expectEqualSlices(u8, &(try jws.acmeIdentifier(token, kp.public_key)), &req.tlsAlpnIdentifier());
    var sni_buf: [max_reverse_name_len]u8 = undefined;
    // RFC 3596 §2.5 order: nibbles reversed.
    try testing.expectEqualStrings("1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa", req.tlsAlpnSni(&sni_buf));
    const named: ChallengeRequest = .{ .type = .dns_01, .identifier = "example.org", .ip = false, .wildcard = true, .token = token, .key_authorization = ka };
    try testing.expectEqualStrings("example.org", named.tlsAlpnSni(&sni_buf));
    var name_buf: [dns01_max_name_len]u8 = undefined;
    try testing.expectEqualStrings("_acme-challenge.example.org", try named.dnsRecordName(&name_buf));
}

// ── audit 2026-10-18: tests asked for by mutation survivors ─────────────────

test "RenewalInfo.pickTime reaches the window's last second and never leaves it" {
    var prng = std.Random.DefaultPrng.init(1);
    const info: RenewalInfo = .{ .window_start = 1000, .window_end = 1001, .explanation_url = null, .retry_after_s = null };
    var hit_end = false;
    for (0..64) |_| {
        const t = info.pickTime(prng.random());
        try testing.expect(t >= 1000 and t <= 1001);
        if (t == 1001) hit_end = true;
    }
    try testing.expect(hit_end);
}

test "parseRenewalInfo: a window whose end is not after its start is refused" {
    // RFC 9773 §4.2: the end MUST be after the start.
    var ri = try parseRenewalInfo(testing.allocator, "{\"suggestedWindow\":{\"start\":\"2026-01-01T00:00:00Z\",\"end\":\"2026-01-01T00:00:01Z\"}}");
    ri.deinit(testing.allocator);
    try testing.expectError(error.MalformedResponse, parseRenewalInfo(testing.allocator, "{\"suggestedWindow\":{\"start\":\"2026-01-01T00:00:00Z\",\"end\":\"2026-01-01T00:00:00Z\"}}"));
    try testing.expectError(error.MalformedResponse, parseRenewalInfo(testing.allocator, "{\"suggestedWindow\":{\"start\":\"2026-01-01T00:00:01Z\",\"end\":\"2026-01-01T00:00:00Z\"}}"));
}

test "bad nonce: three resends are served, a fourth refusal is the answer" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 95, &account_key);
    defer c.deinit();

    lab.mock.badnonce_left = 3;
    var cert = try c.obtain(&.{MockCa.domain});
    cert.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), lab.mock.badnonce_left);

    lab.mock.badnonce_left = 4;
    try testing.expectError(error.AcmeProblem, c.obtain(&.{MockCa.domain}));
    try testing.expectEqual(@as(u8, 0), lab.mock.badnonce_left);
}

test "AcmeIssuer: a rate-limited CA is IssueError.RateLimited with its Retry-After in the diagnostics" {
    const Manager = @import("Manager.zig");
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 96, &account_key);
    defer c.deinit();
    var warm = try c.obtain(&.{MockCa.domain}); // registers the account
    warm.deinit(testing.allocator);

    var ai: Manager.AcmeIssuer = .{ .client = &c, .name = "mock" };
    const iss = ai.issuer();
    const req: Manager.IssueRequest = .{ .names = &.{MockCa.domain} };
    var diag: Manager.Diagnostics = .{};
    lab.mock.rate_limit = true;
    try testing.expectError(error.RateLimited, iss.issue(iss.ctx, testing.allocator, &req, &diag));
    try testing.expectEqual(@as(?u64, 3600), diag.retry_after_s);
    try testing.expect(std.mem.find(u8, diag.problem(), "rateLimited") != null);
}

// ── mutation follow-up (2026-10-18): the mock CA's knobs for the rest ───────

/// Sleep `ms` on `io` (a test thread waiting for the client to get somewhere).
fn napMs(io: std.Io, ms: i64) void {
    const d: std.Io.Clock.Duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake };
    d.sleep(io) catch {};
}

/// A client call running beside the test, to see that it is *waiting*: `done`
/// is set when the call returned, `err` is what it returned.
const Bg = struct {
    done: std.atomic.Value(bool) = .init(false),
    err: ?Error = null,
};

fn bgNewOrder(c: *Client, bg: *Bg) void {
    if (c.newOrder(&.{MockCa.domain}, .{})) |o| {
        var order = o;
        order.deinit();
    } else |e| bg.err = e;
    bg.done.store(true, .release);
}

fn bgWaitOrder(c: *Client, order: *Order, bg: *Bg) void {
    c.waitOrder(order, .ready) catch |e| {
        bg.err = e;
    };
    bg.done.store(true, .release);
}

test "503: Retry-After is read as seconds; a wait of exactly 30 s is honoured, 31 s is the caller's call" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    const io = lab.threaded.io();
    var account_key = labKey(jws.Es256, 61);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try c.register();

    // 31 s is over the cap: no wait, no resend, the 503 is the answer.
    lab.mock.unavailable_retry_after = "31";
    lab.mock.unavailable_left = 1;
    try testing.expectError(error.AcmeProblem, c.newOrder(&.{MockCa.domain}, .{}));
    try testing.expectEqual(@as(u8, 0), lab.mock.unavailable_left);
    try testing.expectEqual(@as(?u64, 31), c.retryAfter());

    // A delay that overflows u64 once converted to milliseconds is over the
    // cap as well (it used to panic on `secs * 1000` in safe builds).
    lab.mock.unavailable_retry_after = "99999999999999999";
    lab.mock.unavailable_left = 1;
    try testing.expectError(error.AcmeProblem, c.newOrder(&.{MockCa.domain}, .{}));
    try testing.expectEqual(@as(u8, 0), lab.mock.unavailable_left);
    try testing.expectEqual(@as(?u64, 99999999999999999), c.retryAfter());

    // Exactly 30 s is within the cap: the client waits (we do not wait it
    // out: the call is cancelled while it sleeps).
    lab.mock.unavailable_retry_after = "30";
    lab.mock.unavailable_left = 1;
    var bg: Bg = .{};
    var fut = try io.concurrent(bgNewOrder, .{ &c, &bg });
    var spins: u32 = 0;
    while (spins < 250) : (spins += 1) {
        lockSpin(&lab.mock.lock);
        const served = lab.mock.unavailable_left == 0;
        lab.mock.lock.unlock();
        if (served) break;
        napMs(io, 20);
    }
    napMs(io, 300);
    const returned = bg.done.load(.acquire);
    fut.cancel(io);
    try testing.expect(!returned);
    try testing.expectEqual(@as(?Error, error.Canceled), bg.err);
}

test "503: without Retry-After the wait doubles from one second (the step counts resends, not what is left)" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 62);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    // 5 resends allowed: counting down from 5 would make the first wait 32 s
    // (over the cap, no resend); the first wait is 1 s.
    var c = lab.client(&account_key, .{ .max_unavailable_retries = 5 });
    defer c.deinit();
    try c.register();
    lab.mock.unavailable_retry_after = null;
    lab.mock.unavailable_left = 1;
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    order.deinit();
    try testing.expectEqual(@as(u8, 0), lab.mock.unavailable_left);
}

test "polling: the Retry-After of a pending order paces the next poll" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    const io = lab.threaded.io();
    var account_key = labKey(jws.Es256, 63);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{}); // poll_interval_ms is 10 here
    defer c.deinit();
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();

    lab.mock.poll_retry_after = "20"; // capped to 15 s by the client
    var bg: Bg = .{};
    var fut = try io.concurrent(bgWaitOrder, .{ &c, &order, &bg });
    var spins: u32 = 0;
    while (spins < 250) : (spins += 1) {
        lockSpin(&lab.mock.lock);
        const polled = lab.mock.order_polls >= 1;
        lab.mock.lock.unlock();
        if (polled) break;
        napMs(io, 20);
    }
    napMs(io, 300);
    lockSpin(&lab.mock.lock);
    const polls = lab.mock.order_polls;
    lab.mock.lock.unlock();
    fut.cancel(io);
    // Paced by the header it waits; at the 10 ms default it would have asked ~30 times.
    try testing.expectEqual(@as(u32, 1), polls);
}

test "register: the contact members are sent, and left out when there are none" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var key_a = labKey(jws.Es256, 64);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key_a));
    var with = lab.client(&key_a, .{ .contact = &.{ "mailto:ops@example.org", "mailto:b@example.org" } });
    defer with.deinit();
    try with.register();
    try testing.expectEqual(@as(?usize, 2), lab.mock.register_contact_count);
    try testing.expectEqualStrings("mailto:ops@example.org", lab.mock.register_contact0[0..lab.mock.register_contact0_len]);

    lab.mock.register_contact_count = null;
    var key_b = labKey(jws.Es256, 65);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key_b));
    var without = lab.client(&key_b, .{});
    defer without.deinit();
    try without.register();
    try testing.expectEqual(@as(?usize, null), lab.mock.register_contact_count);
    try lab.expectClean();
}

test "deactivate: a refusal is an error and the account stays; then it works" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 66);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    lab.mock.deactivate_status = 403;
    try testing.expectError(error.AcmeProblem, c.deactivate());
    try testing.expect(c.accountUrl() != null);
    try testing.expect(!lab.mock.deactivated);

    lab.mock.deactivate_status = null;
    try c.deactivate();
    try testing.expect(lab.mock.deactivated);
    try testing.expect(c.accountUrl() == null);
}

test "renewalInfo: a trailing slash of the directory's URL is not doubled; a non-200 is the CA's problem" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 67);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    lab.mock.ari_trailing_slash = true;
    var info = try c.renewalInfoPem(rfc9773_cert_pem);
    info.deinit(testing.allocator);
    try testing.expectEqualStrings("aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE", lab.mock.ari_id[0..lab.mock.ari_id_len]);

    lab.mock.ari_status = 500;
    try testing.expectError(error.AcmeProblem, c.renewalInfoPem(rfc9773_cert_pem));
    try testing.expect(std.mem.find(u8, c.lastProblem().?, "ari down") != null);
}

test "AcmeIssuer: a CA that refuses `replaces` gets the order once more without it" {
    const Manager = @import("Manager.zig");
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 97, &account_key);
    defer c.deinit();

    var ai: Manager.AcmeIssuer = .{ .client = &c, .name = "mock" };
    const iss = ai.issuer();
    var diag: Manager.Diagnostics = .{};
    lab.mock.refuse_replaces = true;
    const req: Manager.IssueRequest = .{ .names = &.{MockCa.domain}, .replaces = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE" };
    var issued = try iss.issue(iss.ctx, testing.allocator, &req, &diag);
    defer issued.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 1), lab.mock.replaces_refused);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, issued.chain_pem);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    const rep_result = comptime blk: {
        @setEvalBranchQuota(n * (s.len + 4) + 1000);
        var buf: [s.len * n:0]u8 = undefined;
        for (0..n) |i| @memcpy(buf[i * s.len ..][0..s.len], s);
        const rep_final = buf;
        break :blk rep_final;
    };
    return &rep_result;
}

// ── review 2026-10-23: a raw loopback peer that answers one request ─────────

/// Reads one request head, writes `response`, then (with `hold`) keeps the
/// connection open without another byte until `release`.
const OneShotPeer = struct {
    io: std.Io,
    listener: *std.Io.net.Server,
    response: []const u8,
    hold: bool,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(p: *OneShotPeer) void {
        const s = p.listener.accept(p.io) catch return;
        p.accepted.store(1, .release);
        defer s.close(p.io);
        var rbuf: [2048]u8 = undefined;
        var wbuf: [2048]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        // The head ends at the first empty line.
        while (sr.interface.takeDelimiterInclusive('\n')) |line| {
            if (std.mem.eql(u8, line, "\r\n")) break;
        } else |_| return;
        sw.interface.writeAll(p.response) catch return;
        sw.interface.flush() catch return;
        while (p.hold and p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(5), .awake) catch return;
    }

    fn release(p: *OneShotPeer, port: u16) void {
        p.stop.store(1, .release);
        if (p.accepted.load(.acquire) != 0) return;
        const addr = std.Io.net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

fn oneShotClient(io: std.Io, transport: *http.Client, port: u16, account_key: *jws.KeyPair, url_buf: *[64]u8, opts: Options) !Client {
    try jws.Es256.KeyPair.generateDeterministicInto(account_key, &@as([32]u8, @splat(76)));
    var o = opts;
    o.directory_url = try std.mem.print(url_buf, "http://127.0.0.1:{d}/dir", .{port});
    return Client.init(io, testing.allocator, transport, account_key, o);
}

/// A CA that answers newNonce and every POST, except that the first
/// `drop_posts` POSTs are read whole and met with a close: the request
/// arrived, no answer did. Each of them comes on a kept-alive connection, the
/// one that carried the nonce request.
const DroppingPeer = struct {
    io: std.Io,
    listener: *std.Io.net.Server,
    drop_posts: u32,
    /// Answer every POST with bytes that are no HTTP response.
    garbage: bool = false,
    posts: std.atomic.Value(u32) = .init(0),
    nonces: std.atomic.Value(u32) = .init(0),
    stop: std.atomic.Value(u32) = .init(0),

    fn run(p: *DroppingPeer) void {
        while (p.stop.load(.acquire) == 0) {
            const s = p.listener.accept(p.io) catch return;
            defer s.close(p.io);
            p.serve(s) catch {};
        }
    }

    fn serve(p: *DroppingPeer, s: std.Io.net.Stream) !void {
        var rbuf: [8192]u8 = undefined;
        var wbuf: [512]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        var sw = s.writer(p.io, &wbuf);
        while (true) {
            var post = false;
            var len: usize = 0;
            var first = true;
            while (true) {
                const line = try sr.interface.takeDelimiterInclusive('\n');
                if (std.mem.eql(u8, line, "\r\n")) break;
                if (first) post = std.mem.startsWith(u8, line, "POST ");
                first = false;
                if (std.ascii.startsWithIgnoreCase(line, "content-length:"))
                    len = try std.fmt.parseInt(usize, std.mem.trim(u8, line["content-length:".len..], " \r\n"), 10);
            }
            try sr.interface.discardAll(len);
            if (!post) {
                const n = p.nonces.fetchAdd(1, .acq_rel);
                try sw.interface.print("HTTP/1.1 200 OK\r\nReplay-Nonce: nonce{d}\r\nContent-Length: 0\r\n\r\n", .{n});
            } else {
                if (p.posts.fetchAdd(1, .acq_rel) < p.drop_posts) return;
                if (p.garbage) {
                    try sw.interface.writeAll("nonsense\r\n\r\n");
                    try sw.interface.flush();
                    return;
                }
                try sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
            }
            try sw.interface.flush();
        }
    }

    fn release(p: *DroppingPeer, port: u16) void {
        p.stop.store(1, .release);
        const addr = std.Io.net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

/// One signed POST of `payload` against a `DroppingPeer`; `want_status` null:
/// it must fail with `HttpFailed`.
fn postThroughDrops(payload: []const u8, drop_posts: u32, want_status: ?u16, want_posts: u32, garbage: bool) !void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err|
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var peer: DroppingPeer = .{ .io = io, .listener = &listener, .drop_posts = drop_posts, .garbage = garbage };
    const th = try std.Thread.spawn(.{}, DroppingPeer.run, .{&peer});
    defer th.join();
    defer peer.release(port);

    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var url_buf: [64]u8 = undefined;
    var c = try oneShotClient(io, &transport, port, &account_key, &url_buf, .{});
    defer c.deinit();
    var url: [64]u8 = undefined;
    const target = try std.mem.print(&url, "http://127.0.0.1:{d}/order", .{port});
    c.dir = .{
        .new_nonce = try testing.allocator.dupe(u8, target),
        .new_account = try testing.allocator.dupe(u8, target),
        .new_order = try testing.allocator.dupe(u8, target),
    };

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const got = c.postSigned(arena.allocator(), target, payload, .jwk, &c.account_key);
    if (want_status) |status| {
        try testing.expectEqual(status, (try got).status);
    } else try testing.expectError(error.HttpFailed, got);
    try testing.expectEqual(want_posts, peer.posts.load(.acquire));
    // Every POST had a nonce of its own.
    try testing.expectEqual(want_posts, peer.nonces.load(.acquire));
}

test "a lost POST-as-GET goes round once more with a new nonce" {
    try postThroughDrops("", 1, 200, 2, false);
}

test "a lost POST-as-GET is repeated once, not twice" {
    try postThroughDrops("", 2, null, 2, false);
}

test "a lost POST with a payload is not sent again" {
    try postThroughDrops("{}", 1, null, 1, false);
}

test "a POST-as-GET answered with garbage is not repeated: only a lost one is" {
    try postThroughDrops("", 0, null, 1, true);
}

test "review M2: a CA that stalls mid-body ends in Timeout (body_timeout_ms)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err|
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var peer: OneShotPeer = .{
        .io = io,
        .listener = &listener,
        .response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        .hold = true,
    };
    const th = try std.Thread.spawn(.{}, OneShotPeer.run, .{&peer});
    defer th.join();
    defer peer.release(port);

    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var url_buf: [64]u8 = undefined;
    var c = try oneShotClient(io, &transport, port, &account_key, &url_buf, .{ .body_timeout_ms = 200 });
    defer c.deinit();
    const t0 = std.Io.Clock.awake.now(io);
    try testing.expectError(error.Timeout, c.profiles());
    try testing.expect(t0.durationTo(std.Io.Clock.awake.now(io)).toMilliseconds() < 5000);
}

test "a directory with an object of more than 1000 members is MalformedResponse" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(testing.allocator);
    try body.appendSlice(testing.allocator, "{\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\",\"meta\":{\"x0\":0");
    for (1..1001) |i| try body.print(testing.allocator, ",\"x{d}\":0", .{i});
    try body.appendSlice(testing.allocator, "}}");
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err|
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    const response = try testing.allocator.print("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.items.len, body.items });
    defer testing.allocator.free(response);
    var peer: OneShotPeer = .{ .io = io, .listener = &listener, .response = response, .hold = false };
    const th = try std.Thread.spawn(.{}, OneShotPeer.run, .{&peer});
    defer th.join();
    defer peer.release(port);
    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var url_buf: [64]u8 = undefined;
    var c = try oneShotClient(io, &transport, port, &account_key, &url_buf, .{});
    defer c.deinit();
    try testing.expectError(error.MalformedResponse, c.profiles());
}

test "review L9: a directory whose meta is null, or a profile's description not a string, still loads" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const bodies = [_][]const u8{
        "{\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\",\"meta\":null}",
        "{\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\",\"meta\":{\"profiles\":{\"classic\":\"90 days\",\"odd\":5}}}",
        // Typed members read on their own: a wrong shape is left out, the others stay.
        "{\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\",\"meta\":{\"termsOfService\":\"https://ca.example/tos\",\"website\":7,\"caaIdentities\":[\"ca.example\",5,\"ca2.example\"],\"externalAccountRequired\":true}}",
        "{\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\",\"meta\":{\"termsOfService\":[],\"website\":\"https://ca.example\",\"caaIdentities\":\"x\",\"externalAccountRequired\":\"yes\"}}",
        // mutation 2026-11-25: a meta that is not an object at all.
        "{\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\",\"meta\":7}",
    };
    const want = [_]usize{ 0, 1, 0, 0, 0 };
    for (bodies, want, 0..) |body, n, case| {
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        var listener = addr.listen(io, .{}) catch |err|
            return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer listener.deinit(io);
        const port = listener.socket.address.getPort();
        var resp_buf: [512]u8 = undefined;
        var peer: OneShotPeer = .{
            .io = io,
            .listener = &listener,
            .response = try std.mem.print(&resp_buf, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}", .{ body.len, body }),
            .hold = false,
        };
        const th = try std.Thread.spawn(.{}, OneShotPeer.run, .{&peer});
        defer th.join();
        defer peer.release(port);

        var transport = http.Client.init(io, testing.allocator, .{});
        defer transport.deinit();
        var account_key: jws.KeyPair = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
        var url_buf: [64]u8 = undefined;
        var c = try oneShotClient(io, &transport, port, &account_key, &url_buf, .{});
        defer c.deinit();
        const got = try c.profiles();
        try testing.expectEqual(n, got.len);
        if (n == 1) try testing.expectEqualStrings("classic", got[0].name);
        const meta = try c.directoryMeta();
        switch (case) {
            0, 1, 4 => {
                try testing.expect(meta.terms_of_service == null and meta.website == null and !meta.external_account_required);
                try testing.expectEqual(@as(usize, 0), meta.caa_identities.len);
            },
            2 => {
                try testing.expectEqualStrings("https://ca.example/tos", meta.terms_of_service.?);
                try testing.expect(meta.website == null); // a number
                try testing.expectEqual(@as(usize, 2), meta.caa_identities.len);
                try testing.expectEqualStrings("ca2.example", meta.caa_identities[1]);
                try testing.expect(meta.external_account_required);
            },
            else => {
                try testing.expect(meta.terms_of_service == null);
                try testing.expectEqualStrings("https://ca.example", meta.website.?);
                try testing.expectEqual(@as(usize, 0), meta.caa_identities.len);
                try testing.expect(!meta.external_account_required);
            },
        }
    }
}

test "review L2: an invalid order reports its error member, not the order object" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var transport = http.Client.init(threaded.io(), testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(77)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = Client.init(threaded.io(), testing.allocator, &transport, &account_key, .{});
    defer c.deinit();
    c.noteOrderProblem("{\"status\":\"invalid\",\"expires\":\"2026-01-01T00:00:00Z\",\"error\":{\"type\":\"urn:ietf:params:acme:error:caa\",\"detail\":\"CAA forbids\"}}");
    try testing.expectEqualStrings("urn:ietf:params:acme:error:caa: CAA forbids", c.lastProblem().?);
    // No error member: the body, as before.
    c.noteOrderProblem("{\"status\":\"invalid\"}");
    try testing.expect(std.mem.startsWith(u8, c.lastProblem().?, "{\"status\""));
}

// ── mutation follow-up 2026-10-23: the survivors that were plain gaps ───────

/// An order document for the mock to serve (`new_order_body`, `order_script`).
fn gapOrderJson(buf: []u8, lab: *const Lab, status: []const u8, empty_authorizations: bool, extra: []const u8) []const u8 {
    var auth_buf: [160]u8 = undefined;
    const auths: []const u8 = if (empty_authorizations)
        "[]"
    else
        std.mem.print(&auth_buf, "[\"{s}\"]", .{lab.mock.authz_url}) catch unreachable;
    return std.mem.print(
        buf,
        "{{\"status\":\"{s}\",\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}],\"authorizations\":{s},\"finalize\":\"{s}\"{s}}}",
        .{ status, MockCa.domain, auths, lab.mock.finalize_url, extra },
    ) catch unreachable;
}

/// An authorization document for the mock to serve (`authz_script`).
fn gapAuthzJson(buf: []u8, status: []const u8, id_type: []const u8, id_value: []const u8, challenges: []const u8) []const u8 {
    return std.mem.print(
        buf,
        "{{\"status\":\"{s}\",\"identifier\":{{\"type\":\"{s}\",\"value\":\"{s}\"}},\"challenges\":[{s}]}}",
        .{ status, id_type, id_value, challenges },
    ) catch unreachable;
}

const gap_http01 = "{\"type\":\"http-01\",\"url\":\"http://127.0.0.1:1/c\",\"token\":\"tok\",\"status\":\"pending\"}";
const gap_alpn01 = "{\"type\":\"tls-alpn-01\",\"url\":\"http://127.0.0.1:1/c\",\"token\":\"tok\",\"status\":\"pending\"}";
const gap_dns01 = "{\"type\":\"dns-01\",\"url\":\"http://127.0.0.1:1/c\",\"token\":\"tok\",\"status\":\"pending\"}";

/// A client that never talks to anything: for the pure helpers.
const Bare = struct {
    threaded: std.Io.Threaded,
    transport: http.Client,
    account_key: jws.KeyPair,
    client: Client,

    fn start(b: *Bare, seed_byte: u8, opts: Options) !void {
        b.threaded = std.Io.Threaded.init(testing.allocator, .{});
        b.transport = http.Client.init(b.threaded.io(), testing.allocator, .{});
        try jws.Es256.KeyPair.generateDeterministicInto(&b.account_key, &@as([32]u8, @splat(seed_byte)));
        b.client = Client.init(b.threaded.io(), testing.allocator, &b.transport, &b.account_key, opts);
    }

    fn stop(b: *Bare) void {
        b.client.deinit();
        b.transport.deinit();
        std.crypto.secureZero(u8, std.mem.asBytes(&b.account_key));
        b.threaded.deinit();
    }
};

test "register: an existing account (200) is accepted; an answer without Location is malformed" {
    // mutation 2026-10-23: #3 #4
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 101);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    lab.mock.new_account_location = false;
    try testing.expectError(error.MalformedResponse, c.register());
    try testing.expect(c.accountUrl() == null);

    lab.mock.new_account_location = true;
    lab.mock.new_account_status = 200; // RFC 8555 §7.3.1: the account exists already
    try c.register();
    try testing.expectEqualStrings(lab.mock.account_url, c.accountUrl().?);
}

test "newOrder: a 201 without Location is malformed" {
    // mutation 2026-10-23: #39
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 102);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try c.register();

    lab.mock.new_order_location = false;
    try testing.expectError(error.MalformedResponse, c.newOrder(&.{MockCa.domain}, .{}));
}

test "renewalInfo: starts clean, a stale problem and Retry-After are gone after a good answer" {
    // mutation 2026-10-23: #18
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 103);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    lab.mock.ari_status = 500;
    try testing.expectError(error.AcmeProblem, c.renewalInfoPem(rfc9773_cert_pem));
    try testing.expect(c.lastProblem() != null);
    c.problem_retry_after_s = 77;

    lab.mock.ari_status = 200;
    var info = try c.renewalInfoPem(rfc9773_cert_pem);
    info.deinit(testing.allocator);
    try testing.expectEqual(@as(?[]const u8, null), c.lastProblem());
    try testing.expectEqual(@as(?u64, null), c.retryAfter());
}

test "directory: a stale problem is cleared; a non-200 answer and unusable URLs are malformed" {
    // mutation 2026-10-23: #84 #85 #86 #87
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 104);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));

    var first = lab.client(&account_key, .{});
    defer first.deinit();
    first.note("stale diagnosis");
    first.problem_retry_after_s = 5;
    _ = try first.profiles(); // the first use fetches the directory
    try testing.expectEqual(@as(?[]const u8, null), first.lastProblem());
    try testing.expectEqual(@as(?u64, null), first.retryAfter());

    var second = lab.client(&account_key, .{});
    defer second.deinit();
    lab.mock.dir_status = 500; // a well-formed directory, but not a 200
    try testing.expectError(error.MalformedResponse, second.profiles());
    lab.mock.dir_status = 200;
    _ = try second.profiles();

    const head = "\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\"";
    const bad = [_][]const u8{
        "{\"newNonce\":\"nope\",\"newAccount\":\"http://a/a\",\"newOrder\":\"http://a/o\"}",
        "{\"newNonce\":\"http://a/n\",\"newAccount\":\"\",\"newOrder\":\"http://a/o\"}",
        "{\"newNonce\":\"http://a/n\",\"newAccount\":\"http://a/a\",\"newOrder\":\"ftp://a/o\"}",
        "{" ++ head ++ ",\"keyChange\":\"nope\"}",
        "{" ++ head ++ ",\"revokeCert\":\"\"}",
        "{" ++ head ++ ",\"renewalInfo\":\"ftp://a/r\"}",
    };
    for (bad) |body| {
        lab.mock.dir_body = body;
        var c = lab.client(&account_key, .{});
        defer c.deinit();
        try testing.expectError(error.MalformedResponse, c.profiles());
    }
    // The same members with usable URLs load.
    lab.mock.dir_body = "{" ++ head ++ ",\"keyChange\":\"http://a/k\",\"revokeCert\":\"http://a/v\",\"renewalInfo\":\"http://a/r\"}";
    var good = lab.client(&account_key, .{});
    defer good.deinit();
    _ = try good.profiles();
}

test "a CA without Replay-Nonce on newNonce is malformed (never a signed empty nonce)" {
    // mutation 2026-10-23: #93
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 105);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    lab.mock.no_nonces = true; // neither the directory nor newNonce carries one
    try testing.expectError(error.MalformedResponse, c.register());
}

test "postJws: kid mode before registration is NotRegistered, and nothing is sent" {
    // mutation 2026-10-23: #95
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 106);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    _ = try c.profiles(); // the directory is known, the account is not

    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    try testing.expectError(error.NotRegistered, c.postJws(arena.allocator(), lab.mock.order_url, "", .kid));
    try testing.expectEqual(@as(u32, 0), lab.mock.fail_count); // the mock saw no kid-mode request
}

test "harvestNonce: a nonce already cached is replaced and freed" {
    // mutation 2026-10-23: #91 (the leak checker is the assertion)
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 107);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    var seen: [3][]u8 = undefined;
    var taken: usize = 0;
    defer for (seen[0..taken]) |s| testing.allocator.free(s);
    for (&seen) |*slot| {
        var res = try c.http_client.request(.get, lab.mock.dir_url, .{});
        defer res.deinit();
        try c.harvestNonce(&res); // the second and third find one cached
        const body = try c.readBody(&res, c.gpa);
        c.gpa.free(body);
        slot.* = try testing.allocator.dupe(u8, c.nonce.?);
        taken += 1;
    }
    try testing.expect(!std.mem.eql(u8, seen[0], seen[1]));
    try testing.expect(!std.mem.eql(u8, seen[1], seen[2]));
}

test "postSigned: a badNonce body is retried on 400 only; a 409 carrying it is the answer" {
    // mutation 2026-10-23: #97
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 108);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try c.register();

    lab.mock.badnonce_status = 409;
    lab.mock.badnonce_left = 5;
    try testing.expectError(error.AcmeProblem, c.newOrder(&.{MockCa.domain}, .{}));
    try testing.expectEqual(@as(u8, 4), lab.mock.badnonce_left); // one request, no resend
}

test "503: the second resend waits two seconds, not one" {
    // mutation 2026-10-23: #103
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    const io = lab.threaded.io();
    var account_key = labKey(jws.Es256, 109);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{ .max_unavailable_retries = 2 });
    defer c.deinit();
    try c.register();

    // No Retry-After: waits of 1 s, then 2 s. The call is cancelled while it
    // sleeps the second one (it would end at ~3 s; at a constant 1 s, at ~2 s).
    lab.mock.unavailable_retry_after = null;
    lab.mock.unavailable_left = 2;
    var bg: Bg = .{};
    var fut = try io.concurrent(bgNewOrder, .{ &c, &bg });
    var spins: u32 = 0;
    while (spins < 400) : (spins += 1) {
        lockSpin(&lab.mock.lock);
        const served = lab.mock.unavailable_left == 0; // the second 503 is out
        lab.mock.lock.unlock();
        if (served) break;
        napMs(io, 20);
    }
    napMs(io, 1400);
    const returned = bg.done.load(.acquire);
    fut.cancel(io);
    try testing.expect(!returned);
    try testing.expectEqual(@as(?Error, error.Canceled), bg.err);
}

test "Accept: the certificate downloads ask for the PEM chain type, no other POST sends an Accept" {
    // mutation 2026-10-23: #47 #106
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    lab.mock.alt_chain = true;
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 110, &account_key);
    defer c.deinit();

    try c.register();
    try testing.expect(!lab.mock.last_accept_seen); // newAccount: no Accept header, not even an empty one

    var cert = try c.obtain(&.{MockCa.domain});
    cert.deinit(testing.allocator);
    try testing.expect(lab.mock.last_accept_seen); // the certificate download was the last request
    try testing.expectEqualStrings("application/pem-certificate-chain", lab.mock.last_accept[0..lab.mock.last_accept_len]);

    var alt = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-fixture" });
    alt.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 1), lab.mock.alt_fetches); // the alternate was the last request
    try testing.expect(lab.mock.last_accept_seen);
    try testing.expectEqualStrings("application/pem-certificate-chain", lab.mock.last_accept[0..lab.mock.last_accept_len]);
}

test "downloadChain: an alternate that cannot be fetched, or answers non-200, keeps the default chain" {
    // mutation 2026-10-23: #49 #50
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    lab.mock.alt_chain = true;
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 111, &account_key);
    defer c.deinit();
    const default_chain = x509.test_cert_pem ++ x509.test_root_cert_pem;

    // The alternate's URL refuses connections (a transport failure, not a
    // status; its origin is allowed explicitly so the policy does not stop it first).
    c.options.extra_allowed_hosts = &.{"127.0.0.1:1"};
    lab.mock.alt_link = "http://127.0.0.1:1/alt";
    var unreachable_alt = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-fixture" });
    defer unreachable_alt.deinit(testing.allocator);
    try testing.expectEqualStrings(default_chain, unreachable_alt.chain_pem);
    try testing.expectEqual(@as(u32, 0), lab.mock.alt_fetches);

    // The alternate answers 500 with a chain that would match: it is not used.
    lab.mock.alt_link = null;
    lab.mock.alt_status = 500;
    var refused_alt = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-fixture" });
    defer refused_alt.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 1), lab.mock.alt_fetches);
    try testing.expectEqualStrings(default_chain, refused_alt.chain_pem);
}

test "no-panic A-2: at most max_alternate_chains alternates are fetched; the default chain stays" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    lab.mock.alt_chain = true;
    lab.mock.alt_link_count = 3 * max_alternate_chains;
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 120, &account_key);
    defer c.deinit();
    // Nothing matches: every alternate looked at is fetched, and no more than the cap.
    var none = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "Nobody Root X9" });
    defer none.deinit(testing.allocator);
    try testing.expectEqualStrings(x509.test_cert_pem ++ x509.test_root_cert_pem, none.chain_pem);
    try testing.expectEqual(@as(u32, max_alternate_chains), lab.mock.alt_fetches);
}

test "no-panic A-1: an order with more authorizations than identifiers is malformed" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 121);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    // newOrder for one identifier, three authorization URLs back.
    var b: [768]u8 = undefined;
    const url = lab.mock.authz_url;
    lab.mock.new_order_body = try std.mem.print(
        &b,
        "{{\"status\":\"pending\",\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}],\"authorizations\":[\"{s}\",\"{s}\",\"{s}\"],\"finalize\":\"{s}\"}}",
        .{ MockCa.domain, url, url, url, lab.mock.finalize_url },
    );
    try testing.expectError(error.MalformedResponse, c.newOrder(&.{MockCa.domain}, .{}));

    // A refresh cannot grow the order either.
    lab.mock.new_order_body = null;
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();
    var b2: [768]u8 = undefined;
    const grown = [_][]const u8{try std.mem.print(
        &b2,
        "{{\"status\":\"pending\",\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}],\"authorizations\":[\"{s}\",\"{s}\"],\"finalize\":\"{s}\"}}",
        .{ MockCa.domain, url, url, lab.mock.finalize_url },
    )};
    lab.mock.order_script = &grown;
    try testing.expectError(error.MalformedResponse, c.waitOrder(&order, .ready));
    try testing.expectEqual(@as(usize, 1), order.authorizations.len); // unchanged
}

test "no-panic A-1: loadOrder allows one authorization per identifier, a wildcard and its base name included" {
    const two = "{\"status\":\"pending\",\"identifiers\":[{\"type\":\"dns\",\"value\":\"*.x.example\"},{\"type\":\"dns\",\"value\":\"x.example\"}]," ++
        "\"authorizations\":[\"https://ca/a/1\",\"https://ca/a/2\"],\"finalize\":\"https://ca/f\"}";
    var ok = try loadOrder(testing.allocator, "https://ca/o/1", two, 2);
    ok.deinit();
    try testing.expectError(error.MalformedResponse, loadOrder(testing.allocator, "https://ca/o/1", two, 1));
    const many_ids = "{\"status\":\"pending\",\"identifiers\":[{\"value\":\"a\"},{\"value\":\"b\"},{\"value\":\"c\"}],\"authorizations\":[],\"finalize\":\"f\"}";
    try testing.expectError(error.MalformedResponse, loadOrder(testing.allocator, "https://ca/o/1", many_ids, 2));
}

test "no-panic A-1: fetchOrder accepts max_resumed_identifiers authorizations, one more is malformed" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 123);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    // A resumed order's size is unknown: the cap is the CA limit, not a
    // number the caller passed. The CA serves `n` authorizations.
    for ([_]usize{ max_resumed_identifiers + 1, max_resumed_identifiers }) |n| {
        var w: std.Io.Writer.Allocating = .init(testing.allocator);
        defer w.deinit();
        try w.writer.print("{{\"status\":\"pending\",\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}],\"authorizations\":[", .{MockCa.domain});
        for (0..n) |i| try w.writer.print("{s}\"https://ca/authz/{d}\"", .{ if (i == 0) "" else ",", i });
        try w.writer.print("],\"finalize\":\"{s}\"}}", .{lab.mock.finalize_url});
        const script = [_][]const u8{w.written()};
        lab.mock.order_script = &script;
        lab.mock.order_polls = 0;
        if (n > max_resumed_identifiers) {
            try testing.expectError(error.MalformedResponse, c.fetchOrder(lab.mock.order_url));
        } else {
            var order = try c.fetchOrder(lab.mock.order_url);
            defer order.deinit();
            try testing.expectEqual(@as(usize, max_resumed_identifiers), order.authorizations.len);
        }
    }
}

test "no-panic A-10: a chain of more than max_chain_certs certificates is malformed" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 122, &account_key);
    defer c.deinit();
    lab.mock.chain_copies = max_chain_certs / 2; // exactly the limit
    var at_limit = try c.obtain(&.{MockCa.domain});
    at_limit.deinit(testing.allocator);
    lab.mock.chain_copies = max_chain_certs / 2 + 1; // one pair over
    try testing.expectError(error.MalformedResponse, c.obtain(&.{MockCa.domain}));
}

test "no-panic A-4: pickTime is total on any i64 window and stays inside it" {
    var prng = std.Random.DefaultPrng.init(5);
    const min = std.math.minInt(i64);
    const max = std.math.maxInt(i64);
    const windows = [_][2]i64{
        .{ min, max }, // the span is 2^64 - 1
        .{ min, 0 },
        .{ -1, max },
        .{ max - 1, max },
        .{ 100, 200 },
        .{ 7, 7 },
        .{ 200, 100 }, // inverted: the start
        .{ max, min },
    };
    for (windows) |w| {
        const info: RenewalInfo = .{ .window_start = w[0], .window_end = w[1], .explanation_url = null, .retry_after_s = null };
        for (0..64) |_| {
            const got = info.pickTime(prng.random());
            if (w[1] <= w[0]) {
                try testing.expectEqual(w[0], got);
            } else {
                try testing.expect(got >= w[0] and got <= w[1]);
            }
        }
    }
}

test "waitOrder: max_polls polls exactly; ready is not valid; an unknown status is malformed; invalid names the CA's reason" {
    // mutation 2026-10-23: #40 #42 #43 #45
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 112);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    c.options.max_polls = 3;
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();

    var b_pending: [512]u8 = undefined;
    var b_ready: [512]u8 = undefined;
    var b_bogus: [512]u8 = undefined;
    var b_expired: [512]u8 = undefined;
    var b_invalid: [512]u8 = undefined;
    const script_pending = [_][]const u8{gapOrderJson(&b_pending, &lab, "pending", false, "")};
    const script_ready = [_][]const u8{gapOrderJson(&b_ready, &lab, "ready", false, "")};
    const script_bogus = [_][]const u8{gapOrderJson(&b_bogus, &lab, "bogus", false, "")};
    const script_expired = [_][]const u8{gapOrderJson(&b_expired, &lab, "expired", false, "")};
    const script_invalid = [_][]const u8{gapOrderJson(
        &b_invalid,
        &lab,
        "invalid",
        false,
        ",\"error\":{\"type\":\"urn:ietf:params:acme:error:caa\",\"detail\":\"CAA forbids\"}",
    )};

    // #40: three polls allowed, three made (not four).
    lab.mock.order_script = &script_pending;
    try testing.expectError(error.PollTimeout, c.waitOrder(&order, .ready));
    try testing.expectEqual(@as(u32, 3), lab.mock.order_polls);

    // #42: `ready` ends a wait for ready, and only that.
    lab.mock.order_polls = 0;
    lab.mock.order_script = &script_ready;
    try testing.expectError(error.PollTimeout, c.waitOrder(&order, .valid));
    try testing.expectEqual(@as(u32, 3), lab.mock.order_polls);
    try c.waitOrder(&order, .ready);
    try testing.expectEqual(Status.ready, order.status);

    // #43: a status that is none of the order states is the CA's mistake, not a reason to poll on.
    const unknown = [_][]const []const u8{ &script_bogus, &script_expired };
    for (unknown) |script| {
        lab.mock.order_polls = 0;
        lab.mock.order_script = script;
        try testing.expectError(error.MalformedResponse, c.waitOrder(&order, .ready));
        try testing.expectEqual(@as(u32, 1), lab.mock.order_polls);
    }

    // #45: the diagnosis is the order's `error` member, not the order document.
    lab.mock.order_script = &script_invalid;
    try testing.expectError(error.OrderFailed, c.waitOrder(&order, .ready));
    try testing.expectEqualStrings("urn:ietf:params:acme:error:caa: CAA forbids", c.lastProblem().?);
}

test "orderReady: an order without authorizations, or already valid before finalize, is refused" {
    // mutation 2026-10-23: #32 #33
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 113, &account_key);
    defer c.deinit();
    c.options.max_polls = 3;

    // No authorizations: refused, not waited out (the mock's order stays pending).
    var b_empty: [512]u8 = undefined;
    lab.mock.new_order_body = gapOrderJson(&b_empty, &lab, "pending", true, "");
    try testing.expectError(error.MalformedResponse, c.orderReady(&.{MockCa.domain}, .{}));

    // Every authorization solves, then the CA says the order is already valid.
    lab.mock.new_order_body = null;
    var extra_buf: [160]u8 = undefined;
    const extra = try std.mem.print(&extra_buf, ",\"certificate\":\"{s}\"", .{lab.mock.cert_url});
    var b_valid: [512]u8 = undefined;
    const script = [_][]const u8{gapOrderJson(&b_valid, &lab, "valid", false, extra)};
    lab.mock.order_script = &script;
    try testing.expectError(error.OrderFailed, c.orderReady(&.{MockCa.domain}, .{}));
    try testing.expect(!lab.mock.finalized);
}

test "finalize: an order without a usable finalize URL is malformed, before any request" {
    // mutation 2026-10-23: #46
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 114);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();

    const issued_before = lab.mock.nonces_issued;
    for ([_][]const u8{ "", "nope" }) |bad| {
        order.finalize = bad;
        try testing.expectError(error.MalformedResponse, c.finalize(&order, "csr"));
        try testing.expect(std.mem.find(u8, c.lastProblem().?, "finalize") != null);
    }
    try testing.expectEqual(issued_before, lab.mock.nonces_issued);
}

test "solveAuthorization: an already valid authorization is accepted without a challenge" {
    // mutation 2026-10-23: #54
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 115);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    var b: [256]u8 = undefined;
    const script = [_][]const u8{gapAuthzJson(&b, "valid", "dns", MockCa.domain, "")};
    lab.mock.authz_script = &script;
    try c.solveAuthorization(lab.mock.authz_url); // no challenge offered, none needed
    try testing.expect(!lab.mock.challenge_ok);
    try testing.expectEqual(@as(u32, 1), lab.mock.authz_polls);
}

test "solveAuthorization: the CA's identifier is checked against the challenge type before a solver sees it" {
    // mutation 2026-10-23: #55 #57 #58
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 116);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try c.register();

    var b1: [384]u8 = undefined;
    var b2: [384]u8 = undefined;
    var b3: [384]u8 = undefined;
    var b4: [384]u8 = undefined;
    const cases = [_]struct { kind: ChallengeType, body: []const u8 }{
        // Not a host name, over http-01 and over tls-alpn-01.
        .{ .kind = .http_01, .body = gapAuthzJson(&b1, "pending", "dns", "bad host!", gap_http01) },
        .{ .kind = .tls_alpn_01, .body = gapAuthzJson(&b2, "pending", "dns", "bad host!", gap_alpn01) },
        // An IP over DNS-01 (a v4 literal would pass the host-name check).
        .{ .kind = .dns_01, .body = gapAuthzJson(&b3, "pending", "ip", "192.0.2.1", gap_dns01) },
        // Typed `ip`, but not an address.
        .{ .kind = .http_01, .body = gapAuthzJson(&b4, "pending", "ip", "not-an-ip", gap_http01) },
    };
    for (cases) |case| {
        const script = [_][]const u8{case.body};
        lab.mock.authz_script = &script;
        c.options.challenge_type = case.kind;
        try testing.expectError(error.MalformedResponse, c.solveAuthorization(lab.mock.authz_url));
    }
    lab.mock.authz_script = &.{};
}

test "waitAuthorization: processing is polled again; deactivateAuthorization wants `deactivated` back" {
    // mutation 2026-10-23: #61 #63
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 117);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try c.register();

    var b_processing: [384]u8 = undefined;
    var b_valid: [384]u8 = undefined;
    var b_deactivated: [384]u8 = undefined;
    const processing = gapAuthzJson(&b_processing, "processing", "dns", MockCa.domain, gap_http01);
    const valid = gapAuthzJson(&b_valid, "valid", "dns", MockCa.domain, "");
    const deactivated = gapAuthzJson(&b_deactivated, "deactivated", "dns", MockCa.domain, "");

    const polled = [_][]const u8{ processing, valid };
    lab.mock.authz_script = &polled;
    try c.waitAuthorization(lab.mock.authz_url);
    try testing.expectEqual(@as(u32, 2), lab.mock.authz_polls);

    const wrong = [_][]const u8{valid}; // 200, but not what a deactivation answers
    lab.mock.authz_script = &wrong;
    try testing.expectError(error.MalformedResponse, c.deactivateAuthorization(lab.mock.authz_url));
    const right = [_][]const u8{deactivated};
    lab.mock.authz_script = &right;
    try c.deactivateAuthorization(lab.mock.authz_url);
}

test "obtainWith: 2048, 3072 and 4096 are the certificate key sizes; the check comes first" {
    // mutation 2026-10-23: #26 (an empty list is refused right after the size check, before any I/O)
    var bare: Bare = undefined;
    try bare.start(118, .{ .cert_key_alg = .rs256 });
    defer bare.stop();
    const c = &bare.client;
    for ([_]u16{ 2048, 3072, 4096 }) |bits| {
        c.options.cert_rsa_bits = bits;
        try testing.expectError(error.InvalidDomain, c.obtainWith(&.{}, .{}));
    }
    for ([_]u16{ 0, 1024, 2047, 3071, 8192 }) |bits| {
        c.options.cert_rsa_bits = bits;
        try testing.expectError(error.UnsupportedKeySize, c.obtainWith(&.{}, .{}));
    }
}

test "obtainWithCsr: iPAddress SANs are ordered as ip identifiers, IPv4 and IPv6" {
    // mutation 2026-10-23: #27 (the order is placed, then its authorization is refused: nothing more is needed)
    for ([_][]const u8{ "192.0.2.7", "2001:db8::7" }) |ip| {
        var lab: Lab = undefined;
        try lab.start(false);
        defer lab.stop();
        lab.mock.order_domain = ip;
        var account_key = labKey(jws.Es256, 119);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
        var c = lab.client(&account_key, .{});
        defer c.deinit();
        var b: [256]u8 = undefined;
        const script = [_][]const u8{gapAuthzJson(&b, "invalid", "ip", ip, "")};
        lab.mock.authz_script = &script;

        var cert_key: jws.KeyPair = undefined;
        jws.generateKeyPair(&cert_key, lab.threaded.io());
        defer std.crypto.secureZero(u8, std.mem.asBytes(&cert_key));
        const csr = try x509.csrDer(testing.allocator, &cert_key, &.{ip});
        defer testing.allocator.free(csr);

        try testing.expectError(error.AuthorizationFailed, c.obtainWithCsr(csr, .{}));
        try lab.expectClean(); // newOrder carried one `ip` identifier, spelled as the SAN was
    }
}

test "diagnostics: a long raw refusal is truncated; Retry-After is trimmed of tabs" {
    // mutation 2026-10-23: #77 #82
    var bare: Bare = undefined;
    try bare.start(120, .{});
    defer bare.stop();
    const c = &bare.client;

    const raw = comptime strRepeat("x", 1000); // not JSON
    c.noteProblem(raw);
    try testing.expectEqual(@as(usize, 256), c.lastProblem().?.len);
    const typeless = comptime "{\"detail\":\"" ++ strRepeat("y", 600) ++ "\"}"; // JSON without `type`
    c.noteProblem(typeless);
    try testing.expectEqual(@as(usize, 256), c.lastProblem().?.len);
    try testing.expect(std.mem.startsWith(u8, c.lastProblem().?, "{\"detail\":\"yyy"));

    try testing.expectEqual(@as(?u64, 7), c.retryAfterHeader("\t7\t"));
    try testing.expectEqual(@as(?u64, 12), c.retryAfterHeader("\t 12"));
    try testing.expectEqual(@as(?u64, 3), c.retryAfterHeader(" 3\t "));
}

test "lastProblemInfo: a malformed subproblems member hides neither the type nor the retry (audit F1)" {
    var bare: Bare = undefined;
    try bare.start(120, .{});
    defer bare.stop();
    const c = &bare.client;
    for ([_][]const u8{
        \\{"type":"urn:ietf:params:acme:error:rateLimited","detail":"slow","subproblems":"oops"}
        ,
        \\{"type":"urn:ietf:params:acme:error:rateLimited","detail":"slow","subproblems":[{"type":"t","detail":null}]}
        ,
        \\{"type":"urn:ietf:params:acme:error:rateLimited","detail":"slow","subproblems":[{"identifier":"example.org"},7,null]}
        ,
        \\{"type":"urn:ietf:params:acme:error:rateLimited","detail":null}
        ,
    }) |body| {
        errdefer std.debug.print("body {s}\n", .{body});
        try testing.expectEqual(error.RateLimited, c.problemError(429, body, 60));
        const info = c.lastProblemInfo().?;
        try testing.expectEqual(ProblemType.rate_limited, info.kind);
    }
    // The malformed elements are counted: three came, one object was kept.
    try testing.expectEqual(error.RateLimited, c.problemError(429,
        \\{"type":"urn:ietf:params:acme:error:rateLimited","subproblems":[{"identifier":"example.org"},7,null]}
    , null));
    try testing.expectEqual(@as(usize, 1), c.lastProblemInfo().?.subproblems.len);
    try testing.expect(c.lastProblemInfo().?.truncated);
    // badNonce with a broken subproblems member is still badNonce (the retry).
    try testing.expect(isBadNonce(testing.allocator,
        \\{"type":"urn:ietf:params:acme:error:badNonce","subproblems":{}}
    ));
}

test "lastProblemInfo: a huge subproblems array allocates nothing per element (audit F2)" {
    var body: std.Io.Writer.Allocating = .init(testing.allocator);
    defer body.deinit();
    try body.writer.writeAll("{\"type\":\"urn:ietf:params:acme:error:compound\",\"subproblems\":[");
    for (0..100_000) |i| try body.writer.writeAll(if (i == 0) "{}" else ",{}");
    try body.writer.writeAll("]}");
    // A counting allocator: the parse may allocate its arena, not per element.
    var counting = std.testing.FailingAllocator.init(testing.allocator, .{});
    const parsed = try std.json.parseFromSlice(Problem, counting.allocator(), body.written(), .{ .ignore_unknown_fields = true });
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 100_000), parsed.value.subproblems.total);
    try testing.expectEqual(@as(usize, max_subproblems), parsed.value.subproblems.n);
    try testing.expect(counting.allocated_bytes < 64 * 1024);
}

test "lastProblemInfo: type, detail, status and subproblems, structured" {
    var bare: Bare = undefined;
    try bare.start(120, .{});
    defer bare.stop();
    const c = &bare.client;

    try testing.expectEqual(@as(?ProblemInfo, null), c.lastProblemInfo());
    // RFC 8555 §6.7.1's own example.
    const compound =
        \\{"type": "urn:ietf:params:acme:error:malformed",
        \\ "detail": "Some of the identifiers requested were rejected",
        \\ "subproblems": [
        \\   {"type": "urn:ietf:params:acme:error:malformed",
        \\    "detail": "Invalid underscore in DNS name \"_example.org\"",
        \\    "identifier": {"type": "dns", "value": "_example.org"}},
        \\   {"type": "urn:ietf:params:acme:error:rejectedIdentifier",
        \\    "detail": "This CA will not issue for \"example.net\"",
        \\    "identifier": {"type": "dns", "value": "example.net"}}
        \\ ]}
    ;
    try testing.expectEqual(error.AcmeProblem, c.problemError(400, compound, null));
    const info = c.lastProblemInfo().?;
    try testing.expectEqual(ProblemType.malformed, info.kind);
    try testing.expectEqualStrings("urn:ietf:params:acme:error:malformed", info.type);
    try testing.expectEqualStrings("Some of the identifiers requested were rejected", info.detail);
    try testing.expectEqual(@as(?u16, 400), info.status);
    try testing.expect(!info.truncated);
    try testing.expectEqual(@as(usize, 2), info.subproblems.len);
    try testing.expectEqual(ProblemType.rejected_identifier, info.subproblems[1].kind);
    try testing.expectEqualStrings("dns", info.subproblems[1].identifier_type);
    try testing.expectEqualStrings("example.net", info.subproblems[1].identifier_value);
    try testing.expectEqualStrings("Invalid underscore in DNS name \"_example.org\"", info.subproblems[0].detail);
    // The text form is unchanged.
    try testing.expectEqualStrings("urn:ietf:params:acme:error:malformed: Some of the identifiers requested were rejected", c.lastProblem().?);

    // Rate limited keeps its own error; the kind says so too.
    try testing.expectEqual(error.RateLimited, c.problemError(429, "{\"type\":\"urn:ietf:params:acme:error:rateLimited\",\"detail\":\"slow\"}", 60));
    try testing.expectEqual(ProblemType.rate_limited, c.lastProblemInfo().?.kind);
    try testing.expectEqual(@as(usize, 0), c.lastProblemInfo().?.subproblems.len);

    // Every RFC 8555 name maps, an unknown or foreign one is `other`.
    inline for (ProblemType.names) |e| try testing.expectEqual(e[1], ProblemType.fromUri("urn:ietf:params:acme:error:" ++ e[0]));
    try testing.expectEqual(ProblemType.other, ProblemType.fromUri("urn:ietf:params:acme:error:badcsr")); // case
    try testing.expectEqual(ProblemType.other, ProblemType.fromUri("about:blank"));
    try testing.expectEqual(ProblemType.other, ProblemType.fromUri("urn:ietf:params:acme:error:"));

    // An invalid order's error: no HTTP status.
    c.noteOrderProblem("{\"status\":\"invalid\",\"error\":{\"type\":\"urn:ietf:params:acme:error:caa\",\"detail\":\"CAA forbids\"}}");
    try testing.expectEqual(ProblemType.caa, c.lastProblemInfo().?.kind);
    try testing.expectEqual(@as(?u16, null), c.lastProblemInfo().?.status);

    // Not a problem document: the text keeps the raw prefix, no struct.
    c.noteProblem("<html>gateway</html>");
    try testing.expectEqual(@as(?ProblemInfo, null), c.lastProblemInfo());
    try testing.expect(c.lastProblem() != null);
    c.clearProblem();
    try testing.expectEqual(@as(?ProblemInfo, null), c.lastProblemInfo());

    // Over the bounds: cut and flagged, never passed off as whole.
    const many = comptime blk: {
        @setEvalBranchQuota(20_000);
        var t: []const u8 = "{\"type\":\"urn:ietf:params:acme:error:compound\",\"detail\":\"" ++ strRepeat("d", 400) ++ "\",\"subproblems\":[";
        for (0..max_subproblems + 2) |i| {
            t = t ++ (if (i == 0) "" else ",") ++ "{\"type\":\"urn:ietf:params:acme:error:dns\",\"identifier\":{\"type\":\"dns\",\"value\":\"" ++ strRepeat("a", 300) ++ "\"}}";
        }
        break :blk t ++ "]}";
    };
    try testing.expectEqual(error.AcmeProblem, c.problemError(400, many, null));
    const big = c.lastProblemInfo().?;
    try testing.expect(big.truncated);
    try testing.expectEqual(ProblemType.compound, big.kind);
    try testing.expectEqual(@as(usize, problem_detail_max), big.detail.len);
    try testing.expectEqual(@as(usize, max_subproblems), big.subproblems.len);
    try testing.expectEqual(@as(usize, identifier_value_max), big.subproblems[7].identifier_value.len);
    try testing.expectEqual(ProblemType.dns, big.subproblems[7].kind);
    // A later in-bounds problem clears the flag.
    try testing.expectEqual(error.AcmeProblem, c.problemError(403, "{\"type\":\"urn:ietf:params:acme:error:unauthorized\"}", null));
    try testing.expect(!c.lastProblemInfo().?.truncated);
    try testing.expectEqual(ProblemType.unauthorized, c.lastProblemInfo().?.kind);
    try testing.expectEqualStrings("", c.lastProblemInfo().?.detail);
}

/// `{"type":T,"detail":D,"subproblems":[{"type":..,"detail":SD,"identifier":{"type":IT,"value":IV}} x N]}`
fn problemJson(a: Allocator, detail_len: usize, n_subs: usize, sub_detail_len: usize, id_type_len: usize, id_value_len: usize, type_len: usize) ![]u8 {
    var out: std.Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    const w = &out.writer;
    const pad = try a.alloc(u8, @max(detail_len, sub_detail_len, id_type_len, id_value_len, type_len));
    defer a.free(pad);
    @memset(pad, 'x');
    const prefix = "urn:ietf:params:acme:error:";
    try w.print("{{\"type\":\"{s}{s}\",\"detail\":\"{s}\",\"subproblems\":[", .{ prefix, pad[0..type_len -| prefix.len], pad[0..detail_len] });
    for (0..n_subs) |i| {
        if (i != 0) try w.writeAll(",");
        try w.print("{{\"type\":\"urn:ietf:params:acme:error:dns\",\"detail\":\"{s}\",\"identifier\":{{\"type\":\"{s}\",\"value\":\"{s}\"}}}}", .{ pad[0..sub_detail_len], pad[0..id_type_len], pad[0..id_value_len] });
    }
    try w.writeAll("]}");
    return out.toOwnedSlice();
}

test "lastProblemInfo: every bound flags truncation on its own, and a field that exactly fits does not (delta audit 2026-11-05)" {
    var bare: Bare = undefined;
    try bare.start(121, .{});
    defer bare.stop();
    const c = &bare.client;
    const a = testing.allocator;
    // (detail, subs, sub detail, id type, id value, type) -- each row one field over its bound.
    const rows = [_][6]usize{
        .{ problem_detail_max, max_subproblems, subproblem_detail_max, 16, identifier_value_max, problem_type_max }, // all exactly fit
        .{ problem_detail_max + 1, 1, 1, 3, 1, 40 },
        .{ 1, max_subproblems + 1, 1, 3, 1, 40 },
        .{ 1, 1, subproblem_detail_max + 1, 3, 1, 40 },
        .{ 1, 1, 1, 17, 1, 40 },
        .{ 1, 1, 1, 3, identifier_value_max + 1, 40 },
        .{ 1, 1, 1, 3, 1, problem_type_max + 1 },
    };
    for (rows, 0..) |row, i| {
        const body = try problemJson(a, row[0], row[1], row[2], row[3], row[4], row[5]);
        defer a.free(body);
        try testing.expectEqual(error.AcmeProblem, c.problemError(400, body, null));
        const info = c.lastProblemInfo().?;
        try testing.expectEqual(i != 0, info.truncated);
        try testing.expectEqual(@min(row[1], max_subproblems), info.subproblems.len);
        try testing.expect(info.detail.len <= problem_detail_max);
        try testing.expect(info.type.len <= problem_type_max);
    }
}

test "lastProblemInfo: a subproblem without identifier, the authorization path, and a later note() clears it (delta audit 2026-11-05)" {
    var bare: Bare = undefined;
    try bare.start(122, .{});
    defer bare.stop();
    const c = &bare.client;
    try testing.expectEqual(error.AcmeProblem, c.problemError(400, "{\"type\":\"urn:ietf:params:acme:error:compound\",\"subproblems\":[{\"type\":\"urn:ietf:params:acme:error:dns\",\"detail\":\"no id\"}]}", null));
    const info = c.lastProblemInfo().?;
    try testing.expectEqual(@as(usize, 1), info.subproblems.len);
    try testing.expectEqualStrings("", info.subproblems[0].identifier_type);
    try testing.expectEqualStrings("", info.subproblems[0].identifier_value);
    try testing.expectEqualStrings("no id", info.subproblems[0].detail);
    try testing.expect(!info.truncated);

    // A problem on a failed challenge of an authorization: no HTTP status.
    c.noteAuthzProblem("{\"status\":\"invalid\",\"challenges\":[{\"type\":\"http-01\",\"error\":{\"type\":\"urn:ietf:params:acme:error:unauthorized\",\"detail\":\"404\"}}]}");
    const az = c.lastProblemInfo().?;
    try testing.expectEqual(ProblemType.unauthorized, az.kind);
    try testing.expectEqual(@as(?u16, null), az.status);
    try testing.expectEqualStrings("404", az.detail);
    try testing.expectEqual(@as(usize, 0), az.subproblems.len);

    // The reset every request starts with drops a set problem (the start of
    // a request that then succeeds must not leave the last refusal behind).
    c.clearProblem();
    try testing.expectEqual(@as(?ProblemInfo, null), c.lastProblemInfo());
    try testing.expect(c.lastProblem() == null or c.lastProblem().?.len == 0);
    try testing.expectEqual(error.AcmeProblem, c.problemError(403, "{\"type\":\"urn:ietf:params:acme:error:unauthorized\"}", null));
    try testing.expect(c.lastProblemInfo() != null);

    // A transport note replaces the problem: no structured problem left over.
    c.note("connection reset");
    try testing.expectEqual(@as(?ProblemInfo, null), c.lastProblemInfo());
    try testing.expectEqualStrings("connection reset", c.lastProblem().?);
}

test "ProblemType.fromUri: the table against an independent list, exact names only (delta audit 2026-11-05)" {
    const P = "urn:ietf:params:acme:error:";
    const expect = [_]struct { []const u8, ProblemType }{
        .{ "accountDoesNotExist", .account_does_not_exist },        .{ "alreadyReplaced", .already_replaced },
        .{ "alreadyRevoked", .already_revoked },                    .{ "badCSR", .bad_csr },
        .{ "badNonce", .bad_nonce },                                .{ "badPublicKey", .bad_public_key },
        .{ "badRevocationReason", .bad_revocation_reason },         .{ "badSignatureAlgorithm", .bad_signature_algorithm },
        .{ "caa", .caa },                                           .{ "compound", .compound },
        .{ "connection", .connection },                             .{ "dns", .dns },
        .{ "externalAccountRequired", .external_account_required }, .{ "incorrectResponse", .incorrect_response },
        .{ "invalidContact", .invalid_contact },                    .{ "malformed", .malformed },
        .{ "orderNotReady", .order_not_ready },                     .{ "rateLimited", .rate_limited },
        .{ "rejectedIdentifier", .rejected_identifier },            .{ "serverInternal", .server_internal },
        .{ "tls", .tls },                                           .{ "unauthorized", .unauthorized },
        .{ "unsupportedContact", .unsupported_contact },            .{ "unsupportedIdentifier", .unsupported_identifier },
        .{ "userActionRequired", .user_action_required },
    };
    inline for (expect) |e| {
        try testing.expectEqual(e[1], ProblemType.fromUri(P ++ e[0]));
        try testing.expectEqual(ProblemType.other, ProblemType.fromUri(P ++ e[0] ++ "X"));
        try testing.expectEqual(ProblemType.other, ProblemType.fromUri(P ++ e[0][0 .. e[0].len - 1]));
    }
    // Every tag but `other` is reachable: the table is complete.
    try testing.expectEqual(expect.len + 1, std.enums.values(ProblemType).len);
    try testing.expectEqual(ProblemType.other, ProblemType.fromUri(""));
    try testing.expectEqual(ProblemType.other, ProblemType.fromUri("urn:ietf:params:acme:erro"));
}

test "Responder.lookup: a key authorization exactly as long as the buffer fits" {
    // mutation 2026-10-23: #115
    var r = Responder.init(testing.allocator);
    defer r.deinit();
    try r.set("tok", "0123456789");
    var exact: [10]u8 = undefined;
    try testing.expectEqualStrings("0123456789", r.lookup("tok", &exact).?);
    var short: [9]u8 = undefined;
    try testing.expect(r.lookup("tok", &short) == null);
}

test "tlsAlpnValidation: the serial is positive and never starts with a zero octet" {
    // mutation 2026-10-23: #116 (grind a key authorization whose SHA-256 starts with 0x00 or 0x80)
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var ka_buf: [64]u8 = undefined;
    var n: u32 = 0;
    const ka = while (n < 100_000) : (n += 1) {
        const s = std.mem.print(&ka_buf, "tok.{d}", .{n}) catch unreachable;
        if ((jws.acmeIdentifierFromKeyAuthorization(s)[0] & 0x7f) == 0) break s;
    } else return error.TestUnexpectedResult;
    const req: ChallengeRequest = .{
        .type = .tls_alpn_01,
        .identifier = "example.org",
        .ip = false,
        .wildcard = false,
        .token = "tok",
        .key_authorization = ka,
    };
    var material = try tlsAlpnValidation(threaded.io(), testing.allocator, &req);
    defer material.deinit(testing.allocator);

    // TBSCertificate: version [0] { INTEGER 2 }, then serialNumber INTEGER (16 octets).
    const marker = "\xa0\x03\x02\x01\x02\x02\x10";
    const at = std.mem.find(u8, material.cert_der, marker) orelse return error.TestUnexpectedResult;
    const serial = material.cert_der[at + marker.len ..][0..16];
    const id = req.tlsAlpnIdentifier();
    try testing.expectEqual(@as(u8, 0x01), serial[0]); // (0x00 or 0x80) & 0x7f, with the low bit set
    try testing.expectEqualSlices(u8, id[1..16], serial[1..16]);
}

test "mutation 2026-11-06: a refusal from the CA is an AcmeProblem at every endpoint, never read as an answer" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 90);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var cert_key = labKey(jws.Es256, 91);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&cert_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();

    // An empty identifier list is refused before any request.
    try testing.expectError(error.InvalidDomain, c.obtain(&.{}));

    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();
    var authz = try c.fetchAuthorization(order.authorizations[0]);
    defer authz.deinit();
    const ch = authz.challenge(.dns_01).?;

    lab.mock.refuse_suffix = "/revoke";
    try testing.expectError(error.AcmeProblem, c.revoke("x", null));
    try testing.expectError(error.AcmeProblem, c.revokeWithCertKey("x", &cert_key, null));
    lab.mock.refuse_suffix = "/order/1";
    try testing.expectError(error.AcmeProblem, c.fetchOrder(order.url));
    try testing.expectError(error.AcmeProblem, c.waitOrder(&order, .ready));
    lab.mock.refuse_suffix = "/finalize/1";
    try testing.expectError(error.AcmeProblem, c.finalize(&order, "csr"));
    lab.mock.refuse_suffix = "/authz/1";
    try testing.expectError(error.AcmeProblem, c.fetchAuthorization(authz.url));
    try testing.expectError(error.AcmeProblem, c.waitAuthorization(authz.url));
    try testing.expectError(error.AcmeProblem, c.deactivateAuthorization(authz.url));
    lab.mock.refuse_suffix = "/chall/1";
    try testing.expectError(error.AcmeProblem, c.acceptChallenge(ch.url));
}

// ── mutation run, wave 2 (2026-11-06): the survivors that need the mock CA ──

fn bgWaitAuthz(c: *Client, url: []const u8, bg: *Bg) void {
    c.waitAuthorization(url) catch |e| {
        bg.err = e;
    };
    bg.done.store(true, .release);
}

test "wave 2: waitAuthorization makes max_polls requests, not one more" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 130);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    c.options.max_polls = 3;
    try c.register();
    var b: [384]u8 = undefined;
    const pending = [_][]const u8{gapAuthzJson(&b, "pending", "dns", MockCa.domain, gap_http01)};
    lab.mock.authz_script = &pending;
    try testing.expectError(error.PollTimeout, c.waitAuthorization(lab.mock.authz_url));
    try testing.expectEqual(@as(u32, 3), lab.mock.authz_polls);
}

test "wave 2: the Retry-After of a pending authorization paces the next poll" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    const io = lab.threaded.io();
    var account_key = labKey(jws.Es256, 131);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{}); // poll_interval_ms is 10 here
    defer c.deinit();
    try c.register();
    var b: [384]u8 = undefined;
    const pending = [_][]const u8{gapAuthzJson(&b, "pending", "dns", MockCa.domain, gap_http01)};
    lab.mock.authz_script = &pending;
    lab.mock.authz_retry_after = "20"; // capped to 15 s by the client
    var bg: Bg = .{};
    var fut = try io.concurrent(bgWaitAuthz, .{ &c, lab.mock.authz_url, &bg });
    var spins: u32 = 0;
    while (spins < 250) : (spins += 1) {
        lockSpin(&lab.mock.lock);
        const polled = lab.mock.authz_polls >= 1;
        lab.mock.lock.unlock();
        if (polled) break;
        napMs(io, 20);
    }
    napMs(io, 300);
    lockSpin(&lab.mock.lock);
    const polls = lab.mock.authz_polls;
    lab.mock.lock.unlock();
    fut.cancel(io);
    // Paced by the header it waits; at the 10 ms default it would have asked ~30 times.
    try testing.expectEqual(@as(u32, 1), polls);
}

test "wave 2: solveAuthorization refuses an authorization that is neither pending nor valid, before any solver" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 132, &account_key);
    defer c.deinit();
    try c.register();
    var b: [384]u8 = undefined;
    // A dns-01 challenge is on offer, so only the status stops it.
    const invalid = [_][]const u8{gapAuthzJson(&b, "invalid", "dns", MockCa.domain, gap_dns01)};
    lab.mock.authz_script = &invalid;
    try testing.expectError(error.AuthorizationFailed, c.solveAuthorization(lab.mock.authz_url));
    try testing.expectEqual(@as(u32, 0), zone.presents);
}

test "wave 2: a DNS provider that refuses the TXT record is DnsPublishFailed" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 133, &account_key);
    defer c.deinit();
    try c.register();
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();
    zone.refuse = true;
    try testing.expectError(error.DnsPublishFailed, c.solveAuthorization(order.authorizations[0]));
    try testing.expectEqual(@as(u32, 1), zone.presents);
}

test "wave 2: a resumed order holds 100 authorizations, not 101 (literal limit)" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 134);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    for ([_]usize{ 101, 100 }) |n| {
        var w: std.Io.Writer.Allocating = .init(testing.allocator);
        defer w.deinit();
        try w.writer.print("{{\"status\":\"pending\",\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}],\"authorizations\":[", .{MockCa.domain});
        for (0..n) |i| try w.writer.print("{s}\"https://ca/authz/{d}\"", .{ if (i == 0) "" else ",", i });
        try w.writer.print("],\"finalize\":\"{s}\"}}", .{lab.mock.finalize_url});
        const script = [_][]const u8{w.written()};
        lab.mock.order_script = &script;
        lab.mock.order_polls = 0;
        if (n == 101) {
            try testing.expectError(error.MalformedResponse, c.fetchOrder(lab.mock.order_url));
        } else {
            var order = try c.fetchOrder(lab.mock.order_url);
            defer order.deinit();
            try testing.expectEqual(@as(usize, 100), order.authorizations.len);
        }
    }
}

test "wave 2: an empty certificate download is malformed; a non-200 download is the CA's problem" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 135, &account_key);
    defer c.deinit();
    lab.mock.chain_copies = 0;
    try testing.expectError(error.MalformedResponse, c.obtain(&.{MockCa.domain}));
    lab.mock.chain_copies = 1;
    lab.mock.cert_status = 500; // with a chain that would parse
    try testing.expectError(error.AcmeProblem, c.obtain(&.{MockCa.domain}));
}

test "wave 2: only a header named Link, with a parameter named rel, offers an alternate chain" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 136, &account_key);
    defer c.deinit();
    const default_chain = x509.test_cert_pem ++ x509.test_root_cert_pem;
    var buf: [160]u8 = undefined;
    const target = try std.mem.print(&buf, "{s}/alt", .{lab.mock.cert_url});

    // Right parameter, wrong header name.
    var v1: [200]u8 = undefined;
    lab.mock.cert_header_name = "X-Link";
    lab.mock.cert_header_value = try std.mem.print(&v1, "<{s}>;rel=\"alternate\"", .{target});
    var a = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-fixture" });
    defer a.deinit(testing.allocator);
    try testing.expectEqualStrings(default_chain, a.chain_pem);
    try testing.expectEqual(@as(u32, 0), lab.mock.alt_fetches);

    // Right header, a parameter that is not `rel` but carries the word.
    var v2: [200]u8 = undefined;
    lab.mock.cert_header_name = "Link";
    lab.mock.cert_header_value = try std.mem.print(&v2, "<{s}>;title=\"alternate\"", .{target});
    var b = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-fixture" });
    defer b.deinit(testing.allocator);
    try testing.expectEqualStrings(default_chain, b.chain_pem);
    try testing.expectEqual(@as(u32, 0), lab.mock.alt_fetches);

    // And the real thing is followed (the control for both).
    var v3: [200]u8 = undefined;
    lab.mock.cert_header_value = try std.mem.print(&v3, "<{s}>;rel=\"alternate\"", .{target});
    var d = try c.obtainWith(&.{MockCa.domain}, .{ .preferred_chain = "acme-test-fixture" });
    defer d.deinit(testing.allocator);
    try testing.expectEqual(@as(u32, 1), lab.mock.alt_fetches);
}

test "wave 2: duplicate CSR extensions are InvalidCsr; an empty order is InvalidDomain at orderReady" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 137, &account_key);
    defer c.deinit();
    try testing.expectError(error.InvalidDomain, c.orderReady(&.{}, .{}));
    try testing.expectError(error.InvalidCsr, c.obtainWith(&.{MockCa.domain}, .{ .csr_extensions = &.{ x509.must_staple, x509.must_staple } }));
}

test "wave 2: an error member without a type is not a problem document; the raw body is kept" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 138);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    c.options.max_polls = 3;
    try c.register();
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();

    var b_order: [512]u8 = undefined;
    const order_body = gapOrderJson(&b_order, &lab, "invalid", false, ",\"error\":{\"detail\":\"no type here\"}");
    const order_script = [_][]const u8{order_body};
    lab.mock.order_script = &order_script;
    try testing.expectError(error.OrderFailed, c.waitOrder(&order, .ready));
    try testing.expectEqualStrings(order_body, c.lastProblem().?);

    var b_authz: [512]u8 = undefined;
    const authz_body = gapAuthzJson(&b_authz, "invalid", "dns", MockCa.domain, "{\"type\":\"http-01\",\"url\":\"http://127.0.0.1:1/c\",\"token\":\"t\",\"status\":\"invalid\",\"error\":{\"detail\":\"no type either\"}}");
    const authz_script = [_][]const u8{authz_body};
    lab.mock.authz_script = &authz_script;
    try testing.expectError(error.AuthorizationFailed, c.waitAuthorization(lab.mock.authz_url));
    try testing.expectEqualStrings(authz_body, c.lastProblem().?);
}

test "wave 2: a refreshed order may hold as many authorizations as it was created with identifiers" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var account_key = labKey(jws.Es256, 139);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try c.register();
    // Created with one identifier and no authorization yet (the cap is max(0, 1), not min).
    var b_new: [512]u8 = undefined;
    lab.mock.new_order_body = gapOrderJson(&b_new, &lab, "pending", true, "");
    var order = try c.newOrder(&.{MockCa.domain}, .{});
    defer order.deinit();
    try testing.expectEqual(@as(usize, 0), order.authorizations.len);
    var b_ready: [512]u8 = undefined;
    const script = [_][]const u8{gapOrderJson(&b_ready, &lab, "ready", false, "")};
    lab.mock.order_script = &script;
    try c.waitOrder(&order, .ready);
    try testing.expectEqual(@as(usize, 1), order.authorizations.len);
}

test "wave 2: 503 without Retry-After: two resends cost 1 s and 2 s, not 2 s and 4 s" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    const io = lab.threaded.io();
    var account_key = labKey(jws.Es256, 140);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = lab.client(&account_key, .{ .max_unavailable_retries = 2 });
    defer c.deinit();
    try c.register();
    lab.mock.unavailable_retry_after = null;
    lab.mock.unavailable_left = 2;
    var bg: Bg = .{};
    var fut = try io.concurrent(bgNewOrder, .{ &c, &bg });
    // 1 s + 2 s = 3 s of waiting; a shift one too far needs 6 s.
    var spins: u32 = 0;
    while (spins < 240 and !bg.done.load(.acquire)) : (spins += 1) napMs(io, 20);
    const returned = bg.done.load(.acquire);
    fut.cancel(io);
    try testing.expect(returned);
    try testing.expectEqual(@as(?Error, null), bg.err);
}

fn wave2Contains(hay: []const u8, secret: []const u8) bool {
    var i: usize = 0;
    while (i + 16 <= secret.len) : (i += 8) {
        if (std.mem.find(u8, hay, secret[i..][0..16]) != null) return true;
    }
    return false;
}

test "wave 2: a rollover to a smaller key leaves no byte of the old key in the client" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var old_key = labKey(jws.Es384, 41);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&old_key));
    var new_key = labKey(jws.Es256, 42);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&new_key));
    var c = lab.client(&old_key, .{});
    defer c.deinit();
    const old_d = old_key.secret_key.toBytes();
    // Control: the client holds it now.
    try testing.expect(wave2Contains(std.mem.asBytes(&c.account_key), &old_d));
    try c.rolloverKey(&new_key);
    try testing.expectEqual(jws.Alg.es256, c.account_key.alg());
    try testing.expect(!wave2Contains(std.mem.asBytes(&c.account_key), &old_d));
}

test "wave 2: obtain with an RSA certificate key wipes that key's pair before it frees it" {
    if (@import("builtin").mode == .debug or @import("builtin").mode == .safe) return error.SkipZigTest;
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    const account_key = try testing.allocator.create(rsa.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(account_key));
        testing.allocator.destroy(account_key);
    }
    try x509.rsaPrivateKeyFromPem(account_key, x509.test_rsa_pkcs1_pem);
    var spy: @import("wipe_test.zig").Spy = .{ .child = testing.allocator, .watch_len = @sizeOf(rsa.KeyPair) };
    var c = Client.init(lab.threaded.io(), spy.allocator(), &lab.transport, account_key, .{
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .cert_key_alg = .rs256,
        .directory_url = lab.mock.dir_url,
        .poll_interval_ms = 10,
        .max_polls = 50,
    });
    defer c.deinit();
    var cert = try c.obtain(&.{MockCa.domain});
    defer cert.deinit(spy.allocator());
    try testing.expectEqual(@as(usize, 1), spy.zero_frees);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

var w2_seed: [32]u8 = undefined;
var w2_vtable: std.Io.VTable = undefined;

fn w2RandomSecure(_: ?*anyopaque, buffer: []u8) std.Io.RandomSecureError!void {
    @memcpy(buffer, w2_seed[0..buffer.len]);
}

/// The real `Io` (the client needs it for sleeping), except that secure random is a known seed.
fn w2Io(real: std.Io) std.Io {
    w2_vtable = real.vtable.*;
    w2_vtable.randomSecure = w2RandomSecure;
    return .{ .userdata = real.userdata, .vtable = &w2_vtable };
}

fn w2Obtain(c: *Client, names: []const []const u8) Error!void {
    var cert = try c.obtain(names);
    cert.deinit(testing.allocator);
}

test "wave 2 STACKPROBE: obtain leaves neither the certificate key's seed nor its scalar on the dead stack" {
    const sp = testkit.stackprobe;
    try sp.skipUnlessOptimized();
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(150)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    std.crypto.hash.sha2.Sha256.hash("acme wave 2 cert key", &w2_seed, .{});
    var cert_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&cert_key, &w2_seed);
    const d_be = cert_key.secret_key.toBytes();
    var d_le = d_be;
    std.mem.reverse(u8, &d_le);

    var c = Client.init(w2Io(lab.threaded.io()), testing.allocator, &lab.transport, &account_key, .{
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .directory_url = lab.mock.dir_url,
        .poll_interval_ms = 10,
        .max_polls = 50,
    });
    defer c.deinit();
    const P = sp.Probe(.{ .window = 256 * 1024 });
    const names: []const []const u8 = &.{MockCa.domain};
    _ = try P.run("Client.obtain", w2Obtain, .{ &c, names }, &.{ &w2_seed, &d_be, &d_le }, .{ .burn = false, .residue = false });
}

fn bgProfiles(c: *Client, bg: *Bg) void {
    if (c.profiles()) |_| {} else |e| bg.err = e;
    bg.done.store(true, .release);
}

test "wave 2: a call cancelled while the CA stalls mid-body is Canceled, not HttpFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err|
        return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var peer: OneShotPeer = .{
        .io = io,
        .listener = &listener,
        .response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{",
        .hold = true,
    };
    const th = try std.Thread.spawn(.{}, OneShotPeer.run, .{&peer});
    defer th.join();
    defer peer.release(port);

    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var url_buf: [64]u8 = undefined;
    var c = try oneShotClient(io, &transport, port, &account_key, &url_buf, .{ .body_timeout_ms = 0 });
    defer c.deinit();
    var bg: Bg = .{};
    var fut = try io.concurrent(bgProfiles, .{ &c, &bg });
    napMs(io, 300);
    fut.cancel(io);
    try testing.expect(bg.done.load(.acquire));
    try testing.expectEqual(@as(?Error, error.Canceled), bg.err);
}

test "mutation 2026-11-12: the built-in DNS-01 solver refuses an identifier whose record name is too long, publishes and removes nothing" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var transport = http.Client.init(io, testing.allocator, .{});
    defer transport.deinit();
    var account_key: jws.KeyPair = undefined;
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(14)));
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var zone: TestZone = .{};
    var c = Client.init(io, testing.allocator, &transport, &account_key, .{
        .directory_url = "http://127.0.0.1:1/dir",
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
    });
    defer c.deinit();
    const solver = c.solverFor(.dns_01).?;

    const too_long: ChallengeRequest = .{ .type = .dns_01, .identifier = strRepeat("x", 254), .ip = false, .wildcard = false, .token = "tok", .key_authorization = "tok.thumb" };
    try testing.expectError(error.SolverFailed, solver.present(solver.ctx, &too_long));
    solver.cleanup(solver.ctx, &too_long);
    try testing.expectEqual(@as(u32, 0), zone.presents);
    try testing.expectEqual(@as(u32, 0), zone.cleanups);

    // Control: the longest name is published and removed under its own name.
    const longest: ChallengeRequest = .{ .type = .dns_01, .identifier = strRepeat("x", 253), .ip = false, .wildcard = false, .token = "tok", .key_authorization = "tok.thumb" };
    try solver.present(solver.ctx, &longest);
    try testing.expect(zone.live);
    solver.cleanup(solver.ctx, &longest);
    try testing.expect(!zone.live and !zone.bad_cleanup);
    try testing.expectEqual(@as(u32, 1), zone.presents);
    try testing.expectEqual(@as(u32, 1), zone.cleanups);
}

// ── the Manager's full path against a CA that signs the CSR's key ───────────

test "Manager over AcmeIssuer against the signing mock CA: issues for the minted key, serves it, renews with a fresh key" {
    const Manager_ = @import("Manager.zig");
    const storage_mod = @import("storage.zig");
    const gpa = testing.allocator;
    const day_s: i64 = std.time.s_per_day;
    const nb: i64 = 1767225600; // 2026-01-01T00:00:00Z

    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 81, &account_key);
    defer c.deinit();

    var ca = try signing_ca.SigningCa.init(gpa, 5, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    lab.mock.signer = &ca;
    lab.mock.leaf_not_before = nb;
    lab.mock.leaf_not_after = nb + 90 * day_s;

    const Hooks = struct {
        t: i64,
        issued: u32 = 0,
        failed: u32 = 0,
        fn clock(h: *@This()) Manager_.Clock {
            return .{ .ctx = h, .now = now };
        }
        fn now(ctx: ?*anyopaque) i64 {
            const h: *@This() = @ptrCast(@alignCast(ctx.?));
            return h.t;
        }
        fn hook(h: *@This()) Manager_.EventHook {
            return .{ .ctx = h, .call = call };
        }
        fn call(ctx: ?*anyopaque, ev: *const Manager_.Event) void {
            const h: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (ev.*) {
                .installed => |i| if (i.source == .issued) {
                    h.issued += 1;
                },
                .failed, .storage_failed => h.failed += 1,
                .ocsp => {},
            }
        }
    };
    var hooks: Hooks = .{ .t = nb + 3600 };
    var mem = storage_mod.MemStorage.init(gpa);
    defer mem.deinit();
    var m = try Manager_.init(lab.threaded.io(), gpa, .{
        .storage = mem.storage(),
        .trust_anchors = &.{ca.ca_der},
        .clock = hooks.clock(),
        .on_event = hooks.hook(),
        .random_seed = 3,
        .use_ari = false,
    });
    defer m.deinit();
    var issuer: Manager_.AcmeIssuer = .{ .client = &c, .name = "mock" };
    try m.addIssuer(issuer.issuer());
    try m.manage(&.{MockCa.domain});
    _ = m.maintain();

    try testing.expectEqual(@as(u32, 1), hooks.issued);
    try testing.expectEqual(@as(u32, 0), hooks.failed);
    try testing.expect(lab.mock.csr_ok and lab.mock.finalized);
    var first = (try m.certificate(gpa, MockCa.domain)).?;
    defer first.deinit(gpa);
    // The chain is the signing CA's (leaf + CA), not the canned one, and the Manager verified it against the CA anchor.
    try testing.expect(std.mem.endsWith(u8, first.chain_pem, ca.ca_pem));
    try testing.expect(!std.mem.startsWith(u8, first.chain_pem, x509.test_cert_pem));
    try testing.expectEqual(nb + 90 * day_s, first.not_after);
    const leaf_der = try x509.pemDecode(gpa, "CERTIFICATE", first.chain_pem);
    defer gpa.free(leaf_der);
    const parsed = try (std.crypto.Certificate{ .buffer = leaf_der, .index = 0 }).parse();
    try testing.expectEqualStrings(MockCa.domain, parsed.commonName());

    // Past the renewal point: a second order, a fresh certificate key, the new leaf carries it.
    hooks.t = nb + 80 * day_s;
    _ = m.maintain();
    try testing.expectEqual(@as(u32, 2), hooks.issued);
    try testing.expectEqual(@as(u32, 0), hooks.failed);
    var second = (try m.certificate(gpa, MockCa.domain)).?;
    defer second.deinit(gpa);
    try testing.expect(!std.mem.eql(u8, first.chain_pem, second.chain_pem));
    try testing.expect(!std.mem.eql(u8, first.key_pem, second.key_pem));
    try lab.expectClean();
}

// ── ML-DSA certificate keys (RFC 9881) ──────────────────────────────────────

test "ML-DSA certificate key: obtain mints it, the CSR is ML-DSA-65, the key PEM loads back, the account key stays ECDSA" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(91)));
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    var c = lab.client(&account_key, .{
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .cert_key_alg = .ml_dsa_65,
    });
    defer c.deinit();

    var cert = try c.obtain(&.{MockCa.domain});
    defer cert.deinit(testing.allocator);
    try lab.expectClean();
    try testing.expect(lab.mock.csr_ok and lab.mock.finalized);
    try testing.expectEqual(@as(?x509.MlDsa, .ml_dsa_65), lab.mock.csr_ml_dsa);
    try testing.expectEqual(@as(?jws.Alg, null), lab.mock.csr_alg); // no ECDSA/RSA key in the CSR
    try testing.expectEqual(@as(?jws.Alg, .es256), lab.mock.account_alg); // the JWS is still ES256

    try testing.expect(std.mem.startsWith(u8, cert.key_pem, "-----BEGIN PRIVATE KEY-----"));
    var back: x509.MlDsaKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&back));
    try x509.mlDsaPrivateKeyFromPem(&back, cert.key_pem);
    try testing.expectEqual(x509.MlDsa.ml_dsa_65, back.set);
    // The seed is drawn from the entropy source, not left at the zero the pair is initialised with.
    try testing.expect(!std.mem.eql(u8, &back.seed, &@as([32]u8, @splat(0))));
}

test "ML-DSA certificate key: cert_rsa_bits is consulted for RS256 only" {
    // `cert_rsa_bits` only matters for RS256; an ML-DSA option is not refused for a wrong RSA size.
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(92)));
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    var c = lab.client(&account_key, .{
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .cert_key_alg = .ml_dsa_44,
        .cert_rsa_bits = 1,
    });
    defer c.deinit();
    var cert = try c.obtain(&.{MockCa.domain});
    defer cert.deinit(testing.allocator);
    try testing.expectEqual(@as(?x509.MlDsa, .ml_dsa_44), lab.mock.csr_ml_dsa);
    var rsa_bad = lab.client(&account_key, .{ .cert_key_alg = .rs256, .cert_rsa_bits = 1 });
    defer rsa_bad.deinit();
    try testing.expectError(error.UnsupportedKeySize, rsa_bad.obtain(&.{MockCa.domain}));
}

test "ML-DSA certificate key: Manager over AcmeIssuer against the signing mock CA issues, checks and serves an ML-DSA leaf" {
    // The realistic case: an ECDSA CA issuing a leaf whose own key is ML-DSA (x509's subject-side
    // fallback for a key std cannot name, 2026-12-04).
    const Manager_ = @import("Manager.zig");
    const storage_mod = @import("storage.zig");
    const gpa = testing.allocator;
    const day_s: i64 = std.time.s_per_day;
    const nb: i64 = 1767225600; // 2026-01-01T00:00:00Z

    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(93)));
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    var c = lab.client(&account_key, .{
        .challenge_type = .dns_01,
        .dns_publisher = zone.publisher(),
        .cert_key_alg = .ml_dsa_65,
    });
    defer c.deinit();

    var ca = try signing_ca.SigningCa.init(gpa, 5, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    lab.mock.signer = &ca;
    lab.mock.leaf_not_before = nb;
    lab.mock.leaf_not_after = nb + 90 * day_s;

    const Hooks = struct {
        t: i64,
        issued: u32 = 0,
        failed: u32 = 0,
        fn clock(h: *@This()) Manager_.Clock {
            return .{ .ctx = h, .now = now };
        }
        fn now(ctx: ?*anyopaque) i64 {
            const h: *@This() = @ptrCast(@alignCast(ctx.?));
            return h.t;
        }
        fn hook(h: *@This()) Manager_.EventHook {
            return .{ .ctx = h, .call = call };
        }
        fn call(ctx: ?*anyopaque, ev: *const Manager_.Event) void {
            const h: *@This() = @ptrCast(@alignCast(ctx.?));
            switch (ev.*) {
                .installed => |i| if (i.source == .issued) {
                    h.issued += 1;
                },
                .failed => |f| {
                    std.debug.print("manager event failed: {s}\n", .{f.problem});
                    h.failed += 1;
                },
                .storage_failed => h.failed += 1,
                .ocsp => {},
            }
        }
    };
    var hooks: Hooks = .{ .t = nb + 3600 };
    var mem = storage_mod.MemStorage.init(gpa);
    defer mem.deinit();
    var m = try Manager_.init(lab.threaded.io(), gpa, .{
        .storage = mem.storage(),
        .trust_anchors = &.{ca.ca_der},
        .clock = hooks.clock(),
        .on_event = hooks.hook(),
        .random_seed = 3,
        .use_ari = false,
    });
    defer m.deinit();
    var issuer: Manager_.AcmeIssuer = .{ .client = &c, .name = "mock" };
    try m.addIssuer(issuer.issuer());
    try m.manage(&.{MockCa.domain});
    _ = m.maintain();

    try testing.expectEqual(@as(u32, 1), hooks.issued);
    try testing.expectEqual(@as(u32, 0), hooks.failed);
    try testing.expectEqual(@as(?x509.MlDsa, .ml_dsa_65), lab.mock.csr_ml_dsa);
    var first = (try m.certificate(gpa, MockCa.domain)).?;
    defer first.deinit(gpa);
    try testing.expect(std.mem.startsWith(u8, first.key_pem, "-----BEGIN PRIVATE KEY-----"));
    try testing.expectEqual(nb + 90 * day_s, first.not_after);

    // The leaf carries id-ml-dsa-65 and the key of the PEM; `checkPair` agrees, and refuses another key.
    const leaf_der = try x509.pemDecode(gpa, "CERTIFICATE", first.chain_pem);
    defer gpa.free(leaf_der);
    const spki = try @import("x509").spkiOf(leaf_der);
    // The key the finalize CSR carried is the key the PEM holds.
    var csr_seen = try x509.parseCsrAnyKey(gpa, lab.mock.csr_der.?);
    defer csr_seen.deinit();
    try testing.expect(spki.algorithmIs(x509.mlDsaOid(.ml_dsa_65)));
    var key: x509.MlDsaKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
    try x509.mlDsaPrivateKeyFromPem(&key, first.key_pem);
    var pk_buf: [x509.MlDsaKeyPair.max_public_len]u8 = undefined;
    try testing.expectEqualSlices(u8, key.publicKey(&pk_buf), spki.key_bits);
    try testing.expectEqualSlices(u8, key.publicKey(&pk_buf), csr_seen.key.ml_dsa.bytes);
    const t = nb + 3600;
    const v = try Manager_.checkPair(gpa, &.{MockCa.domain}, first.chain_pem, first.key_pem, t, &.{ca.ca_der});
    try testing.expectEqual(nb + 90 * day_s, v.not_after);
    var other: x509.MlDsaKeyPair = .{ .set = .ml_dsa_65, .seed = @splat(0x77) };
    const other_pem = try x509.mlDsaPrivateKeyToPem(gpa, &other);
    defer gpa.free(other_pem);
    try testing.expectError(error.KeyMismatch, Manager_.checkPair(gpa, &.{MockCa.domain}, first.chain_pem, other_pem, t, &.{ca.ca_der}));
    var other44: x509.MlDsaKeyPair = .{ .set = .ml_dsa_44, .seed = key.seed };
    const other44_pem = try x509.mlDsaPrivateKeyToPem(gpa, &other44);
    defer gpa.free(other44_pem);
    try testing.expectError(error.KeyMismatch, Manager_.checkPair(gpa, &.{MockCa.domain}, first.chain_pem, other44_pem, t, &.{ca.ca_der}));
    var ec: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ec));
    try jws.generateAnyKeyPair(&ec, .es384, lab.threaded.io());
    const ec_pem = try x509.ecPrivateKeyToPem(gpa, &ec);
    defer gpa.free(ec_pem);
    try testing.expectError(error.KeyMismatch, Manager_.checkPair(gpa, &.{MockCa.domain}, first.chain_pem, ec_pem, t, &.{ca.ca_der}));

    try lab.expectClean();
}

test "ML-DSA certificate key: obtainWithCsr takes an ML-DSA CSR from another tool" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    var c = try w1Client(&lab, &zone, 94, &account_key);
    defer c.deinit();
    var own: x509.MlDsaKeyPair = .{ .set = .ml_dsa_44, .seed = @splat(0x31) };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&own));
    const csr = try x509.csrDer(testing.allocator, &own, &.{MockCa.domain});
    defer testing.allocator.free(csr);
    var issued = try c.obtainWithCsr(csr, .{});
    defer issued.deinit(testing.allocator);
    try testing.expect(lab.mock.csr_ok and lab.mock.finalized);
    try testing.expectEqual(@as(?x509.MlDsa, .ml_dsa_44), lab.mock.csr_ml_dsa);
    // A CSR whose signature is broken is refused before any order is placed.
    const bad = try testing.allocator.dupe(u8, csr);
    defer testing.allocator.free(bad);
    bad[bad.len - 1] ^= 1;
    try testing.expectError(error.InvalidCsr, c.obtainWithCsr(bad, .{}));
    try lab.expectClean();
}

// ── ML-DSA account keys (RFC 9964, 2026-12-25) ──────────────────────────────

test "ML-DSA account key: registration, order, issuance and download under one, the certificate key stays ECDSA" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key = labKey(jws.MlDsa65, 140);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    lab.mock.badnonce_left = 1; // the resend signs again
    var c = lab.client(&account_key, .{ .challenge_type = .dns_01, .dns_publisher = zone.publisher() });
    defer c.deinit();

    var cert = try c.obtain(&.{MockCa.domain});
    defer cert.deinit(testing.allocator);
    try lab.expectClean();
    try testing.expect(lab.mock.csr_ok and lab.mock.finalized);
    try testing.expectEqual(@as(?jws.Alg, .ml_dsa_65), lab.mock.account_alg);
    try testing.expectEqual(@as(?jws.Alg, .es384), lab.mock.csr_alg); // `cert_key_alg`'s default
}

test "ML-DSA account key: EAB, and rollover ES256 -> ML-DSA-65 -> ML-DSA-44 -> ES256" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    lab.mock.eab_kid = "kid-1";
    lab.mock.eab_key = "an hmac key the CA issued";
    const eab: ExternalAccountBinding = .{ .kid = "kid-1", .hmac_key = "an hmac key the CA issued" };

    var ec = labKey(jws.Es256, 141);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ec));
    var ml65 = labKey(jws.MlDsa65, 142);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ml65));
    var ml44: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ml44));
    try jws.generateAnyKeyPair(&ml44, .ml_dsa_44, lab.threaded.io());

    {
        // The binding's payload is the AKP JWK of the account key.
        var bound = lab.client(&ml65, .{ .eab = eab });
        defer bound.deinit();
        try bound.register();
        try testing.expect(lab.mock.eab_seen);
        try lab.expectClean();
    }

    var c = lab.client(&ec, .{ .eab = eab });
    defer c.deinit();
    try c.register();
    var n: u32 = 0;
    inline for (.{ &ml65, &ml44, &ec }) |next| {
        try c.rolloverKey(next);
        n += 1;
        try testing.expectEqual(n, lab.mock.rollovers);
        try testing.expect(lab.mock.account_key.?.eql(jws.publicOfPair(next)));
        try testing.expectEqual(jws.publicOfPair(next).alg(), c.account_key.alg());
        try c.updateContact(&.{"mailto:a@example.org"}); // the new key is in use
        try lab.expectClean();
    }

    // The same set, another key: refused on the signature, not on the kind.
    try c.rolloverKey(&ml65);
    var other = labKey(jws.MlDsa65, 143);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&other));
    var stale = lab.client(&other, .{});
    defer stale.deinit();
    stale.kid = try testing.allocator.dupe(u8, lab.mock.account_url);
    try testing.expectError(error.AcmeProblem, stale.updateContact(&.{}));
    try testing.expectEqualStrings("BadSignature", lab.mock.failNote());
    lab.mock.resetFails();
}

test "ML-DSA certificate key: revokeWithCertKey signs with it, as obtain's PEM loads it" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    const gpa = testing.allocator;
    var account_key = labKey(jws.Es256, 144);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));

    var ca = try signing_ca.SigningCa.init(gpa, 7, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    inline for (.{ x509.MlDsa.ml_dsa_44, x509.MlDsa.ml_dsa_65, x509.MlDsa.ml_dsa_87 }) |set| {
        const cert_key: x509.MlDsaKeyPair = .{ .set = set, .seed = @splat(145) };
        const csr = try x509.csrDer(gpa, &cert_key, &.{"example.org"});
        defer gpa.free(csr);
        const chain = try ca.issue(gpa, csr, 1767225600, 1769817600);
        defer gpa.free(chain);
        const cert_der = try firstCertDer(gpa, chain);
        defer gpa.free(cert_der);
        lab.mock.revoke_expect = cert_der;

        const pem = try x509.mlDsaPrivateKeyToPem(gpa, &cert_key);
        defer gpa.free(pem);
        var loaded: x509.MlDsaKeyPair = undefined;
        try x509.mlDsaPrivateKeyFromPem(&loaded, pem);
        var any: jws.AnyKeyPair = undefined;
        try x509.privateKeyFromPem(&any, gpa, pem);

        inline for (.{ &loaded, &any }) |key| {
            var anon = lab.client(&account_key, .{});
            defer anon.deinit();
            lab.mock.revoked_by = .none;
            try anon.revokeWithCertKey(cert_der, key, .key_compromise);
            try testing.expectEqual(.cert_key, lab.mock.revoked_by);
            try testing.expect(anon.accountUrl() == null);
            try lab.expectClean();
        }

        const stranger: x509.MlDsaKeyPair = .{ .set = set, .seed = @splat(146) };
        var anon = lab.client(&account_key, .{});
        defer anon.deinit();
        try anon.revokeWithCertKey(cert_der, &stranger, null);
        try testing.expectEqualStrings("signer key is not the certificate key", lab.mock.failNote());
        lab.mock.resetFails();
    }
}

fn firstCertDer(gpa: Allocator, pem: []const u8) ![]u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const from = (std.mem.find(u8, pem, begin) orelse return error.TestUnexpectedResult) + begin.len;
    const to = std.mem.findPos(u8, pem, from, "-----END") orelse return error.TestUnexpectedResult;
    const dec = std.base64.standard.decoderWithIgnore(" \r\n");
    const buf = try gpa.alloc(u8, to - from);
    defer gpa.free(buf);
    return gpa.dupe(u8, buf[0..try dec.decode(buf, pem[from..to])]);
}

test "badSignatureAlgorithm: the caller sees the CA's algorithms, the key stays, nothing is resent" {
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    var account_key = labKey(jws.MlDsa87, 147);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    lab.mock.accept_alg = .es256;
    lab.mock.bad_alg_body =
        \\{"type":"urn:ietf:params:acme:error:badSignatureAlgorithm","detail":"no","status":400,"algorithms":["ES256","EdDSA","RS256"]}
    ;
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    try testing.expectError(error.AcmeProblem, c.register());
    const info = c.lastProblemInfo().?;
    try testing.expectEqual(ProblemType.bad_signature_algorithm, info.kind);
    try testing.expectEqual(@as(usize, 3), info.algorithms.len);
    try testing.expectEqualStrings("ES256", info.algorithms[0]);
    try testing.expectEqualStrings("EdDSA", info.algorithms[1]);
    try testing.expectEqualStrings("RS256", info.algorithms[2]);
    try testing.expect(!info.truncated);
    try testing.expectEqual(@as(u32, 1), lab.mock.bad_algs);
    try testing.expectEqual(jws.Alg.ml_dsa_87, c.account_key.alg());
    try testing.expect(c.accountUrl() == null);

    // The caller's own choice then works.
    var ec = labKey(jws.Es256, 148);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ec));
    var c2 = lab.client(&ec, .{});
    defer c2.deinit();
    try c2.register();
    try lab.expectClean();
}

test "lastProblemInfo: algorithms are bounded, junk among them is counted and dropped, and a later answer clears them" {
    var bare: Bare = undefined;
    try bare.start(149, .{});
    defer bare.stop();
    const c = &bare.client;
    const Case = struct { body: []const u8, n: usize, truncated: bool };
    const head = "{\"type\":\"urn:ietf:params:acme:error:badSignatureAlgorithm\"";
    const name32 = comptime &@as([problem_algorithm_max]u8, @splat('A'));
    const Many = struct {
        fn list(comptime n: usize) []const u8 {
            comptime var out: []const u8 = "\"A\"";
            inline for (1..n) |_| out = out ++ ",\"A\"";
            return out;
        }
    };
    for ([_]Case{
        .{ .body = head ++ "}", .n = 0, .truncated = false },
        .{ .body = head ++ ",\"algorithms\":null}", .n = 0, .truncated = false },
        .{ .body = head ++ ",\"algorithms\":\"ES256\"}", .n = 0, .truncated = false },
        .{ .body = head ++ ",\"algorithms\":{\"a\":[1]}}", .n = 0, .truncated = false },
        .{ .body = head ++ ",\"algorithms\":[]}", .n = 0, .truncated = false },
        .{ .body = head ++ ",\"algorithms\":[1,\"ES256\",null,[\"x\"]]}", .n = 1, .truncated = true },
        .{ .body = head ++ ",\"algorithms\":[\"" ++ name32 ++ "\"]}", .n = 1, .truncated = false },
        .{ .body = head ++ ",\"algorithms\":[\"" ++ name32 ++ "A\"]}", .n = 1, .truncated = true },
        .{ .body = head ++ ",\"algorithms\":[" ++ comptime Many.list(max_problem_algorithms) ++ "]}", .n = max_problem_algorithms, .truncated = false },
        .{ .body = head ++ ",\"algorithms\":[" ++ comptime Many.list(max_problem_algorithms + 1) ++ "]}", .n = max_problem_algorithms, .truncated = true },
    }) |case| {
        errdefer std.debug.print("body {s}\n", .{case.body});
        try testing.expectEqual(error.AcmeProblem, c.problemError(400, case.body, null));
        const info = c.lastProblemInfo().?;
        try testing.expectEqual(ProblemType.bad_signature_algorithm, info.kind);
        try testing.expectEqual(case.n, info.algorithms.len);
        try testing.expectEqual(case.truncated, info.truncated);
        for (info.algorithms) |a| try testing.expect(a.len != 0 and a.len <= problem_algorithm_max);
    }
    try testing.expectEqual(error.AcmeProblem, c.problemError(400, "{\"type\":\"urn:ietf:params:acme:error:malformed\"}", null));
    try testing.expectEqual(@as(usize, 0), c.lastProblemInfo().?.algorithms.len);
}

test "ML-DSA account key: a request from a thread with a 256 KiB stack" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    var lab: Lab = undefined;
    try lab.start(true);
    defer lab.stop();
    // The deepest set: its burn alone is five times the thread's stack.
    var account_key = labKey(jws.MlDsa87, 150);
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    const Run = struct {
        c: *Client,
        err: ?anyerror = null,
        fn run(r: *@This()) void {
            r.c.updateContact(&.{"mailto:a@example.org"}) catch |err| {
                r.err = err;
            };
        }
    };
    var c = lab.client(&account_key, .{});
    defer c.deinit();
    var r: Run = .{ .c = &c };
    const t = try std.Thread.spawn(.{ .stack_size = 256 * 1024 }, Run.run, .{&r});
    t.join();
    if (r.err) |err| return err;
    try testing.expectEqual(@as(usize, 1), lab.mock.contact_count);
    try lab.expectClean();
}

test "ML-DSA certificate key: the CSR and the PEM readers from a 256 KiB stack, checkPair from 1 MiB" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const gpa = testing.allocator;
    var ca = try signing_ca.SigningCa.init(gpa, 7, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    const Run = struct {
        csr: []const u8,
        chain: []const u8,
        anchor: []const u8,
        both_pem: []const u8,
        err: ?anyerror = null,

        fn start(r: *@This(), part: *const fn (*@This()) void) void {
            part(r);
        }

        fn runKey(r: *@This()) void {
            r.keyWork() catch |err| {
                r.err = err;
            };
        }

        fn runCheck(r: *@This()) void {
            r.checkWork() catch |err| {
                r.err = err;
            };
        }

        fn keyWork(r: *@This()) !void {
            var key: x509.MlDsaKeyPair = undefined;
            defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
            try x509.mlDsaPrivateKeyFromPem(&key, r.both_pem);
            const csr = try x509.csrDer(testing.allocator, &key, &.{"example.org"});
            defer testing.allocator.free(csr);
            // Deterministic: the request the chain was issued for.
            try testing.expectEqualSlices(u8, r.csr, csr);
        }

        // Its chain verification needs about 400 KiB with any kind of key.
        fn checkWork(r: *@This()) !void {
            _ = try @import("Manager.zig").checkPair(testing.allocator, &.{"example.org"}, r.chain, r.both_pem, 1768000000, &.{r.anchor});
        }
    };
    const key_seed: [32]u8 = @splat(151);
    var expanded = x509.MlDsa.ml_dsa_87.Impl().newKeyFromSeed(&key_seed).sk.toBytes();
    defer std.crypto.secureZero(u8, &expanded);
    var buf: [keycodec.max_private_der_len * 2]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    // The test CA verifies the request, on this thread's stack.
    const csr = try x509.csrDer(gpa, &x509.MlDsaKeyPair{ .set = .ml_dsa_87, .seed = key_seed }, &.{"example.org"});
    defer gpa.free(csr);
    const chain = try ca.issue(gpa, csr, 1767225600, 1769817600);
    defer gpa.free(chain);
    var r: Run = .{ .csr = csr, .chain = chain, .anchor = ca.ca_der, .both_pem = try keycodec.writePrivateKeyPem(&buf, .{
        .algorithm = .ml_dsa_87,
        .encoding = .pkcs8,
        .secret = &key_seed,
        .expanded = &expanded,
        .pq_form = .both,
    }) };
    for ([_]struct { usize, *const fn (*Run) void }{ .{ 256, Run.runKey }, .{ 1024, Run.runCheck } }) |part| {
        const t = try std.Thread.spawn(.{ .stack_size = part[0] * 1024 }, Run.start, .{ &r, part[1] });
        t.join();
        if (r.err) |err| return err;
    }
}

test "no thread: RSA keygen, the ML-DSA CSR and an ML-DSA account signature report ThreadUnavailable" {
    const ownstack_ = @import("ownstack.zig");
    defer ownstack_.test_refuse_threads = false;
    const Case = struct { cert_alg: CertKeyAlg, ml_account: bool };
    for ([_]Case{
        .{ .cert_alg = .rs256, .ml_account = false },
        .{ .cert_alg = .ml_dsa_65, .ml_account = false },
        .{ .cert_alg = .es256, .ml_account = true },
    }) |case| {
        var lab: Lab = undefined;
        try lab.start(false);
        defer lab.stop();
        var zone: TestZone = .{};
        lab.mock.mode = .dns_01;
        lab.mock.zone = &zone;
        var es: jws.KeyPair = undefined;
        try jws.Es256.KeyPair.generateDeterministicInto(&es, &@as([32]u8, @splat(93)));
        defer std.crypto.secureZero(u8, std.mem.asBytes(&es));
        var ml = labKey(jws.MlDsa65, 141);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ml));
        const options: Options = .{
            .challenge_type = .dns_01,
            .dns_publisher = zone.publisher(),
            .cert_key_alg = case.cert_alg,
        };
        ownstack_.test_refuse_threads = true;
        defer ownstack_.test_refuse_threads = false;
        if (case.ml_account) {
            var c = lab.client(&ml, options);
            defer c.deinit();
            try testing.expectError(error.ThreadUnavailable, c.obtain(&.{MockCa.domain}));
        } else {
            var c = lab.client(&es, options);
            defer c.deinit();
            try testing.expectError(error.ThreadUnavailable, c.obtain(&.{MockCa.domain}));
        }
    }
}

test "downloadChain: a CERTIFICATE block that does not decode is refused and nothing leaks" {
    var lab: Lab = undefined;
    try lab.start(false);
    defer lab.stop();
    var zone: TestZone = .{};
    var account_key: jws.KeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&account_key));
    try jws.Es256.KeyPair.generateDeterministicInto(&account_key, &@as([32]u8, @splat(94)));
    lab.mock.mode = .dns_01;
    lab.mock.zone = &zone;
    lab.mock.chain_head = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    var c = lab.client(&account_key, .{ .challenge_type = .dns_01, .dns_publisher = zone.publisher() });
    defer c.deinit();
    try testing.expectError(error.MalformedResponse, c.obtain(&.{MockCa.domain}));
}
