// SPDX-License-Identifier: MIT

//! jwt — JWT/JWS validator for OAuth2/OIDC resource servers
//! (RFC 7515 compact JWS serialization + RFC 7519 JWT claims + RFC 7518
//! JWA signature algorithms).
//!
//! Scope so far: compact-token **parsing** into typed models (P1),
//! **registered-claims validation** (`exp`/`nbf`/`iat`/`iss`/`aud`, P1),
//! **JWS signature verification** (P2+P3) for HS256/384/512 (HMAC-SHA-2),
//! ES256/ES384 (ECDSA P-256/P-384), EdDSA (Ed25519), RS256/384/512
//! (RSASSA-PKCS1-v1_5, the OIDC default) and **ML-DSA-44/65/87** (RFC 9964,
//! the post-quantum FIPS-204 signatures, with `kty:"AKP"` JWKs) — plus the
//! one-call
//! `parseAndVerify` that chains all three — and **JWKS key sets** (P4,
//! RFC 7517): parse a `{"keys":[…]}` document into a typed `JwkSet`,
//! select the key by the token header's `kid`, and verify via
//! `verifyWithJwks` / `parseVerifyJwks` — plus the **networked layer** (P5):
//! OpenID Connect Discovery 1.0 (`discover` resolves
//! `<issuer>/.well-known/openid-configuration` to the issuer's `jwks_uri`,
//! `authorization_endpoint` and `token_endpoint`),
//! `fetchJwks`, and the cached `Provider` (TTL + key-rotation refresh with a
//! `min_refresh_interval_s` rate limit) whose `Provider.verify` is the
//! turnkey resource-server call. All I/O goes through the `Fetcher` seam
//! ("GET this URL, give me status + body"), so everything stays
//! offline-testable; `HttpFetcher` adapts our `http.Client` for real use.
//!
//! On top of the resource-server stack sits the **relying-party (RP) flow**
//! (P7): this module is now BOTH a token *validator* and an OAuth2/OIDC
//! *client*. PKCE (RFC 7636: `pkceGenerateS256`/`pkceGeneratePlain`/
//! `pkceChallengeS256`), CSRF `state` + OIDC `nonce` generation
//! (`generateState`/`generateNonce`), the authorization-request URL builder
//! (`buildAuthorizationUrl`), the authorization-code token-exchange request
//! builder (`buildTokenRequest` — returns method/url/headers/body, this
//! module does no I/O) + response parser (`parseTokenResponse`), and
//! ID-token RP-side acceptance (`acceptIdToken`/`acceptIdTokenJwks`/
//! `acceptIdTokenProvider`, OIDC Core §3.1.3.7) layered on the SAME
//! `verify`/`Provider` machinery P2-P5 already built — no duplicated crypto.
//!
//! `dpop` (RFC 9449) binds tokens to a key the client holds: proofs for the
//! client, their verifier for the token endpoint and the resource server, and
//! `dpop.Guard`, the sibling of `ResourceServer`. The Bearer path does not
//! change: a `Guard` or `ResourceServer` here does not look at `cnf`.
//!
//! Opt-in on top: `VerifiedCache` (`cache.zig`) remembers tokens that
//! verified until their `exp` — keyed by a MAC of the exact bytes and the
//! claim policy, bound to the `JwkSet.id` they verified under, time claims
//! re-checked on every hit — so a Bearer repeat costs a hash, not a
//! signature. It answers exactly what verifying again would (SPEC.md).
//!
//! ## SECURITY — `parse()` alone does NOT verify signatures
//!
//! `parse()` only *decodes* a token. A `ParsedToken` is **UNTRUSTED,
//! attacker-controlled input** until `verify(parsed, key)` (or the
//! all-in-one `parseAndVerify`) has run. Never make an authorization
//! decision from a `ParsedToken` alone; anyone can mint a syntactically
//! valid token with any claims. The parsed `signing_input` + `signature` +
//! `alg` exist precisely so the verify step layers on without re-parsing.
//!
//! `verify` implements the RFC 8725 hardening rules: `alg:"none"` is always
//! rejected (`UnsecuredToken`), and the token's `alg` must match the *type*
//! of the provided key (`AlgKeyMismatch`) so an attacker cannot downgrade an
//! asymmetric token to HMAC-with-the-public-key.
//!
//! On top of that sits the `router` layer (P6): `ResourceServer` is a
//! `router.Middleware` that reads `Authorization: Bearer <token>`, runs it
//! through `Provider.verify`, and either attaches the verified `Identity` to
//! the request (`identityOf(ctx)`) and continues, or short-circuits with the
//! RFC 6750 challenge — **401** `WWW-Authenticate: Bearer error="invalid_token"`
//! (or a bare `Bearer` when no credential was presented) and **403**
//! `error="insufficient_scope"` when a required scope is missing. For hosts
//! that don't use `router`, P6 also ships `Guard` — the same RFC 6750 (+
//! optional RFC 9068 `at+jwt` `typ`) enforcement as a framework-agnostic
//! `authenticate(req) AuthError!AuthContext` call, with `authStatus`/
//! `writeBearerChallenge` for the caller to render its own 401/403, and the
//! shared `scopeGranted`/`requireScope`/`requireAllScopes`/`requireAnyScope`
//! helpers.
//!
//! ## Usage
//!
//! ```zig
//! const jwt = @import("jwt");
//!
//! // One call: parse → verify signature → validate claims. Issuer and
//! // audience validation are MANDATORY: pin them with `.required`, or write
//! // `.any` to consciously opt out (never a silent skip — RFC 8725 §3.9).
//! var token = try jwt.parseAndVerify(gpa, bearer_token, .{ .hmac = secret }, .{
//!     .now_s = now_seconds, // caller-supplied clock, no hidden time source
//!     .issuer = .{ .required = "https://issuer.example" },
//!     .audience = .{ .required = "api://my-service" },
//! });
//! defer token.deinit();
//! const scope = token.claims.claimStr("scope") orelse "";
//!
//! // The networked turnkey path (P5): one Provider per issuer, JWKS
//! // fetched via OIDC discovery, cached, refreshed on key rotation.
//! var threaded = std.Io.Threaded.init(gpa, .{});
//! var client = http.Client.init(threaded.io(), gpa, .{});
//! var hf: jwt.HttpFetcher = .{ .client = &client };
//! var provider = jwt.try Provider.init(gpa, hf.fetcher(), .{
//!     .issuer = "https://issuer.example",
//! });
//! defer provider.deinit();
//! var t = try provider.verify(gpa, bearer_token, now_seconds, .{
//!     .audience = .{ .required = "api://my-service" },
//!     // issuer defaults to `.provider` — the discovered/configured issuer is
//!     // enforced automatically (a jwks_uri-only provider with no issuer must
//!     // pin `.issuer = .{ .required = … }` or opt out with `.issuer = .any`).
//! });
//! defer t.deinit();
//!
//! // The router layer (P6): guard routes with the same Provider. Register
//! // the middleware once, before routes; it verifies each request's bearer
//! // token and hands the handler an Identity via `jwt.identityOf(ctx)`.
//! var rs = try jwt.ResourceServer.init(gpa, .{
//!     .provider = &provider,
//!     .claim_opts = .{ .audience = .{ .required = "api://my-service" } },
//!     .required_scopes = &.{"read"},
//! });
//! defer rs.deinit();
//! try my_router.use(rs.middleware());
//!
//! // With a JWKS you already hold (fully offline):
//! var jwks = try jwt.parseJwks(gpa, jwks_json);
//! defer jwks.deinit();
//! var token2 = try jwt.parseVerifyJwks(gpa, bearer_token, jwks, .{
//!     .now_s = now_seconds,
//!     .issuer = .{ .required = "https://issuer.example" },
//!     .audience = .{ .required = "api://my-service" },
//! });
//! defer token2.deinit();
//!
//! // Or step by step (e.g. pick the key from the header's `kid` first):
//! var parsed = try jwt.parse(gpa, bearer_token);
//! defer parsed.deinit();
//! const jwk = jwks.selectKey(parsed.header) orelse return error.NoMatchingKey;
//! try jwt.verify(&parsed, jwk.key);
//! try jwt.validateClaims(parsed.claims, .{
//!     .now_s = now_seconds,
//!     .issuer = .{ .required = "https://issuer.example" },
//!     .audience = .{ .required = "api://my-service" },
//! });
//!
//! // P7: the relying-party (RP) flow — starting an OIDC login.
//! var csprng = std.Random.DefaultCsprng.init(seed); // caller's real CSPRNG
//! const random = csprng.random();
//! const pkce = jwt.pkceGenerateS256(random);
//! const state = jwt.generateState(random);
//! const nonce = jwt.generateNonce(random);
//! // (persist pkce.verifier(), state and nonce server-side, e.g. in a
//! // session, keyed however the app likes — they are checked back in below)
//! const auth_url = try jwt.buildAuthorizationUrl(gpa, metadata.authorization_endpoint.?, .{
//!     .client_id = "my-client-id",
//!     .redirect_uri = "https://my-app.example/callback",
//!     .scope = "openid profile email",
//!     .state = &state,
//!     .nonce = &nonce,
//!     .code_challenge = pkce.challenge(),
//!     .code_challenge_method = pkce.method,
//! });
//! defer gpa.free(auth_url);
//! // redirect the user-agent to `auth_url` …
//!
//! // … the callback returns `code` (after checking `state` matches):
//! var token_req = try jwt.buildTokenRequest(gpa, metadata.token_endpoint.?, .{
//!     .code = code_from_callback,
//!     .redirect_uri = "https://my-app.example/callback",
//!     .client_id = "my-client-id",
//!     .code_verifier = pkce.verifier(),
//! });
//! defer token_req.deinit(gpa);
//! // send `token_req` (method/url/content_type/body) with your HTTP client …
//! var token_resp = try jwt.parseTokenResponse(gpa, response_body_json);
//! defer token_resp.deinit();
//! var id_token = try jwt.acceptIdToken(gpa, token_resp.id_token.?, .{ .hmac = secret }, .{
//!     .now_s = now_seconds,
//!     .issuer = "https://issuer.example",
//!     .client_id = "my-client-id",
//!     .nonce = &nonce, // MUST match — replay/injection defense
//! });
//! defer id_token.deinit();
//! ```
//!
//! Design notes:
//! - std-only; one `gpa` in, everything a token owns lives in one internal
//!   arena freed by `ParsedToken.deinit()`. The returned token does not
//!   borrow the input string — the caller may free it right after `parse`.
//! - `parse` and `validateClaims` are deliberately separate: resource
//!   servers decide *when* to check time/issuer/audience (and with which
//!   `now_s`), e.g. after picking a tenant from the unvalidated `iss`.
//! - Time is caller-supplied (`Options.now_s`) — no hidden clock, mirroring
//!   the `resilience`/`probe` siblings' injected-clock rule.
//! - Malformed input returns typed errors; it never panics.

const std = @import("std");
const jsontext = @import("jsontext");
const clock_lib = @import("clock");
const testkit = @import("testkit");
const builtin = @import("builtin");
const http = @import("http");
const router = @import("router");
const b64ct = @import("b64ct");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "JWT/JWS + OIDC resource-server validator — parse/claims/verify (HS/ES/EdDSA/RSA and post-quantum ML-DSA per RFC 9964, alg-confusion-safe), JWKS-by-kid incl. kty:AKP, OIDC discovery, DPoP (RFC 9449) client and server, plus router Bearer and DPoP middleware",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any, // pure logic over the Fetcher seam; HttpFetcher uses `http`
    .role = .both, // P6 = a `router` middleware guarding routes (server); P7 = an OAuth2/OIDC client building auth/token requests and accepting ID Tokens (relying party).
    .concurrency = .reentrant, // except Provider — one mutable cache, external sync (inject ResourceServer.lock under a threaded server); VerifiedCache is internally synchronized
    .model_after = "RFC 7515 (JWS) + RFC 7519 (JWT) + RFC 7518 (JWA) verify incl. RS256 (RSASSA-PKCS1-v1_5, RFC 8017) + RFC 7517 (JWK/JWKS key sets), RFC 8725 hardening + OpenID Connect Discovery 1.0 / RFC 8414 (issuer metadata -> jwks_uri/authorization_endpoint/token_endpoint) with cached, rotation-aware Provider; RFC 6750 Bearer resource-server middleware; RFC 7636 PKCE + OIDC Core 1.0 §3.1 authorization code flow + §3.1.3.7 ID Token validation; OAuth2/OIDC resource server AND relying party; RFC 9449 DPoP + RFC 7638 thumbprints",
    .deps = .{ "jsontext", "http", "router", "p256", "p384", "p521", "rsa", "ct25519", "b64ct", "sha2", "keycodec", "clock" }, // keycodec: PEM/PKCS#8/SEC1/SPKI keys (`PrivateKey.fromPem`, `Key.fromPem`); sha2: HS256/384/512 compression; p384: ES384 (std's P-384 is 2.8-4.2x golang-jwt); p521: ES512 (std has no P-521); p256 supplies the fast ES256 curve (byte-exact to std.crypto.sign.ecdsa.EcdsaP256Sha256); rsa: RS*/PS* verify and sign; ct25519: the comb behind EdDSA signing
};

// ── public API ──────────────────────────────────────────────────────────────

/// Errors from `parse`. Every malformed-token shape maps to one of these —
/// parsing never panics on arbitrary bytes.
pub const ParseError = error{
    /// Not exactly three dot-separated segments, an empty header/payload
    /// segment, or longer than `max_token_len`.
    MalformedToken,
    /// A segment is not valid base64url-without-padding (RFC 7515 §2).
    InvalidBase64,
    /// Header or payload decoded fine but is not valid JSON.
    InvalidJson,
    /// Header or payload is valid JSON but not a JSON object.
    NotAnObject,
    /// Header lacks the REQUIRED `alg` member, or `alg` is not a string
    /// (RFC 7515 §4.1.1).
    MissingAlg,
    /// A known header parameter or registered claim has the wrong JSON type
    /// (e.g. string `exp`, numeric `iss`, non-string entry in an `aud` array).
    InvalidClaim,
    /// `crit` (RFC 7515 §4.1.11) is present but malformed: not an array, an
    /// empty array, a non-string or empty-string entry, a duplicate entry, a
    /// name that is not itself present in the JOSE header, or an
    /// RFC-registered header parameter name (all of which the RFC forbids in
    /// `crit`).
    InvalidCrit,
    /// `crit` is well-formed but lists an extension header parameter this
    /// implementation does not understand *and* process. RFC 7515 §4.1.11 is a
    /// MUST ("if any of the listed extension Header Parameters are not
    /// understood and supported by the recipient, then the JWS is invalid"),
    /// restated by RFC 8725 §3.3 — so the token is rejected, not ignored.
    UnsupportedCritHeader,
    OutOfMemory,
};

/// Errors from `validateClaims` (RFC 7519 §4.1 semantics).
pub const ValidateError = error{
    /// `exp` (+ leeway) is now or in the past (RFC 7519 §4.1.4: the current
    /// time must be before it).
    Expired,
    /// `nbf` (− leeway) is in the future.
    NotYetValid,
    /// `iat` (− leeway) is in the future (checked only when
    /// `Options.reject_future_iat` is set — lenient by default).
    IssuedInFuture,
    /// `Options.issuer` is `.required` and `iss` is absent or different.
    IssuerMismatch,
    /// `Options.audience` is `.required` and the value is not contained in
    /// `aud` (RFC 8725 §3.9 confused-deputy defence).
    AudienceMismatch,
    /// `exp` is absent and `Options.require_exp` is set.
    MissingExp,
};

/// JWS signature algorithm, from the header's `alg` (RFC 7518 §3.1 names).
/// Parsed for Part 2's verify dispatch; unrecognized names map to `.unknown`.
/// `alg: "none"` (unsecured JWT) parses as `.none` — the verify step rejects
/// it (RFC 8725 §2.1), parsing alone does not.
pub const Alg = enum {
    HS256,
    HS384,
    HS512,
    RS256,
    RS384,
    RS512,
    ES256,
    ES384,
    ES512,
    PS256,
    PS384,
    PS512,
    EdDSA,
    /// RFC 9964 §2: ML-DSA (FIPS 204) for JOSE. The `alg` strings carry
    /// hyphens, so the enum fields do too -- `std.meta.stringToEnum` matches
    /// on the field NAME, and an escaped identifier keeps `fromString` a
    /// one-liner instead of a hand-written table that could drift from the
    /// registry. Pure ML-DSA only: RFC 9964 does not specify HashML-DSA, and
    /// requires the FIPS-204 context string to be empty.
    @"ML-DSA-44",
    @"ML-DSA-65",
    @"ML-DSA-87",
    none,
    unknown,

    pub fn fromString(s: []const u8) Alg {
        return std.meta.stringToEnum(Alg, s) orelse .unknown;
    }
};

/// JOSE header (RFC 7515 §4) — the parameters a resource server needs.
/// Slices point into the owning `ParsedToken`'s arena.
pub const Header = struct {
    /// REQUIRED `alg`, verbatim (also available typed as `ParsedToken.alg`).
    alg: []const u8,
    typ: ?[]const u8 = null,
    /// Key ID — Part 4's JWKS lookup key.
    kid: ?[]const u8 = null,
    cty: ?[]const u8 = null,
    /// RFC 7515 §4.1.11 `crit` — the extension header parameter names the
    /// producer marked critical, exposed so a caller can inspect them.
    /// A `ParsedToken` only ever reaches a caller with this non-null when
    /// **every** listed name is in `understood_crit_headers`; `parse` rejects
    /// the token otherwise (`InvalidCrit` / `UnsupportedCritHeader`). Since
    /// this library implements no JWS extension, that set is empty today and
    /// any `crit` token fails closed.
    crit: ?[]const []const u8 = null,
    /// The whole header object; see `param`.
    raw: std.json.Value = .null,

    /// Any header parameter by name (`jwk`, `x5t#S256`, …), or null. As
    /// untrusted as the rest until `verify`, and afterwards a key found here
    /// still proves only that its holder signed.
    pub fn param(h: Header, name: []const u8) ?std.json.Value {
        return if (h.raw == .object) h.raw.object.get(name) else null;
    }
};

/// Header parameter names this implementation both **understands and
/// actually processes** when a producer lists them in `crit` (RFC 7515
/// §4.1.11). Deliberately empty: this library implements no JWS extension
/// (no RFC 7797 `b64`, no OIDC `at_hash`-style header extension), so there is
/// no name it may honour a `crit` marking for. Adding an extension means
/// adding its name here *and* processing it — never one without the other.
pub const understood_crit_headers: []const []const u8 = &.{};

/// Header parameter names registered by RFC 7515 §4.1 / RFC 7516 §4.1 /
/// RFC 7518, which "MUST NOT" appear in `crit` (RFC 7515 §4.1.11: the list
/// carries *extension* parameters only). Note `b64` (RFC 7797) is absent on
/// purpose — it is an extension whose spec *requires* a `crit` marking.
const registered_header_params = [_][]const u8{
    // RFC 7515 §4.1 (JWS) — incl. the ones this module reads.
    "alg", "jku", "jwk",  "kid", "x5u", "x5c", "x5t", "x5t#S256",
    "typ", "cty", "crit",
    // RFC 7516 §4.1 / RFC 7518 §4.6-4.8 (JWE / key management) — equally
    // registered, so equally forbidden in a `crit` list.
    "enc", "zip", "epk", "apu", "apv",
    "iv",  "tag", "p2s",  "p2c",
};

fn isRegisteredHeaderParam(name: []const u8) bool {
    for (registered_header_params) |r| {
        if (std.mem.eql(u8, r, name)) return true;
    }
    return false;
}

fn isUnderstoodCritHeader(name: []const u8) bool {
    for (understood_crit_headers) |u| {
        if (std.mem.eql(u8, u, name)) return true;
    }
    return false;
}

/// Longest `crit` list `parse` accepts (`error.InvalidCrit` beyond it). No
/// extension header is understood, so any non-empty list is rejected anyway;
/// the cap only bounds the duplicate scan's work.
const max_crit_entries: usize = 16;

/// RFC 7515 §4.1.11 `crit`: parse the list, enforce every syntactic rule the
/// RFC states, then fail closed on any name this implementation does not
/// understand. Called from `parse`, so **every** entry point (offline verify,
/// JWKS, `Provider`, `ResourceServer`, `Guard`, the RP's `acceptIdToken*`)
/// inherits the rejection — a critical extension can never be silently
/// ignored.
fn extractCrit(arena: std.mem.Allocator, obj: std.json.ObjectMap) ParseError!?[]const []const u8 {
    const v = obj.get("crit") orelse return null;
    // "the value MUST be an array of Header Parameter names" …
    if (v != .array) return error.InvalidCrit;
    const items = v.array.items;
    // … "MUST NOT be empty" (nor may producers emit an empty entry).
    if (items.len == 0) return error.InvalidCrit;
    // No crit name is understood, so a list longer than any legitimate one
    // is invalid; this also bounds the O(n²) duplicate scan below.
    if (items.len > max_crit_entries) return error.InvalidCrit;

    const out = try arena.alloc([]const u8, items.len);
    for (items, 0..) |item, i| {
        const name = switch (item) {
            .string => |s| s,
            else => return error.InvalidCrit,
        };
        if (name.len == 0) return error.InvalidCrit;
        // "MUST NOT include Header Parameter names defined by [RFC 7515] or
        // [RFC 7518]".
        if (isRegisteredHeaderParam(name)) return error.InvalidCrit;
        // "MUST NOT include … any Header Parameter … not present in the JOSE
        // Header".
        if (obj.get(name) == null) return error.InvalidCrit;
        // "MUST NOT include duplicate names" — a recipient may treat the JWS
        // as invalid, and this one does.
        for (out[0..i]) |seen| {
            if (std.mem.eql(u8, seen, name)) return error.InvalidCrit;
        }
        out[i] = name;
    }
    // The MUST-reject itself: understood *and* processed, or the JWS is
    // invalid.
    for (out) |name| {
        if (!isUnderstoodCritHeader(name)) return error.UnsupportedCritHeader;
    }
    return out;
}

/// The `aud` claim (RFC 7519 §4.1.3): absent, a single StringOrURI, or an
/// array of them.
pub const Audience = union(enum) {
    none,
    single: []const u8,
    many: []const []const u8,

    /// Case-sensitive membership test (RFC 7519 string comparison).
    pub fn contains(self: Audience, candidate: []const u8) bool {
        return switch (self) {
            .none => false,
            .single => |s| std.mem.eql(u8, s, candidate),
            .many => |list| for (list) |a| {
                if (std.mem.eql(u8, a, candidate)) break true;
            } else false,
        };
    }
};

/// Registered claims (RFC 7519 §4.1) plus access to every other claim via
/// `raw` / the `claim*` getters. NumericDates are seconds since the epoch
/// (i64; fractional JSON numbers are truncated). Slices point into the
/// owning `ParsedToken`'s arena.
pub const Claims = struct {
    iss: ?[]const u8 = null,
    sub: ?[]const u8 = null,
    aud: Audience = .none,
    exp: ?i64 = null,
    nbf: ?i64 = null,
    iat: ?i64 = null,
    jti: ?[]const u8 = null,
    /// The full decoded payload (always `.object`) — custom claims live here.
    raw: std.json.Value,

    /// Any claim by name, as a JSON value; null when absent.
    pub fn claim(self: Claims, name: []const u8) ?std.json.Value {
        // Total: a hand-built `Claims` whose `raw` is not an object has no claims.
        if (self.raw != .object) return null;
        return self.raw.object.get(name);
    }

    /// String claim by name; null when absent or not a JSON string.
    pub fn claimStr(self: Claims, name: []const u8) ?[]const u8 {
        const v = self.claim(name) orelse return null;
        return switch (v) {
            .string => |s| s,
            else => null,
        };
    }

    /// Integer claim by name; null when absent or not a JSON integer.
    pub fn claimInt(self: Claims, name: []const u8) ?i64 {
        const v = self.claim(name) orelse return null;
        return switch (v) {
            .integer => |i| i,
            else => null,
        };
    }

    /// Boolean claim by name; null when absent or not a JSON boolean.
    pub fn claimBool(self: Claims, name: []const u8) ?bool {
        const v = self.claim(name) orelse return null;
        return switch (v) {
            .bool => |b| b,
            else => null,
        };
    }
};

/// A decoded — **NOT verified** — token. Everything it references lives in
/// its internal arena; call `deinit()` when done. See the module-level
/// security note: treat as attacker-controlled until Part 2's `verify` runs.
pub const ParsedToken = struct {
    header: Header,
    claims: Claims,
    /// `ASCII(BASE64URL(header) || '.' || BASE64URL(payload))` — exactly the
    /// bytes the signature covers (RFC 7515 §5.1); input to Part 2's verify.
    signing_input: []const u8,
    /// Decoded signature bytes (may be empty for an unsecured JWT).
    signature: []const u8,
    /// `header.alg` parsed for dispatch; `.unknown` for unrecognized names.
    alg: Alg,

    arena: *std.heap.ArenaAllocator,

    pub fn deinit(self: *ParsedToken) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
        self.* = undefined;
    }
};

/// Longest compact token `parse` accepts (16 KiB); longer input is
/// `error.MalformedToken` before anything is allocated. Real tokens are
/// well under 4 KiB; auth0/jose and every API gateway cap the header at
/// roughly 8-16 KiB anyway (Go's golang-jwt has no cap), and without one a
/// single request makes `parse` allocate and decode work proportional to
/// an attacker-chosen size.
pub const max_token_len: usize = 16 * 1024;

/// Parse a compact-serialization JWS/JWT (RFC 7515 §3.1:
/// `BASE64URL(header) '.' BASE64URL(payload) '.' BASE64URL(signature)`).
///
/// Decodes and type-checks; does **not** verify the signature and does
/// **not** validate any claim (call `validateClaims` — and, from Part 2 on,
/// `verify` — separately). The result owns copies of everything it needs;
/// `token` may be freed immediately after this returns.
///
/// One header rule IS enforced here, because it is a property of this
/// implementation rather than of caller policy: RFC 7515 §4.1.11 `crit`
/// (see `extractCrit`). A token marking any extension header parameter
/// critical is rejected — never parsed-and-ignored — so no downstream path
/// can accept it.
pub fn parse(gpa: std.mem.Allocator, token: []const u8) ParseError!ParsedToken {
    if (token.len > max_token_len) return error.MalformedToken;
    // Split into exactly three segments (an unsecured JWT's third segment
    // is legitimately empty, so only header/payload must be non-empty).
    const dot1 = std.mem.findScalar(u8, token, '.') orelse return error.MalformedToken;
    const dot2 = std.mem.findScalarPos(u8, token, dot1 + 1, '.') orelse return error.MalformedToken;
    if (std.mem.findScalarPos(u8, token, dot2 + 1, '.') != null) return error.MalformedToken;
    const header_b64 = token[0..dot1];
    const payload_b64 = token[dot1 + 1 .. dot2];
    const signature_b64 = token[dot2 + 1 ..];
    if (header_b64.len == 0 or payload_b64.len == 0) return error.MalformedToken;

    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena_state);
    arena_state.* = .init(gpa);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();
    // One chunk for the whole parse (decoded segments, the signing input,
    // the JSON trees) instead of the arena's growing run of small ones; a
    // failure here only means the arena grows as it would have.
    if (arena.alloc(u8, 2 * token.len + 1024)) |_| {
        _ = arena_state.reset(.retain_capacity);
    } else |_| {}

    const header_json = try decodeSegment(arena, header_b64);
    const payload_json = try decodeSegment(arena, payload_b64);
    const signature = try decodeSegment(arena, signature_b64);
    const signing_input = try arena.dupe(u8, token[0..dot2]);

    // Header.
    const header_val = try parseJsonObject(arena, header_json);
    const header_obj = header_val.object;
    const alg_str = blk: {
        const v = header_obj.get("alg") orelse return error.MissingAlg;
        break :blk switch (v) {
            .string => |s| s,
            else => return error.MissingAlg,
        };
    };
    const header: Header = .{
        .alg = alg_str,
        .typ = try optionalString(header_obj, "typ"),
        .kid = try optionalString(header_obj, "kid"),
        .cty = try optionalString(header_obj, "cty"),
        .crit = try extractCrit(arena, header_obj),
        .raw = header_val,
    };

    // Payload / claims.
    const payload_val = try parseJsonObject(arena, payload_json);
    const payload_obj = payload_val.object;
    const claims: Claims = .{
        .iss = try optionalString(payload_obj, "iss"),
        .sub = try optionalString(payload_obj, "sub"),
        .aud = try extractAudience(arena, payload_obj),
        .exp = try optionalNumericDate(payload_obj, "exp"),
        .nbf = try optionalNumericDate(payload_obj, "nbf"),
        .iat = try optionalNumericDate(payload_obj, "iat"),
        .jti = try optionalString(payload_obj, "jti"),
        .raw = payload_val,
    };

    return .{
        .header = header,
        .claims = claims,
        .signing_input = signing_input,
        .signature = signature,
        .alg = Alg.fromString(alg_str),
        .arena = arena_state,
    };
}

/// Audience-validation policy (RFC 7519 §4.1.3 + RFC 8725 §3.9). There is
/// deliberately NO default and NO "skip" that a caller can reach by leaving a
/// field unset: audience validation is mandatory, and the ONLY way to run
/// without it is to write `.any` — a conscious, greppable opt-out. This is the
/// fix for the confused-deputy foot-gun where a same-IdP token minted for a
/// different service was silently accepted.
pub const AudiencePolicy = union(enum) {
    /// The token's `aud` MUST contain this value (else `AudienceMismatch`).
    required: []const u8,
    /// Explicitly skip audience validation. Choosing this accepts the
    /// RFC 8725 §3.9 confused-deputy risk (a token minted for any sibling
    /// service at the same issuer will pass) — only correct when the token's
    /// `aud` is enforced elsewhere or the deployment has a single audience.
    any,
};

/// Issuer-validation policy (RFC 7519 §4.1.1). Same shape and rationale as
/// `AudiencePolicy`: no default, no silent skip — issuer validation is
/// mandatory unless the caller consciously writes `.any`.
pub const IssuerPolicy = union(enum) {
    /// `iss` MUST be present and equal to this value (else `IssuerMismatch`).
    required: []const u8,
    /// Explicitly skip issuer validation (conscious opt-out).
    any,
};

/// Claims-validation options. `now_s` is REQUIRED and caller-supplied
/// (seconds since epoch) — this module has no hidden clock. `issuer` and
/// `audience` are REQUIRED too and have no default: the caller must either
/// pin a value (`.required = …`) or consciously opt out (`.any`). Neither can
/// be silently skipped.
pub const Options = struct {
    /// Current time, seconds since the Unix epoch.
    now_s: i64,
    /// Clock-skew allowance applied to `exp`/`nbf`/`iat` (RFC 7519 §4.1.4
    /// "usually no more than a few minutes").
    leeway_s: u32 = 60,
    /// Expected `iss` — `.required = "…"` enforces it, `.any` opts out. No
    /// default: the choice is mandatory (RFC 8725 §3.8/§3.9 hardening).
    issuer: IssuerPolicy,
    /// Expected `aud` — `.required = "…"` must be contained in the token's
    /// `aud`, `.any` opts out. No default: the choice is mandatory.
    audience: AudiencePolicy,
    /// Reject tokens without `exp` (a resource server should not accept
    /// tokens that never expire).
    require_exp: bool = true,
    /// Also reject `iat` in the future. Off by default — RFC 7519 makes
    /// `iat` informational, and some issuers' clocks run ahead.
    reject_future_iat: bool = false,
};

/// Validate registered claims per RFC 7519 §4.1. Pure and allocation-free;
/// separate from `parse` so the caller picks the clock and policy.
///
/// SECURITY: passing claims validation does NOT make a token trustworthy —
/// the signature must also be verified (Part 2). Check order: exp, nbf,
/// iat, iss, aud; the first failure is returned.
pub fn validateClaims(claims: Claims, opts: Options) ValidateError!void {
    // The time-based checks live in `cache.zig` so a `VerifiedCache` hit and
    // this function run the SAME code: they cannot drift apart.
    try cache_mod.checkTimes(.{ .exp = claims.exp, .nbf = claims.nbf, .iat = claims.iat }, opts);
    switch (opts.issuer) {
        .required => |want| {
            const iss = claims.iss orelse return error.IssuerMismatch;
            if (!std.mem.eql(u8, iss, want)) return error.IssuerMismatch;
        },
        .any => {},
    }
    switch (opts.audience) {
        .required => |want| {
            if (!claims.aud.contains(want)) return error.AudienceMismatch;
        },
        .any => {},
    }
}

// ── signature verification (RFC 7515 §5.2, RFC 7518, RFC 8037) ─────────────

/// The asm-accelerated P-256 module — supplies the ES256 key/signature types
/// and the fast vartime verify on the P2 HTTPS per-request hot path.
const p256_mod = @import("p256");
const p384_mod = @import("p384");
const p521_mod = @import("p521");
/// The in-repo RSA module: RS* and PS* verification (`VerifyKey`) and RS*/PS*
/// signing (`encode.zig`). Public so a caller can name its key types.
pub const rsa = @import("rsa");

/// std signature schemes re-exported so callers (and P4's JWKS) can name the
/// key types without spelling out the std.crypto paths. ES256 (the P2 HTTPS
/// per-request hot path) runs on the asm-accelerated `p256` module: the key
/// type is a byte-exact drop-in for `std.crypto.sign.ecdsa.EcdsaP256Sha256`,
/// and verification routes through p256's combined 2-base vartime verify
/// (`verifyEs256Fast` below), ~2.7× faster than std. Ed25519 verification
/// keeps std's types and accept set over this module's own ladder
/// (`ed25519.zig`); EdDSA signing goes through ct25519's comb in `encode.zig`.
pub const EcdsaP256Sha256 = p256_mod.EcdsaP256Sha256;
/// ES384 (ECDSA P-384 + SHA-384): the `p384` module's type has std's
/// `EcdsaP384Sha384` surface. Moved off std 2026-10-13: std's P-384 signed
/// 4.2× and verified 2.8× slower than golang-jwt. Verification accepts
/// exactly what std's did; signatures differ in bytes, because p384's nonces
/// are RFC 6979 exactly (std mixes its noise in differently) — both are
/// valid ECDSA signatures of the same key.
pub const EcdsaP384Sha384 = p384_mod.EcdsaP384Sha384;
/// ES512 (ECDSA P-521 + SHA-512): std has no P-521; the `p521` module's
/// type has std's `Ecdsa` surface (raw 132-byte `R‖S` via `toBytes`/`fromBytes`).
pub const EcdsaP521Sha512 = p521_mod.EcdsaP521Sha512;
pub const Ed25519 = std.crypto.sign.Ed25519;
/// EdDSA verification with std's accept set over a wNAF double-scalar
/// multiplication (2026-10-25: std's verify was 1.44× ring's).
const ed25519_mod = @import("ed25519.zig");
/// ML-DSA (FIPS 204) parameter sets, as RFC 9964 names them for JOSE. Pure
/// std: measured on the audit host (2026-08-22, ReleaseFast) std's ML-DSA-65
/// verify costs 57 us against OpenSSL 3.5.5's 255 us on the same machine, so
/// there is no p256-style reason to carry our own.
pub const MlDsa44 = std.crypto.sign.mldsa.MLDSA44;
pub const MlDsa65 = std.crypto.sign.mldsa.MLDSA65;
pub const MlDsa87 = std.crypto.sign.mldsa.MLDSA87;

/// HMAC-SHA-2 over the `sha2` module: std's `Hmac` construction, sha2's
/// compression (faster than std's on x86-64 without SHA-NI, the same bytes).
const hmac_sha2 = struct {
    const H = @import("sha2");
    pub const HmacSha256 = std.crypto.auth.hmac.Hmac(H.Sha256);
    pub const HmacSha384 = std.crypto.auth.hmac.Hmac(H.Sha384);
    pub const HmacSha512 = std.crypto.auth.hmac.Hmac(H.Sha512);
};
const sha2 = std.crypto.hash.sha2;
/// An RSA public verification key: the validated `(n, e)` pair (the `rsa`
/// module's verify-only form) plus the modulus octet length `k` (RFC 8017
/// §4.1) — an RS*/PS* JWS signature is valid only if it is exactly `k`
/// bytes (RFC 7518 §3.3, §3.5). Built via `Key.rsaFromModExp` or
/// `Key.rsaFromPublicKey`; any modulus of 2048 to 4096 bits.
///
/// BREAKING 2026-10-13: `inner` was `std.crypto.Certificate.rsa.PublicKey`.
/// std has no PSS verify that survives every modulus size (its
/// `EMSA_PSS_VERIFY` asserts `emLen == k`, false whenever modBits ≡ 1 mod 8),
/// so RS* and PS* both go through the `rsa` module now.
pub const RsaPublicKey = struct {
    inner: rsa.VerifyKey,
    /// Modulus length in octets, 256..512.
    modulus_len: usize,
};

/// RFC 7518 §3.3 / §3.5: "A key of size 2048 bits or larger MUST be used".
pub const rsa_min_bits = 2048;

/// Errors from the `Key` constructors: the bytes do not encode a valid key
/// (point not on the curve, non-canonical encoding, …).
pub const KeyError = error{InvalidKey};

/// A verification key. The union *tag* is part of the security model: the
/// token's `alg` must match the key's type (see `verify`), which is what
/// blocks the classic RS/ES→HS256 algorithm-confusion downgrade
/// (RFC 8725 §2.1). Part 4 builds these from JWKS entries
/// (`kty`/`crv`/`x`/`y`/`k`/`n`/`e`).
pub const Key = union(enum) {
    /// Symmetric HMAC secret for HS256/HS384/HS512. Borrowed, not copied —
    /// must outlive the `verify` call (it always does; `verify` returns
    /// before control leaves the caller).
    hmac: []const u8,
    /// P-256 public key for ES256.
    ecdsa_p256: EcdsaP256Sha256.PublicKey,
    /// P-384 public key for ES384.
    ecdsa_p384: EcdsaP384Sha384.PublicKey,
    /// P-521 public key for ES512.
    ecdsa_p521: EcdsaP521Sha512.PublicKey,
    /// Ed25519 public key for EdDSA (RFC 8037).
    ed25519: Ed25519.PublicKey,
    /// RSA public key for RS256/RS384/RS512 (RSASSA-PKCS1-v1_5) and
    /// PS256/PS384/PS512 (RSASSA-PSS). One key type for both, as in
    /// golang-jwt: the token's `alg` picks the padding.
    rsa: RsaPublicKey,
    /// ML-DSA public keys (RFC 9964 / FIPS 204). One variant per parameter
    /// set rather than one variant plus a tag, because the three are distinct
    /// types with distinct key lengths -- a mismatched pair is then a compile
    /// error here and an `AlgKeyMismatch` at the seam, never a length check
    /// somebody forgets.
    ///
    /// Borrowed, like `hmac`: the pointee must outlive every `verify` with
    /// this `Key`. std's `PublicKey` holds its expanded matrix (21 / 38 / 67
    /// KB), which by value made every `Key` 68 KB and a JWKS parse take ~680
    /// KiB of stack (2026-11-28); expanding at verify time instead would cost
    /// 1.4-2.1x a verification. A `JwkSet` keeps its keys in its arena;
    /// `mlDsa*FromBytes` and `fromPem`/`fromSpki` take the storage from the
    /// caller (go-jose and jwx hold a pointer per key too).
    ml_dsa_44: *const MlDsa44.PublicKey,
    ml_dsa_65: *const MlDsa65.PublicKey,
    ml_dsa_87: *const MlDsa87.PublicKey,

    /// P-256 key from raw big-endian affine coordinates — exactly a JWK's
    /// decoded `x`/`y` (RFC 7518 §6.2.1).
    pub fn ecdsaP256FromCoords(x: [32]u8, y: [32]u8) KeyError!Key {
        var sec1: [65]u8 = undefined;
        sec1[0] = 0x04; // uncompressed SEC1 point
        @memcpy(sec1[1..33], &x);
        @memcpy(sec1[33..65], &y);
        const pk = EcdsaP256Sha256.PublicKey.fromSec1(&sec1) catch return error.InvalidKey;
        return .{ .ecdsa_p256 = pk };
    }

    /// P-384 key from raw big-endian affine coordinates (JWK `x`/`y`).
    pub fn ecdsaP384FromCoords(x: [48]u8, y: [48]u8) KeyError!Key {
        var sec1: [97]u8 = undefined;
        sec1[0] = 0x04;
        @memcpy(sec1[1..49], &x);
        @memcpy(sec1[49..97], &y);
        const pk = EcdsaP384Sha384.PublicKey.fromSec1(&sec1) catch return error.InvalidKey;
        return .{ .ecdsa_p384 = pk };
    }

    /// P-521 key from raw big-endian affine coordinates (JWK `x`/`y`, 66
    /// bytes each — RFC 7518 §6.2.1.2: the full coordinate length, leading
    /// zeros kept).
    pub fn ecdsaP521FromCoords(x: [66]u8, y: [66]u8) KeyError!Key {
        const sec1 = [_]u8{0x04} ++ x ++ y;
        const pk = EcdsaP521Sha512.PublicKey.fromSec1(&sec1) catch return error.InvalidKey;
        return .{ .ecdsa_p521 = pk };
    }

    /// Ed25519 key from its 32-byte encoding — a JWK's decoded `x`
    /// (RFC 8037 §2).
    pub fn ed25519FromBytes(bytes: [32]u8) KeyError!Key {
        const pk = Ed25519.PublicKey.fromBytes(bytes) catch return error.InvalidKey;
        return .{ .ed25519 = pk };
    }

    /// ML-DSA public key from the raw FIPS-204 encoding — exactly a JWK's
    /// decoded `pub` member (RFC 9964 §5), no extra framing. The length is
    /// carried by the array type, so a key of one parameter set cannot reach
    /// another's variant. The expanded key is written to `out`, which the
    /// returned `Key` borrows (see the `ml_dsa_*` variants); `out` is
    /// unspecified on error.
    pub fn mlDsa44FromBytes(out: *MlDsa44.PublicKey, bytes: [MlDsa44.PublicKey.encoded_length]u8) KeyError!Key {
        out.* = MlDsa44.PublicKey.fromBytes(bytes) catch return error.InvalidKey;
        return .{ .ml_dsa_44 = out };
    }

    /// ML-DSA-65 public key from its raw FIPS-204 encoding, into `out`.
    pub fn mlDsa65FromBytes(out: *MlDsa65.PublicKey, bytes: [MlDsa65.PublicKey.encoded_length]u8) KeyError!Key {
        out.* = MlDsa65.PublicKey.fromBytes(bytes) catch return error.InvalidKey;
        return .{ .ml_dsa_65 = out };
    }

    /// ML-DSA-87 public key from its raw FIPS-204 encoding, into `out`.
    pub fn mlDsa87FromBytes(out: *MlDsa87.PublicKey, bytes: [MlDsa87.PublicKey.encoded_length]u8) KeyError!Key {
        out.* = MlDsa87.PublicKey.fromBytes(bytes) catch return error.InvalidKey;
        return .{ .ml_dsa_87 = out };
    }

    /// Storage for the one kind of key `fromPem`/`fromSpki` cannot return by
    /// value: an ML-DSA public key, which the returned `Key` then borrows.
    /// Large (an ML-DSA-87 key is ~67 KB): keep it in static or heap storage,
    /// not on a small stack, and do not move it while the `Key` is in use.
    /// Untouched for every other key type.
    pub const Storage = union {
        ml_dsa_44: MlDsa44.PublicKey,
        ml_dsa_65: MlDsa65.PublicKey,
        ml_dsa_87: MlDsa87.PublicKey,
    };

    /// RSA key from big-endian modulus + public-exponent bytes — exactly a
    /// JWK's decoded `n`/`e` (RFC 7518 §6.3.1); leading zero bytes are
    /// tolerated on both. Accepts any modulus of 2048 to 4096 bits (RFC 7518
    /// §3.3 sets the floor; the `rsa` module the ceiling) and rejects
    /// everything else as `InvalidKey`: empty, even, shorter or longer
    /// modulus, and an even exponent, e < 3, or e ≥ 2^32.
    pub fn rsaFromModExp(n: []const u8, e: []const u8) KeyError!Key {
        const vk = rsa.VerifyKey.fromBytes(n, e) catch return error.InvalidKey;
        return rsaFromVerifyKey(vk);
    }

    /// The public half of an `rsa` module key pair — what an issuer that
    /// signs RS*/PS* with `SigningKey` verifies its own tokens with.
    pub fn rsaFromPublicKey(pk: *const rsa.PublicKey) KeyError!Key {
        return rsaFromVerifyKey(pk.verifyKey());
    }

    /// A public key from PEM: the first `PUBLIC KEY` (SPKI) or `RSA PUBLIC
    /// KEY` (PKCS#1) block (golang-jwt's `ParseECPublicKeyFromPEM`,
    /// `ParseRSAPublicKeyFromPEM`, `ParseEdPublicKeyFromPEM` in one). EC,
    /// Ed25519, RSA (2048 bits or more) and ML-DSA; anything else, and any
    /// malformed key, is `InvalidKey`. An ML-DSA key is expanded into
    /// `storage`, which the returned `Key` borrows (see `Storage`).
    pub fn fromPem(storage: *Storage, text: []const u8) KeyError!Key {
        return pem_mod.publicKeyFromPem(storage, text);
    }

    /// A public key from a SubjectPublicKeyInfo DER (`x509.spkiOf` of a
    /// certificate, a JWK-less key exchange), as `fromPem`.
    pub fn fromSpki(storage: *Storage, der: []const u8) KeyError!Key {
        return pem_mod.publicKeyFromSpki(storage, der);
    }

    fn rsaFromVerifyKey(vk: rsa.VerifyKey) KeyError!Key {
        if (vk.bits() < rsa_min_bits) return error.InvalidKey;
        // k = the modulus octet length = the required signature length.
        return .{ .rsa = .{ .inner = vk, .modulus_len = (vk.bits() + 7) / 8 } };
    }
};

/// Errors from `verify`. Signature/key bytes never panic — every failure
/// shape maps to one of these.
pub const VerifyError = error{
    /// `alg: "none"` — always rejected, key or no key (RFC 8725 §2.1).
    UnsecuredToken,
    /// The token's `alg` does not match the provided key's type (e.g. an
    /// HS256 token offered an EC/Ed public key, or ES256 vs a P-384 key).
    AlgKeyMismatch,
    /// `alg` is unrecognized.
    UnsupportedAlg,
    /// The signature has the wrong length for the alg, or does not verify
    /// over `signing_input`.
    BadSignature,
    /// The key itself is unusable (e.g. an empty HMAC secret).
    InvalidKey,
    /// JWKS resolution failed (`verifyWithJwks`/`parseVerifyJwks` only):
    /// no JWK matches the token's `kid`, none of the matches is usable for
    /// signature verification (`use:"enc"`, pinned `alg` disagreeing with
    /// the token's), or the token has no `kid` and the set does not contain
    /// exactly one usable key.
    NoMatchingKey,
};

/// Verify `parsed.signature` over `parsed.signing_input` with `key`
/// (RFC 7515 §5.2). Constant-time comparison for HMAC; JWS ECDSA signatures
/// are the raw fixed-width `R‖S` concatenation (RFC 7518 §3.4), NOT DER.
///
/// This checks the signature ONLY — pair it with `validateClaims` (or use
/// `parseAndVerify`, which chains parse → verify → validateClaims).
pub fn verify(parsed: *const ParsedToken, key: Key) VerifyError!void {
    switch (parsed.alg) {
        .none => return error.UnsecuredToken,
        .unknown => return error.UnsupportedAlg,
        .HS256 => try verifyHmac(hmac_sha2.HmacSha256, parsed, key),
        .HS384 => try verifyHmac(hmac_sha2.HmacSha384, parsed, key),
        .HS512 => try verifyHmac(hmac_sha2.HmacSha512, parsed, key),
        .RS256 => try verifyRsaPkcs1(sha2.Sha256, parsed, key),
        .RS384 => try verifyRsaPkcs1(sha2.Sha384, parsed, key),
        .RS512 => try verifyRsaPkcs1(sha2.Sha512, parsed, key),
        .PS256 => try verifyRsaPss(sha2.Sha256, parsed, key),
        .PS384 => try verifyRsaPss(sha2.Sha384, parsed, key),
        .PS512 => try verifyRsaPss(sha2.Sha512, parsed, key),
        .ES256 => switch (key) {
            .ecdsa_p256 => |pk| try verifyEs256Fast(pk, parsed),
            else => return error.AlgKeyMismatch,
        },
        .ES384 => switch (key) {
            .ecdsa_p384 => |pk| try verifyEcdsa(EcdsaP384Sha384, pk, parsed),
            else => return error.AlgKeyMismatch,
        },
        .ES512 => switch (key) {
            .ecdsa_p521 => |pk| try verifyEcdsa(EcdsaP521Sha512, pk, parsed),
            else => return error.AlgKeyMismatch,
        },
        .EdDSA => switch (key) {
            .ed25519 => |pk| {
                if (parsed.signature.len != Ed25519.Signature.encoded_length)
                    return error.BadSignature;
                // std's accept set, faster ladder (ed25519.zig).
                try ed25519_mod.verify(parsed.signature[0..Ed25519.Signature.encoded_length].*, parsed.signing_input, pk);
            },
            else => return error.AlgKeyMismatch,
        },
        // RFC 9964 §2. `Signature.verify` is FIPS-204 pure ML-DSA with an
        // EMPTY context string, which is what the RFC requires ("The ctx
        // parameter MUST be the empty string"); HashML-DSA is deliberately
        // not offered because the RFC does not specify it.
        .@"ML-DSA-44" => switch (key) {
            .ml_dsa_44 => |pk| try verifyMlDsa(MlDsa44, pk, parsed),
            else => return error.AlgKeyMismatch,
        },
        .@"ML-DSA-65" => switch (key) {
            .ml_dsa_65 => |pk| try verifyMlDsa(MlDsa65, pk, parsed),
            else => return error.AlgKeyMismatch,
        },
        .@"ML-DSA-87" => switch (key) {
            .ml_dsa_87 => |pk| try verifyMlDsa(MlDsa87, pk, parsed),
            else => return error.AlgKeyMismatch,
        },
    }
}

/// Verify a JWS signature under one ML-DSA parameter set (RFC 9964 §2).
///
/// The signature length is checked against the parameter set BEFORE decoding,
/// so a signature sized for another set is a `BadSignature` rather than a
/// decode error that could be mistaken for a malformed token.
fn verifyMlDsa(
    comptime Scheme: type,
    pk: *const Scheme.PublicKey,
    parsed: *const ParsedToken,
) VerifyError!void {
    const n = Scheme.Signature.encoded_length;
    if (parsed.signature.len != n) return error.BadSignature;
    const sig = Scheme.Signature.fromBytes(parsed.signature[0..n].*) catch return error.BadSignature;
    sig.verify(parsed.signing_input, pk.*) catch return error.BadSignature;
}

/// Token issuance, the inverse of `parseAndVerify` (`encode.zig`): a
/// `SigningKey` whose variant fixes `alg`, and `encode`/`encodeJson` building
/// the compact JWS. Wanted by the web-server consumer (service tokens, and every test that needs
/// a token), 2026-09-22.
pub const SigningKey = encode_mod.SigningKey;
/// A private key loaded from PEM (`PrivateKey.fromPem`), for `SigningKey`.
pub const PrivateKey = pem_mod.PrivateKey;
const pem_mod = @import("pem.zig");
pub const EncodeOptions = encode_mod.EncodeOptions;
pub const EncodeError = encode_mod.EncodeError;
pub const encode = encode_mod.encode;
pub const encodeJson = encode_mod.encodeJson;
const encode_mod = @import("encode.zig");
const burn = @import("burn.zig");

/// A bounded, thread-safe cache of tokens that verified, keyed by a MAC of
/// the exact token bytes, the claim policy and the key set's `id`, and good
/// until the token's `exp` (`cache.zig`). Opt-in: nothing else in the module
/// uses it. Wanted by the web-server consumer, where ES256/RS256 verification capped a JWT API at
/// a few thousand requests per second per core.
pub const VerifiedCache = cache_mod.VerifiedCache;
pub const VerifiedCacheConfig = cache_mod.Config;
const cache_mod = @import("cache.zig");

/// Demonstrating Proof of Possession (RFC 9449), client and server.
pub const dpop = @import("dpop.zig");

/// Errors from the one-call `parseAndVerify`.
pub const ParseAndVerifyError = ParseError || VerifyError || ValidateError;

/// The one-call API: parse (P1) → verify signature (P2) → validate claims
/// (P1). Returns the token only when ALL THREE pass; on any failure the
/// partially built token is freed and the typed error returned. Order
/// matters: the signature is checked before any claim is trusted.
pub fn parseAndVerify(
    gpa: std.mem.Allocator,
    token: []const u8,
    key: Key,
    claim_opts: Options,
) ParseAndVerifyError!ParsedToken {
    var parsed = try parse(gpa, token);
    errdefer parsed.deinit();
    try verify(&parsed, key);
    try validateClaims(parsed.claims, claim_opts);
    return parsed;
}

/// HS256/384/512: recompute the MAC over the signing input and compare in
/// constant time (std.crypto.timing_safe — never std.mem.eql on a MAC).
fn verifyHmac(comptime Mac: type, parsed: *const ParsedToken, key: Key) VerifyError!void {
    const secret = switch (key) {
        .hmac => |s| s,
        else => return error.AlgKeyMismatch,
    };
    // RFC 7518 §3.2: "A key of the same size as the hash output ... or
    // larger MUST be used" -- the floor `encode` already applied, now on the
    // verify side too (owner, 2026-10-25, audit F3). An empty secret, the
    // old floor, made every attacker-computable MAC "valid".
    if (secret.len < Mac.mac_length) return error.InvalidKey;
    // Length is public information — checking it early leaks nothing.
    if (parsed.signature.len != Mac.mac_length) return error.BadSignature;
    // The keyed HMAC state (key ⊕ ipad / opad, the hash states derived from
    // them) and the expected MAC live in the body's frame, which is burned.
    const Check = HmacCheck(Mac);
    if (!burn.run(burn.hmac_burn, bool, Check.matches, .{ secret, parsed.signing_input, parsed.signature[0..Mac.mac_length] }))
        return error.BadSignature;
}

fn HmacCheck(comptime Mac: type) type {
    return struct {
        fn matches(secret: []const u8, input: []const u8, sig: *const [Mac.mac_length]u8) bool {
            var expected: [Mac.mac_length]u8 = undefined;
            Mac.create(&expected, input, secret);
            return std.crypto.timing_safe.eql([Mac.mac_length]u8, expected, sig.*);
        }
    };
}

/// ES256/ES384/ES512: the JWS signature is the raw fixed-width big-endian `R‖S`
/// (32+32 for P-256, 48+48 for P-384, 66+66 for P-521; RFC 7518 §3.4) — `Signature.fromBytes`
/// takes exactly that layout. Any crypto-level rejection (non-canonical
/// scalar, identity element, mismatch) is `BadSignature`.
fn verifyEcdsa(comptime Scheme: type, public_key: Scheme.PublicKey, parsed: *const ParsedToken) VerifyError!void {
    const sig_len = Scheme.Signature.encoded_length;
    if (parsed.signature.len != sig_len) return error.BadSignature;
    const sig: Scheme.Signature = .fromBytes(parsed.signature[0..sig_len].*);
    sig.verify(parsed.signing_input, public_key) catch return error.BadSignature;
}

/// ES256 fast path — the P2 HTTPS per-request hot path (RFC 7518 §3.4: JWS
/// signature is the raw 64-byte fixed-width big-endian `R‖S`). Routes through
/// p256's combined 2-base vartime verify (`mulDoubleBasePublic`: one
/// multi-scalar `u1·G + u2·Q` instead of std's two separate `mulPublic` +
/// add), ~2.7× faster than `std.crypto.sign.ecdsa.EcdsaP256Sha256.verify` on
/// this host. Accept/reject is byte-identical to that struct's `verify`: same
/// SHA-256 digest, same rejection of a zero or non-canonical (≥ n) `r`/`s`,
/// same `x(u1·G + u2·Q) mod n == r` acceptance (validated in p256's
/// `oracle_test`/`kat_test` against std + RFC 6979). All inputs are public, so
/// the vartime path is the correct (and only) choice — no secret scalar.
fn verifyEs256Fast(public_key: EcdsaP256Sha256.PublicKey, parsed: *const ParsedToken) VerifyError!void {
    const sig_len = EcdsaP256Sha256.Signature.encoded_length; // 64 (R‖S)
    if (parsed.signature.len != sig_len) return error.BadSignature;
    const pk_sec1 = public_key.toUncompressedSec1();
    if (!p256_mod.sign.ecdsaVerify(&pk_sec1, parsed.signing_input, parsed.signature[0..64].*))
        return error.BadSignature;
}

/// RS256/384/512: RSASSA-PKCS1-v1_5 (RFC 8017 §8.2.2) through the `rsa`
/// module — `s^e mod n`, then the full EMSA-PKCS1-v1_5 check
/// (`0x00 01 FF…FF 00 || DigestInfo(hash)`) against the SHA-2 digest of
/// `signing_input`. The signature must be exactly the modulus length (RFC
/// 7518 §3.3); anything else — wrong length, s ≥ n, bad padding, wrong hash
/// OID, digest mismatch — is `BadSignature`.
fn verifyRsaPkcs1(comptime Hash: type, parsed: *const ParsedToken, key: Key) VerifyError!void {
    const pk = try rsaKey(parsed, &key);
    pk.inner.verifyPkcs1v15(Hash, parsed.signing_input, parsed.signature) catch return error.BadSignature;
}

/// PS256/384/512: RSASSA-PSS (RFC 8017 §8.1.2) with MGF1 over the same
/// SHA-2 and a salt exactly as long as the hash output, which is what RFC
/// 7518 §3.5 fixes ("The size of the salt value is the same size as the hash
/// function output"). golang-jwt verifies with `PSSSaltLengthAuto` by
/// default and so also accepts other salt lengths; this checks the RFC's,
/// which every conforming signer (golang-jwt's included) produces.
fn verifyRsaPss(comptime Hash: type, parsed: *const ParsedToken, key: Key) VerifyError!void {
    const pk = try rsaKey(parsed, &key);
    pk.inner.verifyPss(Hash, parsed.signing_input, parsed.signature, Hash.digest_length) catch return error.BadSignature;
}

/// `key` by pointer: the result points into it. Taken by value, `|*k|` would
/// point into this function's own parameter, dead once it returns — release
/// builds then read the modulus from a reused stack frame and refused valid
/// RS*/PS* tokens depending on code layout (bench-jwt interop, 2026-10-20;
/// Debug passes the aggregate by reference and hid it).
fn rsaKey(parsed: *const ParsedToken, key: *const Key) VerifyError!*const RsaPublicKey {
    const pk = switch (key.*) {
        .rsa => |*k| k,
        else => return error.AlgKeyMismatch,
    };
    // Length is public; checked before any arithmetic. A hand-assembled
    // RsaPublicKey whose `modulus_len` disagrees with its modulus is refused.
    if (pk.modulus_len != (pk.inner.bits() + 7) / 8) return error.InvalidKey;
    if (parsed.signature.len != pk.modulus_len) return error.BadSignature;
    return pk;
}

// ── JWKS key sets (Part 4, RFC 7517) ────────────────────────────────────────

/// Errors from `parseJwks`. Anything wrong with an *individual* JWK inside
/// a well-formed set is NOT an error — that key is skipped and recorded in
/// `JwkSet.skipped` (a JWKS routinely contains keys a verifier does not
/// use, RFC 7517 §5).
pub const JwksError = error{
    /// The document is not valid JSON.
    InvalidJson,
    /// Valid JSON, but not a JSON object with a `keys` array (RFC 7517 §5).
    NotAJwks,
    OutOfMemory,
};

/// The `use` (Public Key Use) member, RFC 7517 §4.2. `other` covers any
/// value besides `sig`/`enc` — such keys are never selected for signature
/// verification (fail closed on semantics we do not know).
pub const KeyUse = enum { sig, enc, other };

/// Why a JWK inside a set was skipped rather than converted to a `Key`.
pub const JwkSkipReason = enum {
    /// The `keys` array element is not a JSON object.
    not_an_object,
    /// `kty` is absent (it is the only REQUIRED member, RFC 7517 §4.1).
    missing_kty,
    /// `kty` is none of RSA / EC / OKP / AKP / oct.
    unsupported_kty,
    /// A `kty:"AKP"` key without the `alg` member. RFC 9964 makes `alg`
    /// REQUIRED on AKP keys: the parameter set is carried there, NOT inferred
    /// from the key length, so a key without it cannot be typed at all.
    missing_alg,
    /// EC/OKP without the `crv` member.
    missing_crv,
    /// `crv` names a curve this module does not support (P-521, X25519, …).
    unsupported_crv,
    /// A required key-material member (`n`/`e`, `x`/`y`, `k`) is absent or
    /// not a JSON string.
    missing_member,
    /// Key material is not valid base64url-without-padding.
    invalid_base64,
    /// Material decoded but is not a valid key: wrong coordinate length,
    /// point not on the curve, bad modulus/exponent, empty `oct` secret.
    invalid_key,
    /// A metadata member (`kid`/`use`/`alg`/`kty`/`crv`) has the wrong
    /// JSON type.
    invalid_member,
    /// A `kty:"oct"` (symmetric/HMAC) key appeared in a JWKS fetched over the
    /// network. Refused: anyone who can read a published JWKS could otherwise
    /// mint HS* tokens with it (RFC 8725 §3.5 / §2.1 algorithm confusion).
    /// Symmetric keys are accepted ONLY from a locally-configured `parseJwks`.
    oct_from_network,
    /// A key carrying its PRIVATE component — `d` for RSA/EC/OKP, `priv` for
    /// AKP — appeared in a JWKS fetched over the network. Its signing half is
    /// published, so anyone who can read the document can mint tokens for
    /// this issuer, and verifying against it would authenticate forgeries as
    /// genuine. Refused for the same reason `oct_from_network` is, and, like
    /// it, accepted from a locally-configured set where holding a private key
    /// is legitimate.
    priv_from_network,
};

/// Where a JWKS came from — decides whether `kty:"oct"` symmetric keys are
/// trusted. A locally-configured set (`parseJwks`) may carry HMAC secrets; a
/// network-fetched set (`fetchJwks`/`Provider`) may NOT — a public JWKS is
/// readable by attackers, so an `oct` entry there is a forgery vector.
pub const JwkSource = enum { local, network };

/// Record of one skipped JWK: its index in the original `keys` array plus
/// the reason. Present so operators can log *why* a key was dropped instead
/// of silently shrinking the set.
pub const SkippedJwk = struct {
    index: usize,
    reason: JwkSkipReason,
};

/// One usable key from a JWKS: the converted `Key` plus the selection
/// metadata (RFC 7517 §4). Slices point into the owning `JwkSet`'s arena.
pub const Jwk = struct {
    key: Key,
    /// `kid` (§4.5) — matched against the token header's `kid`.
    kid: ?[]const u8 = null,
    /// `use` (§4.2) — `enc`/`other` keys are never selected for signature
    /// verification.
    use: ?KeyUse = null,
    /// `key_ops` (§4.3) lets the key verify: the member is absent or lists
    /// `verify`. A key without it is never selected for verification.
    may_verify: bool = true,
    /// `alg` (§4.4) — when present the JWK is pinned to that algorithm and
    /// is only selected for tokens with exactly that `alg`.
    alg: ?Alg = null,
};

/// What key selection hands back: a pointer into `JwkSet.keys`, valid until
/// the set's `deinit`. `resolved.key` goes straight into `verify`.
pub const ResolvedKey = *const Jwk;

/// A parsed JWK Set (RFC 7517 §5). Everything it references lives in its
/// internal arena; call `deinit()` when done. Immutable after parse —
/// share freely across threads (the module-wide reentrancy rule).
pub const JwkSet = struct {
    /// The usable keys, in document order.
    keys: []const Jwk,
    /// JWKs that could not be used, with reasons (see `JwkSkipReason`).
    skipped: []const SkippedJwk,
    /// This set's identity, unique within the process and never reused:
    /// `parseJwks`/`parseJwksSource` (and so `fetchJwks` and `Provider`)
    /// stamp every set they build with the next value of a process-wide
    /// counter. A `VerifiedCache` entry is bound to it, so replacing the set
    /// (a JWKS refresh, a rotation, a consumer swapping its static set)
    /// invalidates every token verified under the old one. 0 means "no
    /// identity" -- a set assembled by hand -- and such a set is never cached.
    id: u64 = 0,

    arena: *std.heap.ArenaAllocator,

    pub fn deinit(self: *JwkSet) void {
        // A parsed set (`id != 0`) owns its `oct` secrets in the arena: wipe
        // them before the arena hands the memory back. A hand-built set
        // (`id == 0`) may borrow its slices, even from read-only memory, so
        // it is left to its builder.
        if (self.id != 0) for (self.keys) |jwk| switch (jwk.key) {
            .hmac => |k| std.crypto.secureZero(u8, @constCast(k)),
            else => {},
        };
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
        self.* = undefined;
    }

    /// First key with this `kid` that is usable for signature verification
    /// (`use` absent or `"sig"`, `key_ops` absent or with `"verify"`). No alg check — use `selectKey` when you
    /// have the token header.
    pub fn keyForKid(self: *const JwkSet, kid: []const u8) ?ResolvedKey {
        for (self.keys) |*jwk| {
            if (!usableForSig(jwk)) continue;
            const jwk_kid = jwk.kid orelse continue;
            if (std.mem.eql(u8, jwk_kid, kid)) return jwk;
        }
        return null;
    }

    /// Select the verification key for a token header (RFC 7517 §4.5 spirit):
    ///
    /// - Token has a `kid` → the first key matching that `kid` which is
    ///   usable for signatures (as in `keyForKid`) and whose pinned
    ///   `alg` (if any) equals the token's `alg`.
    /// - Token has no `kid` → only an unambiguous set resolves: exactly one
    ///   sig-usable key (whose `alg` pin, if any, must also match). More
    ///   than one candidate → null; guessing among keys is not verification.
    ///
    /// Selection cannot smuggle a mismatched key past the RFC 8725 checks:
    /// whatever this returns still goes through `verify`, which enforces
    /// that the key *type* matches the token's `alg`.
    pub fn selectKey(self: *const JwkSet, header: Header) ?ResolvedKey {
        const token_alg = Alg.fromString(header.alg);
        if (header.kid) |kid| {
            for (self.keys) |*jwk| {
                if (!usableForSig(jwk)) continue;
                const jwk_kid = jwk.kid orelse continue;
                if (!std.mem.eql(u8, jwk_kid, kid)) continue;
                if (jwk.alg) |pinned| {
                    if (pinned != token_alg) continue;
                }
                return jwk;
            }
            return null;
        }
        var found: ?ResolvedKey = null;
        for (self.keys) |*jwk| {
            if (!usableForSig(jwk)) continue;
            if (found != null) return null; // ambiguous — refuse to guess
            found = jwk;
        }
        const jwk = found orelse return null;
        if (jwk.alg) |pinned| {
            if (pinned != token_alg) return null;
        }
        return jwk;
    }

    fn usableForSig(jwk: *const Jwk) bool {
        if (!jwk.may_verify) return false;
        const use = jwk.use orelse return true;
        return use == .sig;
    }
};

/// Parse a JWKS document (`{"keys":[{JWK},…]}`, RFC 7517 §5) into a typed
/// `JwkSet`. Supported key types (RFC 7518 §6 / RFC 8037 §2 parameters):
///
/// - `kty:"RSA"` — `n`/`e` → `Key.rsaFromModExp` (for RS256/384/512).
/// - `kty:"EC"`, `crv:"P-256"|"P-384"` — `x`/`y` →
///   `ecdsaP256FromCoords`/`ecdsaP384FromCoords` (ES256/ES384).
/// - `kty:"OKP"`, `crv:"Ed25519"` — `x` → `ed25519FromBytes` (EdDSA).
/// - `kty:"AKP"` (RFC 9964 §5) — REQUIRED `alg` + `pub` → `mlDsa44FromBytes`
///   / `mlDsa65FromBytes` / `mlDsa87FromBytes` (ML-DSA-44/65/87).
/// - `kty:"oct"` — `k` → `.hmac`. Accepted ONLY here (a locally-configured,
///   trusted set for HS* dev/test setups); a *symmetric* key has no business
///   in a *published* JWKS — anyone who can read it can mint tokens — so the
///   network path (`fetchJwks`/`Provider`) refuses it (`oct_from_network`).
///
/// Individual JWKs that are malformed or unsupported are skipped and
/// recorded in `skipped` — a set-wide error is returned only when the
/// document itself is not a JWKS. Arbitrary bytes never panic.
pub fn parseJwks(gpa: std.mem.Allocator, json: []const u8) JwksError!JwkSet {
    // A local set may hold `oct` secrets: the JSON scanner and the base64
    // decoder that see `k` run one frame down, under a burn (2026-11-27; the
    // network path refuses `oct` and holds no secret, so it is not burned).
    // The returned `JwkSet` holds only pointers.
    return burn.run(burn.jwks_burn, JwksError!JwkSet, parseJwksSource, .{ gpa, json, .local });
}

/// `parseJwks` with an explicit trust source (see `JwkSource`). The public
/// `parseJwks` is the `.local` (trusted) entry point; `fetchJwks` uses
/// `.network`, which refuses `kty:"oct"` symmetric keys.
pub fn parseJwksSource(gpa: std.mem.Allocator, json: []const u8, source: JwkSource) JwksError!JwkSet {
    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena_state);
    arena_state.* = .init(gpa);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();

    jsontext.checkLimits(json, .{}) catch return error.InvalidJson;
    const val = std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{}) catch |err|
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
    if (val != .object) return error.NotAJwks;
    const keys_val = val.object.get("keys") orelse return error.NotAJwks;
    if (keys_val != .array) return error.NotAJwks;

    var keys: std.ArrayList(Jwk) = .empty;
    var skipped: std.ArrayList(SkippedJwk) = .empty;
    for (keys_val.array.items, 0..) |item, i| {
        const jwk = jwkFromValue(arena, item, source) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => |reason| {
                try skipped.append(arena, .{ .index = i, .reason = skipReason(reason) });
                continue;
            },
        };
        try keys.append(arena, jwk);
    }

    return .{
        .keys = try keys.toOwnedSlice(arena),
        .skipped = try skipped.toOwnedSlice(arena),
        .id = next_set_id.fetchAdd(1, .monotonic),
        .arena = arena_state,
    };
}

/// Source of `JwkSet.id`. A process-wide counter, not hidden state: it only
/// names sets apart and changes no result. Starts at 1 (0 = no identity);
/// 64 bits do not wrap at any plausible parse rate.
var next_set_id: std.atomic.Value(u64) = .init(1);

/// Verify `parsed`'s signature against a JWKS: resolve the key via
/// `JwkSet.selectKey` (kid + `use`/`alg` constraints), then run the
/// existing `verify` — all its RFC 8725 hardening (alg/key-type match,
/// `none` rejection) applies unchanged. No usable key → `NoMatchingKey`.
pub fn verifyWithJwks(parsed: *const ParsedToken, jwks: JwkSet) VerifyError!void {
    const jwk = jwks.selectKey(parsed.header) orelse return error.NoMatchingKey;
    try verify(parsed, jwk.key);
}

/// The one-call JWKS API: parse (P1) → resolve key + verify signature (P4)
/// → validate claims (P1). Same contract as `parseAndVerify`, with the key
/// picked from the set by the token's `kid`.
pub fn parseVerifyJwks(
    gpa: std.mem.Allocator,
    token: []const u8,
    jwks: JwkSet,
    claim_opts: Options,
) ParseAndVerifyError!ParsedToken {
    var parsed = try parse(gpa, token);
    errdefer parsed.deinit();
    try verifyWithJwks(&parsed, jwks);
    try validateClaims(parsed.claims, claim_opts);
    return parsed;
}

/// Per-JWK conversion failures — mapped 1:1 onto `JwkSkipReason` by the
/// `parseJwks` loop (only OutOfMemory propagates).
const JwkFailure = error{
    NotAnObject,
    MissingKty,
    UnsupportedKty,
    MissingCrv,
    UnsupportedCrv,
    MissingAlg,
    MissingMember,
    InvalidBase64,
    InvalidKeyMaterial,
    InvalidMember,
    OctFromNetwork,
    /// A key published its private component (`d`, or AKP's `priv`) in a
    /// network-fetched JWKS — see `JwkSkipReason.priv_from_network`.
    PrivFromNetwork,
};

/// Errors from `jwkFromValue`.
pub const JwkError = JwkFailure || error{OutOfMemory};

fn skipReason(err: JwkFailure) JwkSkipReason {
    return switch (err) {
        error.NotAnObject => .not_an_object,
        error.MissingKty => .missing_kty,
        error.UnsupportedKty => .unsupported_kty,
        error.MissingCrv => .missing_crv,
        error.UnsupportedCrv => .unsupported_crv,
        error.MissingAlg => .missing_alg,
        error.MissingMember => .missing_member,
        error.InvalidBase64 => .invalid_base64,
        error.InvalidKeyMaterial => .invalid_key,
        error.InvalidMember => .invalid_member,
        error.OctFromNetwork => .oct_from_network,
        error.PrivFromNetwork => .priv_from_network,
    };
}

/// Convert one `keys` array element into a `Jwk` (RFC 7517 §4 members +
/// RFC 7518 §6 / RFC 8037 §2 key material). The result borrows `arena` and
/// `val`. `.network` for any key that came from outside: it refuses `oct` and
/// the private members `d` and `priv`.
pub fn jwkFromValue(
    arena: std.mem.Allocator,
    val: std.json.Value,
    source: JwkSource,
) JwkError!Jwk {
    if (val != .object) return error.NotAnObject;
    const obj = val.object;

    const key: Key = blk: {
        const kty = (try jwkString(obj, "kty")) orelse return error.MissingKty;
        // A published JWKS carries PUBLIC keys. A private component in one
        // means the issuer's signing half is readable by anyone who can GET
        // the document, so every token that key "verifies" is forgeable —
        // continuing to trust it authenticates forgeries as genuine. RFC 7517
        // §4 and RFC 9964 §3 both say MUST NOT for exactly this reason.
        //
        // Checked for every `kty`, not just the one that prompted it: `d` is
        // the private component of RSA, EC and OKP alike (RFC 7518 §6.2.2.1 /
        // §6.3.2.1, RFC 8037 §2), `priv` is AKP's (RFC 9964 §3), and `oct` is
        // already refused wholesale below. Only on the network path — a
        // locally-configured set is a legitimate place to hold a private key,
        // and this module simply never reads the private half either way.
        if (source == .network and (obj.get("d") != null or obj.get("priv") != null))
            return error.PrivFromNetwork;
        if (std.mem.eql(u8, kty, "RSA")) break :blk try jwkRsaKey(arena, obj);
        if (std.mem.eql(u8, kty, "EC")) break :blk try jwkEcKey(arena, obj);
        if (std.mem.eql(u8, kty, "OKP")) {
            // RFC 8037 §2: crv + x (the raw public key bytes).
            const crv = (try jwkString(obj, "crv")) orelse return error.MissingCrv;
            if (!std.mem.eql(u8, crv, "Ed25519")) return error.UnsupportedCrv;
            const x = try jwkMaterial(arena, obj, "x");
            if (x.len != 32) return error.InvalidKeyMaterial;
            break :blk Key.ed25519FromBytes(x[0..32].*) catch return error.InvalidKeyMaterial;
        }
        if (std.mem.eql(u8, kty, "AKP")) {
            // RFC 9964 §5: `pub` is the raw FIPS-204 public key, base64url,
            // and `alg` is REQUIRED because an AKP key carries its parameter
            // set nowhere else. Deliberately NOT inferred from `pub.len`,
            // even though the three lengths are distinct: inferring it would
            // accept a key whose `alg` says one set and whose bytes are
            // another, which is the algorithm-confusion shape RFC 8725 exists
            // to close.
            //
            // `priv` (a 32-byte seed) has no business in a verification key
            // and is never read; a published one is refused at the top of
            // this function, together with every other kty's private half.
            const alg = (try jwkString(obj, "alg")) orelse return error.MissingAlg;
            const pub_bytes = try jwkMaterial(arena, obj, "pub");
            break :blk try akpKey(arena, Alg.fromString(alg), pub_bytes);
        }
        if (std.mem.eql(u8, kty, "oct")) {
            // RFC 7518 §6.4.1: k — the symmetric secret. A symmetric key in a
            // network-fetched (public) JWKS is a forgery vector — anyone who
            // reads it can mint HS* tokens — so it is refused there and only
            // trusted from a locally-configured set. See parseJwks doc.
            if (source == .network) return error.OctFromNetwork;
            const k = try jwkMaterial(arena, obj, "k");
            if (k.len == 0) return error.InvalidKeyMaterial; // unusable as HMAC secret
            break :blk .{ .hmac = k };
        }
        return error.UnsupportedKty;
    };

    const use: ?KeyUse = blk: {
        const s = (try jwkString(obj, "use")) orelse break :blk null;
        if (std.mem.eql(u8, s, "sig")) break :blk .sig;
        if (std.mem.eql(u8, s, "enc")) break :blk .enc;
        break :blk .other;
    };
    const may_verify = blk: {
        const v = obj.get("key_ops") orelse break :blk true;
        if (v != .array) return error.InvalidMember;
        var found = false;
        for (v.array.items) |op| {
            if (op != .string) return error.InvalidMember;
            if (std.mem.eql(u8, op.string, "verify")) found = true;
        }
        break :blk found;
    };
    const alg: ?Alg = blk: {
        const s = (try jwkString(obj, "alg")) orelse break :blk null;
        // Unrecognized names pin as .unknown — the token side maps them the
        // same way and verify rejects .unknown, so nothing slips through.
        break :blk Alg.fromString(s);
    };

    return .{
        .key = key,
        .kid = try jwkString(obj, "kid"),
        .use = use,
        .may_verify = may_verify,
        .alg = alg,
    };
}

/// The `kty:"RSA"` key of `jwkFromValue`. A frame of its own, like `jwkEcKey` and `akpKey`: what
/// builds a public key by value (an RSA modulus of up to 8192 bits, curve points) needs up to
/// 20 KiB of stack, and inlined into `jwkFromValue` it pushes the decoder of an `oct` secret as
/// far down, past `jwks_burn` in ReleaseFast for x86-64-v3 (2026-12-26).
noinline fn jwkRsaKey(arena: std.mem.Allocator, obj: std.json.ObjectMap) JwkError!Key {
    // RFC 7518 §6.3.1: n, e as base64url big-endian integers.
    const n = try jwkMaterial(arena, obj, "n");
    const e = try jwkMaterial(arena, obj, "e");
    return Key.rsaFromModExp(n, e) catch return error.InvalidKeyMaterial;
}

/// The `kty:"EC"` key of `jwkFromValue`; its own frame as `jwkRsaKey`.
noinline fn jwkEcKey(arena: std.mem.Allocator, obj: std.json.ObjectMap) JwkError!Key {
    // RFC 7518 §6.2.1: crv + x, y — fixed-width big-endian coords.
    // Curve support is checked *before* touching the material so an
    // unsupported curve reports as such, not as a material error.
    const crv = (try jwkString(obj, "crv")) orelse return error.MissingCrv;
    if (std.mem.eql(u8, crv, "P-256")) {
        const x = try jwkMaterial(arena, obj, "x");
        const y = try jwkMaterial(arena, obj, "y");
        if (x.len != 32 or y.len != 32) return error.InvalidKeyMaterial;
        return Key.ecdsaP256FromCoords(x[0..32].*, y[0..32].*) catch
            return error.InvalidKeyMaterial;
    }
    if (std.mem.eql(u8, crv, "P-384")) {
        const x = try jwkMaterial(arena, obj, "x");
        const y = try jwkMaterial(arena, obj, "y");
        if (x.len != 48 or y.len != 48) return error.InvalidKeyMaterial;
        return Key.ecdsaP384FromCoords(x[0..48].*, y[0..48].*) catch
            return error.InvalidKeyMaterial;
    }
    if (std.mem.eql(u8, crv, "P-521")) {
        const x = try jwkMaterial(arena, obj, "x");
        const y = try jwkMaterial(arena, obj, "y");
        if (x.len != 66 or y.len != 66) return error.InvalidKeyMaterial;
        return Key.ecdsaP521FromCoords(x[0..66].*, y[0..66].*) catch
            return error.InvalidKeyMaterial;
    }
    return error.UnsupportedCrv;
}

/// The `kty:"AKP"` key of `jwkFromValue` (RFC 9964 §5), expanded into the
/// set's arena, which the `Key` borrows (a skipped key's storage is freed with
/// the arena). Its own frame on purpose: std's `fromBytes` builds the expanded
/// key (up to 67 KB) by value, and inlined into `jwkFromValue` that temporary
/// pushed the `oct` `k` decoder ~90 KiB down, all of it under `jwks_burn`.
noinline fn akpKey(arena: std.mem.Allocator, set: Alg, pub_bytes: []const u8) (JwkFailure || error{OutOfMemory})!Key {
    switch (set) {
        inline .@"ML-DSA-44", .@"ML-DSA-65", .@"ML-DSA-87" => |a| {
            const M, const make = switch (a) {
                .@"ML-DSA-44" => .{ MlDsa44, Key.mlDsa44FromBytes },
                .@"ML-DSA-65" => .{ MlDsa65, Key.mlDsa65FromBytes },
                .@"ML-DSA-87" => .{ MlDsa87, Key.mlDsa87FromBytes },
                else => comptime unreachable,
            };
            const n = M.PublicKey.encoded_length;
            if (pub_bytes.len != n) return error.InvalidKeyMaterial;
            const pk = try arena.create(M.PublicKey);
            return make(pk, pub_bytes[0..n].*) catch error.InvalidKeyMaterial;
        },
        // An AKP key naming any other algorithm is a key type this module
        // cannot verify with, not a malformed one.
        else => return error.UnsupportedKty,
    }
}

/// Optional JWK member that, when present, must be a JSON string.
fn jwkString(obj: std.json.ObjectMap, name: []const u8) error{InvalidMember}!?[]const u8 {
    const v = obj.get(name) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => error.InvalidMember,
    };
}

/// Required base64url key-material member, decoded into the arena.
fn jwkMaterial(
    arena: std.mem.Allocator,
    obj: std.json.ObjectMap,
    name: []const u8,
) error{ MissingMember, InvalidBase64, OutOfMemory }![]u8 {
    const v = obj.get(name) orelse return error.MissingMember;
    const s = switch (v) {
        .string => |str| str,
        else => return error.MissingMember,
    };
    // b64ct, not std.base64: this member can be an `oct` HMAC secret (`k`) or
    // a private-key component, and std indexes its decode table by each secret
    // character (cache side channel). Same acceptance: unpadded url-safe,
    // canonical bits, length != 1 (mod 4).
    const n = b64ct.url_safe_no_pad.decodedLen(s) catch return error.InvalidBase64;
    const buf = try arena.alloc(u8, n);
    _ = b64ct.url_safe_no_pad.decode(buf, s) catch return error.InvalidBase64;
    return buf;
}

// ── networked layer (Part 5): discovery + JWKS fetch + cached Provider ──────
// Clean-room from OpenID Connect Discovery 1.0 + RFC 8414 (OAuth 2.0
// Authorization Server Metadata) + RFC 7517 §5. All network I/O goes through
// the `Fetcher` seam so the logic (and every test) is offline; `HttpFetcher`
// is the one real implementation, over our `http.Client`.

/// Module-level alias so `Provider.verify` can reach the signature-check
/// `verify` (the method name shadows it inside the struct namespace).
const verifySignature = verify;

/// Errors a `Fetcher` implementation may return.
pub const FetchError = error{
    /// Connect / TLS / send / receive failed.
    FetchFailed,
    /// The body did not fit the caller's buffer (byte cap). Implementations
    /// MUST return this instead of truncating silently.
    ResponseTooLarge,
    /// The blocked wait was canceled through the `std.Io` cancellation
    /// protocol (`Future.cancel`). Surfaced instead of `FetchFailed` so a
    /// caller can tell a canceled wait from a real transport failure.
    Canceled,
};

/// The one I/O operation this module needs: GET `url`, return the HTTP
/// status and the body bytes in `body_buf`. Same seam as the `rdap` sibling.
/// Tests drive it with a scripted fake; production uses `HttpFetcher`.
pub const Fetcher = struct {
    ctx: *anyopaque,
    fetchFn: *const fn (ctx: *anyopaque, url: []const u8, body_buf: []u8) FetchError!Result,

    pub const Result = struct { status: u16, body_len: usize };
    pub const Response = struct { status: u16, body: []const u8 };

    pub fn fetch(f: Fetcher, url: []const u8, body_buf: []u8) FetchError!Response {
        const r = try f.fetchFn(f.ctx, url, body_buf);
        if (r.body_len > body_buf.len) return error.FetchFailed;
        return .{ .status = r.status, .body = body_buf[0..r.body_len] };
    }
};

/// Byte cap for one fetched document (discovery metadata or JWKS). Real
/// provider JWKS documents are a few KiB; 64 KiB is generous headroom while
/// still bounding what an issuer (or a MITM'd DNS answer) can make us buffer.
pub const max_response_bytes: usize = 64 * 1024;

/// Cap for the derived well-known URL (issuer + `well_known_path`).
pub const max_url_len: usize = 2048;

/// OpenID Connect Discovery 1.0 §4: the well-known suffix appended to the
/// issuer URL (also the RFC 8414 §3 path, minus the legacy prefix ordering).
pub const well_known_path = "/.well-known/openid-configuration";

/// `Fetcher` implementation over `http.Client` (GET + JSON Accept header;
/// redirects and HTTPS/TLS are the client's job). Compiled always, dialed
/// never in tests.
pub const HttpFetcher = struct {
    client: *http.Client,

    pub fn fetcher(f: *HttpFetcher) Fetcher {
        return .{ .ctx = f, .fetchFn = fetchFn };
    }

    fn fetchFn(ctx: *anyopaque, url: []const u8, body_buf: []u8) FetchError!Fetcher.Result {
        const f: *HttpFetcher = @ptrCast(@alignCast(ctx));
        var res = f.client.request(.get, url, .{
            .headers = &.{.{ .name = "Accept", .value = "application/json" }},
            .redirect_filter = .{ .allow = refuseSchemeDowngrade },
        }) catch |err| return mapFetchError(err);
        defer res.deinit();

        const n = res.reader().readSliceShort(body_buf) catch |err| switch (err) {
            error.ReadFailed => return mapFetchError(res.readFailure()),
        };
        if (n == body_buf.len) {
            // Buffer exactly full — distinguish "fit exactly" from "more coming".
            var extra: [1]u8 = undefined;
            const m = res.reader().readSliceShort(&extra) catch |err| switch (err) {
                error.ReadFailed => return mapFetchError(res.readFailure()),
            };
            if (m != 0) return error.ResponseTooLarge;
        }
        return .{ .status = res.status, .body_len = n };
    }
};

/// `http.Client` redirect gate for key-source fetches: an `https://` URL that
/// answers with a redirect to `http://` is refused. `checkKeySourceUrl` only
/// judges the URL the caller configured; without this a redirect would walk
/// the fetch onto a plain-HTTP hop whose body anyone on the path can replace
/// (and so mint any token the verifier accepts). Plain-HTTP-to-anything and
/// https-to-https hops are unchanged; the first dial (`from == to`) is allowed.
fn refuseSchemeDowngrade(_: ?*anyopaque, from: http.Url, to: http.Url) bool {
    return !(from.scheme == .https and to.scheme == .http);
}

/// Widen an `http.Client.Error` to `FetchError`, the one place this module
/// touches the network. `error.Canceled` is the only variant worth telling
/// apart from a plain transport failure — everything else already collapsed
/// into `FetchFailed` before cancelation recovery existed, and stays that
/// way. Covers both `client.request()` itself (the connect/send phase,
/// which `http.Client.Error` already carries `Canceled` for) and
/// `Response.readFailure()` (the blocked-body-read phase, recovered from the
/// concrete reader's out-of-band `err` field — see CONVENTIONS.md §2).
fn mapFetchError(err: http.Client.Error) FetchError {
    return switch (err) {
        error.Canceled => error.Canceled,
        else => error.FetchFailed,
    };
}

/// Where a key source may be fetched from. Keys fetched over plain HTTP
/// can be replaced by anyone on the path, who can then mint any token the
/// verifier will accept — so `https://` is required unless a caller
/// consciously allows `http://` (a test, an issuer on the loopback).
pub const KeySourceOptions = struct {
    /// Also accept `http://` issuer, discovery and JWKS URLs.
    allow_plain_http: bool = false,
};

/// Refuse a key-source URL that is not `https://` (or `http://` when
/// allowed). Case-insensitive scheme, as URLs are (RFC 3986 §3.1).
fn checkKeySourceUrl(url: []const u8, opts: KeySourceOptions) error{InsecureKeySource}!void {
    if (std.ascii.startsWithIgnoreCase(url, "https://")) return;
    if (opts.allow_plain_http and std.ascii.startsWithIgnoreCase(url, "http://")) return;
    return error.InsecureKeySource;
}

/// Errors from `discover`.
pub const DiscoverError = FetchError || error{
    /// The issuer, or the `jwks_uri` its document names, is not `https://`
    /// (and `KeySourceOptions.allow_plain_http` is off). The document is
    /// not trusted for a key location it could only have been served over
    /// an unauthenticated channel, or that is itself one.
    InsecureKeySource,
    /// The well-known endpoint answered with a non-200 status.
    HttpStatus,
    /// The response is not a usable discovery document: not JSON, not an
    /// object, `issuer`/`jwks_uri` absent or not strings, the issuer too
    /// long/empty, or a malformed optional member.
    DiscoveryFailed,
    /// The document's `issuer` differs from the one queried — per OIDC
    /// Discovery §4.3 the two MUST be identical (an issuer answering for
    /// another issuer is exactly the mix-up attack the check exists for).
    IssuerMismatch,
    OutOfMemory,
};

/// OIDC provider metadata (OpenID Connect Discovery 1.0 §3 / RFC 8414 §2) —
/// just the members a resource-server validator needs. Everything it
/// references lives in its internal arena; call `deinit()` when done.
pub const Metadata = struct {
    /// The document's `issuer` — what `Provider.verify` enforces as `iss`.
    issuer: []const u8,
    /// Where the issuer publishes its JWKS.
    jwks_uri: []const u8,
    /// Where to send the user-agent to start the P7 authorization code flow
    /// (OIDC Discovery §3 `authorization_endpoint` — REQUIRED by the spec for
    /// an OP offering the code flow; optional here so a resource-server-only
    /// discovery document, this struct's original P5 scope, keeps parsing
    /// unchanged when it omits it).
    authorization_endpoint: ?[]const u8 = null,
    /// Where P7's `buildTokenRequest` exchanges a code for tokens (OIDC
    /// Discovery §3 `token_endpoint`) — same optionality rationale.
    token_endpoint: ?[]const u8 = null,
    /// Optional `id_token_signing_alg_values_supported`, verbatim.
    id_token_signing_alg_values_supported: ?[]const []const u8 = null,

    arena: *std.heap.ArenaAllocator,

    pub fn deinit(self: *Metadata) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
        self.* = undefined;
    }
};

/// OpenID Connect Discovery 1.0: fetch
/// `<issuer>/.well-known/openid-configuration` and extract the validator's
/// view of the provider metadata. A trailing `/` on `issuer` is tolerated
/// (stripped before deriving the URL and before the issuer comparison —
/// several real IdPs are sloppy about it); otherwise the returned `issuer`
/// must be identical to the requested one (`IssuerMismatch`).
///
/// Refuses an `http://` issuer and a document naming an `http://`
/// `jwks_uri` (`error.InsecureKeySource`) — see
/// `discoverWith` to allow them.
pub fn discover(
    gpa: std.mem.Allocator,
    fetcher: Fetcher,
    issuer: []const u8,
) DiscoverError!Metadata {
    return discoverWith(gpa, fetcher, issuer, .{});
}

/// `discover` with an explicit `KeySourceOptions`.
pub fn discoverWith(
    gpa: std.mem.Allocator,
    fetcher: Fetcher,
    issuer: []const u8,
    opts: KeySourceOptions,
) DiscoverError!Metadata {
    const want_issuer = std.mem.trimEnd(u8, issuer, "/");
    if (want_issuer.len == 0) return error.DiscoveryFailed;
    try checkKeySourceUrl(issuer, opts);
    var url_buf: [max_url_len]u8 = undefined;
    const url = std.mem.print(&url_buf, "{s}" ++ well_known_path, .{want_issuer}) catch
        return error.DiscoveryFailed;

    const body_buf = try gpa.alloc(u8, max_response_bytes);
    defer gpa.free(body_buf);
    const res = try fetcher.fetch(url, body_buf);
    if (res.status != 200) return error.HttpStatus;

    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena_state);
    arena_state.* = .init(gpa);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();

    // std.json Value parsing copies every string into the arena
    // (.alloc_always), so nothing below borrows body_buf.
    jsontext.checkLimits(res.body, .{}) catch return error.DiscoveryFailed;
    const val = std.json.parseFromSliceLeaky(std.json.Value, arena, res.body, .{}) catch |err|
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.DiscoveryFailed,
        };
    if (val != .object) return error.DiscoveryFailed;
    const obj = val.object;

    const doc_issuer = stringMember(obj, "issuer") orelse return error.DiscoveryFailed;
    const jwks_uri = stringMember(obj, "jwks_uri") orelse return error.DiscoveryFailed;
    if (!std.mem.eql(u8, std.mem.trimEnd(u8, doc_issuer, "/"), want_issuer))
        return error.IssuerMismatch;
    try checkKeySourceUrl(jwks_uri, opts);

    // Optional (P7): present in any OP that offers the authorization code
    // flow, but this struct's original P5 (resource-server) scope never
    // required them, so absence is not an error — only a wrong JSON type is.
    const authorization_endpoint: ?[]const u8 = blk: {
        const v = obj.get("authorization_endpoint") orelse break :blk null;
        break :blk switch (v) {
            .string => |s| s,
            else => return error.DiscoveryFailed,
        };
    };
    const token_endpoint: ?[]const u8 = blk: {
        const v = obj.get("token_endpoint") orelse break :blk null;
        break :blk switch (v) {
            .string => |s| s,
            else => return error.DiscoveryFailed,
        };
    };

    const algs: ?[]const []const u8 = blk: {
        const v = obj.get("id_token_signing_alg_values_supported") orelse break :blk null;
        if (v != .array) return error.DiscoveryFailed;
        const list = try arena.alloc([]const u8, v.array.items.len);
        for (v.array.items, list) |item, *slot| switch (item) {
            .string => |s| slot.* = s,
            else => return error.DiscoveryFailed,
        };
        break :blk list;
    };

    return .{
        .issuer = doc_issuer,
        .jwks_uri = jwks_uri,
        .authorization_endpoint = authorization_endpoint,
        .token_endpoint = token_endpoint,
        .id_token_signing_alg_values_supported = algs,
        .arena = arena_state,
    };
}

/// Member that must be a JSON string to count as present (discovery docs).
fn stringMember(obj: std.json.ObjectMap, name: []const u8) ?[]const u8 {
    const v = obj.get(name) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

/// Errors from `fetchJwks`: the fetch seam's, a non-200 status, or the P4
/// parse errors (`InvalidJson`/`NotAJwks`) verbatim.
pub const FetchJwksError = FetchError || JwksError || error{
    HttpStatus,
    /// `jwks_uri` is not `https://` — see `KeySourceOptions`.
    InsecureKeySource,
};

/// GET `jwks_uri` and parse the body via `parseJwksSource(…, .network)` (P4):
/// the fetched set is trusted for asymmetric keys only — `kty:"oct"` entries
/// are refused (`oct_from_network`). The returned set owns arena copies of
/// everything — the transfer buffer dies here.
///
/// Refuses an `http://` `jwks_uri` (`error.InsecureKeySource`, since
/// 2026-09-28) — see `fetchJwksWith` to allow it.
pub fn fetchJwks(
    gpa: std.mem.Allocator,
    fetcher: Fetcher,
    jwks_uri: []const u8,
) FetchJwksError!JwkSet {
    return fetchJwksWith(gpa, fetcher, jwks_uri, .{});
}

/// `fetchJwks` with an explicit `KeySourceOptions`.
pub fn fetchJwksWith(
    gpa: std.mem.Allocator,
    fetcher: Fetcher,
    jwks_uri: []const u8,
    opts: KeySourceOptions,
) FetchJwksError!JwkSet {
    try checkKeySourceUrl(jwks_uri, opts);
    const body_buf = try gpa.alloc(u8, max_response_bytes);
    defer gpa.free(body_buf);
    const res = try fetcher.fetch(jwks_uri, body_buf);
    if (res.status != 200) return error.HttpStatus;
    // `.network`: a fetched JWKS is untrusted for symmetric keys — `oct`
    // entries are refused (an attacker who reads the public set could
    // otherwise forge HS* tokens).
    return parseJwksSource(gpa, res.body, .network);
}

/// Errors from `Provider.refresh`. The two sides of a refresh collapse to
/// one typed error each (the caller of a cached provider can't do anything
/// finer-grained anyway); `discover`/`fetchJwks` keep the detailed sets for
/// callers who drive the steps themselves.
pub const RefreshError = error{
    /// The issuer, discovered `jwks_uri` or configured `jwks_uri` is not
    /// `https://` and `ProviderOptions.allow_plain_http` is off. Kept apart
    /// from the two failures below because it is a configuration (or
    /// discovery-document) fault that retrying cannot fix.
    InsecureKeySource,
    /// OIDC discovery failed (fetch, status, malformed document, issuer
    /// mismatch) — only for issuer-configured providers.
    DiscoveryFailed,
    /// The JWKS fetch or parse failed.
    JwksFetchFailed,
    /// Neither `options.issuer` nor `options.jwks_uri` is set (the public
    /// `options` were changed after `init`, which refuses that state).
    NoKeySource,
    OutOfMemory,
};

/// A cached JWKS resolver for ONE issuer — the P5 turnkey type. Configure it
/// with either the `issuer` (JWKS located via OIDC discovery, metadata cached
/// for the provider's lifetime) or a direct `jwks_uri`. `verify` lazily
/// fetches the key set, re-fetches when `ttl_s` has passed, and — when a
/// token names a `kid` the cached set lacks (key rotation) — refreshes at
/// most once per `min_refresh_interval_s`, so a flood of bogus-kid tokens
/// cannot hammer the issuer.
///
/// Design notes:
/// - The *parsed* `JwkSet` is the cache (not raw bytes in `ramcache`): one
///   provider serves one issuer, so there is exactly one entry — a keyed
///   byte cache would only add a re-parse per hit.
/// - No hidden clock: every entry point takes `now_s`, like the rest of the
///   module (and refresh scheduling is therefore deterministic in tests).
///   By default that one wall-clock `now_s` drives both the claims and the
///   refresh intervals, so a `now_s` BEFORE a recorded fetch/attempt (the
///   clock was stepped back: NTP, a VM restored from a snapshot) counts as
///   the interval having passed. Otherwise a step back of Δ froze both the
///   TTL re-fetch and the unknown-`kid` refresh for Δ, and a key rotated
///   inside it was a 401 for Δ (found from the web-server consumer, research register H6,
///   2026-09-29). A step FORWARD still expires the TTL early (one extra
///   fetch); `ProviderOptions.interval_clock = .boot` measures the
///   intervals on a clock that never steps, and leaves `now_s` to the
///   claims alone.
/// - Fail closed: a failed lazy-load/TTL/rotation refresh surfaces as its
///   typed error instead of silently serving stale keys (a rotated-out key
///   must stop verifying even while the issuer is down; P6 middleware can
///   layer a serve-stale policy on top if wanted). It is NOT retried until
///   `min_refresh_interval_s` has passed: every `verify` in that window
///   returns the same error without touching the network, so a down issuer
///   is not dialled once per request.
/// - NOT thread-safe (`refresh` swaps the set) — one Provider per thread, or
///   external synchronization. Everything else in the module stays reentrant.
pub const Provider = struct {
    gpa: std.mem.Allocator,
    fetcher: Fetcher,
    options: ProviderOptions,
    /// Cached discovery metadata (issuer-configured providers, after the
    /// first refresh).
    metadata: ?Metadata = null,
    /// The current key set; null until the first successful refresh.
    jwks: ?JwkSet = null,
    /// When the current set was fetched (drives `ttl_s`). On the interval
    /// timeline: `now_s`, or `ProviderOptions.interval_clock` when set.
    fetched_at_s: i64 = 0,
    /// When a refresh was last *attempted*, success or failure — the
    /// `min_refresh_interval_s` reference point. Same timeline.
    last_attempt_s: ?i64 = null,
    /// Why the last refresh attempt failed; null after a success (and
    /// after an `OutOfMemory`, which is transient and retried at once).
    /// While set, `verify` does not retry before `min_refresh_interval_s`.
    last_refresh_err: ?RefreshError = null,

    pub const ProviderOptions = struct {
        /// OIDC issuer URL — JWKS located via discovery. Exactly one of
        /// `issuer`/`jwks_uri` should be set; `jwks_uri` wins when both are
        /// (then `issuer` still serves as the expected `iss` for claims).
        issuer: ?[]const u8 = null,
        /// Direct JWKS URL — skips discovery.
        jwks_uri: ?[]const u8 = null,
        /// How long a fetched JWKS is served before `verify` re-fetches.
        ttl_s: u32 = 300,
        /// Floor between two refresh *attempts*, measured from the last
        /// attempt of any kind. Gates rotation-driven refreshes (unknown
        /// `kid`) and the retry after a FAILED lazy-load/TTL refresh: inside
        /// the window `verify` keeps returning that refresh's error without
        /// touching the network. Successful lazy-load and TTL refreshes are
        /// bounded by `ttl_s` alone.
        min_refresh_interval_s: u32 = 30,
        /// Accept `http://` issuer / JWKS URLs (see `KeySourceOptions`).
        /// Off: a plain-HTTP key source fails every refresh with
        /// `error.InsecureKeySource`.
        allow_plain_http: bool = false,
        /// The clock `ttl_s` and `min_refresh_interval_s` are measured on,
        /// in seconds. Null (the default, no hidden clock): the `now_s`
        /// each call passes, whose steps the intervals then follow -- a step
        /// forward expires the TTL early, a step back re-fetches once (see
        /// the type doc). `Clock.boot` never steps; in production it is the
        /// better choice. `now_s` stays the claims' clock either way.
        interval_clock: ?Clock = null,
    };

    /// How `Provider.verify` decides the expected `iss`. Unlike the low-level
    /// `IssuerPolicy`, the sensible default here is "enforce the provider's
    /// own issuer", so `.provider` is the default — but a jwks_uri-only
    /// provider that configured NO issuer has nothing to enforce, and rather
    /// than silently skip (the old foot-gun) `verify` then fails closed with
    /// `error.IssuerNotConfigured` unless the caller consciously picks `.any`.
    pub const IssuerCheck = union(enum) {
        /// Enforce the provider's issuer: the OIDC discovery document's
        /// `issuer` (issuer-configured providers) or the configured
        /// `ProviderOptions.issuer`. `error.IssuerNotConfigured` when neither
        /// exists (raw jwks_uri, no issuer) — pick `.required`/`.any` instead.
        provider,
        /// Enforce this exact issuer, overriding the provider's own.
        required: []const u8,
        /// Consciously skip issuer validation (RFC 8725 §3.9 risk accepted).
        any,
    };

    /// Claim policy for `Provider.verify` — `Options` minus `now_s` (passed
    /// per call). `audience` has NO default: binding the token to this
    /// resource server is mandatory (`.required = "…"` or a conscious
    /// `.any`). `issuer` defaults to `.provider` (enforce the discovered /
    /// configured issuer); it is never silently skipped.
    pub const ClaimOptions = struct {
        leeway_s: u32 = 60,
        /// Expected `iss` policy — see `IssuerCheck`. Default `.provider`.
        issuer: IssuerCheck = .provider,
        /// Expected `aud` — `.required = "…"` or a conscious `.any`. No
        /// default: the choice is mandatory (RFC 8725 §3.9).
        audience: AudiencePolicy,
        require_exp: bool = true,
        reject_future_iat: bool = false,
    };

    pub const Error = ParseAndVerifyError || RefreshError || error{
        /// `ClaimOptions.issuer` was `.provider` (the default) but this
        /// provider has no issuer to enforce (raw jwks_uri, none configured).
        /// Fail closed: pin `.issuer = .{ .required = … }` or opt out `.any`.
        IssuerNotConfigured,
    };

    /// `options.issuer` or `options.jwks_uri` must be set: neither is
    /// `error.NoKeySource`.
    pub fn init(gpa: std.mem.Allocator, fetcher: Fetcher, options: ProviderOptions) error{NoKeySource}!Provider {
        if (options.issuer == null and options.jwks_uri == null) return error.NoKeySource;
        return .{ .gpa = gpa, .fetcher = fetcher, .options = options };
    }

    fn keySourceOptions(p: *const Provider) KeySourceOptions {
        return .{ .allow_plain_http = p.options.allow_plain_http };
    }

    pub fn deinit(p: *Provider) void {
        if (p.metadata) |*m| m.deinit();
        if (p.jwks) |*s| s.deinit();
        p.* = undefined;
    }

    /// Fetch the JWKS now (running discovery first, once, for
    /// issuer-configured providers) and swap it in. Records the attempt for
    /// rate-limiting whether it succeeds or fails; the old set stays in
    /// place on failure.
    pub fn refresh(p: *Provider, now_s: i64) RefreshError!void {
        p.refreshInner(now_s) catch |err| {
            p.last_refresh_err = if (err == error.OutOfMemory) null else err;
            return err;
        };
        p.last_refresh_err = null;
    }

    fn refreshInner(p: *Provider, now_s: i64) RefreshError!void {
        const at = p.intervalNow(now_s);
        p.last_attempt_s = at;
        const jwks_uri = p.options.jwks_uri orelse blk: {
            if (p.metadata == null) {
                // `init` guarantees issuer when jwks_uri is null; `options` is
                // public though, so check rather than `.?`.
                const issuer = p.options.issuer orelse return error.NoKeySource;
                p.metadata = discoverWith(p.gpa, p.fetcher, issuer, p.keySourceOptions()) catch |err|
                    switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.InsecureKeySource => return error.InsecureKeySource,
                        else => return error.DiscoveryFailed,
                    };
            }
            break :blk p.metadata.?.jwks_uri;
        };
        const fresh = fetchJwksWith(p.gpa, p.fetcher, jwks_uri, p.keySourceOptions()) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InsecureKeySource => return error.InsecureKeySource,
            else => return error.JwksFetchFailed,
        };
        if (p.jwks) |*old| old.deinit();
        p.jwks = fresh;
        p.fetched_at_s = at;
    }

    /// The turnkey call: ensure the JWKS is loaded and fresh (lazy first
    /// fetch; re-fetch past `ttl_s`), parse the token, resolve its key from
    /// the cached set — refreshing once (rate-limited) when the `kid` is
    /// unknown, i.e. on key rotation — then run the P2-P4 signature check
    /// and `validateClaims` with the issuer injected (see `ClaimOptions`).
    /// Returns the verified token (caller `deinit`s) or a typed error;
    /// nothing about a failed token is trusted.
    pub fn verify(
        p: *Provider,
        gpa: std.mem.Allocator,
        token: []const u8,
        now_s: i64,
        claim_opts: ClaimOptions,
    ) Error!ParsedToken {
        if (p.jwks == null or intervalPassed(p.fetched_at_s, p.intervalNow(now_s), p.options.ttl_s)) {
            // The last attempt failed: no network until the window is over,
            // and no stale keys either -- the same error (fail closed).
            if (p.last_refresh_err) |failed| if (!p.refreshAllowed(now_s)) return failed;
            try p.refresh(now_s);
        }

        var parsed = try parse(gpa, token);
        errdefer parsed.deinit();

        var jwk = p.jwks.?.selectKey(parsed.header);
        if (jwk == null and p.refreshAllowed(now_s)) {
            // Unknown kid — plausibly a rotation we haven't seen. One
            // bounded re-fetch; a bogus-kid flood is absorbed by the rate
            // limit and fails below without touching the network.
            try p.refresh(now_s);
            jwk = p.jwks.?.selectKey(parsed.header);
        }
        const resolved = jwk orelse return error.NoMatchingKey;
        try verifySignature(&parsed, resolved.key);

        // Resolve the mandatory issuer policy. `.provider` (the default) uses
        // the discovered/configured issuer, and fails closed when there is
        // none — issuer validation is never silently skipped.
        const issuer_policy: IssuerPolicy = switch (claim_opts.issuer) {
            .required => |s| .{ .required = s },
            .any => .any,
            .provider => blk: {
                const iss = if (p.metadata) |m| m.issuer else p.options.issuer;
                break :blk .{ .required = iss orelse return error.IssuerNotConfigured };
            },
        };
        try validateClaims(parsed.claims, .{
            .now_s = now_s,
            .leeway_s = claim_opts.leeway_s,
            .issuer = issuer_policy,
            .audience = claim_opts.audience,
            .require_exp = claim_opts.require_exp,
            .reject_future_iat = claim_opts.reject_future_iat,
        });
        return parsed;
    }

    fn refreshAllowed(p: *const Provider, now_s: i64) bool {
        const last = p.last_attempt_s orelse return true;
        return intervalPassed(last, p.intervalNow(now_s), p.options.min_refresh_interval_s);
    }

    /// Now on the interval timeline: `interval_clock`, else the caller's `now_s`.
    fn intervalNow(p: *const Provider, now_s: i64) i64 {
        const c = p.options.interval_clock orelse return now_s;
        return c.now();
    }

    /// `interval_s` has passed since `since_s` -- or the clock went back
    /// past `since_s`, which says nothing about how much time passed; the
    /// refresh then re-bases the mark on the new timeline (see the type doc).
    fn intervalPassed(since_s: i64, now_s: i64, interval_s: u32) bool {
        return now_s < since_s or now_s -| since_s >= @as(i64, interval_s);
    }
};

// ── Part 6: RFC 6750 Bearer resource-server middleware ───────────────────────
//
// A `router.Middleware` that turns a `Provider` into a route guard. The wire
// contract mirrors the aaa-gate sibling: a denied request is answered here
// (401/403 + `WWW-Authenticate`) and the chain is short-circuited (the handler
// never runs); an admitted request carries an `Identity` on `ctx.data` for the
// duration of the inner chain, then `ctx.data` is restored.

/// Wall-clock source giving `now_s` (Unix epoch seconds) to `Provider.verify`
/// — injected so tests are deterministic, mirroring the module's caller-clock
/// rule. Only the default `.system` clock ever touches the OS.
pub const Clock = struct {
    ctx: ?*anyopaque = null,
    nowFn: *const fn (?*anyopaque) i64,

    /// The OS wall clock (`std.time.timestamp`). The production default.
    pub const system: Clock = .{ .nowFn = systemNowS };
    /// Seconds since boot, counting suspend, never stepped (Linux
    /// CLOCK_BOOTTIME; CLOCK_MONOTONIC on other POSIX systems,
    /// QueryPerformanceCounter on Windows). An interval clock, not a date:
    /// for `Provider.ProviderOptions.interval_clock`, never for claims.
    pub const boot: Clock = .{ .nowFn = bootNowS };

    pub fn now(c: Clock) i64 {
        return c.nowFn(c.ctx);
    }
};

fn systemNowS(_: ?*anyopaque) i64 {
    // Wall clock (Unix epoch seconds), floored.
    return clock_lib.realtimeS();
}

fn bootNowS(_: ?*anyopaque) i64 {
    switch (builtin.os.tag) {
        .windows => {
            var qpf: std.os.windows.LARGE_INTEGER = undefined;
            var qpc: std.os.windows.LARGE_INTEGER = undefined;
            if (!std.os.windows.ntdll.RtlQueryPerformanceFrequency(&qpf).toBool()) return 0;
            if (!std.os.windows.ntdll.RtlQueryPerformanceCounter(&qpc).toBool()) return 0;
            const freq: u64 = @bitCast(qpf);
            const count: u64 = @bitCast(qpc);
            return @intCast(count / freq);
        },
        else => {
            // Suspend counts: a TTL is about time passing, and a machine
            // that slept an hour holds an hour-old key set.
            const id: std.posix.clockid_t = if (builtin.os.tag == .linux) .BOOTTIME else .MONOTONIC;
            var ts: std.posix.timespec = undefined;
            if (std.posix.errno(std.posix.system.clock_gettime(id, &ts)) != .SUCCESS) return 0;
            return @intCast(ts.sec);
        },
    }
}

/// Serialization seam for the `Provider` under a multi-threaded server.
///
/// `Provider` keeps one mutable JWKS cache and is **not** internally
/// synchronized (see its docs). `http.Server` serves from several connection
/// threads, so `ResourceServer.middleware` calls `Provider.verify` under this
/// lock. It is a *blocking* lock, not a spinlock: `verify` may, rarely, refresh
/// the JWKS over the network while holding it (TTL expiry / key rotation), so a
/// spin would burn a core for the duration of a fetch.
///
/// The default `.none` is a no-op — correct for a single-threaded server or
/// when the caller synchronizes the `Provider` some other way. For the default
/// threaded `http.Server`, plug a `std.Io.Mutex` in, e.g.:
///
/// ```zig
/// const IoLock = struct {
///     io: std.Io,
///     mutex: std.Io.Mutex = .init,
///     fn lock(c: ?*anyopaque) void {
///         const l: *IoLock = @ptrCast(@alignCast(c.?));
///         l.mutex.lockUncancelable(l.io);
///     }
///     fn unlock(c: ?*anyopaque) void {
///         const l: *IoLock = @ptrCast(@alignCast(c.?));
///         l.mutex.unlock(l.io);
///     }
/// };
/// var mu: IoLock = .{ .io = io };
/// const lock: jwt.Lock = .{ .ctx = &mu, .lockFn = IoLock.lock, .unlockFn = IoLock.unlock };
/// ```
pub const Lock = struct {
    ctx: ?*anyopaque = null,
    lockFn: *const fn (?*anyopaque) void = noop,
    unlockFn: *const fn (?*anyopaque) void = noop,

    /// No synchronization (single-threaded / caller-synchronized Provider).
    pub const none: Lock = .{};

    fn noop(_: ?*anyopaque) void {}
    fn acquire(l: Lock) void {
        l.lockFn(l.ctx);
    }
    fn release(l: Lock) void {
        l.unlockFn(l.ctx);
    }
};

/// Which methods require a valid token.
pub const Protect = enum {
    /// Every method is gated (the default — secure by default). Register
    /// `cors` before this middleware so browser preflights (which cannot carry
    /// Authorization) are answered before they would 401.
    all,
    /// Only mutations (POST/PUT/PATCH/DELETE) are gated; GET/HEAD/OPTIONS stay
    /// open (no token, no `Identity`).
    mutations,

    /// Whether a request with method `m` needs a token.
    pub fn covers(p: Protect, m: http.Method) bool {
        return p == .all or resourceMethodMutating(m);
    }
};

/// What the middleware attaches to `ctx.data` for admitted requests. It
/// borrows the verified `ParsedToken` on the middleware's stack frame — valid
/// only for the inner chain + handler call; do not retain it past the handler.
pub const Identity = struct {
    /// The verified token. Its claims are trustworthy: signature checked
    /// against the JWKS and `exp`/`nbf`/`iss`/`aud` validated per `claim_opts`.
    token: *const ParsedToken,

    /// The `sub` (subject) claim, or null when the token omits it.
    pub fn subject(id: Identity) ?[]const u8 {
        return id.token.claims.sub;
    }

    /// The full verified claim set (registered fields + `claim*` accessors).
    pub fn claims(id: Identity) Claims {
        return id.token.claims;
    }

    /// Iterate the granted scopes — the space-delimited `scope` claim
    /// (RFC 8693 §4.2 / OAuth2 RFC 6749 §3.3). Empty when `scope` is absent.
    pub fn scopes(id: Identity) ScopeIter {
        return .{ .rest = id.token.claims.claimStr("scope") orelse "" };
    }

    /// Whether the granted scopes include `want` (exact token match). Checks
    /// both the `scope` string and the `scp` claim — see `scopeGranted`.
    pub fn hasScope(id: Identity, want: []const u8) bool {
        return scopeGranted(id.token.claims, want);
    }
};

/// Splits a `scope` claim value into individual scope tokens on ASCII space
/// (RFC 6749 §3.3 uses one SP; runs and surrounding SP are tolerated).
pub const ScopeIter = struct {
    rest: []const u8,

    pub fn next(it: *ScopeIter) ?[]const u8 {
        while (it.rest.len > 0 and it.rest[0] == ' ') it.rest = it.rest[1..];
        if (it.rest.len == 0) return null;
        const end = std.mem.findScalar(u8, it.rest, ' ') orelse it.rest.len;
        const tok = it.rest[0..end];
        it.rest = it.rest[end..];
        return tok;
    }
};

/// Whether `claims` grants the scope `want`. An access token may carry its
/// authorized scopes two ways, and both are checked (case-sensitive, exact
/// token match):
///   * `scope` — the space-delimited string of RFC 6749 §3.3 / RFC 8693 §4.2,
///     the representation RFC 9068 §2.2.3 prescribes for `at+jwt`; and
///   * `scp`   — used by some issuers (notably Microsoft identity platform)
///     and appearing in RFC 9068's own examples; either a JSON array of
///     strings or a single space-delimited string.
/// An empty `want` never matches.
pub fn scopeGranted(claims: Claims, want: []const u8) bool {
    if (want.len == 0) return false;
    if (claims.claimStr("scope")) |s| {
        var it: ScopeIter = .{ .rest = s };
        while (it.next()) |tok| if (std.mem.eql(u8, tok, want)) return true;
    }
    if (claims.claim("scp")) |v| switch (v) {
        .array => |arr| for (arr.items) |el| switch (el) {
            .string => |es| if (std.mem.eql(u8, es, want)) return true,
            else => {},
        },
        .string => |s| {
            var it: ScopeIter = .{ .rest = s };
            while (it.next()) |tok| if (std.mem.eql(u8, tok, want)) return true;
        },
        else => {},
    };
    return false;
}

/// Raised by the `require*Scope*` helpers when the granted scopes do not
/// satisfy the policy. Maps to RFC 6750 §3.1 `insufficient_scope` (HTTP 403).
pub const ScopeError = error{InsufficientScope};

/// Require the single scope `want` (RFC 6750 §3.1).
pub fn requireScope(claims: Claims, want: []const u8) ScopeError!void {
    if (!scopeGranted(claims, want)) return error.InsufficientScope;
}

/// Require EVERY scope in `wants` (conjunction). An empty `wants` is a no-op
/// (no scope constraint) — a granted scope set is unordered (RFC 6749 §3.3).
pub fn requireAllScopes(claims: Claims, wants: []const []const u8) ScopeError!void {
    for (wants) |w| if (!scopeGranted(claims, w)) return error.InsufficientScope;
}

/// Require AT LEAST ONE scope in `wants` (disjunction). An empty `wants` is a
/// no-op (no scope constraint), matching `requireAllScopes`.
pub fn requireAnyScope(claims: Claims, wants: []const []const u8) ScopeError!void {
    if (wants.len == 0) return;
    for (wants) |w| if (scopeGranted(claims, w)) return;
    return error.InsufficientScope;
}

/// Retrieve the `Identity` a `ResourceServer` attached, or null (out-of-scope
/// method, or no such middleware ran). Only valid inside the middleware's inner
/// chain. Read from this module's own typed `router.Ctx` slot, so another
/// identity-attaching middleware (e.g. aaa-gate) stacked on the same routes
/// neither overwrites nor is mistaken for it.
pub fn identityOf(ctx: *const router.Ctx) ?*Identity {
    return ctx.getTyped(Identity);
}

/// A `router.Middleware` enforcing a JWT Bearer policy backed by a `Provider`.
/// Precomputes its `WWW-Authenticate` challenge strings at `init` (they must be
/// stable memory — `router`'s response writer stores header slices, it does not
/// copy them). The `ResourceServer` and its `Provider` must outlive the Router,
/// at stable addresses (the middleware's `state` points at the ResourceServer).
pub const ResourceServer = struct {
    gpa: std.mem.Allocator,
    provider: *Provider,
    claim_opts: Provider.ClaimOptions,
    protect: Protect,
    clock: Clock,
    lock: Lock,
    /// Required scopes (conjunction — every one must be present), gpa-owned.
    required_scopes: [][]const u8,
    /// `WWW-Authenticate` for a missing/malformed credential (bare `Bearer`,
    /// no `error=` — RFC 6750 §3), gpa-owned.
    challenge_missing: []const u8,
    /// `WWW-Authenticate` for a present-but-rejected token
    /// (`error="invalid_token"`), gpa-owned.
    challenge_invalid: []const u8,
    /// `WWW-Authenticate` for a missing scope
    /// (`error="insufficient_scope", scope="…"`); null when no scope is
    /// required. gpa-owned.
    challenge_scope: ?[]const u8,

    pub const Options = struct {
        /// The verifier backing the guard. Must outlive the Router. A
        /// `Provider` refreshes (mutates) its key set, so under a threaded
        /// server `lock` below MUST be a real mutex; `.none` is only for a
        /// single-threaded server.
        provider: *Provider,
        /// Claim policy handed to `Provider.verify`. REQUIRED — no default:
        /// `Provider.ClaimOptions.audience` must be set (`.required = "…"` to
        /// bind tokens to this resource server per RFC 8725 §3.9, or a
        /// conscious `.any`). Issuer is enforced automatically for
        /// issuer-configured providers.
        claim_opts: Provider.ClaimOptions,
        /// Scopes every in-scope request must carry (ALL required). Empty ⇒
        /// authenticate only, no scope check.
        required_scopes: []const []const u8 = &.{},
        /// Which methods require a token.
        protect: Protect = .all,
        /// Wall clock for `now_s`. Injected for tests; `.system` in production.
        clock: Clock = .system,
        /// Serialization for the Provider cache under a threaded server (see
        /// `Lock`). Default `.none` = single-threaded / externally synced.
        lock: Lock = .none,
        /// Optional protection-space label placed in the challenge
        /// (`Bearer realm="…"`). Must not contain '"', CR, LF or NUL.
        realm: ?[]const u8 = null,
    };

    pub const InitError = error{ OutOfMemory, InvalidRealm };

    pub fn init(gpa: std.mem.Allocator, options: ResourceServer.Options) InitError!ResourceServer {
        if (options.realm) |r| try validateRealm(r);

        // Precompute the challenge strings via the shared helpers, gpa-owned
        // for the Guard's whole lifetime (not merely because `setHeader`
        // needs them to survive a call — it copies its bytes at call time —
        // but because `challengeFor` hands the same precomputed string back
        // on every denial, so it needs to outlive many calls, across many
        // requests).
        const challenge_missing = try allocBearerChallenge(gpa, .{ .realm = options.realm });
        errdefer gpa.free(challenge_missing);
        const challenge_invalid = try allocBearerChallenge(gpa, .{
            .realm = options.realm,
            .error_code = "invalid_token",
        });
        errdefer gpa.free(challenge_invalid);

        // Own the required scopes (the config slice may be transient) and, if
        // any, precompute the space-joined insufficient-scope challenge.
        const scopes = try dupeScopeList(gpa, options.required_scopes);
        errdefer freeScopeList(gpa, scopes);

        const challenge_scope: ?[]const u8 = if (options.required_scopes.len == 0)
            null
        else
            try allocBearerChallenge(gpa, .{
                .realm = options.realm,
                .error_code = "insufficient_scope",
                .scopes = options.required_scopes,
            });

        return .{
            .gpa = gpa,
            .provider = options.provider,
            .claim_opts = options.claim_opts,
            .protect = options.protect,
            .clock = options.clock,
            .lock = options.lock,
            .required_scopes = scopes,
            .challenge_missing = challenge_missing,
            .challenge_invalid = challenge_invalid,
            .challenge_scope = challenge_scope,
        };
    }

    pub fn deinit(rs: *ResourceServer) void {
        for (rs.required_scopes) |s| rs.gpa.free(s);
        rs.gpa.free(rs.required_scopes);
        rs.gpa.free(rs.challenge_missing);
        rs.gpa.free(rs.challenge_invalid);
        if (rs.challenge_scope) |c| rs.gpa.free(c);
        rs.* = undefined;
    }

    /// A `router.Middleware` enforcing this policy (`state` = the
    /// ResourceServer). Register it once, before routes.
    pub fn middleware(rs: *ResourceServer) router.Middleware {
        return .{ .state = rs, .run = middlewareRun };
    }
};

fn resourceMethodMutating(m: http.Method) bool {
    return switch (m) {
        .post, .put, .delete, .patch => true,
        // RFC 9110 §9.2.1: TRACE is safe. CONNECT opens a tunnel and an
        // extension method's semantics are unknown: both fail closed. QUERY is
        // safe too (RFC 10008 §2), but was an extension method here and stays
        // gated: opening it is not for an update to do unasked.
        .connect, .query, .other => true,
        .get, .head, .options, .trace => false,
    };
}

/// The bearer token of the request, or null when the Authorization header is
/// absent, uses another scheme, or is malformed. Never panics; scheme match is
/// case-insensitive (RFC 9110), surrounding whitespace tolerated.
fn resourceBearerToken(req: *const http.Server.Request) ?[]const u8 {
    const auth = req.header("authorization") orelse return null;
    const value = std.mem.trim(u8, auth, " \t");
    if (value.len < "Bearer ".len) return null;
    if (!std.ascii.eqlIgnoreCase(value[0..6], "Bearer")) return null;
    if (value[6] != ' ') return null;
    const tok = std.mem.trim(u8, value[7..], " \t");
    if (tok.len == 0) return null;
    return tok;
}

/// Human-readable reason for the 401 body — the `WWW-Authenticate` header
/// carries only the RFC 6750 error *code*; the specific cause goes in the body
/// (written through the response writer, which copies, so a transient string is
/// fine here). Nothing token-derived is echoed.
fn resourceInvalidReason(err: anyerror) []const u8 {
    return switch (err) {
        error.Expired => "token expired",
        error.NotYetValid => "token not yet valid",
        error.IssuedInFuture => "token issued in the future",
        error.IssuerMismatch => "issuer mismatch",
        error.AudienceMismatch => "audience mismatch",
        error.MissingExp => "token missing exp",
        error.BadSignature => "bad signature",
        error.UnsecuredToken => "unsecured token rejected",
        error.AlgKeyMismatch, error.UnsupportedAlg => "unsupported algorithm",
        error.NoMatchingKey => "no matching key",
        error.IssuerNotConfigured => "issuer not configured",
        error.DiscoveryFailed, error.JwksFetchFailed => "key set unavailable",
        error.MalformedToken, error.InvalidBase64, error.InvalidJson, error.NotAnObject => "malformed token",
        else => "invalid token",
    };
}

fn resourceDeny(
    ctx: *router.Ctx,
    status: u16,
    challenge: []const u8,
    body: []const u8,
) anyerror!void {
    ctx.res.setStatus(status);
    try ctx.res.setHeader("WWW-Authenticate", challenge);
    try ctx.res.setHeader("Content-Type", "text/plain");
    try ctx.res.writeAll(body);
}

fn middlewareRun(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const rs: *ResourceServer = @ptrCast(@alignCast(state.?));

    if (!rs.protect.covers(ctx.req.method)) return next.run(ctx);

    const token = resourceBearerToken(ctx.req) orelse
        return resourceDeny(ctx, 401, rs.challenge_missing, "Unauthorized\n");

    const now_s = rs.clock.now();
    rs.lock.acquire();
    const verify_result = rs.provider.verify(rs.gpa, token, now_s, rs.claim_opts);
    rs.lock.release();

    var verified = verify_result catch |err| {
        // Provider.verify only fails the request — it never leaks a token.
        // OOM is a server fault (500), not an auth failure: propagate it.
        if (err == error.OutOfMemory) return err;
        return resourceDeny(ctx, 401, rs.challenge_invalid, resourceInvalidReason(err));
    };
    defer verified.deinit();

    var ident: Identity = .{ .token = &verified };
    for (rs.required_scopes) |need| {
        if (!ident.hasScope(need))
            return resourceDeny(ctx, 403, rs.challenge_scope.?, "Insufficient scope\n");
    }

    const saved = ctx.data;
    ctx.data = &ident;
    defer ctx.data = saved;
    const saved_typed = try ctx.setTyped(Identity, &ident);
    defer _ = ctx.setTyped(Identity, saved_typed) catch {};
    return next.run(ctx);
}

// ── Part 6b: framework-agnostic Bearer guard + WWW-Authenticate helper ───────
//
// `ResourceServer` above is the `router`-native middleware. `Guard` is the SAME
// RFC 6750 + RFC 9068 policy without a web framework: `authenticate(req)`
// returns a validated `AuthContext` or a structured `AuthError` the caller maps
// to 401/403 with `challengeFor`. Both wrap the exact same `Provider.verify` and
// scope/challenge helpers — no signature verification is duplicated.

/// RFC 6750 §3 `WWW-Authenticate: Bearer` challenge parameters.
pub const BearerChallengeParams = struct {
    /// Optional protection-space label (`realm="…"`). Callers building the
    /// header directly must ensure it contains no '"', CR, LF or NUL;
    /// `Guard.init`/`ResourceServer.init` validate it (`error.InvalidRealm`).
    realm: ?[]const u8 = null,
    /// RFC 6750 §3.1 error code (`"invalid_token"`, `"insufficient_scope"`, …),
    /// or null for the bare challenge returned when NO credential was supplied.
    error_code: ?[]const u8 = null,
    /// Scopes advertised as `scope="a b c"` — space-joined and emitted ONLY
    /// when non-empty (i.e. alongside `insufficient_scope`, RFC 6750 §3.1).
    scopes: []const []const u8 = &.{},
};

/// Write an RFC 6750 §3 `WWW-Authenticate: Bearer …` header *value* to `w` —
/// the header-value helper a resource server uses for its 401/403 challenges.
/// `Guard` and `ResourceServer` precompute their challenge strings with it.
///
/// Grammar (RFC 7235 §2.1): `challenge = auth-scheme [ 1*SP ( token68 /
/// #auth-param ) ]`. `#auth-param` is a **comma**-delimited list (RFC 7230
/// §7), which is also the form of RFC 6750 §3's own example
/// (`Bearer realm="example", error="invalid_token", …`): one space after the
/// scheme, then `", "` between parameters. Space-separated parameters are
/// malformed — a conforming `1#challenge` parser splitting on commas would
/// read the tail as a second challenge with a bogus auth-scheme.
pub fn writeBearerChallenge(w: *Writer, p: BearerChallengeParams) Writer.Error!void {
    try w.writeAll("Bearer");
    var wrote_param = false;
    if (p.realm) |r| {
        try writeAuthParamSep(w, &wrote_param);
        try w.writeAll("realm=\"");
        try w.writeAll(r);
        try w.writeByte('"');
    }
    if (p.error_code) |code| {
        try writeAuthParamSep(w, &wrote_param);
        try w.writeAll("error=\"");
        try w.writeAll(code);
        try w.writeByte('"');
    }
    if (p.scopes.len != 0) {
        try writeAuthParamSep(w, &wrote_param);
        try w.writeAll("scope=\"");
        for (p.scopes, 0..) |s, i| {
            if (i != 0) try w.writeByte(' ');
            try w.writeAll(s);
        }
        try w.writeByte('"');
    }
}

/// The `auth-scheme`→first-param separator is SP; every later one is `", "`
/// (RFC 7235 §2.1 + RFC 7230 §7 list syntax).
fn writeAuthParamSep(w: *Writer, wrote_param: *bool) Writer.Error!void {
    try w.writeAll(if (wrote_param.*) ", " else " ");
    wrote_param.* = true;
}

fn allocBearerChallenge(gpa: std.mem.Allocator, p: BearerChallengeParams) error{OutOfMemory}![]const u8 {
    var aw: Writer.Allocating = .init(gpa);
    defer aw.deinit();
    writeBearerChallenge(&aw.writer, p) catch |err| switch (err) {
        error.WriteFailed => return error.OutOfMemory, // Allocating writer: alloc failure
    };
    return aw.toOwnedSlice();
}

/// A realm string is embedded verbatim in a `"…"`-quoted header parameter, so
/// it must not carry a character that would break out of the quoting.
fn validateRealm(realm: []const u8) error{InvalidRealm}!void {
    for (realm) |c| if (c == '"' or c == '\r' or c == '\n' or c == 0) return error.InvalidRealm;
}

/// Deep-copy a (possibly transient) scope list so a guard can outlive the
/// caller's config slice. Frees partial work on OOM.
fn dupeScopeList(gpa: std.mem.Allocator, scopes: []const []const u8) error{OutOfMemory}![][]const u8 {
    const out = try gpa.alloc([]const u8, scopes.len);
    errdefer gpa.free(out);
    var owned: usize = 0;
    errdefer for (out[0..owned]) |s| gpa.free(s);
    for (scopes, 0..) |s, i| {
        out[i] = try gpa.dupe(u8, s);
        owned = i + 1;
    }
    return out;
}

fn freeScopeList(gpa: std.mem.Allocator, scopes: [][]const u8) void {
    for (scopes) |s| gpa.free(s);
    gpa.free(scopes);
}

/// The outcome of `Guard.authenticate` on failure. `authStatus` maps each to
/// its RFC 6750 §3.1 HTTP status; `Guard.challengeFor` to its challenge string.
pub const AuthError = error{
    /// No Authorization header, a non-Bearer scheme, or an empty token —
    /// RFC 6750 §3: answer 401 with the bare `Bearer` challenge (no `error=`).
    MissingToken,
    /// A Bearer token was present but failed signature/claim validation or the
    /// `at+jwt` typ policy — RFC 6750 §3.1 `invalid_token` (401).
    InvalidToken,
    /// The token is valid but lacks a required scope — RFC 6750 §3.1
    /// `insufficient_scope` (403).
    InsufficientScope,
    /// Server-side allocation failure — NOT an authentication decision. Map to
    /// 500 and send no `WWW-Authenticate`.
    OutOfMemory,
};

/// The RFC 6750 §3.1 HTTP status for an `AuthError` (`OutOfMemory` ⇒ 500, a
/// server fault rather than an auth denial).
pub fn authStatus(err: AuthError) u16 {
    return switch (err) {
        error.MissingToken, error.InvalidToken => 401,
        error.InsufficientScope => 403,
        error.OutOfMemory => 500,
    };
}

/// The validated principal `Guard.authenticate` returns. It OWNS the verified
/// token (unlike the middleware's borrowed `Identity`); call `deinit` when the
/// request is done. Every claim it exposes is trustworthy: the signature was
/// checked against the JWKS and `exp`/`nbf`/`iss`/`aud` validated.
pub const AuthContext = struct {
    token: ParsedToken,

    pub fn deinit(self: *AuthContext) void {
        self.token.deinit();
    }

    /// The `sub` (subject) claim, or null when absent.
    pub fn subject(self: *const AuthContext) ?[]const u8 {
        return self.token.claims.sub;
    }

    /// The full verified claim set.
    pub fn claims(self: *const AuthContext) Claims {
        return self.token.claims;
    }

    /// Whether the granted scopes include `want` (`scope` or `scp`).
    pub fn hasScope(self: *const AuthContext, want: []const u8) bool {
        return scopeGranted(self.token.claims, want);
    }

    /// Iterate the space-delimited `scope` claim (see `ScopeIter`).
    pub fn scopes(self: *const AuthContext) ScopeIter {
        return .{ .rest = self.token.claims.claimStr("scope") orelse "" };
    }
};

/// RFC 9068 §2.1: the `at+jwt` (or media-type `application/at+jwt`) header
/// `typ`, matched case-insensitively.
fn isAtJwtTyp(typ: ?[]const u8) bool {
    const t = typ orelse return false;
    return std.ascii.eqlIgnoreCase(t, "at+jwt") or
        std.ascii.eqlIgnoreCase(t, "application/at+jwt");
}

/// `Provider.verify` over a caller-held set: parse → select the key (`kid`,
/// or the single usable key) → signature → claims. Nothing is fetched, so
/// an unknown `kid` is `NoMatchingKey` at once. `claim_opts.issuer` must not
/// be `.provider` (`Guard.init` refuses that combination).
fn verifyWithStaticJwks(
    gpa: std.mem.Allocator,
    jwks: *const JwkSet,
    token: []const u8,
    now_s: i64,
    claim_opts: Provider.ClaimOptions,
) Provider.Error!ParsedToken {
    var parsed = try parse(gpa, token);
    errdefer parsed.deinit();
    const resolved = jwks.selectKey(parsed.header) orelse return error.NoMatchingKey;
    try verifySignature(&parsed, resolved.key);
    const issuer_policy: IssuerPolicy = switch (claim_opts.issuer) {
        .required => |s| .{ .required = s },
        .any => .any,
        .provider => return error.IssuerNotConfigured,
    };
    try validateClaims(parsed.claims, .{
        .now_s = now_s,
        .leeway_s = claim_opts.leeway_s,
        .issuer = issuer_policy,
        .audience = claim_opts.audience,
        .require_exp = claim_opts.require_exp,
        .reject_future_iat = claim_opts.reject_future_iat,
    });
    return parsed;
}

/// A framework-agnostic RFC 6750 Bearer + RFC 9068 access-token guard over a
/// `Provider` or a static `JwkSet` (`Options.jwks`). Configure it once (it precomputes its `WWW-Authenticate`
/// challenge strings at `init` — stable memory the caller may hand to any
/// response writer) and call `authenticate` per request. The `Guard` and its
/// `Provider` must outlive every in-flight request, at stable addresses.
pub const Guard = struct {
    gpa: std.mem.Allocator,
    source: KeySource,
    claim_opts: Provider.ClaimOptions,
    /// Scopes every request must carry (conjunction — ALL required), gpa-owned.
    required_scopes: [][]const u8,
    /// Enforce RFC 9068 §2.1 `typ: at+jwt` on the JOSE header.
    require_at_jwt_typ: bool,
    clock: Clock,
    lock: Lock,
    challenge_missing: []const u8,
    challenge_invalid: []const u8,
    challenge_scope: ?[]const u8,

    /// Where the guard's verification keys come from.
    pub const KeySource = union(enum) {
        /// A fetching, caching JWKS `Provider` (OIDC discovery or a
        /// `jwks_uri`).
        provider: *Provider,
        /// A caller-held set — keys from the server's own configuration, the
        /// common small-deployment case. Read-only here: nothing is fetched.
        jwks: *const JwkSet,
    };

    pub const Options = struct {
        /// The verifier backing the guard. Must outlive every request.
        /// Exactly one of `provider` and `jwks` is set. A `Provider` mutates
        /// its key set on refresh and is not thread-safe: if `authenticate`
        /// runs on several threads, `lock` below MUST be a real mutex.
        provider: ?*Provider = null,
        /// A static key set instead of a `Provider` (2026-09-28, requested
        /// by the web-server consumer): a resource server whose keys come from its own
        /// configuration gets the same Bearer extraction, `at+jwt` check,
        /// scope policy and RFC 6750 challenges without a fake fetcher.
        /// Must outlive every request. `claim_opts.issuer` must then be
        /// `.required` or `.any` — there is no provider issuer to default to,
        /// so `.provider` fails `init` with `error.IssuerNotConfigured`.
        jwks: ?*const JwkSet = null,
        /// Claim policy handed to `Provider.verify`. REQUIRED — `audience`
        /// has no default (`.required = "…"` to bind tokens to this resource
        /// server per RFC 8725 §3.9, or a conscious `.any`).
        claim_opts: Provider.ClaimOptions,
        /// Scopes every request must carry (ALL required). Empty ⇒ authenticate
        /// only, no scope check.
        required_scopes: []const []const u8 = &.{},
        /// Enforce RFC 9068 §2.1 `typ: at+jwt`. Off by default (many issuers
        /// still omit it); turn on for RFC 9068 access tokens.
        require_at_jwt_typ: bool = false,
        /// Wall clock for `now_s`. Injected for tests; `.system` in production.
        clock: Clock = .system,
        /// Serialization for the Provider cache under a threaded server (see
        /// `Lock`). Default `.none` = single-threaded / externally synced.
        lock: Lock = .none,
        /// Optional protection-space label placed in the challenge
        /// (`Bearer realm="…"`). Must not contain '"', CR, LF or NUL.
        realm: ?[]const u8 = null,
    };

    pub const InitError = error{
        OutOfMemory,
        InvalidRealm,
        /// Neither or both of `Options.provider` and `Options.jwks` set.
        InvalidKeySource,
        /// `Options.jwks` with `claim_opts.issuer == .provider`: a static
        /// set has no issuer to enforce. Pin `.required` or opt out `.any`.
        IssuerNotConfigured,
    };

    pub fn init(gpa: std.mem.Allocator, options: Guard.Options) InitError!Guard {
        if (options.realm) |r| try validateRealm(r);
        const source: KeySource = if (options.provider) |p| blk: {
            if (options.jwks != null) return error.InvalidKeySource;
            break :blk .{ .provider = p };
        } else if (options.jwks) |j| blk: {
            if (options.claim_opts.issuer == .provider) return error.IssuerNotConfigured;
            break :blk .{ .jwks = j };
        } else return error.InvalidKeySource;

        const challenge_missing = try allocBearerChallenge(gpa, .{ .realm = options.realm });
        errdefer gpa.free(challenge_missing);
        const challenge_invalid = try allocBearerChallenge(gpa, .{
            .realm = options.realm,
            .error_code = "invalid_token",
        });
        errdefer gpa.free(challenge_invalid);

        const scopes = try dupeScopeList(gpa, options.required_scopes);
        errdefer freeScopeList(gpa, scopes);

        const challenge_scope: ?[]const u8 = if (options.required_scopes.len == 0)
            null
        else
            try allocBearerChallenge(gpa, .{
                .realm = options.realm,
                .error_code = "insufficient_scope",
                .scopes = options.required_scopes,
            });

        return .{
            .gpa = gpa,
            .source = source,
            .claim_opts = options.claim_opts,
            .required_scopes = scopes,
            .require_at_jwt_typ = options.require_at_jwt_typ,
            .clock = options.clock,
            .lock = options.lock,
            .challenge_missing = challenge_missing,
            .challenge_invalid = challenge_invalid,
            .challenge_scope = challenge_scope,
        };
    }

    pub fn deinit(g: *Guard) void {
        freeScopeList(g.gpa, g.required_scopes);
        g.gpa.free(g.challenge_missing);
        g.gpa.free(g.challenge_invalid);
        if (g.challenge_scope) |c| g.gpa.free(c);
        g.* = undefined;
    }

    /// Validate the request's Bearer access token against the full policy and
    /// return the principal, or a structured `AuthError`. The steps, in order:
    /// extract the `Bearer` credential (RFC 6750 §2.1) → `Provider.verify`
    /// (signature + `exp`/`nbf`/`iat`/`iss`/`aud`) → optional RFC 9068 `at+jwt`
    /// typ → required scopes. `tok_gpa` allocates the returned `AuthContext`
    /// (deinit it when done); `OutOfMemory` is a server fault, not a denial.
    pub fn authenticate(
        g: *Guard,
        tok_gpa: std.mem.Allocator,
        req: *const http.Server.Request,
    ) AuthError!AuthContext {
        const token = resourceBearerToken(req) orelse return error.MissingToken;
        var ctx = try g.verifyToken(tok_gpa, token);
        errdefer ctx.deinit();
        try requireAllScopes(ctx.claims(), g.required_scopes);
        return ctx;
    }

    /// `authenticate` without the request and without the scopes: a token the
    /// caller took from elsewhere (`dpop.Guard`: another scheme) is checked for
    /// signature, claims and `at+jwt`. Fails with `InvalidToken` or
    /// `OutOfMemory` only.
    pub fn verifyToken(g: *Guard, tok_gpa: std.mem.Allocator, token: []const u8) AuthError!AuthContext {
        const now_s = g.clock.now();
        const verify_result = switch (g.source) {
            .provider => |p| blk: {
                g.lock.acquire();
                defer g.lock.release();
                break :blk p.verify(tok_gpa, token, now_s, g.claim_opts);
            },
            .jwks => |j| verifyWithStaticJwks(tok_gpa, j, token, now_s, g.claim_opts),
        };

        var verified = verify_result catch |err| {
            // verify frees its own partial token on failure and never leaks it.
            if (err == error.OutOfMemory) return error.OutOfMemory;
            return error.InvalidToken;
        };
        errdefer verified.deinit();

        if (g.require_at_jwt_typ and !isAtJwtTyp(verified.header.typ))
            return error.InvalidToken;

        return .{ .token = verified };
    }

    /// The precomputed `WWW-Authenticate` value for a denial (null for
    /// `OutOfMemory`, which is a 500 and carries no challenge). Stable,
    /// gpa-owned memory for the Guard's lifetime — needed because the same
    /// string is handed to `setHeader` on every denial across every request,
    /// not because `setHeader` itself needs the value to outlive the call
    /// (it copies the bytes into its own storage at call time).
    pub fn challengeFor(g: *const Guard, err: AuthError) ?[]const u8 {
        return switch (err) {
            error.MissingToken => g.challenge_missing,
            error.InvalidToken => g.challenge_invalid,
            error.InsufficientScope => g.challenge_scope,
            error.OutOfMemory => null,
        };
    }
};

// ── Part 7: OAuth2/OIDC relying-party (RP) flow ─────────────────────────────
// Clean-room from RFC 6749 (OAuth 2.0 Authorization Framework), RFC 7636
// (PKCE) and OpenID Connect Core 1.0 §3.1 (Authorization Code Flow) + §3.1.3.7
// (ID Token Validation). This is what turns the module from a resource-server
// -only *validator* into a relying party too: build the authorization
// request, build the code→token exchange request (the caller performs the
// actual HTTP — see the module's I/O philosophy, same `Fetcher`-seam spirit
// as P5), parse the token response, and accept the returned ID Token through
// the SAME `verify`/`Provider` machinery Parts 2-5 already built — no
// duplicated crypto, no new dependency (still std-only over what P1-P6
// already import).

/// RFC 7636 §4.2: the `code_challenge_method`.
pub const ChallengeMethod = enum {
    /// `code_challenge = base64url(SHA-256(code_verifier))` — RECOMMENDED,
    /// the only method OIDC Core requires every conformant OP to support.
    S256,
    /// `code_challenge = code_verifier`, verbatim (RFC 7636 §4.2) —
    /// DISCOURAGED: it only protects against a *code* interception that does
    /// not also observe the (identical) challenge on the wire, which is a
    /// much weaker guarantee than S256's one-way hash. Use only against an
    /// AS/OP known not to support S256.
    plain,

    /// The wire value sent as `code_challenge_method` (and compared against
    /// an AS's advertised `code_challenge_methods_supported`).
    pub fn wireName(m: ChallengeMethod) []const u8 {
        return switch (m) {
            .S256 => "S256",
            .plain => "plain",
        };
    }
};

/// `code_verifier` length: `base64url(32 CSPRNG bytes)`, no padding = 43
/// characters — within RFC 7636 §4.1's required 43-128 range, entirely
/// unreserved-alphabet, and exactly how the RFC's own Appendix B example is
/// constructed (`pkceChallengeS256` reproduces that vector byte-exact).
pub const pkce_verifier_len: usize = 43;
/// S256 challenge length: `base64url(SHA-256(verifier))`, no padding = 43.
pub const pkce_challenge_len: usize = 43;

/// A generated `code_verifier`/`code_challenge` pair (RFC 7636 §4.1/§4.2).
/// Send `verifier()` in the token-exchange request
/// (`TokenRequestParams.code_verifier`) and keep it only where the client
/// that will redeem the code can read it (session, closure — never logged);
/// send `challenge()` + `method` in the authorization request
/// (`AuthorizationRequest.code_challenge`/`.code_challenge_method`).
pub const Pkce = struct {
    verifier_buf: [pkce_verifier_len]u8,
    challenge_buf: [pkce_challenge_len]u8,
    method: ChallengeMethod,

    pub fn verifier(p: *const Pkce) []const u8 {
        return &p.verifier_buf;
    }

    /// The `code_challenge` to send in the authorization request: the S256
    /// digest for `.S256`, or the verifier itself (per `.plain`'s
    /// definition) for `.plain`.
    pub fn challenge(p: *const Pkce) []const u8 {
        return switch (p.method) {
            .S256 => &p.challenge_buf,
            .plain => &p.verifier_buf,
        };
    }
};

/// Generate a PKCE pair with the RECOMMENDED `S256` method (RFC 7636 §4.2) —
/// use this unless the authorization server is known not to support it (then
/// see `pkceGeneratePlain`). `random` MUST be a cryptographically secure
/// source: this module has no hidden RNG, the same caller-injected seam the
/// `jwe` sibling uses (std 0.16 removed `std.crypto.random`) —
/// `std.Random.DefaultCsprng` seeded from real OS entropy in production,
/// deterministic in tests. See `pkceChallengeS256` to derive a challenge
/// from an externally-supplied verifier instead of generating one.
pub fn pkceGenerateS256(random: std.Random) Pkce {
    var verifier_buf: [pkce_verifier_len]u8 = undefined;
    var raw: [32]u8 = undefined;
    random.bytes(&raw);
    _ = std.base64.url_safe_no_pad.Encoder.encode(&verifier_buf, &raw);
    var challenge_buf: [pkce_challenge_len]u8 = undefined;
    pkceChallengeS256(&verifier_buf, &challenge_buf);
    return .{ .verifier_buf = verifier_buf, .challenge_buf = challenge_buf, .method = .S256 };
}

/// Generate a PKCE pair with the `plain` fallback (RFC 7636 §4.2) —
/// DISCOURAGED, see `ChallengeMethod.plain`'s doc. Only for an AS/OP that
/// does not support `S256`.
pub fn pkceGeneratePlain(random: std.Random) Pkce {
    var verifier_buf: [pkce_verifier_len]u8 = undefined;
    var raw: [32]u8 = undefined;
    random.bytes(&raw);
    _ = std.base64.url_safe_no_pad.Encoder.encode(&verifier_buf, &raw);
    return .{ .verifier_buf = verifier_buf, .challenge_buf = verifier_buf, .method = .plain };
}

/// Compute the S256 `code_challenge` for an arbitrary `code_verifier` (RFC
/// 7636 §4.2): `base64url(SHA-256(ASCII(verifier)))`, no padding. Exposed
/// separately from generation so a challenge can be derived from an
/// externally-supplied verifier — e.g. to reproduce the RFC's own KAT
/// (Appendix B): verifier `dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk` →
/// challenge `E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM`.
pub fn pkceChallengeS256(verifier: []const u8, out: *[pkce_challenge_len]u8) void {
    var digest: [std.crypto.hash.sha2.Sha256.digest_length]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(verifier, &digest, .{});
    _ = std.base64.url_safe_no_pad.Encoder.encode(out, &digest);
}

/// Length of a generated `state`/`nonce`: `base64url(32 CSPRNG bytes)`, no
/// padding — 43 characters, ~256 bits of entropy.
pub const csrf_token_len: usize = 43;

/// Generate the CSRF `state` parameter (RFC 6749 §10.12) — an opaque,
/// unguessable value the RP stores (session / signed cookie) and compares
/// byte-for-byte against the value the AS/OP echoes back on redirect. This is
/// what stops an attacker from tricking a victim's browser into completing
/// *the attacker's* authorization flow (login CSRF). `random` MUST be a real
/// CSPRNG — see `pkceGenerateS256`'s note.
pub fn generateState(random: std.Random) [csrf_token_len]u8 {
    return generateCsrfToken(random);
}

/// Generate the OIDC `nonce` parameter (OIDC Core §3.1.2.1) — bound into the
/// ID Token and checked by `acceptIdToken`/`acceptIdTokenJwks`/
/// `acceptIdTokenProvider` to bind the token to THIS authorization attempt,
/// preventing ID Token replay/injection across attempts. `random` MUST be a
/// real CSPRNG.
pub fn generateNonce(random: std.Random) [csrf_token_len]u8 {
    return generateCsrfToken(random);
}

fn generateCsrfToken(random: std.Random) [csrf_token_len]u8 {
    var raw: [32]u8 = undefined;
    random.bytes(&raw);
    var out: [csrf_token_len]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&out, &raw);
    return out;
}

/// Inputs for `buildAuthorizationUrl` (OIDC Core §3.1.2.1 / RFC 6749 §4.1.1).
/// Always emits `response_type=code` — this module builds the authorization
/// *code* flow (with mandatory PKCE); implicit/hybrid response types are out
/// of scope.
pub const AuthorizationRequest = struct {
    client_id: []const u8,
    redirect_uri: []const u8,
    /// Space-delimited scopes (RFC 6749 §3.3). OIDC requires at least
    /// `"openid"` to get an ID Token back.
    scope: []const u8 = "openid",
    /// CSRF defense — from `generateState`; the caller verifies the callback
    /// echoes it back before trusting anything else in the response.
    state: []const u8,
    /// ID-token replay defense — from `generateNonce`.
    nonce: []const u8,
    /// From `Pkce.challenge()`.
    code_challenge: []const u8,
    /// From the same `Pkce`'s `.method`.
    code_challenge_method: ChallengeMethod,
    /// RFC 9449 §10: the thumbprint (`dpop.thumbprint`) of the key the token
    /// request will prove, so that the code is useless without it.
    dpop_jkt: ?[]const u8 = null,
};

pub const BuildRequestError = error{OutOfMemory};

/// Build the full authorization-request URL against `authorization_endpoint`
/// (from Discovery's `Metadata.authorization_endpoint`, or an endpoint
/// configured directly) — redirect the user-agent here to start the flow.
/// Every value is percent-encoded (RFC 3986 §2.1, unreserved-characters-only
/// — conservative and always correct for a URI query component, and
/// compatible with `http.body.urlencoded`'s decoder). gpa-owned; caller
/// frees.
pub fn buildAuthorizationUrl(
    gpa: std.mem.Allocator,
    authorization_endpoint: []const u8,
    req: AuthorizationRequest,
) BuildRequestError![]u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    try buf.appendSlice(gpa, authorization_endpoint);
    try buf.append(gpa, if (std.mem.findScalar(u8, authorization_endpoint, '?') == null) '?' else '&');

    var first = true;
    try appendUrlEncodedField(gpa, &buf, &first, "response_type", "code");
    try appendUrlEncodedField(gpa, &buf, &first, "client_id", req.client_id);
    try appendUrlEncodedField(gpa, &buf, &first, "redirect_uri", req.redirect_uri);
    try appendUrlEncodedField(gpa, &buf, &first, "scope", req.scope);
    try appendUrlEncodedField(gpa, &buf, &first, "state", req.state);
    try appendUrlEncodedField(gpa, &buf, &first, "nonce", req.nonce);
    try appendUrlEncodedField(gpa, &buf, &first, "code_challenge", req.code_challenge);
    try appendUrlEncodedField(gpa, &buf, &first, "code_challenge_method", req.code_challenge_method.wireName());
    if (req.dpop_jkt) |jkt| try appendUrlEncodedField(gpa, &buf, &first, "dpop_jkt", jkt);
    return buf.toOwnedSlice(gpa);
}

/// Client authentication for the token-endpoint request (RFC 6749 §2.3).
pub const ClientAuth = union(enum) {
    /// Public client — PKCE alone authenticates the code exchange (the
    /// typical SPA/native-app flow; no client secret exists to leak).
    none,
    /// Confidential client, `client_secret_post` (RFC 6749 §2.3.1): the
    /// secret travels in the request body. `client_secret_basic` (HTTP Basic
    /// auth on the request itself) is a caller concern — set the
    /// `Authorization` header on the returned `TokenRequest` yourself; this
    /// builder only produces the body.
    client_secret_post: []const u8,
};

/// Inputs to `buildTokenRequest` — the authorization-code grant (RFC 6749
/// §4.1.3) plus the PKCE `code_verifier` (RFC 7636 §4.5).
pub const TokenRequestParams = struct {
    /// The `code` the AS/OP returned on the callback.
    code: []const u8,
    /// MUST be byte-identical to the `redirect_uri` sent in the
    /// authorization request (RFC 6749 §4.1.3).
    redirect_uri: []const u8,
    client_id: []const u8,
    /// From the `Pkce` generated for this flow — `Pkce.verifier()`.
    code_verifier: []const u8,
    client_auth: ClientAuth = .none,
};

/// A prepared token-endpoint request: method/url/content-type/body for the
/// caller's HTTP client to send (this module does no I/O — see the
/// module-level design notes, same seam philosophy as P5's `Fetcher`). `url`
/// borrows `token_endpoint` (keep it alive until sent); `body` is gpa-owned —
/// free it via `deinit`.
pub const TokenRequest = struct {
    method: http.Method = .post,
    url: []const u8,
    content_type: []const u8 = "application/x-www-form-urlencoded",
    body: []u8,

    pub fn deinit(self: *TokenRequest, gpa: std.mem.Allocator) void {
        gpa.free(self.body);
        self.* = undefined;
    }
};

/// Build the authorization-code token-exchange request (RFC 6749 §4.1.3,
/// PKCE §4.5) against `token_endpoint` (from Discovery's
/// `Metadata.token_endpoint`, or an endpoint configured directly).
// secret-api-ok: pure string assembly; `params` holds borrowed slices and the code verifier / client secret are percent-encoded straight into the heap request body (the caller's `deinit` frees it) -- no fixed-size secret is ever on the stack
pub fn buildTokenRequest(
    gpa: std.mem.Allocator,
    token_endpoint: []const u8,
    params: TokenRequestParams,
) BuildRequestError!TokenRequest {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(gpa);
    var first = true;
    try appendUrlEncodedField(gpa, &buf, &first, "grant_type", "authorization_code");
    try appendUrlEncodedField(gpa, &buf, &first, "code", params.code);
    try appendUrlEncodedField(gpa, &buf, &first, "redirect_uri", params.redirect_uri);
    try appendUrlEncodedField(gpa, &buf, &first, "client_id", params.client_id);
    try appendUrlEncodedField(gpa, &buf, &first, "code_verifier", params.code_verifier);
    switch (params.client_auth) {
        .none => {},
        .client_secret_post => |secret| try appendUrlEncodedField(gpa, &buf, &first, "client_secret", secret),
    }
    return .{ .url = token_endpoint, .body = try buf.toOwnedSlice(gpa) };
}

/// Append one `name=value` field, percent-encoding `value` (RFC 3986 §2.1,
/// unreserved-only). `first.*` tracks whether a `&` separator is needed —
/// used for both the query string (after the endpoint + `?`) and the
/// `application/x-www-form-urlencoded` body, which share the same encoding
/// rule at this conservative (unreserved-only) encoding level.
fn appendUrlEncodedField(
    gpa: std.mem.Allocator,
    buf: *std.ArrayList(u8),
    first: *bool,
    name: []const u8,
    value: []const u8,
) error{OutOfMemory}!void {
    if (first.*) {
        first.* = false;
    } else {
        try buf.append(gpa, '&');
    }
    try buf.appendSlice(gpa, name); // field names here are fixed ASCII tokens
    try buf.append(gpa, '=');
    try appendPercentEncoded(gpa, buf, value);
}

fn appendPercentEncoded(gpa: std.mem.Allocator, buf: *std.ArrayList(u8), raw: []const u8) error{OutOfMemory}!void {
    var aw: std.Io.Writer.Allocating = .fromArrayList(gpa, buf);
    defer buf.* = aw.toArrayList();
    // RFC 3986 unreserved-only, a space as `%20`: `http.form.escapeComponent`.
    http.form.escapeComponent(&aw.writer, raw) catch return error.OutOfMemory;
}

/// A successful token-endpoint response (RFC 6749 §5.1 + OIDC Core §3.1.3.3
/// `id_token`). Everything it references lives in its internal arena; call
/// `deinit()` when done.
pub const TokenResponse = struct {
    /// REQUIRED (RFC 6749 §5.1).
    access_token: []const u8,
    /// REQUIRED (RFC 6749 §5.1), e.g. `"Bearer"`.
    token_type: []const u8,
    /// The ID Token (OIDC Core §3.1.3.3) — present for an `openid`-scoped
    /// request; feed it to `acceptIdToken`/`acceptIdTokenJwks`/
    /// `acceptIdTokenProvider`.
    id_token: ?[]const u8 = null,
    expires_in: ?i64 = null,
    refresh_token: ?[]const u8 = null,
    scope: ?[]const u8 = null,

    arena: *std.heap.ArenaAllocator,

    pub fn deinit(self: *TokenResponse) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
        self.* = undefined;
    }
};

/// Errors from `parseTokenResponse`. A non-200 / OAuth2 error response (RFC
/// 6749 §5.2: `{"error": "...", "error_description": "..."}`) is a caller
/// concern — check the HTTP status before calling this (it assumes a 200
/// success body).
pub const TokenResponseError = error{
    InvalidJson,
    NotAnObject,
    /// `access_token` absent or not a string.
    MissingAccessToken,
    /// `token_type` absent or not a string.
    MissingTokenType,
    /// A present optional member has the wrong JSON type.
    InvalidField,
    OutOfMemory,
};

/// Parse a 200-status token-endpoint JSON body (RFC 6749 §5.1) into a typed
/// `TokenResponse`.
pub fn parseTokenResponse(gpa: std.mem.Allocator, json: []const u8) TokenResponseError!TokenResponse {
    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena_state);
    arena_state.* = .init(gpa);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();

    jsontext.checkLimits(json, .{}) catch return error.InvalidJson;
    const val = std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
    if (val != .object) return error.NotAnObject;
    const obj = val.object;

    const access_token = (try tokenStringMember(obj, "access_token")) orelse return error.MissingAccessToken;
    const token_type = (try tokenStringMember(obj, "token_type")) orelse return error.MissingTokenType;
    const id_token = try tokenStringMember(obj, "id_token");
    const refresh_token = try tokenStringMember(obj, "refresh_token");
    const scope = try tokenStringMember(obj, "scope");
    const expires_in: ?i64 = blk: {
        const v = obj.get("expires_in") orelse break :blk null;
        break :blk switch (v) {
            .integer => |i| i,
            else => return error.InvalidField,
        };
    };

    return .{
        .access_token = access_token,
        .token_type = token_type,
        .id_token = id_token,
        .expires_in = expires_in,
        .refresh_token = refresh_token,
        .scope = scope,
        .arena = arena_state,
    };
}

/// Optional string member of a token response; wrong JSON type is an error
/// (never silently dropped), absence is `null`.
fn tokenStringMember(obj: std.json.ObjectMap, name: []const u8) error{InvalidField}!?[]const u8 {
    const v = obj.get(name) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => error.InvalidField,
    };
}

/// The `error` codes of RFC 6749 §5.2 (token endpoint) and §4.1.2.1
/// (authorization endpoint). An extension code (RFC 6749 §8.5, e.g. OIDC's
/// `login_required`) maps to `other`; its text is kept in
/// `OAuthError.code_text`.
pub const OAuthErrorCode = enum {
    invalid_request,
    invalid_client,
    invalid_grant,
    unauthorized_client,
    unsupported_grant_type,
    invalid_scope,
    access_denied,
    unsupported_response_type,
    server_error,
    temporarily_unavailable,
    other,
};

/// A parsed OAuth 2.0 error response (RFC 6749 §5.2 token-endpoint body or
/// §4.1.2.1 authorization-endpoint redirect query). Shape follows Go's
/// `oauth2.RetrieveError` (ErrorCode / ErrorDescription / ErrorURI). Every
/// slice lives in the internal arena; call `deinit()` when done. The
/// description is server-supplied text: show it to a developer, never
/// interpret it.
pub const OAuthError = struct {
    /// The registered code, or `.other` for an extension code.
    code: OAuthErrorCode,
    /// The `error` member verbatim.
    code_text: []const u8,
    /// `error_description` (human-readable, developer-facing).
    description: ?[]const u8 = null,
    /// `error_uri` (page with more information).
    uri: ?[]const u8 = null,
    /// `state` echoed by the authorization endpoint (§4.1.2.1 only).
    state: ?[]const u8 = null,

    arena: *std.heap.ArenaAllocator,

    /// Free the arena and every slice in this value.
    pub fn deinit(self: *OAuthError) void {
        const gpa = self.arena.child_allocator;
        self.arena.deinit();
        gpa.destroy(self.arena);
        self.* = undefined;
    }
};

/// Errors from `parseOAuthError` / `parseAuthorizationError`.
pub const OAuthErrorParseError = error{
    InvalidJson,
    NotAnObject,
    /// The `error` member is absent.
    MissingError,
    /// A present member has the wrong JSON type, or `error` is empty.
    InvalidField,
    /// `error`, `error_description`, `error_uri` or `state` contains a byte
    /// outside the character set RFC 6749 §5.2 / §A allows.
    InvalidCharacter,
    OutOfMemory,
};

/// RFC 6749 §5.2 `error` / `error_description` set: %x20-21 / %x23-5B / %x5D-7E.
fn isOAuthTextByte(c: u8) bool {
    return (c >= 0x20 and c <= 0x21) or (c >= 0x23 and c <= 0x5B) or (c >= 0x5D and c <= 0x7E);
}

/// RFC 6749 §5.2 `error_uri` set: %x21 / %x23-5B / %x5D-7E (no space).
fn isOAuthUriByte(c: u8) bool {
    return c == 0x21 or (c >= 0x23 and c <= 0x5B) or (c >= 0x5D and c <= 0x7E);
}

/// RFC 6749 §A.5 `state` set: VSCHAR = %x20-7E.
fn isOAuthStateByte(c: u8) bool {
    return c >= 0x20 and c <= 0x7E;
}

fn oauthCharsOk(s: []const u8, comptime allowed: fn (u8) bool) bool {
    for (s) |c| if (!allowed(c)) return false;
    return true;
}

/// Validate the members and assemble the result around `arena_state` (whose
/// allocations the slices already live in).
fn finishOAuthError(
    arena_state: *std.heap.ArenaAllocator,
    code_text: []const u8,
    description: ?[]const u8,
    uri: ?[]const u8,
    state: ?[]const u8,
) OAuthErrorParseError!OAuthError {
    if (code_text.len == 0) return error.InvalidField;
    if (!oauthCharsOk(code_text, isOAuthTextByte)) return error.InvalidCharacter;
    if (description) |d| if (!oauthCharsOk(d, isOAuthTextByte)) return error.InvalidCharacter;
    if (uri) |u| if (!oauthCharsOk(u, isOAuthUriByte)) return error.InvalidCharacter;
    if (state) |s| if (!oauthCharsOk(s, isOAuthStateByte)) return error.InvalidCharacter;
    return .{
        .code = std.meta.stringToEnum(OAuthErrorCode, code_text) orelse .other,
        .code_text = code_text,
        .description = description,
        .uri = uri,
        .state = state,
        .arena = arena_state,
    };
}

/// RFC 6749 §5.2: parse a token-endpoint error body (HTTP status 400, or 401
/// for a failed client authentication). `error` is a REQUIRED string; it and
/// the optional `error_description` / `error_uri` strings must stay inside the
/// character sets of §5.2 (`error`/`error_description` = %x20-21 / %x23-5B /
/// %x5D-7E, `error_uri` = %x21 / %x23-5B / %x5D-7E), anything else is
/// `InvalidCharacter`. Unknown members are ignored.
pub fn parseOAuthError(gpa: std.mem.Allocator, json: []const u8) OAuthErrorParseError!OAuthError {
    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena_state);
    arena_state.* = .init(gpa);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();

    jsontext.checkLimits(json, .{}) catch return error.InvalidJson;
    const val = std.json.parseFromSliceLeaky(std.json.Value, arena, json, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.InvalidJson,
    };
    if (val != .object) return error.NotAnObject;
    const obj = val.object;

    const code_text = (try tokenStringMember(obj, "error")) orelse return error.MissingError;
    const description = try tokenStringMember(obj, "error_description");
    const uri = try tokenStringMember(obj, "error_uri");
    return finishOAuthError(arena_state, code_text, description, uri, null);
}

/// RFC 6749 §4.1.2.1: parse the authorization-endpoint error carried on the
/// redirect URI's query (`error`, `error_description`, `error_uri`, `state`;
/// `application/x-www-form-urlencoded`, so `%XX` and `+` = space are decoded
/// first, with `http.body.urlencoded`). `query` is the part after `?`, without
/// the fragment. Returns `null` when there is no `error` parameter (a success
/// redirect). The decoded values obey the same character sets as
/// `parseOAuthError` (`state` may be any printable ASCII); a repeated
/// parameter keeps its first occurrence.
pub fn parseAuthorizationError(gpa: std.mem.Allocator, query: []const u8) OAuthErrorParseError!?OAuthError {
    const arena_state = try gpa.create(std.heap.ArenaAllocator);
    errdefer gpa.destroy(arena_state);
    arena_state.* = .init(gpa);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();

    const buf = try arena.dupe(u8, query);
    var code_text: ?[]const u8 = null;
    var description: ?[]const u8 = null;
    var uri: ?[]const u8 = null;
    var state: ?[]const u8 = null;
    var it = http.body.urlencoded(buf);
    while (it.next()) |p| {
        const slot: *?[]const u8 = if (std.mem.eql(u8, p.name, "error"))
            &code_text
        else if (std.mem.eql(u8, p.name, "error_description"))
            &description
        else if (std.mem.eql(u8, p.name, "error_uri"))
            &uri
        else if (std.mem.eql(u8, p.name, "state"))
            &state
        else
            continue;
        if (slot.* == null) slot.* = p.value;
    }
    const code = code_text orelse {
        arena_state.deinit();
        gpa.destroy(arena_state);
        return null;
    };
    return try finishOAuthError(arena_state, code, description, uri, state);
}

/// Outcome of `parseTokenEndpointResponse`: the success body or the OAuth
/// error body. Owns its payload; call `deinit()`.
pub const TokenEndpointResult = union(enum) {
    ok: TokenResponse,
    err: OAuthError,

    /// Free the payload.
    pub fn deinit(self: *TokenEndpointResult) void {
        switch (self.*) {
            .ok => |*r| r.deinit(),
            .err => |*e| e.deinit(),
        }
        self.* = undefined;
    }
};

/// Status-aware token-endpoint entry: 200 goes to `parseTokenResponse`, 400 /
/// 401 (RFC 6749 §5.2) to `parseOAuthError`, any other status is
/// `error.UnexpectedStatus`.
pub fn parseTokenEndpointResponse(
    gpa: std.mem.Allocator,
    status: u16,
    body: []const u8,
) (TokenResponseError || OAuthErrorParseError || error{UnexpectedStatus})!TokenEndpointResult {
    return switch (status) {
        200 => .{ .ok = try parseTokenResponse(gpa, body) },
        400, 401 => .{ .err = try parseOAuthError(gpa, body) },
        else => error.UnexpectedStatus,
    };
}

/// Errors from `acceptIdToken`/`acceptIdTokenJwks`/`acceptIdTokenProvider` —
/// the underlying parse/verify/claims errors (signature, `exp`/`nbf`,
/// mandatory `iss`/`aud`) plus the ID-Token-specific RP checks (OIDC Core
/// §3.1.3.7).
pub const IdTokenError = ParseAndVerifyError || error{
    /// The authorized-party check failed (OIDC Core §3.1.3.7 steps 3-4):
    /// either `azp` is present and is not exactly this `client_id` — at ANY
    /// `aud` arity, step 4 has no audience-count precondition — or `aud` has
    /// more than one value and `azp` is absent (step 3).
    AzpMismatch,
    /// The ID Token has no `nonce` claim at all, though this RP's
    /// authorization request always sends one — a conforming OP echoes it
    /// back verbatim (OIDC Core §3.1.3.7 step 11).
    MissingNonce,
    /// `nonce` is present but does not equal the value generated for THIS
    /// authorization request — replay/injection defense: rejects an
    /// otherwise-validly-signed ID Token minted for a different login
    /// attempt (fixation) or replayed from an earlier one.
    NonceMismatch,
};

/// RP-side acceptance options for an ID Token (OIDC Core §3.1.3.7). Unlike
/// `Options`/`ClaimOptions` elsewhere in this module, `issuer` and the
/// audience check (via `client_id`) have no `.any` opt-out here: an OIDC
/// relying party MUST perform both — there is no supported RP configuration
/// that skips them.
pub const IdTokenOptions = struct {
    now_s: i64,
    leeway_s: u32 = 60,
    /// Expected `iss` — the OP's issuer identifier.
    issuer: []const u8,
    /// This RP's client_id — checked against `aud` (MUST be contained) and
    /// against `azp` whenever that claim is present (OIDC Core §3.1.3.7
    /// step 4); with multiple audiences `azp` must additionally be there at
    /// all (step 3).
    client_id: []const u8,
    /// The nonce generated for this authorization request (`generateNonce`)
    /// — MUST match the token's `nonce` claim exactly.
    nonce: []const u8,
};

/// Accept an ID Token against a directly-supplied verification `key`
/// (offline — mirrors `parseAndVerify`). Runs the EXISTING parse → verify →
/// validateClaims pipeline (signature, iss/aud/exp/nbf, all P1-P2 machinery)
/// and layers the OIDC-specific `azp`/`nonce` checks on top.
pub fn acceptIdToken(
    gpa: std.mem.Allocator,
    id_token: []const u8,
    key: Key,
    opts: IdTokenOptions,
) IdTokenError!ParsedToken {
    var parsed = try parseAndVerify(gpa, id_token, key, .{
        .now_s = opts.now_s,
        .leeway_s = opts.leeway_s,
        .issuer = .{ .required = opts.issuer },
        .audience = .{ .required = opts.client_id },
    });
    errdefer parsed.deinit();
    try enforceIdTokenRpChecks(&parsed, opts.client_id, opts.nonce);
    return parsed;
}

/// Accept an ID Token against a `JwkSet` (mirrors `parseVerifyJwks`) — the
/// OP's JWKS, resolved by the token's `kid`.
pub fn acceptIdTokenJwks(
    gpa: std.mem.Allocator,
    id_token: []const u8,
    jwks: JwkSet,
    opts: IdTokenOptions,
) IdTokenError!ParsedToken {
    var parsed = try parseVerifyJwks(gpa, id_token, jwks, .{
        .now_s = opts.now_s,
        .leeway_s = opts.leeway_s,
        .issuer = .{ .required = opts.issuer },
        .audience = .{ .required = opts.client_id },
    });
    errdefer parsed.deinit();
    try enforceIdTokenRpChecks(&parsed, opts.client_id, opts.nonce);
    return parsed;
}

/// Options for `acceptIdTokenProvider` — same as `IdTokenOptions` minus
/// `issuer`: the `Provider` already enforces its own discovered/configured
/// issuer (`Provider.ClaimOptions.issuer` defaults to `.provider`), the same
/// default the resource-server side (`Provider.verify`) uses.
pub const IdTokenProviderOptions = struct {
    leeway_s: u32 = 60,
    client_id: []const u8,
    nonce: []const u8,
};

/// Accept an ID Token through the turnkey `Provider` (mirrors
/// `Provider.verify`) — lazy-load/TTL/rotation-aware JWKS resolution, the
/// SAME cache Parts 5-6 already run for access tokens.
pub fn acceptIdTokenProvider(
    provider: *Provider,
    gpa: std.mem.Allocator,
    id_token: []const u8,
    now_s: i64,
    opts: IdTokenProviderOptions,
) (Provider.Error || IdTokenError)!ParsedToken {
    var parsed = try provider.verify(gpa, id_token, now_s, .{
        .leeway_s = opts.leeway_s,
        .audience = .{ .required = opts.client_id },
    });
    errdefer parsed.deinit();
    try enforceIdTokenRpChecks(&parsed, opts.client_id, opts.nonce);
    return parsed;
}

fn enforceIdTokenRpChecks(parsed: *const ParsedToken, client_id: []const u8, nonce: []const u8) IdTokenError!void {
    // OIDC Core §3.1.3.7 step 4 — "If an `azp` Claim is present, the Client
    // SHOULD verify that its client_id is the Claim Value" — carries NO
    // audience-count precondition. Enforce it whenever `azp` is present, at
    // any `aud` arity: a token minted **for another client** at the same OP
    // but audienced at us is not our login (the cross-client-identity /
    // Authorized-Party shape). A non-string `azp` is a wrong-typed identity
    // claim, so it fails the same way rather than being ignored.
    if (parsed.claims.claim("azp")) |azp_val| {
        const azp = switch (azp_val) {
            .string => |s| s,
            else => return error.AzpMismatch,
        };
        if (!std.mem.eql(u8, azp, client_id)) return error.AzpMismatch;
    } else if (parsed.claims.aud == .many and parsed.claims.aud.many.len > 1) {
        // Step 3: with multiple audiences `azp` SHOULD be present — an OP is
        // not trusted to imply which of several audiences authorized it.
        return error.AzpMismatch;
    }
    // Step 11: the nonce this RP generated MUST come back unchanged.
    const nonce_claim = parsed.claims.claimStr("nonce") orelse return error.MissingNonce;
    if (!std.mem.eql(u8, nonce_claim, nonce)) return error.NonceMismatch;
}

// ── internals ───────────────────────────────────────────────────────────────

/// base64url-decode (URL alphabet, NO padding — RFC 7515 §2) into the arena.
fn decodeSegment(arena: std.mem.Allocator, seg: []const u8) ParseError![]u8 {
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const n = decoder.calcSizeForSlice(seg) catch return error.InvalidBase64;
    const buf = try arena.alloc(u8, n);
    decoder.decode(buf, seg) catch return error.InvalidBase64;
    return buf;
}

/// Parse `bytes` as JSON and require a top-level object.
fn parseJsonObject(arena: std.mem.Allocator, bytes: []const u8) ParseError!std.json.Value {
    jsontext.checkLimits(bytes, .{}) catch return error.InvalidJson;
    const val = std.json.parseFromSliceLeaky(std.json.Value, arena, bytes, .{}) catch |err|
        switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidJson,
        };
    if (val != .object) return error.NotAnObject;
    return val;
}

/// Optional member that, when present, must be a JSON string.
fn optionalString(obj: std.json.ObjectMap, name: []const u8) ParseError!?[]const u8 {
    const v = obj.get(name) orelse return null;
    return switch (v) {
        .string => |s| s,
        else => error.InvalidClaim,
    };
}

/// Optional NumericDate member (RFC 7519 §2): a JSON number, seconds since
/// epoch; a fractional value is truncated toward zero.
fn optionalNumericDate(obj: std.json.ObjectMap, name: []const u8) ParseError!?i64 {
    const v = obj.get(name) orelse return null;
    switch (v) {
        .integer => |i| return i,
        .float => |f| {
            // Guard @intFromFloat: reject NaN/inf and anything outside i64.
            if (!std.math.isFinite(f)) return error.InvalidClaim;
            if (f < -9223372036854775808.0 or f >= 9223372036854775808.0) return error.InvalidClaim;
            return @intFromFloat(@trunc(f));
        },
        else => return error.InvalidClaim,
    }
}

/// `aud` per RFC 7519 §4.1.3: absent | string | array-of-strings.
fn extractAudience(arena: std.mem.Allocator, obj: std.json.ObjectMap) ParseError!Audience {
    const v = obj.get("aud") orelse return .none;
    switch (v) {
        .string => |s| return .{ .single = s },
        .array => |arr| {
            const list = try arena.alloc([]const u8, arr.items.len);
            for (arr.items, list) |item, *slot| {
                switch (item) {
                    .string => |s| slot.* = s,
                    else => return error.InvalidClaim,
                }
            }
            return .{ .many = list };
        },
        else => return error.InvalidClaim,
    }
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// RFC 7519 §3.1 example JWT (also RFC 7515 §A.1):
/// header  {"typ":"JWT",\r\n "alg":"HS256"}
/// payload {"iss":"joe",\r\n "exp":1300819380,\r\n "http://example.com/is_root":true}
const rfc7519_example_token =
    "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9" ++
    "." ++
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" ++
    "." ++
    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// Build `b64url(header).b64url(payload).b64url("test-signature")` for tests.
fn buildToken(buf: []u8, header_json: []const u8, payload_json: []const u8) []const u8 {
    const enc = std.base64.url_safe_no_pad.Encoder;
    var w: usize = 0;
    w += enc.encode(buf[w..], header_json).len;
    buf[w] = '.';
    w += 1;
    w += enc.encode(buf[w..], payload_json).len;
    buf[w] = '.';
    w += 1;
    w += enc.encode(buf[w..], "test-signature").len;
    return buf[0..w];
}

test "RFC 7519 example: header, claims, custom claim, signing input, signature" {
    var parsed = try parse(testing.allocator, rfc7519_example_token);
    defer parsed.deinit();

    try testing.expectEqualStrings("HS256", parsed.header.alg);
    try testing.expectEqual(Alg.HS256, parsed.alg);
    try testing.expectEqualStrings("JWT", parsed.header.typ.?);
    try testing.expect(parsed.header.kid == null);
    try testing.expect(parsed.header.cty == null);

    try testing.expectEqualStrings("joe", parsed.claims.iss.?);
    try testing.expectEqual(@as(i64, 1300819380), parsed.claims.exp.?);
    try testing.expect(parsed.claims.nbf == null);
    try testing.expect(parsed.claims.aud == .none);
    try testing.expectEqual(true, parsed.claims.claimBool("http://example.com/is_root").?);
    try testing.expect(parsed.claims.claim("nope") == null);

    // Signing input = the token up to (excluding) the last dot.
    const last_dot = std.mem.findScalarLast(u8, rfc7519_example_token, '.').?;
    try testing.expectEqualStrings(rfc7519_example_token[0..last_dot], parsed.signing_input);

    // HS256 signature is 32 raw bytes; base64url round-trips to the segment.
    try testing.expectEqual(@as(usize, 32), parsed.signature.len);
    var b64buf: [64]u8 = undefined;
    const reencoded = std.base64.url_safe_no_pad.Encoder.encode(&b64buf, parsed.signature);
    try testing.expectEqualStrings(rfc7519_example_token[last_dot + 1 ..], reencoded);
}

test "parse result does not borrow the input token" {
    const gpa = testing.allocator;
    const token_copy = try gpa.dupe(u8, rfc7519_example_token);
    var parsed = try parse(gpa, token_copy);
    defer parsed.deinit();
    gpa.free(token_copy); // must be safe: ParsedToken owns copies
    try testing.expectEqualStrings("joe", parsed.claims.iss.?);
    try testing.expect(std.mem.startsWith(u8, parsed.signing_input, "eyJ0eXAi"));
}

test "aud as a single string" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"RS256","typ":"JWT","kid":"k1"}
    ,
        \\{"iss":"https://issuer.example","sub":"user-1","aud":"api://svc","exp":1000,"jti":"id-1"}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    try testing.expectEqual(Alg.RS256, parsed.alg);
    try testing.expectEqualStrings("k1", parsed.header.kid.?);
    try testing.expectEqualStrings("user-1", parsed.claims.sub.?);
    try testing.expectEqualStrings("id-1", parsed.claims.jti.?);
    try testing.expectEqualStrings("api://svc", parsed.claims.aud.single);
    try testing.expect(parsed.claims.aud.contains("api://svc"));
    try testing.expect(!parsed.claims.aud.contains("api://other"));
}

test "aud as an array: membership" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"ES256"}
    ,
        \\{"aud":["api://a","api://b"],"exp":1000}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    try testing.expectEqual(@as(usize, 2), parsed.claims.aud.many.len);
    try testing.expect(parsed.claims.aud.contains("api://a"));
    try testing.expect(parsed.claims.aud.contains("api://b"));
    try testing.expect(!parsed.claims.aud.contains("api://c"));
}

test "custom claims: claimStr / claimInt / claimBool getters" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":1000,"scope":"read write","level":42,"admin":false}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    try testing.expectEqualStrings("read write", parsed.claims.claimStr("scope").?);
    try testing.expectEqual(@as(i64, 42), parsed.claims.claimInt("level").?);
    try testing.expectEqual(false, parsed.claims.claimBool("admin").?);
    // Wrong-type getters return null rather than lying.
    try testing.expect(parsed.claims.claimStr("level") == null);
    try testing.expect(parsed.claims.claimInt("scope") == null);
    try testing.expect(parsed.claims.claimBool("scope") == null);
}

test "NumericDate: fractional exp truncates; unknown and none algs; empty signature" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"XS999"}
    ,
        \\{"exp":1300819380.75,"nbf":100.5,"iat":50}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectEqual(Alg.unknown, parsed.alg);
    try testing.expectEqualStrings("XS999", parsed.header.alg);
    try testing.expectEqual(@as(i64, 1300819380), parsed.claims.exp.?);
    try testing.expectEqual(@as(i64, 100), parsed.claims.nbf.?);
    try testing.expectEqual(@as(i64, 50), parsed.claims.iat.?);

    // Unsecured JWT (RFC 7519 §6): alg "none", empty third segment. Parses;
    // Part 2's verify is what rejects it.
    const unsecured = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UifQ.";
    var p2 = try parse(testing.allocator, unsecured);
    defer p2.deinit();
    try testing.expectEqual(Alg.none, p2.alg);
    try testing.expectEqual(@as(usize, 0), p2.signature.len);
}

test "validateClaims: expired, and leeway lets a just-expired token pass" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":1000}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    // Well past exp + leeway. (This test is about time, not iss/aud, so both
    // policies opt out explicitly with `.any` — the mandatory-choice API.)
    try testing.expectError(error.Expired, validateClaims(parsed.claims, .{
        .now_s = 1061,
        .leeway_s = 60,
        .issuer = .any,
        .audience = .any,
    }));
    // Just expired but inside the leeway window.
    try validateClaims(parsed.claims, .{ .now_s = 1030, .leeway_s = 60, .issuer = .any, .audience = .any });
    // One second before the edge is acceptable; exactly at it (exp + leeway
    // == now) is expired -- RFC 7519 §4.1.4: the current time MUST be before
    // `exp` (golang-jwt draws the same line; `interop-jwt` exp-equals-now).
    try validateClaims(parsed.claims, .{ .now_s = 1059, .leeway_s = 60, .issuer = .any, .audience = .any });
    try testing.expectError(error.Expired, validateClaims(parsed.claims, .{ .now_s = 1060, .leeway_s = 60, .issuer = .any, .audience = .any }));
    // Zero leeway: one second past exp fails.
    try testing.expectError(error.Expired, validateClaims(parsed.claims, .{
        .now_s = 1001,
        .leeway_s = 0,
        .issuer = .any,
        .audience = .any,
    }));
}

test "validateClaims: nbf in the future, leeway window" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"nbf":5000}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    try testing.expectError(error.NotYetValid, validateClaims(parsed.claims, .{
        .now_s = 4000,
        .leeway_s = 60,
        .issuer = .any,
        .audience = .any,
    }));
    // Inside leeway of nbf: acceptable.
    try validateClaims(parsed.claims, .{ .now_s = 4950, .leeway_s = 60, .issuer = .any, .audience = .any });
    try validateClaims(parsed.claims, .{ .now_s = 6000, .leeway_s = 60, .issuer = .any, .audience = .any });
}

test "validateClaims: iat in the future (lenient by default, opt-in reject)" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"iat":5000}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    // Default: future iat tolerated.
    try validateClaims(parsed.claims, .{ .now_s = 1000, .issuer = .any, .audience = .any });
    // Opt-in strictness.
    try testing.expectError(error.IssuedInFuture, validateClaims(parsed.claims, .{
        .now_s = 1000,
        .reject_future_iat = true,
        .issuer = .any,
        .audience = .any,
    }));
    try validateClaims(parsed.claims, .{
        .now_s = 4950,
        .leeway_s = 60,
        .reject_future_iat = true,
        .issuer = .any,
        .audience = .any,
    });
}

test "validateClaims: issuer match, mismatch, and missing iss" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"iss":"https://issuer.example"}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    try validateClaims(parsed.claims, .{ .now_s = 1000, .issuer = .{ .required = "https://issuer.example" }, .audience = .any });
    try testing.expectError(error.IssuerMismatch, validateClaims(parsed.claims, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://evil.example" },
        .audience = .any,
    }));

    // Token with no iss at all: requiring an issuer must fail.
    var buf2: [512]u8 = undefined;
    const no_iss = buildToken(&buf2,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000}
    );
    var parsed2 = try parse(testing.allocator, no_iss);
    defer parsed2.deinit();
    try testing.expectError(error.IssuerMismatch, validateClaims(parsed2.claims, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .any,
    }));
}

test "validateClaims: audience string + array membership, mismatch, missing aud" {
    var buf: [512]u8 = undefined;
    const single = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"aud":"api://svc"}
    );
    var p1 = try parse(testing.allocator, single);
    defer p1.deinit();
    try validateClaims(p1.claims, .{ .now_s = 1000, .issuer = .any, .audience = .{ .required = "api://svc" } });
    try testing.expectError(error.AudienceMismatch, validateClaims(p1.claims, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .{ .required = "api://other" },
    }));

    var buf2: [512]u8 = undefined;
    const many = buildToken(&buf2,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"aud":["api://a","api://b"]}
    );
    var p2 = try parse(testing.allocator, many);
    defer p2.deinit();
    try validateClaims(p2.claims, .{ .now_s = 1000, .issuer = .any, .audience = .{ .required = "api://b" } });
    try testing.expectError(error.AudienceMismatch, validateClaims(p2.claims, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .{ .required = "api://c" },
    }));

    var buf3: [512]u8 = undefined;
    const no_aud = buildToken(&buf3,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000}
    );
    var p3 = try parse(testing.allocator, no_aud);
    defer p3.deinit();
    try testing.expectError(error.AudienceMismatch, validateClaims(p3.claims, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .{ .required = "api://svc" },
    }));
}

test "SECURITY: mandatory audience — a token for a sibling service is rejected by default (RFC 8725 §3.9)" {
    // The confused-deputy scenario: the SAME issuer mints a token whose `aud`
    // names a DIFFERENT service ("api://billing"). Our resource server is
    // "api://orders". With the mandatory-audience API there is no way to reach
    // the validator WITHOUT a choice, so the cross-service token cannot slip
    // through by omission.
    const gpa = testing.allocator;
    const secret = "mandatory-audience-secret-xxxxxxxxxxxxxx";
    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"iss":"https://issuer.example","aud":"api://billing","exp":2000}
    );
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, secret);
    const token = finishToken(&buf, si.len, &mac);

    // (1) Safe default: a validator that pins ITS OWN audience rejects the
    //     sibling-service token — the whole point of the hardening.
    try testing.expectError(error.AudienceMismatch, parseAndVerify(gpa, token, .{ .hmac = secret }, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .{ .required = "api://orders" },
    }));

    // (2) Accepted only when the audience actually matches …
    var ok = try parseAndVerify(gpa, token, .{ .hmac = secret }, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .{ .required = "api://billing" },
    });
    ok.deinit();

    // (3) … or when the operator CONSCIOUSLY opts out with `.any` (the only
    //     way to skip the check — a greppable, deliberate decision).
    var skipped = try parseAndVerify(gpa, token, .{ .hmac = secret }, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .any,
    });
    skipped.deinit();

    // Pure claim-level check mirrors the same three outcomes.
    var parsed = try parse(gpa, token);
    defer parsed.deinit();
    try testing.expectError(error.AudienceMismatch, validateClaims(parsed.claims, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .{ .required = "api://orders" },
    }));
    try validateClaims(parsed.claims, .{ .now_s = 1000, .issuer = .any, .audience = .{ .required = "api://billing" } });
    try validateClaims(parsed.claims, .{ .now_s = 1000, .issuer = .any, .audience = .any });
}

test "validateClaims: missing exp vs require_exp" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"iss":"joe"}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();

    try testing.expectError(error.MissingExp, validateClaims(parsed.claims, .{ .now_s = 1000, .issuer = .any, .audience = .any }));
    try validateClaims(parsed.claims, .{ .now_s = 1000, .require_exp = false, .issuer = .any, .audience = .any });
}

test "validateClaims: RFC 7519 example token against its own exp" {
    var parsed = try parse(testing.allocator, rfc7519_example_token);
    defer parsed.deinit();
    // Just before exp: fine (with issuer pinned).
    try validateClaims(parsed.claims, .{ .now_s = 1300819380 - 100, .issuer = .{ .required = "joe" }, .audience = .any });
    // Past exp + leeway: expired.
    try testing.expectError(error.Expired, validateClaims(parsed.claims, .{
        .now_s = 1300819380 + 61,
        .issuer = .any,
        .audience = .any,
    }));
}

test "validateClaims: saturating arithmetic at the i64 extremes" {
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":9223372036854775807,"nbf":-9223372036854775808}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    // exp +| leeway and nbf -| leeway must not overflow.
    try validateClaims(parsed.claims, .{ .now_s = 0, .leeway_s = 60, .issuer = .any, .audience = .any });
}

test "malformed: segment count, empty segments" {
    const gpa = testing.allocator;
    // 1, 2 and 4 segments.
    try testing.expectError(error.MalformedToken, parse(gpa, "eyJhbGciOiJIUzI1NiJ9"));
    try testing.expectError(error.MalformedToken, parse(gpa, "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ"));
    try testing.expectError(error.MalformedToken, parse(gpa, "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ.c2ln.extra"));
    // Empty header / payload segments.
    try testing.expectError(error.MalformedToken, parse(gpa, ".eyJpc3MiOiJqb2UifQ.c2ln"));
    try testing.expectError(error.MalformedToken, parse(gpa, "eyJhbGciOiJIUzI1NiJ9..c2ln"));
    try testing.expectError(error.MalformedToken, parse(gpa, ""));
    try testing.expectError(error.MalformedToken, parse(gpa, "."));
}

// ── fuzz: the three untrusted-wire parsers ────────────────────────────
//
// ⚠ All three of this module's harnesses used to open with `smith.bytes(&buf)`
// followed by `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` copies
// `min(buf.len, in.len)` octets and the ranged draw then reads EIGHT more as a
// little-endian u64, returning the range minimum when fewer remain — so `len`
// was 0 for every input a corpus can carry, and `parse`, `parseJwksSource` and
// `parseTokenResponse` were each handed an EMPTY slice while the token sat
// unread in `buf`. Measured on `rfc7519_example_token`: `buf[0] == 'e'`,
// `len == 0`. One `slice` draw reads the corpus entry's own length header and
// hands the bytes over intact.

/// `testkit.fuzz.seed`, aliased so the corpora below read as the tokens, key
/// sets and token-endpoint bodies they are. A corpus entry is not the frame:
/// the length draw reads a little-endian `u32` first, so a raw token would
/// arrive minus its own first four octets — `"eyJ0"` gone, which is exactly the
/// prefix every JWT starts with and so the least visible corruption possible.
/// `testkit/src/fuzz.zig` carries the other two hazards.
const seed = @import("testkit").fuzz.seed;

/// Compact-serialization tokens, in the format the length draw reads.
///
/// Both halves of what the value tests pin: the tokens that parse (the RFC
/// example, the unsecured `alg:none` form, every registered claim, both `aud`
/// shapes, the i64 extremes) and the ones `parse` must refuse — the
/// segment-count and empty-segment shapes, the base64url alphabet and padding
/// rules, the header type errors, and `crit`, which is the one header rule
/// `parse` itself enforces.
const parse_seeds = [_][]const u8{
    seed(rfc7519_example_token), // RFC 7519 §3.1 / RFC 7515 §A.1
    seed("eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UifQ."), // unsecured JWT: empty signature segment
    seed("eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjEwMDB9.dGVzdC1zaWduYXR1cmU"), // {"alg":"HS256"} / {"exp":1000}
    seed("eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIiwic3ViIjoidTEiLCJhdWQiOiJhcGk6Ly9zdmMiLCJleHAiOjIwMDAsIm5iZiI6MTAwLCJpYXQiOjUwLCJqdGkiOiJpZC0xIn0.dGVzdC1zaWduYXR1cmU"), // every registered claim + kid
    seed("eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLCJhdWQiOlsiYSIsImIiXX0.dGVzdC1zaWduYXR1cmU"), // the array form of `aud`
    seed("eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjkyMjMzNzIwMzY4NTQ3NzU4MDcsIm5iZiI6LTkyMjMzNzIwMzY4NTQ3NzU4MDh9.dGVzdC1zaWduYXR1cmU"), // the i64 extremes
    seed("eyJhbGciOiJIUzk5OSJ9.eyJpc3MiOiJqb2UifQ.dGVzdC1zaWduYXR1cmU"), // an unregistered alg name: `.unknown`, not an error
    seed("eyJhbGciOiJIUzI1NiIsImNyaXQiOltdfQ.eyJpc3MiOiJqb2UifQ.dGVzdC1zaWduYXR1cmU"), // crit MUST NOT be empty
    seed("eyJhbGciOiJIUzI1NiIsImNyaXQiOlsiaHR0cDovL2V4YW1wbGUuaW52YWxpZC9VTkRFRklORUQiXSwiaHR0cDovL2V4YW1wbGUuaW52YWxpZC9VTkRFRklORUQiOnRydWV9.eyJpc3MiOiJqb2UifQ.dGVzdC1zaWduYXR1cmU"), // an understood-by-nobody crit header
    seed("eyJ0eXAiOiJKV1QifQ.eyJpc3MiOiJqb2UifQ.dGVzdC1zaWduYXR1cmU"), // no `alg` member at all
    seed("WzEsMiwzXQ.eyJpc3MiOiJqb2UifQ.dGVzdC1zaWduYXR1cmU"), // header is valid JSON but not an object
    seed("bm90IGpzb24gYXQgYWxs.eyJpc3MiOiJqb2UifQ.dGVzdC1zaWduYXR1cmU"), // header decodes but is not JSON
    seed("eyJhbGciOiJIUzI1NiJ9.WzEsMiwzXQ.dGVzdC1zaWduYXR1cmU"), // payload is not an object
    seed("eyJhbGciOiJIUzI1NiJ9.eyJhdWQiOjQyfQ.dGVzdC1zaWduYXR1cmU"), // `aud` is neither string nor array
    seed("eyJhbGciOiJIUzI1NiJ9"), // one segment
    seed("eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ"), // two segments
    seed("eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ.c2ln.extra"), // four segments
    seed(".eyJpc3MiOiJqb2UifQ.c2ln"), // empty header segment
    seed("eyJhbGciOiJIUzI1NiJ9..c2ln"), // empty payload segment
    seed("e!Jh.eyJpc3MiOiJqb2UifQ.c2ln"), // outside the URL-safe alphabet
    seed("eyJh+GciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ.c2ln"), // '+' belongs to the STANDARD alphabet
    seed("eyJhbGciOiJIUzI1NiJ9=.eyJpc3MiOiJqb2UifQ.c2ln"), // padding is forbidden in compact form
    seed("eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ.c"), // len % 4 == 1 is never a valid base64 length
    seed("eyJhbGciOiJIUzI1NiJ9.\x00\x00\x00\x00.c2ln"), // NULs inside a segment
    seed("."), // the shortest thing with a dot in it
    seed("\xff\xfe\xfd.\xfc\xfb.\xfa"), // high bytes in all three segments
    seed("\xf0\x9f\x94\x91.\xf0\x9f\x94\x92.\xf0\x9f\x94\x93"), // 🔑.🔒.🔓
};

const fz = @import("fuzz_test.zig");
const ParseMark = fz.Marker(enum { accepted, refused, signature, claims });
const JwksMark = fz.Marker(enum { local_ok, local_refused, network_ok, network_refused, keys, skipped });
const TokenResponseMark = fz.Marker(enum { raw_ok, raw_refused, swept_ok, swept_refused });
const SignVerifyMark = fz.Marker(enum { hmac, asymmetric, genuine_accepted, flipped_refused });

test "fuzz: parse never panics on arbitrary compact-JWT bytes" {
    try testing.fuzz({}, fuzzParseSmith, .{ .corpus = &parse_seeds });
}

test "fuzz driver: JWT_FUZZ (parse)" {
    try fz.fuzz_driver.run(fuzzParse, .{ .prefix = "JWT_FUZZ", .name = "jwt-parse" });
}

test "fuzz harness: parse, 500 seeds, reaches every outcome" {
    try ParseMark.reach(fuzzParse, "jwt-parse", 500);
}

fn fuzzParseSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParse(std.testing.Smith, smith, testing.allocator);
}

fn fuzzParse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [512]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &parse_seeds);
    var parsed = parse(gpa, buf[0..len]) catch {
        ParseMark.mark(.refused);
        return;
    };
    defer parsed.deinit();
    ParseMark.mark(.accepted);
    if (parsed.signature.len != 0) ParseMark.mark(.signature);
    if (parsed.claims.iss != null or parsed.claims.exp != null or parsed.claims.sub != null) ParseMark.mark(.claims);
}

test "corpus: every token seed reaches parse, and what it decoded is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. Four
    // numbers, because acceptance alone would not be reach: the seed count, the
    // tokens accepted, the signature octets `parse` actually decoded, and the
    // registered claims it typed. The last two are the discriminating half —
    // an unsecured JWT has a legitimately EMPTY signature and no claims at all,
    // so a corpus of `alg:none` fragments would score full marks on
    // "accepted" while never once exercising base64url decode or the claim
    // type-checks, which is where every refusal in this parser lives.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var signature_octets: usize = 0;
    var registered_claims: usize = 0;
    for (parse_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var parsed = parse(testing.allocator, buf[0..len]) catch continue;
        defer parsed.deinit();
        accepted += 1;
        signature_octets += parsed.signature.len;
        if (parsed.claims.iss != null) registered_claims += 1;
        if (parsed.claims.sub != null) registered_claims += 1;
        if (parsed.claims.exp != null) registered_claims += 1;
        if (parsed.claims.nbf != null) registered_claims += 1;
        if (parsed.claims.iat != null) registered_claims += 1;
        if (parsed.claims.jti != null) registered_claims += 1;
        if (parsed.claims.aud != .none) registered_claims += 1; // `Audience` is a tagged union with a void `.none`
    }
    try testing.expectEqual(parse_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 27 seeds non-empty, 0 accepted, 0 signature
    // octets and 0 registered claims before the draw was fixed.
    try testing.expectEqual(@as(usize, 7), accepted);
    try testing.expectEqual(@as(usize, 102), signature_octets);
    try testing.expectEqual(@as(usize, 16), registered_claims);
}

test "malformed: bad base64url" {
    const gpa = testing.allocator;
    // '!' is outside the URL-safe alphabet.
    try testing.expectError(error.InvalidBase64, parse(gpa, "e!Jh.eyJpc3MiOiJqb2UifQ.c2ln"));
    // '+' and '/' belong to the STANDARD alphabet, not base64url.
    try testing.expectError(error.InvalidBase64, parse(gpa, "eyJh+GciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ.c2ln"));
    // Padding is forbidden in compact serialization.
    try testing.expectError(error.InvalidBase64, parse(gpa, "eyJhbGciOiJIUzI1NiJ9=.eyJpc3MiOiJqb2UifQ.c2ln"));
    // len % 4 == 1 is never a valid base64 length.
    try testing.expectError(error.InvalidBase64, parse(gpa, "eyJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UifQ.c"));
}

test "malformed: non-JSON and non-object header/payload, missing alg" {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;

    // Header decodes but is not JSON.
    try testing.expectError(error.InvalidJson, parse(gpa, buildToken(&buf, "not json at all",
        \\{"iss":"joe"}
    )));
    // Header is valid JSON but not an object.
    try testing.expectError(error.NotAnObject, parse(gpa, buildToken(&buf, "[1,2,3]",
        \\{"iss":"joe"}
    )));
    // Payload not an object.
    try testing.expectError(error.NotAnObject, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256"}
    , "\"just a string\"")));
    // Missing alg, and alg of the wrong type.
    try testing.expectError(error.MissingAlg, parse(gpa, buildToken(&buf,
        \\{"typ":"JWT"}
    ,
        \\{"iss":"joe"}
    )));
    try testing.expectError(error.MissingAlg, parse(gpa, buildToken(&buf,
        \\{"alg":123}
    ,
        \\{"iss":"joe"}
    )));
}

test "malformed: wrong-typed registered claims are rejected" {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;

    try testing.expectError(error.InvalidClaim, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":"1300819380"}
    )));
    try testing.expectError(error.InvalidClaim, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"iss":123}
    )));
    try testing.expectError(error.InvalidClaim, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"aud":123}
    )));
    try testing.expectError(error.InvalidClaim, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"aud":["ok",42]}
    )));
    try testing.expectError(error.InvalidClaim, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","kid":42}
    ,
        \\{"iss":"joe"}
    )));
}

test "SECURITY: RFC 7515 §4.1.11 `crit` — an unsupported critical header fails closed" {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;

    // A well-formed `crit` naming an extension header parameter that is also
    // really present in the header. This module implements NO JWS extension,
    // so the RFC's MUST applies: the JWS is invalid, not "verify and ignore".
    try testing.expectError(error.UnsupportedCritHeader, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","http://example.com/exp2":true,"crit":["http://example.com/exp2"]}
    ,
        \\{"iss":"joe"}
    )));
    // RFC 7797 `b64` is the canonical real-world case: an extension whose own
    // spec REQUIRES the `crit` marking. Unsupported here ⇒ rejected.
    try testing.expectError(error.UnsupportedCritHeader, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","b64":false,"crit":["b64"]}
    ,
        \\{"iss":"joe"}
    )));
    // Two names, only the second unknown — the whole list must be understood.
    try testing.expectError(error.UnsupportedCritHeader, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","b64":false,"x":1,"crit":["b64","x"]}
    ,
        \\{"iss":"joe"}
    )));

    // A token with NO crit still parses — the check must not be a blanket
    // rejection of every header.
    var ok = try parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","kid":"k1"}
    ,
        \\{"iss":"joe"}
    ));
    defer ok.deinit();
    try testing.expectEqual(@as(?[]const []const u8, null), ok.header.crit);
}

test "parse: a token over max_token_len is MalformedToken; a crit list over 16 entries is InvalidCrit" {
    const gpa = testing.allocator;

    // One byte over the cap: refused up front. (Without the cap this input
    // would fail later as InvalidBase64/InvalidJson, not MalformedToken.)
    const big = try gpa.alloc(u8, max_token_len + 1);
    defer gpa.free(big);
    @memset(big, 'A');
    big[max_token_len - 2] = '.';
    big[max_token_len - 1] = 'B';
    big[max_token_len] = '.';
    try testing.expectError(error.MalformedToken, parse(gpa, big));
    // At the cap the length check passes (the content is still garbage).
    if (parse(gpa, big[1..])) |*ok| {
        var t = ok.*;
        t.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expect(err != error.MalformedToken);

    // 17 well-formed distinct crit names would otherwise reach
    // UnsupportedCritHeader after the quadratic duplicate scan.
    var hdr_buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&hdr_buf);
    try w.writeAll("{\"alg\":\"HS256\"");
    var i: usize = 0;
    while (i < 17) : (i += 1) try w.print(",\"x{d}\":1", .{i});
    try w.writeAll(",\"crit\":[");
    i = 0;
    while (i < 17) : (i += 1) try w.print("{s}\"x{d}\"", .{ if (i == 0) "" else ",", i });
    try w.writeAll("]}");
    var buf: [1024]u8 = undefined;
    try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf, w.buffered(),
        \\{"iss":"joe"}
    )));
    // Exactly 16 entries pass the cap and fail only as not understood.
    w = .fixed(&hdr_buf);
    try w.writeAll("{\"alg\":\"HS256\"");
    i = 0;
    while (i < 16) : (i += 1) try w.print(",\"x{d}\":1", .{i});
    try w.writeAll(",\"crit\":[");
    i = 0;
    while (i < 16) : (i += 1) try w.print("{s}\"x{d}\"", .{ if (i == 0) "" else ",", i });
    try w.writeAll("]}");
    try testing.expectError(error.UnsupportedCritHeader, parse(gpa, buildToken(&buf, w.buffered(),
        \\{"iss":"joe"}
    )));
}

test "Claims: claim/claimStr/scopeGranted are total on a non-object raw" {
    const c: Claims = .{ .raw = .null };
    try testing.expectEqual(@as(?std.json.Value, null), c.claim("scope"));
    try testing.expectEqual(@as(?[]const u8, null), c.claimStr("scope"));
    try testing.expect(!scopeGranted(c, "read"));
}

test "RFC 7515 §4.1.11 `crit`: every degenerate form the RFC calls out is rejected" {
    const gpa = testing.allocator;
    var buf: [512]u8 = undefined;

    // Not an array.
    try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","b64":false,"crit":"b64"}
    ,
        \\{"iss":"joe"}
    )));
    // Empty array ("MUST NOT be empty").
    try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","crit":[]}
    ,
        \\{"iss":"joe"}
    )));
    // Non-string entry.
    try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","crit":[42]}
    ,
        \\{"iss":"joe"}
    )));
    // Empty-string entry.
    try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","":1,"crit":[""]}
    ,
        \\{"iss":"joe"}
    )));
    // Duplicate entry.
    try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","b64":false,"crit":["b64","b64"]}
    ,
        \\{"iss":"joe"}
    )));
    // A name that is not present in the JOSE header at all.
    try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf,
        \\{"alg":"HS256","crit":["b64"]}
    ,
        \\{"iss":"joe"}
    )));
    // RFC-registered names are forbidden in `crit` — including the ones this
    // module itself reads, which is exactly the shape that would let a
    // producer "critically" redefine `alg`/`kid`/`typ`.
    const registered_headers = [_][]const u8{
        \\{"alg":"HS256","crit":["alg"]}
        ,
        \\{"alg":"HS256","crit":["crit"]}
        ,
        \\{"alg":"HS256","kid":"k","crit":["kid"]}
        ,
        \\{"alg":"HS256","typ":"JWT","crit":["typ"]}
        ,
        \\{"alg":"HS256","cty":"x","crit":["cty"]}
        ,
        \\{"alg":"HS256","enc":"x","crit":["enc"]}
        ,
        \\{"alg":"HS256","zip":"DEF","crit":["zip"]}
        ,
        \\{"alg":"HS256","x5t#S256":"x","crit":["x5t#S256"]}
        ,
    };
    for (registered_headers) |header| {
        try testing.expectError(error.InvalidCrit, parse(gpa, buildToken(&buf, header,
            \\{"iss":"joe"}
        )));
    }
}

test "SECURITY: a cryptographically VALID token carrying `crit` is still rejected end-to-end" {
    // Positive control for the fail-closed claim: the HMAC is genuine, every
    // claim is fine, and the ONLY defect is the critical extension header.
    // A recipient that verified-and-ignored it would honour a token whose
    // producer explicitly said "do not process this without understanding
    // my extension" (RFC 8725 §3.3).
    const gpa = testing.allocator;
    const secret = "crit-test-secret-xxxxxxxxxxxxxxxxxxxxxxx";
    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"HS256","http://example.com/UNDEFINED":true,"crit":["http://example.com/UNDEFINED"]}
    ,
        \\{"iss":"https://issuer.example","aud":"api://svc","exp":100000}
    );
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, secret);
    const token = finishToken(&buf, si.len, &mac);

    // The same signing input + MAC, minus the crit header, DOES verify — so
    // the rejection below is provably about `crit`, not a broken signature.
    {
        var plain_buf: [512]u8 = undefined;
        const plain_si = signingInputInto(&plain_buf,
            \\{"alg":"HS256"}
        ,
            \\{"iss":"https://issuer.example","aud":"api://svc","exp":100000}
        );
        var plain_mac: [32]u8 = undefined;
        hmac_sha2.HmacSha256.create(&plain_mac, plain_si, secret);
        var good = try parseAndVerify(gpa, finishToken(&plain_buf, plain_si.len, &plain_mac), .{ .hmac = secret }, .{
            .now_s = 1000,
            .issuer = .{ .required = "https://issuer.example" },
            .audience = .{ .required = "api://svc" },
        });
        good.deinit();
    }

    try testing.expectError(error.UnsupportedCritHeader, parseAndVerify(gpa, token, .{ .hmac = secret }, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .{ .required = "api://svc" },
    }));
}

test "garbage sweep: arbitrary bytes never panic" {
    const gpa = testing.allocator;

    const fixed = [_][]const u8{
        ".",                                          "..",                         "...",   "....",
        "a",                                          "a.b",                        "a.b.c", "!!!.@@@.###",
        "\x00\x01.\x02\x03.\x04",                     "\xff\xfe\xfd.\xfc\xfb.\xfa", " . . ", "=.=.=",
        "à.é.î",
        "🔑.🔒.🔓",
        "eyJhbGciOiJIUzI1NiJ9.\x00\x00\x00\x00.c2ln",
    };
    for (fixed) |g| {
        if (parse(gpa, g)) |p| {
            var owned = p;
            owned.deinit();
            return error.TestUnexpectedResult; // none of these is a valid JWT
        } else |_| {} // any typed error is fine; the point is: no panic
    }

    // Deterministic pseudo-random byte soup, dots sprinkled in so the
    // splitter also gets exercised.
    var prng = std.Random.DefaultPrng.init(0x6a77745f70310000); // "jwt_p1"
    const random = prng.random();
    var buf: [96]u8 = undefined;
    var i: usize = 0;
    while (i < 512) : (i += 1) {
        const len = random.intRangeAtMost(usize, 0, buf.len);
        const soup = buf[0..len];
        random.bytes(soup);
        for (soup) |*b| {
            if (random.intRangeAtMost(u8, 0, 9) == 0) b.* = '.';
        }
        if (parse(gpa, soup)) |p| {
            var owned = p;
            owned.deinit(); // astronomically unlikely, but must not leak
        } else |_| {}
    }
}

// ── tests: signature verification (Part 2) ──────────────────────────────────

/// base64url-decode a test constant into `buf` (test-only; asserts validity).
fn b64uDecode(buf: []u8, s: []const u8) []const u8 {
    const decoder = std.base64.url_safe_no_pad.Decoder;
    const n = decoder.calcSizeForSlice(s) catch unreachable;
    decoder.decode(buf[0..n], s) catch unreachable;
    return buf[0..n];
}

/// Encode `b64url(header) '.' b64url(payload)` into `buf`; returns the
/// signing-input slice. Sign it, then call `finishToken`.
fn signingInputInto(buf: []u8, header_json: []const u8, payload_json: []const u8) []const u8 {
    const enc = std.base64.url_safe_no_pad.Encoder;
    var w: usize = 0;
    w += enc.encode(buf[w..], header_json).len;
    buf[w] = '.';
    w += 1;
    w += enc.encode(buf[w..], payload_json).len;
    return buf[0..w];
}

/// Append `'.' b64url(sig)` after the signing input already in `buf`.
fn finishToken(buf: []u8, signing_input_len: usize, sig: []const u8) []const u8 {
    const enc = std.base64.url_safe_no_pad.Encoder;
    buf[signing_input_len] = '.';
    const n = enc.encode(buf[signing_input_len + 1 ..], sig).len;
    return buf[0 .. signing_input_len + 1 + n];
}

/// RFC 7515 §A.1.1 HMAC key (the JWK's `k` member, base64url).
const rfc7515_a1_hmac_key_b64 =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

test "verify: RFC 7515 A.1 HS256 known-answer token" {
    var key_buf: [64]u8 = undefined;
    const secret = b64uDecode(&key_buf, rfc7515_a1_hmac_key_b64);
    const key: Key = .{ .hmac = secret };

    // The exact RFC token (== rfc7519_example_token) verifies.
    var parsed = try parse(testing.allocator, rfc7519_example_token);
    defer parsed.deinit();
    try verify(&parsed, key);

    // Wrong secret → BadSignature.
    try testing.expectError(error.BadSignature, verify(&parsed, .{ .hmac = "wrong-secret-xxxxxxxxxxxxxxxxxxxxxxxxxxx" }));

    // One flipped signature byte → BadSignature (flip a mid-signature base64
    // char so the segment stays valid base64url).
    var tampered_buf: [256]u8 = undefined;
    const tampered = tampered_buf[0..rfc7519_example_token.len];
    @memcpy(tampered, rfc7519_example_token);
    const last_dot = std.mem.findScalarLast(u8, tampered, '.').?;
    tampered[last_dot + 5] = if (tampered[last_dot + 5] == 'A') 'B' else 'A';
    var p_tampered = try parse(testing.allocator, tampered);
    defer p_tampered.deinit();
    try testing.expectError(error.BadSignature, verify(&p_tampered, key));

    // Truncated signature (wrong length for HS256) → BadSignature.
    const truncated = rfc7519_example_token[0 .. rfc7519_example_token.len - 8];
    var p_trunc = try parse(testing.allocator, truncated);
    defer p_trunc.deinit();
    try testing.expectError(error.BadSignature, verify(&p_trunc, key));
}

test "verify: RFC 7515 A.3 ES256 known-answer token" {
    // RFC 7515 §A.3.1 public key (JWK x/y) and §A.3.1/§A.3.3 token.
    var x_buf: [32]u8 = undefined;
    var y_buf: [32]u8 = undefined;
    _ = b64uDecode(&x_buf, "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU");
    _ = b64uDecode(&y_buf, "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0");
    const key = try Key.ecdsaP256FromCoords(x_buf, y_buf);

    const token =
        "eyJhbGciOiJFUzI1NiJ9" ++
        "." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" ++
        "." ++
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectEqual(Alg.ES256, parsed.alg);
    try verify(&parsed, key);

    // Same signature over a tampered payload → BadSignature.
    var buf: [512]u8 = undefined;
    var sig_buf: [64]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"ES256"}
    ,
        \\{"iss":"mallory","exp":1300819380}
    );
    const forged = finishToken(&buf, si.len, b64uDecode(&sig_buf, "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"));
    var p_forged = try parse(testing.allocator, forged);
    defer p_forged.deinit();
    try testing.expectError(error.BadSignature, verify(&p_forged, key));
}

test "verify: RFC 8037 A.4 Ed25519 known-answer signature" {
    // RFC 8037's JWS payload is the plain string "Example of Ed25519
    // signing" — not a JSON claims object — so it cannot go through
    // `parse`; exercise `verify` directly on a hand-built ParsedToken
    // (verify only reads alg/signing_input/signature).
    var x_buf: [32]u8 = undefined;
    _ = b64uDecode(&x_buf, "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo");
    const key = try Key.ed25519FromBytes(x_buf);

    var sig_buf: [64]u8 = undefined;
    const sig = b64uDecode(&sig_buf, "hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg");
    const signing_input = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc";

    var kat: ParsedToken = .{
        .header = .{ .alg = "EdDSA" },
        .claims = .{ .raw = .null },
        .signing_input = signing_input,
        .signature = sig,
        .alg = .EdDSA,
        .arena = undefined, // never deinit'd; verify does not touch it
    };
    try verify(&kat, key);

    // Flip one signature byte → BadSignature.
    sig_buf[7] ^= 0x01;
    try testing.expectError(error.BadSignature, verify(&kat, key));
    sig_buf[7] ^= 0x01;
    // Flip the signing input instead → BadSignature.
    kat.signing_input = "eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmd";
    try testing.expectError(error.BadSignature, verify(&kat, key));
}

test "verify: HS384/HS512 round-trip, cross-length rejection" {
    const secret = "another-shared-secret-of-decent-length-long-enough-for-hs512-xxx";

    inline for (.{
        .{ hmac_sha2.HmacSha384, "HS384" },
        .{ hmac_sha2.HmacSha512, "HS512" },
    }) |case| {
        const Mac = case[0];
        var buf: [512]u8 = undefined;
        const si = signingInputInto(&buf, "{\"alg\":\"" ++ case[1] ++ "\"}",
            \\{"exp":1000,"iss":"joe"}
        );
        var mac: [Mac.mac_length]u8 = undefined;
        Mac.create(&mac, si, secret);
        const token = finishToken(&buf, si.len, &mac);

        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try verify(&parsed, .{ .hmac = secret });
        try testing.expectError(error.BadSignature, verify(&parsed, .{ .hmac = "not-it-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" }));
        // Empty HMAC secret is never usable.
        try testing.expectError(error.InvalidKey, verify(&parsed, .{ .hmac = "" }));
    }

    // An HS384-length MAC on an HS512 token is a length mismatch.
    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"HS512"}
    ,
        \\{"exp":1000}
    );
    var mac384: [hmac_sha2.HmacSha384.mac_length]u8 = undefined;
    hmac_sha2.HmacSha384.create(&mac384, si, secret);
    const token = finishToken(&buf, si.len, &mac384);
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectError(error.BadSignature, verify(&parsed, .{ .hmac = secret }));
}

test "HMAC key floor: exactly the hash size per algorithm, on both sides (RFC 7518 §3.2)" {
    // Pins the boundary itself: one byte short is refused by sign and verify,
    // the hash size works -- per algorithm, so a single 32-byte floor or an
    // off-by-one cannot pass (delta audit 2026-10-26).
    const gpa = testing.allocator;
    const key = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    inline for (.{ .{ "hs256", 32 }, .{ "hs384", 48 }, .{ "hs512", 64 } }) |case| {
        const n = case[1];
        const short = @unionInit(SigningKey, case[0], key[0 .. n - 1]);
        try testing.expectError(error.InvalidKey, encodeJson(gpa, "{}", short, .{}));
        const token = try encodeJson(gpa, "{}", @unionInit(SigningKey, case[0], key[0..n]), .{});
        defer gpa.free(token);
        var parsed = try parse(gpa, token);
        defer parsed.deinit();
        try verify(&parsed, .{ .hmac = key[0..n] });
        try testing.expectError(error.InvalidKey, verify(&parsed, .{ .hmac = key[0 .. n - 1] }));
    }
}

test "verify: ES256/ES384 generated round-trip, tampering" {
    inline for (.{
        .{ EcdsaP256Sha256, "ES256", Alg.ES256 },
        .{ EcdsaP384Sha384, "ES384", Alg.ES384 },
    }) |case| {
        const Scheme = case[0];
        const kp = try Scheme.KeyPair.generateDeterministic(
            @as([Scheme.KeyPair.seed_length]u8, @splat(0x42)),
        );
        // Wrap via the coords constructor — the same path P4's JWK takes.
        const sec1 = kp.public_key.toUncompressedSec1();
        const fe_len = (sec1.len - 1) / 2;
        const key = if (fe_len == 32)
            try Key.ecdsaP256FromCoords(sec1[1..33].*, sec1[33..65].*)
        else
            try Key.ecdsaP384FromCoords(sec1[1..49].*, sec1[49..97].*);

        var buf: [512]u8 = undefined;
        const si = signingInputInto(&buf, "{\"alg\":\"" ++ case[1] ++ "\"}",
            \\{"exp":1000,"iss":"joe","scope":"read"}
        );
        const sig = try kp.sign(si, null);
        const sig_bytes = sig.toBytes(); // raw fixed-width R‖S — JWS layout
        const token = finishToken(&buf, si.len, &sig_bytes);

        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectEqual(case[2], parsed.alg);
        try verify(&parsed, key);

        // Same signature over a different payload → BadSignature.
        var buf2: [512]u8 = undefined;
        const si2 = signingInputInto(&buf2, "{\"alg\":\"" ++ case[1] ++ "\"}",
            \\{"exp":1000,"iss":"joe","scope":"admin"}
        );
        const forged = finishToken(&buf2, si2.len, &sig_bytes);
        var p_forged = try parse(testing.allocator, forged);
        defer p_forged.deinit();
        try testing.expectError(error.BadSignature, verify(&p_forged, key));

        // Corrupted signature byte → BadSignature.
        var bad_sig = sig_bytes;
        bad_sig[10] ^= 0x01;
        var buf3: [512]u8 = undefined;
        const si3 = signingInputInto(&buf3, "{\"alg\":\"" ++ case[1] ++ "\"}",
            \\{"exp":1000,"iss":"joe","scope":"read"}
        );
        const corrupted = finishToken(&buf3, si3.len, &bad_sig);
        var p_corrupted = try parse(testing.allocator, corrupted);
        defer p_corrupted.deinit();
        try testing.expectError(error.BadSignature, verify(&p_corrupted, key));

        // A different keypair's key → BadSignature.
        const other = try Scheme.KeyPair.generateDeterministic(
            @as([Scheme.KeyPair.seed_length]u8, @splat(0x43)),
        );
        const other_key = switch (Scheme) {
            EcdsaP256Sha256 => Key{ .ecdsa_p256 = other.public_key },
            EcdsaP384Sha384 => Key{ .ecdsa_p384 = other.public_key },
            else => unreachable,
        };
        try testing.expectError(error.BadSignature, verify(&parsed, other_key));
    }
}

test "verify: EdDSA generated round-trip through a full token" {
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x24)));
    const key = try Key.ed25519FromBytes(kp.public_key.toBytes());

    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"EdDSA"}
    ,
        \\{"exp":1000,"sub":"user-1"}
    );
    const sig = try kp.sign(si, null);
    const sig_bytes = sig.toBytes();
    const token = finishToken(&buf, si.len, &sig_bytes);

    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectEqual(Alg.EdDSA, parsed.alg);
    try verify(&parsed, key);

    // Tampered payload under the same signature → BadSignature.
    var buf2: [512]u8 = undefined;
    const si2 = signingInputInto(&buf2,
        \\{"alg":"EdDSA"}
    ,
        \\{"exp":1000,"sub":"user-2"}
    );
    const forged = finishToken(&buf2, si2.len, &sig_bytes);
    var p_forged = try parse(testing.allocator, forged);
    defer p_forged.deinit();
    try testing.expectError(error.BadSignature, verify(&p_forged, key));

    // A different keypair's public key → BadSignature.
    const other = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x25)));
    try testing.expectError(error.BadSignature, verify(&parsed, .{ .ed25519 = other.public_key }));
}

// The RFC 9964 Appendix A.1 vectors live in their own file (they are ~9 KB of
// base64), and a bare `@import` re-export would NOT pull their tests into this
// binary -- see CONVENTIONS.md §6 step 3, the dark-tests rule.
test {
    _ = @import("rfc9964_vectors.zig");
    _ = @import("rfc7520_vectors.zig");
    _ = @import("encode.zig");
    _ = @import("pem_test.zig");
    _ = @import("cache.zig");
    _ = @import("dpop.zig");
    _ = @import("dpop_test.zig");
    _ = @import("dpop_oracle_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("stackprobe_test.zig");
    _ = @import("go_oracle_test.zig");
    _ = @import("ed25519.zig");
    _ = @import("audit_test.zig");
}

test "Key holds no expanded ML-DSA key by value (68 KB Key, ~680 KiB parseJwks stack before 2026-11-28)" {
    // The smallest expanded key (ML-DSA-44) is 21 KB; every by-value variant
    // (RSA's modulus, the EC points) is far below a quarter of it.
    try testing.expect(@sizeOf(Key) < @sizeOf(MlDsa44.PublicKey) / 4);
    try testing.expect(@sizeOf(Jwk) < @sizeOf(MlDsa44.PublicKey) / 4);
}

test "parseJwks: an AKP key lives in the set's arena and verifies after the parse returns (2026-11-28)" {
    const kp = try MlDsa87.KeyPair.generateDeterministic(@as([32]u8, @splat(0x52)));
    var pub_b64: [std.base64.url_safe_no_pad.Encoder.calcSize(MlDsa87.PublicKey.encoded_length)]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&pub_b64, &kp.public_key.toBytes());
    const json = try std.fmt.allocPrint(testing.allocator, "{{\"keys\":[{{\"kty\":\"AKP\",\"alg\":\"ML-DSA-87\",\"kid\":\"pq\",\"pub\":\"{s}\"}}]}}", .{&pub_b64});
    defer testing.allocator.free(json);
    var set = try parseJwks(testing.allocator, json);
    defer set.deinit();
    try testing.expectEqual(@as(usize, 1), set.keys.len);
    const jwk = set.keyForKid("pq").?;
    try testing.expect(jwk.key == .ml_dsa_87);
    // The pointee is a copy in the arena, not the caller's key pair.
    try testing.expect(@intFromPtr(jwk.key.ml_dsa_87) != @intFromPtr(&kp.public_key));
    const token = try encode(testing.allocator, .{ .sub = "x" }, .{ .ml_dsa_87 = &kp }, .{ .kid = "pq" });
    defer testing.allocator.free(token);
    var parsed = try parseVerifyJwks(testing.allocator, token, set, .{ .now_s = 1000, .require_exp = false, .issuer = .any, .audience = .any });
    parsed.deinit();
}

test "verify: ML-DSA-65 round-trip through a full token (RFC 9964)" {
    // Self-consistency for the WIRING, not for the algorithm: ML-DSA itself is
    // anchored by std's own FIPS-204 vectors, and what this file adds is the
    // JOSE binding (alg name, empty context, raw signature bytes). Those are
    // what this exercises.
    const kp = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x31)));
    var pk_store: MlDsa65.PublicKey = undefined;
    const key = try Key.mlDsa65FromBytes(&pk_store, kp.public_key.toBytes());

    // An ML-DSA-65 signature is 3309 bytes -> ~4412 base64url characters, so
    // the token buffer is an order of magnitude past what an ES256 test needs.
    var buf: [8192]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"ML-DSA-65"}
    ,
        \\{"exp":1000,"sub":"user-1"}
    );
    const sig = try kp.sign(si, null);
    const sig_bytes = sig.toBytes();
    try testing.expectEqual(@as(usize, 3309), sig_bytes.len);
    const token = finishToken(&buf, si.len, &sig_bytes);

    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectEqual(Alg.@"ML-DSA-65", parsed.alg);
    try verify(&parsed, key);

    // Tampered payload under the same signature -> BadSignature.
    var buf2: [8192]u8 = undefined;
    const si2 = signingInputInto(&buf2,
        \\{"alg":"ML-DSA-65"}
    ,
        \\{"exp":1000,"sub":"user-2"}
    );
    const forged = finishToken(&buf2, si2.len, &sig_bytes);
    var p_forged = try parse(testing.allocator, forged);
    defer p_forged.deinit();
    try testing.expectError(error.BadSignature, verify(&p_forged, key));

    // A different key of the SAME parameter set -> BadSignature.
    const other = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x32)));
    try testing.expectError(error.BadSignature, verify(&parsed, .{ .ml_dsa_65 = &other.public_key }));

    // A key of a DIFFERENT parameter set -> AlgKeyMismatch, not BadSignature:
    // the mismatch is caught by the alg/key pairing, before any verification.
    const kp44 = try MlDsa44.KeyPair.generateDeterministic(@as([32]u8, @splat(0x33)));
    try testing.expectError(error.AlgKeyMismatch, verify(&parsed, .{ .ml_dsa_44 = &kp44.public_key }));
}

test "verify: ML-DSA sizes are exactly FIPS 204's, which is what a JWS carries" {
    // RFC 9964 §2 puts the raw FIPS-204 encodings on the wire with no extra
    // framing, so these lengths ARE the interop contract. Pinned as constants
    // rather than derived, so a change in std shows up here as a failure
    // instead of silently redefining what we claim to accept.
    try testing.expectEqual(@as(usize, 1312), MlDsa44.PublicKey.encoded_length);
    try testing.expectEqual(@as(usize, 1952), MlDsa65.PublicKey.encoded_length);
    try testing.expectEqual(@as(usize, 2592), MlDsa87.PublicKey.encoded_length);
    try testing.expectEqual(@as(usize, 2420), MlDsa44.Signature.encoded_length);
    try testing.expectEqual(@as(usize, 3309), MlDsa65.Signature.encoded_length);
    try testing.expectEqual(@as(usize, 4627), MlDsa87.Signature.encoded_length);
}

test "parseJwks: kty AKP carries its parameter set in alg, and verifies a token" {
    const kp = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x41)));
    const pk_bytes = kp.public_key.toBytes();

    var pub_b64: [3000]u8 = undefined;
    const pub_s = pub_b64[0..std.base64.url_safe_no_pad.Encoder.encode(&pub_b64, &pk_bytes).len];

    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(testing.allocator);
    try doc.appendSlice(testing.allocator, "{\"keys\":[{\"kty\":\"AKP\",\"kid\":\"pq1\",\"alg\":\"ML-DSA-65\",\"pub\":\"");
    try doc.appendSlice(testing.allocator, pub_s);
    try doc.appendSlice(testing.allocator, "\"}]}");

    var set = try parseJwks(testing.allocator, doc.items);
    defer set.deinit();
    try testing.expectEqual(@as(usize, 1), set.keys.len);
    try testing.expectEqual(@as(usize, 0), set.skipped.len);
    try testing.expect(set.keys[0].key == .ml_dsa_65);

    var buf: [8192]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"ML-DSA-65","kid":"pq1"}
    ,
        \\{"exp":1000,"sub":"user-1"}
    );
    const sig = try kp.sign(si, null);
    const token = finishToken(&buf, si.len, &sig.toBytes());
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try verifyWithJwks(&parsed, set);
}

test "parseJwks: an AKP key without alg is skipped -- the set is NOT inferred from pub's length" {
    // RFC 9964 makes alg REQUIRED on AKP keys. The three public-key lengths
    // are distinct, so inferring the parameter set would "work" -- and would
    // accept a key whose alg claims one set and whose bytes are another, which
    // is the algorithm-confusion shape RFC 8725 §3.1 exists to close.
    const kp = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x42)));
    const pk_bytes = kp.public_key.toBytes();
    var pub_b64: [3000]u8 = undefined;
    const pub_s = pub_b64[0..std.base64.url_safe_no_pad.Encoder.encode(&pub_b64, &pk_bytes).len];

    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(testing.allocator);
    try doc.appendSlice(testing.allocator, "{\"keys\":[{\"kty\":\"AKP\",\"kid\":\"pq1\",\"pub\":\"");
    try doc.appendSlice(testing.allocator, pub_s);
    try doc.appendSlice(testing.allocator, "\"}]}");

    var set = try parseJwks(testing.allocator, doc.items);
    defer set.deinit();
    try testing.expectEqual(@as(usize, 0), set.keys.len);
    try testing.expectEqual(@as(usize, 1), set.skipped.len);
    try testing.expectEqual(JwkSkipReason.missing_alg, set.skipped[0].reason);
}

test "parseJwks: an AKP key whose pub length contradicts its alg is skipped" {
    const kp = try MlDsa44.KeyPair.generateDeterministic(@as([32]u8, @splat(0x43)));
    const pk_bytes = kp.public_key.toBytes(); // 1312 bytes: an ML-DSA-44 key
    var pub_b64: [3000]u8 = undefined;
    const pub_s = pub_b64[0..std.base64.url_safe_no_pad.Encoder.encode(&pub_b64, &pk_bytes).len];

    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(testing.allocator);
    // ...presented as ML-DSA-65, whose keys are 1952 bytes.
    try doc.appendSlice(testing.allocator, "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"");
    try doc.appendSlice(testing.allocator, pub_s);
    try doc.appendSlice(testing.allocator, "\"}]}");

    var set = try parseJwks(testing.allocator, doc.items);
    defer set.deinit();
    try testing.expectEqual(@as(usize, 0), set.keys.len);
    try testing.expectEqual(@as(usize, 1), set.skipped.len);
    try testing.expectEqual(JwkSkipReason.invalid_key, set.skipped[0].reason);
}

test "parseJwks: the pub-length guard holds for ML-DSA-44 and -87 too, not just -65" {
    // The three arms are textually identical, so a regression would most
    // plausibly hit all three — but only the -65 arm was pinned, and deleting
    // the other two left the suite green. Each arm gets a key of the WRONG
    // parameter set presented under its own `alg`.
    const kp65 = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x44)));
    const kp87 = try MlDsa87.KeyPair.generateDeterministic(@as([32]u8, @splat(0x45)));
    const pk65 = kp65.public_key.toBytes(); // 1952
    const pk87 = kp87.public_key.toBytes(); // 2592

    // ML-DSA-44 (1312) offered a 1952-byte key; ML-DSA-87 (2592) offered 1952.
    inline for (.{ .{ "ML-DSA-44", &pk65 }, .{ "ML-DSA-87", &pk65 }, .{ "ML-DSA-44", &pk87 } }) |case| {
        var pub_b64: [4000]u8 = undefined;
        const pub_s = pub_b64[0..std.base64.url_safe_no_pad.Encoder.encode(&pub_b64, case[1]).len];

        var doc: std.ArrayList(u8) = .empty;
        defer doc.deinit(testing.allocator);
        try doc.appendSlice(testing.allocator, "{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"" ++ case[0] ++ "\",\"pub\":\"");
        try doc.appendSlice(testing.allocator, pub_s);
        try doc.appendSlice(testing.allocator, "\"}]}");

        var set = try parseJwks(testing.allocator, doc.items);
        defer set.deinit();
        try testing.expectEqual(@as(usize, 0), set.keys.len);
        try testing.expectEqual(@as(usize, 1), set.skipped.len);
        try testing.expectEqual(JwkSkipReason.invalid_key, set.skipped[0].reason);
    }
}

test "SECURITY: a network JWKS that publishes a private key is refused, every kty" {
    // A published JWKS carries public keys. A private component in one means
    // the signing half is readable by anyone who can GET the document, so a
    // token that key "verifies" is forgeable — trusting it would authenticate
    // forgeries as genuine. RFC 7517 §4 and RFC 9964 §3 both say MUST NOT.
    const kp = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x46)));
    const pk_bytes = kp.public_key.toBytes();
    var pub_b64: [4000]u8 = undefined;
    const pub_s = pub_b64[0..std.base64.url_safe_no_pad.Encoder.encode(&pub_b64, &pk_bytes).len];

    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(testing.allocator);
    try doc.appendSlice(testing.allocator, "{\"keys\":[{\"kty\":\"AKP\",\"kid\":\"pq1\",\"alg\":\"ML-DSA-65\",\"priv\":\"AAAA\",\"pub\":\"");
    try doc.appendSlice(testing.allocator, pub_s);
    try doc.appendSlice(testing.allocator, "\"}]}");

    // Locally configured: a private key is a legitimate thing to hold, and the
    // module never reads it — the key stays usable for verification.
    var local = try parseJwksSource(testing.allocator, doc.items, .local);
    defer local.deinit();
    try testing.expectEqual(@as(usize, 1), local.keys.len);

    // Fetched over the network: refused, and the reason says why.
    var net = try parseJwksSource(testing.allocator, doc.items, .network);
    defer net.deinit();
    try testing.expectEqual(@as(usize, 0), net.keys.len);
    try testing.expectEqual(@as(usize, 1), net.skipped.len);
    try testing.expectEqual(JwkSkipReason.priv_from_network, net.skipped[0].reason);

    // `d` is the same story for RSA/EC/OKP — the check is not AKP-only.
    const rsa_doc =
        \\{"keys":[{"kty":"RSA","kid":"r1","n":"AQAB","e":"AQAB","d":"AQAB"}]}
    ;
    var rsa_net = try parseJwksSource(testing.allocator, rsa_doc, .network);
    defer rsa_net.deinit();
    try testing.expectEqual(@as(usize, 0), rsa_net.keys.len);
    try testing.expectEqual(@as(usize, 1), rsa_net.skipped.len);
    try testing.expectEqual(JwkSkipReason.priv_from_network, rsa_net.skipped[0].reason);
}

test "verify: alg none is always rejected, key or no key (RFC 8725 §2.1)" {
    const unsecured = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UifQ.";
    var parsed = try parse(testing.allocator, unsecured);
    defer parsed.deinit();

    try testing.expectError(error.UnsecuredToken, verify(&parsed, .{ .hmac = "secret" }));
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(7)));
    try testing.expectError(error.UnsecuredToken, verify(&parsed, .{ .ed25519 = kp.public_key }));
}

test "verify: alg confusion — token alg must match the key type" {
    const ed_kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(9)));
    const ec256_kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(@as([32]u8, @splat(9)));
    const ec384_kp = try EcdsaP384Sha384.KeyPair.generateDeterministic(@as([48]u8, @splat(9)));

    // The RFC 8725 §2.1 downgrade: attacker takes a server that holds an
    // asymmetric PUBLIC key, mints an HS256 token HMAC'd with those public
    // key bytes. The tag check must refuse before any MAC math happens.
    const pub_bytes = ed_kp.public_key.toBytes();
    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":1000,"admin":true}
    );
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, &pub_bytes);
    const hs_token = finishToken(&buf, si.len, &mac);
    var hs_parsed = try parse(testing.allocator, hs_token);
    defer hs_parsed.deinit();
    try testing.expectError(error.AlgKeyMismatch, verify(&hs_parsed, .{ .ed25519 = ed_kp.public_key }));
    try testing.expectError(error.AlgKeyMismatch, verify(&hs_parsed, .{ .ecdsa_p256 = ec256_kp.public_key }));
    try testing.expectError(error.AlgKeyMismatch, verify(&hs_parsed, .{ .ecdsa_p384 = ec384_kp.public_key }));

    // Asymmetric algs offered an HMAC key (or the wrong curve) also refuse.
    var buf2: [512]u8 = undefined;
    inline for (.{ "ES256", "ES384", "EdDSA" }) |alg_name| {
        const si2 = signingInputInto(&buf2, "{\"alg\":\"" ++ alg_name ++ "\"}",
            \\{"exp":1000}
        );
        const t = finishToken(&buf2, si2.len, "dummy-signature-bytes");
        var p = try parse(testing.allocator, t);
        defer p.deinit();
        try testing.expectError(error.AlgKeyMismatch, verify(&p, .{ .hmac = "secret" }));
    }
    // Right family, wrong curve.
    const si3 = signingInputInto(&buf2,
        \\{"alg":"ES256"}
    ,
        \\{"exp":1000}
    );
    const es_token = finishToken(&buf2, si3.len, "dummy-signature-bytes");
    var es_parsed = try parse(testing.allocator, es_token);
    defer es_parsed.deinit();
    try testing.expectError(error.AlgKeyMismatch, verify(&es_parsed, .{ .ecdsa_p384 = ec384_kp.public_key }));
    try testing.expectError(error.AlgKeyMismatch, verify(&es_parsed, .{ .ed25519 = ed_kp.public_key }));
}

test "verify: an unknown alg → UnsupportedAlg; PS* against a non-RSA key → AlgKeyMismatch" {
    var buf: [512]u8 = undefined;
    inline for (.{ .{ "XS999", error.UnsupportedAlg }, .{ "PS256", error.AlgKeyMismatch }, .{ "PS512", error.AlgKeyMismatch } }) |case| {
        const si = signingInputInto(&buf, "{\"alg\":\"" ++ case[0] ++ "\"}",
            \\{"exp":1000}
        );
        const token = finishToken(&buf, si.len, "some-signature");
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectError(case[1], verify(&parsed, .{ .hmac = "secret" }));
    }
}

test "verify: ML-DSA wrong-length signatures are BadSignature, never an OOB read" {
    // The explicit length check in `verifyMlDsa` sits in front of a
    // slice-to-array coercion of 2420/3309/4627 bytes. Deleting it left the
    // whole suite green until this test existed: ML-DSA was the only family
    // without the wrong-length case its siblings have had all along (see
    // "verify: wrong-length or garbage signatures never panic" for ES/EdDSA
    // and the RSA one below). In Debug a regression is a remote panic; in
    // ReleaseFast, which this suite also builds, there is no bounds check and
    // it becomes a silent read of adjacent heap fed into `Signature.fromBytes`.
    const kp = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x31)));
    var pk_store: MlDsa65.PublicKey = undefined;
    const key = try Key.mlDsa65FromBytes(&pk_store, kp.public_key.toBytes());

    var buf: [8192]u8 = undefined;
    // Empty, tiny, one short, one long, and the sizes of the OTHER two
    // parameter sets — the last two are the ones a real mix-up produces.
    inline for (.{ 0, 1, 64, 2420, 3308, 3310, 4627 }) |bad_len| {
        const si = signingInputInto(&buf,
            \\{"alg":"ML-DSA-65"}
        ,
            \\{"exp":1000}
        );
        const token = finishToken(&buf, si.len, &(@as([bad_len]u8, @splat(0xAB))));
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectError(error.BadSignature, verify(&parsed, key));
    }

    // Right length, arbitrary bytes: rejected by verification, not a panic.
    const si = signingInputInto(&buf,
        \\{"alg":"ML-DSA-65"}
    ,
        \\{"exp":1000}
    );
    const token = finishToken(&buf, si.len, &(@as([3309]u8, @splat(0xAB))));
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectError(error.BadSignature, verify(&parsed, key));
}

test "verify: wrong-length or garbage signatures never panic" {
    const ec_kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(@as([32]u8, @splat(1)));
    const ed_kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(1)));
    const ec_key: Key = .{ .ecdsa_p256 = ec_kp.public_key };
    const ed_key: Key = .{ .ed25519 = ed_kp.public_key };

    var buf: [512]u8 = undefined;
    // Truncated (63), oversized (65), empty, and garbage-but-right-length
    // (64) signatures for ES256; same lengths against EdDSA.
    inline for (.{ "ES256", "EdDSA" }) |alg_name| {
        const key = if (comptime std.mem.eql(u8, alg_name, "ES256")) ec_key else ed_key;
        inline for (.{ 0, 1, 63, 65, 96, 128 }) |bad_len| {
            const si = signingInputInto(&buf, "{\"alg\":\"" ++ alg_name ++ "\"}",
                \\{"exp":1000}
            );
            const token = finishToken(&buf, si.len, &(@as([bad_len]u8, @splat(0xAB))));
            var parsed = try parse(testing.allocator, token);
            defer parsed.deinit();
            try testing.expectError(error.BadSignature, verify(&parsed, key));
        }
        // Right length, arbitrary bytes: rejected, not a panic.
        const si = signingInputInto(&buf, "{\"alg\":\"" ++ alg_name ++ "\"}",
            \\{"exp":1000}
        );
        const token = finishToken(&buf, si.len, &(@as([64]u8, @splat(0xAB))));
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectError(error.BadSignature, verify(&parsed, key));
    }

    // ES384 with an ES256-length signature.
    const si = signingInputInto(&buf,
        \\{"alg":"ES384"}
    ,
        \\{"exp":1000}
    );
    const token = finishToken(&buf, si.len, &(@as([64]u8, @splat(0xCD))));
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    const ec384_kp = try EcdsaP384Sha384.KeyPair.generateDeterministic(@as([48]u8, @splat(1)));
    try testing.expectError(error.BadSignature, verify(&parsed, .{ .ecdsa_p384 = ec384_kp.public_key }));
}

test "Key constructors: invalid key bytes → InvalidKey, never a panic" {
    // (0,0) is not on P-256/P-384 (b != 0), and all-0xFF exceeds the field.
    try testing.expectError(error.InvalidKey, Key.ecdsaP256FromCoords(@as([32]u8, @splat(0)), @as([32]u8, @splat(0))));
    try testing.expectError(error.InvalidKey, Key.ecdsaP256FromCoords(@as([32]u8, @splat(0xFF)), @as([32]u8, @splat(0xFF))));
    try testing.expectError(error.InvalidKey, Key.ecdsaP384FromCoords(@as([48]u8, @splat(0)), @as([48]u8, @splat(0))));
    try testing.expectError(error.InvalidKey, Key.ecdsaP384FromCoords(@as([48]u8, @splat(0xFF)), @as([48]u8, @splat(0xFF))));
    // Non-canonical Ed25519 encoding.
    try testing.expectError(error.InvalidKey, Key.ed25519FromBytes(@as([32]u8, @splat(0xFF))));
}

test "parseAndVerify: end-to-end happy path and each failure stage" {
    const gpa = testing.allocator;
    const secret = "shared-secret-for-the-e2e-test-xxxxxxxxx";

    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"iss":"https://issuer.example","aud":"api://svc","exp":2000,"scope":"read write"}
    );
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, secret);
    const token = finishToken(&buf, si.len, &mac);

    // Good token + key + claims → the one call succeeds (issuer + audience
    // pinned, proving both are enforced end-to-end).
    var verified = try parseAndVerify(gpa, token, .{ .hmac = secret }, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .{ .required = "api://svc" },
    });
    defer verified.deinit();
    try testing.expectEqualStrings("read write", verified.claims.claimStr("scope").?);

    // Bad signature → BadSignature (and no leak — testing.allocator checks).
    // These failure-stage checks fail before/independent of iss/aud, so both
    // policies opt out with `.any`.
    try testing.expectError(error.BadSignature, parseAndVerify(
        gpa,
        token,
        .{ .hmac = "wrong-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" },
        .{ .now_s = 1000, .issuer = .any, .audience = .any },
    ));
    // Wrong key type → AlgKeyMismatch.
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(3)));
    try testing.expectError(error.AlgKeyMismatch, parseAndVerify(
        gpa,
        token,
        .{ .ed25519 = kp.public_key },
        .{ .now_s = 1000, .issuer = .any, .audience = .any },
    ));
    // Valid signature but expired claims → Expired.
    try testing.expectError(error.Expired, parseAndVerify(
        gpa,
        token,
        .{ .hmac = secret },
        .{ .now_s = 5000, .issuer = .any, .audience = .any },
    ));
    // Malformed token → the parse error surfaces unchanged.
    try testing.expectError(error.MalformedToken, parseAndVerify(
        gpa,
        "not-a-token",
        .{ .hmac = secret },
        .{ .now_s = 1000, .issuer = .any, .audience = .any },
    ));
}

// ── tests: RSA signature verification (Part 3) ──────────────────────────────

/// RFC 7515 §A.2.1 RSA-2048 key, transcribed from the JWK in the RFC
/// (base64url `n` / `e`, plus the private exponent `d` used only by the
/// test-local signer below).
const rfc7515_a2_n_b64 =
    "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp" ++
    "-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOW" ++
    "vG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUs" ++
    "LA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9k" ++
    "G4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2" ++
    "PAcDTW9gb54h4FRWyuXpoQ";
const rfc7515_a2_e_b64 = "AQAB";
const rfc7515_a2_d_b64 =
    "Eq5xpGnNCivDflJsRQBXHx1hdR1k6Ulwe2JZD50LpXyWPEAeP88vLNO97IjlA7_G" ++
    "Q5sLKMgvfTeXZx9SE-7YwVol2NXOoAJe46sui395IW_GO-pWJ1O0BkTGoVEn2bKV" ++
    "RUCgu-GjBVaYLU6f3l9kJfFNS3E0QbVdxzubSu3Mkqzjkn439X0M_V51gfpRLI9J" ++
    "YanrC4D4qAdGcopV_0ZHHzQlBjudU2QvXt4ehNYTCBr6XCLQUShb1juUO1ZdiYoF" ++
    "aFQT5Tw8bGUl_x_jTj3ccPDVZFD9pIuhLhBOneufuBiB4cS98l2SR_RQyGWSeWjn" ++
    "czT0QU91p1DhOVRuOopznQ";

/// RFC 7515 §A.2: header {"alg":"RS256"}, the §A.1 payload, and the
/// RSASSA-PKCS1-v1_5 SHA-256 signature from the RFC.
const rfc7515_a2_token =
    "eyJhbGciOiJSUzI1NiJ9" ++
    "." ++
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt" ++
    "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ" ++
    "." ++
    "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7" ++
    "AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4" ++
    "BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K" ++
    "0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv" ++
    "hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB" ++
    "p0igcN_IoypGlUPQGe77Rw";

/// Build the RFC A.2 public key via the JWK-shaped constructor.
fn rfc7515A2Key() Key {
    var n_buf: [256]u8 = undefined;
    var e_buf: [8]u8 = undefined;
    return Key.rsaFromModExp(
        b64uDecode(&n_buf, rfc7515_a2_n_b64),
        b64uDecode(&e_buf, rfc7515_a2_e_b64),
    ) catch unreachable;
}

/// Test-only RSASSA-PKCS1-v1_5 signer (RFC 8017 §8.2.1): EMSA-PKCS1-v1_5
/// encode with the SHA-2 DigestInfo prefixes from §9.2 Notes 1, then
/// `em^d mod n` via std.crypto.ff. Only exists so RS384/RS512 (which have
/// no RFC KAT) get real round-trip coverage without leaving std.
fn rsaTestSign(
    comptime Hash: type,
    comptime k: usize,
    signing_input: []const u8,
    n_bytes: []const u8,
    d_bytes: []const u8,
) [k]u8 {
    const digest_info: []const u8 = switch (Hash) {
        sha2.Sha256 => &.{
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
            0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20,
        },
        sha2.Sha384 => &.{
            0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
            0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30,
        },
        sha2.Sha512 => &.{
            0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01,
            0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40,
        },
        else => @compileError("unsupported hash"),
    };
    // EM = 0x00 01 FF…FF 00 || DigestInfo || H(signing_input).
    var em: [k]u8 = undefined;
    const t_len = digest_info.len + Hash.digest_length;
    em[0] = 0x00;
    em[1] = 0x01;
    @memset(em[2 .. k - t_len - 1], 0xFF);
    em[k - t_len - 1] = 0x00;
    @memcpy(em[k - t_len ..][0..digest_info.len], digest_info);
    Hash.hash(signing_input, em[k - Hash.digest_length ..][0..Hash.digest_length], .{});
    // s = em^d mod n.
    const M = std.crypto.ff.Modulus(4096);
    const n = M.fromBytes(n_bytes, .big) catch unreachable;
    const m = M.Fe.fromBytes(n, &em, .big) catch unreachable;
    const s = n.powWithEncodedExponent(m, d_bytes, .big) catch unreachable;
    var sig: [k]u8 = undefined;
    s.toBytes(&sig, .big) catch unreachable;
    return sig;
}

test "verify: RFC 7515 A.2 RS256 known-answer token" {
    const key = rfc7515A2Key();

    // The exact RFC token verifies.
    var parsed = try parse(testing.allocator, rfc7515_a2_token);
    defer parsed.deinit();
    try testing.expectEqual(Alg.RS256, parsed.alg);
    try testing.expectEqual(@as(usize, 256), parsed.signature.len);
    try verify(&parsed, key);

    // One flipped signature byte → BadSignature (swap a mid-signature
    // base64 char so the segment stays valid base64url).
    var tampered_buf: [1024]u8 = undefined;
    const tampered = tampered_buf[0..rfc7515_a2_token.len];
    @memcpy(tampered, rfc7515_a2_token);
    const last_dot = std.mem.findScalarLast(u8, tampered, '.').?;
    tampered[last_dot + 20] = if (tampered[last_dot + 20] == 'A') 'B' else 'A';
    var p_tampered = try parse(testing.allocator, tampered);
    defer p_tampered.deinit();
    try testing.expectError(error.BadSignature, verify(&p_tampered, key));

    // The same signature over a tampered payload → BadSignature.
    var buf: [1024]u8 = undefined;
    var sig_buf: [256]u8 = undefined;
    const rfc_sig = b64uDecode(&sig_buf, rfc7515_a2_token[last_dot + 1 ..]);
    const si = signingInputInto(&buf,
        \\{"alg":"RS256"}
    ,
        \\{"iss":"mallory","exp":1300819380}
    );
    const forged = finishToken(&buf, si.len, rfc_sig);
    var p_forged = try parse(testing.allocator, forged);
    defer p_forged.deinit();
    try testing.expectError(error.BadSignature, verify(&p_forged, key));
}

test "verify: RS256/RS384/RS512 generated round-trip, tampering, cross-alg" {
    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);
    const key = rfc7515A2Key();

    inline for (.{
        .{ sha2.Sha256, "RS256", Alg.RS256 },
        .{ sha2.Sha384, "RS384", Alg.RS384 },
        .{ sha2.Sha512, "RS512", Alg.RS512 },
    }) |case| {
        var buf: [1024]u8 = undefined;
        const si = signingInputInto(&buf, "{\"alg\":\"" ++ case[1] ++ "\"}",
            \\{"exp":1000,"iss":"joe","scope":"read"}
        );
        const sig = rsaTestSign(case[0], 256, si, n_bytes, d_bytes);
        const token = finishToken(&buf, si.len, &sig);

        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectEqual(case[2], parsed.alg);
        try verify(&parsed, key);

        // Same signature over a different payload → BadSignature.
        var buf2: [1024]u8 = undefined;
        const si2 = signingInputInto(&buf2, "{\"alg\":\"" ++ case[1] ++ "\"}",
            \\{"exp":1000,"iss":"joe","scope":"admin"}
        );
        const forged = finishToken(&buf2, si2.len, &sig);
        var p_forged = try parse(testing.allocator, forged);
        defer p_forged.deinit();
        try testing.expectError(error.BadSignature, verify(&p_forged, key));

        // Corrupted signature byte → BadSignature.
        var bad_sig = sig;
        bad_sig[100] ^= 0x01;
        var buf3: [1024]u8 = undefined;
        const si3 = signingInputInto(&buf3, "{\"alg\":\"" ++ case[1] ++ "\"}",
            \\{"exp":1000,"iss":"joe","scope":"read"}
        );
        const corrupted = finishToken(&buf3, si3.len, &bad_sig);
        var p_corrupted = try parse(testing.allocator, corrupted);
        defer p_corrupted.deinit();
        try testing.expectError(error.BadSignature, verify(&p_corrupted, key));
    }

    // A signature computed for RS256 presented under an RS512 header —
    // right length, wrong DigestInfo/digest → BadSignature (bad padding).
    var buf: [1024]u8 = undefined;
    const si256 = signingInputInto(&buf,
        \\{"alg":"RS256"}
    ,
        \\{"exp":1000}
    );
    const sig256 = rsaTestSign(sha2.Sha256, 256, si256, n_bytes, d_bytes);
    var buf2: [1024]u8 = undefined;
    const si512 = signingInputInto(&buf2,
        \\{"alg":"RS512"}
    ,
        \\{"exp":1000}
    );
    const cross = finishToken(&buf2, si512.len, &sig256);
    var p_cross = try parse(testing.allocator, cross);
    defer p_cross.deinit();
    try testing.expectError(error.BadSignature, verify(&p_cross, key));
}

test "verify: RSA alg confusion — RS tokens vs non-RSA keys and vice versa" {
    const rsa_key = rfc7515A2Key();

    // The RFC RS256 token offered every non-RSA key type → AlgKeyMismatch.
    var parsed = try parse(testing.allocator, rfc7515_a2_token);
    defer parsed.deinit();
    const ed_kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(9)));
    const ec256_kp = try EcdsaP256Sha256.KeyPair.generateDeterministic(@as([32]u8, @splat(9)));
    const ec384_kp = try EcdsaP384Sha384.KeyPair.generateDeterministic(@as([48]u8, @splat(9)));
    try testing.expectError(error.AlgKeyMismatch, verify(&parsed, .{ .hmac = "secret" }));
    try testing.expectError(error.AlgKeyMismatch, verify(&parsed, .{ .ed25519 = ed_kp.public_key }));
    try testing.expectError(error.AlgKeyMismatch, verify(&parsed, .{ .ecdsa_p256 = ec256_kp.public_key }));
    try testing.expectError(error.AlgKeyMismatch, verify(&parsed, .{ .ecdsa_p384 = ec384_kp.public_key }));

    // Non-RSA tokens offered the RSA key → AlgKeyMismatch (incl. the
    // RFC 8725 downgrade shape: an HS256 token MAC'd with public-key
    // bytes must refuse before any MAC math).
    var buf: [512]u8 = undefined;
    inline for (.{ "HS256", "ES256", "ES384", "EdDSA" }) |alg_name| {
        const si = signingInputInto(&buf, "{\"alg\":\"" ++ alg_name ++ "\"}",
            \\{"exp":1000}
        );
        const t = finishToken(&buf, si.len, "dummy-signature-bytes");
        var p = try parse(testing.allocator, t);
        defer p.deinit();
        try testing.expectError(error.AlgKeyMismatch, verify(&p, rsa_key));
    }

    // alg:none stays UnsecuredToken even with an RSA key.
    const unsecured = "eyJhbGciOiJub25lIn0.eyJpc3MiOiJqb2UifQ.";
    var p_none = try parse(testing.allocator, unsecured);
    defer p_none.deinit();
    try testing.expectError(error.UnsecuredToken, verify(&p_none, rsa_key));
}

test "verify: RSA wrong-length and garbage signatures never panic" {
    const key = rfc7515A2Key();

    // Any length ≠ the 256-byte modulus length → BadSignature.
    var buf: [1024]u8 = undefined;
    inline for (.{ 0, 1, 64, 255, 257, 384, 512 }) |bad_len| {
        const si = signingInputInto(&buf,
            \\{"alg":"RS256"}
        ,
            \\{"exp":1000}
        );
        const token = finishToken(&buf, si.len, &(@as([bad_len]u8, @splat(0xAB))));
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectError(error.BadSignature, verify(&parsed, key));
    }

    // Right length, garbage bytes. 0xAB… as an integer exceeds n (top
    // byte 0xa1) → the s ≥ n reject path; 0x00… decrypts to a padding
    // failure. Both are BadSignature, never a panic.
    inline for (.{ 0xAB, 0x00, 0x01 }) |fill| {
        const si = signingInputInto(&buf,
            \\{"alg":"RS256"}
        ,
            \\{"exp":1000}
        );
        const token = finishToken(&buf, si.len, &(@as([256]u8, @splat(fill))));
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectError(error.BadSignature, verify(&parsed, key));
    }
}

test "Key.rsaFromModExp: invalid modulus/exponent shapes → InvalidKey" {
    var n_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const e_ok = [_]u8{ 0x01, 0x00, 0x01 };

    // Happy path, and leading zeros tolerated on both n and e.
    _ = try Key.rsaFromModExp(n_bytes, &e_ok);
    var padded_n: [258]u8 = undefined;
    padded_n[0] = 0;
    padded_n[1] = 0;
    @memcpy(padded_n[2..], n_bytes);
    const padded_e = [_]u8{ 0x00, 0x01, 0x00, 0x01 };
    _ = try Key.rsaFromModExp(&padded_n, &padded_e);

    // Empty / all-zero modulus or exponent.
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp("", &e_ok));
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(&(@as([256]u8, @splat(0))), &e_ok));
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(n_bytes, ""));
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(n_bytes, &.{ 0, 0 }));

    // Too-small (512-bit), odd-sized (800-bit) and oversized (one octet
    // past rsa's cap, 8192 bits since 2026-10-14) moduli; 8192 itself passes.
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(&(@as([64]u8, @splat(0xFF))), &e_ok));
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(&(@as([100]u8, @splat(0xFF))), &e_ok));
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(&(@as([rsa.max_modulus_len + 1]u8, @splat(0xFF))), &e_ok));
    _ = try Key.rsaFromModExp(&(@as([rsa.max_modulus_len]u8, @splat(0xFF))), &e_ok);

    // Even modulus (an RSA modulus is a product of odd primes).
    var even_n: [256]u8 = undefined;
    @memcpy(&even_n, n_bytes);
    even_n[255] &= 0xFE;
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(&even_n, &e_ok));

    // Bad exponents: even, too small, ≥ 2^32.
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(n_bytes, &.{0x04}));
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(n_bytes, &.{0x01}));
    try testing.expectError(error.InvalidKey, Key.rsaFromModExp(n_bytes, &.{ 0x01, 0x00, 0x00, 0x00, 0x01 }));
}

test "parseAndVerify: RS256 end-to-end" {
    const gpa = testing.allocator;
    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);
    const key = rfc7515A2Key();

    var buf: [1024]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"RS256"}
    ,
        \\{"iss":"https://issuer.example","aud":"api://svc","exp":2000,"scope":"read"}
    );
    const sig = rsaTestSign(sha2.Sha256, 256, si, n_bytes, d_bytes);
    const token = finishToken(&buf, si.len, &sig);

    var verified = try parseAndVerify(gpa, token, key, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .{ .required = "api://svc" },
    });
    defer verified.deinit();
    try testing.expectEqualStrings("read", verified.claims.claimStr("scope").?);

    // Valid signature but expired → Expired (and no leak on the way out).
    try testing.expectError(error.Expired, parseAndVerify(gpa, token, key, .{ .now_s = 5000, .issuer = .any, .audience = .any }));
    // Wrong key type → AlgKeyMismatch.
    try testing.expectError(error.AlgKeyMismatch, parseAndVerify(
        gpa,
        token,
        .{ .hmac = "secret" },
        .{ .now_s = 1000, .issuer = .any, .audience = .any },
    ));
    // RFC KAT through the one-call API (its exp is long past → Expired
    // proves the signature check passed first and claims ran).
    try testing.expectError(error.Expired, parseAndVerify(
        gpa,
        rfc7515_a2_token,
        key,
        .{ .now_s = 1600000000, .issuer = .any, .audience = .any },
    ));
}

// ── tests: JWKS key sets (Part 4) ────────────────────────────────────────────

/// RFC 7515 §A.3.1 P-256 public-key coordinates (JWK `x`/`y`), reused as
/// JWK members by the P4 tests.
const rfc7515_a3_x_b64 = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
const rfc7515_a3_y_b64 = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";

const test_jwks_hmac_secret = "jwks-multi-key-shared-secret-xxxxxxxxxxx";

fn testEs256KeyPair() !EcdsaP256Sha256.KeyPair {
    return EcdsaP256Sha256.KeyPair.generateDeterministic(
        @as([EcdsaP256Sha256.KeyPair.seed_length]u8, @splat(0x42)),
    );
}

fn testEd25519KeyPair() !Ed25519.KeyPair {
    return Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x24)));
}

/// Build the standard 4-key test JWKS: oct "hs" + EC P-256 "es" +
/// RSA "rs" (the RFC 7515 A.2 modulus) + OKP Ed25519 "ed".
fn testJwksJson(buf: []u8) ![]const u8 {
    const enc = std.base64.url_safe_no_pad.Encoder;
    var k_b64: [64]u8 = undefined;
    var x_b64: [43]u8 = undefined;
    var y_b64: [43]u8 = undefined;
    var ed_b64: [43]u8 = undefined;
    const k_s = enc.encode(&k_b64, test_jwks_hmac_secret);
    const es = try testEs256KeyPair();
    const sec1 = es.public_key.toUncompressedSec1();
    const x_s = enc.encode(&x_b64, sec1[1..33]);
    const y_s = enc.encode(&y_b64, sec1[33..65]);
    const ed = try testEd25519KeyPair();
    const ed_pub = ed.public_key.toBytes();
    const ed_s = enc.encode(&ed_b64, &ed_pub);
    return std.mem.print(buf,
        \\{{"keys":[
        \\ {{"kty":"oct","kid":"hs","k":"{s}"}},
        \\ {{"kty":"EC","kid":"es","use":"sig","crv":"P-256","x":"{s}","y":"{s}"}},
        \\ {{"kty":"RSA","kid":"rs","n":"{s}","e":"AQAB"}},
        \\ {{"kty":"OKP","kid":"ed","crv":"Ed25519","x":"{s}"}}
        \\]}}
    , .{ k_s, x_s, y_s, rfc7515_a2_n_b64, ed_s });
}

test "JWKS: a key whose key_ops lacks verify is not selected" {
    const Case = struct { member: []const u8, usable: bool };
    for ([_]Case{
        .{ .member = "", .usable = true },
        .{ .member = ",\"key_ops\":[\"verify\"]", .usable = true },
        .{ .member = ",\"key_ops\":[\"sign\",\"verify\"],\"use\":\"sig\"", .usable = true },
        .{ .member = ",\"key_ops\":[\"verify\",\"sign\"]", .usable = true },
        .{ .member = ",\"key_ops\":[\"verify\"],\"use\":\"enc\"", .usable = false },
        .{ .member = ",\"key_ops\":[\"sign\"]", .usable = false },
        .{ .member = ",\"key_ops\":[\"encrypt\",\"Verify\"],\"use\":\"sig\"", .usable = false },
        .{ .member = ",\"key_ops\":[]", .usable = false },
    }) |c| {
        const json = try testing.allocator.print("{{\"keys\":[{{\"kty\":\"oct\",\"kid\":\"a\",\"k\":\"c2VjcmV0\"{s}}}]}}", .{c.member});
        defer testing.allocator.free(json);
        var jwks = try parseJwks(testing.allocator, json);
        defer jwks.deinit();
        try testing.expectEqual(@as(usize, 1), jwks.keys.len);
        try testing.expectEqual(c.usable, jwks.keyForKid("a") != null);
        try testing.expectEqual(c.usable, jwks.selectKey(.{ .alg = "HS256", .kid = "a" }) != null);
        try testing.expectEqual(c.usable, jwks.selectKey(.{ .alg = "HS256" }) != null);
    }
    // not an array of strings: the key is skipped, as for the other members
    for ([_][]const u8{ "\"verify\"", "[1]", "null" }) |v| {
        const json = try testing.allocator.print("{{\"keys\":[{{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"key_ops\":{s}}}]}}", .{v});
        defer testing.allocator.free(json);
        var jwks = try parseJwks(testing.allocator, json);
        defer jwks.deinit();
        try testing.expectEqual(@as(usize, 0), jwks.keys.len);
        try testing.expectEqual(@as(usize, 1), jwks.skipped.len);
    }
}

test "JWKS: an EC coordinate one octet too long skips the key, either coordinate, every curve" {
    var p256: EcdsaP256Sha256.KeyPair = undefined;
    var p384: EcdsaP384Sha384.KeyPair = undefined;
    var p521: EcdsaP521Sha512.KeyPair = undefined;
    try EcdsaP256Sha256.KeyPair.generateDeterministicInto(&p256, &@splat(5));
    try EcdsaP384Sha384.KeyPair.generateDeterministicInto(&p384, &@splat(5));
    try EcdsaP521Sha512.KeyPair.generateDeterministicInto(&p521, &@splat(5));
    try checkCoordinateLengths("P-256", &p256.public_key.toUncompressedSec1());
    try checkCoordinateLengths("P-384", &p384.public_key.toUncompressedSec1());
    try checkCoordinateLengths("P-521", &p521.public_key.toUncompressedSec1());
}

/// The key of `sec1` (0x04, x, y) parses; with a zero octet after either coordinate it is skipped.
fn checkCoordinateLengths(crv: []const u8, sec1: []const u8) !void {
    const n = (sec1.len - 1) / 2;
    for ([_][2]usize{ .{ 0, 0 }, .{ 1, 0 }, .{ 0, 1 } }) |more| {
        var x: [67]u8 = @splat(0);
        var y: [67]u8 = @splat(0);
        @memcpy(x[0..n], sec1[1..][0..n]);
        @memcpy(y[0..n], sec1[1 + n ..][0..n]);
        const enc = std.base64.url_safe_no_pad.Encoder;
        var x_buf: [90]u8 = undefined;
        var y_buf: [90]u8 = undefined;
        const json = try testing.allocator.print("{{\"keys\":[{{\"kty\":\"EC\",\"crv\":\"{s}\",\"x\":\"{s}\",\"y\":\"{s}\"}}]}}", .{
            crv,
            enc.encode(&x_buf, x[0 .. n + more[0]]),
            enc.encode(&y_buf, y[0 .. n + more[1]]),
        });
        defer testing.allocator.free(json);
        var jwks = try parseJwks(testing.allocator, json);
        defer jwks.deinit();
        const whole = more[0] == 0 and more[1] == 0;
        try testing.expectEqual(@as(usize, @intFromBool(whole)), jwks.keys.len);
        if (!whole) try testing.expectEqual(JwkSkipReason.invalid_key, jwks.skipped[0].reason);
    }
}

test "JWKS: RFC 7517 A.1 example set parses into typed keys" {
    // RFC 7517 Appendix A.1 — two public keys: an EC P-256 encryption key
    // and an RSA signature key.
    const jwks_json =
        \\{"keys":
        \\  [
        \\    {"kty":"EC",
        \\     "crv":"P-256",
        \\     "x":"MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4",
        \\     "y":"4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM",
        \\     "use":"enc",
        \\     "kid":"1"},
        \\    {"kty":"RSA",
        \\     "n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        \\     "e":"AQAB",
        \\     "alg":"RS256",
        \\     "kid":"2011-04-29"}
        \\  ]
        \\}
    ;
    var jwks = try parseJwks(testing.allocator, jwks_json);
    defer jwks.deinit();

    try testing.expectEqual(@as(usize, 2), jwks.keys.len);
    try testing.expectEqual(@as(usize, 0), jwks.skipped.len);

    const ec = jwks.keys[0];
    try testing.expect(ec.key == .ecdsa_p256);
    try testing.expectEqualStrings("1", ec.kid.?);
    try testing.expectEqual(KeyUse.enc, ec.use.?);
    try testing.expect(ec.alg == null);

    const rsa_jwk = jwks.keys[1];
    try testing.expect(rsa_jwk.key == .rsa);
    try testing.expectEqual(@as(usize, 256), rsa_jwk.key.rsa.modulus_len);
    try testing.expectEqualStrings("2011-04-29", rsa_jwk.kid.?);
    try testing.expectEqual(Alg.RS256, rsa_jwk.alg.?);

    // kid lookup honors `use`: the enc key is never offered for signatures.
    try testing.expect(jwks.keyForKid("2011-04-29") != null);
    try testing.expect(jwks.keyForKid("1") == null);
    try testing.expect(jwks.keyForKid("nope") == null);
}

test "JWKS: multi-key set — verifyWithJwks picks the right key by kid" {
    var jwks_buf: [2048]u8 = undefined;
    var jwks = try parseJwks(testing.allocator, try testJwksJson(&jwks_buf));
    defer jwks.deinit();
    try testing.expectEqual(@as(usize, 4), jwks.keys.len);
    try testing.expectEqual(@as(usize, 0), jwks.skipped.len);

    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);
    const es = try testEs256KeyPair();
    const ed = try testEd25519KeyPair();

    // HS256 by kid "hs".
    {
        var buf: [512]u8 = undefined;
        const si = signingInputInto(&buf,
            \\{"alg":"HS256","kid":"hs"}
        ,
            \\{"exp":1000}
        );
        var mac: [32]u8 = undefined;
        hmac_sha2.HmacSha256.create(&mac, si, test_jwks_hmac_secret);
        const token = finishToken(&buf, si.len, &mac);
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try verifyWithJwks(&parsed, jwks);
    }
    // ES256 by kid "es".
    {
        var buf: [512]u8 = undefined;
        const si = signingInputInto(&buf,
            \\{"alg":"ES256","kid":"es"}
        ,
            \\{"exp":1000}
        );
        const sig = try es.sign(si, null);
        const sig_bytes = sig.toBytes();
        const token = finishToken(&buf, si.len, &sig_bytes);
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try verifyWithJwks(&parsed, jwks);
    }
    // RS256 by kid "rs".
    {
        var buf: [1024]u8 = undefined;
        const si = signingInputInto(&buf,
            \\{"alg":"RS256","kid":"rs"}
        ,
            \\{"exp":1000}
        );
        const sig = rsaTestSign(sha2.Sha256, 256, si, n_bytes, d_bytes);
        const token = finishToken(&buf, si.len, &sig);
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try verifyWithJwks(&parsed, jwks);
    }
    // EdDSA by kid "ed".
    {
        var buf: [512]u8 = undefined;
        const si = signingInputInto(&buf,
            \\{"alg":"EdDSA","kid":"ed"}
        ,
            \\{"exp":1000}
        );
        const sig = try ed.sign(si, null);
        const sig_bytes = sig.toBytes();
        const token = finishToken(&buf, si.len, &sig_bytes);
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try verifyWithJwks(&parsed, jwks);
    }
    // A kid nobody published → NoMatchingKey.
    {
        var buf: [512]u8 = undefined;
        const si = signingInputInto(&buf,
            \\{"alg":"HS256","kid":"ghost"}
        ,
            \\{"exp":1000}
        );
        var mac: [32]u8 = undefined;
        hmac_sha2.HmacSha256.create(&mac, si, test_jwks_hmac_secret);
        const token = finishToken(&buf, si.len, &mac);
        var parsed = try parse(testing.allocator, token);
        defer parsed.deinit();
        try testing.expectError(error.NoMatchingKey, verifyWithJwks(&parsed, jwks));
    }
    // keyForKid resolves every published key to the right type.
    try testing.expect(jwks.keyForKid("hs").?.key == .hmac);
    try testing.expect(jwks.keyForKid("es").?.key == .ecdsa_p256);
    try testing.expect(jwks.keyForKid("rs").?.key == .rsa);
    try testing.expect(jwks.keyForKid("ed").?.key == .ed25519);
}

test "JWKS: kid selection cannot smuggle a mismatched key type (RFC 8725)" {
    var jwks_buf: [2048]u8 = undefined;
    var jwks = try parseJwks(testing.allocator, try testJwksJson(&jwks_buf));
    defer jwks.deinit();

    // HS256 token pointing (kid) at the RSA JWK: selection resolves the RSA
    // key, but verify's type check still refuses — the downgrade where an
    // attacker HMACs with public-key bytes stays dead under JWKS.
    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"HS256","kid":"rs"}
    ,
        \\{"exp":1000,"admin":true}
    );
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, "whatever");
    const token = finishToken(&buf, si.len, &mac);
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectError(error.AlgKeyMismatch, verifyWithJwks(&parsed, jwks));

    // ES256 token pointing at the Ed25519 key: same refusal.
    var buf2: [512]u8 = undefined;
    const si2 = signingInputInto(&buf2,
        \\{"alg":"ES256","kid":"ed"}
    ,
        \\{"exp":1000}
    );
    const token2 = finishToken(&buf2, si2.len, "dummy-signature-bytes");
    var parsed2 = try parse(testing.allocator, token2);
    defer parsed2.deinit();
    try testing.expectError(error.AlgKeyMismatch, verifyWithJwks(&parsed2, jwks));

    // alg:none with a valid kid → still UnsecuredToken, never accepted.
    var buf3: [512]u8 = undefined;
    const si3 = signingInputInto(&buf3,
        \\{"alg":"none","kid":"rs"}
    ,
        \\{"exp":1000}
    );
    const token3 = finishToken(&buf3, si3.len, "");
    var parsed3 = try parse(testing.allocator, token3);
    defer parsed3.deinit();
    try testing.expectError(error.UnsecuredToken, verifyWithJwks(&parsed3, jwks));
}

test "JWKS: token without kid — single usable key resolves, ambiguity refuses" {
    // Single-key set: the RFC 7515 A.1 HMAC key as an oct JWK (no kid on
    // either side) verifies the RFC HS256 token.
    const single = "{\"keys\":[{\"kty\":\"oct\",\"k\":\"" ++ rfc7515_a1_hmac_key_b64 ++ "\"}]}";
    var jwks = try parseJwks(testing.allocator, single);
    defer jwks.deinit();
    var parsed = try parse(testing.allocator, rfc7519_example_token);
    defer parsed.deinit();
    try verifyWithJwks(&parsed, jwks);

    // The same token against a multi-key set: no kid to pick by → refuse
    // (guessing among keys is not verification).
    var jwks_buf: [2048]u8 = undefined;
    var multi = try parseJwks(testing.allocator, try testJwksJson(&jwks_buf));
    defer multi.deinit();
    try testing.expectError(error.NoMatchingKey, verifyWithJwks(&parsed, multi));

    // Single-key set whose only key is use:"enc": nothing usable → refuse.
    const enc_only = "{\"keys\":[{\"kty\":\"oct\",\"use\":\"enc\",\"k\":\"" ++
        rfc7515_a1_hmac_key_b64 ++ "\"}]}";
    var jwks_enc = try parseJwks(testing.allocator, enc_only);
    defer jwks_enc.deinit();
    try testing.expectError(error.NoMatchingKey, verifyWithJwks(&parsed, jwks_enc));

    // An unrecognized use value is fail-closed the same way.
    const other_use = "{\"keys\":[{\"kty\":\"oct\",\"use\":\"backup\",\"k\":\"" ++
        rfc7515_a1_hmac_key_b64 ++ "\"}]}";
    var jwks_other = try parseJwks(testing.allocator, other_use);
    defer jwks_other.deinit();
    try testing.expectError(error.NoMatchingKey, verifyWithJwks(&parsed, jwks_other));
}

test "JWKS: RFC 7515 A.2 (RSA) and A.3 (EC) keys as JWKs verify the RFC tokens" {
    // A.3 P-256 key as a JWK; the RFC ES256 token has no kid → the
    // single-key path resolves it.
    const ec_set = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"a3\",\"use\":\"sig\"," ++
        "\"x\":\"" ++ rfc7515_a3_x_b64 ++ "\",\"y\":\"" ++ rfc7515_a3_y_b64 ++ "\"}]}";
    var ec_jwks = try parseJwks(testing.allocator, ec_set);
    defer ec_jwks.deinit();
    try testing.expect(ec_jwks.keyForKid("a3").?.key == .ecdsa_p256);

    const a3_token =
        "eyJhbGciOiJFUzI1NiJ9" ++
        "." ++
        "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ" ++
        "." ++
        "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";
    var es_parsed = try parse(testing.allocator, a3_token);
    defer es_parsed.deinit();
    try verifyWithJwks(&es_parsed, ec_jwks);

    // A.2 RSA key as a JWK (alg pinned to RS256, matching the token).
    const rsa_set = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"a2\",\"alg\":\"RS256\"," ++
        "\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"" ++ rfc7515_a2_e_b64 ++ "\"}]}";
    var rsa_jwks = try parseJwks(testing.allocator, rsa_set);
    defer rsa_jwks.deinit();
    var rs_parsed = try parse(testing.allocator, rfc7515_a2_token);
    defer rs_parsed.deinit();
    try verifyWithJwks(&rs_parsed, rsa_jwks);

    // RFC 8037 A.2 public-key JWK (kty OKP, crv Ed25519) parses to an
    // Ed25519 key.
    const okp_set = "{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"kid\":\"ed8037\"," ++
        "\"x\":\"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo\"}]}";
    var okp_jwks = try parseJwks(testing.allocator, okp_set);
    defer okp_jwks.deinit();
    try testing.expect(okp_jwks.keyForKid("ed8037").?.key == .ed25519);
}

test "JWKS: unsupported and enc keys don't break the set; good key resolves" {
    const mixed =
        "{\"keys\":[" ++
        // P-192: recognized kty, unsupported curve → skipped.
        "{\"kty\":\"EC\",\"crv\":\"P-192\",\"x\":\"AAAA\",\"y\":\"AAAA\",\"kid\":\"p192\"}," ++
        // Unknown kty → skipped.
        "{\"kty\":\"quantum\",\"kid\":\"q\"}," ++
        // X25519 is key agreement, not signing → skipped.
        "{\"kty\":\"OKP\",\"crv\":\"X25519\",\"x\":\"AAAA\",\"kid\":\"x25519\"}," ++
        // Encryption key: parses fine but is never selected for signatures.
        "{\"kty\":\"EC\",\"crv\":\"P-256\",\"use\":\"enc\",\"kid\":\"enc-ec\"," ++
        "\"x\":\"" ++ rfc7515_a3_x_b64 ++ "\",\"y\":\"" ++ rfc7515_a3_y_b64 ++ "\"}," ++
        // The one signing key.
        "{\"kty\":\"RSA\",\"kid\":\"rs\",\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"AQAB\"}" ++
        "]}";
    var jwks = try parseJwks(testing.allocator, mixed);
    defer jwks.deinit();

    try testing.expectEqual(@as(usize, 2), jwks.keys.len);
    try testing.expectEqual(@as(usize, 3), jwks.skipped.len);
    try testing.expectEqual(@as(usize, 0), jwks.skipped[0].index);
    try testing.expectEqual(JwkSkipReason.unsupported_crv, jwks.skipped[0].reason);
    try testing.expectEqual(@as(usize, 1), jwks.skipped[1].index);
    try testing.expectEqual(JwkSkipReason.unsupported_kty, jwks.skipped[1].reason);
    try testing.expectEqual(@as(usize, 2), jwks.skipped[2].index);
    try testing.expectEqual(JwkSkipReason.unsupported_crv, jwks.skipped[2].reason);

    // The good key still verifies a real token by kid.
    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);
    var buf: [1024]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"RS256","kid":"rs"}
    ,
        \\{"exp":1000}
    );
    const sig = rsaTestSign(sha2.Sha256, 256, si, n_bytes, d_bytes);
    const token = finishToken(&buf, si.len, &sig);
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try verifyWithJwks(&parsed, jwks);

    // The enc EC key exists in the set but is not selectable.
    try testing.expect(jwks.keyForKid("enc-ec") == null);
}

test "JWKS: a JWK's pinned alg must match the token alg" {
    // RSA key pinned to RS384.
    const set = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"rs\",\"alg\":\"RS384\"," ++
        "\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"AQAB\"}]}";
    var jwks = try parseJwks(testing.allocator, set);
    defer jwks.deinit();

    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);

    // An RS256 token with the right kid but the wrong alg for the pin —
    // even with a VALID RS256 signature — must not resolve the key.
    var buf: [1024]u8 = undefined;
    const si256 = signingInputInto(&buf,
        \\{"alg":"RS256","kid":"rs"}
    ,
        \\{"exp":1000}
    );
    const sig256 = rsaTestSign(sha2.Sha256, 256, si256, n_bytes, d_bytes);
    const t256 = finishToken(&buf, si256.len, &sig256);
    var p256 = try parse(testing.allocator, t256);
    defer p256.deinit();
    try testing.expectError(error.NoMatchingKey, verifyWithJwks(&p256, jwks));
    try testing.expect(jwks.selectKey(p256.header) == null);
    // keyForKid alone (no alg context) still finds it — selectKey is the
    // header-aware entry point.
    try testing.expect(jwks.keyForKid("rs") != null);

    // The matching RS384 token verifies.
    var buf2: [1024]u8 = undefined;
    const si384 = signingInputInto(&buf2,
        \\{"alg":"RS384","kid":"rs"}
    ,
        \\{"exp":1000}
    );
    const sig384 = rsaTestSign(sha2.Sha384, 256, si384, n_bytes, d_bytes);
    const t384 = finishToken(&buf2, si384.len, &sig384);
    var p384 = try parse(testing.allocator, t384);
    defer p384.deinit();
    try verifyWithJwks(&p384, jwks);

    // The no-kid single-key path honors the pin the same way.
    const nokid_set = "{\"keys\":[{\"kty\":\"RSA\",\"alg\":\"RS384\"," ++
        "\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"AQAB\"}]}";
    var jwks2 = try parseJwks(testing.allocator, nokid_set);
    defer jwks2.deinit();
    var buf3: [1024]u8 = undefined;
    const si_nk = signingInputInto(&buf3,
        \\{"alg":"RS256"}
    ,
        \\{"exp":1000}
    );
    const sig_nk = rsaTestSign(sha2.Sha256, 256, si_nk, n_bytes, d_bytes);
    const t_nk = finishToken(&buf3, si_nk.len, &sig_nk);
    var p_nk = try parse(testing.allocator, t_nk);
    defer p_nk.deinit();
    try testing.expectError(error.NoMatchingKey, verifyWithJwks(&p_nk, jwks2));
}

test "JWKS: malformed JWKs are skipped with reasons, never a panic" {
    const set =
        "{\"keys\":[" ++
        "42," ++ // not an object
        "{}," ++ // no kty
        "{\"kty\":42}," ++ // kty of the wrong type
        "{\"kty\":\"RSA\",\"n\":\"!!!\",\"e\":\"AQAB\"}," ++ // bad base64url n
        "{\"kty\":\"RSA\",\"e\":\"AQAB\"}," ++ // n missing
        "{\"kty\":\"EC\",\"x\":\"AAAA\",\"y\":\"AAAA\"}," ++ // crv missing
        "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" ++ (strRepeat("A", 22)) ++
        "\",\"y\":\"" ++ (strRepeat("A", 22)) ++ "\"}," ++ // 16-byte coords: wrong length
        "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" ++ (strRepeat("A", 43)) ++
        "\",\"y\":\"" ++ (strRepeat("A", 43)) ++ "\"}," ++ // (0,0): not on the curve
        "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"" ++ (strRepeat("_", 42)) ++
        "8\"}," ++ // 0xFF…: non-canonical Ed25519
        "{\"kty\":\"oct\",\"k\":\"\"}," ++ // empty secret: unusable
        "{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"kid\":42}," ++ // kid wrong type
        "{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"kid\":\"good\"}" ++ // the survivor
        "]}";
    var jwks = try parseJwks(testing.allocator, set);
    defer jwks.deinit();

    try testing.expectEqual(@as(usize, 1), jwks.keys.len);
    try testing.expectEqualStrings("good", jwks.keys[0].kid.?);
    try testing.expect(jwks.keys[0].key == .hmac);
    try testing.expectEqualStrings("secret", jwks.keys[0].key.hmac);

    const expected = [_]JwkSkipReason{
        .not_an_object,  .missing_kty, .invalid_member, .invalid_base64,
        .missing_member, .missing_crv, .invalid_key,    .invalid_key,
        .invalid_key,    .invalid_key, .invalid_member,
    };
    try testing.expectEqual(@as(usize, expected.len), jwks.skipped.len);
    for (jwks.skipped, expected, 0..) |s, want, i| {
        try testing.expectEqual(i, s.index);
        try testing.expectEqual(want, s.reason);
    }
}

test "JWKS: garbage documents → typed errors; empty set resolves nothing" {
    const gpa = testing.allocator;
    try testing.expectError(error.InvalidJson, parseJwks(gpa, "not json"));
    try testing.expectError(error.InvalidJson, parseJwks(gpa, ""));
    try testing.expectError(error.InvalidJson, parseJwks(gpa, "{\"keys\":[}"));
    try testing.expectError(error.NotAJwks, parseJwks(gpa, "42"));
    try testing.expectError(error.NotAJwks, parseJwks(gpa, "[]"));
    try testing.expectError(error.NotAJwks, parseJwks(gpa, "{}"));
    try testing.expectError(error.NotAJwks, parseJwks(gpa, "{\"keys\":42}"));
    try testing.expectError(error.NotAJwks, parseJwks(gpa, "{\"keys\":{}}"));

    // {"keys":[]} is a well-formed, useless set: everything → NoMatchingKey.
    var empty = try parseJwks(gpa, "{\"keys\":[]}");
    defer empty.deinit();
    try testing.expectEqual(@as(usize, 0), empty.keys.len);
    var parsed = try parse(gpa, rfc7519_example_token);
    defer parsed.deinit();
    try testing.expect(empty.selectKey(parsed.header) == null);
    try testing.expect(empty.keyForKid("any") == null);
    try testing.expectError(error.NoMatchingKey, verifyWithJwks(&parsed, empty));
}

/// JWK Sets, in the format the length draw reads.
///
/// The buffer is 1024 and the longest entry here is 268 octets, so every one
/// passes through whole. Both halves again: sets that yield a usable key (each
/// `kty` this module converts, plus `kid`/`use`/`alg` selection metadata), sets
/// that are well-formed but yield none, the per-JWK skip reasons — which are
/// the interesting ones, because a skip is silent by design — and the
/// document-level refusals.
const jwks_seeds = [_][]const u8{
    seed("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"a3\",\"use\":\"sig\",\"x\":\"" ++ rfc7515_a3_x_b64 ++ "\",\"y\":\"" ++ rfc7515_a3_y_b64 ++ "\"}]}"), // the RFC 7515 §A.3 verification key: the one seed both trust sources accept
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"kid\":\"good\"}]}"), // one usable symmetric key — usable from `.local` ONLY
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"kid\":\"a\",\"use\":\"sig\",\"alg\":\"HS256\"}]}"), // all three selection members
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"use\":\"enc\"}]}"), // `use:enc` is never selected for verification
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"YQ\",\"kid\":\"a\"},{\"kty\":\"oct\",\"k\":\"Yg\",\"kid\":\"b\"}]}"), // two keys, for kid selection
    seed("{\"keys\":[]}"), // well-formed and useless: everything resolves to NoMatchingKey
    seed("{\"keys\":[42]}"), // not_an_object
    seed("{\"keys\":[{}]}"), // missing_kty
    seed("{\"keys\":[{\"kty\":42}]}"), // invalid_member: kty wrong type
    seed("{\"keys\":[{\"kty\":\"oct\"}]}"), // missing_member: no `k`
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"!!!\"}]}"), // invalid_base64
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"\"}]}"), // an empty secret is unusable
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"kid\":42}]}"), // invalid_member: kid wrong type
    seed("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\"}]}"), // missing_member: no x/y
    seed("{\"keys\":[{\"kty\":\"EC\",\"x\":\"AA\",\"y\":\"AA\"}]}"), // missing_crv
    seed("{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"AAAAAAAAAAAAAAAAAAAAAA\",\"y\":\"AAAAAAAAAAAAAAAAAAAAAA\"}]}"), // invalid_key: 16-byte coordinates
    seed("{\"keys\":[{\"kty\":\"RSA\",\"n\":\"AQAB\",\"e\":\"AQAB\"}]}"), // invalid_key: a two-octet modulus
    seed("{\"keys\":[{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"__________________________________________8\"}]}"), // invalid_key: non-canonical Ed25519
    seed("{\"keys\":[{\"kty\":\"AKP\",\"alg\":\"ML-DSA-44\",\"pub\":\"AA\"}]}"), // invalid_key: a truncated ML-DSA key
    seed("{\"keys\":[{\"kty\":\"oct\",\"k\":\"c2VjcmV0\",\"d\":\"c2VjcmV0\"}]}"), // a PRIVATE member: the `.network` source refuses what `.local` allows
    seed("{\"keys\":[{\"kty\":\"unheard-of\"}]}"), // an unknown key type
    seed("{}"), // NotAJwks: no `keys`
    seed("[]"), // NotAJwks: not an object
    seed("42"), // NotAJwks: not even a container
    seed("{\"keys\":42}"), // NotAJwks: `keys` is not an array
    seed("{\"keys\":{}}"), // NotAJwks: `keys` is an object
    seed("{\"keys\":[}"), // InvalidJson
    seed("not json"), // InvalidJson
};

test "fuzz: parseJwks never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzParseJwksSmith, .{ .corpus = &jwks_seeds });
}

test "fuzz driver: JWT_FUZZ (jwks)" {
    try fz.fuzz_driver.run(fuzzParseJwks, .{ .prefix = "JWT_FUZZ", .name = "jwt-jwks" });
}

test "fuzz harness: jwks, 500 seeds, reaches every outcome" {
    try JwksMark.reach(fuzzParseJwks, "jwt-jwks", 500);
}

fn fuzzParseJwksSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParseJwks(std.testing.Smith, smith, testing.allocator);
}

fn fuzzParseJwks(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [1024]u8 = undefined;
    const len: usize = fz.drawInput(S, src, &buf, &jwks_seeds);
    // Individual malformed JWKs are skipped (never a set-wide error), and
    // per parseJwks's own doc comment "Arbitrary bytes never panic" — this
    // is the fuzz harness proving that claim for both `.local` and
    // `.network` trust sources (the latter has extra rejection branches
    // `.local` never takes: `oct_from_network` and `priv_from_network`).
    //
    // NB: `catch return` here would be a skip-as-pass, and was one. Nearly
    // every random byte string is a parse error, so an early return abandons
    // the iteration — and the `.network` call below, the whole reason the
    // comment above names two trust sources, never ran. This module's
    // `fuzzParseTokenResponse` already carries the same warning; the sibling
    // `fuzzParse` gets away with `catch return` only because nothing follows
    // it there.
    if (parseJwksSource(gpa, buf[0..len], .local)) |ok| {
        var local = ok;
        defer local.deinit();
        JwksMark.mark(.local_ok);
        if (local.keys.len != 0) JwksMark.mark(.keys);
        if (local.skipped.len != 0) JwksMark.mark(.skipped);
    } else |_| JwksMark.mark(.local_refused);
    if (parseJwksSource(gpa, buf[0..len], .network)) |ok| {
        var network = ok;
        network.deinit();
        JwksMark.mark(.network_ok);
    } else |_| JwksMark.mark(.network_refused);
}

test "corpus: every JWKS seed reaches the parser, and the keys and skips are pinned" {
    // ⭐ Three numbers, and `accepted` is deliberately NOT one of them on its
    // own: `{"keys":[]}` is a perfectly legal set, so "the document parsed" is
    // satisfied by a corpus that never converts a single key. The two that
    // cannot be produced by an empty or trivial input are the usable keys
    // yielded and the per-JWK skip reasons recorded — and the skip count is
    // the one that matters most, because a skipped JWK is silent by design.
    // The `.network` column is separate because it has refusal branches
    // `.local` never takes, which is the whole reason the harness calls both.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var keys_local: usize = 0;
    var skipped_local: usize = 0;
    var keys_network: usize = 0;
    for (jwks_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [1024]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (parseJwksSource(testing.allocator, buf[0..len], .local)) |ok| {
            var set = ok;
            defer set.deinit();
            accepted += 1;
            keys_local += set.keys.len;
            skipped_local += set.skipped.len;
        } else |_| {}
        if (parseJwksSource(testing.allocator, buf[0..len], .network)) |ok| {
            var set = ok;
            defer set.deinit();
            keys_network += set.keys.len;
        } else |_| {}
    }
    try testing.expectEqual(jwks_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 28 seeds non-empty and every counter 0 before
    // the draw was fixed — `parseJwks("")` is `error.InvalidJson`, so even the
    // document count was zero.
    try testing.expectEqual(@as(usize, 21), accepted);
    try testing.expectEqual(@as(usize, 7), keys_local);
    try testing.expectEqual(@as(usize, 14), skipped_local);
    // ⭐ 1 against 7, and the gap is the point: every symmetric seed above is
    // usable from `.local` and refused as `oct_from_network`, so the only key
    // that survives a network fetch is the EC one. A corpus of `oct` JWKs —
    // which is what the module's own value tests mostly carry — would have left
    // the `.network` branch converting nothing at all while the harness looked
    // like it exercised both trust sources.
    try testing.expectEqual(@as(usize, 1), keys_network);
}

test "parseVerifyJwks: end-to-end against a multi-key set" {
    const gpa = testing.allocator;
    var jwks_buf: [2048]u8 = undefined;
    var jwks = try parseJwks(gpa, try testJwksJson(&jwks_buf));
    defer jwks.deinit();

    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);

    var buf: [1024]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"RS256","kid":"rs"}
    ,
        \\{"iss":"https://issuer.example","aud":"api://svc","exp":2000,"scope":"read"}
    );
    const sig = rsaTestSign(sha2.Sha256, 256, si, n_bytes, d_bytes);
    const token = finishToken(&buf, si.len, &sig);

    var verified = try parseVerifyJwks(gpa, token, jwks, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .{ .required = "api://svc" },
    });
    defer verified.deinit();
    try testing.expectEqualStrings("read", verified.claims.claimStr("scope").?);

    // Valid signature but expired → Expired (and nothing leaks on the way out).
    try testing.expectError(error.Expired, parseVerifyJwks(gpa, token, jwks, .{
        .now_s = 5000,
        .issuer = .any,
        .audience = .any,
    }));

    // Token bearing a kid that was rotated away → NoMatchingKey.
    var buf2: [1024]u8 = undefined;
    const si2 = signingInputInto(&buf2,
        \\{"alg":"RS256","kid":"rotated-away"}
    ,
        \\{"exp":2000}
    );
    const sig2 = rsaTestSign(sha2.Sha256, 256, si2, n_bytes, d_bytes);
    const token2 = finishToken(&buf2, si2.len, &sig2);
    try testing.expectError(error.NoMatchingKey, parseVerifyJwks(gpa, token2, jwks, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .any,
    }));

    // Right kid, corrupted signature → BadSignature.
    var bad_sig = sig;
    bad_sig[100] ^= 0x01;
    var buf3: [1024]u8 = undefined;
    const si3 = signingInputInto(&buf3,
        \\{"alg":"RS256","kid":"rs"}
    ,
        \\{"iss":"https://issuer.example","aud":"api://svc","exp":2000,"scope":"read"}
    );
    const token3 = finishToken(&buf3, si3.len, &bad_sig);
    try testing.expectError(error.BadSignature, parseVerifyJwks(gpa, token3, jwks, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .any,
    }));

    // Malformed token → the parse error surfaces unchanged.
    try testing.expectError(error.MalformedToken, parseVerifyJwks(gpa, "nope", jwks, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .any,
    }));
}

// ── tests: networked layer (Part 5) ─────────────────────────────────────────
// Everything below runs offline: a scripted fake Fetcher plus a virtual
// `now_s`. The network is never touched.

/// Scripted fetcher: responses are consumed IN ORDER and each step pins the
/// exact URL it expects. A call past the end of the script or with the wrong
/// URL fails the fetch — and, via the call counter the tests assert on,
/// fails the test loudly. This is what makes "the fetcher was NOT called
/// again" provable in the rate-limit tests.
const ScriptFetcher = struct {
    script: []const Step,
    next: usize = 0,
    calls: usize = 0,

    const Step = struct { url: []const u8, status: u16 = 200, body: []const u8 };

    fn fetcher(s: *ScriptFetcher) Fetcher {
        return .{ .ctx = s, .fetchFn = fetchFn };
    }

    fn fetchFn(ctx: *anyopaque, url: []const u8, body_buf: []u8) FetchError!Fetcher.Result {
        const s: *ScriptFetcher = @ptrCast(@alignCast(ctx));
        s.calls += 1;
        if (s.next >= s.script.len) return error.FetchFailed;
        const step = s.script[s.next];
        s.next += 1;
        if (!std.mem.eql(u8, step.url, url)) return error.FetchFailed;
        if (step.body.len > body_buf.len) return error.ResponseTooLarge;
        @memcpy(body_buf[0..step.body.len], step.body);
        return .{ .status = step.status, .body_len = step.body.len };
    }
};

const test_wellknown_url = "https://issuer.example" ++ well_known_path;
const test_jwks_url = "https://issuer.example/jwks";
const test_discovery_json =
    \\{"issuer":"https://issuer.example",
    \\ "jwks_uri":"https://issuer.example/jwks",
    \\ "id_token_signing_alg_values_supported":["RS256","ES256"],
    \\ "token_endpoint":"https://issuer.example/token",
    \\ "response_types_supported":["code"]}
;

test "discover: canned well-known doc → issuer, jwks_uri, alg list" {
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
    } };
    var md = try discover(testing.allocator, stub.fetcher(), "https://issuer.example");
    defer md.deinit();

    try testing.expectEqual(@as(usize, 1), stub.calls);
    try testing.expectEqualStrings("https://issuer.example", md.issuer);
    try testing.expectEqualStrings(test_jwks_url, md.jwks_uri);
    const algs = md.id_token_signing_alg_values_supported.?;
    try testing.expectEqual(@as(usize, 2), algs.len);
    try testing.expectEqualStrings("RS256", algs[0]);
    try testing.expectEqualStrings("ES256", algs[1]);

    // Trailing slash on the requested issuer: same URL, same match.
    var stub2: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
    } };
    var md2 = try discover(testing.allocator, stub2.fetcher(), "https://issuer.example/");
    defer md2.deinit();
    try testing.expectEqual(@as(usize, 1), stub2.calls);
    try testing.expectEqualStrings("https://issuer.example", md2.issuer);

    // The alg list is optional — a doc without it still resolves.
    var stub3: ScriptFetcher = .{ .script = &.{
        .{
            .url = test_wellknown_url,
            .body =
            \\{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/jwks"}
            ,
        },
    } };
    var md3 = try discover(testing.allocator, stub3.fetcher(), "https://issuer.example");
    defer md3.deinit();
    try testing.expect(md3.id_token_signing_alg_values_supported == null);
}

test "discover: issuer mismatch in the response → IssuerMismatch" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{
            .url = test_wellknown_url,
            .body =
            \\{"issuer":"https://evil.example","jwks_uri":"https://issuer.example/jwks"}
            ,
        },
    } };
    try testing.expectError(
        error.IssuerMismatch,
        discover(gpa, stub.fetcher(), "https://issuer.example"),
    );

    // …but a trailing-slash-only difference is tolerated (both directions).
    var stub2: ScriptFetcher = .{ .script = &.{
        .{
            .url = test_wellknown_url,
            .body =
            \\{"issuer":"https://issuer.example/","jwks_uri":"https://issuer.example/jwks"}
            ,
        },
    } };
    var md = try discover(gpa, stub2.fetcher(), "https://issuer.example");
    defer md.deinit();
    try testing.expectEqualStrings("https://issuer.example/", md.issuer);
}

test "discover: non-200, garbage JSON, missing/mistyped members → typed errors" {
    const gpa = testing.allocator;
    const cases = [_]struct { step: ScriptFetcher.Step, want: DiscoverError }{
        .{
            .step = .{ .url = test_wellknown_url, .status = 404, .body = "not found" },
            .want = error.HttpStatus,
        },
        .{
            .step = .{ .url = test_wellknown_url, .status = 500, .body = test_discovery_json },
            .want = error.HttpStatus,
        },
        .{
            .step = .{ .url = test_wellknown_url, .body = "]]]not json" },
            .want = error.DiscoveryFailed,
        },
        .{
            .step = .{ .url = test_wellknown_url, .body = "[1,2,3]" },
            .want = error.DiscoveryFailed,
        },
        .{ // jwks_uri missing
            .step = .{ .url = test_wellknown_url, .body = "{\"issuer\":\"https://issuer.example\"}" },
            .want = error.DiscoveryFailed,
        },
        .{ // issuer missing
            .step = .{ .url = test_wellknown_url, .body = "{\"jwks_uri\":\"https://issuer.example/jwks\"}" },
            .want = error.DiscoveryFailed,
        },
        .{ // issuer of the wrong JSON type
            .step = .{
                .url = test_wellknown_url,
                .body = "{\"issuer\":42,\"jwks_uri\":\"https://issuer.example/jwks\"}",
            },
            .want = error.DiscoveryFailed,
        },
        .{ // alg list present but not an array of strings
            .step = .{
                .url = test_wellknown_url,
                .body = "{\"issuer\":\"https://issuer.example\"," ++
                    "\"jwks_uri\":\"https://issuer.example/jwks\"," ++
                    "\"id_token_signing_alg_values_supported\":[\"RS256\",42]}",
            },
            .want = error.DiscoveryFailed,
        },
    };
    for (cases) |case| {
        var stub: ScriptFetcher = .{ .script = &.{case.step} };
        try testing.expectError(
            case.want,
            discover(gpa, stub.fetcher(), "https://issuer.example"),
        );
    }

    // Transport failure propagates; an empty issuer never builds a URL.
    var dead: ScriptFetcher = .{ .script = &.{} };
    try testing.expectError(
        error.FetchFailed,
        discover(gpa, dead.fetcher(), "https://issuer.example"),
    );
    try testing.expectError(error.DiscoveryFailed, discover(gpa, dead.fetcher(), "///"));
}

test "key sources: plain HTTP is refused unless allowed, before anything is fetched" {
    const gpa = testing.allocator;
    const http_doc =
        \\{"issuer":"https://issuer.example","jwks_uri":"http://issuer.example/jwks"}
    ;
    // An http:// issuer: refused without a fetch (the stub has no script).
    var none: ScriptFetcher = .{ .script = &.{} };
    try testing.expectError(error.InsecureKeySource, discover(gpa, none.fetcher(), "http://issuer.example"));
    try testing.expectError(error.InsecureKeySource, discover(gpa, none.fetcher(), "issuer.example"));
    try testing.expectError(error.InsecureKeySource, fetchJwks(gpa, none.fetcher(), "http://issuer.example/jwks"));
    try testing.expectEqual(@as(usize, 0), none.calls);

    // An https:// issuer whose document names an http:// jwks_uri.
    var s1: ScriptFetcher = .{ .script = &.{.{ .url = test_wellknown_url, .body = http_doc }} };
    try testing.expectError(error.InsecureKeySource, discover(gpa, s1.fetcher(), "https://issuer.example"));

    // Allowed on purpose: the same document is accepted, and the scheme is
    // matched case-insensitively.
    var s2: ScriptFetcher = .{ .script = &.{.{ .url = test_wellknown_url, .body = http_doc }} };
    var md = try discoverWith(gpa, s2.fetcher(), "https://issuer.example", .{ .allow_plain_http = true });
    md.deinit();
    try checkKeySourceUrl("HTTPS://issuer.example/jwks", .{});
    try testing.expectError(error.InsecureKeySource, checkKeySourceUrl("ftp://issuer.example/jwks", .{ .allow_plain_http = true }));

    // The Provider surfaces it as its own error, not a generic fetch failure.
    var p = try Provider.init(gpa, none.fetcher(), .{ .jwks_uri = "http://issuer.example/jwks" });
    defer p.deinit();
    try testing.expectError(error.InsecureKeySource, p.refresh(1000));
    var s3: ScriptFetcher = .{ .script = &.{.{ .url = "http://issuer.example/jwks", .body = rs_jwks_json }} };
    var p2 = try Provider.init(gpa, s3.fetcher(), .{ .jwks_uri = "http://issuer.example/jwks", .allow_plain_http = true });
    defer p2.deinit();
    try p2.refresh(1000);
}

test "fetchJwks: 200 parses (network source); oct keys refused; non-200 and garbage → typed errors" {
    const gpa = testing.allocator;
    // A fetched set with an asymmetric key (kept) AND a symmetric oct key. The
    // oct key is REFUSED on the network path (a public JWKS is attacker-
    // readable, so an oct entry would let anyone forge HS* tokens) — it lands
    // in `skipped` as `oct_from_network`, only the RSA key survives.
    const set = "{\"keys\":[" ++
        "{\"kty\":\"RSA\",\"kid\":\"rs\",\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"AQAB\"}," ++
        "{\"kty\":\"oct\",\"kid\":\"hs\",\"k\":\"c2VjcmV0\"}" ++
        "]}";

    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_jwks_url, .body = set }} };
    var jwks = try fetchJwks(gpa, stub.fetcher(), test_jwks_url);
    defer jwks.deinit();
    try testing.expectEqual(@as(usize, 1), jwks.keys.len);
    try testing.expectEqualStrings("rs", jwks.keys[0].kid.?);
    try testing.expectEqual(@as(usize, 1), jwks.skipped.len);
    try testing.expectEqual(JwkSkipReason.oct_from_network, jwks.skipped[0].reason);

    // The SAME oct-only document is fine when configured LOCALLY (trusted).
    const oct_only = "{\"keys\":[{\"kty\":\"oct\",\"kid\":\"hs\",\"k\":\"c2VjcmV0\"}]}";
    var local = try parseJwks(gpa, oct_only);
    defer local.deinit();
    try testing.expectEqual(@as(usize, 1), local.keys.len);
    try testing.expectEqualStrings("hs", local.keys[0].kid.?);

    var stub2: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .status = 503, .body = set },
    } };
    try testing.expectError(error.HttpStatus, fetchJwks(gpa, stub2.fetcher(), test_jwks_url));

    var stub3: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = "<html>oops</html>" },
    } };
    try testing.expectError(error.InvalidJson, fetchJwks(gpa, stub3.fetcher(), test_jwks_url));

    var stub4: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = "{\"nokeys\":true}" },
    } };
    try testing.expectError(error.NotAJwks, fetchJwks(gpa, stub4.fetcher(), test_jwks_url));
}

test "Provider by jwks_uri: RFC 7515 A.2 RS256 token through the turnkey call" {
    const gpa = testing.allocator;
    // The RFC A.2 key served as the issuer's JWKS; the RFC token has no kid,
    // so the single-usable-key path resolves it.
    const rfc_set = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"a2\",\"use\":\"sig\"," ++
        "\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"" ++ rfc7515_a2_e_b64 ++ "\"}]}";
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rfc_set },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 1000000, // keep TTL out of this test's way
    });
    defer provider.deinit();

    // A jwks_uri provider has NO configured issuer, so the default
    // `.issuer = .provider` policy has nothing to enforce and FAILS CLOSED
    // rather than silently skipping issuer validation (the old foot-gun).
    try testing.expectError(
        error.IssuerNotConfigured,
        provider.verify(gpa, rfc7515_a2_token, 1300819000, .{ .audience = .any }),
    );

    // Lazy first fetch + verify (now before the token's 2011 exp). The token
    // carries iss "joe"/no aud, so this consciously opts out of both.
    var verified = try provider.verify(gpa, rfc7515_a2_token, 1300819000, .{ .issuer = .any, .audience = .any });
    defer verified.deinit();
    try testing.expectEqualStrings("joe", verified.claims.iss.?);
    try testing.expectEqual(@as(usize, 1), stub.calls);

    // Second verify inside the TTL: served from cache, no fetch.
    var again = try provider.verify(gpa, rfc7515_a2_token, 1300819100, .{ .issuer = .any, .audience = .any });
    again.deinit();
    try testing.expectEqual(@as(usize, 1), stub.calls);

    // Signature fine but claims stale → Expired (still no fetch).
    try testing.expectError(
        error.Expired,
        provider.verify(gpa, rfc7515_a2_token, 1300819380 + 61, .{ .issuer = .any, .audience = .any }),
    );
    try testing.expectEqual(@as(usize, 1), stub.calls);

    // An explicit ClaimOptions.issuer override is still enforced.
    try testing.expectError(
        error.IssuerMismatch,
        provider.verify(gpa, rfc7515_a2_token, 1300819000, .{ .issuer = .{ .required = "https://other" }, .audience = .any }),
    );
}

test "Provider by issuer: discovery + injected issuer end-to-end" {
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    // Asymmetric (Ed25519) key: a fetched JWKS may not carry symmetric `oct`
    // keys (they would be forgeable), so the issuer publishes a public key and
    // signs with EdDSA.
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x51)));
    const pub_bytes = kp.public_key.toBytes();
    var x_b64: [43]u8 = undefined;
    var set_buf: [256]u8 = undefined;
    const set = try std.mem.print(&set_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"ed","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&x_b64, &pub_bytes)});

    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
        .{ .url = test_jwks_url, .body = set },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .issuer = "https://issuer.example" });
    defer provider.deinit();

    // Token minted by "the issuer": right iss, right key, kid "ed".
    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"EdDSA","kid":"ed"}
    ,
        \\{"iss":"https://issuer.example","aud":"api://svc","exp":2000,"scope":"read"}
    );
    const sig = (try kp.sign(si, null)).toBytes();
    const token = finishToken(&buf, si.len, &sig);

    var verified = try provider.verify(gpa, token, 1000, .{ .audience = .{ .required = "api://svc" } });
    defer verified.deinit();
    try testing.expectEqualStrings("read", verified.claims.claimStr("scope").?);
    // Exactly one discovery + one JWKS fetch; metadata is cached.
    try testing.expectEqual(@as(usize, 2), stub.calls);
    try testing.expectEqualStrings(test_jwks_url, provider.metadata.?.jwks_uri);

    // A validly signed token from the WRONG issuer: the discovered issuer is
    // injected as the expected `iss` (the default `.provider` policy), so it
    // fails — no opt-in needed.
    var buf2: [512]u8 = undefined;
    const si2 = signingInputInto(&buf2,
        \\{"alg":"EdDSA","kid":"ed"}
    ,
        \\{"iss":"https://evil.example","aud":"api://svc","exp":2000}
    );
    const sig2 = (try kp.sign(si2, null)).toBytes();
    const evil = finishToken(&buf2, si2.len, &sig2);
    try testing.expectError(error.IssuerMismatch, provider.verify(gpa, evil, 1000, .{ .audience = .{ .required = "api://svc" } }));

    // Audience policy still applies on top.
    try testing.expectError(
        error.AudienceMismatch,
        provider.verify(gpa, token, 1000, .{ .audience = .{ .required = "api://other" } }),
    );
    // All of that ran from the cache.
    try testing.expectEqual(@as(usize, 2), stub.calls);
}

test "Provider: key rotation refreshes once, rate limit stops a bogus-kid flood, TTL re-fetches" {
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    // Asymmetric (Ed25519) keys — a fetched JWKS may not carry `oct` secrets.
    const kp_old = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x61)));
    const kp_new = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x62)));
    const pub_old = kp_old.public_key.toBytes();
    const pub_new = kp_new.public_key.toBytes();
    var old_b64: [43]u8 = undefined;
    var new_b64: [43]u8 = undefined;
    var v1_buf: [256]u8 = undefined;
    var v2_buf: [256]u8 = undefined;
    // v1: only kid "old". v2 (after rotation): only kid "new".
    const jwks_v1 = try std.mem.print(&v1_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"old","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&old_b64, &pub_old)});
    const jwks_v2 = try std.mem.print(&v2_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"new","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&new_b64, &pub_new)});

    var stub: ScriptFetcher = .{
        .script = &.{
            .{ .url = test_jwks_url, .body = jwks_v1 }, // lazy first load
            .{ .url = test_jwks_url, .body = jwks_v2 }, // rotation refresh
            .{ .url = test_jwks_url, .body = jwks_v2 }, // rate-limited bogus-kid retry
            .{ .url = test_jwks_url, .body = jwks_v2 }, // TTL re-fetch
        },
    };
    var provider = try Provider.init(gpa, stub.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 300,
        .min_refresh_interval_s = 30,
    });
    defer provider.deinit();

    // Each token gets its own buffer — they are slices into it and must
    // all stay alive for the whole scenario. These tokens carry no iss/aud, so
    // every verify consciously opts out of both (jwks_uri-only provider).
    const opts: Provider.ClaimOptions = .{ .issuer = .any, .audience = .any };
    var buf_old: [512]u8 = undefined;
    var buf_new: [512]u8 = undefined;
    var buf_ghost: [512]u8 = undefined;

    // t=1000: token signed with the OLD key verifies off the first load.
    const si_old = signingInputInto(&buf_old,
        \\{"alg":"EdDSA","kid":"old"}
    ,
        \\{"exp":90000}
    );
    const sig_old = (try kp_old.sign(si_old, null)).toBytes();
    const token_old = finishToken(&buf_old, si_old.len, &sig_old);
    var v_old = try provider.verify(gpa, token_old, 1000, opts);
    v_old.deinit();
    try testing.expectEqual(@as(usize, 1), stub.calls);

    // t=1040: the issuer rotated — a NEW-kid token arrives. Its kid is not
    // in the cached set, the rate-limit window (30s since t=1000) has
    // passed, so the provider refreshes ONCE and the token verifies.
    const si_new = signingInputInto(&buf_new,
        \\{"alg":"EdDSA","kid":"new"}
    ,
        \\{"exp":90000}
    );
    const sig_new = (try kp_new.sign(si_new, null)).toBytes();
    const token_new = finishToken(&buf_new, si_new.len, &sig_new);
    var v_new = try provider.verify(gpa, token_new, 1040, opts);
    v_new.deinit();
    try testing.expectEqual(@as(usize, 2), stub.calls);

    // t=1050 and t=1055: bogus-kid tokens inside the min-refresh window.
    // NoMatchingKey — and the fetcher is NOT called again (no fetch storm).
    const si_ghost = signingInputInto(&buf_ghost,
        \\{"alg":"EdDSA","kid":"ghost"}
    ,
        \\{"exp":90000}
    );
    const sig_ghost = (try kp_new.sign(si_ghost, null)).toBytes();
    const token_ghost = finishToken(&buf_ghost, si_ghost.len, &sig_ghost);
    try testing.expectError(error.NoMatchingKey, provider.verify(gpa, token_ghost, 1050, opts));
    try testing.expectError(error.NoMatchingKey, provider.verify(gpa, token_ghost, 1055, opts));
    try testing.expectEqual(@as(usize, 2), stub.calls);

    // t=1080: the window has passed — the bogus kid earns one (single,
    // rate-limited) refresh, which still doesn't know it → NoMatchingKey.
    try testing.expectError(error.NoMatchingKey, provider.verify(gpa, token_ghost, 1080, opts));
    try testing.expectEqual(@as(usize, 3), stub.calls);

    // The rotated-in set stays live: the new-kid token verifies from cache.
    var v_new2 = try provider.verify(gpa, token_new, 1085, opts);
    v_new2.deinit();
    try testing.expectEqual(@as(usize, 3), stub.calls);

    // t=1400: past fetched_at(1080)+ttl(300) — the next verify re-fetches.
    var v_new3 = try provider.verify(gpa, token_new, 1400, opts);
    v_new3.deinit();
    try testing.expectEqual(@as(usize, 4), stub.calls);
    try testing.expectEqual(stub.script.len, stub.next); // script fully consumed
}

test "Provider: a clock stepped back does not freeze the TTL re-fetch or the rotation refresh" {
    // the web-server consumer research register H6: after a step back of 1 h, `now_s -
    // fetched_at_s` stayed negative for the hour, so neither refresh could
    // fire and a token signed with a freshly rotated key was NoMatchingKey.
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    const kp_old = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x71)));
    const kp_new = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x72)));
    const pub_old = kp_old.public_key.toBytes();
    const pub_new = kp_new.public_key.toBytes();
    var old_b64: [43]u8 = undefined;
    var new_b64: [43]u8 = undefined;
    var v1_buf: [256]u8 = undefined;
    var v2_buf: [256]u8 = undefined;
    const jwks_v1 = try std.mem.print(&v1_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"old","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&old_b64, &pub_old)});
    const jwks_v2 = try std.mem.print(&v2_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"new","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&new_b64, &pub_new)});

    var stub: ScriptFetcher = .{
        .script = &.{
            .{ .url = test_jwks_url, .body = jwks_v1 }, // lazy first load
            .{ .url = test_jwks_url, .body = jwks_v1 }, // the step back re-bases the TTL
            .{ .url = test_jwks_url, .body = jwks_v2 }, // rotation refresh
        },
    };
    var provider = try Provider.init(gpa, stub.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 300,
        .min_refresh_interval_s = 30,
    });
    defer provider.deinit();
    const opts: Provider.ClaimOptions = .{ .issuer = .any, .audience = .any };

    var buf_old: [512]u8 = undefined;
    const si_old = signingInputInto(&buf_old,
        \\{"alg":"EdDSA","kid":"old"}
    ,
        \\{"exp":90000}
    );
    const sig_old = (try kp_old.sign(si_old, null)).toBytes();
    const token_old = finishToken(&buf_old, si_old.len, &sig_old);
    var buf_new: [512]u8 = undefined;
    const si_new = signingInputInto(&buf_new,
        \\{"alg":"EdDSA","kid":"new"}
    ,
        \\{"exp":90000}
    );
    const sig_new = (try kp_new.sign(si_new, null)).toBytes();
    const token_new = finishToken(&buf_new, si_new.len, &sig_new);

    var a = try provider.verify(gpa, token_old, 10_000, opts);
    a.deinit();
    try testing.expectEqual(@as(usize, 1), stub.calls);

    // The clock is stepped back one hour: the TTL mark lies in the future,
    // so the next verify re-fetches and re-bases it on the new timeline.
    var b = try provider.verify(gpa, token_old, 6_400, opts);
    b.deinit();
    try testing.expectEqual(@as(usize, 2), stub.calls);

    // Inside the TTL on the new timeline: served from cache.
    var c = try provider.verify(gpa, token_old, 6_420, opts);
    c.deinit();
    try testing.expectEqual(@as(usize, 2), stub.calls);

    // The issuer rotates 40 s after the step: the unknown kid gets its
    // refresh (30 s since the re-based attempt), not a 1 h wait.
    var d = try provider.verify(gpa, token_new, 6_440, opts);
    d.deinit();
    try testing.expectEqual(@as(usize, 3), stub.calls);
    try testing.expectEqual(stub.script.len, stub.next);
}

/// An interval clock the test moves by hand.
const ManualClock = struct {
    s: i64,
    fn clock(m: *ManualClock) Clock {
        return .{ .ctx = m, .nowFn = read };
    }
    fn read(ctx: ?*anyopaque) i64 {
        return @as(*ManualClock, @ptrCast(@alignCast(ctx.?))).s;
    }
};

test "Provider: with an interval clock a wall step forward does not expire the TTL; the claims still use now_s" {
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    const kp_old = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x73)));
    const kp_new = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x74)));
    const pub_old = kp_old.public_key.toBytes();
    const pub_new = kp_new.public_key.toBytes();
    var old_b64: [43]u8 = undefined;
    var new_b64: [43]u8 = undefined;
    var v1_buf: [256]u8 = undefined;
    var v2_buf: [256]u8 = undefined;
    const jwks_v1 = try std.mem.print(&v1_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"old","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&old_b64, &pub_old)});
    const jwks_v2 = try std.mem.print(&v2_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"new","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&new_b64, &pub_new)});

    var buf_old: [512]u8 = undefined;
    const si_old = signingInputInto(&buf_old,
        \\{"alg":"EdDSA","kid":"old"}
    ,
        \\{"exp":90000}
    );
    const sig_old = (try kp_old.sign(si_old, null)).toBytes();
    const token_old = finishToken(&buf_old, si_old.len, &sig_old);
    var buf_short: [512]u8 = undefined;
    const si_short = signingInputInto(&buf_short,
        \\{"alg":"EdDSA","kid":"old"}
    ,
        \\{"exp":12000}
    );
    const sig_short = (try kp_old.sign(si_short, null)).toBytes();
    const token_short = finishToken(&buf_short, si_short.len, &sig_short);
    var buf_new: [512]u8 = undefined;
    const si_new = signingInputInto(&buf_new,
        \\{"alg":"EdDSA","kid":"new"}
    ,
        \\{"exp":90000}
    );
    const sig_new = (try kp_new.sign(si_new, null)).toBytes();
    const token_new = finishToken(&buf_new, si_new.len, &sig_new);
    const opts: Provider.ClaimOptions = .{ .issuer = .any, .audience = .any };

    // The control: without an interval clock the step forward is the TTL
    // passing, and costs a fetch.
    {
        var stub: ScriptFetcher = .{ .script = &.{
            .{ .url = test_jwks_url, .body = jwks_v1 },
            .{ .url = test_jwks_url, .body = jwks_v1 },
        } };
        var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 300 });
        defer provider.deinit();
        var a = try provider.verify(gpa, token_old, 10_000, opts);
        a.deinit();
        var b = try provider.verify(gpa, token_old, 13_600, opts);
        b.deinit();
        try testing.expectEqual(@as(usize, 2), stub.calls);
    }

    var boot: ManualClock = .{ .s = 100 };
    var stub: ScriptFetcher = .{
        .script = &.{
            .{ .url = test_jwks_url, .body = jwks_v1 }, // lazy first load
            .{ .url = test_jwks_url, .body = jwks_v1 }, // TTL on the interval clock
            .{ .url = test_jwks_url, .body = jwks_v2 }, // rotation refresh
        },
    };
    var provider = try Provider.init(gpa, stub.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 300,
        .min_refresh_interval_s = 30,
        .interval_clock = boot.clock(),
    });
    defer provider.deinit();

    var a = try provider.verify(gpa, token_old, 10_000, opts);
    a.deinit();
    try testing.expectEqual(@as(usize, 1), stub.calls);

    // The wall clock steps an hour forward, 10 s pass: no fetch.
    boot.s = 110;
    var b = try provider.verify(gpa, token_old, 13_600, opts);
    b.deinit();
    try testing.expectEqual(@as(usize, 1), stub.calls);
    // The claims are still judged on now_s: exp 12000 is past at 13600.
    try testing.expectError(error.Expired, provider.verify(gpa, token_short, 13_600, opts));

    // 300 s on the interval clock: the TTL re-fetch.
    boot.s = 400;
    var c = try provider.verify(gpa, token_old, 13_610, opts);
    c.deinit();
    try testing.expectEqual(@as(usize, 2), stub.calls);

    // An unknown kid 5 s after that attempt waits for min_refresh_interval_s
    // on the same clock, whatever the wall clock says ...
    boot.s = 405;
    try testing.expectError(error.NoMatchingKey, provider.verify(gpa, token_new, 20_000, opts));
    try testing.expectEqual(@as(usize, 2), stub.calls);
    // ... and gets its refresh at 30 s.
    boot.s = 430;
    var d = try provider.verify(gpa, token_new, 13_640, opts);
    d.deinit();
    try testing.expectEqual(@as(usize, 3), stub.calls);
    try testing.expectEqual(stub.script.len, stub.next);
}

test "Clock.boot: seconds that do not go backwards" {
    const a = Clock.boot.now();
    const b = Clock.boot.now();
    try testing.expect(a > 0);
    try testing.expect(b >= a);
}

test "Provider: refresh failures are typed, old keys survive a failed refresh" {
    const gpa = testing.allocator;

    // Discovery-side failure → DiscoveryFailed.
    var bad_disco: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .status = 500, .body = "boom" },
    } };
    var p1 = try Provider.init(gpa, bad_disco.fetcher(), .{ .issuer = "https://issuer.example" });
    defer p1.deinit();
    try testing.expectError(
        error.DiscoveryFailed,
        p1.verify(gpa, rfc7515_a2_token, 1000, .{ .audience = .any }),
    );

    // JWKS-side failure → JwksFetchFailed (here: discovery fine, JWKS 503).
    var bad_jwks: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
        .{ .url = test_jwks_url, .status = 503, .body = "later" },
    } };
    var p2 = try Provider.init(gpa, bad_jwks.fetcher(), .{ .issuer = "https://issuer.example" });
    defer p2.deinit();
    try testing.expectError(
        error.JwksFetchFailed,
        p2.verify(gpa, rfc7515_a2_token, 1000, .{ .audience = .any }),
    );

    // Malformed JWKS body is the same typed failure — and an explicit
    // refresh() that fails leaves the previously good set in place.
    const rfc_set = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"a2\"," ++
        "\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"" ++ rfc7515_a2_e_b64 ++ "\"}]}";
    var flaky: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rfc_set },
        .{ .url = test_jwks_url, .body = "<garbage>" },
    } };
    var p3 = try Provider.init(gpa, flaky.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 4000000000, // the 1970→2011 time jump below must not expire it
    });
    defer p3.deinit();
    try p3.refresh(1000);
    try testing.expectError(error.JwksFetchFailed, p3.refresh(2000));
    // The v1 set survived the failed swap: the RFC token still verifies
    // (jwks_uri-only provider, so iss/aud opt out).
    var verified = try p3.verify(gpa, rfc7515_a2_token, 1300819000, .{ .issuer = .any, .audience = .any });
    verified.deinit();
    try testing.expectEqual(@as(usize, 2), flaky.calls);
}

test "Provider: a failed refresh is not retried inside min_refresh_interval_s" {
    const gpa = testing.allocator;
    const opts: Provider.ClaimOptions = .{ .issuer = .any, .audience = .any };

    // First load fails: every verify in the window returns that error and
    // makes NO further fetch; after the window one new attempt is made.
    var dead: ScriptFetcher = .{ .script = &.{} };
    var p1 = try Provider.init(gpa, dead.fetcher(), .{ .jwks_uri = test_jwks_url, .min_refresh_interval_s = 30 });
    defer p1.deinit();
    try testing.expectError(error.JwksFetchFailed, p1.verify(gpa, rfc7515_a2_token, 1000, opts));
    try testing.expectEqual(@as(usize, 1), dead.calls);
    var t: i64 = 1001;
    while (t < 1030) : (t += 7) {
        try testing.expectError(error.JwksFetchFailed, p1.verify(gpa, rfc7515_a2_token, t, opts));
    }
    try testing.expectEqual(@as(usize, 1), dead.calls);
    try testing.expectError(error.JwksFetchFailed, p1.verify(gpa, rfc7515_a2_token, 1030, opts));
    try testing.expectEqual(@as(usize, 2), dead.calls);

    // TTL expiry with a set present and the issuer down: the first verify
    // surfaces the error, later ones inside the window return it too without
    // fetching and without falling back to the stale set (fail closed), and
    // the window's end retries.
    const rfc_set = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"a2\"," ++
        "\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"" ++ rfc7515_a2_e_b64 ++ "\"}]}";
    var flaky: ScriptFetcher = .{ .script = &.{.{ .url = test_jwks_url, .body = rfc_set }} };
    var p2 = try Provider.init(gpa, flaky.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 300,
        .min_refresh_interval_s = 30,
    });
    defer p2.deinit();
    const base: i64 = 1300819000;
    var v0 = try p2.verify(gpa, rfc7515_a2_token, base, opts);
    v0.deinit();
    try testing.expectEqual(@as(usize, 1), flaky.calls);
    try testing.expectError(error.JwksFetchFailed, p2.verify(gpa, rfc7515_a2_token, base + 400, opts));
    try testing.expectEqual(@as(usize, 2), flaky.calls);
    var i: i64 = 1;
    while (i <= 5) : (i += 1) {
        try testing.expectError(error.JwksFetchFailed, p2.verify(gpa, rfc7515_a2_token, base + 400 + i * 5, opts));
    }
    try testing.expectEqual(@as(usize, 2), flaky.calls);
    try testing.expectError(error.JwksFetchFailed, p2.verify(gpa, rfc7515_a2_token, base + 430, opts));
    try testing.expectEqual(@as(usize, 3), flaky.calls);

    // A success clears the failure: the next TTL expiry refetches at once,
    // even inside min_refresh_interval_s of that success.
    var mend: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .status = 500, .body = "" },
        .{ .url = test_jwks_url, .body = rfc_set },
    } };
    var p3 = try Provider.init(gpa, mend.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 10,
        .min_refresh_interval_s = 30,
    });
    defer p3.deinit();
    try testing.expect(std.meta.isError(p3.verify(gpa, rfc7515_a2_token, base, opts)));
    try testing.expectEqual(@as(usize, 1), mend.calls);
    var v3 = try p3.verify(gpa, rfc7515_a2_token, base + 30, opts);
    v3.deinit();
    try testing.expectEqual(@as(usize, 2), mend.calls);
    // TTL (10 s) over, 11 s after the last attempt: refetch (the script is
    // exhausted, so it fails -- the call count is the claim).
    try testing.expectError(error.JwksFetchFailed, p3.verify(gpa, rfc7515_a2_token, base + 41, opts));
    try testing.expectEqual(@as(usize, 3), mend.calls);
}

test "HttpFetcher compiles (never dialed in tests)" {
    // Reference the real fetcher so it is semantically checked without any
    // network activity.
    _ = HttpFetcher.fetchFn;
    _ = HttpFetcher.fetcher;
    _ = http.Client.request;
}

// ── tests (cancellation, loopback) ──────────────────────────────────────────
//
// `HttpFetcher.fetchFn` drives `res.reader()` directly rather than
// `readAllAlloc`, which is exactly the shape `http.Client.Response
// .readFailure()` (2c03d99) exists to unblock — `*std.Io.Reader`'s error set
// cannot carry `Canceled`, and `Conn` is private, so this module has no
// concrete reader of its own to consult. Proven here rather than assumed:
// the fake peer answers a `Content-Length: 5` head and sends none of the
// body, so the read is genuinely parked in the kernel when the test cancels
// it.

const FetchCancelPeer = struct {
    io: std.Io,
    listener: *std.Io.net.Server,
    stop: std.atomic.Value(u32) = .init(0),
    /// Set once `accept` returned; `release` only has to wake a peer before that.
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(p: *FetchCancelPeer) void {
        const s = p.listener.accept(p.io) catch return;
        defer s.close(p.io);
        p.accepted.store(1, .release);
        if (p.stop.load(.acquire) != 0) return; // woken by `release`
        var wbuf: [256]u8 = undefined;
        var sw = s.writer(p.io, &wbuf);
        sw.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n") catch {};
        sw.interface.flush() catch {};
        while (p.stop.load(.acquire) == 0)
            p.io.sleep(.fromMilliseconds(5), .awake) catch return;
    }

    /// Wake the peer if it is still parked in `accept`. After a client that
    /// never connected nothing else would, and `join` would wait forever.
    /// Closing the listener does not wake it under `std.Io.Threaded`.
    fn release(p: *@This(), port: u16) void {
        p.stop.store(1, .release);
        if (p.accepted.load(.acquire) != 0) return;
        const addr = std.Io.net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

/// A real `std.Io` whose only changed slot counts `netRead` entries. A cancel
/// test uses it to cancel once the client is INSIDE a given socket read, not
/// after a sleep. The peer writes its whole head in one flush, so on loopback
/// the head (or reply) is read #1 and the body read #2. With a sleep, a loaded
/// machine could cancel an earlier step, which passes by the wrong route. It
/// could also cancel before the connect: the peer then waits in `accept`
/// forever, and so does `join`. That is the http full-gate hang of
/// 2026-09-15, and the same shape as this module's peer.
const ReadCueIo = struct {
    vtable: std.Io.VTable,
    userdata: ?*anyopaque,

    var inner_vtable: *const std.Io.VTable = undefined;
    var reads: std.atomic.Value(u32) = .init(0);

    fn init(inner: std.Io) ReadCueIo {
        inner_vtable = inner.vtable;
        reads.store(0, .release);
        var vt = inner.vtable.*;
        vt.operate = operate; // 0.17: socket reads are `Operation.net_read` through `vtable.operate`
        return .{ .vtable = vt, .userdata = inner.userdata };
    }

    fn io(self: *const ReadCueIo) std.Io {
        return .{ .userdata = self.userdata, .vtable = &self.vtable };
    }

    fn operate(userdata: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        if (op == .net_read) _ = reads.fetchAdd(1, .monotonic);
        return inner_vtable.operate(userdata, op);
    }

    /// Wait until the client has entered its `n`-th socket read. The deadline
    /// is a watchdog only: a client that never gets there is a red, not a hang
    /// (the gate's per-test limit is 3 minutes).
    fn awaitReads(real_io: std.Io, n: u32) bool {
        const start = std.Io.Clock.Timestamp.now(real_io, .awake);
        while (reads.load(.acquire) < n) {
            const waited = start.durationTo(std.Io.Clock.Timestamp.now(real_io, .awake)).raw.nanoseconds;
            if (waited > 60 * std.time.ns_per_s) return false;
            real_io.sleep(.fromMilliseconds(1), .awake) catch return reads.load(.acquire) >= n;
        }
        return true;
    }
};

fn fetchOnce(f: Fetcher, url: []const u8, body_buf: []u8) FetchError!Fetcher.Response {
    return f.fetch(url, body_buf);
}

test "HttpFetcher.fetchFn: a canceled body read surfaces error.Canceled, not error.FetchFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("jwt fetch cancel test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    var peer: FetchCancelPeer = .{ .io = io, .listener = &listener };
    const peer_thread = try std.Thread.spawn(.{}, FetchCancelPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);

    var cue: ReadCueIo = .init(io);
    var http_client = http.Client.init(cue.io(), testing.allocator, .{ .pool = .{ .enabled = false } });
    defer http_client.deinit();
    var hf: HttpFetcher = .{ .client = &http_client };

    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    var body_buf: [256]u8 = undefined;

    var fut = try io.concurrent(fetchOnce, .{ hf.fetcher(), url, &body_buf });
    // Cancel once the client is inside read #2, the body read (`ReadCueIo`).
    const reached = ReadCueIo.awaitReads(io, 2);
    const result = fut.cancel(io);
    try testing.expect(reached);
    try testing.expectError(error.Canceled, result);
}

// ── tests: resource-server middleware (Part 6) ───────────────────────────────
// End-to-end over a real `router` + `http.Server.serveStream`, offline: the
// Provider's JWKS comes from a scripted fetcher, tokens are minted with the RFC
// A.2 RSA key, and the clock is a fixed virtual `now_s`.

const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// The RFC 7515 A.2 RSA public key served as the issuer's JWKS under kid "rs".
const rs_jwks_json = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"rs\",\"use\":\"sig\"," ++
    "\"n\":\"" ++ rfc7515_a2_n_b64 ++ "\",\"e\":\"" ++ rfc7515_a2_e_b64 ++ "\"}]}";

/// Mint an RS256 token (kid "rs") over `payload_json`, signed with the A.2 key,
/// into `buf`. Returns the compact token.
fn mintRs256(buf: []u8, payload_json: []const u8) []const u8 {
    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);
    const si = signingInputInto(buf,
        \\{"alg":"RS256","kid":"rs"}
    , payload_json);
    const sig = rsaTestSign(sha2.Sha256, 256, si, n_bytes, d_bytes);
    return finishToken(buf, si.len, &sig);
}

/// A fixed virtual clock for the middleware under test.
const FixedClock = struct {
    now_s: i64,
    fn clock(fc: *const FixedClock) Clock {
        return .{ .ctx = @constCast(fc), .nowFn = read };
    }
    fn read(ctx: ?*anyopaque) i64 {
        return @as(*const FixedClock, @ptrCast(@alignCast(ctx.?))).now_s;
    }
};

fn resRunWire(r: *router.Router, bytes: []const u8, out_buf: []u8) []const u8 {
    var in: Reader = .fixed(bytes);
    var out: Writer = .fixed(out_buf);
    var head_buf: [2048]u8 = undefined;
    var request_body_buf: [256]u8 = undefined;
    var response_body_buf: [512]u8 = undefined;
    var chunk_buf: [128]u8 = undefined;
    http.Server.serveStream(.{
        .handler = r.handler(),
        .context = r,
        .server_name = null,
        .peer = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return out.buffered();
}

fn resWire(buf: []u8, method: []const u8, target: []const u8, auth: ?[]const u8) []const u8 {
    if (auth) |a| {
        return std.mem.print(buf, "{s} {s} HTTP/1.1\r\nHost: t\r\nAuthorization: {s}\r\nConnection: close\r\n\r\n", .{ method, target, a }) catch unreachable;
    }
    return std.mem.print(buf, "{s} {s} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", .{ method, target }) catch unreachable;
}

fn resExpectStatus(got: []const u8, comptime status: []const u8) !void {
    try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 " ++ status));
}

fn resExpectHeaderLine(got: []const u8, comptime line: []const u8) !void {
    try testing.expect(std.mem.find(u8, got, "\r\n" ++ line ++ "\r\n") != null);
}

var res_test_hits: u32 = 0;

/// Protected handler: proves the identity is attached and trustworthy.
fn resProtectedHandler(ctx: *router.Ctx) anyerror!void {
    const id = identityOf(ctx) orelse return error.NoIdentity;
    try testing.expectEqualStrings("alice", id.subject().?);
    try testing.expect(id.hasScope("read"));
    res_test_hits += 1;
    try ctx.res.writeAll("ok");
}

/// Handler asserting NO identity was attached (out-of-scope read).
fn resNoIdentityHandler(ctx: *router.Ctx) anyerror!void {
    try testing.expectEqual(@as(?*Identity, null), identityOf(ctx));
    res_test_hits += 1;
    try ctx.res.writeAll("open");
}

var res_slot_seen: ?bool = null;
var res_shadow_target: u8 = 0;

/// Outer link: a typed `Identity` slot already filled before the ResourceServer runs; the
/// middleware must put it back when it returns.
fn resOuterPreset(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    var other: Identity = undefined;
    _ = try ctx.setTyped(Identity, &other);
    defer _ = ctx.setTyped(Identity, null) catch {};
    try next.run(ctx);
    res_slot_seen = ctx.getTyped(Identity) == &other;
}

/// Outer link with an empty slot: it must be empty again afterwards (not left pointing at the
/// middleware's stack `Identity`).
fn resOuterEmpty(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    try next.run(ctx);
    res_slot_seen = ctx.getTyped(Identity) == null;
}

/// Inner link after the ResourceServer: overwrites the raw `ctx.data` slot, as another
/// identity-attaching middleware would.
fn resInnerShadow(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    ctx.data = &res_shadow_target;
    return next.run(ctx);
}

test "mutation 2026-11-25: identityOf reads the typed slot; the middleware restores the previous typed slot on exit" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };
    var rs = try ResourceServer.init(gpa, .{
        .provider = &provider,
        .claim_opts = .{ .issuer = .{ .required = "https://issuer.example" }, .audience = .{ .required = "api://svc" } },
        .required_scopes = &.{"read"},
        .clock = fc.clock(),
    });
    defer rs.deinit();
    var tok_buf: [1024]u8 = undefined;
    const good = mintRs256(&tok_buf, "{\"iss\":\"https://issuer.example\",\"aud\":\"api://svc\",\"sub\":\"alice\",\"exp\":2000,\"scope\":\"read write\"}");
    var bearer_buf: [1100]u8 = undefined;
    const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{good}) catch unreachable;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;

    // A later middleware replacing `ctx.data`: the handler still gets this module's Identity.
    {
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(rs.middleware());
        try r.use(.{ .run = resInnerShadow });
        try r.get("/data", resProtectedHandler);
        res_test_hits = 0;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "200");
        try testing.expectEqual(@as(u32, 1), res_test_hits);
    }
    // The previous typed slot value comes back after the middleware.
    {
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(.{ .run = resOuterPreset });
        try r.use(rs.middleware());
        try r.get("/data", resProtectedHandler);
        res_slot_seen = null;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "200");
        try testing.expectEqual(@as(?bool, true), res_slot_seen);
    }
    // And an empty slot is empty again.
    {
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.use(.{ .run = resOuterEmpty });
        try r.use(rs.middleware());
        try r.get("/data", resProtectedHandler);
        res_slot_seen = null;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "200");
        try testing.expectEqual(@as(?bool, true), res_slot_seen);
    }
}

test "ResourceServer: valid token → 200 + identity; missing/invalid/expired/insufficient short-circuit" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{
        .jwks_uri = test_jwks_url,
        .ttl_s = 1000000,
    });
    defer provider.deinit();

    var fc: FixedClock = .{ .now_s = 1000 };
    var rs = try ResourceServer.init(gpa, .{
        .provider = &provider,
        .claim_opts = .{ .issuer = .{ .required = "https://issuer.example" }, .audience = .{ .required = "api://svc" } },
        .required_scopes = &.{"read"},
        .clock = fc.clock(),
    });
    defer rs.deinit();

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(rs.middleware());
    try r.get("/data", resProtectedHandler);

    const good_claims =
        \\{"iss":"https://issuer.example","aud":"api://svc","sub":"alice","exp":2000,"scope":"read write"}
    ;
    var tok_buf: [1024]u8 = undefined;
    const good = mintRs256(&tok_buf, good_claims);
    var bearer_buf: [1100]u8 = undefined;
    const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{good}) catch unreachable;

    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;

    // Valid token → handler runs, 200.
    res_test_hits = 0;
    {
        const req = resWire(&req_buf, "GET", "/data", bearer);
        const got = resRunWire(&r, req, &out_buf);
        try resExpectStatus(got, "200");
        try testing.expectEqual(@as(u32, 1), res_test_hits);
    }

    // No Authorization → 401, bare Bearer challenge, handler never runs.
    {
        const req = resWire(&req_buf, "GET", "/data", null);
        const got = resRunWire(&r, req, &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer");
        try testing.expectEqual(@as(u32, 1), res_test_hits);
    }

    // Garbage token → 401 invalid_token.
    {
        const req = resWire(&req_buf, "GET", "/data", "Bearer not.a.jwt");
        const got = resRunWire(&r, req, &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer error=\"invalid_token\"");
    }

    // Wrong scheme → treated as missing credential (bare challenge, 401).
    {
        const req = resWire(&req_buf, "GET", "/data", "Basic Zm9vOmJhcg==");
        const got = resRunWire(&r, req, &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer");
    }
}

test "ResourceServer: expired and insufficient-scope tokens, and the scope challenge" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();

    var fc: FixedClock = .{ .now_s = 1000 };
    var rs = try ResourceServer.init(gpa, .{
        .provider = &provider,
        // These tokens carry no iss (jwks_uri-only provider), so issuer
        // validation is consciously opted out; audience stays enforced.
        .claim_opts = .{ .issuer = .any, .audience = .{ .required = "api://svc" } },
        .required_scopes = &.{"admin"},
        .clock = fc.clock(),
        .realm = "svc",
    });
    defer rs.deinit();

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(rs.middleware());
    try r.get("/data", resProtectedHandler);

    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;
    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;

    // Valid signature but expired (exp 500 < now 1000) → 401 invalid_token
    // (challenge carries the configured realm).
    {
        const expired = mintRs256(&tok_buf,
            \\{"aud":"api://svc","sub":"alice","exp":500,"scope":"admin"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{expired}) catch unreachable;
        const req = resWire(&req_buf, "GET", "/data", bearer);
        const got = resRunWire(&r, req, &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"svc\", error=\"invalid_token\"");
    }

    // Valid + fresh but missing the required "admin" scope → 403.
    {
        const narrow = mintRs256(&tok_buf,
            \\{"aud":"api://svc","sub":"alice","exp":2000,"scope":"read"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{narrow}) catch unreachable;
        const req = resWire(&req_buf, "GET", "/data", bearer);
        const got = resRunWire(&r, req, &out_buf);
        try resExpectStatus(got, "403");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"svc\", error=\"insufficient_scope\", scope=\"admin\"");
    }
}

test "ResourceServer: protect=.mutations lets unauthenticated reads through with no identity" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();

    var fc: FixedClock = .{ .now_s = 1000 };
    var rs = try ResourceServer.init(gpa, .{
        .provider = &provider,
        // claim_opts is mandatory even though reads are out of scope here and
        // never reach the Provider; both policies opt out.
        .claim_opts = .{ .issuer = .any, .audience = .any },
        .protect = .mutations,
        .clock = fc.clock(),
    });
    defer rs.deinit();

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(rs.middleware());
    try r.get("/data", resNoIdentityHandler);

    var req_buf: [512]u8 = undefined;
    var out_buf: [1024]u8 = undefined;
    res_test_hits = 0;
    const req = resWire(&req_buf, "GET", "/data", null);
    const got = resRunWire(&r, req, &out_buf);
    try resExpectStatus(got, "200");
    try testing.expectEqual(@as(u32, 1), res_test_hits);
    // The JWKS was never fetched — a read never touched the Provider.
    try testing.expectEqual(@as(usize, 0), stub.calls);
}

test "ResourceServer: ScopeIter splits on single/multiple spaces; InvalidRealm rejected" {
    var it: ScopeIter = .{ .rest = "  read   write openid " };
    try testing.expectEqualStrings("read", it.next().?);
    try testing.expectEqualStrings("write", it.next().?);
    try testing.expectEqualStrings("openid", it.next().?);
    try testing.expectEqual(@as(?[]const u8, null), it.next());

    var empty: ScopeIter = .{ .rest = "" };
    try testing.expectEqual(@as(?[]const u8, null), empty.next());

    var provider = try Provider.init(testing.allocator, undefined, .{ .jwks_uri = "https://x/jwks" });
    defer provider.deinit();
    try testing.expectError(error.InvalidRealm, ResourceServer.init(testing.allocator, .{
        .provider = &provider,
        .claim_opts = .{ .issuer = .any, .audience = .any },
        .realm = "bad\"realm",
    }));
}

// ── tests: framework-agnostic Guard + scope/challenge helpers (Part 6b) ──────

/// Mint an RS256 token (kid "rs") over `payload_json` with an EXPLICIT JOSE
/// header `header_json`, signed with the RFC 7515 A.2 key. Lets a test set
/// `typ` or a mismatched `alg` the plain `mintRs256` cannot.
fn mintRs256WithHeader(buf: []u8, header_json: []const u8, payload_json: []const u8) []const u8 {
    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const n_bytes = b64uDecode(&n_buf, rfc7515_a2_n_b64);
    const d_bytes = b64uDecode(&d_buf, rfc7515_a2_d_b64);
    const si = signingInputInto(buf, header_json, payload_json);
    const sig = rsaTestSign(sha2.Sha256, 256, si, n_bytes, d_bytes);
    return finishToken(buf, si.len, &sig);
}

/// Mint an unsecured (`alg:"none"`, kid "rs") token with an empty signature.
fn mintNoneToken(buf: []u8, payload_json: []const u8) []const u8 {
    const si = signingInputInto(buf,
        \\{"alg":"none","kid":"rs"}
    , payload_json);
    return finishToken(buf, si.len, "");
}

/// Parse a claims-only payload (unsecured; parse does not verify) so a test can
/// exercise the scope helpers directly on a `Claims`.
fn scopeClaimsOf(gpa: std.mem.Allocator, payload_json: []const u8) ParseError!ParsedToken {
    var buf: [1024]u8 = undefined;
    const si = signingInputInto(&buf, "{\"alg\":\"none\"}", payload_json);
    const tok = finishToken(&buf, si.len, "");
    return parse(gpa, tok);
}

var test_guard: ?*Guard = null;

/// Route handler that runs `Guard.authenticate` on the real request and maps
/// the outcome onto the RFC 6750 wire response (status + challenge).
fn guardTestHandler(ctx: *router.Ctx) anyerror!void {
    const g = test_guard.?;
    var actx = g.authenticate(testing.allocator, ctx.req) catch |err| {
        ctx.res.setStatus(authStatus(err));
        if (g.challengeFor(err)) |ch| try ctx.res.setHeader("WWW-Authenticate", ch);
        try ctx.res.setHeader("Content-Type", "text/plain");
        try ctx.res.writeAll("denied");
        return;
    };
    defer actx.deinit();
    ctx.res.setStatus(200);
    try ctx.res.writeAll(actx.subject() orelse "?");
}

test "scope helpers: scopeGranted + require single/all/any over `scope` string and `scp` array" {
    const gpa = testing.allocator;

    var t1 = try scopeClaimsOf(gpa,
        \\{"scope":"read write openid"}
    );
    defer t1.deinit();
    const c1 = t1.claims;
    try testing.expect(scopeGranted(c1, "read"));
    try testing.expect(scopeGranted(c1, "openid"));
    try testing.expect(!scopeGranted(c1, "admin"));
    try testing.expect(!scopeGranted(c1, "")); // empty never matches

    try requireScope(c1, "read");
    try testing.expectError(error.InsufficientScope, requireScope(c1, "admin"));
    try requireAllScopes(c1, &.{ "read", "write" });
    try testing.expectError(error.InsufficientScope, requireAllScopes(c1, &.{ "read", "admin" }));
    try requireAnyScope(c1, &.{ "admin", "openid" });
    try testing.expectError(error.InsufficientScope, requireAnyScope(c1, &.{ "admin", "delete" }));
    // Empty requirement is a deliberate no-op (no scope constraint).
    try requireAllScopes(c1, &.{});
    try requireAnyScope(c1, &.{});

    // `scp` as a JSON array of strings (RFC 9068 / Microsoft-identity style).
    var t2 = try scopeClaimsOf(gpa,
        \\{"scp":["user.read","mail.send"]}
    );
    defer t2.deinit();
    try testing.expect(scopeGranted(t2.claims, "user.read"));
    try testing.expect(scopeGranted(t2.claims, "mail.send"));
    try testing.expect(!scopeGranted(t2.claims, "user.write"));

    // `scp` as a single space-delimited string.
    var t3 = try scopeClaimsOf(gpa,
        \\{"scp":"a b c"}
    );
    defer t3.deinit();
    try testing.expect(scopeGranted(t3.claims, "b"));
    try testing.expect(!scopeGranted(t3.claims, "d"));
}

/// Read one of this module's shipped Markdown docs for the doc-drift test.
/// Tries the repo-root-relative path first (`zig build` runs test binaries
/// with the build root as cwd) and the module dir second; if neither exists
/// the test FAILS rather than skipping — an unreadable doc must not read as
/// an in-sync doc.
fn readModuleDoc(gpa: std.mem.Allocator, name: []const u8) ![]u8 {
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const cwd = std.Io.Dir.cwd();
    var path_buf: [128]u8 = undefined;
    const candidates = [_][]const u8{ "modules/jwt/", "", "../" };
    for (candidates) |prefix| {
        const path = std.mem.print(&path_buf, "{s}{s}", .{ prefix, name }) catch unreachable;
        return cwd.readFileAlloc(io, path, gpa, .limited(1 << 20)) catch continue;
    }
    return error.ModuleDocNotFound;
}

test "docs track the code: no std-only-crypto claim, `p256` listed everywhere deps are" {
    // Doc drift is invisible to every other test in this file, so the two
    // provenance claims that outlived the code (`3403d47` moved ES256 onto
    // the in-repo `p256`) are pinned against the shipped Markdown itself.
    const gpa = testing.allocator;
    const spec_md = try readModuleDoc(gpa, "SPEC.md");
    defer gpa.free(spec_md);
    const readme_md = try readModuleDoc(gpa, "README.md");
    defer gpa.free(readme_md);

    // `pub const meta` is the canonical dep list — SPEC.md's Status line must
    // agree with it, name for name.
    inline for (meta.deps) |d| {
        try testing.expect(std.mem.find(u8, spec_md, "`" ++ d ++ "`") != null);
        try testing.expect(std.mem.find(u8, readme_md, d) != null);
    }
    try testing.expect(std.mem.find(u8, spec_md, "deps `http`, `router`, `p256`") != null);

    // Neither document may claim the crypto is std-only any more.
    try testing.expect(std.mem.find(u8, spec_md, "std-only") == null);
    try testing.expect(std.mem.find(u8, readme_md, "std-only") == null);
}

test "writeBearerChallenge: RFC 6750 §3 header-value formatting" {
    var buf: [256]u8 = undefined;
    {
        var w: Writer = .fixed(&buf);
        try writeBearerChallenge(&w, .{});
        try testing.expectEqualStrings("Bearer", w.buffered());
    }
    {
        var w: Writer = .fixed(&buf);
        try writeBearerChallenge(&w, .{ .realm = "svc" });
        try testing.expectEqualStrings("Bearer realm=\"svc\"", w.buffered());
    }
    {
        var w: Writer = .fixed(&buf);
        try writeBearerChallenge(&w, .{ .error_code = "invalid_token" });
        try testing.expectEqualStrings("Bearer error=\"invalid_token\"", w.buffered());
    }
    {
        var w: Writer = .fixed(&buf);
        try writeBearerChallenge(&w, .{
            .realm = "svc",
            .error_code = "insufficient_scope",
            .scopes = &.{ "read", "write" },
        });
        try testing.expectEqualStrings(
            "Bearer realm=\"svc\", error=\"insufficient_scope\", scope=\"read write\"",
            w.buffered(),
        );
    }
    // Every non-first auth-param is comma-delimited (RFC 7235 §2.1
    // `#auth-param` + RFC 7230 §7), not SP-delimited. Checked structurally as
    // well as by the exact strings above: parse the value the way a strict
    // `1#challenge` recipient does — split on commas — and require that only
    // the FIRST element carries the auth-scheme and that every element is a
    // single `name="value"` pair.
    {
        var w: Writer = .fixed(&buf);
        try writeBearerChallenge(&w, .{
            .realm = "svc",
            .error_code = "insufficient_scope",
            .scopes = &.{ "read", "write" },
        });
        const value = w.buffered();
        var it = std.mem.splitScalar(u8, value, ',');
        const first = it.next().?;
        try testing.expectEqualStrings("Bearer realm=\"svc\"", first);
        var params: usize = 1;
        while (it.next()) |raw_part| {
            const part = std.mem.trimStart(u8, raw_part, " ");
            // No element after the first may look like a new challenge, i.e.
            // it must be exactly one auth-param: `name="…"`, no interior SP
            // outside the quoted value.
            const eq = std.mem.findScalar(u8, part, '=') orelse return error.TestUnexpectedResult;
            try testing.expect(eq > 0);
            try testing.expect(std.mem.findScalar(u8, part[0..eq], ' ') == null);
            try testing.expectEqual(@as(u8, '"'), part[eq + 1]);
            try testing.expectEqual(@as(u8, '"'), part[part.len - 1]);
            params += 1;
        }
        try testing.expectEqual(@as(usize, 3), params);
    }
}

test "Guard.authenticate: valid → context; missing/garbage/expired/insufficient/none-alg/confusion denied" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();

    var fc: FixedClock = .{ .now_s = 1000 };
    var guard = try Guard.init(gpa, .{
        .provider = &provider,
        .claim_opts = .{ .issuer = .{ .required = "https://issuer.example" }, .audience = .{ .required = "api://svc" } },
        .required_scopes = &.{"read"},
        .clock = fc.clock(),
        .realm = "svc",
    });
    defer guard.deinit();
    test_guard = &guard;
    defer test_guard = null;

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.get("/data", guardTestHandler);

    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;

    // Valid, scoped token → 200 with the subject echoed in the body.
    {
        const good = mintRs256(&tok_buf,
            \\{"iss":"https://issuer.example","aud":"api://svc","sub":"alice","exp":2000,"scope":"read write"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{good}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "200");
        try testing.expect(std.mem.find(u8, got, "alice") != null);
    }
    // No credential → 401, bare realm challenge (no error=).
    {
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", null), &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"svc\"");
    }
    // Garbage token → 401 invalid_token.
    {
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", "Bearer not.a.jwt"), &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"svc\", error=\"invalid_token\"");
    }
    // Valid signature but expired (exp 500 < now 1000) → 401 invalid_token.
    {
        const expired = mintRs256(&tok_buf,
            \\{"iss":"https://issuer.example","aud":"api://svc","sub":"alice","exp":500,"scope":"read"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{expired}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "401");
    }
    // Valid + fresh but missing the required "read" scope → 403.
    {
        const narrow = mintRs256(&tok_buf,
            \\{"iss":"https://issuer.example","aud":"api://svc","sub":"alice","exp":2000,"scope":"write"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{narrow}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "403");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"svc\", error=\"insufficient_scope\", scope=\"read\"");
    }
    // Unsecured alg:none (kid rs) → 401 invalid_token — never trusted (RFC 8725 §2.1).
    {
        const none_tok = mintNoneToken(&tok_buf,
            \\{"iss":"https://issuer.example","aud":"api://svc","sub":"mallory","exp":2000,"scope":"read"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{none_tok}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer realm=\"svc\", error=\"invalid_token\"");
    }
    // alg confusion: an HS256 header pointing at the RSA verification key
    // (the classic RS→HS downgrade). The alg/key TYPE mismatch is caught
    // before any MAC is computed → 401. RSA-signed bytes are irrelevant.
    {
        const confused = mintRs256WithHeader(&tok_buf,
            \\{"alg":"HS256","kid":"rs"}
        ,
            \\{"iss":"https://issuer.example","aud":"api://svc","sub":"m","exp":2000,"scope":"read"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{confused}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "401");
    }
}

test "Guard over a static JwkSet: same policy, no fetcher; init refuses a bad key source" {
    const gpa = testing.allocator;
    var jwks = try parseJwks(gpa, rs_jwks_json);
    defer jwks.deinit();

    const claim_opts: Provider.ClaimOptions = .{ .issuer = .{ .required = "https://issuer.example" }, .audience = .{ .required = "api://svc" } };
    // Neither, both, and a static set with the provider-issuer default.
    try testing.expectError(error.InvalidKeySource, Guard.init(gpa, .{ .claim_opts = claim_opts }));
    var stub: ScriptFetcher = .{ .script = &.{} };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url });
    defer provider.deinit();
    try testing.expectError(error.InvalidKeySource, Guard.init(gpa, .{ .provider = &provider, .jwks = &jwks, .claim_opts = claim_opts }));
    try testing.expectError(error.IssuerNotConfigured, Guard.init(gpa, .{ .jwks = &jwks, .claim_opts = .{ .audience = .any } }));

    var fc: FixedClock = .{ .now_s = 1000 };
    var guard = try Guard.init(gpa, .{
        .jwks = &jwks,
        .claim_opts = claim_opts,
        .required_scopes = &.{"read"},
        .clock = fc.clock(),
        .realm = "svc",
    });
    defer guard.deinit();
    test_guard = &guard;
    defer test_guard = null;

    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.get("/data", guardTestHandler);

    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;
    const cases = [_]struct { claims: []const u8, status: []const u8 }{
        .{ .claims = "{\"iss\":\"https://issuer.example\",\"aud\":\"api://svc\",\"sub\":\"alice\",\"exp\":2000,\"scope\":\"read\"}", .status = "200" },
        .{ .claims = "{\"iss\":\"https://evil.example\",\"aud\":\"api://svc\",\"sub\":\"alice\",\"exp\":2000,\"scope\":\"read\"}", .status = "401" },
        .{ .claims = "{\"iss\":\"https://issuer.example\",\"aud\":\"api://svc\",\"sub\":\"alice\",\"exp\":500,\"scope\":\"read\"}", .status = "401" },
        .{ .claims = "{\"iss\":\"https://issuer.example\",\"aud\":\"api://svc\",\"sub\":\"alice\",\"exp\":2000,\"scope\":\"write\"}", .status = "403" },
    };
    inline for (cases) |c| {
        const tok = mintRs256(&tok_buf, c.claims);
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
        try resExpectStatus(resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf), c.status);
    }
    // Nothing was fetched: the stub had no script and was never asked.
    try testing.expectEqual(@as(usize, 0), stub.calls);
}

test "Guard: RFC 9068 at+jwt typ enforcement (on/off) and end-to-end `scp` array scope" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };

    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;

    // typ enforcement ON: a token lacking `typ` is rejected; `at+jwt` passes.
    {
        var guard = try Guard.init(gpa, .{
            .provider = &provider,
            .claim_opts = .{ .issuer = .any, .audience = .{ .required = "api://svc" } },
            .require_at_jwt_typ = true,
            .clock = fc.clock(),
        });
        defer guard.deinit();
        test_guard = &guard;
        defer test_guard = null;
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.get("/d", guardTestHandler);

        {
            const tok = mintRs256(&tok_buf,
                \\{"aud":"api://svc","sub":"a","exp":2000}
            );
            const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
            const got = resRunWire(&r, resWire(&req_buf, "GET", "/d", bearer), &out_buf);
            try resExpectStatus(got, "401"); // no typ → invalid_token
        }
        {
            const tok = mintRs256WithHeader(&tok_buf,
                \\{"alg":"RS256","kid":"rs","typ":"at+jwt"}
            ,
                \\{"aud":"api://svc","sub":"a","exp":2000}
            );
            const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
            const got = resRunWire(&r, resWire(&req_buf, "GET", "/d", bearer), &out_buf);
            try resExpectStatus(got, "200");
        }
    }

    // typ enforcement OFF (default): a token WITHOUT `typ` passes, and a
    // required scope carried in an `scp` array is honored end to end.
    {
        var guard = try Guard.init(gpa, .{
            .provider = &provider,
            .claim_opts = .{ .issuer = .any, .audience = .{ .required = "api://svc" } },
            .required_scopes = &.{"read"},
            .clock = fc.clock(),
        });
        defer guard.deinit();
        test_guard = &guard;
        defer test_guard = null;
        var r = router.Router.init(gpa);
        defer r.deinit();
        try r.get("/d", guardTestHandler);

        const tok = mintRs256(&tok_buf,
            \\{"aud":"api://svc","sub":"a","exp":2000,"scp":["read","write"]}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/d", bearer), &out_buf);
        try resExpectStatus(got, "200");
    }
}

// ── tests: OAuth2/OIDC relying-party flow (Part 7) ──────────────────────────

fn isBase64UrlChar(c: u8) bool {
    return switch (c) {
        'A'...'Z', 'a'...'z', '0'...'9', '-', '_' => true,
        else => false,
    };
}

test "PKCE: RFC 7636 Appendix B known-answer vector (S256 challenge)" {
    // The RFC's own worked example: a code_verifier and its S256 challenge,
    // both transcribed verbatim.
    const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    try testing.expectEqual(@as(usize, pkce_verifier_len), verifier.len);
    var challenge_buf: [pkce_challenge_len]u8 = undefined;
    pkceChallengeS256(verifier, &challenge_buf);
    try testing.expectEqualStrings("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", &challenge_buf);
}

test "PKCE: pkceGenerateS256 — lengths, cross-checks pkceChallengeS256, distinct across calls" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x70)));
    const random = csprng.random();

    const p1 = pkceGenerateS256(random);
    try testing.expectEqual(ChallengeMethod.S256, p1.method);
    try testing.expectEqual(@as(usize, pkce_verifier_len), p1.verifier().len);
    try testing.expectEqual(@as(usize, pkce_challenge_len), p1.challenge().len);
    try testing.expectEqualStrings("S256", p1.method.wireName());

    // The generated challenge must be exactly what pkceChallengeS256 computes
    // from the generated verifier — no separate code path drifting from it.
    var expect_challenge: [pkce_challenge_len]u8 = undefined;
    pkceChallengeS256(p1.verifier(), &expect_challenge);
    try testing.expectEqualStrings(&expect_challenge, p1.challenge());

    // Every character is in the base64url alphabet (a strict subset of RFC
    // 7636's allowed unreserved set) — safe unencoded in a query value.
    for (p1.verifier()) |c| try testing.expect(isBase64UrlChar(c));
    for (p1.challenge()) |c| try testing.expect(isBase64UrlChar(c));

    // A second draw from the same CSPRNG stream must differ — this is a
    // random generator, not a fixed constant.
    const p2 = pkceGenerateS256(random);
    try testing.expect(!std.mem.eql(u8, p1.verifier(), p2.verifier()));
    try testing.expect(!std.mem.eql(u8, p1.challenge(), p2.challenge()));
}

test "SECURITY: pkceGenerate* deliver the CSPRNG's next 32 bytes verbatim (entropy pin)" {
    // Found by mutating `pkceGenerateS256` the same way `generateCsrfToken`
    // was mutated: draw 4 bytes, zero-fill the other 28 — a 32-bit
    // `code_verifier` — and the whole suite stayed green. RFC 7636 §7.1
    // requires the verifier to have at least 256 bits of entropy, and it is
    // the ONLY thing standing between an intercepted authorization code and
    // token redemption, so the delivered draw is pinned like `state`/`nonce`.
    var oracle = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x4d)));
    var raw: [32]u8 = undefined;
    oracle.random().bytes(&raw);
    var expect: [43]u8 = undefined;
    _ = std.base64.url_safe_no_pad.Encoder.encode(&expect, &raw);

    var s256_rng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x4d)));
    const s256 = pkceGenerateS256(s256_rng.random());
    try testing.expectEqualStrings(&expect, s256.verifier());

    var plain_rng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x4d)));
    const plain = pkceGeneratePlain(plain_rng.random());
    try testing.expectEqualStrings(&expect, plain.verifier());

    // 43 chars = base64url of exactly 32 bytes (24 bytes → 32 chars,
    // 16 bytes → 22): written as literals, not as the module's constants.
    try testing.expectEqual(@as(usize, 43), s256.verifier().len);
}

test "PKCE: pkceGeneratePlain — challenge equals verifier verbatim (discouraged fallback)" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x71)));
    const p = pkceGeneratePlain(csprng.random());
    try testing.expectEqual(ChallengeMethod.plain, p.method);
    try testing.expectEqualStrings("plain", p.method.wireName());
    try testing.expectEqualStrings(p.verifier(), p.challenge());
    try testing.expectEqual(@as(usize, pkce_verifier_len), p.verifier().len);
}

test "generateState / generateNonce: non-empty, correct length, high entropy, base64url alphabet" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x72)));
    const random = csprng.random();

    const s1 = generateState(random);
    const s2 = generateState(random);
    const n1 = generateNonce(random);

    try testing.expectEqual(@as(usize, csrf_token_len), s1.len);
    try testing.expectEqual(@as(usize, csrf_token_len), n1.len);
    // Distinct draws from the CSPRNG stream — not a fixed/reused value.
    try testing.expect(!std.mem.eql(u8, &s1, &s2));
    try testing.expect(!std.mem.eql(u8, &s1, &n1));
    for (s1) |c| try testing.expect(isBase64UrlChar(c));
    for (n1) |c| try testing.expect(isBase64UrlChar(c));
}

test "SECURITY: generateState/generateNonce deliver the CSPRNG's next 32 bytes verbatim (entropy pin)" {
    // The test above pins LENGTH and ALPHABET only, and both survive gutting
    // the entropy (draw 4 bytes, zero-fill the rest: still 43 base64url
    // characters, still all-distinct across calls — and only 32 bits to
    // guess). `state` (RFC 6749 §10.12, login CSRF) and `nonce` (OIDC Core
    // §3.1.2.1, ID-Token replay) are precisely the values whose security IS
    // their unguessability, so the delivered draw itself is pinned here.

    // (a) Literal pin: this seed, through the shipped code path, produces
    //     exactly these 43 characters. Any change to how much randomness is
    //     drawn, or to how it is encoded, changes them.
    {
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x72)));
        const s = generateState(csprng.random());
        try testing.expectEqualStrings("2-3w7lc6IlUMeknpJ4FakX5bquD-YmXDpYbbdfGdcAc", &s);
        const n = generateNonce(csprng.random());
        try testing.expectEqualStrings("ItOi8Swzi4OA9Zk-XTh6WCLdWEL12tDTPg-CXrt-tYM", &n);
    }

    // (b) Independent oracle for WHAT those characters are: base64url of the
    //     generator's next 32 bytes — nothing truncated, padded, reused or
    //     zero-filled. `32` and `43` are written as literals on purpose; a
    //     test phrased in terms of the module's own constants would only
    //     re-assert them.
    {
        var oracle = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x91)));
        var raw: [32]u8 = undefined;
        oracle.random().bytes(&raw);
        var expect: [43]u8 = undefined;
        _ = std.base64.url_safe_no_pad.Encoder.encode(&expect, &raw);

        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x91)));
        const s = generateState(csprng.random());
        try testing.expectEqualStrings(&expect, &s);

        // Same for `nonce`: it must consume the same 32-byte draw, not a
        // narrower one.
        var csprng2 = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x91)));
        const n = generateNonce(csprng2.random());
        try testing.expectEqualStrings(&expect, &n);

        // And the pinned draw really is the full 32 bytes: base64url of 32
        // bytes is 43 chars, of 24 bytes 32 chars, of 16 bytes 22.
        try testing.expectEqual(@as(usize, 43), s.len);
    }
}

test "buildAuthorizationUrl: builds the OIDC/RFC 6749 query, percent-encoded" {
    const gpa = testing.allocator;
    const url = try buildAuthorizationUrl(gpa, "https://issuer.example/authorize", .{
        .client_id = "my client+id", // exercises space + '+' encoding
        .redirect_uri = "https://app.example/callback?x=1",
        .scope = "openid profile email",
        .state = "state-abc123",
        .nonce = "nonce-xyz789",
        .code_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
        .code_challenge_method = .S256,
    });
    defer gpa.free(url);
    try testing.expectEqualStrings(
        "https://issuer.example/authorize?response_type=code" ++
            "&client_id=my%20client%2Bid" ++
            "&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback%3Fx%3D1" ++
            "&scope=openid%20profile%20email" ++
            "&state=state-abc123&nonce=nonce-xyz789" ++
            "&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" ++
            "&code_challenge_method=S256",
        url,
    );
}

test "buildAuthorizationUrl: endpoint already carrying a query string joins with '&'; default scope" {
    const gpa = testing.allocator;
    const url = try buildAuthorizationUrl(gpa, "https://issuer.example/authorize?tenant=acme", .{
        .client_id = "c1",
        .redirect_uri = "https://app.example/cb",
        .state = "s1",
        .nonce = "n1",
        .code_challenge = "chal",
        .code_challenge_method = .plain,
    });
    defer gpa.free(url);
    try testing.expect(std.mem.startsWith(u8, url, "https://issuer.example/authorize?tenant=acme&response_type=code"));
    try testing.expect(std.mem.endsWith(u8, url, "code_challenge_method=plain"));
    try testing.expect(std.mem.find(u8, url, "scope=openid") != null); // default AuthorizationRequest.scope
}

test "buildTokenRequest: application/x-www-form-urlencoded body, public and confidential client" {
    const gpa = testing.allocator;
    var req = try buildTokenRequest(gpa, "https://issuer.example/token", .{
        .code = "auth-code-1",
        .redirect_uri = "https://app.example/callback",
        .client_id = "my-client",
        .code_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
    });
    defer req.deinit(gpa);
    try testing.expectEqual(http.Method.post, req.method);
    try testing.expectEqualStrings("https://issuer.example/token", req.url);
    try testing.expectEqualStrings("application/x-www-form-urlencoded", req.content_type);
    try testing.expectEqualStrings(
        "grant_type=authorization_code&code=auth-code-1" ++
            "&redirect_uri=https%3A%2F%2Fapp.example%2Fcallback" ++
            "&client_id=my-client" ++
            "&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        req.body,
    );

    // Confidential client: client_secret_post appends the secret.
    var req2 = try buildTokenRequest(gpa, "https://issuer.example/token", .{
        .code = "c2",
        .redirect_uri = "https://app.example/cb",
        .client_id = "conf-client",
        .code_verifier = "v",
        .client_auth = .{ .client_secret_post = "s3cr3t" },
    });
    defer req2.deinit(gpa);
    try testing.expect(std.mem.endsWith(u8, req2.body, "&client_secret=s3cr3t"));
}

test "buildTokenRequest: body round-trips through http.body.urlencoded (compatible encoding)" {
    const gpa = testing.allocator;
    var req = try buildTokenRequest(gpa, "https://issuer.example/token", .{
        .code = "a b&c=d", // exercises space + reserved chars needing encoding
        .redirect_uri = "https://app.example/cb?x=1",
        .client_id = "id",
        .code_verifier = "v",
    });
    defer req.deinit(gpa);
    const owned = try gpa.dupe(u8, req.body);
    defer gpa.free(owned);

    var it = http.body.urlencoded(owned);
    const p1 = it.next().?;
    try testing.expectEqualStrings("grant_type", p1.name);
    try testing.expectEqualStrings("authorization_code", p1.value);
    const p2 = it.next().?;
    try testing.expectEqualStrings("code", p2.name);
    try testing.expectEqualStrings("a b&c=d", p2.value);
    const p3 = it.next().?;
    try testing.expectEqualStrings("redirect_uri", p3.name);
    try testing.expectEqualStrings("https://app.example/cb?x=1", p3.value);
    const p4 = it.next().?;
    try testing.expectEqualStrings("client_id", p4.name);
    try testing.expectEqualStrings("id", p4.value);
    const p5 = it.next().?;
    try testing.expectEqualStrings("code_verifier", p5.name);
    try testing.expectEqualStrings("v", p5.value);
    try testing.expectEqual(@as(?http.body.FormPair, null), it.next());
}

test "fuzz driver: JWT_FUZZ (sign + verify)" {
    try fz.fuzz_driver.run(fuzzSignVerify, .{ .prefix = "JWT_FUZZ", .name = "jwt-sign-verify" });
}

test "fuzz harness: sign + verify, 200 seeds, reaches every outcome" {
    try SignVerifyMark.reach(fuzzSignVerify, "jwt-sign-verify", 200);
}

test "fuzz: a genuine token is accepted and a flipped one refused" {
    try testing.fuzz({}, fuzzSignVerifySmith, .{});
}

fn fuzzSignVerifySmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzSignVerify(std.testing.Smith, smith, testing.allocator);
}

/// The oracle the parsers' harnesses cannot be: a token this module issued is
/// ACCEPTED by `parseAndVerify` (HS256/384/512, ES256, EdDSA, knob-chosen), and
/// every damaged copy is REFUSED -- a flipped octet anywhere in the header,
/// payload or signature, a truncation, a wrong key.
fn fuzzSignVerify(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [160]u8 = undefined;
    const raw_len: usize = src.slice(&raw);
    var knobs: @import("testkit").fuzz.Cursor = .{ .bytes = raw[0..raw_len] };
    var key_bytes: [64]u8 = undefined;
    for (&key_bytes) |*b| b.* = knobs.byte();
    var other_bytes = key_bytes;
    other_bytes[knobs.ranged(0, 31)] ^= @as(u8, 1) << @intCast(knobs.ranged(0, 7));

    var es256: EcdsaP256Sha256.KeyPair = undefined;
    var ed: Ed25519.KeyPair = undefined;
    var signing: SigningKey = undefined;
    var other_key: Key = undefined;
    var verify_key: Key = undefined;
    switch (knobs.ranged(0, 4)) {
        0 => {
            signing = .{ .hs256 = key_bytes[0..32] };
            other_key = .{ .hmac = other_bytes[0..32] };
        },
        1 => {
            signing = .{ .hs384 = key_bytes[0..48] };
            other_key = .{ .hmac = other_bytes[0..48] };
        },
        2 => {
            signing = .{ .hs512 = &key_bytes };
            other_key = .{ .hmac = &other_bytes };
        },
        3 => {
            ed = try Ed25519.KeyPair.generateDeterministic(key_bytes[0..32].*);
            const ed2 = try Ed25519.KeyPair.generateDeterministic(other_bytes[0..32].*);
            signing = .{ .ed25519 = &ed };
            other_key = .{ .ed25519 = ed2.public_key };
        },
        else => {
            es256 = try EcdsaP256Sha256.KeyPair.generateDeterministic(key_bytes[0..32].*);
            const es2 = try EcdsaP256Sha256.KeyPair.generateDeterministic(other_bytes[0..32].*);
            signing = .{ .es256 = &es256 };
            other_key = .{ .ecdsa_p256 = es2.public_key };
        },
    }
    verify_key = signing.verificationKey();
    switch (signing) {
        .hs256, .hs384, .hs512 => SignVerifyMark.mark(.hmac),
        else => SignVerifyMark.mark(.asymmetric),
    }

    const token = try encodeJson(gpa, "{\"iss\":\"i\",\"aud\":\"a\",\"exp\":4102444800}", signing, .{});
    defer gpa.free(token);
    const opts: Options = .{ .now_s = 1_700_000_000, .issuer = .{ .required = "i" }, .audience = .{ .required = "a" } };
    var ok = parseAndVerify(gpa, token, verify_key, opts) catch return error.GenuineTokenRefused;
    ok.deinit();
    SignVerifyMark.mark(.genuine_accepted);

    // The wrong key.
    if (parseAndVerify(gpa, token, other_key, opts)) |p| {
        var pp = p;
        pp.deinit();
        return error.WrongKeyAccepted;
    } else |_| {}

    // One flipped octet, anywhere (the text of the header and payload is what
    // the signature covers, so even their last, padding-bit character counts;
    // in the signature segment the last character is skipped, its low bits
    // being unused).
    const last_dot = std.mem.findScalarLast(u8, token, '.').?;
    const limit = token.len - 1;
    const copy = try gpa.dupe(u8, token);
    defer gpa.free(copy);
    const at = knobs.ranged(0, @intCast(limit - 1));
    if (copy[at] != '.') {
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        copy[at] = alphabet[(std.mem.findScalar(u8, alphabet, copy[at]).? + 1) % alphabet.len];
        if (parseAndVerify(gpa, copy, verify_key, opts)) |p| {
            var pp = p;
            pp.deinit();
            return error.FlippedTokenAccepted;
        } else |_| {}
    }
    // A truncation (any shorter prefix), and the signature dropped.
    const cut = knobs.ranged(0, @intCast(token.len - 1));
    if (parseAndVerify(gpa, token[0..cut], verify_key, opts)) |p| {
        var pp = p;
        pp.deinit();
        return error.TruncatedTokenAccepted;
    } else |_| {}
    if (parseAndVerify(gpa, token[0 .. last_dot + 1], verify_key, opts)) |p| {
        var pp = p;
        pp.deinit();
        return error.UnsignedTokenAccepted;
    } else |_| {}
    SignVerifyMark.mark(.flipped_refused);
}

/// Token-endpoint bodies, in the format the length draw reads. The structured
/// sweep below covers the member/value matrix; these are the DOCUMENT shapes it
/// cannot reach — the required-member refusals, the container-level type
/// errors, and the bodies a broken OP actually sends.
const token_response_seeds = [_][]const u8{
    seed("{\"access_token\":\"at-1\",\"token_type\":\"Bearer\",\"id_token\":\"idt-1\",\"expires_in\":3600,\"refresh_token\":\"rt-1\",\"scope\":\"openid profile\"}"), // the full response
    seed("{\"access_token\":\"at-2\",\"token_type\":\"bearer\"}"), // required members only: the optionals stay null
    seed("{\"token_type\":\"Bearer\",\"access_token\":\"at\",\"unknown_ext\":{\"a\":[1,2]}}"), // an unknown member is ignored, not an error
    seed("{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":0}"), // a zero lifetime is a value, not an absence
    seed("{\"token_type\":\"Bearer\"}"), // MissingAccessToken
    seed("{\"access_token\":\"at\"}"), // MissingTokenType
    seed("{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":\"not-a-number\"}"), // InvalidField
    seed("{\"access_token\":42,\"token_type\":\"Bearer\"}"), // a wrong-typed REQUIRED member
    seed("{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":12345678901234567890}"), // a lifetime that does not fit an i64
    seed("{\"error\":\"invalid_grant\"}"), // the RFC 6749 §5.2 error body, which is not a token response
    seed("[1,2,3]"), // NotAnObject
    seed("]][not json"), // InvalidJson
    seed("{}"), // an empty object still misses both required members
};

test "fuzz: parseTokenResponse never panics on arbitrary or near-valid token bodies" {
    try testing.fuzz({}, fuzzParseTokenResponseSmith, .{ .corpus = &token_response_seeds });
}

test "fuzz driver: JWT_FUZZ (token response)" {
    try fz.fuzz_driver.run(fuzzParseTokenResponse, .{ .prefix = "JWT_FUZZ", .name = "jwt-token-response" });
}

test "fuzz harness: token response, 300 seeds, reaches every outcome" {
    try TokenResponseMark.reach(fuzzParseTokenResponse, "jwt-token-response", 300);
}

fn fuzzParseTokenResponseSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzParseTokenResponse(std.testing.Smith, smith, testing.allocator);
}

/// Adversarial JSON values a hostile or broken OP could put in a
/// token-endpoint member: wrong types, extremes, empties, and numbers that do
/// not fit an `i64`.
const token_response_values = [_][]const u8{
    "\"at\"",
    "\"\"",
    "0",
    "-1",
    "9223372036854775807",
    "-9223372036854775808",
    "12345678901234567890123456789",
    "3.5",
    "-0.0",
    "1e400",
    "-1e400",
    "true",
    "false",
    "null",
    "{}",
    "[]",
    "[\"a\"]",
    "{\"a\":1}",
    "\"\\u0000\\u001f\"",
};

const token_response_members = [_][]const u8{
    "access_token", "token_type", "id_token", "expires_in", "refresh_token", "scope", "unknown_ext",
};

/// `parseTokenResponse` is untrusted-wire input like `parse` and `parseJwks`:
/// the body arrives over TLS from the OP, but a compromised or simply broken
/// OP still controls every byte. Two regions per iteration:
///   (a) pure garbage bytes — the shape the two sibling harnesses use;
///   (b) a *well-formed* JSON object with the right member names, sweeping
///       every adversarial value through every member. A byte fuzzer would
///       essentially never reach that region on its own, and it is where the
///       typed extraction actually lives, so the sweep is exhaustive rather
///       than smith-sampled — one iteration covers the whole table.
fn fuzzParseTokenResponse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [1024]u8 = undefined;
    {
        const len: usize = fz.drawInput(S, src, &buf, &token_response_seeds);
        // NB: a typed error here must NOT abandon the iteration — nearly every
        // random byte string is a parse error, and an early `return` would
        // silently skip the structured sweep below (the skip-as-pass shape).
        if (parseTokenResponse(gpa, buf[0..len])) |ok| {
            var resp = ok;
            resp.deinit();
            TokenResponseMark.mark(.raw_ok);
        } else |_| TokenResponseMark.mark(.raw_refused);
    }

    // Valid filler for the members not under test, so the value under test is
    // always reached rather than short-circuited by a missing required member.
    const filler = [token_response_members.len][]const u8{
        "\"at\"", "\"Bearer\"", "\"x.y.z\"", "3600", "\"rt\"", "\"openid\"", "1",
    };
    // Under `Smith` the sweep is exhaustive (it never varies, so it runs once
    // per corpus replay); under the driver each run takes ONE random
    // (member, value) pair, so a run costs one parse and the budget buys
    // variety rather than the same 133 parses again.
    const sampled = S == fz.fuzz_driver.Rng;
    const only_member: usize = if (sampled) src.index(token_response_members.len) else 0;
    const only_value: usize = if (sampled) src.index(token_response_values.len) else 0;
    for (token_response_members, 0..) |_, under_test| {
        if (sampled and under_test != only_member) continue;
        for (token_response_values, 0..) |value, value_at| {
            if (sampled and value_at != only_value) continue;
            var w: Writer = .fixed(&buf);
            w.writeByte('{') catch continue;
            for (token_response_members, 0..) |name, i| {
                if (i != 0) w.writeByte(',') catch continue;
                w.writeByte('"') catch continue;
                w.writeAll(name) catch continue;
                w.writeAll("\":") catch continue;
                w.writeAll(if (i == under_test) value else filler[i]) catch continue;
            }
            w.writeByte('}') catch continue;
            var resp = parseTokenResponse(gpa, w.buffered()) catch {
                TokenResponseMark.mark(.swept_refused);
                continue;
            };
            resp.deinit();
            TokenResponseMark.mark(.swept_ok);
        }
    }
}

test "corpus: every token-response seed reaches the parser, and the members typed are pinned" {
    // ⭐ `accepted` is not the discriminating number here either — a body with
    // just the two required members parses, so a corpus of minimal bodies would
    // read 100% while never once reaching the optional-member extraction, which
    // is where `InvalidField` and the i64 range check live. `optionals_typed`
    // is the number an empty or minimal input cannot produce.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var optionals_typed: usize = 0;
    for (token_response_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [1024]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var resp = parseTokenResponse(testing.allocator, buf[0..len]) catch continue;
        defer resp.deinit();
        accepted += 1;
        if (resp.id_token != null) optionals_typed += 1;
        if (resp.expires_in != null) optionals_typed += 1;
        if (resp.refresh_token != null) optionals_typed += 1;
        if (resp.scope != null) optionals_typed += 1;
    }
    try testing.expectEqual(token_response_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 13 seeds non-empty, 0 accepted and 0 optionals
    // typed before the draw was fixed.
    try testing.expectEqual(@as(usize, 4), accepted);
    try testing.expectEqual(@as(usize, 5), optionals_typed);
}

test "parseTokenResponse: full response, missing-required and wrong-typed-optional errors" {
    const gpa = testing.allocator;
    var resp = try parseTokenResponse(gpa,
        \\{"access_token":"at-1","token_type":"Bearer","id_token":"idt-1",
        \\ "expires_in":3600,"refresh_token":"rt-1","scope":"openid profile"}
    );
    defer resp.deinit();
    try testing.expectEqualStrings("at-1", resp.access_token);
    try testing.expectEqualStrings("Bearer", resp.token_type);
    try testing.expectEqualStrings("idt-1", resp.id_token.?);
    try testing.expectEqual(@as(?i64, 3600), resp.expires_in);
    try testing.expectEqualStrings("rt-1", resp.refresh_token.?);
    try testing.expectEqualStrings("openid profile", resp.scope.?);

    // Minimal REQUIRED-only response: optionals stay null.
    var resp2 = try parseTokenResponse(gpa, "{\"access_token\":\"at-2\",\"token_type\":\"bearer\"}");
    defer resp2.deinit();
    try testing.expect(resp2.id_token == null);
    try testing.expect(resp2.expires_in == null);
    try testing.expect(resp2.refresh_token == null);
    try testing.expect(resp2.scope == null);

    try testing.expectError(error.MissingAccessToken, parseTokenResponse(gpa, "{\"token_type\":\"Bearer\"}"));
    try testing.expectError(error.MissingTokenType, parseTokenResponse(gpa, "{\"access_token\":\"at\"}"));
    try testing.expectError(error.InvalidField, parseTokenResponse(
        gpa,
        "{\"access_token\":\"at\",\"token_type\":\"Bearer\",\"expires_in\":\"not-a-number\"}",
    ));
    try testing.expectError(error.InvalidJson, parseTokenResponse(gpa, "]][not json"));
    try testing.expectError(error.NotAnObject, parseTokenResponse(gpa, "[1,2,3]"));
}

test "parseOAuthError: every registered code maps, RFC 6749 section 5.2 example" {
    const gpa = testing.allocator;
    const names = [_][]const u8{
        "invalid_request",         "invalid_client",            "invalid_grant",
        "unauthorized_client",     "unsupported_grant_type",    "invalid_scope",
        "access_denied",           "unsupported_response_type", "server_error",
        "temporarily_unavailable",
    };
    inline for (names, 0..) |n, i| {
        const body = "{\"error\":\"" ++ n ++ "\"}";
        var e = try parseOAuthError(gpa, body);
        defer e.deinit();
        try testing.expectEqual(@as(OAuthErrorCode, @fromBackingInt(@intCast(i))), e.code);
        try testing.expectEqualStrings(n, e.code_text);
        try testing.expect(e.description == null and e.uri == null and e.state == null);
    }
    // RFC 6749 section 5.2 example body.
    var e = try parseOAuthError(gpa, "{\"error\":\"invalid_request\"}");
    defer e.deinit();
    try testing.expectEqual(OAuthErrorCode.invalid_request, e.code);
}

test "parseOAuthError: extension code, captured members, unknown members ignored" {
    const gpa = testing.allocator;
    var e = try parseOAuthError(gpa,
        \\{"error":"login_required","error_description":"Need a fresh login",
        \\ "error_uri":"https://idp.example/err?x=1","trace_id":42}
    );
    defer e.deinit();
    try testing.expectEqual(OAuthErrorCode.other, e.code);
    try testing.expectEqualStrings("login_required", e.code_text);
    try testing.expectEqualStrings("Need a fresh login", e.description.?);
    try testing.expectEqualStrings("https://idp.example/err?x=1", e.uri.?);
    try testing.expect(e.state == null);

    var o = try parseOAuthError(gpa, "{\"error\":\"other\"}");
    defer o.deinit();
    try testing.expectEqual(OAuthErrorCode.other, o.code);
    try testing.expectEqualStrings("other", o.code_text);
}

test "parseOAuthError: refusals" {
    const gpa = testing.allocator;
    try testing.expectError(error.MissingError, parseOAuthError(gpa, "{\"error_description\":\"x\"}"));
    try testing.expectError(error.InvalidField, parseOAuthError(gpa, "{\"error\":5}"));
    try testing.expectError(error.InvalidField, parseOAuthError(gpa, "{\"error\":null}"));
    try testing.expectError(error.InvalidField, parseOAuthError(gpa, "{\"error\":\"\"}"));
    try testing.expectError(error.InvalidField, parseOAuthError(gpa, "{\"error\":\"a\",\"error_description\":1}"));
    try testing.expectError(error.InvalidField, parseOAuthError(gpa, "{\"error\":\"a\",\"error_uri\":[]}"));
    // Characters outside the RFC 6749 section 5.2 sets.
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"in\\\"valid\"}"));
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"a\\\\b\"}"));
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"a\\nb\"}"));
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"a\\u0007\"}"));
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"a\\u007f\"}"));
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"caf\xc3\xa9\"}"));
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"a\",\"error_description\":\"say \\\"hi\\\"\"}"));
    try testing.expectError(error.InvalidCharacter, parseOAuthError(gpa, "{\"error\":\"a\",\"error_uri\":\"has space\"}"));
    try testing.expectError(error.InvalidJson, parseOAuthError(gpa, "]][not json"));
    try testing.expectError(error.NotAnObject, parseOAuthError(gpa, "[\"error\"]"));
}

test "parseAuthorizationError: RFC 6749 section 4.1.2.1 example, decoding, success query" {
    const gpa = testing.allocator;
    // RFC example: error=access_denied&state=xyz
    var e = (try parseAuthorizationError(gpa, "error=access_denied&state=xyz")).?;
    defer e.deinit();
    try testing.expectEqual(OAuthErrorCode.access_denied, e.code);
    try testing.expectEqualStrings("xyz", e.state.?);
    try testing.expect(e.description == null and e.uri == null);

    var d = (try parseAuthorizationError(gpa, "code=ignored&error=server_error&error_description=It+broke%21+%28sorry%29" ++
        "&error_uri=https%3A%2F%2Fidp.example%2Fe%3Fa%3D1&state=a%26b%3Dc&extra=1")).?;
    defer d.deinit();
    try testing.expectEqual(OAuthErrorCode.server_error, d.code);
    try testing.expectEqualStrings("It broke! (sorry)", d.description.?);
    try testing.expectEqualStrings("https://idp.example/e?a=1", d.uri.?);
    try testing.expectEqualStrings("a&b=c", d.state.?);

    var x = (try parseAuthorizationError(gpa, "error=interaction_required")).?;
    defer x.deinit();
    try testing.expectEqual(OAuthErrorCode.other, x.code);
    try testing.expectEqualStrings("interaction_required", x.code_text);

    // Success redirect: no `error` parameter.
    try testing.expect((try parseAuthorizationError(gpa, "code=abc&state=xyz")) == null);
    try testing.expect((try parseAuthorizationError(gpa, "")) == null);

    try testing.expectError(error.InvalidField, parseAuthorizationError(gpa, "error="));
    try testing.expectError(error.InvalidCharacter, parseAuthorizationError(gpa, "error=a%22b"));
    try testing.expectError(error.InvalidCharacter, parseAuthorizationError(gpa, "error=a%00b"));
    try testing.expectError(error.InvalidCharacter, parseAuthorizationError(gpa, "error=a%C3%A9"));
    try testing.expectError(error.InvalidCharacter, parseAuthorizationError(gpa, "error=a&error_description=x%5Cy"));
    try testing.expectError(error.InvalidCharacter, parseAuthorizationError(gpa, "error=a&error_uri=a+b"));
    try testing.expectError(error.InvalidCharacter, parseAuthorizationError(gpa, "error=a&state=x%0Ay"));
}

test "parseTokenEndpointResponse: 200 ok, 400/401 error, other status refused" {
    const gpa = testing.allocator;
    var ok = try parseTokenEndpointResponse(gpa, 200, "{\"access_token\":\"at\",\"token_type\":\"Bearer\"}");
    defer ok.deinit();
    try testing.expectEqualStrings("at", ok.ok.access_token);

    var e400 = try parseTokenEndpointResponse(gpa, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"expired\"}");
    defer e400.deinit();
    try testing.expectEqual(OAuthErrorCode.invalid_grant, e400.err.code);
    try testing.expectEqualStrings("expired", e400.err.description.?);

    var e401 = try parseTokenEndpointResponse(gpa, 401, "{\"error\":\"invalid_client\"}");
    defer e401.deinit();
    try testing.expectEqual(OAuthErrorCode.invalid_client, e401.err.code);

    try testing.expectError(error.UnexpectedStatus, parseTokenEndpointResponse(gpa, 500, "{\"error\":\"server_error\"}"));
    try testing.expectError(error.UnexpectedStatus, parseTokenEndpointResponse(gpa, 302, ""));
    try testing.expectError(error.MissingAccessToken, parseTokenEndpointResponse(gpa, 200, "{\"token_type\":\"Bearer\"}"));
    try testing.expectError(error.MissingError, parseTokenEndpointResponse(gpa, 400, "{}"));
}

const id_token_issuer = "https://issuer.example";
const id_token_client_id = "my-client-id";
const id_token_secret = "id-token-hmac-secret-xxxxxxxxxxxxxxxxxxx";
const id_token_nonce = "nonce-1234567890abcdef";

/// Build an HS256-signed ID Token from a payload template (test-only —
/// exercises `acceptIdToken` through the EXISTING HS256 verify path used
/// throughout Parts 1-2).
fn buildIdToken(buf: []u8, payload_json: []const u8) []const u8 {
    const si = signingInputInto(buf,
        \\{"alg":"HS256","typ":"JWT"}
    , payload_json);
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, id_token_secret);
    return finishToken(buf, si.len, &mac);
}

test "acceptIdToken: happy path — cryptographically valid, right iss/aud/nonce" {
    var buf: [512]u8 = undefined;
    const token = buildIdToken(
        &buf,
        "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
            "\"exp\":100000,\"sub\":\"user-42\",\"nonce\":\"" ++ id_token_nonce ++ "\"}",
    );
    var accepted = try acceptIdToken(testing.allocator, token, .{ .hmac = id_token_secret }, .{
        .now_s = 1000,
        .issuer = id_token_issuer,
        .client_id = id_token_client_id,
        .nonce = id_token_nonce,
    });
    defer accepted.deinit();
    try testing.expectEqualStrings("user-42", accepted.claims.sub.?);
}

test "SECURITY: acceptIdToken rejects a cryptographically-VALID token carrying the WRONG nonce" {
    // Positive control: the signature and every other claim are fine — only
    // the nonce is wrong (as if an attacker replayed/injected an ID Token
    // from a different login attempt). This MUST be rejected — nonce is the
    // defense against exactly that.
    var buf: [512]u8 = undefined;
    const token = buildIdToken(
        &buf,
        "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
            "\"exp\":100000,\"nonce\":\"a-DIFFERENT-nonce-entirely\"}",
    );
    // Prove the token really does verify cryptographically on its own merits
    // first (so the rejection below is provably about the nonce, not a
    // broken signature).
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try verify(&parsed, .{ .hmac = id_token_secret });

    try testing.expectError(error.NonceMismatch, acceptIdToken(testing.allocator, token, .{ .hmac = id_token_secret }, .{
        .now_s = 1000,
        .issuer = id_token_issuer,
        .client_id = id_token_client_id,
        .nonce = id_token_nonce,
    }));
}

test "acceptIdToken: missing nonce claim → MissingNonce" {
    var buf: [512]u8 = undefined;
    const token = buildIdToken(
        &buf,
        "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\",\"exp\":100000}",
    );
    try testing.expectError(error.MissingNonce, acceptIdToken(testing.allocator, token, .{ .hmac = id_token_secret }, .{
        .now_s = 1000,
        .issuer = id_token_issuer,
        .client_id = id_token_client_id,
        .nonce = id_token_nonce,
    }));
}

test "acceptIdToken: iss / aud / exp failures are each rejected with the right typed error" {
    const gpa = testing.allocator;
    // Wrong issuer.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"https://evil.example\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.IssuerMismatch, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
    // Wrong audience.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"someone-else\"," ++
                "\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.AudienceMismatch, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
    // Expired.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"exp\":100,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.Expired, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
}

test "acceptIdToken: multiple audiences require a matching azp (OIDC Core §3.1.3.7)" {
    const gpa = testing.allocator;
    // Multiple aud, no azp at all → AzpMismatch.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":[\"" ++ id_token_client_id ++ "\",\"other-svc\"]," ++
                "\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.AzpMismatch, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
    // Multiple aud, azp names a DIFFERENT client → AzpMismatch.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":[\"" ++ id_token_client_id ++ "\",\"other-svc\"]," ++
                "\"azp\":\"someone-else\",\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.AzpMismatch, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
    // Multiple aud, azp correctly names THIS client → accepted.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":[\"" ++ id_token_client_id ++ "\",\"other-svc\"]," ++
                "\"azp\":\"" ++ id_token_client_id ++ "\",\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        var accepted = try acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        });
        accepted.deinit();
    }
}

test "SECURITY: a SINGLE-aud ID Token whose azp names a DIFFERENT client is rejected (OIDC Core §3.1.3.7 step 4)" {
    const gpa = testing.allocator;
    // The cross-client-identity shape: the OP minted this token FOR
    // `attacker-client` (that is what `azp` states) and merely audienced it
    // at us. Every other check passes — signature, iss, aud contains our
    // client_id, exp, nonce. Step 4 has no `aud`-count precondition, so the
    // authorized party must be verified here too.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"azp\":\"attacker-client\",\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        // Positive control: it really is cryptographically valid on its own.
        var parsed = try parse(gpa, token);
        defer parsed.deinit();
        try verify(&parsed, .{ .hmac = id_token_secret });

        try testing.expectError(error.AzpMismatch, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
    // Same shape with a single-element `aud` ARRAY — the arity, not the JSON
    // encoding, is what used to gate the check.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":[\"" ++ id_token_client_id ++ "\"]," ++
                "\"azp\":\"attacker-client\",\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.AzpMismatch, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
    // A wrong-typed `azp` is not a free pass either.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"azp\":42,\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.AzpMismatch, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
    // Controls: single `aud` with a CORRECT `azp`, and single `aud` with no
    // `azp` at all, both still accepted (step 3 only demands `azp` when the
    // audience is ambiguous).
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"azp\":\"" ++ id_token_client_id ++ "\",\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        var accepted = try acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        });
        accepted.deinit();
    }
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        var accepted = try acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        });
        accepted.deinit();
    }
}

test "IdTokenOptions.leeway_s: the default clock-skew window is exactly 60 s (blind-constant pin)" {
    const gpa = testing.allocator;
    // The default is a security parameter — it is how long an EXPIRED ID
    // Token stays acceptable. Nothing pinned it: the only bound in the suite
    // was a 900 s-stale token, leaving the whole [60, 899] band invisible.
    // These two cases sit either side of the boundary, so the default cannot
    // be widened OR narrowed without this test going red.

    // exp = 941 with now = 1000 → expired by 59 s → still inside the default
    // leeway.
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"exp\":941,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        var accepted = try acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        });
        accepted.deinit();
    }
    // exp = 940 → expired by exactly 60 s → at the edge, so outside it
    // (RFC 7519 §4.1.4: now must be BEFORE exp + leeway).
    {
        var buf: [512]u8 = undefined;
        const token = buildIdToken(
            &buf,
            "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"exp\":940,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        try testing.expectError(error.Expired, acceptIdToken(gpa, token, .{ .hmac = id_token_secret }, .{
            .now_s = 1000,
            .issuer = id_token_issuer,
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
}

test "IdTokenProviderOptions.leeway_s: the default clock-skew window is exactly 60 s (blind-constant pin)" {
    // Same boundary, through the Provider path — whose `leeway_s` default was
    // never set OR checked by any test at all.
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x71)));
    const pub_bytes = kp.public_key.toBytes();
    var x_b64: [43]u8 = undefined;
    var set_buf: [256]u8 = undefined;
    const set = try std.mem.print(&set_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"op-key","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&x_b64, &pub_bytes)});

    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
        .{ .url = test_jwks_url, .body = set },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .issuer = "https://issuer.example" });
    defer provider.deinit();

    // exp = 941, now = 1000 → 59 s stale → accepted under the default.
    {
        var buf: [512]u8 = undefined;
        const si = signingInputInto(
            &buf,
            \\{"alg":"EdDSA","kid":"op-key"}
        ,
            "{\"iss\":\"https://issuer.example\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"exp\":941,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        const sig = (try kp.sign(si, null)).toBytes();
        var accepted = try acceptIdTokenProvider(&provider, gpa, finishToken(&buf, si.len, &sig), 1000, .{
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        });
        accepted.deinit();
    }
    // exp = 940 → 60 s stale, at the edge → rejected.
    {
        var buf: [512]u8 = undefined;
        const si = signingInputInto(
            &buf,
            \\{"alg":"EdDSA","kid":"op-key"}
        ,
            "{\"iss\":\"https://issuer.example\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
                "\"exp\":940,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
        );
        const sig = (try kp.sign(si, null)).toBytes();
        try testing.expectError(error.Expired, acceptIdTokenProvider(&provider, gpa, finishToken(&buf, si.len, &sig), 1000, .{
            .client_id = id_token_client_id,
            .nonce = id_token_nonce,
        }));
    }
}

test "acceptIdTokenJwks: resolves by kid against a local JWKS, enforces nonce" {
    const gpa = testing.allocator;
    var k_b64: [64]u8 = undefined;
    const k_s = std.base64.url_safe_no_pad.Encoder.encode(&k_b64, id_token_secret);
    var set_buf: [256]u8 = undefined;
    const set = try std.mem.print(&set_buf,
        \\{{"keys":[{{"kty":"oct","kid":"idp-1","k":"{s}"}}]}}
    , .{k_s});
    var jwks = try parseJwks(gpa, set);
    defer jwks.deinit();

    var buf: [512]u8 = undefined;
    const si = signingInputInto(
        buf[0..],
        \\{"alg":"HS256","kid":"idp-1"}
    ,
        "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
            "\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
    );
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, id_token_secret);
    const token = finishToken(&buf, si.len, &mac);

    var accepted = try acceptIdTokenJwks(gpa, token, jwks, .{
        .now_s = 1000,
        .issuer = id_token_issuer,
        .client_id = id_token_client_id,
        .nonce = id_token_nonce,
    });
    accepted.deinit();

    try testing.expectError(error.NonceMismatch, acceptIdTokenJwks(gpa, token, jwks, .{
        .now_s = 1000,
        .issuer = id_token_issuer,
        .client_id = id_token_client_id,
        .nonce = "wrong-nonce",
    }));
}

test "acceptIdTokenProvider: turnkey ID Token acceptance through the cached Provider" {
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    // A fetched JWKS may not carry symmetric `oct` keys, so the OP signs
    // with EdDSA over a published public key — same rule Provider tests use.
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x53)));
    const pub_bytes = kp.public_key.toBytes();
    var x_b64: [43]u8 = undefined;
    var set_buf: [256]u8 = undefined;
    const set = try std.mem.print(&set_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"op-key","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&x_b64, &pub_bytes)});

    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
        .{ .url = test_jwks_url, .body = set },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .issuer = "https://issuer.example" });
    defer provider.deinit();

    var buf: [512]u8 = undefined;
    const si = signingInputInto(
        &buf,
        \\{"alg":"EdDSA","kid":"op-key"}
    ,
        "{\"iss\":\"https://issuer.example\",\"aud\":\"" ++ id_token_client_id ++ "\"," ++
            "\"exp\":2000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
    );
    const sig = (try kp.sign(si, null)).toBytes();
    const token = finishToken(&buf, si.len, &sig);

    var accepted = try acceptIdTokenProvider(&provider, gpa, token, 1000, .{
        .client_id = id_token_client_id,
        .nonce = id_token_nonce,
    });
    defer accepted.deinit();
    try testing.expectEqualStrings("https://issuer.example", accepted.claims.iss.?);

    // Wrong nonce, same otherwise-valid token → NonceMismatch, cache reused
    // (no extra fetch).
    try testing.expectError(error.NonceMismatch, acceptIdTokenProvider(&provider, gpa, token, 1000, .{
        .client_id = id_token_client_id,
        .nonce = "not-the-right-nonce",
    }));
    try testing.expectEqual(@as(usize, 2), stub.calls);
}

// ── tests: gaps found by the 2026-10-04 mutation run ────────────────────────
//
// Every test below was asked for by a surviving mutant: the code was right,
// but nothing pinned the property, so a regression to the mutated form would
// have stayed green. Each one states why its expected value is correct.

test "SECURITY: `alg` is a case-sensitive string (RFC 7515 §4.1.1)" {
    // RFC 7515 §4.1.1: "The `alg` value is a case-sensitive ASCII string".
    // A validly MACed token whose header says `hs256` is not an HS256 token,
    // and a verifier that folded case would accept a name no conforming
    // producer emits — the same lax-matching shape as `"None"` once was.
    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"hs256"}
    ,
        \\{"exp":100000}
    );
    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, "case-test-secret");
    const token = finishToken(&buf, si.len, &mac);
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectEqual(Alg.unknown, parsed.alg);
    try testing.expectError(error.UnsupportedAlg, verify(&parsed, .{ .hmac = "case-test-secret" }));

    // `NONE` is likewise not `none`: it is an unknown algorithm, rejected as
    // such, and the header keeps the producer's spelling verbatim.
    var buf2: [256]u8 = undefined;
    const si2 = signingInputInto(&buf2,
        \\{"alg":"NONE"}
    ,
        \\{"exp":100000}
    );
    const none_upper = finishToken(&buf2, si2.len, "");
    var p2 = try parse(testing.allocator, none_upper);
    defer p2.deinit();
    try testing.expectEqualStrings("NONE", p2.header.alg);
    try testing.expectEqual(Alg.unknown, p2.alg);
    try testing.expectError(error.UnsupportedAlg, verify(&p2, .{ .hmac = "case-test-secret" }));
}

test "validateClaims: nbf and iat accept exactly now + leeway, and reject one second later" {
    // RFC 7519 §4.1.5: the token "MUST NOT be accepted for processing BEFORE"
    // `nbf` — at `nbf` itself it is acceptable, so with leeway L the first
    // accepted instant is `now == nbf − L`. `iat` under `reject_future_iat`
    // uses the same inclusive edge (it mirrors the `nbf` rule).
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"nbf":5000,"iat":5000}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    const base: Options = .{ .now_s = 4940, .leeway_s = 60, .issuer = .any, .audience = .any };
    try validateClaims(parsed.claims, base);
    var early = base;
    early.now_s = 4939;
    try testing.expectError(error.NotYetValid, validateClaims(parsed.claims, early));

    // iat alone (no nbf), strict mode.
    var buf2: [512]u8 = undefined;
    const iat_only = buildToken(&buf2,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"iat":5000}
    );
    var p2 = try parse(testing.allocator, iat_only);
    defer p2.deinit();
    var strict = base;
    strict.reject_future_iat = true;
    try validateClaims(p2.claims, strict);
    strict.now_s = 4939;
    try testing.expectError(error.IssuedInFuture, validateClaims(p2.claims, strict));
}

test "SECURITY: iss and aud are exact, case-sensitive matches — no prefix, no case folding" {
    // RFC 7519 §2 (StringOrURI) and §4.1.1/§4.1.3: these values are compared
    // as case-sensitive strings with no transformations. A prefix match would
    // let `https://issuer.example.evil` pass for `https://issuer.example`, and
    // `api://svc-admin` for `api://svc`.
    var buf: [512]u8 = undefined;
    const token = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"iss":"https://issuer.example.evil","aud":"api://svc-admin"}
    );
    var parsed = try parse(testing.allocator, token);
    defer parsed.deinit();
    try testing.expectError(error.IssuerMismatch, validateClaims(parsed.claims, .{
        .now_s = 1000,
        .issuer = .{ .required = "https://issuer.example" },
        .audience = .any,
    }));
    try testing.expectError(error.AudienceMismatch, validateClaims(parsed.claims, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .{ .required = "api://svc" },
    }));

    var buf2: [512]u8 = undefined;
    const upper = buildToken(&buf2,
        \\{"alg":"HS256"}
    ,
        \\{"exp":100000,"aud":["API://SVC","api://other"]}
    );
    var p2 = try parse(testing.allocator, upper);
    defer p2.deinit();
    try testing.expectError(error.AudienceMismatch, validateClaims(p2.claims, .{
        .now_s = 1000,
        .issuer = .any,
        .audience = .{ .required = "api://svc" },
    }));
}

/// A `ParsedToken` carrying only what `verify` reads (alg, signing input,
/// signature) — for signature-shape tests that need no claims.
fn sigOnlyToken(alg: Alg, signing_input: []const u8, signature: []const u8) ParsedToken {
    return .{
        .header = .{ .alg = @tagName(alg) },
        .claims = .{ .raw = .null },
        .signing_input = signing_input,
        .signature = signature,
        .alg = alg,
        .arena = undefined, // never deinit'd; verify does not touch it
    };
}

/// Verify `sig` as-is (must pass), then with one zero byte appended (must
/// be `BadSignature`).
fn expectExactSigLength(alg: Alg, si: []const u8, sig: []const u8, key: Key) !void {
    var exact = sigOnlyToken(alg, si, sig);
    try verify(&exact, key);
    var longer_buf: [4096]u8 = undefined;
    @memcpy(longer_buf[0..sig.len], sig);
    longer_buf[sig.len] = 0;
    var longer = sigOnlyToken(alg, si, longer_buf[0 .. sig.len + 1]);
    testing.expectError(error.BadSignature, verify(&longer, key)) catch |e| {
        std.debug.print("{s}: a valid signature with one byte appended was accepted\n", .{@tagName(alg)});
        return e;
    };
}

test "SECURITY: a valid signature with a byte appended is BadSignature, every alg" {
    // Every JWS signature has one exact length, and a verifier that only
    // checked "long enough" and read a prefix would accept the same token
    // under many encodings — signature malleability, and a different
    // `VerifiedCache` key for the same authorization. The lengths are fixed
    // by: RFC 7518 §3.2 (HMAC: the full MAC output, compared whole), §3.3 +
    // RFC 8017 §8.2.2 step 1 (RSA: "If the length of the signature S is not k
    // octets, output 'invalid signature'"), §3.4 (ECDSA: R‖S of 64 / 96
    // octets), RFC 8037 §3.1 + RFC 8032 (Ed25519: 64 octets), RFC 9964 §2 +
    // FIPS 204 (ML-DSA-65: 3309 octets).
    const si = "eyJhbGciOiJ4In0.eyJleHAiOjEwMDB9";

    var mac: [32]u8 = undefined;
    hmac_sha2.HmacSha256.create(&mac, si, "suffix-secret-padded-to-the-hs256-floor-x");
    try expectExactSigLength(.HS256, si, &mac, .{ .hmac = "suffix-secret-padded-to-the-hs256-floor-x" });

    const es256 = try testEs256KeyPair();
    const es256_sig = (try es256.sign(si, null)).toBytes();
    try expectExactSigLength(.ES256, si, &es256_sig, .{ .ecdsa_p256 = es256.public_key });

    const es384 = try EcdsaP384Sha384.KeyPair.generateDeterministic(@as([EcdsaP384Sha384.KeyPair.seed_length]u8, @splat(0x42)));
    const es384_sig = (try es384.sign(si, null)).toBytes();
    try expectExactSigLength(.ES384, si, &es384_sig, .{ .ecdsa_p384 = es384.public_key });

    const ed = try testEd25519KeyPair();
    const ed_sig = (try ed.sign(si, null)).toBytes();
    try expectExactSigLength(.EdDSA, si, &ed_sig, .{ .ed25519 = ed.public_key });

    var n_buf: [256]u8 = undefined;
    var d_buf: [256]u8 = undefined;
    const rs_sig = rsaTestSign(sha2.Sha256, 256, si, b64uDecode(&n_buf, rfc7515_a2_n_b64), b64uDecode(&d_buf, rfc7515_a2_d_b64));
    try expectExactSigLength(.RS256, si, &rs_sig, rfc7515A2Key());

    const ml = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x34)));
    const ml_sig = (try ml.sign(si, null)).toBytes();
    try expectExactSigLength(.@"ML-DSA-65", si, &ml_sig, .{ .ml_dsa_65 = &ml.public_key });
}

/// Parse a one-key JWKS `{"keys":[<prefix><b64(material)><suffix>]}` and
/// expect that key skipped as `invalid_key`.
fn expectJwkInvalidKey(prefix: []const u8, material: []const u8, suffix: []const u8) !void {
    var b64: [4096]u8 = undefined;
    const s = std.base64.url_safe_no_pad.Encoder.encode(&b64, material);
    var doc: std.ArrayList(u8) = .empty;
    defer doc.deinit(testing.allocator);
    try doc.appendSlice(testing.allocator, "{\"keys\":[");
    try doc.appendSlice(testing.allocator, prefix);
    try doc.appendSlice(testing.allocator, s);
    try doc.appendSlice(testing.allocator, suffix);
    try doc.appendSlice(testing.allocator, "]}");
    var set = try parseJwks(testing.allocator, doc.items);
    defer set.deinit();
    try testing.expectEqual(@as(usize, 0), set.keys.len);
    try testing.expectEqual(@as(usize, 1), set.skipped.len);
    try testing.expectEqual(JwkSkipReason.invalid_key, set.skipped[0].reason);
}

test "JWKS: key material one byte too long is invalid_key, never truncated" {
    // Each member has exactly one length: RFC 7518 §6.2.1.2/§6.2.1.3 (EC `x`/`y`
    // "MUST be the full size of a coordinate for the curve": 32 octets for
    // P-256, 48 for P-384), RFC 8037 §2 (OKP Ed25519 `x` is the 32-octet
    // public key), RFC 9964 §5 (AKP `pub` is the raw FIPS-204 key, 1952 octets
    // for ML-DSA-65). A parser that checked only a minimum would read a
    // prefix and silently trust a key the document did not state. Each case
    // takes a VALID key and appends one zero octet.
    var a3_x: [32]u8 = undefined;
    var a3_y: [33]u8 = undefined;
    _ = b64uDecode(&a3_x, rfc7515_a3_x_b64);
    _ = b64uDecode(a3_y[0..32], rfc7515_a3_y_b64);
    a3_y[32] = 0;
    var x_b64: [43]u8 = undefined;
    const x_s = std.base64.url_safe_no_pad.Encoder.encode(&x_b64, &a3_x);
    var p256_prefix: [128]u8 = undefined;
    try expectJwkInvalidKey(
        try std.mem.print(&p256_prefix, "{{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"{s}\",\"y\":\"", .{x_s}),
        &a3_y,
        "\"}",
    );

    const es384 = try EcdsaP384Sha384.KeyPair.generateDeterministic(@as([EcdsaP384Sha384.KeyPair.seed_length]u8, @splat(0x42)));
    const sec1 = es384.public_key.toUncompressedSec1();
    var long_x: [49]u8 = undefined;
    @memcpy(long_x[0..48], sec1[1..49]);
    long_x[48] = 0;
    var y384_b64: [64]u8 = undefined;
    const y384_s = std.base64.url_safe_no_pad.Encoder.encode(&y384_b64, sec1[49..97]);
    var p384_suffix: [128]u8 = undefined;
    try expectJwkInvalidKey(
        "{\"kty\":\"EC\",\"crv\":\"P-384\",\"x\":\"",
        &long_x,
        try std.mem.print(&p384_suffix, "\",\"y\":\"{s}\"}}", .{y384_s}),
    );

    const ed = try testEd25519KeyPair();
    var long_ed: [33]u8 = undefined;
    @memcpy(long_ed[0..32], &ed.public_key.toBytes());
    long_ed[32] = 0;
    try expectJwkInvalidKey("{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"", &long_ed, "\"}");

    const ml = try MlDsa65.KeyPair.generateDeterministic(@as([32]u8, @splat(0x35)));
    const ml_pub = ml.public_key.toBytes();
    var long_ml: [ml_pub.len + 1]u8 = undefined;
    @memcpy(long_ml[0..ml_pub.len], &ml_pub);
    long_ml[ml_pub.len] = 0;
    try expectJwkInvalidKey("{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"pub\":\"", &long_ml, "\"}");
}

test "Provider by issuer: iss is checked against the DISCOVERED issuer, not the configured spelling" {
    // OIDC Core §3.1.3.7 step 2 / Discovery §4.3: the token's `iss` must
    // exactly equal the issuer identifier in the discovery document. This
    // module tolerates a trailing `/` on the CONFIGURED issuer (several real
    // IdPs are sloppy about it), so configured "https://issuer.example/" and
    // discovered "https://issuer.example" are the same provider — and a token
    // carrying the discovered spelling must verify.
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x52)));
    const pub_bytes = kp.public_key.toBytes();
    var x_b64: [43]u8 = undefined;
    var set_buf: [256]u8 = undefined;
    const set = try std.mem.print(&set_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"ed","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&x_b64, &pub_bytes)});
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
        .{ .url = test_jwks_url, .body = set },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .issuer = "https://issuer.example/" });
    defer provider.deinit();

    var buf: [512]u8 = undefined;
    const si = signingInputInto(&buf,
        \\{"alg":"EdDSA","kid":"ed"}
    ,
        \\{"iss":"https://issuer.example","aud":"api://svc","exp":2000}
    );
    const sig = (try kp.sign(si, null)).toBytes();
    const token = finishToken(&buf, si.len, &sig);
    var verified = try provider.verify(gpa, token, 1000, .{ .audience = .{ .required = "api://svc" } });
    defer verified.deinit();
    try testing.expectEqualStrings("https://issuer.example", verified.claims.iss.?);
}

test "ResourceServer: protect=.mutations gates DELETE; only `Bearer SP token` is a bearer credential" {
    // DELETE is a mutation (RFC 9110 §9.3.5) and must be gated with the
    // others. And RFC 6750 §2.1's credentials are `"Bearer" 1*SP b64token`:
    // another six-letter scheme (`Digest`) or a token glued to the scheme
    // (`BearerX…`) is not a bearer credential, so both answer 401 with the
    // bare challenge before the token is even looked at.
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };
    var rs = try ResourceServer.init(gpa, .{
        .provider = &provider,
        .claim_opts = .{ .issuer = .any, .audience = .{ .required = "api://svc" } },
        .protect = .mutations,
        .clock = fc.clock(),
    });
    defer rs.deinit();
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(rs.middleware());
    try r.delete("/data", resProtectedHandler);

    var tok_buf: [1024]u8 = undefined;
    const good = mintRs256(&tok_buf,
        \\{"aud":"api://svc","sub":"alice","exp":2000,"scope":"read"}
    );
    var auth_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;

    res_test_hits = 0;
    {
        const got = resRunWire(&r, resWire(&req_buf, "DELETE", "/data", null), &out_buf);
        try resExpectStatus(got, "401");
    }
    for ([_][]const u8{ "Digest ", "BearerX" }) |scheme| {
        const auth = std.mem.print(&auth_buf, "{s}{s}", .{ scheme, good }) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "DELETE", "/data", auth), &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer");
    }
    try testing.expectEqual(@as(u32, 0), res_test_hits);
    // Positive control: the same token as a proper credential is admitted.
    {
        const auth = std.mem.print(&auth_buf, "Bearer {s}", .{good}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "DELETE", "/data", auth), &out_buf);
        try resExpectStatus(got, "200");
        try testing.expectEqual(@as(u32, 1), res_test_hits);
    }
}

test "ResourceServer: protect=.mutations — TRACE is a read; CONNECT and extension methods fail closed" {
    try testing.expect(!resourceMethodMutating(.trace));
    try testing.expect(resourceMethodMutating(.connect));
    try testing.expect(resourceMethodMutating(.query));
    try testing.expect(resourceMethodMutating(.other));
}

test "SECURITY: a realm carrying CR or LF is refused by both guards (header injection)" {
    // The realm is embedded verbatim in `WWW-Authenticate`; a CR/LF would end
    // the header line and let configuration inject response headers. The
    // existing test covers `"`; CR, LF and CRLF are the other three ways out.
    var provider = try Provider.init(testing.allocator, undefined, .{ .jwks_uri = "https://x/jwks" });
    defer provider.deinit();
    for ([_][]const u8{ "a\rb", "a\nb", "a\r\nSet-Cookie: x=1" }) |realm| {
        try testing.expectError(error.InvalidRealm, ResourceServer.init(testing.allocator, .{
            .provider = &provider,
            .claim_opts = .{ .issuer = .any, .audience = .any },
            .realm = realm,
        }));
        try testing.expectError(error.InvalidRealm, Guard.init(testing.allocator, .{
            .provider = &provider,
            .claim_opts = .{ .issuer = .any, .audience = .any },
            .realm = realm,
        }));
    }
}

test "SECURITY: scopes match whole space-delimited tokens exactly — no prefix, no case folding" {
    // RFC 6749 §3.3: scope is a list of space-delimited, case-sensitive
    // strings. So `admin:all` does not grant `admin`, `readwrite` does not
    // grant `read`, `User.Read` does not grant `user.read`, `read,write` is
    // ONE (odd) scope token rather than two, `,admin` is not `admin`, and an
    // empty scope is never granted, not even by an empty `scp` entry.
    const gpa = testing.allocator;
    var t1 = try scopeClaimsOf(gpa,
        \\{"scope":"admin:all readwrite read,write ,admin"}
    );
    defer t1.deinit();
    try testing.expect(!scopeGranted(t1.claims, "admin"));
    try testing.expect(!scopeGranted(t1.claims, "read"));
    try testing.expect(!scopeGranted(t1.claims, "write"));
    try testing.expect(scopeGranted(t1.claims, "read,write"));
    var it: ScopeIter = .{ .rest = "read,write" };
    try testing.expectEqualStrings("read,write", it.next().?);

    var t2 = try scopeClaimsOf(gpa,
        \\{"scp":["User.Read",""]}
    );
    defer t2.deinit();
    try testing.expect(!scopeGranted(t2.claims, "user.read"));
    try testing.expect(!scopeGranted(t2.claims, ""));
    try testing.expectError(error.InsufficientScope, requireScope(t2.claims, ""));
}

test "acceptIdToken: a one-element aud array needs no azp (OIDC Core §3.1.3.7 step 3 is for MULTIPLE audiences)" {
    // Step 3: "If the ID Token contains multiple audiences, the Client SHOULD
    // verify that an azp Claim is present." `["my-client-id"]` is one
    // audience written as an array (RFC 7519 §4.1.3 allows either form), so
    // it is accepted without `azp`, exactly like the string form.
    var buf: [512]u8 = undefined;
    const token = buildIdToken(
        &buf,
        "{\"iss\":\"" ++ id_token_issuer ++ "\",\"aud\":[\"" ++ id_token_client_id ++ "\"]," ++
            "\"exp\":100000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
    );
    var accepted = try acceptIdToken(testing.allocator, token, .{ .hmac = id_token_secret }, .{
        .now_s = 1000,
        .issuer = id_token_issuer,
        .client_id = id_token_client_id,
        .nonce = id_token_nonce,
    });
    defer accepted.deinit();
}

test "SECURITY: acceptIdTokenProvider rejects an ID Token audienced at ANOTHER client" {
    // OIDC Core §3.1.3.7 step 3: the Client MUST validate that `aud` contains
    // its client_id. The Provider path wires that through `ClaimOptions`, and
    // nothing pinned it: a validly signed token with the right iss and nonce
    // but `aud` naming a different client must fail with AudienceMismatch.
    const gpa = testing.allocator;
    const enc = std.base64.url_safe_no_pad.Encoder;
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(0x54)));
    const pub_bytes = kp.public_key.toBytes();
    var x_b64: [43]u8 = undefined;
    var set_buf: [256]u8 = undefined;
    const set = try std.mem.print(&set_buf,
        \\{{"keys":[{{"kty":"OKP","kid":"op-key","crv":"Ed25519","x":"{s}"}}]}}
    , .{enc.encode(&x_b64, &pub_bytes)});
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
        .{ .url = test_jwks_url, .body = set },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .issuer = "https://issuer.example" });
    defer provider.deinit();

    var buf: [512]u8 = undefined;
    const si = signingInputInto(
        &buf,
        \\{"alg":"EdDSA","kid":"op-key"}
    ,
        "{\"iss\":\"https://issuer.example\",\"aud\":\"another-client\"," ++
            "\"exp\":2000,\"nonce\":\"" ++ id_token_nonce ++ "\"}",
    );
    const sig = (try kp.sign(si, null)).toBytes();
    const token = finishToken(&buf, si.len, &sig);
    try testing.expectError(error.AudienceMismatch, acceptIdTokenProvider(&provider, gpa, token, 1000, .{
        .client_id = id_token_client_id,
        .nonce = id_token_nonce,
    }));
}

test "NumericDate: a float of exactly 2^63 is InvalidClaim, and -2^63 is the last value in range" {
    // i64 spans [-2^63, 2^63 − 1]. 9.223372036854775808e18 is exactly 2^63
    // as an f64 — one past the top — so it must be refused BEFORE
    // `@intFromFloat` (which is illegal behaviour out of range), while -2^63
    // is representable and converts exactly to `minInt(i64)`.
    var buf: [512]u8 = undefined;
    const top = buildToken(&buf,
        \\{"alg":"HS256"}
    ,
        \\{"exp":9.223372036854775808e18}
    );
    try testing.expectError(error.InvalidClaim, parse(testing.allocator, top));

    var buf2: [512]u8 = undefined;
    const bottom = buildToken(&buf2,
        \\{"alg":"HS256"}
    ,
        \\{"exp":-9.223372036854775808e18}
    );
    var parsed = try parse(testing.allocator, bottom);
    defer parsed.deinit();
    try testing.expectEqual(@as(?i64, std.math.minInt(i64)), parsed.claims.exp);
}

// ── ES512 (ECDSA P-521 + SHA-512, via the `p521` module) ───────────────────

/// RFC 7515 §A.4.1 P-521 JWK (`x`, `y`, `d`) and the A.4 JWS signature.
const rfc7515_a4_x_b64 = "AekpBQ8ST8a8VcfVOTNl353vSrDCLLJXmPk06wTjxrrjcBpXp5EOnYG_NjFZ6OvLFV1jSfS9tsz4qUxcWceqwQGk";
const rfc7515_a4_y_b64 = "ADSmRA43Z1DSNx_RvcLI87cdL07l6jQyyBXMoxVg_l2Th-x3S1WDhjDly79ajL4Kkd0AZMaZmh9ubmf63e3kyMj2";
const rfc7515_a4_d_b64 = "AY5pb7A0UFiB3RELSD64fTLOSV_jazdF7fLYyuTw8lOfRhWg6Y6rUrPAxerEzgdRhajnu0ferB0d53vM9mE15j2C";
const rfc7515_a4_sig_b64 = "AdwMgeerwtHoh-l192l60hp9wAHZFVJbLfD_UxMi70cwnZOYaRI1bKPWROc-mZZq" ++
    "wqT2SI-KGDKB34XO0aw_7XdtAG8GaSwFKdCAPZgoXD2YBJZCPEX3xKpRwcdOO8Kp" ++
    "EHwJjyqOgzDO7iKvU8vcnwNrmxYbSW9ERBXukOXolLzeO_Jn";

test "verify: RFC 7515 A.4 ES512 known-answer signature (and d derives x, y)" {
    var x: [66]u8 = undefined;
    var y: [66]u8 = undefined;
    var d: [66]u8 = undefined;
    _ = b64uDecode(&x, rfc7515_a4_x_b64);
    _ = b64uDecode(&y, rfc7515_a4_y_b64);
    _ = b64uDecode(&d, rfc7515_a4_d_b64);
    const key = try Key.ecdsaP521FromCoords(x, y);

    var kp: EcdsaP521Sha512.KeyPair = undefined;
    try EcdsaP521Sha512.KeyPair.fromSecretKeyInto(&kp, &.{ .bytes = d });
    const sec1 = kp.public_key.toUncompressedSec1();
    try testing.expectEqualSlices(u8, &x, sec1[1..67]);
    try testing.expectEqualSlices(u8, &y, sec1[67..133]);

    // The A.4 payload is the plain string "Payload", not a claims object, so
    // `verify` runs on a hand-built ParsedToken (as the RFC 8037 test does).
    var sig_buf: [132]u8 = undefined;
    const sig = b64uDecode(&sig_buf, rfc7515_a4_sig_b64);
    try testing.expectEqual(@as(usize, 132), sig.len);
    var kat: ParsedToken = .{
        .header = .{ .alg = "ES512" },
        .claims = .{ .raw = .null },
        .signing_input = "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA",
        .signature = sig,
        .alg = .ES512,
        .arena = undefined, // never deinit'd; verify does not touch it
    };
    try verify(&kat, key);
    sig_buf[131] ^= 0x01;
    try testing.expectError(error.BadSignature, verify(&kat, key));
    sig_buf[131] ^= 0x01;
    kat.signing_input = "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZB";
    try testing.expectError(error.BadSignature, verify(&kat, key));
    kat.signing_input = "eyJhbGciOiJFUzUxMiJ9.UGF5bG9hZA";
    // A DER signature, or any length but 132, is not a JWS ES512 signature.
    kat.signature = sig[0..131];
    try testing.expectError(error.BadSignature, verify(&kat, key));
    kat.signature = sig;
    // alg/key confusion both ways.
    const p384 = try EcdsaP384Sha384.KeyPair.generateDeterministic(@as([EcdsaP384Sha384.KeyPair.seed_length]u8, @splat(3)));
    try testing.expectError(error.AlgKeyMismatch, verify(&kat, .{ .ecdsa_p384 = p384.public_key }));
    try testing.expectError(error.AlgKeyMismatch, verify(&kat, .{ .hmac = "secret" }));
    kat.alg = .ES384;
    try testing.expectError(error.AlgKeyMismatch, verify(&kat, key));
}

test "JWKS: an RFC 7515 A.4 P-521 JWK resolves to an ES512 key; wrong coordinate lengths refused" {
    const set = "{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-521\",\"kid\":\"a4\",\"x\":\"" ++
        rfc7515_a4_x_b64 ++ "\",\"y\":\"" ++ rfc7515_a4_y_b64 ++ "\"}]}";
    var jwks = try parseJwks(testing.allocator, set);
    defer jwks.deinit();
    const k = jwks.keyForKid("a4").?.key;
    try testing.expect(k == .ecdsa_p521);

    // A coordinate one octet short (leading zero dropped) is not the full
    // coordinate size RFC 7518 §6.2.1.2 requires.
    var x: [66]u8 = undefined;
    _ = b64uDecode(&x, rfc7515_a4_x_b64);
    var short_b64: [88]u8 = undefined;
    const short_s = std.base64.url_safe_no_pad.Encoder.encode(&short_b64, x[1..]);
    var head: [256]u8 = undefined;
    const bad = try std.mem.print(&head, "{{\"keys\":[{{\"kty\":\"EC\",\"crv\":\"P-521\",\"kid\":\"s\",\"x\":\"{s}\",\"y\":\"" ++ rfc7515_a4_y_b64 ++ "\"}}]}}", .{short_s});
    var bad_jwks = try parseJwks(testing.allocator, bad);
    defer bad_jwks.deinit();
    try testing.expectEqual(@as(usize, 0), bad_jwks.keys.len);
    try testing.expectEqual(JwkSkipReason.invalid_key, bad_jwks.skipped[0].reason);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "SECURITY: the HttpFetcher redirect gate refuses an https -> http downgrade" {
    const https_a: http.Url = .{ .scheme = .https, .host = "idp.example", .port = 443, .path = "/jwks", .query = "" };
    const http_b: http.Url = .{ .scheme = .http, .host = "idp.example", .port = 80, .path = "/jwks", .query = "" };
    const https_c: http.Url = .{ .scheme = .https, .host = "cdn.example", .port = 443, .path = "/jwks", .query = "" };
    try testing.expect(!refuseSchemeDowngrade(null, https_a, http_b));
    try testing.expect(refuseSchemeDowngrade(null, https_a, https_c));
    try testing.expect(refuseSchemeDowngrade(null, https_a, https_a)); // the first dial
    try testing.expect(refuseSchemeDowngrade(null, http_b, http_b)); // allow_plain_http setups
    try testing.expect(refuseSchemeDowngrade(null, http_b, https_a)); // an upgrade
}

// ── tests: whole-module mutation run 2026-11-07 (each closes a survivor) ─────

test "verify: an HS256 MAC with its FIRST or last byte flipped is BadSignature" {
    // A compare that skipped the first (or last) byte would accept 1/256 of
    // forgeries per try. timing_safe.eql covers all mac_length bytes.
    const gpa = testing.allocator;
    const secret: [32]u8 = @splat(0x42);
    const tok = try encodeJson(gpa, "{\"sub\":\"a\"}", .{ .hs256 = &secret }, .{});
    defer gpa.free(tok);
    var p = try parse(gpa, tok);
    defer p.deinit();
    const sig: []u8 = @constCast(p.signature);
    try verify(&p, .{ .hmac = &secret });
    for ([_]usize{ 0, sig.len - 1 }) |i| {
        sig[i] ^= 1;
        try testing.expectError(error.BadSignature, verify(&p, .{ .hmac = &secret }));
        sig[i] ^= 1;
    }
}

test "parse: a NumericDate below -2^63 is InvalidClaim, never an out-of-range float conversion" {
    var buf: [256]u8 = undefined;
    for ([_][]const u8{ "{\"exp\":-1e19}", "{\"nbf\":-1.5e19}", "{\"iat\":-9.3e18}" }) |payload| {
        const tok = buildToken(&buf, "{\"alg\":\"HS256\"}", payload);
        try testing.expectError(error.InvalidClaim, parse(testing.allocator, tok));
    }
}

test "JWKS: an AKP key naming a non-ML-DSA alg is unsupported_kty; a non-string member is missing_member" {
    var set = try parseJwks(testing.allocator,
        \\{"keys":[{"kty":"AKP","alg":"ES256","pub":"AAAA"},{"kty":"RSA","n":5,"e":"AQAB"}]}
    );
    defer set.deinit();
    try testing.expectEqual(@as(usize, 0), set.keys.len);
    try testing.expectEqual(JwkSkipReason.unsupported_kty, set.skipped[0].reason);
    try testing.expectEqual(JwkSkipReason.missing_member, set.skipped[1].reason);
}

test "discover: a wrong-typed authorization_endpoint, token_endpoint or alg list is DiscoveryFailed" {
    const docs = [_][]const u8{
        \\{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/jwks","authorization_endpoint":5}
        ,
        \\{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/jwks","token_endpoint":true}
        ,
        \\{"issuer":"https://issuer.example","jwks_uri":"https://issuer.example/jwks","id_token_signing_alg_values_supported":"RS256"}
        ,
    };
    for (docs) |doc| {
        var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_wellknown_url, .body = doc }} };
        try testing.expectError(error.DiscoveryFailed, discover(testing.allocator, stub.fetcher(), "https://issuer.example"));
    }
}

test "Provider: a discovery document naming an http:// jwks_uri is InsecureKeySource, not DiscoveryFailed" {
    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_wellknown_url, .body =
        \\{"issuer":"https://issuer.example","jwks_uri":"http://issuer.example/jwks"}
    }} };
    var provider = try Provider.init(testing.allocator, stub.fetcher(), .{ .issuer = "https://issuer.example" });
    defer provider.deinit();
    try testing.expectError(error.InsecureKeySource, provider.refresh(1000));
    try testing.expectEqual(@as(?RefreshError, error.InsecureKeySource), provider.last_refresh_err);
}

const mut_test_claims =
    \\{"iss":"https://issuer.example","aud":"api://svc","sub":"alice","exp":2000,"scope":"read"}
;
const mut_test_opts: Provider.ClaimOptions = .{ .issuer = .{ .required = "https://issuer.example" }, .audience = .{ .required = "api://svc" } };

test "Provider: an OutOfMemory refresh is not remembered -- the next verify retries at once" {
    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_jwks_url, .body = rs_jwks_json }} };
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var provider = try Provider.init(failing.allocator(), stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var tok_buf: [1024]u8 = undefined;
    const tok = mintRs256(&tok_buf, mut_test_claims);
    try testing.expectError(error.OutOfMemory, provider.verify(testing.allocator, tok, 1000, mut_test_opts));
    try testing.expectEqual(@as(?RefreshError, null), provider.last_refresh_err);
    failing.fail_index = std.math.maxInt(usize);
    var p = try provider.verify(testing.allocator, tok, 1000, mut_test_opts);
    p.deinit();
}

test "Provider: a key set placed by hand (no attempt recorded yet) still refreshes on an unknown kid" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_jwks_url, .body = rs_jwks_json }} };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    provider.jwks = try parseJwks(gpa,
        \\{"keys":[{"kty":"oct","kid":"other","k":"ERERERERERERERERERERERERERERERERERERERERERE"}]}
    );
    provider.fetched_at_s = 1000;
    try testing.expectEqual(@as(?i64, null), provider.last_attempt_s);
    var tok_buf: [1024]u8 = undefined;
    var p = try provider.verify(gpa, mintRs256(&tok_buf, mut_test_claims), 1000, mut_test_opts);
    p.deinit();
    try testing.expectEqual(@as(usize, 1), stub.calls);
}

test "parseTokenEndpointResponse: 201 is UnexpectedStatus (only 200 is success)" {
    try testing.expectError(error.UnexpectedStatus, parseTokenEndpointResponse(testing.allocator, 201,
        \\{"access_token":"a","token_type":"Bearer"}
    ));
}

const CountLock = struct {
    locks: u32 = 0,
    unlocks: u32 = 0,
    fn lock(self: *CountLock) Lock {
        return .{ .ctx = self, .lockFn = onLock, .unlockFn = onUnlock };
    }
    fn onLock(c: ?*anyopaque) void {
        const s: *CountLock = @ptrCast(@alignCast(c.?));
        s.locks += 1;
    }
    fn onUnlock(c: ?*anyopaque) void {
        const s: *CountLock = @ptrCast(@alignCast(c.?));
        s.unlocks += 1;
    }
};

var outer_sentinel: u8 = 0;
var outer_data_restored: bool = false;

/// Outer middleware: parks its own pointer on ctx.data and checks the
/// ResourceServer handed the slot back after the inner chain.
fn outerDataRun(_: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const mine: *anyopaque = @ptrCast(&outer_sentinel);
    ctx.data = mine;
    defer outer_data_restored = if (ctx.data) |d| d == mine else false;
    try next.run(ctx);
}

test "ResourceServer: lock held around verify, ctx.data restored, 401 bodies name the cause, OOM is not a 401" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_jwks_url, .body = rs_jwks_json }} };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };
    var cl: CountLock = .{};
    var rs = try ResourceServer.init(gpa, .{ .provider = &provider, .claim_opts = mut_test_opts, .clock = fc.clock(), .lock = cl.lock() });
    defer rs.deinit();
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(.{ .run = outerDataRun });
    try r.use(rs.middleware());
    try r.get("/data", resProtectedHandler);

    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;

    outer_data_restored = false;
    {
        const tok = mintRs256(&tok_buf, mut_test_claims);
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "200");
        try testing.expect(outer_data_restored);
        try testing.expectEqual(@as(u32, 1), cl.locks);
        try testing.expectEqual(@as(u32, 1), cl.unlocks);
    }
    {
        const tok = mintRs256(&tok_buf,
            \\{"iss":"https://issuer.example","aud":"api://svc","sub":"alice","exp":900,"scope":"read"}
        );
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "401");
        try testing.expect(std.mem.find(u8, got, "token expired") != null);
    }
    {
        const tok = mintRs256(&tok_buf, mut_test_claims);
        const bad: []u8 = @constCast(tok);
        const i = bad.len - 10;
        bad[i] = if (bad[i] == 'A') 'B' else 'A';
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{bad}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "401");
        try testing.expect(std.mem.find(u8, got, "bad signature") != null);
    }
    {
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", "Bearer not.a.jwt"), &out_buf);
        try resExpectStatus(got, "401");
        try testing.expect(std.mem.find(u8, got, "malformed token") != null);
    }
    // OutOfMemory while verifying is a server fault: propagated, never a 401.
    {
        var failing = std.testing.FailingAllocator.init(gpa, .{ .fail_index = 0 });
        rs.gpa = failing.allocator();
        defer rs.gpa = gpa;
        const tok = mintRs256(&tok_buf, mut_test_claims);
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try testing.expect(!std.mem.startsWith(u8, got, "HTTP/1.1 401"));
        try testing.expect(failing.has_induced_failure);
    }

    // A key set that cannot be fetched: "key set unavailable".
    var empty: ScriptFetcher = .{ .script = &.{} };
    var down = try Provider.init(gpa, empty.fetcher(), .{ .jwks_uri = test_jwks_url });
    defer down.deinit();
    var rs2 = try ResourceServer.init(gpa, .{ .provider = &down, .claim_opts = mut_test_opts, .clock = fc.clock() });
    defer rs2.deinit();
    var r2 = router.Router.init(gpa);
    defer r2.deinit();
    try r2.use(rs2.middleware());
    try r2.get("/data", resProtectedHandler);
    {
        const tok = mintRs256(&tok_buf, mut_test_claims);
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
        const got = resRunWire(&r2, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "401");
        try testing.expect(std.mem.find(u8, got, "key set unavailable") != null);
    }
}

fn guardOomHandler(ctx: *router.Ctx) anyerror!void {
    const g = test_guard.?;
    var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var actx = g.authenticate(failing.allocator(), ctx.req) catch |err| {
        ctx.res.setStatus(authStatus(err));
        try ctx.res.writeAll("denied");
        return;
    };
    actx.deinit();
    ctx.res.setStatus(200);
}

test "Guard: lock held around Provider.verify, short Authorization values are MissingToken, OOM is 500" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_jwks_url, .body = rs_jwks_json }} };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };
    var cl: CountLock = .{};
    var guard = try Guard.init(gpa, .{ .provider = &provider, .claim_opts = mut_test_opts, .clock = fc.clock(), .lock = cl.lock() });
    defer guard.deinit();
    test_guard = &guard;
    defer test_guard = null;
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.get("/data", guardTestHandler);
    try r.get("/oom", guardOomHandler);

    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;
    const tok = mintRs256(&tok_buf, mut_test_claims);
    const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
    {
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try resExpectStatus(got, "200");
        try testing.expectEqual(@as(u32, 1), cl.locks);
        try testing.expectEqual(@as(u32, 1), cl.unlocks);
    }
    for ([_][]const u8{ "Bearer", "Bear", "B" }) |auth| {
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", auth), &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "WWW-Authenticate: Bearer");
    }
    {
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/oom", bearer), &out_buf);
        try resExpectStatus(got, "500");
    }
}

fn guardInitAllFailures(a: std.mem.Allocator, set: *const JwkSet, provider: *Provider) !void {
    var g = try Guard.init(a, .{ .jwks = set, .claim_opts = .{ .issuer = .any, .audience = .any }, .required_scopes = &.{ "a", "b", "c" }, .realm = "r" });
    g.deinit();
    var rs = try ResourceServer.init(a, .{ .provider = provider, .claim_opts = mut_test_opts, .required_scopes = &.{ "a", "b", "c" }, .realm = "r" });
    rs.deinit();
}

test "Guard.init / ResourceServer.init: an allocation failure at any point leaks nothing" {
    var set = try parseJwks(testing.allocator, rs_jwks_json);
    defer set.deinit();
    var stub: ScriptFetcher = .{ .script = &.{} };
    var provider = try Provider.init(testing.allocator, stub.fetcher(), .{ .jwks_uri = test_jwks_url });
    defer provider.deinit();
    try testing.checkAllAllocationFailures(testing.allocator, guardInitAllFailures, .{ &set, &provider });
}

/// Loopback peer for `HttpFetcher`: answers one request with a `body_len`-byte body.
const BodyPeer = struct {
    io: std.Io,
    listener: *std.Io.net.Server,
    body_len: usize,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(p: *BodyPeer) void {
        const s = p.listener.accept(p.io) catch return;
        defer s.close(p.io);
        p.accepted.store(1, .release);
        if (p.stop.load(.acquire) != 0) return;
        var rbuf: [1024]u8 = undefined;
        var sr = s.reader(p.io, &rbuf);
        while (true) {
            const line = sr.interface.takeDelimiterInclusive('\n') catch return;
            if (line.len <= 2) break;
        }
        var wbuf: [256]u8 = undefined;
        var sw = s.writer(p.io, &wbuf);
        sw.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{p.body_len}) catch return;
        for (0..p.body_len) |_| sw.interface.writeByte('a') catch return;
        sw.interface.flush() catch {};
    }

    fn release(p: *BodyPeer, port: u16) void {
        p.stop.store(1, .release);
        if (p.accepted.load(.acquire) != 0) return;
        const addr = std.Io.net.IpAddress.parse("127.0.0.1", port) catch return;
        const s = addr.connect(p.io, .{ .mode = .stream }) catch return;
        s.close(p.io);
    }
};

/// The body length `HttpFetcher` returns for a `body_len`-byte response into
/// an 8-byte buffer; null for `ResponseTooLarge`.
fn httpFetchInto8(body_len: usize) !?usize {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
    var listener = addr.listen(io, .{}) catch |err| {
        return testkit.loopbackSkip("jwt fetch size test listen failed ({t})", .{err});
    };
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var peer: BodyPeer = .{ .io = io, .listener = &listener, .body_len = body_len };
    const peer_thread = try std.Thread.spawn(.{}, BodyPeer.run, .{&peer});
    defer peer_thread.join();
    defer peer.release(port);
    var http_client = http.Client.init(io, testing.allocator, .{ .pool = .{ .enabled = false } });
    defer http_client.deinit();
    var hf: HttpFetcher = .{ .client = &http_client };
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/", .{port});
    var body_buf: [8]u8 = undefined;
    const res = hf.fetcher().fetch(url, &body_buf) catch |err| switch (err) {
        error.ResponseTooLarge => return null,
        else => return err,
    };
    return res.body.len;
}

test "HttpFetcher: a body that exactly fills the buffer is returned; one byte more is ResponseTooLarge" {
    try testing.expectEqual(@as(?usize, 8), try httpFetchInto8(8));
    try testing.expectEqual(@as(?usize, null), try httpFetchInto8(9));
    try testing.expectEqual(@as(?usize, 3), try httpFetchInto8(3));
}

test "JWKS: an OKP key without crv is missing_crv; key material that is not base64url-sized is invalid_base64" {
    var set = try parseJwks(testing.allocator,
        \\{"keys":[{"kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},{"kty":"RSA","n":"A","e":"AQAB"}]}
    );
    defer set.deinit();
    try testing.expectEqual(@as(usize, 0), set.keys.len);
    try testing.expectEqual(JwkSkipReason.missing_crv, set.skipped[0].reason);
    try testing.expectEqual(JwkSkipReason.invalid_base64, set.skipped[1].reason);
}

// ── whole-module mutation run 2026-11-12: tests for the survivors ───────────

/// An allocator whose `index`-th allocation fails and which never grows a block
/// in place (`resize`/`remap` refuse), so every growth is an allocation that can
/// fail with the old block still live -- the shape an `errdefer` must clean up.
const NoGrowAllocator = struct {
    backing: std.mem.Allocator,
    fail_at: usize,
    count: usize = 0,
    failed: bool = false,

    fn allocator(self: *NoGrowAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *NoGrowAllocator = @ptrCast(@alignCast(ctx));
        defer self.count += 1;
        if (self.count == self.fail_at) {
            self.failed = true;
            return null;
        }
        return self.backing.rawAlloc(len, alignment, ra);
    }
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }
    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *NoGrowAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ra);
    }
};

/// Run `f` with an allocator failing at index 0, 1, 2, ... until it succeeds
/// without an induced failure, once with std's failing allocator and once with
/// `NoGrowAllocator`. Every failure must be exactly `OutOfMemory` (an
/// allocation failure is never reported as a content error) and `f` must leak
/// nothing (the testing allocator underneath checks that).
fn sweepOutOfMemory(comptime f: fn (std.mem.Allocator) anyerror!void) !void {
    var i: usize = 0;
    while (i < 2000) : (i += 1) {
        var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = i });
        f(fa.allocator()) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        if (!fa.has_induced_failure) break;
    } else return error.TestUnexpectedResult;
    i = 0;
    while (i < 2000) : (i += 1) {
        var ng: NoGrowAllocator = .{ .backing = testing.allocator, .fail_at = i };
        f(ng.allocator()) catch |err| {
            try testing.expectEqual(error.OutOfMemory, err);
            continue;
        };
        if (!ng.failed) return;
    }
    return error.TestUnexpectedResult;
}

fn oomParse(a: std.mem.Allocator) anyerror!void {
    // A payload with many members: its JSON tree outgrows the arena's pre-sized chunk,
    // so the parse itself allocates (and can fail) while building the object.
    var payload: [4096]u8 = undefined;
    var w: Writer = .fixed(&payload);
    try w.writeAll("{\"iss\":\"a\",\"aud\":[\"x\",\"y\"],\"exp\":1.5");
    for (0..150) |n| try w.print(",\"c{d}\":{d}", .{ n, n });
    try w.writeAll("}");
    var buf: [8192]u8 = undefined;
    const tok = buildToken(&buf, "{\"alg\":\"HS256\",\"kid\":\"k\"}", w.buffered());
    var p = try parse(a, tok);
    p.deinit();
}

fn oomParseJwks(a: std.mem.Allocator) anyerror!void {
    var set = try parseJwks(a, rs_jwks_json);
    set.deinit();
    // A key whose decoded material (6000 bytes) does not fit what the JSON parse left in the arena.
    const head = "{\"keys\":[{\"kty\":\"oct\",\"k\":\"";
    const tail = "\"}]}";
    var json: [head.len + 8000 + tail.len]u8 = undefined;
    @memcpy(json[0..head.len], head);
    @memset(json[head.len..][0..8000], 'A');
    @memcpy(json[head.len + 8000 ..], tail);
    var big = try parseJwks(a, &json);
    big.deinit();
}

fn oomDiscover(a: std.mem.Allocator) anyerror!void {
    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_wellknown_url, .body = test_discovery_json }} };
    var md = try discover(a, stub.fetcher(), "https://issuer.example");
    md.deinit();
}

fn oomRefresh(a: std.mem.Allocator) anyerror!void {
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_wellknown_url, .body = test_discovery_json },
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var p = try Provider.init(a, stub.fetcher(), .{ .issuer = "https://issuer.example" });
    defer p.deinit();
    try p.refresh(1000);
}

fn oomTokenResponse(a: std.mem.Allocator) anyerror!void {
    var tr = try parseTokenResponse(a,
        \\{"access_token":"a","token_type":"Bearer","expires_in":3600,"id_token":"x","refresh_token":"r","scope":"openid"}
    );
    tr.deinit();
}

fn oomOAuthError(a: std.mem.Allocator) anyerror!void {
    var e = try parseOAuthError(a,
        \\{"error":"invalid_request","error_description":"bad thing","error_uri":"https://e.example/x"}
    );
    e.deinit();
}

fn oomAuthorizationUrl(a: std.mem.Allocator) anyerror!void {
    const url = try buildAuthorizationUrl(a, "https://issuer.example/authorize", .{
        .client_id = "c",
        .redirect_uri = "https://app.example/cb",
        .state = "s",
        .nonce = "n",
        .code_challenge = "ch",
        .code_challenge_method = .S256,
    });
    a.free(url);
}

fn oomTokenRequest(a: std.mem.Allocator) anyerror!void {
    var tr = try buildTokenRequest(a, "https://issuer.example/token", .{
        .code = "c",
        .redirect_uri = "https://app.example/cb",
        .client_id = "id",
        .code_verifier = "v",
        .client_auth = .{ .client_secret_post = "secret" },
    });
    tr.deinit(a);
}

test "allocation failure at every point: OutOfMemory exactly, never a content error, no leak (parse, JWKS, discovery, refresh, token response, OAuth error, request builders)" {
    try sweepOutOfMemory(oomParse);
    try sweepOutOfMemory(oomParseJwks);
    try sweepOutOfMemory(oomDiscover);
    try sweepOutOfMemory(oomRefresh);
    try sweepOutOfMemory(oomTokenResponse);
    try sweepOutOfMemory(oomOAuthError);
    try sweepOutOfMemory(oomAuthorizationUrl);
    try sweepOutOfMemory(oomTokenRequest);
}

test "mapFetchError: only a canceled wait is Canceled, every other transport failure is FetchFailed" {
    try testing.expectEqual(error.Canceled, mapFetchError(error.Canceled));
    try testing.expectEqual(error.FetchFailed, mapFetchError(error.ConnectFailed));
    try testing.expectEqual(error.FetchFailed, mapFetchError(error.ReadFailed));
}

test "JWKS: an OKP x of 31 or 33 bytes is invalid_key (never sliced to 32), a JWK use other than sig/enc is .other" {
    const enc_b64 = std.base64.url_safe_no_pad.Encoder;
    const zeros: [33]u8 = @splat(0);
    var x31: [64]u8 = undefined;
    var x33: [64]u8 = undefined;
    const x31s = enc_b64.encode(&x31, zeros[0..31]);
    const x33s = enc_b64.encode(&x33, zeros[0..33]);
    var json_buf: [512]u8 = undefined;
    const json = try std.mem.print(&json_buf, "{{\"keys\":[{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{s}\"}},{{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"{s}\"}}]}}", .{ x31s, x33s });
    var set = try parseJwks(testing.allocator, json);
    defer set.deinit();
    try testing.expectEqual(@as(usize, 0), set.keys.len);
    try testing.expectEqual(@as(usize, 2), set.skipped.len);
    try testing.expectEqual(JwkSkipReason.invalid_key, set.skipped[0].reason);
    try testing.expectEqual(JwkSkipReason.invalid_key, set.skipped[1].reason);

    var uses = try parseJwks(testing.allocator,
        \\{"keys":[{"kty":"oct","k":"ERERERERERERERERERERERERERERERERERERERERERE","use":"sig"},
        \\{"kty":"oct","k":"ERERERERERERERERERERERERERERERERERERERERERE","use":"enc"},
        \\{"kty":"oct","k":"ERERERERERERERERERERERERERERERERERERERERERE","use":"proprietary"},
        \\{"kty":"oct","k":"ERERERERERERERERERERERERERERERERERERERERERE"}]}
    );
    defer uses.deinit();
    try testing.expectEqual(@as(usize, 4), uses.keys.len);
    try testing.expectEqual(@as(?KeyUse, .sig), uses.keys[0].use);
    try testing.expectEqual(@as(?KeyUse, .enc), uses.keys[1].use);
    try testing.expectEqual(@as(?KeyUse, .other), uses.keys[2].use);
    try testing.expectEqual(@as(?KeyUse, null), uses.keys[3].use);
}

test "ResourceServer and Guard: the insufficient_scope challenge exists only when scopes are required" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{} };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url });
    defer provider.deinit();
    var set = try parseJwks(gpa, rs_jwks_json);
    defer set.deinit();

    var rs_open = try ResourceServer.init(gpa, .{ .provider = &provider, .claim_opts = mut_test_opts });
    defer rs_open.deinit();
    try testing.expectEqual(@as(?[]const u8, null), rs_open.challenge_scope);
    var rs_scoped = try ResourceServer.init(gpa, .{ .provider = &provider, .claim_opts = mut_test_opts, .required_scopes = &.{"read"} });
    defer rs_scoped.deinit();
    try testing.expect(std.mem.find(u8, rs_scoped.challenge_scope.?, "insufficient_scope") != null);

    var g_open = try Guard.init(gpa, .{ .jwks = &set, .claim_opts = .{ .issuer = .any, .audience = .any } });
    defer g_open.deinit();
    try testing.expectEqual(@as(?[]const u8, null), g_open.challengeFor(error.InsufficientScope));
    var g_scoped = try Guard.init(gpa, .{ .jwks = &set, .claim_opts = .{ .issuer = .any, .audience = .any }, .required_scopes = &.{"read"} });
    defer g_scoped.deinit();
    try testing.expect(std.mem.find(u8, g_scoped.challengeFor(error.InsufficientScope).?, "insufficient_scope") != null);
}

test "ResourceServer: a 401 is text/plain; Guard: a failed at+jwt typ check is invalid_token, not a missing credential" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{.{ .url = test_jwks_url, .body = rs_jwks_json }} };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };
    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;

    var rs = try ResourceServer.init(gpa, .{ .provider = &provider, .claim_opts = mut_test_opts, .clock = fc.clock() });
    defer rs.deinit();
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(rs.middleware());
    try r.get("/data", resProtectedHandler);
    {
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", "Bearer not.a.jwt"), &out_buf);
        try resExpectStatus(got, "401");
        try resExpectHeaderLine(got, "Content-Type: text/plain");
    }

    var guard = try Guard.init(gpa, .{
        .provider = &provider,
        .claim_opts = .{ .issuer = .any, .audience = .{ .required = "api://svc" } },
        .require_at_jwt_typ = true,
        .clock = fc.clock(),
    });
    defer guard.deinit();
    test_guard = &guard;
    defer test_guard = null;
    var r2 = router.Router.init(gpa);
    defer r2.deinit();
    try r2.get("/d", guardTestHandler);
    const tok = mintRs256(&tok_buf,
        \\{"aud":"api://svc","sub":"a","exp":2000}
    );
    const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
    const got = resRunWire(&r2, resWire(&req_buf, "GET", "/d", bearer), &out_buf);
    try resExpectStatus(got, "401");
    try testing.expect(std.mem.find(u8, got, "error=\"invalid_token\"") != null);
}

test "resourceInvalidReason: every verification failure names its own cause in the 401 body" {
    const cases = [_]struct { err: anyerror, body: []const u8 }{
        .{ .err = error.Expired, .body = "token expired" },
        .{ .err = error.NotYetValid, .body = "token not yet valid" },
        .{ .err = error.IssuedInFuture, .body = "token issued in the future" },
        .{ .err = error.IssuerMismatch, .body = "issuer mismatch" },
        .{ .err = error.AudienceMismatch, .body = "audience mismatch" },
        .{ .err = error.MissingExp, .body = "token missing exp" },
        .{ .err = error.BadSignature, .body = "bad signature" },
        .{ .err = error.UnsecuredToken, .body = "unsecured token rejected" },
        .{ .err = error.AlgKeyMismatch, .body = "unsupported algorithm" },
        .{ .err = error.UnsupportedAlg, .body = "unsupported algorithm" },
        .{ .err = error.NoMatchingKey, .body = "no matching key" },
        .{ .err = error.IssuerNotConfigured, .body = "issuer not configured" },
        .{ .err = error.DiscoveryFailed, .body = "key set unavailable" },
        .{ .err = error.JwksFetchFailed, .body = "key set unavailable" },
        .{ .err = error.MalformedToken, .body = "malformed token" },
        .{ .err = error.InvalidBase64, .body = "malformed token" },
        .{ .err = error.InvalidJson, .body = "malformed token" },
        .{ .err = error.NotAnObject, .body = "malformed token" },
        .{ .err = error.InvalidClaim, .body = "invalid token" },
        .{ .err = error.InvalidKey, .body = "invalid token" },
    };
    for (cases) |c| try testing.expectEqualStrings(c.body, resourceInvalidReason(c.err));
}

test "ResourceServer: the scheme must be followed by exactly a space, a control character is no separator (mutation run 2026-11-12)" {
    const gpa = testing.allocator;
    var stub: ScriptFetcher = .{ .script = &.{
        .{ .url = test_jwks_url, .body = rs_jwks_json },
    } };
    var provider = try Provider.init(gpa, stub.fetcher(), .{ .jwks_uri = test_jwks_url, .ttl_s = 1000000 });
    defer provider.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };
    var rs = try ResourceServer.init(gpa, .{
        .provider = &provider,
        .claim_opts = .{ .issuer = .{ .required = "https://issuer.example" }, .audience = .{ .required = "api://svc" } },
        .required_scopes = &.{"read"},
        .clock = fc.clock(),
    });
    defer rs.deinit();
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.use(rs.middleware());
    try r.get("/data", resProtectedHandler);

    const good_claims =
        \\{"iss":"https://issuer.example","aud":"api://svc","sub":"alice","exp":2000,"scope":"read write"}
    ;
    var tok_buf: [1024]u8 = undefined;
    const good = mintRs256(&tok_buf, good_claims);
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;
    res_test_hits = 0;
    // Byte 6 below and above the space: neither is a separator.
    for ([_]u8{ '\t', 0x01, 0x1f, '!', '~', 'x' }) |sep| {
        var bearer_buf: [1100]u8 = undefined;
        const bearer = std.mem.print(&bearer_buf, "Bearer{c}{s}", .{ sep, good }) catch unreachable;
        const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf);
        try testing.expect(!std.mem.startsWith(u8, got, "HTTP/1.1 200"));
    }
    try testing.expectEqual(@as(u32, 0), res_test_hits);
    // A one-byte token is a present (invalid) credential, not a missing one.
    const got = resRunWire(&r, resWire(&req_buf, "GET", "/data", "Bearer x"), &out_buf);
    try resExpectStatus(got, "401");
    try resExpectHeaderLine(got, "WWW-Authenticate: Bearer error=\"invalid_token\"");
}

test "Guard.challengeFor: an allocation failure has no challenge, whatever scopes are required (mutation run 2026-11-12)" {
    const gpa = testing.allocator;
    var set = try parseJwks(gpa, rs_jwks_json);
    defer set.deinit();
    var g_scoped = try Guard.init(gpa, .{ .jwks = &set, .claim_opts = .{ .issuer = .any, .audience = .any }, .required_scopes = &.{"read"} });
    defer g_scoped.deinit();
    try testing.expectEqual(@as(?[]const u8, null), g_scoped.challengeFor(error.OutOfMemory));
    try testing.expect(g_scoped.challengeFor(error.InsufficientScope) != null);
    try testing.expect(g_scoped.challengeFor(error.MissingToken) != null);
    try testing.expect(g_scoped.challengeFor(error.InvalidToken) != null);
}

test "AuthContext.hasScope: granted and not granted (mutation run 2026-11-12)" {
    var actx: AuthContext = .{ .token = try scopeClaimsOf(testing.allocator,
        \\{"scope":"read write"}
    ) };
    defer actx.deinit();
    try testing.expect(actx.hasScope("read"));
    try testing.expect(actx.hasScope("write"));
    try testing.expect(!actx.hasScope("admin"));
    try testing.expect(!actx.hasScope("rea"));
}

test "Guard over a static JwkSet with issuer = .any accepts any issuer, and a pinned issuer only its own (mutation run 2026-11-12)" {
    const gpa = testing.allocator;
    var jwks = try parseJwks(gpa, rs_jwks_json);
    defer jwks.deinit();
    var fc: FixedClock = .{ .now_s = 1000 };
    var guard = try Guard.init(gpa, .{
        .jwks = &jwks,
        .claim_opts = .{ .issuer = .any, .audience = .{ .required = "api://svc" } },
        .clock = fc.clock(),
    });
    defer guard.deinit();
    test_guard = &guard;
    defer test_guard = null;
    var r = router.Router.init(gpa);
    defer r.deinit();
    try r.get("/data", guardTestHandler);
    var tok_buf: [1024]u8 = undefined;
    var bearer_buf: [1100]u8 = undefined;
    var req_buf: [1400]u8 = undefined;
    var out_buf: [1024]u8 = undefined;
    inline for ([_][]const u8{ "https://issuer.example", "https://other.example", "x" }) |iss| {
        const tok = mintRs256(&tok_buf, "{\"iss\":\"" ++ iss ++ "\",\"aud\":\"api://svc\",\"sub\":\"alice\",\"exp\":2000}");
        const bearer = std.mem.print(&bearer_buf, "Bearer {s}", .{tok}) catch unreachable;
        try resExpectStatus(resRunWire(&r, resWire(&req_buf, "GET", "/data", bearer), &out_buf), "200");
    }
}

test "objects with more than 1000 members are refused before the parse" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const gpa = testing.allocator;
    const n = jsontext.default_max_members;
    try testing.expectError(error.InvalidJson, parseJwksSource(gpa, try wideObject(a, "\"keys\":[]", n), .network));
    try testing.expectError(error.InvalidJson, parseTokenResponse(gpa, try wideObject(a, "\"access_token\":\"a\",\"token_type\":\"Bearer\"", n)));
    try testing.expectError(error.InvalidJson, parseOAuthError(gpa, try wideObject(a, "\"error\":\"invalid_grant\"", n)));
    try testing.expectError(error.InvalidJson, parseJsonObject(a, try wideObject(a, "", n + 1)));
    _ = try parseJsonObject(a, try wideObject(a, "", n));
    // The header and the payload of a token go through `parseJsonObject`.
    const header_json = try wideObject(a, "\"alg\":\"HS256\"", n);
    const header_b64 = try a.alloc(u8, std.base64.url_safe_no_pad.Encoder.calcSize(header_json.len));
    _ = std.base64.url_safe_no_pad.Encoder.encode(header_b64, header_json);
    try testing.expectError(error.InvalidJson, parse(gpa, try a.print("{s}.e30.", .{header_b64})));
    // The discovery document of an issuer.
    var stub: ScriptFetcher = .{ .script = &.{.{
        .url = test_wellknown_url,
        .body = try wideObject(a, "\"issuer\":\"https://issuer.example\",\"jwks_uri\":\"https://issuer.example/jwks\"", n),
    }} };
    try testing.expectError(error.DiscoveryFailed, discover(gpa, stub.fetcher(), "https://issuer.example"));
}

/// `{<prefix>"x0":0,...}` with `n` members after `prefix`.
fn wideObject(a: std.mem.Allocator, prefix: []const u8, n: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.print(a, "{{{s}", .{prefix});
    for (0..n) |i| try out.print(a, "{s}\"x{d}\":0", .{ if (i == 0 and prefix.len == 0) "" else ",", i });
    try out.append(a, '}');
    return out.items;
}
